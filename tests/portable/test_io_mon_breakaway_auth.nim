## test_io_mon_breakaway_auth — the pure rules of breakaway report
## authentication (docs/contributors/breakaway-report-authentication.md),
## on every platform.
##
## The live test (`tests/linux/test_io_mon_breakaway_report_authentication.nim`)
## drives a real daemon, shim and socket; this file pins each rule on its own:
## parsing a daemon's identity, comparing it with a sender's, parsing a version
## 2 report, the acceptance rules of breakaway-report-authentication.md §5 one
## by one, and the fold through
## `mergeFragments`, which exempts exactly the connection an accepted report
## names.
##
## Synthetic records belong to this fixture, even under an outer monitor.

import std/[os, sets, strutils, unittest]

import io_mon

const runId = "session-bra-1"

proc startAt(pid: uint64; startUsec: string; run = ""): MonitorRecord =
  result = MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart,
    osPid: pid, detail: "shim-loaded start=" & startUsec)
  if run.len > 0: result.detail.add " run=" & run

proc connectAt(pid, peer: uint64; nonce: string; dest = "/tmp/d.sock"):
    MonitorRecord =
  result = MonitorRecord(kind: mrIpcConnect, observationKind: moIpcConnect,
    osPid: pid, childOsPid: peer, path: dest,
    detail: "connect af_unix peer=" & $peer & " peerstart=8000")
  if nonce.len > 0: result.detail.add " nonce=" & nonce

let daemon = DaemonIdentity(endpoint: "/tmp/d.sock", identified: true,
  pid: 9999, uid: 1000, startTime: 123456)
let daemonSender = SenderCredentials(pid: 9999, uid: 1000, startTime: 123456)
const nonce = "00112233445566778899aabbccddeeff"

proc report(client = 4242'u64; daemonPid = 9999'u64; run = runId;
            nonce = nonce; reads = @["/served/header.h"];
            complete = true; header = BreakawayReportMagicV2): string =
  result = header & "\nrun " & run & "\nclient " & $client & "\ndaemon " &
    $daemonPid & "\n"
  if nonce.len > 0: result.add "nonce " & nonce & "\n"
  for r in reads: result.add "read " & r & "\n"
  if complete: result.add "complete\n"

proc judge(bytes: string; sender = daemonSender;
           trusted = @[daemon]; run = runId;
           connections = @[RecordedConnection(client: 4242, peer: 9999,
             nonce: nonce)]): BreakawayVerdict =
  judgeBreakawayDelivery(ReportDelivery(sender: sender, bytes: bytes),
    trusted, run, toHashSet([4242'u64]), connections)

suite "breakaway daemon identity":
  test "IO_MON_BREAKAWAY_DAEMONS splits on colons and drops empty entries":
    check parseDaemonEndpoints("") == newSeq[string]()
    check parseDaemonEndpoints("/a.sock") == @["/a.sock"]
    check parseDaemonEndpoints(":/a.sock::/b.sock:") == @["/a.sock", "/b.sock"]

  test "the start time is field 22 of /proc/<pid>/stat, counted after the last ')'":
    # A comm with spaces and a ')' of its own must not shift the fields.
    var fields = @["S"]
    for i in 4 .. 21: fields.add $i
    fields.add "987654"           # field 22
    fields.add "42"               # field 23
    let line = "1234 (evil) name) " & fields.join(" ")
    check parseProcStatStartTime(line) == 987654'u64
    check parseProcStatStartTime("1234 (x) S 1 2") == 0'u64
    check parseProcStatStartTime("garbage") == 0'u64

  test "a sender is the daemon only when pid, uid and start time all match":
    check identitiesEqual(daemonSender, daemon)
    var other = daemonSender
    other.pid = 9998
    check not identitiesEqual(other, daemon)
    other = daemonSender
    other.uid = 0
    check not identitiesEqual(other, daemon)
    other = daemonSender
    other.startTime = 123457     # a recycled pid, or a restarted daemon
    check not identitiesEqual(other, daemon)

  test "an unidentified endpoint matches nothing":
    var unknown = daemon
    unknown.identified = false
    check not identitiesEqual(daemonSender, unknown)
    var noStart = daemon
    noStart.startTime = 0
    check not identitiesEqual(SenderCredentials(pid: 9999, uid: 1000,
      startTime: 0), noStart)
    check matchTrustedDaemon(daemonSender, [unknown]) == -1
    check matchTrustedDaemon(daemonSender, [unknown, daemon]) == 1

suite "breakaway report version 2 parsing":
  test "a well-formed report parses":
    var rep: BreakawayReportV2
    check parseBreakawayReportV2(report(reads = @["/a b/c.h", "/d.h"]), rep)
    check rep.run == runId
    check rep.client == 4242'u64
    check rep.daemon == 9999'u64
    check rep.nonce == nonce
    check rep.reads == @["/a b/c.h", "/d.h"]
    check rep.complete

  test "malformed reports are refused whole":
    var rep: BreakawayReportV2
    check not parseBreakawayReportV2(report(nonce = ""), rep)       # nonce required
    check not parseBreakawayReportV2(report(header = BreakawayReportMagic), rep)
    check not parseBreakawayReportV2(" " & report(), rep)           # padded header
    check not parseBreakawayReportV2(report() & "read /late.h\n", rep)
    check not parseBreakawayReportV2(report() & "complete\n", rep)
    check not parseBreakawayReportV2(
      report().replace("run " & runId, "run a\nrun " & runId), rep)
    check not parseBreakawayReportV2(
      report().replace("client 4242", "client x"), rep)
    check not parseBreakawayReportV2(report() & "bogus line\n", rep)

suite "breakaway report acceptance (breakaway-report-authentication.md §5)":
  test "an authenticated, bound, complete report is accepted":
    let v = judge(report())
    check v.accepted
    check v.reason == ""
    check v.daemon.pid == 9999'u64

  test "1: a sender that is not a trusted daemon is refused":
    check not judge(report(), sender = SenderCredentials(pid: 7777, uid: 1000,
      startTime: 5)).accepted
    check not judge(report(), sender = SenderCredentials(pid: 9999, uid: 0,
      startTime: 123456)).accepted                         # uid mismatch
    check not judge(report(), sender = SenderCredentials(pid: 9999, uid: 1000,
      startTime: 1)).accepted                              # start-time mismatch
    check not judge(report(), trusted = @[]).accepted      # no daemon named

  test "2: a report naming another daemon than its sender is refused":
    let v = judge(report(daemonPid = 7777))
    check not v.accepted
    check "names daemon 7777" in v.reason

  test "3: a report for another run is refused":
    check not judge(report(run = "OLD-RUN")).accepted
    check not judge(report(), run = "").accepted           # run id unknown

  test "4: an unmonitored client, a wrong nonce or no bound connection is refused":
    check not judge(report(client = 1111)).accepted
    check not judge(report(nonce = "ffffffffffffffffffffffffffffffff")).accepted
    check not judge(report(), connections = @[]).accepted
    # The nonce is on a connection to a DIFFERENT peer.
    check not judge(report(), connections = @[RecordedConnection(client: 4242,
      peer: 8888, nonce: nonce)]).accepted
    # A connection the shim recorded no nonce for can be named by no report.
    check not judge(report(), connections = @[RecordedConnection(client: 4242,
      peer: 9999, nonce: "")]).accepted

  test "5: a report without complete or without a read is refused":
    check not judge(report(complete = false)).accepted
    check not judge(report(reads = @[])).accepted

  test "a report over the size bound is refused":
    let big = report(reads = @["/" & repeat('x', BreakawayReportMaxBytes)])
    check not judge(big).accepted

suite "breakaway fold through mergeFragments":
  proc fragWith(work: string; records: openArray[MonitorRecord]): string =
    result = work / "frags"
    createDir(result)
    for r in records:
      appendFragmentRecord(result, r)
    closeFragmentSlot()

  proc ipcLosses(dep: MonitorDepFile): int =
    for r in dep.records:
      if r.kind == mrEventLoss and IpcPeerLossPrefix in r.detail:
        inc result

  test "an accepted delivery exempts its connection and folds its reads":
    let work = getTempDir() / ("io-mon-bra-ok-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = fragWith(work, [startAt(4242, "7000", runId),
      connectAt(4242, 9999, nonce)])
    let delivery = ReportDelivery(sender: daemonSender, bytes: report())
    check mergeFragments(frag, work / "no.iomon",
      currentRunId = runId).completeness == mcIncomplete
    let dep = mergeFragments(frag, work / "yes.iomon", currentRunId = runId,
      breakawayDeliveries = [delivery], trustedDaemons = [daemon])
    check dep.completeness == mcComplete
    check ipcLosses(dep) == 0
    var served = false
    for r in dep.records:
      if r.path == "/served/header.h" and r.observationKind == moFileRead:
        served = true
    check served
    removeDir(work)

  test "only the named connection is exempt; a second one stays a loss":
    let work = getTempDir() / ("io-mon-bra-two-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = fragWith(work, [startAt(4242, "7000", runId),
      connectAt(4242, 9999, nonce),
      connectAt(4242, 9999, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")])
    let dep = mergeFragments(frag, work / "out.iomon", currentRunId = runId,
      breakawayDeliveries = [ReportDelivery(sender: daemonSender,
        bytes: report())], trustedDaemons = [daemon])
    check dep.completeness == mcIncomplete
    check ipcLosses(dep) == 1
    removeDir(work)

  test "a delivery from a sender that is not the daemon exempts nothing":
    let work = getTempDir() / ("io-mon-bra-forge-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = fragWith(work, [startAt(4242, "7000", runId),
      connectAt(4242, 9999, nonce)])
    let forger = SenderCredentials(pid: 5555, uid: 1000, startTime: 1)
    let dep = mergeFragments(frag, work / "out.iomon", currentRunId = runId,
      breakawayDeliveries = [ReportDelivery(sender: forger,
        bytes: report(reads = @["/decoy.h"]))], trustedDaemons = [daemon])
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != "/decoy.h"
    removeDir(work)

  test "a connection to the run's report socket from its host is not a loss":
    let work = getTempDir() / ("io-mon-bra-host-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let sockPath = "/tmp/iomon-bra-x/report.sock"
    let frag = fragWith(work, [startAt(4242, "7000", runId),
      connectAt(4242, 31337, "", sockPath)])
    check mergeFragments(frag, work / "a.iomon", currentRunId = runId,
      breakawayReportSocket = sockPath,
      breakawayReportSocketHostPid = 31337).completeness == mcComplete
    # Another peer on that path is something in the tree's own listener, and
    # is judged like any other connection.
    check mergeFragments(frag, work / "b.iomon", currentRunId = runId,
      breakawayReportSocket = sockPath,
      breakawayReportSocketHostPid = 31338).completeness == mcIncomplete
    check mergeFragments(frag, work / "c.iomon",
      currentRunId = runId).completeness == mcIncomplete
    removeDir(work)

  test "every version 1 report file is an event loss naming it":
    let work = getTempDir() / ("io-mon-bra-v1-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = fragWith(work, [startAt(4242, "7000", runId)])
    let file = reportDir / "any.io-mon-report"
    writeFile(file, "whatever\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir,
      currentRunId = runId)
    check dep.completeness == mcIncomplete
    var named = false
    for r in dep.records:
      if r.kind == mrEventLoss and r.detail == V1BreakawayReportLossDetail & file:
        named = true
    check named
    # Without a report file the same records are complete.
    removeFile(file)
    check mergeFragments(frag, work / "out2.iomon", reportDir,
      currentRunId = runId).completeness == mcComplete
    removeDir(work)
