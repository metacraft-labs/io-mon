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

import foreign_preload_isolation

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

let daemon = DaemonIdentity(endpoint: "/tmp/d.sock", trusted: true,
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
    check parseDaemonEndpoints("").len == 0
    check parseDaemonEndpoints("/a.sock") == @[DaemonEndpoint(path: "/a.sock")]
    check parseDaemonEndpoints(":/a.sock::/b.sock@42:") == @[
      DaemonEndpoint(path: "/a.sock"), DaemonEndpoint(path: "/b.sock", pin: 42)]

  test "a pin may carry a start time after a '+'":
    check parseDaemonEndpoint("/a@123+456") ==
      DaemonEndpoint(path: "/a", pin: 123, pinStartTime: 456)
    # Anything else after the last '@' is no pin: the entry is a path.
    for entry in ["/a@123+", "/a@+456", "/a@12x+3", "/a@123+4x", "/a@0+5",
                  "/a@5+0", "/a@1+2+3"]:
      checkpoint(entry)
      check parseDaemonEndpoint(entry) == DaemonEndpoint(path: entry)
    # A list of two pinned entries, one with a start time.
    check parseDaemonEndpoints("/a.sock@42+123456:/b.sock@7") == @[
      DaemonEndpoint(path: "/a.sock", pin: 42, pinStartTime: 123456),
      DaemonEndpoint(path: "/b.sock", pin: 7)]
    # A digits-only list item is an entry of its own, never a start time.
    check parseDaemonEndpoints("/a.sock@42:123") == @[
      DaemonEndpoint(path: "/a.sock", pin: 42), DaemonEndpoint(path: "123")]

  test "an entry's pin is the digits after its last '@'":
    check parseDaemonEndpoint("/run/cc.sock@4711") ==
      DaemonEndpoint(path: "/run/cc.sock", pin: 4711)
    # A path holding '@' is written with a pin; the last '@' separates.
    check parseDaemonEndpoint("/run/a@b/cc.sock@12") ==
      DaemonEndpoint(path: "/run/a@b/cc.sock", pin: 12)
    # Not digits, empty, or 0: no pin, the whole entry is the path.
    check parseDaemonEndpoint("/run/a@b/cc.sock") ==
      DaemonEndpoint(path: "/run/a@b/cc.sock")
    check parseDaemonEndpoint("/run/cc.sock@") ==
      DaemonEndpoint(path: "/run/cc.sock@")
    check parseDaemonEndpoint("/run/cc.sock@0") ==
      DaemonEndpoint(path: "/run/cc.sock@0")
    check parseDaemonEndpoint("/run/cc.sock@12x") ==
      DaemonEndpoint(path: "/run/cc.sock@12x")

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

  test "a pinned endpoint is trusted only when the listener has the pinned pid":
    let listener = SenderCredentials(pid: 9999, uid: 1000, startTime: 123456)
    let ok = decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      listener, hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false)
    check ok.trusted
    check ok.pid == 9999'u64 and ok.startTime == 123456'u64
    check identitiesEqual(daemonSender, ok)
    # Another process took the endpoint over: whatever its uid, it is not the
    # pinned daemon.
    let other = decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9998),
      listener, hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false)
    check not other.trusted
    check "not the pinned pid 9998" in other.failure
    check not identitiesEqual(daemonSender, other)
    # A pinned daemon of another uid is trusted too: the pin decides.
    check decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      SenderCredentials(pid: 9999, uid: 0, startTime: 1), hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false).trusted

  test "an unpinned endpoint is trusted only when its listener runs as another uid":
    let sameUid = decideDaemonTrust(DaemonEndpoint(path: "/d.sock"),
      SenderCredentials(pid: 9999, uid: 1000, startTime: 123456),
      hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false)
    check not sameUid.trusted
    check "host's own uid" in sameUid.failure
    let system = decideDaemonTrust(DaemonEndpoint(path: "/d.sock"),
      SenderCredentials(pid: 9999, uid: 0, startTime: 123456), hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false)
    check system.trusted
    check identitiesEqual(SenderCredentials(pid: 9999, uid: 0,
      startTime: 123456), system)

  test "a pin with a start time is trusted only when the listener started then":
    let listener = SenderCredentials(pid: 9999, uid: 1000, startTime: 123456)
    check decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999,
      pinStartTime: 123456), listener, hostUid = 1000,
      hostCanSwitchUid = false,
      endpointTamperable = false).trusted
    # The daemon died and its pid went to another process: same pid, another
    # start time. A pid-only pin cannot tell; the start time does.
    let recycled = decideDaemonTrust(DaemonEndpoint(path: "/d.sock",
      pin: 9999, pinStartTime: 123400), listener, hostUid = 1000,
      hostCanSwitchUid = false,
      endpointTamperable = false)
    check not recycled.trusted
    check "not at the pinned start time 123400" in recycled.failure
    check decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      listener, hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false).trusted

  test "a host that can start processes as another uid trusts only pins":
    # Running as root, or holding CAP_SETUID/CAP_SETGID, a build step could
    # leave a listener of any uid, so another uid proves nothing.
    let otherUid = SenderCredentials(pid: 9999, uid: 1000, startTime: 123456)
    let unpinned = decideDaemonTrust(DaemonEndpoint(path: "/d.sock"),
      otherUid, hostUid = 0, hostCanSwitchUid = true,
      endpointTamperable = false)
    check not unpinned.trusted
    check "only a pinned endpoint" in unpinned.failure
    check not decideDaemonTrust(DaemonEndpoint(path: "/d.sock"),
      SenderCredentials(pid: 9999, uid: 0, startTime: 1), hostUid = 1000,
      hostCanSwitchUid = true, endpointTamperable = false).trusted

  test "a host that can switch uids refuses a pid-only pin and takes a +start one":
    # Such a host's build could start a process as any uid and wait for the
    # daemon's pid to be reused; only the start time tells them apart.
    let otherUid = SenderCredentials(pid: 9999, uid: 1000, startTime: 123456)
    let pidOnly = decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      otherUid, hostUid = 0, hostCanSwitchUid = true,
      endpointTamperable = false)
    check not pidOnly.trusted
    check "must carry the daemon's start time" in pidOnly.failure
    check decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999,
      pinStartTime: 123456), otherUid, hostUid = 0, hostCanSwitchUid = true,
      endpointTamperable = false).trusted
    # On a host that cannot switch uids the pid-only pin is still accepted.
    check decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      otherUid, hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false).trusted

  test "an unpinned endpoint whose path could have been swapped is not trusted":
    let system = SenderCredentials(pid: 9999, uid: 0, startTime: 123456)
    let swapped = decideDaemonTrust(DaemonEndpoint(path: "/d.sock"), system,
      hostUid = 1000, hostCanSwitchUid = false, endpointTamperable = true)
    check not swapped.trusted
    check "symbolic link" in swapped.failure
    # A pin is judged by the listener, whatever the path leads to.
    check decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      system, hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = true).trusted
    # The path facts: a symlink, a directory of the host's uid, a directory
    # writable by group or others, or facts that could not be read.
    check not endpointPathTamperable(true, false, 0, 0o755, 1000)
    check endpointPathTamperable(true, true, 0, 0o755, 1000)
    check endpointPathTamperable(true, false, 1000, 0o500, 1000)
    check endpointPathTamperable(true, false, 0, 0o775, 1000)
    check endpointPathTamperable(true, false, 0, 0o1777, 1000)
    check endpointPathTamperable(false, false, 0, 0o755, 1000)

  test "root, CAP_SETUID or CAP_SETGID means the host can switch uids":
    check hostCanStartOtherUid([0'i64, 0, 0], 0)
    check not hostCanStartOtherUid([1000'i64, 1000, 1000], 0)
    # Root in any of the real, effective or saved uids.
    check hostCanStartOtherUid([0'i64, 1000, 1000], 0)
    check hostCanStartOtherUid([1000'i64, 1000, 0], 0)
    check hostCanStartOtherUid([1000'i64], 1'u64 shl CapSetuidBit)
    check hostCanStartOtherUid([1000'i64], 1'u64 shl CapSetgidBit)
    check not hostCanStartOtherUid([1000'i64], 1'u64 shl 21)  # CAP_SYS_ADMIN alone
    # Capabilities that could not be read: fail closed.
    check hostCanStartOtherUid([1000'i64], 0, capsKnown = false)

  test "the capability masks are read from /proc/self/status, failing closed":
    proc status(eff, prm, inh: string; amb = ""): string =
      result = "Name:\tio-mon\n"
      if inh.len > 0: result.add "CapInh:\t" & inh & "\n"
      if prm.len > 0: result.add "CapPrm:\t" & prm & "\n"
      if eff.len > 0: result.add "CapEff:\t" & eff & "\n"
      result.add "CapBnd:\t000001ffffffffff\n"
      if amb.len > 0: result.add "CapAmb:\t" & amb & "\n"
    const zero = "0000000000000000"
    let none = parseProcStatusUidCaps(status(zero, zero, zero, zero))
    check none.known and none.caps == 0'u64
    check not hostCanStartOtherUid([1000'i64], none.caps, none.known)
    # A permitted CAP_SETUID counts: the process can make it effective.
    let prm = parseProcStatusUidCaps(status(zero, "0000000000000080", zero))
    check prm.known and prm.caps == 0x80'u64
    check hostCanStartOtherUid([1000'i64], prm.caps, prm.known)
    # An inheritable CAP_SETGID counts: a program it runs can gain it.
    let inh = parseProcStatusUidCaps(status(zero, zero, "0000000000000040"))
    check inh.known and inh.caps == 0x40'u64
    check hostCanStartOtherUid([1000'i64], inh.caps, inh.known)
    # An ambient one too.
    let amb = parseProcStatusUidCaps(status(zero, zero, zero,
      "0000000000000080"))
    check hostCanStartOtherUid([1000'i64], amb.caps, amb.known)
    # Garbled or missing lines: not known, so the host counts as able.
    for garbled in [status("zzzz", zero, zero), status("", zero, zero),
                    status(zero, "", zero), status(zero, zero, ""),
                    status("00000000000000000000", zero, zero),
                    status(zero, zero, zero, "nothex"), "Name:\tx\n"]:
      let got = parseProcStatusUidCaps(garbled)
      checkpoint(garbled)
      check not got.known
      check hostCanStartOtherUid([1000'i64], got.caps, got.known)

  test "a listener the probe could not identify is never trusted":
    check not decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      SenderCredentials(), hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false).trusted
    check not decideDaemonTrust(DaemonEndpoint(path: "/d.sock", pin: 9999),
      SenderCredentials(pid: 9999, uid: 1000, startTime: 0),
      hostUid = 1000, hostCanSwitchUid = false,
      endpointTamperable = false).trusted

  test "an untrusted endpoint matches nothing":
    var unknown = daemon
    unknown.trusted = false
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

  test "a monitored process's connection to the run's report socket is a loss":
    # Nothing in the tree needs to connect there (the daemon does), and an
    # exemption would let a step swap the socket for a link to another one.
    let work = getTempDir() / ("io-mon-bra-host-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = fragWith(work, [startAt(4242, "7000", runId),
      connectAt(4242, 31337, "", "/tmp/iomon-bra-x/report.sock")])
    check mergeFragments(frag, work / "a.iomon",
      currentRunId = runId).completeness == mcIncomplete
    removeDir(work)

  test "a version 1 report file present before the run is not graded again":
    let work = getTempDir() / ("io-mon-bra-v1old-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = fragWith(work, [startAt(4242, "7000", runId)])
    let old = reportDir / "old.io-mon-report"
    writeFile(old, "left by an earlier run\n")
    let before = snapshotV1BreakawayReports(reportDir)
    check before.len == 1
    check mergeFragments(frag, work / "a.iomon", reportDir,
      currentRunId = runId, preexistingV1BreakawayReports = before
      ).completeness == mcComplete
    # A file written during the run is named.
    let fresh = reportDir / "fresh.io-mon-report"
    writeFile(fresh, "written during the run\n")
    let dep = mergeFragments(frag, work / "b.iomon", reportDir,
      currentRunId = runId, preexistingV1BreakawayReports = before)
    check dep.completeness == mcIncomplete
    var namedOld, namedFresh = false
    for r in dep.records:
      if r.kind == mrEventLoss and r.detail == V1BreakawayReportLossDetail & old:
        namedOld = true
      if r.kind == mrEventLoss and r.detail == V1BreakawayReportLossDetail & fresh:
        namedFresh = true
    check not namedOld
    check namedFresh
    # The old file rewritten during the run is named too.
    removeFile(fresh)
    writeFile(old, "rewritten during the run, longer than before\n")
    check mergeFragments(frag, work / "c.iomon", reportDir,
      currentRunId = runId, preexistingV1BreakawayReports = before
      ).completeness == mcIncomplete
    removeDir(work)

  test "report-socket senders refused before the acknowledgement are one event loss":
    # A sender the host could not take credentials from (on macOS, one that
    # closed before the acknowledgement) may have carried a report; the loss
    # says how many there were.
    let work = getTempDir() / ("io-mon-bra-lost-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = fragWith(work, [startAt(4242, "7000", runId)])
    check mergeFragments(frag, work / "a.iomon",
      currentRunId = runId).completeness == mcComplete
    let dep = mergeFragments(frag, work / "b.iomon", currentRunId = runId,
      breakawayLostSenders = 2)
    check dep.completeness == mcIncomplete
    var named = 0
    for r in dep.records:
      if r.kind == mrEventLoss and
          r.detail == BreakawayLostSendersLossDetail & "2":
        inc named
    check named == 1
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
