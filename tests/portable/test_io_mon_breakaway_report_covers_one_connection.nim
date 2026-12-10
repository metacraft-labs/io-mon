## test_io_mon_breakaway_report_covers_one_connection — a cooperating daemon's
## breakaway report accounts for ONE connection: the monitored client that made
## it, in this run, to the daemon named by its pid and kernel start time. Any
## other connection to that daemon that no report accounts for still makes the
## run `mcIncomplete` (docs/site/content/guides/monitoring-builds.md, "Compiler
## Daemons & Breakaway Processes").
##
## The defect this pins: an authenticated report put the bare DAEMON PID into the
## merge's trusted set, and both completeness checks then forgave everything
## that pid did for the whole run — the IPC-connect check (`peer in
## trustedPeerPids`) every connection to it, the content-channel check
## (`producer in trustedPeerPids`) every read it produced. A daemon that served
## two monitored clients and reported one left the other's inputs unrecorded
## while the capture graded `mcComplete`; a report for the daemon that exited
## also covered whatever process reused its pid.
##
## Synthetic records through the real `mergeFragments` and a real report file,
## as the R8 suite in test_io_mon_t0_completeness.nim does. The record shapes
## are the shims': a macOS `mrIpcConnect` names the peer's start time
## (`peerstart=`), the run and a nonce; a Linux one names neither start nor
## run, and a Linux socket read is an `mrExternalContent chan=opaque` whose
## `childOsPid` is the producer `SO_PEERCRED` named.

import foreign_preload_isolation

import std/[os, strutils, unittest]
import io_mon

const
  runId = "session-one-connection"
  daemonPid = 9999'u64
  daemonStart = "8000"      ## the daemon's kernel start time, as `peerstart`
  reusedStart = "8500"      ## a later process that reused the daemon's pid
  clientA = 4242'u64
  clientB = 4343'u64
  daemonSock = "/tmp/sccache.sock"
  servedA = "/served/for-client-a.h"
  servedB = "/served/for-client-b.h"
  ContentLossPrefix = "out-of-tree content channel consumed"

proc startAt(pid: uint64; startUsec: string): MonitorRecord =
  MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart,
    osPid: pid, detail: "shim-loaded start=" & startUsec & " run=" & runId)

proc connectAt(client, peer: uint64; peerStart, nonce: string): MonitorRecord =
  ## A connect as the macOS shim records it: peer pid, the peer's start time,
  ## the run id and a per-connection nonce.
  MonitorRecord(kind: mrIpcConnect, observationKind: moIpcConnect,
    osPid: client, childOsPid: peer, path: daemonSock,
    detail: "connect af_unix peer=" & $peer & " peerstart=" & peerStart &
      " run=" & runId & " nonce=" & nonce)

proc connectNoStart(client, peer: uint64): MonitorRecord =
  ## A connect as the Linux shim records it: the peer pid and nothing that
  ## names the peer's start time.
  MonitorRecord(kind: mrIpcConnect, observationKind: moIpcConnect,
    osPid: client, childOsPid: peer, path: daemonSock,
    detail: "connect af_unix peer=" & $peer)

proc socketRead(client, producer: uint64; socketKey: string): MonitorRecord =
  ## A read from a connected socket as the Linux shim records it: no in-tree
  ## create pairs it (nothing hooks `socket` there), and `childOsPid` names
  ## the process on the other end.
  MonitorRecord(kind: mrExternalContent, observationKind: moExternalContent,
    osPid: client, childOsPid: producer, flags: 5'u32, path: socketKey,
    detail: "chan=opaque role=read peer=" & $producer)

proc writeReport(reportDir, name: string; client: uint64; served: string;
    extra = "") =
  ## A report that passes every authentication criterion: this run, a
  ## monitored client, an observed connection, `complete`, and one read.
  writeFile(reportDir / name,
    "io-mon-breakaway-report v1\nrun " & runId & "\nclient " & $client &
      "\ndaemon " & $daemonPid & "\n" & extra & "read " & served &
      "\ncomplete\n")

proc freshWork(tag: string): tuple[work, frag, reports: string] =
  let work = getTempDir() / ("io-mon-one-conn-" & tag & "-" &
    $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  result = (work, work / "frags", work / "reports")
  createDir(result.frag)
  createDir(result.reports)

proc fragmentOf(frag: string; records: openArray[MonitorRecord]) =
  for r in records:
    appendFragmentRecord(frag, r)
  flushFragmentBatch()

proc merged(w: tuple[work, frag, reports: string]; name: string;
    withReports = true): MonitorDepFile =
  mergeFragments(w.frag, w.work / (name & ".iomon"),
    if withReports: w.reports else: "", currentRunId = runId)

proc ipcLosses(dep: MonitorDepFile): seq[string] =
  ## The IPC-connect losses the merge injected, without their common prefix.
  for r in dep.records:
    if r.kind == mrEventLoss and
        r.detail.startsWith(UnmonitoredSubtreeLossPrefix & IpcPeerLossPrefix):
      result.add r.detail[(UnmonitoredSubtreeLossPrefix &
        IpcPeerLossPrefix).len .. ^1]

proc contentLosses(dep: MonitorDepFile): int =
  for r in dep.records:
    if r.kind == mrEventLoss and r.detail.startsWith(ContentLossPrefix):
      inc result

proc namesConnection(losses: openArray[string]; client: uint64;
    peerStart: string): bool =
  ## Does some loss name the connection from `client` to the daemon started
  ## at `peerStart`?
  let needle = "pid=" & $client & " peer=" & $daemonPid & " peerstart=" &
    peerStart & " "
  for loss in losses:
    if loss.startsWith(needle):
      return true

proc folded(dep: MonitorDepFile; path: string): bool =
  for r in dep.records:
    if r.path == path and r.observationKind == moFileRead:
      return true

suite "a breakaway report accounts for one connection (mergeFragments)":
  test "client A's report does not cover client B's connection to the daemon":
    # The daemon serves two monitored clients concurrently, each over its own
    # connection, and reports only client A's request. Client B's request read
    # inputs nobody recorded, so the run is incomplete, and the loss names B's
    # connection.
    let w = freshWork("two-clients")
    fragmentOf(w.frag, [
      startAt(clientA, "7000"), startAt(clientB, "7100"),
      connectAt(clientA, daemonPid, daemonStart, "nonceaaaa"),
      connectAt(clientB, daemonPid, daemonStart, "noncebbbb"),
      socketRead(clientA, daemonPid, "localfd:77:1001"),
      socketRead(clientB, daemonPid, "localfd:77:2002")])
    writeReport(w.reports, "report-a.io-mon-report", clientA, servedA)
    # Without any report both connections are breakaways.
    check merged(w, "none", withReports = false).completeness == mcIncomplete
    let dep = merged(w, "a-only")
    check dep.completeness == mcIncomplete
    let losses = ipcLosses(dep)
    checkpoint("ipc losses: " & $losses)
    check namesConnection(losses, clientB, daemonStart)
    # B's socket read came from the daemon over a connection no report covers.
    check contentLosses(dep) > 0
    # A's connection IS accounted for, and its reported read is a dependency.
    check not namesConnection(losses, clientA, daemonStart)
    check folded(dep, servedA)
    removeDir(w.work)

  test "client A's report does not forgive client B's read from the daemon":
    # The content-channel check on its own, in the Linux shapes (no
    # `peerstart` anywhere): B reads from the daemon over a socket the shim
    # did not see it open, so the only evidence of B's request is a read whose
    # producer is the daemon. A's report accounts for A's connection, not for
    # every byte the daemon's pid produced.
    let w = freshWork("content")
    fragmentOf(w.frag, [
      startAt(clientA, "7000"), startAt(clientB, "7100"),
      connectNoStart(clientA, daemonPid),
      socketRead(clientA, daemonPid, "localfd:77:1001"),
      socketRead(clientB, daemonPid, "localfd:77:2002")])
    writeReport(w.reports, "report-a.io-mon-report", clientA, servedA)
    let dep = merged(w, "content")
    check dep.completeness == mcIncomplete
    check contentLosses(dep) > 0
    # A's own connection and read stay accounted for.
    checkpoint("ipc losses: " & $ipcLosses(dep))
    check ipcLosses(dep).len == 0
    check folded(dep, servedA)
    removeDir(w.work)

  test "a report naming the daemon by pid alone does not cover a reused pid":
    # Client A talks to the daemon, the daemon exits, a new process reuses
    # its pid, and A connects again. The report names the daemon by pid only,
    # and the client's two connects to that pid name two different processes,
    # so it cannot say which one it accounts for. The connect to the process
    # that reused the pid stays a loss.
    let w = freshWork("reused-pid")
    fragmentOf(w.frag, [
      startAt(clientA, "7000"),
      connectAt(clientA, daemonPid, daemonStart, "nonce1111"),
      connectAt(clientA, daemonPid, reusedStart, "nonce2222")])
    writeReport(w.reports, "report-a.io-mon-report", clientA, servedA)
    let dep = merged(w, "reused")
    check dep.completeness == mcIncomplete
    let losses = ipcLosses(dep)
    checkpoint("ipc losses: " & $losses)
    check namesConnection(losses, clientA, reusedStart)
    removeDir(w.work)

  test "control: reports for both connections keep mcComplete":
    # The cardinal-sin guard: every connection to the daemon is accounted for,
    # so nothing downgrades and both clients' reported reads are dependencies.
    let w = freshWork("both")
    fragmentOf(w.frag, [
      startAt(clientA, "7000"), startAt(clientB, "7100"),
      connectAt(clientA, daemonPid, daemonStart, "nonceaaaa"),
      connectAt(clientB, daemonPid, daemonStart, "noncebbbb"),
      socketRead(clientA, daemonPid, "localfd:77:1001"),
      socketRead(clientB, daemonPid, "localfd:77:2002")])
    writeReport(w.reports, "report-a.io-mon-report", clientA, servedA)
    writeReport(w.reports, "report-b.io-mon-report", clientB, servedB)
    let dep = merged(w, "both")
    checkpoint("ipc losses: " & $ipcLosses(dep))
    check dep.completeness == mcComplete
    check ipcLosses(dep).len == 0
    check contentLosses(dep) == 0
    check folded(dep, servedA)
    check folded(dep, servedB)
    removeDir(w.work)

  test "control: a report whose daemon start differs does not cover a reused pid":
    # The report names the daemon that started at `daemonStart`; the only
    # process the client reached under that pid started later. The report
    # accounts for no connection the shim observed, so the run stays
    # incomplete and nothing it lists is folded.
    let w = freshWork("start-differs")
    fragmentOf(w.frag, [
      startAt(clientA, "7000"),
      connectAt(clientA, daemonPid, reusedStart, "nonce2222")])
    writeReport(w.reports, "report-a.io-mon-report", clientA, servedA,
      extra = "daemonstart " & daemonStart & "\n")
    let dep = merged(w, "differs")
    check dep.completeness == mcIncomplete
    check namesConnection(ipcLosses(dep), clientA, reusedStart)
    check not folded(dep, servedA)
    removeDir(w.work)
