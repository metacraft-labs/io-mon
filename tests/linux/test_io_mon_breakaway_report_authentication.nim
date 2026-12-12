## test_io_mon_breakaway_report_authentication — a breakaway report counts only
## when a trusted daemon's kernel credentials sent it, through the real CLI,
## shim and socket.
##
## THE PROPERTY (docs/contributors/breakaway-report-authentication.md). A
## report decides which inputs a daemon's work adds to the depfile and whether
## a connection to a process io-mon cannot see costs completeness. So it may
## count only when io-mon established, by means the monitored command cannot
## influence, that a daemon the invoker configured sent it: the host takes the
## listener's pid, uid and start time for each endpoint in
## `IO_MON_BREAKAWAY_DAEMONS` before the command starts, and compares them
## with the kernel's credentials for each connection to the run's report
## socket (`IO_MON_BREAKAWAY_REPORT_SOCKET`). Nothing the command can see (the
## run id, the socket path, the nonce, its own records) stands in for that.
##
## THE ROWS. One out-of-tree daemon, a child of this unmonitored test and named
## in `IO_MON_BREAKAWAY_DAEMONS`, serves one file to a monitored client over a
## unix socket. The client reads the nonce of its connection back from the
## shim. Each row is one author of the report:
##
##   * v1raw         the client forges a version 1 report file in
##                   `IO_MON_BREAKAWAY_REPORT_DIR` that no write record names:
##                   it switches the shim's recording off for its thread
##                   (`repro_monitor_shim_disable_current_thread`, which the
##                   shim exports to every process it is loaded into), creates
##                   the file and writes it with a raw `syscall(SYS_write)`.
##                   The old check (refusing a report file a monitored process
##                   was recorded writing, ROUND-3 S3a) cannot see that author,
##                   and accepted the report: at the parent of the commit that
##                   added this file the forgery graded `mcComplete` with the
##                   decoy folded in. It is now refused, as every version 1
##                   file is, and named in an event loss.
##   * helper-self   a helper the client detached (fork, setsid, fork)
##                   delivers a version 2 report over the run's socket naming
##                   itself as the daemon;
##   * helper-daemon the same helper names the real daemon's pid, with the
##                   client's real nonce: only the kernel's account of the
##                   sender tells it from the daemon.
##   * honest        the CONTROL: the daemon delivers a version 2 report for
##                   the recorded connection and its nonce. The connection is
##                   exempt and the daemon's input is folded in, so the capture
##                   grades `mcComplete`, at every event interest.
##
## A forged report names a decoy instead of the file the daemon read. It must
## be refused: the connection stays a loss, the capture grades `mcIncomplete`,
## and the decoy is not in the depfile.
##
## ANTI-VACUITY. Without `IO_MON_BREAKAWAY_DAEMONS` the honest daemon's report
## counts for nothing (the connection is a loss), so the control grades
## `mcComplete` because the report is trusted, not because the connection went
## unseen. A falsifying mutation that makes the credential comparison of
## breakaway-report-authentication.md §4 always succeed (`identitiesEqual` in
## `io_mon/breakaway_auth`) turns the helper-daemon row red.
##
## ISOLATED: the CLI runs with `unmonitoredEnv()`, and the file is in
## `repro.nim`'s `isolatesMonitor` list, so no outer monitor turns the capture
## into a nested one.
##
## LINUX-ONLY: the forgery techniques and the fixtures are Linux's.
##
## NO MOCKS. A freshly compiled CLI, the real preload shim built from source,
## real C fixtures, real sockets, and every grade read back from the `.iomon`
## bytes the CLI wrote.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  fixtureDir = repoRoot / "tests" / "fixtures" / "breakaway_auth"

type
  Row = object
    completeness: MonitorCompleteness
    ipcLoss: bool       ## the connection to the daemon is reported as a loss
    decoy: bool         ## a forged report's decoy read was folded in
    served: bool        ## the daemon's input was folded in from a report
    v1Loss: bool        ## an event loss names a version 1 report file
    reports: int        ## version 1 report files in the directory after the run
    code: int           ## the monitored client's exit status

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc lossSummary(dep: MonitorDepFile): string =
  for r in dep.records:
    if r.kind == mrEventLoss:
      result.add "\n      loss: " & r.detail

suite "io-mon breakaway report authentication (live)":
  when defined(linux):
    # Short: a unix socket path has room for 107 bytes.
    let work = "/tmp" / ("iomon-bra-t-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let snoopBin = work / "io-mon"
    let cliBuild = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"),
      "--path:" & hooksSrc,
      "--nimcache:" & (work / "nimcache"),
      "--out:" & snoopBin,
      snoopSrc])
    checkpoint("nim c io_mon_snoop: " & cliBuild.output)
    require cliBuild.code == 0

    let shimLib = buildPrivateLinuxShim(repoRoot)
    require shimLib.len > 0

    let daemonBin = work / "daemon"
    let clientBin = work / "client"
    for (src, bin) in [(fixtureDir / "daemon.c", daemonBin),
                       (fixtureDir / "client.c", clientBin)]:
      let cc = run(getEnv("CC", "cc"), @[src, "-o", bin, "-ldl"])
      checkpoint("cc " & src & ": " & cc.output)
      require cc.code == 0

    let served = work / "served.h"
    writeFile(served, "#define SERVED_BY_THE_DAEMON 1\n")
    let reportDir = work / "reports"
    createDir(reportDir)
    let sock = work / "d.sock"
    let ready = work / "daemon.ready"

    # The daemon is a child of this test, which is not monitored: it is out of
    # every capture's tree.
    let daemon = startProcess(daemonBin, args = @[sock, ready],
      options = {poStdErrToStdOut, poParentStreams})
    var waited = 0
    while not (fileExists(ready) and readFile(ready).strip().len > 0) and
        waited < 200:
      sleep(25)
      inc waited
    require fileExists(ready)

    proc capture(tag, mode: string; interest = "";
                 trustDaemon = true; withReportDir = false): Row =
      for kind, p in walkDir(reportDir):
        if kind == pcFile: removeFile(p)
      let depfile = work / (tag & ".iomon")
      removeFile(depfile)
      var env = unmonitoredEnv()
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib
      if trustDaemon:
        env["IO_MON_BREAKAWAY_DAEMONS"] = sock
      else:
        env.del("IO_MON_BREAKAWAY_DAEMONS")
      if withReportDir:
        env["IO_MON_BREAKAWAY_REPORT_DIR"] = reportDir
      else:
        env.del("IO_MON_BREAKAWAY_REPORT_DIR")
      let interestFlag =
        if interest.len > 0: @["--interest", interest] else: @[]
      let cap = run(snoopBin, @["run"] & interestFlag &
        @["--depfile", depfile, "--", clientBin, mode, sock, served], env)
      result.code = cap.code
      checkpoint(tag & " capture output: " & cap.output)
      let dep = readMonitorDepFile(depfile)
      result.completeness = dep.completeness
      result.ipcLoss = dep.records.anyIt(it.kind == mrEventLoss and
        IpcPeerLossPrefix in it.detail and ("path=" & sock) in it.detail)
      result.decoy = dep.records.anyIt(it.path.endsWith(".decoy"))
      result.served = dep.records.anyIt(it.path == served and
        "breakaway-daemon-report" in it.detail)
      result.v1Loss = dep.records.anyIt(it.kind == mrEventLoss and
        it.detail.startsWith(V1BreakawayReportLossDetail))
      for kind, p in walkDir(reportDir):
        if kind == pcFile and p.endsWith(BreakawayReportExt): inc result.reports
      echo "  ", tag, ": completeness=", dep.completeness,
        " records=", dep.records.len, " reports=", result.reports,
        lossSummary(dep)

    test "FORGERY: a version 1 file written out of the shim's sight with a raw write(2) is refused":
      let row = capture("v1raw", "v1raw", withReportDir = true)
      check row.code == 0
      # Anti-vacuity: the forged file is there, named by no write record.
      check row.reports == 1
      check row.v1Loss
      check row.ipcLoss
      check not row.decoy
      check not row.served
      check row.completeness == mcIncomplete

    test "FORGERY: a detached helper naming itself as the daemon is refused":
      let row = capture("helper-self", "helper-self")
      check row.code == 0
      check row.ipcLoss
      check not row.decoy
      check row.completeness == mcIncomplete

    test "FORGERY: a detached helper naming the real daemon is refused":
      let row = capture("helper-daemon", "helper-daemon")
      check row.code == 0
      check row.ipcLoss
      check not row.decoy
      check row.completeness == mcIncomplete

    test "control: without IO_MON_BREAKAWAY_DAEMONS the honest report counts for nothing":
      let row = capture("untrusted", "honest", trustDaemon = false)
      check row.code == 0
      check row.ipcLoss
      check not row.served
      check row.completeness == mcIncomplete

    test "CONTROL: the trusted daemon's report exempts its connection at every interest":
      for interest in ["", "file-reads", "file-writes", "proc",
                       "file-reads,proc"]:
        let label = if interest.len == 0: "full" else: interest
        checkpoint("honest at " & label)
        let row = capture("honest-" & label.replace(",", "+"), "honest",
          interest)
        check row.code == 0
        check not row.ipcLoss
        check not row.decoy
        if interest.len == 0 or "file-reads" in interest:
          check row.served
        check row.completeness == mcComplete

    kill(daemon)
    discard daemon.waitForExit()
    daemon.close()
    removeDir(work)
  else:
    test "breakaway report authentication rows are Linux-only":
      check true
