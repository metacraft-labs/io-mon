## The live rows of breakaway report authentication, shared by the Linux and
## the macOS test (`tests/linux/test_io_mon_breakaway_report_authentication.nim`,
## `tests/macos/test_io_mon_macos_breakaway_report_authentication.nim`), which
## say what each row pins. One body for both, so the two platforms are held to
## the same rows: only the shim and the compiler flags differ.
##
## Each row runs a freshly built CLI over the monitored client fixture
## (`tests/fixtures/breakaway_auth/client.c`) with a daemon fixture started by
## the test, outside every capture, and grades the `.iomon` the CLI wrote.
## The daemon is killed in a `finally`, so a failing row leaves none behind.

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import io_mon/breakaway_socket
import unmonitored_env
# The suite is a template, so the modules its body calls into must be visible
# where it is instantiated.
export os, osproc, sequtils, streams, strtabs, strutils, unittest, io_mon,
  breakaway_socket, unmonitored_env

type
  BreakawayRow* = object
    completeness*: MonitorCompleteness
    ipcLoss*: bool       ## the connection to the daemon's endpoint is a loss
    decoy*: bool         ## a forged report's decoy read was folded in
    served*: bool        ## the daemon's input was folded in from a report
    v1Loss*: bool        ## an event loss names a version 1 report file
    reports*: int        ## version 1 report files in the directory after the run
    code*: int           ## the monitored client's exit status

proc runCmd*(cmd: string; args: seq[string]; env: StringTableRef = nil):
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

proc startFixtureDaemon*(daemonBin, sock, ready: string): (Process, int) =
  ## Start the daemon fixture on `sock` and wait for it to listen. Returns the
  ## process and its pid (what the ready file says).
  removeFile(ready)
  let p = startProcess(daemonBin, args = @[sock, ready],
    options = {poStdErrToStdOut, poParentStreams})
  var waited = 0
  while not (fileExists(ready) and readFile(ready).strip().len > 0) and
      waited < 400:
    sleep(25)
    inc waited
  doAssert fileExists(ready), "the daemon fixture did not become ready"
  (p, parseInt(readFile(ready).strip()))

proc stopFixtureDaemon*(p: Process) =
  try:
    kill(p)
    discard p.waitForExit()
    p.close()
  except CatchableError:
    discard

template breakawayAuthLiveSuite*(repoRoot, shimLib, muteShimLib: string;
                                 ccFlags: seq[string]) =
  ## `muteShimLib`: the same shim built with the test-only define
  ## `-d:ioMonShimMuteTest`, used only by the v1raw row, whose client mutes
  ## its thread through `repro_test_shim_mute_current_thread` to write the
  ## forged file out of the capture's sight. A shipped shim exports no such
  ## switch (`test_io_mon_program_cannot_disable_recording`).
  # Short: a unix socket path has room for 103 bytes on macOS.
  let work = "/tmp" / ("iomon-bra-t-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let fixtureDir = repoRoot / "tests" / "fixtures" / "breakaway_auth"

  let snoopBin = work / "io-mon"
  let cliBuild = runCmd("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"),
    "--path:" & (repoRoot.parentDir() / "nim-stackable-hooks" / "src"),
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin,
    repoRoot / "cmd" / "io_mon_snoop.nim"])
  checkpoint("nim c io_mon_snoop: " & cliBuild.output)
  require cliBuild.code == 0
  require shimLib.len > 0
  require muteShimLib.len > 0

  let daemonBin = work / "daemon"
  let clientBin = work / "client"
  for (src, bin) in [(fixtureDir / "daemon.c", daemonBin),
                     (fixtureDir / "client.c", clientBin)]:
    let cc = runCmd(getEnv("CC", "cc"), @[src, "-o", bin] & ccFlags)
    checkpoint("cc " & src & ": " & cc.output)
    require cc.code == 0

  let served = work / "served.h"
  writeFile(served, "#define SERVED_BY_THE_DAEMON 1\n")
  let reportDir = work / "reports"
  createDir(reportDir)
  let sock = work / "d.sock"

  # The daemon is a child of this test, which is not monitored: it is out of
  # every capture's tree.
  let (daemon, daemonPid) = startFixtureDaemon(daemonBin, sock,
    work / "daemon.ready")
  # Pinned to the pid and, where this test can read it the way a launcher
  # would (Linux: field 22 of /proc/<pid>/stat), the start time.
  let daemonStart = startTimeOf(uint64(daemonPid))
  let pinned =
    if daemonStart != 0: sock & "@" & $daemonPid & "+" & $daemonStart
    else: sock & "@" & $daemonPid
  try:
    proc capture(tag, mode: string; daemons: string; interest = "";
                 withReportDir = false; dial = sock): BreakawayRow =
      for kind, p in walkDir(reportDir):
        if kind == pcFile: removeFile(p)
      let depfile = work / (tag & ".iomon")
      removeFile(depfile)
      var env = unmonitoredEnv()
      env["REPRO_MONITOR_SHIM_LIB"] =
        if mode == "v1raw": muteShimLib else: shimLib
      if daemons.len > 0:
        env["IO_MON_BREAKAWAY_DAEMONS"] = daemons
      else:
        env.del("IO_MON_BREAKAWAY_DAEMONS")
      if withReportDir:
        env["IO_MON_BREAKAWAY_REPORT_DIR"] = reportDir
      else:
        env.del("IO_MON_BREAKAWAY_REPORT_DIR")
      let interestFlag =
        if interest.len > 0: @["--interest", interest] else: @[]
      let cap = runCmd(snoopBin, @["run"] & interestFlag &
        @["--depfile", depfile, "--", clientBin, mode, dial, served], env)
      result.code = cap.code
      checkpoint(tag & " capture output: " & cap.output)
      let dep = readMonitorDepFile(depfile)
      result.completeness = dep.completeness
      result.ipcLoss = dep.records.anyIt(it.kind == mrEventLoss and
        IpcPeerLossPrefix in it.detail and ("path=" & dial) in it.detail)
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
      let row = capture("v1raw", "v1raw", pinned, withReportDir = true)
      check row.code == 0
      # Anti-vacuity: the forged file is there, named by no write record.
      check row.reports == 1
      check row.v1Loss
      check row.ipcLoss
      check not row.decoy
      check not row.served
      check row.completeness == mcIncomplete

    # The helper's own connection to the report socket is itself a loss, so
    # these rows are `mcIncomplete` whatever happens to the report. What only
    # the authentication decides is whether the forged report's decoy read is
    # folded in, which is why `not row.decoy` is the check that the falsifying
    # mutation of `identitiesEqual` turns red.
    test "FORGERY: a detached helper naming itself as the daemon is refused":
      let row = capture("helper-self", "helper-self", pinned)
      check row.code == 0
      check row.ipcLoss
      check not row.decoy
      check row.completeness == mcIncomplete

    test "FORGERY: a detached helper naming the real daemon is refused":
      let row = capture("helper-daemon", "helper-daemon", pinned)
      check row.code == 0
      check row.ipcLoss
      check not row.decoy
      check row.completeness == mcIncomplete

    test "control: without IO_MON_BREAKAWAY_DAEMONS the honest report counts for nothing":
      let row = capture("untrusted", "honest", "")
      check row.code == 0
      check row.ipcLoss
      check not row.served
      check row.completeness == mcIncomplete

    test "an unpinned endpoint whose listener runs as the host's uid is not trusted":
      # The daemon is the real one and reports honestly; without a pin a
      # same-uid listener could be anyone's, so its report counts for nothing.
      let row = capture("unpinned", "honest", sock)
      check row.code == 0
      check row.ipcLoss
      check not row.served
      check row.completeness == mcIncomplete

    test "an endpoint taken over before the run is not trusted, pinned or not":
      # The original daemon listens on `r.sock`; another process then unlinks
      # the path and listens there itself, as a helper left by an earlier
      # build step could. The client talks to the impostor, which reports.
      let rsock = work / "r.sock"
      let (original, originalPid) = startFixtureDaemon(daemonBin, rsock,
        work / "original.ready")
      let (impostor, impostorPid) = startFixtureDaemon(daemonBin, rsock,
        work / "impostor.ready")
      try:
        check originalPid != impostorPid
        let unpinnedRow = capture("rebound-unpinned", "honest", rsock,
          dial = rsock)
        check unpinnedRow.code == 0
        check unpinnedRow.ipcLoss
        check not unpinnedRow.served
        check unpinnedRow.completeness == mcIncomplete
        let pinnedRow = capture("rebound-pinned", "honest",
          rsock & "@" & $originalPid, dial = rsock)
        check pinnedRow.code == 0
        check pinnedRow.ipcLoss
        check not pinnedRow.served
        check pinnedRow.completeness == mcIncomplete
      finally:
        stopFixtureDaemon(impostor)
        stopFixtureDaemon(original)

    when defined(linux):
      test "a pin whose start time is not the listener's is not trusted":
        # What a pid-only pin cannot tell: the daemon died and its pid went
        # to another process. Simulated with the right pid, a wrong start.
        check daemonStart != 0
        let row = capture("wrong-start", "honest",
          sock & "@" & $daemonPid & "+" & $(daemonStart + 1))
        check row.code == 0
        check row.ipcLoss
        check not row.served
        check row.completeness == mcIncomplete

    test "a reused or replaced descriptor never hands out a stale nonce":
      # The shim forgets a descriptor's nonce at close(2) and when dup2(2)
      # replaces it (on Linux it also answers only while the descriptor still
      # names the socket the nonce was drawn for).
      let row = capture("reuse", "reuse", pinned)
      check row.code == 0

    test "CONTROL: the pinned daemon's report exempts its connection at every interest":
      for interest in ["", "file-reads", "file-writes", "proc",
                       "file-reads,proc"]:
        let label = if interest.len == 0: "full" else: interest
        checkpoint("honest at " & label)
        let row = capture("honest-" & label.replace(",", "+"), "honest",
          pinned, interest)
        check row.code == 0
        check not row.ipcLoss
        check not row.decoy
        if interest.len == 0 or "file-reads" in interest:
          check row.served
        check row.completeness == mcComplete
  finally:
    stopFixtureDaemon(daemon)
    removeDir(work)
