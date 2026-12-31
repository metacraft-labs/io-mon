## Linux: an enclosing run accepts a nested capture only from a listed
## launcher in its own tree, and only for that launcher's own processes.
##
## A nested io-mon host writes settings of its own, so the processes it starts
## report a digest the enclosing launcher did not issue
## (docs/contributors/architecture.md, "Launcher settings"). The enclosing run
## accepts that digest only through an announcement (same file, "Nested
## launchers"): the host's executable is listed by content, it started with no
## preload but the shim, it announced its settings through the enclosing shim,
## and the exec that entered its tree carried the announcement. The merge then
## accepts the nested digest only for the announced process and its recorded
## descendants, reads the hand-off only from the host's own folder, and only
## when the announcing process itself descends from the enclosing root.
##
## Every refused case is graded incomplete and has a negative control that is
## complete WITH the nested read, so no case passes because the fixture is
## incomplete for another reason. The first suite runs real processes; the
## second drives `mergeFragments` with hand-made records, for the cases a real
## run cannot be made to produce on demand (a reused pid's start time, a
## folder another user could write).
##
## NO MOCKS in the first suite: the real shim, `runMonitored` and
## `startMonitor`, `sh` and `cat` as monitored programs.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strutils, tempfiles, unittest]
import ../../src/io_mon/[fs_snoop, monitor_settings, nested_capture, types,
  writer]
import ../helpers/[capture_control_fixtures, build_test_shim]

let sh = findExe("sh")
doAssert sh.len > 0

proc waitForFile(path: string; seconds = 60) =
  for _ in 0 ..< seconds * 20:
    if fileExists(path) and getFileSize(path) > 0:
      return
    sleep(50)
  doAssert false, "timed out waiting for " & path

proc innerWaitScript(work: string): seq[string] =
  ## The nested root: read the nested input, say which settings it got, and
  ## wait for `go`, so another process can act while the nested run is live.
  @[sh, "-c", "cat " & quoteShell(work / "inner-input") & " >/dev/null && " &
    "printf %s \"$REPRO_MONITOR_SETTINGS\" > " & quoteShell(work / "nested-path.tmp") &
    " && mv " & quoteShell(work / "nested-path.tmp") & " " &
    quoteShell(work / "nested-path") &
    " && while [ ! -e " & quoteShell(work / "go") & " ]; do sleep 0.05; done"]

proc innerRequest(work: string; command: seq[string]): FsSnoopRequest =
  FsSnoopRequest(command: command, depFilePath: work / "inner.iomon",
    streamMode: fsoNone)

# ---------------------------------------------------------------------------
# The program's own roles, run under the enclosing monitor.
if paramCount() >= 2:
  let mode = paramStr(1)
  let work = paramStr(2)
  case mode
  of "--host":
    # A nested host: one nested run that reads the nested input.
    let inner = runMonitored(innerRequest(work, @[sh, "-c",
      "cat " & quoteShell(work / "inner-input") & " >/dev/null"]))
    quit(inner.exitCode)
  of "--host-sibling":
    # A nested host that, while its nested run is live, starts a sibling of
    # the nested root. With `claim`, the sibling runs a reader under a byte
    # copy of the nested settings: the nested digest, outside the announced
    # process's tree.
    let claim = paramStr(3) == "claim"
    var handle = startMonitor(innerRequest(work, innerWaitScript(work)))
    waitForFile(work / "nested-path")
    let settings = if claim: "REPRO_MONITOR_SETTINGS=" &
      quoteShell(work / "copy") & " " else: ""
    let sibling = execCmd(
      (if claim: "cp \"$(cat " & quoteShell(work / "nested-path") & ")\" " &
        quoteShell(work / "copy") & " && " else: "") &
      settings & "cat " & quoteShell(work / "sibling-input") & " >/dev/null; " &
      "touch " & quoteShell(work / "go"))
    let inner = finishMonitor(move(handle))
    quit(if sibling == 0: inner.exitCode else: 7)
  of "--host-hold":
    # A nested host whose nested run stays live until `go` exists.
    var handle = startMonitor(innerRequest(work, innerWaitScript(work)))
    let inner = finishMonitor(move(handle))
    quit(inner.exitCode)
  of "--wait-root":
    # The enclosing root that lets another run's process join this run: it
    # writes this run's settings and route, then waits for `go`.
    discard readFile(work / "outer-input")
    writeFile(work / "a-env.tmp", "export REPRO_MONITOR_SETTINGS=" &
      quoteShell(getEnv("REPRO_MONITOR_SETTINGS")) &
      " REPRO_MONITOR_FRAGMENT_DIR=" &
      quoteShell(getEnv("REPRO_MONITOR_FRAGMENT_DIR")) &
      " REPRO_MONITOR_SESSION=" & quoteShell(getEnv("REPRO_MONITOR_SESSION")) &
      "\n")
    moveFile(work / "a-env.tmp", work / "a-env")
    waitForFile(work / "go", 120)
    quit(0)
  else:
    quit(9)

# ---------------------------------------------------------------------------
let shim = buildPrivateLinuxShim(captureRepoRoot)
putEnv("REPRO_MONITOR_SHIM_LIB", shim)

proc losses(dep: MonitorDepFile): seq[string] =
  dep.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail)

proc readsPath(dep: MonitorDepFile; path: string): bool =
  dep.records.anyIt(it.kind == mrFileRead and it.path == path)

proc freshWork(name: string): string =
  result = createTempDir("io-mon-nested-announce-" & name & "-", "")
  writeFile(result / "inner-input", "inner")
  writeFile(result / "outer-input", "outer")
  writeFile(result / "sibling-input", "sibling")

proc outerRun(work: string; command: seq[string];
              env: seq[(string, string)] = @[];
              launchers: seq[string] = @[]): MonitorResult =
  runMonitored(FsSnoopRequest(command: command, depFilePath: work / "outer.iomon",
    streamMode: fsoNone, env: env, nestedLaunchers: launchers))

template completeWithNestedRead(res: MonitorResult; work: string) =
  checkpoint("losses: " & $res.depFile.losses)
  check res.exitCode == 0
  check res.depFile.losses.len == 0
  check res.completeness == mcComplete
  check res.depFile.readsPath(work / "inner-input")

template incompleteBecause(res: MonitorResult; fragment: string) =
  checkpoint("losses: " & $res.depFile.losses)
  check res.completeness == mcIncomplete
  check res.depFile.losses.anyIt(fragment in it)

suite "a nested capture is accepted only from a listed launcher in this run's tree":
  test "control: this program, the run's own launcher, as a nested host is complete with the nested read":
    let work = freshWork("control")
    let res = outerRun(work, @[getAppFilename(), "--host", work])
    completeWithNestedRead(res, work)

  test "a nested host the run does not list is refused":
    # A copy with one more byte: the same program, other content.
    let work = freshWork("unlisted")
    let copy = work / "other-host"
    copyFileWithPermissions(getAppFilename(), copy)
    let f = open(copy, fmAppend)
    f.write('\0')
    f.close()
    let res = outerRun(work, @[copy, "--host", work])
    incompleteBecause(res, "this executable is not a listed nested launcher")
    check not res.depFile.readsPath(work / "inner-input")

  test "control: the same copy, listed by the run, is complete with the nested read":
    let work = freshWork("listed-copy")
    let copy = work / "other-host"
    copyFileWithPermissions(getAppFilename(), copy)
    let f = open(copy, fmAppend)
    f.write('\0')
    f.close()
    let res = outerRun(work, @[copy, "--host", work], launchers = @[copy])
    completeWithNestedRead(res, work)

  test "a staged byte-for-byte copy of the launcher is complete with the nested read":
    let work = freshWork("staged")
    let copy = work / "staged-host"
    copyFileWithPermissions(getAppFilename(), copy)
    let res = outerRun(work, @[copy, "--host", work])
    completeWithNestedRead(res, work)

  test "a nested host started with another preload beside the shim is refused":
    let work = freshWork("preload")
    writeFile(work / "noop.c", "void io_mon_test_noop(void) {}\n")
    let built = execCmdEx(quoteShellCommand([findExe("gcc"), "-shared",
      "-fPIC", work / "noop.c", "-o", work / "libnoop.so"]))
    doAssert built.exitCode == 0, built.output
    let res = outerRun(work, @[getAppFilename(), "--host", work],
      env = @[("LD_PRELOAD", work / "libnoop.so")])
    incompleteBecause(res,
      "this process started with a preload other than this shim")

  for changed in [false, true]:
    test (if changed: "a nested host started with a library path the program chose is refused"
          else: "control: the library path the launcher gave the tree is accepted"):
      let work = freshWork(if changed: "libpath" else: "libpath-control")
      let given = work / "given-libs"
      createDir(given)
      let host = quoteShell(getAppFilename()) & " --host " & quoteShell(work)
      let res = outerRun(work, @[sh, "-c",
        if changed: "LD_LIBRARY_PATH=" & quoteShell(work / "chosen-libs") &
          " exec " & host
        else: "exec " & host],
        env = @[("LD_LIBRARY_PATH", given)])
      if changed:
        incompleteBecause(res,
          "an LD_LIBRARY_PATH the launcher did not give the tree")
      else:
        completeWithNestedRead(res, work)

  for claim in [false, true]:
    test (if claim: "a byte copy of the nested settings outside the announced process's tree is a loss"
          else: "control: a sibling of the nested root with its own settings is complete"):
      let work = freshWork(if claim: "copy" else: "copy-control")
      let res = outerRun(work, @[getAppFilename(), "--host-sibling", work,
        if claim: "claim" else: "plain"])
      if claim:
        incompleteBecause(res, "capture settings the launcher did not issue")
      else:
        completeWithNestedRead(res, work)
        check res.depFile.readsPath(work / "sibling-input")

  for claim in [false, true]:
    test (if claim: "a child of run B that claims run A's nested settings leaves run A incomplete"
          else: "control: run B beside run A without a claim leaves run A complete"):
      # Two runs of this user with the same settings. Run A's tree holds a
      # nested capture that stays live until `go`; run B's child points at
      # A's nested settings file (with `claim`) and reads a file.
      let work = freshWork(if claim: "two-runs" else: "two-runs-control")
      writeFile(work / "b-input", "b")
      var a = startMonitor(FsSnoopRequest(
        command: @[getAppFilename(), "--host-hold", work],
        depFilePath: work / "outer.iomon", streamMode: fsoNone))
      waitForFile(work / "nested-path")
      # A's nested root waits for `go`, so run B's child runs while A's
      # nested run is live.
      let claimEnv = if claim: "REPRO_MONITOR_SETTINGS=\"$(cat " &
        quoteShell(work / "nested-path") & ")\" " else: ""
      let b = runMonitored(FsSnoopRequest(command: @[sh, "-c",
        claimEnv & "cat " & quoteShell(work / "b-input") & " >/dev/null"],
        depFilePath: work / "b.iomon", streamMode: fsoNone))
      checkpoint("run B: exit " & $b.exitCode & " " & $b.completeness)
      check b.exitCode == 0
      writeFile(work / "go", "")
      let res = finishMonitor(move(a))
      if claim:
        incompleteBecause(res, "capture settings the launcher did not issue")
      else:
        completeWithNestedRead(res, work)

  for stranger in [false, true]:
    test (if stranger: "a listed launcher from another run that announces for this run is refused"
          else: "control: the same launcher inside this run's tree is complete"):
      let work = freshWork(if stranger: "stranger" else: "stranger-control")
      if not stranger:
        let res = outerRun(work, @[getAppFilename(), "--host", work])
        completeWithNestedRead(res, work)
      else:
        # Run A's root waits; run B starts this program as a nested host
        # with A's settings and route, so its shim reports into run A and
        # announces there. It is not a descendant of A's root.
        var a = startMonitor(FsSnoopRequest(
          command: @[getAppFilename(), "--wait-root", work],
          depFilePath: work / "outer.iomon", streamMode: fsoNone))
        waitForFile(work / "a-env")
        let b = runMonitored(FsSnoopRequest(command: @[sh, "-c",
          ". " & quoteShell(work / "a-env") & " && " &
          quoteShell(getAppFilename()) & " --host " & quoteShell(work) &
          "; touch " & quoteShell(work / "go")],
          depFilePath: work / "b.iomon", streamMode: fsoNone))
        discard b
        let res = finishMonitor(move(a))
        incompleteBecause(res, "which is not a recorded descendant of this run's root")

# ---------------------------------------------------------------------------
# The merge's rules on hand-made records.
const
  Own = "a".repeat(64)
  Nested = "b".repeat(64)
  NestedRun = "nested-run-1"
  RootPid = 100'u64
  LauncherPid = 101'u64
  AnnouncerPid = 102'u64
  AnnouncerStart = 555'u64

proc start(pid, parent: uint64; digest: string): MonitorRecord =
  MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart,
    osPid: pid, parentOsPid: parent,
    detail: "linux-preload-hooks settings=" & digest)

proc announce(pid, parent: uint64; digest = Nested; run = NestedRun;
              startTicks = AnnouncerStart): MonitorRecord =
  MonitorRecord(kind: mrProcessExec, observationKind: moExecute, osPid: pid,
    parentOsPid: parent, path: "/bin/sh",
    detail: "announce=" & digest & " announce-run=" & run &
      " announce-start=" & $startTicks)

proc read(pid, parent: uint64; path: string): MonitorRecord =
  MonitorRecord(kind: mrFileRead, observationKind: moFileRead, osPid: pid,
    parentOsPid: parent, path: path)

type Scenario = object
  outer: seq[MonitorRecord]      ## the enclosing run's own records
  inner: seq[MonitorRecord]      ## the nested run's, handed off
  rootPid, rootStart: uint64     ## names the hand-off file
  folderMode: int
  handOffRun: string             ## the run the nested host stamps
  noFolder: bool                 ## the hand-off folder is gone

proc baseScenario(): Scenario =
  Scenario(
    outer: @[start(RootPid, 1, Own), start(LauncherPid, RootPid, Own),
      start(AnnouncerPid, LauncherPid, Own),
      announce(AnnouncerPid, LauncherPid)],
    inner: @[start(AnnouncerPid, LauncherPid, Nested),
      start(103, AnnouncerPid, Nested), read(103, AnnouncerPid, "/nested-input")],
    rootPid: AnnouncerPid, rootStart: AnnouncerStart, folderMode: 0o700,
    handOffRun: "outer-run")

proc merged(s: Scenario): MonitorDepFile =
  let dir = createTempDir("io-mon-nested-merge-", "")
  var capture = startNestedCapture(dir, s.handOffRun, NestedRun)
  setNestedRoot(capture, s.rootPid, s.rootStart)
  finishNestedCapture(capture, s.inner)
  let folder = dir / ("nested-" & NestedRun & ".d")
  discard chmod(cstring(folder), Mode(s.folderMode))
  if s.noFolder:
    removeDir(folder)
  result = mergeFragments(dir, dir / "out.iomon", expectedRootPid = RootPid,
    currentRunId = "outer-run", setRecords = s.outer,
    expectedSettingsDigest = Own)
  removeDir(dir)

suite "the merge accepts a nested digest only along the announced tree":
  test "control: an announced hand-off is complete with the nested read":
    let dep = merged(baseScenario())
    checkpoint($dep.losses)
    check dep.losses.len == 0
    check dep.completeness == mcComplete
    check dep.readsPath("/nested-input")

  test "a hand-off named for another start time of the announced pid is a loss":
    var s = baseScenario()
    s.rootStart = AnnouncerStart + 1
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("which is not the announced process's" in it)
    check not dep.readsPath("/nested-input")

  test "an announcement by a process whose parents leave the run is a loss":
    var s = baseScenario()
    s.outer.delete(1)            # the launcher's own start: its parent is unknown
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("not a recorded descendant of this run's root" in it)
    check not dep.readsPath("/nested-input")

  test "a nested process whose parents leave the announced tree is a loss":
    var s = baseScenario()
    s.inner.add start(104, 999, Nested)
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("capture settings the launcher did not issue: 1 " in it)

  test "a hand-off folder others can write is a loss":
    var s = baseScenario()
    s.folderMode = 0o755
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("is not a private folder of this user" in it)
    check not dep.readsPath("/nested-input")

  test "a hand-off nobody announced is a loss":
    var s = baseScenario()
    s.outer.setLen(3)            # no announcing exec
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("has no announcement from this run's tree" in it)
    check not dep.readsPath("/nested-input")

  test "an announced nested run that left no hand-off folder is a loss":
    var s = baseScenario()
    s.noFolder = true
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("left no hand-off folder" in it)

  test "a hand-off stamped for another enclosing run is a loss":
    var s = baseScenario()
    s.handOffRun = "another-run"
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("stamped for another run" in it)
    check not dep.readsPath("/nested-input")

  test "two different announcements of one nested run are a loss":
    var s = baseScenario()
    s.outer.add announce(AnnouncerPid, LauncherPid, digest = "c".repeat(64))
    let dep = merged(s)
    checkpoint($dep.losses)
    check dep.completeness == mcIncomplete
    check dep.losses.anyIt("two different announcements" in it)
