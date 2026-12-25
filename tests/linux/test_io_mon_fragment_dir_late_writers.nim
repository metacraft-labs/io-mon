## Deleting a run's scratch while its tree still writes there must not
## replace the command's result.
##
## THE DEFECT THIS PINS: a descendant that outlives the root and keeps starting
## monitored processes keeps adding files to the run's fragment directory:
## every such process writes its tree-ledger entry
## (`repro-tree-<pid>-<n>.iomon-tree`, `io_mon/tree_ledger`) there. The
## descendant guard grades that tree incomplete, and then the host releases the
## capture and deletes the directory. On Linux and macOS that was a plain
## recursive `removeDir`: an entry created after the walk emptied the
## directory made the final `rmdir` fail with ENOTEMPTY. The OSError escaped
## `finishMonitor`, so `io-mon run`, and any host that embeds it, ended with
## "error: Directory not empty" and the directory's path instead of the
## command's status, and left the directory behind. A dev-env activation failed
## that way on loaded hosts and passed when retried.
##
## HOW THE RACE IS FORCED. `rmdir_barrier` (tests/helpers/rmdir_barrier.c)
## runs the host with every directory removal held in the kernel (a seccomp
## user notification) until it has acted: when the target directory exists and
## is empty at that stop, which is the moment a recursive delete has emptied it
## and is about to remove it, it writes a ledger-named file there, and only
## then lets the `rmdir` run. So the late entry is always there when the kernel
## checks the directory: no timing, no retry loop in the test. The barrier
## reports how often it acted, and each case requires that it acted, so no
## case can pass without the race having happened.
##
## WHAT THIS TEST GRADES:
##  * once: one late entry at the fragment directory's removal. `io-mon run`
##    exits with the command's own status (7), prints no `error:` line, no
##    warning and no MONITOR DEFECT, and the directory is gone;
##  * always: an entry at every removal, so the directory never empties. The
##    run still exits 7 with no `error:` line; the host warns naming that
##    directory and, the command's capture being graded complete, reports the
##    late files as a MONITOR DEFECT. The leftover belongs to a host that has
##    exited, and the scratch reclaimer takes it;
##  * deny: the removal fails for another reason (EACCES). The run still exits
##    7 and warns, and claims no defect: only a directory still being written
##    says anything about the grade;
##  * `removeLocalTempDir` itself, on a directory given one late entry, raises
##    nothing and deletes it.
## Before the fix every case fails: the host exits 1 with "Directory not empty"
## (or "Permission denied"), and the direct call raises.
##
## Linux 5.5 or later (SECCOMP_USER_NOTIF_FLAG_CONTINUE), x86-64 or AArch64,
## not as root (the deny case relies on a directory mode). A kernel that refuses
## the filter fails this test rather than skipping it.
##
## The barrier acts at every directory removal that finds a target empty. The
## only such removal in these runs is the release's: the run's TMPDIR is fresh,
## so the scratch reclaimer finds nothing to remove, and the monitored program
## removes no directory.
##
## Mocks: none. Real processes, the real CLI and shim, a real file system; the
## barrier only delays the host's own system calls.
import foreign_preload_isolation

import std/[os, osproc, posix, strtabs, strutils, tempfiles, unittest]

import io_mon
import io_mon/scratch_reclaim
import build_test_cli
import build_test_shim
import fixture_cleanup

# The host cases monitor this program, which exits 7: it runs on the C runtime
# the launcher runs on, which the launcher always lists, so its capture is
# graded complete wherever this test runs (a host shell's runtime is not listed
# in a user namespace that does not map root).
if paramCount() == 1 and paramStr(1) == "--exit-7":
  quit(7)
# The direct case runs this program again, under the barrier, to delete one
# directory: exit 0 when it is gone, 3 when the call raised, 4 when it is left.
if paramCount() == 2 and paramStr(1) == "--remove":
  try:
    removeLocalTempDir(paramStr(2))
  except CatchableError:
    quit(3)
  quit(if dirExists(paramStr(2)): 4 else: 0)

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

type BarrierRun = object
  code: int
  output: string
  injected, denied: int

proc reportField(report, name: string): int =
  ## One `name=N` field of the barrier's report; -1 when absent.
  result = -1
  if fileExists(report):
    for field in readFile(report).strip().splitWhitespace():
      if field.startsWith(name & "="):
        return parseInt(field[name.len + 1 .. ^1])

proc fragmentDirs(tmp: string): seq[string] =
  for kind, path in walkDir(tmp):
    if kind == pcDir and
        path.extractFilename.startsWith("repro-fs-snoop-fragments-"):
      result.add path

suite "deleting a run's scratch while its tree still writes there":
  let work = createTempDir("io-mon-late-writers-", "")
  defer: removeFixtureTree(work)

  let barrier = work / "rmdir_barrier"
  let built = execCmdEx(quoteShellCommand(@[getEnv("CC", "cc"), "-O1",
    "-Wall", "-o", barrier, repoRoot / "tests" / "helpers" /
    "rmdir_barrier.c"]))
  doAssert built.exitCode == 0, "rmdir_barrier did not build:\n" & built.output
  let cli = buildTestCli(repoRoot)
  let shimLib = buildPrivateLinuxShim(repoRoot)

  proc underBarrier(mode, label, target: string; command: seq[string];
                    env: StringTableRef): BarrierRun =
    ## Run `command` under the barrier. Its output goes to a file, through no
    ## pipe this test holds.
    let report = work / (label & ".report")
    let outFile = work / (label & ".out")
    let p = startProcess("/bin/sh", env = env, args = @["-c",
      "exec \"$@\" > " & quoteShell(outFile) & " 2>&1 < /dev/null", "run",
      barrier, mode, report, target, "--"] & command,
      options = {poParentStreams})
    result.code = p.waitForExit()
    p.close()
    result.output = if fileExists(outFile): readFile(outFile) else: ""
    result.injected = reportField(report, "injected")
    result.denied = reportField(report, "denied")
    checkpoint(label & ": exit " & $result.code & ", injected " &
      $result.injected & ", denied " & $result.denied & ":\n" & result.output)
    # 71: the kernel refused the filter; that is a failure here, not a skip.
    doAssert result.code != 71, "seccomp user notification unavailable:\n" &
      result.output

  proc hostRun(mode, label: string): tuple[run: BarrierRun; tmp: string] =
    ## `io-mon run -- <this program> --exit-7` in a private TMPDIR, its
    ## fragment directory held at the barrier.
    let tmp = work / ("tmp-" & label)
    createDir(tmp)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      env[k] = v
    env.del("LD_PRELOAD")
    env["TMPDIR"] = tmp
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    try:
      let run = underBarrier(mode, label, tmp / "repro-fs-snoop-fragments-*",
        @[cli, "run", "--depfile", work / (label & ".iomon"), "--",
          getAppFilename(), "--exit-7"], env)
      result = (run, tmp)
    finally:
      # `deny` makes the TMPDIR read-only. Give it back however this ends,
      # or the suite could not delete its work tree.
      setFilePermissions(tmp, {fpUserRead, fpUserWrite, fpUserExec})

  test "one late ledger entry at the fragment directory's removal does not " &
      "fail io-mon run":
    let (run, tmp) = hostRun("once", "once")
    check run.injected == 1
    check run.code == 7
    check "io-mon: error:" notin run.output
    check "could not remove temporary directory" notin run.output
    check "MONITOR DEFECT" notin run.output
    check fragmentDirs(tmp).len == 0

  test "a fragment directory that never empties is left to the reclaimer, " &
      "and a complete grade is reported as a defect":
    let (run, tmp) = hostRun("always", "always")
    # More than one entry: the host tried again after the first.
    check run.injected >= 2
    check run.code == 7
    check "io-mon: error:" notin run.output
    var warned = false
    for line in run.output.splitLines():
      if "could not remove temporary directory" in line:
        warned = true
        check (tmp / "repro-fs-snoop-fragments-") in line
    check warned
    check "MONITOR DEFECT" in run.output
    let depfile = work / "always.iomon"
    check fileExists(depfile)
    if fileExists(depfile):
      # The defect claim rests on this grade; see the `--exit-7` note above.
      check readMonitorDepFile(depfile).completeness == mcComplete
    check fragmentDirs(tmp).len == 1
    # Its host has exited, so the reclaimer takes what it left.
    discard reclaimStaleScratchDirs(tmp)
    check fragmentDirs(tmp).len == 0

  test "a removal refused for another reason warns and claims no defect":
    let (run, tmp) = hostRun("deny", "deny")
    # As root the read-only TMPDIR would not stop the removal: run this test
    # unprivileged.
    check getuid() != 0
    check run.denied == 1
    check run.code == 7
    check "io-mon: error:" notin run.output
    check "could not remove temporary directory" in run.output
    check "MONITOR DEFECT" notin run.output
    discard reclaimStaleScratchDirs(tmp)
    check fragmentDirs(tmp).len == 0

  test "removeLocalTempDir deletes a directory given a late entry, raising " &
      "nothing":
    let dir = work / "direct"
    createDir(dir)
    for i in 1 .. 20:
      writeFile(dir / ("repro-tree-" & $i & "-1.iomon-tree"), "")
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      env[k] = v
    let run = underBarrier("once", "direct", dir,
      @[getAppFilename(), "--remove", dir], env)
    check run.injected == 1
    check run.code == 0
    check not dirExists(dir)
