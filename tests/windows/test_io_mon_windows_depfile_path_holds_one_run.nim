## Windows, live: a depfile path holds one run's depfile or nothing.
##
## docs/usage.md ("`io-mon run`"): `run` removes any file at the `--depfile`
## path before it starts the command, and renames this run's depfile onto the
## path once it is whole.
##
## Three runs use one path: the first and the second succeed with different
## root processes, and the depfile then names the second run's root and not the
## first's; the third names a shim that does not exist, cannot start, and
## leaves nothing at the path. The library half of the rule is graded by
## `tests/portable/test_io_mon_depfile_publication_everywhere.nim`; the Linux
## counterpart is `tests/linux/test_io_mon_depfile_path_holds_one_run.nim`.
##
## NO MOCKS: the real command line, the real injected shim and the real merge.

when not defined(windows):
  {.error: "windows-only test".}

import std/[os, strutils, tempfiles, unittest]

import io_mon
import io_mon/cli

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  BuiltShim = repoRoot / "build" / "lib" / "librepro_monitor_shim.dll"
  ChildArg = "--io-mon-depfile-child"

if paramCount() == 2 and paramStr(1) == ChildArg:
  writeFile(paramStr(2), $getCurrentProcessId())
  quit(0)

proc entries(dir: string): seq[string] =
  for _, path in walkDir(dir):
    result.add path.extractFilename

suite "io-mon Windows depfile publication":
  test "each run's depfile replaces the last, and a failed start leaves none":
    require fileExists(BuiltShim)
    let work = createTempDir("io-mon-depfile-windows-", "")
    let evidence = work / "evidence"
    createDir(evidence)
    defer: removeDir(work)
    let depfile = evidence / "step.iomon"
    putEnv("REPRO_MONITOR_SHIM_LIB", BuiltShim)

    proc run(pidFile: string): int =
      runFsSnoopCli("io-mon", @["run", "--depfile", depfile, "--",
        getAppFilename(), ChildArg, pidFile])

    proc startsOf(pid: uint64): int =
      for r in readMonitorDepFile(depfile).records:
        if r.kind == mrProcessStart and r.osPid == pid: inc result

    check run(work / "first.pid") == 0
    let first = parseBiggestUInt(readFile(work / "first.pid"))
    check startsOf(first) == 1
    check readMonitorDepFile(depfile).completeness == mcComplete

    check run(work / "second.pid") == 0
    let second = parseBiggestUInt(readFile(work / "second.pid"))
    check startsOf(second) == 1
    # Windows may give the second root the first one's number.
    if first != second:
      check startsOf(first) == 0
    check readMonitorDepFile(depfile).completeness == mcComplete
    check entries(evidence) == @["step.iomon"]

    putEnv("REPRO_MONITOR_SHIM_LIB", work / "no-such-shim.dll")
    defer: putEnv("REPRO_MONITOR_SHIM_LIB", BuiltShim)
    check run(work / "third.pid") != 0
    check not fileExists(work / "third.pid")
    check not fileExists(depfile)
    check entries(evidence).len == 0
