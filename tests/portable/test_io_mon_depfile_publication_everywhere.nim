## A depfile path holds this run's depfile or nothing: the half of the rule
## that needs no monitored process, on every platform.
##
## docs/usage.md ("`io-mon run`"): `run` removes any file at the `--depfile`
## path once its arguments are accepted; the merge writes a temporary file in
## the same directory and renames it onto the path when it is whole.
##
## The writer creates its temporary file, replaces the earlier depfile and
## clears the path through different system calls on Windows and on POSIX.
## `tests/posix/test_io_mon_depfile_publication_is_atomic.nim` makes the kernel
## refuse a write part way, and `test_io_mon_depfile_temporary_is_exclusive.nim`
## plants links; neither exists on Windows. This file grades what holds on both.
##
## The refused publication is real on each: a directory at the path. On Windows
## an earlier depfile that a reader holds open refuses the rename as well; on
## POSIX the rename goes through and that reader keeps the earlier file. A
## writer that opened the path itself would fail that case on both.
##
## NO MOCKS: the real writer and the real command line over real files.

import foreign_preload_isolation

import std/[algorithm, os, strutils, tempfiles, unittest]

import io_mon
import io_mon/cli
import io_mon/encode

const NeverReachedArg = "--io-mon-depfile-never-reached"

# The command of the run that must not start. Should it start after all, it
# ends here instead of running this suite inside itself.
if paramCount() == 1 and paramStr(1) == NeverReachedArg:
  quit(0)

proc records(first, count: int): seq[MonitorRecord] =
  for i in 0 ..< count:
    result.add MonitorRecord(kind: mrProcessStart,
      observationKind: moProcessStart, osPid: uint64(first + i))

proc entries(dir: string): seq[string] =
  for _, path in walkDir(dir):
    result.add path.extractFilename
  result.sort()

suite "a depfile path holds one run's depfile or nothing, on every platform":
  var work, depfile: string

  setup:
    work = createTempDir("io-mon-depfile-everywhere-", "")
    depfile = work / "step.iomon"

  teardown:
    removeDir(work)

  test "a publish replaces a longer earlier depfile and leaves nothing else":
    writeCanonical(depfile, records(1000, 400))
    let earlier = getFileSize(depfile)
    writeCanonical(depfile, records(5000, 3))
    check getFileSize(depfile) < earlier
    let now = readMonitorDepFile(depfile)
    check now.records.len == 3
    for r in now.records:
      check r.osPid >= 5000'u64
    check entries(work) == @["step.iomon"]

  test "a temporary name that is taken is skipped, never written through":
    let probe = depFilePartialPath(depfile)
    let dash = probe.rfind('-')
    let next = parseInt(probe[dash + 1 .. ^1]) + 1
    for n in next ..< next + 5:
      writeFile(probe[0 ..< dash] & "-" & $n, "left by a killed writer")
    let before = entries(work)
    writeCanonical(depfile, records(1000, 50))
    for n in next ..< next + 5:
      check readFile(probe[0 ..< dash] & "-" & $n) == "left by a killed writer"
    check readMonitorDepFile(depfile).records.len == 50
    check entries(work) == (before & @["step.iomon"]).sorted()

  test "a refused publication leaves what was there and no temporary file":
    createDir(depfile)
    writeFile(depfile / "kept", "kept")
    expect CatchableError:
      writeCanonical(depfile, records(1000, 5))
    check readFile(depfile / "kept") == "kept"
    check entries(work) == @["step.iomon"]

  test "a reader of the earlier depfile never sees a mixture":
    writeCanonical(depfile, records(1000, 5))
    let earlier = readFile(depfile)
    var reader: File
    require open(reader, depfile, fmRead)
    var refused = false
    try:
      writeCanonical(depfile, records(5000, 9))
    except CatchableError:
      refused = true
    let seen = reader.readAll()
    close(reader)
    check seen == earlier
    when defined(windows):
      # The C runtime's open shares reading and writing, not deleting, so the
      # rename is refused and the earlier depfile stays.
      check refused
      check readFile(depfile) == earlier
    else:
      check not refused
      check readMonitorDepFile(depfile).records.len == 9
    check entries(work) == @["step.iomon"]

  test "clearing the path removes an earlier depfile, and only a file":
    writeCanonical(depfile, records(1000, 5))
    clearDepFilePath(depfile)
    check not fileExists(depfile)
    clearDepFilePath(depfile)          # nothing there is not an error
    createDir(depfile)
    writeFile(depfile / "kept", "kept")
    expect CatchableError:
      clearDepFilePath(depfile)
    check readFile(depfile / "kept") == "kept"

  test "a run that cannot start leaves no earlier depfile at the path":
    writeCanonical(depfile, records(1000, 5))
    let saved = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", work / "no-such-shim")
    defer:
      if saved.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", saved)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
    check runFsSnoopCli("io-mon", @["run", "--depfile", depfile, "--",
      getAppFilename(), NeverReachedArg]) != 0
    check not fileExists(depfile)
    check entries(work).len == 0
