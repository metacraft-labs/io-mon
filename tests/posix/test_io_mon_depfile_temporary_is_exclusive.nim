## A depfile's temporary file is created exclusively: a name already taken
## beside the depfile is skipped, never written through.
##
## docs/usage.md ("`io-mon run`"): the merge writes the new depfile to a
## temporary file in the same directory and renames it onto the path. The
## writer (`writeCanonicalInPlace`, behind `writeCanonical` and
## `mergeFragments`) names that file after the depfile, the process and a
## per-process counter (`depFilePartialPath`), so the name can be predicted.
## A name can also be taken legitimately: by a file a killed writer left, or
## by a writer in another PID namespace sharing the directory, which can have
## the same pid. On POSIX the create is `O_CREAT | O_EXCL`, which refuses any
## existing entry, a symbolic link included, and the writer moves on to the
## next counter value.
##
## The case plants symbolic links at the next five names this process will
## try, all pointing at one file, and publishes. The links' target must be
## untouched, the depfile complete, and the links still in place: none was
## written through, and none was renamed onto the path. A writer that created
## its file with `fopen(…, "w")` (create or truncate) would write the envelope
## into the target and rename the link onto the path.
##
## The last case gives a path that leads to a device: it is written to as it is,
## and neither clearing the path nor publishing removes or replaces it. The path
## is a link to `/dev/null` in the test's own directory, so a writer without the
## rule replaces that link and not the device, also when the test runs as root.
##
## The same holds for a link that leads, by way of another one, to an entry of
## `/dev/fd` with a regular file behind it. A regular file in a directory below
## `/dev` (`/dev/shm`) is an ordinary path: it is cleared and replaced.
##
## NO MOCKS: the real writer over real files and links.

import foreign_preload_isolation

import std/[algorithm, os, strutils, tempfiles, unittest]
from std/posix import nil

import io_mon
import io_mon/writer

proc start(pid: uint64): MonitorRecord =
  MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart,
    osPid: pid)

proc entries(dir: string): seq[string] =
  for kind, path in walkDir(dir):
    result.add path.extractFilename
  result.sort()

suite "io-mon depfile temporary file":
  var work: string

  setup:
    work = createTempDir("io-mon-depfile-temporary-", "")

  teardown:
    removeDir(work)

  test "a name taken beside the depfile is skipped, never written through":
    let depfile = work / "step.iomon"
    let victim = work / "victim"
    writeFile(victim, "untouched")
    # The name this process would try next comes from the counter itself
    # (asking for a name advances it): plant links at the five after it.
    let probe = depFilePartialPath(depfile)
    let dash = probe.rfind('-')
    let stem = probe[0 ..< dash]
    let next = parseInt(probe[dash + 1 .. ^1]) + 1
    for n in next ..< next + 5:
      createSymlink(victim, stem & "-" & $n)
    let before = entries(work)
    var records: seq[MonitorRecord] = @[]
    for i in 1 .. 50:
      records.add start(uint64(1000 + i))
    writeCanonical(depfile, records)
    check readFile(victim) == "untouched"
    check readMonitorDepFile(depfile).records.len == records.len
    check entries(work) == (before & @["step.iomon"]).sorted()

  test "a path that leads to a device is written to, never removed or replaced":
    let depfile = work / "null.iomon"
    createSymlink("/dev/null", depfile)
    clearDepFilePath(depfile)
    check symlinkExists(depfile)
    writeCanonical(depfile, [start(1)])
    check symlinkExists(depfile)
    check expandSymlink(depfile) == "/dev/null"
    check entries(work) == @["null.iomon"]

  test "a path that leads to an open descriptor is written through, never removed or replaced":
    let behind = work / "behind"
    let fd = posix.open(behind.cstring, posix.O_RDWR or posix.O_CREAT,
                        posix.Mode(0o600))
    require fd >= 0
    defer: discard posix.close(fd)
    createSymlink("/dev/fd/" & $fd, work / "inner")
    createSymlink("inner", work / "outer.iomon")
    clearDepFilePath(work / "outer.iomon")
    check fileExists(behind)
    writeCanonical(work / "outer.iomon", [start(1)])
    check expandSymlink(work / "outer.iomon") == "inner"
    check expandSymlink(work / "inner") == "/dev/fd/" & $fd
    check readMonitorDepFile(behind).records.len == 1
    check entries(work) == @["behind", "inner", "outer.iomon"]

  test "a regular file below /dev/shm is cleared like any other":
    if not dirExists("/dev/shm"):
      skip()
    else:
      let dir = createTempDir("io-mon-depfile-", "", "/dev/shm")
      defer: removeDir(dir)
      let depfile = dir / "step.iomon"
      writeCanonical(depfile, [start(1)])
      check readMonitorDepFile(depfile).records.len == 1
      clearDepFilePath(depfile)
      check entries(dir).len == 0
