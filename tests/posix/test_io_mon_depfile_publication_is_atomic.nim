## A depfile is published whole or not at all: a write that fails before its
## rename leaves the path as it was and no temporary file beside it.
##
## docs/usage.md ("`io-mon run`"): "The merge writes the new depfile to a
## temporary file in the same directory and renames it onto the path only after
## the whole file is written, so a reader sees either no file or a complete one.
## [...] `mergeFragments` and `writeCanonical` publish the same way."
##
## WHY. The writers used to open the depfile path itself and stream the
## envelope into it. A write that failed part way (a full disk, a file-size
## limit) left a truncated file at the path, in place of the earlier one. The
## first half of the rule, that `io-mon run`
## clears the path before it starts the command, is graded on Linux by
## `tests/linux/test_io_mon_depfile_path_holds_one_run.nim`; this file grades
## the publication itself, through both library entry points.
##
## HOW A WRITE IS MADE TO FAIL. A real one: a forked child lowers its own
## file-size limit (`RLIMIT_FSIZE`) below the size of the depfile it writes,
## with `SIGXFSZ` ignored, so the kernel refuses the write that would cross the
## limit (`EFBIG`) and the writer sees an error. The limit is set in a child,
## not in this process, so that it holds for nothing but the write under test:
## not this process's later files, and not what an enclosing monitor records
## for this process (a fresh child's own record of it is far below the limit).
## Three failures are graded:
##
##   * `writeCanonical` refused part way through the envelope;
##   * `writeCanonical` refused only at its LAST byte. That byte is still in
##     the C library's buffer when the envelope is complete, and it reaches the
##     kernel when the buffer is flushed. `flushFile` and `close` both discard
##     the C library's error, so a writer that relied on them would rename a
##     file one byte short into place as a complete depfile;
##   * `mergeFragments` refused part way through the merged depfile.
##
## Each case starts from an earlier, complete depfile at the path. After the
## failed write the path must hold exactly that file's bytes, and the
## directory must hold nothing the write left behind. The control publishes
## without a limit: the path then holds the new depfile, readable, and again
## nothing else.
##
## NO MOCKS: the real writers over real files; the failure is the kernel's.

import foreign_preload_isolation

import std/[algorithm, os, posix, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer

var RLIMIT_FSIZE {.importc: "RLIMIT_FSIZE", header: "<sys/resource.h>".}: cint

const
  BigRecordCount = 3000
  DetailPadding = 120
  MidStreamLimit = 64 * 1024
    ## Far below the size of the big depfile (each case checks that), so the
    ## failure happens inside the stream.
  ChildRaised = 3.cint
    ## The exit status of a child whose write raised, as the writers must.
  ChildEscaped = 4.cint
    ## The exit status of a child that something other than a catchable
    ## error left (a defect): never mistaken for either outcome above.

proc start(pid: uint64; padded = false): MonitorRecord =
  MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart,
    osPid: pid, detail: (if padded: "pad-" & repeat('x', DetailPadding) else: ""))

proc bigRecords(): seq[MonitorRecord] =
  for i in 1 .. BigRecordCount:
    result.add start(uint64(100_000 + i), padded = true)

proc writeUnderLimit(limit: int; body: proc () {.closure.}): cint =
  ## Run ``body`` in a forked child whose file-size limit is ``limit`` bytes
  ## and which ignores `SIGXFSZ`. Returns the child's exit status:
  ## `ChildRaised` when ``body`` raised a catchable error, 0 when it
  ## returned, `ChildEscaped` when anything else left it, -1 when the child
  ## did not exit normally. The child never returns into the test runner.
  stdout.flushFile()
  stderr.flushFile()
  let pid = fork()
  doAssert pid >= 0, "fork failed"
  if pid == 0:
    var rl: RLimit
    if getrlimit(RLIMIT_FSIZE, rl) != 0: exitnow(90)
    rl.rlim_cur = limit
    signal(SIGXFSZ, SIG_IGN)
    if setrlimit(RLIMIT_FSIZE, rl) != 0: exitnow(91)
    var code: cint = ChildEscaped
    try:
      body()
      code = 0
    except CatchableError as err:
      code = ChildRaised
      # The limit holds for standard error too: when that is a log file already
      # longer than it, the message cannot be written, which is no defect.
      try: stderr.write("child: the write raised: " & err.msg & "\n")
      except IOError: discard
    finally:
      exitnow(code)
  var status: cint
  doAssert waitpid(pid, status, 0) == pid
  if WIFEXITED(status): WEXITSTATUS(status) else: -1

proc entries(dir: string): seq[string] =
  for kind, path in walkDir(dir):
    result.add path.extractFilename
  result.sort()

suite "io-mon depfile publication":
  var work, depfile, earlierBytes: string
  var before: seq[string]

  setup:
    work = createTempDir("io-mon-depfile-publication-", "")
    depfile = work / "step.iomon"
    # The earlier, complete depfile the failed writes must leave untouched.
    writeCanonical(depfile, [start(4321'u64)])
    earlierBytes = readFile(depfile)
    require readMonitorDepFile(depfile).completeness == mcComplete
    before = entries(work)

  teardown:
    removeDir(work)

  test "control: a publish replaces the earlier depfile and leaves nothing else":
    writeCanonical(depfile, bigRecords())
    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check dep.records.len == BigRecordCount
    check getFileSize(depfile) > MidStreamLimit
    check entries(work) == before

  test "writeCanonical refused part way leaves the earlier depfile whole":
    let records = bigRecords()
    let status = writeUnderLimit(MidStreamLimit, proc () =
      writeCanonical(depfile, records))
    check status == ChildRaised            # the write failed, and said so
    check readFile(depfile) == earlierBytes
    check entries(work) == before

  test "writeCanonical refused at its last byte publishes nothing":
    let records = bigRecords()
    # The exact size of this depfile, from an unlimited write elsewhere: the
    # encoding is deterministic.
    let sizing = createTempDir("io-mon-depfile-sizing-", "")
    writeCanonical(sizing / "full.iomon", records)
    let size = int(getFileSize(sizing / "full.iomon"))
    removeDir(sizing)
    require size > MidStreamLimit
    let status = writeUnderLimit(size - 1, proc () =
      writeCanonical(depfile, records))
    check status == ChildRaised
    check readFile(depfile) == earlierBytes
    check entries(work) == before

  test "mergeFragments refused part way leaves the earlier depfile whole":
    let frag = work / "frags"
    for record in bigRecords():
      appendFragmentRecord(frag, record)
    closeFragmentSlot()                    # every frame on disk before the fork
    # The merged depfile is far larger than the limit.
    let sizing = createTempDir("io-mon-depfile-sizing-", "")
    discard mergeFragments(frag, sizing / "full.iomon")
    require getFileSize(sizing / "full.iomon") > MidStreamLimit
    removeDir(sizing)
    before = entries(work)
    let status = writeUnderLimit(MidStreamLimit, proc () =
      discard mergeFragments(frag, depfile))
    check status == ChildRaised
    check readFile(depfile) == earlierBytes
    check entries(work) == before
    # The same merge, unlimited, publishes its depfile whole.
    let dep = mergeFragments(frag, depfile)
    let published = readMonitorDepFile(depfile)
    check published.records.len == dep.records.len
    check published.completeness == dep.completeness
    check getFileSize(depfile) > MidStreamLimit
    check entries(work) == before
