## Linux: a depfile path holds one run's depfile or nothing.
##
## docs/usage.md ("`io-mon run`"): once its arguments are accepted, `run`
## removes any file at the `--depfile` path before it starts the command. The
## merge writes the new depfile to a temporary file in the same directory and
## renames it onto the path only after the whole file is written, so a reader
## sees either no file or a complete one, and a run that fails before that
## rename leaves no depfile at the path, never an earlier run's.
## `mergeFragments` and `writeCanonical` publish the same way.
##
## A consumer that reads a depfile by path (a build cache deciding whether a
## step's evidence is complete) must never find an earlier run's complete
## depfile there after a run that failed. The first case provokes the failure
## with a run that cannot start: the shim override names a file that does not
## exist, which `run` reports as a capture error.
##
## The control is the same path written by a run that succeeds: it must hold a
## readable depfile of that run. NO MOCKS: the real CLI, the real shim and the
## real merge.
##
## The other cases call the two library writers directly, because a failure
## between a writer's first and last write cannot be placed through the CLI:
##
##   * a reader that opened the earlier depfile before a publish keeps reading
##     that file, whole. The path is replaced by a rename; a rewrite in place
##     truncates the file under the reader.
##   * a writer KILLED between its first and last write leaves the earlier
##     depfile at the path, whole. The kill is SIGXFSZ from a file size limit
##     far below the new envelope's size, so it lands inside the write on every
##     run, not by timing.
##   * a writer whose last byte cannot reach the file (the limit one byte short
##     of the envelope, SIGXFSZ ignored, so the write fails with EFBIG) reports
##     the failure and leaves the earlier depfile at the path, whole. A stdio
##     stream writes its last buffered bytes when it is closed, and Nim's
##     `close` discards the status of that write, so this case also pins that
##     the writer checks it.

import foreign_preload_isolation

import std/[os, osproc, posix, streams, strtabs, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  # Set only in the child of the killed-writer case: the depfile path it
  # writes under a file size limit.
  KilledWriterEnv = "IO_MON_TEST_KILLED_DEPFILE_WRITER"
  # The killed writer's file size limit: far below the bulky envelope (tens of
  # KiB), so the write that crosses it is one of many, not the last.
  KilledWriterLimit = 4096

var
  RLIMIT_FSIZE {.importc: "RLIMIT_FSIZE", header: "<sys/resource.h>".}: cint
  RLIMIT_CORE {.importc: "RLIMIT_CORE", header: "<sys/resource.h>".}: cint
  PR_SET_DUMPABLE {.importc: "PR_SET_DUMPABLE", header: "<sys/prctl.h>".}: cint

proc prctl(option: cint; arg2: culong): cint {.importc: "prctl",
  header: "<sys/prctl.h>", varargs.}

proc earlierRecords(): seq[MonitorRecord] =
  ## The earlier depfile's content: a few reads.
  for i in 0 ..< 3:
    result.add MonitorRecord(kind: mrFileRead, observationKind: moFileRead,
      osPid: 4242, threadId: 1, path: "/earlier/input-" & $i)

proc bulkyRecords(): seq[MonitorRecord] =
  ## A later depfile many times `KilledWriterLimit`.
  for i in 0 ..< 400:
    result.add MonitorRecord(kind: mrFileRead, observationKind: moFileRead,
      osPid: 4343, threadId: 1,
      path: "/later/a-path-long-enough-to-make-the-envelope-span-many-" &
        "stdio-buffers/input-" & $i)

proc setFileSizeLimit(limit: int): RLimit =
  ## Lower this process's soft file size limit to `limit`; returns the
  ## previous limits so the caller can restore them.
  doAssert getrlimit(RLIMIT_FSIZE, result) == 0
  var lowered = result
  lowered.rlim_cur = limit
  doAssert setrlimit(RLIMIT_FSIZE, lowered) == 0

proc killedWriterChild(path: string) =
  ## The child of the killed-writer case. It writes the bulky depfile over
  ## the earlier one under `KilledWriterLimit`; SIGXFSZ, at its default
  ## action, kills it at the first write that crosses the limit. No core dump:
  ## the kill is the fixture, not a crash.
  var core: RLimit
  doAssert getrlimit(RLIMIT_CORE, core) == 0
  core.rlim_cur = 0
  discard setrlimit(RLIMIT_CORE, core)
  discard prctl(PR_SET_DUMPABLE, 0)
  discard setFileSizeLimit(KilledWriterLimit)
  writeCanonical(path, bulkyRecords())
  # Not reached when the limit holds: the parent sees exit 0 and fails.
  quit(0)

let killedWriterPath = getEnv(KilledWriterEnv)
if killedWriterPath.len > 0:
  killedWriterChild(killedWriterPath)

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc envWith(key, value: string): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): result[k] = v
  result[key] = value

proc envWithShim(shim: string): StringTableRef =
  envWith("REPRO_MONITOR_SHIM_LIB", shim)

suite "io-mon Linux depfile publication":
  let work = getTempDir() / ("io-mon-depfile-path-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  let depfile = work / "step.iomon"
  let input = work / "input.txt"
  writeFile(input, "payload\n")

  test "control: a run that succeeds leaves its own depfile at the path":
    removeFile(depfile)
    let ok = run(snoopBin, @["run", "--depfile", depfile, "--", "cat", input],
      envWithShim(shimLib))
    checkpoint(ok.output)
    check ok.code == 0
    check fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete

  test "a run that fails to start leaves no earlier depfile at the path":
    removeFile(depfile)
    let first = run(snoopBin, @["run", "--depfile", depfile, "--", "cat", input],
      envWithShim(shimLib))
    checkpoint(first.output)
    check first.code == 0
    check readMonitorDepFile(depfile).completeness == mcComplete

    let failed = run(snoopBin, @["run", "--depfile", depfile, "--", "cat", input],
      envWithShim(work / "no-such-shim.so"))
    checkpoint(failed.output)
    check failed.code != 0                 # the run really failed
    check not fileExists(depfile)          # and left nothing to mistake for it

  test "writeCanonical and mergeFragments replace the path, never rewrite it":
    let path = work / "library.iomon"
    removeFile(path)
    writeCanonical(path, earlierRecords())
    let earlier = readFile(path)
    # A consumer that opened the earlier depfile before the publish.
    var reader = open(path, fmRead)
    writeCanonical(path, bulkyRecords())
    check readMonitorDepFile(path).records.len == bulkyRecords().len
    let readerKeptEarlier = reader.readAll() == earlier
    check readerKeptEarlier                # not truncated under the reader
    reader.close()

    let published = readFile(path)
    reader = open(path, fmRead)
    let noFragments = work / "no-fragments"
    createDir(noFragments)
    let merged = mergeFragments(noFragments, path)
    check readMonitorDepFile(path).records.len == merged.records.len
    let readerKeptPublished = reader.readAll() == published
    check readerKeptPublished
    reader.close()

  test "a writer killed between its first and last write leaves the earlier depfile whole":
    let path = work / "killed.iomon"
    removeFile(path)
    writeCanonical(path, earlierRecords())
    let earlier = readFile(path)
    check encodeCanonical(bulkyRecords()).len > 8 * KilledWriterLimit
    let child = run(getAppFilename(), @[], envWith(KilledWriterEnv, path))
    checkpoint(child.output)
    check child.code == 128 + SIGXFSZ      # killed inside the write
    let earlierWhole = readFile(path) == earlier
    check earlierWhole
    check readMonitorDepFile(path).records.len == earlierRecords().len

  test "a write that fails before its last byte leaves the earlier depfile whole":
    let path = work / "short.iomon"
    removeFile(path)
    writeCanonical(path, earlierRecords())
    let earlier = readFile(path)
    let envelope = encodeCanonical(bulkyRecords()).len
    # SIGXFSZ ignored: the write that crosses the limit fails with EFBIG.
    var ignore, previous: Sigaction
    ignore.sa_handler = SIG_IGN
    doAssert sigemptyset(ignore.sa_mask) == 0
    doAssert sigaction(SIGXFSZ, ignore, previous) == 0
    let limits = setFileSizeLimit(envelope - 1)
    var raised = false
    try:
      writeCanonical(path, bulkyRecords())
    except CatchableError as err:
      checkpoint("writeCanonical raised: " & err.msg)
      raised = true
    finally:
      var restored = limits
      doAssert setrlimit(RLIMIT_FSIZE, restored) == 0
      doAssert sigaction(SIGXFSZ, previous, nil) == 0
    check raised                           # the failure is reported
    let earlierWhole = readFile(path) == earlier
    check earlierWhole                     # and the earlier depfile is whole
    check readMonitorDepFile(path).records.len == earlierRecords().len

  removeDir(work)
