## Linux: a depfile path holds one run's depfile or nothing.
##
## docs/usage.md ("`io-mon run`"): once its arguments are accepted, `run`
## removes any file at the `--depfile` path before it starts the command, and
## a run that fails before the merge renames its depfile into place leaves no
## depfile at the path, never an earlier run's.
##
## A consumer that reads a depfile by path (a build cache deciding whether a
## step's evidence is complete) must never find an earlier run's complete
## depfile there after a run that failed. The case below provokes the failure
## with a run that cannot start: the shim override names a file that does not
## exist, which `run` reports as a capture error.
##
## The control is the same path written by a run that succeeds: it must hold a
## readable depfile of that run. NO MOCKS: the real CLI, the real shim and the
## real merge.
##
## The last cases give the run a path that stands for its own standard output,
## which is redirected to a regular file. The path is not io-mon's to remove or
## replace, although a regular file is behind it: `/dev/stdout` itself (never as
## root, where a wrong rule would remove it) and links to it in the test's own
## directory.
##
## The other half of the rule, a merge that fails before its rename, is graded
## on every POSIX host by `tests/posix/test_io_mon_depfile_publication_is_atomic.nim`.

import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, unittest]
from std/posix import geteuid

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc envWithShim(shim: string): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): result[k] = v
  result["REPRO_MONITOR_SHIM_LIB"] = shim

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

  for (name, target) in [("link-to-dev-stdout", "/dev/stdout"),
                         ("link-to-dev-fd-1", "/dev/fd/1"),
                         ("link-to-proc-fd-1", "/proc/self/fd/1"),
                         ("", "/dev/stdout")]:
    test (if name.len > 0: "a link to " & target else: target) &
        ", sent to a file, is written through and stays":
      if name.len == 0 and geteuid() == 0:
        skip()
      else:
        let path = if name.len > 0: work / name else: target
        if name.len > 0: createSymlink(target, path)
        let before = expandSymlink(path)
        let sent = work / ("sent-" & (if name.len > 0: name else: "itself"))
        let ran = run("sh", @["-c", "exec \"$0\" \"$@\" > " & quoteShell(sent),
          snoopBin, "run", "--depfile", path, "--", "test", "-r", input],
          envWithShim(shimLib))
        checkpoint(ran.output)
        check ran.code == 0
        check symlinkExists(path)
        check expandSymlink(path) == before
        check readMonitorDepFile(sent).completeness == mcComplete

  removeDir(work)
