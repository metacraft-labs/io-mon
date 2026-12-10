## Linux: `io-mon run --capture-stdio` and `--capture-stdio-path PATH` take
## the monitored command's standard output and error away from the caller.
##
## docs/usage.md, the `run` flag table: `--capture-stdio` captures "the
## child's merged stdout+stderr instead of inheriting the parent's stdio", and
## `--capture-stdio-path PATH` does the same and writes the captured bytes to
## PATH. Nothing there limits either flag to one platform.
##
## A caller that asks for the capture relies on both halves. It reads PATH for
## the command's output, and it keeps its own streams for itself: a host that
## renders a build's progress on its terminal, or parses its own stdout, must
## not have every monitored command's output mixed into them. Before this test
## the Linux spawn inherited the caller's streams whatever the request said:
## both markers reached the caller and PATH was never created.
##
## The cases, all through the real CLI, the real shim and the real merge (NO
## MOCKS):
##
##   * control: without either flag the output still reaches the caller's
##     stdout and stderr, as before;
##   * `--capture-stdio-path`: neither marker reaches the caller, and PATH
##     holds both;
##   * `--capture-stdio`: neither marker reaches the caller;
##   * a command that writes several times what a pipe holds, on both streams,
##     and exits 7: the run finishes (the capture is drained while the command
##     runs, so the command never blocks on a full pipe), the status is still
##     7, and PATH holds every line, whole;
##   * a command that leaves a descendant holding the pipe open: the run ends
##     long before the descendant would, since the capture stops at the
##     release instead of waiting for end of file, and PATH holds what was
##     written before;
##   * a PATH whose directory cannot be created: the run is refused before the
##     command starts, with an error that names the capture file.
##
## Every case also reads the depfile: the capture must not change the
## completeness verdict the control gets.
##
## The CLI's own stdout and stderr are redirected to files rather than read
## through pipes, so a command whose output wrongly reaches them can never
## block on this test, and every run is bounded by `timeout` so a capture that
## stops draining fails here instead of hanging.

import foreign_preload_isolation

import std/[os, osproc, posix, strtabs, strutils, times, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  markerOut = "MARKER-STDOUT"
  markerErr = "MARKER-STDERR"
  markerCommand = "echo " & markerOut & "; echo " & markerErr & " >&2"
  # 64 characters plus the newline: one `echo` is one 65-byte write, far
  # below PIPE_BUF, so lines from the two streams never interleave inside a
  # line even though they share one pipe.
  bulkLine = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  bulkLines = 4096       # per stream: 2 x 4096 x 65 bytes, about 520 KiB
  bulkStatus = 7
  bulkCommand = "L=" & bulkLine & "; i=0; while [ $i -lt " & $bulkLines &
    " ]; do echo \"$L\"; echo \"$L\" >&2; i=$((i+1)); done; " & markerCommand &
    "; exit " & $bulkStatus
  runBoundSeconds = 120
  detachedSeconds = 30
    ## How long the detached descendant would hold the pipe open.

type CliRun = object
  code: int
  stdoutText: string
  stderrText: string

proc shown(text: string): string =
  ## A stream as a failure message shows it: the bulk case writes about half a
  ## megabyte, which would bury the assertion that failed.
  const limit = 2000
  if text.len <= limit: text
  else: text[0 ..< limit] & "... (" & $text.len & " bytes in all)"

proc readIfThere(path: string): string =
  if fileExists(path): readFile(path) else: ""

proc envWithShim(shim: string): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): result[k] = v
  result["REPRO_MONITOR_SHIM_LIB"] = shim

proc runCli(cli, work, name: string; args: seq[string];
            env: StringTableRef): CliRun =
  ## Run the CLI with its stdout and stderr redirected to two files, as a
  ## terminal user would (`> so.txt 2> se.txt`), and return what reached them.
  let outPath = work / (name & ".stdout")
  let errPath = work / (name & ".stderr")
  removeFile(outPath)
  removeFile(errPath)
  var argv = @["-c",
    "exec \"$@\" >" & quoteShell(outPath) & " 2>" & quoteShell(errPath),
    "io-mon-cli"]
  # Not resolved through its link: a multi-call coreutils dispatches on the
  # name it was started by.
  let bound = findExe("timeout", followSymlinks = false)
  if bound.len > 0:
    argv.add @[bound, "-k", "10", $runBoundSeconds]
  argv.add cli
  argv.add args
  let p = startProcess("/bin/sh", args = argv, env = env,
    options = {poParentStreams})
  result.code = p.waitForExit()
  p.close()
  result.stdoutText = readIfThere(outPath)
  result.stderrText = readIfThere(errPath)
  checkpoint(name & ": exit " & $result.code)
  checkpoint(name & ": stdout <<" & shown(result.stdoutText) & ">>")
  checkpoint(name & ": stderr <<" & shown(result.stderrText) & ">>")

proc completenessOf(depfile: string): string =
  ## The verdict as text, or why there is none: a missing depfile fails the
  ## comparison with the control instead of stopping the whole program.
  if not fileExists(depfile):
    return "no depfile at " & depfile
  $readMonitorDepFile(depfile).completeness

suite "io-mon run --capture-stdio on Linux":
  let work = getTempDir() / ("io-mon-cli-capture-stdio-" &
    $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = work / "io-mon"
  let cli = execCmdEx(quoteShellCommand(@[findExe("nim"), "c",
    "--hints:off", "--warnings:off", "--threads:on",
    "--nimcache:" & (work / "nimcache"), "--out:" & snoopBin, snoopSrc]))
  checkpoint(cli.output)
  require cli.exitCode == 0
  let env = envWithShim(shimLib)

  let controlDepfile = work / "control.iomon"
  let control = runCli(snoopBin, work, "control",
    @["run", "--depfile", controlDepfile, "--", "sh", "-c", markerCommand],
    env)

  test "control: without the flag the output reaches the caller's streams":
    check control.code == 0
    check markerOut in control.stdoutText
    check markerErr in control.stderrText
    check fileExists(controlDepfile)

  test "--capture-stdio-path writes the merged output to PATH, none to the caller":
    let capture = work / "cap.txt"
    let depfile = work / "path.iomon"
    removeFile(capture)
    let run = runCli(snoopBin, work, "capture-path",
      @["run", "--capture-stdio-path", capture, "--depfile", depfile, "--",
        "sh", "-c", markerCommand], env)
    check run.code == 0
    check markerOut notin run.stdoutText
    check markerErr notin run.stdoutText
    check markerOut notin run.stderrText
    check markerErr notin run.stderrText
    check fileExists(capture)
    let captured = readIfThere(capture)
    checkpoint("cap.txt <<" & shown(captured) & ">>")
    check captured.count(markerOut & "\n") == 1
    check captured.count(markerErr & "\n") == 1
    check completenessOf(depfile) == completenessOf(controlDepfile)

  test "--capture-stdio captures the output and passes none of it through":
    let depfile = work / "discard.iomon"
    let run = runCli(snoopBin, work, "capture-discard",
      @["run", "--capture-stdio", "--depfile", depfile, "--",
        "sh", "-c", markerCommand], env)
    check run.code == 0
    check markerOut notin run.stdoutText
    check markerErr notin run.stdoutText
    check markerOut notin run.stderrText
    check markerErr notin run.stderrText
    check completenessOf(depfile) == completenessOf(controlDepfile)

  test "output far larger than a pipe is drained while the command runs; the status is unchanged":
    let capture = work / "bulk.txt"
    let depfile = work / "bulk.iomon"
    removeFile(capture)
    let run = runCli(snoopBin, work, "bulk-path",
      @["run", "--capture-stdio-path", capture, "--depfile", depfile, "--",
        "sh", "-c", bulkCommand], env)
    check run.code == bulkStatus
    check markerOut notin run.stdoutText
    check markerErr notin run.stderrText
    check bulkLine notin run.stdoutText
    check bulkLine notin run.stderrText
    check fileExists(capture)
    let captured = readIfThere(capture)
    checkpoint("bulk.txt holds " & $captured.len & " bytes")
    let expectedBytes = 2 * bulkLines * (bulkLine.len + 1) +
      markerOut.len + 1 + markerErr.len + 1
    check captured.len == expectedBytes
    check captured.count(bulkLine & "\n") == 2 * bulkLines
    check captured.count(markerOut & "\n") == 1
    check captured.count(markerErr & "\n") == 1
    check completenessOf(depfile) == completenessOf(controlDepfile)

    let discarded = runCli(snoopBin, work, "bulk-discard",
      @["run", "--capture-stdio", "--depfile", work / "bulk-discard.iomon",
        "--", "sh", "-c", bulkCommand], env)
    check discarded.code == bulkStatus
    check bulkLine notin discarded.stdoutText
    check bulkLine notin discarded.stderrText

  test "a descendant that keeps the pipe open does not hold the run":
    let capture = work / "detached.txt"
    let pidFile = work / "detached.pid"
    removeFile(capture)
    let started = epochTime()
    let run = runCli(snoopBin, work, "detached",
      @["run", "--capture-stdio-path", capture, "--depfile",
        work / "detached.iomon", "--", "sh", "-c",
        "echo A; sleep " & $detachedSeconds & " & echo $! > " &
        quoteShell(pidFile) & "; echo B"], env)
    let elapsed = epochTime() - started
    if fileExists(pidFile):
      let pid =
        try: parseInt(readFile(pidFile).strip())
        except ValueError: 0
      if pid > 0:
        discard posix.kill(Pid(pid), SIGKILL)
    checkpoint("the run took " & formatFloat(elapsed, ffDecimal, 2) & " s")
    check fileExists(pidFile)
    check run.code == 0
    check elapsed < detachedSeconds / 2
    check readIfThere(capture) == "A\nB\n"

  test "a PATH whose directory cannot be created is refused, naming the capture file":
    let blocker = work / "a-file"
    writeFile(blocker, "")
    let capture = blocker / "sub" / "cap.txt"
    let ranMarker = work / "refused-ran"
    let run = runCli(snoopBin, work, "uncreatable-dir",
      @["run", "--capture-stdio-path", capture, "--depfile",
        work / "uncreatable.iomon", "--", "sh", "-c",
        "touch " & quoteShell(ranMarker)], env)
    check run.code != 0
    check "stdio capture file" in run.stderrText
    check capture in run.stderrText
    check not fileExists(ranMarker)

  removeDir(work)
