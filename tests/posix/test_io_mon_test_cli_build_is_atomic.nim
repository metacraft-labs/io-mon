## The CLI fixture (`tests/helpers/build_test_cli.nim`) is built by several
## test programs at once: an isolated run starts them in parallel, and each
## builds the same `build/bin/io-mon` and then starts it. A build that writes
## the binary in place leaves it half-linked while another program starts it,
## and that start fails (EACCES, or ETXTBSY while the file is open for
## writing).
##
## WHAT THIS CHECKS. After one build, three threads build the fixture at once
## while this thread keeps starting `build/bin/io-mon --help`: every build
## must succeed, and every start must run a complete binary (it starts, and is
## not killed by a signal). With the in-place build this fails within the
## first concurrent link.
##
## NO MOCKS: the real helper, the real compiler and the real CLI.
import std/[atomics, os, osproc, streams, strutils, unittest]
import build_test_cli

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

var buildsDone: Atomic[int]
var buildFailures: Atomic[int]

proc buildOnce(root: string) {.thread.} =
  try:
    discard buildTestCli(root)
  except CatchableError, AssertionDefect:
    buildFailures.atomicInc()
  buildsDone.atomicInc()

suite "the CLI fixture build is atomic":
  test "concurrent builds never expose a partial binary":
    let cli = buildTestCli(repoRoot)
    require fileExists(cli)
    var threads: array[3, Thread[string]]
    for t in threads.mitems:
      createThread(t, buildOnce, repoRoot)
    var starts = 0
    var failedStarts: seq[string]
    while buildsDone.load < threads.len:
      try:
        let p = startProcess(cli, args = ["--help"],
          options = {poStdErrToStdOut})
        discard p.outputStream.readAll()
        let code = p.waitForExit()
        p.close()
        inc starts
        # A partial image that does start dies of a signal.
        if code > 128 or code < 0:
          failedStarts.add "killed (exit " & $code & ")"
      except OSError as e:
        failedStarts.add e.msg
      sleep(5)
    joinThreads(threads)
    checkpoint("starts while building: " & $starts & ", failures: " &
      $failedStarts)
    check buildFailures.load == 0
    check starts > 0
    check failedStarts.len == 0
    # Nothing is left behind: the binary, its lock, no temporary file.
    for kind, path in walkDir(cli.parentDir):
      check not path.endsWith(".building")
