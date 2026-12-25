## The CLI fixture (`tests/helpers/build_test_cli.nim`) is built by several
## test programs at once: an isolated run starts them in parallel, and each
## builds the same `build/bin/io-mon` and then starts it. A build that writes
## the binary in place leaves it half-linked while another program starts it,
## and that start fails (EACCES, or ETXTBSY while the file is open for
## writing).
##
## WHAT THIS CHECKS. After one build, three threads build the fixture at once,
## in three rounds, while a watcher thread looks at `build/bin/io-mon` in a tight
## loop and this thread keeps starting `build/bin/io-mon --help`. Every build
## must succeed; the path must never be seen missing, not a regular
## executable file, or short of a complete build's size; and
## every start must run a complete binary (it starts, and is not killed by a
## signal). The linker writes its output as a new file that exists, not yet
## executable, until the link ends (GNU ld removes the old output first, so
## the path is missing for a moment too), so the watcher sees an in-place
## build within a link: an occasional start lands in that window only by
## chance, which is how the parallel test runs hit it.
##
## And a copy already running is never disturbed: rename-over leaves it its
## old file. On Linux the test starts `io-mon --help` stopped right after its
## exec (its own child: PTRACE_TRACEME, so the kernel stops it once the new
## image is mapped), lets the three builds replace the binary, then resumes
## it: it must exit 0. A build that rewrote the running file in place would
## either fail (ETXTBSY) or change the pages under it.
##
## NO MOCKS: the real helper, the real compiler and the real CLI.
import foreign_preload_isolation

import std/[atomics, os, osproc, posix, streams, strutils, unittest]
import build_test_cli
import process_close_once

when defined(linux):
  proc c_ptrace(request: clong; pid: Pid; address, data: pointer): clong
    {.importc: "ptrace", header: "<sys/ptrace.h>", varargs.}
  const
    PtraceTraceMe = 0.clong
    PtraceDetach = 17.clong

  proc startStoppedAfterExec(cli: string): Pid =
    ## `cli --help`, stopped by the kernel right after its exec (the child
    ## asked to be traced, so the exec delivers it a SIGTRAP stop), its
    ## output discarded. Only this test's own child is traced.
    let argv = allocCStringArray([cli, "--help"])
    let devnull = posix.open("/dev/null", O_WRONLY)
    doAssert devnull >= 0
    result = posix.fork()
    if result == 0:
      discard c_ptrace(PtraceTraceMe, Pid(0), nil, nil)
      discard dup2(devnull, 1)
      discard dup2(devnull, 2)
      discard execv(cstring(cli), argv)
      exitnow(127)
    discard posix.close(devnull)
    deallocCStringArray(argv)
    var status: cint
    doAssert waitpid(result, status, WUNTRACED) == result
    doAssert WIFSTOPPED(status), "the child did not stop after its exec"

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

var buildsDone: Atomic[int]
var buildFailures: Atomic[int]
var watching: Atomic[bool]
var seenMissing: Atomic[int]
var seenNotExecutable: Atomic[int]
var seenShort: Atomic[int]
var completeSize: Atomic[int]

proc watch(cli: string) {.thread.} =
  ## Look at the binary's path as fast as the kernel answers, until told to
  ## stop: a complete build is always there, a regular executable file, and
  ## about the size of the complete build (each build is the same source).
  let path = cstring(cli)
  var st: Stat
  while watching.load:
    if stat(path, st) != 0:
      if errno == ENOENT: seenMissing.atomicInc()
    elif not S_ISREG(st.st_mode) or (st.st_mode.int and 0o111) == 0:
      seenNotExecutable.atomicInc()
    elif st.st_size.int < completeSize.load * 9 div 10:
      seenShort.atomicInc()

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
    when defined(linux):
      let early = startStoppedAfterExec(cli)
    completeSize.store(int(getFileSize(cli)))
    watching.store(true)
    var watcher: Thread[string]
    createThread(watcher, watch, cli)
    var starts = 0
    var failedStarts: seq[string]
    # Every build links the binary again (the linker always writes it), so
    # each round exposes three links.
    const rounds = 3
    for round in 1 .. rounds:
      var threads: array[3, Thread[string]]
      for t in threads.mitems:
        createThread(t, buildOnce, repoRoot)
      while buildsDone.load < round * threads.len:
        try:
          let p = startProcess(cli, args = ["--help"],
            options = {poStdErrToStdOut})
          var code: int
          try:
            discard p.outputStream.readAll()
            code = p.waitForExit()
          finally:
            # Not p.close(): it closes the merged output descriptor twice,
            # and the builder threads open descriptors meanwhile.
            closeProcessOnce(p)
          inc starts
          # A partial image that does start dies of a signal.
          if code > 128 or code < 0:
            failedStarts.add "killed (exit " & $code & ")"
        except OSError as e:
          failedStarts.add e.msg
      joinThreads(threads)
    watching.store(false)
    joinThread(watcher)
    when defined(linux):
      # The copy started before the builds runs to completion.
      var status: cint
      if c_ptrace(PtraceDetach, early, nil, nil) != 0:
        # Still traced and stopped: it would never exit, so end it here.
        discard posix.kill(early, SIGKILL)
        discard waitpid(early, status, 0)
        check false
      check waitpid(early, status, 0) == early
      check WIFEXITED(status) and WEXITSTATUS(status) == 0
      checkpoint("the copy started before the builds: status " & $status)
    checkpoint("starts while building: " & $starts & ", failures: " &
      $failedStarts & "; the path seen missing " & $seenMissing.load &
      " times, not a regular executable " & $seenNotExecutable.load &
      " times, short " & $seenShort.load & " times")
    check buildFailures.load == 0
    check seenMissing.load == 0
    check seenNotExecutable.load == 0
    check seenShort.load == 0
    check starts > 0
    check failedStarts.len == 0
    # Nothing is left behind: the binary, its lock, no temporary file.
    for kind, path in walkDir(cli.parentDir):
      check not path.endsWith(".building")
