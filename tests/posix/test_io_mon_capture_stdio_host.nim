## POSIX (Linux and macOS): the capture behind `io-mon run --capture-stdio`
## and `--capture-stdio-path PATH` (`FsSnoopRequest.captureChildStdio` and
## `captureStdioPath`), measured in the process that hosts the monitor.
##
## `tests/linux/test_io_mon_cli_capture_stdio.nim` drives the capture through
## the real CLI on Linux. This file runs on both POSIX arms, so the macOS
## spawn, a spawn site of its own in `fs_snoop`, is exercised too, and it reads
## what only the hosting process can see: the descriptors and the threads the
## capture leaves in it.
##
## The cases (the real shim, spawn and merge; NO MOCKS):
##
##   * the merged output goes to the capture file in the order it was written,
##     none of it reaches the host's own stdout or stderr, and the root's exit
##     status is unchanged;
##   * every descriptor the host holds while a captured root runs is
##     close-on-exec, so a command the host starts later does not hold the
##     capture pipe. The host used to duplicate the pipe's read end with
##     `std/posix`'s `F_DUPFD_CLOEXEC`, which is the real constant only on
##     Linux on x86-64: on macOS, and on Linux on other CPUs, `std/posix`
##     binds the name to plain `F_DUPFD`, so the duplicate was inheritable.
##     A later command then held the pipe open after the release, and a
##     descendant still writing blocked on a full pipe instead of failing
##     with EPIPE;
##   * a captured command that cannot be started leaves no descriptor behind,
##     and fails with the error it fails with when nothing is captured.
##     `osproc` creates the three pipes of a captured spawn before
##     `posix_spawnp` and does not close them when it fails, so every such
##     start used to leave six descriptors in the host;
##   * the capture stops at release without waiting for end of file, so a
##     descendant that outlives the root and keeps the pipe open does not
##     hold the host;
##   * a capture file whose directory cannot be created fails the start with
##     an error that names the capture file, before the command runs;
##   * a root whose exit status cannot be read (in a host that ignores
##     SIGCHLD the kernel reaps the root, and `waitpid` fails) still has its
##     capture stopped: its drain thread is joined and its descriptors are
##     closed. They used to be released only by the release, which a failed
##     wait never reaches.

import foreign_preload_isolation

import std/[algorithm, os, posix, sequtils, strutils, times, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  markerOut = "MARKER-STDOUT"
  markerErr = "MARKER-STDERR"
  detachedSeconds = 30
    ## How long the detached descendant would hold the pipe open.

proc openDescriptors(): seq[cint] =
  ## The descriptors this process holds, read from /dev/fd (a view of
  ## /proc/self/fd on Linux, the fdesc file system on macOS). The descriptor
  ## the listing itself uses is closed before the check, so it is not
  ## reported.
  var listed: seq[cint]
  for kind, path in walkDir("/dev/fd"):
    try:
      listed.add cint(parseInt(path.extractFilename))
    except ValueError:
      discard
  for fd in listed:
    if fcntl(fd, F_GETFD) != -1:
      result.add fd
  result.sort()

proc inheritable(fd: cint): bool =
  let flags = fcntl(fd, F_GETFD)
  flags != -1 and (flags and FD_CLOEXEC) == 0

proc describe(fds: seq[cint]): string =
  ## For a failure message: each descriptor and, on Linux, what it is.
  for fd in fds:
    when defined(linux):
      let target =
        try: expandSymlink("/proc/self/fd/" & $fd)
        except OSError: "?"
      result.add $fd & " -> " & target & "; "
    else:
      result.add $fd & "; "

proc threadCount(): int =
  ## The threads of this process (Linux only; 0 elsewhere).
  when defined(linux):
    toSeq(walkDir("/proc/self/task")).len
  else:
    0

template withHostStreamsIn(path: string; body: untyped) =
  ## Run `body` with this process's stdout and stderr sent to the file
  ## `path`, so a case can read what reached them.
  flushFile(stdout)
  flushFile(stderr)
  let savedOut = dup(1)
  let savedErr = dup(2)
  discard fcntl(savedOut, F_SETFD, FD_CLOEXEC)
  discard fcntl(savedErr, F_SETFD, FD_CLOEXEC)
  let target = posix.open(cstring(path), O_WRONLY or O_CREAT or O_TRUNC,
    Mode(0o644))
  doAssert target >= 0, "cannot open " & path
  discard dup2(target, 1)
  discard dup2(target, 2)
  discard posix.close(target)
  try:
    body
  finally:
    flushFile(stdout)
    flushFile(stderr)
    discard dup2(savedOut, 1)
    discard dup2(savedErr, 2)
    discard posix.close(savedOut)
    discard posix.close(savedErr)

proc captureRequest(work, name: string; command: seq[string];
                    capturePath = ""): FsSnoopRequest =
  result.command = command
  result.depFilePath = work / (name & ".iomon")
  result.streamMode = fsoNone
  result.captureChildStdio = true
  result.captureStdioPath = capturePath

proc killRecorded(pidFile: string) =
  ## Kill the process whose pid a case's command wrote to `pidFile`.
  if fileExists(pidFile):
    let pid =
      try: parseInt(readFile(pidFile).strip())
      except ValueError: 0
    if pid > 0:
      discard posix.kill(Pid(pid), SIGKILL)

proc startError(request: FsSnoopRequest): string =
  ## The message `startMonitor` raises for `request`, or "<started>" when it
  ## starts (the monitor is then finished at once).
  try:
    var handle = startMonitor(request)
    discard finishMonitor(handle)
    "<started>"
  except CatchableError as err:
    err.msg

suite "the stdio capture, as the hosting process sees it":
  let work = getTempDir() / ("io-mon-capture-stdio-host-" &
    $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let shimLib =
    when defined(macosx): buildPrivateMacosShim(repoRoot)
    else: buildPrivateLinuxShim(repoRoot)
  require fileExists(shimLib)
  # The host resolves its injected library from its own environment.
  putEnv("REPRO_MONITOR_SHIM_LIB", shimLib)

  test "the merged output goes to the capture file and none to the host's streams; the status is unchanged":
    let capture = work / "markers.txt"
    let hostStreams = work / "host-streams.txt"
    var res: MonitorResult
    withHostStreamsIn(hostStreams):
      res = runMonitored(captureRequest(work, "markers",
        @["/bin/sh", "-c", "echo " & markerOut & "; echo " & markerErr &
          " >&2; exit 7"], capture))
    let reached = readFile(hostStreams)
    checkpoint("the host's streams got <<" & reached & ">>")
    check res.exitCode == 7
    check readFile(capture) == markerOut & "\n" & markerErr & "\n"
    check markerOut notin reached
    check markerErr notin reached

  test "every descriptor the host holds while a captured root runs is close-on-exec":
    let before = openDescriptors()
    var handle = startMonitor(captureRequest(work, "cloexec",
      @["/bin/sh", "-c", "sleep 1"], work / "cloexec.txt"))
    let added = openDescriptors().filterIt(it notin before)
    let leaking = added.filterIt(inheritable(it))
    checkpoint("descriptors the start added: " & describe(added))
    checkpoint("of which inheritable: " & describe(leaking))
    # At least the capture's pipe and its file.
    check added.len >= 2
    check leaking.len == 0
    let res = finishMonitor(handle)
    check res.exitCode == 0
    let left = openDescriptors().filterIt(it notin before)
    checkpoint("descriptors left after the release: " & describe(left))
    check left.len == 0

  test "a captured command that cannot be started leaves no descriptor behind, and fails as without the capture":
    let notExecutable = work / "not-executable"
    writeFile(notExecutable, "#!/bin/sh\nexit 0\n")
    setFilePermissions(notExecutable, {fpUserRead, fpUserWrite})
    for command in [work / "no-such-command",
                    "io-mon-no-such-command-on-the-path",
                    notExecutable]:
      var plain = captureRequest(work, "unstartable-plain", @[command])
      plain.captureChildStdio = false
      let plainError = startError(plain)
      let before = openDescriptors()
      var errors: seq[string]
      for attempt in 1 .. 5:
        errors.add startError(captureRequest(work, "unstartable", @[command],
          work / "unstartable.txt"))
      let left = openDescriptors().filterIt(it notin before)
      checkpoint(command & ": without the capture: " & plainError)
      checkpoint(command & ": with it: " & $errors)
      checkpoint(command & ": left behind: " & describe(left))
      check plainError != "<started>"
      check errors.allIt(it == plainError)
      check left.len == 0

  test "the capture stops at release without waiting for a descendant that keeps the pipe open":
    let capture = work / "detached.txt"
    let pidFile = work / "detached.pid"
    let started = epochTime()
    let res = runMonitored(captureRequest(work, "detached",
      @["/bin/sh", "-c", "echo A; sleep " & $detachedSeconds & " & echo $! > " &
        quoteShell(pidFile) & "; echo B"], capture))
    let elapsed = epochTime() - started
    killRecorded(pidFile)
    checkpoint("the run took " & formatFloat(elapsed, ffDecimal, 2) & " s")
    check fileExists(pidFile)
    check res.exitCode == 0
    check elapsed < detachedSeconds / 2
    check readFile(capture) == "A\nB\n"

  test "a capture file whose directory cannot be created fails the start, naming the capture file":
    let blocker = work / "a-file"
    writeFile(blocker, "")
    let capture = blocker / "sub" / "cap.txt"
    let ranMarker = work / "uncreatable-ran"
    let message = startError(captureRequest(work, "uncreatable",
      @["/bin/sh", "-c", "touch " & quoteShell(ranMarker)], capture))
    checkpoint("the start failed with: " & message)
    check "stdio capture file" in message
    check capture in message
    check not fileExists(ranMarker)

  test "a root whose exit status cannot be read still has its capture stopped":
    # Without the capture the same failure leaves the monitor's own state
    # behind (the release is never reached), so the capture is measured
    # against that: it must add nothing to it. The root leaves a descendant
    # holding the pipe open, so the drain cannot end by itself at end of file.
    proc failingRun(work, name: string; capture: bool): string =
      let pidFile = work / (name & ".pid")
      var request = captureRequest(work, name, @["/bin/sh", "-c",
        "echo lost; sleep " & $detachedSeconds & " & echo $! > " &
        quoteShell(pidFile)], (if capture: work / (name & ".txt") else: ""))
      request.captureChildStdio = capture
      try:
        discard runMonitored(request)
        result = "<no error>"
      except CatchableError as err:
        result = err.msg
      killRecorded(pidFile)

    var fds0, fds1, fds2: seq[cint]
    var threads0, threads1, threads2: int
    var plainError, captureError: string
    discard signal(SIGCHLD, SIG_IGN)
    try:
      fds0 = openDescriptors()
      threads0 = threadCount()
      plainError = failingRun(work, "wait-fails-plain", false)
      fds1 = openDescriptors()
      threads1 = threadCount()
      captureError = failingRun(work, "wait-fails-capture", true)
      fds2 = openDescriptors()
      threads2 = threadCount()
    finally:
      discard signal(SIGCHLD, SIG_DFL)
    let plainLeft = fds1.filterIt(it notin fds0)
    let captureLeft = fds2.filterIt(it notin fds1)
    checkpoint("without the capture: " & plainError & "; left " &
      describe(plainLeft) & "threads +" & $(threads1 - threads0))
    checkpoint("with the capture: " & captureError & "; left " &
      describe(captureLeft) & "threads +" & $(threads2 - threads1))
    # The premise: the wait fails, with and without the capture.
    check plainError != "<no error>"
    check captureError == plainError
    check captureLeft.len == plainLeft.len
    check threads2 - threads1 == threads1 - threads0

  removeDir(work)
