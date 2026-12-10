## The capture of a monitored command's merged standard output and error on
## Linux and macOS: `FsSnoopRequest.captureChildStdio` and `captureStdioPath`,
## the `--capture-stdio` and `--capture-stdio-path PATH` flags of `io-mon run`
## (docs/usage.md). The Windows arm captures inside
## `stackable_hooks/windows_injector.runWithMonitorShim`; this module is what
## the two POSIX spawns in `fs_snoop` use instead of inheriting the host's
## streams.
##
## THE SPAWN. `stdioSpawnOptions(true)` starts the command through
## `osproc.startProcess` with `poStdErrToStdOut` and without `poParentStreams`,
## the launch the reprobuild engine itself uses for an action. The command's
## stdout and stderr are then the write end of ONE pipe, so what it wrote to
## the two streams is kept in the order it wrote it, as a terminal shows it.
## `osproc` also gives the command a pipe as its standard input. The host sends
## nothing on it and closes its end at once, so a command that reads its
## standard input reads end of file instead of waiting for input that will
## never come.
##
## THE DRAIN. A thread of the host reads the pipe through an 8 KiB buffer from
## the moment the command starts, and writes what it reads to the capture file,
## or discards it when there is none. It does not depend on the host polling
## the monitor, so a command that writes more than a pipe holds never blocks on
## the capture, whatever the host is doing: running other monitors, waiting for
## the root, or waiting out the detached-descendant grace in `finishMonitor`. A
## capture file that stops taking bytes (a full disk) is not written again, and
## the drain goes on reading. The host reports that once, on its own stderr,
## when the capture stops.
##
## THE STOP. The drain ends at end of file (no process holds the write end any
## more), or when the monitor is released, after the root has been reaped. On
## release it takes what is already in the pipe and returns, without waiting
## for end of file: a descendant may outlive the root and keep the write end
## open, so end of file is not a completion condition (nor is it on the Windows
## arm). A descendant that writes after that gets EPIPE, or SIGPIPE, as it
## would from any reader that has gone.
##
## The drain only reads. The command's exit status is read from the process
## exactly as without the capture.
##
## `osproc` creates its pipes without close-on-exec. The host's own ends are
## marked close-on-exec right after the spawn, so a command the host starts
## later (another monitor's tree) does not hold them. `osproc.close` closes the
## merged pipe's read end once as stdout and once more as stderr; that second
## close is `osproc`'s, the same for every caller that merges the two streams.

when not (defined(linux) or defined(macosx)):
  {.error: "io_mon/stdio_capture is the Linux and macOS capture".}

import std/[os, osproc, posix, streams, typedthreads]

const DrainBufferBytes = 8192
  ## The drain's read buffer, the size the Windows arm drains with.

var FIONREAD {.importc: "FIONREAD", header: "<sys/ioctl.h>".}: culong

type
  DrainState = object
    ## Shared by the host and its drain thread. Allocated outside the monitor
    ## handle, which is moved while the thread runs.
    pipeFd: cint      ## The drain's own descriptor of the pipe's read end.
    fileFd: cint      ## The capture file, or -1: read and discard.
    wakeRead: cint    ## Polled by the drain: readable means "stop".
    wakeWrite: cint   ## Written once, by `stopStdioCapture`.
    writeErrno: cint  ## Why the capture file stopped taking bytes; 0 if it
                      ## did not.

  StdioCapture* = object
    ## One monitor's capture. The zero value is "no capture". The monitor
    ## handle owns it and stops it when the monitor is released.
    path: string
    state: ptr DrainState
    thread: ptr Thread[ptr DrainState]

proc stdioSpawnOptions*(capture: bool): set[ProcessOption] =
  ## The `startProcess` options of a monitored root: the host's own streams,
  ## or, with `capture`, the one pipe this module drains.
  if capture: {poUsePath, poStdErrToStdOut}
  else: {poUsePath, poParentStreams}

proc keep(d: ptr DrainState; buf: var array[DrainBufferBytes, byte];
          n: int) =
  ## Write `n` bytes of `buf` to the capture file, unless there is none or it
  ## has already failed.
  if d.fileFd < 0 or d.writeErrno != 0:
    return
  var done = 0
  while done < n:
    let wrote = posix.write(d.fileFd, addr buf[done], n - done)
    if wrote > 0:
      done += wrote
    elif wrote < 0 and errno == EINTR:
      continue
    else:
      d.writeErrno = if wrote < 0: errno else: EIO
      return

proc takeBuffered(d: ptr DrainState;
                  buf: var array[DrainBufferBytes, byte]) =
  ## Read what is in the pipe now, and no more, so a descendant that keeps
  ## writing cannot hold the drain here.
  var pending: cint = 0
  if ioctl(d.pipeFd, uint(FIONREAD), addr pending) != 0:
    return
  var remaining = int(pending)
  while remaining > 0:
    let got = posix.read(d.pipeFd, addr buf[0], min(buf.len, remaining))
    if got > 0:
      keep(d, buf, got)
      remaining -= got
    elif got < 0 and errno == EINTR:
      continue
    else:
      return

proc drainMain(d: ptr DrainState) {.thread.} =
  var buf: array[DrainBufferBytes, byte]
  var fds: array[2, TPollfd]
  fds[0].fd = d.pipeFd
  fds[0].events = POLLIN
  fds[1].fd = d.wakeRead
  fds[1].events = POLLIN
  while true:
    fds[0].revents = 0
    fds[1].revents = 0
    if poll(addr fds[0], Tnfds(fds.len), -1) < 0:
      if errno in [EINTR, EAGAIN, ENOMEM]:
        continue
      return
    if fds[1].revents != 0:
      takeBuffered(d, buf)
      return
    if fds[0].revents != 0:
      let got = posix.read(d.pipeFd, addr buf[0], buf.len)
      if got > 0:
        keep(d, buf, got)
      elif got == 0:
        return               # end of file: nothing holds the write end
      elif errno notin [EINTR, EAGAIN]:
        return

proc closeIfOpen(fd: var cint) =
  if fd >= 0:
    discard posix.close(fd)
    fd = -1

proc openStdioCapture*(c: var StdioCapture; path: string) =
  ## Before the spawn: prepare the capture, and create or truncate the capture
  ## file at `path` (resolved against the host's working directory, never the
  ## command's) when one is given. Raises `IOError` when that file cannot be
  ## opened, before anything is started, rather than run the command and lose
  ## the output the caller asked to keep.
  c.path = path
  c.state = createShared(DrainState)
  c.state.pipeFd = -1
  c.state.fileFd = -1
  c.state.wakeRead = -1
  c.state.wakeWrite = -1
  if path.len > 0:
    let fd = posix.open(cstring(path),
      O_WRONLY or O_CREAT or O_TRUNC or O_CLOEXEC, Mode(0o666))
    if fd < 0:
      raise newException(IOError, "cannot open the stdio capture file " &
        path & ": " & osErrorMsg(osLastError()))
    c.state.fileFd = fd

proc startStdioCapture*(c: var StdioCapture; p: Process) =
  ## Right after `p` was started with `stdioSpawnOptions(true)`: end the
  ## command's standard input and start draining its output.
  ##
  ## When the drain cannot start, every read end the host holds is closed
  ## before this raises, so the command's writes fail instead of blocking a
  ## host that is about to wait for it.
  let d = c.state
  doAssert d != nil, "startStdioCapture before openStdioCapture"
  try:
    p.inputStream.close()
  except CatchableError:
    discard
  let hostEnd = cint(p.outputHandle)
  discard fcntl(hostEnd, F_SETFD, FD_CLOEXEC)
  d.pipeFd = fcntl(hostEnd, F_DUPFD_CLOEXEC, 0)
  var failure = ""
  if d.pipeFd < 0:
    failure = osErrorMsg(osLastError())
  else:
    discard fcntl(d.pipeFd, F_SETFL, fcntl(d.pipeFd, F_GETFL) or O_NONBLOCK)
    var wake: array[0..1, cint]
    if pipe(wake) != 0:
      failure = osErrorMsg(osLastError())
    else:
      d.wakeRead = wake[0]
      d.wakeWrite = wake[1]
      discard fcntl(d.wakeRead, F_SETFD, FD_CLOEXEC)
      discard fcntl(d.wakeWrite, F_SETFD, FD_CLOEXEC)
      c.thread = createShared(Thread[ptr DrainState])
      try:
        createThread(c.thread[], drainMain, d)
      except ResourceExhaustedError as err:
        freeShared(c.thread)
        c.thread = nil
        failure = err.msg
  if failure.len > 0:
    closeIfOpen(d.pipeFd)
    try:
      p.outputStream.close()
    except CatchableError:
      discard
    raise newException(OSError,
      "cannot drain the monitored command's captured output: " & failure)

proc stopStdioCapture*(c: var StdioCapture) =
  ## Stop the drain (it takes what is already in the pipe first), and close
  ## the capture. Idempotent; a no-op for a monitor without a capture. Call it
  ## only after the root has been reaped.
  let d = c.state
  if d == nil:
    return
  if c.thread != nil:
    var one = 1'u8
    while posix.write(d.wakeWrite, addr one, 1) < 0 and errno == EINTR:
      discard
    joinThread(c.thread[])
    freeShared(c.thread)
    c.thread = nil
  closeIfOpen(d.pipeFd)
  closeIfOpen(d.wakeRead)
  closeIfOpen(d.wakeWrite)
  closeIfOpen(d.fileFd)
  let failed = d.writeErrno
  freeShared(d)
  c.state = nil
  if failed != 0:
    try:
      stderr.writeLine("io-mon: warning: the captured output could not all " &
        "be written to " & c.path & ": " & osErrorMsg(OSErrorCode(failed)))
    except CatchableError:
      discard
