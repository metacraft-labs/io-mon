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
## ONE OWNER PER DESCRIPTOR. Right after the spawn the host's two pipe ends
## pass from `osproc` to this module (`startStdioCapture`), and the monitor
## never calls `osproc.close` on a captured root. So each is closed exactly
## once, with `close`: the standard input's write end at once, the output's
## read end when the capture stops. (`osproc.close` would close that read end
## twice, as stdout and again as stderr, since `poStdErrToStdOut` makes them
## one descriptor; the second close fails, or closes a descriptor another
## thread was just given the same number for.) No stream is opened on either
## end, so there is no `fdopen` that can fail and leave one open.
##
## THE SPAWN WINDOW. `osproc` creates its pipes without close-on-exec, before
## `posix_spawnp`, and this module can mark or close the host's ends only
## after it. A command spawned by another thread in between inherits them:
## the first command's standard input then never reaches end of file while
## the other one runs. Every POSIX root spawn of `fs_snoop` therefore runs
## inside `withRootSpawnLock`, from before `startProcess` until the pipe ends
## are closed or close-on-exec, so no two monitors of one host can meet in
## that window, whatever their threads. A spawn the host makes itself, outside
## io-mon, does not take the lock and can still inherit them; closing that
## needs `osproc` to create the pipes close-on-exec (`pipe2(O_CLOEXEC)`).
##
## A COMMAND THAT CANNOT START. `osproc` does not close the three pipes when
## `posix_spawnp` fails either, so a captured command that cannot be started
## would leave six descriptors in the host each time. `checkSpawnable`
## therefore resolves the command the way `posix_spawnp` does before anything
## is created, and raises the error `startProcess` raises for it: no
## executable file at the path or on the search path (ENOENT), or only files
## that cannot be executed (EACCES). A spawn that fails for any other reason,
## or loses a race with the file's removal, still leaves them; that too needs
## `osproc` to close its pipes.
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
## The drain is a POSIX thread (`pthread_create`) that calls nothing but the C
## library: it allocates nothing, raises nothing and keeps no Nim stack frames.
## A program that imports io-mon therefore needs no `--threads:on` for it.
##
## THE STOP. The drain ends at end of file (no process holds the write end any
## more), or when the monitor is released, after the root has been reaped. On
## release it takes what is already in the pipe and returns, without waiting
## for end of file: a descendant may outlive the root and keep the write end
## open, so end of file is not a completion condition (nor is it on the Windows
## arm). A descendant that writes after that gets EPIPE, or SIGPIPE, as it
## would from any reader that has gone. When the root cannot be waited for at
## all (`waitpid` fails with ECHILD), the monitor stops the capture there,
## since the release is not reached on that path.
##
## The drain only reads. The command's exit status is read from the process
## exactly as without the capture.

when not (defined(linux) or defined(macosx)):
  {.error: "io_mon/stdio_capture is the Linux and macOS capture".}

import std/[locks, os, osproc, posix, strutils]

when defined(linux):
  # `pthread_create` is in the C library itself from glibc 2.34 on. Before
  # that it is in libpthread, which a program built without `--threads:on`
  # does not link otherwise.
  {.passl: "-lpthread".}

const
  DrainBufferBytes = 8192
    ## The drain's read buffer, the size the Windows arm drains with.
  DefaultSpawnPath =
    when defined(macosx): "/usr/bin:/bin"
    else: "/bin:/usr/bin"
    ## The search path `posix_spawnp` uses when PATH is not set: `_PATH_DEFPATH`
    ## on macOS, glibc's `_CS_PATH`.

var FIONREAD {.importc: "FIONREAD", header: "<sys/ioctl.h>".}: culong
var AT_FDCWD {.importc: "AT_FDCWD", header: "<fcntl.h>".}: cint
var AT_EACCESS {.importc: "AT_EACCESS", header: "<fcntl.h>".}: cint
proc faccessat(dirfd: cint; path: cstring; mode, flags: cint): cint {.
  importc, header: "<unistd.h>".}

type
  DrainState = object
    ## Shared by the host and its drain thread. Allocated outside the monitor
    ## handle, which is moved while the thread runs.
    pipeFd: cint      ## The read end of the command's output pipe.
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
    thread: Pthread
    draining: bool    ## `thread` runs and has not been joined.

var rootSpawnLock: Lock
initLock(rootSpawnLock)

template withRootSpawnLock*(body: untyped) =
  ## Run `body`, a POSIX root spawn and, for a captured root, its
  ## `startStdioCapture`, while no other monitor of this process is inside
  ## the same window (see THE SPAWN WINDOW above).
  acquire(rootSpawnLock)
  try:
    body
  finally:
    release(rootSpawnLock)

proc stdioSpawnOptions*(capture: bool): set[ProcessOption] =
  ## The `startProcess` options of a monitored root: the host's own streams,
  ## or, with `capture`, the one pipe this module drains.
  if capture: {poUsePath, poStdErrToStdOut}
  else: {poUsePath, poParentStreams}

proc spawnTargetError(command, cwd: string): OSErrorCode =
  ## What `posix_spawnp` reports for `command` when it is started in `cwd`
  ## (`osproc` changes to `cwd` before it spawns): 0 when the command
  ## resolves to a regular file this process may execute. A name with a slash
  ## is the file itself; any other name is looked up in each PATH directory,
  ## an empty entry meaning the working directory, and a file found there
  ## that cannot be executed is skipped, but makes the error EACCES rather
  ## than ENOENT.
  proc anchored(path: string): string =
    if path.isAbsolute or cwd.len == 0: path else: cwd / path
  proc executable(path: string): bool =
    var st: Stat
    stat(cstring(path), st) == 0 and S_ISREG(st.st_mode) and
      faccessat(AT_FDCWD, cstring(path), X_OK, AT_EACCESS) == 0
  if command.len == 0:
    return OSErrorCode(ENOENT)
  if '/' in command:
    let path = anchored(command)
    var st: Stat
    if stat(cstring(path), st) != 0:
      return OSErrorCode(errno)
    return (if executable(path): OSErrorCode(0) else: OSErrorCode(EACCES))
  let search = if existsEnv("PATH"): getEnv("PATH") else: DefaultSpawnPath
  var denied = false
  for entry in search.split(':'):
    let path = anchored(if entry.len == 0: command else: entry / command)
    if executable(path):
      return OSErrorCode(0)
    var st: Stat
    if stat(cstring(path), st) == 0:
      denied = true
  if denied: OSErrorCode(EACCES) else: OSErrorCode(ENOENT)

proc checkSpawnable*(command, cwd: string) =
  ## Before a captured spawn: raise the `OSError` `startProcess` raises when
  ## `posix_spawnp` cannot find `command` started in `cwd`, or finds no
  ## file it may execute, before `osproc` creates pipes it would not close
  ## (see A COMMAND THAT CANNOT START above).
  let code = spawnTargetError(command, cwd)
  if code != OSErrorCode(0):
    raiseOSError(code, command)

{.push stackTrace: off, lineTrace: off, checks: off, profiler: off,
       raises: [].}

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

proc drainMain(arg: pointer): pointer {.noconv.} =
  ## The drain thread. It calls only the C library (see THE DRAIN above).
  let d = cast[ptr DrainState](arg)
  var buf: array[DrainBufferBytes, byte]
  var fds: array[2, TPollfd]
  fds[0].fd = d.pipeFd
  fds[0].events = POLLIN
  fds[1].fd = d.wakeRead
  fds[1].events = POLLIN
  while true:
    fds[0].revents = 0
    fds[1].revents = 0
    if poll(addr fds[0], Tnfds(2), -1) < 0:
      let err = errno
      if err == EINTR or err == EAGAIN or err == ENOMEM:
        continue
      return nil
    if fds[1].revents != 0:
      takeBuffered(d, buf)
      return nil
    if fds[0].revents != 0:
      let got = posix.read(d.pipeFd, addr buf[0], buf.len)
      if got > 0:
        keep(d, buf, got)
      elif got == 0:
        return nil           # end of file: nothing holds the write end
      else:
        let err = errno
        if err != EINTR and err != EAGAIN:
          return nil

{.pop.}

proc closeIfOpen(fd: var cint) =
  if fd >= 0:
    discard posix.close(fd)
    fd = -1

proc closeOnExec(fd: cint) =
  discard fcntl(fd, F_SETFD, fcntl(fd, F_GETFD) or FD_CLOEXEC)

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
  ## Right after `p` was started with `stdioSpawnOptions(true)`, still inside
  ## `withRootSpawnLock`: take the host's ends of its pipes from `osproc`
  ## (see ONE OWNER PER DESCRIPTOR above), end its standard input and start
  ## draining its output. Never call `osproc.close` on `p` after this.
  ##
  ## When the drain cannot start, the read end is closed before this raises,
  ## so the command's writes fail instead of blocking a host that is about to
  ## wait for it.
  let d = c.state
  doAssert d != nil, "startStdioCapture before openStdioCapture"
  discard posix.close(cint(p.inputHandle))
  d.pipeFd = cint(p.outputHandle)
  closeOnExec(d.pipeFd)
  discard fcntl(d.pipeFd, F_SETFL, fcntl(d.pipeFd, F_GETFL) or O_NONBLOCK)
  var failure = ""
  var wake: array[0..1, cint]
  if pipe(wake) != 0:
    failure = osErrorMsg(osLastError())
  else:
    d.wakeRead = wake[0]
    d.wakeWrite = wake[1]
    closeOnExec(d.wakeRead)
    closeOnExec(d.wakeWrite)
    let started = pthread_create(addr c.thread, nil, drainMain, d)
    if started == 0:
      c.draining = true
    else:
      failure = osErrorMsg(OSErrorCode(started))
  if failure.len > 0:
    closeIfOpen(d.pipeFd)
    closeIfOpen(d.wakeRead)
    closeIfOpen(d.wakeWrite)
    raise newException(OSError,
      "cannot drain the monitored command's captured output: " & failure)

proc stopStdioCapture*(c: var StdioCapture) =
  ## Stop the drain (it takes what is already in the pipe first), and close
  ## the capture. Idempotent; a no-op for a monitor without a capture. Call it
  ## only once the root is gone: after it has been reaped, or when it can no
  ## longer be waited for (`stopStdioCaptureIfRootLost`).
  let d = c.state
  if d == nil:
    return
  if c.draining:
    var one = 1'u8
    while posix.write(d.wakeWrite, addr one, 1) < 0 and errno == EINTR:
      discard
    discard pthread_join(c.thread, nil)
    c.draining = false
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

proc stopStdioCaptureIfRootLost*(c: var StdioCapture; err: ref OSError) =
  ## Waiting for the root failed with `err`. ECHILD means the root is not
  ## this process's child to wait for any more (in a host that ignores
  ## SIGCHLD the kernel reaps it), so it is gone and the capture is stopped.
  ## Any other failure (EINTR) leaves the root running, and the capture with
  ## it, for the wait that is tried again.
  if err.errorCode == ECHILD:
    stopStdioCapture(c)
