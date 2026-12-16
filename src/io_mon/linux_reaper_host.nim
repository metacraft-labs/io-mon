## The host side of the per-monitor reaper (Linux). The reaper itself, and the
## protocol, are in `hooks/linux_reaper.c`; the contract is in
## docs/contributors/architecture.md, "Processes killed by a fault signal".
##
## The host never runs code of its own between fork and exec: the reaper is
## started with `posix_spawn`. It needs exactly two descriptors, and a
## multi-threaded host spawns other children concurrently, so both are created
## close-on-exec and moved to fd >= 10, and only this spawn's file actions
## make them inheritable, in the child, at the same numbers
## (`posix_spawn_file_actions_adddup2(fd, fd)` clears close-on-exec in the
## child; glibc >= 2.29), which the reaper is told in its argv. No other child
## of the host can hold the report pipe's write end, so no other process can
## write a record into it, and its end-of-file means the reaper is gone. And no
## descriptor the host meant its root to inherit is displaced: the root gets
## the host's inheritable descriptors exactly as `osproc` gave them.

when defined(linux):
  import std/[os, posix, times]

  const
    ReaperFrameSize = 40
    FrameRoot = 1'u32
    FrameSpawn = 2'u32
    FrameExit = 3'u32
    FrameDeath = 4'u32
    FrameSurvivor = 5'u32
    FrameDetached = 6'u32
    FrameCancelled = 7'u32
    FrameEmpty = 8'u32
    FrameHostLost = 9'u32
    FrameReady = 10'u32
    SysPidfdOpen = 434
    SysPidfdSendSignal = 424

  type
    ReaperUnavailable* = object of OSError
      ## The shim file could not be run as the reaper (not executable, a
      ## file system that refuses to execute it, or a file that runs but ends
      ## before it is ready to start the root). No root was started.
    ReaperDeath* = object
      pid*: int64
      signal*: int
    ReaperSurvivor* = object
      pid*: int64
      comm*: string
    ReaperLink* = object
      ## One reaper, owned by one monitor handle.
      pid*: Pid                ## the reaper's pid; 0 when there is none
      pidfd: cint              ## a pidfd of the reaper, -1 when unavailable
      report: cint             ## the report pipe's read end, -1 once closed
      pending: string          ## bytes of an incomplete frame
      rootPid*: int64
      readySeen*: bool         ## READY: from here on a root may exist
      rootSeen*, exitSeen*, emptySeen*: bool
      detached*, cancelled*, hostLost*, eof*: bool
      rawStatus*: cint         ## the root's raw wait status (EXIT)
      spawnErrno*: int         ## SPAWN: why the root could not start
      spawnStage*: int         ## 1 chdir, 2 exec, 0 fork
      deaths*: seq[ReaperDeath]
      survivors*: seq[ReaperSurvivor]
      reaped*: bool
      reaperStatus*: cint      ## the reaper's own raw wait status

  proc c_syscall(n: clong): clong {.importc: "syscall", varargs,
    header: "<unistd.h>".}
  proc c_pipe2(fds: var array[2, cint]; flags: cint): cint {.
    importc: "pipe2", header: "<unistd.h>".}
  var O_CLOEXEC_C {.importc: "O_CLOEXEC", header: "<fcntl.h>".}: cint
  var F_DUPFD_CLOEXEC_C {.importc: "F_DUPFD_CLOEXEC", header: "<fcntl.h>".}: cint

  proc active*(link: ReaperLink): bool = link.pid > 0

  proc highCloexec(fd: cint): cint =
    ## `fd` moved to a number >= 10, still close-on-exec, so the file actions
    ## below can never overwrite one source with the other.
    result = fcntl(fd, F_DUPFD_CLOEXEC_C, 10.cint)
    let saved = errno
    discard posix.close(fd)
    if result < 0:
      errno = saved
      raiseOSError(osLastError(), "io-mon reaper: cannot move a descriptor")

  proc parseFrames(link: var ReaperLink) =
    var at = 0
    while link.pending.len - at >= ReaperFrameSize:
      var kind: uint32
      var a: int32
      var pid, b: int64
      copyMem(addr kind, addr link.pending[at], 4)
      copyMem(addr a, addr link.pending[at + 4], 4)
      copyMem(addr pid, addr link.pending[at + 8], 8)
      copyMem(addr b, addr link.pending[at + 16], 8)
      var comm = ""
      for i in 0 ..< 16:
        let c = link.pending[at + 24 + i]
        if c == '\0': break
        comm.add c
      at += ReaperFrameSize
      case kind
      of FrameRoot:
        link.rootSeen = true
        link.rootPid = pid
      of FrameSpawn:
        link.spawnErrno = int(a)
        link.spawnStage = int(b)
      of FrameExit:
        link.exitSeen = true
        link.rawStatus = cint(b)
      of FrameDeath:
        link.deaths.add ReaperDeath(pid: pid, signal: int(a))
      of FrameSurvivor:
        link.survivors.add ReaperSurvivor(pid: pid, comm: comm)
      of FrameDetached:
        link.detached = true
      of FrameCancelled:
        link.cancelled = true
      of FrameEmpty:
        link.emptySeen = true
      of FrameHostLost:
        link.hostLost = true
      of FrameReady:
        link.readySeen = true
      else:
        # Nothing but the reaper can write this pipe, so an unknown frame is
        # a defect, not an attack. It is not silently skipped: it ends the
        # link, which the monitor reports as a lost reaper.
        link.eof = true
        discard posix.close(link.report)
        link.report = -1
        return
    link.pending = link.pending[at .. ^1]

  proc readFrames*(link: var ReaperLink; timeoutMs: int) =
    ## Reads what the reaper has written, waiting up to `timeoutMs` (-1:
    ## without limit) for the first byte. Sets `eof` when the reaper is gone.
    if link.report < 0:
      return
    var pfd = TPollfd(fd: link.report, events: POLLIN)
    let r = posix.poll(addr pfd, 1, cint(timeoutMs))
    if r < 0:
      if errno == EINTR: return
      raiseOSError(osLastError(), "io-mon reaper: poll")
    if r == 0:
      return
    var buf: array[4096, char]
    while true:
      let n = posix.read(link.report, addr buf[0], buf.len)
      if n > 0:
        let start = link.pending.len
        link.pending.setLen(start + n)
        copyMem(addr link.pending[start], addr buf[0], n)
        continue
      if n == 0:
        link.eof = true
        discard posix.close(link.report)
        link.report = -1
      elif errno == EINTR:
        continue
      # EAGAIN: everything written so far has been read.
      break
    parseFrames(link)

  type ReaperDone* = proc (l: ReaperLink): bool {.nimcall, noSideEffect,
    raises: [].}

  proc readUntil*(link: var ReaperLink; done: ReaperDone;
                  timeoutMs: int): bool =
    ## Reads until `done` holds or the reaper is gone, for at most
    ## `timeoutMs` (-1: without limit). True when `done` holds.
    let deadline = if timeoutMs < 0: 0.0 else: epochTime() + timeoutMs / 1000
    while not done(link):
      if link.eof:
        return false
      var wait = -1
      if timeoutMs >= 0:
        let left = deadline - epochTime()
        if left <= 0: return done(link)
        wait = max(1, int(left * 1000))
      readFrames(link, wait)
    true

  proc signalReaper*(link: ReaperLink; sig: cint) =
    ## Through the reaper's pidfd, or its pid: either way the reaper is this
    ## process's own unreaped child, so neither can name another process.
    if link.reaped or link.pid <= 0:
      return
    if link.pidfd >= 0 and
       c_syscall(SysPidfdSendSignal, clong(link.pidfd), clong(sig), nil,
                 0.clong) == 0:
      return
    discard posix.kill(link.pid, sig)

  proc reap*(link: var ReaperLink) =
    ## Waits for the reaper itself. Only after its report reached EOF, which
    ## means it has exited, so this does not block for long.
    if link.reaped or link.pid <= 0:
      return
    var status: cint
    while true:
      let r = posix.waitpid(link.pid, status, 0)
      if r == link.pid:
        link.reaperStatus = status
        break
      if r < 0 and errno == EINTR:
        continue
      break
    link.reaped = true
    if link.pidfd >= 0:
      discard posix.close(link.pidfd)
      link.pidfd = -1
    if link.report >= 0:
      discard posix.close(link.report)
      link.report = -1

  proc detach*(link: var ReaperLink) =
    ## Ends the reaper, leaving whatever is still alive running: it reports
    ## the deaths it has seen and the live subtrees (`survivors`), then exits.
    if not link.active or link.reaped:
      return
    if not link.eof:
      signalReaper(link, SIGUSR1)
      discard readUntil(link, proc (l: ReaperLink): bool = l.eof, -1)
    reap(link)

  proc cancel*(link: var ReaperLink) =
    ## Kills the tree: the reaper signals the root's group while the root is
    ## unreaped, then each of its own unreaped children, until none is left.
    if not link.active or link.reaped or link.eof:
      return
    signalReaper(link, SIGTERM)

  proc encodePlan(path, cwd: string; argv, env: openArray[string]): string =
    var body = $getCurrentProcessId() & '\0' & path & '\0' & cwd & '\0' &
      $argv.len & '\0'
    for a in argv: body.add a & '\0'
    body.add $env.len & '\0'
    for e in env: body.add e & '\0'
    result = newString(8)
    var n = uint64(body.len)
    copyMem(addr result[0], addr n, 8)
    result.add body

  proc spawnReaper*(shim, path, cwd: string; argv, env: openArray[string]):
      ReaperLink =
    ## Starts the reaper (the shim file, run directly) and has it start the
    ## root: `path` with `argv` and exactly `env`, in `cwd`. Returns once the
    ## root exists. Raises `OSError` when the root could not be started, with
    ## the errno the start failed with, as `osproc.startProcess` does.
    for s in [path, cwd]:
      if '\0' in s:
        raise newException(OSError, "io-mon reaper: a NUL in the root's path")
    for a in argv:
      if '\0' in a:
        raise newException(OSError, "io-mon reaper: a NUL in an argument")
    for e in env:
      if '\0' in e:
        raise newException(OSError, "io-mon reaper: a NUL in the environment")
    let plan = encodePlan(path, cwd, argv, env)
    var planFds, reportFds: array[2, cint]
    if c_pipe2(planFds, O_CLOEXEC_C) != 0:
      raiseOSError(osLastError(), "io-mon reaper: pipe")
    if c_pipe2(reportFds, O_CLOEXEC_C) != 0:
      let saved = osLastError()
      discard posix.close(planFds[0])
      discard posix.close(planFds[1])
      raiseOSError(saved, "io-mon reaper: pipe")
    let planRead = highCloexec(planFds[0])
    let planWrite = planFds[1]
    let reportRead = reportFds[0]
    let reportWrite = highCloexec(reportFds[1])
    var actions: Tposix_spawn_file_actions
    discard posix_spawn_file_actions_init(actions)
    discard posix_spawn_file_actions_adddup2(actions, planRead, planRead)
    discard posix_spawn_file_actions_adddup2(actions, reportWrite, reportWrite)
    # No attributes: the reaper gets this thread's signal mask and this
    # process's dispositions, as `osproc.startProcess`'s fork gave the root,
    # and hands both on to the root.
    var attr: Tposix_spawnattr
    discard posix_spawnattr_init(attr)
    var argvC = allocCStringArray(["io-mon-reaper", $planRead, $reportWrite])
    var envC = allocCStringArray([])
    var pid: Pid
    let rc = posix_spawn(pid, shim.cstring, actions, attr, argvC, envC)
    discard posix_spawnattr_destroy(attr)
    discard posix_spawn_file_actions_destroy(actions)
    deallocCStringArray(argvC)
    deallocCStringArray(envC)
    discard posix.close(planRead)
    discard posix.close(reportWrite)
    if rc != 0:
      discard posix.close(planWrite)
      discard posix.close(reportRead)
      if rc in [EACCES, ENOEXEC, EPERM]:
        raise newException(ReaperUnavailable, shim & " cannot be run (" &
          osErrorMsg(OSErrorCode(rc)) & ")")
      raiseOSError(OSErrorCode(rc), "io-mon reaper: cannot run " & shim)
    result.pid = pid
    result.report = reportRead
    # Non-blocking: `readFrames` reads until the pipe is empty, and
    # `pollMonitor` must never wait for the reaper's next frame.
    discard fcntl(reportRead, F_SETFL, fcntl(reportRead, F_GETFL) or O_NONBLOCK)
    result.pidfd = cint(c_syscall(SysPidfdOpen, clong(pid), 0.clong))
    if result.pidfd < 0:
      result.pidfd = -1
    # The plan. A reaper that died early makes this EPIPE; SIGPIPE is not
    # raised for it (MSG_NOSIGNAL does not apply to a pipe, so it is ignored
    # around the write).
    var written = 0
    var old, ignore: Sigaction
    ignore.sa_handler = SIG_IGN
    discard sigemptyset(ignore.sa_mask)
    discard sigaction(SIGPIPE, ignore, old)
    while written < plan.len:
      let n = posix.write(planWrite, unsafeAddr plan[written],
                          plan.len - written)
      if n > 0:
        written += n
      elif n < 0 and errno == EINTR:
        continue
      else:
        break
    discard sigaction(SIGPIPE, old, nil)
    discard posix.close(planWrite)
    discard readUntil(result,
      proc (l: ReaperLink): bool = l.rootSeen or l.spawnErrno != 0, -1)
    if result.spawnErrno != 0 or not result.rootSeen:
      # The root did not start: let the reaper finish and wait for it.
      discard readUntil(result, proc (l: ReaperLink): bool = l.eof, -1)
      reap(result)
      if result.spawnErrno != 0:
        raiseOSError(OSErrorCode(result.spawnErrno),
          "cannot start " & path & (if result.spawnStage == 1:
            " (cannot enter " & cwd & ")" else: ""))
      if not result.readySeen:
        # It ended before it could create a root (a file without the reaper
        # entry, such as an older shim): nothing was started, so the caller
        # may start the root itself.
        raise newException(ReaperUnavailable, shim &
          " ended before it could start the root (reaper status " &
          $result.reaperStatus & ")")
      # A root may be running: starting another would run the step twice.
      raise newException(OSError, "io-mon reaper: " & shim &
        " ended while starting the root (reaper status " &
        $result.reaperStatus & ")")
