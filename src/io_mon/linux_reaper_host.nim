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
## of the host inherits the report's reaper end. Both channels are sockets,
## which cannot be opened through /proc, so no other process of the user can
## reopen the reaper's end or the host's (a pipe's read end could be reopened
## for writing that way), and the reaper is not dumpable either. The report's
## end-of-file means the reaper is gone.
## The host still checks every frame against the protocol's order
## (`applyFrame`): a frame out of order is dropped and recorded as a loss,
## never applied, so a report that is not what the reaper wrote cannot make a
## capture look complete. And no
## descriptor the host meant its root to inherit is displaced: the root gets
## the host's inheritable descriptors exactly as `osproc` gave them.

when defined(linux):
  import std/[os, posix, times]
  import ./linux_inherited_ignores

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
    FrameListFail = 11'u32
    FrameLinger = 12'u32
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
      report: cint             ## the report's host end, -1 once closed
      pending: string          ## bytes of an incomplete frame
      rootPid*: int64
      readySeen*: bool         ## READY: from here on a root may exist
      spawnSeen: bool          ## SPAWN: the root could not be started
      rootSeen*, exitSeen*, emptySeen*: bool
      listFailed*: bool        ## LISTFAIL: its children could not be listed
      lingered*: bool          ## LINGER: a cancel passed its bound
      invalid*: seq[string]    ## frames dropped as out of order, and why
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
  proc c_socketpair(domain, kind, protocol: cint;
                    fds: var array[2, cint]): cint {.
    importc: "socketpair", header: "<sys/socket.h>".}
  var SOCK_CLOEXEC_C {.importc: "SOCK_CLOEXEC", header: "<sys/socket.h>".}: cint
  var SOCK_SEQPACKET_C {.importc: "SOCK_SEQPACKET",
                         header: "<sys/socket.h>".}: cint
  var SOCK_STREAM_C {.importc: "SOCK_STREAM", header: "<sys/socket.h>".}: cint
  var AF_UNIX_C {.importc: "AF_UNIX", header: "<sys/socket.h>".}: cint
  var MSG_NOSIGNAL_C {.importc: "MSG_NOSIGNAL", header: "<sys/socket.h>".}: cint
  proc c_send(fd: cint; buf: pointer; len: csize_t; flags: cint): int {.
    importc: "send", header: "<sys/socket.h>".}

  proc reportChannel(fds: var array[2, cint]): cint =
    ## The report: a socket, one message per frame. A socket cannot be
    ## opened through /proc (ENXIO), so no other process can reopen either
    ## end, the host's included; a pipe's read end could be reopened for
    ## writing that way.
    c_socketpair(AF_UNIX_C, SOCK_SEQPACKET_C or SOCK_CLOEXEC_C, 0, fds)

  proc planChannel(fds: var array[2, cint]): cint =
    ## The plan: a stream socket (a plan may be larger than one message).
    c_socketpair(AF_UNIX_C, SOCK_STREAM_C or SOCK_CLOEXEC_C, 0, fds)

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

  proc applyFrame(link: var ReaperLink; kind: uint32; a: int32;
                  pid, b: int64; comm: string) =
    ## One frame, checked against the protocol's order (spec: READY first;
    ## ROOT or SPAWN once; EXIT once, for that pid; nothing after EMPTY or
    ## DETACHED). A frame that breaks a rule is recorded in `invalid` and
    ## dropped: it changes nothing else.
    template bad(why: string) =
      if why notin link.invalid: link.invalid.add why
      return
    if link.emptySeen: bad("a frame after the end of the tree")
    if link.detached: bad("a frame after the detach")
    if not link.readySeen and kind != FrameReady:
      bad("a frame before the reaper was ready")
    case kind
    of FrameReady:
      if link.readySeen: bad("a second ready")
      link.readySeen = true
    of FrameRoot:
      if link.rootSeen or link.spawnSeen: bad("a second root")
      if pid <= 0: bad("a root without a pid")
      link.rootSeen = true
      link.rootPid = pid
    of FrameSpawn:
      if link.rootSeen or link.spawnSeen: bad("a second root")
      if a <= 0 or b < 0 or b > 2: bad("a spawn failure out of range")
      link.spawnSeen = true
      link.rootPid = pid
      link.spawnErrno = int(a)
      link.spawnStage = int(b)
    of FrameExit:
      if not (link.rootSeen or link.spawnSeen) or link.rootPid <= 0:
        bad("an exit before the root")
      if link.exitSeen: bad("a second exit")
      if pid != link.rootPid: bad("an exit for another process")
      if b < int64(low(int32)) or b > int64(high(int32)):
        bad("a status out of range")
      link.exitSeen = true
      link.rawStatus = cint(b)
    of FrameDeath:
      if not link.rootSeen: bad("a death before the root")
      if pid <= 0 or pid == link.rootPid: bad("a death that is not an orphan's")
      if a < 1 or a > 64: bad("a signal out of range")
      link.deaths.add ReaperDeath(pid: pid, signal: int(a))
    of FrameSurvivor:
      if not link.rootSeen or pid <= 0: bad("a survivor before the root")
      link.survivors.add ReaperSurvivor(pid: pid, comm: comm)
    of FrameDetached:
      link.detached = true
    of FrameCancelled:
      if link.cancelled: bad("a second cancel")
      link.cancelled = true
    of FrameEmpty:
      if not link.exitSeen: bad("the end of the tree before the root's exit")
      link.emptySeen = true
    of FrameHostLost:
      if link.hostLost: bad("a second host loss")
      link.hostLost = true
    of FrameListFail:
      if link.listFailed: bad("a second list failure")
      link.listFailed = true
    of FrameLinger:
      if link.lingered: bad("a second linger")
      link.lingered = true
    else:
      bad("a frame of unknown kind " & $kind)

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
      applyFrame(link, kind, a, pid, b, comm)
    link.pending = link.pending[at .. ^1]

  proc mirrors(reaper, root: cint): bool =
    ## Whether the reaper's raw status is the mirror of the root's: the same
    ## exit code, or death by the same signal (128 + the signal when the
    ## re-raise could not kill it).
    if WIFEXITED(root):
      WIFEXITED(reaper) and WEXITSTATUS(reaper) == WEXITSTATUS(root)
    elif WIFSIGNALED(root):
      let sig = WTERMSIG(root)
      (WIFSIGNALED(reaper) and WTERMSIG(reaper) == sig) or
        (WIFEXITED(reaper) and WEXITSTATUS(reaper) == 128 + sig)
    else:
      false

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
        # A reaper that reported the end of the tree ends the way the root
        # did (it mirrors the root's status). Anything else means the report
        # was not the reaper's.
        if link.emptySeen and link.exitSeen and
            not mirrors(status, link.rawStatus):
          link.invalid.add "the reaper's own status does not mirror the root's"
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
    ## Kills the tree: the reaper kills its own unreaped children, the root
    ## first, round by round, until none is left (their children are
    ## reparented to it).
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
    if planChannel(planFds) != 0:
      raiseOSError(osLastError(), "io-mon reaper: socketpair")
    if reportChannel(reportFds) != 0:
      let saved = osLastError()
      discard posix.close(planFds[0])
      discard posix.close(planFds[1])
      raiseOSError(saved, "io-mon reaper: socketpair")
    let planRead = highCloexec(planFds[0])
    let planWrite = planFds[1]
    let reportRead = reportFds[0]
    let reportWrite = highCloexec(reportFds[1])
    var actions: Tposix_spawn_file_actions
    discard posix_spawn_file_actions_init(actions)
    discard posix_spawn_file_actions_adddup2(actions, planRead, planRead)
    discard posix_spawn_file_actions_adddup2(actions, reportWrite, reportWrite)
    # The reaper gets this thread's signal mask and this process's
    # dispositions, as `osproc.startProcess`'s fork gave the root, and hands
    # both on to the root. SIGPIPE is the exception: the root gets what this
    # process was started with, not Nim's own ignore.
    var attr: Tposix_spawnattr
    discard posix_spawnattr_init(attr)
    if not hostInheritedIgnore(SIGPIPE):
      var defaults: Sigset
      discard sigemptyset(defaults)
      discard sigaddset(defaults, SIGPIPE)
      discard posix_spawnattr_setsigdefault(attr, defaults)
      discard posix_spawnattr_setflags(attr, POSIX_SPAWN_SETSIGDEF)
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
    # Non-blocking: `readFrames` reads until the socket is empty, and
    # `pollMonitor` must never wait for the reaper's next frame.
    discard fcntl(reportRead, F_SETFL, fcntl(reportRead, F_GETFL) or O_NONBLOCK)
    result.pidfd = cint(c_syscall(SysPidfdOpen, clong(pid), 0.clong))
    if result.pidfd < 0:
      result.pidfd = -1
    # The plan. A reaper that died early makes this EPIPE, and MSG_NOSIGNAL
    # keeps that from raising SIGPIPE: no signal disposition or mask of the
    # host is touched.
    var written = 0
    while written < plan.len:
      let n = c_send(planWrite, unsafeAddr plan[written],
                     csize_t(plan.len - written), MSG_NOSIGNAL_C)
      if n > 0:
        written += n
      elif n < 0 and errno == EINTR:
        continue
      else:
        break
    discard posix.close(planWrite)
    discard readUntil(result,
      proc (l: ReaperLink): bool = l.rootSeen or l.spawnSeen, -1)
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
