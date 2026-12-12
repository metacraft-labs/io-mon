## Breakaway report authentication: the operating-system half.
##
## Two things the host does with sockets, both specified in
## docs/contributors/breakaway-report-authentication.md:
##
## * §3, `probeDaemonEndpoint`: before the monitored command starts, connect
##   to a trusted daemon's endpoint and ask the kernel who is listening (pid,
##   uid and the start time of that pid), then close without sending.
## * §4 of the same document, `ReportServer`: the run's report socket
##   (breakaway-report-authentication.md). A thread accepts each connection,
##   takes the sender's kernel credentials and the start time of its pid at
##   once, and reads one report only from a sender that is one of the probed
##   daemons. Every other connection is closed unread.
##
## The decisions themselves (what counts as the same process, what a report
## must say) are in `io_mon/breakaway_auth`, so they can be tested anywhere.
## Linux and macOS only; Windows has no breakaway exemption.

import std/[os, posix, monotimes, strutils, times]

import io_mon/breakaway_auth

when not (defined(linux) or defined(macosx)):
  {.error: "io_mon/breakaway_socket is for Linux and macOS".}

{.emit: """/*INCLUDESECTION*/
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#if defined(__linux__)
/* Declared by glibc only under _GNU_SOURCE, which would have to precede every
 * include of the translation unit. Both are in glibc since 2.10. */
extern int accept4(int, struct sockaddr *, socklen_t *, int);
extern int pipe2(int[2], int);
extern int getresuid(uid_t *, uid_t *, uid_t *);
#endif
#if defined(__APPLE__)
#include <sys/ucred.h>
#include <mach/message.h> /* audit_token_t */
#include <libproc.h>
#include <sys/proc_info.h>
#endif
""".}

{.emit: """
/* The kernel's account of the process at the other end of a connected Unix
 * stream socket. Returns 1 on success.
 *
 * Linux: SO_PEERCRED, whose credentials are set at listen(2) for the
 * listening socket and at connect(2) for the connecting one: read from the
 * connecting side (the probe) it names the process that made the endpoint
 * listen, read from an accepted socket (the report server) the process that
 * connected. The start time is left to the caller, which reads /proc.
 *
 * macOS: the peer's audit token (LOCAL_PEERTOKEN), from which both the pid
 * (val[5], what audit_token_to_pid reads) and the effective uid (val[1],
 * audit_token_to_euid) are taken, so the two always describe one process;
 * the start time is proc_pidinfo(PROC_PIDTBSDINFO)'s, in microseconds, for
 * that pid. LOCAL_PEERPID is not used for the pid: on XNU it is the pid that
 * last did I/O on the peer socket, while getpeereid's uid is the one from
 * connect time, so the pair could name two processes. Where the SDK lacks
 * LOCAL_PEERTOKEN, LOCAL_PEERPID and getpeereid are the fallback
 * (docs/contributors/breakaway-report-authentication.md §4). */
static int iomon_bra_peer(int fd, long long *pid, long long *uid,
                          unsigned long long *start) {
#if defined(__linux__)
  /* struct ucred spelled out: the libc declaration needs _GNU_SOURCE, which
   * must precede every include of the translation unit. Its layout is the
   * kernel ABI: pid_t, uid_t, gid_t. */
  struct { pid_t pid; uid_t uid; gid_t gid; } cred;
  socklen_t len = sizeof cred;
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return 0;
  if (len != sizeof cred) return 0;
  *pid = cred.pid;
  *uid = cred.uid;
  *start = 0;
  return 1;
#elif defined(__APPLE__)
  pid_t p = 0;
  uid_t u = 0;
#if defined(LOCAL_PEERTOKEN)
  audit_token_t tok;
  socklen_t len = sizeof tok;
  memset(&tok, 0, sizeof tok);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &len) != 0 ||
      len != sizeof tok)
    return 0;
  p = (pid_t)((unsigned int *)&tok)[5];   /* audit_token_to_pid */
  u = (uid_t)((unsigned int *)&tok)[1];   /* audit_token_to_euid */
#else
  socklen_t len = sizeof p;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &p, &len) != 0) return 0;
  gid_t g;
  if (getpeereid(fd, &u, &g) != 0) return 0;
#endif
  struct proc_bsdinfo info;
  int n = proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &info, (int)sizeof info);
  *pid = p;
  *uid = u;
  *start = (n == (int)sizeof info)
      ? (unsigned long long)info.pbi_start_tvsec * 1000000ull +
            (unsigned long long)info.pbi_start_tvusec
      : 0ull;
  return 1;
#else
  return 0;
#endif
}

/* Fill a sockaddr_un for `path`. Returns its length, or 0 when the path does
 * not fit (sun_path is 108 bytes on Linux, 104 on macOS). */
static int iomon_bra_sockaddr(const char *path, struct sockaddr_un *out) {
  size_t n = strlen(path);
  memset(out, 0, sizeof *out);
  if (n == 0 || n >= sizeof out->sun_path) return 0;
  out->sun_family = AF_UNIX;
  memcpy(out->sun_path, path, n);
  return (int)(offsetof(struct sockaddr_un, sun_path) + n + 1);
}

/* A close-on-exec Unix stream socket. On Linux the flag is set atomically,
 * so a concurrent fork in the same host (another monitor's spawn) cannot
 * inherit the descriptor; macOS has no SOCK_CLOEXEC and sets it at once. */
static int iomon_bra_socket(void) {
#if defined(SOCK_CLOEXEC)
  return socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd >= 0) (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  return fd;
#endif
}

/* Connect to `path` without blocking for longer than `timeout_ms`. Returns
 * the connected descriptor, or -1. A Linux Unix socket whose backlog is full
 * refuses a non-blocking connect at once with EAGAIN instead of letting it
 * wait, so that case is retried every 20 ms until the time is up. */
static int iomon_bra_connect(const char *path, int timeout_ms) {
  struct sockaddr_un a;
  int alen = iomon_bra_sockaddr(path, &a);
  if (alen == 0) return -1;
  int waited_ms = 0;
  for (;;) {
    int fd = iomon_bra_socket();
    if (fd < 0) return -1;
    (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    if (connect(fd, (struct sockaddr *)&a, (socklen_t)alen) == 0) return fd;
    int e = errno;
    if (e == EAGAIN && waited_ms < timeout_ms) {
      close(fd);
      struct timespec ts = {0, 20 * 1000 * 1000};
      nanosleep(&ts, NULL);
      waited_ms += 20;
      continue;
    }
    if (e != EINPROGRESS && e != EINTR) {
      close(fd);
      return -1;
    }
    struct pollfd p;
    p.fd = fd;
    p.events = POLLOUT;
    p.revents = 0;
    int left = timeout_ms - waited_ms;
    if (poll(&p, 1, left > 0 ? left : 0) != 1) {
      close(fd);
      return -1;
    }
    int err = 0;
    socklen_t elen = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
      close(fd);
      return -1;
    }
    return fd;
  }
}

/* Bind and listen on `path`. Returns the listening descriptor, non-blocking
 * and close-on-exec, or -1. */
static int iomon_bra_listen(const char *path) {
  struct sockaddr_un a;
  int alen = iomon_bra_sockaddr(path, &a);
  if (alen == 0) return -1;
  int fd = iomon_bra_socket();
  if (fd < 0) return -1;
  (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  if (bind(fd, (struct sockaddr *)&a, (socklen_t)alen) != 0 ||
      listen(fd, 128) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

/* accept(2), non-blocking and close-on-exec. -1 with errno EAGAIN when the
 * backlog is empty. */
static int iomon_bra_accept(int lfd) {
#if defined(__linux__)
  return accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
#else
  int fd = accept(lfd, NULL, NULL);
  if (fd < 0) return -1;
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  return fd;
#endif
}

/* A close-on-exec pipe, atomically on Linux. Returns 0 on success. */
static int iomon_bra_pipe(int fds[2]) {
#if defined(__linux__)
  return pipe2(fds, O_CLOEXEC);
#else
  if (pipe(fds) != 0) return -1;
  (void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
  (void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
  return 0;
#endif
}

static int iomon_bra_errno_again(void) {
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

/* The acknowledgement of breakaway-report-authentication.md §4, written once
 * the sender's credentials are in hand. Returns 1 when it was written to a
 * sender that had sent nothing and not closed; 0 when the sender had
 * already written or closed (a look without waiting, just before the
 * write), or the write failed. Never raises SIGPIPE: MSG_NOSIGNAL on Linux,
 * SO_NOSIGPIPE on macOS. */
static int iomon_bra_ack(int fd) {
  char c;
  ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
  if (n >= 0) return 0;               /* data, or end of file, already */
  if (errno != EAGAIN && errno != EWOULDBLOCK) return 0;
  c = 'k';
#if defined(__APPLE__)
  int one = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
  return send(fd, &c, 1, 0) == 1 ? 1 : 0;
#else
  return send(fd, &c, 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1 ? 1 : 0;
#endif
}

/* A process's start time as the probe records it on macOS: proc_pidinfo's
 * PROC_PIDTBSDINFO start, in microseconds. 0 when it cannot be read, and on
 * every other platform. */
static unsigned long long iomon_bra_start_time(long long pid) {
#if defined(__APPLE__)
  struct proc_bsdinfo info;
  if (pid <= 0) return 0ull;
  int n = proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &info,
                       (int)sizeof info);
  if (n != (int)sizeof info) return 0ull;
  return (unsigned long long)info.pbi_start_tvsec * 1000000ull +
         (unsigned long long)info.pbi_start_tvusec;
#else
  (void)pid;
  return 0ull;
#endif
}
""".}

proc c_peer(fd: cint; pid, uid: ptr clonglong; start: ptr culonglong): cint
  {.importc: "iomon_bra_peer", nodecl.}
proc c_connect(path: cstring; timeoutMs: cint): cint
  {.importc: "iomon_bra_connect", nodecl.}
proc c_listen(path: cstring): cint {.importc: "iomon_bra_listen", nodecl.}
proc c_accept(fd: cint): cint {.importc: "iomon_bra_accept", nodecl.}
proc c_errno_again(): cint {.importc: "iomon_bra_errno_again", nodecl.}
proc c_ack(fd: cint): cint {.importc: "iomon_bra_ack", nodecl.}
proc c_start_time(pid: clonglong): culonglong
  {.importc: "iomon_bra_start_time", nodecl.}
proc c_pipe(fds: ptr cint): cint {.importc: "iomon_bra_pipe", nodecl.}

const
  ProbeTimeoutMs* = 1000
    ## How long the probe of one endpoint may take to connect.
  ReportConnectionDeadlineMs* = 5000
    ## How long one report connection may stay open from its accept. A
    ## sender slower than this is cut off and its report discarded, so a
    ## daemon that stalls cannot hold the host's merge.
  MaxOpenReportConnections = 64
    ## Authenticated connections read at once. Beyond it a connection is
    ## closed unread (and counted): only trusted daemons get this far.
  ServerTickMs = 200
  AcceptsPerWakeup = 32
    ## Connections accepted per wake-up of the serving thread, so a flood
    ## of connections cannot starve the reads of open reports.
  ListenBacklog = 128
    ## The backlog `iomon_bra_listen` asks for. After a stop the host accepts
    ## at most this many once and closes the socket.

proc startTimeOf*(pid: uint64): uint64 =
  ## The start time `DaemonIdentity.startTime` is compared in, or 0 when the
  ## process is gone or cannot be read.
  when defined(linux):
    try:
      result = parseProcStatStartTime(readFile("/proc/" & $pid & "/stat"))
    except IOError, OSError:
      result = 0
  else:
    # macOS: proc_pidinfo(PROC_PIDTBSDINFO), the units `iomon_bra_peer`
    # records, so a start-time pin compares like for like.
    result = uint64(c_start_time(clonglong(pid)))

proc peerCredentials(fd: cint; creds: var SenderCredentials): bool =
  var pid, uid: clonglong
  var start: culonglong
  if c_peer(fd, addr pid, addr uid, addr start) == 0 or pid <= 0:
    return false
  creds.pid = uint64(pid)
  creds.uid = int64(uid)
  when defined(linux):
    creds.startTime = startTimeOf(creds.pid)
  else:
    creds.startTime = uint64(start)
  true

proc endpointTamperable*(path: string; hostUid: int64): bool =
  ## `endpointPathTamperable` for `path`, read with lstat(2) (the path) and
  ## stat(2) (its directory). Anything unreadable counts as tamperable.
  var st, dirSt: Stat
  if lstat(cstring(path), st) != 0:
    return true
  if stat(cstring(path.parentDir()), dirSt) != 0:
    return true
  endpointPathTamperable(true, S_ISLNK(st.st_mode), int64(dirSt.st_uid),
    int(dirSt.st_mode), hostUid)

proc probeDaemonEndpoint*(endpoint: DaemonEndpoint; hostUid: int64;
                          hostCanSwitchUid: bool;
                          timeoutMs = ProbeTimeoutMs): DaemonIdentity =
  ## breakaway-report-authentication.md §3: who listens on `endpoint`,
  ## according to the kernel, and may the host trust it
  ## (`decideDaemonTrust`). Connects, reads the listener's credentials and
  ## closes without sending anything. An endpoint that cannot be reached,
  ## identified or trusted comes back with `trusted = false` and a reason, and
  ## never matches a sender.
  let fd = c_connect(cstring(endpoint.path), cint(timeoutMs))
  if fd < 0:
    result.endpoint = endpoint.path
    result.pin = endpoint.pin
    result.failure = "cannot connect"
    return
  var creds: SenderCredentials
  if not peerCredentials(fd, creds):
    creds = SenderCredentials()
  discard posix.close(fd)
  # Only an unpinned endpoint depends on its path; a pinned one is judged by
  # the listener's pid and start time whatever the path leads to.
  let tamperable =
    endpoint.pin == 0 and endpointTamperable(endpoint.path, hostUid)
  decideDaemonTrust(endpoint, creds, hostUid, hostCanSwitchUid, tamperable)

when defined(linux):
  proc getresuid(r, e, s: var Uid): cint {.importc, nodecl.}
    ## Declared in the emitted prologue above: glibc declares it only under
    ## _GNU_SOURCE.

proc hostCanSwitchUid*(): bool =
  ## Can this process start a process as another uid
  ## (`hostCanStartOtherUid`)? Linux: any of its real, effective or saved
  ## uids is 0, or `CAP_SETUID`/`CAP_SETGID` is in its effective, permitted,
  ## inheritable or ambient set; an unreadable or garbled
  ## `/proc/self/status` counts as "can", so the host fails closed. macOS:
  ## its real or effective uid is 0 (the saved uid cannot be read there).
  when defined(linux):
    var r, e, s: Uid
    if getresuid(r, e, s) != 0:
      return true
    var caps: tuple[known: bool; caps: uint64]
    try:
      caps = parseProcStatusUidCaps(readFile("/proc/self/status"))
    except IOError, OSError:
      return true
    hostCanStartOtherUid([int64(r), int64(e), int64(s)], caps.caps,
      caps.known)
  else:
    hostCanStartOtherUid([int64(getuid()), int64(geteuid())], 0)

proc probeDaemonEndpoints*(value: string): seq[DaemonIdentity] =
  ## Probe every endpoint `IO_MON_BREAKAWAY_DAEMONS` names, judged against
  ## this process's effective uid and whether it can switch uids.
  let hostUid = int64(geteuid())
  let canSwitch = hostCanSwitchUid()
  for endpoint in parseDaemonEndpoints(value):
    result.add probeDaemonEndpoint(endpoint, hostUid, canSwitch)

type
  OpenReport = object
    fd: cint
    sender: SenderCredentials
    bytes: string
    deadline: MonoTime

  ReportServerState = object
    listenFd: cint
    stopRead, stopWrite: cint
    trusted: seq[DaemonIdentity]
    deliveries: seq[ReportDelivery]
    refusedSenders: int
      ## Connections closed unread: the sender was identified and is not a
      ## trusted daemon.
    lostSenders: int
      ## Connections refused because the sender could not be identified, sent
      ## or closed before the acknowledgement, or closed with no report. Each
      ## is a report that may have been lost, so the merge records them as an
      ## event loss.
    discardedReports: int
      ## Reports from a trusted daemon that were cut off: too large, too
      ## slow, or past `MaxOpenReportConnections`.
    thread: Thread[ptr ReportServerState]

  ReportServer* = object
    ## The run's report socket (breakaway-report-authentication.md §4).
    ## `path` is what the monitored command is given in
    ## `IO_MON_BREAKAWAY_REPORT_SOCKET`.
    state: ptr ReportServerState
    dir*: string
    path*: string

proc serve(s: ptr ReportServerState) {.thread.} =
  var open: seq[OpenReport]
  var stopping = false
  var listening = true
  while true:
    var fds: seq[TPollfd]
    # The stop pipe stays readable once written, so it leaves the poll set as
    # soon as the stop is seen; otherwise every poll would return at once.
    if not stopping:
      fds.add TPollfd(fd: s.stopRead, events: POLLIN)
    if listening:
      fds.add TPollfd(fd: s.listenFd, events: POLLIN)
    let firstConn = fds.len
    for o in open:
      fds.add TPollfd(fd: o.fd, events: POLLIN)
    var timeout = ServerTickMs
    let now = getMonoTime()
    for o in open:
      timeout = min(timeout, max(0, int((o.deadline - now).inMilliseconds)))
    discard poll(addr fds[0], Tnfds(fds.len), cint(timeout))
    if not stopping and (fds[0].revents and POLLIN) != 0:
      stopping = true
    # Accept what is pending, at most `AcceptsPerWakeup` at a time. After a
    # stop, at most the listen backlog is accepted once and the socket is
    # closed, so a sender that keeps connecting cannot keep the host here.
    if listening:
      let budget = if stopping: ListenBacklog else: AcceptsPerWakeup
      for _ in 0 ..< budget:
        let fd = c_accept(s.listenFd)
        if fd < 0:
          break
        # Credentials first, before anything is read: on macOS a peer that
        # has closed can no longer be identified.
        var creds: SenderCredentials
        if not peerCredentials(fd, creds):
          inc s.lostSenders
          discard posix.close(fd)
          continue
        if matchTrustedDaemon(creds, s.trusted) < 0:
          inc s.refusedSenders
          discard posix.close(fd)
          continue
        if open.len >= MaxOpenReportConnections:
          inc s.discardedReports
          discard posix.close(fd)
          continue
        # The acknowledgement: only now may the daemon send its report.
        if c_ack(fd) != 1:
          inc s.lostSenders
          discard posix.close(fd)
          continue
        open.add OpenReport(fd: fd, sender: creds,
          deadline: getMonoTime() + initDuration(
            milliseconds = ReportConnectionDeadlineMs))
      if stopping:
        discard posix.close(s.listenFd)
        s.listenFd = -1
        listening = false
    # Read what arrived; finish a report at EOF.
    var still: seq[OpenReport]
    let afterPoll = getMonoTime()
    for i in 0 ..< open.len:
      var o = move(open[i])
      let idx = firstConn + i
      var done, discardIt = false
      if idx < fds.len and fds[idx].fd == o.fd and fds[idx].revents != 0:
        var buf: array[65536, char]
        while true:
          let n = posix.read(o.fd, addr buf[0], buf.len)
          if n > 0:
            if o.bytes.len + n > BreakawayReportMaxBytes:
              discardIt = true
              break
            let at = o.bytes.len
            o.bytes.setLen(at + n)
            copyMem(addr o.bytes[at], addr buf[0], n)
          elif n == 0:
            done = true
            break
          else:
            if c_errno_again() == 0:
              discardIt = true
            break
      if not done and not discardIt and afterPoll >= o.deadline:
        discardIt = true
      if done and o.bytes.len == 0:
        # Closed with no report, before or right after the acknowledgement:
        # a sender that did not wait, the same as one the look before the
        # acknowledgement caught.
        inc s.lostSenders
        discard posix.close(o.fd)
      elif done:
        s.deliveries.add ReportDelivery(sender: o.sender, bytes: move(o.bytes))
        discard posix.close(o.fd)
      elif discardIt:
        inc s.discardedReports
        discard posix.close(o.fd)
      else:
        still.add move(o)
    open = move(still)
    if stopping and not listening and open.len == 0:
      break

proc shortRunDirBase(): string =
  ## A directory whose children leave room in `sun_path` for the socket name.
  let tmp = getTempDir()
  if tmp.len > 0 and tmp.len <= 60: tmp.strip(leading = false, chars = {'/'})
  else: "/tmp"

proc startReportServer*(trusted: seq[DaemonIdentity]): ReportServer =
  ## Create the run's directory (mode 0700, made by `mkdtemp`), bind the
  ## report socket in it and start serving. Raises `OSError` when the socket
  ## or its thread cannot be created, leaving nothing behind.
  var tmpl = shortRunDirBase() & "/iomon-bra-XXXXXX"
  if mkdtemp(cstring(tmpl)) == nil:
    raiseOSError(osLastError(), "breakaway report directory")
  result.dir = tmpl
  result.path = tmpl / "report.sock"
  let lfd = c_listen(cstring(result.path))
  if lfd < 0:
    let err = osLastError()
    discard posix.unlink(cstring(result.path))
    discard posix.rmdir(cstring(result.dir))
    raiseOSError(err, "breakaway report socket " & result.path)
  var pipeFds: array[0..1, cint]
  if c_pipe(addr pipeFds[0]) != 0:
    let err = osLastError()
    discard posix.close(lfd)
    discard posix.unlink(cstring(result.path))
    discard posix.rmdir(cstring(result.dir))
    raiseOSError(err, "breakaway report server pipe")
  let s = createShared(ReportServerState)
  s.listenFd = lfd
  s.stopRead = pipeFds[0]
  s.stopWrite = pipeFds[1]
  s.trusted = trusted
  try:
    createThread(s.thread, serve, s)
  except CatchableError as err:
    discard posix.close(lfd)
    discard posix.close(pipeFds[0])
    discard posix.close(pipeFds[1])
    reset(s.trusted)
    deallocShared(s)
    discard posix.unlink(cstring(result.path))
    discard posix.rmdir(cstring(result.dir))
    raise newException(OSError, "breakaway report server thread: " & err.msg)
  result.state = s

proc active*(server: ReportServer): bool = server.state != nil

proc stopReportServer*(server: var ReportServer):
    tuple[deliveries: seq[ReportDelivery]; refusedSenders,
          discardedReports, lostSenders: int] =
  ## Stop accepting, drain what is pending, wait for the serving thread and
  ## release everything. Returns the reports trusted daemons delivered.
  ## Bounded: the backlog is drained once, and each open report has at most
  ## `ReportConnectionDeadlineMs` from its accept. Idempotent.
  if server.state == nil:
    return
  let s = server.state
  server.state = nil
  var one = 'x'
  discard posix.write(s.stopWrite, addr one, 1)
  joinThread(s.thread)
  result.deliveries = move(s.deliveries)
  result.refusedSenders = s.refusedSenders
  result.discardedReports = s.discardedReports
  result.lostSenders = s.lostSenders
  if s.listenFd >= 0:
    discard posix.close(s.listenFd)
  discard posix.close(s.stopRead)
  discard posix.close(s.stopWrite)
  reset(s.trusted)
  reset(s.deliveries)
  deallocShared(s)
  # The socket, then the directory, which holds nothing else; never a
  # recursive removal of a directory a same-uid process could have filled.
  discard posix.unlink(cstring(server.path))
  discard posix.rmdir(cstring(server.dir))
