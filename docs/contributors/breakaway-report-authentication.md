# Breakaway Report Authentication

A breakaway report is how a trusted daemon outside the monitored tree tells
io-mon what it read on behalf of a monitored client (a compiler server, a
build daemon): io-mon folds those reads into the depfile and exempts the one
connection the report accounts for from the IPC downgrade
(`docs/site/content/guides/monitoring-builds.md`, "Compiler Daemons &
Breakaway Processes"). A report therefore decides two things a build system
keys on: which inputs are recorded, and whether a connection to a process
io-mon cannot see costs completeness. A report io-mon accepts but the daemon
did not write is a false complete signal, the outcome the correctness
contract forbids (`architecture.md` §2).

This page defines who may deliver a report and how io-mon decides that it
came from them. It does not define what a report must contain beyond what
authentication needs.

## 1. What must hold

**BRA-1. Only a configured daemon can make a report count.** A report folds
reads into the depfile, or exempts a connection, only when io-mon has
established, by means the monitored command cannot influence, that the
process which delivered it is a daemon the invoker configured for this run.

**BRA-2. Nothing the monitored command can learn authenticates a report.**
The run id, the socket path, the per-connection nonce and every record the
shim writes are visible to, or writable by, the monitored command. They scope
a report to a run and a connection; they never establish who wrote it.

**BRA-3. A report that is not authenticated exempts nothing.** It is not
folded and the connection it names keeps its downgrade, so the capture is
`mcIncomplete`: a rebuild, never a false cache hit.

## 2. Why a secret cannot do this

The monitored command runs the client side of every exchange with the daemon.
Whatever reaches the daemon through the client, a nonce, a path or a per-run
key, passes through processes the command controls, and the shim that would
carry it lives in the command's own address space. A command that wants to
forge a report reads that value the same way the shim does and writes the
report itself: with a raw `write(2)` that no hook sees, or from a helper it
starts and detaches so that it is no longer a monitored process. The checks
that predate this page (run-id scoping, a recorded connection, the nonce, and
the rejection of a report file a monitored process wrote, `hardening-ids.md`
ROUND-2 R8 and ROUND-3 S3a) all reason about values or records the command
can produce, and `writer.nim` said so next to the S3a check.

What the command cannot produce is the kernel's account of which process sent
bytes over a socket. Authentication therefore rests on the sender's kernel
credentials, compared with an identity io-mon took for the daemon before the
command started.

## 3. The daemon's identity

The invoker names the trusted daemons in `IO_MON_BREAKAWAY_DAEMONS`: a
colon-separated list of entries, each the path of a Unix-socket endpoint a
daemon listens on, optionally followed by a **pin**: `@<pid>`, the daemon's
pid as the program that started it knows it, or `@<pid>+<start>`, the pid and
the process's start time:

```
/run/user/1000/cc.sock@4711
/run/user/1000/cc.sock@4711+91234567
```

The pin is what follows the last `@` of an entry; within it, `+` separates
the pid from the start time, and both must be all digits and above 0. When
what follows the last `@` is anything else, the entry has no pin and the
whole entry is the path, so a path that itself contains `@` is written with
a pin. The start time is in the units the host records (below): on Linux field 22 of
`/proc/<pid>/stat`, clock ticks since boot; on macOS the start time
`proc_pidinfo(PROC_PIDTBSDINFO)` reports, in microseconds since the epoch.
The host reads the variable from its own environment (or the request's) and
removes it from the monitored command's.

Before it starts the monitored command, the host connects to each endpoint
and asks the kernel who is listening: `SO_PEERCRED` on Linux, whose
credentials are set at `listen(2)` for the listening socket (and at
`connect(2)` for the connecting one), so it reports the process that made the
socket listen; and the
peer's audit token (`LOCAL_PEERTOKEN`) on macOS. It records the pid, the uid and
the process's start time (macOS: `proc_pidinfo(PROC_PIDTBSDINFO)`'s
`pbi_start_tvsec` and `pbi_start_tvusec`, as microseconds). If the endpoint is busy (its backlog is full), the
probe retries for up to one second. The probe closes its connection without
sending anything; a daemon sees an empty connection and must tolerate it.

The listener it finds is trusted only when one of these holds:

- **the entry is pinned and the listener's pid is the pin**, and, when the
  pin carries a start time, the listener's start time is that one. A
  listener with any other pid (or start time) is not trusted, whoever it is.
  On a host that can start processes as another uid (below) the pin must
  carry a start time: a pid-only pin is refused there, because a build step
  could start a process as any uid and wait for the daemon's pid to be
  reused;
- **the entry is not pinned, the listener runs as a different uid from the
  host** (a system daemon, say), **the host cannot start processes as
  another uid, and the endpoint's path cannot have been swapped**: it is not
  a symbolic link, and its directory is writable neither by the host's uid
  nor by group or others. A process of the host's own uid could have put a
  listener of the host's uid there, or pointed the path at another socket.

The host **can start processes as another uid** when any of its real,
effective or saved uids is 0, or (Linux) when `CAP_SETUID` or `CAP_SETGID`
is in its effective, permitted or inheritable capability set, read from
`/proc/self/status`; if those lines are missing or cannot be parsed, it
counts as able to, so the check fails closed. On macOS it is a host with a
real or effective uid of 0 (the saved uid cannot be read there). Such a host
trusts only pins with a start time.

An unpinned endpoint whose listener runs as the host's uid is not trusted:
any earlier build step of the same user could have left a detached helper
that took the endpoint over, and the first step that talks to a daemon it
starts on demand chooses which program that daemon runs. Neither is
something io-mon can tell apart from the real daemon after the fact, so only
the pin, supplied from outside every monitored step, decides. An endpoint
that cannot be reached, whose peer cannot be identified, or whose listener is
not trusted is recorded as such and no report from it is ever accepted.

The identity is taken once, before the command exists, so nothing the command
does afterwards (unlinking or replacing an endpoint, spawning a listener of
its own) changes which process io-mon trusts. A daemon restarted during the
run has a new start time and is not trusted for that run.

**How to pin a daemon.** The program that starts the daemon, outside any
monitored build step, passes the pid it got from starting it straight into
`IO_MON_BREAKAWAY_DAEMONS`. A shell wrapper:

```sh
cc-daemon --listen "$XDG_RUNTIME_DIR/cc.sock" &
pid=$!
start=$(sed 's/.*) //' "/proc/$pid/stat" | cut -d' ' -f20)   # Linux: field 22
export IO_MON_BREAKAWAY_DAEMONS="$(printf '%s@%s+%s' "$XDG_RUNTIME_DIR/cc.sock" "$pid" "$start")"
io-mon run -- make
```

The `sed` drops everything up to the `)` that closes the process name (which
may hold spaces), so field 22 is the 20th of what is left. `@$pid` alone is
also accepted. A pid-only pin trusts whatever process has that pid when the
run starts: if the daemon died and another process of the same user was
given its pid between the launcher's export and the run, that process is
trusted. The start time closes that gap.

Read the pin from the program that started the daemon, not from a file a
build step can write. A pidfile in `$XDG_RUNTIME_DIR`, for instance, can be
rewritten by any process of the user, so a pin read from it is only as
trustworthy as that file: a build step could point it at a listener of its
own.

The pid must be that of the process that listens on the endpoint and sends
the reports (§4): on Linux the probe reports the process that created the
listening socket. A **socket-activated** daemon, whose listening socket is
created by the service manager (systemd, launchd) and handed over, is
therefore identified as the service manager, not as itself, and cannot be
trusted by any pin; such a daemon is supported only when it creates its own
listening socket for io-mon (for example a second endpoint it binds itself,
named in `IO_MON_BREAKAWAY_DAEMONS` with the daemon's pid).

**What a pin does not cover.** A pin is only as good as the program that
supplied it: io-mon trusts the pid it is given. A daemon running as the
same user as the build can be taken over by any process of that user where
the host allows one process to trace another (`ptrace`; Linux Yama
`ptrace_scope` 0, or a debugger entitlement on macOS), and then sends reports
as itself. Run the daemon as another user, or on a host that restricts
tracing, when that matters.

### 3.1 Assumptions

The guarantee of BRA-1 rests on these, and holds only where they do:

- **The monitored command cannot act inside the daemon.** It cannot trace it
  (`ptrace`), take its descriptors (`pidfd_getfd`) or write its memory
  (`process_vm_writev`, a debugger on macOS). On Linux that means Yama
  `ptrace_scope` 1 or higher, or a daemon that runs as another uid than the
  build; on macOS, a daemon the build's user cannot debug.
- **The daemon runs no code the client supplies.** A daemon that loads a
  plugin or runs a script named in a request lets the client send reports as
  the daemon.
- **A process the daemon forks inherits its connections and credentials.**
  A child keeps the listener's identity as long as it holds the daemon's
  sockets, so a daemon must not hand its report connection, or its process,
  to untrusted children.
- **The identity is the process, not its program.** `exec` keeps the pid and
  the start time, so a daemon that execs another program stays trusted; the
  executable image is not checked.
- **On Linux, `SO_PEERCRED`'s credentials are set at `listen(2)` for the
  listening socket (what the probe reads) and at `connect(2)` for the
  connecting one (what the report server reads), not at the time of the
  read.** A process that changes its uid afterwards is still identified by
  the uid it had then.
- **The pin is right** (above): io-mon trusts the pid (and start time) it is
  given, so it comes from the program that started the daemon, not from a
  file a build step can write.
- **An unpinned other-uid listener is trusted only where the host cannot
  start processes as another uid.** A host running as root, or holding
  `CAP_SETUID` or `CAP_SETGID`, refuses every unpinned entry and every
  pid-only pin.
- **The build cannot reach another uid by other means either.** io-mon sees
  only its own privileges. A host where the build's user can run processes
  as another uid without them (subordinate uids through `newuidmap`, as
  rootless containers use; passwordless `sudo` or `doas`, common on CI
  runners; membership of the `docker` group) is one where a build step can
  leave a listener of any uid and wait for a pid to be reused. On such a
  host **every entry must be pinned with a start time**
  (`<path>@<pid>+<start>`); io-mon cannot detect the condition and does not
  enforce it.
- **The daemon never writes on a socket a client gave it.** A client can pass
  its own descriptors to the daemon (`SCM_RIGHTS`). On macOS the identity
  read at accept is the audit token where the SDK has `LOCAL_PEERTOKEN`, but
  the fallback (`LOCAL_PEERPID`) names the process that last did I/O on the
  peer socket, so a daemon that writes a report, or anything, on a socket a
  client connected to the report socket and handed over would make that
  connection look like its own. A daemon writes reports only on connections
  it opened itself.

## 4. Delivery

The host serves one Unix stream socket for the run, in a directory it creates
for the run with mode 0700, and hands its path to the monitored command in
`IO_MON_BREAKAWAY_REPORT_SOCKET`, for the client to pass to the daemon the
way it passes the nonce. Knowing the path grants nothing (BRA-2): any process
may connect, and a connection from anything but a trusted daemon is closed
unread.

Each delivery follows one exchange, in this order:

1. the daemon connects to the report socket and sends nothing yet;
2. the host accepts the connection and, before it reads anything, takes the
   sender's credentials (`SO_PEERCRED`, set at `connect(2)` for the
   connecting socket, so it reports the process that connected; on macOS the
   audit token, `LOCAL_PEERTOKEN`) and the start time of that pid;
3. if the sender is a trusted daemon (below), the host writes one byte, the
   acknowledgement;
4. the daemon reads that byte, then writes its report (at most 1 MiB) and
   closes the connection.

The acknowledgement is what lets the host take the credentials while the
connection is still open: on macOS a peer that has closed its end can no
longer be identified (`LOCAL_PEERTOKEN` and `LOCAL_PEERPID` then fail with
`ENOTCONN`), while Linux's `SO_PEERCRED` survives the close. So the rule is
the same on both: a sender whose credentials cannot be read, that sent
anything or closed before the acknowledgement (the host looks once, without
waiting, just before it writes it), or that closed without sending a report,
is refused, and the host records an event loss saying how many senders it
refused that way. A daemon that waits for the
byte never meets either case. None of this can hang the host: the
acknowledgement goes to a fresh socket buffer without waiting, and the read
is bounded by the deadline below.

The connection is
authenticated only when the pid, uid and start time equal one recorded in §3.
A sender that exits before its start time is read is not authenticated. The
daemon therefore sends from the process that listens on its endpoint, not
from a worker it forked. A connection that is not authenticated is closed
unread. An authenticated one has 5 seconds from its accept to reach
end-of-file; a slower or larger report is discarded, so no sender can hold
the host's merge. The host accepts at most 32 connections per wake-up, and
when it stops it accepts what is in the listen backlog (at most 128) once and
closes the socket, so a flood of connections cannot keep it serving.

On macOS the pid and the uid are both read from the one audit token, so they
describe one process. `LOCAL_PEERPID` is not used for the pid: it names the
process that last did I/O on the peer socket, while `getpeereid` reports the
uid from connect time, so the two could describe different processes. Where
the build's SDK has no `LOCAL_PEERTOKEN` the pair is the fallback; read at
accept, before any report byte has moved, it names the connecting process
unless that process handed its socket to another that wrote on it first,
which would need the trusted daemon itself to write on a socket a forger
connected.

A report delivered this way has the header `io-mon-breakaway-report v2`. Its
body is the v1 body (`run`, `client`, `daemon`, `nonce`, `read` lines and the
closing `complete`), with `nonce` required. `daemon` must name the pid the
connection authenticated as.

The socket is served from before the command starts until the command and
every process it started have exited; reports still unread then are drained
before the depfile is merged. A daemon delivers its report (the whole
exchange above, acknowledgement included) before it answers the client's
request, so the report is on the socket by the time the client can exit. The host serves the socket only when `IO_MON_BREAKAWAY_DAEMONS`
names at least one endpoint, since without one no report could count.

No monitored process needs to connect to the report socket (the daemon
does), so a monitored process's connection to it is graded like any other
connection to a process outside the tree: a loss. Exempting it would let a
build step replace the socket with a link to some other socket the host
serves.

## 5. Acceptance

A report counts only when all of these hold; otherwise it is ignored and the
connection it names keeps its downgrade (BRA-3):

1. it arrived over the run's report socket from a connection authenticated as
   a trusted daemon (§3, §4);
2. its `daemon` line names that daemon's pid;
3. `run` is this run's id;
4. `client` is a monitored process with a recorded connection to that
   daemon's endpoint, and that connection's record carries the report's
   `nonce`;
5. it ends with `complete` and has at least one `read`.

Only the connection carrying that nonce is exempt. The S3a check (a report
whose path or file a monitored process wrote is refused) no longer applies,
because a v2 report is never a file: the socket replaces it.

**Version 1 reports.** A `.io-mon-report` file in
`IO_MON_BREAKAWAY_REPORT_DIR` cannot be authenticated, so it exempts nothing
and folds nothing, and the run that relied on it is `mcIncomplete`. io-mon
records each such file it found as an event loss naming the file, so the
cause of the downgrade is visible. This is a deliberate choice, made by the
maintainers on 2026-12-12 over keeping version 1 behind an opt-in: until a
daemon speaks version 2, relying on it costs a rebuild, and a rebuild is the
failure io-mon may make; a forged exemption is not. Only the files that
appeared or changed during the run are named: before it starts the command,
the host lists the directory (each file's name, inode, size and modification
time), and the merge names only files that are not in that list. A file left
from an earlier run is not graded again, unless something rewrites it; it
still counts for nothing. A caller of `mergeFragments` that did not take the
list names every file it finds.

## 6. Every connection carries a nonce

The shim gives every IPC connection a monitored process makes a nonce, on
Linux as on macOS: 128 bits from `getrandom(2)` on Linux and `getentropy(2)`
on macOS, recorded on the connection's `mrIpcConnect` record. The shim draws
it with its own raw system call, so it is never recorded as the program's
entropy use. When the draw fails the connection is recorded with no nonce,
never with a guessable one. A connection record with no nonce cannot be
named by a report, so a connection to a trusted daemon made by a shim that
records none keeps its downgrade.

The client learns the nonce from the shim and passes it to the daemon with
its request, the way it passes the socket path. The shim exports
`int repro_monitor_shim_connection_nonce(int fd, char *buf, size_t cap)`,
found with `dlsym(RTLD_DEFAULT, ...)`: it writes the 32 hex digits of the
nonce recorded for the last connect on `fd`, and a NUL, and returns 32, or
returns 0 when there is none (or `cap` is under 33). On Linux the answer is
bound to the socket the nonce was drawn for: after `close(2)`, or once
`dup2(2)` puts another file on the number, the number has no nonce until a
new connection gets one. Knowing the nonce authenticates nothing (BRA-2); it
only lets a trusted daemon name the connection its report accounts for.

## 7. Platforms

Linux and macOS, the platforms with a breakaway exemption. Windows has none,
and this page changes nothing there. Both are implemented. The Linux side is
verified by `tests/linux/test_io_mon_breakaway_report_authentication.nim`;
the macOS side is verified only by
`tests/macos/test_io_mon_macos_breakaway_report_authentication.nim` and the
version 2 case of `tests/macos/test_io_mon_macos_ipc_breakaway.nim`, which
must be run on a macOS host.

## 8. Tests

- A monitored command that forges a report, both by writing a v1 file with a
  raw `write(2)` and by having a detached helper deliver a v2 report over the
  run's socket while naming itself as the daemon, gets no exemption and no
  folded read: the capture is `mcIncomplete` and the forged read set is not
  in the depfile.
- A daemon named in `IO_MON_BREAKAWAY_DAEMONS` that delivers a v2 report for
  a recorded connection gets that connection exempted and its reads folded:
  the control.
- An endpoint taken over by another listener before the run is not trusted:
  unpinned (the listener runs as the host's uid) or pinned to the original
  daemon's pid. A pin whose start time is not the listener's is not trusted.
- A host that can start processes as another uid (root, `CAP_SETUID`,
  `CAP_SETGID`) trusts no unpinned endpoint.
- A falsifying mutation that skips the credential comparison of §4 turns the
  forgery case red.
- A flood of connections to the report socket does not keep the host from
  stopping it.
- A descriptor number reused after a close, or replaced by `dup2`, never hands
  out a stale nonce.
