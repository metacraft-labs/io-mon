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
colon-separated list of the Unix-socket endpoints the daemons listen on. The
host reads it from its own environment and removes it from the monitored
command's.

Before it starts the monitored command, the host connects to each endpoint
and asks the kernel who is listening: `SO_PEERCRED` on Linux, which reports
the credentials the listening socket was created with, and `LOCAL_PEERPID`
with `getpeereid` on macOS. It records the pid, the uid and the process's
start time (Linux: field 22 of `/proc/<pid>/stat`; macOS:
`proc_pidinfo(PROC_PIDTBSDINFO)`). An endpoint that cannot be reached, or whose
peer cannot be identified, is recorded as such and no report from it is ever
accepted. The probe closes its connection without sending anything; a daemon
sees an empty connection and must tolerate it.

The identity is taken once, before the command exists, so nothing the command
does afterwards (unlinking or replacing an endpoint, spawning a listener of
its own) changes which process io-mon trusts. A daemon restarted during the
run has a new start time and is not trusted for that run.

## 4. Delivery

The host serves one Unix stream socket for the run, in a directory it creates
for the run with mode 0700, and hands its path to the monitored command in
`IO_MON_BREAKAWAY_REPORT_SOCKET`, for the client to pass to the daemon the
way it passes the nonce. Knowing the path grants nothing (BRA-2): any process
may connect, and a connection from anything but a trusted daemon is read and
discarded.

For each accepted connection the host takes the sender's credentials at
accept time (`SO_PEERCRED`; `LOCAL_PEERPID` and `getpeereid`) and the start
time of that pid, then reads one report of at most 1 MiB. The connection is
authenticated only when the pid, uid and start time equal one recorded in §3.
A sender that exits before its start time is read is not authenticated. The
daemon therefore sends from the process that listens on its endpoint, not
from a worker it forked. A connection that is not authenticated is closed
unread. An authenticated one has 5 seconds from its accept to reach
end-of-file; a slower or larger report is discarded, so no sender can hold
the host's merge.

A report delivered this way has the header `io-mon-breakaway-report v2`. Its
body is the v1 body (`run`, `client`, `daemon`, `nonce`, `read` lines and the
closing `complete`), with `nonce` required. `daemon` must name the pid the
connection authenticated as.

The socket is served from before the command starts until the command and
every process it started have exited; reports still unread then are drained
before the depfile is merged. A daemon delivers its report before it answers
the client's request, so the report is on the socket by the time the client
can exit. The host serves the socket only when `IO_MON_BREAKAWAY_DAEMONS`
names at least one endpoint, since without one no report could count.

A monitored process's connection to the run's report socket, whose kernel
peer is the host itself, is not graded as a connection to a process outside
the tree: the host only reads on that socket and never answers, so nothing
can reach the tree through it. A connection to that path whose peer is any
other process is judged like every other connection.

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
failure io-mon may make; a forged exemption is not.

## 6. Every connection carries a nonce

The shim gives every IPC connection a monitored process makes a nonce, on
Linux as on macOS: 128 bits from `getrandom(2)` on Linux and `getentropy(2)`
on macOS, recorded on the connection's `mrIpcConnect` record. The shim draws
it with its own raw system call, so it is never recorded as the program's
entropy use. A connection record with no nonce cannot be named by a report,
so a connection to a trusted daemon made by a shim that records none keeps
its downgrade.

The client learns the nonce from the shim and passes it to the daemon with
its request, the way it passes the socket path. The shim exports
`int repro_monitor_shim_connection_nonce(int fd, char *buf, size_t cap)`,
found with `dlsym(RTLD_DEFAULT, ...)`: it writes the 32 hex digits of the
nonce recorded for the last connect on `fd`, and a NUL, and returns 32, or
returns 0 when there is none (or `cap` is under 33). Knowing the nonce
authenticates nothing (BRA-2); it only lets a trusted daemon name the
connection its report accounts for.

## 7. Platforms

Linux and macOS, the platforms with a breakaway exemption. Windows has none,
and this page changes nothing there.

## 8. Tests

- A monitored command that forges a report, both by writing a v1 file with a
  raw `write(2)` and by having a detached helper deliver a v2 report over the
  run's socket while naming itself as the daemon, gets no exemption and no
  folded read: the capture is `mcIncomplete` and the forged read set is not
  in the depfile.
- A daemon named in `IO_MON_BREAKAWAY_DAEMONS` that delivers a v2 report for
  a recorded connection gets that connection exempted and its reads folded:
  the control.
- A falsifying mutation that skips the credential comparison of §4 turns the
  forgery case red.
