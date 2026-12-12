---
title: Monitoring Builds
description: Learn how to wrap compilers, build tools, shell scripts, capture stdio, and manage SIP and daemons.
section: guides
order: 1
---

# Monitoring Builds

This guide covers practical considerations when using `io-mon` to wrap real-world build tools, compilers, and test suites.

---

## Command Wrapping & Exit Codes

The syntax for monitoring any command line is:

```bash
io-mon run [options] -- <command> [args...]
```

### Exit Code Behaviour

`io-mon` transparently propagates the monitored command's exit status:

- If the monitored command exits with code `0`, `io-mon` exits with `0`.
- If the command fails with exit code `42`, `io-mon` exits with `42`.
- If `io-mon` itself encounters a setup or monitor-level failure (e.g. missing shim library or invalid arguments), it prints an error to `stderr` and exits with a non-zero monitor error code.

This guarantees that build scripts relying on `set -e` or standard exit status checks can safely prefix any step with `io-mon run`.

---

## Child Process Trees

Most modern compilers are not monolithic executables:

- `gcc` or `clang` invoke sub-processes such as preprocessors, compiler passes (`cc1`), assemblers (`as`), and linkers (`ld`).
- Language runners like `rustc`, `go build`, or `npm` spawn multi-threaded or multi-process pipelines.

`io-mon` automatically hooks child creation across `fork`, `execve`, and `posix_spawn`. You do not need to wrap sub-commands individually; wrapping the top-level command captures the entire tree.

---

## Capturing Standard I/O

By default, the monitored child inherits the parent's `stdin`, `stdout`, and `stderr`.

When running inside an automated build engine (like `reprobuild`), you may want `io-mon` to take the command's standard output and standard error off the parent's streams. `--capture-stdio` captures them merged and discards them; `--capture-stdio-path PATH` captures them merged and writes them to `PATH`. Either way they do not reach the parent's `stdout` or `stderr`:

```bash
# Capture merged stdout and stderr, and discard them
io-mon run --capture-stdio --depfile build.iomon -- make

# Capture and write merged output to a dedicated file
io-mon run --capture-stdio-path build.log --depfile build.iomon -- make
```

---

## macOS & System Integrity Protection (SIP)

On macOS, binaries protected by System Integrity Protection (such as `/bin/sh`, `/bin/cat`, `/usr/bin/tar`) strip `DYLD_INSERT_LIBRARIES` upon execution. If a build script invokes `/bin/sh`, child monitoring would normally break.

`io-mon` keeps such a program in the monitored tree by running a non-SIP drop-in in its place:

- Every `exec` and `posix_spawn` of a path under `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin` is rewritten to the drop-in of the same name, so an explicit `/bin/sh -c …` stays monitored. When the command itself is a script, a `#!` interpreter under those prefixes is replaced the same way.
- Drop-ins are looked up in `CT_SANDBOX_TOOLS_DIR`, then `STACKABLE_HOOKS_TOOLS_DIR`, then the bundle built into `io-mon`. When `CT_SANDBOX_TOOLS_DIR` is unset, `io-mon run` creates and fills a temporary one.
- A protected program with no drop-in, or one the kernel starts as the `#!` interpreter of a script run inside the build, runs unmonitored, and the run is `mcIncomplete`.

To widen the set of drop-ins, point `CT_SANDBOX_TOOLS_DIR` at a pre-built directory of portable coreutils:

```bash
export CT_SANDBOX_TOOLS_DIR=/opt/metacraft/sandbox-tools
io-mon run --depfile build.iomon -- ./build.sh
```

---

## Linux: 32-bit and Static Programs

On Linux, `io-mon` enters each program through the dynamic loader (`LD_PRELOAD`). These programs cannot be entered that way, or cannot be shown to be:

- a program of a different ELF class or architecture than `io-mon`'s monitor library, such as a 32-bit (i686) program under the 64-bit monitor. The loader prints `wrong ELF class: ELFCLASS64): ignored` and runs the program unmonitored;
- a statically linked program (including static-pie), which has no loader at all;
- a program `io-mon` may run but not read (execute-only, mode `--x`): it cannot check which kind it is, so it treats it as one it cannot enter.

A `#!` script whose interpreter is one of these is in the same position. Whenever the build starts such a program (as the command itself, or through `exec`, `posix_spawn`, `pidfd_spawn`, a raw `execve`, or as the `/bin/sh` that `system`, `popen` and a `wordexp` command substitution start), `io-mon` records an event-loss naming it, for example `uninjectable image: exec: statically linked, … image=/path/to/tool`, and the run is `mcIncomplete`. This holds even when that program goes on to run a monitored one in the same process. A consumer such as a build cache should then re-run the step rather than trust its dependency set. To keep such a step cacheable, use a dynamically linked build of the tool for the same architecture as `io-mon`.

---

## Windows: Injection and the Process Tree

On Windows, `io-mon` starts the command suspended, places it in a job object of its own, and injects its monitor library into the command and into every process the tree creates. A 32-bit (WOW64) child gets a 32-bit build of the library.

- A process the library does not enter, such as a native ARM64 child on Windows ARM64, records no process start, and the run is `mcIncomplete`.
- Every process a member of the job creates joins the job, injected or not, and the job permits no breakaway: a monitored program that passes `CREATE_BREAKAWAY_FROM_JOB` gets `ERROR_ACCESS_DENIED`.
- After the command exits, the run is `mcComplete` only when no member of the job is still alive at the end of a short grace window. A member that is still running makes the run `mcIncomplete` and is left running.
- If the job cannot be created, assigned or counted, the command still runs and the run is `mcIncomplete`.

Work that a member hands to a process that was already running, or to an OS service (a COM server, WMI, the Task Scheduler, a service), runs outside the job. Which of these requests a capture records is set out in [The Windows tree-lifetime guard](https://github.com/metacraft-labs/io-mon/blob/dev/docs/usage.md).

---

## Compiler Daemons & Breakaway Processes

Some build environments use long-running daemon processes (such as Gradle daemon or local compilation caches). If a child connects via IPC to an unmonitored external process, `io-mon` detects the socket connection (`mrIpcConnect`) and conservatively flags the run as `mcIncomplete` to avoid missing out-of-band dependencies.

If the daemon is trusted and cooperates with `io-mon`:

- Name the daemon's Unix-socket endpoint in `IO_MON_BREAKAWAY_DAEMONS`, pinned to
  the daemon's pid as `<path>@<pid>` (several entries are separated by colons).
  Before the build step starts, `io-mon` connects to each endpoint and asks the
  kernel which process is listening; only that process, with that start time,
  can deliver a report for this run, and only when its pid is the pin.
- The daemon delivers each report over the socket `io-mon` serves for the run,
  whose path the build step finds in `IO_MON_BREAKAWAY_REPORT_SOCKET` and hands
  on with its request. It connects, waits for the one-byte acknowledgement
  `io-mon` writes once it has identified the sender, then writes the report and
  closes. A daemon that writes or closes before the acknowledgement is refused
  (on macOS a closed connection can no longer be identified).
- `io-mon` merges the daemon's recorded reads into the main depfile and exempts
  the connection the report accounts for from downgrading completeness.

A report accounts for one connection, named by its nonce. `io-mon` gives every IPC
connection a monitored process makes an unguessable nonce, records it on the
connection's `mrIpcConnect` record, and makes it available to the daemon. A report
names this run, the monitored client and the daemon, and echoes the nonce of the
connection it accounts for, covering everything the daemon did for that connection.
Only that connection is exempt. A report from any process other than a daemon named
in `IO_MON_BREAKAWAY_DAEMONS`, one without a nonce, or one whose nonce `io-mon` did
not record for a connection between that client and that daemon in this run, exempts
nothing. Another connection that no report accounts for, such as a second connection
from the same client or a second request the daemon served concurrently, still makes
the run `mcIncomplete`.

Nothing the build step can see makes a report count: the run id, the socket path
and the nonce all pass through it. What decides is the kernel's account of which
process sent the report. Report files dropped in `IO_MON_BREAKAWAY_REPORT_DIR`, the
earlier way of delivering a report, cannot be checked that way, so they exempt
nothing: a run that relies on one is `mcIncomplete`, and the file is named in an
event loss. Only files that appeared or changed during the run are named; a file
left from an earlier run counts for nothing and is not graded again. See
`docs/contributors/breakaway-report-authentication.md`.

### Pinning the daemon

The program that starts the daemon, outside any monitored build step, passes
the daemon's pid (and, on Linux, its start time) straight into
`IO_MON_BREAKAWAY_DAEMONS`. From a shell wrapper:

```sh
cc-daemon --listen "$XDG_RUNTIME_DIR/cc.sock" &
pid=$!
start=$(sed 's/.*) //' "/proc/$pid/stat" | cut -d' ' -f20)   # field 22
export IO_MON_BREAKAWAY_DAEMONS="$(printf '%s@%s+%s' "$XDG_RUNTIME_DIR/cc.sock" "$pid" "$start")"
io-mon run -- make
```

`cc.sock@$pid` alone also works, but then `io-mon` trusts whatever process has
that pid when the build starts: if the daemon has died and another process of
yours was given its pid, that one. The start time rules it out. On macOS the
start time is the one `proc_pidinfo(PROC_PIDTBSDINFO)` reports, in
microseconds since the epoch.

Take the pin from the program that started the daemon, not from a file a build
step could write. A pidfile in `$XDG_RUNTIME_DIR` can be rewritten by any of
your processes, so a pin read from it is only as trustworthy as that file.

An endpoint without a pin is trusted only when its listener runs as a
different user from `io-mon` (a system daemon), and only when `io-mon` itself
cannot start processes as another user. A listener of your own user could have
been put there by an earlier build step, or started on demand by the build
itself; and when `io-mon` runs as root, or with `CAP_SETUID` or `CAP_SETGID`
(common in CI and containers), a build step could leave a listener of any
user. In those cases only a pin with a start time (`<path>@<pid>+<start>`) is
trusted; a pid-only pin is refused.

The same holds on any host where a build can reach another user without
`io-mon`'s own privileges: subordinate uids (`newuidmap`, as rootless podman
uses), passwordless `sudo` or `doas` (common on CI runners), or membership of
the `docker` group. `io-mon` cannot see those, so on such a host pin **every**
daemon with its start time yourself.

An unpinned endpoint is also refused when its path is a symbolic link or its
directory is writable by your user or by group or others: something of yours
could have swapped the socket.

Pin the process that listens on the endpoint and sends the reports. On Linux
the kernel names the process that created the listening socket, so a
**socket-activated** daemon (its socket created by systemd or launchd and
handed to it) is seen as the service manager and cannot be trusted by any pin.
Such a daemon works only if it also binds an endpoint of its own for `io-mon`,
named with the daemon's pid.

A pin is only as good as whatever supplied it. A daemon running as your own
user can be taken over by another process of that user where the system lets
one process trace another (Linux `ptrace_scope` 0, for example). Run the
daemon as a separate user, or on a host that restricts tracing, when that
matters.
