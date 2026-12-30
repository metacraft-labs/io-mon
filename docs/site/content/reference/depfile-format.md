---
title: Depfile Format & Records
description: Detailed technical specification of the .iomon binary depfile header, body, record taxonomy, and completeness states.
section: reference
order: 2
---

# Depfile Format & Records

`io-mon` depfiles are stored in a compact, canonical binary format with the `.iomon` extension.

---

## File Header

Every `.iomon` file begins with a binary header:

- **Magic Identifier**: 4 bytes (`IOMN`).
- **Format Version**: Wire version number (currently `3`). A reader accepts every version from `1` up to the one it
  was built with, and rejects a newer file as `mrUnsupportedVersion`. The version is bumped whenever a writer can emit
  bytes an older reader would reject, such as a new record kind (`IomonVersion` in `src/io_mon/types.nim`). Version `2`
  added `mrConnectAttempt`; version `3` added `mrParticipantElision`.
- **Producer Version**: Version identifier of the `io-mon` binary that wrote the file.
- **Backend Family**: Identifies the host capture engine (`posix-preload`, `macos-interpose`, `windows-shim`).
- **Completeness Status**: The critical validation flag, `mcComplete` or `mcIncomplete`, defined in
  [The Completeness Guarantee](/getting_started/overview#the-completeness-guarantee).

---

## Record Taxonomy (`MonitorRecordKind`)

The depfile body consists of a sequence of binary records representing discrete operations:

| Record Kind            | Description                                     | Key Fields                         |
| :--------------------- | :---------------------------------------------- | :--------------------------------- |
| `mrProcessStart`       | Process initialization under the monitor        | `osPid`, `parentOsPid`, `path`     |
| `mrProcessExec`        | Execution of a new binary image via `execve`    | `osPid`, `path`                    |
| `mrProcessSpawn`       | Creation of a child process                     | `osPid`, `childPid`                |
| `mrFileOpen`           | File descriptor acquisition                     | `path`, `flags`                    |
| `mrFileRead`           | Content read from a regular file or link        | `path`                             |
| `mrPathProbe`          | File metadata check (`stat`, `access`)          | `path`, `probeResult`              |
| `mrFileWrite`          | File creation, modification, or truncation      | `osPid`, `path`                    |
| `mrDirectoryEnumerate` | Reading directory entries (`opendir`/`readdir`) | `path`                             |
| `mrLibraryLoad`        | Shared library load (`dlopen`, `LoadLibraryW`)  | `path`, `detail`                   |
| `mrIpcConnect`         | Connection to a UNIX or TCP socket              | `osPid`, `path`, `detail`          |
| `mrConnectAttempt`     | Failed TCP (AF_INET/AF_INET6) connect           | `osPid`, `path`, `detail`          |
| `mrParticipantElision` | An observation elided as a hook participant's own work (see below) | `osPid`, `result` (ordinal), `flags` (elided kind) |
| `mrEventLoss`          | Transport saturation, lost or unreadable event  | `osPid`, `detail`                  |
| `mrBackendProfile`     | Environmental telemetry and host flags          | `detail`                           |
| `mrCapabilityGap`      | Platform boundary that prevented observation    | `detail`                           |

The observation kinds (`mrFileOpen`, `mrFileRead`, `mrPathProbe`, `mrDirectoryEnumerate`, `mrLibraryLoad`, and the
environment, sysctl and clock reads) do not list `osPid`: some never name the process that made the observation and
the others name it only on some transports, so a consumer cannot rely on it. See [Observer Attribution](#observer-attribution).

On Windows, an `mrProcessSpawn` written by the shim's `CreateProcessW` or `CreateProcessA` hook carries the call's
BOOL in `result` (1 created, 0 failed), the creation flags the caller passed in `flags` (verbatim, without the
`CREATE_SUSPENDED` the shim adds to inject the child), and, when the call failed, its Win32 error as an `err=<n>` token
in `detail`. A refused `CREATE_BREAKAWAY_FROM_JOB` request therefore reads `flags` with bit `0x01000000` set and
`err=5`. The record says what the caller got: when the shim had to terminate a child it was injecting (`inject=ioChildTerminated`),
the caller's call failed with `ERROR_TIMEOUT`, so the record reads `result` 0 and `err=1460` on both hooks, though it still
names the child's process id. A record with `inject=pending` names a child whose injection has no recorded end; the depfile
then also carries an `mrEventLoss` and is incomplete. Filling `flags` and adding the token changed no byte layout, so the format version did not move.

An `mrDirectoryEnumerate` is a dependency on the directory's membership, not on the entries it returned: a consumer
invalidates it when an entry is added to or removed from `path`. A record whose `detail` carries
`glob pattern=<component>` depends only on the entries that match that component.

---

## Record Data Structure

In Nim, records are represented by the `MonitorRecord` object:

```nim
type
  MonitorRecord* = object
    kind*: MonitorRecordKind
    observationKind*: uint8
    seq*: uint64
    osPid*: int64
    parentOsPid*: int64
    threadId*: int64
    childOsPid*: int64
    result*: int64
    flags*: uint32
    probeResult*: uint8
    path*: string
    detail*: string
```

### Path Spelling

On Linux and macOS a recorded file path is the path as the process spelled it, made absolute. It is **not**
symlink-resolved, and it can still contain `..`:

- A relative path is made absolute using the process's working directory at the moment of the call (or, for a `*at`
  call, the directory its descriptor names). On macOS, when that directory cannot be named, the path is kept as passed
  and the capture is graded incomplete, so a consumer never anchors it on a guessed directory.
- Only a leading `..` of a relative path is folded into that directory. A `..` after a component of the path is kept,
  because in `link/../x` it applies to where `link` points, not to the directory that holds `link`.
- An absolute path is recorded unchanged.

A consumer that asks whether a path lies beneath some root must therefore resolve it itself, lexically and through
symlinks, rather than compare the recorded text: `/root/a/../../etc/passwd` and `/root/link/secret` (with `link` a
symlink out of `/root`) both start with `/root/`.

- On Windows, paths are normalized to uppercase drive letters and backslash delimiters.

### Observer Attribution

Every record has four observer fields: `osPid`, `parentOsPid`, `threadId` and `childOsPid`. Which records fill them
depends on the record kind, and for some kinds on the transport that carried the record from the monitored process.
The rule exists because io-mon records a dependency **once per distinct fact**, not once per process that observed it.
A compiler driver that starts thousands of workers would otherwise write the same header search, the same library load
and the same environment read down thousands of times, differing only in the pid.

- **Process records keep their observer on every platform.** No transport and no merge step drops the observer of
  `mrProcessStart`, `mrProcessExec`, `mrProcessSpawn`, `mrFileWrite`, `mrIpcConnect`, `mrConnectAttempt`,
  `mrParticipantElision`, `mrExternalContent`, `mrPathMutation`, `mrEventLoss` or the other process-scoped kinds: they carry the pid of the
  process that produced them. The process tree, and which program each process ran, are read from these records. The
  exception is an `mrEventLoss` that the monitor writes on a process's behalf, such as the marker for a record the set
  transport could not take or a loss the merge detects; it may have `osPid` `0`.
- **Fact-scoped observations never name the observer.** `mrLibraryLoad`, `mrEnvRead`, `mrSysctlRead` and
  `mrTimeRead` have all four observer fields `0` on every platform. Each distinct fact (kind, path, detail, result) is
  one record however many processes observed it, and the merge folds the per-process copies that a fragment file
  delivers into that one record.
- **Path-scoped observations name the observer only on the fragment transport.** On Linux the default transport is a
  shared-memory **set transport** that keeps one element per distinct observation. For `mrFileOpen`, `mrFileRead`,
  `mrPathProbe` and `mrDirectoryEnumerate` the element omits the observer, so these records have all four observer
  fields `0`. One record stands for every process of the same executable incarnation (image and exec generation) that
  made the same observation. Observations by different executables are still separate records, but the record does not
  say which executable made them. A record that a Linux process cannot publish to the set (an oversize path, for
  example) is not written anywhere else: it is replaced by an `mrEventLoss` and the capture is marked incomplete. The
  `.iomon-frag` fragment transport is the only one on macOS and Windows, and the one Linux uses when
  `REPRO_MONITOR_DEP_SHM_DISABLE` is set or the monitor could not create the set; there these four kinds carry the pid
  of the process that made the observation.

Attributing a path-scoped or fact-scoped observation to the process that made it is a **non-goal**. A consumer must not
depend on the observer fields of these eight kinds being non-zero on any platform, because whether they are filled
depends on the kind and on a transport the consumer does not choose. A consumer that needs to know which program a process ran reads that process's
`mrProcessStart` (see [The Process-Start Image](#the-process-start-image)), not the reads the process made.

### The Process-Start Image

The `path` of an `mrProcessStart` is the exception to the rules above: it is the file the process image runs, as the
kernel resolved it (`/proc/self/exe` on Linux, `proc_pidpath` on macOS, `QueryFullProcessImageNameW` on Windows),
absolute and symlink-resolved. It names the program that ran even when the exec or spawn record only carries a bare
name looked up in the program's own `PATH`, a relative path, or a descriptor. An image that could not be read is an
empty `path` with the `detail` token `image=unresolved`. Like every shim record it is reported by the monitored process
itself, so it is as trustworthy as the exec and file records and no more. See `docs/usage.md`, "The process-start
image".

## Elided Participant Work

Another hooking library may run in the monitored program beside io-mon's shim: an agent harness's tracer, for
example, built on the same stackable-hooks framework. Such a library does work of its own in every process: it reads
its own environment variables, probes paths, reads entropy, talks to its daemon. None of that is the program's input.

It cannot be recognised by the image that made a call, because the same library forwards the program's own calls from
inside its image. Libraries that take part in stackable-hooks coordination therefore keep a per-thread "busy depth":
they raise it around their own work and run every call they forward at depth zero. The shared counter is found through
the exported `__STACKABLE_BUSY` object (`{pthread_once_t; pthread_key_t}`), the depth being the thread's
`pthread_getspecific` value.

When a blessed daemon is named (`REPRO_MONITOR_BLESSED_DAEMON`, see the usage guide), the shim writes an observation
made at a non-zero depth as an `mrParticipantElision` record instead of the observation: no path, no detail beyond the
stamps described below, the elided record's kind in `flags`, and its ordinal in its process in `result`, so every elision is counted. An elided
observation is never an input of the program, and it does not stand in for a later observation of the same name by
the program, which is recorded as usual. With no blessed daemon named, the depth is never read and nothing is elided.

Two kinds are never elided by depth. A connect is exempted only by the identity-checked blessing of the named
endpoint, so a participant's connect to any other peer stays a monitor loss. A library load is never elided by depth,
because the loader reports an image once and a load elided as a participant's would hide the program's own later load
of the same library. Library loads are attributed by image only: a load is the client's when its realpath is one of the
named client libraries or lies under the client's own package root (`/nix/store/<first component>/` of its realpath; a
client outside `/nix/store` owns only its exact images). Every other library, even one only the client links, is
recorded as the program's input. The depth is honoured only when the canonical `__STACKABLE_BUSY` is defined in a
named client library; otherwise it is ignored, and connects to the named endpoint carry `busy=refused`.

Any process can set `REPRO_MONITOR_BLESSED_DAEMON` for its children, so a build step could name a socket it serves and
its own library as a client. The monitor's host therefore writes the value the action was started with into the
fragment directory, as the file `blessed-daemon` (`set:<value>`, `unset`, or `refused` for a nested host), and a shim
honours its variable only when it equals that pin. On macOS, and on Linux's file transport, the shim opens its fragment
directory once, reads the pin through that handle, and writes every fragment through it, refusing a symlink or a hard
link at a fragment's name, and any fragment outside that directory: a pin a build step forged in a directory of its own
then governs only the records written beside it. Records linked or moved from there into the host's directory
afterwards are caught on Linux by their pin stamps (below); macOS does not stamp them yet. A pin that differs marks the process start `blessed=diverged`; a missing or unreadable one,
`blessed=unverified`. Either way nothing is blessed, the depth is never read, and connects to the named endpoint carry
`blessed=refused`.

On Linux's shared-memory transport (`REPRO_MONITOR_DEP_SHM`) the pin travels in the dependency set instead: the host
writes a digest of it into two control words of the set before it spawns the root, the shim reads them once through
the mapping its records go into, and a blessing that matches is honoured (one that does not carries
`blessed=diverged`). The host records a loss when the words differ, after the run, from what it wrote.

On both Linux transports a process that asks for a blessing stamps the pin it read, as `pin=<32 hex digits>` (the first
128 bits of the pin's SHA-256), on its process start and on every record its blessing changes: a `blessed=1` connect
and a participant elision. The host records a loss, with the count, when any such record carries a stamp that is not
the pin it wrote, or none. A process start's stamp is not graded: a pin read is not a blessing acted on, and an honest
nested host pins `refused` for its own action. That catches a pin changed during the run, and records written under a pin of a build step's own and then
linked or moved into the host's directory. A monitor host that is itself inside a capture on the Linux file transport
passes no blessing down to the action it starts.

On Linux, once a blessing is honoured, three more rules hold. Every Linux record carries the run stamp in its
`detail`, an elision included (beside the pin stamp, it names nothing else). A raw inline system call the shim traps is classified later, at
exit or before an exec, by whichever thread drains it, so such a deferred observation is never elided by depth: the
draining thread's depth says nothing about the thread that made the call. And an elided read never marks a
descriptor as read, nor an elided path resolution as resolved, so the program's own later read or resolution is still
recorded.
