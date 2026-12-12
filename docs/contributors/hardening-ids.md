# Adversarial-Hardening IDs

Comments, test headers and research probes in this repository cite short ids
such as `ROUND-2 R-D`, `ROUND-3 S1a`, `ROUND-4 RW2`, `ROUND-5 F` or `T0`. Each
names a break that an adversarial round found in the macOS monitor, or the fix
that closed it. This page defines every such id the tree uses.

## Reading the ids

**An adversarial round** is a campaign of probe programs written to make io-mon
miss a dependency: each probe consumes a marker input through some channel and
the round checks whether the marker reaches the depfile. A probe _breaks_ the
monitor when the input is absent from the depfile while completeness still
reads `mcComplete` — a false negative, which a build system turns into a false
cache hit. Each round attacked the shim as hardened by the rounds before it,
including the previous round's fixes. The probe sources, and for round 5 the
depfiles they produced, are kept under [`research/`](../../research/README.md):

| Round | Probe corpus                           |
| ----- | -------------------------------------- |
| 1     | `research/adversarial-2026-06/`        |
| 2     | `research/adversarial-2026-06-round2/` |
| 3     | `research/adversarial-2026-06-round3/` |
| 4     | `research/adversarial-2026-06-round4/` |
| 5     | `research/adversarial-2026-07-round5/` |

These five rounds attacked the macOS interpose + body-patch backend. The Linux
`LD_PRELOAD` backend had rounds of its own
(`research/adversarial-2026-06-linux-round3/` and `-linux-round4/`, each
explained by its own `README.md` / `REPORT.md`); they number their probes
`1`, `2`, … and use no ids from this page.

**`ROUND-<n> <id>`** names id `<id>` of round `<n>`. The same short id can mean
different things in different rounds (`ROUND-2 R5` is a break, while a test
named `r5_*` or a suite named `R5 …` belongs to round 5), so a citation always
carries the round. Inside a block that already names its round, the bare id
(`S1c`, `break D3`) means the same row of that round.

**Break ids and fix ids.** Rounds 2, 4 and 5 named the breaks they found and
the fix phases that closed them separately: round 2 numbers its breaks `R1`…`R10`
and letters its fix phases `R-A`…`R-D`; round 4 names its breaks by kind (`W1`,
`D1`…`D3`, `IP1`, `V1`, and a primed id such as `S0'` for the _re-break_ of a
round-3 fix) and numbers its fix phases `RW1`…`RW4`; round 5 letters its breaks
`A`…`G` and numbers its fix phases `P1`…`P5`. Round 3 used one id for a break
and for the part of the fix phase that closed it: `S1a` is both the xattr break
and the xattr hooks. `P0` in round 4 is likewise both the bug and its fix.

**The `T` tiers** are the fix tranches of round 1. Round 1 numbered its breaks
`#1`…`#7`, and each tier closes some of them.

## Round 1

Round 1 found seven false negatives and one root cause behind all of them:
io-mon stamped `mcComplete` unconditionally, even when its own records showed it
could have missed something. Completeness was asserted, not earned.

| Break      | What the probe did                                                                                                                                                                                                        |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| round-1 #1 | Daemon-over-socket breakaway: a monitored client asks a daemon started outside the build (sccache, a Gradle daemon, a Bazel worker) to read a file for it. No spawn is recorded and the file is never opened in the tree. |
| round-1 #2 | A `posix_spawn` with `POSIX_SPAWN_SETEXEC` into a hardened binary. The spawn hook recorded after forwarding, and a SETEXEC spawn never returns, so nothing was recorded.                                                  |
| round-1 #3 | `clonefile`, `link` and `copyfile(CLONE)` consume a source file's content without a `read`, so the source was not recorded.                                                                                               |
| round-1 #4 | A toolchain's dependent-dylib closure (libLLVM, libclang-cpp) is mapped by dyld without a hooked `open`, so none of it was recorded.                                                                                      |
| round-1 #5 | The `getattrlist` family probes a file's existence and mtime without producing a stat record.                                                                                                                             |
| round-1 #6 | A raw `svc` or an indirect `syscall(2)` never enters libSystem, so no named-symbol hook sees it. Only a kernel-sourced backend can see it.                                                                                |
| round-1 #7 | Narrower variants: a plugin loaded only by `dlopen`, the target of a symlink, and a file opened through a `/.vol/<dev>/<inode>` path.                                                                                     |

| Tier | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T0   | Earned completeness. The merge proves from the records that the whole process tree was monitored, and injects an event loss (so `mcIncomplete`) for each piece of evidence that it was not: (a) a spawn with no matching child `process-start`, (b) a pid whose `exec` count has caught up with its `process-start` count, which is what an exec into an un-injectable image leaves behind (a monitored image adds one `process-start` per `exec`), (c) an IPC connect to a peer outside the monitored set. `writer.unmonitoredSubtreeLossDetails` implements it. Turns breaks #1 and #2 into conservative re-runs before any precise hook exists. |
| T1   | Records a `POSIX_SPAWN_SETEXEC` spawn and flushes before forwarding, as the `execve` hook does, and makes the shim override a caller-supplied value of its injection variables (an empty `DYLD_INSERT_LIBRARIES=` included) instead of keeping it. Closes break #2.                                                                                                                                                                                                                                                                                                                                                                                |
| T2   | Mechanical content and metadata hooks: `clonefile`/`link`/`copyfile` record the source as read, the `getattrlist` family records path probes, and opens of a symlink or a `/.vol` path also record the resolved target. Closes breaks #3, #5 and #7's symlink and `/.vol` arms.                                                                                                                                                                                                                                                                                                                                                                    |
| T3a  | IPC breakaway detection: a `connect(2)` hook records `mrIpcConnect` with the peer pid, and T0's signal (c) downgrades a connection to a peer outside the tree. A cooperating daemon can instead report the reads it served (the trusted-daemon breakaway report), which keeps the capture complete. Closes break #1 for sockets.                                                                                                                                                                                                                                                                                                                   |
| T3b  | Library-load capture: the dyld add-image callback records non-system dependent dylibs and `dlopen`ed images as reads. Closes break #4 and #7's `dlopen` arm.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| T3c  | The EndpointSecurity backend, the only structural answer to break #6. Designed and present as a skeleton (`src/io_mon/backends/endpoint_security.nim`); it needs an Apple-granted entitlement and is not shipped, so T0 keeps such a capture from claiming completeness it has not earned.                                                                                                                                                                                                                                                                                                                                                         |

## Round 2

Round 2 attacked the gaps round 1 deferred and the round-1 fixes themselves.

| Id          | Kind  | Meaning                                                                                                                                                                                                                                                                                                                                                    |
| ----------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ROUND-2 R1  | break | An un-injectable top-level command (any SIP-protected or notarized tool) produced an empty depfile stamped `mcComplete`: T0 checked subtrees, never that the root itself was monitored. Fixed by the root guard: the launcher passes the root pid to the merge, which requires a `process-start` from it.                                                  |
| ROUND-2 R2  | break | XPC / Mach-port breakaway: a service reached through `bootstrap_look_up` or XPC never calls `connect(2)`, so T3a saw nothing. Closed by R-C.                                                                                                                                                                                                               |
| ROUND-2 R3  | break | A pure `O_RDWR` open was classified as an output, so an input opened read-write (an SQLite database) dropped out of the inputs. Fixed by classifying it as an input unless it is written.                                                                                                                                                                  |
| ROUND-2 R4  | break | The `stat`/`lstat`/`access` probes recorded the path as given, not canonicalized as opens already were, so a consumer keyed on canonical paths could not match it. Fixed by canonicalizing probes and recording the `(dev, ino)` identity for hardlinks.                                                                                                   |
| ROUND-2 R5  | break | Kill-before-flush: a SIGKILLed process loses its buffered read records while its early-flushed `process-start` survives. Fixed with a per-thread sentinel marking an unflushed read tail, which the merge counts as a loss; ROUND-5 F later replaced the sentinel.                                                                                         |
| ROUND-2 R6  | break | The library-load filter excluded the shim by substring match, so a dependency dylib whose name contained the shim's name was dropped. Fixed by excluding the shim by its exact image identity and realpath.                                                                                                                                                |
| ROUND-2 R7  | break | Process matching used bare pids, which macOS reuses, so a recycled pid could satisfy T0's checks. Fixed by keying processes on `(pid, kernel start time)`.                                                                                                                                                                                                 |
| ROUND-2 R8  | break | Trusted-daemon breakaway reports were unauthenticated: a forged, partial or stale report could suppress the IPC downgrade. Fixed by a per-connection nonce, run-id scoping and a required explicit-completeness line. Superseded: a report counts only from a configured daemon identified by its kernel credentials (breakaway-report-authentication.md). |
| ROUND-2 R9  | break | `mmap`/`msync` were unhooked, so content written through a `MAP_SHARED` writable mapping (how ld64 writes its output) and content read through a mapping were invisible. Fixed by an mmap hook that records file-backed mappings.                                                                                                                          |
| ROUND-2 R10 | break | Non-file determinism inputs (environment variables, `sysctl`, `uname`, clocks, entropy) cannot appear in a file depfile at all. Closed by R-D.                                                                                                                                                                                                             |
| ROUND-2 R-A | fix   | Completeness-machinery hardening: the fixes for R1, R5, R7 and R8.                                                                                                                                                                                                                                                                                         |
| ROUND-2 R-B | fix   | Hook coverage: the fixes for R3, R4, R6 and R9.                                                                                                                                                                                                                                                                                                            |
| ROUND-2 R-C | fix   | Hooks `bootstrap_look_up` and `xpc_connection_create_mach_service` and records a lookup of a service outside the tree as an IPC connect, reusing T3a's downgrade. Closes R2. Its blanket exemption of `com.apple.*` names fell to ROUND-3 S0.                                                                                                              |
| ROUND-2 R-D | fix   | Records non-file inputs as evidence rather than as monitoring loss: `getenv`, `sysctl`, `uname` and host names as observed inputs, clocks as time reads, and entropy draws made by the program's own code as non-determinism. The consumer decides what to invalidate. Closes R10.                                                                         |

## Round 3

Round 3 attacked the round-2-hardened shim. An id names a break and the part of
the fix phase that closed it.

| Id          | Kind      | Meaning                                                                                                                                                                                                                                             |
| ----------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ROUND-3 S0  | break+fix | Any unsigned process could register an unused `com.apple.<name>` Mach service and escape R-C's name-prefix exemption. Fixed by exempting a `com.apple.*` name only when the SIP-protected launchd plists declare it. Re-broken as ROUND-4 S0'.      |
| ROUND-3 S1  | fix phase | Content-channel hooks: the reads that bypass `read(2)`, S1a to S1d. Introduces the `mrExternalContent` record.                                                                                                                                      |
| ROUND-3 S1a | break+fix | A dependency read from an extended attribute's value (`getxattr`, `listxattr`, …) left no record. Fixed by hooking the xattr family as metadata reads and writes.                                                                                   |
| ROUND-3 S1b | break+fix | A monitored consumer that `shm_open`s and maps a POSIX shared-memory object produced outside the tree left no record. Fixed by hooking `shm_open` and downgrading a consumed shm object no in-tree process created.                                 |
| ROUND-3 S1c | break+fix | A read on an inherited or otherwise unrecorded fd (`tool < input`) produced a read with an empty path. Fixed by resolving such an fd with `F_GETPATH` and downgrading when it is a socket or pipe whose writer is outside the tree.                 |
| ROUND-3 S1d | break+fix | A FIFO fed by an out-of-tree writer, and `sendfile`/`pread`/`preadv`/`readv`, which read a source without the hooked `read(2)`. Fixed by hooking those calls as reads of the fd's path and downgrading an out-of-tree FIFO feeder.                  |
| ROUND-3 S2  | fix phase | fd-to-path and path fidelity, S2a to S2d.                                                                                                                                                                                                           |
| ROUND-3 S2a | break+fix | `fstatat`/`getattrlistat` with a real directory fd recorded a bare relative path. Fixed by recording the canonical absolute path resolved through the directory fd.                                                                                 |
| ROUND-3 S2b | break+fix | Round 2 canonicalized only read opens. Fixed by canonicalizing every successful open, writes included.                                                                                                                                              |
| ROUND-3 S2c | break+fix | An `execve`/`posix_spawn` through a symlink recorded only the link. Fixed by also recording the resolved target binary.                                                                                                                             |
| ROUND-3 S2d | break+fix | A read through a `dup`/`dup2`/`fcntl(F_DUPFD)` copy had no path, and a `dup2` over an open fd left a stale mapping. Fixed by hooking fd duplication and copying or clearing the fd-to-path entry.                                                   |
| ROUND-3 S3  | fix phase | Completeness residuals, S3a to S3c.                                                                                                                                                                                                                 |
| ROUND-3 S3a | break+fix | An in-tree tool could forge a complete trusted-daemon report that omits the file it was served. Fixed by rejecting a report file any monitored process wrote. Superseded: report files no longer count at all (breakaway-report-authentication.md). |
| ROUND-3 S3b | break+fix | R-D attributed entropy only to the main executable, so a `dlopen`ed plugin's draws went unrecorded. Fixed by attributing entropy from any registered non-system image.                                                                              |
| ROUND-3 S3c | break+fix | A library caller that reused a fragment directory folded the previous run's fragments into this run. Fixed by namespacing fragments with a run id and dropping records from other runs.                                                             |

## Round 4

Round 4 attacked the write side, directory and negative dependencies, and the
round-3 fixes themselves.

| Id           | Kind      | Meaning                                                                                                                                                                                                                                                                                                                                           |
| ------------ | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ROUND-4 P0   | bug+fix   | A transparency bug, not a false negative: the body-patch backend routed both `getdirentries` and `__getdirentries64` through the 32-bit syscall, so `readdir` returned garbage and CPython could not start. Fixed by giving each its own forwarder.                                                                                               |
| ROUND-4 W1   | break     | Writes through `pwrite`/`writev`/`ftruncate`/`truncate` were unhooked, so a file opened `O_RDWR` and written only that way stayed an input. Closed by RW1.                                                                                                                                                                                        |
| ROUND-4 D1   | break     | A directory enumeration carried no fingerprint, so adding and removing entries without changing their count was invisible. Closed by RW2, which records the directory's mtime and size.                                                                                                                                                           |
| ROUND-4 D2   | break     | `stat`-only probes recorded `(dev, ino)` but not mtime and size, so make-style mtime dependencies were invisible. Closed by RW2.                                                                                                                                                                                                                  |
| ROUND-4 D3   | break     | `mkdir`/`rmdir`/`unlink` left no record. Closed by RW2, which records them and `symlink` as path mutations.                                                                                                                                                                                                                                       |
| ROUND-4 S0'  | re-break  | Re-broke ROUND-3 S0: an unsigned binary registers a genuine declared name such as `com.apple.cfprefsd.daemon`. Fixed in RW3 by checking, from an XPC connection's audit token on the program's own reply, that the responder is a platform binary. A bare `bootstrap_look_up` port has no obtainable owner and keeps the declared-name allowlist. |
| ROUND-4 S1'  | re-break  | Re-broke ROUND-3 S1b: the shm exemption matched name prefixes, so an object named `apple.shm.evil` was exempt. Fixed in RW3 by exempting only the exact names of the genuine system shm objects.                                                                                                                                                  |
| ROUND-4 S3b' | re-break  | Re-broke ROUND-3 S3b: entropy from a dylib linked at build time (not `dlopen`ed) was never attributed. Fixed in RW4; attribution now covers every non-system image.                                                                                                                                                                               |
| ROUND-4 IP1  | break+fix | An inherited pipe from an out-of-tree writer was recorded as an opaque channel and never downgraded. Fixed in RW3 by recording the `(dev, ino)` of every pipe, socketpair and socket an in-tree process creates and downgrading an opaque read nothing in the tree created.                                                                       |
| ROUND-4 V1   | break+fix | A process (a `vfork` child, or any process) that reads and then leaves through `_exit` loses its buffered records while the capture stays complete. Fixed in RW4 by hooking `_exit`/`_Exit` to flush the fragment batch first.                                                                                                                    |
| ROUND-4 RW1  | fix       | Write-side content hooks: `pwrite`, `pwritev`, `writev` and `ftruncate` record a write on the fd's path, and `truncate` on the canonical path. Closes W1.                                                                                                                                                                                         |
| ROUND-4 RW2  | fix       | Directory and metadata-structure dependencies: closes D1, D2 and D3.                                                                                                                                                                                                                                                                              |
| ROUND-4 RW3  | fix       | Re-closes the exempt-by-name re-breaks S0' and S1', and IP1, by pairing or verifying instead of trusting a name.                                                                                                                                                                                                                                  |
| ROUND-4 RW4  | fix       | Completeness residuals and integrity: S3b' and V1.                                                                                                                                                                                                                                                                                                |

## Round 5

Round 5 attacked the round-4-hardened shim on five fronts: path fidelity, mmap
of an fd opened outside the tree, determinism channels, the kill-before-flush
guard, and raw syscalls.

| Id         | Kind  | Meaning                                                                                                                                                                                                                                 |
| ---------- | ----- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ROUND-5 A  | break | A probe of a path that does not exist (ENOENT, the normal outcome of an include search) was recorded non-canonically (bare relative, `/tmp` rather than `/private/tmp`). Closed by P1.                                                  |
| ROUND-5 B  | break | A file opened outside the tree (inherited, or passed with `SCM_RIGHTS`) and consumed by `mmap` with no `read(2)` left no record. Closed by P3.                                                                                          |
| ROUND-5 C  | break | Framework entropy (`SecRandomCopyBytes`, `CCRandomGenerateBytes`) and commpage time drew no evidence record. Closed by P2 for the entropy; the commpage clocks stay a documented residual because interposing them crashes the process. |
| ROUND-5 D  | break | Files read through an inline `svc` in the program's own code, or through `syscall(2)`, bypassed every named hook and stayed `mcComplete`. Made safe by P5.                                                                              |
| ROUND-5 E  | break | `statfs`/`fstatfs` were unhooked. Closed by P2.                                                                                                                                                                                         |
| ROUND-5 F  | break | A monitored process could defeat round 2's kill-before-flush sentinel file by unlinking it or by making the fragment directory unwritable. Closed by P4.                                                                                |
| ROUND-5 G  | break | A `MAP_SHARED` read mapping later made writable with `mprotect` was recorded as an input. Documented at the time as a safe residual (it can mis-mark an output, never miss an input); a later fix records it as a write.                |
| ROUND-5 P1 | fix   | Lexical canonicalization (firmlinks, the working directory, `.` and `..`) of paths recorded without an fd, such as failed opens and probes. Closes A.                                                                                   |
| ROUND-5 P2 | fix   | Determinism channels: records `SecRandomCopyBytes` and `CCRandomGenerateBytes` as non-determinism and `statfs`/`fstatfs` as path probes. Closes C's entropy arm and E.                                                                  |
| ROUND-5 P3 | fix   | Records a non-executable mapping of an fd that has no in-tree open record, resolving its path with `F_GETPATH`, behind a pure-C table of in-tree fds that keeps allocator-reentrant mappings out of the hook. Closes B.                 |
| ROUND-5 P4 | fix   | Replaces the sentinel file with markers written into the fragment itself (`read-tail-pending` when a batch holds unflushed reads, `read-tail-committed` after the flush), which the merge nets. Closes F.                               |
| ROUND-5 P5 | fix   | Scans the main executable for inline `svc #0x80` and hooks `syscall(2)`; either downgrades to `mcIncomplete`. The interpose backend cannot record which file such a syscall read, only that one may have been missed. Makes D safe.     |
