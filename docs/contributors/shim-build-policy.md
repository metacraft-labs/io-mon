# io-mon shim build policy

io-mon injects `librepro_monitor_shim` into arbitrary host programs
(`DYLD_INSERT_LIBRARIES` on macOS, `LD_PRELOAD` on Linux). Its hooks run _inside_
those programs, sometimes in **hostile contexts** — most importantly **inside
libmalloc**, which grows an arena via `mmap` while holding its arena lock.

io-mon's stance is deliberately **conservative**: compile the shim as close to
plain C as its feature set allows, minimize compiler-injected "magic," and keep
any code path reachable from a hostile context out of the Nim runtime entirely.

For the general hazard analysis and the menu of settings, see
`nim-stackable-hooks/docs/compilation-settings.md`. This document records io-mon's
concrete choices and the reasoning.

## Build settings

The shim is built (see `scripts/build_shim.sh`,
`src/io_mon/shim/linux_preload.nim.cfg`,
`src/io_mon/shim/macos_interpose.nim.cfg` and
`src/io_mon/shim/windows_interpose.nim.cfg`) with the settings below. On
Windows only `-d:noSignalHandler` is applied through the `.nim.cfg`. The
Windows build keeps `--mm:orc`, and its trace settings are unchanged.

- `--stackTrace:off --lineTrace:off` — removes the per-proc `framePtr` **threadvar**
  push. A monitor shim never needs Nim stack traces; error context is carried in the
  records it emits.
- `-d:noSignalHandler` — the shim must **not** install signal handlers. Doing so
  clobbers the host program's own handlers — e.g. rustc installs a `SIGSEGV`
  handler on a sigaltstack for stack-overflow detection, and the Rust/Go runtimes
  rely on theirs. A monitor observes; it does not handle the host's faults.
  On Windows the Nim handler takes over an injected child's access
  violations. The child prints `SIGSEGV: Illegal storage access` and exits 1,
  which hides the real exception and blames Nim in a program (gcc, cc1) that
  contains none. That is how an injection defect presented on a Windows CI
  host in 2026-09. `tests/portable/test_shim_signal_handler_policy.nim` pins
  the define for all three shims. Linux also loads a real library after
  installing host fault handlers and verifies that signal delivery reaches
  them with their masks intact. Its C flush wrapper still forwards to the
  original disposition; the forbidden handler here is Nim's runtime handler.
- `--mm:arc` — deterministic reference counting, no background cycle-collector
  thread; more C-like than `orc`. The shim's data has no reference cycles.
- `--threads:on` — required: the shim records from every host thread.
- **C optimisation level `-O0` in debug (`IO_MON_BUILD_MODE=debug`, the
  default) and `-O3` in release, with `_FORTIFY_SOURCE` off in both** — stated
  by `scripts/build_shim.sh` for every shim image, never left to the compiler
  wrapper. nixpkgs' cc-wrapper turns its `fortify`/`fortify3` hardening flags
  into `-O2` plus `_FORTIFY_SOURCE`, and applies them only where a stdenv
  shell has activated its roles, so before this rule the same `repro build`
  compiled the debug shim at -O2 from `nix develop` and at -O0 from a plain
  shell. The -O0 build crashed on a nim-stackable-hooks raw-syscall defect
  (a `CLONE_VM` child overwrote its parent's stack frame) that the -O2 build
  hid. The debug lane therefore stays at -O0 everywhere: it is the lane that
  catches code relying on what the optimiser keeps in registers. Fortify is
  off because it does nothing at -O0, so enabling it only in release would
  give the two lanes different libc entry points (`__read_chk` for `read`);
  the non-Nix toolchains never enabled it. The wrapper appends its
  `-D_FORTIFY_SOURCE=<n>` after the caller's arguments, so the script removes
  `fortify`/`fortify3` from `NIX_HARDENING_ENABLE*` instead of overriding the
  macro; the wrapper's other hardening flags stay as the toolchain sets them.
  `tests/linux/test_io_mon_shim_optimisation_level_is_stated.nim` builds the
  shim in both modes with and without the wrapper's fortify hardening and
  requires identical code, no fortified libc imports, and the mode's level as
  the last `-O` of every C compile Nim lists (`--listCmd`).
- **Each Linux build's private compiler cache and staging directory are
  removed when `scripts/build_shim.sh` exits**, whether the build succeeded,
  failed to compile, or was refused for carrying a `DT_RUNPATH`. Both are
  named by a random build id, so no later build reuses them; kept, they piled
  up one object tree per build and one staged image per failed build.

On Linux, a successful exec in a `vfork` child cannot unwind Nim trace frames.
The suspended parent shares the child's TLS, so retaining `framePtr` can leave
it pointing into abandoned child stack memory. Disabling trace generation at
the library entry module removes that runtime state from all shim modules.
The existing live-PID and C recursion-guard restoration remain required.
`test_io_mon_propagation.nim` exercises repeated real vfork/exec, reuses the
child stack, and requires child reads and resumed-parent writes with complete
capture. `test_io_mon_vfork_frame_state.nim` also queries the actual frame
pointer through a test-only include immediately before and after vfork; this
catches an abandoned frame even when later stack reuse does not crash. This is separate from allocation ownership and exception handling.

On Linux/glibc, `-d:useMalloc` is paired with `ioMonGlibcPrivateHeap`. The
shim's own malloc/calloc/realloc/free references bind to hidden definitions
of those four symbols inside the shim, over the shim's own allocator in
`src/io_mon/shim/linux_private_heap.c`: size classes carved from anonymous
`mmap` issued as raw system calls. It uses neither an executable's replacement
allocator (rustc calls `clock_gettime` and Chromium's PartitionAlloc calls
`syscall(SYS_mprotect)` under their allocator locks) nor glibc's (whose main
arena grows the program break, which bash's bundled sbrk allocator assumes it
owns). This retains process-lifetime ownership (including frees after the
allocating host thread exits). The definitions are absent from the shim's
dynamic symbol table, so they do not interpose malloc for the host or change
its allocation policy. They need no linker option: GNU ld's `--wrap`, used
before, is refused by `zig cc`, which cross-builds the shim for 32-bit ARM.
`tests/linux/test_io_mon_shim_needs_only_the_c_runtime.nim` links the shim
with GCC, with Clang where it is installed, and on x86-64 with zig for 32-bit
ARM, and requires that it imports none of the four.

The allocator never waits forever: a call re-entered from a signal handler, or
one facing a lock inherited from a thread that does not exist in the process,
is served by its own mapping instead; see the file's header and
`tests/linux/test_io_mon_shim_private_heap.nim`.

macOS uses the same allocator (`src/io_mon/shim/private_heap_core.h`, shared
by `linux_private_heap.c` and `macos_private_heap.c`), for the same reason
through libmalloc: a hook that records from a signal handler which
interrupted the host inside `malloc` would take the zone lock its own thread
holds, and libmalloc kills the process (measured on macOS 26.5.1, exit 137).
ld64 has no `--wrap`, so `macos_interpose.nim.cfg` compiles every C file of
the shim with `malloc`, `calloc`, `realloc` and `free` renamed to the heap's
hidden entry points; the shim's image imports none of the four. The heap maps
through the BSD system calls directly, because the shim interposes `mmap`.
The same ownership rule holds, and the heap stops the process on a pointer it
did not hand out: no code built into the shim may free memory the C library
allocated. `expandFilename` does (it frees `realpath(path, NULL)`), so code on
a hook path canonicalises into its own buffer (nim-stackable-hooks'
`isValidSipReplacement` was the one caller, found by
`tests/macos/test_io_mon_macos_signal_reentry.nim`'s exec cases). The
fragment writer writes through a descriptor on macOS as on Linux, because
Darwin's `fopen` allocates the `FILE` with `malloc` (see `fragmentFileIsFd`
in `writer.nim`). Windows retains its existing allocation path.

Linux builds also enable linker `--as-needed` before Nim's automatic system
library arguments, so the shim's DT_NEEDED is `libc.so.6` and the loader and
nothing else. The shim must not carry unused libc companion libraries:
a Nix RUNPATH can otherwise load a newer libm/librt/libdl/libpthread beside an
older executable's libc and fail before the program starts, and a program that
finds its own C runtime through its DT_RUNPATH cannot resolve them at all,
because a program's DT_RUNPATH serves only its own direct dependencies, never
a preloaded library's. Both settings live in
`src/io_mon/shim/linux_preload.nim.cfg` (as `gcc.linkTmpl` / `clang.linkTmpl`
and `--passL`), not in `scripts/build_shim.sh`, so a consumer that compiles
`linux_preload.nim` itself, such as Reprobuild's own shim build, links the
same way; `tests/linux/test_io_mon_shim_needs_only_the_c_runtime.nim` checks
both routes. The link also
uses `-static-libgcc`: Clang links the shared libgcc as
`--as-needed -lgcc_s --no-as-needed`, which switched `--as-needed` off for the
`-lpthread` that `-pthread` adds, so a Clang-built shim recorded an empty
`libpthread.so.0` as needed. This preserves
compatibility only down to the shim's actual imported glibc symbol floor; it
does not promise arbitrary old-glibc or cross-libc injection compatibility.

Linux also links `-z initfirst`, in the same file, so that glibc initialises
the shim before the program's own libraries (architecture.md, "Library
initializers"). `zig cc` refuses the flag: a build that links with zig must
pass `-d:ioMonLinkerLacksInitFirst`, and so must one against a glibc before
2.32 (the compile stops with an error that says so). Such a shim is
initialised last and grades a program incomplete when one of its start-up
libraries has raw `syscall` sites beside initializers of its own, as rustc's
do. The loss's text names the missing flag.

Linux also uses `-Bsymbolic`: references to definitions owned by the shim bind
to that same image. Public function exports remain available, including the libc
interposition entry points; the shim has no public data definitions. Undefined
imports still resolve from the host. This spelling also works with the pinned
Zig release compiler, which rejects `-Bsymbolic-functions`. A release must retain
the glibc 2.28 baseline and local binding together. With two distinct preloads,
default ELF preemption otherwise sends the second constructor into the first
initializer and can send
the second dlsym wrapper back to the first real-dlsym helper indefinitely.
`test_io_mon_distinct_preloads.nim` launches two real library images in both
orders and checks startup, image-specific helper lookup and real file reads.
The enclosing monitored vfork-frame test remains an additional release gate.
Successful startup does not establish independent nested-session delivery.

This depends on an ownership boundary: only shim-owned pointers may reach the
shim's `free`. The current callers are Nim's `useMalloc` runtime, the Linux POD
tables, raw-syscall snapshots, and exec-environment construction. Each frees its
own allocations. A future foreign API returning an allocated pointer must use
that API's matching deallocator; it must not pass the pointer to the shim heap
(the heap stops the process on a pointer it did not hand out). The boundary
holds the other way too: shim-heap memory must never become the host's. Hooks
return libc's own results untouched, and the exec hooks pass a prepared
environment to the exec call instead of replacing the host's `environ`.

We deliberately **keep `--exceptions:goto`** (the default) rather than
`--exceptions:quirky`, even though `goto` injects the `nimInErrorMode` threadvar
access at proc entry. The writer/codec genuinely use exceptions (`EnvelopeError`,
`IOError`) for fragment-flush error handling, and `quirky` would make those
silently unsound. The residual hazard — entering a Nim proc that touches
`nimInErrorMode` from a hostile context — is handled structurally instead (below),
which is more robust than relying on any one compiler setting. (Verified: the
`mmap` crash this policy is written around survives `--exceptions:quirky`,
`--stackTrace:off`, `--tlsEmulation:off` and `-d:danger` — no single setting is a
substitute for keeping the hostile path in C.)

The `IO_MON_DEBUG_*` diagnostic toggles remain compiled in (they are
`when not defined(release)`), because the settings above do not define `release`.

### Linux shared producer ownership

All host threads publish through one process-local producer view. The shared
table uses atomic inserts, but the view's list of mapped shards can grow and
must have one caller at a time. Linux holds `recordLock` around publication,
after muting recursive capture. A record's sequence number does not take that
lock: it comes from an atomic counter, so a process the monitor does not
record never waits on the lock at all.

The fork prepare handler waits for that lock and holds it across the fork.
Parent and child release their copies before further capture, and the child
then replaces its inherited producer view. This keeps fork from copying a
partially resized mapping list. The lock serializes publication within one
process; separate processes retain the shared table's atomic publication
protocol. Capture still finishes before the hook returns and reports loss on a
failed publication.

glibc's `fork` runs the prepare handlers before it takes its own stdio list
lock and malloc arena locks, so a forking thread holds `recordLock` while it
waits for those. A hooked call made by a thread that holds one of them (a
signal handler that opens a file after interrupting `malloc`, or a
`fopencookie` write callback that `fflush(NULL)` runs under the stdio list
lock or `malloc_stats(3)` under an arena lock) must therefore never wait on
`recordLock` without bound. Every wait, a publication's and the prepare
handler's, lasts at most one second on one hold the prepare handler took and
30 seconds on one hold a publication took (a prepare handler that gives up
takes nothing and the fork goes on as an interrupted one), and ends at once
in a fork child made while it waited, where the hold's owner does not exist:
the caller reads its process id before it marks its thread busy with the
lock, so a fork from a signal handler after that mark is still seen. A publication that gives up drops its
record and reports the loss
through a pre-encoded frame written with raw system calls (or the dependency
set's lock-free loss signal; when neither can be written, the loss stays
pending and is written beside the next record the process publishes, or at
the shim's next report from normal context), so the capture reads
incomplete, and every later publication that finds the same hold gives up at
once. Another publication's hold is waited on for long, not for ever: a
publication takes no glibc lock and makes no hooked call under `recordLock`,
and code that did would reopen this cycle, but a signal handler can still
interrupt it and wait for something a hooked call's thread holds. A
publication also disables its thread's cancellation
(`pthread_setcancelstate`, atomic operations on the thread's own descriptor,
no lock) until it releases the lock. A thread never waits on its own hold: a
publication or `fork` from a signal handler that interrupted its thread's
publication or wait gives up, or takes nothing and leaves the release to
the interrupted owner. A fork child that skips monitor bookkeeping (an
interrupted fork, a shim lock held at the fork, a raw fork of a
multi-threaded parent) does so process-wide, so threads it creates later
skip too.

The waits use `pthread_mutex_clocklock` on `CLOCK_MONOTONIC`. It needs glibc
2.30, above this policy's 2.28 floor, so the shim resolves it at load with the
other real functions instead of linking it, and polls on `CLOCK_MONOTONIC`
where it is missing. `tests/linux/test_io_mon_shim_record_lock_vs_fork.nim`
and `tests/linux/test_io_mon_shim_record_lock_waits.nim` cover these waits.

`test_io_mon_shared_producer_growth.nim` uses real pthreads, absent filesystem
paths and fork/exec children to force growth and require complete capture of
every distinct path. Its outer runner owns the transport, so compilation is
monitored while test execution is isolated and always reruns.

## The structural rule (what actually keeps us safe)

> **No code path reachable from inside libmalloc may touch any thread-local
> (Nim `{.threadvar.}` _or_ C `__thread`/`_Thread_local`) or allocate.**

On macOS a thread-local in an inserted image is a dyld TLV whose first per-thread
access `malloc`s; reached from inside libmalloc that re-enters the allocator under
its own lock and corrupts the heap. This is not fixable by compiler settings —
even an application `{.threadvar.}` on that path is unsafe (see the stackable-hooks
doc for the measurements).

A signal handler reaches the same state from outside: a handler that interrupts
the host inside `malloc` and makes a hooked call would be the thread's first
touch of the shim's thread-locals if the thread had never entered the shim, and
libmalloc kills the process (measured on macOS 26.5.1). So the shim makes every
thread's TLV block before the thread runs anything of its own: the constructor
installs a pthread introspection hook whose `PTHREAD_INTROSPECTION_THREAD_START`
event runs on the new thread, `pthread_create`d or a dispatch worker, and
touches one of the shim's thread-locals there (the previous hook, if any, is
still called). The main thread's block is made by the constructor itself.

**Audit scope:** the macOS libmalloc analysis below does not cover replacement
allocators on Linux. In particular, rustc calls `clock_gettime` while holding
its allocator lock during thread-destructor registration. A normal Nim clock
hook built with unqualified `useMalloc` re-enters that lock and deadlocks.
Linux/glibc therefore isolates shim allocations from the replacement allocator
as described above. This is not a claim that arbitrary allocator or signal
contexts are safe: paths called under glibc's own allocator lock still require
the allocation-free treatment below. The dyld add-image callback runs in dyld's
post-map context (not malloc-reentrant).

`tests/linux/test_io_mon_allocator_clock_reentrancy.nim` exercises first access
on foreign threads under a real allocator mutex, plus actual rustc target
enumeration, with checked timeouts and time-evidence assertions.

**How `mmap` obeys the rule:** `repro_wrap_mmap` decides in pure C, from the
flags, the protection and the fd, whether a mapping could be recorded. Three kinds
forward via the raw inline-asm `SYS_mmap` syscall **without entering Nim and
without touching any thread-local**:

- an fd-less (anonymous) mapping, the only kind libmalloc issues;
- a `MAP_PRIVATE` mapping of an fd opened inside the monitored tree
  (`repro_intree_fd_has`), whose open already recorded the dependency;
- a `MAP_PRIVATE` `PROT_EXEC` mapping, which is code, not a data input.

Every other mapping enters the Nim hook: any `MAP_SHARED` file mapping (a
content-write or a shm read, see `recordMmap`), and a non-exec `MAP_PRIVATE`
mapping of an fd the tree did not open (inherited across exec or received by
`SCM_RIGHTS`), which `recordMmap` resolves with `F_GETPATH` and records as a
content read. Both are a program's own explicit `mmap` calls, never issued from
inside libmalloc, so the Nim hook (and its `inMmapHook` `{.threadvar.}`
re-entrancy guard) never runs in an allocator-reentrant context. See
`tests/macos/test_io_mon_macos_mmap_reentrancy.nim` and
`tests/macos/test_io_mon_macos_r5_mmap_fd.nim`.

## Signals during the shim's own work (macOS)

A signal handler never runs on a thread while the shim is working on that
thread. The shim blocks every asynchronous signal (`holdAsyncSignals`) for the
length of:

- a locked section (`shimAcquire` / `shimRelease`): a handler's hook would
  otherwise wait on the lock its own thread holds, or leave it held for every
  other thread if the handler `siglongjmp`s out;
- an internal muted region (`muteBegin` / `muteEnd`, `withShimMuted`): a
  handler's hooks would otherwise forward without recording, silently;
- a hook's work after its forwarded call returns (`hookScope` and `forward`):
  a handler would otherwise interleave with the record, or discard it.

The thread's own mask is restored when that work ends, and a signal that
arrived meanwhile is delivered at that instant, outside the shim, where the
handler's calls are hooked and recorded like any others. The forwarded call
itself runs with the program's own mask, so a blocking call (`read` on a pipe,
`waitpid`) is interrupted exactly as it would be unmonitored, and an exec'd or
spawned image starts with the program's mask, never the shim's hold
(`withProgramMask`).

That leaves one window: after the forwarded call has returned and before the
hook holds the signals. A handler run there that does not return (it
`siglongjmp`s, `longjmp`s, execs, `_exit`s, calls `pthread_exit`, or `exit`s)
abandons the hook's record. Each thread counts its calls in that state
(`pendingForwards`), and the `longjmp` / `_longjmp` / `siglongjmp` /
`pthread_exit` interpose thunks, the exec hooks, the `_exit` hook and the flush
report them as one event loss, `macos hook abandoned after its call and before
its record`, so the capture is never graded complete without the call. The C
`mprotect` and `munmap` thunks count a tracked mapping's call the same way,
deciding before the call, in C, whether it is tracked. The count is raised
before the call, so the report is conservative: a handler that jumps out of a
call it interrupted (an `alarm` timeout around a blocking `read`, which did
nothing) is reported too.

A call the shim forwards _inside_ one of its own muted regions stays held:
`opendir`, `readdir` and `closedir` are forwarded muted so that the libc
calls they make are not recorded twice, and a handler run during them would
have its calls forwarded unrecorded. On a local filesystem these calls do not
block. On a hung network or FUSE mount, a signal is delivered when the call
returns rather than interrupting it; that is the price of never losing a
handler's evidence silently.

Synchronous signals are never held: a fault raised while its signal is blocked
is not delivered, and the faulting instruction runs again forever (measured on
macOS 26.5.1 with SIGSEGV). A fault inside the shim's own work is a shim
defect; the per-thread lock count (`shimLockDepth`) still keeps a handler for
one from waiting on the lock its thread holds, and reports what it skipped.
If such a handler leaves the shim's work by a jump, the jump thunks end the
holds and internal mutes it leaves (`repro_hook_abandoning_exit`), restore the
program's mask, and report `macos shim work abandoned by a jump out of a
fault-signal handler`; a shim lock it held stays held, because its table may
be half updated. An exec or spawn made from such a handler gives the new
image the program's mask plus the faulting signal; an asynchronous signal the
handler's `sa_mask` added cannot be told from the shim's hold and is not
passed on.

The cost is one `pthread_sigmask` pair, about 0.2 us on an M-series host, per
outermost section, muted region or recorded hook. Measured on an Apple-silicon
macOS host (macOS 26.5.1, load about 25), median ns per call over five runs of
200 000 calls, unmonitored / previous shim / this shim: `pread` of a tracked
file 289 / 879 / 1199, `write` to `/dev/null` 356 / 735 / 818, `stat` 845 / 1729 / 1922. A
wall-clock read is recorded once per process and source, so a repeat
forwards before the hook's scope opens: `clock_gettime` 11 / 42 / 14.
`tests/macos/test_io_mon_macos_signal_reentry.nim` grades all of it: handlers
raised under each lock, in a muted region and in the forward window, leaving by
`siglongjmp` on the main thread and on a worker, ending the image, interrupting
`malloc` on the main thread, a fresh pthread and a dispatch worker, and the
masks of spawned and exec'd children.

## macOS variadic syscall forwarding

Apple ARM64 puts variadic arguments on the stack. The interposed `syscall(int,
...)` entry must marshal those slots before calling a fixed-signature helper.
Its assembly entry preserves all seven slots supported by libsyscall and enters
the kernel through the indirect syscall entry. Before initialization, dispatch
stays in C and assembly; it neither allocates nor enters Nim TLS. The kernel's
carry flag controls errno, and successful results retain their full width.

A fixed-argument replacement reads unrelated registers. With two distinct shim
images, one image's entropy forwarder calls the other's interposed syscall during
libmalloc initialization, which can return without filling the random buffer and
leave rejection sampling spinning before `main`.

`test_io_mon_macos_syscall_abi.nim` uses real file operations, a mapping at a
nonzero offset, a wide seek result, errno and entropy controls. Its two-image
startup test is bounded and requires captured input evidence. The raw-syscall
fixture also checks the child status and output: an incomplete verdict alone
cannot prove that forwarding worked.

This fixes startup with distinct images. It does not give an outer session the
records owned by an independent inner session. The outer monitor must continue
to report missing descendant evidence as incomplete. Self-injecting Reprobuild
fixtures retain their uncached execution isolation.

## Adding a new hook — checklist

1. **Can the host's libmalloc/dyld/signal machinery call this function
   internally?** (mmap/munmap/madvise/mremap/mprotect/vm\_\*, or anything a signal
   handler might invoke.) If **no** — a normal Nim hook is fine.
2. If **yes** — the hot path must stay in **C** in the `repro_wrap_*` thunk: decide
   from the raw arguments whether the call is even interesting, and forward via the
   raw syscall for the common case. Do **not** enter the Nim `repro_hook_*` for the
   common case.
3. If that path unavoidably needs per-thread state, use
   `nim-stackable-hooks/src/stackable_hooks/safe_tls` (pthread-backed), **never** a
   `{.threadvar.}` or `__thread`.
4. Add a regression test that exercises the hook from inside a real allocator on
   multiple threads (a heavy multi-threaded toolchain like `rustc` is the reliable
   reproducer — see the mmap-reentrancy test).
5. **On macOS, open the hook's scope and forward through it.** After the bypass
   gate, a hook's first statement is `hookScope()`, and its call of the real
   function is `forward <call>` (`forwardPrerecorded <call>` for a call whose
   record the hook made before it, as the exec family does). A forwarded call
   made any other way runs without the hold after it, so a handler can
   interleave with the hook's record or discard it unreported.
6. **Keep the hook path's stack frames small, and keep large state out of TLS.**
   A hook runs on the stack of whatever host thread made the call, and a host
   may legally create that thread with `PTHREAD_STACK_MIN` (16 KiB on x86_64).
   On Linux every byte of the shim's static TLS is also subtracted from every
   thread's stack (glibc's `allocate_stack`), so a large `{.threadvar.}` makes
   `pthread_create` fail with EINVAL for small stacks. Use a heap buffer per call
   (or a lock-guarded global, as the anonymous-range table does) for anything
   over a few hundred bytes. `tests/linux/test_io_mon_shim_static_tls_small_stack_threads`
   enforces both budgets: static TLS ≤ 4 KiB, and hook stack use ≤ 4 KiB above
   what the same calls use without the shim.

### Child library propagation

`repro_macos_env_with_preload` keeps the monitor first and present once, then
retains every other requested `DYLD_INSERT_LIBRARIES` entry in its original
relative order. Finding the monitor already in the list must not discard the
other libraries. The regression in
`tests/macos/test_io_mon_macos_preload_libraries.nim` loads two real marker
dylibs through spawn, SETEXEC and execve under both backends. It also requires
captured input evidence, rejects duplicated monitor entries and supervises
each launch with a process-group timeout.
