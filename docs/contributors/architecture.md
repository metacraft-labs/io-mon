# io-mon Architecture & Design

This document details the architectural principles, target platforms, correctess contract, and in-depth mechanism designs for `io-mon`.

---

## 1. Scope & Responsibilities

`io-mon` is a dedicated **observation layer** for filesystem and process activity. It is designed to trace a monitored process tree's accesses to gather precise dependency maps.

### What io-mon observes:

- **File System Operations**: Opens, reads, writes, existence probes (`stat`/`access`/`getattrlist`), and directory listings.
- **Hidden Dependencies**: Clonefile/CoW, hardlink aliases, `mmap(MAP_SHARED|PROT_WRITE)` write-backs, and low-level dynamic library mapping (bypassing hooked libc `open`).
- **Process Trees**: Child process creation (`exec`/`spawn`/`fork`).
- **IPC Linkage**: Out-of-process connections to daemons (AF_UNIX/AF_INET sockets including remote peer process IDs).

### What io-mon is NOT:

- **A build coordinator**: It doesn't schedule builds, enforce sandbox policies, or maintain dependency graphs.
- **A cache**: It only serves as the observer for tools like `reprobuild` or `codetracer` that implement their own caching / skip strategies.
- **Bi-directional**: The dependency tree is strictly one-way: `reprobuild → io-mon`, `codetracer → io-mon`.

---

## 2. Correctness Contract (The "Cardinal Sin")

The worst outcome of a monitored run is a **false complete signal**. If `io-mon` claims a capture is complete when it might have missed a file read/write, the consuming build system could make a false cache hit or skip a test suite run incorrectly.

To prevent this:

- `io-mon` defines a completeness enum: `mcComplete` | `mcIncomplete`.
- **Every uncertainty downgrades to `mcIncomplete`**.

#### How that invariant is actually enforced

The rule above was, for a period, stated here and not wired. `depFileFromOwnedRecords`
derived the backend profile with an **empty required-set**, and a declared capability
gap only clears `evidenceComplete` when it is marked `required` — which only happens
for capabilities in that set. So every backend gap was emitted with `required=false`
and could not affect completeness. A backend could declare in the depfile that it
cannot observe an entire class of inputs and still report `mcComplete`; Linux did
exactly that for library loads, and a monitored `gcc -c` reported `mcComplete` having
observed none of the ten shared objects it loaded.

The fix is `InputEvidenceCapabilities` (`src/io_mon/capabilities.nim`), passed as the
required-set when a depfile is finalised. It is the set of capabilities whose absence
means **an input channel is unobserved**, and it is deliberately narrower than "every
declared gap":

| Gap class                 | Example                                                       | Downgrades? | Why                                                                          |
| ------------------------- | ------------------------------------------------------------- | ----------- | ---------------------------------------------------------------------------- |
| Missing input channel     | `mcapLibraryLoad`                                             | **yes**     | Real content inputs, observed by nothing else, no substitute record          |
| Alternative backend       | `mcapEndpointSecurity`, `mcapHybrid`                          | no          | Says another implementation was not used, not that anything went unobserved  |
| Enforcement               | `mcapAuthorizationEnforcement`                                | no          | io-mon observes; it never claimed to deny                                    |
| Output-side / identity    | `mcapPathMutation`, `mcapPathIdentity`                        | no          | A missed mutation record is not an input a cache key silently omits          |
| Partial with a substitute | `mcapSymlink`, `mcapExternalContent`                          | no          | A read through a symlink still records a path resolving to the same bytes    |
| Threat model              | `mcapAdversarialRawSyscall`, `mcapExecutableMappingLifecycle` | no          | The profile's diagnostics already tell consumers to request these explicitly |

Downgrading on _every_ declared gap would make Linux permanently `mcIncomplete` and
destroy the signal — a different way of being useless, not a fix. A consumer that
wants a wider bar still calls `evaluateMonitorEvidence` with its own required-set;
`InputEvidenceCapabilities` is the floor, not the ceiling.

- Scenarios triggering `mcIncomplete` include:
  - Interrupted or corrupt fragment log writing.
  - A fragment-named entry of the capture directory that is not a regular file. The monitored command can write its fragment directory, so it can leave a FIFO, a socket, a directory or a symlink at a fragment's name. The merge never blocks on such an entry and never follows it: every file it reads from a capture directory (fragments, breakaway reports, the capture-budget page) goes through `readRegularFile` (`src/io_mon/regular_file.nim`), which refuses anything `lstat` does not call a regular file, then opens with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` and checks the descriptor with `fstat`. A read-only open of a FIFO with no writer would otherwise not return, and the driver, and the build waiting on it, stayed blocked after the command had exited. The shim opens what it writes there with `O_NONBLOCK` too (its own fragment, accepted only as a regular file; each loss frame `repro-monitor-<pid>-<tid><suffix>.iomon-frag`, in `ct_write_loss_frame`; the capture-budget page), so a FIFO at one of those names cannot hold the command inside its monitor either. Test: `tests/posix/test_io_mon_merge_never_blocks_on_a_special_entry.nim`.
  - Spawning child processes under hardened/SIP-protected environments that prevent shim insertion.
  - Encountering inline assembly syscalls (`svc #0x80` in Go/static binaries) that bypass standard library wrappers.
  - IPC connection to unknown out-of-tree daemons.

---

## 3. Platform Monitoring Mechanisms

### macOS

- **Interpose (`__DATA,__interpose`)**: Standard DYLD technique. dyld rebinds the target binary's import bindings to our shim's thunks. It misses syscalls made inside standard libraries (e.g., `fopen` calling internal `open$NOCANCEL` inside `libsystem_c`).
- **Body-Patching**: Overwrites entry points of libsystem syscall wrappers (e.g., via `mach_vm_remap` overwrites). The constructor installs this automatically to catch all callers and close the interpose blind spot.
- **SIP Bypass**: System Integrity Protection (SIP) automatically strips `DYLD_INSERT_LIBRARIES` for binaries in `/bin`, `/usr/bin`, etc. `io-mon` handles this by mapping system calls to GNU drop-in equivalents (sandbox-tools) that are not protected by SIP.
- **Tree-lifetime guard (kernel census)**: after the root is reaped, the capture is complete only once one sweep finds no live process carrying this run's injection needles and no young process it could not classify. A sweep is one `sysctl(KERN_PROC_ALL)` snapshot, then `KERN_PROCARGS2` (the live argument/environment area) for each process no older than the root by monotonic start time, and a liveness check of every entry in the run's tree ledger (`src/io_mon/tree_ledger.nim`) against the same snapshot, which finds a descendant that overwrote its needles in place (`src/io_mon/macos_tree_guard.nim`, decided in `fs_snoop.settleMonitorDescendants`). Platform binaries hide their environment from the census. They are graded by the unmonitored-subtree accounting instead, whose creating record survives a creator that is SIGKILLed right after the spawn. Normative contract: `docs/usage.md`, "The macOS tree-lifetime guard (normative)".
- **Library initializers**: what a library's initializer reads is recorded,
  or the capture is `mcIncomplete` (the Linux section says why this matters).
  `dlopen` is not interposed (loads are seen through the add-image callback),
  so a `dlopen`'d image's initializers run at the program's own depth and pass
  through the hooks. dyld initialises inserted libraries and their
  dependencies before the main executable's closure, so the shim is armed
  before a dylib the program links runs its initializer. Test:
  `tests/macos/test_io_mon_macos_library_initializer_reads.nim`.
- **Diagnostics (Debug builds only)**: Toggles such as `IO_MON_DEBUG_DISABLE_BODYPATCH`, `IO_MON_DEBUG_DISABLE_INTERPOSE`, and `IO_MON_DEBUG_SKIP` allow isolating mechanisms for A/B testing.

#### Cooperating nested macOS monitors

When an injected process starts another monitor, the inner host captures full
interest and evidence for the child. After the normal merge and completeness
checks, it transfers those observed records into the enclosing session before
filtering its own depfile to its requested scope. Process identities, loss
markers and capability gaps survive the transfer; each depfile retains its own
profile and request stamps. Transferred records carry the enclosing run token
and the source run as provenance.

The host writes a pending loss fragment before launching the inner child. It
removes that marker only after writing, checking the buffered close and
atomically publishing the completed evidence fragment. A killed host, abandoned
handle or failed publication therefore leaves the outer capture incomplete.
This handoff requires a cooperating host to finish its monitor; it does not
provide live event delivery from an unfinished inner session. Each host runs
its own tree-lifetime guard for its own run: macOS proves quiescence with a
kernel census (below), and Windows with a Job Object, where a nested monitor's
job nests inside its enclosing one. An inner run's leftover descendant is
reported by the inner guard, and that loss transfers to the enclosing capture.
See the normative descendant guard contracts in `usage.md`.

Implementation: `src/io_mon/nested_capture.nim` and `fs_snoop.nim`.
The real-process controls are in
`tests/macos/test_io_mon_macos_nested_capture.nim`; they cover differing scopes,
three nesting levels, inner loss, interruption and real filesystem failures.

### Linux

- **`LD_PRELOAD` Shim**: Injects wrapper symbols that route filesystem activity to the monitor.
- **glibc only**: the Linux shim supports glibc, the C library of every
  supported Linux target (x86_64, AArch64, armhf), and refuses to compile
  against any other. Both of the shim's C translation units check it: the
  hook runtime (`src/io_mon/hooks/linux_preload_runtime.nim`) and the private
  heap (`src/io_mon/shim/linux_private_heap.c`), each with an `#error` that
  names the reason, so the build stops on that message and not on an
  unrelated glibc-only type. The check reads `__GLIBC__` from the libc
  headers the compiler uses, not from the build host, so a musl compiler on a
  glibc host is refused too. For the same reason `scripts/build_shim.sh`
  passes the glibc-only link inputs (the private heap and the symbol-version
  script for `dlsym`) on every Linux build without probing the build host,
  so a build PATH without `getconf` links the same shim
  (`tests/linux/test_io_mon_build_shim_needs_no_getconf.nim`). The refusal
  is deliberate: nothing builds or tests the shim against another libc, and
  the one path once written for one found the
  real `dlsym` through the shim's own exported `dlsym`, which never returns.
  The shim reaches the real `dlsym` with glibc's `dlvsym`, which avoids that
  loop. Supporting a second libc is a spec change: it needs a way to find the
  real `dlsym` without going through the shim's own exports, and a build and
  test arm for that libc. Test:
  `tests/linux/test_io_mon_linux_shim_refuses_non_glibc.nim`.
- **Supported CPUs**: the Linux shim is built for x86-64, AArch64 and 32-bit
  ARM (armhf), and for no other CPU. Its raw syscall numbers are spelled out
  per architecture in `src/io_mon/shim/linux_preload.nim`, and the inline
  `syscall` scan exists on x86-64 and 32-bit ARM only. **32-bit x86 (i386 /
  i686) is not supported**, and the shim refuses to compile for it with an
  error that says so, rather than on the first per-architecture symbol it
  lacks. Nothing needs an i386 shim: a 32-bit x86 program started by a
  monitored x86-64 process is an image the 64-bit shim cannot enter (glibc's
  loader ignores the preload with `wrong ELF class`), and the monitor
  reports it as event-loss (`uninjectable image`, see "Linux: 32-bit and
  Static Programs" in the user guide), so the step is re-run rather than
  cached on an incomplete dependency set. Unlike Windows, where an i686
  companion shim is injected into 32-bit (WOW64) children, Linux ships no
  32-bit x86 companion. Adding i386 is a spec change: a syscall table, a
  build and test arm, and a decision on injecting a companion shim into
  32-bit children. Test: `tests/portable/test_linux_shim_compiles_for_every_target.nim`
  (every supported CPU type-checks; i386 is refused by name).
- **One filesystem view**: a recorded path means what it names in the monitor
  host's mount namespace and root, because that is where a consumer resolves it.
  A monitored process whose mount namespace (`/proc/self/ns/mnt`) or root
  differs from the host's, whether it started that way or changed it with
  `unshare`, `setns`, `clone(CLONE_NEWNS)`, `chroot` or `pivot_root`, records
  an event loss naming the transition, and the capture is `mcIncomplete`, as
  for a process in another pid namespace (`docs/usage.md`, "The
  descendant guard is not yours to remember").
- **One active shim per process**: nested monitors can preload two distinct
  shim builds into one child (an inner host puts its shim in front of the
  list it inherited, or an outer exec hook meets a route that names another
  shim). glibc loads both, and the first image's forwarders reach the
  second's wrappers, so both would record every call into the same
  fragments. Only the image that owns the program's symbols records: each
  image looks up a symbol only io-mon shims define through the program's
  `dlopen(NULL)` handle, which searches the startup objects in load order
  ([POSIX `dlopen`](https://pubs.opengroup.org/onlinepubs/9799919799/functions/dlopen.html)).
  `RTLD_DEFAULT` would not do: the shim links with `-Bsymbolic`, and glibc
  answers an `RTLD_DEFAULT` lookup from such a library with its own
  definition first. Every other image initialises nothing and forwards
  unrecorded. The exec and spawn wrappers also put an inner route's own
  `REPRO_MONITOR_SHIM_LIB` into the child's `LD_PRELOAD` instead of the
  parent's shim, so the run that asked for a shim is recorded by it. The
  enclosing run sees that child through the nested handoff
  (`src/io_mon/nested_capture.nim`). Test:
  `tests/linux/test_io_mon_linux_nested_distinct_shims.nim`.
- **A `syscall(2)` child that shares the caller's stack runs no shim C.** libc's `syscall(2)` reaches the shim's `syscall` interposer (`src/io_mon/shim/linux_preload.nim`), and on x86-64 and 32-bit ARM the runtime then patches that entry with an absolute jump to its replacement, `ct_linux_preload_syscall_replacement` (`src/io_mon/hooks/linux_preload_runtime.nim`). Both used to issue the call and then do their bookkeeping in C. `syscall(SYS_vfork)`, and a `clone` or `clone3` with `CLONE_VM` and no child stack, return twice on one stack: the parent is suspended inside `syscall(2)` while the child runs on the caller's stack, and the return address the parent will use lies just below the caller's stack pointer. The child ran the C bookkeeping too, its calls pushed frames over that slot, and the parent returned through the overwritten slot (SIGSEGV, or the parent resuming as the child), where glibc's `syscall(2)`, a leaf that touches nothing after the system call but its `ret`, lets a child that leaves at once (a raw exit or `execve`) run safely. Both entries are therefore an assembly front (`src/io_mon/hooks/linux_syscall_front.h`, instantiated in `linux_syscall_replacement_front.c` and `src/io_mon/shim/linux_syscall_interposer_front.c`, for x86-64, 32-bit ARM in ARM or Thumb-2 state, and AArch64). The front calls a C `prepare` with the arguments; an ordinary call gets its registers and stack back exactly and goes on to the C entry as before. For a shared-stack call `prepare` does the pre-call work (the trap-signal record of a `CLONE_SETTLS` child's creator), the front pops its frame and issues the call itself, and the child returns to the caller with 0 without touching memory, as from glibc. Only the parent, which a `CLONE_VFORK` parent resumes after the child exec'd or exited, calls a C `finish`, which does the creator's work the C entry did after the call (the raw-syscall hook and subscribers, which record the call and write a CLONE_VM process's tree-ledger entry; errno). The arguments survive the system call in the registers the kernel preserves, and on x86-64 each call has its own `syscall` instruction so the parent's path knows the number. This mirrors the inline route's rule for the same children (the resume stub below): the parent does all the bookkeeping, and the child touches nothing. The interposer's front issues such a call itself instead of forwarding it to the next `syscall(2)` definition, as the runtime's replacement does. Every `clone3` is decided and issued from one private copy of its `clone_args` (see the next bullet but one): `prepare` reads the block once, through `process_vm_readv` (`ct_clone_args_read`, so an unreadable one fails in the kernel with `EFAULT`, as it does unmonitored, instead of faulting in the shim), into a slot of the table the trapped route uses (below), decides the route from that copy and rewrites the call's first two arguments to the slot's copy; the front issues a shared-stack call from it, the C body issues any other call with the arguments the slot gives the kernel, and both record the program's pointer and size. On x86-64 the front also issues every `clone3` with `CLONE_CLEAR_SIGHAND` (Linux 5.5), whatever its child's stack and memory, wherever the trap handler is installed: given to the kernel as it is, the flag resets the child's handler of the trap signal with every other one, and a `syscall` site of the program's own that the shim has patched then kills the child the first time it reaches one, where the same child runs on unmonitored. `prepare` clears the flag in the slot's copy where the kernel would accept it (Linux 5.5 or later, no `CLONE_SIGHAND`), and the front issues the call from the copy; `finish` puts the program's pointer back and records the program's call, as the same call without the flag is recorded. The child applies the flag itself before it returns to the caller with 0: it blocks every signal, saving its mask in the slot, switches to a stack the slot owns (mapped once per slot, 1 MiB with a guard page, and kept with it), so that it writes neither to the caller's stack, which a `CLONE_VM` child without a stack of its own shares with its suspended parent, nor to a child stack the program sized for its own code, and there resets every real action other than the trap signal's as the kernel would and the trap signal's virtual action in its place (`ct_trapsig_clear_sighand`); a fork-like child first does the child's bookkeeping its entry does after a fork-like call (the replacement's fork-child reset and callback with the parent's sample, then the hooks; the interposer's `ct_linux_preload_after_raw_fork_syscall`). It then takes back its stack pointer and mask and returns. Only the registers `syscall(2)`'s caller does not expect to keep change. The parent frees the slot when the call returns to it (a vfork parent after its child has exec'd or exited), a fork-like child frees it in its private copy, and a `CLONE_VM` process, which would have to free its reference while still on the slot's stack, keeps it until it is gone, when the next claim takes the slot back. A signal sent to the child in the few instructions before its block finds the parent's actions, as on the trapped route. Without the trap handler no site is patched and the call is issued with the flag; a failed `mmap` of a stack or of a table chunk fails a call the kernel would accept with `ENOMEM`, as the kernel fails a clone it cannot allocate for (one it would refuse is refused the same way). 32-bit ARM has no copy of this yet (`issues/2026-12-13-linux-clear-sighand-child-of-the-syscall-route-loses-the-trap-handler.md`). Tests: `tests/linux/test_io_mon_linux_syscall_clone3_clear_sighand.nim` (fork-shaped, with and without a child stack; `CLONE_VM | CLONE_VFORK` with and without a child stack; a `CLONE_VM` process; a call the kernel refuses; 80 concurrent posix_spawn-shaped calls; each bare and under `io-mon run`, with the child's actions and mask, a patched site in the child, the parent's handlers and the capture graded), `tests/linux/test_io_mon_linux_syscall_vfork_on_callers_stack.nim` (vfork, clone and clone3 through both routes, and a clone3 with an unreadable `clone_args`, under `io-mon run` and bare) and `tests/linux/test_io_mon_linux_syscall_front_probe.nim` (the front's registers and stack natively on x86-64 and under `qemu-arm`/`qemu-aarch64`; the armhf compiler, zig and both emulators are provided by the flake and required on x86_64-linux).
- **A child made through `syscall(2)` or a trapped site is recorded, not lost.** `fork`, `vfork`, `clone` and `clone3` reached through libc's `syscall(2)` or a trapped inline `syscall` are classified by the class of child the call made (`classifyRawChildCreation` in `src/io_mon/shim/linux_preload.nim`; "THE CLASS OF CHILD" in `linux_preload_runtime.nim`). Until io-mon df61531 each was the event loss `... unsupported nr=<n>`, which graded the capture incomplete although the shim does the child's bookkeeping. A failed call made no child and records nothing; the child's own return records nothing. In the parent: a fork-like child (no `CLONE_VM`) gets an `mrProcessSpawn` naming it, as the libc `fork` hook writes, and the child of a single-threaded parent records its own process-start, under its own identity and into its own fragment (`repro_linux_raw_fork_child`); a vfork child (`vfork`, or `CLONE_VM | CLONE_VFORK` without `CLONE_SETTLS`) gets the same record marked `vfork=1`, because it records a process-start only if it execs, so the merge's unmonitored-subtree check expects none from it, and holds its pid to the vfork form of the exec check instead: every monitored image it execs adds one start to one exec, so more successful execs than starts means its last exec ran unmonitored (`VforkSpawnToken` in `src/io_mon/writer.nim`; the child of glibc's unhooked `vfork(3)` has no spawn record and gets no exec check at all); a CLONE_VM process records nothing more than the tree-ledger entry and the CLONE_VM-process loss its creator already writes; a thread (`CLONE_THREAD`) made outside `pthread_create`, and a vfork child with `CLONE_SETTLS` (a sandbox helper on a minimal TLS block), stay a loss naming both flags, because each runs on thread-local state the shim did not set up for it, so a hook it runs cannot record soundly. On the `syscall(2)` route the parent also writes the child's tree-ledger entry before the call returns, as the `fork` hook does; a trapped call is classified only when the process drains its events, so it writes none (the child's own entry, or its exec'd image's, is the one the guard reads). A trapped call's class is stored with its event, so the deferred classification reads no `clone_args` that a child sharing the memory, or the program, may have changed or freed since. Tests: `tests/linux/test_io_mon_linux_syscall_vfork_on_callers_stack.nim`, `tests/linux/test_io_mon_shim_inline_clone_child_stack.nim` and `tests/linux/test_io_mon_shim_fork_child_evidence.nim`.
- **A fork-like child the shim did not see created resets itself at its first hook.** Every path above that resets a fork child's copy of the shim's state (the libc atfork child handler, the raw-fork child callback of the `syscall(2)` route, the trap handler, glibc's `clone(3)` and `_Fork(3)`) needs the shim to see the call. An inline `fork` or `clone` in code the shim left unpatched is not seen, and its child, made while another thread held a shim lock, used to wait on that lock for ever at its first hooked call. (When the shim cannot identify its C runtime it patches no site at all, and a library after it that defines `getpid`, as every agent-harbor stackable-hooks participant does, is enough to cause that.) So at init the shim maps one page of its own with `MADV_WIPEONFORK` (Linux 4.14) and stores 1 in its first word ("A FORK-LIKE CHILD THE SHIM DID NOT SEE CREATED RESETS ITSELF" in `linux_preload_runtime.nim`). The kernel zeroes that page in every child that does not share its creator's memory, however the child was made, and every reset path above stores 1 in the child's copy. Every hook's first act, through `shouldBypass` or `bypassEvidence` (or, in the fork, exec and exit hooks, before their diagnostics allocate), loads the word (`unseenForkCheck`): one load, no system call. A 0 is a fork-like child no reset reached. It claims the word, resets as the child of a raw fork from a multi-threaded parent does (the private heap's lock reclaim; skip bookkeeping until exec, on every thread, and report what it skips), records the event loss `linux process created by a call the monitor did not see`, and stores 1. While the word is 2, a hook the reset itself reaches (its tree-ledger write) passes through on the thread doing the reset, which the reset recorded by its raw thread id; any other thread of the child waits for the 1. The check also runs before the exit destructor's shutdown, the exec guard of the `syscall(2)` route and the raw-fork sampling, so a child whose first contact with the shim is its exit, or a raw fork, is reset there. Such a child does no shutdown work at all: it recorded nothing of its own, and the fragment slots it would flush hold its creator's records. A child that shares the memory (a vfork child, a `CLONE_VM` process, a thread) sees its creator's 1 and is left as it is, because resetting state that live threads share would corrupt it. Nor can it wait for ever: its lock holders are live threads of the same memory, and a vfork child's suspended creator made the call from program code, outside any hook, so it holds no shim lock. The mode is chosen once per process at init. The advice counts only when `madvise` returns 0 and `/proc/self/smaps` then shows the page's `wf` flag: a seccomp filter can return 0 without running the call, and an emulator can ignore the advice. Otherwise (an older kernel, a refused or unconfirmed advice, an unreadable `/proc`) the whole process instead compares a raw `getpid` with the pid its state belongs to at every hook. A mismatch cannot tell a fork-like child from a `CLONE_VM` one, so that hook passes the call through, touching no shim state, and records the same loss; at exit such a child does no shutdown work either. The program can write or unmap the page, as it can any memory of its own, and tampering with it can harm only the program itself: a 0 makes its next hook take the reset path, which in a live multi-threaded process reclaims locks its own threads hold; a 1 written in a fork-like child makes that child take the normal path, as if a reset had reached it, so it can hang only itself; an unmapped page faults that process alone. Tests: the second suite of `tests/linux/test_io_mon_shim_fork_child_evidence.nim` (an inline fork-like clone, `CLONE_VM` process, thread and vfork child, each made while another thread holds a shim lock, the libc fork control, and the fallback; a static check that every hook loads the word first) and `tests/linux/test_io_mon_shim_private_heap.nim` (the stress host under a `getpid` library after the shim).
- **The exec guard reads its pid with a raw system call.** The guard that unwinds a vfork child's hook depth (`ct_restore_vfork_exec_guard`) runs inside the `syscall(2)` interposer. Calling libc's `getpid` there re-entered that interposer through a `getpid` another library builds on `syscall(2)`, and the recursion ended in a stack overflow. Test: `t_getpid_preloads_after_the_shim` in `tests/linux/test_io_mon_shim_private_heap.nim`.
- **A `clone3` makes the child the shim classified.** The shim reads a `clone3`'s `struct clone_args` before the call, to classify it and to choose its route (the `syscall(2)` front for a child that shares the caller's stack, a trapped site's resume stub or its in-place replay), and the kernel reads the block again when the call runs; another thread of the program can rewrite `flags` or `stack` in between, and the kernel then made a different child from the one the shim classified and routed (a `CLONE_VFORK` recorded as a `vfork=1` spawn became a plain fork, and a fork the trap handler replays in place became a vfork child created inside the handler, which crashed the program). So the shim reads the block once, into a private copy, takes every decision from that copy and hands the kernel the copy in place of the program's pointer (`ct_clone3_snapshot_take` and "A CLONE3 IS ISSUED FROM THE COPY THE SHIM CLASSIFIED" in `linux_preload_runtime.nim`). The kernel writes a `clone3`'s results only through the pointers inside the struct, never into it, so the program cannot tell; its own pointer and size are put back wherever its code can see them and are what the shim records. A block the kernel would refuse is replaced by arguments it refuses the same way: a size below 64 or above a page goes as the program made it (the kernel refuses it on the register alone), an unreadable block by an address no process can map (`EFAULT`), and a block with non-zero bytes past the 128 the copy holds by a copy with one more non-zero word (`E2BIG`). The trapped route's in-place replay keeps the copy on the handler's stack; a call issued from a resume stub or from the `syscall(2)` front, or prepared by the front for its C body, keeps it in a slot of the shim's clone3 copy table, which the creator frees after the call, a fork-like child frees in its own copy, and a child that runs beside its creator in its memory (a `CLONE_VM` process or a thread) and reads the slot after the call holds a reference to and frees itself; a slot whose holder is gone is taken back once `tgkill(2)` no longer finds it. A failed `mmap` of a table chunk fails a call the kernel would accept with `ENOMEM` rather than issuing it from the program's block; one it would refuse is refused the same way from a copy on the issuing code's stack. Another image subscribed to the raw-syscall events gets the arguments the kernel was given, so its own classification reads the copy too. Test: `tests/linux/test_io_mon_linux_clone3_raced_args.nim` (a seccomp user-notification supervisor rewrites the program's `flags` after the shim's read and before the kernel's, in both directions, through the patched replacement, the interposer and a trapped site; bare, the kernel makes the rewritten class; monitored, the class the shim read, recorded as such).
- **A child sharing its creator's memory keeps its own armed loss.** A trapped inline call is classified only at a drain (process exit, before an exec, an inline `exit_group` or `execve`), so before it runs the trap arms a loss that only a drain can retract: an empty `repro-monitor-<pid>-<epoch>-armed-inline-loss.iomon-frag` file in the fragment directory, which the merge reads as `inline raw syscall events unclassified at image end` if the process dies without draining ("AN ARMED LOSS" in `src/io_mon/hooks/linux_preload_runtime.nim`). The armed state (one word naming the pid and its file's epoch, and a count of calls in flight) belongs to a process, not to the memory it runs in. The process that owns the memory image keeps it in static memory, shared by its threads. A vfork child or a CLONE_VM process shares that memory but keeps its own copy, in the thread-local storage of the thread it runs on, so its calls neither overwrite its creator's word nor count in its creator's count. A vfork child's call through a patched site is therefore a call like any other: it drains before its exec and retracts its own file, its parent retracts the parent's, and the capture stays complete. Until io-mon 04e4a72 the child armed in its parent's state: its parent's retraction then found a word naming the child and kept its file, and the child's retraction found the count its parent holds across the vfork and kept the child's, two losses in a run that lost nothing. A CLONE_VM process that dies before a drain leaves its own loss, as any process does. Test: the `vfork`, `clear-vfork` and `clear-vm` cases of `tests/linux/test_io_mon_shim_inline_clone_child_stack.nim`.
- **Raw Syscall Hooking**: Uses a raw-syscall SIGTRAP substrate to intercept inline `0f 05` assembly instructions inside main executable pages and custom dynamic libraries. Only the image's executable sections (`SHF_EXECINSTR`, read from its ELF section table through `linux_image_code_ranges`) are scanned: an `R E` segment can also carry `.rodata`/`.eh_frame` (BOLT output, `-z noseparate-code`), and decoding that data once INT3-patched a jump-table entry of rustc 1.94.0. An image whose section table cannot be read is left unscanned and reported as event loss (`skipped image without a readable executable-section table`). Which images the program scan skips is decided by what they are, never by their file name, their directory or the path a mapping displays, all of which the program chooses (SEC-747, `MappingExemption` in `linux_mapping_policy.nim`, "THE MAPPED FILE" and "THE C RUNTIME, FROM RELOCATION" in `linux_preload_runtime.nim`). A mapping is identified by the device and inode `/proc/self/maps` gives for it, which come from the mapped file itself. Three kinds of image stay unpatched: the running shim (by address); the process's loader and C runtime; and objects the launcher listed (`FsSnoopRequest.exemptImages`, `io-mon run --exempt-image`). The loader is the object containing the kernel-provided `AT_BASE`, and the C runtime is located without the loader's link map, which is memory the program can write: it is the image that holds the addresses the loader bound, while relocating the shim (linked `-z now -z relro`, so before any constructor ran, read-only since), for `getpid`, `getppid` and `sched_yield`, libc functions the shim does not define. Those addresses only locate it: an anchor that resolves into the main executable (a definition of its own, or a non-PIE executable's canonical PLT entry) is passed over, and every other must lie in one image whose file defines the symbol at exactly that address. When none does, no image can be told to be the C runtime, and since patching the real one would break the shim's own calls, which reach the kernel through it, no site of that process is patched and the capture records an event loss ("C runtime could not be identified"). The loader and the C runtime are left unpatched for that reason, but each counts as covered only when the launcher listed its file; one it did not list (a program that names its own interpreter, or ships its own libc.so.6) is an event loss naming it. The launcher writes its list to a file it creates, mode 0400, in the run's fragment directory, and keeps its own copy: the files the request names, and the C runtimes and loaders it trusts itself: the ones it runs on, the host system's at the places distributions install them, and the ones the system's own `/bin/sh` and `/usr/bin/env` name (`PT_INTERP` and the `libc.so.6` beside it), when each and every directory above it, symlinks resolved, is owned by root and writable by no one else. It also lists the monitor's own machinery, marked as such in the list (`monitor-shim` lines) so that a matching image is never patched, like the loader and C runtime, where any other listed image is still patched by the pass over excluded images once the process has a patched site: the shim it injects (outright only at top level; a launcher inside an enclosing capture had its shim chosen by whoever started it, so that shim follows the next rule), and an io-mon shim its own process runs under (a launcher inside an outer capture carries the outer monitor's shim, which its runs meet beside their own) only when the enclosing run's list already names that identity; what a process runs under is otherwise chosen by whoever started it, and the enclosing merge checks every exemption a nested run reports against the enclosing launcher's own copy, so a list file rewritten to admit another image is a loss there. For the same reason a capture made inside an enclosing capture is never graded complete on its own: it records the event loss `nested capture: completeness is decided by the enclosing capture's merge` (`NestedContingentLoss`), so a consumer reading it alone takes it as incomplete, and the nested handoff does not forward that loss, so the enclosing capture is graded on its own merge. Nothing is derived from the command it launches, which the program chooses; a build's toolchain C runtime is listed by its launcher. It lists each file from one descriptor: its device, inode, size, modification and change times before and after it hashed the bytes (sha256), the file only if none of them changed, and the device, inode and path its own `/proc/self/maps` shows for a mapping of that descriptor, with the mount namespace it recorded them in. In the process, a listed image is exempt only when the mapping's device and inode are the ones the launcher recorded and the file opened at the path the mapping displays has the listed device, inode, size and change time. The file at that path is opened with no symlink followed (`openat2` with `RESOLVE_NO_SYMLINKS`): a path a mapping displays never holds one. Where a device and inode in `/proc/self/maps` do not name one file, more is required. That is the case for an entry whose maps device is not its stat device (btrfs, an overlay without `xino`), and for a file on btrfs or bcachefs (`fstatfs`), whose subvolumes all show one device there and number their inodes independently, so a file in another subvolume can carry a listed file's maps device and inode. Such an entry matches only when the process is in the mount namespace the launcher recorded with the list (a private mount can put the listed file over the mapping's path), the mapping displays exactly the path the launcher's own `/proc/self/maps` displayed for the file (the list records that path), and the file was opened with no symlink followed (on a kernel without `openat2`, never). A process that sees the file through another mount namespace or overlay view, or under another name, does not match it, and its image is scanned. A deleted or unopenable path, a rewrite in place (a new change time) and a copy (another inode) are not exempt. The decision is made per mapping, each time a mapping is scanned (at start-up and after each `dlopen`). The shim reports each exemption in-band (the covered loader and C runtime included), and the merge grades an exemption that is not on the launcher's copy as an event loss; the merge token carries the size, the change time, the mount namespace and the listed path, so a list forged to re-admit a file rewritten in place, or to name another namespace or path, does not pass. A recording process that finds no list, or one it cannot read, records a loss and exempts nothing, and the merge grades a list removed during the capture as a loss: the program runs as the same user and can remove the file, so its absence never turns the check off. A host that sets up a run itself writes the list with `writeMonitorImageList`. All of this is read through `/proc/self`, which a program in a user and mount namespace of its own can mount over, so each scan first checks that the view holds: `/proc/self/maps` and `/proc/self/ns/mnt` are on procfs and nsfs (`fstatfs`), `/proc/self` names this process (the raw `getpid`), and the view shows the shim's own code at its run-time address and the main executable at `AT_PHDR`, each with the device and inode of the file opened at the path it displays. The scan then decides on what it reads from one descriptor of `/proc/self/maps` that is itself on procfs and whose content shows the same two mappings, so a mount over the file after the check does not decide it. The file opened at a mapping's path is opened with `openat2` and no symlink followed; where `openat2` is unavailable or refused (a seccomp filter can refuse it), with `O_NOFOLLOW` on the last component only, which narrows less of the window between reading the view and opening the path but decides nothing on its own. When the view does not hold, that scan and every later one in the process patch nothing, and the capture records an event loss naming why. (A process in a pid namespace of its own that still sees the `/proc` of the namespace above fails the second check, and is graded incomplete.) Just before that read the scan maps one page of a fresh `memfd` and closes its descriptor, and the content must show that mapping: no other process's view can, not even a fork of this one made earlier, which shows the shim and the executable at the same addresses. This check mapping is the decisive check against any foreign view. The self-presence check above is necessary but not sufficient: a process forked from a common parent after the loader and the shim were mapped shares that layout, so a view of it passes self-presence by construction, and measured runs show such a view passing; only the check mapping rejects it. The tests' foreign-view cases (another process's maps, a just-forked process's maps, a fork of the process) all depend on it: removing the check mapping turns all three red, not only the fork. Do not drop the check mapping on the strength of self-presence. Every other lookup the scan makes in maps content (the loader at `AT_BASE`, the executable at `AT_PHDR`, the C runtime's anchors) reads that same verified content. A program that changes an exempt image's code at run time (`mprotect` and a write) is outside this rule, as code it generates at run time is. Every other image, wherever it lives and whatever it is called, is scanned. Once a process has a patched site, a listed image could take the trap signal away from it with its own raw `rt_sigaction` or `rt_sigprocmask` (see the next bullet), so from then on every raw `syscall` of such an image is patched too, by the pass over excluded images (`shouldTrapExcludedImageMapping`, "THE TRAP SIGNAL'S GUARD" in `linux_preload_runtime.nim`). Only the C runtime and the shim stay unpatched: the shim's own interposers reach the kernel through them. The pass does not decode such an image whole (a 200 MB libLLVM took 1.1 s to decode): it searches for the byte pair `0f 05` and decodes from the start of the function that holds each one, read from the image's `.eh_frame_hdr` (`linux_function_starts.c`, `linux_excluded_image_scan.nim`), so it reaches each pair on an instruction boundary. A process with no patched site is left alone, which keeps the cost off every compiler process. Before the process's first site the other threads' real masks are read from `/proc`, then the pass runs, then whatever an excluded image changed meanwhile is taken into the virtual view (`ct_trapsig_resync`), and then the masks are read again: a thread that blocks the trap signal for real dies at any site it reaches, so when the first read finds one nothing is patched in that scan, the excluded images included, and when only the second does no site of the program is; either is reported as event loss (`sites left unpatched: the trap signal is blocked for real on another thread`). Tests: `tests/linux/test_io_mon_linux_excluded_image_signal_calls.nim` and `tests/linux/test_io_mon_linux_excluded_image_scan.nim`.
  - **A trapped call runs as it would unmonitored.** A call whose effect lives in the interrupted context (`rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`, `rt_sigsuspend`, `rt_sigtimedwait`, a signal the caller sends to itself, and a blocking call a signal can interrupt) is never issued inside the handler: the handler does its pre-call bookkeeping and returns to a resume stub of the trapped site, which issues the call in the program's own context and traps again to record the result. Every other call is replayed in the handler, which writes its result back into the interrupted context. Replayed in the handler, a listed call misbehaves: a signal it raises or that interrupts its wait is delivered nested in the handler, so the program's handler is given the shim handler's registers and FPU/SIMD state and its changes to that context are lost (the codetracer native recorder's signal-FP probe seeds XMM0, sends itself `SIGUSR1` with an inline `rt_sigqueueinfo` and checks the frame), a mask change is undone by the handler's `rt_sigreturn`, and an inline `rt_sigreturn` (a program's own restorer) reads the handler's stack instead of its frame. The blocking calls are `read`, `readv`, `pread64`, `preadv`, `preadv2`, `write`, `writev`, `pwrite64`, `pwritev`, `pwritev2`, `open`, `openat`, `openat2`, `creat`, `ioctl`, `fcntl` (only `F_SETLKW` and `F_OFD_SETLKW`), `flock`, `futex` (only its waiting operations), `futex_waitv`, `poll`, `ppoll`, `select`, `pselect6`, `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `pause`, `nanosleep`, `clock_nanosleep`, `wait4`, `waitid`, `connect`, `accept`, `accept4`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg`, `sendfile`, `splice`, `tee`, `vmsplice`, `copy_file_range`, `msgsnd`, `msgrcv`, `semop`, `semtimedop`, `mq_timedsend`, `mq_timedreceive`, `io_getevents`, `io_pgetevents`, `io_uring_enter` and `getrandom`. A signal sent to the caller is `kill` aimed at its own process (or 0, or its own process group), `rt_sigqueueinfo` aimed at its own process, and `tkill`, `tgkill` or `rt_tgsigqueueinfo` aimed at the calling thread. The stub's trap must learn the call from the stub's address alone (the result has replaced the number in `rax`; the arguments survive), so each site has one stub per call class (`CT_INLINE_CTX_CALLS` in `linux_preload_runtime.nim`), and `rt_sigreturn`, which never returns, is issued from a single `syscall` in the shim's text. The trap-signal virtualisation below is kept around the call rather than inside it: the kernel gets the program's own arguments, except that a mask that would block the trap signal for real is given as a copy without it (its address replaces the program's pointer in the argument register until the stub's trap restores it): the set of an `rt_sigprocmask` that blocks it, and the temporary mask of `rt_sigsuspend`, `ppoll`, `pselect6`, `epoll_pwait` and `epoll_pwait2` when it blocks it (`sigfillset` then `sigdelset` of the awaited signal), because the kernel runs a handler that interrupts such a wait with the temporary mask still in force, and a patched site in that handler would otherwise be fatal. Then the virtual bit, the trap bit of the returned old set, and a wait's temporary virtual mask are settled at the stub's trap. A call that may wait and hands the program nothing a death could lose (a read-only call or a signal call) is not counted in flight between the two traps, so a program that leaves the stub with `longjmp` from its signal handler leaks no count; any other listed call stays in flight and armed until its record, as in the handler. The accepted cost: a signal that arrives while an unlisted call is replayed in the handler still sees the handler's context. Test: `tests/linux/test_io_mon_shim_inline_context_calls.nim`. Of the stub calls, `sigaltstack` (a query included) has a reason of its own: replayed in the handler it would be undone by the handler's `rt_sigreturn`, which restores the alternate stack saved in the signal frame, and a change made while the handler runs on the alternate stack fails with `EPERM`; Go's runtime installs and removes each thread's signal stack with a raw `sigaltstack`, so in-handler replay left a cgo Go program's threads without one, and its first signal killed it ("non-Go code disabled sigaltstack"). A `clone` or `clone3` that names a child stack goes through the stub for the reason below. The kernel starts that child at the instruction after the system call, on the stack it names, so a call issued from inside the handler would start the child inside the handler with none of the handler's frames on its stack. A child that shares the caller's memory and stack (`vfork`, or a `clone`/`clone3` with `CLONE_VM` and no child stack, which is how Go's `syscall.forkExec` starts every subprocess) goes through the stub too: created inside the handler, it would run on the memory that holds the suspended parent's signal frame and handler frames, and its own calls and its next trap's signal frame would overwrite them, so the parent returned from the signal into the child's context (a cgo Go program that started a subprocess exited 0 without finishing). The handler therefore does that call's pre-call bookkeeping (in-flight count, armed loss, the fork child's thread-count sample) and returns from the signal to a resume stub of the trapped site, `syscall; int3`, in the shim's own text (`ct_inline_clone_stubs`, which the scanner never patches). The kernel restores the program's whole state on that return, including the FPU/SIMD state and the signal mask, and the stub issues the call with it. Both sides stop at the stub's `int3`, the child on its new stack with the program's registers: the parent records the call and, for a CLONE_VM process, writes the child's tree-ledger entry and the CLONE_VM-process loss before the clone returns to it, as the `syscall(2)` route does; a fork-like child reclaims the shim state it inherited, as a replayed fork's child does; a child that shares the parent's memory (a thread, a vfork child, a CLONE_VM process) touches nothing. Each then resumes after the site's `syscall`. Nothing in the registers names the site or the call at that second trap, and a child sharing memory cannot be handed per-call memory, so each site has one stub per call (`clone`, `clone3`, `vfork`) and class of child (fork-like, CLONE_VM process, vfork child, thread or vfork child with `CLONE_SETTLS`: the stub treats the last two alike, but the parent's record of the call differs, see the next bullet), plus one `sigaltstack` stub, and the stub's address is the whole message. A clone with neither a child stack nor `CLONE_VM` (the shape `fork` uses) is replayed in the handler like any other call: its child continues on a private copy of the handler's stack. Every child a trapped clone creates survives as it would unmonitored, and keeps the shim's trap handler, without which the child's stop at the stub, and every patched site it reaches after it, would kill it. A `clone3` with `CLONE_CLEAR_SIGHAND` (Linux 5.5; glibc's `posix_spawn` issues it with `CLONE_VM | CLONE_VFORK` and a child stack) would reset that handler before the child runs, so the kernel is given the call without the flag and the child applies the flag at its stub trap. Such a call goes through the stub even when it names no child stack and has no `CLONE_VM` (`fork`'s shape, which is otherwise replayed in the handler): replayed there, its child would lose the handler too and die at its next patched site; from the stub it starts on a private copy of the program's own stack, as it would unmonitored. Every `clone3` sent through a stub is issued from a copy of the program's `struct clone_args` in a slot of a table in the shim (see "A `clone3` makes the child the shim classified" above), whose address is passed in `rdi` (and at most 128 bytes in `rsi`), and each side's stub trap puts the program's `rdi` and `rsi` back from the slot; for this call the handler clears the flag in the copy, and the call goes through its own stub class (`CT_INLINE_CLONE_KIND_CLONE3_CLEAR`). The child then resets every real action other than the trap signal's as the kernel would (`flush_signal_handlers(child, 0)`: an action that is not `SIG_IGN` becomes `SIG_DFL`, and every action loses its flags and mask), and resets the trap signal's virtual action (the program's view) in its place (`ct_trapsig_clear_sighand`). A fork-like child does this after it has reclaimed the shim state it inherited. A child that shares the parent's memory writes its virtual action to a side slot of its own, and marks the signals it reset as its own, so the parent's handlers and view are unchanged, as with the flag. The flag is removed only where the kernel would accept it: Linux 5.5 or later and no `CLONE_SIGHAND` (the kernel refuses the pair with `EINVAL`); a call the kernel refuses makes no child. A slot is freed by the parent at its trap; a vfork parent's trap follows its child's exec or exit. A CLONE_VM process or a thread, which runs beside its creator, holds a reference of its own, which is taken back once it is gone if it died before its trap. The table grows by a mapped chunk of 64 slots when all are in use, so only a failed `mmap` leaves a call without a slot, and it is then failed with `ENOMEM`. The call is recorded as the same call without the flag is. Tests: the `clear-*` cases of `tests/linux/test_io_mon_shim_inline_clone_child_stack.nim` (with a block larger than the copy, and without a child stack; every case checks the program's `rdi` and `rsi` on both sides), and its 80 concurrent posix_spawn-shaped calls. The 32-bit ARM trap path follows the same rule: a clone that names a child stack is not replayed inside the SIGILL handler. Tests: `tests/linux/test_io_mon_shim_inline_clone_child_stack.nim`, and `tests/linux/test_io_mon_shim_inline_shared_stack_child_and_sigaltstack.nim` for the shared-stack children and `sigaltstack` (C hosts and cgo Go programs that start subprocesses). `tests/linux/test_io_mon_shim_inline_context_calls.nim` runs the listed calls from an inline `syscall` site, monitored and unmonitored, and asserts the program observes the same result, handler frame and state in both: every listed call except a part of the blocking list, whose untested members (`write`, `pread64`, `preadv`, `preadv2`, `pwrite64`, `pwritev`, `pwritev2`, `epoll_pwait2`, `open`, `creat`, `openat2`, `ioctl`, `waitid`, `connect`, `accept4`, `sendmmsg`, `recvmmsg`, `sendfile`, `tee`, `vmsplice`, `copy_file_range`, `msgsnd`, `semtimedop`, `mq_timedsend`, `io_getevents`, `io_pgetevents`, `io_uring_enter` and `getrandom`) take the same table-driven route as the tested ones.
  - **The trap signal stays the shim's.** A patched site is only as safe as the trap signal's disposition and mask (SIGTRAP on x86_64, SIGILL on 32-bit ARM), and a program can take the signal away after the constructor has run: Go's runtime installs its own SIGTRAP handler, and any program can block the signal in a thread mask or a handler's `sa_mask`. The kernel then forces the default action at the next patched site. `src/io_mon/hooks/linux_trap_signal.c` keeps the shim's handler as the real disposition (`SA_SIGINFO | SA_ONSTACK | SA_NODEFER`, `SA_RESTART` following the program's) and gives the program a virtual view: `sigaction`, `signal` and the System V and BSD calls, `sigprocmask`, `pthread_sigmask`, the mask-taking waits, `setcontext`/`swapcontext`, `pthread_attr_setsigmask_np` and `pthread_create`, `siglongjmp`, `longjmp`, `_longjmp` and `__longjmp_chk`, the saves `__sigsetjmp` (which the `sigsetjmp` macro reaches), `setjmp` and `getcontext`, `sigpending`, the set functions `sigismember`, `sigdelset`, `sigemptyset`, `sigfillset`, `sigisemptyset`, `sigandset` and `sigorset`, `posix_spawnattr_setsigmask`, the waits on a set `sigwait`, `sigwaitinfo` and `sigtimedwait` (and `__sigtimedwait64` on 32-bit ARM) and `signalfd`, and `rt_sigaction`/`rt_sigprocmask`/`rt_sigpending` and the mask-taking waits through `syscall(2)` or a trapped site, are interposed. On 32-bit ARM the mask-taking waits include glibc's time64 entries, which a program built with `_TIME_BITS=64` calls instead of the plain ones (`__ppoll64`, `__ppoll64_chk`, `__pselect64`, `__epoll_pwait2_time64`), and the raw `ppoll_time64` and `pselect6_time64`. A request for the trap signal's disposition becomes the virtual disposition, the trap signal is stripped from every mask before it reaches the kernel, and only its bit of the program's mask is kept virtual, per thread. A trapped `rt_sigprocmask` and the mask-taking waits go through the resume stub described above. Three cases are still answered in the handler: a bad pointer (the call fails with `EFAULT`, as the kernel fails it, with no change), a held delivery that a wait's temporary mask allows (the wait returns `EINTR`, as it would with the signal pending), and an `rt_sigtimedwait` on the trap signal while a delivery of it is held (it returns that delivery at once, as the kernel returns a pending signal); a trapped `rt_sigprocmask` that must give the kernel a copy of its set finds every copy slot busy only when 64 such calls are between their two traps at once (each left by a `longjmp` out of a signal handler keeps its slot), and is then applied in the handler to the interrupted context's `uc_sigmask`, whose `rt_sigreturn` installs it; a wait that needs a copy of its temporary mask shares those slots and, with every one busy, waits in the handler. A held delivery that a call made in the handler unblocks is queued with the trap signal blocked for real until the handler returns, so it is delivered in the program's context, after its call, where the kernel delivers a signal a call unblocks. A trap that is not at a patched site goes to the virtual disposition as the kernel would deliver it (a held asynchronous delivery runs when the program unblocks it). glibc saves a mask (`sigsetjmp`, `setjmp`, `getcontext`, the save half of `swapcontext`) with libc-internal calls that read the real mask, which never blocks the trap signal, so the shim stamps the virtual bit into the saved sigset itself: its second 64-bit word, past the 64-bit kernel sigset that is all glibc saves and the kernel reads, holds a magic value when the trap signal was virtually blocked at the save, and every restore path reads it back. The stamp travels with a struct copy of the buffer, and the API sees it. glibc's set functions read and write only the kernel's 8 bytes (glibc 2.42, measured), so each one is interposed: `sigismember` and `sigisemptyset` read a stamped set as holding the trap signal, `sigdelset` of the trap signal, `sigemptyset` and `sigfillset` remove the stamp, `sigandset` and `sigorset` combine the trap signal each operand carries and write it as the real bit, every other entry that takes a set from the program (the masks of `sigprocmask`, `sigaction`, the mask-taking waits, `pthread_attr_setsigmask_np`) reads it through `sigismember`, `posix_spawnattr_setsigmask` stores a stamped set with the real bit so the spawned child installs the block, the waits on a set and `signalfd` are given a stamped set as a copy with the real bit (glibc's own function still does the call, so its cancellation point is kept), and the interposers through which libc writes a mask into the program's buffer (`sigprocmask`, `pthread_sigmask`, `sigaction`'s old `sa_mask`, `sigpending`, `pthread_attr_getsigmask_np`) clear one there, since libc writes only the kernel's 8 bytes. `sigpending` and `rt_sigpending` report a delivery the shim holds as pending, and a wait on the trap signal (`sigwait`, `sigwaitinfo`, `sigtimedwait`, `__sigtimedwait64`, and `rt_sigtimedwait` through `syscall(2)` or a trapped site) takes it: for the length of the call every program handler stands behind the stub described below, the trap signal is blocked for real, and what the shim holds is queued to the calling thread again with `rt_tgsigqueueinfo`, so the kernel's wait dequeues it; a delivery held while a program handler interrupts the wait is queued again when the handler returns to the stub, and a trap signal still pending when the wait returns is held again. A trapped `rt_sigtimedwait` sent to its resume stub cannot block the signal for real (the stub's own `int3` would be fatal), so a delivery held before the stub's `syscall` runs, by a signal delivered at that instruction or during a program handler that interrupted it there, completes the call in that context instead. The save functions return twice, so they are assembly trampolines that stamp and then tail-jump to libc's function with the caller's frame intact. A vfork or CLONE_VM child keeps its own virtual state in side slots; an exec applies the virtual mask and a virtual `SIG_IGN` to the real state so the new image inherits them, `posix_spawn` and `pidfd_spawn` get the virtual mask as `POSIX_SPAWN_SETSIGMASK` unless the program set a mask of its own there, and `system`, `popen` and `wordexp`, whose shell libc starts through an internal `posix_spawn` no interposer sees, run with the virtual block applied to the real mask and undone when they return or a thread cancellation unwinds them; for that long every program handler is installed behind a stub that unblocks the trap signal for a handler that runs on the waiting thread, while every query still returns the program's action. A handler installed with `SA_SIGINFO` stands behind the same stub for as long as it is installed (one installed before the shim's constructor ran is put behind it at activation), because the context it is given decides the mask its thread returns to: the stub shows the handler the thread's virtual trap bit in the context's `uc_sigmask`, then moves the bit the handler leaves there into the virtual mask and takes it out before `rt_sigreturn` installs the mask, so a handler that adds the trap signal there blocks it virtually, not for real. Wherever the program reads or changes the trap signal's state, the real state is checked first: a foreign real disposition or a real block of the trap signal that the shim did not make (a raw call in an excluded image made before the process had a patched site) becomes the program's virtual one and is undone for real; the `SIG_IGN` the shim applies for an `exec` is its own and is left alone. The residuals (a thread an image's constructors start inside `dlopen` that blocks the trap signal by a raw call before the scan after it, or one that blocks it between the two reads of `/proc`, a trap disposition such constructors install before that scan, an `SA_SIGINFO` handler a vfork or CLONE_VM child installs for itself, libc-internal mask changes, a mask saved by a libc-internal call, a saved mask edited without the libc calls, the forwarder's siginfo on a forwarded delivery, and `signalfd`, which never reports the trap signal, with the reason) are listed in that file. Test: `tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim`, which also runs a cgo Go program; the 32-bit ARM SIGILL path is not covered by x86_64 CI, except for the time64 waits: `tests/linux/test_io_mon_linux_arm_time64_waits_strip_the_trap_signal.nim` compiles this file for armv7l, checks that it defines every time64 twin the armhf glibc exports of an entry it interposes, and runs those waits under `qemu-arm`.
- **Library-Load Observation (`dl_iterate_phdr`)**: `ld.so` maps a shared object through
  internal `__mmap` / `__open64_nocancel` calls that do **not** traverse `LD_PRELOAD`
  symbol interposition, so no file hook can ever see a loader-driven load. io-mon
  therefore **asks the loader for its link map** instead of hooking the calls that
  populate it — the Linux counterpart of the macOS arm's
  `_dyld_register_func_for_add_image`. Scans run at shim init (which sees the _entire_
  initial closure, because `ld.so` maps everything before running any ELF constructor),
  after each interposed `dlopen`/`dlmopen` (before the handle is returned, so the
  dependency is published before the program can act on it), and at shutdown.
  Coverage is **proven, not assumed**: each scan compares the count of newly-enumerated
  objects against the loader's own cumulative `dlpi_adds`, so a load that happened
  without being enumerated — a loader-internal `__libc_dlopen_mode` undone before the
  next scan — is detected and emits an event-loss marker that downgrades the capture.
  Residual: a process `SIGKILL`ed before its shutdown scan loses the closing account
  (the pre-existing kill-before-flush inherent-loss class). `LD_AUDIT`'s `la_objopen`
  would close that at the cost of a second injected copy of io-mon per process, in its
  own link-map namespace — see `docs/cases/dlopen-runpath-transparency.md` alternative C.
- **Trust boundary**: the run's fragment directory carries the shim's
  out-of-band reports and the launcher's image list, and is part of the
  run's trusted state (SEC-748). A consumer that needs the capture to hold
  against the monitored code itself runs that code as a user that cannot
  write the run directory.
- **Library initializers**: the loader runs a library's initializers (ELF
  constructors, `DT_INIT`, `DT_INIT_ARRAY`) itself, and they are the program's
  code, so what they read is an input like any other. Each one is either
  recorded, or the capture is `mcIncomplete` with an event loss naming the
  window. It is never `mcComplete` without it. There are three windows:
  - _`dlopen`/`dlmopen`_: the shim forwards the real loader call at the
    program's hook depth (zero), not its own, so the constructors' calls pass
    through the hooks and are recorded like any other program call. Nothing of
    the shim's is held across that call.
  - _Start-up_: the loader initialises dependencies first, and the preloaded
    shim depends on the C runtime only, so every `DT_NEEDED` library of the
    program is initialised before the shim registers its hooks (glibc 2.42
    calls each of the program's own libraries' initializers ahead of the
    shim's). A call one of them makes reaches an interposer before the hooks
    are armed and is forwarded. A call whose whole evidence is a key
    (`getenv`, `sysconf`, `uname`, `clock_gettime`, `gettimeofday`, `time`)
    is kept in a fixed table and recorded once the shim records. A read or a
    stat made through `syscall(2)` (an `open` that can neither write nor
    create, `openat`, `read`, `close`, the `stat`, `access` and `readlink`
    families, and `getrandom`) is kept too, with its
    result, the absolute path it named and the path a descriptor it read
    named, in a fixed-size table, and classified once the shim records
    exactly as the same call made later is, each record marked `prearm=1`;
    `getrandom` is recorded as non-determinism, as it is after arming. A
    kept `open` whose descriptor still names the same file when the shim
    arms keeps that path in the shim's descriptor table, so a later read of
    it is attributed. Any other call (a write, an exec, a spawn, a socket),
    a call whose path or descriptor cannot be read back, and a call the
    tables cannot hold, is counted and reported as one event loss ("library
    initializer ran before the shim's hooks were armed"). The shim does not arm itself from the first such call: that
    would run its whole initialisation inside a foreign constructor,
    possibly under that library's own locks. The kept keys and the counted
    calls live in the image's memory until then, so the first such call
    also creates an empty file in the run's fragment directory, which the
    shim deletes once it has recorded or reported them. An image that ends
    before that, by an exec, an exit or a kill, leaves the file, and the
    merge reads it as an event loss ("calls made before the shim's hooks
    were armed were not recorded"). Python 3.13's allocator (mimalloc)
    reads `/proc/sys/vm/overcommit_memory` and draws `getrandom` through
    `syscall(2)` from its constructor, before arming; both are kept, so a
    python capture stays complete with that read in it
    (`tests/linux/test_io_mon_library_initializer_reads.nim`).
  - _Raw `syscall` instructions_ (x86-64, 32-bit ARM): a library's sites are
    patched by the scan at shim start-up or after the `dlopen` that loaded it,
    and in both cases its initializers have already run, so until the scan
    those sites ran untrapped. A scan that patches a site in a shared object
    (not the executable, whose initializers run after the shim's) reports an
    event loss ("library raw syscall sites patched after the library's
    initializers ran") when an initializer that ran in the scan's window
    could have reached a site: one the toolchain did not supply. The window
    is the objects that joined the loader's link map since the previous
    snapshot (`dl_iterate_phdr`): the start-up closure for the start-up scan,
    what the call added for a `dlopen` or `dlmopen`. The shim also takes a
    snapshot just before forwarding each such call, so an object unloaded and
    loaded again at the same address is in the window of the load that ran
    its initializers again. For each object in the window, the shim reads
    `DT_INIT` and the relocated `DT_INIT_ARRAY` slots from its mapped dynamic
    section and names each entry from the object file's `.symtab` (the file
    the mapping came from, by inode). An entry is the toolchain's when a
    function symbol at its address is `_init` in `.init` (for `DT_INIT`) or
    `frame_dummy` in `.text` (for a `DT_INIT_ARRAY` slot), and the code is
    the toolchain's too: `_init` must start a `.init` section that holds
    exactly one known C runtime `crti.o` + `crtn.o` sequence for the machine
    (glibc's or musl's, x86-64 or 32-bit ARM), since any object file can
    append code to `.init`; and `frame_dummy` must be among the local symbols
    of the `crtbegin` object (`STT_FILE` `crtbegin*.o`, `crtbegin.c` or
    `crtstuff.c`), since a program can name a constructor `frame_dummy`.
    Every other entry may reach a site, and so may every entry of an object
    whose symbol table cannot be read or that has none (a stripped library),
    or that lies outside the object's own code. The shim does not trace what an
    initializer calls, so a constructor of the program's own is weighed as
    reaching a site even when it does not: a cache miss, never a false
    complete grade. Any object in the window counts, whether or not it has
    sites itself, because one library's constructor can call another
    library's raw syscall. The launcher-vouched runtime is left out, decided by identity (`MappingExemption`, SEC-747): the loader and the C runtime, the monitor shims the launcher marks, and the objects it lists (whose sites are patched only to keep the trap signal safe, and are not counted as late). Every other object's initializers are weighed, whatever its file name or directory, so a library planted under a system prefix is weighed like any other. Which mapping is the executable is decided the same way, by the identity of the mapping that holds `AT_PHDR` in the same verified view: a library mounted at the executable's own path is a library. No file name, directory or path exempts anything, anywhere in this.
    Each interposed loader call inspects the link map just before it
    forwards the call, again before its scan, and once more after it; a
    window inspected before the scan is weighed only against that scan's
    sites, while an object that joined the link map during the scan (a load
    by another thread) stays weighed against every later late site until a
    loss is reported. Once two interposed loader calls have overlapped (two
    threads, or a constructor's nested `dlopen`), the order between one
    thread's patching and another's inspection is unknown, so from then on
    any late site and any such initializer make the loss, in either order.
    Not covered: `_init` calls whichever `__gmon_start__` the process
    defines, and `frame_dummy` calls `__register_frame_info` and
    `_ITM_registerTMCloneTable` when defined; only code that defines those
    names, which are reserved to the implementation, can reach a site
    through them.
    A library whose only initializers are the toolchain's, with sites only
    the program calls later, keeps a complete capture (the start-up case in
    `tests/linux/test_io_mon_linux_stdio_ipc.nim`).
    Implementation: `src/io_mon/hooks/linux_library_initializers.nim`.

  Test: `tests/linux/test_io_mon_library_initializer_reads.nim`.

- **32-bit glibc (armhf)**: On LP64 each `*64` function is an alias of its plain
  twin, and the shim exports the `*64` names as aliases of its interpositions. On
  ILP32 they are different functions with different structures (`struct stat64`,
  `off64_t`, `struct dirent64`), and a program built with `_TIME_BITS=64` — all of
  Debian's armhf userland since trixie — calls `__stat64_time64`,
  `__glob64_time64`, `__clock_gettime64` and friends instead. There each name is a
  separate interposition that forwards to the real function of the same name and
  reports through its plain twin's observer; the shim's own C is compiled with
  `_TIME_BITS` / `_FILE_OFFSET_BITS` undefined so its plain definitions keep the
  plain ABI. The ARM EABI raw syscall is issued with `svc #0` (number in r7,
  swapped in around the trap because r7 is Thumb's frame pointer). 8-byte atomics
  are inline only from ARMv7 on (`ldrexd`/`strexd`), so the shim and its consumers
  are built for ARMv7; an ARMv6 build turns them into libatomic calls, which nothing
  links. Do not read the baseline off the linked image: `readelf -A` on it reports
  `Tag_CPU_arch: v6` / `Tag_FP_arch: VFPv2`, because lld copies the build attributes
  of the first object it links, Debian's `crt1.o`, which is built for the armhf
  floor. The compiled code's baseline is what the compiler was told
  (`-march=armv7-a -mfpu=vfpv3-d16`), and the check that holds is a probe compiled
  through the same flags asserting `__ARM_ARCH >= 7` and an inline `ldrexd`
  (reprobuild's `scripts/cross/build_linux_cross.sh` does exactly that).
- **File Transfers**: Tracks vector/zero-copy operations (`pread`, `readv`, `sendfile`, `copy_file_range`, `splice`) and records them as reads/writes.
- **Non-File Tracking**: Logs `getenv`, `uname`, `sysconf` accesses, system time calls, and entropy (non-determinism) events. The entropy surface is `getrandom` (libc symbol, raw syscall and vDSO entry) plus the glibc >= 2.36 BSD set `getentropy` / `arc4random` / `arc4random_buf` / `arc4random_uniform`, deduped once per process per source — the same cross-platform observation contract the macOS shim follows (see `mrNonDeterministic` in `src/io_mon/types.nim`).

### Windows

- **Hook Injection**: Hooks APIs using `CreateRemoteThread` and `LoadLibraryW` to inject shims into child processes, mirroring macOS environment variables.
- **Tree-lifetime guard (Job Object)**: the root is assigned, still suspended, to a fresh job that refuses breakaway (`stackable_hooks.runWithMonitorShim(job = …)`), and a capture is complete only once the job's active-process count reaches zero after the root exits (`src/io_mon/windows_job_guard.nim`, decided in `fs_snoop.settleMonitorDescendants`). Normative contract: `docs/usage.md`, "The Windows tree-lifetime guard (normative)".
- **Child architecture**: The x86 shim queries
  `GetProcessInformation(ProcessMachineTypeInfo)` before child propagation,
  with `IsWow64Process2` as the older-OS fallback. The explicit query
  distinguishes emulated x64 children from native ARM64 children on Windows
  ARM, where the WOW64 query alone reports the host machine for both.
  A native ARM64 child cannot use the x86 injector. It is resumed
  without injection, with an unsupported-machine spawn diagnostic and missing
  process-start loss evidence. Its capture remains incomplete; this does not
  provide a native Windows ARM64 backend.
- **32-bit (WOW64) children**: an i686 companion shim (`librepro_monitor_shim32.dll`), built from the same source, is
  injected into 32-bit children and covers the same hooks as the x64 shim. Each shim decodes the NT structures it is
  handed (`OBJECT_ATTRIBUTES`, `UNICODE_STRING`, `IO_STATUS_BLOCK`) at the layout of its own architecture, so a 32-bit
  program's direct `NtCreateFile` is recorded and classified as the x64 shim records a 64-bit one's.

### In-tree local-fd creation records

A read of a descriptor the monitored tree did not open (an inherited pipe or
socket, or any fd whose number was open when the shim initialised) is graded
as an out-of-tree content channel unless the merge finds a
`chan=localfd role=create` record for the same kernel object, `(dev,ino)`.
The Linux shim records that create for `pipe`, `pipe2`, `socketpair`, `eventfd`
and `timerfd_create`, and for a socket at the moment a `connect` on it is made
or in flight, which is also when the connect record judges its peer. A connect that names
no address family (`connect(AF_UNSPEC)`, which dissolves a datagram socket's
peer) judges no peer and records no create. A read
through any descriptor number, including one `dup2`ed onto fd 0 (as bash does
for `read <&4`), therefore pairs.

A create is recorded only where the channel's peer is judged. `socket(2)`
alone records none: a socket that is only bound (UDP, a datagram AF_UNIX
socket) has no judged peer, and a create there would pair its reads and hide an
out-of-tree sender. `accept`/`accept4` record none either: the accepted peer
may be out of tree (a server accepting from an inherited listener). An accepted
AF_UNIX connection is judged by the kernel-attested peer pid (`SO_PEERCRED`)
against the monitored tree, and an accepted TCP connection, or a bound-only
socket, read through an inherited descriptor number stays a conservative
out-of-tree downgrade. A failed call records nothing.

A create pairs only the reads made while the peer it judged is still the
socket's peer. A datagram socket's association can change after the create:
`connect(AF_UNSPEC)` dissolves it, a `connect` to another address replaces it,
and a `bind` lets any sender reach it. Each of these, made by any process
holding the object, ends the create's pairing for that `(dev,ino)`, and the
shim records the end (`chan=localfd role=unpair`). A read
of the object ordered after an unpair is graded as an out-of-tree content
channel unless a later create for the same object judges a peer again, so an
in-tree `socketpair` endpoint that is disconnected and rebound to receive
external datagrams cannot hide its sender.

---

## 4. Relocation & Sibling Topologies

`io-mon` is structured as a relocated standalone package extracted from `reprobuild`.

- It maintains zero dependency on `reprobuild`.
- It depends solely on `nim-stackable-hooks`.
- The binary depfile format (`IOMN` version 3; see `IomonVersion` for when it is bumped) is io-mon's own; the shim ABI names (`repro_monitor_shim_*`) are kept byte-identical so the observation stack remains a drop-in replacement across the suite.
