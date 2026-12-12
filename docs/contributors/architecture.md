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
- **Diagnostics (`-d:ioMonDebugEnvSwitches` builds only)**: Toggles such as `IO_MON_DEBUG_DISABLE_BODYPATCH`, `IO_MON_DEBUG_DISABLE_INTERPOSE`, and `IO_MON_DEBUG_SKIP` allow isolating mechanisms for A/B testing. They are read only by a shim built with that define, never by a debug or release shim as a consumer builds it: the monitored program writes its children's environment, and could otherwise switch their monitoring off (`tests/macos/test_io_mon_macos_debug_switches_need_a_define.nim`).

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
- **The program cannot change what is recorded through an exported symbol.**
  Anything in the shim's dynamic symbol table can be found with `dlsym` and
  called by the monitored program. The shim used to export
  `repro_monitor_shim_disable_current_thread` (it recorded nothing more for
  the calling thread and reported no loss) and about 450 internals, several
  of which let a program hide its own reads the same way: the hook-depth
  guard, `ct_linux_inline_syscall_reset` with
  `ct_linux_retract_inline_loss_if_drained` (forget trapped raw-syscall reads
  and withdraw their loss), the `ct_linux_preload_real_*` entry points (the
  real libc call, unrecorded), the hook-registration and code-patching
  functions, and the raw-syscall owner protocol of nested shims
  (`ct_linux_preload_raw_owner_subscribe_v2` let a program attach its own
  callbacks, which the shim runs inside its hooks, unrecorded). The switch is
  removed, the two inline-syscall functions are hidden in the source, and the
  version script (`src/io_mon/hooks/linux_preload_versions.map`) keeps every
  internal name local by pattern. What stays exported is the interposed libc
  entry points, the control ABI
  `repro_monitor_shim_{init,version,flush,shutdown,connection_nonce}` and the
  image queries `repro_linux_monitor_shim_*` that the host and other shim
  images read. `tests/linux/test_io_mon_shim_exports_only_reviewed_symbols.nim`
  compares the built shim's whole dynamic symbol table with a reviewed list
  per CPU (x86-64 and AArch64; 32-bit ARM has no reviewed list and fails
  there until one is recorded) and calls each non-libc export, as its API
  allows, between two reads that must be recorded. The script cannot list
  the exports and make everything else local (`local: *`): a name listed in
  a version node is bound to that version, and the interposers must stay
  unversioned so a reference to any glibc version of `open` or `stat` binds
  to them. Since the owner protocol is hidden, a second shim image cannot
  join the owner of the patched `syscall(2)`; it reports the raw-syscall
  patch unavailable, a loss. A subscriber that attaches anyway has found the
  protocol by address, and its attachment is reported as a loss.

  The published shim carries no static symbol table (`scripts/build_shim.sh`
  links it with `--strip-all`; the macOS dylib is linked with `-x`), and the
  functions that change what the shim records (hook and observer
  registration, arming or withdrawing a loss, the raw-syscall queue reset)
  check that their caller lies in the shim image: a call from anywhere else
  does nothing and is an event loss (`CT_SHIM_CALLER_ONLY` in
  `src/io_mon/hooks/linux_preload_runtime.nim`). Code that calls shim
  internals by address, or writes shim memory directly, is outside the
  threat model. Tests
  that need a thread in the "inside a hook, cannot record" state build a
  private shim with the test-only define `-d:ioMonShimMuteTest`, which adds
  `repro_test_shim_mute_current_thread`, and a few tests locate a shim
  function they drive on purpose (`tests/helpers/shim_local_symbol.h`). The macOS dylib
  exports only `repro_monitor_shim_*` and `repro_macos_shim_is_constructed`
  (a flag a second shim image reads by name), and `repro_test_*` in
  test-only builds (`-exported_symbol` in `src/io_mon/shim/macos_interpose.nim.cfg`,
  checked by
  `tests/macos/test_io_mon_macos_shim_exports_only_reviewed_symbols.nim`).
  An image is taken for an io-mon shim on macOS (its load is not an input,
  and its constructor is waited for) only when the route placed it. The
  parent's exec and spawn hooks insert each shim into
  `DYLD_INSERT_LIBRARIES` under the name the route gave it (this process's
  `REPRO_MONITOR_SHIM_LIB`, a new capture's, or the name an already loaded
  shim was loaded by), so a child finds its own `REPRO_MONITOR_SHIM_LIB`
  there by name. For each shim they also write the canonical path and file
  identity (device, inode) they resolved into `REPRO_MONITOR_SHIM_CHAIN`;
  an entry of the caller's own list is resolved once and written from the
  shim it matched. The child takes an image for a shim when the file it
  was mapped from has an identity listed there, or is its
  `REPRO_MONITOR_SHIM_LIB`. A process that no parent hook started (no
  `REPRO_MONITOR_SHIM_CHAIN` at all) takes the images its launcher inserted
  through `DYLD_INSERT_LIBRARIES`, compared by the identity of the mapped
  file. Two different builds of the shim recognise each other this way
  (`tests/macos/test_io_mon_macos_nested_capture.nim` nests two builds); a
  library that defines the same names is an input like any other
  (`tests/macos/test_io_mon_macos_lookalike_library_is_an_input.nim`).
  The Windows DLL exports its control ABI, the injector's
  `repro_runtime_init`, the hook-install audit and the `repro_hook_*`
  parity stubs, and not the Nim runtime's `NimMain` or `NimDestroyGlobals`
  (`tests/windows/test_io_mon_windows_shim_exports_only_reviewed_symbols.nim`).

  The shim keeps the capture settings as one record, taken from its
  environment when its init runs, which is before the executable's own
  constructors and `main` (`ct_route_settings`, filled only by
  `ct_route_settings_load`, which `repro_monitor_shim_init` calls first, in
  `linux_preload_runtime.nim`). The exec and spawn hooks read the record,
  never the live environment. A child
  environment that stays in the route (it names the parent's own fragment
  directory and session, or names no route at all, as a clean environment
  does) but differs in a capture setting (`REPRO_MONITOR_INTEREST`,
  `REPRO_MONITOR_EVIDENCE`, the dependency set and its app id, the shim,
  the collection scope, the output, the site tables, the settings file
  `REPRO_MONITOR_SETTINGS`) would make the child's shim record less than
  the launcher asked for. A differing setting is a different value, one the launcher did not
  set, or a repeated name; the hooks keep at most one entry per setting,
  the route's value, or none when the launcher set none, and add the
  settings the child lacks. The attempt is an event loss ("linux child
  capture route invalid", code 7 for a child that names the route, 6 for one
  that names none, 1 for a repeated name). The shell that `system(3)`,
  `popen(3)` and `wordexp(3)` start is spawned by libc with the program's own
  `environ`, so for the length of those calls `environ` points at the
  corrected array when it differs (`ct_shell_env_pin`), with the same loss.
  A new nested capture has its own session and is left to the nested
  handoff. The macOS
  shim does the same (`repro_macos_env_with_preload`,
  `tests/macos/test_io_mon_macos_child_cannot_narrow_the_route.nim`).

  Program code that leaves a hook of the shim without returning, through
  the shim's `longjmp`-family interposers (x86-64 and 32-bit ARM) or its
  `fork(3)`, is reported as event-loss ("program code left a hook of the
  shim without returning"); `tests/linux/test_io_mon_program_leaves_a_hook.nim`.

- **A `syscall(2)` child that shares the caller's stack runs no shim C.** libc's `syscall(2)` reaches the shim's `syscall` interposer (`src/io_mon/shim/linux_preload.nim`), and on x86-64 and 32-bit ARM the runtime then patches that entry with an absolute jump to its replacement, `ct_linux_preload_syscall_replacement` (`src/io_mon/hooks/linux_preload_runtime.nim`). Both used to issue the call and then do their bookkeeping in C. `syscall(SYS_vfork)`, and a `clone` or `clone3` with `CLONE_VM` and no child stack, return twice on one stack: the parent is suspended inside `syscall(2)` while the child runs on the caller's stack, and the return address the parent will use lies just below the caller's stack pointer. The child ran the C bookkeeping too, its calls pushed frames over that slot, and the parent returned through the overwritten slot (SIGSEGV, or the parent resuming as the child), where glibc's `syscall(2)`, a leaf that touches nothing after the system call but its `ret`, lets a child that leaves at once (a raw exit or `execve`) run safely. Both entries are therefore an assembly front (`src/io_mon/hooks/linux_syscall_front.h`, instantiated in `linux_syscall_replacement_front.c` and `src/io_mon/shim/linux_syscall_interposer_front.c`, for x86-64, 32-bit ARM in ARM or Thumb-2 state, and AArch64). The front calls a C `prepare` with the arguments; an ordinary call gets its registers and stack back exactly and goes on to the C entry as before. For a shared-stack call `prepare` does the pre-call work (the trap-signal record of a `CLONE_SETTLS` child's creator), the front pops its frame and issues the call itself, and the child returns to the caller with 0 without touching memory, as from glibc. Only the parent, which a `CLONE_VFORK` parent resumes after the child exec'd or exited, calls a C `finish`, which does the creator's work the C entry did after the call (the raw-syscall hook and subscribers, which record the call and write a CLONE_VM process's tree-ledger entry; errno). The arguments survive the system call in the registers the kernel preserves, and on x86-64 each call has its own `syscall` instruction so the parent's path knows the number. This mirrors the inline route's rule for the same children (the resume stub below): the parent does all the bookkeeping, and the child touches nothing. The interposer's front issues such a call itself instead of forwarding it to the next `syscall(2)` definition, as the runtime's replacement does. A `clone3` call's `clone_args` is read to classify it before the kernel has accepted it, so it is copied through `process_vm_readv` (`ct_clone_args_read`): an unreadable one fails in the kernel with `EFAULT`, as it does unmonitored, instead of faulting in the shim. Tests: `tests/linux/test_io_mon_linux_syscall_vfork_on_callers_stack.nim` (vfork, clone and clone3 through both routes, and a clone3 with an unreadable `clone_args`, under `io-mon run` and bare) and `tests/linux/test_io_mon_linux_syscall_front_probe.nim` (the front's registers and stack natively on x86-64 and under `qemu-arm`/`qemu-aarch64`; the armhf compiler, zig and both emulators are provided by the flake and required on x86_64-linux).
- **A child made through `syscall(2)` or a trapped site is recorded, not lost.** `fork`, `vfork`, `clone` and `clone3` reached through libc's `syscall(2)` or a trapped inline `syscall` are classified by the class of child the call made (`classifyRawChildCreation` in `src/io_mon/shim/linux_preload.nim`; "THE CLASS OF CHILD" in `linux_preload_runtime.nim`). Until io-mon df61531 each was the event loss `... unsupported nr=<n>`, which graded the capture incomplete although the shim does the child's bookkeeping. A failed call made no child and records nothing; the child's own return records nothing. In the parent: a fork-like child (no `CLONE_VM`) gets an `mrProcessSpawn` naming it, as the libc `fork` hook writes, and the child of a single-threaded parent records its own process-start, under its own identity and into its own fragment (`repro_linux_raw_fork_child`); a vfork child (`vfork`, or `CLONE_VM | CLONE_VFORK` without `CLONE_SETTLS`) gets the same record marked `vfork=1`, because it records a process-start only if it execs, so the merge's unmonitored-subtree check expects none from it, and holds its pid to the vfork form of the exec check instead: every monitored image it execs adds one start to one exec, so more successful execs than starts means its last exec ran unmonitored (`VforkSpawnToken` in `src/io_mon/writer.nim`; the child of glibc's unhooked `vfork(3)` has no spawn record and gets no exec check at all); a CLONE_VM process records nothing more than the tree-ledger entry and the CLONE_VM-process loss its creator already writes; a thread (`CLONE_THREAD`) made outside `pthread_create`, and a vfork child with `CLONE_SETTLS` (a sandbox helper on a minimal TLS block), stay a loss naming both flags, because each runs on thread-local state the shim did not set up for it, so a hook it runs cannot record soundly. On the `syscall(2)` route the parent also writes the child's tree-ledger entry before the call returns, as the `fork` hook does; a trapped call is classified only when the process drains its events, so it writes none (the child's own entry, or its exec'd image's, is the one the guard reads). A `clone3`'s class is decided before the call where the route runs code before it (the replacement's body and front, and the resume stub, whose index names it), and otherwise right after it in the creator, and a trapped call's class is stored with its event, so the deferred classification reads no `clone_args` that a child sharing the memory, or the program, may have changed or freed since. Tests: `tests/linux/test_io_mon_linux_syscall_vfork_on_callers_stack.nim`, `tests/linux/test_io_mon_shim_inline_clone_child_stack.nim` and `tests/linux/test_io_mon_shim_fork_child_evidence.nim`.
- **Raw Syscall Hooking**: Uses a raw-syscall SIGTRAP substrate to intercept inline `0f 05` assembly instructions inside main executable pages and custom dynamic libraries. Only the image's executable sections (`SHF_EXECINSTR`, read from its ELF section table through `linux_image_code_ranges`) are scanned: an `R E` segment can also carry `.rodata`/`.eh_frame` (BOLT output, `-z noseparate-code`), and decoding that data once INT3-patched a jump-table entry of rustc 1.94.0. An image whose section table cannot be read is left unscanned and reported as event loss (`skipped image without a readable executable-section table`). The program scan skips the C runtime, the loader and the shim, and every image under `/lib`, `/usr/lib` and `/nix/store` (`linux_mapping_policy.nim`). Once a process has a patched site, though, a runtime in those directories could take the trap signal away from it with its own raw `rt_sigaction` or `rt_sigprocmask` (see the next bullet), so from then on every raw `syscall` of such an image is patched too, by the pass over excluded images (`shouldTrapExcludedImageMapping`, "THE TRAP SIGNAL'S GUARD" in `linux_preload_runtime.nim`). Only glibc's libraries, the loader and the shim stay unpatched: the shim's own interposers reach the kernel through them. The pass does not decode such an image whole (a 200 MB libLLVM took 1.1 s to decode): it searches for the byte pair `0f 05` and decodes from the start of the function that holds each one, read from the image's `.eh_frame_hdr` (`linux_function_starts.c`, `linux_excluded_image_scan.nim`), so it reaches each pair on an instruction boundary. A process with no patched site is left alone, which keeps the cost off every compiler process. Before the process's first site the other threads' real masks are read from `/proc`, then the pass runs, then whatever an excluded image changed meanwhile is taken into the virtual view (`ct_trapsig_resync`), and then the masks are read again: a thread that blocks the trap signal for real dies at any site it reaches, so when the first read finds one nothing is patched in that scan, the excluded images included, and when only the second does no site of the program is; either is reported as event loss (`sites left unpatched: the trap signal is blocked for real on another thread`). Tests: `tests/linux/test_io_mon_linux_excluded_image_signal_calls.nim` and `tests/linux/test_io_mon_linux_excluded_image_scan.nim`.
  - **A trapped call runs as it would unmonitored.** A call whose effect lives in the interrupted context (`rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`, `rt_sigsuspend`, `rt_sigtimedwait`, a signal the caller sends to itself, and a blocking call a signal can interrupt) is never issued inside the handler: the handler does its pre-call bookkeeping and returns to a resume stub of the trapped site, which issues the call in the program's own context and traps again to record the result. Every other call is replayed in the handler, which writes its result back into the interrupted context. Replayed in the handler, a listed call misbehaves: a signal it raises or that interrupts its wait is delivered nested in the handler, so the program's handler is given the shim handler's registers and FPU/SIMD state and its changes to that context are lost (the codetracer native recorder's signal-FP probe seeds XMM0, sends itself `SIGUSR1` with an inline `rt_sigqueueinfo` and checks the frame), a mask change is undone by the handler's `rt_sigreturn`, and an inline `rt_sigreturn` (a program's own restorer) reads the handler's stack instead of its frame. The blocking calls are `read`, `readv`, `pread64`, `preadv`, `preadv2`, `write`, `writev`, `pwrite64`, `pwritev`, `pwritev2`, `open`, `openat`, `openat2`, `creat`, `ioctl`, `fcntl` (only `F_SETLKW` and `F_OFD_SETLKW`), `flock`, `futex` (only its waiting operations), `futex_waitv`, `poll`, `ppoll`, `select`, `pselect6`, `epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `pause`, `nanosleep`, `clock_nanosleep`, `wait4`, `waitid`, `connect`, `accept`, `accept4`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg`, `sendfile`, `splice`, `tee`, `vmsplice`, `copy_file_range`, `msgsnd`, `msgrcv`, `semop`, `semtimedop`, `mq_timedsend`, `mq_timedreceive`, `io_getevents`, `io_pgetevents`, `io_uring_enter` and `getrandom`. A signal sent to the caller is `kill` aimed at its own process (or 0, or its own process group), `rt_sigqueueinfo` aimed at its own process, and `tkill`, `tgkill` or `rt_tgsigqueueinfo` aimed at the calling thread. The stub's trap must learn the call from the stub's address alone (the result has replaced the number in `rax`; the arguments survive), so each site has one stub per call class (`CT_INLINE_CTX_CALLS` in `linux_preload_runtime.nim`), and `rt_sigreturn`, which never returns, is issued from a single `syscall` in the shim's text. The trap-signal virtualisation below is kept around the call rather than inside it: the kernel gets the program's own arguments, except that a mask that would block the trap signal for real is given as a copy without it (its address replaces the program's pointer in the argument register until the stub's trap restores it): the set of an `rt_sigprocmask` that blocks it, and the temporary mask of `rt_sigsuspend`, `ppoll`, `pselect6`, `epoll_pwait` and `epoll_pwait2` when it blocks it (`sigfillset` then `sigdelset` of the awaited signal), because the kernel runs a handler that interrupts such a wait with the temporary mask still in force, and a patched site in that handler would otherwise be fatal. Then the virtual bit, the trap bit of the returned old set, and a wait's temporary virtual mask are settled at the stub's trap. A call that may wait and hands the program nothing a death could lose (a read-only call or a signal call) is not counted in flight between the two traps, so a program that leaves the stub with `longjmp` from its signal handler leaks no count; any other listed call stays in flight and armed until its record, as in the handler. The accepted cost: a signal that arrives while an unlisted call is replayed in the handler still sees the handler's context. Test: `tests/linux/test_io_mon_shim_inline_context_calls.nim`. Of the stub calls, `sigaltstack` (a query included) has a reason of its own: replayed in the handler it would be undone by the handler's `rt_sigreturn`, which restores the alternate stack saved in the signal frame, and a change made while the handler runs on the alternate stack fails with `EPERM`; Go's runtime installs and removes each thread's signal stack with a raw `sigaltstack`, so in-handler replay left a cgo Go program's threads without one, and its first signal killed it ("non-Go code disabled sigaltstack"). A `clone` or `clone3` that names a child stack goes through the stub for the reason below. The kernel starts that child at the instruction after the system call, on the stack it names, so a call issued from inside the handler would start the child inside the handler with none of the handler's frames on its stack. A child that shares the caller's memory and stack (`vfork`, or a `clone`/`clone3` with `CLONE_VM` and no child stack, which is how Go's `syscall.forkExec` starts every subprocess) goes through the stub too: created inside the handler, it would run on the memory that holds the suspended parent's signal frame and handler frames, and its own calls and its next trap's signal frame would overwrite them, so the parent returned from the signal into the child's context (a cgo Go program that started a subprocess exited 0 without finishing). The handler therefore does that call's pre-call bookkeeping (in-flight count, armed loss, the fork child's thread-count sample) and returns from the signal to a resume stub of the trapped site, `syscall; int3`, in the shim's own text (`ct_inline_clone_stubs`, which the scanner never patches). The kernel restores the program's whole state on that return, including the FPU/SIMD state and the signal mask, and the stub issues the call with it. Both sides stop at the stub's `int3`, the child on its new stack with the program's registers: the parent records the call and, for a CLONE_VM process, writes the child's tree-ledger entry and the CLONE_VM-process loss before the clone returns to it, as the `syscall(2)` route does; a fork-like child reclaims the shim state it inherited, as a replayed fork's child does; a child that shares the parent's memory (a thread, a vfork child, a CLONE_VM process) touches nothing. Each then resumes after the site's `syscall`. Nothing in the registers names the site or the call at that second trap, and a child sharing memory cannot be handed per-call memory, so each site has one stub per call (`clone`, `clone3`, `vfork`) and class of child (fork-like, CLONE_VM process, vfork child, thread or vfork child with `CLONE_SETTLS`: the stub treats the last two alike, but the parent's record of the call differs, see the next bullet), plus one `sigaltstack` stub, and the stub's address is the whole message. A clone with neither a child stack nor `CLONE_VM` (the shape `fork` uses) is replayed in the handler like any other call: its child continues on a private copy of the handler's stack. Every child a trapped clone creates survives as it would unmonitored. A child that could not reach its stub's trap with the shim's handler installed, such as a `clone3` with `CLONE_CLEAR_SIGHAND` (which resets every handler before the child runs), is never sent through the stub: the call is issued on the program's own stack and registers with no second trap, the child continues unobserved by that path, and the parent records an event loss naming the call, so the capture is `mcIncomplete` rather than the child being killed. The 32-bit ARM trap path follows the same rule: a clone that names a child stack is not replayed inside the SIGILL handler. Tests: `tests/linux/test_io_mon_shim_inline_clone_child_stack.nim`, and `tests/linux/test_io_mon_shim_inline_shared_stack_child_and_sigaltstack.nim` for the shared-stack children and `sigaltstack` (C hosts and cgo Go programs that start subprocesses). `tests/linux/test_io_mon_shim_inline_context_calls.nim` runs the listed calls from an inline `syscall` site, monitored and unmonitored, and asserts the program observes the same result, handler frame and state in both: every listed call except a part of the blocking list, whose untested members (`write`, `pread64`, `preadv`, `preadv2`, `pwrite64`, `pwritev`, `pwritev2`, `epoll_pwait2`, `open`, `creat`, `openat2`, `ioctl`, `waitid`, `connect`, `accept4`, `sendmmsg`, `recvmmsg`, `sendfile`, `tee`, `vmsplice`, `copy_file_range`, `msgsnd`, `semtimedop`, `mq_timedsend`, `io_getevents`, `io_pgetevents`, `io_uring_enter` and `getrandom`) take the same table-driven route as the tested ones.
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
