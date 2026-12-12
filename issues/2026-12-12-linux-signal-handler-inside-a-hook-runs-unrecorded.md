# On Linux, a signal handler that runs inside a shim hook is not recorded

|             |                                                                                                                                                     |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | open — partly mitigated (a jump or fork that leaves a hook is reported as a loss on x86-64 and 32-bit ARM, a fork on every CPU)                     |
| Recorded    | 2026-12-12                                                                                                                                          |
| Observed in | io-mon `16ecc74`, Linux x86_64; `tests/linux/test_io_mon_program_leaves_a_hook.nim`                                                                 |
| Area        | `src/io_mon/hooks/linux_preload_runtime.nim` (`CT_CALL_HOOK`, `CT_BYPASS`), `src/io_mon/shim/linux_preload.nim` (`withShimMuted`, `bypassEvidence`) |

## Observed

While a hook of the Linux shim runs, the thread's hook depth
(`stackable_linux_preload_enter_hook`) is above zero, and inside the shim's
own muted regions (`withShimMuted`) so is its mute depth. Every interposed
call the thread makes in that state is forwarded to libc unrecorded, and no
loss is reported: that is how the shim keeps its own file accesses out of
the capture.

Program code can run in that state. The read hook makes the real `read`
inside the hook, so a signal handler that interrupts a blocking read runs at
depth one. So does a handler that interrupts any other hook body, and a
fault handler (SIGSEGV, SIGBUS) for a fault taken inside the shim. Measured
at io-mon `16ecc74` with the program in
`tests/linux/test_io_mon_program_leaves_a_hook.nim` (SIGALRM during a read
of an empty pipe):

1. A handler that reads a file and returns: the read is not recorded, and
   the capture is `mcComplete`.
2. A handler that `siglongjmp`s out (the classic `alarm` timeout): the hook
   never unwinds, the thread keeps depth one for good, every later call it
   makes goes unrecorded, and the capture is `mcComplete`.
3. A handler that forks: the child starts at depth one and records nothing
   until it execs.

## Expected

Never a complete capture without the handler's reads: either they are
recorded, or the capture is `mcIncomplete` with a loss naming the cause.

## What is done

Cases 2 and 3 are reported as event-loss
(`ct_linux_note_jump`, `ct_linux_note_fork_child`, detail "program code left
a hook of the shim without returning"). The depth is left raised: the
abandoned hook may hold one of the shim's locks, and recording on would then
wait on that lock for ever. The longjmp family is interposed only where
`linux_trap_signal.c` is built (x86-64 and 32-bit ARM), so on AArch64
case 2 is still silent.

## What is open

- **Case 1**, a handler that returns. The shim cannot tell the program's
  call from its own nested call at a raised depth. Blocking asynchronous
  signals for the length of a hook, as the macOS shim does
  (`holdAsyncSignals`), does not carry over as it stands: the Linux hooks
  make the real call inside the hook, and a blocked SIGALRM during a
  blocking `read` would defer the program's own timeout. The fix needs the
  forwarded call made at depth zero, and the signals held only around the
  shim's own work before and after it.
- **Recording after a jump.** Lowering the depth again needs to know that
  the abandoned hook held no shim lock (the macOS shim counts its held
  locks, `shimLockDepth`); the Linux shim does not track that.
- **AArch64** has no longjmp interposer, so case 2 is not reported there.
- **Fault signals** cannot be blocked; a handler that runs for a fault taken
  inside the shim is covered only by the jump and fork reports above.

`tests/linux/test_io_mon_program_leaves_a_hook.nim` keeps case 1 (and case
2 on AArch64) as expected failures, which fail the suite once fixed.

## Related

- docs/contributors/architecture.md, Linux, "The program cannot turn
  recording off".
- The macOS shim's handling: `holdAsyncSignals`, `repro_hook_abandoning_exit`
  in `src/io_mon/shim/macos_interpose.nim`.
