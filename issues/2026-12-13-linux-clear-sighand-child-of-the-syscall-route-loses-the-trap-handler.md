# On Linux, a CLONE_CLEAR_SIGHAND child made outside the x86_64 inline trap path loses the shim's trap handler

|             |                                                                                                     |
| ----------- | --------------------------------------------------------------------------------------------------- |
| Status | in-progress (nixos-ci-bare-001:fix-linux-clear-sighand-child-of-the-syscall)                                                                                                |
| Recorded    | 2026-12-13                                                                                          |
| Observed in | io-mon `c941be53`, by reading (not run)                                                             |
| Area        | `src/io_mon/hooks/linux_preload_runtime.nim` (the `syscall(2)` replacement, the `__arm__` trap arm) |

## Background

`c941be53` fixed a `clone3` with `CLONE_CLEAR_SIGHAND` issued from a
program's own `syscall` instruction on x86_64. Given to the kernel as it
is, the flag resets every handler of the child, including the shim's
handler of the trap signal. That child then died at its first trapped
`syscall` site. The fix issues the call without the flag and the child
applies the flag itself, keeping the shim's handler
(`docs/contributors/architecture.md`, "A trapped call runs as it would
unmonitored").

## Observed

Two other routes still give the kernel the flag as it is.

- **`syscall(2)`:** `syscall(SYS_clone3, &args, size)`, which the shim
  interposes (`ct_linux_preload_syscall_replacement`), passes the
  program's block unchanged.
- **32-bit ARM:** the trap path (SIGILL) has no copy of the fix. The
  defect that copy depends on, an inline clone that names a child stack,
  is still open there
  (`issues/2026-11-14-linux-armhf-inline-clone-with-a-child-stack-crashes-the-child.md`).

On either route the child starts with SIG_DFL as the trap signal's real
action. A program's own `syscall` site that the shim has patched then
kills the child the first time it reaches one; unmonitored, the same
child runs on. glibc's own `posix_spawn` child runs only libc code,
which the scanner does not patch, so it is not affected. A program that
issues the call through `syscall(2)` and then runs its own code in the
child is.

## Expected

A monitored program runs as it does unmonitored. Every child made with
`CLONE_CLEAR_SIGHAND` keeps the shim's handler of the trap signal, and
sees the flag's effect through the virtual disposition, whichever route
made it.

## Note

On the x86_64 inline path, a signal that reaches the child between its
`syscall` and its stub's trap (one instruction) still finds the parent's
actions. With the flag the kernel would already have reset them.
Blocking signals across the call would close that window, but it would
also hold a fatal signal aimed at a vfork parent until its child execs.
