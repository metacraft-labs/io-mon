# On Linux, a CLONE_CLEAR_SIGHAND child made outside the x86_64 inline trap path loses the shim's trap handler

|             |                                                                                                     |
| ----------- | --------------------------------------------------------------------------------------------------- |
| Status      | open: 32-bit ARM only, blocked (see the last section); x86-64 fixed in io-mon `a2eaddf`             |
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

Two routes were affected beyond the x86-64 inline path. The `syscall(2)` route
is now fixed on x86-64 (io-mon `a2eaddf`, recorded `d79eb2c`; see "the x86-64
half is fixed" section below); only **32-bit ARM** remains open and blocked.

- **`syscall(2)`:** `syscall(SYS_clone3, &args, size)`, which the shim
  interposes (`ct_linux_preload_syscall_replacement`), passed the
  program's block unchanged. **Fixed on x86-64** (`a2eaddf`/`d79eb2c`); the
  32-bit ARM front of this route is still open (below).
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

## 2026-12-13: the x86-64 half is fixed; the 32-bit ARM half is blocked

Fixed on x86-64 in io-mon `a2eaddf`: the shim's `syscall(2)` front (the
runtime's replacement and the shim's `syscall` interposer) issues every
`clone3` with `CLONE_CLEAR_SIGHAND` from a copy without the flag wherever
the trap handler is installed, and the child applies the flag on a stack
the copy's slot owns before it returns to the caller
(`docs/contributors/architecture.md`, the `syscall(2)` front bullet). Before
the fix, at io-mon `db76910`, `tests/linux/test_io_mon_linux_syscall_clone3_clear_sighand.nim`
measured every shape's child killed by SIGTRAP (`status=133`) where the bare
control exited 7; with the fix all seven cases pass.

32-bit ARM is not done, for two reasons. Both are outside what this host can
settle:

- **Nothing here can run an ARM `clone3`.** This host is x86-64 and may not
  use an ARM machine. The dev shell's `qemu-arm` (10.2.2) answers `clone3`
  with ENOSYS. Measured: a `syscall(435, ...)` probe built with the dev
  shell's armhf compiler printed `r=-1 errno=38` under it. So neither
  route's ARM child path can be executed, and a fix there could be compiled
  but never shown to work.
- **The trap path's copy depends on an open defect.** On ARM a trapped clone
  that names a child stack, or whose child shares the caller's memory, is
  still replayed inside the SIGILL handler
  (`issues/2026-11-14-linux-armhf-inline-clone-with-a-child-stack-crashes-the-child.md`),
  so there is no resume stub at which the child could apply the flag. The
  ARM `syscall(2)` front also has the open frame-pointer defect of
  `issues/2026-11-15-arm-clone-vm-child-returns-into-c-frames-of-the-syscall-route.md`
  above it.

What remains, for an ARM host that runs `clone3`:

- **The ARM front.** Give it the x86-64 front's
  `CT_SYSCALL_FRONT_CLONE3_CLEAR` child path: block every signal into the
  slot, switch to the slot's stack, call
  `ct_linux_syscall_front_clear_child`, then restore and return.
- **The slot table.** Build the clone3 copy table and
  `ct_linux_syscall_front_clear_begin`/`_end` for `__arm__` too. They are
  x86-64 only today.
- **The fork-shaped trapped call.** Replay it in the SIGILL handler from the
  copy, and call `ct_trapsig_clear_sighand` in the child before the handler
  returns.
- **The stub-routed cases.** Fold the `CLONE3_CLEAR` stub class into the
  ARM stub design of the 2026-11-14 issue.
- **The tests.** Run `tests/linux/test_io_mon_linux_syscall_clone3_clear_sighand.nim`
  with an ARM fixture.

The x86-64 fix leaves two things that cannot be shown in a test today:

- **The interposer's half of the route has no test.** It runs only when the
  trap handler is installed but the runtime's `syscall(2)` patch is not,
  for example after a failed patch, and no knob produces that state. It
  shares `ct_linux_syscall_front_clear_begin`, `_end` and `_child` with the
  replacement, which the test exercises.
- **A child with `CLONE_VM | CLONE_SETTLS` runs the flag's reset on the
  program's thread pointer.** The trapped route's same child does too.
