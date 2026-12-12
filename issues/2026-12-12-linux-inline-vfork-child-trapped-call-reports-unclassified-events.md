# On x86_64 Linux, a vfork child that issues a trapped inline call before its exec leaves the capture incomplete

|             |                                                                                               |
| ----------- | --------------------------------------------------------------------------------------------- |
| Status | in-progress (nixos-ci-bare-001:fix-linux-inline-vfork-child-trapped-call-re)                                                                                          |
| Recorded    | 2026-12-12                                                                                    |
| Observed in | io-mon `d6dc37f` plus the CLONE_CLEAR_SIGHAND inline clone3 fix; x86_64 Linux 6.18            |
| Area        | `src/io_mon/hooks/linux_preload_runtime.nim` (inline-syscall trap handler, armed inline loss) |

## Observed

A program issues an inline `clone3(CLONE_VM | CLONE_VFORK)` with a child
stack and `SIGCHLD` through one patched `syscall` site. The child calls a
second patched `syscall` site of the program's own (`getpid`), then execs
the program again, which exits 7. The parent waits for it.

Under `io-mon run` the child survives, the call is recorded (an
`mrProcessSpawn` with `route=inline vfork=1` naming the child's pid) and
the exec'd image records its process-start. The depfile also carries two
event losses, and the capture is `mcIncomplete`:

```
inline raw syscall events unclassified at image end (armed repro-monitor-<p>-1-armed-inline-loss.iomon-frag)
inline raw syscall events unclassified at image end (armed repro-monitor-<child>-2-armed-inline-loss.iomon-frag)
```

The flag set does not matter: the same two losses appear with and without
`CLONE_CLEAR_SIGHAND`. Without the child's second trapped call there is
no loss. Reproduced with the fixture of
`tests/linux/test_io_mon_shim_inline_clone_child_stack.nim` (its
`clear-vfork` case, and the same call with `CLONE_CLEAR_SIGHAND` removed).
That case accepts these losses and no others. It names this file.

A CLONE_VM process (no `CLONE_VFORK`) whose child uses a patched site
shows the same `unclassified at image end` loss beside the CLONE_VM-process
loss. That capture is incomplete anyway, and the `clear-vm` case accepts
it.

## Expected

A vfork child runs only until its exec or `_exit`, and its trapped call
is a call like any other. glibc's `posix_spawn` child issues several such
calls before its exec, and a program that carries its own copy of that
code issues them from patched sites. The capture of such a run should be
`mcComplete` when nothing was lost, as it is when the child issues no
trapped call. If a vfork child's trapped events cannot be classified
before its exec, the loss should say so, not report a loss for the
parent's armed file as well.
