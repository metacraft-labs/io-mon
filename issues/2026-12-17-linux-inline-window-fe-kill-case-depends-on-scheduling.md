# Linux: the "fe-kill" inline-window case passes only when its 5 ms kill lands after the exec is armed

|             |                                                                                                                         |
| ----------- | ----------------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                                    |
| Recorded    | 2026-12-17                                                                                                              |
| Observed in | io-mon `04934f1` (`agents`) plus the 2026-12-17 evidence-order fix, Linux x86_64, a loaded 24-core host (load about 60) |
| Area        | `tests/linux/test_io_mon_shim_inline_loss_windows.nim`, `t_armed_inline_loss_holds_in_widened_windows`, fe-kill         |

## Observed

During the 2026-12-17 stabilisation of `agents`, one run of
`t_armed_inline_loss_holds_in_widened_windows` failed in its "fe-kill" case
(long directory, set transport, attempt 0):

```
child killed by signal 9
open: false, read: false, unclassified loss: false, completeness: mcComplete
test_io_mon_shim_inline_loss_windows.nim(300, 22): Check failed: anyLoss
test_io_mon_shim_inline_loss_windows.nim(301, 39): Check failed: dep.completeness != mcComplete
```

The child was killed, but the capture held no event-loss and read complete.
Every other case of that run passed, and the same program passed on the next
two runs of the same tree and on the reruns made to review this record.

## Why

The case wants the SIGKILL to land in the window that
`-d:ioMonInlineWindowTest` widens to 20 ms: after the failed inline `execve`
has returned and before its epoch loss is armed (`usleep(20000)` under
`CT_INLINE_WINDOW_TEST` in `linux_preload_runtime.nim`). The exec-armed file
created before the call is what must cover that window.

The host orders the kill only by a sleep. `child` in `hostSource` starts a
`kill_soon` thread that sleeps 5 ms and then kills the process, and the main
thread makes the raw `execve` after `pthread_create` returns. On a loaded
host the main thread can be descheduled for more than 5 ms before its trap
reaches the exec arm, so the kill lands before the exec is armed or run.
Nothing was trapped then, nothing is lost, and a complete capture with no
loss is the correct result for that process. The test cannot tell this
schedule from the defect it guards against (a window the armed file fails to
cover), so it reports a false failure.

This is the same kind of race the "cd-exit" case had, recorded in
`2026-11-11-linux-inline-window-cd-exit-case-depends-on-scheduling.md` and
resolved there by ordering the kill with a join instead of a sleep.

## Expected

Not specified. The test's header says the process is "killed in the 20 ms
after the exec returns and before its epoch loss is armed"; it does not state
a tolerance for scheduling. Lengthening the 5 ms sleep would only move the
race (a kill after the 20 ms window lands once the epoch loss is armed), and
dropping the `anyLoss` / completeness checks would stop the case proving the
window is covered. A fix in the spirit of the cd-exit resolution would order
the kill after the exec has returned, for example by having the test-only
build signal that it has entered the window, or by holding the window open
long enough that the kill can wait for the exec's return.
