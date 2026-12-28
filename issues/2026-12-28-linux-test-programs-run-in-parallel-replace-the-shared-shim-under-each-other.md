# Test programs run in parallel replace the shared shim under each other

|             |                                                                                     |
| ----------- | ----------------------------------------------------------------------------------- |
| Status      | open                                                                                |
| Recorded    | 2026-12-28                                                                          |
| Severity    | low: a false test failure; the capture is graded incomplete, never wrongly complete |
| Observed in | io-mon `agents` `1248b9e7bfe0` and later, x86-64 Linux                              |
| Area        | the Linux tests that run `scripts/build_shim.sh` for the shared `build/lib`         |

## Observed

`tests/linux/test_io_mon_propagation.nim` failed once in a run of the whole
suite with several test programs at a time in one checkout, and passed alone.
Its capture carried one loss. Replacing `build/lib/librepro_monitor_shim.so`
while a monitored process tree runs gives the same loss.

## Why

Many test programs build the shim into the checkout's `build/lib` when they
start. The build publishes by an atomic rename, so the path then names another
file than the one the running processes have mapped. The shim checks that its
own file is still the one mapped, and reports a loss when it is not. That
check is right; the tests are what share the file.

## Expected

Each test program monitors with a shim no other program replaces, as those
using `tests/helpers/build_test_shim.nim` already do. Until then, run the
programs of one checkout one at a time, or give each parallel run a checkout
of its own.
