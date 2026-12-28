# A ThreadSanitizer program built with GCC dies of SIGTRAP under the Linux shim

|             |                                                                                        |
| ----------- | -------------------------------------------------------------------------------------- |
| Status      | open                                                                                   |
| Recorded    | 2026-12-28                                                                             |
| Severity    | medium: the monitored program does not run; its capture is incomplete and says so      |
| Observed in | io-mon `agents` `1248b9e7bfe0`, x86-64 Linux, `gcc -fsanitize=thread` (shared libtsan) |
| Area        | `src/io_mon/shim/linux_preload.nim`, `src/io_mon/hooks/linux_preload_runtime.nim`      |

## Observed

A program that reads a file and starts one thread, built with
`gcc -fsanitize=thread`, runs normally by itself. Under `io-mon run` it exits
133 without output, and the capture records
`monitored process <pid> died by SIGTRAP`.

The same program built with `clang -fsanitize=thread`, which links the
sanitizer's run-time into the executable, runs under the monitor
(`tests/linux/test_io_mon_first_initializer.nim`). GCC's is a shared library,
`libtsan.so`, with raw `syscall` sites of its own.

The Clang case is not checked on every glibc: it skips where `clang` is not on
`PATH`, as it did in the runs on glibc 2.34 and 2.44 at `99c61715`.

## Expected

The program runs as it does unmonitored. If the sanitizer cannot be monitored,
the capture is incomplete with a loss that names it.

## Not known

Which call traps, and why the shim's handler does not take it. One possibility
to check first: libtsan interposes `sigaction` and `signal`, and may keep the
shim's SIGTRAP handler from being installed in the kernel.
