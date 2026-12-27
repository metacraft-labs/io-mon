# 32-bit ARM raw file I/O residuals (fstatfs, >=2 GiB images, SYS_memfd_create fallback, test coverage)

|             |                                                                                                                                                                           |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                                                                                      |
| Recorded    | 2026-12-28                                                                                                                                                                |
| Observed in | io-mon `agents` `0bc2eb046223` (review & exit-interview follow-ups; not yet tested on a real 32-bit ARM kernel)                                                           |
| Area        | `src/io_mon/hooks/linux_raw_file_io.h`, `src/io_mon/exec_image_injectability.nim`, `src/io_mon/hooks/linux_reaper.c`, `tests/linux/test_io_mon_linux_arm_raw_file_io.nim` |

## Observed

Follow-up gaps identified while landing the 32-bit ARM raw `fstat64`/`pread64`
and `O_LARGEFILE`/`O_DIRECTORY` fix (`0bc2eb046223`):

- On 32-bit targets, raw `fstatfs` fails on filesystems larger than 16 TiB, and
  mapped images of 2 GiB or more cannot be opened through the current path.
  Both grade the capture incomplete rather than hiding reads, but large-volume
  or large-image 32-bit runs cannot finish complete.
- The fallback `SYS_memfd_create` constant `319` is x86-64's syscall number;
  32-bit ARM's is `385`. This fallback is reached only when the C library
  headers do not define `SYS_memfd_create`.
- On 32-bit targets, a nested launcher still cannot open a root program of
  2 GiB or more; it should fail to start rather than run unobserved.
- `test_io_mon_linux_arm_raw_file_io.nim` runs under `qemu-arm` and does not
  yet directly exercise the `O_DIRECTORY` or `O_LARGEFILE` branches or run on a
  real 32-bit ARM kernel.

## Expected

- Use 64-bit-safe `fstatfs64` / `O_LARGEFILE` handling for 32-bit mapped images
  and nested launcher root-program checks so captures on large filesystems or
  large binaries behave consistently and fail closed on nested launches.
- Define architecture-appropriate `SYS_memfd_create` fallback constants (`385`
  on 32-bit ARM).
- Add targeted tests for the `O_DIRECTORY` and `O_LARGEFILE` paths and run
  32-bit ARM verification on real ARM hardware when available.

## Evidence

- Landed baseline: `0bc2eb0462236b1818cc2fd30b495270212222c5` (`fix(shim): read files correctly by raw system call on 32-bit ARM`).
- Identified during the closing audit of `arch:iomon-arm32-syscalls`.

## Related

- `tests/linux/test_io_mon_linux_arm_raw_file_io.nim`
