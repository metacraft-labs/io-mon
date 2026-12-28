# Linux: raw reads in an executable's `.preinit_array` are recorded, or a loss

|          |                                                                                                 |
| -------- | ----------------------------------------------------------------------------------------------- |
| Status   | fixed                                                                                           |
| Recorded | 2026-12-28                                                                                      |
| Area     | `src/io_mon/hooks/linux_library_initializers.nim`, `src/io_mon/hooks/linux_preload_runtime.nim` |

## Expected

An executable can name functions in `DT_PREINIT_ARRAY`. The loader runs them
before the initializers of every library, except one it initialises first
(https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.dynamic.html#init_fini).
`docs/contributors/architecture.md` ("Library initializers") requires that code
of the program that could reach an unpatched raw system call before the
start-up scan makes the capture incomplete.

## Resolution

- When the shim is initialised first, a file read made there with the
  program's own `syscall` instructions is recorded.
- When it is not (another object took the place, the shim waited for other
  libraries, or it was linked without `-z initfirst`), an executable whose
  `DT_PREINIT_ARRAY` is not empty is weighed like one with an IFUNC resolver:
  its own raw sites are an event loss, and the capture is incomplete.

Test: `tests/linux/test_io_mon_first_initializer.nim`, "a read in the
executable's .preinit_array is recorded, or a loss".
