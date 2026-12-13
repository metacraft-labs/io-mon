# On Linux, a library's raw syscall sites grade the capture incomplete even when no initializer can reach them

|             |                                                                                                                         |
| ----------- | ----------------------------------------------------------------------------------------------------------------------- |
| Status | in-progress (nixos-ci-bare-001:fix-linux-library-raw-sites-loss-ignores-whe) — the over-approximation is accepted as fail-closed (a cache miss, never a false hit); this issue is the narrowing |
| Observed in | io-mon with the library-initializer change; Linux x86_64                                                                |
| Recorded    | 2026-12-12                                                                                                              |
| Area        | `src/io_mon/shim/linux_preload.nim` (`reportLibrarySitesPatchedLate`), `linux_preload_runtime.nim`                      |

## Observed

The scan that patches a shared object's raw `syscall` instructions runs after
the loader has run that object's initializers: at shim start-up for a
`DT_NEEDED` library, after the `dlopen` for a loaded one. Since the
library-initializer change, a scan that patches such a site reports an event
loss, so the capture is `mcIncomplete` (docs/contributors/architecture.md,
Linux, "Library initializers").

That is right when an initializer runs those sites. A Go `c-shared` library
starts its runtime from a constructor, for example. It also fires when nothing
could have run them. In
`tests/linux/test_io_mon_linux_stdio_ipc.nim`, "startup shared library inline
syscall openat/read captures dependency", the library's only initializer is the
toolchain's `frame_dummy`, only `main` calls the raw read, and the read is
captured, yet the capture is graded incomplete.

## Expected

Graded incomplete only when an initializer that ran before the scan could have
reached a site: a library with an initializer the toolchain did not supply.

## Fix direction

For each non-system object whose initializers ran in the window (the start-up
closure, or the objects a `dlopen` added), read `DT_INIT` and `DT_INIT_ARRAY`
from its mapped dynamic section and name each entry from the
file's `.symtab`. Every entry is then either the toolchain's (`_init`,
`frame_dummy`) or one that may reach a site. When no symbol table can be read,
count the entry as one that may. Report the loss when any object in the window
has such an entry, whether or not that object has sites itself: one library's
constructor can call another library's raw syscall. Images under the system
prefixes keep their exemption from patching.
