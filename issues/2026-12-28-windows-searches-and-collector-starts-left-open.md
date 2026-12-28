# On Windows, some directory searches and one collector start are not covered by the pattern-scoped search and `vctip.exe` handling

|             |                                                                                                                   |
| ----------- | ----------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                              |
| Recorded    | 2026-12-28                                                                                                        |
| Observed in | review of the change that added `src/io_mon/windows_search_pattern.nim`; read in the code, not reproduced         |
| Area        | `src/io_mon/shim/windows_interpose.nim` (`emitFindFirstRecord`, `snoopCreateProcessA`, `telemetryCollectorChild`) |

`FindFirstFileW` and `FindFirstFileExW` searches with a wildcard are recorded
pattern-scoped, and a `vctip.exe` that `link.exe` starts is not injected. The
review of that change left these cases open.

## 1. ANSI searches have no hook

The shim has no hook for `FindFirstFileA`, `FindFirstFileExA`,
`FindFirstStreamW` or `FindFirstFileNameW`. If the ANSI functions reach the
file system without passing the hooked wide ones, their searches leave no
record and the capture says nothing about it.

Next step: a probe that searches through `FindFirstFileA` under the monitor.
If no `directory-enumerate` names the directory, hook the ANSI functions or
report the gap in the capture's completeness.

## 2. A search without a wildcard is recorded as spelled

`FindFirstFileW("foo.nim")` and `FindFirstFileW("M:foo.nim")` are lookups of
one name. Their record keeps the caller's spelling, while a wildcard search
with the same directory part is resolved against the current directories
(`searchedDirectory`).

Next step: resolve the lookup's path the same way, with a test from a changed
current directory.

## 3. The collector exemption covers `CreateProcessW` started by `link.exe`

`snoopCreateProcessA` injects a `vctip.exe` child like any other. A
`link.exe` that used it would still wait for the whole injection deadline. If
`cl.exe` starts the collector as well, that start is injected too, because the
exemption asks for a parent named `link.exe`.

Next step: record which process starts `vctip.exe`, and through which call, on
a host with MSVC; extend the exemption only to what is seen there.
