# On macOS, a child environment can narrow what the child's shim records

|             |                                                                                                                                                               |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                                                                          |
| Recorded    | 2026-12-12                                                                                                                                                    |
| Observed in | io-mon `0d6fe78`, by reading; the Linux half is fixed and tested in the same change                                                                           |
| Area        | `src/io_mon/shim/macos_interpose.nim` (shim init), `src/io_mon/hooks/macos_interpose_runtime.nim` (`repro_macos_env_with_preload`, the shim-image recogniser) |

## Observed

The macOS shim reads its capture settings (`REPRO_MONITOR_INTEREST`,
`REPRO_MONITOR_EVIDENCE` and the other route variables) from its own
environment at init. A monitored program writes its children's
environment, so it can run a child with `REPRO_MONITOR_INTEREST=proc` and
the child's shim then records no file reads. The capture stays
`mcComplete`. Measured on Linux at the same commit
(`bash -c "REPRO_MONITOR_INTEREST=proc cat <file>"`: `mcComplete`, no read
of the file); the macOS code takes the value the same way.

Related, also by reading: the shim recognises another io-mon shim image in
the process by two exported names (`repro_macos_shim_is_constructed` and
`repro_monitor_shim_flush`) and does not record that image's load as an
input. A library linked at start-up that defines both names is taken for a
shim.

## Expected

The child records what the launcher asked for. A child environment that
names the parent's own route (its fragment directory and session) but
changes a capture setting is given the route's values back, and the attempt
is an event loss. A new nested capture (its own session) is left alone.

## What the Linux shim does

`ct_linux_preload_env_with_preload` and
`ct_linux_preload_child_capture_route_status`
(`src/io_mon/hooks/linux_preload_runtime.nim`) compare the child's settings
with the route's values as the parent's shim read them at init
(`ct_linux_preload_snapshot_route_seeds`), restore them, and report code 7.
`tests/linux/test_io_mon_program_cannot_disable_recording.nim` ("a child
environment cannot narrow ...") is the test.

## Follow-up

Do the same in `repro_macos_env_with_preload`, with a macOS test that
mirrors the Linux one (a monitored program sets `REPRO_MONITOR_INTEREST=proc`
and `REPRO_MONITOR_EVIDENCE=reads-only` for a child that reads a marker and
probes a missing path: both recorded, and a loss naming the route). The
change could not be built or run on the host where the Linux half was made.
