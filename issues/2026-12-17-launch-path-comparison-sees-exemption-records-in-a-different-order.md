# The launch-path comparison sees exemption records in a different order

|             |                                                                                                                       |
| ----------- | --------------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                                  |
| Recorded    | 2026-12-17                                                                                                            |
| Observed in | a change on io-mon `agents` `87c44e8`, Linux x86-64 (once in about 17 runs; 0 of 8 at `87c44e8` itself on the same machine) |
| Area        | `tests/linux/test_io_mon_evidence_identical_across_launch_paths.nim`, `src/io_mon/shim/linux_preload.nim` (`reportImageExemptions`) |

## What happens

`t_evidence_is_identical_across_launch_paths_for_a_quiesced_run` renders
both edges record by record and compares them byte for byte after
normalisation. In one run the two edges held the same 24 records, but three
of them, the root's `adversarial-raw-syscall` capability gaps carrying
`exempt-image=` tokens for three listed images, came in a different order:

```
first difference (normalised): line 33:
A:   record[17] ... exempt-image=0:33:9773508:...
B:   record[17] ... exempt-image=0:33:9773514:...
```

Records 17 to 19 were the same three in each edge, permuted. Everything else
matched, and both edges graded `mcComplete` with no loss.

The shim reports each exemption in the order `noteExemption` recorded it
during its mapping scans (`nextExemptionToReport` in
`src/io_mon/hooks/linux_preload_runtime.nim` walks `exemptionsSeen` in
insertion order), so the order of these records follows the order in which
the scans met the images, which is not fixed between two runs.

## Expected

Two runs of the same action produce the same evidence whatever order the
shim met its listed images in. Either the shim reports its exemptions in a
stable order (for example sorted by device and inode), or the canonical merge
or the comparison treats the exemption records of one process as a set and
sorts them before rendering.
