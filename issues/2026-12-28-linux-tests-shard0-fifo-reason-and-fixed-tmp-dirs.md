# Linux tests: shard0 FIFO case omits loss-reason check and three tests use fixed /tmp work directories

|             |                                                                                                         |
| ----------- | ------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                    |
| Recorded    | 2026-12-28                                                                                              |
| Observed in | io-mon `agents` `0bc2eb046223`                                                                          |
| Area        | `tests/posix/test_io_mon_merge_never_blocks_on_a_special_entry.nim`, `tests/linux/` test temp-dir setup |

## Observed

Two test-hygiene gaps remain after landing `0bc2eb046223`:

- The FIFO test case for the dependency set's `shard0` checks that the capture
  grades incomplete, without verifying that the recorded loss detail names the
  FIFO rather than an unrelated cause (such as an unlisted C runtime).
- Three Linux tests still use fixed `/tmp` work directories rather than unique
  temp directories under `TMPDIR`: `evidence_scope_older_shim`,
  `linux_participant_busy_depth`, and `inet_connect_attempt`. Fixed `/tmp`
  paths can collide across concurrent runs or fail when `/tmp` and `TMPDIR`
  differ.

## Expected

- Assert the specific FIFO loss reason (and zero unrelated runtime losses) in
  the `shard0` FIFO case, matching the other FIFO cases in
  `test_io_mon_merge_never_blocks_on_a_special_entry.nim`.
- Move `evidence_scope_older_shim`, `linux_participant_busy_depth`, and
  `inet_connect_attempt` to unique per-test temporary directories under
  `TMPDIR`.

## Evidence

- Observed during the test hardening pass and closing audit of `0bc2eb0462236b1818cc2fd30b495270212222c5`.

## Related

- `tests/posix/test_io_mon_merge_never_blocks_on_a_special_entry.nim`
