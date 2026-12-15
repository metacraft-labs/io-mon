# tree_guard_settle case 3 expects a second guard round that heavy load can deny

|             |                                                                                                  |
| ----------- | ------------------------------------------------------------------------------------------------ |
| Status      | resolved — the ceiling is 2 s and a second round is required only when one fits (see Resolution) |
| Recorded    | 2026-12-14                                                                                       |
| Observed in | io-mon `e068bda` (a merge onto `4b71e2f`), run in a parallel pool                                |
| Area        | `tests/linux/test_io_mon_linux_tree_guard_settle.nim` (case 3)                                   |

## What happens

Case 3, "a ledger that keeps growing ends at the ceiling, naming it", sets
the descendant grace ceiling to 300 ms and asserts that the guard ran at
least two rounds (`hookCalls >= 2`). Run in a parallel pool on a host with a
load average near 150, the guard ran one round: `hookCalls was 1`.

Every other check of the case passed in that run. The capture graded itself
incomplete and recorded exactly one not-settled loss naming `ceiling-ms=300`,
with a grace of at least 300 ms, after at least 300 ms. So the capture failed
closed as intended; only the test's own expectation of a second round missed,
because under that load the ceiling expired after the first round.

Run alone (load near 75 to 95), the file passes 4 of 4, both at `4b71e2f`
and at `e068bda`.

## Expected

The case passes regardless of host load. For example, give this test a
ceiling long enough for two rounds under load, or assert the second round
only when the elapsed time allowed one.

## Resolution

Case 3 now sets the ceiling to 2 s, so a second round fits even when one
round takes several hundred milliseconds. The second round is still
required, except when the first round itself ran into the ceiling: the guard
starts after the capture does and checks the ceiling just after the hook, so
with one round the hook must have run within 500 ms of the capture's start
plus the ceiling, and the case checks that instead. A guard that ended its
window before the ceiling still fails both the elapsed-time and the
`grace-ms=` checks, and one that ended after a single early round fails the
new check.
