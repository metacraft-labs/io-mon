# Scratch that a late writer leaves behind outlives a long-lived host

|             |                                                                                         |
| ----------- | --------------------------------------------------------------------------------------- |
| Status      | open                                                                                    |
| Recorded    | 2026-12-25                                                                              |
| Observed in | io-mon `agents` `f23b192`, by reading; not measured                                     |
| Area        | `fs_snoop.removeLocalTempDir`, `releaseMonitor`, `io_mon/scratch_reclaim`, `writer.nim` |

## Observed

A capture whose tree outlives its root can keep writing into the run's
fragment directory after the host has released the capture. Each new
monitored process writes its tree-ledger entry there. `removeLocalTempDir`
retries for a short window. Then it warns, returns false and leaves the
directory behind. It no longer raises.

Two paths keep such a directory longer than the host that created it
should:

- **The creator never exits.** The scratch reclaimer
  (`reclaimStaleScratchDirs`) deletes a directory only when the pid in its
  name is gone, and it skips its own process. An embedding host that runs
  many captures and never exits, such as a daemon, never reclaims what its
  own releases left. Meanwhile any late writer keeps adding files there.
- **A late producer recreates the directory.** The fragment writer
  (`writer.nim`, `createDir(fragmentDir)` before it appends a record)
  creates the directory again when a producer writes after a removal that
  succeeded. The directory then exists with no capture that owns it, and
  only the reclaimer can remove it.

Both leaks predate the change that made the removal warn instead of raise.

A third gap is in the grade, not the scratch. Files that keep appearing in
the fragment directory after the release mean that some process of the tree
was still alive and monitored. When the capture was graded complete, that
grade missed it. `releaseMonitor` now says so on stderr
(`io-mon: MONITOR DEFECT: files kept appearing …`). But it runs after the
depfile is written and the `MonitorResult` is returned, so the grade a
consumer already holds stays complete. Nothing a consumer reads changes.

## Expected

- A host that stays alive deletes the scratch its own earlier releases left.
  For example, it keeps the paths it could not delete and retries them on
  its next `startMonitor` and at exit, with the same retry rules.
- A producer writing after its capture was released does not recreate the
  fragment directory. It finds the directory gone, and that write is a loss
  nothing reads, since the capture was already graded.
- A tree that is demonstrably still writing at release does not leave a
  complete grade behind it. For example, the host checks the directory for
  entries the evidence did not account for before it grades the capture.
  Or the descendant guard counts a ledger entry created during its wait as
  a live descendant. Either way, the defect line becomes a fallback that
  should not fire.
