## test_io_mon_capture_budget — a capture stops writing at its byte budget,
## says so in a named loss, and is graded incomplete.
##
## WHY. A single test action on macOS wrote 18 GB of fragments and filled the
## host's disk. The per-fragment cap bounded each file, but nothing bounded the
## run: that action had 47,752 fragments. The operator decided (2026-12-07) on
## a per-run byte budget covering everything a capture writes, 8 GiB by
## default, past which writes stop and the edge is never cached
## (src/io_mon/capture_budget.nim). A budget hit is presumed to be a
## monitor defect, so the loss names the bytes for the report.
##
## WHAT IS PINNED (the fragment-file transport):
## * under the budget nothing changes: every record kept, graded complete;
## * crossing it: later records are dropped, one loss record with detail
##   `capture-budget-exceeded …` is written, the merge grades the run
##   incomplete, and the host reads `exceeded` and the bytes used;
## * a producer that starts after the budget was exceeded writes no records;
## * with no budget page there is no budget (the behaviour before).
##
## No mocks: the real writer, real files and the real merge. The test process
## plays both the host (creates and reads the page) and the producers.

import foreign_preload_isolation

import std/[os, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer
import io_mon/capture_budget

proc bigWrite(seq, osPid, threadId: uint64; i: int): MonitorRecord =
  # About 1 KiB per record, so the budget is crossed after a known count.
  MonitorRecord(kind: mrFileWrite, observationKind: moFileWrite, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 1,
    probeResult: prUnknown, path: "/work/out/" & $i & "-" & repeat('x', 1000))

proc budgetLosses(dir: string): int =
  for kind, p in walkDir(dir):
    if kind == pcFile and p.endsWith(".iomon-frag"):
      for r in readFragmentRecords(p):
        if r.kind == mrEventLoss and r.detail.startsWith(CaptureBudgetLossDetail):
          inc result

proc writesIn(dir: string): int =
  for kind, p in walkDir(dir):
    if kind == pcFile and p.endsWith(".iomon-frag"):
      for r in readFragmentRecords(p):
        if r.kind == mrFileWrite: inc result

template withRun(name: string; body: untyped) =
  closeFragmentSlot()
  closeCaptureBudget()
  let dir {.inject.} = createTempDir(name, "")
  try:
    body
  finally:
    closeFragmentSlot()
    closeCaptureBudget()
    removeCaptureBudget(dir)
    try: removeDir(dir)
    except CatchableError: discard

suite "io-mon capture budget":

  test "under the budget every record is kept and the run is complete":
    withRun("io_mon_budget_under_"):
      require createCaptureBudget(dir, 1024 * 1024)
      for i in 1 .. 100:
        appendFragmentRecord(dir, bigWrite(uint64(i), 6100, 1, i))
      flushFragmentBatch()
      closeFragmentSlot()
      let usage = captureBudgetUsage(dir)
      check usage.present
      check not usage.exceeded
      check usage.used > 0
      check writesIn(dir) == 100
      check budgetLosses(dir) == 0
      check mergeFragments(dir, dir / "m.iomon").completeness == mcComplete

  test "crossing the budget stops writing, names the loss, and grades incomplete":
    withRun("io_mon_budget_over_"):
      const Budget = 64 * 1024
      require createCaptureBudget(dir, Budget)
      for i in 1 .. 500:
        appendFragmentRecord(dir, bigWrite(uint64(i), 6200, 1, i))
      flushFragmentBatch()
      closeFragmentSlot()
      let usage = captureBudgetUsage(dir)
      checkpoint("used=" & $usage.used & " writes kept=" & $writesIn(dir))
      check usage.exceeded
      check usage.used >= Budget
      # Roughly the budget's worth (one batch may straddle it), far from 500.
      check writesIn(dir) < 200
      check budgetLosses(dir) == 1
      check mergeFragments(dir, dir / "m.iomon").completeness == mcIncomplete

  test "a producer that starts after the budget was exceeded writes nothing":
    withRun("io_mon_budget_late_"):
      require createCaptureBudget(dir, 32 * 1024)
      for i in 1 .. 300:
        appendFragmentRecord(dir, bigWrite(uint64(i), 6300, 1, i))
      flushFragmentBatch()
      closeFragmentSlot()
      let before = writesIn(dir)
      for i in 1 .. 50:
        appendFragmentRecord(dir, bigWrite(uint64(i), 6301, 2, i))
      flushFragmentBatch()
      closeFragmentSlot()
      check writesIn(dir) == before
      check mergeFragments(dir, dir / "m.iomon").completeness == mcIncomplete

  test "with no budget page there is no budget":
    withRun("io_mon_budget_none_"):
      for i in 1 .. 500:
        appendFragmentRecord(dir, bigWrite(uint64(i), 6400, 1, i))
      flushFragmentBatch()
      closeFragmentSlot()
      check not captureBudgetUsage(dir).present
      check writesIn(dir) == 500
      check budgetLosses(dir) == 0
