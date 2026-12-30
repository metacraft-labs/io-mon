## The writer's report of a record it could not write, and how the merge
## grades it: one loss, scoped to the run that dropped the record.
##
## WHY. `appendFragmentRecord` raises when it cannot write, and every shim
## swallows the error, because a monitor must not break the program. So the
## writer itself leaves the loss: a count in the run's budget page
## (`io_mon/capture_budget`), or, in a Linux process that has no page, an empty
## marker file.
##
## No mocks: the real writer, merge and files. A directory at the fragment's
## name makes the fragment impossible to open on every OS.
import foreign_preload_isolation

import std/[os, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer
import io_mon/capture_budget

proc openRecord(pid: uint64; run = ""): MonitorRecord =
  MonitorRecord(kind: mrFileOpen, observationKind: moFileRead, seq: 1,
    osPid: pid, parentOsPid: 1, threadId: pid, result: 3,
    probeResult: prUnknown, path: "/work/input",
    detail: if run.len > 0: "run=" & run else: "")

proc drops(dep: MonitorDepFile): int =
  for r in dep.records:
    if r.kind == mrEventLoss and r.detail.startsWith(DroppedRecordLossDetail):
      inc result

template withRun(body: untyped) =
  closeFragmentSlot()
  closeCaptureBudget()
  let dir {.inject.} = createTempDir("io_mon_dropped_", "")
  try:
    require createCaptureBudget(dir, 0)
    body
  finally:
    setDroppedRecordRunId("")
    closeFragmentSlot()
    closeCaptureBudget()
    removeCaptureBudget(dir)
    removeDir(dir)

template withoutBudgetPage(body: untyped) =
  ## Only the marker file is left to report with.
  withRun:
    removeFile(captureBudgetPagePath(dir))
    body

proc blockFragment(dir: string; pid: uint64) =
  createDir(fragmentPath(dir, pid, pid))

suite "a dropped record is a loss":
  test "a run that drops nothing reports nothing":
    withRun:
      appendFragmentRecord(dir, openRecord(7100))
      closeFragmentSlot()
      let dep = mergeFragments(dir, dir / "m.iomon")
      check dep.drops == 0
      check dep.completeness == mcComplete

  test "a fragment that cannot be opened still raises, and leaves the loss":
    withRun:
      blockFragment(dir, 7101)
      expect CatchableError:
        appendFragmentRecord(dir, openRecord(7101))
      # Without the obstacle, which is graded as a loss of its own.
      removeDir(fragmentPath(dir, 7101, 7101))
      let dep = mergeFragments(dir, dir / "m.iomon")
      check dep.drops == 1
      check dep.completeness == mcIncomplete

  test "repeated drops of one process stay one loss":
    withRun:
      blockFragment(dir, 7102)
      for _ in 1 .. 5:
        expect CatchableError:
          appendFragmentRecord(dir, openRecord(7102))
      removeDir(fragmentPath(dir, 7102, 7102))
      check mergeFragments(dir, dir / "m.iomon").drops == 1

  test "a counted drop is a loss":
    withRun:
      mapCaptureBudget(-1'i32, dir)
      check captureBudgetUsage(dir).dropped == 0
      check noteDroppedRecordInBudget()
      check captureBudgetUsage(dir).dropped == 1
      let dep = mergeFragments(dir, dir / "m.iomon")
      check dep.drops == 1
      check dep.completeness == mcIncomplete

  test "without a budget page the count reports that it could not be kept":
    withoutBudgetPage:
      mapCaptureBudget(-1'i32, dir)
      check not noteDroppedRecordInBudget()

  test "the page stays mapped however often its directory is mapped again":
    withRun:
      mapCaptureBudget(-1'i32, dir)
      check noteDroppedRecordInBudget()
      mapCaptureBudget(-1'i32, dir)
      check noteDroppedRecordInBudget()
      check captureBudgetUsage(dir).dropped == 2

  test "a page marked exceeded is a loss even with no producer's record":
    # The producer that crossed the budget may die before its own loss
    # record is written; the page still says so.
    withRun:
      mapCaptureBudget(-1'i32, dir)
      var used, budget: int64
      check chargeCaptureBudget(int(DefaultCaptureBudgetBytes), used, budget)
      let dep = mergeFragments(dir, dir / "m.iomon")
      var named = 0
      for r in dep.records:
        if r.kind == mrEventLoss and r.detail.startsWith(CaptureBudgetLossDetail):
          inc named
      check named == 1
      check dep.completeness == mcIncomplete

  test "a page the host made that is gone at the merge is a loss":
    withRun:
      check mergeFragments(dir, dir / "kept.iomon",
        budgetPageExpected = true).completeness == mcComplete
      removeFile(captureBudgetPagePath(dir))
      let dep = mergeFragments(dir, dir / "gone.iomon",
        budgetPageExpected = true)
      check dep.completeness == mcIncomplete
      # Without the host's word there is no page to miss.
      check mergeFragments(dir, dir / "none.iomon").completeness == mcComplete

  test "a second directory's page is counted in, the first keeps its count":
    withRun:
      let other = createTempDir("io_mon_dropped_other_", "")
      try:
        check createCaptureBudget(other, 0)
        mapCaptureBudget(-1'i32, dir)
        check noteDroppedRecordInMappedBudget(dir)
        mapCaptureBudget(-1'i32, other)
        check not noteDroppedRecordInMappedBudget(dir)
        check noteDroppedRecordInMappedBudget(other)
        check captureBudgetUsage(dir).dropped == 1
        check captureBudgetUsage(other).dropped == 1
      finally:
        closeCaptureBudget()
        removeCaptureBudget(other)
        removeDir(other)

  when defined(linux):
    test "without a budget page repeated drops leave one marker file":
      withoutBudgetPage:
        blockFragment(dir, 7105)
        for _ in 1 .. 3:
          expect CatchableError:
            appendFragmentRecord(dir, openRecord(7105))
        removeDir(fragmentPath(dir, 7105, 7105))
        let dep = mergeFragments(dir, dir / "m.iomon")
        check dep.drops == 1
        check dep.completeness == mcIncomplete

    test "a reused directory: an earlier run's marker is ignored, this run's counts":
      withoutBudgetPage:
        setDroppedRecordRunId("run-one")
        blockFragment(dir, 7103)
        expect CatchableError:
          appendFragmentRecord(dir, openRecord(7103, "run-one"))
        removeDir(fragmentPath(dir, 7103, 7103))
        let old = mergeFragments(dir, dir / "old.iomon", currentRunId = "run-two")
        check old.drops == 0
        check old.completeness == mcComplete
        let own = mergeFragments(dir, dir / "own.iomon", currentRunId = "run-one")
        check own.drops == 1
        check own.completeness == mcIncomplete

    test "the marker survives a pid that an earlier run also used":
      # The process that dropped its records wrote no process-start, so its
      # pid may be known only from the earlier run.
      withoutBudgetPage:
        let me = uint64(getCurrentProcessId())
        var start = MonitorRecord(kind: mrProcessStart,
          observationKind: moProcessStart, osPid: me, threadId: me,
          detail: "run=run-one")
        appendFragmentRecord(dir, start)
        closeFragmentSlot()
        setDroppedRecordRunId("run-two")
        blockFragment(dir, 7104)
        expect CatchableError:
          appendFragmentRecord(dir, openRecord(7104, "run-two"))
        removeDir(fragmentPath(dir, 7104, 7104))
        let dep = mergeFragments(dir, dir / "m.iomon", currentRunId = "run-two")
        check dep.drops == 1
        check dep.completeness == mcIncomplete
