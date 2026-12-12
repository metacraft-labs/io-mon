## test_io_mon_grade_is_invariant_under_interest — the completeness grade of a
## capture does not depend on the event interest it was asked for.
##
## THE PROPERTY. `docs/contributors/event-interest-filter.md` §6 "Completeness
## semantics": "no interest set can move the grade". §1.2 gives the reason a
## kind must never be gated at the producer: the shim's gate runs at
## `emitRecord`, BEFORE the merge, so gating a kind a loss marker is derived
## from "deletes the input a loss marker would have been derived from".
##
## WHAT THIS TEST PROVOKES. The process lifecycle kinds (`mrProcessStart`,
## `mrProcessExec`, `mrProcessSpawn`) are such inputs: the launcher's root guard
## (`mergeFragments`, `expectedRootPid`) reports a loss unless an
## `mrProcessStart` for the root is present. They keep their `ecProcessTree`
## category, and event-interest-filter.md §1.2 classes them LIFECYCLE: the
## shim's gate passes them under every interest, and `proc` is applied only by
## the host filter after the merge (§4, §5). So one command captured twice
## through the real CLI, at full interest and at `--interest file-reads`, must
## grade the same, and the narrowed depfile must still carry no process record.
##
## THE DEFECT THIS PINS. The shims' gate used to decline the three kinds when
## `proc` was left out, so the narrowed capture lost the root's
## `mrProcessStart` at the producer and the merge reported the monitored root as
## an unmonitored subtree: `mcIncomplete` ("spawn child missing process-start")
## where the full capture grades `mcComplete`.
##
## WHAT REDDENS THIS TEST. Two changes closed the defect, and this test sees
## them only together: the shims' gate passes the kinds (`shimRecordWanted`),
## and the value a host hands the child names `proc` for every interest
## (`interestToShimTokens`). A host built from this tree therefore never shows
## a shim a value without `proc`, so reverting the gate alone leaves this test
## green; the main case fails as above only when both are reverted. The gate
## alone is pinned by `tests/linux/test_io_mon_lifecycle_shim_gate.nim`, which
## sets the value by hand with no host.
##
## BREAKAWAY REPORTS, not exercised here: this fixture talks to no daemon. The
## same property for a tree that does, with an honest report and with reports
## forged in the tree, is `tests/linux/test_io_mon_breakaway_report_under_interest.nim`.
##
## CONTROL. The same two captures with `--interest file-reads,proc`, which never
## gated the kinds, grade the same. That shows a failure of the main case is
## the gating of `proc`, not the fixture or the narrowing as such.
##
## ISOLATED: the CLI runs with `unmonitoredEnv()`, and this file is in both
## of `repro.nim`'s `isolatesMonitor` lists (Linux and macOS). Under an outer
## monitor an inherited `REPRO_MONITOR_FRAGMENT_DIR` and `REPRO_MONITOR_SESSION`
## would make every capture a nested one, whose children are told every
## category whatever `--interest` says, and the narrowed case could not fail.
##
## NOT COVERED: the macOS exec-into-an-uninjectable-image count check, which
## needs a SIP or hardened image on a macOS host.
##
## NO MOCKS. A freshly compiled CLI, the real preload/interpose shim built from
## source, the real C fixture used by `test_io_mon_cli_interest_stamp`, and
## every grade read back from the `.iomon` bytes the CLI wrote.
##
## Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
## `proc` prints "Check failed" and the enclosing test still reports `[OK]`.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  fixtureC = repoRoot / "tests" / "fixtures" / "fs_snoop_tool" / "fs_snoop_tool.c"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc lossSummary(dep: MonitorDepFile): string =
  for r in dep.records:
    if r.kind == mrEventLoss:
      result.add "\n    loss: " & r.detail

suite "io-mon grade is invariant under the event interest (live)":
  let work = getTempDir() / ("io-mon-grade-interest-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let snoopBin = work / "io-mon"

  let cliBuild = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"),
    "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin,
    snoopSrc])
  checkpoint("nim c io_mon_snoop: " & cliBuild.output)
  require cliBuild.code == 0

  let shimBuild = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
  checkpoint("build_shim: " & shimBuild.output)
  require shimBuild.code == 0
  let shimLib = findShimLibrary()
  require shimLib.len > 0

  let userBin = work / "fs-snoop-tool"
  let ccRes = run(getEnv("CC", "cc"), @[fixtureC, "-o", userBin])
  checkpoint("cc fixture: " & ccRes.output)
  require ccRes.code == 0

  let inputPath = work / "input.txt"
  writeFile(inputPath, "io-mon grade/interest invariance fixture\n")

  proc capture(tag: string; interestFlag: seq[string]): MonitorDepFile =
    let depfile = work / (tag & ".iomon")
    let outputPath = work / (tag & ".out")
    removeFile(depfile)
    removeFile(outputPath)
    var childEnv = unmonitoredEnv()
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin,
      @["run"] & interestFlag & @["--depfile", depfile, "--",
        userBin, inputPath, outputPath], childEnv)
    doAssert cap.code == 0, tag & " capture failed: " & cap.output
    doAssert fileExists(outputPath), tag & ": the monitored command did not run"
    result = readMonitorDepFile(depfile)
    echo "  ", tag, ": completeness=", result.completeness,
      " records=", result.records.len, lossSummary(result)

  template capturedTheInput(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.path.len > 0 and inputPath in it.path and
      (it.observationKind == moFileOpen or it.observationKind == moFileRead))

  template carriesProcessRecords(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind in {mrProcessStart, mrProcessExec, mrProcessSpawn})

  template shimProcessStarts(dep: MonitorDepFile): int =
    ## The `mrProcessStart` records a shim published. The fixture spawns
    ## nothing, so this is the root's. Not `carriesProcessRecords`: the merge
    ## adds a synthetic `mrProcessSpawn` naming the root (the root guard's
    ## `io-mon-root-spawn`), which a capture whose shim published nothing
    ## would still carry.
    dep.records.countIt(it.kind == mrProcessStart and it.osPid != 0)

  template rootGuardFired(dep: MonitorDepFile): bool =
    ## The loss the root guard reports for a root with no `mrProcessStart`.
    ## Loss records are META, so the host filter keeps them in every depfile.
    dep.records.anyIt(it.kind == mrEventLoss and
      "spawn child missing process-start" in it.detail)

  let full = capture("full", @[])

  test "control: a narrowing that keeps proc grades as the full capture does":
    let withProc = capture("file-reads-proc", @["--interest", "file-reads,proc"])
    check capturedTheInput(full)
    check capturedTheInput(withProc)
    check not rootGuardFired(withProc)
    check withProc.completeness == full.completeness

  test "a narrowing without proc grades as the full capture does":
    let narrow = capture("file-reads", @["--interest", "file-reads"])
    # Anti-vacuity: both arms are real captures of the input read, and the
    # full capture does carry process records for the narrowing to remove.
    check capturedTheInput(full)
    check capturedTheInput(narrow)
    check shimProcessStarts(full) >= 1
    check not rootGuardFired(full)
    # The property (event-interest-filter.md §6): the shim passed the root's
    # mrProcessStart, so the root guard saw a monitored root. Asserted on the
    # loss itself as well as on the grade: two captures that are both
    # `mcIncomplete` for some other reason would compare equal.
    check not rootGuardFired(narrow)
    check narrow.completeness == full.completeness
    # `proc` still narrows the consumer's projection (event-interest-filter.md
    # §1.2, §5): the host filter removed the lifecycle records after the merge
    # graded them.
    check not carriesProcessRecords(narrow)

  removeDir(work)
