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
## `mrProcessStart` for the root is present. They are nevertheless gated under
## `ecProcessTree`. So one command captured twice through the real CLI, at full
## interest and at `--interest file-reads`, must grade the same. The narrowed
## arm is where the defect shows: it loses the root's `mrProcessStart` at the
## producer and the merge then reports the monitored root as unmonitored.
##
## CONTROL. The same two captures with `--interest file-reads,proc`, which keeps
## the gated kinds, grade the same today. That shows the failure of the main
## case is the gating of `proc`, not the fixture or the narrowing as such.
##
## EXPECTED-FAILURE STATUS. On the current head the narrowed capture grades
## `mcIncomplete` while the full one grades `mcComplete`, so the
## defect is present. The case is a strict expected failure
## (`tests/helpers/expected_failure.nim`): it is green while `checkFixed` fails
## and every fixture `check` holds, and it turns the suite red with UNEXPECTED
## PASS once the fix makes `checkFixed` hold. The fix then renames
## `expectedFailure` to `test` and `checkFixed` to `check`, weakening nothing.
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
import expected_failure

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
    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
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

  let full = capture("full", @[])

  test "control: a narrowing that keeps proc grades as the full capture does":
    let withProc = capture("file-reads-proc", @["--interest", "file-reads,proc"])
    check capturedTheInput(full)
    check capturedTheInput(withProc)
    check withProc.completeness == full.completeness

  expectedFailure "a narrowing without proc grades as the full capture does":
    let narrow = capture("file-reads", @["--interest", "file-reads"])
    # Anti-vacuity: both arms are real captures of the input read.
    check capturedTheInput(full)
    check capturedTheInput(narrow)
    # The property (event-interest-filter.md §6). Does not hold today: the
    # narrowed capture loses the root's mrProcessStart at the producer and the
    # root guard reports the monitored root as an unmonitored subtree.
    checkFixed narrow.completeness == full.completeness

  removeDir(work)

reportExpectedFailures()
