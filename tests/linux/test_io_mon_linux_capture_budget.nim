## A live capture past its byte budget is graded incomplete, and the CLI
## reports it as a monitor defect; under the default budget nothing changes.
##
## No mocks: the real CLI (built privately), the real shim, and this executable
## as the monitored child, which writes many distinct files so the run's
## dependency set must grow. Linux: the shared-memory set carries the budget as
## its chain budget, and a refused growth is the hit
## (`h.depSetBudget` in src/io_mon/fs_snoop.nim). The budget below admits shard0 (about
## 256 KiB at io-mon's default sizes) and refuses the first growth.
##
## The fragment-file route (no set named) is bounded by the same budget through
## the budget page, which the Linux host creates whenever its set is not live;
## the run proves it took that route by the page's loss detail. Without the
## page a Linux run on this route had no run-wide budget at all. Only the
## disabled set is driven here; a set that fails to come up takes the same
## route (`h.depSetLive` false) and is not exercised by this file.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strtabs, strutils, tempfiles, unittest]
import io_mon
import io_mon/capture_budget
import fixture_cleanup

if paramCount() == 3 and paramStr(1) == "--write-many":
  let dir = paramStr(2)
  for i in 1 .. parseInt(paramStr(3)):
    writeFile(dir / ("f-" & $i & "-" & repeat('y', 200)), "x")
  quit(7)

suite "Linux capture budget":
  test "past the budget: the child's status is kept, the run is incomplete, the CLI says MONITOR DEFECT":
    let work = createTempDir("io-mon-budget-linux-", "")
    defer: removeFixtureTree(work)
    let repo = currentSourcePath.parentDir.parentDir.parentDir
    let cli = work / "io-mon"
    let build = execCmdEx(quoteShellCommand(@[findExe("nim"), "c",
      "--hints:off", "--threads:on", "--nimcache:" & work / "nimcache",
      "--out:" & cli, repo / "cmd" / "io_mon_snoop.nim"]))
    checkpoint(build.output)
    require build.exitCode == 0
    let buildShim = execCmdEx(quoteShellCommand(@["bash",
      repo / "scripts" / "build_shim.sh"]), workingDir = repo)
    require buildShim.exitCode == 0
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = findShimLibrary()

    proc runOnce(tag: string; extra: seq[string]; fileRoute = false):
        tuple[code: int, err: string, completeness: MonitorCompleteness,
            lossDetails: seq[string]] =
      let outDir = work / tag
      createDir(outDir)
      let errPath = work / (tag & ".stderr")
      var runEnv = newStringTable(modeCaseSensitive)
      for k, v in env: runEnv[k] = v
      if fileRoute:
        # No set is hosted, so the shim writes fragment files instead.
        runEnv["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
      let p = startProcess("/bin/sh", env = runEnv, args = @["-c",
        quoteShellCommand(@[cli, "run", "--depfile", work / (tag & ".iomon")] &
          extra & @["--", getAppFilename(), "--write-many", outDir, "3000"]) &
          " 2>" & quoteShell(errPath)], options = {poParentStreams})
      result.code = p.waitForExit()
      p.close()
      result.err = readFile(errPath)
      let dep = readMonitorDepFile(work / (tag & ".iomon"))
      result.completeness = dep.completeness
      for r in dep.records:
        if r.kind == mrEventLoss: result.lossDetails.add r.detail

    let over = runOnce("over", @["--capture-budget", "409600"])
    checkpoint("over: code=" & $over.code & " stderr=" & over.err)
    check over.code == 7
    check over.completeness == mcIncomplete
    check "MONITOR DEFECT" in over.err
    check "exceeded its byte budget" in over.err

    let normal = runOnce("normal", @[])
    checkpoint("normal: code=" & $normal.code & " stderr=" & normal.err)
    check normal.code == 7
    check normal.completeness == mcComplete
    check "MONITOR DEFECT" notin normal.err

    # The fragment-file route on Linux (no set named: the set disabled, or not
    # hosted) is bounded by the same budget, through the budget page. Before
    # the Linux host created that page, a missing page meant no budget, and
    # this run completed however much it wrote.
    let overFiles = runOnce("over-files", @["--capture-budget", "409600"],
      fileRoute = true)
    checkpoint("over-files: code=" & $overFiles.code & " stderr=" & overFiles.err)
    check overFiles.code == 7
    check overFiles.completeness == mcIncomplete
    check "MONITOR DEFECT" in overFiles.err
    check "exceeded its byte budget" in overFiles.err
    # The page's loss, which only the fragment route writes, identifies the
    # route. The second check is a sanity check: the set's own loss ("dep-set
    # growth failed") is only written while a set is live.
    check overFiles.lossDetails.anyIt(it.startsWith(CaptureBudgetLossDetail))
    check not overFiles.lossDetails.anyIt(it.startsWith("dep-set growth failed"))

    let normalFiles = runOnce("normal-files", @[], fileRoute = true)
    checkpoint("normal-files: code=" & $normalFiles.code & " stderr=" &
      normalFiles.err)
    check normalFiles.code == 7
    check normalFiles.completeness == mcComplete
    check "MONITOR DEFECT" notin normalFiles.err
