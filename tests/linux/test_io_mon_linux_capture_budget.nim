## A live capture past its byte budget is graded incomplete, and the CLI
## reports it as a monitor defect; under the default budget nothing changes.
##
## No mocks: the real CLI (built privately), the real shim, and this executable
## as the monitored child, which writes many distinct files so the run's
## dependency set must grow. Linux: the shared-memory set carries the budget as
## its chain budget, and a refused growth is the hit
## (`h.depSetBudget` in src/io_mon/fs_snoop.nim). The budget below admits shard0 (about
## 256 KiB at io-mon's default sizes) and refuses the first growth.
import foreign_preload_isolation

import std/[os, osproc, strtabs, strutils, tempfiles, unittest]
import io_mon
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

    proc runOnce(tag: string; extra: seq[string]): tuple[code: int, err: string,
        completeness: MonitorCompleteness] =
      let outDir = work / tag
      createDir(outDir)
      let errPath = work / (tag & ".stderr")
      let p = startProcess("/bin/sh", env = env, args = @["-c",
        quoteShellCommand(@[cli, "run", "--depfile", work / (tag & ".iomon")] &
          extra & @["--", getAppFilename(), "--write-many", outDir, "3000"]) &
          " 2>" & quoteShell(errPath)], options = {poParentStreams})
      result.code = p.waitForExit()
      p.close()
      result.err = readFile(errPath)
      result.completeness = readMonitorDepFile(work / (tag & ".iomon")).completeness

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
