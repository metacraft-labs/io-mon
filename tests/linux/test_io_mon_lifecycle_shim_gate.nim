## test_io_mon_lifecycle_shim_gate — the Linux shim publishes the process
## lifecycle records under an interest value that leaves out `proc`.
##
## WHY A TEST WITH NO HOST. A host built from this tree always names `proc` in
## the `REPRO_MONITOR_INTEREST` value it hands the child (`interestToShimTokens`,
## `shimInterest`), so no capture through `io-mon run` or `runMonitored` ever
## shows the shim a value without it. The gate's LIFECYCLE exemption
## (`shimRecordWanted`, asked at `publishRecord` in `linux_preload.nim`) is
## therefore invisible to every test that goes through a host:
## `tests/posix/test_io_mon_grade_is_invariant_under_interest.nim` still passes
## with the gate alone reverted. Yet the exemption is the only protection when
## the value is written by something else, such as an older io-mon host or a
## host that sets the variable itself
## (docs/contributors/event-interest-filter.md §4).
##
## So this file sets the value BY HAND: the real `LD_PRELOAD` shim with
## `REPRO_MONITOR_FRAGMENT_DIR` and `REPRO_MONITOR_INTEREST=file-reads`, and no
## io-mon host anywhere. The merge is `mergeFragments` with the spawned root's
## pid as `expectedRootPid`, as a launcher passes it, and no host filter runs
## after it, so every record in the result is one the shim published.
##
## The two arms differ only in `REPRO_MONITOR_INTEREST`. With the exemption,
## the narrowed arm carries the root's `mrProcessStart` and grades as the full
## arm does. With the gate asking `recordWanted` instead, the root guard finds no
## process-start for the root and the narrowed arm grades `mcIncomplete`
## ("spawn child missing process-start").
##
## ANTI-VACUITY. A shim that ignored the variable would pass the checks above
## trivially. The fixture is dynamically linked, and the narrowed arm must carry
## no library-load record where the full arm carries some: the shim did read the
## value and narrowed by it.
##
## THE WRITE RECORDS TOO. The fixture writes its output through stdio, which
## the shim records as an `mrFileWrite`. The value leaves out `file-writes`, and
## the narrowed arm must still carry that write: the merge tells who wrote a
## breakaway report from these records (`AuthorshipObservations`), so the gate
## publishes them under every interest, exactly as it does the lifecycle kinds.
##
## LINUX-ONLY: the macOS shim asks the same predicate at `emitRecord`, but the
## direct-injection path used here is the Linux preload's.
##
## NO MOCKS. A real shim built from source, the real C fixture of the posix
## grade test, real `.iomon-frag` bytes and the real merge.
##
## Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
## `proc` prints "Check failed" and the enclosing test still reports `[OK]`.

import foreign_preload_isolation

import std/[options, os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  fixtureC = repoRoot / "tests" / "fixtures" / "fs_snoop_tool" / "fs_snoop_tool.c"
  RootGuardLoss = "spawn child missing process-start"
    ## The detail of the loss the root guard reports for a root with no
    ## `mrProcessStart`.

proc run(cmd: string; args: seq[string]): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc lossSummary(dep: MonitorDepFile): string =
  for r in dep.records:
    if r.kind == mrEventLoss:
      result.add "\n    loss: " & r.detail

suite "io-mon lifecycle records pass the Linux shim's interest gate":
  when defined(linux):
    let work = getTempDir() / ("io-mon-lifecycle-shim-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    # ONE shim and ONE fixture binary for both arms, so a difference between
    # them is evidence about the variable and nothing else.
    let shimLib = buildPrivateLinuxShim(repoRoot)
    require shimLib.len > 0

    let tool = work / "fs-snoop-tool"
    let ccRes = run(getEnv("CC", "cc"), @[fixtureC, "-o", tool])
    checkpoint("cc fixture: " & ccRes.output)
    require ccRes.code == 0

    let inputPath = work / "input.txt"
    writeFile(inputPath, "io-mon lifecycle shim gate fixture\n")

    proc captureThroughShimOnly(tag, interestValue: string):
        tuple[dep: MonitorDepFile, rootPid: uint64] =
      ## Run the fixture under the shim with NO io-mon host, the interest value
      ## set by hand (`""`: not set at all), and merge what the shim wrote with
      ## the root's pid as `expectedRootPid`.
      let fragmentDir = work / ("frag-" & tag)
      removeDir(fragmentDir)
      createDir(fragmentDir)
      let outputPath = work / (tag & ".out")
      removeFile(outputPath)

      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): env[k] = v
      env["LD_PRELOAD"] = shimLib
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib
      env["REPRO_MONITOR_FRAGMENT_DIR"] = fragmentDir
      # No REPRO_MONITOR_DEP_SHM: with no host there is no set, and the shim
      # takes the file transport.
      env.del("REPRO_MONITOR_DEP_SHM")
      if interestValue.len > 0:
        env["REPRO_MONITOR_INTEREST"] = interestValue
      else:
        env.del("REPRO_MONITOR_INTEREST")

      let p = startProcess(tool, args = @[inputPath, outputPath], env = env,
        options = {poStdErrToStdOut})
      let rootPid = uint64(p.processID)
      let output = p.outputStream.readAll()
      let code = p.waitForExit()
      p.close()
      checkpoint(tag & " fixture (rc=" & $code & "): " & output)
      doAssert code == 0, tag & ": the fixture failed: " & output
      doAssert fileExists(outputPath), tag & ": the fixture did not run"

      let depfile = work / (tag & ".iomon")
      removeFile(depfile)
      # No interest argument and no host filter: what the result holds is what
      # the shim published.
      discard mergeFragments(fragmentDir, depfile, expectedRootPid = rootPid)
      result = (readMonitorDepFile(depfile), rootPid)
      echo "  ", tag, ": completeness=", result.dep.completeness,
        " records=", result.dep.records.len, lossSummary(result.dep)

    template hasRootStart(c: tuple[dep: MonitorDepFile, rootPid: uint64]): bool =
      c.dep.records.anyIt(it.kind == mrProcessStart and it.osPid == c.rootPid)

    template rootGuardFired(dep: MonitorDepFile): bool =
      dep.records.anyIt(it.kind == mrEventLoss and RootGuardLoss in it.detail)

    template libraryRecords(dep: MonitorDepFile): int =
      dep.records.countIt(categoryOf(it.kind) == some(ecLibraryLoads))

    template wrote(dep: MonitorDepFile; target: string): bool =
      dep.records.anyIt(it.kind == mrFileWrite and
        it.observationKind in AuthorshipObservations and it.path == target)

    test "t_a_value_without_proc_still_publishes_the_lifecycle_records":
      let full = captureThroughShimOnly("full", "")
      let narrow = captureThroughShimOnly("file-reads", "file-reads")

      # Anti-vacuity: the full arm is a monitored root that the root guard
      # accepted, and it loaded libraries.
      check hasRootStart(full)
      check not rootGuardFired(full.dep)
      check libraryRecords(full.dep) > 0

      # The shim read the narrowed value: the fixture's library loads are not
      # there.
      check libraryRecords(narrow.dep) == 0

      # The write record passed the gate although the value leaves out
      # `file-writes` (AUTHORSHIP), as it does in the full arm.
      check wrote(full.dep, work / "full.out")
      check wrote(narrow.dep, work / "file-reads.out")

      # THE GATE: `proc` is not in the value, and the root's start is there.
      check hasRootStart(narrow)
      check not rootGuardFired(narrow.dep)
      check narrow.dep.completeness == full.dep.completeness

    removeDir(work)
