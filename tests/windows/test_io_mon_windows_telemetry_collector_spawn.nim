## test_io_mon_windows_telemetry_collector_spawn - the Visual C++ telemetry
## collector that `link.exe` starts is not injected, and nothing else is
## spared.
##
## WHY. MSVC `link.exe` starts `vctip.exe`, from its own directory, whenever
## no telemetry collector is running. `vctip.exe` is a .NET image the shim
## cannot inject, and the injector parked `link.exe` for its whole deadline
## (10 minutes) on every such link before terminating the collector. The
## shim now resumes that one child without injecting it, and marks the spawn
## record `inject=telemetry-collector` (`TelemetryCollectorInjectOutcome`).
## The exemption must be exactly as narrow as its conditions, which are all
## asked of the kernel: the spawning image is `link.exe`, the child's image
## is `vctip.exe`, and the two directories are the same directory.
##
##   1. `link.exe` starting `vctip.exe` beside it: the spawn record is marked,
##      its path is the child's image, and the child has no process-start
##      (it was not injected).
##   2. `link.exe` starting a `vctip.exe` from ANOTHER directory: injected
##      as usual (a process-start, no mark).
##   3. `cl.exe` starting `vctip.exe` beside it: injected as usual.
##
## The marked spawn still has no process-start, so the merge still reports
## it as an unmonitored child; deciding whether that child may be trusted is
## the consumer's business, and case 1 checks the loss is there.
##
## Mocks: the two programs are this test's own binary copied under the names
## `link.exe`, `cl.exe` and `vctip.exe`. The shim decides by those names and
## by the directory, which the copies reproduce exactly; MSVC itself is not
## needed. On the isolation list: it grades a record only this checkout's
## shim (`build/lib`) writes.

import std/[os, osproc, strutils, tempfiles, unittest]

import io_mon

const
  SpawnArg = "--spawn-collector"
  CollectorArg = "--collector"

let BuiltShim = currentSourcePath.parentDir.parentDir.parentDir / "build" /
  "lib" / "librepro_monitor_shim.dll"

proc runSpawner(collector: string): int =
  ## Start `collector` and wait for it, as `link.exe` would start the
  ## collector (it does not wait; waiting here keeps the test's tree short).
  let p = startProcess(collector, args = [CollectorArg],
    options = {poParentStreams})
  result = waitForExit(p)
  close(p)

type Case = object
  spawned: MonitorRecord
  found: bool
  childStarted: bool
  exitCode: int
  records: seq[MonitorRecord]

proc runCase(work, spawnerName, collectorDir: string): Case =
  ## Copy this binary to `<work>\a\<spawnerName>` and to
  ## `<collectorDir>\vctip.exe`, run the spawner monitored, and return the
  ## spawn record of the collector.
  let spawnerDir = work / "a"
  createDir(spawnerDir)
  createDir(collectorDir)
  let spawner = spawnerDir / spawnerName
  let collector = collectorDir / "vctip.exe"
  copyFile(getAppFilename(), spawner)
  copyFile(getAppFilename(), collector)
  let monitored = runMonitored(FsSnoopRequest(
    command: @[spawner, SpawnArg, collector],
    depFilePath: work / (spawnerName & ".iomon")))
  result.exitCode = monitored.exitCode
  result.records = monitored.records
  for r in monitored.records:
    if r.kind == mrProcessSpawn and "vctip.exe" in r.path.toLowerAscii:
      result.spawned = r
      result.found = true
  if result.found:
    for r in monitored.records:
      if r.kind == mrProcessStart and r.osPid == result.spawned.childOsPid:
        result.childStarted = true
  removeFile(spawner)
  removeFile(collector)

when isMainModule:
  let args = commandLineParams()
  if args.len == 2 and args[0] == SpawnArg:
    quit(runSpawner(args[1]))
  if args.len == 1 and args[0] == CollectorArg:
    quit(0)

  suite "the telemetry collector link.exe starts":
    if not fileExists(BuiltShim):
      test "the shim is built":
        checkpoint "build the shim first: " & BuiltShim
        check false
    else:
      putEnv("REPRO_MONITOR_SHIM_LIB", BuiltShim)

      test "1. link.exe starting vctip.exe beside it is not injected":
        let work = createTempDir("io-mon-", "-vctip-same")
        let c = runCase(work, "link.exe", work / "a")
        checkpoint c.spawned.detail & " | " & c.spawned.path
        check c.exitCode == 0
        check c.found
        check ("inject=" & TelemetryCollectorInjectOutcome) in
          c.spawned.detail.splitWhitespace()
        check c.spawned.path.toLowerAscii.endsWith("\\a\\vctip.exe")
        check not c.childStarted
        # Still reported as an unmonitored child: the consumer decides.
        var reported = false
        for loss in unmonitoredSubtreeLossDetails(c.records):
          if loss.startsWith("spawn child missing process-start") and
              ("child=" & $c.spawned.childOsPid) in loss:
            reported = true
        check reported
        try: removeDir(work)
        except OSError: discard

      test "2. a vctip.exe from another directory is injected as usual":
        let work = createTempDir("io-mon-", "-vctip-other")
        let c = runCase(work, "link.exe", work / "b")
        checkpoint c.spawned.detail
        check c.exitCode == 0
        check c.found
        check "inject=" notin c.spawned.detail
        check c.childStarted
        try: removeDir(work)
        except OSError: discard

      test "3. a vctip.exe started by another program is injected as usual":
        let work = createTempDir("io-mon-", "-vctip-cl")
        let c = runCase(work, "cl.exe", work / "a")
        checkpoint c.spawned.detail
        check c.exitCode == 0
        check c.found
        check "inject=" notin c.spawned.detail
        check c.childStarted
        try: removeDir(work)
        except OSError: discard
