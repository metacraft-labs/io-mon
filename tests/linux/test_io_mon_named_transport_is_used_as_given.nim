## test_io_mon_named_transport_is_used_as_given.
##
## How a run's records reach the host (the shared-memory set, or
## per-process files) is chosen by the program that starts the monitor and
## handed over as `FsSnoopRequest.captureTransport`. A program that starts
## the monitor on behalf of a build engine names `ctSharedMemory` or
## `ctFiles`; `REPRO_MONITOR_DEP_SHM_DISABLE`, whether the host inherited it
## or the request's environment carries it, then does not change the
## transport. Only a standalone run (`ctUnspecified`) reads the variable.
##
## The transport a run actually used is reported back, as
## `MonitorResult.captureTransport` and `captureTransport(handle)`, so a
## caller can record the one that ran rather than the one it asked for.
##
## Mocks: none. The real public host API, the real Linux shim, `/bin/sh`.

import foreign_preload_isolation

import std/[os, osproc, streams, unittest]

import io_mon
import shm_gset                           # shmGSetSupported

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  DisableVar = "REPRO_MONITOR_DEP_SHM_DISABLE"

proc builtShim(): string =
  ## The shim `scripts/build_shim.sh` writes, built once if absent.
  result = repoRoot / "build" / "lib" / "librepro_monitor_shim.so"
  if not fileExists(result):
    let p = startProcess("bash", args = [repoRoot / "scripts" / "build_shim.sh"],
      options = {poStdErrToStdOut, poUsePath})
    checkpoint(p.outputStream.readAll())
    discard p.waitForExit()
    p.close()

proc transportOf(shim, work: string; transport: CaptureTransport;
                 requestEnv: seq[(string, string)] = @[]): CaptureTransport =
  let request = FsSnoopRequest(
    command: @["/bin/sh", "-c", "exit 0"],
    depFilePath: work / ($transport & ".iomon"),
    cwd: work,
    shimLibrary: shim,
    captureTransport: transport,
    env: requestEnv)
  var handle = startMonitor(request)
  let early = captureTransport(handle)
  let res = finishMonitor(move handle)
  check res.exitCode == 0
  check early == res.captureTransport
  res.captureTransport

suite "the record transport a starter names is used as given":
  test "t_a_named_transport_ignores_the_disable_variable":
    when not defined(linux):
      skip()
    else:
      if not shmGSetSupported:
        skip()
      else:
        let shim = builtShim()
        check fileExists(shim)
        let work = expandFilename(getTempDir()) /
          ("io-mon-named-transport-" & $getCurrentProcessId())
        removeDir(work)
        createDir(work)
        let saved = getEnv(DisableVar)
        let hadSaved = existsEnv(DisableVar)
        try:
          # Inherited by this host, as from a caller's shell.
          putEnv(DisableVar, "1")
          check transportOf(shim, work, ctSharedMemory) == ctSharedMemory
          # Carried by the request's own environment.
          check transportOf(shim, work, ctSharedMemory,
            @[(DisableVar, "1")]) == ctSharedMemory
          # Files, when files are named.
          check transportOf(shim, work, ctFiles) == ctFiles
          # Control: a standalone run (no transport named) still honours the
          # variable, so the cases above measure the named transport.
          check transportOf(shim, work, ctUnspecified) == ctFiles
          delEnv(DisableVar)
          check transportOf(shim, work, ctUnspecified) == ctSharedMemory
        finally:
          if hadSaved: putEnv(DisableVar, saved) else: delEnv(DisableVar)
          removeDir(work)
