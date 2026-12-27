## test_io_mon_dep_shm_disable_drops_inherited_set — a monitor host that runs
## without a shared-memory set hands its child no `REPRO_MONITOR_DEP_SHM`, so
## the child's shims write to this run's fragment directory and never into a
## set some enclosing run owns.
##
## WHY. On Linux the shim picks its transport from one variable: when
## `REPRO_MONITOR_DEP_SHM` names a set it publishes there, otherwise it writes
## `.iomon-frag` files into `REPRO_MONITOR_FRAGMENT_DIR`. `runMonitored` names
## its own set when it hosts one, and that injection wins over anything
## inherited. With `REPRO_MONITOR_DEP_SHM_DISABLE` it hosts none, and it used
## to pass the variable through from its own environment (or from the
## caller's `request.env`) untouched. Under an outer monitor, which is how
## `repro test` runs every program here, the inner run's shims then published
## into the OUTER set: the inner run read an empty fragment directory and the
## outer run gained records of a process tree that was not its own. Tests that
## wanted the file transport had to unset the variable themselves
## (tests/linux/test_io_mon_linux_vfork_child_leaves_parent_batch.nim did).
## The host now removes the variable whenever it hosts no set
## (`runMonitored`'s Linux arm in src/io_mon/fs_snoop.nim, and
## docs/contributors/event-transport-and-loss-freedom.md §4.2).
##
## WHAT IS GRADED. An "outer" set is hosted here, exactly as an enclosing
## monitor would host it, and named in this process's environment. Then:
##   * inherited: `runMonitored` with `REPRO_MONITOR_DEP_SHM_DISABLE=1` runs a
##     shell that reads a marker and reports the `REPRO_MONITOR_DEP_SHM` it
##     sees. The child sees none, the inner capture holds the read, and the
##     outer set does not;
##   * the same with the outer set passed in `request.env` instead;
##   * negative control: the same shim, pointed at the outer set by hand,
##     does put its read there, so "absent from the outer set" above is a
##     measurement and not an artefact of how the set is read;
##   * the set path is unchanged: without the switch the child sees the
##     inner run's own set (not the outer one) and the capture holds the read.
##
## No mocks: the shell, the shim, the monitor host and both sets are real.
## Linux-only; a no-op pass elsewhere.
import foreign_preload_isolation
import control_shell

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
            unittest]

when defined(linux):
  import io_mon
  import io_mon/shm/dep_set_policy     # IoMonKey
  import io_mon/shm/dep_queue          # decodeDepRecord
  import shm_gset
  import shm_gset/transport            # startHostT / snapshot
  from build_test_shim import buildPrivateLinuxShim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

when defined(linux):
  proc setRecords(host: var SetHostT[IoMonKey]): seq[MonitorRecord] =
    for e in host.snapshot():
      var ok = false
      let rec = decodeDepRecord(e, ok)
      if ok:
        result.add rec

  proc mentions(records: openArray[MonitorRecord]; path: string): bool =
    records.anyIt(path in it.path)

  proc read(dep: MonitorDepFile; path: string): bool =
    dep.records.anyIt(it.kind == mrFileRead and path in it.path)

suite "a host without a set does not forward an inherited one":
  when defined(linux):
    check shmGSetSupported
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io-mon-dep-shm-disable-", "")
    let outerDir = work / "outer-frags"
    createDir(outerDir)
    var outer = startHostT(outerDir, "outer-run", IoMonKey)
    check outer.available

    proc innerRun(tag: string; disable, viaRequest: bool): tuple[
        seen: string; res: MonitorResult; marker: string] =
      ## `sh -c` reads this case's marker and writes the
      ## `REPRO_MONITOR_DEP_SHM` it was given (or `UNSET`) to a report file.
      ## The outer set is named in this process's environment, or, with
      ## `viaRequest`, in the request's own `env`.
      result.marker = work / (tag & "-marker.txt")
      writeFile(result.marker, tag & "\n")
      let report = work / (tag & ".report")
      var env: seq[(string, string)] = @[]
      if disable:
        env.add(("REPRO_MONITOR_DEP_SHM_DISABLE", "1"))
      if viaRequest:
        env.add(("REPRO_MONITOR_DEP_SHM", outer.path0))
      let previousShm = getEnv("REPRO_MONITOR_DEP_SHM")
      let hadShm = existsEnv("REPRO_MONITOR_DEP_SHM")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
      if viaRequest: delEnv("REPRO_MONITOR_DEP_SHM")
      else: putEnv("REPRO_MONITOR_DEP_SHM", outer.path0)
      try:
        result.res = runMonitored(FsSnoopRequest(
          command: @[controlShell(), "-c",
            "cat " & quoteShell(result.marker) & " >/dev/null && " &
            "printf %s \"${REPRO_MONITOR_DEP_SHM-UNSET}\" > " &
            quoteShell(report)],
          depFilePath: work / (tag & ".iomon"), env: env))
      finally:
        if hadShm: putEnv("REPRO_MONITOR_DEP_SHM", previousShm)
        else: delEnv("REPRO_MONITOR_DEP_SHM")
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
      result.seen = if fileExists(report): readFile(report) else: "<no report>"
      checkpoint(tag & ": exit " & $result.res.exitCode & " completeness " &
        $result.res.depFile.completeness & " child saw DEP_SHM=" & result.seen)

    test "inherited from the host's environment":
      let r = innerRun("inherited", disable = true, viaRequest = false)
      check r.res.exitCode == 0
      check r.seen == "UNSET"
      check r.res.depFile.read(r.marker)
      check r.res.depFile.completeness == mcComplete
      check not outer.setRecords().mentions(r.marker)

    test "passed in the request's env":
      let r = innerRun("requested", disable = true, viaRequest = true)
      check r.res.exitCode == 0
      check r.seen == "UNSET"
      check r.res.depFile.read(r.marker)
      check r.res.depFile.completeness == mcComplete
      check not outer.setRecords().mentions(r.marker)

    test "negative control: a shim pointed at the outer set publishes there":
      let marker = work / "control-marker.txt"
      writeFile(marker, "control\n")
      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): env[k] = v
      env["LD_PRELOAD"] = shim
      env["REPRO_MONITOR_SHIM_LIB"] = shim
      env["REPRO_MONITOR_FRAGMENT_DIR"] = outerDir
      env["REPRO_MONITOR_DEP_SHM"] = outer.path0
      env["REPRO_MONITOR_SESSION"] = "outer-run"
      let p = startProcess("cat", args = @[marker], env = env,
        options = {poUsePath, poStdErrToStdOut})
      let output = p.outputStream.readAll()
      checkpoint("control cat: " & output)
      check p.waitForExit() == 0
      p.close()
      check outer.setRecords().mentions(marker)

    test "with the set enabled the child sees the inner set, not the outer":
      let r = innerRun("enabled", disable = false, viaRequest = false)
      check r.res.exitCode == 0
      check r.seen.endsWith(".shard0")
      check r.seen != outer.path0
      check r.res.depFile.read(r.marker)
      check not outer.setRecords().mentions(r.marker)

    outer.finish()
    removeDir(work)
