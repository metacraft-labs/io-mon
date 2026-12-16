## test_io_mon_evidence_scope_older_shim — the evidence-scope HOST-SIDE filter, graded.
##
## THE CONTRACT THIS EXISTS FOR IS A DECLARED ONE AND NOTHING CHECKED IT: "the
## host is the source of truth for what the depfile contains — an OLDER SHIM
## that ignores `REPRO_MONITOR_EVIDENCE` still yields a correctly narrowed
## result." That sentence is why the stamp describes the host's scope rather
## than the shim's, and it is why the filter exists at all.
##
## MEASURED: deleting the host filter's evidence clause left the ENTIRE suite
## green — the portable cases, the shim-gate case, the live CLI case and the
## capture-scope stamp fold case. Not because the filter is wrong, but because on Linux with a
## CURRENT shim it is unreachable: the shim has already dropped everything the
## host would drop. The clause is live on macOS and Windows, whose shims do not
## gate, and there it is the ONLY mechanism — so "unreachable here" would leave
## the only mechanism on two platforms graded by nothing.
##
## HOW AN OLDER SHIM IS OBTAINED, since one cannot be checked out: the test
## copies this repo, DELETES the evidence gate from the copy's
## `linux_preload.nim`, and builds a shim from the copy WITH THE REPO'S OWN
## `scripts/build_shim.sh`. The deletion asserts its anchor occurs EXACTLY ONCE
## and fails the test loudly otherwise — a mutation that silently did not apply
## would make everything below a green that means nothing. The resulting `.so` is
## a faithful stand-in for a shim built before `REPRO_MONITOR_EVIDENCE` existed:
## same sources, same build script, minus the gate.
##
## THE BUILD SCRIPT, NOT A HAND-ROLLED `nim c`, AND THAT IS LOAD-BEARING: a
## hand-written compile of the same file with what look like the same flags
## produced a shim whose every monitored process died with SIGTRAP (exit 133).
## Measured, on the UNMUTATED source too, so it was the build and not the
## deletion. Going through the script removes the whole class — whatever it does
## that a transcription of it misses, it keeps doing.
##
## AND THE STAND-IN IS PROVED NOT TO GATE — WHICH IS A DIFFERENT CLAIM FROM THE
## ONE THIS FILE USED TO MAKE, and the difference was measured. The original
## control ran the stand-in at FULL evidence and required the failed lookups to
## be present (`failedLookups(full) >= 2 * Misses`). THAT CONTROL CANNOT FAIL FOR
## THE REASON IT EXISTS: at `esFull` a GATING shim does not gate either, so it
## proves only that the FIXTURE SEARCHED. Measured by handing this test a
## current, gating shim — by simply NOT deleting the gate from the copy — all
## four arms stayed green and the output was indistinguishable from baseline.
## The entire host-side claim rested on a stand-in nothing checked.
##
## THE DISTINGUISHING FACT IS WHAT THE STAND-IN DOES WHEN IT IS TOLD TO NARROW.
## `t_the_stand_in_shim_ignores_the_evidence_variable_which_is_what_makes_it_older`
## runs it SHIM-ONLY at `reads-only` — `REPRO_MONITOR_FRAGMENT_DIR` set by hand,
## no io-mon host anywhere, and a plain `mergeFragments` with NO scope argument,
## so the host filter is not merely unused but UNREACHABLE from this program
## (nothing here calls `runMonitored` or anything that reaches
## `collectMonitorEvidence`; it IS linked in, since `import io_mon` pulls
## `fs_snoop` — see the note in `test_io_mon_evidence_scope_shim_gate.nim`) —
## and requires the failed lookups to STILL BE THERE. A gating shim writes
## essentially nothing there: MEASURED on this fixture, the stand-in publishes
## 400 failed lookups / 53,476 fragment bytes at `reads-only`, and the same file
## with the gate LEFT IN publishes 0 / 1,876 — while the pre-existing arms below
## stayed green through that very mutation. Only once this case passes does the
## narrowed arm's zero below mean "the HOST narrowed it".
##
## NO MOCKS IN THE MONITORING PATH. The public host API (`runMonitored`) drives a
## real capture of a real C fixture through a real preload shim, and every
## assertion is read back from the canonical `.iomon` bytes. The one thing
## fabricated is the OLDER SHIM itself, which is the subject of the test and
## cannot be obtained any other way — it is built from this repo's own sources by
## this repo's own compiler, differing by one deleted gate.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]
import monitor_image_list

import io_mon
import build_test_shim
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  workspaceRoot = repoRoot.parentDir()
  fixtureC = repoRoot / "tests" / "fixtures" / "evidence_scope_tool" /
    "evidence_scope_tool.c"
  GateCondition = "  if not recordInEvidenceScope(gEvidenceScope, record):\n"
    ## The evidence gate's `if` line in `publishRecord`, verbatim.
  GateBody = "    return false\n"
    ## The gate's body, verbatim. `publishRecord` returns `bool` (whether the
    ## record was published), so the gate answers `false`. Deleting the gate
    ## leaves the rest of `publishRecord` to run and answer `true`, which is
    ## exactly what a shim built before the gate existed did.
  GateAnchor = GateCondition & GateBody
    ## The whole evidence gate, verbatim: what the copy has deleted. If this
    ## ever stops matching, the test FAILS rather than silently building a shim
    ## that still gates. The condition and the body are counted separately so
    ## the failure says WHICH of them changed: a changed body (as when
    ## `emitRecord` became `publishRecord` and the bare `return` became
    ## `return false`) is reported as such instead of as a bare count of 0.
  Misses = 200
    ## Must match `EVIDENCE_SCOPE_MISSES` in the fixture.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

suite "io-mon evidence-scope filter on the host (older shim)":
  when defined(linux):
    let work = getTempDir() / ("io-mon-older-shim-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    # ── BUILD AN "OLDER" SHIM: this repo, minus the gate ────────────────────
    let repoCopy = work / "repo"
    createDir(repoCopy)
    # Only source/build configuration belongs to this mutation. In particular,
    # `.repro` contains live depfiles that disappear while another action ends.
    for name in ["src", "scripts"]:
      copyDir(repoRoot / name, repoCopy / name)
    for name in ["config.nims", "io_mon.nimble", "version.txt"]:
      copyFile(repoRoot / name, repoCopy / name)

    let preload = repoCopy / "src" / "io_mon" / "shim" / "linux_preload.nim"
    let before = readFile(preload)
    let conditions = before.count(GateCondition)
    let occurrences = before.count(GateAnchor)
    checkpoint("gate condition occurrences in the copied shim: " & $conditions)
    checkpoint("gate anchor occurrences in the copied shim: " & $occurrences)
    if conditions != 1:
      checkpoint("the evidence gate's `if` line (GateCondition) must occur " &
        "exactly once in linux_preload.nim; the gate was moved, renamed or " &
        "duplicated, so update GateCondition to it")
    elif occurrences != 1:
      checkpoint("the evidence gate's `if` line is present but is not " &
        "followed by GateBody (" & GateBody.strip() & "); the gate's body " &
        "changed, so update GateBody to it")
    require conditions == 1
    require occurrences == 1
    writeFile(preload, before.replace(GateAnchor,
      "  # OLDER SHIM (test fixture): the shim's evidence gate does not exist.\n"))
    require readFile(preload).count(GateAnchor) == 0

    # `IO_MON_SHIM_NIMCACHE_DIR` is set EXPLICITLY, and privately: Nim's object
    # names are project-relative, so this second tree would otherwise share
    # `~/.cache/nim/<project>_d` with the repo's own build and the link can die
    # with `ld: final link failed: bad value`.
    var shimEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): shimEnv[k] = v
    shimEnv["IO_MON_SHIM_NIMCACHE_DIR"] = work / "older-shim-nimcache"
    shimEnv["IO_MON_SHIM_OUT_DIR"] = work / "lib"
    shimEnv["STACKABLE_HOOKS_SRC"] = getEnv("STACKABLE_HOOKS_SRC",
      workspaceRoot / "nim-stackable-hooks" / "src")
    shimEnv["SHM_GSET_SRC"] = getEnv("SHM_GSET_SRC",
      workspaceRoot / "nim-shm-gset" / "src")
    let shimBuild = run("bash", @[repoCopy / "scripts" / "build_shim.sh"],
      shimEnv)
    checkpoint("older shim build: " & shimBuild.output)
    require shimBuild.code == 0
    let olderShim = work / "lib" / "librepro_monitor_shim.so"
    require fileExists(olderShim)

    let tool = work / "evidence-scope-tool"
    let ccRes = run(getEnv("CC", "cc"), @[fixtureC, "-o", tool])
    checkpoint("cc fixture: " & ccRes.output)
    require ccRes.code == 0

    let inputPath = work / "input.txt"
    writeFile(inputPath, "io-mon older-shim fixture\n")
    let missingDir = work / "missing"
    createDir(missingDir)

    # The public host API resolves the shim through `REPRO_MONITOR_SHIM_LIB`
    # (an operator PIN, checked before any discovery candidate), so pinning it
    # here is how the older shim gets injected — no private surface is touched.
    putEnv(ShimLibOverrideEnv, olderShim)
    require findShimLibrary() == olderShim

    proc capture(tag: string; scope: EvidenceScope): MonitorDepFile =
      let depfile = work / (tag & ".iomon")
      let outputPath = work / (tag & ".out")
      removeFile(depfile)
      removeFile(outputPath)
      let res = runMonitored(FsSnoopRequest(
        command: @[tool, inputPath, outputPath, missingDir],
        depFilePath: depfile,
        evidenceScope: scope))
      checkpoint(tag & ": exit=" & $res.exitCode &
        " records=" & $res.depFile.records.len)
      doAssert res.exitCode == 0, tag & ": the fixture failed"
      doAssert fileExists(outputPath), tag & ": the fixture did not run"
      readMonitorDepFile(depfile)

    proc failedLookups(dep: MonitorDepFile): int =
      for rec in dep.records:
        if recordIsFailedExistenceLookup(rec): inc result

    proc successfulLookups(dep: MonitorDepFile): int =
      for rec in dep.records:
        if rec.kind in {mrFileOpen, mrPathProbe, mrDirectoryEnumerate} and
           not recordIsFailedExistenceLookup(rec):
          inc result

    proc captureThroughOlderShimOnly(tag, evidenceValue: string):
        tuple[dep: MonitorDepFile, fragmentBytes: int64] =
      ## Run the fixture under the OLDER shim with NO io-mon host: the shim
      ## writes `.iomon-frag` files directly and nothing on the host side ever
      ## sees an evidence scope. Returns the merged depfile AND the total
      ## fragment bytes, because "the shim did not gate" is a claim about what
      ## reached the TRANSPORT and the bytes are the only direct evidence of it.
      ##
      ## The merge takes NO `observedEvidenceScope` argument, so the host-side
      ## filter cannot have removed anything: whatever is missing here was never
      ## published.
      let fragmentDir = work / ("frag-" & tag)
      removeDir(fragmentDir)
      createDir(fragmentDir)
      let listed = imageListFor(fragmentDir)
      let outputPath = work / (tag & ".out")
      removeFile(outputPath)

      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): env[k] = v
      env["LD_PRELOAD"] = olderShim
      env["REPRO_MONITOR_SHIM_LIB"] = olderShim
      env["REPRO_MONITOR_FRAGMENT_DIR"] = fragmentDir
      env["REPRO_MONITOR_EVIDENCE"] = evidenceValue
      # No `REPRO_MONITOR_DEP_SHM`: the set transport is host-created, so with no
      # host the shim takes the file path — which is what makes the fragment-byte
      # measurement possible at all.

      let res = run(tool, @[inputPath, outputPath, missingDir], env)
      checkpoint(tag & " fixture (rc=" & $res.code & "): " & res.output)
      doAssert res.code == 0, tag & ": the fixture failed: " & res.output
      doAssert fileExists(outputPath), tag & ": the fixture did not run"

      var bytes = 0'i64
      for kind, path in walkDir(fragmentDir):
        if kind == pcFile: bytes += getFileSize(path)

      let depfile = work / (tag & ".iomon")
      removeFile(depfile)
      discard mergeFragments(fragmentDir, depfile, listedImages = listed)
      (readMonitorDepFile(depfile), bytes)

    test "t_the_stand_in_shim_ignores_the_evidence_variable_which_is_what_makes_it_older":
      # THE FOUNDATION OF EVERYTHING BELOW, AND IT WAS MISSING. This file builds
      # its "older shim" by deleting the gate from a copy of this repo. Nothing
      # checked that the deletion CHANGED ANYTHING OBSERVABLE: handing the test a
      # current, gating shim (by not deleting the gate) left all four arms green
      # and the output indistinguishable from baseline, because the old control
      # ran at `esFull`, where a gating shim does not gate either.
      #
      # So the control has to ask the one question the two shims answer
      # differently: TELL IT TO NARROW, with the host out of the call path, and
      # see whether it obeys. A shim built before `REPRO_MONITOR_EVIDENCE`
      # existed cannot obey — it has never heard of the variable.
      let standInNarrow = captureThroughOlderShimOnly("standin-narrow",
        "reads-only")
      checkpoint("stand-in shim-only @ reads-only: records=" &
        $standInNarrow.dep.records.len &
        " failed=" & $failedLookups(standInNarrow.dep) &
        " fragmentBytes=" & $standInNarrow.fragmentBytes)

      # THE ASSERTION. A gating shim publishes ZERO failed lookups here — that is
      # exactly what `tests/linux/test_io_mon_evidence_scope_shim_gate.nim`
      # proves about the real one. This shim must publish them all.
      check failedLookups(standInNarrow.dep) >= 2 * Misses

      # …AND AT THE TRANSPORT, which is where a gate actually shows. Same shim,
      # same command, scope NOT narrowed. MEASURED, both ways, on this fixture:
      #
      #   stand-in (gate deleted)     reads-only 53,476 B  vs  full 53,474 B
      #   stand-in mutated to GATE    reads-only  1,876 B  vs  full 53,474 B
      #
      # A shim that ignores the variable writes the SAME bytes either way (here,
      # within 0.004%); a gating one collapses to 3.5% of them. The factor-of-two
      # floor therefore sits ~14x above what a gating shim produces and ~2x below
      # what this one produces — an enormous margin on the side that matters and
      # no sensitivity to how much the dynamic loader happens to do on this host,
      # since both arms carry the same loader traffic.
      let standInFull = captureThroughOlderShimOnly("standin-full", "full")
      checkpoint("stand-in shim-only @ full: records=" &
        $standInFull.dep.records.len &
        " failed=" & $failedLookups(standInFull.dep) &
        " fragmentBytes=" & $standInFull.fragmentBytes)
      check standInFull.fragmentBytes > 0
      check standInNarrow.fragmentBytes * 2 > standInFull.fragmentBytes

      # ANTI-VACUITY: both arms are real captures of a program that really
      # searched, so the comparison is not between two empty fragment dirs.
      check failedLookups(standInFull.dep) >= 2 * Misses
      check successfulLookups(standInNarrow.dep) > 0

    test "t_the_host_narrows_a_capture_an_older_shim_did_not":
      # ── THE FIXTURE REALLY SEARCHED ─────────────────────────────────────
      # At full evidence the failed lookups are there. NOTE WHAT THIS DOES AND
      # DOES NOT PROVE: it proves the FIXTURE searched, and nothing about the
      # stand-in, because at `esFull` a gating shim does not gate either. The
      # claim that the stand-in does not gate is the case above; without it the
      # narrowed arm's zero below could equally well have come from a shim that
      # gates after all.
      let full = capture("older-full", esFull)
      checkpoint("older shim @ full: failed=" & $failedLookups(full))
      check failedLookups(full) >= 2 * Misses

      # ── AND THE HOST STILL NARROWS IT ───────────────────────────────────
      # Same shim, same command, scope narrowed. The shim published every failed
      # lookup; the depfile must contain none. Only the host-side filter can
      # have done that, and deleting its evidence clause reddens here — the one
      # place in the suite it does.
      let narrow = capture("older-narrow", esReadsOnly)
      checkpoint("older shim @ reads-only: records=" & $narrow.records.len &
        " failed=" & $failedLookups(narrow))
      check failedLookups(narrow) == 0
      check narrow.records.len < full.records.len

      # …without losing what found something, and without moving the grade.
      check successfulLookups(narrow) > 0
      check successfulLookups(narrow) == successfulLookups(full)
      check narrow.completeness == full.completeness
      check narrow.summary.eventLossCount == full.summary.eventLossCount

      # The re-summarise must match the records that survived — the host rewrote
      # the file, so a stale summary would describe a capture that no longer
      # exists.
      check narrow.summary.recordCount == uint64(narrow.records.len)

      # THE STAMP SURVIVES THE HOST'S REWRITE. The filter re-writes the depfile
      # from the kept records; the stamp rides on the backend-profile record,
      # which is META and therefore always kept. If it did not survive, a
      # narrowed capture would go out unmarked.
      check narrow.observedEvidenceScopeStated
      check narrow.observedEvidenceScope == esReadsOnly
      check narrow.observedEvidenceScopeToken == "reads-only"
      check not observedEvidenceScopeCovers(narrow, esFull)
      check not full.observedEvidenceScopeStated

    removeDir(work)

# ----------------------------------------------------------------------
# The breakaway-report block (SEC-743), folded in from
# test_io_mon_breakaway_report_under_interest.nim:
# it needs the same isolation from an outer monitor as this program, and
# one isolated program keeps the CI inventory unchanged.
block breakawayReportUnderInterest:
  # test_io_mon_breakaway_report_under_interest — a breakaway report is judged
  # the same way whatever the event interest, through the real CLI and shim.
  #
  # THE PROPERTY. `docs/contributors/event-interest-filter.md` §6: no interest
  # set can move the grade. A breakaway report that a monitored process wrote is
  # a forgery (`writer.nim`, `reportAuthoredInTree`), and the merge tells who
  # wrote it from the write records in the capture
  # (`types.nim`, `AuthorshipObservations`). Those records sit in two
  # categories: on Linux an `open(2)` for writing is an `mrFileOpen`
  # (`file-reads`) and a stdio `fopen(..., "w")` is an `mrFileWrite`
  # (`file-writes`). So the shims publish them under every interest and the host
  # filter alone removes them, and the merge folds a report only when that holds
  # (`authorshipEvidenceMonitored`).
  #
  # THE ROWS. One out-of-tree daemon serves one file, its own input, to a
  # monitored client over a unix socket. Each row is one writer of the report
  # captured at one interest:
  #
  #   * honest   — the daemon writes the report. It must be trusted at every
  #                interest, so the connection is accounted for and the capture
  #                grades `mcComplete`, as at full interest.
  #   * stdio    — the client forges the report with `fopen(..., "w")`. Its only
  #                write record is an `mrFileWrite`.
  #   * redirect — the client prints the forged report and a shell redirect puts
  #                it in the report directory. Its only write record is the
  #                shell's `mrFileOpen` for writing: the client writes to
  #                descriptor 1, which the shim never records.
  #   * rename   — the client writes the forged report beside the report
  #                directory and renames it into place. The report path is
  #                named only by the rename's destination record, an
  #                `mrFileWrite`.
  #
  # A forged report names a decoy instead of the file the daemon read, and
  # passes every check its own lines can be held to (run id, a monitored client,
  # an observed connection, `complete` with a read). It must be refused at every
  # interest: the connection stays a loss, the capture grades `mcIncomplete`, and
  # the decoy is not folded in.
  #
  # THE DEFECT THIS PINS. A shim gate that dropped the write records by category
  # let the redirect forgery grade `mcComplete` under `--interest file-writes`
  # (and `file-writes,proc`), and the stdio forgery under `--interest file-reads`
  # (and `file-reads,proc`), while the full capture graded `mcIncomplete`. A fold
  # refused whenever `file-writes` was left out closed the second and not the
  # first, and moved the honest row to `mcIncomplete` under `file-reads`.
  #
  # CONTROL. With no report directory given to the capture, the honest
  # client's connection is a loss at full interest although the daemon wrote its
  # report: the honest rows grade `mcComplete` because the report is trusted, not
  # because the connection went unseen.
  #
  # SCOPE. Every row also checks that its depfile holds only the kinds its
  # interest asked for (`recordWanted`): the shims publish the write records under
  # every interest, and the host filter still removes them after the merge.
  #
  # ISOLATED: the CLI runs with `unmonitoredEnv()`, and the file is in
  # `repro.nim`'s `isolatesMonitor` list, so no outer monitor turns the capture
  # into a nested one whose shims are told every category.
  #
  # LINUX-ONLY: the record each writer leaves is the Linux shim's.
  #
  # NO MOCKS. A freshly compiled CLI, the real preload shim built from source,
  # real C fixtures, a real socket, and every grade read back from the `.iomon`
  # bytes the CLI wrote.
  #
  # Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
  # `proc` prints "Check failed" and the enclosing test still reports `[OK]`.
  const
    repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
    hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
    snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
    fixtureDir = repoRoot / "tests" / "fixtures" / "breakaway_report"

  type
    Writer = enum
      wHonest = "honest"
      wStdio = "stdio"
      wRedirect = "redirect"
      wRename = "rename"

    Row = object
      completeness: MonitorCompleteness
      ipcLoss: bool       ## the connection to the daemon is reported as a loss
      decoy: bool         ## the forged report's decoy read was folded in
      served: bool        ## the daemon's input was folded in from a report
      reports: int        ## report files in the directory after the run
      outside: int        ## records of a kind the interest did not ask for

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
        result.add "\n      loss: " & r.detail

  suite "io-mon breakaway report under every event interest (live)":
    when defined(linux):
      # Short: a unix socket path has room for 107 bytes.
      let work = "/tmp" / ("iomon-bri-" & $getCurrentProcessId())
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

      let shimLib = buildPrivateLinuxShim(repoRoot)
      require shimLib.len > 0

      let daemonBin = work / "daemon"
      let clientBin = work / "client"
      for (src, bin) in [(fixtureDir / "daemon.c", daemonBin),
                         (fixtureDir / "client.c", clientBin)]:
        let cc = run(getEnv("CC", "cc"), @[src, "-o", bin])
        checkpoint("cc " & src & ": " & cc.output)
        require cc.code == 0

      let served = work / "served.h"
      writeFile(served, "#define SERVED_BY_THE_DAEMON 1\n")
      let reportDir = work / "reports"
      createDir(reportDir)
      let sock = work / "d.sock"
      let ready = work / "daemon.ready"

      # The daemon is a child of this test, which is not monitored: it is out of
      # every capture's tree.
      let daemon = startProcess(daemonBin, args = @[sock, ready, reportDir],
        options = {poStdErrToStdOut, poParentStreams})
      var waited = 0
      while not (fileExists(ready) and readFile(ready).strip().len > 0) and
          waited < 200:
        sleep(25)
        inc waited
      require fileExists(ready)

      proc capture(tag: string; writer: Writer; interest: string;
                   withReportDir = true): Row =
        for kind, p in walkDir(reportDir):
          if kind == pcFile: removeFile(p)
        let depfile = work / (tag & ".iomon")
        removeFile(depfile)
        # No outer monitor's settings: under `repro test` they would make the
        # CLI host a nested capture whose shims are told every category,
        # whatever `--interest` says (`unmonitoredEnv`; this file is in
        # `repro.nim`'s `isolatesMonitor` list).
        var env = unmonitoredEnv()
        env["REPRO_MONITOR_SHIM_LIB"] = shimLib
        if withReportDir:
          env["IO_MON_BREAKAWAY_REPORT_DIR"] = reportDir
        else:
          env.del("IO_MON_BREAKAWAY_REPORT_DIR")
        let command =
          case writer
          of wHonest: @[clientBin, "honest", sock, served]
          of wStdio: @[clientBin, "stdio", sock, served]
          of wRename: @[clientBin, "rename", sock, served]
          of wRedirect:
            # `; exit $?` keeps the shell from replacing itself with the client:
            # the redirect's open is the shell's, in a child it forked.
            @["sh", "-c", "\"$0\" stdout \"$1\" \"$2\" > \"$3\"; exit $?",
              clientBin, sock, served, reportDir / "forged.io-mon-report"]
        let interestFlag =
          if interest.len > 0: @["--interest", interest] else: @[]
        let cap = run(snoopBin,
          @["run"] & interestFlag & @["--depfile", depfile, "--"] & command, env)
        doAssert cap.code == 0, tag & " capture failed: " & cap.output
        let dep = readMonitorDepFile(depfile)
        result.completeness = dep.completeness
        result.ipcLoss = dep.records.anyIt(it.kind == mrEventLoss and
          IpcPeerLossPrefix in it.detail)
        result.decoy = dep.records.anyIt(it.path.endsWith(".decoy"))
        result.served = dep.records.anyIt(it.path == served and
          "breakaway-daemon-report" in it.detail)
        # The shims publish the write records under every interest; the host
        # filter must still remove them, with every other kind the interest left
        # out, so the depfile holds only what was asked for.
        let asked = parseInterestTokens(interest)
        result.outside = dep.records.countIt(not recordWanted(asked, it.kind))
        for kind, p in walkDir(reportDir):
          if kind == pcFile and p.endsWith(BreakawayReportExt): inc result.reports
        echo "  ", tag, ": completeness=", dep.completeness,
          " records=", dep.records.len, " reports=", result.reports,
          lossSummary(dep)

      const Interests = ["", "file-reads", "file-writes", "file-reads,proc",
                         "file-writes,proc", "proc"]
        ## `""` is the full interest: no `--interest` flag at all.

      proc label(interest: string): string =
        if interest.len == 0: "full" else: interest

      test "control: with no report directory the connection is a loss":
        # The daemon still writes its report; the capture is not told where to
        # look for it.
        let row = capture("control", wHonest, "", withReportDir = false)
        check row.reports == 1
        check row.outside == 0
        check row.ipcLoss
        check row.completeness == mcIncomplete

      test "an honest report is trusted at every interest":
        for interest in Interests:
          let row = capture("honest-" & label(interest), wHonest, interest)
          checkpoint("honest at " & label(interest))
          # Anti-vacuity: the daemon did write a report for this connection, and
          # where reads were asked for, its input is in the capture.
          check row.reports == 1
          check row.outside == 0
          if interest.len == 0 or "file-reads" in interest:
            check row.served
          check not row.ipcLoss
          check row.completeness == mcComplete

      test "a report forged through stdio is refused at every interest":
        for interest in Interests:
          let row = capture("stdio-" & label(interest), wStdio, interest)
          checkpoint("stdio forgery at " & label(interest))
          check row.reports == 1
          check row.outside == 0
          check row.ipcLoss
          check not row.decoy
          check row.completeness == mcIncomplete

      test "a report forged through a shell redirect is refused at every interest":
        for interest in Interests:
          let row = capture("redirect-" & label(interest), wRedirect, interest)
          checkpoint("redirect forgery at " & label(interest))
          check row.reports == 1
          check row.outside == 0
          check row.ipcLoss
          check not row.decoy
          check row.completeness == mcIncomplete

      test "a report forged by a rename into the report directory is refused at every interest":
        for interest in Interests:
          let row = capture("rename-" & label(interest), wRename, interest)
          checkpoint("rename forgery at " & label(interest))
          check row.reports == 1
          check row.outside == 0
          check row.ipcLoss
          check not row.decoy
          check row.completeness == mcIncomplete

      kill(daemon)
      discard daemon.waitForExit()
      daemon.close()
      removeDir(work)
    else:
      test "the breakaway report interest rows are Linux-only":
        check true
