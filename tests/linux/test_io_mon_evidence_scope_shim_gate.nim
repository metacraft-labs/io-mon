## test_io_mon_evidence_scope_shim_gate — the evidence-scope gate WHERE IT PAYS, isolated.
##
## THE HOST FILTER ALONE WOULD PASS EVERY OTHER TEST IN THIS MILESTONE. A
## `reads-only` capture that publishes every failed lookup and then deletes them
## at the merge produces byte-identical evidence to one that never published
## them — and saves NOTHING, which is the entire point of a mode that exists to
## measure what records cost. So the shim gate needs a grade that the host filter
## cannot supply, and this file is it.
##
## HOW THE HOST IS TAKEN OUT OF THE PICTURE: the fixture runs under the real
## `LD_PRELOAD` shim with `REPRO_MONITOR_FRAGMENT_DIR` set BY HAND and no io-mon
## host anywhere — the same direct-injection capture path the macOS suite uses.
## The merge is then plain `mergeFragments(dir, out)` with NO scope argument, so
## `collectMonitorEvidence`'s host-side filter is not merely unused, it is
## UNREACHABLE from this program: nothing here calls `runMonitored`,
## `finishMonitor` or anything else that reaches it. Whatever is missing from
## the result was never emitted.
##
## Say UNREACHABLE and not "not compiled in", which an earlier draft of this
## line said and which is FALSE: this file does `import io_mon`, the umbrella
## module re-exports `fs_snoop`, and the object really is in the link —
## measured, 2 of 42 objects in this test's nimcache. (Checking that requires
## knowing Nim ROT13-ENCODES nimcache object names, so `fs_snoop` is on disk as
## `sf_fabbc`; a literal grep for the module name matches nothing in any build
## and so "proves" absence for everything.) Reachability is the property that
## matters here and it is the one that holds.
##
## The two arms differ ONLY in `REPRO_MONITOR_EVIDENCE`, so the difference is
## attributable to the shim's gate and to nothing else — not to the flag parser,
## not to the child-environment composer, not to the merge.
##
## LINUX-ONLY, and not by accident: the gate lives in `linux_preload.nim`'s
## `emitRecord`. The macOS and Windows shims deliberately do NOT gate — they are
## the "older shim that ignores the variable" case the host filter exists to
## cover, and `tests/posix/test_io_mon_cli_evidence_scope.nim` grades the result
## on every POSIX arm.
##
## NO MOCKS. A real shim built from source, a real C fixture performing real
## syscalls with known results, real `.iomon-frag` bytes, and the real merge.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, unittest]
import monitor_image_list

import io_mon
import build_test_shim
import std/[options, strutils]
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  fixtureC = repoRoot / "tests" / "fixtures" / "evidence_scope_tool" /
    "evidence_scope_tool.c"
  Misses = 200
    ## Must match `EVIDENCE_SCOPE_MISSES` in the fixture. The fixture performs
    ## this many failed opens AND this many failed probes, so the full arm owes
    ## at least `2 * Misses` failed existence lookups — a margin no amount of
    ## loader noise can supply by accident.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

suite "io-mon evidence-scope gate in the shim (Linux)":
  when defined(linux):
    let work = getTempDir() / ("io-mon-evidence-shim-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    # ONE shim and ONE fixture binary for both arms: two builds could differ,
    # and then a record-count difference would not be evidence about the flag.
    # Own both the library and compiler cache; another fixture may relink the
    # shipping library while any of the four captures below is starting.
    let shimLib = buildPrivateLinuxShim(repoRoot)
    require shimLib.len > 0

    let tool = work / "evidence-scope-tool"
    let ccRes = run(getEnv("CC", "cc"), @[fixtureC, "-o", tool])
    checkpoint("cc fixture: " & ccRes.output)
    require ccRes.code == 0

    let inputPath = work / "input.txt"
    writeFile(inputPath, "io-mon evidence-scope fixture\n")
    let missingDir = work / "missing"
    createDir(missingDir)

    proc captureThroughShimOnly(tag, evidenceValue: string):
        tuple[dep: MonitorDepFile, fragmentBytes: int64] =
      ## Run the fixture under the shim with NO io-mon host: the shim writes
      ## `.iomon-frag` files directly and nothing on the host side ever sees an
      ## evidence scope. Returns the merged depfile AND the total fragment
      ## bytes, because "the record was never published" is a claim about the
      ## TRANSPORT and the bytes are the only direct evidence of it.
      let fragmentDir = work / ("frag-" & tag)
      removeDir(fragmentDir)
      createDir(fragmentDir)
      let listed = imageListFor(fragmentDir)
      let outputPath = work / (tag & ".out")
      removeFile(outputPath)

      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): env[k] = v
      env["LD_PRELOAD"] = shimLib
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib
      env["REPRO_MONITOR_FRAGMENT_DIR"] = fragmentDir
      env["REPRO_MONITOR_EVIDENCE"] = evidenceValue
      # No REPRO_MONITOR_DEP_SHM: the set transport is host-created, so with no
      # host the shim takes the file path. That is what makes the fragment-byte
      # measurement below possible at all.

      let res = run(tool, @[inputPath, outputPath, missingDir], env)
      checkpoint(tag & " fixture (rc=" & $res.code & "): " & res.output)
      doAssert res.code == 0, tag & ": the fixture failed: " & res.output
      doAssert fileExists(outputPath), tag & ": the fixture did not run"

      var bytes = 0'i64
      for kind, path in walkDir(fragmentDir):
        if kind == pcFile: bytes += getFileSize(path)

      let depfile = work / (tag & ".iomon")
      removeFile(depfile)
      # NO `observedEvidenceScope` ARGUMENT. The host-side filter is not in this
      # call path, so nothing here can remove a record the shim published.
      discard mergeFragments(fragmentDir, depfile, listedImages = listed)
      (readMonitorDepFile(depfile), bytes)

    proc failedLookups(dep: MonitorDepFile): int =
      for rec in dep.records:
        if recordIsFailedExistenceLookup(rec): inc result

    proc successfulLookups(dep: MonitorDepFile): int =
      for rec in dep.records:
        if rec.kind in {mrFileOpen, mrPathProbe, mrDirectoryEnumerate} and
           not recordIsFailedExistenceLookup(rec):
          inc result

    test "t_the_shim_never_publishes_a_failed_lookup_under_reads_only":
      let full = captureThroughShimOnly("full", "full")
      let narrow = captureThroughShimOnly("narrow", "reads-only")

      # ── ANTI-VACUITY ────────────────────────────────────────────────────────
      # Both arms must be real captures of a program that really searched, or
      # the comparison is between two empty files. The fixture returns non-zero
      # if any of its "absent" paths turns out to exist, so a full arm carrying
      # `2 * Misses` failed lookups is the fixture's behaviour, not an artefact.
      checkpoint("full records=" & $full.dep.records.len &
        " failed=" & $failedLookups(full.dep) &
        " fragmentBytes=" & $full.fragmentBytes)
      checkpoint("narrow records=" & $narrow.dep.records.len &
        " failed=" & $failedLookups(narrow.dep) &
        " fragmentBytes=" & $narrow.fragmentBytes)
      check failedLookups(full.dep) >= 2 * Misses

      # ── THE GATE ────────────────────────────────────────────────────────────
      # Not one failed lookup reached the fragments. Deleting the gate in
      # `emitRecord` reddens here and NOWHERE ELSE in the suite, because every
      # other case reads a depfile the host filter has already corrected.
      check failedLookups(narrow.dep) == 0
      check narrow.dep.records.len < full.dep.records.len

      # ── AND THE COST REALLY WAS SAVED ───────────────────────────────────────
      # The bytes, not just the record count. A gate that published and then
      # filtered would leave these two equal — and would make `--evidence`
      # useless for the measurement it exists to perform. THIS IS THE SOLE
      # GRADER OF THE EVIDENCE SCOPE'S CENTRAL CLAIM (that the cost is saved at the
      # TRANSPORT), so it is graded in two independent dimensions rather than
      # with one loose inequality.
      #
      # THE BOUND THAT WAS HERE ADMITTED A FACTOR OF 2 while the measured fact
      # is a factor of 29 on this host (54,678 -> 1,880 fragment bytes; 83,546 ->
      # 2,172 on the reviewer's, the absolute numbers moving with path lengths
      # and loader traffic while the ratio does not). Between 2 and 29 sits every
      # PARTIAL gate — one that stopped gating one of the two failed-lookup kinds
      # — and "the gate degrading" is exactly that shape.
      #
      # TWO BOUNDS, AND THEY CATCH DIFFERENT FAILURES. Stating which is which
      # matters, because neither alone is the claim:
      #
      # (1) THE RATIO — THE DEGRADATION DETECTOR, an ORDER OF MAGNITUDE rather
      # than a factor of two. Both arms carry the SAME successful records, so the
      # ratio is `1 + failedBytes/successfulBytes` and is insensitive to scale.
      # MEASURED: 29.1 here, so the bound has 2.9x of headroom. MEASURED AGAINST
      # A PARTIAL GATE (the shim mutated to gate `mrPathProbe` but publish failed
      # `mrFileOpen`s): 28,280 vs 54,858 — a ratio of 1.94, which this rejects by
      # 14x. The old `div 2` bound rejected that same mutation by **3.1%**
      # (28,280 against a threshold of 27,429), and a slightly hungrier partial
      # gate — probes plus half the failed opens, ~15 KB — would have passed it
      # outright while still failing this one by 10x.
      check narrow.fragmentBytes * 10 < full.fragmentBytes
      # (2) THE ABSOLUTE FLOOR — THE ENVIRONMENT-INDEPENDENCE ANCHOR, so that (1)
      # is not the only thing standing between this milestone and a green on a
      # host whose loader traffic swamps the fixture. The fixture performs
      # `2 * Misses` failed lookups on DISTINCT paths of a KNOWN shape
      # (`<missing-dir>/absent-open-0000.h`), and each such record must occupy at
      # least its PATH in the fragment, before any per-record header. So the
      # saving is bounded below by a quantity THIS TEST OWNS and the dynamic
      # loader cannot touch. MEASURED: 52,798 bytes saved against a floor of
      # 24,000 — conservative by 2.2x precisely because it counts only the path
      # bytes of the records it is entitled to count. It deliberately does NOT
      # catch the partial gate above (26,578 saved still clears 24,000); that is
      # (1)'s job, and this one's job is to hold when (1)'s denominator moves.
      const MissPathSuffixBytes = "/absent-open-0000.h".len
      let droppedPathBytes = int64(2 * Misses) *
        int64(missingDir.len + MissPathSuffixBytes)
      checkpoint("bytes saved=" & $(full.fragmentBytes - narrow.fragmentBytes) &
        " floor from the fixture's own paths=" & $droppedPathBytes)
      check full.fragmentBytes - narrow.fragmentBytes >= droppedPathBytes

      # ── WITHOUT LOSING THE SUCCESSFUL LOOKUPS ───────────────────────────────
      # The fixture opens and stats its input on both arms. If the gate were
      # dropping by KIND rather than by RESULT these would go too — which is
      # exactly what a probes-category gate does (measured: 2,066 successful
      # probes discarded on one `nim c`).
      check successfulLookups(narrow.dep) > 0
      check successfulLookups(narrow.dep) == successfulLookups(full.dep)
      check inputPath in narrow.dep.records.mapIt(it.path)

      # ── AND WITHOUT MOVING THE GRADE ────────────────────────────────────────
      # A narrowing is the operator asking a narrower question. The gate cannot
      # drop a loss marker — `recordIsFailedExistenceLookup` answers false for
      # every META kind by construction — so the two arms must grade alike.
      check narrow.dep.completeness == full.dep.completeness
      check narrow.dep.summary.eventLossCount == full.dep.summary.eventLossCount

      # ── THE ENV CHANNEL'S BACK-COMPAT RULE ──────────────────────────────────
      # A shim told NOTHING writes everything down, exactly as it did before
      # this variable existed. Without this, adding the variable would silently
      # change every capture that predates it.
      let silent = captureThroughShimOnly("silent", "")
      check failedLookups(silent.dep) >= 2 * Misses

      # …and a scope token this shim cannot name also records everything. The
      # host filter is the source of truth for the RESULT, so an older shim
      # meeting a newer host's token must err toward capturing MORE.
      let future = captureThroughShimOnly("future", "writes-only")
      check failedLookups(future.dep) >= 2 * Misses

    removeDir(work)

# ----------------------------------------------------------------------
# The lifecycle-shim-gate block (SEC-743), folded in from
# test_io_mon_lifecycle_shim_gate.nim:
# it needs the same isolation from an outer monitor as this program, and
# one isolated program keeps the CI inventory unchanged.
block lifecycleShimGate:
  # test_io_mon_lifecycle_shim_gate — the Linux shim publishes the process
  # lifecycle records under an interest value that leaves out `proc`.
  #
  # WHY A TEST WITH NO HOST. A host built from this tree always names `proc` in
  # the `REPRO_MONITOR_INTEREST` value it hands the child (`interestToShimTokens`,
  # `shimInterest`), so no capture through `io-mon run` or `runMonitored` ever
  # shows the shim a value without it. The gate's LIFECYCLE exemption
  # (`shimRecordWanted`, asked at `publishRecord` in `linux_preload.nim`) is
  # therefore invisible to every test that goes through a host:
  # the grade-invariance block of
  # `tests/posix/test_io_mon_dep_identity_scope.nim` still passes
  # with the gate alone reverted. Yet the exemption is the only protection when
  # the value is written by something else, such as an older io-mon host or a
  # host that sets the variable itself
  # (docs/contributors/event-interest-filter.md §4).
  #
  # So this file sets the value BY HAND: the real `LD_PRELOAD` shim with
  # `REPRO_MONITOR_FRAGMENT_DIR` and `REPRO_MONITOR_INTEREST=file-reads`, and no
  # io-mon host anywhere. The merge is `mergeFragments` with the spawned root's
  # pid as `expectedRootPid`, as a launcher passes it, and no host filter runs
  # after it, so every record in the result is one the shim published.
  #
  # The two arms differ only in `REPRO_MONITOR_INTEREST`. With the exemption,
  # the narrowed arm carries the root's `mrProcessStart` and grades as the full
  # arm does. With the gate asking `recordWanted` instead, the root guard finds no
  # process-start for the root and the narrowed arm grades `mcIncomplete`
  # ("spawn child missing process-start").
  #
  # ANTI-VACUITY. A shim that ignored the variable would pass the checks above
  # trivially. The fixture is dynamically linked, and the narrowed arm must carry
  # no library-load record where the full arm carries some: the shim did read the
  # value and narrowed by it.
  #
  # THE WRITE RECORDS TOO. The fixture writes its output through stdio, which
  # the shim records as an `mrFileWrite`. The value leaves out `file-writes`, and
  # the narrowed arm must still carry that write: the merge tells who wrote a
  # breakaway report from these records (`AuthorshipObservations`), so the gate
  # publishes them under every interest, exactly as it does the lifecycle kinds.
  #
  # SPAWN AND EXEC TOO. The fixture alone neither forks nor execs, so the
  # first case sees only `mrProcessStart`: a gate that exempted that one kind
  # would pass it. The second case runs the same fixture through a launcher
  # (`tests/fixtures/spawn_exec/spawn_exec.c`) that forks a child which execs
  # it, and requires, under the narrowed value, the launcher's `mrProcessSpawn`
  # naming the child (`childOsPid`), the child's `mrProcessExec`, and the
  # exec'd image's `mrProcessStart`.
  #
  # ISOLATED: the children get `unmonitoredEnv()`, and this file is in
  # `repro.nim`'s `isolatesMonitor` list, so no outer monitor's shim or
  # `REPRO_MONITOR_*` settings reach the shim under test.
  #
  # LINUX-ONLY: the macOS shim asks the same predicate at `emitRecord`, but the
  # direct-injection path used here is the Linux preload's.
  #
  # NO MOCKS. A real shim built from source, the real C fixture of the posix
  # grade test, real `.iomon-frag` bytes and the real merge.
  #
  # Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
  # `proc` prints "Check failed" and the enclosing test still reports `[OK]`.
  const
    repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
    fixtureC = repoRoot / "tests" / "fixtures" / "fs_snoop_tool" / "fs_snoop_tool.c"
    launcherC = repoRoot / "tests" / "fixtures" / "spawn_exec" / "spawn_exec.c"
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

      let launcher = work / "spawn-exec"
      let ccLauncher = run(getEnv("CC", "cc"), @[launcherC, "-o", launcher])
      checkpoint("cc launcher: " & ccLauncher.output)
      require ccLauncher.code == 0

      let inputPath = work / "input.txt"
      writeFile(inputPath, "io-mon lifecycle shim gate fixture\n")

      proc captureThroughShimOnly(tag, interestValue: string;
                                  throughLauncher = false):
          tuple[dep: MonitorDepFile, rootPid: uint64, output: string] =
        ## Run the fixture under the shim with NO io-mon host, the interest value
        ## set by hand (`""`: not set at all), and merge what the shim wrote with
        ## the root's pid as `expectedRootPid`. With `throughLauncher`, the root
        ## is the spawn/exec launcher and the fixture runs as its exec'd child.
        let fragmentDir = work / ("frag-" & tag)
        removeDir(fragmentDir)
        createDir(fragmentDir)
        # The run's image list, as a launcher writes it (SEC-747): without one a
        # recording shim grades the run incomplete. It names the C runtime the
        # fixtures were built against too, which need not be the one this
        # test program runs on (under a build system's own toolchain).
        let listed = imageListFor(fragmentDir,
          toolchainRuntimeOf(tool) & toolchainRuntimeOf(launcher))
        let outputPath = work / (tag & ".out")
        removeFile(outputPath)

        # `unmonitoredEnv` drops LD_PRELOAD and every REPRO_MONITOR_* variable,
        # so the shim under test is the only one, nothing makes this a nested
        # capture, and there is no REPRO_MONITOR_DEP_SHM: with no host there is
        # no set, and the shim takes the file transport.
        var env = unmonitoredEnv()
        env["LD_PRELOAD"] = shimLib
        env["REPRO_MONITOR_SHIM_LIB"] = shimLib
        env["REPRO_MONITOR_FRAGMENT_DIR"] = fragmentDir
        # A complete capture route: an exec'd child whose environment names a
        # fragment directory without a session reports a malformed route (a
        # loss), as a host's child never would.
        env["REPRO_MONITOR_SESSION"] = "lifecycle-shim-gate-" & tag
        if interestValue.len > 0:
          env["REPRO_MONITOR_INTEREST"] = interestValue

        let (cmd, args) =
          if throughLauncher: (launcher, @[tool, inputPath, outputPath])
          else: (tool, @[inputPath, outputPath])
        let p = startProcess(cmd, args = args, env = env,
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
        discard mergeFragments(fragmentDir, depfile, expectedRootPid = rootPid,
          listedImages = listed)
        result = (readMonitorDepFile(depfile), rootPid, output)
        echo "  ", tag, ": completeness=", result.dep.completeness,
          " records=", result.dep.records.len, lossSummary(result.dep)

      template hasRootStart(c: untyped): bool =
        c.dep.records.anyIt(it.kind == mrProcessStart and it.osPid == c.rootPid)

      proc launchedChild(output: string): uint64 =
        ## The child pid the launcher printed ("child=<pid>"), 0 when absent.
        for line in output.splitLines:
          if line.startsWith("child="):
            return uint64(parseInt(line["child=".len .. ^1].strip))
        0

      template spawnedChild(c: untyped; child: uint64): bool =
        c.dep.records.anyIt(it.kind == mrProcessSpawn and
          it.osPid == c.rootPid and it.childOsPid == child)

      template childExeced(dep: MonitorDepFile; child: uint64): bool =
        dep.records.anyIt(it.kind == mrProcessExec and it.osPid == child)

      template childStarted(dep: MonitorDepFile; child: uint64): bool =
        dep.records.anyIt(it.kind == mrProcessStart and it.osPid == child)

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
        check full.dep.completeness == mcComplete
        check narrow.dep.completeness == full.dep.completeness

      test "t_a_value_without_proc_still_publishes_spawn_exec_and_the_childs_start":
        let full = captureThroughShimOnly("launch-full", "",
          throughLauncher = true)
        let narrow = captureThroughShimOnly("launch-file-reads", "file-reads",
          throughLauncher = true)
        let fullChild = launchedChild(full.output)
        let narrowChild = launchedChild(narrow.output)
        require fullChild != 0
        require narrowChild != 0

        # Anti-vacuity: the full arm carries each lifecycle record of the
        # launch, and the narrowed arm's library loads are gone, so the shim
        # read the narrowed value.
        check spawnedChild(full, fullChild)
        check childExeced(full.dep, fullChild)
        check childStarted(full.dep, fullChild)
        check full.dep.completeness == mcComplete
        check libraryRecords(full.dep) > 0
        check libraryRecords(narrow.dep) == 0

        # THE GATE, for every LIFECYCLE kind: `proc` is not in the value, and the
        # launcher's spawn naming the child, the child's exec and the exec'd
        # image's start are all there.
        check hasRootStart(narrow)
        check spawnedChild(narrow, narrowChild)
        check childExeced(narrow.dep, narrowChild)
        check childStarted(narrow.dep, narrowChild)
        check not rootGuardFired(narrow.dep)
        check narrow.dep.completeness == full.dep.completeness

      removeDir(work)
