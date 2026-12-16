## test_io_mon_cli_interest_stamp — the capture-scope stamp's WRITE side, graded by a LIVE CAPTURE.
##
## WHY THIS FILE EXISTS, stated bluntly because it is a verification finding and
## not a design preference: the capture-scope stamp shipped with FOUR read-side
## cases over hand-built records and NOTHING at all on the write side. Deleting
## the entire stamp write — the block in `mergeFragments` plus the three
## `normalizeInterest(request.interest)` call sites in `fs_snoop` — left the
## portable suite fully green while the rebuilt CLI reproduced the original false
## complete exactly: `--interest file,proc,lib` graded `mcComplete`, stated no
## scope, and was accepted by a full-scope consumer. A milestone whose whole
## subject is "the depfile must SAY what it was asked to record" cannot be graded
## only on the reading of records someone typed out by hand.
##
## SO THIS IS THE END-TO-END CASE. The REAL CLI runs TWICE on ONE command — once
## at full interest, once narrowed — and the two depfiles it actually wrote must
## state two different scopes, each matching what was requested on the command
## line. That closes the whole chain: `--interest` -> `parseInterestFlag` ->
## `FsSnoopRequest.interest` -> `normalizeInterest` at the merge -> the
## `interest=` token on the backend-profile record -> `readMonitorDepFile` ->
## the consumer's verdict. Nothing in the stamp is graded end to end without it.
##
## NO MOCKS. A freshly compiled CLI binary, the real `LD_PRELOAD`/`DYLD` shim
## built from source, a freshly compiled C fixture doing real file I/O, and every
## assertion read back out of the canonical `.iomon` bytes the CLI wrote.
##
## POSIX (Linux + macOS): the CLI sets up the platform injection itself, so both
## shims are exercised by the same file. The parse-side half — that the flag
## reaches the child's `REPRO_MONITOR_INTEREST` — is
## `tests/portable/test_io_mon_cli_interest_flag.nim`; the library-boundary half
## — that a caller stating no scope is left unstamped — is in
## `tests/portable/test_io_mon_observation_identity_fold.nim`. This file is the
## live middle that neither of those can reach.
##
## Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
## `proc` prints "Check failed" and the enclosing test still reports `[OK]`.

import foreign_preload_isolation

import std/[options, os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  fixtureC = repoRoot / "tests" / "fixtures" / "fs_snoop_tool" / "fs_snoop_tool.c"
  NarrowTokens = "file-reads,path-probes,file-writes"
    ## The narrowing under test — the category split's spelling of what used to be `file`. The
    ## three file categories and nothing else is deliberate: every other
    ## category is then left out of the depfile, and one of them —
    ## `ecProcessTree` — is guaranteed to be present in ANY successful capture
    ## on ANY backend (the monitored root itself emits `mrProcessStart`, which
    ## the shim publishes under every interest and the host filter removes after
    ## the merge). So the record-side half of this case cannot pass by the
    ## narrowing having had nothing to remove, without relying on which optional
    ## hooks a given platform advertises.
    ##
    ## It also keeps the narrowing SAFE in the sense the category split added: the two
    ## completeness-bearing kinds (`mrIpcConnect`, `mrExternalContent`) are no
    ## longer gate-able at all, so this reduction can no longer flip an
    ## `mcIncomplete` capture to `mcComplete`. The grade is reported rather than
    ## asserted here (see the end of the case): that no interest moves it is
    ## the grade-invariance block of
    ## `test_io_mon_dep_identity_scope.nim`'s subject.
  NarrowInterest = {ecFileReads, ecPathProbes, ecFileWrites}
  LegacyNarrowTokens = "file"
    ## The pre-split spelling of exactly that set, still accepted on the command
    ## line. The live arm below proves an old command line reaches the same
    ## capture — and that the depfile records it in TODAY's vocabulary.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

suite "io-mon CLI capture-scope stamp (live)":
  let work = getTempDir() / ("io-mon-cli-scope-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let snoopBin = work / "io-mon"

  # Built at suite scope so both halves of the comparison run against ONE
  # binary and ONE shim — two builds could differ, and then a stamp difference
  # would not be evidence about the flag.
  #
  # `--nimcache` is passed EXPLICITLY. Nim's object names are project-relative,
  # so two builds of the same project source from different drivers share
  # `~/.cache/nim/<project>_d` and the second can die with `ld: final link
  # failed: bad value`. A private cache dir costs a cold build and removes the
  # interaction entirely.
  let cliBuild = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"),
    "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin,
    snoopSrc])
  checkpoint("nim c io_mon_snoop: " & cliBuild.output)
  require cliBuild.code == 0
  require fileExists(snoopBin)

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
  writeFile(inputPath, "io-mon capture-scope stamp fixture\n")

  proc capture(tag: string; interestFlag: seq[string]): MonitorDepFile =
    ## One live capture of THE SAME command through the real CLI, differing only
    ## in the `--interest` flag. Returns the depfile as read back from the bytes
    ## the CLI wrote, never the in-process value — a consumer only ever sees the
    ## file.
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
    checkpoint(tag & " run (rc=" & $cap.code & "): " & cap.output)
    doAssert cap.code == 0, tag & " capture failed: " & cap.output
    doAssert fileExists(outputPath), tag & ": the monitored command did not run"
    readMonitorDepFile(depfile)

  proc categoryCount(dep: MonitorDepFile; category: EventCategory): int =
    for r in dep.records:
      let c = categoryOf(r.kind)
      if c.isSome and c.get == category: inc result

  test "t_two_captures_of_one_command_state_the_two_scopes_they_were_asked_for":
    let full = capture("full", @[])
    let narrow = capture("narrow", @["--interest", NarrowTokens])

    # ── ANTI-VACUITY FIRST ──────────────────────────────────────────────────
    # Both captures have to be real captures, or "the stamps differ" would be a
    # statement about two empty files. The monitored command's input read is the
    # thing this CLI exists to record, and it must be there in BOTH arms —
    # narrowing to `file` removes other categories, never the file dependencies.
    template capturedTheInput(dep: MonitorDepFile): bool =
      dep.records.anyIt(it.path.len > 0 and inputPath in it.path and
        (it.observationKind == moFileOpen or it.observationKind == moFileRead))
    checkpoint("full records=" & $full.records.len &
      " narrow records=" & $narrow.records.len)
    check capturedTheInput(full)
    check capturedTheInput(narrow)

    # ── THE STAMPS ──────────────────────────────────────────────────────────
    # THE HEADLINE. Two runs of one command, two scopes, and the file says which
    # one it was. Deleting the stamp write (in `mergeFragments`, or the
    # `normalizeInterest(request.interest)` argument at any `fs_snoop` call site)
    # leaves both files stating nothing, and every check in this block reddens.
    check full.observedInterestStated
    check narrow.observedInterestStated
    check full.observedInterest != narrow.observedInterest

    # …and each states the scope it was actually asked for. The CLI always
    # states one: an absent `--interest` is `FullInterest`, which is a claim the
    # capture really can make, not a silence.
    check full.observedInterest == FullInterest
    check narrow.observedInterest == NarrowInterest
    check narrow.observedInterestTokens == NarrowTokens

    # ── THE CONSUMER'S VERDICT, which is the point of stating it at all ─────
    # The two files are now distinguishable by a consumer, which they were not
    # before the stamp: both used to report the scope as absent and both were
    # accepted by a full-scope consumer.
    check observedInterestCovers(full, FullInterest)
    check not observedInterestCovers(narrow, FullInterest)
    # …while a consumer that only needs file dependencies accepts both. Trust
    # here is a partial order, not a partition: full-scope evidence is strictly
    # stronger than narrowed evidence.
    check observedInterestCovers(full, NarrowInterest)
    check observedInterestCovers(narrow, NarrowInterest)

    # ── AND THE NARROWING REALLY HAPPENED ───────────────────────────────────
    # The stamp must describe the RESULT, not merely echo the request. The
    # monitored root emits `mrProcessStart` on every backend, so the full arm has
    # process-tree records to lose and the narrow arm must have lost them.
    # Counted as the shim's `mrProcessStart` records, not as the category:
    # the merge's synthetic `mrProcessSpawn` naming the root
    # (`io-mon-root-spawn`) is in that category too, so `> 0` over the category
    # would hold with no shim record at all.
    let fullProc = categoryCount(full, ecProcessTree)
    let fullStarts = full.records.countIt(it.kind == mrProcessStart and
      it.osPid != 0)
    let narrowProc = categoryCount(narrow, ecProcessTree)
    checkpoint("process-tree records: full=" & $fullProc &
      " (process starts " & $fullStarts & ") narrow=" & $narrowProc)
    check fullStarts >= 1
    check narrowProc == 0
    # Nothing outside the requested scope survives in the narrowed depfile, for
    # any category — the host-side filter's own contract, asserted against a real
    # file rather than against the filter's source.
    for category in EventCategory:
      if category notin NarrowInterest:
        check categoryCount(narrow, category) == 0

    # The two GRADES are reported here and asserted elsewhere. No interest set
    # can move the grade (event-interest-filter.md §6): the shim publishes every
    # kind a loss or the grade is derived from under every interest, the
    # LIFECYCLE kinds and the AUTHORSHIP records included, so the narrowed
    # capture grades as the full one does.
    # the grade-invariance block of
    # `test_io_mon_dep_identity_scope.nim` asserts that live, and
    # the breakaway-report block of
    # `tests/linux/test_io_mon_evidence_scope_older_shim.nim` for a tree
    # that talks to a reporting daemon; this file asserts the SCOPE the stamp
    # states.
    checkpoint("completeness: full=" & $full.completeness &
      " narrow=" & $narrow.completeness)

  test "t_a_pre_DA5_command_line_captures_the_same_thing_and_stamps_the_new_names":
    # The category split, LIVE. The alias is a read-side vocabulary, and the only way to know
    # it survives the whole chain — argv -> `parseInterestFlag` ->
    # `FsSnoopRequest.interest` -> `REPRO_MONITOR_INTEREST` -> the shim's gate ->
    # `mergeFragments`' stamp -> the bytes on disk — is to run the real binary
    # with the old spelling and read the file it wrote.
    #
    # TWO CLAIMS, and the second is the one an in-memory test cannot make: the
    # depfile must state the CURRENT tokens, not the ones the operator typed.
    # A stamp echoing `file` would be a claim in a vocabulary that no longer
    # describes what was captured, and a reader resolving it through the alias
    # would get the right set by accident rather than by record.
    let legacy = capture("legacy", @["--interest", LegacyNarrowTokens])
    check legacy.observedInterestStated
    check legacy.observedInterest == NarrowInterest
    check legacy.observedInterestTokens == NarrowTokens
    check legacy.observedInterestTokens != LegacyNarrowTokens
    # …and the capture is a real one, narrowed exactly as the new spelling is.
    check legacy.records.anyIt(it.path.len > 0 and
      (it.observationKind == moFileOpen or it.observationKind == moFileRead))
    check categoryCount(legacy, ecProcessTree) == 0
    for category in EventCategory:
      if category notin NarrowInterest:
        check categoryCount(legacy, category) == 0

  test "t_a_narrowed_capture_can_no_longer_gate_away_a_completeness_bearing_kind":
    # THE DEFECT THE CATEGORY SPLIT CLOSED, graded on a real capture rather than on the
    # predicate. Before the split, `--interest file,proc,lib` gated `ecIpc` and
    # `ecNonDeterminism`, which deleted the `mrIpcConnect` / `mrExternalContent`
    # records BEFORE `mergeFragments` could derive a synthetic `mrEventLoss`
    # from them — measured on Linux with one out-of-tree `socat` peer as
    # `mcIncomplete`/1 loss going to `mcComplete`/0 losses.
    #
    # Those kinds are now ungate-able, so the narrowest interest a caller can
    # express still carries them. Asserted as the host filter's behaviour over a
    # REAL narrowed depfile: the filter drops every category not asked for, and
    # these kinds have no category to be not-asked-for.
    let narrow = capture("nogate", @["--interest", NarrowTokens])
    checkpoint("narrow records=" & $narrow.records.len)
    for r in narrow.records:
      if r.kind in {mrIpcConnect, mrExternalContent, mrEventLoss,
                    mrBackendProfile, mrCapabilityGap}:
        check categoryOf(r.kind).isNone
    # The structural statement, independent of whether this host's command
    # happened to produce such a record: nothing the filter can drop is
    # completeness-bearing.
    for kind in [mrIpcConnect, mrExternalContent, mrEventLoss]:
      check categoryOf(kind).isNone
      check recordWanted(NarrowInterest, kind)
    # The backend-profile record survived the narrowing — it is META, and the
    # stamp rides on it, so its survival is load-bearing for the case above.
    check narrow.records.anyIt(it.kind == mrBackendProfile)


  test "t_the_env_channels_back_compat_padding_never_reaches_the_bytes":
    # The env value the host hands the child carries the pre-split spellings
    # behind a `legacy-padding` fence, so a shim built before the split does not
    # gate away every file record. The DEPFILE must carry none of that: a stamp
    # is a claim a consumer compares against its requirement, and a legacy
    # spelling in it would let an old consumer read a narrowed capture as wider
    # than it is.
    #
    # Live, on the bytes, because the two encoders are one line apart in
    # `childEnv` and swapping them is exactly the edit this refuses.
    for tag, flag in {"padfull": newSeq[string](),
                      "padnarrow": @["--interest", NarrowTokens]}.items:
      let dep = capture(tag, flag)
      checkpoint(tag & " stamp: " & dep.observedInterestTokens)
      check dep.observedInterestStated
      check LegacyPaddingToken notin dep.observedInterestTokens
      for legacy in LegacyEventCategory:
        let tok = legacyInterestToken(legacy)
        # `proc` and `lib` are CURRENT tokens as well; only the three
        # legacy-only spellings must be absent.
        if tok notin dep.observedInterestTokens.split(',') or
           tok in ["proc", "lib"]:
          continue
        check false                       # a legacy-only spelling in the stamp
      check dep.observedInterest == parseInterestTokens(dep.observedInterestTokens)


  removeDir(work)
