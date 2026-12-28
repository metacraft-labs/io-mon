## The Linux Nix leg of CI provides every fixture the Linux tests can skip
## without, and makes each such skip a failure.
##
## WHY.  Some Linux cases need something a host may lack: an unprivileged
## user namespace (`tests/helpers/userns_requirement.nim`) or a btrfs the
## user can write (the shared-device suite of
## `tests/linux/test_io_mon_image_exemption_by_identity.nim`).  Without it
## they skip, which is right on a developer's host and wrong in CI, where the
## lane exists to check them.  Each such test reads a switch named
## `IO_MON_REQUIRE_<WHAT>` or `IO_MON_TEST_REQUIRE_<WHAT>`; set to `1`, the
## missing fixture fails the case and names the cause.  The six btrfs cases
## skipped on every Linux CI run while the namespace cases were already
## required: the workflow set one switch and not the other, and nothing
## compared the switches the tests read with the ones CI sets.  This test is
## that comparison.
##
## WHAT THIS CHECKS, in `.github/workflows/ci.yml`'s `test` job:
##   [1] every `IO_MON_REQUIRE_*` / `IO_MON_TEST_REQUIRE_*` name that a Nim
##       source under `tests/` reads as a string literal is written as
##       `<NAME>=1` to `$GITHUB_ENV` by a step that runs on every Linux Nix
##       leg, before the step that runs the tests (`Run tests`);
##   [2] a step that runs on every Linux Nix leg runs
##       `scripts/ci_provide_btrfs.sh` before `Run tests`, so the required
##       btrfs exists;
##   [3] likewise `scripts/ci_provide_subordinate_ids.sh`, so the required
##       subordinate ids exist and can be mapped;
##   [4] a step that runs that script with `--provide`, which changes the
##       runner (sudo, /etc/subuid, packages), runs only on GitHub-hosted
##       runners: its `if:` requires `runner.environment == 'github-hosted'`.
##       There is such a step, or the check would pass on nothing.
## "Runs on every Linux Nix leg" means its `if:` is exactly one of
## `LinuxNixConditions`: a step limited to GitHub-hosted runners, to the
## Reprobuild flavour or to one OS other than Linux does not count.
##
## CONTROLS.  The scan must find both switches this repository has today,
## the job must have a `Run tests` step, and the step reader is run over a
## workflow held in memory: a switch set after `Run tests`, set to 0, set
## in a commented-out line or under a hosted-only `if:` must not count, and
## a correct one must.
##
## Limits, on purpose: a textual check of one job.  It does not prove that
## GitHub selects a runner for the leg, or that the two scripts succeed
## there; the suites that need their fixtures fail in that leg if they do not.
##
## NO MOCKS: the real workflow and the real test sources of this checkout.
## The in-memory workflow is a control for the step reader, not a stand-in for
## the real one.

import foreign_preload_isolation

import std/[os, re, strutils, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  Workflow = repoRoot / ".github" / "workflows" / "ci.yml"
  TestJob = "test"
  RunTestsStep = "Run tests"
  BtrfsFixtureScript = "scripts/ci_provide_btrfs.sh"
  SubIdsFixtureScript = "scripts/ci_provide_subordinate_ids.sh"
  ProvideFlag = "--provide"
  HostedOnly = "runner.environment == 'github-hosted'"
    ## A step that changes the runner must carry this in its `if:`.
  LinuxNixConditions = [
    "runner.os == 'Linux'",
    "runner.os == 'Linux' && matrix.env == 'nix'",
    "matrix.env == 'nix' && runner.os == 'Linux'",
  ]
    ## `if:` values under which a step runs on every Linux leg of the Nix
    ## flavour (and possibly on others).
  KnownSwitches = ["IO_MON_TEST_REQUIRE_USERNS", "IO_MON_REQUIRE_BTRFS"]
    ## Switches the scan must find, or its verdict is vacuous.

type
  Step = object
    name: string
    cond: string          ## The step's `if:` value, "" when it has none.
    lines: seq[string]    ## Its lines, comment lines removed.

proc jobSteps(workflow, job: string): seq[Step] =
  ## The steps of `job` (a key under `jobs:`, indented two spaces), in order.
  ## A step starts at a `- name:` or `- uses:` item six spaces in; a line
  ## whose first non-space character is `#` is dropped.
  var inJob = false
  for raw in workflow.splitLines():
    if raw.strip().startsWith("#"): continue
    if raw.len > 2 and raw.startsWith("  ") and raw[2] != ' ':
      inJob = raw.strip() == job & ":"
      continue
    if not inJob: continue
    if raw.startsWith("      - "):
      result.add Step()
      let item = raw.strip()[2 .. ^1].strip()
      if item.startsWith("name:"):
        result[^1].name = item["name:".len .. ^1].strip()
    if result.len == 0: continue
    result[^1].lines.add raw
    let s = raw.strip()
    if raw.startsWith("        ") and not raw.startsWith("         ") and
        s.startsWith("if:"):
      result[^1].cond = s["if:".len .. ^1].strip()

proc runsOnEveryLinuxNixLeg(step: Step): bool =
  step.cond in LinuxNixConditions

proc stepsBeforeTests(steps: seq[Step]): seq[Step] =
  ## The steps before `Run tests`; all of them when there is none.
  for s in steps:
    if s.name == RunTestsStep: return
    result.add s

proc setsSwitch(steps: seq[Step]; name: string): bool =
  ## Whether a step before `Run tests` that runs on every Linux Nix leg
  ## writes `<name>=1` to `$GITHUB_ENV`.
  let pattern = re("echo\\s+\"?" & name & "=1\"?\\s*>>\\s*\"?\\$GITHUB_ENV")
  for s in stepsBeforeTests(steps):
    if s.runsOnEveryLinuxNixLeg:
      for line in s.lines:
        if line.contains(pattern): return true

proc runsScript(steps: seq[Step]; script: string): bool =
  for s in stepsBeforeTests(steps):
    if s.runsOnEveryLinuxNixLeg:
      for line in s.lines:
        if script in line and not line.strip().startsWith("#"): return true

proc provideSteps(steps: seq[Step]; script: string): seq[Step] =
  ## Every step of the job that runs `script` with `--provide`.
  for s in steps:
    for line in s.lines:
      if script in line and ProvideFlag in line:
        result.add s
        break

proc unguardedProvideSteps(steps: seq[Step]; script: string): seq[string] =
  ## The names of those steps whose `if:` does not limit them to
  ## GitHub-hosted runners.
  for s in provideSteps(steps, script):
    if HostedOnly notin s.cond:
      result.add s.name

proc switchesReadByTests(): seq[string] =
  let literal = re("\"(IO_MON_(TEST_)?REQUIRE_[A-Z0-9_]+)\"")
  for f in walkDirRec(repoRoot / "tests"):
    if not f.endsWith(".nim") or f == currentSourcePath(): continue
    for m in readFile(f).findAll(literal):
      let name = m[1 .. ^2]
      if name notin result: result.add name

suite "the Linux Nix CI leg requires the Linux tests' fixtures":
  let steps = jobSteps(readFile(Workflow), TestJob)

  test "control: the inputs are not empty":
    let found = switchesReadByTests()
    checkpoint("switches read by tests/: " & found.join(", "))
    for name in KnownSwitches:
      check name in found
    check steps.len > 0
    var names: seq[string]
    for s in steps: names.add s.name
    check RunTestsStep in names

  test "control: the step reader tells a required switch from others":
    let synthetic = """
jobs:
  test:
    steps:
      - name: Hosted only
        if: runner.os == 'Linux' && runner.environment == 'github-hosted'
        run: echo "HOSTED=1" >> "$GITHUB_ENV"
      - name: Zero
        if: runner.os == 'Linux'
        run: echo "ZERO=0" >> "$GITHUB_ENV"
      - name: Commented
        if: runner.os == 'Linux'
        run: |
          # echo "COMMENTED=1" >> "$GITHUB_ENV"
          true
      - name: Good
        if: runner.os == 'Linux'
        run: |
          echo "GOOD=1" >> "$GITHUB_ENV"
          bash scripts/fixture.sh
      - name: Run tests
        run: just test
      - name: Late
        if: runner.os == 'Linux'
        run: echo "LATE=1" >> "$GITHUB_ENV"
  other:
    steps:
      - name: Elsewhere
        if: runner.os == 'Linux'
        run: echo "ELSEWHERE=1" >> "$GITHUB_ENV"
"""
    let s = jobSteps(synthetic, "test")
    check s.len == 6
    check setsSwitch(s, "GOOD")
    check runsScript(s, "scripts/fixture.sh")
    for name in ["HOSTED", "ZERO", "COMMENTED", "LATE", "ELSEWHERE"]:
      checkpoint(name)
      check not setsSwitch(s, name)

  test "control: the step reader tells a hosted-only provide step from others":
    let synthetic = """
jobs:
  test:
    steps:
      - name: Guarded
        if: runner.os == 'Linux' && runner.environment == 'github-hosted'
        run: bash scripts/fixture.sh --provide
      - name: Unguarded
        if: runner.os == 'Linux'
        run: |
          bash scripts/fixture.sh --provide
      - name: Check only
        if: runner.os == 'Linux'
        run: bash scripts/fixture.sh
"""
    let s = jobSteps(synthetic, "test")
    check provideSteps(s, "scripts/fixture.sh").len == 2
    check unguardedProvideSteps(s, "scripts/fixture.sh") == @["Unguarded"]

  test "every fixture switch the tests read is set to 1 on the Linux Nix leg":
    for name in switchesReadByTests():
      # Name only the switches that are missing: a checkpoint is printed with
      # every later failure of the test, so naming each one would also list
      # the switches that are set.
      if not setsSwitch(steps, name):
        checkpoint(name & ": no step before `" & RunTestsStep & "` that " &
          "runs on every Linux Nix leg writes " & name & "=1 to $GITHUB_ENV " &
          "in " & Workflow)
        fail()

  test "the Linux Nix leg provides a btrfs the tests can write":
    checkpoint("no step before `" & RunTestsStep & "` that runs on every " &
      "Linux Nix leg runs " & BtrfsFixtureScript)
    check runsScript(steps, BtrfsFixtureScript)
    check fileExists(repoRoot / BtrfsFixtureScript)

  test "the Linux Nix leg provides subordinate ids the tests can map":
    checkpoint("no step before `" & RunTestsStep & "` that runs on every " &
      "Linux Nix leg runs " & SubIdsFixtureScript)
    check runsScript(steps, SubIdsFixtureScript)
    check fileExists(repoRoot / SubIdsFixtureScript)

  test "a step that changes the runner for subordinate ids runs only on GitHub-hosted runners":
    let provide = provideSteps(steps, SubIdsFixtureScript)
    checkpoint("steps that run " & SubIdsFixtureScript & " " & ProvideFlag &
      ": " & $provide.len)
    check provide.len > 0
    let unguarded = unguardedProvideSteps(steps, SubIdsFixtureScript)
    checkpoint("steps whose `if:` lacks " & HostedOnly & ": " &
      unguarded.join(", "))
    check unguarded.len == 0
