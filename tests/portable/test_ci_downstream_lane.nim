## io-mon's consumers are built and tested against every io-mon change.
##
## WHY.  reprobuild's build engine and CodeTracer's `ct` both import io-mon,
## and both pin it: reprobuild through its `io-mon-src` flake input,
## CodeTracer through its `io-mon` input.  A consumer's own CI therefore sees
## an io-mon change only when somebody moves that pin, which is after the
## change has already reached io-mon's `dev`.  On 2026-11-26 none of io-mon's
## five workflows built or tested either consumer, and none dispatched to one
## (reprobuild-pm issue
## 2026-11-26-io-mon-has-no-downstream-lane-for-reprobuild-and-codetracer).
## The downstream lane (`.github/workflows/downstream.yml`,
## `scripts/downstream_lane.sh`) closes that, and this test keeps it closed:
## a consumer dropped from the lane, or a lane that stops running on pull
## requests, fails `just test` on every OS.  The rule is
## docs/contributors/building-and-testing.md, "The downstream lane".
##
## WHAT THIS CHECKS, over `.github/downstream-consumers` and the workflows in
## `.github/workflows/*.yml` read with their comment lines removed:
##   [1] the consumer table declares every consumer in `RequiredConsumers`,
##       each row well formed (name, GitHub repository, ref, flake input, leg
##       script, io-mon dependency mapping) and each leg script present in
##       this checkout;
##   [2] for every declared consumer, ONE workflow file both runs
##       `just test-downstream <name>` and clones `<repository>`, and that
##       workflow is triggered by `pull_request` and by `push` to `dev`.
##   [3] the Justfile has a `test-downstream` recipe that runs
##       `scripts/downstream_lane.sh`.
##
## CONTROLS.  The checker runs first over synthetic tables and workflows held
## in memory: a missing consumer, a workflow that runs the lane only on
## `push`, a commented-out `just test-downstream` line and a longer consumer
## name (`reprobuild-x` must not satisfy `reprobuild`) must each be reported,
## and a complete synthetic pair must pass.
##
## Limits, on purpose: this is a textual check of the declaration.  It does
## not prove a runner picks the job up, and it does not run a consumer; the
## lane itself does that, and `tests/test_downstream_lane_substitutes_io_mon.sh`
## tests the substitution mechanism the lane uses.
##
## NO MOCKS: the real consumer table, Justfile and workflow files of this
## checkout.  The synthetic inputs are controls for the checker only.

import foreign_preload_isolation

import std/[algorithm, os, strutils]

const
  SelfSource = currentSourcePath()
  RootMarker = "io_mon.nimble"
  LevelsBelowRoot = 2
  ConsumerTable = ".github/downstream-consumers"
  LaneScript = "scripts/downstream_lane.sh"
  RequiredConsumers = ["reprobuild", "codetracer"]
    ## The consumers the issue named: reprobuild's build engine (its monitor
    ## tests) and CodeTracer's `ct` (`io_mon/depfile`, `ct test`'s capture).
  NameChars = {'A'..'Z', 'a'..'z', '0'..'9', '_', '-', '.'}

type
  Consumer = object
    name, repository, gitRef, flakeInput, leg, depInputs: string

var failures = 0

proc fail(msg: string) =
  inc failures
  echo "  FAIL  ", msg

proc pass(msg: string) =
  echo "  ok    ", msg

proc withoutComments(text: string): string =
  for line in text.splitLines():
    if line.strip().startsWith("#"): continue
    result.add line
    result.add '\n'

proc parseConsumers(text: string; problems: var seq[string]): seq[Consumer] =
  ## One consumer per non-comment line: six whitespace-separated fields.
  for raw in text.splitLines():
    let line = raw.strip()
    if line.len == 0 or line.startsWith("#"): continue
    let f = line.splitWhitespace()
    if f.len != 6:
      problems.add "malformed consumer row (want 6 fields): `" & line & "`"
      continue
    if f[5] != "-":
      var bad = false
      for pair in f[5].split(','):
        let kv = pair.split('=')
        if kv.len != 2 or kv[0].len == 0 or kv[1].len == 0: bad = true
      if bad:
        problems.add "consumer `" & f[0] & "`: dependency mapping `" & f[5] &
          "` is not `<io-mon input>=<consumer input>,...` or `-`"
        continue
    if f[1].count('/') != 1:
      problems.add "consumer `" & f[0] & "`: repository `" & f[1] &
        "` is not owner/name"
      continue
    result.add Consumer(name: f[0], repository: f[1], gitRef: f[2],
                        flakeInput: f[3], leg: f[4], depInputs: f[5])

proc containsWord(text, needle: string): bool =
  ## `needle` occurs with no name character continuing it on either side.
  var at = text.find(needle)
  while at >= 0:
    let before = at == 0 or text[at - 1] notin NameChars
    let endAt = at + needle.len
    let after = endAt >= text.len or text[endAt] notin NameChars
    if before and after: return true
    at = text.find(needle, at + 1)
  false

proc onBlock(workflow: string): string =
  ## The workflow's top-level `on:` block, through the next top-level key.
  var inOn = false
  for line in workflow.splitLines():
    if line.len > 0 and line[0] notin {' ', '\t'}:
      inOn = line.startsWith("on:")
    if inOn:
      result.add line
      result.add '\n'

proc triggeredOnPullRequestAndDevPush(workflow: string): bool =
  let on = onBlock(workflow)
  if not on.contains("pull_request"): return false
  # `push:` followed by a branches list naming dev.
  let p = on.find("push:")
  if p < 0: return false
  let rest = on[p .. ^1]
  let b = rest.find("branches:")
  if b < 0: return false
  let eol = rest.find('\n', b)
  let branches = if eol < 0: rest[b .. ^1] else: rest[b ..< eol]
  containsWord(branches, "dev")

proc checkLane(consumers: seq[Consumer]; required: openArray[string];
               workflows: seq[(string, string)]): seq[string] =
  ## Every problem with the lane's declaration; empty when it is complete.
  ## `workflows` holds (file name, comment-stripped text).
  for r in required:
    var found = false
    for c in consumers:
      if c.name == r: found = true
    if not found:
      result.add "consumer `" & r & "` is not declared in " & ConsumerTable
  for c in consumers:
    var lane = ""
    for (name, text) in workflows:
      if containsWord(text, "just test-downstream " & c.name) and
         containsWord(text, c.repository):
        lane = name
        if not triggeredOnPullRequestAndDevPush(text):
          result.add "consumer `" & c.name & "`: workflow " & name &
            " runs its lane but is not triggered by both `pull_request` " &
            "and `push` to `dev`"
        break
    if lane.len == 0:
      result.add "consumer `" & c.name & "`: no workflow both runs " &
        "`just test-downstream " & c.name & "` and clones " & c.repository

# ---------------------------------------------------------------------------
echo "ci-downstream-lane: [0] controls on synthetic inputs"
block:
  const
    Table = """
# comment
reprobuild metacraft-labs/reprobuild dev io-mon-src scripts/downstream/reprobuild.sh a=b,c=d
codetracer metacraft-labs/codetracer dev io-mon scripts/downstream/codetracer.sh -
"""
    Good = """
on:
  pull_request:
    branches: [main, dev]
  push:
    branches: [main, dev]
jobs:
  a:
    steps:
      - with:
          repo: metacraft-labs/reprobuild
      - run: just test-downstream reprobuild
  b:
    steps:
      - with:
          repo: metacraft-labs/codetracer
      - run: just test-downstream codetracer
"""
    PushOnly = """
on:
  push:
    branches: [dev]
jobs:
  a:
    steps:
      - with:
          repo: metacraft-labs/reprobuild
      - run: just test-downstream reprobuild
      - with:
          repo: metacraft-labs/codetracer
      - run: just test-downstream codetracer
"""
    Commented = """
on:
  pull_request:
  push:
    branches: [dev]
jobs:
  a:
    steps:
      - with:
          repo: metacraft-labs/reprobuild
          repo2: metacraft-labs/codetracer
      # - run: just test-downstream reprobuild
      - run: just test-downstream reprobuild-x
      - run: just test-downstream codetracer
"""
  var probs: seq[string]
  let cs = parseConsumers(Table, probs)
  if probs.len != 0 or cs.len != 2:
    fail("synthetic table: parsed " & $cs.len & " rows, problems " & $probs)
  let good = checkLane(cs, RequiredConsumers, @[("good.yml", withoutComments(Good))])
  if good.len == 0: pass("a complete synthetic lane passes")
  else: fail("a complete synthetic lane was refused: " & $good)
  var missingProbs: seq[string]
  let one = parseConsumers(Table.splitLines()[0..1].join("\n"), missingProbs)
  if checkLane(one, RequiredConsumers, @[("good.yml", withoutComments(Good))]).len > 0:
    pass("an undeclared required consumer is reported")
  else: fail("an undeclared required consumer was not reported")
  if checkLane(cs, RequiredConsumers, @[("p.yml", withoutComments(PushOnly))]).len == 2:
    pass("a lane that does not run on pull_request is reported")
  else: fail("a push-only lane was not reported for both consumers")
  let cm = checkLane(cs, RequiredConsumers, @[("c.yml", withoutComments(Commented))])
  if cm.len == 1 and "reprobuild" in cm[0]:
    pass("a commented-out step and a longer consumer name do not count")
  else: fail("commented/longer-name control: " & $cm)
  var bad: seq[string]
  discard parseConsumers("x metacraft-labs/x dev\n" &
    "y metacraft-labs/y dev in leg.sh a=b,c\n", bad)
  if bad.len == 2: pass("a malformed row and a malformed dependency mapping are reported")
  else: fail("malformed rows: expected 2 problems, got " & $bad)

# ---------------------------------------------------------------------------
let selfFile = expandFilename(SelfSource)
var rootGuess = selfFile.parentDir
for _ in 1 .. LevelsBelowRoot:
  rootGuess = rootGuess.parentDir
let root = rootGuess
if not fileExists(root / RootMarker):
  echo "ci-downstream-lane: cannot locate the checkout root from ", SelfSource,
    " (derived ", root, ", which has no ", RootMarker, ")"
  quit(2)
echo "ci-downstream-lane: checkout ", root

echo "ci-downstream-lane: [1] the consumer table"
var consumers: seq[Consumer]
if not fileExists(root / ConsumerTable):
  fail(ConsumerTable & " does not exist: io-mon declares no downstream " &
       "consumer, so no lane tests reprobuild or codetracer against an " &
       "io-mon change")
else:
  var probs: seq[string]
  consumers = parseConsumers(readFile(root / ConsumerTable), probs)
  for p in probs: fail(p)
  for c in consumers:
    if fileExists(root / c.leg):
      pass("consumer `" & c.name & "` (" & c.repository & "@" & c.gitRef &
           ", flake input `" & c.flakeInput & "`): leg " & c.leg)
    else:
      fail("consumer `" & c.name & "`: leg script " & c.leg & " is missing")

echo "ci-downstream-lane: [2] a pull-request workflow runs every consumer's lane"
var workflowFiles: seq[string]
for f in walkFiles(root / ".github" / "workflows" / "*.yml"):
  workflowFiles.add f
sort(workflowFiles)
var workflows: seq[(string, string)]
for f in workflowFiles:
  workflows.add (f.extractFilename, withoutComments(readFile(f)))
if workflows.len == 0:
  fail("no .github/workflows/*.yml file was found")
let problems = checkLane(consumers, RequiredConsumers, workflows)
for p in problems: fail(p)
if problems.len == 0 and consumers.len > 0:
  pass("every declared consumer's lane runs on pull_request and push to dev")

echo "ci-downstream-lane: [3] the Justfile recipe"
let justfile = readFile(root / "Justfile")
var recipeRunsScript = false
var inRecipe = false
for line in justfile.splitLines():
  if line.len > 0 and line[0] notin {' ', '\t'}:
    inRecipe = line.startsWith("test-downstream ") or
               line.startsWith("test-downstream:")
  elif inRecipe and LaneScript in line:
    recipeRunsScript = true
if recipeRunsScript and fileExists(root / LaneScript):
  pass("`test-downstream` runs " & LaneScript)
else:
  fail("the Justfile has no `test-downstream` recipe running " & LaneScript &
       " (or the script is missing)")

if failures > 0:
  echo "ci-downstream-lane: FAILED, ", failures, " failure(s)"
  quit(1)
echo "ci-downstream-lane: PASS"
