## Every `test*` recipe in every Justfile runs in some GitHub workflow.
##
## WHY.  A test that no workflow runs is a test nobody runs.  The real-build
## completeness oracle (`just test-realbuild-oracle`, the cardinal-sin
## gate) sat in the Justfile with a header saying it was "suitable to keep in
## CI", and no workflow called it: the recipe, its script and its oracle binary
## appeared nowhere under `.github/`.  Nothing noticed, because nothing compared
## the two.  This test is that comparison, so the next recipe added without a
## CI step fails `just test` on every OS instead of going quietly unrun.  The
## rule it enforces is stated in docs/contributors/building-and-testing.md
## ("Every test recipe runs in CI").
##
## WHICH JUSTFILES.  All of them: the root `Justfile` and every Justfile below
## it (today `docs/site/Justfile`, the docs site's entry points), found by
## walking the checkout.  The walk skips hidden directories, build and cache
## output (`build`, `nimcache`, `node_modules`, `public`, `result*`) and any
## directory that is a checkout of its own (it holds a `.git`), because those
## Justfiles belong to another repository.  An earlier version read only the
## root Justfile, so a test recipe added to `docs/site/Justfile` could not be
## reported however unscheduled it was.
##
## WHAT THIS CHECKS.  Every top-level recipe whose name starts with `test`, in
## each Justfile, must be SCHEDULED by the workflows in
## `.github/workflows/*.yml`, read with their comment lines removed.  The
## match is keyed on the Justfile as well as the recipe name, because two
## Justfiles can share a name (`test` is in both): the root's `just test` does
## not schedule `docs/site`'s `test`.  Each workflow step is read on its own,
## with the directory it runs in: its `working-directory:` (relative to the
## checkout root), changed by any `cd <dir>` earlier in the step.  A `just`
## invocation targets the Justfile named by `--justfile <path>` / `-f <path>`
## (relative to that directory) or, without one, the nearest Justfile at or
## above the directory, as `just` itself searches.  A recipe is scheduled when
##   (a) a step invokes `just <name>` against its Justfile, the name being the
##       first argument after `just`'s own options (so `just test` does not
##       schedule `test-foo`, and `just test-foo` does not schedule `test`); or
##   (b) every non-comment line of its body appears verbatim in the steps
##       whose directory resolves to that Justfile's, i.e. a workflow runs the
##       recipe's commands directly where the recipe would run them (the CI
##       engine-lock check is run that way, with extra arguments); or
##   (c) it is a root recipe listed in `Subsumed` below as a strict subset of
##       another.  So that table cannot hide an unrelated recipe, a subsumed
##       recipe's body and its parent's body must both run
##       `scripts/run_tests.nims`, and the parent must itself be scheduled by
##       (a) or (b); or
##   (d) it is a dependency of a scheduled recipe of the same Justfile
##       (`test: test-no-legacy-apis build` runs `test-no-legacy-apis`
##       first), directly or through other dependencies.
## A recipe that genuinely cannot run in CI (it needs hardware or software CI
## lacks) is not exempted silently: it is listed in `ManualOnly` below, and
## is accepted as manual-only only while (e) the Justfile marks it with a
## `# ci-test-audit: manual-only (...)` line among the comments right above
## its header (the CI test audit reads the same marker), and
## building-and-testing.md lists it as a manual-only recipe.  A `ManualOnly`
## recipe that a workflow does schedule fails, so the table cannot go stale.
##
## CONTROLS.  The parser must find `test` and `test-realbuild-oracle` in the
## root Justfile, the walk must find `docs/site/Justfile` with its `test` and
## `test-no-legacy-apis`, and at least one workflow must be read, or the
## verdict is vacuous.  The classifier is also run over a synthetic set of
## Justfiles and a workflow held in memory: an unscheduled recipe must be
## reported, a commented-out `# just <name>` line must not count, a longer
## recipe name must not schedule its prefix, a dependency of an unscheduled
## recipe must not count as scheduled, and a second Justfile's
## unscheduled `test` must not be satisfied by the root's `just test`, while
## `--justfile`, `working-directory:` and `cd` do schedule its recipes.
##
## Limits, on purpose: this is a textual check.  It does not prove the step's
## `if:` ever selects a runner, it does not strip a trailing `# ...` comment
## from a YAML line (a `just` invocation inside one would count), it reads a
## job-level `defaults: run: working-directory:` as nothing, and a directory
## that contains `${{ ... }}` or `$VAR` is unknown, so a `just` run there
## schedules nothing.
##
## NO MOCKS: the real Justfiles and the real workflow files of this checkout.
## The synthetic set is a positive control for the classifier, not a stand-in
## for the real inputs.

import foreign_preload_isolation

import std/[algorithm, os, sequtils, strutils, tables]

const
  SelfSource = currentSourcePath()
  RootMarker = "io_mon.nimble"
    ## A file every checkout of this repository has, used to validate the
    ## derived checkout root.
  LevelsBelowRoot = 2
    ## How many directories this file sits below the checkout root.
  RunTestsScript = "scripts/run_tests.nims"
  RootJustfile = "Justfile"
    ## The root Justfile's path relative to the checkout root.
  Subsumed = {
    "test-portable": "test",
    "test-platform": "test",
  }
    ## Root recipes that run a strict subset of another root recipe's tests.
    ## Both are arms of scripts/run_tests.nims (`-d:ioMonPortableTests`
    ## selects tests/portable, `-d:ioMonPlatformTests` the host-OS
    ## directories) out of the same directory set that `just test` runs in
    ## full on every lane.
  ManualOnly = ["test-real-agent-harbor-shim"]
    ## Root recipes no workflow can run, each listed as manual-only, with its
    ## reason, in `ManualOnlyDoc`.  `test-real-agent-harbor-shim` needs
    ## agent-harbor's real command-trace shim, which CI hosts do not have.
  ManualOnlyDoc = "docs/contributors/building-and-testing.md"
  ManualOnlyMarker = "# ci-test-audit: manual-only"
  RequiredRecipes = {
    "Justfile": @["test", "test-realbuild-oracle",
                 "test-real-agent-harbor-shim"],
    "docs/site/Justfile": @["test", "test-no-legacy-apis"],
  }
    ## Recipes the walk and the parser must find, or the verdict is vacuous.
  JustfileNames = ["Justfile", "justfile", ".justfile"]
    ## The file names `just` looks for in a directory, in its order.
  SkippedDirs = ["build", "nimcache", "node_modules", "public"]
    ## Output trees whose Justfiles, if any, are copies or generated.
  NameChars = {'A'..'Z', 'a'..'z', '0'..'9', '_', '-'}
    ## Characters a just recipe name can continue with.
  OneArgFlags = ["-f", "--justfile", "-d", "--working-directory",
                 "--dotenv-path", "--dotenv-filename", "--shell",
                 "--shell-arg", "--color", "--chooser", "--command-color"]
    ## `just` options that take one argument, so it is not read as a recipe.
  UnknownDir = "\0unknown"
    ## A step directory this check cannot resolve; it schedules nothing.

type
  Recipe = object
    name: string
    deps: seq[string]   ## The recipes `just` runs with it, before or after.
    body: seq[string]   ## Non-comment body lines, trimmed.

  Verdict = object
    justfile: string    ## Path relative to the checkout root.
    name: string
    scheduled: bool
    how: string         ## Why it counts as scheduled, or why it does not.

  Step = object
    dir: string         ## Where the step runs, relative to the checkout root
                        ## ("" for the root), or `UnknownDir`.
    lines: seq[string]

  Invocation = object
    justfile: string    ## The Justfile it targets, or "" when none resolves.
    recipe: string

var failures = 0

proc fail(msg: string) =
  inc failures
  echo "  FAIL  ", msg

proc pass(msg: string) =
  echo "  ok    ", msg

proc canonical(p: string): string =
  try: expandFilename(p) except OSError: p

proc headerDeps(header: string): seq[string] =
  ## The dependencies named on a recipe header line: everything after its
  ## first `:` that is not part of `:=`, before and after `&&`.  A
  ## dependency called with arguments is written `(name arg ...)`; only its
  ## name is kept.
  var colon = -1
  for i, c in header:
    if c == ':' and (i + 1 >= header.len or header[i + 1] != '='):
      colon = i
      break
  if colon < 0: return
  var depth = 0
  for tok in header[colon + 1 .. ^1].splitWhitespace():
    if tok == "&&": continue
    var t = tok
    let opening = depth == 0 and t.startsWith("(")
    if opening: t = t[1 .. ^1]
    if depth == 0:
      var cut = 0
      while cut < t.len and t[cut] in NameChars: inc cut
      if cut > 0 and (cut == t.len or t[cut] == ')'):
        result.add t[0 ..< cut]
    depth += tok.count('(') - tok.count(')')
    if depth < 0: depth = 0

proc parseJustfile(text: string): seq[Recipe] =
  ## The top-level recipes of a Justfile, with their bodies.  A recipe header
  ## is an unindented line holding a `:` that is not an assignment (`:=`),
  ## an alias, a setting, an attribute (`[private]`) or a comment; its name is
  ## the first token (a leading `@` quiet marker dropped), so parameters
  ## (`name arg="x":`, `name *args:`) and dependencies are not part of it.  Its
  ## body is the indented lines that follow, through blank lines, until the
  ## next unindented line.
  let lines = text.splitLines()
  var i = 0
  while i < lines.len:
    let line = lines[i]
    inc i
    if line.len == 0 or line[0] in {' ', '\t'}: continue
    let s = line.strip()
    if s.len == 0 or s.startsWith("#") or s.startsWith("["): continue
    if ":=" in s or ':' notin s: continue
    var head = s.split({' ', '\t', ':'}, maxsplit = 1)[0]
    if head in ["alias", "set", "export", "import", "mod"]: continue
    head.removePrefix('@')
    if head.len == 0: continue
    var r = Recipe(name: head, deps: headerDeps(s))
    while i < lines.len and (lines[i].len == 0 or lines[i][0] in {' ', '\t'}):
      let b = lines[i].strip()
      inc i
      if b.len > 0 and not b.startsWith("#"):
        r.body.add b
    result.add r

proc withoutComments(yaml: string): string =
  ## The workflow text minus every line whose first non-space character is
  ## `#`, so a commented-out step schedules nothing.
  for line in yaml.splitLines():
    if line.strip().startsWith("#"): continue
    result.add line
    result.add '\n'

proc normalizeRel(path: string): string =
  ## A checkout-relative path in one spelling: forward slashes, no `.`
  ## segments, `..` folded, no leading or trailing `/`.  A path that climbs
  ## out of the checkout, or that expands a variable, is `UnknownDir`.
  if path == UnknownDir or '$' in path: return UnknownDir
  var parts: seq[string]
  for seg in path.replace('\\', '/').split('/'):
    if seg.len == 0 or seg == ".": continue
    if seg == "..":
      if parts.len == 0: return UnknownDir
      parts.setLen(parts.len - 1)
    else:
      parts.add seg
  parts.join("/")

proc joinRel(dir, sub: string): string =
  ## `sub` resolved against the checkout-relative `dir`.
  if dir == UnknownDir: return UnknownDir
  if sub.startsWith("/"): return UnknownDir
  normalizeRel(if dir.len == 0: sub else: dir & "/" & sub)

proc dirOf(justfile: string): string =
  ## The checkout-relative directory a Justfile path sits in.
  let at = justfile.rfind('/')
  if at < 0: "" else: justfile[0 ..< at]

proc nearestJustfile(dir: string; known: openArray[string]): string =
  ## The Justfile `just` would pick from `dir` with no `--justfile`: the
  ## first of `JustfileNames` in `dir`, else in each parent up to the
  ## checkout root.  "" when there is none, or `dir` is unknown.
  if dir == UnknownDir: return ""
  var d = dir
  while true:
    for name in JustfileNames:
      let candidate = if d.len == 0: name else: d & "/" & name
      if candidate in known: return candidate
    if d.len == 0: return ""
    d = dirOf(d)

proc unquote(s: string): string =
  result = s.strip()
  if result.len >= 2 and result[0] in {'"', '\''} and result[^1] == result[0]:
    result = result[1 .. ^2]

proc indentOf(line: string): int =
  while result < line.len and line[result] == ' ': inc result

proc parseSteps(yaml: string): seq[Step] =
  ## The steps of every job in a (comment-stripped) workflow.  A `steps:`
  ## key opens a list; each item starts with `- ` at the list's indentation
  ## and owns every more-indented line after it, which is where a block
  ## scalar (`run: |`) lives.  A step's directory is its own
  ## `working-directory:` key, relative to the checkout root.
  let lines = yaml.splitLines()
  var i = 0
  while i < lines.len:
    if lines[i].strip() != "steps:":
      inc i
      continue
    inc i
    var itemIndent = -1
    var cur: Step
    var open = false
    while i < lines.len:
      let line = lines[i]
      if line.strip().len == 0:
        if open: cur.lines.add line
        inc i
        continue
      let ind = indentOf(line)
      let item = line.strip().startsWith("- ") or line.strip() == "-"
      if itemIndent < 0:
        if not item: break
        itemIndent = ind
      if ind == itemIndent and item:
        if open: result.add cur
        cur = Step(dir: "", lines: @[line])
        open = true
      elif ind > itemIndent and open:
        cur.lines.add line
      else:
        break
      inc i
    if open: result.add cur
  for s in result.mitems:
    for line in s.lines:
      var key = line.strip()
      key.removePrefix("- ")
      if key.startsWith("working-directory:"):
        let value = unquote(key["working-directory:".len .. ^1])
        s.dir = if "${{" in value: UnknownDir else: normalizeRel(value)

proc shellTokens(line: string): seq[string] =
  ## `line` split on blanks and the shell separators `;`, `&&`, `||`, `|`,
  ## `(` and `)`, with surrounding quotes dropped from each token.  The
  ## separators are kept as tokens of their own, so a recipe name never
  ## swallows one.
  var cur = ""
  proc flush(cur: var string; acc: var seq[string]) =
    if cur.len > 0:
      acc.add unquote(cur)
      cur = ""
  var i = 0
  while i < line.len:
    let c = line[i]
    if c in {' ', '\t'}:
      flush(cur, result)
    elif c in {';', '|', '&', '(', ')'}:
      flush(cur, result)
      result.add $c
    else:
      cur.add c
    inc i
  flush(cur, result)

proc invocations(step: Step; known: openArray[string]): seq[Invocation] =
  ## Every `just` run in `step`, with the Justfile it targets.  `cd <dir>`
  ## moves the directory for the rest of the step.
  var dir = step.dir
  for line in step.lines:
    let toks = shellTokens(line)
    var i = 0
    while i < toks.len:
      if toks[i] == "cd" and i + 1 < toks.len and
         toks[i + 1] notin [";", "|", "&", "(", ")"]:
        dir = joinRel(dir, toks[i + 1])
        i += 2
        continue
      if toks[i] != "just":
        inc i
        continue
      var j = i + 1
      var jf = ""
      while j < toks.len and toks[j].startsWith("-"):
        let t = toks[j]
        if t.startsWith("--justfile="):
          jf = t["--justfile=".len .. ^1]
          inc j
        elif t in ["-f", "--justfile"]:
          if j + 1 < toks.len: jf = toks[j + 1]
          j += 2
        elif t == "--set":
          j += 3
        elif t in OneArgFlags:
          j += 2
        else:
          inc j
      if j < toks.len:
        var name = toks[j]
        var cut = 0
        while cut < name.len and name[cut] in NameChars: inc cut
        name = name[0 ..< cut]
        if name.len > 0:
          let target =
            if jf.len > 0:
              let p = joinRel(dir, jf)
              if p in known: p else: ""
            else:
              nearestJustfile(dir, known)
          result.add Invocation(justfile: target, recipe: name)
      i = j + 1

proc directlyScheduled(justfile: string; r: Recipe;
                       invoked: openArray[Invocation];
                       textByJustfile: Table[string, string]): (bool, string) =
  ## Rules (a) and (b) for recipe `r` of `justfile`.
  for inv in invoked:
    if inv.justfile == justfile and inv.recipe == r.name:
      return (true, "a workflow runs `just " & r.name & "`" &
        (if justfile == RootJustfile: "" else: " against " & justfile))
  if r.body.len > 0:
    let text = textByJustfile.getOrDefault(justfile, "")
    for b in r.body:
      if b notin text:
        return (false, "")
    return (true, "a workflow runs its body directly" &
      (if justfile == RootJustfile: "" else: " in " & dirOf(justfile)))
  (false, "")

proc classify(justfiles: openArray[(string, string)]; workflow: string;
              subsumed: openArray[(string, string)]): seq[Verdict] =
  ## A verdict for every `test*` recipe of every Justfile in `justfiles`
  ## (checkout-relative path, text) against the comment-stripped `workflow`
  ## text.  `subsumed` applies to the root Justfile only.
  let known = justfiles.mapIt(it[0])
  var invoked: seq[Invocation]
  var textByJustfile = initTable[string, string]()
  for step in parseSteps(workflow):
    invoked.add invocations(step, known)
    let owner = nearestJustfile(step.dir, known)
    if owner.len > 0:
      textByJustfile.mgetOrPut(owner, "").add step.lines.join("\n") & "\n"
  var parentOf = initTable[string, string]()
  for (child, parent) in subsumed: parentOf[child] = parent
  for (path, text) in justfiles:
    let recipes = parseJustfile(text)
    var byName = initTable[string, Recipe]()
    for r in recipes: byName[r.name] = r
    for r in recipes:
      if not r.name.startsWith("test"): continue
      let (direct, how) = directlyScheduled(path, r, invoked, textByJustfile)
      if direct:
        result.add Verdict(justfile: path, name: r.name, scheduled: true,
                           how: how)
      elif path == RootJustfile and r.name in parentOf:
        let parent = parentOf[r.name]
        if parent notin byName:
          result.add Verdict(justfile: path, name: r.name,
            how: "listed as subsumed by `" & parent & "`, which is not a recipe")
        elif not r.body.anyIt(RunTestsScript in it) or
             not byName[parent].body.anyIt(RunTestsScript in it):
          result.add Verdict(justfile: path, name: r.name,
            how: "listed as subsumed by `" & parent & "`, but the two do " &
              "not both run " & RunTestsScript &
              ", so the subset claim does not hold")
        elif not directlyScheduled(path, byName[parent], invoked,
                                   textByJustfile)[0]:
          result.add Verdict(justfile: path, name: r.name,
            how: "listed as subsumed by `" & parent &
              "`, which no workflow runs either")
        else:
          result.add Verdict(justfile: path, name: r.name, scheduled: true,
            how: "a subset of `" & parent & "` (" & RunTestsScript & " arm)")
      else:
        result.add Verdict(justfile: path, name: r.name,
          how: "no workflow runs `just " & r.name & "` against " & path &
            ", or its body there")
    # Rule (d): a dependency of a scheduled recipe runs with it.  Scheduled
    # here means by any rule, test recipe or not, so `ci: test-a` reached by
    # `just ci` schedules `test-a`; iterate until nothing changes.
    var scheduledNames = initTable[string, string]()
    for v in result:
      if v.justfile == path and v.scheduled: scheduledNames[v.name] = v.how
    for r in recipes:
      if not r.name.startsWith("test") and
         directlyScheduled(path, r, invoked, textByJustfile)[0]:
        scheduledNames[r.name] = "scheduled"
    var changed = true
    while changed:
      changed = false
      for r in recipes:
        if r.name notin scheduledNames: continue
        for d in r.deps:
          if d notin scheduledNames and d in byName:
            scheduledNames[d] = "a dependency of `" & r.name & "`"
            changed = true
    for v in result.mitems:
      if v.justfile == path and not v.scheduled and v.name in scheduledNames:
        v.scheduled = true
        v.how = scheduledNames[v.name] & ", which a workflow runs"

proc findJustfiles(root: string): seq[string] =
  ## Every Justfile in the checkout at `root`, checkout-relative and sorted,
  ## skipping hidden directories, `SkippedDirs`, `result*` links and nested
  ## checkouts.
  var pending = @[""]
  while pending.len > 0:
    let rel = pending.pop()
    let abs = if rel.len == 0: root else: root / rel
    for kind, full in walkDir(abs):
      let name = full.extractFilename
      let childRel = if rel.len == 0: name else: rel & "/" & name
      case kind
      of pcFile, pcLinkToFile:
        if name in JustfileNames: result.add childRel
      of pcDir:
        if name.startsWith(".") or name in SkippedDirs or
           name.startsWith("result"):
          continue
        if dirExists(full / ".git") or fileExists(full / ".git"):
          continue
        pending.add childRel
      of pcLinkToDir:
        discard
  result.sort()

# ---------------------------------------------------------------------------
echo "ci-schedules-tests: [0] positive control on a synthetic pair"
block:
  const
    SynthJustfile = """
alias t := test
x := "y"
test:
    nim e scripts/run_tests.nims
test-run arg="--fast":
    run_it.sh {{arg}}
test-commented:
    commented.sh
test-direct:
    # a comment line is not part of the body
    direct.sh --a
test-sub:
    nim e -d:sub scripts/run_tests.nims
test-orphan-sub:
    other.sh
test-abc:
    abc.sh
test-only-elsewhere:
    elsewhere.sh
"""
    SynthSiteJustfile = """
test: test-flag test-only-dep build
test-flag:
    flag.sh
test-only-dep:
    only_dep.sh
test-wd: test-dep
    wd.sh
test-dep:
    dep.sh
test-cd:
    cd.sh
test-body:
    site_body.sh --x
test-body-root:
    root_body.sh
build:
    build.sh
"""
    SynthWorkflow = """
jobs:
  t:
    steps:
      - run: just test
      - run: dev-exec just test-run --full
      # - run: just test-commented
      - run: direct.sh --a --extra
      - run: just test-abcd
      - run: root_body.sh
      - name: site
        run: |
          nix develop ./site -c just --justfile site/Justfile --working-directory site test-flag
          just --justfile=site/Justfile test-only-elsewhere
      - name: in the site
        working-directory: site
        run: just test-wd
      - run: cd site && just test-cd 2>&1
      - working-directory: ./site/
        run: site_body.sh --x
"""
  let v = classify([("Justfile", SynthJustfile),
                    ("site/Justfile", SynthSiteJustfile)],
                   withoutComments(SynthWorkflow),
                   [("test-sub", "test"), ("test-orphan-sub", "test")])
  var got = initTable[string, bool]()
  for x in v: got[x.justfile & ":" & x.name] = x.scheduled
  let want = {
    "Justfile:test": true, "Justfile:test-run": true,
    "Justfile:test-commented": false, "Justfile:test-direct": true,
    "Justfile:test-sub": true, "Justfile:test-orphan-sub": false,
    "Justfile:test-abc": false,
    # Run in the workflow, but against the other Justfile.
    "Justfile:test-only-elsewhere": false,
    # Shares its name with the root's scheduled `test`; nothing runs it.
    "site/Justfile:test": false,
    "site/Justfile:test-flag": true, "site/Justfile:test-wd": true,
    # Run by `just test-wd` as its dependency.
    "site/Justfile:test-dep": true,
    # A dependency only of the unscheduled `test`: nothing runs it.
    "site/Justfile:test-only-dep": false,
    "site/Justfile:test-cd": true, "site/Justfile:test-body": true,
    # Its body runs, but at the root, not in the site.
    "site/Justfile:test-body-root": false}
  if got.len != want.len:
    fail("synthetic Justfiles: expected " & $want.len & " test recipes, the " &
         "parser found " & $got.len & ": " & $got)
  for (name, sched) in want:
    if name notin got:
      fail("synthetic Justfiles: the parser did not find `" & name & "`")
    elif got[name] != sched:
      fail("synthetic `" & name & "`: classified " &
           (if got[name]: "scheduled" else: "unscheduled") & ", expected " &
           (if sched: "scheduled" else: "unscheduled"))
  if failures == 0:
    pass("an unscheduled recipe is reported, `# just ...` does not count, " &
         "a longer name does not schedule its prefix, a bogus subsumed " &
         "entry is refused, a dependency runs with a scheduled recipe and " &
         "only with one, and a second " &
         "Justfile's recipe is matched by its Justfile and directory, not " &
         "by its name")

# ---------------------------------------------------------------------------
let selfFile = canonical(SelfSource)
var rootGuess = selfFile.parentDir
for _ in 1 .. LevelsBelowRoot:
  rootGuess = rootGuess.parentDir
let root = canonical(rootGuess)
if not fileExists(root / RootMarker):
  echo "ci-schedules-tests: cannot locate the checkout root from ", SelfSource,
    " (derived ", root, ", which has no ", RootMarker,
    "): refusing to report a verdict about an unknown tree"
  quit(2)
echo "ci-schedules-tests: checkout ", root

var justfiles: seq[(string, string)]
for rel in findJustfiles(root):
  try:
    justfiles.add (rel, readFile(root / rel))
  except IOError as e:
    echo "ci-schedules-tests: cannot read ", rel, ": ", e.msg
    quit(2)

var workflowFiles: seq[string]
for f in walkFiles(root / ".github" / "workflows" / "*.yml"):
  workflowFiles.add f
sort(workflowFiles)
var workflowText = ""
for f in workflowFiles:
  try:
    workflowText.add withoutComments(readFile(f))
  except IOError as e:
    fail("cannot read workflow " & f & ": " & e.msg)

echo "ci-schedules-tests: [1] the inputs are not empty"
if workflowFiles.len == 0:
  fail("no .github/workflows/*.yml file was found: every verdict below " &
       "would be vacuous")
else:
  pass("read " & $workflowFiles.len & " workflow file(s)")
pass("found " & $justfiles.len & " Justfile(s): " &
     justfiles.mapIt(it[0]).join(", "))
for (path, required) in RequiredRecipes:
  let found = justfiles.filterIt(it[0] == path)
  if found.len == 0:
    fail("the walk did not find " & path & ": either it was removed or the " &
         "walk is broken, and the verdict is vacuous either way")
    continue
  let names = parseJustfile(found[0][1]).mapIt(it.name)
  for name in required:
    if name in names:
      pass("the parser found `" & name & "` in " & path)
    else:
      fail("the parser did not find `" & name & "` in " & path & ": either " &
           "the recipe was removed or the parser is broken, and the " &
           "verdict is vacuous either way")

echo "ci-schedules-tests: [2] every test recipe is scheduled"
proc markedManualOnly(justfileText, name: string): bool =
  ## Whether the comment block right above `name`'s header line holds the
  ## manual-only marker.
  let lines = justfileText.splitLines()
  for i, line in lines:
    if line.startsWith(name & ":") or line.startsWith(name & " ") or
        line.startsWith("@" & name & ":"):
      var j = i - 1
      while j >= 0 and lines[j].strip().startsWith("#"):
        if lines[j].strip().startsWith(ManualOnlyMarker): return true
        dec j
      return false

proc documentedManualOnly(doc, name: string): bool =
  ## Whether `doc` lists `name` in its manual-only recipe list.
  let start = doc.find("Manual-only recipes:")
  start >= 0 and ("- `" & name & "`") in doc[start .. ^1]

let rootText = block:
  var t = ""
  for (path, text) in justfiles:
    if path == RootJustfile: t = text
  t
let manualDoc = try: readFile(root / ManualOnlyDoc) except IOError: ""

for v in classify(justfiles, workflowText, Subsumed):
  let label = (if v.justfile == RootJustfile: "" else: v.justfile & ": ") &
    "`" & v.name & "`"
  let manual = v.justfile == RootJustfile and v.name in ManualOnly
  if v.scheduled and manual:
    fail(label & " is listed in ManualOnly but a workflow runs it (" & v.how &
         "): drop it from the table and from " & ManualOnlyDoc)
  elif v.scheduled:
    pass(label & ": " & v.how)
  elif manual:
    if not markedManualOnly(rootText, v.name):
      fail(label & " is listed in ManualOnly but the Justfile does not mark " &
           "it with a `" & ManualOnlyMarker & " (<reason>)` line above it")
    elif not documentedManualOnly(manualDoc, v.name):
      fail(label & " is listed in ManualOnly but " & ManualOnlyDoc &
           " does not list it under \"Manual-only recipes:\"")
    else:
      pass(label & ": manual-only, marked in the Justfile and listed in " &
           ManualOnlyDoc)
  else:
    fail(label & " runs in no GitHub workflow (" & v.how & "). " &
         "Every test recipe must run in CI " &
         "(docs/contributors/building-and-testing.md); one that needs " &
         "hardware CI lacks must be documented there as manual-only")

if failures > 0:
  echo "ci-schedules-tests: FAILED, ", failures, " failure(s)"
  quit(1)
echo "ci-schedules-tests: PASS"
