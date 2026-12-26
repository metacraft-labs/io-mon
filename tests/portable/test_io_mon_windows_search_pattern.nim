## `windowsSearchScope` narrows a Windows directory search only when the
## component it writes accepts every name Windows could have returned.
##
## WHY. The Windows shim records `FindFirstFileW("<dir>\*.nimble")` as a
## pattern-scoped enumeration, and a consumer then keys the search on the
## names its matcher accepts (`*` any run, `?` one or more bytes, every other
## byte exact and case-sensitive). A name Windows returned that the
## consumer's matcher rejects is a dependency left out of the key: a false
## cache hit. Windows matches without regard to case, rewrites `?`, `.` and
## `*` into DOS wildcards, and also matches a name's short (8.3) name, so
## each of those must either be covered by the component or make the search
## a full listing.
##
## The translation is a pure function, so this runs on every OS. The
## Windows-only test `tests/windows/test_io_mon_windows_search_pattern_scan`
## checks the records a real `FindFirstFileW` leaves.
##
## The two matchers below are MODELS, kept here so the soundness property can
## be checked over many names:
## * `consumerMatches` is the contract `GlobPatternDetailPrefix` states (the
##   matcher a consumer must use);
## * `windowsMatches` follows `FsRtlIsNameInExpression`'s documented
##   wildcards (`*`, `?`, DOS_STAR `<`, DOS_QM `>`, DOS_DOT `"`) after the
##   kernel32 rewrite of `?`, `.` and `*`, comparing case-insensitively with
##   the extra fold of U+017F to `S` that the NTFS upcase table makes, and
##   matching a name's generated short (8.3) names as well as the name
##   itself (`shortNames`, a model of the documented generation: the base's
##   first six legal characters, `~` and a digit, or two characters, four hex
##   digits and `~1`; the first three of the extension).
##   https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisnameinexpression
##   https://learn.microsoft.com/windows/win32/fileio/naming-a-file#short-vs-long-names
##
## The property is checked on names drawn three ways: a fixed list (names
## whose short name matches where the long one does not: `123456+` is
## `123456~1`), random names, and names derived from each spec's own DOS form
## (each `>` taken as one character or none, each DOS_DOT as a dot or none,
## each literal in either case), so every rule of the translation is reached
## by names that exercise it. Each rule's weakening was shown to turn this
## test red by a mutation applied to a scratch copy.
##
## Mocks: none.

import foreign_preload_isolation

import std/[random, strutils, unittest]

import io_mon/types
import io_mon/windows_search_pattern

proc consumerMatches(pattern, name: string): bool =
  ## `*` any run of bytes, `?` one or more bytes, anything else exact.
  let n = name.len
  var reach = newSeq[bool](n + 1)
  reach[0] = true
  for c in pattern:
    var next = newSeq[bool](n + 1)
    case c
    of '*':
      var any = false
      for j in 0 .. n:
        any = any or reach[j]
        next[j] = any
    of '?':
      var any = false
      for j in 1 .. n:
        any = any or reach[j - 1]
        next[j] = any
    else:
      for j in 1 .. n:
        next[j] = reach[j - 1] and name[j - 1] == c
    reach = next
  reach[n]

proc chars(s: string): seq[string] =
  ## UTF-8 code points.
  var i = 0
  while i < s.len:
    let b = ord(s[i])
    let n = if b < 0x80: 1 elif b >= 0xF0: 4 elif b >= 0xE0: 3 else: 2
    result.add s[i ..< min(s.len, i + n)]
    i += n

proc upcase(c: string): string =
  if c == "ſ": "S" else: c.toUpperAscii()

proc kernel32Rewrite(spec: string): seq[string] =
  ## The DOS-wildcard form `FindFirstFileExW` hands the file system.
  let cs = chars(spec)
  for i, c in cs:
    let next = if i + 1 < cs.len: cs[i + 1] else: ""
    if c == "?": result.add ">"
    elif c == "." and (next == "?" or next == "*" or next == ""): result.add "\""
    elif c == "*" and next == ".": result.add "<"
    else: result.add c

proc fsrtl(expr, name: seq[string]; e, n: int): bool =
  if e == expr.len:
    return n == name.len
  let c = expr[e]
  case c
  of "*":
    for k in n .. name.len:
      if fsrtl(expr, name, e + 1, k): return true
    false
  of "?":
    n < name.len and fsrtl(expr, name, e + 1, n + 1)
  of "<":
    # Any run that does not pass the name's final dot.
    var lastDot = -1
    for i, x in name:
      if x == ".": lastDot = i
    for k in n .. name.len:
      if lastDot >= 0 and k > lastDot: break
      if fsrtl(expr, name, e + 1, k): return true
    false
  of ">":
    if n == name.len or name[n] == ".":
      fsrtl(expr, name, e + 1, n)
    else:
      fsrtl(expr, name, e + 1, n + 1)
  of "\"":
    if n == name.len:
      fsrtl(expr, name, e + 1, n)
    else:
      name[n] == "." and fsrtl(expr, name, e + 1, n + 1)
  else:
    n < name.len and upcase(name[n]) == upcase(c) and
      fsrtl(expr, name, e + 1, n + 1)

const ShortLegal = {'A' .. 'Z', '0' .. '9', '!', '#', '$', '%', '&', '\'',
  '(', ')', '-', '@', '^', '_', '`', '{', '}', '~'}

proc fits83(name: string): bool =
  ## A name that is already a valid short name gets no other one.
  let dot = name.find('.')
  let base = if dot < 0: name else: name[0 ..< dot]
  let ext = if dot < 0: "" else: name[dot + 1 .. ^1]
  if base.len notin 1 .. 8 or ext.len > 3 or ext.contains('.') or
      (dot >= 0 and ext.len == 0):
    return false
  for c in base & ext:
    if c.toUpperAscii notin ShortLegal: return false
  true

proc shortNames(name: string): seq[string] =
  ## The short names NTFS may generate for `name` (a model: `~1` to `~4`,
  ## and the hashed form with a fixed hash).
  if fits83(name):
    return
  let cs = chars(name)
  var lastDot = -1
  for i, c in cs:
    if c == ".": lastDot = i
  var baseChars, extChars: seq[string]
  if lastDot <= 0:
    baseChars = cs
  else:
    baseChars = cs[0 ..< lastDot]
    extChars = cs[lastDot + 1 .. ^1]
  proc clean(xs: seq[string]): string =
    for c in xs:
      if c == " " or c == ".": continue
      if c.len == 1 and c[0].toUpperAscii in ShortLegal:
        result.add c[0].toUpperAscii
      else:
        result.add '_'
  let base = clean(baseChars)
  var ext = clean(extChars)
  if ext.len > 3: ext = ext[0 .. 2]
  let tail = if ext.len > 0: "." & ext else: ""
  if base.len > 0:
    for k in 1 .. 4:
      result.add base[0 ..< min(6, base.len)] & "~" & $k & tail
  result.add base[0 ..< min(2, base.len)] & "A1B2~1" & tail

proc windowsMatches(spec, name: string): bool =
  let expr = kernel32Rewrite(spec)
  if fsrtl(expr, chars(name), 0, 0):
    return true
  for short in shortNames(name):
    if fsrtl(expr, chars(short), 0, 0):
      return true
  false

proc derivedNames(spec: string; rng: var Rand; count: int;
                  alphabet: openArray[string]): seq[string] =
  ## Names built from the spec's own DOS form, so its `>`, DOS_DOT and
  ## literals are each reached both ways.
  let expr = kernel32Rewrite(spec)
  for _ in 0 ..< count:
    var name = ""
    for c in expr:
      case c
      of "*":
        for _ in 0 ..< rng.rand(0 .. 3): name.add alphabet[rng.rand(alphabet.high)]
      of "<":
        for _ in 0 ..< rng.rand(0 .. 3):
          let x = alphabet[rng.rand(alphabet.high)]
          if x != ".": name.add x
      of ">":
        if rng.rand(1) == 0:
          let x = alphabet[rng.rand(alphabet.high)]
          if x != ".": name.add x
      of "\"":
        if rng.rand(1) == 0: name.add "."
      else:
        name.add(case rng.rand(2)
          of 0: c
          of 1: (if c == "ſ": "S" else: c.toUpperAscii)
          else: (if c == "ſ": "s" else: c.toLowerAscii))
    if name.len > 0:
      result.add name

suite "Windows search patterns":
  test "t_a_nimble_search_is_pattern_scoped":
    let scope = windowsSearchScope("*.nimble")
    check scope.kind == wskPattern
    check scope.component == "*.??????"
    # The component is a valid pattern detail: it reads back as itself.
    check globScanPattern(GlobPatternDetailPrefix & scope.component &
      " FindFirstFileW run=1") == scope.component
    check consumerMatches(scope.component, "greetlib.nimble")
    check consumerMatches(scope.component, "GREETLIB.NIMBLE")
    check not consumerMatches(scope.component, "UNREAD-NEW.txt")
    check not consumerMatches(scope.component, "greetlib.nim")

  test "t_a_plain_star_is_a_full_listing":
    for spec in ["*", "*.*", "**", "<", "*.", "*\"*"]:
      check windowsSearchScope(spec).kind == wskFullListing

  test "t_a_search_without_a_wildcard_is_a_lookup":
    for spec in ["greetlib.nimble", "a.b", "x"]:
      check windowsSearchScope(spec).kind == wskLookup

  test "t_a_pattern_that_can_match_a_short_name_is_a_full_listing":
    # `*.nim` returns `notes.nimble` through its short name NOTES~1.NIM.
    for spec in ["*.nim", "*.c", "abc*", "a?c.txt", "*~1.*", "????????",
                 "*.???", "x.y", "abcdef~1*", "123456~1*", "*234567~1",
                 "*.123", "*.1"]:
      if windowsSearchScope(spec).kind != wskLookup:
        check windowsSearchScope(spec).kind == wskFullListing
    check windowsSearchScope("*.nim").kind == wskFullListing
    # The bounds themselves: an eight-character base and a three-character
    # extension still fit a short name. Digits, unlike letters, cannot stand
    # for a dot, so in these only the bounds decide.
    check windowsSearchScope("123456~1*").kind == wskFullListing
    check windowsSearchScope("*234567~1").kind == wskFullListing
    check windowsSearchScope("*.123").kind == wskFullListing

  test "t_a_trailing_dot_or_space_is_a_full_listing":
    check windowsSearchScope("*.nimble.").kind == wskFullListing
    check windowsSearchScope("*.nimble ").kind == wskFullListing

  test "t_the_written_component_stays_inside_the_contract":
    for spec in ["*[a].config", "*name with spaces*.config",
                 "*été*.config", "*.json5x", "*<>\"*.manifest"]:
      let scope = windowsSearchScope(spec)
      if scope.kind == wskPattern:
        for c in scope.component:
          check c notin {'/', '\\', '[', ']', ' ', '\t', '\0'}
          check c in {'*', '?'} or ord(c) < 128
        check globScanPattern(GlobPatternDetailPrefix & scope.component) ==
          scope.component

  test "t_every_name_windows_returns_is_accepted_by_the_component":
    # The soundness property, over random names and a fixed set of specs.
    const specs = ["*.nimble", "*.NIMBLE", "*.config", "*-lock.json",
      "*.?????", "*.n?mble", "x*.nimble", "*.nimble*", "*.ni*le",
      "*<.manifest", "*\".manifest", "*>>>>.nimble", "*ſpec.json",
      # A `?` that may match nothing at the end and before a dot (DOS_QM), a
      # dot that may match nothing before `*` (DOS_DOT), and specs at the
      # short-name bounds, each of which a weakened rule would narrow.
      "*.nimbl?", "x?.nimble", "*.nimble.*", "*.nimbl??", "abcdef~1*",
      "123456~1*", "*234567~1", "*.123", "*.1", "abcdefg?.json5"]
    const alphabet = ["a", "B", "n", "I", "m", "b", "l", "e", "E", "N", ".",
      "-", "_", "1", " ", "é", "ſ", "S", "s", "c", "o", "f", "g",
      "j", "x", "p", "~", "M", "L", "+"]
    var rng = initRand(20261210)
    var narrowed = 0
    for spec in specs:
      let scope = windowsSearchScope(spec)
      if scope.kind != wskPattern:
        continue
      inc narrowed
      var names = @["greetlib.nimble", "GREETLIB.NIMBLE", "a.nimble",
        "x.nimble.nimble", ".nimble", "ſpec.json", "Spec.json",
        "pkg.manifest", "p.k.manifest", "pkg-lock.json", "x.nimbl",
        "x.nimble", "abcdef+", "123456+", "234567+", "abc.1234",
        "abcdefghi. 1", "abcdefg.json5", "abcdef+.json5"]
      names.add derivedNames(spec, rng, 2000, alphabet)
      for _ in 0 ..< 4000:
        var name = ""
        for _ in 0 ..< rng.rand(1 .. 14):
          name.add alphabet[rng.rand(alphabet.high)]
        names.add name
      for name in names:
        if windowsMatches(spec, name):
          check consumerMatches(scope.component, name)
    # The property was checked on narrowed specs, not vacuously.
    check narrowed >= 8
