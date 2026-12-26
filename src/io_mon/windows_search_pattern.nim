## The search pattern of a Windows directory search, as a pattern component
## the consumer of a pattern-scoped enumeration can match.
##
## `FindFirstFileW("<dir>\*.nimble")` lists the entries of `<dir>` whose
## names match `*.nimble`, so what it observes is which names match, as a
## glob(3) scan on Linux does (`GlobPatternDetailPrefix`). The Windows shim
## records such a search as a PATTERN-SCOPED `mrDirectoryEnumerate` only when
## the component it writes is sound for the consumer: every name Windows could
## have returned must also be accepted by the consumer's matcher
## (`*` any run, `?` one or more bytes, everything else a byte compared
## exactly, case-sensitively). Otherwise the search is recorded as the full
## listing it was before, which is a superset of the scope and always sound.
##
## WINDOWS MATCHING, AND WHAT THIS DOES WITH EACH PART OF IT.
##
## * Case. The file system compares the expression with the names without
##   regard to case, by its own upcase table, which also folds some non-ASCII
##   letters onto ASCII ones (U+017F LATIN SMALL LETTER LONG S upcases to
##   `S`). The consumer compares bytes. So every character that has, or may
##   have, another case is written as `?`: every ASCII letter and every
##   non-ASCII character. ASCII digits and ASCII punctuation have no case and
##   no other character upcases onto them, so they stay literal.
## * The wildcards. `kernel32!FindFirstFileExW` rewrites the caller's pattern
##   into the DOS wildcards before the file system sees it: a `?` becomes
##   DOS_QM (`>`, one character, or none at the end of the name or before a
##   dot), a `.` followed by `?`, `*` or the end becomes DOS_DOT (`"`, a dot,
##   or none at the end of the name), and a `*` followed by a `.` becomes
##   DOS_STAR (`<`, any run up to the name's final dot). A caller may also
##   pass the DOS wildcards themselves. Each of these, and `*`, is written as
##   `*`, which accepts every run any of them accepts. `FsRtlIsNameInExpression`
##   documents the wildcards:
##   https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisnameinexpression
## * Short (8.3) names. NTFS and FAT also match the expression against a
##   name's generated short name, so `*.nim` returns `notes.nimble` through
##   its short name `NOTES~1.NIM`, and the consumer, which sees only long
##   names, would reject it. Whether a volume generates short names is a
##   per-volume setting that can change, and a short name cannot be predicted
##   from the long one. So a component that can match ANY short name, a base
##   of one to eight characters with an optional dot and one to three more,
##   is not written at all: the search is recorded as a full listing. A
##   component that needs a dot followed by four or more characters, or nine
##   or more characters with no dot, can match no short name, and the long
##   name is then the only name that can have matched.
##   https://learn.microsoft.com/windows/win32/fileio/naming-a-file#short-vs-long-names
## * Trailing dots and spaces. Win32 path handling strips them from the last
##   component, so a search that ends in either is recorded as a full listing
##   rather than reasoned about.
## * A search with no wildcard names one entry (a lookup, not a listing) and
##   is left as the shim recorded it before.
##
## The result never holds `/`, `\`, `[`, whitespace or NUL, the characters
## outside the contract of `GlobPatternDetailPrefix`, because each of them is
## either a separator or is written as `?`.

type
  WindowsSearchKind* = enum
    wskLookup        ## The search names one entry: no wildcard at all.
    wskFullListing   ## Record the directory's full listing.
    wskPattern       ## Record a pattern-scoped enumeration with `component`.

  WindowsSearchScope* = object
    kind*: WindowsSearchKind
    component*: string
      ## The pattern component, for `wskPattern` only.

  PatternToken = object
    ## One element of a translated component: `star` (any run), `some` (one
    ## or more characters, the consumer's `?`), or the literal `ch`.
    star, some: bool
    ch: char

const
  Win32Wildcards = {'*', '?', '<', '>', '"'}
  CaselessLiterals = {'0' .. '9', '!', '#', '$', '%', '&', '\'', '(', ')',
    '+', ',', '-', '.', ';', '=', '@', '^', '_', '`', '{', '}', '~'}
    ## Printable ASCII with no case and allowed in a file name, minus the
    ## characters outside the consumer's contract (`[`, `]` is kept out with
    ## it for symmetry) and the wildcards.
  ShortBaseMax = 8
  ShortExtMax = 3

func utf8SequenceLength(lead: char): int =
  ## The length of the UTF-8 sequence that starts with `lead`, 1 for a byte
  ## that cannot start one (it is then consumed alone and written as `?`).
  let b = ord(lead)
  if b < 0x80: 1
  elif b >= 0xF0 and b < 0xF8: 4
  elif b >= 0xE0: 3
  elif b >= 0xC0: 2
  else: 1

func translate(spec: string): seq[PatternToken] =
  ## The tokens of `spec` (one path component), each Windows construct
  ## replaced by a consumer construct that accepts at least as much.
  var i = 0
  while i < spec.len:
    let c = spec[i]
    var token: PatternToken
    case c
    of '*', '<', '>', '"':
      token.star = true
    of '?':
      # kernel32 turns it into DOS_QM, which may also match nothing.
      token.star = true
    of '.':
      let next = if i + 1 < spec.len: spec[i + 1] else: '\0'
      if next in {'?', '*'} or i + 1 == spec.len:
        token.star = true # DOS_DOT: a dot, or nothing at the end
      else:
        token.ch = '.'
    else:
      if c in CaselessLiterals:
        token.ch = c
      else:
        token.some = true
        i += utf8SequenceLength(c) - 1
    if token.star and result.len > 0 and result[^1].star:
      discard # `**` is `*`
    else:
      result.add(token)
    inc i

proc matchesSomeShortName(tokens: seq[PatternToken]): bool =
  ## Whether the component can match a name of the 8.3 shape: one to eight
  ## characters with no dot, then optionally a dot and one to three more.
  ## Each token is read as the consumer reads it (`some` is one or more
  ## characters), which accepts more than Windows does, so a "no" here is a
  ## "no" for the Windows pattern too.
  ##
  ## A search over (token position, short-name position): the short-name
  ## position is (`inExt`, characters so far), at most 8 + 1 + 3 states, so
  ## the search is tiny. A character is either a dot or a non-dot; a non-dot
  ## literal matches only itself, so "a non-dot that is this literal" and "a
  ## non-dot no literal names" are the alphabet.
  type State = tuple[pos: int; inExt: bool; count: int; someOpen: bool]
  var seen: seq[State]
  var frontier: seq[State] = @[(pos: 0, inExt: false, count: 0, someOpen: false)]
  proc closure(s: State; tokens: seq[PatternToken]): seq[State] =
    # A `star` may match nothing, and an open `some` (one character already
    # taken) may stop: both advance without consuming.
    result = @[s]
    var i = 0
    while i < result.len:
      let t = result[i]
      if t.pos < tokens.len and tokens[t.pos].star:
        result.add((pos: t.pos + 1, inExt: t.inExt, count: t.count,
          someOpen: false))
      if t.someOpen:
        result.add((pos: t.pos + 1, inExt: t.inExt, count: t.count,
          someOpen: false))
      inc i
  while frontier.len > 0:
    var next: seq[State]
    for raw in frontier:
      for s in closure(raw, tokens):
        if s in seen:
          continue
        seen.add(s)
        # Accept: every token consumed, and a whole short name read.
        if s.pos == tokens.len and not s.someOpen and s.count >= 1:
          return true
        # Consume one character of each kind.
        for kind in 0 .. 1:
          let isDot = kind == 0
          # The short-name side.
          var inExt = s.inExt
          var count = s.count
          if isDot:
            if s.inExt or s.count == 0:
              continue
            inExt = true
            count = 0
          else:
            if count >= (if inExt: ShortExtMax else: ShortBaseMax):
              continue
            inc count
          # The pattern side.
          if s.someOpen:
            # More characters for the open `some`.
            next.add((pos: s.pos, inExt: inExt, count: count, someOpen: true))
          if s.pos < tokens.len:
            let t = tokens[s.pos]
            if t.star:
              next.add((pos: s.pos, inExt: inExt, count: count,
                someOpen: false))
            elif t.some:
              if not s.someOpen:
                next.add((pos: s.pos, inExt: inExt, count: count,
                  someOpen: true))
            elif (t.ch == '.') == isDot and not s.someOpen:
              # A literal: a dot matches a dot; a non-dot literal matches the
              # non-dot that is itself, which the short-name side admits.
              next.add((pos: s.pos + 1, inExt: inExt, count: count,
                someOpen: false))
    frontier = next
  false

func render(tokens: seq[PatternToken]): string =
  for t in tokens:
    if t.star: result.add('*')
    elif t.some: result.add('?')
    else: result.add(t.ch)

proc windowsSearchScope*(component: string): WindowsSearchScope =
  ## How to record a `FindFirstFileW`/`FindFirstFileExW` search whose last
  ## path component is `component`, after kernel32's rewrite into DOS
  ## wildcards. See the module note. An expression handed to the file system
  ## as it is (`NtQueryDirectoryFile(Ex)`'s `FileName`) is not translated: the
  ## shim records those searches as full listings.
  var wild = false
  for c in component:
    if c in Win32Wildcards:
      wild = true
      break
  if not wild:
    return WindowsSearchScope(kind: wskLookup)
  if component[^1] in {'.', ' '}:
    return WindowsSearchScope(kind: wskFullListing)
  let tokens = translate(component)
  var narrows = false
  for t in tokens:
    if not t.star:
      narrows = true
      break
  if not narrows or matchesSomeShortName(tokens):
    return WindowsSearchScope(kind: wskFullListing)
  WindowsSearchScope(kind: wskPattern, component: render(tokens))
