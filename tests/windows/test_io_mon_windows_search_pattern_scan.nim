## test_io_mon_windows_search_pattern_scan - a `FindFirstFileW` search with a
## pattern is recorded pattern-scoped, as a Linux glob(3) scan is, and every
## search the shim cannot narrow soundly stays a full listing.
##
## WHY. A consumer keys a pattern-scoped enumeration on the names that match
## its pattern, and any other enumeration on the directory's whole listing.
## The Nim compiler looks for a package's `*.nimble` with
## `FindFirstFileW("<dir>\*.nimble")`; recorded as a full listing, every new
## file beside a compiled module re-ran the compile. Recorded with a pattern
## the consumer matches more narrowly than Windows does, a new name Windows
## would have returned is missed: a false cache hit. So this checks both
## directions on the records a real search leaves:
##
##   1. PATTERN: `<dir>\*.nimble` is one enumeration of `<dir>` whose detail
##      reads back (`globScanPattern`) as `*.??????`, a component that
##      accepts `pkg.nimble` and `PKG.NIMBLE` and rejects `notes.txt`.
##   2. FULL: `<dir>\*` is one enumeration of `<dir>` with no pattern.
##   3. EDGE: `<dir>\*.n?mble` (a `?`, which kernel32 turns into a DOS
##      wildcard that may match nothing) is narrowed to a component that still
##      accepts every name the search returned, checked against the names
##      the search really returned.
##   4. FALLBACK: `<dir>\*.nim` can match a short (8.3) name such as
##      `NOTES~1.NIM` for `notes.nimble`, so it is a full listing. It runs
##      in a directory of its own, where no other search can stand in for it.
##   5. NO DIRECTORY PART: a search Win32 resolves against the process's
##      current directories is recorded against the directory it listed:
##      `*.nimble` and `<drive>:*.nimble` (the current directory, here on the
##      current drive), `pkg\*.nimble` (a directory under it), `\*.nimble` and
##      `/*.nimble` (the root of the current drive), each pattern-scoped, and
##      `*` as the current directory's full listing. No record names the
##      pattern itself as its path, which is a directory nobody listed.
##
## The translation's own soundness property, over many names, is
## `tests/portable/test_io_mon_windows_search_pattern.nim`.
##
## Mocks: none. A real monitored child runs real `FindFirstFileW` searches
## under this checkout's shim (`build/lib`); it is on the isolation list for
## that reason (an enclosing monitor would inject its own shim).

import std/[os, strutils, tempfiles, unittest, widestrs]

import io_mon

const SearchProbeArg = "--search-probe"
const RelativeProbeArg = "--relative-probe"

let BuiltShim = currentSourcePath.parentDir.parentDir.parentDir / "build" /
  "lib" / "librepro_monitor_shim.dll"

type
  WinHandle = pointer
  Win32FindDataW {.bycopy.} = object
    dwFileAttributes: uint32
    ftCreationTime, ftLastAccessTime, ftLastWriteTime: array[2, uint32]
    nFileSizeHigh, nFileSizeLow: uint32
    dwReserved0, dwReserved1: uint32
    cFileName: array[260, uint16]
    cAlternateFileName: array[14, uint16]

proc FindFirstFileW(lpFileName: WideCString; data: ptr Win32FindDataW):
    WinHandle {.importc, stdcall, dynlib: "kernel32".}
proc FindNextFileW(h: WinHandle; data: ptr Win32FindDataW): int32
  {.importc, stdcall, dynlib: "kernel32".}
proc FindClose(h: WinHandle): int32 {.importc, stdcall, dynlib: "kernel32".}

proc wideName(a: array[260, uint16]): string =
  var w: seq[Utf16Char]
  for c in a:
    if c == 0'u16: break
    w.add Utf16Char(c)
  w.add Utf16Char(0)
  $cast[WideCString](addr w[0])

proc search(spec: string): seq[string] =
  ## The names one raw `FindFirstFileW` search returns.
  var data: Win32FindDataW
  let h = FindFirstFileW(newWideCString(spec), addr data)
  if h == nil or cast[uint](h) == high(uint):
    return
  result.add wideName(data.cFileName)
  while FindNextFileW(h, addr data) != 0:
    result.add wideName(data.cFileName)
  discard FindClose(h)

proc runSearchProbe(dir, outFile: string): int =
  ## The child: one search per spec, the returned names written out so the
  ## parent can hold the recorded pattern against them.
  var lines: seq[string]
  for spec in ["*.nimble", "*", "*.n?mble", "*.nim"]:
    lines.add spec & "\t" & search(dir & "\\" & spec).join("|")
  discard search(dir & "-short\\*.nim")
  writeFile(outFile, lines.join("\n"))
  0

proc runRelativeProbe(work, outFile: string): int =
  ## The child for case 5: searches with no directory part, a drive-relative
  ## one, root-relative ones and a relative one, from `work\pkg` and `work`.
  var lines: seq[string]
  setCurrentDir(work / "pkg")
  let drive = getCurrentDir()[0 .. 1]
  for spec in ["*.nimble", drive & "*.nimble", "\\*.nimble", "/*.nimble",
               "*"]:
    lines.add spec & "\t" & search(spec).join("|")
  setCurrentDir(work)
  lines.add "pkg\\*.nimble\t" & search("pkg\\*.nimble").join("|")
  writeFile(outFile, lines.join("\n"))
  0

proc consumerMatches(pattern, name: string): bool =
  ## The consumer contract of `GlobPatternDetailPrefix`: `*` any run, `?`
  ## one or more bytes, anything else exact.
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

when isMainModule:
  let args = commandLineParams()
  if args.len == 3 and args[0] == SearchProbeArg:
    quit(runSearchProbe(args[1], args[2]))
  if args.len == 3 and args[0] == RelativeProbeArg:
    quit(runRelativeProbe(args[1], args[2]))

  suite "Windows FindFirstFileW pattern scans":
    if not fileExists(BuiltShim):
      test "the shim is built":
        checkpoint "build the shim first: " & BuiltShim
        check false
    else:
      let work = createTempDir("io-mon-", "-search-scan")
      let dir = work / "pkg"
      createDir(dir)
      for name in ["pkg.nimble", "OTHER.NIMBLE", "notes.txt", "notes.nimble",
                   "mod.nim"]:
        writeFile(dir / name, "x")
      createDir(work / "pkg-short")
      writeFile(work / "pkg-short" / "notes.nimble", "x")
      let names = work / "names.tsv"
      putEnv("REPRO_MONITOR_SHIM_LIB", BuiltShim)
      let monitored = runMonitored(FsSnoopRequest(
        command: @[getAppFilename(), SearchProbeArg, dir, names],
        depFilePath: work / "evidence.iomon"))
      var returned: seq[(string, seq[string])]
      if fileExists(names):
        for line in readFile(names).splitLines():
          let parts = line.split('\t')
          if parts.len == 2:
            returned.add (parts[0], (if parts[1].len == 0: @[]
                                     else: parts[1].split('|')))

      proc enumerations(): seq[MonitorRecord] =
        for r in monitored.records:
          if r.kind == mrDirectoryEnumerate and
              r.path.toLowerAscii.endsWith("\\pkg"):
            result.add r

      proc namesFor(spec: string): seq[string] =
        for (s, n) in returned:
          if s == spec: return n

      test "the child ran and the searches returned names":
        check monitored.exitCode == 0
        check returned.len == 4
        check "pkg.nimble" in namesFor("*.nimble")
        check "OTHER.NIMBLE" in namesFor("*.nimble")

      test "1. a *.nimble search is pattern-scoped":
        var patterns: seq[string]
        for r in enumerations():
          let p = globScanPattern(r.detail)
          if p.len > 0 and "FindFirstFileW" in r.detail:
            patterns.add p
        checkpoint $patterns
        check "*.??????" in patterns
        check consumerMatches("*.??????", "PKG.NIMBLE")
        check not consumerMatches("*.??????", "notes.txt")
        # Every name the real search returned is accepted by the component.
        for name in namesFor("*.nimble"):
          check consumerMatches("*.??????", name)

      test "2. a plain star search is a full listing":
        var full = 0
        for r in enumerations():
          if globScanPattern(r.detail).len == 0 and
              r.detail.startsWith("FindFirstFileW"):
            inc full
        # `*` and `*.nim` (case 4) are the full listings of `pkg`. Their
        # records are identical, and a writer that collapses a repeated
        # observation keeps one of them, so at least one, at most two.
        check full in 1 .. 2

      test "3. a ? search is narrowed to a component that accepts its names":
        var found = false
        for r in enumerations():
          let p = globScanPattern(r.detail)
          if p.len > 0 and p != "*.??????":
            found = true
            checkpoint p
            for name in namesFor("*.n?mble"):
              check consumerMatches(p, name)
        check found

      test "4. a pattern that can match a short name is a full listing":
        # `*.nim` returns `notes.nimble` wherever the volume generates short
        # names; either way the record must not narrow.
        for r in enumerations():
          check globScanPattern(r.detail) notin ["*.???", "*.nim"]
        var alone: seq[string]
        for r in monitored.records:
          if r.kind == mrDirectoryEnumerate and
              r.path.toLowerAscii.endsWith("\\pkg-short"):
            alone.add r.detail
        checkpoint $alone
        # Exactly the one search of this directory, and it is unscoped.
        check alone.len == 1
        for detail in alone:
          check detail.startsWith("FindFirstFileW")
          check globScanPattern(detail).len == 0

      test "5. a search with no directory part names the directory listed":
        let relNames = work / "relative-names.tsv"
        let relative = runMonitored(FsSnoopRequest(
          command: @[getAppFilename(), RelativeProbeArg, work, relNames],
          depFilePath: work / "relative.iomon"))
        check relative.exitCode == 0
        var relReturned: seq[(string, seq[string])]
        if fileExists(relNames):
          for line in readFile(relNames).splitLines():
            let parts = line.split('\t')
            if parts.len == 2:
              relReturned.add (parts[0], (if parts[1].len == 0: @[]
                                          else: parts[1].split('|')))
        check relReturned.len == 6
        # The searches really listed `pkg` (the first four lines name the
        # current directory, `pkg`, or a directory under `work`).
        for (spec, found) in relReturned:
          if spec in ["*.nimble", "pkg\\*.nimble"] or
              (spec.len == 10 and spec[1] == ':'):
            checkpoint spec
            check "pkg.nimble" in found
        proc same(a, b: string): bool =
          a.strip(leading = false, chars = {'\\', '/'}).cmpIgnoreCase(
            b.strip(leading = false, chars = {'\\', '/'})) == 0
        let root = dir[0 .. 2] # `<drive>:\`
        # Counted as kinds of record, not occurrences: a writer that
        # collapses a repeated observation records identical searches once.
        var pkgScoped, pkgFull, rootScoped, other = 0
        for r in relative.records:
          if r.kind != mrDirectoryEnumerate or
              not r.detail.contains("FindFirstFileW"):
            continue
          checkpoint r.path & " :: " & r.detail
          # Never the pattern itself as a path: `*` and `?` name nothing.
          check '*' notin r.path and '?' notin r.path
          let p = globScanPattern(r.detail)
          if same(r.path, dir):
            if p == "*.??????": inc pkgScoped
            elif p.len == 0: inc pkgFull
            else: inc other
          elif r.path.cmpIgnoreCase(root) == 0 and p == "*.??????":
            inc rootScoped
          else:
            inc other
        # `*.nimble`, `<drive>:*.nimble` and `pkg\*.nimble` name `pkg` with
        # the pattern; `*` names it as a full listing; `\*.nimble` and
        # `/*.nimble` name the drive's root with the pattern. Nothing else:
        # no record names the pattern, the spelled part or another directory
        # (the current directory did not change during a search), and none
        # is missing.
        check pkgScoped in 1 .. 3
        check pkgFull == 1
        check rootScoped in 1 .. 2
        check other == 0

      try: removeDir(work)
      except OSError: discard
