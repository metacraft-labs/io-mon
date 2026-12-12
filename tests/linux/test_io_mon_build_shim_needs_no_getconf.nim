## test_io_mon_build_shim_needs_no_getconf — `build_shim.sh` links the Linux
## shim with its symbol-version script and its private heap whether or not
## the build's PATH carries `getconf`.
##
## WHY. The shim is glibc-only, and its C code decides that at compile time
## from the libc headers the compiler uses: the hook runtime refuses a
## non-glibc compiler with `#error` and always emits
## `.symver ...,dlsym@@GLIBC_2.34`, which needs the version node that
## `src/io_mon/hooks/linux_preload_versions.map` defines. The build script
## used to add that map (and `-d:ioMonGlibcPrivateHeap`) only when
## `getconf GNU_LIBC_VERSION` succeeded on the build host. A consumer whose
## hermetic action PATH carried no `getconf` therefore linked against glibc
## without the map, and `ld` failed with
## `version node not found for symbol dlsym@@GLIBC_2.34`, a message that
## names neither `getconf` nor the script. The same probe failure also
## dropped the private heap without a word. The script must choose both by the
## compile-time fact the C code uses, so a missing `getconf` changes nothing
## (docs/contributors/architecture.md, "glibc only").
##
## HOW. No mocks. The test builds a PATH that holds a symbolic link to every
## executable on the real PATH except `getconf` (the first of each name wins,
## as PATH lookup would), so every tool the build runs is the real one and
## only `getconf` is absent. It runs the production `scripts/build_shim.sh`
## under that PATH, with the real compiler and linker, and reads the
## published shim with the real `readelf`:
##   * the default version of the exported `dlsym` is `GLIBC_2.34` (the map
##     was applied);
##   * the private heap's `__wrap_malloc` is defined (the heap was compiled
##     in). It is a local symbol, so both runs keep the static symbol table
##     (`IO_MON_SHIM_KEEP_SYMBOLS=1`; the published shim is stripped).
## Anti-vacuity: `getconf` is NOT found under the test PATH, so a script that
## probed it would take its no-map branch on exactly this run (measured: the
## probing script failed here with the `version node not found` error above),
## while `nim` still is. The compiler is glibc's, or the shim's own `#error`
## would stop the build. A negative control builds with the unmodified PATH
## and must show the same two facts, so the two runs differ only in `getconf`.

import foreign_preload_isolation

import std/[os, osproc, sequtils, sets, strtabs, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  shimName = "librepro_monitor_shim.so"

proc pathWithout(binDir, excluded: string): string =
  ## Populates `binDir` with a link to each executable on PATH except
  ## `excluded`, in PATH order, and returns `binDir` as the whole new PATH.
  createDir(binDir)
  var seen = initHashSet[string]()
  for dir in getEnv("PATH").split(PathSep):
    if dir.len == 0 or not dirExists(dir): continue
    for kind, path in walkDir(dir):
      let name = path.extractFilename
      if name == excluded or name in seen: continue
      if kind notin {pcFile, pcLinkToFile}: continue
      # A link whose target is missing (GitHub's Ubuntu image has a dangling
      # /usr/local/bin/now) runs nothing, and an exec's PATH search moves on
      # past it, so it is no tool of this PATH. `fileExists` follows the link;
      # `getFilePermissions` would raise on it.
      if not fileExists(path): continue
      if fpUserExec notin getFilePermissions(path) and
          fpOthersExec notin getFilePermissions(path):
        continue
      seen.incl name
      createSymlink(path, binDir / name)
  binDir

proc buildEnv(work: string; path = ""): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for key, value in envPairs(): result[key] = value
  result["IO_MON_SHIM_OUT_DIR"] = work / "lib"
  result["IO_MON_SHIM_NIMCACHE_DIR"] = work / "nimcache"
  # Keep the static symbol table, which the script otherwise strips: the
  # private heap's `__wrap_malloc` is a local symbol, found only there.
  result["IO_MON_SHIM_KEEP_SYMBOLS"] = "1"
  if path.len > 0:
    result["PATH"] = path

proc runBuildShim(env: StringTableRef): tuple[output: string, exitCode: int] =
  execCmdEx(quoteShellCommand([findExe("bash"),
    repoRoot / "scripts" / "build_shim.sh"]), env = env, workingDir = repoRoot)

proc readelf(args: openArray[string]; lib: string): string =
  let (output, code) = execCmdEx(quoteShellCommand(
    @[findExe("readelf")] & @args & @[lib]))
  doAssert code == 0, output
  output

proc checkShim(lib: string) =
  ## The two facts the version script and the private heap leave in the
  ## image.
  let dynSyms = readelf(["--dyn-syms", "-W"], lib)
  checkpoint("dlsym entries:\n" & dynSyms.splitLines.filterIt("dlsym" in it).join("\n"))
  check " dlsym@@GLIBC_2.34" in dynSyms
  var wrapDefined = false
  for line in readelf(["-s", "-W"], lib).splitLines:
    let fields = line.splitWhitespace
    # Num: Value Size Type Bind Vis Ndx Name
    if fields.len >= 8 and fields[7] == "__wrap_malloc" and fields[6] != "UND":
      wrapDefined = true
  check wrapDefined

suite "build_shim.sh does not depend on getconf":

  test "negative control: the shim built with the full PATH":
    let work = createTempDir("io-mon-shim-getconf-control-", "")
    defer: removeDir(work)
    let (output, code) = runBuildShim(buildEnv(work))
    checkpoint("build_shim.sh output:\n" & output)
    require code == 0
    checkShim(work / "lib" / shimName)

  test "without getconf on PATH the shim still carries the map and the heap":
    let work = createTempDir("io-mon-shim-no-getconf-", "")
    defer: removeDir(work)
    let path = pathWithout(work / "bin", "getconf")
    let env = buildEnv(work, path)
    let (probe, probeCode) = execCmdEx("command -v getconf", env = env)
    checkpoint("command -v getconf under the test PATH: " & probe)
    require probeCode != 0
    let (nimPath, _) = execCmdEx("command -v nim", env = env)
    require nimPath.strip.len > 0

    let (output, code) = runBuildShim(env)
    checkpoint("build_shim.sh output:\n" & output)
    check "version node not found" notin output
    require code == 0
    checkShim(work / "lib" / shimName)
