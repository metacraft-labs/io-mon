## Linux: every compile of the shim needs only the C runtime, and allocates
## only from its own heap, whichever linker made it.
##
## The shim is LD_PRELOADed into programs built elsewhere, so each DT_NEEDED
## entry it carries is a library every monitored program must be able to
## load. It uses `libc.so.6` and the loader and nothing else, but Nim adds
## `-lm -lrt -ldl` and `-pthread` to every Linux link, so without
## `--as-needed` AHEAD of those flags the shim also needs `libm.so.6`,
## `librt.so.1`, `libdl.so.2` and `libpthread.so.0`. Those resolve through
## the loading program's search path, and a program's DT_RUNPATH applies only
## to its own direct dependencies, never to a preloaded object's (ld.so(8),
## https://man7.org/linux/man-pages/man8/ld.so.8.html). A program that finds
## its own glibc through its DT_RUNPATH -- what current linkers emit, and
## what a toolchain relocated into a store keeps -- therefore dies before
## main under such a shim:
##
##   ar: error while loading shared libraries: libm.so.6: cannot open shared
##     object file: No such file or directory
##
## THE DEFECT. Only `scripts/build_shim.sh` put `--as-needed` there (through
## `--gcc.linkTmpl` / `--clang.linkTmpl`, which a `--passL` cannot replace: it
## lands after Nim's `-l` flags). A consumer that compiles
## `linux_preload.nim` itself -- Reprobuild's own shim edge does -- linked all
## four satellites in. The settings now live in
## `src/io_mon/shim/linux_preload.nim.cfg`, which every compile of that file
## reads.
##
## The cases: the builder's shim; a plain `nim c` of the shim source with
## only the flags its source requires (what any consumer passes), once per
## compiler family found on PATH; and the polarity control, the same plain
## compile with Nim's default link template restored on the command line,
## which must bring the satellites back. Without it a toolchain that never
## adds them would make the plain case pass over a missing setting.
##
## THE ALLOCATOR. A shim built with `-d:ioMonGlibcPrivateHeap` must import
## none of `malloc`, `calloc`, `realloc` and `free`
## (`src/io_mon/shim/linux_private_heap.c` says what goes wrong in the host
## otherwise), must define all four itself, and must not export them, which
## would replace the host's allocator. Nor may it import a function whose
## purpose is to hand out memory of the C library's allocator (`strdup`,
## `asprintf` and the others listed below), because the shim's `free` stops
## the process on such a pointer. That list cannot see a function that
## allocates only for some arguments (`getcwd(NULL)`) or one reached through
## `dlsym` (`realpath`). The heap used to be reached through GNU ld's
## `--wrap`, which `zig cc` refuses ("unsupported linker arg: --wrap"), so a
## consumer that cross-builds the shim with zig could not link it. The
## polarity control builds without the define and must import all four, or the
## reader below would be blind to them.
##
## ZIG FOR 32-BIT ARM. That consumer's build, `zig cc` for
## `arm-linux-gnueabihf` with glibc 2.38, is the only case here that compiles
## the shim's C for a CPU other than the host's. It also catches C that names
## a system call 32-bit ARM lacks: `SYS_mmap`, twice, stopped this compile.
## zig is provisioned on x86-64 Linux only and required there.
##
## NO MOCKS: the real compilers, linkers, builder and `readelf`.

import foreign_preload_isolation

import std/[os, osproc, sets, streams, strutils, tempfiles, unittest]

import build_test_shim
import zig_cc

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  ShimSource = "src/io_mon/shim/linux_preload.nim"
  VersionScript = "src/io_mon/hooks/linux_preload_versions.map"
  NimDefaultLinkTmpl = "$buildgui $builddll -o $exefile $objfiles $options"
    ## Nim's own `linkTmpl` for gcc and clang (compiler/extccomp.nim), i.e.
    ## the template a compile gets when nothing overrides it.

proc siblingSrc(envName, sibling: string): string =
  ## A dependency's source directory, resolved as `scripts/build_shim.sh`
  ## resolves it: the environment override, else the workspace sibling.
  result = getEnv(envName)
  if result.len == 0:
    result = repoRoot.parentDir / sibling / "src"

proc neededOf(lib: string): seq[string] =
  ## The DT_NEEDED sonames of `lib`, in order. Asserts that `readelf` read
  ## the file, so an empty answer cannot mean "could not read".
  let (output, code) = execCmdEx("readelf -d -W " & quoteShell(lib))
  doAssert code == 0, output
  for line in output.splitLines:
    if "(NEEDED)" in line:
      let start = line.find('[')
      let stop = line.rfind(']')
      if start >= 0 and stop > start:
        result.add line[start + 1 ..< stop]
  doAssert "libc.so.6" in result, lib & " has no libc.so.6 NEEDED:\n" & output

proc unexpectedNeeds(needed: seq[string]): seq[string] =
  ## Every NEEDED entry that is neither `libc.so.6` nor the loader.
  for soname in needed:
    if soname != "libc.so.6" and not soname.startsWith("ld-linux"):
      result.add soname

const
  Allocator = toHashSet(["malloc", "calloc", "realloc", "free"])
  CLibraryOwned = toHashSet(["strdup", "__strdup", "strndup", "__strndup",
    "asprintf", "__asprintf_chk", "vasprintf", "__vasprintf_chk", "reallocarray",
    "posix_memalign", "aligned_alloc", "memalign", "valloc", "pvalloc",
    "getline", "getdelim", "__getdelim", "open_memstream",
    "get_current_dir_name"])
    ## C library functions that always hand out memory of the C library's
    ## allocator.

proc symbols(lib, table: string): tuple[defined, undefined: HashSet[string]] =
  ## The unversioned symbol names of one symbol table of `lib`, `.dynsym` or
  ## `.symtab`. Asserts that the table was there to read.
  let (output, code) = execCmdEx("readelf -W --syms " & quoteShell(lib))
  doAssert code == 0, output
  var inTable, seen = false
  for line in output.splitLines:
    if line.startsWith("Symbol table '"):
      inTable = line.startsWith("Symbol table '" & table & "'")
      seen = seen or inTable
      continue
    # Num: Value Size Type Bind Vis Ndx Name
    let fields = line.splitWhitespace
    if not inTable or fields.len < 8 or not fields[0].endsWith(":"): continue
    let name = fields[7].split('@')[0]
    if fields[6] == "UND": result.undefined.incl name
    elif fields[6] != "Ndx": result.defined.incl name
  doAssert seen, lib & " has no " & table & ":\n" & output

template checkPrivateHeap(lib: string) =
  ## Every allocation the image makes goes to its own heap, and nothing
  ## outside the image can reach that heap. A template, because a `check` in
  ## a proc fails the program and still prints [OK] for the case.
  let dynamic = symbols(lib, ".dynsym")
  let all = symbols(lib, ".symtab")
  checkpoint("allocator symbols of " & lib)
  check dynamic.undefined * (Allocator + CLibraryOwned) ==
    initHashSet[string]()
  check dynamic.defined * Allocator == initHashSet[string]()
  check all.defined * Allocator == Allocator

proc plainCompile(work, cc: string; extra: openArray[string] = [];
    privateHeap = true): tuple[code: int; output, shim: string] =
  ## `nim c` of the shim source with the flags its own source requires and
  ## nothing from `scripts/build_shim.sh`'s link settings: what a consumer
  ## that compiles the shim itself passes.
  let outDir = work / cc
  createDir(outDir)
  result.shim = outDir / "librepro_monitor_shim.so"
  var args = @["c", "--hints:off", "--cc:" & cc, "-d:useMalloc",
    "--app:lib", "--threads:on",
    "--path:src",
    "--path:" & siblingSrc("STACKABLE_HOOKS_SRC", "nim-stackable-hooks"),
    "--path:" & siblingSrc("SHM_GSET_SRC", "nim-shm-gset"),
    "--nimcache:" & (outDir / "nimcache"),
    "--out:" & result.shim]
  # The shim is glibc-only, so these two are on every Linux build, as in
  # `scripts/build_shim.sh`; the control of the allocator check leaves the
  # heap out.
  if privateHeap: args.add "-d:ioMonGlibcPrivateHeap"
  args.add "--passL:-Wl,--version-script=" & VersionScript
  for flag in extra: args.add flag
  args.add ShimSource
  let p = startProcess(findExe("nim"), workingDir = repoRoot, args = args,
    options = {poStdErrToStdOut})
  result.output = p.outputStream.readAll()
  result.code = p.waitForExit()
  p.close()

proc zigCompile(work, zig: string): tuple[code: int; output, shim: string] =
  ## The shim cross-compiled by `zig cc` for 32-bit ARM with glibc 2.38, in
  ## release mode, as a consumer ships it.
  createDir(work)
  plainCompile(work, "clang", zigCcFlags(work, zig, "arm-linux-gnueabihf.2.38") &
    @["--os:linux", "--cpu:arm", "-d:release"])

suite "io-mon Linux shim needs only the C runtime":
  test "the builder's shim needs only libc and the loader":
    if findExe("readelf").len == 0:
      checkpoint("skipped: readelf is required to read the shim's dynamic section")
      skip()
    else:
      let shim = buildPrivateLinuxShim(repoRoot)
      let needed = neededOf(shim)
      checkpoint("NEEDED: " & needed.join(" "))
      check unexpectedNeeds(needed).len == 0
      checkPrivateHeap(shim)

  test "a plain compile of the shim source needs only libc and the loader":
    if findExe("readelf").len == 0 or findExe("nim").len == 0:
      checkpoint("skipped: readelf and nim are required")
      skip()
    else:
      let work = createTempDir("io-mon-shim-needed-", "")
      defer: removeDir(work)
      var compilers: seq[string]
      for cc in ["gcc", "clang"]:
        if findExe(cc).len > 0: compilers.add cc
      checkpoint("compilers: " & compilers.join(" "))
      require compilers.len > 0
      for cc in compilers:
        let built = plainCompile(work, cc)
        if built.code != 0:
          checkpoint(cc & " compile failed:\n" & built.output)
        check built.code == 0
        if built.code == 0:
          let needed = neededOf(built.shim)
          checkpoint(cc & " NEEDED: " & needed.join(" "))
          check unexpectedNeeds(needed).len == 0
          checkPrivateHeap(built.shim)

      # POLARITY: the same compile with Nim's default link template restored
      # on the command line (which outranks the project configuration) must
      # bring the satellites back, or this toolchain never adds them and the
      # case above proved nothing about the configuration.
      let control = plainCompile(work / "control", compilers[0],
        ["--" & compilers[0] & ".linkTmpl:" & NimDefaultLinkTmpl])
      if control.code != 0:
        checkpoint("control compile failed:\n" & control.output)
      require control.code == 0
      let controlNeeded = neededOf(control.shim).toHashSet
      checkpoint("control NEEDED: " & $controlNeeded)
      # `libm` and `librt` specifically: a trailing `--passL:-Wl,--as-needed`
      # already drops `libdl` and `libpthread`, so only these two tell the
      # template apart from a flag placed after Nim's `-l` arguments.
      for soname in ["libm.so.6", "librt.so.1"]:
        check soname in controlNeeded

      # POLARITY of the allocator check: the same compile without the
      # private heap imports all four from the C library.
      let noHeap = plainCompile(work / "no-heap", compilers[0],
        privateHeap = false)
      if noHeap.code != 0:
        checkpoint("compile without the private heap failed:\n" &
          noHeap.output)
      require noHeap.code == 0
      check symbols(noHeap.shim, ".dynsym").undefined * Allocator == Allocator

  test "zig cc links the shim for 32-bit ARM, with its private heap":
    when not (defined(linux) and defined(amd64)):
      checkpoint("skipped: zig is provisioned on x86_64-linux only")
      skip()
    else:
      let zig = testZig()
      checkpoint("IO_MON_TEST_ZIG=" & zig)
      require zig.len > 0 and fileExists(zig)
      let work = createTempDir("io-mon-shim-zig-", "")
      defer: removeDir(work)
      let built = zigCompile(work, zig)
      if built.code != 0:
        checkpoint("zig compile failed:\n" & built.output)
      check "unsupported linker arg" notin built.output
      require built.code == 0
      let (header, headerCode) = execCmdEx("readelf -h " &
        quoteShell(built.shim))
      checkpoint(header)
      check headerCode == 0
      check "ELF32" in header
      check " ARM" in header
      let needed = neededOf(built.shim)
      checkpoint("zig NEEDED: " & needed.join(" "))
      check unexpectedNeeds(needed).len == 0
      checkPrivateHeap(built.shim)
