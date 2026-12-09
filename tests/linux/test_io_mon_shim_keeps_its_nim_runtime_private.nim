## Linux: the preloaded shim keeps its Nim runtime private, so a monitored
## program that loads a Nim library runs that library's own `NimMain`.
##
## WHY. The shim is a Nim `--app:lib` library. Nim gives such a library the
## entry points `NimMain`, `NimMainInit` and `NimDestroyGlobals` with default
## visibility, so unless the link hides them they are global dynamic
## symbols. An `LD_PRELOAD`ed object comes first in the global lookup scope
## (ld.so(8), https://man7.org/linux/man-pages/man8/ld.so.8.html), so a
## monitored program that loads ANOTHER Nim library and calls that library's
## `NimMain` -- a C host calling it directly, or the library calling it
## through its own PLT, as an nginx module written in Nim does -- binds to the
## shim's definition instead. The library's runtime and module initialisers
## then never run: a server module answered every request with "no app
## registered" under the shim and correctly without it. The shim must be
## transparent to the program it monitors, so its dynamic symbol table holds
## the hooked functions and its control ABI, and nothing of the Nim runtime.
## `src/io_mon/hooks/linux_preload_versions.map` makes them local.
##
## The cases:
##   1. STRUCTURAL: the shim built by `scripts/build_shim.sh` defines no
##      global or weak dynamic symbol whose name starts with `Nim` or `nim`.
##   2. BEHAVIOUR: a Nim `--app:lib` library and a C driver linked against it,
##      run bare (the positive control: the library initialises) and with only
##      `LD_PRELOAD=<shim>` added. Both the caller-calls-`NimMain` and the
##      library-calls-its-own-`NimMain` shapes must see the library's
##      runtime-initialised global.
##
## NO MOCKS: the real shim builder, Nim compiler, C compiler, loader and
## `readelf`.
import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, tempfiles, unittest]

import build_test_shim, unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  helperRoot = repoRoot / "tests" / "helpers"
  ## `"initialised by " & "NimMain"`, set only by the library's own runtime.
  expectedGreetingLen = len("initialised by NimMain")

proc exportedNimRuntimeSymbols(lib: string): seq[string] =
  ## Defined GLOBAL/WEAK dynamic symbols of `lib` named `Nim*` / `nim*`.
  let (output, code) = execCmdEx("readelf --dyn-syms -W " & quoteShell(lib))
  doAssert code == 0, output
  var defined = 0
  for line in output.splitLines:
    # `Num: Value Size Type Bind Vis Ndx Name`
    let fields = line.splitWhitespace
    if fields.len < 8 or not fields[0].endsWith(":") or fields[6] == "UND":
      continue
    if fields[4] notin ["GLOBAL", "WEAK"]:
      continue
    inc defined
    let name = fields[7].split('@')[0]
    if name.startsWith("Nim") or name.startsWith("nim"):
      result.add name
  # Anti-vacuity: the hooked functions are defined globals, so a parse that
  # saw none did not read the table.
  doAssert defined > 50, "readelf listed only " & $defined &
    " defined globals in " & lib & ":\n" & output

let work = createTempDir("io-mon-nim-runtime-private-", "")
let shim = buildPrivateLinuxShim(repoRoot)

proc buildProbe(): string =
  ## Build the Nim library and its C driver; return the driver's path.
  let libDir = work / "lib"
  createDir(libDir)
  let lib = libDir / "libnim_lib_runtime_probe.so"
  let nimBuild = execCmdEx(quoteShell(getEnv("NIM", "nim")) &
    # `-fsemantic-interposition`: the library's own calls to its exported
    # `NimMain` (from the `NimMainInit` load constructor Nim generates, and
    # from `nim_probe_self_init`) go through its PLT, as gcc compiles them by
    # default. clang binds a call to a function defined in the same file
    # directly unless told this, which would hide the defect from the
    # library's own calls whatever the shim exports.
    " c --hints:off --warnings:off --app:lib" &
    " --passC:-fsemantic-interposition --nimcache:" &
    quoteShell(work / "nimcache") & " --out:" & quoteShell(lib) & " " &
    quoteShell(helperRoot / "nim_lib_runtime_probe.nim"))
  doAssert nimBuild.exitCode == 0, nimBuild.output
  # The library must export its own NimMain, or the experiment has no subject.
  let libSyms = execCmdEx("readelf --dyn-syms -W " & quoteShell(lib))
  doAssert libSyms.exitCode == 0 and " NimMain" in libSyms.output,
    libSyms.output
  # ... and must call it through the global lookup scope (a PLT slot), the
  # binding a preloaded object can take over.
  let libRelocs = execCmdEx("readelf -rW " & quoteShell(lib))
  var pltSlot = false
  for line in libRelocs.output.splitLines:
    if "JUMP_SLO" in line and line.splitWhitespace[^3] == "NimMain":
      pltSlot = true
  doAssert libRelocs.exitCode == 0 and pltSlot, libRelocs.output
  let compiler = findExe("gcc")
  doAssert compiler.len > 0, "gcc is required"
  result = work / "nim_lib_runtime_driver"
  let cBuild = execCmdEx(quoteShell(compiler) & " -std=c11 -O2 -Wall " &
    quoteShell(helperRoot / "nim_lib_runtime_driver.c") & " -L" &
    quoteShell(libDir) & " -lnim_lib_runtime_probe -Wl,-rpath," &
    quoteShell(libDir) & " -o " & quoteShell(result))
  doAssert cBuild.exitCode == 0, cBuild.output

let driver = buildProbe()

proc runDriver(mode: string; preload: string): tuple[output: string, code: int] =
  let env = unmonitoredEnv()
  if preload.len > 0:
    env["LD_PRELOAD"] = preload
  let p = startProcess(driver, args = [mode], env = env,
    options = {poStdErrToStdOut})
  result.output = p.outputStream.readAll()
  result.code = p.waitForExit()
  p.close()

suite "the preloaded shim keeps its Nim runtime private":
  test "the shim exports no Nim runtime symbol":
    let leaked = exportedNimRuntimeSymbols(shim)
    checkpoint("exported Nim runtime symbols: " & leaked.join(", "))
    check leaked.len == 0

  for mode in ["caller", "self"]:
    test "a Nim library's own NimMain runs under the shim (" & mode & ")":
      let bare = runDriver(mode, "")
      checkpoint("bare: exit=" & $bare.code & " " & bare.output)
      # Positive control: without the shim the library initialises.
      require bare.code == 0
      require ("GREETING_LEN=" & $expectedGreetingLen) in bare.output
      let shimmed = runDriver(mode, shim)
      checkpoint("shim: exit=" & $shimmed.code & " " & shimmed.output)
      check shimmed.code == 0
      check ("GREETING_LEN=" & $expectedGreetingLen) in shimmed.output

removeDir(work)
