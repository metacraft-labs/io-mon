## Linux: the monitor must not change how a `dlopen` resolves when the
## caller's search path uses a dynamic string token other than `$ORIGIN`.
##
## docs/cases/dlopen-runpath-transparency.md, alternative B: the wrapper
## expands every dynamic string token as `ld.so(8)` expands it, `$ORIGIN`,
## `$LIB` and `$PLATFORM`, and a directory whose token it cannot expand makes
## it pass the soname through rather than skip that directory.
##
## The case below gives a program one valid location for its plugin, a
## DT_RUNPATH entry spelled with `$LIB`. The plugin is built into both
## spellings `$LIB` can expand to (`lib` and `lib64`), so the fixture does not
## depend on how this glibc was configured. Unmonitored, the loader finds it.
## Monitored, the outcome must be the same.
##
## The control is the same program with the same plugin reached through a
## `$ORIGIN`-only entry, which the wrapper already reproduces.
##
## NO MOCKS: real `cc`-built objects, the real shim, the real `io-mon run`
## driver and the real dynamic loader. Each assertion compares the monitored
## outcome with the unmonitored one measured in the same run.

import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import expected_failure

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const appSource = """
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
  void *h = dlopen("libtokplug.so", RTLD_NOW);
  if (h == NULL) { fprintf(stderr, "dlopen-failed: %s\n", dlerror()); return 1; }
  int (*answer)(void) = (int (*)(void))dlsym(h, "tokplug_answer");
  if (answer == NULL) { fprintf(stderr, "dlsym-failed\n"); return 2; }
  printf("tokplug_answer=%d\n", answer());
  return 0;
}
"""

suite "io-mon Linux dlopen with dynamic string tokens":
  let work = getTempDir() / ("io-mon-dlopen-dst-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let cc = getEnv("CC", "cc")

  let plugSrc = work / "tokplug.c"
  writeFile(plugSrc, "int tokplug_answer(void) { return 42; }\n")
  for dir in ["tok/lib", "tok/lib64", "plain"]:
    createDir(work / dir)
    let built = run(cc, @["-shared", "-fPIC", plugSrc, "-o",
      work / dir / "libtokplug.so"])
    checkpoint(dir & ": " & built.output)
    require built.code == 0

  proc buildApp(name, searchPath: string): string =
    result = work / name
    writeFile(work / (name & ".c"), appSource)
    let built = run(cc, @[work / (name & ".c"), "-o", result, "-ldl",
      "-Wl,--enable-new-dtags", "-Wl,-rpath," & searchPath])
    checkpoint(name & ": " & built.output)
    require built.code == 0

  let libTokenApp = buildApp("lib_token_app", "$ORIGIN/tok/$LIB")
  let originApp = buildApp("origin_app", "$ORIGIN/plain")
  check "$LIB" in run("readelf", @["-d", libTokenApp]).output

  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  proc monitored(app, depfile: string): tuple[output: string; code: int] =
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    run(snoopBin, @["run", "--depfile", depfile, "--", app], env)

  test "control: a $ORIGIN-only RUNPATH resolves identically monitored":
    let bare = run(originApp, @[])
    checkpoint("unmonitored: " & bare.output)
    require bare.code == 0
    let mon = monitored(originApp, work / "origin.iomon")
    checkpoint("monitored: " & mon.output)
    check mon.code == bare.code
    check mon.output.strip() == bare.output.strip()

  expectedFailure "a $LIB RUNPATH resolves identically monitored":
    let bare = run(libTokenApp, @[])
    checkpoint("unmonitored: " & bare.output)
    check bare.code == 0                  # the fixture: native loading works
    check "tokplug_answer=42" in bare.output
    let mon = monitored(libTokenApp, work / "lib_token.iomon")
    echo "    monitored: ", mon.output.strip()
    checkFixed mon.code == bare.code
    checkFixed mon.output.strip() == bare.output.strip()

  removeDir(work)

reportExpectedFailures()
