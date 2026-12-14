## Linux: a shim the dynamic loader cannot load must leave the capture graded
## incomplete, never complete.
##
## When a library named in `LD_PRELOAD` cannot be opened (a dependency of
## it is missing, say), ld.so prints "object '...' from LD_PRELOAD cannot be
## preloaded (...): ignored" and runs the program without it. The program then
## runs unmonitored, so the capture must say so: the root never records a
## process start, and the merge's root guard (`expectedRootPid`) grades the
## capture incomplete. (A shim that needs a newer glibc symbol version than
## the host has is refused differently: ld.so stops the process with a fatal
## "version ... not found" error, so nothing runs at all; see
## test_io_mon_shim_glibc_floor.)
##
## The unloadable shim here lacks a dependency. The ld.so message is
## asserted, so the case cannot pass with a shim that loaded. The same probe under the real shim grades complete, so the probe
## itself is capturable and the incomplete grade comes from the shim that
## did not load.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles, unittest]

import io_mon
import build_test_cli
import build_test_shim
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const probeSource = """
#include <stdio.h>

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  FILE *f = fopen(argv[1], "r");
  if (f == NULL) return 3;
  char line[64];
  int got = fgets(line, sizeof line, f) != NULL;
  fclose(f);
  return got ? 0 : 4;
}
"""

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  var code = p.waitForExit(120_000)
  if code == -1 and p.running:
    p.kill()
    discard p.waitForExit()
    code = -1
  let output = p.outputStream.readAll()
  p.close()
  (output, code)

proc envWith(extra: openArray[(string, string)]): StringTableRef =
  result = unmonitoredEnv()
  for (key, value) in extra: result[key] = value

suite "io-mon Linux: a shim the loader cannot load":
  let work = createTempDir("io-mon-unloadable-shim-", "")
  let cc = getEnv("CC", "cc")
  let probe = work / "probe"
  let input = work / "input.txt"
  writeFile(input, "read by the probe\n")
  writeFile(work / "probe.c", probeSource)
  let probeBuilt = run(cc, @[work / "probe.c", "-o", probe])
  checkpoint(probeBuilt.output)
  require probeBuilt.code == 0

  # A shim-shaped library with a dependency that is gone by the time the
  # monitored program starts.
  writeFile(work / "gone.c", "int io_mon_test_gone(void) { return 1; }\n")
  writeFile(work / "unloadable.c",
    "int io_mon_test_gone(void);\n" &
    "int io_mon_test_unloadable(void) { return io_mon_test_gone(); }\n")
  let goneLib = work / "libiomontestgone.so"
  let unloadable = work / "librepro_monitor_shim_unloadable.so"
  let goneBuilt = run(cc, @["-shared", "-fPIC", work / "gone.c", "-o",
    goneLib])
  checkpoint(goneBuilt.output)
  require goneBuilt.code == 0
  let unloadableBuilt = run(cc, @["-shared", "-fPIC", work / "unloadable.c",
    "-o", unloadable, "-Wl,--no-as-needed", "-L" & work, "-liomontestgone"])
  checkpoint(unloadableBuilt.output)
  require unloadableBuilt.code == 0
  removeFile(goneLib)

  let snoopBin = buildTestCli(repoRoot)
  let shimLib = buildPrivateLinuxShim(repoRoot)

  test "the probe under the real shim grades complete (control)":
    let depfile = work / "real.iomon"
    let r = run(snoopBin, @["run", "--depfile", depfile, "--", probe, input],
      envWith([("REPRO_MONITOR_SHIM_LIB", shimLib)]))
    checkpoint("real shim: " & r.output)
    check r.code == 0
    require fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check dep.records.anyIt(it.path == input)

  test "the probe under an unloadable shim grades incomplete":
    let depfile = work / "unloadable.iomon"
    let r = run(snoopBin, @["run", "--depfile", depfile, "--", probe, input],
      envWith([("REPRO_MONITOR_SHIM_LIB", unloadable)]))
    checkpoint("unloadable shim: " & r.output)
    # The program ran, without the shim: ld.so said so.
    check r.code == 0
    check "cannot be preloaded" in r.output
    check "librepro_monitor_shim_unloadable.so" in r.output
    require fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    checkpoint("records: " & $dep.records.len)
    check dep.completeness == mcIncomplete
    check not dep.records.anyIt(it.path == input)
