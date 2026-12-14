## Linux: a shim the dynamic loader cannot use never yields a complete
## capture: the program either runs without it and the capture is graded
## incomplete, or does not run at all.
##
## ld.so treats the two failures differently. A library named in
## `LD_PRELOAD` that it cannot map at all (not an ELF object, say) is
## skipped with "object '...' from LD_PRELOAD cannot be preloaded (...):
## ignored", and the program runs without it. The capture must then say so:
## the root never records a process start, and the merge's root guard
## (`expectedRootPid`) grades it incomplete. A library it can map whose
## dependency is missing, or that needs a glibc symbol version the host
## lacks, is a fatal loader error instead: the process exits (127) before
## `main`, and the run fails visibly (measured on glibc 2.42; see also
## test_io_mon_shim_glibc_floor).
##
## Each case asserts the loader's own message, so neither can pass with a
## shim that loaded. The same probe under the real shim grades complete, so
## the probe itself is capturable.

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

  # Not an ELF object: ld.so cannot map it, and ignores the preload.
  let notElf = work / "librepro_monitor_shim_not_elf.so"
  writeFile(notElf, "not an ELF object\n")
  # A shim-shaped library with a dependency that is gone by the time the
  # monitored program starts: ld.so maps it, then stops the process.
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

  test "a shim ld.so ignores leaves the capture incomplete":
    let depfile = work / "ignored.iomon"
    let r = run(snoopBin, @["run", "--depfile", depfile, "--", probe, input],
      envWith([("REPRO_MONITOR_SHIM_LIB", notElf)]))
    checkpoint("ignored shim: " & r.output)
    # The program ran, without the shim: ld.so said so.
    check r.code == 0
    check "cannot be preloaded" in r.output
    check "librepro_monitor_shim_not_elf.so" in r.output
    require fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    checkpoint("records: " & $dep.records.len)
    check dep.completeness == mcIncomplete
    check not dep.records.anyIt(it.path == input)

  test "a shim with a missing dependency fails the run visibly":
    let depfile = work / "fatal.iomon"
    let r = run(snoopBin, @["run", "--depfile", depfile, "--", probe, input],
      envWith([("REPRO_MONITOR_SHIM_LIB", unloadable)]))
    checkpoint("fatal shim: " & r.output)
    # The loader stopped the process before main: nothing ran unmonitored.
    check r.code != 0
    check "libiomontestgone.so" in r.output
    # Whatever the merge wrote, it is not a complete capture.
    if fileExists(depfile):
      check readMonitorDepFile(depfile).completeness == mcIncomplete
