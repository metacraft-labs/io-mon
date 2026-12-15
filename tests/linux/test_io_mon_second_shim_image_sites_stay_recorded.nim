## Linux: a raw-syscall site the shim patches must be one its trap handler
## takes, even when a second io-mon shim image in the process fills the
## shim's site registry.
##
## WHAT BROKE. `io-mon run` prepends its shim to the `LD_PRELOAD` it inherits,
## so a process that already carried another copy of the shim (another build,
## or the same file under another path) runs with two distinct shim images.
## The copy `io-mon run` did not list is not exempt from raw-syscall coverage
## (docs/contributors/architecture.md § Raw Syscall Hooking): it is code like
## any other image's, and the running shim patches its raw syscalls. That copy
## holds a pool of 95 per-site `syscall` stubs for each of the 4096 entries of
## the site registry (`ct_inline_clone_stubs`), about 389,000 `syscall`s, so
## the registry was full long before the scan had finished. The scan wrote the
## `int3` first and recorded the site after, and a full registry refused the
## record while the `int3` stayed. The trap handler takes only recorded
## sites and gives every other trap to the program. Run, such a site either
## killed the process with SIGTRAP (the default disposition) or, when the
## program's own handler returned, resumed one byte into the patched
## `syscall` and ran the rest of it as other code: a wrong result, a SIGSEGV,
## or, in the original report, a shell spinning at 100% CPU in its `execve`
## under the distinct-preloads test.
##
## WHAT THIS CHECKS. Under `io-mon run` with a second copy of the shim
## inherited in `LD_PRELOAD`, in both preload orders and through a real
## `/bin/sh -c exec` as in the original report, a program loads a library with
## an inline `syscall` after start-up (so its site is scanned after the second
## image's stub pool) and runs it. Its SIGTRAP handler returns, as a program
## that handles the signal may, and counts what reaches it: a trap the shim
## does not take is the program's. The call must return the real pid with no
## trap reaching the program. The capture must still say what was left
## uncovered: a site the registry had no room for stays unpatched, which is a
## coverage gap, so the capture is graded incomplete.
##
## RELOADED CODE AT A RECORDED ADDRESS. The registry outlives the code it
## describes: after a `dlclose` and a `dlopen` at the same base the recorded
## addresses hold fresh `syscall`s. Such an address is patched again into its
## own entry, not skipped as "already recorded": a program reloads a library
## with a raw `openat` at the same base, and both files it opens must be in
## the capture, which must stay complete.
##
## A single shim image is the control: the same program under `io-mon run`
## alone returns the pid, reaches no program handler and is graded complete.
##
## NO MOCKS. The real shim, built from this checkout and copied to a second
## path, the real `io-mon run`, the real loader, `cc` and `/bin/sh`.
import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, tempfiles, unittest]

import io_mon
import build_test_cli
import build_test_shim
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

# The library's only function is an inline `syscall` (getpid), the kind of
# raw call a static runtime or a JIT makes without libc.
const librarySource = """
long raw_getpid(void) {
  long result;
  __asm__ volatile("syscall" : "=a"(result) : "a"(39L)
                   : "rcx", "r11", "memory");
  return result;
}
"""

# A raw `openat(AT_FDCWD, path, O_RDONLY)`, issued by an inline `syscall`.
const openLibrarySource = """
long raw_open(const char *path) {
  long result;
  register long flags __asm__("rdx") = 0;
  __asm__ volatile("syscall" : "=a"(result)
                   : "a"(257L), "D"(-100L), "S"(path), "r"(flags)
                   : "rcx", "r11", "memory");
  return result;
}
"""

# Loads the library, opens the first file through it, unloads it, loads it
# again and opens the second. The second load must be at the first's base,
# or the case tests nothing: the probe says where each load landed.
const reloadSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

static long open_with(const char *library, const char *path, void **at) {
  void *handle = dlopen(library, RTLD_NOW);
  if (!handle) return -1000;
  long (*raw_open)(const char *) =
      (long (*)(const char *))dlsym(handle, "raw_open");
  if (!raw_open) return -1001;
  *at = (void *)raw_open;
  long fd = raw_open(path);
  if (fd >= 0) close((int)fd);
  if (dlclose(handle)) return -1002;
  return fd;
}

int main(int argc, char **argv) {
  if (argc != 4) return 10;
  void *first = 0, *second = 0;
  long a = open_with(argv[1], argv[2], &first);
  long b = open_with(argv[1], argv[3], &second);
  printf("reload: first=%ld second=%ld same-base=%d\n", a, b,
         first == second);
  return a >= 0 && b >= 0 ? 0 : 20;
}
"""

const programSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile long traps;

/* A program's own SIGTRAP handler that returns. Any trap that reaches it is
 * one the shim did not take. Resuming continues one byte into the
 * instruction that trapped, which can bring the process back here again;
 * the guard makes such a loop end with a named status. */
static void on_trap(int signum) {
  (void)signum;
  if (++traps >= 10000) {
    static const char message[] = "probe: SIGTRAP keeps coming back\n";
    (void)!write(2, message, sizeof(message) - 1);
    _exit(77);
  }
}

int main(int argc, char **argv) {
  if (argc != 2) return 10;
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = on_trap;
  if (sigaction(SIGTRAP, &action, NULL)) return 11;
  void *library = dlopen(argv[1], RTLD_NOW);
  if (!library) {
    fprintf(stderr, "probe: %s\n", dlerror());
    return 12;
  }
  long (*raw_getpid)(void) = (long (*)(void))dlsym(library, "raw_getpid");
  if (!raw_getpid) return 13;
  long pid = raw_getpid();
  if (pid != (long)getpid()) {
    fprintf(stderr, "probe: raw getpid %ld, getpid %ld\n", pid,
            (long)getpid());
    return 14;
  }
  printf("probe: raw syscall returned the pid, traps reaching the program=%ld\n",
         traps);
  return traps == 0 ? 0 : 15;
}
"""

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  ## Bounded, so a spin the probe's guard does not catch still fails the
  ## test instead of hanging it.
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

suite "Linux: a second io-mon shim image leaves no unrecorded patched site":
  let work = createTempDir("io-mon-second-shim-sites-", "")
  let cc = getEnv("CC", "cc")
  let library = work / "libraw_getpid.so"
  let program = work / "probe"
  writeFile(work / "library.c", librarySource)
  writeFile(work / "program.c", programSource)
  let libraryBuilt = run(cc, @["-shared", "-fPIC", work / "library.c", "-o",
    library])
  checkpoint(libraryBuilt.output)
  require libraryBuilt.code == 0
  let programBuilt = run(cc, @[work / "program.c", "-o", program, "-ldl"])
  checkpoint(programBuilt.output)
  require programBuilt.code == 0
  let openLibrary = work / "libraw_open.so"
  let reloader = work / "reloader"
  writeFile(work / "open_library.c", openLibrarySource)
  writeFile(work / "reloader.c", reloadSource)
  let openBuilt = run(cc, @["-shared", "-fPIC", work / "open_library.c",
    "-o", openLibrary])
  checkpoint(openBuilt.output)
  require openBuilt.code == 0
  let reloaderBuilt = run(cc, @[work / "reloader.c", "-o", reloader, "-ldl"])
  checkpoint(reloaderBuilt.output)
  require reloaderBuilt.code == 0

  let original = buildPrivateLinuxShim(repoRoot)
  var shims: array[2, string]
  for i in 0 .. 1:
    let dir = work / $i
    createDir(dir)
    shims[i] = dir / "librepro_monitor_shim.so"
    copyFile(original, shims[i])
  let snoopBin = buildTestCli(repoRoot)

  proc monitored(name, inherited, shim: string): tuple[output: string;
      code: int; dep: MonitorDepFile] =
    ## `program` under `io-mon run` with `shim` as the run's own image and
    ## `inherited` (or nothing) already in `LD_PRELOAD`, through a shell.
    var env = unmonitoredEnv()
    if inherited.len > 0:
      env["LD_PRELOAD"] = inherited
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    let depfile = work / (name & ".iomon")
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", "/bin/sh",
      "-c", "exec " & quoteShellCommand([program, library])], env)
    checkpoint(name & ": exit " & $ran.code & ": " & ran.output)
    result.output = ran.output
    result.code = ran.code
    # Required: an absent depfile would read as the default grade, which is
    # `mcComplete`.
    require fileExists(depfile)
    result.dep = readMonitorDepFile(depfile)

  test "control: one shim image returns the pid and completes":
    let single = monitored("single", "", shims[0])
    check single.code == 0
    check "raw syscall returned the pid, traps reaching the program=0" in
      single.output
    check single.dep.completeness == mcComplete

  test "a second shim image inherited by io-mon run, in both orders":
    for first in 0 .. 1:
      let second = 1 - first
      let both = monitored("inherited-" & $first, shims[second], shims[first])
      # Before the fix (measured at io-mon e14da95): exit 139 in both
      # orders. The library's site was patched but not recorded, its trap
      # reached the probe's handler, and the rest of the patched `syscall`
      # ran as other code.
      check both.code == 0
      check "SIGTRAP keeps coming back" notin both.output
      check "raw syscall returned the pid, traps reaching the program=0" in
        both.output
      # The sites the full registry had no room for are a coverage gap the
      # capture must own, never a silent complete grade.
      check both.dep.completeness == mcIncomplete
      # And it is that gap which makes it incomplete: the scan reports the
      # sites it could not record (`first-patch=invalid-argument`, the full
      # registry), not only some unrelated loss.
      var registryFull = false
      for record in both.dep.records:
        if record.kind == mrEventLoss and
            "inline raw-syscall scanner unavailable" in record.detail and
            "first-patch=invalid-argument" in record.detail:
          registryFull = true
      check registryFull

  test "a library reloaded at the same base is trapped again":
    let fileA = work / "opened-by-the-first-load"
    let fileB = work / "opened-by-the-second-load"
    writeFile(fileA, "a\n")
    writeFile(fileB, "b\n")
    var env = unmonitoredEnv()
    env["REPRO_MONITOR_SHIM_LIB"] = shims[0]
    let depfile = work / "reload.iomon"
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", reloader,
      openLibrary, fileA, fileB], env)
    checkpoint("reload: exit " & $ran.code & ": " & ran.output)
    check ran.code == 0
    # Without the same base the second load's sites are new addresses and
    # the case would prove nothing.
    require "same-base=1" in ran.output
    require fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    var seenA, seenB = false
    for record in dep.records:
      if record.path == fileA: seenA = true
      if record.path == fileB: seenB = true
    check seenA
    # A scan that skips addresses the registry already records (measured
    # with that skip put back) leaves the second load's `openat` unpatched,
    # with no loss: B is missing from a capture graded complete.
    check seenB
    check dep.completeness == mcComplete
