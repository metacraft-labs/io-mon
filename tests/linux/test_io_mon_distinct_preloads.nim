## Distinct real Linux shim images must not recurse through preempted helpers.
## Build the production library, copy it to two paths with the production
## basename, and launch a C host through a real shell in both preload orders.
## The host proves both images are resident, resolves each image's own
## helper, and checks environment lookup and real file I/O. The helper
## (`ct_linux_preload_real_getenv`) is not exported: the shim keeps its
## internals out of the dynamic symbol table, so the host finds it in each
## image's `.symtab` (`tests/helpers/shim_local_symbol.h`) instead of with
## `dlsym`, and still checks that the address lies in that image. The parent bounds
## startup, including constructors that run before main. No mocks. This covers
## loader forwarding; the propagation suite checks complete capture separately.
##
## Under `io-mon run` (the C runtime found, so sites are patched), the second
## copy is an image no list names and is scanned: its resume stubs alone hold
## more `syscall` instructions than the first copy's table of patched sites.
## The scan must stop patching at the table's capacity, so the program runs
## within the bound, and the capture records the overflow.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, streams, strtabs, strutils, tempfiles,
  unittest]
import io_mon
import build_test_cli
import build_test_shim

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
const probeSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "shim_local_symbol.h"
int main(int argc, char **argv) {
  if (argc != 4) return 10;
  char *value = getenv("IO_MON_PRELOAD_PROBE");
  if (!value || strcmp(value, "distinct-images")) return 11;
  char *(*lookup)(const char *) = dlsym(RTLD_DEFAULT, "getenv");
  if (!lookup || !(value = lookup("IO_MON_PRELOAD_PROBE")) ||
      strcmp(value, "distinct-images")) return 12;
  void *functions[2] = {0};
  for (int i = 0; i < 2; ++i) {
    void *image = dlopen(argv[i + 1], RTLD_NOW | RTLD_NOLOAD);
    if (!image) return 20 + i;
    functions[i] = shim_local_symbol(argv[i + 1],
                                     "ct_linux_preload_real_getenv");
    Dl_info owner;
    if (!functions[i] || !dladdr(functions[i], &owner) ||
        strcmp(owner.dli_fname, argv[i + 1])) return 22 + i;
    char *(*own_lookup)(const char *) = functions[i];
    value = own_lookup("IO_MON_PRELOAD_PROBE");
    if (!value || strcmp(value, "distinct-images")) return 24 + i;
    if (dlclose(image)) return 26 + i;
  }
  if (functions[0] == functions[1]) return 28;
  int fd = open(argv[3], O_RDONLY);
  if (fd < 0) return 30;
  char contents[64] = {0};
  ssize_t length = read(fd, contents, sizeof(contents) - 1);
  if (close(fd) || length != 23 ||
      strcmp(contents, "distinct-preload-input\n")) return 31;
  puts("two distinct images: lookup and read passed");
  return 0;
}
"""

suite "Linux distinct preload image ownership":
  test "both preload orders preserve initialization, lookup and host I/O":
    let work = createTempDir("io-mon-distinct-preloads-", "")
    defer: removeDir(work)
    # With its symbol table: the host locates an internal helper in it.
    let original = buildPrivateLinuxShimWithSymbols(repoRoot)
    var shims: array[2, string]
    for i in 0 .. 1:
      let dir = work / $i
      createDir(dir)
      shims[i] = dir / "librepro_monitor_shim.so"
      copyFileWithPermissions(original, shims[i])
    let source = work / "probe.c"
    let probe = work / "probe"
    let input = work / "input"
    writeFile(source, probeSource)
    writeFile(input, "distinct-preload-input\n")
    let built = execCmdEx(quoteShellCommand([getEnv("CC", "cc"),
      "-I" & (repoRoot / "tests" / "helpers"), source, "-o", probe, "-ldl"]))
    checkpoint(built.output)
    require built.exitCode == 0
    for first in 0 .. 1:
      var env = newStringTable(modeCaseSensitive)
      for key, value in envPairs(): env[key] = value
      env["LD_PRELOAD"] = shims[first] & ":" & shims[1 - first]
      env["REPRO_MONITOR_SHIM_LIB"] = shims[first]
      env["IO_MON_PRELOAD_PROBE"] = "distinct-images"
      let child = startProcess("/bin/sh", args = @["-c",
        "exec " & quoteShellCommand([probe, shims[0], shims[1], input])],
        env = env, options = {poStdErrToStdOut})
      try:
        let code = child.waitForExit(30_000)
        if code == -1:
          child.kill()
          discard child.waitForExit()
        let output = child.outputStream.readAll()
        checkpoint("first image " & $first & ": " & output)
        check code == 0
        check "two distinct images: lookup and read passed" in output
      finally:
        child.close()

  test "under io-mon run, a second copy's sites past the table are left as they are":
    let work = createTempDir("io-mon-distinct-preloads-run-", "")
    defer: removeDir(work)
    let original = buildPrivateLinuxShim(repoRoot)
    let snoopBin = buildTestCli(repoRoot)
    var shims: array[2, string]
    for i in 0 .. 1:
      let dir = work / $i
      createDir(dir)
      shims[i] = dir / "librepro_monitor_shim.so"
      copyFileWithPermissions(original, shims[i])
    let source = work / "probe.c"
    let probe = work / "probe"
    let input = work / "input"
    writeFile(source, probeSource)
    writeFile(input, "distinct-preload-input\n")
    let built = execCmdEx(quoteShellCommand([getEnv("CC", "cc"), source,
      "-o", probe, "-ldl"]))
    checkpoint(built.output)
    require built.exitCode == 0
    var env = newStringTable(modeCaseSensitive)
    for key, value in envPairs(): env[key] = value
    env.del("LD_PRELOAD")
    env["REPRO_MONITOR_SHIM_LIB"] = shims[0]
    env["IO_MON_PRELOAD_PROBE"] = "distinct-images"
    # The second copy goes to the monitored shell's child only: a first shell
    # (under the launcher's copy) appends it, so the launcher never loads it.
    let inner = "exec " & quoteShellCommand([probe, shims[0], shims[1], input])
    let outer = "LD_PRELOAD=\"$LD_PRELOAD:" & shims[1] & "\" exec /bin/sh -c " &
      quoteShell(inner)
    let depfile = work / "run.iomon"
    # A process group of its own (`poDaemon`), so a hang is ended for the
    # whole tree. No external `setsid`: an isolated build environment may
    # not have one.
    let child = startProcess(snoopBin, args = @["run", "--depfile",
      depfile, "--", "/bin/sh", "-c", outer], env = env,
      options = {poStdErrToStdOut, poDaemon})
    try:
      var code = child.waitForExit(60_000)
      if code == -1:
        discard posix.kill(-Pid(child.processID), SIGKILL)
        discard child.waitForExit()
      let output = child.outputStream.readAll()
      checkpoint("under io-mon run (exit " & $code & "): " & output)
      check code == 0
      check "two distinct images: lookup and read passed" in output
      if fileExists(depfile):
        let dep = readMonitorDepFile(depfile)
        for r in dep.records:
          if r.kind == mrEventLoss:
            checkpoint("loss: " & r.detail)
        check dep.records.anyIt(it.kind == mrEventLoss and
          "first-patch=invalid-argument" in it.detail)
        check dep.completeness == mcIncomplete
        # Only a site the table has an entry for is patched, so no process
        # patched more library sites than the table holds. The loss
        # "library raw syscall sites patched after the library's initializers
        # ran: N site(s)" reports `librarySitesPatched`, which the site
        # visitor raises for every LIVE library patch, whether or not an entry
        # was reserved (linux_preload_runtime.nim: under
        # `if tx.diagnostic == lrsOk and tx.patchLive:`,
        # `atomicInc(librarySitesPatched)`); a scan that patched a site with no
        # entry pushes it past the capacity, which the second copy's resume
        # stubs alone exceed. (The scanner's own `patched-sites=N` counts
        # another pass's sites and stays at the capacity either way, so it is
        # not the one read here.)
        let runtimeSource = readFile(repoRoot / "src" / "io_mon" / "hooks" /
          "linux_preload_runtime.nim")
        var capacity = -1
        for line in runtimeSource.splitLines():
          if line.startsWith("#define CT_INLINE_SYSCALL_SITE_CAP "):
            capacity = parseInt(line.split(' ')[^1].strip())
        checkpoint("site table capacity: " & $capacity)
        require capacity > 0
        const lateSites = "patched after the library's initializers ran: "
        var reports = 0
        for r in dep.records:
          if r.kind != mrEventLoss: continue
          let at = r.detail.find(lateSites)
          if at < 0: continue
          var n = 0
          var k = at + lateSites.len
          while k < r.detail.len and r.detail[k] in Digits:
            n = n * 10 + (ord(r.detail[k]) - ord('0'))
            inc k
          inc reports
          checkpoint("library sites patched: " & $n)
          check n <= capacity
        check reports > 0
      else:
        check false
    finally:
      child.close()
