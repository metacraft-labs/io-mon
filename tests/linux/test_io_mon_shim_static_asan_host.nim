## A program linked with a static AddressSanitizer runtime runs under the
## shim. Real compiler, real ASan runtime, real monitor; no mocks.
##
## Why this exists. With `-static-libasan` the ASan runtime lives in the
## executable, so the executable's `malloc`/`free` come first in symbol
## lookup, ahead of everything preloaded. The shim's constructor resolves its
## real functions with `dlsym`; glibc's `dlsym` frees the previous lookup's
## error string through the process's `free`, which is now ASan's. ASan's
## free path refills its quarantine and reads the clock (`clock_gettime`),
## which lands in the shim's `clock_gettime` hook. If that hook resolved its
## own real function there, the nested `dlsym` would free the same error
## string again and ASan would abort with "attempting double-free" before
## `main`. A dynamic ASan runtime does not show it: it must be loaded before
## the shim, and then its interceptors are not reached the same way.
import foreign_preload_isolation

import std/[os, osproc, strutils, tempfiles, unittest]
import io_mon

const asanHost = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
  for (int i = 0; i < 100; i++) {
    char *p = malloc(32 + i);
    if (!p) return 2;
    memset(p, 'a', 32 + i);
    free(p);
  }
  char *q = strdup("static asan");
  if (!q) return 3;
  free(q);
  puts("static-asan-host-ok");
  return 0;
}
"""

proc buildStaticAsan(cc, source, binary: string): tuple[output: string, exitCode: int] =
  ## gcc needs `-static-libasan`; clang links its ASan runtime statically by
  ## default and spells the flag `-static-libsan`. Either way the result must
  ## not depend on a shared libasan, which the caller checks.
  let base = quoteShell(cc) & " -O0 -g -fsanitize=address " &
    quoteShell(source) & " -o " & quoteShell(binary)
  result = execCmdEx(base & " -static-libasan")
  if result.exitCode != 0:
    let clangForm = execCmdEx(base & " -static-libsan")
    if clangForm.exitCode == 0: return clangForm
    result.output.add "\n--- -static-libsan:\n" & clangForm.output

suite "Linux shim under a static ASan runtime":
  let work = createTempDir("io-mon-static-asan-", "")
  defer: removeDir(work)
  let shim = findShimLibrary()
  require shim.len > 0
  require findExe("timeout").len > 0

  let source = work / "asan_host.c"
  let binary = work / "asan_host"
  writeFile(source, asanHost)
  let built = buildStaticAsan(getEnv("CC", "cc"), source, binary)
  checkpoint(built.output)
  require built.exitCode == 0
  # The runtime must be in the executable: a shared libasan would hide the
  # defect (and could not run after the shim anyway).
  let needed = execCmdEx("readelf -d " & quoteShell(binary))
  require needed.exitCode == 0
  require "libasan" notin needed.output
  # ASan's leak checker needs ptrace-free stop-the-world and is beside the
  # point here; the double free is reported by the allocator itself.
  let asanEnv = "ASAN_OPTIONS=detect_leaks=0 "

  test "the static ASan host runs without the shim (control)":
    let bare = execCmdEx("env -u LD_PRELOAD " & asanEnv & "timeout 30 " &
      quoteShell(binary))
    checkpoint(bare.output)
    check bare.exitCode == 0
    check "static-asan-host-ok" in bare.output

  test "the static ASan host runs with the shim preloaded":
    let preloaded = execCmdEx("env LD_PRELOAD=" & quoteShell(shim) & " " &
      asanEnv & "timeout 30 " & quoteShell(binary))
    checkpoint(preloaded.output)
    check preloaded.exitCode == 0
    check "static-asan-host-ok" in preloaded.output
    check "double-free" notin preloaded.output

  test "the static ASan host runs under the monitor":
    putEnv("ASAN_OPTIONS", "detect_leaks=0")
    defer: delEnv("ASAN_OPTIONS")
    let observed = runMonitored(FsSnoopRequest(
      command: @["timeout", "30", binary],
      depFilePath: work / "asan_host.iomon", streamMode: fsoNone))
    check observed.exitCode == 0
