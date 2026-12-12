## Linux x86-64: an image the shim does not patch stays unpatched when the
## host hands it an inline site table for that image (SEC-747).
##
## The shim leaves the process's C runtime and its own image unpatched, and
## recognises them by identity (`MappingExemption` in
## `hooks/linux_mapping_policy.nim`), never by name. A build engine computes
## inline site tables for the images it sees (`io_mon/inline_site_table`),
## and since no path names an exempt image any more it computes them for the
## C runtime, the loader and the shim too. The decision not to patch must not
## depend on a table being absent: here a table that covers all of them is
## issued, and only the program's own image is patched from it.
##
## WHAT IS GRADED, by a real program that compares its own mapped code with
## the files it was mapped from: in each named image, the positions where the
## file holds a `syscall` (`0f 05`) and memory holds the shim's trap byte in
## its place (`cc 05`). The program's own executable holds one `syscall`
## instruction, so its count is the positive control that the table path ran.
##
## NO MOCKS: the real producer, a sealed table file, the real shim and the
## real loader, `runMonitored`.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, types]
import ../helpers/[capture_control_fixtures, build_test_shim]

when defined(linux) and defined(amd64):
  import ../../src/io_mon/inline_site_table

  let work = captureFixtureDirectory()
  let compiler = findExe("gcc")
  doAssert compiler.len > 0, "declared GCC is required"

  # `checker <image>...`: for each named image (by device and inode), compare
  # its executable mappings with the file, and print `patched <image>=<n>`.
  writeFile(work / "checker.c", """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
__attribute__((noinline)) static long own_raw_getpid(void) {
  long ret;
  __asm__ volatile("syscall" : "=a"(ret) : "0"((long)SYS_getpid)
                   : "rcx", "r11", "memory");
  return ret;
}
int main(int argc, char **argv) {
  if (own_raw_getpid() <= 0) return 2;
  for (int i = 1; i < argc; ++i) {
    struct stat want;
    if (stat(argv[i], &want) != 0) { printf("missing %s\n", argv[i]); continue; }
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[4096];
    long patched = 0, mapped = 0;
    while (fgets(line, sizeof line, maps)) {
      unsigned long lo, hi, off;
      char perms[8], path[3000] = "";
      if (sscanf(line, "%lx-%lx %7s %lx %*s %*s %2999s", &lo, &hi, perms, &off,
                 path) < 4 || perms[2] != 'x' || path[0] != '/') continue;
      struct stat st;
      if (stat(path, &st) != 0 || st.st_dev != want.st_dev ||
          st.st_ino != want.st_ino) continue;
      mapped = 1;
      int fd = open(path, O_RDONLY);
      size_t len = hi - lo;
      unsigned char *file = malloc(len);
      ssize_t got = pread(fd, file, len, (off_t)off);
      close(fd);
      const unsigned char *mem = (const unsigned char *)lo;
      for (ssize_t k = 0; k + 1 < got; ++k)
        if (file[k] == 0x0f && file[k + 1] == 0x05 && mem[k] == 0xcc &&
            mem[k + 1] == 0x05)
          ++patched;
      free(file);
    }
    fclose(maps);
    printf("patched %s=%ld%s\n", argv[i], patched, mapped ? "" : " (unmapped)");
  }
  return 0;
}
""")
  let checker = work / "checker"
  block:
    let built = execCmdEx(quoteShell(compiler) & " -O1 " &
      quoteShell(work / "checker.c") & " -o " & quoteShell(checker))
    doAssert built.exitCode == 0, built.output

  let shim = buildPrivateLinuxShim(captureRepoRoot)
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)

  # The C runtime and the loader of these processes (the same toolchain).
  var libc, loader = ""
  for line in lines("/proc/self/maps"):
    let path = line.splitWhitespace()[^1]
    if not path.startsWith("/"): continue
    if path.extractFilename == "libc.so.6" and libc.len == 0: libc = path
    if path.extractFilename.startsWith("ld-linux-") and loader.len == 0:
      loader = path
  doAssert libc.len > 0 and loader.len > 0

  # The producer refuses a file changed within its settle time.
  sleep(int(defaultSettleNs div 1_000_000) + 200)

  proc siteCount(image: SiteTableImage): int =
    for segment in image.segments:
      result += segment.sites.len

  proc patchedCount(output, image: string): int =
    for line in output.splitLines():
      if line.startsWith("patched " & image & "="):
        return parseInt(line.split('=')[1].split(' ')[0])
    -1

  suite "an engine-supplied table does not make the shim patch an exempt image":
    var images: seq[SiteTableImage]
    for path in [libc, loader, shim, checker]:
      let computed = computeSiteTable(path)
      doAssert computed.ok, path & ": " & computed.reason
      images.add computed.image
    let made = createSealedSiteTableFile(encodeSiteTables(images))
    doAssert made.fd >= 0, made.error
    let tablePath = "/proc/" & $getpid() & "/fd/" & $made.fd

    test "control: the table lists raw syscall sites in libc and the shim":
      check images[0].siteCount > 0
      check images[2].siteCount > 0
      check images[3].siteCount == 1

    test "with the table: libc, the loader and the shim unpatched; the program patched":
      var request: FsSnoopRequest
      let report = work / "tabled.out"
      request.command = @["sh", "-c", "exec " &
        @[checker, libc, loader, shim, checker].mapIt(quoteShell(it)).join(" ") &
        " > " & quoteShell(report)]
      request.depFilePath = work / "tabled.iomon"
      request.streamMode = fsoNone
      request.inlineSiteTables = tablePath
      let observed = runMonitored(request)
      let output = readFile(report)
      checkpoint(output)
      check observed.exitCode == 0
      check output.patchedCount(libc) == 0
      check output.patchedCount(loader) == 0
      check output.patchedCount(shim) == 0
      check output.patchedCount(checker) == 1

    closeSiteTableFile(made.fd)
else:
  echo "skipped: inline site tables are Linux x86-64"
