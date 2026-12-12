## Linux: which images keep their raw system calls untrapped is decided by
## what they are, never by their file name or directory (SEC-747).
##
## The inline-syscall scan patches every code mapping except the running shim
## (by address), the process's C runtime (the loader at AT_BASE and the
## objects the loader resolved for the glibc sonames), and objects the
## launcher listed by identity and build-id (`FsSnoopRequest.exemptImages`).
## A listed object's exemption is reported in-band and checked by the merge
## against the launcher's own copy; with a list given, a C runtime object it
## does not name is a loss.
##
## NO MOCKS: real `gcc`-built libraries and programs, the real shim, the real
## loader, `runMonitored`. x86-64 only: the inline-syscall trap is x86-64 and
## 32-bit ARM, and these fixtures use x86-64 `syscall` instructions.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, monitor_settings, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim]

when defined(amd64):
  let work = captureFixtureDirectory()
  let compiler = findExe("gcc")
  doAssert compiler.len > 0, "declared GCC is required"

  proc compile(args: varargs[string]) =
    let built = execCmdEx(quoteShell(compiler) & " " &
      args.mapIt(quoteShell(it)).join(" "))
    doAssert built.exitCode == 0, built.output

  # A library whose `raw_read` reads a file through `syscall` instructions of
  # its own code; the program calls it after the shim has initialised.
  writeFile(work / "raw.c", """
#include <fcntl.h>
#include <sys/syscall.h>
static long raw4(long nr, long a, long b, long c) {
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
}
int raw_read(const char *path) {
  char buf[64];
  long fd = raw4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY);
  if (fd < 0) return 1;
  long n = raw4(SYS_read, fd, (long)buf, sizeof buf);
  raw4(SYS_close, fd, 0, 0);
  return n > 0 ? 0 : 2;
}
""")

  # `loader <lib> <file>`: dlopen the library by path and read the file
  # through it. `loader <lib> <file> <list-file> <line>` first writes
  # `<line>` to `<list-file>` (a list the launcher did not issue), then
  # re-executes itself so the new image's shim reads it.
  writeFile(work / "loader.c", """
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc == 5) {
    int fd = open(argv[3], O_WRONLY | O_CREAT | O_EXCL, 0400);
    if (fd < 0) return 7;
    if (write(fd, argv[4], strlen(argv[4])) < 0 || write(fd, "\n", 1) < 0)
      return 8;
    close(fd);
    char *again[] = {argv[0], argv[1], argv[2], NULL};
    execv(argv[0], again);
    return 9;
  }
  void *h = dlopen(argv[1], RTLD_NOW);
  if (h == NULL) { fprintf(stderr, "dlerror: %s\n", dlerror()); return 3; }
  int (*raw_read)(const char *) = (int (*)(const char *))dlsym(h, "raw_read");
  if (raw_read == NULL) return 4;
  int rc = raw_read(argv[2]);
  printf("raw_read=%d\n", rc);
  return rc;
}
""")

  let buildDir = work / "build"
  createDir(buildDir)
  # The same code under the names a name rule exempted: a C runtime file
  # name in a build directory, and a name without `.so`.
  let asLibc = buildDir / "libc.so.6"
  let asPlugin = buildDir / "plugin.bin"
  let listed = buildDir / "libraw.so"
  for output in [asLibc, asPlugin, listed]:
    compile("-shared", "-fPIC", "-O1", "-Wl,--build-id",
      "-Wl,-soname," & output.extractFilename & ".test", work / "raw.c",
      "-o", output)
  let loader = work / "loader"
  compile("-O1", work / "loader.c", "-o", loader, "-ldl")
  let input = work / "raw-input.txt"
  writeFile(input, "read through raw system calls\n")

  # The C runtime of the processes below: the objects of this test process
  # with a glibc soname as file name, and the loader (same toolchain).
  var cRuntime: seq[string]
  for line in lines("/proc/self/maps"):
    let path = line.splitWhitespace()[^1]
    if not path.startsWith("/"): continue
    let name = path.extractFilename
    if name in ["libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0",
                "librt.so.1", "libresolv.so.2"] or
        name.startsWith("ld-linux-"):
      if path notin cRuntime: cRuntime.add path

  let shim = buildPrivateLinuxShim(captureRepoRoot)
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)

  type Run = object
    exitCode: int
    completeness: MonitorCompleteness
    records: seq[MonitorRecord]

  var runs = 0
  proc monitored(command: seq[string]; exempt: seq[string] = @[]): Run =
    inc runs
    var request: FsSnoopRequest
    request.command = command
    request.exemptImages = exempt
    request.depFilePath = work / ("run-" & $runs & ".iomon")
    request.streamMode = fsoNone
    let observed = runMonitored(request)
    result = Run(exitCode: observed.exitCode,
                 completeness: observed.completeness,
                 records: observed.records)
    checkpoint("monitored " & $command & " exempt=" & $exempt & ": exit=" &
      $result.exitCode & " completeness=" & $result.completeness)
    for record in result.records:
      if record.kind in {mrEventLoss, mrCapabilityGap}:
        checkpoint("  " & $record.kind & ": " & record.detail)

  proc readRecorded(run: Run): bool =
    run.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and it.path == input)

  proc losses(run: Run; needle: string): int =
    run.records.countIt(it.kind == mrEventLoss and needle in it.detail)

  proc exemptions(run: Run): int =
    run.records.countIt(it.kind == mrCapabilityGap and
                        ExemptImageKey & "=" in it.detail)

  suite "raw-syscall exemptions are by identity, never by name":
    test "control: the C runtime of these processes was found":
      check cRuntime.anyIt(it.extractFilename == "libc.so.6")
      check cRuntime.anyIt(it.extractFilename.startsWith("ld-linux-"))

    for lib in [asLibc, asPlugin]:
      test "a library named " & lib.extractFilename & " is patched":
        let run = monitored(@[loader, lib, input])
        check run.exitCode == 0
        check run.readRecorded
        check run.exemptions == 0

    test "a library the launcher lists is exempt, and says so":
      let run = monitored(@[loader, listed, input], cRuntime & @[listed])
      check run.exitCode == 0
      check not run.readRecorded
      check run.exemptions >= 1
      check run.losses("launcher did not list") == 0
      check run.losses("not on the launcher's image list") == 0
      check run.completeness == mcComplete

    test "a list without the C runtime is a loss":
      let run = monitored(@[loader, listed, input], @[listed])
      check run.exitCode == 0
      check run.losses("C runtime object not on the launcher's image list") >= 1
      check run.completeness == mcIncomplete

    test "a list the launcher did not issue is a loss":
      # The program writes a settings file of its own that adds an exempt
      # image, consistent in itself, and starts a child on it: the child's
      # settings are not the launcher's, and its exemption is on no list the
      # launcher holds.
      let hex = execCmdEx("readelf -n " & quoteShell(listed)).output
      var buildId = ""
      for line in hex.splitLines:
        if "Build ID:" in line:
          buildId = line.split("Build ID:")[1].strip()
      require buildId.len > 0
      let st = execCmdEx("stat -c '%Hd %Ld %i' " & quoteShell(listed))
      let fields = st.output.strip().splitWhitespace()
      require fields.len == 3
      let entry = "exempt-image " & fields[0] & " " & fields[1] & " " &
        fields[2] & " " & buildId & " " & listed
      let script = work / "forge.sh"
      writeFile(script, "#!/bin/sh\nset -e\n" &
        "f=\"$" & MonitorSettingsEnv & ".forged\"\n" &
        "grep -v '^digest ' \"$" & MonitorSettingsEnv & "\" > \"$f\"\n" &
        "echo " & quoteShell(entry) & " >> \"$f\"\n" &
        "d=$(sha256sum \"$f\" | cut -c1-64)\necho \"digest $d\" >> \"$f\"\n" &
        "chmod 0400 \"$f\"\n" &
        "exec env " & MonitorSettingsEnv & "=\"$f\" " & quoteShell(loader) & " " &
        quoteShell(listed) & " " & quoteShell(input) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script])
      check run.losses("launcher did not list") +
        run.losses("capture settings the launcher did not issue") >= 1
      check run.completeness == mcIncomplete
else:
  echo "skipped: the inline-syscall fixtures here are x86-64"
