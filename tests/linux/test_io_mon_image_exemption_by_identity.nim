## Linux: which images keep their raw system calls untrapped is decided by
## what they are, never by their file name, their directory or the path a
## mapping displays (SEC-747).
##
## The inline-syscall scan patches every code mapping except the running shim
## (by address), the process's loader and C runtime (`AT_BASE`, and the image
## the shim's relocation-time binding of `getpid` lies in:
## test_io_mon_c_runtime_by_relocation.nim covers that), and the objects the
## launcher listed (`FsSnoopRequest.exemptImages`). The launcher lists each
## by device, inode, size, change time and the sha256 of its bytes; a mapping
## is exempt only when the file proven to be the mapped one (its inode and
## device are the mapping's own) has a listed identity. Each exemption is
## reported in-band and checked by the merge against the launcher's copy.
##
## NO MOCKS: real `gcc`-built libraries and programs, the real shim, the real
## loader, real namespaces (`unshare`), `runMonitored`. x86-64 only: these
## fixtures use x86-64 `syscall` instructions.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, sha256, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim,
                   userns_requirement]

proc gnuDevMajor(d: Dev): cuint {.importc: "gnu_dev_major",
  header: "<sys/sysmacros.h>".}
proc gnuDevMinor(d: Dev): cuint {.importc: "gnu_dev_minor",
  header: "<sys/sysmacros.h>".}

when defined(amd64):
  let work = captureFixtureDirectory()
  let compiler = findExe("gcc")
  doAssert compiler.len > 0, "declared GCC is required"

  proc compile(args: varargs[string]) =
    let built = execCmdEx(quoteShell(compiler) & " " &
      args.mapIt(quoteShell(it)).join(" "))
    doAssert built.exitCode == 0, built.output

  const
    BindFromEnv = "IO_MON_TEST_BIND_FROM"
    BindToEnv = "IO_MON_TEST_BIND_TO"
    UnlinkEnv = "IO_MON_TEST_UNLINK"

  # A library whose `raw_read` reads a file through `syscall` instructions of
  # its own code; the program calls it after the shim has initialised.
  # Built with -DBIND_CTOR its constructor bind-mounts `$BIND_FROM` over
  # `$BIND_TO` (its own path), with -DUNLINK_CTOR it unlinks `$UNLINK` (its
  # own path), with -DEXPORT_MARKER it exports the shim's image marker.
  writeFile(work / "raw.c", """
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <unistd.h>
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
#ifdef BIND_CTOR
__attribute__((constructor)) static void swap_my_path(void) {
  const char *from = getenv("""" & BindFromEnv & """");
  const char *to = getenv("""" & BindToEnv & """");
  if (from != NULL && to != NULL && mount(from, to, NULL, MS_BIND, NULL) != 0)
    _exit(71);
}
#endif
#ifdef UNLINK_CTOR
__attribute__((constructor)) static void unlink_me(void) {
  const char *me = getenv("""" & UnlinkEnv & """");
  if (me != NULL && unlink(me) != 0) _exit(72);
}
#endif
#ifdef EXPORT_MARKER
void repro_linux_monitor_shim_image_marker(void) {}
#endif
""")

  # `loader <lib> <file>`: dlopen the library by path and read the file
  # through it. `loader <lib> <file> forge <list-file> <line>`: first replace
  # the launcher's list with `<line>`, then re-execute itself so the new
  # image's shim reads it.
  writeFile(work / "loader.c", """
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc == 6 && strcmp(argv[3], "forge") == 0) {
    unlink(argv[4]);
    int fd = open(argv[4], O_WRONLY | O_CREAT | O_EXCL, 0400);
    if (fd < 0) return 7;
    if (write(fd, argv[5], strlen(argv[5])) < 0 || write(fd, "\n", 1) < 0)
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
    compile("-shared", "-fPIC", "-O1",
      "-Wl,-soname," & output.extractFilename & ".test", work / "raw.c",
      "-o", output)
  let marker = buildDir / "libmarker.so"
  compile("-shared", "-fPIC", "-O1", "-DEXPORT_MARKER", work / "raw.c", "-o",
    marker)
  let unlinking = buildDir / "libunlinking.so"
  compile("-shared", "-fPIC", "-O1", "-DUNLINK_CTOR", work / "raw.c", "-o",
    unlinking)
  createDir(work / "evil")
  let evil = work / "evil" / "libevil.so"
  compile("-shared", "-fPIC", "-O1", "-DBIND_CTOR", work / "raw.c", "-o", evil)
  let loader = work / "loader"
  compile("-O1", work / "loader.c", "-o", loader, "-ldl")
  let input = work / "raw-input.txt"
  writeFile(input, "read through raw system calls\n")

  let shim = buildPrivateLinuxShim(captureRepoRoot)
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)

  type Run = object
    exitCode: int
    completeness: MonitorCompleteness
    records: seq[MonitorRecord]

  var runs = 0
  proc monitored(command: seq[string]; exempt: seq[string] = @[];
                 env: seq[(string, string)] = @[]): Run =
    inc runs
    var request: FsSnoopRequest
    request.command = command
    request.exemptImages = exempt
    request.env = env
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

  proc listLine(path: string): string =
    ## A list line for `path` in the launcher's format, as a program could
    ## write it.
    var st: Stat
    doAssert stat(cstring(path), st) == 0
    $gnuDevMajor(st.st_dev) & " " & $gnuDevMinor(st.st_dev) & " " &
      $st.st_ino & " " & $st.st_size & " " & $st.st_mtim.tv_sec.int64 & "." &
      $st.st_mtim.tv_nsec.int64 & " " & $st.st_ctim.tv_sec.int64 & "." &
      $st.st_ctim.tv_nsec.int64 & " " & sha256Hex(sha256(readFile(path))) &
      " " & path

  suite "raw-syscall exemptions are by identity, never by name or path":
    for lib in [asLibc, asPlugin]:
      test "a library named " & lib.extractFilename & " is patched":
        let run = monitored(@[loader, lib, input])
        check run.exitCode == 0
        check run.readRecorded
        check run.exemptions == 0

    test "control: a library the launcher lists is exempt, and says so":
      let run = monitored(@[loader, listed, input], @[listed])
      check run.exitCode == 0
      check not run.readRecorded
      check run.exemptions == 1
      check run.losses("launcher did not list") == 0
      check run.losses("C runtime") == 0
      check run.completeness == mcComplete

    test "a copy of a listed library (another inode) is patched":
      createDir(buildDir / "copy")
      let copy = buildDir / "copy" / "libraw.so"
      copyFile(listed, copy)
      let run = monitored(@[loader, copy, input], @[listed])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptions == 0

    test "a listed library rewritten in place (same bytes) is patched":
      # The launcher listed it; the program then rewrites it, same bytes and
      # size, so only its change time moves.
      let script = work / "rewrite.sh"
      writeFile(script, "#!/bin/sh\nset -e\ncp " & quoteShell(listed) &
        " " & quoteShell(listed & ".bak") & "\ncat " &
        quoteShell(listed & ".bak") & " > " & quoteShell(listed) &
        "\nexec " & quoteShell(loader) & " " & quoteShell(listed) & " " &
        quoteShell(input) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script], @[listed])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptions == 0

    test "a listed library deleted before its scan is patched":
      # Its constructor unlinks it: the mapping then displays a deleted path,
      # which is never the listed file.
      let run = monitored(@[loader, unlinking, input], @[unlinking],
                          @[(UnlinkEnv, unlinking)])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptions == 0

    test "a library whose path names a listed file by the time of its scan is patched":
      # The program's own library, from its constructor (before the scan that
      # follows the dlopen), bind-mounts a listed library over its own path
      # in the program's mount namespace: the path the mapping displays now
      # opens the listed file, which is not the mapped one.
      let refusal = usernsRefusal(["--mount"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let run = monitored(@["unshare", "--user", "--map-root-user",
          "--mount", "--propagation", "slave", loader, evil, input],
          @[listed], @[(BindFromEnv, listed), (BindToEnv, evil)])
        check run.exitCode == 0
        check run.readRecorded
        check run.exemptions == 0

    test "a library exporting the shim's image marker is patched":
      let run = monitored(@[loader, marker, input])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptions == 0

    test "the list removed mid-capture: the child grades incomplete":
      # The program runs as the same user and can remove the launcher's list;
      # a child that then starts finds none, and the merge sees it is gone.
      let script = work / "unlist.sh"
      writeFile(script, "#!/bin/sh\nset -e\nrm -f \"$REPRO_MONITOR_FRAGMENT_DIR/" &
        ListedImagesFileName & "\"\nexec " & quoteShell(loader) & " " &
        quoteShell(listed) & " " & quoteShell(input) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script], @[listed])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptions == 0
      check run.losses("launcher image list unavailable") >= 2
      check run.completeness == mcIncomplete

    test "a list the launcher did not issue is a loss":
      # The program replaces the launcher's list with one naming its own
      # library; the exemption its child then reports is on no copy the
      # launcher holds.
      let script = work / "forge.sh"
      writeFile(script, "#!/bin/sh\nexec " & quoteShell(loader) & " " &
        quoteShell(listed) & " " & quoteShell(input) &
        " forge \"$REPRO_MONITOR_FRAGMENT_DIR/" & ListedImagesFileName &
        "\" " & quoteShell(listLine(listed)) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script])
      check run.losses("launcher did not list") >= 1
      check run.completeness == mcIncomplete
else:
  echo "skipped: the inline-syscall fixtures here are x86-64"
