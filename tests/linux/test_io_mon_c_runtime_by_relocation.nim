## Linux: the C runtime is located from the launcher's list, else from the
## shim's relocation-time bindings, never from the loader's link map, and
## counts as covered only when the launcher listed it (SEC-747, SEC-818).
##
## The shim leaves the process's C runtime unpatched (its own calls reach the
## kernel through it). When the program runs on a C runtime the launcher
## listed (it lists the one it runs on itself and the host's), that listed
## file is found by the loader's answers for `getpid`, `getppid` and
## `sched_yield` on the object loaded from it, checked against the file
## itself (the C-runtime-from-the-list block of
## test_io_mon_foreign_preload_isolation covers that path), so an
## executable that defines those names does not hide it. Otherwise (a
## program on a C runtime of its own) the fallback locates it as the image
## holding the addresses the loader bound, while relocating the shim, for
## the same names: the shim is linked `-z now -z relro`, so that was before
## any constructor ran. Those addresses only locate it: an anchor in the main
## executable is passed over, and every other must lie in one image whose
## file defines that symbol at that address, else no site of the process is
## patched and the capture is a loss. The image so found is taken for the C
## runtime only when the launcher listed its file (the launcher lists the C
## runtime it runs on itself and the host's) and no other loaded image also
## defines all three names; otherwise the C runtime is not identified:
## nothing of the process is patched, and the loss names the image the
## anchors led to. The fallback's rules are pinned here on the program's
## own copy of the C runtime (found first through its RUNPATH), which the
## list does not name. The loader's link map, memory the program can write,
## plays no part.
##
## NO MOCKS: real `gcc`-built programs and libraries, a real copy of the C
## runtime, the real shim and loader, `runMonitored`. x86-64 only (the
## fixtures use x86-64 `syscall` instructions).
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, sha256, types, writer]

proc gnuDevMajor(d: Dev): cuint {.importc: "gnu_dev_major",
  header: "<sys/sysmacros.h>".}
proc gnuDevMinor(d: Dev): cuint {.importc: "gnu_dev_minor",
  header: "<sys/sysmacros.h>".}
import ../helpers/[capture_control_fixtures, build_test_shim, control_shell,
                   monitor_image_list, userns_requirement]

when defined(amd64):
  let work = captureFixtureDirectory()
  let compiler = findExe("gcc")
  doAssert compiler.len > 0, "declared GCC is required"

  proc compile(args: varargs[string]) =
    let built = execCmdEx(quoteShell(compiler) & " " &
      args.mapIt(quoteShell(it)).join(" "))
    doAssert built.exitCode == 0, built.output

  # `reader <file>`: read the file through the C runtime, print the files
  # the process's C runtime and loader come from (the loader's view, for the
  # fixture only).
  # -DOWN_GETPID: the executable defines and exports `getpid` itself;
  # -DOWN_READ: it defines and exports `read`, through a `syscall` of its own.
  writeFile(work / "reader.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(OWN_GETPID) || defined(OWN_ANCHORS)
pid_t getpid(void) { return (pid_t)syscall(SYS_getpid); }
#endif
#ifdef OWN_ANCHORS
pid_t getppid(void) { return (pid_t)syscall(SYS_getppid); }
int sched_yield(void) { return (int)syscall(SYS_sched_yield); }
#endif
#ifdef TAKE_GETPID
/* A non-PIE executable that takes getpid's address: the canonical address
 * is then its own PLT entry. */
pid_t (*volatile getpid_pointer)(void) = getpid;
#endif
#ifdef OWN_READ
ssize_t read(int fd, void *buf, size_t n) {
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"((long)SYS_read), "D"((long)fd), "S"((long)buf),
                     "d"((long)n), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
}
#endif
int main(int argc, char **argv) {
  Dl_info info;
  /* qsort: a libc function the monitor's shim does not interpose. */
  if (dladdr((void *)&qsort, &info) && info.dli_fname)
    printf("libc=%s\n", info.dli_fname);
  if (dladdr((void *)getauxval(AT_BASE), &info) && info.dli_fname)
    printf("loader=%s\n", info.dli_fname);
  char b[64] = {0};
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0 || read(fd, b, sizeof b - 1) <= 0) return 3;
  printf("read=%s", b);
  return getpid() > 0 ? 0 : 4;
}
""")
  let reader = work / "reader"
  compile("-O1", work / "reader.c", "-o", reader, "-ldl")
  let ownGetpid = work / "reader-own-getpid"
  compile("-O1", "-DOWN_GETPID", "-rdynamic", work / "reader.c", "-o",
    ownGetpid, "-ldl")
  let ownAnchors = work / "reader-own-anchors"
  compile("-O1", "-DOWN_ANCHORS", "-rdynamic", work / "reader.c", "-o",
    ownAnchors, "-ldl")
  let noPie = work / "reader-no-pie"
  compile("-O1", "-DTAKE_GETPID", "-fno-pie", "-no-pie", work / "reader.c",
    "-o", noPie, "-ldl")
  # A program whose interpreter is a copy of the loader (program-chosen).
  var loaderPath = ""
  for line in lines("/proc/self/maps"):
    let path = line.splitWhitespace()[^1]
    if path.startsWith("/") and path.extractFilename.startsWith("ld-linux"):
      loaderPath = path
      break
  doAssert loaderPath.len > 0
  let ownLoaderDir = work / "ownloader"
  createDir(ownLoaderDir)
  let ownLoaderCopy = ownLoaderDir / loaderPath.extractFilename
  copyFileWithPermissions(loaderPath, ownLoaderCopy)
  let ownLoader = work / "reader-own-loader"
  compile("-O1", "-Wl,--dynamic-linker=" & ownLoaderCopy, work / "reader.c",
    "-o", ownLoader, "-ldl")
  let ownRead = work / "reader-own-read"
  compile("-O1", "-DOWN_READ", "-rdynamic", work / "reader.c", "-o", ownRead,
    "-ldl")

  # The C runtime of this toolchain, and a copy of it the program brings
  # along (found first through its RUNPATH).
  var libc = ""
  for line in lines("/proc/self/maps"):
    let path = line.splitWhitespace()[^1]
    if path.startsWith("/") and path.extractFilename == "libc.so.6":
      libc = path
      break
  doAssert libc.len > 0
  let ownLibcDir = work / "ownlibc"
  createDir(ownLibcDir)
  copyFileWithPermissions(libc, ownLibcDir / "libc.so.6")
  let ownLibc = work / "reader-own-libc"
  compile("-O1", "-Wl,--enable-new-dtags", "-Wl,-rpath," & ownLibcDir,
    work / "reader.c", "-o", ownLibc, "-ldl")
  # The relocation fallback's cases, on that unlisted copy: the list then
  # names no loaded object, and the anchors decide.
  let ownLibcOwnGetpid = work / "reader-own-libc-own-getpid"
  compile("-O1", "-DOWN_GETPID", "-rdynamic", "-Wl,--enable-new-dtags",
    "-Wl,-rpath," & ownLibcDir, work / "reader.c", "-o", ownLibcOwnGetpid,
    "-ldl")
  let ownLibcOwnAnchors = work / "reader-own-libc-own-anchors"
  compile("-O1", "-DOWN_ANCHORS", "-rdynamic", "-Wl,--enable-new-dtags",
    "-Wl,-rpath," & ownLibcDir, work / "reader.c", "-o", ownLibcOwnAnchors,
    "-ldl")
  let ownLibcNoPie = work / "reader-own-libc-no-pie"
  compile("-O1", "-DTAKE_GETPID", "-fno-pie", "-no-pie",
    "-Wl,--enable-new-dtags", "-Wl,-rpath," & ownLibcDir, work / "reader.c",
    "-o", ownLibcNoPie, "-ldl")

  # A library with a raw read, loaded after the program forged its link map.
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
  let rawLib = work / "libraw.so"
  compile("-shared", "-fPIC", "-O1", work / "raw.c", "-o", rawLib)
  # `forger <lib> <file>`: name every link-map entry of the process after the
  # C runtime, then dlopen the library and read the file through it.
  writeFile(work / "forger.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
int main(int argc, char **argv) {
  Dl_info info;
  if (!dladdr((void *)&fopen, &info) || info.dli_fname == NULL) return 5;
  struct link_map *lm = NULL;
  if (dlinfo(dlopen(NULL, RTLD_NOW), RTLD_DI_LINKMAP, &lm) != 0) return 6;
  for (; lm != NULL; lm = lm->l_next) lm->l_name = (char *)info.dli_fname;
  void *h = dlopen(argv[1], RTLD_NOW);
  if (h == NULL) return 3;
  int (*raw_read)(const char *) = (int (*)(const char *))dlsym(h, "raw_read");
  return raw_read == NULL ? 4 : raw_read(argv[2]);
}
""")
  let forger = work / "forger"
  compile("-O1", work / "forger.c", "-o", forger, "-ldl")

  let input = work / "c-runtime-input.txt"
  writeFile(input, "an input\n")
  let shim = buildPrivateLinuxShim(captureRepoRoot)
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)

  type Run = object
    exitCode: int
    completeness: MonitorCompleteness
    records: seq[MonitorRecord]
    output: string

  var runs = 0
  proc monitored(command: seq[string]): Run =
    inc runs
    let report = work / ("run-" & $runs & ".out")
    var request: FsSnoopRequest
    request.command = @[controlShell(), "-c", "exec " &
      command.mapIt(quoteShell(it)).join(" ") & " > " & quoteShell(report)]
    request.depFilePath = work / ("run-" & $runs & ".iomon")
    request.streamMode = fsoNone
    let observed = runMonitored(request)
    result = Run(exitCode: observed.exitCode,
                 completeness: observed.completeness,
                 records: observed.records,
                 output: (try: readFile(report) except IOError: ""))
    checkpoint("monitored " & $command & ": exit=" & $result.exitCode &
      " completeness=" & $result.completeness & " output=" & result.output)
    for record in result.records:
      if record.kind == mrEventLoss:
        checkpoint("  loss: " & record.detail)

  proc listText(path: string): string = listTextFor(path)

  proc readRecorded(run: Run): bool =
    run.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and it.path == input)

  proc losses(run: Run; needle: string): int =
    run.records.countIt(it.kind == mrEventLoss and needle in it.detail)

  const
    Unidentified = "C runtime could not be identified"
    Unlisted = "C runtime object not on the launcher's image list"

  suite "the C runtime, located by relocation and covered only when listed":
    test "the shim binds every symbol at load and keeps its GOT read-only":
      let dynamic = execCmdEx("readelf -d " & quoteShell(shim)).output
      let headers = execCmdEx("readelf -l " & quoteShell(shim)).output
      check "BIND_NOW" in dynamic or "NOW" in dynamic
      check "GNU_RELRO" in headers

    test "control: a program on the listed C runtime is complete":
      let run = monitored(@[reader, input])
      check run.exitCode == 0
      check run.readRecorded
      check run.losses("C runtime") == 0
      # The images left unpatched are accounted for: this program's own
      # loader and C runtime are reported in-band, by their identity
      # (checked by the merge against the launcher's copy).
      var libc, loader = ""
      for line in run.output.splitLines():
        if line.startsWith("libc="): libc = line[5 .. ^1]
        if line.startsWith("loader="): loader = line[7 .. ^1]
      check libc.len > 0 and loader.len > 0
      # Positive control on the fixture: what it names is the C runtime,
      # not the monitor's shim (which interposes many libc functions).
      check "repro_monitor_shim" notin libc
      if libc.len > 0 and loader.len > 0:
        check run.records.exemptionsOf(exemptionPrefix(libc)) >= 1
        check run.records.exemptionsOf(exemptionPrefix(loader)) >= 1
      check run.completeness == mcComplete

    test "an executable that defines getpid: the other anchors find the C runtime":
      let run = monitored(@[ownGetpid, input])
      check run.exitCode == 0
      check run.losses("C runtime") == 0
      check run.completeness == mcComplete

    test "an executable that defines every anchor: the listed C runtime is found":
      # The list locates it (the loader's answers on the listed file's own
      # object), whatever the executable defines.
      let run = monitored(@[ownAnchors, input])
      check run.exitCode == 0
      check run.losses("C runtime") == 0
      var libc = ""
      for line in run.output.splitLines():
        if line.startsWith("libc="): libc = line[5 .. ^1]
      check libc.len > 0
      if libc.len > 0:
        check run.records.anyIt(it.kind == mrCapabilityGap and
          exemptionPrefix(libc) in it.detail and
          ";runtime=c-runtime" in it.detail)
      check run.completeness == mcComplete

    # The relocation fallback, on the program's own (unlisted) C runtime.
    test "fallback: an executable that defines getpid: the other anchors find the C runtime":
      let run = monitored(@[ownLibcOwnGetpid, input])
      check run.exitCode == 0
      # The copy is located, and refused for not being listed: the C runtime
      # is not identified, and the loss names the copy (what the shim located).
      check run.losses(Unlisted) == 0
      check run.records.countIt(it.kind == mrEventLoss and
        Unidentified in it.detail and (ownLibcDir / "libc.so.6") in it.detail and
        "not on the launcher's image list" in it.detail) == 1
      check run.completeness == mcIncomplete

    test "fallback: an executable that defines every anchor: no C runtime, a loss":
      let run = monitored(@[ownLibcOwnAnchors, input])
      check run.exitCode == 0
      check ("libc=" & ownLibcDir / "libc.so.6") in run.output
      check run.losses(Unidentified) == 1
      check run.completeness == mcIncomplete

    test "fallback: a non-PIE executable taking getpid's address: still found":
      # The program's own `libc=` line is no witness here: in a non-PIE
      # executable `&qsort` is its canonical PLT entry, inside the
      # executable. The loss names what the shim located.
      let run = monitored(@[ownLibcNoPie, input])
      check run.exitCode == 0
      check run.losses(Unlisted) == 0
      check run.records.countIt(it.kind == mrEventLoss and
        Unidentified in it.detail and (ownLibcDir / "libc.so.6") in it.detail and
        "not on the launcher's image list" in it.detail) == 1
      check run.completeness == mcIncomplete

    test "a non-PIE executable taking getpid's address: still found":
      let run = monitored(@[noPie, input])
      check run.exitCode == 0
      check run.losses("C runtime") == 0
      check run.completeness == mcComplete

    test "a program whose interpreter is its own copy of the loader: a loss":
      # Launched directly: nothing the launcher lists comes from the command.
      var request: FsSnoopRequest
      request.command = @[ownLoader, input]
      request.depFilePath = work / "own-loader.iomon"
      request.streamMode = fsoNone
      let observed = runMonitored(request)
      for record in observed.records:
        if record.kind == mrEventLoss:
          checkpoint("  loss: " & record.detail)
      check observed.exitCode == 0
      check observed.records.anyIt(it.kind == mrEventLoss and
        Unlisted in it.detail and ownLoaderCopy in it.detail)
      check observed.completeness == mcIncomplete

    test "an executable that defines its own read: scanned, its read recorded":
      let run = monitored(@[ownRead, input])
      check run.exitCode == 0
      check run.readRecorded
      check run.losses("C runtime") == 0
      check run.completeness == mcComplete

    test "a C runtime the program brings along: not identified, named in the loss":
      # A C runtime the launcher did not list is never trusted with the
      # shim's own calls (SEC-818): nothing is patched, and the loss names
      # the copy the anchors led to.
      let run = monitored(@[ownLibc, input])
      check run.exitCode == 0
      # Positive control: the process really ran on the copy.
      check ("libc=" & ownLibcDir / "libc.so.6") in run.output
      check run.losses(Unlisted) == 0
      check run.records.countIt(it.kind == mrEventLoss and
        Unidentified in it.detail and
        (ownLibcDir / "libc.so.6") in it.detail) == 1
      check run.completeness == mcIncomplete

    test "a C runtime swapped in through LD_LIBRARY_PATH: not identified":
      # A step whose environment points the loader at a C runtime
      # of its own (`LD_LIBRARY_PATH`, no RUNPATH in the program) is no
      # different from one that brings it along: the copy is not listed,
      # the C runtime is not identified, and the capture is incomplete.
      let run = monitored(@["env", "LD_LIBRARY_PATH=" & ownLibcDir, reader,
        input])
      check run.exitCode == 0
      # Positive control: the process really ran on the copy.
      check ("libc=" & ownLibcDir / "libc.so.6") in run.output
      check run.records.countIt(it.kind == mrEventLoss and
        Unidentified in it.detail and
        (ownLibcDir / "libc.so.6") in it.detail) == 1
      check run.completeness == mcIncomplete

    test "a list forged to name the program's own C runtime: a loss":
      # The program replaces the launcher's list with one that names its copy
      # of the C runtime; the covered C runtime is reported in-band like any
      # exemption, and is on no copy the launcher holds.
      let copy = ownLibcDir / "libc.so.6"
      let script = work / "forge-libc.sh"
      writeFile(script, "#!" & controlShell() & "\nset -e\nL=\"$REPRO_MONITOR_FRAGMENT_DIR/" &
        ListedImagesFileName & "\"\nrm -f \"$L\"\nprintf '%s\\n' " &
        quoteShell(listText(copy) & "\n" & listLineFor(loaderPath)) &
        " > \"$L\"\nexec " & quoteShell(ownLibc) &
        " " & quoteShell(input) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script])
      check run.exitCode == 0
      check run.losses(Unlisted) == 0
      check run.losses("launcher did not list") >= 1
      check run.completeness == mcIncomplete

    test "an executable defining getpid, under another process's maps: a loss, nothing exempted":
      # The anchor resolves into the executable; a view that is not the
      # process's own must not be able to name that range the C runtime.
      # The view is checked before any lookup, so it is the view loss.
      let refusal = usernsRefusal(["--mount"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let exePrefix = exemptionPrefix(ownGetpid)
        var request: FsSnoopRequest
        request.command = @["unshare", "--user", "--map-root-user", "--mount",
          "sh", "-c", "sleep 30 & sleep 1; mount --bind /proc/$!/maps " &
          "/proc/$$/maps || exit 90; exec " & quoteShell(ownGetpid) & " " &
          quoteShell(input)]
        request.depFilePath = work / "foreign-view.iomon"
        request.streamMode = fsoNone
        let observed = runMonitored(request)
        for record in observed.records:
          if record.kind == mrEventLoss:
            checkpoint("  loss: " & record.detail)
        if observed.exitCode == 90:
          skipOrRequireUserns("the namespace refused the mount over /proc")
        else:
          check observed.exitCode == 0
          check observed.records.anyIt(it.kind == mrEventLoss and
            "/proc view cannot be trusted" in it.detail)
          check observed.records.exemptionsOf(exePrefix) == 0
          check observed.completeness == mcIncomplete

    test "a forged link map does not make a program library the C runtime":
      let run = monitored(@[forger, rawLib, input])
      check run.exitCode == 0
      check run.readRecorded
      check run.losses(Unidentified) == 0
else:
  echo "skipped: the inline-syscall fixtures here are x86-64"
