## Linux: a listed image is recognised where /proc/self/maps and stat name
## different devices for the same file (SEC-747).
##
## The shim matches a mapping by the device and inode /proc/self/maps names
## for it, against what the launcher's own mapping of the listed file showed,
## and the file opened at its path by its stat identity. btrfs (the
## subvolume's device for stat, the superblock's in maps) and an overlay
## without `xino` (a pseudo device for stat) split the two device numbers for
## the very same file, so both are recorded. A file listed through one view
## and run through another (another device in maps) does not match. This test runs the programs from an
## overlay with `xino=off` in a private user and mount namespace, which gives
## that split on any host, and checks, with a probe, that it really does.
##
## NO MOCKS: real overlay and tmpfs mounts, real `gcc`-built programs, the
## real shim, `runMonitored`. x86-64 only.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim,
                   userns_requirement, monitor_image_list]

proc unshare(flags: cint): cint {.importc, header: "<sched.h>".}
proc mount(source, target, fstype: cstring; flags: culong; data: cstring): cint
  {.importc, header: "<sys/mount.h>".}

const
  cloneNewUser = 0x10000000.cint
  cloneNewNs = 0x00020000.cint
  msRec = 0x4000.culong
  msSlave = 0x80000.culong

when defined(amd64):
  let work = captureFixtureDirectory()
  let lower = work / "lower"
  let upper = work & "-upper"
  let merged = work & "-merged"
  createDir(lower)
  createDir(upper)
  createDir(merged)
  let compiler = findExe("gcc")
  doAssert compiler.len > 0, "declared GCC is required"

  proc compile(args: varargs[string]) =
    let built = execCmdEx(quoteShell(compiler) & " " &
      args.mapIt(quoteShell(it)).join(" "))
    doAssert built.exitCode == 0, built.output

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
  # `loader <lib> <file>`: dlopen the library, print the device maps names
  # for its code and the device stat names for its path, read the file
  # through it.
  writeFile(work / "loader.c", """
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
int main(int argc, char **argv) {
  void *h = dlopen(argv[1], RTLD_NOW);
  if (h == NULL) return 3;
  int (*raw_read)(const char *) = (int (*)(const char *))dlsym(h, "raw_read");
  if (raw_read == NULL) return 4;
  FILE *maps = fopen("/proc/self/maps", "r");
  char line[4096], dev[32] = "";
  while (fgets(line, sizeof line, maps))
    if (strstr(line, argv[1]) && strstr(line, " r-xp "))
      sscanf(line, "%*s %*s %*s %31s", dev);
  fclose(maps);
  struct stat st;
  stat(argv[1], &st);
  printf("maps-dev=%s\nstat-dev=%02x:%02x\n", dev, major(st.st_dev),
         minor(st.st_dev));
  return raw_read(argv[2]);
}
""")
  compile("-shared", "-fPIC", "-O1", work / "raw.c", "-o", lower / "libraw.so")
  compile("-shared", "-fPIC", "-O1", work / "raw.c", "-o",
    lower / "libunlisted.so")
  compile("-O1", work / "loader.c", "-o", lower / "loader", "-ldl")
  let input = work / "split-input.txt"
  writeFile(input, "an input\n")
  let shim = buildPrivateLinuxShim(captureRepoRoot)
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)

  proc enterOverlay(): string =
    ## Move this process into a private user and mount namespace and mount
    ## an overlay of `lower` at `merged`, `xino=off`. "" on success, else why
    ## the host refused.
    let uid = getuid()
    let gid = getgid()
    if unshare(cloneNewUser or cloneNewNs) != 0:
      return "unprivileged user namespaces are unavailable: " &
        $strerror(errno)
    try:
      writeFile("/proc/self/setgroups", "deny")
      writeFile("/proc/self/uid_map", "0 " & $uid & " 1")
      writeFile("/proc/self/gid_map", "0 " & $gid & " 1")
    except IOError as e:
      return "the user namespace cannot map this user: " & e.msg
    if mount("none", "/", nil, msRec or msSlave, nil) != 0:
      return "cannot make / a slave mount: " & $strerror(errno)
    if mount("tmpfs", cstring(upper), "tmpfs", 0, nil) != 0:
      return "cannot mount a tmpfs: " & $strerror(errno)
    createDir(upper / "u")
    createDir(upper / "w")
    let options = "lowerdir=" & lower & ",upperdir=" & upper / "u" &
      ",workdir=" & upper / "w" & ",xino=off"
    if mount("overlay", cstring(merged), "overlay", 0, cstring(options)) != 0:
      return "unprivileged overlay mounts are unavailable: " & $strerror(errno)
    ""

  var runs = 0
  proc monitored(lib: string; exempt: seq[string]):
      tuple[output: string; result: MonitorResult] =
    inc runs
    let report = work / ("run-" & $runs & ".out")
    var request: FsSnoopRequest
    request.command = @["sh", "-c", "exec " & quoteShell(merged / "loader") &
      " " & quoteShell(lib) & " " & quoteShell(input) & " > " &
      quoteShell(report)]
    request.exemptImages = exempt
    request.depFilePath = work / ("run-" & $runs & ".iomon")
    request.streamMode = fsoNone
    result.result = runMonitored(request)
    result.output = (try: readFile(report) except IOError: "")
    checkpoint("output: " & result.output)
    for r in result.result.records:
      if r.kind in {mrEventLoss, mrCapabilityGap}:
        checkpoint("  " & $r.kind & ": " & r.detail)

  proc lineValue(output, key: string): string =
    for line in output.splitLines():
      if line.startsWith(key & "="):
        return line[key.len + 1 .. ^1]

  proc readRecorded(r: MonitorResult): bool =
    r.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and it.path == input)

  proc exemptionsOf(r: MonitorResult; image: string): int =
    ## In-band exemption reports naming `image`: not the covered loader and
    ## C runtime every process reports.
    r.records.exemptionsOf(exemptionPrefix(image))

  suite "a listed image where maps and stat name different devices":
    let refusal = enterOverlay()

    test "a library listed through the overlay is exempt there":
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let lib = merged / "libraw.so"
        let run = monitored(lib, @[lib])
        # Positive control: the layout really splits the devices.
        check lineValue(run.output, "maps-dev").len > 0
        check lineValue(run.output, "maps-dev") !=
          lineValue(run.output, "stat-dev")
        check run.result.exitCode == 0
        check not run.result.readRecorded
        check run.result.exemptionsOf(lib) == 1
        check run.result.completeness == mcComplete

    test "control: an unlisted library on the overlay is patched":
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let run = monitored(merged / "libunlisted.so", @[merged / "libraw.so"])
        check run.result.exitCode == 0
        check run.result.readRecorded
        check run.result.exemptionsOf(merged / "libunlisted.so") == 0

    test "a library listed through its lower directory, run through the overlay: patched":
      # The same file, listed as the lower file system shows it: maps names
      # the overlay's device for the running mapping, not the recorded one.
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let run = monitored(merged / "libraw.so", @[lower / "libraw.so"])
        check run.result.exitCode == 0
        check run.result.readRecorded
        check run.result.exemptionsOf(lower / "libraw.so") == 0

    test "a copy written through the overlay (another file) is patched":
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let lib = merged / "libraw.so"
        let copy = merged / "libcopy.so"
        copyFile(lib, copy)
        let run = monitored(copy, @[lib])
        check run.result.exitCode == 0
        check run.result.readRecorded
        check run.result.exemptionsOf(copy) == 0
        check run.result.exemptionsOf(lib) == 0
else:
  echo "skipped: the inline-syscall fixtures here are x86-64"
