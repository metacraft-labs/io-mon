## Linux: which images keep their raw system calls untrapped is decided by
## what they are, never by their file name, their directory or the path a
## mapping displays (SEC-747).
##
## The inline-syscall scan patches every code mapping except the running shim
## (by address), the process's loader and C runtime (`AT_BASE`, and the image
## the shim's relocation-time bindings of libc functions lie in:
## test_io_mon_c_runtime_by_relocation.nim covers those), and the objects the
## launcher listed (`FsSnoopRequest.exemptImages`). The launcher lists each
## by device, inode, size, change time, the sha256 of its bytes and the
## device and inode its own /proc/self/maps shows for it; a mapping is exempt
## only when its own maps identity is the recorded one and the file opened at
## its path has the listed stat identity. Each exemption is
## reported in-band and checked by the merge against the launcher's copy.
##
## NO MOCKS: real `gcc`-built libraries and programs, the real shim, the real
## loader, real namespaces (`unshare`), `runMonitored`. x86-64 only: these
## fixtures use x86-64 `syscall` instructions.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, sha256, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim,
                   control_shell, userns_requirement, monitor_image_list]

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
#include <stdio.h>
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
#ifdef SYMLINK_CTOR
/* Replace its own path with a symlink to `$BIND_FROM`. */
__attribute__((constructor)) static void symlink_my_path(void) {
  const char *from = getenv("""" & BindFromEnv & """");
  const char *to = getenv("""" & BindToEnv & """");
  if (from == NULL || to == NULL) return;
  char tmp[4096];
  snprintf(tmp, sizeof tmp, "%s.link", to);
  if (symlink(from, tmp) != 0 || rename(tmp, to) != 0) _exit(73);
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
  # image's shim reads it. `loader <lib> <file> edit <list-file> <old> <new>`:
  # the same, but the new list is the launcher's own with `<old>` replaced by
  # `<new>`, once. `loader <lib> <file> call <symbol>`: after the read,
  # call the library's `<symbol>` (a function that makes a raw syscall).
  writeFile(work / "loader.c", """
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static char list[1 << 20];
int main(int argc, char **argv) {
  if (argc == 7 && strcmp(argv[3], "edit") == 0) {
    int fd = open(argv[4], O_RDONLY);
    if (fd < 0) return 10;
    size_t size = 0;
    ssize_t n;
    while ((n = read(fd, list + size, sizeof list - 1 - size)) > 0) size += n;
    close(fd);
    if (n < 0 || size == sizeof list - 1) return 11;
    char *at = strstr(list, argv[5]);
    if (at == NULL || strstr(at + 1, argv[5]) != NULL) return 12;
    const char *rest = at + strlen(argv[5]);
    unlink(argv[4]);
    fd = open(argv[4], O_WRONLY | O_CREAT | O_EXCL, 0400);
    if (fd < 0) return 7;
    if (write(fd, list, at - list) != at - list ||
        write(fd, argv[6], strlen(argv[6])) != (ssize_t)strlen(argv[6]) ||
        write(fd, rest, strlen(rest)) != (ssize_t)strlen(rest))
      return 8;
    close(fd);
    char *again[] = {argv[0], argv[1], argv[2], NULL};
    execv(argv[0], again);
    return 9;
  }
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
  if (argc == 5 && strcmp(argv[3], "call") == 0) {
    long (*call)(void) = (long (*)(void))dlsym(h, argv[4]);
    if (call == NULL) return 5;
    printf("%s=%ld\n", argv[4], call());
  }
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
  # More raw syscall sites than the shim can patch (its site table holds
  # 4096): the scan must stop at the cap, record the loss and let the
  # process run on.
  block:
    var many = readFile(work / "raw.c")
    for k in 0 ..< 4400:
      many.add "__attribute__((noinline)) long many_" & $k &
        "(void) { long r; __asm__ volatile(\"syscall\" : \"=a\"(r) : " &
        "\"0\"(39L) : \"rcx\", \"r11\", \"memory\"); return r; }\n"
    writeFile(work / "many.c", many)
  let overCap = buildDir / "libmany.so"
  compile("-shared", "-fPIC", "-O1", work / "many.c", "-o", overCap)
  let marker = buildDir / "libmarker.so"
  compile("-shared", "-fPIC", "-O1", "-DEXPORT_MARKER", work / "raw.c", "-o",
    marker)
  let unlinking = buildDir / "libunlinking.so"
  compile("-shared", "-fPIC", "-O1", "-DUNLINK_CTOR", work / "raw.c", "-o",
    unlinking)
  createDir(work / "evil")
  let evil = work / "evil" / "libevil.so"
  compile("-shared", "-fPIC", "-O1", "-DBIND_CTOR", work / "raw.c", "-o", evil)
  let swapping = work / "evil" / "libswap.so"
  compile("-shared", "-fPIC", "-O1", "-DSYMLINK_CTOR", work / "raw.c", "-o",
    swapping)
  let loader = work / "loader"
  compile("-O1", work / "loader.c", "-o", loader, "-ldl")
  # `twin <lib> <file>`: fork a child (same layout as this process, shim and
  # executable included), mount the child's maps over its own (it runs in a
  # user and mount namespace of its own), then dlopen the library and read
  # the file through it: the view the post-dlopen scan reads is the child's,
  # which has no mapping of the library.
  writeFile(work / "twin.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
  int ready[2];
  if (argc != 3 || pipe(ready) != 0) return 2;
  pid_t twin = fork();
  if (twin == 0) {
    char c;
    close(ready[1]);
    (void)read(ready[0], &c, 1);
    _exit(0);
  }
  close(ready[0]);
  char source[64];
  snprintf(source, sizeof source, "/proc/%d/maps", (int)twin);
  if (mount(source, "/proc/self/maps", NULL, MS_BIND, NULL) != 0) return 90;
  void *h = dlopen(argv[1], RTLD_NOW);
  if (h == NULL) return 3;
  int (*raw_read)(const char *) = (int (*)(const char *))dlsym(h, "raw_read");
  if (raw_read == NULL) return 4;
  int rc = raw_read(argv[2]);
  printf("raw_read=%d\n", rc);
  close(ready[1]);
  waitpid(twin, NULL, 0);
  return rc;
}
""")
  let twin = work / "twin"
  compile("-O1", work / "twin.c", "-o", twin, "-ldl")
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

  const ScannerSkipped = "raw-syscall scanner skipped image"

  proc recordedOrGraded(run: Run): bool =
    ## An image that is not exempt is scanned. When the scanner cannot read
    ## its file (removed, or replaced, by the time of the scan) it skips the
    ## image and records a loss naming it: then the read is not recorded and
    ## the capture is never complete. Either way the image is not exempt
    ## silently.
    run.readRecorded or (run.losses(ScannerSkipped) >= 1 and
                         run.completeness == mcIncomplete)

  proc followedElsewhere(run: Run; followed: bool): bool =
    ## For a process of `loader` in another mount namespace than the launcher's:
    ## `followed`. Only where the list cannot tell it its C runtime may it patch
    ## nothing instead; then the capture must say so and be incomplete.
    followed or (not cRuntimeKnownInOtherNamespace(loader) and
      run.losses("C runtime could not be identified") >= 1 and
      run.completeness == mcIncomplete)

  proc dumpRecords(run: Run) =
    ## Every record, for a failure to explain itself.
    for record in run.records:
      checkpoint("    " & $record.kind & " pid=" & $record.osPid & " " &
        record.path & " " & record.detail[0 ..< min(record.detail.len, 240)])

  proc exemptionsOf(run: Run; image: string): int =
    ## In-band exemption reports naming `image` (taken now, so before a run
    ## that removes it): not the covered loader and C runtime every process
    ## reports.
    run.records.exemptionsOf(exemptionPrefix(image))

  proc listText(path: string; mountNamespace = ownMountNamespace()): string =
    listTextFor(path, mountNamespace)

  suite "raw-syscall exemptions are by identity, never by name or path":
    for lib in [asLibc, asPlugin]:
      test "a library named " & lib.extractFilename & " is patched":
        let run = monitored(@[loader, lib, input])
        check run.exitCode == 0
        check run.readRecorded
        check run.exemptionsOf(lib) == 0

    test "control: a library the launcher lists is exempt, and says so":
      let run = monitored(@[loader, listed, input], @[listed])
      check run.exitCode == 0
      check not run.readRecorded
      check run.exemptionsOf(listed) == 1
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
      check run.exemptionsOf(copy) == 0
      check run.exemptionsOf(listed) == 0

    test "a listed library rewritten in place (same bytes) is patched":
      # The launcher listed it; the program then rewrites it, same bytes and
      # size, so only its change time moves.
      let script = work / "rewrite.sh"
      writeFile(script, "#!" & controlShell() & "\nset -e\ncp " & quoteShell(listed) &
        " " & quoteShell(listed & ".bak") & "\ncat " &
        quoteShell(listed & ".bak") & " > " & quoteShell(listed) &
        "\nexec " & quoteShell(loader) & " " & quoteShell(listed) & " " &
        quoteShell(input) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script], @[listed])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptionsOf(listed) == 0

    test "a listed library deleted before its scan is patched":
      # Its constructor unlinks it: the mapping then displays a deleted path,
      # which is never the listed file.
      let image = exemptionPrefix(unlinking)  # before the run removes it
      let run = monitored(@[loader, unlinking, input], @[unlinking],
                          @[(UnlinkEnv, unlinking)])
      check run.exitCode == 0
      check run.recordedOrGraded
      check run.records.exemptionsOf(image) == 0

    test "a mapping displaying a path that ends in ' (deleted)' never matches":
      # A live file whose own name ends in the suffix the kernel appends to a
      # removed one: a hard link to the listed file, so the file opened at
      # the displayed path taken as it is, or with the suffix stripped, is
      # the listed file itself. Only refusing the suffix scans it.
      let dir = buildDir / "suffix"
      createDir(dir)
      let named = dir / "libraw.so"
      copyFile(listed, named)
      let suffixed = named & " (deleted)"
      doAssert link(cstring(named), cstring(suffixed)) == 0
      # Control: the same file through its plain name is exempt.
      let plain = monitored(@[loader, named, input], @[named])
      check plain.exitCode == 0
      check plain.exemptionsOf(named) == 1
      let run = monitored(@[loader, suffixed, input], @[named])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptionsOf(named) == 0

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
        check run.followedElsewhere(run.recordedOrGraded)
        check run.exemptionsOf(listed) == 0

    # THE PROCESS'S OWN /proc VIEW. A program in a user and mount namespace
    # of its own can mount over what /proc/self shows; a scan trusts it only
    # when it holds, else it patches nothing and the capture is a loss.
    let emptyFile = work / "empty"
    writeFile(emptyFile, "")
    # `bindover SOURCE TARGET` bind-mounts SOURCE on TARGET itself, even when
    # TARGET is a symbolic link, through the file-descriptor mount API
    # (open_tree(2) and move_mount(2), Linux 5.2:
    # https://man7.org/linux/man-pages/man2/move_mount.2.html).
    # /proc/PID/ns/mnt is such a link, into nsfs. The legacy mount(2), which
    # `mount --bind` calls where util-linux is built without that API (as on
    # Ubuntu 24.04), follows it to the namespace file, and the kernel refuses
    # to mount there (ENOENT); move_mount(2), which newer builds call, mounts
    # on the link in procfs, and that is what a program reading
    # /proc/self/ns/mnt then sees.
    writeFile(work / "bindover.c", """
#include <fcntl.h>
#include <stdio.h>
#include <sys/mount.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: bindover SOURCE TARGET\n");
    return 2;
  }
  int tree = open_tree(AT_FDCWD, argv[1], OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  if (tree < 0) {
    perror("open_tree");
    return 1;
  }
  if (move_mount(tree, "", AT_FDCWD, argv[2], MOVE_MOUNT_F_EMPTY_PATH) != 0) {
    perror("move_mount");
    return 1;
  }
  return 0;
}
""")
    let bindover = work / "bindover"
    compile("-O1", work / "bindover.c", "-o", bindover)
    const ViewLoss = "/proc view cannot be trusted"
    proc inOwnNamespace(setup: string; extra: seq[string] = @[]): Run =
      ## `loader listed input` exec'd by a shell that first runs `setup`
      ## (exit 90 when it fails) in a user and mount namespace of its own.
      monitored(@["unshare", "--user", "--map-root-user", "--mount"] & extra &
        @["sh", "-c", setup & " || exit 90; exec " & quoteShell(loader) & " " &
          quoteShell(listed) & " " & quoteShell(input)], @[listed])

    test "control: in a namespace of its own with /proc as it is, the view holds":
      let refusal = usernsRefusal(["--mount"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let run = inOwnNamespace("true")
        check run.exitCode == 0
        check run.losses(ViewLoss) == 0

    for (name, setup, reason) in [
        ("a file mounted over /proc/self/maps",
         "mount --bind " & quoteShell(emptyFile) & " /proc/$$/maps",
         "/proc/self/maps is not on procfs"),
        ("a file mounted over /proc/self/ns/mnt",
         quoteShell(bindover) & " " & quoteShell(emptyFile) &
           " /proc/$$/ns/mnt",
         "/proc/self/ns/mnt is not a namespace file"),
        # Another process's view: which of the checks on the content fails
        # first depends on what that process is at the moment (a fork of the
        # shell, or the program it became), so any view loss will do.
        ("another process's maps mounted over /proc/self/maps",
         "sleep 30 & sleep 1; mount --bind /proc/$!/maps /proc/$$/maps",
         ViewLoss),
        ("a just-forked process's maps mounted over /proc/self/maps",
         "sleep 5 & mount --bind /proc/$!/maps /proc/$$/maps",
         ViewLoss)]:
      test name & ": a loss, nothing exempted":
        let refusal = usernsRefusal(["--mount"])
        if refusal.len > 0:
          skipOrRequireUserns(refusal)
        else:
          let run = inOwnNamespace(setup)
          if run.exitCode == 90:
            skipOrRequireUserns("the namespace refused: " & setup)
          else:
            check run.exitCode == 0
            check run.losses(reason) >= 1
            check run.exemptionsOf(listed) == 0
            check run.completeness == mcIncomplete
            if run.losses(reason) == 0:
              run.dumpRecords()

    test "a fork of the process (same layout) whose maps is mounted over its own: a loss":
      # The fork shows the monitor's code and the executable where they run;
      # only the mapping the check makes just before reading tells the views
      # apart. The library the program then loads is not in the fork's view.
      let refusal = usernsRefusal(["--mount"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let run = monitored(@["unshare", "--user", "--map-root-user",
          "--mount", twin, asPlugin, input])
        if run.exitCode == 90:
          skipOrRequireUserns("the namespace refused the mount over /proc")
        else:
          check run.exitCode == 0
          check run.losses("does not show the mapping this check just made") >= 1
          check run.completeness == mcIncomplete
          if run.completeness != mcIncomplete:
            run.dumpRecords()

    test "/proc of another pid namespace than the process's: a loss":
      # A process in a pid namespace of its own, with the /proc of the one
      # above: /proc/self names another pid than the process has.
      let refusal = usernsRefusal(["--pid", "--fork"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let run = monitored(@["unshare", "--user", "--map-root-user", "--pid",
          "--fork", loader, listed, input], @[listed])
        check run.exitCode == 0
        check run.losses("/proc/self does not name this process") >= 1
        check run.exemptionsOf(listed) == 0
        check run.completeness == mcIncomplete

    test "more raw syscall sites than the shim can patch: the process completes, graded incomplete":
      let run = monitored(@[loader, overCap, input])
      check run.exitCode == 0
      check run.losses("first-patch=invalid-argument") >= 1
      check run.completeness == mcIncomplete

    test "a site past the table's capacity is left as it was: calling it runs the call":
      # The scan reaches the library's last site after the table is full, so
      # that site is never patched: an `int3` there would belong to no
      # handler and trap into the program's own disposition. Called, it makes
      # its raw getpid and returns.
      let run = monitored(@[loader, overCap, input, "call", "many_4399"])
      check run.exitCode == 0
      check run.losses("first-patch=invalid-argument") >= 1
      check run.completeness == mcIncomplete

    test "a library exporting the shim's image marker is patched":
      let run = monitored(@[loader, marker, input])
      check run.exitCode == 0
      check run.readRecorded
      check run.exemptionsOf(marker) == 0

    test "the list removed mid-capture: the child grades incomplete":
      # The program runs as the same user and can remove the launcher's list;
      # a child that then starts finds none, and the merge sees it is gone.
      # That child can trust no C runtime (none is listed), so it patches no
      # raw-syscall site: the loader's read through libraw.so's inline
      # `syscall` is not recorded, and the losses say so (SEC-818). Its libc
      # calls still go through the shim's hooks, which never depend on the
      # C runtime: the shell's own read of `hooked` is recorded.
      let hooked = work / "unlist-hooked-input.txt"
      writeFile(hooked, "read through libc\n")
      let script = work / "unlist.sh"
      writeFile(script, "#!" & controlShell() & "\nset -e\nrm -f \"$REPRO_MONITOR_FRAGMENT_DIR/" &
        ListedImagesFileName & "\"\nexec " & quoteShell(controlShell()) &
        " -c 'read x < \"$0\"; exec " &
        "\"$1\" \"$2\" \"$3\"' " & quoteShell(hooked) & " " &
        quoteShell(loader) & " " & quoteShell(listed) & " " & quoteShell(input) &
        "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script], @[listed])
      check run.exitCode == 0
      check not run.readRecorded
      check run.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and
        it.path == hooked)
      check run.exemptionsOf(listed) == 0
      check run.losses("launcher image list unavailable") >= 2
      check run.losses("C runtime could not be identified") >= 1
      check run.completeness == mcIncomplete

    test "a list forged to re-admit a listed file rewritten in place is a loss":
      # The launcher listed the file; the program rewrites it (a new change
      # time) and replaces the list with a well-formed line for the
      # rewritten file, which its next process then exempts: the exemption it
      # reports carries the new change time, on no copy the launcher holds.
      # The host owns the wait (`startMonitor`) so that it can write that
      # line between the rewrite and the next process.
      let dir = buildDir / "readmit"
      createDir(dir)
      let copy = dir / "libraw.so"
      copyFile(listed, copy)
      let rewritten = work / "readmit-rewritten"
      let proceed = work / "readmit-proceed"
      for fifo in [rewritten, proceed]:
        discard posix.unlink(cstring(fifo))
        doAssert mkfifo(cstring(fifo), 0o600) == 0
      let script = work / "readmit.sh"
      writeFile(script, "#!" & controlShell() & "\nset -e\ncp " & quoteShell(copy) & " " &
        quoteShell(copy & ".bak") & "\ncat " & quoteShell(copy & ".bak") &
        " > " & quoteShell(copy) & "\necho \"$REPRO_MONITOR_FRAGMENT_DIR\" > " &
        quoteShell(rewritten) & "\nread go < " & quoteShell(proceed) &
        "\nexec " & quoteShell(loader) & " " & quoteShell(copy) & " " &
        quoteShell(input) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      inc runs
      var request: FsSnoopRequest
      request.command = @[script]
      request.exemptImages = @[copy]
      request.depFilePath = work / ("run-" & $runs & ".iomon")
      request.streamMode = fsoNone
      var handle = startMonitor(request)
      let fragmentDir = readFile(rewritten).strip()
      let list = fragmentDir / ListedImagesFileName
      let forged = listText(copy)
      discard posix.unlink(cstring(list))
      writeFile(list, forged & "\n")
      writeFile(proceed, "go\n")
      let observed = finishMonitor(move handle)
      let run = Run(exitCode: observed.exitCode,
                    completeness: observed.completeness,
                    records: observed.records)
      for record in run.records:
        if record.kind in {mrEventLoss, mrCapabilityGap}:
          checkpoint("  " & $record.kind & ": " & record.detail)
      check fragmentDir.len > 0
      check run.exitCode == 0
      # Positive control: the forged line was honoured (the rewritten file
      # was exempted), so the loss below is the merge's token check.
      check not run.readRecorded
      check run.exemptionsOf(copy) == 1
      check run.losses("launcher did not list") >= 1
      check run.completeness == mcIncomplete

    proc listedFields(): seq[string] =
      ## The launcher's line for `listed`: the stat device's two numbers, the
      ## inode, size, two times, the maps device, the digest and the path.
      listText(listed).split('\n')[1].split(' ', 8)

    proc edited(old, new: string): Run =
      ## `listed`, read in a process whose list is the launcher's own but for
      ## one place. The C runtime's lines stay as they are.
      let script = work / "edit-list.sh"
      writeFile(script, "#!" & controlShell() & "\nexec " & quoteShell(loader) &
        " " & quoteShell(listed) & " " & quoteShell(input) &
        " edit \"$REPRO_MONITOR_FRAGMENT_DIR/" & ListedImagesFileName & "\" " &
        quoteShell(old) & " " & quoteShell(new) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      monitored(@[script], @[listed])

    # Only what the shim relies on where a maps device and inode do not name
    # one file differs. Elsewhere the shim exempts the file, its report carries
    # the change, and the merge's token comparison sees it.
    test "a list naming the launcher's file under another path for the file is a loss":
      let shown = listedFields()[8]
      let run = edited(" " & shown & "\n", " /forged" & shown & "\n")
      check run.exitCode == 0
      if mapsShowsStatDevice(listed):
        check run.exemptionsOf(listed) == 1
        check run.losses("launcher did not list") >= 1
        check run.completeness == mcIncomplete
      else:
        # The shim itself refuses the entry and follows the library.
        check run.exemptionsOf(listed) == 0
        check run.readRecorded

    test "a list naming the launcher's file under another mount namespace is a loss":
      let run = edited("mnt-namespace " & $ownMountNamespace() & "\n",
        "mnt-namespace " & $(ownMountNamespace() + 1) & "\n")
      check run.exitCode == 0
      if mapsShowsStatDevice(listed):
        check run.exemptionsOf(listed) == 1
        check run.losses("launcher did not list") >= 1
        check run.completeness == mcIncomplete
      else:
        # The line holds for every entry, the C runtime's too.
        check run.exemptionsOf(listed) == 0
        check run.followedElsewhere(run.readRecorded)

    test "a list re-marking a listed image as a monitor shim is a loss":
      # The launcher listed the file as a plain listed image; the program
      # marks its line as an io-mon shim's (which would take it out of the
      # pass over excluded images). The class is part of the token, so the
      # exemption the child reports is on no copy the launcher holds.
      let text = listText(listed)
      let nl = text.find('\n')
      let remarked = text[0 .. nl] & MonitorShimListPrefix & text[nl + 1 .. ^1]
      let script = work / "remark.sh"
      writeFile(script, "#!" & controlShell() & "\nexec " & quoteShell(loader) & " " &
        quoteShell(listed) & " " & quoteShell(input) &
        " forge \"$REPRO_MONITOR_FRAGMENT_DIR/" & ListedImagesFileName &
        "\" " & quoteShell(remarked) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script], @[listed])
      check run.exitCode == 0
      if run.exemptionsOf(listed) > 0:
        check run.losses("launcher did not list") >= 1
        check run.completeness == mcIncomplete
      else:
        # On btrfs the shim itself refuses the entry (another path).
        check run.readRecorded

    test "a list the launcher did not issue is a loss":
      # The program replaces the launcher's list with one naming its own
      # library; the exemption its child then reports is on no copy the
      # launcher holds.
      let script = work / "forge.sh"
      writeFile(script, "#!" & controlShell() & "\nexec " & quoteShell(loader) & " " &
        quoteShell(listed) & " " & quoteShell(input) &
        " forge \"$REPRO_MONITOR_FRAGMENT_DIR/" & ListedImagesFileName &
        "\" " & quoteShell(listText(listed)) & "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script])
      check run.losses("launcher did not list") >= 1
      check run.completeness == mcIncomplete

  # SHARED-DEVICE FILE SYSTEMS. On btrfs every subvolume shows the file
  # system's one device in /proc/self/maps and numbers its inodes on its own,
  # so a file in another subvolume can carry a listed file's maps device and
  # inode. There a listed entry also needs this process in the launcher's
  # mount namespace, the mapping to display exactly the listed path, and the
  # file opened with no symlink followed. btrfs cannot be mounted without
  # privilege, even in a user namespace, so this suite uses a btrfs the user
  # can write (`IO_MON_TEST_BTRFS_DIR`, else the first writable btrfs mount)
  # and creates its subvolumes there (unprivileged); with none it skips, and
  # `IO_MON_REQUIRE_BTRFS=1` makes that a failure.
  proc writableBtrfs(): string =
    let given = getEnv("IO_MON_TEST_BTRFS_DIR")
    if given.len > 0:
      return given
    for line in lines("/proc/self/mounts"):
      let fields = line.splitWhitespace()
      if fields.len >= 3 and fields[2] == "btrfs" and
          access(cstring(fields[1]), W_OK) == 0:
        return fields[1]
    ""

  writeFile(work / "mksubvol.c", """
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
struct vol_args { long long fd; char name[4088]; };
#define SUBVOL_CREATE _IOW(0x94, 14, struct vol_args)
int main(int argc, char **argv) {
  int dir = open(argv[1], O_RDONLY | O_DIRECTORY);
  if (dir < 0) return 2;
  struct vol_args args;
  memset(&args, 0, sizeof args);
  strncpy(args.name, argv[2], sizeof args.name - 1);
  return ioctl(dir, SUBVOL_CREATE, &args) == 0 ? 0 : 3;
}
""")
  let mksubvol = work / "mksubvol"
  compile("-O1", work / "mksubvol.c", "-o", mksubvol)

  suite "a listed image on a shared-device file system (btrfs)":
    let btrfs = writableBtrfs()
    var base, a, b = ""
    var why = ""
    if btrfs.len == 0:
      why = "no btrfs this user can write (set IO_MON_TEST_BTRFS_DIR)"
    else:
      base = btrfs / ("io-mon-sec747-" & $getpid())
      createDir(base)
      for name in ["a", "b"]:
        if execCmdEx(quoteShellCommand(@[mksubvol, base, name])).exitCode != 0:
          why = "cannot create a btrfs subvolume under " & base
      a = base / "a"
      b = base / "b"
    var lib, alias, impostor, swap = ""
    if why.len == 0:
      # Each subvolume's first file gets the same inode number.
      lib = a / "libraw.so"
      copyFile(listed, lib)
      alias = a / "alias.so"
      doAssert link(cstring(lib), cstring(alias)) == 0
      impostor = b / "libraw.so"
      copyFile(evil, impostor)
      swap = b / "libswap.so"
      copyFile(swapping, swap)

    template skipped(): bool =
      ## In a test body: true, with the test skipped (or failed when
      ## `IO_MON_REQUIRE_BTRFS=1`), when there is no btrfs fixture.
      var unavailable = why.len > 0
      if unavailable:
        if getEnv("IO_MON_REQUIRE_BTRFS") == "1":
          checkpoint(why)
          fail()
        else:
          skip()
      unavailable

    test "control: the subvolumes give two files one maps device and inode":
      if not skipped():
        let listedLine = listLineFor(lib).split(' ')
        let impostorLine = listLineFor(impostor).split(' ')
        checkpoint(listedLine.join(" "))
        checkpoint(impostorLine.join(" "))
        check listedLine[2] == impostorLine[2]       # inode
        check listedLine[6] == impostorLine[6]       # maps device
        check listedLine[0 .. 1] != impostorLine[0 .. 1]  # stat device

    test "a listed library through its listed path is exempt":
      if not skipped():
        let run = monitored(@[loader, lib, input], @[lib])
        check run.exitCode == 0
        check not run.readRecorded
        check run.exemptionsOf(lib) == 1
        check run.completeness == mcComplete

    test "the listed file through another name (a hard link) is patched":
      # The same file, so the maps and stat identities match; the mapping
      # displays a path other than the listed one.
      if not skipped():
        let run = monitored(@[loader, alias, input], @[lib])
        check run.exitCode == 0
        check run.readRecorded
        check run.exemptionsOf(lib) == 0

    test "the listed file through its listed path, in another mount namespace: patched":
      # Same file, same displayed path: only the namespace differs.
      if not skipped():
        let refusal = usernsRefusal(["--mount"])
        if refusal.len > 0:
          skipOrRequireUserns(refusal)
        else:
          let run = monitored(@["unshare", "--user", "--map-root-user",
            "--mount", loader, lib, input], @[lib])
          check run.exitCode == 0
          check run.followedElsewhere(run.readRecorded)
          check run.exemptionsOf(lib) == 0

    test "another subvolume's file with the listed maps identity, the listed file bind-mounted over it: patched":
      # Its constructor, in the program's own mount namespace, mounts the
      # listed file over its own path: the mapping carries the listed maps
      # device and inode, and its displayed path opens the listed file.
      if not skipped():
        let refusal = usernsRefusal(["--mount"])
        if refusal.len > 0:
          skipOrRequireUserns(refusal)
        else:
          let run = monitored(@["unshare", "--user", "--map-root-user",
            "--mount", "--propagation", "slave", loader, impostor, input],
            @[lib], @[(BindFromEnv, lib), (BindToEnv, impostor)])
          check run.exitCode == 0
          check run.followedElsewhere(run.readRecorded)
          check run.exemptionsOf(lib) == 0

    test "a library that replaces its own path with a symlink to the listed file: patched":
      # Same mount namespace. Replacing the path leaves the mapping
      # displaying a deleted one, which never matches. (The open following
      # no symlink closes only the window between reading the mapping and
      # opening its path, which no deterministic test reaches.)
      if not skipped():
        let run = monitored(@[loader, swap, input], @[lib],
                            @[(BindFromEnv, lib), (BindToEnv, swap)])
        check run.exitCode == 0
        check run.recordedOrGraded
        check run.exemptionsOf(lib) == 0

    if base.len > 0:
      try:
        removeDir(base)
      except OSError as e:
        echo "note: could not remove ", base, ": ", e.msg
else:
  echo "skipped: the inline-syscall fixtures here are x86-64"
