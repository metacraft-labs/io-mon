## A library that only looks like the macOS shim is recorded like any other.
##
## WHY. The shim leaves its own image out of the inputs, and waits for a
## later copy of itself to start before starting its own recording (nested
## captures load two shim images). It used to recognise those images by two
## names the shim exports; any library that defined the same two names was
## taken for a shim.
##
## THE FIX GRADED HERE. An image is taken for an io-mon shim only when the
## route placed it: its path is the launcher's `REPRO_MONITOR_SHIM_LIB`, or
## is listed in `REPRO_MONITOR_SHIM_CHAIN`, which the parent's exec and spawn
## hooks write for the shims they insert (`repro_macos_path_is_route_shim`).
## A program linked against a library that defines both names, with a "not
## constructed yet" answer, must still be recorded: its read of a marker
## file, and the library itself as a library-load input.
##
## The list names each shim by its canonical path and file identity (device
## and inode), resolved when the parent's hook wrote it, and the child
## compares the file it actually mapped. The swap case inserts a symbolic
## link to the real shim into the program's own DYLD_INSERT_LIBRARIES,
## spawns the child suspended (after the hook has written its environment),
## points the link at a lookalike library, and resumes the child: the
## lookalike must not be taken for a shim (if it is loaded at all, it is a
## library-load input). The control points the link at the lookalike from
## the start: it is loaded, and it is an input. Two different
## builds of the shim still recognise each other
## (`tests/macos/test_io_mon_macos_nested_capture.nim`).
##
## Written on a Linux host and type-checked there; it runs on a macOS host.
##
## macOS-only; a no-op pass elsewhere. Mocks: none.

import std/[os, osproc, sequtils, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

when defined(macosx):
  import io_mon
  from build_test_shim import buildPrivateMacosShim

  const lookalikeSource = """
/* The two names the shim exports, with a shim that never finishes starting. */
int repro_macos_shim_is_constructed(void) { return 0; }
void repro_monitor_shim_flush(void) {}
int lookalike_value(void) { return 7; }
"""

  const flagLookalikeSource = """
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
/* The shim's two names, and a constructor that leaves a flag file, so the
 * test knows the library was loaded. */
int repro_macos_shim_is_constructed(void) { return 0; }
void repro_monitor_shim_flush(void) {}
__attribute__((constructor)) static void lookalike_loaded(void) {
  const char *flag = getenv("IOMON_LOOKALIKE_FLAG");
  if (flag != NULL) {
    int fd = open(flag, O_CREAT | O_WRONLY, 0644);
    if (fd >= 0) close(fd);
  }
}
"""

  const swapperSource = """
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* swapper MODE LINK LOOKALIKE MARKER: point LINK at the real shim (swap) or
 * at LOOKALIKE (direct), add LINK to DYLD_INSERT_LIBRARIES, spawn this
 * program as "child" suspended, (swap) point LINK at LOOKALIKE, resume the
 * child and wait. The child reads MARKER. */
int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "child") == 0) {
    char buf[16];
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0 || read(fd, buf, sizeof buf) <= 0) return 5;
    close(fd);
    return 0;
  }
  if (argc != 5) return 2;
  const char *shim = getenv("REPRO_MONITOR_SHIM_LIB");
  if (shim == NULL) return 3;
  int swap = strcmp(argv[1], "swap") == 0;
  unlink(argv[2]);
  if (symlink(swap ? shim : argv[3], argv[2]) != 0) return 3;
  const char *dyld = getenv("DYLD_INSERT_LIBRARIES");
  char value[8192];
  snprintf(value, sizeof value, "%s%s%s", dyld ? dyld : "", dyld ? ":" : "",
           argv[2]);
  if (setenv("DYLD_INSERT_LIBRARIES", value, 1) != 0) return 3;
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED);
  char *child[] = {argv[0], "child", argv[4], NULL};
  pid_t pid;
  if (posix_spawn(&pid, argv[0], NULL, &attr, child, environ) != 0) return 4;
  if (swap) {
    unlink(argv[2]);
    if (symlink(argv[3], argv[2]) != 0) return 3;
  }
  kill(pid, SIGCONT);
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 4;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 6;
}
"""

  const programSource = """
#include <fcntl.h>
#include <unistd.h>

int lookalike_value(void);

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  char buf[16];
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0 || read(fd, buf, sizeof buf) <= 0) return 5;
  close(fd);
  return lookalike_value() == 7 ? 0 : 6;
}
"""

  suite "io-mon macOS: a library that looks like the shim is an input":
    let work = createTempDir("io-mon-macos-lookalike-", "")
    let shim = buildPrivateMacosShim(repoRoot)
    let cc = getEnv("CC", "cc")
    let lib = work / "liblookalike.dylib"
    let prog = work / "prog"
    writeFile(work / "lookalike.c", lookalikeSource)
    writeFile(work / "prog.c", programSource)
    var built = execCmdEx(cc & " -arch arm64 -dynamiclib -install_name " &
      quoteShell(lib) & " " & quoteShell(work / "lookalike.c") & " -o " &
      quoteShell(lib))
    doAssert built.exitCode == 0, built.output
    built = execCmdEx(cc & " -arch arm64 -O1 " & quoteShell(work / "prog.c") &
      " " & quoteShell(lib) & " -o " & quoteShell(prog))
    doAssert built.exitCode == 0, built.output
    let marker = work / "marker.txt"
    writeFile(marker, "marker\n")

    test "the program is recorded and the library is an input":
      var req: FsSnoopRequest
      req.command = @[prog, marker]
      req.depFilePath = work / "lookalike.iomon"
      req.streamMode = fsoNone
      for key, v in envPairs():
        if not key.startsWith("REPRO_MONITOR_") and
            not key.startsWith("DYLD_"):
          req.env.add (key, v)
      req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
      let r = runMonitored(req)
      checkpoint("exit=" & $r.exitCode & " completeness=" & $r.completeness)
      for rec in r.depFile.records:
        checkpoint("  " & $rec.kind & " " & rec.path)
      check r.exitCode == 0
      # Compared by name: /var is a link to /private/var on macOS.
      check r.depFile.records.anyIt(it.kind == mrFileOpen and
        it.path.endsWith("/marker.txt"))
      check r.depFile.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/liblookalike.dylib"))

    let flagLib = work / "libflaglookalike.dylib"
    let swapper = work / "swapper"
    writeFile(work / "flaglookalike.c", flagLookalikeSource)
    writeFile(work / "swapper.c", swapperSource)
    built = execCmdEx(cc & " -arch arm64 -dynamiclib -install_name " &
      quoteShell(flagLib) & " " & quoteShell(work / "flaglookalike.c") &
      " -o " & quoteShell(flagLib))
    doAssert built.exitCode == 0, built.output
    built = execCmdEx(cc & " -arch arm64 -O1 " & quoteShell(work / "swapper.c") &
      " -o " & quoteShell(swapper))
    doAssert built.exitCode == 0, built.output

    for mode in ["direct", "swap"]:
      test "a lookalike behind the program's own inserted link (" & mode &
          ") is never taken for a shim":
        let link = work / ("link-" & mode & ".dylib")
        let flag = work / ("loaded-" & mode)
        var req: FsSnoopRequest
        req.command = @[swapper, mode, link, flagLib, marker]
        req.depFilePath = work / ("swap-" & mode & ".iomon")
        req.streamMode = fsoNone
        for key, v in envPairs():
          if not key.startsWith("REPRO_MONITOR_") and
              not key.startsWith("DYLD_"):
            req.env.add (key, v)
        req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
        req.env.add ("IOMON_LOOKALIKE_FLAG", flag)
        let r = runMonitored(req)
        checkpoint(mode & ": exit=" & $r.exitCode & " completeness=" &
          $r.completeness & " loaded=" & $fileExists(flag))
        for rec in r.depFile.records:
          checkpoint("  " & $rec.kind & " " & rec.path)
        check r.exitCode == 0
        check r.depFile.records.anyIt(it.kind == mrFileOpen and
          it.path.endsWith("/marker.txt"))
        let asInput = r.depFile.records.anyIt(it.kind == mrLibraryLoad and
          (it.path.endsWith("/libflaglookalike.dylib") or
           it.path.endsWith("/link-" & mode & ".dylib")))
        if mode == "direct":
          # Control: the program's own inserted library is loaded, and is
          # an input.
          check fileExists(flag)
          check asInput
        elif fileExists(flag):
          check asInput

    removeDir(work)
else:
  suite "io-mon macOS: a library that looks like the shim is an input":
    test "macOS only":
      skip()
