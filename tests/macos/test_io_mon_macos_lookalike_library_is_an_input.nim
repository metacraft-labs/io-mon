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
## file, and the library itself as a library-load input. Two different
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

    removeDir(work)
else:
  suite "io-mon macOS: a library that looks like the shim is an input":
    test "macOS only":
      skip()
