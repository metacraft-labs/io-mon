## A child environment cannot narrow what the macOS shim records.
##
## WHY. The shim reads its capture settings (`REPRO_MONITOR_INTEREST`,
## `REPRO_MONITOR_EVIDENCE` and the other route variables) from its
## environment at init, and a monitored program writes its children's
## environment. A child run with `REPRO_MONITOR_INTEREST=proc` recorded no
## file reads, and the capture stayed `mcComplete`.
##
## THE FIX GRADED HERE. The shim keeps this route's settings as its
## environment held them at init (`repro_macos_snapshot_route_seeds`). A
## child environment that names the same route (its fragment directory and
## session) but changes a setting is given the route's values back by the
## exec and spawn hooks (`repro_macos_env_with_preload`), and the attempt is
## an event loss. A program sets the variable to a narrower value and execs a
## child that reads a marker and probes a missing path: both must be
## recorded, with a loss naming the change. The Linux shim does the same
## (`tests/linux/test_io_mon_program_cannot_disable_recording.nim`).
##
## Written on a Linux host and type-checked there; it runs on a macOS host.
##
## macOS-only; a no-op pass elsewhere. Mocks: none.

import std/[os, osproc, sequtils, strtabs, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

when defined(macosx):
  import io_mon
  from build_test_shim import buildPrivateMacosShim

  const narrowSource = """
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* narrow VARIABLE VALUE MARKER MISSING: set VARIABLE=VALUE and exec this
 * program as "child", which reads MARKER and stats MISSING. */
int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "child") == 0) {
    char buf[16];
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0 || read(fd, buf, sizeof buf) <= 0) return 5;
    close(fd);
    struct stat st;
    (void)stat(argv[3], &st);
    return 0;
  }
  if (argc != 5) return 2;
  if (setenv(argv[1], argv[2], 1) != 0) return 3;
  char *child[] = {argv[0], "child", argv[3], argv[4], NULL};
  execv(argv[0], child);
  return 4;
}
"""

  suite "io-mon macOS: a child environment cannot narrow the capture":
    let work = createTempDir("io-mon-macos-narrow-", "")
    let shim = buildPrivateMacosShim(repoRoot)
    let narrow = work / "narrow"
    writeFile(narrow & ".c", narrowSource)
    let built = execCmdEx(getEnv("CC", "cc") & " -arch arm64 -O1 " &
      quoteShell(narrow & ".c") & " -o " & quoteShell(narrow))
    doAssert built.exitCode == 0, built.output
    let marker = work / "marker.txt"
    writeFile(marker, "marker\n")
    let missing = work / "missing-input"

    for (variable, value) in [("REPRO_MONITOR_INTEREST", "proc"),
                              ("REPRO_MONITOR_EVIDENCE", "reads-only")]:
      test "a child environment cannot narrow " & variable:
        let prior = getEnv("REPRO_MONITOR_SHIM_LIB")
        putEnv("REPRO_MONITOR_SHIM_LIB", shim)
        var req: FsSnoopRequest
        req.command = @[narrow, variable, value, marker, missing]
        req.depFilePath = work / ("narrow-" & value & ".iomon")
        req.streamMode = fsoNone
        for key, v in envPairs():
          if not key.startsWith("REPRO_MONITOR_") and
              not key.startsWith("DYLD_"):
            req.env.add (key, v)
        req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
        let r = runMonitored(req)
        if prior.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", prior)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
        checkpoint(variable & ": exit=" & $r.exitCode & " completeness=" &
          $r.completeness)
        for rec in r.depFile.records:
          if rec.kind == mrEventLoss: checkpoint("  loss: " & rec.detail)
        check r.exitCode == 0
        # Compared by name: /var is a link to /private/var on macOS.
        check r.depFile.records.anyIt(it.kind == mrFileOpen and
          it.path.endsWith("/marker.txt"))
        check r.depFile.records.anyIt(it.path.endsWith("/missing-input")) or
          r.completeness == mcIncomplete
        check r.depFile.records.anyIt(it.kind == mrEventLoss and
          "changed a capture setting of this route" in it.detail)

    removeDir(work)
else:
  suite "io-mon macOS: a child environment cannot narrow the capture":
    test "macOS only":
      skip()
