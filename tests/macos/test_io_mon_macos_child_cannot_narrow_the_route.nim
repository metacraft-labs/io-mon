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
## recorded, with a loss naming the change. The same holds for a child
## environment that names no route (a clean or empty one), repeats a setting
## (more often than there are settings), sets one the launcher did not
## set, or is the program's own changed environment handed to a shell by
## system(3) or popen(3); the empty one changes nothing and is the control. The Linux shim
## does the same (`tests/linux/test_io_mon_program_cannot_disable_recording.nim`).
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

  const envSource = """
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

/* env MODE MARKER MISSING: exec this program as "child" (which reads MARKER
 * and stats MISSING) with an environment shaped by MODE: clean (only
 * REPRO_MONITOR_INTEREST=proc), empty, repeat (this environment plus
 * REPRO_MONITOR_INTEREST=proc twelve times), unset (this environment plus
 * REPRO_MONITOR_DEP_SHM, which the launcher did not set), system or popen
 * (setenv REPRO_MONITOR_INTEREST=proc, then start the child through
 * system(3) or popen(3), whose shell libc starts with environ). */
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
  if (argc != 4) return 2;
  char *child[] = {argv[0], "child", argv[2], argv[3], NULL};
  static char interest[] = "REPRO_MONITOR_INTEREST=proc";
  static char depShm[] = "REPRO_MONITOR_DEP_SHM=/nonexistent/io-mon-set";
  if (strcmp(argv[1], "system") == 0 || strcmp(argv[1], "popen") == 0) {
    char command[4096];
    snprintf(command, sizeof command, "'%s' child '%s' '%s'", argv[0],
             argv[2], argv[3]);
    if (setenv("REPRO_MONITOR_INTEREST", "proc", 1) != 0) return 3;
    if (argv[1][0] == 's') return system(command) == 0 ? 0 : 6;
    FILE *f = popen(command, "r");
    if (f == NULL) return 6;
    return pclose(f) == 0 ? 0 : 6;
  }
  if (strcmp(argv[1], "clean") == 0) {
    char *env[] = {interest, NULL};
    execve(argv[0], child, env);
  } else if (strcmp(argv[1], "empty") == 0) {
    char *env[] = {NULL};
    execve(argv[0], child, env);
  } else {
    size_t n = 0;
    while (environ[n] != NULL) ++n;
    char **env = calloc(n + 13, sizeof(char *));
    if (env == NULL) return 3;
    for (size_t i = 0; i < n; ++i) env[i] = environ[i];
    if (strcmp(argv[1], "repeat") == 0) {
      for (size_t i = 0; i < 12; ++i) env[n + i] = interest;
    } else if (strcmp(argv[1], "unset") == 0) {
      env[n] = depShm;
    } else {
      return 2;
    }
    execve(argv[0], child, env);
  }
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

    # The same rule on the other child paths: an environment that names no
    # route (a clean or empty one), a repeated setting, and a setting the
    # launcher did not set.
    let envProbe = work / "envprobe"
    writeFile(envProbe & ".c", envSource)
    let envBuilt = execCmdEx(getEnv("CC", "cc") & " -arch arm64 -O1 " &
      quoteShell(envProbe & ".c") & " -o " & quoteShell(envProbe))
    doAssert envBuilt.exitCode == 0, envBuilt.output
    for mode in ["clean", "empty", "repeat", "unset", "system", "popen"]:
      test "a child started with a " & mode & " environment keeps the route's settings":
        var req: FsSnoopRequest
        req.command = @[envProbe, mode, marker, missing]
        req.depFilePath = work / ("env-" & mode & ".iomon")
        req.streamMode = fsoNone
        for key, v in envPairs():
          if not key.startsWith("REPRO_MONITOR_") and
              not key.startsWith("DYLD_"):
            req.env.add (key, v)
        req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
        if mode == "unset":
          # No dependency set: the launcher leaves REPRO_MONITOR_DEP_SHM unset.
          req.env.add ("REPRO_MONITOR_DEP_SHM_DISABLE", "1")
        let r = runMonitored(req)
        checkpoint(mode & ": exit=" & $r.exitCode & " completeness=" &
          $r.completeness)
        for rec in r.depFile.records:
          if rec.kind == mrEventLoss: checkpoint("  loss: " & rec.detail)
        check r.exitCode == 0
        check r.depFile.records.anyIt(it.kind == mrFileOpen and
          it.path.endsWith("/marker.txt"))
        check r.depFile.records.anyIt(it.path.endsWith("/missing-input")) or
          r.completeness == mcIncomplete
        if mode != "empty":
          check r.depFile.records.anyIt(it.kind == mrEventLoss and
            "changed a capture setting of this route" in it.detail)

    removeDir(work)
else:
  suite "io-mon macOS: a child environment cannot narrow the capture":
    test "macOS only":
      skip()
