## Linux: a nested capture's settings are accepted only in the tree its
## verified launcher announced them for (SEC-742).
##
## Every process reports the digest of the capture settings it used, and the
## merge grades a process that used settings the launcher did not issue as
## event loss (io_mon/monitor_settings.nim). A launcher that itself runs inside
## the run (a build that runs a build) gives its own tree its own settings. The
## enclosing run accepts them only when the process that spawned the tree:
##   * runs a launcher executable the enclosing settings name, by content (its
##     size and the sha256 of its bytes), with no preload but the shim
##     (`launcher=verified`);
##   * announced the settings through its shim before spawning the tree (the
##     shim stamps the digest on the spawn records it makes afterwards);
## and only in the tree it spawned after the announcement.
##
## NO MOCKS: the real io-mon CLI as a nested launcher, real `gcc`-built
## programs, real shell scripts, the real shim, `runMonitored`.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, monitor_settings, reader, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim]

let work = captureFixtureDirectory()
let compiler = findExe("gcc")
doAssert compiler.len > 0, "declared GCC is required"
let sh = findExe("sh")
doAssert sh.len > 0

proc compile(args: varargs[string]) =
  let built = execCmdEx(quoteShell(compiler) & " " &
    args.mapIt(quoteShell(it)).join(" "))
  doAssert built.exitCode == 0, built.output

writeFile(work / "reader.c", """
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char b[64] = {0};
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0 || read(fd, b, sizeof b - 1) <= 0) return 3;
  printf("read=%s", b);
  return 0;
}
""")
let readerExe = work / "reader"
compile("-O1", work / "reader.c", "-o", readerExe)

# `launcher <after|before|none> <digest> <settings file> <reader> <file>`:
# announce `digest` through the shim it runs under (`after`: then spawn the
# child; `before`: spawn the child first; `none`: do not announce), the child
# running `<reader> <file>` on the settings file named. Prints the
# announcement's answer.
writeFile(work / "launcher.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static int announce(const char *digest) {
  int (*fn)(const char *) =
      (int (*)(const char *))dlsym(RTLD_DEFAULT, """" & NestedAnnounceSymbol &
        """");
  return fn == NULL ? -1 : fn(digest);
}
static int run_child(const char *settings, char *readerExe, char *file) {
  pid_t child = fork();
  if (child == 0) {
    setenv("""" & MonitorSettingsEnv & """", settings, 1);
    execl(readerExe, readerExe, file, (char *)NULL);
    _exit(127);
  }
  int status = 0;
  waitpid(child, &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
int main(int argc, char **argv) {
  /* twice <d1> <settings1> <d2> <settings for the second child> <readerExe>
   * <file>: announce d1, run a child on settings1; announce d2, run a child
   * on the last settings file. */
  if (strcmp(argv[1], "twice") == 0) {
    int a1 = announce(argv[2]);
    int r1 = run_child(argv[3], argv[6], argv[7]);
    int a2 = announce(argv[4]);
    int r2 = run_child(argv[5], argv[6], argv[7]);
    printf("announce=%d,%d\n", a1, a2);
    return r1 | r2;
  }
  int rc = -2;
  if (strcmp(argv[1], "after") == 0) rc = announce(argv[2]);
  pid_t child = fork();
  if (child == 0) {
    if (strcmp(argv[1], "before") == 0) usleep(300000);
    setenv("""" & MonitorSettingsEnv & """", argv[3], 1);
    execl(argv[4], argv[4], argv[5], (char *)NULL);
    _exit(127);
  }
  if (strcmp(argv[1], "before") == 0) rc = announce(argv[2]);
  int status = 0;
  waitpid(child, &status, 0);
  printf("announce=%d\n", rc);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
""")
let launcher = work / "launcher"
compile("-O1", "-Wl,--build-id", work / "launcher.c", "-o", launcher, "-ldl")
# The same launcher built without a GNU build-id: launchers are named by
# content, so the note plays no part.
let noBuildId = work / "launcher-no-build-id"
compile("-O1", "-Wl,--build-id=none", work / "launcher.c", "-o", noBuildId,
  "-ldl")
doAssert "Build ID" notin execCmdEx("readelf -n " & quoteShell(noBuildId)).output
let unlisted = work / "unlisted-launcher"
copyFile(launcher, unlisted)
setFilePermissions(unlisted, getFilePermissions(launcher))

let input = work / "nested-input.txt"
writeFile(input, "an input\n")

# The io-mon CLI, as a launcher that runs inside the run.
let cli = work / "io-mon"
block:
  let built = execCmdEx(quoteShellCommand(@[findExe("nim"), "c",
    "--hints:off", "--warnings:off", "--threads:on",
    "--nimcache:" & work / "nimcache", "--out:" & cli,
    captureRepoRoot / "cmd" / "io_mon_snoop.nim"]))
  doAssert built.exitCode == 0, built.output

let shim = buildPrivateLinuxShim(captureRepoRoot)
putEnv("REPRO_MONITOR_SHIM_LIB", shim)

type Run = object
  exitCode: int
  output: string
  completeness: MonitorCompleteness
  records: seq[MonitorRecord]

var runs = 0
proc monitored(command: seq[string]; launchers: seq[string] = @[]): Run =
  inc runs
  var request: FsSnoopRequest
  request.command = command
  request.nestedLaunchers = launchers
  request.depFilePath = work / ("run-" & $runs & ".iomon")
  request.streamMode = fsoNone
  let observed = runMonitored(request)
  let report = work / "report.out"
  result = Run(exitCode: observed.exitCode,
               output: (if fileExists(report): readFile(report) else: ""),
               completeness: observed.completeness,
               records: observed.records)
  checkpoint("monitored " & $command & ": exit=" & $result.exitCode &
    " completeness=" & $result.completeness & " output=" & result.output)
  for record in result.records:
    if record.kind in {mrEventLoss, mrProcessStart, mrProcessSpawn}:
      checkpoint("  " & $record.kind & " pid=" & $record.osPid & ": " &
        record.detail)

proc foreignSettings(run: Run): int =
  run.records.countIt(it.kind == mrEventLoss and
    "capture settings the launcher did not issue" in it.detail)

proc script(name, body: string): string =
  ## The launcher's own output goes to `report.out` (`Run.output`).
  removeFile(work / "report.out")
  result = work / name
  writeFile(result, "#!" & sh & "\nset -e\n" & body & "\n")
  setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})

# A well-formed settings file of another capture, derived from the one this
# run was given, and its digest in `$d`.
const otherSettings = """
other="$""" & MonitorSettingsEnv & """.other"
rm -f "$other"
grep -v '^digest ' "$""" & MonitorSettingsEnv & """" | sed 's/^interest .*/interest proc/' > "$other"
d=$(sha256sum "$other" | cut -c1-64)
echo "digest $d" >> "$other"
chmod 0400 "$other"
"""

# A second well-formed settings file of another capture, digest in `$d2`.
const secondSettings = """
second="$""" & MonitorSettingsEnv & """.second"
rm -f "$second"
grep -v '^digest ' "$""" & MonitorSettingsEnv & """" | sed 's/^interest .*/interest file-reads/' > "$second"
d2=$(sha256sum "$second" | cut -c1-64)
echo "digest $d2" >> "$second"
chmod 0400 "$second"
"""

when defined(amd64):
  # A library that exports the announce symbol (it is no shim) and reads a
  # file through a `syscall` instruction of its own, and a program that calls
  # it through the preload.
  writeFile(work / "planted.c", """
#include <fcntl.h>
#include <sys/syscall.h>
int """ & NestedAnnounceSymbol & """(const char *digest) { (void)digest; return 0; }
static long raw4(long nr, long a, long b, long c) {
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
}
int planted_read(const char *path) {
  char b[64];
  long fd = raw4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY);
  if (fd < 0) return 1;
  long n = raw4(SYS_read, fd, (long)b, sizeof b);
  raw4(SYS_close, fd, 0, 0);
  return n > 0 ? 0 : 2;
}
""")
  compile("-shared", "-fPIC", "-O1", work / "planted.c", "-o",
    work / "libplanted.so")
  writeFile(work / "planted_reader.c", """
#include <dlfcn.h>
int main(int argc, char **argv) {
  int (*read_it)(const char *) =
      (int (*)(const char *))dlsym(RTLD_DEFAULT, "planted_read");
  return read_it == 0 ? 9 : read_it(argv[1]);
}
""")
  compile("-O1", work / "planted_reader.c", "-o", work / "planted-reader",
    "-ldl")

suite "a nested capture's settings, accepted only where announced":
  test "the io-mon CLI as a nested launcher: complete":
    let run = monitored(@[cli, "run", "--", readerExe, input], @[cli])
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileRead and
      it.detail.startsWith("nested-monitor-host"))
    check run.foreignSettings == 0
    check run.completeness == mcComplete

  test "control: a listed launcher announcing, then spawning: accepted":
    let root = script("after.sh", otherSettings & "exec " &
      quoteShell(launcher) & " after \"$d\" \"$other\" " & quoteShell(readerExe) &
      " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=1" in run.output
    check run.foreignSettings == 0

  test "two announcements in turn: each tree accepted with its own settings":
    let root = script("twice.sh", otherSettings & secondSettings & "exec " &
      quoteShell(launcher) & " twice \"$d\" \"$other\" \"$d2\" \"$second\" " &
      quoteShell(readerExe) & " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=1,1" in run.output
    # Each announcement is an input of its own.
    check run.records.countIt(it.kind == mrFileRead and
      it.detail.startsWith("nested-monitor-host")) == 2
    check run.foreignSettings == 0

  test "a tree spawned after a later announcement cannot use the earlier one":
    let root = script("twice-stale.sh", otherSettings & secondSettings &
      "exec " & quoteShell(launcher) & " twice \"$d\" \"$other\" \"$d2\" " &
      "\"$other\" " & quoteShell(readerExe) & " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=1,1" in run.output
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "a listed launcher without a build-id: accepted by its content":
    let root = script("nobuildid.sh", otherSettings & "exec " &
      quoteShell(noBuildId) & " after \"$d\" \"$other\" " &
      quoteShell(readerExe) & " " & quoteShell(input) & " > " &
      quoteShell(work / "report.out"))
    let run = monitored(@[root], @[noBuildId])
    check run.exitCode == 0
    check "announce=1" in run.output
    check run.foreignSettings == 0

  test "a staged copy of a listed launcher, same bytes: accepted":
    # Launchers are named by content: a copy elsewhere (an engine's staged
    # image of itself) is the same launcher.
    let staged = work / "staged" / "launcher"
    createDir(work / "staged")
    copyFile(launcher, staged)
    setFilePermissions(staged, getFilePermissions(launcher))
    let root = script("staged.sh", otherSettings & "exec " &
      quoteShell(staged) & " after \"$d\" \"$other\" " &
      quoteShell(readerExe) & " " & quoteShell(input) & " > " &
      quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=1" in run.output
    check run.foreignSettings == 0
    check run.completeness == mcComplete

  test "a copy of a listed launcher with one byte changed: refused":
    # Same size, other bytes (one character of the toolchain's comment
    # string, so it still runs): not the launcher the settings name.
    var bytes = readFile(launcher)
    let at = bytes.find("GCC: (")
    require at >= 0
    bytes[at + 1] = 'X'
    let changed = work / "changed-launcher"
    writeFile(changed, bytes)
    setFilePermissions(changed, getFilePermissions(launcher))
    require getFileSize(changed) == getFileSize(launcher)
    let root = script("changed.sh", otherSettings & "exec " &
      quoteShell(changed) & " after \"$d\" \"$other\" " &
      quoteShell(readerExe) & " " & quoteShell(input) & " > " &
      quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=0" in run.output
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  when defined(amd64):
    test "a library exporting the announce symbol is not the enclosing shim":
      # Preloaded ahead of the shim into a nested io-mon launcher, it is what
      # the launcher's lookup of the announce symbol finds; it is not the shim
      # the enclosing settings name, so the nested capture does not exempt it,
      # and its raw read is trapped and recorded there.
      let inner = work / "inner-planted.iomon"
      let root = script("planted.sh", "LD_PRELOAD=\"" & work / "libplanted.so" &
        " $LD_PRELOAD\" exec " & quoteShell(cli) & " run --depfile " &
        quoteShell(inner) & " -- " & quoteShell(work / "planted-reader") & " " &
        quoteShell(input))
      let run = monitored(@[root], @[cli])
      check run.exitCode == 0
      let dep = readMonitorDepFile(inner)
      for r in dep.records:
        if r.kind == mrEventLoss: checkpoint("  inner loss: " & r.detail)
      check dep.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and
        it.path == input)

  test "no announcement: a loss":
    let root = script("none.sh", otherSettings & "exec " &
      quoteShell(launcher) & " none \"$d\" \"$other\" " & quoteShell(readerExe) &
      " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "an announcement by a process that is not the child's ancestor: a loss":
    # The launcher announces and exits; the script, which announced nothing,
    # starts the child on those settings.
    let root = script("sibling.sh", otherSettings &
      quoteShell(launcher) & " after \"$d\" \"$other\" " &
      quoteShell(readerExe) & " " & quoteShell(input) & " > /dev/null\n" &
      "exec env " & MonitorSettingsEnv & "=\"$other\" " & quoteShell(readerExe) &
      " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "a child spawned before the announcement: a loss":
    let root = script("before.sh", otherSettings & "exec " &
      quoteShell(launcher) & " before \"$d\" \"$other\" " &
      quoteShell(readerExe) & " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=1" in run.output
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "a launcher the settings do not name cannot announce: a loss":
    let root = script("unlisted.sh", otherSettings & "exec " &
      quoteShell(unlisted) & " after \"$d\" \"$other\" " & quoteShell(readerExe) &
      " " & quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=0" in run.output
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "a listed launcher with another preload cannot announce: a loss":
    writeFile(work / "other.c", "void other_preload(void) {}\n")
    compile("-shared", "-fPIC", work / "other.c", "-o", work / "libother.so")
    let root = script("preload.sh", otherSettings & "LD_PRELOAD=\"$LD_PRELOAD " &
      work / "libother.so" & "\" exec " & quoteShell(launcher) &
      " after \"$d\" \"$other\" " & quoteShell(readerExe) & " " &
      quoteShell(input) & " > " & quoteShell(work / "report.out"))
    let run = monitored(@[root], @[launcher])
    check run.exitCode == 0
    check "announce=0" in run.output
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete
