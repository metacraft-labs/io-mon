## Linux: the capture settings are the launcher's (SEC-742).
##
## The launcher writes the run's settings to a file in the run's fragment
## directory and names it to the tree (io_mon/monitor_settings.nim). Every
## process reports the digest of the settings it used in its process-start
## record, and the merge grades a process that used any other settings, or
## none, as event loss. The shim reads the file's location from the
## environment the image was started with, so a library initialiser that
## changes the process's environment before the shim reads it does not change
## the settings.
##
## NO MOCKS: real `gcc`-built programs and libraries, real shell commands as
## the monitored tree, the real shim, `runMonitored`.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, monitor_settings, types, writer]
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

# `reader <file>`: read the file and print what it read.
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
let reader = work / "reader"
compile("-O1", work / "reader.c", "-o", reader)

# A start-up library whose initialiser narrows the capture in the process's
# environment before the shim has read anything, and names a settings file
# of its own.
writeFile(work / "narrow.c", """
#include <stdlib.h>
__attribute__((constructor)) static void narrow(void) {
  setenv("REPRO_MONITOR_INTEREST", "proc", 1);
  setenv("REPRO_MONITOR_SETTINGS", "/nonexistent/monitor-settings", 1);
}
void narrowed(void) {}
""")
createDir(work / "narrowdir")
compile("-shared", "-fPIC", "-O1", work / "narrow.c", "-o",
  work / "narrowdir" / "libnarrow.so")
writeFile(work / "narrowed_reader.c", """
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
void narrowed(void);
int main(int argc, char **argv) {
  narrowed();
  char b[64] = {0};
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0 || read(fd, b, sizeof b - 1) <= 0) return 3;
  printf("read=%s", b);
  return 0;
}
""")
let narrowedReader = work / "narrowed-reader"
compile("-O1", work / "narrowed_reader.c", "-o", narrowedReader,
  "-L" & work / "narrowdir", "-lnarrow", "-Wl,-rpath," & work / "narrowdir")

# `rawexec <forge|drop|swap> <syscall|inline> <program> <args...>`: replace
# the image with `<program> <args...>` through a raw execve (libc's syscall(2), or a
# `syscall` instruction of its own on x86-64), passing an environment it
# changed: `forge` drops the settings variable and narrows the capture in
# the per-setting variables, keeping the shim preloaded; `drop` removes
# LD_PRELOAD; `swap` preloads `$IO_MON_TEST_SWAP_PRELOAD` instead.
writeFile(work / "rawexec.c", """
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
extern char **environ;
static char *env[1024];
int main(int argc, char **argv) {
  int forge = strcmp(argv[1], "forge") == 0;
  int swap = strcmp(argv[1], "swap") == 0;
  static char swapped[4096];
  int k = 0;
  for (char **e = environ; *e != NULL && k < 1000; ++e) {
    if (!forge && strncmp(*e, "LD_PRELOAD=", 11) == 0) continue;
    if (forge && (strncmp(*e, "REPRO_MONITOR_SETTINGS=", 23) == 0 ||
                  strncmp(*e, "REPRO_MONITOR_INTEREST=", 23) == 0)) continue;
    env[k++] = *e;
  }
  if (forge) env[k++] = "REPRO_MONITOR_INTEREST=proc";
  if (swap) {
    snprintf(swapped, sizeof swapped, "LD_PRELOAD=%s",
             getenv("IO_MON_TEST_SWAP_PRELOAD"));
    env[k++] = swapped;
  }
  env[k] = NULL;
  char **args = argv + 3;  /* <program> and its arguments */
  if (strcmp(argv[2], "inline") == 0) {
#if defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"((long)SYS_execve), "D"(argv[3]), "S"(args),
                       "d"(env), "r"(r10)
                     : "rcx", "r11", "memory");
#endif
    return 9;
  }
  syscall(SYS_execve, argv[3], args, env);
  return 9;
}
""")
let rawexec = work / "rawexec"
compile("-O1", work / "rawexec.c", "-o", rawexec)

let input = work / "settings-input.txt"
writeFile(input, "an input\n")

let shim = buildPrivateLinuxShim(captureRepoRoot)
putEnv("REPRO_MONITOR_SHIM_LIB", shim)

type Run = object
  exitCode: int
  completeness: MonitorCompleteness
  records: seq[MonitorRecord]

var runs = 0
proc monitored(command: seq[string]): Run =
  inc runs
  var request: FsSnoopRequest
  request.command = command
  request.depFilePath = work / ("run-" & $runs & ".iomon")
  request.streamMode = fsoNone
  let observed = runMonitored(request)
  result = Run(exitCode: observed.exitCode,
               completeness: observed.completeness,
               records: observed.records)
  checkpoint("monitored " & $command & ": exit=" & $result.exitCode &
    " completeness=" & $result.completeness)
  for record in result.records:
    if record.kind in {mrEventLoss, mrProcessStart}:
      checkpoint("  " & $record.kind & ": " & record.detail)

proc script(name, body: string): string =
  ## A shell script run as the monitored root: it acts as the program would.
  result = work / name
  writeFile(result, "#!" & sh & "\nset -e\n" & body & "\n")
  setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})

proc readRecorded(run: Run): bool =
  run.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and it.path == input)

proc foreignSettings(run: Run): int =
  run.records.countIt(it.kind == mrEventLoss and
    "capture settings the launcher did not issue" in it.detail)

proc settingsTokens(run: Run): seq[string] =
  for r in run.records:
    if r.kind == mrProcessStart and r.osPid != 0:
      result.add detailToken(r.detail, SettingsToken)

# Rewrite the `interest` line of a settings file and its digest, as a program
# can: the result is a well-formed settings file the launcher did not write.
const reDigest = """
grep -v '^digest ' "$1" | sed 's/^interest .*/interest proc/' > "$2"
d=$(sha256sum "$2" | cut -c1-64)
echo "digest $d" >> "$2"
"""

suite "the capture settings are the launcher's":
  test "control: every process reports the launcher's settings":
    let run = monitored(@[reader, input])
    check run.exitCode == 0
    check run.readRecorded
    let tokens = run.settingsTokens
    check tokens.len >= 1
    check tokens.allIt(it.len == 64)
    check run.foreignSettings == 0
    check run.completeness == mcComplete

  test "a child started without the settings variable is a loss":
    let root = script("drop.sh", "exec env -u " & MonitorSettingsEnv & " " &
      quoteShell(reader) & " " & quoteShell(input))
    let run = monitored(@[root])
    check run.exitCode == 0
    check SettingsNone in run.settingsTokens
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "a child pointed at a settings file the program wrote is a loss":
    let forged = work / "forged-settings"
    let root = script("forge.sh", "rm -f " & quoteShell(forged) & "\n" &
      "set -- \"$" & MonitorSettingsEnv & "\" " & quoteShell(forged) & "\n" &
      reDigest & "chmod 0400 " & quoteShell(forged) & "\n" &
      "exec env " & MonitorSettingsEnv & "=" & quoteShell(forged) & " " &
      quoteShell(reader) & " " & quoteShell(input))
    let run = monitored(@[root])
    check run.exitCode == 0
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  test "the settings file rewritten after the launch is a loss":
    let root = script("rewrite.sh",
      "f=\"$" & MonitorSettingsEnv & "\"\n" &
      "set -- \"$f\" \"$f.new\"\n" & reDigest &
      "chmod 0400 \"$f.new\"\nmv -f \"$f.new\" \"$f\"\n" &
      "exec " & quoteShell(reader) & " " & quoteShell(input))
    let run = monitored(@[root])
    check run.exitCode == 0
    check run.foreignSettings >= 1
    check run.completeness == mcIncomplete

  for route in ["syscall", "inline"]:
    when not defined(amd64):
      if route == "inline": continue
    test "a raw execve (" & route & ") with forged settings variables is a loss":
      # The shim stays preloaded; the new image runs on settings the
      # launcher did not issue and reports none.
      let run = monitored(@[rawexec, "forge", route, reader, input])
      check run.exitCode == 0
      check SettingsNone in run.settingsTokens
      check run.foreignSettings >= 1
      check run.completeness == mcIncomplete

    test "a raw execve (" & route & ") without the shim preloaded is a loss":
      # The new image records nothing and its process already started, so
      # the loss is the exec's own, reported before it.
      let run = monitored(@[rawexec, "drop", route, reader, input])
      check run.exitCode == 0
      check run.records.anyIt(it.kind == mrEventLoss and
        "does not preload the monitor shim" in it.detail)
      check run.completeness == mcIncomplete

  test "a child preloading another file than the launcher's shim is a loss":
    # The same build of the shim under another file, as the child's only
    # preload. An exec through libc puts the launcher's shim back in front,
    # so the program swaps the preload through a raw execve: the exec reports
    # that the new image does not preload the launcher's shim, and the copy,
    # whose own file the settings do not name, reports them invalid.
    let copy = work / "copy" / "librepro_monitor_shim.so"
    createDir(work / "copy")
    copyFile(shim, copy)
    setFilePermissions(copy, getFilePermissions(shim))
    let root = script("other-shim.sh", "IO_MON_TEST_SWAP_PRELOAD=" &
      quoteShell(copy) & " exec " & quoteShell(rawexec) & " swap syscall " &
      quoteShell(reader) & " " & quoteShell(input))
    let run = monitored(@[root])
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrEventLoss and
      "does not preload the monitor shim" in it.detail)
    check SettingsInvalid in run.settingsTokens
    check run.records.anyIt(it.kind == mrEventLoss and
      "names another shim file" in it.detail)
    check run.completeness == mcIncomplete

  test "reads kept before arming are dropped when the settings do not verify":
    # python's allocator reads through syscall(2) before the shim arms
    # (linux_preload.nim, "READS BEFORE ARMING"). Under a shim the settings
    # do not name, the settings loss stands for the whole process: nothing
    # it kept is recorded as if it were the launcher's.
    let python = findExe("python3")
    require python.len > 0
    let copy = work / "copy2" / "librepro_monitor_shim.so"
    createDir(work / "copy2")
    copyFile(shim, copy)
    setFilePermissions(copy, getFilePermissions(shim))
    let root = script("other-shim-python.sh", "IO_MON_TEST_SWAP_PRELOAD=" &
      quoteShell(copy) & " exec " & quoteShell(rawexec) & " swap syscall " &
      quoteShell(python) & " -c pass")
    let run = monitored(@[root])
    check run.exitCode == 0
    check SettingsInvalid in run.settingsTokens
    check not run.records.anyIt(PrearmDetailToken & "=1" in it.detail)
    check run.completeness == mcIncomplete

  test "an initialiser that rewrites the environment first changes nothing":
    let run = monitored(@[narrowedReader, input])
    check run.exitCode == 0
    # The launcher's interest (everything), not the initialiser's.
    check run.readRecorded
    check run.foreignSettings == 0
    check run.settingsTokens.allIt(it.len == 64)
    check run.completeness == mcComplete
