## Linux: the capture settings of a run are the launcher's, never the program's.
##
## What a monitored process captures, where its records go and which run they
## belong to are decided by the launcher that started the tree
## (docs/contributors/architecture.md, "Launcher settings"). A program inside
## the tree can start its children with any environment it likes, and a
## library initialiser can change the environment before the shim reads it.
## So a child whose `REPRO_MONITOR_*` variables the program changed must still
## have its reads recorded in the launcher's capture, or that capture must be
## graded incomplete. It is never graded complete without them.
##
## Every case runs a real child that reads one input file and checks exactly
## that: the read is recorded, or the run is `mcIncomplete`. The controls show
## that an unchanged child, and a child started through `env`, are complete
## WITH the read recorded, so a case cannot pass because the fixture is
## incomplete for some other reason.
##
## NO MOCKS: real `gcc`-built programs, `sh` as the monitored root, the real
## shim, `runMonitored`.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim]

let work = captureFixtureDirectory()
let compiler = findExe("gcc")
doAssert compiler.len > 0, "declared GCC is required"
let sh = findExe("sh")
doAssert sh.len > 0
# Not followed: the coreutils multicall binary it links to takes its role from argv[0].
let envTool = findExe("env", followSymlinks = false)
doAssert envTool.len > 0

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
# own environment before the shim has read anything.
writeFile(work / "narrow.c", """
#include <stdlib.h>
__attribute__((constructor)) static void narrow(void) {
  setenv("REPRO_MONITOR_INTEREST", "proc", 1);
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

# `rawexec <syscall|inline> <n> <NAME=VALUE>... <program> <args...>`: replace
# the image with `<program> <args...>` through a raw execve (libc's
# syscall(2), or a `syscall` instruction of its own on x86-64), with this
# process's environment in which each of the n NAMEs is set to its VALUE, or
# removed when VALUE is empty. LD_PRELOAD is kept, so the shim is loaded into
# the new image.
writeFile(work / "rawexec.c", """
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
extern char **environ;
static char *env[1024];
int main(int argc, char **argv) {
  int n = atoi(argv[2]);
  char **sets = argv + 3;
  int k = 0;
  for (char **e = environ; *e != NULL && k < 1000; ++e) {
    int replaced = 0;
    for (int i = 0; i < n; ++i) {
      size_t name = strchr(sets[i], '=') - sets[i] + 1;
      if (strncmp(*e, sets[i], name) == 0) replaced = 1;
    }
    if (!replaced) env[k++] = *e;
  }
  for (int i = 0; i < n; ++i)
    if (strchr(sets[i], '=')[1] != '\0') env[k++] = sets[i];
  env[k] = NULL;
  char **args = argv + 3 + n;
  if (strcmp(argv[1], "inline") == 0) {
#if defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "0"((long)SYS_execve), "D"(args[0]), "S"(args),
                       "d"(env), "r"(r10)
                     : "rcx", "r11", "memory");
#endif
    return 9;
  }
  syscall(SYS_execve, args[0], args, env);
  return 9;
}
""")
let rawexec = work / "rawexec"
compile("-O1", work / "rawexec.c", "-o", rawexec)

let input = work / "settings-input.txt"
writeFile(input, "an input\n")
# A directory and a file the PROGRAM made, as places to send its children.
let programDir = work / "program-made"
createDir(programDir)
let programFile = programDir / "dep-set"
writeFile(programFile, "")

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

template neverCompleteWithoutTheRead(run: Run) =
  ## The one property every case holds the capture to. A template, not a
  ## proc: unittest's `check` fails the enclosing test only inside its body.
  checkpoint("read recorded: " & $readRecorded(run))
  check readRecorded(run) or run.completeness == mcIncomplete

let q = quoteShell

suite "a program cannot change what its children capture":
  test "control: an unchanged child is complete with its read recorded":
    let run = monitored(@[script("plain.sh", q(reader) & " " & q(input))])
    check run.exitCode == 0
    check run.completeness == mcComplete
    check readRecorded(run)

  test "control: a child started through env is complete with its read recorded":
    let run = monitored(@[script("through-env.sh",
      q(envTool) & " AN_UNRELATED_VARIABLE=1 " & q(reader) & " " & q(input))])
    check run.exitCode == 0
    check run.completeness == mcComplete
    check readRecorded(run)

  test "a child started with a cleared environment is never complete without its read":
    let run = monitored(@[script("cleared.sh",
      q(envTool) & " -i " & q(reader) & " " & q(input))])
    check run.exitCode == 0
    neverCompleteWithoutTheRead(run)

  for (variable, value) in [
      ("REPRO_MONITOR_INTEREST", "proc"),
      ("REPRO_MONITOR_SESSION", "a-run-the-program-named"),
      ("REPRO_MONITOR_FRAGMENT_DIR", programDir),
      ("REPRO_MONITOR_DEP_SHM", programFile),
      ("REPRO_MONITOR_DEP_SHM_DISABLE", "1"),
      ("REPRO_MONITOR_EVIDENCE", "none")]:
    test "a child the program gives " & variable & "=" & value.extractFilename &
        " is never complete without its read":
      let run = monitored(@[script("set-" & variable.toLowerAscii & ".sh",
        variable & "=" & q(value) & " " & q(reader) & " " & q(input))])
      neverCompleteWithoutTheRead(run)

  test "a child the program starts with REPRO_MONITOR_DEP_SHM removed is never complete without its read":
    let run = monitored(@[script("unset-dep-shm.sh",
      q(envTool) & " -u REPRO_MONITOR_DEP_SHM " & q(reader) & " " & q(input))])
    neverCompleteWithoutTheRead(run)

  test "a library initialiser that narrows the environment first is never complete without the read":
    let run = monitored(@[script("narrowed.sh",
      q(narrowedReader) & " " & q(input))])
    check run.exitCode == 0
    neverCompleteWithoutTheRead(run)

  for route in ["syscall", "inline"]:
    when not defined(amd64):
      if route == "inline": continue
    test "a raw execve (" & route & ") that narrows the interest is never complete without the read":
      let run = monitored(@[script("raw-" & route & ".sh",
        q(rawexec) & " " & route & " 1 REPRO_MONITOR_INTEREST=proc " &
          q(reader) & " " & q(input))])
      neverCompleteWithoutTheRead(run)

suite "only the launcher's settings file counts":
  test "control: every process reports the same settings":
    let run = monitored(@[script("two-processes.sh",
      q(reader) & " " & q(input) & "\n" & q(reader) & " " & q(input))])
    check run.completeness == mcComplete
    var digests: seq[string]
    for r in run.records:
      if r.kind == mrProcessStart and r.detail.startsWith("linux-preload-hooks"):
        digests.add detailToken(r.detail, "settings")
    check digests.len >= 3
    check digests.deduplicate.len == 1
    check digests[0].len == 64

  test "a child the program points at a settings file of its own is never complete without its read":
    # The program writes a well-formed settings file of its own, the
    # launcher's with the interest narrowed.
    let run = monitored(@[script("own-settings.sh",
      "sed 's/^REPRO_MONITOR_INTEREST=.*/REPRO_MONITOR_INTEREST=proc/' " &
        "\"$REPRO_MONITOR_SETTINGS\" > " & q(programDir / "settings") & "\n" &
      "REPRO_MONITOR_SETTINGS=" & q(programDir / "settings") & " " &
        q(reader) & " " & q(input))])
    neverCompleteWithoutTheRead(run)

  test "the launcher's settings file rewritten during the run is never complete without the read":
    let run = monitored(@[script("rewritten.sh",
      "chmod u+w \"$REPRO_MONITOR_SETTINGS\"\n" &
      "sed -i 's/^REPRO_MONITOR_INTEREST=.*/REPRO_MONITOR_INTEREST=proc/' " &
        "\"$REPRO_MONITOR_SETTINGS\"\n" &
      q(reader) & " " & q(input))])
    neverCompleteWithoutTheRead(run)

  for route in ["syscall", "inline"]:
    when not defined(amd64):
      if route == "inline": continue
    test "a raw execve (" & route & ") without the settings and with a narrowed interest is never complete without the read":
      let run = monitored(@[script("raw-nosettings-" & route & ".sh",
        q(rawexec) & " " & route & " 2 REPRO_MONITOR_SETTINGS= " &
          "REPRO_MONITOR_INTEREST=proc " & q(reader) & " " & q(input))])
      neverCompleteWithoutTheRead(run)

  test "a child a sandbox starts with the run's route set again is complete with its read":
    # As a sandbox that clears the environment and sets the route back does:
    # the child stays in this run and is given the run's settings.
    let run = monitored(@[script("route-again.sh",
      q(envTool) & " -i " &
        "REPRO_MONITOR_FRAGMENT_DIR=\"$REPRO_MONITOR_FRAGMENT_DIR\" " &
        "REPRO_MONITOR_SESSION=\"$REPRO_MONITOR_SESSION\" " &
        "REPRO_MONITOR_DEP_SHM=\"$REPRO_MONITOR_DEP_SHM\" " &
        "LD_PRELOAD=\"$LD_PRELOAD\" " & q(reader) & " " & q(input))])
    check run.exitCode == 0
    check run.completeness == mcComplete
    check readRecorded(run)
