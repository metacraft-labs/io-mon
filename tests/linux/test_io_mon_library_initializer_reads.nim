## Linux: what a library's initializer reads is recorded, or the capture is
## graded `mcIncomplete`. Never `mcComplete` without it.
##
## WHY. The loader runs a library's initializers (ELF constructors, DT_INIT,
## DT_INIT_ARRAY) itself, and they are the program's code: a plugin whose
## constructor reads a configuration file depends on that file exactly as if
## `main` had read it. This file holds the shim to that for a library loaded
## by `dlopen` and `dlmopen` (also from another library's constructor), for a
## library linked at start-up, and for a library whose own code makes raw
## system calls, against negative controls whose grade must not change.
##
## NO MOCKS: real `gcc`-built libraries and programs, the real shim, the real
## loader, `runMonitored`. Each case first runs its program unmonitored and
## checks the initializer really read the file (it prints what it read), so
## an assertion about the monitored run cannot pass on a constructor that
## did nothing.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, unittest]
import ../../src/io_mon/[fs_snoop, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim]

let work = captureFixtureDirectory()
let compiler = findExe("gcc")
doAssert compiler.len > 0, "declared GCC is required"

proc compile(args: varargs[string]) =
  let built = execCmdEx(quoteShell(compiler) & " " &
    args.mapIt(quoteShell(it)).join(" "))
  doAssert built.exitCode == 0, built.output

const InputEnv = "IO_MON_TEST_INITIALIZER_INPUT"
const NestedEnv = "IO_MON_TEST_INITIALIZER_NESTED"
const NestedInputEnv = "IO_MON_TEST_INITIALIZER_NESTED_INPUT"
const LookupName = "IO_MON_TEST_INITIALIZER_LOOKUP"
const ViaSyscallEnv = "IO_MON_TEST_INITIALIZER_VIA_SYSCALL"
const ExecEnv = "IO_MON_TEST_INITIALIZER_EXEC"
const TargetEnv = "IO_MON_TEST_INITIALIZER_TARGET"
const KeepOpenEnv = "IO_MON_TEST_INITIALIZER_KEEP_OPEN"
const WriteEnv = "IO_MON_TEST_INITIALIZER_WRITE"
const RandomEnv = "IO_MON_TEST_INITIALIZER_RANDOM"
const BadPathEnv = "IO_MON_TEST_INITIALIZER_BAD_PATH"

# A constructor that reads the file `$IO_MON_TEST_INITIALIZER_INPUT` names
# through the C runtime (interposed calls), and, when
# `$IO_MON_TEST_INITIALIZER_NESTED` names a library, dlopens it first. The
# nested copy is built with other variable names (`-D`), so it reads its own
# file and loads nothing further.
writeFile(work / "reader.c", """
#ifndef INPUT_ENV
#define INPUT_ENV """" & InputEnv & """"
#endif
#ifndef NESTED_ENV
#define NESTED_ENV """" & NestedEnv & """"
#endif
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
static char data[64];
__attribute__((constructor)) static void read_in_constructor(void) {
  const char *nested = getenv(NESTED_ENV);
  if (nested != NULL && dlopen(nested, RTLD_NOW) == NULL) _exit(40);
  const char *path = getenv(INPUT_ENV);
  if (path == NULL) return;
  int fd = open(path, O_RDONLY);
  if (fd < 0) _exit(41);
  if (read(fd, data, sizeof data - 1) <= 0) _exit(42);
  close(fd);
}
const char *initializer_data(void) { return data; }
""")

# The same read through raw `syscall` instructions of the library's own code.
writeFile(work / "raw_reader.c", """
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
static char data[64];
static long raw4(long nr, long a, long b, long c) {
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
}
__attribute__((constructor)) static void read_in_constructor(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  long fd = raw4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY);
  if (fd < 0) _exit(51);
  if (raw4(SYS_read, fd, (long)data, sizeof data - 1) <= 0) _exit(52);
  raw4(SYS_close, fd, 0, 0);
}
const char *initializer_data(void) { return data; }
""")

# A constructor whose only interposed call is a lookup: its evidence is the
# name alone, so the shim keeps it and records it once armed.
writeFile(work / "lookup.c", """
#include <stdlib.h>
static const char *seen = "unset";
__attribute__((constructor)) static void look_up_in_constructor(void) {
  if (getenv("""" & LookupName & """") != NULL) seen = "set";
}
const char *initializer_data(void) { return seen; }
""")

# A start-up constructor that reads through libc's syscall(2) when
# `$IO_MON_TEST_INITIALIZER_VIA_SYSCALL` is set, else through the C runtime.
# Through syscall(2) it can also leave the descriptor open for `main`
# (`$IO_MON_TEST_INITIALIZER_KEEP_OPEN`, `initializer_fd`), write the file
# `$IO_MON_TEST_INITIALIZER_WRITE` names, or draw `getrandom`
# (`$IO_MON_TEST_INITIALIZER_RANDOM`).
# Then, by `$IO_MON_TEST_INITIALIZER_EXEC`, it ends the image before the shim
# initialises: `execve`, `syscall` (syscall(2)) or `raw` (a `syscall`
# instruction of its own) replace it with `$IO_MON_TEST_INITIALIZER_TARGET
# read <file>`, passing a scrubbed environment (only what routes the monitor
# and finds programs); `exit` ends the process.
writeFile(work / "exec_reader.c", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
extern char **environ;
static char data[64];
static char *scrubbed[256];
static int kept_fd = -1;
int initializer_fd(void) { return kept_fd; }
static long raw3(long nr, long a, long b, long c) {
#if defined(__x86_64__) && !defined(NO_INLINE_SYSCALL)
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
#else
  return syscall(nr, a, b, c);
#endif
}
__attribute__((constructor)) static void read_in_constructor(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  int via_syscall = getenv("""" & ViaSyscallEnv & """") != NULL;
  long fd = via_syscall ? syscall(SYS_openat, AT_FDCWD, path, O_RDONLY)
                        : open(path, O_RDONLY);
  if (fd < 0) _exit(61);
  /* Kept open: left unread for `main`. */
  if (via_syscall && getenv("""" & KeepOpenEnv & """") != NULL) {
    kept_fd = (int)fd;
    return;
  }
  long n = via_syscall ? syscall(SYS_read, fd, data, sizeof data - 1)
                       : read((int)fd, data, sizeof data - 1);
  if (n <= 0) _exit(62);
  if (via_syscall) syscall(SYS_close, fd); else close((int)fd);
  const char *out = getenv("""" & WriteEnv & """");
  if (out != NULL) {
    long w = syscall(SYS_openat, AT_FDCWD, out, O_WRONLY | O_CREAT | O_TRUNC,
                     0644);
    if (w < 0) _exit(64);
    syscall(SYS_write, w, "x", 1);
    syscall(SYS_close, w);
  }
  if (getenv("""" & BadPathEnv & """") != NULL) {
    /* A path pointer the kernel cannot read: it fails the call (EFAULT). */
    if (syscall(SYS_openat, AT_FDCWD, (const char *)8, O_RDONLY) != -1) _exit(66);
  }
  if (getenv("""" & RandomEnv & """") != NULL) {
    unsigned char r[8];
    if (syscall(SYS_getrandom, r, sizeof r, 0) != (long)sizeof r) _exit(65);
  }
  const char *mode = getenv("""" & ExecEnv & """");
  if (mode == NULL) return;
  if (strcmp(mode, "exit") == 0) _exit(0);
  const char *target = getenv("""" & TargetEnv & """");
  int k = 0;
  for (char **e = environ; *e != NULL && k < 255; ++e)
    if (strncmp(*e, "LD_PRELOAD=", 11) == 0 || strncmp(*e, "PATH=", 5) == 0 ||
        strncmp(*e, "REPRO_MONITOR_", 14) == 0)
      scrubbed[k++] = *e;
  scrubbed[k] = NULL;
  char *argv[] = {(char *)target, (char *)"read", (char *)path, NULL};
  if (strcmp(mode, "syscall") == 0)
    syscall(SYS_execve, target, argv, scrubbed);
  else if (strcmp(mode, "raw") == 0)
    raw3(SYS_execve, (long)target, (long)argv, (long)scrubbed);
  else
    execve(target, argv, scrubbed);
  _exit(63);
}
const char *initializer_data(void) { return data; }
""")

# `dlopen <lib>`, `dlmopen <lib>`, `read <file>`, or nothing: then print
# what the library's initializer read.
writeFile(work / "loader.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  void *h = NULL;
  if (strcmp(argv[1], "dlopen") == 0) h = dlopen(argv[2], RTLD_NOW);
  else if (strcmp(argv[1], "dlmopen") == 0)
    h = dlmopen(LM_ID_BASE, argv[2], RTLD_NOW);
  else if (strcmp(argv[1], "read") == 0) {
    char b[64] = {0};
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof b - 1) <= 0) return 3;
    printf("main-read=%s", b);
    return 0;
  }
  if (h == NULL) { fprintf(stderr, "dlerror: %s\n", dlerror()); return 4; }
  const char *(*data)(void) = (const char *(*)(void))dlsym(h, "initializer_data");
  printf("initializer-read=%s", data == NULL ? "?" : data());
  return 0;
}
""")

# Read the descriptor the start-up library's initializer left open, after
# the shim has armed.
writeFile(work / "startup_fd.c", """
#include <stdio.h>
#include <unistd.h>
int initializer_fd(void);
int main(void) {
  char b[64] = {0};
  int fd = initializer_fd();
  if (fd < 0 || read(fd, b, sizeof b - 1) <= 0) return 3;
  printf("main-read=%s", b);
  return 0;
}
""")

writeFile(work / "startup.c", """
#include <stdio.h>
const char *initializer_data(void);
int main(void) { printf("initializer-read=%s", initializer_data()); return 0; }
""")

let readerLib = work / "libreader.so"
let nestedLib = work / "libnested.so"
let rawLib = work / "librawreader.so"
let lookupLib = work / "lookupdir" / "liblookup.so"
let startupLib = work / "startupdir" / "libreader.so"
createDir(work / "lookupdir")
createDir(work / "startupdir")
compile("-shared", "-fPIC", "-O1", work / "reader.c", "-o", readerLib)
compile("-shared", "-fPIC", "-O1",
  "-DINPUT_ENV=\"" & NestedInputEnv & "\"",
  "-DNESTED_ENV=\"IO_MON_TEST_INITIALIZER_UNSET\"",
  work / "reader.c", "-o", nestedLib)
compile("-shared", "-fPIC", "-O1", work / "reader.c", "-o", startupLib)
compile("-shared", "-fPIC", "-O1", work / "lookup.c", "-o", lookupLib)
when defined(amd64):
  compile("-shared", "-fPIC", "-O1", work / "raw_reader.c", "-o", rawLib)
let loader = work / "loader"
compile("-O1", work / "loader.c", "-o", loader, "-ldl")
# The initializer runs at start-up: a DT_NEEDED library, found by RUNPATH.
let startup = work / "startup"
compile("-O1", work / "startup.c", "-o", startup, "-L" & work / "startupdir",
  "-lreader", "-Wl,-rpath," & work / "startupdir")
let execLib = work / "execdir" / "libreader.so"
createDir(work / "execdir")
compile("-shared", "-fPIC", "-O1", work / "exec_reader.c", "-o", execLib)
let startupExec = work / "startup-exec"
compile("-O1", work / "startup.c", "-o", startupExec, "-L" & work / "execdir",
  "-lreader", "-Wl,-rpath," & work / "execdir")
# The same library without a `syscall` instruction of its own (the raw exec
# mode's), for the cases that read through syscall(2): its sites would be a
# loss of their own ("patched after the library's initializers ran").
let keptLib = work / "keptdir" / "libreader.so"
createDir(work / "keptdir")
compile("-shared", "-fPIC", "-O1", "-DNO_INLINE_SYSCALL",
  work / "exec_reader.c", "-o", keptLib)
let startupKept = work / "startup-kept"
compile("-O1", work / "startup.c", "-o", startupKept, "-L" & work / "keptdir",
  "-lreader", "-Wl,-rpath," & work / "keptdir")
let startupFd = work / "startup-fd"
compile("-O1", work / "startup_fd.c", "-o", startupFd, "-L" & work / "keptdir",
  "-lreader", "-Wl,-rpath," & work / "keptdir")
let startupLookup = work / "startup-lookup"
compile("-O1", work / "startup.c", "-o", startupLookup,
  "-L" & work / "lookupdir", "-llookup", "-Wl,-rpath," & work / "lookupdir")

let input = work / "initializer-input.txt"
writeFile(input, "initializer input\n")
let nestedInput = work / "nested-input.txt"
writeFile(nestedInput, "nested input\n")

let shim = buildPrivateLinuxShim(captureRepoRoot)
putEnv("REPRO_MONITOR_SHIM_LIB", shim)

type Run = object
  exitCode: int
  completeness: MonitorCompleteness
  records: seq[MonitorRecord]

var runs = 0
proc monitored(command: seq[string]; env: seq[(string, string)]): Run =
  inc runs
  var request: FsSnoopRequest
  request.command = command
  request.env = env
  request.depFilePath = work / ("run-" & $runs & ".iomon")
  request.streamMode = fsoNone
  let observed = runMonitored(request)
  result = Run(exitCode: observed.exitCode,
               completeness: observed.completeness,
               records: observed.records)
  checkpoint("monitored " & $command & ": exit=" & $result.exitCode &
    " completeness=" & $result.completeness)
  for record in result.records:
    if record.kind == mrEventLoss:
      checkpoint("  loss: " & record.detail)

proc unmonitored(command: seq[string]; env: seq[(string, string)]): string =
  ## The program's output without the monitor: the anti-vacuity check that
  ## the initializer really did what the monitored case is about.
  var args = @["env", "-u", "LD_PRELOAD"]
  for (k, v) in env: args.add(k & "=" & v)
  args.add(command)
  let ran = execCmdEx(args.mapIt(quoteShell(it)).join(" "))
  checkpoint("unmonitored " & $command & ": " & ran.output)
  doAssert ran.exitCode == 0, ran.output
  ran.output

proc mentions(run: Run; path: string): bool =
  run.records.anyIt(it.kind != mrEventLoss and it.path == path)

proc losses(run: Run; needle: string): int =
  run.records.countIt(it.kind == mrEventLoss and needle in it.detail)

const ArmLoss = "hooks were armed"
const EndedLoss = "the image ended before its shim initialised"
const LateSitesLoss = "patched after the library's initializers ran"

suite "a library initializer's reads are recorded or graded incomplete":
  test "a dlopen'd library's constructor read is recorded":
    let env = @[(InputEnv, input)]
    check "initializer-read=initializer input" in
      unmonitored(@[loader, "dlopen", readerLib], env)
    let run = monitored(@[loader, "dlopen", readerLib], env)
    check run.exitCode == 0
    check run.mentions(input)
    check run.completeness == mcComplete
    check run.losses(ArmLoss) == 0

  test "a constructor that dlopens another library: both reads are recorded":
    # The outer constructor runs inside the outer dlopen and makes its own
    # (nested) dlopen; the inner constructor runs inside that.
    let env = @[(InputEnv, input), (NestedEnv, nestedLib),
                (NestedInputEnv, nestedInput)]
    check "initializer-read=initializer input" in
      unmonitored(@[loader, "dlopen", readerLib], env)
    let run = monitored(@[loader, "dlopen", readerLib], env)
    check run.exitCode == 0
    check run.mentions(input)
    check run.mentions(nestedInput)
    check run.mentions(nestedLib)
    check run.completeness == mcComplete

  test "a dlmopen'd library's constructor read is recorded":
    let env = @[(InputEnv, input)]
    check "initializer-read=initializer input" in
      unmonitored(@[loader, "dlmopen", readerLib], env)
    let run = monitored(@[loader, "dlmopen", readerLib], env)
    check run.exitCode == 0
    check run.mentions(input)
    check run.completeness == mcComplete

  test "a start-up library's constructor read makes the capture incomplete":
    # Initialised before the shim: not recordable, so it must be a loss.
    let env = @[(InputEnv, input)]
    check "initializer-read=initializer input" in unmonitored(@[startup], env)
    let run = monitored(@[startup], env)
    check run.exitCode == 0
    check run.mentions(input) or run.completeness == mcIncomplete
    check run.completeness == mcIncomplete
    check run.losses(ArmLoss) == 1

  test "a start-up library's constructor reading through syscall(2): kept and recorded":
    # A read made through syscall(2) before the hooks are armed is kept with
    # its path and recorded once they are, marked as made before arming.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitored(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.losses(EndedLoss) == 0
    check run.completeness == mcComplete

  test "a descriptor a start-up constructor opened keeps its path after arming":
    # The constructor opens through syscall(2) and leaves the descriptor
    # open; `main` reads it after the shim armed. The read is attributed to
    # the path the kept open named, and is not marked pre-arming.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (KeepOpenEnv, "1")]
    check "main-read=initializer input" in unmonitored(@[startupFd], env)
    let run = monitored(@[startupFd], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.records.anyIt(it.kind == mrFileRead and it.path == input and
      PrearmDetailToken notin it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a start-up constructor's getrandom through syscall(2) is recorded":
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (RandomEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitored(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrNonDeterministic and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a start-up constructor's open of an unreadable path pointer: counted, no fault":
    # The shim reads a kept call's path without faulting; one it cannot
    # read is counted like any call it cannot keep.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (BadPathEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitored(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 1
    check run.completeness == mcIncomplete

  test "a start-up constructor's write through syscall(2) stays a loss":
    # Only reads and stats are kept: an open that writes is counted.
    let output = work / "initializer-output.txt"
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (WriteEnv, output)]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitored(@[startupKept], env)
    check run.exitCode == 0
    check run.losses(ArmLoss) == 1
    check run.completeness == mcIncomplete

  test "kept reads of a start-up constructor that exits first are a loss":
    # The image ends before the shim records what it kept: the pre-arming
    # loss file stands for the table.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (ExecEnv, "exit"),
                (TargetEnv, loader)]
    discard unmonitored(@[startupExec], env)
    let run = monitored(@[startupExec], env)
    check run.exitCode == 0
    check run.losses(EndedLoss) == 1
    check run.completeness == mcIncomplete

  test "python: its allocator's start-up reads are kept, and the capture is complete":
    # CPython 3.13+ links mimalloc, whose constructor reads
    # /proc/sys/vm/overcommit_memory and draws getrandom through syscall(2)
    # before the shim arms. The overcommit read is the positive control that
    # this path ran.
    let python = findExe("python3")
    require python.len > 0
    let version = execCmdEx(quoteShell(python) &
      " -c 'import sys; print(sys.version_info >= (3, 13))'")
    require version.output.strip == "True"
    let run = monitored(@[python, "-c", "open(" & escape(input) & ").read()"],
                        @[])
    check run.exitCode == 0
    check run.records.anyIt(it.path == "/proc/sys/vm/overcommit_memory" and
      PrearmDetailToken & "=1" in it.detail)
    check run.mentions(input)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  for mode in ["execve", "syscall", "raw", "exit"]:
    when not defined(amd64):
      if mode == "raw": continue
    test "a start-up library's constructor that ends the image first (" &
        mode & ") makes the capture incomplete":
      # The image ends before its shim initialises; what it forwarded was
      # written down before that and is read as a loss, whatever the next
      # image's environment.
      let env = @[(InputEnv, input), (ExecEnv, mode), (TargetEnv, loader)]
      let expected = if mode == "exit": "" else: "main-read=initializer input"
      check expected in unmonitored(@[startupExec], env)
      let run = monitored(@[startupExec], env)
      check run.exitCode == 0
      check run.completeness == mcIncomplete
      check run.losses(EndedLoss) == 1

  test "a start-up library's constructor lookup is recorded, not lost":
    # Its evidence is the name alone: kept before the hooks are armed and
    # recorded after, so nothing is missing and nothing is lost.
    let env = @[(LookupName, "1")]
    check "initializer-read=set" in unmonitored(@[startupLookup], env)
    let run = monitored(@[startupLookup], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrEnvRead and it.path == LookupName)
    check run.losses(ArmLoss) == 0
    check run.losses(EndedLoss) == 0
    check run.completeness == mcComplete

  when defined(amd64):
    test "a dlopen'd constructor's raw syscalls make the capture incomplete":
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in
        unmonitored(@[loader, "dlopen", rawLib], env)
      let run = monitored(@[loader, "dlopen", rawLib], env)
      check run.exitCode == 0
      check run.mentions(input) or run.completeness == mcIncomplete
      check run.losses(LateSitesLoss) == 1

  # Negative controls: without an initializer that reads, nothing changes.
  test "control: the program's own read, no library load":
    let run = monitored(@[loader, "read", input], @[])
    check run.exitCode == 0
    check run.mentions(input)
    check run.completeness == mcComplete
    check run.losses(ArmLoss) == 0

  test "control: a dlopen whose constructor reads nothing":
    let run = monitored(@[loader, "dlopen", readerLib], @[])
    check run.exitCode == 0
    check not run.mentions(input)
    check run.completeness == mcComplete
    check run.losses(ArmLoss) + run.losses(LateSitesLoss) == 0

  test "control: a start-up library whose constructor reads nothing":
    let run = monitored(@[startup], @[])
    check run.exitCode == 0
    check run.completeness == mcComplete
    check run.losses(ArmLoss) == 0
    check run.losses(EndedLoss) == 0
