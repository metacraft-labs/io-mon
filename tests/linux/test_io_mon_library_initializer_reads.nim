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
import ../../src/io_mon/[fs_snoop, types]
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

  test "a start-up library's constructor lookup is recorded, not lost":
    # Its evidence is the name alone: kept before the hooks are armed and
    # recorded after, so nothing is missing and nothing is lost.
    let env = @[(LookupName, "1")]
    check "initializer-read=set" in unmonitored(@[startupLookup], env)
    let run = monitored(@[startupLookup], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrEnvRead and it.path == LookupName)
    check run.losses(ArmLoss) == 0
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
