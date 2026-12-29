## Linux: whichever way a preloaded hook library looks up the function it
## forwards to, the file it opens for itself is recorded, or a loss names the
## function.
##
## The library defines `open` and `system`. Its `system` starts the shell with
## posix_spawn and never looks for the C runtime's. It opens a file of its own.
## The routes: the next definition, asked for in its constructor or at the first
## call; a handle of the C runtime; a versioned lookup; and the C runtime's
## second name for `open`. A library that also defines a function the shim
## does not follow is a loss that names that function.
##
## NO MOCKS. Real libraries and a real program built with `cc`, the real shim,
## `io-mon run` and dynamic loader.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
  unittest]

import io_mon
import build_test_cli
import build_test_shim
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const hookSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <gnu/libc-version.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;

/* The first version the C runtime gave `open` on this architecture. */
#if defined(__x86_64__)
#define BASE "GLIBC_2.2.5"
#elif defined(__aarch64__)
#define BASE "GLIBC_2.17"
#elif defined(__arm__)
#define BASE "GLIBC_2.4"
#else
#define BASE "GLIBC_2.0"
#endif

typedef int (*open_fn)(const char *, int, ...);
static open_fn real_open;
static void look_up(void) {
  const char *route = getenv("ROUTE");
  void *runtime = dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY);
  if (!runtime) _exit(97);
  if (!route) _exit(96);
  if (strcmp(route, "handle") == 0)
    real_open = (open_fn)dlsym(runtime, "open");
  else if (strcmp(route, "versioned") == 0)
    real_open = (open_fn)dlvsym(runtime, "open", BASE);
  else if (strcmp(route, "versioned-next") == 0)
    real_open = (open_fn)dlvsym(RTLD_NEXT, "open", BASE);
  else if (strcmp(route, "second-name") == 0)
    real_open = (open_fn)dlsym(RTLD_NEXT, "__open");
  else
    real_open = (open_fn)dlsym(RTLD_NEXT, "open");
  if (!real_open) _exit(95);
}
int open(const char *path, int flags, ...) {
  int mode = 0;
  if (flags & O_CREAT) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  if (!real_open) look_up();
  return real_open(path, flags, mode);
}
int system(const char *command) {
  char *argv[] = {"sh", "-c", (char *)command, NULL};
  pid_t child;
  int status;
  if (posix_spawn(&child, "/bin/sh", NULL, NULL, argv, environ) != 0) return -1;
  return waitpid(child, &status, 0) == child ? status : -1;
}
#ifdef HOOK_RENAME
int rename(const char *from, const char *to) {
  return ((int (*)(const char *, const char *))dlsym(RTLD_NEXT, "rename"))(
    from, to);
}
#endif
static int (*volatile own_open)(const char *, int, ...) = open;
__attribute__((constructor)) static void start(void) {
  if (getenv("IN_CONSTRUCTOR")) look_up();
}
void hook_library_work(void) {
  int fd = own_open(getenv("OWN_FILE"), O_RDONLY);
  if (fd < 0) _exit(94);
  close(fd);
}
"""

const programSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
  void *from = RTLD_DEFAULT;
  if (getenv("LATER") && !(from = dlopen(getenv("LATER"), RTLD_NOW))) return 93;
  void (*work)(void) = (void (*)(void))dlsym(from, "hook_library_work");
  if (!work) return 92;
  work();
  int fd = open(getenv("PROGRAM_FILE"), O_RDONLY);
  if (fd < 0) return 91;
  close(fd);
  if (getenv("SHELL_COMMAND") && system(getenv("SHELL_COMMAND")) != 0) return 90;
  return 0;
}
"""

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  var code = p.waitForExit(120_000)
  if code == -1 and p.running:
    p.kill()
    discard p.waitForExit()
  let output = p.outputStream.readAll()
  p.close()
  (output, code)

suite "io-mon Linux: the lookups of a hook library":
  let work = createTempDir("io-mon-hook-routes-", "")
  let cc = getEnv("CC", "cc")
  let hookLib = work / "libhook.so"
  let renameLib = work / "librename.so"
  let bareLib = work / "libbare.so"
  let parentLib = work / "libparent.so"
  let program = work / "program"
  let ownFile = work / "own-input.txt"
  let programFile = work / "program-input.txt"
  writeFile(work / "hook.c", hookSource)
  writeFile(work / "program.c", programSource)
  writeFile(work / "parent.c", "int parent_library;\n")
  writeFile(ownFile, "opened by the library\n")
  writeFile(programFile, "opened by the program\n")
  let shared = @["-shared", "-fPIC", "-Wl,-Bsymbolic", work / "hook.c", "-ldl"]
  for args in [shared & @["-o", hookLib],
      shared & @["-DHOOK_RENAME", "-o", renameLib],
      @["-shared", "-fPIC", "-nostdlib", "-Wl,-Bsymbolic", work / "hook.c",
        "-Wl,-soname,libbare.so", "-o", bareLib],
      @["-shared", "-fPIC", work / "parent.c", "-Wl,--no-as-needed", bareLib,
        "-ldl", "-Wl,-rpath," & work, "-o", parentLib],
      @["-rdynamic", work / "program.c", "-o", program, "-ldl"]]:
    let built = run(cc, args)
    checkpoint(built.output)
    require built.code == 0
  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = buildTestCli(repoRoot)

  proc capture(route: string; extra: openArray[(string, string)] = [];
               library = hookLib; later = false): MonitorDepFile =
    let depfile = work / "capture.iomon"
    removeFile(depfile)
    let env = unmonitoredEnv()
    for (key, value) in {"ROUTE": route, "OWN_FILE": ownFile,
        "PROGRAM_FILE": programFile, "REPRO_MONITOR_SHIM_LIB": shimLib}:
      env[key] = value
    env[if later: "LATER" else: "LD_PRELOAD"] = library
    for (key, value) in extra: env[key] = value
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", program], env)
    doAssert ran.code == 0, "exit " & $ran.code & "\n" & ran.output
    result = readMonitorDepFile(depfile)
    for r in result.records:
      if r.kind in {mrEventLoss, mrProcessStart, mrProcessSpawn} or
          r.path.startsWith(work):
        checkpoint($r.kind & " " & r.path & " " & r.detail)

  proc opens(dep: MonitorDepFile; path: string): int =
    dep.records.countIt(it.kind == mrFileOpen and it.path == path)
  proc losses(dep: MonitorDepFile): seq[string] =
    dep.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail)

  for (name, extra) in {"in its constructor": @[("IN_CONSTRUCTOR", "1")],
                        "at the first call": newSeq[(string, string)]()}:
    test "the next definition, asked for " & name & ": recorded once, no loss":
      let dep = capture("next", extra)
      check dep.opens(ownFile) == 1
      check dep.opens(programFile) == 1
      check dep.losses.len == 0
      check dep.completeness == mcComplete

  test "a system that never looks for the C runtime's: one shell, no loss":
    let dep = capture("next", {"SHELL_COMMAND": "exit 0"})
    # The program's image and the shell's; the shell's spawn, once. The other
    # spawn on record is the launcher's.
    check dep.records.countIt(it.kind == mrProcessStart) == 2
    check dep.records.countIt(it.kind == mrProcessSpawn and
      it.path == "/bin/sh") == 1
    check dep.losses.len == 0
    check dep.completeness == mcComplete

  for route in ["handle", "versioned", "versioned-next", "second-name"]:
    for later in [false, true]:
      test "looked up by " & route & (if later: ", loaded later" else: "") &
          ": recorded once, or a loss that names it":
        let dep = capture(route, later = later)
        let named = dep.losses.anyIt("open" in it and hookLib notin it)
        check dep.opens(ownFile) == 1 or named
        check dep.opens(ownFile) <= 1
        check dep.opens(programFile) == 1

  test "a library that came with another one and does not name the C runtime: " &
      "recorded once, or a loss that names it":
    # The loader finds the next definition through the library that was opened.
    let named = run("readelf", @["-d", bareLib])
    require named.code == 0 and "(NEEDED)" notin named.output
    let dep = capture("next", library = parentLib, later = true)
    check dep.opens(ownFile) == 1 or dep.losses.anyIt("looked up open" in it)
    check dep.opens(ownFile) <= 1
    check dep.opens(programFile) == 1

  test "a function the shim does not follow: the loss names that one":
    let dep = capture("next", library = renameLib)
    check dep.losses.len == 1
    check dep.losses.allIt(
      "behind the shim: " & renameLib & " defines rename (startup)" in it)
    check dep.completeness == mcIncomplete

  test "the same in a library loaded later":
    let dep = capture("next", library = renameLib, later = true)
    check dep.losses.len == 1
    check dep.losses.allIt("rename" in it)
    check dep.completeness == mcIncomplete

  removeDir(work)
