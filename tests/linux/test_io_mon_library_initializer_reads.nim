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
##
## TWO SHIMS. The loader initialises the production shim before every other
## start-up object (`-z initfirst`; linux_preload.nim, "THE FIRST
## INITIALIZER"), so what a start-up library's initializer does is recorded
## like the program's own calls. A shim whose linker lacks that flag, or that
## another object displaced, runs after them and keeps or counts what they
## did. The cases named "a late shim: ..." hold a shim built that way
## (`-d:ioMonLinkerLacksInitFirst`) to the second behaviour.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, unittest]
from std/posix import nil
import ../../src/io_mon/[fs_snoop, types, writer]
import ../../src/io_mon/hooks/linux_library_initializers
import stackable_hooks/platform/linux_image_code_ranges
import ../helpers/[capture_control_fixtures, build_test_shim, userns_requirement,
                   control_shell, monitor_image_list]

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

# The same read through raw `syscall` instructions of the library's own code
# (`raw_read_file`), from its constructor. Built with `-DNO_CONSTRUCTOR` the
# library has the same sites and only the toolchain's initializers; with
# `-DIDLE_CONSTRUCTOR` its constructor is its own but reaches no site. Two
# builds imitate the toolchain's initializers by name: `-DNAMED_FRAME_DUMMY`
# calls its constructor `frame_dummy` (global, or `static` like the
# toolchain's with `-DFRAME_DUMMY_LINKAGE=static`), and `-DINIT_SECTION` has no
# constructor but appends a call to the reading function to `.init`, so the
# toolchain's `_init` runs it.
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
int raw_read_file(const char *path) {
  long fd = raw4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY);
  if (fd < 0) return 51;
  if (raw4(SYS_read, fd, (long)data, sizeof data - 1) <= 0) return 52;
  raw4(SYS_close, fd, 0, 0);
  return 0;
}
#if defined(IDLE_CONSTRUCTOR)
static volatile int idle;
__attribute__((constructor)) static void idle_constructor(void) { idle = 1; }
#elif defined(NAMED_FRAME_DUMMY)
#ifndef FRAME_DUMMY_LINKAGE
#define FRAME_DUMMY_LINKAGE
#endif
__attribute__((constructor)) FRAME_DUMMY_LINKAGE void frame_dummy(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  int failed = raw_read_file(path);
  if (failed) _exit(failed);
}
#elif defined(INIT_SECTION)
__attribute__((used)) static void read_from_init(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  int failed = raw_read_file(path);
  if (failed) _exit(failed);
}
__asm__(".section .init,\"ax\",@progbits\n\tcall read_from_init\n\t.text");
#elif !defined(NO_CONSTRUCTOR)
__attribute__((constructor)) static void read_in_constructor(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  int failed = raw_read_file(path);
  if (failed) _exit(failed);
}
#endif
const char *initializer_data(void) { return data; }
""")

# A library with no raw syscall of its own whose constructor reads through
# another library's (`raw_read_file`): the sites it reaches are not its own.
writeFile(work / "cross_reader.c", """
#include <stdlib.h>
#include <unistd.h>
int raw_read_file(const char *path);
const char *initializer_data(void);
static const char *seen = "unset";
__attribute__((constructor)) static void read_through_other(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  int failed = raw_read_file(path);
  if (failed) _exit(failed);
  seen = initializer_data();
}
const char *cross_data(void) { return seen; }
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
# what the library's initializer read. `call <lib> <file>` dlopens the library
# and has `main` read the file through its `raw_read_file`; `swap <lib>
# <other>` dlopens the library, dlcloses it, renames `<other>` over its path
# and dlopens that path again.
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
  else if (strcmp(argv[1], "swap") == 0 && argc > 3) {
    h = dlopen(argv[2], RTLD_NOW);
    if (h == NULL || dlclose(h) != 0) return 5;
    if (rename(argv[3], argv[2]) != 0) return 7;
    h = dlopen(argv[2], RTLD_NOW);
    Dl_info where;
    if (h != NULL && dladdr(dlsym(h, "initializer_data"), &where) != 0)
      fprintf(stderr, "reloaded-at=%p\n", where.dli_fbase);
  } else if (strcmp(argv[1], "call") == 0 && argc > 3) {
    h = dlopen(argv[2], RTLD_NOW);
    if (h == NULL) return 4;
    int (*rd)(const char *) = (int (*)(const char *))dlsym(h, "raw_read_file");
    if (rd == NULL || rd(argv[3]) != 0) return 6;
  }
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

# `main` reads the file named by its argument through the start-up library's
# raw syscalls, then prints what the library's initializer read.
writeFile(work / "startup_raw.c", """
#include <stdio.h>
int raw_read_file(const char *path);
const char *initializer_data(void);
int main(int argc, char **argv) {
  if (argc > 1 && raw_read_file(argv[1]) != 0) return 3;
  printf("main-read=%s", initializer_data());
  return 0;
}
""")

writeFile(work / "startup_cross.c", """
#include <stdio.h>
const char *cross_data(void);
int main(void) { printf("initializer-read=%s", cross_data()); return 0; }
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
# Raw-syscall libraries, by initializer: the toolchain's only (`plain`), the
# same stripped of its symbol table, an own constructor that reaches no site
# (`idle`), and, linked at start-up, a constructor of another library that
# reaches this one's sites (`cross`).
let plainRawLib = work / "plaindir" / "librawplain.so"
let strippedRawLib = work / "strippeddir" / "librawplain.so"
let idleRawLib = work / "idledir" / "librawplain.so"
let crossLib = work / "crossdir" / "libcross.so"
let namedFrameDummyLib = work / "libnamedframedummy.so"
let staticFrameDummyLib = work / "libstaticframedummy.so"
let initSectionLib = work / "libinitsection.so"
let startupPlain = work / "startup-plain"
let startupStripped = work / "startup-stripped"
let startupIdle = work / "startup-idle"
let startupCross = work / "startup-cross"
when defined(amd64):
  compile("-shared", "-fPIC", "-O1", work / "raw_reader.c", "-o", rawLib)
  for dir in ["plaindir", "strippeddir", "idledir", "crossdir"]:
    createDir(work / dir)
  compile("-shared", "-fPIC", "-O1", "-DNO_CONSTRUCTOR",
    work / "raw_reader.c", "-o", plainRawLib)
  compile("-shared", "-fPIC", "-O1", "-DNO_CONSTRUCTOR", "-s",
    work / "raw_reader.c", "-o", strippedRawLib)
  compile("-shared", "-fPIC", "-O1", "-DIDLE_CONSTRUCTOR",
    work / "raw_reader.c", "-o", idleRawLib)
  compile("-shared", "-fPIC", "-O1", "-DNAMED_FRAME_DUMMY",
    work / "raw_reader.c", "-o", namedFrameDummyLib)
  compile("-shared", "-fPIC", "-O1", "-DNAMED_FRAME_DUMMY",
    "-DFRAME_DUMMY_LINKAGE=static", work / "raw_reader.c", "-o",
    staticFrameDummyLib)
  compile("-shared", "-fPIC", "-O1", "-DINIT_SECTION",
    work / "raw_reader.c", "-o", initSectionLib)
  compile("-shared", "-fPIC", "-O1", work / "cross_reader.c", "-o", crossLib,
    "-L" & work / "plaindir", "-lrawplain", "-Wl,-rpath," & work / "plaindir")
  for (exe, dir) in [(startupPlain, "plaindir"), (startupStripped, "strippeddir"),
                     (startupIdle, "idledir")]:
    compile("-O1", work / "startup_raw.c", "-o", exe, "-L" & work / dir,
      "-lrawplain", "-Wl,-rpath," & work / dir)
  compile("-O1", work / "startup_cross.c", "-o", startupCross,
    "-L" & work / "crossdir", "-lcross", "-Wl,-rpath," & work / "crossdir",
    "-Wl,-rpath," & work / "plaindir")
# Start-up libraries whose own constructor reads through raw syscalls: as they
# are (`rawdir`); asking the loader to be initialised first, in the shim's
# place (`rivaldir`); and beside one whose constructor first clears the
# environment (`cleardir`), which leaves `environ` NULL as it is before the C
# runtime is initialised.
writeFile(work / "clearenv.c", """
#define _GNU_SOURCE
#include <stdlib.h>
__attribute__((constructor)) static void clear(void) { clearenv(); }
int cleared(void) { return 1; }
""")
writeFile(work / "startup_clear.c", """
#include <stdio.h>
extern char **environ;
int cleared(void);
const char *initializer_data(void);
int main(void) {
  printf("cleared=%d environ=%s initializer-read=%s", cleared(),
         environ == NULL ? "null" : "set", initializer_data());
  return 0;
}
""")
let startupRaw = work / "startup-raw"
let startupRival = work / "startup-rival"
let startupClear = work / "startup-clear"
when defined(amd64):
  for dir in ["rawdir", "rivaldir", "cleardir"]: createDir(work / dir)
  compile("-shared", "-fPIC", "-O1", work / "raw_reader.c", "-o",
    work / "rawdir" / "librawplain.so")
  # A libc-free constructor could run before the C runtime; this one reads
  # `$IO_MON_TEST_INITIALIZER_INPUT`, so built to go first it finds no
  # environment and reads nothing: what matters is that it displaced the shim.
  compile("-shared", "-fPIC", "-O1", "-Wl,-z,initfirst",
    work / "raw_reader.c", "-o", work / "rivaldir" / "librawplain.so")
  # Its constructor runs after the raw reader's, on which it depends, so the
  # reader still finds its input.
  compile("-shared", "-fPIC", "-O1", work / "clearenv.c", "-o",
    work / "cleardir" / "libclear.so", "-Wl,--no-as-needed",
    "-L" & work / "rawdir", "-lrawplain", "-Wl,-rpath," & work / "rawdir")
  compile("-O1", work / "startup.c", "-o", startupRaw, "-L" & work / "rawdir",
    "-lrawplain", "-Wl,-rpath," & work / "rawdir")
  compile("-O1", work / "startup.c", "-o", startupRival,
    "-L" & work / "rivaldir", "-lrawplain", "-Wl,-rpath," & work / "rivaldir")
  compile("-O1", work / "startup_clear.c", "-o", startupClear,
    "-L" & work / "cleardir", "-lclear", "-L" & work / "rawdir", "-lrawplain",
    "-Wl,-rpath," & work / "cleardir", "-Wl,-rpath," & work / "rawdir")
# IFUNC resolvers that read the input with raw syscalls while the loader
# relocates their object, before the shim's first scan (SEC-835). The
# resolver keeps what it read; `resolver_data` hands it to `main`.
#   default:     a local ifunc the library calls itself (an IRELATIVE
#                relocation of the library's own);
#   -DEXPORTED:  an exported ifunc, bound eagerly by an executable linked
#                `-z now` (its STT_GNU_IFUNC definition, no IRELATIVE);
#   -DPLAIN:     the same raw read in a plain function `main` calls, no ifunc.
writeFile(work / "ifunc_reader.c", """
#include <stdlib.h>
static char data[64];
static long raw3(long nr, long a, long b, long c) {
  long r;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(r) : "0"(nr), "D"(a), "S"(b), "d"(c),
                   "r"(r10) : "rcx", "r11", "memory");
  return r;
}
/* The input's path is compiled in (INPUT_PATH): a resolver runs before the
 * C runtime has set up the environment, so getenv answers nothing there. */
static void read_input(void) {
  const char *path = INPUT_PATH;
  if (data[0] != 0) return;
  long fd = raw3(257, -100, (long)path, 0);           /* openat */
  if (fd < 0) return;
  long n = raw3(0, fd, (long)data, sizeof data - 1);  /* read */
  if (n > 0 && data[n - 1] == '\n') data[n - 1] = 0;
  raw3(3, fd, 0, 0);                                  /* close */
}
static int answer_impl(void) { return 42; }
#if defined(PLAIN)
int answer(void) { read_input(); return answer_impl(); }
int ifunc_call(void) { return answer(); }
#else
static void *resolve_answer(void) {
  read_input();
  return (void *)answer_impl;
}
#if defined(EXPORTED)
int answer(void) __attribute__((ifunc("resolve_answer")));
int ifunc_call(void) { return 0; }
#else
static int answer(void) __attribute__((ifunc("resolve_answer")));
int ifunc_call(void) { return answer(); }
#endif
#endif
const char *resolver_data(void) { return data; }
""")
writeFile(work / "ifunc_main.c", """
#include <stdio.h>
const char *resolver_data(void);
int ifunc_call(void);
#if defined(EXPORTED)
int answer(void);
#endif
int main(void) {
#if defined(EXPORTED)
  int a = answer();
#else
  int a = ifunc_call();
#endif
  printf("answer=%d resolver-read=%s\n", a, resolver_data());
  return 0;
}
""")
# The executable's own resolver: a local ifunc of `main`'s file (its own
# IRELATIVE relocation), which runs before the shim's first scan.
writeFile(work / "ifunc_exe.c", """
#include <stdio.h>
#include <stdlib.h>
static char data[64];
static long raw3(long nr, long a, long b, long c) {
  long r;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(r) : "0"(nr), "D"(a), "S"(b), "d"(c),
                   "r"(r10) : "rcx", "r11", "memory");
  return r;
}
static int answer_impl(void) { return 42; }
static void *resolve_answer(void) {
  const char *path = INPUT_PATH;  /* no environment yet: see ifunc_reader.c */
  if (path != 0) {
    long fd = raw3(257, -100, (long)path, 0);
    if (fd >= 0) {
      long n = raw3(0, fd, (long)data, sizeof data - 1);
      if (n > 0 && data[n - 1] == '\n') data[n - 1] = 0;
      raw3(3, fd, 0, 0);
    }
  }
  return (void *)answer_impl;
}
static int answer(void) __attribute__((ifunc("resolve_answer")));
int main(void) {
  printf("answer=%d resolver-read=%s\n", answer(), data);
  return 0;
}
""")
let ifuncLocalLib = work / "ifunclocal" / "libifunc.so"
let ifuncExportedLib = work / "ifuncexported" / "libifunc.so"
let ifuncPlainLib = work / "ifuncplain" / "libifunc.so"
let fakeLibm = work / "fakelibm" / "libm.so.6"
let ifuncLocal = work / "ifunc-local"
let ifuncExported = work / "ifunc-exported"
let ifuncPlain = work / "ifunc-plain"
let ifuncFakeLibm = work / "ifunc-fake-libm"
let ifuncExe = work / "ifunc-exe"
let realLibmWithSites = work / "real-libm-with-sites"
let ifuncCraftedLib = work / "ifunccrafted" / "libifunc.so"
let ifuncCrafted = work / "ifunc-crafted"

proc hideRelocationSections(source, dest: string) =
  ## A copy of the ELF64 object `source` whose section headers call every
  ## relocation section (SHT_RELA 4, SHT_REL 9) PROGBITS: the loader, which
  ## reads the dynamic section, relocates it exactly as before.
  var b = readFile(source)
  proc u16(at: int): int = ord(b[at]) or (ord(b[at + 1]) shl 8)
  var shoff = 0
  for k in 0 .. 7: shoff = shoff or (ord(b[0x28 + k]) shl (8 * k))
  let shentsize = u16(0x3a)
  let shnum = u16(0x3c)
  var retyped = 0
  for i in 0 ..< shnum:
    let at = shoff + i * shentsize + 4
    if b[at] in {'\x04', '\x09'} and b[at + 1] == '\0' and
        b[at + 2] == '\0' and b[at + 3] == '\0':
      b[at] = '\x01'
      inc retyped
  doAssert retyped > 0, "no relocation section to hide in " & source
  createDir(dest.parentDir)
  writeFile(dest, b)
let inputDefine = "-DINPUT_PATH=\"" & work / "initializer-input.txt" & "\""
when defined(amd64):
  for (dir, flags) in [("ifunclocal", newSeq[string]()),
                       ("ifuncexported", @["-DEXPORTED"]),
                       ("ifuncplain", @["-DPLAIN"])]:
    createDir(work / dir)
    compile(@["-shared", "-fPIC", "-O1", inputDefine] & flags &
      @[work / "ifunc_reader.c", "-o", work / dir / "libifunc.so"])
  # A look-alike of glibc's libm: its own DT_SONAME is libm.so.6, in a
  # directory of the program's, not beside the C runtime the launcher lists.
  createDir(work / "fakelibm")
  compile("-shared", "-fPIC", "-O1", inputDefine, "-Wl,-soname,libm.so.6",
    work / "ifunc_reader.c", "-o", fakeLibm)
  for (exe, dir, flags) in [(ifuncLocal, "ifunclocal", newSeq[string]()),
                            (ifuncExported, "ifuncexported",
                             @["-DEXPORTED", "-Wl,-z,now"]),
                            (ifuncPlain, "ifuncplain", newSeq[string]())]:
    compile(@["-O1"] & flags & @[work / "ifunc_main.c", "-o", exe,
      "-L" & work / dir, "-lifunc", "-Wl,-rpath," & work / dir])
  compile("-O1", work / "ifunc_main.c", "-o", ifuncFakeLibm, fakeLibm,
    "-Wl,-rpath," & work / "fakelibm")
  compile("-O1", inputDefine, work / "ifunc_exe.c", "-o", ifuncExe)
  # The IRELATIVE library, its section headers hiding its relocations, found
  # first by RUNPATH.
  hideRelocationSections(ifuncLocalLib, ifuncCraftedLib)
  compile("-O1", work / "ifunc_main.c", "-o", ifuncCrafted,
    "-L" & work / "ifunclocal", "-lifunc", "-Wl,-rpath," & work / "ifunccrafted")
  # glibc's real libm beside a library with raw sites reached only by main.
  compile("-O1", work / "startup_raw.c", "-o", realLibmWithSites,
    "-L" & work / "plaindir", "-lrawplain", "-Wl,-rpath," & work / "plaindir",
    "-Wl,--no-as-needed", "-lm")
let loader = work / "loader"
compile("-O1", work / "loader.c", "-o", loader, "-ldl")
# `selfbind <lib>`: mount `<lib>` over this program's own path (it runs in a
# user and mount namespace of its own), then dlopen that path: a library at
# the executable's path, which must not be taken for the executable.
writeFile(work / "selfbind.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char self[4096];
  ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
  if (argc != 2 || n <= 0) return 2;
  self[n] = '\0';
  if (mount(argv[1], self, NULL, MS_BIND, NULL) != 0) {
    /* Why, for the test to report: it ran in a namespace it was granted. */
    const char *report = getenv("IO_MON_TEST_SELFBIND_ERROR");
    FILE *f = report != NULL ? fopen(report, "w") : NULL;
    if (f != NULL) {
      fprintf(f, "mount %s over %s: %s", argv[1], self, strerror(errno));
      fclose(f);
    }
    return 90;
  }
  if (dlopen(self, RTLD_NOW) == NULL) {
    fprintf(stderr, "dlopen: %s\n", dlerror());
    return 3;
  }
  return 0;
}
""")
let selfbind = work / "selfbind"
compile("-O1", work / "selfbind.c", "-o", selfbind, "-ldl")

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

let lateShim = buildPrivateLinuxShimWithFlags(captureRepoRoot,
  ["-d:ioMonLinkerLacksInitFirst"])
  ## A shim the loader initialises after the program's libraries.

var runs = 0
proc monitored(command: seq[string]; env: seq[(string, string)];
               exempt: seq[string] = @[]): Run =
  inc runs
  var request: FsSnoopRequest
  request.command = command
  request.env = env
  request.exemptImages = exempt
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

proc monitoredLate(command: seq[string]; env: seq[(string, string)]): Run =
  ## `monitored` with the shim the loader initialises last.
  putEnv("REPRO_MONITOR_SHIM_LIB", lateShim)
  defer: putEnv("REPRO_MONITOR_SHIM_LIB", shim)
  monitored(command, env)

proc realLibmPath(): string =
  ## glibc's own libm: the one beside this program's C runtime.
  for line in lines("/proc/self/maps"):
    let path = line.splitWhitespace()[^1]
    if path.startsWith("/") and path.extractFilename == "libc.so.6":
      return path.parentDir / "libm.so.6"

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

  test "a late shim: a start-up library's constructor read is kept and recorded":
    # The library calls the shim's public functions before the hooks are armed.
    let env = @[(InputEnv, input)]
    check "initializer-read=initializer input" in unmonitored(@[startup], env)
    let run = monitoredLate(@[startup], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a late shim: a start-up library's constructor reading through syscall(2): kept and recorded":
    # A read made through syscall(2) before the hooks are armed is kept with
    # its path and recorded once they are, marked as made before arming.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitoredLate(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.losses(EndedLoss) == 0
    check run.completeness == mcComplete

  test "a late shim: a descriptor a start-up constructor opened keeps its path after arming":
    # The constructor opens through syscall(2) and leaves the descriptor
    # open; `main` reads it after the shim armed. The read is attributed to
    # the path the kept open named, and is not marked pre-arming.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (KeepOpenEnv, "1")]
    check "main-read=initializer input" in unmonitored(@[startupFd], env)
    let run = monitoredLate(@[startupFd], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.records.anyIt(it.kind == mrFileRead and it.path == input and
      PrearmDetailToken notin it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a late shim: a start-up constructor's getrandom through syscall(2) is recorded":
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (RandomEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitoredLate(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrNonDeterministic and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a late shim: a start-up constructor's open of an unreadable path pointer: counted, no fault":
    # The shim reads a kept call's path without faulting; one it cannot
    # read is counted like any call it cannot keep.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (BadPathEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitoredLate(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileOpen and it.path == input and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 1
    check run.completeness == mcIncomplete

  test "a late shim: a start-up constructor's write through syscall(2) is kept":
    let output = work / "initializer-output.txt"
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (WriteEnv, output)]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitoredLate(@[startupKept], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileWrite and it.path == output and
      PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a late shim: kept reads of a start-up constructor that exits first are a loss":
    # The image ends before the shim records what it kept: the pre-arming
    # loss file stands for the table.
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (ExecEnv, "exit"),
                (TargetEnv, loader)]
    discard unmonitored(@[startupExec], env)
    let run = monitoredLate(@[startupExec], env)
    check run.exitCode == 0
    check run.losses(EndedLoss) == 1
    check run.completeness == mcIncomplete

  test "a late shim: python: its allocator's start-up reads are kept, and the capture is complete":
    # CPython 3.13+ links mimalloc, whose constructor reads
    # /proc/sys/vm/overcommit_memory and draws getrandom through syscall(2)
    # before the shim arms. The overcommit read is the positive control that
    # this path ran.
    let python = findExe("python3")
    require python.len > 0
    let version = execCmdEx(quoteShell(python) &
      " -c 'import sys; print(sys.version_info >= (3, 13))'")
    require version.output.strip == "True"
    let run = monitoredLate(@[python, "-c", "open(" & escape(input) & ").read()"],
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
    test "a late shim: a start-up library's constructor that ends the image first (" &
        mode & ") makes the capture incomplete":
      # The image ends before its shim initialises; what it forwarded was
      # written down before that and is read as a loss, whatever the next
      # image's environment.
      let env = @[(InputEnv, input), (ExecEnv, mode), (TargetEnv, loader)]
      let expected = if mode == "exit": "" else: "main-read=initializer input"
      check expected in unmonitored(@[startupExec], env)
      let run = monitoredLate(@[startupExec], env)
      check run.exitCode == 0
      check run.completeness == mcIncomplete
      check run.losses(EndedLoss) == 1

  test "a late shim: a start-up library's constructor lookup is recorded, not lost":
    # Its evidence is the name alone: kept before the hooks are armed and
    # recorded after, so nothing is missing and nothing is lost.
    let env = @[(LookupName, "1")]
    check "initializer-read=set" in unmonitored(@[startupLookup], env)
    let run = monitoredLate(@[startupLookup], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrEnvRead and it.path == LookupName)
    check run.losses(ArmLoss) == 0
    check run.losses(EndedLoss) == 0
    check run.completeness == mcComplete

  # THE SHIM INITIALISED FIRST: a start-up library's initializer runs with the
  # hooks armed and its raw sites patched.
  test "a start-up library's constructor read is recorded, and complete":
    let env = @[(InputEnv, input)]
    check "initializer-read=initializer input" in unmonitored(@[startup], env)
    let run = monitored(@[startup], env)
    check run.exitCode == 0
    check run.records.anyIt(it.kind == mrFileRead and it.path == input)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  test "a start-up constructor's calls through syscall(2) are recorded as they happen":
    # The write and the unreadable path pointer are the calls a late shim
    # can only count.
    let output = work / "initializer-output-first.txt"
    let env = @[(InputEnv, input), (ViaSyscallEnv, "1"), (WriteEnv, output),
                (BadPathEnv, "1"), (RandomEnv, "1")]
    check "initializer-read=initializer input" in unmonitored(@[startupKept], env)
    let run = monitored(@[startupKept], env)
    check run.exitCode == 0
    check run.mentions(input)
    check run.records.anyIt(it.kind == mrFileWrite and it.path == output)
    check run.records.anyIt(it.kind == mrNonDeterministic)
    check not run.records.anyIt(PrearmDetailToken & "=1" in it.detail)
    check run.losses(ArmLoss) == 0
    check run.completeness == mcComplete

  let idle = work / "idle"
    ## Ignores its arguments and exits 0.
  writeFile(work / "idle.c", "int main(void) { return 0; }\n")
  compile(work / "idle.c", "-o", idle)
  for mode in ["execve", "syscall", "raw", "exit"]:
    when not defined(amd64):
      if mode == "raw": continue
    test "a start-up library's constructor that ends the image first (" &
        mode & "): what it read is recorded":
      # The next image reads nothing of the constructor's: the record can
      # only come from the image that ended.
      let env = @[(InputEnv, input), (ExecEnv, mode),
                  (TargetEnv, idle)]
      discard unmonitored(@[startupExec], env)
      let run = monitored(@[startupExec], env)
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(EndedLoss) == 0
      check run.losses(ArmLoss) == 0

    test "a waiting shim: a constructor that ends the image first (" & mode &
        ") makes the capture incomplete":
      # Beside a library that defines a function the shim forwards, the shim
      # waits for the libraries' initializers; the image ends before that.
      let hook = work / "waits.so"
      writeFile(work / "waits.c", "#include <unistd.h>\n" &
        "int access(const char *p, int m) { return faccessat(-100, p, m, 0); }\n")
      compile("-shared", "-fPIC", work / "waits.c", "-o", hook)
      let run = monitored(@[startupExec], @[(InputEnv, input), (ExecEnv, mode),
        (TargetEnv, idle), ("LD_PRELOAD", hook)])
      check run.exitCode == 0
      check run.losses(EndedLoss) == 1
      check run.completeness == mcIncomplete

  test "python: its allocator's start-up reads are recorded, and complete":
    let python = findExe("python3")
    require python.len > 0
    let run = monitored(@[python, "-c", "open(" & escape(input) & ").read()"],
                        @[])
    check run.exitCode == 0
    check run.records.anyIt(it.path == "/proc/sys/vm/overcommit_memory" and
      PrearmDetailToken notin it.detail)
    check run.mentions(input)
    check run.completeness == mcComplete

  when defined(amd64):
    test "a start-up library's constructor reading through raw syscalls: recorded, complete":
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in unmonitored(@[startupRaw], env)
      let run = monitored(@[startupRaw], env)
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 0
      check run.completeness == mcComplete

    test "a late shim: the same constructor is a loss":
      # The polarity control of the case above.
      let run = monitoredLate(@[startupRaw], @[(InputEnv, input)])
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.losses("linked without -z initfirst") == 1
      check run.completeness == mcIncomplete

    test "start-up libraries idle, stripped or reached by another's constructor: complete":
      for exe in [startupIdle, startupStripped]:
        let run = monitored(@[exe, input], @[])
        check run.exitCode == 0
        check run.mentions(input)
        check run.losses(LateSitesLoss) == 0
        check run.completeness == mcComplete
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in
        unmonitored(@[startupCross], env)
      let run = monitored(@[startupCross], env)
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 0
      check run.completeness == mcComplete

    test "a start-up library that takes the first place from the shim: incomplete":
      # The loader honours one such object, the one mapped last. The shim
      # must see that it was not first.
      let run = monitored(@[startupRival], @[(InputEnv, input)])
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.losses("did not initialise this shim before") == 1
      check run.completeness == mcIncomplete

    test "a constructor that clears the environment does not make a late shim the first":
      # clearenv(3) leaves `environ` NULL, as before the C runtime is
      # initialised. The production shim, displaced by the rival, must not
      # take itself for the first then: it would put the environment back
      # and pass the reader's raw calls as covered.
      let env = @[(InputEnv, input)]
      let bare = unmonitored(@[startupClear], env)
      check "environ=null" in bare
      check "initializer-read=initializer input" in bare
      let rival = work / "rivaldir" / "librawplain.so"
      let direct = execCmdEx("env " & InputEnv & "=" & quoteShell(input) &
        " LD_PRELOAD=" & quoteShell(shim & ":" & rival) & " " &
        quoteShell(startupClear))
      checkpoint("displaced: " & direct.output)
      check direct.exitCode == 0
      check "environ=null" in direct.output
      let displaced = monitored(@[startupClear], env & @[("LD_PRELOAD", rival)])
      check displaced.exitCode == 0
      check displaced.completeness == mcIncomplete

    test "the shim first, beside a library that asked for the first place too: incomplete":
      # The rival is mapped before the shim, so the loader passes it over;
      # the shim cannot tell from its file that it did not run.
      let run = monitored(@["env", "LD_PRELOAD=" & work / "rivaldir" /
        "librawplain.so" & ":" & shim, loader, "dlopen", readerLib],
        @[(InputEnv, input)])
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.losses("DF_1_INITFIRST") == 1
      check run.losses("did not initialise this shim before") == 0
      check run.completeness == mcIncomplete

    test "a start-up library with more initializers than the shim inspects: complete":
      var source = readFile(work / "raw_reader.c")
      for i in 0 ..< 300:
        source.add "__attribute__((constructor)) static void many" & $i &
          "(void) { __asm__ volatile(\"\"); }\n"
      let dir = work / "manydir"
      createDir(dir)
      writeFile(work / "many.c", source)
      compile("-shared", "-fPIC", "-O1", work / "many.c", "-o",
        dir / "librawplain.so")
      let exe = work / "startup-many"
      compile("-O1", work / "startup.c", "-o", exe, "-L" & dir, "-lrawplain",
        "-Wl,-rpath," & dir)
      let env = @[(InputEnv, input)]
      let run = monitored(@[exe], env)
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 0
      check run.completeness == mcComplete
      check monitoredLate(@[exe], env).losses(LateSitesLoss) == 1

    test "judgeInitFirst reads the flag from the object's file":
      proc judged(path: string): InitializerJudgement =
        var st: posix.Stat
        doAssert posix.stat(cstring(path), st) == 0
        let dev = uint64(st.st_dev)
        let major = ((dev shr 8) and 0xfff) or ((dev shr 32) and not 0xfff'u64)
        let minor = (dev and 0xff) or ((dev shr 12) and not 0xff'u64)
        judgeInitFirst(path, uint64(st.st_ino),
          toHex(major, 2) & ":" & toHex(minor, 2))
      check judged(work / "rawdir" / "librawplain.so").toolchainOnly
      let rival = judged(work / "rivaldir" / "librawplain.so")
      check not rival.toolchainOnly
      check "DF_1_INITFIRST" in rival.detail
      check not judged(work / "reader.c").toolchainOnly
      check not judged(shim).toolchainOnly
      check judged(lateShim).toolchainOnly

  when defined(amd64):
    test "a dlopen'd constructor's raw syscalls make the capture incomplete":
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in
        unmonitored(@[loader, "dlopen", rawLib], env)
      let run = monitored(@[loader, "dlopen", rawLib], env)
      check run.exitCode == 0
      check run.mentions(input) or run.completeness == mcIncomplete
      check run.losses(LateSitesLoss) == 1

    # Which objects' initializers are weighed is decided by identity, never
    # by path (SEC-747): the launcher-vouched runtime (the loader and C
    # runtime, the monitor shims, the listed objects) is left out, and every
    # other object is weighed wherever it lies.
    test "a dlopen'd constructor's raw syscalls, the library under a system prefix: incomplete":
      # The program puts the library under /usr/lib (an overlay over /usr,
      # in a user and mount namespace of its own) and loads it from there:
      # a directory no longer exempts anything.
      #
      # The library's directory is made in the upper layer before the
      # overlay is mounted. A host with a /usr/lib of its own (any but
      # NixOS) has it owned by the real root, whom the namespace does not
      # map, so the namespace's root may not create an entry in it through
      # the overlay (`Permission denied`). A merged directory takes its owner
      # from its upper layer
      # (https://docs.kernel.org/filesystems/overlayfs.html), so with lib/
      # in the upper layer /usr/lib is the namespace root's, and it still
      # shows every file of the host's /usr/lib.
      let refusal = usernsRefusal(["--mount"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let upper = work / "usr-upper"
        let scratch = work / "usr-work"
        createDir(upper / "lib" / "io-mon-sec747-test")
        createDir(scratch)
        let planted = "/usr/lib/io-mon-sec747-test/" & rawLib.extractFilename
        let run = monitored(@["unshare", "--user", "--map-root-user", "--mount",
          "sh", "-c", "mount -t overlay overlay -o lowerdir=/usr,upperdir=" &
          quoteShell(upper) & ",workdir=" & quoteShell(scratch) &
          " /usr || exit 90; cp " & quoteShell(rawLib) & " " &
          quoteShell(planted) &
          " && exec " & quoteShell(loader) & " dlopen " & quoteShell(planted)],
          @[(InputEnv, input)])
        if run.exitCode == 90:
          skipOrRequireUserns("the namespace refused an overlay over /usr")
        else:
          check run.exitCode == 0
          # The planted library's own loss, by its path (the shells and tools
          # the setup runs are not what this case is about). Only a process that
          # the list cannot tell its C runtime in this namespace may record that
          # instead: it patches nothing, so it weighs no library.
          let own = run.records.anyIt(it.kind == mrEventLoss and
            LateSitesLoss in it.detail and "io-mon-sec747-test" in it.detail)
          check own or (not cRuntimeKnownInOtherNamespace(loader) and
            run.losses("C runtime could not be identified") >= 1)
          check run.completeness == mcIncomplete

    test "a library mounted at the executable's own path: the capture is incomplete":
      # The executable is told by its file's identity (the mapping at
      # AT_PHDR), never by its path. A library bind-mounted over that path
      # and loaded from it never gets as far as that test: the path the
      # executable's mapping displays now opens another file, so the view
      # check refuses the view (`/proc` view loss) and nothing more of the
      # process is patched or exempted. Fail-closed either way, never a
      # silent pass.
      let refusal = usernsRefusal(["--mount"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let report = work / "selfbind-error.txt"
        removeFile(report)
        let run = monitored(@["unshare", "--user", "--map-root-user", "--mount",
          selfbind, rawLib], @[(InputEnv, input),
          ("IO_MON_TEST_SELFBIND_ERROR", report)])
        # The namespace was granted (usernsRefusal above), so a refused mount
        # is a failure to set the case up, never a skip: the case must run.
        if run.exitCode == 90:
          checkpoint("selfbind: " & (try: readFile(report) except IOError: "?"))
        check run.exitCode == 0
        check run.records.anyIt(it.kind == mrEventLoss and
          ("does not show the executable where it runs" in it.detail or
           (LateSitesLoss in it.detail and "selfbind" in it.detail)))
        check run.completeness == mcIncomplete

    # The other direction, where it can tell: the cross case below is a loss
    # because a constructor of `crossLib` (which has no site) may run the
    # start-up library's sites before they are patched. Vouched for by the
    # launcher, `crossLib`'s initializers are not weighed.
    test "another library's constructor reaching raw sites, that library LISTED: no late-sites loss":
      let env = @[(InputEnv, input)]
      let run = monitored(@[startupCross], env, @[crossLib])
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 0

    test "another library's constructor reaching raw sites, that library a monitor shim: no late-sites loss":
      # Only a launcher marks a monitor shim; a list re-marked by the program
      # is caught by the merge (its token differs), but in the process the
      # mark decides how the shim classifies the image, which is what this
      # case looks at.
      let env = @[(InputEnv, input)]
      let text = listTextFor(crossLib)
      let nl = text.find('\n')
      let marked = text[0 .. nl] & MonitorShimListPrefix & text[nl + 1 .. ^1]
      let script = work / "mark-cross.sh"
      writeFile(script, "#!" & controlShell() & "\nL=\"$REPRO_MONITOR_FRAGMENT_DIR/" &
        ListedImagesFileName & "\"\nrm -f \"$L\"\nprintf '%s\\n' " &
        quoteShell(marked) & " > \"$L\"\nexec " & quoteShell(startupCross) &
        "\n")
      setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})
      let run = monitored(@[script], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 0
      check run.losses("launcher did not list") >= 1

    # Raw sites patched after initializers ran are a loss only when one of
    # those initializers may have reached them: one the toolchain did not
    # supply (`_init` and `frame_dummy` are), in any object of the window.
    test "a start-up library's raw sites reached only by main: complete":
      # Its only initializers are the toolchain's, so nothing ran its sites
      # before the shim patched them, and `main`'s read through them traps.
      let run = monitored(@[startupPlain, input], @[])
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 0
      check run.completeness == mcComplete

    test "a dlopen'd library's raw sites reached only by main: complete":
      let run = monitored(@[loader, "call", plainRawLib, input], @[])
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 0
      check run.completeness == mcComplete

    test "a late shim: a start-up library with its own constructor: incomplete, though idle":
      # The shim does not trace what a constructor calls: any initializer
      # the toolchain did not supply may have reached the sites.
      let run = monitoredLate(@[startupIdle, input], @[])
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "idle_constructor" in it.detail and
        "(startup)" in it.detail)
      check run.completeness == mcIncomplete

    test "a late shim: a start-up library stripped of its symbol table: incomplete":
      # Its initializers cannot be named, so they may reach its sites.
      let run = monitoredLate(@[startupStripped, input], @[])
      check run.exitCode == 0
      check run.mentions(input)
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "no symbol table" in it.detail)
      check run.completeness == mcIncomplete

    # IFUNC resolvers run while the loader relocates their object, before
    # the scan, so they are weighed like initializers the toolchain did not
    # supply (SEC-835).
    const ResolverDetail = "IFUNC"
    proc resolverRead(output: string): bool =
      "resolver-read=initializer input" in output

    test "a start-up library's IFUNC resolver (IRELATIVE) reading through raw syscalls: incomplete":
      let env = @[(InputEnv, input)]
      check unmonitored(@[ifuncLocal], env).resolverRead
      let run = monitored(@[ifuncLocal], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "IRELATIVE" in it.detail)
      check run.completeness == mcIncomplete

    test "an exported IFUNC a -z now executable binds eagerly: incomplete":
      let env = @[(InputEnv, input)]
      check unmonitored(@[ifuncExported], env).resolverRead
      let run = monitored(@[ifuncExported], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "defines an IFUNC symbol" in it.detail)
      check run.completeness == mcIncomplete

    test "a dlopen'd library's IFUNC resolver reading through raw syscalls: incomplete":
      let env = @[(InputEnv, input)]
      let run = monitored(@[loader, "dlopen", ifuncLocalLib], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and ResolverDetail in it.detail)
      check run.completeness == mcIncomplete

    test "a library whose section headers hide its IRELATIVE relocations is still weighed":
      # What to examine comes from the mapped object's dynamic section, never
      # from its file's section headers.
      let env = @[(InputEnv, input)]
      check unmonitored(@[ifuncCrafted], env).resolverRead
      let run = monitored(@[ifuncCrafted], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "IRELATIVE" in it.detail)
      check run.completeness == mcIncomplete

    # The byte check itself, over real compiled objects whose mapping is
    # simulated from their own file (bias 0): an exact mapping judges as the
    # loaded object does; a mapped byte that differs from the file, or a
    # mapped read that fails, may reach a site.
    proc simulatedJudgement(path: string; flipSymbol = false;
                            failMapped = false): InitializerJudgement =
      let bytes = readFile(path)
      proc u16(at: int): uint64 = uint64(ord(bytes[at])) or
        (uint64(ord(bytes[at + 1])) shl 8)
      proc u64(at: int): uint64 =
        for k in 0 .. 7: result = result or (uint64(ord(bytes[at + k])) shl (8 * k))
      var layout: MappedImageLayout
      let phoff = int(u64(0x20))
      for i in 0 ..< int(u16(0x38)):
        let ph = phoff + i * int(u16(0x36))
        let kind = u16(ph) or (u16(ph + 2) shl 16)
        if kind == 1:
          layout.loads.add LoadSegment(vaddr: u64(ph + 16), memsz: u64(ph + 40),
            offset: u64(ph + 8), filesz: u64(ph + 32))
        elif kind == 2:
          layout.hasDynamic = true
          layout.dynVaddr = u64(ph + 16)
          layout.dynSize = u64(ph + 40)
      # The first dynamic symbol's st_info, by its link-time address.
      var symtab = 0'u64
      for l in layout.loads:
        if layout.dynVaddr >= l.vaddr and layout.dynVaddr < l.vaddr + l.filesz:
          var at = int(l.offset + layout.dynVaddr - l.vaddr)
          while u64(at) != 0:
            if u64(at) == 6: symtab = u64(at + 8)
            at += 16
      let flipAt = symtab + 24 + 4
      let file: LinuxImageReader = proc(offset: uint64; dest: pointer;
                                        len: int): bool {.closure, raises: [].} =
        if offset + uint64(len) > uint64(bytes.len): return false
        copyMem(dest, unsafeAddr bytes[int(offset)], len)
        true
      let mapped: LinuxImageReader = proc(vaddr: uint64; dest: pointer;
                                          len: int): bool {.closure, raises: [].} =
        if failMapped: return false
        for l in layout.loads:
          if vaddr >= l.vaddr and vaddr + uint64(len) <= l.vaddr + l.filesz:
            copyMem(dest, unsafeAddr bytes[int(l.offset + vaddr - l.vaddr)], len)
            if flipSymbol and flipAt >= vaddr and flipAt < vaddr + uint64(len):
              let b = cast[ptr UncheckedArray[byte]](dest)
              b[int(flipAt - vaddr)] = b[int(flipAt - vaddr)] xor 0x40
            return true
        false
      checkpoint("symtab at " & $symtab)
      judgeMappedResolversFrom(layout, 0, mapped, file)

    test "the byte check: a mapped byte that differs from the file, or a mapped read that fails, may reach":
      check simulatedJudgement(ifuncPlainLib).toolchainOnly
      check not simulatedJudgement(ifuncLocalLib).toolchainOnly
      let flipped = simulatedJudgement(ifuncPlainLib, flipSymbol = true)
      checkpoint(flipped.detail)
      check not flipped.toolchainOnly
      check "differ" in flipped.detail
      let failed = simulatedJudgement(ifuncPlainLib, failMapped = true)
      checkpoint(failed.detail)
      check not failed.toolchainOnly

    test "the executable's own IFUNC resolver reading through raw syscalls: incomplete":
      let env = @[(InputEnv, input)]
      check unmonitored(@[ifuncExe], env).resolverRead
      let run = monitored(@[ifuncExe], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "the executable" in it.detail)
      check run.completeness == mcIncomplete

    test "the same raw read in a plain function main calls: recorded, complete":
      # The control: no resolver, so nothing ran the site before the scan,
      # and main's read through it traps.
      let env = @[(InputEnv, input)]
      let run = monitored(@[ifuncPlain], env)
      check run.exitCode == 0
      check run.mentions(input)
      check run.losses(LateSitesLoss) == 0
      check run.completeness == mcComplete

    test "a libm look-alike outside the C runtime's directory is weighed":
      # Its DT_SONAME is libm.so.6, but it is not glibc's own: the launcher
      # lists only the libm beside the C runtime it trusts.
      let env = @[(InputEnv, input)]
      check unmonitored(@[ifuncFakeLibm], env).resolverRead
      let run = monitored(@[ifuncFakeLibm], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.completeness == mcIncomplete

    test "glibc's own libm beside a library with raw sites reached only by main: complete":
      # libm's resolvers are part of the C runtime the launcher lists. It
      # lists libm by itself only where it sees that root owns the file. In a
      # user namespace that does not map root it cannot, and the capture must
      # then be graded incomplete, until the launcher is told to list it.
      let libm = realLibmPath()
      checkpoint("libm: " & libm)
      var st: posix.Stat
      require posix.stat(cstring(libm), st) == 0
      let byDefault = monitored(@[realLibmWithSites, input], @[])
      check byDefault.exitCode == 0
      check byDefault.mentions(input)
      if st.st_uid == 0:
        check byDefault.losses(LateSitesLoss) == 0
        check byDefault.completeness == mcComplete
      else:
        check byDefault.losses(LateSitesLoss) >= 1
        check byDefault.completeness == mcIncomplete
        let run = monitored(@[realLibmWithSites, input], @[], @[libm])
        check run.exitCode == 0
        check run.mentions(input)
        check run.losses(LateSitesLoss) == 0
        check run.completeness == mcComplete

    test "a late shim: another library's constructor reaching a start-up library's raw sites: incomplete":
      # The library with the sites has only the toolchain's initializers; the
      # constructor that ran them is another library's, which has no site.
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in
        unmonitored(@[startupCross], env)
      let run = monitoredLate(@[startupCross], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        "read_through_other" in it.detail)
      check run.completeness == mcIncomplete

    for (lib, initializer, how) in [
        (namedFrameDummyLib, "frame_dummy", "global frame_dummy"),
        (staticFrameDummyLib, "frame_dummy", "static frame_dummy"),
        (initSectionLib, "_init", "code appended to .init")]:
      test "a constructor of its own named like the toolchain's (" & how &
          "): incomplete":
        # The name is the toolchain's, the code is not: a constructor called
        # `frame_dummy` outside the C runtime's `crtbegin` (global, or local
        # to another file), and an `_init` whose `.init` section carries more
        # than `crti.o` and `crtn.o`.
        # Both read through the library's raw sites before the shim patches
        # them, so a name alone must not clear them.
        let env = @[(InputEnv, input)]
        check "initializer-read=initializer input" in
          unmonitored(@[loader, "dlopen", lib], env)
        let run = monitored(@[loader, "dlopen", lib], env)
        check run.exitCode == 0
        check run.losses(LateSitesLoss) == 1
        check run.records.anyIt(it.kind == mrEventLoss and
          LateSitesLoss in it.detail and initializer in it.detail)
        check run.completeness == mcIncomplete

    test "a library replaced and loaded again at its old address is a new window":
      # The first load has only the toolchain's initializers; then the file
      # is replaced by one whose constructor reads through its raw sites, and
      # loaded again by the same name, typically at the same address. The
      # shim snapshots the link map just before each dlopen, so the second
      # load's objects are told from the first's.
      let swapDir = work / "swapdir"
      createDir(swapDir)
      let swapped = swapDir / "libswap.so"
      let replacement = swapDir / "libswap-next.so"
      proc stage() =
        copyFile(plainRawLib, swapped)
        copyFile(rawLib, replacement)
      let env = @[(InputEnv, input)]
      stage()
      let bare = unmonitored(@[loader, "swap", swapped, replacement], env)
      check "initializer-read=initializer input" in bare
      stage()
      let run = monitored(@[loader, "swap", swapped, replacement], env)
      check run.exitCode == 0
      check run.losses(LateSitesLoss) == 1
      check run.records.anyIt(it.kind == mrEventLoss and
        LateSitesLoss in it.detail and "read_in_constructor" in it.detail)
      check run.completeness == mcIncomplete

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
