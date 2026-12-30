## test_io_mon_first_initializer -- the shim is initialised before the C
## runtime, and the program cannot tell.
##
## THE HAZARD. The production shim asks the loader to initialise it before
## every other start-up object (`-z initfirst`; linux_preload.nim, "THE FIRST
## INITIALIZER"), so its whole initialisation runs before the C runtime's
## own. A dlopen of a named object from there, RTLD_NOLOAD included, makes
## glibc run libc's initializer at once with argc 0 and argv NULL, and never
## again: `program_invocation_name` stays empty, and every library the program
## loads later gets a NULL argv in its constructor. Captures stay complete,
## so only the program's own view shows it.
##
## WHAT IS HELD. A program reports what the C runtime set up for it: in a
## start-up library's constructor, in `main`, and in the constructor of a
## library it loads. Its output under the monitor must be what it is without
## it, byte for byte, with its C runtime listed to the shim or not, and with
## another start-up object that asks for the first place too.
##
## WAITING. A shim that comes first would call into any library that stands in
## for a libc function before that library's own initializer ran. A hook
## library that looks up the next definition in its constructor, and
## ThreadSanitizer, both crash then. Beside such an object the shim must wait
## for the libraries' initializers, and record the program all the same.
##
## Mocks: none. Real shims, real programs, the host's C compiler.
import foreign_preload_isolation
import std/[os, osproc, sequtils, strutils, tempfiles, unittest]
import io_mon
import build_test_shim

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

let work = createTempDir("io-mon-first-initializer-", "")
let compiler = getEnv("CC", "cc")

proc compile(args: varargs[string]) =
  let built = execCmdEx(quoteShell(compiler) & " " &
    args.mapIt(quoteShell(it)).join(" "))
  doAssert built.exitCode == 0, built.output

# What the C runtime's own initializer and its use depend on. `label` says
# where it is read. Reading is by functions only a set-up C runtime answers.
writeFile(work / "state.h", """
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
extern char **environ;
static void report(const char *label, int argc, char **argv, char **envp) {
  char *heap = malloc(1 << 20);
  strcpy(heap, "heap");
  printf("%s: argc=%d argv0=%s argv2=%s same-environ=%d IN=%s name=%s "
         "short=%s alpha=%d locale=%s secure=%lu heap=%s number=%.2f\n",
         label, argc, argv ? argv[0] : "NULL",
         argv && argc > 2 ? argv[2] : "NULL", envp == environ,
         getenv("IO_MON_TEST_FIRST_IN"), program_invocation_name,
         program_invocation_short_name, isalpha('a') != 0,
         setlocale(LC_ALL, NULL), getauxval(AT_SECURE), heap, strtod("1.5", NULL));
  free(heap);
}
""")
writeFile(work / "lib.c", """
#include "state.h"
__attribute__((constructor)) static void init(int c, char **v, char **e) {
  report(LABEL, c, v, e);
}
int in_library(void) { return 1; }
""")
writeFile(work / "main.c", """
#include "state.h"
#include <dlfcn.h>
int in_library(void);
int main(int argc, char **argv, char **envp) {
  report("main", argc, argv, envp);
  setenv("IO_MON_TEST_FIRST_IN", "changed", 1);
  if (dlopen(argv[1], RTLD_NOW) == NULL) { puts(dlerror()); return 3; }
  FILE *f = fopen(argv[2], "r");
  char text[64] = "";
  if (f == NULL || fgets(text, sizeof text, f) == NULL) return 4;
  fclose(f);
  printf("read=%s library=%d\n", text, in_library());
  return 0;
}
""")
writeFile(work / "rival.c", """
__attribute__((constructor)) static void init(void) {}
int rival(void) { return 1; }
""")
let input = work / "input.txt"
writeFile(input, "first input")
let plugin = work / "plugin.so"
let rival = work / "librival.so"
let program = work / "program"
compile("-shared", "-fPIC", "-O1", "-DLABEL=\"start-up library\"",
  work / "lib.c", "-o", work / "libstate.so")
compile("-shared", "-fPIC", "-O1", "-DLABEL=\"loaded library\"",
  work / "lib.c", "-o", plugin)
compile("-shared", "-fPIC", "-O1", "-Wl,-z,initfirst", work / "rival.c",
  "-o", rival)
compile("-O1", work / "main.c", "-o", program, "-L" & work, "-lstate",
  "-ldl", "-Wl,-rpath," & work)

# A hook library whose pointers to the next definitions are set by its own
# constructor: called earlier, it calls NULL. It looks up only the function that
# it defines: a lookup of `dlopen` is a loss of its own. `open`, `dlopen` the
# shim forwards; `pthread_mutex_init` it imports.
writeFile(work / "hook.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
static int (*next_open)(const char *, int, ...);
static void *(*next_dlopen)(const char *, int);
static int (*next_init)(pthread_mutex_t *, const pthread_mutexattr_t *);
static void *(*next_malloc)(size_t);
__attribute__((constructor)) static void init(void) {
#ifdef HOOK_OPEN
  next_open = dlsym(RTLD_NEXT, "open");
#endif
#ifdef HOOK_DLOPEN
  next_dlopen = dlsym(RTLD_NEXT, "dlopen");
#endif
#ifdef HOOK_MUTEX
  next_init = dlsym(RTLD_NEXT, "pthread_mutex_init");
#endif
#ifdef HOOK_MALLOC
  next_malloc = dlsym(RTLD_NEXT, "malloc");
#endif
}
#ifdef HOOK_OPEN
int open(const char *path, int flags, ...) {
  va_list more; va_start(more, flags);
  int mode = va_arg(more, int); va_end(more);
  return next_open(path, flags, mode);
}
#endif
#ifdef HOOK_DLOPEN
void *dlopen(const char *path, int flags) { return next_dlopen(path, flags); }
#endif
#ifdef HOOK_MALLOC
void *malloc(size_t size) { return next_malloc(size); }
#endif
#ifdef HOOK_MUTEX
int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a) {
  return next_init(m, a);
}
#endif
""")
# A program with an `environ` of its own, which libc does not set.
writeFile(work / "own_environ.c", """
#include <stdio.h>
#include <stdlib.h>
char **environ;
int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "r");
  char text[64] = "";
  if (f == NULL || fgets(text, sizeof text, f) == NULL) return 4;
  printf("own=%s IN=%s read=%s\n", environ ? "set" : "null",
         getenv("IO_MON_TEST_FIRST_IN"), text);
  return 0;
}
""")
# A program without the C start code: nothing calls __libc_start_main.
writeFile(work / "no_start.c", """
#include <fcntl.h>
#include <unistd.h>
void _start(void) {
  __asm__ volatile("and $-16, %rsp");
  /* Nothing the shim interposes: no forwarded call leaves a trace. */
  __asm__ volatile("syscall" : : "a"(231L), "D"(0L) : "rcx", "r11");
}
""")

let ownEnviron = work / "own-environ"
compile("-O1", work / "own_environ.c", "-o", ownEnviron)

let shim = buildPrivateLinuxShim(repoRoot)
let lateShim = buildPrivateLinuxShimWithFlags(repoRoot,
  ["-d:ioMonLinkerLacksInitFirst"])
putEnv("IO_MON_TEST_FIRST_IN", "from outside")
let command = @[program, plugin, input]

proc bare(command = command; preload = ""): string =
  let ran = execCmdEx("env -u LD_PRELOAD " &
    (if preload.len > 0: "LD_PRELOAD=" & quoteShell(preload) & " " else: "") &
    command.mapIt(quoteShell(it)).join(" "))
  doAssert ran.exitCode == 0, ran.output
  ran.output

type Run = tuple[output: string; complete: MonitorCompleteness;
                 records: seq[MonitorRecord]]
var runs = 0
proc monitored(lib: string; env: seq[(string, string)] = @[];
               command = command): Run =
  ## The program under `lib`, its output through a file so that nothing of
  ## the launcher's is mixed in.
  inc runs
  let outFile = work / ("out-" & $runs)
  putEnv("REPRO_MONITOR_SHIM_LIB", lib)
  var request: FsSnoopRequest
  request.command = @["/bin/sh", "-c", "exec \"$@\" > \"$0\"", outFile] &
    command
  request.env = env
  request.depFilePath = work / ("run-" & $runs & ".iomon")
  request.streamMode = fsoNone
  let observed = runMonitored(request)
  checkpoint("monitored: exit=" & $observed.exitCode & " completeness=" &
    $observed.completeness)
  for record in observed.records:
    if record.kind == mrEventLoss: checkpoint("  loss: " & record.detail)
  doAssert observed.exitCode == 0
  (readFile(outFile), observed.completeness, observed.records)

suite "io-mon Linux: the shim is initialised first":
  test "the program really reads what its C runtime set up":
    let text = bare()
    checkpoint(text)
    for label in ["start-up library", "main", "loaded library"]:
      check text.splitLines().anyIt(it.startsWith(label & ": argc=3 argv0=" &
        program & " argv2=" & input & " same-environ=1 IN=") and
        " name=" & program & " short=program alpha=1 " in it)
    check "read=first input library=1" in text

  test "it reads the same with the shim initialised first, and the capture is complete":
    let run = monitored(shim)
    check run.output == bare()
    check run.records.anyIt(it.kind != mrEventLoss and it.path == input)
    check run.complete == mcComplete

  test "and with a shim initialised last":
    check monitored(lateShim).output == bare()

  test "and beside another object that asks for the first place":
    check monitored(shim, @[("LD_PRELOAD", rival)]).output == bare()

  for (name, define) in [("open", "HOOK_OPEN"), ("dlopen", "HOOK_DLOPEN"),
                         ("pthread_mutex_init", "HOOK_MUTEX"),
                         ("malloc", "HOOK_MALLOC")]:
    test "beside a library whose own constructor sets up its " & name & ":" &
        " the shim waits, and records the program":
      let hook = work / ("hook-" & name & ".so")
      compile("-shared", "-fPIC", "-O1", "-D" & define, work / "hook.c",
        "-o", hook, "-ldl")
      # `program`'s library allocates in its constructor, before the hook
      # library is set up, so it cannot run beside the malloc one at all.
      let command = if name == "malloc": @[ownEnviron, input] else: command
      let run = monitored(shim, @[("LD_PRELOAD", hook)], command)
      check run.output == bare(command, hook)
      check run.records.anyIt(it.kind != mrEventLoss and it.path == input)
      # The shim follows a library that hooks `open`, and does not hook what the
      # last two define. It cannot follow one that hooks `dlopen`: it reports the
      # definition and the lookup, and nothing else.
      let losses = run.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail)
      if name == "dlopen":
        check run.complete == mcIncomplete
        let expected = ["hook library behind the shim: " & hook &
          " defines dlopen", "hook library beside the shim: looked up dlopen"]
        for loss in expected:
          check losses.anyIt(loss in it)
        for loss in losses:
          check expected.anyIt(it in loss)
      else:
        check run.complete == mcComplete
        check losses.len == 0

  test "a program with an environ of its own reads what it does unmonitored":
    let command = @[ownEnviron, input]
    check bare(command).startsWith("own=null IN=from outside read=first input")
    let run = monitored(shim, command = command)
    check run.output == bare(command)
    check run.records.anyIt(it.kind != mrEventLoss and it.path == input)
    check run.complete == mcComplete

  when defined(amd64):
    test "an executable with an allocator of its own does not make the shim wait":
      # As rustc's official build, which links jemalloc.
      let exe = work / "own-malloc"
      writeFile(work / "own_malloc.c", readFile(work / "own_environ.c") & """
#include <string.h>
static char pool[1 << 22];
static size_t used;
void *malloc(size_t size) {
  used = (used + 15) & ~(size_t)15;
  void *at = pool + used;
  used += size;
  return used <= sizeof pool ? at : NULL;
}
void free(void *at) { (void)at; }
void *calloc(size_t n, size_t size) { return malloc(n * size); }
void *realloc(void *old, size_t size) {
  char *at = malloc(size);
  if (at != NULL && old != NULL)
    for (size_t i = 0; i < size && (char *)old + i < at; ++i)
      at[i] = ((char *)old)[i];
  return at;
}
""")
      # A library with raw sites and a constructor of its own: complete only
      # when the shim came first.
      writeFile(work / "sites.c", """
long raw_getpid(void);
static long own;
__attribute__((constructor)) static void init(void) { own = raw_getpid(); }
long raw_getpid(void) {
  long result;
  __asm__ volatile("syscall" : "=a"(result) : "0"(39L)
                   : "rcx", "r11", "memory");
  return result;
}
""")
      compile("-shared", "-fPIC", "-O1", work / "sites.c", "-o",
        work / "libsites.so")
      compile("-O1", "-rdynamic", work / "own_malloc.c", "-o", exe,
        "-L" & work, "-Wl,--no-as-needed", "-lsites", "-Wl,-rpath," & work)
      let command = @[exe, input]
      let run = monitored(shim, command = command)
      check run.output == bare(command)
      check run.complete == mcComplete
      check monitored(lateShim, command = command).complete == mcIncomplete

    test "a ThreadSanitizer program starts, and is recorded":
      # clang links its run-time into the program, which sets it up from
      # .preinit_array: after a shim that comes first.
      let clang = findExe("clang")
      if clang.len == 0:
        skip()
      else:
        let exe = work / "tsan"
        let source = work / "own_environ.c"
        let built = execCmdEx(quoteShell(clang) & " -fsanitize=thread -O1 " &
          quoteShell(source) & " -o " & quoteShell(exe))
        checkpoint(built.output)
        require built.exitCode == 0
        let command = @[exe, input]
        let run = monitored(shim, command = command)
        check run.output == bare(command)
        check run.records.anyIt(it.kind != mrEventLoss and it.path == input)
        # The shim waits, and the run-time's own raw system calls come first.
        check run.complete == mcIncomplete

    test "a read in the executable's .preinit_array is recorded, or a loss":
      let exe = work / "preinit"
      writeFile(work / "preinit.c", """
#include <stdio.h>
#include <stdlib.h>
static long call(long number, long a, long b, long c) {
  long result;
  __asm__ volatile("syscall" : "=a"(result)
                   : "0"(number), "D"(a), "S"(b), "d"(c)
                   : "rcx", "r11", "memory");
  return result;
}
static char seen[64];
static void before(int argc, char **argv, char **envp) {
  (void)argc; (void)envp;
  long fd = call(2, (long)argv[1], 0, 0);
  call(0, fd, (long)seen, sizeof seen - 1);
  call(3, fd, 0, 0);
}
__attribute__((section(".preinit_array"), used))
static void (*entry)(int, char **, char **) = before;
int main(void) { printf("preinit=%s\n", seen); return 0; }
""")
      compile("-O1", work / "preinit.c", "-o", exe)
      let command = @[exe, input]
      let first = monitored(shim, command = command)
      check first.output == bare(command)
      check first.complete == mcComplete
      check first.records.anyIt(it.kind == mrFileRead and it.path == input)
      # A late shim, and one that waits for a hook library, come after it.
      check monitored(lateShim, command = command).complete == mcIncomplete
      let hook = work / "hook-open.so"
      let waiting = monitored(shim, @[("LD_PRELOAD", hook)], command)
      check waiting.output == bare(command, hook)
      check waiting.complete == mcIncomplete

    test "a waiting shim that no start code reaches leaves the capture incomplete":
      let exe = work / "no-start"
      compile("-O1", "-nostartfiles", work / "no_start.c", "-o", exe)
      let hook = work / "hook-open.so"
      let run = monitored(shim, @[("LD_PRELOAD", hook)], @[exe])
      check run.output == bare(@[exe], hook)
      check run.complete == mcIncomplete

removeDir(work)
