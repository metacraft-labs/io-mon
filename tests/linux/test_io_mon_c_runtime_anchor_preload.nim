## Linux: a preload that defines every name the shim locates the C runtime
## by never makes the shim patch the real C runtime (SEC-818).
##
## The shim leaves the C runtime unpatched: its own calls reach the kernel
## through it, and the trap handler returns through its signal restorer. It
## locates the C runtime from the addresses the loader bound, while relocating
## the shim, for `getpid`, `getppid` and `sched_yield`. A preload loaded after
## the shim that defines all three (each forwarding through RTLD_NEXT, as an
## interposer does) captures all three bindings. The shim took that preload
## as the C runtime, patched the real libc as an ordinary image during its
## own first scan, and trapped forever in libc's restorer: the monitored
## program died of SIGSEGV before main.
##
## Now:
##   - an image the anchors lead to counts only when the launcher listed it,
##     else the C runtime is not identified, nothing is patched, and the loss
##     names the image (the capture is incomplete, the program runs);
##   - when the launcher lists such a preload too, another image in the
##     process (the real libc) also defines every anchor name: ambiguous, so
##     again nothing is patched and the loss names both;
##   - a site in the shim's own image, or on the page of the restorer its own
##     signal handlers return through, is never patched.
## The probe reads libc's own code and reports whether any of it was patched
## (an `int3` before a `05`). It reads after the LAST scan the shim makes
## before the read: its own `dlopen` of libc (RTLD_NOLOAD) goes through the
## shim's `dlopen` hook, whose scan finishes before the call returns, and the
## probe is a single thread, so nothing patches between the read and that
## scan.
##
## NO MOCKS: real gcc-built preload and program, the real shim and loader,
## `io-mon run`. x86-64 (the probe's raw site and the byte check are x86-64).

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
            unittest]

import io_mon
import build_test_cli
import build_test_shim
import monitor_image_list
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const hookSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sched.h>
#include <sys/types.h>
#include <unistd.h>

static void *(*real_dlsym)(void *, const char *);

static void *next(const char *name) {
  static const char *const versions[] = {"GLIBC_2.34", "GLIBC_2.2.5", NULL};
  for (int i = 0; versions[i] != NULL && real_dlsym == NULL; ++i)
    real_dlsym = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym",
                                                         versions[i]);
  return real_dlsym(RTLD_NEXT, name);
}
pid_t getpid(void) { return ((pid_t (*)(void))next("getpid"))(); }
pid_t getppid(void) { return ((pid_t (*)(void))next("getppid"))(); }
int sched_yield(void) { return ((int (*)(void))next("sched_yield"))(); }
"""

const probeSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A raw open in the program's own code: once the shim patches any program
 * site, it also guards the trap signal (the pass over listed images). */
static long raw_open(const char *path) {
  long fd;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall"
                   : "=a"(fd)
                   : "0"((long)SYS_openat), "D"((long)-100), "S"(path),
                     "d"((long)0), "r"(r10)
                   : "rcx", "r11", "memory");
  return fd;
}

/* Whether the code at `p` holds a patched site (`cc 05`) in its first n. */
static int patched(const unsigned char *p, int n) {
  for (int i = 0; i + 1 < n; ++i)
    if (p[i] == 0xcc && p[i + 1] == 0x05) return 1;
  return 0;
}

struct kact { void *handler; unsigned long flags; void *restorer;
              unsigned long mask; };
static void on_usr1(int sig) { (void)sig; }

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
  if (libc == NULL) return 3;
  /* libc's own getppid (not the preload's): a `syscall` within its first
   * bytes. */
  const unsigned char *gp = (const unsigned char *)dlsym(libc, "getppid");
  /* The restorer libc gives a handler: read back from the kernel. */
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_usr1;
  if (sigaction(SIGUSR1, &sa, NULL) != 0) return 4;
  struct kact k;
  memset(&k, 0, sizeof k);
  if (syscall(SYS_rt_sigaction, SIGUSR1, NULL, &k, 8) != 0) return 5;
  printf("libc-getppid-patched=%d\n", gp != NULL && patched(gp, 32));
  printf("libc-restorer-patched=%d\n",
         k.restorer != NULL && patched((const unsigned char *)k.restorer, 16));
  long fd = raw_open(argv[1]);
  if (fd >= 0) close((int)fd);
  printf("raw-open=%ld\n", fd);
  return 0;
}
"""

# Asks a self-check shim (built with -d:ioMonShimSelfCheck) whether its site
# guard refuses the shim's own text and its trap handler's restorer, and
# allows a libc function off the restorer pages.
const selfCheckSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

struct kact { void *handler; unsigned long flags; void *restorer;
              unsigned long mask; };

int main(void) {
  int (*forbidden)(unsigned long) = (int (*)(unsigned long))dlsym(
      RTLD_DEFAULT, "repro_shim_selfcheck_site_forbidden");
  if (forbidden == NULL) return 9;
  Dl_info shim;
  if (!dladdr((void *)forbidden, &shim)) return 8;
  struct kact k;
  memset(&k, 0, sizeof k);
  if (syscall(SYS_rt_sigaction, SIGTRAP, NULL, &k, 8) != 0) return 7;
  Dl_info handler;
  int in_shim = k.handler != NULL && dladdr(k.handler, &handler) &&
                handler.dli_fbase == shim.dli_fbase;
  unsigned long rpage = (unsigned long)k.restorer & ~4095UL;
  void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
  if (libc == NULL) return 6;
  static const char *const names[] = {"getppid", "fopen", "qsort", "strtok",
                                      NULL};
  unsigned long far = 0;
  for (int i = 0; names[i] != NULL && far == 0; ++i) {
    unsigned long a = (unsigned long)dlsym(libc, names[i]);
    if (a != 0 && !(a >= rpage && a < rpage + 8192)) far = a;
  }
  printf("handler-in-shim=%d\n", in_shim);
  printf("shim-text=%d\n", forbidden((unsigned long)forbidden));
  printf("restorer=%d\n", forbidden((unsigned long)k.restorer));
  printf("libc-far=%d\n", far != 0 ? forbidden(far) : -9);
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
    code = -1
  let output = p.outputStream.readAll()
  p.close()
  (output, code)

proc envWith(extra: openArray[(string, string)]): StringTableRef =
  result = unmonitoredEnv()
  for (key, value) in extra: result[key] = value

proc line(output, key: string): string =
  for candidate in output.splitLines():
    if candidate.startsWith(key & "="):
      return candidate[key.len + 1 .. ^1]
  "(missing)"

const Unidentified = "C runtime could not be identified"

suite "io-mon Linux: a preload defining the C runtime's anchor names":
  let work = createTempDir("io-mon-anchor-preload-", "")
  let cc = getEnv("CC", "cc")
  let input = work / "input.txt"
  writeFile(input, "read through a raw open\n")
  writeFile(work / "hook.c", hookSource)
  writeFile(work / "probe.c", probeSource)
  writeFile(work / "selfcheck.c", selfCheckSource)
  let hook = work / "libforeign_anchors.so"
  let probe = work / "probe"
  let selfCheck = work / "selfcheck"
  for args in [@["-shared", "-fPIC", work / "hook.c", "-o", hook, "-ldl"],
               @[work / "probe.c", "-o", probe, "-ldl"],
               @[work / "selfcheck.c", "-o", selfCheck, "-ldl"]]:
    let built = run(cc, args)
    checkpoint(built.output)
    require built.code == 0

  let shimLib = buildPrivateLinuxShim(repoRoot)
  let selfCheckShim = buildPrivateLinuxShimWithFlags(repoRoot,
    ["-d:ioMonShimSelfCheck"])
  let snoopBin = buildTestCli(repoRoot)

  proc monitored(tag: string; preload: string;
                 cliArgs: seq[string] = @[]):
      tuple[output: string; code: int; dep: MonitorDepFile] =
    let depfile = work / (tag & ".iomon")
    var env = @[("REPRO_MONITOR_SHIM_LIB", shimLib)]
    if preload.len > 0: env.add ("LD_PRELOAD", preload)
    let r = run(snoopBin, @["run", "--depfile", depfile] & cliArgs &
      @["--", probe, input], envWith(env))
    checkpoint(tag & " (exit " & $r.code & "): " & r.output)
    result.output = r.output
    result.code = r.code
    if fileExists(depfile):
      result.dep = readMonitorDepFile(depfile)
      # The C runtime the shim settled on, as its losses report it.
      for rec in result.dep.records:
        if rec.kind == mrEventLoss:
          checkpoint(tag & " loss: " & rec.detail)

  test "control: without the preload the capture is complete":
    let r = monitored("control", "")
    check r.code == 0
    check r.output.line("libc-getppid-patched") == "0"
    check r.output.line("libc-restorer-patched") == "0"
    check r.dep.completeness == mcComplete

  test "a preload defining every anchor name: not taken, nothing patched":
    let r = monitored("preload", hook)
    # The program runs (it died of SIGSEGV before main when the shim took
    # the preload as the C runtime).
    check r.code == 0
    check r.output.line("libc-getppid-patched") == "0"
    check r.output.line("libc-restorer-patched") == "0"
    check r.dep.records.anyIt(it.kind == mrEventLoss and
      Unidentified in it.detail and hook in it.detail and
      "not on the launcher's image list" in it.detail)
    # The launcher, started under the same preload, still lists the real
    # libc and never the preload: the preload is not exempted, and is
    # recorded as inherited.
    check not r.dep.records.anyIt(it.kind == mrCapabilityGap and
      exemptionPrefix(hook) in it.detail)
    check r.dep.records.anyIt(it.kind == mrCapabilityGap and
      ("launcher inherited preloads: " & hook) in it.detail)
    check r.dep.completeness == mcIncomplete

  test "the same preload, listed: ambiguous with libc, nothing patched":
    let r = monitored("listed", hook, cliArgs = @["--exempt-image", hook])
    check r.code == 0
    check r.output.line("libc-getppid-patched") == "0"
    check r.output.line("libc-restorer-patched") == "0"
    check r.dep.records.anyIt(it.kind == mrEventLoss and
      Unidentified in it.detail and hook in it.detail and
      "libc.so.6" in it.detail and
      "another image also defines every anchor name" in it.detail)
    check r.dep.completeness == mcIncomplete

  test "the site guard refuses the shim's own text and its restorer":
    # Asked directly, through the self-check shim's test-only entry point.
    let r = run(snoopBin, @["run", "--depfile", work / "selfcheck.iomon",
      "--", selfCheck], envWith([("REPRO_MONITOR_SHIM_LIB", selfCheckShim)]))
    checkpoint("selfcheck (exit " & $r.code & "): " & r.output)
    check r.code == 0
    check r.output.line("shim-text") == "1"
    check r.output.line("libc-far") == "0"
    # The restorer is protected when the trap handler is the shim's.
    check r.output.line("handler-in-shim") == "1"
    check r.output.line("restorer") == "1"

  test "a production shim does not carry the self-check entry point":
    check "repro_shim_selfcheck_site_forbidden" notin readFile(shimLib)
    check "repro_shim_selfcheck_site_forbidden" in readFile(selfCheckShim)
