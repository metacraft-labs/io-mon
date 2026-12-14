## Linux: a live test runs without an interposer that puts itself back into
## every child, even when the test was started inside an agent session.
##
## THE DEFECT. In an agent-harbor session every process carries agent-harbor's
## command-trace shim (`libah_command_trace_shim.so`), and that shim adds
## itself to the `LD_PRELOAD` of every child again, whatever environment the
## parent passed. io-mon's `unmonitored_env` removes `LD_PRELOAD` for a bare
## control, but the shim came back, so "bare" controls were not bare and
## monitored runs had two interposers. Eleven tests in seven files failed on
## that alone in an agent session, and passed once the shim was gone: the
## shim's `close` hook re-entered the allocator host's lock, its `connect`
## hook deadlocked under the loader lock and crashed on an unreadable
## address, and its own I/O showed up as evidence that differed between
## launch paths. `tests/helpers/foreign_preload_isolation.nim` re-execs the
## test without it; this file grades that module.
##
## WHAT THIS TEST GRADES. A probe program (`tests/helpers/
## foreign_preload_probe.nim`) built with the module (as every live test is)
## and without it (the control) reports whether the foreign library is mapped
## into itself and into a child it starts with `LD_PRELOAD` removed:
##   1. `t_the_stand_in_propagates_without_isolation`: the control's child
##      still has the library mapped. This proves the stand-in recreates the
##      condition; without it the other cases would pass vacuously.
##   2. `t_isolation_removes_a_self_propagating_preload`: with the module,
##      neither the probe nor its child has it mapped, another `LD_PRELOAD`
##      entry the test chose is kept, and the module's hop counter is gone.
##   3. `t_isolation_refuses_a_preload_it_cannot_remove`: a stand-in that
##      ignores agent-harbor's switch makes the probe stop with a message
##      after the bounded number of re-execs instead of running.
##   4. `t_isolation_removes_the_real_agent_harbor_shim`: the same as (2)
##      with the real shim, when this test was started with one loaded.
##      Skipped, saying so, where agent-harbor is not installed (CI).
##
## Mocks: the stand-in in (1)-(3) imitates the one property of agent-harbor's
## shim that matters here, re-adding itself to `LD_PRELOAD` at exec and
## `posix_spawn` unless `AH_CMDTRACE_DISABLE_AUTO_PROPAGATION` was set when
## it was initialised (agent-harbor `crates/ah-command-trace-shim/src/lib.rs`,
## `compute_init_decisions`). It is justified because CI hosts do not have
## agent-harbor installed. Case (4) runs the real shim wherever it exists, so
## the stand-in cannot drift from it unnoticed on the hosts where the problem
## occurs.
import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, unittest]
import std/[sequtils, tempfiles]
import io_mon
import build_test_cli
import build_test_shim
import monitor_image_list
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  probeSrc = repoRoot / "tests" / "helpers" / "foreign_preload_probe.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const standInSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;
static int propagate;
static char self_path[4096];

__attribute__((constructor)) static void standin_init(void) {
#ifdef IGNORE_SWITCH
  propagate = 1;
#else
  propagate = getenv("AH_CMDTRACE_DISABLE_AUTO_PROPAGATION") == NULL;
#endif
  Dl_info info;
  if (dladdr((void *)standin_init, &info) && info.dli_fname)
    strncpy(self_path, info.dli_fname, sizeof(self_path) - 1);
}

/* The environment the child gets: the caller's, with this library first in
   LD_PRELOAD. Leaked on success, like the image that made it. */
static char **with_self(char *const envp[]) {
  if (!propagate || self_path[0] == 0) return (char **)envp;
  size_t n = 0;
  const char *old = NULL;
  for (; envp[n]; n++)
    if (strncmp(envp[n], "LD_PRELOAD=", 11) == 0) old = envp[n] + 11;
  char **out = calloc(n + 2, sizeof(char *));
  size_t len = strlen(self_path) + 12 + (old ? strlen(old) + 1 : 0);
  char *preload = malloc(len);
  strcpy(preload, "LD_PRELOAD=");
  strcat(preload, self_path);
  if (old && old[0]) { strcat(preload, ":"); strcat(preload, old); }
  size_t j = 0;
  out[j++] = preload;
  for (size_t i = 0; i < n; i++)
    if (strncmp(envp[i], "LD_PRELOAD=", 11) != 0) out[j++] = envp[i];
  out[j] = NULL;
  return out;
}

int execve(const char *path, char *const argv[], char *const envp[]) {
  int (*real)(const char *, char *const[], char *const[]) = dlsym(RTLD_NEXT, "execve");
  return real(path, argv, with_self(envp));
}
int execv(const char *path, char *const argv[]) {
  return execve(path, argv, environ);
}
int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
  int (*real)(pid_t *, const char *, const posix_spawn_file_actions_t *,
              const posix_spawnattr_t *, char *const[], char *const[]) =
      dlsym(RTLD_NEXT, "posix_spawn");
  return real(pid, path, fa, attr, argv, with_self(envp));
}
int posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *fa,
                 const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
  int (*real)(pid_t *, const char *, const posix_spawn_file_actions_t *,
              const posix_spawnattr_t *, char *const[], char *const[]) =
      dlsym(RTLD_NEXT, "posix_spawnp");
  return real(pid, file, fa, attr, argv, with_self(envp));
}
"""

const keepSource = """
int foreign_preload_isolation_keep_marker(void) { return 1; }
"""

proc buildLibrary(dir, name, source: string; defines: seq[string] = @[]):
    string =
  ## Builds `source` as the shared library `<dir>/<name>`. The stand-in is
  ## named like agent-harbor's shim, the file name the module looks for.
  createDir(dir)
  result = dir / name
  let src = dir / (name & ".c")
  writeFile(src, source)
  var args = @["-shared", "-fPIC", "-O1", src, "-o", result, "-ldl"]
  for d in defines: args.add "-D" & d
  let built = run(getEnv("CC", "cc"), args)
  checkpoint(name & " cc: " & built.output)
  doAssert built.code == 0, built.output

proc buildProbe(work: string; isolate: bool): string =
  result = work / (if isolate: "probe-isolated" else: "probe-control")
  var args = @["c", "--hints:off", "--warnings:off",
    "--path:" & (repoRoot / "tests" / "helpers"),
    "--nimcache:" & (result & "-nimcache"), "--out:" & result]
  if isolate: args.add "-d:isolate"
  args.add probeSrc
  let built = run("nim", args)
  checkpoint("probe build: " & built.output)
  doAssert built.code == 0, built.output

proc probeEnv(preload: string): StringTableRef =
  ## This process's environment with `preload` as `LD_PRELOAD`, and without
  ## agent-harbor's switch: this test's own isolation set it, and a probe
  ## started with it would never propagate the library under test.
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs():
    if k notin ["LD_PRELOAD", AgentHarborDisablePropagationEnv,
                IsolationHopsEnv]:
      result[k] = v
  result["LD_PRELOAD"] = preload

proc roleLine(output, role: string): string =
  for line in output.splitLines():
    if line.startsWith(role & " "):
      return line
  ""

suite "live tests run without a self-propagating foreign preload":
  let work = getTempDir() / ("io-mon-foreign-preload-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let standIn = buildLibrary(work / "standin", AgentHarborShimName,
    standInSource)
  let stubborn = buildLibrary(work / "stubborn", AgentHarborShimName,
    standInSource, @["IGNORE_SWITCH"])
  let keep = buildLibrary(work / "keep", "libkeep_preload.so", keepSource)
  let control = buildProbe(work, isolate = false)
  let isolated = buildProbe(work, isolate = true)

  test "t_the_stand_in_propagates_without_isolation":
    let r = run(control, @[AgentHarborShimName], probeEnv(standIn))
    checkpoint("control (exit " & $r.code & "):\n" & r.output)
    check r.code == 0
    check "mapped=1" in roleLine(r.output, "self")
    # The child was given an environment without LD_PRELOAD and still has
    # the library: the condition every live test met in an agent session.
    check "mapped=1" in roleLine(r.output, "child")

  test "t_isolation_removes_a_self_propagating_preload":
    let r = run(isolated, @[AgentHarborShimName, keep.extractFilename],
      probeEnv(standIn & ":" & keep))
    checkpoint("isolated (exit " & $r.code & "):\n" & r.output)
    check r.code == 0
    let self = roleLine(r.output, "self")
    let child = roleLine(r.output, "child")
    check "mapped=0" in self
    check "mapped=0" in child
    # The entry the test chose stays where it was put.
    check "keep=1" in self
    check ("preload=[" & keep & "]") in self
    check "hops=unset" in self
    check "hops=unset" in child

  test "t_isolation_refuses_a_preload_it_cannot_remove":
    let r = run(isolated, @[AgentHarborShimName], probeEnv(stubborn))
    checkpoint("stubborn (exit " & $r.code & "):\n" & r.output)
    check r.code != 0
    check "is still mapped after 2 re-execs" in r.output
    check roleLine(r.output, "self") == ""

  test "t_isolation_removes_the_real_agent_harbor_shim":
    let real = removedForeignPreload
    if real.len == 0 or not fileExists(real):
      checkpoint("this test was not started with agent-harbor's " &
        "command-trace shim loaded, so the real shim cannot be graded here")
      skip()
    else:
      let bare = run(control, @[AgentHarborShimName], probeEnv(real))
      checkpoint("real shim, control (exit " & $bare.code & "):\n" & bare.output)
      check "mapped=1" in roleLine(bare.output, "child")
      let r = run(isolated, @[AgentHarborShimName], probeEnv(real))
      checkpoint("real shim, isolated (exit " & $r.code & "):\n" & r.output)
      check r.code == 0
      check "mapped=0" in roleLine(r.output, "self")
      check "mapped=0" in roleLine(r.output, "child")

  removeDir(work)

# ----------------------------------------------------------------------
# The C-runtime anchor-preload block (SEC-818), folded in from
# test_io_mon_c_runtime_anchor_preload.nim:
# it needs the same isolation from an outer monitor as this program, and
# one isolated program keeps the CI inventory unchanged.
when defined(amd64):
  # The probe and the self-check use x86-64 `syscall` instructions.
  block cRuntimeAnchorPreload:
    # Linux: a preload that defines every name the shim locates the C runtime
    # by never makes the shim patch the real C runtime (SEC-818).
    #
    # The shim leaves the C runtime unpatched: its own calls reach the kernel
    # through it, and the trap handler returns through its signal restorer. It
    # locates the C runtime from the addresses the loader bound, while relocating
    # the shim, for `getpid`, `getppid` and `sched_yield`. A preload loaded after
    # the shim that defines all three (each forwarding through RTLD_NEXT, as an
    # interposer does) captures all three bindings. The shim took that preload
    # as the C runtime, patched the real libc as an ordinary image during its
    # own first scan, and trapped forever in libc's restorer: the monitored
    # program died of SIGSEGV before main.
    #
    # Now:
    #   - an image the anchors lead to counts only when the launcher listed it,
    #     else the C runtime is not identified, nothing is patched, and the loss
    #     names the image (the capture is incomplete, the program runs);
    #   - when the launcher lists such a preload too, another image in the
    #     process (the real libc) also defines every anchor name: ambiguous, so
    #     again nothing is patched and the loss names both;
    #   - a site in the shim's own image, or on the page of the restorer its own
    #     signal handlers return through, is never patched.
    # The probe reads libc's own code and reports whether any of it was patched
    # (an `int3` before a `05`). It reads after the LAST scan the shim makes
    # before the read: its own `dlopen` of libc (RTLD_NOLOAD) goes through the
    # shim's `dlopen` hook, whose scan finishes before the call returns, and the
    # probe is a single thread, so nothing patches between the read and that
    # scan.
    #
    # NO MOCKS: real gcc-built preload and program, the real shim and loader,
    # `io-mon run`. x86-64 (the probe's raw site and the byte check are x86-64).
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
    #include <sys/mman.h>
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
      /* A page of code made at run time (JIT): mov eax, SYS_getpid; syscall;
       * ret. The shim scans it when it becomes executable. */
      unsigned char *jit = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (jit == MAP_FAILED) return 11;
      static const unsigned char code[] = {0xb8, SYS_getpid, 0, 0, 0, 0x0f, 0x05,
                                           0xc3};
      memcpy(jit, code, sizeof code);
      if (mprotect(jit, 4096, PROT_READ | PROT_EXEC) != 0) return 12;
      printf("jit-getpid-ok=%d\n", ((long (*)(void))jit)() == (long)getpid());
      /* After the page ran: its `syscall` (offset 5) is still itself, not
       * an int3, and libc's bytes are still the file's. */
      printf("jit-site-patched=%d\n", jit[5] == 0xcc);
      printf("libc-getppid-patched-after=%d\n", gp != NULL && patched(gp, 32));
      printf("libc-restorer-patched-after=%d\n",
             k.restorer != NULL && patched((const unsigned char *)k.restorer, 16));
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

    static void on_usr1(int sig) { (void)sig; }

    /* A raw getpid in the program's own code: the shim patches it, which is
     * when it installs its trap-signal handler (and with it the restorer the
     * guard protects). Before any site is patched, the trap signal keeps its
     * default disposition. */
    static long raw_getpid(void) {
      long r;
      __asm__ volatile("syscall" : "=a"(r) : "0"((long)SYS_getpid)
                       : "rcx", "r11", "memory");
      return r;
    }

    int main(void) {
      if (raw_getpid() <= 0) return 10;
      int (*forbidden)(unsigned long) = (int (*)(unsigned long))dlsym(
          RTLD_DEFAULT, "repro_shim_selfcheck_site_forbidden");
      if (forbidden == NULL) return 9;
      /* The restorer libc gives every handler it installs (the one the shim's
       * own handlers return through too), read back for SIGUSR1: the trap
       * signal's own action is the program's virtual view here, which the shim
       * answers itself. */
      struct sigaction sa;
      memset(&sa, 0, sizeof sa);
      sa.sa_handler = on_usr1;
      if (sigaction(SIGUSR1, &sa, NULL) != 0) return 8;
      struct kact k;
      memset(&k, 0, sizeof k);
      if (syscall(SYS_rt_sigaction, SIGUSR1, NULL, &k, 8) != 0) return 7;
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
      printf("restorer-known=%d\n", k.restorer != NULL);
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
        # The C runtime the shim chose is the probe's libc: its exemption is
        # reported in-band. And the raw open, through a patched site of the
        # probe's own, is recorded.
        let libc = toolchainRuntimeOf(probe).filterIt(it.endsWith("libc.so.6"))
        check libc.len == 1
        if libc.len == 1:
          check r.dep.records.anyIt(it.kind == mrCapabilityGap and
            exemptionPrefix(libc[0]) in it.detail)
        check r.output.line("raw-open").parseInt >= 0
        check r.dep.records.anyIt(it.kind == mrFileOpen and it.path == input)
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
        # The JIT page made after start-up is not patched either: no site is
        # patched before the C runtime is found, on any path.
        check r.output.line("jit-getpid-ok") == "1"
        check r.output.line("jit-site-patched") == "0"
        check r.output.line("libc-getppid-patched-after") == "0"
        check r.output.line("libc-restorer-patched-after") == "0"
        check r.dep.records.anyIt(it.kind == mrEventLoss and
          "reached before the C runtime was found" in it.detail)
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
        check r.output.line("restorer-known") == "1"
        check r.output.line("restorer") == "1"

      test "a production shim does not carry the self-check entry point":
        check "repro_shim_selfcheck_site_forbidden" notin readFile(shimLib)
        check "repro_shim_selfcheck_site_forbidden" in readFile(selfCheckShim)
