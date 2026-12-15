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
    # once located the C runtime only from the addresses the loader bound,
    # while relocating the shim, for `getpid`, `getppid` and `sched_yield`. A
    # preload loaded after the shim that defines all three (each forwarding
    # through RTLD_NEXT, as an interposer does) captures all three bindings.
    # The shim took that preload as the C runtime, patched the real libc as an
    # ordinary image during its own first scan, and trapped forever in libc's
    # restorer: the monitored program died of SIGSEGV before main.
    #
    # Now:
    #   - the C runtime is located from the launcher's list first: libc's own
    #     object answers for itself, so with the preload unlisted libc is the
    #     C runtime, the program's sites (the JIT page included) are patched
    #     and libc's are not, and the capture is complete;
    #   - when the launcher lists such a preload too, two listed files hold:
    #     the C runtime is not identified, nothing is patched, and the loss
    #     names both;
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
      # No -ldl: the dl functions are in libc (glibc 2.34+), and libdl.so.2's
      # own initializer would be weighed against the preload's raw site.
      for args in [@["-shared", "-fPIC", work / "hook.c", "-o", hook],
                   @[work / "probe.c", "-o", probe],
                   @[work / "selfcheck.c", "-o", selfCheck]]:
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

      test "a preload defining every anchor name: libc from the list, the preload never taken":
        let r = monitored("preload", hook)
        # The program runs (it died of SIGSEGV before main when the shim took
        # the preload as the C runtime and patched libc).
        check r.code == 0
        check r.output.line("libc-getppid-patched") == "0"
        check r.output.line("libc-restorer-patched") == "0"
        # libc is located from the launcher's list (its own object's answers
        # hold); the preload, unlisted, is never the C runtime.
        let libc = toolchainRuntimeOf(probe).filterIt(it.endsWith("libc.so.6"))
        check libc.len == 1
        if libc.len == 1:
          check r.dep.records.anyIt(it.kind == mrCapabilityGap and
            exemptionPrefix(libc[0]) in it.detail and
            ";runtime=c-runtime" in it.detail)
        check not r.dep.records.anyIt(it.kind == mrEventLoss and
          Unidentified in it.detail)
        # The launcher, started under the same preload, lists the real libc
        # and never the preload: the preload is not exempted, and is recorded
        # as inherited.
        check not r.dep.records.anyIt(it.kind == mrCapabilityGap and
          exemptionPrefix(hook) in it.detail)
        check r.dep.records.anyIt(it.kind == mrCapabilityGap and
          ("launcher inherited preloads: " & hook) in it.detail)
        # With the C runtime found, the JIT page made after start-up is
        # patched, and libc still is not.
        check r.output.line("jit-getpid-ok") == "1"
        check r.output.line("jit-site-patched") == "1"
        check r.output.line("libc-getppid-patched-after") == "0"
        check r.output.line("libc-restorer-patched-after") == "0"
        check r.dep.records.anyIt(it.kind == mrFileOpen and it.path == input)
        check r.dep.completeness == mcComplete

      test "the same preload, listed: two listed holders, nothing patched":
        let r = monitored("listed", hook, cliArgs = @["--exempt-image", hook])
        check r.code == 0
        check r.output.line("libc-getppid-patched") == "0"
        check r.output.line("libc-restorer-patched") == "0"
        check r.dep.records.anyIt(it.kind == mrEventLoss and
          Unidentified in it.detail and hook in it.detail and
          "libc.so.6" in it.detail and
          "two listed files each hold the anchor names" in it.detail)
        # The JIT page made after start-up is not patched either: no site is
        # patched before the C runtime is found, on any path.
        check r.output.line("jit-getpid-ok") == "1"
        check r.output.line("jit-site-patched") == "0"
        check r.output.line("libc-getppid-patched-after") == "0"
        check r.output.line("libc-restorer-patched-after") == "0"
        check r.dep.records.anyIt(it.kind == mrEventLoss and
          "reached before the C runtime was found" in it.detail)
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

      removeDir(work)

# ----------------------------------------------------------------------
# The C-runtime-from-the-list block (SEC-818), folded in from
# test_io_mon_c_runtime_from_list.nim:
# it needs the same isolation from an outer monitor as this program, and
# one isolated program keeps the CI inventory unchanged.
block cRuntimeFromList:
  # Linux: the C runtime is located from the launcher's list, trusted only by
  # identity, and a foreign preload after the shim does not change which
  # image it is (SEC-818).
  #
  # The shim leaves the C runtime unpatched, because its own calls reach the
  # kernel through it. It locates it from the list: for each listed file, the
  # loader's `dlsym` answers for `getpid`, `getppid` and `sched_yield` on the
  # object already loaded from that file, accepted only when all three lie in
  # the one mapping that is that listed file and the file's own `.dynsym`
  # defines each name at exactly that address (architecture.md, "Raw Syscall
  # Hooking"). Before this, the shim located it from its own relocation-time
  # bindings of those names, which a preload loaded after the shim captures
  # when it defines one of them, and every such capture graded incomplete.
  #
  # Each foreign preload is given to the monitored program only (the probe
  # re-executes itself with it appended after the shim), never to the io-mon
  # run launcher, unless a case says so: the launcher has its own rules for
  # what it inherits (ownCRuntimeFile).
  #
  # What each case pins, and the mutation it catches:
  #   - the anchors are plain functions in this glibc (an IFUNC would be
  #     refused by the `.dynsym` rule, failing closed);
  #   - an unlisted preload defining all three names is not the C runtime:
  #     libc is, from the list, the preload's raw syscall is trapped and the
  #     capture is complete (anchors alone: incomplete; the relocation
  #     fallback's ambiguity rule applied on the list path: incomplete);
  #   - an interposed `dlsym` answering with an address in the listed loader
  #     is refused (the `.dynsym` check dropped: the loader holds, and is
  #     ambiguous with libc);
  #   - an interposed `dlsym` answering with an unlisted library's own
  #     definitions is refused, and the relocation fallback then finds libc
  #     ambiguous with that library (the identity check dropped: the library
  #     holds on the list path instead, a different loss);
  #   - an interposed `dlsym` answering getpid with its own: never taken, and
  #     the C runtime not identified;
  #   - an interposed `dlsym` answering with its own definitions: unlisted,
  #     the preload is never taken; listed, libc's entry is refused and the
  #     preload holds alone, but libc, listed, defines every anchor name, so
  #     the C runtime is not identified (the listed-only ambiguity check
  #     dropped: the preload is taken); the same when libc's stored answers
  #     are overwritten;
  #   - an agent-harbor-style participant (getpid only), inherited by the
  #     launcher as deployed, listed or not: complete, libc the C runtime;
  #   - the launcher, under a preload whose `dlsym` answers with its own
  #     getpid, lists no C runtime (its file's own DT_SONAME is not
  #     libc.so.6) and records that (the soname check dropped: it lists the
  #     preload, silently);
  #   - the executable is never the C runtime, and the loss names it; on an
  #     unlisted C runtime, where no listed image is left to weigh against it
  #     (the executable check dropped on the list path: it is taken);
  #   - on an unlisted C runtime, a dlsym answering the loader's handle with
  #     an unlisted library's definitions is refused (the identity check
  #     dropped: that library is taken);
  #   - the launcher names its own preloads when the child is given others;
  #   - two listed images that both hold leave the C runtime unidentified
  #     (first-wins: complete);
  #   - a runtime role is reported even after a plain note of the same image;
  #   - libc loaded through a symlinked directory is still located.
  const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

  # A preload with the shape of agent-harbor's: it defines the anchor names
  # and forwards them through RTLD_NEXT. FOREIGN_DLSYM selects an interposed
  # `dlsym` for the anchor names: "loader" answers with an address in the
  # dynamic loader, "decoy" with a library of its own's definitions.
  const hookSource = """
  #define _GNU_SOURCE
  #include <dlfcn.h>
  #include <sched.h>
  #include <stdlib.h>
  #include <string.h>
  #include <sys/syscall.h>
  #include <sys/types.h>
  #include <unistd.h>

  static void *(*real_dlsym)(void *, const char *);

  static void find_real_dlsym(void) {
    if (real_dlsym != NULL) return;
    static const char *const versions[] = {"GLIBC_2.34", "GLIBC_2.17",
                                           "GLIBC_2.2.5", NULL};
    for (int i = 0; versions[i] != NULL && real_dlsym == NULL; ++i)
      real_dlsym = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym",
                                                           versions[i]);
  }

  #ifdef FOREIGN_DEFINES_ANCHORS
  pid_t getpid(void) {
    find_real_dlsym();
    return ((pid_t (*)(void))real_dlsym(RTLD_NEXT, "getpid"))();
  }
  pid_t getppid(void) {
    find_real_dlsym();
    return ((pid_t (*)(void))real_dlsym(RTLD_NEXT, "getppid"))();
  }
  int sched_yield(void) {
    find_real_dlsym();
    return ((int (*)(void))real_dlsym(RTLD_NEXT, "sched_yield"))();
  }
  #endif

  #ifdef FOREIGN_GETPID_ONLY
  /* As an agent-harbor stackable-hooks participant exports it: getpid only,
   * forwarding to the next definition. */
  pid_t getpid(void) {
    find_real_dlsym();
    return ((pid_t (*)(void))real_dlsym(RTLD_NEXT, "getpid"))();
  }
  #endif

  #ifdef FOREIGN_DLSYM
  #if defined(FOREIGN_OWN_GETPID) && !defined(FOREIGN_DEFINES_ANCHORS)
  /* This library's own getpid, which "self" mode answers a getpid lookup with,
   * whatever handle it is asked on. */
  pid_t getpid(void) {
    find_real_dlsym();
    return ((pid_t (*)(void))real_dlsym(RTLD_NEXT, "getpid"))();
  }
  #endif
  static void *decoy;

  static int anchor(const char *name) {
    return strcmp(name, "getpid") == 0 || strcmp(name, "getppid") == 0 ||
           strcmp(name, "sched_yield") == 0;
  }
  /* The decoy is opened on first use, through the loader's own dlopen (the
   * next one after this library, past any interposer before it), so it is
   * there whichever constructor asks first. */
  static void open_decoy(void) {
    const char *path = getenv("FOREIGN_DECOY");
    if (decoy != NULL || path == NULL) return;
    static const char *const versions[] = {"GLIBC_2.34", "GLIBC_2.17",
                                           "GLIBC_2.2.5", NULL};
    void *(*real_dlopen)(const char *, int) = NULL;
    for (int i = 0; versions[i] != NULL && real_dlopen == NULL; ++i)
      real_dlopen = (void *(*)(const char *, int))dlvsym(RTLD_NEXT, "dlopen",
                                                         versions[i]);
    if (real_dlopen != NULL) decoy = real_dlopen(path, RTLD_NOW | RTLD_LOCAL);
  }
  static void *(*real_dlopen_fn)(const char *, int);
  static void find_real_dlopen(void) {
    static const char *const versions[] = {"GLIBC_2.34", "GLIBC_2.17",
                                           "GLIBC_2.2.5", NULL};
    for (int i = 0; versions[i] != NULL && real_dlopen_fn == NULL; ++i)
      real_dlopen_fn = (void *(*)(const char *, int))dlvsym(RTLD_NEXT, "dlopen",
                                                            versions[i]);
  }
  /* "exe" mode: a lookup of the listed executable's path answers with the main
   * program's handle, so the executable's own exports answer for it. */
  void *dlopen(const char *path, int flags) {
    find_real_dlopen();
    const char *exe = getenv("FOREIGN_EXE");
    if (exe != NULL && path != NULL && strcmp(path, exe) == 0 &&
        (flags & RTLD_NOLOAD))
      return real_dlopen_fn(NULL, RTLD_LAZY);
    return real_dlopen_fn(path, flags);
  }
  void *dlsym(void *handle, const char *name) {
    find_real_dlsym();
    const char *mode = getenv("FOREIGN_DLSYM");
    if (mode != NULL && anchor(name) && strcmp(mode, "exe") == 0) {
      find_real_dlopen();
      return real_dlsym(real_dlopen_fn(NULL, RTLD_LAZY), name);
    }
    if (mode != NULL && anchor(name)) {
      /* An export of the dynamic loader on x86_64 and aarch64. */
      if (strcmp(mode, "loader") == 0)
        return real_dlsym(RTLD_DEFAULT, "__tls_get_addr");
      if (strcmp(mode, "decoy") == 0) {
        open_decoy();
        if (decoy != NULL) return real_dlsym(decoy, name);
      }
  #if defined(FOREIGN_OWN_GETPID) || defined(FOREIGN_DEFINES_ANCHORS)
      if (strcmp(mode, "self") == 0 && strcmp(name, "getpid") == 0)
        return (void *)getpid;
  #endif
  #ifdef FOREIGN_DEFINES_ANCHORS
      /* With its own definitions of every anchor name: all three. */
      if (strcmp(mode, "self") == 0 && strcmp(name, "getppid") == 0)
        return (void *)getppid;
      if (strcmp(mode, "self") == 0 && strcmp(name, "sched_yield") == 0)
        return (void *)sched_yield;
  #endif
    }
    return real_dlsym(handle, name);
  }
  #endif

  /* A raw open: recorded only when this library's code is patched. */
  long foreign_raw_open(const char *path) {
    long fd;
  #if defined(__x86_64__)
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall"
                     : "=a"(fd)
                     : "0"((long)SYS_openat), "D"((long)-100), "S"(path),
                       "d"((long)0), "r"(r10)
                     : "rcx", "r11", "memory");
  #elif defined(__aarch64__)
    register long x8 __asm__("x8") = SYS_openat;
    register long x0 __asm__("x0") = -100;
    register long x1 __asm__("x1") = (long)path;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    __asm__ volatile("svc 0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory");
    fd = x0;
  #else
  #error "unsupported architecture"
  #endif
    if (fd >= 0) close((int)fd);
    return fd;
  }
  """

  # Defines the anchor names itself; loaded RTLD_LOCAL by the hook (decoy).
  const decoySource = """
  #include <sys/types.h>
  pid_t getpid(void) { return 1; }
  pid_t getppid(void) { return 1; }
  int sched_yield(void) { return 0; }
  """

  const probeSource = """
  #define _GNU_SOURCE
  #include <dlfcn.h>
  #include <sched.h>
  #include <stdio.h>
  #include <stdlib.h>
  #include <string.h>
  #include <sys/auxv.h>
  #include <sys/syscall.h>
  #include <sys/types.h>
  #include <sys/wait.h>
  #include <unistd.h>

  /* A foreign preload for this program only: a child of this first image
   * executes the program again with it appended after the preloads it was
   * started with (the monitor's shim), so the io-mon run launcher never loads
   * it. A child, not an exec in place: it has a process of its own, so what
   * the shim reports in it is told apart from what it reported in this first
   * image, which runs without the preload. */
  static void late_preload(char **argv) {
    const char *late = getenv("PROBE_LATE_PRELOAD");
    if (late == NULL || late[0] == 0) return;
    const char *now = getenv("LD_PRELOAD");
    static char joined[8192];
    snprintf(joined, sizeof joined, "%s%s%s", now != NULL ? now : "",
             now != NULL && now[0] != 0 ? ":" : "", late);
    setenv("LD_PRELOAD", joined, 1);
    unsetenv("PROBE_LATE_PRELOAD");
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) _exit(9);
    if (child == 0) {
      execv(argv[0], argv);
      _exit(9);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) _exit(9);
    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
  }

  /* A raw open from the executable's own code: recorded only when the
   * program's sites are patched, which needs the C runtime found. */
  static long exe_raw_open(const char *path) {
    long fd;
  #if defined(__x86_64__)
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall"
                     : "=a"(fd)
                     : "0"((long)SYS_openat), "D"((long)-100), "S"(path),
                       "d"((long)0), "r"(r10)
                     : "rcx", "r11", "memory");
  #elif defined(__aarch64__)
    register long x8 __asm__("x8") = SYS_openat;
    register long x0 __asm__("x0") = -100;
    register long x1 __asm__("x1") = (long)path;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    __asm__ volatile("svc 0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory");
    fd = x0;
  #endif
    if (fd >= 0) close((int)fd);
    return fd;
  }

  #ifdef PROBE_ANCHORS
  /* The anchor names, exported by the executable itself (-rdynamic), each a
   * raw system call. */
  static long probe_raw0(long nr) {
    long ret;
  #if defined(__x86_64__)
    __asm__ volatile("syscall" : "=a"(ret) : "0"(nr) : "rcx", "r11", "memory");
  #elif defined(__aarch64__)
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0");
    __asm__ volatile("svc 0" : "=r"(x0) : "r"(x8) : "memory");
    ret = x0;
  #endif
    return ret;
  }
  pid_t getpid(void) { return (pid_t)probe_raw0(SYS_getpid); }
  pid_t getppid(void) { return (pid_t)probe_raw0(SYS_getppid); }
  int sched_yield(void) { return (int)probe_raw0(SYS_sched_yield); }
  #endif

  #ifdef PROBE_COUNTERS
  /* getpid and getppid exported by the executable itself (-rdynamic), each
   * counting its callers: the program below never calls them, so any count
   * is a call from someone else in the process. */
  static long exported_calls;
  pid_t getpid(void) {
    ++exported_calls;
    return (pid_t)syscall(SYS_getpid);
  }
  pid_t getppid(void) {
    ++exported_calls;
    return (pid_t)syscall(SYS_getppid);
  }
  #endif

  int main(int argc, char **argv) {
    if (argc < 2) return 2;
    late_preload(argv);
  #ifdef PROBE_COUNTERS
    printf("own-pid=%ld\nown-ppid=%ld\n", syscall(SYS_getpid),
           syscall(SYS_getppid));
    FILE *f = fopen(argv[1], "r");
    if (f == NULL) return 6;
    char line[64];
    if (fgets(line, sizeof line, f) == NULL) return 7;
    fclose(f);
    printf("exported-calls=%ld\n", exported_calls);
    return 0;
  #endif
    /* The process the checks are judged on: this one, after any late preload. */
    printf("probe-pid=%ld\n", syscall(SYS_getpid));
    if (getpid() <= 0 || getppid() <= 0) return 3;
    sched_yield();
    Dl_info libc;
    if (!dladdr((void *)&fopen, &libc)) return 4;
    printf("libc=%s\n", libc.dli_fname);
    /* qsort: no hook of the shim's, so this names the C runtime the program
     * really runs on, when monitored too. */
    Dl_info runtime;
    if (dladdr((void *)&qsort, &runtime) && runtime.dli_fname)
      printf("libc-qsort=%s\n", runtime.dli_fname);
    Dl_info loader;
    if (dladdr((void *)getauxval(AT_BASE), &loader) && loader.dli_fname)
      printf("loader=%s\n", loader.dli_fname);
    /* The preload's raw open, when the preload is one of this test's. */
    long (*raw_open)(const char *) =
        (long (*)(const char *))dlsym(RTLD_DEFAULT, "foreign_raw_open");
    if (raw_open != NULL) printf("raw-open=%ld\n", raw_open(argv[1]));
    if (argc > 2) printf("exe-raw-open=%ld\n", exe_raw_open(argv[2]));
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

  proc u16(b: string; at: int): int = int(b[at].uint8) or (int(b[at+1].uint8) shl 8)
  proc u32(b: string; at: int): uint64 =
    uint64(b[at].uint8) or (uint64(b[at+1].uint8) shl 8) or
      (uint64(b[at+2].uint8) shl 16) or (uint64(b[at+3].uint8) shl 24)
  proc u64(b: string; at: int): uint64 = u32(b, at) or (u32(b, at + 4) shl 32)

  proc dynsymTypes(path, name: string): seq[int] =
    ## The ELF symbol types (STT_*) of every defined `.dynsym` entry named
    ## `name` in the ELF64 little-endian file at `path`.
    let f = readFile(path)
    doAssert f.len > 64 and f[0 .. 3] == "\x7fELF" and f[4] == '\x02' and
      f[5] == '\x01', path & " is not ELF64 little-endian"
    let shoff = int(u64(f, 0x28))
    let shentsize = u16(f, 0x3a)
    let shnum = u16(f, 0x3c)
    for i in 0 ..< shnum:
      let sh = shoff + i * shentsize
      if u32(f, sh + 4) != 11: continue                    # SHT_DYNSYM
      let symoff = int(u64(f, sh + 0x18))
      let symsize = int(u64(f, sh + 0x20))
      let link = int(u32(f, sh + 0x28))
      let strsh = shoff + link * shentsize
      let stroff = int(u64(f, strsh + 0x18))
      var k = 0
      while k + 24 <= symsize:
        let s = symoff + k
        let nameAt = stroff + int(u32(f, s))
        let shndx = u16(f, s + 6)
        let info = int(f[s + 4].uint8)
        var e = nameAt
        while f[e] != '\0': inc e
        if shndx != 0 and f[nameAt ..< e] == name:
          result.add info and 0xf
        k += 24

  proc cRuntimeReports(records: seq[MonitorRecord]; prefix: string): int =
    for r in records:
      if r.kind == mrCapabilityGap and prefix in r.detail and
          ";runtime=c-runtime" in r.detail:
        inc result

  suite "io-mon Linux: the C runtime from the launcher's list":
    let work = createTempDir("io-mon-c-runtime-list-", "")
    let cc = getEnv("CC", "cc")
    let input = work / "input.txt"
    writeFile(input, "read through a raw open\n")
    let exeInput = work / "input-exe.txt"
    writeFile(exeInput, "read through the executable's raw open\n")
    writeFile(work / "hook.c", hookSource)
    writeFile(work / "decoy.c", decoySource)
    writeFile(work / "probe.c", probeSource)
    proc build(args: seq[string]) =
      let r = run(cc, args)
      checkpoint(r.output)
      require r.code == 0
    # No -ldl anywhere: the dl functions are in libc (glibc 2.34+), and
    # libdl.so.2's own initializer would be weighed against a preload's raw
    # site (a loss of its own, which no case here is about).
    let anchorsHook = work / "libforeign_anchors.so"
    let dlsymHook = work / "libforeign_dlsym.so"
    let decoy = work / "libforeign_decoy.so"
    let selfHook = work / "libforeign_dlsym_self.so"
    let selfAllHook = work / "libforeign_dlsym_self_all.so"
    let getpidOnly = work / "libforeign_getpid_only.so"
    let probe = work / "probe"
    let probeAnchors = work / "probe-anchors"
    let probeCounters = work / "probe-counters"
    build(@["-shared", "-fPIC", "-DFOREIGN_DEFINES_ANCHORS", work / "hook.c",
      "-o", anchorsHook])
    build(@["-shared", "-fPIC", "-DFOREIGN_DLSYM", work / "hook.c", "-o",
      dlsymHook])
    build(@["-shared", "-fPIC", work / "decoy.c", "-o", decoy])
    build(@["-shared", "-fPIC", "-DFOREIGN_DLSYM", "-DFOREIGN_OWN_GETPID",
      work / "hook.c", "-o", selfHook])
    build(@["-shared", "-fPIC", "-DFOREIGN_DLSYM", "-DFOREIGN_DEFINES_ANCHORS",
      work / "hook.c", "-o", selfAllHook])
    build(@["-shared", "-fPIC", "-DFOREIGN_GETPID_ONLY", work / "hook.c",
      "-o", getpidOnly])
    build(@[work / "probe.c", "-o", probe])
    build(@["-DPROBE_ANCHORS", "-rdynamic", work / "probe.c", "-o",
      probeAnchors])
    build(@["-DPROBE_COUNTERS", "-rdynamic", work / "probe.c", "-o",
      probeCounters])
    let shimLib = buildPrivateLinuxShim(repoRoot)
    # Test-only: overwrites the other listed entries' stored answers with
    # those of one listed file, as a program that overwrote them would.
    let overwriteShim = buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonListedAnswerTest"])
    let snoopBin = buildTestCli(repoRoot)

    # Ground truth, unmonitored: the probe runs under each preload, and names
    # the C runtime it runs on.
    let bare = run(probe, @[input], envWith([("LD_PRELOAD", anchorsHook)]))
    checkpoint("unmonitored: " & bare.output)
    require bare.code == 0
    let libcPath = bare.output.line("libc")
    require libcPath.startsWith("/") and fileExists(libcPath)
    require parseInt(bare.output.line("raw-open")) >= 0
    let libcPrefix = exemptionPrefix(libcPath)
    let loaderPath = bare.output.line("loader")
    require loaderPath.startsWith("/") and fileExists(loaderPath)

    # A copy of that C runtime, which programs built with a RUNPATH to its
    # directory run on, and which no launcher lists.
    let ownLibcDir = work / "own-libc"
    createDir(ownLibcDir)
    let ownLibc = ownLibcDir / "libc.so.6"
    copyFile(libcPath, ownLibc)
    let probeOwn = work / "probe-own-libc"
    let probeAnchorsOwn = work / "probe-anchors-own-libc"
    build(@[work / "probe.c", "-o", probeOwn, "-Wl,--enable-new-dtags",
      "-Wl,-rpath," & ownLibcDir])
    build(@["-DPROBE_ANCHORS", "-rdynamic", work / "probe.c", "-o",
      probeAnchorsOwn, "-Wl,--enable-new-dtags", "-Wl,-rpath," & ownLibcDir])

    type Capture = object
      dep: MonitorDepFile
      output: string
      pid: uint64      ## The probe process the per-process checks judge.

    template completeness(c: Capture): MonitorCompleteness = c.dep.completeness
    template records(c: Capture): seq[MonitorRecord] = c.dep.records

    proc monitored(tag: string; preload: string;
                   extra: openArray[(string, string)] = [];
                   cliArgs: seq[string] = @[];
                   program = probe; inLauncher = false;
                   shim = shimLib): Capture =
      ## `preload` is given to the monitored program only, after the shim (a
      ## child of the probe executes it again with it), unless `inLauncher`:
      ## then the io-mon run launcher is started with it, and the program
      ## inherits it. The per-process checks judge the process the probe names
      ## (`probe-pid`): with a late preload, the child, never the first image,
      ## which ran without it.
      let depfile = work / (tag & ".iomon")
      var env = @[("REPRO_MONITOR_SHIM_LIB", shim)]
      if preload.len > 0:
        env.add (if inLauncher: ("LD_PRELOAD", preload)
                 else: ("PROBE_LATE_PRELOAD", preload))
      for e in extra: env.add e
      let r = run(snoopBin, @["run", "--depfile", depfile] & cliArgs &
        @["--", program, input, exeInput], envWith(env))
      checkpoint(tag & ": " & r.output)
      check r.code == 0
      result.output = r.output
      let pidText = r.output.line("probe-pid")
      result.pid = (if pidText.len > 0 and pidText[0] in Digits:
                      uint64(parseBiggestUInt(pidText)) else: 0'u64)
      check result.pid != 0
      require fileExists(depfile)
      result.dep = readMonitorDepFile(depfile)
      for rec in result.dep.records:
        if rec.kind in {mrEventLoss, mrCapabilityGap}:
          checkpoint(tag & " " & $rec.kind & " pid " & $rec.osPid & ": " &
            rec.detail)

    proc hasLoss(c: Capture; parts: openArray[string];
                 anyProcess = false): bool =
      ## A loss in the probe's process (with `anyProcess`, in any, the
      ## launcher's own included) whose text holds every part.
      if c.pid == 0: return false
      for rec in c.dep.records:
        if rec.kind != mrEventLoss: continue
        if not anyProcess and rec.osPid != c.pid: continue
        var all = true
        for part in parts:
          if part notin rec.detail: all = false
        if all: return true

    proc isCRuntime(c: Capture; path: string): bool =
      ## The probe's process reported `path` as its C runtime. Fails closed
      ## when the probe's process is unknown.
      if c.pid == 0: return true
      for r in c.dep.records:
        if r.osPid == c.pid and r.kind == mrCapabilityGap and
            exemptionPrefix(path) in r.detail and
            ";runtime=c-runtime" in r.detail:
          return true

    proc recorded(c: Capture; path: string): bool =
      c.dep.records.anyIt(it.kind == mrFileOpen and it.path == path)

    # The paths a loss names are the ones the process's maps show.
    let libcReal = expandFilename(libcPath)

    test "the anchors are plain functions in this glibc, not IFUNCs":
      for name in ["getpid", "getppid", "sched_yield"]:
        let types = dynsymTypes(libcPath, name)
        checkpoint(name & ": " & $types)
        check types.len > 0
        check types.allIt(it == 2)                         # STT_FUNC

    test "an unlisted preload that defines the anchor names is not the C runtime":
      let dep = monitored("anchors", anchorsHook)
      check dep.isCRuntime(libcPath)
      check not dep.isCRuntime(anchorsHook)
      # The preload's raw open was trapped (its code was patched), and so was
      # the executable's.
      check dep.recorded(input)
      check dep.recorded(exeInput)
      check dep.completeness == mcComplete

    test "an interposed dlsym answering inside the loader is refused":
      let dep = monitored("loader", dlsymHook, [("FOREIGN_DLSYM", "loader")])
      check dep.isCRuntime(libcPath)
      # The loader is listed (reported as the covered loader): so accepting an
      # answer that lies in it without the `.dynsym` check would make it a
      # listed holder, and this case is what refuses that.
      check dep.records.anyIt(it.kind == mrCapabilityGap and
        exemptionPrefix(loaderPath) in it.detail and
        ";runtime=loader" in it.detail)
      check not dep.records.anyIt(it.kind == mrCapabilityGap and
        exemptionPrefix(loaderPath) in it.detail and
        ";runtime=c-runtime" in it.detail)
      check dep.recorded(exeInput)
      check dep.completeness == mcComplete

    test "an interposed dlsym answering with an unlisted library is refused":
      # The forged answers lie in the decoy, which is not the listed file they
      # were asked for: refused. The relocation fallback then finds libc, and
      # the decoy, loaded in the process, defines every anchor name too: the
      # C runtime is not identified, and the loss names both.
      let dep = monitored("decoy", dlsymHook, [("FOREIGN_DLSYM", "decoy"),
        ("FOREIGN_DECOY", decoy)])
      check not dep.isCRuntime(decoy)
      check not dep.isCRuntime(libcPath)
      check dep.hasLoss(["C runtime could not be identified", libcReal,
        expandFilename(decoy),
        "and another image also defines every anchor name"])
      check dep.completeness == mcIncomplete

    test "an interposed dlsym answering getpid with its own definition is never taken":
      # The preload after the shim answers every getpid lookup, on libc's handle
      # too, with its own definition: libc's list entry is refused (its getpid
      # lies outside libc's mapping), and no listed entry holds. The fallback's
      # bindings split (getpid into the preload, getppid into libc): the C
      # runtime is not identified, and the preload is never taken.
      let dep = monitored("self", selfHook, [("FOREIGN_DLSYM", "self")])
      check not dep.isCRuntime(selfHook)
      check not dep.isCRuntime(libcPath)
      check dep.hasLoss(["C runtime could not be identified"])
      check dep.completeness == mcIncomplete

    test "an interposed dlsym answering with its own definitions, unlisted: never taken":
      # All three answers lie in the preload, which genuinely defines them:
      # libc's entry is refused, and the preload, unlisted, holds no entry.
      # The relocation fallback leads to the preload, which is not listed.
      let dep = monitored("self-all", selfAllHook, [("FOREIGN_DLSYM", "self")])
      check not dep.isCRuntime(selfAllHook)
      check not dep.isCRuntime(libcPath)
      check dep.hasLoss(["C runtime could not be identified",
        expandFilename(selfAllHook), "not on the launcher's image list"])
      check dep.completeness == mcIncomplete

    test "a listed preload that alone holds, while libc's entry is refused: not identified":
      # Listed, the preload's own entry holds, and libc's (answered with the
      # preload's definitions) is refused: one listed holder. But libc, also
      # listed, defines every anchor name in its own `.dynsym`: the listed
      # images are ambiguous, the C runtime is not identified, and the loss
      # names both.
      let dep = monitored("self-all-listed", selfAllHook,
        [("FOREIGN_DLSYM", "self")], cliArgs = @["--exempt-image", selfAllHook])
      check not dep.isCRuntime(selfAllHook)
      check not dep.isCRuntime(libcPath)
      check dep.hasLoss(["C runtime could not be identified",
        expandFilename(selfAllHook), libcReal,
        "and another listed image also defines every anchor name"])
      check dep.completeness == mcIncomplete

    test "the same when libc's stored answers are overwritten":
      # Positive control: without the overwrite, both listed entries hold.
      let control = monitored("overwrite-control", anchorsHook,
        cliArgs = @["--exempt-image", anchorsHook], shim = overwriteShim)
      check control.hasLoss(["two listed files each hold the anchor names"])
      let dep = monitored("overwrite", anchorsHook,
        [("IO_MON_TEST_OVERWRITE_LISTED_ANSWERS", extractFilename(anchorsHook))],
        cliArgs = @["--exempt-image", anchorsHook], shim = overwriteShim)
      check not dep.isCRuntime(anchorsHook)
      check not dep.isCRuntime(libcPath)
      check dep.hasLoss(["C runtime could not be identified",
        expandFilename(anchorsHook), libcReal,
        "and another listed image also defines every anchor name"])
      check dep.completeness == mcIncomplete

    test "the launcher lists no C runtime whose file is not libc.so.6":
      # The launcher itself runs under a preload whose dlsym answers libc's
      # getpid with the preload's own: that file defines getpid there, but its
      # DT_SONAME is not libc.so.6, so the launcher lists no C runtime of its
      # own and the capture records it, and names the inherited preload.
      let dep = monitored("launcher-self", selfHook,
        [("FOREIGN_DLSYM", "self")], inLauncher = true)
      check dep.hasLoss(["the launcher could not establish its own C runtime"],
        anyProcess = true)
      check dep.records.anyIt(it.kind == mrCapabilityGap and
        ("launcher inherited preloads: " & selfHook) in it.detail)
      check not dep.isCRuntime(selfHook)
      check dep.completeness == mcIncomplete

    test "an agent-harbor-style participant (getpid only) grades complete":
      # Inherited by the launcher, as deployed. Its getpid captures the shim's
      # binding of that one name; libc's list entry still holds, so libc is
      # the C runtime, whether the participant is listed or not (listed, its
      # own entry is refused: its getppid and sched_yield resolve into libc,
      # not into one mapping of its own).
      var shims = @[("stand-in", getpidOnly)]
      let real = getEnv("IO_MON_TEST_AGENT_HARBOR_SHIM")
      if real.len > 0 and fileExists(real):
        shims.add ("agent-harbor", real)
      else:
        checkpoint("IO_MON_TEST_AGENT_HARBOR_SHIM unset: the stand-in only")
      for (name, lib) in shims:
        for listed in [false, true]:
          let tag = "participant-" & name & (if listed: "-listed" else: "")
          let dep = monitored(tag, lib, inLauncher = true,
            cliArgs = (if listed: @["--exempt-image", lib] else: @[]))
          check dep.isCRuntime(libcPath)
          check not dep.isCRuntime(lib)
          check not dep.hasLoss(["C runtime could not be identified"])
          check not dep.hasLoss(["the launcher could not establish"],
            anyProcess = true)
          check dep.records.anyIt(it.kind == mrCapabilityGap and
            ("launcher inherited preloads: " & lib) in it.detail)
          # The executable's own raw open: its site was patched.
          check dep.recorded(exeInput)
          if name == "stand-in":
            if not listed:
              check dep.recorded(input)
            check dep.completeness == mcComplete
          else:
            # agent-harbor's real shim: everything above is this rule's; its
            # constructor runs before the shim's hooks are armed, so the
            # library-initializer window's losses are the ones allowed here,
            # and the grade is reported as measured.
            for rec in dep.records:
              if rec.kind == mrEventLoss:
                check "library initializer ran before the shim's hooks were armed" in
                  rec.detail or
                  "library raw syscall sites patched after the library's initializers ran" in
                  rec.detail
            checkpoint(tag & " completeness (as measured): " &
              $dep.completeness)
            echo "    ", tag, " completeness (as measured): ", dep.completeness

    test "a program that exports getpid and getppid receives none of the shim's calls":
      # The shim takes its own process ids from the system call, never from a
      # getpid or getppid the program (or a preload) defines.
      let depfile = work / "counters.iomon"
      let r = run(snoopBin, @["run", "--depfile", depfile, "--", probeCounters,
        input], envWith([("REPRO_MONITOR_SHIM_LIB", shimLib)]))
      checkpoint("counters: " & r.output)
      check r.code == 0
      check r.output.line("exported-calls") == "0"
      require fileExists(depfile)
      let dep = readMonitorDepFile(depfile)
      let pid = r.output.line("own-pid")
      let ppid = r.output.line("own-ppid")
      let reads = dep.records.filterIt(it.path == input)
      check reads.len > 0
      for rec in reads:
        check $rec.osPid == pid
        check $rec.parentOsPid == ppid
      check dep.completeness == mcComplete

    test "the executable is never the C runtime, even as the only listed holder":
      # The launcher lists the executable, which exports the anchor names, and
      # an interposed dlopen and dlsym answer every listed file's lookup with
      # the executable's own exports: the executable is then the only listed
      # image that holds. It is still never the C runtime, and the loss names
      # it.
      let dep = monitored("exe", dlsymHook, [("FOREIGN_DLSYM", "exe"),
        ("FOREIGN_EXE", probeAnchors)],
        cliArgs = @["--exempt-image", probeAnchors], program = probeAnchors)
      check not dep.isCRuntime(probeAnchors)
      check dep.hasLoss(["C runtime could not be identified",
        expandFilename(probeAnchors),
        "the main executable holds the anchor names"])
      check dep.completeness == mcIncomplete

    test "on an unlisted C runtime, the executable as the only listed holder is still not taken":
      # The program runs on its own copy of libc (RUNPATH), which no launcher
      # lists, so no other listed image defines every anchor name: only the
      # executable rule keeps the executable from being taken.
      let dep = monitored("exe-own-libc", dlsymHook, [("FOREIGN_DLSYM", "exe"),
        ("FOREIGN_EXE", probeAnchorsOwn)],
        cliArgs = @["--exempt-image", probeAnchorsOwn],
        program = probeAnchorsOwn)
      check ("libc-qsort=" & ownLibc) in dep.output
      check not dep.isCRuntime(probeAnchorsOwn)
      check dep.hasLoss(["C runtime could not be identified",
        expandFilename(probeAnchorsOwn),
        "the main executable holds the anchor names"])
      check dep.completeness == mcIncomplete

    test "on an unlisted C runtime, a dlsym answering with an unlisted library is refused":
      # The listed loader's handle is answered with the decoy's definitions:
      # refused, the decoy not being the loader. No other listed image is
      # loaded to weigh against it, so only the identity rule keeps the decoy
      # from being taken. The fallback then finds the program's own copy of
      # libc, which is not listed.
      let dep = monitored("decoy-own-libc", dlsymHook, [("FOREIGN_DLSYM",
        "decoy"), ("FOREIGN_DECOY", decoy)], program = probeOwn)
      check ("libc-qsort=" & ownLibc) in dep.output
      check not dep.isCRuntime(decoy)
      check not dep.isCRuntime(ownLibc)
      check dep.hasLoss(["C runtime could not be identified",
        expandFilename(ownLibc), "not on the launcher's image list"])
      check dep.completeness == mcIncomplete

    test "the launcher names its own preloads when the child is given others":
      # The request gives the child an LD_PRELOAD of its own; this process,
      # the launcher here, has another, which the capture names too. Set as an
      # environment value only: nothing is loaded into this process.
      let had = (existsEnv("LD_PRELOAD"), existsEnv("REPRO_MONITOR_SHIM_LIB"))
      let saved = (getEnv("LD_PRELOAD"), getEnv("REPRO_MONITOR_SHIM_LIB"))
      putEnv("LD_PRELOAD", anchorsHook)
      putEnv("REPRO_MONITOR_SHIM_LIB", shimLib)
      var request: FsSnoopRequest
      request.command = @[probe, input, exeInput]
      request.depFilePath = work / "launcher-own.iomon"
      request.streamMode = fsoNone
      request.env = @[("LD_PRELOAD", getpidOnly)]
      var observed: MonitorResult
      try:
        observed = runMonitored(request)
      finally:
        if had[0]: putEnv("LD_PRELOAD", saved[0]) else: delEnv("LD_PRELOAD")
        if had[1]: putEnv("REPRO_MONITOR_SHIM_LIB", saved[1])
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
      check observed.exitCode == 0
      check observed.depFile.records.anyIt(it.kind == mrCapabilityGap and
        ("launcher's own preloads: " & anchorsHook) in it.detail)
      check observed.depFile.records.anyIt(it.kind == mrCapabilityGap and
        ("launcher inherited preloads: " & getpidOnly) in it.detail)

    test "two listed images that both hold leave the C runtime unidentified":
      # The preload, listed, defines all three names and its handle answers
      # with them; libc, listed by the launcher, holds too: two holders, so
      # neither is taken, and the loss names both.
      let dep = monitored("two", anchorsHook,
        cliArgs = @["--exempt-image", anchorsHook])
      check dep.hasLoss(["C runtime could not be identified",
        "two listed files each hold the anchor names",
        expandFilename(anchorsHook), libcReal])
      check not dep.isCRuntime(libcPath)
      check not dep.isCRuntime(anchorsHook)
      check dep.completeness == mcIncomplete

    test "libc loaded through a symlinked directory is still located":
      let linked = work / "linked-lib"
      createDir(linked)
      createSymlink(libcPath, linked / extractFilename(libcPath))
      let dep = monitored("symlink", anchorsHook,
        [("LD_LIBRARY_PATH", linked)])
      check dep.isCRuntime(libcPath)
      check dep.recorded(exeInput)
      check dep.completeness == mcComplete

    removeDir(work)
