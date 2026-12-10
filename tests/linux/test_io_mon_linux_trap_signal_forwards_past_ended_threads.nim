## A process-directed trap signal reaches a thread that allows it, whatever
## threads blocked it before and ended.
##
## WHY. Under the Linux shim the trap signal (SIGTRAP on x86-64) is never
## blocked for real: the program's mask is kept as virtual state per thread
## (src/io_mon/hooks/linux_trap_signal.c). So the kernel may hand a
## process-directed SIGTRAP to a thread whose virtual mask blocks it, and the
## shim must forward it with tgkill to a thread whose virtual mask allows it,
## as the kernel would have delivered it to that thread without the shim. To
## find one, the shim keeps a table of the threads that block the signal.
## Nothing removes a thread's entry when the thread ends, and an entry named
## its thread by tid alone, so:
##   - a new thread that got the tid of an ended thread that had blocked the
##     signal counted as blocked. If it was the only thread that allowed the
##     signal, the delivery was held for the process and never made;
##   - 128 ended threads filled the table, after which a live thread that
##     blocks the signal was missing from it, was taken as unblocked, and was
##     handed the delivery, which it then held for itself, while a thread that
##     allowed the signal got nothing.
## The fix names each entry by tid and thread start time, ignores an entry
## whose thread has ended, and reclaims such an entry when the table is full.
##
## WHAT THIS TEST GRADES. A host program built outside the store, so that
## `io-mon run` patches its one raw `syscall` (which activates the shim's
## trap-signal rules), runs each case first unmonitored (the control: the
## kernel's own behaviour) and then under `io-mon run`, which must give the
## same output and exit status. Each case ends with an open through the
## patched site, which the capture must record.
##   - reused-tid: a thread blocks SIGTRAP and ends; a new thread that does
##     not block it is given the same tid; the main thread blocks SIGTRAP and
##     sends one to the process, which the new thread must handle. The tid is
##     reused by setting the pid namespace's next pid
##     (/proc/sys/kernel/ns_last_pid), so the host runs under
##     `unshare --user --map-root-user --pid --fork --mount --mount-proc`:
##     inside it the host owns the pid namespace and its /proc. A tid is
##     otherwise reused only once the pid space wraps, which takes far longer
##     than the clock tick (USER_HZ, 10 ms) that the thread start time the
##     shim compares is counted in; the host waits 50 ms before it reuses the
##     tid, as a wrap always would. The host reports whether the tid was in
##     fact reused, so the case cannot pass without the reuse. Before the
##     fix: `by-new=0` under the shim, `by-new=1` unmonitored.
##   - full-table: 160 threads in turn block SIGTRAP and end; then a thread A
##     blocks SIGTRAP and a later thread B (listed after A in
##     /proc/self/task) does not; the main thread blocks SIGTRAP and sends one
##     to the process, which B must handle. Before the fix A was handed the
##     delivery and held it: `by-allowing=0` under the shim.
##
## The reused-tid case needs an unprivileged user namespace: where the host
## refuses one it is an explicit skip, or a failure under
## `IO_MON_TEST_REQUIRE_USERNS=1` (tests/helpers/userns_requirement.nim).
##
## x86_64 only, as the trap-signal gate
## (tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim): the
## 32-bit ARM trap signal is SIGILL and no x86-64 CI job runs it.
##
## Mocks: none. Real shim, real host program, real compiler, real kernel.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import unmonitored_env
import userns_requirement

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = getEnv("STACKABLE_HOOKS_SRC",
    repoRoot.parentDir() / "nim-stackable-hooks" / "src")
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  NamespaceFlags = @["--pid", "--fork", "--mount", "--propagation", "slave",
                     "--mount-proc"]
    ## The `unshare(1)` flags, after `--user --map-root-user`, that give the
    ## reused-tid host a pid namespace and a /proc of its own.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil;
         dir = ""): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env, workingDir = dir,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const hostSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The host's one raw `syscall` instruction: the shim patches it. */
static long __attribute__((noinline))
raw6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  register long r9 __asm__("r9") = a5;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "0"(nr), "D"(a0), "S"(a1), "d"(a2),
                     "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
}

/* Open (and close) `name` through the patched site; 1 on success. */
static int raw_open(const char *name) {
  long fd = raw6(SYS_openat, AT_FDCWD, (long)name, O_RDONLY, 0, 0, 0);
  if (fd < 0) return 0;
  raw6(SYS_close, fd, 0, 0, 0, 0, 0);
  return 1;
}

static void block_trap(int how) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTRAP);
  pthread_sigmask(how, &m, NULL);
}

/* The thread whose SIGTRAP handler ran. */
static volatile int handled_tid = 0;
static void on_trap_tid(int sig) { (void)sig; handled_tid = gettid(); }

/* A thread that blocks SIGTRAP and ends, as a worker that blocks signals
 * first does. */
static volatile int ended_tid = 0;
static void *block_and_end(void *arg) {
  (void)arg;
  block_trap(SIG_BLOCK);
  ended_tid = gettid();
  return NULL;
}

/* Threads that stay until `stop`: one blocks SIGTRAP, the other never
 * calls a signal function (its mask, inherited from an unblocked creator,
 * allows SIGTRAP). */
static volatile int stop = 0;
static volatile int blocked_tid = 0;
static volatile int allowing_tid = 0;
static void *block_and_wait(void *arg) {
  (void)arg;
  block_trap(SIG_BLOCK);
  blocked_tid = gettid();
  while (!stop) usleep(1000);
  return NULL;
}
static void *allow_and_wait(void *arg) {
  (void)arg;
  allowing_tid = gettid();
  while (!stop) usleep(1000);
  return NULL;
}

/* An ended thread's tid is free once its task is released, which can be
 * after pthread_join has returned. */
static int wait_gone(int tid) {
  char path[64];
  snprintf(path, sizeof path, "/proc/self/task/%d", tid);
  for (int i = 0; i < 2000; ++i) {
    if (access(path, F_OK) != 0 && errno == ENOENT) return 1;
    usleep(1000);
  }
  return 0;
}

/* The main thread blocks SIGTRAP and sends one to the process; the tid of
 * the thread whose handler ran (0: none within two seconds). The kernel
 * gives a process-directed signal to the sending thread when it can take
 * it, so without the shim another thread runs the handler, and under the
 * shim (which never blocks SIGTRAP for real) the main thread takes it first
 * and must forward it. */
static int deliver_to_process(void) {
  block_trap(SIG_BLOCK);
  kill(getpid(), SIGTRAP);
  for (int i = 0; i < 2000 && handled_tid == 0; ++i) usleep(1000);
  return handled_tid;
}

int main(int argc, char **argv) {
  if (argc < 3 || chdir(argv[2]) != 0) return 2;
  const char *mode = argv[1];
  setvbuf(stdout, NULL, _IONBF, 0);
  signal(SIGTRAP, on_trap_tid);
  pthread_t t;
  if (strcmp(mode, "reused-tid") == 0) {
    if (pthread_create(&t, NULL, block_and_end, NULL) != 0) return 10;
    pthread_join(t, NULL);
    int old = ended_tid;
    if (!wait_gone(old)) return 11;
    /* A wrap of the pid space takes far longer than a clock tick. */
    usleep(50 * 1000);
    int set = 0;
    int fd = open("/proc/sys/kernel/ns_last_pid", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
      char num[16];
      int n = snprintf(num, sizeof num, "%d", old - 1);
      set = write(fd, num, n) == n;
      close(fd);
    }
    if (pthread_create(&t, NULL, allow_and_wait, NULL) != 0) return 12;
    while (allowing_tid == 0) usleep(1000);
    int reused = allowing_tid == old;
    int by = deliver_to_process();
    stop = 1;
    pthread_join(t, NULL);
    printf("set-next-tid=%d reused=%d by-new=%d by-self=%d open=%d\n", set,
           reused, by == allowing_tid, by == gettid(),
           raw_open("in-reused-tid.txt"));
    return 0;
  }
  if (strcmp(mode, "full-table") == 0) {
    enum { ENDED = 160 };
    for (int i = 0; i < ENDED; ++i) {
      if (pthread_create(&t, NULL, block_and_end, NULL) != 0) return 20;
      pthread_join(t, NULL);
    }
    pthread_t a, b;
    if (pthread_create(&a, NULL, block_and_wait, NULL) != 0) return 21;
    while (blocked_tid == 0) usleep(1000);
    /* B must follow A in /proc/self/task, which lists tids in ascending
     * order: retry if the pid space wrapped in between. */
    int a_first = 0;
    for (int tries = 0; tries < 3 && !a_first; ++tries) {
      if (tries > 0) {
        stop = 1;
        pthread_join(b, NULL);
        stop = 0;
        allowing_tid = 0;
      }
      if (pthread_create(&b, NULL, allow_and_wait, NULL) != 0) return 22;
      while (allowing_tid == 0) usleep(1000);
      a_first = blocked_tid < allowing_tid;
    }
    int by = deliver_to_process();
    stop = 1;
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    printf("ended=%d a-first=%d by-allowing=%d by-blocked=%d open=%d\n",
           ENDED, a_first, by == allowing_tid, by == blocked_tid,
           raw_open("in-full-table.txt"));
    return 0;
  }
  return 3;
}
"""

suite "a process-directed trap signal forwards past threads that ended":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-trap-forward-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    let shimLib = buildPrivateLinuxShim(repoRoot)
    let snoopBin = work / "io-mon"
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--nimcache:" & (work / "nimcache"), "--out:" & snoopBin, snoopSrc])
    checkpoint(cli.output)
    doAssert cli.code == 0, "io-mon CLI build failed"
    let host = work / "forward-host"
    writeFile(host & ".c", hostSource)
    let cc = run(getEnv("CC", "cc"), @[host & ".c", "-O1", "-pthread", "-o",
                                       host])
    checkpoint(cc.output)
    doAssert cc.code == 0, "host build failed"
    let tree = work / "tree"
    createDir(tree)
    for name in ["reused-tid", "full-table"]:
      writeFile(tree / ("in-" & name & ".txt"), name)
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    proc sameAsBare(prefix: seq[string]; mode: string; depfile: var string):
        tuple[output: string; code: int] =
      ## Runs `prefix & host mode tree` unmonitored, then under `io-mon run`;
      ## both must exit and print the same.
      let command = prefix & @[host, mode, tree]
      let control = run(command[0], command[1 .. ^1], bareEnv)
      checkpoint("unmonitored " & mode & ": exit " & $control.code & ": " &
                 control.output)
      depfile = work / (mode & ".iomon")
      result = run(snoopBin, @["run", "--depfile", depfile, "--"] & command,
                   monitoredEnv)
      checkpoint("monitored " & mode & ": exit " & $result.code & ": " &
                 result.output)
      check result.code == control.code
      check result.output == control.output

    proc openedThroughSite(depfile, name: string): bool =
      ## The capture recorded the open the host made through its patched
      ## `syscall` (so the site was patched and the shim's rules were on).
      let dep = readMonitorDepFile(depfile)
      dep.records.anyIt(it.kind == mrFileOpen and
                        it.path.endsWith("/in-" & name & ".txt"))

    test "a thread given the tid of an ended blocked thread takes the delivery":
      let refusal = usernsRefusal(NamespaceFlags)
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        var depfile: string
        let prefix = @[findExe("unshare"), "--user", "--map-root-user"] &
          NamespaceFlags
        let r = sameAsBare(prefix, "reused-tid", depfile)
        check r.code == 0
        check r.output.strip ==
          "set-next-tid=1 reused=1 by-new=1 by-self=0 open=1"
        check openedThroughSite(depfile, "reused-tid")

    test "threads that ended do not crowd a live blocked thread out of the table":
      var depfile: string
      let r = sameAsBare(@[], "full-table", depfile)
      check r.code == 0
      check r.output.strip ==
        "ended=160 a-first=1 by-allowing=1 by-blocked=0 open=1"
      check openedThroughSite(depfile, "full-table")

    removeDir(work)
