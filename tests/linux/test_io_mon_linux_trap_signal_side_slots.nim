## A task that shares the shim's memory keeps its own trap-signal state, and
## only for as long as it lives.
##
## WHY. A `vfork` child, or a `clone` with `CLONE_VM` and without
## `CLONE_SIGHAND`, shares the shim's memory but has a handler table and a
## mask of its own. The shim keeps that task's virtual SIGTRAP disposition
## and mask apart from its parent's, in side slots of
## src/io_mon/hooks/linux_trap_signal.c, "until the child execs or exits".
## A new such child starts from what the kernel gives it: a copy of its
## creator's handler table and mask. The side slots were keyed by the pid or
## tid alone, never released, and recycled round robin among 32. So:
##   - a later child the kernel gave a dead child's pid adopted the dead
##     child's virtual disposition, mask and held delivery, and its exec
##     carried them into the new image (a real SIG_IGN or block the
##     program never asked for);
##   - a 33rd live child overwrote the slot of a child still running, which
##     lost what it had set, partway through its life.
##
## WHAT THIS TEST GRADES. A host program built outside the store, so that
## `io-mon run` patches its one raw `syscall` (`raw6`) and the shim
## virtualises SIGTRAP, runs each case first unmonitored (the control) and
## then under `io-mon run`, which must give the same output and exit
## status:
##   - reuse-ign: in a new user and pid namespace, where the next pid can be
##     chosen through /proc/sys/kernel/ns_last_pid (pid_namespaces(7)), a
##     vfork child sets SIGTRAP to SIG_IGN, blocks it and `_exit`s. The next
##     vfork child, 30 ms later, is given the same pid; it reads the
##     disposition and the mask (the parent's: SIG_DFL, unblocked) and execs
##     the host, which reports what it inherited (the same);
##   - reuse-ign-same-tick: the same with no gap, so both children usually
##     start in the same clock tick and their start times are equal. Only a
##     kernel whose pidfds live on pidfs (Linux 6.9) tells them apart; on
##     an older one the case reports `no-pidfs` and is skipped;
##   - reuse-held: the same, but the first child installs a counting
##     handler, blocks SIGTRAP and raises it, so the delivery is pending when
##     it exits. The second child unblocks SIGTRAP: nothing is delivered,
##     because a pending signal dies with its process;
##   - live: 33 `CLONE_VM` children are alive at once, each having set
##     SIGTRAP to SIG_IGN and blocked it. Each then reads both back, one at a
##     time: every one must read its own.
## Before the fix (io-mon `8decbfc`), reuse-ign read `child-ign=1
## child-blocked=1` and the exec inherited `exec-ign=1 exec-blocked=1`; reuse-held delivered the dead
## child's held SIGTRAP to its handler (`delivered=1`); and live read 32 or
## fewer of the 33 children's own settings back.
##
## The reuse cases need a user and a pid namespace (see
## tests/helpers/userns_requirement.nim for when a refusal is a skip).
##
## x86_64 only, like the trap-signal gate
## (tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim).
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
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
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

static int trap_blocked(void) {
  sigset_t m;
  sigemptyset(&m);
  sigprocmask(SIG_BLOCK, NULL, &m);
  return sigismember(&m, SIGTRAP);
}

static int trap_ignored(void) {
  struct sigaction o;
  memset(&o, 0, sizeof o);
  sigaction(SIGTRAP, NULL, &o);
  return o.sa_handler == SIG_IGN;
}

static void block_trap(void) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTRAP);
  sigprocmask(SIG_BLOCK, &m, NULL);
}

static void ignore_trap(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = SIG_IGN;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTRAP, &sa, NULL);
}

static volatile int delivered = 0;
static void on_trap_count(int sig) { (void)sig; delivered++; }

static int write_file(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = write(fd, text, strlen(text));
  close(fd);
  return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* Enter a new user namespace (mapped to the caller's ids, so the shim's
 * transport stays reachable) and a new pid namespace, then run `body` in a
 * process of that pid namespace that is not its init (pid 1 ignores
 * signals it has no handler for). Returns the exit status to use. */
static int in_pid_namespace(int (*body)(const char *), const char *self) {
  uid_t uid = getuid();
  gid_t gid = getgid();
  if (unshare(CLONE_NEWUSER | CLONE_NEWPID) != 0) {
    printf("userns-refused errno=%d\n", errno);
    return 3;
  }
  char map[64];
  snprintf(map, sizeof map, "0 %u 1", (unsigned)uid);
  if (write_file("/proc/self/uid_map", map) != 0) {
    printf("uid-map-refused errno=%d\n", errno);
    return 3;
  }
  write_file("/proc/self/setgroups", "deny");
  snprintf(map, sizeof map, "0 %u 1", (unsigned)gid);
  if (write_file("/proc/self/gid_map", map) != 0) {
    printf("gid-map-refused errno=%d\n", errno);
    return 3;
  }
  fflush(stdout);
  pid_t init = fork();
  if (init < 0) return 5;
  if (init == 0) {
    fflush(stdout);
    pid_t worker = fork();
    if (worker < 0) _exit(5);
    if (worker == 0) {
      int code = body(self);
      fflush(stdout);
      _exit(code);
    }
    int status = 0;
    if (waitpid(worker, &status, 0) != worker) _exit(6);
    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
  }
  int status = 0;
  if (waitpid(init, &status, 0) != init) return 6;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* Whether this kernel's pidfds live on pidfs (Linux 6.9), which gives
 * every task an inode number of its own. */
static int kernel_has_pidfs(void) {
  int fd = (int)syscall(SYS_pidfd_open, getpid(), 0);
  if (fd < 0) return 0;
  struct statfs s;
  int on = fstatfs(fd, &s) == 0 && (unsigned long)s.f_type == 0x50494446UL;
  close(fd);
  return on;
}

/* reuse-*: the second child starts at least `gap_ms` after the first, so
 * that a start time (proc(5): in clock ticks, 10 ms at the usual USER_HZ)
 * can tell the two apart; with no gap both usually start in the same tick
 * and only pidfs can. */
static int gap_ms = 30;

/* The next pid this pid namespace hands out is `pid`. */
static int next_pid_is(pid_t pid) {
  char text[32];
  snprintf(text, sizeof text, "%d", (int)pid - 1);
  if (write_file("/proc/sys/kernel/ns_last_pid", text) != 0) {
    printf("ns-last-pid-refused errno=%d\n", errno);
    return -1;
  }
  if (gap_ms > 0) {
    struct timespec ts = {0, gap_ms * 1000000L};
    nanosleep(&ts, NULL);
  }
  return 0;
}

static volatile int first_ign = -1, first_blocked = -1;
static volatile int second_ign = -1, second_blocked = -1;

static int reuse_ign(const char *self) {
  int opened = raw_open("in-reuse.txt");
  pid_t first = vfork();
  if (first == 0) {
    ignore_trap();
    block_trap();
    first_ign = trap_ignored();
    first_blocked = trap_blocked();
    _exit(0);
  }
  if (first < 0 || waitpid(first, NULL, 0) != first) return 10;
  if (next_pid_is(first) != 0) return 4;
  fflush(stdout);
  pid_t second = vfork();
  if (second == 0) {
    second_ign = trap_ignored();
    second_blocked = trap_blocked();
    execl(self, self, "report", (char *)NULL);
    _exit(127);
  }
  int status = 0;
  if (second < 0 || waitpid(second, &status, 0) != second) return 11;
  printf("reuse-ign reused=%d first-ign=%d first-blocked=%d "
         "child-ign=%d child-blocked=%d exec-exit=%d open=%d\n",
         second == first, first_ign, first_blocked, second_ign,
         second_blocked, WIFEXITED(status) ? WEXITSTATUS(status) : -1,
         opened);
  return 0;
}

static int reuse_held(const char *self) {
  (void)self;
  int opened = raw_open("in-reuse.txt");
  pid_t first = vfork();
  if (first == 0) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_trap_count;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTRAP, &sa, NULL);
    block_trap();
    raise(SIGTRAP);
    _exit(0);
  }
  if (first < 0 || waitpid(first, NULL, 0) != first) return 10;
  int before = delivered;
  if (next_pid_is(first) != 0) return 4;
  pid_t second = vfork();
  if (second == 0) {
    second_ign = trap_ignored();
    second_blocked = trap_blocked();
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGTRAP);
    sigprocmask(SIG_UNBLOCK, &m, NULL);
    _exit(0);
  }
  int status = 0;
  if (second < 0 || waitpid(second, &status, 0) != second) return 11;
  printf("reuse-held reused=%d delivered=%d child-ign=%d child-blocked=%d "
         "exit=%d open=%d\n",
         second == first, delivered - before, second_ign, second_blocked,
         WIFEXITED(status) ? WEXITSTATUS(status) : -1, opened);
  return 0;
}

/* live: LIVE children sharing the memory, alive at once. Each is made only
 * once the previous one has set its state, and each reads its state back
 * only on its turn, so no two of them run shim code at the same time (they
 * run on their creator's TLS). */
#define LIVE 33
static char live_stacks[LIVE][64 * 1024] __attribute__((aligned(16)));
static volatile int live_ready = 0;
static volatile int live_turn = -1;
static volatile int live_ign[LIVE], live_blocked[LIVE];

static int live_child(void *arg) {
  int i = (int)(long)arg;
  ignore_trap();
  block_trap();
  __atomic_store_n(&live_ready, i + 1, __ATOMIC_RELEASE);
  while (__atomic_load_n(&live_turn, __ATOMIC_ACQUIRE) != i) sched_yield();
  live_ign[i] = trap_ignored();
  live_blocked[i] = trap_blocked();
  return 0;
}

static int live_case(void) {
  int opened = raw_open("in-live.txt");
  pid_t pids[LIVE];
  for (int i = 0; i < LIVE; ++i) {
    pids[i] = clone(live_child, live_stacks[i] + sizeof live_stacks[i],
                    CLONE_VM | SIGCHLD, (void *)(long)i);
    if (pids[i] < 0) return 20;
    while (__atomic_load_n(&live_ready, __ATOMIC_ACQUIRE) != i + 1)
      sched_yield();
  }
  int own_ign = 0, own_blocked = 0, exited = 0;
  for (int i = 0; i < LIVE; ++i) {
    __atomic_store_n(&live_turn, i, __ATOMIC_RELEASE);
    int status = 0;
    if (waitpid(pids[i], &status, 0) != pids[i]) return 21;
    exited += WIFEXITED(status) && WEXITSTATUS(status) == 0;
    own_ign += live_ign[i];
    own_blocked += live_blocked[i];
  }
  printf("live children=%d exited=%d own-ign=%d own-blocked=%d "
         "parent-ign=%d parent-blocked=%d open=%d\n",
         LIVE, exited, own_ign, own_blocked, trap_ignored(), trap_blocked(),
         opened);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *mode = argv[1];
  if (strcmp(mode, "report") == 0) {
    printf("exec-ign=%d exec-blocked=%d\n", trap_ignored(), trap_blocked());
    return 0;
  }
  if (argc < 3 || chdir(argv[2]) != 0) return 2;
  if (strcmp(mode, "reuse-ign") == 0)
    return in_pid_namespace(reuse_ign, argv[0]);
  if (strcmp(mode, "reuse-held") == 0)
    return in_pid_namespace(reuse_held, argv[0]);
  if (strcmp(mode, "reuse-ign-same-tick") == 0) {
    if (!kernel_has_pidfs()) {
      printf("no-pidfs\n");
      return 0;
    }
    gap_ms = 0;
    return in_pid_namespace(reuse_ign, argv[0]);
  }
  if (strcmp(mode, "live") == 0) return live_case();
  return 2;
}
"""

suite "a task sharing the shim's memory keeps its own trap-signal state":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-trap-side-slots-" & $getCurrentProcessId())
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
    let host = work / "side-slot-host"
    writeFile(host & ".c", hostSource)
    let cc = run(getEnv("CC", "cc"), @[host & ".c", "-O1", "-o", host])
    checkpoint(cc.output)
    doAssert cc.code == 0, "host build failed"
    let tree = work / "tree"
    createDir(tree)
    for name in ["reuse", "live"]:
      writeFile(tree / ("in-" & name & ".txt"), name)
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    proc bare(mode: string): tuple[output: string; code: int] =
      result = run(host, @[mode, tree], bareEnv)
      checkpoint("unmonitored " & mode & ": exit " & $result.code & ": " &
                 result.output)

    proc monitored(mode: string; depfile: var string):
        tuple[output: string; code: int] =
      depfile = work / (mode & ".iomon")
      result = run(snoopBin, @["run", "--depfile", depfile, "--", host, mode,
                               tree], monitoredEnv)
      checkpoint("monitored " & mode & ": exit " & $result.code & ": " &
                 result.output)

    proc openedThroughSite(depfile, name: string): bool =
      ## The capture recorded the open the host made through its patched
      ## `syscall`, so the site was patched and SIGTRAP is the shim's.
      let dep = readMonitorDepFile(depfile)
      dep.records.anyIt(it.kind == mrFileOpen and
                        it.path == tree / ("in-" & name & ".txt"))

    proc sameAsBare(mode: string; depfile: var string):
        tuple[output: string; code: int] =
      let control = bare(mode)
      result = monitored(mode, depfile)
      check result.code == control.code
      check result.output == control.output

    test "a vfork child given a dead child's pid starts from its creator's " &
        "disposition and mask, and its exec inherits them":
      let refusal = usernsRefusal(["--pid"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        var depfile: string
        let r = sameAsBare("reuse-ign", depfile)
        check r.code == 0
        check r.output.strip == "exec-ign=0 exec-blocked=0\n" &
          "reuse-ign reused=1 first-ign=1 first-blocked=1 child-ign=0 " &
          "child-blocked=0 exec-exit=0 open=1"
        check openedThroughSite(depfile, "reuse")

    test "a vfork child given the pid of one started in the same clock " &
        "tick starts from its creator's disposition and mask":
      # Only pidfs (Linux 6.9) tells apart two tasks with one pid that
      # started in the same 10 ms tick; on an older kernel the shim keys a
      # slot by the pid and the start time alone (the residual stated in
      # linux_trap_signal.c), and this case does not apply.
      let refusal = usernsRefusal(["--pid"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        var depfile: string
        let r = sameAsBare("reuse-ign-same-tick", depfile)
        check r.code == 0
        if r.output.strip == "no-pidfs":
          echo "    SKIP: this kernel's pidfds are not on pidfs (Linux 6.9)"
          skip()
        else:
          check r.output.strip == "exec-ign=0 exec-blocked=0\n" &
            "reuse-ign reused=1 first-ign=1 first-blocked=1 child-ign=0 " &
            "child-blocked=0 exec-exit=0 open=1"
          check openedThroughSite(depfile, "reuse")

    test "a vfork child given a dead child's pid is not delivered the " &
        "dead child's held SIGTRAP":
      let refusal = usernsRefusal(["--pid"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        var depfile: string
        let r = sameAsBare("reuse-held", depfile)
        check r.code == 0
        check r.output.strip == "reuse-held reused=1 delivered=0 " &
          "child-ign=0 child-blocked=0 exit=0 open=1"
        check openedThroughSite(depfile, "reuse")

    test "33 live CLONE_VM children each keep their own disposition and mask":
      var depfile: string
      let r = sameAsBare("live", depfile)
      check r.code == 0
      check r.output.strip == "live children=33 exited=33 own-ign=33 " &
        "own-blocked=33 parent-ign=0 parent-blocked=0 open=1"
      check openedThroughSite(depfile, "live")

    removeDir(work)
  else:
    test "trap-signal side slots (x86_64 INT3 backend only)":
      skip()
