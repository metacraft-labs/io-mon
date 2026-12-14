## Linux: a fork-like child the shim did not see created resets itself
## (SEC-818).
##
## WHY. Every path that resets a fork child's copy of the shim's state (the
## libc atfork child handler, the raw-fork child callback of the `syscall(2)`
## route and of the trap handler) needs the shim to see the call. A program's
## inline `clone` in code the shim left unpatched is not seen, and its child,
## made while another thread held a shim lock, waited on that lock for ever
## at its first hooked call. The shim leaves every site unpatched when it
## cannot identify its C runtime, which a library after it that defines
## `getpid` (every agent-harbor stackable-hooks participant) is enough to
## cause.
##
## So the shim keeps a word on a page mapped with MADV_WIPEONFORK, which the
## kernel zeroes in every child that does not share its creator's memory, and
## every hook loads it first: a zero is a fork-like child no reset reached,
## which resets as the child of a raw fork from a multi-threaded parent does
## (skip bookkeeping until exec, report what it skips) and records the loss
## "created by a call the monitor did not see". A child that shares the
## memory sees its creator's word and is left as it is: its lock holders are
## live threads. Where the advice is unavailable, the whole process compares
## a raw getpid instead, and a mismatch passes the call through untouched.
##
## WHAT IS GRADED. Under `io-mon run`, with a pass-through `getpid` library
## after the shim (so no site is patched, which every case checks), a host
## whose second thread holds a shim lock (the test-only export of a
## `-d:ioMonShimForkLockTest` shim) until the child has started makes a child
## that opens and reads a file:
##
## - (a) an inline fork-like clone: the child finishes, the new loss is in
##   the capture, the child's open is reported as skipped evidence, and the
##   parent's own later open is recorded;
## - (b) an inline CLONE_VM process and (c) an inline CLONE_THREAD thread:
##   they finish once the holder gives the lock back, with no new loss, and
##   the parent's later open is recorded;
## - (d) an inline CLONE_VM | CLONE_VFORK child that execs: it finishes, with
##   no new loss, and the image it execs records its start;
## - (e) the control: a libc fork, the lock given back before it: no new
##   loss, the child's open recorded;
## - (f) the fallback (a shim built with `-d:ioMonUnseenForkFallbackTest`,
##   which does not ask for the advice): the fork-like child finishes,
##   passing its calls through, with the new loss; the CLONE_VM process
##   records the loss too (its pid is not its creator's) and leaves its
##   creator recording; the control stays clean.
##
## A static case checks that every hook's first statement is a call that
## loads the word first, or one of two prefixes that read no shim state.
##
## Mocks: none. Real programs, the real shim and loader, `io-mon run`.

import foreign_preload_isolation

import std/[os, osproc, re, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import unmonitored_env
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  unseenDetail = "created by a call the monitor did not see"
  skippedDetail = "linux fork child skipped evidence before exec"
  unidentifiedDetail = "C runtime could not be identified"
  heldLock = "2"
    ## The first of the POD tables' locks, the one a stuck child waited on.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const getpidNextSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <sys/types.h>
pid_t getpid(void) {
  static pid_t (*next)(void);
  if (next == NULL) next = (pid_t (*)(void))dlsym(RTLD_NEXT, "getpid");
  return next();
}
"""

const hostSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* The program's own `syscall` instructions: left unpatched, because the
 * shim cannot identify its C runtime here. */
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

/* clone on a stack of the child's own: the child pops `fn` and `arg`, calls
 * fn(arg) and ends its task with SYS_exit and fn's result. */
static long __attribute__((noinline))
clone_fn(unsigned long flags, void *stack_top, int (*fn)(void *), void *arg) {
  long *sp = (long *)stack_top;
  *--sp = (long)arg;
  *--sp = (long)fn;
  register long r10 __asm__("r10") = 0;
  register long r8 __asm__("r8") = 0;
  long ret;
  __asm__ volatile("syscall\n\t"
                   "test %%rax, %%rax\n\t"
                   "jnz 1f\n\t"
                   "pop %%rax\n\t"
                   "pop %%rdi\n\t"
                   "call *%%rax\n\t"
                   "mov %%eax, %%edi\n\t"
                   "mov $60, %%eax\n\t"
                   "syscall\n\t"
                   "hlt\n\t"
                   "1:\n\t"
                   : "=a"(ret)
                   : "0"((long)SYS_clone), "D"(flags), "S"(sp), "d"(0L),
                     "r"(r10), "r"(r8)
                   : "rcx", "r11", "memory");
  return ret;
}

typedef int (*hold_fn)(int, int);
static hold_fn hold_lock;
static int held_lock;
static int hold_across;
static volatile int holder_ready;
static volatile int *child_started;   /* shared with every kind of child */
static volatile int thread_done;
static const char *noop;

static void *holder_thread(void *arg) {
  (void)arg;
  if (!hold_lock(held_lock, 1)) _exit(30);
  if (!hold_across) hold_lock(held_lock, 0);
  __atomic_store_n(&holder_ready, 1, __ATOMIC_RELEASE);
  if (hold_across) {
    while (!__atomic_load_n(child_started, __ATOMIC_ACQUIRE)) {
    }
    hold_lock(held_lock, 0);
  }
  return NULL;
}

static int child_read(void *name) {
  __atomic_store_n(child_started, 1, __ATOMIC_RELEASE);
  int fd = open((const char *)name, O_RDONLY);
  if (fd < 0) return 20;
  char buf[16];
  if (read(fd, buf, sizeof(buf)) <= 0) return 21;
  close(fd);
  return 0;
}

static int thread_read(void *name) {
  int r = child_read(name);
  __atomic_store_n(&thread_done, r == 0 ? 1 : 2, __ATOMIC_RELEASE);
  return r;
}

static int child_exec(void *unused) {
  (void)unused;
  __atomic_store_n(child_started, 1, __ATOMIC_RELEASE);
  char *args[] = {(char *)noop, NULL};
  execv(noop, args);
  return 22;
}

static int wait_ok(pid_t pid) {
  int status = 0;
  if (pid <= 0) return 0;
  if (waitpid(pid, &status, __WALL) != pid) return 0;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static char child_stack[256 * 1024] __attribute__((aligned(16)));

/* argv: tree route lock(hold:N|release:N) noop */
int main(int argc, char **argv) {
  if (argc < 5 || chdir(argv[1]) != 0) return 2;
  const char *route = argv[2];
  const char *lock = argv[3];
  noop = argv[4];
  /* A child that waits for ever on a shim lock fails the run. */
  alarm(60);
  hold_across = lock[0] == 'h';
  held_lock = atoi(strchr(lock, ':') + 1);
  hold_lock = (hold_fn)dlsym(RTLD_DEFAULT, "repro_test_fork_hold_lock");
  if (hold_lock == NULL) return 4;
  child_started = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (child_started == MAP_FAILED) return 5;
  pthread_t t;
  if (pthread_create(&t, NULL, holder_thread, NULL) != 0) return 3;
  while (!__atomic_load_n(&holder_ready, __ATOMIC_ACQUIRE)) {
  }
  void *top = child_stack + sizeof(child_stack);
  int ok = 0;
  if (strcmp(route, "fork") == 0) {
    pid_t pid = fork();
    if (pid == 0) _exit(child_read("input.txt"));
    ok = wait_ok(pid);
  } else if (strcmp(route, "inline-clone") == 0) {
    pid_t pid = (pid_t)raw6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) raw6(SYS_exit_group, child_read("input.txt"), 0, 0, 0, 0, 0);
    ok = wait_ok(pid);
  } else if (strcmp(route, "vm-process") == 0) {
    ok = wait_ok((pid_t)clone_fn(CLONE_VM | SIGCHLD, top, child_read,
                                 "input.txt"));
  } else if (strcmp(route, "thread") == 0) {
    long tid = clone_fn(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                            CLONE_THREAD | CLONE_SYSVSEM,
                        top, thread_read, "input.txt");
    if (tid > 0) {
      while (__atomic_load_n(&thread_done, __ATOMIC_ACQUIRE) == 0) {
      }
      /* Let the thread's SYS_exit leave the stack before it is reused. */
      struct timespec pause = {0, 50000000};
      nanosleep(&pause, NULL);
      ok = thread_done == 1;
    }
  } else if (strcmp(route, "vfork-exec") == 0) {
    ok = wait_ok((pid_t)clone_fn(CLONE_VM | CLONE_VFORK | SIGCHLD, top,
                                 child_exec, NULL));
  } else {
    return 6;
  }
  if (!ok) return 10;
  pthread_join(t, NULL);
  /* The creator keeps recording after its child is gone. */
  int fd = open("parent-after.txt", O_RDONLY);
  if (fd < 0) return 11;
  close(fd);
  printf("host done route=%s\n", route);
  return 0;
}
"""

type
  Fixture = object
    work, snoopBin, host, noop, getpidLib: string
    env: StringTableRef
  Outcome = object
    code: int
    unseen, skipped, unidentified: bool
    childOpen, parentOpen, noopStart: bool

proc setUpFixture(tag: string; shimFlags: openArray[string]): Fixture =
  result.work = expandFilename(getTempDir()) /
    ("io-mon-unseen-fork-" & tag & "-" & $getCurrentProcessId())
  removeDir(result.work)
  createDir(result.work)
  let shimLib = buildPrivateLinuxShimWithFlags(repoRoot, shimFlags)
  result.snoopBin = result.work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--out:" & result.snoopBin, snoopSrc])
  checkpoint(cli.output)
  doAssert cli.code == 0, "io-mon CLI build failed"
  let cc = getEnv("CC", "cc")
  proc build(args: seq[string]) =
    let r = run(cc, args)
    checkpoint(r.output)
    doAssert r.code == 0, "fixture build failed: " & args.join(" ")
  result.host = result.work / "unseen-host"
  writeFile(result.host & ".c", hostSource)
  build(@[result.host & ".c", "-O0", "-pthread", "-ldl", "-o", result.host])
  result.noop = result.work / "noop"
  writeFile(result.noop & ".c", "int main(void) { return 0; }\n")
  build(@[result.noop & ".c", "-o", result.noop])
  result.getpidLib = result.work / "libgetpid_next.so"
  writeFile(result.work / "getpid_next.c", getpidNextSource)
  build(@["-shared", "-fPIC", result.work / "getpid_next.c", "-ldl", "-o",
    result.getpidLib])
  result.env = unmonitoredEnv()
  result.env["REPRO_MONITOR_SHIM_LIB"] = shimLib
  result.env["LD_PRELOAD"] = result.getpidLib

proc capture(f: Fixture; route, lock: string): Outcome =
  let tag = route & "-" & lock.replace(":", "")
  let tree = f.work / ("tree-" & tag)
  createDir(tree)
  writeFile(tree / "input.txt", "child input\n")
  writeFile(tree / "parent-after.txt", "parent\n")
  let depfile = f.work / (tag & ".iomon")
  let cap = run(f.snoopBin, @["run", "--depfile", depfile, "--", f.host,
    tree, route, lock, f.noop], f.env)
  checkpoint(tag & " (exit " & $cap.code & "): " & cap.output)
  result.code = cap.code
  if not fileExists(depfile):
    return
  let dep = readMonitorDepFile(depfile)
  for r in dep.records:
    if r.kind == mrEventLoss:
      checkpoint(tag & ": event-loss " & r.detail)
  result.unseen = dep.records.anyIt(it.kind == mrEventLoss and
    unseenDetail in it.detail)
  result.skipped = dep.records.anyIt(it.kind == mrEventLoss and
    it.detail.startsWith(skippedDetail))
  result.unidentified = dep.records.anyIt(it.kind == mrEventLoss and
    unidentifiedDetail in it.detail)
  result.childOpen = dep.records.anyIt(it.kind == mrFileOpen and
    it.path == tree / "input.txt")
  result.parentOpen = dep.records.anyIt(it.kind == mrFileOpen and
    it.path == tree / "parent-after.txt")
  result.noopStart = dep.records.anyIt(it.kind == mrProcessStart and
    it.path == f.noop)

suite "io-mon Linux shim: a fork-like child the shim did not see":
  when defined(amd64):
    test "t_every_hook_loads_the_word_first":
      ## Each `repro_hook_*` begins with a call whose own first act is
      ## `unseenForkCheck`, or with one of two prefixes that read only their
      ## arguments; and those calls begin with it.
      let src = readFile(repoRoot / "src/io_mon/shim/linux_preload.nim")
      let lines = src.splitLines()
      var hooks = 0
      var i = 0
      while i < lines.len:
        var m: array[1, string]
        if lines[i].match(re"^proc (repro_hook_\w+)\*?\(", m):
          inc hooks
          var j = i
          while not lines[j].strip().endsWith("="): inc j
          var first = ""
          var k = j + 1
          while k < lines.len and (lines[k].startsWith("  ") or
                                   lines[k].strip().len == 0):
            let t = lines[k].strip()
            if t.len > 0 and not t.startsWith("#"):
              first = t
              break
            inc k
          let ok = first.startsWith("if shouldBypass():") or
            first.startsWith("if bypassEvidence():") or
            first.startsWith("if unseenForkCheck():") or
            (m[0] == "repro_hook_raw_syscall" and
             first == "if callResult == 0 and isRawChildCreation(number):") or
            (m[0] == "repro_hook_wordexp" and
             first == "if (ctx.flags and wordexpNoCmd) == 0 and")
          checkpoint(m[0] & ": " & first)
          check ok
          i = k
        else:
          inc i
      check hooks >= 50
      for guard in ["proc shouldBypass(): bool {.inline, raises: [].} =",
                    "proc bypassEvidence(): bool {.inline, raises: [].} ="]:
        let at = src.find(guard)
        check at >= 0
        let body = src[at + guard.len .. min(src.len - 1, at + guard.len + 900)]
        let firstCode = body.splitLines().filterIt(
          it.strip().len > 0 and not it.strip().startsWith("#"))[0].strip()
        checkpoint(guard & " -> " & firstCode)
        check firstCode == "if unseenForkCheck():"

    let marker = setUpFixture("marker", ["-d:ioMonShimForkLockTest"])

    test "a: an unseen fork-like child resets itself and reports it":
      let o = capture(marker, "inline-clone", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified      # precondition: no site was patched
      check o.unseen
      check o.skipped
      check not o.childOpen
      check o.parentOpen

    test "b: a CLONE_VM process waits for a live holder, unchanged":
      let o = capture(marker, "vm-process", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.parentOpen

    test "c: a CLONE_THREAD thread waits for a live holder, unchanged":
      let o = capture(marker, "thread", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.parentOpen

    test "d: a vfork child that execs is unchanged":
      let o = capture(marker, "vfork-exec", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.noopStart
      check o.parentOpen

    test "e: control: a libc fork child is seen":
      let o = capture(marker, "fork", "release:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.childOpen
      check o.parentOpen

    removeDir(marker.work)

    let fallback = setUpFixture("fallback",
      ["-d:ioMonShimForkLockTest", "-d:ioMonUnseenForkFallbackTest"])

    test "f: fallback: the fork-like child passes its calls through":
      let o = capture(fallback, "inline-clone", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check o.unseen
      check not o.childOpen
      check o.parentOpen

    test "f: fallback: a CLONE_VM process leaves its creator recording":
      let o = capture(fallback, "vm-process", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check o.unseen
      check o.parentOpen

    test "f: fallback: control: a libc fork child is seen":
      let o = capture(fallback, "fork", "release:" & heldLock)
      check o.code == 0
      check not o.unseen
      check o.childOpen
      check o.parentOpen

    removeDir(fallback.work)
