## A fork child of a multi-threaded process never drops evidence silently.
##
## WHY. A thread of a multi-threaded process may hold one of the shim's locks
## at the instant another thread forks. The child inherits that lock held by
## a thread that does not exist in it, so recording anything there could wait
## forever. The shim therefore used to make EVERY child of a multi-threaded
## parent skip monitor bookkeeping until it exec'd -- and a child that read a
## file before its exec (or that never exec'd) left a capture that graded
## complete without that read.
##
## Now the libc fork child samples, in its atfork handler, whether any shim
## lock was held at the fork. When none was (the common case), it records like
## the child of a single-threaded parent. When one was, or when the child was
## made by a raw fork-like system call (`syscall(SYS_clone)`, glibc's
## `clone()` or `_Fork()`, or an inline `syscall` instruction the trap
## replays), which runs
## no atfork reset at all, it still skips bookkeeping, but a hook that would
## have produced evidence reports event-loss.
##
## WHAT IS GRADED. A host starts a second thread, then forks a child that
## opens and reads a file through libc and either execs a no-op program or
## `_exit`s. Each capture must record the child's open, or report the loss and
## not be complete; it must never be complete without the open.
##
## - libc `fork` with an idle second thread: no lock can be held, so the open
##   must be recorded, with no skipped-evidence loss.
## - libc `fork` with a second thread hammering hooked calls: forty forks per
##   run, each child reading its own file; every one is recorded or the
##   capture reports the loss.
## - libc `fork` whose child resets signal state through `syscall(2)` before
##   exec'ing, as Chromium's launcher does: the child records, and the
##   capture stays complete (those calls read nothing).
## - raw clones (`syscall(SYS_clone)`, glibc `clone()`, glibc 2.34's
##   `_Fork()`, and on x86_64 an inline `syscall` instruction), none of which
##   runs atfork handlers: the child skips bookkeeping, so the
##   capture must report the skipped-evidence loss and not be complete.
## - the same raw clones from a single-threaded parent: no lock can be held,
##   so the child records its open under its own pid, after its own
##   process-start, and the capture is complete with no loss.
## - libc `fork` while a second thread holds a shim lock, each lock the
##   atfork child handler checks in turn: the child must skip and report.
##   Contention cannot force that path, so a shim built with the test-only
##   `-d:ioMonShimForkLockTest` exports `repro_test_fork_hold_lock`, which
##   the second thread calls to take the lock and give it back after the
##   child started. A control gives it back before the fork and must record.
##
## A FORK-LIKE CHILD THE SHIM DID NOT SEE CREATED (SEC-818), the second suite.
##
## WHY. Every path that resets a fork child's copy of the shim's state (the
## libc atfork child handler, the raw-fork child callback of the `syscall(2)`
## route and of the trap handler) needs the shim to see the call. A program's
## inline `clone` in code the shim left unpatched is not seen, and its child,
## made while another thread held a shim lock, waited on that lock for ever
## at its first hooked call. The shim leaves every site unpatched when it
## cannot identify its C runtime (two listed files that both hold the anchor
## names, for one), and code it never patches (a JIT page, a raw clone in an
## image it does not scan) makes the same unseen child.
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
## WHAT IS GRADED. Under `io-mon run`, with a library after the shim that
## defines every anchor name and that the launcher lists beside libc (two
## listed holders: the C runtime is not identified and no site is patched,
## which every case checks), a host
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
##   creator recording; the control stays clean;
## - (h) as deployed under agent-harbor, a participant after the shim that
##   defines `getpid` only: the C runtime is identified, the inline clone is
##   trapped, and its child takes the seen fork-child path: no hang, no new
##   loss, the creator recording.
##
## A static case checks that every hook's first statement is a call that
## loads the word first, or one of two prefixes that read no shim state.
##
## Mocks: none. Real programs, real shim, real files. The held-lock cases
## add one test-only export to the shim, and the fallback cases one test-only
## define, and nothing else.

import foreign_preload_isolation

import std/[os, osproc, re, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import unmonitored_env
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  skippedEvidenceDetail = "linux fork child skipped evidence before exec"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__)
/* The only `syscall` instruction in this program, patched to trap. */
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
#endif

static const char *noop;
static const char *ending;
static volatile int stop = 0;

/* An idle second thread: it makes the process multi-threaded and is never
 * inside a hook. */
static void *idle_thread(void *arg) {
  (void)arg;
  for (;;) pause();
  return NULL;
}

/* A second thread hammering hooked calls, so a fork can catch it holding a
 * shim lock. */
static void *busy_thread(void *arg) {
  (void)arg;
  struct stat st;
  while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE)) {
    int fd = open("busy.txt", O_RDONLY);
    if (fd >= 0) {
      char c;
      (void)read(fd, &c, 1);
      close(fd);
    }
    (void)stat("busy.txt", &st);
  }
  return NULL;
}

/* A second thread holding shim lock `held_lock` at the fork, through the
 * test-only export of a shim built with -d:ioMonShimForkLockTest. It takes
 * the lock, says so, and gives it back only once the child has started:
 * the child's atfork handler ran before that, so the child sees the lock
 * held every time. ("release" mode gives it back before saying so.) */
typedef int (*hold_fn)(int, int);
static hold_fn hold_lock;
static int held_lock;
static int hold_across_fork;
static volatile int lock_state = 0;   /* 1 once the holder is ready */
static volatile int *child_started;   /* shared with the child */

static void *holder_thread(void *arg) {
  (void)arg;
  if (!hold_lock(held_lock, 1)) _exit(30);
  if (!hold_across_fork) hold_lock(held_lock, 0);
  __atomic_store_n(&lock_state, 1, __ATOMIC_RELEASE);
  if (hold_across_fork) {
    while (!__atomic_load_n(child_started, __ATOMIC_ACQUIRE)) {
    }
    hold_lock(held_lock, 0);
  }
  return NULL;
}

/* The child's evidence: a libc open and read, then the chosen ending.
 * "sigreset-exec" first resets signal state through syscall(2), as
 * Chromium's process launcher does between fork and exec. */
static int child_body(void *name) {
  /* A child that waits forever on a shim lock fails the run (the parent's
   * alarm is not inherited). */
  alarm(60);
  if (strcmp(ending, "sigreset-exec") == 0) {
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigset_t none;
    sigemptyset(&none);
    if (syscall(SYS_rt_sigaction, SIGTERM, &dfl, NULL, 8) != 0) _exit(23);
    if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, &none, NULL, 8) != 0)
      _exit(24);
  }
  int fd = open((const char *)name, O_RDONLY);
  if (fd < 0) _exit(20);
  char buf[16];
  if (read(fd, buf, sizeof(buf)) <= 0) _exit(21);
  close(fd);
  if (strcmp(ending, "exec") == 0 || strcmp(ending, "sigreset-exec") == 0) {
    char *args[] = {(char *)noop, NULL};
    execv(noop, args);
    _exit(22);
  }
  _exit(0);
}

static int wait_ok(pid_t pid) {
  int status = 0;
  if (pid < 0) return 0;
  if (waitpid(pid, &status, 0) != pid) return 0;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static char clone_stack[256 * 1024];

static int fork_one(const char *route, const char *name) {
  pid_t pid;
  if (strcmp(route, "fork") == 0) {
    pid = fork();
    if (pid == 0) {
      if (child_started) __atomic_store_n(child_started, 1, __ATOMIC_RELEASE);
      child_body((void *)name);
    }
  } else if (strcmp(route, "syscall-clone") == 0) {
    pid = (pid_t)syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) child_body((void *)name);
#if __GLIBC_PREREQ(2, 34)
  } else if (strcmp(route, "_Fork") == 0) {
    pid = _Fork();
    if (pid == 0) child_body((void *)name);
#endif
  } else if (strcmp(route, "glibc-clone") == 0) {
    pid = clone(child_body, clone_stack + sizeof(clone_stack), SIGCHLD,
                (void *)name);
#if defined(__x86_64__)
  } else if (strcmp(route, "inline-clone") == 0) {
    pid = (pid_t)raw6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) child_body((void *)name);
#endif
  } else {
    return 0;
  }
  return wait_ok(pid);
}

/* argv: tree route thread(none|idle|busy|hold:N|release:N) ending(exec|exit)
 * noop count */
int main(int argc, char **argv) {
  if (argc < 7 || chdir(argv[1]) != 0) return 2;
  const char *route = argv[2];
  const char *thread = argv[3];
  ending = argv[4];
  noop = argv[5];
  int count = atoi(argv[6]);
  /* A shim lock wait that never ends fails the run instead of hanging it. */
  alarm(60);
  pthread_t t;
  void *(*body)(void *) = idle_thread;
  if (strcmp(thread, "busy") == 0) {
    body = busy_thread;
  } else if (strncmp(thread, "hold:", 5) == 0 ||
             strncmp(thread, "release:", 8) == 0) {
    hold_across_fork = thread[0] == 'h';
    held_lock = atoi(strchr(thread, ':') + 1);
    hold_lock = (hold_fn)dlsym(RTLD_DEFAULT, "repro_test_fork_hold_lock");
    if (hold_lock == NULL) return 4;
    child_started = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (child_started == MAP_FAILED) return 5;
    *child_started = 0;
    body = holder_thread;
  }
  /* "none": a single-threaded parent. */
  if (strcmp(thread, "none") != 0 && pthread_create(&t, NULL, body, NULL) != 0)
    return 3;
  if (hold_lock != NULL) {
    while (!__atomic_load_n(&lock_state, __ATOMIC_ACQUIRE)) {
    }
  }
  if (strcmp(thread, "busy") == 0) {
    struct timespec pause = {0, 2000000};
    nanosleep(&pause, NULL);
  }
  for (int i = 0; i < count; i++) {
    char name[32];
    snprintf(name, sizeof(name), "input-%d.txt", i);
    if (!fork_one(route, name)) return 10;
  }
  __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
  if (strcmp(thread, "busy") == 0 || hold_lock != NULL) pthread_join(t, NULL);
  return 0;
}
"""

type Fixture = object
  work, snoopBin, host, noop: string
  env: StringTableRef

proc setUpFixture(tag: string; shimFlags: openArray[string] = []): Fixture =
  result.work = expandFilename(getTempDir()) /
    ("io-mon-fork-child-" & tag & "-" & $getCurrentProcessId())
  removeDir(result.work)
  createDir(result.work)
  let shimLib =
    if shimFlags.len == 0: buildPrivateLinuxShim(repoRoot)
    else: buildPrivateLinuxShimWithFlags(repoRoot, shimFlags)
  result.snoopBin = result.work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--out:" & result.snoopBin, snoopSrc])
  checkpoint(cli.output)
  doAssert cli.code == 0, "io-mon CLI build failed"
  let cc = getEnv("CC", "cc")
  result.host = result.work / "fork-host"
  writeFile(result.host & ".c", hostSource)
  let hostCc = run(cc, @[result.host & ".c", "-O0", "-pthread", "-o",
    result.host])
  checkpoint(hostCc.output)
  doAssert hostCc.code == 0, "host build failed"
  result.noop = result.work / "noop"
  writeFile(result.noop & ".c", "int main(void) { return 0; }\n")
  let noopCc = run(cc, @[result.noop & ".c", "-o", result.noop])
  doAssert noopCc.code == 0, "noop build failed"
  result.env = unmonitoredEnv()
  result.env["REPRO_MONITOR_SHIM_LIB"] = shimLib

type Outcome = object
  missing: int
  skippedLoss: bool
  complete: bool
  ownIdentity: bool  ## every input open is the child's own: its pid has a
                     ## process-start whose parent pid has one too
  losses: int

proc capture(f: Fixture; tag, route, thread, ending: string;
             count: int; fileTransport = false): Outcome =
  ## `fileTransport`: capture on the file transport
  ## (`REPRO_MONITOR_DEP_SHM_DISABLE=1`), which keeps every record's pid, so
  ## `ownIdentity` can be read; the default transport keeps a record's
  ## identity only as far as the dependency set needs it.
  let tree = f.work / ("tree-" & tag)
  createDir(tree)
  writeFile(tree / "busy.txt", "b\n")
  for i in 0 ..< count:
    writeFile(tree / ("input-" & $i & ".txt"), "child input\n")
  let depfile = f.work / (tag & ".iomon")
  var env = f.env
  if fileTransport:
    env = newStringTable(modeCaseSensitive)
    for k, v in f.env: env[k] = v
    env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
  let cap = run(f.snoopBin, @["run", "--depfile", depfile, "--", f.host,
    tree, route, thread, ending, f.noop, $count], env)
  checkpoint(tag & ": " & cap.output)
  doAssert cap.code == 0, tag & ": host failed with " & $cap.code
  let dep = readMonitorDepFile(depfile)
  for i in 0 ..< count:
    let path = tree / ("input-" & $i & ".txt")
    if not dep.records.anyIt(it.kind == mrFileOpen and it.path == path):
      inc result.missing
  result.skippedLoss = dep.records.anyIt(it.kind == mrEventLoss and
    it.detail.startsWith(skippedEvidenceDetail))
  result.complete = dep.completeness == mcComplete
  result.losses = dep.records.countIt(it.kind == mrEventLoss)
  var started: seq[(uint64, uint64)]   # (pid, parent pid) of each start
  for r in dep.records:
    if r.kind == mrProcessStart: started.add((r.osPid, r.parentOsPid))
  proc childStart(pid: uint64): bool =
    for (p, parent) in started:
      if p == pid and started.anyIt(it[0] == parent): return true
    false
  result.ownIdentity = true
  for i in 0 ..< count:
    let path = tree / ("input-" & $i & ".txt")
    for r in dep.records:
      if r.kind == mrFileOpen and r.path == path and not childStart(r.osPid):
        result.ownIdentity = false
  for r in dep.records:
    if r.kind == mrEventLoss:
      checkpoint(tag & ": event-loss " & r.detail)
  checkpoint(tag & ": missing " & $result.missing & ", skipped-evidence loss: " &
    $result.skippedLoss & ", completeness: " & $dep.completeness)

suite "io-mon Linux shim: fork children of multi-threaded processes":
  test "t_libc_fork_child_records_its_evidence":
    ## No lock can be held by an idle thread, so the child records its open.
    let f = setUpFixture("libc")
    for ending in ["exec", "exit"]:
      let o = capture(f, "fork-idle-" & ending, "fork", "idle", ending, 1)
      check o.missing == 0
      check not o.skippedLoss
    removeDir(f.work)

  test "t_launcher_child_resetting_signals_stays_complete":
    ## rt_sigaction and rt_sigprocmask through syscall(2) read nothing, so a
    ## recording child that makes them adds no loss.
    let f = setUpFixture("sig")
    let o = capture(f, "fork-sigreset", "fork", "idle", "sigreset-exec", 1)
    check o.missing == 0
    check not o.skippedLoss
    check o.complete
    removeDir(f.work)

  test "t_libc_fork_child_under_contention_is_recorded_or_reported":
    ## Every child's open is in the capture, or the capture reports the loss
    ## and is not complete.
    let f = setUpFixture("busy")
    for attempt in 0 ..< 3:
      let o = capture(f, "fork-busy-" & $attempt, "fork", "busy", "exit", 40)
      check o.missing == 0 or (o.skippedLoss and not o.complete)
      check not (o.complete and o.missing > 0)
    removeDir(f.work)

  test "t_raw_clone_child_reports_skipped_evidence":
    ## A raw clone runs no atfork reset, so its child skips bookkeeping; the
    ## open it made is then reported as loss, never silently dropped.
    let f = setUpFixture("raw")
    var routes = @["syscall-clone", "glibc-clone", "_Fork"]
    when defined(amd64):
      routes.add "inline-clone"
    for route in routes:
      for ending in ["exec", "exit"]:
        let o = capture(f, route & "-" & ending, route, "idle", ending, 1)
        # The parent is multi-threaded, so a raw clone's child always skips:
        # its open is missing and the loss is reported.
        check o.missing == 1
        check o.skippedLoss
        check not o.complete
    removeDir(f.work)

  test "t_raw_clone_child_of_a_single_threaded_parent_records_as_itself":
    ## A single-threaded parent's raw clone child keeps recording, as a libc
    ## fork child does: under its own pid, after its own process-start, into
    ## its own fragment, and the capture is complete. Through io-mon df61531
    ## its records carried the parent's cached pid, it recorded no
    ## process-start, and the syscall(2) and inline routes graded the capture
    ## incomplete with `unsupported nr=56` from the clone itself.
    let f = setUpFixture("single")
    var routes = @["syscall-clone", "glibc-clone", "_Fork"]
    when defined(amd64):
      routes.add "inline-clone"
    for route in routes:
      for ending in ["exec", "exit"]:
        let o = capture(f, "single-" & route & "-" & ending, route, "none",
          ending, 1, fileTransport = true)
        check o.missing == 0
        check o.ownIdentity
        check not o.skippedLoss
        check o.losses == 0
        check o.complete
    removeDir(f.work)

  test "t_libc_fork_child_with_a_held_shim_lock_reports_skipped_evidence":
    ## Deterministic: a second thread holds one shim lock across the fork
    ## (through the test-only export of a `-d:ioMonShimForkLockTest` shim)
    ## and gives it back only after the child started. The child must find
    ## it held, skip bookkeeping, and report the open it made as loss. One
    ## case per lock the atfork child handler checks; dropping any of them
    ## from the check records into possibly half-updated state and fails
    ## its case here. The control takes and gives back the same lock before
    ## the fork, and must record.
    let f = setUpFixture("held", ["-d:ioMonShimForkLockTest"])
    for lock in 0 .. 8:
      let held = capture(f, "fork-hold-" & $lock, "fork", "hold:" & $lock,
        "exit", 1)
      check held.missing == 1
      check held.skippedLoss
      check not held.complete
      let control = capture(f, "fork-release-" & $lock, "fork",
        "release:" & $lock, "exit", 1)
      check control.missing == 0
      check not control.skippedLoss
    removeDir(f.work)

const
  unseenDetail = "created by a call the monitor did not see"
  unidentifiedDetail = "C runtime could not be identified"
  heldLock = "2"
    ## The first of the POD tables' locks, the one a stuck child waited on.
  scanLock = "1"
    ## The library-scan lock, which the process-exit shutdown takes: held at
    ## the clone, a child that ran the shutdown would wait on it for ever.

const unseenAnchorsSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sched.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>
/* Every name the shim locates the C runtime by, each forwarding to the next
 * definition. Listed beside libc, it is a second listed holder: the C
 * runtime is not identified, and no site is patched. */
pid_t getpid(void) {
  static pid_t (*next)(void);
  if (next == NULL) next = (pid_t (*)(void))dlsym(RTLD_NEXT, "getpid");
  return next();
}
pid_t getppid(void) {
  static pid_t (*next)(void);
  if (next == NULL) next = (pid_t (*)(void))dlsym(RTLD_NEXT, "getppid");
  return next();
}
int sched_yield(void) {
  static int (*next)(void);
  if (next == NULL) next = (int (*)(void))dlsym(RTLD_NEXT, "sched_yield");
  return next();
}
"""

const participantGetpidSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <sys/types.h>
/* As an agent-harbor stackable-hooks participant exports it: getpid only,
 * forwarding to the next definition. */
pid_t getpid(void) {
  static pid_t (*next)(void);
  if (next == NULL) next = (pid_t (*)(void))dlsym(RTLD_NEXT, "getpid");
  return next();
}
"""

const unseenHostSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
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

/* Whether any file in the run's fragment directory holds `needle`: 1 or 0,
 * -1 when it cannot be read (no fragment directory: the set transport).
 * Raw system calls only, which this host leaves unpatched, so no hook runs
 * and no shim lock is needed while another thread holds one. */
static char frag_buf[1 << 20];
static int fragments_mention(const char *needle) {
  const char *dir = getenv("REPRO_MONITOR_FRAGMENT_DIR");
  if (dir == NULL || dir[0] == '\0') return -1;
  long dfd = raw6(SYS_openat, AT_FDCWD, (long)dir, O_RDONLY | O_DIRECTORY,
                  0, 0, 0);
  if (dfd < 0) return -1;
  size_t nlen = strlen(needle);
  int found = 0;
  char ents[4096];
  for (;;) {
    long n = raw6(SYS_getdents64, dfd, (long)ents, sizeof(ents), 0, 0, 0);
    if (n <= 0) break;
    for (long off = 0; off < n && !found;) {
      unsigned short reclen = *(unsigned short *)(ents + off + 16);
      const char *name = ents + off + 19;
      off += reclen;
      if (name[0] == '.') continue;
      long fd = raw6(SYS_openat, dfd, (long)name, O_RDONLY, 0, 0, 0);
      if (fd < 0) continue;
      long len = 0, got;
      while (len < (long)sizeof(frag_buf) &&
             (got = raw6(SYS_read, fd, (long)(frag_buf + len),
                         (long)sizeof(frag_buf) - len, 0, 0, 0)) > 0)
        len += got;
      raw6(SYS_close, fd, 0, 0, 0, 0, 0);
      if (len >= (long)nlen && memmem(frag_buf, (size_t)len, needle, nlen))
        found = 1;
    }
  }
  raw6(SYS_close, dfd, 0, 0, 0, 0, 0);
  return found;
}

static int count_shim(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size;
  if (strstr(info->dlpi_name, "librepro_monitor_shim") != NULL)
    ++*(int *)data;
  return 0;
}

/* argv: tree route lock(hold:N|release:N) noop */
int main(int argc, char **argv) {
  int shims = 0;
  dl_iterate_phdr(count_shim, &shims);
  printf("shim-loaded=%d\n", shims);
  fflush(stdout);
  if (argc < 5 || chdir(argv[1]) != 0) return 2;
  const char *route = argv[2];
  const char *lock = argv[3];
  noop = argv[4];
  /* A child that waits for ever on a shim lock fails the run. */
  alarm(60);
  /* Before the holder takes its lock (this hooked open needs the
   * descriptor table's): the record the exit routes' child must not flush
   * again, still in this thread's buffered batch at the clone. */
  if (strncmp(route, "inline-clone-", 13) == 0) {
    int before = open("parent-before.txt", O_RDONLY);
    if (before < 0) return 12;
    close(before);
  }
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
  } else if (strncmp(route, "inline-clone-", 13) == 0 &&
             (strcmp(route + 13, "exit") == 0 ||
              strcmp(route + 13, "return") == 0 ||
              strcmp(route + 13, "pthread-exit") == 0 ||
              strcmp(route + 13, "sigterm") == 0)) {
    /* The child's first contact with the shim is its exit: exit(3), a
     * return from main (the exit handlers and the shim's destructor, no
     * hooked call before them), or pthread_exit (the thread-exit key
     * destructors first). The open of parent-before.txt the creator made
     * at the start, still in its buffered batch, must not be flushed again
     * by the child. It is still in that batch now, unflushed (shown, raw,
     * on the file transport), or the child's 'exactly once' proves nothing.
     * On the set transport there is no batch: every record is in the set,
     * whose shard files share the fragment directory, as soon as it is
     * made, so the same scan reads 1 there. */
    printf("pre-clone-flushed=%d\n", fragments_mention("parent-before.txt"));
    fflush(stdout);
    pid_t pid = (pid_t)raw6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
      __atomic_store_n(child_started, 1, __ATOMIC_RELEASE);
      if (strcmp(route + 13, "exit") == 0) exit(0);
      if (strcmp(route + 13, "pthread-exit") == 0) pthread_exit(NULL);
      if (strcmp(route + 13, "sigterm") == 0) {
        /* Killed by a terminating signal the shim handles, before any
         * hooked call: the raw getpid and kill reach no hook. */
        raw6(SYS_kill, raw6(SYS_getpid, 0, 0, 0, 0, 0, 0), SIGTERM, 0, 0, 0,
             0);
        raw6(SYS_exit_group, 31, 0, 0, 0, 0, 0);
      }
      return 0;
    }
    printf("child-pid=%d\n", (int)pid);
    if (strcmp(route + 13, "sigterm") == 0) {
      int status = 0;
      ok = waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) &&
           WTERMSIG(status) == SIGTERM;
    } else {
      ok = wait_ok(pid);
    }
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

const unseenSeccompWrapSource = """
#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
/* Makes madvise(MADV_WIPEONFORK) answer 0 without running, then execs the
 * rest of its arguments: an advice the kernel reports and does not apply. */
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_madvise, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
             offsetof(struct seccomp_data, args[2])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 18 /* MADV_WIPEONFORK */, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {sizeof(f) / sizeof(f[0]), f};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 3;
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return 4;
  /* The precondition, measured: the call answers 0. */
  void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  printf("wipeonfork-answer=%ld\n",
         syscall(SYS_madvise, page, 4096, 18));
  fflush(stdout);
  execv(argv[1], argv + 1);
  return 5;
}
"""

type
  UnseenFixture = object
    work, snoopBin, host, noop, anchorsLib, participantLib: string
    env: StringTableRef
  UnseenOutcome = object
    code: int
    unseen, skipped, unidentified: bool
    childOpen, parentOpen, noopStart: bool
    output: string
    beforeOpens: int   ## records of the creator's open made before the clone
    preCloneFlushed: string  ## the host's raw look at the fragments: "0" = still buffered
    childRecords: int  ## records carrying the child's pid (file transport)
    childUnseenLoss: int  ## of those, the child's own unseen-creation loss

proc setUpUnseenFixture(tag: string; shimFlags: openArray[string]):
    UnseenFixture =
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
  writeFile(result.host & ".c", unseenHostSource)
  build(@[result.host & ".c", "-O0", "-pthread", "-ldl", "-o", result.host])
  result.noop = result.work / "noop"
  writeFile(result.noop & ".c", "int main(void) { return 0; }\n")
  build(@[result.noop & ".c", "-o", result.noop])
  result.anchorsLib = result.work / "libanchors_next.so"
  writeFile(result.work / "anchors_next.c", unseenAnchorsSource)
  build(@["-shared", "-fPIC", result.work / "anchors_next.c", "-o",
    result.anchorsLib])
  result.participantLib = result.work / "libgetpid_next.so"
  writeFile(result.work / "getpid_next.c", participantGetpidSource)
  build(@["-shared", "-fPIC", result.work / "getpid_next.c", "-o",
    result.participantLib])
  result.env = unmonitoredEnv()
  result.env["REPRO_MONITOR_SHIM_LIB"] = shimLib
  result.env["LD_PRELOAD"] = result.anchorsLib

proc captureUnseen(f: UnseenFixture; route, lock: string;
                   wrapper = ""; fileTransport = false;
                   participant = false): UnseenOutcome =
  ## `fileTransport`: capture on the file transport, which keeps each
  ## record's pid and every copy of a re-flushed frame. `participant`: the
  ## getpid-only participant after the shim, unlisted, instead of the listed
  ## anchors library.
  let tag = route & "-" & lock.replace(":", "") &
    (if wrapper.len > 0: "-wrapped" else: "") &
    (if fileTransport: "-file" else: "") &
    (if participant: "-participant" else: "")
  let tree = f.work / ("tree-" & tag)
  createDir(tree)
  writeFile(tree / "input.txt", "child input\n")
  writeFile(tree / "parent-after.txt", "parent\n")
  writeFile(tree / "parent-before.txt", "parent\n")
  let depfile = f.work / (tag & ".iomon")
  let command = (if wrapper.len > 0: @[wrapper] else: @[]) &
    @[f.host, tree, route, lock, f.noop]
  var env = newStringTable(modeCaseSensitive)
  for k, v in f.env: env[k] = v
  if fileTransport:
    env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
  var listed: seq[string]
  if participant:
    env["LD_PRELOAD"] = f.participantLib
  else:
    listed = @["--exempt-image", f.anchorsLib]
  let cap = run(f.snoopBin, @["run", "--depfile", depfile] & listed & @["--"] &
    command, env)
  result.output = cap.output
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
    it.detail.startsWith(skippedEvidenceDetail))
  result.unidentified = dep.records.anyIt(it.kind == mrEventLoss and
    unidentifiedDetail in it.detail)
  result.childOpen = dep.records.anyIt(it.kind == mrFileOpen and
    it.path == tree / "input.txt")
  result.parentOpen = dep.records.anyIt(it.kind == mrFileOpen and
    it.path == tree / "parent-after.txt")
  result.noopStart = dep.records.anyIt(it.kind == mrProcessStart and
    it.path == f.noop)
  result.beforeOpens = dep.records.countIt(it.kind == mrFileOpen and
    it.path == tree / "parent-before.txt")
  let pc = cap.output.find("pre-clone-flushed=")
  if pc >= 0:
    let rest = cap.output[pc + "pre-clone-flushed=".len .. ^1]
    result.preCloneFlushed = rest.splitLines()[0].strip()
  let at = cap.output.find("child-pid=")
  if at >= 0:
    var digits = ""
    var k = at + "child-pid=".len
    while k < cap.output.len and cap.output[k].isDigit:
      digits.add cap.output[k]
      inc k
    if digits.len > 0:
      let childPid = uint64(parseInt(digits))
      for r in dep.records:
        if r.osPid == childPid:
          inc result.childRecords
          if r.kind == mrEventLoss and unseenDetail in r.detail:
            inc result.childUnseenLoss
          checkpoint(tag & ": record under the child's pid: " & $r.kind &
            " " & r.path & " " & r.detail)

suite "io-mon Linux shim: a fork-like child the shim did not see":
  block:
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

  when defined(amd64):

    let marker = setUpUnseenFixture("marker", ["-d:ioMonShimForkLockTest"])

    test "the production shim does not export the test-only lock hold":
      ## The held-lock cases need `-d:ioMonShimForkLockTest`; the shim a
      ## monitored program meets must not carry that entry point.
      let plain = buildPrivateLinuxShim(repoRoot)
      let tree = marker.work / "tree-export"
      createDir(tree)
      var env = unmonitoredEnv()
      env["LD_PRELOAD"] = plain
      let r = run(marker.host, @[tree, "fork", "hold:" & heldLock,
        marker.noop], env)
      checkpoint("plain shim (exit " & $r.code & "): " & r.output)
      check "shim-loaded=1" in r.output   # the shim did load
      check r.code == 4   # the host's "repro_test_fork_hold_lock missing"

    test "a: an unseen fork-like child resets itself and reports it":
      let o = captureUnseen(marker, "inline-clone", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified      # precondition: no site was patched
      check o.unseen
      check o.skipped
      check not o.childOpen
      check o.parentOpen

    for route in ["inline-clone-exit", "inline-clone-return",
                  "inline-clone-pthread-exit", "inline-clone-sigterm"]:
      test "a: an unseen child whose first shim contact is its exit (" &
          route & ")":
        ## The reset then starts in the exit hook, the thread-exit flush or
        ## the destructor, outside any recording hook; its own tree-ledger
        ## write must not wait on it. And the child does no shutdown or
        ## thread-exit work: on the file transport, which keeps every copy
        ## of a frame and every record's pid, the creator's open from just
        ## before the clone is there once, and nothing carries the child's
        ## pid.
        let o = captureUnseen(marker, route, "hold:" & heldLock)
        check o.code == 0
        check o.unidentified
        check o.unseen
        check o.parentOpen
        let file = captureUnseen(marker, route, "hold:" & heldLock,
          fileTransport = true)
        check file.code == 0
        check file.unseen
        # The premise of 'exactly once': the record was still buffered,
        # unflushed, in the creator's batch at the clone.
        check file.preCloneFlushed == "0"
        check file.beforeOpens == 1
        # The only record under the child's pid is its own loss: no open, no
        # flushed creator batch, no lifecycle record of its exit.
        check file.childUnseenLoss == 1
        check file.childRecords == 1

    test "g: an advice the kernel answered 0 and did not apply":
      ## A seccomp filter makes madvise(MADV_WIPEONFORK) return 0 without
      ## running it. The shim must not trust that answer (no `wf` flag in
      ## /proc/self/smaps), so the process takes the fallback, and the
      ## unseen child passes its calls through instead of waiting.
      let wrap = marker.work / "seccomp-wrap"
      writeFile(wrap & ".c", unseenSeccompWrapSource)
      let cc = run(getEnv("CC", "cc"), @[wrap & ".c", "-o", wrap])
      checkpoint(cc.output)
      require cc.code == 0
      let o = captureUnseen(marker, "inline-clone", "hold:" & heldLock, wrap)
      check "wipeonfork-answer=0" in o.output   # the precondition
      check o.code == 0
      check o.unidentified
      check o.unseen
      check not o.childOpen
      check o.parentOpen

    # Every route that reaches the process-exit shutdown: exit(3), a return
    # from main, and pthread_exit of the last thread.
    for route in ["inline-clone-exit", "inline-clone-return",
                  "inline-clone-pthread-exit"]:
      test "a: an unseen child exits with the library-scan lock held (" &
          route & ")":
        ## The shutdown takes the library-scan lock; a creator thread holds
        ## it at the clone, so a child that ran the shutdown would wait on
        ## it for ever. The child must exit, with its loss.
        let o = captureUnseen(marker, route, "hold:" & scanLock)
        check o.code == 0
        check o.unseen
        check o.parentOpen

    test "b: a CLONE_VM process waits for a live holder, unchanged":
      let o = captureUnseen(marker, "vm-process", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.parentOpen

    test "c: a CLONE_THREAD thread waits for a live holder, unchanged":
      let o = captureUnseen(marker, "thread", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.parentOpen

    test "d: a vfork child that execs is unchanged":
      let o = captureUnseen(marker, "vfork-exec", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.noopStart
      check o.parentOpen

    test "e: control: a libc fork child is seen":
      let o = captureUnseen(marker, "fork", "release:" & heldLock)
      check o.code == 0
      check o.unidentified
      check not o.unseen
      check o.childOpen
      check o.parentOpen

    test "h: under a getpid-only participant the inline clone is seen":
      ## As deployed under agent-harbor: the participant defines getpid
      ## only, so the C runtime is identified from the list, the host's
      ## inline clone is trapped, and its child takes the seen fork-child
      ## path while another thread holds the lock: no hang, no new loss.
      let o = captureUnseen(marker, "inline-clone", "hold:" & heldLock,
        participant = true)
      check o.code == 0
      check not o.unidentified
      check not o.unseen
      check o.parentOpen

    removeDir(marker.work)

    let fallback = setUpUnseenFixture("fallback",
      ["-d:ioMonShimForkLockTest", "-d:ioMonUnseenForkFallbackTest"])

    test "f: fallback: the fork-like child passes its calls through":
      let o = captureUnseen(fallback, "inline-clone", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check o.unseen
      check not o.childOpen
      check o.parentOpen

    for route in ["inline-clone-exit", "inline-clone-return",
                  "inline-clone-pthread-exit", "inline-clone-sigterm"]:
      test "f: fallback: an unseen child that only exits (" & route & ")":
        ## Its exit hook, thread-exit flush and destructor touch nothing:
        ## no shutdown work, so no flush of its creator's records.
        let o = captureUnseen(fallback, route, "hold:" & heldLock)
        check o.code == 0
        check o.unidentified
        check o.unseen
        check o.parentOpen
        let file = captureUnseen(fallback, route, "hold:" & heldLock,
          fileTransport = true)
        check file.code == 0
        check file.unseen
        # The premise of 'exactly once': the record was still buffered,
        # unflushed, in the creator's batch at the clone.
        check file.preCloneFlushed == "0"
        check file.beforeOpens == 1
        # The only record under the child's pid is its own loss: no open, no
        # flushed creator batch, no lifecycle record of its exit.
        check file.childUnseenLoss == 1
        check file.childRecords == 1

    for route in ["inline-clone-exit", "inline-clone-return",
                  "inline-clone-pthread-exit"]:
      test "f: fallback: an unseen child exits with the library-scan lock " &
          "held (" & route & ")":
        let o = captureUnseen(fallback, route, "hold:" & scanLock)
        check o.code == 0
        check o.unseen
        check o.parentOpen

    test "f: fallback: a CLONE_VM process leaves its creator recording":
      let o = captureUnseen(fallback, "vm-process", "hold:" & heldLock)
      check o.code == 0
      check o.unidentified
      check o.unseen
      check o.parentOpen

    test "f: fallback: control: a libc fork child is seen":
      let o = captureUnseen(fallback, "fork", "release:" & heldLock)
      check o.code == 0
      check not o.unseen
      check o.childOpen
      check o.parentOpen

    removeDir(fallback.work)
