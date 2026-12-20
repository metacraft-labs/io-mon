## A hooked call made under a lock glibc's fork() takes never hangs the host.
##
## WHY. The Linux shim takes its record lock in its `pthread_atfork` prepare
## handler and gives it back in the parent and child handlers, so that a fork
## child copies the shared producer's process-local view only between
## complete publications. glibc's fork() runs the prepare handlers FIRST and
## only then takes its own stdio list lock (`_IO_list_lock`) and the malloc
## arena locks. So while a forking thread waits for one of those glibc locks,
## it already holds the shim's record lock. A thread that holds the glibc lock
## and then makes a hooked call used to wait on the record lock without
## bound: the hook stamped every record with a sequence number taken under
## that lock, even in a process the monitor does not record. The forking
## thread waited for the glibc lock, the hook for the record lock: the host
## hung for ever.
##
## Two real programs meet that cycle. A SIGPROF handler that opens a file
## after interrupting malloc in pthread_create (holding an arena lock) met it
## at random in the private-heap stress host
## (tests/linux/test_io_mon_shim_private_heap.nim). A `fopencookie` stream's
## write callback that `fflush(NULL)` runs under the stdio list lock meets it
## every time, and that is the host here.
##
## The shim now takes the sequence number from an atomic counter, so a
## process the monitor does not record never waits at all. Publishing a
## record still waits for the publication or fork in progress, but for one
## second at most on the same hold of the lock: then the record is dropped
## and the capture reports event loss through a channel that takes no lock,
## and every later publication that finds that same hold gives up at once.
##
## THE HOST. A second thread forks. The host's own prepare handler, registered
## after the shim's and so run before it, holds the forking thread until the
## main thread is inside the cookie callback, which runs under the stdio list
## lock. The forking thread then goes on, takes the shim's locks in the
## shim's prepare handlers, and blocks on the stdio list lock. The callback
## waits until it sees the forking thread asleep in the kernel
## (/proc/self/task/<tid>/stat state S, read through a descriptor it opened and
## read once before, so the polling itself records nothing), then opens the
## input file: a hooked call, made while the fork is in progress. The callback
## then checks that the fork has still not returned, and the host prints both
## facts with its `done` line. No step depends on timing: each one waits for
## the state the next one needs.
##
## WHAT IS GRADED, on a debug and a release shim:
##   1. `t_the_host_reaches_the_window_without_the_shim` (the negative
##      control and vacuity guard): without the shim the host finishes, saw
##      the forking thread asleep inside fork() and the fork still pending
##      after its open. A host that never reached the window would make the
##      cases below pass vacuously; each of them asserts the same two facts.
##   2. `t_a_preloaded_shim_does_not_wait_for_the_fork`: the shim preloaded
##      with no monitor. The host must finish (exit 0, `done`) before the
##      kill timeout.
##   3. `t_a_monitored_record_is_recorded_or_reported_as_lost`: the same host
##      under `io-mon run`. It must finish, and the capture must never be
##      complete without the callback's open. The forking thread holds the
##      record lock for the whole window, so the outcome is deterministic and
##      asserted exactly: the open is dropped, and the capture carries the
##      record-lock event loss and is graded incomplete.
##   4. `t_a_lost_record_is_reported_when_no_descriptor_is_left`: the same,
##      but the hooked call is made with no file descriptor to spare
##      (RLIMIT_NOFILE lowered to 0 until the fork has returned), so the
##      lock-free loss frame cannot be written. On the shared-memory set
##      transport the loss goes into the set's lock-free loss signal; on the
##      file transport, which has no set, the loss stays pending and the shim
##      publishes it as an ordinary event-loss record once the lock is free,
##      at the latest at shutdown. On both the capture is incomplete without
##      the open, and on the file transport the record-lock loss detail is
##      in the capture, which only the pending report can have put there.
##      The host's `open-ok=1` here means the open failed with EMFILE, so no
##      descriptor was left when the record was dropped.
##
## Mocks: none. The host is a real program, the shim the built library and
## the monitor the real `io-mon run`; the window is reached by the host's own
## threads and observed through procfs.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import unmonitored_env
import build_test_cli
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  HostTimeoutSeconds = "60"
    ## The host finishes in about a second when the shim does not wait without
    ## bound (the monitored arm waits one second on the record lock); a hang
    ## is what this catches. Generous for a heavily loaded host.
  RecordLockLossDetail = "linux record lock held for over a second"
    ## The start of the shim's loss detail for a record it dropped.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc runKilledAfterTimeout(args: seq[string]; env: StringTableRef):
    tuple[output: string; code: int] =
  ## `args` under `timeout -s KILL`. GNU timeout puts itself and the command
  ## in a process group of their own and sends the signal to that whole
  ## group, so a hung host under `io-mon run` is killed with its monitor.
  run("timeout", @["-s", "KILL", HostTimeoutSeconds] & args, env)

const hostSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *input;
static atomic_int forker_tid, go, in_callback, released, fork_returned;
static atomic_int asleep, pending_at_open, open_ok;
static int stat_fd = -1;
/* "no-fds": the hooked call is made with no descriptor to spare, until the
 * fork has returned (RLIMIT_NOFILE's soft limit at 0). */
static int no_fds;
static struct rlimit saved_nofile;

/* Run by the forking thread inside fork(), before the shim's prepare
 * handlers (pthread_atfork runs prepare handlers in reverse order of
 * registration, and the shim registered its own when it was loaded). Holds
 * the fork until the main thread is inside the cookie callback, under the
 * stdio list lock, so the forking thread blocks on that lock once it has
 * taken the shim's. */
static void host_prepare(void) {
  if (gettid() != atomic_load(&forker_tid)) return;
  while (!atomic_load(&in_callback)) sched_yield();
  atomic_store(&released, 1);
}

/* Whether the forking thread sleeps in the kernel: state S in its stat
 * line. pread on a descriptor already read once records nothing new. */
static int forker_sleeping(void) {
  char buf[512];
  ssize_t n = pread(stat_fd, buf, sizeof buf - 1, 0);
  if (n <= 0) return 0;
  buf[n] = 0;
  char *p = strrchr(buf, ')');
  return p != NULL && p[1] == ' ' && p[2] == 'S';
}

static ssize_t cookie_write(void *c, const char *buf, size_t size) {
  (void)c; (void)buf;
  atomic_store(&in_callback, 1);
  while (!atomic_load(&released)) sched_yield();
  /* Up to 50 s: on a loaded host the forking thread may take long to run. */
  for (int i = 0; i < 50000 && !forker_sleeping(); ++i) {
    struct timespec ms = {0, 1000000};
    nanosleep(&ms, NULL);
  }
  atomic_store(&asleep, forker_sleeping());
  if (no_fds) {
    struct rlimit none = {0, saved_nofile.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &none) != 0) _exit(7);
  }
  int fd = open(input, O_RDONLY);  /* the hooked call, under the list lock */
  int open_errno = errno;
  /* With no descriptor left, the open is expected to fail with EMFILE. */
  atomic_store(&open_ok, no_fds ? (fd < 0 && open_errno == EMFILE) : fd >= 0);
  atomic_store(&pending_at_open, !atomic_load(&fork_returned));
  if (fd >= 0) close(fd);
  return (ssize_t)size;
}

static void *forker(void *arg) {
  (void)arg;
  atomic_store(&forker_tid, (int)gettid());
  while (!atomic_load(&go)) sched_yield();
  pid_t pid = fork();
  if (pid == 0) _exit(0);
  atomic_store(&fork_returned, 1);
  if (pid > 0) waitpid(pid, NULL, 0);
  return NULL;
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  input = argv[1];
  no_fds = argc > 2 && strcmp(argv[2], "no-fds") == 0;
  if (getrlimit(RLIMIT_NOFILE, &saved_nofile) != 0) return 8;
  pthread_atfork(host_prepare, NULL, NULL);
  cookie_io_functions_t io = {NULL, cookie_write, NULL, NULL};
  FILE *f = fopencookie(NULL, "w", io);
  if (f == NULL) return 3;
  fputs("pending", f);  /* buffered: written by the flush below */
  pthread_t t;
  if (pthread_create(&t, NULL, forker, NULL) != 0) return 4;
  while (atomic_load(&forker_tid) == 0) sched_yield();
  char path[64];
  snprintf(path, sizeof path, "/proc/self/task/%d/stat",
           atomic_load(&forker_tid));
  stat_fd = open(path, O_RDONLY | O_CLOEXEC);
  if (stat_fd < 0) return 5;
  char scratch[512];
  if (pread(stat_fd, scratch, sizeof scratch, 0) <= 0) return 6;
  atomic_store(&go, 1);
  fflush(NULL);  /* takes the stdio list lock and calls cookie_write */
  pthread_join(t, NULL);
  if (no_fds && setrlimit(RLIMIT_NOFILE, &saved_nofile) != 0) return 9;
  printf("forker-asleep-in-fork=%d fork-pending-at-open=%d open-ok=%d\n",
         atomic_load(&asleep), atomic_load(&pending_at_open),
         atomic_load(&open_ok));
  printf("done\n");
  return 0;
}
"""

proc checkReachedTheWindow(output: string) =
  ## The vacuity guard every arm shares: the hooked call was made while the
  ## forking thread slept inside fork(), and returned before the fork did.
  check "forker-asleep-in-fork=1" in output
  check "fork-pending-at-open=1" in output
  check "open-ok=1" in output
  check "done" in output

suite "io-mon Linux shim: a hooked call under a lock fork() takes":
  let work = expandFilename(getTempDir()) /
    ("io-mon-record-lock-vs-fork-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  var releaseEnv = newStringTable(modeCaseSensitive)
  for key, value in envPairs(): releaseEnv[key] = value
  releaseEnv["IO_MON_BUILD_MODE"] = "release"
  let shims = [("debug", buildPrivateLinuxShim(repoRoot)),
               ("release", buildPrivateLinuxShimInEnv(repoRoot, releaseEnv))]
  let host = work / "cookie-fork-host"
  writeFile(host & ".c", hostSource)
  let hostCc = run(getEnv("CC", "cc"),
    @[host & ".c", "-O1", "-pthread", "-o", host])
  checkpoint("host cc: " & hostCc.output)
  doAssert hostCc.code == 0, "host build failed"
  let input = work / "input.txt"
  writeFile(input, "input\n")

  test "t_the_host_reaches_the_window_without_the_shim":
    let bare = runKilledAfterTimeout(@[host, input], unmonitoredEnv())
    checkpoint("without the shim (exit " & $bare.code & "):\n" & bare.output)
    check bare.code == 0
    checkReachedTheWindow(bare.output)

  test "t_a_preloaded_shim_does_not_wait_for_the_fork":
    for (mode, shimLib) in shims:
      var env = unmonitoredEnv()
      env["LD_PRELOAD"] = shimLib
      let r = runKilledAfterTimeout(@[host, input], env)
      checkpoint(mode & ", LD_PRELOAD only (exit " & $r.code & "):\n" &
        r.output)
      check r.code == 0
      checkReachedTheWindow(r.output)

  test "t_a_monitored_record_is_recorded_or_reported_as_lost":
    let snoopBin = buildTestCli(repoRoot)
    for (mode, shimLib) in shims:
      var env = unmonitoredEnv()
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib
      let depfile = work / ("monitored-" & mode & ".iomon")
      let r = runKilledAfterTimeout(@[snoopBin, "run", "--depfile", depfile,
        "--", host, input], env)
      checkpoint(mode & ", monitored (exit " & $r.code & "):\n" & r.output)
      check r.code == 0
      checkReachedTheWindow(r.output)
      check fileExists(depfile)
      if not fileExists(depfile):
        continue
      let dep = readMonitorDepFile(depfile)
      let opened = dep.records.anyIt(it.kind == mrFileOpen and
        it.path == input)
      let losses = dep.records.filterIt(it.kind == mrEventLoss)
      checkpoint(mode & ": completeness " & $dep.completeness &
        ", open recorded: " & $opened & ", losses: " &
        $losses.mapIt(it.detail))
      # The invariant: never complete while missing the open.
      check opened or dep.completeness != mcComplete
      # The deterministic outcome: the forking thread held the record lock
      # for the whole window, so the open was dropped and reported.
      check not opened
      check dep.completeness == mcIncomplete
      check losses.anyIt(it.detail.startsWith(RecordLockLossDetail))

  test "t_a_lost_record_is_reported_when_no_descriptor_is_left":
    let snoopBin = buildTestCli(repoRoot)
    for (mode, shimLib) in shims:
      for (transport, fileTransport) in [("set", false), ("file", true)]:
        var env = unmonitoredEnv()
        env["REPRO_MONITOR_SHIM_LIB"] = shimLib
        if fileTransport:
          env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
        let arm = mode & ", " & transport & " transport, no descriptor left"
        let depfile = work / ("no-fds-" & mode & "-" & transport & ".iomon")
        let r = runKilledAfterTimeout(@[snoopBin, "run", "--depfile", depfile,
          "--", host, input, "no-fds"], env)
        checkpoint(arm & " (exit " & $r.code & "):\n" & r.output)
        check r.code == 0
        checkReachedTheWindow(r.output)
        check fileExists(depfile)
        if not fileExists(depfile):
          continue
        let dep = readMonitorDepFile(depfile)
        let opened = dep.records.anyIt(it.kind == mrFileOpen and
          it.path == input)
        let losses = dep.records.filterIt(it.kind == mrEventLoss)
        checkpoint(arm & ": completeness " & $dep.completeness &
          ", open recorded: " & $opened & ", losses: " &
          $losses.mapIt(it.detail))
        check not opened
        check dep.completeness == mcIncomplete
        if fileTransport:
          # No frame could be written and there is no set to signal: only
          # the pending report can have carried this loss.
          check losses.anyIt(it.detail.startsWith(RecordLockLossDetail))

  removeDir(work)
