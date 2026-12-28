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
## Real programs meet that cycle. A SIGPROF handler that opens a file after
## interrupting malloc in pthread_create (holding an arena lock) met it at
## random in the private-heap stress host
## (tests/linux/test_io_mon_shim_private_heap.nim). A `fopencookie` stream's
## write callback meets it every time when `fflush(NULL)` runs it under the
## stdio list lock, or `malloc_stats(3)` under an arena lock (the stream as
## `stderr`, unbuffered): those two are the host here, the "list-lock" and
## "malloc" triggers.
##
## The shim now takes the sequence number from an atomic counter, so a
## process the monitor does not record never waits at all. Publishing a
## record still waits for the publication or fork in progress, but for one
## second at most on the same fork's hold of the lock: then the record is
## dropped and the capture reports event loss through a channel that takes
## no lock, and every later wait that finds that same hold gives up at once.
## A fork's own prepare handler waits on another fork's hold the same way:
## a thread that holds the glibc lock can fork too, and then takes nothing.
##
## THE HOST. A second thread forks. The host's own prepare handler, registered
## after the shim's and so run before it, holds the forking thread until the
## main thread is inside the cookie callback, which runs under the glibc
## lock. The forking thread then goes on, takes the shim's locks in the
## shim's prepare handlers, and blocks on that glibc lock. The callback
## waits until it sees the forking thread asleep in the kernel
## (/proc/self/task/<tid>/stat state S, read through a descriptor it opened and
## read once before, so the polling itself records nothing), then opens the
## input file: a hooked call, made while the fork is in progress. The callback
## then checks that the fork has still not returned, and the host prints both
## facts with its `done` line. No step depends on timing: each one waits for
## the state the next one needs.
##
## WHAT IS GRADED, on a debug and a release shim, cases 1 to 3 with each
## trigger:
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
##   5. `t_a_pending_loss_survives_an_end_no_report_sees`: the file-transport
##      arm of case 4, but once descriptors are back the host makes one more
##      hooked call and then ends through a raw `syscall(SYS_exit_group)`,
##      which reaches none of the shim's reports. The owed loss must be in
##      the capture all the same: it is written, and flushed, beside the next
##      record the process publishes.
##   6. `t_a_fork_while_another_fork_holds_the_lock_does_not_hang`: a
##      separate host. Its forking thread waits, inside fork(), in an
##      application's prepare handler that runs after the shim's (a library
##      the host links registers it from its constructor, which the loader
##      runs before a shim that is not initialised first), for a lock the main thread holds:
##      so it holds the record lock all that time. The main thread then
##      forks. Its own prepare handler used to wait on that hold for ever;
##      without the shim (the control) the host finishes, because the main
##      thread's prepare handler takes its own recursive lock again. The
##      host must finish preloaded and under `io-mon run`, the second fork's
##      child must exit 0, and, monitored, that child's capture must carry
##      a loss of its own and read incomplete. (A thread under the stdio
##      list lock that forks while another fork waits for that lock is not
##      graded: since glibc 2.34 the second fork waits for glibc's own
##      atfork lock, which the first holds from the end of its prepare
##      handlers, with or without the shim.)
##   7. `t_a_fork_whose_prepare_gave_up_records_nothing_in_its_child`: the
##      same host in its "release" mode. After the shim's prepare step gave
##      up, the main thread's application prepare step lets the first fork
##      finish, so the record lock is free at the second fork's instant and
##      no lock check in the child sees anything held. The second fork's
##      prepare step still took nothing, so its child kept the parent's
##      fragment slot: it must record nothing until exec and report a loss
##      of its own, which only the INTERRUPTED fork's own mark makes it do.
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
#include <malloc.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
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
/* "exit-group": after that, one more hooked call, then the process ends
 * through a raw exit_group, which reaches none of the shim's reports. */
static int exit_group;
/* "malloc": the callback runs under a malloc arena lock (malloc_stats(3)
 * writing to stderr) instead of the stdio list lock (fflush(NULL)). */
static int under_malloc;
static struct rlimit saved_nofile;

/* Run by the forking thread inside fork(), before the shim's prepare
 * handlers (pthread_atfork runs prepare handlers in reverse order of
 * registration, and the shim registered its own when it was loaded). Holds
 * the fork until the main thread is inside the cookie callback, under the
 * glibc lock, so the forking thread blocks on that lock once it has taken
 * the shim's. */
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
  /* malloc_stats writes several lines; only the first one is the window. */
  if (atomic_exchange(&in_callback, 1)) return (ssize_t)size;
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
  int fd = open(input, O_RDONLY);  /* the hooked call, under the glibc lock */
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
  for (int i = 2; i < argc; ++i) {
    if (strcmp(argv[i], "no-fds") == 0) no_fds = 1;
    else if (strcmp(argv[i], "exit-group") == 0) exit_group = 1;
    else if (strcmp(argv[i], "malloc") == 0) under_malloc = 1;
    else return 2;
  }
  if (getrlimit(RLIMIT_NOFILE, &saved_nofile) != 0) return 8;
  pthread_atfork(host_prepare, NULL, NULL);
  cookie_io_functions_t io = {NULL, cookie_write, NULL, NULL};
  FILE *f = fopencookie(NULL, "w", io);
  if (f == NULL) return 3;
  if (under_malloc) {
    /* Unbuffered: each of malloc_stats' fprintf calls reaches the callback
     * while malloc_stats holds the arena's lock. */
    setvbuf(f, NULL, _IONBF, 0);
    stderr = f;
  } else {
    fputs("pending", f);  /* buffered: written by the flush below */
  }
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
  if (under_malloc)
    malloc_stats();  /* takes each arena's lock and writes to stderr */
  else
    fflush(NULL);  /* takes the stdio list lock and calls cookie_write */
  pthread_join(t, NULL);
  if (no_fds && setrlimit(RLIMIT_NOFILE, &saved_nofile) != 0) return 9;
  if (exit_group) {
    /* A publication that succeeds, then an end no report sees. */
    int fd = open(input, O_RDONLY);
    if (fd >= 0) close(fd);
  }
  printf("forker-asleep-in-fork=%d fork-pending-at-open=%d open-ok=%d\n",
         atomic_load(&asleep), atomic_load(&pending_at_open),
         atomic_load(&open_ok));
  printf("done\n");
  if (exit_group) {
    fflush(stdout);
    syscall(SYS_exit_group, 0);
  }
  return 0;
}
"""

const appLockLibSource = """
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <unistd.h>

/* An application lock a fork handler takes. The handler is registered by
 * this library's constructor, which the dynamic loader runs before the
 * constructor of a shim that is not initialised first, so it is
 * registered first and its prepare step runs after the shim's. */
pthread_mutex_t app_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
atomic_int app_forker_tid, app_forker_in_prepare;
/* "release": the main thread's prepare step first lets the forking thread's
 * fork finish (that fork then gives the record lock back), so the main
 * thread's fork happens with the record lock free although the shim's
 * prepare step, which ran before, gave up on it and took nothing. */
atomic_int app_release_in_prepare, app_forker_done;

static void app_prepare(void) {
  if (gettid() == atomic_load(&app_forker_tid)) {
    atomic_store(&app_forker_in_prepare, 1);
  } else if (atomic_load(&app_release_in_prepare) && gettid() == getpid()) {
    pthread_mutex_unlock(&app_lock);
    while (!atomic_load(&app_forker_done)) sched_yield();
  }
  pthread_mutex_lock(&app_lock);
}
static void app_parent(void) { pthread_mutex_unlock(&app_lock); }
static void app_child(void) {
  pthread_mutex_t fresh = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
  app_lock = fresh;
}
__attribute__((constructor)) static void app_init(void) {
  pthread_atfork(app_prepare, app_parent, app_child);
}
"""

const appLockHostSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern pthread_mutex_t app_lock;
extern atomic_int app_forker_tid, app_forker_in_prepare;
extern atomic_int app_release_in_prepare, app_forker_done;
static atomic_int go, fork_returned;

static void *forker(void *arg) {
  (void)arg;
  atomic_store(&app_forker_tid, (int)gettid());
  while (!atomic_load(&go)) sched_yield();
  pid_t pid = fork();  /* waits in app_prepare for the main thread's lock */
  if (pid == 0) _exit(0);
  atomic_store(&fork_returned, 1);
  atomic_store(&app_forker_done, 1);
  if (pid > 0) waitpid(pid, NULL, 0);
  return NULL;
}

static int forker_sleeping(int fd) {
  char buf[512];
  ssize_t n = pread(fd, buf, sizeof buf - 1, 0);
  if (n <= 0) return 0;
  buf[n] = 0;
  char *p = strrchr(buf, ')');
  return p != NULL && p[1] == ' ' && p[2] == 'S';
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *input = argv[1];
  int release = argc > 2 && strcmp(argv[2], "release") == 0;
  atomic_store(&app_release_in_prepare, release);
  pthread_mutex_lock(&app_lock);  /* held across this thread's own fork */
  pthread_t t;
  if (pthread_create(&t, NULL, forker, NULL) != 0) return 4;
  while (atomic_load(&app_forker_tid) == 0) sched_yield();
  char path[64];
  snprintf(path, sizeof path, "/proc/self/task/%d/stat",
           atomic_load(&app_forker_tid));
  int stat_fd = open(path, O_RDONLY | O_CLOEXEC);
  if (stat_fd < 0) return 5;
  atomic_store(&go, 1);
  /* Up to 50 s: wait until the forking thread sleeps in its app_prepare,
   * that is, past the shim's prepare handler and holding what it took. */
  int asleep = 0;
  for (int i = 0; i < 50000; ++i) {
    if (atomic_load(&app_forker_in_prepare) && forker_sleeping(stat_fd)) {
      asleep = 1;
      break;
    }
    struct timespec ms = {0, 1000000};
    nanosleep(&ms, NULL);
  }
  /* The second fork, while the first is in progress. Its own app_prepare
   * takes the recursive lock again; the shim's must not wait for ever on
   * the first fork's hold of the record lock. The child makes one hooked
   * call and ends. */
  pid_t c = fork();
  if (c == 0) {
    int fd = open(input, O_RDONLY);
    if (fd >= 0) close(fd);
    _exit(0);
  }
  int pending = !atomic_load(&fork_returned);
  int code = -1, st = 0;
  if (c > 0 && waitpid(c, &st, 0) == c)
    code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
  /* With "release" the prepare step gave the first hold back: the parent
   * step's unlock was the last. */
  if (!release) pthread_mutex_unlock(&app_lock);
  pthread_join(t, NULL);
  printf("forker-asleep-in-fork=%d fork-pending-at-open=%d open-ok=%d\n",
         asleep, pending, c > 0);
  printf("second-fork-child=%d second-fork-child-exit=%d\n", (int)c, code);
  printf("done\n");
  return 0;
}
"""

template checkReachedTheWindow(output: string) =
  ## The vacuity guard every arm shares: the hooked call was made while the
  ## forking thread slept inside fork(), and returned before the fork did.
  ## A template, not a proc: `check` marks the enclosing test failed only
  ## when it is expanded inside the test's body.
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
  # Cases 6 and 7 need a library whose constructor registers its fork handlers
  # before the shim does. The production shim is initialised before every
  # library (linux_preload.nim, "THE FIRST INITIALIZER") and registers first;
  # one that comes late, as it does beside a library that interposes libc,
  # still registers after them.
  let lateShims = [("late", buildPrivateLinuxShimWithFlags(repoRoot,
    ["-d:ioMonLinkerLacksInitFirst"]))]
  let host = work / "cookie-fork-host"
  writeFile(host & ".c", hostSource)
  let hostCc = run(getEnv("CC", "cc"),
    @[host & ".c", "-O1", "-pthread", "-o", host])
  checkpoint("host cc: " & hostCc.output)
  doAssert hostCc.code == 0, "host build failed"
  writeFile(work / "app_lock.c", appLockLibSource)
  let libCc = run(getEnv("CC", "cc"), @[work / "app_lock.c", "-O1",
    "-pthread", "-shared", "-fPIC", "-o", work / "libapp_lock.so"])
  checkpoint("app lock library cc: " & libCc.output)
  doAssert libCc.code == 0, "app lock library build failed"
  let appHost = work / "app-lock-fork-host"
  writeFile(appHost & ".c", appLockHostSource)
  let appHostCc = run(getEnv("CC", "cc"), @[appHost & ".c", "-O1",
    "-pthread", "-L" & work, "-lapp_lock", "-Wl,-rpath," & work, "-o",
    appHost])
  checkpoint("app lock host cc: " & appHostCc.output)
  doAssert appHostCc.code == 0, "app lock host build failed"
  let input = work / "input.txt"
  writeFile(input, "input\n")
  const triggers = [("list-lock", newSeq[string]()), ("malloc", @["malloc"])]
    ## The glibc lock the callback holds: the stdio list lock (fflush(NULL))
    ## or a malloc arena lock (malloc_stats(3)).

  test "t_the_host_reaches_the_window_without_the_shim":
    for (trigger, flags) in triggers:
      let bare = runKilledAfterTimeout(@[host, input] & flags,
        unmonitoredEnv())
      checkpoint(trigger & ", without the shim (exit " & $bare.code &
        "):\n" & bare.output)
      check bare.code == 0
      checkReachedTheWindow(bare.output)

  test "t_a_preloaded_shim_does_not_wait_for_the_fork":
    for (mode, shimLib) in shims:
      for (trigger, flags) in triggers:
        var env = unmonitoredEnv()
        env["LD_PRELOAD"] = shimLib
        let r = runKilledAfterTimeout(@[host, input] & flags, env)
        checkpoint(mode & ", " & trigger & ", LD_PRELOAD only (exit " &
          $r.code & "):\n" & r.output)
        check r.code == 0
        checkReachedTheWindow(r.output)

  let snoopBin = buildTestCli(repoRoot)

  type MonitoredRun = tuple[output: string; code: int; opened: bool;
                            losses: seq[MonitorRecord];
                            completeness: MonitorCompleteness;
                            dep: MonitorDepFile; ok: bool]

  proc runMonitored(label, shimLib: string; flags: seq[string];
                    fileTransport = false; program = host): MonitoredRun =
    ## The host under `io-mon run`, and its capture when it wrote one
    ## (`ok`). Checked by `monitored`, in the test's body.
    var env = unmonitoredEnv()
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    if fileTransport:
      env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
    let depfile = work / (label & ".iomon")
    let r = runKilledAfterTimeout(@[snoopBin, "run", "--depfile", depfile,
      "--", program, input] & flags, env)
    checkpoint(label & " (exit " & $r.code & "):\n" & r.output)
    result.output = r.output
    result.code = r.code
    if not fileExists(depfile):
      return
    result.ok = true
    result.dep = readMonitorDepFile(depfile)
    result.opened = result.dep.records.anyIt(it.kind == mrFileOpen and
      it.path == input)
    result.losses = result.dep.records.filterIt(it.kind == mrEventLoss)
    result.completeness = result.dep.completeness
    checkpoint(label & ": completeness " & $result.completeness &
      ", open recorded: " & $result.opened & ", losses: " &
      $result.losses.mapIt(it.detail))

  template monitored(label, shimLib: string; flags: seq[string];
                     fileTransport = false; program = host): MonitoredRun =
    ## `runMonitored`, checked to have finished and reached the window.
    let run = runMonitored(label, shimLib, flags, fileTransport, program)
    check run.code == 0
    checkReachedTheWindow(run.output)
    check run.ok
    run

  proc recordLockLost(losses: seq[MonitorRecord]): bool =
    losses.anyIt(it.detail.startsWith(RecordLockLossDetail))

  test "t_a_monitored_record_is_recorded_or_reported_as_lost":
    for (mode, shimLib) in shims:
      for (trigger, flags) in triggers:
        let m = monitored("monitored-" & mode & "-" & trigger, shimLib, flags)
        if not m.ok:
          continue
        # The invariant: never complete while missing the open.
        check m.opened or m.completeness != mcComplete
        # The deterministic outcome: the forking thread held the record lock
        # for the whole window, so the open was dropped and reported.
        check not m.opened
        check m.completeness == mcIncomplete
        check recordLockLost(m.losses)

  test "t_a_lost_record_is_reported_when_no_descriptor_is_left":
    for (mode, shimLib) in shims:
      for (transport, fileTransport) in [("set", false), ("file", true)]:
        let m = monitored("no-fds-" & mode & "-" & transport, shimLib,
          @["no-fds"], fileTransport)
        if not m.ok:
          continue
        check not m.opened
        check m.completeness == mcIncomplete
        if fileTransport:
          # No frame could be written and there is no set to signal: only
          # the pending report can have carried this loss.
          check recordLockLost(m.losses)

  test "t_a_pending_loss_survives_an_end_no_report_sees":
    # The file transport's pending loss (above) is written beside the next
    # record the process publishes, and flushed, not only at the shutdown
    # report: this host makes one more hooked call once descriptors are back,
    # then ends through a raw exit_group, which runs no report.
    for (mode, shimLib) in shims:
      let m = monitored("exit-group-" & mode, shimLib,
        @["no-fds", "exit-group"], fileTransport = true)
      if not m.ok:
        continue
      check m.completeness == mcIncomplete
      check recordLockLost(m.losses)

  proc secondForkChild(output: string): tuple[pid: int; exit: int] =
    ## The `second-fork-child=` and `second-fork-child-exit=` fields the
    ## app-lock host prints; -1 where missing.
    result = (-1, -1)
    for field in output.splitWhitespace():
      if field.startsWith("second-fork-child="):
        result.pid = parseInt(field["second-fork-child=".len .. ^1])
      elif field.startsWith("second-fork-child-exit="):
        result.exit = parseInt(field["second-fork-child-exit=".len .. ^1])

  test "t_a_fork_while_another_fork_holds_the_lock_does_not_hang":
    # The forking thread holds the record lock (the shim's prepare handler
    # took it) and waits, in a prepare handler that runs after the shim's,
    # for an application lock the main thread holds. The main thread forks.
    # Its own prepare handler must not wait without bound on the other
    # fork's hold: it gives up after the patience, takes nothing, and its
    # child reports the evidence it skips.
    let bare = runKilledAfterTimeout(@[appHost, input], unmonitoredEnv())
    checkpoint("second fork, without the shim (exit " & $bare.code &
      "):\n" & bare.output)
    check bare.code == 0
    checkReachedTheWindow(bare.output)
    check secondForkChild(bare.output).exit == 0
    for (mode, shimLib) in lateShims:
      var env = unmonitoredEnv()
      env["LD_PRELOAD"] = shimLib
      let r = runKilledAfterTimeout(@[appHost, input], env)
      checkpoint(mode & ", second fork, LD_PRELOAD only (exit " & $r.code &
        "):\n" & r.output)
      check r.code == 0
      checkReachedTheWindow(r.output)
      check secondForkChild(r.output).exit == 0
      let m = monitored("second-fork-" & mode, shimLib, @[],
        program = appHost)
      if not m.ok:
        continue
      let child = secondForkChild(m.output)
      check child.exit == 0
      check child.pid > 0
      # The second fork went on without the record lock, so its child's
      # copy of the producer's view may be mid-update: it records nothing,
      # and its capture reads incomplete through its own loss record. The
      # merged capture keeps a file open with no process id, so the open is
      # checked by path: in this host only that child opens `input`. Nor
      # does the child record its own process start.
      check m.losses.anyIt(it.osPid == uint64(child.pid))
      check not m.dep.records.anyIt(it.kind == mrFileOpen and
        it.path == input)
      check not m.dep.records.anyIt(it.kind == mrProcessStart and
        it.osPid == uint64(child.pid))
      check m.completeness == mcIncomplete

  test "t_a_fork_whose_prepare_gave_up_records_nothing_in_its_child":
    # As above, but the main thread's own prepare step (the application's,
    # after the shim's gave up) lets the first fork finish before the
    # second goes on, so the record lock is free at the second fork. The
    # second fork's child copied the producer's view with the lock free, yet
    # the shim's prepare step took nothing for that fork, so its child and
    # parent handlers released nothing and the child kept the parent's
    # fragment slot: the child must skip recording until exec and report it.
    let bare = runKilledAfterTimeout(@[appHost, input, "release"],
      unmonitoredEnv())
    checkpoint("second fork after the first, without the shim (exit " &
      $bare.code & "):\n" & bare.output)
    check bare.code == 0
    # Vacuity guard: the first fork was still in its prepare step when the
    # second began, and had returned before the second did.
    check "forker-asleep-in-fork=1" in bare.output
    check "fork-pending-at-open=0" in bare.output
    check "done" in bare.output
    check secondForkChild(bare.output).exit == 0
    for (mode, shimLib) in lateShims:
      let m = runMonitored("second-fork-after-first-" & mode, shimLib,
        @["release"], program = appHost)
      check m.code == 0
      check "forker-asleep-in-fork=1" in m.output
      check "fork-pending-at-open=0" in m.output
      check "done" in m.output
      check m.ok
      if not m.ok:
        continue
      let child = secondForkChild(m.output)
      check child.exit == 0
      check child.pid > 0
      check m.losses.anyIt(it.osPid == uint64(child.pid))
      # By path, as above: only that child opens `input`.
      check not m.dep.records.anyIt(it.kind == mrFileOpen and
        it.path == input)
      check not m.dep.records.anyIt(it.kind == mrProcessStart and
        it.osPid == uint64(child.pid))
      check m.completeness == mcIncomplete

  removeDir(work)
