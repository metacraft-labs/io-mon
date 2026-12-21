## How long a wait on the Linux shim's record lock lasts, and that a thread
## never waits on its own hold of it, nor on a hold that cannot end.
##
## WHY. The shim serializes its publications with one record lock, which its
## `pthread_atfork` prepare handler also holds across fork(). A hook must
## never wait on that lock without bound (C note "THE RECORD LOCK IS NEVER
## WAITED ON WITHOUT BOUND FROM A HOOK" in linux_preload_runtime.nim), so a
## wait lasts at most one second on any one hold the fork's prepare handler
## took; a publication then drops its record and reports the loss. The
## rules that make that bound both safe and cheap are graded here, each on a
## debug and a release shim:
##
##   1. `t_a_hold_given_up_on_is_not_waited_on_again`: after one publication
##      gave up on a hold, every later publication that finds the same hold
##      gives up at once. Ten opens are made while one hold lasts; the first
##      waits the whole second, the other nine together take a fraction of
##      it. Without the rule each would wait a second.
##   2. `t_a_new_hold_restarts_the_patience`: a publication that sees the
##      lock change hands keeps waiting, because the lock is making progress.
##      The lock is held for 2.4 s in four holds of 0.6 s; the open waits
##      through all of them and is recorded, and no loss is reported.
##   3. `t_another_publications_hold_is_waited_on_for_long`: the one
##      second bound is for the fork's holds only. A publication holds the
##      lock while it writes one record and waits there for nothing a hook's
##      thread can hold, so a long hold of it is a thread descheduled or
##      stopped while it publishes, and the others wait for it rather than
##      drop records: for 30 s (asserted through a test-only getter, since
##      an arm that waits it out would be too slow), not for ever, see case
##      10. One publication's hold lasts 2.5 s; the open waits through it and
##      is recorded, and no loss is reported.
##   4. Cases 1 to 3, 6, 7, 9 and 11 on both wait paths: `pthread_mutex_clocklock`
##      on CLOCK_MONOTONIC, which the shim resolves at load (glibc 2.30 and
##      later), and the polling wait it falls back to on an older glibc,
##      forced through the test-only control. Each arm asserts, from the
##      shim's own counts of the wait slices of each kind, that its path and
##      only its path ran.
##   5. `t_a_fork_from_a_signal_handler_that_interrupted_a_publication`: a
##      signal handler forks after interrupting a publication on the thread
##      that holds the record lock. The prepare handler used to wait on that
##      thread's own hold for ever. Now it takes nothing (the fork is
##      INTERRUPTED, as the private heap's prepare handler does for an
##      interrupted allocation), the parent's interrupted publication
##      finishes and releases the lock, the child runs on, reports a loss
##      (its capture reads incomplete) and exits, and a later publication in
##      the parent finds the lock free. The host must finish within 20 s:
##      a prepare handler that waited on its own thread's hold would give up
##      only after the 30 s patience, and the host would otherwise pass.
##   6. `t_a_fork_from_a_signal_handler_that_interrupted_a_wait`: the main
##      thread waits for another thread's publication hold; a signal handler
##      on it forks. In the child the resumed wait is on a copy of the lock
##      that a thread absent from the child holds, and nothing in the child
##      ever releases it: the child hung (for the whole 30 s patience on a
##      publication's hold, and for ever before that patience existed), and
##      the parent in waitpid with it. Now every wait notes its process when it starts
##      and gives up in a fork child made since: the child drops its record,
##      reports the loss and exits, while the parent's wait goes on and its
##      record is kept. A thread the child creates after the fork then makes
##      a hooked call: the child skips monitor bookkeeping process-wide, so
##      that thread records nothing (and does not wait on the lock copy the
##      vanished thread holds). The hold lasts until the child has ended, so
##      the child must end within seconds, not the 30 s patience.
##   7. `t_a_fork_from_a_signal_handler_that_interrupted_a_forks_prepare`:
##      the same, with the main thread waiting inside the prepare handler of
##      its own fork. The handler's child resumes that prepare handler,
##      which gives up, takes nothing, and lets the outer fork go on there
##      without the lock (INTERRUPTED: its child reports a loss); the parent
##      takes the lock once it is released and forks as usual.
##   8. `t_a_publication_cancelled_while_it_holds_the_lock_releases_it`: a
##      thread is cancelled (deferred cancellation) while its publication
##      holds the lock and waits at a cancellation point. A publication
##      disables cancellation until it releases the lock, so the cancel
##      takes effect after the release: the thread's record is kept, the
##      main thread's next publication takes the lock, and the thread ends
##      cancelled. Without that, the lock stays held for ever.
##   9. `t_a_fork_from_a_signal_handler_before_the_first_attempt`: as case
##      6, but the signal arrives after the publication marked its thread
##      busy and before its first attempt on the lock. The process id the
##      wait compares must be read before that mark: read after it, in the
##      child it is the child's own, and the child's wait would last the
##      whole patience on the publication's hold.
##  10. `t_a_publication_hold_whose_handler_waits_on_the_waiter_is_given_up`:
##      a signal handler interrupts thread A while A's publication holds the
##      lock and waits for a mutex the main thread holds; the main thread
##      then makes a hooked call. Neither would ever go on if a
##      publication's hold were waited on without bound. With the patience
##      on a publication's hold shortened to 1.5 s (test-only control), the
##      main thread's record is dropped and the loss reported, the main
##      thread releases the mutex, and A finishes and is recorded.
##  11. `t_a_hold_that_is_not_noted_is_given_up_on`: the lock is held with
##      no hold noted, as it is between a release's note and its unlock (or
##      an acquisition and its note), where a signal handler can stop the
##      owner just as in case 10, and where a fork child can inherit it
##      from a thread it does not have. Such a hold is of no known kind, so
##      it gets a publication's patience (shortened to 1.5 s here) and must
##      not be waited on without bound: the open gives up while the lock is
##      still held, its record is dropped and the loss reported. The holder
##      lets go after 8 s at the latest, so a wait without bound shows as an
##      open that returned only after the release, and is recorded.
##
## HOW THE LOCK IS HELD. A shim built with `-d:ioMonShimForkLockTest` exports
## `repro_test_record_lock`, which takes, renews and gives back the record
## lock exactly as the fork's prepare handler or a publication does (its hold
## generation and kind included), forces the polling wait, counts the wait
## slices of each kind, shortens the patience on a publication's hold and
## reports its default, and can deliver a signal to the next thread that
## takes the lock for a publication, before its first attempt or while it
## holds the lock, or make it wait at a cancellation point while it holds
## the lock. Those last controls are the only way
## to place an asynchronous signal, or a cancellation, inside a hold that
## lasts microseconds; the handler, the forks and the cancellation are the
## host's own and real. A thread that holds the lock, signals or cancels
## disables the shim on itself (`repro_monitor_shim_disable_current_thread`),
## so its own calls, its clock reads and sleeps included, publish nothing; it
## also times the main thread's opens, which the main thread reports through
## an atomic counter, so no timing read of the main thread is itself a
## publication. A thread is known to wait (for the lock, or at the
## cancellation point) when procfs shows it asleep.
##
## Mocks: none beyond the test-only lock control described above. The host
## is a real program under the real `io-mon run`, with the built shim.

import foreign_preload_isolation

import std/[monotimes, os, osproc, sequtils, streams, strtabs, strutils, times,
            unittest]

import io_mon
import unmonitored_env
import build_test_cli
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  HostTimeoutSeconds = "60"
    ## Each host finishes in under three seconds unless something waits
    ## without bound, which is what this catches.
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

const hostSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef long (*lock_fn)(int op, int arg);
typedef void (*mute_fn)(void);
static lock_fn lock_ctl;
static mute_fn mute;
static const char *dir;
static atomic_int held, progress, release_now, released;
static volatile long stamp_ms[16];
static int renewals;

static long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void nap_ms(long ms) {
  struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
  nanosleep(&ts, NULL);
}

static void open_named(const char *name) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", dir, name);
  int fd = open(path, O_RDONLY);
  if (fd >= 0) close(fd);
}

/* Whether the thread `tid` sleeps in the kernel: state S in its stat line,
 * read through a descriptor the calling (disabled) thread opened. */
static int task_sleeping(int fd) {
  char buf[512];
  ssize_t n = pread(fd, buf, sizeof buf - 1, 0);
  if (n <= 0) return 0;
  buf[n] = 0;
  char *p = strrchr(buf, ')');
  return p != NULL && p[1] == ' ' && p[2] == 'S';
}

static int open_task_stat(int tid) {
  char path[64];
  snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
  return open(path, O_RDONLY | O_CLOEXEC);
}

/* Waits (up to 50 s, for a loaded host) until `tid` sleeps; 1 if it did. */
static int await_sleeping(int tid) {
  int fd = open_task_stat(tid);
  if (fd < 0) return 0;
  int asleep = 0;
  for (int i = 0; i < 50000 && !(asleep = task_sleeping(fd)); ++i) nap_ms(1);
  close(fd);
  return asleep;
}

/* Holds the record lock as a fork or a publication would, with the shim
 * disabled on this thread, and timestamps the main thread's progress until
 * told to stop. "restart": renews the hold every 600 ms three times, then
 * lets go. */
static void *holder(void *arg) {
  /* 0 give up, 1 restart, 2 publication, 3 unnoted */
  int kind = *(int *)arg;
  int restart = kind == 1;
  int publication = kind == 2;
  int unnoted = kind == 3;
  mute();
  lock_ctl(publication || unnoted ? 7 : 1, 0);
  if (unnoted) lock_ctl(14, 0);  /* held, with no hold noted */
  int holding = 1;
  atomic_store(&held, 1);
  int seen = -1;
  long next_renewal = now_ms() + 600;
  for (;;) {
    int p = atomic_load(&progress);
    if (p != seen && p < 16) { stamp_ms[p] = now_ms(); seen = p; }
    if (holding && unnoted && now_ms() >= next_renewal + 7400) {
      /* The cap: 8 s, so a wait without bound ends and is seen. */
      atomic_store(&released, 1);
      lock_ctl(0, 0);
      holding = 0;
    }
    if (holding && publication && now_ms() >= next_renewal + 1900) {
      /* One publication's hold of 2.5 s: a thread descheduled mid-way. */
      atomic_store(&released, 1);
      lock_ctl(0, 0);
      holding = 0;
    }
    if (holding && restart && now_ms() >= next_renewal) {
      if (renewals == 3) {
        atomic_store(&released, 1);
        lock_ctl(0, 0);
        holding = 0;
      } else {
        lock_ctl(2, 0);  /* a new hold, without letting go */
        ++renewals;
        next_renewal += 600;
      }
    }
    if (atomic_load(&release_now)) break;
    sched_yield();
  }
  if (holding) {
    atomic_store(&released, 1);
    lock_ctl(0, 0);
  }
  return NULL;
}

/* The signal-fork modes. The handler forks; its child goes back to what the
 * signal interrupted and notes it is the child. */
static atomic_int handler_ran, in_child, about_to_wait, take_now, main_asleep;
static atomic_int prepare_once;
static pid_t parent_pid, child_pid;
static pthread_t main_thread;

static void on_usr1(int sig) {
  (void)sig;
  pid_t pid = fork();
  if (pid == 0) { atomic_store(&in_child, 1); return; }
  child_pid = pid;
  atomic_store(&handler_ran, 1);
}

/* The signal-fork modes with a second thread: holds the record lock as a
 * publication does, with the shim disabled on this thread.
 *   0 "signal-fork-waiting": once the main thread sleeps waiting for the
 *     lock in a publication, signals it;
 *   1 "signal-fork-nested": the same, once it sleeps waiting in its fork's
 *     prepare handler, then lets go 200 ms after the handler has forked;
 *   2 "signal-fork-early": the shim signals the main thread itself, after
 *     the publication marked the thread busy and before its first attempt.
 * In 0 and 2 the hold lasts until the handler's child has ended, which
 * this thread reaps and times: the child's resumed wait is on a copy of
 * this hold that nothing in the child releases, so only the child's own
 * rule can end it. */
static atomic_int child_status = -1, child_ms = -1;

static void *signaller(void *arg) {
  int kind = *(int *)arg;
  mute();
  if (kind == 1)  /* asked by host_prepare, inside the main thread's fork */
    while (!atomic_load(&take_now)) sched_yield();
  lock_ctl(7, 0);
  atomic_store(&held, 1);
  if (kind != 2) {
    if (kind == 0)
      while (!atomic_load(&about_to_wait)) sched_yield();
    atomic_store(&main_asleep, await_sleeping((int)parent_pid));
    pthread_kill(main_thread, SIGUSR1);
  }
  while (!atomic_load(&handler_ran)) sched_yield();
  if (kind == 1) {
    nap_ms(200);
  } else {
    long t0 = now_ms();
    int st = 0;
    if (waitpid(child_pid, &st, 0) == child_pid) atomic_store(&child_status, st);
    atomic_store(&child_ms, (int)(now_ms() - t0));
  }
  atomic_store(&released, 1);
  lock_ctl(0, 0);
  return NULL;
}

/* "signal-fork-waiting": in the handler's child, a thread the child makes
 * after the fork makes one hooked call. */
static void *child_thread(void *arg) {
  (void)arg;
  open_named("child-thread");
  return NULL;
}

/* "signal-fork-nested": run by the main thread's fork before the shim's
 * prepare handlers (registered after the shim's, so run before them). Has
 * the signaller take the lock now, after the fork hook's own work, so the
 * shim's prepare handler is what waits for it. Only the first fork's. */
static void host_prepare(void) {
  if (gettid() != parent_pid || atomic_exchange(&prepare_once, 1)) return;
  atomic_store(&take_now, 1);
  while (!atomic_load(&held)) sched_yield();
}

/* "cancel": a publication cancelled while it holds the record lock. */
static atomic_int publisher_tid, publisher_started, cancel_sent, cancel_asleep;
static pthread_t publisher_thread;

static void *publisher(void *arg) {
  (void)arg;
  atomic_store(&publisher_tid, (int)gettid());
  lock_ctl(8, 2000);  /* the next publication waits at a cancellation point */
  atomic_store(&publisher_started, 1);
  open_named("cancelled");
  pthread_testcancel();
  return NULL;
}

static void *canceller(void *arg) {
  (void)arg;
  mute();
  while (!atomic_load(&publisher_started)) sched_yield();
  atomic_store(&cancel_asleep, await_sleeping(atomic_load(&publisher_tid)));
  pthread_cancel(publisher_thread);
  atomic_store(&cancel_sent, 1);
  return NULL;
}

/* "handler-blocks": thread A publishes, and a signal delivered while it
 * holds the record lock runs a handler that waits for the application
 * mutex `app_m`, which the main thread holds while it makes a hooked call:
 * the main thread waits on A's publication hold, A on the main thread. */
static pthread_mutex_t app_m = PTHREAD_MUTEX_INITIALIZER;
static atomic_int a_in_handler, b_open_returned, a_got_m_after_b = -1;

static void on_usr2(int sig) {
  (void)sig;
  atomic_store(&a_in_handler, 1);
  pthread_mutex_lock(&app_m);
  atomic_store(&a_got_m_after_b, atomic_load(&b_open_returned));
  pthread_mutex_unlock(&app_m);
}

static void *publisher_a(void *arg) {
  (void)arg;
  lock_ctl(5, SIGUSR2);  /* inside this thread's next publication's hold */
  open_named("a-open");
  return NULL;
}

static int exit_code(int status) {
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static void print_slices(void) {
  printf("clocklock-slices=%ld poll-slices=%ld\n", lock_ctl(9, 0),
         lock_ctl(10, 0));
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  dir = argv[1];
  const char *mode = argv[2];
  int poll = argc > 3 && strcmp(argv[3], "poll") == 0;
  lock_ctl = (lock_fn)dlsym(RTLD_DEFAULT, "repro_test_record_lock");
  mute = (mute_fn)dlsym(RTLD_DEFAULT,
                        "repro_monitor_shim_disable_current_thread");
  if (lock_ctl == NULL || mute == NULL) return 20;
  if (poll) lock_ctl(3, 0);
  printf("clocklock-available=%ld publication-patience-default-ms=%ld\n",
         lock_ctl(6, 0), lock_ctl(13, 0));
  parent_pid = getpid();
  main_thread = pthread_self();
  if (strcmp(mode, "giveup") == 0 || strcmp(mode, "restart") == 0 ||
      strcmp(mode, "publication") == 0 || strcmp(mode, "unnoted") == 0) {
    static int kind;
    kind = strcmp(mode, "restart") == 0 ? 1
         : strcmp(mode, "publication") == 0 ? 2
         : strcmp(mode, "unnoted") == 0 ? 3 : 0;
    if (kind == 3) lock_ctl(12, 1500);  /* a short publication patience */
    int restart = kind != 0;  /* one open, waited through */
    pthread_t t;
    if (pthread_create(&t, NULL, holder, &kind) != 0) return 3;
    while (!atomic_load(&held)) sched_yield();
    /* Let the holder stamp the start before the first open. */
    while (stamp_ms[0] == 0) sched_yield();
    int opens = restart ? 1 : 10;
    int released_at_return = 1;
    for (int i = 0; i < opens; ++i) {
      char name[32];
      snprintf(name, sizeof name, "held-%d", i);
      open_named(name);
      if (!atomic_load(&released)) released_at_return = 0;
      atomic_store(&progress, i + 1);
      while (stamp_ms[i + 1] == 0) sched_yield();  /* stamped by holder */
    }
    atomic_store(&release_now, 1);
    pthread_join(t, NULL);
    open_named("after");
    if (restart)
      printf("open-ms=%ld renewals=%d waited-through-renewals=%d\n",
             stamp_ms[1] - stamp_ms[0], renewals, released_at_return);
    else
      printf("first-open-ms=%ld other-opens-ms=%ld\n",
             stamp_ms[1] - stamp_ms[0], stamp_ms[opens] - stamp_ms[1]);
    print_slices();
    printf("done\n");
    return 0;
  }
  if (strncmp(mode, "signal-fork-", 12) == 0) {
    const char *how = mode + 12;
    int waiting = strcmp(how, "waiting") == 0;
    int nested = strcmp(how, "nested") == 0;
    int early = strcmp(how, "early") == 0;
    if (!waiting && !nested && !early && strcmp(how, "held") != 0) return 2;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return 4;
    if (nested) pthread_atfork(host_prepare, NULL, NULL);
    static int signaller_kind;
    signaller_kind = nested ? 1 : early ? 2 : 0;
    pthread_t t;
    int outer_exit = -1;
    if (waiting || nested || early) {
      if (pthread_create(&t, NULL, signaller, &signaller_kind) != 0) return 3;
    }
    if (nested) {
      /* The handler forks while this fork's prepare handler waits. */
      pid_t r = fork();
      if (r == 0) _exit(0);  /* the outer fork's child, in either process */
      if (r < 0) return 5;
      int st = 0;
      if (waitpid(r, &st, 0) != r) st = 0x7f00;
      if (getpid() != parent_pid)
        _exit(exit_code(st));  /* the handler's child, whose fork went on */
      outer_exit = exit_code(st);
    } else {
      if (waiting || early) {
        while (!atomic_load(&held)) sched_yield();
        if (early)
          lock_ctl(11, SIGUSR1);  /* before the next publication's wait */
        atomic_store(&about_to_wait, 1);
      } else {
        lock_ctl(5, SIGUSR1);  /* inside the next publication's hold */
      }
      open_named(waiting ? "waiting" : early ? "early" : "interrupted");
      if (atomic_load(&in_child)) {
        /* The child of the handler's fork, back in the program. */
        if (waiting) {
          pthread_t ct;
          if (pthread_create(&ct, NULL, child_thread, NULL) != 0) exit(6);
          pthread_join(ct, NULL);
        }
        open_named("child-after");
        exit(0);
      }
    }
    int waited_for_release = atomic_load(&released);
    if (waiting || nested || early) pthread_join(t, NULL);
    int status = -1;
    if (waiting || early)
      status = atomic_load(&child_status);  /* reaped by the signaller */
    else if (child_pid > 0 && waitpid(child_pid, &status, 0) != child_pid)
      status = -1;
    open_named("parent-after");
    printf("parent-pid=%d child-pid=%d handler-forked=%d child-exit=%d\n",
           (int)parent_pid, (int)child_pid, atomic_load(&handler_ran),
           status == -1 ? -1 : exit_code(status));
    printf("main-asleep=%d waited-for-release=%d outer-child-exit=%d\n",
           atomic_load(&main_asleep), waited_for_release, outer_exit);
    printf("child-ms=%d\n", atomic_load(&child_ms));
    print_slices();
    printf("done\n");
    return 0;
  }
  if (strcmp(mode, "handler-blocks") == 0) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr2;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR2, &sa, NULL) != 0) return 4;
    lock_ctl(12, 1500);  /* a short patience on a publication's hold */
    pthread_mutex_lock(&app_m);
    pthread_t a;
    if (pthread_create(&a, NULL, publisher_a, NULL) != 0) return 3;
    /* A holds the record lock from here until its handler has app_m. */
    while (!atomic_load(&a_in_handler)) sched_yield();
    open_named("b-open");  /* waits on A's publication hold */
    atomic_store(&b_open_returned, 1);
    pthread_mutex_unlock(&app_m);
    pthread_join(a, NULL);
    printf("a-in-handler=%d a-got-m-after-b=%d\n",
           atomic_load(&a_in_handler), atomic_load(&a_got_m_after_b));
    print_slices();
    printf("done\n");
    return 0;
  }
  if (strcmp(mode, "cancel") == 0) {
    if (pthread_create(&publisher_thread, NULL, publisher, NULL) != 0)
      return 3;
    pthread_t c;
    if (pthread_create(&c, NULL, canceller, NULL) != 0) return 3;
    while (!atomic_load(&cancel_sent)) sched_yield();
    /* Waits for the cancelled publication to give the lock back. */
    open_named("after");
    void *ret = NULL;
    pthread_join(publisher_thread, &ret);
    pthread_join(c, NULL);
    printf("cancel-asleep=%d cancelled=%d\n", atomic_load(&cancel_asleep),
           ret == PTHREAD_CANCELED);
    print_slices();
    printf("done\n");
    return 0;
  }
  return 2;
}
"""

proc intField(output, key: string): int =
  ## The integer in the whitespace-separated field `key=<n>` of `output`,
  ## or -1.
  for field in output.splitWhitespace():
    if field.startsWith(key & "="):
      try: return parseInt(field[key.len + 1 .. ^1])
      except ValueError: return -1
  -1

template checkWaitPath(output, wait: string) =
  ## The wait path the host's shim used: `clocklock` waits only through
  ## pthread_mutex_clocklock, `poll` only by polling. The counts are the
  ## shim's own (test-only `repro_test_record_lock` ops 9 and 10), so a
  ## clocklock arm that silently polled, or a poll arm that did not, fails.
  ## A template, so its checks fail the test that expands it.
  check intField(output, "clocklock-available") == 1
  if wait == "clocklock":
    check intField(output, "clocklock-slices") > 0
    check intField(output, "poll-slices") == 0
  else:
    check intField(output, "poll-slices") > 0
    check intField(output, "clocklock-slices") == 0

suite "io-mon Linux shim: waits on the record lock":
  let work = expandFilename(getTempDir()) /
    ("io-mon-record-lock-waits-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  var releaseEnv = newStringTable(modeCaseSensitive)
  for key, value in envPairs(): releaseEnv[key] = value
  releaseEnv["IO_MON_BUILD_MODE"] = "release"
  let shims = [
    ("debug", buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonShimForkLockTest"])),
    ("release", buildPrivateLinuxShimInEnvWithFlags(repoRoot,
      ["-d:ioMonShimForkLockTest"], releaseEnv))]
  let host = work / "record-lock-host"
  writeFile(host & ".c", hostSource)
  let hostCc = run(getEnv("CC", "cc"),
    @[host & ".c", "-O1", "-pthread", "-ldl", "-o", host])
  checkpoint("host cc: " & hostCc.output)
  doAssert hostCc.code == 0, "host build failed"
  let files = work / "files"
  createDir(files)
  for name in ["after", "interrupted", "waiting", "early", "child-after",
               "child-thread", "parent-after", "cancelled", "a-open",
               "b-open"]:
    writeFile(files / name, "x\n")
  for i in 0 ..< 10:
    writeFile(files / ("held-" & $i), "x\n")
  let snoopBin = buildTestCli(repoRoot)
  const waits = ["clocklock", "poll"]

  proc monitored(mode, shimLib, label: string; extra: seq[string]):
      tuple[output: string; code: int; dep: MonitorDepFile; ok: bool;
            ms: int64] =
    ## The host in `mode` under `io-mon run`, and how long that took in
    ## milliseconds; checked by the caller.
    var env = unmonitoredEnv()
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let depfile = work / (label & ".iomon")
    let t0 = getMonoTime()
    let r = run("timeout", @["-s", "KILL", HostTimeoutSeconds, snoopBin,
      "run", "--depfile", depfile, "--", host, files, mode] & extra, env)
    result.ms = (getMonoTime() - t0).inMilliseconds
    checkpoint(label & " (exit " & $r.code & ", " & $result.ms & " ms):\n" &
      r.output)
    result.output = r.output
    result.code = r.code
    result.ok = fileExists(depfile)
    if result.ok:
      result.dep = readMonitorDepFile(depfile)
      checkpoint(label & ": completeness " & $result.dep.completeness &
        ", losses: " & $result.dep.records.filterIt(
          it.kind == mrEventLoss).mapIt((it.osPid, it.detail)))

  proc opened(dep: MonitorDepFile; name: string): bool =
    dep.records.anyIt(it.kind == mrFileOpen and it.path == files / name)

  proc recordLockLost(dep: MonitorDepFile; pid = -1): bool =
    ## A record-lock loss, from process `pid` if it is not -1.
    dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(RecordLockLossDetail) and
      (pid == -1 or it.osPid == uint64(pid)))

  proc lostIn(dep: MonitorDepFile; pid: int): bool =
    ## Any loss reported by process `pid`: its capture reads incomplete.
    pid > 0 and dep.records.anyIt(it.kind == mrEventLoss and
      it.osPid == uint64(pid))

  test "t_a_hold_given_up_on_is_not_waited_on_again":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "giveup-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("giveup", shimLib, label, extra)
        check r.code == 0
        check "done" in r.output
        checkWaitPath(r.output, wait)
        # The first open waited the whole patience on the hold...
        check intField(r.output, "first-open-ms") >= 950
        # ...and the nine after it gave up at once on the same hold. Nine
        # waits would take nine seconds; a loaded host gets a margin.
        let others = intField(r.output, "other-opens-ms")
        check others >= 0 and others < 500
        check r.ok
        if r.ok:
          for i in 0 ..< 10:
            check not opened(r.dep, "held-" & $i)
          check opened(r.dep, "after")
          check recordLockLost(r.dep)
          check r.dep.completeness == mcIncomplete

  test "t_a_new_hold_restarts_the_patience":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "restart-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("restart", shimLib, label, extra)
        check r.code == 0
        check "done" in r.output
        checkWaitPath(r.output, wait)
        # Vacuity guard: the open returned only after the last of the four
        # holds ended, 2.4 s after the first began, well past one second.
        check intField(r.output, "renewals") == 3
        check intField(r.output, "waited-through-renewals") == 1
        check intField(r.output, "open-ms") >= 1500
        check r.ok
        if r.ok:
          check opened(r.dep, "held-0")
          check opened(r.dep, "after")
          check not recordLockLost(r.dep)

  test "t_another_publications_hold_is_waited_on_for_long":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "publication-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("publication", shimLib, label, extra)
        check r.code == 0
        check "done" in r.output
        checkWaitPath(r.output, wait)
        # Vacuity guard: the open returned only after the one 2.5 s hold
        # ended, well past the one second a fork's hold is given; the
        # patience on a publication's hold is 30 s.
        check intField(r.output, "publication-patience-default-ms") == 30000
        check intField(r.output, "waited-through-renewals") == 1
        check intField(r.output, "open-ms") >= 2000
        check r.ok
        if r.ok:
          check opened(r.dep, "held-0")
          check opened(r.dep, "after")
          check not recordLockLost(r.dep)

  test "t_a_hold_that_is_not_noted_is_given_up_on":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "unnoted-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("unnoted", shimLib, label, extra)
        check r.code == 0
        check "done" in r.output
        checkWaitPath(r.output, wait)
        # The open gave up after the shortened patience, while the lock was
        # still held: waited on without bound, it would return only at the
        # holder's release, 8 s after the hold began.
        check intField(r.output, "waited-through-renewals") == 0
        let openMs = intField(r.output, "open-ms")
        check openMs >= 1400 and openMs < 6000
        check r.ok
        if r.ok:
          check not opened(r.dep, "held-0")
          check opened(r.dep, "after")
          check recordLockLost(r.dep)
          check r.dep.completeness == mcIncomplete

  test "t_a_fork_from_a_signal_handler_that_interrupted_a_publication":
    for (mode, shimLib) in shims:
      let label = "signal-fork-held-" & mode
      let r = monitored("signal-fork-held", shimLib, label, @[])
      # A prepare handler that waits on its own thread's hold never returns:
      # the host is killed at the timeout (exit 137).
      check r.code == 0
      check "done" in r.output
      # Vacuity guard: the handler ran, inside the held lock, and forked.
      check intField(r.output, "handler-forked") == 1
      check intField(r.output, "child-exit") == 0
      # The handler's fork took nothing at once. A prepare handler that
      # waited on its own thread's hold would now give up only after the
      # 30 s patience on a publication's hold, and the host would still
      # finish: only its run time shows that. It finishes in a few seconds.
      check r.ms < 20_000
      check r.ok
      if r.ok:
        # The interrupted publication finished, and released the lock: the
        # parent's next publication found it free.
        check opened(r.dep, "interrupted")
        check opened(r.dep, "parent-after")
        check not recordLockLost(r.dep, intField(r.output, "parent-pid"))
        # The child's fork was INTERRUPTED: its capture reads incomplete.
        check lostIn(r.dep, intField(r.output, "child-pid"))
        check r.dep.completeness == mcIncomplete

  test "t_a_fork_from_a_signal_handler_that_interrupted_a_wait":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "signal-fork-waiting-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("signal-fork-waiting", shimLib, label, extra)
        # The child's resumed wait is on a copy of the lock that a thread
        # absent from the child holds. Waited on without bound, it never
        # ends; the parent's waitpid never returns, and the host is killed.
        check r.code == 0
        check "done" in r.output
        checkWaitPath(r.output, wait)
        # Vacuity guards: the main thread slept waiting for the other
        # thread's publication hold when the signal came, the handler
        # forked, and the parent's open returned only after the release.
        check intField(r.output, "main-asleep") == 1
        check intField(r.output, "handler-forked") == 1
        check intField(r.output, "waited-for-release") == 1
        check intField(r.output, "child-exit") == 0
        # The other thread holds the lock until the child has ended, so the
        # child ended by its own rules, and well within the 30 s a
        # publication's hold is otherwise waited on: its wait, and the hooked
        # call of the thread it made after the fork, gave up or skipped.
        let childMs = intField(r.output, "child-ms")
        check childMs >= 0 and childMs < 10000
        check r.ok
        if r.ok:
          # The parent's wait went on and its record is in the capture...
          check opened(r.dep, "waiting")
          check opened(r.dep, "parent-after")
          check not recordLockLost(r.dep, intField(r.output, "parent-pid"))
          # ...and the child gave its wait up and reported the loss, and its
          # later thread recorded nothing.
          check lostIn(r.dep, intField(r.output, "child-pid"))
          check not opened(r.dep, "child-thread")
          check r.dep.completeness == mcIncomplete

  test "t_a_fork_from_a_signal_handler_before_the_first_attempt":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "signal-fork-early-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("signal-fork-early", shimLib, label, extra)
        check r.code == 0
        check "done" in r.output
        # Vacuity guards: the handler forked (the shim raised the signal
        # after the busy mark, before the first attempt) and the parent's
        # open returned only after the other thread's hold ended.
        check intField(r.output, "handler-forked") == 1
        check intField(r.output, "waited-for-release") == 1
        check intField(r.output, "child-exit") == 0
        # The process id the child's wait compares was read before the busy
        # mark, so the child's wait gives up at its first slice. Read after
        # it, it would be the child's own: the wait would last the whole
        # 30 s patience on the publication's hold.
        let childMs = intField(r.output, "child-ms")
        check childMs >= 0 and childMs < 10000
        check r.ok
        if r.ok:
          check opened(r.dep, "early")
          check opened(r.dep, "parent-after")
          check not recordLockLost(r.dep, intField(r.output, "parent-pid"))
          check lostIn(r.dep, intField(r.output, "child-pid"))
          check r.dep.completeness == mcIncomplete

  test "t_a_publication_hold_whose_handler_waits_on_the_waiter_is_given_up":
    for (mode, shimLib) in shims:
      let label = "handler-blocks-" & mode
      let r = monitored("handler-blocks", shimLib, label, @[])
      # Waited on without bound, the main thread waits on A's hold for ever
      # while A's handler waits for the main thread's mutex: the host is
      # killed at the timeout. The patience is shortened to 1.5 s here.
      check r.code == 0
      check "done" in r.output
      # Vacuity guards: A's handler ran while A held the lock, and got the
      # mutex only after the main thread's open had returned.
      check intField(r.output, "a-in-handler") == 1
      check intField(r.output, "a-got-m-after-b") == 1
      check r.ok
      if r.ok:
        check opened(r.dep, "a-open")
        check not opened(r.dep, "b-open")
        check recordLockLost(r.dep)
        check r.dep.completeness == mcIncomplete

  test "t_a_fork_from_a_signal_handler_that_interrupted_a_forks_prepare":
    for (mode, shimLib) in shims:
      for wait in waits:
        let label = "signal-fork-nested-" & mode & "-" & wait
        let extra = if wait == "poll": @["poll"] else: @[]
        let r = monitored("signal-fork-nested", shimLib, label, extra)
        # The handler's child resumes the outer fork's prepare handler,
        # waiting on a copy of the lock held by a thread absent from it.
        # Waited on without bound, the host is killed at the timeout.
        check r.code == 0
        check "done" in r.output
        checkWaitPath(r.output, wait)
        # Vacuity guards: the main thread slept in the outer fork's prepare
        # handler when the signal came, and the handler forked.
        check intField(r.output, "main-asleep") == 1
        check intField(r.output, "handler-forked") == 1
        # The handler's child went on with the outer fork without the lock
        # and its own child (the grandchild) exited 0; so did the outer
        # fork's child in the parent.
        check intField(r.output, "child-exit") == 0
        check intField(r.output, "outer-child-exit") == 0
        check r.ok
        if r.ok:
          check opened(r.dep, "parent-after")
          check lostIn(r.dep, intField(r.output, "child-pid"))
          check r.dep.completeness == mcIncomplete

  test "t_a_publication_cancelled_while_it_holds_the_lock_releases_it":
    for (mode, shimLib) in shims:
      let label = "cancel-" & mode
      let r = monitored("cancel", shimLib, label, @[])
      # A publication cancelled at a cancellation point while it holds the
      # lock never releases it: the main thread's open waits the 30 s
      # patience on that publication's hold and then drops its record.
      check r.code == 0
      check "done" in r.output
      # Vacuity guards: the publisher slept, holding the lock, when it was
      # cancelled, and the cancellation took effect after the release.
      check intField(r.output, "cancel-asleep") == 1
      check intField(r.output, "cancelled") == 1
      check r.ok
      if r.ok:
        check opened(r.dep, "cancelled")
        check opened(r.dep, "after")
        check not recordLockLost(r.dep)

  removeDir(work)
