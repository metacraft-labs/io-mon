## A record the fragment-file writer cannot write leaves the capture
## incomplete, by a loss that names the drop. It is never discarded silently
## (LF-1, docs/contributors/event-transport-and-loss-freedom.md §1).
##
## WHY. A thread opens its fragment on its first record. One that starts with
## no file descriptor left (`RLIMIT_NOFILE` soft limit 0) cannot, and the
## writer's error was swallowed by the shim: the fork, the tree-ledger loss
## and everything the fork child did were missing, and the capture graded
## `mcComplete` with no loss at all.
##
## WHAT IS PINNED, with the debug and the release shim, on the file transport
## (`REPRO_MONITOR_DEP_SHM_DISABLE=1`):
## * no descriptor, in a new thread that forks, and in the fork child alone,
##   which ends in `_exit` and so runs no shutdown;
## * an unwritable fragment directory;
## * a write that fails on an open fragment (`RLIMIT_FSIZE`);
## * no budget page to count in (the host removed it before an exec): parent
##   and child each leave a marker file, so a loss carrying their own pid;
## * a seccomp filter that refuses `openat` and KILLS on `mknodat`: the report
##   makes no system call, so the program survives its monitor;
## * controls: the same host without the limit records the fork and the
##   child's open and is complete, and the set transport stays incomplete
##   under the limit without using this channel.
##
## The second suite drives, inside this process, the writer's report sites that
## a whole program reaches only with several failures at once: the sweep of
## another thread's batch, the last batch of a fragment being closed, a
## replaced descriptor that cannot be reopened, and the loss marker of a
## retired fragment. In each, only that site can report.
##
## No mocks: the real CLI, real shims, a real C host and real resource limits.
import foreign_preload_isolation

import std/[atomics, os, osproc, strtabs, strutils, tempfiles, unittest]
import posix except Time

import io_mon
import io_mon/writer
import io_mon/capture_budget
import build_test_cli
import build_test_shim
import fixture_cleanup
import unmonitored_env
import userns_requirement

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  HostSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <dlfcn.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *mode, *input;
static int status = 1;

static void limit(int which, rlim_t soft) {
  struct rlimit r;
  if (getrlimit(which, &r) != 0) _exit(20);
  r.rlim_cur = soft;
  if (setrlimit(which, &r) != 0) _exit(21);
}

/* mknodat, which this program never calls, is fatal; everything else is
 * allowed. Installed with prctl, or with syscall(SYS_seccomp) as libseccomp
 * does; `tsync` puts it on every thread of the process. */
static void kill_filter(int via_syscall, int tsync) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mknodat, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog p = { sizeof f / sizeof *f, f };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(31);
  if (via_syscall
          ? syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                    tsync ? SECCOMP_FILTER_FLAG_TSYNC : 0, &p) != 0
          : prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p) != 0) _exit(32);
}

static void kill_on_mknodat(int via_syscall) { kill_filter(via_syscall, 0); }

/* An install issued as an inline `syscall` instruction in this program,
 * which io-mon run's scan patches: it reaches the shim through the
 * inline-trap replay. -ENOSYS where there is no such code here. */
static long inline_seccomp(long op, long flags, void *arg) {
#if defined(__x86_64__)
  long r;
  __asm__ volatile("syscall"
                   : "=a"(r)
                   : "0"((long)SYS_seccomp), "D"(op), "S"(flags), "d"(arg)
                   : "rcx", "r11", "memory");
  return r;
#else
  (void)op; (void)flags; (void)arg;
  return -ENOSYS;
#endif
}

/* The shim's own syscall(2), not the one libc's PLT entry would reach: the
 * definition in the image that holds the race seam. */
typedef long (*syscall_fn)(long, ...);
static syscall_fn shim_syscall(void) {
  Dl_info self, found;
  void *seam_fn = dlsym(RTLD_DEFAULT, "repro_test_park_next_report");
  if (seam_fn == NULL || !dladdr(seam_fn, &self)) _exit(61);
  void *h = dlopen(self.dli_fname, RTLD_NOW | RTLD_NOLOAD);
  void *f = h == NULL ? NULL : dlsym(h, "syscall");
  if (f == NULL || !dladdr(f, &found) ||
      strcmp(found.dli_fname, self.dli_fname) != 0) _exit(62);
  return (syscall_fn)f;
}

/* The run's budget page: on tmpfs, named by the pointer the host wrote in
 * the fragment directory (io_mon/capture_budget). Removed if there is one. */
static int remove_page(void) {
  const char *dir = getenv("REPRO_MONITOR_FRAGMENT_DIR");
  char pointer[4200], name[128], page[256];
  if (dir == NULL) return 0;
  snprintf(pointer, sizeof pointer, "%s/capture-budget-page", dir);
  int fd = open(pointer, O_RDONLY);
  if (fd < 0) return 0;
  ssize_t n = read(fd, name, sizeof name - 1);
  close(fd);
  if (n <= 0) return 0;
  name[n] = 0;
  snprintf(page, sizeof page, "/dev/shm/%s", name);
  return unlink(page) == 0;
}

static long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* THE RACES (hooks/linux_preload_runtime.nim, "THE HANDSHAKE"), driven
 * through the race shim's test-only entry points (-d:ioMonReportCallsRaceTest),
 * found with dlsym. The image was started by a "-then-exec" mode with no
 * page, so a report of a drop goes to the marker (route 2). A report made
 * through repro_test_note_dropped_record holds no lock of the shim, as the
 * writer's lock-free report sites (a worker's eager flush, a slot's close,
 * the shutdown sweep) do not.
 *   race-install: a report parked after its check (A); another thread (B)
 *     installs a filter on every thread with syscall(SYS_seccomp, TSYNC). B
 *     must not return while A is parked, and A's marker survives.
 *     race-install-prctl, -shimcall and -inline: the same, B installing
 *     through each other route the shim notes an install on (prctl, its
 *     own syscall(2), the inline-trap replay).
 *   race-expired: as race-install with a 50 ms bound: B goes ahead once it
 *     runs out, and A, released after B's filter is in place, makes no call.
 *   race-fork-in-report: A, parked, forks from a signal handler; its child
 *     counts A's own report, still open there.
 *   race-mirror: B parked after its pending mark, before its wait; a report
 *     made then is refused and makes no call.
 *   race-<fork>: A parked; the main thread forks (fork(3), _Fork(3), a
 *     fork-like clone(3), syscall(SYS_fork)); the child must find no report
 *     in flight. */
static void *seam(const char *name) {
  void *f = dlsym(RTLD_DEFAULT, name);
  if (f == NULL) _exit(50);
  return f;
}
static int parked = 0, b_returned = 0;
/* Every wait of the program on the shim is bounded (20 s, exit 63): a shim
 * that never parks or never notes, as a mutant of it may, fails the case
 * instead of hanging the test. */
static long started_waiting_ms;
static void waited_too_long(void) {
  if (started_waiting_ms == 0) started_waiting_ms = now_ms();
  if (now_ms() - started_waiting_ms > 20000) _exit(63);
}
static void wait_parked(void) {
  started_waiting_ms = 0;
  struct timespec slice = {0, 100000000L};
  while (__atomic_load_n(&parked, __ATOMIC_SEQ_CST) == 0) {
    waited_too_long();
    syscall(SYS_futex, &parked, FUTEX_WAIT_PRIVATE, 0, &slice, NULL, 0);
  }
}
static void release_parked(void) {
  __atomic_store_n(&parked, 2, __ATOMIC_SEQ_CST);
  syscall(SYS_futex, &parked, FUTEX_WAKE_PRIVATE, 1 << 30, NULL, NULL, 0);
}
static void *reporter(void *arg) {
  (void)arg;
  ((void (*)(void))seam("repro_test_note_dropped_record"))();
  return NULL;
}
/* How B installs its filter: 0 syscall(3) (libc's, patched to the runtime's
 * body), 1 prctl(PR_SET_SECCOMP) (the shim's prctl, this thread only), 2 the
 * shim's own syscall(2), 3 an inline syscall instruction. */
static int install_route = 0;
static void *installer(void *arg) {
  (void)arg;
  if (install_route == 0 || install_route == 1) {
    kill_filter(install_route == 0, 1);
  } else {
    struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mknodat, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = { sizeof f / sizeof *f, f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(31);
    long r = install_route == 2
        ? shim_syscall()(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                         SECCOMP_FILTER_FLAG_TSYNC, &p)
        : inline_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
                         &p);
    if (r != 0) _exit(32);
  }
  __atomic_store_n(&b_returned, 1, __ATOMIC_SEQ_CST);
  return NULL;
}
static int in_flight_now(void) {
  return ((int (*)(void))seam("repro_test_report_calls_in_flight"))();
}
/* race-fork-in-report: the reporting thread itself forks (from a signal
 * handler, while its report is parked). Its own report is still open in
 * the child, which must count it: 1 in flight, no more and no less. */
static int (*inflight_fn)(void);
static volatile sig_atomic_t handler_status = -1;
static void fork_in_handler(int sig) {
  (void)sig;
  pid_t c = fork();
  if (c == 0) _exit(inflight_fn() == 1 ? 0 : 42);
  int st = 0;
  if (c < 0 || waitpid(c, &st, 0) != c) { handler_status = 43; return; }
  handler_status = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static int child_reads_none_in_flight(void *arg) {
  (void)arg;
  return in_flight_now() == 0 ? 0 : 41;
}

static int race(void) {
  void (*park_report)(int *) =
      (void (*)(int *))seam("repro_test_park_next_report");
  void (*park_install)(int *) =
      (void (*)(int *))seam("repro_test_park_next_install");
  int (*expired)(void) =
      (int (*)(void))seam("repro_test_report_wait_bound_expired");
  pthread_t a, b;
  if (strcmp(mode, "race-install-prctl") == 0) install_route = 1;
  if (strcmp(mode, "race-install-shimcall") == 0) install_route = 2;
  if (strcmp(mode, "race-install-inline") == 0) install_route = 3;
  if (strcmp(mode, "race-mirror") == 0) {
    park_install(&parked);
    if (pthread_create(&b, NULL, installer, NULL) != 0) return 27;
    wait_parked();
    reporter(NULL);                 /* refused: no call, no marker */
    release_parked();
    pthread_join(b, NULL);
    printf("returned=%d expired=%d parent=%ld\n", b_returned, expired(),
           (long)getpid());
    return 0;
  }
  park_report(&parked);
  if (pthread_create(&a, NULL, reporter, NULL) != 0) return 27;
  wait_parked();
  if (strcmp(mode, "race-fork-in-report") == 0) {
    inflight_fn = (int (*)(void))seam("repro_test_report_calls_in_flight");
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fork_in_handler;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return 44;
    if (pthread_kill(a, SIGUSR1) != 0) return 45;
    started_waiting_ms = 0;
    while (handler_status == -1) { waited_too_long(); sched_yield(); }
    release_parked();
    pthread_join(a, NULL);
    printf("status=%d parent=%ld\n", (int)handler_status, (long)getpid());
    return 0;
  }
  if (strncmp(mode, "race-install", 12) == 0 ||
      strcmp(mode, "race-expired") == 0) {
    if (pthread_create(&b, NULL, installer, NULL) != 0) return 27;
    /* B has reached its note (pending) before the time it is given to
     * return starts, so a broken handshake cannot pass by B being slow. */
    int (*pending)(void) =
        (int (*)(void))seam("repro_test_report_installs_pending");
    started_waiting_ms = 0;
    while (pending() == 0) { waited_too_long(); sched_yield(); }
    struct timespec ts = {0, 300000000L};
    nanosleep(&ts, NULL);
    int early = __atomic_load_n(&b_returned, __ATOMIC_SEQ_CST);
    release_parked();
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    printf("early=%d expired=%d parent=%ld\n", early, expired(),
           (long)getpid());
    return 0;
  }
  static char stack[256 * 1024];
  pid_t child;
  if (strcmp(mode, "race-clone") == 0) {
    child = clone(child_reads_none_in_flight, stack + sizeof stack, SIGCHLD,
                  NULL);
  } else {
    child = strcmp(mode, "race-underscorefork") == 0 ? _Fork()
            : strcmp(mode, "race-rawfork") == 0 ? (pid_t)syscall(SYS_fork)
            : fork();
    if (child == 0) _exit(child_reads_none_in_flight(NULL));
  }
  if (child < 0) return 22;
  int st = 0;
  if (waitpid(child, &st, 0) != child) return 24;
  release_parked();
  pthread_join(a, NULL);
  printf("status=%d child=%ld parent=%ld\n",
         WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st), (long)child,
         (long)getpid());
  return 0;
}

/* Two shim images preloaded at once (copies of the race shim under two
 * names, named in IMAGE_A and IMAGE_B): whether they share one seccomp and
 * report state, and whether an install one image has pending is seen by the
 * other. The install is one that fails (no program), issued through the
 * pending image's own syscall(2) and parked after its mark. */
static syscall_fn pending_syscall;
static void *failing_install(void *arg) {
  (void)arg;
  pending_syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, NULL);
  return NULL;
}
static int seen_by_other(void *pending, void *other) {
  void (*park)(int *) =
      (void (*)(int *))dlsym(pending, "repro_test_park_next_install");
  int (*count)(void) =
      (int (*)(void))dlsym(other, "repro_test_report_installs_pending");
  Dl_info where, image;
  pending_syscall = (syscall_fn)dlsym(pending, "syscall");
  if (park == NULL || count == NULL || pending_syscall == NULL ||
      !dladdr((void *)park, &image) ||
      !dladdr((void *)pending_syscall, &where) ||
      strcmp(where.dli_fname, image.dli_fname) != 0)
    return -1;
  pthread_t t;
  __atomic_store_n(&parked, 0, __ATOMIC_SEQ_CST);
  park(&parked);
  if (pthread_create(&t, NULL, failing_install, NULL) != 0) return -1;
  wait_parked();
  int seen = count();
  release_parked();
  pthread_join(t, NULL);
  return seen;
}
static int two_images(void) {
  void *ha = dlopen(getenv("IMAGE_A"), RTLD_NOW | RTLD_NOLOAD);
  void *hb = dlopen(getenv("IMAGE_B"), RTLD_NOW | RTLD_NOLOAD);
  if (ha == NULL || hb == NULL) return 51;
  void *(*sa)(void) = (void *(*)(void))dlsym(ha, "repro_test_seccomp_report_state");
  void *(*sb)(void) = (void *(*)(void))dlsym(hb, "repro_test_seccomp_report_state");
  if (sa == NULL || sb == NULL || (void *)sa == (void *)sb) return 52;
  int a_sees_b = seen_by_other(hb, ha);
  int b_sees_a = seen_by_other(ha, hb);
  printf("shared=%d a_sees_b=%d b_sees_a=%d\n", sa() == sb(), a_sees_b,
         b_sees_a);
  return 0;
}

/* Whether a file of this path is still mapped into the process. */
static int still_mapped(const char *path) {
  FILE *maps = fopen("/proc/self/maps", "r");
  char line[4096];
  int found = 0;
  if (maps == NULL) return -1;
  while (fgets(line, sizeof line, maps) != NULL)
    if (strstr(line, path) != NULL) found = 1;
  fclose(maps);
  return found;
}

/* An image that joined another's state is dlclose()d (unload-joined: B,
 * dlopen'ed into the global scope, joined the preloaded root A), or the
 * root itself is (unload-root: B, dlopen'ed first, is the root; C joined
 * it). "-bare" drops the root's own counted reference to itself (taken as
 * the raw-syscall owner) first, so only C's pin can keep it mapped.
 * "-twice" closes the image twice: the test's handle and the pin's count
 * are then both gone, and only RTLD_NODELETE keeps it mapped. Then the
 * remaining image makes a failing install (its wait reads every image's
 * state) and a report, which must not touch unmapped memory. Each step is
 * printed as it is reached, so a crash shows where. */
static int unload(void) {
  int bare = strstr(mode, "-bare") != NULL;
  int twice = strstr(mode, "-twice") != NULL;
  int root_case = strncmp(mode, "unload-root", 11) == 0;
  const char *gone_path = getenv("IMAGE_B");
  void *gone = dlopen(gone_path, RTLD_NOW | RTLD_GLOBAL);
  if (gone == NULL) { printf("dlopen: %s\n", dlerror()); return 71; }
  void *stays = root_case ? dlopen(getenv("IMAGE_C"), RTLD_NOW | RTLD_GLOBAL)
                          : dlopen(NULL, RTLD_NOW);
  if (stays == NULL) { printf("dlopen: %s\n", dlerror()); return 72; }
  void *(*state_gone)(void) =
      (void *(*)(void))dlsym(gone, "repro_test_seccomp_report_state");
  void *(*state_stays)(void) =
      (void *(*)(void))dlsym(stays, "repro_test_seccomp_report_state");
  int (*pending)(void) =
      (int (*)(void))dlsym(stays, "repro_test_report_installs_pending");
  syscall_fn sys = (syscall_fn)dlsym(stays, "syscall");
  if (state_gone == NULL || state_stays == NULL || pending == NULL ||
      sys == NULL || (void *)state_gone == (void *)state_stays)
    return 73;
  printf("joined=%d\n", state_gone() == state_stays());
  fflush(stdout);
  if (bare) {
    int (*drop)(void) =
        (int (*)(void))dlsym(gone, "repro_test_drop_raw_self_reference");
    if (drop == NULL) return 77;
    printf("dropped=%d\n", drop());
    fflush(stdout);
  }
  if (dlclose(gone) != 0) return 74;
  if (twice && dlclose(gone) != 0) return 78;
  printf("still_mapped=%d\n", still_mapped(gone_path));
  fflush(stdout);
  /* Fails (no program): noted, waited, withdrawn. */
  if (sys(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, NULL) != -1) return 75;
  printf("pending=%d\n", pending());
  fflush(stdout);
  void (*report)(void) =
      (void (*)(void))dlsym(stays, "repro_test_note_dropped_record");
  if (report == NULL) return 76;
  report();
  printf("survived=1\n");
  return 0;
}

/* One image's work: a failing install through its own syscall (noted,
 * waited, withdrawn) and a report through it; prints pending_<tag> and
 * worked_<tag>. */
static int work_through(void *image, const char *tag) {
  syscall_fn sys = (syscall_fn)dlsym(image, "syscall");
  int (*pending)(void) =
      (int (*)(void))dlsym(image, "repro_test_report_installs_pending");
  void (*report)(void) =
      (void (*)(void))dlsym(image, "repro_test_note_dropped_record");
  if (sys == NULL || pending == NULL || report == NULL) return 83;
  if (sys(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, NULL) != -1) return 84;
  printf("pending_%s=%d\n", tag, pending());
  report();
  printf("worked_%s=1\n", tag);
  fflush(stdout);
  return 0;
}

/* A pin fails (the race-test seam REPRO_TEST_SRS_PIN_FAILS=self or =root,
 * set by the test): B, dlopen'ed into the global scope beside the preloaded
 * root A, must not join, and both images must still work. Then B is closed:
 * still_mapped shows whether B's own pin held (=root: it did, and stays
 * although B did not join), and A works on without it. */
static int pin_fails(void) {
  const char *b_path = getenv("IMAGE_B");
  void *b = dlopen(b_path, RTLD_NOW | RTLD_GLOBAL);
  if (b == NULL) { printf("dlopen: %s\n", dlerror()); return 81; }
  void *a = dlopen(NULL, RTLD_NOW);
  void *(*state_a)(void) =
      (void *(*)(void))dlsym(a, "repro_test_seccomp_report_state");
  void *(*state_b)(void) =
      (void *(*)(void))dlsym(b, "repro_test_seccomp_report_state");
  if (a == NULL || state_a == NULL || state_b == NULL ||
      (void *)state_a == (void *)state_b)
    return 82;
  printf("joined=%d\n", state_a() == state_b());
  fflush(stdout);
  int rc = work_through(a, "a");
  if (rc == 0) rc = work_through(b, "b");
  if (rc != 0) return rc;
  if (dlclose(b) != 0) return 85;
  printf("still_mapped=%d\n", still_mapped(b_path));
  fflush(stdout);
  return work_through(a, "a_after");
}

/* Whether an address lies in any mapping of the process. */
static int addr_mapped(const void *p) {
  FILE *maps = fopen("/proc/self/maps", "r");
  unsigned long lo, hi, a = (unsigned long)p;
  char line[4096];
  int found = 0;
  if (maps == NULL) return -1;
  while (fgets(line, sizeof line, maps) != NULL)
    if (sscanf(line, "%lx-%lx", &lo, &hi) == 2 && a >= lo && a < hi) found = 1;
  fclose(maps);
  return found;
}

/* dlmopen-copy: B, dlopen'ed into the global scope, is the root, with its
 * own self-reference dropped; C is the same file opened again with dlmopen
 * in a new namespace. C finds B's state through the main program's scope,
 * but B's path, opened from C's namespace, names C: a pin by path would hold
 * C, not B. C must not join on such a pin. B is then closed and unmapped,
 * and C's work (a failing install, which waits on every joined state, and
 * a report) must not read it. */
static int dlmopen_copy(void) {
  const char *path = getenv("IMAGE_B");
  void *b = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
  if (b == NULL) { printf("dlopen: %s\n", dlerror()); return 91; }
  void *c = dlmopen(LM_ID_NEWLM, path, RTLD_NOW);
  if (c == NULL) { printf("dlmopen: %s\n", dlerror()); return 92; }
  void *(*state_b)(void) =
      (void *(*)(void))dlsym(b, "repro_test_seccomp_report_state");
  void *(*state_c)(void) =
      (void *(*)(void))dlsym(c, "repro_test_seccomp_report_state");
  int (*drop)(void) =
      (int (*)(void))dlsym(b, "repro_test_drop_raw_self_reference");
  if (state_b == NULL || state_c == NULL || drop == NULL ||
      (void *)state_b == (void *)state_c)
    return 93;
  void *root_state = state_b();
  printf("joined=%d\n", state_c() == root_state);
  printf("dropped=%d\n", drop());
  fflush(stdout);
  if (dlclose(b) != 0) return 94;
  printf("root_state_mapped=%d\n", addr_mapped(root_state));
  fflush(stdout);
  return work_through(c, "copy");
}

/* /dev/shm (a small private tmpfs) filled after the host made the page in
 * it: exits 0 only if a write there now fails for want of space. */
static int fill_shm(void) {
  static char block[4096];
  int fd = open("/dev/shm/fill", O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return 0;
  while (write(fd, block, sizeof block) > 0) { }
  int full = errno == ENOSPC;
  close(fd);
  return full;
}

/* openat fails, and mknodat, which this program never calls, is fatal. */
static void sandbox(void) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mknodat, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog p = { sizeof f / sizeof *f, f };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
      prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p) != 0) _exit(28);
}

/* A thread of its own: its fragment is not open yet. */
static void *run(void *arg) {
  (void)arg;
  pid_t child = fork();
  if (child < 0) _exit(22);
  if (child == 0) {
    int fd = open(input, O_RDONLY);
    int want_fd = strstr(mode, "no-descriptor") == NULL &&
                  strncmp(mode, "pageless-", 9) != 0 &&
                  strcmp(mode, "sandbox") != 0;
    _exit((fd >= 0) == want_fd ? 0 : 23);
  }
  int st = 0;
  if (waitpid(child, &st, 0) != child || !WIFEXITED(st)) _exit(24);
  status = WEXITSTATUS(st);
  printf("parent=%ld child=%ld\n", (long)getpid(), (long)child);
  return NULL;
}

int main(int argc, char **argv) {
  if (argc != 3) return 25;
  mode = argv[1];
  input = argv[2];
  if (strncmp(mode, "race-", 5) == 0 && strstr(mode, "-then-exec") != NULL) {
    char next[32];
    if (!remove_page()) return 29;
    snprintf(next, sizeof next, "%.*s", (int)(strstr(mode, "-then-exec") - mode),
             mode);
    /* Far beyond the 300 ms the install case waits; for race-expired, far
     * below it. */
    if (setenv("REPRO_TEST_REPORT_WAIT_BOUND_MS",
               strcmp(next, "race-expired") == 0 ? "50" : "10000", 1) != 0)
      return 35;
    execl(argv[0], argv[0], next, input, (char *)NULL);
    return 30;
  }
  if (strncmp(mode, "race-", 5) == 0) return race();
  if (strcmp(mode, "two-images") == 0) return two_images();
  if (strncmp(mode, "unload-", 7) == 0) return unload();
  if (strncmp(mode, "pin-fails-", 10) == 0) return pin_fails();
  if (strcmp(mode, "dlmopen-copy") == 0) return dlmopen_copy();
  if (strcmp(mode, "fill-shm-no-descriptor") == 0 && !fill_shm()) return 97;
  if (strcmp(mode, "foreign-set-filter-then-exec") == 0) {
    /* The next image is told of a set that does not exist, so its shim
     * takes it for one on the set and does not probe, yet it writes
     * fragments; a filter set before exec kills on mknodat. */
    if (!remove_page()) return 29;
    if (setenv("REPRO_MONITOR_DEP_SHM", "/repro-monitor-no-such-set", 1) != 0)
      return 35;
    kill_on_mknodat(0);
    execl(argv[0], argv[0], "pageless-no-descriptor", input, (char *)NULL);
    return 30;
  }
  if (strcmp(mode, "remove-page") == 0 ||
      strcmp(mode, "filter-then-exec") == 0 ||
      strcmp(mode, "remove-page-then-prctl-filter") == 0 ||
      strcmp(mode, "remove-page-then-syscall-filter") == 0 ||
      strcmp(mode, "remove-page-then-failed-installs") == 0) {
    /* No page: the exec below starts an image that cannot count a drop
     * in one, and must not die of the report either. */
    const char *next = "pageless-no-descriptor";
    if (!remove_page()) return 29;
    if (strcmp(mode, "filter-then-exec") == 0) kill_on_mknodat(0);
    if (strcmp(mode, "remove-page-then-prctl-filter") == 0)
      next = "pageless-prctl-filter";
    if (strcmp(mode, "remove-page-then-syscall-filter") == 0)
      next = "pageless-syscall-filter";
    if (strcmp(mode, "remove-page-then-failed-installs") == 0)
      next = "pageless-failed-installs";
    execl(argv[0], argv[0], next, input, (char *)NULL);
    return 30;
  }
  if (strcmp(mode, "page-filter-then-exec") == 0) {
    /* The page stays: the image started under the filter maps it. */
    kill_on_mknodat(0);
    execl(argv[0], argv[0], "no-descriptor", input, (char *)NULL);
    return 30;
  }
  if (strcmp(mode, "unwritable-filter-then-exec") == 0) {
    /* A child whose next image can open no fragment at all and inherits no
     * mapping: its own fragment is open (the open below records into it),
     * then removed, the directory takes no new file, and a filter kills on
     * mknodat. Only a page mapped at the image's init can count its drop. */
    const char *dir = getenv("REPRO_MONITOR_FRAGMENT_DIR");
    if (dir == NULL) return 26;
    pid_t child = fork();
    if (child < 0) return 22;
    if (child == 0) {
      char frag[4096];
      int fd = open(input, O_RDONLY);
      if (fd < 0) _exit(31);
      close(fd);
      snprintf(frag, sizeof frag, "%s/repro-monitor-%ld-%ld.iomon-frag", dir,
               (long)getpid(), (long)getpid());
      if (unlink(frag) != 0) _exit(32);
      if (chmod(dir, 0555) != 0) _exit(26);
      kill_on_mknodat(0);
      execl(argv[0], argv[0], "unwritable-from-start", input, (char *)NULL);
      _exit(30);
    }
    int st = 0;
    if (waitpid(child, &st, 0) != child) return 24;
    chmod(dir, 0755);
    if (!WIFEXITED(st)) return 33;
    /* The case's own pids: this process and its child. */
    printf("parent=%ld child=%ld\n", (long)getpid(), (long)child);
    return WEXITSTATUS(st) == 0 ? 0 : 34;
  }
  if (strcmp(mode, "unwritable-from-start") == 0) return 0;
  if (strcmp(mode, "pageless-prctl-filter") == 0) kill_on_mknodat(0);
  if (strcmp(mode, "pageless-syscall-filter") == 0) kill_on_mknodat(1);
  if (strcmp(mode, "pageless-failed-installs") == 0) {
    /* Installs that fail, as libseccomp's probes do (a filter mode with no
     * program): through syscall(2) and prctl. Neither installs anything, so
     * the drop below is still reported. */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, NULL) != -1) return 60;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, NULL, 0, 0) != -1) return 60;
  }
  if (strcmp(mode, "no-descriptor") == 0 ||
      strcmp(mode, "fill-shm-no-descriptor") == 0 ||
      strncmp(mode, "pageless-", 9) == 0) limit(RLIMIT_NOFILE, 0);
  if (strcmp(mode, "sandbox") == 0) sandbox();
  if (strcmp(mode, "child-no-descriptor") == 0) {
    /* This thread's fragment is open, the fork child's cannot be. */
    limit(RLIMIT_NOFILE, 0);
    run(NULL);
    return status;
  }
  if (strcmp(mode, "unwritable-directory") == 0 &&
      chmod(getenv("REPRO_MONITOR_FRAGMENT_DIR"), 0555) != 0) return 26;
  if (strcmp(mode, "write-fails") == 0) {
    signal(SIGXFSZ, SIG_IGN);
    limit(RLIMIT_FSIZE, 0);
  }
  pthread_t t;
  if (pthread_create(&t, NULL, run, NULL) != 0) return 27;
  pthread_join(t, NULL);
  if (strcmp(mode, "unwritable-directory") == 0)
    chmod(getenv("REPRO_MONITOR_FRAGMENT_DIR"), 0755);
  return status;
}
"""

type Capture = object
  code: int
  output: string
  parent, child: uint64
  dep: MonitorDepFile

let work = createTempDir("io-mon-dropped-record-", "")
let input = work / "input.txt"
let host = work / "host"
writeFile(input, "input\n")
writeFile(work / "host.c", HostSource)
let hostBuild = execCmdEx(quoteShellCommand([getEnv("CC", "cc"), "-O1",
  "-pthread", work / "host.c", "-o", host]))
doAssert hostBuild.exitCode == 0, hostBuild.output
let cli = buildTestCli(repoRoot)

proc buildShim(mode: string): string =
  let env = newStringTable(modeCaseSensitive)
  for key, value in envPairs(): env[key] = value
  env["IO_MON_BUILD_MODE"] = mode
  buildPrivateLinuxShimInEnv(repoRoot, env)

let shims = [("debug", buildShim("debug")), ("release", buildShim("release"))]
# Holds the first strict report open (hooks/linux_preload_runtime.nim,
# CT_REPORT_CALLS_RACE_TEST); a debug build.
let raceShim = buildPrivateLinuxShimWithFlags(repoRoot,
  ["-d:ioMonReportCallsRaceTest"])
# The same as `zig cc` links it: without `-z initfirst` and `-z nodelete`
# (shim/linux_preload.nim.cfg), so a dlclose can unload it and an image that
# joins another has to pin both.
let unloadableShim = buildPrivateLinuxShimWithFlags(repoRoot,
  ["-d:ioMonReportCallsRaceTest", "-d:ioMonLinkerLacksInitFirst"])

var captures = 0
proc capture(shim, mode: string; fileTransport = true;
             wrapper: seq[string] = @[]): Capture =
  ## `wrapper` runs the CLI inside another command (it ends with the CLI's
  ## argv appended).
  inc captures
  let depfile = work / ("capture-" & $captures & ".iomon")
  let env = unmonitoredEnv()
  env["REPRO_MONITOR_SHIM_LIB"] = shim
  if fileTransport:
    env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
  let ran = execCmdEx(quoteShellCommand(@["timeout", "-s", "KILL", "120"] &
    wrapper & @[cli, "run", "--depfile", depfile, "--", host, mode, input]),
    env = env)
  result.code = ran.exitCode
  result.output = ran.output
  for word in ran.output.splitWhitespace():
    if word.startsWith("parent="): result.parent = parseBiggestUInt(word[7 .. ^1])
    if word.startsWith("child="): result.child = parseBiggestUInt(word[6 .. ^1])
  result.dep = readMonitorDepFile(depfile)

proc losses(c: Capture): seq[string] =
  for r in c.dep.records:
    if r.kind == mrEventLoss: result.add $r.osPid & ": " & r.detail

proc droppedBy(c: Capture; pid: uint64): bool =
  for r in c.dep.records:
    if r.kind == mrEventLoss and r.osPid == pid and
        r.detail.startsWith(DroppedRecordLossDetail):
      return true

proc namesDrop(c: Capture): bool =
  for r in c.dep.records:
    if r.kind == mrEventLoss and r.detail.startsWith(DroppedRecordLossDetail):
      return true

proc sawOpenBy(c: Capture; pid: uint64): bool =
  for r in c.dep.records:
    if r.kind == mrFileOpen and r.osPid == pid and r.path == input:
      return true

proc runnerUnderSeccomp(): bool =
  ## This test runs under a seccomp filter itself (a container, a sandboxed
  ## builder): every image it starts inherits it, so the marker route is
  ## closed there by design (event-transport-and-loss-freedom.md §4.3).
  for line in readFile("/proc/self/status").splitLines:
    if line.startsWith("Seccomp:"):
      return line.split(':')[1].strip != "0"
  true

proc dropsBy(c: Capture; pid: uint64): int =
  for r in c.dep.records:
    if r.kind == mrEventLoss and r.osPid == pid and
        r.detail.startsWith(DroppedRecordLossDetail):
      inc result

proc number(c: Capture; key: string): int =
  ## The integer after `key=` in the host's output, or -1.
  result = -1
  for word in c.output.splitWhitespace():
    if word.startsWith(key & "="):
      return parseInt(word[key.len + 1 .. ^1])

proc sawFork(c: Capture): bool =
  for r in c.dep.records:
    if r.kind == mrProcessSpawn and r.osPid == c.parent and
        r.childOsPid == c.child:
      return true

template withCapture(c: Capture; body: untyped) =
  checkpoint("code=" & $c.code & " completeness=" & $c.dep.completeness &
    " output=" & c.output & " losses=" & $c.losses)
  # The host did what the case needs, so the case is not vacuous.
  require c.code == 0
  require c.parent != 0
  require c.child != 0
  body

suite "a record the Linux fragment writer cannot write is a loss":
  for (name, shim) in shims:
    test name & ": without a limit the fork and the child's open are recorded, no loss":
      let c = capture(shim, "control")
      withCapture(c):
        check c.sawFork
        check c.sawOpenBy(c.child)
        check c.losses == newSeq[string]()
        check c.dep.completeness == mcComplete

    test name & ": with no descriptor left the drop is reported":
      let c = capture(shim, "no-descriptor")
      withCapture(c):
        check not c.sawFork          # the record really was lost
        check c.namesDrop
        check c.dep.completeness == mcIncomplete

    test name & ": a fork child with no descriptor left reports its own drop":
      let c = capture(shim, "child-no-descriptor")
      withCapture(c):
        check c.sawFork              # the parent dropped nothing
        check not c.sawOpenBy(c.child)
        check c.namesDrop
        check c.dep.completeness == mcIncomplete

    # Failed installs (libseccomp probes with no program) install nothing,
    # so they must not close the marker route: their pending mark is
    # withdrawn, and no filter is taken for one.
    test name & ": installs that fail leave the report open: parent and child each leave a marker":
      if runnerUnderSeccomp():
        skip()                       # the marker route is closed there
      else:
        let c = capture(shim, "remove-page-then-failed-installs")
        withCapture(c):
          check not c.sawFork
          check c.droppedBy(c.parent)
          check c.droppedBy(c.child)
          check c.dep.completeness == mcIncomplete

    test name & ": with no page to count in, parent and child each leave a marker":
      if runnerUnderSeccomp():
        skip()                       # the marker route is closed there
      else:
        let c = capture(shim, "remove-page")
        withCapture(c):
          check not c.sawFork
          check c.droppedBy(c.parent)
          check c.droppedBy(c.child)
          check c.dep.completeness == mcIncomplete

    # A filter that kills on mknodat, in a process that has no page: set
    # before the exec that starts it, or by the program itself with prctl or
    # syscall(SYS_seccomp). Any system call of the report could kill such a
    # program, so it makes none: the drop is not reported, which is a stated
    # limit (event-transport-and-loss-freedom.md §4.3), and the program runs
    # on.
    for (filterMode, how) in [
        ("filter-then-exec", "set before exec"),
        ("remove-page-then-prctl-filter", "installed with prctl"),
        ("remove-page-then-syscall-filter", "installed with syscall(SYS_seccomp)"),
        ("foreign-set-filter-then-exec", "set before exec in an image that did not probe")]:
      test name & ": a filter " & how & ", with no page, is not tripped by the report":
        let c = capture(shim, filterMode)
        withCapture(c):              # requires exit status 0, so no SIGSYS
          check not c.sawFork
          check not c.namesDrop

    # A filter set before exec, with the page in place: the image maps it
    # at init, and counts its drop there with no system call.
    test name & ": under a filter set before exec, the page is mapped and counts the drop":
      let c = capture(shim, "page-filter-then-exec")
      withCapture(c):
        check not c.sawFork
        check c.namesDrop
        check c.dep.completeness == mcIncomplete

    # An image started under a filter that can open no fragment at all, and
    # inherited no mapping: it counts its drop in the page it mapped at init.
    test name & ": an image under a filter that can open no fragment counts in the page it mapped at init":
      if geteuid() == 0:
        skip()                       # root writes a 0555 directory
      else:
        let c = capture(shim, "unwritable-filter-then-exec")
        withCapture(c):
          check c.sawFork            # the parent's fragment is writable
          check c.namesDrop
          check c.dep.completeness == mcIncomplete

    test name & ": with /dev/shm full there is no page, and a marker reports the drop":
      let refusal = usernsRefusal(["--mount", "--propagation", "slave"])
      if runnerUnderSeccomp():
        skip()                       # the marker route is closed there
      elif refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        # A 4 KiB tmpfs over /dev/shm, filled, in a private mount namespace:
        # the host cannot create the page there. Exit 97 if it was not full.
        let fill = "mount -t tmpfs -o size=4k tmpfs /dev/shm && " &
          "{ cat /dev/zero > /dev/shm/fill 2>/dev/null; true; } && " &
          "! sh -c 'printf x > /dev/shm/probe' 2>/dev/null || exit 97; " &
          "exec \"$@\""
        let c = capture(shim, "no-descriptor", wrapper = @["unshare", "--user",
          "--map-root-user", "--mount", "--propagation", "slave", "sh", "-c",
          fill, "sh"])
        withCapture(c):
          check not c.sawFork
          check c.namesDrop
          check c.dep.completeness == mcIncomplete

    # The page is allocated in full when it is made, so filling /dev/shm
    # afterwards leaves a producer's write to it nothing to fault on.
    test name & ": /dev/shm filled after the page was made: the count arrives, no SIGBUS":
      let refusal = usernsRefusal(["--mount", "--propagation", "slave"])
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let small = "mount -t tmpfs -o size=64k tmpfs /dev/shm && exec \"$@\""
        let c = capture(shim, "fill-shm-no-descriptor", wrapper = @["unshare",
          "--user", "--map-root-user", "--mount", "--propagation", "slave",
          "sh", "-c", small, "sh"])
        withCapture(c):              # requires exit status 0: no SIGBUS
          check not c.sawFork
          check c.namesDrop
          check c.dep.completeness == mcIncomplete

    test name & ": a sandboxed program is not killed by the report":
      let c = capture(shim, "sandbox")
      withCapture(c):                # requires exit status 0
        check not c.sawFork
        check c.namesDrop
        check c.dep.completeness == mcIncomplete

    test name & ": in an unwritable fragment directory the drop is still reported":
      if geteuid() == 0:
        skip()                       # root writes a 0555 directory
      else:
        let c = capture(shim, "unwritable-directory")
        withCapture(c):
          check not c.sawFork
          check c.namesDrop
          check c.dep.completeness == mcIncomplete

    test name & ": a write that fails on an open fragment is reported":
      let c = capture(shim, "write-fails")
      withCapture(c):
        check not c.sawFork
        check c.namesDrop
        check c.dep.completeness == mcIncomplete

    test name & ": the set transport records the fork and does not use this channel":
      let c = capture(shim, "no-descriptor", fileTransport = false)
      withCapture(c):
        check c.sawFork
        check not c.namesDrop
        check c.dep.completeness == mcIncomplete

# THE HANDSHAKE (hooks/linux_preload_runtime.nim), with the race shim: a
# report parked after its check (futex), an install parked after its pending
# mark, and the state's getters. See the program's "THE RACES".
suite "a report in flight and a filter installed meanwhile":
  test "an install with syscall(SYS_seccomp, TSYNC) does not return while a report is in flight":
    if runnerUnderSeccomp():
      skip()                         # the marker route is closed there
    else:
      let c = capture(raceShim, "race-install-then-exec")
      checkpoint("code=" & $c.code & " output=" & c.output & " losses=" &
        $c.losses)
      check c.code == 0              # no SIGSYS
      check c.number("early") == 0   # B waited while A was parked
      check c.number("expired") == 0 # ... by the handshake, not the bound
      check c.parent != 0
      check c.dropsBy(c.parent) == 1 # A's marker, made before the filter
      check c.dep.completeness == mcIncomplete

  for (routeMode, how) in [("race-install-prctl-then-exec", "prctl(PR_SET_SECCOMP)"),
                           ("race-install-shimcall-then-exec", "the shim's own syscall(2)"),
                           ("race-install-inline-then-exec", "an inline syscall instruction")]:
    test "an install with " & how & " does not return while a report is in flight":
      if runnerUnderSeccomp():
        skip()
      elif routeMode == "race-install-inline-then-exec" and not defined(amd64):
        skip()                       # the program has that site on x86-64 only
      else:
        let c = capture(raceShim, routeMode)
        checkpoint("code=" & $c.code & " output=" & c.output & " losses=" &
          $c.losses)
        check c.code == 0
        check c.number("early") == 0
        check c.number("expired") == 0
        check c.parent != 0
        check c.dropsBy(c.parent) == 1
        check c.dep.completeness == mcIncomplete

  test "an install that outlasts the bound stops the report before its call":
    if runnerUnderSeccomp():
      skip()
    else:
      let c = capture(raceShim, "race-expired-then-exec")
      checkpoint("code=" & $c.code & " output=" & c.output & " losses=" &
        $c.losses)
      check c.code == 0              # no SIGSYS: A made no mknodat
      check c.number("early") == 1   # B returned while A was parked
      check c.number("expired") == 1 # ... because the bound ran out
      check c.parent != 0
      check c.dropsBy(c.parent) == 0

  test "a report made while an install is pending makes no call":
    if runnerUnderSeccomp():
      skip()
    else:
      let c = capture(raceShim, "race-mirror-then-exec")
      checkpoint("code=" & $c.code & " output=" & c.output & " losses=" &
        $c.losses)
      check c.code == 0
      check c.number("returned") == 1   # the install went ahead after
      check c.number("expired") == 0
      check c.parent != 0
      check c.dropsBy(c.parent) == 0    # refused: no marker

  for (forkMode, how) in [("race-fork-then-exec", "fork(3)"),
                          ("race-underscorefork-then-exec", "_Fork(3)"),
                          ("race-clone-then-exec", "clone(3)"),
                          ("race-rawfork-then-exec", "syscall(SYS_fork)")]:
    test "a child forked with " & how & " during a report finds none in flight":
      if runnerUnderSeccomp():
        skip()
      else:
        let c = capture(raceShim, forkMode)
        checkpoint("code=" & $c.code & " output=" & c.output & " losses=" &
          $c.losses)
        check c.code == 0
        check c.number("status") == 0   # 41: the child read a count
        check c.child != 0
        check c.dropsBy(c.parent) == 1

  test "a child the reporting thread forks counts that thread's own report":
    if runnerUnderSeccomp():
      skip()
    else:
      let c = capture(raceShim, "race-fork-in-report-then-exec")
      checkpoint("code=" & $c.code & " output=" & c.output & " losses=" &
        $c.losses)
      check c.code == 0
      check c.number("status") == 0   # 42: the child counted no report
      check c.dropsBy(c.parent) == 1

  test "two shim images in one process share one state":
    let a = work / "image-a.so"
    let b = work / "image-b.so"
    copyFile(raceShim, a)
    copyFile(raceShim, b)
    let frags = work / "two-images-frags"
    createDir(frags)
    let env = unmonitoredEnv()
    env["LD_PRELOAD"] = a & ":" & b
    env["IMAGE_A"] = a
    env["IMAGE_B"] = b
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frags
    env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
    let ran = execCmdEx(quoteShellCommand([host, "two-images", input]),
                        env = env)
    checkpoint("exit " & $ran.exitCode & ": " & ran.output)
    check ran.exitCode == 0
    check "shared=1" in ran.output
    # Each image sees the install the other has pending: one count, read
    # across both images' own states.
    check "a_sees_b=1" in ran.output
    check "b_sees_a=1" in ran.output

  # A joined image's state is read by the others for the life of the
  # process, so joining pins it (and the root): a dlclose of either must not
  # leave the remaining image reading unmapped memory.
  # unload-root-bare: the same root holding no reference to itself, so the
  # joiner's pin of the root is the only thing that keeps it mapped.
  for (unloadMode, how) in [("unload-joined", "an image that joined"),
                            ("unload-root", "the root image, dlopen'ed"),
                            ("unload-root-bare",
                             "the root image, dlopen'ed, with no self-reference,"),
                            # Closed twice: only RTLD_NODELETE keeps it.
                            ("unload-joined-twice",
                             "an image that joined, closed twice,"),
                            ("unload-root-bare-twice",
                             "the root image, dlopen'ed, with no self-reference, closed twice,")]:
    test how & " stays loaded after its dlclose, and the others' calls survive":
      let a = work / "unload-a.so"
      let b = work / "unload-b.so"
      let c = work / "unload-c.so"
      for copy in [a, b, c]: copyFile(unloadableShim, copy)
      let frags = work / ("unload-frags-" & unloadMode)
      createDir(frags)
      let env = unmonitoredEnv()
      if unloadMode.startsWith("unload-joined"):
        env["LD_PRELOAD"] = a        # the root: preloaded
      else:
        # Two dlopen'ed copies of the shim (initial-exec TLS) need more of
        # the static TLS surplus than glibc reserves by default.
        env["GLIBC_TUNABLES"] = "glibc.rtld.optional_static_tls=1048576"
      env["IMAGE_B"] = b
      env["IMAGE_C"] = c
      env["REPRO_MONITOR_FRAGMENT_DIR"] = frags
      env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
      let ran = execCmdEx(quoteShellCommand([host, unloadMode, input]),
                          env = env)
      checkpoint("exit " & $ran.exitCode & ": " & ran.output)
      check ran.exitCode == 0        # no SIGSEGV
      check "joined=1" in ran.output
      check "still_mapped=1" in ran.output
      check "pending=0" in ran.output
      check "survived=1" in ran.output
      if "-bare" in unloadMode:
        # The root holds a counted reference to itself only where it owns
        # the raw-syscall patch (x86-64 here); there the seam must really
        # have dropped it. Elsewhere there is none to drop, and the case
        # holds as it is.
        when defined(amd64):
          check "dropped=1" in ran.output
        else:
          check "dropped=" in ran.output

  # An image that cannot pin itself or the root does not join; both images
  # still work. Through the race-test seam REPRO_TEST_SRS_PIN_FAILS. With the
  # root's pin failed, the image's own pin held, so it stays mapped after its
  # dlclose although it never joined; with its own pin failed, it goes.
  for (which, staysMapped) in [("self", false), ("root", true)]:
    test "when the " & which & " pin fails, the image stays on its own and both images work":
      let a = work / "pinfail-a.so"
      let b = work / "pinfail-b.so"
      for copy in [a, b]: copyFile(unloadableShim, copy)
      let frags = work / ("pinfail-frags-" & which)
      createDir(frags)
      let env = unmonitoredEnv()
      env["LD_PRELOAD"] = a
      env["IMAGE_B"] = b
      env["REPRO_TEST_SRS_PIN_FAILS"] = which
      env["REPRO_MONITOR_FRAGMENT_DIR"] = frags
      env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
      let ran = execCmdEx(quoteShellCommand([host, "pin-fails-" & which,
                                             input]), env = env)
      checkpoint("exit " & $ran.exitCode & ": " & ran.output)
      check ran.exitCode == 0
      check "joined=0" in ran.output
      for tag in ["a", "b", "a_after"]:
        check ("pending_" & tag & "=0") in ran.output
        check ("worked_" & tag & "=1") in ran.output
      check ("still_mapped=" & $int(staysMapped)) in ran.output

  # A copy of the shim opened with dlmopen, from the root's own file, in a
  # new namespace: it finds the root's state through the main program's
  # scope, but a pin of the root by its path, made from the copy's
  # namespace, holds the copy itself. A pin that holds another image is no
  # pin: the copy must stay on its own, and after the root's dlclose unmaps
  # it, the copy's calls must not read the root's state.
  test "a dlmopen'ed copy of the root's own file does not join, and works after the root's dlclose":
    let b = work / "dlmopen-b.so"
    copyFile(unloadableShim, b)
    let frags = work / "dlmopen-frags"
    createDir(frags)
    let env = unmonitoredEnv()
    # A dlopen'ed copy and a second namespace (with a libc of its own) need
    # more of the static TLS surplus than glibc reserves by default.
    env["GLIBC_TUNABLES"] = "glibc.rtld.optional_static_tls=1048576"
    env["IMAGE_B"] = b
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frags
    env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
    let ran = execCmdEx(quoteShellCommand([host, "dlmopen-copy", input]),
                        env = env)
    checkpoint("exit " & $ran.exitCode & ": " & ran.output)
    check ran.exitCode == 0          # no SIGSEGV
    check "joined=0" in ran.output
    # The root really went (else the case shows nothing): its own counted
    # reference was dropped, and nothing else holds it.
    when defined(amd64):
      check "dropped=1" in ran.output
    check "root_state_mapped=0" in ran.output
    check "pending_copy=0" in ran.output
    check "worked_copy=1" in ran.output

  # The shim as every other linker builds it is never unloaded, so there is
  # nothing to pin: the copy joins, and the root's state outlives its dlclose.
  test "a dlmopen'ed copy of a root that is never unloaded joins it, and works after the root's dlclose":
    let b = work / "dlmopen-nodelete-b.so"
    copyFile(raceShim, b)
    let frags = work / "dlmopen-nodelete-frags"
    createDir(frags)
    let env = unmonitoredEnv()
    env["GLIBC_TUNABLES"] = "glibc.rtld.optional_static_tls=1048576"
    env["IMAGE_B"] = b
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frags
    env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
    let ran = execCmdEx(quoteShellCommand([host, "dlmopen-copy", input]),
                        env = env)
    checkpoint("exit " & $ran.exitCode & ": " & ran.output)
    check ran.exitCode == 0          # no SIGSEGV
    check "joined=1" in ran.output
    check "root_state_mapped=1" in ran.output
    check "pending_copy=0" in ran.output
    check "worked_copy=1" in ran.output

proc bufferedRecord(id: uint64): MonitorRecord =
  # Not a captured dependency, so no read-tail marker is written with it.
  MonitorRecord(kind: mrProcessExec, observationKind: moProcessStart, seq: 1,
    osPid: id, parentOsPid: 1, threadId: id, probeResult: prUnknown,
    path: "/work/program")

template withRunDir(body: untyped) =
  closeFragmentSlot()
  closeCaptureBudget()
  let dir {.inject.} = createTempDir("io-mon-dropped-site-", "")
  createCaptureBudget(dir, 0)
  try:
    body
  finally:
    closeFragmentSlot()
    closeCaptureBudget()
    removeCaptureBudget(dir)
    removeFixtureTree(dir)

var RLIMIT_FSIZE {.importc, header: "<sys/resource.h>".}: cint

template withFileSizeLimit(bytes: int; body: untyped) =
  ## Writes past `bytes` fail in this process while `body` runs.
  var was, now: RLimit
  signal(SIGXFSZ, SIG_IGN)
  doAssert getrlimit(RLIMIT_FSIZE, was) == 0
  now = was
  now.rlim_cur = bytes
  doAssert setrlimit(RLIMIT_FSIZE, now) == 0
  try:
    body
  finally:
    doAssert setrlimit(RLIMIT_FSIZE, was) == 0

proc dropsCounted(dir: string): int64 = captureBudgetUsage(dir).dropped

type StatFsBuf {.importc: "struct statfs", header: "<sys/vfs.h>", final,
                 pure.} = object
  f_type: clong
proc statfs(path: cstring; buf: var StatFsBuf): cint
  {.importc, header: "<sys/vfs.h>".}
const TmpfsMagic = 0x01021994

proc onTmpfs(path: string): bool =
  var buf: StatFsBuf
  doAssert statfs(cstring(path), buf) == 0, path
  int64(buf.f_type) == TmpfsMagic

proc mappedBudgetPage(): string =
  ## The file of this process's budget-page mapping, from /proc/self/maps.
  for line in lines("/proc/self/maps"):
    let at = line.find('/')
    if at >= 0 and ("capture-budget" in line or "repro-monitor-budget" in line):
      return line[at .. ^1]

var
  workerDir: string
  workerBuffered: int
  workerReady, workerMayExit: Atomic[bool]

proc bufferOneRecord() {.thread.} =
  {.cast(gcsafe).}:
    appendFragmentRecord(workerDir, bufferedRecord(7201))
    workerBuffered = sigSafeBatchLen()
    workerReady.store(true)
    while not workerMayExit.load(): sleep(1)
    closeFragmentSlot()

suite "the budget page":
  test "a producer's page is on tmpfs, wherever the fragment directory is":
    # Writing a mapped page of a copy-on-write file system can need new
    # space; on a full one the write fault is SIGBUS in the program. A tmpfs
    # page the host wrote in full needs none.
    let dir = createTempDir("io-mon-budget-fs-", "", repoRoot)
    try:
      if onTmpfs(dir):
        echo "    SKIP: the repository is on tmpfs, so this case cannot " &
          "tell the page's file system from the directory's"
        skip()
      else:
        closeFragmentSlot()
        closeCaptureBudget()
        createCaptureBudget(dir, 0)
        mapCaptureBudget(-1'i32, dir)
        let page = mappedBudgetPage()
        checkpoint("page=" & page)
        require page.len > 0         # the page was mapped
        check onTmpfs(page)
        closeCaptureBudget()
        removeFile(page)
    finally:
      closeCaptureBudget()
      removeFixtureTree(dir)

  test "a host's own mapping of a run's page goes when the run is released":
    # A host maps a run's page when it writes a record there itself (a
    # launcher's loss); one run after another must not leave a mapping each.
    let dir = createTempDir("io-mon-budget-release-", "")
    try:
      closeFragmentSlot()
      closeCaptureBudget()
      require createCaptureBudget(dir, 0)
      mapCaptureBudget(-1'i32, dir)
      require mappedBudgetPage().len > 0
      releaseCaptureBudget(dir & "-other")   # another run's: kept
      check mappedBudgetPage().len > 0
      releaseCaptureBudget(dir)
      check mappedBudgetPage().len == 0
    finally:
      closeCaptureBudget()
      removeCaptureBudget(dir)
      removeFixtureTree(dir)

suite "each report site of the fragment writer":
  test "the exit sweep reports another thread's batch it cannot write":
    withRunDir:
      workerDir = dir
      var worker: Thread[void]
      createThread(worker, bufferOneRecord)
      while not workerReady.load(): sleep(1)
      check workerBuffered > 0
      check dir.dropsCounted == 0
      withFileSizeLimit(0):
        flushAllRegisteredSlots()
      check dir.dropsCounted == 1
      workerMayExit.store(true)
      joinThread(worker)

  test "closing a fragment whose last batch cannot be written":
    withRunDir:
      appendFragmentRecord(dir, bufferedRecord(7204))
      check sigSafeBatchLen() > 0
      check dir.dropsCounted == 0
      withFileSizeLimit(0):
        closeFragmentSlot()          # discards the flush's error
      check dir.dropsCounted == 1

  test "a replaced descriptor that cannot be reopened loses the batch":
    withRunDir:
      appendFragmentRecord(dir, bufferedRecord(7202))
      check sigSafeBatchLen() > 0
      let fd = sigSafeSlotFd()
      let other = posix.open("/dev/null", O_WRONLY)
      check dup2(other, fd) == fd
      discard posix.close(other)
      removeFile(fragmentPath(dir, 7202, 7202))
      createDir(fragmentPath(dir, 7202, 7202))
      check dir.dropsCounted == 0
      closeFragmentSlot()            # raises nothing: only the site reports
      check dir.dropsCounted == 1
      discard posix.close(fd)

  test "the loss marker of a retired fragment that cannot be written":
    withRunDir:
      appendFragmentRecord(dir, bufferedRecord(7203))
      check sigSafeBatchLen() > 0
      let whole = int(getFileSize(fragmentPath(dir, 7203, 7203))) +
        sigSafeBatchLen()
      let cap = fragmentByteCapValue()
      setFragmentByteCap(1)
      try:
        # The batch fits exactly; the marker that follows it does not.
        withFileSizeLimit(whole):
          flushFragmentBatch()
      finally:
        setFragmentByteCap(cap)
      check int(getFileSize(fragmentPath(dir, 7203, 7203))) == whole
      check dir.dropsCounted == 1

removeFixtureTree(work)
