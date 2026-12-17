/* A 32-bit ARM (armv7l, glibc) probe of the trap-signal virtualisation's
 * time64 mask-taking waits, for
 * tests/linux/test_io_mon_linux_arm_time64_waits_strip_the_trap_signal.nim.
 *
 * It is linked with src/io_mon/hooks/linux_trap_signal.c, built for the same
 * target, and stands in for the shim runtime around it: it supplies the two
 * runtime entries that file imports (the raw system call and the RTLD_NEXT
 * resolver), installs a trap handler that hands every SIGILL to
 * ct_trapsig_deliver, and activates the virtualisation the way the runtime
 * does (ct_trapsig_activate, the real handler, ct_trapsig_installed). The
 * interposers that file defines are the executable's own definitions, so the
 * probe's calls reach them as a monitored program's calls reach the shim's.
 *
 *   probe wait <entry>
 *     The calling thread waits for up to 3 s with a temporary mask that
 *     blocks SIGILL; once it is inside the wait, another thread sends it a
 *     SIGILL with tgkill. Prints "r=<result> errno=<errno> eintr=<0|1>
 *     got-at-return=<n> got=<n>": the program's SIGILL handler (a virtual
 *     disposition) ran <n> times by the time the wait returned / by exit.
 *     When the shim strips SIGILL from the temporary mask, the delivery ends
 *     the wait at once with EINTR and is held until the wait restores the
 *     program's mask (r=-1 eintr=1 got-at-return=1). When the mask reaches
 *     the kernel unstripped, SIGILL stays blocked for real and the wait runs
 *     to its timeout (r=0).
 *
 *   probe forward <entry>
 *     The resolver hands linux_trap_signal.c a recorder in place of glibc's
 *     function, and the probe makes one call with a temporary mask that
 *     blocks SIGILL. Prints "forwarded=<n>": 1 when the mask the shim
 *     forwarded still had SIGILL, 0 when it was stripped, -1 when the shim
 *     never forwarded the call (the entry is not interposed, so the call
 *     went straight to glibc). For an entry whose system call the emulator
 *     does not implement (epoll_pwait2 under qemu 10.2), this is what can be
 *     observed.
 *
 * Entries: ppoll, epoll_pwait2 (the plain ones, interposed on every target:
 * the controls), __ppoll64, __ppoll64_chk, __pselect64,
 * __epoll_pwait2_time64 (glibc's time64 entries), raw-ppoll_time64 and
 * raw-pselect6_time64 (the raw system calls, handed to
 * ct_trapsig_filter_syscall as syscall(2) and a trapped site hand them).
 *
 * Compiled WITHOUT _TIME_BITS, so the plain entries keep their 32-bit time_t
 * ABI; the time64 entries are declared here with an explicit 64-bit
 * timespec, which is the ABI a _TIME_BITS=64 program calls them with. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* The kernel's 64-bit timespec (struct __timespec64 in glibc). */
struct ct_probe_ts64 {
  long long sec;
  long long nsec;
};

int __ppoll64(struct pollfd *, nfds_t, const struct ct_probe_ts64 *,
              const sigset_t *);
int __ppoll64_chk(struct pollfd *, nfds_t, const struct ct_probe_ts64 *,
                  const sigset_t *, size_t);
int __pselect64(int, fd_set *, fd_set *, fd_set *,
                const struct ct_probe_ts64 *, const sigset_t *);
int __epoll_pwait2_time64(int, struct epoll_event *, int,
                          const struct ct_probe_ts64 *, const sigset_t *);

/* linux_trap_signal.c's interface to the runtime (hidden visibility there;
 * one executable here). */
int ct_trapsig_deliver(int, siginfo_t *, void *);
void ct_trapsig_die(int);
void ct_trapsig_activate(void *);
void ct_trapsig_installed(void);
int ct_trapsig_handler_flags(void);
int ct_trapsig_filter_syscall(long, const long *, long *, void *);

/* ------------------------------------------------------------------ */
/* The runtime entries linux_trap_signal.c imports.                    */

long stackable_linux_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
                                  long a5, long a6) {
  long r = syscall(nr, a1, a2, a3, a4, a5, a6);
  return r == -1 ? -errno : r;
}

/* The runtime's copy through a pipe (ct_kernel_copy, linux_preload_runtime
 * .nim), which linux_trap_signal.c uses where process_vm_readv and
 * process_vm_writev are refused (as qemu-arm may refuse them). The runtime
 * is not linked here, so this is that copy without its descriptor checks:
 * the bytes still go through the kernel, so a bad pointer is EFAULT. */
long ct_kernel_copy_unreported(void *to, const void *from, unsigned long n) {
  int fds[2];
  long result = 1; /* no copy could be made */
  if (n == 0) return 0;
  if (stackable_linux_raw_syscall6(SYS_pipe2, (long)fds, O_CLOEXEC, 0, 0, 0,
                                   0) != 0)
    return result;
  long w = stackable_linux_raw_syscall6(SYS_write, fds[1], (long)from,
                                        (long)n, 0, 0, 0);
  long r = w == (long)n ? stackable_linux_raw_syscall6(
                              SYS_read, fds[0], (long)to, (long)n, 0, 0, 0)
                        : w;
  if (w == -EFAULT || r == -EFAULT || (w >= 0 && w != (long)n) ||
      (r >= 0 && r != (long)n))
    result = -EFAULT;
  else if (r == (long)n)
    result = 0;
  stackable_linux_raw_syscall6(SYS_close, fds[0], 0, 0, 0, 0, 0);
  stackable_linux_raw_syscall6(SYS_close, fds[1], 0, 0, 0, 0, 0);
  return result;
}
/* The runtime's note of a changed SIGCHLD action: nothing to note here. */
void ct_note_sigchld_changed(int state) { (void)state; }

long ct_kernel_copy(void *to, const void *from, unsigned long n) {
  return ct_kernel_copy_unreported(to, from, n);
}

static int recording;
static volatile int forwarded = -1;

/* SIGILL's bit in the kernel's sigset, read without glibc's set functions,
 * which linux_trap_signal.c interposes. */
static int mask_has_sigill(const sigset_t *mask) {
  return (((const unsigned char *)mask)[(SIGILL - 1) / 8] >>
          ((SIGILL - 1) % 8)) & 1;
}

static int rec_ppoll(struct pollfd *f, nfds_t n, const void *t,
                      const sigset_t *m) {
  (void)f; (void)n; (void)t;
  forwarded = mask_has_sigill(m);
  return 0;
}
static int rec_ppoll_chk(struct pollfd *f, nfds_t n, const void *t,
                          const sigset_t *m, size_t l) {
  (void)l;
  return rec_ppoll(f, n, t, m);
}
static int rec_pselect(int n, fd_set *r, fd_set *w, fd_set *e, const void *t,
                        const sigset_t *m) {
  (void)n; (void)r; (void)w; (void)e; (void)t;
  forwarded = mask_has_sigill(m);
  return 0;
}
static int rec_epoll_pwait2(int ep, struct epoll_event *ev, int max,
                            const void *t, const sigset_t *m) {
  (void)ep; (void)ev; (void)max; (void)t;
  forwarded = mask_has_sigill(m);
  return 0;
}

void *stackable_linux_preload_resolve_next(const char *name) {
  if (recording) {
    if (strcmp(name, "ppoll") == 0 || strcmp(name, "__ppoll64") == 0)
      return (void *)rec_ppoll;
    if (strcmp(name, "__ppoll64_chk") == 0) return (void *)rec_ppoll_chk;
    if (strcmp(name, "__pselect64") == 0) return (void *)rec_pselect;
    if (strcmp(name, "epoll_pwait2") == 0 ||
        strcmp(name, "__epoll_pwait2_time64") == 0)
      return (void *)rec_epoll_pwait2;
  }
  return dlsym(RTLD_NEXT, name);
}

/* ------------------------------------------------------------------ */

static void shim_handler(int sig, siginfo_t *info, void *uc) {
  if (ct_trapsig_deliver(sig, info, uc) == 1 /* CT_TRAPSIG_DIE */)
    ct_trapsig_die(sig);
}

static volatile int got, waiting;
static pid_t waiter;

static void on_sigill(int sig) {
  (void)sig;
  got++;
}

static void *sender(void *arg) {
  (void)arg;
  while (!__atomic_load_n(&waiting, __ATOMIC_ACQUIRE)) usleep(1000);
  /* Long enough for the waiter to be inside the wait, short against its
   * 3 s timeout. */
  usleep(300000);
  syscall(SYS_tgkill, getpid(), waiter, SIGILL);
  return NULL;
}

/* One call of `entry` with `temp` as its temporary mask; -2 for an unknown
 * entry. */
static int call_entry(const char *entry, const sigset_t *temp) {
  struct ct_probe_ts64 t64 = {3, 0};
  struct timespec t = {3, 0};
  if (strcmp(entry, "ppoll") == 0) return ppoll(NULL, 0, &t, temp);
  if (strcmp(entry, "__ppoll64") == 0) return __ppoll64(NULL, 0, &t64, temp);
  if (strcmp(entry, "__ppoll64_chk") == 0)
    return __ppoll64_chk(NULL, 0, &t64, temp, 0);
  if (strcmp(entry, "__pselect64") == 0)
    return __pselect64(0, NULL, NULL, NULL, &t64, temp);
  if (strcmp(entry, "epoll_pwait2") == 0 ||
      strcmp(entry, "__epoll_pwait2_time64") == 0) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -3;
    struct epoll_event ev;
    int r = strcmp(entry, "epoll_pwait2") == 0
                ? epoll_pwait2(ep, &ev, 1, &t, temp)
                : __epoll_pwait2_time64(ep, &ev, 1, &t64, temp);
    int e = errno;
    close(ep);
    errno = e;
    return r;
  }
  long nr;
  long args[6] = {0, 0, 0, 0, 0, 0};
  long pair[2] = {(long)temp, 8};
  if (strcmp(entry, "raw-ppoll_time64") == 0) {
    nr = SYS_ppoll_time64;
    args[2] = (long)&t64;
    args[3] = (long)temp;
    args[4] = 8;
  } else if (strcmp(entry, "raw-pselect6_time64") == 0) {
    nr = SYS_pselect6_time64;
    args[4] = (long)&t64;
    args[5] = (long)pair;
  } else {
    return -2;
  }
  /* As the shim's syscall(2) and trap handler do: the virtualisation takes
   * the call, or it is issued unchanged. */
  long result;
  if (!ct_trapsig_filter_syscall(nr, args, &result, NULL))
    result = stackable_linux_raw_syscall6(nr, args[0], args[1], args[2],
                                          args[3], args[4], args[5]);
  if (result < 0) {
    errno = (int)-result;
    return -1;
  }
  return (int)result;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: %s wait|forward <entry>\n", argv[0]);
    return 2;
  }
  recording = strcmp(argv[1], "forward") == 0;
  if (!recording && strcmp(argv[1], "wait") != 0) return 2;

  /* Activate as the runtime does: the real SIGILL handler is the shim's,
   * installed through glibc's own sigaction (this executable's sigaction
   * is the shim's virtual one). */
  int (*real_sigaction)(int, const struct sigaction *, struct sigaction *) =
      (int (*)(int, const struct sigaction *, struct sigaction *))dlsym(
          RTLD_NEXT, "sigaction");
  if (real_sigaction == NULL) return 3;
  ct_trapsig_activate((void *)shim_handler);
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = shim_handler;
  sa.sa_flags = SA_SIGINFO | ct_trapsig_handler_flags();
  if (real_sigaction(SIGILL, &sa, NULL) != 0) return 3;
  ct_trapsig_installed();

  /* The program's own SIGILL handler: the virtual disposition. */
  struct sigaction mine;
  memset(&mine, 0, sizeof(mine));
  mine.sa_handler = on_sigill;
  if (sigaction(SIGILL, &mine, NULL) != 0) return 4;

  sigset_t temp;
  sigemptyset(&temp);
  sigaddset(&temp, SIGILL);

  if (recording) {
    int r = call_entry(argv[2], &temp);
    if (r == -2) return 2;
    printf("forwarded=%d\n", forwarded);
    return 0;
  }

  waiter = (pid_t)syscall(SYS_gettid);
  pthread_t th;
  if (pthread_create(&th, NULL, sender, NULL) != 0) return 5;
  __atomic_store_n(&waiting, 1, __ATOMIC_RELEASE);
  errno = 0;
  int r = call_entry(argv[2], &temp);
  int e = errno;
  int got_at_return = got;
  pthread_join(th, NULL);
  if (r == -2) return 2;
  printf("r=%d errno=%d eintr=%d got-at-return=%d got=%d\n", r,
          r == -1 ? e : 0, r == -1 && e == EINTR, got_at_return, got);
  return 0;
}
