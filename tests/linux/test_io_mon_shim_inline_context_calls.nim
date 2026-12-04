## A trapped call whose effect lives in the interrupted context runs as it
## does unmonitored: a signal it raises, or one that interrupts it, is
## delivered in the program's own context.
##
## WHY. The x86_64 inline backend patches a program's own `syscall`
## instructions to trap. Its SIGTRAP handler used to replay every trapped
## call inside itself, so a signal the call raised (an inline
## `rt_sigqueueinfo` to itself), or one that arrived while it waited (a
## blocking `read`, `nanosleep`, `rt_sigsuspend`), was delivered nested in
## the shim's handler: the program's handler got the shim handler's
## registers and FPU state in its ucontext, and a change it made to that
## context went into the shim's frame. An inline `rt_sigreturn` (a program's
## own restorer) cannot be replayed in a handler at all: it read the
## handler's stack. The codetracer native recorder's signal-FP probe failed
## both ways (`fired=1 prepared=0`, then killed by SIGTRAP).
##
## These calls now run from a resume stub of the site
## (linux_preload_runtime.nim, "A TRAPPED CALL WHOSE EFFECT LIVES IN THE
## INTERRUPTED CONTEXT RUNS OUTSIDE THE HANDLER"; io-mon
## docs/contributors/architecture.md §3, "A trapped call runs as it would
## unmonitored").
##
## WHAT THIS TEST GRADES. A C host built outside the store (its `syscall`
## instructions are patched) makes each listed call from an inline `syscall`
## with XMM0 seeded, r12 holding a marker and r13 zero. Its handler records
## whether the frame it is given holds that XMM0 and r12, and writes a
## marker into the frame's r13, which the program must find in r13 after the
## call. Each mode prints one line; the host runs unmonitored (the control)
## and under `io-mon run`, and the two outputs and exit statuses must be
## equal. The depfile must name the trapped call, so the site was patched.
## Modes:
##   sigprocmask          SIG_BLOCK SIGUSR1: the returned old set and the
##                        thread's SigBlk (/proc/thread-self/status) after;
##   sigprocmask-trap     SIG_BLOCK {SIGUSR1, SIGTRAP} then a raw query: the
##                        trap signal's bit is virtual, later sites work, and
##                        rsi holds the program's set pointer after the call
##                        (the kernel was lent a copy without the bit);
##   unblock-pending      SIG_UNBLOCK of a pending SIGUSR1 runs its handler;
##   unblock-trap         SIG_UNBLOCK of a SIGTRAP the program blocked and
##                        raised (held by the shim's virtual view) runs its
##                        handler after the call, in the program's context;
##   kill, tkill, tgkill, sigqueueinfo, tgsigqueueinfo
##                        a SIGUSR1 the caller sends to itself;
##   sigreturn            a handler with its own restorer (an inline
##                        `rt_sigreturn`), which also adds SIGUSR2 to the
##                        frame's mask: the program resumes with it blocked;
##   sigsuspend, ppoll    a pending SIGUSR1 the temporary mask allows:
##                        EINTR, the handler, and the old mask restored;
##   full-sigsuspend, full-ppoll, full-pselect6, full-epoll_pwait
##                        the same with a temporary mask of everything but
##                        SIGUSR1 (the trap signal included), and a handler
##                        that reaches a patched site: the kernel runs that
##                        handler with the temporary mask in force;
##   sigtimedwait         waiting for SIGUSR2, interrupted by SIGALRM;
##   read, nanosleep, futex, and block-<call> for readv, writev, sendto,
##   sendmsg, recvfrom, recvmsg, poll, select, epoll_wait, pause,
##   clock_nanosleep, wait4, accept, flock, fcntl (F_OFD_SETLKW), openat (a
##   FIFO), msgrcv, semop, mq_timedreceive, splice and futex_waitv
##                        a blocking call interrupted by SIGALRM (EINTR);
##   read-restart         the same read restarted (SA_RESTART) and fed by a
##                        second thread.
## The codetracer native recorder's own probe is graded by the CI gate that
## builds that recorder; this file recreates its pattern (an inline
## rt_sigqueueinfo with XMM0 seeded, a handler with an inline restorer).
##
## Measured against the code before the fix (io-mon 7d3b979): every mode
## but sigprocmask, sigprocmask-trap and unblock-pending is red (the handler
## sees XMM0 zeroed and its r13 change is lost; sigreturn dies with
## SIGSEGV). Those three were already right, because the in-handler form
## wrote the mask into the interrupted context; they guard the stub form.
## Falsifying mutation: routing nothing through the context stubs
## (ct_inline_ctx_route answering -1, and rt_sigreturn replayed in the
## handler) turns the same modes red except unblock-trap, whose held
## delivery the handler now defers to its return on either route.
## The full-* modes: with the temporary mask handed to the kernel as the
## program wrote it (the trap signal in it), each died by SIGTRAP (exit 133)
## at the handler's patched site; at 7d3b979 they fail like the other modes.

## x86_64 only: the resume stubs are the x86_64 trap substrate's.
##
## Mocks: none. Real shim, real host program, real compiler, real kernel.

import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import unmonitored_env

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
#include <linux/futex.h>
#include <mqueue.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define MAGIC12 0x1212121234343434L
#define MAGIC13 0x1313131356565656L
static const uint64_t seed[2] = {0xa5a5a5a5a5a5a5a5ULL, 0x5a5a5a5a5a5a5a5aULL};

/* A raw call with no register games, for the setup. Its `syscall` is a
 * patched site too. */
long raw6(long, long, long, long, long, long, long);
__asm__(".text\n.globl raw6\n.type raw6,@function\nraw6:\n"
        " movq %rdi,%rax\n movq %rsi,%rdi\n movq %rdx,%rsi\n movq %rcx,%rdx\n"
        " movq %r8,%r10\n movq %r9,%r8\n movq 8(%rsp),%r9\n syscall\n ret\n"
        ".size raw6,.-raw6\n");

/* A signal restorer of the program's own: an inline rt_sigreturn. */
void own_restorer(void);
__asm__(".text\n.type own_restorer,@function\nown_restorer:\n"
        " movq $15,%rax\n syscall\n.size own_restorer,.-own_restorer\n");

/* The graded call: XMM0 seeded, r12 = MAGIC12 and r13 = 0 across the
 * `syscall`; afterwards r13 and XMM0 as the program finds them. */
struct out { long rv; long r13; int xmm_after; int rsi_kept; };
extern const unsigned char ctx_site[];
__attribute__((noinline)) static void ctx_call(struct out *o, long nr, long a, long b, long c, long d,
                     long e, long f) {
  register long r10 __asm__("r10") = d;
  register long r8 __asm__("r8") = e;
  register long r9 __asm__("r9") = f;
  register long r12 __asm__("r12") = MAGIC12;
  register long r13 __asm__("r13") = 0;
  long rsi = b;
  uint64_t got[2];
  long rv;
  __asm__ volatile("movdqu %[seed],%%xmm0\n"
                   ".globl ctx_site\nctx_site: syscall\n"
                   "movdqu %%xmm0,%[got]"
      : [got] "=m"(got), "=a"(rv), "+r"(r13), "+S"(rsi)
      : [seed] "m"(seed), "a"(nr), "D"(a), "d"(c), "r"(r10),
        "r"(r8), "r"(r9), "r"(r12)
      : "rcx", "r11", "xmm0", "memory");
  o->rv = rv;
  o->r13 = r13;
  o->xmm_after = got[0] == seed[0] && got[1] == seed[1];
  /* `syscall` preserves rsi; a stub that lends the kernel a copy of the
   * set must hand the program its own pointer back. */
  o->rsi_kept = rsi == b;
}

/* What the handler saw in the frame it was given. */
static volatile int h_calls, h_xmm, h_r12, h_add_usr2, h_inline;
static volatile long h_inline_rv = -1;
static void on_signal(int sig, siginfo_t *info, void *context) {
  (void)sig; (void)info;
  ucontext_t *uc = context;
  h_calls++;
  const uint32_t *x = uc->uc_mcontext.fpregs->_xmm[0].element;
  uint64_t lo = x[0] | (uint64_t)x[1] << 32, hi = x[2] | (uint64_t)x[3] << 32;
  h_xmm = lo == seed[0] && hi == seed[1];
  h_r12 = uc->uc_mcontext.gregs[REG_R12] == MAGIC12;
  uc->uc_mcontext.gregs[REG_R13] = MAGIC13;
  if (h_add_usr2) sigaddset(&uc->uc_sigmask, SIGUSR2);
  /* A patched site reached from the handler: fatal if the trap signal is
   * really blocked while the handler runs. */
  if (h_inline) h_inline_rv = raw6(SYS_getppid, 0, 0, 0, 0, 0, 0);
}

static void handle(int sig, int flags) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_signal;
  sa.sa_flags = SA_SIGINFO | flags;
  sigaction(sig, &sa, NULL);
}

static void report(const char *mode, const struct out *o, const char *extra) {
  printf("%s: rv=%ld handler=%d xmm=%d r12=%d r13=%d xmm-after=%d%s\n", mode,
         o->rv, h_calls, h_xmm, h_r12, o->r13 == MAGIC13, o->xmm_after,
         extra);
}

static unsigned long long sigblk(void) {
  FILE *f = fopen("/proc/thread-self/status", "r");
  char line[256];
  unsigned long long v = ~0ULL;
  while (f != NULL && fgets(line, sizeof line, f) != NULL)
    if (strncmp(line, "SigBlk:", 7) == 0) v = strtoull(line + 7, NULL, 16);
  if (f != NULL) fclose(f);
  return v;
}

static unsigned long long bit(int sig) { return 1ULL << (sig - 1); }

static void alarm_in(long usec) {
  struct itimerval it = {{0, 0}, {usec / 1000000, usec % 1000000}};
  setitimer(ITIMER_REAL, &it, NULL);
}

static int pipe_fds[2];
static void *feed_later(void *unused) {
  (void)unused;
  sigset_t all;
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, NULL);
  usleep(400000);
  write(pipe_fds[1], "x", 1);
  return NULL;
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *m = argv[1];
  setvbuf(stdout, NULL, _IONBF, 0);
  struct out o;
  memset(&o, 0, sizeof o);
  char extra[160] = "";
  long pid = getpid(), tid = syscall(SYS_gettid);
  handle(SIGUSR1, 0);
  if (strcmp(m, "sigprocmask") == 0) {
    unsigned long long set = bit(SIGUSR1), old = 0xdeadbeef;
    ctx_call(&o, SYS_rt_sigprocmask, SIG_BLOCK, (long)&set, (long)&old, 8, 0,
             0);
    snprintf(extra, sizeof extra, " old=%llx sigblk=%llx", old, sigblk());
  } else if (strcmp(m, "sigprocmask-trap") == 0) {
    unsigned long long set = bit(SIGUSR1) | bit(SIGTRAP), old = 1, now = 1;
    ctx_call(&o, SYS_rt_sigprocmask, SIG_BLOCK, (long)&set, (long)&old, 8, 0,
             0);
    long q = raw6(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)&now, 8, 0, 0);
    unsigned long long un = bit(SIGTRAP);
    long u = raw6(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&un, 0, 8, 0, 0);
    sigset_t libc;
    sigprocmask(SIG_BLOCK, NULL, &libc);
    snprintf(extra, sizeof extra, " old=%llx query=%ld now=%llx unblock=%ld "
             "trap-after=%d rsi-kept=%d", old, q, now, u,
             sigismember(&libc, SIGTRAP), o.rsi_kept);
  } else if (strcmp(m, "unblock-pending") == 0) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGUSR1);
    int before = h_calls;
    unsigned long long set = bit(SIGUSR1);
    ctx_call(&o, SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&set, 0, 8, 0, 0);
    snprintf(extra, sizeof extra, " before=%d sigblk=%llx", before, sigblk());
  } else if (strcmp(m, "unblock-trap") == 0) {
    /* SIGTRAP is the shim's: blocked and raised here it is held virtually,
     * and the inline unblock must deliver it as the kernel would, after the
     * call, in the program's context. */
    handle(SIGTRAP, 0);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGTRAP);
    sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGTRAP);
    int before = h_calls;
    unsigned long long set = bit(SIGTRAP);
    ctx_call(&o, SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&set, 0, 8, 0, 0);
    sigprocmask(SIG_BLOCK, NULL, &s);
    snprintf(extra, sizeof extra, " before=%d trap-blocked=%d", before,
             sigismember(&s, SIGTRAP));
  } else if (strcmp(m, "kill") == 0) {
    ctx_call(&o, SYS_kill, pid, SIGUSR1, 0, 0, 0, 0);
  } else if (strcmp(m, "tkill") == 0) {
    ctx_call(&o, SYS_tkill, tid, SIGUSR1, 0, 0, 0, 0);
  } else if (strcmp(m, "tgkill") == 0) {
    ctx_call(&o, SYS_tgkill, pid, tid, SIGUSR1, 0, 0, 0);
  } else if (strcmp(m, "sigqueueinfo") == 0 ||
             strcmp(m, "tgsigqueueinfo") == 0) {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = SIGUSR1;
    si.si_code = SI_QUEUE;
    si.si_pid = pid;
    si.si_uid = getuid();
    if (m[0] == 's')
      ctx_call(&o, SYS_rt_sigqueueinfo, pid, SIGUSR1, (long)&si, 0, 0, 0);
    else
      ctx_call(&o, SYS_rt_tgsigqueueinfo, pid, tid, SIGUSR1, (long)&si, 0, 0);
  } else if (strcmp(m, "sigreturn") == 0) {
    /* The kernel's sigaction with our own restorer, which libc's sigaction
     * would replace with its own. */
    struct { void *handler; unsigned long flags; void *restorer;
             unsigned long long mask; } k = {
      (void *)on_signal, SA_SIGINFO | 0x04000000 /* SA_RESTORER */,
      (void *)own_restorer, 0};
    long r = raw6(SYS_rt_sigaction, SIGUSR1, (long)&k, 0, 8, 0, 0);
    h_add_usr2 = 1;
    ctx_call(&o, SYS_tgkill, pid, tid, SIGUSR1, 0, 0, 0);
    snprintf(extra, sizeof extra, " sigaction=%ld usr2-blocked=%d", r,
             (sigblk() & bit(SIGUSR2)) != 0);
  } else if (strcmp(m, "sigsuspend") == 0 || strcmp(m, "ppoll") == 0) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGUSR1);
    unsigned long long none = 0;
    struct timespec ts = {5, 0};
    if (m[0] == 's')
      ctx_call(&o, SYS_rt_sigsuspend, (long)&none, 8, 0, 0, 0, 0);
    else
      ctx_call(&o, SYS_ppoll, 0, 0, (long)&ts, (long)&none, 8, 0);
    snprintf(extra, sizeof extra, " sigblk=%llx", sigblk());
  } else if (strncmp(m, "full-", 5) == 0) {
    /* The temporary mask blocks everything but SIGUSR1, the trap signal
     * included (sigfillset; sigdelset), and the handler reaches a patched
     * site. The kernel runs a handler that interrupts these waits with the
     * temporary mask still in force (ORed with sa_mask), so a temporary
     * mask given to the kernel with the trap signal in it kills the
     * program at that site. */
    const char *w = m + 5;
    h_inline = 1;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGUSR1);
    unsigned long long most = ~bit(SIGUSR1);
    struct timespec ts = {5, 0};
    struct epoll_event ev;
    if (strcmp(w, "sigsuspend") == 0) {
      ctx_call(&o, SYS_rt_sigsuspend, (long)&most, 8, 0, 0, 0, 0);
    } else if (strcmp(w, "ppoll") == 0) {
      ctx_call(&o, SYS_ppoll, 0, 0, (long)&ts, (long)&most, 8, 0);
    } else if (strcmp(w, "pselect6") == 0) {
      long pair[2] = {(long)&most, 8};
      ctx_call(&o, SYS_pselect6, 0, 0, 0, 0, (long)&ts, (long)pair);
    } else if (strcmp(w, "epoll_pwait") == 0) {
      int ep = epoll_create1(0);
      ctx_call(&o, SYS_epoll_pwait, ep, (long)&ev, 1, 5000, (long)&most, 8);
    } else {
      return 2;
    }
    snprintf(extra, sizeof extra, " sigblk=%llx inline=%d", sigblk(),
             h_inline_rv == getppid());
  } else if (strcmp(m, "sigtimedwait") == 0) {
    handle(SIGALRM, 0);
    unsigned long long set = bit(SIGUSR2);
    struct timespec ts = {5, 0};
    alarm_in(100000);
    ctx_call(&o, SYS_rt_sigtimedwait, (long)&set, 0, (long)&ts, 8, 0, 0);
  } else if (strcmp(m, "read") == 0 || strcmp(m, "read-restart") == 0) {
    int restart = strcmp(m, "read-restart") == 0;
    handle(SIGALRM, restart ? SA_RESTART : 0);
    if (pipe(pipe_fds) != 0) return 2;
    pthread_t t;
    if (restart && pthread_create(&t, NULL, feed_later, NULL) != 0) return 2;
    char c = 0;
    alarm_in(100000);
    ctx_call(&o, SYS_read, pipe_fds[0], (long)&c, 1, 0, 0, 0);
    if (restart) pthread_join(t, NULL);
    snprintf(extra, sizeof extra, " byte=%d", c);
  } else if (strcmp(m, "nanosleep") == 0) {
    handle(SIGALRM, 0);
    struct timespec ts = {5, 0}, rem = {0, 0};
    alarm_in(100000);
    ctx_call(&o, SYS_nanosleep, (long)&ts, (long)&rem, 0, 0, 0, 0);
    snprintf(extra, sizeof extra, " rem-set=%d", rem.tv_sec > 0);
  } else if (strcmp(m, "futex") == 0) {
    handle(SIGALRM, 0);
    static int word = 0;
    struct timespec ts = {5, 0};
    alarm_in(100000);
    ctx_call(&o, SYS_futex, (long)&word, FUTEX_WAIT_PRIVATE, 0, (long)&ts, 0,
             0);
  } else if (strncmp(m, "block-", 6) == 0) {
    /* More of the blocking list, each made to wait and interrupted by
     * SIGALRM (no SA_RESTART): EINTR, with the handler given the program's
     * frame. The setup happens before the alarm is armed. */
    const char *w = m + 6;
    handle(SIGALRM, 0);
    int p[2], q[2], sv[2];
    if (pipe(p) != 0 || pipe(q) != 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
      return 2;
    static char buf[16384];
    struct iovec iov = {buf, 64};
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    struct timespec ts = {5, 0}, rem = {0, 0};
    char path[256];
    snprintf(path, sizeof path, "%s/ctx-%ld", getenv("CTX_WORK"), pid);
    long a[6] = {0, 0, 0, 0, 0, 0};
    long nr = -1;
    pid_t child = -1;
    int cleanup_id = -1, cleanup_sem = -1;
    mqd_t mq = (mqd_t)-1;
    char mq_name[64];
    snprintf(mq_name, sizeof mq_name, "/io-mon-ctx-%ld", pid);
    if (strcmp(w, "readv") == 0) {
      nr = SYS_readv; a[0] = p[0]; a[1] = (long)&iov; a[2] = 1;
    } else if (strcmp(w, "writev") == 0 || strcmp(w, "sendto") == 0 ||
               strcmp(w, "sendmsg") == 0) {
      /* A full pipe or socket. */
      int fd = w[0] == 'w' ? p[1] : sv[1];
      fcntl(fd, F_SETFL, O_NONBLOCK);
      while (write(fd, buf, sizeof buf) > 0) {}
      while (write(fd, buf, 1) > 0) {}
      fcntl(fd, F_SETFL, 0);
      if (w[0] == 'w') {
        nr = SYS_writev; a[0] = fd; a[1] = (long)&iov; a[2] = 1;
      } else if (w[4] == 't') {
        nr = SYS_sendto; a[0] = fd; a[1] = (long)buf; a[2] = 64;
      } else {
        nr = SYS_sendmsg; a[0] = fd; a[1] = (long)&mh;
      }
    } else if (strcmp(w, "recvfrom") == 0) {
      nr = SYS_recvfrom; a[0] = sv[0]; a[1] = (long)buf; a[2] = 64;
    } else if (strcmp(w, "recvmsg") == 0) {
      nr = SYS_recvmsg; a[0] = sv[0]; a[1] = (long)&mh;
    } else if (strcmp(w, "poll") == 0) {
      static struct pollfd pf;
      pf.fd = p[0];
      pf.events = POLLIN;
      nr = SYS_poll; a[0] = (long)&pf; a[1] = 1; a[2] = 5000;
    } else if (strcmp(w, "select") == 0) {
      static fd_set r;
      static struct timeval tv = {5, 0};
      FD_ZERO(&r);
      FD_SET(p[0], &r);
      nr = SYS_select; a[0] = p[0] + 1; a[1] = (long)&r; a[4] = (long)&tv;
    } else if (strcmp(w, "epoll_wait") == 0) {
      static struct epoll_event ev;
      int ep = epoll_create1(0);
      ev.events = EPOLLIN;
      ev.data.fd = p[0];
      epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
      nr = SYS_epoll_wait; a[0] = ep; a[1] = (long)&ev; a[2] = 1; a[3] = 5000;
    } else if (strcmp(w, "pause") == 0) {
      nr = SYS_pause;
    } else if (strcmp(w, "clock_nanosleep") == 0) {
      nr = SYS_clock_nanosleep; a[0] = CLOCK_MONOTONIC; a[2] = (long)&ts;
      a[3] = (long)&rem;
    } else if (strcmp(w, "wait4") == 0) {
      child = fork();
      if (child == 0) { sleep(5); _exit(0); }
      static int status;
      nr = SYS_wait4; a[0] = child; a[1] = (long)&status;
    } else if (strcmp(w, "accept") == 0) {
      int l = socket(AF_UNIX, SOCK_STREAM, 0);
      struct sockaddr_un un;
      memset(&un, 0, sizeof un);
      un.sun_family = AF_UNIX;
      snprintf(un.sun_path + 1, sizeof un.sun_path - 1, "io-mon-ctx-%ld", pid);
      if (bind(l, (struct sockaddr *)&un, sizeof un) != 0 || listen(l, 1) != 0)
        return 2;
      nr = SYS_accept; a[0] = l;
    } else if (strcmp(w, "flock") == 0 || strcmp(w, "fcntl") == 0) {
      /* Two open file descriptions of one file: the second waits for the
       * first's lock (an OFD lock conflicts within one process too). */
      int fd1 = open(path, O_RDWR | O_CREAT, 0600), fd2 = open(path, O_RDWR);
      static struct flock fl;
      memset(&fl, 0, sizeof fl);
      fl.l_type = F_WRLCK;
      fl.l_whence = SEEK_SET;
      if (w[1] == 'l') {
        if (flock(fd1, LOCK_EX) != 0) return 2;
        nr = SYS_flock; a[0] = fd2; a[1] = LOCK_EX;
      } else {
        if (fcntl(fd1, F_OFD_SETLK, &fl) != 0) return 2;
        nr = SYS_fcntl; a[0] = fd2; a[1] = F_OFD_SETLKW; a[2] = (long)&fl;
      }
    } else if (strcmp(w, "openat") == 0) {
      /* Opening a FIFO for reading waits for a writer. */
      if (mkfifo(path, 0600) != 0) return 2;
      nr = SYS_openat; a[0] = AT_FDCWD; a[1] = (long)path; a[2] = O_RDONLY;
    } else if (strcmp(w, "msgrcv") == 0) {
      cleanup_id = msgget(IPC_PRIVATE, 0600);
      nr = SYS_msgrcv; a[0] = cleanup_id; a[1] = (long)buf; a[2] = 64;
    } else if (strcmp(w, "semop") == 0) {
      static struct sembuf down = {0, -1, 0};
      cleanup_sem = semget(IPC_PRIVATE, 1, 0600);
      nr = SYS_semop; a[0] = cleanup_sem; a[1] = (long)&down; a[2] = 1;
    } else if (strcmp(w, "mq_timedreceive") == 0) {
      struct mq_attr at;
      memset(&at, 0, sizeof at);
      at.mq_maxmsg = 1;
      at.mq_msgsize = 64;
      mq = mq_open(mq_name, O_RDONLY | O_CREAT, 0600, &at);
      if (mq == (mqd_t)-1) return 2;
      static struct timespec until;
      clock_gettime(CLOCK_REALTIME, &until);
      until.tv_sec += 5;
      nr = SYS_mq_timedreceive; a[0] = mq; a[1] = (long)buf; a[2] = 64;
      a[4] = (long)&until;
    } else if (strcmp(w, "splice") == 0) {
      nr = SYS_splice; a[0] = p[0]; a[2] = q[1]; a[4] = 64;
    } else if (strcmp(w, "futex_waitv") == 0) {
      static uint32_t word = 0;
      static struct { uint64_t val, uaddr; uint32_t flags, reserved; } fw;
      fw.val = 0;
      fw.uaddr = (uint64_t)(uintptr_t)&word;
      fw.flags = 2 /* FUTEX2_SIZE_U32 */ | 128 /* FUTEX2_PRIVATE */;
      nr = SYS_futex_waitv; a[0] = (long)&fw; a[1] = 1;
    } else {
      return 2;
    }
    alarm_in(100000);
    ctx_call(&o, nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (child > 0) { kill(child, SIGKILL); waitpid(child, NULL, 0); }
    if (cleanup_id >= 0) msgctl(cleanup_id, IPC_RMID, NULL);
    if (cleanup_sem >= 0) semctl(cleanup_sem, 0, IPC_RMID);
    if (mq != (mqd_t)-1) { mq_close(mq); mq_unlink(mq_name); }
    unlink(path);
  } else {
    return 2;
  }
  report(m, &o, extra);
  /* Where the test asks: the first byte of the graded site, `cc` once the
   * shim has patched it (`0f` of `0f 05` otherwise). */
  const char *site_file = getenv("CTX_SITE_FILE");
  if (site_file != NULL) {
    FILE *f = fopen(site_file, "w");
    if (f != NULL) { fprintf(f, "%02x", ctx_site[0]); fclose(f); }
  }
  return 3;
}
"""

suite "a trapped call whose effect lives in the interrupted context":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-context-calls-" & $getCurrentProcessId())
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
    let host = work / "context-host"
    writeFile(host & ".c", hostSource)
    let cc = run(getEnv("CC", "cc"), @[host & ".c", "-O1", "-pthread",
                                       "-o", host])
    checkpoint(cc.output)
    doAssert cc.code == 0, "host build failed"
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    let siteFile = work / "site-byte"
    monitoredEnv["CTX_SITE_FILE"] = siteFile
    bareEnv["CTX_WORK"] = work
    monitoredEnv["CTX_WORK"] = work

    template hostCase(mode, expected: string) =
      ## A template, so that its checks fail the test that expands it.
      let control = run(host, @[mode], bareEnv, work)
      checkpoint("unmonitored " & mode & ": exit " & $control.code & ": " &
                 control.output)
      check control.code == 3
      check control.output.strip == expected
      let depfile = work / (mode & ".iomon")
      removeFile(siteFile)
      let r = run(snoopBin, @["run", "--depfile", depfile, "--", host, mode],
                  monitoredEnv, work)
      checkpoint("monitored " & mode & ": exit " & $r.code & ": " & r.output)
      check r.code == control.code
      check r.output == control.output
      # The graded `syscall` really was patched, so the call trapped.
      check fileExists(siteFile) and readFile(siteFile) == "cc"
      # A capture, not a crash of the monitor.
      check readMonitorDepFile(depfile).records.len > 0

    const seen = " handler=1 xmm=1 r12=1 r13=1 xmm-after=1"

    test "rt_sigprocmask: the old set and the thread's mask":
      hostCase("sigprocmask",
               "sigprocmask: rv=0 handler=0 xmm=0 r12=0 r13=0 xmm-after=1" &
                 " old=0 sigblk=200")

    test "rt_sigprocmask blocking the trap signal: a virtual bit":
      hostCase("sigprocmask-trap",
               "sigprocmask-trap: rv=0 handler=0 xmm=0 r12=0 r13=0" &
                 " xmm-after=1 old=0 query=0 now=210 unblock=0 trap-after=0" &
                 " rsi-kept=1")

    test "rt_sigprocmask unblocking a pending signal runs it in context":
      hostCase("unblock-pending",
               "unblock-pending: rv=0" & seen & " before=0 sigblk=0")

    test "rt_sigprocmask unblocking a held SIGTRAP runs it in context":
      hostCase("unblock-trap",
               "unblock-trap: rv=0" & seen & " before=0 trap-blocked=0")

    test "kill to itself":
      hostCase("kill", "kill: rv=0" & seen)

    test "tkill to itself":
      hostCase("tkill", "tkill: rv=0" & seen)

    test "tgkill to itself":
      hostCase("tgkill", "tgkill: rv=0" & seen)

    test "rt_sigqueueinfo to itself":
      hostCase("sigqueueinfo", "sigqueueinfo: rv=0" & seen)

    test "rt_tgsigqueueinfo to itself":
      hostCase("tgsigqueueinfo", "tgsigqueueinfo: rv=0" & seen)

    test "an inline rt_sigreturn restores the program's frame":
      hostCase("sigreturn",
               "sigreturn: rv=0" & seen & " sigaction=0 usr2-blocked=1")

    test "rt_sigsuspend: a pending signal it allows":
      hostCase("sigsuspend", "sigsuspend: rv=-4" & seen & " sigblk=200")

    test "ppoll: a pending signal its mask allows":
      hostCase("ppoll", "ppoll: rv=-4" & seen & " sigblk=200")

    for wait in ["sigsuspend", "ppoll", "pselect6", "epoll_pwait"]:
      test wait & ": a temporary mask with the trap signal in it":
        hostCase("full-" & wait,
                 "full-" & wait & ": rv=-4" & seen & " sigblk=200 inline=1")

    test "rt_sigtimedwait interrupted by another signal":
      hostCase("sigtimedwait", "sigtimedwait: rv=-4" & seen)

    test "a blocking read interrupted by a signal":
      hostCase("read", "read: rv=-4" & seen & " byte=0")

    test "a blocking read restarted after a signal":
      hostCase("read-restart", "read-restart: rv=1" & seen & " byte=120")

    test "nanosleep interrupted by a signal":
      hostCase("nanosleep", "nanosleep: rv=-4" & seen & " rem-set=1")

    test "a futex wait interrupted by a signal":
      hostCase("futex", "futex: rv=-4" & seen)

    for call in ["readv", "writev", "sendto", "sendmsg", "recvfrom",
                 "recvmsg", "poll", "select", "epoll_wait", "pause",
                 "clock_nanosleep", "wait4", "accept", "flock", "fcntl",
                 "openat", "msgrcv", "semop", "mq_timedreceive", "splice",
                 "futex_waitv"]:
      test "a blocking " & call & " interrupted by a signal":
        hostCase("block-" & call, "block-" & call & ": rv=-4" & seen)

    removeDir(work)
  else:
    test "context calls (x86_64 resume stubs only)":
      skip()
