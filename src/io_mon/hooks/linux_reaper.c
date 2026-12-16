/* The per-monitor reaper (Linux).
 *
 * A monitor's root is not the host's child. It is the child of this reaper,
 * which the host spawns in its place. The reaper is a child subreaper, so every
 * process the tree orphans is reparented to it. It therefore sees how the root
 * and every orphan of the tree ended, and it reports each death by a fault
 * signal. A process that dies inside the monitor may have done so before or
 * after an observation could be recorded, and nothing the dying process does
 * itself can be relied on, so the death is reported from outside it. The
 * contract is in docs/contributors/architecture.md, "Processes killed by a
 * fault signal".
 *
 * THIS CODE RUNS WITHOUT A LOADER. The reaper is a second entry point of the
 * shim file itself: the host executes the shim, which has no PT_INTERP, so the
 * kernel maps it and jumps to ct_reaper_entry. No dynamic loader runs: nothing
 * is preloaded, no initializer of the shim runs, no relocation is applied, and
 * there is no thread pointer. So everything in this file:
 *   - lives in its own sections (.text.ct_reaper, .rodata.ct_reaper), which
 *     tests/linux/test_io_mon_decomposed_host_api.nim checks for relocations that the
 *     kernel would not apply (anything but a PC-relative reference inside the
 *     object) and for thread-pointer instructions;
 *   - calls only static functions of this file, and the kernel through
 *     inline system calls (no libc, no PLT, no GOT);
 *   - keeps no pointer in initialized data (a pointer table needs a
 *     relocation), no stack protector (it reads the thread pointer), and no
 *     large automatic object the compiler could clear with a memset call.
 *
 * Descriptors on entry, named by argv[1] and argv[2] in decimal: the plan
 * (a stream socket, written by the host, then closed by it) and the report (a
 * datagram-boundary socket, one message per frame; only this process holds
 * its end, marked close-on-exec before the root is created, so the root and
 * its tree do not inherit it). Neither can be opened through /proc: a socket
 * cannot be (and the reaper is not dumpable either). They
 * keep the numbers the host gave them, close-on-exec there and >= 10, so they
 * never displace a descriptor the host meant its root to inherit: the root
 * gets every other descriptor of the host exactly as before. The host spawns
 * the reaper with an empty environment and the spawning thread's signal mask
 * and the host's dispositions, as osproc spawned a root; the root gets
 * exactly that state back.
 *
 * The plan: an 8-byte little-endian length, then that many bytes holding
 * NUL-terminated fields: the host pid in decimal, the root's resolved path,
 * its working directory (empty: keep the reaper's), argc in decimal, the
 * arguments, envc in decimal, the environment entries.
 *
 * Report frames (fixed size, one message each; see Frame* in
 * linux_reaper_host.nim):
 *   READY                                       a root may exist from here on
 *   ROOT   pid=root pid                         the root exists
 *   SPAWN  a=errno, b=stage (1 chdir, 2 exec)   the root could not be started
 *   EXIT   pid=root pid, b=raw wait status      the root ended
 *   DEATH  pid, a=signal                        a descendant died by a fault
 *   SURVIVOR pid, comm                          detach: a live subtree
 *   DETACHED, CANCELLED, EMPTY (tree gone)      end states
 *   HOSTLOST                                    the host died; tree cancelled
 *   LISTFAIL                                    its children could not be listed
 *   LINGER                                      a cancel passed its bound
 * The host checks the order of these frames (linux_reaper_host.nim).
 *
 * Signals: every signal is blocked (SIGKILL and SIGSTOP cannot be), so no
 * terminal, hangup or default-terminate signal ends the reaper; the tree is in
 * the host's process group and receives those itself. A SIGTERM from the host
 * cancels (kill the tree, reap it, report); a SIGUSR1 from the host detaches
 * (report the survivors and exit, leaving them running). "From the host" means
 * sent with kill(2) or pidfd_send_signal by the host's pid (SI_USER): the same
 * signals from any other sender, or queued with a made-up sender, are ignored. */

#if defined(__linux__) &&                                                    \
    (defined(__x86_64__) || defined(__aarch64__) || defined(__arm__))

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#define CT_RP_TEXT __attribute__((section(".text.ct_reaper"), used))
#define CT_RP_RODATA __attribute__((section(".rodata.ct_reaper")))
#if defined(__has_attribute)
#if __has_attribute(no_stack_protector)
#define CT_RP_NOSP __attribute__((no_stack_protector))
#endif
#endif
#ifndef CT_RP_NOSP
#define CT_RP_NOSP __attribute__((optimize("no-stack-protector")))
#endif
#define CT_RP static CT_RP_TEXT CT_RP_NOSP __attribute__((noinline))

#if defined(__arm__)
#define CT_RP_SYS_MMAP SYS_mmap2
#else
#define CT_RP_SYS_MMAP SYS_mmap
#endif
#if defined(SYS_ppoll)
#define CT_RP_SYS_PPOLL SYS_ppoll
#else
#define CT_RP_SYS_PPOLL SYS_ppoll_time64
#endif

#define CT_RP_PLAN_MAX (64L << 20)

enum {
  CT_RP_ROOT = 1,
  CT_RP_SPAWN = 2,
  CT_RP_EXIT = 3,
  CT_RP_DEATH = 4,
  CT_RP_SURVIVOR = 5,
  CT_RP_DETACHED = 6,
  CT_RP_CANCELLED = 7,
  CT_RP_EMPTY = 8,
  CT_RP_HOSTLOST = 9,
  CT_RP_READY = 10,
  CT_RP_LISTFAIL = 11,
  CT_RP_LINGER = 12,
};

struct ct_rp_frame {
  uint32_t kind;
  int32_t a;
  int64_t pid;
  int64_t b;
  char comm[16];
};

/* ---- system calls ------------------------------------------------------ */

CT_RP long ct_rp_sys6(long n, long a1, long a2, long a3, long a4, long a5,
                      long a6) {
#if defined(__x86_64__)
  register long r10 __asm__("r10") = a4;
  register long r8 __asm__("r8") = a5;
  register long r9 __asm__("r9") = a6;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8),
                     "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
#elif defined(__aarch64__)
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a1;
  register long x1 __asm__("x1") = a2;
  register long x2 __asm__("x2") = a3;
  register long x3 __asm__("x3") = a4;
  register long x4 __asm__("x4") = a5;
  register long x5 __asm__("x5") = a6;
  __asm__ volatile("svc 0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "memory");
  return x0;
#else /* __arm__: r7 may be the frame pointer, so it is saved by hand. */
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  register long r2 __asm__("r2") = a3;
  register long r3 __asm__("r3") = a4;
  register long r4 __asm__("r4") = a5;
  register long r5 __asm__("r5") = a6;
  register long r6 __asm__("r6") = n;
  __asm__ volatile("push {r7}\n\tmov r7, r6\n\tsvc 0\n\tpop {r7}"
                   : "+r"(r0)
                   : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r6)
                   : "memory");
  return r0;
#endif
}

#define ct_rp_sys(n, a, b, c) ct_rp_sys6((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)

CT_RP __attribute__((noreturn)) void ct_rp_exit(int code) {
  for (;;) ct_rp_sys(SYS_exit_group, code, 0, 0);
}

/* ---- small helpers (no libc) ------------------------------------------- */

CT_RP long ct_rp_strlen(const char *str) {
  /* Read through a volatile pointer, or the loop becomes a call to strlen. */
  const volatile char *s = str;
  long n = 0;
  while (s[n] != 0) n++;
  return n;
}

/* Every byte loop writes through a volatile pointer: an optimiser would
 * otherwise turn it into a call to memcpy or memset, which this code cannot
 * reach. */
CT_RP int ct_rp_append(char *out, int n, const char *s) {
  volatile char *o = out;
  for (int i = 0; s[i] != 0; i++) o[n++] = s[i];
  o[n] = 0;
  return n;
}

/* Writes the decimal form of v (>= 0) at out + n; returns the new length. */
CT_RP int ct_rp_append_num(char *out, int n, long v) {
  char tmp[24];
  volatile char *t = tmp;
  volatile char *o = out;
  int k = 0;
  do {
    t[k++] = (char)('0' + v % 10);
    v /= 10;
  } while (v > 0 && k < 23);
  for (int i = 0; i < k; i++) o[n++] = t[k - 1 - i];
  o[n] = 0;
  return n;
}

CT_RP long ct_rp_atol(const char *s, int *ok) {
  long v = 0;
  *ok = *s != 0;
  for (; *s != 0; s++) {
    if (*s < '0' || *s > '9') {
      *ok = 0;
      return 0;
    }
    v = v * 10 + (*s - '0');
  }
  return v;
}

/* "/proc/<pid>/<leaf>" (pid 0: "/proc/self/<leaf>") into out. */
CT_RP void ct_rp_proc_path(char *out, long pid, const char *leaf) {
  static const char prefix[] CT_RP_RODATA = "/proc/";
  static const char self[] CT_RP_RODATA = "self/";
  int n = ct_rp_append(out, 0, prefix);
  if (pid > 0) {
    n = ct_rp_append_num(out, n, pid);
    ((volatile char *)out)[n++] = '/';
  } else {
    n = ct_rp_append(out, n, self);
  }
  ct_rp_append(out, n, leaf);
}

/* Reads a small /proc file into buf (NUL-terminated); returns the length or a
 * negative errno. */
CT_RP long ct_rp_read_small(const char *path, char *buf, long cap) {
  long fd = ct_rp_sys6(SYS_openat, -100, (long)path, 02000000 /* O_CLOEXEC */,
                       0, 0, 0);
  if (fd < 0) return fd;
  long total = 0;
  while (total < cap - 1) {
    long n = ct_rp_sys(SYS_read, fd, buf + total, cap - 1 - total);
    if (n == -4 /* EINTR */) continue;
    if (n <= 0) break;
    total += n;
  }
  ct_rp_sys(SYS_close, fd, 0, 0);
  buf[total] = 0;
  return total;
}

/* ---- state --------------------------------------------------------------
 * Every pointer below is assigned at run time; nothing here is initialized
 * data, so no relocation is involved. */

static long ct_rp_self;          /* this process's pid */
static long ct_rp_report_fd;     /* the report's write end */
static long ct_rp_root;          /* the root's pid, 0 before the fork */
static int ct_rp_root_reaped;    /* the root has been reaped: its pid and
                                    group id may be reused from now on */
static int ct_rp_root_status;    /* its raw wait status */
static int ct_rp_cancelled;
static int ct_rp_list_cut;       /* a children list was cut or unreadable */
static int ct_rp_host_lost;
/* A cancel past either bound says so (LINGER) and keeps killing. */
#define CT_RP_CANCEL_ROUNDS 2000
#define CT_RP_CANCEL_SECONDS 20
static char *ct_rp_scratch;      /* CT_RP_SCRATCH bytes, mapped at start */
#define CT_RP_SCRATCH (256L * 1024)

CT_RP void ct_rp_report(uint32_t kind, int32_t a, int64_t pid, int64_t b,
                        const char *comm) {
  struct ct_rp_frame f;
  volatile char *p = (volatile char *)&f;
  for (unsigned i = 0; i < sizeof f; i++) p[i] = 0;
  f.kind = kind;
  f.a = a;
  f.pid = pid;
  f.b = b;
  if (comm != NULL) {
    volatile char *c = f.comm;
    for (int i = 0; i < 15 && comm[i] != 0 && comm[i] != '\n'; i++)
      c[i] = comm[i];
  }
  /* One message per frame. A host that is gone makes this EPIPE (SIGPIPE is
   * blocked here), which is harmless. */
  for (;;) {
    long n = ct_rp_sys(SYS_write, ct_rp_report_fd, &f, sizeof f);
    if (n != -4 /* EINTR */) break;
  }
}

CT_RP int ct_rp_is_digit_name(const char *s) {
  if (*s == 0) return 0;
  for (; *s != 0; s++)
    if (*s < '0' || *s > '9') return 0;
  return 1;
}

/* The parent pid in a /proc/<pid>/stat line (field 4, after the ')'). */
CT_RP long ct_rp_stat_ppid(const char *stat) {
  const char *close = NULL;
  for (const char *p = stat; *p != 0; p++)
    if (*p == ')') close = p;
  if (close == NULL) return -1;
  const char *p = close + 1;
  int field = 2; /* the field after ")" is the state, field 3 */
  long v = -1;
  for (; *p != 0; p++) {
    if (*p == ' ') {
      field++;
      if (field == 4) v = 0;
      else if (field > 4) break;
      continue;
    }
    if (field == 4) {
      if (*p < '0' || *p > '9') return -1;
      v = v * 10 + (*p - '0');
    }
  }
  return v;
}

enum { CT_RP_KILL = 1, CT_RP_LIST = 2 };

CT_RP void ct_rp_report_survivor(long pid);

CT_RP void ct_rp_on_child(int what, long pid) {
  if (what == CT_RP_KILL)
    ct_rp_sys(SYS_kill, pid, SIGKILL, 0);
  else
    ct_rp_report_survivor(pid);
}

/* The reaper's own children, from /proc/self/task/<pid>/children, or, where
 * the kernel does not provide that file (no CONFIG_PROC_CHILDREN), from a scan
 * of every process's parent in /proc/<pid>/stat. Applies `what` to each. Every
 * pid named is a child this process has not reaped, so it cannot have been
 * reused. */
CT_RP int ct_rp_children(int what) {
  char *path = ct_rp_scratch;
  char *buf = ct_rp_scratch + 128;
  static const char task[] CT_RP_RODATA = "task/";
  static const char children[] CT_RP_RODATA = "/children";
  int n = 0;
  {
    /* "/proc/self/task/<pid>/children" */
    char leaf[64];
    int k = ct_rp_append(leaf, 0, task);
    k = ct_rp_append_num(leaf, k, ct_rp_self);
    ct_rp_append(leaf, k, children);
    ct_rp_proc_path(path, 0, leaf);
  }
  long cap = CT_RP_SCRATCH - 256;
  long len = ct_rp_read_small(path, buf, cap);
  if (len >= 0) {
    /* A file that filled the buffer was cut: its last pid may be cut too, so
     * only pids followed by a separator are used. A kill reaches the rest in
     * a later round; a list says it is incomplete. */
    int cut = len >= cap - 1;
    if (cut) ct_rp_list_cut = 1;
    long v = 0;
    int in = 0;
    for (long i = 0; i <= len; i++) {
      char c = buf[i];
      if (c >= '0' && c <= '9') {
        v = v * 10 + (c - '0');
        in = 1;
      } else if (in) {
        if (!(cut && i == len)) {
          ct_rp_on_child(what, v);
          n++;
        }
        v = 0;
        in = 0;
      }
    }
    return n;
  }
  /* No children file: scan /proc. getdents64 records: ino(8) off(8)
   * reclen(2) type(1) name. */
  static const char proc[] CT_RP_RODATA = "/proc";
  static const char stat[] CT_RP_RODATA = "stat";
  long dfd = ct_rp_sys6(SYS_openat, -100, (long)proc,
                        02000000 | 0200000 /* O_CLOEXEC|O_DIRECTORY */, 0, 0,
                        0);
  if (dfd < 0) return -1;
  char *dents = buf + 4096;
  for (;;) {
    long got = ct_rp_sys(SYS_getdents64, dfd, dents, 32768);
    if (got <= 0) break;
    for (long off = 0; off < got;) {
      unsigned short reclen = *(unsigned short *)(dents + off + 16);
      const char *name = dents + off + 19;
      if (ct_rp_is_digit_name(name)) {
        int ok;
        long pid = ct_rp_atol(name, &ok);
        ct_rp_proc_path(path, pid, stat);
        if (ok && ct_rp_read_small(path, buf, 4096) > 0 &&
            ct_rp_stat_ppid(buf) == ct_rp_self) {
          ct_rp_on_child(what, pid);
          n++;
        }
      }
      off += reclen;
    }
  }
  ct_rp_sys(SYS_close, dfd, 0, 0);
  return n;
}

CT_RP void ct_rp_report_survivor(long pid) {
  static const char comm[] CT_RP_RODATA = "comm";
  char path[64];
  char name[32];
  ct_rp_proc_path(path, pid, comm);
  if (ct_rp_read_small(path, name, sizeof name) < 0) name[0] = 0;
  ct_rp_report(CT_RP_SURVIVOR, 0, pid, 0, name);
}

/* The signals that count for a descendant. SIGABRT counts for the root only:
 * a death test aborts its child on purpose. */
CT_RP int ct_rp_descendant_fault(int sig) {
  return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE ||
         sig == SIGSYS || sig == SIGTRAP;
}

/* Reaps every child that has ended; returns -1 when no child is left. */
CT_RP int ct_rp_drain(void) {
  static siginfo_t si;
  for (;;) {
    si.si_pid = 0;
    long r = ct_rp_sys6(SYS_waitid, 0 /* P_ALL */, 0, (long)&si,
                        4 /* WEXITED */ | 1 /* WNOHANG */ | 0x40000000 /* __WALL */,
                        0, 0);
    if (r == -10 /* ECHILD */) return -1;
    if (r == -4 /* EINTR */) continue;
    if (r < 0 || si.si_pid == 0) return 0;
    int raw;
    int sig = 0;
    if (si.si_code == CLD_EXITED) {
      raw = (si.si_status & 0xff) << 8;
    } else {
      sig = si.si_status & 0x7f;
      raw = sig | (si.si_code == CLD_DUMPED ? 0x80 : 0);
    }
    if (si.si_pid == ct_rp_root && !ct_rp_root_reaped) {
      ct_rp_root_reaped = 1;
      ct_rp_root_status = raw;
      ct_rp_report(CT_RP_EXIT, 0, si.si_pid, raw, NULL);
    } else if (sig != 0 && ct_rp_descendant_fault(sig)) {
      ct_rp_report(CT_RP_DEATH, sig, si.si_pid, raw, NULL);
    }
  }
}

/* One round of killing the tree. Only this process's own unreaped children
 * are signalled, so no pid named can have been reused: the root while it is
 * unreaped, then every other child. No process group is signalled. The
 * children of a process killed here are reparented to this process (it is the
 * subreaper), so the next round reaches them: the loop in ct_reaper_main
 * repeats until no child is left, which reaches every descendant, including
 * one that left the process group or the session, and the orphans of a
 * descendant that is itself a subreaper. */
CT_RP void ct_rp_kill_tree(void) {
  if (ct_rp_root > 0 && !ct_rp_root_reaped)
    ct_rp_sys(SYS_kill, ct_rp_root, SIGKILL, 0);
  if (ct_rp_children(CT_RP_KILL) < 0 && !ct_rp_list_cut) {
    ct_rp_list_cut = 1;
    ct_rp_report(CT_RP_LISTFAIL, 0, 0, 0, NULL);
  }
}

/* Seconds on the monotonic clock. */
CT_RP long ct_rp_now(void) {
  long ts[2];
  ((volatile long *)ts)[0] = 0;
  ((volatile long *)ts)[1] = 0;
  ct_rp_sys(SYS_clock_gettime, 1 /* CLOCK_MONOTONIC */, ts, 0);
  return ts[0];
}

/* Closes every descriptor except the three kept, which must be ascending
 * (a negative one is skipped): close_range over the gaps. */
CT_RP void ct_rp_close_except(long a, long b, long c) {
  long keep[3];
  keep[0] = a;
  keep[1] = b;
  keep[2] = c;
  long from = 3;
  for (int i = 0; i < 3; i++) {
    if (keep[i] < from) continue;
    if (keep[i] > from)
      ct_rp_sys(SYS_close_range, from, keep[i] - 1, 0);
    from = keep[i] + 1;
  }
  if (ct_rp_sys(SYS_close_range, from, 0x7fffffff, 0) != -38 /* ENOSYS */)
    return;
  /* No close_range (before 5.9): every descriptor in /proc/self/fd but the
   * kept ones and the directory's own. getdents64 records: ino(8) off(8)
   * reclen(2) type(1) name. */
  static const char fds[] CT_RP_RODATA = "/proc/self/fd";
  long dfd = ct_rp_sys6(SYS_openat, -100, (long)fds,
                        02000000 | 0200000 /* O_CLOEXEC|O_DIRECTORY */, 0, 0,
                        0);
  if (dfd < 0) return;
  char *dents = ct_rp_scratch;
  for (;;) {
    long got = ct_rp_sys(SYS_getdents64, dfd, dents, 32768);
    if (got <= 0) break;
    for (long off = 0; off < got;) {
      unsigned short reclen = *(unsigned short *)(dents + off + 16);
      const char *name = dents + off + 19;
      int ok;
      long fd = ct_rp_is_digit_name(name) ? ct_rp_atol(name, &ok) : -1;
      if (fd >= 3 && fd != dfd && fd != a && fd != b && fd != c)
        ct_rp_sys(SYS_close, fd, 0, 0);
      off += reclen;
    }
  }
  ct_rp_sys(SYS_close, dfd, 0, 0);
}

#define CT_RP_BIT(sig) (1ULL << ((sig) - 1))

struct ct_rp_kaction {
  unsigned long handler;
  unsigned long flags;
  unsigned long restorer;
  unsigned long mask[8 / sizeof(unsigned long)];
};

CT_RP void ct_rp_set_disposition(int sig, unsigned long handler) {
  struct ct_rp_kaction a;
  a.handler = handler;
  a.flags = 0;
  a.restorer = 0;
  for (unsigned i = 0; i < 8 / sizeof(unsigned long); i++) a.mask[i] = 0;
  ct_rp_sys6(SYS_rt_sigaction, sig, (long)&a, 0, 8, 0, 0);
}

CT_RP unsigned long ct_rp_disposition(int sig) {
  struct ct_rp_kaction a;
  a.handler = 0;
  ct_rp_sys6(SYS_rt_sigaction, sig, 0, (long)&a, 8, 0, 0);
  return a.handler;
}

/* Ends this process the way the root ended, so a host that waits for the
 * reaper sees what it saw before the reaper existed. */
CT_RP __attribute__((noreturn)) void ct_rp_mirror(int raw) {
  if ((raw & 0x7f) == 0) ct_rp_exit((raw >> 8) & 0xff);
  int sig = raw & 0x7f;
  uint64_t none[2];
  ((volatile uint64_t *)none)[0] = 0;
  ((volatile uint64_t *)none)[1] = 0;
  ct_rp_sys6(SYS_prlimit64, 0, 4 /* RLIMIT_CORE */, (long)none, 0, 0, 0);
  ct_rp_set_disposition(sig, 0 /* SIG_DFL */);
  /* Only that signal: another one still pending (a terminal's SIGINT, a
   * stop signal) must not end or stop this process instead. */
  uint64_t mask = CT_RP_BIT(sig);
  ct_rp_sys6(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&mask, 0, 8, 0, 0);
  ct_rp_sys(SYS_kill, ct_rp_self, sig, 0);
  ct_rp_exit(128 + sig);
}

/* ---- the entry --------------------------------------------------------- */

/* Not static: the entry below calls it by name. Hidden, so the call is
 * direct. */
__attribute__((visibility("hidden"), noreturn, noinline,
               used)) CT_RP_TEXT CT_RP_NOSP void
ct_reaper_main(long *sp) {
  /* First: not dumpable, so no other process of this user can open this
   * process's descriptors (the report) or memory through /proc. The root is
   * not affected: execve resets it. */
  ct_rp_sys6(SYS_prctl, 4 /* PR_SET_DUMPABLE */, 0, 0, 0, 0, 0);
  /* A host may run with stdin, stdout or stderr closed. Each closed one is
   * filled with /dev/null, close-on-exec (the root still finds it closed, as
   * the host had it), so no descriptor this process creates takes 0, 1 or 2,
   * which it closes once the root runs. */
  {
    static const char null[] CT_RP_RODATA = "/dev/null";
    for (int fd = 0; fd < 3; fd++)
      if (ct_rp_sys(SYS_fcntl, fd, 1 /* F_GETFD */, 0) == -9 /* EBADF */)
        ct_rp_sys6(SYS_openat, -100, (long)null,
                   02 | 02000000 /* O_RDWR|O_CLOEXEC */, 0, 0, 0);
  }
  ct_rp_self = ct_rp_sys(SYS_getpid, 0, 0, 0);
  /* sp[0] is argc, sp[1 ..] the argument pointers the kernel placed. */
  int ok_plan, ok_report;
  if (sp[0] < 3) ct_rp_exit(122);
  long plan_fd = ct_rp_atol((const char *)sp[2], &ok_plan);
  ct_rp_report_fd = ct_rp_atol((const char *)sp[3], &ok_report);
  if (!ok_plan || !ok_report) ct_rp_exit(122);
  /* The report descriptor must not reach the root. */
  ct_rp_sys(SYS_fcntl, ct_rp_report_fd, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
  long scratch = ct_rp_sys6(CT_RP_SYS_MMAP, 0, CT_RP_SCRATCH, 3 /* RW */,
                            0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
  if (scratch < 0 && scratch > -4096) ct_rp_exit(121);
  ct_rp_scratch = (char *)scratch;

  /* The plan. */
  uint64_t len = 0;
  long got = 0;
  while (got < 8) {
    long n = ct_rp_sys(SYS_read, plan_fd, (char *)&len + got, 8 - got);
    if (n == -4) continue;
    if (n <= 0) ct_rp_exit(122);
    got += n;
  }
  if (len == 0 || len > (uint64_t)CT_RP_PLAN_MAX) ct_rp_exit(122);
  long plan = ct_rp_sys6(CT_RP_SYS_MMAP, 0, (long)len + 1, 3, 0x22, -1, 0);
  if (plan < 0 && plan > -4096) ct_rp_exit(121);
  char *p = (char *)plan;
  got = 0;
  while (got < (long)len) {
    long n = ct_rp_sys(SYS_read, plan_fd, p + got, (long)len - got);
    if (n == -4) continue;
    if (n <= 0) ct_rp_exit(122);
    got += n;
  }
  p[len] = 0;
  ct_rp_sys(SYS_close, plan_fd, 0, 0);
  if (p[len - 1] != 0) ct_rp_exit(122);
  char *end = p + len;
  /* Fields, in order. */
  char *cursor = p;
#define CT_RP_NEXT(dst)                                                        \
  do {                                                                         \
    if (cursor >= end) ct_rp_exit(122);                                        \
    (dst) = cursor;                                                            \
    cursor += ct_rp_strlen(cursor) + 1;                                        \
  } while (0)
  char *host_s, *path, *cwd, *argc_s, *envc_s;
  int ok;
  CT_RP_NEXT(host_s);
  CT_RP_NEXT(path);
  CT_RP_NEXT(cwd);
  CT_RP_NEXT(argc_s);
  long host = ct_rp_atol(host_s, &ok);
  if (!ok || host <= 0) ct_rp_exit(122);
  long argc = ct_rp_atol(argc_s, &ok);
  if (!ok || argc < 1 || argc > (long)(len / 2)) ct_rp_exit(122);
  long vec = ct_rp_sys6(CT_RP_SYS_MMAP, 0, (long)(len + 4) * (long)sizeof(char *),
                        3, 0x22, -1, 0);
  if (vec < 0 && vec > -4096) ct_rp_exit(121);
  char **argv = (char **)vec;
  for (long i = 0; i < argc; i++) CT_RP_NEXT(argv[i]);
  argv[argc] = NULL;
  CT_RP_NEXT(envc_s);
  long envc = ct_rp_atol(envc_s, &ok);
  if (!ok || envc < 0 || envc > (long)len) ct_rp_exit(122);
  char **envp = argv + argc + 1;
  for (long i = 0; i < envc; i++) CT_RP_NEXT(envp[i]);
  envp[envc] = NULL;
#undef CT_RP_NEXT

  /* Orphans of the tree come here. */
  ct_rp_sys6(SYS_prctl, 36 /* PR_SET_CHILD_SUBREAPER */, 1, 0, 0, 0, 0);
  /* The host's death. A pidfd of the host process, not PR_SET_PDEATHSIG,
   * which fires when the spawning THREAD ends. The check after it closes the
   * race with a host that died before the pidfd existed. Only a kernel
   * without pidfd_open (before 5.3) falls back to the death signal. */
  long hostfd = ct_rp_sys(SYS_pidfd_open, host, 0, 0);
  /* The death signal is SIGUSR2, never taken as a cancel: it fires when the
   * spawning thread ends, which may happen while the host lives on, so it
   * only makes the reaper check its parent. */
  if (hostfd < 0)
    ct_rp_sys6(SYS_prctl, 1 /* PR_SET_PDEATHSIG */, SIGUSR2, 0, 0, 0, 0);
  if (ct_rp_sys(SYS_getppid, 0, 0, 0) != host) {
    ct_rp_report(CT_RP_HOSTLOST, 0, 0, 0, NULL);
    ct_rp_exit(123);
  }

  /* Signals: every one blocked, the three this process acts on read from a
   * signalfd, never handled. A blocked SIGPIPE does not end it either. */
  unsigned long chld_disp = ct_rp_disposition(SIGCHLD);
  unsigned long pipe_disp = ct_rp_disposition(SIGPIPE);
  ct_rp_set_disposition(SIGCHLD, 0 /* SIG_DFL: children stay waitable */);
  ct_rp_set_disposition(SIGPIPE, 1 /* SIG_IGN */);
  uint64_t watched = CT_RP_BIT(SIGCHLD) | CT_RP_BIT(SIGTERM) |
                     CT_RP_BIT(SIGUSR1) | CT_RP_BIT(SIGUSR2);
  uint64_t all = ~(uint64_t)0;
  uint64_t before = 0;
  ct_rp_sys6(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, (long)&all,
             (long)&before, 8, 0, 0);
  long sfd = ct_rp_sys6(SYS_signalfd4, -1, (long)&watched, 8,
                        02000000 /* SFD_CLOEXEC */, 0, 0);
  if (sfd < 0) ct_rp_exit(124);

  /* Whether the root started: a close-on-exec pipe that the root writes only
   * when it cannot start (as osproc's own error pipe). */
  int execfds[2];
  if (ct_rp_sys(SYS_pipe2, execfds, 02000000 /* O_CLOEXEC */, 0) < 0)
    ct_rp_exit(124);

  /* Ready: from here on a root may exist. A reaper that ends before this
   * frame started nothing, so the host may start the root itself; one that
   * ends after it without reporting the root may have left one running. */
  ct_rp_report(CT_RP_READY, 0, 0, 0, NULL);

  /* The root, in the host's process group as before the reaper existed (so
   * the terminal treats it as it did), with the state the host's spawn gave
   * this process. */
  long pid = ct_rp_sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
  if (pid == 0) {
    int32_t failure[2];
    ct_rp_sys(SYS_close, execfds[0], 0, 0);
    ct_rp_set_disposition(SIGCHLD, chld_disp);
    ct_rp_set_disposition(SIGPIPE, pipe_disp);
    ct_rp_sys6(SYS_rt_sigprocmask, 2, (long)&before, 0, 8, 0, 0);
    long r = 0;
    failure[1] = 2;
    if (cwd[0] != 0) {
      r = ct_rp_sys(SYS_chdir, cwd, 0, 0);
      failure[1] = 1;
    }
    if (r >= 0) {
      failure[1] = 2;
      r = ct_rp_sys(SYS_execve, path, argv, envp);
    }
    failure[0] = (int32_t)-r;
    ct_rp_sys(SYS_write, execfds[1], failure, sizeof failure);
    ct_rp_sys(SYS_exit, 127, 0, 0);
    for (;;) {}
  }
  ct_rp_sys(SYS_close, execfds[1], 0, 0);
  if (pid < 0) {
    ct_rp_report(CT_RP_SPAWN, (int32_t)-pid, 0, 0, NULL);
    ct_rp_exit(125);
  }
  ct_rp_root = pid;
  {
    int32_t failure[2];
    long n;
    do {
      n = ct_rp_sys(SYS_read, execfds[0], failure, sizeof failure);
    } while (n == -4);
    ct_rp_sys(SYS_close, execfds[0], 0, 0);
    if (n == (long)sizeof failure)
      ct_rp_report(CT_RP_SPAWN, failure[0], pid, failure[1], NULL);
    else
      ct_rp_report(CT_RP_ROOT, 0, pid, 0, NULL);
  }
  /* The reaper holds no stdio and none of the host's other descriptors: it
   * must not keep a pipe of the tree open. It keeps only the report, the
   * signalfd and the host's pidfd. */
  {
    long k[3];
    k[0] = ct_rp_report_fd;
    k[1] = sfd;
    k[2] = hostfd;
    for (int i = 0; i < 2; i++)
      for (int j = 0; j < 2 - i; j++)
        if (k[j] > k[j + 1]) {
          long t = k[j];
          k[j] = k[j + 1];
          k[j + 1] = t;
        }
    ct_rp_sys(SYS_close, 0, 0, 0);
    ct_rp_sys(SYS_close, 1, 0, 0);
    ct_rp_sys(SYS_close, 2, 0, 0);
    ct_rp_close_except(k[0], k[1], k[2]);
  }

  /* A cancel kills in rounds until no child is left (ct_rp_kill_tree). It
   * never gives up: past the bound it says so once and keeps killing. */
  long cancel_start = 0;
  long rounds = 0;
  int lingered = 0;
  for (;;) {
    if (ct_rp_drain() < 0) break;
    if (ct_rp_cancelled) {
      ct_rp_kill_tree();
      rounds++;
      if (!lingered && (rounds > CT_RP_CANCEL_ROUNDS ||
                        ct_rp_now() - cancel_start > CT_RP_CANCEL_SECONDS)) {
        lingered = 1;
        ct_rp_report(CT_RP_LINGER, 0, 0, rounds, NULL);
      }
    }
    struct {
      int fd;
      short events, revents;
    } pfd[2];
    pfd[0].fd = (int)sfd;
    pfd[0].events = 1; /* POLLIN */
    pfd[0].revents = 0;
    pfd[1].fd = (int)hostfd;
    pfd[1].events = 1;
    pfd[1].revents = 0;
    /* While cancelling, wake at least every 100 ms: a process that does not
     * die at once sends no SIGCHLD. */
    long tick[2];
    tick[0] = 0;
    tick[1] = 100L * 1000 * 1000;
    long r = ct_rp_sys6(CT_RP_SYS_PPOLL, (long)pfd, hostfd >= 0 ? 2 : 1,
                        ct_rp_cancelled ? (long)tick : 0, 0, 0, 0);
    if (r == -4) continue;
    int host_lost = 0;
    if (hostfd >= 0 && pfd[1].revents != 0) {
      ct_rp_sys(SYS_close, hostfd, 0, 0);
      hostfd = -1;
      host_lost = 1;
    }
    if (pfd[0].revents != 0) {
      /* struct signalfd_siginfo is 128 bytes: ssi_signo is its first word,
       * ssi_code its third, ssi_pid its fourth. */
      uint32_t info[32];
      long n = ct_rp_sys(SYS_read, sfd, info, sizeof info);
      if (n >= (long)sizeof info) {
        uint32_t sig = info[0];
        /* Sent by the host with kill(2) or pidfd_send_signal: SI_USER, which
         * the kernel does not let another process forge (a queued signal
         * carries a negative code). */
        int from_host = (long)info[3] == host && (int32_t)info[2] == 0;
        if (sig == SIGTERM) {
          if (from_host) {
            if (!ct_rp_cancelled) {
              ct_rp_cancelled = 1;
              cancel_start = ct_rp_now();
              ct_rp_report(CT_RP_CANCELLED, 0, 0, 0, NULL);
            }
            ct_rp_kill_tree();
          }
          /* A SIGTERM from anyone else is ignored. */
        } else if (sig == SIGUSR2) {
          /* The death signal (no pidfd): the host is gone only if this
           * process's parent is no longer the host. */
          if (ct_rp_sys(SYS_getppid, 0, 0, 0) != host) host_lost = 1;
        } else if (sig == SIGUSR1 && from_host && !ct_rp_cancelled) {
          /* Detach: the deaths so far, then the live subtrees, then leave
           * them running. A list that could not be read whole says so. */
          ct_rp_drain();
          if (ct_rp_children(CT_RP_LIST) < 0 || ct_rp_list_cut)
            ct_rp_report(CT_RP_LISTFAIL, 0, 0, 0, NULL);
          ct_rp_report(CT_RP_DETACHED, 0, 0, 0, NULL);
          ct_rp_exit(0);
        }
      }
    }
    if (host_lost && !ct_rp_host_lost) {
      /* The host is gone: nobody will read the report. End the tree. */
      ct_rp_host_lost = 1;
      if (!ct_rp_cancelled) {
        ct_rp_cancelled = 1;
        cancel_start = ct_rp_now();
      }
      ct_rp_report(CT_RP_HOSTLOST, 0, 0, 0, NULL);
      ct_rp_kill_tree();
    }
  }
  ct_rp_report(CT_RP_EMPTY, 0, 0, 0, NULL);
  ct_rp_mirror(ct_rp_root_reaped ? ct_rp_root_status : 0);
}

/* The kernel enters here with the stack pointer at argc. */
#if defined(__x86_64__)
__asm__(".pushsection .text.ct_reaper,\"ax\",@progbits\n"
        ".globl ct_reaper_entry\n"
        ".hidden ct_reaper_entry\n"
        ".type ct_reaper_entry,@function\n"
        "ct_reaper_entry:\n"
        "  xor %ebp, %ebp\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call ct_reaper_main\n"
        "  hlt\n"
        ".size ct_reaper_entry, .-ct_reaper_entry\n"
        ".popsection\n");
#elif defined(__aarch64__)
__asm__(".pushsection .text.ct_reaper,\"ax\",%progbits\n"
        ".globl ct_reaper_entry\n"
        ".hidden ct_reaper_entry\n"
        ".type ct_reaper_entry,%function\n"
        "ct_reaper_entry:\n"
        "  mov x29, #0\n"
        "  mov x30, #0\n"
        "  mov x0, sp\n"
        "  bl ct_reaper_main\n"
        "  brk #0\n"
        ".size ct_reaper_entry, .-ct_reaper_entry\n"
        ".popsection\n");
#else
__asm__(".pushsection .text.ct_reaper,\"ax\",%progbits\n"
        ".globl ct_reaper_entry\n"
        ".hidden ct_reaper_entry\n"
        ".type ct_reaper_entry,%function\n"
        ".arm\n"
        "ct_reaper_entry:\n"
        "  mov fp, #0\n"
        "  mov lr, #0\n"
        "  mov r0, sp\n"
        "  bic sp, sp, #7\n"
        "  blx ct_reaper_main\n"
        "  udf #0\n"
        ".size ct_reaper_entry, .-ct_reaper_entry\n"
        ".popsection\n");
#endif

#endif /* __linux__ && supported architecture */
