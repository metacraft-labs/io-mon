/* THE TRAP SIGNAL STAYS THE SHIM'S FOR THE LIFE OF THE IMAGE (Linux).
 *
 * The inline raw-syscall scan (linux_preload_runtime.nim) replaces each raw
 * `syscall` of a monitored program with a trap instruction: `int3`, which
 * raises SIGTRAP, on x86-64, and a `udf`, which raises SIGILL, on 32-bit
 * ARM. A patched site is only as safe as the disposition and the mask of
 * that signal. A program can take the signal away after the shim's
 * constructor has run: Go's runtime installs its own handler in `initsig`,
 * crash reporters and OpenSSL's ARM capability probe do the same, and any
 * program can block the signal in a thread mask or in the `sa_mask` of
 * another handler. The kernel forces the default action of a blocked or
 * ignored synchronous trap, so the next patched site then kills the process
 * (a cgo Go program outside the store exited 133 under the shim and 0
 * without it).
 *
 * This file keeps the signal the shim's for the life of the image and
 * gives the program a VIRTUAL view of it:
 *
 *   - The real disposition is the shim's handler, installed with
 *     SA_SIGINFO | SA_ONSTACK | SA_NODEFER, and SA_RESTART following the
 *     virtual disposition (set while that is SIG_DFL or SIG_IGN).
 *   - Every call that sets or reads the trap signal's disposition or a
 *     signal mask is interposed (the libc entry points below, rt_sigaction
 *     and rt_sigprocmask and the mask-taking waits through syscall(2) and
 *     through a trapped inline site: ct_trapsig_filter_syscall). A request
 *     for the trap signal's disposition is recorded as the program's virtual
 *     disposition and the old action returned is the previous virtual one.
 *     A trapped rt_sigprocmask, a mask-taking wait and an inline
 *     rt_sigreturn run from the site's resume stub, in the program's
 *     context, with the virtual view kept around the call (the "Calls
 *     issued from a resume stub" section below); answered in the shim's
 *     handler instead (whose rt_sigreturn restores the interrupted mask),
 *     an rt_sigprocmask is applied to the interrupted context's uc_sigmask.
 *     A bad pointer given to any of these raw forms fails it with EFAULT,
 *     as the kernel would. A held delivery a call in the handler unblocks
 *     runs when the handler returns, in the program's context.
 *   - The trap signal is stripped from every mask before it reaches the
 *     kernel: the thread mask, the temporary mask of sigsuspend / ppoll /
 *     pselect / epoll_pwait / epoll_pwait2 (on 32-bit ARM also their time64
 *     entries __ppoll64, __ppoll64_chk, __pselect64 and
 *     __epoll_pwait2_time64, and the raw ppoll_time64 and pselect6_time64),
 *     a context's uc_sigmask, and the sa_mask of every handler of every
 *     signal. What the program asked for is its
 *     virtual mask. Only the trap bit of a virtual mask ever differs from
 *     the real one, so the per-thread virtual state is that one bit.
 *   - A trap that is not at a patched site goes to the virtual disposition
 *     (ct_trapsig_deliver): a handler is called as the kernel would call it,
 *     SIG_DFL ends the process with the signal, SIG_IGN discards an
 *     asynchronous delivery, a synchronous trap that is ignored or blocked is
 *     treated as SIG_DFL, and an asynchronous delivery that the virtual mask
 *     blocks is held and runs when the program unblocks it.
 *   - A child that shares the parent's memory (vfork, CLONE_VM without
 *     CLONE_SIGHAND) keeps its own dispositions and masks: they live in a
 *     side table keyed by the child's pid / tid, never in the parent's.
 *   - An exec hands over the program's view: the virtual mask and a virtual
 *     SIG_IGN are applied to the real state just before it (undone if it
 *     fails); posix_spawn and pidfd_spawn get POSIX_SPAWN_SETSIGMASK with
 *     the virtual mask; system, popen and wordexp, whose shell libc starts
 *     through an internal posix_spawn, run with the virtual block applied
 *     for real (ct_trapsig_shell_prepare), and every program handler stands
 *     behind a stub for that long, so a handler that runs on that thread
 *     meanwhile starts with the trap signal unblocked ("Shell windows");
 *     the new image adopts both as its initial virtual state
 *     (ct_trapsig_activate).
 *   - A saved mask carries the virtual trap bit. glibc's __sigsetjmp (which
 *     the sigsetjmp macro and the BSD setjmp reach), getcontext and the save
 *     half of swapcontext read the REAL mask through libc-internal calls, and
 *     the real mask never blocks the trap signal. So the shim stamps the
 *     saved sigset at save time: its second 64-bit word (bytes 8..15, past
 *     the kernel's 64-bit sigset, which is all glibc saves and all the
 *     kernel reads back: signals 65..128 do not exist) is set to
 *     CT_TS_SAVED_TRAP_MAGIC when the calling task's virtual mask blocks the
 *     trap signal, and to 0 when it does not. Every restore path
 *     (siglongjmp, longjmp, _longjmp, __longjmp_chk, setcontext,
 *     swapcontext) takes the trap signal as blocked when the first word has
 *     its bit or the second word holds the stamp (ct_ts_saved_mask_blocks),
 *     and leaves the buffer still recording the block, so a buffer jumped
 *     to again restores it again. The stamp lives in the buffer, not in a side table keyed by its
 *     address, so it survives a struct copy of a jmp_buf or a ucontext_t.
 *     The save functions return twice, so they are interposed by assembly
 *     trampolines that stamp and then tail-jump to libc's function with the
 *     caller's exact frame (see "Saved masks" below). The program's API
 *     view of a saved mask is exact too: sigismember reports the trap
 *     signal in a stamped set, sigdelset of the trap signal removes the
 *     stamp, and every interposer that has libc write a mask into the
 *     program's buffer (sigprocmask, pthread_sigmask, sigaction's old
 *     sa_mask, sigpending, pthread_attr_getsigmask_np) clears a stamp
 *     there, since libc writes only the kernel's 8 bytes.
 *     Every other entry that takes a set from the program reads the trap
 *     signal the same way: the masks of sigprocmask, pthread_sigmask,
 *     sigaction, pthread_attr_setsigmask_np and the waits are read with
 *     sigismember; sigandset and sigorset combine the trap signal each
 *     operand carries and give it as the real bit, sigemptyset and
 *     sigfillset clear a stamp, and sigisemptyset reads a stamped set as
 *     non-empty (glibc's set functions touch only the kernel's 8 bytes);
 *     posix_spawnattr_setsigmask stores a stamped set with the real bit,
 *     which is what the spawned child installs; the waits on a set
 *     (sigwait, sigwaitinfo, sigtimedwait, __sigtimedwait64 on 32-bit ARM)
 *     and signalfd are given a stamped set as a copy with the real bit,
 *     since glibc passes the kernel only its first 8 bytes (set
 *     normalisation only: see ct_ts_kernel_set).
 *   - A handler for another signal that is given a context (SA_SIGINFO)
 *     stands behind ct_ts_win_stub for as long as it is installed, so the
 *     context's mask is the program's view: on entry its uc_sigmask shows
 *     the thread's virtual trap bit, and on return the trap bit the handler
 *     left there becomes the thread's virtual bit and is taken out again
 *     before rt_sigreturn installs the mask ("Handlers given a context").
 *     Without that, a handler that added the trap signal to its uc_sigmask
 *     blocked it for real, and the next patched site was fatal.
 *   - A held delivery is pending: sigpending(2) and rt_sigpending (through
 *     syscall(2) or a trapped site) report the kernel's pending set plus
 *     the trap signal while the calling thread or the process holds one.
 *   - A wait ON the trap signal (sigwait, sigwaitinfo, sigtimedwait,
 *     __sigtimedwait64 on 32-bit ARM, rt_sigtimedwait through syscall(2) or
 *     a trapped site) takes a held delivery, and one that arrives at any
 *     time during the wait, as the kernel does: for the length of the call
 *     the trap signal is blocked for real and what the shim holds is queued
 *     to the kernel again ("Waits on the trap signal").
 *   - A task created by a raw clone with CLONE_VM | CLONE_SETTLS (libc's
 *     clone, syscall(2), a trapped site) starts on a TLS block the shim
 *     never wrote; the kernel gave it its creator's mask, so the creator's
 *     virtual trap bit is carried to it through a table keyed by the thread
 *     pointer the clone names (see "A raw clone with a TLS of its own").
 *   - A raw syscall in an image the program scan excludes (another
 *     runtime's own rt_sigaction under /nix/store) is patched like the
 *     program's once the process has a patched site (linux_preload_runtime,
 *     "THE TRAP SIGNAL'S GUARD"), so it goes through the same view. What
 *     such a call changed before that is taken into the view
 *     (ct_trapsig_resync, then "Changes the shim did not see" below): a
 *     foreign real disposition becomes the virtual one, a real block on the
 *     calling thread becomes its virtual block, and the actions it installed
 *     are recorded as the program's, behind the stub where they belong.
 *
 * What the shim cannot see stays a residual:
 *   - a thread that an image's constructors start inside dlopen, before the
 *     scan that follows the dlopen has patched that image, and that blocks
 *     the trap signal by a raw syscall there: no thread can change another
 *     thread's mask, so a patched site it reaches later is fatal. Before a
 *     process's first site such a thread is found in /proc and no site is
 *     patched (reported as event loss); once sites exist, an image's code
 *     can run before any interposer sees it mapped only inside dlopen. A
 *     thread that blocks it by a raw syscall of an excluded image in the
 *     instant between the runtime's two reads of /proc (before and after it
 *     patches those images) leaves the images patched, so a site of theirs
 *     that thread reaches is fatal;
 *   - a trap disposition that an image's constructors install by a raw
 *     syscall inside dlopen, before the scan that follows the dlopen: until
 *     that scan takes it into the view (ct_trapsig_resync), a patched site
 *     another thread reaches is delivered to that handler instead of the
 *     shim's;
 *   - an SA_SIGINFO handler that a task sharing the process's memory
 *     without being it (a vfork child, a CLONE_VM process) installs for
 *     itself is installed as given, so a trap bit it adds to its uc_sigmask
 *     is installed for real in that task;
 *   - a mask saved by a libc-internal call to __sigsetjmp or getcontext
 *     (one that does not go through the PLT) is not stamped, so restoring
 *     it leaves the trap signal virtually unblocked;
 *   - a saved mask edited without the libc calls above keeps its stamp: a
 *     direct write of its first word, or a raw rt_sigprocmask whose old
 *     mask lands on it;
 *   - the trap paths that read the virtual mask (and the hook entry before
 *     them) need the thread pointer to be glibc's: a task whose TLS
 *     register names a block without glibc's TCB and DTV is not served
 *     (a raw clone child given a minimal TLS block is such a task);
 *   - a process-directed trap signal that a thread takes and forwards to
 *     another (ct_ts_forward_process_delivery) arrives with the forwarder's
 *     siginfo (a tgkill from this process), not the sender's;
 *   - a signalfd never reports the trap signal. A signalfd reports what
 *     the kernel has pending for the reading thread and the process when
 *     it is read or polled, through any path (read, poll, epoll, select,
 *     io_uring, a raw syscall at any site, another process the fd was
 *     passed to). The kernel keeps a signal pending only while it is
 *     blocked; an unblocked one is dequeued and delivered to the shim's
 *     handler at the next return to user mode. Keeping the trap signal
 *     pending for a signalfd would mean blocking it for real outside a
 *     system call, in every thread that could take it, and the next
 *     patched site on such a thread would end the process. A trap signal
 *     sent while the program blocks it stays pending in the program's view
 *     (sigpending reports it), and a wait on it, or unblocking it, takes it.
 *
 * ASYNC-SIGNAL SAFETY. Everything reachable from the trap handler
 * (ct_trapsig_deliver, ct_trapsig_filter_syscall, ct_trapsig_exec_*) uses
 * raw system calls only, takes no lock while it calls program code, and
 * allocates nothing. The process-wide virtual disposition is a seqlock whose
 * writers run with every signal blocked, so a reader in a signal handler
 * never waits on a writer of its own thread.
 *
 * STACK. The handler may run on Go's 32 KiB signal stack. Nothing here puts
 * more than a few hundred bytes on the stack on the handler's paths (the
 * largest frame is the 512-byte directory buffer of the thread search in
 * ct_ts_forward_process_delivery); the libc-level interposers, which never
 * run inside the shim's handler, copy a sigset_t or a ucontext_t. An
 * SA_SIGINFO program handler runs one ct_ts_win_stub frame deeper (see
 * "Handlers given a context"), and the gate counts it. The bound
 * the gate measures is TrapPathBudget in
 * tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim.
 *
 * Only x86-64 and 32-bit ARM have the inline trap backend; elsewhere this
 * file compiles to the inert entry points the runtime links against. */

#define _GNU_SOURCE
/* This file defines libc entry points (longjmp, __longjmp_chk, ppoll,
 * __ppoll_chk, ...). Under _FORTIFY_SOURCE the headers rename some of them
 * to their checking forms, which then collide with the definitions here
 * (gcc: "symbol `__longjmp_chk' is already defined"); nixpkgs' cc-wrapper
 * enables it by default. */
#undef _FORTIFY_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <poll.h>
#include <ucontext.h>
#include <unistd.h>
#include <dlfcn.h>

#define CT_TS_HIDDEN __attribute__((visibility("hidden")))
#define CT_TS_EXPORT __attribute__((visibility("default")))

/* What ct_trapsig_deliver tells the trap handler to do. */
#define CT_TRAPSIG_HANDLED 0
#define CT_TRAPSIG_DIE 1
#define CT_TRAPSIG_INACTIVE 2

#if (defined(__x86_64__) || (defined(__arm__) && defined(__ARM_EABI__))) && \
    defined(__GLIBC__)

#if defined(__x86_64__)
#define CT_TRAP_SIGNAL SIGTRAP
#else
#define CT_TRAP_SIGNAL SIGILL
#endif

/* The kernel's sigset is 64 bits on both architectures (the size every
 * rt_* call below must be given). */
#define CT_KSIGSET_SIZE 8

extern long stackable_linux_raw_syscall6(long nr, long a1, long a2, long a3,
                                          long a4, long a5, long a6);

static long ct_ts_raw(long nr, long a1, long a2, long a3, long a4, long a5,
                      long a6) {
  return stackable_linux_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
}

static int ct_ts_failed(long r) { return r < 0 && r >= -4095; }

/* The kernel's `struct sigaction` for rt_sigaction (x86-64 and ARM EABI:
 * handler, flags, restorer, then the 64-bit mask). */
struct ct_ksigaction {
  void *handler;
  unsigned long flags;
  void *restorer;
  unsigned char mask[CT_KSIGSET_SIZE];
};

#define CT_TRAP_BIT_INDEX (CT_TRAP_SIGNAL - 1)

static int ct_kmask_has_trap(const unsigned char *mask) {
  return (mask[CT_TRAP_BIT_INDEX / 8] >> (CT_TRAP_BIT_INDEX % 8)) & 1;
}
static void ct_kmask_set_trap(unsigned char *mask, int on) {
  unsigned char bit = (unsigned char)(1u << (CT_TRAP_BIT_INDEX % 8));
  if (on) mask[CT_TRAP_BIT_INDEX / 8] |= bit;
  else mask[CT_TRAP_BIT_INDEX / 8] &= (unsigned char)~bit;
}

/* The saved-mask stamp (see the header and "Saved masks" below).
 *
 * CT_TS_SAVED_TRAP_MAGIC in word 1 of a libc sigset_t means "the trap
 * signal was virtually blocked when this mask was saved". Any other value
 * of the word, 0 included, means it was not. A 64-bit constant rather than
 * a flag so that a sigset the shim never stamped (a buffer saved before
 * activation, a ucontext the kernel wrote for a signal handler, whose
 * word 1 is whatever follows the kernel's 8-byte mask in the signal frame)
 * cannot pass for a stamped one. These helpers only read or write the
 * given memory: they are async-signal-safe and need no activation. */
#define CT_TS_SAVED_TRAP_MAGIC 0x9e3d5a17c2b4f068ull

_Static_assert(sizeof(sigset_t) >= CT_KSIGSET_SIZE + sizeof(uint64_t),
                "libc's sigset_t has no room for the saved-mask stamp");

static int ct_ts_stamped(const void *set) {
  uint64_t stamp;
  memcpy(&stamp, (const unsigned char *)set + CT_KSIGSET_SIZE, sizeof(stamp));
  return stamp == CT_TS_SAVED_TRAP_MAGIC;
}

/* Clear a stamp from a libc sigset_t that libc has just written a mask
 * into: libc writes only the kernel's 8 bytes (word 0), so a stamp left in
 * word 1 by an earlier save would otherwise add the trap signal to it. */
static void ct_ts_clear_stamp(void *set) {
  if (set == NULL || !ct_ts_stamped(set)) return;
  memset((unsigned char *)set + CT_KSIGSET_SIZE, 0, sizeof(uint64_t));
}

/* Whether a libc sigset_t blocks the trap signal in the program's view:
 * the real bit (a mask the program built itself, or one saved before the
 * shim took the signal) or the stamp (a mask saved through the shim). */
static int ct_ts_saved_mask_blocks(const void *mask) {
  return ct_kmask_has_trap((const unsigned char *)mask) || ct_ts_stamped(mask);
}

/* A virtual disposition, in libc's terms. */
struct ct_ts_action {
  void *handler;         /* sa_handler / sa_sigaction */
  int flags;             /* sa_flags as the program gave them */
  void *restorer;        /* as given to rt_sigaction (reported back only) */
  unsigned char mask[CT_KSIGSET_SIZE]; /* the program's sa_mask, trap kept */
};

static void ct_ts_action_from_libc(struct ct_ts_action *out,
                                    const struct sigaction *in) {
  memset(out, 0, sizeof(*out));
  out->handler = (void *)in->sa_handler;
  out->flags = in->sa_flags;
#if defined(__GLIBC__)
  out->restorer = (void *)in->sa_restorer;
#endif
  memcpy(out->mask, &in->sa_mask, CT_KSIGSET_SIZE);
}

static void ct_ts_action_to_libc(struct sigaction *out,
                                  const struct ct_ts_action *in) {
  memset(out, 0, sizeof(*out));
  out->sa_handler = (void (*)(int))in->handler;
  out->sa_flags = in->flags;
  sigemptyset(&out->sa_mask);
  memcpy(&out->sa_mask, in->mask, CT_KSIGSET_SIZE);
#if defined(__GLIBC__)
  out->sa_restorer = (void (*)(void))in->restorer;
#endif
}

/* ------------------------------------------------------------------ */
/* Real libc entry points, resolved with RTLD_NEXT at start-up (the     */
/* constructor primes them before host code runs, as the runtime does   */
/* for its own forwarders: a lazy dlsym inside a hook can take the      */
/* host allocator's lock).                                               */

typedef int (*ct_sigaction_fn)(int, const struct sigaction *,
                                struct sigaction *);
typedef int (*ct_sigprocmask_fn)(int, const sigset_t *, sigset_t *);
typedef int (*ct_sigsuspend_fn)(const sigset_t *);
typedef int (*ct_ppoll_fn)(struct pollfd *, nfds_t, const struct timespec *,
                            const sigset_t *);
typedef int (*ct_ppoll_chk_fn)(struct pollfd *, nfds_t,
                                const struct timespec *, const sigset_t *,
                                size_t);
typedef int (*ct_pselect_fn)(int, fd_set *, fd_set *, fd_set *,
                              const struct timespec *, const sigset_t *);
typedef int (*ct_epoll_pwait_fn)(int, struct epoll_event *, int, int,
                                  const sigset_t *);
typedef int (*ct_epoll_pwait2_fn)(int, struct epoll_event *, int,
                                  const struct timespec *, const sigset_t *);
typedef int (*ct_setcontext_fn)(const ucontext_t *);
typedef int (*ct_swapcontext_fn)(ucontext_t *, const ucontext_t *);
typedef int (*ct_attr_setsigmask_fn)(pthread_attr_t *, const sigset_t *);
typedef int (*ct_attr_getsigmask_fn)(const pthread_attr_t *, sigset_t *);
typedef int (*ct_attr_fn)(pthread_attr_t *);
typedef int (*ct_pthread_create_fn)(pthread_t *, const pthread_attr_t *,
                                    void *(*)(void *), void *);
typedef void (*ct_siglongjmp_fn)(sigjmp_buf, int);
typedef int (*ct_sigsetjmp_fn)(struct __jmp_buf_tag *, int);
typedef int (*ct_getcontext_fn)(ucontext_t *);

static ct_sigaction_fn real_sigaction;
static ct_sigprocmask_fn real_sigprocmask;
static ct_sigprocmask_fn real_pthread_sigmask;
static ct_sigsuspend_fn real_sigsuspend;
static ct_ppoll_fn real_ppoll;
static ct_ppoll_chk_fn real_ppoll_chk;
static ct_pselect_fn real_pselect;
static ct_epoll_pwait_fn real_epoll_pwait;
static ct_epoll_pwait2_fn real_epoll_pwait2;
static ct_setcontext_fn real_setcontext;
static ct_swapcontext_fn real_swapcontext;
static ct_attr_setsigmask_fn real_attr_setsigmask;
static ct_attr_getsigmask_fn real_attr_getsigmask;
static ct_attr_fn real_attr_init;
static ct_attr_fn real_attr_destroy;
static ct_pthread_create_fn real_pthread_create;
static ct_siglongjmp_fn real_siglongjmp;
static ct_siglongjmp_fn real_longjmp;
static ct_siglongjmp_fn real_longjmp_chk;
static ct_siglongjmp_fn real__longjmp;
static ct_sigsetjmp_fn real___sigsetjmp;
static ct_getcontext_fn real_getcontext;
static int (*real_sigpending)(sigset_t *);
static int (*real_sigismember)(const sigset_t *, int);
static int (*real_sigdelset)(sigset_t *, int);
static int (*real_sigfillset)(sigset_t *);
static int (*real_spawnattr_setsigmask)(posix_spawnattr_t *, const sigset_t *);
/* The waits on a set and signalfd: only their set is normalised. On 32-bit
 * ARM a program built with _TIME_BITS=64 calls __sigtimedwait64, whose
 * timeout is a 64-bit timespec; the shim's C is compiled without
 * _TIME_BITS, so the timeout is passed through as an opaque pointer. */
typedef int (*ct_sigtimedwait_fn)(const sigset_t *, siginfo_t *, const void *);
static int (*real_sigwait)(const sigset_t *, int *);
static int (*real_sigwaitinfo)(const sigset_t *, siginfo_t *);
static ct_sigtimedwait_fn real_sigtimedwait;
#if defined(__arm__)
static ct_sigtimedwait_fn real_sigtimedwait64;
#endif
/* The mask-taking waits' time64 entries on 32-bit ARM. A program built with
 * _TIME_BITS=64 (all of Debian's armhf userland since trixie) calls these
 * instead of ppoll, __ppoll_chk, pselect and epoll_pwait2 (glibc exports
 * them from 2.34, __epoll_pwait2_time64 from 2.35 and __ppoll64_chk from
 * 2.37). Their timeout is a 64-bit timespec, passed through as an opaque
 * pointer like __sigtimedwait64's; every other argument has the plain
 * entry's type. */
#if defined(__arm__)
typedef int (*ct_ppoll64_fn)(struct pollfd *, nfds_t, const void *,
                              const sigset_t *);
typedef int (*ct_ppoll64_chk_fn)(struct pollfd *, nfds_t, const void *,
                                  const sigset_t *, size_t);
typedef int (*ct_pselect64_fn)(int, fd_set *, fd_set *, fd_set *,
                                const void *, const sigset_t *);
typedef int (*ct_epoll_pwait2_time64_fn)(int, struct epoll_event *, int,
                                          const void *, const sigset_t *);
static ct_ppoll64_fn real_ppoll64;
static ct_ppoll64_chk_fn real_ppoll64_chk;
static ct_pselect64_fn real_pselect64;
static ct_epoll_pwait2_time64_fn real_epoll_pwait2_time64;
#endif
static int (*real_signalfd)(int, const sigset_t *, int);

/* The runtime's RTLD_NEXT resolver (nim-stackable-hooks). */
extern void *stackable_linux_preload_resolve_next(const char *name);

#define CT_TS_RESOLVE(slot, type, name) \
  do { \
    if ((slot) == NULL) (slot) = (type)stackable_linux_preload_resolve_next(name); \
  } while (0)

CT_TS_HIDDEN void ct_trapsig_prime(void) {
  CT_TS_RESOLVE(real_sigaction, ct_sigaction_fn, "sigaction");
  CT_TS_RESOLVE(real_sigprocmask, ct_sigprocmask_fn, "sigprocmask");
  CT_TS_RESOLVE(real_pthread_sigmask, ct_sigprocmask_fn, "pthread_sigmask");
  CT_TS_RESOLVE(real_sigsuspend, ct_sigsuspend_fn, "sigsuspend");
  CT_TS_RESOLVE(real_ppoll, ct_ppoll_fn, "ppoll");
  CT_TS_RESOLVE(real_ppoll_chk, ct_ppoll_chk_fn, "__ppoll_chk");
  CT_TS_RESOLVE(real_pselect, ct_pselect_fn, "pselect");
  CT_TS_RESOLVE(real_epoll_pwait, ct_epoll_pwait_fn, "epoll_pwait");
  CT_TS_RESOLVE(real_epoll_pwait2, ct_epoll_pwait2_fn, "epoll_pwait2");
  CT_TS_RESOLVE(real_setcontext, ct_setcontext_fn, "setcontext");
  CT_TS_RESOLVE(real_swapcontext, ct_swapcontext_fn, "swapcontext");
  CT_TS_RESOLVE(real_attr_setsigmask, ct_attr_setsigmask_fn,
                "pthread_attr_setsigmask_np");
  CT_TS_RESOLVE(real_attr_getsigmask, ct_attr_getsigmask_fn,
                "pthread_attr_getsigmask_np");
  CT_TS_RESOLVE(real_attr_init, ct_attr_fn, "pthread_attr_init");
  CT_TS_RESOLVE(real_attr_destroy, ct_attr_fn, "pthread_attr_destroy");
  CT_TS_RESOLVE(real_pthread_create, ct_pthread_create_fn, "pthread_create");
  CT_TS_RESOLVE(real_siglongjmp, ct_siglongjmp_fn, "siglongjmp");
  CT_TS_RESOLVE(real_longjmp, ct_siglongjmp_fn, "longjmp");
  CT_TS_RESOLVE(real_longjmp_chk, ct_siglongjmp_fn, "__longjmp_chk");
  CT_TS_RESOLVE(real__longjmp, ct_siglongjmp_fn, "_longjmp");
  CT_TS_RESOLVE(real___sigsetjmp, ct_sigsetjmp_fn, "__sigsetjmp");
  CT_TS_RESOLVE(real_getcontext, ct_getcontext_fn, "getcontext");
  CT_TS_RESOLVE(real_sigpending, int (*)(sigset_t *), "sigpending");
  CT_TS_RESOLVE(real_sigismember, int (*)(const sigset_t *, int),
                "sigismember");
  CT_TS_RESOLVE(real_sigdelset, int (*)(sigset_t *, int), "sigdelset");
  CT_TS_RESOLVE(real_sigfillset, int (*)(sigset_t *), "sigfillset");
  CT_TS_RESOLVE(real_spawnattr_setsigmask,
                int (*)(posix_spawnattr_t *, const sigset_t *),
                "posix_spawnattr_setsigmask");
  CT_TS_RESOLVE(real_sigwait, int (*)(const sigset_t *, int *), "sigwait");
  CT_TS_RESOLVE(real_sigwaitinfo, int (*)(const sigset_t *, siginfo_t *),
                "sigwaitinfo");
  CT_TS_RESOLVE(real_sigtimedwait, ct_sigtimedwait_fn, "sigtimedwait");
#if defined(__arm__)
  CT_TS_RESOLVE(real_sigtimedwait64, ct_sigtimedwait_fn, "__sigtimedwait64");
  CT_TS_RESOLVE(real_ppoll64, ct_ppoll64_fn, "__ppoll64");
  CT_TS_RESOLVE(real_ppoll64_chk, ct_ppoll64_chk_fn, "__ppoll64_chk");
  CT_TS_RESOLVE(real_pselect64, ct_pselect64_fn, "__pselect64");
  CT_TS_RESOLVE(real_epoll_pwait2_time64, ct_epoll_pwait2_time64_fn,
                "__epoll_pwait2_time64");
#endif
  CT_TS_RESOLVE(real_signalfd, int (*)(int, const sigset_t *, int),
                "signalfd");
}

/* ------------------------------------------------------------------ */
/* Process-wide state.                                                  */

/* Set once the shim's handler is the real disposition. Until then every
 * interposer forwards unchanged. */
static volatile int ct_ts_active = 0;
static void *ct_ts_handler = NULL;

/* The pid whose virtual disposition `ct_ts_primary` is. A task of another
 * pid that runs this image's code shares the parent's memory (a vfork child,
 * a CLONE_VM process) or has a private copy the shim did not see being made
 * (a raw fork in an excluded image); either way it uses a side slot. */
static volatile int ct_ts_owner_pid = 0;

struct ct_ts_disposition {
  volatile unsigned seq;   /* odd while a writer is in the middle */
  struct ct_ts_action action;
};
static struct ct_ts_disposition ct_ts_primary;

/* Writers of any disposition serialise on this word, with every signal
 * blocked so no handler of their own thread can wait for them. */
static volatile int ct_ts_writer_lock = 0;

/* Side slots for tasks that share this memory but are not its owner. */
#define CT_TS_CHILD_SLOTS 32
struct ct_ts_child_disposition {
  volatile int pid;
  struct ct_ts_disposition disposition;
};
static struct ct_ts_child_disposition ct_ts_child_dispositions[CT_TS_CHILD_SLOTS];
static volatile unsigned ct_ts_child_disposition_next = 0;

/* Per-thread virtual state. `tid` names the task the TLS belongs to: a task
 * whose tid differs uses this thread's TLS without owning it (a vfork child,
 * or a CLONE_VM task without CLONE_SETTLS), so it gets a side slot. */
struct ct_ts_thread {
  int tid;
  volatile int vblocked;  /* the trap signal is in the virtual mask */
  volatile int held;      /* an asynchronous delivery waits for unblock */
  volatile int shell_window; /* nesting of shell windows (ct_trapsig_shell_prepare) */
  /* Nesting of waits on the trap signal ("Waits on the trap signal"):
   * trap_wait for one that blocks it for real around the call, stub_wait
   * for a trapped rt_sigtimedwait sent to its resume stub (x86-64). While
   * either is set the thread is out of the forwarding registry. */
  volatile int trap_wait;
  volatile int stub_wait;
  siginfo_t held_info;
};
static __thread struct ct_ts_thread ct_ts_tls
    __attribute__((tls_model("initial-exec")));

struct ct_ts_child_thread {
  volatile int tid;
  struct ct_ts_thread thread;
};
static struct ct_ts_child_thread ct_ts_child_threads[CT_TS_CHILD_SLOTS];
static volatile unsigned ct_ts_child_thread_next = 0;

/* A process-directed delivery held until some thread unblocks. */
static volatile int ct_ts_process_held = 0;
static siginfo_t ct_ts_process_held_info;

/* Threads whose virtual mask blocks the trap signal, for forwarding a
 * process-directed delivery to one that does not. A thread missing from a
 * full table is taken as unblocked; the delivery then reaches it, it finds
 * itself blocked, and holds it for itself, which is still the kernel's
 * behaviour for a thread-directed signal. */
#define CT_TS_BLOCKED_THREADS 128
static volatile int ct_ts_blocked_tids[CT_TS_BLOCKED_THREADS];

/* Per signal: the program's sa_mask for it held the trap signal (stripped
 * before it reached the kernel; restored in what a query returns). */
static volatile unsigned char ct_ts_samask_trap[65];

/* ------------------------------------------------------------------ */

static int ct_ts_gettid(void) { return (int)ct_ts_raw(SYS_gettid, 0, 0, 0, 0, 0, 0); }
static int ct_ts_getpid(void) { return (int)ct_ts_raw(SYS_getpid, 0, 0, 0, 0, 0, 0); }

static void ct_ts_cpu_relax(void) {
#if defined(__x86_64__)
  __asm__ __volatile__("pause");
#else
  __asm__ __volatile__("" ::: "memory");
#endif
}

/* Block every signal (raw), returning the previous mask in `old`. */
static void ct_ts_block_all(unsigned char *old) {
  unsigned char all[CT_KSIGSET_SIZE];
  memset(all, 0xff, sizeof(all));
  ct_ts_raw(SYS_rt_sigprocmask, SIG_SETMASK, (long)all, (long)old,
            CT_KSIGSET_SIZE, 0, 0);
}
static void ct_ts_restore_mask(const unsigned char *old) {
  ct_ts_raw(SYS_rt_sigprocmask, SIG_SETMASK, (long)old, 0, CT_KSIGSET_SIZE,
            0, 0);
}

/* Bounded: a lock word inherited mid-write by a raw fork child is broken
 * rather than waited on forever. */
static void ct_ts_lock(void) {
  for (unsigned long spins = 0;; ++spins) {
    if (__atomic_exchange_n(&ct_ts_writer_lock, 1, __ATOMIC_ACQUIRE) == 0)
      return;
    if (spins > (1ul << 22)) return;
    ct_ts_cpu_relax();
  }
}
static void ct_ts_unlock(void) {
  __atomic_store_n(&ct_ts_writer_lock, 0, __ATOMIC_RELEASE);
}

/* A writer can be preempted in the middle (it blocks signals, not the
 * scheduler), so a reader that keeps finding it there yields rather than
 * spinning, and only takes the action as it stands after the bound: a
 * writer that never finishes is one a raw fork child inherited mid-write. */
#define CT_TS_READ_SPINS 1000
#define CT_TS_READ_TRIES (1 << 16)
static void ct_ts_read_disposition(const struct ct_ts_disposition *d,
                                    struct ct_ts_action *out) {
  for (int tries = 0;; ++tries) {
    unsigned before = __atomic_load_n(&d->seq, __ATOMIC_ACQUIRE);
    if ((before & 1) == 0 || tries > CT_TS_READ_TRIES) {
      memcpy(out, (const void *)&d->action, sizeof(*out));
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      if (__atomic_load_n(&d->seq, __ATOMIC_RELAXED) == before ||
          tries > CT_TS_READ_TRIES)
        return;
    }
    if (tries < CT_TS_READ_SPINS) ct_ts_cpu_relax();
    else ct_ts_raw(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
  }
}

/* The disposition this task reads and writes. */
static struct ct_ts_disposition *ct_ts_disposition_for_task(int create) {
  int pid = ct_ts_getpid();
  if (pid == ct_ts_owner_pid) return &ct_ts_primary;
  for (int i = 0; i < CT_TS_CHILD_SLOTS; ++i)
    if (ct_ts_child_dispositions[i].pid == pid)
      return &ct_ts_child_dispositions[i].disposition;
  if (!create) return &ct_ts_primary; /* reads see the inherited copy */
  /* A new side slot, initialised from the disposition it shares memory
   * with, which is what the kernel copied into the child's handler table. */
  unsigned i = __atomic_fetch_add(&ct_ts_child_disposition_next, 1,
                                  __ATOMIC_RELAXED) % CT_TS_CHILD_SLOTS;
  struct ct_ts_child_disposition *slot = &ct_ts_child_dispositions[i];
  struct ct_ts_action inherited;
  ct_ts_read_disposition(&ct_ts_primary, &inherited);
  slot->pid = 0;
  __atomic_add_fetch(&slot->disposition.seq, 1, __ATOMIC_ACQ_REL);
  memcpy((void *)&slot->disposition.action, &inherited, sizeof(inherited));
  __atomic_add_fetch(&slot->disposition.seq, 1, __ATOMIC_ACQ_REL);
  __atomic_store_n(&slot->pid, pid, __ATOMIC_RELEASE);
  return &slot->disposition;
}

static int ct_ts_settls_take(int tid);
static void ct_ts_note_blocked_tid(int tid, int blocked);

/* The virtual thread state of the calling task. */
static struct ct_ts_thread *ct_ts_thread_for_task(void) {
  int tid = ct_ts_gettid();
  /* Only a thread of the owning process claims an unclaimed TLS: a vfork
   * child of a thread that has not called in yet runs on that thread's TLS,
   * and claiming it would leave the parent on a side slot once the child
   * has gone. */
  if (ct_ts_tls.tid == 0 && ct_ts_getpid() == ct_ts_owner_pid) {
    ct_ts_tls.tid = tid;
    /* A raw clone that gave this thread a TLS of its own: the kernel gave
     * it its creator's mask (see "A raw clone with a TLS of its own"). */
    if (ct_ts_settls_take(tid)) {
      ct_ts_tls.vblocked = 1;
      ct_ts_note_blocked_tid(tid, 1);
    }
  }
  if (ct_ts_tls.tid == tid) return &ct_ts_tls;
  for (int i = 0; i < CT_TS_CHILD_SLOTS; ++i)
    if (ct_ts_child_threads[i].tid == tid)
      return &ct_ts_child_threads[i].thread;
  unsigned i = __atomic_fetch_add(&ct_ts_child_thread_next, 1,
                                  __ATOMIC_RELAXED) % CT_TS_CHILD_SLOTS;
  struct ct_ts_child_thread *slot = &ct_ts_child_threads[i];
  slot->tid = 0;
  slot->thread.tid = tid;
  /* The kernel gave the child a copy of its creator's mask: on its
   * creator's TLS when it runs there, through the clone table when the clone
   * gave it a TLS of its own. */
  slot->thread.vblocked = ct_ts_settls_take(tid) ? 1 : ct_ts_tls.vblocked;
  slot->thread.held = 0;
  /* A reused slot must not carry a window its previous task opened. */
  slot->thread.shell_window = 0;
  slot->thread.trap_wait = 0;
  slot->thread.stub_wait = 0;
  __atomic_store_n(&slot->tid, tid, __ATOMIC_RELEASE);
  return &slot->thread;
}

static void ct_ts_note_blocked_tid(int tid, int blocked) {
  for (int i = 0; i < CT_TS_BLOCKED_THREADS; ++i) {
    if (ct_ts_blocked_tids[i] == tid) {
      if (!blocked) __atomic_store_n(&ct_ts_blocked_tids[i], 0, __ATOMIC_RELEASE);
      return;
    }
  }
  if (!blocked) return;
  for (int i = 0; i < CT_TS_BLOCKED_THREADS; ++i) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&ct_ts_blocked_tids[i], &expected, tid, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      return;
  }
}

static int ct_ts_tid_blocked(int tid) {
  for (int i = 0; i < CT_TS_BLOCKED_THREADS; ++i)
    if (__atomic_load_n(&ct_ts_blocked_tids[i], __ATOMIC_ACQUIRE) == tid)
      return 1;
  return 0;
}

static void ct_ts_run_held(struct ct_ts_thread *t);
static void ct_ts_complete_unissued_wait(struct ct_ts_thread *t,
    void *ucontext);
static int ct_ts_wait_set_has_trap(const void *set);
static int ct_ts_wait_set_trap_state(const void *set);
static long ct_ts_trap_wait_raw(long nr, const long *args, int in_handler);

/* Whether a thread belongs in the forwarding registry: it blocks the trap
 * signal and is not waiting on it. A thread inside a wait on the trap
 * signal is a recipient of a process-directed delivery, as the kernel
 * wakes a thread whose wait takes the signal, blocked or not
 * (kernel/signal.c, wants_signal: do_sigtimedwait clears the waited set
 * from the thread's blocked mask while it sleeps). */
static int ct_ts_listed(const struct ct_ts_thread *t) {
  return t->vblocked && t->trap_wait == 0 && t->stub_wait == 0;
}
static void ct_ts_relist(struct ct_ts_thread *t) {
  if (t == &ct_ts_tls) ct_ts_note_blocked_tid(t->tid, ct_ts_listed(t));
}

/* Whether the calling task has a trap signal pending in the program's
 * view: a delivery held for this thread, or one held for the process
 * (1: held, 2: being handed to a thread that unblocked it). The kernel
 * never has one pending: the real mask never blocks it. */
static int ct_ts_holds_delivery(const struct ct_ts_thread *t) {
  return t->held || __atomic_load_n(&ct_ts_process_held, __ATOMIC_ACQUIRE) != 0;
}

/* Change the calling task's virtual trap bit. Unblocking runs a held
 * delivery, as the kernel delivers a pending signal when it is unblocked. */
static void ct_ts_set_vblocked(struct ct_ts_thread *t, int blocked) {
  int was = t->vblocked;
  t->vblocked = blocked;
  if (was != blocked) ct_ts_relist(t);
  if (was && !blocked) ct_ts_run_held(t);
}

/* ct_ts_set_vblocked for a caller inside the shim's trap handler. A held
 * delivery that the change makes deliverable is re-queued with the trap
 * signal blocked for real, so the kernel delivers it when the handler's
 * rt_sigreturn installs the interrupted context's mask (which never blocks
 * the signal): in the program's own context, at the instruction after its
 * system call, which is where the kernel delivers a pending signal that a
 * call unblocks. Queued without that block, it would be delivered at once,
 * nested in the shim's handler, and the program's handler would be given
 * the shim's context. The block lasts only until that rt_sigreturn; the
 * handler reaches no patched site in between. */
static void ct_ts_block_trap_until_return(void) {
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  ct_kmask_set_trap(one, 1);
  ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, (long)one, 0, CT_KSIGSET_SIZE, 0,
            0);
}

static void ct_ts_set_vblocked_in_handler(struct ct_ts_thread *t,
                                          int blocked) {
  if (t->vblocked && !blocked &&
      (t->held || __atomic_load_n(&ct_ts_process_held, __ATOMIC_ACQUIRE) == 1))
    ct_ts_block_trap_until_return();
  ct_ts_set_vblocked(t, blocked);
}

/* The real flags of the shim's handler for a virtual disposition. */
static int ct_ts_real_flags(const struct ct_ts_action *virt) {
  int flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
  if (virt->handler == (void *)SIG_DFL || virt->handler == (void *)SIG_IGN ||
      (virt->flags & SA_RESTART))
    flags |= SA_RESTART;
  return flags;
}

static void ct_ts_install_real(int flags) {
  if (real_sigaction == NULL) return;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))ct_ts_handler;
  sa.sa_flags = flags;
  sigemptyset(&sa.sa_mask);
  real_sigaction(CT_TRAP_SIGNAL, &sa, NULL);
}

/* Replace the calling task's virtual disposition; returns the old one. */
static void ct_ts_write_disposition(const struct ct_ts_action *next,
                                    struct ct_ts_action *old) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  struct ct_ts_disposition *d = ct_ts_disposition_for_task(next != NULL);
  ct_ts_lock();
  if (old != NULL) memcpy(old, (const void *)&d->action, sizeof(*old));
  if (next != NULL) {
    int before = ct_ts_real_flags(&d->action);
    __atomic_add_fetch(&d->seq, 1, __ATOMIC_ACQ_REL);
    memcpy((void *)&d->action, next, sizeof(*next));
    __atomic_add_fetch(&d->seq, 1, __ATOMIC_ACQ_REL);
    int after = ct_ts_real_flags(&d->action);
    /* A child sharing memory has its own handler table, so this writes the
     * child's real disposition, not the parent's. */
    if (before != after) ct_ts_install_real(after);
  }
  ct_ts_unlock();
  ct_ts_restore_mask(saved);
}

/* ------------------------------------------------------------------ */
/* Changes the shim did not see.                                        */
/*
 * The shim never leaves the trap signal's real disposition other than its
 * handler, nor the signal really blocked while program code runs (only
 * inside a call that runs none: a shell window, a wait on the trap signal,
 * an exec). A raw rt_sigaction or rt_sigprocmask that no scan had patched
 * yet can still have done either: an image the program scan excludes is
 * patched only once the process has a patched site (linux_preload_runtime,
 * "THE TRAP SIGNAL'S GUARD"), and its calls before that went straight to the
 * kernel. Wherever the program reads or changes the trap signal's state, the
 * real state is checked first, and such a change is taken into the virtual
 * view and undone for real, as activation takes what was in place before
 * it: what the program reads back is then what the kernel would have shown
 * it without the shim. */

/* How many of the owner's threads are between ct_trapsig_exec_prepare and
 * the exec, with a virtual SIG_IGN applied to the real disposition so that
 * the new image inherits it. That SIG_IGN is the shim's own, not a change to
 * adopt: reinstalling the handler under it would hand the new image SIG_DFL.
 * A successful exec replaces the process, so the count only ever goes back
 * down on a failed one (ct_trapsig_exec_failed). */
static volatile int ct_ts_exec_ignoring;

/* A real trap disposition that is not the shim's handler becomes the owner's
 * virtual disposition (the program's latest action), and the shim's handler
 * is installed again. Under the writer lock, so a program sigaction made
 * meanwhile is not overwritten by a stale read. */
static void ct_ts_adopt_real_disposition(void) {
  if (!ct_ts_active || ct_ts_handler == NULL ||
      ct_ts_getpid() != ct_ts_owner_pid)
    return;
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_lock();
  struct ct_ksigaction k;
  memset(&k, 0, sizeof(k));
  if (!ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, CT_TRAP_SIGNAL, 0, (long)&k,
                              CT_KSIGSET_SIZE, 0, 0)) &&
      k.handler != ct_ts_handler &&
      !(k.handler == (void *)SIG_IGN &&
        __atomic_load_n(&ct_ts_exec_ignoring, __ATOMIC_ACQUIRE) > 0)) {
    struct ct_ts_disposition *d = &ct_ts_primary;
    struct ct_ts_action next;
    memset(&next, 0, sizeof(next));
    next.handler = k.handler;
    next.flags = (int)k.flags;
    next.restorer = k.restorer;
    memcpy(next.mask, k.mask, sizeof(next.mask));
    __atomic_add_fetch(&d->seq, 1, __ATOMIC_ACQ_REL);
    memcpy((void *)&d->action, &next, sizeof(next));
    __atomic_add_fetch(&d->seq, 1, __ATOMIC_ACQ_REL);
    ct_ts_install_real(ct_ts_real_flags(&next));
  }
  ct_ts_unlock();
  ct_ts_restore_mask(saved);
}

/* `real_mask` is the calling thread's real mask (8 bytes, the kernel's).
 * When it blocks the trap signal outside a block the shim made itself, the
 * block becomes the thread's virtual one and the real one is lifted.
 * Returns whether it did. */
static int ct_ts_adopt_real_block(struct ct_ts_thread *t,
                                  const unsigned char *real_mask) {
  if (!ct_kmask_has_trap(real_mask)) return 0;
  if (t->shell_window > 0 || t->trap_wait > 0 || t->stub_wait > 0) return 0;
  ct_ts_set_vblocked(t, 1);
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  ct_kmask_set_trap(one, 1);
  ct_ts_raw(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)one, 0, CT_KSIGSET_SIZE, 0,
            0);
  return 1;
}

/* The virtual trap bit after `how` with a set whose trap bit is `bit`
 * (set_given 0: a query), from `old_v`. */
static int ct_ts_next_vblocked(int how, int set_given, int bit, int old_v) {
  if (!set_given) return old_v;
  if (how == SIG_BLOCK) return old_v || bit;
  if (how == SIG_UNBLOCK) return old_v && !bit;
  if (how == SIG_SETMASK) return bit;
  return old_v;
}

/* ------------------------------------------------------------------ */
/* Delivery to the virtual disposition.                                 */

CT_TS_HIDDEN void ct_trapsig_die(int signum) {
  /* Restore the real default and re-raise: the process ends with the
   * signal, as it would have without the shim. The signal is unblocked
   * (it is never blocked for real), so the tgkill below is delivered
   * before it returns. */
  if (real_sigaction != NULL) {
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    real_sigaction(signum, &dfl, NULL);
  } else {
    struct ct_ksigaction k;
    memset(&k, 0, sizeof(k));
    ct_ts_raw(SYS_rt_sigaction, signum, (long)&k, 0, CT_KSIGSET_SIZE, 0, 0);
  }
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  one[(signum - 1) / 8] = (unsigned char)(1u << ((signum - 1) % 8));
  ct_ts_raw(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)one, 0, CT_KSIGSET_SIZE, 0,
            0);
  ct_ts_raw(SYS_tgkill, ct_ts_getpid(), ct_ts_gettid(), signum, 0, 0, 0);
  /* A default action that does not end the process (it cannot happen for
   * SIGTRAP or SIGILL) leaves the handler table at the default; returning
   * is all that is left. */
}

/* Call the program's handler as the kernel would: with its own sa_mask
 * added to the virtual mask, the trap signal itself added unless
 * SA_NODEFER, SA_RESETHAND honoured, and the virtual mask in the context
 * it is given. Its changes to the context take effect at rt_sigreturn. */
static void ct_ts_call_handler(struct ct_ts_thread *t,
                                const struct ct_ts_action *act, int signum,
                                siginfo_t *info, void *ucontext) {
  ucontext_t *uc = (ucontext_t *)ucontext;
  int saved = t->vblocked;
  if (act->flags & SA_RESETHAND) {
    struct ct_ts_action dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.handler = (void *)SIG_DFL;
    ct_ts_write_disposition(&dfl, NULL);
  }
  /* The program's view of the context: the mask it will return to. */
  if (uc != NULL)
    ct_kmask_set_trap((unsigned char *)&uc->uc_sigmask, saved);
  /* The other signals of its sa_mask are blocked for real (the shim's own
   * real sa_mask is empty); rt_sigreturn restores the context's mask. */
  unsigned char block[CT_KSIGSET_SIZE];
  memcpy(block, act->mask, sizeof(block));
  ct_kmask_set_trap(block, 0);
  ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, (long)block, 0, CT_KSIGSET_SIZE, 0,
            0);
  int during = saved || ct_kmask_has_trap(act->mask) ||
                (act->flags & SA_NODEFER) == 0;
  /* Not through ct_ts_set_vblocked: nothing held can become deliverable by
   * blocking, and the registry is updated below. */
  t->vblocked = during;
  if (t == &ct_ts_tls && during != saved) ct_ts_note_blocked_tid(t->tid, during);
  if (act->flags & SA_SIGINFO)
    ((void (*)(int, siginfo_t *, void *))act->handler)(signum, info, ucontext);
  else
    ((void (*)(int))act->handler)(signum);
  /* Back from the handler: the mask the kernel restores is the context's,
   * which the handler may have changed. Its trap bit is the virtual one;
   * the real mask never carries it. */
  int after = saved;
  if (uc != NULL) {
    after = ct_kmask_has_trap((const unsigned char *)&uc->uc_sigmask);
    ct_kmask_set_trap((unsigned char *)&uc->uc_sigmask, 0);
  }
  t->vblocked = after;
  if (t == &ct_ts_tls && after != during) ct_ts_note_blocked_tid(t->tid, after);
  /* A delivery held while the handler blocked the signal runs once the
   * handler has returned, which is when the kernel would deliver it. */
  if (!after && t->held) ct_ts_run_held(t);
}

/* Hand a process-directed delivery the calling thread blocks to a thread
 * whose virtual mask allows it (tgkill, as the spec says), or hold it for
 * the process until one does. */
static void ct_ts_forward_process_delivery(const siginfo_t *info) {
  int self = ct_ts_gettid();
  int pid = ct_ts_getpid();
  long fd = ct_ts_raw(SYS_openat, AT_FDCWD, (long)"/proc/self/task",
                      O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
  if (!ct_ts_failed(fd)) {
    char buf[512];
    for (;;) {
      long n = ct_ts_raw(SYS_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0);
      if (n <= 0) break;
      for (long off = 0; off < n;) {
        struct {
          unsigned long long ino;
          long long off;
          unsigned short reclen;
          unsigned char type;
          char name[];
        } *entry = (void *)(buf + off);
        int tid = 0;
        for (const char *p = entry->name; *p >= '0' && *p <= '9'; ++p)
          tid = tid * 10 + (*p - '0');
        off += entry->reclen;
        if (tid <= 0 || tid == self || ct_ts_tid_blocked(tid)) continue;
        if (!ct_ts_failed(ct_ts_raw(SYS_tgkill, pid, tid, CT_TRAP_SIGNAL, 0, 0,
                                    0))) {
          ct_ts_raw(SYS_close, fd, 0, 0, 0, 0, 0);
          return;
        }
      }
    }
    ct_ts_raw(SYS_close, fd, 0, 0, 0, 0, 0);
  }
  if (__atomic_load_n(&ct_ts_process_held, __ATOMIC_ACQUIRE) == 0) {
    memcpy(&ct_ts_process_held_info, info, sizeof(*info));
    __atomic_store_n(&ct_ts_process_held, 1, __ATOMIC_RELEASE);
  }
}

/* Deliver what the calling task holds, now that it does not block it: the
 * held siginfo is queued to this thread again (rt_tgsigqueueinfo keeps the
 * original si_code and sender), and since the real mask never blocks the
 * signal the kernel delivers it to the shim's handler before the call
 * returns. */
static void ct_ts_run_held(struct ct_ts_thread *t) {
  if (t->vblocked) return;
  siginfo_t info;
  if (t->held) {
    memcpy(&info, &t->held_info, sizeof(info));
    t->held = 0;
    ct_ts_raw(SYS_rt_tgsigqueueinfo, ct_ts_getpid(), ct_ts_gettid(),
              CT_TRAP_SIGNAL, (long)&info, 0, 0);
  }
  if (t->vblocked) return;
  int expected = 1;
  if (__atomic_load_n(&ct_ts_process_held, __ATOMIC_ACQUIRE) &&
      __atomic_compare_exchange_n(&ct_ts_process_held, &expected, 2, 0,
                                  __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
    memcpy(&info, &ct_ts_process_held_info, sizeof(info));
    __atomic_store_n(&ct_ts_process_held, 0, __ATOMIC_RELEASE);
    ct_ts_raw(SYS_rt_tgsigqueueinfo, ct_ts_getpid(), ct_ts_gettid(),
              CT_TRAP_SIGNAL, (long)&info, 0, 0);
  }
}

/* A trap that is not at a patched site. Returns CT_TRAPSIG_DIE when the
 * process must end with the signal (the caller flushes, then calls
 * ct_trapsig_die), CT_TRAPSIG_INACTIVE when the virtualisation is not
 * active (the caller keeps its old behaviour). */
CT_TS_HIDDEN int ct_trapsig_deliver(int signum, siginfo_t *info,
                                    void *ucontext) {
  if (!ct_ts_active || signum != CT_TRAP_SIGNAL) return CT_TRAPSIG_INACTIVE;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  struct ct_ts_action act;
  ct_ts_read_disposition(ct_ts_disposition_for_task(0), &act);
  /* si_code > 0: raised by the kernel for an instruction (a synchronous
   * trap). Not positive: SI_USER, SI_TKILL, SI_QUEUE, SI_TIMER, ... */
  int synchronous = info != NULL && info->si_code > 0;
  /* The kernel forces the default action on a synchronous trap that is
   * ignored or blocked. */
  if (synchronous && (act.handler == (void *)SIG_DFL ||
                      act.handler == (void *)SIG_IGN || t->vblocked))
    return CT_TRAPSIG_DIE;
  /* An asynchronous delivery the virtual mask blocks stays pending whatever
   * the disposition: the kernel neither ignores nor acts on a blocked
   * signal, and the disposition in force when it is unblocked decides
   * (ct_ts_run_held re-queues it then). */
  if (!t->vblocked) {
    if (act.handler == (void *)SIG_DFL) return CT_TRAPSIG_DIE;
    if (act.handler == (void *)SIG_IGN) return CT_TRAPSIG_HANDLED;
  }
  if (t->vblocked) {
    if (info != NULL && info->si_code == SI_TKILL) {
      if (!t->held) {
        memcpy(&t->held_info, info, sizeof(*info));
        t->held = 1;
      }
    } else if (info != NULL) {
      ct_ts_forward_process_delivery(info);
    }
    /* Interrupted at a trapped rt_sigtimedwait whose `syscall` has not run:
     * the call takes what is now held. */
    ct_ts_complete_unissued_wait(t, ucontext);
    return CT_TRAPSIG_HANDLED;
  }
  ct_ts_call_handler(t, &act, signum, info, ucontext);
  return CT_TRAPSIG_HANDLED;
}

/* ------------------------------------------------------------------ */
/* Activation.                                                          */

/* Defined with the thread-attribute table below. */
static volatile int ct_ts_attr_lock;
/* Defined with the shell windows below. */
static volatile int ct_ts_win_lock;
static void ct_ts_win_lock_take(void);
static void ct_ts_win_lock_drop(void);
static void ct_ts_win_adopt(void);

/* Strip the trap signal from the sa_mask of every real handler that holds
 * it, keeping it in what a query returns (ct_ts_samask_trap). Such a handler
 * was installed without the interposers: before activation, or by a raw
 * rt_sigaction the shim had not patched yet (ct_trapsig_resync). The
 * kernel's own struct is read and written back, so the handler, flags and
 * restorer stay exactly as they were. The read and the write back are one
 * step under ct_ts_win_lock, which the owner's interposed rt_sigaction also
 * holds (ct_ts_win_rt_sigaction): ct_trapsig_resync runs while other threads
 * run, and an action a thread installed between the two would otherwise be
 * overwritten by the stale one read before it. */
static void ct_ts_strip_samasks(void) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  for (int sig = 1; sig <= 64; ++sig) {
    if (sig == CT_TRAP_SIGNAL || sig == SIGKILL || sig == SIGSTOP) continue;
    struct ct_ksigaction k;
    if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                CT_KSIGSET_SIZE, 0, 0)))
      continue;
    if (k.handler == (void *)SIG_DFL || k.handler == (void *)SIG_IGN ||
        !ct_kmask_has_trap(k.mask))
      continue;
    ct_kmask_set_trap(k.mask, 0);
    if (!ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, (long)&k, 0,
                                CT_KSIGSET_SIZE, 0, 0)))
      ct_ts_samask_trap[sig] = 1;
  }
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
}

static void ct_ts_atfork_child(void) {
  /* A fork child has a private copy: it owns it from now on. */
  ct_ts_owner_pid = ct_ts_getpid();
  ct_ts_tls.tid = ct_ts_gettid();
  ct_ts_writer_lock = 0;
  /* The attribute table's lock too: a fork made while another thread held
   * it would otherwise leave the child's pthread_attr_* spinning forever. */
  ct_ts_attr_lock = 0;
  ct_ts_win_lock = 0;
  /* Only the forking thread is copied, and it was not inside an exec. */
  ct_ts_exec_ignoring = 0;
  if (ct_ts_primary.seq & 1) ct_ts_primary.seq++;
  /* A fork child starts with no pending signals (fork(2)), so nothing the
   * parent held is the child's to deliver. */
  ct_ts_tls.held = 0;
  ct_ts_process_held = 0;
  for (int i = 0; i < CT_TS_BLOCKED_THREADS; ++i) ct_ts_blocked_tids[i] = 0;
  if (ct_ts_tls.vblocked) ct_ts_blocked_tids[0] = ct_ts_tls.tid;
}

/* Called by the runtime just before it installs `handler` as the real trap
 * disposition. Adopts what the image inherited (an exec carries the
 * program's mask and a SIG_IGN across; anything else is a handler or
 * SIG_DFL) as the initial virtual state. */
CT_TS_HIDDEN void ct_trapsig_activate(void *handler) {
  ct_trapsig_prime();
  if (real_sigaction == NULL) return;
  struct sigaction current;
  memset(&current, 0, sizeof(current));
  if (real_sigaction(CT_TRAP_SIGNAL, NULL, &current) != 0) return;
  ct_ts_handler = handler;
  ct_ts_owner_pid = ct_ts_getpid();
  ct_ts_action_from_libc((struct ct_ts_action *)&ct_ts_primary.action,
                          &current);
  unsigned char mask[CT_KSIGSET_SIZE];
  memset(mask, 0, sizeof(mask));
  ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)mask, CT_KSIGSET_SIZE, 0,
            0);
  ct_ts_tls.tid = ct_ts_gettid();
  ct_ts_tls.vblocked = ct_kmask_has_trap(mask);
  if (ct_ts_tls.vblocked) ct_ts_note_blocked_tid(ct_ts_tls.tid, 1);
  /* Handlers installed before activation (by a library constructor that ran
   * before the shim's, or before a late scan) never went through the
   * interposers: strip the trap signal from their sa_mask now, keeping it in
   * what a query returns. */
  ct_ts_strip_samasks();
  pthread_atfork(NULL, NULL, ct_ts_atfork_child);
}

/* Called once the handler is installed: the real flags follow the virtual
 * disposition, and the signal is unblocked for real. */
CT_TS_HIDDEN void ct_trapsig_installed(void) {
  if (ct_ts_handler == NULL) return;
  ct_ts_install_real(ct_ts_real_flags((const struct ct_ts_action *)&ct_ts_primary.action));
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  ct_kmask_set_trap(one, 1);
  ct_ts_raw(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)one, 0, CT_KSIGSET_SIZE, 0,
            0);
  __atomic_store_n(&ct_ts_active, 1, __ATOMIC_RELEASE);
  /* Handlers installed before activation go behind the stub as if set now
   * (see "Handlers given a context"). Only once the interposers are live,
   * so that a query never reads the stub back. */
  ct_ts_win_adopt();
}

/* Called by the runtime after it has patched the raw syscalls of images the
 * scan used to exclude, and before it patches the first site of a process
 * (and again after every later scan): whatever such an image changed by a
 * raw system call before its sites were patched never went through the
 * interposers, so it is taken into the virtual view now, as activation takes
 * what was in place before it.
 *
 *   - A real trap disposition that is not the shim's handler was installed
 *     by such a call: it becomes the program's virtual disposition (its
 *     latest action, which a query returns and a stray trap is delivered
 *     to), and the shim's handler is installed again.
 *   - The calling thread's real mask blocking the trap signal becomes its
 *     virtual block, and the signal is unblocked for real.
 *   - A handler whose sa_mask holds the trap signal has it stripped
 *     (ct_ts_strip_samasks), and the actions installed meanwhile are recorded
 *     as the program's latest, with an SA_SIGINFO handler put behind the stub
 *     (ct_ts_win_adopt).
 *
 * Another thread's real mask cannot be changed from here; the runtime reads
 * it from /proc before the first site of a process is patched and patches
 * nothing while one blocks the signal. Only the owner of the shim's state
 * resyncs: a task sharing its memory (a vfork child) has state of its own. */
CT_TS_HIDDEN void ct_trapsig_resync(void) {
  if (!ct_ts_active || ct_ts_handler == NULL) return;
  if (ct_ts_getpid() != ct_ts_owner_pid) return;
  ct_ts_adopt_real_disposition();
  unsigned char mask[CT_KSIGSET_SIZE];
  memset(mask, 0, sizeof(mask));
  if (!ct_ts_failed(ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)mask,
                              CT_KSIGSET_SIZE, 0, 0)))
    (void)ct_ts_adopt_real_block(ct_ts_thread_for_task(), mask);
  ct_ts_strip_samasks();
  ct_ts_win_adopt();
}

/* The flags the runtime installs the handler with. */
CT_TS_HIDDEN int ct_trapsig_handler_flags(void) {
  return SA_ONSTACK | SA_NODEFER | SA_RESTART;
}

/* ------------------------------------------------------------------ */
/* Raw forms: rt_sigaction, rt_sigprocmask and the mask-taking waits,    */
/* reached through syscall(2) or a trapped inline site. Returns 1 when   */
/* the call was handled here, with the kernel-convention result in       */
/* `*result`; 0 to let the caller issue it unchanged.                    */

/* A PROGRAM POINTER IS COPIED THROUGH THE KERNEL (architecture.md, "A
 * program pointer is copied through the kernel"). The shim never
 * dereferences a program pointer the kernel would refuse; it returns the
 * kernel's error. A bad pointer then fails the call with EFAULT, as the
 * kernel's own copy would, instead of faulting inside the shim (where a
 * trapped call runs in its signal handler). process_vm_readv /
 * process_vm_writev on the calling process always pass the kernel's access
 * check (the caller and the target are the same thread group; ptrace(2)
 * "Ptrace access mode checking"). Where a seccomp filter refuses them, the
 * copy goes through a pipe made for it (`ct_kernel_copy`). Returns 0,
 * -EFAULT, or CT_COPY_UNCHECKED when no copy could be made; a caller that
 * treats any non-zero answer as EFAULT is the fail-closed choice. */
#define CT_COPY_UNCHECKED 1 /* == the runtime's CT_KCOPY_UNCHECKED */

/* Defined in linux_preload_runtime.nim's C, for every architecture: the
 * copy through a pipe made for it, its checks, and its loss report. */
extern long ct_kernel_copy(void *to, const void *from, unsigned long n)
    __attribute__((visibility("hidden")));
extern long ct_kernel_copy_unreported(void *to, const void *from,
                                      unsigned long n)
    __attribute__((visibility("hidden")));

static long ct_ts_copy_in(void *dst, const void *src, size_t n) {
  struct iovec local = {dst, n};
  struct iovec remote = {(void *)src, n};
  long r = ct_ts_raw(SYS_process_vm_readv, ct_ts_getpid(), (long)&local, 1,
                      (long)&remote, 1, 0);
  if (r == (long)n) return 0;
  if (r >= 0 || r == -EFAULT) return -EFAULT; /* a partial copy too */
  return ct_kernel_copy(dst, src, n);
}
static long ct_ts_copy_out(void *dst, const void *src, size_t n) {
  struct iovec local = {(void *)src, n};
  struct iovec remote = {dst, n};
  long r = ct_ts_raw(SYS_process_vm_writev, ct_ts_getpid(), (long)&local, 1,
                      (long)&remote, 1, 0);
  if (r == (long)n) return 0;
  if (r >= 0 || r == -EFAULT) return -EFAULT;
  return ct_kernel_copy(dst, src, n);
}

/* ------------------------------------------------------------------ */
/* Shell windows, and handlers given a context.                         */
/*
 * HANDLERS GIVEN A CONTEXT. A handler installed with SA_SIGINFO is given
 * the interrupted context, and the mask it leaves in that context's
 * uc_sigmask is the mask its rt_sigreturn installs on the thread. The
 * kernel built that context with the real mask, which never carries the
 * trap signal, and installs whatever trap bit the handler leaves there as a
 * real block. So the owner's SA_SIGINFO handlers stand behind
 * ct_ts_win_stub for as long as they are installed (ct_ts_win_wraps, and
 * ct_ts_win_adopt for those installed before activation), and the stub
 * calls them through ct_ts_call_with_context: the context shows the
 * thread's virtual trap bit when the handler starts, the bit it holds when
 * the handler returns becomes the thread's virtual bit, and the real bit is
 * put back before rt_sigreturn. A handler without SA_SIGINFO is given no
 * context (sigaction(2)), so it stands behind the stub only during a
 * window. A handler that leaves by siglongjmp never returns to the stub;
 * the jump restores its own mask ("Saved masks"). One that ends with an
 * inline rt_sigreturn has the bit moved by ct_trapsig_before_sigreturn,
 * from the context the stub gave it.
 *
 * SHELL WINDOWS.
 * system, popen and wordexp run with the trap signal blocked for real (see
 * ct_trapsig_shell_prepare), and system and wordexp for as long as they wait
 * for the shell. A handler for another signal that runs on that thread then
 * starts with the trap signal blocked, and a patched site it reaches would be
 * fatal. So for the length of a window every program handler is installed
 * for real behind ct_ts_win_stub, which unblocks the trap signal for the
 * handler's run when it is on a thread inside a window (its rt_sigreturn
 * restores the window's mask) and then calls the program's handler as the
 * kernel would have. The program's action is kept in ct_ts_win[sig] (a
 * seqlock, read by the stub) and is what every query returns; the window's
 * end puts it back wherever the stub is still installed, except in front of
 * an SA_SIGINFO handler, which the stub always stands in front of. The owner records
 * every action it sets there, window or not, so ct_ts_win[sig] is always
 * its latest, which is what tells the kernel's reset of a stub apart from a
 * SIG_DFL the program set (ct_ts_win_is_reset). Writers hold
 * ct_ts_win_lock with every signal blocked, so no handler of their own
 * thread can wait on them.
 *
 * A task that shares the owner's memory without being the owner (a vfork
 * child) installs its actions as given: its handler table is its own, and
 * the stubs it inherited read the parent's actions, which are the ones it
 * inherited.
 *
 * The stub's action is the program's with SA_SIGINFO added. An SA_RESETHAND
 * action delivered during a window leaves the kernel at SIG_DFL with the
 * stub's flags, so before it calls the program's handler the stub puts back
 * the flags the kernel would have kept without it (ct_ts_win_reset_flags).
 */

struct ct_ts_win_entry {
  volatile unsigned seq;
  struct ct_ksigaction act;
};
static struct ct_ts_win_entry ct_ts_win[65];
static volatile int ct_ts_win_count = 0; /* windows open in the process */
static volatile int ct_ts_win_lock = 0;

static void ct_ts_win_lock_take(void) {
  for (unsigned long spins = 0;; ++spins) {
    if (__atomic_exchange_n(&ct_ts_win_lock, 1, __ATOMIC_ACQUIRE) == 0)
      return;
    if (spins > (1ul << 22)) return; /* inherited mid-write: broken */
    ct_ts_cpu_relax();
  }
}
static void ct_ts_win_lock_drop(void) {
  __atomic_store_n(&ct_ts_win_lock, 0, __ATOMIC_RELEASE);
}

static void ct_ts_win_store(int sig, const struct ct_ksigaction *act) {
  struct ct_ts_win_entry *e = &ct_ts_win[sig];
  __atomic_add_fetch(&e->seq, 1, __ATOMIC_ACQ_REL);
  memcpy((void *)&e->act, act, sizeof(*act));
  __atomic_add_fetch(&e->seq, 1, __ATOMIC_ACQ_REL);
}

static void ct_ts_win_load(int sig, struct ct_ksigaction *out) {
  const struct ct_ts_win_entry *e = &ct_ts_win[sig];
  for (int tries = 0;; ++tries) {
    unsigned before = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
    if ((before & 1) == 0 || tries > CT_TS_READ_TRIES) {
      memcpy(out, (const void *)&e->act, sizeof(*out));
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      if (__atomic_load_n(&e->seq, __ATOMIC_RELAXED) == before ||
          tries > CT_TS_READ_TRIES)
        return;
    }
    if (tries < CT_TS_READ_SPINS) ct_ts_cpu_relax();
    else ct_ts_raw(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
  }
}

static int ct_ts_win_function(const void *handler) {
  return handler != (void *)SIG_DFL && handler != (void *)SIG_IGN;
}

/* Whether a real action (handler, flags, restorer) is the SIG_DFL the
 * kernel leaves when an SA_RESETHAND stub fires, given `prog`, the program's
 * own latest action for the signal (ct_ts_win holds it for the owner whether
 * or not a window is open). That reset is recognised by its exact shape:
 * SIG_DFL with SA_SIGINFO and SA_RESETHAND and the program's restorer, while
 * the program's latest action is a handler with SA_RESETHAND and without
 * SA_SIGINFO. A SIG_DFL the program installs itself is its latest action,
 * so it never matches; neither does the reset of a handler the program gave
 * SA_SIGINFO, whose flags are the program's already. */
static int ct_ts_win_is_reset(const struct ct_ksigaction *prog,
                              const void *handler, unsigned long flags,
                              const void *restorer) {
  const unsigned long reset = SA_SIGINFO | SA_RESETHAND;
  if (handler != (void *)SIG_DFL || (flags & reset) != reset) return 0;
  return ct_ts_win_function(prog->handler) &&
    (prog->flags & reset) == SA_RESETHAND && prog->restorer == restorer;
}

/* The kernel reset an SA_RESETHAND stub to SIG_DFL and kept the stub's
 * flags (SA_SIGINFO added): put back the program's, which is what the kernel
 * would hold without the stub. Only while the action still has the shape of
 * that reset against the program's latest action (ct_ts_win_is_reset): a
 * program that installed another action meanwhile keeps it, even one of the
 * same shape. The kernel's reset and this repair are not one step; a query
 * made between the two reads the program's flags all the same
 * (ct_ts_win_view). Called from ct_ts_win_stub, so only raw syscalls, under
 * ct_ts_win_lock with every signal blocked like every other writer. */
static void ct_ts_win_reset_flags(int sig) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  struct ct_ksigaction k, prog;
  ct_ts_win_load(sig, &prog);
  if (!ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                              CT_KSIGSET_SIZE, 0, 0)) &&
      ct_ts_win_is_reset(&prog, k.handler, k.flags, k.restorer)) {
    struct ct_ksigaction dfl;
    memcpy(&dfl, &prog, sizeof(dfl));
    dfl.handler = (void *)SIG_DFL;
    ct_ts_raw(SYS_rt_sigaction, sig, (long)&dfl, 0, CT_KSIGSET_SIZE, 0, 0);
  }
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
}

/* Call an SA_SIGINFO handler of the program with the program's view of the
 * context it is given, and take the mask it leaves there as the mask its
 * thread returns to (see "Handlers given a context" above). The real trap
 * bit of the context, which its rt_sigreturn installs, is put back as the
 * kernel recorded it: clear outside a shell window, set on a thread inside
 * one, whose block must outlast the handler. */
static void ct_ts_call_with_context(struct ct_ts_thread *t,
                                    const struct ct_ksigaction *a, int sig,
                                    siginfo_t *info, void *ucontext) {
  void (*handler)(int, siginfo_t *, void *) =
      (void (*)(int, siginfo_t *, void *))a->handler;
  ucontext_t *uc = (ucontext_t *)ucontext;
  if (uc == NULL || !ct_ts_active) {
    handler(sig, info, ucontext);
    return;
  }
  unsigned char *mask = (unsigned char *)&uc->uc_sigmask;
  int real_bit = ct_kmask_has_trap(mask);
  ct_kmask_set_trap(mask, t->vblocked);
  handler(sig, info, ucontext);
  int after = ct_kmask_has_trap(mask);
  ct_kmask_set_trap(mask, real_bit);
  /* What the handler did to the thread mask itself is undone by its
   * rt_sigreturn, which installs the context's mask: so the virtual bit is
   * the context's whatever the handler set meanwhile. Unblocking with a
   * delivery held lets the kernel deliver it after that rt_sigreturn, in
   * the program's context (ct_ts_set_vblocked_in_handler). */
  if (t->vblocked != after) ct_ts_set_vblocked_in_handler(t, after);
}

static void ct_ts_trap_wait_after_handler(struct ct_ts_thread *t, void *uc);

static void ct_ts_win_stub(int sig, siginfo_t *info, void *uc) {
  if (sig <= 0 || sig > 64) return;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  if (t->shell_window > 0) {
    unsigned char one[CT_KSIGSET_SIZE];
    memset(one, 0, sizeof(one));
    ct_kmask_set_trap(one, 1);
    ct_ts_raw(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)one, 0, CT_KSIGSET_SIZE,
              0, 0);
  }
  struct ct_ksigaction a;
  ct_ts_win_load(sig, &a);
  if (!ct_ts_win_function(a.handler)) return;
  if ((a.flags & SA_RESETHAND) && !(a.flags & SA_SIGINFO))
    ct_ts_win_reset_flags(sig);
  if (a.flags & SA_SIGINFO)
    ct_ts_call_with_context(t, &a, sig, info, uc);
  else
    ((void (*)(int))a.handler)(sig);
  ct_ts_trap_wait_after_handler(t, uc);
}

/* The stub's real action for the program's action `act`. */
static void ct_ts_win_stub_action(struct ct_ksigaction *out,
                                  const struct ct_ksigaction *act) {
  memcpy(out, act, sizeof(*out));
  out->handler = (void *)ct_ts_win_stub;
  out->flags |= SA_SIGINFO;
}

/* What the program reads back for a real action, given `prog`, the
 * program's own latest action for the signal: its action where the stub
 * stands in for it, and its own flags on the SIG_DFL the kernel leaves when
 * an SA_RESETHAND stub fires (ct_ts_win_is_reset), until
 * ct_ts_win_reset_flags has repaired them. */
static void ct_ts_win_view(
    const struct ct_ksigaction *prog, void **handler, unsigned long *flags,
    void *restorer) {
  if (*handler == (void *)ct_ts_win_stub) {
    *handler = prog->handler;
    *flags = prog->flags;
  } else if (ct_ts_win_is_reset(prog, *handler, *flags, restorer)) {
    *flags = prog->flags;
  }
}

static void ct_ts_win_translate_with(
    const struct ct_ksigaction *prog, struct ct_ksigaction *real) {
  if (real->handler == (void *)ct_ts_win_stub) {
    memcpy(real, prog, sizeof(*real));
    return;
  }
  ct_ts_win_view(prog, &real->handler, &real->flags, real->restorer);
}

static void ct_ts_win_translate(int sig, struct ct_ksigaction *real) {
  struct ct_ksigaction prog;
  ct_ts_win_load(sig, &prog);
  ct_ts_win_translate_with(&prog, real);
}

/* The calling task's actions follow the window rules: it is the owner,
 * not a task sharing its memory. Whether a window is open is read under
 * ct_ts_win_lock, so an action set while one opens is not missed. */
static int ct_ts_win_applies(void) {
  return ct_ts_getpid() == ct_ts_owner_pid;
}

static int ct_ts_win_is_open(void) {
  return __atomic_load_n(&ct_ts_win_count, __ATOMIC_ACQUIRE) > 0;
}

static int ct_ts_win_skip(int sig) {
  return sig == CT_TRAP_SIGNAL || sig == SIGKILL || sig == SIGSTOP;
}

/* Whether the owner's action (handler, flags) for `sig` stands behind the
 * stub: an SA_SIGINFO handler always, any other handler while a window is
 * open. Read under ct_ts_win_lock. */
static int ct_ts_win_wraps(int sig, const void *handler, unsigned long flags) {
  if (ct_ts_win_skip(sig) || !ct_ts_win_function(handler)) return 0;
  return (flags & SA_SIGINFO) != 0 || ct_ts_win_is_open();
}

/* Opens a window on the calling thread; the first one in the process puts
 * the stub in front of every program handler. */
static void ct_ts_win_open(struct ct_ts_thread *t) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  if (__atomic_fetch_add(&ct_ts_win_count, 1, __ATOMIC_ACQ_REL) == 0) {
    for (int sig = 1; sig <= 64; ++sig) {
      if (ct_ts_win_skip(sig)) continue;
      struct ct_ksigaction k;
      if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                  CT_KSIGSET_SIZE, 0, 0)))
        continue;
      /* A stub already there (a window whose end could not restore it)
       * keeps the action it stands for. */
      if (!ct_ts_win_function(k.handler) || k.handler == (void *)ct_ts_win_stub)
        continue;
      ct_ts_win_store(sig, &k);
      struct ct_ksigaction stub;
      ct_ts_win_stub_action(&stub, &k);
      ct_ts_raw(SYS_rt_sigaction, sig, (long)&stub, 0, CT_KSIGSET_SIZE, 0, 0);
    }
  }
  t->shell_window++;
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
}

/* Closes it; the last one puts the program's actions back. */
static void ct_ts_win_close(struct ct_ts_thread *t) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  if (t->shell_window > 0) t->shell_window--;
  if (__atomic_load_n(&ct_ts_win_count, __ATOMIC_ACQUIRE) > 0 &&
      __atomic_sub_fetch(&ct_ts_win_count, 1, __ATOMIC_ACQ_REL) == 0) {
    for (int sig = 1; sig <= 64; ++sig) {
      if (ct_ts_win_skip(sig)) continue;
      struct ct_ksigaction k;
      if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                  CT_KSIGSET_SIZE, 0, 0)) ||
          k.handler != (void *)ct_ts_win_stub)
        continue;
      ct_ts_win_load(sig, &k);
      /* An SA_SIGINFO handler stays behind the stub (ct_ts_win_wraps). */
      if (k.flags & SA_SIGINFO) continue;
      ct_ts_raw(SYS_rt_sigaction, sig, (long)&k, 0, CT_KSIGSET_SIZE, 0, 0);
    }
  }
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
}

/* At activation: record the actions installed before it, which never went
 * through the interposers, as the program's latest (ct_ts_win), and put the
 * stub in front of those that ct_ts_win_wraps says it stands in front of. */
static void ct_ts_win_adopt(void) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  for (int sig = 1; sig <= 64; ++sig) {
    if (ct_ts_win_skip(sig)) continue;
    struct ct_ksigaction k;
    if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                CT_KSIGSET_SIZE, 0, 0)))
      continue;
    if (!ct_ts_win_function(k.handler) || k.handler == (void *)ct_ts_win_stub)
      continue;
    ct_ts_win_store(sig, &k);
    if (!ct_ts_win_wraps(sig, k.handler, k.flags)) continue;
    struct ct_ksigaction stub;
    ct_ts_win_stub_action(&stub, &k);
    ct_ts_raw(SYS_rt_sigaction, sig, (long)&stub, 0, CT_KSIGSET_SIZE, 0, 0);
  }
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
}

/* rt_sigaction for a signal other than the trap signal, with `act` already
 * copied in and stripped of the trap signal: while a window is open a
 * program handler goes behind the stub, and the old action read back is the
 * program's. Returns the kernel's result; *old is filled when it succeeds. */
static long ct_ts_win_rt_sigaction(int sig,
                                    const struct ct_ksigaction *act,
                                    struct ct_ksigaction *old) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  struct ct_ksigaction prev;
  ct_ts_win_load(sig, &prev);
  long r;
  if (act != NULL && ct_ts_win_wraps(sig, act->handler, act->flags)) {
    /* Stored before the stub can be delivered with it. */
    ct_ts_win_store(sig, act);
    struct ct_ksigaction stub;
    ct_ts_win_stub_action(&stub, act);
    r = ct_ts_raw(SYS_rt_sigaction, sig, (long)&stub, (long)old,
                  CT_KSIGSET_SIZE, 0, 0);
    if (ct_ts_failed(r)) ct_ts_win_store(sig, &prev);
  } else {
    r = ct_ts_raw(SYS_rt_sigaction, sig, act != NULL ? (long)act : 0,
                  (long)old, CT_KSIGSET_SIZE, 0, 0);
    /* The program's latest action, for ct_ts_win_view. */
    if (!ct_ts_failed(r) && act != NULL) ct_ts_win_store(sig, act);
  }
  if (!ct_ts_failed(r) && old != NULL) ct_ts_win_translate_with(&prev, old);
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
  return r;
}

/* ------------------------------------------------------------------ */
/* A raw clone with a TLS of its own.                                   */
/*
 * The kernel gives a new task its creator's mask. A thread made by
 * pthread_create gets its creator's virtual mask from the pthread_create
 * interposer, and a task that runs on its creator's TLS (a vfork child, a
 * CLONE_VM task without CLONE_SETTLS) reads it from there. A task created
 * with CLONE_VM | CLONE_SETTLS, as a runtime that manages its own threads
 * makes one, starts on a TLS block the shim never wrote: its virtual trap bit
 * would read 0 (unblocked) while the kernel would have blocked the signal.
 *
 * So the creator writes its trap bit, before the call, into a table keyed by
 * the thread pointer it gives the child: shared memory, which the child can
 * find before it has any shim state of its own. The child takes the entry on
 * its first entry into the shim, when it claims its TLS or a side slot
 * (ct_ts_thread_for_task), by comparing its own thread pointer. Once the
 * creator knows the child's tid it records it, so a later task that happens to
 * run on the same block does not take an entry left by a child that never
 * entered the shim; a failed call clears its entry. Only a blocked bit is
 * recorded: an unblocked one is what a fresh TLS already reads.
 *
 * pthread_create's own clone never reaches this table: it is issued inside
 * the C runtime, which the inline scan never patches (`meCRuntime` in
 * linux_mapping_policy.nim), and through libc's internal entry, not the
 * `clone` symbol the shim interposes. So an attribute mask that unblocks the
 * trap signal under a blocked creator is not overridden by an entry here.
 *
 * Every step is a raw system call or an atomic on this table, so it is safe in
 * the trap handler (the trapped inline clone and its stub). The child's side
 * (ct_ts_settls_take) reads no TLS of its own; its caller, which claims the
 * shim's TLS, is what needs a glibc thread pointer (the residual above). */
#define CT_TS_SETTLS_SLOTS 32
#define CT_TS_SETTLS_BUSY 1ul /* never a thread pointer */
struct ct_ts_settls_slot {
  volatile unsigned long tp;  /* the child's thread pointer; 0 when free */
  volatile int tid;           /* the child's tid once known, else 0 */
};
static struct ct_ts_settls_slot ct_ts_settls[CT_TS_SETTLS_SLOTS];
static volatile unsigned ct_ts_settls_next = 0;
/* Set once any entry was written: until then no thread looks one up. */
static volatile int ct_ts_settls_used = 0;

#if defined(__x86_64__)
#ifndef ARCH_GET_FS
#define ARCH_GET_FS 0x1003
#endif
#endif

/* The calling task's thread pointer, as clone's TLS argument names it. */
static unsigned long ct_ts_thread_pointer(void) {
#if defined(__x86_64__)
  unsigned long fs = 0;
  if (ct_ts_failed(
          ct_ts_raw(SYS_arch_prctl, ARCH_GET_FS, (long)&fs, 0, 0, 0, 0)))
    return 0;
  return fs;
#else
  return (unsigned long)__builtin_thread_pointer();
#endif
}

/* The thread pointer a clone or clone3 gives a child sharing this memory,
 * or 0 when it gives none of its own (no CLONE_VM or no CLONE_SETTLS). The
 * arguments are read as the kernel reads them. */
static unsigned long ct_ts_clone_child_tp(long nr, const long *args) {
  unsigned long long flags = 0, tls = 0;
#ifdef SYS_clone
  if (nr == SYS_clone) {
    flags = (unsigned long)args[0];
#if defined(__x86_64__)
    tls = (unsigned long)args[4]; /* clone(flags, stack, ptid, ctid, tls) */
#else
    tls = (unsigned long)args[3]; /* clone(flags, stack, ptid, tls, ctid) */
#endif
  }
#endif
#ifdef SYS_clone3
  if (nr == SYS_clone3) {
    /* struct clone_args: flags at 0, tls at 56, in the first version. */
    unsigned long long block[8];
    if (args[0] == 0 || (unsigned long)args[1] < sizeof(block) ||
        ct_ts_copy_in(block, (const void *)args[0], sizeof(block)) != 0)
      return 0;
    flags = block[0];
    tls = block[7];
  }
#endif
  if ((flags & CLONE_VM) == 0 || (flags & CLONE_SETTLS) == 0) return 0;
  return (unsigned long)tls;
}

static void ct_ts_settls_clear(unsigned long tp) {
  for (int i = 0; i < CT_TS_SETTLS_SLOTS; ++i) {
    unsigned long expected = tp;
    __atomic_compare_exchange_n(&ct_ts_settls[i].tp, &expected, 0ul, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
  }
}

/* Before a clone that gives the child `tp`: record the creator's bit. */
static void ct_ts_settls_note(unsigned long tp) {
  if (tp == 0 || tp == CT_TS_SETTLS_BUSY || !ct_ts_active) return;
  ct_ts_settls_clear(tp); /* an entry a failed or unseen clone left */
  if (!ct_ts_thread_for_task()->vblocked) return;
  struct ct_ts_settls_slot *slot = NULL;
  for (int i = 0; i < CT_TS_SETTLS_SLOTS && slot == NULL; ++i) {
    unsigned long expected = 0;
    if (__atomic_compare_exchange_n(&ct_ts_settls[i].tp, &expected,
                                    CT_TS_SETTLS_BUSY, 0, __ATOMIC_ACQ_REL,
                                    __ATOMIC_RELAXED))
      slot = &ct_ts_settls[i];
  }
  if (slot == NULL) {
    /* A full table: the oldest entries are those of children that never
     * entered the shim. */
    unsigned i =
        __atomic_fetch_add(&ct_ts_settls_next, 1, __ATOMIC_RELAXED) %
        CT_TS_SETTLS_SLOTS;
    slot = &ct_ts_settls[i];
    __atomic_store_n(&slot->tp, CT_TS_SETTLS_BUSY, __ATOMIC_RELEASE);
  }
  slot->tid = 0;
  __atomic_store_n(&ct_ts_settls_used, 1, __ATOMIC_RELEASE);
  __atomic_store_n(&slot->tp, tp, __ATOMIC_RELEASE);
}

/* After the clone, in the creator (never in the child, which may have no
 * glibc thread pointer and must touch nothing): name the child, or drop the
 * entry of a call that failed. */
static void ct_ts_settls_settle(unsigned long tp, long result) {
  if (tp == 0 || result == 0 ||
      !__atomic_load_n(&ct_ts_settls_used, __ATOMIC_ACQUIRE))
    return;
  if (ct_ts_failed(result)) {
    ct_ts_settls_clear(tp);
    return;
  }
  for (int i = 0; i < CT_TS_SETTLS_SLOTS; ++i)
    if (__atomic_load_n(&ct_ts_settls[i].tp, __ATOMIC_ACQUIRE) == tp)
      __atomic_store_n(&ct_ts_settls[i].tid, (int)result, __ATOMIC_RELEASE);
}

/* In the child, on its first entry: whether its creator recorded a blocked
 * trap bit for it. Takes the entry. */
static int ct_ts_settls_take(int tid) {
  if (!__atomic_load_n(&ct_ts_settls_used, __ATOMIC_ACQUIRE)) return 0;
  unsigned long tp = ct_ts_thread_pointer();
  if (tp == 0 || tp == CT_TS_SETTLS_BUSY) return 0;
  for (int i = 0; i < CT_TS_SETTLS_SLOTS; ++i) {
    if (__atomic_load_n(&ct_ts_settls[i].tp, __ATOMIC_ACQUIRE) != tp) continue;
    int owner = __atomic_load_n(&ct_ts_settls[i].tid, __ATOMIC_ACQUIRE);
    if (owner != 0 && owner != tid) continue;
    unsigned long expected = tp;
    if (__atomic_compare_exchange_n(&ct_ts_settls[i].tp, &expected, 0ul, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      return 1;
  }
  return 0;
}

CT_TS_HIDDEN void ct_trapsig_clone_before(long nr, const long *args) {
  if (!ct_ts_active) return;
  ct_ts_settls_note(ct_ts_clone_child_tp(nr, args));
}

CT_TS_HIDDEN void ct_trapsig_clone_after(long nr, const long *args,
                                        long result) {
  if (result == 0 || !ct_ts_active) return;
  ct_ts_settls_settle(ct_ts_clone_child_tp(nr, args), result);
}

/* CLONE_CLEAR_SIGHAND, APPLIED BY THE CHILD.
 *
 * A trapped inline clone3 with CLONE_CLEAR_SIGHAND is issued without the
 * flag, and its child calls this at its stub trap (linux_preload_runtime,
 * "A CLONE3 WITH CLONE_CLEAR_SIGHAND"): with the flag the kernel would also
 * reset this shim's handler of the trap signal, and the child's next trap
 * would kill it. What the kernel does is flush_signal_handlers(child, 0)
 * (kernel/fork.c, copy_sighand; kernel/signal.c): every action that is not
 * SIG_IGN becomes SIG_DFL, and every action loses its flags, its restorer
 * and its sa_mask. Here every real action but the trap signal's is reset
 * that way, and the trap signal's VIRTUAL action, the one the program sees,
 * in its place, while the real one stays the shim's handler. The child
 * never shares its parent's handler table (the kernel refuses
 * CLONE_CLEAR_SIGHAND with CLONE_SIGHAND), so none of this reaches the
 * parent: a child that shares the parent's memory writes its virtual
 * disposition to a side slot of its own (ct_ts_disposition_for_task), and
 * the signals it reset are marked as its own, so that what it reads back is
 * its own table, as for an action it set itself (ct_ts_own_mark). Every
 * signal is blocked meanwhile, so no handler runs on a half-reset table;
 * the kernel resets the table before the child runs at all. */
static void ct_ts_own_mark_bits(unsigned long long bit);
CT_TS_HIDDEN void ct_trapsig_clear_sighand(void) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  int owner = !ct_ts_active || ct_ts_getpid() == ct_ts_owner_pid;
  unsigned long long reset = 0;
  for (int sig = 1; sig <= 64; ++sig) {
    if (sig == SIGKILL || sig == SIGSTOP) continue;
    /* Never the trap signal's real action: the caller runs in this shim's
     * trap handler, so that action is the shim's, even if the
     * virtualisation never became active, and the child's next trap
     * needs it. */
    if (sig == CT_TRAP_SIGNAL) continue;
    struct ct_ksigaction k;
    memset(&k, 0, sizeof(k));
    if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                CT_KSIGSET_SIZE, 0, 0)))
      continue;
    void *handler = k.handler == (void *)SIG_IGN ? (void *)SIG_IGN
                                                  : (void *)SIG_DFL;
    memset(&k, 0, sizeof(k));
    k.handler = handler;
    if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, (long)&k, 0,
                                CT_KSIGSET_SIZE, 0, 0)))
      continue;
    reset |= 1ull << (sig - 1);
    /* The table of stripped trap bits is the owner's: a task that shares
     * the owner's memory must not clear the owner's entries. */
    if (owner) ct_ts_samask_trap[sig] = 0;
  }
  if (ct_ts_active) {
    struct ct_ts_action old, next;
    ct_ts_write_disposition(NULL, &old);
    memset(&next, 0, sizeof(next));
    next.handler =
        old.handler == (void *)SIG_IGN ? (void *)SIG_IGN : (void *)SIG_DFL;
    ct_ts_write_disposition(&next, NULL);
    if (!owner) ct_ts_own_mark_bits(reset);
  }
  ct_ts_restore_mask(saved);
}

CT_TS_HIDDEN void ct_trapsig_libc_clone_before(int flags, void *tls) {
  if (!ct_ts_active || (flags & CLONE_VM) == 0 || (flags & CLONE_SETTLS) == 0)
    return;
  ct_ts_settls_note((unsigned long)tls);
}

CT_TS_HIDDEN void ct_trapsig_libc_clone_after(int flags, void *tls,
                                              long result) {
  if (!ct_ts_active || (flags & CLONE_VM) == 0 || (flags & CLONE_SETTLS) == 0)
    return;
  ct_ts_settls_settle((unsigned long)tls, result);
}

static long ct_ts_wait_with_mask(struct ct_ts_thread *t, int in_handler,
                                  int temp_blocked, long nr, long a0, long a1,
                                  long a2, long a3, long a4, long a5) {
  int saved = t->vblocked;
  /* A held delivery the temporary mask allows interrupts the wait before
   * it starts, as a pending unblocked signal would. Inside the trap handler
   * it is delivered when the handler returns, in the program's context (see
   * ct_ts_set_vblocked_in_handler), with the EINTR already in place. */
  if (!temp_blocked && (t->held || ct_ts_process_held == 1)) {
    if (in_handler) ct_ts_block_trap_until_return();
    t->vblocked = 0;
    ct_ts_run_held(t);
    t->vblocked = saved;
    return -EINTR;
  }
  /* Through ct_ts_set_vblocked both ways: the forwarding registry follows
   * the temporary mask, so a process-directed delivery can reach a thread
   * whose wait allows it, and a delivery held while the temporary mask
   * blocked the signal runs as the wait restores a mask that allows it,
   * which is when the kernel would deliver it. */
  ct_ts_set_vblocked(t, temp_blocked);
  long r = ct_ts_raw(nr, a0, a1, a2, a3, a4, a5);
  if (in_handler) ct_ts_set_vblocked_in_handler(t, saved);
  else ct_ts_set_vblocked(t, saved);
  return r;
}

/* rt_sigprocmask made from a trapped inline site. The call runs inside the
 * shim's trap handler, whose rt_sigreturn restores the interrupted
 * context's uc_sigmask: a change made to the real mask here would be lost
 * there. The change is made to that uc_sigmask instead (its first 64 bits
 * are the kernel's sigset on both architectures), which the rt_sigreturn
 * then installs, so the program resumes with the mask it asked for. The
 * real mask in the handler is the interrupted one (the shim's handler has
 * an empty sa_mask and SA_NODEFER), so the context's mask is also the old
 * mask the call reports. */
static long ct_ts_sigprocmask_in_context(struct ct_ts_thread *t, int how,
                                          const unsigned char *set,
                                          unsigned char *oset,
                                          ucontext_t *uc) {
  unsigned char *ctx = (unsigned char *)&uc->uc_sigmask;
  unsigned char old[CT_KSIGSET_SIZE];
  memcpy(old, ctx, sizeof(old));
  int old_v = t->vblocked;
  int new_v = old_v;
  if (set != NULL) {
    if (how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK)
      return -EINVAL;
    unsigned char next[CT_KSIGSET_SIZE];
    for (int i = 0; i < CT_KSIGSET_SIZE; ++i) {
      if (how == SIG_BLOCK) next[i] = (unsigned char)(old[i] | set[i]);
      else if (how == SIG_UNBLOCK) next[i] = (unsigned char)(old[i] & ~set[i]);
      else next[i] = set[i];
    }
    int bit = ct_kmask_has_trap(set);
    if (how == SIG_BLOCK) new_v = old_v || bit;
    else if (how == SIG_UNBLOCK) new_v = old_v && !bit;
    else new_v = bit;
    ct_kmask_set_trap(next, 0);
    /* The kernel never blocks SIGKILL or SIGSTOP (rt_sigreturn drops them
     * too); clearing them keeps a later read of the context exact. */
    next[(SIGKILL - 1) / 8] &= (unsigned char)~(1u << ((SIGKILL - 1) % 8));
    next[(SIGSTOP - 1) / 8] &= (unsigned char)~(1u << ((SIGSTOP - 1) % 8));
    memcpy(ctx, next, sizeof(next));
  }
  long r = 0;
  if (oset != NULL) {
    ct_kmask_set_trap(old, old_v);
    /* As the kernel does, the change stands when only oset is bad. */
    if (ct_ts_copy_out(oset, old, sizeof(old)) != 0) r = -EFAULT;
  }
  if (set != NULL) ct_ts_set_vblocked_in_handler(t, new_v);
  return r;
}

/* Read the temporary mask of a wait; 1 when the call was answered here
 * (a bad pointer), with `*result` set. */
static int ct_ts_read_wait_mask(long pointer, unsigned char *copy,
                                int *temp, long *result) {
  if (ct_ts_copy_in(copy, (const void *)pointer, CT_KSIGSET_SIZE) != 0) {
    *result = -EFAULT;
    return 1;
  }
  *temp = ct_kmask_has_trap(copy);
  ct_kmask_set_trap(copy, 0);
  return 0;
}

static void ct_ts_own_mark(int sig);
static int ct_ts_own_has(int sig);
static void ct_ts_note_sigchld(void);

CT_TS_HIDDEN int ct_trapsig_filter_syscall(long nr, const long *args,
                                            long *result, void *ucontext) {
  if (!ct_ts_active) return 0;
  if (nr == SYS_rt_sigaction) {
    int sig = (int)args[0];
    const struct ct_ksigaction *act = (const struct ct_ksigaction *)args[1];
    struct ct_ksigaction *oact = (struct ct_ksigaction *)args[2];
    if (args[3] != CT_KSIGSET_SIZE || sig <= 0 || sig > 64) return 0;
    /* The kernel reads the new action first (a bad pointer changes
     * nothing) and writes the old one after the change. */
    struct ct_ksigaction copy;
    if (act != NULL && ct_ts_copy_in(&copy, act, sizeof(copy)) != 0) {
      *result = -EFAULT;
      return 1;
    }
    if (sig == CT_TRAP_SIGNAL) {
      struct ct_ts_action old;
      ct_ts_adopt_real_disposition();
      if (act != NULL) {
        struct ct_ts_action next;
        memset(&next, 0, sizeof(next));
        next.handler = copy.handler;
        next.flags = (int)copy.flags;
        next.restorer = copy.restorer;
        memcpy(next.mask, copy.mask, sizeof(next.mask));
        ct_ts_write_disposition(&next, &old);
      } else {
        ct_ts_write_disposition(NULL, &old);
      }
      long r = 0;
      if (oact != NULL) {
        struct ct_ksigaction out;
        memset(&out, 0, sizeof(out));
        out.handler = old.handler;
        out.flags = (unsigned long)(unsigned)old.flags;
        out.restorer = old.restorer;
        memcpy(out.mask, old.mask, sizeof(out.mask));
        if (ct_ts_copy_out(oact, &out, sizeof(out)) != 0) r = -EFAULT;
      }
      *result = r;
      return 1;
    }
    int had_trap = 0;
    if (act != NULL) {
      had_trap = ct_kmask_has_trap(copy.mask);
      ct_kmask_set_trap(copy.mask, 0);
    }
    int old_trap = ct_ts_samask_trap[sig];
    /* Shell windows (see there) decide what is installed and what is read
     * back. The old action is read here and copied out after the change,
     * so a bad oact still fails with EFAULT once the change is made, as
     * the kernel's own copy would. */
    struct ct_ksigaction prior;
    int owner = ct_ts_win_applies();
    long r = owner
      ? ct_ts_win_rt_sigaction(sig, act != NULL ? &copy : NULL,
                                oact != NULL ? &prior : NULL)
      : ct_ts_raw(SYS_rt_sigaction, sig, act != NULL ? (long)&copy : 0,
                  oact != NULL ? (long)&prior : 0, CT_KSIGSET_SIZE, 0, 0);
    /* A non-owner's own action is its own (see ct_ts_own_mark); the old
     * action is judged before this one is marked, as it may be inherited. */
    int own = !owner && oact != NULL && ct_ts_own_has(sig);
    if (!owner && !ct_ts_failed(r) && act != NULL) ct_ts_own_mark(sig);
    if (!ct_ts_failed(r) && oact != NULL) {
      /* The owner's read-back is already the program's view. */
      if (!owner && !own) ct_ts_win_translate(sig, &prior);
      if (old_trap) ct_kmask_set_trap(prior.mask, 1);
      if (ct_ts_copy_out(oact, &prior, sizeof(prior)) != 0) r = -EFAULT;
    }
    /* With the new action read here, an EFAULT names oact, written after
     * the change was made. */
    if ((!ct_ts_failed(r) || (r == -EFAULT && act != NULL)) && act != NULL)
      ct_ts_samask_trap[sig] = (unsigned char)had_trap;
    *result = r;
    if (sig == SIGCHLD && act != NULL) ct_ts_note_sigchld();
    return 1;
  }
  if (nr == SYS_rt_sigprocmask) {
    int how = (int)args[0];
    const unsigned char *set = (const unsigned char *)args[1];
    unsigned char *oset = (unsigned char *)args[2];
    if (args[3] != CT_KSIGSET_SIZE) return 0;
    unsigned char copy[CT_KSIGSET_SIZE];
    if (set != NULL) {
      /* A set that could not be copied (ct_kernel_copy, its loss
       * reported) fails with EFAULT, as a bad one does: passed to the
       * kernel as made, it could block the trap signal for real while a
       * signal it unblocks runs program code. */
      long c = ct_ts_copy_in(copy, set, sizeof(copy));
      if (c != 0) {
        *result = -EFAULT;
        return 1;
      }
    }
    struct ct_ts_thread *t = ct_ts_thread_for_task();
    if (ucontext != NULL) {
      *result = ct_ts_sigprocmask_in_context(t, how, set != NULL ? copy : NULL,
                                              oset, (ucontext_t *)ucontext);
      return 1;
    }
    int old_v = t->vblocked;
    int bit = set != NULL && ct_kmask_has_trap(copy);
    if (set != NULL) ct_kmask_set_trap(copy, 0);
    /* The old mask comes back here first, so a real block the shim did not
     * make is seen (ct_ts_adopt_real_block); the program's oset is written
     * after the change, as the kernel writes it, and a bad one fails the
     * call with EFAULT then. */
    unsigned char kold[CT_KSIGSET_SIZE];
    memset(kold, 0, sizeof(kold));
    long r = ct_ts_raw(SYS_rt_sigprocmask, how, set != NULL ? (long)copy : 0,
                        (long)kold, CT_KSIGSET_SIZE, 0, 0);
    int adopted = 0;
    if (!ct_ts_failed(r)) {
      adopted = ct_ts_adopt_real_block(t, kold);
      if (adopted) old_v = 1;
      if (oset != NULL) {
        ct_kmask_set_trap(kold, old_v);
        if (ct_ts_copy_out(oset, kold, sizeof(kold)) != 0) r = -EFAULT;
      }
    }
    int new_v = ct_ts_next_vblocked(how, set != NULL, bit, old_v);
    if ((set != NULL || adopted) && (!ct_ts_failed(r) || r == -EFAULT))
      ct_ts_set_vblocked(t, new_v);
    *result = r;
    return 1;
  }
  if (nr == SYS_rt_sigpending) {
    /* The kernel's pending set plus a held delivery of the trap signal.
     * Another size is the kernel's to answer (it accepts a smaller one). */
    if (args[1] != CT_KSIGSET_SIZE) return 0;
    unsigned char pending[CT_KSIGSET_SIZE];
    long r = ct_ts_raw(SYS_rt_sigpending, (long)pending, CT_KSIGSET_SIZE, 0,
                        0, 0, 0);
    if (ct_ts_failed(r)) {
      *result = r;
      return 1;
    }
    if (ct_ts_holds_delivery(ct_ts_thread_for_task()))
      ct_kmask_set_trap(pending, 1);
    *result = ct_ts_copy_out((void *)args[0], pending, sizeof(pending)) != 0
                  ? -EFAULT
                  : 0;
    return 1;
  }
  /* A wait on a set that holds the trap signal ("Waits on the trap
   * signal"). Another size, or an unreadable set, is the kernel's to
   * refuse. */
  if (nr == SYS_rt_sigtimedwait
#ifdef SYS_rt_sigtimedwait_time64
      || nr == SYS_rt_sigtimedwait_time64
#endif
      ) {
    if (args[3] != CT_KSIGSET_SIZE) return 0;
    int state = ct_ts_wait_set_trap_state((const void *)args[0]);
    if (state < 0) {
      *result = -EFAULT;
      return 1;
    }
    if (state == 0) return 0;
    *result = ct_ts_trap_wait_raw(nr, args, ucontext != NULL);
    return 1;
  }
  /* The waits restore the mask they replaced when they return, which in
   * the trap handler is the interrupted context's mask (see
   * ct_ts_sigprocmask_in_context), so they need nothing of the context. */
  if (nr == SYS_rt_sigsuspend) {
    if (args[0] == 0 || args[1] != CT_KSIGSET_SIZE) return 0;
    unsigned char copy[CT_KSIGSET_SIZE];
    int temp = 0;
    if (ct_ts_read_wait_mask(args[0], copy, &temp, result)) return 1;
    *result = ct_ts_wait_with_mask(ct_ts_thread_for_task(),
                                    ucontext != NULL, temp, nr,
                                    (long)copy, CT_KSIGSET_SIZE, 0, 0, 0, 0);
    return 1;
  }
  /* ppoll_time64 and pselect6_time64 (32-bit ARM; x86-64 has no such
   * numbers) take the same arguments as ppoll and pselect6 with a 64-bit
   * timespec, which is passed through unread: glibc's __ppoll64 and
   * __pselect64 issue them, and so may a program's own syscall(2). */
#ifdef SYS_ppoll
  if (nr == SYS_ppoll
#ifdef SYS_ppoll_time64
      || nr == SYS_ppoll_time64
#endif
      ) {
    if (args[3] == 0 || args[4] != CT_KSIGSET_SIZE) return 0;
    unsigned char copy[CT_KSIGSET_SIZE];
    int temp = 0;
    if (ct_ts_read_wait_mask(args[3], copy, &temp, result)) return 1;
    *result = ct_ts_wait_with_mask(ct_ts_thread_for_task(),
                                    ucontext != NULL, temp, nr, args[0],
                                    args[1], args[2], (long)copy, args[4], 0);
    return 1;
  }
#endif
#ifdef SYS_pselect6
  if (nr == SYS_pselect6
#ifdef SYS_pselect6_time64
      || nr == SYS_pselect6_time64
#endif
      ) {
    /* The sixth argument points at { const sigset_t *ss; size_t ss_len; }. */
    long pair[2];
    if (args[5] == 0) return 0;
    if (ct_ts_copy_in(pair, (const void *)args[5], sizeof(pair)) != 0) {
      *result = -EFAULT;
      return 1;
    }
    if (pair[0] == 0 || pair[1] != CT_KSIGSET_SIZE) return 0;
    unsigned char copy[CT_KSIGSET_SIZE];
    int temp = 0;
    if (ct_ts_read_wait_mask(pair[0], copy, &temp, result)) return 1;
    long new_pair[2] = {(long)copy, CT_KSIGSET_SIZE};
    *result = ct_ts_wait_with_mask(ct_ts_thread_for_task(),
                                    ucontext != NULL, temp, nr, args[0],
                                    args[1], args[2], args[3], args[4],
                                    (long)new_pair);
    return 1;
  }
#endif
  if (0
#ifdef SYS_epoll_pwait
      || nr == SYS_epoll_pwait
#endif
#ifdef SYS_epoll_pwait2
      || nr == SYS_epoll_pwait2
#endif
      ) {
    if (args[4] == 0 || args[5] != CT_KSIGSET_SIZE) return 0;
    unsigned char copy[CT_KSIGSET_SIZE];
    int temp = 0;
    if (ct_ts_read_wait_mask(args[4], copy, &temp, result)) return 1;
    *result = ct_ts_wait_with_mask(ct_ts_thread_for_task(),
                                    ucontext != NULL, temp, nr, args[0],
                                    args[1], args[2], args[3], (long)copy,
                                    args[5]);
    return 1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* exec hands over the program's view.                                  */

struct ct_trapsig_exec_state {
  int blocked;  /* the trap signal was blocked for real for this exec */
  int ignored;  /* SIG_IGN was installed for real for this exec */
};

CT_TS_HIDDEN void ct_trapsig_exec_prepare(struct ct_trapsig_exec_state *state) {
  state->blocked = 0;
  state->ignored = 0;
  if (!ct_ts_active) return;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  struct ct_ts_action act;
  ct_ts_read_disposition(ct_ts_disposition_for_task(0), &act);
  if (act.handler == (void *)SIG_IGN && real_sigaction != NULL) {
    struct sigaction ign;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    /* Counted before it is installed, so ct_ts_adopt_real_disposition on
     * another thread never takes it for a foreign change. A task sharing the
     * owner's memory without being it (a vfork child) has a disposition
     * table of its own and is not counted. */
    int owner = ct_ts_getpid() == ct_ts_owner_pid;
    if (owner) __atomic_add_fetch(&ct_ts_exec_ignoring, 1, __ATOMIC_ACQ_REL);
    if (real_sigaction(CT_TRAP_SIGNAL, &ign, NULL) == 0) state->ignored = 1;
    else if (owner)
      __atomic_sub_fetch(&ct_ts_exec_ignoring, 1, __ATOMIC_ACQ_REL);
  }
  if (t->vblocked) {
    unsigned char one[CT_KSIGSET_SIZE];
    memset(one, 0, sizeof(one));
    ct_kmask_set_trap(one, 1);
    if (!ct_ts_failed(ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, (long)one, 0,
                                CT_KSIGSET_SIZE, 0, 0)))
      state->blocked = 1;
  }
}

/* The exec failed and returned: the shim's handler and an unblocked signal
 * again. */
CT_TS_HIDDEN void ct_trapsig_exec_failed(const struct ct_trapsig_exec_state *state) {
  if (state->blocked) {
    unsigned char one[CT_KSIGSET_SIZE];
    memset(one, 0, sizeof(one));
    ct_kmask_set_trap(one, 1);
    ct_ts_raw(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)one, 0, CT_KSIGSET_SIZE,
              0, 0);
  }
  if (state->ignored) {
    struct ct_ts_action act;
    ct_ts_read_disposition(ct_ts_disposition_for_task(0), &act);
    ct_ts_install_real(ct_ts_real_flags(&act));
    if (ct_ts_getpid() == ct_ts_owner_pid)
      __atomic_sub_fetch(&ct_ts_exec_ignoring, 1, __ATOMIC_ACQ_REL);
  }
}

/* posix_spawn: the child gets the virtual mask through the attributes.
 * Returns the attributes to pass (`storage` when rewritten). */
CT_TS_HIDDEN const posix_spawnattr_t *ct_trapsig_spawn_attr(
    const posix_spawnattr_t *attr, posix_spawnattr_t *storage) {
  if (!ct_ts_active) return attr;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  if (!t->vblocked) return attr;
  short flags = 0;
  if (attr != NULL) {
    if (posix_spawnattr_getflags(attr, &flags) != 0) return attr;
    /* A mask the program set for the child is the child's, as given. */
    if (flags & POSIX_SPAWN_SETSIGMASK) return attr;
    memcpy(storage, attr, sizeof(*storage));
  } else if (posix_spawnattr_init(storage) != 0) {
    return attr;
  }
  sigset_t mask;
  sigemptyset(&mask);
  ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)&mask, CT_KSIGSET_SIZE, 0,
            0);
  sigaddset(&mask, CT_TRAP_SIGNAL);
  posix_spawnattr_setsigmask(storage, &mask);
  posix_spawnattr_setflags(storage, (short)(flags | POSIX_SPAWN_SETSIGMASK));
  return storage;
}

/* system, popen and wordexp: libc starts their shell through its own
 * posix_spawn, by a direct call that no interposer sees, and gives it the
 * caller's real mask (do_system's POSIX_SPAWN_SETSIGMASK holds the mask it
 * read at entry; popen and wordexp set none). So the virtual block is
 * applied for real around the whole call and undone after it: the shell then
 * inherits it as it would without the shim. Only the mask: a virtual SIG_IGN
 * is not carried, as through posix_spawn, because a real SIG_IGN is
 * process-wide and system and wordexp wait for the shell. Returns whether the
 * signal was blocked, for ct_trapsig_shell_done, which the caller also
 * registers as a cancellation cleanup handler. errno is preserved. */
CT_TS_HIDDEN int ct_trapsig_shell_prepare(void) {
  if (!ct_ts_active) return 0;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  if (!t->vblocked) return 0;
  int saved_errno = errno;
  /* The program's handlers go behind the stub first: a handler that runs
   * on this thread while the block below is in place reaches its patched
   * sites (see "Shell windows"). */
  ct_ts_win_open(t);
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  ct_kmask_set_trap(one, 1);
  long rc = ct_ts_raw(SYS_rt_sigprocmask, SIG_BLOCK, (long)one, 0,
                      CT_KSIGSET_SIZE, 0, 0);
  if (ct_ts_failed(rc)) ct_ts_win_close(t);
  errno = saved_errno;
  return !ct_ts_failed(rc);
}

/* The call returned: the trap signal is unblocked for real again, and the
 * window closes. */
CT_TS_HIDDEN void ct_trapsig_shell_done(int blocked) {
  if (!blocked) return;
  int saved_errno = errno;
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  ct_kmask_set_trap(one, 1);
  ct_ts_raw(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)one, 0, CT_KSIGSET_SIZE, 0,
            0);
  ct_ts_win_close(ct_ts_thread_for_task());
  errno = saved_errno;
}

/* ------------------------------------------------------------------ */
/* Waits on the trap signal.                                            */
/*
 * sigwait, sigwaitinfo, sigtimedwait (and __sigtimedwait64 on 32-bit ARM),
 * and rt_sigtimedwait through syscall(2) or a trapped site, whose set holds
 * the trap signal, take a trap signal that is pending in the program's view
 * when the wait starts, and one that arrives at any time during it, as the
 * kernel does. A delivery is pending in the program's view while the shim
 * holds it: the kernel cannot keep it pending, because the trap signal is
 * never really blocked while the program's code runs. A wait is a system
 * call, so for its length the trap signal is blocked for real and what the
 * shim holds is given back to the kernel (ct_ts_trap_wait_begin / _end):
 *
 *   1. A window opens ("Shell windows"): every program handler stands
 *      behind ct_ts_win_stub, which unblocks the trap signal for the
 *      handler's run, so a handler that interrupts the wait reaches its
 *      patched sites.
 *   2. With every signal blocked: the trap signal is blocked for real; the
 *      thread leaves the forwarding registry (ct_ts_listed); and a delivery
 *      held for the thread, or else one held for the process, is queued to
 *      the thread again with its own siginfo (rt_tgsigqueueinfo), where it
 *      is now pending for real (ct_ts_trap_wait_requeue). The other one, if
 *      both are held, stays held: the thread's own pending signal is the
 *      one the kernel dequeues first (kernel/signal.c, dequeue_signal), and
 *      a standard signal queued twice to one thread is merged.
 *   3. The wait runs: glibc's own function for the libc entry points, so
 *      its cancellation point, its EINTR loop (sigwait) and its siginfo
 *      handling are glibc's; the raw call otherwise. It dequeues a pending
 *      or arriving trap signal as it would without the shim, in the
 *      kernel's order among the other signals of the set. A trap signal
 *      that reaches the thread while a program handler runs inside the wait
 *      (the stub unblocked it) is held by ct_trapsig_deliver, and queued
 *      again when the handler returns to the stub, before the stub's
 *      rt_sigreturn restores the block (ct_ts_trap_wait_after_handler), so
 *      a hold made at any point of the wait reaches the kernel's queue.
 *   4. With every signal blocked again: a trap signal still pending for
 *      real (the wait returned another signal, a timeout or EINTR) is taken
 *      back, keyed as ct_trapsig_deliver keys a delivery (SI_TKILL for the
 *      thread, anything else for the process, forwarded to a thread whose
 *      virtual mask allows it); the registry and the real mask are
 *      restored; the window closes. A thread cancelled inside the wait does
 *      the same from a cancellation cleanup handler. A thread whose virtual
 *      mask allows the trap signal takes nothing back: restoring the mask
 *      delivers what is pending to the virtual disposition, as the kernel
 *      delivers a pending signal that is no longer blocked (inside the trap
 *      handler, when the handler's rt_sigreturn restores the program's
 *      mask).
 *
 * A trapped rt_sigtimedwait on x86-64 runs from its site's resume stub, in
 * the program's own context ("Calls issued from a resume stub"), where the
 * trap signal cannot be blocked for real: the stub's int3 after the call
 * would then be fatal. There (ct_trapsig_stub_trap_wait_begin), with every
 * signal blocked until the trap handler's rt_sigreturn, a delivery already
 * held is answered in the handler at once (steps 1 to 4, the raw call
 * returning immediately); otherwise a window opens and the call goes to its
 * stub. The only point where a hold can still be made before the stub's
 * `syscall` runs is the stub's first instruction, where the rt_sigreturn
 * lands: a signal delivered there sees that address in its context. So
 * when a hold is made by a trap signal delivered there, or by one that
 * reaches the thread while a program handler interrupted there runs, the
 * call is completed in that context with the held delivery: its siginfo
 * is written as the kernel would, the result is the trap signal, and the
 * stub resumes past its `syscall` (ct_ts_complete_unissued_wait). A hold
 * made once the call is in the kernel is the kernel's: the call takes the
 * signal itself, or returns EINTR for the program handler that ran, and the
 * hold stays pending for the next wait, as it would without the shim. */

/* Take what the calling task holds: the thread's delivery first, else the
 * process's. Run with every signal blocked. 1 when `out` was filled. */
static int ct_ts_take_held(struct ct_ts_thread *t, siginfo_t *out) {
  if (t->held) {
    memcpy(out, &t->held_info, sizeof(*out));
    t->held = 0;
    return 1;
  }
  int expected = 1;
  if (__atomic_compare_exchange_n(&ct_ts_process_held, &expected, 2, 0,
                                  __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
    memcpy(out, &ct_ts_process_held_info, sizeof(*out));
    __atomic_store_n(&ct_ts_process_held, 0, __ATOMIC_RELEASE);
    return 1;
  }
  return 0;
}

/* Step 2 (and the requeue after a handler): what the task holds is queued
 * to the thread again. The caller has every signal blocked, and the trap
 * signal stays blocked for real afterwards, so it stays pending. */
static void ct_ts_trap_wait_requeue(struct ct_ts_thread *t) {
  siginfo_t info;
  if (!ct_ts_take_held(t, &info)) return;
  ct_ts_raw(SYS_rt_tgsigqueueinfo, ct_ts_getpid(), ct_ts_gettid(),
            CT_TRAP_SIGNAL, (long)&info, 0, 0);
}

/* Step 4: a trap signal pending for real is held again. The caller has
 * every signal blocked. At most two are pending (the thread's own and the
 * process's: a standard signal is not queued twice). */
static void ct_ts_trap_wait_take_back(struct ct_ts_thread *t) {
  unsigned char one[CT_KSIGSET_SIZE];
  memset(one, 0, sizeof(one));
  ct_kmask_set_trap(one, 1);
  /* The kernel's timespec for rt_sigtimedwait: two longs on both
   * architectures (32-bit ARM's SYS_rt_sigtimedwait takes 32-bit times). */
  long zero[2] = {0, 0};
  for (int i = 0; i < 2; ++i) {
    siginfo_t info;
    long sig = ct_ts_raw(SYS_rt_sigtimedwait, (long)one, (long)&info,
        (long)zero, CT_KSIGSET_SIZE, 0, 0);
    if (sig != CT_TRAP_SIGNAL) return;
    if (info.si_code == SI_TKILL) {
      if (!t->held) {
        memcpy(&t->held_info, &info, sizeof(info));
        t->held = 1;
      }
    } else {
      ct_ts_forward_process_delivery(&info);
    }
  }
}

struct ct_ts_trap_wait {
  struct ct_ts_thread *t;
  int in_handler;   /* inside the shim's trap handler (a trapped site) */
  int was_blocked;  /* the trap signal was blocked for real at the start */
  int done;
};

/* Steps 1 and 2. errno is preserved. */
static void ct_ts_trap_wait_begin(struct ct_ts_trap_wait *w, int in_handler) {
  int saved_errno = errno;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  w->t = t;
  w->in_handler = in_handler;
  w->done = 0;
  ct_ts_win_open(t);
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  w->was_blocked = ct_kmask_has_trap(saved);
  t->trap_wait++;
  ct_ts_relist(t);
  ct_ts_trap_wait_requeue(t);
  ct_kmask_set_trap(saved, 1);
  ct_ts_restore_mask(saved);
  errno = saved_errno;
}

/* Step 4. Runs once, whether the wait returned or was cancelled. errno is
 * preserved. Inside the trap handler the block stays until the handler's
 * rt_sigreturn, which installs the program's own mask: a trap signal still
 * pending then (on a thread that does not block it virtually) is delivered
 * in the program's context, as ct_ts_set_vblocked_in_handler arranges. */
static void ct_ts_trap_wait_end(struct ct_ts_trap_wait *w) {
  if (w->done) return;
  w->done = 1;
  int saved_errno = errno;
  struct ct_ts_thread *t = w->t;
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  if (t->vblocked) ct_ts_trap_wait_take_back(t);
  if (t->trap_wait > 0) t->trap_wait--;
  ct_ts_relist(t);
  if (!w->in_handler) ct_kmask_set_trap(saved, w->was_blocked);
  ct_ts_restore_mask(saved);
  ct_ts_win_close(t);
  errno = saved_errno;
}

static void ct_ts_trap_wait_cleanup(void *w) {
  ct_ts_trap_wait_end((struct ct_ts_trap_wait *)w);
}

/* Whether a wait's set (as the kernel will be given it) holds the trap
 * signal and the virtualisation must see to it: 1 or 0, or -1 when it could
 * not be copied (ct_kernel_copy, its loss reported), which a trapped or
 * syscall(2) wait fails with EFAULT. A bad set is the kernel's to refuse
 * (0). */
static int ct_ts_wait_set_trap_state(const void *set) {
  if (!ct_ts_active || set == NULL) return 0;
  unsigned char copy[CT_KSIGSET_SIZE];
  long c = ct_ts_copy_in(copy, set, sizeof(copy));
  if (c == CT_COPY_UNCHECKED) return -1;
  if (c != 0) return 0;
  return ct_kmask_has_trap(copy);
}
/* The libc wait hooks' view: the libc call reads the set itself, and is
 * outside the rule (a set that could not be copied is taken as is). */
static int ct_ts_wait_set_has_trap(const void *set) {
  return ct_ts_wait_set_trap_state(set) == 1;
}

/* After a program handler ran behind ct_ts_win_stub: on a thread inside a
 * wait that blocks the trap signal for real, a delivery held while the
 * handler ran is queued for that wait (step 3); a trapped rt_sigtimedwait
 * the handler interrupted before its `syscall` ran takes it
 * (ct_ts_complete_unissued_wait). Every signal is blocked first and stays
 * blocked until the stub's rt_sigreturn installs the interrupted context's
 * mask: the stub unblocked the trap signal for the handler's run, so a
 * hold made between the test and that rt_sigreturn would otherwise reach
 * neither the wait's queue nor the unissued call, and a wait resumed after
 * it (sigwait's EINTR loop, the stub's `syscall`) would never see it. */
static void ct_ts_trap_wait_after_handler(struct ct_ts_thread *t, void *uc) {
  if (!ct_ts_active || (t->trap_wait <= 0 && t->stub_wait <= 0)) return;
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  if (t->trap_wait > 0) ct_ts_trap_wait_requeue(t);
  ct_ts_complete_unissued_wait(t, uc);
}

/* rt_sigtimedwait (and rt_sigtimedwait_time64 on 32-bit ARM) through
 * syscall(2) or a trapped site answered in the handler: the raw call
 * between steps 2 and 4. */
static long ct_ts_trap_wait_raw(long nr, const long *args, int in_handler) {
  struct ct_ts_trap_wait w;
  ct_ts_trap_wait_begin(&w, in_handler);
  long r = ct_ts_raw(nr, args[0], args[1], args[2], args[3], 0, 0);
  ct_ts_trap_wait_end(&w);
  return r;
}

#if defined(__x86_64__)
/* linux_preload_runtime.nim: whether `pc` is the first instruction (the
 * `syscall`) of a trapped rt_sigtimedwait's resume stub whose call began
 * with ct_trapsig_stub_trap_wait_begin. */
extern int ct_inline_ctx_unissued_trap_wait(unsigned long pc)
    __attribute__((visibility("hidden")));

static void ct_ts_complete_unissued_wait(struct ct_ts_thread *t,
    void *ucontext) {
  if (t->stub_wait <= 0 || ucontext == NULL) return;
  if (!t->held && __atomic_load_n(&ct_ts_process_held, __ATOMIC_ACQUIRE) != 1)
    return;
  greg_t *g = ((ucontext_t *)ucontext)->uc_mcontext.gregs;
  if (!ct_inline_ctx_unissued_trap_wait((unsigned long)g[REG_RIP])) return;
  /* The stub's registers carry the program's call: rax the number, rdi
   * the set, rsi the siginfo, rdx the timeout, r10 the set's size. */
  unsigned char set[CT_KSIGSET_SIZE];
  if (g[REG_R10] != CT_KSIGSET_SIZE) return;
  long c = ct_ts_copy_in(set, (const void *)g[REG_RDI], sizeof(set));
  if (c == CT_COPY_UNCHECKED) {
    /* Read when the wait was sent here, but not now: failed with EFAULT
     * (ct_kernel_copy, its loss reported), never issued unread. */
    g[REG_RAX] = (greg_t)-EFAULT;
    g[REG_RIP] += 2;
    return;
  }
  if (c != 0 || !ct_kmask_has_trap(set)) return;
  siginfo_t info;
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  int got = ct_ts_take_held(t, &info);
  ct_ts_restore_mask(saved);
  if (!got) return;
  /* As the kernel: the signal is dequeued, and a siginfo that cannot be
   * written fails the call with EFAULT (kernel/signal.c,
   * sys_rt_sigtimedwait). */
  long result = CT_TRAP_SIGNAL;
  if (g[REG_RSI] != 0 &&
      ct_ts_copy_out((void *)g[REG_RSI], &info, sizeof(info)) != 0)
    result = -EFAULT;
  g[REG_RAX] = (greg_t)result;
  g[REG_RIP] += 2; /* past the stub's `syscall` (0f 05), to its int3 */
}
#else
static void ct_ts_complete_unissued_wait(struct ct_ts_thread *t,
    void *ucontext) {
  (void)t;
  (void)ucontext;
}
#endif

/* ------------------------------------------------------------------ */
/* libc entry points.                                                   */

/* Signals a non-owner task (a vfork child, a CLONE_VM process) set itself.
 * Its read-back is translated only for an action it inherited: one it set
 * is exactly what its own handler table holds. A slot is keyed by pid and
 * by the task's start time (proc(5), /proc/self/stat field 22), so a later
 * task that reuses the pid does not inherit the marks.
 *
 * Concurrent non-owners take distinct slots (ct_ts_own_next). A slot is
 * rewritten only when more than CT_TS_OWN_SLOTS tasks have marked since
 * it was taken; the rewrite clears pid first, and a reader re-checks pid
 * after reading the slot (seqlock order), so it never combines one task's
 * start time with another's signals. A task can hold more than one slot
 * (a mark interrupted by a handler that marks too), so a lookup combines
 * every slot of the task. An evicted or unreadable mark only loses the
 * exception: the read-back is then translated, as for an inherited one. */
#define CT_TS_OWN_SLOTS 32
static struct {
  volatile int pid;
  volatile unsigned long long start;
  volatile unsigned long long sigs;
} ct_ts_own[CT_TS_OWN_SLOTS];
static volatile unsigned ct_ts_own_next = 0;

/* The calling task's start time in clock ticks, 0 when unreadable. Raw
 * system calls only; allocation-free and async-signal-safe. Not inlined,
 * so its buffer stays out of ct_trapsig_filter_syscall's frame, which
 * every filtered call (and the "stack" case's bound) pays. Through field
 * 22 the file is at most about 300 bytes: a 15-byte comm, then numbers of
 * at most 20 digits. */
static __attribute__((noinline)) unsigned long long ct_ts_task_start(void) {
  char buf[512];
  long fd = ct_ts_raw(SYS_openat, AT_FDCWD, (long)"/proc/self/stat",
                      O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (ct_ts_failed(fd)) return 0;
  long n = ct_ts_raw(SYS_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
  ct_ts_raw(SYS_close, fd, 0, 0, 0, 0, 0);
  if (ct_ts_failed(n) || n <= 0) return 0;
  buf[n] = '\0';
  /* The command name may hold spaces and parentheses: fields resume after
   * the last ')'. Field 3 (state) follows it; field 22 is 19 fields on. */
  long i = n - 1;
  while (i >= 0 && buf[i] != ')') --i;
  if (i < 0) return 0;
  int field = 2;
  unsigned long long value = 0;
  for (++i; i < n; ++i) {
    if (buf[i] == ' ') {
      if (++field > 22) return value;
      continue;
    }
    if (field == 22 && buf[i] >= '0' && buf[i] <= '9')
      value = value * 10 + (unsigned long long)(buf[i] - '0');
  }
  /* The read ended inside field 22 or before it. */
  return 0;
}

/* Marks every signal of `bit` (bit sig - 1 for each) at once: the task's
 * start time is read once. */
static void ct_ts_own_mark_bits(unsigned long long bit) {
  if (bit == 0) return;
  int pid = ct_ts_getpid();
  unsigned long long start = ct_ts_task_start();
  for (int i = 0; i < CT_TS_OWN_SLOTS; ++i) {
    if (__atomic_load_n(&ct_ts_own[i].pid, __ATOMIC_ACQUIRE) == pid &&
        __atomic_load_n(&ct_ts_own[i].start, __ATOMIC_RELAXED) == start) {
      __atomic_or_fetch(&ct_ts_own[i].sigs, bit, __ATOMIC_ACQ_REL);
      return;
    }
  }
  unsigned i = __atomic_fetch_add(&ct_ts_own_next, 1, __ATOMIC_RELAXED) %
      CT_TS_OWN_SLOTS;
  __atomic_store_n(&ct_ts_own[i].pid, 0, __ATOMIC_RELAXED);
  __atomic_thread_fence(__ATOMIC_RELEASE);
  __atomic_store_n(&ct_ts_own[i].start, start, __ATOMIC_RELAXED);
  __atomic_store_n(&ct_ts_own[i].sigs, bit, __ATOMIC_RELAXED);
  __atomic_store_n(&ct_ts_own[i].pid, pid, __ATOMIC_RELEASE);
}
static void ct_ts_own_mark(int sig) {
  if (sig <= 0 || sig > 64) return;
  ct_ts_own_mark_bits(1ull << (sig - 1));
}

static int ct_ts_own_has(int sig) {
  if (sig <= 0 || sig > 64) return 0;
  int pid = ct_ts_getpid();
  unsigned long long start = 0, sigs = 0;
  int read_start = 0;
  for (int i = 0; i < CT_TS_OWN_SLOTS; ++i) {
    if (__atomic_load_n(&ct_ts_own[i].pid, __ATOMIC_ACQUIRE) != pid) continue;
    unsigned long long s = __atomic_load_n(&ct_ts_own[i].start,
        __ATOMIC_RELAXED);
    unsigned long long b = __atomic_load_n(&ct_ts_own[i].sigs,
        __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (__atomic_load_n(&ct_ts_own[i].pid, __ATOMIC_RELAXED) != pid) continue;
    if (!read_start) { start = ct_ts_task_start(); read_start = 1; }
    if (s == start) sigs |= b;
  }
  return (int)((sigs >> (sig - 1)) & 1);
}

/* ct_ts_win_view for a libc action read back. */
static void ct_ts_win_view_libc(const struct ct_ksigaction *prog,
                                struct sigaction *o) {
  void *handler = (void *)o->sa_sigaction;
  unsigned long flags = (unsigned long)(unsigned)o->sa_flags;
  ct_ts_win_view(prog, &handler, &flags, (void *)o->sa_restorer);
  o->sa_sigaction = (void (*)(int, siginfo_t *, void *))handler;
  o->sa_flags = (int)flags;
}

/* sigaction(3) while a shell window is open (see "Shell windows"): libc
 * builds the kernel's action (its restorer), so the stub's action is
 * installed through it and the program's is then completed from what the
 * kernel holds. */
static int ct_ts_win_sigaction(int sig, const struct sigaction *act,
                                struct sigaction *oact) {
  unsigned char saved[CT_KSIGSET_SIZE];
  ct_ts_block_all(saved);
  ct_ts_win_lock_take();
  struct ct_ksigaction prev;
  ct_ts_win_load(sig, &prev);
  int r;
  if (act != NULL &&
      ct_ts_win_wraps(sig, (void *)act->sa_sigaction,
                      (unsigned long)(unsigned)act->sa_flags)) {
    struct ct_ksigaction prog;
    memset(&prog, 0, sizeof(prog));
    prog.handler = (void *)act->sa_sigaction;
    prog.flags = (unsigned long)(unsigned)act->sa_flags;
    /* Stored before the stub can be delivered with it. */
    ct_ts_win_store(sig, &prog);
    struct sigaction stub;
    memcpy(&stub, act, sizeof(stub));
    stub.sa_sigaction = ct_ts_win_stub;
    stub.sa_flags |= SA_SIGINFO;
    r = real_sigaction(sig, &stub, oact);
    struct ct_ksigaction k;
    if (r != 0) {
      ct_ts_win_store(sig, &prev);
    } else if (!ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                        CT_KSIGSET_SIZE, 0, 0))) {
      /* The program's action as the kernel would hold it: libc's flags and
       * restorer, the program's handler and SA_SIGINFO. */
      k.handler = prog.handler;
      k.flags = (k.flags & ~(unsigned long)SA_SIGINFO) |
                (prog.flags & (unsigned long)SA_SIGINFO);
      ct_ts_win_store(sig, &k);
    }
  } else {
    r = real_sigaction(sig, act, oact);
    struct ct_ksigaction k;
    /* The program's latest action as the kernel holds it, for
     * ct_ts_win_view. */
    if (r == 0 && act != NULL &&
        !ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, sig, 0, (long)&k,
                                CT_KSIGSET_SIZE, 0, 0)))
      ct_ts_win_store(sig, &k);
  }
  if (r == 0 && oact != NULL) ct_ts_win_view_libc(&prev, oact);
  int saved_errno = errno;
  ct_ts_win_lock_drop();
  ct_ts_restore_mask(saved);
  errno = saved_errno;
  return r;
}

/* SIGCHLD (docs/contributors/architecture.md, "The parent's shim"): whether
 * the kernel reaps this process's children itself, read from the kernel,
 * never from the program's view: 1 when SIGCHLD is ignored, 2 when
 * SA_NOCLDWAIT is set, 0 otherwise, -1 when it cannot be read. */
CT_TS_HIDDEN int ct_trapsig_sigchld_state(void) {
  struct ct_ksigaction k;
  memset(&k, 0, sizeof(k));
  if (ct_ts_failed(ct_ts_raw(SYS_rt_sigaction, SIGCHLD, 0, (long)&k,
                             CT_KSIGSET_SIZE, 0, 0)))
    return -1;
  if (k.handler == (void *)SIG_IGN) return 1;
  if ((k.flags & SA_NOCLDWAIT) != 0) return 2;
  return 0;
}

/* The shim's note of a changed SIGCHLD action (linux_preload_runtime). */
extern void ct_note_sigchld_changed(int state);

static void ct_ts_note_sigchld(void) {
  ct_note_sigchld_changed(ct_trapsig_sigchld_state());
}

static int ct_ts_sigaction_impl_inner(int sig, const struct sigaction *act,
                                      struct sigaction *oact);

/* Every libc way to set an action comes here (sigaction, signal, the System
 * V and BSD calls); a SIGCHLD change is reported after it took effect. */
static int ct_ts_sigaction_impl(int sig, const struct sigaction *act,
                                struct sigaction *oact) {
  int r = ct_ts_sigaction_impl_inner(sig, act, oact);
  /* Whatever the result: a call that fails on the old action's pointer has
   * already installed the new one. Only the active image notes it: a
   * standing-down copy of the shim (a second preload) is reached through
   * the active one's own calls, inside its windows, and must do nothing. */
  if (ct_ts_active && act != NULL && sig == SIGCHLD) {
    int saved_errno = errno;
    ct_ts_note_sigchld();
    errno = saved_errno;
  }
  return r;
}

static int ct_ts_sigaction_impl_inner(int sig, const struct sigaction *act,
                                      struct sigaction *oact) {
  if (real_sigaction == NULL) ct_trapsig_prime();
  if (real_sigaction == NULL) { errno = ENOSYS; return -1; }
  /* The runtime's own installation of the handler, and anything before
   * activation, goes straight through. */
  if (!ct_ts_active ||
      (act != NULL && (void *)act->sa_sigaction == ct_ts_handler &&
        ct_ts_handler != NULL)) {
    int r = real_sigaction(sig, act, oact);
    /* libc writes the kernel's 8 bytes of sa_mask. */
    if (r == 0 && oact != NULL) ct_ts_clear_stamp(&oact->sa_mask);
    return r;
  }
  if (sig == CT_TRAP_SIGNAL) {
    struct ct_ts_action old;
    ct_ts_adopt_real_disposition();
    if (act != NULL) {
      struct ct_ts_action next;
      ct_ts_action_from_libc(&next, act);
      ct_ts_write_disposition(&next, &old);
    } else {
      ct_ts_write_disposition(NULL, &old);
    }
    if (oact != NULL) ct_ts_action_to_libc(oact, &old);
    return 0;
  }
  if (sig <= 0 || sig > 64) {
    int r = real_sigaction(sig, act, oact);
    if (r == 0 && oact != NULL) ct_ts_clear_stamp(&oact->sa_mask);
    return r;
  }
  struct sigaction copy;
  const struct sigaction *pass = act;
  int had_trap = 0;
  if (act != NULL) {
    memcpy(&copy, act, sizeof(copy));
    had_trap = sigismember(&copy.sa_mask, CT_TRAP_SIGNAL) == 1;
    sigdelset(&copy.sa_mask, CT_TRAP_SIGNAL);
    pass = &copy;
  }
  int old_trap = ct_ts_samask_trap[sig];
  int r;
  if (ct_ts_win_applies()) {
    r = ct_ts_win_sigaction(sig, pass, oact);
  } else {
    r = real_sigaction(sig, pass, oact);
    /* Read back before marking: the old action may be one it inherited. */
    int own = oact != NULL && ct_ts_own_has(sig);
    if (r == 0 && act != NULL) ct_ts_own_mark(sig);
    if (r == 0 && oact != NULL && !own) {
      /* A vfork child reading an action its parent's window stands in
       * for. */
      struct ct_ksigaction prog;
      ct_ts_win_load(sig, &prog);
      ct_ts_win_view_libc(&prog, oact);
    }
  }
  if (r == 0) {
    if (oact != NULL) ct_ts_clear_stamp(&oact->sa_mask);
    if (oact != NULL && old_trap) sigaddset(&oact->sa_mask, CT_TRAP_SIGNAL);
    if (act != NULL) ct_ts_samask_trap[sig] = (unsigned char)had_trap;
  }
  return r;
}

CT_TS_EXPORT int sigaction(int sig, const struct sigaction *act,
                            struct sigaction *oact) {
  return ct_ts_sigaction_impl(sig, act, oact);
}
CT_TS_EXPORT int __sigaction(int sig, const struct sigaction *act,
                              struct sigaction *oact) {
  return ct_ts_sigaction_impl(sig, act, oact);
}

/* sigprocmask / pthread_sigmask, through the given real function. */
static int ct_ts_mask_impl(ct_sigprocmask_fn real, int how,
                            const sigset_t *set, sigset_t *oset,
                            int returns_errno) {
  if (real == NULL) ct_trapsig_prime();
  if (real == NULL) {
    if (returns_errno) return ENOSYS;
    errno = ENOSYS;
    return -1;
  }
  if (!ct_ts_active) {
    int r = real(how, set, oset);
    /* libc writes the kernel's 8 bytes of the old mask. */
    if (r == 0 && oset != NULL) ct_ts_clear_stamp(oset);
    return r;
  }
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  int old_v = t->vblocked;
  int bit = 0;
  sigset_t copy;
  const sigset_t *pass = NULL;
  if (set != NULL) {
    memcpy(&copy, set, sizeof(copy));
    bit = sigismember(&copy, CT_TRAP_SIGNAL) == 1;
    sigdelset(&copy, CT_TRAP_SIGNAL);
    pass = &copy;
  }
  /* The old mask always comes back, so a real block the shim did not make
   * is seen (ct_ts_adopt_real_block); libc writes the kernel's 8 bytes of
   * it, and only those are copied to the program's oset. */
  sigset_t kold;
  memset(&kold, 0, sizeof(kold));
  int r = real(how, pass, &kold);
  if (r == 0) {
    int adopted = ct_ts_adopt_real_block(t, (const unsigned char *)&kold);
    if (adopted) old_v = 1;
    if (set != NULL || adopted)
      ct_ts_set_vblocked(t, ct_ts_next_vblocked(how, set != NULL, bit,
                                                old_v));
    if (oset != NULL) {
      /* Written after the change, through the kernel, so a bad pointer fails
       * the call with EFAULT as libc's own call would, instead of faulting
       * here. */
      ct_kmask_set_trap((unsigned char *)&kold, old_v);
      if (ct_ts_copy_out(oset, &kold, CT_KSIGSET_SIZE) != 0) {
        if (returns_errno) return EFAULT;
        errno = EFAULT;
        return -1;
      }
      ct_ts_clear_stamp(oset);
    }
  }
  return r;
}

CT_TS_EXPORT int sigprocmask(int how, const sigset_t *set, sigset_t *oset) {
  return ct_ts_mask_impl(real_sigprocmask, how, set, oset, 0);
}
CT_TS_EXPORT int pthread_sigmask(int how, const sigset_t *set,
                                  sigset_t *oset) {
  return ct_ts_mask_impl(real_pthread_sigmask, how, set, oset, 1);
}

/* <signal.h> and <spawn.h> declare the set arguments of sigpending,
 * sigsuspend, the set functions (sigismember, sigdelset, sigemptyset,
 * sigfillset, sigisemptyset, sigandset, sigorset),
 * posix_spawnattr_setsigmask, the waits on a set (sigwait, sigwaitinfo,
 * sigtimedwait) and signalfd `nonnull`, which lets the compiler delete a
 * NULL test in their definitions; libc tests it (EINVAL, or EFAULT from
 * the kernel; posix_spawnattr_setsigmask's NULL faults in libc, not in the
 * interposer), so the pointer is passed through an empty asm the compiler
 * cannot see into, into a local, which is what is tested. */
#define CT_TS_OPAQUE(pointer) __asm__("" : "+r"(pointer))

/* The pending set: the kernel's, plus a delivery the shim holds. */
CT_TS_EXPORT int sigpending(sigset_t *given) {
  if (real_sigpending == NULL) ct_trapsig_prime();
  if (real_sigpending == NULL) { errno = ENOSYS; return -1; }
  int r = real_sigpending(given);
  sigset_t *set = given;
  CT_TS_OPAQUE(set);
  if (r != 0 || set == NULL) return r;
  /* libc writes the kernel's 8 bytes. */
  ct_ts_clear_stamp(set);
  if (ct_ts_active && ct_ts_holds_delivery(ct_ts_thread_for_task()))
    ct_kmask_set_trap((unsigned char *)set, 1);
  return 0;
}

/* The set operations that read or remove one signal see the saved-mask
 * stamp, so the program's view of a saved mask through the API is the
 * view it would have without the shim: sigismember reports the trap signal
 * in a stamped set, and sigdelset of the trap signal removes the stamp
 * too. Everything else is libc's answer. These are pure functions of the
 * set, so they hold whether or not the virtualisation is active, and they
 * are async-signal-safe: when the constructor has not resolved libc's
 * functions yet, they answer here, as glibc's own code does (EINVAL for a
 * NULL set or a signal outside 1..NSIG-1), rather than calling dlsym.
 * glibc's own code uses internal forms of these operations that do not go
 * through the PLT, so it never reaches the interposers. The shim's own
 * calls (it links with -Bsymbolic) reach them, which is what it wants: a
 * stamped set a program passes to sigprocmask or sigaction is read as
 * blocking the trap signal. */
#define CT_TS_SET_WORD_BITS (8 * sizeof(unsigned long))

static int ct_ts_bad_set_signal(const sigset_t *set, int sig) {
  if (set != NULL && sig > 0 && sig < NSIG) return 0;
  errno = EINVAL;
  return 1;
}

CT_TS_EXPORT int sigismember(const sigset_t *given, int sig) {
  const sigset_t *set = given;
  CT_TS_OPAQUE(set);
  if (set != NULL && sig == CT_TRAP_SIGNAL && ct_ts_stamped(set)) return 1;
  if (real_sigismember != NULL) return real_sigismember(set, sig);
  if (ct_ts_bad_set_signal(set, sig)) return -1;
  return (int)((set->__val[(sig - 1) / CT_TS_SET_WORD_BITS] >>
                ((sig - 1) % CT_TS_SET_WORD_BITS)) &
                1ul);
}

CT_TS_EXPORT int sigdelset(sigset_t *given, int sig) {
  sigset_t *set = given;
  CT_TS_OPAQUE(set);
  int r;
  if (real_sigdelset != NULL) {
    r = real_sigdelset(set, sig);
  } else if (ct_ts_bad_set_signal(set, sig)) {
    r = -1;
  } else {
    set->__val[(sig - 1) / CT_TS_SET_WORD_BITS] &=
        ~(1ul << ((sig - 1) % CT_TS_SET_WORD_BITS));
    r = 0;
  }
  if (r == 0 && sig == CT_TRAP_SIGNAL) ct_ts_clear_stamp(set);
  return r;
}

/* glibc's set functions (2.42, measured: every byte past the first 8 left
 * as it was) read and write only the kernel's 8 bytes, so each one a
 * program can build or test a mask with sees the stamp here, and a set it
 * writes carries the trap signal as the real bit with no stamp left over:
 *   - sigemptyset / sigfillset clear a stamp (a set rebuilt in a buffer
 *     that held a saved mask, such as a ucontext's uc_sigmask before
 *     makecontext, is exactly what was asked for);
 *   - sigisemptyset reports a stamped set non-empty;
 *   - sigandset / sigorset combine the trap signal each operand carries
 *     (its bit or its stamp) and write it as the real bit; the rest of the
 *     first 8 bytes is libc's combination, and the destination's stamp is
 *     cleared. The real bit rather than the stamp because the result is a
 *     set the program built, not a saved mask: it is what the same calls
 *     give without the shim, and every reader agrees on it.
 * sigaddset needs nothing: adding the trap signal sets the bit, and adding
 * another leaves a stamped set stamped. glibc's checks are kept (EINVAL
 * for a NULL set). sigfillset is libc's, then the stamp is cleared: glibc
 * leaves out the signals it reserves for itself (SIGCANCEL and SIGSETXID,
 * 32 and 33: __clear_internal_signals in sysdeps/unix/sysv/linux/
 * internal-signals.h), which a plain fill here would add. When the
 * constructor has not resolved it yet, the fill is computed here as glibc
 * does rather than through dlsym. The others are computed here: glibc's
 * answer is a function of the first 8 bytes alone. Pure functions of their
 * operands: no activation, async-signal-safe. */
CT_TS_EXPORT int sigemptyset(sigset_t *given) {
  sigset_t *set = given;
  CT_TS_OPAQUE(set);
  if (set == NULL) {
    errno = EINVAL;
    return -1;
  }
  memset(set, 0, CT_KSIGSET_SIZE);
  ct_ts_clear_stamp(set);
  return 0;
}

CT_TS_EXPORT int sigfillset(sigset_t *given) {
  sigset_t *set = given;
  CT_TS_OPAQUE(set);
  if (set == NULL) {
    errno = EINVAL;
    return -1;
  }
  if (real_sigfillset != NULL) {
    if (real_sigfillset(set) != 0) return -1;
  } else {
    memset(set, 0xff, CT_KSIGSET_SIZE);
    /* glibc's internal signals (see above); NSIG > 33 on both targets. */
    for (int sig = 32; sig <= 33; ++sig)
      set->__val[(sig - 1) / CT_TS_SET_WORD_BITS] &=
          ~(1ul << ((sig - 1) % CT_TS_SET_WORD_BITS));
  }
  ct_ts_clear_stamp(set);
  return 0;
}

CT_TS_EXPORT int sigisemptyset(const sigset_t *given) {
  const sigset_t *set = given;
  CT_TS_OPAQUE(set);
  if (set == NULL) {
    errno = EINVAL;
    return -1;
  }
  if (ct_ts_stamped(set)) return 0;
  static const unsigned char none[CT_KSIGSET_SIZE];
  return memcmp(set, none, CT_KSIGSET_SIZE) == 0;
}

static int ct_ts_combine_sets(sigset_t *given_dest, const sigset_t *given_l,
                              const sigset_t *given_r, int both) {
  sigset_t *dest = given_dest;
  const sigset_t *l = given_l, *r = given_r;
  CT_TS_OPAQUE(dest);
  CT_TS_OPAQUE(l);
  CT_TS_OPAQUE(r);
  if (dest == NULL || l == NULL || r == NULL) {
    errno = EINVAL;
    return -1;
  }
  /* Read both operands before writing: the destination may be one. */
  int trap = both ? (ct_ts_saved_mask_blocks(l) && ct_ts_saved_mask_blocks(r))
                  : (ct_ts_saved_mask_blocks(l) || ct_ts_saved_mask_blocks(r));
  unsigned char lk[CT_KSIGSET_SIZE], rk[CT_KSIGSET_SIZE], out[CT_KSIGSET_SIZE];
  memcpy(lk, l, sizeof(lk));
  memcpy(rk, r, sizeof(rk));
  for (int i = 0; i < CT_KSIGSET_SIZE; ++i)
    out[i] = (unsigned char)(both ? (lk[i] & rk[i]) : (lk[i] | rk[i]));
  ct_kmask_set_trap(out, trap);
  memcpy(dest, out, sizeof(out));
  ct_ts_clear_stamp(dest);
  return 0;
}

CT_TS_EXPORT int sigandset(sigset_t *dest, const sigset_t *left,
                          const sigset_t *right) {
  return ct_ts_combine_sets(dest, left, right, 1);
}

CT_TS_EXPORT int sigorset(sigset_t *dest, const sigset_t *left,
                          const sigset_t *right) {
  return ct_ts_combine_sets(dest, left, right, 0);
}

/* posix_spawnattr_setsigmask stores the whole set, and the spawned child
 * installs only its first 8 bytes: a stamped set is normalised first (the
 * trap signal the program sees as the real bit, no stamp), so the child
 * starts with the trap signal blocked, as without the shim, and the new
 * image adopts that block (ct_trapsig_activate). ct_trapsig_spawn_attr
 * passes such an attribute through unchanged. Pure normalisation, so it
 * holds whether or not the virtualisation is active. */
CT_TS_EXPORT int posix_spawnattr_setsigmask(posix_spawnattr_t *attr,
                                            const sigset_t *given) {
  if (real_spawnattr_setsigmask == NULL) ct_trapsig_prime();
  if (real_spawnattr_setsigmask == NULL) return ENOSYS;
  const sigset_t *mask = given;
  CT_TS_OPAQUE(mask);
  if (mask == NULL || !ct_ts_stamped(mask))
    return real_spawnattr_setsigmask(attr, mask);
  sigset_t copy;
  memcpy(&copy, mask, sizeof(copy));
  ct_kmask_set_trap((unsigned char *)&copy, 1);
  ct_ts_clear_stamp(&copy);
  return real_spawnattr_setsigmask(attr, &copy);
}

/* The waits on a set (sigwait, sigwaitinfo, sigtimedwait, and
 * __sigtimedwait64 on 32-bit ARM) and signalfd give the kernel only the
 * set's first 8 bytes, so a set the program built from a saved mask that
 * carries the record would reach it without the trap signal. Such a set
 * is passed as a copy with the real bit and no record; any other set is
 * passed unchanged. glibc's own function does the call, so its
 * cancellation point, its EINTR handling and its siginfo fixup are
 * glibc's. A wait whose set holds the trap signal runs between the steps
 * of "Waits on the trap signal" (CT_TS_TRAP_WAIT), so it takes a delivery
 * the shim holds; any other wait is passed through, which is pure
 * normalisation: no activation needed, async-signal-safe. signalfd is
 * only normalised: it never reports the trap signal (a limit stated in
 * the header). The raw rt_sigtimedwait and signalfd4 get no normalisation:
 * their set is the kernel's 8 bytes, and the bytes after it need not
 * belong to it. */
static const sigset_t *ct_ts_kernel_set(const sigset_t *given,
                                        sigset_t *copy) {
  const sigset_t *set = given;
  CT_TS_OPAQUE(set);
  if (set == NULL || !ct_ts_stamped(set)) return set;
  memcpy(copy, set, sizeof(*copy));
  ct_kmask_set_trap((unsigned char *)copy, 1);
  ct_ts_clear_stamp(copy);
  return copy;
}

/* `call` (glibc's wait on `set`) between the steps of "Waits on the trap
 * signal" when the set holds the trap signal; as it stands otherwise. The
 * end is registered as a cancellation cleanup handler too: the waits are
 * cancellation points, and a thread cancelled in one must not run its own
 * cleanup handlers with the trap signal blocked for real. */
#define CT_TS_TRAP_WAIT(set, call) \
  ({ \
    int _r; \
    if (!ct_ts_wait_set_has_trap(set)) { \
      _r = (call); \
    } else { \
      struct ct_ts_trap_wait _w; \
      ct_ts_trap_wait_begin(&_w, 0); \
      pthread_cleanup_push(ct_ts_trap_wait_cleanup, &_w); \
      _r = (call); \
      pthread_cleanup_pop(0); \
      ct_ts_trap_wait_end(&_w); \
    } \
    _r; \
  })

CT_TS_EXPORT int sigwait(const sigset_t *given, int *sig) {
  if (real_sigwait == NULL) ct_trapsig_prime();
  if (real_sigwait == NULL) return ENOSYS;
  sigset_t copy;
  const sigset_t *set = ct_ts_kernel_set(given, &copy);
  return CT_TS_TRAP_WAIT(set, real_sigwait(set, sig));
}

CT_TS_EXPORT int sigwaitinfo(const sigset_t *given, siginfo_t *info) {
  if (real_sigwaitinfo == NULL) ct_trapsig_prime();
  if (real_sigwaitinfo == NULL) { errno = ENOSYS; return -1; }
  sigset_t copy;
  const sigset_t *set = ct_ts_kernel_set(given, &copy);
  return CT_TS_TRAP_WAIT(set, real_sigwaitinfo(set, info));
}

CT_TS_EXPORT int sigtimedwait(const sigset_t *given, siginfo_t *info,
                              const struct timespec *timeout) {
  if (real_sigtimedwait == NULL) ct_trapsig_prime();
  if (real_sigtimedwait == NULL) { errno = ENOSYS; return -1; }
  sigset_t copy;
  const sigset_t *set = ct_ts_kernel_set(given, &copy);
  return CT_TS_TRAP_WAIT(set, real_sigtimedwait(set, info, timeout));
}

#if defined(__arm__)
CT_TS_EXPORT int __sigtimedwait64(const sigset_t *given, siginfo_t *info,
                                  const void *timeout) {
  if (real_sigtimedwait64 == NULL) ct_trapsig_prime();
  if (real_sigtimedwait64 == NULL) { errno = ENOSYS; return -1; }
  sigset_t copy;
  const sigset_t *set = ct_ts_kernel_set(given, &copy);
  return CT_TS_TRAP_WAIT(set, real_sigtimedwait64(set, info, timeout));
}
#endif

CT_TS_EXPORT int signalfd(int fd, const sigset_t *given, int flags) {
  if (real_signalfd == NULL) ct_trapsig_prime();
  if (real_signalfd == NULL) { errno = ENOSYS; return -1; }
  sigset_t copy;
  return real_signalfd(fd, ct_ts_kernel_set(given, &copy), flags);
}

/* The libc waits that take a temporary mask. `temp` is the program's mask;
 * the call runs with a stripped copy and the virtual bit swapped in. */
#define CT_TS_WAIT(real_call, temp_mask, ...) \
  ({ \
    struct ct_ts_thread *_t = ct_ts_thread_for_task(); \
    int _saved = _t->vblocked; \
    int _temp = sigismember((temp_mask), CT_TRAP_SIGNAL) == 1; \
    int _r; \
    if (!_temp && (_t->held || ct_ts_process_held == 1)) { \
      _t->vblocked = 0; \
      ct_ts_run_held(_t); \
      _t->vblocked = _saved; \
      errno = EINTR; \
      _r = -1; \
    } else { \
      sigset_t _copy; \
      memcpy(&_copy, (temp_mask), sizeof(_copy)); \
      sigdelset(&_copy, CT_TRAP_SIGNAL); \
      ct_ts_set_vblocked(_t, _temp); \
      _r = real_call(__VA_ARGS__); \
      int _e = errno; \
      ct_ts_set_vblocked(_t, _saved); /* see ct_ts_wait_with_mask */ \
      errno = _e; \
    } \
    _r; \
  })

CT_TS_EXPORT int sigsuspend(const sigset_t *given) {
  if (real_sigsuspend == NULL) ct_trapsig_prime();
  if (real_sigsuspend == NULL) { errno = ENOSYS; return -1; }
  /* `nonnull` in <signal.h>: see CT_TS_OPAQUE. A NULL mask is the
   * kernel's to refuse (EFAULT). */
  const sigset_t *mask = given;
  CT_TS_OPAQUE(mask);
  if (!ct_ts_active || mask == NULL) return real_sigsuspend(mask);
  return CT_TS_WAIT(real_sigsuspend, mask, &_copy);
}

CT_TS_EXPORT int ppoll(struct pollfd *fds, nfds_t nfds,
                        const struct timespec *timeout, const sigset_t *mask) {
  if (real_ppoll == NULL) ct_trapsig_prime();
  if (real_ppoll == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL) return real_ppoll(fds, nfds, timeout, mask);
  return CT_TS_WAIT(real_ppoll, mask, fds, nfds, timeout, &_copy);
}

CT_TS_EXPORT int __ppoll_chk(struct pollfd *fds, nfds_t nfds,
                              const struct timespec *timeout,
                              const sigset_t *mask, size_t fdslen) {
  if (real_ppoll_chk == NULL) ct_trapsig_prime();
  if (real_ppoll_chk == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_ppoll_chk(fds, nfds, timeout, mask, fdslen);
  return CT_TS_WAIT(real_ppoll_chk, mask, fds, nfds, timeout, &_copy, fdslen);
}

CT_TS_EXPORT int pselect(int nfds, fd_set *r, fd_set *w, fd_set *e,
                          const struct timespec *timeout,
                          const sigset_t *mask) {
  if (real_pselect == NULL) ct_trapsig_prime();
  if (real_pselect == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_pselect(nfds, r, w, e, timeout, mask);
  return CT_TS_WAIT(real_pselect, mask, nfds, r, w, e, timeout, &_copy);
}

CT_TS_EXPORT int epoll_pwait(int epfd, struct epoll_event *events,
                              int maxevents, int timeout,
                              const sigset_t *mask) {
  if (real_epoll_pwait == NULL) ct_trapsig_prime();
  if (real_epoll_pwait == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_epoll_pwait(epfd, events, maxevents, timeout, mask);
  return CT_TS_WAIT(real_epoll_pwait, mask, epfd, events, maxevents, timeout,
                    &_copy);
}

CT_TS_EXPORT int epoll_pwait2(int epfd, struct epoll_event *events,
                              int maxevents, const struct timespec *timeout,
                              const sigset_t *mask) {
  if (real_epoll_pwait2 == NULL) ct_trapsig_prime();
  if (real_epoll_pwait2 == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_epoll_pwait2(epfd, events, maxevents, timeout, mask);
  return CT_TS_WAIT(real_epoll_pwait2, mask, epfd, events, maxevents, timeout,
                    &_copy);
}

#if defined(__arm__)
/* The time64 entries of the waits above (see real_ppoll64). The same
 * stripping, with the timeout passed through unread. Without them the
 * temporary mask of a program built with _TIME_BITS=64 reached the kernel
 * with the trap signal in it, blocking it for real for the whole wait. An
 * older glibc without an entry leaves its slot NULL; nothing then calls the
 * entry here, since the program could not have linked against it. */
CT_TS_EXPORT int __ppoll64(struct pollfd *fds, nfds_t nfds,
                            const void *timeout, const sigset_t *mask) {
  if (real_ppoll64 == NULL) ct_trapsig_prime();
  if (real_ppoll64 == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_ppoll64(fds, nfds, timeout, mask);
  return CT_TS_WAIT(real_ppoll64, mask, fds, nfds, timeout, &_copy);
}

CT_TS_EXPORT int __ppoll64_chk(struct pollfd *fds, nfds_t nfds,
                                const void *timeout, const sigset_t *mask,
                                size_t fdslen) {
  if (real_ppoll64_chk == NULL) ct_trapsig_prime();
  if (real_ppoll64_chk == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_ppoll64_chk(fds, nfds, timeout, mask, fdslen);
  return CT_TS_WAIT(real_ppoll64_chk, mask, fds, nfds, timeout, &_copy,
                    fdslen);
}

CT_TS_EXPORT int __pselect64(int nfds, fd_set *r, fd_set *w, fd_set *e,
                              const void *timeout, const sigset_t *mask) {
  if (real_pselect64 == NULL) ct_trapsig_prime();
  if (real_pselect64 == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_pselect64(nfds, r, w, e, timeout, mask);
  return CT_TS_WAIT(real_pselect64, mask, nfds, r, w, e, timeout, &_copy);
}

CT_TS_EXPORT int __epoll_pwait2_time64(int epfd, struct epoll_event *events,
                                        int maxevents, const void *timeout,
                                        const sigset_t *mask) {
  if (real_epoll_pwait2_time64 == NULL) ct_trapsig_prime();
  if (real_epoll_pwait2_time64 == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || mask == NULL)
    return real_epoll_pwait2_time64(epfd, events, maxevents, timeout, mask);
  return CT_TS_WAIT(real_epoll_pwait2_time64, mask, epfd, events, maxevents,
                    timeout, &_copy);
}
#endif

/* signal(3) and the System V / BSD calls, written over the virtual
 * sigaction and sigprocmask with glibc's semantics (glibc implements them
 * with internal calls no interposer sees). */
static sigset_t ct_ts_sigintr; /* siginterrupt(sig, 1) per signal */

CT_TS_EXPORT __sighandler_t signal(int sig, __sighandler_t handler) {
  struct sigaction act, old;
  if (handler == SIG_ERR || sig <= 0 || sig >= NSIG) {
    errno = EINVAL;
    return SIG_ERR;
  }
  memset(&act, 0, sizeof(act));
  act.sa_handler = handler;
  sigemptyset(&act.sa_mask);
  sigaddset(&act.sa_mask, sig);
  act.sa_flags = sigismember(&ct_ts_sigintr, sig) == 1 ? 0 : SA_RESTART;
  if (ct_ts_sigaction_impl(sig, &act, &old) < 0) return SIG_ERR;
  return old.sa_handler;
}
CT_TS_EXPORT __sighandler_t bsd_signal(int sig, __sighandler_t handler) {
  return signal(sig, handler);
}
/* ssignal(3) is glibc's BSD signal(). */
CT_TS_EXPORT __sighandler_t ssignal(int sig, __sighandler_t handler) {
  return signal(sig, handler);
}

/* System V signal(): the handler is reset when it runs and the signal is not
 * blocked while it runs. In a strict-standard build (-std=c11, or
 * _POSIX_C_SOURCE without _DEFAULT_SOURCE) the program's signal() is this
 * call (__sysv_signal). */
static __sighandler_t ct_ts_sysv_signal(int sig, __sighandler_t handler) {
  struct sigaction act, old;
  if (handler == SIG_ERR || sig <= 0 || sig >= NSIG) {
    errno = EINVAL;
    return SIG_ERR;
  }
  memset(&act, 0, sizeof(act));
  act.sa_handler = handler;
  sigemptyset(&act.sa_mask);
  act.sa_flags = SA_RESETHAND | SA_NODEFER;
  if (ct_ts_sigaction_impl(sig, &act, &old) < 0) return SIG_ERR;
  return old.sa_handler;
}
CT_TS_EXPORT __sighandler_t sysv_signal(int sig, __sighandler_t handler) {
  return ct_ts_sysv_signal(sig, handler);
}
CT_TS_EXPORT __sighandler_t __sysv_signal(int sig, __sighandler_t handler) {
  return ct_ts_sysv_signal(sig, handler);
}

CT_TS_EXPORT int siginterrupt(int sig, int interrupt) {
  struct sigaction act;
  if (ct_ts_sigaction_impl(sig, NULL, &act) < 0) return -1;
  if (interrupt) {
    sigaddset(&ct_ts_sigintr, sig);
    act.sa_flags &= ~SA_RESTART;
  } else {
    sigdelset(&ct_ts_sigintr, sig);
    act.sa_flags |= SA_RESTART;
  }
  return ct_ts_sigaction_impl(sig, &act, NULL);
}

static int ct_ts_one(int how, int sig, sigset_t *old) {
  sigset_t set;
  sigemptyset(&set);
  if (sigaddset(&set, sig) < 0) return -1;
  return sigprocmask(how, &set, old);
}

CT_TS_EXPORT int sighold(int sig) { return ct_ts_one(SIG_BLOCK, sig, NULL); }
CT_TS_EXPORT int sigrelse(int sig) { return ct_ts_one(SIG_UNBLOCK, sig, NULL); }

CT_TS_EXPORT int sigignore(int sig) {
  struct sigaction act;
  memset(&act, 0, sizeof(act));
  act.sa_handler = SIG_IGN;
  sigemptyset(&act.sa_mask);
  return ct_ts_sigaction_impl(sig, &act, NULL);
}

CT_TS_EXPORT __sighandler_t sigset(int sig, __sighandler_t disp) {
  sigset_t old;
  struct sigaction oact;
  if (disp == SIG_HOLD) {
    if (ct_ts_one(SIG_BLOCK, sig, &old) < 0) return SIG_ERR;
    if (sigismember(&old, sig) == 1) return SIG_HOLD;
    if (ct_ts_sigaction_impl(sig, NULL, &oact) < 0) return SIG_ERR;
    return oact.sa_handler;
  }
  struct sigaction act;
  memset(&act, 0, sizeof(act));
  act.sa_handler = disp;
  sigemptyset(&act.sa_mask);
  if (ct_ts_sigaction_impl(sig, &act, &oact) < 0) return SIG_ERR;
  if (ct_ts_one(SIG_UNBLOCK, sig, &old) < 0) return SIG_ERR;
  return sigismember(&old, sig) == 1 ? SIG_HOLD : oact.sa_handler;
}

/* BSD sigpause: the argument is a mask of the first 32 signals. Spelled
 * through an assembler name because <signal.h> under _GNU_SOURCE maps the
 * C name `sigpause` to the XSI `__xpg_sigpause`. */
CT_TS_EXPORT int ct_ts_bsd_sigpause(int mask) __asm__("sigpause");
CT_TS_EXPORT int ct_ts_bsd_sigpause(int mask) {
  sigset_t set;
  sigemptyset(&set);
  for (int sig = 1; sig < 32; ++sig)
    if (mask & (1u << (sig - 1))) sigaddset(&set, sig);
  return sigsuspend(&set);
}
/* XSI sigpause: the current mask without `sig`. */
CT_TS_EXPORT int __xpg_sigpause(int sig) {
  sigset_t set;
  if (sigprocmask(SIG_BLOCK, NULL, &set) < 0) return -1;
  if (sigdelset(&set, sig) < 0) return -1;
  return sigsuspend(&set);
}

static int ct_ts_bsd_mask(int how, int mask) {
  sigset_t set, old;
  sigemptyset(&set);
  for (int sig = 1; sig < 32; ++sig)
    if (mask & (1u << (sig - 1))) sigaddset(&set, sig);
  if (sigprocmask(how, &set, &old) < 0) return -1;
  int result = 0;
  for (int sig = 1; sig < 32; ++sig)
    if (sigismember(&old, sig) == 1) result |= (int)(1u << (sig - 1));
  return result;
}
CT_TS_EXPORT int sigblock(int mask) { return ct_ts_bsd_mask(SIG_BLOCK, mask); }
CT_TS_EXPORT int sigsetmask(int mask) {
  return ct_ts_bsd_mask(SIG_SETMASK, mask);
}
CT_TS_EXPORT int siggetmask(void) { return ct_ts_bsd_mask(SIG_BLOCK, 0); }

/* ------------------------------------------------------------------ */
/* Saved masks (see the header): the virtual trap bit is stamped into   */
/* the second 64-bit word of a saved sigset when it is saved, and read  */
/* back from there when it is restored.                                  */

/* Record the calling task's virtual trap bit in the saved sigset `mask`.
 * Only word 1 is written: the save itself writes word 0 (before or after
 * this, the order does not matter), and nothing in libc or the kernel
 * reads word 1. Re-entrant and async-signal-safe: raw system calls and the
 * task's own virtual state only. */
static void ct_ts_stamp_saved_mask(void *mask) {
  if (!ct_ts_active) return;
  uint64_t stamp =
      ct_ts_thread_for_task()->vblocked ? CT_TS_SAVED_TRAP_MAGIC : 0;
  memcpy((unsigned char *)mask + CT_KSIGSET_SIZE, &stamp, sizeof(stamp));
}

/* The save functions return twice: the buffer records the caller's stack
 * pointer and return address, and a later jump resumes there. A C wrapper
 * that called libc's function would record the wrapper's own frame, which
 * is gone by the time the program jumps back. So each is an assembly
 * trampoline that calls one of the helpers below with its argument
 * registers saved, restores the registers and the stack exactly as they
 * were at entry, and tail-jumps to the libc function the helper returned.
 * libc then sees the caller's frame and return address as if called
 * directly. The helper call returns before the jump, so the CET shadow
 * stack is as it was at entry too (libc's __sigsetjmp saves the shadow
 * stack pointer it finds, the caller's).
 *
 * The helpers are hidden (the trampolines reach them without the PLT) and
 * `used` (no C code calls them). On 32-bit ARM they are compiled in ARM
 * state, like the trampolines, so the plain `bl` needs no interworking. */
#if defined(__arm__)
#define CT_TS_TRAMPOLINE_HELPER \
  CT_TS_HIDDEN __attribute__((used, target("arm")))
#else
#define CT_TS_TRAMPOLINE_HELPER CT_TS_HIDDEN __attribute__((used))
#endif

static __attribute__((noreturn)) void ct_ts_missing_save_function(void) {
  /* Jumping to NULL would crash at an address that names nothing; the
   * save function is part of every glibc, so this does not happen. */
  abort();
}

/* __sigsetjmp(env, savemask), and the BSD setjmp(env) as savemask 1.
 * Returns libc's __sigsetjmp. */
CT_TS_TRAMPOLINE_HELPER void *ct_ts_sigsetjmp_prepare(
    struct __jmp_buf_tag *env, int savemask) {
  if (real___sigsetjmp == NULL) ct_trapsig_prime();
  if (real___sigsetjmp == NULL) ct_ts_missing_save_function();
  /* With savemask 0, libc records __mask_was_saved = 0 and no restore
   * reads the mask. */
  if (savemask != 0 && env != NULL) ct_ts_stamp_saved_mask(&env->__saved_mask);
  return (void *)real___sigsetjmp;
}

/* getcontext(ucp). Returns libc's getcontext. */
CT_TS_TRAMPOLINE_HELPER void *ct_ts_getcontext_prepare(ucontext_t *ucp) {
  if (real_getcontext == NULL) ct_trapsig_prime();
  if (real_getcontext == NULL) ct_ts_missing_save_function();
  if (ucp != NULL) ct_ts_stamp_saved_mask(&ucp->uc_sigmask);
  return (void *)real_getcontext;
}

/* The trampolines: default visibility, so they interpose libc's. glibc's
 * own setjmp is `mov $1, %esi; jmp __sigsetjmp`, and so is this one. libc's
 * _setjmp needs nothing: it saves no mask. */
#if defined(__x86_64__)
__asm__(
    "  .pushsection .text\n"
    "  .globl __sigsetjmp\n"
    "  .type __sigsetjmp, @function\n"
    "  .p2align 4\n"
    "__sigsetjmp:\n"
    "  .cfi_startproc\n"
    "  endbr64\n"
    ".Lct_ts_sigsetjmp_body:\n"
    /* Entry: %rsp = 8 (mod 16). Two pushes and 8 bytes make it 0 at the
     * call, as the ABI requires. */
    "  pushq %rdi\n"
    "  .cfi_adjust_cfa_offset 8\n"
    "  pushq %rsi\n"
    "  .cfi_adjust_cfa_offset 8\n"
    "  subq $8, %rsp\n"
    "  .cfi_adjust_cfa_offset 8\n"
    "  call ct_ts_sigsetjmp_prepare\n"
    "  addq $8, %rsp\n"
    "  .cfi_adjust_cfa_offset -8\n"
    "  popq %rsi\n"
    "  .cfi_adjust_cfa_offset -8\n"
    "  popq %rdi\n"
    "  .cfi_adjust_cfa_offset -8\n"
    "  jmp *%rax\n"
    "  .cfi_endproc\n"
    "  .size __sigsetjmp, .-__sigsetjmp\n"
    "\n"
    "  .globl setjmp\n"
    "  .type setjmp, @function\n"
    "  .p2align 4\n"
    "setjmp:\n"
    "  .cfi_startproc\n"
    "  endbr64\n"
    "  movl $1, %esi\n"
    "  jmp .Lct_ts_sigsetjmp_body\n"
    "  .cfi_endproc\n"
    "  .size setjmp, .-setjmp\n"
    "\n"
    "  .globl getcontext\n"
    "  .type getcontext, @function\n"
    "  .p2align 4\n"
    "getcontext:\n"
    "  .cfi_startproc\n"
    "  endbr64\n"
    "  pushq %rdi\n" /* %rsp = 0 (mod 16) at the call */
    "  .cfi_adjust_cfa_offset 8\n"
    "  call ct_ts_getcontext_prepare\n"
    "  popq %rdi\n"
    "  .cfi_adjust_cfa_offset -8\n"
    "  jmp *%rax\n"
    "  .cfi_endproc\n"
    "  .size getcontext, .-getcontext\n"
    "  .popsection\n");
#else /* 32-bit ARM EABI */
/* ARM state; `bx` to the address the helper returned handles an ARM or a
 * Thumb libc function. r0-r2 and lr are four words, which keeps the stack
 * 8-byte aligned at the call (AAPCS); r12 is the scratch register a tail
 * call may use. GCC states the instruction set at each function it emits,
 * so the `.arm` here does not leak into the C that follows. Each
 * trampoline has its own EHABI index entry, marked `.cantunwind`: without
 * one, an unwinder would read the trampoline with the entry of whatever
 * function the linker placed before it. A full `.save` entry would make
 * the object reference libgcc's __aeabi_unwind_cpp_pr* personality
 * routines, which the shim does not otherwise need. */
__asm__(
    "  .pushsection .text\n"
    "  .arm\n"
    "  .globl __sigsetjmp\n"
    "  .type __sigsetjmp, %function\n"
    "  .p2align 2\n"
    "__sigsetjmp:\n"
    "  .fnstart\n"
    ".Lct_ts_sigsetjmp_body:\n"
    "  push {r0, r1, r2, lr}\n"
    "  bl ct_ts_sigsetjmp_prepare\n"
    "  mov r12, r0\n"
    "  pop {r0, r1, r2, lr}\n"
    "  bx r12\n"
    "  .cantunwind\n"
    "  .fnend\n"
    "  .size __sigsetjmp, .-__sigsetjmp\n"
    "\n"
    "  .globl setjmp\n"
    "  .type setjmp, %function\n"
    "  .p2align 2\n"
    "setjmp:\n"
    "  .fnstart\n"
    "  mov r1, #1\n"
    "  b .Lct_ts_sigsetjmp_body\n"
    "  .cantunwind\n"
    "  .fnend\n"
    "  .size setjmp, .-setjmp\n"
    "\n"
    "  .globl getcontext\n"
    "  .type getcontext, %function\n"
    "  .p2align 2\n"
    "getcontext:\n"
    "  .fnstart\n"
    "  push {r0, lr}\n"
    "  bl ct_ts_getcontext_prepare\n"
    "  mov r12, r0\n"
    "  pop {r0, lr}\n"
    "  bx r12\n"
    "  .cantunwind\n"
    "  .fnend\n"
    "  .size getcontext, .-getcontext\n"
    "  .popsection\n");
#endif

/* Contexts: uc_sigmask is a mask like any other. */
CT_TS_EXPORT int setcontext(const ucontext_t *ucp) {
  if (real_setcontext == NULL) ct_trapsig_prime();
  if (real_setcontext == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || ucp == NULL) return real_setcontext(ucp);
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  int saved = t->vblocked;
  ucontext_t copy;
  memcpy(&copy, ucp, sizeof(copy));
  int next = ct_ts_saved_mask_blocks(&copy.uc_sigmask);
  sigdelset(&copy.uc_sigmask, CT_TRAP_SIGNAL);
  t->vblocked = next;
  if (t == &ct_ts_tls) ct_ts_note_blocked_tid(t->tid, next);
  int r = real_setcontext(&copy); /* returns only on failure */
  t->vblocked = saved;
  if (t == &ct_ts_tls) ct_ts_note_blocked_tid(t->tid, saved);
  return r;
}

CT_TS_EXPORT int swapcontext(ucontext_t *oucp, const ucontext_t *ucp) {
  if (real_swapcontext == NULL) ct_trapsig_prime();
  if (real_swapcontext == NULL) { errno = ENOSYS; return -1; }
  if (!ct_ts_active || ucp == NULL) return real_swapcontext(oucp, ucp);
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  int saved = t->vblocked;
  ucontext_t copy;
  memcpy(&copy, ucp, sizeof(copy));
  int next = ct_ts_saved_mask_blocks(&copy.uc_sigmask);
  sigdelset(&copy.uc_sigmask, CT_TRAP_SIGNAL);
  /* The save half: libc writes the real mask into word 0 of oucp's
   * uc_sigmask; the stamp records this context's virtual bit, so a
   * setcontext(oucp) from elsewhere restores it. Stamped before the
   * virtual bit changes to the next context's. */
  if (oucp != NULL) ct_ts_stamp_saved_mask(&oucp->uc_sigmask);
  t->vblocked = next;
  if (t == &ct_ts_tls) ct_ts_note_blocked_tid(t->tid, next);
  int r = real_swapcontext(oucp, &copy);
  /* Back here: either the switch failed or someone resumed `oucp`. Either
   * way the mask is the one this context had when it switched away. */
  t = ct_ts_thread_for_task();
  t->vblocked = saved;
  if (t == &ct_ts_tls) ct_ts_note_blocked_tid(t->tid, saved);
  return r;
}

/* siglongjmp out of a handler restores the virtual mask the jump buffer
 * saved (glibc's struct __jmp_buf_tag: __mask_was_saved, __saved_mask, and
 * the stamp the save recorded there). glibc's longjmp and _longjmp are the
 * same function, and a program built with _FORTIFY_SOURCE calls any of the
 * three as __longjmp_chk. */
static void ct_ts_before_longjmp(struct __jmp_buf_tag *env) {
  if (!ct_ts_active || env == NULL || !env->__mask_was_saved) return;
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  unsigned char *mask = (unsigned char *)&env->__saved_mask;
  int next = ct_ts_saved_mask_blocks(mask);
  /* libc restores the buffer's mask itself, so the real trap bit is
   * stripped in place, and the block is kept as the stamp: a buffer may be
   * jumped to again (a loop that siglongjmps back to its top on every
   * error), and each jump must restore the block. Not sigdelset, which
   * removes the stamp as well. */
  ct_kmask_set_trap(mask, 0);
  if (next) {
    uint64_t stamp = CT_TS_SAVED_TRAP_MAGIC;
    memcpy(mask + CT_KSIGSET_SIZE, &stamp, sizeof(stamp));
  }
  t->vblocked = next;
  if (t == &ct_ts_tls) ct_ts_note_blocked_tid(t->tid, next);
}

CT_TS_EXPORT __attribute__((noreturn)) void siglongjmp(sigjmp_buf env,
                                                        int value) {
  if (real_siglongjmp == NULL) ct_trapsig_prime();
  ct_ts_before_longjmp(env);
  real_siglongjmp(env, value);
  __builtin_unreachable();
}
CT_TS_EXPORT __attribute__((noreturn)) void longjmp(jmp_buf env, int value) {
  if (real_longjmp == NULL) ct_trapsig_prime();
  ct_ts_before_longjmp(env);
  real_longjmp(env, value);
  __builtin_unreachable();
}

/* glibc exports _longjmp as another alias of longjmp: it restores a saved
 * mask too. */
CT_TS_EXPORT __attribute__((noreturn)) void _longjmp(jmp_buf env, int value) {
  if (real__longjmp == NULL) ct_trapsig_prime();
  ct_ts_before_longjmp(env);
  if (real__longjmp != NULL) real__longjmp(env, value);
  real_siglongjmp(env, value);
  __builtin_unreachable();
}

/* _FORTIFY_SOURCE compiles siglongjmp, longjmp and _longjmp to
 * __longjmp_chk. */
CT_TS_EXPORT __attribute__((noreturn)) void __longjmp_chk(jmp_buf env,
                                                          int value) {
  if (real_longjmp_chk == NULL) ct_trapsig_prime();
  ct_ts_before_longjmp(env);
  if (real_longjmp_chk != NULL) real_longjmp_chk(env, value);
  real_siglongjmp(env, value);
  __builtin_unreachable();
}

/* Threads. A new thread starts with its creator's virtual mask, or with the
 * mask pthread_attr_setsigmask_np set; the attribute itself carries a
 * stripped mask, so glibc's internal sigprocmask in the new thread never
 * blocks the signal for real. */
#define CT_TS_ATTR_SLOTS 64
static struct {
  const void *volatile attr;
  int blocked;
} ct_ts_attr_masks[CT_TS_ATTR_SLOTS];
static volatile int ct_ts_attr_lock = 0;

static void ct_ts_attr_record(const pthread_attr_t *attr, int set, int blocked) {
  while (__atomic_exchange_n(&ct_ts_attr_lock, 1, __ATOMIC_ACQUIRE))
    ct_ts_cpu_relax();
  int free_slot = -1;
  for (int i = 0; i < CT_TS_ATTR_SLOTS; ++i) {
    if (ct_ts_attr_masks[i].attr == attr) {
      if (set) ct_ts_attr_masks[i].blocked = blocked;
      else ct_ts_attr_masks[i].attr = NULL;
      __atomic_store_n(&ct_ts_attr_lock, 0, __ATOMIC_RELEASE);
      return;
    }
    if (free_slot < 0 && ct_ts_attr_masks[i].attr == NULL) free_slot = i;
  }
  if (set && free_slot >= 0) {
    ct_ts_attr_masks[free_slot].attr = attr;
    ct_ts_attr_masks[free_slot].blocked = blocked;
  }
  __atomic_store_n(&ct_ts_attr_lock, 0, __ATOMIC_RELEASE);
}

/* -1: the attribute carries no recorded mask. */
static int ct_ts_attr_lookup(const pthread_attr_t *attr) {
  int result = -1;
  while (__atomic_exchange_n(&ct_ts_attr_lock, 1, __ATOMIC_ACQUIRE))
    ct_ts_cpu_relax();
  for (int i = 0; i < CT_TS_ATTR_SLOTS; ++i)
    if (ct_ts_attr_masks[i].attr == attr) result = ct_ts_attr_masks[i].blocked;
  __atomic_store_n(&ct_ts_attr_lock, 0, __ATOMIC_RELEASE);
  return result;
}

CT_TS_EXPORT int pthread_attr_setsigmask_np(pthread_attr_t *attr,
                                            const sigset_t *mask) {
  if (real_attr_setsigmask == NULL) ct_trapsig_prime();
  if (real_attr_setsigmask == NULL) return ENOSYS;
  if (!ct_ts_active || mask == NULL) {
    int r = real_attr_setsigmask(attr, mask);
    if (r == 0) ct_ts_attr_record(attr, 0, 0);
    return r;
  }
  sigset_t copy;
  memcpy(&copy, mask, sizeof(copy));
  int blocked = sigismember(&copy, CT_TRAP_SIGNAL) == 1;
  sigdelset(&copy, CT_TRAP_SIGNAL);
  int r = real_attr_setsigmask(attr, &copy);
  if (r == 0) ct_ts_attr_record(attr, 1, blocked);
  return r;
}

CT_TS_EXPORT int pthread_attr_getsigmask_np(const pthread_attr_t *attr,
                                            sigset_t *mask) {
  if (real_attr_getsigmask == NULL) ct_trapsig_prime();
  if (real_attr_getsigmask == NULL) return ENOSYS;
  int r = real_attr_getsigmask(attr, mask);
  if (r == 0 && mask != NULL) ct_ts_clear_stamp(mask);
  if (r == 0 && mask != NULL && ct_ts_attr_lookup(attr) == 1)
    sigaddset(mask, CT_TRAP_SIGNAL);
  return r;
}

CT_TS_EXPORT int pthread_attr_init(pthread_attr_t *attr) {
  if (real_attr_init == NULL) ct_trapsig_prime();
  if (real_attr_init == NULL) return ENOSYS;
  ct_ts_attr_record(attr, 0, 0);
  return real_attr_init(attr);
}

CT_TS_EXPORT int pthread_attr_destroy(pthread_attr_t *attr) {
  if (real_attr_destroy == NULL) ct_trapsig_prime();
  if (real_attr_destroy == NULL) return ENOSYS;
  ct_ts_attr_record(attr, 0, 0);
  return real_attr_destroy(attr);
}

struct ct_ts_start {
  void *(*start)(void *);
  void *arg;
};

static void *ct_ts_thread_start_blocked(void *raw) {
  struct ct_ts_start start = *(struct ct_ts_start *)raw;
  free(raw);
  ct_ts_tls.tid = ct_ts_gettid();
  ct_ts_tls.vblocked = 1;
  ct_ts_note_blocked_tid(ct_ts_tls.tid, 1);
  void *result = start.start(start.arg);
  ct_ts_note_blocked_tid(ct_ts_tls.tid, 0);
  return result;
}

CT_TS_EXPORT int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                                void *(*start)(void *), void *arg) {
  if (real_pthread_create == NULL) ct_trapsig_prime();
  if (real_pthread_create == NULL) return ENOSYS;
  if (!ct_ts_active) return real_pthread_create(thread, attr, start, arg);
  int blocked = -1;
  if (attr != NULL && real_attr_getsigmask != NULL) {
    sigset_t probe;
    /* Only an attribute that still carries a mask: an address reused by a
     * new attribute without one is not taken for the old one. */
    if (real_attr_getsigmask(attr, &probe) == 0)
      blocked = ct_ts_attr_lookup(attr);
  }
  if (blocked < 0) blocked = ct_ts_thread_for_task()->vblocked;
  /* A new thread's TLS starts unblocked; only a blocked one needs a word
   * from its creator. */
  if (!blocked) return real_pthread_create(thread, attr, start, arg);
  struct ct_ts_start *box = malloc(sizeof(*box));
  if (box == NULL) return EAGAIN;
  box->start = start;
  box->arg = arg;
  int r = real_pthread_create(thread, attr, ct_ts_thread_start_blocked, box);
  if (r != 0) free(box);
  return r;
}

#if defined(__x86_64__)
/* ------------------------------------------------------------------ */
/* Calls issued from a resume stub, outside the trap handler.           */
/*                                                                      */
/* A trapped rt_sigprocmask, a mask-taking wait and an inline           */
/* rt_sigreturn run from a resume stub of their site, in the program's  */
/* own context (linux_preload_runtime.nim, "A TRAPPED CALL WHOSE EFFECT */
/* LIVES IN THE INTERRUPTED CONTEXT RUNS OUTSIDE THE HANDLER"). The     */
/* kernel then sees the program's own arguments, so the virtual view is */
/* kept around the call instead of by rewriting it: the trap signal's   */
/* bit is read from the arguments before the call and the virtual state */
/* is updated after it, at the stub's trap.                             */

CT_TS_HIDDEN int ct_trapsig_active(void) { return ct_ts_active; }

/* Whether an rt_sigprocmask(how, set) would block the trap signal for real:
 * a readable set with its bit, and a `how` that blocks. An unreadable set
 * answers 1, so the caller keeps the call in the handler, where the kernel
 * refuses it with EFAULT. */
CT_TS_HIDDEN int ct_trapsig_set_would_block_trap(long how, long set) {
  if (set == 0 || (how != SIG_BLOCK && how != SIG_SETMASK)) return 0;
  unsigned char copy[CT_KSIGSET_SIZE];
  if (ct_ts_copy_in(copy, (const void *)set, sizeof(copy)) != 0) return 1;
  return ct_kmask_has_trap(copy);
}

/* A set the kernel must not be given as it stands: one that would block the
 * trap signal for real while the program's code runs. That is an
 * rt_sigprocmask that blocks it (the stub's own int3, and every patched site
 * after it, would be fatal), and the temporary mask of a wait that blocks
 * it: the kernel runs a handler that interrupts rt_sigsuspend, ppoll,
 * pselect6 or epoll_pwait with that temporary mask still in force (ORed
 * with the handler's sa_mask; it restores the saved mask only at the
 * handler's rt_sigreturn, kernel/signal.c signal_delivered and
 * restore_saved_sigmask), so a patched site in the handler would be fatal.
 * The stub is given a copy without the bit instead, in one of these slots:
 * the slot's address replaces the program's pointer in the register that
 * carries it, in the context the handler returns to (rsi for
 * rt_sigprocmask, the mask argument of a wait; for pselect6 the
 * { sigset, size } pair, which the slot holds too), and the stub's trap
 * finds the slot again by that value (the argument registers survive
 * `syscall`, and a restarted call keeps them), restores the program's
 * value and frees the slot. One slot is busy per such call between its two
 * traps, whatever runs in between (a handler of the program, interrupting
 * the stub, that makes the same call takes its own). A handler that leaves
 * the stub with longjmp before its trap keeps its slot; with every slot
 * busy, the call falls back to the in-handler form
 * (ct_ts_sigprocmask_in_context, ct_ts_wait_with_mask). */
#define CT_TS_MASK_SLOTS 64
struct ct_ts_mask_slot {
  volatile int busy;
  long program_value;
  unsigned char mask[CT_KSIGSET_SIZE];
  long pair[2];   /* pselect6: { mask, CT_KSIGSET_SIZE } */
};
static struct ct_ts_mask_slot ct_ts_mask_slots[CT_TS_MASK_SLOTS];

/* Take a free slot for `copy` (a set with the trap signal in it). Returns
 * the value to give the kernel in place of `program_value` (the slot's
 * mask, or its pair when `as_pair`), 0 when every slot is busy. */
static long ct_ts_mask_slot_take(unsigned char *copy, long program_value,
                                  int as_pair) {
  for (int i = 0; i < CT_TS_MASK_SLOTS; ++i) {
    struct ct_ts_mask_slot *slot = &ct_ts_mask_slots[i];
    int expected = 0;
    if (!__atomic_compare_exchange_n(&slot->busy, &expected, 1, 0,
                                      __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      continue;
    ct_kmask_set_trap(copy, 0);
    memcpy(slot->mask, copy, CT_KSIGSET_SIZE);
    slot->program_value = program_value;
    slot->pair[0] = (long)slot->mask;
    slot->pair[1] = CT_KSIGSET_SIZE;
    return as_pair ? (long)slot->pair : (long)slot->mask;
  }
  return 0;
}

/* At the stub's trap: the program's value for the register value `value`,
 * freeing the slot when it names one; else `value` itself. */
CT_TS_HIDDEN long ct_trapsig_stub_slot_release(long value) {
  for (int i = 0; i < CT_TS_MASK_SLOTS; ++i) {
    struct ct_ts_mask_slot *slot = &ct_ts_mask_slots[i];
    if (value != (long)slot->mask && value != (long)slot->pair) continue;
    long program_value = slot->program_value;
    __atomic_store_n(&slot->busy, 0, __ATOMIC_RELEASE);
    return program_value;
  }
  return value;
}

/* Before a trapped rt_sigprocmask (sigsetsize 8) is sent to its stub.
 * Returns 0 when it must be answered in the handler instead (an unreadable
 * set, which the kernel refuses with EFAULT and no change, or no free
 * slot); 1 to send it, with the program's virtual trap bit before and after
 * the call in *old_v / *new_v and, in *set_override, 0 or a slot's copy to
 * give the kernel in place of the program's set. */
CT_TS_HIDDEN int ct_trapsig_stub_mask_begin(const long *args, int *old_v,
                                            int *new_v, long *set_override) {
  int how = (int)args[0];
  const unsigned char *set = (const unsigned char *)args[1];
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  *old_v = t->vblocked;
  *new_v = *old_v;
  *set_override = 0;
  if (set == NULL) return 1;
  unsigned char copy[CT_KSIGSET_SIZE];
  if (ct_ts_copy_in(copy, set, sizeof(copy)) != 0) return 0;
  /* An invalid `how` fails with EINVAL and changes nothing. */
  if (how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK) return 1;
  int bit = ct_kmask_has_trap(copy);
  if (how == SIG_BLOCK) *new_v = *old_v || bit;
  else if (how == SIG_UNBLOCK) *new_v = *old_v && !bit;
  else *new_v = bit;
  /* Unblocking the trap signal for real is a no-op: only a set that would
   * block it needs a copy. */
  if (!bit || how == SIG_UNBLOCK) return 1;
  *set_override = ct_ts_mask_slot_take(copy, (long)set, 0);
  return *set_override != 0;
}

/* At the stub's trap, after the kernel ran the call with the program's
 * arguments (`args`, the set pointer restored). The old set the kernel
 * wrote carries the real trap bit, which is never set; the program's is
 * old_v. The change stands, as the kernel's does, unless the call failed
 * before making it (EFAULT after a readable set names oset, written after
 * the change). */
CT_TS_HIDDEN long ct_trapsig_stub_mask_end(const long *args, long result,
                                            int old_v, int new_v) {
  unsigned char *oset = (unsigned char *)args[2];
  long answer = result;
  if (result == 0 && oset != NULL) {
    /* The program's old set carries its virtual trap bit. One that cannot
     * be read back and rewritten (ct_kernel_copy, its loss reported) fails
     * the call with EFAULT, as a bad oset does; the change stands. */
    unsigned char old[CT_KSIGSET_SIZE];
    if (ct_ts_copy_in(old, oset, sizeof(old)) != 0) {
      answer = -EFAULT;
    } else {
      ct_kmask_set_trap(old, old_v);
      if (ct_ts_copy_out(oset, old, sizeof(old)) != 0) answer = -EFAULT;
    }
  }
  if (args[1] != 0 && (result == 0 || result == -EFAULT))
    ct_ts_set_vblocked_in_handler(ct_ts_thread_for_task(), new_v);
  return answer;
}

/* Before a mask-taking wait (rt_sigsuspend, ppoll, pselect6, epoll_pwait,
 * epoll_pwait2) is sent to its stub. Returns 2 to send it with no virtual
 * bookkeeping (no temporary mask, a size the kernel refuses, or the
 * virtualisation not active); 0 when it is answered in the handler (an
 * unreadable mask: EFAULT; a held delivery the temporary mask allows,
 * which interrupts the wait before it starts; or no free slot); 1 to send
 * it, with the program's virtual trap bit in *saved. The virtual bit
 * follows the temporary mask during the wait, as in ct_ts_wait_with_mask.
 * A temporary mask with the trap signal in it is given to the kernel as a
 * slot's copy without it (see the slots above): *override is then the
 * value that replaces argument *override_arg (0-based) for the stub, else
 * 0. Without the bit for real, an asynchronous trap signal that arrives
 * during the wait is held by the virtual view; the shim's handler that
 * holds it ends the wait with EINTR, where the kernel would have left it
 * pending without waking the wait. */
CT_TS_HIDDEN int ct_trapsig_stub_wait_begin(long nr, const long *args,
                                            int *saved, long *override,
                                            int *override_arg) {
  *override = 0;
  *override_arg = 0;
  if (!ct_ts_active) return 2;
  long pointer = 0, size = 0;
  int arg = 0, as_pair = 0;
  if (nr == SYS_rt_sigsuspend) {
    pointer = args[0];
    size = args[1];
    arg = 0;
  } else if (nr == SYS_ppoll) {
    pointer = args[3];
    size = args[4];
    arg = 3;
  } else if (nr == SYS_pselect6) {
    long pair[2];
    if (args[5] == 0) return 2;
    if (ct_ts_copy_in(pair, (const void *)args[5], sizeof(pair)) != 0)
      return 0;
    pointer = pair[0];
    size = pair[1];
    arg = 5;
    as_pair = 1;
  } else {
    pointer = args[4];  /* epoll_pwait, epoll_pwait2 */
    size = args[5];
    arg = 4;
  }
  if (pointer == 0 || size != CT_KSIGSET_SIZE) return 2;
  unsigned char copy[CT_KSIGSET_SIZE];
  if (ct_ts_copy_in(copy, (const void *)pointer, sizeof(copy)) != 0) return 0;
  int temp = ct_kmask_has_trap(copy);
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  if (!temp && (t->held || ct_ts_process_held == 1)) return 0;
  if (temp) {
    *override = ct_ts_mask_slot_take(copy, args[arg], as_pair);
    if (*override == 0) return 0;
    *override_arg = arg;
  }
  *saved = t->vblocked;
  ct_ts_set_vblocked(t, temp);
  return 1;
}

/* At the wait's stub trap: the program's own mask again. */
CT_TS_HIDDEN void ct_trapsig_stub_wait_end(int saved) {
  ct_ts_set_vblocked_in_handler(ct_ts_thread_for_task(), saved);
}

/* Before a trapped rt_sigtimedwait is sent to its stub ("Waits on the trap
 * signal"). Returns 2 to send it as it stands (the virtualisation is not
 * active, or the set does not hold the trap signal, or the kernel will
 * refuse it); 0 when it is answered in the handler (a delivery is held:
 * ct_trapsig_filter_syscall takes it); 1 to send it to the stub of its
 * class (CT_CTX_TWAIT), with a window open and the thread out of the
 * forwarding registry until the stub's trap (ct_trapsig_stub_trap_wait_end).
 * With the set holding the trap signal, every signal stays blocked from
 * here until the handler's rt_sigreturn installs the program's mask, so no
 * hold is made between this test and the stub's first instruction. */
CT_TS_HIDDEN int ct_trapsig_stub_trap_wait_begin(const long *args) {
  if (args[3] != CT_KSIGSET_SIZE) return 2;
  int state = ct_ts_wait_set_trap_state((const void *)args[0]);
  /* A set that could not be copied is answered in the handler, where
   * ct_trapsig_filter_syscall fails it with EFAULT. */
  if (state < 0) return 0;
  if (state == 0) return 2;
  unsigned char interrupted[CT_KSIGSET_SIZE];
  ct_ts_block_all(interrupted);
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  /* A delivery held for the process is made this thread's now: another
   * thread could otherwise take it between this test and the requeue of
   * ct_ts_trap_wait_raw, which would then wait inside the handler, with
   * every signal blocked, for one that is gone. */
  int expected = 1;
  if (!t->held &&
      __atomic_compare_exchange_n(&ct_ts_process_held, &expected, 2, 0,
                                  __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
    memcpy(&t->held_info, &ct_ts_process_held_info, sizeof(t->held_info));
    __atomic_store_n(&ct_ts_process_held, 0, __ATOMIC_RELEASE);
    t->held = 1;
  }
  if (t->held) return 0;
  ct_ts_win_open(t);
  t->stub_wait++;
  ct_ts_relist(t);
  return 1;
}

/* At the stub's trap of such a call. */
CT_TS_HIDDEN void ct_trapsig_stub_trap_wait_end(void) {
  struct ct_ts_thread *t = ct_ts_thread_for_task();
  if (t->stub_wait > 0) t->stub_wait--;
  ct_ts_relist(t);
  ct_ts_win_close(t);
}

/* Before an inline rt_sigreturn is issued from the program's stack. The
 * frame it restores begins at the stack pointer (x86-64: the kernel reads
 * the rt_sigframe at sp - 8, whose ucontext follows its 8-byte return
 * address; arch/x86/kernel/signal_64.c), and the ucontext's uc_sigmask is
 * the mask it installs. A handler may have added the trap signal to it;
 * installed for real, that would make the next patched site fatal, so the
 * bit is moved into the virtual mask, as for setcontext. A frame without
 * the bit leaves the virtual mask alone: the kernel builds every frame
 * with the real mask, which never carries it.
 *
 * THE ONE BUFFER READ DIRECTLY. When no copy through the kernel can be made
 * (ct_kernel_copy_unreported), the frame's mask is read and written
 * directly: rt_sigreturn cannot fail, so there is no error to answer with,
 * and the frame is the memory the kernel reads next, at this thread's own
 * stack pointer. A frame that is not readable and writable makes the
 * kernel's rt_sigreturn fail with a forced SIGSEGV; the direct access then
 * faults first, with the same signal, so it adds no failure. With the
 * access, a trap bit a handler put in its frame stays virtual instead of
 * being installed for real (architecture.md, "A program pointer is copied
 * through the kernel"). */
static long ct_ts_frame_copy(void *dst, const void *src, size_t n,
                             int out) {
  struct iovec local = {out ? (void *)src : dst, n};
  struct iovec remote = {out ? dst : (void *)src, n};
  long r = ct_ts_raw(out ? SYS_process_vm_writev : SYS_process_vm_readv,
                     ct_ts_getpid(), (long)&local, 1, (long)&remote, 1, 0);
  if (r == (long)n) return 0;
  if (r >= 0 || r == -EFAULT) return -EFAULT;
  long c = ct_kernel_copy_unreported(dst, src, n);
  if (c != CT_COPY_UNCHECKED) return c;
  memcpy(dst, src, n);
  return 0;
}
CT_TS_HIDDEN void ct_trapsig_before_sigreturn(unsigned long sp) {
  if (!ct_ts_active) return;
  /* glibc's ucontext_t has the kernel's layout up to uc_sigmask. */
  _Static_assert(offsetof(ucontext_t, uc_sigmask) == 40 + 256,
                  "uc_sigmask follows uc_flags, uc_link, uc_stack, sigcontext");
  unsigned char *mask =
      (unsigned char *)(sp + offsetof(ucontext_t, uc_sigmask));
  unsigned char copy[CT_KSIGSET_SIZE];
  if (ct_ts_frame_copy(copy, mask, sizeof(copy), 0) != 0) return;
  if (!ct_kmask_has_trap(copy)) return;
  ct_kmask_set_trap(copy, 0);
  if (ct_ts_frame_copy(mask, copy, sizeof(copy), 1) != 0) return;
  ct_ts_set_vblocked(ct_ts_thread_for_task(), 1);
}
#endif /* __x86_64__ */

#else /* no inline trap backend on this architecture */

struct ct_trapsig_exec_state { int blocked; int ignored; };
CT_TS_HIDDEN void ct_trapsig_prime(void) {}
CT_TS_HIDDEN void ct_trapsig_activate(void *handler) { (void)handler; }
CT_TS_HIDDEN void ct_trapsig_installed(void) {}
CT_TS_HIDDEN void ct_trapsig_resync(void) {}
CT_TS_HIDDEN int ct_trapsig_handler_flags(void) { return 0; }
CT_TS_HIDDEN int ct_trapsig_deliver(int signum, siginfo_t *info, void *uc) {
  (void)signum; (void)info; (void)uc;
  return CT_TRAPSIG_INACTIVE;
}
CT_TS_HIDDEN void ct_trapsig_die(int signum) { (void)signum; }
CT_TS_HIDDEN int ct_trapsig_filter_syscall(long nr, const long *args,
                                            long *result, void *ucontext) {
  (void)nr; (void)args; (void)result; (void)ucontext;
  return 0;
}
CT_TS_HIDDEN void ct_trapsig_exec_prepare(struct ct_trapsig_exec_state *s) {
  s->blocked = 0;
  s->ignored = 0;
}
CT_TS_HIDDEN void ct_trapsig_exec_failed(const struct ct_trapsig_exec_state *s) {
  (void)s;
}
CT_TS_HIDDEN const posix_spawnattr_t *ct_trapsig_spawn_attr(
    const posix_spawnattr_t *attr, posix_spawnattr_t *storage) {
  (void)storage;
  return attr;
}
CT_TS_HIDDEN int ct_trapsig_shell_prepare(void) { return 0; }
CT_TS_HIDDEN void ct_trapsig_shell_done(int blocked) { (void)blocked; }
CT_TS_HIDDEN void ct_trapsig_clone_before(long nr, const long *args) {
  (void)nr; (void)args;
}
CT_TS_HIDDEN void ct_trapsig_clone_after(long nr, const long *args,
                                        long result) {
  (void)nr; (void)args; (void)result;
}
CT_TS_HIDDEN void ct_trapsig_libc_clone_before(int flags, void *tls) {
  (void)flags; (void)tls;
}
CT_TS_HIDDEN void ct_trapsig_clear_sighand(void) {}
CT_TS_HIDDEN void ct_trapsig_libc_clone_after(int flags, void *tls,
                                              long result) {
  (void)flags; (void)tls; (void)result;
}

#endif
