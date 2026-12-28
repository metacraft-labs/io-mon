## The trap signal stays the shim's for the life of the image.
##
## WHY. On Linux the inline raw-syscall scan replaces each raw `syscall` of a
## monitored program with `int3`, which raises SIGTRAP on x86-64. A patched
## site is only as safe as that signal's disposition and mask, and a program
## can take the signal away after the shim's constructor has run: Go's
## runtime installs its own SIGTRAP handler in `initsig`, and any program can
## block the signal in a thread mask, in a handler's `sa_mask` or in a
## thread's start mask. The kernel forces the default action of a blocked or
## ignored synchronous trap, so the next patched site killed the process: a
## cgo Go program outside the store exited 133 under the shim and 0 without
## it. The fix (src/io_mon/hooks/linux_trap_signal.c, whose header states
## the rules): the shim keeps its handler as the real disposition,
## keeps the program's disposition and mask as virtual state, strips the
## signal from every real mask and delivers every trap that is not at a
## patched site to the virtual disposition.
##
## THE GATE. This file is the gate of those rules:
## tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim. Among its
## cases it bounds the stack the shim's trap paths add (replay and delivery
## to a program handler included) at 6 KiB, `TrapPathBudget` = 6144 bytes,
## so they fit Go's 32 KiB signal stack.
##
## WHAT THIS TEST GRADES. A host program built outside the store, so that
## `io-mon run` patches its one raw `syscall` (`raw6`), is run in one mode
## per case, first unmonitored (the control: the fixture does what it says)
## and then under `io-mon run`, which must give the same output and exit
## status. Each case opens a file of its own through the patched site, and
## the capture must record that open (the raw syscalls are still observed);
## where a signal ends the process, which classifies no trapped call, the
## capture must instead report that trapped call as lost:
##   - replace-libc / replace-raw: the host replaces the SIGTRAP handler after
##     the constructor (through sigaction(3) / a raw rt_sigaction at the
##     patched site), reads it back, then reaches the patched site;
##   - mask-thread / mask-raw: it blocks SIGTRAP in its thread mask (through
##     sigprocmask(3) / a raw rt_sigprocmask), reads the mask back, then
##     reaches the patched site;
##   - mask-syscall: it blocks SIGTRAP and SIGUSR1 with rt_sigprocmask through
##     libc's syscall(2), which the shim interposes and runs in the host's own
##     context, reaches the patched site, then reads the mask back the same
##     way and through sigprocmask(3): SIGUSR1 is blocked for real, SIGTRAP
##     virtually;
##   - mask-handler: a SIGUSR1 handler whose sa_mask holds SIGTRAP reaches the
##     patched site, and reading the action back shows SIGTRAP in its mask;
##   - uc-sigmask: an SA_SIGINFO SIGUSR1 handler changes the mask its thread
##     returns to through its context. Adding SIGTRAP to uc_sigmask leaves
##     SIGTRAP blocked once the handler returns: a raise stays pending (all
##     three pending routes report it) while the patched site still works.
##     A second run, given a context that shows SIGTRAP blocked, removes it:
##     the held raise runs once the handler returns. A third blocks SIGTRAP
##     with sigprocmask inside the handler, which its return undoes. Both
##     sigaction(3) and a raw rt_sigaction at the patched site read the
##     program's own handler back. Before the fix the first handler's
##     rt_sigreturn blocked SIGTRAP for real and the patched site killed the
##     host (exit 133, io-mon `819607b`); without the stub showing the
##     virtual bit in the context on entry, the second handler reads it
##     clear (`del-entry=0`);
##   - mask-attr: a thread started with pthread_attr_setsigmask_np({SIGTRAP})
##     reaches the patched site and sees SIGTRAP in its mask;
##   - stray: three `int3`s that are not patched sites reach the host's own
##     handler: the first returns, the second leaves by siglongjmp, the third
##     returns, and the mask after the siglongjmp no longer blocks SIGTRAP
##     (the second would otherwise have left it blocked, and the third trap
##     would have killed the process);
##   - stray-async: a raise(SIGTRAP) while SIGTRAP is blocked is held, and
##     runs once when the host unblocks it; while it is held, sigpending(2),
##     rt_sigpending through syscall(2) and a raw rt_sigpending at the
##     patched site all report SIGTRAP pending, and none does after;
##   - stray-dfl / stray-ign: a stray trap under a virtual SIG_DFL, or a
##     synchronous one under SIG_IGN, exits 133 (SIGTRAP);
##   - exec-blocked / exec-ign: an exec with SIGTRAP virtually blocked, or
##     virtually ignored, leaves the child seeing it blocked / ignored, and
##     the child's own patched site still works;
##   - stack: on a painted 64 KiB alternate stack, an SA_SIGINFO SIGUSR1
##     handler makes a raw rt_sigprocmask, a raw openat and an `int3` that
##     the host's SIGTRAP handler (also SA_ONSTACK) takes. SA_SIGINFO puts
##     the shim's stub in front of the handler, so its frames are counted
##     too. The extra depth the shim adds must stay within `TrapPathBudget`,
##     the bound linux_trap_signal.c states.
##     Go runs foreign handlers on its 32 KiB signal stack.
##   - vfork / clone-vm: a child sharing the host's memory (made by a thread
##     that has not called into the shim's signal functions yet, for vfork)
##     installs a SIGTRAP handler, blocks SIGTRAP and opens through the
##     patched site; the host's own disposition and mask are unchanged;
##   - spawn-blocked / spawn-setmask: posix_spawn gives the child the
##     virtual block, and a mask the host sets in the attributes reaches
##     the child as given (blocked from an unblocked host, empty from a
##     blocked one);
##   - system-blocked / popen-blocked / wordexp-blocked: the shell libc
##     starts through its internal posix_spawn (`exec`ing the same report
##     child) gets the virtual block, and so does the child it execs; the
##     host's patched site still works once the call has returned;
##   - system-window / wordexp-window: while system / wordexp wait for a
##     shell that execs a child which signals the host (the shell forks
##     nothing first: dash 0.5.12 clears its signal mask once it has started
##     a child, see `window_command`), a SIGUSR1 handler installed before the
##     call and an SA_RESETHAND SIGUSR2 handler it installs during the call
##     each reach the patched site on the waiting thread, and both read
##     their own actions back (sigaction(3) and a raw rt_sigaction at the
##     patched site), during the call and after it: SIGUSR2's as SIG_DFL
##     with the program's own flags (no SA_SIGINFO); inside the SIGUSR1
##     handler, SIGURG (SA_RESETHAND) and SIGWINCH fire together so that
##     SIGWINCH's handler runs after the kernel reset SIGURG and before
##     SIGURG's handler, and it reads SIGURG back the same way; then a
##     CLONE_VM | CLONE_VFORK child reads back SIGUSR1, which it inherited
##     (the program's handler, not the stub), and SIGURG as it set it itself
##     (SIG_DFL with SA_SIGINFO | SA_RESETHAND, the shape of a kernel reset);
##   - system-cancel: a thread that virtually blocks SIGTRAP is cancelled
##     while system waits for its shell, and its cancellation cleanup
##     handler reaches the patched site;
##   - pidfd-blocked / pidfdp-blocked / pidfd-setmask: the same as
##     spawn-blocked and spawn-setmask through pidfd_spawn / pidfd_spawnp;
##   - settls-clone / settls-inline / settls-syscall / settls-syscall3 /
##     settls-vfork / settls-vfork-inline: the host blocks SIGTRAP, then
##     starts a task sharing its memory on a TLS block of its own
##     (CLONE_SETTLS: a zeroed static-TLS area under a TCB that copies the
##     creator's DTV and guards, as a runtime that manages its own threads
##     lays one out). It is a thread made by glibc's clone(3) / by a raw
##     clone at a second patched site (through its resume stub) / by SYS_clone
##     or SYS_clone3 through syscall(2), or a vfork child made by glibc's
##     clone(3) / a raw clone at that site. The task reads SIGTRAP blocked
##     through syscall(2), a SIGTRAP it sends itself stays pending, and
##     unblocking runs the handler once;
##   - forward: a process-directed SIGTRAP while the main thread blocks it
##     is handled by the thread that does not;
##   - async-dfl-blocked: a raise(SIGTRAP) under SIG_DFL while blocked stays
##     pending, and the handler installed before the unblock takes it;
##   - sigsuspend-held: a SIGTRAP raised while sigsuspend's temporary mask
##     blocks it runs when sigsuspend restores a mask that allows it;
##   - rawmask: a raw rt_sigprocmask at the patched site (which the shim
##     runs inside its trap handler) changes the mask the host goes on with;
##   - efault: raw rt_sigaction / rt_sigprocmask / rt_sigsuspend with a bad
##     pointer fail with EFAULT;
##   - prehost: a library constructor that runs before the shim's installs a
##     SIGUSR1 handler whose sa_mask holds SIGTRAP; the handler reaches the
##     patched site and reading the action back still shows SIGTRAP. It also
##     installs an SA_SIGINFO SIGUSR2 handler that adds SIGTRAP to its
##     uc_sigmask: after it returns SIGTRAP reads blocked and the patched
##     site still works. Without putting such a handler behind the stub at
##     activation, the host dies at that site (exit 133);
##   - saved-*: the host blocks SIGTRAP, saves its context, unblocks SIGTRAP
##     and restores the context. SIGTRAP must be blocked again: a raise stays
##     pending (its handler has not run) while a patched site still works,
##     and unblocking runs the handler once. The save and restore pairs:
##     sigsetjmp(env, 1) / siglongjmp (saved-sigsetjmp), the same jumped to
##     twice, as a loop that siglongjmps back to its top on every error does
##     (saved-sigsetjmp-twice; both jumps must restore the block), the same
##     through a memcpy copy of the jump buffer (saved-copied-sigsetjmp), the
##     BSD setjmp function / longjmp (saved-setjmp) and / _longjmp
##     (saved-underscore-longjmp), getcontext / setcontext
##     (saved-getcontext), and swapcontext into a makecontext coroutine that
##     unblocks SIGTRAP and setcontexts back (saved-swapcontext; the
##     coroutine must also start with SIGTRAP blocked, the mask getcontext
##     saved for it). Each runs from two builds of the host: one without
##     _FORTIFY_SOURCE, which calls siglongjmp, longjmp and _longjmp, and one
##     with _FORTIFY_SOURCE=2 at -O2, which calls __longjmp_chk instead; a
##     case asserts the imported symbols of both, so neither restore path is
##     tested vacuously. glibc saves the real mask with libc-internal calls,
##     and the real mask never blocks SIGTRAP, so the shim stamps the
##     virtual bit into the saved sigset (linux_trap_signal.c, "Saved
##     masks"). Each case also checks that the held raise is reported
##     pending by all three routes (`pending=111`). Before the stamp, all
##     fourteen failed under the shim: after the jump SIGTRAP read unblocked
##     and the raise ran the handler at once (`after-jump-blocked=0
##     got-before-unblock=1`), and in the swapcontext case, whose resumed
##     half was already right (the swapcontext wrapper restores the
##     caller's virtual mask on resume), the coroutine started with SIGTRAP
##     unblocked (`co-entry-blocked=0`). With the stamp but before the
##     pending set was virtual, they and stray-async failed on
##     `pending=000` alone. saved-sigsetjmp-twice failed on its second jump
##     (`first-jump-blocked=1`, then `after-jump-blocked=0`) while the
##     restore stripped SIGTRAP from the buffer with sigdelset, which
##     removes the stamp too;
##   - saved-ismember: sigismember reads SIGTRAP in a mask saved while it
##     was blocked (getcontext's uc_sigmask, sigsetjmp's saved mask, and a
##     copy of the first); saved-delset / saved-delset-sigsetjmp: sigdelset
##     of SIGTRAP from such a saved mask, then the restore, leaves SIGTRAP
##     unblocked, so a raise runs the handler at once; saved-oset: the same
##     when sigprocmask writes its old mask, which no longer blocks SIGTRAP,
##     over the saved one. All from both builds; the symbol case asserts
##     both import sigismember, sigdelset and sigpending (glibc's headers
##     do not inline them), so the shim's interposers of them are what is
##     exercised. With the stamp alone (libc's set operations and old-mask
##     writes blind to it) all eight failed: `ctx-ismember=0
##     jmp-ismember=0 copy-ismember=0`, and `after-jump-blocked=1
##     got-at-raise=0` for the other three. saved-emptyset: the same after
##     sigemptyset rebuilds the saved mask (as before a makecontext); glibc's
##     sigemptyset writes only the kernel's 8 bytes, so until it was
##     interposed the stamp survived it (`after-jump-blocked=1
##     got-at-raise=0`, both builds);
##   - stamped-*: every other entry that takes a set from the program, given
##     getcontext's mask saved while SIGTRAP was blocked, reads SIGTRAP in
##     it: stamped-setops (sigisemptyset, sigorset, sigandset with a set
##     that holds SIGTRAP and with one that does not, sigemptyset and
##     sigfillset over the saved mask), stamped-setmask (sigprocmask's set),
##     stamped-sigsuspend / stamped-ppoll (a temporary mask: a SIGTRAP raised
##     by a SIGALRM handler during the wait runs after it), stamped-samask
##     (sigaction's sa_mask), stamped-attr (pthread_attr_setsigmask_np) and
##     stamped-spawn (posix_spawnattr_setsigmask: the child starts with
##     SIGTRAP blocked). Before the set functions and
##     posix_spawnattr_setsigmask were interposed, stamped-setops failed
##     (`isempty=1 or-empty=0 and-trap=0 ... emptied=1`) and stamped-spawn
##     failed (`child-trap-blocked=0`); the others already passed, their
##     entries reading the set through sigismember. stamped-setops also
##     checks that sigfillset leaves out glibc's internal signals 32 and 33
##     (`fill-internal=0`): an interposer that filled the set itself added
##     them (`fill-internal=2`);
##   - sigsuspend-null: sigsuspend(NULL) fails with EFAULT. Its interposer's
##     NULL test was one a compiler may delete (`nonnull` in <signal.h>);
##     gcc -O3 did, the -O0 shim this test builds does not, so the case
##     passed before the fix too and guards the behaviour;
##   - wait-*: waiting on SIGTRAP. wait-thread / wait-process: a SIGTRAP
##     sent to the waiting thread (pthread_kill) or to the process (kill)
##     while the main thread is in sigwait is taken by the wait (the kernel
##     dequeues a signal of the waited set that arrives during the wait,
##     blocked or not); wait-other: a wait whose set does not hold SIGTRAP
##     leaves a held one held; wait-cancel: a thread cancelled in sigwait
##     runs a cleanup handler that reaches the patched site. wait-saved: the wait
##     set is getcontext's mask saved while SIGTRAP was blocked; sigwait,
##     sigwaitinfo and sigtimedwait each take a SIGTRAP sent (tgkill) once
##     the thread is inside rt_sigtimedwait (read from
##     /proc/self/task/<tid>/syscall, so it never arrives before the wait),
##     and a signalfd made from that mask holds SIGTRAP (its fdinfo
##     sigmask). glibc passes the kernel only the set's first 8 bytes, so
##     until these took the saved-mask record as SIGTRAP the waits never
##     returned (exit 142, alarm) and the signalfd's mask lacked it. Each
##     mode arms alarm(10), so a wait that never returns ends with SIGALRM.
##   - wait-held-*: a wait on SIGTRAP made after a SIGTRAP was sent while
##     the host blocked it, so the signal is pending when the wait starts
##     and the wait must take it at once: sigwait, sigwaitinfo and
##     sigtimedwait after a raise (a delivery held for the thread);
##     sigwaitinfo after kill(getpid()) in a one-thread host (held for the
##     process); rt_sigtimedwait through syscall(2) and at the patched site
##     (raw); and sigwait and a loop around the raw call at the patched site
##     while a SIGUSR1 handler, sent once the host is inside
##     rt_sigtimedwait, raises SIGTRAP (held while the handler runs, which
##     the kernel leaves pending for the resumed wait). The shim kept
##     SIGTRAP really unblocked and held each one in its own state, which
##     the kernel never saw, so before the fix (io-mon `727b9ce1`) sigwait
##     and sigwaitinfo never returned (exit 142, alarm), sigtimedwait and
##     the syscall(2) form timed out (r=-1) and the raw form returned
##     -EAGAIN (r=-11), each leaving SIGTRAP pending (pending-after=111);
##   - wait-signalfd: the stated limit. Unmonitored, a signalfd made after
##     a held raise reads SIGTRAP; under the shim it is not readable, the
##     signal stays pending in the host's view, and sigwait then takes it.
## A cgo Go program is a further host: it must print the same line and exit
## 0 under the shim, and its raw open of a file must be recorded. It is
## built with `IO_MON_TEST_GO` when that is set, else with the `go` on PATH.
## repro.nim's `uses: "go"` (Reprobuild's stdlib package) and the dev shell
## (flake input `nixpkgs-repro-go`) supply the same Go derivation, so
## `repro test` and `just test` build the same host.
##
## Falsifying mutations, each run against this test: forwarding sigaction(3)
## to libc unchanged turns replace-libc red (exit 133) and the Go host red
## (exit 133); forwarding sigprocmask(3) unchanged turns mask-thread red;
## leaving SIGTRAP in a handler's sa_mask turns mask-handler red; one
## disposition for every task sharing the memory turns vfork and clone-vm
## red (the parent sees the child's handler); leaving posix_spawn's
## attributes alone turns spawn-blocked red, and overriding a mask the
## program set turns spawn-setmask red; leaving the real mask alone around
## system, popen and wordexp turns system-blocked, popen-blocked and
## wordexp-blocked red (the child reports SIGTRAP unblocked: io-mon
## `7d3b979`, before the fix); undoing that block only when system returns,
## not when a cancellation unwinds it, turns system-cancel red (the cleanup
## handler's patched site kills the host, exit 133); leaving program
## handlers in place while system and wordexp wait turns system-window and
## wordexp-window red (the SIGUSR1 handler's patched site kills the host,
## exit 133: io-mon `9802b14`); leaving pidfd_spawn's
## attributes alone turns pidfd-blocked and pidfdp-blocked red; holding a
## process-directed delivery instead of forwarding it turns forward red;
## applying a trapped rt_sigprocmask to the handler's own mask (undone by
## its rt_sigreturn) turns rawmask red; not stamping a saved mask (or not reading the stamp
## on restore) turns every saved-* case red as described above, and not
## interposing _longjmp turns saved-underscore-longjmp (unfortified) red;
## not reporting a held delivery as pending turns stray-async and the
## saved-* restore cases red; not carrying the creator's trap bit to a
## CLONE_SETTLS task turns every settls-* case red (the task reads
## `blocked=0 held=0`: io-mon `9802b14` and `850a4cc` for the four cases
## other than settls-syscall*, and `6fb77e2` for all six, each before the
## fix), and removing one route's hooks turns only that route's cases red:
## libc's clone(3), settls-clone and settls-vfork; the trapped site,
## settls-inline and settls-vfork-inline (both measured on `850a4cc` plus
## the fix); the syscall(2) replacement's `ct_trapsig_clone_before` call,
## settls-syscall and settls-syscall3 (measured on `ec511c3`).
##
## x86_64 only. The 32-bit ARM trap signal is SIGILL (the `udf` the scanner
## writes there), and the same code serves it, but no x86-64 CI job runs it:
## this gate does not cover the 32-bit ARM SIGILL path.
##
## Mocks: none. Real shim, real host programs, real compilers, real kernel.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = getEnv("STACKABLE_HOOKS_SRC",
    repoRoot.parentDir() / "nim-stackable-hooks" / "src")
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  TrapPathBudget = 6144
    ## Bytes of a signal stack the shim's trap paths may add, replay and the
    ## delivery to a program handler included. Measured on x86_64 (gcc, the
    ## default -O0 shim build); see the "stack" case.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil;
         dir = ""): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env, workingDir = dir,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const hostSource = """
/* The saved-* cases are built twice: once without _FORTIFY_SOURCE (the
 * program calls siglongjmp / longjmp / _longjmp) and once with
 * _FORTIFY_SOURCE=2 at -O2 (the program calls __longjmp_chk). A compiler
 * wrapper may add its own -D_FORTIFY_SOURCE after the command line's, so
 * the choice is made here, before any header is read. */
#if defined(TRAP_HOST_UNFORTIFIED)
#undef _FORTIFY_SOURCE
#elif defined(TRAP_HOST_FORTIFIED)
#undef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 2
#endif
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/signalfd.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <wordexp.h>

extern char **environ;

/* The host's one raw `syscall` instruction: the shim patches it. */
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

/* Open (and close) `name` through the patched site; 1 on success. */
static int raw_open(const char *name) {
  long fd = raw6(SYS_openat, AT_FDCWD, (long)name, O_RDONLY, 0, 0, 0);
  if (fd < 0) return 0;
  raw6(SYS_close, fd, 0, 0, 0, 0, 0);
  return 1;
}

static int trap_blocked(void) {
  sigset_t m;
  sigemptyset(&m);
  pthread_sigmask(SIG_BLOCK, NULL, &m);
  return sigismember(&m, SIGTRAP);
}

struct kact { void *handler; unsigned long flags; void *restorer;
              unsigned long mask; };

static volatile int trap_calls = 0;
static volatile int trap_sync = 0;
static volatile int in_handler_blocked = -1;
static sigjmp_buf jump;
static volatile int jump_armed = 0;

static void on_trap(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)uc;
  trap_calls++;
  trap_sync = info->si_code > 0;
  in_handler_blocked = trap_blocked();
  if (jump_armed) { jump_armed = 0; siglongjmp(jump, 1); }
}

static void install_trap_handler(int extra) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_trap;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO | extra;
  sigaction(SIGTRAP, &sa, NULL);
}

static volatile int usr1_open = 0;
static void on_usr1(int sig) { (void)sig; usr1_open = raw_open("in-mask-handler.txt"); }

static void *attr_thread(void *arg) {
  (void)arg;
  int blocked = trap_blocked();
  int opened = raw_open("in-mask-attr.txt");
  printf("thread-trap-blocked=%d open=%d\n", blocked, opened);
  return NULL;
}

/* stack: SIGUSR1 on a painted alternate stack makes a raw rt_sigprocmask, a
 * raw openat and a stray int3 the host's SIGTRAP handler takes. */
static void on_usr1_stack(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)info; (void)uc;
  unsigned long k = 0;
  raw6(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)&k, 8, 0, 0);
  usr1_open = raw_open("in-stack.txt");
  __asm__ volatile("int3");
}

#define ALT (64 * 1024)

/* vfork / clone-vm: a child sharing the parent's memory installs a SIGTRAP
 * handler, blocks SIGTRAP and opens through the patched site. Its handler
 * table and mask are its own (no CLONE_SIGHAND), so the parent's must be
 * as they were. The child reports through the shared memory. */
static volatile int child_blocked = -1;
static volatile int child_open = -1;

static int shared_memory_child(void *arg) {
  (void)arg;
  install_trap_handler(0);
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTRAP);
  sigprocmask(SIG_BLOCK, &m, NULL);
  child_blocked = trap_blocked();
  child_open = raw_open("in-shared-child.txt");
  return 0;
}

static void report_shared_child(const char *mode, int status) {
  struct sigaction o;
  sigaction(SIGTRAP, NULL, &o);
  printf("%s child-blocked=%d child-open=%d child-exit=%d "
         "parent-handler-dfl=%d parent-blocked=%d parent-open=%d\n",
         mode, child_blocked, child_open,
         WIFEXITED(status) ? WEXITSTATUS(status) : -1,
         o.sa_handler == SIG_DFL, trap_blocked(),
         raw_open("in-shared-parent.txt"));
}

/* The vfork is made by a thread that has not called into the shim's
 * signal functions yet, so its thread state is still unclaimed when the
 * child first reaches it. */
static void *vfork_thread(void *arg) {
  (void)arg;
  pid_t pid = vfork();
  if (pid == 0) _exit(shared_memory_child(NULL));
  int status = 0;
  if (pid < 0 || waitpid(pid, &status, 0) != pid) return (void *)1;
  report_shared_child("vfork", status);
  return NULL;
}

static char clone_stack[64 * 1024] __attribute__((aligned(16)));

/* forward: the handler records the thread a process-directed SIGTRAP
 * reached. */
static volatile int handled_tid = 0;
static volatile int waiter_ready = 0;
static volatile int waiter_stop = 0;
static void on_trap_tid(int sig) { (void)sig; handled_tid = gettid(); }
static void *unblocked_waiter(void *arg) {
  (void)arg;
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTRAP);
  pthread_sigmask(SIG_UNBLOCK, &m, NULL);
  waiter_ready = gettid();
  while (!waiter_stop) usleep(1000);
  return NULL;
}

static int spawn_report(const char *self, const char *dir,
                        const posix_spawnattr_t *attr) {
  pid_t pid;
  char *args[] = {(char *)self, "report", (char *)dir, NULL};
  if (posix_spawn(&pid, "/proc/self/exe", NULL, attr, args, environ) != 0)
    return -1;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* pidfd_spawn / pidfd_spawnp: the same child, started through glibc's
 * internal spawn, which the exported posix_spawn interposer never sees. */
static int pidfd_spawn_report(const char *self, const char *dir,
                              const posix_spawnattr_t *attr, int use_path) {
  int pidfd = -1;
  char *args[] = {(char *)self, "report", (char *)dir, NULL};
  int rc = use_path
    ? pidfd_spawnp(&pidfd, self, NULL, attr, args, environ)
    : pidfd_spawn(&pidfd, "/proc/self/exe", NULL, attr, args, environ);
  if (rc != 0) return -1;
  siginfo_t info;
  memset(&info, 0, sizeof info);
  if (waitid(P_PIDFD, pidfd, &info, WEXITED) != 0) return -1;
  close(pidfd);
  return info.si_code == CLD_EXITED ? info.si_status : -1;
}

/* The shell command that system, popen and wordexp run: the same child. */
static void report_command(char *buf, size_t size, const char *self,
                           const char *dir) {
  snprintf(buf, size, "exec '%s' report '%s'", self, dir);
}

/* window-handler: handlers that run while system or wordexp wait for their
 * shell, on the thread that waits. The SIGUSR1 handler was installed before
 * the call; it installs the SIGUSR2 handler during it. Each reaches the
 * patched site, and each reads its own action back (through sigaction(3)
 * and through a raw rt_sigaction at the patched site). */
static void on_window_usr2(int sig);
static void on_window_usr1(int sig, siginfo_t *info, void *uc);
static volatile int window_usr1_open = -1, window_usr2_open = -1;
static volatile int window_usr1_query = -1, window_usr1_raw = -1;
static volatile int window_usr2_query = -1;
/* The gap between the kernel's reset of an SA_RESETHAND action and the
 * shim's repair of its flags: SIGURG (SA_RESETHAND) and SIGWINCH are made
 * pending together and unblocked at once. The kernel dequeues SIGURG first
 * (the lower number), resets it, then stacks SIGWINCH's frame on top, so
 * SIGWINCH's handler runs before SIGURG's: it reads SIGURG's action back in
 * that gap. */
static volatile int window_gap_query = -1, window_gap_raw = -1;
static volatile int window_urg_ran = 0;
static void on_window_urg(int sig) { (void)sig; window_urg_ran = 1; }
static void on_window_winch(int sig) {
  (void)sig;
  struct sigaction o;
  sigaction(SIGURG, NULL, &o);
  window_gap_query = window_urg_ran == 0 && o.sa_handler == SIG_DFL &&
                     (o.sa_flags & SA_SIGINFO) == 0 &&
                     (o.sa_flags & SA_RESETHAND) != 0;
  struct kact k;
  memset(&k, 0, sizeof k);
  raw6(SYS_rt_sigaction, SIGURG, 0, (long)&k, 8, 0, 0);
  window_gap_raw = k.handler == (void *)SIG_DFL &&
                   (k.flags & SA_SIGINFO) == 0 &&
                   (k.flags & SA_RESETHAND) != 0;
}
static void window_gap(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sigemptyset(&sa.sa_mask);
  sa.sa_handler = on_window_urg;
  sa.sa_flags = SA_RESETHAND;
  sigaction(SIGURG, &sa, NULL);
  sa.sa_handler = on_window_winch;
  sa.sa_flags = 0;
  sigaction(SIGWINCH, &sa, NULL);
  sigset_t both, old;
  sigemptyset(&both);
  sigaddset(&both, SIGURG);
  sigaddset(&both, SIGWINCH);
  sigprocmask(SIG_BLOCK, &both, &old);
  raise(SIGURG);
  raise(SIGWINCH);
  sigprocmask(SIG_SETMASK, &old, NULL);
}

/* A vfork-style child (CLONE_VM | CLONE_VFORK) made during the window reads
 * back an action it inherited (SIGUSR1: the program's handler, never the
 * stub) and one it set itself (SIGURG: SIG_DFL with SA_SIGINFO and
 * SA_RESETHAND, exactly as it set it, although that is the shape the kernel
 * leaves when the parent's SA_RESETHAND stub fires). */
static volatile int window_vchild_own = -1, window_vchild_inherited = -1;
static char window_vchild_stack[64 * 1024] __attribute__((aligned(16)));
static int window_vchild(void *arg) {
  (void)arg;
  struct sigaction sa, o;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = SIG_DFL;
  sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGURG, &sa, NULL);
  sigaction(SIGURG, NULL, &o);
  window_vchild_own = o.sa_handler == SIG_DFL &&
                      (o.sa_flags & SA_SIGINFO) != 0 &&
                      (o.sa_flags & SA_RESETHAND) != 0;
  sigaction(SIGUSR1, NULL, &o);
  window_vchild_inherited = o.sa_sigaction == on_window_usr1;
  return 0;
}
static void window_vfork_child(void) {
  pid_t pid = clone(window_vchild,
                    window_vchild_stack + sizeof window_vchild_stack,
                    CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
  if (pid > 0) waitpid(pid, NULL, 0);
}

static void on_window_usr1(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)info; (void)uc;
  window_usr1_open = raw_open("in-window-usr1.txt");
  struct sigaction o;
  sigaction(SIGUSR1, NULL, &o);
  window_usr1_query = o.sa_sigaction == on_window_usr1 &&
                      (o.sa_flags & SA_SIGINFO) != 0;
  struct kact k;
  memset(&k, 0, sizeof k);
  raw6(SYS_rt_sigaction, SIGUSR1, 0, (long)&k, 8, 0, 0);
  window_usr1_raw = k.handler == (void *)on_window_usr1;
  window_gap();
  window_vfork_child();
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_window_usr2;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART | SA_RESETHAND;
  sigaction(SIGUSR2, &sa, NULL);
}
static void on_window_usr2(int sig) {
  (void)sig;
  window_usr2_open = raw_open("in-window-usr2.txt");
  /* SA_RESETHAND: already reset, with the flags the program gave. */
  struct sigaction o;
  sigaction(SIGUSR2, NULL, &o);
  window_usr2_query = o.sa_handler == SIG_DFL &&
                      (o.sa_flags & SA_SIGINFO) == 0 &&
                      (o.sa_flags & SA_RESETHAND) != 0;
}
/* The shell only `exec`s this program (mode "window-signal"), which signals
 * the host and then reports. The shell must start no child of its own before
 * that exec: dash 0.5.12 (Debian's and Ubuntu's /bin/sh) clears its signal
 * mask once it has forked or vforked a child, so a `kill ...; sleep 0.5; ...`
 * script there exec'd the report child with SIGTRAP unblocked even with no
 * shim at all (measured in ubuntu:24.04: SigBlk 0x10 before `sleep 0`, 0
 * after it). bash and dash 0.5.13 keep the mask, so what the child read
 * depended on the host's shell rather than on what system and wordexp gave
 * it. An `exec` alone keeps the mask in every one of them. */
static void window_command(char *buf, size_t size, const char *self,
                           const char *dir) {
  snprintf(buf, size, "exec '%s' window-signal '%s'", self, dir);
}
static void window_report(void) {
  struct sigaction o1, o2;
  sigaction(SIGUSR1, NULL, &o1);
  sigaction(SIGUSR2, NULL, &o2);
  struct kact k;
  memset(&k, 0, sizeof k);
  raw6(SYS_rt_sigaction, SIGUSR2, 0, (long)&k, 8, 0, 0);
  printf("gap-query=%d gap-raw=%d urg-ran=%d\n", window_gap_query,
         window_gap_raw, window_urg_ran);
  printf("vchild-own=%d vchild-inherited=%d\n", window_vchild_own,
         window_vchild_inherited);
  printf("usr1-open=%d usr1-query=%d usr1-raw=%d usr2-open=%d "
         "usr2-query=%d after-usr1=%d after-usr2=%d after-raw=%d\n",
         window_usr1_open, window_usr1_query, window_usr1_raw,
         window_usr2_open, window_usr2_query,
         o1.sa_sigaction == on_window_usr1,
         o2.sa_handler == SIG_DFL && (o2.sa_flags & SA_SIGINFO) == 0 &&
           (o2.sa_flags & SA_RESETHAND) != 0,
         k.handler == (void *)SIG_DFL && (k.flags & SA_SIGINFO) == 0);
}
static void window_install(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_window_usr1;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sigaction(SIGUSR1, &sa, NULL);
}

static void block_trap(int how) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTRAP);
  sigprocmask(how, &m, NULL);
}

/* system-cancel: a thread blocks SIGTRAP and is cancelled inside system;
 * its cleanup handler then opens through the patched site. */
static volatile int cancel_cleanup_open = -1;
static void cancel_cleanup(void *arg) {
  (void)arg;
  cancel_cleanup_open = raw_open("in-system-cancel.txt");
}
static void *system_cancel_thread(void *cmd) {
  block_trap(SIG_BLOCK);
  pthread_cleanup_push(cancel_cleanup, NULL);
  system((const char *)cmd);
  pthread_cleanup_pop(0);
  return NULL;
}

static volatile int pending_got = 0;
static void on_trap_count(int sig) { (void)sig; pending_got++; }
static volatile int alarm_fired = 0;
static void on_alarm_raise(int sig) {
  (void)sig;
  alarm_fired = 1;
  raise(SIGTRAP);
}

/* saved-*: a context saved while SIGTRAP is blocked, then restored after
 * the host unblocked it, must leave SIGTRAP blocked again. */
static volatile int saved_got = 0;
static void on_trap_saved(int sig) { (void)sig; saved_got++; }
static sigjmp_buf saved_env, saved_env_copy;
static jmp_buf saved_plain_env;
static ucontext_t saved_uc, co_uc;
static char co_stack[64 * 1024] __attribute__((aligned(16)));
static volatile int unblocked_before_jump = -1;
static volatile int co_entry_blocked = -1;

static void unblock_before_jump(void) {
  block_trap(SIG_UNBLOCK);
  unblocked_before_jump = !trap_blocked();
}

/* Runs as a makecontext coroutine entered by swapcontext while SIGTRAP is
 * blocked: it starts with the mask getcontext saved for it, unblocks
 * SIGTRAP and resumes the context swapcontext saved. */
static void saved_coroutine(void) {
  co_entry_blocked = trap_blocked();
  unblock_before_jump();
  setcontext(&saved_uc);
}

/* SIGTRAP is pending: through sigpending(2) (libc), through
 * rt_sigpending by syscall(2), and through a raw rt_sigpending at the
 * patched site. Three digits, one per route. */
static void trap_pending(char out[4]) {
  sigset_t p;
  sigemptyset(&p);
  sigpending(&p);
  unsigned long viasys = 0, raw = 0;
  syscall(SYS_rt_sigpending, &viasys, 8);
  raw6(SYS_rt_sigpending, (long)&raw, 8, 0, 0, 0, 0);
  out[0] = (char)('0' + (sigismember(&p, SIGTRAP) == 1));
  out[1] = (char)('0' + (int)((viasys >> (SIGTRAP - 1)) & 1));
  out[2] = (char)('0' + (int)((raw >> (SIGTRAP - 1)) & 1));
  out[3] = 0;
}

/* After the jump back: SIGTRAP is blocked again, so a raise stays pending
 * (the handler has not run, and every pending query reports it) and a
 * patched site still works; unblocking it runs the handler once. */
static int report_saved(const char *mode) {
  int after = trap_blocked();
  raise(SIGTRAP);
  int before_unblock = saved_got;
  char pending[4];
  trap_pending(pending);
  char name[64];
  snprintf(name, sizeof name, "in-%s.txt", mode);
  int opened = raw_open(name);
  block_trap(SIG_UNBLOCK);
  printf("%s unblocked-before-jump=%d after-jump-blocked=%d "
         "got-before-unblock=%d pending=%s open=%d got-after-unblock=%d\n",
         mode, unblocked_before_jump, after, before_unblock, pending, opened,
         saved_got);
  return 0;
}

/* After restoring a saved context whose mask the host edited to drop
 * SIGTRAP: SIGTRAP is unblocked, so a raise runs the handler at once. */
static int report_unblocked(const char *mode) {
  int after = trap_blocked();
  raise(SIGTRAP);
  char name[64];
  snprintf(name, sizeof name, "in-%s.txt", mode);
  printf("%s after-jump-blocked=%d got-at-raise=%d open=%d\n", mode, after,
         saved_got, raw_open(name));
  return 0;
}

/* uc-sigmask: an SA_SIGINFO SIGUSR1 handler changes the mask its thread
 * returns to by editing its context's uc_sigmask (uc_action 1: adds
 * SIGTRAP, 2: removes it), or blocks SIGTRAP with sigprocmask and leaves
 * the context alone (3), which rt_sigreturn undoes. It records whether the
 * context it was given showed SIGTRAP blocked. */
static volatile int uc_action = 0;
static volatile int uc_entry_trap = -1;
static void on_usr1_uc(int sig, siginfo_t *info, void *ucv) {
  (void)sig; (void)info;
  ucontext_t *uc = (ucontext_t *)ucv;
  uc_entry_trap = sigismember(&uc->uc_sigmask, SIGTRAP);
  if (uc_action == 1) sigaddset(&uc->uc_sigmask, SIGTRAP);
  else if (uc_action == 2) sigdelset(&uc->uc_sigmask, SIGTRAP);
  else if (uc_action == 3) block_trap(SIG_BLOCK);
}

static int uc_sigmask_mode(void) {
  struct sigaction sa, o;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_trap_saved;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTRAP, &sa, NULL);
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_usr1_uc;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sigaction(SIGUSR1, &sa, NULL);
  /* The program's own action reads back, through libc and a raw
   * rt_sigaction at the patched site. */
  sigaction(SIGUSR1, NULL, &o);
  int query = o.sa_sigaction == on_usr1_uc && (o.sa_flags & SA_SIGINFO) != 0;
  struct kact k;
  memset(&k, 0, sizeof k);
  raw6(SYS_rt_sigaction, SIGUSR1, 0, (long)&k, 8, 0, 0);
  int raw = k.handler == (void *)on_usr1_uc && (k.flags & SA_SIGINFO) != 0;
  /* Added: SIGTRAP is blocked once the handler returns, so a raise stays
   * pending, and a patched site still works. */
  uc_action = 1;
  raise(SIGUSR1);
  int add_entry = uc_entry_trap;
  int add_after = trap_blocked();
  raise(SIGTRAP);
  int add_got = saved_got;
  char pending[4];
  trap_pending(pending);
  int opened = raw_open("in-uc-sigmask.txt");
  /* Removed: the handler was given SIGTRAP blocked, and once it returns
   * the pending raise runs. */
  uc_action = 2;
  raise(SIGUSR1);
  int del_entry = uc_entry_trap;
  int del_after = trap_blocked();
  int del_got = saved_got;
  /* Blocked by sigprocmask inside the handler: undone by its return. */
  uc_action = 3;
  raise(SIGUSR1);
  int pm_entry = uc_entry_trap;
  int pm_after = trap_blocked();
  printf("query=%d raw=%d add-entry=%d add-after=%d add-got=%d pending=%s "
         "open=%d del-entry=%d del-after=%d del-got=%d pm-entry=%d "
         "pm-after=%d\n", query, raw, add_entry, add_after, add_got, pending,
         opened, del_entry, del_after, del_got, pm_entry, pm_after);
  return 0;
}

static volatile int resumed_once = 0;

static int saved_case(const char *mode) {
  signal(SIGTRAP, on_trap_saved);
  block_trap(SIG_BLOCK);
  if (strcmp(mode, "saved-sigsetjmp") == 0) {
    if (sigsetjmp(saved_env, 1) == 0) {
      unblock_before_jump();
      siglongjmp(saved_env, 1);
    }
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-sigsetjmp-twice") == 0) {
    /* One buffer jumped to twice, as a loop that siglongjmps back to its
     * top on every error does: the second jump restores the block too. */
    static volatile int jumps = 0;
    static volatile int first_jump_blocked = -1;
    if (sigsetjmp(saved_env, 1) != 0 && jumps == 1)
      first_jump_blocked = trap_blocked();
    if (jumps < 2) {
      jumps++;
      unblock_before_jump();
      siglongjmp(saved_env, 1);
    }
    printf("first-jump-blocked=%d\n", first_jump_blocked);
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-copied-sigsetjmp") == 0) {
    /* The jump buffer is copied after the save and the copy is restored. */
    if (sigsetjmp(saved_env, 1) == 0) {
      memcpy(saved_env_copy, saved_env, sizeof saved_env);
      memset(saved_env, 0, sizeof saved_env);
      unblock_before_jump();
      siglongjmp(saved_env_copy, 1);
    }
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-setjmp") == 0) {
    /* <setjmp.h> defines setjmp(env) as _setjmp(env), which saves no mask;
     * the parenthesised name calls the exported BSD setjmp, which does. */
    if ((setjmp)(saved_plain_env) == 0) {
      unblock_before_jump();
      longjmp(saved_plain_env, 1);
    }
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-underscore-longjmp") == 0) {
    /* glibc's _longjmp is longjmp: it restores a saved mask. */
    if ((setjmp)(saved_plain_env) == 0) {
      unblock_before_jump();
      _longjmp(saved_plain_env, 1);
    }
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-getcontext") == 0) {
    static volatile int resumed = 0;
    if (getcontext(&saved_uc) != 0) return 15;
    if (!resumed) {
      resumed = 1;
      unblock_before_jump();
      setcontext(&saved_uc);
      return 16;
    }
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-swapcontext") == 0) {
    if (getcontext(&co_uc) != 0) return 17;
    co_uc.uc_stack.ss_sp = co_stack;
    co_uc.uc_stack.ss_size = sizeof co_stack;
    co_uc.uc_link = NULL;
    makecontext(&co_uc, saved_coroutine, 0);
    if (swapcontext(&saved_uc, &co_uc) != 0) return 18;
    printf("co-entry-blocked=%d\n", co_entry_blocked);
    return report_saved(mode);
  }
  if (strcmp(mode, "saved-ismember") == 0) {
    /* Inspecting a mask saved while SIGTRAP was blocked shows it blocked. */
    if (getcontext(&saved_uc) != 0) return 20;
    if (sigsetjmp(saved_env, 1) != 0) return 21;
    int ctx = sigismember(&saved_uc.uc_sigmask, SIGTRAP);
    int jmp = sigismember((sigset_t *)&saved_env[0].__saved_mask, SIGTRAP);
    sigset_t copy;
    memcpy(&copy, &saved_uc.uc_sigmask, sizeof copy);
    int copied = sigismember(&copy, SIGTRAP);
    block_trap(SIG_UNBLOCK);
    printf("%s ctx-ismember=%d jmp-ismember=%d copy-ismember=%d open=%d\n",
           mode, ctx, jmp, copied, raw_open("in-saved-ismember.txt"));
    return 0;
  }
  if (strcmp(mode, "saved-delset") == 0) {
    /* SIGTRAP removed from a saved context with sigdelset: restoring it
     * unblocks SIGTRAP. */
    if (getcontext(&saved_uc) != 0) return 22;
    if (!resumed_once) {
      resumed_once = 1;
      sigdelset(&saved_uc.uc_sigmask, SIGTRAP);
      setcontext(&saved_uc);
      return 23;
    }
    return report_unblocked(mode);
  }
  if (strcmp(mode, "saved-emptyset") == 0) {
    /* The saved context's mask rebuilt with sigemptyset (as before a
     * makecontext): restoring it leaves SIGTRAP unblocked. */
    if (getcontext(&saved_uc) != 0) return 26;
    if (!resumed_once) {
      resumed_once = 1;
      sigemptyset(&saved_uc.uc_sigmask);
      setcontext(&saved_uc);
      return 27;
    }
    return report_unblocked(mode);
  }
  if (strcmp(mode, "saved-delset-sigsetjmp") == 0) {
    if (sigsetjmp(saved_env, 1) == 0) {
      sigdelset((sigset_t *)&saved_env[0].__saved_mask, SIGTRAP);
      siglongjmp(saved_env, 1);
    }
    return report_unblocked(mode);
  }
  if (strcmp(mode, "saved-oset") == 0) {
    /* sigprocmask writes the current mask, which no longer blocks SIGTRAP,
     * over a saved one: restoring it leaves SIGTRAP unblocked. */
    if (getcontext(&saved_uc) != 0) return 24;
    if (!resumed_once) {
      resumed_once = 1;
      block_trap(SIG_UNBLOCK);
      sigprocmask(SIG_BLOCK, NULL, &saved_uc.uc_sigmask);
      setcontext(&saved_uc);
      return 25;
    }
    return report_unblocked(mode);
  }
  return 19;
}

/* stamped-*: every entry that takes a set from the program reads the
 * trap signal of a saved mask (here getcontext's, saved while SIGTRAP was
 * blocked) as the program sees it. */
static void save_blocked_context(void) {
  block_trap(SIG_BLOCK);
  getcontext(&saved_uc);
  block_trap(SIG_UNBLOCK);
}

static volatile int got_in_alarm = -1;
static void on_alarm_raise_note(int sig) {
  (void)sig;
  raise(SIGTRAP);
  got_in_alarm = saved_got;
}

static volatile int attr_thread_blocked = -1;
static void *report_blocked_thread(void *arg) {
  (void)arg;
  attr_thread_blocked = trap_blocked();
  return NULL;
}

static void on_usr1_quiet(int sig) { (void)sig; }

static int stamped_case(const char *mode, char **argv) {
  signal(SIGTRAP, on_trap_saved);
  save_blocked_context();
  const sigset_t *saved = &saved_uc.uc_sigmask;
  char name[64];
  snprintf(name, sizeof name, "in-%s.txt", mode);
  if (strcmp(mode, "stamped-setops") == 0) {
    sigset_t e, a, b, x;
    sigemptyset(&e);
    sigemptyset(&a);
    sigaddset(&a, SIGTRAP);
    sigfillset(&b);
    /* glibc leaves its internal signals (32, 33) out of a filled set. */
    int fill_internal = sigismember(&b, 32) + sigismember(&b, 33);
    sigdelset(&b, SIGTRAP);
    int isempty = sigisemptyset(saved);
    sigorset(&x, &e, saved);
    int or_e = sigismember(&x, SIGTRAP);
    sigandset(&x, saved, &a);
    int and_a = sigismember(&x, SIGTRAP);
    sigandset(&x, saved, &b);
    int and_b = sigismember(&x, SIGTRAP);
    sigandset(&x, saved, &e);
    int and_e = sigisemptyset(&x);
    sigorset(&x, saved, &e);
    sigdelset(&x, SIGTRAP);
    int or_del = sigisemptyset(&x);
    /* A set rebuilt in a buffer that holds a saved mask. */
    memcpy(&x, saved, sizeof x);
    sigemptyset(&x);
    int emptied = sigismember(&x, SIGTRAP);
    memcpy(&x, saved, sizeof x);
    sigfillset(&x);
    sigdelset(&x, SIGTRAP);
    int filled = sigismember(&x, SIGTRAP);
    printf("%s isempty=%d or-empty=%d and-trap=%d and-without-trap=%d "
           "and-empty=%d or-del-empty=%d emptied=%d filled-del=%d "
           "fill-internal=%d open=%d\n",
           mode, isempty, or_e, and_a, and_b, and_e, or_del, emptied, filled,
           fill_internal, raw_open(name));
    return 0;
  }
  if (strcmp(mode, "stamped-setmask") == 0) {
    sigprocmask(SIG_SETMASK, saved, NULL);
    int blocked = trap_blocked();
    raise(SIGTRAP);
    int before = saved_got;
    block_trap(SIG_UNBLOCK);
    printf("%s blocked=%d got-before-unblock=%d got-after-unblock=%d "
           "open=%d\n", mode, blocked, before, saved_got, raw_open(name));
    return 0;
  }
  if (strcmp(mode, "stamped-sigsuspend") == 0 ||
      strcmp(mode, "stamped-ppoll") == 0) {
    /* The temporary mask is the saved one: SIGTRAP raised by the SIGALRM
     * handler during the wait stays pending until the wait returns. */
    sigset_t alrm;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    signal(SIGALRM, on_alarm_raise_note);
    sigprocmask(SIG_BLOCK, &alrm, NULL);
    alarm(1);
    int r = strcmp(mode, "stamped-sigsuspend") == 0
                ? sigsuspend(saved)
                : ppoll(NULL, 0, NULL, saved);
    int eintr = errno == EINTR;
    printf("%s r=%d eintr=%d got-in-alarm=%d got-after=%d open=%d\n", mode,
           r, eintr, got_in_alarm, saved_got, raw_open(name));
    return 0;
  }
  if (strcmp(mode, "stamped-samask") == 0) {
    struct sigaction sa, o;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1_quiet;
    memcpy(&sa.sa_mask, saved, sizeof sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR1, NULL, &o);
    printf("%s samask-trap=%d open=%d\n", mode,
           sigismember(&o.sa_mask, SIGTRAP), raw_open(name));
    return 0;
  }
  if (strcmp(mode, "stamped-attr") == 0) {
    pthread_attr_t attr;
    sigset_t back;
    pthread_attr_init(&attr);
    if (pthread_attr_setsigmask_np(&attr, saved) != 0) return 30;
    sigemptyset(&back);
    pthread_attr_getsigmask_np(&attr, &back);
    pthread_t t;
    if (pthread_create(&t, &attr, report_blocked_thread, NULL) != 0) return 31;
    pthread_join(t, NULL);
    pthread_attr_destroy(&attr);
    printf("%s attr-trap=%d thread-blocked=%d open=%d\n", mode,
           sigismember(&back, SIGTRAP), attr_thread_blocked, raw_open(name));
    return 0;
  }
  if (strcmp(mode, "stamped-spawn") == 0) {
    /* The child installs the attribute's mask: SIGTRAP blocked. */
    posix_spawnattr_t attr;
    sigset_t back;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setsigmask(&attr, saved);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
    sigemptyset(&back);
    posix_spawnattr_getsigmask(&attr, &back);
    printf("%s attr-trap=%d open=%d\n", mode, sigismember(&back, SIGTRAP),
           raw_open(name));
    int code = spawn_report(argv[0], argv[2], &attr);
    posix_spawnattr_destroy(&attr);
    return code;
  }
  return 32;
}

/* wait-*: waiting ON SIGTRAP. alarm(10) ends a wait that never returns
 * with SIGALRM, so a failure is an exit status, not a hang. */
static pthread_t main_thread;
static void *signal_main_later(void *arg) {
  usleep(200000);
  if (arg != NULL) kill(getpid(), SIGTRAP);
  else pthread_kill(main_thread, SIGTRAP);
  return NULL;
}

static volatile int wait_cancel_open = -1;
static void wait_cancel_cleanup(void *arg) {
  (void)arg;
  /* Reaches the patched site: SIGTRAP must not be blocked for real. */
  wait_cancel_open = raw_open("in-wait-cancel.txt");
}
static void *wait_until_cancelled(void *arg) {
  (void)arg;
  sigset_t w;
  sigemptyset(&w);
  sigaddset(&w, SIGTRAP);
  pthread_sigmask(SIG_BLOCK, &w, NULL);
  int sig = 0;
  pthread_cleanup_push(wait_cancel_cleanup, NULL);
  sigwait(&w, &sig);
  pthread_cleanup_pop(0);
  return NULL;
}

/* wait-saved: tgkill SIGTRAP to `saved_waiter` once it is inside
 * rt_sigtimedwait (the first field of /proc/self/task/<tid>/syscall is the
 * system call the thread is blocked in), so the signal arrives during the
 * wait, never before it. */
static volatile pid_t saved_waiter = 0;
static int thread_in_syscall(pid_t tid, long nr) {
  char path[64], buf[64];
  snprintf(path, sizeof path, "/proc/self/task/%d/syscall", (int)tid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 0;
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return 0;
  buf[n] = 0;
  return strtol(buf, NULL, 10) == nr;
}
static void *tgkill_saved_waiter(void *arg) {
  (void)arg;
  for (int i = 0; i < 5000 && !thread_in_syscall(saved_waiter,
                                                  SYS_rt_sigtimedwait); ++i)
    usleep(1000);
  syscall(SYS_tgkill, getpid(), saved_waiter, SIGTRAP);
  return NULL;
}

/* The fdinfo sigmask of a signalfd: the set the kernel holds for it. */
static unsigned long long signalfd_kernel_mask(int fd) {
  char path[64], buf[512];
  snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
  int in = open(path, O_RDONLY | O_CLOEXEC);
  if (in < 0) return 0;
  ssize_t n = read(in, buf, sizeof buf - 1);
  close(in);
  if (n <= 0) return 0;
  buf[n] = 0;
  const char *line = strstr(buf, "sigmask:");
  return line != NULL ? strtoull(line + 8, NULL, 16) : 0;
}

/* wait-held-*: SIGUSR1, sent once the waiter is inside rt_sigtimedwait,
 * runs a handler that raises SIGTRAP while SIGTRAP is blocked. */
static volatile int held_usr1 = 0;
static void on_usr1_raise_trap(int sig) {
  (void)sig;
  held_usr1++;
  raise(SIGTRAP);
}
static volatile pid_t held_waiter = 0;
static void *usr1_held_waiter(void *arg) {
  (void)arg;
  for (int i = 0; i < 5000 && !thread_in_syscall(held_waiter,
                                                  SYS_rt_sigtimedwait); ++i)
    usleep(1000);
  syscall(SYS_tgkill, getpid(), held_waiter, SIGUSR1);
  return NULL;
}

/* wait-held-*: a wait on SIGTRAP made AFTER a SIGTRAP was sent while it
 * was blocked: the signal is pending when the wait starts, and each wait
 * must take it at once. A wait that does not returns only at alarm(10). */
static int wait_held_case(const char *mode, const char *name) {
  sigset_t w;
  sigemptyset(&w);
  sigaddset(&w, SIGTRAP);
  char pending[4];
  block_trap(SIG_BLOCK);
  siginfo_t si;
  memset(&si, 0, sizeof si);
  struct timespec bound = {5, 0};
  int r = -100, sig = 0, tries = 0;
  if (strcmp(mode, "wait-held-sigwait") == 0) {
    raise(SIGTRAP);
    r = sigwait(&w, &sig);
    si.si_code = 1000;
  } else if (strcmp(mode, "wait-held-waitinfo") == 0) {
    raise(SIGTRAP);
    r = sigwaitinfo(&w, &si);
  } else if (strcmp(mode, "wait-held-timedwait") == 0) {
    raise(SIGTRAP);
    r = sigtimedwait(&w, &si, &bound);
  } else if (strcmp(mode, "wait-held-process") == 0) {
    /* Directed at the process, whose only thread blocks it. */
    kill(getpid(), SIGTRAP);
    r = sigwaitinfo(&w, &si);
  } else if (strcmp(mode, "wait-held-syscall") == 0) {
    raise(SIGTRAP);
    r = (int)syscall(SYS_rt_sigtimedwait, &w, &si, &bound, 8);
  } else if (strcmp(mode, "wait-held-raw") == 0) {
    /* At the patched site. */
    raise(SIGTRAP);
    r = (int)raw6(SYS_rt_sigtimedwait, (long)&w, (long)&si, (long)&bound, 8,
                  0, 0);
  } else if (strcmp(mode, "wait-held-handler") == 0 ||
             strcmp(mode, "wait-held-handler-raw") == 0) {
    /* The SIGTRAP is raised by a handler that interrupts the wait: the
     * kernel leaves it pending (the handler runs with the thread's mask),
     * and the wait, resumed by glibc's sigwait or by the host's own loop
     * around the raw call, takes it. */
    signal(SIGUSR1, on_usr1_raise_trap);
    held_waiter = gettid();
    pthread_t t;
    if (pthread_create(&t, NULL, usr1_held_waiter, NULL) != 0) return 45;
    if (strcmp(mode, "wait-held-handler") == 0) {
      r = sigwait(&w, &sig);
      tries = 1;
    } else {
      do {
        ++tries;
        r = (int)raw6(SYS_rt_sigtimedwait, (long)&w, (long)&si, (long)&bound,
                      8, 0, 0);
      } while (r == -EINTR && tries < 10);
    }
    pthread_join(t, NULL);
    printf("%s r=%d sig=%d tries=%d usr1=%d", mode, r, sig, tries,
           held_usr1);
    si.si_code = 1000;
  } else {
    return 46;
  }
  trap_pending(pending);
  block_trap(SIG_UNBLOCK);
  if (strncmp(mode, "wait-held-handler", 17) == 0)
    printf(" pending-after=%s got=%d open=%d\n", pending, saved_got,
           raw_open(name));
  else
    printf("%s r=%d sig=%d code=%d own=%d pending-after=%s got=%d "
           "open=%d\n", mode, r, sig, si.si_code,
           si.si_code == 1000 || si.si_pid == getpid(), pending, saved_got,
           raw_open(name));
  return 0;
}

/* wait-signalfd: a signalfd made after a SIGTRAP was sent while it was
 * blocked. Without the shim the signal is pending and the signalfd reads
 * it. Under the shim the signalfd never reports SIGTRAP (a limit stated in
 * linux_trap_signal.c's header): the signal stays pending in the
 * program's view, and a sigwait after it takes it. */
static int wait_signalfd_case(const char *mode, const char *name) {
  sigset_t w;
  sigemptyset(&w);
  sigaddset(&w, SIGTRAP);
  char pending[4], before[4];
  block_trap(SIG_BLOCK);
  raise(SIGTRAP);
  int sfd = signalfd(-1, &w, SFD_CLOEXEC | SFD_NONBLOCK);
  struct pollfd p = {sfd, POLLIN, 0};
  int readable = sfd >= 0 && poll(&p, 1, 100) == 1 && (p.revents & POLLIN);
  struct signalfd_siginfo ssi;
  int signo = 0;
  if (readable && read(sfd, &ssi, sizeof ssi) == (ssize_t)sizeof ssi)
    signo = (int)ssi.ssi_signo;
  if (sfd >= 0) close(sfd);
  trap_pending(before);
  int sig = 0, r = -100;
  if (!readable) r = sigwait(&w, &sig);
  trap_pending(pending);
  block_trap(SIG_UNBLOCK);
  printf("%s readable=%d signo=%d pending=%s sigwait=%d sig=%d "
         "pending-after=%s got=%d open=%d\n", mode, readable, signo, before,
         r, sig, pending, saved_got, raw_open(name));
  return 0;
}

static int wait_case(const char *mode) {
  alarm(10);
  signal(SIGTRAP, on_trap_saved);
  sigset_t w;
  sigemptyset(&w);
  sigaddset(&w, SIGTRAP);
  char name[64], pending[4];
  snprintf(name, sizeof name, "in-%s.txt", mode);
  if (strncmp(mode, "wait-held-", 10) == 0) return wait_held_case(mode, name);
  if (strcmp(mode, "wait-signalfd") == 0)
    return wait_signalfd_case(mode, name);
  if (strcmp(mode, "wait-saved") == 0) {
    /* The wait set is a mask saved while SIGTRAP was blocked; a SIGTRAP
     * sent while the thread waits on it is taken by each wait. */
    block_trap(SIG_BLOCK);
    if (getcontext(&saved_uc) != 0) return 43;
    const sigset_t *set = &saved_uc.uc_sigmask;
    saved_waiter = gettid();
    pthread_t t;
    int results[3] = {-1, -1, -1};
    int sig = 0;
    for (int kind = 0; kind < 3; ++kind) {
      if (pthread_create(&t, NULL, tgkill_saved_waiter, NULL) != 0) return 44;
      siginfo_t si;
      struct timespec bound = {5, 0};
      if (kind == 0) results[0] = sigwait(set, &sig) == 0 ? sig : -1;
      else if (kind == 1) results[1] = sigwaitinfo(set, &si);
      else results[2] = sigtimedwait(set, &si, &bound);
      pthread_join(t, NULL);
    }
    int sfd = signalfd(-1, set, SFD_CLOEXEC);
    int sfd_trap = sfd >= 0 &&
                   ((signalfd_kernel_mask(sfd) >> (SIGTRAP - 1)) & 1);
    if (sfd >= 0) close(sfd);
    trap_pending(pending);
    block_trap(SIG_UNBLOCK);
    printf("%s sigwait=%d waitinfo=%d timedwait=%d signalfd-trap=%d "
           "pending-after=%s got=%d open=%d\n", mode, results[0], results[1],
           results[2], sfd_trap, pending, saved_got, raw_open(name));
    return 0;
  }
  if (strcmp(mode, "wait-thread") == 0 || strcmp(mode, "wait-process") == 0) {
    /* SIGTRAP sent while the main thread waits: to it (pthread_kill), or
     * to the process (kill), by a thread that also blocks it. */
    block_trap(SIG_BLOCK);
    main_thread = pthread_self();
    pthread_t t;
    void *arg = strcmp(mode, "wait-process") == 0 ? (void *)1 : NULL;
    if (pthread_create(&t, NULL, signal_main_later, arg) != 0) return 40;
    int sig = 0;
    int r = sigwait(&w, &sig);
    pthread_join(t, NULL);
    trap_pending(pending);
    block_trap(SIG_UNBLOCK);
    printf("%s sigwait=%d sig=%d pending-after=%s got=%d open=%d\n", mode, r,
           sig, pending, saved_got, raw_open(name));
    return 0;
  }
  if (strcmp(mode, "wait-other") == 0) {
    /* A wait whose set does not hold SIGTRAP leaves a held one alone. */
    sigset_t u, both;
    sigemptyset(&u);
    sigaddset(&u, SIGUSR1);
    sigemptyset(&both);
    sigaddset(&both, SIGUSR1);
    sigaddset(&both, SIGTRAP);
    sigprocmask(SIG_BLOCK, &both, NULL);
    raise(SIGUSR1);
    raise(SIGTRAP);
    int sig = 0;
    sigwait(&u, &sig);
    trap_pending(pending);
    int before = saved_got;
    block_trap(SIG_UNBLOCK);
    printf("%s sig=%d pending=%s got-before-unblock=%d got-after-unblock=%d "
           "open=%d\n", mode, sig, pending, before, saved_got,
           raw_open(name));
    return 0;
  }
  if (strcmp(mode, "wait-cancel") == 0) {
    /* A thread cancelled in sigwait runs its cleanup handler, which
     * reaches the patched site. */
    pthread_t t;
    if (pthread_create(&t, NULL, wait_until_cancelled, NULL) != 0) return 41;
    usleep(200000);
    pthread_cancel(t);
    void *ret = NULL;
    pthread_join(t, &ret);
    printf("%s cancelled=%d cleanup-open=%d open=%d\n", mode,
           ret == PTHREAD_CANCELED, wait_cancel_open, raw_open(name));
    return 0;
  }
  return 42;
}

/* settls-*: a task sharing the host's memory with a TLS block of its own,
 * as a runtime that manages its own threads makes one: a zeroed static-TLS
 * area below the thread pointer and a TCB whose self pointers name it, with
 * the creator's DTV and its stack and pointer guards (glibc's pthread_create
 * copies the guards too). The creator blocks SIGTRAP first, so the kernel starts the
 * task with SIGTRAP blocked. The task reads its mask through syscall(2),
 * sends itself SIGTRAP (which must stay pending: the handler must not run),
 * then unblocks it (the handler runs once). It reports through the shared
 * memory; only the creator prints. */
static char settls_area[256 * 1024] __attribute__((aligned(64)));
static char settls_stack[64 * 1024] __attribute__((aligned(16)));
static volatile int settls_blocked = -1;
static volatile int settls_held = -1;
static volatile int settls_ran = -1;
static volatile pid_t settls_tid = 0;

static void *settls_tcb(void) {
  memset(settls_area, 0, sizeof settls_area);
  char *tp = settls_area + 192 * 1024;
  unsigned long self = (unsigned long)tp, guard;
  memcpy(tp, &self, sizeof self);        /* tcbhead_t.tcb */
  memcpy(tp + 0x10, &self, sizeof self); /* tcbhead_t.self */
  /* tcbhead_t.dtv: the creator's, so dynamic TLS (__tls_get_addr) resolves
   * to the creator's blocks and only the static TLS block is the child's
   * own. A TCB without one is a different defect (the hook entry needs a
   * glibc thread pointer), recorded on its own. */
  __asm__ volatile("mov %%fs:0x8, %0" : "=r"(guard));
  memcpy(tp + 0x8, &guard, sizeof guard);
  __asm__ volatile("mov %%fs:0x28, %0" : "=r"(guard));
  memcpy(tp + 0x28, &guard, sizeof guard); /* stack_guard */
  __asm__ volatile("mov %%fs:0x30, %0" : "=r"(guard));
  memcpy(tp + 0x30, &guard, sizeof guard); /* pointer_guard */
  return tp;
}

static void settls_probe(void) {
  unsigned long k = 0, trap = 1ul << (SIGTRAP - 1);
  syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &k, 8);
  settls_blocked = (k & trap) != 0;
  syscall(SYS_tgkill, getpid(), gettid(), SIGTRAP);
  settls_held = pending_got == 0;
  syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &trap, NULL, 8);
  settls_ran = pending_got;
}

int settls_thread(void *arg);
int settls_thread(void *arg) {
  (void)arg;
  settls_probe();
  syscall(SYS_exit, 0);
  return 0;
}

/* clone(2) at a raw `syscall` of its own, which the shim also patches; a
 * call that names a child stack goes through the site's resume stub. The
 * child pops the argument and the function off its stack and calls it. */
long settls_raw_clone(long flags, void *stack, pid_t *ptid, pid_t *ctid,
                      void *tls);
__asm__(".text\n"
        ".globl settls_raw_clone\n"
        ".type settls_raw_clone, @function\n"
        "settls_raw_clone:\n"
        "  mov %rcx, %r10\n"
        "  mov $56, %eax\n"
        "  syscall\n"
        "  test %rax, %rax\n"
        "  jnz 1f\n"
        "  xor %ebp, %ebp\n"
        "  pop %rdi\n"
        "  pop %rax\n"
        "  call *%rax\n"
        "  ud2\n"
        "1:\n"
        "  ret\n"
        ".size settls_raw_clone, .-settls_raw_clone\n");

/* A vfork with a TLS of its own at another raw `syscall`, on the creator's
 * stack: the child calls the probe from here, below the creator's frame,
 * and never returns, so the suspended creator finds its frame intact. */
long settls_raw_vfork(long flags, void *tls);
__asm__(".text\n"
        ".globl settls_raw_vfork\n"
        ".type settls_raw_vfork, @function\n"
        "settls_raw_vfork:\n"
        "  mov %rsi, %r8\n"
        "  xor %esi, %esi\n"
        "  xor %edx, %edx\n"
        "  xor %r10d, %r10d\n"
        "  mov $56, %eax\n"
        "  syscall\n"
        "  test %rax, %rax\n"
        "  jnz 1f\n"
        "  and $-16, %rsp\n"
        "  xor %edi, %edi\n"
        "  call settls_thread\n"
        "  ud2\n"
        "1:\n"
        "  ret\n"
        ".size settls_raw_vfork, .-settls_raw_vfork\n");

/* settls-syscall / settls-syscall3: the thread is made through syscall(2)
 * (SYS_clone, or SYS_clone3 whose flags and TLS live in memory the call
 * points at). The kernel starts the child at the instruction after the
 * system call, on the new stack, inside whatever function issued it, which
 * only unwinds to its `ret` (glibc's syscall(2) and the shim's raw entry
 * point both return straight after the call; neither touches the stack in
 * between). So the top of the new stack is filled with
 * the child's entry point: whichever saved registers are popped first, the
 * `ret` lands in settls_syscall_entry, as in the tree-ledger test's
 * syscall-vm case. */
__attribute__((force_align_arg_pointer, noreturn))
static void settls_syscall_entry(void) {
  settls_thread(NULL);
  for (;;) pause();
}

static long settls_syscall_clone(const char *mode, long flags, void *tp) {
  enum { SLOTS = 64 };
  void **top = (void **)(settls_stack + sizeof settls_stack);
  void **sp = top - SLOTS;
  for (int i = 0; i < SLOTS; i++) sp[i] = (void *)settls_syscall_entry;
  if (strcmp(mode, "settls-syscall") == 0)
    return syscall(SYS_clone, flags, sp, &settls_tid, &settls_tid, tp);
  /* struct clone_args, clone(2): the first eight fields
   * (CLONE_ARGS_SIZE_VER0). The child's stack pointer is stack + size. */
  static struct {
    unsigned long long flags, pidfd, child_tid, parent_tid, exit_signal,
        stack, stack_size, tls;
  } args;
  memset(&args, 0, sizeof args);
  args.flags = (unsigned long long)flags;
  args.child_tid = (unsigned long long)(unsigned long)&settls_tid;
  args.parent_tid = (unsigned long long)(unsigned long)&settls_tid;
  args.stack = (unsigned long long)(unsigned long)settls_stack;
  args.stack_size = (unsigned long long)((char *)sp - settls_stack);
  args.tls = (unsigned long long)(unsigned long)tp;
  return syscall(SYS_clone3, &args, sizeof args);
}

static void settls_report(const char *mode, int exit_code) {
  printf("%s blocked=%d held=%d ran=%d exit=%d parent-blocked=%d\n", mode,
         settls_blocked, settls_held, settls_ran, exit_code, trap_blocked());
}

static int settls_mode(const char *mode) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_trap_count;
  sigaction(SIGTRAP, &sa, NULL);
  block_trap(SIG_BLOCK);
  void *tp = settls_tcb();
  const long thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                            CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS |
                            CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
  if (strcmp(mode, "settls-clone") == 0 || strcmp(mode, "settls-inline") == 0 ||
      strncmp(mode, "settls-syscall", 14) == 0) {
    long tid;
    if (strncmp(mode, "settls-syscall", 14) == 0) {
      tid = settls_syscall_clone(mode, thread_flags, tp);
    } else if (strcmp(mode, "settls-clone") == 0) {
      tid = clone(settls_thread, settls_stack + sizeof settls_stack,
                  (int)thread_flags, NULL, &settls_tid, tp, &settls_tid);
    } else {
      void **top = (void **)(settls_stack + sizeof settls_stack);
      top[-2] = NULL;                   /* argument */
      top[-1] = (void *)settls_thread;  /* function */
      tid = settls_raw_clone(thread_flags, top - 2, (pid_t *)&settls_tid,
                             (pid_t *)&settls_tid, tp);
    }
    if (tid <= 0) return 20;
    /* CLONE_CHILD_CLEARTID zeroes the word when the thread is gone. */
    while (__atomic_load_n(&settls_tid, __ATOMIC_ACQUIRE) != 0) usleep(1000);
    settls_report(mode, 0);
    return 0;
  }
  /* settls-vfork / settls-vfork-inline: a vfork child (a process sharing
   * the creator's memory, as Chromium's sandbox helper is), made through
   * glibc's clone(3) on a stack of its own / at the raw `syscall` above on
   * the creator's stack. The creator is suspended until the child exits. */
  long flags = CLONE_VM | CLONE_VFORK | CLONE_SETTLS | SIGCHLD;
  long pid = strcmp(mode, "settls-vfork") == 0
                 ? clone(settls_thread, settls_stack + sizeof settls_stack,
                         (int)flags, NULL, NULL, tp, NULL)
                 : settls_raw_vfork(flags, tp);
  int status = 0;
  if (pid < 0 || waitpid((pid_t)pid, &status, 0) != pid) return 21;
  settls_report(mode, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 3 || chdir(argv[2]) != 0) return 2;
  const char *mode = argv[1];
  setvbuf(stdout, NULL, _IONBF, 0);
  if (strcmp(mode, "window-signal") == 0) {
    /* The shell of system-window / wordexp-window, exec'd in its place, so
     * its parent is the host waiting in system or wordexp: SIGUSR1, then
     * SIGUSR2 half a second later (the SIGUSR1 handler installs SIGUSR2's
     * handler), then the report of what this child inherited. */
    struct timespec half = {0, 500000000L};
    if (kill(getppid(), SIGUSR1) != 0) return 30;
    nanosleep(&half, NULL);
    if (kill(getppid(), SIGUSR2) != 0) return 31;
    nanosleep(&half, NULL);
    mode = "report";
  }
  if (strcmp(mode, "report") == 0) {
    struct sigaction o;
    sigaction(SIGTRAP, NULL, &o);
    printf("child-trap-blocked=%d child-trap-ign=%d child-open=%d\n",
           trap_blocked(), o.sa_handler == SIG_IGN,
           raw_open("in-exec-child.txt"));
    return 0;
  }
  if (strncmp(mode, "saved-", 6) == 0) return saved_case(mode);
  if (strncmp(mode, "stamped-", 8) == 0) return stamped_case(mode, argv);
  if (strncmp(mode, "wait-", 5) == 0) return wait_case(mode);
  if (strcmp(mode, "sigsuspend-null") == 0) {
    /* A NULL mask is the kernel's to refuse. */
    const sigset_t *volatile none = NULL;
    errno = 0;
    int r = sigsuspend(none);
    printf("sigsuspend-null r=%d efault=%d open=%d\n", r, errno == EFAULT,
           raw_open("in-sigsuspend-null.txt"));
    return 0;
  }
  if (strncmp(mode, "settls-", 7) == 0) return settls_mode(mode);
  if (strcmp(mode, "uc-sigmask") == 0) return uc_sigmask_mode();
  if (strcmp(mode, "replace-libc") == 0) {
    install_trap_handler(0);
    struct sigaction o;
    sigaction(SIGTRAP, NULL, &o);
    int opened = raw_open("in-replace-libc.txt");
    printf("handler-kept=%d open=%d calls=%d\n",
           o.sa_sigaction == on_trap, opened, trap_calls);
    return 0;
  }
  if (strcmp(mode, "replace-raw") == 0) {
    struct kact act = {(void *)on_trap, SA_SIGINFO, NULL, 0}, old;
    long rc = raw6(SYS_rt_sigaction, SIGTRAP, (long)&act, 0, 8, 0, 0);
    raw6(SYS_rt_sigaction, SIGTRAP, 0, (long)&old, 8, 0, 0);
    int opened = raw_open("in-replace-raw.txt");
    printf("rc=%ld handler-kept=%d open=%d calls=%d\n", rc,
           old.handler == (void *)on_trap, opened, trap_calls);
    return 0;
  }
  if (strcmp(mode, "mask-thread") == 0) {
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGTRAP);
    sigprocmask(SIG_BLOCK, &m, NULL);
    int opened = raw_open("in-mask-thread.txt");
    printf("trap-blocked=%d open=%d\n", trap_blocked(), opened);
    return 0;
  }
  if (strcmp(mode, "mask-raw") == 0) {
    unsigned long k = 1ul << (SIGTRAP - 1), back = 0;
    raw6(SYS_rt_sigprocmask, SIG_BLOCK, (long)&k, 0, 8, 0, 0);
    int opened = raw_open("in-mask-raw.txt");
    raw6(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)&back, 8, 0, 0);
    printf("trap-blocked=%d open=%d\n", (int)((back >> (SIGTRAP - 1)) & 1),
           opened);
    return 0;
  }
  if (strcmp(mode, "mask-syscall") == 0) {
    unsigned long k = (1ul << (SIGTRAP - 1)) | (1ul << (SIGUSR1 - 1));
    unsigned long back = 0;
    long rc = syscall(SYS_rt_sigprocmask, SIG_BLOCK, &k, NULL, 8);
    int opened = raw_open("in-mask-syscall.txt");
    long rc2 = syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &back, 8);
    sigset_t m;
    sigemptyset(&m);
    sigprocmask(SIG_BLOCK, NULL, &m);
    printf("rc=%ld rc2=%ld usr1-blocked=%d trap-blocked=%d "
           "libc-usr1-blocked=%d libc-trap-blocked=%d open=%d\n", rc, rc2,
           (int)((back >> (SIGUSR1 - 1)) & 1),
           (int)((back >> (SIGTRAP - 1)) & 1), sigismember(&m, SIGUSR1),
           sigismember(&m, SIGTRAP), opened);
    return 0;
  }
  if (strcmp(mode, "mask-handler") == 0) {
    struct sigaction sa, o;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGTRAP);
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    sigaction(SIGUSR1, NULL, &o);
    printf("samask-trap=%d open=%d\n", sigismember(&o.sa_mask, SIGTRAP),
           usr1_open);
    return 0;
  }
  if (strcmp(mode, "mask-attr") == 0) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    sigset_t m, back;
    sigemptyset(&m);
    sigaddset(&m, SIGTRAP);
    if (pthread_attr_setsigmask_np(&attr, &m) != 0) return 3;
    sigemptyset(&back);
    pthread_attr_getsigmask_np(&attr, &back);
    printf("attr-trap=%d\n", sigismember(&back, SIGTRAP));
    pthread_t t;
    if (pthread_create(&t, &attr, attr_thread, NULL) != 0) return 4;
    pthread_join(t, NULL);
    pthread_attr_destroy(&attr);
    return 0;
  }
  if (strcmp(mode, "stray") == 0) {
    install_trap_handler(0);
    __asm__ volatile("int3");
    int first_blocked = in_handler_blocked;
    if (sigsetjmp(jump, 1) == 0) {
      jump_armed = 1;
      __asm__ volatile("int3");
      return 5; /* the handler did not jump */
    }
    int after_jump = trap_blocked();
    __asm__ volatile("int3");
    int opened = raw_open("in-stray.txt");
    printf("stray-calls=%d sync=%d in-handler-blocked=%d "
           "after-longjmp-blocked=%d open=%d\n",
           trap_calls, trap_sync, first_blocked, after_jump, opened);
    return 0;
  }
  if (strcmp(mode, "stray-async") == 0) {
    install_trap_handler(0);
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGTRAP);
    sigprocmask(SIG_BLOCK, &m, NULL);
    raise(SIGTRAP);
    int before = trap_calls;
    char pending_before[4], pending_after[4];
    trap_pending(pending_before);
    int opened = raw_open("in-stray-async.txt");
    sigprocmask(SIG_UNBLOCK, &m, NULL);
    trap_pending(pending_after);
    printf("before-unblock=%d after-unblock=%d async=%d pending-before=%s "
           "pending-after=%s open=%d\n", before, trap_calls, !trap_sync,
           pending_before, pending_after, opened);
    return 0;
  }
  if (strcmp(mode, "stray-dfl") == 0) {
    install_trap_handler(0);
    signal(SIGTRAP, SIG_DFL);
    raw_open("in-stray-dfl.txt");
    __asm__ volatile("int3");
    printf("survived\n");
    return 0;
  }
  if (strcmp(mode, "stray-ign") == 0) {
    signal(SIGTRAP, SIG_IGN);
    raw_open("in-stray-ign.txt");
    __asm__ volatile("int3");
    printf("survived\n");
    return 0;
  }
  if (strcmp(mode, "exec-blocked") == 0 || strcmp(mode, "exec-ign") == 0) {
    if (strcmp(mode, "exec-blocked") == 0) {
      sigset_t m;
      sigemptyset(&m);
      sigaddset(&m, SIGTRAP);
      sigprocmask(SIG_BLOCK, &m, NULL);
    } else {
      signal(SIGTRAP, SIG_IGN);
    }
    printf("parent-open=%d\n", raw_open("in-exec-parent.txt"));
    char *args[] = {argv[0], "report", argv[2], NULL};
    execv("/proc/self/exe", args);
    return 6;
  }
  if (strcmp(mode, "stack") == 0) {
    char *region = mmap(NULL, ALT, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) return 7;
    memset(region, 0xA5, ALT);
    stack_t ss;
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = region;
    ss.ss_size = ALT;
    if (sigaltstack(&ss, NULL) != 0) return 8;
    install_trap_handler(SA_ONSTACK);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_usr1_stack;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    size_t untouched = 0;
    while (untouched < ALT && (unsigned char)region[untouched] == 0xA5)
      untouched++;
    printf("altstack-used=%zu calls=%d open=%d\n", (size_t)ALT - untouched,
           trap_calls, usr1_open);
    return 0;
  }
  if (strcmp(mode, "vfork") == 0) {
    pthread_t t;
    void *failed = NULL;
    if (pthread_create(&t, NULL, vfork_thread, NULL) != 0) return 10;
    pthread_join(t, &failed);
    return failed == NULL ? 0 : 11;
  }
  if (strcmp(mode, "clone-vm") == 0) {
    pid_t pid = clone(shared_memory_child, clone_stack + sizeof clone_stack,
                      CLONE_VM | SIGCHLD, NULL);
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return 12;
    report_shared_child("clone-vm", status);
    return 0;
  }
  if (strcmp(mode, "spawn-blocked") == 0) {
    /* The child gets the virtual block although the attributes set none. */
    block_trap(SIG_BLOCK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    return spawn_report(argv[0], argv[2], NULL);
  }
  if (strcmp(mode, "spawn-setmask") == 0) {
    /* A mask the program sets for the child is the child's, as given:
     * SIGTRAP blocked from an unblocked parent, then none from a blocked
     * one. */
    posix_spawnattr_t attr;
    sigset_t m;
    posix_spawnattr_init(&attr);
    sigemptyset(&m);
    sigaddset(&m, SIGTRAP);
    posix_spawnattr_setsigmask(&attr, &m);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    if (spawn_report(argv[0], argv[2], &attr) != 0) return 13;
    block_trap(SIG_BLOCK);
    sigemptyset(&m);
    posix_spawnattr_setsigmask(&attr, &m);
    int code = spawn_report(argv[0], argv[2], &attr);
    posix_spawnattr_destroy(&attr);
    return code;
  }
  if (strcmp(mode, "system-blocked") == 0) {
    /* system's shell starts through glibc's internal posix_spawn. */
    char cmd[4096];
    report_command(cmd, sizeof cmd, argv[0], argv[2]);
    block_trap(SIG_BLOCK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    fflush(stdout);
    int status = system(cmd);
    /* The real block is gone again: the site does not kill the host. */
    printf("parent-after=%d\n", raw_open("in-spawn-after.txt"));
    return WIFEXITED(status) ? WEXITSTATUS(status) : 15;
  }
  if (strcmp(mode, "popen-blocked") == 0) {
    char cmd[4096], line[512];
    report_command(cmd, sizeof cmd, argv[0], argv[2]);
    block_trap(SIG_BLOCK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    FILE *child = popen(cmd, "r");
    if (child == NULL) return 16;
    int after = raw_open("in-spawn-after.txt");
    while (fgets(line, sizeof line, child) != NULL) fputs(line, stdout);
    int status = pclose(child);
    printf("parent-after=%d\n", after);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 17;
  }
  if (strcmp(mode, "wordexp-blocked") == 0) {
    /* A command substitution: wordexp runs it through glibc's internal
     * posix_spawn and returns its output as words. */
    char cmd[4096], words[4200];
    report_command(cmd, sizeof cmd, argv[0], argv[2]);
    snprintf(words, sizeof words, "$(%s)", cmd);
    block_trap(SIG_BLOCK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    wordexp_t we;
    if (wordexp(words, &we, 0) != 0) return 18;
    int after = raw_open("in-spawn-after.txt");
    for (size_t i = 0; i < we.we_wordc; ++i)
      printf("%s%s", we.we_wordv[i], i + 1 < we.we_wordc ? " " : "\n");
    wordfree(&we);
    printf("parent-after=%d\n", after);
    return 0;
  }
  if (strcmp(mode, "system-window") == 0 ||
      strcmp(mode, "wordexp-window") == 0) {
    char cmd[4096], words[4200];
    window_command(cmd, sizeof cmd, argv[0], argv[2]);
    window_install();
    block_trap(SIG_BLOCK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    fflush(stdout);
    if (strcmp(mode, "system-window") == 0) {
      int status = system(cmd);
      if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 20;
    } else {
      snprintf(words, sizeof words, "$(%s)", cmd);
      wordexp_t we;
      if (wordexp(words, &we, 0) != 0) return 21;
      for (size_t i = 0; i < we.we_wordc; ++i)
        printf("%s%s", we.we_wordv[i], i + 1 < we.we_wordc ? " " : "\n");
      wordfree(&we);
    }
    window_report();
    return 0;
  }
  if (strcmp(mode, "system-cancel") == 0) {
    /* The shell signals the pipe once system has started it, so the cancel
     * reaches the thread while system waits for the shell. */
    int ready[2];
    char cmd[64], byte;
    if (pipe(ready) != 0) return 20;
    snprintf(cmd, sizeof cmd, "echo >&%d; exec sleep 60", ready[1]);
    pthread_t t;
    if (pthread_create(&t, NULL, system_cancel_thread, cmd) != 0) return 21;
    if (read(ready[0], &byte, 1) != 1) return 22;
    pthread_cancel(t);
    void *res = NULL;
    if (pthread_join(t, &res) != 0) return 23;
    printf("cancelled=%d cleanup-open=%d\n", res == PTHREAD_CANCELED,
           cancel_cleanup_open);
    return 0;
  }
  if (strcmp(mode, "pidfd-blocked") == 0 ||
      strcmp(mode, "pidfdp-blocked") == 0) {
    block_trap(SIG_BLOCK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    return pidfd_spawn_report(argv[0], argv[2], NULL,
                              strcmp(mode, "pidfdp-blocked") == 0);
  }
  if (strcmp(mode, "pidfd-setmask") == 0) {
    /* As spawn-setmask, through pidfd_spawn. */
    posix_spawnattr_t attr;
    sigset_t m;
    posix_spawnattr_init(&attr);
    sigemptyset(&m);
    sigaddset(&m, SIGTRAP);
    posix_spawnattr_setsigmask(&attr, &m);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
    printf("parent-open=%d\n", raw_open("in-spawn-parent.txt"));
    if (pidfd_spawn_report(argv[0], argv[2], &attr, 0) != 0) return 19;
    block_trap(SIG_BLOCK);
    sigemptyset(&m);
    posix_spawnattr_setsigmask(&attr, &m);
    int code = pidfd_spawn_report(argv[0], argv[2], &attr, 0);
    posix_spawnattr_destroy(&attr);
    return code;
  }
  if (strcmp(mode, "forward") == 0) {
    /* A process-directed SIGTRAP while this thread blocks it reaches the
     * thread that does not. */
    signal(SIGTRAP, on_trap_tid);
    block_trap(SIG_BLOCK);
    pthread_t t;
    if (pthread_create(&t, NULL, unblocked_waiter, NULL) != 0) return 14;
    while (!waiter_ready) usleep(1000);
    kill(getpid(), SIGTRAP);
    for (int i = 0; i < 2000 && handled_tid == 0; ++i) usleep(1000);
    int by_waiter = handled_tid == waiter_ready;
    int by_self = handled_tid == gettid();
    waiter_stop = 1;
    pthread_join(t, NULL);
    block_trap(SIG_UNBLOCK);
    printf("by-waiter=%d by-self=%d open=%d\n", by_waiter, by_self,
           raw_open("in-forward.txt"));
    return 0;
  }
  if (strcmp(mode, "async-dfl-blocked") == 0) {
    /* SIG_DFL and blocked: a raise stays pending instead of killing, and
     * the handler installed before the unblock takes it. */
    block_trap(SIG_BLOCK);
    raise(SIGTRAP);
    int opened = raw_open("in-async-dfl-blocked.txt");
    printf("survived-pending open=%d\n", opened);
    signal(SIGTRAP, on_trap_count);
    block_trap(SIG_UNBLOCK);
    printf("got=%d\n", pending_got);
    return 0;
  }
  if (strcmp(mode, "sigsuspend-held") == 0) {
    /* A SIGTRAP raised by a SIGALRM handler while sigsuspend's temporary
     * mask blocks it runs as sigsuspend restores a mask that allows it. */
    signal(SIGTRAP, on_trap_count);
    signal(SIGALRM, on_alarm_raise);
    sigset_t block, wait;
    sigemptyset(&block);
    sigaddset(&block, SIGALRM);
    sigprocmask(SIG_BLOCK, &block, NULL);
    alarm(1);
    sigemptyset(&wait);
    sigaddset(&wait, SIGTRAP);
    int r = sigsuspend(&wait);
    printf("r=%d alarm=%d got=%d open=%d\n", r, alarm_fired, pending_got,
           raw_open("in-sigsuspend-held.txt"));
    return 0;
  }
  if (strcmp(mode, "rawmask") == 0) {
    /* A raw rt_sigprocmask at the patched site changes the mask the
     * program goes on with. */
    unsigned long k = 1ul << (SIGUSR1 - 1);
    long rc = raw6(SYS_rt_sigprocmask, SIG_BLOCK, (long)&k, 0, 8, 0, 0);
    sigset_t m;
    sigemptyset(&m);
    sigprocmask(SIG_BLOCK, NULL, &m);
    int usr1 = sigismember(&m, SIGUSR1);
    k = 1ul << (SIGTRAP - 1);
    raw6(SYS_rt_sigprocmask, SIG_BLOCK, (long)&k, 0, 8, 0, 0);
    unsigned long back = 0;
    raw6(SYS_rt_sigprocmask, SIG_SETMASK, 0, (long)&back, 8, 0, 0);
    printf("rc=%ld usr1-blocked=%d raw-back-usr1=%d raw-back-trap=%d "
           "trap-blocked=%d open=%d\n",
           rc, usr1, (int)((back >> (SIGUSR1 - 1)) & 1),
           (int)((back >> (SIGTRAP - 1)) & 1), trap_blocked(),
           raw_open("in-rawmask.txt"));
    return 0;
  }
  if (strcmp(mode, "efault") == 0) {
    /* Bad pointers given to the raw forms fail with EFAULT. */
    void *bad = (void *)16;
    long a = raw6(SYS_rt_sigaction, SIGTRAP, (long)bad, 0, 8, 0, 0);
    long b = raw6(SYS_rt_sigaction, SIGUSR1, (long)bad, 0, 8, 0, 0);
    long c = raw6(SYS_rt_sigprocmask, SIG_BLOCK, (long)bad, 0, 8, 0, 0);
    long d = raw6(SYS_rt_sigaction, SIGTRAP, 0, (long)bad, 8, 0, 0);
    long e = raw6(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)bad, 8, 0, 0);
    long f = raw6(SYS_rt_sigsuspend, (long)bad, 8, 0, 0, 0, 0);
    printf("efault=%d %d %d %d %d %d trap-blocked=%d open=%d\n",
           a == -EFAULT, b == -EFAULT, c == -EFAULT, d == -EFAULT,
           e == -EFAULT, f == -EFAULT, trap_blocked(),
           raw_open("in-efault.txt"));
    return 0;
  }
  return 9;
}
"""

const preloadedLibSource = """
#define _GNU_SOURCE
#include <signal.h>
#include <string.h>
extern void on_usr1_prehost(int);
/* A library constructor that runs before the shim's installs a handler
 * whose sa_mask holds every signal, SIGTRAP among them. */
extern void on_usr2_prehost(int, siginfo_t *, void *);
__attribute__((constructor)) static void install_before_the_shim(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_usr1_prehost;
  sigfillset(&sa.sa_mask);
  sigaction(SIGUSR1, &sa, 0);
  /* And an SA_SIGINFO SIGUSR2 handler that adds SIGTRAP to the mask its
   * thread returns to (its context's uc_sigmask). */
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_usr2_prehost;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGUSR2, &sa, 0);
}
"""

const prehostSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
static long __attribute__((noinline)) raw4(long nr, long a0, long a1, long a2) {
  long ret;
  __asm__ volatile("syscall" : "=a"(ret) : "0"(nr), "D"(a0), "S"(a1), "d"(a2)
                   : "rcx", "r11", "memory");
  return ret;
}
volatile long opened = -1;
void on_usr1_prehost(int sig) {
  (void)sig;
  opened = raw4(SYS_openat, AT_FDCWD, (long)"in-prehost.txt", O_RDONLY);
  if (opened >= 0) raw4(SYS_close, opened, 0, 0);
}
void on_usr2_prehost(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)info;
  sigaddset(&((ucontext_t *)uc)->uc_sigmask, SIGTRAP);
}
int main(int argc, char **argv) {
  if (argc < 2 || chdir(argv[1]) != 0) return 2;
  raise(SIGUSR1);
  struct sigaction o;
  sigaction(SIGUSR1, 0, &o);
  printf("ran=%d samask-trap=%d\n", opened >= 0,
         sigismember(&o.sa_mask, SIGTRAP));
  /* SIGTRAP is blocked once the SIGUSR2 handler returns, and the patched
   * site still works. */
  raise(SIGUSR2);
  sigset_t m;
  sigemptyset(&m);
  sigprocmask(SIG_BLOCK, 0, &m);
  long fd = raw4(SYS_openat, AT_FDCWD, (long)"in-prehost-uc.txt", O_RDONLY);
  if (fd >= 0) raw4(SYS_close, fd, 0, 0);
  printf("uc-trap-blocked=%d uc-open=%d\n", sigismember(&m, SIGTRAP),
         fd >= 0);
  return 0;
}
"""

const goSource = """
package main

// #include <stdlib.h>
import "C"

import (
  "fmt"
  "os"
)

func main() {
  C.free(C.malloc(1))
  data, err := os.ReadFile("in-go.txt")
  if err != nil {
    fmt.Println("read failed:", err)
    os.Exit(3)
  }
  fmt.Printf("hello cgo %s\n", data)
}
"""

proc lineValue(output, key: string): string =
  ## The value after `key=` on the first line that has it, up to a space.
  for line in output.splitLines():
    for field in line.splitWhitespace():
      if field.startsWith(key & "="):
        return field[key.len + 1 .. ^1]
  ""

suite "the trap signal stays the shim's for the life of the image":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-trap-signal-" & $getCurrentProcessId())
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
    let host = work / "trap-host"
    writeFile(host & ".c", hostSource)
    let cc = run(getEnv("CC", "cc"), @[host & ".c", "-O1", "-pthread", "-o",
                                       host])
    checkpoint(cc.output)
    doAssert cc.code == 0, "host build failed"
    # The saved-* cases, without and with _FORTIFY_SOURCE (see hostSource).
    let plainHost = work / "trap-host-unfortified"
    let plainCc = run(getEnv("CC", "cc"), @[host & ".c", "-O1",
      "-DTRAP_HOST_UNFORTIFIED", "-pthread", "-o", plainHost])
    checkpoint(plainCc.output)
    doAssert plainCc.code == 0, "unfortified host build failed"
    let fortifiedHost = work / "trap-host-fortified"
    let fortifiedCc = run(getEnv("CC", "cc"), @[host & ".c", "-O2",
      "-DTRAP_HOST_FORTIFIED", "-pthread", "-o", fortifiedHost])
    checkpoint(fortifiedCc.output)
    doAssert fortifiedCc.code == 0, "fortified host build failed"
    let tree = work / "tree"
    createDir(tree)
    for name in ["replace-libc", "replace-raw", "mask-thread", "mask-raw",
                 "mask-syscall", "mask-handler", "mask-attr", "stray", "stray-async",
                 "stray-dfl", "stray-ign", "exec-parent", "exec-child",
                 "stack", "go", "shared-child", "shared-parent",
                 "spawn-parent", "spawn-after", "window-usr1", "window-usr2",
                 "system-cancel", "forward",
                 "async-dfl-blocked",
                 "sigsuspend-held", "rawmask", "efault", "prehost",
                 "prehost-uc", "uc-sigmask",
                 "saved-sigsetjmp", "saved-sigsetjmp-twice",
                 "saved-copied-sigsetjmp", "saved-setjmp",
                 "saved-underscore-longjmp", "saved-getcontext",
                 "saved-swapcontext", "saved-ismember", "saved-delset",
                 "saved-delset-sigsetjmp", "saved-oset", "saved-emptyset",
                 "stamped-setops",
                 "stamped-setmask", "stamped-sigsuspend", "stamped-ppoll",
                 "stamped-samask", "stamped-attr", "stamped-spawn",
                 "sigsuspend-null", "wait-thread", "wait-process",
                 "wait-other", "wait-cancel", "wait-saved",
                 "wait-held-sigwait", "wait-held-waitinfo",
                 "wait-held-timedwait", "wait-held-process",
                 "wait-held-syscall", "wait-held-raw", "wait-held-handler",
                 "wait-held-handler-raw", "wait-signalfd"]:
      writeFile(tree / ("in-" & name & ".txt"), name)
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    proc bareWith(bin, mode: string): tuple[output: string; code: int] =
      result = run(bin, @[mode, tree], bareEnv)
      checkpoint("unmonitored " & bin.extractFilename & " " & mode &
                 ": exit " & $result.code & ": " & result.output)

    proc monitoredWith(bin, mode: string; depfile: var string):
        tuple[output: string; code: int] =
      depfile = work / (bin.extractFilename & "-" & mode & ".iomon")
      result = run(snoopBin, @["run", "--depfile", depfile, "--", bin, mode,
                               tree], monitoredEnv)
      checkpoint("monitored " & bin.extractFilename & " " & mode & ": exit " &
                 $result.code & ": " & result.output)

    proc bare(mode: string): tuple[output: string; code: int] =
      bareWith(host, mode)

    proc monitored(mode: string; depfile: var string):
        tuple[output: string; code: int] =
      monitoredWith(host, mode, depfile)

    proc openedThroughSite(depfile, name: string): bool =
      ## The capture recorded the open the host made through its patched
      ## `syscall` (so the site was patched and the trap replayed it).
      let dep = readMonitorDepFile(depfile)
      dep.records.anyIt(it.kind == mrFileOpen and
                        it.path == tree / ("in-" & name & ".txt"))

    proc trappedCallReportedLost(depfile: string): bool =
      ## A process a signal ends classifies none of its trapped inline calls
      ## (that happens at exit, exec or an inline exit_group), so the open it
      ## made through the patched site is reported as lost instead: the site
      ## was patched, and the capture does not read complete without it.
      let dep = readMonitorDepFile(depfile)
      dep.completeness != mcComplete and dep.records.anyIt(
        it.kind == mrEventLoss and
        "inline raw syscall events unclassified" in it.detail)

    proc sameAsBareWith(bin, mode: string; depfile: var string):
        tuple[output: string; code: int] =
      let control = bareWith(bin, mode)
      result = monitoredWith(bin, mode, depfile)
      check result.code == control.code
      check result.output == control.output

    proc sameAsBare(mode: string; depfile: var string):
        tuple[output: string; code: int] =
      sameAsBareWith(host, mode, depfile)

    proc importedSymbols(bin: string): seq[string] =
      ## The undefined dynamic symbols `bin` imports, without versions.
      let listed = run("nm", @["-D", "--undefined-only", bin])
      checkpoint(listed.output)
      doAssert listed.code == 0, "nm failed on " & bin
      for line in listed.output.splitLines():
        let fields = line.splitWhitespace()
        if fields.len > 0:
          result.add fields[^1].split('@')[0]

    test "replacing the handler with sigaction(3) leaves the sites working":
      var depfile: string
      let r = sameAsBare("replace-libc", depfile)
      check r.code == 0
      check r.output.strip == "handler-kept=1 open=1 calls=0"
      check openedThroughSite(depfile, "replace-libc")

    test "replacing the handler with a raw rt_sigaction leaves the sites working":
      var depfile: string
      let r = sameAsBare("replace-raw", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 handler-kept=1 open=1 calls=0"
      check openedThroughSite(depfile, "replace-raw")

    test "blocking SIGTRAP in the thread mask leaves the sites working":
      var depfile: string
      let r = sameAsBare("mask-thread", depfile)
      check r.code == 0
      check r.output.strip == "trap-blocked=1 open=1"
      check openedThroughSite(depfile, "mask-thread")

    test "blocking SIGTRAP with a raw rt_sigprocmask leaves the sites working":
      var depfile: string
      let r = sameAsBare("mask-raw", depfile)
      check r.code == 0
      check r.output.strip == "trap-blocked=1 open=1"
      check openedThroughSite(depfile, "mask-raw")

    test "blocking SIGTRAP through syscall(2) leaves the sites working":
      var depfile: string
      let r = sameAsBare("mask-syscall", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 rc2=0 usr1-blocked=1 trap-blocked=1 " &
        "libc-usr1-blocked=1 libc-trap-blocked=1 open=1"
      check openedThroughSite(depfile, "mask-syscall")

    test "a handler whose sa_mask holds SIGTRAP reaches the sites":
      var depfile: string
      let r = sameAsBare("mask-handler", depfile)
      check r.code == 0
      check r.output.strip == "samask-trap=1 open=1"
      check openedThroughSite(depfile, "mask-handler")

    test "a handler that edits SIGTRAP in its uc_sigmask changes the virtual mask":
      var depfile: string
      let r = sameAsBare("uc-sigmask", depfile)
      check r.code == 0
      check r.output.strip == "query=1 raw=1 add-entry=0 add-after=1 " &
        "add-got=0 pending=111 open=1 del-entry=1 del-after=0 del-got=1 " &
        "pm-entry=0 pm-after=0"
      check openedThroughSite(depfile, "uc-sigmask")

    test "a thread started with SIGTRAP in its attribute mask reaches the sites":
      var depfile: string
      let r = sameAsBare("mask-attr", depfile)
      check r.code == 0
      check lineValue(r.output, "attr-trap") == "1"
      check lineValue(r.output, "thread-trap-blocked") == "1"
      check lineValue(r.output, "open") == "1"
      check openedThroughSite(depfile, "mask-attr")

    test "stray traps reach the host's handler, which returns and siglongjmps":
      var depfile: string
      let r = sameAsBare("stray", depfile)
      check r.code == 0
      check r.output.strip == "stray-calls=3 sync=1 in-handler-blocked=1 " &
        "after-longjmp-blocked=0 open=1"
      check openedThroughSite(depfile, "stray")

    test "an asynchronous trap the host blocks is held until it unblocks":
      var depfile: string
      let r = sameAsBare("stray-async", depfile)
      check r.code == 0
      check r.output.strip == "before-unblock=0 after-unblock=1 async=1 " &
        "pending-before=111 pending-after=000 open=1"
      check openedThroughSite(depfile, "stray-async")

    test "a stray trap under a virtual SIG_DFL exits 133":
      var depfile: string
      let r = sameAsBare("stray-dfl", depfile)
      check r.code == 133
      check "survived" notin r.output
      check trappedCallReportedLost(depfile)

    test "a synchronous trap under a virtual SIG_IGN exits 133":
      var depfile: string
      let r = sameAsBare("stray-ign", depfile)
      check r.code == 133
      check "survived" notin r.output
      check trappedCallReportedLost(depfile)

    test "an exec with SIGTRAP virtually blocked leaves the child seeing it":
      var depfile: string
      let r = sameAsBare("exec-blocked", depfile)
      check r.code == 0
      check lineValue(r.output, "parent-open") == "1"
      check lineValue(r.output, "child-trap-blocked") == "1"
      check lineValue(r.output, "child-trap-ign") == "0"
      check lineValue(r.output, "child-open") == "1"
      check openedThroughSite(depfile, "exec-parent")
      check openedThroughSite(depfile, "exec-child")

    test "an exec with SIGTRAP virtually ignored leaves the child ignoring it":
      var depfile: string
      let r = sameAsBare("exec-ign", depfile)
      check r.code == 0
      check lineValue(r.output, "child-trap-blocked") == "0"
      check lineValue(r.output, "child-trap-ign") == "1"
      check lineValue(r.output, "child-open") == "1"
      check openedThroughSite(depfile, "exec-child")

    test "a vfork child keeps its own disposition and mask":
      var depfile: string
      let r = sameAsBare("vfork", depfile)
      check r.code == 0
      check r.output.strip == "vfork child-blocked=1 child-open=1 " &
        "child-exit=0 parent-handler-dfl=1 parent-blocked=0 parent-open=1"
      check openedThroughSite(depfile, "shared-parent")

    for mode in ["settls-clone", "settls-inline", "settls-syscall",
                 "settls-syscall3", "settls-vfork", "settls-vfork-inline"]:
      test "a CLONE_SETTLS task starts with its creator's virtual block (" &
          mode & ")":
        # The kernel gives a raw clone its creator's mask, whatever TLS
        # block the child runs on; under the shim the child's virtual trap
        # bit must say the same, and a SIGTRAP it sends itself must stay
        # pending until it unblocks.
        var depfile: string
        let r = sameAsBare(mode, depfile)
        check r.code == 0
        check r.output.strip == mode & " blocked=1 held=1 ran=1 exit=0 " &
          "parent-blocked=1"

    test "a CLONE_VM child keeps its own disposition and mask":
      var depfile: string
      let r = sameAsBare("clone-vm", depfile)
      check r.code == 0
      check r.output.strip == "clone-vm child-blocked=1 child-open=1 " &
        "child-exit=0 parent-handler-dfl=1 parent-blocked=0 parent-open=1"
      check openedThroughSite(depfile, "shared-parent")

    test "posix_spawn carries the virtual block to the child":
      var depfile: string
      let r = sameAsBare("spawn-blocked", depfile)
      check r.code == 0
      check lineValue(r.output, "parent-open") == "1"
      check lineValue(r.output, "child-trap-blocked") == "1"
      check lineValue(r.output, "child-open") == "1"
      check openedThroughSite(depfile, "spawn-parent")
      check openedThroughSite(depfile, "exec-child")

    test "posix_spawn passes a mask the program set through as given":
      var depfile: string
      let r = sameAsBare("spawn-setmask", depfile)
      check r.code == 0
      let children = r.output.splitLines().filterIt(
        it.startsWith("child-trap-blocked="))
      check children == @[
        "child-trap-blocked=1 child-trap-ign=0 child-open=1",
        "child-trap-blocked=0 child-trap-ign=0 child-open=1"]
      check openedThroughSite(depfile, "exec-child")

    for (mode, entry) in [("system-blocked", "system"),
                          ("popen-blocked", "popen"),
                          ("wordexp-blocked", "wordexp"),
                          ("pidfd-blocked", "pidfd_spawn"),
                          ("pidfdp-blocked", "pidfd_spawnp")]:
      test entry & " carries the virtual block to the child":
        var depfile: string
        let r = sameAsBare(mode, depfile)
        check r.code == 0
        check lineValue(r.output, "parent-open") == "1"
        check lineValue(r.output, "child-trap-blocked") == "1"
        check lineValue(r.output, "child-trap-ign") == "0"
        check lineValue(r.output, "child-open") == "1"
        check openedThroughSite(depfile, "spawn-parent")
        check openedThroughSite(depfile, "exec-child")
        if entry in ["system", "popen", "wordexp"]:
          check lineValue(r.output, "parent-after") == "1"
          check openedThroughSite(depfile, "spawn-after")

    for (mode, entry) in [("system-window", "system"),
                          ("wordexp-window", "wordexp")]:
      test "handlers that run while " & entry & " waits reach the sites":
        var depfile: string
        let r = sameAsBare(mode, depfile)
        check r.code == 0
        check lineValue(r.output, "child-trap-blocked") == "1"
        for key in ["gap-query", "gap-raw", "urg-ran", "vchild-own",
                    "vchild-inherited",
                    "usr1-open", "usr1-query", "usr1-raw", "usr2-open",
                    "usr2-query", "after-usr1", "after-usr2", "after-raw"]:
          check lineValue(r.output, key) == "1"
        check openedThroughSite(depfile, "window-usr1")
        check openedThroughSite(depfile, "window-usr2")

    test "a thread cancelled inside system reaches the sites in its cleanup":
      var depfile: string
      let r = sameAsBare("system-cancel", depfile)
      check r.code == 0
      check r.output.strip == "cancelled=1 cleanup-open=1"
      check openedThroughSite(depfile, "system-cancel")

    test "pidfd_spawn passes a mask the program set through as given":
      var depfile: string
      let r = sameAsBare("pidfd-setmask", depfile)
      check r.code == 0
      let children = r.output.splitLines().filterIt(
        it.startsWith("child-trap-blocked="))
      check children == @[
        "child-trap-blocked=1 child-trap-ign=0 child-open=1",
        "child-trap-blocked=0 child-trap-ign=0 child-open=1"]
      check openedThroughSite(depfile, "exec-child")

    test "a process-directed SIGTRAP reaches the thread that does not block it":
      var depfile: string
      let r = sameAsBare("forward", depfile)
      check r.code == 0
      check r.output.strip == "by-waiter=1 by-self=0 open=1"
      check openedThroughSite(depfile, "forward")

    test "a blocked SIGTRAP under SIG_DFL stays pending instead of killing":
      var depfile: string
      let r = sameAsBare("async-dfl-blocked", depfile)
      check r.code == 0
      check r.output == "survived-pending open=1\ngot=1\n"
      check openedThroughSite(depfile, "async-dfl-blocked")

    test "a SIGTRAP held under sigsuspend's mask runs when it returns":
      var depfile: string
      let r = sameAsBare("sigsuspend-held", depfile)
      check r.code == 0
      check r.output.strip == "r=-1 alarm=1 got=1 open=1"
      check openedThroughSite(depfile, "sigsuspend-held")

    test "a raw rt_sigprocmask at a patched site changes the program's mask":
      var depfile: string
      let r = sameAsBare("rawmask", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 usr1-blocked=1 raw-back-usr1=1 " &
        "raw-back-trap=1 trap-blocked=1 open=1"
      check openedThroughSite(depfile, "rawmask")

    test "a raw signal call with a bad pointer fails with EFAULT":
      var depfile: string
      let r = sameAsBare("efault", depfile)
      check r.code == 0
      check r.output.strip == "efault=1 1 1 1 1 1 trap-blocked=0 open=1"
      check openedThroughSite(depfile, "efault")

    test "the saved-mask hosts restore through the jump each was built for":
      # Not vacuous: the unfortified host calls the plain restore functions
      # and the fortified one calls __longjmp_chk instead, so both of the
      # shim's restore paths are exercised by the cases below.
      let plain = importedSymbols(plainHost)
      let fortified = importedSymbols(fortifiedHost)
      for name in ["siglongjmp", "longjmp", "_longjmp", "__sigsetjmp",
                   "setjmp", "getcontext", "setcontext", "swapcontext",
                   "sigismember", "sigdelset", "sigpending"]:
        check name in plain
      # The set operations, waits and signalfd the stamped-* and wait-saved
      # cases use are calls to libc as well, so the shim's interposers are
      # what they reach.
      for name in ["sigandset", "sigorset", "sigisemptyset", "sigemptyset",
                   "sigfillset", "posix_spawnattr_setsigmask", "sigwait",
                   "sigwaitinfo", "sigtimedwait", "signalfd"]:
        check name in plain
      check "__longjmp_chk" notin plain
      check "__longjmp_chk" in fortified
      for name in ["siglongjmp", "longjmp", "_longjmp"]:
        check name notin fortified
      # The set operations are calls to libc, not inlined by the headers, so
      # the shim's interposers of them are what the cases below exercise.
      for name in ["__sigsetjmp", "setjmp", "getcontext", "setcontext",
                   "swapcontext", "sigismember", "sigdelset", "sigpending"]:
        check name in fortified

    for (variant, bin) in [("unfortified", plainHost),
                           ("fortified", fortifiedHost)]:
      for (mode, how) in [
          ("saved-sigsetjmp", "sigsetjmp(env, 1) / siglongjmp"),
          ("saved-sigsetjmp-twice", "sigsetjmp(env, 1) / two siglongjmps to it"),
          ("saved-copied-sigsetjmp", "sigsetjmp(env, 1) / siglongjmp to a copy"),
          ("saved-setjmp", "the setjmp function / longjmp"),
          ("saved-underscore-longjmp", "the setjmp function / _longjmp"),
          ("saved-getcontext", "getcontext / setcontext"),
          ("saved-swapcontext", "swapcontext / setcontext")]:
        test "a mask saved by " & how & " with SIGTRAP blocked restores the block (" &
            variant & ")":
          var depfile: string
          let r = sameAsBareWith(bin, mode, depfile)
          check r.code == 0
          check lineValue(r.output, "unblocked-before-jump") == "1"
          check lineValue(r.output, "after-jump-blocked") == "1"
          check lineValue(r.output, "got-before-unblock") == "0"
          check lineValue(r.output, "pending") == "111"
          check lineValue(r.output, "open") == "1"
          check lineValue(r.output, "got-after-unblock") == "1"
          if mode == "saved-swapcontext":
            check lineValue(r.output, "co-entry-blocked") == "1"
          if mode == "saved-sigsetjmp-twice":
            check lineValue(r.output, "first-jump-blocked") == "1"
          check openedThroughSite(depfile, mode)

      test "sigismember reads SIGTRAP in a mask saved while it was blocked (" &
          variant & ")":
        var depfile: string
        let r = sameAsBareWith(bin, "saved-ismember", depfile)
        check r.code == 0
        check r.output.strip == "saved-ismember ctx-ismember=1 " &
          "jmp-ismember=1 copy-ismember=1 open=1"
        check openedThroughSite(depfile, "saved-ismember")

      for (mode, how) in [
          ("saved-delset", "sigdelset on a getcontext mask"),
          ("saved-delset-sigsetjmp", "sigdelset on a sigsetjmp mask"),
          ("saved-oset", "sigprocmask's old mask written over a getcontext mask"),
          ("saved-emptyset", "sigemptyset on a getcontext mask")]:
        test "SIGTRAP removed from a saved mask by " & how &
            " is unblocked after the restore (" & variant & ")":
          var depfile: string
          let r = sameAsBareWith(bin, mode, depfile)
          check r.code == 0
          check r.output.strip == mode & " after-jump-blocked=0 " &
            "got-at-raise=1 open=1"
          check openedThroughSite(depfile, mode)

    for (mode, expected) in [
        ("stamped-setops", "isempty=0 or-empty=1 and-trap=1 " &
         "and-without-trap=0 and-empty=1 or-del-empty=1 emptied=0 " &
         "filled-del=0 fill-internal=0 open=1"),
        ("stamped-setmask", "blocked=1 got-before-unblock=0 " &
         "got-after-unblock=1 open=1"),
        ("stamped-sigsuspend", "r=-1 eintr=1 got-in-alarm=0 got-after=1 open=1"),
        ("stamped-ppoll", "r=-1 eintr=1 got-in-alarm=0 got-after=1 open=1"),
        ("stamped-samask", "samask-trap=1 open=1"),
        ("stamped-attr", "attr-trap=1 thread-blocked=1 open=1")]:
      test "a mask saved with SIGTRAP blocked reads as blocking it in " & mode:
        var depfile: string
        let r = sameAsBareWith(plainHost, mode, depfile)
        check r.code == 0
        check r.output.strip == mode & " " & expected
        check openedThroughSite(depfile, mode)

    test "posix_spawnattr_setsigmask with a saved mask blocks SIGTRAP in the child":
      var depfile: string
      let r = sameAsBareWith(plainHost, "stamped-spawn", depfile)
      check r.code == 0
      check lineValue(r.output, "attr-trap") == "1"
      check lineValue(r.output, "child-trap-blocked") == "1"
      check lineValue(r.output, "child-open") == "1"
      check openedThroughSite(depfile, "stamped-spawn")
      check openedThroughSite(depfile, "exec-child")

    test "sigsuspend with a NULL mask fails with EFAULT":
      var depfile: string
      let r = sameAsBareWith(plainHost, "sigsuspend-null", depfile)
      check r.code == 0
      check r.output.strip == "sigsuspend-null r=-1 efault=1 open=1"
      check openedThroughSite(depfile, "sigsuspend-null")

    for (mode, expected) in [
        ("wait-thread", "sigwait=0 sig=5 pending-after=000 got=0 open=1"),
        ("wait-process", "sigwait=0 sig=5 pending-after=000 got=0 open=1"),
        ("wait-other", "sig=10 pending=111 got-before-unblock=0 " &
         "got-after-unblock=1 open=1"),
        ("wait-cancel", "cancelled=1 cleanup-open=1 open=1"),
        ("wait-saved", "sigwait=5 waitinfo=5 timedwait=5 signalfd-trap=1 " &
         "pending-after=000 got=0 open=1")]:
      test "a wait on SIGTRAP behaves as without the shim: " & mode:
        var depfile: string
        let r = sameAsBareWith(plainHost, mode, depfile)
        check r.code == 0
        check r.output.strip == mode & " " & expected
        check openedThroughSite(depfile, mode)

    for (mode, expected) in [
        ("wait-held-sigwait", "r=0 sig=5 code=1000 own=1"),
        ("wait-held-waitinfo", "r=5 sig=0 code=0 own=1"),
        ("wait-held-timedwait", "r=5 sig=0 code=0 own=1"),
        ("wait-held-process", "r=5 sig=0 code=0 own=1"),
        ("wait-held-syscall", "r=5 sig=0 code=-6 own=1"),
        ("wait-held-raw", "r=5 sig=0 code=-6 own=1"),
        ("wait-held-handler", "r=0 sig=5 tries=1 usr1=1"),
        ("wait-held-handler-raw", "r=5 sig=0 tries=2 usr1=1")]:
      test "a wait on SIGTRAP takes one sent while it was blocked: " & mode:
        var depfile: string
        let r = sameAsBareWith(plainHost, mode, depfile)
        check r.code == 0
        check r.output.strip == mode & " " & expected &
          " pending-after=000 got=0 open=1"
        check openedThroughSite(depfile, mode)

    test "a signalfd never reports SIGTRAP, which stays pending for sigwait":
      # The limit linux_trap_signal.c's header states: unmonitored, the
      # signalfd reads the pending SIGTRAP; monitored it is not readable,
      # the signal stays pending in the program's view, and sigwait takes it.
      let control = bareWith(plainHost, "wait-signalfd")
      check control.code == 0
      check control.output.strip == "wait-signalfd readable=1 signo=5 " &
        "pending=000 sigwait=-100 sig=0 pending-after=000 got=0 open=1"
      var depfile: string
      let r = monitoredWith(plainHost, "wait-signalfd", depfile)
      check r.code == 0
      check r.output.strip == "wait-signalfd readable=0 signo=0 " &
        "pending=111 sigwait=0 sig=5 pending-after=000 got=0 open=1"
      check openedThroughSite(depfile, "wait-signalfd")

    test "a handler installed before the shim's constructor loses SIGTRAP from its sa_mask":
      # A library the host links against installs, from its constructor
      # (which the loader runs before that of a shim that is not initialised
      # first, the one used here), a SIGUSR1
      # handler whose sa_mask is full. The handler opens through the
      # patched site; reading the action back still shows SIGTRAP.
      let lib = work / "libprehost.so"
      writeFile(work / "prehost-lib.c", preloadedLibSource)
      let libBuilt = run(getEnv("CC", "cc"), @["-shared", "-fPIC", "-O1",
        work / "prehost-lib.c", "-o", lib])
      checkpoint(libBuilt.output)
      require libBuilt.code == 0
      let prehost = work / "prehost"
      writeFile(prehost & ".c", prehostSource)
      let built = run(getEnv("CC", "cc"), @[prehost & ".c", "-O1",
        "-rdynamic", "-L" & work, "-lprehost", "-Wl,-rpath," & work, "-o",
        prehost])
      checkpoint(built.output)
      require built.code == 0
      let control = run(prehost, @[tree], bareEnv)
      checkpoint("unmonitored prehost: exit " & $control.code & ": " &
                 control.output)
      let depfile = work / "prehost.iomon"
      let lateEnv = unmonitoredEnv()
      lateEnv["REPRO_MONITOR_SHIM_LIB"] = buildPrivateLinuxShimWithFlags(
        repoRoot, ["-d:ioMonLinkerLacksInitFirst"])
      let r = run(snoopBin, @["run", "--depfile", depfile, "--", prehost,
                              tree], lateEnv)
      checkpoint("monitored prehost: exit " & $r.code & ": " & r.output)
      check control.code == 0
      check r.code == control.code
      check r.output == control.output
      check r.output.strip == "ran=1 samask-trap=1\n" &
        "uc-trap-blocked=1 uc-open=1"
      check openedThroughSite(depfile, "prehost")
      check openedThroughSite(depfile, "prehost-uc")

    test "the trap paths stay within their stated stack bound":
      let control = bare("stack")
      var depfile: string
      let r = monitored("stack", depfile)
      check control.code == 0
      check r.code == 0
      check lineValue(r.output, "calls") == "1"
      check lineValue(r.output, "open") == "1"
      let baseline = parseInt(lineValue(control.output, "altstack-used"))
      let depth = parseInt(lineValue(r.output, "altstack-used"))
      checkpoint("baseline=" & $baseline & " monitored=" & $depth &
                 " budget=" & $TrapPathBudget)
      echo "trap-signal stack: unmonitored ", baseline, " bytes, monitored ",
        depth, " bytes, added ", depth - baseline, " (budget ",
        TrapPathBudget, ")"
      check depth > baseline   # the shim's handler really ran there
      check depth - baseline <= TrapPathBudget
      check openedThroughSite(depfile, "stack")

    test "a cgo Go program runs as it does without the shim":
      # The `go` repro.nim and the dev shell supply (one derivation; see the
      # header), or IO_MON_TEST_GO. Its absence is an environment defect,
      # not a pass.
      let goBin = getEnv("IO_MON_TEST_GO", findExe("go"))
      require goBin.len > 0
      let goDir = work / "cgo"
      createDir(goDir)
      writeFile(goDir / "main.go", goSource)
      writeFile(goDir / "go.mod", "module cgohost\n\ngo 1.21\n")
      let goEnv = unmonitoredEnv()
      goEnv["CGO_ENABLED"] = "1"
      goEnv["GOCACHE"] = work / "gocache"
      goEnv["GOPATH"] = work / "gopath"
      goEnv["GOFLAGS"] = "-p=2"
      goEnv["GOTOOLCHAIN"] = "local"
      let goHost = work / "cgo-host"
      let built = run(goBin, @["build", "-o", goHost, "."], goEnv, goDir)
      checkpoint(built.output)
      require built.code == 0
      echo "trap-signal Go host built with ", goBin, ": ",
        run(goBin, @["version"], goEnv).output.strip
      let control = run(goHost, @[], bareEnv, tree)
      checkpoint("unmonitored go: exit " & $control.code & ": " &
                 control.output)
      require control.code == 0
      let depfile = work / "go.iomon"
      let r = run(snoopBin, @["run", "--depfile", depfile, "--", goHost],
                  monitoredEnv, tree)
      checkpoint("monitored go: exit " & $r.code & ": " & r.output)
      check r.code == 0
      check r.output == control.output
      check r.output.strip == "hello cgo go"
      # Go opens files with raw system calls from its own text, so this
      # record comes through a patched site.
      check openedThroughSite(depfile, "go")

    removeDir(work)
  else:
    test "trap signal virtualisation (x86_64 INT3 backend only; the 32-bit ARM SIGILL path is not covered by x86-64 CI)":
      skip()

# ----------------------------------------------------------------------
# A program pointer is copied through the kernel (architecture.md, "A
# program pointer is copied through the kernel"). The shim never
# dereferences a program pointer the kernel would refuse; it returns the
# kernel's error. Here process_vm_readv and process_vm_writev are refused by
# a seccomp filter, so every copy takes the pipe path, and each case runs on
# both routes the shim intercepts: a libc syscall(2) and an inline `syscall`
# at a patched site (the `t-` modes), which the shim traps.
#   - a bad act, a read-only oldact and a bad clone3 block fail with EFAULT,
#     as unmonitored, with no fault in the shim; valid calls work, and the
#     copies leave no descriptor behind;
#   - with no descriptor left (EMFILE) no copy can be made, and with the
#     loss: rt_sigaction fails with EFAULT and the patched site still traps;
#     rt_sigprocmask blocking the trap signal fails with EFAULT, the trap
#     signal stays unblocked and the program's view of it unchanged;
#     rt_sigtimedwait on a set holding it, and an old set the shim rewrites,
#     fail with EFAULT; a clone3 fails with ENOMEM and makes no child,
#     whether fork-like, thread-shaped (its own stack) or vfork-shaped;
#   - a clone3 whose block was read in part (the tail, or the byte scan of a
#     tail that faults) before no copy could be made fails with ENOMEM too:
#     a shim built -d:ioMonCopyUncheckedTest stops copying after k copies;
#   - the one buffer read directly: a handler that adds the trap signal to
#     the mask its frame restores and returns from the signal itself, with
#     an inline rt_sigreturn, at EMFILE (a handler that returns normally has
#     the bit moved by the shim before its restorer runs). The bit stays
#     virtual and the process survives the next patched site.
# A separate block of this isolated program, so the CI inventory of isolated
# programs stays as it was. x86-64: the patched site is an inline `syscall`.
when defined(linux) and defined(amd64):
  block copyThroughKernel:
    const copyProbeSource = """
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

struct kact { void *handler; unsigned long flags; void *restorer;
              unsigned long mask; };
#define KSA_RESTORER 0x04000000UL
#define TRAP_BIT (1UL << (SIGTRAP - 1))

/* The patched site: every raw call below goes through this one `syscall`,
 * which the shim traps. */
long raw6(long, long, long, long, long, long, long);
__asm__(".text\n.globl raw6\n.type raw6,@function\nraw6:\n"
        " movq %rdi,%rax\n movq %rsi,%rdi\n movq %rdx,%rsi\n movq %rcx,%rdx\n"
        " movq %r8,%r10\n movq %r9,%r8\n movq 8(%rsp),%r9\n syscall\n ret\n"
        ".size raw6,.-raw6\n");
/* A signal restorer of the program's own: an inline rt_sigreturn. */
void own_restorer(void);
__asm__(".text\n.type own_restorer,@function\nown_restorer:\n"
        " movq $15,%rax\n syscall\n.size own_restorer,.-own_restorer\n");
/* rt_sigreturn on the frame whose ucontext is at `uc`, from inside the
 * handler, as a runtime that leaves its handlers itself does: the kernel
 * reads the frame at the stack pointer (arch/x86/kernel/signal_64.c), and
 * the shim's own return path after the handler never runs. */
__attribute__((noreturn)) void sigreturn_from(void *uc);
__asm__(".text\n.type sigreturn_from,@function\nsigreturn_from:\n"
        " movq %rdi,%rsp\n movq $15,%rax\n syscall\n"
        ".size sigreturn_from,.-sigreturn_from\n");

static int raw_route;
/* One call on the route under test; -errno on failure. */
static long call(long nr, long a, long b, long c, long d, long e) {
  if (raw_route) return raw6(nr, a, b, c, d, e, 0);
  long r = syscall(nr, a, b, c, d, e);
  return r < 0 ? -errno : r;
}
static void out_rc(long r) {
  if (r < 0) printf("rc=-1 errno=%ld\n", -r);
  else printf("rc=%ld errno=0\n", r);
}

static int count_dir(const char *path) {
  DIR *d = opendir(path);
  int n = 0;
  struct dirent *e;
  if (d == NULL) return -1;
  while ((e = readdir(d)) != NULL)
    if (e->d_name[0] != '.') n++;
  closedir(d);
  return n;
}

static int fds[512];
static int nfds;
static struct rlimit saved;
static int fds_before;
/* No descriptor left: the limit lowered just above what is open, and every
 * free number taken. */
static void exhaust(void) {
  fds_before = count_dir("/proc/self/fd");
  getrlimit(RLIMIT_NOFILE, &saved);
  struct rlimit low = {(rlim_t)(fds_before + 16), saved.rlim_max};
  setrlimit(RLIMIT_NOFILE, &low);
  nfds = 0;
  for (;;) {
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (fd < 0) break;
    if (nfds < 512) fds[nfds++] = fd;
  }
}
static void restore(void) {
  for (int i = 0; i < nfds; ++i) close(fds[i]);
  nfds = 0;
  setrlimit(RLIMIT_NOFILE, &saved);
  /* The listing's own descriptor is counted on both sides. */
  printf("fd-leak=%d\n", count_dir("/proc/self/fd") - fds_before);
}
static int trap_blocked_for_real(void) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  unsigned long long blocked = 0;
  while (f && fgets(line, sizeof line, f))
    if (strncmp(line, "SigBlk:", 7) == 0) blocked = strtoull(line + 7, 0, 16);
  if (f) fclose(f);
  return (int)((blocked & TRAP_BIT) != 0);
}
/* The program's own view of the trap signal, read on the route under test. */
static int trap_blocked_virtually(void) {
  unsigned long old = 0;
  if (call(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)&old, 8, 0) != 0) return -1;
  return (int)((old & TRAP_BIT) != 0);
}
static void no_child(void) {
  int status;
  pid_t p = waitpid(-1, &status, WNOHANG);
  if (p < 0 && errno == ECHILD) printf("child=none\n");
  else printf("child=%d\n", (int)p);
}

static long clone3_fork(void *block, long size) {
  long pid = call(SYS_clone3, (long)block, size, 0, 0, 0);
  if (pid == 0) _exit(7);
  return pid;
}
static void clone3_child(long pid) {
  int status = 0;
  if (pid > 0) waitpid((pid_t)pid, &status, 0);
  printf("clone3-child=%d\n", pid > 0 && WIFEXITED(status) ?
                                WEXITSTATUS(status) : -1);
}

static volatile int frame_handler_ran;
/* Adds the trap signal to the mask its frame restores, then returns from
 * the signal itself: the trap bit reaches the inline rt_sigreturn. */
static void add_trap_to_frame(int sig, siginfo_t *si, void *ucv) {
  (void)sig; (void)si;
  sigaddset(&((ucontext_t *)ucv)->uc_sigmask, SIGTRAP);
  frame_handler_ran = 1;
  sigreturn_from(ucv);
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *mode = argv[1], *input = argv[2];
  raw_route = strncmp(mode, "t-", 2) == 0;
  if (raw_route) mode += 2;
  void (*copy_unchecked_after)(long) =
      (void (*)(long))dlsym(RTLD_DEFAULT, "repro_test_copy_unchecked_after");
  struct clone_args fork_args;
  memset(&fork_args, 0, sizeof fork_args);
  fork_args.exit_signal = SIGCHLD;
  if (strcmp(mode, "bad-act") == 0) {
    out_rc(call(SYS_rt_sigaction, SIGUSR1, 8, 0, 8, 0));
  } else if (strcmp(mode, "ro-oldact") == 0) {
    void *page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    out_rc(call(SYS_rt_sigaction, SIGUSR1, 0, (long)page, 8, 0));
  } else if (strcmp(mode, "bad-clone3") == 0) {
    out_rc(call(SYS_clone3, 8, 88, 0, 0, 0));
  } else if (strcmp(mode, "good") == 0) {
    struct kact old;
    int before = count_dir("/proc/self/fd");
    long r = 0;
    for (int i = 0; i < 50 && r == 0; ++i)
      r = call(SYS_rt_sigaction, SIGUSR1, 0, (long)&old, 8, 0);
    out_rc(r);
    printf("fd-leak=%d\n", count_dir("/proc/self/fd") - before);
    clone3_child(clone3_fork(&fork_args, sizeof fork_args));
  } else if (strcmp(mode, "emfile-act") == 0) {
    struct kact ign = {SIG_IGN, 0, 0, 0};
    exhaust();
    long r = call(SYS_rt_sigaction, SIGUSR1, (long)&ign, 0, 8, 0);
    restore();
    out_rc(r);
  } else if (strcmp(mode, "emfile-mask") == 0) {
    unsigned long set = TRAP_BIT;
    exhaust();
    long r = call(SYS_rt_sigprocmask, SIG_BLOCK, (long)&set, 0, 8, 0);
    restore();
    out_rc(r);
    printf("trap-blocked=%d\n", trap_blocked_for_real());
    printf("virtual-trap=%d\n", trap_blocked_virtually());
  } else if (strcmp(mode, "emfile-oset") == 0) {
    unsigned long old = 0;
    exhaust();
    long r = call(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)&old, 8, 0);
    restore();
    out_rc(r);
  } else if (strcmp(mode, "emfile-timedwait") == 0) {
    unsigned long set = TRAP_BIT | (1UL << (SIGUSR2 - 1));
    struct timespec zero = {0, 0};
    exhaust();
    long r = call(SYS_rt_sigtimedwait, (long)&set, 0, (long)&zero, 8, 0);
    restore();
    out_rc(r);
  } else if (strcmp(mode, "emfile-clone3") == 0) {
    exhaust();
    long r = clone3_fork(&fork_args, sizeof fork_args);
    restore();
    out_rc(r);
    if (r > 0) clone3_child(r); else no_child();
  } else if (strcmp(mode, "emfile-thread") == 0) {
    /* pthread_create's shape: a thread on a stack of its own. */
    size_t size = 1 << 16;
    void *stack = mmap(NULL, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    struct clone_args ca;
    memset(&ca, 0, sizeof ca);
    ca.flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
               CLONE_THREAD | CLONE_SYSVSEM;
    ca.stack = (unsigned long)stack;
    ca.stack_size = size;
    int tasks = count_dir("/proc/self/task");
    exhaust();
    long r = call(SYS_clone3, (long)&ca, sizeof ca, 0, 0, 0);
    if (r == 0) _exit(9); /* never reached: a thread here has no return */
    restore();
    out_rc(r);
    printf("tasks=%d\n", count_dir("/proc/self/task") - tasks);
  } else if (strcmp(mode, "emfile-vfork") == 0) {
    /* vfork's shape: the child runs on the caller's stack. */
    struct clone_args ca;
    memset(&ca, 0, sizeof ca);
    ca.flags = CLONE_VM | CLONE_VFORK;
    ca.exit_signal = SIGCHLD;
    exhaust();
    long r = call(SYS_clone3, (long)&ca, sizeof ca, 0, 0, 0);
    if (r == 0) _exit(7);
    restore();
    out_rc(r);
    no_child();
  } else if (strcmp(mode, "tail") == 0 || strcmp(mode, "byte") == 0) {
    /* A 256-byte block: its head (128 bytes) is copied, then no copy can
     * be made for the rest. For `byte` the tail runs into an unreadable
     * page, so its chunk fails and the bytes are read one by one. */
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *block = mode[0] == 't' ? two : two + page - 200;
    if (mode[0] == 'b') mprotect(two + page, page, PROT_NONE);
    memcpy(block, &fork_args, sizeof fork_args);
    if (copy_unchecked_after != NULL)
      copy_unchecked_after(mode[0] == 't' ? 1 : 2);
    long r = clone3_fork(block, 256);
    if (copy_unchecked_after != NULL) copy_unchecked_after(-1);
    out_rc(r);
    if (r > 0) clone3_child(r); else no_child();
  } else if (strcmp(mode, "frame") == 0) {
    /* Installed with the kernel's sigaction and the program's own
     * restorer, which libc's sigaction would replace with its own. */
    struct kact k = {(void *)add_trap_to_frame, SA_SIGINFO | KSA_RESTORER,
                     (void *)own_restorer, 0};
    if (raw6(SYS_rt_sigaction, SIGUSR1, (long)&k, 0, 8, 0, 0) != 0) return 4;
    exhaust();
    syscall(SYS_tgkill, getpid(), gettid(), SIGUSR1);
    restore();
    printf("handler=%d\n", frame_handler_ran);
    printf("trap-blocked=%d\n", trap_blocked_for_real());
    printf("virtual-trap=%d\n", trap_blocked_virtually());
  } else {
    return 3;
  }
  /* The patched site still works: the trap signal is still the shim's. */
  long fd = raw6(SYS_openat, -100, (long)input, O_RDONLY, 0, 0, 0);
  if (fd >= 0) close((int)fd);
  printf("raw-open=%ld\n", fd);
  return 0;
}
"""
    # Refuses process_vm_readv and process_vm_writev (EPERM), then execs.
    const copySeccompSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_process_vm_readv, 1, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_process_vm_writev, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {sizeof(f) / sizeof(f[0]), f};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 3;
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return 4;
  execv(argv[1], argv + 1);
  return 5;
}
"""
    const copyUnchecked = "a program pointer could not be copied"
    suite "a program pointer is copied through the kernel":
      let work = expandFilename(getTempDir()) /
        ("io-mon-copy-through-kernel-" & $getCurrentProcessId())
      removeDir(work)
      createDir(work)
      let shimLib = buildPrivateLinuxShim(repoRoot)
      # Stops copying after k copies (repro_test_copy_unchecked_after).
      let stopShim = buildPrivateLinuxShimWithFlags(repoRoot,
        ["-d:ioMonCopyUncheckedTest"])
      let snoopBin = work / "io-mon"
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--nimcache:" & (work / "nimcache"), "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      doAssert cli.code == 0, "io-mon CLI build failed"
      let probe = work / "copy-probe"
      let wrap = work / "copy-seccomp"
      writeFile(probe & ".c", copyProbeSource)
      writeFile(wrap & ".c", copySeccompSource)
      for (src, output, extra) in [(probe & ".c", probe, @["-ldl"]),
                                   (wrap & ".c", wrap, newSeq[string]())]:
        let built = run(getEnv("CC", "cc"), @[src, "-O1", "-o", output] & extra)
        checkpoint(built.output)
        doAssert built.code == 0, "fixture build failed: " & src
      let input = work / "copy-input.txt"
      writeFile(input, "read through the patched site\n")
      var serial = 0

      proc bareRun(mode: string): tuple[output: string; code: int] =
        result = run(wrap, @[probe, mode, input], unmonitoredEnv())
        checkpoint("bare " & mode & " (exit " & $result.code & "): " &
          result.output)

      proc monitoredRun(mode: string; shim = shimLib):
          tuple[output: string; code: int; dep: MonitorDepFile] =
        var env = unmonitoredEnv()
        env["REPRO_MONITOR_SHIM_LIB"] = shim
        inc serial
        let depfile = work / ("copy-" & $serial & ".iomon")
        let r = run(snoopBin, @["run", "--depfile", depfile, "--", wrap,
          probe, mode, input], env)
        checkpoint("monitored " & mode & " (exit " & $r.code & "): " &
          r.output)
        result.output = r.output
        result.code = r.code
        require fileExists(depfile)
        result.dep = readMonitorDepFile(depfile)
        for rec in result.dep.records:
          if rec.kind == mrEventLoss:
            checkpoint("  loss: " & rec.detail)

      proc value(output, key: string): string =
        for line in output.splitLines():
          if line.startsWith(key & "="):
            return line[key.len + 1 .. ^1]
        "(missing)"

      proc hasLoss(dep: MonitorDepFile; needle: string): bool =
        dep.records.anyIt(it.kind == mrEventLoss and needle in it.detail)

      proc rawOpenRecorded(dep: MonitorDepFile): bool =
        dep.records.anyIt(it.kind == mrFileOpen and it.path == input)

      proc checkLost(mon: tuple[output: string; code: int;
                                dep: MonitorDepFile]) =
        ## Survived, the patched site still traps, nothing leaked, and the
        ## copy that could not be made is a loss.
        check mon.code == 0
        check mon.output.value("raw-open") != "(missing)"
        check mon.dep.rawOpenRecorded
        check mon.output.value("fd-leak") == "0"
        check mon.dep.hasLoss(copyUnchecked)
        check mon.dep.completeness == mcIncomplete

      const routes = ["", "t-"]

      test "a bad act, a read-only oldact and a bad clone3 block fail with EFAULT":
        for route in routes:
          for mode in ["bad-act", "ro-oldact", "bad-clone3"]:
            let bare = bareRun(route & mode)
            check bare.code == 0
            check bare.output.value("rc") == "-1 errno=14"
            let mon = monitoredRun(route & mode)
            # No fault in the shim: the program runs on, and is told what
            # the kernel tells it unmonitored.
            check mon.code == 0
            check mon.output.value("rc") == "-1 errno=14"
            check mon.dep.rawOpenRecorded
            check not mon.dep.hasLoss(copyUnchecked)

      test "valid calls copied through the pipe work and leave no descriptor":
        for route in routes:
          let mon = monitoredRun(route & "good")
          check mon.code == 0
          check mon.output.value("rc") == "0 errno=0"
          check mon.output.value("fd-leak") == "0"
          check mon.output.value("clone3-child") == "7"
          check mon.dep.rawOpenRecorded
          check not mon.dep.hasLoss(copyUnchecked)

      test "with no descriptor left, rt_sigaction fails with EFAULT and the trap signal stays the shim's":
        for route in routes:
          check bareRun(route & "emfile-act").output.value("rc") == "0 errno=0"
          let mon = monitoredRun(route & "emfile-act")
          check mon.output.value("rc") == "-1 errno=14"
          checkLost(mon)

      test "with no descriptor left, a mask blocking the trap signal fails with EFAULT and changes nothing":
        for route in routes:
          let bare = bareRun(route & "emfile-mask")
          check bare.output.value("rc") == "0 errno=0"
          check bare.output.value("trap-blocked") == "1"
          let mon = monitoredRun(route & "emfile-mask")
          check mon.output.value("rc") == "-1 errno=14"
          check mon.output.value("trap-blocked") == "0"
          check mon.output.value("virtual-trap") == "0"
          checkLost(mon)

      test "with no descriptor left, a wait on the trap signal and a rewritten old set fail with EFAULT":
        for route in routes:
          check bareRun(route & "emfile-timedwait").output.value("rc") ==
            "-1 errno=11"
          let wait = monitoredRun(route & "emfile-timedwait")
          check wait.output.value("rc") == "-1 errno=14"
          checkLost(wait)
          check bareRun(route & "emfile-oset").output.value("rc") ==
            "0 errno=0"
          let oset = monitoredRun(route & "emfile-oset")
          check oset.output.value("rc") == "-1 errno=14"
          checkLost(oset)

      test "with no descriptor left, a clone3 fails with ENOMEM and makes no child":
        for route in routes:
          check bareRun(route & "emfile-clone3").output.value(
            "clone3-child") == "7"
          # Fork-like, thread-shaped and vfork-shaped: none may be issued
          # unread.
          for mode in ["emfile-clone3", "emfile-thread", "emfile-vfork"]:
            let mon = monitoredRun(route & mode)
            check mon.output.value("rc") == "-1 errno=12"
            if mode == "emfile-thread":
              check mon.output.value("tasks") == "0"
            else:
              check mon.output.value("child") == "none"
            checkLost(mon)

      test "a clone3 read in part before no copy could be made fails with ENOMEM":
        for route in routes:
          # Without the stop: the tail is zero and read, a child is made;
          # a tail that faults is the kernel's EFAULT.
          check bareRun(route & "tail").output.value("clone3-child") == "7"
          check monitoredRun(route & "tail").output.value(
            "clone3-child") == "7"
          check bareRun(route & "byte").output.value("rc") == "-1 errno=14"
          check monitoredRun(route & "byte").output.value("rc") ==
            "-1 errno=14"
          for mode in ["tail", "byte"]:
            let mon = monitoredRun(route & mode, stopShim)
            check mon.code == 0
            check mon.output.value("rc") == "-1 errno=12"
            check mon.output.value("child") == "none"
            check mon.dep.hasLoss(copyUnchecked)
            check mon.dep.completeness == mcIncomplete

      test "only a shim built for the test stops copying":
        # repro_test_copy_unchecked_after is a test-only export: the shim
        # the monitor ships must not have it (the -d:ioMonCopyUncheckedTest
        # build, which must, is the positive control).
        proc exportsStop(lib: string): bool =
          let syms = run("readelf", @["--dyn-syms", "-W", lib])
          require syms.code == 0
          syms.output.splitLines().anyIt(
            " repro_test_copy_unchecked_after" in it)
        check not exportsStop(shimLib)
        check exportsStop(stopShim)

      test "with no descriptor left, a trap bit a handler puts in its frame stays virtual":
        let bare = bareRun("t-frame")
        check bare.output.value("handler") == "1"
        check bare.output.value("trap-blocked") == "1"
        let mon = monitoredRun("t-frame")
        # The process survives the next patched site: the bit was moved
        # into the program's view, not installed for real.
        check mon.code == 0
        check mon.output.value("handler") == "1"
        check mon.output.value("trap-blocked") == "0"
        check mon.output.value("virtual-trap") == "1"
        check mon.output.value("fd-leak") == "0"
        check mon.dep.rawOpenRecorded

      removeDir(work)
