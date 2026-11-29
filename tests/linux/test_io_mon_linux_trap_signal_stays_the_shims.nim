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
##   - mask-attr: a thread started with pthread_attr_setsigmask_np({SIGTRAP})
##     reaches the patched site and sees SIGTRAP in its mask;
##   - stray: three `int3`s that are not patched sites reach the host's own
##     handler: the first returns, the second leaves by siglongjmp, the third
##     returns, and the mask after the siglongjmp no longer blocks SIGTRAP
##     (the second would otherwise have left it blocked, and the third trap
##     would have killed the process);
##   - stray-async: a raise(SIGTRAP) while SIGTRAP is blocked is held, and
##     runs once when the host unblocks it;
##   - stray-dfl / stray-ign: a stray trap under a virtual SIG_DFL, or a
##     synchronous one under SIG_IGN, exits 133 (SIGTRAP);
##   - exec-blocked / exec-ign: an exec with SIGTRAP virtually blocked, or
##     virtually ignored, leaves the child seeing it blocked / ignored, and
##     the child's own patched site still works;
##   - stack: on a painted 64 KiB alternate stack, a SIGUSR1 handler makes a
##     raw rt_sigprocmask, a raw openat and an `int3` that the host's SIGTRAP
##     handler (also SA_ONSTACK) takes. The extra depth the shim adds must
##     stay within `TrapPathBudget`, the bound linux_trap_signal.c states.
##     Go runs foreign handlers on its 32 KiB signal stack.
##   - vfork / clone-vm: a child sharing the host's memory (made by a thread
##     that has not called into the shim's signal functions yet, for vfork)
##     installs a SIGTRAP handler, blocks SIGTRAP and opens through the
##     patched site; the host's own disposition and mask are unchanged;
##   - spawn-blocked / spawn-setmask: posix_spawn gives the child the
##     virtual block, and a mask the host sets in the attributes reaches
##     the child as given (blocked from an unblocked host, empty from a
##     blocked one);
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
##     patched site and reading the action back still shows SIGTRAP.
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
## program set turns spawn-setmask red; holding a process-directed delivery
## instead of forwarding it turns forward red; applying a trapped
## rt_sigprocmask to the handler's own mask (undone by its rt_sigreturn)
## turns rawmask red.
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
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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
#include <unistd.h>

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
static void on_usr1_stack(int sig) {
  (void)sig;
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

static void block_trap(int how) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTRAP);
  sigprocmask(how, &m, NULL);
}

static volatile int pending_got = 0;
static void on_trap_count(int sig) { (void)sig; pending_got++; }
static volatile int alarm_fired = 0;
static void on_alarm_raise(int sig) {
  (void)sig;
  alarm_fired = 1;
  raise(SIGTRAP);
}

int main(int argc, char **argv) {
  if (argc < 3 || chdir(argv[2]) != 0) return 2;
  const char *mode = argv[1];
  setvbuf(stdout, NULL, _IONBF, 0);
  if (strcmp(mode, "report") == 0) {
    struct sigaction o;
    sigaction(SIGTRAP, NULL, &o);
    printf("child-trap-blocked=%d child-trap-ign=%d child-open=%d\n",
           trap_blocked(), o.sa_handler == SIG_IGN,
           raw_open("in-exec-child.txt"));
    return 0;
  }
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
    int opened = raw_open("in-stray-async.txt");
    sigprocmask(SIG_UNBLOCK, &m, NULL);
    printf("before-unblock=%d after-unblock=%d async=%d open=%d\n", before,
           trap_calls, !trap_sync, opened);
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
    sa.sa_handler = on_usr1_stack;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK;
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
__attribute__((constructor)) static void install_before_the_shim(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_usr1_prehost;
  sigfillset(&sa.sa_mask);
  sigaction(SIGUSR1, &sa, 0);
}
"""

const prehostSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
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
int main(int argc, char **argv) {
  if (argc < 2 || chdir(argv[1]) != 0) return 2;
  raise(SIGUSR1);
  struct sigaction o;
  sigaction(SIGUSR1, 0, &o);
  printf("ran=%d samask-trap=%d\n", opened >= 0,
         sigismember(&o.sa_mask, SIGTRAP));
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
    let tree = work / "tree"
    createDir(tree)
    for name in ["replace-libc", "replace-raw", "mask-thread", "mask-raw",
                 "mask-syscall", "mask-handler", "mask-attr", "stray", "stray-async",
                 "stray-dfl", "stray-ign", "exec-parent", "exec-child",
                 "stack", "go", "shared-child", "shared-parent",
                 "spawn-parent", "forward", "async-dfl-blocked",
                 "sigsuspend-held", "rawmask", "efault", "prehost"]:
      writeFile(tree / ("in-" & name & ".txt"), name)
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    proc bare(mode: string): tuple[output: string; code: int] =
      result = run(host, @[mode, tree], bareEnv)
      checkpoint("unmonitored " & mode & ": exit " & $result.code & ": " &
                 result.output)

    proc monitored(mode: string; depfile: var string):
        tuple[output: string; code: int] =
      depfile = work / (mode & ".iomon")
      result = run(snoopBin, @["run", "--depfile", depfile, "--", host, mode,
                               tree], monitoredEnv)
      checkpoint("monitored " & mode & ": exit " & $result.code & ": " &
                 result.output)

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

    proc sameAsBare(mode: string; depfile: var string):
        tuple[output: string; code: int] =
      let control = bare(mode)
      result = monitored(mode, depfile)
      check result.code == control.code
      check result.output == control.output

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
      check r.output.strip == "before-unblock=0 after-unblock=1 async=1 open=1"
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

    test "a handler installed before the shim's constructor loses SIGTRAP from its sa_mask":
      # A library the host links against installs, from its constructor
      # (which the loader runs before the preloaded shim's), a SIGUSR1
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
      let r = run(snoopBin, @["run", "--depfile", depfile, "--", prehost,
                              tree], monitoredEnv)
      checkpoint("monitored prehost: exit " & $r.code & ": " & r.output)
      check control.code == 0
      check r.code == control.code
      check r.output == control.output
      check r.output.strip == "ran=1 samask-trap=1"
      check openedThroughSite(depfile, "prehost")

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
