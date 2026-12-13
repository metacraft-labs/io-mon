## A program's own inline `clone` with a child stack runs as it does
## unmonitored.
##
## WHY. The x86_64 inline backend patches a program's own `syscall`
## instruction to trap and used to replay the call inside the SIGTRAP handler.
## For `clone` / `clone3` naming a child stack, the kernel starts the child at
## the instruction after the system call, which was then inside the handler,
## on the stack the program passed. The handler's frames are not on that
## stack, so the child crashed (SIGSEGV) as soon as the handler returned.
##
## WHAT THIS TEST GRADES. A host issues `clone` or `clone3` through ONE inline
## `syscall` instruction, with a child stack, with `SIGCHLD`, with
## `SIGCHLD | CLONE_VM` (a CLONE_VM process) and with the flags of a thread. Before the call it loads sentinels into the
## callee-saved registers and `xmm7` and blocks SIGUSR2. The child records
## what it finds and checks it is what an unmonitored `syscall` gives it: the
## sentinels, `rax` 0, `rsp` at the stack it named, `xmm7` intact, SIGUSR2
## still blocked and SIGTRAP not blocked. The parent
## checks the same of its own registers and that the pid it got is the
## child's. A fork-like child exits 7; a CLONE_VM process or a thread
## reports 7 through the memory it shares (the process is then killed and
## reaped, the thread ends with the process). Every combination runs
## unmonitored first (the control: the fixture itself is right) and then
## under `io-mon run`, which must give the same outcome.
##
## What the capture records for each: a fork-like child is recorded by its
## parent (an `mrProcessSpawn` naming its pid, `route=inline`) and records
## its own process-start, with no loss; a CLONE_VM process is the one loss
## its creator reports for it; a thread is a loss naming CLONE_THREAD (it
## runs on thread-local state the shim did not set up for it); a refused call
## made no child and records nothing. Through io-mon df61531 every one of
## them was the event-loss `inline raw syscall unsupported nr=<n>`.
##
## The second case grades the bookkeeping the `syscall(2)` route already does
## for a CLONE_VM process: the creator writes the child's tree-ledger entry
## and reports the CLONE_VM-process loss. A CLONE_VM child that outlives the
## root, and whose environment no longer carries the shim's needles, must be
## found through that entry (`linux recorded descendants still live`, naming
## its pid), with exactly one CLONE_VM-process loss.
##
## CLONE_CLEAR_SIGHAND (clone3 only) resets every handler of the child that
## is not SIG_IGN before the child runs, the shim's SIGTRAP handler
## included, so such a child used to be killed by SIGTRAP at the stub's
## `int3`. The `clear-fork`, `clear-vm` and `clear-vfork` cases
## make the same calls with the flag (`clear-vfork` is glibc's posix_spawn
## shape, CLONE_CLEAR_SIGHAND | CLONE_VM | CLONE_VFORK with a child stack;
## its child ends in an exec). The parent has installed a SIGUSR1 and a
## SIGTRAP handler (with SA_RESTART and SIGINT in their masks), an
## SA_SIGINFO SIGALRM handler, and ignores SIGPIPE; the child must see
## SIGUSR1, SIGTRAP and SIGALRM at SIG_DFL with no flags and an empty mask
## and SIGPIPE still ignored (clone(2)), and must then
## get the right answer from a second patched `syscall` site of the
## program's own, which a child left without the shim's handler cannot
## survive. The parent must keep its own handlers. Each is recorded as the
## same call without the flag is. The shim hands the kernel a copy of the
## argument block, so both sides must also see the program's own `rdi` and
## `rsi` after the call (every case checks them): `clone3-big` passes a
## 256-byte block, larger than the copy, and `clone3-nostack clear-fork`
## is `fork`'s shape, no child stack and no CLONE_VM, whose child would
## otherwise lose the shim's handler as well. The `vfork` case is
## `clear-vfork` without the flag.
##
## That second site's call is a call like any other, so the capture of a
## vfork child that makes it stays complete. Through io-mon 04e4a72 both
## vfork cases left two `inline raw syscall events unclassified at image
## end` losses, the parent's armed file and the child's: the child armed and
## counted in its parent's armed-loss state, so neither could retract. A
## CLONE_VM process (`clear-vm`), killed after the same call, leaves its
## own unclassified loss beside the CLONE_VM-process loss, and no other.
##
## A clone without a child stack (`fork`'s shape) is the control that the
## unchanged path still works. A clone the kernel refuses (a thread's flags
## without CLONE_SIGHAND, EINVAL) grades the stub path's failure return: the
## program gets -EINVAL with its registers intact, as unmonitored.
##
## x86_64 only: the trap substrate this test exercises is the x86_64 one.
##
## Mocks: none. Real program, real shim, real kernel.

import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  RecordedLive = "linux recorded descendants still live after root exit"
  VmProcessLoss = "linux CLONE_VM process (not a thread or vfork child)"
  UnclassifiedAtEnd = "inline raw syscall events unclassified at image end"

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
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* What each side of the clone saw right after the `syscall` instruction:
 * rbx rbp r12 r13 r14 r15 rax rcx rsp xmm7(low 64 bits) rdi rsi. */
enum { R_RBX, R_RBP, R_R12, R_R13, R_R14, R_R15, R_RAX, R_RCX, R_RSP, R_XMM7,
       R_RDI, R_RSI, R_COUNT };
static volatile uint64_t g_child[R_COUNT];
static volatile uint64_t g_parent[R_COUNT];
static volatile int g_child_report;   /* a CLONE_VM child's verdict */

static const uint64_t sentinel[6] = {
  0x1111111111111111ull, 0x2222222222222222ull, 0x3333333333333333ull,
  0x4444444444444444ull, 0x5555555555555555ull, 0x6666666666666666ull};
static const uint64_t xmm_sentinel = 0x7777777777777777ull;

void clone_child_main(void) __attribute__((noreturn, used));

/* inline_clone(nr, a0, a1): the program's only `syscall` instruction. It
 * loads the sentinels, issues the call and, on each side, stores what it
 * sees. The parent returns rax; the child, now on its new stack, calls
 * clone_child_main and never returns. */
long inline_clone(long nr, long a0, long a1);
__asm__(
  ".text\n"
  ".globl inline_clone\n"
  ".type inline_clone, @function\n"
  "inline_clone:\n"
  "  pushq %rbx\n  pushq %rbp\n  pushq %r12\n  pushq %r13\n"
  "  pushq %r14\n  pushq %r15\n"
  "  movq %rdi, %rax\n"
  "  movq %rsi, %rdi\n"
  "  movq %rdx, %rsi\n"
  "  xorl %edx, %edx\n  xorl %r10d, %r10d\n  xorl %r8d, %r8d\n"
  "  xorl %r9d, %r9d\n"
  "  movabsq $0x7777777777777777, %rcx\n"
  "  movq %rcx, %xmm7\n"
  "  movabsq $0x1111111111111111, %rbx\n"
  "  movabsq $0x2222222222222222, %rbp\n"
  "  movabsq $0x3333333333333333, %r12\n"
  "  movabsq $0x4444444444444444, %r13\n"
  "  movabsq $0x5555555555555555, %r14\n"
  "  movabsq $0x6666666666666666, %r15\n"
  "  syscall\n"
  ".globl inline_clone_after\n"
  "inline_clone_after:\n"
  "  testq %rax, %rax\n"
  "  jz 1f\n"
  "  movq %rbx, g_parent+0(%rip)\n  movq %rbp, g_parent+8(%rip)\n"
  "  movq %r12, g_parent+16(%rip)\n  movq %r13, g_parent+24(%rip)\n"
  "  movq %r14, g_parent+32(%rip)\n  movq %r15, g_parent+40(%rip)\n"
  "  movq %rax, g_parent+48(%rip)\n  movq %rcx, g_parent+56(%rip)\n"
  "  movq %rsp, g_parent+64(%rip)\n  movq %xmm7, g_parent+72(%rip)\n"
  "  movq %rdi, g_parent+80(%rip)\n  movq %rsi, g_parent+88(%rip)\n"
  "  popq %r15\n  popq %r14\n  popq %r13\n  popq %r12\n"
  "  popq %rbp\n  popq %rbx\n"
  "  ret\n"
  "1:\n"
  "  movq %rbx, g_child+0(%rip)\n  movq %rbp, g_child+8(%rip)\n"
  "  movq %r12, g_child+16(%rip)\n  movq %r13, g_child+24(%rip)\n"
  "  movq %r14, g_child+32(%rip)\n  movq %r15, g_child+40(%rip)\n"
  "  movq %rax, g_child+48(%rip)\n  movq %rcx, g_child+56(%rip)\n"
  "  movq %rsp, g_child+64(%rip)\n  movq %xmm7, g_child+72(%rip)\n"
  "  movq %rdi, g_child+80(%rip)\n  movq %rsi, g_child+88(%rip)\n"
  "  andq $-16, %rsp\n"
  "  call clone_child_main\n"
  "  hlt\n"
  ".size inline_clone, .-inline_clone\n");

/* inline_getpid(): a second `syscall` instruction of the program's own, so
 * a child can show that the sites patched after its clone still work. */
long inline_getpid(void);
__asm__(
  ".text\n"
  ".globl inline_getpid\n"
  ".type inline_getpid, @function\n"
  "inline_getpid:\n"
  "  movl $39, %eax\n"
  "  syscall\n"
  "  ret\n"
  ".size inline_getpid, .-inline_getpid\n");

static uint64_t g_expected_child_rsp;
/* The argument registers the program passed: `syscall` preserves them, so
 * each side must see them unchanged (the shim may hand the kernel other
 * values, and must put these back). */
static uint64_t g_expected_rdi, g_expected_rsi;
static int g_vm;
static int g_clear;   /* CLONE_CLEAR_SIGHAND */
static int g_vfork;   /* CLONE_VFORK: the parent waits, the child exits */

#ifndef CLONE_CLEAR_SIGHAND
#define CLONE_CLEAR_SIGHAND 0x100000000ULL
#endif

static void on_usr1(int sig) { (void)sig; }
static void on_trap(int sig) { (void)sig; }
static void on_alrm(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)info; (void)uc;
}

/* The parent's actions before a clear-* call: SIGUSR1 and SIGTRAP with a
 * handler, flags and a mask, SIGALRM with an SA_SIGINFO handler (the
 * shim's sigaction path for those differs), SIGPIPE ignored. */
static int install_handlers(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sigemptyset(&sa.sa_mask);
  sigaddset(&sa.sa_mask, SIGINT);
  sa.sa_flags = SA_RESTART;
  sa.sa_handler = on_usr1;
  if (sigaction(SIGUSR1, &sa, NULL) != 0) return -1;
  sa.sa_handler = on_trap;
  if (sigaction(SIGTRAP, &sa, NULL) != 0) return -1;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sa.sa_sigaction = on_alrm;
  if (sigaction(SIGALRM, &sa, NULL) != 0) return -1;
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return -1;
  return 0;
}

/* Whether `sig`'s action has the flags (SA_RESTORER aside) and the SIGINT
 * mask bit given. */
static int action_shape_is(int sig, int flags, int masks_sigint) {
  struct sigaction sa;
  if (sigaction(sig, NULL, &sa) != 0) return 0;
  return (sa.sa_flags & ~0x04000000) == flags &&
         sigismember(&sa.sa_mask, SIGINT) == masks_sigint;
}

/* The handler of `sig` in this task's view (sigaction(2)'s read-back). */
static void *handler_of(int sig) {
  struct sigaction sa;
  if (sigaction(sig, NULL, &sa) != 0) return (void *)-1;
  return (void *)sa.sa_handler;
}

/* What CLONE_CLEAR_SIGHAND gives the child (clone(2)): every handler is
 * reset to the default, an ignored signal stays ignored. Then a patched
 * `syscall` site of the program's own must still work in the child. Bits
 * 13.. of the mismatch mask. */
static int check_clear_sighand_child(void) {
  int bad = 0;
  if (handler_of(SIGUSR1) != (void *)SIG_DFL ||
      !action_shape_is(SIGUSR1, 0, 0)) bad |= 1 << 13;
  if (handler_of(SIGTRAP) != (void *)SIG_DFL ||
      !action_shape_is(SIGTRAP, 0, 0)) bad |= 1 << 14;
  if (handler_of(SIGPIPE) != (void *)SIG_IGN) bad |= 1 << 15;
  if (handler_of(SIGALRM) != (void *)SIG_DFL ||
      !action_shape_is(SIGALRM, 0, 0)) bad |= 1 << 19;
  long me = inline_getpid();
  if (me != (long)syscall(SYS_getpid)) bad |= 1 << 16;
  return bad;
}

/* The parent keeps its own handlers: the child's reset is the child's. */
static int check_clear_sighand_parent(void) {
  int bad = 0;
  if (handler_of(SIGUSR1) != (void *)on_usr1 ||
      !action_shape_is(SIGUSR1, SA_RESTART, 1)) bad |= 1 << 13;
  if (handler_of(SIGTRAP) != (void *)on_trap ||
      !action_shape_is(SIGTRAP, SA_RESTART, 1)) bad |= 1 << 14;
  if (handler_of(SIGPIPE) != (void *)SIG_IGN) bad |= 1 << 15;
  if (handler_of(SIGALRM) != (void *)on_alrm ||
      !action_shape_is(SIGALRM, SA_SIGINFO | SA_RESTART, 1)) bad |= 1 << 19;
  return bad;
}

/* 0 when `seen` is what an unmonitored `syscall` gives; otherwise a bit per
 * register (or the signal mask) that differs. */
static int check_side(volatile uint64_t *seen, int child) {
  int bad = 0;
  for (int i = 0; i < 6; i++)
    if (seen[i] != sentinel[i]) bad |= 1 << i;
  if (child && seen[R_RAX] != 0) bad |= 1 << R_RAX;
  if (child && g_expected_child_rsp != 0 &&
      seen[R_RSP] != g_expected_child_rsp)
    bad |= 1 << R_RSP;
  if (seen[R_XMM7] != xmm_sentinel) bad |= 1 << R_XMM7;
  if (seen[R_RDI] != g_expected_rdi) bad |= 1 << 17;
  if (seen[R_RSI] != g_expected_rsi) bad |= 1 << 18;
  sigset_t now;
  if (sigprocmask(SIG_BLOCK, NULL, &now) != 0) bad |= 1 << 12;
  else {
    if (!sigismember(&now, SIGUSR2)) bad |= 1 << 10;
    if (sigismember(&now, SIGTRAP)) bad |= 1 << 11;
  }
  return bad;
}

void clone_child_main(void) {
  int bad = check_side(g_child, 1);
  if (g_clear) bad |= check_clear_sighand_child();
  else if (g_vfork && inline_getpid() != (long)syscall(SYS_getpid))
    bad |= 1 << 16;
  if (bad) fprintf(stderr, "child: register/mask mismatch 0x%x\n", bad);
  if (g_vm && !g_vfork) {
    /* Shares the parent's memory: report through it, then wait to be
     * reaped (an exit from here would run on the parent's libc state). */
    __atomic_store_n(&g_child_report, bad ? 100 : 7, __ATOMIC_SEQ_CST);
    for (;;) pause();
  }
  if (g_vfork && !bad) {
    /* posix_spawn's child: it ends in an exec, which ends the vfork. */
    execl("/proc/self/exe", "inline-clone", "exit7", (char *)NULL);
    _exit(101);
  }
  _exit(bad ? 100 : 7);
}

static char g_stack[256 * 1024] __attribute__((aligned(16)));

/* clear-vfork-many: MANY_THREADS threads each issue glibc's posix_spawn
 * clone3 at once, through one patched site, and each child holds its vfork
 * for a while before it execs, so every call is in flight at the same
 * time. */
#define MANY_THREADS 80
long inline_clone3_spawn(void *args, long size);
__asm__(
  ".text\n"
  ".globl inline_clone3_spawn\n"
  ".type inline_clone3_spawn, @function\n"
  "inline_clone3_spawn:\n"
  "  movl $435, %eax\n"
  "  syscall\n"
  "  testq %rax, %rax\n"
  "  jz 1f\n"
  "  ret\n"
  "1:\n"
  "  andq $-16, %rsp\n"
  "  call many_child_main\n"
  "  hlt\n"
  ".size inline_clone3_spawn, .-inline_clone3_spawn\n");

void many_child_main(void) __attribute__((noreturn, used));
void many_child_main(void) {
  int bad = handler_of(SIGUSR1) != (void *)SIG_DFL ||
            handler_of(SIGTRAP) != (void *)SIG_DFL ||
            handler_of(SIGALRM) != (void *)SIG_DFL ||
            handler_of(SIGPIPE) != (void *)SIG_IGN;
  struct timespec ts = {0, 300000000};
  nanosleep(&ts, NULL);
  if (!bad) execl("/proc/self/exe", "inline-clone", "exit7", (char *)NULL);
  _exit(100);
}

static char g_many_stacks[MANY_THREADS][64 * 1024]
    __attribute__((aligned(16)));
static volatile int g_many_ok;

static void *many_thread(void *arg) {
  long i = (long)arg;
  struct {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack,
        stack_size, tls;
  } args;
  memset(&args, 0, sizeof(args));
  args.flags = CLONE_CLEAR_SIGHAND | CLONE_VM | CLONE_VFORK;
  args.exit_signal = SIGCHLD;
  args.stack = (uint64_t)(uintptr_t)g_many_stacks[i];
  args.stack_size = sizeof(g_many_stacks[i]) - 64;
  long pid = inline_clone3_spawn(&args, (long)sizeof(args));
  int status = 0;
  if (pid > 0 && waitpid((pid_t)pid, &status, 0) == pid &&
      WIFEXITED(status) && WEXITSTATUS(status) == 7)
    __atomic_add_fetch(&g_many_ok, 1, __ATOMIC_SEQ_CST);
  else
    fprintf(stderr, "thread %ld: pid %ld status 0x%x\n", i, pid, status);
  return NULL;
}

/* Overwrite this process's REPRO_MONITOR_* strings in place, so the guard's
 * environment sweep cannot see a CLONE_VM child (which shares them): only
 * the tree-ledger entry its creator wrote can find it. */
static void clobber_needles(void) {
  for (char **e = environ; e && *e; e++)
    if (!strncmp(*e, "REPRO_MONITOR_", 14)) memset(*e, 'x', strlen(*e));
}

int main(int argc, char **argv) {
  /* argv: <clone|clone3|clone3-big|clone3-nostack|clone-nostack>
   *       <fork|vm|thread|refused|clear-fork|clear-vm|clear-vfork>
   *       [linger <pidfile>] */
  if (argc == 2 && strcmp(argv[1], "exit7") == 0) return 7;
  if (argc == 3 && strcmp(argv[2], "clear-vfork-many") == 0) {
    if (install_handlers() != 0) return 3;
    pthread_t t[MANY_THREADS];
    for (long i = 0; i < MANY_THREADS; i++)
      if (pthread_create(&t[i], NULL, many_thread, (void *)i) != 0) return 3;
    for (long i = 0; i < MANY_THREADS; i++) pthread_join(t[i], NULL);
    printf("children exited 7: %d\n", g_many_ok);
    return g_many_ok == MANY_THREADS && check_clear_sighand_parent() == 0
               ? 0 : 13;
  }
  if (argc < 3) return 2;
  const char *call = argv[1];
  const char *kind = argv[2];
  /* clear-<kind>: the same call with CLONE_CLEAR_SIGHAND (clone3 only).
   * clear-vfork is glibc's posix_spawn shape: CLONE_CLEAR_SIGHAND |
   * CLONE_VM | CLONE_VFORK with a child stack. */
  if (strncmp(kind, "clear-", 6) == 0) {
    if (strncmp(call, "clone3", 6) != 0) return 2;
    g_clear = 1;
    kind += 6;
    if (strcmp(kind, "vfork") == 0) { g_vfork = 1; kind = "vm"; }
    if (install_handlers() != 0) return 3;
  }
  /* vfork: clear-vfork's call without CLONE_CLEAR_SIGHAND; its child uses
   * the second patched site too. */
  if (strcmp(kind, "vfork") == 0) {
    if (strcmp(call, "clone3") != 0) return 2;
    g_vfork = 1;
    kind = "vm";
  }
  int thread = strcmp(kind, "thread") == 0;
  /* A thread's flags without CLONE_SIGHAND: the kernel refuses them
   * (EINVAL), so the call fails with a child stack named. */
  int refused = strcmp(kind, "refused") == 0;
  g_vm = thread || strcmp(kind, "vm") == 0;
  int linger = argc == 5 && strcmp(argv[3], "linger") == 0;
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR2);
  if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) return 3;
  unsigned long long flags =
      refused ? CLONE_VM | CLONE_THREAD
      : thread ? CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_FS |
                     CLONE_FILES
               : SIGCHLD | (g_vm ? CLONE_VM : 0) |
                     (g_vfork ? CLONE_VFORK : 0) |
                     (g_clear ? CLONE_CLEAR_SIGHAND : 0);
  if (linger) clobber_needles();
  char *top = g_stack + sizeof(g_stack) - 64;
  long pid;
  if (strcmp(call, "clone") == 0) {
    g_expected_child_rsp = (uint64_t)(uintptr_t)top;
    g_expected_rdi = flags;
    g_expected_rsi = (uint64_t)(uintptr_t)top;
    pid = inline_clone(SYS_clone, (long)flags, (long)top);
  } else if (strcmp(call, "clone3") == 0 ||
             strcmp(call, "clone3-big") == 0 ||
             (strcmp(call, "clone3-nostack") == 0 && !g_vm)) {
    /* clone3-big passes a 256-byte block, zero past struct clone_args (the
     * kernel accepts it); clone3-nostack names no child stack (fork's
     * shape). */
    static union {
      struct {
        uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack,
            stack_size, tls;
      } a;
      unsigned char bytes[256];
    } args;
    memset(&args, 0, sizeof(args));
    args.a.flags = flags & ~0xffull;
    args.a.exit_signal = flags & 0xff;
    if (strcmp(call, "clone3-nostack") != 0) {
      args.a.stack = (uint64_t)(uintptr_t)g_stack;
      args.a.stack_size = (uint64_t)(top - g_stack);
      g_expected_child_rsp = (uint64_t)(uintptr_t)top;
    }
    long size = strcmp(call, "clone3-big") == 0 ? (long)sizeof(args.bytes)
                                                : (long)sizeof(args.a);
    g_expected_rdi = (uint64_t)(uintptr_t)&args;
    g_expected_rsi = (uint64_t)size;
    pid = inline_clone(SYS_clone3, (long)&args, size);
  } else if (strcmp(call, "clone-nostack") == 0 && !g_vm) {
    g_expected_rdi = flags;
    g_expected_rsi = 0;
    pid = inline_clone(SYS_clone, (long)flags, 0);
  } else {
    return 2;
  }
  if (refused) {
    /* The error reaches the program as it does unmonitored, with the
     * program's registers intact. */
    int bad = check_side(g_parent, 0);
    if ((long)g_parent[R_RAX] != pid) bad |= 1 << R_RAX;
    printf("clone refused %ld, mismatch 0x%x\n", pid, bad);
    return pid == -22 && bad == 0 ? 0 : 12;
  }
  if (pid < 0) { fprintf(stderr, "clone failed: %ld\n", pid); return 4; }
  int bad = check_side(g_parent, 0);
  if ((long)g_parent[R_RAX] != pid) bad |= 1 << R_RAX;
  if (g_clear) bad |= check_clear_sighand_parent();
  if (bad) { fprintf(stderr, "parent: register/mask mismatch 0x%x\n", bad);
             return 5; }
  printf("child pid %ld\n", pid);
  if (linger) {
    FILE *f = fopen(argv[4], "w");
    if (f == NULL) return 6;
    fprintf(f, "%ld\n", pid);
    fclose(f);
    return 0;
  }
  int status = 0;
  if (thread) {
    /* A thread of this process: it reports, then sleeps until main's
     * return ends the process. */
    for (int i = 0; i < 5000 && __atomic_load_n(&g_child_report,
                                                 __ATOMIC_SEQ_CST) == 0; i++) {
      struct timespec ts = {0, 2000000};
      nanosleep(&ts, NULL);
    }
    int report = __atomic_load_n(&g_child_report, __ATOMIC_SEQ_CST);
    printf("child reported %d\n", report);
    return report == 7 ? 0 : 8;
  }
  if (g_vm && !g_vfork) {
    for (int i = 0; i < 5000 && __atomic_load_n(&g_child_report,
                                                 __ATOMIC_SEQ_CST) == 0; i++) {
      struct timespec ts = {0, 2000000};
      nanosleep(&ts, NULL);
      if (waitpid((pid_t)pid, &status, WNOHANG) == pid) {
        fprintf(stderr, "child died: status 0x%x\n", status);
        return 7;
      }
    }
    int report = __atomic_load_n(&g_child_report, __ATOMIC_SEQ_CST);
    kill((pid_t)pid, SIGKILL);
    waitpid((pid_t)pid, &status, 0);
    printf("child reported %d\n", report);
    return report == 7 ? 0 : 8;
  }
  if (waitpid((pid_t)pid, &status, 0) != pid) return 9;
  if (WIFSIGNALED(status)) {
    fprintf(stderr, "child killed by signal %d\n", WTERMSIG(status));
    return 10;
  }
  printf("child exited %d\n", WEXITSTATUS(status));
  return WIFEXITED(status) && WEXITSTATUS(status) == 7 ? 0 : 11;
}
"""

proc losses(dep: MonitorDepFile): seq[string] =
  for r in dep.records:
    if r.kind == mrEventLoss: result.add r.detail

proc alive(pid: Pid): bool =
  ## Alive and not a zombie.
  if posix.kill(pid, 0) != 0: return false
  try:
    let stat = readFile("/proc/" & $pid & "/stat")
    let close = stat.rfind(')')
    close < 0 or close + 2 >= stat.len or stat[close + 2] != 'Z'
  except IOError:
    false

suite "io-mon Linux shim: an inline clone with a child stack":
  when not defined(amd64):
    test "t_inline_clone_child_stack":
      skip()   # the trap substrate under test is the x86_64 one
  else:
    let work = expandFilename(getTempDir()) /
      ("io-mon-inline-clone-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    let shimLib = buildPrivateLinuxShim(repoRoot)
    let snoopBin = work / "io-mon"
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--out:" & snoopBin, snoopSrc])
    doAssert cli.code == 0, cli.output
    let host = work / "inline-clone"
    writeFile(host & ".c", hostSource)
    let hostCc = run(getEnv("CC", "cc"), @[host & ".c", "-O1", "-pthread", "-o", host])
    doAssert hostCc.code == 0, hostCc.output
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env.del("LD_PRELOAD")
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    putEnv("REPRO_MONITOR_SHIM_LIB", shimLib)
    putEnv("IO_MON_LINUX_DESCENDANT_GRACE_MS", "300")
    putEnv("IO_MON_LINUX_DESCENDANT_POLL_MS", "10")
    var serial = 0

    test "t_inline_clone_child_runs_as_unmonitored":
      for (call, kind) in [("clone", "fork"), ("clone", "vm"),
                           ("clone", "thread"), ("clone3", "fork"),
                           ("clone3", "vm"), ("clone3", "thread"),
                           ("clone", "refused"), ("clone3", "refused"),
                           ("clone-nostack", "fork"),
                           ("clone3", "clear-fork"), ("clone3", "clear-vm"),
                           ("clone3", "clear-vfork"), ("clone3", "vfork"),
                           ("clone3-big", "clear-fork"),
                           ("clone3-big", "clear-vfork"),
                           ("clone3-nostack", "clear-fork")]:
        checkpoint(call & " " & kind)
        let plain = run(host, @[call, kind])
        checkpoint("unmonitored: " & plain.output)
        check plain.code == 0
        inc serial
        let depfile = work / ("run-" & $serial & ".iomon")
        let cap = run(snoopBin, @["run", "--depfile", depfile, "--", host,
          call, kind], env)
        checkpoint("monitored: " & cap.output)
        check cap.code == 0
        if kind == "refused":
          check "clone refused -22, mismatch 0x0" in cap.output
        else:
          check "child reported 7" in cap.output or
            "child exited 7" in cap.output
        let dep = readMonitorDepFile(depfile)
        checkpoint($dep.losses)
        # Not the monitor's own synthetic record of the root (pid 0).
        let spawns = dep.records.filterIt(it.kind == mrProcessSpawn and
          it.osPid != 0)
        checkpoint($spawns.mapIt(it.detail))
        # The site really was trapped: an unpatched `syscall` would leave
        # no trace of the clone at all. What the trace is depends on the
        # child (see the header). A refused call made no child and leaves
        # none; it uses the same site, which the other cases show patched.
        case kind
        of "fork", "clear-fork", "clear-vfork", "vfork":
          # A fork-like child: the parent records it, naming its pid, and
          # the child records its own process-start. No loss.
          var child = 0'u64
          for line in cap.output.splitLines():
            if line.startsWith("child pid "):
              child = uint64(parseBiggestUInt(line["child pid ".len .. ^1]))
          check child != 0
          check spawns.len == 1
          let vfork = if kind in ["clear-vfork", "vfork"]: "1" else: ""
          check spawns.allIt(it.childOsPid == child and
            "route=inline" in it.detail and
            detailToken(it.detail, "vfork") == vfork)
          check dep.records.anyIt(it.kind == mrProcessStart and
            it.osPid == child)
          # A vfork child also uses a patched site of its own before it
          # execs (with or without CLONE_CLEAR_SIGHAND: the `vfork` case is
          # the same call without it). Its trapped call is a call like any
          # other: nothing is lost, neither its own events nor its
          # parent's armed loss.
          check dep.losses.len == 0
          check dep.completeness == mcComplete
        of "vm":
          # A CLONE_VM process is its own loss, reported by its creator;
          # the call itself adds nothing.
          check dep.losses.filterIt(it.startsWith(VmProcessLoss)).len == 1
          check dep.losses.len == 1
          check spawns.len == 0
        of "clear-vm":
          # The same, and this child also uses a patched site of its own
          # before it is killed, so no drain ever classifies that call: its
          # own armed loss stays, one more loss beside the CLONE_VM
          # process's. It arms in a copy of the state of its own, so its
          # creator's armed loss is retracted as usual and adds nothing.
          check dep.losses.filterIt(it.startsWith(VmProcessLoss)).len == 1
          check dep.losses.filterIt(it.startsWith(UnclassifiedAtEnd)).len == 1
          check dep.losses.len == 2
          check spawns.len == 0
        of "thread":
          # A thread created outside pthread_create runs on thread-local
          # state the shim did not set up for it: a loss that names it.
          check dep.losses.anyIt(it.startsWith("inline raw syscall") and
            "CLONE_THREAD" in it)
          check spawns.len == 0
        else:
          check dep.losses.len == 0
          check dep.completeness == mcComplete
          check spawns.len == 0

    test "t_inline_clone3_clear_sighand_many_in_flight":
      # More posix_spawn-shaped calls in flight at once than one chunk of
      # the shim's argument-block copies holds (a vfork parent keeps its
      # copy until its child has exec'd): every child must still survive,
      # and every one is recorded.
      let plain = run(host, @["clone3", "clear-vfork-many"])
      checkpoint("unmonitored: " & plain.output)
      check plain.code == 0
      inc serial
      let depfile = work / ("run-" & $serial & ".iomon")
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--", host,
        "clone3", "clear-vfork-many"], env)
      checkpoint("monitored: " & cap.output)
      check cap.code == 0
      check "children exited 7: 80" in cap.output
      let dep = readMonitorDepFile(depfile)
      checkpoint($dep.losses)
      check dep.records.filterIt(it.kind == mrProcessSpawn and
        it.osPid != 0 and "route=inline" in it.detail and
        detailToken(it.detail, "vfork") == "1").len == 80
      check dep.losses.len == 0

    test "t_inline_clone_vm_child_gets_its_creator_ledger_entry":
      for call in ["clone", "clone3"]:
        checkpoint(call)
        inc serial
        let pidFile = work / ("linger-" & $serial & ".pid")
        let req = FsSnoopRequest(
          command: @[host, call, "vm", "linger", pidFile],
          depFilePath: work / ("linger-" & $serial & ".iomon"))
        var child = Pid(0)
        try:
          let res = runMonitored(req)
          check res.exitCode == 0
          if fileExists(pidFile):
            child = Pid(parseInt(readFile(pidFile).strip()))
          check child != Pid(0)
          check alive(child)
          checkpoint($res.depFile.losses)
          check res.completeness == mcIncomplete
          let recorded = res.depFile.losses.filterIt(
            it.startsWith(RecordedLive))
          check recorded.len == 1
          if recorded.len == 1:
            check ("pids=" & $child) in recorded[0]
          check res.depFile.losses.filterIt(
            it.startsWith(VmProcessLoss)).len == 1
          # The needles really were gone: the environment sweep did not
          # find the child, the ledger did.
          check not res.depFile.losses.anyIt(
            it.startsWith("linux injected descendants still live"))
        finally:
          if child != Pid(0):
            discard posix.kill(child, SIGKILL)

    removeDir(work)
