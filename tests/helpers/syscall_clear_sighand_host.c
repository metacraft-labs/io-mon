/* syscall_clear_sighand_host.c -- a program that makes a child with
 * CLONE_CLEAR_SIGHAND through libc's syscall(2), for
 * tests/linux/test_io_mon_linux_syscall_clone3_clear_sighand.nim.
 *
 * x86-64 only. Usage:
 *
 *   host <mode> <report>
 *   host exit7                          (the image the `spawn` child execs)
 *
 * Every mode calls syscall(SYS_clone3, &args, 88) with CLONE_CLEAR_SIGHAND
 * and exit_signal SIGCHLD, after installing a SIGUSR1 and a SIGTRAP handler
 * (SA_RESTART, SIGINT in their masks), an SA_SIGINFO SIGALRM handler,
 * ignoring SIGPIPE and blocking SIGUSR2. The modes differ in the rest of the
 * flags and in the child stack:
 *
 *   fork        no CLONE_VM, no child stack (fork's shape): the child
 *               returns from syscall(2) on its private copy of the stack
 *   fork-stack  no CLONE_VM, a child stack
 *   vfork       CLONE_VM | CLONE_VFORK, no child stack: the child returns
 *               from syscall(2) on the caller's stack while the parent is
 *               suspended inside it
 *   spawn       CLONE_VM | CLONE_VFORK and a child stack: glibc's
 *               posix_spawn shape; the child ends in an exec of this
 *               program (`host exit7`), which exits 7
 *   vm          CLONE_VM and a child stack, no CLONE_VFORK: a CLONE_VM
 *               process that runs beside its creator; it reports through
 *               the memory it shares and is then killed by the parent
 *   refused     the `spawn` call with exit_signal 200, which the kernel
 *               refuses with EINVAL (clone(2)): no child, and the program
 *               gets -1 and EINVAL
 *   many        MANY_THREADS threads each make the `spawn` call at once, and
 *               each child holds its vfork for a while before it execs, so
 *               every call is in flight at the same time
 *
 * A child given a stack starts there at the instruction after the
 * `syscall` in syscall(2), whose `ret` pops the first word of the new stack:
 * this program puts child_entry there.
 *
 * What each child checks (clone(2), CLONE_CLEAR_SIGHAND): SIGUSR1, SIGTRAP
 * and SIGALRM are at SIG_DFL with no flags and an empty mask, SIGPIPE is
 * still ignored, and its signal mask is the parent's (SIGUSR2 blocked,
 * SIGUSR1 and SIGTRAP not). Then it makes a system call from a `syscall`
 * instruction of this program's own (inline_getpid), which io-mon patches
 * to trap: a child left without the shim's trap handler is killed there.
 * The `vfork` child must not call a function or touch the stack below its
 * stack pointer, where the suspended parent's return address lies (as with
 * glibc's syscall(2) unmonitored), so its checks are one asm statement of
 * raw system calls from this program's own `syscall` instructions, whose
 * answers the parent reads after it resumes.
 *
 * The parent checks that its own handlers are unchanged and that the call
 * returned the child's pid, and reports one line:
 *
 *   mode=<m> status=<exit status, or 9 for the killed vm child>
 *   child-bad=<mismatch bits> parent-bad=<mismatch bits>
 *   patched=<syscall(2) began with the shim's absolute jump>
 *   site-patched=<inline_getpid's `syscall` was turned into a trap>
 *
 * `many` reports how many of its children exited 7 instead of a status.
 * A failed call (`refused`, or any mode on a kernel without clone3 or
 * CLONE_CLEAR_SIGHAND, before Linux 5.5) reports
 * `mode=<m> result=-1 errno=<n> parent-bad=<bits> patched=<0|1>`. */
#define _GNU_SOURCE
#include <errno.h>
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

#if !defined(__x86_64__)
#error "syscall_clear_sighand_host.c is x86-64 only"
#endif

#ifndef CLONE_CLEAR_SIGHAND
#define CLONE_CLEAR_SIGHAND 0x100000000ULL
#endif

/* libc's syscall(2), declared as returning twice: the compiler then keeps
 * nothing it needs after the call in a register the child could change. */
extern long syscall_twice(long, ...) __asm__("syscall")
    __attribute__((returns_twice));

/* inline_getpid(): a `syscall` instruction of this program's own. */
long inline_getpid(void);
__asm__(
  ".text\n"
  ".globl inline_getpid\n"
  ".type inline_getpid, @function\n"
  "inline_getpid:\n"
  "  movl $39, %eax\n"
  ".globl inline_getpid_site\n"
  "inline_getpid_site:\n"
  "  syscall\n"
  "  ret\n"
  ".size inline_getpid, .-inline_getpid\n");
extern const unsigned char inline_getpid_site[];

static void on_usr1(int sig) { (void)sig; }
static void on_trap(int sig) { (void)sig; }
static void on_alrm(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)info; (void)uc;
}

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
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR2);
  return sigprocmask(SIG_BLOCK, &set, NULL);
}

/* Whether `sig`'s action has the handler, flags (SA_RESTORER aside) and
 * SIGINT mask bit given. */
static int action_is(int sig, void *handler, int flags, int masks_sigint) {
  struct sigaction sa;
  if (sigaction(sig, NULL, &sa) != 0) return 0;
  return (void *)sa.sa_handler == handler &&
          (sa.sa_flags & ~0x04000000) == flags &&
          sigismember(&sa.sa_mask, SIGINT) == masks_sigint;
}

/* A child's checks, in C (every mode but `vfork`): one bit per mismatch. */
static int check_child(void) {
  int bad = 0;
  if (!action_is(SIGUSR1, (void *)SIG_DFL, 0, 0)) bad |= 1 << 0;
  if (!action_is(SIGTRAP, (void *)SIG_DFL, 0, 0)) bad |= 1 << 1;
  if (!action_is(SIGALRM, (void *)SIG_DFL, 0, 0)) bad |= 1 << 2;
  if (!action_is(SIGPIPE, (void *)SIG_IGN, 0, 0)) bad |= 1 << 3;
  sigset_t now;
  if (sigprocmask(SIG_BLOCK, NULL, &now) != 0 ||
      !sigismember(&now, SIGUSR2) || sigismember(&now, SIGUSR1) ||
      sigismember(&now, SIGTRAP))
    bad |= 1 << 4;
  if (inline_getpid() != (long)syscall(SYS_getpid)) bad |= 1 << 5;
  return bad;
}

/* The parent keeps its own handlers: the child's reset is the child's. */
static int check_parent(void) {
  int bad = 0;
  if (!action_is(SIGUSR1, (void *)on_usr1, SA_RESTART, 1)) bad |= 1 << 0;
  if (!action_is(SIGTRAP, (void *)on_trap, SA_RESTART, 1)) bad |= 1 << 1;
  if (!action_is(SIGALRM, (void *)on_alrm, SA_SIGINFO | SA_RESTART, 1))
    bad |= 1 << 2;
  /* signal(3) adds SA_RESTART: only the handler is compared. */
  struct sigaction pipe;
  if (sigaction(SIGPIPE, NULL, &pipe) != 0 ||
      (void *)pipe.sa_handler != (void *)SIG_IGN)
    bad |= 1 << 3;
  return bad;
}

static int g_mode_spawn, g_mode_vm;
static volatile int g_child_report; /* a CLONE_VM child's verdict + 1 */

/* Where a child given a stack starts (the first word of that stack, which
 * syscall(2)'s `ret` pops): align the stack and run child_main. */
void child_main(void) __attribute__((noreturn, used));
void child_entry(void);
__asm__(
  ".text\n"
  ".globl child_entry\n"
  ".type child_entry, @function\n"
  "child_entry:\n"
  "  andq $-16, %rsp\n"
  "  call child_main\n"
  "  hlt\n"
  ".size child_entry, .-child_entry\n");

void child_main(void) {
  int bad = check_child();
  if (g_mode_vm) {
    /* Runs beside its creator, in its memory: report, then wait to be
     * killed (an exit from here would run on the creator's libc state). */
    __atomic_store_n(&g_child_report, bad + 1, __ATOMIC_SEQ_CST);
    for (;;) pause();
  }
  if (g_mode_spawn) {
    __atomic_store_n(&g_child_report, bad + 1, __ATOMIC_SEQ_CST);
    if (!bad) execl("/proc/self/exe", "clear-sighand-host", "exit7",
                    (char *)NULL);
    _exit(101);
  }
  _exit(bad ? 100 : 7);
}

/* The `vfork` child's answers: four kernel sigactions (handler, flags,
 * restorer, mask), its signal mask and the pid inline_getpid's site gave. */
struct ksa { uint64_t handler, flags, restorer, mask; };
static volatile struct ksa g_q[4]; /* SIGUSR1, SIGTRAP, SIGALRM, SIGPIPE */
static volatile uint64_t g_qmask;
static volatile long g_qpid;

/* The `vfork` child's whole path: raw rt_sigaction queries, an
 * rt_sigprocmask query and a getpid, each from a `syscall` of this program's
 * own, then exit_group(7). No call, no stack. */
#define VFORK_CHILD()                                                        \
  __asm__ volatile(                                                          \
      "movl $13, %%eax\n\tmovl $10, %%edi\n\txorl %%esi, %%esi\n\t"          \
      "leaq g_q+0(%%rip), %%rdx\n\tmovl $8, %%r10d\n\tsyscall\n\t"            \
      "movl $13, %%eax\n\tmovl $5, %%edi\n\txorl %%esi, %%esi\n\t"           \
      "leaq g_q+32(%%rip), %%rdx\n\tmovl $8, %%r10d\n\tsyscall\n\t"           \
      "movl $13, %%eax\n\tmovl $14, %%edi\n\txorl %%esi, %%esi\n\t"          \
      "leaq g_q+64(%%rip), %%rdx\n\tmovl $8, %%r10d\n\tsyscall\n\t"           \
      "movl $13, %%eax\n\tmovl $13, %%edi\n\txorl %%esi, %%esi\n\t"          \
      "leaq g_q+96(%%rip), %%rdx\n\tmovl $8, %%r10d\n\tsyscall\n\t"           \
      "movl $14, %%eax\n\txorl %%edi, %%edi\n\txorl %%esi, %%esi\n\t"        \
      "leaq g_qmask(%%rip), %%rdx\n\tmovl $8, %%r10d\n\tsyscall\n\t"          \
      "movl $39, %%eax\n\tsyscall\n\t"                                       \
      "movq %%rax, g_qpid(%%rip)\n\t"                                        \
      "movl $231, %%eax\n\tmovl $7, %%edi\n\tsyscall\n\t"                    \
      "ud2"                                                                  \
      :                                                                      \
      :                                                                      \
      : "rax", "rdi", "rsi", "rdx", "r10", "rcx", "r11", "memory")

static int check_vfork_answers(long child) {
  int bad = 0;
  if (g_q[0].handler != 0 || g_q[0].flags != 0 || g_q[0].mask != 0)
    bad |= 1 << 0;
  if (g_q[1].handler != 0 || g_q[1].flags != 0 || g_q[1].mask != 0)
    bad |= 1 << 1;
  if (g_q[2].handler != 0 || g_q[2].flags != 0 || g_q[2].mask != 0)
    bad |= 1 << 2;
  if (g_q[3].handler != (uint64_t)(uintptr_t)SIG_IGN) bad |= 1 << 3;
  if ((g_qmask & (1ull << (SIGUSR2 - 1))) == 0 ||
      (g_qmask & (1ull << (SIGUSR1 - 1))) != 0 ||
      (g_qmask & (1ull << (SIGTRAP - 1))) != 0)
    bad |= 1 << 4;
  if (g_qpid != child) bad |= 1 << 5;
  return bad;
}

static char g_stack[256 * 1024] __attribute__((aligned(16)));

/* `many`: each thread's posix_spawn-shaped call. */
#define MANY_THREADS 80
static char g_many_stacks[MANY_THREADS][64 * 1024]
    __attribute__((aligned(16)));
static volatile int g_many_ok;

void many_child_main(void) __attribute__((noreturn, used));
void many_child_entry(void);
__asm__(
  ".text\n"
  ".globl many_child_entry\n"
  ".type many_child_entry, @function\n"
  "many_child_entry:\n"
  "  andq $-16, %rsp\n"
  "  call many_child_main\n"
  "  hlt\n"
  ".size many_child_entry, .-many_child_entry\n");

void many_child_main(void) {
  int bad = check_child();
  struct timespec ts = {0, 300000000};
  nanosleep(&ts, NULL);
  if (!bad) execl("/proc/self/exe", "clear-sighand-host", "exit7",
                  (char *)NULL);
  _exit(100);
}

static void *many_thread(void *arg) {
  long i = (long)arg;
  struct {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack,
        stack_size, tls, set_tid, set_tid_size, cgroup;
  } args;
  memset(&args, 0, sizeof(args));
  args.flags = CLONE_CLEAR_SIGHAND | CLONE_VM | CLONE_VFORK;
  args.exit_signal = SIGCHLD;
  char *top = g_many_stacks[i] + sizeof(g_many_stacks[i]) - 64;
  *(void (**)(void))top = many_child_entry;
  args.stack = (uint64_t)(uintptr_t)g_many_stacks[i];
  args.stack_size = (uint64_t)(top - g_many_stacks[i]);
  long pid = syscall_twice(SYS_clone3, &args, sizeof(args));
  int status = 0;
  if (pid > 0 && waitpid((pid_t)pid, &status, 0) == pid &&
      WIFEXITED(status) && WEXITSTATUS(status) == 7)
    __atomic_add_fetch(&g_many_ok, 1, __ATOMIC_SEQ_CST);
  else
    fprintf(stderr, "thread %ld: pid %ld status 0x%x\n", i, pid, status);
  return NULL;
}

static int entry_is_patched(void) {
  const unsigned char *p = (const unsigned char *)(uintptr_t)&syscall;
  return p[0] == 0xff && p[1] == 0x25;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "exit7") == 0) return 7;
  if (argc != 3) return 2;
  const char *mode = argv[1];
  FILE *report = fopen(argv[2], "w");
  if (report == NULL) return 2;
  int fork_like = strcmp(mode, "fork") == 0 || strcmp(mode, "fork-stack") == 0;
  int vfork = strcmp(mode, "vfork") == 0;
  int refused = strcmp(mode, "refused") == 0;
  g_mode_spawn = strcmp(mode, "spawn") == 0 || refused;
  g_mode_vm = strcmp(mode, "vm") == 0;
  int many = strcmp(mode, "many") == 0;
  if (!fork_like && !vfork && !g_mode_spawn && !g_mode_vm && !many) return 2;
  int with_stack = strcmp(mode, "fork-stack") == 0 || g_mode_spawn || g_mode_vm;
  if (install_handlers() != 0) return 3;
  /* The site is patched at load, before main: run it once anyway, so a
   * lazily patched one would be too. */
  (void)inline_getpid();
  if (many) {
    int patched = entry_is_patched();
    int site_patched = inline_getpid_site[0] == 0xcc;
    pthread_t t[MANY_THREADS];
    for (long i = 0; i < MANY_THREADS; i++)
      if (pthread_create(&t[i], NULL, many_thread, (void *)i) != 0) return 3;
    for (long i = 0; i < MANY_THREADS; i++) pthread_join(t[i], NULL);
    fprintf(report,
            "mode=%s exited-7=%d parent-bad=0x%x patched=%d "
            "site-patched=%d\n",
            mode, g_many_ok, check_parent(), patched, site_patched);
    fclose(report);
    return 0;
  }

  struct {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack,
        stack_size, tls, set_tid, set_tid_size, cgroup;
  } args;
  memset(&args, 0, sizeof(args));
  args.flags = CLONE_CLEAR_SIGHAND |
                (vfork || g_mode_spawn ? CLONE_VM | CLONE_VFORK : 0) |
                (g_mode_vm ? CLONE_VM : 0);
  args.exit_signal = refused ? 200 : SIGCHLD;
  if (with_stack) {
    /* The child's stack pointer is stack + stack_size, where syscall(2)'s
     * `ret` finds child_entry. */
    char *top = g_stack + sizeof(g_stack) - 64;
    *(void (**)(void))top = child_entry;
    args.stack = (uint64_t)(uintptr_t)g_stack;
    args.stack_size = (uint64_t)(top - g_stack);
  }
  int patched = entry_is_patched();
  int site_patched = inline_getpid_site[0] == 0xcc;
  long pid = syscall_twice(SYS_clone3, &args, sizeof(args));
  if (pid == 0) {
    if (vfork) VFORK_CHILD();
    _exit(check_child() ? 100 : 7); /* fork */
  }
  if (pid < 0) {
    /* `refused` also checks that the parent kept its handlers. */
    fprintf(report, "mode=%s result=-1 errno=%d parent-bad=0x%x patched=%d\n",
            mode, errno, check_parent(), patched);
    fclose(report);
    return 0;
  }
  int child_bad = 0;
  int status = 0;
  if (g_mode_vm) {
    for (int i = 0; i < 5000 && __atomic_load_n(&g_child_report,
                                                  __ATOMIC_SEQ_CST) == 0; i++) {
      struct timespec ts = {0, 2000000};
      nanosleep(&ts, NULL);
    }
    int seen = __atomic_load_n(&g_child_report, __ATOMIC_SEQ_CST);
    child_bad = seen == 0 ? 1 << 8 : seen - 1;
    kill((pid_t)pid, SIGKILL);
  }
  if (waitpid((pid_t)pid, &status, 0) != pid) child_bad |= 1 << 9;
  int code = WIFEXITED(status) ? WEXITSTATUS(status)
              : WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
  if (g_mode_vm) code = code == 128 + SIGKILL ? 9 : code;
  if (vfork) child_bad |= check_vfork_answers(pid);
  if (g_mode_spawn) {
    int seen = __atomic_load_n(&g_child_report, __ATOMIC_SEQ_CST);
    child_bad |= seen == 0 ? 1 << 8 : seen - 1;
  }
  fprintf(report,
          "mode=%s status=%d child-bad=0x%x parent-bad=0x%x patched=%d "
          "site-patched=%d\n",
          mode, code, child_bad, check_parent(), patched, site_patched);
  fclose(report);
  return 0;
}
