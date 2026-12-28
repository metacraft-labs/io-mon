/* clone3_raced_args_host.c -- a program that rewrites its own clone3
 * arguments after the call has begun and before the kernel reads them, for
 * tests/linux/test_io_mon_linux_clone3_raced_args.nim.
 *
 * x86-64 only. Usage:
 *
 *   host <mode> <route> <report>
 *
 * <mode> is the class of child the program asks for and the class another
 * party of the program then rewrites the request to:
 *
 *   vfork-to-fork   asks for CLONE_VM | CLONE_VFORK (a vfork child), then
 *                   rewrites `flags` to 0 (a fork-like child)
 *   fork-to-vfork   asks for 0, then rewrites `flags` to CLONE_VM |
 *                   CLONE_VFORK
 *
 * Both name no child stack and give exit_signal SIGCHLD in a 64-byte
 * struct clone_args (clone3(2), its first version). Two more modes,
 * `tail-nonzero-then-fault` and `tail-zero-then-fault`, make a call the
 * kernel refuses (see run_refused_case) and race nothing.
 *
 * <route> is how the call is made:
 *
 *   main     syscall(SYS_clone3, ...) from main, after the shim's syscall(2)
 *            patch is in place (its replacement and assembly front)
 *   preinit  the same from this program's .preinit_array: after a shim that
 *            is initialised first, before any constructor of a late one ran
 *            (its `syscall` interposer)
 *   inline   from a `syscall` instruction of this program's own
 *            (inline_clone3), which the shim patches to trap
 *
 * HOW THE REWRITE IS TIMED. A program can rewrite its clone_args from
 * another thread at any moment; to make the moment exact, this one uses a
 * seccomp user-notification filter (seccomp(2), SECCOMP_RET_USER_NOTIF,
 * and seccomp_unotify(2)). The filter stops every clone3 of the calling
 * thread at system-call entry, before the kernel has read its argument
 * block, and a supervisor process (sharing the block through a MAP_SHARED
 * page) rewrites `flags` and lets the call go on
 * (SECCOMP_USER_NOTIF_FLAG_CONTINUE). The kernel then reads the block.
 * Anything that read the block before the call, as a monitor's
 * classification of the call does, read the request as it was first made.
 *
 * What the kernel made is read back from memory: the child stores 1 in
 * `child_ran` and exits 7. A child that shares the caller's memory
 * (CLONE_VM) stores into the parent's `child_ran`; a fork-like child stores
 * into its own copy. So the parent reports `kernel=vfork` when it sees 1 and
 * `kernel=fork` when it sees 0. The child never calls a function or touches
 * the stack: a vfork child runs on the caller's stack while the parent is
 * suspended inside the call (see syscall_shared_stack_host.c).
 *
 * The report line:
 *
 *   mode=<m> route=<r> kernel=<vfork|fork> status=<child's exit status>
 *   rewrites=<calls the supervisor rewrote> parent=<pid> child=<pid>
 *
 * or, when the kernel made no child, `mode=<m> route=<r> result=<r>
 * errno=<e>`. Setup failures exit non-zero (see main). */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "clone3_raced_args_host.c is x86-64 only"
#endif

#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif

extern long syscall_twice(long, ...) __asm__("syscall")
    __attribute__((returns_twice));

volatile int child_ran = 0;

/* The page the program and its supervisor share. */
struct shared {
  unsigned long long args[8]; /* the program's struct clone_args */
  unsigned long long rewrite; /* the flags the supervisor writes */
  volatile int armed;         /* the next clone3 of `caller` is rewritten */
  volatile int caller;        /* the thread whose call is rewritten */
  volatile int rewrites;
  volatile int done;          /* the supervisor exits */
};
static struct shared *shared;

/* The child's whole path: no call, no stack. */
#define CHILD_EXIT()                                                         \
  __asm__ volatile("movl $1, child_ran(%%rip)\n\t"                           \
                    "movl $231, %%eax\n\t" /* exit_group */                 \
                    "movl $7, %%edi\n\t"                                     \
                    "syscall\n\t"                                            \
                    "ud2"                                                    \
                    :                                                        \
                    :                                                        \
                    : "rax", "rdi", "rcx", "r11", "memory")

/* inline_clone3(args, size): the program's own `syscall` for clone3. The
 * child stores its flag and exits in the same instructions. */
long inline_clone3(void *args, long size);
__asm__(".text\n"
        ".globl inline_clone3\n"
        ".type inline_clone3, @function\n"
        "inline_clone3:\n"
        "  movl $435, %eax\n"
        "  syscall\n"
        "  testq %rax, %rax\n"
        "  jnz 1f\n"
        "  movl $1, child_ran(%rip)\n"
        "  movl $231, %eax\n"
        "  movl $7, %edi\n"
        "  syscall\n"
        "  ud2\n"
        "1:\n"
        "  ret\n"
        ".size inline_clone3, .-inline_clone3\n");

/* Stops every clone3 at entry and hands it to the listener it returns, or
 * -1. Only the calling thread and what it creates are filtered. */
static int install_filter(void) {
  struct sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {(unsigned short)(sizeof code / sizeof code[0]),
                            code};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                      SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

/* The supervisor: rewrite the armed call's flags, then let every call go
 * on, until the program sets `done`. It exits through _exit rather than a
 * signal, so a monitor records an ordinary end of it. */
static void supervise(int listener) __attribute__((noreturn));
static void supervise(int listener) {
  struct seccomp_notif req;
  struct seccomp_notif_resp resp;
  for (;;) {
    struct pollfd ready = {listener, POLLIN, 0};
    int n = poll(&ready, 1, 20);
    if (n < 0 && errno != EINTR) _exit(22);
    if (n <= 0) {
      if (shared->done) _exit(0);
      continue;
    }
    memset(&req, 0, sizeof req);
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &req) != 0) {
      if (errno == EINTR) continue;
      _exit(20);
    }
    if (shared->armed && (int)req.pid == shared->caller) {
      shared->args[0] = shared->rewrite;
      shared->armed = 0;
      __atomic_add_fetch(&shared->rewrites, 1, __ATOMIC_SEQ_CST);
    }
    memset(&resp, 0, sizeof resp);
    resp.id = req.id;
    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp) != 0 &&
        errno != ENOENT)
      _exit(21);
  }
}

struct outcome {
  int done;
  int setup_failed;
  long result;
  int saved_errno;
  int status;
  int rewrites;
};
static struct outcome outcome;

/* The refused-block modes: a 256-byte block whose last 56 bytes lie on a
 * page that is not mapped, so the kernel must read up to that fault. With a
 * non-zero byte past the struct it knows and before the fault
 * (`tail-nonzero-then-fault`) it refuses with E2BIG; with zeros up to the
 * fault (`tail-zero-then-fault`), with EFAULT (copy_struct_from_user and
 * check_zeroed_user, include/linux/uaccess.h). No child is made, and no
 * filter is installed. */
static int run_refused_case(const char *mode, const char *route) {
  int nonzero;
  if (strcmp(mode, "tail-nonzero-then-fault") == 0)
    nonzero = 1;
  else if (strcmp(mode, "tail-zero-then-fault") == 0)
    nonzero = 0;
  else
    return 0;
  unsigned char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pages == MAP_FAILED || mprotect(pages + 4096, 4096, PROT_NONE) != 0) {
    outcome.setup_failed = 35;
    return 1;
  }
  unsigned long long *args = (unsigned long long *)(pages + 4096 - 200);
  memset(args, 0, 200);
  args[0] = CLONE_VM | CLONE_VFORK; /* flags */
  args[4] = SIGCHLD;                /* exit_signal */
  if (nonzero) ((unsigned char *)args)[150] = 1;
  long result;
  if (strcmp(route, "inline") == 0) {
    result = inline_clone3(args, 256);
    errno = result < 0 ? (int)-result : 0;
    if (result < 0) result = -1;
  } else {
    result = syscall_twice(SYS_clone3, (long)args, 256L);
    if (result == 0) CHILD_EXIT();
  }
  outcome.saved_errno = errno;
  outcome.result = result;
  if (result > 0) waitpid((pid_t)result, NULL, 0);
  outcome.done = 1;
  return 1;
}

static void run_case(const char *mode, const char *route) {
  unsigned long long asked, rewrite;
  if (run_refused_case(mode, route)) return;
  if (strcmp(mode, "vfork-to-fork") == 0) {
    asked = CLONE_VM | CLONE_VFORK;
    rewrite = 0;
  } else if (strcmp(mode, "fork-to-vfork") == 0) {
    asked = 0;
    rewrite = CLONE_VM | CLONE_VFORK;
  } else {
    outcome.setup_failed = 30;
    return;
  }
  shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
                -1, 0);
  if (shared == MAP_FAILED) {
    outcome.setup_failed = 31;
    return;
  }
  int listener = install_filter();
  if (listener < 0) {
    outcome.setup_failed = 32;
    return;
  }
  /* A fork-like supervisor through clone, which the filter lets through. */
  long supervisor = syscall(SYS_clone, (long)SIGCHLD, 0L, 0L, 0L, 0L);
  if (supervisor < 0) {
    outcome.setup_failed = 33;
    return;
  }
  if (supervisor == 0) supervise(listener);
  close(listener);

  memset(shared->args, 0, sizeof shared->args);
  shared->args[0] = asked;   /* flags */
  shared->args[4] = SIGCHLD; /* exit_signal */
  shared->rewrite = rewrite;
  shared->caller = (int)syscall(SYS_gettid);
  shared->armed = 1;
  long result;
  if (strcmp(route, "inline") == 0) {
    result = inline_clone3(shared->args, (long)sizeof shared->args);
    errno = result < 0 ? (int)-result : 0;
    if (result < 0) result = -1;
  } else {
    result =
        syscall_twice(SYS_clone3, (long)shared->args, (long)sizeof shared->args);
    if (result == 0) CHILD_EXIT();
  }
  outcome.saved_errno = errno;
  outcome.result = result;
  outcome.rewrites = shared->rewrites;
  if (result > 0) {
    int status = 0;
    if (waitpid((pid_t)result, &status, 0) != (pid_t)result) status = -1;
    outcome.status = WIFEXITED(status) ? WEXITSTATUS(status)
                                        : -WTERMSIG(status);
  }
  shared->done = 1;
  int supervisor_status = 0;
  if (waitpid((pid_t)supervisor, &supervisor_status, 0) != (pid_t)supervisor ||
      !WIFEXITED(supervisor_status) || WEXITSTATUS(supervisor_status) != 0) {
    outcome.setup_failed = 34;
    return;
  }
  outcome.done = 1;
}

static void preinit(int argc, char **argv, char **envp) {
  (void)envp;
  if (argc == 4 && strcmp(argv[2], "preinit") == 0) run_case(argv[1], argv[2]);
}
__attribute__((section(".preinit_array"), used)) static void (*preinit_entry)(
    int, char **, char **) = preinit;

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  const char *mode = argv[1], *route = argv[2];
  if (strcmp(route, "preinit") != 0) run_case(mode, route);
  if (outcome.setup_failed != 0) return outcome.setup_failed;
  if (!outcome.done) return 10;
  FILE *report = fopen(argv[3], "w");
  if (report == NULL) return 11;
  if (outcome.result > 0)
    fprintf(report,
            "mode=%s route=%s kernel=%s status=%d rewrites=%d parent=%ld "
            "child=%ld\n",
            mode, route, child_ran ? "vfork" : "fork", outcome.status,
            outcome.rewrites, (long)getpid(), outcome.result);
  else
    fprintf(report, "mode=%s route=%s result=%ld errno=%d\n", mode, route,
            outcome.result, outcome.saved_errno);
  return fclose(report) == 0 ? 0 : 12;
}
