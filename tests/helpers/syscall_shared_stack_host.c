/* syscall_shared_stack_host.c -- a program that makes a child sharing its
 * stack through libc's syscall(2), for
 * tests/linux/test_io_mon_linux_syscall_vfork_on_callers_stack.nim.
 *
 * x86-64 only. Usage:
 *
 *   host <mode> <where> <dir> <report>
 *   host child <dir>                      (the image the `exec` mode starts)
 *
 * <where> is `main` (the call is made from main, after every constructor
 * ran, so the shim's syscall(2) patch is installed) or `preinit` (the call is
 * made from this program's .preinit_array, which the dynamic loader runs
 * before any shared object's constructor but that of a shim initialised
 * first: a shim that is not has patched nothing yet, and the call reaches its
 * `syscall` interposer as compiled).
 *
 * Modes:
 *   vfork   syscall(SYS_vfork)
 *   clone   syscall(SYS_clone, CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0)
 *   clone3  syscall(SYS_clone3, {CLONE_VM | CLONE_VFORK, SIGCHLD, stack 0},
 *           88); a kernel that refuses it reports its errno, so the bare and
 *           the monitored run compare equal either way
 *   badargs syscall(SYS_clone3, <an unmapped address>, 88): the shim reads
 *           clone_args to classify the call before the kernel does, and an
 *           unreadable one must fail in the kernel with EFAULT, as it does
 *           bare, not fault in the shim
 *   fail    syscall(SYS_clone, CLONE_VM | CLONE_VFORK | CLONE_THREAD |
 *           SIGCHLD, 0, ...), which the kernel refuses with EINVAL
 *           (CLONE_THREAD without CLONE_SIGHAND, clone(2))
 *   settls  syscall(SYS_clone, CLONE_VM | CLONE_VFORK | CLONE_SETTLS |
 *           SIGCHLD, 0, 0, 0, <the caller's own thread pointer>): a vfork
 *           child that names a TLS block, as a sandbox helper on a minimal
 *           TLS block does. Given the caller's own block it runs exactly as
 *           the `clone` child does; only the flag differs
 *   fork    syscall(SYS_clone, SIGCHLD, 0, ...): a fork-like child with its
 *           own copy of the stack, which takes the ordinary route
 *   exec    vfork through syscall(2); the child execs this program as
 *           `host child <dir>` through a raw execve, and the parent reads
 *           before.txt before the call and after.txt after it
 *
 * The child of a shared-stack call must not call a function or touch the
 * stack: it runs on the caller's stack while the parent is suspended inside
 * syscall(2), whose return address lies just below the caller's stack
 * pointer, and a `call` would overwrite it. That holds unmonitored too
 * (glibc's syscall(2) is a leaf that returns through that slot). So the
 * child stores a flag in static memory and leaves through a raw exit_group
 * (or a raw execve, then a raw exit_group), written as one asm statement
 * that uses no stack.
 *
 * The report line names the mode, whether the parent saw a child pid it
 * could wait for (`waited=1`: the result was that child's pid), the child's
 * flag and exit status, and whether errno was left as it was before the call
 * (`errno-kept=1`, glibc's syscall(2) never touches errno on success); a
 * failed call reports its result and errno. `patched=` says whether the
 * `syscall` entry the call reached began with the shim's absolute jump
 * (ff 25), which tells the patched route from the interposer's; it is not
 * part of the comparison with the bare run. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "syscall_shared_stack_host.c is x86-64 only"
#endif

extern char **environ;

/* libc's syscall(2), declared as returning twice: the compiler then keeps
 * nothing it needs after the call in a register the child could change. */
extern long syscall_twice(long, ...) __asm__("syscall")
    __attribute__((returns_twice));

static volatile int child_ran = 0;
static char *exec_argv[4];
static const char *exec_path;

/* The child's whole path: no call, no stack. */
#define CHILD_EXIT(code)                                                     \
  __asm__ volatile("movl $1, %0\n\t"                                         \
                    "movl $231, %%eax\n\t" /* exit_group */                 \
                    "movl %1, %%edi\n\t"                                     \
                    "syscall\n\t"                                            \
                    "ud2"                                                    \
                    : "=m"(child_ran)                                        \
                    : "i"(code)                                              \
                    : "rax", "rdi", "rcx", "r11", "memory")

#define CHILD_EXEC()                                                         \
  __asm__ volatile("movl $1, %0\n\t"                                         \
                    "movl $59, %%eax\n\t" /* execve */                      \
                    "syscall\n\t"                                            \
                    "movl $231, %%eax\n\t"                                   \
                    "movl $127, %%edi\n\t"                                   \
                    "syscall\n\t"                                            \
                    "ud2"                                                    \
                    : "=m"(child_ran)                                        \
                    : "D"(exec_path), "S"(exec_argv), "d"(environ)           \
                    : "rax", "rcx", "r11", "memory")

struct outcome {
  int done;
  long result;
  int saved_errno;
  int errno_kept;
  int waited;
  int status;
  int patched;
};
static struct outcome outcome;

static int read_named(const char *dir, const char *name) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", dir, name);
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  char buf[64];
  ssize_t n = read(fd, buf, sizeof buf);
  close(fd);
  return n > 0;
}

static int entry_is_patched(void) {
  const unsigned char *p = (const unsigned char *)(uintptr_t)&syscall;
  return p[0] == 0xff && p[1] == 0x25;
}

static void run_case(const char *mode, const char *self, const char *dir) {
  static unsigned long long clone3_args[11];
  long result;
  outcome.patched = entry_is_patched();
  errno = 1234;
  if (strcmp(mode, "vfork") == 0 || strcmp(mode, "exec") == 0) {
    if (strcmp(mode, "exec") == 0) {
      exec_path = self;
      exec_argv[0] = (char *)self;
      exec_argv[1] = "child";
      exec_argv[2] = (char *)dir;
      exec_argv[3] = NULL;
      errno = 1234;
    }
    result = syscall_twice(SYS_vfork);
    if (result == 0) {
      if (exec_path != NULL) CHILD_EXEC();
      CHILD_EXIT(7);
    }
  } else if (strcmp(mode, "clone") == 0) {
    result = syscall_twice(SYS_clone, (long)(CLONE_VM | CLONE_VFORK | SIGCHLD),
                            0L, 0L, 0L, 0L);
    if (result == 0) CHILD_EXIT(7);
  } else if (strcmp(mode, "clone3") == 0) {
    clone3_args[0] = CLONE_VM | CLONE_VFORK; /* flags */
    clone3_args[4] = SIGCHLD;                /* exit_signal */
    clone3_args[5] = 0;                      /* stack */
    clone3_args[6] = 0;                      /* stack_size */
    result = syscall_twice(SYS_clone3, (long)clone3_args,
                            (long)sizeof clone3_args);
    if (result == 0) CHILD_EXIT(7);
  } else if (strcmp(mode, "settls") == 0) {
    unsigned long tp;
    __asm__("movq %%fs:0, %0" : "=r"(tp)); /* the TCB's self-pointer */
    result = syscall_twice(SYS_clone,
                            (long)(CLONE_VM | CLONE_VFORK | CLONE_SETTLS |
                                  SIGCHLD),
                            0L, 0L, 0L, (long)tp);
    if (result == 0) CHILD_EXIT(7);
  } else if (strcmp(mode, "badargs") == 0) {
    /* The first page is never mapped (vm.mmap_min_addr). */
    result = syscall_twice(SYS_clone3, 8L, (long)sizeof clone3_args);
    if (result == 0) CHILD_EXIT(7);
  } else if (strcmp(mode, "fail") == 0) {
    result = syscall_twice(SYS_clone,
                            (long)(CLONE_VM | CLONE_VFORK | CLONE_THREAD |
                                  SIGCHLD),
                            0L, 0L, 0L, 0L);
    if (result == 0) CHILD_EXIT(7);
  } else if (strcmp(mode, "fork") == 0) {
    result = syscall_twice(SYS_clone, (long)SIGCHLD, 0L, 0L, 0L, 0L);
    if (result == 0) _exit(9); /* a private copy: C is fine here */
  } else {
    return;
  }
  outcome.saved_errno = errno;
  outcome.result = result;
  outcome.errno_kept = errno == 1234;
  if (result > 0) {
    int status = 0;
    outcome.waited = waitpid((pid_t)result, &status, 0) == (pid_t)result;
    outcome.status = WIFEXITED(status) ? WEXITSTATUS(status)
                                        : -WTERMSIG(status);
  }
  outcome.done = 1;
}

static void preinit(int argc, char **argv, char **envp) {
  (void)envp;
  if (argc == 5 && strcmp(argv[2], "preinit") == 0)
    run_case(argv[1], argv[0], argv[3]);
}
__attribute__((section(".preinit_array"), used)) static void (*preinit_entry)(
    int, char **, char **) = preinit;

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "child") == 0)
    return read_named(argv[2], "child.txt") ? 0 : 3;
  if (argc != 5) return 2;
  const char *mode = argv[1], *where = argv[2], *dir = argv[3];
  FILE *report = fopen(argv[4], "w");
  if (report == NULL) return 11;
  if (strcmp(mode, "exec") == 0 && !read_named(dir, "before.txt")) return 4;
  if (strcmp(where, "main") == 0) run_case(mode, argv[0], dir);
  if (!outcome.done) return 10;
  if (strcmp(mode, "exec") == 0 && !read_named(dir, "after.txt")) return 5;
  if (outcome.result > 0)
    fprintf(report,
            "mode=%s waited=%d child-ran=%d status=%d errno-kept=%d "
            "patched=%d parent=%ld child=%ld\n",
            mode, outcome.waited, child_ran, outcome.status,
            outcome.errno_kept, outcome.patched, (long)getpid(),
            outcome.result);
  else
    fprintf(report, "mode=%s result=%ld errno=%d patched=%d\n", mode,
            outcome.result, outcome.saved_errno, outcome.patched);
  return fclose(report) == 0 ? 0 : 12;
}
