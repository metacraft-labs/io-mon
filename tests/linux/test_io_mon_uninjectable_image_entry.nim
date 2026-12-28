## Entering an image the loader will not inject the shim into is event-loss.
##
## THE DEFECT THIS PINS: a Linux process whose loader ignores the shim was
## graded complete.
## glibc's loader refuses a 64-bit `LD_PRELOAD` object in a 32-bit process
## ("wrong ELF class: ignored") and runs the program anyway, and a static
## binary has no loader at all. Either way that image runs with no shim and
## leaves no record. The merge's process-tree signals did not notice when the
## unmonitored image later exec'd a monitored one IN THE SAME PID: the
## monitored image emitted that pid's `process-start`, so "spawn child missing
## process-start" was satisfied, and the unmonitored image recorded no exec, so
## "execs >= starts" balanced. Measured at io-mon 8b6e94ae: `i686-bash -c
## '<64-bit helper> in.txt'` graded `mcComplete` with no event-loss, although
## everything bash itself did was unobserved.
##
## WHAT THIS TEST GRADES. Each way a monitored context can start an image --
## the root spawn, every exec entry point the shim hooks (execve, execvp's
## PATH search, fexecve, posix_spawn -- also with a file action that changes
## the child's directory before a relative name is resolved --, posix_spawnp),
## and the raw `execve`
## system call through syscall(2) and through an inline `syscall`
## instruction, and an execve from a raw-clone child that skips monitor
## bookkeeping and so can only report the loss unnamed, and system(3) and
## popen(3), whose `/bin/sh` glibc starts through its internal posix_spawn
## that no exported hook sees -- is driven into an
## image the shim cannot enter: an i686
## dynamic shell, a static and a static-pie x86_64 binary, an execute-only
## (mode --x) static binary whose header cannot be read, and a `#!` script
## whose interpreter is the i686 shell. The uninjectable image then execs a
## monitored 64-bit helper in the same pid, the shape that defeated the
## counting signals. Each capture must be `mcIncomplete`, with an event-loss
## whose detail names the uninjectable image. The negative controls -- an
## ordinary dynamic root, a script with a 64-bit interpreter, ld.so run
## directly (it honours LD_PRELOAD), and execs that fail (a missing file, a
## file that is neither ELF nor `#!`) before a good one -- must stay
## `mcComplete`: a false loss makes an action uncacheable. A spawn with a
## chdir file action is re-checked from the child's /proc entries; its control
## holds the child alive across that re-check, and a child whose entries
## cannot be read must be graded as a loss (the fail-closed arm).
##
## system(3) and popen(3) always run `/bin/sh` (glibc's `_PATH_BSHELL`), so
## their cases run the capture in a private user and mount namespace whose
## `/bin/sh` is the i686 shell, bind-mounted over the file it resolves to
## (`shellSwapSource`); the host's own `/bin/sh` is never touched. A control
## swaps in the 64-bit shell the same way and must stay `mcComplete`, so the
## namespace itself cannot be what grades those captures incomplete. Where
## the host refuses unprivileged user namespaces, those cases and the wordexp
## ones report an explicit skip, as test_io_mon_linux_tree_ledger does, and a
## run that sets `IO_MON_TEST_REQUIRE_USERNS=1` (CI does) fails them instead
## (`tests/helpers/userns_requirement.nim`). Like the rest of
## this oracle they must run with no outer preload (repro.nim isolates the
## monitor for this test): an outer shim that exports its own `system` or
## `popen` and spawns through the public `posix_spawn` would let the
## posix_spawn hook report the shell, so these cases could not fail without
## the fix (measured with agent-harbor's command-trace shim at io-mon
## f9e8ccca5).
##
## Four controls run the host's own `/bin/sh` (a command substitution, and
## system(3) and popen(3) before the swap). The launcher lists that shell's C
## runtime by default only where it can see root own it all the way up
## (`defaultListedImages`). In a user namespace that does not map root (bwrap,
## an unprivileged container) the store shows the overflow uid, the runtime is
## not listed, and the shell's process MUST be graded incomplete with "C
## runtime could not be identified" (unless that runtime is the launcher's own,
## which it always lists). There each such control asserts that
## fail-closed grade, then runs the same capture with the shell's runtime and
## loader listed by the launcher (`--exempt-image`, as a build lists its
## toolchain's) and requires it complete: the control's own claim, no false
## loss, holds on either kind of host and never accepts an unidentified
## runtime. A separate case pins the launcher's rule that picks the arm
## against this test's own reading of it (root-owned all the way up), in both
## directions.
##
## The i686 shell comes from io-mon's dev shell (`IO_MON_TEST_I686_SH`,
## `pkgsi686Linux.bash`) or the recipe's declared `io-mon-test-i686-sh`
## executable, which provisions that same shell for isolated actions.
## On x86_64-linux a missing shell FAILS this test
## rather than skipping it, so a CI shell that lost the variable cannot pass
## vacuously; on other hosts the i686 and x86_64-only cases report an explicit
## skip.
##
## Mocks: none. Real programs, the real shim, the real `io-mon run` driver.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]
from std/posix import geteuid, Stat, lstat, S_ISLNK

import io_mon
import build_test_shim
import userns_requirement

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  i686Applicable = defined(amd64)
    ## Where an i686 image and the freestanding x86_64 fixtures exist.

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil;
         workDir = ""): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env, workingDir = workDir,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const helperSource = """
#include <fcntl.h>
#include <unistd.h>
/* The monitored 64-bit helper: reads the file it is given. */
int main(int argc, char **argv) {
  if (argc < 2) return 20;
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) return 21;
  char buf[16];
  if (read(fd, buf, sizeof(buf)) <= 0) return 22;
  close(fd);
#ifdef HOLD_FD
  /* The held build stays alive until the host closes the pipe's write end
   * (EOF), which it does only after posix_spawn has returned. A missing
   * descriptor fails, so a pass proves the child was held. */
  char c;
  if (read(HOLD_FD, &c, 1) != 0) return 23;
#endif
  return 0;
}
"""

const seccompExecSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
/* seccomp-exec MODE IMAGE ARGS...: takes no_new_privs, installs a filter that
 * acts on one system call, then execs IMAGE. MODE is kill-prctl,
 * errno-fgetxattr or kill-fgetxattr. */
int main(int argc, char **argv) {
  if (argc < 3) return 40;
  long nr;
  unsigned action;
  if (strcmp(argv[1], "kill-prctl") == 0) {
    nr = SYS_prctl;
    action = SECCOMP_RET_KILL_PROCESS;
  } else if (strcmp(argv[1], "errno-fgetxattr") == 0) {
    nr = SYS_fgetxattr;
    action = SECCOMP_RET_ERRNO | EPERM;
  } else if (strcmp(argv[1], "kill-fgetxattr") == 0) {
    nr = SYS_fgetxattr;
    action = SECCOMP_RET_KILL_PROCESS;
  } else {
    return 41;
  }
  struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, action),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = { sizeof(filter) / sizeof(filter[0]), filter };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 42;
  /* Through prctl, not syscall(2): the shim records a raw syscall(2) it
   * does not classify as a loss, which would mask what the case grades. */
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) return 43;
  execv(argv[2], argv + 2);
  return 44;
}
"""

const rawIoProbeSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>
static long ct_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
                            long a5, long a6) {
  long r = syscall(nr, a1, a2, a3, a4, a5, a6);
  return r == -1 ? -(long)errno : r;
}
#include "@CLASSIFIER@"
#include "@RAW_IO@"
/* raw-io-probe FILE...: for each FILE, whether the shim's raw provider
 * (linux_raw_file_io.h) answers what the C runtime answers. */
int main(int argc, char **argv) {
  printf("fstat64=%d fstatfs64=%d id32=%d\n",
         CT_SYS_FSTAT != SYS_fstat ? 1 : 0,
#if defined(SYS_fstatfs64)
         1,
#else
         0,
#endif
         CT_SYS_GETUID != SYS_getuid ? 1 : 0);
  struct iomon_exec_cred cred;
  ct_exec_raw_io.cred(&cred);
  printf("ids=%d nnp=%d\n",
         cred.ruid == getuid() && cred.euid == geteuid() &&
             cred.rgid == getgid() && cred.egid == getegid(),
         ct_exec_raw_io.no_new_privs() == prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0,
                                                0));
  for (int i = 1; i < argc; i++) {
    int fd = open(argv[i], O_RDONLY);
    struct stat st;
    struct statvfs sv;
    if (fd < 0 || fstat(fd, &st) != 0 || fstatvfs(fd, &sv) != 0) {
      printf("file=%d unreadable\n", i);
      continue;
    }
    unsigned mode = 0, uid = 0, gid = 0;
    long owner = ct_exec_raw_io.owner(fd, &mode, &uid, &gid);
    long nosuid = (sv.f_flag & ST_NOSUID) ? 1 : 0;
    ssize_t n = fgetxattr(fd, "security.capability", NULL, 0);
    long caps = n > 0 ? 1 : (n == 0 || errno == ENODATA || errno == ENOTSUP ||
                             errno == EOPNOTSUPP) ? 0 : -(long)errno;
    printf("file=%d owner=%d regular=%d nosuid=%d libc-nosuid=%ld caps=%d\n",
           i, owner == 0 && mode == st.st_mode && uid == st.st_uid &&
               gid == st.st_gid,
           ct_exec_raw_io.is_regular(fd) == (S_ISREG(st.st_mode) ? 1 : 0),
           ct_exec_raw_io.nosuid(fd) == nosuid, nosuid,
           ct_exec_raw_io.file_caps(fd) == caps);
    close(fd);
  }
  return 0;
}
"""

const hostSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wordexp.h>

extern char **environ;

/* Declared here: <spawn.h> has them only on a glibc 2.39 or later. */
int pidfd_spawn(int *, const char *, const posix_spawn_file_actions_t *,
                const posix_spawnattr_t *, char *const[], char *const[]);
int pidfd_spawnp(int *, const char *, const posix_spawn_file_actions_t *,
                 const posix_spawnattr_t *, char *const[], char *const[]);

/* pidfd_spawn{,p} TARGET and wait on the descriptor it returns. ENV is the
 * child's environment: the caller's, or (`bare`) one with no LD_PRELOAD and
 * nothing else the shim sets. NO_FD passes a NULL pidfd and waits for any
 * child. */
static int pidfd_spawn_and_wait(int use_path, int bare, int no_fd,
                                char *target, char **argv) {
  int pidfd = -1;
  char *bare_env[] = {"PATH=/run/current-system/sw/bin:/usr/bin:/bin", NULL};
  char **envp = bare ? bare_env : environ;
  int rc = use_path ? pidfd_spawnp(no_fd ? NULL : &pidfd, target, NULL, NULL,
                                   argv, envp)
                    : pidfd_spawn(no_fd ? NULL : &pidfd, target, NULL, NULL,
                                  argv, envp);
  if (rc != 0) return 30;
  int status = 0;
  if (no_fd) {
    if (waitpid(-1, &status, 0) < 0) return 31;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 32;
  }
  siginfo_t info;
  memset(&info, 0, sizeof(info));
  if (waitid(P_PIDFD, (id_t)pidfd, &info, WEXITED) != 0) return 31;
  close(pidfd);
  return info.si_code == CLD_EXITED ? info.si_status : 32;
}

static int write_file(const char *path, const char *text) {
  int fd = open(path, O_WRONLY);
  if (fd < 0) return -1;
  ssize_t n = write(fd, text, strlen(text));
  close(fd);
  return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* wordexp WORDS with flags FLAGS in user and mount namespaces of its own whose
 * /bin/sh is SH, the image wordexp runs for a command substitution. Exit 5
 * when the namespaces cannot be made. */
static int wordexp_with_sh(const char *sh, const char *words, int flags) {
  if (sh != NULL) {
    char map[64];
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return 5;
    if (write_file("/proc/self/setgroups", "deny") != 0) return 5;
    snprintf(map, sizeof(map), "0 %u 1", (unsigned)uid);
    if (write_file("/proc/self/uid_map", map) != 0) return 5;
    snprintf(map, sizeof(map), "0 %u 1", (unsigned)gid);
    if (write_file("/proc/self/gid_map", map) != 0) return 5;
    /* Slave, not private: a private copy keeps every host mount it copied
       mounted after the host unmounts it, for as long as this process
       lives. The bind below cannot reach the host either way. */
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) return 5;
    if (mount(sh, "/bin/sh", NULL, MS_BIND, NULL) != 0) return 5;
  }
  wordexp_t we;
  int rc = wordexp(words, &we, flags);
  if (rc != 0) return 30;
  wordfree(&we);
  return 0;
}

#ifdef __x86_64__
/* An inline `syscall` instruction, which the shim patches to trap. */
static long __attribute__((noinline))
raw3(long nr, long a0, long a1, long a2) {
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "0"(nr), "D"(a0), "S"(a1), "d"(a2)
                   : "rcx", "r11", "memory");
  return ret;
}
#endif

static int spawn_and_wait(int use_path, char *target, char **argv) {
  pid_t pid;
  int rc = use_path ? posix_spawnp(&pid, target, NULL, NULL, argv, environ)
                    : posix_spawn(&pid, target, NULL, NULL, argv, environ);
  if (rc != 0) return 30;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 31;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 32;
}

/* posix_spawn TARGET (typically relative) in DIR: a file action changes the
 * child's directory before its exec resolves the name. */
static int spawn_in_dir_and_wait(const char *dir, char *target, char **argv) {
  posix_spawn_file_actions_t fa;
  if (posix_spawn_file_actions_init(&fa) != 0) return 33;
  if (posix_spawn_file_actions_addchdir_np(&fa, dir) != 0) return 34;
  pid_t pid;
  int rc = posix_spawn(&pid, target, &fa, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&fa);
  if (rc != 0) return 30;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 31;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 32;
}

/* As spawn_in_dir_and_wait, but the child gets the read end of a pipe as
 * descriptor HOLD_FD, and the write end is closed only once posix_spawn has
 * returned. The shim's post-spawn re-check of the child's /proc exe and cwd
 * runs inside posix_spawn, so a child that waits for EOF on HOLD_FD (the held
 * helper) is provably alive when that re-check reads them. */
#define HOLD_FD 100
static int spawn_in_dir_held_and_wait(const char *dir, char *target,
                                      char **argv) {
  int hold[2];
  if (pipe2(hold, O_CLOEXEC) != 0) return 35;
  posix_spawn_file_actions_t fa;
  if (posix_spawn_file_actions_init(&fa) != 0) return 33;
  if (posix_spawn_file_actions_addchdir_np(&fa, dir) != 0) return 34;
  if (posix_spawn_file_actions_adddup2(&fa, hold[0], HOLD_FD) != 0) return 36;
  pid_t pid;
  int rc = posix_spawn(&pid, target, &fa, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&fa);
  close(hold[1]);
  close(hold[0]);
  if (rc != 0) return 30;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 31;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 32;
}

/* A second thread that only waits, so the process is multi-threaded. */
static void *idle_thread(void *arg) {
  (void)arg;
  for (;;) pause();
  return NULL;
}

/* A child made by a raw clone of a multi-threaded process runs no atfork
 * handler, so the shim in it skips bookkeeping until exec and cannot
 * record; it execs TARGET from there. */
static int clone_child_exec(char *target, char **targv) {
  pthread_t t;
  if (pthread_create(&t, NULL, idle_thread, NULL) != 0) return 40;
  pid_t pid = (pid_t)syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
  if (pid < 0) return 41;
  if (pid == 0) {
    execve(target, targv, environ);
    _exit(42);
  }
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 43;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 44;
}

/* Make this thread one the shim cannot record from, as it is inside a hook
 * (where a host signal handler can run), through the shim's own switch. */
static int disable_shim_recording(void) {
  void (*disable)(void) = (void (*)(void))dlsym(
      RTLD_DEFAULT, "repro_monitor_shim_disable_current_thread");
  if (disable == NULL) return 0;
  disable();
  return 1;
}

/* system(3) COMMAND, which glibc runs as `/bin/sh -c COMMAND` through its
 * internal posix_spawn. The command's exit code, or 50 + how it failed. */
static int system_and_status(const char *command) {
  int status = system(command);
  if (status == -1) return 50;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 51;
}

/* popen(3) COMMAND for reading, drained to EOF, then pclose(3): glibc starts
 * `/bin/sh -c COMMAND` through the same internal posix_spawn. */
static int popen_and_status(const char *command) {
  FILE *pipe = popen(command, "r");
  if (pipe == NULL) return 52;
  char buf[256];
  while (fread(buf, 1, sizeof(buf), pipe) > 0) {
  }
  int status = pclose(pipe);
  if (status == -1) return 53;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 54;
}

/* vfork, and execve TARGET in the child: the exec runs in a child that
 * shares the parent's memory, where only the execve hook sees it. */
static int vfork_exec_and_wait(char *target, char **argv) {
  pid_t pid = vfork();
  if (pid < 0) return 45;
  if (pid == 0) {
    execve(target, argv, environ);
    _exit(46);
  }
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 47;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 48;
}

/* exec-host MODE TARGET ARG...: start TARGET with argv TARGET ARG...
 * (for the system and popen modes TARGET is the shell command).
 * exec-host preload:MODE TARGET ARG... does the same with this process's
 * LD_PRELOAD inserted as TARGET's first argument: the set-id image (see
 * dropExecSource) puts it back, because the loader drops it in secure mode.
 * preload:elevate:MODE first makes uid 1 this process's effective uid,
 * keeping its real one, so that even a plain image's exec is secure. */
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *mode = argv[1];
  char *target = argv[2];
  char **targv = &argv[2];
  static char *with_preload[64];
  if (strncmp(mode, "preload:", 8) == 0) {
    const char *preload = getenv("LD_PRELOAD");
    if (argc - 1 >= 64) return 2;
    with_preload[0] = target;
    with_preload[1] = (char *)(preload != NULL ? preload : "");
    for (int i = 3; i < argc; i++) with_preload[i - 1] = argv[i];
    with_preload[argc - 1] = NULL;
    targv = with_preload;
    mode += 8;
  }
  if (strncmp(mode, "elevate:", 8) == 0) {
    /* Keep the real and saved uid; take uid 1 as the effective one. */
    uid_t r = getuid();
    if (setresuid(r, 1, r) != 0) return 49;
    mode += 8;
  }
  if (strcmp(mode, "vfork-execve") == 0) {
    return vfork_exec_and_wait(target, targv);
  } else if (strcmp(mode, "execve") == 0) {
    execve(target, targv, environ);
  } else if (strcmp(mode, "execvp") == 0) {
    execvp(target, targv);
  } else if (strcmp(mode, "fexecve") == 0) {
    int fd = open(target, O_RDONLY);
    if (fd < 0) return 4;
    fexecve(fd, targv, environ);
  } else if (strcmp(mode, "posix_spawn") == 0) {
    return spawn_and_wait(0, target, targv);
  } else if (strcmp(mode, "posix_spawnp") == 0) {
    return spawn_and_wait(1, target, targv);
  } else if (strcmp(mode, "pidfd_spawn") == 0) {
    return pidfd_spawn_and_wait(0, 0, 0, target, targv);
  } else if (strcmp(mode, "pidfd_spawnp") == 0) {
    return pidfd_spawn_and_wait(1, 0, 0, target, targv);
  } else if (strcmp(mode, "pidfd_spawn-bare-env") == 0) {
    return pidfd_spawn_and_wait(0, 1, 0, target, targv);
  } else if (strcmp(mode, "pidfd_spawn-null-fd") == 0) {
    return pidfd_spawn_and_wait(0, 0, 1, target, targv);
  } else if (strcmp(mode, "unrecorded-pidfd_spawn") == 0) {
    if (!disable_shim_recording()) return 5;
    return pidfd_spawn_and_wait(0, 0, 0, target, targv);
  } else if (strncmp(mode, "wordexp-sh=", 11) == 0) {
    /* TARGET is the words to expand; the rest of the mode names /bin/sh. */
    return wordexp_with_sh(mode + 11, target, 0);
  } else if (strncmp(mode, "wordexp-nocmd-sh=", 17) == 0) {
    return wordexp_with_sh(mode + 17, target, WRDE_NOCMD);
  } else if (strcmp(mode, "wordexp") == 0) {
    return wordexp_with_sh(NULL, target, 0);
  } else if (strcmp(mode, "wordexp-nocmd") == 0) {
    return wordexp_with_sh(NULL, target, WRDE_NOCMD);
  } else if (strncmp(mode, "unrecorded-wordexp-sh=", 22) == 0) {
    if (!disable_shim_recording()) return 5;
    return wordexp_with_sh(mode + 22, target, 0);
  } else if (strncmp(mode, "posix_spawn-chdir=", 18) == 0) {
    return spawn_in_dir_and_wait(mode + 18, target, targv);
  } else if (strncmp(mode, "posix_spawn-chdir-held=", 23) == 0) {
    return spawn_in_dir_held_and_wait(mode + 23, target, targv);
  } else if (strcmp(mode, "syscall-execve") == 0) {
    syscall(SYS_execve, target, targv, environ);
#ifdef __x86_64__
  } else if (strcmp(mode, "inline-execve") == 0) {
    raw3(SYS_execve, (long)target, (long)targv, (long)environ);
#endif
  } else if (strcmp(mode, "unrecorded-execve") == 0) {
    if (!disable_shim_recording()) return 5;
    execve(target, targv, environ);
  } else if (strcmp(mode, "unrecorded-posix_spawn") == 0) {
    if (!disable_shim_recording()) return 5;
    return spawn_and_wait(0, target, targv);
  } else if (strncmp(mode, "unrecorded-posix_spawn-chdir=", 29) == 0) {
    if (!disable_shim_recording()) return 5;
    return spawn_in_dir_and_wait(mode + 29, target, targv);
  } else if (strncmp(mode, "unrecorded-posix_spawn-chdir-held=", 34) == 0) {
    if (!disable_shim_recording()) return 5;
    return spawn_in_dir_held_and_wait(mode + 34, target, targv);
  } else if (strcmp(mode, "system") == 0) {
    return system_and_status(target);
  } else if (strcmp(mode, "popen") == 0) {
    return popen_and_status(target);
  } else if (strcmp(mode, "unrecorded-system") == 0) {
    if (!disable_shim_recording()) return 5;
    return system_and_status(target);
  } else if (strcmp(mode, "unrecorded-popen") == 0) {
    if (!disable_shim_recording()) return 5;
    return popen_and_status(target);
  } else if (strcmp(mode, "clone-child-execve") == 0) {
    return clone_child_exec(target, targv);
  } else if (strcmp(mode, "fail-then-execve") == 0) {
    /* TARGET is expected to fail to exec; then exec argv[3] ARG... */
    if (argc < 4) return 2;
    execve(target, targv, environ);
    execve(argv[3], &argv[3], environ);
  }
  return 10;
}
"""

const dropExecSource = """
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>
/* The set-id image: secure-img PRELOAD PROGRAM ARG.... Run set-id or with
 * file capabilities it is in secure-execution mode, so the loader does not
 * load the shim into it and glibc removes LD_PRELOAD from its environment.
 * It gives up the ids it gained, puts PRELOAD back (as a set-id wrapper that
 * keeps the caller's environment does) and execs PROGRAM in the same pid,
 * which the shim enters again: the shape whose process-start balances the
 * exec the monitored caller recorded. */
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  gid_t g = getgid();
  uid_t u = getuid();
  if (setresgid(g, g, g) != 0) return 60;
  if (setresuid(u, u, u) != 0) return 61;
  if (argv[1][0] != '\0' && setenv("LD_PRELOAD", argv[1], 1) != 0) return 62;
  execv(argv[2], &argv[2]);
  return 63;
}
"""

const SecureNsRefused = 77
  ## secure-ns's exit code when the host cannot give it a user namespace with
  ## more than one id (no unprivileged user namespaces, no newuidmap or
  ## newgidmap, or no subordinate id range for this user).

const secureNsSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <pwd.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

/* secure-ns KIND MNT IMAGE SHIM HELPER -- COMMAND ARG...
 *
 * Runs COMMAND in a new user and mount namespace whose ids 0, 1 and 2 are
 * this user and two of its subordinate ids, with a
 * tmpfs on MNT (an empty directory under /tmp, which every id can reach)
 * holding MNT/secure-img (a copy of IMAGE), MNT/shim.so, MNT/helper,
 * MNT/in.txt and MNT/tmp (mode 1777, the capture's TMPDIR). KIND says what the image is and who runs COMMAND:
 *   setuid      owner 1, mode 4755; COMMAND runs as 0
 *   setgid      group 1, mode 2755; COMMAND runs as 0
 *   caps        a file capability (cap_net_raw, effective); COMMAND runs as
 *               2 with CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH ambient, so
 *               it can reach the host files the capture uses; the image's
 *               file capability clears them
 *   plain       no bits; COMMAND runs as 0
 *   own         owner 0, mode 4755: no id changes; COMMAND runs as 0
 *   nosuid      as setgid, on a nosuid tmpfs
 *   nnp         as setgid, and COMMAND runs with no_new_privs
 *   caps-none   as caps without the capability: no secure mode
 * Group ids always come from a subordinate range (newgidmap). User ids do
 * for the kinds that use uid 1 or 2 (setuid, caps, caps-none, and plain when
 * MAP_UIDS is "uids"), and otherwise only this user is mapped, as 0.
 * newuidmap and newgidmap are used only to set the mapping up; nothing here
 * execs a set-id program of the host's as a fixture.
 * Exits 77 when the namespace cannot be made, else COMMAND's status (or a
 * code above 100 naming the setup step that failed). */

static int write_all(int fd, const char *buf, size_t len) {
  while (len > 0) {
    ssize_t n = write(fd, buf, len);
    if (n <= 0) return -1;
    buf += n;
    len -= (size_t)n;
  }
  return 0;
}

static int copy_file(const char *from, const char *to, mode_t mode) {
  int in = open(from, O_RDONLY | O_CLOEXEC);
  if (in < 0) return -1;
  int out = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (out < 0) { close(in); return -1; }
  char buf[65536];
  ssize_t n;
  int rc = 0;
  while ((n = read(in, buf, sizeof(buf))) > 0)
    if (write_all(out, buf, (size_t)n) != 0) { rc = -1; break; }
  if (n < 0) rc = -1;
  close(in);
  if (close(out) != 0) rc = -1;
  return rc;
}

/* The first subordinate range of at least 2 ids /etc/sub{u,g}id gives this
 * user (by name or number). */
static int sub_range(const char *file, const char *name, unsigned id,
                     unsigned long *start) {
  FILE *f = fopen(file, "re");
  if (f == NULL) return -1;
  char line[256], idtext[32];
  snprintf(idtext, sizeof(idtext), "%u", id);
  int found = -1;
  while (fgets(line, sizeof(line), f) != NULL) {
    char *a = strtok(line, ":\n"), *b = strtok(NULL, ":\n"),
         *c = strtok(NULL, ":\n");
    if (a == NULL || b == NULL || c == NULL) continue;
    if (strcmp(a, name) != 0 && strcmp(a, idtext) != 0) continue;
    if (strtoul(c, NULL, 10) < 2) continue;
    *start = strtoul(b, NULL, 10);
    found = 0;
    break;
  }
  fclose(f);
  return found;
}

static const char *find_tool(const char *name, char *buf, size_t cap) {
  const char *dirs[] = {"/run/wrappers/bin", "/usr/bin", "/bin", "/usr/sbin",
                        NULL};
  const char *path = getenv("PATH");
  if (path != NULL) {
    char copy[4096];
    snprintf(copy, sizeof(copy), "%s", path);
    for (char *d = strtok(copy, ":"); d != NULL; d = strtok(NULL, ":")) {
      snprintf(buf, cap, "%s/%s", d, name);
      if (access(buf, X_OK) == 0) return buf;
    }
  }
  for (int i = 0; dirs[i] != NULL; i++) {
    snprintf(buf, cap, "%s/%s", dirs[i], name);
    if (access(buf, X_OK) == 0) return buf;
  }
  return NULL;
}

static int run_map(const char *tool, pid_t pid, unsigned own,
                   unsigned long sub) {
  char tbuf[512], a[32], o[32], s[32];
  const char *path = find_tool(tool, tbuf, sizeof(tbuf));
  if (path == NULL) {
    fprintf(stderr, "secure-ns: no %s\n", tool);
    return -1;
  }
  snprintf(a, sizeof(a), "%d", (int)pid);
  snprintf(o, sizeof(o), "%u", own);
  snprintf(s, sizeof(s), "%lu", sub);
  pid_t c = fork();
  if (c < 0) return -1;
  if (c == 0) {
    execl(path, path, a, "0", o, "1", "1", s, "2", (char *)NULL);
    _exit(127);
  }
  int status = 0;
  if (waitpid(c, &status, 0) != c) return -1;
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    fprintf(stderr, "secure-ns: %s failed\n", tool);
    return -1;
  }
  return 0;
}

static int drop_to_uid2_with_dac(void) {
  if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) return -1;
  if (setgroups(0, NULL) != 0) return -1;
  if (setresgid(2, 2, 2) != 0) return -1;
  if (setresuid(2, 2, 2) != 0) return -1;
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  memset(d, 0, sizeof(d));
  unsigned keep = (1u << CAP_DAC_OVERRIDE) | (1u << CAP_DAC_READ_SEARCH);
  d[0].effective = d[0].permitted = d[0].inheritable = keep;
  if (syscall(SYS_capset, &h, d) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_DAC_OVERRIDE, 0, 0) != 0)
    return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_DAC_READ_SEARCH, 0, 0) !=
      0)
    return -1;
  return 0;
}

static int setup(const char *kind, const char *mnt, const char *image,
                 const char *shim, const char *helper) {
  int nosuid = strcmp(kind, "nosuid") == 0;
  int caps = strncmp(kind, "caps", 4) == 0;
  if (mount("none", "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) return 101;
  if (mount("tmpfs", mnt, "tmpfs", nosuid ? MS_NOSUID : 0, "mode=0755") != 0)
    return 102;
  char img[4096], path[4096];
  snprintf(img, sizeof(img), "%s/secure-img", mnt);
  if (copy_file(image, img, 0755) != 0) return 103;
  snprintf(path, sizeof(path), "%s/shim.so", mnt);
  if (copy_file(shim, path, 0755) != 0) return 104;
  snprintf(path, sizeof(path), "%s/helper", mnt);
  if (copy_file(helper, path, 0755) != 0) return 105;
  snprintf(path, sizeof(path), "%s/in.txt", mnt);
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0 || write_all(fd, "input\n", 6) != 0 || close(fd) != 0)
    return 106;
  /* MNT/tmp: the capture's TMPDIR, where the consumer keeps the scratch
   * directories the tree writes into. Every id must reach it: after a
   * capability image the helper runs as id 2 without the DAC capabilities
   * that let COMMAND reach the host's private temporary directory. */
  snprintf(path, sizeof(path), "%s/tmp", mnt);
  if (mkdir(path, 0777) != 0 || chmod(path, 01777) != 0) return 114;
  if (strcmp(kind, "setuid") == 0) {
    if (chown(img, 1, 0) != 0 || chmod(img, 04755) != 0) return 107;
  } else if (strcmp(kind, "setgid") == 0 || nosuid ||
             strcmp(kind, "nnp") == 0) {
    if (chown(img, 0, 1) != 0 || chmod(img, 02755) != 0) return 108;
  } else if (strcmp(kind, "own") == 0) {
    if (chmod(img, 04755) != 0) return 109;
  } else if (strcmp(kind, "plain") == 0) {
  } else if (strcmp(kind, "caps") == 0) {
    /* VFS_CAP_REVISION_2; the kernel records it as a namespaced (v3)
     * capability owned by this namespace's root. */
    struct vfs_cap_data cap;
    memset(&cap, 0, sizeof(cap));
    cap.magic_etc = VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE;
    cap.data[0].permitted = 1u << CAP_NET_RAW;
    if (setxattr(img, "security.capability", &cap, XATTR_CAPS_SZ_2, 0) != 0)
      return 110;
  } else if (strcmp(kind, "caps-none") != 0) {
    return 111;
  }
  if (strcmp(kind, "caps") == 0 || strcmp(kind, "caps-none") == 0) {
    if (drop_to_uid2_with_dac() != 0) return 112;
  } else if (strcmp(kind, "nnp") == 0) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 113;
  }
  (void)caps;
  return 0;
}

/* Kinds whose image or command uses a second user id. */
static int needs_sub_uids(const char *kind, const char *map) {
  return strcmp(kind, "setuid") == 0 || strncmp(kind, "caps", 4) == 0 ||
         strcmp(map, "uids") == 0;
}

/* Map only this user, as 0, in CHILD's namespace. */
static int map_own_uid(pid_t child, unsigned uid) {
  char path[64], line[64];
  snprintf(path, sizeof(path), "/proc/%d/uid_map", (int)child);
  snprintf(line, sizeof(line), "0 %u 1", uid);
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  int rc = write_all(fd, line, strlen(line));
  if (close(fd) != 0) rc = -1;
  return rc;
}

int main(int argc, char **argv) {
  if (argc < 8 || strcmp(argv[6], "--") != 0) return 2;
  /* KIND may be KIND+uids: map the subordinate uids for it too. */
  char kind[32];
  snprintf(kind, sizeof(kind), "%s", argv[1]);
  char *plus = strchr(kind, '+');
  const char *map = "";
  if (plus != NULL) {
    *plus = '\0';
    map = plus + 1;
  }
  int sub_uids = needs_sub_uids(kind, map);
  uid_t uid = getuid();
  gid_t gid = getgid();
  struct passwd *pw = getpwuid(uid);
  const char *name = pw != NULL ? pw->pw_name : "";
  unsigned long subu = 0, subg = 0;
  if ((sub_uids && sub_range("/etc/subuid", name, (unsigned)uid, &subu) != 0) ||
      sub_range("/etc/subgid", name, (unsigned)gid, &subg) != 0) {
    fprintf(stderr, "secure-ns: no subordinate %s range for this user\n",
            sub_uids ? "uid or gid" : "gid");
    return 77;
  }
  int up[2], down[2];
  if (pipe2(up, O_CLOEXEC) != 0 || pipe2(down, O_CLOEXEC) != 0) return 120;
  pid_t child = fork();
  if (child < 0) return 121;
  if (child == 0) {
    char c = unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 ? 'u' : 'x';
    if (c == 'x') perror("secure-ns: unshare");
    if (write(up[1], &c, 1) != 1 || c == 'x') _exit(77);
    if (read(down[0], &c, 1) != 1 || c != 'm') _exit(77);
    if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) _exit(122);
    int rc = setup(kind, argv[2], argv[3], argv[4], argv[5]);
    if (rc != 0) {
      fprintf(stderr, "secure-ns: setup step %d: %s\n", rc, strerror(errno));
      _exit(rc);
    }
    execv(argv[7], &argv[7]);
    perror("secure-ns: execv");
    _exit(123);
  }
  char c = 0;
  if (read(up[0], &c, 1) != 1 || c != 'u') {
    waitpid(child, NULL, 0);
    return 77;
  }
  int mapped = (sub_uids ? run_map("newuidmap", child, (unsigned)uid, subu)
                         : map_own_uid(child, (unsigned)uid)) == 0 &&
               run_map("newgidmap", child, (unsigned)gid, subg) == 0;
  c = mapped ? 'm' : 'f';
  if (write(down[1], &c, 1) != 1) return 124;
  int status = 0;
  if (waitpid(child, &status, 0) != child) return 125;
  if (!mapped) return 77;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 126;
}
"""

const ShellSwapRefused = 77
  ## shell-swap's exit code when the host refuses an unprivileged user or
  ## mount namespace: the system/popen cases then skip, explicitly, or fail
  ## under `IO_MON_TEST_REQUIRE_USERNS=1`.

const shellSwapSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

/* shell-swap SHELL COMMAND ARG...: run COMMAND in a new user and mount
 * namespace in which /bin/sh is SHELL. glibc's system(3) and popen(3) run
 * /bin/sh by that fixed name, so this is the only way to make them start an
 * image of the test's choosing. The bind mount covers the file /bin/sh
 * resolves to (on NixOS /bin/sh is a symlink into the store); it is private
 * to the namespace and gone when the namespace's last process exits.
 * Exits 77 when the host refuses the namespace. */
static int write_file(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t len = (ssize_t)strlen(text);
  ssize_t n = write(fd, text, (size_t)len);
  close(fd);
  return n == len ? 0 : -1;
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  uid_t uid = getuid();
  gid_t gid = getgid();
  if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) {
    perror("shell-swap: unshare");
    return 77;
  }
  char map[64];
  snprintf(map, sizeof(map), "0 %u 1", (unsigned)uid);
  if (write_file("/proc/self/uid_map", map) != 0) {
    perror("shell-swap: uid_map");
    return 77;
  }
  if (write_file("/proc/self/setgroups", "deny") != 0) {
    perror("shell-swap: setgroups");
    return 77;
  }
  snprintf(map, sizeof(map), "0 %u 1", (unsigned)gid);
  if (write_file("/proc/self/gid_map", map) != 0) {
    perror("shell-swap: gid_map");
    return 77;
  }
  /* Slave, not private (see wordexp_with_sh): the bind below stays here
     either way, and a slave copy lets the host's unmounts through. */
  if (mount("none", "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) {
    perror("shell-swap: make / a slave");
    return 77;
  }
  char target[PATH_MAX];
  if (realpath("/bin/sh", target) == NULL) {
    perror("shell-swap: realpath /bin/sh");
    return 3;
  }
  if (mount(argv[1], target, NULL, MS_BIND, NULL) != 0) {
    perror("shell-swap: bind mount");
    return 4;
  }
  execv(argv[2], &argv[2]);
  perror("shell-swap: execv");
  return 5;
}
"""

const staticExecSource = """
/* Freestanding: no libc, no loader, so LD_PRELOAD cannot reach it. It execs
 * argv[1] with argv[1..] and its own environment through a raw system call,
 * in the same pid. */
__asm__(".text\n.global _start\n_start:\n"
        "  xor %rbp, %rbp\n  mov %rsp, %rdi\n  and $-16, %rsp\n"
        "  call cstart\n  hlt\n");
static long sys3(long n, long a, long b, long c) {
  long r;
  __asm__ volatile ("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c)
                    : "rcx", "r11", "memory");
  return r;
}
void cstart(long *sp) {
  long argc = sp[0];
  char **argv = (char **)(sp + 1);
  char **envp = argv + argc + 1;
  if (argc < 2) sys3(60, 2, 0, 0);
  sys3(59, (long)argv[1], (long)(argv + 1), (long)envp);
  sys3(60, 3, 0, 0);
  __builtin_unreachable();
}
"""

proc elfClass(path: string): int =
  ## EI_CLASS of `path` (1: 32-bit, 2: 64-bit), 0 when it is not ELF.
  try:
    let head = readFile(path)
    if head.len >= 5 and head.startsWith("\x7FELF"):
      return ord(head[4])
  except IOError:
    discard
  0

proc lossDetails(dep: MonitorDepFile): seq[string] =
  dep.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail)

proc describe(dep: MonitorDepFile) =
  checkpoint("completeness: " & $dep.completeness)
  for r in dep.records:
    if r.kind in {mrEventLoss, mrProcessExec, mrProcessStart, mrProcessSpawn,
                  mrFileOpen}:
      checkpoint("  " & $r.kind & " pid=" & $r.osPid & " child=" &
        $r.childOsPid & " " & r.path & " " & r.detail)

suite "io-mon Linux: entry into an image the shim cannot enter":
  let work = expandFilename(getTempDir()) /
    ("io-mon-uninjectable-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  let cc = getEnv("CC", "cc")
  proc compile(name, source: string; flags: seq[string] = @[]): string =
    result = work / name
    writeFile(result & ".c", source)
    let built = run(cc, flags & @[result & ".c", "-o", result])
    checkpoint(built.output)
    require built.code == 0

  let helper = compile("helper64", helperSource)
  # The same helper, held alive on descriptor 100 until the host releases it
  # (HOLD_FD in the host's spawn_in_dir_held_and_wait).
  let heldHelper = compile("helper64-held", helperSource, @["-DHOLD_FD=100"])
  let host = compile("exec-host", hostSource, @["-O0", "-pthread"])
  let input = work / "in.txt"
  writeFile(input, "input\n")

  # The i686 shell. Applicable only on x86_64-linux, and required there.
  let i686Sh = getEnv("IO_MON_TEST_I686_SH", findExe("io-mon-test-i686-sh"))
  # Templates, not procs, wherever a check is made: unittest's `check`,
  # `require` and `skip` fail the enclosing `test` only when expanded in it
  # (in a suite-level proc they set the exit code and the test reads [OK]).
  template requireI686(): bool =
    ## True when the i686 cases can run. On x86_64 a missing or wrong shell
    ## FAILS (the dev shell or recipe must provide it); elsewhere it skips.
    when i686Applicable:
      checkpoint("IO_MON_TEST_I686_SH=" & i686Sh)
      require i686Sh.len > 0
      require fileExists(i686Sh)
      require elfClass(i686Sh) == 1
      true
    else:
      checkpoint("skipped: an i686 image runs only on an x86_64 host")
      skip()
      false

  proc scriptFor(name, interpreter: string): string =
    ## A `#!` script run by `interpreter` that `exec`s the helper, so the
    ## helper replaces the interpreter in the same pid. Without `exec` bash
    ## forks for the command, the root pid never starts the shim, and the
    ## root-spawn signal already reported that (measured at 8b6e94ae).
    result = work / name
    writeFile(result, "#!" & interpreter & "\nexec " & helper & " " & input &
      "\n")
    setFilePermissions(result, {fpUserRead, fpUserWrite, fpUserExec})

  var spawnEnv = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): spawnEnv[k] = v
  spawnEnv.del("LD_PRELOAD")
  spawnEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

  var captureIndex = 0
  proc runCapture(argv: seq[string]; extraPath: string;
                  wrapper: seq[string] = @[];
                  extraEnv: seq[(string, string)] = @[];
                  exempt: seq[string] = @[]):
      tuple[dep: MonitorDepFile; code: int; ok: bool] =
    ## `wrapper` (shell-swap and its shell, or secure-ns) runs the capture,
    ## `io-mon run` included, in the namespace it makes. `exempt` is what the
    ## launcher lists beyond its defaults (`--exempt-image`).
    inc captureIndex
    let depfile = work / ("capture-" & $captureIndex & ".iomon")
    let env = newStringTable(modeCaseSensitive)
    for k, v in spawnEnv.pairs: env[k] = v
    for (k, v) in extraEnv: env[k] = v
    if extraPath.len > 0:
      env["PATH"] = extraPath & ":" & spawnEnv.getOrDefault("PATH")
    checkpoint("argv: " & argv.join(" "))
    var listing: seq[string]
    for image in exempt:
      listing.add "--exempt-image"
      listing.add image
    let snoopArgv = @[snoopBin, "run", "--depfile", depfile] & listing &
      @["--"] & argv
    let res =
      if wrapper.len == 0: run(snoopArgv[0], snoopArgv[1 .. ^1], env)
      else: run(wrapper[0], wrapper[1 .. ^1] & snoopArgv, env)
    checkpoint(res.output)
    result.code = res.code
    result.ok = fileExists(depfile)
    if result.ok:
      result.dep = readMonitorDepFile(depfile)
      describe(result.dep)

  template capture(argv: seq[string]; extraPath = "";
                   listing: seq[string] = @[]): MonitorDepFile =
    let captured = runCapture(argv, extraPath, exempt = listing)
    # Every scenario ends in the helper reading its input and exiting 0, so
    # a non-zero code means the scenario did not run as designed.
    check captured.code == 0
    require captured.ok
    captured.dep

  proc helperRanMonitored(dep: MonitorDepFile): bool =
    ## The monitored helper's read is in the capture: the scenario reached a
    ## monitored image after the uninjectable one.
    dep.records.anyIt(it.kind == mrFileOpen and it.path == input)

  template checkUninjectable(depExpr: MonitorDepFile; image: string) =
    let dep = depExpr
    check helperRanMonitored(dep)
    check dep.completeness == mcIncomplete
    let named = lossDetails(dep).filterIt("uninjectable image" in it and
      ("image=" & image) in it)
    checkpoint("expected a loss naming image=" & image)
    check named.len > 0

  template checkComplete(depExpr: MonitorDepFile) =
    let dep = depExpr
    check helperRanMonitored(dep)
    check lossDetails(dep).len == 0
    check dep.completeness == mcComplete

  proc mapsRuntime(text: string): tuple[libc, loader: string] =
    ## The C runtime and loader a maps text shows. Real paths; both empty
    ## when it shows no glibc (a static or musl /bin/sh) or a path cannot be
    ## resolved.
    for line in text.splitLines():
      let at = line.find('/')
      if at < 0: continue
      var path = line[at .. ^1]
      path.removeSuffix(" (deleted)")
      try:
        if path.endsWith("/libc.so.6") and result.libc.len == 0:
          result.libc = expandFilename(path)
        elif path.extractFilename.startsWith("ld-linux") and
            result.loader.len == 0:
          result.loader = expandFilename(path)
      except OSError:
        return (libc: "", loader: "")
    if result.libc.len == 0 or result.loader.len == 0:
      return (libc: "", loader: "")

  const MapsDump = "while IFS= read -r l; do printf '%s\\n' \"$l\"; done " &
    "< /proc/$$/maps"

  proc rootOwnedAllTheWayUp(path: string): bool =
    ## This test's own reading of what the launcher requires of a system
    ## runtime it lists by default: `path` and every directory above it, as
    ## given and with symlinks resolved, show uid 0 and are writable by no
    ## one else, the sticky /nix/store excepted. Kept apart from
    ## `defaultListedImages` on purpose: it is the oracle the product's rule
    ## is checked against.
    var real = ""
    try: real = expandFilename(path)
    except OSError: return false
    for chain in [path, real]:
      var at = chain
      var first = true
      while true:
        var st: Stat
        if lstat(cstring(at), st) != 0 or st.st_uid != 0:
          return false
        if not S_ISLNK(st.st_mode):
          let mode = int(st.st_mode)
          if (mode and 0o002) != 0: return false
          if (mode and 0o020) != 0 and
              (first or at != "/nix/store" or (mode and 0o1000) == 0):
            return false
        first = false
        if at == "/": break
        at = at.parentDir
        if at.len == 0: at = "/"
    true

  # The runtime of the host's own /bin/sh, and this process's own: the
  # launcher (`snoopBin`, built like this program in the same environment)
  # always lists the runtime it runs on itself, whoever owns it.
  # The shell's maps are read by the shell itself, with builtins only (`read`,
  # `printf`), so no image of another runtime answers for it.
  let shellRuntime = block:
    let (text, code) = execCmdEx("/bin/sh -c " & quoteShell(MapsDump))
    if code == 0: mapsRuntime(text) else: (libc: "", loader: "")
  let ownRuntime = mapsRuntime(readFile("/proc/self/maps"))
  let shellRuntimeListed = block:
    if shellRuntime.libc.len == 0:
      # No glibc to identify: the controls keep their plain form.
      true
    else:
      var listed: seq[string]
      for path in defaultListedImages():
        try: listed.add expandFilename(path)
        except OSError: discard
      shellRuntime.libc in listed and shellRuntime.loader in listed

  template checkUnidentifiedRuntime(depExpr: MonitorDepFile) =
    ## A capture whose process runs on a C runtime the launcher did not
    ## list: graded incomplete, with the loss naming that runtime.
    let dep = depExpr
    check helperRanMonitored(dep)
    check dep.completeness == mcIncomplete
    checkpoint("expected a loss naming " & shellRuntime.libc)
    check lossDetails(dep).anyIt("C runtime could not be identified" in it and
      shellRuntime.libc in it)

  template withHostShell(argvExpr: seq[string];
                         checkCaptured: untyped) =
    ## Run `checkCaptured` (which reads `captured`) on the capture of `argv`,
    ## which runs the host's own /bin/sh. Where the launcher does not list
    ## that shell's C runtime by default, first assert the fail-closed grade
    ## of the same capture, then list the runtime and loader explicitly.
    let argv = argvExpr
    if shellRuntimeListed:
      block:
        let captured {.inject.} = capture(argv)
        checkCaptured
    else:
      checkpoint("the host /bin/sh's C runtime is not listed by default " &
        "here: " & shellRuntime.libc)
      checkUnidentifiedRuntime(capture(argv))
      block:
        let captured {.inject.} = capture(argv,
          listing = @[shellRuntime.libc, shellRuntime.loader])
        checkCaptured

  test "condition: the host shell's runtime is listed exactly when the launcher can vouch for it":
    # The four host-shell controls take their arm from `shellRuntimeListed`,
    # the launcher's own rule, so this case pins that rule against this
    # test's own reading of it, in both directions: a launcher that lists an
    # unvouched runtime, or stops listing a vouched one, fails here.
    # The launcher takes the runtime from /bin/sh or /usr/bin/env, whichever
    # is root-owned all the way up; /usr/bin/env is taken to run on the same
    # runtime as /bin/sh, as on every host this suite runs on.
    let vouched = shellRuntime.libc.len > 0 and
      (rootOwnedAllTheWayUp("/bin/sh") or
        rootOwnedAllTheWayUp("/usr/bin/env")) and
      rootOwnedAllTheWayUp(shellRuntime.libc) and
      rootOwnedAllTheWayUp(shellRuntime.loader)
    let state = "host /bin/sh runs on " & shellRuntime.libc & " and " &
      shellRuntime.loader & "; this process on " & ownRuntime.libc &
      "; root-owned all the way up: " & $vouched &
      "; listed by default: " & $shellRuntimeListed
    # Printed on a pass too: the log then says which arm the host-shell
    # controls took.
    echo "    ", state
    checkpoint(state)
    if shellRuntime.libc.len == 0:
      checkpoint("skipped: the host /bin/sh maps no glibc")
      skip()
    elif shellRuntime.libc == ownRuntime.libc:
      check shellRuntimeListed
    elif shellRuntime.libc.startsWith("/nix/store/"):
      check shellRuntimeListed == vouched
    else:
      # A distribution's runtime is also listed by its install path
      # (`HostCRuntimePaths`), which this test does not restate.
      checkpoint("not graded: the runtime is outside the Nix store")

  # --- i686 dynamic shell -------------------------------------------------

  test "root: an i686 dynamic shell that execs a monitored helper":
    if requireI686():
      checkUninjectable(capture(@[i686Sh, "-c", helper & " " & input]),
        i686Sh)

  for mode in ["execve", "fexecve", "posix_spawn", "syscall-execve",
               "inline-execve"]:
    test "descendant via " & mode & ": an i686 dynamic shell":
      if mode == "inline-execve" and not defined(amd64):
        checkpoint("skipped: the inline-syscall fixture is x86_64 assembly")
        skip()
      elif requireI686():
        checkUninjectable(capture(@[host, mode, i686Sh, "-c",
          helper & " " & input]), i686Sh)

  for mode in ["execvp", "posix_spawnp"]:
    test "descendant via " & mode & " PATH search: an i686 dynamic shell":
      if requireI686():
        # A bare name, found only through the caller's PATH.
        let dir = work / ("path-" & mode)
        createDir(dir)
        let name = "sh32-" & mode
        createSymlink(i686Sh, dir / name)
        checkUninjectable(capture(@[host, mode, name, "-c",
          helper & " " & input], extraPath = dir), dir / name)

  test "descendant via posix_spawn with a chdir file action: i686 shell":
    # The relative name exists only in the directory the file action moves
    # the child to, so classifying it in the caller's directory finds
    # nothing: the shim must resolve it where the child exec'd it.
    if requireI686():
      let dir = work / "chdir-target"
      createDir(dir)
      createSymlink(i686Sh, dir / "sh32-chdir")
      require not fileExists(getCurrentDir() / "sh32-chdir")
      checkUninjectable(capture(@[host, "posix_spawn-chdir=" & dir,
        "./sh32-chdir", "-c", helper & " " & input]), "./sh32-chdir")

  test "descendant via execve from a child that cannot record: i686 shell":
    # A raw clone of a multi-threaded host: its child skips monitor
    # bookkeeping until exec, so it cannot record the loss by name. It must
    # still report it, through the pre-encoded unnamed frame. The capture was
    # already incomplete before that frame existed (at 8b6e94ae the raw clone
    # reported "unsupported nr=56" and skipped evidence), so this case pins
    # that the frame is written, not the grade.
    if requireI686():
      let dep = capture(@[host, "clone-child-execve", i686Sh, "-c",
        helper & " " & input])
      check helperRanMonitored(dep)
      check dep.completeness == mcIncomplete
      check lossDetails(dep).anyIt("uninjectable image" in it and
        "could not record it by name" in it)

  # A thread the shim cannot record from: inside a hook, where a host signal
  # handler that execs or spawns would run, and here reached deterministically
  # through the shim's per-thread switch. The entry has to be reported anyway
  # (unnamed). At 06ee30af only a fork child skipping bookkeeping did.
  for mode in ["unrecorded-execve", "unrecorded-posix_spawn",
               "unrecorded-posix_spawn-chdir"]:
    test "descendant via " & mode & " from a thread that cannot record":
      if requireI686():
        var hostMode = mode
        var target = i686Sh
        if mode.endsWith("-chdir"):
          let dir = work / "chdir-unrecorded"
          createDir(dir)
          createSymlink(i686Sh, dir / "sh32-unrecorded")
          hostMode = mode & "=" & dir
          target = "./sh32-unrecorded"
        let dep = capture(@[host, hostMode, target, "-c",
          helper & " " & input])
        check helperRanMonitored(dep)
        check dep.completeness == mcIncomplete
        check lossDetails(dep).anyIt("uninjectable image" in it and
          "could not record it by name" in it)

  # --- system(3) and popen(3) of an i686 /bin/sh ------------------------
  #
  # glibc starts their `/bin/sh` through its internal posix_spawn, which no
  # exported hook sees, so before io-mon interposed system and popen the
  # shell ran unobserved and the capture was graded complete. The
  # shell `exec`s the monitored helper in its own pid, the shape the counting
  # signals cannot see.

  let shellSwap = compile("shell-swap", shellSwapSource)
  template shellSwapAvailable(): bool =
    ## True when shell-swap can make its namespace here; when the host
    ## refuses unprivileged user namespaces, an explicit skip, or a failure
    ## on a run that sets `IO_MON_TEST_REQUIRE_USERNS=1`
    ## (`skipOrRequireUserns`). The probe swaps the helper in as /bin/sh and
    ## runs it, so a pass also proves the bind mount works.
    let probe = run(shellSwap, @[helper, helper, input])
    checkpoint("shell-swap probe: " & $probe.code & " " & probe.output)
    if probe.code == ShellSwapRefused:
      skipOrRequireUserns("unprivileged user namespaces are unavailable: " &
        probe.output.strip())
      false
    else:
      require probe.code == 0
      true

  template swappedCapture(shell: string; argv: seq[string]): MonitorDepFile =
    ## `capture`, run in a namespace whose /bin/sh is `shell`.
    let captured = runCapture(argv, "", @[shellSwap, shell])
    check captured.code == 0
    require captured.ok
    captured.dep

  let shellCommand = helper & " " & input
  for mode in ["system", "popen"]:
    test "descendant via " & mode & ": /bin/sh is an i686 dynamic shell":
      if requireI686() and shellSwapAvailable():
        checkUninjectable(swappedCapture(i686Sh,
          @[host, mode, shellCommand]), "/bin/sh")

    test "descendant via " & mode & " from a thread that cannot record":
      if requireI686() and shellSwapAvailable():
        let dep = swappedCapture(i686Sh,
          @[host, "unrecorded-" & mode, shellCommand])
        check helperRanMonitored(dep)
        check dep.completeness == mcIncomplete
        check lossDetails(dep).anyIt("uninjectable image" in it and
          "could not record it by name" in it)

    test "control: " & mode & " of a 64-bit /bin/sh":
      # The host's own /bin/sh, then the 64-bit bash swapped in through the
      # same namespace the cases above use: neither may report a loss.
      withHostShell(@[host, mode, shellCommand]):
        checkComplete(captured)
      withHostShell(@[host, "unrecorded-" & mode, shellCommand]):
        checkComplete(captured)
      if shellSwapAvailable():
        let bash64 = findExe("bash")
        require elfClass(bash64) == 2
        checkComplete(swappedCapture(bash64, @[host, mode, shellCommand]))

  # --- #! script whose interpreter is the i686 shell ---------------------

  test "root: a #! script whose interpreter is the i686 shell":
    if requireI686():
      let script = scriptFor("script-i686", i686Sh)
      checkUninjectable(capture(@[script]), i686Sh)

  test "descendant via execve: a #! script whose interpreter is i686":
    if requireI686():
      let script = scriptFor("script-i686-exec", i686Sh)
      checkUninjectable(capture(@[host, "execve", script]), i686Sh)

  # --- static and static-pie ----------------------------------------------

  when i686Applicable:
    let staticExec = compile("static-exec", staticExecSource,
      @["-static", "-nostdlib", "-nostartfiles", "-fno-stack-protector",
        "-fno-pie", "-no-pie"])
    let staticPieExec = compile("static-pie-exec", staticExecSource,
      @["-static-pie", "-nostdlib", "-nostartfiles", "-fno-stack-protector",
        "-fPIE"])

    test "root: a static binary that execs a monitored helper":
      checkUninjectable(capture(@[staticExec, helper, input]), staticExec)

    test "root: a static-pie binary that execs a monitored helper":
      checkUninjectable(capture(@[staticPieExec, helper, input]),
        staticPieExec)

    test "descendant via execve: a static binary":
      checkUninjectable(capture(@[host, "execve", staticExec, helper, input]),
        staticExec)

    # --- execute-only (mode --x): the header cannot be read -------------
    #
    # The kernel runs it, but the classifier cannot inspect it, so the entry
    # is unverifiable and must be graded as a loss rather than assumed
    # monitored. As root (CAP_DAC_OVERRIDE) the header is readable and the
    # ordinary "statically linked" verdict names the same image, so the
    # check holds either way.
    let execOnly = work / "static-exec-xonly"
    copyFile(staticExec, execOnly)
    setFilePermissions(execOnly, {fpUserExec})

    test "root: an execute-only static binary":
      checkUninjectable(capture(@[execOnly, helper, input]), execOnly)

    test "descendant via execve: an execute-only static binary":
      checkUninjectable(capture(@[host, "execve", execOnly, helper, input]),
        execOnly)

    test "descendant via execvp PATH search: an execute-only static binary":
      let dir = work / "path-xonly"
      createDir(dir)
      copyFile(staticExec, dir / "xonly-static")
      setFilePermissions(dir / "xonly-static", {fpUserExec})
      checkUninjectable(capture(@[host, "execvp", "xonly-static", helper,
        input], extraPath = dir), dir / "xonly-static")

  # --- pidfd_spawn / pidfd_spawnp ------------------------------------------
  # glibc starts these through the internal __spawni, which no exported
  # posix_spawn hook reaches, so the shim interposes them itself.

  for mode in ["pidfd_spawn", "pidfd_spawn-null-fd"]:
    test "descendant via " & mode & ": an i686 dynamic shell":
      if requireI686():
        checkUninjectable(capture(@[host, mode, i686Sh, "-c",
          helper & " " & input]), i686Sh)

  template checkUninjectableUnnamed(depExpr: MonitorDepFile) =
    ## The entry could not be recorded by name (the calling thread is inside
    ## a hook), and is reported through the unnamed frame.
    let dep = depExpr
    check helperRanMonitored(dep)
    check dep.completeness == mcIncomplete
    check lossDetails(dep).anyIt("uninjectable image" in it and
      "could not record it by name" in it)

  test "descendant via unrecorded-pidfd_spawn from a thread that cannot record":
    if requireI686():
      checkUninjectableUnnamed(capture(@[host, "unrecorded-pidfd_spawn",
        i686Sh, "-c", helper & " " & input]))

  test "descendant via pidfd_spawnp PATH search: an i686 dynamic shell":
    if requireI686():
      let dir = work / "path-pidfd_spawnp"
      createDir(dir)
      createSymlink(i686Sh, dir / "sh32-pidfd_spawnp")
      checkUninjectable(capture(@[host, "pidfd_spawnp", "sh32-pidfd_spawnp",
        "-c", helper & " " & input], extraPath = dir),
        dir / "sh32-pidfd_spawnp")

  test "pidfd_spawn: a child started with an environment lacking LD_PRELOAD":
    # The shim adds the capture route to the child's environment, as it does
    # for posix_spawn, so the helper's read is recorded although the caller
    # passed an environment that names no shim.
    checkComplete(capture(@[host, "pidfd_spawn-bare-env", helper, input]))

  test "pidfd_spawn: the spawn is recorded with the child's pid":
    let dep = capture(@[host, "pidfd_spawn", helper, input])
    let spawns = dep.records.filterIt(it.kind == mrProcessSpawn and
      "pidfd_spawn" in it.detail)
    check spawns.len == 1
    if spawns.len == 1:
      check spawns[0].childOsPid > 0
      check dep.records.anyIt(it.kind == mrProcessStart and
        it.osPid == spawns[0].childOsPid)

  for mode in ["pidfd_spawn", "pidfd_spawnp", "pidfd_spawn-null-fd",
               "unrecorded-pidfd_spawn"]:
    test "control: " & mode & " of an ordinary 64-bit dynamic image":
      checkComplete(capture(@[host, mode, helper, input], extraPath =
        helper.parentDir))

  # --- wordexp --------------------------------------------------------------
  # glibc runs a command substitution as `/bin/sh -c`; the test binds the i686
  # shell over /bin/sh in private user and mount namespaces.

  for mode in ["wordexp-sh=", "unrecorded-wordexp-sh="]:
    test mode & ": a command substitution run by an i686 /bin/sh":
      if requireI686():
        let captured = runCapture(@[host, mode & i686Sh,
          "$(" & helper & " " & input & ")"], "")
        if captured.code == 5:
          skipOrRequireUserns("user and mount namespaces are unavailable " &
            "(the fixture exited 5)")
        else:
          check captured.code == 0
          require captured.ok
          if mode.startsWith("unrecorded"):
            checkUninjectableUnnamed(captured.dep)
          else:
            checkUninjectable(captured.dep, "/bin/sh")

  test "wordexp: a backquote command substitution under an i686 /bin/sh":
    if requireI686():
      let captured = runCapture(@[host, "wordexp-sh=" & i686Sh,
        "`" & helper & " " & input & "`"], "")
      if captured.code == 5:
        skipOrRequireUserns("user and mount namespaces are unavailable " &
          "(the fixture exited 5)")
      else:
        check captured.code == 0
        require captured.ok
        checkUninjectable(captured.dep, "/bin/sh")

  test "control: wordexp with no command substitution under an i686 /bin/sh":
    if requireI686():
      let captured = runCapture(@[host, "wordexp-sh=" & i686Sh, "~ $HOME x*"],
        "")
      if captured.code == 5:
        skipOrRequireUserns("user and mount namespaces are unavailable " &
          "(the fixture exited 5)")
      else:
        check captured.code == 0
        require captured.ok
        check lossDetails(captured.dep).len == 0

  test "control: WRDE_NOCMD under an i686 /bin/sh starts no shell":
    if requireI686():
      let captured = runCapture(@[host, "wordexp-nocmd-sh=" & i686Sh,
        "plain"], "")
      if captured.code == 5:
        skipOrRequireUserns("user and mount namespaces are unavailable " &
          "(the fixture exited 5)")
      else:
        check captured.code == 0
        require captured.ok
        check lossDetails(captured.dep).len == 0

  test "control: a command substitution run by the ordinary /bin/sh":
    # wordexp(3) starts the substitution's /bin/sh and reaps it inside the C
    # runtime, returning no status for it, so how that shell ended is not
    # known: exactly that one loss, recorded by the host that called
    # wordexp, and nothing about the image (the shell and the helper are
    # ordinary 64-bit images).
    withHostShell(@[host, "wordexp", "$(" & helper & " " & input & ")"]):
      let dep = captured
      describe(dep)
      check helperRanMonitored(dep)
      check dep.completeness == mcIncomplete
      let losses = dep.records.filterIt(it.kind == mrEventLoss)
      let hostStarts = dep.records.filterIt(it.kind == mrProcessStart and
        it.path.extractFilename == host.extractFilename)
      check losses.len == 1
      check hostStarts.len == 1
      if losses.len == 1 and hostStarts.len == 1:
        check losses[0].detail.startsWith("a monitored process was reaped " &
          "without its status: how it ended is not known")
        check losses[0].osPid == hostStarts[0].osPid

  test "control: WRDE_NOCMD under the ordinary /bin/sh reaps no shell":
    # With WRDE_NOCMD wordexp(3) starts no shell, so nothing is reaped out of
    # sight: plain words stay complete, and words that ask for a substitution
    # are refused (the host exits 30) without a loss.
    let plain = runCapture(@[host, "wordexp-nocmd", "plain"], "")
    check plain.code == 0
    require plain.ok
    check lossDetails(plain.dep).len == 0
    check plain.dep.completeness == mcComplete
    let refused = runCapture(@[host, "wordexp-nocmd",
      "$(" & helper & " " & input & ")"], "")
    check refused.code == 30
    require refused.ok
    check lossDetails(refused.dep).len == 0

  test "control: a command substitution /bin/sh runs itself":
    # The shell reaps its substitution's child through the wait family,
    # which the shim observes: the capture stays complete.
    withHostShell(@["/bin/sh", "-c",
        "x=$(" & helper & " " & input & ") && test -n \"$x\" || true"]):
      checkComplete(captured)

  # --- negative controls: no false loss ----------------------------------

  test "control: an ordinary 64-bit dynamic root":
    checkComplete(capture(@[helper, input]))

  test "control: posix_spawn of an ordinary 64-bit dynamic image":
    checkComplete(capture(@[host, "posix_spawn", helper, input]))

  test "control: a chdir file action before an ordinary 64-bit image":
    # The post-spawn re-check (the child's /proc exe and cwd) must not flag
    # an image the shim enters, whether or not the thread can record.
    #
    # The child is HELD: it stays alive until the host closes a pipe after
    # posix_spawn has returned, and so after the re-check. A child that has
    # already exited by then leaves both /proc links unreadable, and the shim
    # then fails closed by contract ("spawned image unverifiable"; see
    # `ct_linux_spawn_image_uninjectable`). An unheld helper exits fast
    # enough to lose that race on a loaded host (2 of 2 full runs at
    # b60947c), which made this control flaky. That false loss is a product
    # gap recorded in issues/2026-11-04-linux-posix-spawn-chdir-reports-a-
    # false-loss-when-the-child-exits-before-the-recheck.md; this control
    # grades the re-check of a live child, which is what it is for.
    let dir = work / "chdir-control"
    createDir(dir)
    createSymlink(heldHelper, dir / "helper64-chdir")
    checkComplete(capture(@[host, "posix_spawn-chdir-held=" & dir,
      "./helper64-chdir", input]))
    checkComplete(capture(@[host, "unrecorded-posix_spawn-chdir-held=" & dir,
      "./helper64-chdir", input]))

  test "a chdir file action before a child whose /proc entries are unreadable":
    # The fail-closed arm of the post-spawn re-check, made deterministic:
    # neither /proc/<child>/exe nor /proc/<child>/cwd can be read and the
    # name depends on the directory, so the entry cannot be verified and must
    # be graded as a loss. Exiting before the re-check is not something a
    # test can force (the re-check runs inside posix_spawn, before the caller
    # can reap), so this uses the other way to make both links unreadable:
    # exec of an image the caller may not read makes the child non-dumpable,
    # and the kernel then refuses its /proc links to a same-user process
    # without CAP_SYS_PTRACE. The image itself is an ordinary dynamic one
    # the shim enters, held alive across the re-check as in the control.
    if geteuid() == 0:
      checkpoint("skipped: root reads a non-dumpable child's /proc links")
      skip()
    else:
      let dir = work / "chdir-unreadable"
      createDir(dir)
      copyFile(heldHelper, dir / "helper64-xonly-chdir")
      setFilePermissions(dir / "helper64-xonly-chdir", {fpUserExec})
      let dep = capture(@[host, "posix_spawn-chdir-held=" & dir,
        "./helper64-xonly-chdir", input])
      check helperRanMonitored(dep)
      check dep.completeness == mcIncomplete
      check lossDetails(dep).anyIt("spawned image unverifiable" in it and
        "image=./helper64-xonly-chdir" in it)
      let unrecorded = capture(@[host, "unrecorded-posix_spawn-chdir-held=" &
        dir, "./helper64-xonly-chdir", input])
      check helperRanMonitored(unrecorded)
      check unrecorded.completeness == mcIncomplete
      check lossDetails(unrecorded).anyIt("uninjectable image" in it and
        "could not record it by name" in it)

  test "control: a #! script whose interpreter is a 64-bit shell":
    let bash64 = findExe("bash")
    checkpoint("64-bit shell: " & bash64)
    require bash64.len > 0
    require elfClass(bash64) == 2
    let script = scriptFor("script-64", bash64)
    checkComplete(capture(@[script]))
    checkComplete(capture(@[host, "execve", script]))

  test "control: ld.so run directly honours LD_PRELOAD":
    let patchelf = run("patchelf", @["--print-interpreter", helper])
    checkpoint(patchelf.output)
    require patchelf.code == 0
    let ldso = patchelf.output.strip()
    require fileExists(ldso)
    checkComplete(capture(@[ldso, helper, input]))

  test "control: execs that fail before a good one":
    checkComplete(capture(@[host, "fail-then-execve", work / "missing",
      helper, input]))
    let text = work / "not-elf-not-script"
    writeFile(text, "just some text\n")
    setFilePermissions(text, {fpUserRead, fpUserWrite, fpUserExec})
    checkComplete(capture(@[host, "fail-then-execve", text, helper, input]))

  # --- images the kernel runs in secure-execution mode --------------------
  #
  # A set-id image, an image with file capabilities, or any image exec'd by
  # a caller whose effective id is not its real one runs with AT_SECURE, and
  # the loader then drops the shim from LD_PRELOAD. Each image below gives up
  # what it gained and execs the monitored helper in the same pid, so the
  # helper's process-start balances the exec the caller recorded: without a
  # loss at the entry the capture grades complete. Every image is a copy the
  # test plants in a tmpfs of its own namespace; no set-id or capability
  # program of the host is ever run as a fixture.
  #
  # The cases need a user namespace with more ids than this user's own (an
  # exec changes ids only to an id other than the caller's), which secure-ns
  # maps from the user's subordinate ranges with newuidmap and newgidmap.
  # The set-gid cases and every control except caps-none need only a
  # subordinate gid range; they skip where there is none, or fail when
  # IO_MON_TEST_REQUIRE_USERNS=1. The set-uid, capability and elevated cases
  # need subordinate uids as well; they skip with the reason logged unless
  # IO_MON_TEST_REQUIRE_SUBORDINATE_UIDS=1, which the gate host that provides
  # them sets, and which makes them fail instead.
  #
  # Each case checks its premise as well as its verdict: no process-start
  # names the image (the shim really was dropped), and each control's does.

  let secureNs = compile("secure-ns", secureNsSource)
  let dropExec = compile("secure-img-source", dropExecSource)
  # Under /tmp, which every id in the namespace can reach; the namespace
  # mounts its tmpfs here, so the host directory stays empty.
  let secureMnt = "/tmp/io-mon-secure-exec-" & $getCurrentProcessId()
  removeDir(secureMnt)
  createDir(secureMnt)
  let secureImg = secureMnt / "secure-img"
  let secureShim = secureMnt / "shim.so"
  let secureHelper = secureMnt / "helper"
  let secureInput = secureMnt / "in.txt"
  const RequireSubUidsEnv = "IO_MON_TEST_REQUIRE_SUBORDINATE_UIDS"

  proc needsSubUids(kind: string): bool =
    kind in ["setuid", "caps", "caps-none", "plain+uids"]

  template secureNsAvailable(kind: string): bool =
    ## True when secure-ns can make the namespace `kind` needs; the probe
    ## runs the helper in it, so a pass also proves the copies are in place.
    let probeKind = if needsSubUids(kind): "plain+uids" else: "plain"
    let probe = run(secureNs, @[probeKind, secureMnt, dropExec, shimLib,
      helper, "--", secureHelper, secureInput])
    checkpoint("secure-ns probe (" & probeKind & "): " & $probe.code & " " &
      probe.output)
    if probe.code == SecureNsRefused:
      let why = "a user namespace with subordinate ids is unavailable: " &
        probe.output.strip()
      if not needsSubUids(kind):
        skipOrRequireUserns(why)
      elif getEnv(RequireSubUidsEnv) == "1":
        checkpoint(RequireSubUidsEnv & "=1: " & why)
        fail()
      else:
        checkpoint("skipped: " & why & " (" & RequireSubUidsEnv &
          " is not 1)")
        skip()
      false
    else:
      require probe.code == 0
      true

  template secureCapture(kind: string; argv: seq[string]): MonitorDepFile =
    ## TMPDIR is the namespace's MNT/tmp, which every id can reach: the
    ## consumer keeps the scratch the tree writes into under it.
    let captured = runCapture(argv, "", @[secureNs, kind, secureMnt,
      dropExec, shimLib, helper, "--"], @[("REPRO_MONITOR_SHIM_LIB",
      secureShim), ("TMPDIR", secureMnt / "tmp")])
    check captured.code == 0
    require captured.ok
    captured.dep

  proc secureHelperRan(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind == mrFileOpen and it.path == secureInput)

  proc secureImageStarted(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind == mrProcessStart and
      it.path.endsWith("/secure-img"))

  template checkSecure(depExpr: MonitorDepFile; reason: string) =
    let dep = depExpr
    check secureHelperRan(dep)
    check not secureImageStarted(dep)
    check dep.completeness == mcIncomplete
    let why = "a set-id or capability image runs without the monitor (" &
      reason & ")"
    checkpoint("expected a loss: " & why & " image=" & secureImg)
    check lossDetails(dep).anyIt("uninjectable image" in it and why in it and
      ("image=" & secureImg) in it)

  template checkSecureControl(depExpr: MonitorDepFile) =
    let dep = depExpr
    check secureHelperRan(dep)
    check secureImageStarted(dep)
    check lossDetails(dep).len == 0
    check dep.completeness == mcComplete

  proc secureArgv(route: string): seq[string] =
    if route == "root": @[secureImg, secureShim, secureHelper, secureInput]
    else: @[host, "preload:" & route, secureImg, secureHelper, secureInput]

  for (kind, reason) in [("setuid", "setuid"), ("setgid", "setgid"),
                         ("caps", "file capabilities")]:
    for route in ["root", "execve", "posix_spawn", "vfork-execve"]:
      test "secure execution via " & route & ": a " & kind & " image":
        if secureNsAvailable(kind):
          checkSecure(secureCapture(kind, secureArgv(route)), reason)

  test "secure execution: a caller whose effective uid is not its real one":
    # A plain image, exec'd after setresuid(r, 1, r): the kernel keeps the
    # caller's effective uid, which is not its real one.
    if secureNsAvailable("plain+uids"):
      checkSecure(secureCapture("plain+uids", secureArgv("elevate:execve")),
        "effective uid is not the real uid")

  for kind in ["plain", "own", "nosuid", "nnp", "caps-none"]:
    test "control: secure-ns " & kind & " image runs monitored":
      # plain: no bits; own: a set-uid image of the caller's own id changes
      # nothing; nosuid and nnp: the kernel ignores the set-gid bit;
      # caps-none: the second id with no capability.
      if secureNsAvailable(kind):
        checkSecureControl(secureCapture(kind, secureArgv("execve")))
        checkSecureControl(secureCapture(kind, secureArgv("root")))

  # --- seccomp: the check's calls never pass an exec silently --------------

  test "a seccomp filter that kills prctl: an ordinary exec runs monitored":
    # An ordinary image has nothing to exempt, so the check makes no prctl
    # (nor fstatfs) call: the filter is never hit.
    when defined(amd64):
      let seccompExec = compile("seccomp-exec", seccompExecSource)
      checkComplete(capture(@[seccompExec, "kill-prctl", helper, input]))
    else:
      checkpoint("skipped: the seccomp fixture's filter is for x86_64")
      skip()

  test "a seccomp filter that refuses fgetxattr: the exec is a loss":
    when defined(amd64):
      let seccompExec = compile("seccomp-exec", seccompExecSource)
      let dep = capture(@[seccompExec, "errno-fgetxattr", helper, input])
      check helperRanMonitored(dep)
      check dep.completeness == mcIncomplete
      let why = "secure execution could not be ruled out (the image's file " &
        "capabilities could not be read)"
      checkpoint("expected a loss: " & why & " image=" & helper)
      check lossDetails(dep).anyIt("uninjectable image" in it and why in it and
        ("image=" & helper) in it)
    else:
      checkpoint("skipped: the seccomp fixture's filter is for x86_64")
      skip()

  test "a seccomp filter that kills fgetxattr: the caller dies, a loss":
    when defined(amd64):
      let seccompExec = compile("seccomp-exec", seccompExecSource)
      let captured = runCapture(@[seccompExec, "kill-fgetxattr", helper,
        input], "")
      check captured.code != 0
      require captured.ok
      check not helperRanMonitored(captured.dep)
      check captured.dep.completeness == mcIncomplete
      check lossDetails(captured.dep).anyIt("died by SIGSYS" in it)
    else:
      checkpoint("skipped: the seccomp fixture's filter is for x86_64")
      skip()

  # --- the raw provider answers what the C runtime answers, on every ABI -----

  proc rawIoProbe(compiler: string; flags: seq[string]; name: string): string =
    result = work / name
    let source = rawIoProbeSource.multiReplace(
      ("@CLASSIFIER@", repoRoot / "src" / "io_mon" /
        "exec_image_injectability.h"),
      ("@RAW_IO@", repoRoot / "src" / "io_mon" / "hooks" /
        "linux_raw_file_io.h"))
    writeFile(result & ".c", source)
    let built = run(compiler, flags & @[result & ".c", "-o", result])
    checkpoint(built.output)
    require built.code == 0

  template checkRawIo(output: string; abi64Variants: bool) =
    checkpoint(output)
    let want = if abi64Variants: "fstat64=1 fstatfs64=1 id32=1"
               else: "fstat64=0 fstatfs64=0 id32=0"
    check want in output
    check "ids=1 nnp=1" in output
    var files, nosuidSeen: seq[string]
    for line in output.splitLines():
      if line.startsWith("file="):
        files.add line
        check "unreadable" notin line
        check "owner=1 regular=1 nosuid=1" in line
        check "caps=1" in line
        nosuidSeen.add line.split("libc-nosuid=")[1].split(' ')[0]
    check files.len == 3
    # Both answers occur, so the nosuid comparison is not vacuous.
    check "1" in nosuidSeen and "0" in nosuidSeen

  # A root-owned file, a file of the caller's on the work directory's mount,
  # and a procfs file (procfs is mounted nosuid).
  let rawIoFiles = @["/etc/passwd", input, "/proc/self/status"]

  test "the raw exec provider answers what the C runtime answers":
    let probe = rawIoProbe(cc, @["-Wall", "-Wextra", "-Werror",
      "-Wno-unused-function"],
      "raw-io-probe")
    let res = run(probe, rawIoFiles)
    check res.code == 0
    checkRawIo(res.output, defined(arm) or defined(i386))

  test "on 32-bit ARM the raw exec provider uses the 64-bit variants":
    # Built as Debian's armhf userland is (64-bit file offsets and time), so
    # struct stat and struct statfs are the 64-bit layouts and a call that
    # wrote the 32-bit kernel layout would disagree with the C runtime.
    when defined(linux) and defined(amd64):
      let armCc = getEnv("IO_MON_TEST_ARMHF_CC",
        findExe("io-mon-test-armhf-cc"))
      let qemu = getEnv("IO_MON_TEST_QEMU_ARM",
        findExe("io-mon-test-qemu-arm"))
      checkpoint("IO_MON_TEST_ARMHF_CC=" & armCc)
      checkpoint("IO_MON_TEST_QEMU_ARM=" & qemu)
      require armCc.len > 0 and fileExists(armCc)
      require qemu.len > 0 and fileExists(qemu)
      let probe = rawIoProbe(armCc, @["-O2", "-Wall", "-Wextra", "-Werror",
        "-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard",
        "-D_FILE_OFFSET_BITS=64", "-D_TIME_BITS=64", "-Wno-unused-function"],
        "raw-io-probe-armv7")
      let res = run(qemu, @[probe] & rawIoFiles)
      check res.code == 0
      checkRawIo(res.output, true)
    else:
      checkpoint("skipped: the armhf cross compiler and qemu-arm are " &
        "provisioned on x86_64-linux only")
      skip()

  removeDir(secureMnt)
  removeDir(work)
