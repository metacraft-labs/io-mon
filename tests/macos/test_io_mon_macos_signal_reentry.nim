## A signal handler never runs while the shim is working on its thread, so
## what the handler does is recorded, and nothing it does can hang the
## process, lose evidence silently or leave the shim's state behind (macOS).
##
## WHY. A signal may arrive while a hook is inside the shim: holding one of
## its table locks, inside a muted region (where hooks forward without
## recording), or inside an allocation. A handler run at that instant on the
## same thread re-enters the shim. Under Agent Harbor that is the normal case:
## bash's SIGCHLD handler calls `waitpid`, Agent Harbor's `waitpid`
## interposer calls `write`, and `write` reached the shim's `write` hook,
## which waited on the `fdLock` its own thread held, forever. A handler that
## leaves by `siglongjmp` would also abandon the lock, or the hook's record.
##
## Now the shim holds every asynchronous signal for the length of its own
## work on a thread (a locked section, a muted region, a hook's work after
## its forwarded call returns) and lets it in only while the forwarded call
## itself runs, or once the work is done. The handler then runs outside the
## shim, and its calls are recorded like any others. The shim also never
## allocates from the host's allocator, so a handler that interrupts the host
## inside `malloc` can make hooked calls, and the shim's thread-local state is
## instantiated when a thread starts, never first from a handler.
##
## WHAT IS GRADED. A C host program installs a handler that calls `write` (and
## more) and gets the signal delivered at chosen instants, through the one
## test-only export of a shim built with `-d:ioMonShimReentryTest`
## (`repro_test_raise_at_shim_site`): inside `pathForFd` (the read hook's
## `fdLock`), `removeFdPath` (the close hook's), `processSeq` (`recordLock`),
## a muted realpath, a muted forwarded call (opendir's), and the instant a
## hook's forwarded call has returned. The
## host's own `alarm(20)` turns a hang into a failure.
##
## - Under a lock, in a muted region or in a muted forwarded call: the host
##   exits 0, the handler's bytes are in its file, the handler's write is
##   recorded, and the capture is complete; a handler that `_exit`s or execs
##   from there does the same.
## - A handler that `siglongjmp`s out from under a lock leaves no lock held:
##   another thread's read afterwards completes and is recorded.
## - A handler that `siglongjmp`s out of a hook whose call has run but whose
##   record has not: the call's effect is there and the capture reports the
##   abandoned record as an event loss, never as complete.
## - A handler run while the host holds every malloc zone lock, on the main
##   thread, on a fresh pthread and on a dispatch worker: its writes, opens,
##   probes and renames complete and are recorded.
## - A read on an empty pipe is interrupted by a signal (EINTR), as it would
##   be unmonitored: the forwarded call never runs held.
## - A spawned child, and an image exec'd from inside a shim hold (a SIGTRAP
##   handler, which is never held, run in a muted region), start with the
##   mask they would have unmonitored, never the shim's hold; and a SIGTRAP
##   handler that jumps out of the shim's work leaves no hold behind.
## - The shim's private heap: its contracts and its re-entry, inherited-lock
##   and stuck-lock paths, through its own selftest from inside a host.
## - A SIGCHLD storm during reads on an unmodified shim never hangs and stays
##   complete.
##
## Mocks: none. Real programs, real shim, real files. The deterministic cases
## add one test-only export to the shim and nothing else.
##
## macOS-only; a no-op pass elsewhere.

import std/[os, unittest]

when defined(macosx):
  import std/[osproc, posix, sequtils, streams, strtabs, strutils]
  import io_mon
  import build_test_shim
  import macos_backend_toggle
  import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  testRunId = "io-mon-macos-signal-reentry"
  reentryDetail = "macos hook re-entered under a shim lock skipped evidence"
  abandonedDetail = "macos hook abandoned after its call and before its record"
  abandonedShimWorkDetail =
    "macos shim work abandoned by a jump out of a fault-signal handler"
  # The contention case: children per run and runs. Each child's exit raises
  # SIGCHLD while the host reads in a loop.
  hostDeadlineMs = 60_000
  contentionChildren = 400
  contentionRuns = 3

when defined(macosx):
  const hostSource = """
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* libsystem_malloc's own fork handlers: prepare takes every malloc zone's
 * locks, parent gives them back. Holding them is exactly the state of a
 * thread interrupted inside malloc. */
extern void _malloc_fork_prepare(void);
extern void _malloc_fork_parent(void);

static char tree_dir[3072];
static int out_fd = -1;
static volatile sig_atomic_t handled = 0;
static int end_in_handler = 0;   /* 1: _exit(0), 2: exec /usr/bin/true */
static sigjmp_buf jump_back;
typedef int (*arm_fn_global_t)(int, int);
static arm_fn_global_t arm_global;

/* The SIGCHLD handler stands in for bash's and the interposer under it: it
 * calls write(2), which the shim interposes, and reaps any child so the
 * contention case leaves no zombies. */
static void on_sigchld(int signo) {
  (void)signo;
  int saved = errno;
  int status;
  while (waitpid(-1, &status, WNOHANG) > 0) {}
  if (out_fd >= 0) (void)!write(out_fd, "h\n", 2);
  handled++;
  if (end_in_handler == 1) _exit(0);
  if (end_in_handler == 2) execl("/usr/bin/true", "true", (char *)NULL);
  errno = saved;
}

/* Writes, then leaves by siglongjmp. */
static void on_usr1_jump(int signo) {
  (void)signo;
  if (out_fd >= 0) (void)!write(out_fd, "h\n", 2);
  handled++;
  siglongjmp(jump_back, 1);
}

/* Async-signal-safe calls the shim interposes and records: a write to an
 * open file, a file created, written and closed, metadata probes, a rename,
 * a directory made and removed. */
static void on_usr1_calls(int signo) {
  (void)signo;
  int saved = errno;
  char a[4096], b[4096], d[4096], in[4096];
  snprintf(a, sizeof a, "%s/sig-new.txt", tree_dir);
  snprintf(b, sizeof b, "%s/sig-renamed.txt", tree_dir);
  snprintf(d, sizeof d, "%s/sig-dir", tree_dir);
  snprintf(in, sizeof in, "%s/input.txt", tree_dir);
  if (out_fd >= 0) (void)!write(out_fd, "h\n", 2);
  int fd = open(a, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) { (void)!write(fd, "n\n", 2); close(fd); }
  struct stat st;
  (void)stat(in, &st);
  (void)access(in, R_OK);
  (void)rename(a, b);
  (void)mkdir(d, 0755);
  (void)rmdir(d);
  handled++;
  errno = saved;
}

/* With every malloc zone locked, as an interrupted malloc would hold them,
 * deliver SIGUSR1 to this thread. Nothing here may allocate. */
static void signal_under_malloc_locks(void) {
  _malloc_fork_prepare();
  pthread_kill(pthread_self(), SIGUSR1);
  _malloc_fork_parent();
}

static void *thread_under_malloc_locks(void *unused) {
  (void)unused;
  signal_under_malloc_locks();
  return NULL;
}

/* A dispatch worker starts with every signal blocked and refuses
 * pthread_kill (ENOTSUP), so it lets SIGUSR1 in and the signal is sent to
 * the process while every other thread blocks it: the worker is the only
 * thread it can be delivered to. It is delivered on the worker's return from
 * kill(2); the spin (no allocation) only bounds a late delivery. */
static dispatch_semaphore_t gcd_done;
static void gcd_under_malloc_locks(void *unused) {
  (void)unused;
  sigset_t usr1;
  sigemptyset(&usr1);
  sigaddset(&usr1, SIGUSR1);
  pthread_sigmask(SIG_UNBLOCK, &usr1, NULL);
  _malloc_fork_prepare();
  kill(getpid(), SIGUSR1);
  for (long spin = 0; handled == 0 && spin < 100000000L; spin++) {}
  _malloc_fork_parent();
  dispatch_semaphore_signal(gcd_done);
}

/* jump-call on a worker thread that then returns: no later hook, exec or
 * exit of its own can report the abandoned record; the jump itself must. */
static char out2_path_global[4096];
static void *thread_jump_call(void *unused) {
  (void)unused;
  arm_fn_global_t arm = arm_global;
  int out2 = open(out2_path_global, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (out2 < 0) return (void *)1;
  if (sigsetjmp(jump_back, 1) == 0) {
    if (!arm(5, SIGUSR1)) return (void *)2;
    (void)write(out2, "w\n", 2);
    return (void *)3;          /* the handler jumps; reaching here is a failure */
  }
  close(out2);
  return NULL;
}

static void *thread_reads_second(void *unused) {
  (void)unused;
  char path[4096], buf[64];
  snprintf(path, sizeof path, "%s/second.txt", tree_dir);
  int fd = open(path, O_RDONLY);
  if (fd < 0) return (void *)1;
  ssize_t n = read(fd, buf, sizeof buf);
  close(fd);
  return n > 0 ? NULL : (void *)2;
}

/* The mask a child starts with: written by the child in print-mask mode. */
static int write_mask(const char *name) {
  char path[4096], text[32];
  sigset_t now;
  pthread_sigmask(SIG_SETMASK, NULL, &now);
  snprintf(path, sizeof path, "%s/%s", tree_dir, name);
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return 1;
  int n = snprintf(text, sizeof text, "%08x\n", (unsigned)now);
  (void)!write(fd, text, (size_t)n);
  close(fd);
  return 0;
}

static char self_path[4096];

/* Leaves the SIGTRAP handler by siglongjmp (back to a mask saved outside the
 * shim). */
static void on_trap_jump(int signo) {
  (void)signo;
  siglongjmp(jump_back, 1);
}

static int spawn_print_mask(void) {
  pid_t pid;
  char *child_argv[] = {self_path, tree_dir, "print-mask", NULL};
  extern char **environ;
  if (posix_spawn(&pid, self_path, NULL, NULL, child_argv, environ) != 0)
    return 9;
  int status;
  if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
      WEXITSTATUS(status) != 0)
    return 10;
  return 0;
}

/* Execs this program in print-mask mode from inside the SIGTRAP handler,
 * where the kernel has added SIGTRAP to the mask: unmonitored, the child
 * starts with the program's mask plus SIGTRAP. */
static void on_trap_exec(int signo) {
  (void)signo;
  execl(self_path, self_path, tree_dir, "print-mask", (char *)NULL);
  _exit(17);
}

/* blocking-read: SIGUSR2 interrupts a read(2) on an empty pipe. */
static pthread_t reader_thread;
static void on_usr2(int signo) { (void)signo; handled++; }
static void *interrupt_reader(void *unused) {
  (void)unused;
  usleep(200000);
  pthread_kill(reader_thread, SIGUSR2);
  return NULL;
}

typedef int (*arm_fn)(int, int);

static arm_fn arm_site(void) {
  return (arm_fn)dlsym(RTLD_DEFAULT, "repro_test_raise_at_shim_site");
}

static int install(int signo, void (*fn)(int)) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = fn;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  return sigaction(signo, &sa, NULL);
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  snprintf(tree_dir, sizeof tree_dir, "%s", argv[1]);
  snprintf(self_path, sizeof self_path, "%s", argv[0]);
  const char *mode = argv[2];
  if (strcmp(mode, "print-mask") == 0) return write_mask("child-mask.txt");
  char in_path[4096], out_path[4096], out2_path[4096];
  snprintf(in_path, sizeof in_path, "%s/input.txt", tree_dir);
  snprintf(out_path, sizeof out_path, "%s/handler-out.txt", tree_dir);
  snprintf(out2_path, sizeof out2_path, "%s/abandoned-out.txt", tree_dir);
  alarm(20);                   /* a hang kills the host: the case fails */

  if (install(SIGCHLD, on_sigchld) != 0) return 3;
  out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (out_fd < 0) return 4;
  int in_fd = open(in_path, O_RDONLY);
  if (in_fd < 0) return 5;
  char buf[64];
  arm_fn arm = arm_site();
  arm_global = arm;
  snprintf(out2_path_global, sizeof out2_path_global, "%s", out2_path);

  if (strcmp(mode, "read-exit") == 0) { end_in_handler = 1; mode = "read"; }
  if (strcmp(mode, "read-exec") == 0) { end_in_handler = 2; mode = "read"; }
  if (strcmp(mode, "seq-exec") == 0) {
    /* Raised while the next record's sequence number is taken (recordLock):
     * the read below records, so its processSeq is where the signal lands. */
    if (arm == NULL) return 6;
    end_in_handler = 2;
    if (!arm(3, SIGCHLD)) return 7;
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;
    return 14;                 /* the handler execs; reaching here is a failure */
  }
  if (strcmp(mode, "read") == 0 || strcmp(mode, "close") == 0) {
    if (arm == NULL) return 6;
    if (!arm(strcmp(mode, "read") == 0 ? 1 : 2, SIGCHLD)) return 7;
    if (strcmp(mode, "read") == 0) {
      if (read(in_fd, buf, sizeof buf) <= 0) return 8;
      close(in_fd);
    } else {
      close(in_fd);
    }
  } else if (strcmp(mode, "muted") == 0) {
    /* Raised inside the muted realpath that canonicalises a probed path. */
    if (arm == NULL) return 6;
    if (!arm(4, SIGCHLD)) return 7;
    struct stat st;
    if (stat(in_path, &st) != 0) return 8;
    close(in_fd);
  } else if (strcmp(mode, "blocking-read") == 0) {
    /* The forwarded read runs with the program's mask, so a signal
     * interrupts it as it would unmonitored (no SA_RESTART: EINTR). */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr2;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR2, &sa, NULL) != 0) return 3;
    int fds[2];
    if (pipe(fds) != 0) return 4;
    reader_thread = pthread_self();
    pthread_t t;
    if (pthread_create(&t, NULL, interrupt_reader, NULL) != 0) return 9;
    ssize_t n = read(fds[0], buf, sizeof buf);
    int err = errno;
    pthread_join(t, NULL);
    if (n != -1 || err != EINTR) return 18;
    (void)!write(out_fd, "h\n", 2);  /* the case's own write, recorded */
    close(fds[0]);
    close(fds[1]);
    close(in_fd);
  } else if (strcmp(mode, "muted-forward") == 0) {
    /* Raised inside the opendir hook's muted region, before the forwarded
     * opendir: the forwarded call must stay held, or the handler runs muted. */
    if (arm == NULL) return 6;
    if (!arm(6, SIGCHLD)) return 7;
    DIR *d = opendir(tree_dir);
    if (d == NULL) return 8;
    closedir(d);
    close(in_fd);
  } else if (strcmp(mode, "jump-lock") == 0) {
    /* The handler leaves by siglongjmp; the signal is raised under fdLock. */
    if (arm == NULL) return 6;
    if (install(SIGUSR1, on_usr1_jump) != 0) return 3;
    if (sigsetjmp(jump_back, 1) == 0) {
      if (!arm(1, SIGUSR1)) return 7;
      (void)read(in_fd, buf, sizeof buf);
      return 15;               /* the handler jumps; reaching here is a failure */
    }
    pthread_t t;
    void *r = (void *)3;
    if (pthread_create(&t, NULL, thread_reads_second, NULL) != 0) return 9;
    pthread_join(t, &r);
    if (r != NULL) return 16;
    close(in_fd);
  } else if (strcmp(mode, "jump-call") == 0) {
    /* The handler leaves by siglongjmp the instant the forwarded write has
     * returned, before the hook records it. */
    if (arm == NULL) return 6;
    if (install(SIGUSR1, on_usr1_jump) != 0) return 3;
    int out2 = open(out2_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out2 < 0) return 4;
    if (sigsetjmp(jump_back, 1) == 0) {
      if (!arm(5, SIGUSR1)) return 7;
      (void)write(out2, "w\n", 2);
      return 15;
    }
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;   /* the next hook */
    close(in_fd);
    close(out2);
  } else if (strcmp(mode, "jump-call-thread") == 0) {
    if (arm == NULL) return 6;
    if (install(SIGUSR1, on_usr1_jump) != 0) return 3;
    pthread_t t;
    void *r = (void *)9;
    if (pthread_create(&t, NULL, thread_jump_call, NULL) != 0) return 9;
    pthread_join(t, &r);
    if (r != NULL) return 16;
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;
    close(in_fd);
  } else if (strcmp(mode, "malloc-main") == 0 ||
             strcmp(mode, "malloc-thread") == 0 ||
             strcmp(mode, "malloc-gcd") == 0) {
    if (install(SIGUSR1, on_usr1_calls) != 0) return 3;
    if (strcmp(mode, "malloc-main") == 0) {
      signal_under_malloc_locks();
    } else if (strcmp(mode, "malloc-thread") == 0) {
      pthread_t t;
      if (pthread_create(&t, NULL, thread_under_malloc_locks, NULL) != 0)
        return 9;
      pthread_join(t, NULL);
    } else {
      sigset_t usr1;
      sigemptyset(&usr1);
      sigaddset(&usr1, SIGUSR1);
      pthread_sigmask(SIG_BLOCK, &usr1, NULL);
      gcd_done = dispatch_semaphore_create(0);
      dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), NULL,
                       gcd_under_malloc_locks);
      dispatch_semaphore_wait(gcd_done, DISPATCH_TIME_FOREVER);
    }
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;
    close(in_fd);
  } else if (strcmp(mode, "spawn-mask") == 0 ||
             strcmp(mode, "trap-exec-muted") == 0) {
    /* The program's own mask carries a marker (SIGUSR2), so "the child got
     * the program's mask" and "the child got the shim's hold" differ. */
    sigset_t marker;
    sigemptyset(&marker);
    sigaddset(&marker, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &marker, NULL);
    if (write_mask("parent-mask.txt") != 0) return 4;
    handled++;
    if (strcmp(mode, "spawn-mask") == 0) {
      signal(SIGCHLD, SIG_DFL);  /* the waitpid below reaps the child */
      int rc = spawn_print_mask();
      if (rc != 0) return rc;
    } else {
      /* SIGTRAP is never held, so its handler runs inside the muted realpath
       * and execs from there, with the shim's hold open on this thread. */
      if (arm == NULL) return 6;
      struct sigaction sa;
      memset(&sa, 0, sizeof sa);
      sa.sa_handler = on_trap_exec;
      sigemptyset(&sa.sa_mask);
      sa.sa_flags = 0;
      if (sigaction(SIGTRAP, &sa, NULL) != 0) return 3;
      if (!arm(4, SIGTRAP)) return 7;
      struct stat st;
      (void)stat(in_path, &st);
      return 15;               /* the handler execs; reaching here is a failure */
    }
    close(in_fd);
  } else if (strcmp(mode, "trap-jump-muted") == 0) {
    /* A SIGTRAP handler (never held) runs inside the muted realpath, where
     * this thread has a hold open, and leaves by siglongjmp. Afterwards the
     * program's mask must be its own, and a spawned child's too. */
    if (arm == NULL) return 6;
    signal(SIGCHLD, SIG_DFL);
    sigset_t marker;
    sigemptyset(&marker);
    sigaddset(&marker, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &marker, NULL);
    if (write_mask("parent-mask.txt") != 0) return 4;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_trap_jump;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTRAP, &sa, NULL) != 0) return 3;
    if (sigsetjmp(jump_back, 1) == 0) {
      if (!arm(4, SIGTRAP)) return 7;
      struct stat st;
      (void)stat(in_path, &st);
      return 15;               /* the handler jumps; reaching here is a failure */
    }
    handled++;
    int rc = spawn_print_mask();
    if (rc != 0) return rc;
    if (write_mask("parent-mask-after.txt") != 0) return 4;
    (void)!write(out_fd, "h\n", 2);
    close(in_fd);
  } else if (strcmp(mode, "heap-selftest") == 0) {
    int (*selftest)(void) =
      (int (*)(void))dlsym(RTLD_DEFAULT, "repro_macos_private_heap_selftest");
    if (selftest == NULL) return 6;
    int failed = selftest();
    if (failed != 0) { fprintf(stderr, "selftest check %d failed\n", failed); return 20; }
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;
    close(in_fd);
    raise(SIGCHLD);
  } else if (strcmp(mode, "control") == 0) {
    raise(SIGCHLD);            /* outside any shim work */
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;
    close(in_fd);
  } else if (strcmp(mode, "contention") == 0) {
    int children = argc > 3 ? atoi(argv[3]) : 100;
    for (int i = 0; i < children; i++) {
      pid_t pid = fork();
      if (pid == 0) _exit(0);
      if (pid < 0) return 9;
      for (int j = 0; j < 200; j++) {
        if (lseek(in_fd, 0, SEEK_SET) < 0) return 10;
        if (read(in_fd, buf, sizeof buf) <= 0) return 11;
      }
    }
    while (wait(NULL) > 0) {}
    close(in_fd);
    if (handled == 0) return 12;
  } else {
    return 2;
  }
  close(out_fd);
  if (handled == 0) return 13;
  return 0;
}
"""

  type Fixture = object
    work, host, shim: string

  proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
      tuple[output: string; code: int] =
    ## A host that outlives `hostDeadlineMs` is killed and reported as -9:
    ## the host's own `alarm` cannot end it when the shim wrongly holds
    ## SIGALRM over a blocking call, and the case must fail, not stall.
    let p = startProcess(cmd, args = args, env = env,
      options = {poStdErrToStdOut, poUsePath})
    var code = p.waitForExit(hostDeadlineMs)
    if p.running:
      p.kill()
      discard p.waitForExit()
      code = -9
    let output = p.outputStream.readAll()
    p.close()
    (output, code)

  proc cc(src, outBin: string) =
    let built = run(getEnv("CC", "cc"), @["-arch", "arm64", "-O0", src, "-o",
      outBin])
    checkpoint(built.output)
    doAssert built.code == 0, "cc failed: " & src

  proc setUpFixture(tag: string; shimFlags: openArray[string] = []): Fixture =
    result.work = expandFilename(getTempDir()) /
      ("io-mon-macos-signal-reentry-" & tag & "-" & $getCurrentProcessId())
    removeDir(result.work)
    createDir(result.work)
    result.shim =
      if shimFlags.len == 0: buildPrivateMacosShim(repoRoot)
      else: buildPrivateMacosShimWithFlags(repoRoot, shimFlags)
    result.host = result.work / "reentry-host"
    writeFile(result.host & ".c", hostSource)
    cc(result.host & ".c", result.host)

  type Outcome = object
    hostCode: int
    handlerBytes, abandonedBytes: string
    parentMask, childMask, parentMaskAfter: string
    readRecorded, secondReadRecorded: bool
    handlerWriteRecorded, abandonedWriteRecorded: bool
    handlerCallsRecorded: bool
    reentryLoss, abandonedLoss, abandonedShimWorkLoss: bool
    complete: bool

  proc capture(f: Fixture; tag, mode: string; extra: seq[string] = @[]):
      Outcome =
    let tree = f.work / ("tree-" & tag)
    removeDir(tree)
    createDir(tree)
    writeFile(tree / "input.txt", "reentry input\n")
    writeFile(tree / "second.txt", "second input\n")
    let fragmentDir = tree / "frags"
    createDir(fragmentDir)
    var env = unmonitoredEnv()
    env.del("CT_SANDBOX_TOOLS_DIR")
    env["DYLD_INSERT_LIBRARIES"] = f.shim
    env["REPRO_MONITOR_SHIM_LIB"] = f.shim
    env["REPRO_MONITOR_FRAGMENT_DIR"] = fragmentDir
    env["REPRO_MONITOR_SESSION"] = testRunId
    applyMacosBackendToggle(env, "both")
    let host = run(f.host, @[tree, mode] & extra, env)
    checkpoint(tag & ": host exit " & $host.code & ": " & host.output)
    result.hostCode = host.code
    proc bytesOf(name: string): string =
      if fileExists(tree / name): readFile(tree / name) else: ""
    result.handlerBytes = bytesOf("handler-out.txt")
    result.abandonedBytes = bytesOf("abandoned-out.txt")
    result.parentMask = bytesOf("parent-mask.txt")
    result.childMask = bytesOf("child-mask.txt")
    result.parentMaskAfter = bytesOf("parent-mask-after.txt")
    let depfile = tree / "cap.iomon"
    discard mergeFragments(fragmentDir, depfile, currentRunId = testRunId)
    let dep = readMonitorDepFile(depfile)
    proc wrote(name: string): bool =
      dep.records.anyIt(it.kind == mrFileWrite and it.path == tree / name)
    proc read(name: string): bool =
      dep.records.anyIt(it.kind == mrFileRead and it.path == tree / name)
    result.readRecorded = read("input.txt")
    result.secondReadRecorded = read("second.txt")
    result.handlerWriteRecorded = wrote("handler-out.txt")
    result.abandonedWriteRecorded = wrote("abandoned-out.txt")
    # The handler's other calls: the created file's write, under either name
    # (the rename may be recorded against the old or the new name).
    result.handlerCallsRecorded = wrote("sig-new.txt") or wrote("sig-renamed.txt")
    result.reentryLoss = dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(reentryDetail))
    result.abandonedLoss = dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(abandonedDetail))
    result.abandonedShimWorkLoss = dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(abandonedShimWorkDetail))
    result.complete = dep.completeness == mcComplete
    for r in dep.records:
      if r.kind == mrEventLoss:
        checkpoint(tag & ": event-loss " & r.detail)
    checkpoint(tag & ": read recorded " & $result.readRecorded &
      ", handler write recorded " & $result.handlerWriteRecorded &
      ", re-entry loss " & $result.reentryLoss & ", abandoned loss " &
      $result.abandonedLoss & ", completeness " & $dep.completeness)
    removeDir(tree)

  template checkHandlerRecorded(o: Outcome) =
    ## The handler ran outside the shim: its write is a real, recorded write
    ## and nothing was skipped. (A template, so its checks fail the case;
    ## `o` is evaluated once.)
    let outcome = o
    check outcome.hostCode == 0
    check outcome.handlerBytes == "h\n"
    check outcome.handlerWriteRecorded
    check not outcome.reentryLoss
    check outcome.complete

suite "io-mon macOS shim: a signal handler never runs inside the shim":
  when defined(macosx):
    test "t_signal_handler_write_under_the_read_hooks_fd_lock_is_recorded":
      let f = setUpFixture("read", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "read", "read")
      checkHandlerRecorded(o)
      check o.readRecorded
      removeDir(f.work)

    test "t_signal_handler_write_under_the_close_hooks_fd_lock_is_recorded":
      let f = setUpFixture("close", ["-d:ioMonShimReentryTest"])
      checkHandlerRecorded(capture(f, "close", "close"))
      removeDir(f.work)

    test "t_signal_handler_that_ends_the_image_under_a_lock_is_recorded":
      ## The handler writes and then `_exit`s, or execs, once the read hook
      ## has finished with the lock it was raised under.
      let f = setUpFixture("ending", ["-d:ioMonShimReentryTest"])
      for mode in ["read-exit", "read-exec"]:
        checkHandlerRecorded(capture(f, mode, mode))
      removeDir(f.work)

    test "t_signal_handler_exec_under_the_record_lock_is_recorded":
      ## Raised inside `processSeq`, which holds `recordLock`; the handler
      ## execs once the record is taken.
      let f = setUpFixture("seqexec", ["-d:ioMonShimReentryTest"])
      checkHandlerRecorded(capture(f, "seq-exec", "seq-exec"))
      removeDir(f.work)

    test "t_signal_handler_write_inside_a_muted_region_is_recorded":
      ## Raised inside the muted realpath that canonicalises a probed path,
      ## where a hook forwards without recording.
      let f = setUpFixture("muted", ["-d:ioMonShimReentryTest"])
      checkHandlerRecorded(capture(f, "muted", "muted"))
      removeDir(f.work)

    test "t_signal_handler_write_inside_a_muted_forwarded_call_is_recorded":
      ## Raised inside the opendir hook's muted region just before its
      ## forwarded call: the call runs held, and the handler after it.
      let f = setUpFixture("mutedfwd", ["-d:ioMonShimReentryTest"])
      checkHandlerRecorded(capture(f, "muted-forward", "muted-forward"))
      removeDir(f.work)

    test "t_a_blocking_call_is_interrupted_by_a_signal_as_unmonitored":
      ## The shim holds signals around its own work, never around the
      ## forwarded call: a read on an empty pipe returns EINTR when another
      ## thread signals the reader (a hold over the call would leave it
      ## blocked until the host's alarm kills it).
      let f = setUpFixture("blockread")
      checkHandlerRecorded(capture(f, "blockread", "blocking-read"))
      removeDir(f.work)

    test "t_a_signal_raised_under_a_lock_whose_handler_jumps_leaves_no_lock_held":
      ## Raised while the read hook holds `fdLock`; the handler leaves by
      ## `siglongjmp`. The signal is held until the shim's work ends, so the
      ## jump never leaves from under the lock, and another thread's read
      ## afterwards takes the same lock, completes and is recorded. (Before
      ## the hold, this jump left the lock held and that read hung.)
      let f = setUpFixture("jumplock", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "jump-lock", "jump-lock")
      checkHandlerRecorded(o)
      check o.secondReadRecorded
      removeDir(f.work)

    test "t_signal_handler_longjmp_after_a_call_reports_its_record_lost":
      ## The handler leaves by `siglongjmp` the instant the forwarded write
      ## has returned and before the hook records it. The write happened, so
      ## the capture must not be complete without it.
      ## On the main thread, and on a worker thread that then returns, so no
      ## later hook, exec or exit of that thread could report it instead.
      let f = setUpFixture("jumpcall", ["-d:ioMonShimReentryTest"])
      for mode in ["jump-call", "jump-call-thread"]:
        let o = capture(f, mode, mode)
        check o.hostCode == 0
        check o.abandonedBytes == "w\n"
        check o.handlerWriteRecorded
        check o.abandonedWriteRecorded or o.abandonedLoss
        check not (o.complete and not o.abandonedWriteRecorded)
      removeDir(f.work)

    test "t_signal_handler_interrupting_malloc_makes_recorded_calls":
      ## The host holds every malloc zone lock, as a thread interrupted inside
      ## malloc would, when the signal arrives: on the main thread, on a fresh
      ## pthread (whose first shim entry is the handler's), and on a dispatch
      ## worker thread.
      let f = setUpFixture("malloc")
      for mode in ["malloc-main", "malloc-thread", "malloc-gcd"]:
        let o = capture(f, mode, mode)
        checkHandlerRecorded(o)
        check o.handlerCallsRecorded
        check o.readRecorded
      removeDir(f.work)

    test "t_a_spawned_child_starts_with_the_programs_own_mask":
      ## The shim holds signals around its record of the spawn, never around
      ## the spawn itself: the child's mask is the program's, marker included.
      let f = setUpFixture("spawnmask")
      let o = capture(f, "spawnmask", "spawn-mask")
      check o.hostCode == 0
      check o.parentMask.len > 0
      check o.childMask == o.parentMask
      removeDir(f.work)

    test "t_an_exec_from_inside_a_shim_hold_starts_the_image_unheld":
      ## A synchronous signal is never held, so a SIGTRAP handler can run
      ## inside a muted region, where this thread has a hold open, and exec
      ## from there. The new image starts with the mask it would have
      ## unmonitored: the program's own, plus SIGTRAP, which the kernel
      ## blocks while its handler runs; none of the shim's hold.
      let f = setUpFixture("trapexec", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "trapexec", "trap-exec-muted")
      check o.hostCode == 0
      check o.parentMask.len > 0
      check o.childMask.len > 0
      if o.parentMask.len > 0 and o.childMask.len > 0:
        let parent = parseHexInt(o.parentMask.strip())
        let child = parseHexInt(o.childMask.strip())
        check child == (parent or (1 shl (int(SIGTRAP) - 1)))
      removeDir(f.work)

    test "t_a_fault_handler_jumping_out_of_shim_work_leaves_no_hold":
      ## A SIGTRAP handler runs inside a muted region (a hold is open) and
      ## leaves by siglongjmp. The shim's holds end with the jump: the
      ## program's mask afterwards is its own, a child it then spawns starts
      ## with that mask (not every signal blocked), its later calls are
      ## recorded, and the abandoned shim work is reported.
      let f = setUpFixture("trapjump", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "trapjump", "trap-jump-muted")
      check o.hostCode == 0
      check o.parentMask.len > 0
      check o.parentMaskAfter == o.parentMask
      check o.childMask == o.parentMask
      check o.handlerWriteRecorded
      check o.abandonedShimWorkLoss
      check not o.complete
      removeDir(f.work)

    test "t_private_heap_selftest_passes_inside_a_host":
      ## The shim's own heap: the malloc/calloc/realloc/free contracts and the
      ## paths a host reaches only by accident (re-entry, a lock inherited
      ## from a vanished thread, a hold that never ends).
      # The self-test is exported only by a test-only build: it reclaims the
      # heap's locks, which a shipped shim must not let a program do.
      let f = setUpFixture("heap", ["-d:ioMonPrivateHeapSelftest"])
      let o = capture(f, "heap", "heap-selftest")
      checkHandlerRecorded(o)
      check o.readRecorded
      removeDir(f.work)

    test "t_signal_handler_write_outside_any_shim_work_is_recorded":
      ## The control: the same handler raised by the host itself.
      let f = setUpFixture("control", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "control", "control")
      checkHandlerRecorded(o)
      check o.readRecorded
      removeDir(f.work)

    test "t_sigchld_storm_during_reads_never_hangs_and_stays_complete":
      ## An unmodified shim. Children exit while the host reads in a loop, so
      ## SIGCHLD lands at every point of the read hook. No run may hang, and
      ## every run is complete. (Before the re-entry guard all three runs hung,
      ## measured on an Apple-silicon macOS host, macOS 26.5.1.)
      let f = setUpFixture("storm")
      for attempt in 0 ..< contentionRuns:
        let o = capture(f, "storm-" & $attempt, "contention",
          @[$contentionChildren])
        check o.hostCode == 0
        check o.handlerBytes.len > 0
        check o.readRecorded
        check o.handlerWriteRecorded
        check not o.reentryLoss
        check o.complete
      removeDir(f.work)
  else:
    test "the macOS signal re-entry test is macOS-only (no-op here)":
      check true
