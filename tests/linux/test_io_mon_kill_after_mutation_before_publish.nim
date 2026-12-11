## Linux: a process killed after a hooked call returns in the kernel and before
## the shim publishes its record must not leave the capture `mcComplete`.
##
## THE PROPERTY. `docs/contributors/event-transport-and-loss-freedom.md` §2: a
## kill after the call and before publication is a loss the route must detect
## (LF-1, "no silent drop"), and LF-7 (§7) says how: each hooked thread holds an
## in-flight word in consumer-owned memory, set before the real call and
## cleared after the call's record is published, and the final merge grades a
## word a dead producer left set as event loss. `docs/contributors/
## architecture.md`: "Every uncertainty downgrades to `mcIncomplete`."
##
## WHAT THIS TEST PROVOKES. The monitored root forks a child it traces with
## `ptrace` and stops at a chosen syscall stop, then `SIGKILL`s it there. A
## syscall-exit stop is the deterministic form of the window: the kernel has
## done the call, the process dies before it returns to user space, and user
## space is where the shim publishes. Each element the child loses is new: the
## files are created by the test before the capture, so nothing earlier in the
## capture names the lost record.
##
##   * unlink: the child `unlink`s a file and is killed at the syscall-exit of
##     the `unlink`/`unlinkat` that removed it. The mutation is done and
##     unrecorded.
##   * a second thread: the child `read`s a file while a second thread waits
##     for the bytes; the reading thread is held at the `read`'s syscall-exit
##     until the second thread has written what it read to another file, and
##     the process is killed then. The data was acted on; its read is
##     unrecorded.
##   * a second process through a shared mapping: the child `read`s a file into
##     a `MAP_SHARED` page it shares with the root, and is killed at the
##     `read`'s syscall-exit; the root, which survives, reads the page.
##   * `sendfile` into a pipe: the child `sendfile`s a file into a pipe and is
##     killed at the `sendfile`'s syscall-exit; the root reads the pipe.
##
## Each capture must record the lost element or be `mcIncomplete`, and with the
## in-flight word it is `mcIncomplete` with the "monitored call in flight at
## producer death" loss.
##
## CONTROLS. The unlink child resumed instead of killed: the mutation is
## recorded and the capture is `mcComplete`, so the tracer neither hides the
## record nor downgrades the capture by itself. And a child killed with no
## hooked call in flight (at the syscall-entry of `umask`, which the shim does
## not hook, after its `unlink` returned): the capture stays `mcComplete` and
## has no in-flight loss, so a death by a signal is not by itself a loss.
## And a process that exits while one thread waits in `syscall(SYS_futex)`
## and another is blocked in a repeat read of a pipe: neither call can publish
## an element, so neither holds a word, and the capture stays `mcComplete`.
##
## THE FILE TRANSPORT. On the pure-file baseline
## (`REPRO_MONITOR_DEP_SHM_DISABLE`, event-transport-and-loss-freedom.md §4.2)
## the shim batches a thread's records before they reach its fragment file,
## and the thread's batch word stays set while the batch holds a record the
## fragment does not. There the unlink child killed at the syscall-exit must
## downgrade too. So must a freshly exec'd process that `unlink`s and then
## `SIGKILL`s itself: its main thread batches, so the record is still in the
## batch when it dies. (The traced children above are fork children, whose
## writer flushes every record.) The same process on the set route is a
## control: its record was published before the kill, so it stays
## `mcComplete`.
##
## NO MOCKS. The real CLI and shim; `ptrace` only chooses the instant of a real
## `SIGKILL`. `PTRACE_GET_SYSCALL_INFO` keeps the tracer free of
## architecture-specific registers.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  inFlightLoss = "monitored call in flight at producer death"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const tracerSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* argv: tracer <mode> <victim> [<out>]
 *   resume       the child unlinks <victim> and runs to its end
 *   kill         killed at the syscall-exit of the unlink that removed <victim>
 *   idle         unlinks <victim>, then killed at the syscall-entry of umask(2)
 *   thread-read  reads <victim> while a second thread waits for the bytes and
 *                writes them to <out>; the reading thread is held at the read's
 *                syscall-exit, and the process killed once the second thread
 *                reaches umask(2) after its writes
 *   shared-read  reads <victim> into a MAP_SHARED page; killed at the read's
 *                syscall-exit; the tracer then prints the page
 *   sendfile     sendfiles <victim> into a pipe; killed at the sendfile's
 *                syscall-exit; the tracer then prints what the pipe holds
 *   self-kill    no tracing: the child execs this program as `self-killer`,
 *                which unlinks <victim> and SIGKILLs itself; the fresh image's
 *                main thread keeps its records in its batch until a flush,
 *                and none comes before the kill
 *   parked       no tracing: one thread waits in syscall(SYS_futex), another
 *                is blocked in a repeat read of a pipe; the main thread then
 *                unlinks <victim> and exits, which ends both */

static char *g_buf;
static const char *g_out;
static int g_pipe[2] = {-1, -1};

static int g_futex_word;
static int g_park_pipe[2] = {-1, -1};
static volatile pid_t g_futex_tid, g_pipe_tid;
static volatile int g_pipe_first_done;

static void *futex_parker(void *arg) {
  (void)arg;
  g_futex_tid = (pid_t)syscall(SYS_gettid);
  for (;;) syscall(SYS_futex, &g_futex_word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
  return NULL;
}

static void *pipe_parker(void *arg) {
  (void)arg;
  char c;
  g_pipe_tid = (pid_t)syscall(SYS_gettid);
  if (read(g_park_pipe[0], &c, 1) != 1) _exit(31);  /* the first read classifies the pipe */
  g_pipe_first_done = 1;
  for (;;) if (read(g_park_pipe[0], &c, 1) <= 0) _exit(32);  /* a repeat read blocks */
  return NULL;
}

/* Whether thread `tid` of this process is blocked in system call `nr`. */
static int blocked_in(pid_t tid, long nr) {
  char path[64], text[256];
  snprintf(path, sizeof path, "/proc/self/task/%d/syscall", (int)tid);
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  ssize_t n = read(fd, text, sizeof text - 1);
  close(fd);
  if (n <= 0 || text[0] < '0' || text[0] > '9') return 0;  /* "running", "-1 ..." */
  text[n] = 0;
  return strtol(text, NULL, 10) == nr;
}

static void *consumer(void *arg) {
  (void)arg;
  while (memchr((const void *)g_buf, '\n', 255) == NULL) { }
  int fd = open(g_out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    if (write(fd, g_buf, strlen(g_buf)) < 0) perror("consumer write");
    close(fd);
  }
  umask(022);     /* the tracer parks this thread here: no hooked call of it is in flight */
  for (;;) pause();
  return NULL;
}

static void child_main(const char *mode, const char *victim, char *shared) {
  if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) { perror("traceme"); _exit(10); }
  raise(SIGSTOP);
  if (!strcmp(mode, "resume") || !strcmp(mode, "kill") || !strcmp(mode, "idle")) {
    if (unlink(victim) != 0) { perror("unlink"); _exit(11); }
    if (!strcmp(mode, "idle")) umask(022);
    _exit(0);
  }
  int fd = open(victim, O_RDONLY);
  if (fd < 0) { perror("open"); _exit(11); }
  if (!strcmp(mode, "thread-read")) {
    static char buf[256];
    pthread_t t;
    g_buf = buf;
    if (pthread_create(&t, NULL, consumer, NULL) != 0) _exit(12);
    if (read(fd, buf, sizeof buf - 1) <= 0) _exit(13);
    pthread_join(t, NULL);
    _exit(0);
  }
  if (!strcmp(mode, "shared-read")) {
    if (read(fd, shared, 255) <= 0) _exit(13);
    _exit(0);
  }
  if (!strcmp(mode, "sendfile")) {
    if (sendfile(g_pipe[1], fd, NULL, 255) <= 0) _exit(13);
    _exit(0);
  }
  _exit(64);
}

static int is_unlink(long nr) {
#ifdef SYS_unlink
  if (nr == SYS_unlink) return 1;
#endif
  return nr == SYS_unlinkat;
}

/* Whether descriptor `fd` of process `pid` names `victim`. */
static int fd_is(pid_t pid, long fd, const char *victim) {
  char link[64], target[PATH_MAX];
  snprintf(link, sizeof link, "/proc/%d/fd/%ld", (int)pid, fd);
  ssize_t n = readlink(link, target, sizeof target - 1);
  if (n <= 0) return 0;
  target[n] = 0;
  return strcmp(target, victim) == 0;
}

#define MAX_THREADS 8
static pid_t tids[MAX_THREADS];
static long last_nr[MAX_THREADS];
static int victim_call[MAX_THREADS];
static int nthreads;

static int slot_of(pid_t tid, int add) {
  for (int i = 0; i < nthreads; i++) if (tids[i] == tid) return i;
  if (!add || nthreads == MAX_THREADS) return -1;
  tids[nthreads] = tid; last_nr[nthreads] = -1; victim_call[nthreads] = 0;
  return nthreads++;
}

int main(int argc, char **argv) {
  pid_t pid;
  int st = 0, final_st = 0, killed = 0, main_held = 0, consumer_parked = 0;
  if (argc < 3) { fprintf(stderr, "usage\n"); return 64; }
  const char *mode = argv[1];
  if (!strcmp(mode, "self-killer")) {
    if (unlink(argv[2]) != 0) { perror("unlink"); return 11; }
    kill(getpid(), SIGKILL);
    return 12;
  }
  if (!strcmp(mode, "self-kill")) {
    pid = fork();
    if (pid < 0) { perror("fork"); return 5; }
    if (pid == 0) {
      execl("/proc/self/exe", argv[0], "self-killer", argv[2], (char *)NULL);
      _exit(13);
    }
    if (waitpid(pid, &st, 0) != pid) { perror("waitpid"); return 9; }
    killed = WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL;
    printf("killed=%d exited=%d status=%d\n", killed, WIFEXITED(st),
           WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
    return killed ? 0 : 20;
  }
  if (!strcmp(mode, "parked")) {
    pthread_t a, b;
    if (pipe(g_park_pipe) != 0) { perror("pipe"); return 4; }
    if (pthread_create(&a, NULL, futex_parker, NULL) != 0) return 12;
    if (pthread_create(&b, NULL, pipe_parker, NULL) != 0) return 12;
    if (write(g_park_pipe[1], "x", 1) != 1) { perror("write"); return 13; }
    int parked = 0;
    for (int i = 0; i < 1000 && !parked; i++) {
      parked = g_futex_tid > 0 && g_pipe_tid > 0 && g_pipe_first_done &&
               blocked_in(g_futex_tid, SYS_futex) && blocked_in(g_pipe_tid, SYS_read);
      if (!parked) usleep(10000);
    }
    if (unlink(argv[2]) != 0) { perror("unlink"); return 11; }
    printf("parked=%d\n", parked);
    fflush(stdout);
    exit(parked ? 0 : 33);         /* exit_group ends both parked threads */
  }
  char victim[PATH_MAX];
  if (realpath(argv[2], victim) == NULL) strncpy(victim, argv[2], sizeof victim - 1);
  g_out = argc > 3 ? argv[3] : "";
  int threaded = !strcmp(mode, "thread-read");
  char *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) { perror("mmap"); return 4; }
  if (!strcmp(mode, "sendfile") && pipe(g_pipe) != 0) { perror("pipe"); return 4; }
  pid = fork();
  if (pid < 0) { perror("fork"); return 5; }
  if (pid == 0) child_main(mode, argv[2], shared);
  if (waitpid(pid, &st, 0) != pid || !WIFSTOPPED(st)) { fprintf(stderr, "no initial stop\n"); return 6; }
  slot_of(pid, 1);
  long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL | (threaded ? PTRACE_O_TRACECLONE : 0);
  if (ptrace(PTRACE_SETOPTIONS, pid, 0, opts) != 0) { perror("setoptions"); return 7; }
  if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) { perror("syscall"); return 8; }
  for (;;) {
    pid_t t = waitpid(-1, &st, __WALL);
    if (t < 0) { if (errno == EINTR) continue; if (errno == ECHILD) break; perror("waitpid"); return 9; }
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
      if (t == pid) { final_st = st; break; }
      continue;
    }
    if (!WIFSTOPPED(st)) continue;
    int sig = 0, resume = 1;
    int i = slot_of(t, 0);
    if (WSTOPSIG(st) == (SIGTRAP | 0x80) && i >= 0) {
      struct __ptrace_syscall_info info;
      memset(&info, 0, sizeof info);
      if (ptrace(PTRACE_GET_SYSCALL_INFO, t, (void *)sizeof info, &info) <= 0) { perror("get_syscall_info"); return 12; }
      if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
        long nr = (long)info.entry.nr;
        last_nr[i] = nr;
        victim_call[i] =
          (nr == SYS_read && fd_is(pid, (long)info.entry.args[0], victim)) ||
          (nr == SYS_sendfile && fd_is(pid, (long)info.entry.args[1], victim));
        if (nr == SYS_umask && !strcmp(mode, "idle") && t == pid) {
          kill(pid, SIGKILL);      /* no hooked call is in flight */
          killed = 1;
          resume = 0;
        } else if (nr == SYS_umask && threaded && t != pid) {
          consumer_parked = 1;     /* the second thread has acted on the bytes */
          resume = 0;
        }
      } else if (info.op == PTRACE_SYSCALL_INFO_EXIT) {
        if (!strcmp(mode, "kill") && is_unlink(last_nr[i]) && info.exit.rval == 0 &&
            access(victim, F_OK) != 0 && errno == ENOENT) {
          kill(pid, SIGKILL);      /* the kernel removed the file; the shim has not resumed */
          killed = 1;
          resume = 0;
        } else if (victim_call[i] && info.exit.rval > 0 &&
                   (last_nr[i] == SYS_read || last_nr[i] == SYS_sendfile)) {
          if (threaded && t == pid) {
            main_held = 1;         /* hold the reader: its record is not published */
            resume = 0;
          } else if (!strcmp(mode, "shared-read") || !strcmp(mode, "sendfile")) {
            kill(pid, SIGKILL);    /* the bytes are out; the shim has not resumed */
            killed = 1;
            resume = 0;
          }
        }
      }
      if (threaded && main_held && consumer_parked && !killed) {
        kill(pid, SIGKILL);
        killed = 1;
      }
    } else if (WSTOPSIG(st) == SIGTRAP && ((unsigned)st >> 16) == PTRACE_EVENT_CLONE) {
      sig = 0;                     /* the reader made the second thread */
    } else if (i < 0 && WSTOPSIG(st) == SIGSTOP) {
      slot_of(t, 1);               /* the second thread's first stop */
    } else {
      sig = WSTOPSIG(st);          /* forward a real signal (e.g. SIGTRAP) */
    }
    if (killed || !resume) continue;
    if (ptrace(PTRACE_SYSCALL, t, 0, sig) != 0 && errno != ESRCH) { perror("resume"); return 13; }
  }
  printf("killed=%d exited=%d status=%d", killed,
         WIFEXITED(final_st) ? 1 : 0, WIFEXITED(final_st) ? WEXITSTATUS(final_st) : WTERMSIG(final_st));
  if (!strcmp(mode, "shared-read")) {
    printf(" received=%.*s", (int)strcspn(shared, "\n"), shared);
  } else if (!strcmp(mode, "sendfile")) {
    char got[256] = {0};
    close(g_pipe[1]);
    ssize_t n = read(g_pipe[0], got, sizeof got - 1);
    if (n > 0) printf(" received=%.*s", (int)strcspn(got, "\n"), got);
  }
  printf("\n");
  if (!strcmp(mode, "resume")) return (WIFEXITED(final_st) && WEXITSTATUS(final_st) == 0) ? 0 : 21;
  return killed ? 0 : 20;
}
"""

suite "io-mon Linux kill after a hooked call returns and before its publish":
  let work = getTempDir() / ("io-mon-kill-mutation-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let cc = getEnv("CC", "cc")
  let shimLib = buildPrivateLinuxShim(repoRoot)

  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  let tracer = work / "call_tracer"
  writeFile(work / "call_tracer.c", tracerSource)
  let built = run(cc, @[work / "call_tracer.c", "-o", tracer, "-lpthread"])
  checkpoint(built.output)
  require built.code == 0

  const content = "created before the capture"

  proc capture(mode: string; fileTransport = false):
      tuple[dep: MonitorDepFile; victim, output, consumed: string] =
    ## `fileTransport`: the pure-file baseline (`REPRO_MONITOR_DEP_SHM_DISABLE`),
    ## where the shim batches records per thread before they reach its
    ## fragment file.
    let stem = if fileTransport: mode & "-file" else: mode
    let victim = work / (stem & "-victim.txt")
    writeFile(victim, content & "\n")
    let outFile = work / (stem & "-consumed.txt")
    removeFile(outFile)
    let depfile = work / (stem & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    if fileTransport:
      env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
    let res = run(snoopBin, @["run", "--depfile", depfile, "--",
      tracer, mode, victim, outFile], env)
    doAssert res.code == 0, mode & " capture failed: " & res.output
    let dep = readMonitorDepFile(depfile)
    var losses = ""
    for r in dep.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", stem, ": ", res.output.strip(), " completeness=",
      dep.completeness, " mutation-recorded=",
      dep.records.anyIt(it.kind == mrPathMutation and victim in it.path),
      " read-recorded=",
      dep.records.anyIt(it.kind == mrFileRead and victim in it.path), losses
    (dep, victim, res.output, outFile)

  proc inFlightLossRecorded(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind == mrEventLoss and inFlightLoss in it.detail)

  proc readRecorded(dep: MonitorDepFile; victim: string): bool =
    dep.records.anyIt(it.kind == mrFileRead and victim in it.path)

  test "control: a traced child resumed after the unlink is recorded and complete":
    let (dep, victim, _, _) = capture("resume")
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path)
    check dep.completeness == mcComplete

  test "control: a child killed with no hooked call in flight stays complete":
    let (dep, victim, output, _) = capture("idle")
    check "killed=1" in output
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path)
    check not inFlightLossRecorded(dep)
    check dep.completeness == mcComplete

  test "a child killed after the unlink and before its publish is recorded or downgrades":
    let (dep, victim, output, _) = capture("kill")
    check "killed=1" in output
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path) or
      dep.completeness == mcIncomplete
    check inFlightLossRecorded(dep)

  test "a read a second thread acted on before its publish is recorded or downgrades":
    let (dep, victim, output, outFile) = capture("thread-read")
    check "killed=1" in output
    # The second thread really consumed the bytes of the unpublished read.
    check fileExists(outFile) and readFile(outFile) == content & "\n"
    check readRecorded(dep, victim) or dep.completeness == mcIncomplete
    check inFlightLossRecorded(dep)

  test "a read into a shared mapping another process reads is recorded or downgrades":
    let (dep, victim, output, _) = capture("shared-read")
    check "killed=1" in output
    check ("received=" & content) in output
    check readRecorded(dep, victim) or dep.completeness == mcIncomplete
    check inFlightLossRecorded(dep)

  test "a sendfile into a pipe another process reads is recorded or downgrades":
    let (dep, victim, output, _) = capture("sendfile")
    check "killed=1" in output
    check ("received=" & content) in output
    check readRecorded(dep, victim) or dep.completeness == mcIncomplete
    check inFlightLossRecorded(dep)

  test "file transport: a child killed after the unlink and before its publish downgrades":
    let (dep, victim, output, _) = capture("kill", fileTransport = true)
    check "killed=1" in output
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path) or
      dep.completeness == mcIncomplete
    check inFlightLossRecorded(dep)

  test "control: a process that exits with threads parked in calls that publish nothing stays complete":
    # One thread waits in syscall(SYS_futex), where Rust's standard library
    # parks idle threads, and another is blocked in a repeat read of a pipe.
    # Neither call can publish an element, so neither holds an in-flight word,
    # and the exit that ends both is not a loss.
    let (dep, victim, output, _) = capture("parked")
    check "parked=1" in output
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path)
    check not inFlightLossRecorded(dep)
    check dep.completeness == mcComplete

  test "control: a process killed with its unlink published stays complete":
    let (dep, victim, output, _) = capture("self-kill")
    check "killed=1" in output
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path)
    check not inFlightLossRecorded(dep)
    check dep.completeness == mcComplete

  test "file transport: a process killed with its unlink still in its batch downgrades":
    # The record went into the main thread's batch, which no flush wrote to
    # the fragment before the kill: the batch word is still set.
    let (dep, victim, output, _) = capture("self-kill", fileTransport = true)
    check "killed=1" in output
    check not fileExists(victim)
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path) or
      dep.completeness == mcIncomplete
    check inFlightLossRecorded(dep)

  removeDir(work)
