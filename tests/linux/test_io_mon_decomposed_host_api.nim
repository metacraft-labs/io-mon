## test_io_mon_decomposed_host_api — the monitor lifecycle behind a handle.
##
## The monitor lifecycle is now three steps a caller can drive —
## `startMonitor` → `pollMonitor` → `finishMonitor` — so a build engine can
## interleave N in-flight monitors in ONE poll loop instead of serialising the
## build behind N blocking `runMonitored` calls. Moving the WAIT out of
## `runMonitored` is exactly what re-opens the LF-2 window it used to close by
## owning the whole lifecycle, so the decomposed form carries its own
## STRUCTURAL guarantee (a non-copyable handle whose destructor reaps the
## monitored root before releasing the consumer). These cases pin that the
## capability is real and that the guarantee is not merely written down.
##
## NO MOCKS. Every monitored program here is a C binary compiled by the host
## toolchain during the test; the rendezvous between the concurrent monitors is
## real files on the real filesystem; the evidence asserted on is what the live
## LD_PRELOAD shim actually captured; and the "was the producer orphaned?"
## question is answered by looking at the real `/proc` entry and the real
## fragment directory under `$TMPDIR`. A faked spawn cannot demonstrate any of
## it — the property under test is precisely what the REAL producer/consumer
## pair does at the moment the handle is dropped.
##
##   t_a_dropped_handle_cannot_orphan_a_producer — the LF-2 case. A handle is
##       taken over a child that is DEMONSTRABLY still running (it has published
##       a ready marker and `pollMonitor` says `false`), and then the scope is
##       left WITHOUT calling `finishMonitor`. The drop must reap the child
##       before releasing the consumer: the leave takes as long as the child's
##       remaining lifetime, the child completes rather than being killed, the
##       fragment directory this run created is gone afterwards (the
##       incident of event-transport-and-loss-freedom.md §4.1 was a descendant
##       appending to a fragment inside a directory the launcher had already
##       deleted), and the module's live-monitor census returns to zero.
##       Evidence is NOT produced — dropping costs you the depfile, never the
##       safety.
##
##   t_n_monitors_interleave_in_one_poll_loop — the capability an engine that hosts
##       monitors in its own scheduler needs. THREE
##       monitors are started before any of them is waited on, polled in one
##       loop on ONE thread, and finished as they complete. Simultaneity is
##       ENFORCED, not assumed: each child blocks until it has seen every peer's
##       ready marker AND a gate file the host only creates once all three are
##       parked, so a serialised host (start, finish, start, finish) deadlocks
##       its first child against the ceiling and it exits non-zero. The same
##       parked window is what makes the "poll does not block" assertion
##       deterministic.
##
##   t_runMonitored_is_the_decomposed_form — `runMonitored` must not be a second
##       implementation of the lifecycle, because the launch-path evidence test assumes the
##       batch and decomposed paths agree. Pinned twice: at RUNTIME through
##       `monitorLifecycleCounts` (one `runMonitored` call moves the
##       `startMonitor` and `finishMonitor` counters by exactly one each, which
##       a reimplementation would not do), and at SOURCE level by asserting that
##       the body of `runMonitored` is the single expression
##       `finishMonitor(startMonitor(request))` with nothing else in it.
##
## The handle's EXCLUSIVITY (non-copyability, and its transitive propagation
## through `seq`/arrays/wrappers) is a compile-time property and is pinned by
## `tests/portable/test_io_mon_monitor_handle_exclusivity.nim`, which drives the
## real compiler at it.

import foreign_preload_isolation

import std/[monotimes, os, osproc, sequtils, streams, strutils, times, unittest]
import std/posix except sleep
import build_test_cli
import userns_requirement

import io_mon                            # the PUBLIC host API
import shm_gset                          # shmGSetSupported

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

  ## How long the dropped-handle case's child lingers after the handle is
  ## dropped, and the floor the observed drop cost must clear. The gap between
  ## them absorbs scheduling noise while still being far larger than the ~0ms a
  ## destructor that did NOT wait would take.
  DropLingerMs = 2_000
  DropWaitFloorMs = 1_200

# --------------------------------------------------------------------------
# Helpers.
#
# Every helper that ASSERTS is a `template`: `check` inside a plain `proc`
# prints "Check failed" but leaves the case labelled `[OK]`, so an assertion
# hidden in a proc cannot fail the test it belongs to. Helpers that merely DO
# something are procs and signal failure by RAISING, which unittest reports as
# a genuine `[FAILED]`.
# --------------------------------------------------------------------------

proc run(cmd: string; args: seq[string]): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc buildC(work, name, source: string): string =
  ## Compile `source` to `work/name` with the host toolchain. Raises on failure
  ## — a helper must not swallow a broken fixture into a green test.
  result = work / name
  let sourcePath = work / (name & ".c")
  writeFile(sourcePath, source)
  let cc = getEnv("CC", "cc")
  let built = run(cc, @[sourcePath, "-o", result])
  if built.code != 0 or not fileExists(result):
    raise newException(IOError,
      "failed to compile fixture " & name & " (exit " & $built.code & "): " &
        built.output)

proc ensureShim(): string =
  ## Build the shim the way the rest of the Linux suite does and resolve it with
  ## the same discovery `startMonitor` uses.
  let buildShim = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
  if buildShim.code != 0:
    raise newException(IOError, "build_shim.sh failed: " & buildShim.output)
  result = findShimLibrary()
  if result.len == 0:
    raise newException(IOError, "findShimLibrary() resolved nothing after build")

proc awaitFile(path: string; ceilingMs = 30_000) =
  ## Block until `path` appears. RAISES on the ceiling, so a rendezvous that
  ## never happens is a `[FAILED]` naming the file rather than a hang.
  let start = getMonoTime()
  while not fileExists(path):
    if inMilliseconds(getMonoTime() - start) >= ceilingMs:
      raise newException(IOError,
        "timed out after " & $ceilingMs & "ms waiting for " & path)
    sleep(10)

proc processIsRunning(pid: uint64): bool =
  ## Is `pid` a live (non-zombie) process? Read straight out of `/proc`, which
  ## is the same place the detached-descendant guard
  ## (event-transport-and-loss-freedom.md §4.1) looks.
  if pid == 0:
    return false
  let statPath = "/proc" / $pid / "stat"
  var stat = ""
  try:
    stat = readFile(statPath)
  except IOError, OSError:
    return false
  let closeParen = stat.rfind(")")
  if closeParen < 0 or closeParen + 2 >= stat.len:
    return false
  stat[closeParen + 2] != 'Z'

proc fragmentDirsOfThisProcess(): seq[string] =
  ## Every `repro-fs-snoop-fragments-*` scratch directory `createLocalTempDir`
  ## could have made for THIS host process (the name carries our pid). This is
  ## the artefact of event-transport-and-loss-freedom.md §4.1: the incident was
  ## a descendant appending to a `.iomon-frag` inside a directory the launcher
  ## had already removed, so "did the drop clean up" is a question about
  ## exactly these directories.
  result = @[]
  let prefix = "repro-fs-snoop-fragments-" & $getCurrentProcessId() & "-"
  try:
    for kind, path in walkDir(getTempDir()):
      if kind == pcDir and path.extractFilename.startsWith(prefix):
        result.add path
  except OSError:
    discard

proc hasFileRead(recs: seq[MonitorRecord]; path: string): bool =
  recs.anyIt(it.kind == mrFileRead and it.observationKind == moFileRead and
    path in it.path)

proc anyPathMentions(recs: seq[MonitorRecord]; needle: string): bool =
  recs.anyIt(needle in it.path)

## The monitored program for the dropped-handle case.
##   argv[1] — ready marker: published as soon as the child is running, so the
##             host can drop the handle while the producer is DEMONSTRABLY live
##   argv[2] — the input file to read (so the run has something to capture)
##   argv[3] — microseconds to linger AFTER the read
##   argv[4] — verdict marker, written LAST. Its CONTENT is the LF-2 question
##             asked from the producer's own side: at the moment this producer
##             finished, was the consumer's fragment directory (the one named to
##             it by `REPRO_MONITOR_FRAGMENT_DIR`) still there?
##                 "present" — the launcher had not torn down under it
##                 "missing" — the shape of the incident in
##                             event-transport-and-loss-freedom.md §4.1: the
##                             fragment directory was removed while this
##                             producer was still running
##                 "unset"   — no injection at all, so the question is moot and
##                             the assertion must not be allowed to pass
##             That the file exists at all is the second signal: it means the
##             child ran to COMPLETION rather than being killed by the teardown.
const lingeringProducerSrc = """
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
static int put(const char *p, const char *text) {
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return -1;
  size_t n = strlen(text);
  if (write(fd, text, n) != (ssize_t)n) { close(fd); return -1; }
  close(fd);
  return 0;
}
int main(int argc, char **argv) {
  char buf[64];
  struct stat st;
  if (argc < 5) return 1;
  if (put(argv[1], "x") != 0) return 2;
  int fd = open(argv[2], O_RDONLY);
  if (fd < 0) return 3;
  if (read(fd, buf, sizeof(buf)) < 0) return 4;
  close(fd);
  usleep((useconds_t)atoi(argv[3]));
  const char *fragDir = getenv("REPRO_MONITOR_FRAGMENT_DIR");
  const char *verdict = "unset";
  if (fragDir != NULL && fragDir[0] != '\0') {
    verdict = (stat(fragDir, &st) == 0) ? "present" : "missing";
  }
  if (put(argv[4], verdict) != 0) return 5;
  return 0;
}
"""

## The monitored program for the poll-loop case.
##   argv[1] — my ready marker
##   argv[2] — the gate file; the host creates it only once EVERY monitor is
##             started and parked, so a serialised host never gets here
##   argv[3] — my own input file
##   argv[4] — my done marker
##   argv[5..] — every peer's ready marker; block until all are present
## Exit 3 = the peers never showed up (the runs were serialised).
## Exit 6 = the gate never opened (likewise, from the other direction).
const gatedRendezvousSrc = """
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static int touch(const char *p) {
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return -1;
  if (write(fd, "x", 1) != 1) { close(fd); return -1; }
  close(fd);
  return 0;
}
static int awaitPath(const char *p) {
  struct stat st;
  for (int i = 0; i < 3000; i++) {      /* 30s ceiling */
    if (stat(p, &st) == 0) return 1;
    usleep(10000);
  }
  return 0;
}
int main(int argc, char **argv) {
  char buf[64];
  if (argc < 6) return 1;
  if (touch(argv[1]) != 0) return 2;
  for (int i = 5; i < argc; i++) {
    if (!awaitPath(argv[i])) return 3;  /* the runs were serialised */
  }
  if (!awaitPath(argv[2])) return 6;    /* the gate never opened */
  int fd = open(argv[3], O_RDONLY);
  if (fd < 0) return 4;
  if (read(fd, buf, sizeof(buf)) < 0) return 5;
  close(fd);
  if (touch(argv[4]) != 0) return 7;
  return 0;
}
"""

# --------------------------------------------------------------------------
# Source-level reading of `runMonitored`, for the delegation case.
# --------------------------------------------------------------------------

proc runMonitoredBodyLines(): seq[string] =
  ## The CODE lines of `runMonitored`'s body: everything from its `proc` line to
  ## the next top-level `proc`, minus doc comments and blank lines.
  ##
  ## Deliberately the dumbest parser that can answer the question, because this
  ## campaign's holes have repeatedly been in clever little helper parsers
  ## nobody re-read. It has exactly one job — decide whether the body is one
  ## expression or more — and it fails loudly (RAISES) if it cannot find the
  ## proc at all, so a rename can never make the assertion vacuously true.
  let source = readFile(repoRoot / "src" / "io_mon" / "fs_snoop.nim")
  let lines = source.splitLines()
  var start = -1
  for i, line in lines:
    if line.startsWith("proc runMonitored*("):
      start = i
      break
  if start < 0:
    raise newException(ValueError,
      "could not find `proc runMonitored*(` in src/io_mon/fs_snoop.nim")
  result = @[]
  for i in start + 1 ..< lines.len:
    let line = lines[i]
    if line.startsWith("proc ") or line.startsWith("type ") or
        line.startsWith("# ---"):
      break
    let stripped = line.strip()
    if stripped.len == 0 or stripped.startsWith("##"):
      continue
    result.add stripped

# --------------------------------------------------------------------------
# Processes killed by a fault signal (docs/contributors/architecture.md,
# "Processes killed by a fault signal").
#
# A monitored process that dies by a fault signal may have died inside the
# monitor, before or after an observation could be recorded, so its death is
# an event loss whatever the cause. These cases kill real processes with real
# signals and read the grade the public API returns. The root's death comes
# from its raw wait status; an orphan's from the per-monitor reaper, which the
# Linux host runs as the root's parent; a child reaped by its own monitored
# parent from that parent's shim.
# --------------------------------------------------------------------------

## The fixture. Every mode writes what the test needs to a file the test names.
##   raise <sig> <input>      read <input>, then die by <sig> (default action)
##   exit <code>              exit with <code>
##   reap <how> <sig> <file>  fork a child that dies by <sig>; write its pid to
##                            <file>; reap it with <how>: waitpid, waitpid-null,
##                            wait4, waitid, raw (wait4 at a syscall
##                            instruction of this program's own)
##   orphan <file>            leave a grandchild that writes its pid to <file>
##                            and dies by SIGSEGV after the root has exited
##   daemon <file>            double-fork a daemon that writes "<pid> <ppid>"
##                            to <file>, then lives 3 s
##   linger <file>            leave a setsid'd grandchild (pid in <file>) and
##                            sleep 30 s
##   orphan-linger <file>     leave a setsid'd grandchild (pid in <file>) and
##                            exit at once
##   fds <file> <release>     write "<fd> <link>" for each open descriptor to
##                            <file>, then wait for <release> to exist
##   decoy <file>             a process outside any tree: its own group, its
##                            "<pid> <pgid>" in <file>, then 30 s of sleep
const faultFixtureSrc = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wordexp.h>

static void no_core(void) {
  struct rlimit none = {0, 0};
  setrlimit(RLIMIT_CORE, &none);
}

static void put(const char *path, const char *text) {
  char tmp[4096];
  snprintf(tmp, sizeof tmp, "%s.tmp", path);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) _exit(90);
  if (write(fd, text, strlen(text)) < 0) _exit(91);
  close(fd);
  if (rename(tmp, path) != 0) _exit(92);
}

static void put_pid(const char *path, long pid) {
  char text[64];
  snprintf(text, sizeof text, "%ld", pid);
  put(path, text);
}

/* One line, appended with one write: "<name> <pid>". */
static void append_pid(const char *path, const char *name, long pid) {
  char line[96];
  int n = snprintf(line, sizeof line, "%s %ld\n", name, pid);
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd < 0) _exit(94);
  if (write(fd, line, n) != n) _exit(95);
  close(fd);
}

extern __sighandler_t __sysv_signal(int, __sighandler_t);

/* rt_sigaction(SIGCHLD, SIG_IGN), raw: through syscall(2), or at a syscall
 * instruction of this program (which the shim traps). */
struct raw_kaction {
  void *handler;
  unsigned long flags;
  void *restorer;
  unsigned long mask;
};
static long raw_ignore_sigchld(int inline_site, void *old) {
  struct raw_kaction k = {(void *)SIG_IGN, 0, NULL, 0};
#if defined(__x86_64__)
  if (inline_site) {
    long ret;
    register long r10 __asm__("r10") = 8;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"((long)SYS_rt_sigaction), "D"((long)SIGCHLD),
                       "S"(&k), "d"((long)old), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
  }
#endif
  (void)inline_site;
  return syscall(SYS_rt_sigaction, SIGCHLD, &k, old, 8);
}

static volatile sig_atomic_t got_sigint;
static void on_sigint(int sig) {
  (void)sig;
  got_sigint = 1;
}

static void die_by(int sig) {
  no_core();
  signal(sig, SIG_DFL);
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, sig);
  sigprocmask(SIG_UNBLOCK, &set, NULL);
  kill(getpid(), sig);
  _exit(93);
}

static long raw_wait4(long pid, int *status, long options) {
#if defined(__x86_64__)
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"((long)SYS_wait4), "D"(pid), "S"(status),
                     "d"(options), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
#elif defined(__aarch64__)
  register long x8 __asm__("x8") = SYS_wait4;
  register long x0 __asm__("x0") = pid;
  register long x1 __asm__("x1") = (long)status;
  register long x2 __asm__("x2") = options;
  register long x3 __asm__("x3") = 0;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                   : "memory");
  return x0;
#else
  return syscall(SYS_wait4, pid, status, options, NULL);
#endif
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *mode = argv[1];
  if (strcmp(mode, "raise") == 0 && argc == 4) {
    char buf[64];
    int fd = open(argv[3], O_RDONLY);
    if (fd < 0 || read(fd, buf, sizeof buf) < 0) return 3;
    close(fd);
    die_by(atoi(argv[2]));
  }
  if (strcmp(mode, "exit") == 0 && argc == 3) return atoi(argv[2]);
  if (strcmp(mode, "reap") == 0 && argc == 5) {
    const char *how = argv[2];
    int sig = atoi(argv[3]);
    pid_t child = fork();
    if (child < 0) return 4;
    if (child == 0) die_by(sig);
    put_pid(argv[4], child);
    int status = 0;
    long got;
    if (strcmp(how, "waitpid") == 0) {
      got = waitpid(child, &status, 0);
    } else if (strcmp(how, "waitpid-null") == 0) {
      got = waitpid(child, NULL, 0);
    } else if (strcmp(how, "wait4") == 0) {
      got = wait4(child, &status, 0, NULL);
    } else if (strcmp(how, "waitid") == 0) {
      siginfo_t si;
      got = waitid(P_PID, child, &si, WEXITED) == 0 ? child : -1;
    } else if (strcmp(how, "raw") == 0) {
      got = raw_wait4(child, &status, 0);
    } else if (strcmp(how, "raw-null") == 0) {
      got = raw_wait4(child, NULL, 0);
    } else if (strcmp(how, "raw-nohang-null") == 0) {
      /* Polls that reap nothing, then the one that reaps it. */
      do {
        got = raw_wait4(child, NULL, WNOHANG);
        if (got == 0) usleep(1000);
      } while (got == 0);
    } else if (strcmp(how, "syscall-null") == 0) {
      got = syscall(SYS_wait4, child, NULL, 0, NULL);
    } else {
      return 5;
    }
    return got == child ? 0 : 6;
  }
  if (strcmp(mode, "orphan") == 0 && argc == 3) {
    pid_t a = fork();
    if (a < 0) return 4;
    if (a == 0) {
      /* Taken before the fork: the grandchild's own getppid() may already
       * name its new parent when the scheduler runs this process's exit
       * first. */
      pid_t parent = getpid();
      pid_t g = fork();
      if (g < 0) _exit(4);
      if (g == 0) {
        /* Dies as soon as it is an orphan: its parent has exited and it has
         * been reparented (to the monitor's reaper). */
        put_pid(argv[2], getpid());
        while (getppid() == parent) usleep(1000);
        die_by(SIGSEGV);
      }
      _exit(0);
    }
    waitpid(a, NULL, 0);
    return 0;
  }
  if (strcmp(mode, "daemon") == 0 && argc == 3) {
    pid_t a = fork();
    if (a < 0) return 4;
    if (a == 0) {
      setsid();
      pid_t parent = getpid();
      pid_t d = fork();
      if (d < 0) _exit(4);
      if (d == 0) {
        /* An orphan once its parent has exited and it has been reparented. */
        while (getppid() == parent) usleep(1000);
        char text[64];
        snprintf(text, sizeof text, "%ld %ld", (long)getpid(), (long)getppid());
        put(argv[2], text);
        sleep(3);
        _exit(0);
      }
      _exit(0);
    }
    waitpid(a, NULL, 0);
    return 0;
  }
  if ((strcmp(mode, "linger") == 0 || strcmp(mode, "orphan-linger") == 0) &&
      argc == 3) {
    pid_t g = fork();
    if (g < 0) return 4;
    if (g == 0) {
      setsid();
      put_pid(argv[2], getpid());
      sleep(30);
      _exit(0);
    }
    if (strcmp(mode, "orphan-linger") == 0) return 0;
    sleep(30);
    return 0;
  }
  if (strcmp(mode, "fds") == 0 && argc == 4) {
    char text[16384];
    size_t used = 0;
    for (int fd = 0; fd < 1024; ++fd) {
      char path[64], link[512];
      snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
      ssize_t n = readlink(path, link, sizeof link - 1);
      if (n < 0) continue;
      link[n] = 0;
      used += snprintf(text + used, sizeof text - used, "%d %s\n", fd, link);
      if (used >= sizeof text) return 7;
    }
    put(argv[2], text);
    while (access(argv[3], F_OK) != 0) usleep(10 * 1000);
    return 0;
  }
  if (strcmp(mode, "touch") == 0 && argc == 3) {
    put(argv[2], "ran");
    return 0;
  }
  if (strcmp(mode, "exec-shim") == 0 && argc == 4) {
    /* Run the shim file as a reaper with a plan of this program's own: its
     * root would run with no shim at all. The monitor must not take that
     * for a monitored process. */
    char self[4096];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return 7;
    self[n] = 0;
    char body[8192];
    int len = snprintf(body, sizeof body, "%ld%c%s%c%c3%c%s%ctouch%c%s%c0%c",
                       (long)getppid(), 0, self, 0, 0, 0, self, 0, 0,
                       argv[3], 0, 0);
    int plan[2], report[2];
    if (pipe(plan) != 0 || pipe(report) != 0) return 8;
    unsigned long long size = (unsigned long long)len;
    if (write(plan[1], &size, 8) != 8 || write(plan[1], body, len) != len)
      return 9;
    close(plan[1]);
    if (dup2(plan[0], 3) != 3 || dup2(report[1], 4) != 4) return 10;
    char *args[] = {"io-mon-reaper", "3", "4", NULL};
    char *env[] = {NULL};
    execve(argv[2], args, env);
    return 11;
  }
  if (strcmp(mode, "decoy") == 0 && argc == 3) {
    setpgid(0, 0);
    char text[64];
    snprintf(text, sizeof text, "%ld %ld", (long)getpid(), (long)getpgid(0));
    put(argv[2], text);
    sleep(30);
    return 0;
  }
  if (strcmp(mode, "deep") == 0 && argc == 3) {
    /* root -> A -> B (a subreaper) -> C (setsid, its parent B stays alive)
     * -> D, and B -> X -> Y with X exiting at once (a double fork: Y is B's
     * orphan). Every process but X lingers; each appends "<name> <pid>". */
    const char *f = argv[2];
    if (fork() == 0) {
      append_pid(f, "A", getpid());
      if (fork() == 0) {
        prctl(PR_SET_CHILD_SUBREAPER, 1);
        append_pid(f, "B", getpid());
        if (fork() == 0) {
          setsid();
          append_pid(f, "C", getpid());
          if (fork() == 0) {
            append_pid(f, "D", getpid());
            sleep(60);
            _exit(0);
          }
          sleep(60);
          _exit(0);
        }
        pid_t x = fork();
        if (x == 0) {
          if (fork() == 0) {
            append_pid(f, "Y", getpid());
            sleep(60);
            _exit(0);
          }
          _exit(0);
        }
        waitpid(x, NULL, 0);
        sleep(60);
        _exit(0);
      }
      sleep(60);
      _exit(0);
    }
    sleep(60);
    return 0;
  }
  if (strcmp(mode, "forker") == 0 && argc == 3) {
    /* A process that keeps forking (every 2 ms, at most 1000 children, each
     * lingering): "F <pid>" first, then "c <pid>" for each child. */
    if (fork() == 0) {
      append_pid(argv[2], "F", getpid());
      for (int i = 0; i < 1000; i++) {
        pid_t c = fork();
        if (c == 0) {
          sleep(60);
          _exit(0);
        }
        if (c > 0) append_pid(argv[2], "c", c);
        usleep(2000);
      }
      sleep(60);
      _exit(0);
    }
    sleep(60);
    return 0;
  }
  if (strcmp(mode, "closer-linger") == 0 && argc == 3) {
    /* A descendant that outlives the root holding none of the host's
     * descriptors above stdio; the root exits at once. */
    if (fork() == 0) {
      for (int fd = 3; fd < 1024; fd++) close(fd);
      setsid();
      put_pid(argv[2], getpid());
      sleep(30);
      _exit(0);
    }
    return 0;
  }
  if (strcmp(mode, "tty-read") == 0 && argc == 3) {
    char line[256];
    if (fgets(line, sizeof line, stdin) == NULL) {
      put(argv[2], "eof");
      return 5;
    }
    put(argv[2], line);
    return 0;
  }
  if (strcmp(mode, "tty-sigint") == 0 && argc == 3) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, NULL);
    put(argv[2], "armed");
    for (int i = 0; i < 3000 && !got_sigint; i++) usleep(10000);
    put(argv[2], got_sigint ? "got-sigint" : "no-sigint");
    return 0;
  }
  if (strcmp(mode, "pty-run") == 0 && argc >= 5) {
    /* pty-run <send> <wait-file> <program> <args...>: the program runs as a
     * session leader on a new terminal. Once <wait-file> exists ("-": at
     * once) <send> is typed, then a newline ("^C" types ETX alone). Waits
     * for the program for at most 30 s, reading what it writes, and prints
     * "status <raw>" or "timeout". */
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0) return 6;
    const char *slave = ptsname(m);
    if (slave == NULL) return 6;
    pid_t c = fork();
    if (c == 0) {
      setsid();
      int t = open(slave, O_RDWR);
      if (t < 0) _exit(7);
      ioctl(t, TIOCSCTTY, 0);
      dup2(t, 0);
      dup2(t, 1);
      dup2(t, 2);
      if (t > 2) close(t);
      close(m);
      execv(argv[4], argv + 4);
      _exit(8);
    }
    if (strcmp(argv[3], "-") != 0)
      for (int i = 0; i < 3000 && access(argv[3], F_OK) != 0; i++)
        usleep(10000);
    if (strcmp(argv[2], "^C") == 0) {
      if (write(m, "\x03", 1) != 1) return 9;
    } else {
      if (write(m, argv[2], strlen(argv[2])) < 0 || write(m, "\n", 1) != 1)
        return 9;
    }
    int status = -1;
    int done = 0;
    for (int i = 0; i < 3000 && !done; i++) {
      char buf[512];
      struct pollfd pf = {m, POLLIN, 0};
      if (poll(&pf, 1, 10) > 0 && read(m, buf, sizeof buf) < 0) {
      }
      done = waitpid(c, &status, WNOHANG) == c;
    }
    if (!done) {
      kill(c, SIGKILL);
      waitpid(c, &status, 0);
      printf("timeout\n");
    }
    printf("status %d\n", status);
    return 0;
  }
  if (strcmp(mode, "sendsig") == 0 && argc == 4) {
    return kill((pid_t)atol(argv[2]), atoi(argv[3])) == 0 ? 0 : 9;
  }
  if (strcmp(mode, "own-group") == 0 && argc >= 3) {
    setpgid(0, 0);
    execv(argv[2], argv + 2);
    return 8;
  }
  if (strcmp(mode, "shell-segv") == 0 && argc == 3) {
    /* A shell that system(3) or popen(3) started dies by SIGSEGV: the C
     * runtime reaps it, so only what the call returns tells. */
    int status = -1;
    if (strcmp(argv[2], "system") == 0) {
      status = system("kill -SEGV $$");
    } else {
      FILE *p = popen("kill -SEGV $$", "r");
      if (p == NULL) return 4;
      status = pclose(p);
    }
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV ? 0 : 5;
  }
  if (strcmp(mode, "try-open") == 0 && argc == 3) {
    /* Whether this process can open <path> (a /proc/<pid>/fd/<n>) to write. */
    int fd = open(argv[2], O_WRONLY | O_NONBLOCK);
    if (fd < 0) return 1;
    close(fd);
    return 0;
  }
  if (strcmp(mode, "closed-stdio") == 0 && argc >= 3) {
    close(0);
    close(1);
    close(2);
    execv(argv[2], argv + 2);
    return 8;
  }
  if (strcmp(mode, "sleep-touch") == 0 && argc == 3) {
    usleep(500 * 1000);
    put(argv[2], "ran");
    return 0;
  }
  if (strcmp(mode, "sigqueue-as") == 0 && argc == 5) {
    /* sigqueue-as <pid> <sig> <sender>: queue <sig> to <pid> claiming to be
     * <sender>. The kernel lets another process do that only with a negative
     * si_code (SI_QUEUE here). */
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = atoi(argv[3]);
    si.si_code = SI_QUEUE;
    si.si_pid = (pid_t)atol(argv[4]);
    si.si_uid = getuid();
    return syscall(SYS_rt_sigqueueinfo, (pid_t)atol(argv[2]), si.si_signo,
                   &si) == 0 ? 0 : 9;
  }
  if (strcmp(mode, "wait4-efault") == 0 && argc == 2) {
    /* The kernel reaps the child, then fails to copy the rusage out. */
    pid_t c = fork();
    if (c == 0) _exit(0);
    usleep(100 * 1000);
    int status;
    pid_t r = wait4(c, &status, 0, (struct rusage *)1);
    return r < 0 && errno == EFAULT ? 0 : 4;
  }
  if (strncmp(mode, "krc-", 4) == 0) {
    /* Children the kernel reaps. "-after" modes create the child FIRST, then
     * ignore SIGCHLD through the named route, and only then let the child
     * die (a pipe), so the child's own start saw SIGCHLD still handled and
     * only the parent can tell. The others ignore SIGCHLD and then create a
     * child that dies by SIGSEGV. */
    const char *after = strstr(mode, "-after");
    int p[2] = {-1, -1};
    if (after != NULL) {
      /* ready: the child is past its start (its check of this process's
       * SIGCHLD); p: closed when it may die. */
      int ready[2];
      if (pipe(p) != 0 || pipe(ready) != 0) return 6;
      pid_t c = fork();
      if (c == 0) {
        char b;
        close(p[1]);
        close(ready[0]);
        if (write(ready[1], "r", 1) != 1) _exit(9);
        close(ready[1]);
        while (read(p[0], &b, 1) > 0) {
        }
        die_by(SIGSEGV);
      }
      close(p[0]);
      close(ready[1]);
      char r;
      if (read(ready[0], &r, 1) != 1) return 6;
      close(ready[0]);
    }
    if (strncmp(mode, "krc-signal", 10) == 0) {
      signal(SIGCHLD, SIG_IGN);
    } else if (strncmp(mode, "krc-sysv", 8) == 0) {
      __sysv_signal(SIGCHLD, SIG_IGN);
    } else if (strncmp(mode, "krc-ssignal", 11) == 0) {
      ssignal(SIGCHLD, SIG_IGN);
    } else if (strncmp(mode, "krc-raw-inline", 14) == 0) {
      if (raw_ignore_sigchld(1, NULL) != 0) return 6;
    } else if (strncmp(mode, "krc-raw-efault", 14) == 0) {
      /* The old action's pointer is bad: the kernel installs the new action
       * and then fails with EFAULT. */
      if (raw_ignore_sigchld(0, (void *)1) == 0) return 6;
    } else if (strncmp(mode, "krc-raw", 7) == 0) {
      if (raw_ignore_sigchld(0, NULL) != 0) return 6;
    } else if (strcmp(mode, "krc-nocldwait") == 0) {
      /* At once: no child is needed. */
      struct sigaction sa;
      memset(&sa, 0, sizeof sa);
      sa.sa_handler = on_sigint; /* any handler: the flag is what counts */
      sa.sa_flags = SA_NOCLDWAIT;
      sigaction(SIGCHLD, &sa, NULL);
      return 0;
    } else if (strcmp(mode, "krc-forkpty") == 0) {
      /* A fork the C runtime makes itself. */
      signal(SIGCHLD, SIG_IGN);
      int master;
      pid_t c = forkpty(&master, NULL, NULL, NULL);
      if (c == 0) die_by(SIGSEGV);
      usleep(300 * 1000);
      return c > 0 ? 0 : 6;
    } else if (strcmp(mode, "krc-exec") == 0 && argc == 3) {
      /* The ignored SIGCHLD is inherited by the image exec'd here. */
      signal(SIGCHLD, SIG_IGN);
      char *args[] = {argv[2], "krc-fork-only", NULL};
      execv(argv[2], args);
      return 8;
    } else if (strcmp(mode, "krc-fork-only") == 0) {
      /* nothing to set: inherited */
    } else if (strcmp(mode, "krc-no-child") == 0) {
      signal(SIGCHLD, SIG_IGN);
      usleep(100 * 1000);
      return 0;
    } else if (strcmp(mode, "krc-vfork") == 0 && argc == 3) {
      /* glibc's own vfork, which no shim hook sees: only the child's own
       * report can tell. */
      signal(SIGCHLD, SIG_IGN);
      pid_t c = vfork();
      if (c == 0) {
        char *args[] = {argv[2], "segv-now", NULL};
        execv(argv[2], args);
        _exit(8);
      }
      usleep(500 * 1000);
      return 0;
    } else {
      return 2;
    }
    if (after != NULL) {
      close(p[1]); /* now the child dies */
    } else if (fork() == 0) {
      die_by(SIGSEGV);
    }
    usleep(300 * 1000);
    return 0;
  }
  if (strcmp(mode, "ns-mask") == 0 && argc >= 4) {
    /* ns-mask task|proc <program> <args...>: in a user and mount namespace
     * of its own, an empty tmpfs over this process's /proc/<pid>/task (its
     * children files disappear) or over /proc (nothing of /proc is left),
     * then <program> in this same pid. Exit 5: namespaces refused. */
    char map[64];
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return 5;
    int fd = open("/proc/self/setgroups", O_WRONLY);
    if (fd < 0 || write(fd, "deny", 4) != 4) return 5;
    close(fd);
    snprintf(map, sizeof map, "0 %u 1", (unsigned)uid);
    fd = open("/proc/self/uid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, strlen(map)) < 0) return 5;
    close(fd);
    snprintf(map, sizeof map, "0 %u 1", (unsigned)gid);
    fd = open("/proc/self/gid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, strlen(map)) < 0) return 5;
    close(fd);
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0) return 5;
    char target[64];
    if (strcmp(argv[2], "task") == 0)
      snprintf(target, sizeof target, "/proc/%ld/task", (long)getpid());
    else
      snprintf(target, sizeof target, "/proc");
    if (mount("none", target, "tmpfs", 0, NULL) != 0) return 5;
    execv(argv[3], argv + 3);
    return 8;
  }
  if (strcmp(mode, "sleep-ms") == 0 && argc == 3) {
    usleep(atoi(argv[2]) * 1000);
    return 0;
  }
  if (strcmp(mode, "segv-now") == 0 && argc == 2) {
    die_by(SIGSEGV);
  }
  if (strcmp(mode, "wordexp-cmd") == 0 && argc == 2) {
    wordexp_t we;
    int r = wordexp("$(true)", &we, 0);
    if (r == 0) wordfree(&we);
    return r == 0 ? 0 : 4;
  }
  return 2;
}
"""

const fakeReaperSrc = """
/* Stands in for the shim when the host runs it as the reaper: it reads
 * nothing and starts nothing. With IO_MON_FAKE_READY it first reports READY
 * (frame kind 10) on the report descriptor named by argv[2]. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
#ifdef IO_MON_FAKE_READY
  struct {
    uint32_t kind;
    int32_t a;
    int64_t pid, b;
    char comm[16];
  } frame;
  if (argc < 3) return 2;
  memset(&frame, 0, sizeof frame);
  frame.kind = 10;
  if (write(atoi(argv[2]), &frame, sizeof frame) != (ssize_t)sizeof frame)
    return 3;
#endif
  (void)argc;
  (void)argv;
  return 9;
}
"""

const forgedReportSrc = """
/* Stands in for the shim as the reaper, and writes a report that breaks the
 * protocol's order in the way its own file name says. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

struct frame {
  uint32_t kind;
  int32_t a;
  int64_t pid, b;
  char comm[16];
};
static int report;
static void send_frame(uint32_t kind, int32_t a, int64_t pid, int64_t b) {
  struct frame f;
  memset(&f, 0, sizeof f);
  f.kind = kind;
  f.a = a;
  f.pid = pid;
  f.b = b;
  if (write(report, &f, sizeof f) != (ssize_t)sizeof f) _exit(3);
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  report = atoi(argv[2]);
  char self[4096];
  ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
  if (n <= 0) return 4;
  self[n] = 0;
  send_frame(10, 0, 0, 0); /* READY */
  pid_t c = fork();
  if (c == 0) _exit(0);
  send_frame(1, 0, c, 0); /* ROOT */
  int status;
  waitpid(c, &status, 0);
  if (strstr(self, "dupexit") != NULL) {
    send_frame(3, 0, c, 0);
    send_frame(3, 0, c, 0);
  } else if (strstr(self, "wrongpid") != NULL) {
    send_frame(3, 0, 1, 0);
    send_frame(3, 0, c, 0);
  } else if (strstr(self, "unknown") != NULL) {
    send_frame(99, 0, 0, 0);
    send_frame(3, 0, c, 0);
  } else if (strstr(self, "listfail") != NULL) {
    send_frame(11, 0, 0, 0);
    send_frame(3, 0, c, 0);
  } else if (strstr(self, "linger") != NULL) {
    send_frame(12, 0, 0, 2001);
    send_frame(3, 0, c, 0);
  } else if (strstr(self, "hostlost") != NULL) {
    send_frame(9, 0, 0, 0);
    send_frame(3, 0, c, 0);
  } else {
    send_frame(3, 0, c, 0);
  }
  send_frame(8, 0, 0, 0); /* EMPTY */
  if (strstr(self, "afterempty") != NULL) send_frame(4, 11, c + 1, 11);
  return 0;
}
"""

const staticKrcWrapperSrc = """
/* No C runtime and no loader, so no shim: it forks a child that sleeps and
 * then dies by SIGSEGV, ignores SIGCHLD, and execs argv[1] sleep-ms 900. The
 * exec'd image is the first anything monitors; its child is inherited. */
static long sys4(long n, long a, long b, long c, long d) {
  long r;
  register long r10 __asm__("r10") = d;
  __asm__ volatile("syscall"
                   : "=a"(r)
                   : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                   : "rcx", "r11", "memory");
  return r;
}
void cmain(long *sp) {
  long argc = sp[0];
  char **argv = (char **)(sp + 1);
  char **envp = argv + argc + 1;
  if (sys4(57 /* fork */, 0, 0, 0, 0) == 0) {
    long ts[2];
    ts[0] = 0;
    ts[1] = 400000000;
    sys4(35 /* nanosleep */, (long)ts, 0, 0, 0);
    sys4(62 /* kill */, sys4(39 /* getpid */, 0, 0, 0, 0), 11, 0, 0);
    sys4(60 /* exit */, 1, 0, 0, 0);
  }
  long k[4];
  k[0] = 1; /* SIG_IGN */
  k[1] = 0;
  k[2] = 0;
  k[3] = 0;
  sys4(13 /* rt_sigaction */, 17 /* SIGCHLD */, (long)k, 0, 8);
  char *args[4];
  args[0] = argv[1];
  args[1] = "sleep-ms";
  args[2] = "900";
  args[3] = 0;
  sys4(59 /* execve */, (long)argv[1], (long)args, (long)envp, 0);
  sys4(60, 8, 0, 0, 0);
}
__asm__(".globl _start\n_start:\n  mov %rsp, %rdi\n  and $-16, %rsp\n"
        "  call cmain\n  hlt\n");
"""

proc lossText(detail: string): string =
  ## A loss's text without the ` run=<id>` the shim appends to its own.
  let at = detail.find(" run=")
  if at < 0: detail else: detail[0 ..< at]

proc faultLosses(recs: seq[MonitorRecord]): seq[string] =
  for rec in recs:
    if rec.kind == mrEventLoss and " died by " in rec.detail:
      result.add lossText(rec.detail)

proc reaperObjectFindings(obj: string): seq[string] =
  ## What in the reaper's sections of `obj` the kernel would not resolve when
  ## it runs the shim without a loader: a relocation against a symbol the
  ## object does not define (a libc call such as memset or strlen, a GOT or
  ## PLT entry), a GOT, TLS or absolute relocation, or an instruction that
  ## reads the thread pointer.
  let relocs = run("readelf", @["-rW", obj])
  if relocs.code != 0:
    return @["readelf -r failed: " & relocs.output]
  let syms = run("readelf", @["-sW", obj])
  var defined: seq[string]
  for line in syms.output.splitLines():
    let f = line.splitWhitespace()
    if f.len >= 8 and f[6] != "UND":
      defined.add f[7]
  var section = ""
  for line in relocs.output.splitLines():
    if line.startsWith("Relocation section"):
      section = line.split("'")[1]
      continue
    if "ct_reaper" notin section or "eh_frame" in section:
      continue
    let f = line.splitWhitespace()
    if f.len < 5 or not f[2].startsWith("R_"):
      continue
    let kind = f[2]
    let target = f[4].split({'+', '-'})[0]
    if "GOT" in kind or "TLS" in kind or "TPOFF" in kind or
        kind in ["R_X86_64_64", "R_X86_64_32", "R_X86_64_32S",
                 "R_AARCH64_ABS64", "R_ARM_ABS32"]:
      result.add section & ": " & kind & " " & f[4]
    elif not target.startsWith(".") and target notin defined:
      result.add section & ": " & kind & " against undefined " & f[4]
  let code = run("objdump", @["-d", "-j", ".text.ct_reaper", obj])
  if code.code != 0:
    return result & @["objdump failed: " & code.output]
  for line in code.output.splitLines():
    if "%fs:" in line or "%gs:" in line or "tpidr_el0" in line or
        "tpidruro" in line or "c13, c0, 3" in line:
      result.add "thread pointer: " & line.strip()

proc readPid(path: string): int =
  awaitFile(path)
  parseInt(readFile(path).strip())

proc killQuietly(pid: int) =
  if pid > 0:
    discard posix.kill(Pid(pid), SIGKILL)

proc faultWork(name: string): string =
  result = getTempDir() / ("io-mon-fault-" & name & "-" & $getCurrentProcessId())
  removeDir(result)
  createDir(result)

proc faultRequest(fixture: string; args: seq[string]; work, name: string):
    FsSnoopRequest =
  result.command = @[fixture] & args
  result.depFilePath = work / (name & ".iomon")
  result.streamMode = fsoNone

proc parentPidOf(pid: int): int =
  ## Field 4 of /proc/<pid>/stat; -1 when it cannot be read.
  try:
    let stat = readFile("/proc" / $pid / "stat")
    let fields = stat[stat.rfind(')') + 2 .. ^1].splitWhitespace()
    parseInt(fields[1])
  except CatchableError:
    -1

proc reaperOf(root: int; shim: string): int =
  ## The root's parent when it is this host's reaper, -1 otherwise. The
  ## reaper is not dumpable, so its exe link cannot be read: it is known as
  ## this process's child whose command name is the shim file's (cut to 15
  ## bytes, as the kernel keeps it).
  let parent = parentPidOf(root)
  if parent <= 1 or parent == getCurrentProcessId() or
      parentPidOf(parent) != getCurrentProcessId():
    return -1
  let comm = try: readFile("/proc" / $parent / "comm").strip()
             except IOError: ""
  let name = shim.extractFilename()
  if comm != name[0 ..< min(15, name.len)]: -1 else: parent

proc eventually(ceilingMs: int; cond: proc (): bool): bool =
  let deadline = epochTime() + ceilingMs / 1000
  while epochTime() < deadline:
    if cond(): return true
    sleep(20)
  cond()

proc namedPids(path: string; want: int; ceilingMs = 20_000): seq[(string, int)] =
  ## The "<name> <pid>" lines of `path` once there are at least `want`.
  let deadline = epochTime() + ceilingMs / 1000
  while true:
    result = @[]
    if fileExists(path):
      for line in readFile(path).splitLines():
        let f = line.splitWhitespace()
        if f.len == 2: result.add((f[0], parseInt(f[1])))
    if result.len >= want or epochTime() > deadline: return
    sleep(20)

proc builtShimReaperFindings(shim: string): seq[string] =
  ## The reaper as the shim build linked it (its flags, not this test's):
  ## every function of the reaper (`ct_rp_*`, `ct_reaper_*`) may call or jump
  ## only to the reaper's own functions, never through a PLT or the GOT, with
  ## no indirect call, and must not read the thread pointer.
  let syms = run("readelf", @["-sW", shim])
  if syms.code != 0: return @["readelf -s failed: " & syms.output]
  var ranges: seq[(int, int, string)]
  for line in syms.output.splitLines():
    let f = line.splitWhitespace()
    if f.len >= 8 and f[3] == "FUNC" and
        (f[7].startsWith("ct_rp_") or f[7].startsWith("ct_reaper_")):
      let size = if f[2].startsWith("0x"): parseHexInt(f[2]) else: parseInt(f[2])
      let start = parseHexInt(f[1])
      if size > 0: ranges.add((start, start + size, f[7]))
  if ranges.len == 0: return @["no reaper function in the shim's symbols"]
  # No dynamic relocation may land in the reaper's code or data: nothing
  # applies one when the kernel runs the shim.
  var spans = ranges
  for line in syms.output.splitLines():
    let f = line.splitWhitespace()
    if f.len >= 8 and f[3] == "OBJECT" and f[7].startsWith("ct_rp_"):
      let size = if f[2].startsWith("0x"): parseHexInt(f[2]) else: parseInt(f[2])
      let start = parseHexInt(f[1])
      if size > 0: spans.add((start, start + size, f[7]))
  let dynamic = run("readelf", @["-rW", shim])
  for line in dynamic.output.splitLines():
    let f = line.splitWhitespace()
    if f.len >= 3 and f[2].startsWith("R_"):
      let at = try: parseHexInt(f[0]) except ValueError: -1
      for (a, b, name) in spans:
        if at >= a and at < b:
          result.add name & ": dynamic relocation " & line.strip()
  for (a, b, name) in ranges:
    let code = run("objdump", @["-d", "--start-address=0x" & toHex(a),
      "--stop-address=0x" & toHex(b), shim])
    if code.code != 0: return result & @["objdump failed: " & code.output]
    for line in code.output.splitLines():
      let lower = line.toLowerAscii()
      if "@plt" in lower or "_global_offset_table_" in lower or "@got" in lower:
        result.add name & ": " & line.strip()
      elif "%fs:" in line or "%gs:" in line or "tpidr_el0" in line or
          "tpidruro" in line or "c13, c0, 3" in line:
        result.add name & ": thread pointer: " & line.strip()
      elif ("\tcall" in line or "\tjmp" in line or "\tbl\t" in line or
            "\tblx" in line) and "*" in line:
        result.add name & ": indirect: " & line.strip()
      elif ("\tcall" in line or "\tbl\t" in line or "\tjmp" in line or
            "\tb\t" in line) and '<' in line:
        # A call or a direct jump (a tail call) may reach only the reaper.
        let target = line[line.rfind('<') + 1 .. ^1].strip(chars = {'>', ' '})
        if not (target.startsWith("ct_rp_") or target.startsWith("ct_reaper_")):
          result.add name & ": reaches " & target

## The recycled-group case runs as its own process inside a new user and pid
## namespace, where `ns_last_pid` can place a decoy at the reaped root's pid.
## It reports through its exit status and a line on stdout.
const DecoyHostFlag = "--io-mon-fault-decoy-host"

proc runDecoyHost(fixture: string): int =
  ## The root leaves a setsid'd grandchild and exits; the reaper reaps the
  ## root, so its pid is free. A decoy is then put at exactly that pid, in a
  ## group of its own, and the monitor is cancelled. The tree must die and
  ## the decoy must not: the reaper signals only its own unreaped children.
  let work = faultWork("decoy")
  let grandchildFile = work / "grandchild.pid"
  var handle = startMonitor(faultRequest(fixture,
    @["orphan-linger", grandchildFile], work, "decoy"))
  let grandchild = readPid(grandchildFile)
  while not pollMonitor(handle):
    sleep(5)
  let root = int(handle.rootPid)
  # The root is reaped once pollMonitor has its status (the reaper reported
  # its exit after waitid returned it).
  writeFile("/proc/sys/kernel/ns_last_pid", $(root - 1))
  let decoyFile = work / "decoy.txt"
  let decoy = startProcess(fixture, args = ["decoy", decoyFile])
  awaitFile(decoyFile)
  let fields = readFile(decoyFile).splitWhitespace()
  if parseInt(fields[0]) != root or parseInt(fields[1]) != root:
    echo "DECOY-NOT-PLACED root=", root, " decoy=", fields.join(" ")
    killQuietly(grandchild)
    kill(decoy)
    discard finishMonitor(move(handle))
    return 3
  cancelMonitor(handle)
  discard finishMonitor(move(handle))
  let decoyAlive = processIsRunning(uint64(root))
  let grandchildAlive = processIsRunning(uint64(grandchild))
  echo "DECOY decoy-alive=", decoyAlive, " grandchild-alive=", grandchildAlive
  kill(decoy)
  discard decoy.waitForExit()
  killQuietly(grandchild)
  removeDir(work)
  if decoyAlive and not grandchildAlive: 0 else: 1

if paramCount() == 2 and paramStr(1) == DecoyHostFlag:
  quit(runDecoyHost(paramStr(2)))


suite "io-mon decomposed host API":

  test "t_a_dropped_handle_cannot_orphan_a_producer":
    check shmGSetSupported
    let shimLib = ensureShim()
    check shimLib.len > 0

    let work = getTempDir() / ("io-mon-dh2-drop-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let input = work / "dropped-handle-input.txt"
    writeFile(input, "dropped handle marker\n")
    let ready = work / "producer.ready"
    let done = work / "producer.done"
    let depPath = work / "dropped.iomon"
    let producer = buildC(work, "dh2_lingering_producer", lingeringProducerSrc)

    let before = monitorLifecycleCounts()
    let fragmentsBefore = fragmentDirsOfThisProcess().len

    var req: FsSnoopRequest
    req.command = @[producer, ready, input, $(DropLingerMs * 1000), done]
    req.depFilePath = depPath
    req.streamMode = fsoNone

    var childPid = 0'u64
    var fragmentsWhileLive = 0
    var liveWhileLive = 0
    var polledFalse = false

    block dropTheHandle:
      var handle = startMonitor(req)
      childPid = handle.rootPid

      # The producer is DEMONSTRABLY live at the moment of the drop: it has
      # published its ready marker and it is still lingering. Without this the
      # case could pass against a child that had already exited on its own,
      # which proves nothing about ordering.
      awaitFile(ready)
      polledFalse = not pollMonitor(handle)
      fragmentsWhileLive = fragmentDirsOfThisProcess().len
      liveWhileLive = monitorLifecycleCounts().live
      check handle.live
      check childPid != 0
      check processIsRunning(childPid)

      # …and now the handle is simply DROPPED. No `finishMonitor`, no `defer`,
      # no cleanup call of any kind — the scope just ends. (What the drop COSTS
      # is measured by the next case; this one is about what it GUARANTEES.)

    checkpoint("childPid=" & $childPid & " fragmentsBefore=" & $fragmentsBefore &
      " fragmentsWhileLive=" & $fragmentsWhileLive)

    check polledFalse                     # the child really was still running
    check fragmentsWhileLive == fragmentsBefore + 1
    check liveWhileLive == before.live + 1

    let after = monitorLifecycleCounts()
    checkpoint("counts before=" & $before & " after=" & $after)

    # (1) THE ORDERING, asked from the PRODUCER's own side. The consumer is
    #     released only after the monitored root has been reaped, so there is no
    #     window in which a live producer faces a deleted fragment directory —
    #     which is precisely the incident of event-transport-and-loss-freedom.md
    #     §4.1 (a descendant appending to an
    #     unlinked `.iomon-frag` until it filled the root tmpfs). The child
    #     `stat`s its own `REPRO_MONITOR_FRAGMENT_DIR` as its last act and
    #     reports what it found.
    check fileExists(done)                       # …and it ran to completion
    # Read defensively: when the drop DOES orphan the producer this file has
    # not been written yet, and a raising `readFile` would abort the case
    # before its remaining primary assertions had a chance to report.
    let verdict =
      if fileExists(done): readFile(done).strip() else: "<no verdict written>"
    checkpoint("producer's verdict on its fragment dir: " & verdict)
    check verdict == "present"                   # not "missing", not "unset"
    #     It is also no longer running now that the scope has ended.
    check not processIsRunning(childPid)

    # (2) The scratch state the incident (event-transport-and-loss-freedom.md
    #     §4.1) grew inside is GONE — released by
    #     the drop, not left for the next reboot.
    check fragmentDirsOfThisProcess().len == fragmentsBefore

    # (3) The module's own census agrees: nothing is outstanding. `released`
    #     advanced without `finished` doing so, which is precisely the shape of
    #     "a handle was dropped rather than finished".
    check after.started == before.started + 1
    check after.released == before.released + 1
    check after.finished == before.finished
    check after.live == before.live

    # (4) Dropping costs the EVIDENCE. A dropped handle never wrote a depfile,
    #     which is what makes (1)–(3) a safety guarantee rather than a silent
    #     second way to finish a monitor.
    check not fileExists(depPath)

    removeDir(work)

  test "t_a_dropped_handle_waits_for_its_producer":
    ## Split out of the case above so the WAIT has its own primary assertion
    ## and its own failure line: (1) there proves the child completed, this
    ## proves the DROP is what waited for it. A destructor that released the
    ## consumer and walked away would satisfy "the child completed eventually"
    ## while still leaving the orphan window open.
    check shmGSetSupported
    let shimLib = ensureShim()
    check shimLib.len > 0

    let work = getTempDir() / ("io-mon-dh2-dropwait-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let input = work / "drop-wait-input.txt"
    writeFile(input, "drop wait marker\n")
    let ready = work / "waiter.ready"
    let done = work / "waiter.done"
    let producer = buildC(work, "dh2_lingering_producer2", lingeringProducerSrc)

    var req: FsSnoopRequest
    req.command = @[producer, ready, input, $(DropLingerMs * 1000), done]
    req.depFilePath = work / "drop-wait.iomon"
    req.streamMode = fsoNone

    var dropStart: MonoTime
    var doneExistedBeforeDrop = true
    block:
      var handle = startMonitor(req)
      awaitFile(ready)
      doneExistedBeforeDrop = fileExists(done)
      dropStart = getMonoTime()
      # dropped here
    let elapsedMs = inMilliseconds(getMonoTime() - dropStart)

    checkpoint("drop cost " & $elapsedMs & "ms (floor " & $DropWaitFloorMs &
      "ms, child linger " & $DropLingerMs & "ms)")

    # The child had NOT finished when the handle was dropped …
    check not doneExistedBeforeDrop
    # … so leaving the scope must have cost at least the child's remaining
    # lifetime. A destructor that skipped the wait returns in ~0ms.
    check elapsedMs >= DropWaitFloorMs
    check fileExists(done)

    removeDir(work)

  test "t_n_monitors_interleave_in_one_poll_loop":
    check shmGSetSupported
    let shimLib = ensureShim()
    check shimLib.len > 0

    const n = 3
    let work = getTempDir() / ("io-mon-dh2-poll-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let gate = work / "gate.open"
    let child = buildC(work, "dh2_gated_rendezvous", gatedRendezvousSrc)

    # Disjoint input sets whose basenames are not substrings of one another —
    # the cross-contamination assertions match on substrings.
    var inputs, readys, dones, depPaths: array[n, string]
    for i in 0 ..< n:
      inputs[i] = work / ("input-only-for-job" & $i & ".txt")
      writeFile(inputs[i], "job " & $i & "\n")
      readys[i] = work / ("job" & $i & ".ready")
      dones[i] = work / ("job" & $i & ".done")
      depPaths[i] = work / ("job" & $i & ".iomon")

    let before = monitorLifecycleCounts()

    # ---- start ALL of them before waiting on ANY of them ------------------
    var handles: seq[MonitorHandle] = @[]
    for i in 0 ..< n:
      var req: FsSnoopRequest
      req.command = @[child, readys[i], gate, inputs[i], dones[i]]
      for j in 0 ..< n:
        if j != i:
          req.command.add readys[j]
      req.depFilePath = depPaths[i]
      req.streamMode = fsoNone
      handles.add startMonitor(req)

    let liveAfterStart = monitorLifecycleCounts().live
    checkpoint("live monitors after starting " & $n & ": " & $liveAfterStart)
    # N consumers and N process trees exist AT THE SAME TIME. Under a blocking
    # `runMonitored` this number could never exceed `before.live + 1`.
    check liveAfterStart == before.live + n

    # Every child is now parked on the gate, having already seen its peers —
    # which is only reachable if all three are running simultaneously.
    for i in 0 ..< n:
      awaitFile(readys[i])

    # ---- poll does not block ----------------------------------------------
    # Measured while every child is deterministically parked (the gate is shut),
    # so a `pollMonitor` that waited would have to wait the full 30s ceiling.
    let sweepStart = getMonoTime()
    var falsePolls = 0
    for i in 0 ..< n:
      if not pollMonitor(handles[i]):
        inc falsePolls
    let sweepMs = inMilliseconds(getMonoTime() - sweepStart)
    checkpoint("one poll sweep over " & $n & " parked monitors took " &
      $sweepMs & "ms, " & $falsePolls & " reported still-running")
    check falsePolls == n                # poll tells the truth about running
    check sweepMs < 500                  # …without blocking to find out
    for i in 0 ..< n:
      check not handles[i].hasExited     # and the handle records that answer

    # ---- release them and drive the loop ----------------------------------
    writeFile(gate, "go\n")

    var results: array[n, MonitorResult]
    var finished: array[n, bool]
    var remaining = n
    var loopIterations = 0
    let loopStart = getMonoTime()
    while remaining > 0:
      inc loopIterations
      if inMilliseconds(getMonoTime() - loopStart) > 60_000:
        raise newException(IOError,
          "poll loop ceiling: " & $remaining & " monitor(s) never completed")
      for i in 0 ..< n:
        if finished[i]:
          continue
        if pollMonitor(handles[i]):
          finished[i] = true
          dec remaining
          # `finishMonitor` CONSUMES the handle: the result is obtainable only
          # by giving up the right to poll it again.
          results[i] = finishMonitor(move(handles[i]))
      if remaining > 0:
        sleep(5)

    let after = monitorLifecycleCounts()
    for i in 0 ..< n:
      checkpoint("job " & $i & ": exit=" & $results[i].exitCode &
        " completeness=" & $results[i].completeness &
        " records=" & $results[i].records.len)

    # (1) GENUINELY CONCURRENT. Exit 0 is reachable only through the peer
    #     rendezvous AND the gate; a serialised host's first child exits 3 or 6.
    for i in 0 ..< n:
      check results[i].exitCode == 0
      check fileExists(dones[i])

    # (2) Each edge is honestly complete …
    for i in 0 ..< n:
      check results[i].completeness == mcComplete

    # (3) … carries its OWN input …
    for i in 0 ..< n:
      check hasFileRead(results[i].records, inputs[i])
      check results[i].depFilePath == depPaths[i]
      check fileExists(depPaths[i])

    # (4) … and none of the others'.
    for i in 0 ..< n:
      for j in 0 ..< n:
        if i != j:
          check not anyPathMentions(results[i].records,
            "input-only-for-job" & $j)

    # (5) The census closes: N started, N finished, N released, none live.
    checkpoint("counts before=" & $before & " after=" & $after &
      " loopIterations=" & $loopIterations)
    check after.started == before.started + n
    check after.finished == before.finished + n
    check after.released == before.released + n
    check after.live == before.live

    removeDir(work)

  test "t_runMonitored_is_the_decomposed_form":
    check shmGSetSupported
    let shimLib = ensureShim()
    check shimLib.len > 0

    let work = getTempDir() / ("io-mon-dh2-delegate-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let input = work / "delegation-input.txt"
    writeFile(input, "delegation marker\n")
    let ready = work / "delegate.ready"
    let done = work / "delegate.done"
    let producer = buildC(work, "dh2_short_producer", lingeringProducerSrc)

    # ---- (A) RUNTIME: `runMonitored` goes through the decomposed entry points.
    var req: FsSnoopRequest
    req.command = @[producer, ready, input, "0", done]
    req.depFilePath = work / "delegate.iomon"
    req.streamMode = fsoNone

    let before = monitorLifecycleCounts()
    let res = runMonitored(req)
    let after = monitorLifecycleCounts()

    checkpoint("runMonitored: exit=" & $res.exitCode & " completeness=" &
      $res.completeness & " counts before=" & $before & " after=" & $after)
    check res.exitCode == 0
    check res.completeness == mcComplete
    check hasFileRead(res.records, input)

    # One `startMonitor`, one `finishMonitor`, one release, nothing left live.
    # A `runMonitored` that spawned and waited on its own would move none of
    # these.
    check after.started == before.started + 1
    check after.finished == before.finished + 1
    check after.released == before.released + 1
    check after.live == before.live

    # ---- (B) The decomposed path answers the same for the same action.
    # NOTE this is a SHAPE agreement (exit status, completeness, the captured
    # input), not the byte-identical evidence diff, which
    # test_io_mon_evidence_identical_across_launch_paths makes. What it adds
    # here is that the delegation is not merely book-keeping: driving the two
    # halves by hand reproduces the batch result.
    let ready2 = work / "decomposed.ready"
    let done2 = work / "decomposed.done"
    var req2: FsSnoopRequest
    req2.command = @[producer, ready2, input, "0", done2]
    req2.depFilePath = work / "decomposed.iomon"
    req2.streamMode = fsoNone

    var handle = startMonitor(req2)
    while not pollMonitor(handle):
      sleep(5)
    let res2 = finishMonitor(move(handle))

    checkpoint("decomposed: exit=" & $res2.exitCode & " completeness=" &
      $res2.completeness)
    check res2.exitCode == res.exitCode
    check res2.completeness == res.completeness
    check hasFileRead(res2.records, input)

    # The handle was CONSUMED by that `finishMonitor`. Nim will not reliably
    # refuse a use-after-move at compile time — a moved-from value is simply
    # zeroed — so the consumption is enforced where it can be: a spent handle
    # is not live, and both entry points say so loudly instead of quietly
    # operating on nothing (`finishMonitor` would otherwise merge an empty
    # fragment directory and hand back a cheerful, empty `MonitorResult`).
    check not handle.live
    expect ValueError:
      discard finishMonitor(move(handle))
    expect ValueError:
      discard pollMonitor(handle)

    # ---- (C) SOURCE: there is only ONE implementation to agree with.
    let body = runMonitoredBodyLines()
    checkpoint("runMonitored body: " & $body)
    check body == @["finishMonitor(startMonitor(request))"]

    removeDir(work)

suite "io-mon processes killed by a fault signal":
  let shim = ensureShim()
  let fixtureWork = faultWork("fixture")
  let fixture = buildC(fixtureWork, "fault_fixture", faultFixtureSrc)
  let input = fixtureWork / "input.txt"
  writeFile(input, "read before the fault\n")

  test "t_root_killed_by_each_fault_signal_is_a_loss":
    # Every signal of the root's set, on the batch path; SIGSEGV on the
    # polled path too, which must agree.
    let work = faultWork("root")
    for (sig, name) in [(SIGSEGV, "SIGSEGV"), (SIGBUS, "SIGBUS"),
                        (SIGILL, "SIGILL"), (SIGFPE, "SIGFPE"),
                        (SIGSYS, "SIGSYS"), (SIGTRAP, "SIGTRAP"),
                        (SIGABRT, "SIGABRT")]:
      let res = runMonitored(faultRequest(fixture,
        @["raise", $sig, input], work, name))
      let losses = faultLosses(res.records)
      checkpoint(name & ": exit=" & $res.exitCode & " completeness=" &
        $res.completeness & " losses=" & $losses)
      check res.exitCode == 128 + int(sig)
      check res.completeness == mcIncomplete
      check hasFileRead(res.records, input)
      check losses.len == 1
      check losses.anyIt(it.endsWith(" died by " & name))
    var handle = startMonitor(faultRequest(fixture,
      @["raise", $SIGSEGV, input], work, "polled"))
    while not pollMonitor(handle):
      sleep(5)
    let root = handle.rootPid
    let polled = finishMonitor(move(handle))
    checkpoint("polled: " & $faultLosses(polled.records))
    check polled.exitCode == 128 + int(SIGSEGV)
    check polled.completeness == mcIncomplete
    check faultLosses(polled.records) ==
      @["monitored process " & $root & " died by SIGSEGV"]
    removeDir(work)

  test "t_a_root_that_exits_139_or_is_terminated_is_not_a_fault":
    # The controls. exit(139) has the exit code of a SIGSEGV death and is not
    # one: the rule reads the raw wait status, never the shell's 128+n. A
    # SIGTERM is an external kill, not a fault.
    let work = faultWork("controls")
    let exited = runMonitored(faultRequest(fixture, @["exit", "139"], work,
      "exit139"))
    checkpoint("exit 139: " & $exited.completeness & " " &
      $faultLosses(exited.records))
    check exited.exitCode == 139
    check faultLosses(exited.records).len == 0
    check exited.completeness == mcComplete
    let normal = runMonitored(faultRequest(fixture, @["exit", "0"], work,
      "exit0"))
    check normal.exitCode == 0
    check normal.completeness == mcComplete
    let terminated = runMonitored(faultRequest(fixture,
      @["raise", $SIGTERM, input], work, "sigterm"))
    checkpoint("SIGTERM: " & $terminated.completeness & " " &
      $faultLosses(terminated.records))
    check terminated.exitCode == 128 + int(SIGTERM)
    check faultLosses(terminated.records).len == 0
    check terminated.completeness == mcComplete
    removeDir(work)

  test "t_a_child_its_monitored_parent_reaps_is_reported_by_the_parent":
    # The child never reaches the reaper, so the parent's shim reports it,
    # whichever way the parent reaps: the C runtime's wait family (with and
    # without a status buffer) and a wait4 at a syscall instruction of the
    # program's own. SIGABRT is not a fault for a descendant.
    let work = faultWork("reap")
    for how in ["waitpid", "waitpid-null", "wait4", "waitid", "raw",
                "raw-nohang-null", "syscall-null"]:
      let pidFile = work / (how & ".pid")
      let res = runMonitored(faultRequest(fixture,
        @["reap", how, $SIGSEGV, pidFile], work, how))
      let child = readPid(pidFile)
      checkpoint(how & ": exit=" & $res.exitCode & " " & $res.completeness &
        " " & $faultLosses(res.records))
      check res.exitCode == 0
      check res.completeness == mcIncomplete
      check faultLosses(res.records) ==
        @["monitored process " & $child & " died by SIGSEGV"]
    # A wait at a syscall instruction of the program's own that blocks, with
    # no status buffer, runs in the program's context: it reaped a child
    # whose end nobody can read now, which is a loss of its own.
    let nullFile = work / "raw-null.pid"
    let unread = runMonitored(faultRequest(fixture,
      @["reap", "raw-null", $SIGSEGV, nullFile], work, "raw-null"))
    let unreadChild = readPid(nullFile)
    let unreadLosses = unread.records.filterIt(it.kind == mrEventLoss and
      "reaped without its status" in it.detail).mapIt(lossText(it.detail))
    checkpoint("raw-null: " & $unread.completeness & " " & $unreadLosses)
    check unread.exitCode == 0
    check unread.completeness == mcIncomplete
    check unreadLosses == @["monitored process " & $unreadChild &
      " was reaped without its status: how it ended is not known"]
    let abrtFile = work / "abrt.pid"
    let aborted = runMonitored(faultRequest(fixture,
      @["reap", "waitpid", $SIGABRT, abrtFile], work, "abrt"))
    checkpoint("SIGABRT child: " & $aborted.completeness & " " &
      $faultLosses(aborted.records))
    check aborted.exitCode == 0
    check faultLosses(aborted.records).len == 0
    check aborted.completeness == mcComplete
    removeDir(work)

  test "t_an_orphan_killed_by_a_fault_is_reported_by_the_reaper":
    let work = faultWork("orphan")
    let pidFile = work / "grandchild.pid"
    let res = runMonitored(faultRequest(fixture, @["orphan", pidFile], work,
      "orphan"))
    let grandchild = readPid(pidFile)
    checkpoint("orphan: " & $res.completeness & " " &
      $faultLosses(res.records))
    check res.exitCode == 0
    check res.completeness == mcIncomplete
    check faultLosses(res.records) ==
      @["monitored process " & $grandchild & " died by SIGSEGV"]
    removeDir(work)

  test "t_each_monitor_reports_only_its_own_orphans":
    # Two monitors in one host at once, each with an orphan killed by
    # SIGSEGV, and an unmonitored child of the host's own: each loss lands in
    # its own capture only, and the host's child keeps its status.
    let work = faultWork("two")
    let fileA = work / "a.pid"
    let fileB = work / "b.pid"
    var a = startMonitor(faultRequest(fixture, @["orphan", fileA], work, "a"))
    var b = startMonitor(faultRequest(fixture, @["orphan", fileB], work, "b"))
    let own = startProcess(fixture, args = ["exit", "7"])
    var aDone, bDone = false
    while not (aDone and bDone):
      if not aDone: aDone = pollMonitor(a)
      if not bDone: bDone = pollMonitor(b)
      sleep(5)
    let resA = finishMonitor(move(a))
    let resB = finishMonitor(move(b))
    check own.waitForExit() == 7
    own.close()
    let pidA = readPid(fileA)
    let pidB = readPid(fileB)
    checkpoint("a: " & $faultLosses(resA.records) & " b: " &
      $faultLosses(resB.records))
    check faultLosses(resA.records) ==
      @["monitored process " & $pidA & " died by SIGSEGV"]
    check faultLosses(resB.records) ==
      @["monitored process " & $pidB & " died by SIGSEGV"]
    removeDir(work)

  test "t_a_daemon_still_works_and_outliving_the_root_is_a_loss":
    # A double-forked daemon keeps running after the capture, as before; its
    # parent while the capture lasts is the reaper (the shim file itself), not
    # init. It outlived the root, so its later I/O is not captured: the
    # capture is incomplete and names it.
    let work = faultWork("daemon")
    let infoFile = work / "daemon.txt"
    let res = runMonitored(faultRequest(fixture, @["daemon", infoFile], work,
      "daemon"))
    awaitFile(infoFile)
    let fields = readFile(infoFile).splitWhitespace()
    let daemon = parseInt(fields[0])
    let parent = parseInt(fields[1])
    let detached = res.records.filterIt(it.kind == mrEventLoss and
      "outlived the root and were detached" in it.detail)
    checkpoint("daemon " & $daemon & " parent " & $parent & ": " &
      $res.completeness & " " & $detached.mapIt(it.detail))
    check res.exitCode == 0
    check parent != 1
    check parent != getCurrentProcessId()
    check res.completeness == mcIncomplete
    check detached.len == 1
    check detached.anyIt(" pids=" & $daemon & " " in it.detail)
    check processIsRunning(uint64(daemon))
    killQuietly(daemon)
    removeDir(work)

  test "t_cancel_kills_the_tree_including_a_process_that_left_its_group":
    let work = faultWork("cancel")
    let pidFile = work / "grandchild.pid"
    var handle = startMonitor(faultRequest(fixture, @["linger", pidFile],
      work, "cancel"))
    let grandchild = readPid(pidFile)
    let root = handle.rootPid
    cancelMonitor(handle)
    let res = finishMonitor(move(handle))
    checkpoint("cancel: exit=" & $res.exitCode & " " &
      $faultLosses(res.records))
    check res.exitCode == 128 + int(SIGKILL)
    check faultLosses(res.records).len == 0
    check not processIsRunning(root)
    check not processIsRunning(uint64(grandchild))
    removeDir(work)

  test "t_cancel_after_the_root_is_reaped_signals_nothing_outside_the_tree":
    # Runs this program again as the host, inside a new user and pid
    # namespace (`runDecoyHost`).
    let unshare = findExe("unshare")
    if unshare.len == 0:
      skipOrRequireUserns("no unshare(1) on PATH")
    else:
      let probe = run(unshare, @["--user", "--map-root-user", "true"])
      if probe.code != 0:
        skipOrRequireUserns("unprivileged user namespaces refused: " &
          probe.output.strip())
      else:
        let host = run(unshare, @["--user", "--map-root-user", "--pid",
          "--fork", "--mount", "--mount-proc", getAppFilename(),
          DecoyHostFlag, fixture])
        checkpoint("decoy host (exit " & $host.code & "): " & host.output)
        check host.code == 0
        check "decoy-alive=true grandchild-alive=false" in host.output

  test "t_the_root_inherits_the_hosts_descriptors_and_none_of_the_reapers":
    # The host holds an inheritable pipe of its own, at whatever low numbers
    # it gets: the root must have both ends at the same numbers, as osproc
    # gave them. And every pipe the root holds must be one this host could
    # give it: none of the reaper's (the plan, or the report, whose read end
    # is the one new pipe this host holds after the start).
    let work = faultWork("fds")
    let outFile = work / "fds.txt"
    let release = work / "release"
    var own: array[2, cint]
    check posix.pipe(own) == 0
    proc fdLinks(): seq[(string, bool)] =
      ## This process's descriptors: the link, and whether it is inherited.
      for kind, path in walkDir("/proc/self/fd"):
        let info = try: readFile("/proc/self/fdinfo/" & path.extractFilename)
                   except IOError: ""
        var inherited = false
        for line in info.splitLines():
          if line.startsWith("flags:"):
            inherited = (parseOctInt(line[6 .. ^1].strip()) and 0o2000000) == 0
        let link = try: expandSymlink(path) except OSError: ""
        if link.len > 0: result.add((link, inherited))
    let before = fdLinks()
    var handle = startMonitor(faultRequest(fixture,
      @["fds", outFile, release], work, "fds"))
    awaitFile(outFile)
    var rootFds: seq[(int, string)]
    for line in readFile(outFile).splitLines():
      let at = line.find(' ')
      if at > 0: rootFds.add((parseInt(line[0 ..< at]), line[at + 1 .. ^1]))
    var inheritable, reportPipes: seq[string]
    for (link, inherited) in before:
      if inherited: inheritable.add link
    for (link, inherited) in fdLinks():
      if (link.startsWith("pipe:") or link.startsWith("socket:")) and
          not before.anyIt(it[0] == link):
        reportPipes.add link
    checkpoint("own pipe " & $own & "; root " & $rootFds & "; report " &
      $reportPipes)
    for fd in own:
      let link = expandSymlink("/proc/self/fd/" & $fd)
      check rootFds.anyIt(it[0] == int(fd) and it[1] == link)
    check reportPipes.len > 0
    check not rootFds.anyIt(it[1] in reportPipes)
    check rootFds.allIt(not (it[1].startsWith("pipe:") or
      it[1].startsWith("socket:")) or it[1] in inheritable)
    writeFile(release, "")
    let res = finishMonitor(move(handle))
    check res.exitCode == 0
    discard posix.close(own[0])
    discard posix.close(own[1])
    removeDir(work)

  test "t_the_reaper_keeps_none_of_the_hosts_descriptors":
    # A pipe this host gives the root reaches end-of-file once the root and
    # the tree have closed it, even while the reaper still holds a lingering
    # descendant: the reaper closed its copy when the root started.
    let work = faultWork("held")
    let pidFile = work / "lingerer.pid"
    var p: array[2, cint]
    check posix.pipe(p) == 0
    discard fcntl(p[0], F_SETFD, FD_CLOEXEC)
    var handle = startMonitor(faultRequest(fixture,
      @["closer-linger", pidFile], work, "held"))
    let lingerer = readPid(pidFile)
    discard posix.close(p[1])
    var eof = false
    let deadline = epochTime() + 10
    while not eof and epochTime() < deadline:
      var pfd = TPollfd(fd: p[0], events: POLLIN)
      if posix.poll(addr pfd, 1, 100) > 0:
        var b: array[64, char]
        eof = posix.read(p[0], addr b[0], b.len) == 0
    checkpoint("eof " & $eof & " lingerer alive " &
      $processIsRunning(uint64(lingerer)))
    check eof
    check processIsRunning(uint64(lingerer))
    cancelMonitor(handle)
    discard finishMonitor(move(handle))
    check not processIsRunning(uint64(lingerer))
    discard posix.close(p[0])
    removeDir(work)

  test "t_no_other_process_can_open_the_reapers_descriptors":
    # The reaper is not dumpable: this process (the same user) cannot open
    # any of its descriptors through /proc, the report included, nor read its
    # executable's link or open its memory, which the kernel allows a
    # process of the same user only while the target is dumpable. The
    # control: the root, which is dumpable, allows each of them.
    let work = faultWork("dumpable")
    let pidFile = work / "grandchild.pid"
    var handle = startMonitor(faultRequest(fixture, @["linger", pidFile],
      work, "dumpable"))
    let grandchild = readPid(pidFile)
    let root = int(handle.rootPid)
    let reaper = reaperOf(root, shim)
    check reaper > 0
    proc openable(pid: int): seq[int] =
      ## The descriptors of `pid` this process can open through /proc. The
      ## check is the kernel's access check on the process, whatever the
      ## mode, so the same flags serve the reaper and the control.
      for n in 0 .. 255:
        let fd = posix.open(cstring("/proc/" & $pid & "/fd/" & $n),
          O_RDONLY or O_NONBLOCK)
        if fd >= 0:
          result.add n
          discard posix.close(fd)
    proc reaches(pid: int): tuple[exe, mem: bool] =
      ## Whether this process can read `pid`'s executable link and open its
      ## memory.
      try:
        result.exe = expandSymlink("/proc" / $pid / "exe").len > 0
      except OSError:
        result.exe = false
      let fd = posix.open(cstring("/proc/" & $pid & "/mem"), O_RDONLY)
      result.mem = fd >= 0
      if fd >= 0: discard posix.close(fd)
    let control = openable(root)
    let opened = if reaper > 0: openable(reaper) else: @[]
    let rootReach = reaches(root)
    let reaperReach = if reaper > 0: reaches(reaper) else: (true, true)
    checkpoint("root " & $root & " opened " & $control & " " & $rootReach &
      "; reaper " & $reaper & " opened " & $opened & " " & $reaperReach)
    check control.len > 0
    check rootReach.exe and rootReach.mem
    check opened.len == 0
    check not reaperReach.exe
    check not reaperReach.mem
    cancelMonitor(handle)
    discard finishMonitor(move(handle))
    killQuietly(grandchild)
    removeDir(work)

  test "t_a_report_out_of_order_is_a_loss":
    # A stand-in reaper writes a report that breaks the protocol's order: a
    # second exit, an exit for another process, a frame of unknown kind, a
    # frame after the end of the tree. Each frame is dropped and recorded.
    let work = faultWork("forged")
    let saved = getEnv("REPRO_MONITOR_SHIM_LIB")
    var found: seq[(string, seq[string])]
    try:
      for kind in ["dupexit", "wrongpid", "unknown", "afterempty"]:
        let fake = buildC(work, "librepro_monitor_shim_" & kind & ".so",
          forgedReportSrc)
        putEnv("REPRO_MONITOR_SHIM_LIB", fake)
        let res = runMonitored(faultRequest(fixture, @["touch",
          work / (kind & ".txt")], work, kind))
        found.add((kind, res.records.filterIt(it.kind == mrEventLoss and
          "reaper report was not valid" in it.detail).mapIt(lossText(it.detail))))
    finally:
      if saved.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", saved)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
    checkpoint($found)
    for (kind, losses) in found:
      checkpoint(kind & ": " & $losses)
      check losses.len >= 1
    removeDir(work)

  test "t_a_problem_the_reaper_reports_is_a_loss":
    # A report in order that says the children could not be listed, that a
    # cancel passed its bound, or that the host was taken for gone: each is a
    # loss, and nothing in it is invalid.
    let work = faultWork("problems")
    let saved = getEnv("REPRO_MONITOR_SHIM_LIB")
    var found: seq[(string, seq[string])]
    try:
      for kind in ["listfail", "linger", "hostlost"]:
        let fake = buildC(work, "librepro_monitor_shim_" & kind & ".so",
          forgedReportSrc)
        putEnv("REPRO_MONITOR_SHIM_LIB", fake)
        let res = runMonitored(faultRequest(fixture, @["touch",
          work / (kind & ".txt")], work, kind))
        found.add((kind, res.records.filterIt(it.kind == mrEventLoss).mapIt(
          lossText(it.detail))))
    finally:
      if saved.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", saved)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
    for (kind, losses) in found:
      checkpoint(kind & ": " & $losses)
      let want = case kind
        of "listfail": "could not list the processes that outlived the root"
        of "linger": "did not end within the cancel's bound"
        else: "took the host for gone"
      check losses.anyIt(want in it)
      check not losses.anyIt("not valid" in it)
    removeDir(work)

  test "t_no_other_process_can_open_the_hosts_report":
    # The host's end of the report is a socket: another process of the same
    # user cannot open it through /proc. The control: a pipe of this host,
    # which that process can.
    let work = faultWork("hostfd")
    let pidFile = work / "grandchild.pid"
    var control: array[2, cint]
    check posix.pipe(control) == 0
    var before: seq[string]
    for kind, path in walkDir("/proc/self/fd"):
      before.add path.extractFilename
    var handle = startMonitor(faultRequest(fixture, @["linger", pidFile],
      work, "hostfd"))
    let grandchild = readPid(pidFile)
    var opened, refused: seq[string]
    for kind, path in walkDir("/proc/self/fd"):
      let n = path.extractFilename
      if n in before: continue
      let link = try: expandSymlink(path) except OSError: ""
      if not link.startsWith("socket:"): continue
      let r = run(fixture, @["try-open", "/proc/" & $getCurrentProcessId() &
        "/fd/" & n])
      if r.code == 0: opened.add(n & " " & link) else: refused.add(n & " " & link)
    let ctl = run(fixture, @["try-open", "/proc/" & $getCurrentProcessId() &
      "/fd/" & $control[0]])
    checkpoint("refused " & $refused & " opened " & $opened & " control " &
      $ctl.code)
    check ctl.code == 0
    check refused.len >= 1
    check opened.len == 0
    cancelMonitor(handle)
    discard finishMonitor(move(handle))
    killQuietly(grandchild)
    discard posix.close(control[0])
    discard posix.close(control[1])
    removeDir(work)

  test "t_a_host_with_its_stdio_closed_keeps_its_run":
    # The io-mon CLI started with fds 0, 1 and 2 closed. The reaper's own
    # descriptors must not take those numbers (it closes 0-2 once the root
    # runs): the root runs to its end and the run is not taken for a lost host.
    let cli = buildTestCli(repoRoot)
    let work = faultWork("stdio")
    let ranFile = work / "ran.txt"
    let depfile = work / "s.iomon"
    let r = run(fixture, @["closed-stdio", cli, "run", "--depfile", depfile,
      "--", fixture, "sleep-touch", ranFile])
    var losses: seq[string]
    if fileExists(depfile):
      losses = readMonitorDepFile(depfile).records.filterIt(
        it.kind == mrEventLoss).mapIt(lossText(it.detail))
    checkpoint("exit " & $r.code & " ran " & $fileExists(ranFile) & " " &
      $losses)
    check r.code == 0
    check fileExists(ranFile)
    check not losses.anyIt("took the host for gone" in it)
    removeDir(work)

  test "t_a_reap_whose_status_cannot_be_copied_is_a_loss":
    # wait4 with an invalid rusage pointer: the kernel reaps the child, then
    # fails with EFAULT. The child's end cannot be read: the unknown loss.
    let work = faultWork("efault")
    let res = runMonitored(faultRequest(fixture, @["wait4-efault"], work,
      "efault"))
    let losses = res.records.filterIt(it.kind == mrEventLoss).mapIt(
      lossText(it.detail))
    checkpoint("efault: exit " & $res.exitCode & " " & $losses)
    check res.exitCode == 0
    check losses.anyIt("was reaped without its status" in it)
    removeDir(work)

  test "t_children_the_kernel_reaps_are_a_loss":
    # A monitored process whose children the kernel reaps (SIGCHLD ignored,
    # or SA_NOCLDWAIT): no wait and no reparenting, so a child's death by a
    # fault signal reaches nobody. Each route must record the loss FROM THE
    # PARENT itself (its pid on the record), not only through a child's own
    # report at its start, which the "-after" cases rule out by creating the
    # child before SIGCHLD is ignored.
    let work = faultWork("krc")
    proc krcRun(args: seq[string]; name: string):
        tuple[root: int64, parent, child: seq[string], exit: int] =
      let res = runMonitored(faultRequest(fixture, args, work, name))
      result.exit = res.exitCode
      for r in res.records:
        if r.kind == mrProcessSpawn and "io-mon-root-spawn" in r.detail:
          result.root = int64(r.childOsPid)
      for r in res.records:
        if r.kind == mrEventLoss and "are reaped by the kernel" in r.detail:
          if int64(r.osPid) == result.root and
              ("monitored process " & $result.root & " ") in r.detail:
            result.parent.add lossText(r.detail)
          else:
            result.child.add lossText(r.detail)
      checkpoint(name & ": exit " & $res.exitCode & " root " & $result.root &
        " parent " & $result.parent & " child " & $result.child & " all " &
        $res.records.filterIt(it.kind == mrEventLoss).mapIt(
          lossText(it.detail)))
    # Ignored, then a child: the parent records it when the child is made.
    for mode in ["krc-signal", "krc-forkpty"]:
      let r = krcRun(@[mode], mode)
      check r.exit == 0
      check r.parent.len >= 1
    # A child, then ignored through each route: the parent records it when
    # the action changes (a live child is counted then).
    for mode in ["krc-signal-after", "krc-sysv-after", "krc-ssignal-after",
                 "krc-raw-after", "krc-raw-inline-after",
                 "krc-raw-efault-after"]:
      let r = krcRun(@[mode], mode)
      check r.exit == 0
      check r.parent.len >= 1
      check r.child.len == 0
    # SA_NOCLDWAIT: at once, with no child at all.
    block:
      let r = krcRun(@["krc-nocldwait"], "krc-nocldwait")
      check r.parent.len >= 1
    # The ignored SIGCHLD inherited across an execve, the fork after it.
    block:
      let r = krcRun(@["krc-exec", fixture], "krc-exec")
      check r.parent.len >= 1
    # glibc's own vfork, unseen by the parent's shim: the child's report.
    block:
      let r = krcRun(@["krc-vfork", fixture], "krc-vfork")
      check r.child.len >= 1
    # Controls: no child, no loss; a child waited for is the ordinary loss.
    block:
      let r = krcRun(@["krc-no-child"], "no-child")
      check r.parent.len == 0
      check r.child.len == 0
    # With no /proc at all (an empty tmpfs over it) nothing can be listed,
    # and the shim of the image exec'd there cannot start either: the
    # capture fails closed (incomplete, with a loss) rather than taking
    # "nothing listed" for "no child".
    block:
      let res = runMonitored(faultRequest(fixture, @["ns-mask", "proc",
        fixture, "krc-no-child"], work, "no-child-unlisted"))
      if res.exitCode == 5:
        skipOrRequireUserns("user and mount namespaces are unavailable")
      else:
        let losses = res.records.filterIt(it.kind == mrEventLoss).mapIt(
          lossText(it.detail))
        checkpoint("no-child-unlisted: exit " & $res.exitCode & " " &
          $res.completeness & " " & $losses)
        check res.completeness == mcIncomplete
        check losses.len >= 1
    let waited = runMonitored(faultRequest(fixture,
      @["reap", "waitpid", $SIGSEGV, work / "waited.pid"], work, "waited"))
    let waitedLosses = waited.records.filterIt(it.kind == mrEventLoss).mapIt(
      lossText(it.detail))
    checkpoint("waited: " & $waitedLosses)
    check waitedLosses.anyIt(" died by SIGSEGV" in it)
    check not waitedLosses.anyIt("are reaped by the kernel" in it)
    removeDir(work)

  test "t_a_child_inherited_across_exec_is_counted_at_start":
    # The first monitored image is exec'd by a process no shim ran in, with
    # SIGCHLD ignored and a child (no shim either) alive: only the image's
    # own count of its children at start can see that child.
    when defined(amd64):
      let work = faultWork("krc-static")
      let wrapper = work / "krc-wrapper"
      writeFile(work / "krc-wrapper.c", staticKrcWrapperSrc)
      let built = run(getEnv("CC", "cc"), @[work / "krc-wrapper.c", "-static",
        "-nostdlib", "-nostartfiles", "-fno-stack-protector", "-fno-pie",
        "-no-pie", "-o", wrapper])
      checkpoint(built.output)
      require built.code == 0
      var req = faultRequest(wrapper, @[], work, "krc-static")
      req.command = @[wrapper, fixture]
      let res = runMonitored(req)
      proc fromRoot(res: MonitorResult): bool =
        ## The loss, recorded by the root (the wrapper's pid, which the
        ## exec'd image keeps) and naming it.
        var root = 0'i64
        for r in res.records:
          if r.kind == mrProcessSpawn and "io-mon-root-spawn" in r.detail:
            root = int64(r.childOsPid)
        res.records.anyIt(it.kind == mrEventLoss and
          "are reaped by the kernel" in it.detail and int64(it.osPid) == root and
          ("monitored process " & $root & " ") in it.detail)
      let losses = res.records.filterIt(it.kind == mrEventLoss).mapIt(
        lossText(it.detail))
      checkpoint("krc-static: exit " & $res.exitCode & " " & $losses)
      check fromRoot(res)
      # The same without the children files (an empty tmpfs over this
      # process's /proc/<pid>/task, mounted before the wrapper runs): the
      # parent field of every /proc/<pid>/stat finds the child.
      var masked = faultRequest(wrapper, @[], work, "krc-static-ppid")
      masked.command = @[fixture, "ns-mask", "task", wrapper, fixture]
      let mres = runMonitored(masked)
      if mres.exitCode == 5:
        skipOrRequireUserns("user and mount namespaces are unavailable")
      else:
        let mlosses = mres.records.filterIt(it.kind == mrEventLoss).mapIt(
          lossText(it.detail))
        checkpoint("krc-static-ppid: exit " & $mres.exitCode & " " & $mlosses)
        check fromRoot(mres)
      removeDir(work)
    else:
      echo "    SKIP: the static wrapper is x86_64 assembly"
      skip()

  test "t_cancel_reaches_every_descendant_round_by_round":
    # root -> A -> B (a subreaper) -> C (setsid; B alive) -> D, and Y, a
    # double-forked orphan of B. No process group is signalled: each round
    # kills the reaper's own children, and the next round their orphans.
    let work = faultWork("deep")
    let pids = work / "pids.txt"
    var handle = startMonitor(faultRequest(fixture, @["deep", pids], work,
      "deep"))
    let named = namedPids(pids, 5)
    let root = handle.rootPid
    cancelMonitor(handle)
    let res = finishMonitor(move(handle))
    let losses = res.records.filterIt(it.kind == mrEventLoss).mapIt(
      lossText(it.detail))
    checkpoint("deep " & $named & ": " & $losses)
    check named.len == 5
    check not processIsRunning(root)
    for (name, pid) in named:
      checkpoint(name)
      check not processIsRunning(uint64(pid))
    check not losses.anyIt("did not end within" in it or "not valid" in it)
    removeDir(work)

  test "t_a_cancel_ends_a_tree_that_keeps_forking":
    let work = faultWork("forker")
    let pids = work / "pids.txt"
    var handle = startMonitor(faultRequest(fixture, @["forker", pids], work,
      "forker"))
    discard namedPids(pids, 20)
    let started = epochTime()
    cancelMonitor(handle)
    let res = finishMonitor(move(handle))
    let took = epochTime() - started
    let named = namedPids(pids, 0, 0)
    let losses = res.records.filterIt(it.kind == mrEventLoss).mapIt(
      lossText(it.detail))
    checkpoint("forker: " & $named.len & " processes, " & $took & " s, " &
      $losses)
    check named.len >= 20
    check named.allIt(not processIsRunning(uint64(it[1])))
    check took < 20
    removeDir(work)

  test "t_a_sigterm_from_another_process_does_not_cancel":
    # Only the host cancels: a SIGTERM to the reaper from any other process
    # of the same user is ignored.
    let work = faultWork("sigterm")
    let pidFile = work / "grandchild.pid"
    var handle = startMonitor(faultRequest(fixture, @["linger", pidFile],
      work, "sigterm"))
    let grandchild = readPid(pidFile)
    let root = int(handle.rootPid)
    let reaper = reaperOf(root, shim)
    check reaper > 0
    if reaper > 0:
      let sent = run(fixture, @["sendsig", $reaper, $SIGTERM])
      check sent.code == 0
      # And one queued with this host's pid as its made-up sender.
      let queued = run(fixture, @["sigqueue-as", $reaper, $SIGTERM,
        $getCurrentProcessId()])
      check queued.code == 0
      sleep(500)
      check processIsRunning(uint64(reaper))
      check processIsRunning(uint64(root))
      check processIsRunning(uint64(grandchild))
    cancelMonitor(handle)
    discard finishMonitor(move(handle))
    check not processIsRunning(uint64(grandchild))
    removeDir(work)

  test "t_a_hangup_of_the_hosts_group_does_not_end_the_reaper":
    # The io-mon CLI as the host, leading a process group of its own, with
    # the reaper and the root in it. A SIGHUP to that group ends the root and
    # then the host, which finishes the capture first. The reaper survives
    # the SIGHUP: at the end of the capture it reports the setsid'd
    # grandchild that outlived the root (a reaper the SIGHUP had killed
    # could report nothing, and the capture would say it ended early).
    let cli = buildTestCli(repoRoot)
    let work = faultWork("hangup")
    let pidFile = work / "grandchild.pid"
    let depfile = work / "h.iomon"
    let host = startProcess(fixture, args = ["own-group", cli, "run",
      "--depfile", depfile, "--", fixture, "linger", pidFile],
      options = {poParentStreams})
    let grandchild = readPid(pidFile)
    let hostPid = host.processID
    check posix.kill(Pid(-hostPid), SIGHUP) == 0
    let code = host.waitForExit()
    host.close()
    var losses: seq[string]
    if fileExists(depfile):
      losses = readMonitorDepFile(depfile).records.filterIt(
        it.kind == mrEventLoss).mapIt(lossText(it.detail))
    checkpoint("host exit " & $code & "; " & $losses)
    check fileExists(depfile)
    check losses.anyIt("outlived the root and were detached" in it and
      (" pids=" & $grandchild) in it)
    check not losses.anyIt("reaper ended" in it)
    killQuietly(grandchild)
    removeDir(work)

  test "t_on_a_terminal_the_program_reads_it_and_gets_ctrl_c":
    # The root is in the host's process group, so on a terminal it is in the
    # foreground: it can read the terminal, and Ctrl-C reaches it.
    let cli = buildTestCli(repoRoot)
    let work = faultWork("pty")
    let readOut = work / "read.txt"
    let r1 = run(fixture, @["pty-run", "hello", "-", cli, "run", "--depfile",
      work / "r.iomon", "--", fixture, "tty-read", readOut])
    let got = if fileExists(readOut): readFile(readOut) else: "(none)"
    checkpoint("tty-read: " & r1.output & " got " & got)
    check "timeout" notin r1.output
    check got.startsWith("hello")
    let intOut = work / "int.txt"
    let r2 = run(fixture, @["pty-run", "^C", intOut, cli, "run", "--depfile",
      work / "i.iomon", "--", fixture, "tty-sigint", intOut])
    let said = if fileExists(intOut): readFile(intOut) else: "(none)"
    checkpoint("tty-sigint: " & r2.output & " said " & said)
    check "timeout" notin r2.output
    check said == "got-sigint"
    removeDir(work)

  test "t_a_shell_the_c_runtime_reaps_is_reported":
    # system(3) and pclose(3) reap their shell inside the C runtime: the
    # shim reports a fault death from what they return. wordexp(3) returns no
    # status for a command substitution's shell: that is the unknown loss.
    let work = faultWork("shells")
    var losses: seq[(string, seq[string])]
    for (name, args) in [("system", @["shell-segv", "system"]),
                         ("popen", @["shell-segv", "popen"]),
                         ("wordexp", @["wordexp-cmd"])]:
      let res = runMonitored(faultRequest(fixture, args, work, name))
      checkpoint(name & ": exit " & $res.exitCode)
      check res.exitCode == 0
      losses.add((name, res.records.filterIt(it.kind == mrEventLoss).mapIt(
        lossText(it.detail))))
    checkpoint($losses)
    for (name, l) in losses:
      if name == "wordexp":
        check l.anyIt("was reaped without its status" in it)
      else:
        check l.anyIt(it == "a monitored process died by SIGSEGV")
    removeDir(work)

  test "t_a_shim_the_host_cannot_run_still_monitors_the_step":
    # A shim installed without its execute bit can still be preloaded, but
    # not run as the reaper: the step runs as before, and the capture says
    # the reaper's account is missing.
    let work = faultWork("noexec")
    let copy = work / "librepro_monitor_shim.so"
    copyFile(shim, copy)
    setFilePermissions(copy, {fpUserRead, fpUserWrite, fpGroupRead,
                              fpOthersRead})
    # The shim is found through the host's own environment.
    let saved = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", copy)
    let res = try:
        runMonitored(faultRequest(fixture, @["raise", $SIGSEGV, input],
          work, "noexec"))
      finally:
        if saved.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", saved)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
    let refusals = res.records.filterIt(it.kind == mrEventLoss and
      "reaper could not run" in it.detail).mapIt(it.detail)
    checkpoint("noexec: exit=" & $res.exitCode & " " & $res.completeness &
      " " & $refusals & " " & $faultLosses(res.records))
    check res.exitCode == 128 + int(SIGSEGV)
    check res.completeness == mcIncomplete
    check refusals.len == 1
    check hasFileRead(res.records, input)
    # The root is still graded from its own wait status.
    check faultLosses(res.records).len == 1
    removeDir(work)

  test "t_a_reaper_that_ends_before_it_is_ready_started_nothing":
    # The reaper reports READY just before it creates the root. A file that
    # runs but ends before that (one without the reaper entry, such as an
    # older shim) started nothing: the step runs as with a shim the host
    # cannot execute. One that ends after READY without reporting the root
    # may have left a root running, so the monitor must not start a second.
    let work = faultWork("ready")
    let early = buildC(work, "librepro_monitor_shim_early.so", fakeReaperSrc)
    let late = buildC(work, "librepro_monitor_shim_late.so",
      "#define IO_MON_FAKE_READY 1\n" & fakeReaperSrc)
    let saved = getEnv("REPRO_MONITOR_SHIM_LIB")
    let earlyMarker = work / "early.txt"
    let lateMarker = work / "late.txt"
    var res: MonitorResult
    var lateError = ""
    try:
      putEnv("REPRO_MONITOR_SHIM_LIB", early)
      res = runMonitored(faultRequest(fixture, @["touch", earlyMarker], work,
        "early"))
      putEnv("REPRO_MONITOR_SHIM_LIB", late)
      try:
        discard runMonitored(faultRequest(fixture, @["touch", lateMarker],
          work, "late"))
      except OSError as e:
        lateError = e.msg
    finally:
      if saved.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", saved)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
    let refusals = res.records.filterIt(it.kind == mrEventLoss and
      "reaper could not run" in it.detail).mapIt(it.detail)
    checkpoint("early: exit=" & $res.exitCode & " " & $res.completeness &
      " " & $refusals & "; late: " & lateError)
    check res.exitCode == 0
    check fileExists(earlyMarker)
    check res.completeness == mcIncomplete
    check refusals.len == 1
    check refusals.anyIt("ended before it could start the root" in it)
    check "ended while starting the root" in lateError
    sleep(200)
    check not fileExists(lateMarker)
    removeDir(work)

  test "t_a_reaper_killed_before_the_root_ends_is_a_loss":
    let work = faultWork("reaper-killed")
    let pidFile = work / "grandchild.pid"
    var handle = startMonitor(faultRequest(fixture, @["linger", pidFile],
      work, "killed"))
    let grandchild = readPid(pidFile)
    let root = int(handle.rootPid)
    let reaper = reaperOf(root, shim)
    checkpoint("root " & $root & " reaper " & $reaper & " shim " & shim)
    # What follows kills this pid, so it must be the reaper and never this
    # test. When it is not, the case fails and kills nothing; `require` is not
    # used because it would end the whole program and skip later cases.
    let isReaper = reaper > 0
    check isReaper
    if isReaper:
      killQuietly(reaper)
      let res = finishMonitor(move(handle))
      checkpoint("killed reaper: " & $res.completeness & " " &
        $res.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail))
      check res.completeness == mcIncomplete
      check res.records.anyIt(it.kind == mrEventLoss and
        "reaper ended before the root" in it.detail)
    else:
      cancelMonitor(handle)
      discard finishMonitor(move(handle))
    killQuietly(root)
    killQuietly(grandchild)
    removeDir(work)

  test "t_a_dead_host_takes_its_tree_down":
    # The io-mon CLI as the host, killed by SIGKILL: its reaper sees the
    # host's pidfd close and kills the tree it holds.
    let cli = buildTestCli(repoRoot)
    let work = faultWork("host-killed")
    let pidFile = work / "grandchild.pid"
    let host = startProcess(cli, args = ["run", "--depfile", work / "h.iomon",
      "--", fixture, "linger", pidFile], options = {poParentStreams})
    let grandchild = readPid(pidFile)
    discard posix.kill(Pid(host.processID), SIGKILL)
    discard host.waitForExit()
    host.close()
    var gone = false
    for _ in 0 ..< 500:
      if not processIsRunning(uint64(grandchild)):
        gone = true
        break
      sleep(10)
    check gone
    killQuietly(grandchild)
    removeDir(work)

  test "t_a_program_that_runs_the_shim_itself_is_not_a_monitored_process":
    # The shim file run directly is the reaper, which starts whatever its plan
    # names, with no shim in it. A monitored program that does that itself
    # (a plan of its own on fd 3) must not pass for a monitored process: the
    # image has no loader, so the exec is an uninjectable image, a loss.
    let work = faultWork("forged")
    let marker = work / "forged-root.txt"
    let res = runMonitored(faultRequest(fixture,
      @["exec-shim", shim, marker], work, "forged"))
    let uninjectable = res.records.filterIt(it.kind == mrEventLoss and
      "uninjectable image" in it.detail).mapIt(it.detail)
    checkpoint("forged: exit=" & $res.exitCode & " " & $res.completeness &
      " " & $uninjectable)
    check fileExists(marker)          # the forged root did run
    check res.completeness == mcIncomplete
    check uninjectable.anyIt("static-pie" in it)
    removeDir(work)

  test "t_the_reaper_needs_no_loader":
    # The host runs the shim file itself as the reaper: no loader runs, so no
    # relocation is applied and there is no thread pointer. So the reaper's
    # object may reference nothing but code and data of its own, PC-relative,
    # and no instruction may read the thread pointer. Checked on the compiled
    # object, at the optimisation levels the shim is built at, with the stack
    # protector asked for (it reads the thread pointer). And the built shim
    # has no loader of its own and enters at the reaper.
    let source = repoRoot / "src" / "io_mon" / "hooks" / "linux_reaper.c"
    let work = faultWork("reaper-object")
    for level in ["-O0", "-O2", "-O3"]:
      let obj = work / ("reaper" & level & ".o")
      let built = run(getEnv("CC", "cc"), @["-fPIC", level,
        "-fstack-protector-strong", "-c", source, "-o", obj])
      check built.code == 0
      checkpoint(level & ": " & reaperObjectFindings(obj).join("; "))
      check reaperObjectFindings(obj).len == 0
    let linked = builtShimReaperFindings(shim)
    checkpoint("built shim: " & linked.join("; "))
    check linked.len == 0
    let program = run("readelf", @["-lhW", shim])
    check program.code == 0
    check "INTERP" notin program.output
    let symbols = run("readelf", @["-sW", shim])
    var entrySymbol = ""
    for line in symbols.output.splitLines():
      let f = line.splitWhitespace()
      if f.len >= 8 and f[7] == "ct_reaper_entry":
        entrySymbol = f[1]
    var entry = ""
    for line in program.output.splitLines():
      if "Entry point address:" in line:
        entry = line.split(":")[1].strip()
    checkpoint("entry " & entry & " ct_reaper_entry " & entrySymbol)
    check entrySymbol.len > 0
    check entry.len > 2 and parseHexInt(entry) == parseHexInt(entrySymbol)
    removeDir(work)

  removeDir(fixtureWork)
