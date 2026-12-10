## Linux: a process killed after a read or a kernel-side transfer returns and
## before the shim publishes its record must not leave the capture
## `mcComplete` when another process already has the data.
##
## THE PROPERTY. `docs/contributors/event-transport-and-loss-freedom.md` §2:
## publishing before the hook returns is not publishing before every effect of
## the call. A read whose buffer another process consumes through shared
## memory, and a `sendfile` whose bytes another process reads from a pipe, have
## reached someone besides the killed thread before the hook regains control. A
## death in that window is an event loss (LF-1), and the in-flight word the
## call holds is how the route detects it.
##
## WHAT THIS TEST PROVOKES. The monitored root (a C tracer) forks a child that
## either `read`s an input file into a `MAP_SHARED` buffer the root also maps,
## or `sendfile`s it into a pipe whose read end the root holds. The root traces
## the child with `ptrace`, stops it at the syscall-exit of that call (the
## kernel has done the transfer; the shim's hook has not resumed), and
## `SIGKILL`s it there. The root then consumes the data itself, from the shared
## buffer or from the pipe, and checks it is the input's content: a surviving
## process has acted on data whose record was never published. The capture
## must not be `mcComplete`, and the downgrade must be the in-flight word's.
##
## CONTROL. The same traced child, resumed instead of killed: the capture is
## `mcComplete`, the input is recorded, and no in-flight loss appears. That
## shows the tracer, the shared buffer and the pipe do not downgrade the
## capture by themselves.
##
## A FORK CHILD MUST NOT CLEAR ITS PARENT'S WORD. The third case: the traced
## child calls `fork`, and is stopped at the syscall-exit of the fork in the
## PARENT. The grandchild is not traced; it returns through the same hooked
## `fork` bracket and exits while the parent is held, then the parent is
## killed. The parent's word for its `fork` must still be set. The grandchild
## leaves the bracket with the parent's token, and only the fork reset keeps
## it from releasing the parent's slot. The tracee registers its own fork
## child handler, which makes a monitored call, so the grandchild has claimed
## a word of its own (and so has an identity again) before it leaves the
## bracket: only the fork epoch in the token tells it the token is not its.
##
## THE OVERFLOW COUNT. A call that finds every slot of the table taken holds
## the table's overflow count instead of a slot. The same cases run again
## under a shim built with `-d:ioMonInFlightForceOverflow`, where every
## claim takes the count: the resumed controls must leave it at zero (every
## claim released once, so no loss), and each kill must leave it set (the
## loss names the calls without a slot). In the fork case the child leaves
## the hooked fork's bracket holding its parent's overflow token after
## claiming words of its own; a child that released it would zero the
## parent's count and the kill would read `mcComplete`.
##
## NOT COVERED: a second THREAD of the killed process consuming the buffer.
## It holds the same word (the word belongs to the call, whoever consumes its
## data), but stopping one thread at a syscall-exit while another observes the
## buffer needs per-thread tracing this file does not attempt.
## `copy_file_range` and `splice` take the same hook route as `sendfile`.
##
## NO MOCKS. The real CLI and shim; `ptrace` only chooses the instant of a real
## `SIGKILL`. `PTRACE_GET_SYSCALL_INFO` keeps the tracer free of
## architecture-specific registers.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import io_mon/in_flight_words
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  inputText = "the input a surviving process consumes\n"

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
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* argv: tracer <kill|resume> <read|sendfile|fork> <input> <expected-bytes> */
#define INPUT_FD 77

/* The program's own fork-child handler: it runs after the shim's and makes
 * a monitored call, so the child has claimed a word of its own before it
 * leaves the hooked fork's bracket holding its parent's token. */
static void child_probe(void) {
  (void)access("/", F_OK);
}

static int is_target(const char *how, long nr, unsigned long long a0,
                     unsigned long long a1) {
  if (strcmp(how, "read") == 0) return nr == SYS_read && a0 == INPUT_FD;
  if (strcmp(how, "fork") == 0) {
#ifdef SYS_fork
    if (nr == SYS_fork) return 1;
#endif
#ifdef SYS_clone3
    if (nr == SYS_clone3) return 1;
#endif
    return nr == SYS_clone;
  }
#ifdef SYS_sendfile
  if (nr == SYS_sendfile && a1 == INPUT_FD) return 1;
#endif
#ifdef SYS_sendfile64
  if (nr == SYS_sendfile64 && a1 == INPUT_FD) return 1;
#endif
  return 0;
}

int main(int argc, char **argv) {
  pid_t pid;
  int st, killed = 0, sig = 0, consumed = 0, pipefd[2];
  long last_nr = -1;
  unsigned long long last_a0 = 0, last_a1 = 0;
  size_t want;
  char *shared, got[256];
  if (argc != 5) { fprintf(stderr, "usage\n"); return 64; }
  want = strlen(argv[4]);
  if (want == 0 || want >= sizeof got) { fprintf(stderr, "bad size\n"); return 65; }
  shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shared == MAP_FAILED) { perror("mmap"); return 3; }
  memset(shared, 0, 4096);
  if (pipe(pipefd) != 0) { perror("pipe"); return 4; }
  pid = fork();
  if (pid < 0) { perror("fork"); return 5; }
  if (pid == 0) {
    int fd;
    ssize_t n;
    close(pipefd[0]);
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) { perror("traceme"); _exit(10); }
    fd = open(argv[3], O_RDONLY | O_CLOEXEC);
    if (fd < 0 || dup2(fd, INPUT_FD) != INPUT_FD) { perror("open"); _exit(11); }
    close(fd);
    raise(SIGSTOP);
    if (strcmp(argv[2], "read") == 0) {
      n = read(INPUT_FD, shared, want);
    } else if (strcmp(argv[2], "fork") == 0) {
      pid_t g;
      if (pthread_atfork(NULL, NULL, child_probe) != 0) _exit(16);
      g = fork();
      if (g == 0) _exit(0);     /* leaves through the hooked fork's bracket */
      if (g < 0) { perror("fork"); _exit(14); }
      if (waitpid(g, NULL, 0) != g) { perror("waitpid grandchild"); _exit(15); }
      n = (ssize_t)want;
    } else {
      n = sendfile(pipefd[1], INPUT_FD, NULL, want);
    }
    if (n != (ssize_t)want) { perror("transfer"); _exit(12); }
    _exit(0);
  }
  close(pipefd[1]);
  if (waitpid(pid, &st, 0) != pid || !WIFSTOPPED(st)) { fprintf(stderr, "no initial stop\n"); return 6; }
  if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) != 0) { perror("setoptions"); return 7; }
  if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) { perror("syscall"); return 8; }
  for (;;) {
    if (waitpid(pid, &st, 0) != pid) { perror("waitpid"); return 9; }
    if (WIFEXITED(st) || WIFSIGNALED(st)) break;
    sig = 0;
    if (WIFSTOPPED(st) && WSTOPSIG(st) == (SIGTRAP | 0x80)) {
      struct __ptrace_syscall_info info;
      memset(&info, 0, sizeof info);
      if (ptrace(PTRACE_GET_SYSCALL_INFO, pid, (void *)sizeof info, &info) <= 0) { perror("get_syscall_info"); return 12; }
      if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
        last_nr = (long)info.entry.nr;
        last_a0 = info.entry.args[0];
        last_a1 = info.entry.args[1];
      } else if (info.op == PTRACE_SYSCALL_INFO_EXIT &&
                 is_target(argv[2], last_nr, last_a0, last_a1) &&
                 strcmp(argv[1], "kill") == 0) {
        if (strcmp(argv[2], "fork") == 0 && info.exit.rval > 0) {
          /* The parent's side of its fork. The grandchild runs untraced
           * through the same bracket to its _exit; wait until it is a
           * zombie or gone, then kill the parent before its hook resumes. */
          int gone = 0;
          for (int i = 0; i < 500 && !gone; ++i) {
            char path[64], stat[256];
            FILE *f;
            snprintf(path, sizeof path, "/proc/%lld/stat", (long long)info.exit.rval);
            f = fopen(path, "r");
            if (f == NULL) { gone = 1; break; }
            memset(stat, 0, sizeof stat);
            if (fgets(stat, sizeof stat, f) != NULL) {
              char *close_paren = strrchr(stat, ')');
              if (close_paren != NULL && close_paren[1] == ' ' &&
                  close_paren[2] == 'Z')
                gone = 1;
            }
            fclose(f);
            if (!gone) usleep(10000);
          }
          if (!gone) { fprintf(stderr, "grandchild did not exit\n"); return 23; }
          kill(pid, SIGKILL);
          killed = 1;
          continue;
        }
        if (strcmp(argv[2], "fork") != 0 && info.exit.rval == (long long)want) {
          /* The kernel has done the transfer; the shim has not resumed. */
          kill(pid, SIGKILL);
          killed = 1;
          continue;
        }
      }
    } else if (WIFSTOPPED(st)) {
      sig = WSTOPSIG(st);          /* forward a real signal */
    }
    if (ptrace(PTRACE_SYSCALL, pid, 0, sig) != 0 && errno != ESRCH) { perror("resume"); return 13; }
  }
  /* The surviving process consumes the data the dead child moved. */
  if (strcmp(argv[2], "read") == 0) {
    consumed = memcmp(shared, argv[4], want) == 0;
  } else if (strcmp(argv[2], "fork") == 0) {
    consumed = 1;                /* nothing to consume: the fork is the call */
  } else {
    size_t have = 0;
    while (have < want) {
      ssize_t r = read(pipefd[0], got + have, want - have);
      if (r <= 0) break;
      have += (size_t)r;
    }
    consumed = have == want && memcmp(got, argv[4], want) == 0;
  }
  printf("killed-after-%s=%d consumed=%d exited=%d status=%d\n", argv[2],
         killed, consumed, WIFEXITED(st) ? 1 : 0,
         WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
  if (!consumed) return 22;
  if (strcmp(argv[1], "kill") == 0) return killed ? 0 : 20;
  return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 21;
}
"""

suite "io-mon Linux kill after a read or transfer and before its publish":
  let work = getTempDir() / ("io-mon-kill-read-" & $getCurrentProcessId())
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

  let tracer = work / "transfer_tracer"
  writeFile(work / "transfer_tracer.c", tracerSource)
  let built = run(cc, @[work / "transfer_tracer.c", "-o", tracer])
  checkpoint(built.output)
  require built.code == 0

  var overflowShimLib = ""
  proc overflowShim(): string =
    if overflowShimLib.len == 0:
      overflowShimLib = buildPrivateLinuxShimWithFlags(repoRoot,
        ["-d:ioMonInFlightForceOverflow"])
    overflowShimLib

  proc capture(mode, how: string; shim = ""):
      tuple[dep: MonitorDepFile; input: string] =
    let input = work / (mode & "-" & how & "-input.txt")
    writeFile(input, inputText)
    let depfile = work / (mode & "-" & how & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = if shim.len > 0: shim else: shimLib
    let res = run(snoopBin, @["run", "--depfile", depfile, "--",
      tracer, mode, how, input, inputText.strip()], env)
    doAssert res.code == 0, mode & "/" & how & " capture failed: " & res.output
    let dep = readMonitorDepFile(depfile)
    var losses = ""
    for r in dep.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", mode, "/", how, ": ", res.output.strip(), " completeness=",
      dep.completeness, " input-recorded=",
      dep.records.anyIt(input in it.path), losses
    (dep, input)

  proc inFlightLoss(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind == mrEventLoss and isInFlightLossDetail(it.detail))

  for how in ["read", "sendfile", "fork"]:
    test "control: a traced " & how & " resumed is recorded and complete":
      let (dep, input) = capture("resume", how)
      check dep.records.anyIt(input in it.path)
      check dep.completeness == mcComplete
      check not inFlightLoss(dep)

  test "a parent killed after its fork returns, its child already gone, " &
      "still holds its word":
    let (dep, _) = capture("kill", "fork")
    check dep.completeness == mcIncomplete
    check inFlightLoss(dep)

  for how in ["read", "sendfile"]:
    test "a child killed after a " & how & " whose data a surviving process " &
        "consumed is not complete":
      let (dep, _) = capture("kill", how)
      check dep.completeness == mcIncomplete
      # The downgrade is the word's: the dead child's call was in flight.
      check inFlightLoss(dep)

  for how in ["read", "sendfile", "fork"]:
    test "overflow count: a traced " & how & " resumed releases every claim":
      let (dep, input) = capture("resume", how, overflowShim())
      check dep.records.anyIt(input in it.path)
      check dep.completeness == mcComplete
      check not inFlightLoss(dep)

    test "overflow count: a kill after a " & how & " leaves it set":
      let (dep, _) = capture("kill", how, overflowShim())
      check dep.completeness == mcIncomplete
      check dep.records.anyIt(it.kind == mrEventLoss and
        isInFlightLossDetail(it.detail) and "without a slot" in it.detail)

  removeDir(work)
