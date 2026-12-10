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
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* argv: tracer <kill|resume> <read|sendfile> <input> <expected-bytes> */
#define INPUT_FD 77

static int is_target(const char *how, long nr, unsigned long long a0,
                     unsigned long long a1) {
  if (strcmp(how, "read") == 0) return nr == SYS_read && a0 == INPUT_FD;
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
    if (strcmp(argv[2], "read") == 0)
      n = read(INPUT_FD, shared, want);
    else
      n = sendfile(pipefd[1], INPUT_FD, NULL, want);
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
                 info.exit.rval == (long long)want &&
                 strcmp(argv[1], "kill") == 0) {
        /* The kernel has done the transfer; the shim has not resumed. */
        kill(pid, SIGKILL);
        killed = 1;
        continue;
      }
    } else if (WIFSTOPPED(st)) {
      sig = WSTOPSIG(st);          /* forward a real signal */
    }
    if (ptrace(PTRACE_SYSCALL, pid, 0, sig) != 0 && errno != ESRCH) { perror("resume"); return 13; }
  }
  /* The surviving process consumes the data the dead child moved. */
  if (strcmp(argv[2], "read") == 0) {
    consumed = memcmp(shared, argv[4], want) == 0;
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

  proc capture(mode, how: string): tuple[dep: MonitorDepFile; input: string] =
    let input = work / (mode & "-" & how & "-input.txt")
    writeFile(input, inputText)
    let depfile = work / (mode & "-" & how & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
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

  for how in ["read", "sendfile"]:
    test "control: a traced " & how & " resumed is recorded and complete":
      let (dep, input) = capture("resume", how)
      check dep.records.anyIt(input in it.path)
      check dep.completeness == mcComplete
      check not inFlightLoss(dep)

    test "a child killed after a " & how & " whose data a surviving process " &
        "consumed is not complete":
      let (dep, _) = capture("kill", how)
      check dep.completeness == mcIncomplete
      # The downgrade is the word's: the dead child's call was in flight.
      check inFlightLoss(dep)

  removeDir(work)
