## Linux: a process killed after a path mutation returns and before the shim
## publishes its record must not leave the capture `mcComplete`.
##
## THE PROPERTY. `docs/contributors/event-transport-and-loss-freedom.md` §2: a
## kill after the call and before publication is a loss the route must detect
## (LF-1, "no silent drop"). `docs/contributors/architecture.md`: "Every
## uncertainty downgrades to `mcIncomplete`." The shim records an event after
## the real call returns, so for a mutation (`unlink`, `rename`, `mkdir`, a
## write) the kernel has already made the change when the record is built.
##
## WHAT THIS TEST PROVOKES. The monitored root forks a child that `unlink`s a
## file the capture has never seen. The root traces the child with `ptrace`,
## stops it at the syscall-exit of the `unlink`/`unlinkat` that removed the
## file (the kernel has done the unlink; the shim's hook has not resumed), and
## `SIGKILL`s it there. The root exits 0. The capture must either record the
## mutation or be `mcIncomplete`. The syscall-exit stop is the deterministic
## form of the window: the process dies before returning to user space, which
## is where the shim publishes.
##
## The element must be new: the file was created by the test before the
## capture, so nothing earlier in the capture names it.
##
## CONTROL. The same traced child, resumed instead of killed: the mutation is
## recorded and the capture is `mcComplete`. That shows the tracer neither hides
## the record nor downgrades the capture by itself.
##
## THE FIX. Every hooked call on the shared-set route holds an in-flight word
## in a table the host owns (`src/io_mon/in_flight_words.nim`): set before the
## real call, cleared after the record is published. The child dies at the
## syscall-exit stop with its `unlink` word set, and the merge reads the word
## as the event loss "monitored call in flight at producer death", so the
## capture is `mcIncomplete`. This case was a strict expected failure until
## the word landed; it is now an ordinary test, with the same assertion.
## `test_io_mon_kill_with_no_call_in_flight_stays_complete.nim` is its
## control: a death with no word set is not loss.
##
## The read cases (another process consuming a `read()` buffer through a
## shared mapping before the publish) and `sendfile` into a pipe another
## process reads are in `test_io_mon_kill_after_read_before_publish.nim`.
## NOT COVERED: a second thread of the same process consuming the buffer, and
## `copy_file_range` and `splice`.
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
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* argv: tracer <kill|resume> <victim> */
static int is_unlink(long nr) {
#ifdef SYS_unlink
  if (nr == SYS_unlink) return 1;
#endif
  return nr == SYS_unlinkat;
}

int main(int argc, char **argv) {
  pid_t pid;
  int st, killed = 0, sig = 0;
  long last_nr = -1;
  if (argc != 3) { fprintf(stderr, "usage\n"); return 64; }
  pid = fork();
  if (pid < 0) { perror("fork"); return 5; }
  if (pid == 0) {
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) { perror("traceme"); _exit(10); }
    raise(SIGSTOP);
    if (unlink(argv[2]) != 0) { perror("unlink"); _exit(11); }
    _exit(0);
  }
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
      } else if (info.op == PTRACE_SYSCALL_INFO_EXIT && is_unlink(last_nr) &&
                 info.exit.rval == 0 && access(argv[2], F_OK) != 0 && errno == ENOENT) {
        if (strcmp(argv[1], "kill") == 0) {
          /* The kernel has removed the file; the shim has not resumed. */
          kill(pid, SIGKILL);
          killed = 1;
          continue;
        }
      }
    } else if (WIFSTOPPED(st)) {
      sig = WSTOPSIG(st);          /* forward a real signal (e.g. SIGTRAP) */
    }
    if (ptrace(PTRACE_SYSCALL, pid, 0, sig) != 0 && errno != ESRCH) { perror("resume"); return 13; }
  }
  printf("killed-after-unlink=%d exited=%d status=%d\n", killed,
         WIFEXITED(st) ? 1 : 0, WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
  if (strcmp(argv[1], "kill") == 0) return killed ? 0 : 20;
  return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 21;
}
"""

suite "io-mon Linux kill after a mutation and before its publish":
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

  let tracer = work / "unlink_tracer"
  writeFile(work / "unlink_tracer.c", tracerSource)
  let built = run(cc, @[work / "unlink_tracer.c", "-o", tracer])
  checkpoint(built.output)
  require built.code == 0

  proc capture(mode: string): tuple[dep: MonitorDepFile; victim: string] =
    let victim = work / (mode & "-victim.txt")
    writeFile(victim, "created before the capture\n")
    let depfile = work / (mode & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let res = run(snoopBin, @["run", "--depfile", depfile, "--",
      tracer, mode, victim], env)
    doAssert res.code == 0, mode & " capture failed: " & res.output
    doAssert not fileExists(victim), mode & ": the unlink did not happen"
    let dep = readMonitorDepFile(depfile)
    var losses = ""
    for r in dep.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", mode, ": ", res.output.strip(), " completeness=",
      dep.completeness, " mutation-recorded=",
      dep.records.anyIt(it.kind == mrPathMutation and victim in it.path), losses
    (dep, victim)

  test "control: a traced child resumed after the unlink is recorded and complete":
    let (dep, victim) = capture("resume")
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path)
    check dep.completeness == mcComplete
    check not dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail))

  test "a child killed after the unlink and before its publish is recorded or downgrades":
    let (dep, victim) = capture("kill")
    check dep.records.anyIt(it.kind == mrPathMutation and victim in it.path) or
      dep.completeness == mcIncomplete
    # The downgrade is the word's: the dead child's call was in flight.
    check dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail))

  removeDir(work)
