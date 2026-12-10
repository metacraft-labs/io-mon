## Linux: the raw system calls that hold no in-flight word are exactly the
## ones whose classification publishes nothing.
##
## THE RULE. On the `syscall(2)` route each call holds an in-flight word from
## before the raw call until its classification has published
## (`docs/contributors/event-transport-and-loss-freedom.md` §2). A number the
## shim's classifier answers with no record at all has nothing a death could
## lose, so it holds no word; a thread parked in such a call when its process
## dies (a `futex` wait, say) is then not graded as a loss. The list is one
## predicate, `rawSyscallPublishesNothing` in `src/io_mon/shim/linux_preload.nim`,
## which the classifier itself answers from and the runtime asks
## (`ct_inflight_raw_number_holds_word`).
##
## WHAT THIS FILE CHECKS.
## 1. Every number on that list really publishes nothing. The list is read
##    from the predicate's source, a C program calling each number through
##    `syscall(2)` (with arguments the kernel rejects or that change nothing)
##    is generated from it, and its capture must hold no event loss and no
##    record a run making none of the calls lacks. A number the predicate
##    gains is covered without editing this file; one this file cannot map to
##    a `SYS_` name fails it.
## 2. Anti-vacuity: the same program calling `syscall(SYS_wait4, …)`, which
##    the classifier does not know, publishes "unsupported" event loss, so
##    the comparison above can see a call that publishes.
## 3. The word follows the list: a helper killed while blocked in
##    `syscall(SYS_futex, FUTEX_WAIT)` (on the list) leaves the capture
##    `mcComplete` with no in-flight loss; one killed while blocked in
##    `syscall(SYS_wait4)` (not on it) leaves the in-flight loss. The kill
##    lands only once `/proc/<pid>/syscall` shows the helper inside that call.
##
## NO MOCKS. The real CLI and shim, real system calls and a real SIGKILL.

import foreign_preload_isolation

import std/[os, osproc, re, sequtils, sets, streams, strtabs, strutils,
  unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  shimSrc = repoRoot / "src" / "io_mon" / "shim" / "linux_preload.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc quietNames(): seq[string] =
  ## The `LinuxSys…` names of `rawSyscallPublishesNothing`'s arms that answer
  ## true, read from the source.
  let src = readFile(shimSrc)
  let start = src.find("proc rawSyscallPublishesNothing(")
  doAssert start >= 0, "rawSyscallPublishesNothing not found in " & shimSrc
  let stop = src.find("\n  else:\n    false", start)
  doAssert stop > start
  for line in src[start ..< stop].splitLines():
    let code = line.split('#', 1)[0]   # names in comments are not arms
    for m in code.findAll(re"\bLinuxSys[A-Za-z0-9]+"):
      if m notin result: result.add m

proc sysName(linuxSys: string): string =
  ## `LinuxSysRtSigaction` -> `rt_sigaction`.
  let camel = linuxSys["LinuxSys".len .. ^1]
  for i, c in camel:
    if c.isUpperAscii and i > 0: result.add '_'
    result.add c.toLowerAscii

proc callArgs(name: string): string =
  ## Arguments the kernel rejects or that change nothing. Zero by default.
  case name
  of "pkey_free": "-1"
  of "io_uring_enter", "landlock_add_rule", "landlock_restrict_self": "-1, 0, 0, 0, 0, 0"
  of "mmap", "mmap2": "0, 0, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0"
  of "mprotect": "0, 0, PROT_READ"
  of "pkey_mprotect": "0, 0, PROT_READ, -1"
  of "rt_sigaction", "rt_sigprocmask": "0, 0, 0, 8"
  else: "0, 0, 0, 0, 0, 0"

proc quietProgram(names: seq[string]): string =
  result = """
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void quiet_calls(void) {
"""
  for n in names:
    let s = sysName(n)
    result.add "#ifdef SYS_" & s & "\n"
    result.add "  for (int i = 0; i < 3; ++i) (void)syscall(SYS_" & s & ", " &
      callArgs(s) & ");\n"
    result.add "#endif\n"
  result.add """
}

static long blocked_nr(pid_t pid) {
  char path[64], buf[128];
  FILE *f;
  long nr = -1;
  snprintf(path, sizeof path, "/proc/%d/syscall", (int)pid);
  f = fopen(path, "r");
  if (f == NULL) return -1;
  if (fgets(buf, sizeof buf, f) != NULL) nr = strtol(buf, NULL, 10);
  fclose(f);
  return nr;
}

/* argv: helper <none|quiet|loud|futex-kill|wait4-kill> */
int main(int argc, char **argv) {
  if (argc != 2) return 64;
  if (strcmp(argv[1], "none") == 0) return 0;
  if (strcmp(argv[1], "quiet") == 0) { quiet_calls(); return 0; }
  if (strcmp(argv[1], "loud") == 0) {
    (void)syscall(SYS_wait4, -1, 0, WNOHANG, 0);
    return 0;
  }
  {
    int futex_mode = strcmp(argv[1], "futex-kill") == 0;
    long want = futex_mode ? SYS_futex : SYS_wait4;
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
      if (futex_mode) {
        static int word = 0;
        for (;;) (void)syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
      } else {
        pid_t sleeper = fork();
        if (sleeper == 0) {
          /* Dies with its parent, so no descendant outlives the run. */
          (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
          if (getppid() == 1) _exit(0);
          for (;;) pause();
        }
        for (;;) (void)syscall(SYS_wait4, sleeper, NULL, 0, NULL);
      }
      _exit(3);
    }
    for (int i = 0; i < 1000 && blocked_nr(child) != want; ++i) usleep(5000);
    if (blocked_nr(child) != want) { fprintf(stderr, "never blocked\n"); kill(child, SIGKILL); return 4; }
    kill(child, SIGKILL);
    {
      int st;
      if (waitpid(child, &st, 0) != child || !WIFSIGNALED(st)) return 5;
    }
    printf("killed-in-nr=%ld child=%d\n", want, (int)child);
    return 0;
  }
}
"""

suite "io-mon Linux raw system calls that publish nothing hold no word":
  let work = getTempDir() / ("io-mon-raw-quiet-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let names = quietNames()
  echo "  quiet list: ", names.mapIt(sysName(it)).join(" ")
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

  let helper = work / "quiet_helper"
  writeFile(work / "quiet_helper.c", quietProgram(names))
  let built = run(cc, @[work / "quiet_helper.c", "-o", helper])
  checkpoint(built.output)
  require built.code == 0

  var lastChild = ""

  proc capture(mode: string): MonitorDepFile =
    let depfile = work / (mode & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let res = run(snoopBin, @["run", "--depfile", depfile, "--", helper, mode],
      env)
    doAssert res.code == 0, mode & " capture failed: " & res.output
    let at = res.output.find("child=")
    lastChild = if at < 0: "" else: res.output[at + 6 .. ^1].strip()
    result = readMonitorDepFile(depfile)
    var losses = ""
    for r in result.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", mode, ": ", res.output.strip(), " completeness=",
      result.completeness, " records=", result.records.len, losses

  proc shape(dep: MonitorDepFile): HashSet[string] =
    for r in dep.records:
      result.incl $r.kind & " " & r.path

  test "the predicate's list is read and every name maps to a SYS_ number":
    check names.len >= 10
    for n in names:
      check sysName(n).len > 0
    check "LinuxSysFutex" in names
    check "LinuxSysGettid" in names

  test "every number on the list, called through syscall(2), publishes nothing":
    let baseline = capture("none")
    let quiet = capture("quiet")
    check not quiet.records.anyIt(it.kind == mrEventLoss)
    check quiet.completeness == mcComplete
    let extra = shape(quiet) - shape(baseline)
    checkpoint("records the quiet run gained: " & $extra)
    check extra.len == 0

  test "anti-vacuity: a number the classifier does not know publishes loss":
    let loud = capture("loud")
    check loud.records.anyIt(it.kind == mrEventLoss and
      "unsupported nr=" in it.detail)

  test "a helper killed blocked in syscall(SYS_futex) holds no word":
    let dep = capture("futex-kill")
    check not dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail))
    check dep.completeness == mcComplete

  test "a helper killed blocked in syscall(SYS_wait4) holds its word":
    let dep = capture("wait4-kill")
    check lastChild.len > 0
    check dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail) and
      ("pid=" & lastChild & " ") in it.detail)
    check dep.completeness == mcIncomplete

  removeDir(work)
