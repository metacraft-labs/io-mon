## Linux: a monitored helper killed while no hooked call of its is in flight
## leaves the capture complete. A death by a signal is not loss by itself.
##
## THE PROPERTY. `docs/contributors/event-transport-and-loss-freedom.md` §2
## (LF-7): every hooked call on the shared-set route holds an in-flight word
## from before its real call until its record is published, and only a word
## left set by a dead producer is loss ("monitored call in flight at producer
## death"). A producer that dies, by a signal or otherwise, with no word set
## lost nothing it had not already published, and its capture is graded on
## what it published. So a build whose tool kills its own helpers (a timeout,
## a failing `make -j`) keeps its cache hits when no call of theirs was in
## flight. `test_io_mon_kill_after_mutation_before_publish.nim` is the other
## half: a death WITH a word set is loss.
##
## WHAT THIS TEST PROVOKES. The monitored root forks a helper. The helper
## reads an input file (a hooked `open`/`read`/`close`, each published before
## it returns), then raises a flag in an anonymous shared mapping -- a plain
## store, no call -- and computes in a loop. The root waits for the flag with
## a plain load, so it never acts before the helper's last hooked call has
## returned, `SIGKILL`s the helper, reaps it, checks it died by `SIGKILL`,
## and exits 0. The capture must be `mcComplete`, carry no event loss at all,
## and still hold the helper's read.
##
## NEGATIVE CONTROL. The same capture under a shim built with
## `-d:ioMonInFlightSignalDeathControl`, a test-only build in which each
## process holds one more word for its whole life and releases it only on its
## orderly end: the merge then treats any death by a signal as loss. Under
## that build this capture must be `mcIncomplete` with the in-flight loss, so
## the main case would fail; and a helper that ends with `_exit` instead of
## being killed must stay complete, so the mutation is the death-by-signal
## rule and nothing broader. Setting `IO_MON_INFLIGHT_SIGNAL_DEATH_CONTROL=1`
## runs the main case itself under that build, to watch it fail.
##
## NO MOCKS. The real CLI and shim, a real `fork` and a real `SIGKILL`.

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

const helperSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

/* argv: killed_helper <kill|exit> <input> */
int main(int argc, char **argv) {
  if (argc != 3) { fprintf(stderr, "usage\n"); return 64; }
  volatile int *ready = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (ready == MAP_FAILED) { perror("mmap"); return 5; }
  *ready = 0;
  pid_t pid = fork();
  if (pid < 0) { perror("fork"); return 6; }
  if (pid == 0) {
    char buf[64];
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0) _exit(10);
    if (read(fd, buf, sizeof buf) <= 0) _exit(11);
    close(fd);
    /* Every hooked call above has returned, so each was published. From here
     * on the helper makes no call at all until it is killed. */
    __atomic_store_n(ready, 1, __ATOMIC_SEQ_CST);
    if (strcmp(argv[1], "exit") == 0) _exit(0);
    volatile unsigned long spin = 0;
    for (;;) spin++;
  }
  while (__atomic_load_n(ready, __ATOMIC_SEQ_CST) == 0) { }
  int st = 0;
  if (strcmp(argv[1], "kill") == 0 && kill(pid, SIGKILL) != 0) {
    perror("kill"); return 7;
  }
  if (waitpid(pid, &st, 0) != pid) { perror("waitpid"); return 8; }
  printf("helper signalled=%d signal=%d exited=%d status=%d\n",
         WIFSIGNALED(st) ? 1 : 0, WIFSIGNALED(st) ? WTERMSIG(st) : 0,
         WIFEXITED(st) ? 1 : 0, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  if (strcmp(argv[1], "kill") == 0)
    return (WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) ? 0 : 20;
  return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 21;
}
"""

suite "io-mon Linux kill with no call in flight":
  let work = getTempDir() / ("io-mon-kill-no-call-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let cc = getEnv("CC", "cc")
  let shimLib = buildPrivateLinuxShim(repoRoot)
  var signalDeathShim = ""
  proc signalDeathControlShim(): string =
    if signalDeathShim.len == 0:
      signalDeathShim = buildPrivateLinuxShimWithFlags(repoRoot,
        ["-d:ioMonInFlightSignalDeathControl"])
    signalDeathShim

  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  let helper = work / "killed_helper"
  writeFile(work / "killed_helper.c", helperSource)
  let built = run(cc, @[work / "killed_helper.c", "-o", helper])
  checkpoint(built.output)
  require built.code == 0

  let input = work / "helper-input.txt"
  writeFile(input, "read by the helper before it is killed\n")

  proc capture(mode, shim, label: string): MonitorDepFile =
    let depfile = work / (label & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    let res = run(snoopBin, @["run", "--depfile", depfile, "--",
      helper, mode, input], env)
    doAssert res.code == 0, label & " capture failed: " & res.output
    result = readMonitorDepFile(depfile)
    var losses = ""
    for r in result.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", label, ": ", res.output.strip(), " completeness=",
      result.completeness, losses

  proc helperRead(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind in {mrFileRead, mrFileOpen} and it.path == input)

  test "a helper killed while computing, every record published, stays complete":
    let shim =
      if getEnv("IO_MON_INFLIGHT_SIGNAL_DEATH_CONTROL") == "1":
        signalDeathControlShim()
      else: shimLib
    let dep = capture("kill", shim, "killed")
    check helperRead(dep)
    check not dep.records.anyIt(it.kind == mrEventLoss)
    check dep.completeness == mcComplete

  test "negative control: under a death-by-signal-is-loss build the same kill is loss":
    let dep = capture("kill", signalDeathControlShim(), "control-killed")
    check helperRead(dep)
    check dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail))
    check dep.completeness == mcIncomplete

  test "negative control: under that build an orderly exit is still complete":
    let dep = capture("exit", signalDeathControlShim(), "control-exited")
    check helperRead(dep)
    check not dep.records.anyIt(it.kind == mrEventLoss)
    check dep.completeness == mcComplete

  removeDir(work)
