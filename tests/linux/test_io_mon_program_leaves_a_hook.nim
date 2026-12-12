## Program code that leaves a shim hook without returning is event-loss.
##
## THE DEFECT THIS PINS: while a hook of the Linux shim runs, the thread's
## hook depth is raised and every interposed call it makes is forwarded
## unrecorded (that is how the shim keeps its own work out of the capture).
## The read hook stays in that state across the real `read`, so a signal
## handler that interrupts a blocking read runs inside the hook. The classic
## timeout (`alarm` plus a SIGALRM handler that `siglongjmp`s out of the
## read) then never unwinds the hook: the depth stays raised for the rest of
## the thread's life, every later read is forwarded unrecorded, and nothing
## reports it. A fork made inside the handler gives a child in the same
## state. Measured at io-mon 16ecc74: the "siglongjmp" case read its marker
## after the jump, the read was missing, and the capture was `mcComplete`.
##
## THE FIX GRADED HERE. Every longjmp-family interposer (x86-64 and 32-bit
## ARM, where `linux_trap_signal.c` interposes them; on AArch64 the case is an
## expected failure) reports a jump made
## while the hook or mute depth is raised, and the fork-child handler reports
## a child forked in that state, as event-loss (`ct_linux_note_jump`,
## `ct_linux_note_fork_child`), so such a capture is `mcIncomplete` with a
## loss naming the cause. The depth is NOT lowered again: the abandoned hook
## may hold one of the shim's locks, and recording on would then deadlock.
## So the reads after the jump stay unrecorded; the capture is honest about
## it. Recording them again is open, in
## issues/2026-12-12-linux-signal-handler-inside-a-hook-runs-unrecorded.md,
## which also holds the case below that is still a defect: a handler that
## interrupts a hook and RETURNS normally has its own reads forwarded
## unrecorded with no loss. That case is an expected failure here
## (`tests/helpers/expected_failure.nim`): it reports the defect while it is
## present and fails the suite once it is fixed.
##
## The checks also cover the shim's own mute depth: "a jump out of a muted
## region" and "a fork made in a muted region" run a private shim built with
## the test-only define `-d:ioMonShimMuteTest`, whose
## `repro_test_shim_mute_current_thread` puts the thread in that state.
##
## Control: the same interrupted read, with a handler that only returns, then
## a read on the main path: recorded, `mcComplete`.
##
## Mocks: none. A real C program, the real shim, the real `runMonitored`.

import foreign_preload_isolation

import std/[os, osproc, sequtils, strtabs, strutils, tempfiles, unittest]

import io_mon
import build_test_shim, expected_failure, unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const probeSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static sigjmp_buf env;
static const char *marker;
static const char *mode;

static int read_marker(void) {
  char buf[16];
  int fd = open(marker, O_RDONLY);
  if (fd < 0) return 0;
  ssize_t n = read(fd, buf, sizeof buf);
  close(fd);
  return n > 0;
}

static void on_alarm(int sig) {
  (void)sig;
  if (strcmp(mode, "jump") == 0) siglongjmp(env, 1);
  if (strcmp(mode, "fork") == 0) {
    pid_t child = fork();
    if (child == 0) _exit(read_marker() ? 0 : 3);
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
      _exit(4);
    return;
  }
  if (strcmp(mode, "handler-read") == 0 && !read_marker()) _exit(5);
}

/* probe MODE MARKER: interrupt a blocking read (inside the shim's read hook)
 * with SIGALRM. MODE: control (the handler returns; read the marker after
 * the read), jump (the handler siglongjmps out; read the marker after),
 * fork (the handler forks a child that reads the marker), handler-read (the
 * handler reads the marker and returns). */
int main(int argc, char **argv) {
  if (argc != 3) return 2;
  mode = argv[1];
  marker = argv[2];
  /* muted-jump / muted-fork (a shim built with -d:ioMonShimMuteTest): the
   * thread is put in the state of one inside a muted region of the shim,
   * then jumps out of it or forks, as a handler that interrupted one would. */
  if (strncmp(mode, "muted-", 6) == 0) {
    void (*mute)(void) = (void (*)(void))dlsym(
        RTLD_DEFAULT, "repro_test_shim_mute_current_thread");
    if (mute == NULL) return 9;
    if (strcmp(mode, "muted-jump") == 0) {
      if (sigsetjmp(env, 1) == 0) {
        mute();
        siglongjmp(env, 1);
      }
      return read_marker() ? 0 : 8;
    }
    mute();
    pid_t child = fork();
    if (child == 0) _exit(read_marker() ? 0 : 3);
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
      return 10;
    return 0;
  }
  int p[2];
  if (pipe(p) != 0) return 6;
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_alarm;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0; /* no SA_RESTART: the interrupted read returns EINTR */
  if (sigaction(SIGALRM, &sa, NULL) != 0) return 7;
  if (sigsetjmp(env, 1) == 0) {
    alarm(1);
    char c;
    (void)read(p[0], &c, 1); /* blocks until SIGALRM */
  }
  if ((strcmp(mode, "control") == 0 || strcmp(mode, "jump") == 0) &&
      !read_marker())
    return 8;
  return 0;
}
"""

suite "io-mon Linux: program code that leaves a hook":
  let work = createTempDir("io-mon-leaves-a-hook-", "")
  let shim = buildPrivateLinuxShim(repoRoot)
  # `runMonitored` finds the shim through this process's environment.
  let priorShim = getEnv("REPRO_MONITOR_SHIM_LIB")
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)
  let probe = work / "probe"
  writeFile(probe & ".c", probeSource)
  let built = execCmdEx(quoteShellCommand(@[getEnv("CC", "cc"), "-O1",
    probe & ".c", "-ldl", "-o", probe]))
  doAssert built.exitCode == 0, built.output
  let marker = work / "marker.txt"
  writeFile(marker, "marker\n")

  # The mute half of the checks (`ct_shim_mute_depth`): a private shim with
  # the test-only mute entry, used by the muted-* cases only.
  let muteShim = buildPrivateLinuxShimWithFlags(repoRoot,
    ["-d:ioMonShimMuteTest"])

  proc capture(mode: string): MonitorResult =
    let useShim = if mode.startsWith("muted-"): muteShim else: shim
    putEnv("REPRO_MONITOR_SHIM_LIB", useShim)
    var req: FsSnoopRequest
    req.command = @[probe, mode, marker]
    req.depFilePath = work / (mode & ".iomon")
    req.streamMode = fsoNone
    for key, value in unmonitoredEnv().pairs: req.env.add (key, value)
    req.env.add ("REPRO_MONITOR_SHIM_LIB", useShim)
    result = runMonitored(req)
    checkpoint(mode & ": exit=" & $result.exitCode & " completeness=" &
      $result.completeness)
    for r in result.depFile.records:
      if r.kind == mrEventLoss:
        checkpoint("  loss: " & r.detail)

  proc markerRecorded(r: MonitorResult): bool =
    r.depFile.records.anyIt(it.kind == mrFileOpen and it.path == marker)

  proc hookEscapeReported(r: MonitorResult): bool =
    r.depFile.records.anyIt(it.kind == mrEventLoss and
      "left a hook of the shim without returning" in it.detail)

  test "control: a handler that returns, then a read on the main path":
    let r = capture("control")
    check r.exitCode == 0
    check markerRecorded(r)
    check r.completeness == mcComplete
    check not hookEscapeReported(r)

  when defined(amd64) or defined(arm):
    test "a siglongjmp out of a handler that interrupted a hook is a loss":
      let r = capture("jump")
      check r.exitCode == 0
      check markerRecorded(r) or r.completeness == mcIncomplete
      check hookEscapeReported(r)
  else:
    # The longjmp family is interposed only where the trap-signal substrate
    # is built (linux_trap_signal.c: x86-64 and 32-bit ARM), so AArch64 has
    # no interposer to notice the jump. Still a defect there; see the issue.
    expectedFailure "a siglongjmp out of a handler that interrupted a hook is a loss":
      let r = capture("jump")
      check r.exitCode == 0
      checkFixed markerRecorded(r) or r.completeness == mcIncomplete

  test "a child forked by a handler that interrupted a hook is a loss":
    let r = capture("fork")
    check r.exitCode == 0
    check markerRecorded(r) or r.completeness == mcIncomplete
    check hookEscapeReported(r)

  # The mute-depth half: a jump or fork made while the shim's mute depth is
  # raised (and the hook depth is not). On every CPU for the fork; for the
  # jump where the longjmp family is interposed.
  when defined(amd64) or defined(arm):
    test "a jump out of a muted region is a loss":
      let r = capture("muted-jump")
      check r.exitCode == 0
      check hookEscapeReported(r)

  test "a fork made in a muted region is a loss":
    let r = capture("muted-fork")
    check r.exitCode == 0
    check hookEscapeReported(r)

  expectedFailure "a handler that interrupts a hook and returns is recorded":
    let r = capture("handler-read")
    check r.exitCode == 0
    checkFixed markerRecorded(r) or r.completeness == mcIncomplete

  if priorShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", priorShim)
  else: delEnv("REPRO_MONITOR_SHIM_LIB")
  removeDir(work)

reportExpectedFailures()
