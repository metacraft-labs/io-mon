## Program code that leaves a shim hook without returning is event-loss.
##
## THE DEFECT THIS PINS: program code that left a hook of the Linux shim
## without returning, with `siglongjmp` out of a signal handler (the classic
## `alarm` timeout around a blocking read) or by forking there, left the
## hook's depth raised in the thread or the fork child, and the capture
## could then be graded `mcComplete` without the reads that followed.
## Measured at io-mon 16ecc74: the "siglongjmp" case read its marker after
## the jump, the read was missing, and the capture was `mcComplete`.
##
## THE FIX GRADED HERE. The longjmp-family interposers (x86-64 and 32-bit
## ARM, where `linux_trap_signal.c` interposes them) report a jump made while
## the hook or mute depth is raised, and the fork-child handler reports a
## child forked in that state, as event-loss (`ct_linux_note_jump`,
## `ct_linux_note_fork_child`), so such a capture is `mcIncomplete` with a
## loss naming the cause. The depth is not lowered again (the abandoned hook
## may hold one of the shim's locks), so the capture is graded incomplete
## instead.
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
import build_test_shim, unmonitored_env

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
}

/* probe MODE MARKER: interrupt a blocking read with SIGALRM. MODE: control
 * (the handler returns; read the marker after the read), jump (the handler
 * siglongjmps out; read the marker after), fork (the handler forks a child
 * that reads the marker). */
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

  # The longjmp family is interposed where the trap-signal substrate is
  # built (x86-64 and 32-bit ARM).
  when defined(amd64) or defined(arm):
    test "a siglongjmp out of a handler that interrupted a hook is a loss":
      let r = capture("jump")
      check r.exitCode == 0
      check markerRecorded(r) or r.completeness == mcIncomplete
      check hookEscapeReported(r)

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

  if priorShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", priorShim)
  else: delEnv("REPRO_MONITOR_SHIM_LIB")
  removeDir(work)
