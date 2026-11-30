## A signal handler that calls an interposed function while the shim holds
## one of its locks on the same thread must not deadlock the process, and the
## evidence the re-entered hook skipped is reported, never dropped (macOS).
##
## WHY. Every shim lock is a plain, non-recursive mutex. A `read` hook holds
## `fdLock` while it looks up the descriptor's path, and the `close` hook holds
## it while it forgets one. A signal may arrive at that instant and run a
## handler on the same thread. Under Agent Harbor that is the normal case:
## bash's SIGCHLD handler calls `waitpid`, Agent Harbor's `waitpid` interposer
## calls `write`, and `write` reached the shim's `write` hook, which tried to
## take `fdLock` again and waited on its own thread forever (`sample`: `read` or
## `close` -> `pathForFd`/`removeFdPath`, SIGCHLD, `waitpid`, `write` ->
## `pathForFd` -> `__psynch_mutexwait`). Any program whose handler calls
## `write` can do the same, so the fix belongs to the shim.
##
## Now a hook entered while its thread holds a shim lock forwards straight to
## the real call, and once the thread has given every lock back the shim
## reports one event-loss, so the capture is graded incomplete instead of
## silently missing the handler's write.
##
## WHAT IS GRADED. A C host program (standing in for bash plus the other
## interposer) installs a SIGCHLD handler that calls `write` on a file it
## opened, then makes the shim raise SIGCHLD at the instant it holds `fdLock`.
## It does that through the one test-only export of a shim built with
## `-d:ioMonShimReentryTest`, which raises the signal from inside `pathForFd`
## (the `read` hook) or `removeFdPath` (the `close` hook). Before the fix this
## hangs every time; the host's own `alarm` then kills it, which fails the case
## instead of stalling the suite.
##
## - read and close: the host exits 0, the handler's bytes are in its file
##   (the forwarded `write` was a real write), the outer read is still
##   recorded, and the capture carries the re-entry loss and is not complete.
## - control: the same handler run by a plain `raise` outside any shim lock is
##   recorded as an ordinary write, with no re-entry loss.
## - contention: children exit and their SIGCHLD lands while the host reads a
##   file in a loop, on an unmodified shim. No run may hang; a run that hit
##   the window reports the loss.
##
## Mocks: none. Real programs, real shim, real files. The deterministic cases
## add one test-only export to the shim and nothing else.
##
## macOS-only; a no-op pass elsewhere.

import std/[os, unittest]

when defined(macosx):
  import std/[osproc, sequtils, streams, strtabs, strutils]
  import io_mon
  import build_test_shim
  import macos_backend_toggle
  import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  testRunId = "io-mon-macos-signal-reentry"
  reentryDetail = "macos hook re-entered under a shim lock skipped evidence"
  # The contention case: children per run and runs. Each child's exit raises
  # SIGCHLD while the host reads in a loop.
  contentionChildren = 400
  contentionRuns = 3

when defined(macosx):
  const hostSource = """
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* The handler stands in for bash's SIGCHLD handler and the interposer under
 * it: it calls write(2), which is interposed by the shim. It reaps any child
 * so the contention case does not leave zombies. */
static int out_fd = -1;
static volatile sig_atomic_t handled = 0;
static int end_in_handler = 0;   /* 1: _exit(0), 2: exec /usr/bin/true */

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

typedef int (*raise_fn)(int, int);

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *tree = argv[1];
  const char *mode = argv[2];
  char in_path[4096], out_path[4096];
  snprintf(in_path, sizeof in_path, "%s/input.txt", tree);
  snprintf(out_path, sizeof out_path, "%s/handler-out.txt", tree);
  alarm(20);                   /* a hang kills the host: the case fails */

  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_sigchld;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  if (sigaction(SIGCHLD, &sa, NULL) != 0) return 3;

  out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (out_fd < 0) return 4;
  int in_fd = open(in_path, O_RDONLY);
  if (in_fd < 0) return 5;
  char buf[64];

  if (strcmp(mode, "read-exit") == 0) { end_in_handler = 1; mode = "read"; }
  if (strcmp(mode, "read-exec") == 0) { end_in_handler = 2; mode = "read"; }
  if (strcmp(mode, "seq-exec") == 0) {
    /* Raise while the next record's sequence number is taken (recordLock):
     * the read below records, so its processSeq is where the signal lands. */
    raise_fn arm = (raise_fn)dlsym(RTLD_DEFAULT, "repro_test_raise_under_fd_lock");
    if (arm == NULL) return 6;
    end_in_handler = 2;
    if (!arm(3, SIGCHLD)) return 7;
    if (read(in_fd, buf, sizeof buf) <= 0) return 8;
    return 14;                 /* the handler execs; reaching here is a failure */
  }
  if (strcmp(mode, "read") == 0 || strcmp(mode, "close") == 0) {
    raise_fn arm = (raise_fn)dlsym(RTLD_DEFAULT, "repro_test_raise_under_fd_lock");
    if (arm == NULL) return 6;
    if (!arm(strcmp(mode, "read") == 0 ? 1 : 2, SIGCHLD)) return 7;
    if (strcmp(mode, "read") == 0) {
      if (read(in_fd, buf, sizeof buf) <= 0) return 8;
      close(in_fd);
    } else {
      close(in_fd);
    }
  } else if (strcmp(mode, "control") == 0) {
    raise(SIGCHLD);            /* outside any shim lock */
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
    let p = startProcess(cmd, args = args, env = env,
      options = {poStdErrToStdOut, poUsePath})
    let output = p.outputStream.readAll()
    let code = p.waitForExit()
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
    handlerBytes: string
    readRecorded: bool
    handlerWriteRecorded: bool
    reentryLoss: bool
    complete: bool

  proc capture(f: Fixture; tag, mode: string; extra: seq[string] = @[]):
      Outcome =
    let tree = f.work / ("tree-" & tag)
    removeDir(tree)
    createDir(tree)
    writeFile(tree / "input.txt", "reentry input\n")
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
    result.handlerBytes =
      if fileExists(tree / "handler-out.txt"): readFile(tree / "handler-out.txt")
      else: ""
    let depfile = tree / "cap.iomon"
    discard mergeFragments(fragmentDir, depfile, currentRunId = testRunId)
    let dep = readMonitorDepFile(depfile)
    let input = tree / "input.txt"
    let handlerOut = tree / "handler-out.txt"
    result.readRecorded = dep.records.anyIt(it.kind == mrFileRead and
      it.path == input)
    result.handlerWriteRecorded = dep.records.anyIt(it.kind == mrFileWrite and
      it.path == handlerOut)
    result.reentryLoss = dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(reentryDetail))
    result.complete = dep.completeness == mcComplete
    for r in dep.records:
      if r.kind == mrEventLoss:
        checkpoint(tag & ": event-loss " & r.detail)
    checkpoint(tag & ": read recorded " & $result.readRecorded &
      ", handler write recorded " & $result.handlerWriteRecorded &
      ", re-entry loss " & $result.reentryLoss & ", completeness " &
      $dep.completeness)
    removeDir(tree)

suite "io-mon macOS shim: a signal handler re-entering a hook":
  when defined(macosx):
    test "t_signal_handler_write_under_the_read_hooks_fd_lock_does_not_hang":
      let f = setUpFixture("read", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "read", "read")
      check o.hostCode == 0
      check o.handlerBytes == "h\n"
      check o.readRecorded
      check not o.handlerWriteRecorded   # forwarded, not recorded
      check o.reentryLoss
      check not o.complete
      removeDir(f.work)

    test "t_signal_handler_write_under_the_close_hooks_fd_lock_does_not_hang":
      let f = setUpFixture("close", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "close", "close")
      check o.hostCode == 0
      check o.handlerBytes == "h\n"
      check not o.handlerWriteRecorded
      check o.reentryLoss
      check not o.complete
      removeDir(f.work)

    test "t_signal_handler_that_ends_the_image_under_a_lock_still_reports":
      ## The handler writes and then `_exit`s, or execs, from inside the read
      ## hook's critical section, so that section never finishes and cannot
      ## report its skip. The `_exit` and `execve` hooks report it instead.
      let f = setUpFixture("ending", ["-d:ioMonShimReentryTest"])
      for mode in ["read-exit", "read-exec"]:
        let o = capture(f, mode, mode)
        check o.hostCode == 0
        check o.handlerBytes == "h\n"
        check not o.handlerWriteRecorded
        check o.reentryLoss
        check not o.complete
      removeDir(f.work)

    test "t_signal_handler_exec_under_the_record_lock_does_not_hang":
      ## The handler execs from inside `processSeq`, which holds `recordLock`.
      ## Recording the exec would take it again; the exec hook forwards
      ## instead. The skip cannot be reported from there (the report needs
      ## the same lock), so this grades only that the exec happens.
      let f = setUpFixture("seqexec", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "seq-exec", "seq-exec")
      check o.hostCode == 0
      check o.handlerBytes == "h\n"
      removeDir(f.work)

    test "t_signal_handler_write_outside_any_shim_lock_is_recorded":
      ## The control: the same handler, raised where the shim holds no lock,
      ## records its write and reports no re-entry.
      let f = setUpFixture("control", ["-d:ioMonShimReentryTest"])
      let o = capture(f, "control", "control")
      check o.hostCode == 0
      check o.handlerBytes == "h\n"
      check o.handlerWriteRecorded
      check o.readRecorded
      check not o.reentryLoss
      removeDir(f.work)

    test "t_sigchld_storm_during_reads_never_hangs":
      ## An unmodified shim. Children exit while the host reads in a loop; a
      ## SIGCHLD that lands inside the read hook's critical section re-enters
      ## the write hook. This case grades only that no run hangs: whether a
      ## run hit the window is chance, and the deterministic cases above grade
      ## the report. (Without the guard all three runs hung, measured on m4,
      ## macOS 26.5.1.)
      let f = setUpFixture("storm")
      for attempt in 0 ..< contentionRuns:
        let o = capture(f, "storm-" & $attempt, "contention",
          @[$contentionChildren])
        check o.hostCode == 0
        check o.handlerBytes.len > 0
        check o.readRecorded
        check not (o.complete and o.reentryLoss)
      removeDir(f.work)
  else:
    test "the macOS signal re-entry test is macOS-only (no-op here)":
      check true
