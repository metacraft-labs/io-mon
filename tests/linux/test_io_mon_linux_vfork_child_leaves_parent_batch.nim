## test_io_mon_linux_vfork_child_leaves_parent_batch — a vfork child leaves
## its parent's buffered records, fragment descriptor and hook state as it
## found them, so the parent's capture is whole after the child execs or
## exits.
##
## WHY. On the file transport each thread batches its records in a slot and
## writes them to its fragment file later. A process that finds its thread's
## slot opened by another process used to drop the batch and close the slot,
## which is right for a fork child: its slot is a private copy and the parent
## writes its own. A vfork child is different. It runs in the suspended
## parent's memory, so the slot it dropped was the parent's only copy: the
## parent's process-start and every record it had not flushed yet were lost,
## its read-tail sentinel stayed pending, so the capture read as a
## kill-before-flush loss (`mcIncomplete`), and the parent's descriptor was
## left open with nothing referring to it, one per vfork. dash starts its
## external commands with vfork, so on a host whose /bin/sh is dash (Debian,
## Ubuntu) `sh -c 'a; b'` lost its own process-start
## (tests/linux/test_io_mon_linux_blessed_daemon.nim failed there for that
## reason). The fix leaves another process's slot untouched on Linux and
## appends the child's records straight to its own fragment
## (`appendFragmentRecord` in src/io_mon/writer.nim, the FOREIGN SLOT note).
##
## A vfork child whose exec fails leaves through `_exit`, and that hook ran
## with the hook depth raised in the thread-local state the child shares with
## its parent. The child died there, so the parent resumed "inside a hook" and
## recorded nothing more, on either transport: its open after the child was
## missing from the capture. The `_exit` hook is now bracketed like an exec
## (`_exit` in src/io_mon/hooks/linux_preload_runtime.nim), so the parent
## unwinds the depth when it resumes.
##
## WHAT IS GRADED, through the real monitor host (`runMonitored`) on the file
## transport (`REPRO_MONITOR_DEP_SHM_DISABLE=1`), and on the shared-memory set,
## which never batched but had the `_exit` defect too (there a file open names
## no process, see `opened`):
##   * vfork + exec: the parent's process-start and its reads before and
##     after the child are in the capture, so are the child's exec, its new
##     image's process-start and its read, and the capture is complete with
##     no loss at all;
##   * vfork + a failed exec + `_exit`: the same for the parent, and the
##     child's failed exec is recorded (before the `_exit` fix the parent's
##     open after the child was missing on both transports);
##   * twenty vfork + exec rounds, the parent reading between them: its open
##     descriptors do not grow (measured before the fix, io-mon 98daff8:
##     `fd-growth=20`, one more per round).
## The host calls glibc's `vfork` and `execve` directly, so the result does
## not depend on which shell the machine has.
##
## No mocks: the host, its children, the shim and the monitor host are real.
## Linux-only; a no-op pass elsewhere.
import foreign_preload_isolation

import std/[os, osproc, sequtils, strutils, tempfiles, unittest]

when defined(linux):
  import io_mon
  from build_test_shim import buildPrivateLinuxShim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

  HostSource = """
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int read_named(const char *dir, const char *name) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", dir, name);
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  char buf[64];
  ssize_t n = read(fd, buf, sizeof buf);
  close(fd);
  return n > 0;
}

static int open_fds(void) {
  DIR *d = opendir("/proc/self/fd");
  if (d == NULL) return -1;
  int n = 0;
  while (readdir(d) != NULL) n++;
  closedir(d);
  return n;
}

/* vfork, then execve `path` in the child; the child leaves with _exit when
 * the exec fails, as a vfork child must. Returns the child's exit status. */
static int vfork_exec(const char *path, const char *self, const char *dir,
                      pid_t *child) {
  char *args[] = {(char *)self, "child", (char *)dir, NULL};
  pid_t pid = vfork();
  if (pid < 0) return -1;
  if (pid == 0) {
    execve(path, args, environ);
    _exit(127);
  }
  if (child != NULL) *child = pid;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* The parent modes write their report to the file named after the
 * directory, so the host runs as the monitored root with no shell around it
 * (/bin/sh may itself be dash, which vforks). */
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *mode = argv[1], *dir = argv[2];
  if (strcmp(mode, "child") == 0)
    return read_named(dir, "child.txt") ? 0 : 3;
  if (argc != 4) return 2;
  FILE *report = fopen(argv[3], "w");
  if (report == NULL) return 11;
  if (!read_named(dir, "before.txt")) return 4;
  if (strcmp(mode, "exec") == 0 || strcmp(mode, "failed-exec") == 0) {
    char missing[4096];
    snprintf(missing, sizeof missing, "%s/absent-program", dir);
    pid_t child = 0;
    int status = vfork_exec(strcmp(mode, "exec") == 0 ? argv[0] : missing,
                            argv[0], dir, &child);
    if (!read_named(dir, "after.txt")) return 5;
    fprintf(report, "parent=%ld child=%ld status=%d\n", (long)getpid(),
            (long)child, status);
    return fclose(report) == 0 ? 0 : 12;
  }
  if (strcmp(mode, "rounds") == 0) {
    /* One warm-up round, so whatever the shim opens once per process is
     * already open when the count starts. */
    if (vfork_exec(argv[0], argv[0], dir, NULL) != 0) return 6;
    if (!read_named(dir, "after.txt")) return 7;
    int before = open_fds();
    for (int i = 0; i < 20; i++) {
      if (vfork_exec(argv[0], argv[0], dir, NULL) != 0) return 8;
      if (!read_named(dir, "after.txt")) return 9;
    }
    fprintf(report, "fd-growth=%d\n", open_fds() - before);
    return fclose(report) == 0 ? 0 : 12;
  }
  return 10;
}
"""

when defined(linux):
  proc field(output, key: string): string =
    for word in output.splitWhitespace():
      if word.startsWith(key & "="):
        return word[key.len + 1 .. ^1]
    ""

  proc opened(dep: MonitorDepFile; path: string; pid: uint64;
              byPid: bool): bool =
    ## `byPid` false on the shared-memory set, which keeps one element per
    ## path and drops the observing pid from a file open's identity
    ## (`depIdentityScope` in src/io_mon/shm/dep_queue.nim); the file
    ## transport keeps every record's pid, so there the open must be the
    ## named process's own.
    dep.records.anyIt(it.kind == mrFileOpen and it.path == path and
      (not byPid or it.osPid == pid))

  proc showLifecycle(dep: MonitorDepFile) =
    for r in dep.records:
      if r.kind in {mrProcessStart, mrProcessExec, mrEventLoss}:
        checkpoint($r.kind & " pid=" & $r.osPid & " " & r.path & " | " &
          r.detail)

suite "a vfork child leaves its parent's fragment batch alone":
  when defined(linux):
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io-mon-vfork-batch-", "")
    let host = work / "host"
    writeFile(work / "host.c", HostSource)
    let built = execCmdEx(quoteShell(getEnv("CC", "cc")) & " " &
      quoteShell(work / "host.c") & " -O1 -o " & quoteShell(host))
    doAssert built.exitCode == 0, "cc failed: " & built.output
    for name in ["before.txt", "after.txt", "child.txt"]:
      writeFile(work / name, name & "\n")

    proc hostRun(mode, tag: string; fileTransport: bool): tuple[
        output: string; res: MonitorResult] =
      ## The host under the monitor host, with this checkout's shim, in this
      ## process's environment (`foreign_preload_isolation` has already taken
      ## a harness's self-propagating preload out of it).
      var env: seq[(string, string)] = @[]
      # The file transport: the host creates no set, and an enclosing
      # monitor's set (`repro test` runs this program under one) must not be
      # inherited either, or the shims would publish there instead.
      var unset: seq[string] = @[]
      if fileTransport:
        env.add(("REPRO_MONITOR_DEP_SHM_DISABLE", "1"))
        unset.add("REPRO_MONITOR_DEP_SHM")
      let outPath = work / (tag & ".out")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
      try:
        result.res = runMonitored(FsSnoopRequest(
          command: @[host, mode, work, outPath],
          depFilePath: work / (tag & ".iomon"), env: env, unsetEnv: unset))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
      result.output = if fileExists(outPath): readFile(outPath) else: ""
      checkpoint(tag & ": exit " & $result.res.exitCode & ": " & result.output)
      showLifecycle(result.res.depFile)

    for (transport, fileTransport) in [("file transport", true),
                                       ("shared-memory set", false)]:
      let tag = if fileTransport: "file" else: "set"

      test "vfork + exec keeps the parent's records (" & transport & ")":
        let (output, res) = hostRun("exec", tag & "-exec", fileTransport)
        require res.exitCode == 0
        let parent = uint64(parseBiggestUInt(field(output, "parent")))
        let child = uint64(parseBiggestUInt(field(output, "child")))
        require field(output, "status") == "0"
        let dep = res.depFile
        check dep.records.anyIt(it.kind == mrProcessStart and
          it.osPid == parent)
        check dep.opened(work / "before.txt", parent, fileTransport)
        check dep.opened(work / "after.txt", parent, fileTransport)
        check dep.records.anyIt(it.kind == mrProcessExec and
          it.osPid == child and it.path == host)
        check dep.records.anyIt(it.kind == mrProcessStart and
          it.osPid == child)
        check dep.opened(work / "child.txt", child, fileTransport)
        check not dep.records.anyIt(it.kind == mrEventLoss)
        check res.completeness == mcComplete

      test "vfork + a failed exec + _exit keeps the parent's records (" &
          transport & ")":
        let (output, res) = hostRun("failed-exec", tag & "-failed",
          fileTransport)
        require res.exitCode == 0
        let parent = uint64(parseBiggestUInt(field(output, "parent")))
        let child = uint64(parseBiggestUInt(field(output, "child")))
        require field(output, "status") == "127"
        let dep = res.depFile
        check dep.records.anyIt(it.kind == mrProcessStart and
          it.osPid == parent)
        check dep.opened(work / "before.txt", parent, fileTransport)
        check dep.opened(work / "after.txt", parent, fileTransport)
        check dep.records.anyIt(it.kind == mrProcessExec and
          it.osPid == child and "execstatus=failed" in it.detail)
        check not dep.records.anyIt(it.kind == mrEventLoss)
        check res.completeness == mcComplete

      test "vfork rounds leave the parent's descriptors as they were (" &
          transport & ")":
        let (output, res) = hostRun("rounds", tag & "-rounds", fileTransport)
        require res.exitCode == 0
        check field(output, "fd-growth") == "0"
        check res.completeness == mcComplete

    removeDir(work)
  else:
    test "vfork and the fragment batch are graded only on Linux (no-op here)":
      check true
