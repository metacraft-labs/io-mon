## Linux: the in-flight word table cannot crash a monitored program, cannot
## be hidden by a process of the tree, and what an interrupted pipeline
## reports today.
##
## THE TABLE (`src/io_mon/in_flight_words.nim`). On the shared-set route each
## hooked call holds a word in a file the host creates in the run's fragment
## directory, mapped `MAP_SHARED` by every producer; the merge reads a word
## left set as "monitored call in flight at producer death".
##
## 1. A FULL `$TMPDIR`. A store through a shared mapping into a page the
##    filesystem has not allocated faults with SIGBUS when the filesystem is
##    full. A table sized with `ftruncate` alone is all holes past its header,
##    so once `$TMPDIR` filled up, every new process of the tree died with
##    SIGBUS on its first hooked call while the capture read `mcComplete`.
##    The host now allocates the whole file (`posix_fallocate`) and the shim
##    refuses a table with holes. Checked: the table's allocated blocks cover
##    its size; a monitored program that fills a small tmpfs `$TMPDIR` and
##    then starts processes sees every one of them exit 0; and a producer
##    given a table with holes (a host that sized it with `ftruncate`) does
##    not map it and publishes "in-flight word table unavailable".
## 2. A REMOVED OR REPLACED TABLE. The merge used to read the table by path,
##    so a process of the tree that removed it (a `$TMPDIR` cleaner) took
##    every word with it: a process killed with a call in flight then read
##    `mcComplete`. The host now holds the table open and the merge reads it
##    through that descriptor; a table that is gone from its path, or a
##    different file there, is the event loss "in-flight word table
##    unavailable".
## 3. AN INTERRUPTED PIPELINE (pending an owner decision). Every call through
##    a hooked libc function holds a word, including a `write` to a pipe,
##    which publishes nothing. `yes | head -n 1` ends with `yes` killed by
##    SIGPIPE inside `write`, so the capture reads `mcIncomplete` with the
##    in-flight loss. The case below pins that current behaviour; whether an
##    interrupted pipeline should be graded otherwise is an open decision for
##    the owner, and the case changes with it.
##
## NO MOCKS. The real CLI and shim, real processes and real signals. Case 1's
## full filesystem is a real size-limited tmpfs, mounted in a private mount
## namespace (`unshare`); where none can be made, that case says so on a
## line of its own and checks nothing.

import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, streams, strtabs, strutils,
  unittest]

import io_mon
import io_mon/in_flight_words
import io_mon/shm/dep_set_policy
import io_mon/shm/dep_queue
import shm_gset
import shm_gset/transport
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

const helperSrc = """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char table_path[4096];

static int find_table(void) {
  const char *set = getenv("REPRO_MONITOR_DEP_SHM");
  char copy[4096];
  if (set == NULL) return -1;
  snprintf(copy, sizeof copy, "%s", set);
  snprintf(table_path, sizeof table_path, "%s/in-flight-calls.iomon-words",
           dirname(copy));
  return access(table_path, F_OK);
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

/* A child blocked in a hooked read() on a pipe nobody writes, SIGKILLed once
 * the kernel shows it inside that call: it dies with its word set. */
static int kill_in_read(void) {
  int fds[2], ready[2];
  pid_t child;
  char c;
  if (pipe(fds) != 0 || pipe(ready) != 0) return 10;
  child = fork();
  if (child < 0) return 11;
  if (child == 0) {
    close(fds[1]);
    close(ready[0]);
    /* Past the shim's start-up in this process before the parent looks:
     * that start-up can itself be seen inside a read. */
    if (write(ready[1], "r", 1) != 1) _exit(15);
    (void)read(fds[0], &c, 1);
    _exit(12);
  }
  close(ready[1]);
  if (read(ready[0], &c, 1) != 1) return 16;
  for (int i = 0; i < 1000 && blocked_nr(child) != SYS_read; ++i) usleep(5000);
  if (blocked_nr(child) != SYS_read) { kill(child, SIGKILL); return 13; }
  kill(child, SIGKILL);
  {
    int st;
    if (waitpid(child, &st, 0) != child || !WIFSIGNALED(st)) return 14;
  }
  printf("killed-in-read child=%d\n", (int)child);
  return 0;
}

static int copy_file(const char *from, const char *to) {
  static char buf[1 << 16];
  int in = open(from, O_RDONLY), out;
  ssize_t n;
  if (in < 0) return -1;
  out = open(to, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (out < 0) { close(in); return -1; }
  while ((n = read(in, buf, sizeof buf)) > 0)
    if (write(out, buf, (size_t)n) != n) { close(in); close(out); return -1; }
  close(in);
  return close(out);
}

/* Fills $TMPDIR, then starts processes that each make hooked calls. */
static int fill_then_spawn(const char *self) {
  static char chunk[1 << 16];
  char path[4096];
  const char *tmp = getenv("TMPDIR");
  int fd, failed = 0;
  long total = 0;
  if (tmp == NULL) return 20;
  snprintf(path, sizeof path, "%s/filler", tmp);
  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return 21;
  memset(chunk, 'x', sizeof chunk);
  for (;;) {
    ssize_t n = write(fd, chunk, sizeof chunk);
    if (n <= 0) break;
    total += n;
  }
  close(fd);
  for (int i = 0; i < 32; ++i) {
    pid_t child = fork();
    if (child < 0) return 22;
    if (child == 0) {
      execl(self, self, "child", (char *)0);
      _exit(23);
    }
    int st;
    if (waitpid(child, &st, 0) != child) return 24;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
      ++failed;
      if (WIFSIGNALED(st)) printf("child %d died of signal %d\n", i, WTERMSIG(st));
    }
  }
  printf("filled=%ld children-failed=%d\n", total, failed);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) return 64;
  if (strcmp(argv[1], "child") == 0) {
    char buf[64];
    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd < 0) return 30;
    (void)read(fd, buf, sizeof buf);
    close(fd);
    return access("/", F_OK) == 0 ? 0 : 31;
  }
  if (strcmp(argv[1], "fill") == 0) return fill_then_spawn(argv[0]);
  if (strcmp(argv[1], "kill") == 0) return kill_in_read();
  if (find_table() != 0) { printf("no table\n"); return 40; }
  if (strcmp(argv[1], "unlink") == 0)
    return unlink(table_path) == 0 ? 0 : 41;
  if (strcmp(argv[1], "unlink-kill") == 0) {
    if (unlink(table_path) != 0) return 42;
    return kill_in_read();
  }
  if (strcmp(argv[1], "replace") == 0) {
    char saved[4200];
    snprintf(saved, sizeof saved, "%s.saved", table_path);
    if (copy_file(table_path, saved) != 0) return 43;
    if (unlink(table_path) != 0) return 44;
    return rename(saved, table_path) == 0 ? 0 : 45;
  }
  return 65;
}
"""

suite "io-mon Linux in-flight word table: storage, removal, pipelines":
  let work = getTempDir() / ("io-mon-inflight-table-" & $getCurrentProcessId())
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

  let helper = work / "table_helper"
  writeFile(work / "table_helper.c", helperSrc)
  let built = run(cc, @[work / "table_helper.c", "-o", helper])
  checkpoint(built.output)
  require built.code == 0

  proc baseEnv(): StringTableRef =
    result = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): result[k] = v
    result["REPRO_MONITOR_SHIM_LIB"] = shimLib

  proc report(name: string; output: string; dep: MonitorDepFile) =
    var losses = ""
    for r in dep.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", name, ": ", output.strip().replace("\n", " | "),
      " completeness=", dep.completeness, losses

  proc capture(name: string; command: seq[string]):
      tuple[output: string; dep: MonitorDepFile] =
    let depfile = work / (name & ".iomon")
    removeFile(depfile)
    let res = run(snoopBin, @["run", "--depfile", depfile, "--"] & command,
      baseEnv())
    doAssert res.code == 0, name & " capture failed: " & res.output
    result = (res.output, readMonitorDepFile(depfile))
    report(name, result.output, result.dep)

  proc inFlightLossFor(dep: MonitorDepFile; output: string): bool =
    let at = output.find("child=")
    if at < 0: return false
    let pid = output[at + 6 .. ^1].strip().splitWhitespace()[0]
    dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail) and ("pid=" & pid & " ") in it.detail)

  proc tableLoss(dep: MonitorDepFile; reason: string): bool =
    dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(InFlightTableLossDetail) and reason in it.detail)

  test "the host's table has every byte allocated, so no store can fault":
    let dir = work / "alloc"
    createDir(dir)
    var t = createInFlightTable(dir)
    check t.held
    var st: Stat
    check stat(cstring(inFlightTablePath(dir)), st) == 0
    checkpoint("size=" & $st.st_size & " blocks=" & $st.st_blocks)
    check int64(st.st_size) == int64(InFlightTableBytes)
    check int64(st.st_blocks) * 512 >= int64(InFlightTableBytes)
    closeInFlightTable(t)

  test "a producer refuses a table with holes and reports it":
    check shmGSetSupported
    let fragDir = work / "holey"
    createDir(fragDir)
    var host = startHostT(fragDir, "holey-run", IoMonKey)
    check host.available
    # The table as a host that only sizes it would leave it: the header
    # written, every slot page a hole.
    let path = inFlightTablePath(fragDir)
    let fd = posix.open(cstring(path), O_RDWR or O_CREAT or O_EXCL, 0o600)
    check fd >= 0
    var header: array[InFlightHeaderBytes div 8, uint64]
    header[0] = InFlightMagic
    header[1] = InFlightVersion
    header[2] = uint64(InFlightSlotCount)
    check posix.ftruncate(fd, Off(InFlightTableBytes)) == 0
    check posix.pwrite(fd, addr header[0], sizeof(header), Off(0)) ==
      sizeof(header)
    var st: Stat
    check posix.fstat(fd, st) == 0
    discard posix.close(fd)
    checkpoint("blocks=" & $st.st_blocks)
    check int64(st.st_blocks) * 512 < int64(InFlightTableBytes)
    var env = baseEnv()
    env["LD_PRELOAD"] = shimLib
    env["REPRO_MONITOR_FRAGMENT_DIR"] = fragDir
    env["REPRO_MONITOR_DEP_SHM"] = host.path0
    env["REPRO_MONITOR_SESSION"] = "holey-run"
    let res = run(helper, @["child"], env)
    checkpoint(res.output)
    check res.code == 0
    var found: seq[MonitorRecord]
    for e in host.snapshot():
      var ok = false
      let rec = decodeDepRecord(e, ok)
      if ok: found.add rec
    host.finish()
    for r in found:
      if r.kind == mrEventLoss: echo "    loss: ", r.detail
    check found.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(InFlightTableLossDetail))

  test "a full tmpfs $TMPDIR does not crash the processes the tree starts":
    let mnt = work / "tmpfs"
    createDir(mnt)
    let depfile = work / "fill.iomon"
    removeFile(depfile)
    # A private mount namespace: as an unprivileged user (-r), or as root.
    let script = "mount -t tmpfs -o size=4m tmpfs \"$1\" || exit 97; " &
      "shift; TMPDIR=\"$0\" exec \"$@\""
    var res = run("unshare", @["-rm", "sh", "-c", script, mnt, mnt, snoopBin,
      "run", "--depfile", depfile, "--", helper, "fill"], baseEnv())
    if res.code == 97 or res.code == 1 and "unshare" in res.output:
      res = run("unshare", @["-m", "sh", "-c", script, mnt, mnt, snoopBin,
        "run", "--depfile", depfile, "--", helper, "fill"], baseEnv())
    if res.code != 0 and not fileExists(depfile):
      echo "  [NOT RUN] no private tmpfs can be mounted here (unshare: " &
        res.output.strip() & "); this case checks nothing on this host"
    else:
      let dep = readMonitorDepFile(depfile)
      report("fill", res.output, dep)
      check res.code == 0
      check "children-failed=0" in res.output
      check "filled=" in res.output and "filled=0 " notin res.output

  test "a process killed with a call in flight is loss (the control)":
    let (output, dep) = capture("kill", @[helper, "kill"])
    check "killed-in-read" in output
    check dep.completeness == mcIncomplete
    check inFlightLossFor(dep, output)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      it.detail.startsWith(InFlightTableLossDetail))

  test "a table removed during the run is loss":
    let (_, dep) = capture("unlink", @[helper, "unlink"])
    check dep.completeness == mcIncomplete
    check tableLoss(dep, "removed during the run")

  test "a table removed during the run still reports the words left set":
    let (output, dep) = capture("unlink-kill", @[helper, "unlink-kill"])
    check "killed-in-read" in output
    check dep.completeness == mcIncomplete
    check inFlightLossFor(dep, output)
    check tableLoss(dep, "removed during the run")

  test "a table replaced by another file during the run is loss":
    let (_, dep) = capture("replace", @[helper, "replace"])
    check dep.completeness == mcIncomplete
    check tableLoss(dep, "replaced during the run")

  test "PENDING OWNER DECISION: `yes | head -n 1` reads mcIncomplete today":
    # Current behaviour, pinned until the owner decides what an interrupted
    # pipeline should report: `yes` dies of SIGPIPE inside a hooked `write`
    # with its word set, so the capture is the in-flight loss.
    let (output, dep) = capture("pipeline", @["sh", "-c", "yes | head -n 1"])
    check "y" in output.splitLines()
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      isInFlightLossDetail(it.detail))

  removeDir(work)
