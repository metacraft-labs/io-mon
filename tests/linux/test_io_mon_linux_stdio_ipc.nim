## Real compiler, shim and socket fixtures; no mocks. The shared private-shim
## helper builds this checkout and returns its exact library path, independent
## of an enclosing build monitor's REPRO_MONITOR_SHIM_LIB. Build errors remain
## fatal in that helper; every capture and completeness assertion stays here.
import foreign_preload_isolation

import std/[net, os, osproc, sequtils, streams, strtabs, strutils, unittest]
from std/posix import getuid

import io_mon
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

proc buildC(work, name, source: string; extraArgs: seq[string] = @[]): string =
  result = work / name
  let sourcePath = work / (name & ".c")
  writeFile(sourcePath, source)
  let cc = getEnv("CC", "cc")
  let built = run(cc, @[sourcePath, "-o", result] & extraArgs)
  checkpoint(name & " cc: " & built.output)
  check built.code == 0
  check fileExists(result)

proc buildSharedC(work, name, source: string): string =
  result = work / ("lib" & name & ".so")
  let sourcePath = work / (name & ".c")
  writeFile(sourcePath, source)
  let cc = getEnv("CC", "cc")
  let built = run(cc, @["-fPIC", "-shared", sourcePath, "-o", result])
  checkpoint(name & " shared cc: " & built.output)
  check built.code == 0
  check fileExists(result)

proc pathExists(path: string): bool =
  try:
    discard getFileInfo(path)
    true
  except OSError:
    false

proc hasRawDependency(dep: MonitorDepFile; path: string): bool =
  dep.records.anyIt((it.kind == mrFileOpen or it.kind == mrFileRead) and
    path in it.path)

proc hasFileRead(dep: MonitorDepFile; path: string): bool =
  dep.records.anyIt(it.kind == mrFileRead and
    it.observationKind == moFileRead and path in it.path)

proc hasFileWrite(dep: MonitorDepFile; path: string): bool =
  dep.records.anyIt(it.kind == mrFileWrite and
    it.observationKind == moFileWrite and path in it.path)

proc hasPathProbe(dep: MonitorDepFile; path: string): bool =
  dep.records.anyIt(it.kind == mrPathProbe and path in it.path)

proc hasRecord(dep: MonitorDepFile; kind: MonitorRecordKind; path: string): bool =
  dep.records.anyIt(it.kind == kind and it.path == path)

proc waitForPath(path: string; timeoutMs = 2000): bool =
  var waited = 0
  while waited <= timeoutMs:
    if fileExists(path):
      return true
    sleep(20)
    waited += 20
  false

suite "io-mon Linux LD_PRELOAD live gaps":
  let work = getTempDir() / ("io-mon-linux-live-" & $getCurrentProcessId())
  createDir(work)

  test "stdio fopen/fread captures a file dependency and remains complete":
    let snoopBin = work / "io-mon"
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--out:" & snoopBin, snoopSrc])
    checkpoint(cli.output)
    check cli.code == 0

    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "stdio_reader", """
#include <stdio.h>
int main(int argc, char **argv) {
  char buf[64];
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  size_t n = fread(buf, 1, sizeof(buf), f);
  fclose(f);
  return n > 0 ? 0 : 3;
}
""")
    let marker = work / "marker.txt"
    writeFile(marker, "stdio marker\n")
    let depfile = work / "stdio.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check dep.records.anyIt(it.kind == mrFileRead and marker in it.path)

  test "an AF_UNIX connect records the dialled path and the peer uid":
    # A consumer identifies a trusted daemon by its socket address. On a
    # socket-activated host the peer pid of every service is the activator (pid
    # 1), so the pid alone cannot say which service a client reached. The
    # dialled path can, and the peer uid is what a root-owned-endpoint trust
    # needs. Both must come from the real shim hook, not only from hand-built
    # records.
    let snoopBin = work / "io-mon-connect"
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--out:" & snoopBin, snoopSrc])
    checkpoint(cli.output)
    check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let client = buildC(work, "unix_client", """
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 2;
  struct sockaddr_un a;
  memset(&a, 0, sizeof(a));
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[1], sizeof(a.sun_path) - 1);
  if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) return 3;
  close(fd);
  return 0;
}
""")
    # The listener lives in THIS process, outside the monitored tree. The
    # kernel completes the connect from the listen backlog, so no accept() is
    # needed for the client's connect(2) to succeed.
    let sockPath = work / "peer.sock"
    if fileExists(sockPath): removeFile(sockPath)
    let server = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
    server.bindUnix(sockPath)
    server.listen()
    defer: server.close()

    let depfile = work / "connect.iomon"
    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", client,
      sockPath], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    let connects = dep.records.filterIt(it.kind == mrIpcConnect)
    check connects.len == 1
    if connects.len == 1:
      check connects[0].path == sockPath
      check connects[0].childOsPid == uint64(getCurrentProcessId())
      check (" peeruid=" & $getuid()) in connects[0].detail
    # The peer is outside the tree, so the capture is incomplete, and the loss
    # text names the endpoint and the uid.
    check dep.completeness != mcComplete
    let losses = unmonitoredSubtreeLossDetails(dep.records)
    check losses.anyIt(it.endsWith(" path=" & sockPath) and
      (" peeruid=" & $getuid() & " ") in it)

  test "relative writes follow a process chdir":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      require cli.code == 0

    let shimLib = buildPrivateLinuxShim(repoRoot)

    let writer = buildC(work, "chdir_relative_writer", """
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (chdir(argv[1]) != 0) return 2;
  int fd = open("src/result.o", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return 3;
  if (write(fd, "ok", 2) != 2) return 4;
  return close(fd) == 0 ? 0 : 5;
}
""")
    let buildDir = work / "chdir-build"
    createDir(buildDir)
    createDir(buildDir / "src")
    let expected = buildDir / "src" / "result.o"
    let depfile = work / "chdir-relative.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin,
      @["run", "--depfile", depfile, "--", writer, buildDir], childEnv)
    checkpoint(cap.output)
    require cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRecord(dep, mrFileWrite, expected)
    check not dep.records.anyIt(it.kind == mrFileWrite and
      it.path.endsWith("src/result.o") and it.path != expected)

  test "O_TMPFILE creation preserves its variadic mode":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      require cli.code == 0

    let shimLib = buildPrivateLinuxShim(repoRoot)

    let writer = buildC(work, "otmpfile_mode_writer", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
  mode_t old_umask = umask(0022);
  int fd = open(argv[1], O_RDWR | O_TMPFILE, 0666);
  umask(old_umask);
  if (fd < 0) return 2;
  if (write(fd, "ok", 2) != 2) return 3;
  if (linkat(fd, "", AT_FDCWD, argv[2], AT_EMPTY_PATH) != 0) return 4;
  if (close(fd) != 0) return 5;
  struct stat st;
  if (stat(argv[2], &st) != 0) return 6;
  return (st.st_mode & 0777) == 0644 ? 0 : 7;
}
""")
    let output = work / "otmpfile-mode-output"
    let depfile = work / "otmpfile-mode.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin,
      @["run", "--depfile", depfile, "--", writer, work, output], childEnv)
    checkpoint(cap.output)
    require cap.code == 0

    let permissions = getFilePermissions(output)
    check fpUserRead in permissions
    check fpUserWrite in permissions
    check fpGroupRead in permissions
    check fpOthersRead in permissions

  test "repeated reads emit one dependency record per descriptor":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "byte_reader", """
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char byte;
  long total = 0;
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) return 2;
  while (read(fd, &byte, 1) > 0) ++total;
  close(fd);
  return total == 4096 ? 0 : 3;
}
""")
    let marker = work / "byte-reader-marker.txt"
    writeFile(marker, repeat("x", 4096))
    let depfile = work / "byte-reader.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check dep.records.countIt(it.kind == mrFileRead and marker in it.path) == 1

  test "read batch is flushed when a process exits through _exit":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "direct_exit_reader", """
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char buf[64];
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) _exit(2);
  ssize_t n = read(fd, buf, sizeof(buf));
  _exit(n > 0 ? 0 : 3);
}
""")
    let marker = work / "direct-exit-marker.txt"
    writeFile(marker, "direct exit marker\n")
    let depfile = work / "direct-exit.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasFileRead(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "kill-before-flush" in it.detail)

  test "read batch is flushed before a process execs a new image":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "read_then_exec", """
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char buf[64];
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) return 2;
  ssize_t n = read(fd, buf, sizeof(buf));
  close(fd);
  if (n <= 0) return 3;
  execl(argv[2], "true", (char *)0);
  _exit(4);
}
""")
    let trueBin = findExe("true")
    check trueBin.len > 0
    let marker = work / "read-then-exec-marker.txt"
    writeFile(marker, "read then exec marker\n")
    let depfile = work / "read-then-exec.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--",
      reader, marker, trueBin], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasFileRead(dep, marker)
    check dep.records.anyIt(it.kind == mrProcessExec and it.path == trueBin)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "kill-before-flush" in it.detail)

  test "daemonized injected descendant after root exit is waited or fails closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    # The injected descendant is a double-forked, setsid'd daemon that is
    # re-parented to init and outlives the monitored root. Two modes, selected
    # by argv[5] (the release-sentinel path):
    #
    #   "-"  legacy quiesce mode: the root exits immediately; the daemon sleeps
    #        argv[3] ms, reads the marker, writes the proof, sleeps argv[4] ms
    #        and exits. Used by the "quiesces inside grace" block, whose
    #        expected result (mcComplete + captured read) is also what a
    #        premature quiescence produces, so it is inherently timing-robust.
    #
    #   path gated "live past grace" mode: the daemon reads the marker, writes
    #        the proof, then SIGNALS the root (via an inherited pipe) that it is
    #        alive, visible in /proc, and past its I/O — only THEN does the root
    #        exit. The daemon subsequently blocks until <path> appears, so it is
    #        GUARANTEED to still be live throughout the monitor's entire grace
    #        window regardless of host load. This removes the historic
    #        /proc-quiescence race: previously the daemon slept a fixed 200 ms
    #        and, under load, a single /proc scan (which reads every process's
    #        environ) could take longer than both the grace window and the
    #        daemon's lifetime, so the first completed scan saw zero live
    #        descendants and the wait declared premature quiescence — flipping
    #        the expected mcIncomplete("still live") to mcComplete. The harness
    #        drops the release file only after `run` returns, then the daemon
    #        exits and is reaped by init.
    let daemonProbe = buildC(work, "daemon_late_reader", """
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void msleep_arg(const char *s) {
  long ms = strtol(s, NULL, 10);
  if (ms > 0) usleep((useconds_t)ms * 1000);
}

int main(int argc, char **argv) {
  if (argc != 6) return 2;
  const char *release = argv[5];
  int gated = strcmp(release, "-") != 0;

  int rp[2];
  if (pipe(rp) != 0) return 8;

  pid_t pid = fork();
  if (pid < 0) return 3;
  if (pid > 0) {
    close(rp[1]);
    char b;
    if (gated) {
      /* Do not exit until the daemon has read the marker, written the proof
         and signalled (one byte) that it is alive and visible in /proc. */
      while (read(rp[0], &b, 1) < 0) { /* retry on EINTR */ }
    } else {
      /* Do not exit until the daemon has fully EXITED (pipe EOF): the
         descendant has already quiesced and flushed before the monitor's
         grace wait begins, so a slow /proc scan under load can no longer race
         the descendant's lifetime and misreport quiescence. */
      while (read(rp[0], &b, 1) > 0) { /* drain until EOF */ }
    }
    close(rp[0]);
    return 0;
  }
  close(rp[0]);
  if (setsid() < 0) _exit(4);
  pid = fork();
  if (pid < 0) _exit(5);
  if (pid > 0) _exit(0);

  if (gated) {
    /* Full daemonization: drop EVERY inherited descriptor except the readiness
       pipe. The monitor launches the tree with parent streams and the shim
       dups the harness's captured stdout pipe (and its own channels) onto high
       fds that we inherit; a daemon that BLOCKS (gated mode) must keep none of
       them, or the harness's readAll() never reaches EOF and `run` hangs.
       Closing them all lets EOF arrive as soon as the short-lived root exits,
       so `run` returns and the harness can drop the release sentinel. (In the
       non-gated quiesce mode the daemon exits promptly, so it simply lets exit
       close its inherited fds — no special handling needed.) */
    long maxfd = sysconf(_SC_OPEN_MAX);
    if (maxfd < 0 || maxfd > 4096) maxfd = 4096;
    for (int fd = 0; fd < maxfd; fd++) {
      if (fd != rp[1]) close(fd);
    }
    int dn = open("/dev/null", O_RDWR);
    if (dn == 0) { dup2(dn, 1); dup2(dn, 2); }
  }

  msleep_arg(argv[3]);
  int in = open(argv[1], O_RDONLY);
  if (in < 0) _exit(6);
  char buf[64];
  ssize_t n = read(in, buf, sizeof(buf));
  close(in);
  int out = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (out >= 0) {
    if (n > 0) { if (write(out, "read\n", 5) < 0) {} }
    else { if (write(out, "empty\n", 6) < 0) {} }
    close(out);
  }
  if (gated) {
    char rb = 1;
    if (write(rp[1], &rb, 1) < 0) {}
    close(rp[1]);
    struct stat st;
    while (stat(release, &st) != 0) usleep(2000);
    _exit(n > 0 ? 0 : 7);
  }
  /* Quiesce mode: exit promptly. _exit closes our inherited copy of the
     readiness pipe, which is the root's EOF signal that we have fully gone. */
  msleep_arg(argv[4]);
  _exit(n > 0 ? 0 : 7);
}
""")
    let marker = work / "daemon-late-marker.txt"
    writeFile(marker, "daemon late marker\n")

    block quiescesInsideGrace:
      let depfile = work / "daemon-quiesce.iomon"
      let proof = work / "daemon-quiesce.proof"
      try: removeFile(proof)
      except OSError: discard
      var childEnv = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): childEnv[k] = v
      childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
      childEnv["IO_MON_LINUX_DESCENDANT_GRACE_MS"] = "1000"
      childEnv["IO_MON_LINUX_DESCENDANT_POLL_MS"] = "10"
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--",
        daemonProbe, marker, proof, "20", "0", "-"], childEnv)
      checkpoint("daemon quiesce output: " & cap.output)
      check cap.code == 0
      check waitForPath(proof)
      check readFile(proof) == "read\n"

      let dep = readMonitorDepFile(depfile)
      check hasFileRead(dep, marker)
      check dep.completeness == mcComplete
      check not dep.records.anyIt(it.kind == mrEventLoss and
        "linux injected descendants still live" in it.detail)

    block livePastGrace:
      let depfile = work / "daemon-live-past-grace.iomon"
      let proof = work / "daemon-live-past-grace.proof"
      # Gated mode: the daemon blocks on this sentinel until we drop it, so it
      # is deterministically still alive across the whole grace window. We
      # remove any stale copy first so the daemon really does block, then drop
      # it the moment `run` returns (before the assertions, so the daemon is
      # released — and reaped by init — even if an assertion below fails).
      let release = work / "daemon-live-past-grace.release"
      try: removeFile(proof)
      except OSError: discard
      try: removeFile(release)
      except OSError: discard
      var childEnv = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): childEnv[k] = v
      childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
      childEnv["IO_MON_LINUX_DESCENDANT_GRACE_MS"] = "100"
      childEnv["IO_MON_LINUX_DESCENDANT_POLL_MS"] = "10"
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--",
        daemonProbe, marker, proof, "0", "0", release], childEnv)
      writeFile(release, "release\n")
      checkpoint("daemon live output: " & cap.output)
      check cap.code == 0
      check waitForPath(proof)
      check readFile(proof) == "read\n"

      let dep = readMonitorDepFile(depfile)
      check dep.completeness == mcIncomplete
      check dep.records.anyIt(it.kind == mrEventLoss and
        ("linux injected descendants still live" in it.detail or
         "linux injected-descendant /proc scan failed" in it.detail))

  test "positioned vector and zero-copy libc reads capture source dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let mover = buildC(work, "linux_content_channels", """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <unistd.h>

static ssize_t xsplice(int in, int out) {
  int p[2];
  if (pipe(p) != 0) return -1;
  ssize_t n = splice(in, NULL, p[1], NULL, 4096, 0);
  if (n > 0) {
    ssize_t m = splice(p[0], NULL, out, NULL, (size_t)n, 0);
    if (m < 0) n = -1;
  }
  close(p[0]);
  close(p[1]);
  return n;
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  const char *mode = argv[1];
  int in = open(argv[2], O_RDONLY);
  if (in < 0) return 3;
  int out = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (out < 0) return 4;
  char a[32] = {0};
  char b[32] = {0};
  ssize_t n = -1;
  if (strcmp(mode, "pread") == 0) {
    n = pread(in, a, sizeof(a), 0);
    if (n > 0 && write(out, a, (size_t)n) != n) return 5;
  } else if (strcmp(mode, "readv") == 0) {
    struct iovec iov[2] = {{a, 16}, {b, 16}};
    n = readv(in, iov, 2);
    if (n > 0 && write(out, a, 16) < 0) return 6;
  } else if (strcmp(mode, "preadv") == 0) {
    struct iovec iov[2] = {{a, 16}, {b, 16}};
    n = preadv(in, iov, 2, 0);
    if (n > 0 && write(out, a, 16) < 0) return 7;
  } else if (strcmp(mode, "sendfile") == 0) {
    n = sendfile(out, in, NULL, 4096);
  } else if (strcmp(mode, "copy_file_range") == 0) {
    n = copy_file_range(in, NULL, out, NULL, 4096, 0);
  } else if (strcmp(mode, "splice") == 0) {
    n = xsplice(in, out);
  } else {
    return 8;
  }
  close(out);
  close(in);
  if (n < 0) {
    fprintf(stderr, "%s failed: %s\n", mode, strerror(errno));
    return 9;
  }
  return n > 0 ? 0 : 10;
}
""")
    let source = work / "content-channel-source.txt"
    writeFile(source, "content channel marker bytes for positioned and zero-copy reads\n")

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    for mode in ["pread", "readv", "preadv", "sendfile",
                 "copy_file_range", "splice"]:
      let outPath = work / ("content-channel-" & mode & ".out")
      let depfile = work / ("content-channel-" & mode & ".iomon")
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--", mover,
        mode, source, outPath], childEnv)
      checkpoint(mode & " output: " & cap.output)
      check cap.code == 0
      let dep = readMonitorDepFile(depfile)
      check dep.completeness == mcComplete
      check hasFileRead(dep, source)
      check hasFileWrite(dep, outPath)

  test "inherited fd 3 regular file resolves through proc fd path":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "inherited_fd3_reader", """
#include <unistd.h>
int main(void) {
  char buf[128];
  ssize_t n = read(3, buf, sizeof(buf));
  return n > 0 ? 0 : 2;
}
""")
    let launcher = buildC(work, "inherited_file_launcher", """
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 4) return 2;
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) return 3;
  if (fd != 3) {
    if (dup2(fd, 3) != 3) return 4;
    close(fd);
  }
  execv(argv[2], &argv[2]);
  perror("execv");
  return 127;
}
""")
    let marker = work / "inherited-fd3-marker.txt"
    writeFile(marker, "inherited fd marker\n")
    let depfile = work / "inherited-fd3-file.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(launcher, @[marker, snoopBin, "run", "--depfile", depfile,
      "--", reader], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasFileRead(dep, marker)
    check not dep.records.anyIt(it.kind == mrFileRead and it.path.len == 0)
    check dep.records.anyIt(it.kind == mrFileRead and marker in it.path and
      detailToken(it.detail, "run").len > 0)

  test "named device moved onto an inherited fd remains a file dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "dup2_zero_reader", """
#include <fcntl.h>
#include <unistd.h>
int main(void) {
  int fd = open("/dev/zero", O_RDONLY);
  if (fd < 0) return 2;
  if (fd != STDIN_FILENO) {
    if (dup2(fd, STDIN_FILENO) != STDIN_FILENO) return 3;
    close(fd);
  }
  unsigned char buf[32];
  ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
  return n == (ssize_t)sizeof(buf) ? 0 : 4;
}
""")
    let depfile = work / "dup2-zero.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasFileRead(dep, "/dev/zero")
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "out-of-tree content channel consumed" in it.detail)

  test "inherited fd 3 deleted regular file does not become stable proc fd path":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "inherited_fd3_deleted_reader", """
#include <unistd.h>
int main(void) {
  char buf[128];
  ssize_t n = read(3, buf, sizeof(buf));
  return n > 0 ? 0 : 2;
}
""")
    let launcher = buildC(work, "inherited_fd3_deleted_launcher", """
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 4) return 2;
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) return 3;
  if (fd != 3) {
    if (dup2(fd, 3) != 3) return 4;
    close(fd);
  }
  if (unlink(argv[1]) != 0) return 5;
  execv(argv[2], &argv[2]);
  perror("execv");
  return 127;
}
""")
    let marker = work / "inherited-fd3-deleted-marker.txt"
    writeFile(marker, "deleted inherited fd marker\n")
    let depfile = work / "inherited-fd3-deleted-file.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(launcher, @[marker, snoopBin, "run", "--depfile", depfile,
      "--", reader], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    let deletedFileReads = dep.records.filterIt(it.kind == mrFileRead and
      it.path.endsWith(" (deleted)"))
    check deletedFileReads.len == 0
    check dep.completeness == mcIncomplete or
      dep.records.anyIt(it.kind == mrExternalContent)
    if dep.completeness == mcIncomplete:
      check dep.records.anyIt(it.kind == mrEventLoss and
        "linux inherited regular fd read unnamed key=" in it.detail)

  test "Linux link and rename mutations preserve source and final-path evidence":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let mutator = buildC(work, "linux_path_mutations", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif

static int read_file(const char *path) {
  char buf[64];
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 20;
  int ok = read(fd, buf, sizeof(buf)) > 0;
  close(fd);
  return ok ? 0 : 21;
}

int main(int argc, char **argv) {
  if (argc != 13) return 2;
  const char *source = argv[1];
  const char *alias = argv[2];
  const char *dir = argv[3];
  const char *alias2_path = argv[4];
  const char *alias2_name = argv[5];
  const char *temp = argv[6];
  const char *final = argv[7];
  const char *final2_path = argv[8];
  const char *final2_name = argv[9];
  const char *missing = argv[10];
  const char *exchange_left = argv[11];
  const char *exchange_right = argv[12];
  unlink(alias);
  unlink(alias2_path);
  unlink(temp);
  unlink(final);
  unlink(final2_path);
  if (link(source, alias) != 0) return 3;
  int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
  if (dirfd < 0) return 4;
  if (linkat(AT_FDCWD, source, dirfd, alias2_name, 0) != 0) return 5;
  int r = read_file(alias);
  if (r != 0) return r;
  r = read_file(alias2_path);
  if (r != 0) return r;
  int fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) return 6;
  if (write(fd, "renamed\n", 8) != 8) return 7;
  close(fd);
  if (rename(temp, final) != 0) return 8;
  fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) return 9;
  if (write(fd, "renamedat\n", 10) != 10) return 10;
  close(fd);
  if (renameat(AT_FDCWD, temp, dirfd, final2_name) != 0) return 12;
  if (renameat2(AT_FDCWD, exchange_left, AT_FDCWD, exchange_right,
                RENAME_EXCHANGE) != 0) return 15;
  close(dirfd);
  if (link(missing, "io-mon-failed-link-alias") == 0) return 13;
  if (rename(missing, "io-mon-failed-rename-final") == 0) return 14;
  return 0;
}
""")
    let source = work / "path-mutation-source.txt"
    let alias = work / "path-mutation-alias.txt"
    let alias2 = work / "path-mutation-linkat-alias.txt"
    let alias2Name = "path-mutation-linkat-alias.txt"
    let tempPath = work / "path-mutation.tmp"
    let finalPath = work / "path-mutation.final"
    let final2 = work / "path-mutation-renameat.final"
    let final2Name = "path-mutation-renameat.final"
    let missing = work / "path-mutation-missing.txt"
    let exchangeLeft = work / "path-mutation-exchange-left.txt"
    let exchangeRight = work / "path-mutation-exchange-right.txt"
    writeFile(source, "source identity marker\n")
    writeFile(exchangeLeft, "exchange left marker\n")
    writeFile(exchangeRight, "exchange right marker\n")
    let depfile = work / "path-mutation.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", mutator,
      source, alias, work, alias2, alias2Name, tempPath, finalPath, final2,
      final2Name, missing, exchangeLeft, exchangeRight], childEnv)
    checkpoint(cap.output)
    check cap.code == 0
    check readFile(exchangeLeft) == "exchange right marker\n"
    check readFile(exchangeRight) == "exchange left marker\n"

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasFileRead(dep, source)
    check hasFileRead(dep, alias)
    check hasFileRead(dep, alias2)
    check hasFileWrite(dep, alias)
    check hasFileWrite(dep, alias2)
    check hasFileWrite(dep, finalPath)
    check hasFileWrite(dep, final2)
    check hasFileWrite(dep, exchangeLeft)
    check hasFileWrite(dep, exchangeRight)
    check not dep.records.anyIt(it.kind == mrFileWrite and
      "io-mon-failed-link-alias" in it.path)
    check not dep.records.anyIt(it.kind == mrFileWrite and
      "io-mon-failed-rename-final" in it.path)

  test "out-of-tree Unix socket daemon downgrades completeness":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      discard run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let daemon = buildC(work, "daemon", """
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  unlink(argv[1]);
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", argv[1]);
  if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
  if (listen(srv, 1) != 0) return 3;
  puts("ready");
  fflush(stdout);
  int c = accept(srv, NULL, NULL);
  char cmd;
  read(c, &cmd, 1);
  int fd = open(argv[2], O_RDONLY);
  char buf[64];
  int ok = fd >= 0 && read(fd, buf, sizeof(buf)) > 0;
  if (fd >= 0) close(fd);
  char reply = ok ? 'Y' : 'N';
  write(c, &reply, 1);
  close(c);
  close(srv);
  return ok ? 0 : 4;
}
""")
    let client = buildC(work, "client", """
#include <sys/socket.h>
#include <sys/un.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", argv[1]);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
  char cmd = 'R';
  write(fd, &cmd, 1);
  char reply;
  int ok = read(fd, &reply, 1) == 1;
  close(fd);
  return ok ? 0 : 3;
}
""")
    let marker = work / "daemon-marker.txt"
    writeFile(marker, "daemon marker\n")
    let socketPath = work / "daemon.sock"

    let daemonProc = startProcess(daemon, args = @[socketPath, marker],
      options = {poStdErrToStdOut})
    try:
      var ready = false
      for _ in 0 ..< 100:
        if pathExists(socketPath):
          ready = true
          break
        sleep(20)
      checkpoint(if ready: "daemon ready" else: "daemon did not create socket")
      check ready

      var childEnv = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): childEnv[k] = v
      childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
      let depfile = work / "ipc.iomon"
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--", client, socketPath],
        childEnv)
      checkpoint(cap.output)
      check cap.code == 0
      check daemonProc.waitForExit() == 0
      let dep = readMonitorDepFile(depfile)
      check dep.completeness == mcIncomplete
      check dep.records.anyIt(it.kind == mrIpcConnect)
    finally:
      if daemonProc.running:
        daemonProc.terminate()
      daemonProc.close()

  test "raw libc syscall openat/read captures dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "raw_syscall_reader", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char buf[64];
  int fd = (int)syscall(SYS_openat, AT_FDCWD, argv[1], O_RDONLY, 0);
  if (fd < 0) return 2;
  long n = syscall(SYS_read, fd, buf, sizeof(buf));
  syscall(SYS_close, fd);
  return n > 0 ? 0 : 3;
}
""")
    let marker = work / "raw-marker.txt"
    writeFile(marker, "raw marker\n")
    let depfile = work / "raw-syscall.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRawDependency(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "libc raw syscall unsupported" in it.detail)

  test "raw libc syscall openat2/read captures dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "raw_syscall_openat2_reader", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
int main(int argc, char **argv) {
  char buf[64];
  struct open_how how = {
    .flags = O_RDONLY,
    .mode = 0,
    .resolve = 0,
  };
  int fd = (int)syscall(SYS_openat2, AT_FDCWD, argv[1], &how, sizeof(how));
  if (fd < 0) return 2;
  long n = syscall(SYS_read, fd, buf, sizeof(buf));
  syscall(SYS_close, fd);
  return n > 0 ? 0 : 3;
}
""")
    let marker = work / "raw-openat2-marker.txt"
    writeFile(marker, "raw openat2 marker\n")
    let depfile = work / "raw-openat2.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRawDependency(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "libc raw syscall unsupported" in it.detail)

  test "raw libc zero-copy syscalls capture source and destination evidence":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let mover = buildC(work, "raw_zero_copy_syscalls", """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_copy_file_range
#define SYS_copy_file_range 326
#endif
#ifndef SYS_splice
#define SYS_splice 275
#endif
static long xsplice(int in, int out) {
  int p[2];
  if (pipe(p) != 0) return -1;
  long n = syscall(SYS_splice, in, 0, p[1], 0, 4096, 0);
  if (n > 0) {
    long m = syscall(SYS_splice, p[0], 0, out, 0, (size_t)n, 0);
    if (m < 0) n = -1;
  }
  close(p[0]);
  close(p[1]);
  return n;
}
int main(int argc, char **argv) {
  if (argc != 4) return 2;
  int in = (int)syscall(SYS_openat, AT_FDCWD, argv[2], O_RDONLY, 0);
  if (in < 0) return 3;
  int out = (int)syscall(SYS_openat, AT_FDCWD, argv[3],
                         O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (out < 0) return 4;
  long n = -1;
  if (strcmp(argv[1], "sendfile") == 0) {
    n = syscall(SYS_sendfile, out, in, 0, 4096);
  } else if (strcmp(argv[1], "copy_file_range") == 0) {
    n = syscall(SYS_copy_file_range, in, 0, out, 0, 4096, 0);
  } else if (strcmp(argv[1], "splice") == 0) {
    n = xsplice(in, out);
  } else {
    return 5;
  }
  syscall(SYS_close, out);
  syscall(SYS_close, in);
  if (n < 0) {
    fprintf(stderr, "%s failed: %s\n", argv[1], strerror(errno));
    return 6;
  }
  return n > 0 ? 0 : 7;
}
""")
    let marker = work / "raw-zero-copy-marker.txt"
    writeFile(marker, "raw zero copy marker\n")

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    for mode in ["sendfile", "copy_file_range", "splice"]:
      let outPath = work / ("raw-zero-copy-" & mode & ".out")
      let depfile = work / ("raw-zero-copy-" & mode & ".iomon")
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--", mover,
        mode, marker, outPath], childEnv)
      checkpoint(mode & ": " & cap.output)
      check cap.code == 0

      let dep = readMonitorDepFile(depfile)
      check dep.completeness == mcComplete
      check hasFileRead(dep, marker)
      check hasFileWrite(dep, outPath)
      check not dep.records.anyIt(it.kind == mrEventLoss and
        "libc raw syscall unsupported" in it.detail)

  test "raw libc write family records file outputs; pipe and stdio writes are not loss":
    # `syscall(SYS_write|SYS_pwrite64|SYS_writev|SYS_pwritev, ...)` used to
    # fall through the classifier to `libc raw syscall unsupported nr=1`
    # (nr=18/20/296), which made the capture incomplete. An LD_PRELOADed
    # tracer that reports to its socket this way (agent-harbor's command-trace
    # shim, once per waitpid) therefore turned off caching for every action
    # run under it. Each call is now recorded as the libc `write` hook records
    # it: a file output when the descriptor names a file, nothing otherwise.
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let writer = buildC(work, "raw_write_family", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
static int open_out(const char *path) {
  return (int)syscall(SYS_openat, AT_FDCWD, path,
                      O_WRONLY | O_CREAT | O_TRUNC, 0666);
}
int main(int argc, char **argv) {
  if (argc != 5) return 2;
  static const char text[] = "raw write family\n";
  struct iovec iov[2] = {{(void *)text, 4}, {(void *)(text + 4), sizeof(text) - 5}};
  int w = open_out(argv[1]), pw = open_out(argv[2]);
  int wv = open_out(argv[3]), pwv = open_out(argv[4]);
  if (w < 0 || pw < 0 || wv < 0 || pwv < 0) return 3;
  if (syscall(SYS_write, w, text, sizeof(text) - 1) <= 0) return 4;
  if (syscall(SYS_pwrite64, pw, text, sizeof(text) - 1, 0) <= 0) return 5;
  if (syscall(SYS_writev, wv, iov, 2) <= 0) return 6;
  if (syscall(SYS_pwritev, pwv, iov, 2, 0, 0) <= 0) return 7;
  /* Not files: a pipe (what a tracer's socket looks like to the shim), and
   * stdout. Neither may be a loss or a file output. */
  int p[2];
  if (pipe(p) != 0) return 8;
  if (syscall(SYS_write, p[1], text, sizeof(text) - 1) <= 0) return 9;
  if (syscall(SYS_write, 1, text, sizeof(text) - 1) <= 0) return 10;
  /* A failed write changed nothing and is not a loss either. */
  if (syscall(SYS_write, -1, text, 1) != -1) return 11;
  close(p[0]); close(p[1]);
  syscall(SYS_close, w); syscall(SYS_close, pw);
  syscall(SYS_close, wv); syscall(SYS_close, pwv);
  return 0;
}
""")
    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    var outs: seq[string]
    for mode in ["write", "pwrite64", "writev", "pwritev"]:
      outs.add work / ("raw-write-family-" & mode & ".out")
    let depfile = work / "raw-write-family.iomon"
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", writer] &
      outs, childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    for it in dep.records:
      if it.kind == mrEventLoss: checkpoint("event-loss: " & it.detail)
    check dep.completeness == mcComplete
    for path in outs:
      check readFile(path) == "raw write family\n"
      check hasFileWrite(dep, path)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "raw syscall unsupported" in it.detail)
    check not dep.records.anyIt(it.kind == mrFileWrite and it.path.len == 0)

  test "inline assembly syscall openat/read captures dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reader = buildC(work, "inline_syscall_reader", """
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
static long raw6(long nr, long a0, long a1, long a2,
                 long a3, long a4, long a5) {
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  register long r9 __asm__("r9") = a5;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "0"(nr), "D"(a0), "S"(a1), "d"(a2),
                     "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
}
int main(int argc, char **argv) {
  char buf[64];
  int fd = (int)raw6(SYS_openat, AT_FDCWD, (long)argv[1], O_RDONLY, 0, 0, 0);
  if (fd < 0) return 2;
  long n = raw6(SYS_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
  raw6(SYS_close, fd, 0, 0, 0, 0, 0);
  return n > 0 ? 0 : 3;
}
""")
    let marker = work / "inline-raw-marker.txt"
    writeFile(marker, "inline raw marker\n")
    let depfile = work / "inline-raw-syscall.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRawDependency(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "inline raw syscall unsupported" in it.detail)

  test "startup shared library inline syscall openat/read captures dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    discard buildSharedC(work, "rawdso", """
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
static long raw6(long nr, long a0, long a1, long a2,
                 long a3, long a4, long a5) {
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  register long r9 __asm__("r9") = a5;
  long ret;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "0"(nr), "D"(a0), "S"(a1), "d"(a2),
                     "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  return ret;
}
int dso_read_marker(const char *path) {
  char buf[64];
  int fd = (int)raw6(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
  if (fd < 0) return 2;
  long n = raw6(SYS_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
  raw6(SYS_close, fd, 0, 0, 0, 0, 0);
  return n > 0 ? 0 : 3;
}
""")
    let reader = buildC(work, "inline_dso_reader", """
extern int dso_read_marker(const char *path);
int main(int argc, char **argv) {
  return dso_read_marker(argv[1]);
}
""", @["-L" & work, "-lrawdso", "-Wl,-rpath," & work])
    let marker = work / "inline-dso-marker.txt"
    writeFile(marker, "inline dso marker\n")
    let depfile = work / "inline-dso-syscall.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reader, marker],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    # The raw read `main` makes through the library, after the shim has
    # patched it, is captured.
    check hasRawDependency(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "inline raw syscall unsupported" in it.detail)
    # The library was initialised before the shim (every DT_NEEDED object
    # is), so its sites were live, untrapped, while its initializers ran. But
    # its only initializers are the toolchain's (`_init`, `frame_dummy`), so
    # none of them reached a site: the capture is complete
    # (docs/contributors/architecture.md, Linux, "Library initializers").
    let losses = dep.records.filterIt(it.kind == mrEventLoss)
    for loss in losses: checkpoint("loss: " & loss.detail)
    check losses.len == 0
    check dep.completeness == mcComplete

  test "late dlopen and base dlmopen capture plugin libc reads; new namespace fails closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let plugin = buildSharedC(work, "late", """
#include <stdio.h>
int late_read_marker(const char *path) {
  char buf[64];
  FILE *f = fopen(path, "rb");
  if (!f) return 2;
  size_t n = fread(buf, 1, sizeof(buf), f);
  fclose(f);
  return n > 0 ? 0 : 3;
}
""")
    let loader = buildC(work, "late_dlopen_reader", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <string.h>
typedef int (*late_read_marker_fn)(const char *);
int main(int argc, char **argv) {
  void *h = NULL;
  if (argc != 4) return 9;
  if (strcmp(argv[1], "dlopen") == 0) {
    h = dlopen(argv[2], RTLD_NOW);
  } else if (strcmp(argv[1], "dlmopen-base") == 0) {
    h = dlmopen(LM_ID_BASE, argv[2], RTLD_NOW);
  } else if (strcmp(argv[1], "dlmopen-newlm") == 0) {
    h = dlmopen(LM_ID_NEWLM, argv[2], RTLD_NOW);
  } else {
    return 8;
  }
  if (!h) {
    fprintf(stderr, "load: %s\n", dlerror());
    return 2;
  }
  late_read_marker_fn f = (late_read_marker_fn)dlsym(h, "late_read_marker");
  if (!f) {
    fprintf(stderr, "dlsym: %s\n", dlerror());
    return 3;
  }
  return f(argv[3]);
}
""", @["-ldl"])
    let marker = work / "late-load-marker.txt"
    writeFile(marker, "late load marker\n")

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    for mode in ["dlopen", "dlmopen-base"]:
      let depfile = work / ("late-load-" & mode & ".iomon")
      let cap = run(snoopBin, @["run", "--depfile", depfile, "--", loader,
        mode, plugin, marker], childEnv)
      checkpoint(mode & ": " & cap.output)
      check cap.code == 0

      let dep = readMonitorDepFile(depfile)
      check dep.completeness == mcComplete
      check hasRawDependency(dep, marker)
      check not dep.records.anyIt(it.kind == mrEventLoss and
        "linux dlmopen non-base namespace unmonitored" in it.detail)
      check not dep.records.anyIt(it.kind == mrEventLoss and
        "late inline raw-syscall scanner unavailable" in it.detail)

    let newlmDepfile = work / "late-load-dlmopen-newlm.iomon"
    let newlm = run(snoopBin, @["run", "--depfile", newlmDepfile, "--",
      loader, "dlmopen-newlm", plugin, marker], childEnv)
    checkpoint("dlmopen-newlm: " & newlm.output)
    check newlm.code == 0

    let newlmDep = readMonitorDepFile(newlmDepfile)
    check newlmDep.completeness == mcIncomplete
    check newlmDep.records.anyIt(it.kind == mrEventLoss and
      "linux dlmopen non-base namespace unmonitored" in it.detail)

  test "anonymous executable mmap mprotect inline syscall captures dependency":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let jitReader = buildC(work, "jit_mprotect_reader", """
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int (*jit_read_marker_fn)(const char *);

int main(int argc, char **argv) {
  unsigned char code[] = {
    0x53, 0x41, 0x54, 0x48, 0x83, 0xec, 0x40,
    0x48, 0x89, 0xfe,
    0xb8, 0x01, 0x01, 0x00, 0x00,
    0xbf, 0x9c, 0xff, 0xff, 0xff,
    0x31, 0xd2,
    0x45, 0x31, 0xd2,
    0x0f, 0x05,
    0x48, 0x85, 0xc0,
    0x78, 0x29,
    0x89, 0xc3,
    0x31, 0xc0,
    0x89, 0xdf,
    0x48, 0x89, 0xe6,
    0xba, 0x40, 0x00, 0x00, 0x00,
    0x0f, 0x05,
    0x49, 0x89, 0xc4,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0x89, 0xdf,
    0x0f, 0x05,
    0x49, 0x83, 0xfc, 0x00,
    0x7f, 0x0e,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0xeb, 0x09,
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xeb, 0x02,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x40,
    0x41, 0x5c,
    0x5b,
    0xc3
  };
  void *mem = mmap(0, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 4;
  memcpy(mem, code, sizeof(code));
  if (mprotect(mem, 4096, PROT_READ | PROT_EXEC) != 0) return 5;
  return ((jit_read_marker_fn)mem)(argv[1]);
}
""")
    let marker = work / "jit-mprotect-marker.txt"
    writeFile(marker, "jit mprotect marker\n")
    let depfile = work / "jit-mprotect-syscall.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", jitReader,
      marker], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRawDependency(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "inline raw syscall unsupported" in it.detail)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "mprotect-anonymous-exec" in it.detail)

  test "anonymous writable executable mmap fails closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let rwxMapper = buildC(work, "rwx_mmap_probe", """
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
  void *mem = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 4;
  ((char *)mem)[0] = (char)0xc3;
  return 0;
}
""")
    let depfile = work / "rwx-mmap.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", rwxMapper],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      "anonymous executable mmap is writable" in it.detail)

  test "anonymous munmap removes stale ownership before address reuse":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let reuseProbe = buildC(work, "jit_munmap_reuse_reader", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef int (*jit_read_marker_fn)(const char *);

int main(int argc, char **argv) {
  unsigned char code[] = {
    0x53, 0x41, 0x54, 0x48, 0x83, 0xec, 0x40,
    0x48, 0x89, 0xfe,
    0xb8, 0x01, 0x01, 0x00, 0x00,
    0xbf, 0x9c, 0xff, 0xff, 0xff,
    0x31, 0xd2,
    0x45, 0x31, 0xd2,
    0x0f, 0x05,
    0x48, 0x85, 0xc0,
    0x78, 0x29,
    0x89, 0xc3,
    0x31, 0xc0,
    0x89, 0xdf,
    0x48, 0x89, 0xe6,
    0xba, 0x40, 0x00, 0x00, 0x00,
    0x0f, 0x05,
    0x49, 0x89, 0xc4,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0x89, 0xdf,
    0x0f, 0x05,
    0x49, 0x83, 0xfc, 0x00,
    0x7f, 0x0e,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0xeb, 0x09,
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xeb, 0x02,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x40,
    0x41, 0x5c,
    0x5b,
    0xc3
  };
  void *owned = mmap(0, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (owned == MAP_FAILED) return 4;
  if (munmap(owned, 4096) != 0) return 5;
  void *reused = (void *)syscall(SYS_mmap, owned, 4096,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                                 -1, 0);
  if (reused == MAP_FAILED || reused != owned) return 6;
  memcpy(reused, code, sizeof(code));
  if (mprotect(reused, 4096, PROT_READ | PROT_EXEC) != 0) return 7;
  return ((jit_read_marker_fn)reused)(argv[1]);
}
""")
    let marker = work / "jit-munmap-reuse-marker.txt"
    writeFile(marker, "jit munmap reuse marker\n")
    let depfile = work / "jit-munmap-reuse.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", reuseProbe,
      marker], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcIncomplete
    check not hasRawDependency(dep, marker)
    check dep.records.anyIt(it.kind == mrEventLoss and
      "mprotect-anonymous-untracked" in it.detail)

  test "mixed tracked untracked anonymous mprotect fails closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let mixedProbe = buildC(work, "jit_mprotect_mixed_reader", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef int (*jit_read_marker_fn)(const char *);

int main(int argc, char **argv) {
  unsigned char code[] = {
    0x53, 0x41, 0x54, 0x48, 0x83, 0xec, 0x40,
    0x48, 0x89, 0xfe,
    0xb8, 0x01, 0x01, 0x00, 0x00,
    0xbf, 0x9c, 0xff, 0xff, 0xff,
    0x31, 0xd2,
    0x45, 0x31, 0xd2,
    0x0f, 0x05,
    0x48, 0x85, 0xc0,
    0x78, 0x29,
    0x89, 0xc3,
    0x31, 0xc0,
    0x89, 0xdf,
    0x48, 0x89, 0xe6,
    0xba, 0x40, 0x00, 0x00, 0x00,
    0x0f, 0x05,
    0x49, 0x89, 0xc4,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0x89, 0xdf,
    0x0f, 0x05,
    0x49, 0x83, 0xfc, 0x00,
    0x7f, 0x0e,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0xeb, 0x09,
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xeb, 0x02,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x40,
    0x41, 0x5c,
    0x5b,
    0xc3
  };
  void *reserved = (void *)syscall(SYS_mmap, 0, 8192, PROT_NONE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (reserved == MAP_FAILED) return 4;
  void *owned = mmap(reserved, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  if (owned == MAP_FAILED || owned != reserved) return 5;
  memcpy(owned, code, sizeof(code));
  if (mprotect(reserved, 8192, PROT_READ | PROT_EXEC) != 0) return 6;
  return ((jit_read_marker_fn)owned)(argv[1]);
}
""")
    let marker = work / "jit-mprotect-mixed-marker.txt"
    writeFile(marker, "jit mixed mprotect marker\n")
    let depfile = work / "jit-mprotect-mixed.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", mixedProbe,
      marker], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      "mprotect-anonymous-untracked" in it.detail)

  test "anonymous mremap preserves ownership before executable scan":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let remapProbe = buildC(work, "jit_mremap_reader", """
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int (*jit_read_marker_fn)(const char *);

int main(int argc, char **argv) {
  unsigned char code[] = {
    0x53, 0x41, 0x54, 0x48, 0x83, 0xec, 0x40,
    0x48, 0x89, 0xfe,
    0xb8, 0x01, 0x01, 0x00, 0x00,
    0xbf, 0x9c, 0xff, 0xff, 0xff,
    0x31, 0xd2,
    0x45, 0x31, 0xd2,
    0x0f, 0x05,
    0x48, 0x85, 0xc0,
    0x78, 0x29,
    0x89, 0xc3,
    0x31, 0xc0,
    0x89, 0xdf,
    0x48, 0x89, 0xe6,
    0xba, 0x40, 0x00, 0x00, 0x00,
    0x0f, 0x05,
    0x49, 0x89, 0xc4,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0x89, 0xdf,
    0x0f, 0x05,
    0x49, 0x83, 0xfc, 0x00,
    0x7f, 0x0e,
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0xeb, 0x09,
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xeb, 0x02,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x40,
    0x41, 0x5c,
    0x5b,
    0xc3
  };
  void *mem = mmap(0, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 4;
  memcpy(mem, code, sizeof(code));
  void *target = mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (target == MAP_FAILED) return 5;
  if (munmap(target, 4096) != 0) return 6;
  void *moved = mremap(mem, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, target);
  if (moved == MAP_FAILED || moved != target) return 7;
  if (mprotect(moved, 4096, PROT_READ | PROT_EXEC) != 0) return 8;
  return ((jit_read_marker_fn)moved)(argv[1]);
}
""")
    let marker = work / "jit-mremap-marker.txt"
    writeFile(marker, "jit mremap marker\n")
    let depfile = work / "jit-mremap.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", remapProbe,
      marker], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRawDependency(dep, marker)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "mremap-anonymous" in it.detail)
    check not dep.records.anyIt(it.kind == mrEventLoss and
      "mprotect-anonymous-untracked" in it.detail)

  test "partial overlap anonymous mremap fails closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let partialRemapProbe = buildC(work, "jit_mremap_partial_probe", """
#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
  void *mem = mmap(0, 8192, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return 4;
  if (munmap(mem, 4096) != 0) return 5;
  void *untracked = (void *)syscall(SYS_mmap, mem, 4096,
                                    PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                                    -1, 0);
  if (untracked == MAP_FAILED || untracked != mem) return 6;
  void *target = mmap(0, 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (target == MAP_FAILED) return 7;
  if (munmap(target, 8192) != 0) return 8;
  void *moved = mremap(mem, 8192, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, target);
  if (moved == MAP_FAILED || moved != target) return 9;
  return 0;
}
""")
    let depfile = work / "jit-mremap-partial.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--",
      partialRemapProbe], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      "mremap-anonymous" in it.detail)

  test "raw libc statx/access/readlink probes capture path dependencies":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "raw_syscall_probe", """
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_statx
#define SYS_statx 332
#endif
int main(int argc, char **argv) {
  char linkbuf[256];
  struct statx stx;
  long a = syscall(SYS_access, argv[1], R_OK);
  long s = syscall(SYS_statx, AT_FDCWD, argv[1], AT_STATX_SYNC_AS_STAT,
                   STATX_BASIC_STATS, &stx);
  long l = syscall(SYS_readlink, argv[2], linkbuf, sizeof(linkbuf));
  if (a != 0 || l <= 0) return 2;
  if (s != 0 && errno != ENOSYS) return 3;
  return 0;
}
""")
    let marker = work / "raw-probe-marker.txt"
    let linkPath = work / "raw-probe-link.txt"
    writeFile(marker, "raw probe marker\n")
    createSymlink(marker, linkPath)
    let depfile = work / "raw-probe.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe,
      marker, linkPath], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasPathProbe(dep, marker)
    check hasPathProbe(dep, linkPath)

  test "Linux non-file determinism hooks record observed inputs and entropy":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "linux_non_file_determinism", """
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

int main(void) {
  const char *v = getenv("IO_MON_ROUND4_ENV_MARKER");
  struct utsname uts;
  struct timespec ts;
  struct timeval tv;
  time_t now;
  unsigned char rnd[8];
  long pagesize = sysconf(_SC_PAGESIZE);
  if (v == NULL || strcmp(v, "present") != 0) return 2;
  if (uname(&uts) != 0) return 3;
  if (pagesize <= 0) return 4;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 5;
  if (gettimeofday(&tv, NULL) != 0) return 6;
  if (time(&now) == (time_t)-1) return 7;
  if (getrandom(rnd, sizeof(rnd), 0) != (ssize_t)sizeof(rnd)) {
    fprintf(stderr, "getrandom failed: %s\n", strerror(errno));
    return 8;
  }
  /* Every byte is valid entropy, including 255. Consume it without making
   * successful execution depend on its value. */
  printf("entropy-byte=%u\n", (unsigned int)rnd[0]);
  return 0;
}
""")
    let depfile = work / "non-file-determinism.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    childEnv["IO_MON_ROUND4_ENV_MARKER"] = "present"
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check hasRecord(dep, mrEnvRead, "IO_MON_ROUND4_ENV_MARKER")
    check hasRecord(dep, mrSysctlRead, "uname")
    check dep.records.anyIt(it.kind == mrSysctlRead and
      it.path.startsWith("sysconf:"))
    check dep.records.anyIt(it.kind == mrTimeRead and
      it.path.startsWith("clock_gettime:"))
    check hasRecord(dep, mrTimeRead, "gettimeofday")
    check hasRecord(dep, mrTimeRead, "time")
    check hasRecord(dep, mrNonDeterministic, "getrandom")

  test "the glibc BSD entropy set is recorded, not just getrandom":
    # CROSS-PLATFORM ENTROPY PARITY (io_mon/types.nim, record 16). The macOS
    # shim has always recorded getentropy / arc4random / arc4random_buf /
    # arc4random_uniform; the Linux shim recorded ONLY getrandom, so the very
    # same program was entropy-flagged on macOS and completely invisible here.
    #
    # These do NOT collapse into the getrandom hook, by two different routes
    # (glibc 2.42): getentropy issues getrandom(2) itself as an inline syscall
    # instruction in its own body, never touching the public getrandom symbol;
    # arc4random* call the LOCAL, non-exported __getrandom_nocancel, and only
    # when re-seeding. Measured against the pre-change shim, this exact probe
    # produced ZERO mrNonDeterministic records — every check below failed —
    # even though getentropy demonstrably made a getrandom(2) syscall. Each
    # source is asserted separately so a hook that is dropped for one API
    # cannot hide behind the other three.
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "linux_bsd_entropy_set", """
#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/random.h>

int main(void) {
  unsigned char seed[16];
  unsigned char buf[16];
  unsigned int draw;
  unsigned int bounded;
  if (getentropy(seed, sizeof(seed)) != 0) return 2;
  draw = arc4random();
  arc4random_buf(buf, sizeof(buf));
  bounded = arc4random_uniform(1000u);
  if (bounded >= 1000u) return 3;
  /* Consume every result so nothing is optimised away. */
  return (seed[0] == 1 && buf[0] == 2 && draw == 3u) ? 4 : 0;
}
""")
    let depfile = work / "bsd-entropy-set.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    # Forwarding must stay genuine: the probe returns non-zero if any hooked
    # entry point handed it an out-of-contract value.
    check dep.completeness == mcComplete
    check hasRecord(dep, mrNonDeterministic, "getentropy")
    check hasRecord(dep, mrNonDeterministic, "arc4random")
    check hasRecord(dep, mrNonDeterministic, "arc4random_buf")
    check hasRecord(dep, mrNonDeterministic, "arc4random_uniform")
    # Exactly the four the probe drew from — no source is invented, and the
    # `allIt` below cannot pass vacuously on an empty record set.
    let entropy = dep.records.filterIt(it.kind == mrNonDeterministic)
    check entropy.len == 4
    check entropy.allIt(it.detail.startsWith(NonDeterministicEntropyDetail))

  test "repeated entropy draws collapse to one record per source":
    # DEDUP PARITY. macOS routes entropy through recordObservedOnce (per process
    # per source); Linux built the record by hand and called emitRecord — the
    # only non-file recorder on that shim that skipped its own dedup helper.
    # Identical records from one thread already collapse in the fragment merge,
    # so the divergence only becomes visible across THREADS: measured against
    # the pre-change shim, these 8 threads x 8 draws produced EIGHT getrandom
    # records (one per tid) instead of one. A build's worker pool multiplied one
    # fact by its thread count.
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "linux_entropy_dedup", """
#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <sys/random.h>

static void *worker(void *arg) {
  unsigned char buf[8];
  int i;
  (void)arg;
  for (i = 0; i < 8; i++) {
    if (getrandom(buf, sizeof(buf), 0) != (ssize_t)sizeof(buf)) abort();
    arc4random_buf(buf, sizeof(buf));
  }
  return NULL;
}

int main(void) {
  pthread_t threads[8];
  int i;
  for (i = 0; i < 8; i++)
    if (pthread_create(&threads[i], NULL, worker, NULL) != 0) return 2;
  for (i = 0; i < 8; i++) pthread_join(threads[i], NULL);
  return 0;
}
""", @["-pthread"])
    let depfile = work / "entropy-dedup.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    # 128 draws across 8 threads, 2 sources: exactly 2 records.
    check dep.records.countIt(it.kind == mrNonDeterministic and
      it.path == "getrandom") == 1
    check dep.records.countIt(it.kind == mrNonDeterministic and
      it.path == "arc4random_buf") == 1
    check dep.records.countIt(it.kind == mrNonDeterministic) == 2
    # DETAIL PARITY, asserted where a `getrandom` record exists either way: this
    # shim used to write "linux non-deterministic source" while macOS wrote
    # NonDeterministicEntropyDetail for the same observation, so a consumer
    # matching on the detail string behaved differently per platform.
    check dep.records.filterIt(it.kind == mrNonDeterministic and
      it.path == "getrandom").allIt(
        it.detail.startsWith(NonDeterministicEntropyDetail))

  test "direct linux vDSO dlsym calls record determinism evidence or fail closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "linux_direct_vdso_dlsym", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef int (*vdso_clock_gettime_fn)(clockid_t, struct timespec *);
typedef int (*vdso_gettimeofday_fn)(struct timeval *, struct timezone *);
typedef time_t (*vdso_time_fn)(time_t *);
typedef int (*vdso_clock_getres_fn)(clockid_t, struct timespec *);
typedef int (*vdso_getcpu_fn)(unsigned *, unsigned *, void *);
typedef ssize_t (*vdso_getrandom_fn)(void *, size_t, unsigned int, void *, size_t);

static int note(const char *name) {
  printf("called %s\n", name);
  return 1;
}

int main(void) {
  void *h = dlopen("linux-vdso.so.1", RTLD_LAZY | RTLD_LOCAL);
  if (h == NULL) {
    fprintf(stderr, "dlopen linux-vdso.so.1 failed: %s\n", dlerror());
    return 2;
  }
  int called = 0;
  void *sym;
  struct timespec ts;
  struct timeval tv;
  time_t now = 0;

  sym = dlsym(h, "__vdso_clock_gettime");
  if (sym != NULL) {
    if (((vdso_clock_gettime_fn)sym)(CLOCK_REALTIME, &ts) != 0) return 3;
    called += note("__vdso_clock_gettime");
  }

  sym = dlsym(h, "__vdso_gettimeofday");
  if (sym != NULL) {
    if (((vdso_gettimeofday_fn)sym)(&tv, NULL) != 0) return 4;
    called += note("__vdso_gettimeofday");
  }

  sym = dlsym(h, "__vdso_time");
  if (sym != NULL) {
    if (((vdso_time_fn)sym)(&now) == (time_t)-1) return 5;
    called += note("__vdso_time");
  }

  sym = dlsym(h, "__vdso_clock_getres");
  if (sym != NULL) {
    if (((vdso_clock_getres_fn)sym)(CLOCK_REALTIME, &ts) != 0) return 6;
    called += note("__vdso_clock_getres");
  }

  sym = dlsym(h, "__vdso_getcpu");
  if (sym != NULL) {
    unsigned cpu = 0, node = 0;
    if (((vdso_getcpu_fn)sym)(&cpu, &node, NULL) != 0) return 7;
    called += note("__vdso_getcpu");
  }

  sym = dlsym(h, "__vdso_getrandom");
  if (sym != NULL) {
    unsigned char rnd[8];
    ssize_t n = ((vdso_getrandom_fn)sym)(rnd, sizeof(rnd), 0, NULL, 0);
    if (n < 0) {
      fprintf(stderr, "__vdso_getrandom failed: %s\n", strerror(errno));
      return 8;
    }
    called += note("__vdso_getrandom");
  }

  dlclose(h);
  return called > 0 ? 0 : 9;
}
""", @["-ldl"])
    let depfile = work / "direct-vdso-dlsym.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    let eventLoss = dep.records.anyIt(it.kind == mrEventLoss and
      "linux vdso" in it.detail)
    if dep.completeness == mcIncomplete:
      check eventLoss
    else:
      check dep.completeness == mcComplete
      if "called __vdso_clock_gettime" in cap.output:
        check dep.records.anyIt(it.kind == mrTimeRead and
          it.path.startsWith("clock_gettime:"))
      if "called __vdso_gettimeofday" in cap.output:
        check hasRecord(dep, mrTimeRead, "gettimeofday")
      if "called __vdso_time" in cap.output:
        check hasRecord(dep, mrTimeRead, "time")
      if "called __vdso_clock_getres" in cap.output:
        check dep.records.anyIt(it.kind == mrTimeRead and
          it.path.startsWith("clock_getres:"))
      if "called __vdso_getcpu" in cap.output:
        check hasRecord(dep, mrSysctlRead, "getcpu")
      if "called __vdso_getrandom" in cap.output:
        check hasRecord(dep, mrNonDeterministic, "getrandom")

  test "unsupported raw libc syscall still fails closed":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    # sched_yield, not getpid: getpid is now classified (a pure query of the
    # caller's own pid). The point is a syscall the classifier has no entry
    # for, which must still fail closed.
    let probe = buildC(work, "raw_unknown_syscall", """
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
  return syscall(SYS_sched_yield) == 0 ? 0 : 2;
}
""")
    let depfile = work / "raw-unknown.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      "libc raw syscall unsupported" in it.detail)

  test "raw libc SYS_gettid is treated as supported (no event-loss)":
    # Regression pin: meson's Python runtime calls
    # `syscall(SYS_gettid)` (nr=186) per-thread; before this fix the shim's
    # classifier fell through to `unsupported nr=186` event-loss, tripping
    # mesonbin-setup with 2× event-loss per meson invocation. SYS_gettid
    # returns the calling thread's tid with no I/O side effects — classify
    # it as supported and record nothing.
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "raw_gettid", """
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_gettid
#define SYS_gettid 186
#endif
int main(void) {
  long tid = syscall(SYS_gettid);
  return tid > 0 ? 0 : 2;
}
""")
    let depfile = work / "raw-gettid.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check not dep.records.anyIt(it.kind == mrEventLoss and
      ("unsupported nr=186" in it.detail or
       "libc raw syscall unsupported" in it.detail))

  test "raw libc SYS_getrandom is observed, not lost":
    # Nim's `std/sysrand` reaches getrandom(2) as `syscall(SYS_getrandom, …)`
    # rather than through the libc symbol, so EVERY Nim binary that touches
    # `std/tempfiles` produced `libc raw syscall unsupported nr=318`. The
    # consumer classifies an unrecognised loss detail as Level 2 (unknown
    # scope), which sets `disableCacheHits` and skips the action-cache
    # publish — so reprobuild's own monitored `nim c` helper edges (interface
    # extraction, provider compile) could never hold a cache entry.
    #
    # This is a CLASSIFICATION gap, not a monitoring gap: the same call is
    # already observed as `mrNonDeterministic` on both other entry points
    # (`repro_hook_getrandom` for the libc symbol, `repro_vdso_getrandom` for
    # the vDSO). The record is deliberately not a completeness downgrade —
    # io-mon SAW the entropy read, so nothing is missing.
    #
    # Both assertions carry weight and fail together under the mutation that
    # removes the classifier arm: the loss reappears (assertion 1, and with
    # it mcComplete) and the observation disappears (assertion 2).
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    # Deliberately the RAW form. Calling `getrandom()` (the libc symbol)
    # would exercise the already-hooked path and pass with or without the
    # classifier arm — the test would be green both ways.
    let probe = buildC(work, "raw_getrandom", """
#include <sys/syscall.h>
#include <unistd.h>
#include <stdint.h>
#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif
int main(void) {
  unsigned char buf[16];
  long n = syscall(SYS_getrandom, buf, sizeof(buf), 0);
  return n == (long)sizeof(buf) ? 0 : 2;
}
""")
    let depfile = work / "raw-getrandom.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    # 1. No loss, so the edge stays publishable.
    check not dep.records.anyIt(it.kind == mrEventLoss and
      ("unsupported nr=318" in it.detail or
       "libc raw syscall unsupported" in it.detail))
    check dep.completeness == mcComplete
    # 2. The entropy read is still REPORTED — "supported" must not mean
    #    "invisible". This is the assertion that separates the fix from
    #    silently swallowing the syscall.
    check dep.records.anyIt(it.kind == mrNonDeterministic and
      it.path == "getrandom")

  test "raw libc SYS_futex is treated as supported (no event-loss)":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "raw_futex", """
#define _GNU_SOURCE
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_futex
#define SYS_futex 202
#endif
int main(void) {
  int word = 0;
  long woken = syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
  return woken >= 0 ? 0 : 2;
}
""")
    let depfile = work / "raw-futex.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check not dep.records.anyIt(it.kind == mrEventLoss and
      ("unsupported nr=202" in it.detail or
       "libc raw syscall unsupported" in it.detail))

  test "raw libc Landlock sandbox syscalls are supported (no event-loss)":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let probe = buildC(work, "raw_landlock", """
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
int main(void) {
  (void)syscall(SYS_landlock_create_ruleset, 0, 0, 1);
  (void)syscall(SYS_landlock_add_rule, -1, 0, 0, 0);
  (void)syscall(SYS_landlock_restrict_self, -1, 0);
  return 0;
}
""")
    let depfile = work / "raw-landlock.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe],
      childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check not dep.records.anyIt(it.kind == mrEventLoss and
      ("unsupported nr=444" in it.detail or
       "unsupported nr=445" in it.detail or
       "unsupported nr=446" in it.detail or
       "libc raw syscall unsupported" in it.detail))

  # io_uring (architecture.md, "io_uring rings are refused, or a loss"). One probe, every case on both routes the shim intercepts: a
  # libc syscall(2), and (x86-64) an inline `syscall` at a patched site, the
  # route liburing's own calls take (`t-` modes).
  const ioUringProbeSource = """
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
/* The patched site: every raw call of the `t-` modes goes through it. */
long raw6(long, long, long, long, long, long, long);
__asm__(".text\n.globl raw6\n.type raw6,@function\nraw6:\n"
        " movq %rdi,%rax\n movq %rsi,%rdi\n movq %rdx,%rsi\n movq %rcx,%rdx\n"
        " movq %r8,%r10\n movq %r9,%r8\n movq 8(%rsp),%r9\n syscall\n ret\n"
        ".size raw6,.-raw6\n");
#endif

static int raw_route;
static long call(long nr, long a, long b, long c, long d, long e, long f) {
#if defined(__x86_64__)
  if (raw_route) return raw6(nr, a, b, c, d, e, f);
#endif
  long r = syscall(nr, a, b, c, d, e, f);
  return r < 0 ? -errno : r;
}
/* A ring is mapped through libc's mmap (the shim's mmap hook), or on the
 * `t-` route at the patched site. */
static void *map(int fd, size_t len, long off) {
#if defined(__x86_64__)
  if (raw_route) {
    long r = raw6(SYS_mmap, 0, (long)len, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_POPULATE, fd, off);
    return r < 0 && r > -4096 ? NULL : (void *)r;
  }
#endif
  void *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                 fd, off);
  return m == MAP_FAILED ? NULL : m;
}

struct ring {
  int fd;
  struct io_uring_params p;
  unsigned *tail, *array, mask, queued;
  unsigned *cq_head, *cq_tail, cq_mask;
  struct io_uring_sqe *sqes;
  struct io_uring_cqe *cqes;
};
static int ring_map(struct ring *r) {
  char *sq = map(r->fd, r->p.sq_off.array + r->p.sq_entries * sizeof(unsigned),
                 IORING_OFF_SQ_RING);
  char *cq = map(r->fd, r->p.cq_off.cqes +
                            r->p.cq_entries * sizeof(struct io_uring_cqe),
                 IORING_OFF_CQ_RING);
  r->sqes = map(r->fd, r->p.sq_entries * sizeof(struct io_uring_sqe),
                IORING_OFF_SQES);
  if (!sq || !cq || !r->sqes) return -1;
  r->tail = (unsigned *)(sq + r->p.sq_off.tail);
  r->array = (unsigned *)(sq + r->p.sq_off.array);
  r->mask = *(unsigned *)(sq + r->p.sq_off.ring_mask);
  r->cq_head = (unsigned *)(cq + r->p.cq_off.head);
  r->cq_tail = (unsigned *)(cq + r->p.cq_off.tail);
  r->cq_mask = *(unsigned *)(cq + r->p.cq_off.ring_mask);
  r->cqes = (struct io_uring_cqe *)(cq + r->p.cq_off.cqes);
  return 0;
}
static long ring_setup_n(struct ring *r, unsigned entries, unsigned flags) {
  memset(r, 0, sizeof *r);
  r->p.flags = flags;
  /* A kernel submission thread stays awake for a minute: it takes an entry
   * with no call at all. */
  if (flags & IORING_SETUP_SQPOLL) r->p.sq_thread_idle = 60000;
  long fd = call(SYS_io_uring_setup, entries, (long)&r->p, 0, 0, 0, 0);
  if (fd < 0) return fd;
  r->fd = (int)fd;
  return ring_map(r) == 0 ? 0 : -EFAULT;
}
static long ring_setup(struct ring *r, unsigned flags) {
  return ring_setup_n(r, 8, flags);
}
/* A ring in memory the program provides (IORING_SETUP_NO_MMAP, Linux 6.5):
 * no mapping of its descriptor at all. -ENOSYS where the headers lack it. */
static long ring_setup_nommap(struct ring *r) {
#ifdef IORING_SETUP_NO_MMAP
  memset(r, 0, sizeof *r);
  char *rings = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
  char *entries = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
  if (rings == MAP_FAILED || entries == MAP_FAILED) return -ENOMEM;
  r->p.flags = IORING_SETUP_NO_MMAP;
  r->p.cq_off.user_addr = (unsigned long)rings;
  r->p.sq_off.user_addr = (unsigned long)entries;
  long fd = call(SYS_io_uring_setup, 8, (long)&r->p, 0, 0, 0, 0);
  if (fd < 0) return fd;
  r->fd = (int)fd;
  r->tail = (unsigned *)(rings + r->p.sq_off.tail);
  r->array = (unsigned *)(rings + r->p.sq_off.array);
  r->mask = *(unsigned *)(rings + r->p.sq_off.ring_mask);
  r->cq_head = (unsigned *)(rings + r->p.cq_off.head);
  r->cq_tail = (unsigned *)(rings + r->p.cq_off.tail);
  r->cq_mask = *(unsigned *)(rings + r->p.cq_off.ring_mask);
  r->cqes = (struct io_uring_cqe *)(rings + r->p.cq_off.cqes);
  r->sqes = (struct io_uring_sqe *)entries;
  return 0;
#else
  (void)r;
  return -ENOSYS;
#endif
}
static struct io_uring_sqe *sqe(struct ring *r, int op, int fd) {
  unsigned t = *r->tail + r->queued;
  struct io_uring_sqe *s = &r->sqes[t & r->mask];
  memset(s, 0, sizeof *s);
  s->opcode = (unsigned char)op;
  s->fd = fd;
  r->array[t & r->mask] = t & r->mask;
  r->queued++;
  return s;
}
static long submit(struct ring *r) {
  unsigned n = r->queued;
  __atomic_store_n(r->tail, *r->tail + n, __ATOMIC_RELEASE);
  r->queued = 0;
  return call(SYS_io_uring_enter, r->fd, n, n, IORING_ENTER_GETEVENTS, 0, 0);
}
/* Each completion's result, in submission order of user_data. */
static void print_cqes(struct ring *r, unsigned n) {
  long res[16];
  for (unsigned i = 0; i < 16; ++i) res[i] = -9999;
  unsigned head = *r->cq_head;
  unsigned tail = __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE);
  for (; head != tail; ++head) {
    struct io_uring_cqe *c = &r->cqes[head & r->cq_mask];
    if (c->user_data < 16) res[c->user_data] = c->res;
  }
  __atomic_store_n(r->cq_head, head, __ATOMIC_RELEASE);
  for (unsigned i = 0; i < n; ++i) printf("cqe%u=%ld\n", i, res[i]);
}
static int count_rings(void) {
  DIR *d = opendir("/proc/self/fd");
  struct dirent *e;
  int n = 0;
  char path[320], link[64];
  while (d && (e = readdir(d)) != NULL) {
    snprintf(path, sizeof path, "/proc/self/fd/%s", e->d_name);
    ssize_t k = readlink(path, link, sizeof link - 1);
    if (k > 0) {
      link[k] = 0;
      if (strcmp(link, "anon_inode:[io_uring]") == 0) n++;
    }
  }
  if (d) closedir(d);
  return n;
}
static void out(const char *what, long r) {
  if (r < 0) printf("%s=-%ld\n", what, -r);
  else printf("%s=ok\n", what);
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *mode = argv[1];
  raw_route = strncmp(mode, "t-", 2) == 0;
  if (raw_route) mode += 2;
  struct ring r;
  if (strcmp(mode, "setup") == 0 || strcmp(mode, "sqpoll") == 0) {
    out("setup", ring_setup(&r, mode[1] == 'q' ? IORING_SETUP_SQPOLL : 0));
    printf("rings=%d\n", count_rings());
  } else if (strcmp(mode, "file") == 0 && argc > 2) {
    /* OPENAT and READ of a regular file: file content through the ring. */
    long s = ring_setup(&r, 0);
    out("setup", s);
    if (s < 0) return 0;
    int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
    static char buf[16];
    struct io_uring_sqe *o = sqe(&r, IORING_OP_OPENAT, AT_FDCWD);
    o->addr = (unsigned long)argv[2];
    o->user_data = 0;
    struct io_uring_sqe *rd = sqe(&r, IORING_OP_READ, fd);
    rd->addr = (unsigned long)buf;
    rd->len = sizeof buf;
    rd->user_data = 1;
    out("enter", submit(&r));
    print_cqes(&r, 2);
  } else if (strcmp(mode, "nommap") == 0 || strcmp(mode, "nommap-high") == 0) {
    /* A NOP through a ring that is never mapped; "-high" passes to_submit
     * with its upper 32 bits set (the kernel takes the low 32: 1). */
    long s = ring_setup_nommap(&r);
    if (s < 0) {
      printf("nommap=unavailable errno=%ld\n", -s);
      return 0;
    }
    sqe(&r, IORING_OP_NOP, -1)->user_data = 0;
    __atomic_store_n(r.tail, *r.tail + r.queued, __ATOMIC_RELEASE);
    r.queued = 0;
    long count = mode[6] == '-' ? (long)0xFFFFFFFF00000001ull : 1;
    long e = call(SYS_io_uring_enter, r.fd, count, 1, IORING_ENTER_GETEVENTS,
                  0, 0);
    printf("enter=%ld\n", e);
    print_cqes(&r, 1);
  } else if (strcmp(mode, "inherit-parent") == 0 && argc > 6) {
    /* Not monitored: makes a ring (SQPOLL when argv[2] is 1), keeps it
     * across exec as descriptor 100, and runs the monitor on the child. */
    long s = ring_setup(&r, argv[2][0] == '1' ? IORING_SETUP_SQPOLL : 0);
    if (s < 0) {
      printf("inherit=unavailable errno=%ld\n", -s);
      return 0;
    }
    if (dup2(r.fd, 100) != 100) return 4;
    char geometry[128];
    snprintf(geometry, sizeof geometry, "%u,%u,%u,%u,%u,%u", r.p.sq_entries,
             r.p.sq_off.tail, r.p.sq_off.array, r.p.cq_entries,
             r.p.cq_off.tail, r.p.cq_off.cqes);
    fflush(stdout);
    char *child[] = {argv[3], "run", "--depfile", argv[4], "--", argv[5],
                     argv[6], "100", geometry, argc > 7 ? argv[7] : "",
                     "enter", NULL};
    execv(argv[3], child);
    return 5;
  } else if (strcmp(mode, "wake-child") == 0 && argc > 2) {
    /* Monitored: takes a live ring with a kernel submission thread from its
     * parent (pidfd_getfd), never maps it, and wakes its thread: the
     * parent's pending entry is submitted by a call that submits nothing
     * itself. */
    int pid = atoi(argv[2] + 1);
    const char *colon = strchr(argv[2], ':');
    long pidfd = syscall(SYS_pidfd_open, pid, 0);
    int fd = (int)syscall(SYS_pidfd_getfd, pidfd, colon ? atoi(colon + 1) : -1,
                          0);
    printf("taken=%d\n", fd >= 0);
    out("wake", call(SYS_io_uring_enter, fd, 0, 0, IORING_ENTER_SQ_WAKEUP,
                     0, 0));
  } else if (strcmp(mode, "live-parent") == 0 && argc > 5) {
    /* Not monitored, and alive while the monitored child runs: makes a ring
     * with a kernel submission thread, lets the child take it with
     * pidfd_getfd (an io_uring descriptor cannot be sent over a socket, and
     * the thread would end at this process's exec), and waits. */
    long s = ring_setup(&r, IORING_SETUP_SQPOLL);
    if (s < 0) {
      printf("inherit=unavailable errno=%ld\n", -s);
      return 0;
    }
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    /* For "wake-child": an entry of this process's own, pending until the
     * child wakes the ring's thread. */
    int queued = strstr(argv[5], "wake-child") != NULL;
    unsigned cq_seen = __atomic_load_n(r.cq_tail, __ATOMIC_ACQUIRE);
    if (queued) {
      sqe(&r, IORING_OP_NOP, -1)->user_data = 7;
      __atomic_store_n(r.tail, *r.tail + r.queued, __ATOMIC_RELEASE);
      r.queued = 0;
    }
    char source[64], geometry[128];
    snprintf(source, sizeof source, "p%d:%d", (int)getpid(), r.fd);
    snprintf(geometry, sizeof geometry, "%u,%u,%u,%u,%u,%u", r.p.sq_entries,
             r.p.sq_off.tail, r.p.sq_off.array, r.p.cq_entries,
             r.p.cq_off.tail, r.p.cq_off.cqes);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
      /* argv[2] "-": run the child unmonitored (the bare control). */
      char *run[] = {argv[2], "run", "--depfile", argv[3], "--", argv[4],
                     argv[5], source, geometry, argv[6],
                     argc > 7 ? argv[7] : "", NULL};
      if (strcmp(argv[2], "-") == 0) execv(argv[4], run + 5);
      else execv(argv[2], run);
      _exit(5);
    }
    int status = 0;
    waitpid(child, &status, 0);
    if (queued) {
      for (int i = 0; i < 300 && __atomic_load_n(r.cq_tail, __ATOMIC_ACQUIRE) ==
                                     cq_seen; ++i)
        usleep(10000);
      if (__atomic_load_n(r.cq_tail, __ATOMIC_ACQUIRE) == cq_seen)
        printf("parent-cqe=none\n");
      else
        printf("parent-cqe=%d\n", r.cqes[cq_seen & r.cq_mask].res);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 6;
  } else if (strcmp(mode, "inherit-child") == 0 && argc > 4) {
    /* Monitored: maps the ring it inherited (a descriptor number) or took
     * from a live process ("p<pid>:<fd>", pidfd_getfd), and submits an
     * OPENAT when given a path. */
    int fd = atoi(argv[2]);
    if (argv[2][0] == 'p') {
      int pid = atoi(argv[2] + 1);
      const char *colon = strchr(argv[2], ':');
      long pidfd = syscall(SYS_pidfd_open, pid, 0);
      fd = (int)syscall(SYS_pidfd_getfd, pidfd, colon ? atoi(colon + 1) : -1,
                        0);
    }
    unsigned entries = 0, tail_off = 0, array_off = 0;
    unsigned cq_entries = 0, cq_tail_off = 0, cqes_off = 0;
    sscanf(argv[3], "%u,%u,%u,%u,%u,%u", &entries, &tail_off, &array_off,
           &cq_entries, &cq_tail_off, &cqes_off);
    char path[64], link[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    ssize_t k = readlink(path, link, sizeof link - 1);
    link[k > 0 ? k : 0] = 0;
    printf("inherited=%d\n", strcmp(link, "anon_inode:[io_uring]") == 0);
    char *sq = map(fd, array_off + entries * sizeof(unsigned),
                   IORING_OFF_SQ_RING);
    struct io_uring_sqe *sqes =
        map(fd, entries * sizeof(struct io_uring_sqe), IORING_OFF_SQES);
    char *cq = map(fd, cqes_off + cq_entries * sizeof(struct io_uring_cqe),
                   IORING_OFF_CQ_RING);
    printf("mapped=%d\n", sq != NULL && sqes != NULL && cq != NULL);
    if (sq == NULL || sqes == NULL || cq == NULL || argc < 5 ||
        argv[4][0] == 0)
      return 0;
    unsigned *tail = (unsigned *)(sq + tail_off);
    unsigned *array = (unsigned *)(sq + array_off);
    unsigned *cq_tail = (unsigned *)(cq + cq_tail_off);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq + cqes_off);
    unsigned seen = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    unsigned t = *tail;
    memset(&sqes[t & (entries - 1)], 0, sizeof sqes[0]);
    /* "-": a NOP. A kernel submission thread runs in its creator's memory,
     * where a pointer of this process means nothing. */
    if (strcmp(argv[4], "-") == 0) {
      sqes[t & (entries - 1)].opcode = IORING_OP_NOP;
    } else {
      sqes[t & (entries - 1)].opcode = IORING_OP_OPENAT;
      sqes[t & (entries - 1)].fd = AT_FDCWD;
      sqes[t & (entries - 1)].addr = (unsigned long)argv[4];
    }
    array[t & (entries - 1)] = t & (entries - 1);
    __atomic_store_n(tail, t + 1, __ATOMIC_RELEASE);
    if (argc > 5 && strcmp(argv[5], "enter") == 0)
      out("enter", call(SYS_io_uring_enter, fd, 1, 1, IORING_ENTER_GETEVENTS,
                        0, 0));
    /* A kernel submission thread asleep takes what is pending once woken,
     * by a call that submits nothing itself. */
    if (argc > 5 && strcmp(argv[5], "wake") == 0)
      out("wake", call(SYS_io_uring_enter, fd, 0, 0, IORING_ENTER_SQ_WAKEUP,
                       0, 0));
    /* The completion, if the entry was taken. */
    for (int i = 0; i < 300 && __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE) ==
                                   seen; ++i)
      usleep(10000);
    if (__atomic_load_n(cq_tail, __ATOMIC_ACQUIRE) == seen)
      printf("cqe=none\n");
    else
      printf("cqe=%d\n", cqes[seen & (cq_entries - 1)].res);
  } else {
    return 3;
  }
  return 0;
}
"""

  proc ioUringFixture(): tuple[snoop, shim, probe, input: string] =
    ## The CLI, the shim and the probe, built once for the io_uring cases.
    result.snoop = work / "io-mon"
    if not fileExists(result.snoop):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & result.snoop, snoopSrc])
      checkpoint(cli.output)
      doAssert cli.code == 0, "io-mon CLI build failed"
    result.shim = buildPrivateLinuxShim(repoRoot)
    result.probe = work / "io_uring_probe"
    if not fileExists(result.probe):
      discard buildC(work, "io_uring_probe", ioUringProbeSource, @["-O1"])
    result.input = work / "io-uring-input.txt"
    writeFile(result.input, "read through a ring\n")

  proc ioUringBare(f: tuple[snoop, shim, probe, input: string];
                   args: seq[string]): string =
    let r = run(f.probe, args)
    checkpoint("bare " & $args & " (exit " & $r.code & "): " & r.output)
    r.output

  var ioUringSerial = 0
  proc ioUringMonitored(f: tuple[snoop, shim, probe, input: string];
                        args: seq[string]; allow = false):
      tuple[output: string; code: int; dep: MonitorDepFile] =
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = f.shim
    inc ioUringSerial
    let depfile = work / ("io-uring-" & $ioUringSerial & ".iomon")
    let r = run(f.snoop, @["run", "--depfile", depfile, "--io-uring",
      (if allow: "allow" else: "refuse"), "--"] & @[f.probe] & args, env)
    checkpoint("monitored " & $args & " allow=" & $allow & " (exit " &
      $r.code & "): " & r.output)
    result.output = r.output
    result.code = r.code
    require fileExists(depfile)
    result.dep = readMonitorDepFile(depfile)
    for rec in result.dep.records:
      if rec.kind in {mrEventLoss, mrCapabilityGap}:
        checkpoint("  " & $rec.kind & ": " & rec.detail)

  proc lineValue(output, key: string): string =
    for line in output.splitLines():
      if line.startsWith(key & "="):
        return line[key.len + 1 .. ^1]
    "(missing)"

  proc ioUringLoss(dep: MonitorDepFile; needle: string): bool =
    dep.records.anyIt(it.kind == mrEventLoss and needle in it.detail)

  proc ioUringRecord(dep: MonitorDepFile; reason: string): bool =
    dep.records.anyIt(it.kind == mrCapabilityGap and
      "capability=io-uring" in it.detail and reason in it.detail)

  proc anyIoUringLoss(dep: MonitorDepFile): bool =
    dep.records.anyIt(it.kind == mrEventLoss and "io_uring" in it.detail)

  let ioUringRoutes = when defined(amd64): @["", "t-"] else: @[""]

  proc ioUringUnavailable(f: tuple[snoop, shim, probe, input: string]): bool =
    ## A host whose kernel refuses rings (no io_uring, or the
    ## io_uring_disabled sysctl) cannot show what a ring would have done.
    let bare = ioUringBare(f, @["setup"])
    bare.lineValue("setup") != "ok"

  const ioUringLossDetail = "io_uring submissions are not recorded"

  test "io_uring_setup fails with ENOSYS by default, on both routes, and the capture stays complete":
    let f = ioUringFixture()
    if ioUringUnavailable(f):
      skip()
    else:
      for route in ioUringRoutes:
        let mon = ioUringMonitored(f, @[route & "setup"])
        check mon.code == 0
        check mon.output.lineValue("setup") == "-38"
        check mon.output.lineValue("rings") == "0"
        check mon.dep.ioUringRecord("io_uring_setup refused")
        check not mon.dep.anyIoUringLoss
        check mon.dep.completeness == mcComplete

  test "with rings allowed, a ring with a kernel submission thread is still refused":
    let f = ioUringFixture()
    if ioUringUnavailable(f):
      skip()
    else:
      for route in ioUringRoutes:
        let mon = ioUringMonitored(f, @[route & "sqpoll"], allow = true)
        check mon.code == 0
        check mon.output.lineValue("setup") == "-38"
        check mon.output.lineValue("rings") == "0"
        check mon.dep.ioUringRecord("io_uring_setup refused")
        check mon.dep.ioUringRecord("allowed by the host")

  test "with rings allowed, a ring that is used makes the capture incomplete":
    let f = ioUringFixture()
    if ioUringUnavailable(f):
      skip()
    else:
      # Not vacuous: unmonitored, the ring opened and read the file.
      let bare = ioUringBare(f, @["file", f.input])
      check bare.lineValue("cqe0").parseInt >= 0
      check bare.lineValue("cqe1").parseInt > 0
      for route in ioUringRoutes:
        let mon = ioUringMonitored(f, @[route & "file", f.input], allow = true)
        check mon.code == 0
        check mon.output.lineValue("enter") == "ok"
        check mon.dep.ioUringLoss(ioUringLossDetail)
        check mon.dep.ioUringRecord("allowed by the host")
        check mon.dep.completeness == mcIncomplete

  test "with rings allowed, a submission through a ring that is never mapped is a loss":
    # IORING_SETUP_NO_MMAP: no mapping to catch, so the enter is what is
    # caught; also with to_submit's upper 32 bits set, which the kernel
    # ignores.
    let f = ioUringFixture()
    let probe = ioUringBare(f, @["nommap"])
    if ioUringUnavailable(f) or "nommap=unavailable" in probe:
      # Needs Linux 6.5 (IORING_SETUP_NO_MMAP).
      skip()
    else:
      check probe.lineValue("enter") == "1"
      check probe.lineValue("cqe0") == "0"
      check ioUringBare(f, @["nommap-high"]).lineValue("enter") == "1"
      for route in ioUringRoutes:
        for mode in ["nommap", "nommap-high"]:
          let mon = ioUringMonitored(f, @[route & mode], allow = true)
          check mon.code == 0
          check mon.output.lineValue("enter") == "1"
          check mon.dep.ioUringLoss(ioUringLossDetail)
          check mon.dep.completeness == mcIncomplete

  test "a ring brought in from outside is a loss by default":
    let f = ioUringFixture()
    if ioUringUnavailable(f):
      skip()
    else:
      for route in ioUringRoutes:
        inc ioUringSerial
        let depfile = work / ("io-uring-inherit-" & $ioUringSerial & ".iomon")
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs(): env[k] = v
        env["REPRO_MONITOR_SHIM_LIB"] = f.shim
        let r = run(f.probe, @["inherit-parent", "0", f.snoop, depfile,
          f.probe, route & "inherit-child", f.input], env)
        checkpoint("inherit " & route & " (exit " & $r.code & "): " & r.output)
        check r.code == 0
        require r.output.lineValue("inherited") == "1"
        check r.output.lineValue("enter") == "ok"
        let dep = readMonitorDepFile(depfile)
        check dep.ioUringLoss(ioUringLossDetail)
        check dep.completeness == mcIncomplete

  # A ring with a kernel submission thread reaches a monitored process only
  # from a live process outside the tree (its thread ends at its creator's
  # exec, and the kernel refuses to send an io_uring descriptor over a
  # socket): the parent stays alive and the child takes the ring with
  # pidfd_getfd. Mapped through libc's mmap (the shim's mmap hook) and, on
  # x86-64, at a patched site, with no call made on the ring: the mapping is
  # what is caught.
  test "a live ring with a kernel submission thread taken from outside is a loss when it is mapped":
    let f = ioUringFixture()
    # The bare control: the ring is live, and takes the child's entry (a NOP:
    # the kernel thread runs in its creator's memory) once its thread is
    # woken by a call that submits nothing itself.
    let bare = ioUringBare(f, @["live-parent", "-", "x", f.probe,
      "inherit-child", "-", "wake"])
    if ioUringUnavailable(f) or "inherit=unavailable" in bare:
      # Rings with a kernel submission thread are refused on this host.
      skip()
    else:
      require bare.lineValue("inherited") == "1"
      check bare.lineValue("cqe") == "0"
      for route in ioUringRoutes:
        inc ioUringSerial
        let depfile = work / ("io-uring-sqpoll-" & $ioUringSerial & ".iomon")
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs(): env[k] = v
        env["REPRO_MONITOR_SHIM_LIB"] = f.shim
        let r = run(f.probe, @["live-parent", f.snoop, depfile, f.probe,
          route & "inherit-child", "-"], env)
        checkpoint("live sqpoll " & route & " (exit " & $r.code & "): " &
          r.output)
        check r.code == 0
        require r.output.lineValue("inherited") == "1"
        check r.output.lineValue("mapped") == "1"
        check "enter=" notin r.output and "wake=" notin r.output
        let dep = readMonitorDepFile(depfile)
        check dep.ioUringLoss(ioUringLossDetail)
        check dep.completeness == mcIncomplete

  test "waking a kernel submission thread is a loss":
    # The same live ring, woken by a call whose to_submit is 0.
    let f = ioUringFixture()
    let bare = ioUringBare(f, @["live-parent", "-", "x", f.probe,
      "inherit-child", "-", "wake"])
    if ioUringUnavailable(f) or "inherit=unavailable" in bare:
      # Rings with a kernel submission thread are refused on this host.
      skip()
    else:
      for route in ioUringRoutes:
        inc ioUringSerial
        let depfile = work / ("io-uring-wake-" & $ioUringSerial & ".iomon")
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs(): env[k] = v
        env["REPRO_MONITOR_SHIM_LIB"] = f.shim
        let r = run(f.probe, @["live-parent", f.snoop, depfile, f.probe,
          route & "inherit-child", "-", "wake"], env)
        checkpoint("wake " & route & " (exit " & $r.code & "): " & r.output)
        check r.code == 0
        check r.output.lineValue("wake") == "ok"
        let dep = readMonitorDepFile(depfile)
        check dep.ioUringLoss(ioUringLossDetail)
        check dep.completeness == mcIncomplete

  test "waking a ring's kernel submission thread without mapping the ring is a loss":
    # The parent's own entry is pending; the child takes the ring and wakes
    # its thread, never mapping it: the wakeup alone is what is caught.
    let f = ioUringFixture()
    let bare = ioUringBare(f, @["live-parent", "-", "x", f.probe,
      "wake-child"])
    if ioUringUnavailable(f) or "inherit=unavailable" in bare:
      # Rings with a kernel submission thread are refused on this host.
      skip()
    else:
      # Not vacuous: the wakeup submitted the parent's pending NOP.
      check bare.lineValue("wake") == "ok"
      check bare.lineValue("parent-cqe") == "0"
      for route in ioUringRoutes:
        inc ioUringSerial
        let depfile = work / ("io-uring-wake-only-" & $ioUringSerial & ".iomon")
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs(): env[k] = v
        env["REPRO_MONITOR_SHIM_LIB"] = f.shim
        let r = run(f.probe, @["live-parent", f.snoop, depfile, f.probe,
          route & "wake-child"], env)
        checkpoint("wake-only " & route & " (exit " & $r.code & "): " &
          r.output)
        check r.code == 0
        require r.output.lineValue("taken") == "1"
        check r.output.lineValue("wake") == "ok"
        check r.output.lineValue("parent-cqe") == "0"
        let dep = readMonitorDepFile(depfile)
        check dep.ioUringLoss(ioUringLossDetail)
        check dep.completeness == mcIncomplete

  test "a real program that probes io_uring falls back, and stays complete":
    let f = ioUringFixture()
    let python = findExe("python3")
    var recent = false
    if python.len > 0:
      let v = run(python, @["-c",
        "import sys; print(int(sys.version_info >= (3, 13)))"])
      recent = v.output.strip() == "1"
    if not recent:
      # Needs Python 3.13 or later on the test PATH.
      skip()
    else:
      let script = work / "io_uring_python.py"
      writeFile(script, "import asyncio, sys\n" &
        "async def main():\n" &
        "    p = await asyncio.create_subprocess_exec(sys.executable, '-c', " &
        "'print(1)', stdout=asyncio.subprocess.PIPE)\n" &
        "    await p.communicate()\n" &
        "    print(open(sys.argv[1]).read().strip())\n" &
        "asyncio.run(main())\n")
      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs(): env[k] = v
      env["REPRO_MONITOR_SHIM_LIB"] = f.shim
      inc ioUringSerial
      let depfile = work / ("io-uring-python-" & $ioUringSerial & ".iomon")
      let r = run(f.snoop, @["run", "--depfile", depfile, "--", python,
        script, f.input], env)
      checkpoint(r.output)
      check r.code == 0
      check "read through a ring" in r.output
      let dep = readMonitorDepFile(depfile)
      check not dep.anyIoUringLoss
      check dep.hasFileRead(f.input)

  test "PATH-searching execvp emits exactly one process-exec":
    # Regression pin: an earlier change added dispatch_execvp / _execvpe /
    # _fexecve interposers that fire the shim's execve hook then hand off to
    # glibc's real_execvp. glibc's real_execvp implements PATH lookup by
    # issuing execve() per candidate directory, and each of those internal
    # execve() calls hit our LD_PRELOAD `execve` interposer — outside a
    # bracket they re-fire the execve hook and emit ANOTHER mrProcessExec
    # per candidate. On a $PATH with N candidates the depfile records
    # execCount(pid) ~= N+1 vs startCount(pid) == 2, tripping T0 signal (b)
    # `execCount(pid) >= startCount(pid)` — one synthetic
    # `unmonitored subtree/peer` event-loss + mcIncomplete.
    #
    # Fix: dispatch_execvp/pe/fexecve bracket the real_exec
    # call with stackable_linux_preload_enter_hook / _exit_hook so the
    # PATH-loop internal execve interposers see CT_BYPASS()==true and
    # delegate straight to real_execve without re-emitting.
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    # Build a minimal target binary + place it at the END of a $PATH with
    # 3 empty leading directories so real_execvp does 3 failed execve()s
    # + 1 successful one. Build the target from source (rather than
    # copying /bin/true) because NixOS-WSL has no /bin/true and the test
    # must work on both classical distros AND NixOS.
    let targetName = "probe-target-exec-2"
    let pathDirs = @[work / "p1", work / "p2", work / "p3", work / "p4"]
    for d in pathDirs:
      createDir(d)
    let targetSrc = work / "probe_target_exec_2.c"
    writeFile(targetSrc, "int main(void) { return 0; }\n")
    let targetPath = pathDirs[^1] / targetName
    let cc = getEnv("CC", "cc")
    let ccBuilt = run(cc, @[targetSrc, "-o", targetPath])
    checkpoint("target cc: " & ccBuilt.output)
    check ccBuilt.code == 0
    check fileExists(targetPath)

    let probe = buildC(work, "execvp_path_search_probe", """
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  char *const cargv[] = { argv[1], NULL };
  execvp(argv[1], cargv);
  perror("execvp");
  return 3;
}
""")
    let depfile = work / "execvp-path-search.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    childEnv["PATH"] = pathDirs.join(":")
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", probe,
      targetName], childEnv)
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete
    check not dep.records.anyIt(it.kind == mrEventLoss and
      ("unmonitored subtree" in it.detail or
       "un-injectable spawn child" in it.detail))

  test "unrelated SIGTRAP is not swallowed by inline syscall handler":
    let snoopBin = work / "io-mon"
    if not fileExists(snoopBin):
      let cli = run("nim", @[
        "c", "--hints:off", "--warnings:off", "--threads:on",
        "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
        "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      check cli.code == 0
    let shimLib = buildPrivateLinuxShim(repoRoot)

    let trapper = buildC(work, "sigtrap_unrelated", """
#include <signal.h>
int main(void) {
  raise(SIGTRAP);
  return 77;
}
""")
    let depfile = work / "sigtrap-unrelated.iomon"

    var childEnv = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): childEnv[k] = v
    childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", trapper],
      childEnv)
    checkpoint(cap.output)
    check cap.code != 0
    check cap.code != 77

  removeDir(work)
