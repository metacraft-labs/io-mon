## test_io_mon_channel_create — Linux channel-creation records, integration
## tests: `chan=localfd role=create` for channels a monitored process makes
## itself (`pipe`/`pipe2`/`socketpair`).
##
## THE FAILURE THESE PIN. `externalContentLossCount` (writer.nim) downgrades an
## UNPAIRED `chan=opaque role=read` — content that entered a process with no
## `read(2)` of a named file behind it — to a Level-2 loss, which sets
## `disableCacheHits`. The pairing key is the fd's kernel `dev:ino` identity, and
## the only thing that can produce the matching `chan=localfd role=create` is a
## hook on the call that made the channel. Until the Linux shim hooked those
## calls it had no such record (macOS did), so a pipe the MONITORED SHELL created itself had nothing to
## pair against and `sh -c 'echo hi | cat'` was graded `mcIncomplete` — measured
## on `1474c8a`: one `chan=opaque role=read localfd:14:173347522` with no create
## anywhere in the evidence.
##
## The two tests are deliberately opposed, and the second is the one that stops a
## "fix" that merely disables the check:
##
##   self_created_pipe_does_not_downgrade
##       The in-tree pipeline must NOT downgrade. Asserting only the ABSENCE of
##       the loss record would pass vacuously if the shell's pipe were never
##       observed at all, so the test also asserts the POSITIVE shape: an opaque
##       read really happened, and a create with the SAME `dev:ino` key exists.
##       That is the pairing, not just its consequence.
##
##   genuinely_external_pipe_still_downgrades
##       One monitored run consumes TWO channels: a pipe created by an
##       OUT-OF-TREE launcher (inherited across `exec` into the monitored tree)
##       and a second pipe created entirely IN-TREE. Exactly one loss must be
##       reported. Counting rather than merely requiring "at least one" is what
##       gives this test teeth in both directions: delete the channel-creation hooks and the
##       count becomes 2; delete the downgrade wholesale and it becomes 0.
##
## The out-of-tree launcher shape is lifted from the round-4 IP1 residual probe
## (`research/adversarial-2026-06-round4/r4_residual/pipe_launcher.c`), which is
## the adversary this pairing was built against: a launcher feeds a build-relevant
## marker into a pipe, clears `FD_CLOEXEC` on the read end, and `exec`s the monitor
## so the monitored client inherits a channel whose producer io-mon never saw.
##
## No mocks: the live `LD_PRELOAD` shim is rebuilt from source and the assertions
## read the canonical depfile the monitor writes.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import control_shell

from std/posix import Pid, SIGKILL, kill

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

  ExternalLossMarker = "out-of-tree content channel"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc buildC(work, name, source: string): string =
  result = work / name
  let sourcePath = work / (name & ".c")
  writeFile(sourcePath, source)
  let cc = getEnv("CC", "cc")
  let built = run(cc, @[sourcePath, "-o", result])
  checkpoint(name & " cc: " & built.output)
  check built.code == 0
  check fileExists(result)

proc ensureSnoop(work: string): string =
  result = work / "io-mon"
  if not fileExists(result):
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--out:" & result, snoopSrc])
    checkpoint(cli.output)
    check cli.code == 0

proc ensureShim(): string =
  let buildShim = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
  checkpoint(buildShim.output)
  check buildShim.code == 0
  findShimLibrary()

proc monitorEnv(shimLib: string): StringTableRef =
  ## The env the MONITOR is started under. `LD_PRELOAD` is explicitly dropped so
  ## the launcher process of the second test is unambiguously out-of-tree: only
  ## the snoop root and its descendants are monitored.
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): result[k] = v
  result.del("LD_PRELOAD")
  result["REPRO_MONITOR_SHIM_LIB"] = shimLib

proc externalLosses(dep: MonitorDepFile): seq[MonitorRecord] =
  dep.records.filterIt(it.kind == mrEventLoss and ExternalLossMarker in it.detail)

proc channelKeys(dep: MonitorDepFile; chan, role: string): seq[string] =
  ## The distinct channel-identity keys of every `mrExternalContent` record with
  ## this `chan`/`role` pair.
  let want = "chan=" & chan & " role=" & role
  dep.records
    .filterIt(it.kind == mrExternalContent and want in it.detail)
    .mapIt(it.path)
    .deduplicate()

## The MONITORED client of the second test. It consumes TWO channels:
##   1. `argv[1]` — an fd inherited from the OUT-OF-TREE launcher (unpaired).
##   2. an entirely IN-TREE `sh -c 'echo … | cat'` pipeline (paired by the create hooks).
## Both are opaque reads; only the first may downgrade.
const dualConsumerSrc = """
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  int rfd = atoi(argv[1]);
  const char *out = argv[2];
  char buf[256];
  ssize_t n = read(rfd, buf, sizeof buf - 1);
  if (n <= 0) { fprintf(stderr, "read inherited fd %d failed\n", rfd); return 1; }
  buf[n] = 0;
  /* Bake the invisible input into the output, as the r4 residual probe does. */
  int ofd = open(out, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  if (ofd < 0) return 2;
  dprintf(ofd, "from-inherited-pipe: %s", buf);
  close(ofd);
  /* …and consume a SECOND channel that this tree creates itself. */
  if (system("echo in-tree-payload | cat > /dev/null") != 0) return 3;
  return 0;
}
"""

## The OUT-OF-TREE launcher: it creates the pipe, feeds it, keeps the read end
## across `exec`, and only THEN starts the monitor. Nothing in the monitored tree
## ever calls `pipe` for this channel, so no `localfd` create can exist for it.
const externalLauncherSrc = """
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
int main(int argc, char **argv) {
  /* argv: 1=io-mon 2=depfile 3=client 4=out 5=marker */
  int p[2];
  if (pipe(p) != 0) { perror("pipe"); return 2; }
  const char *marker = argv[5];
  if (write(p[1], marker, strlen(marker)) < 0) { perror("write"); return 2; }
  close(p[1]);
  fcntl(p[0], F_SETFD, fcntl(p[0], F_GETFD) & ~FD_CLOEXEC);
  char rfd[16];
  snprintf(rfd, sizeof rfd, "%d", p[0]);
  execl(argv[1], "io-mon", "run", "--depfile", argv[2], "--",
        argv[3], rfd, argv[4], (char *)NULL);
  perror("execl");
  return 3;
}
"""

suite "io-mon Linux channel-create records (pipe/pipe2/socketpair)":
  let work = getTempDir() / ("io-mon-chan-create-" & $getCurrentProcessId())
  createDir(work)

  test "self_created_pipe_does_not_downgrade":
    # The original repro (`sh -c 'echo hi | cat'`): a monitored shell that builds its own pipeline.
    # Both ends belong to the monitored tree, so the evidence is closed under
    # monitoring and nothing is invisible.
    let snoopBin = ensureSnoop(work)
    let shimLib = ensureShim()
    let depfile = work / "self-pipe.iomon"

    let cap = run(snoopBin, @["run", "--depfile", depfile, "--",
      controlShell(), "-c", "echo hi | cat"], monitorEnv(shimLib))
    checkpoint(cap.output)
    check cap.code == 0
    check "hi" in cap.output

    let dep = readMonitorDepFile(depfile)

    # PRIMARY: a pipe the tree made itself must not downgrade.
    check externalLosses(dep).len == 0
    check dep.completeness == mcComplete

    # The pipe was genuinely consumed as an opaque channel — without this the
    # assertion above could pass merely because nothing was observed at all.
    let consumed = channelKeys(dep, "opaque", "read")
    check consumed.len >= 1

    # …and every consumed channel has an in-tree create with the SAME dev:ino
    # key. This is the pairing itself, which is what the create hooks add.
    let created = channelKeys(dep, "localfd", "create")
    check created.len >= 1
    for key in consumed:
      check key.startsWith("localfd:")
      check key in created

  test "genuinely_external_pipe_still_downgrades":
    # One monitored run, two consumed channels: one whose producer is out of the
    # tree, one the tree made itself. EXACTLY ONE must downgrade.
    #
    # The count is load-bearing in both directions. Without the channel-creation hooks the
    # in-tree channel is unpaired too and the count is 2; with the downgrade
    # removed wholesale the count is 0. Only the correct behaviour gives 1.
    let snoopBin = ensureSnoop(work)
    let shimLib = ensureShim()

    let client = buildC(work, "external_pipe_client", dualConsumerSrc)
    let launcher = buildC(work, "external_pipe_launcher", externalLauncherSrc)
    let depfile = work / "external-pipe.iomon"
    let outFile = work / "external-pipe.out"
    const marker = "OUT_OF_TREE_PIPE_SECRET"

    # The launcher runs OUT-OF-TREE (no LD_PRELOAD, no shim) and only becomes the
    # monitor by exec'ing it, so the pipe predates all monitoring.
    let cap = run(launcher, @[snoopBin, depfile, client, outFile, marker],
      monitorEnv(shimLib))
    checkpoint(cap.output)
    check cap.code == 0
    # The secret really did become a build input, which is why losing it matters.
    check marker in readFile(outFile)

    let dep = readMonitorDepFile(depfile)

    # PRIMARY: the out-of-tree channel downgrades, and only it.
    check externalLosses(dep).len == 1
    check dep.completeness == mcIncomplete

    # Both channels were really consumed (otherwise "exactly one loss" would be
    # satisfiable by observing only one of them).
    let consumed = channelKeys(dep, "opaque", "read")
    check consumed.len >= 2

    # …and exactly the in-tree ones are paired: at least one consumed key has a
    # matching create, and at least one does not.
    let created = channelKeys(dep, "localfd", "create")
    check consumed.anyIt(it in created)
    check consumed.anyIt(it notin created)

## A monitored client that creates its own TCP connection (`socket`)
## and reads the connecting end through descriptor 0. Descriptor 0 is open when
## the shim initialises, so the read is classified as an INHERITED descriptor
## and records `chan=opaque role=read` with the socket's (dev,ino) — exactly
## what bash's `read -r line <&4` does after `exec 4<>/dev/tcp/…`. The only
## thing that can pair it is a `chan=localfd role=create` for the same object,
## which needs a hook on `socket`.
const selfSocketSrc = """
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
int main(int argc, char **argv) {
  /* AF_UNIX: the kernel names the peer (SO_PEERCRED), so the connect itself
   * is judged in-tree and the only open question is the read's pairing. */
  int l = socket(AF_UNIX, SOCK_STREAM, 0);
  if (l < 0 || argc < 2) return 1;
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[1], sizeof a.sun_path - 1);
  unlink(argv[1]);
  if (bind(l, (struct sockaddr *)&a, sizeof a) != 0) return 2;
  if (listen(l, 1) != 0) return 3;
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  if (c < 0) return 5;
  if (connect(c, (struct sockaddr *)&a, sizeof a) != 0) return 6;
  int s = accept(l, NULL, NULL);
  if (s < 0) return 7;
  if (write(s, "hello\n", 6) != 6) return 8;
  /* Read the connecting end (made by socket(2)) through the inherited
   * descriptor number 0, as bash does for `read <&4`. */
  if (dup2(c, 0) != 0) return 9;
  char buf[16];
  ssize_t n = read(0, buf, sizeof buf);
  return n == 6 ? 0 : 10;
}
"""

suite "io-mon Linux channel-create records for connected sockets":
  let work = getTempDir() / ("io-mon-chan-create-sock-" & $getCurrentProcessId())
  createDir(work)

  test "self_created_socket_read_through_inherited_fd_number_does_not_downgrade":
    let snoopBin = ensureSnoop(work)
    let shimLib = ensureShim()
    let client = buildC(work, "self_socket_client", selfSocketSrc)
    let depfile = work / "self-socket.iomon"

    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", client,
      work / "self.sock"], monitorEnv(shimLib))
    checkpoint(cap.output)
    check cap.code == 0

    let dep = readMonitorDepFile(depfile)

    # The read really was an opaque channel read (else the next checks are
    # vacuous), and it is paired with an in-tree create of the same object.
    let consumed = channelKeys(dep, "opaque", "read")
    check consumed.len >= 1
    let created = channelKeys(dep, "localfd", "create")
    for key in consumed:
      check key in created

    check externalLosses(dep).len == 0
    check dep.completeness == mcComplete

## A bound-only UDP socket read through fd 0, fed by a sender OUTSIDE the
## monitored tree. No connect is ever made, so no peer is judged and nothing
## may pair the read: it must still downgrade. This pins that the create is
## recorded at `connect`, not at `socket(2)`.
##
## The client never binds a fixed port number: any fixed loopback port can
## already be held on the host (a number inside `ip_local_port_range` by any
## ephemeral socket, any number by a concurrent run of this same test), and the
## bind then fails before anything io-mon captures is exercised. It asks the
## kernel for a free port instead and reports it to the test through the ready
## file, which is written under a temporary name and renamed into place so the
## test never reads it half-written; the test hands it to the out-of-tree sender.
##
## The free port is found on a separate probe socket (bind port 0, then
## `getsockname`), and the real socket then binds that number EXPLICITLY. Binding
## the real socket to port 0 would not do: a datagram socket whose port the
## kernel auto-assigned loses it on `connect(AF_UNSPEC)`, because the disconnect
## unhashes the socket unless the port was bound explicitly (Linux
## `__udp_disconnect` keeps it only under `SOCK_BINDPORT_LOCK`:
## https://github.com/torvalds/linux/blob/master/net/ipv4/udp.c). The
## `_after_connect_af_unspec` case would then wait on a socket nothing can reach.
## Another process may take the probed port between the probe's close and the
## explicit bind, so `EADDRINUSE` retries with a fresh probe.
const boundUdpSrc = """
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
static void loopback(struct sockaddr_in *a, unsigned short port) {
  memset(a, 0, sizeof *a);
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a->sin_port = htons(port);
}
/* A loopback UDP port that was free a moment ago, or 0. */
static unsigned short free_port(void) {
  int probe = socket(AF_INET, SOCK_DGRAM, 0);
  if (probe < 0) return 0;
  struct sockaddr_in a;
  loopback(&a, 0);
  socklen_t alen = sizeof a;
  unsigned short port = 0;
  if (bind(probe, (struct sockaddr *)&a, sizeof a) == 0 &&
      getsockname(probe, (struct sockaddr *)&a, &alen) == 0)
    port = ntohs(a.sin_port);
  close(probe);
  return port;
}
int main(int argc, char **argv) {
  /* argv[1]: the ready file; argv[2] == "unspec" selects connect(AF_UNSPEC). */
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  if (u < 0 || argc < 2) return 1;
  struct sockaddr_in a;
  unsigned short port = 0;
  int bound = 0;
  for (int attempt = 0; attempt < 50 && !bound; attempt++) {
    port = free_port();
    if (port == 0) { perror("bound_udp_client: probe for a free port"); return 7; }
    loopback(&a, port);
    if (bind(u, (struct sockaddr *)&a, sizeof a) == 0) bound = 1;
    else if (errno != EADDRINUSE) break;
  }
  if (!bound) {
    fprintf(stderr, "bound_udp_client: bind(127.0.0.1:%u): %s\n",
            (unsigned)port, strerror(errno));
    return 2;
  }
  /* Bound the wait for the sender, so a datagram that never arrives fails
   * the test (exit 5) instead of hanging it. */
  struct timeval tv = {60, 0};
  if (setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) return 8;
  /* connect(AF_UNSPEC) dissolves a datagram socket's peer and returns 0
   * without naming any peer, so it must not count as one. */
  if (argc > 2) {
    struct sockaddr un;
    memset(&un, 0, sizeof un);
    un.sa_family = AF_UNSPEC;
    if (connect(u, &un, sizeof un) != 0) return 6;
  }
  /* Signal readiness with the bound port, then block until the out-of-tree
   * sender delivers. */
  char tmp[4096];
  if (snprintf(tmp, sizeof tmp, "%s.tmp", argv[1]) >= (int)sizeof tmp) return 3;
  FILE *f = fopen(tmp, "w"); if (!f) return 3;
  fprintf(f, "%u\n", (unsigned)port);
  if (fclose(f) != 0 || rename(tmp, argv[1]) != 0) return 3;
  if (dup2(u, 0) != 0) return 4;
  char buf[64];
  ssize_t n = read(0, buf, sizeof buf);
  return n > 0 ? 0 : 5;
}
"""

proc collectDescendants(pid: int; found: var seq[int]) =
  ## Append every live descendant of `pid` not already in `found`, children
  ## before their own children. Read from `/proc/<pid>/task/<tid>/children`
  ## (Linux, `CONFIG_PROC_CHILDREN`:
  ## https://docs.kernel.org/filesystems/proc.html), which lists each task's
  ## direct children; a task gone meanwhile just contributes nothing. The walk
  ## is not one atomic snapshot, so a pid reused mid-walk could in principle
  ## appear under its own descendant: one `found` list shared by the whole walk
  ## is what stops that from recursing for ever.
  for taskDir in walkDirs("/proc/" & $pid & "/task/*"):
    let listed = try: readFile(taskDir / "children") except IOError, OSError: ""
    for field in listed.splitWhitespace():
      let child = try: parseInt(field) except ValueError: 0
      if child > 0 and child notin found:
        found.add child
        collectDescendants(child, found)

proc descendants(pid: int): seq[int] =
  ## Every live descendant of `pid`, children before their own children.
  collectDescendants(pid, result)

proc killMonitoredTree(p: Process) =
  ## Stop a stalled `io-mon run` and everything under it. Terminating the
  ## driver alone is not enough: it does not pass the signal on, so the
  ## orphaned client keeps the shared output pipe open and a later `readAll`
  ## would block for as long as the client lives.
  for pid in descendants(p.processID):
    discard kill(Pid(pid), SIGKILL)
  p.kill()

suite "io-mon Linux socket(2) alone records no create":
  let work = getTempDir() / ("io-mon-chan-create-udp-" & $getCurrentProcessId())
  createDir(work)

  for unspec in [false, true]:
   test "bound_udp_socket_fed_from_outside_the_tree_still_downgrades" &
       (if unspec: "_after_connect_af_unspec" else: ""):
    let snoopBin = ensureSnoop(work)
    let shimLib = ensureShim()
    let client = buildC(work, "bound_udp_client", boundUdpSrc)
    let depfile = work / ("bound-udp" & $unspec & ".iomon")
    let ready = work / ("udp" & $unspec & ".ready")
    removeFile(ready)

    let p = startProcess(snoopBin, args = @["run", "--depfile", depfile, "--",
      client, ready] & (if unspec: @["unspec"] else: @[]), env = monitorEnv(shimLib),
      options = {poStdErrToStdOut})
    var waited = 0
    while not fileExists(ready) and p.running and waited < 200:
      sleep(50)
      inc waited
    if not fileExists(ready):
      # The client's own setup failed (or hung) before it was listening. Say
      # so, and stop: every capture check below would only restate it.
      if p.running:
        p.killMonitoredTree()
      let code = p.waitForExit()
      let output = p.outputStream.readAll()
      p.close()
      checkpoint("bound_udp_client never became ready (exit " & $code &
        "); its output:\n" & output)
      fail()
    else:
      let port = try: parseInt(readFile(ready).strip()) except ValueError: 0
      check port in 1 .. 65535
      # The sender is this test process: outside the monitored tree.
      let sender = run("python3", @["-c",
        "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);" &
        "s.sendto(b'OUT_OF_TREE_SECRET',('127.0.0.1'," & $port & "))"])
      check sender.code == 0
      check p.waitForExit() == 0
      p.close()

      let dep = readMonitorDepFile(depfile)
      let consumed = channelKeys(dep, "opaque", "read")
      check consumed.len >= 1
      let created = channelKeys(dep, "localfd", "create")
      for key in consumed:
        check key notin created
      check externalLosses(dep).len == 1
      check dep.completeness == mcIncomplete
