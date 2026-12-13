## Linux: an AF_UNIX connect record names the socket FILE the peer is bound
## to, from the kernel, not only the path the client dialled (SEC-762).
##
## A consumer that trusts a peer by its socket (a daemon reached at a known
## path) must know which socket file was reached: in another mount namespace
## the same path can name another file. The shim reads it from sock_diag
## (UDIAG_SHOW_PEER, then UDIAG_SHOW_VFS) and records it as
## `peerfile=<major>:<minor>:<inode>`, with the namespaces it was read in
## (`peerfilens=net:<inode>,mnt:<inode>`); when it cannot be told the record
## says `peerfile=unknown`, which gives the consumer nothing to match.
##
## NO MOCKS: real servers and clients built with `gcc`, real namespaces
## (`unshare`), a real seccomp filter, the real shim, `runMonitored`.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, streams, strutils, unittest]
import ../../src/io_mon/[fs_snoop, types, writer]
import ../helpers/[capture_control_fixtures, build_test_shim]

proc gnuDevMajor(d: Dev): cuint {.importc: "gnu_dev_major",
  header: "<sys/sysmacros.h>".}
proc gnuDevMinor(d: Dev): cuint {.importc: "gnu_dev_minor",
  header: "<sys/sysmacros.h>".}

let work = captureFixtureDirectory()
let compiler = findExe("gcc")
doAssert compiler.len > 0, "declared GCC is required"

proc compile(args: varargs[string]) =
  let built = execCmdEx(quoteShell(compiler) & " " &
    args.mapIt(quoteShell(it)).join(" "))
  doAssert built.exitCode == 0, built.output

# `server <path|@name>`: listen there, say "ready", accept until killed.
writeFile(work / "server.c", """
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  socklen_t len;
  if (argv[1][0] == '@') {
    strncpy(a.sun_path + 1, argv[1] + 1, sizeof a.sun_path - 2);
    len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
                      strlen(argv[1] + 1));
  } else {
    strncpy(a.sun_path, argv[1], sizeof a.sun_path - 1);
    len = sizeof a;
  }
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0 || bind(s, (struct sockaddr *)&a, len) != 0 || listen(s, 16) != 0)
    return 2;
  printf("ready\n");
  fflush(stdout);
  for (;;) {
    int c = accept(s, NULL, NULL);
    if (c >= 0) close(c);
  }
}
""")

# `client <path|@name> [seccomp]`: connect and exit 0 when connected.
# `seccomp`: first deny every AF_NETLINK socket with EPERM, so a sock_diag
# query made in this process fails as a sandbox would make it fail.
writeFile(work / "client.c", """
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
static int deny_netlink(void) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {(unsigned short)(sizeof f / sizeof f[0]), f};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}
int main(int argc, char **argv) {
  if (argc > 2 && strcmp(argv[2], "seccomp") == 0 && deny_netlink() != 0)
    return 4;
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  socklen_t len;
  if (argv[1][0] == '@') {
    strncpy(a.sun_path + 1, argv[1] + 1, sizeof a.sun_path - 2);
    len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
                      strlen(argv[1] + 1));
  } else {
    strncpy(a.sun_path, argv[1], sizeof a.sun_path - 1);
    len = sizeof a;
  }
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0 || connect(s, (struct sockaddr *)&a, len) != 0) return 3;
  close(s);
  return 0;
}
""")
let server = work / "server"
compile("-O1", work / "server.c", "-o", server)
let client = work / "client"
compile("-O1", work / "client.c", "-o", client)

let shim = buildPrivateLinuxShim(captureRepoRoot)
putEnv("REPRO_MONITOR_SHIM_LIB", shim)

# Server A at the path the client dials, server B at another path, and an
# abstract-namespace server.
let pathA = work / "a.sock"
let pathB = work / "b.sock"
let abstractName = "@io-mon-peerfile-" & $getCurrentProcessId()
var servers: seq[Process]
for address in [pathA, pathB, abstractName]:
  let p = startProcess(server, args = [address], options = {})
  servers.add p
  doAssert p.outputStream.readLine() == "ready", "server " & address
proc stopServers() =
  for p in servers:
    p.terminate()
    discard p.waitForExit()
    p.close()

proc identity(path: string): string =
  ## `<major>:<minor>:<inode>` of `path` as this process stats it, split as
  ## major(3)/minor(3) split st_dev: the form a consumer compares with.
  var st: Stat
  doAssert stat(cstring(path), st) == 0, path
  $gnuDevMajor(st.st_dev) & ":" & $gnuDevMinor(st.st_dev) & ":" &
    $uint64(st.st_ino)

proc ownNetNs(): string =
  let target = expandSymlink("/proc/self/ns/net")
  target[target.find('[') + 1 ..< target.find(']')]

type Run = object
  exitCode: int
  records: seq[MonitorRecord]

var runs = 0
proc monitored(command: seq[string]): Run =
  inc runs
  var request: FsSnoopRequest
  request.command = command
  request.depFilePath = work / ("run-" & $runs & ".iomon")
  request.streamMode = fsoNone
  let observed = runMonitored(request)
  result = Run(exitCode: observed.exitCode, records: observed.records)
  checkpoint("monitored " & $command & ": exit=" & $result.exitCode)
  for r in result.records:
    if r.kind in {mrIpcConnect, mrEventLoss}:
      checkpoint("  " & $r.kind & " " & r.path & ": " & r.detail)

proc connectRecord(run: Run; dialled: string): MonitorRecord =
  for r in run.records:
    if r.kind == mrIpcConnect and r.path == dialled:
      return r
  checkpoint("no connect record for " & dialled)
  doAssert false

proc unshareWorks(flags: string): bool =
  execCmdEx("unshare " & flags & " true").exitCode == 0

suite "an AF_UNIX connect names the peer's socket file":
  test "control: the dialled socket's own file, as the host stats it":
    let run = monitored(@[client, pathA])
    check run.exitCode == 0
    let r = run.connectRecord(pathA)
    check detailToken(r.detail, PeerFileToken) == identity(pathA)
    check identity(pathA) != identity(pathB)
    # Read in this process's network namespace.
    check ("net:" & ownNetNs() & ",") in detailToken(r.detail, PeerFileNsToken)

  test "another socket bind-mounted at the dialled path: that socket's file":
    # The client's own mount namespace shows B's socket at A's path: the
    # record names the path dialled and the file reached, B's.
    require unshareWorks("-Urm")
    let run = monitored(@["unshare", "-Urm", "sh", "-c",
      "mount --bind " & quoteShell(pathB) & " " & quoteShell(pathA) &
      " && exec " & quoteShell(client) & " " & quoteShell(pathA)])
    check run.exitCode == 0
    let r = run.connectRecord(pathA)
    check detailToken(r.detail, PeerFileToken) == identity(pathB)
    check detailToken(r.detail, PeerFileToken) != identity(pathA)

  test "under a user namespace alone (as the engine isolates): still A":
    require unshareWorks("--map-current-user")
    let run = monitored(@["unshare", "--map-current-user", client, pathA])
    check run.exitCode == 0
    let r = run.connectRecord(pathA)
    check detailToken(r.detail, PeerFileToken) == identity(pathA)

  test "a client in another network namespace: unknown":
    # sock_diag answers only for sockets in the caller's network namespace;
    # the peer is not one of them, so nothing can be told.
    require unshareWorks("-Urn")
    let run = monitored(@["unshare", "-Urn", client, pathA])
    check run.exitCode == 0
    let r = run.connectRecord(pathA)
    check detailToken(r.detail, PeerFileToken) == PeerFileUnknown

  test "an abstract-namespace peer has no file: unknown":
    let run = monitored(@[client, abstractName])
    check run.exitCode == 0
    let r = run.connectRecord(abstractName)
    check detailToken(r.detail, PeerFileToken) == PeerFileUnknown

  test "sock_diag denied (seccomp): unknown, and the connect still recorded":
    let run = monitored(@[client, pathA, "seccomp"])
    check run.exitCode == 0
    let r = run.connectRecord(pathA)
    check detailToken(r.detail, PeerFileToken) == PeerFileUnknown

stopServers()
