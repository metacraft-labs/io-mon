## Linux: what a preloaded hook library calls for itself is recorded, once.
##
## The library behind the shim defines `open`, `connect`, `write` and
## `access`, each forwarding to `dlsym(RTLD_NEXT, name)`. Its own calls of
## them, and the ordinary calls it makes while one of its hooks serves the
## program, are recorded like the program's; the program's calls are recorded
## once, not twice; and no loss stands for the library.
##
## NO MOCKS. Real libraries and a real program built with `cc`, a real
## listener outside the tree, the real shim, `io-mon run` and dynamic loader.

import foreign_preload_isolation

import std/[nativesockets, net, os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
  unittest]

from std/posix import nil

import io_mon
import build_test_cli
import build_test_shim
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

# WHEN: "ctor", "main", "inside" (in the `access` hook), "nested" (in the
# `connect` hook, which the shim calls from inside its own). OPS: the calls, one
# letter each. `volatile` pointers keep a hardened compiler from using the
# checked variants, which the library does not define.
const hookSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef BY_HANDLE                            /* not by "next" */
#define FIND(name) dlsym(dlopen("libc.so.6", RTLD_NOLOAD | RTLD_LAZY), name)
#else
#define FIND(name) dlsym(RTLD_NEXT, name)
#endif
#define NEXT(name) ({ static __typeof__(&name) next; \
  if (!next) next = (__typeof__(&name))FIND(#name); \
  if (!next) _exit(98); next; })
#ifndef TAG
#define TAG 'a'
#endif
/* Which library served the program's call, in order; kept by the program. */
static void served(int tag) {
  char *order = (char *)dlsym(RTLD_DEFAULT, "hook_order");
  if (order) order[strlen(order)] = (char)tag;
}
static int is_env(const char *name, const char *value) {
  const char *want = getenv(name);
  return want && strcmp(want, value) == 0;
}
static __thread int depth;
static void enter(void) { if (depth++) _exit(97); }  /* called itself */
static void work(const char *when);

int open(const char *path, int flags, ...) {
  int mode = 0;
  if (flags & O_CREAT) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  if (is_env("PROGRAM_FILE", path)) {
    served(TAG);
    if (getenv("REDIRECT")) path = getenv("REDIRECT");
  }
  enter(); int fd = NEXT(open)(path, flags, mode); depth--;
  return fd;
}
ssize_t write(int fd, const void *data, size_t size) {
  enter(); ssize_t n = NEXT(write)(fd, data, size); depth--;
  return n;
}
int access(const char *path, int mode) {
  work("inside");
  return NEXT(access)(path, mode);
}
int connect(int fd, const struct sockaddr *to, socklen_t size) {
  static __thread int busy;
  if (!busy) { busy = 1; work("nested"); busy = 0; }
  if (to->sa_family == AF_UNIX &&
      is_env("PROGRAM_SOCKET", ((const struct sockaddr_un *)to)->sun_path))
    served(TAG - 'a' + 'A');
  enter(); int rc = NEXT(connect)(fd, to, size); depth--;
  return rc;
}

static int (*volatile own_open)(const char *, int, ...) = open;
static ssize_t (*volatile own_write)(int, const void *, size_t) = write;
static ssize_t (*volatile plain_read)(int, void *, size_t) = read;

static int reach(int fd, const char *variable) {
  struct sockaddr_un to;
  memset(&to, 0, sizeof to);
  to.sun_family = AF_UNIX;
  strncpy(to.sun_path, getenv(variable), sizeof to.sun_path - 1);
  return connect(fd, (struct sockaddr *)&to, sizeof to);
}
static int connected(const char *variable) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (reach(fd, variable) != 0) _exit(90);
  return fd;
}

static void work(const char *when) {
  const char *now = getenv("WHEN"), *ops = getenv("OPS");
  if (!now || !ops || strcmp(now, when) != 0) return;
  char buffer[64];
  for (; *ops; ++ops) {
    int fd;
    struct stat st;
    switch (*ops) {
    case 'o':                               /* its own open, libc's read */
      if ((fd = own_open(getenv("OWN_FILE"), O_RDONLY)) < 0) _exit(95);
      if (plain_read(fd, buffer, sizeof buffer) <= 0) _exit(94);
      close(fd);
      break;
    case 'w':                               /* its own open and write */
      fd = own_open(getenv("OWN_OUTPUT"), O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd < 0 || own_write(fd, "x", 1) != 1) _exit(93);
      close(fd);
      break;
    case 's':                               /* an ordinary stat */
      if (stat(getenv("OWN_FILE"), &st) != 0) _exit(92);
      break;
    case 'l':                               /* an ordinary readlink */
      if (readlink(getenv("OWN_LINK"), buffer, sizeof buffer) <= 0) _exit(91);
      break;
    case 'c':                               /* its own connect */
      close(connected("OWN_SOCKET"));
      break;
    case 'a':                               /* a peer that answers */
      fd = connected("ANSWERING");
      if (plain_read(fd, buffer, 1) != 1) _exit(84);
      close(fd);
      break;
    case 'u':                               /* the same, read from a dup */
      fd = connected("ANSWERING");
      if ((fd = dup(fd)) < 0 || plain_read(fd, buffer, 1) != 1) _exit(84);
      break;
    case 'p':                               /* the number, now an inherited pipe */
      fd = connected("OWN_SOCKET");
      close(fd);
      if (dup2(0, fd) != fd || plain_read(fd, buffer, 1) != 1) _exit(83);
      break;
    case 'q': {                             /* a socket whose connect failed */
      int pair[2];
      connected("OWN_SOCKET");
      if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) _exit(82);
      if (reach(pair[0], "OWN_SOCKET") == 0) _exit(81);
      if (send(pair[1], "x", 1, 0) != 1 || plain_read(pair[0], buffer, 1) != 1)
        _exit(80);
      break; }
    case 'd': {                             /* asks every loaded object */
      struct link_map *m = _r_debug.r_map;
      for (; m; m = m->l_next) {
        if (!m->l_name || !*m->l_name) continue;
        void *handle = dlopen(m->l_name, RTLD_NOLOAD | RTLD_LAZY);
        if (!handle) continue;
        (void)dlsym(handle, "hook_library_marker");
        dlclose(handle);
      }
      break; }
    }
  }
}
__attribute__((constructor)) static void start(void) { work("ctor"); }
void hook_library_work(void) { work("main"); }
"""

# PROGRAM_CALLS: the program opens, writes, stats and connects for itself.
# LATER: a library to load while the program runs, whose `hook_library_work`
# is called. ORDER: the libraries that must have served its open and connect.
const programSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

char hook_order[64];

int main(void) {
  void (*work)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "hook_library_work");
  if (work) work();
  if (getenv("LATER")) {
    void *later = dlopen(getenv("LATER"), RTLD_NOW | RTLD_LOCAL);
    work = later ? (void (*)(void))dlsym(later, "hook_library_work") : NULL;
    if (!work) return 89;
    work();
  }
  if (getenv("PROGRAM_CALLS")) {
    access(getenv("OWN_FILE"), R_OK);
    int fd = open(getenv("PROGRAM_FILE"), O_RDONLY);
    if (fd < 0) return 88;
    close(fd);
    fd = open(getenv("PROGRAM_OUTPUT"), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "x", 1) != 1) return 87;
    close(fd);
    struct sockaddr_un to;
    memset(&to, 0, sizeof to);
    to.sun_family = AF_UNIX;
    strncpy(to.sun_path, getenv("PROGRAM_SOCKET"), sizeof to.sun_path - 1);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (connect(fd, (struct sockaddr *)&to, sizeof to) != 0) return 86;
    close(fd);
  }
  if (getenv("ORDER") && strcmp(getenv("ORDER"), hook_order) != 0) return 85;
  return 0;
}
"""

# Forwards the functions that start and end processes, and opens a file of its
# own where the shim's state is changing: in the child before `fork` returns
# there, and before the image is left.
const processHookSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>
#define NEXT(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))
static void own(const char *variable) {
  int fd = open(getenv(variable), O_RDONLY);
  if (fd < 0) _Exit(96);
  close(fd);
}
pid_t fork(void) {
  pid_t child = NEXT(fork)();
  if (child == 0) own("IN_FORK");
  return child;
}
int execve(const char *path, char *const argv[], char *const envp[]) {
  own("IN_EXEC");
  return NEXT(execve)(path, argv, envp);
}
pid_t waitpid(pid_t child, int *status, int options) {
  return NEXT(waitpid)(child, status, options);
}
void _exit(int status) {
  own("IN_EXIT");
  NEXT(_exit)(status);
  abort();
}
"""

const processProgramSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static void use(const char *variable) {
  int fd = open(getenv(variable), O_RDONLY);
  if (fd < 0) _Exit(95);
  close(fd);
}
int main(int argc, char **argv) {
  if (argc > 1) { use("IN_IMAGE"); _exit(0); }
  char *again[] = {argv[0], "again", NULL};
  int status;
  pid_t child = fork();
  if (child == 0) {
    use("IN_CHILD");
    execve(argv[0], again, environ);
    _Exit(94);
  }
  if (waitpid(child, &status, 0) != child || status != 0) return 93;
  return 0;
}
"""

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil;
         input = ""): tuple[output: string; code: int] =
  ## Bounded: a hook that calls itself must fail the test, not hang it.
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  if input.len > 0:
    p.inputStream.write(input)
    p.inputStream.flush()
  var code = p.waitForExit(120_000)
  if code == -1 and p.running:
    p.kill()
    discard p.waitForExit()
  let output = p.outputStream.readAll()
  p.close()
  (output, code)

proc answer(work: tuple[listener: SocketHandle; connections: int]) {.thread.} =
  for _ in 1 .. work.connections:
    let peer = posix.accept(work.listener, nil, nil)
    if peer.cint >= 0:
      discard posix.write(peer.cint, cstring("x"), 1)
      discard posix.close(peer.cint)

suite "io-mon Linux: a hook library's own calls are recorded":
  let work = createTempDir("io-mon-hook-calls-", "")
  let cc = getEnv("CC", "cc")
  let hookLib = work / "libhook.so"
  let secondLib = work / "libsecond.so"
  let handleLib = work / "libhandle.so"
  let program = work / "program"
  let ownFile = work / "own-input.txt"
  let ownOutput = work / "own-output.txt"
  let ownLink = work / "own-link"
  let ownSocket = work / "own.sock"
  let programFile = work / "program-input.txt"
  let programOutput = work / "program-output.txt"
  let programSocket = work / "program.sock"
  writeFile(work / "hook.c", hookSource)
  writeFile(work / "program.c", programSource)
  writeFile(ownFile, "read by the library\n")
  writeFile(programFile, "read by the program\n")
  createSymlink(ownFile, ownLink)
  let shared = @["-shared", "-fPIC", "-Wl,-Bsymbolic", work / "hook.c", "-ldl"]
  for args in [shared & @["-o", hookLib],
      shared & @["-DTAG='b'", "-o", secondLib],
      shared & @["-DBY_HANDLE", "-o", handleLib],
      @["-rdynamic", work / "program.c", "-o", program, "-ldl"]]:
    let built = run(cc, args)
    checkpoint(built.output)
    require built.code == 0

  # In this process, outside the monitored tree; the backlog completes them.
  var listeners: seq[Socket]
  for path in [ownSocket, programSocket]:
    let listener = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_NONE)
    listener.bindUnix(path)
    listener.listen()
    listeners.add listener

  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = buildTestCli(repoRoot)

  proc capture(whenCalled, ops: string; programCalls = false;
               later = false; preload = hookLib;
               extra: openArray[(string, string)] = []): MonitorDepFile =
    let depfile = work / "capture.iomon"
    removeFile(depfile)
    let env = unmonitoredEnv()
    for (key, value) in {"WHEN": whenCalled, "OPS": ops, "OWN_FILE": ownFile,
        "OWN_OUTPUT": ownOutput, "OWN_LINK": ownLink, "OWN_SOCKET": ownSocket,
        "PROGRAM_FILE": programFile, "PROGRAM_OUTPUT": programOutput,
        "PROGRAM_SOCKET": programSocket, "REPRO_MONITOR_SHIM_LIB": shimLib}:
      env[key] = value
    if later: env["LATER"] = hookLib else: env["LD_PRELOAD"] = preload
    for (key, value) in extra: env[key] = value
    if programCalls: env["PROGRAM_CALLS"] = "1"
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", program], env,
      input = "for io-mon and the program")
    doAssert ran.code == 0, "exit " & $ran.code & "\n" & ran.output
    result = readMonitorDepFile(depfile)
    for r in result.records:
      if r.kind == mrEventLoss or r.path.startsWith(work):
        checkpoint($r.kind & " " & r.path & " " & r.detail)

  proc count(dep: MonitorDepFile; kind: MonitorRecordKind; path: string): int =
    dep.records.countIt(it.kind == kind and it.path == path)
  proc losses(dep: MonitorDepFile): int =
    dep.records.countIt(it.kind == mrEventLoss)

  test "the program's calls through the library are recorded once":
    let dep = capture("never", "", programCalls = true)
    check dep.count(mrFileOpen, programFile) == 1
    check dep.count(mrFileWrite, programOutput) >= 1
    check dep.count(mrIpcConnect, programSocket) == 1
    check dep.count(mrPathProbe, ownFile) == 1
    # Of itself the library is no loss. The connection's peer is one.
    check not dep.records.anyIt(it.kind == mrEventLoss and hookLib in it.detail)

  for whenCalled in ["main", "ctor", "inside", "nested"]:
    let programCalls = whenCalled in ["inside", "nested"]
    test "files the library uses are recorded: " & whenCalled:
      let dep = capture(whenCalled, "owsl", programCalls)
      check dep.count(mrFileOpen, ownFile) == 1
      check dep.count(mrFileWrite, ownOutput) >= 1
      check dep.records.anyIt(it.kind == mrPathProbe and it.path == ownLink)
      if programCalls:
        check dep.count(mrFileOpen, programFile) == 1
        check dep.count(mrIpcConnect, programSocket) == 1
      else:
        check dep.losses == 0
        check dep.completeness == mcComplete

    test "a connection the library makes is recorded once: " & whenCalled:
      let dep = capture(whenCalled, "c", programCalls)
      check dep.count(mrIpcConnect, ownSocket) == 1
      if programCalls:
        check dep.count(mrIpcConnect, programSocket) == 1
      check dep.completeness == mcIncomplete          # its peer is outside
      check not dep.records.anyIt(it.kind == mrEventLoss and
        ("hooks were armed" in it.detail or hookLib in it.detail))

  for (whenCalled, ops, name) in [("main", "a", "main"), ("ctor", "a", "ctor"),
                                  ("ctor", "u", "ctor, through a dup")]:
    test "the answer of a peer it connected to is no loss: " & name:
      # Bytes sent before the peer accepts wait in the connection, so the
      # listener answers from a thread of this process.
      let path = work / ("answering-" & whenCalled & ops)
      let answering = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_NONE)
      answering.bindUnix(path)
      answering.listen()
      # The library is loaded into `io-mon` as well, and its constructor runs
      # there.
      var thread: Thread[tuple[listener: SocketHandle; connections: int]]
      createThread(thread, answer,
        (answering.getFd(), if whenCalled == "ctor": 2 else: 1))
      let dep = capture(whenCalled, ops, extra = {"ANSWERING": path})
      joinThread(thread)
      answering.close()
      check dep.count(mrIpcConnect, path) == 1
      check dep.losses == 1                          # its peer is outside
      check dep.records.allIt(it.kind != mrEventLoss or
        "ipc peer outside monitored tree" in it.detail)

  for (ops, name) in {
      "p": "an inherited pipe on the number of a socket it connected",
      "q": "a socket it could not connect, beside one that it could"}:
    test "what its constructor reads from " & name & " is a loss":
      # Before the hooks are armed, so there is no record of the descriptor.
      let dep = capture("ctor", ops)
      check dep.count(mrIpcConnect, ownSocket) == 1
      check dep.records.countIt(it.kind == mrEventLoss and
        "before arming unsupported nr=" in it.detail) == 1
      check dep.completeness == mcIncomplete

  test "asking for every loaded object from the constructor is no loss":
    let dep = capture("ctor", "d")
    check dep.losses == 0
    check dep.completeness == mcComplete

  test "a library loaded while the program runs: its own calls are recorded":
    let dep = capture("main", "oc", later = true)
    check dep.count(mrFileOpen, ownFile) == 1
    check dep.count(mrIpcConnect, ownSocket) == 1

  test "a hook that opens another path: the file really opened is recorded":
    let dep = capture("never", "", programCalls = true,
      extra = {"REDIRECT": ownFile})
    check dep.count(mrFileOpen, ownFile) == 1

  test "two hook libraries in a row: both serve the call, one record":
    let dep = capture("main", "oc", programCalls = true,
      preload = hookLib & ":" & secondLib, extra = {"ORDER": "abAB"})
    check dep.count(mrFileOpen, programFile) == 1
    check dep.count(mrIpcConnect, programSocket) == 1
    check dep.count(mrFileOpen, ownFile) == 1
    check dep.count(mrIpcConnect, ownSocket) == 1
    check not dep.records.anyIt(it.kind == mrEventLoss and
      (hookLib in it.detail or secondLib in it.detail))

  test "a library that forwards fork, execve, waitpid and _exit":
    let lib = work / "libprocess.so"
    let forking = work / "forking"
    writeFile(work / "process-hook.c", processHookSource)
    writeFile(work / "forking.c", processProgramSource)
    for args in [@["-shared", "-fPIC", work / "process-hook.c", "-o", lib,
        "-ldl"], @[work / "forking.c", "-o", forking]]:
      let built = run(cc, args)
      checkpoint(built.output)
      require built.code == 0
    let env = unmonitoredEnv()
    let names = ["IN_FORK", "IN_CHILD", "IN_EXEC", "IN_IMAGE", "IN_EXIT"]
    for name in names:
      writeFile(work / name, name)
      env[name] = work / name
    env["LD_PRELOAD"] = lib
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let depfile = work / "process.iomon"
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", forking], env)
    checkpoint(ran.output)
    require ran.code == 0
    let dep = readMonitorDepFile(depfile)
    for r in dep.records:
      if r.kind in {mrEventLoss, mrProcessStart, mrProcessSpawn, mrProcessExec} or
          r.path.startsWith(work):
        checkpoint($r.kind & " " & $r.osPid & " " & r.path & " " & r.detail)
    for name in names:
      check dep.count(mrFileOpen, work / name) == 1
    check dep.losses == 0
    check dep.completeness == mcComplete

  test "a library that did not ask for the next definition: recorded or a loss":
    let dep = capture("main", "o", preload = handleLib)
    check dep.count(mrFileOpen, ownFile) == 1 or
      dep.records.anyIt(it.kind == mrEventLoss and handleLib in it.detail)

  for listener in listeners: listener.close()
  removeDir(work)
