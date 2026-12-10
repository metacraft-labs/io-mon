## Linux: each descriptor of a captured root's pipes has one owner in the
## hosting process, which closes it exactly once, whatever else the host does
## at the same time.
##
## `tests/posix/test_io_mon_capture_stdio_host.nim` reads what the capture
## leaves in the host. This file needs a closer look at three libc calls the
## host makes, so it wraps them in THIS test program: each wrapper below is
## compiled into the program and forwards to libc (`dlsym(RTLD_NEXT)`). The
## shim, the spawn and the merge are the real ones (NO MOCKS).
##
##   * `close` counts the closes of a descriptor that was not open (EBADF).
##     The host used to let `osproc.close` close the captured pipe's read end,
##     and `osproc` closes it once as stdout and once more as stderr, since
##     `poStdErrToStdOut` makes them one descriptor. The second close failed,
##     or, when another thread had been given the same number in between,
##     closed that thread's descriptor.
##   * `fdopen` fails while armed. The host ended the root's standard input by
##     closing an `fdopen`ed stream, and ignored a failure to create it. When
##     `fdopen` failed, the host kept the write end open, and a root that read
##     its standard input waited for an end of file that never came.
##   * `posix_spawnp` holds the next spawn, once, at the point where `osproc`
##     has created the captured root's pipes and not spawned it yet, while a
##     second thread starts another monitor. `osproc` creates those pipes
##     without close-on-exec, and the host marks or closes its ends only
##     after the spawn. Without a lock over that window, the second monitor's
##     root inherited both pipes, and kept the first root's standard input
##     open for as long as it ran.

import foreign_preload_isolation

import std/[algorithm, atomics, os, posix, sequtils, strutils, typedthreads,
            unittest]

import io_mon
import build_test_shim

{.localPassC: "-D_GNU_SOURCE".}
{.passL: "-ldl".}

{.emit: """/*INCLUDESECTION*/
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
""".}

{.emit: """
static int iomon_test_counting_ebadf;
static int iomon_test_ebadf_seen;
static int iomon_test_failing_fdopen;
static int iomon_test_fdopen_failed;
static int iomon_test_hold_armed;
static int iomon_test_held;
static int iomon_test_peer_spawned;

int close(int fd) {
  static int (*real_close)(int);
  if (real_close == NULL)
    real_close = (int (*)(int))dlsym(RTLD_NEXT, "close");
  int result = real_close(fd);
  if (result != 0 && errno == EBADF && fd >= 0 &&
      __atomic_load_n(&iomon_test_counting_ebadf, __ATOMIC_SEQ_CST))
    __atomic_add_fetch(&iomon_test_ebadf_seen, 1, __ATOMIC_SEQ_CST);
  return result;
}

FILE *fdopen(int fd, const char *mode) {
  static FILE *(*real_fdopen)(int, const char *);
  if (real_fdopen == NULL)
    real_fdopen = (FILE *(*)(int, const char *))dlsym(RTLD_NEXT, "fdopen");
  if (__atomic_load_n(&iomon_test_failing_fdopen, __ATOMIC_SEQ_CST)) {
    __atomic_add_fetch(&iomon_test_fdopen_failed, 1, __ATOMIC_SEQ_CST);
    errno = ENOMEM;
    return NULL;
  }
  return real_fdopen(fd, mode);
}

typedef int (*iomon_test_spawnp_fn)(pid_t *, const char *,
                                    const posix_spawn_file_actions_t *,
                                    const posix_spawnattr_t *,
                                    char *const[], char *const[]);

int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *actions,
                 const posix_spawnattr_t *attrs,
                 char *const argv[], char *const envp[]) {
  static iomon_test_spawnp_fn real_spawnp;
  if (real_spawnp == NULL)
    real_spawnp = (iomon_test_spawnp_fn)dlsym(RTLD_NEXT, "posix_spawnp");
  if (__atomic_exchange_n(&iomon_test_hold_armed, 0, __ATOMIC_SEQ_CST)) {
    __atomic_store_n(&iomon_test_held, 1, __ATOMIC_SEQ_CST);
    /* Up to 3 s: far longer than another monitor takes to reach its own
       spawn, which it does at once unless something stops it. */
    for (int i = 0; i < 300 &&
         !__atomic_load_n(&iomon_test_peer_spawned, __ATOMIC_SEQ_CST); i++) {
      struct timespec pause = {0, 10 * 1000 * 1000};
      nanosleep(&pause, NULL);
    }
  }
  return real_spawnp(pid, file, actions, attrs, argv, envp);
}

void iomon_test_count_ebadf(int on) {
  __atomic_store_n(&iomon_test_counting_ebadf, on, __ATOMIC_SEQ_CST);
}
int iomon_test_ebadf_count(void) {
  return __atomic_load_n(&iomon_test_ebadf_seen, __ATOMIC_SEQ_CST);
}
void iomon_test_fail_fdopen(int on) {
  __atomic_store_n(&iomon_test_failing_fdopen, on, __ATOMIC_SEQ_CST);
}
int iomon_test_fdopen_failures(void) {
  return __atomic_load_n(&iomon_test_fdopen_failed, __ATOMIC_SEQ_CST);
}
void iomon_test_hold_next_spawn(void) {
  __atomic_store_n(&iomon_test_held, 0, __ATOMIC_SEQ_CST);
  __atomic_store_n(&iomon_test_peer_spawned, 0, __ATOMIC_SEQ_CST);
  __atomic_store_n(&iomon_test_hold_armed, 1, __ATOMIC_SEQ_CST);
}
int iomon_test_spawn_held(void) {
  return __atomic_load_n(&iomon_test_held, __ATOMIC_SEQ_CST);
}
void iomon_test_mark_peer_spawned(void) {
  __atomic_store_n(&iomon_test_peer_spawned, 1, __ATOMIC_SEQ_CST);
}
""".}

proc countEbadf(on: cint) {.importc: "iomon_test_count_ebadf", cdecl.}
proc ebadfCount(): cint {.importc: "iomon_test_ebadf_count", cdecl.}
proc failFdopen(on: cint) {.importc: "iomon_test_fail_fdopen", cdecl.}
proc fdopenFailures(): cint {.importc: "iomon_test_fdopen_failures", cdecl.}
proc holdNextSpawn() {.importc: "iomon_test_hold_next_spawn", cdecl.}
proc spawnHeld(): cint {.importc: "iomon_test_spawn_held", cdecl.}
proc markPeerSpawned() {.importc: "iomon_test_mark_peer_spawned", cdecl.}

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

proc openDescriptors(): seq[cint] =
  ## The descriptors this process holds.
  var listed: seq[cint]
  for kind, path in walkDir("/proc/self/fd"):
    try:
      listed.add cint(parseInt(path.extractFilename))
    except ValueError:
      discard
  for fd in listed:
    if fcntl(fd, F_GETFD) != -1:
      result.add fd
  result.sort()

proc linkOf(path: string): string =
  try: expandSymlink(path)
  except OSError: ""

proc captureRequest(work, name: string; command: seq[string];
                    capturePath = ""): FsSnoopRequest =
  result.command = command
  result.depFilePath = work / (name & ".iomon")
  result.streamMode = fsoNone
  result.captureChildStdio = true
  result.captureStdioPath = capturePath

var peerRoot: Atomic[int]
  ## The second monitor's root pid; -1 when it could not be started.
var peerRelease: Atomic[bool]

proc peerMonitor(work: string) {.thread.} =
  ## The second monitor: started as soon as the first one's spawn is held.
  {.cast(gcsafe).}:
    var waited = 0
    while spawnHeld() == 0 and waited < 10_000:
      sleep(5)
      waited += 5
    var request: FsSnoopRequest
    request.command = @["/bin/sh", "-c", "sleep 30"]
    request.depFilePath = work / "peer.iomon"
    request.streamMode = fsoNone
    try:
      var handle = startMonitor(request)
      peerRoot.store(int(rootPid(handle)))
      markPeerSpawned()
      while not peerRelease.load():
        sleep(5)
      discard posix.kill(Pid(rootPid(handle)), SIGKILL)
      discard finishMonitor(handle)
    except CatchableError:
      peerRoot.store(-1)
      markPeerSpawned()

suite "a captured root's pipe descriptors have one owner in the host":
  let work = getTempDir() / ("io-mon-capture-fd-ownership-" &
    $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let shimLib = buildPrivateLinuxShim(repoRoot)
  require fileExists(shimLib)
  putEnv("REPRO_MONITOR_SHIM_LIB", shimLib)

  test "a captured run closes no descriptor that is not open":
    countEbadf(1)
    let res = runMonitored(captureRequest(work, "closes",
      @["/bin/sh", "-c", "echo closed-once"], work / "closes.txt"))
    countEbadf(0)
    checkpoint("closes of a descriptor that was not open: " & $ebadfCount())
    check res.exitCode == 0
    check readFile(work / "closes.txt") == "closed-once\n"
    check ebadfCount() == 0

  test "the host keeps no end of the root's standard input, even when fdopen fails":
    let before = openDescriptors()
    failFdopen(1)
    var handle = startMonitor(captureRequest(work, "stdin",
      @["/bin/sh", "-c", "sleep 30"], work / "stdin.txt"))
    failFdopen(0)
    let root = int(rootPid(handle))
    let rootStdin = linkOf("/proc/" & $root & "/fd/0")
    let held = openDescriptors().filterIt(it notin before and
      linkOf("/proc/self/fd/" & $it) == rootStdin)
    checkpoint("the root's standard input: " & rootStdin &
      "; fdopen failures: " & $fdopenFailures())
    checkpoint("the host's descriptors of it: " & $held)
    check rootStdin.startsWith("pipe:")
    check held.len == 0
    discard posix.kill(Pid(root), SIGKILL)
    discard finishMonitor(handle)

  test "a monitor started while a captured root is being spawned does not inherit its pipes":
    peerRoot.store(0)
    peerRelease.store(false)
    holdNextSpawn()
    var peer: Thread[string]
    createThread(peer, peerMonitor, work)
    var handle = startMonitor(captureRequest(work, "held",
      @["/bin/sh", "-c", "sleep 30"], work / "held.txt"))
    var waited = 0
    while peerRoot.load() == 0 and waited < 20_000:
      sleep(5)
      waited += 5
    let root = int(rootPid(handle))
    let peerPid = peerRoot.load()
    var rootPipes: seq[string]
    for fd in 0 .. 2:
      let target = linkOf("/proc/" & $root & "/fd/" & $fd)
      if target.startsWith("pipe:"):
        rootPipes.add target
    var inherited: seq[string]
    if peerPid > 0:
      for kind, path in walkDir("/proc/" & $peerPid & "/fd"):
        let target = linkOf(path)
        if target in rootPipes:
          inherited.add path.extractFilename & " -> " & target
    checkpoint("the spawn was held: " & $spawnHeld() & "; the captured " &
      "root's pipes: " & $rootPipes)
    checkpoint("the other monitor's root " & $peerPid & " holds: " &
      $inherited)
    check spawnHeld() == 1
    check rootPipes.len == 3
    check peerPid > 0
    check inherited.len == 0
    peerRelease.store(true)
    joinThread(peer)
    discard posix.kill(Pid(root), SIGKILL)
    discard finishMonitor(handle)

  removeDir(work)
