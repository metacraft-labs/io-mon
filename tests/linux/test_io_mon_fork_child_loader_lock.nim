## Linux: a fork child made while another thread held the loader's lock ends
## under the monitor as it does without it.
##
## glibc's fork() leaves the lock that dl_iterate_phdr(3) takes as it was. When
## another thread held it, nobody in the child releases it, and a shim that asks
## the loader for its list there waits for ever. The shim does not ask then, and
## says so: the scan it did not make is an event loss, and the capture is
## incomplete. A child forked while the lock was free is scanned as always and
## its capture is complete.
##
## NO MOCKS. A real program built with `cc`, the real shim, `io-mon run` and
## dynamic loader. The program's own alarm ends a child that hangs.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
  unittest]

import io_mon
import build_test_cli
import build_test_shim
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir

const programSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int stop, held;
static int hold(struct dl_phdr_info *info, size_t size, void *data) {
  held = 1;
  while (!stop) usleep(1000);
  return 1;
}
static void *holder(void *unused) { dl_iterate_phdr(hold, NULL); return unused; }
static void *nothing(void *unused) { return unused; }
/* The loader's lock, found as the one mutex this thread holds in a callback. */
static volatile int *words, *lock;
static size_t count;
static int visit(struct dl_phdr_info *info, size_t size, void *data) {
  for (size_t i = 0; i + 2 < count; i += 2)
    if (words[i] && words[i + 1] == 1 && words[i + 2] == gettid())
      lock = words + i;
  return 1;
}
static void *release(void *unused) {
  sleep(2);
  __atomic_store_n(lock, 0, __ATOMIC_SEQ_CST);
  syscall(SYS_futex, lock, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
  return unused;
}
/* A thread of the child stands between taking the lock and writing its id. The
 * child opens a library that is not loaded and that only its own search list
 * names; the loader waits for that thread and then opens it. */
static int paused_owner(void) {
  Dl_info info;
  const ElfW(Sym) *symbol = NULL;
  pthread_t thread;
  words = dlsym(RTLD_DEFAULT, "_rtld_global");
  if (!words || !dladdr1((void *)words, &info, (void **)&symbol,
                         RTLD_DL_SYMENT) || !symbol)
    return 85;
  count = symbol->st_size / sizeof(int);
  dl_iterate_phdr(visit, NULL);
  if (!lock || lock[0] || lock[2]) return 86;
  __atomic_store_n(lock, 1, __ATOMIC_SEQ_CST);
  if (pthread_create(&thread, NULL, release, NULL) != 0) return 87;
  void *library = dlopen("libonlyhere.so", RTLD_NOW);
  pthread_join(thread, NULL);
  return library && dlsym(library, "only_here") ? 0 : 88;
}
/* how: "held" or "free"; what the child does before it ends: "exit",
 * "threads", "open", "paused", or "no-load": the parent loads nothing. */
int main(int argc, char **argv) {
  pthread_t thread;
  const int hold_it = strcmp(argv[1], "held") == 0;
  if (strcmp(argv[2], "no-load") != 0 && !dlopen("libm.so.6", RTLD_NOW))
    return 80;
  if (hold_it) {
    pthread_create(&thread, NULL, holder, NULL);
    while (!held) usleep(1000);
  }
  pid_t child = fork();
  if (child == 0) {
    alarm(20);
    int file = open(argv[3], O_RDONLY);
    if (file < 0) _exit(81);
    close(file);
    if (strcmp(argv[2], "threads") == 0) {
      pthread_t other;
      if (pthread_create(&other, NULL, nothing, NULL) != 0) _exit(82);
      pthread_join(other, NULL);
    }
    if (strcmp(argv[2], "open") == 0) {
      void *library = dlopen("libm.so.6", RTLD_NOW);
      if (!library || !dlsym(library, "cos")) _exit(83);
      dlclose(library);
    }
    if (strcmp(argv[2], "paused") == 0) _exit(paused_owner());
    _exit(0);
  }
  int status = -1;
  waitpid(child, &status, 0);
  stop = 1;
  if (hold_it) pthread_join(thread, NULL);
  if (WIFSIGNALED(status)) return 84;
  return WEXITSTATUS(status);
}
"""

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

suite "io-mon Linux: a fork child and the loader's lock":
  let work = createTempDir("io-mon-fork-lock-", "")
  let program = work / "program"
  let childFile = work / "child-input.txt"
  writeFile(childFile, "read by the child\n")
  writeFile(work / "program.c", programSource)
  createDir(work / "own")
  writeFile(work / "only.c", "int only_here(void) { return 1; }\n")
  for args in [@["-shared", "-fPIC", work / "only.c", "-o",
        work / "own" / "libonlyhere.so"],
      @[work / "program.c", "-o", program, "-ldl", "-lpthread",
        "-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/own"]]:
    let built = run(getEnv("CC", "cc"), args)
    doAssert built.code == 0, built.output
  let snoopBin = buildTestCli(repoRoot)
  let shimLib = buildPrivateLinuxShim(repoRoot)
  # As on a kernel without MADV_WIPEONFORK (before Linux 4.14).
  let fallbackShim = buildPrivateLinuxShimWithFlags(repoRoot,
    ["-d:ioMonUnseenForkFallbackTest"])

  proc capture(how, what: string; shimLib = shimLib): tuple[code: int; dep: MonitorDepFile] =
    let depfile = work / "capture.iomon"
    removeFile(depfile)
    let env = unmonitoredEnv()
    let plain = run(program, @[how, what, childFile], env)
    doAssert plain.code == 0, "unmonitored: " & $plain.code & plain.output
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", program, how,
      what, childFile], env)
    checkpoint("exit " & $ran.code & "\n" & ran.output)
    (ran.code, readMonitorDepFile(depfile))

  proc losses(dep: MonitorDepFile): seq[string] =
    dep.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail)

  for what in ["exit", "threads", "open"]:
    test "the lock held at the fork, the child's work: " & what:
      let (code, dep) = capture("held", what)
      checkpoint(dep.losses.join("\n"))
      check code == 0
      check dep.records.anyIt(it.kind == mrFileOpen and it.path == childFile)
      check dep.losses.anyIt("library-load scan not made" in it and
        "(shutdown)" in it)
      check dep.completeness == mcIncomplete

    test "the lock free at the fork, the child's work: " & what:
      let (code, dep) = capture("free", what)
      checkpoint(dep.losses.join("\n"))
      check code == 0
      check dep.records.anyIt(it.kind == mrFileOpen and it.path == childFile)
      check dep.losses.len == 0
      check dep.completeness == mcComplete

  test "the lock taken and no owner seen: a library is not said to be loaded":
    let (code, dep) = capture("free", "paused")
    checkpoint(dep.losses.join("\n"))
    check code == 0
    check dep.losses.anyIt("library-load scan not made" in it)
    check dep.completeness == mcIncomplete

  test "a fork before the first scan: the child does not search for the lock":
    let unscanned = buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonNoStartupLibraryScanTest"])
    let (code, dep) = capture("held", "no-load", unscanned)
    checkpoint(dep.losses.join("\n"))
    check code == 0
    check dep.losses.anyIt("library-load scan not made" in it and
      "(shutdown)" in it)
    check dep.completeness == mcIncomplete

  test "a kernel that cannot mark a fork's copy: the same answers":
    let (heldCode, held) = capture("held", "exit", fallbackShim)
    check heldCode == 0
    check held.losses.anyIt("library-load scan not made" in it)
    check held.completeness == mcIncomplete
    let (freeCode, free) = capture("free", "exit", fallbackShim)
    checkpoint(free.losses.join("\n"))
    check freeCode == 0
    check free.losses.len == 0
    check free.completeness == mcComplete

  removeDir(work)
