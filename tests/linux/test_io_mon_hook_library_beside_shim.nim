## Linux: a hook library preloaded behind the shim is reported.
##
## A start-up library behind the shim that defines a function the shim hooks
## and cannot follow through such a library is reported as one event loss that
## names it, and the capture is incomplete. One that defines only functions the
## shim follows (test_io_mon_hook_library_calls_recorded.nim) is no loss. The
## shim's list of those functions is every function it exports, less the
## exceptions named below with their reasons: a new hook has to be put in one
## of the two.
##
## NO MOCKS. Real libraries built with `cc`, the real shim, `io-mon run` and
## dynamic loader. The exported functions are read from the built shim.

import foreign_preload_isolation

import std/[os, osproc, sequtils, sets, streams, strtabs, strutils, tempfiles,
  unittest]

import io_mon
import build_test_cli
import build_test_shim
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const exceptions = [
  # Signal masks, handlers, saved contexts and the waits that take a mask are
  # hooked to keep the shim's own signal working. They record nothing.
  "__longjmp_chk", "__ppoll_chk", "__sigaction", "__sigsetjmp",
  "__xpg_sigpause", "_longjmp", "bsd_signal", "epoll_pwait", "epoll_pwait2",
  "getcontext", "longjmp", "posix_spawnattr_setsigmask", "ppoll", "pselect",
  "pthread_attr_getsigmask_np", "pthread_attr_setsigmask_np",
  "pthread_sigmask", "setcontext", "setjmp", "sigaction", "sigandset",
  "sigblock", "sigdelset", "sigemptyset", "sigfillset", "siggetmask",
  "sighold", "sigignore", "siginterrupt", "sigisemptyset", "sigismember",
  "siglongjmp", "signal", "sigorset", "sigpause", "sigpending",
  "sigprocmask", "sigrelse", "sigset", "sigsetmask", "sigsuspend",
  "sigtimedwait", "sigwait", "sigwaitinfo", "swapcontext",
  # Thread and program start: they record nothing either.
  "__libc_start_main", "pthread_attr_destroy", "pthread_attr_init",
  "pthread_create",
  # Hooked to learn of a seccomp filter before it is in place: no record.
  "prctl",
  # A library that defines these (libbsd) does not forward them, and the seed
  # it draws comes through getrandom or getentropy, which are on the list.
  "arc4random", "arc4random_buf", "arc4random_uniform"]

# Exported by a 32-bit shim only.
const only32Bit = ["__clock_gettime64", "__fstatat64_time64",
  "__glob64_time64", "__lstat64_time64", "__stat64_time64", "__time64"]

const forward = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <stdint.h>
#ifdef HOOK_ACCESS
int access(const char *path, int mode) {
  return ((int (*)(const char *, int))dlsym(RTLD_NEXT, "access"))(path, mode);
}
#endif
#ifdef HOOK_RENAME
int rename(const char *from, const char *to) {
  return ((int (*)(const char *, const char *))dlsym(RTLD_NEXT, "rename"))(
    from, to);
}
#endif
#ifdef HOOK_UNLINK
int unlink(const char *path) {
  return ((int (*)(const char *))dlsym(RTLD_NEXT, "unlink"))(path);
}
#endif
#ifdef HOOK_ARC4RANDOM
uint32_t arc4random(void) { return 4; }
#endif
int beside_the_shim(void) { return 0; }
"""

const programSource = """
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
  int fd = open(getenv("INPUT"), O_RDONLY);
  if (fd < 0) return 90;
  return close(fd);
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

suite "io-mon Linux: a hook library beside the shim":
  let work = createTempDir("io-mon-hook-library-", "")
  let cc = getEnv("CC", "cc")
  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = buildTestCli(repoRoot)
  let input = work / "input.txt"
  let program = work / "program"
  writeFile(input, "input\n")
  writeFile(work / "hook.c", forward)
  writeFile(work / "program.c", programSource)

  proc compile(args: varargs[string]) =
    let built = run(cc, @args)
    doAssert built.code == 0, built.output

  compile(work / "program.c", "-o", program)

  proc library(name: string; defines: varargs[string]): string =
    result = work / ("lib" & name & ".so")
    compile(@["-shared", "-fPIC"] & defines.mapIt("-D" & it) &
      @[work / "hook.c", "-o", result, "-ldl"])

  proc losses(preload: string): tuple[complete: bool; losses: seq[string]] =
    let depfile = work / "capture.iomon"
    removeFile(depfile)
    let env = unmonitoredEnv()
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    env["INPUT"] = input
    if preload.len > 0: env["LD_PRELOAD"] = preload
    let ran = run(snoopBin, @["run", "--depfile", depfile, "--", program], env)
    doAssert ran.code == 0, "exit " & $ran.code & "\n" & ran.output
    let dep = readMonitorDepFile(depfile)
    doAssert dep.records.anyIt(it.kind == mrFileOpen and it.path == input)
    result.complete = dep.completeness == mcComplete
    for r in dep.records:
      if r.kind == mrEventLoss: result.losses.add r.detail
    checkpoint(preload & ": " & $result)

  proc names(loss, library, function: string): bool =
    ("hook library behind the shim: " & library & " defines " & function &
      " ") in loss

  test "the list is what the shim exports, less the named exceptions":
    let nm = findExe("nm")
    require nm.len > 0
    let symbols = run(nm, @["-D", "--defined-only", shimLib])
    require symbols.code == 0
    var exported: HashSet[string]
    for line in symbols.output.splitLines:
      let fields = line.splitWhitespace
      if fields.len != 3 or fields[1] notin ["T", "W", "i"]: continue
      let name = fields[2].split('@')[0]
      # The shim's own interface, which no other library defines.
      if name.startsWith("repro_") or name.startsWith("ct_") or
          name.startsWith("stackable_") or name in ["_init", "_fini"]: continue
      exported.incl name
    check exported.len > 100

    let source = readFile(repoRoot / "src/io_mon/shim/linux_preload.nim")
    let start = source.find("repro_linux_evidence_functions[][24] = {")
    require start >= 0
    var listed: seq[string]
    for part in source[start ..< source.find("};", start)].split('"'):
      if part.len > 0 and part.allCharsInSet(IdentChars): listed.add part
    check listed.len == listed.toHashSet.len

    var expected = exported - exceptions.toHashSet
    when sizeof(pointer) == 8: expected = expected + only32Bit.toHashSet
    check expected - listed.toHashSet == initHashSet[string]()
    check listed.toHashSet - expected == initHashSet[string]()
    check exceptions.toHashSet - exported == initHashSet[string]()

  test "a library that hooks what the shim cannot follow is one loss, naming it":
    for (name, define, function) in [("rename", "HOOK_RENAME", "rename"),
                                     ("unlink", "HOOK_UNLINK", "unlink")]:
      let lib = library(name, define)
      let got = losses(lib)
      check not got.complete
      check got.losses.len == 1
      check got.losses.allIt(it.names(lib, function))

  test "a library that defines two is one loss, and two libraries are two":
    let both = library("both", "HOOK_RENAME", "HOOK_UNLINK")
    check losses(both).losses.len == 1
    let one = library("rename", "HOOK_RENAME")
    let got = losses(both & ":" & one)
    check got.losses.len == 2
    check got.losses.anyIt("behind the shim: " & both & " " in it)
    check got.losses.anyIt("behind the shim: " & one & " " in it)

  test "a function it cannot follow is found behind one it can":
    let lib = library("mixed", "HOOK_ACCESS", "HOOK_UNLINK")
    let got = losses(lib)
    check got.losses.len == 1
    check got.losses.allIt(it.names(lib, "unlink"))

  test "a library that only took the C runtime's name is still reported":
    let named = work / "librt.so.1"
    compile("-shared", "-fPIC", "-DHOOK_RENAME", "-Wl,-soname,librt.so.1",
      work / "hook.c", "-o", named, "-ldl")
    check losses(named).losses.anyIt(it.names(named, "rename"))

  test "control: no library, one that hooks nothing, one with arc4random or access":
    for preload in ["", library("plain"), library("access", "HOOK_ACCESS"),
                    library("arc4random", "HOOK_ARC4RANDOM")]:
      let got = losses(preload)
      check got.complete
      check got.losses.len == 0

  removeDir(work)
