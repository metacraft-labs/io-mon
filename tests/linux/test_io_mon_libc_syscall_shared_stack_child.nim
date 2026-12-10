## A child that shares its creator's stack, made through libc's `syscall(2)`
## (`syscall(SYS_vfork)`, or `syscall(SYS_clone, CLONE_VM | CLONE_VFORK |
## SIGCHLD, 0, ...)` or its `SYS_clone3` form with no child stack), leaves
## its creator able to resume, as it does unmonitored.
##
## WHY. The Linux shim patches the process's `syscall` entry to jump to its
## replacement, `ct_linux_preload_syscall_replacement`
## (src/io_mon/hooks/linux_preload_runtime.nim). Its raw entry point returns
## straight after the system call (the comment above `ct_raw_syscall6` in
## that file says why). But the replacement was a C function as a whole: a
## child that shares its creator's stack returned from the raw entry into the
## replacement's C body and went on with its after-call work (the trap-signal
## bookkeeping, the raw-fork notification, the raw-syscall hooks). Those calls
## pushed their frames over the suspended creator's frames below the program's
## call, the raw entry's return address among them, and so did whatever the
## child ran after returning to the program. When the child exited, the
## creator resumed inside the raw entry and returned through the overwritten
## slot: a host that exits 0 unmonitored died with SIGSEGV (exit 139) under
## `io-mon run`. glibc's own `syscall(2)` is a leaf assembly function that
## writes nothing to the stack after the call, which is why the host works
## unmonitored.
##
## The replacement now sends such a call through an assembly path that does
## the bookkeeping before the call, issues it on the program's own stack, as
## glibc's `syscall(2)` does, and lets the child return straight to the
## program; the creator finishes the after-call work once it resumes
## (linux_preload_runtime.nim, "A syscall(2) CLONE WHOSE CHILD SHARES THE
## CALLER'S STACK"). A trapped inline `syscall` instruction gets the same
## treatment from its site's resume stub
## (test_io_mon_shim_inline_shared_stack_child_and_sigaltstack.nim).
##
## WHAT THIS TEST GRADES. One C host, built with `cc -O1` outside the store,
## calls libc's `syscall(2)` through a declaration that says it returns twice,
## and the child leaves with a raw `exit_group` from inline assembly. The
## child must write nothing to the stack: it shares the suspended creator's
## stack, and the creator returns from `syscall(2)` through the return
## address its own call pushed, as it does from glibc's leaf `syscall(2)`.
## (A child that calls `_exit` overwrites that slot, after which even the
## unmonitored creator returns to wherever that call would have returned: a
## clang build with the stack protector aborts there, and a gcc build skips
## its `waitpid` and prints a status it never read. Such a host has no
## well-defined unmonitored behaviour to compare with.) The host sets errno
## before the call and the creator prints it after, because glibc's
## `syscall(2)` changes errno only when the call fails. Each mode runs first
## unmonitored (the control that the fixture is right) and then under
## `io-mon run` with a private shim, which must give the same output and
## exit status:
##   - sys-vfork        `syscall(SYS_vfork)`;
##   - clone-vm-vfork   `syscall(SYS_clone, CLONE_VM | CLONE_VFORK | SIGCHLD,
##                      0, 0, 0, 0)`, with no child stack;
##   - clone3-vm-vfork  the same through `SYS_clone3`, whose flags and stack
##                      live in memory the call points at (a kernel or
##                      sandbox without clone3 refuses it with ENOSYS, and
##                      then both runs must report that);
##   - clone-vm-einval  `clone(CLONE_VM | CLONE_THREAD)` without a stack,
##                      which the kernel refuses (CLONE_THREAD needs
##                      CLONE_SIGHAND): -1 and EINVAL, and no child;
##   - own-stack        the control: the clone-vm-vfork clone naming a stack
##                      of its own, whose top is filled with the child's
##                      entry point (the shape of the trap-signal test's
##                      settls-syscall case), so the child's first `ret`
##                      leaves the replacement for that entry point and never
##                      touches the creator's stack; it passed before the fix
##                      too.
## In each, the parent's depfile must name the call as a libc raw syscall with
## its number, so the call really went through the shim's replacement and
## the creator still did its after-call work.
##
## Falsifying mutation, run against this test: sending these calls through
## the C body (the code before the fix) turns sys-vfork, clone-vm-vfork and
## clone3-vm-vfork red (the monitored host dies with SIGSEGV, exit 139) and
## leaves clone-vm-einval and own-stack green.
##
## x86_64 only: the assembly path is the x86_64 replacement's. On 32-bit ARM
## and AArch64 such a call still runs the replacement's C body.
##
## Mocks: none. Real shim, real host program, real compiler, real kernel.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = getEnv("STACKABLE_HOOKS_SRC",
    repoRoot.parentDir() / "nim-stackable-hooks" / "src")
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil;
         dir = ""): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env, workingDir = dir,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

## `syscall2` is libc's `syscall(2)` under another name, so that it can be
## declared `returns_twice` (as vfork is) without clashing with unistd.h.
const hostSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern long syscall2(long, ...) __asm__("syscall")
    __attribute__((returns_twice));

static volatile int child_ran = 0;

/* No call and no stack: the child runs on the suspended parent's stack. */
#define CHILD_EXIT(code)                                                   \
  do {                                                                     \
    __asm__ volatile("syscall"                                             \
                     :                                                     \
                     : "a"((long)SYS_exit_group), "D"((long)(code))        \
                     : "rcx", "r11", "memory");                            \
    __builtin_unreachable();                                               \
  } while (0)

static char own_stack[64 * 1024] __attribute__((aligned(16)));

/* own-stack: the kernel starts the child at the instruction after the
 * system call, on the new stack, inside whatever function issued it, which
 * only unwinds to its `ret`; every slot at the top of the new stack holds
 * this entry point, so that `ret` lands here. */
__attribute__((force_align_arg_pointer, noreturn, noinline))
static void own_stack_entry(void) {
  child_ran = 1;
  CHILD_EXIT(7);
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *mode = argv[1];
  const long vfork_flags = CLONE_VM | CLONE_VFORK | SIGCHLD;
  long pid;
  /* glibc's syscall(2) leaves errno alone on success. */
  errno = 1234;
  if (strcmp(mode, "sys-vfork") == 0) {
    pid = syscall2(SYS_vfork);
  } else if (strcmp(mode, "clone-vm-vfork") == 0) {
    pid = syscall2(SYS_clone, vfork_flags, 0, 0, 0, 0);
  } else if (strcmp(mode, "clone3-vm-vfork") == 0) {
    /* struct clone_args, clone(2): the first version, no child stack. */
    static struct {
      unsigned long long flags, pidfd, child_tid, parent_tid, exit_signal,
          stack, stack_size, tls;
    } args;
    memset(&args, 0, sizeof args);
    args.flags = CLONE_VM | CLONE_VFORK;
    args.exit_signal = SIGCHLD;
    pid = syscall2(SYS_clone3, &args, sizeof args);
    if (pid < 0 && errno == ENOSYS) {
      printf("%s: no clone3\n", mode);
      return 0;
    }
  } else if (strcmp(mode, "clone-vm-einval") == 0) {
    /* CLONE_THREAD without CLONE_SIGHAND: refused, and no child. */
    pid = syscall2(SYS_clone, CLONE_VM | CLONE_THREAD, 0, 0, 0, 0);
    printf("%s: result=%ld errno=%d\n", mode, pid, errno);
    return 0;
  } else if (strcmp(mode, "own-stack") == 0) {
    enum { SLOTS = 64 };
    void **sp = (void **)(own_stack + sizeof own_stack) - SLOTS;
    for (int i = 0; i < SLOTS; i++) sp[i] = (void *)own_stack_entry;
    pid = syscall2(SYS_clone, vfork_flags, (long)sp, 0, 0, 0);
  } else {
    return 2;
  }
  if (pid == 0) {
    child_ran = 1;
    CHILD_EXIT(7);
  }
  int seen_errno = errno;
  int st = 0;
  if (pid < 0 || waitpid((pid_t)pid, &st, 0) != pid) {
    printf("%s: wait failed\n", mode);
    return 3;
  }
  printf("%s: child_ran=%d status=%d errno=%d\n", mode, child_ran,
         WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st), seen_errno);
  return 0;
}
"""

suite "a syscall(2) child sharing its creator's stack runs as unmonitored":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-libc-syscall-shared-stack-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    let shimLib = buildPrivateLinuxShim(repoRoot)
    let snoopBin = work / "io-mon"
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--nimcache:" & (work / "nimcache"), "--out:" & snoopBin, snoopSrc])
    checkpoint(cli.output)
    doAssert cli.code == 0, "io-mon CLI build failed"
    let host = work / "libc-syscall-shared-stack-host"
    writeFile(host & ".c", hostSource)
    let cc = run(getEnv("CC", "cc"), @[host & ".c", "-O1", "-o", host])
    checkpoint(cc.output)
    doAssert cc.code == 0, "host build failed"
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    proc throughReplacement(depfile: string; nr: int): bool =
      ## The depfile names this call as a libc raw syscall: the shim's
      ## `syscall(2)` replacement saw it, and the creator dispatched it to
      ## the raw-syscall hooks after the call.
      let dep = readMonitorDepFile(depfile)
      checkpoint($dep.records.mapIt(it.detail))
      dep.records.anyIt(it.kind == mrEventLoss and
                        it.detail.startsWith("libc raw syscall") and
                        ("nr=" & $nr) in it.detail)

    template hostCase(mode: string; nr: int; expected: openArray[string]) =
      ## A template, so that its checks fail the test that expands it.
      let control = run(host, @[mode], bareEnv, work)
      checkpoint("unmonitored " & mode & ": exit " & $control.code & ": " &
                 control.output)
      check control.code == 0
      check control.output.strip in expected
      let depfile = work / (mode & ".iomon")
      let r = run(snoopBin, @["run", "--depfile", depfile, "--", host, mode],
                  monitoredEnv, work)
      checkpoint("monitored " & mode & ": exit " & $r.code & ": " & r.output)
      check r.code == control.code
      check r.output == control.output
      check throughReplacement(depfile, nr)

    test "syscall(SYS_vfork): the child exits and the creator resumes":
      hostCase("sys-vfork", 58,
               ["sys-vfork: child_ran=1 status=7 errno=1234"])

    test "syscall(SYS_clone, CLONE_VM | CLONE_VFORK) without a stack, likewise":
      hostCase("clone-vm-vfork", 56,
               ["clone-vm-vfork: child_ran=1 status=7 errno=1234"])

    test "syscall(SYS_clone3, CLONE_VM | CLONE_VFORK) without a stack, likewise":
      # A kernel or sandbox without clone3 refuses it, monitored or not.
      hostCase("clone3-vm-vfork", 435,
               ["clone3-vm-vfork: child_ran=1 status=7 errno=1234",
                "clone3-vm-vfork: no clone3"])

    test "a refused CLONE_VM clone without a stack fails as it does unmonitored":
      hostCase("clone-vm-einval", 56,
               ["clone-vm-einval: result=-1 errno=22"])

    test "control: the same clone on a stack of its own":
      hostCase("own-stack", 56,
               ["own-stack: child_ran=1 status=7 errno=1234"])

    removeDir(work)
  else:
    test "syscall(2) shared-stack children (x86_64 replacement only)":
      skip()
