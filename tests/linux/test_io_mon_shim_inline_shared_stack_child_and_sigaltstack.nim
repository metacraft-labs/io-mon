## A trapped `vfork`, a trapped `clone(CLONE_VM)` without a child stack and a
## trapped `sigaltstack` run as they do unmonitored.
##
## WHY. The x86_64 inline backend patches a program's own `syscall`
## instructions to trap, and its SIGTRAP handler replays most trapped calls
## inside itself. Two kinds of call cannot be replayed there:
##
##   - A child that shares the caller's memory AND its stack: `vfork`, or a
##     `clone` with CLONE_VM and no child stack. Go's `syscall.forkExec`
##     starts every subprocess this way, from a raw `syscall` in its own
##     text. Created inside the handler, the child ran on the memory that
##     held the suspended parent's signal frame and handler frames, and its
##     own calls (or its next trap's signal frame, on the alternate stack)
##     overwrote them. When it exec'd, the parent returned from the signal
##     into the child's context: a cgo Go program that started a subprocess
##     printed up to the exec and exited 0 instead of 3, and `go test`
##     binaries whose TestMain runs a command exited 0 with no output.
##   - `sigaltstack`: the handler's `rt_sigreturn` restores the alternate
##     stack saved in the signal frame, undoing a replayed change, and a
##     change made while the handler runs on the alternate stack fails with
##     EPERM. Go installs each thread's signal stack, and disables it when a
##     locked thread exits, with a raw `sigaltstack`; under the shim its
##     threads had none, and the first signal (a SIGCHLD from a subprocess,
##     a SIGSEGV Go turns into a panic) killed the process with "fatal
##     error: non-Go code disabled sigaltstack", or Go crashed on purpose at
##     the EPERM.
##
## Both now run from the site's resume stub, outside the handler
## (linux_preload_runtime.nim, "A TRAPPED CLONE THAT NAMES A CHILD STACK, OR
## SHARES THE CALLER'S, RUNS OUTSIDE THE HANDLER" and "A TRAPPED sigaltstack
## RUNS OUTSIDE THE HANDLER").
##
## WHAT THIS TEST GRADES. Each host runs first unmonitored (the control that
## the fixture is right) and then under `io-mon run`, which must give the
## same output and exit status:
##   - a C host built outside the store, whose own `syscall` instructions are
##     patched, in five modes:
##       vfork            a raw `vfork` through a `pop; syscall; push; ret`
##                        entry (glibc's vfork shape); the child uses its
##                        stack, then execs `true` through a raw `execve`;
##       clone-vm         the same with `clone(CLONE_VM|CLONE_VFORK|SIGCHLD)`
##                        and no child stack (Go's shape);
##       vfork-altstack   `vfork` on a thread with an alternate stack, so the
##                        handler's frames sit there; the child makes a raw
##                        `write` before it execs;
##       altstack-set     on a second thread, a raw `sigaltstack` installs
##                        a stack, which a SIGUSR1 handler must then run on;
##       altstack-disable a raw query must not report SS_ONSTACK, and a raw
##                        disable of a stack libc installed must succeed;
##     the parent checks a canary on its stack and exits 3, and the depfile
##     must report the trapped call, so the site really was patched (the
##     parent's spawn record of a vfork or clone child, `route=inline`, or
##     the event-loss of a trapped sigaltstack);
##   - a cgo Go program that runs a subprocess and then reads a file: three
##     lines and exit 3, under `io-mon run` and with the shim merely
##     preloaded, and its raw open of the file is recorded;
##   - a cgo Go program whose eight locked threads read their signal stack
##     and recover a nil dereference (a SIGSEGV that needs that stack), then
##     exit, disabling the stacks Go installed.
## Go is `IO_MON_TEST_GO` when that is set, else the `go` on PATH (repro.nim's
## `uses: "go"`; see test_io_mon_linux_trap_signal_stays_the_shims.nim).
##
## Falsifying mutations, each run against this test: replaying `vfork` and a
## CLONE_VM clone without a child stack inside the handler (the code before
## the fix) turns vfork, clone-vm, vfork-altstack and the Go exec host red;
## replaying `sigaltstack` inside the handler turns altstack-set,
## altstack-disable and the Go signal-stack host red.
##
## x86_64 only: the resume stubs are the x86_64 trap substrate's. The 32-bit
## ARM SIGILL path still replays these calls in its handler.
##
## Mocks: none. Real shim, real host programs, real compilers, real kernel.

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

## Compiled at -O0 so every call stays a call and the child really writes
## the stack below the parent's frame. `raw6` and `vfork_like` hold the
## host's own `syscall` instructions, which the shim patches.
const hostSource = """
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

long raw6(long, long, long, long, long, long, long);
__asm__(".text\n.globl raw6\n.type raw6,@function\nraw6:\n"
        " movq %rdi,%rax\n movq %rsi,%rdi\n movq %rdx,%rsi\n movq %rcx,%rdx\n"
        " movq %r8,%r10\n movq %r9,%r8\n movq 8(%rsp),%r9\n syscall\n ret\n"
        ".size raw6,.-raw6\n");

/* vfork_like(nr, flags): vfork, or clone(flags) with no child stack. The
 * return address is kept in a register across the call, as glibc's vfork
 * and Go's rawVforkSyscall keep it, so the child's later calls cannot
 * overwrite the parent's. r9 is not a clone argument. */
long vfork_like(long nr, long flags);
__asm__(".text\n.globl vfork_like\n.type vfork_like,@function\nvfork_like:\n"
        " movq %rdi,%rax\n movq %rsi,%rdi\n xorl %esi,%esi\n xorl %edx,%edx\n"
        " xorl %r10d,%r10d\n xorl %r8d,%r8d\n popq %r9\n syscall\n"
        " pushq %r9\n ret\n.size vfork_like,.-vfork_like\n");

static const char *true_path;

/* Uses a few KiB of the stack below the caller's frame, as a vfork child's
 * ordinary calls do. */
__attribute__((noinline)) static long scribble(int depth) {
  volatile char pad[1024];
  memset((char *)pad, 0x5a, sizeof pad);
  return depth == 0 ? pad[7] : scribble(depth - 1) + pad[depth];
}

__attribute__((noreturn)) static void child_execs(int write_first) {
  (void)scribble(8);
  if (write_first) raw6(SYS_write, 1, (long)"", 0, 0, 0, 0);
  char *argv[] = {(char *)true_path, NULL};
  char *envp[] = {NULL};
  raw6(SYS_execve, (long)true_path, (long)argv, (long)envp, 0, 0, 0);
  raw6(SYS_exit_group, 127, 0, 0, 0, 0, 0);
  for (;;) {}
}

static int fork_mode(const char *mode, long nr, long flags, int altstack) {
  static char alt[64 * 1024];
  if (altstack) {
    stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt, .ss_flags = 0};
    if (sigaltstack(&ss, NULL) != 0) { perror("sigaltstack"); return 2; }
  }
  volatile unsigned long canary = 0x1234abcd5678ef00UL;
  long pid = vfork_like(nr, flags);
  if (pid == 0) child_execs(altstack);
  if (pid < 0) { printf("%s: failed %ld\n", mode, pid); return 2; }
  int st = -1;
  if (waitpid((pid_t)pid, &st, 0) != pid) { perror("waitpid"); return 2; }
  printf("%s: child=%s:%d canary=%s\n", mode,
         WIFEXITED(st) ? "exited" : "signaled",
         WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st),
         canary == 0x1234abcd5678ef00UL ? "intact" : "CLOBBERED");
  return 3;
}

static char *volatile handler_sp;
static void on_usr1(int sig) { char here; (void)sig; handler_sp = &here; }

/* On a thread the program created: Linux 6.18 was measured to restore the
 * frame's saved alternate stack at rt_sigreturn there, but not on the main
 * thread, so only there does in-handler replay lose the stack. */
static void *altstack_set_thread(void *unused) {
  (void)unused;
  static char alt[64 * 1024];
  stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt, .ss_flags = 0};
  long rc = raw6(SYS_sigaltstack, (long)&ss, 0, 0, 0, 0, 0);
  stack_t now;
  memset(&now, 0, sizeof now);
  sigaltstack(NULL, &now);   /* libc: not a patched site */
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_usr1;
  sa.sa_flags = SA_ONSTACK;
  sigaction(SIGUSR1, &sa, NULL);
  raise(SIGUSR1);
  int on_alt = handler_sp >= alt && handler_sp < alt + sizeof alt;
  printf("altstack-set: rc=%ld installed=%d handler-on-it=%d\n", rc,
         now.ss_sp == alt && now.ss_size == sizeof alt &&
             (now.ss_flags & SS_DISABLE) == 0,
         on_alt);
  return NULL;
}

static int altstack_set(void) {
  pthread_t t;
  if (pthread_create(&t, NULL, altstack_set_thread, NULL) != 0) return 2;
  pthread_join(t, NULL);
  return 3;
}

static int altstack_disable(void) {
  static char alt[64 * 1024];
  stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt, .ss_flags = 0};
  if (sigaltstack(&ss, NULL) != 0) { perror("sigaltstack"); return 2; }
  stack_t q;
  memset(&q, 0, sizeof q);
  long qrc = raw6(SYS_sigaltstack, 0, (long)&q, 0, 0, 0, 0);
  stack_t off = {.ss_sp = NULL, .ss_size = 0, .ss_flags = SS_DISABLE};
  long drc = raw6(SYS_sigaltstack, (long)&off, 0, 0, 0, 0, 0);
  stack_t now;
  memset(&now, 0, sizeof now);
  sigaltstack(NULL, &now);
  printf("altstack-disable: query=%ld flags=0x%x same=%d disable=%ld "
         "disabled=%d\n", qrc, (unsigned)q.ss_flags,
         q.ss_sp == alt && q.ss_size == sizeof alt, drc,
         (now.ss_flags & SS_DISABLE) != 0);
  return 3;
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *mode = argv[1];
  true_path = argv[2];
  setvbuf(stdout, NULL, _IONBF, 0);
  if (strcmp(mode, "vfork") == 0)
    return fork_mode(mode, SYS_vfork, 0, 0);
  if (strcmp(mode, "clone-vm") == 0)
    return fork_mode(mode, SYS_clone, CLONE_VM | CLONE_VFORK | SIGCHLD, 0);
  if (strcmp(mode, "vfork-altstack") == 0)
    return fork_mode(mode, SYS_vfork, 0, 1);
  if (strcmp(mode, "altstack-set") == 0) return altstack_set();
  if (strcmp(mode, "altstack-disable") == 0) return altstack_disable();
  return 2;
}
"""

const goExecSource = """
package main

// #include <stdio.h>
// static void hi(void) { printf("C: before exec\n"); fflush(stdout); }
import "C"

import (
    "fmt"
    "os"
    "os/exec"
)

func main() {
    C.hi()
    fmt.Fprintln(os.Stderr, "Go: stderr before exec")
    out, err := exec.Command(os.Args[1]).CombinedOutput()
    data, rerr := os.ReadFile("in-go-exec.txt")
    fmt.Printf("Go: after exec err=%v out=%q read=%s rerr=%v\n", err, out,
        data, rerr)
    os.Exit(3)
}
"""

const goAltstackSource = """
package main

// #include <signal.h>
// static long altstack_size(void) {
//   stack_t ss;
//   if (sigaltstack(NULL, &ss) != 0) return -1;
//   return (ss.ss_flags & SS_DISABLE) ? 0 : (long)ss.ss_size;
// }
import "C"

import (
    "fmt"
    "os"
    "runtime"
    "sync"
)

type T struct{ x int }

func deref(p *T) (err error) {
    defer func() {
        if r := recover(); r != nil {
            err = fmt.Errorf("recovered")
        }
    }()
    _ = p.x
    return nil
}

func main() {
    const n = 8
    sizes := make([]int, n)
    errs := make([]error, n)
    var ready, done sync.WaitGroup
    ready.Add(n)
    done.Add(n)
    for i := 0; i < n; i++ {
        go func(i int) {
            defer done.Done()
            // Never unlocked: the thread exits with the goroutine, and Go
            // disables the signal stack it installed there.
            runtime.LockOSThread()
            ready.Done()
            ready.Wait() // n distinct threads at once
            sizes[i] = int(C.altstack_size())
            errs[i] = deref(nil)
        }(i)
    }
    done.Wait()
    fmt.Printf("altstack=%v segv=%v\n", sizes, errs)
    os.Exit(3)
}
"""

suite "a trapped shared-stack child and a trapped sigaltstack run as unmonitored":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-shared-stack-" & $getCurrentProcessId())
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
    let host = work / "shared-stack-host"
    writeFile(host & ".c", hostSource)
    let cc = run(getEnv("CC", "cc"), @[host & ".c", "-O0", "-pthread",
                                       "-fno-stack-protector", "-o", host])
    checkpoint(cc.output)
    doAssert cc.code == 0, "host build failed"
    # Not resolved through symlinks: a multi-call coreutils binary needs the
    # name `true` as argv[0].
    let truePath = findExe("true", followSymlinks = false)
    doAssert truePath.len > 0, "no `true` on PATH"
    let tree = work / "tree"
    createDir(tree)
    writeFile(tree / "in-go-exec.txt", "go-exec")
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let preloadEnv = unmonitoredEnv()
    preloadEnv["LD_PRELOAD"] = shimLib

    proc monitored(depfile: string; argv: seq[string]):
        tuple[output: string; code: int] =
      result = run(snoopBin, @["run", "--depfile", depfile, "--"] & argv,
                   monitoredEnv, tree)
      checkpoint("monitored " & $argv & ": exit " & $result.code & ": " &
                 result.output)

    proc trapped(depfile: string; nr: int): bool =
      ## The depfile names a trapped inline call with this number, so the
      ## site was patched (the same evidence
      ## test_io_mon_shim_inline_vfork_child_signal_mask.nim reads). A
      ## trapped vfork (58) or clone (56) is the parent's record of the
      ## child it made, `route=inline`; a trapped sigaltstack (131) is not
      ## a classified call, so it is still its event-loss.
      let dep = readMonitorDepFile(depfile)
      checkpoint($dep.records.mapIt(it.detail))
      let call = case nr
        of 58: "vfork"
        of 56: "clone"
        else: ""
      if call.len > 0:
        dep.records.anyIt(it.kind == mrProcessSpawn and
                          it.detail.startsWith(call & " ") and
                          "route=inline" in it.detail and
                          detailToken(it.detail, "vfork") == "1")
      else:
        dep.records.anyIt(it.kind == mrEventLoss and
                          it.detail.startsWith("inline raw syscall") and
                          ("nr=" & $nr) in it.detail)

    template hostCase(mode, expected: string; nr: int) =
      ## A template, so that its checks fail the test that expands it.
      let control = run(host, @[mode, truePath], bareEnv, tree)
      checkpoint("unmonitored " & mode & ": exit " & $control.code & ": " &
                 control.output)
      check control.code == 3
      check control.output.strip == expected
      let depfile = work / (mode & ".iomon")
      let r = monitored(depfile, @[host, mode, truePath])
      check r.code == control.code
      check r.output == control.output
      check trapped(depfile, nr)

    test "a trapped vfork's child uses the stack and execs; the parent goes on":
      hostCase("vfork", "vfork: child=exited:0 canary=intact", 58)

    test "a trapped clone(CLONE_VM | CLONE_VFORK) without a stack, likewise":
      hostCase("clone-vm", "clone-vm: child=exited:0 canary=intact", 56)

    test "a trapped vfork on a thread with an alternate stack, likewise":
      hostCase("vfork-altstack",
               "vfork-altstack: child=exited:0 canary=intact", 58)

    test "a stack a trapped sigaltstack installs stays installed":
      hostCase("altstack-set",
               "altstack-set: rc=0 installed=1 handler-on-it=1", 131)

    test "a trapped sigaltstack queries and disables as unmonitored":
      hostCase("altstack-disable",
               "altstack-disable: query=0 flags=0x0 same=1 disable=0 " &
                 "disabled=1", 131)

    # The `go` repro.nim and the dev shell supply, or IO_MON_TEST_GO. Its
    # absence is an environment defect, not a pass.
    let goBin = getEnv("IO_MON_TEST_GO", findExe("go"))
    let goEnv = unmonitoredEnv()
    goEnv["CGO_ENABLED"] = "1"
    goEnv["GOCACHE"] = work / "gocache"
    goEnv["GOPATH"] = work / "gopath"
    goEnv["GOFLAGS"] = "-p=2"
    goEnv["GOTOOLCHAIN"] = "local"

    proc buildGo(name, source: string): string =
      let dir = work / name
      createDir(dir)
      writeFile(dir / "main.go", source)
      writeFile(dir / "go.mod", "module " & name & "\n\ngo 1.21\n")
      result = work / (name & "-host")
      let built = run(goBin, @["build", "-o", result, "."], goEnv, dir)
      checkpoint(built.output)
      doAssert built.code == 0, "go build of " & name & " failed"

    test "a cgo Go program that runs a subprocess finishes and exits 3":
      require goBin.len > 0
      echo "shared-stack Go hosts built with ", goBin, ": ",
        run(goBin, @["version"], goEnv).output.strip
      let goHost = buildGo("goexec", goExecSource)
      let control = run(goHost, @[truePath], bareEnv, tree)
      checkpoint("unmonitored go exec: exit " & $control.code & ": " &
                 control.output)
      check control.code == 3
      let expected = "C: before exec\nGo: stderr before exec\n" &
        "Go: after exec err=<nil> out=\"\" read=go-exec rerr=<nil>\n"
      check control.output == expected
      let depfile = work / "goexec.iomon"
      let r = monitored(depfile, @[goHost, truePath])
      check r.code == 3
      check r.output == expected
      # Go opens files with raw system calls from its own text, so this
      # record comes through a patched site, after the exec.
      let dep = readMonitorDepFile(depfile)
      check dep.records.anyIt(it.kind == mrFileOpen and
                              it.path == tree / "in-go-exec.txt")
      let preloaded = run(goHost, @[truePath], preloadEnv, tree)
      checkpoint("preloaded go exec: exit " & $preloaded.code & ": " &
                 preloaded.output)
      check preloaded.code == 3
      check preloaded.output == expected

    test "a cgo Go program's threads keep their signal stacks":
      require goBin.len > 0
      let goHost = buildGo("goaltstack", goAltstackSource)
      let expected = "altstack=[32768 32768 32768 32768 32768 32768 32768 " &
        "32768] segv=[recovered recovered recovered recovered recovered " &
        "recovered recovered recovered]\n"
      let control = run(goHost, @[], bareEnv, tree)
      checkpoint("unmonitored go altstack: exit " & $control.code & ": " &
                 control.output)
      check control.code == 3
      check control.output == expected
      let r = monitored(work / "goaltstack.iomon", @[goHost])
      check r.code == 3
      check r.output == expected
      let preloaded = run(goHost, @[], preloadEnv, tree)
      checkpoint("preloaded go altstack: exit " & $preloaded.code & ": " &
                 preloaded.output)
      check preloaded.code == 3
      check preloaded.output == expected

    removeDir(work)
  else:
    test "shared-stack children and sigaltstack (x86_64 resume stubs only)":
      skip()
