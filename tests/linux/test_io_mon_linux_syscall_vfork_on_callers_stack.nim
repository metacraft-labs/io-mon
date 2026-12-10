## test_io_mon_linux_syscall_vfork_on_callers_stack — a child that shares
## the caller's stack, made through libc's syscall(2), runs no shim C, so
## its parent returns as it does unmonitored.
##
## WHY. `syscall(SYS_vfork)`, and a `syscall(SYS_clone)` or
## `syscall(SYS_clone3)` with CLONE_VM and no child stack, return twice on
## one stack: the parent is suspended inside syscall(2) while the child runs
## on the caller's stack, and the return address the parent will use lies
## just below the caller's stack pointer. glibc's syscall(2) is a leaf, so a
## child that leaves at once (a raw exit or execve) is safe there. The shim
## answered the call with C: the runtime's replacement, which its syscall(2)
## patch jumps to, and the shim's `syscall` interposer where no patch is
## installed. Both did their bookkeeping after the call returned, in the
## child too, and its calls pushed frames over the suspended parent's,
## return address included. Measured at io-mon 8decbfc with this file's host:
## under `io-mon run` every shared-stack mode died with SIGSEGV (exit 139)
## through the patched replacement, and through the interposer (the
## `preinit` cases) the parent resumed as the child and exited 7. The fix
## (src/io_mon/hooks/linux_syscall_front.h) gives both entries an assembly
## front that issues such a call itself and returns the child straight to
## the caller, doing the bookkeeping only in the parent.
##
## WHAT IS GRADED, with tests/helpers/syscall_shared_stack_host.c (x86-64):
##   * each mode (`vfork`, `clone` with CLONE_VM | CLONE_VFORK, `clone3`
##     with CLONE_VM | CLONE_VFORK and no stack, `fail`, which the kernel
##     refuses with EINVAL, `badargs`, a clone3 whose clone_args pointer is
##     unmapped, which the shim must leave to the kernel (EFAULT) rather
##     than fault reading it, `fork`, an ordinary fork-like clone, and `exec`,
##     a vfork whose child execs the host), run bare (the control, which
##     must give the expected report) and under `io-mon run` (the same
##     report and exit status): the parent waited for the pid it was given,
##     the child ran and exited 7, errno was left as it was, and a failed
##     call returned -1 with EINVAL;
##   * through both routes: `main` makes the call after the shim installed
##     its syscall(2) patch (the host reports `patched=1`, so the
##     replacement's front ran), `preinit` makes it from the host's
##     .preinit_array, before any constructor of the shim ran (`patched=0`,
##     so the interposer's front ran). There is no knob that leaves the patch
##     out, and this is the route the interposer takes where none is
##     installed (AArch64, or a patch that failed);
##   * the `exec` capture (on the file transport, which keeps every record's
##     pid): the parent's reads before and after the vfork, and the child's
##     new image (its process-start, naming the host: a raw execve reaches no
##     exec hook, so there is no exec record) and its read are recorded. The
##     vfork
##     itself is recorded once, by the parent: a syscall(2) vfork or clone is
##     not a classified raw call, so it is the event-loss
##     `libc raw syscall unsupported nr=58`, and the capture is incomplete
##     because of it (at 8decbfc a fork-like raw clone is recorded the same
##     way); there is no other loss.
##
## No mocks: the host, its children, the shim and the monitor host are real.
## Linux x86-64 only (the host's raw exits are x86-64 assembly); the
## register plumbing of the fronts on 32-bit ARM and AArch64 is graded by
## test_io_mon_linux_syscall_front_probe.nim.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
            unittest]

when defined(linux) and defined(amd64):
  import io_mon
  from build_test_shim import buildPrivateLinuxShim
  import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hostSource = repoRoot / "tests" / "helpers" / "syscall_shared_stack_host.c"

when defined(linux) and defined(amd64):
  proc field(output, key: string): string =
    for word in output.splitWhitespace():
      if word.startsWith(key & "="):
        return word[key.len + 1 .. ^1]
    ""

  proc comparable(output: string): string =
    ## The report without what differs between two correct runs: the pids
    ## and which syscall(2) entry the call reached.
    output.splitWhitespace().filterIt(not (it.startsWith("patched=") or
      it.startsWith("parent=") or it.startsWith("child="))).join(" ")

  proc showLosses(dep: MonitorDepFile) =
    for r in dep.records:
      if r.kind in {mrProcessStart, mrProcessExec, mrEventLoss}:
        checkpoint($r.kind & " pid=" & $r.osPid & " " & r.path & " | " &
          r.detail)

suite "a syscall(2) child that shares the caller's stack runs no shim C":
  when defined(linux) and defined(amd64):
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io-mon-syscall-vfork-", "")
    let host = work / "host"
    let built = execCmdEx(quoteShell(getEnv("CC", "cc")) & " -O1 -Wall " &
      "-Werror " & quoteShell(hostSource) & " -o " & quoteShell(host))
    doAssert built.exitCode == 0, "cc failed: " & built.output
    for name in ["before.txt", "after.txt", "child.txt"]:
      writeFile(work / name, name & "\n")

    proc bare(mode, where: string): tuple[output: string; code: int] =
      let report = work / (mode & "-" & where & "-bare.out")
      let p = startProcess(host, args = [mode, where, work, report],
        env = unmonitoredEnv(), options = {poStdErrToStdOut})
      discard p.outputStream.readAll()
      result.code = p.waitForExit()
      p.close()
      result.output = if fileExists(report): readFile(report).strip() else: ""
      checkpoint("bare " & mode & " " & where & ": exit " & $result.code &
        ": " & result.output)

    proc monitored(mode, where: string): tuple[output: string;
        res: MonitorResult] =
      ## The host under the monitor host, with this checkout's shim, on the
      ## file transport (`REPRO_MONITOR_DEP_SHM_DISABLE=1`), which keeps the
      ## pid of every record.
      let tag = mode & "-" & where
      let report = work / (tag & ".out")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
      try:
        result.res = runMonitored(FsSnoopRequest(
          command: @[host, mode, where, work, report],
          depFilePath: work / (tag & ".iomon"),
          env: @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1")]))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
      result.output = if fileExists(report): readFile(report).strip() else: ""
      checkpoint("monitored " & tag & ": exit " & $result.res.exitCode &
        ": " & result.output)
      showLosses(result.res.depFile)

    const
      sharedChild = "waited=1 child-ran=1 status=7 errno-kept=1"
      expected = [
        ("vfork", sharedChild),
        ("clone", sharedChild),
        ("clone3", ""), # the kernel's answer; the bare run is the reference
        ("badargs", ""), # EFAULT, or ENOSYS without clone3, as bare
        ("fail", "result=-1 errno=22"),
        ("fork", "waited=1 child-ran=0 status=9 errno-kept=1"),
        ("exec", "waited=1 child-ran=1 status=0 errno-kept=1")]

    for (where, patched) in [("main", "1"), ("preinit", "0")]:
      for (mode, wanted) in expected:
        test mode & " through syscall(2) from " & where & " (" &
            (if where == "main": "the patched replacement" else:
             "the interposer") & ") runs as it does bare":
          let control = bare(mode, where)
          require control.code == 0
          check field(control.output, "patched") == "0"
          if wanted.len > 0:
            check comparable(control.output) == "mode=" & mode & " " & wanted
          elif mode == "badargs":
            check comparable(control.output) in [
              "mode=" & mode & " result=-1 errno=14",
              "mode=" & mode & " result=-1 errno=38"]
          else:
            # clone3 without a child stack: a kernel without clone3 (ENOSYS)
            # or one that refuses it (EINVAL) answers the same bare and
            # monitored; one that accepts it gives the shared-stack child.
            check comparable(control.output) in [
              "mode=" & mode & " " & sharedChild,
              "mode=" & mode & " result=-1 errno=38",
              "mode=" & mode & " result=-1 errno=22"]
          let (output, res) = monitored(mode, where)
          check res.exitCode == 0
          check comparable(output) == comparable(control.output)
          # The route the case claims: the shim's patch was (main) or was
          # not yet (preinit) in place when the call was made.
          check field(output, "patched") == patched

    test "a vfork through syscall(2) whose child execs is recorded once, " &
        "by the parent, with the child's new image":
      let (output, res) = monitored("exec", "main")
      require res.exitCode == 0
      require field(output, "waited") == "1"
      let parent = uint64(parseBiggestUInt(field(output, "parent")))
      let child = uint64(parseBiggestUInt(field(output, "child")))
      let dep = res.depFile
      proc opened(path: string; pid: uint64): bool =
        dep.records.anyIt(it.kind == mrFileOpen and it.path == path and
          it.osPid == pid)
      check dep.records.anyIt(it.kind == mrProcessStart and it.osPid == parent)
      check opened(work / "before.txt", parent)
      check opened(work / "after.txt", parent)
      # The child's new image: a raw execve reaches no exec hook, so it is
      # its process-start that names the image (no mrProcessExec record).
      check dep.records.anyIt(it.kind == mrProcessStart and
        it.osPid == child and it.path == host)
      check opened(work / "child.txt", child)
      let vforkRecord = "libc raw syscall unsupported nr=58"
      let losses = dep.records.filterIt(it.kind == mrEventLoss)
      let vforks = losses.filterIt(vforkRecord in it.detail)
      check vforks.len == 1
      check vforks.allIt(it.osPid == parent)
      check losses.filterIt(vforkRecord notin it.detail).len == 0
      # Incomplete only because of that record (see the header).
      check res.completeness == mcIncomplete

    removeDir(work)
  else:
    test "a syscall(2) child sharing the stack is graded only on Linux " &
        "x86-64 (no-op here)":
      check true
