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
##     replacement's front ran), and so does `preinit`, from the host's
##     .preinit_array: the loader initialises the production shim before it.
##     Under a shim initialised late, `preinit` comes before any constructor
##     of the shim (`patched=0`, so the interposer's front ran). There is no knob that leaves the patch
##     out, and this is the route the interposer takes where none is
##     installed (AArch64, or a patch that failed);
##   * through the patched replacement, and through the interposer
##     for a call that made no child, every capture is complete and carries
##     no event loss. A child created through syscall(2) is a child-process
##     relationship the shim records, not a call it cannot classify: through 8decbfc and df61531 every such
##     call was the event-loss `libc raw syscall unsupported nr=<n>` (nr=58
##     for vfork), which graded the capture incomplete although nothing was
##     missing;
##   * through the patched replacement, the parent records the
##     child: one `mrProcessSpawn` from the parent naming the child's pid.
##     A child that shares the parent's memory until it execs or exits
##     (vfork, and the CLONE_VM | CLONE_VFORK clones) is marked `vfork=1`,
##     because it records a process-start only if it execs; the fork-like
##     clone's child records its own process-start, as a libc fork child
##     does. A failed call made no child and records nothing. Through the
##     interposer (`preinit`, a late shim) the shim has not initialised yet, so a child
##     made there is a process it recorded nothing of: the capture is
##     incomplete, with the losses of calls made before the shim's hooks were
##     armed and of the host's raw sites live while its pre-initializer ran
##     (docs/contributors/architecture.md, Linux, "Library initializers")
##     and nothing else;
##   * the `exec` capture (on the file transport, which keeps every record's
##     pid): the parent's reads before and after the vfork, the parent's
##     spawn record naming the child, and the child's new image (its
##     process-start, naming the host: a raw execve reaches no exec hook, so
##     there is no exec record) and its read are recorded.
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
  from build_test_shim import buildPrivateLinuxShim,
    buildPrivateLinuxShimWithFlags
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
    # The production shim is initialised before the host's .preinit_array
    # runs; this one after it (linux_preload.nim, "THE FIRST INITIALIZER").
    let lateShim = buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonLinkerLacksInitFirst"])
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

    proc monitored(mode, where: string; late: bool): tuple[output: string;
        res: MonitorResult] =
      ## The host under the monitor host, with this checkout's shim, on the
      ## file transport (`REPRO_MONITOR_DEP_SHM_DISABLE=1`), which keeps the
      ## pid of every record.
      let tag = mode & "-" & where & (if late: "-late" else: "")
      let report = work / (tag & ".out")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", if late: lateShim else: shim)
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

    for (where, late) in [("main", false), ("preinit", false),
                          ("preinit", true)]:
      for (mode, wanted) in expected:
        test mode & " through syscall(2) from " & where & " (" &
            (if late: "the interposer, a late shim" else:
             "the patched replacement") & ") runs as it does bare":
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
          let (output, res) = monitored(mode, where, late)
          check res.exitCode == 0
          check comparable(output) == comparable(control.output)
          # The route the case claims: the shim's patch was, or for a late
          # shim was not yet, in place when the call was made.
          check field(output, "patched") == (if late: "0" else: "1")
          # A child made through syscall(2) is no loss, except before the
          # shim's hooks are armed (see the header).
          let dep = res.depFile
          let losses = dep.records.filterIt(it.kind == mrEventLoss)
          if late:
            # The host's own raw sites were live while its pre-initializer ran.
            const preinit = "the executable: it has functions in DT_PREINIT_ARRAY"
            check losses.anyIt(preinit in it.detail)
            check losses.allIt(preinit in it.detail or
              "hooks were armed" in it.detail or
              "the image ended before its shim initialised" in it.detail)
            if field(output, "child").len > 0:
              check losses.anyIt(preinit notin it.detail)
            check res.completeness == mcIncomplete
          else:
            check losses.len == 0
            check res.completeness == mcComplete
          # Not the monitor's own synthetic record of the root (pid 0).
          let spawns = dep.records.filterIt(it.kind == mrProcessSpawn and
            it.osPid != 0)
          let childText = field(output, "child")
          if not late and childText.len > 0:
            # The kernel made a child: the parent records it once, naming
            # its pid, before syscall(2) returns to the program.
            let parent = uint64(parseBiggestUInt(field(output, "parent")))
            let child = uint64(parseBiggestUInt(childText))
            check spawns.len == 1
            check spawns.allIt(it.osPid == parent and it.childOsPid == child and
              it.result == int64(child))
            if mode == "fork":
              # Its own copy of the shim records its own process-start.
              check spawns.allIt(detailToken(it.detail, "vfork") == "")
              check dep.records.anyIt(it.kind == mrProcessStart and
                it.osPid == child)
            else:
              check spawns.allIt(detailToken(it.detail, "vfork") == "1")
          else:
            # No child (a failed call), or a shim not initialised yet.
            check spawns.len == 0

    test "a vfork through syscall(2) on a TLS block of its own " &
        "(CLONE_SETTLS) runs as it does bare and is a loss, not a spawn":
      # Such a child runs on a thread pointer the program set up, where the
      # C library allocated no thread-local storage for the shim, so a hook
      # it ran before exec'ing could not record soundly: the parent reports
      # a loss naming the flag instead of a `vfork=1` spawn the merge would
      # expect nothing from. Given the creator's own block, the child here
      # runs exactly as the `clone` mode's does.
      let control = bare("settls", "main")
      require control.code == 0
      check comparable(control.output) == "mode=settls " & sharedChild
      let (output, res) = monitored("settls", "main", late = false)
      check res.exitCode == 0
      check comparable(output) == comparable(control.output)
      check field(output, "patched") == "1"
      let dep = res.depFile
      let parent = uint64(parseBiggestUInt(field(output, "parent")))
      let losses = dep.records.filterIt(it.kind == mrEventLoss)
      check losses.len == 1
      check losses.allIt(it.osPid == parent and
        it.detail.startsWith("libc raw syscall nr=56 ") and
        "CLONE_SETTLS" in it.detail)
      check res.completeness == mcIncomplete
      check dep.records.filterIt(it.kind == mrProcessSpawn and
        it.osPid != 0).len == 0

    test "a vfork through syscall(2) whose child execs is recorded once, " &
        "by the parent, with the child's new image, and is no loss":
      let (output, res) = monitored("exec", "main", late = false)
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
      # The vfork is recorded once, by the parent, as the spawn of the child.
      let spawns = dep.records.filterIt(it.kind == mrProcessSpawn and
        it.osPid != 0)
      check spawns.len == 1
      check spawns.allIt(it.osPid == parent and it.childOsPid == child and
        detailToken(it.detail, "vfork") == "1")
      check dep.records.filterIt(it.kind == mrEventLoss).len == 0
      check res.completeness == mcComplete

    removeDir(work)
  else:
    test "a syscall(2) child sharing the stack is graded only on Linux " &
        "x86-64 (no-op here)":
      check true
