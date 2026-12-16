## test_io_mon_linux_syscall_clone3_clear_sighand — a child that a program
## makes through libc's syscall(2) with CLONE_CLEAR_SIGHAND keeps the shim's
## trap handler, and sees the flag's effect as it does unmonitored.
##
## WHY. CLONE_CLEAR_SIGHAND (clone3 only, Linux 5.5) resets every signal
## action of the child that is not SIG_IGN to SIG_DFL before the child runs
## (clone(2)). Given to the kernel as it is, it resets the shim's handler of
## the trap signal too (SIGTRAP on x86-64), and the child is then killed the
## first time it reaches a `syscall` instruction of the program's own that
## the shim has patched to trap; unmonitored, the same child runs on. The
## x86-64 inline trap path already issued such a call without the flag and
## let the child apply it (test_io_mon_shim_inline_clone_child_stack.nim,
## the `clear-*` cases), but `syscall(SYS_clone3, ...)`, which the shim
## answers with its syscall(2) replacement, passed the program's block to
## the kernel unchanged. Measured at io-mon db76910 with this file's host:
## every mode's child was killed by SIGTRAP at its first patched site
## (`status=133`, or no report at all from a CLONE_VM child).
##
## WHAT IS GRADED, with tests/helpers/syscall_clear_sighand_host.c (x86-64):
## each shape of the call (`fork`: no CLONE_VM and no child stack;
## `fork-stack`: no CLONE_VM, a child stack; `vfork`: CLONE_VM |
## CLONE_VFORK and no child stack, so the child returns on the caller's
## stack; `spawn`: CLONE_VM | CLONE_VFORK and a child stack, glibc's
## posix_spawn shape, whose child execs; `vm`: CLONE_VM and a child stack,
## a CLONE_VM process beside its creator; `refused`: the `spawn` call with
## an exit signal the kernel refuses, so no child; `many`: 80 threads make
## the `spawn` call at once, more than one chunk of the shim's copy table)
## runs bare first (the control:
## the child sees SIGUSR1, SIGTRAP and SIGALRM at SIG_DFL with no flags and
## an empty mask, SIGPIPE still ignored, the parent's signal mask, and a
## working patched site; the parent keeps its handlers) and then under
## `io-mon run`, which must give the same report. The monitored report must
## also say that the shim's syscall(2) patch was in place (`patched=1`) and
## that the host's own `syscall` site was patched to trap
## (`site-patched=1`): otherwise the case would not exercise the route.
##
## The capture: the parent records the child once (an `mrProcessSpawn`
## naming its pid), as it records the same call without the flag, and
## reports no loss. The `vm` case has two, as the same child of a trapped
## clone3 has: the CLONE_VM-process loss its creator reports for every
## CLONE_VM process, and the child's own armed loss for the patched site it
## used before it was killed, which no drain classified.
##
## No mocks: the host, its children, the shim and the monitor host are real.
## Linux x86-64 only: the trap substrate is the x86-64 one, and the host is
## x86-64 assembly. A kernel without clone3 or CLONE_CLEAR_SIGHAND answers
## the call with an error, bare and monitored alike, and the case then grades
## only that the two agree.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strutils, tempfiles, unittest]

when defined(linux) and defined(amd64):
  import io_mon
  from build_test_shim import buildPrivateLinuxShim
  from monitor_image_list import toolchainRuntimeOf
  import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hostSource = repoRoot / "tests" / "helpers" / "syscall_clear_sighand_host.c"
  VmProcessLoss = "linux CLONE_VM process (not a thread or vfork child)"
  UnclassifiedAtEnd = "inline raw syscall events unclassified at image end"

when defined(linux) and defined(amd64):
  proc field(output, key: string): string =
    for word in output.splitWhitespace():
      if word.startsWith(key & "="):
        return word[key.len + 1 .. ^1]
    ""

  proc comparable(output: string): string =
    ## The report without what differs between a bare and a monitored run:
    ## whether the shim's patches were in place.
    output.splitWhitespace().filterIt(not (it.startsWith("patched=") or
      it.startsWith("site-patched="))).join(" ")

  proc showRecords(dep: MonitorDepFile) =
    for r in dep.records:
      if r.kind in {mrProcessStart, mrProcessSpawn, mrEventLoss}:
        checkpoint($r.kind & " pid=" & $r.osPid & " child=" &
          $r.childOsPid & " " & r.path & " | " & r.detail)

suite "a syscall(2) clone3 with CLONE_CLEAR_SIGHAND keeps the trap handler":
  when defined(linux) and defined(amd64):
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io-mon-syscall-clear-sighand-", "")
    let host = work / "host"
    let built = execCmdEx(quoteShell(getEnv("CC", "cc")) & " -O1 -Wall " &
      "-Werror " & quoteShell(hostSource) & " -o " & quoteShell(host))
    doAssert built.exitCode == 0, "cc failed: " & built.output

    proc bare(mode: string): tuple[output: string; code: int] =
      let report = work / (mode & "-bare.out")
      let p = startProcess(host, args = [mode, report],
        env = unmonitoredEnv(), options = {poStdErrToStdOut})
      discard p.outputStream.readAll()
      result.code = p.waitForExit()
      p.close()
      result.output = if fileExists(report): readFile(report).strip() else: ""
      checkpoint("bare " & mode & ": exit " & $result.code & ": " &
        result.output)

    proc monitored(mode: string): tuple[output: string; res: MonitorResult] =
      ## The host under the monitor host, with this checkout's shim, on the
      ## file transport (`REPRO_MONITOR_DEP_SHM_DISABLE=1`), which keeps the
      ## pid of every record.
      let report = work / (mode & ".out")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
      try:
        result.res = runMonitored(FsSnoopRequest(
          command: @[host, mode, report],
          depFilePath: work / (mode & ".iomon"),
          env: @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1")],
          # The C runtime the host was built against, which need not be the
          # one this test program runs on (a build system's own toolchain):
          # listed, as a build's launcher lists its toolchain's.
          exemptImages: toolchainRuntimeOf(host)))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
      result.output = if fileExists(report): readFile(report).strip() else: ""
      checkpoint("monitored " & mode & ": exit " & $result.res.exitCode &
        ": " & result.output)
      showRecords(result.res.depFile)

    proc rootPid(dep: MonitorDepFile): uint64 =
      ## The host's pid: the monitor's own record of the root it spawned.
      for r in dep.records:
        if r.kind == mrProcessSpawn and r.osPid == 0:
          return r.childOsPid
      0

    const expected = [
      ("fork", "status=7 child-bad=0x0 parent-bad=0x0"),
      ("fork-stack", "status=7 child-bad=0x0 parent-bad=0x0"),
      ("vfork", "status=7 child-bad=0x0 parent-bad=0x0"),
      ("spawn", "status=7 child-bad=0x0 parent-bad=0x0"),
      ("vm", "status=9 child-bad=0x0 parent-bad=0x0"),
      ("refused", "result=-1 errno=22 parent-bad=0x0"),
      ("many", "exited-7=80 parent-bad=0x0")]

    for (mode, wanted) in expected:
      test mode & ": the child keeps the trap handler and sees the flag's " &
          "effect, as it does bare":
        let control = bare(mode)
        require control.code == 0
        check field(control.output, "patched") == "0"
        check field(control.output, "site-patched") in ["", "0"]
        # A kernel without clone3 or CLONE_CLEAR_SIGHAND refuses every mode,
        # bare and monitored alike; then only their agreement is graded.
        let refusedHere = mode != "refused" and
          field(control.output, "result") == "-1"
        if mode == "refused":
          # EINVAL, or ENOSYS from a kernel without clone3.
          check comparable(control.output) in ["mode=" & mode & " " & wanted,
            "mode=" & mode & " result=-1 errno=38 parent-bad=0x0"]
        elif not refusedHere:
          # The fixture itself is right: what the kernel's flag gives.
          check comparable(control.output) == "mode=" & mode & " " & wanted
        let (output, res) = monitored(mode)
        check res.exitCode == 0
        check comparable(output) == comparable(control.output)
        if refusedHere:
          continue
        # The route the case claims: the shim's syscall(2) patch and the
        # host's own patched site were both in place.
        check field(output, "patched") == "1"
        if mode != "refused":
          check field(output, "site-patched") == "1"
        let dep = res.depFile
        let root = rootPid(dep)
        check root != 0
        let spawns = dep.records.filterIt(it.kind == mrProcessSpawn and
          it.osPid == root)
        let losses = dep.records.filterIt(it.kind == mrEventLoss)
        case mode
        of "vm":
          # Its creator's loss for the CLONE_VM process, and the process's
          # own armed loss: it uses a patched site and is killed before any
          # drain classifies that call, as the same child of a trapped
          # clone3 is (test_io_mon_shim_inline_clone_child_stack.nim,
          # `clear-vm`). Nothing else.
          check losses.len == 2
          check losses.filterIt(VmProcessLoss in it.detail and
            it.osPid == root).len == 1
          check losses.filterIt(UnclassifiedAtEnd in it.detail and
            it.osPid != root).len == 1
          check spawns.len == 0
        of "refused":
          # No child, no record of one, and no loss.
          check spawns.len == 0
          check losses.len == 0
          check res.completeness == mcComplete
        else:
          # Recorded as the same call without the flag: one spawn per
          # child, from the parent, and no loss.
          check spawns.len == (if mode == "many": 80 else: 1)
          check losses.len == 0
          check res.completeness == mcComplete

    removeDir(work)
  else:
    test "a syscall(2) clone3 with CLONE_CLEAR_SIGHAND is graded only on " &
        "Linux x86-64 (no-op here)":
      check true
