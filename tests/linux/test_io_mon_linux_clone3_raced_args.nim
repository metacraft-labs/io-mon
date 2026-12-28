## test_io_mon_linux_clone3_raced_args — a clone3 makes the class of child
## the shim classified, even when the program rewrites its argument block
## after the shim read it and before the kernel does.
##
## WHY. To decide which class of child a `clone3` creates (fork-like,
## vfork, a CLONE_VM process, a thread), and with it how to issue the call
## (the syscall(2) front issues a child that shares the caller's stack
## itself; a trapped site sends a vfork child or one with a child stack
## through a resume stub and replays a fork-like one inside its signal
## handler), the shim reads the program's `struct clone_args` before the
## call. The kernel reads the same memory again when the call runs. Another
## thread of the program can rewrite `flags` in between, and then the child
## the kernel makes is not the one the shim classified and routed: a
## CLONE_VFORK the shim saw becomes a plain fork recorded as a vfork child,
## or a fork the shim replays inside its handler becomes a vfork child
## created there, on the stack that holds the suspended parent's signal
## frame. The shim must make the kernel read what it classified: it hands
## the kernel a private copy of the block, the one it classified (the
## kernel writes results only through the pointers inside the struct, never
## into it, so the program cannot tell).
##
## HOW THE RACE IS MADE EXACT. tests/helpers/clone3_raced_args_host.c stops
## its own clone3 at system-call entry with a seccomp user-notification
## filter, before the kernel reads the block and after anything that ran
## before the call (the shim's classification) did; a supervisor process
## sharing the block's page rewrites `flags` and lets the call go on. The
## host reads back what the kernel made: its child stores a flag in memory,
## which the parent sees only if the child shares its memory.
##
## WHAT IS GRADED, for both rewrites (`vfork-to-fork`: CLONE_VM |
## CLONE_VFORK rewritten to 0; `fork-to-vfork`: the reverse) and three
## routes (`main`: the shim's patched syscall(2) replacement; `preinit`: the
## host's .preinit_array, which finds that replacement in place, or, under a
## shim initialised late, its `syscall` interposer before its constructors
## ran; `inline`: a `syscall` instruction of the host's own, which the shim
## traps):
##   * bare (the control that the fixture races at all): the kernel makes
##     the REWRITTEN class, and the supervisor rewrote exactly one call;
##   * under `io-mon run`: the kernel makes the class the program FIRST
##     asked for, which is what the shim read and classified, the child
##     exits 7 and the parent waits for it, and the capture carries no
##     event loss but the one for the host's own seccomp(2) call, which the
##     shim does not classify;
##   * the shim's record of the child, where the shim records (everywhere but
##     `preinit` under a late shim, which has not initialised yet), is the
##     child the kernel made: one `mrProcessSpawn` from the parent naming
##     the child, marked `vfork=1` exactly when the kernel made a vfork
##     child, and a fork-like child's own process-start.
## And a block the kernel refuses (a non-zero tail byte, or zeros, before
## an unmapped page) gets the same errno bare and monitored on every route.
## Measured against io-mon f3802d1 (before the fix): every monitored case
## failed; the kernel made the rewritten class, so `vfork-to-fork` was
## recorded as a `vfork=1` spawn of a fork-like child.
##
## No mocks: the host, its supervisor, the seccomp filter, the shim, the
## monitor host and the kernel are real. Linux x86-64 only (the host's
## children are x86-64 assembly); a kernel without seccomp user
## notification with SECCOMP_USER_NOTIF_FLAG_CONTINUE (Linux 5.5) fails the
## control rather than skipping it.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strutils, tempfiles, unittest]

when defined(linux) and defined(amd64):
  import io_mon
  from build_test_shim import buildPrivateLinuxShim,
    buildPrivateLinuxShimWithFlags
  import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hostSource = repoRoot / "tests" / "helpers" / "clone3_raced_args_host.c"

when defined(linux) and defined(amd64):
  proc field(output, key: string): string =
    for word in output.splitWhitespace():
      if word.startsWith(key & "="):
        return word[key.len + 1 .. ^1]
    ""

  proc showRecords(dep: MonitorDepFile) =
    for r in dep.records:
      if r.kind in {mrProcessStart, mrProcessSpawn, mrEventLoss}:
        checkpoint($r.kind & " pid=" & $r.osPid & " child=" &
          $r.childOsPid & " " & r.path & " | " & r.detail)

suite "a clone3 makes the child the shim classified, however the " &
    "program races its arguments":
  when defined(linux) and defined(amd64):
    let shim = buildPrivateLinuxShim(repoRoot)
    # The production shim is initialised before the host's .preinit_array
    # runs; this one after it (linux_preload.nim, "THE FIRST INITIALIZER").
    let lateShim = buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonLinkerLacksInitFirst"])
    const routes = [("main", false), ("preinit", false), ("preinit", true),
                    ("inline", false)]
    let work = createTempDir("io-mon-clone3-raced-", "")
    let host = work / "host"
    let built = execCmdEx(quoteShell(getEnv("CC", "cc")) & " -O1 -Wall " &
      "-Werror " & quoteShell(hostSource) & " -o " & quoteShell(host))
    doAssert built.exitCode == 0, "cc failed: " & built.output

    proc bare(mode, route: string): tuple[output: string; code: int] =
      let report = work / (mode & "-" & route & "-bare.out")
      let p = startProcess(host, args = [mode, route, report],
        env = unmonitoredEnv(), options = {poStdErrToStdOut})
      discard p.outputStream.readAll()
      result.code = p.waitForExit()
      p.close()
      result.output = if fileExists(report): readFile(report).strip() else: ""
      checkpoint("bare " & mode & " " & route & ": exit " & $result.code &
        ": " & result.output)

    proc monitored(mode, route: string; late: bool): tuple[output: string;
        res: MonitorResult] =
      ## On the file transport, which keeps the pid of every record.
      let tag = mode & "-" & route & (if late: "-late" else: "")
      let report = work / (tag & ".out")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", if late: lateShim else: shim)
      try:
        result.res = runMonitored(FsSnoopRequest(
          command: @[host, mode, route, report],
          depFilePath: work / (tag & ".iomon"),
          env: @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1")]))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
      result.output = if fileExists(report): readFile(report).strip() else: ""
      checkpoint("monitored " & tag & ": exit " & $result.res.exitCode &
        ": " & result.output)
      showRecords(result.res.depFile)

    # Through `preinit` the host makes its calls before a late shim's hooks
    # are armed (the production shim's already are). A call the shim cannot keep there (the clone3, the seccomp
    # setup, a refused clone3) is forwarded and reported as the event loss
    # "library initializer ran before the shim's hooks were armed", and a
    # child that ends before its own shim initialises leaves "calls made
    # before the shim's hooks were armed were not recorded"
    # (docs/contributors/architecture.md, Linux, "Library initializers",
    # the start-up window). The host's own raw sites were live then as well,
    # which is a loss of its own. Those are the contract, so on that route
    # they are required, and no other loss is allowed.
    const prearmLoss = "before the shim's hooks were armed"
    const preinitLoss = "the executable: it has functions in DT_PREINIT_ARRAY"

    proc otherLosses(dep: MonitorDepFile; late: bool): seq[MonitorRecord] =
      dep.records.filterIt(it.kind == mrEventLoss and
        "unsupported nr=317 " notin it.detail & " " and
        not (late and (prearmLoss in it.detail or preinitLoss in it.detail)))

    proc checkPrearmLoss(dep: MonitorDepFile; late: bool) =
      let prearm = dep.records.countIt(it.kind == mrEventLoss and
        prearmLoss in it.detail)
      let preinit = dep.records.countIt(it.kind == mrEventLoss and
        preinitLoss in it.detail)
      if late:
        check prearm >= 1
        check preinit >= 1
      else:
        check prearm == 0
        check preinit == 0

    # mode, the class asked for, the class it is rewritten to
    const modes = [("vfork-to-fork", "vfork", "fork"),
                   ("fork-to-vfork", "fork", "vfork")]

    for (route, late) in routes:
      for (mode, asked, rewritten) in modes:
        test mode & " through " & route &
            (if late: " (a late shim)" else: "") & ": the kernel makes the class " &
            "the shim classified":
          let control = bare(mode, route)
          require control.code == 0
          # The fixture races: unmonitored, the kernel reads the rewrite.
          check field(control.output, "kernel") == rewritten
          check field(control.output, "rewrites") == "1"
          check field(control.output, "status") == "7"

          let (output, res) = monitored(mode, route, late)
          check res.exitCode == 0
          check field(output, "rewrites") == "1"
          check field(output, "status") == "7"
          # What the shim read before the call is what the kernel made.
          check field(output, "kernel") == asked
          let dep = res.depFile
          # The host's own seccomp(2) setup call is one the shim does not
          # classify (`... unsupported nr=317`); no other loss is allowed but
          # the pre-arming ones on `preinit` (`otherLosses`).
          check otherLosses(dep, late).len == 0
          checkPrearmLoss(dep, late)
          if not late and field(output, "child").len > 0:
            let parent = uint64(parseBiggestUInt(field(output, "parent")))
            let child = uint64(parseBiggestUInt(field(output, "child")))
            let spawns = dep.records.filterIt(it.kind == mrProcessSpawn and
              it.childOsPid == child)
            check spawns.len == 1
            check spawns.allIt(it.osPid == parent)
            let kernelMade = field(output, "kernel")
            if kernelMade == "vfork":
              check spawns.allIt(detailToken(it.detail, "vfork") == "1")
            else:
              check spawns.allIt(detailToken(it.detail, "vfork") == "")
              check dep.records.anyIt(it.kind == mrProcessStart and
                it.osPid == child)

    # A block the kernel refuses is refused the same way when the shim
    # substitutes its copy: E2BIG for a non-zero byte past the struct the
    # kernel knows that comes before an unmapped page, EFAULT when only
    # zeros come before it (the copy holds 128 bytes; these bytes lie past
    # it). No child, no loss.
    for (route, late) in routes:
      for (mode, wanted) in [("tail-nonzero-then-fault", "errno=7"),
                             ("tail-zero-then-fault", "errno=14")]:
        test mode & " through " & route &
            (if late: " (a late shim)" else: "") & ": refused as the kernel " &
            "refuses it unmonitored":
          let control = bare(mode, route)
          require control.code == 0
          check field(control.output, "result") == "-1"
          check field(control.output, "errno") == wanted.split('=')[1]
          let (output, res) = monitored(mode, route, late)
          check res.exitCode == 0
          check output == control.output
          check otherLosses(res.depFile, late).len == 0
          checkPrearmLoss(res.depFile, late)

    removeDir(work)
  else:
    test "a raced clone3 is graded only on Linux x86-64 (no-op here)":
      check true
