## test_io_mon_linux_tree_guard_sweep_vanish — the Linux descendant guard
## (`fs_snoop.waitForLinuxInjectedDescendants`) does not end on a `/proc` sweep
## during which a process of the monitored tree was alive and then vanished.
##
## THE ESCAPE. `/proc` is not a snapshot: `readdir` lists it incrementally, in
## pid order, so a sweep sees a process only if it exists when the sweep
## reaches its slot. A tree process P that is alive when a guard round starts
## can create a child C whose pid falls in a range the sweep has already passed
## (any pid below the sweep's position, as after pid wraparound), and then die
## before the sweep reaches P's own slot. The sweep lists neither. The tree
## ledger does not name C either when P is killed from outside between the
## kernel's `fork` returning and P's hook writing C's entry, and C has not yet
## reached its own atfork write. The round then finds no carrier, no live
## ledger entry and no ledger growth, and the guard used to grade the capture
## `mcComplete` while C was alive and about to do I/O the capture never sees.
## The macOS guard closes this with its vanished rule (a member alive at the
## snapshot and gone by its read makes the sweep inconclusive); the Linux
## guard's equivalent is that a ledger process alive when the sweep starts and
## gone by its end VANISHED during it, and that round proves nothing.
##
## HOW THE TEST MAKES IT HAPPEN, deterministically:
##
##  * `-d:ioMonLinuxTreeGuardFaultTest` (this file's `.nims`) compiles a seam
##    into the sweep, `linuxTreeGuardSweepHook`, called for each pid the sweep
##    lists before it classifies that pid. The test acts when the sweep reaches
##    P's pid, so everything below P is behind the sweep.
##  * The test process ptrace-seizes P (`PTRACE_O_TRACEFORK`) and lets it run
##    its real, hooked `fork`. The kernel stops P at `PTRACE_EVENT_FORK`,
##    before the fork call returns to P, so before the shim's parent-side
##    ledger write; it holds C at its first stop, before C returns from the
##    kernel, so before C's atfork ledger write. The test SIGKILLs P there.
##    That is exactly the state of a parent killed from outside in that window
##    and a child the scheduler has not run yet; ptrace only pins it in place.
##  * C's pid is put below P's by writing `/proc/sys/kernel/ns_last_pid`, so
##    C is behind the sweep, as pid wraparound would put it.
##  * Both need privilege over the pid namespace, so the test runs itself in a
##    private user and pid namespace (`unshare --user --map-root-user --pid
##    --fork --mount-proc`), where the host, the guard and the whole tree share
##    one pid namespace (the guard fails closed on a ledger written in
##    another one) and nothing else allocates pids. A host that refuses
##    unprivileged user namespaces skips, unless `IO_MON_TEST_REQUIRE_USERNS=1`
##    (`tests/helpers/userns_requirement.nim`).
##
## Everything else is production code: the real shim is injected into a real
## root, P and C are real `sh` processes running the real fork hook, and the
## guard reads the real ledger and the real `/proc`; the verdict is decoded
## from the depfile io-mon wrote. No mock is used.
##
## Cases (window 0 ms, so each round past the first is graded at once):
##
##  1. P creates C behind the sweep and is killed mid-sweep: the capture is
##     `mcIncomplete`, and a guard loss names C as still live. C is then
##     released and writes a marker file, proving it was alive and doing I/O
##     after the capture closed.
##  2. control: P creates C behind the sweep and exits normally. P's ledger
##     entry for C is written, so C is named as live (before and after the
##     vanished rule).
##  3. control: P is killed mid-sweep without creating anything. The capture
##     is complete: the vanished rule costs a further round, never a
##     downgrade.
##
## Neuter: drop the vanished rule (end on a round whose ledger processes were
## alive when the sweep started) and case 1 reports `mcComplete` with no loss.
import foreign_preload_isolation

import std/[monotimes, os, osproc, posix, sequtils, strutils, tempfiles,
  times, unittest]
import io_mon
import userns_requirement

when not defined(ioMonLinuxTreeGuardFaultTest):
  {.error: "compile with test_io_mon_linux_tree_guard_sweep_vanish.nims".}

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  InnerEnv = "IO_MON_TEST_SWEEP_VANISH_IN_PIDNS"
  StillLive = "linux injected descendants still live after root exit"
  RecordedLive = "linux recorded descendants still live after root exit"
  # ptrace(2) requests, options, events and wait flag (Linux uapi; the same
  # values on every architecture).
  PtraceCont = 7.cint
  PtraceDetach = 17.cint
  PtraceGetEventMsg = 0x4201.cint
  PtraceSeize = 0x4206.cint
  PtraceOTraceFork = 0x02
  PtraceOTraceVfork = 0x04
  PtraceEventFork = 1
  PtraceEventVfork = 2
  WaitAll = 0x40000000.cint          # __WALL

proc ptrace(request: cint; pid: Pid; address, data: pointer): clong
  {.importc, header: "<sys/ptrace.h>", sideEffect.}

proc losses(dep: MonitorDepFile): seq[string] =
  for r in dep.records:
    if r.kind == mrEventLoss: result.add r.detail

proc pidsNamed(loss, prefix: string): seq[int] =
  ## The `pids=` list of a guard loss that starts with `prefix`.
  if not loss.startsWith(prefix): return
  let at = loss.find(" pids=")
  if at < 0: return
  for word in loss[at + 6 .. ^1].split(' ')[0].split(','):
    try: result.add parseInt(word)
    except ValueError: discard

proc procState(pid: int): char =
  ## Field 3 of /proc/<pid>/stat; '\0' when the process is gone.
  try:
    let text = readFile("/proc/" & $pid & "/stat")
    let close = text.rfind(')')
    if close < 0 or close + 2 >= text.len: return '?'
    text[close + 2]
  except IOError, OSError:
    '\0'

proc deadlinePassed(t0: MonoTime; ms: int): bool =
  inMilliseconds(getMonoTime() - t0) > ms

# The hook runs inside the guard, which is `raises: []`; a failure in it is
# recorded here and asserted by the test, never raised through the guard.
var
  hookMode = ""     ## "fork-killed", "fork-exit", "kill"; "" = do nothing
  hookDone = false
  hookError = ""
  pidFile = ""
  rootPid = 0       ## the root, read from the pid file it wrote
  pPid = 0          ## P, read from the same file
  cPid = 0          ## C, as the kernel reported it (case 1)
  sweptWhenActed = 0

proc failHook(msg: string) =
  if hookError.len == 0: hookError = msg

proc placeNextPidBelow(limit: int): bool =
  ## Make the next pid this namespace allocates the highest free pid below
  ## `limit`, i.e. one the sweep has already passed. Never the reaped root's
  ## pid: the guard does not look at that pid at all, which would hide C for
  ## a reason other than the one under test.
  var x = limit - 1
  while x >= 2 and (dirExists("/proc/" & $x) or x == rootPid): dec x
  if x < 2:
    failHook("no free pid below P=" & $limit)
    return false
  try:
    writeFile("/proc/sys/kernel/ns_last_pid", $(x - 1))
  except IOError, OSError:
    failHook("cannot write ns_last_pid: " & getCurrentExceptionMsg())
    return false
  true

proc awaitState(pid: int; states: set[char]): bool =
  let t0 = getMonoTime()
  while procState(pid) notin states:
    if deadlinePassed(t0, 10_000):
      failHook("pid " & $pid & " never reached " & $states & " (state " &
        $procState(pid) & ")")
      return false
    sleep(1)
  true

proc awaitGone(pid: int): bool =
  ## Until `pid` is gone or a zombie, reaping it if this process may.
  let t0 = getMonoTime()
  while true:
    var status: cint
    discard posix.waitpid(Pid(pid), status, WNOHANG or WaitAll)
    let st = procState(pid)
    if st == '\0' or st == 'Z': return true
    if deadlinePassed(t0, 10_000):
      failHook("pid " & $pid & " did not die (state " & $st & ")")
      return false
    sleep(1)

proc awaitForkEvent(p: int): int =
  ## Wait for the seized `p` to stop at its fork event; the child's pid.
  ## Every other stop (the group stop P was in when it was seized, the
  ## SIGCONT that ends it) is passed through.
  let t0 = getMonoTime()
  while true:
    var status: cint
    let r = posix.waitpid(Pid(p), status, WNOHANG or WaitAll)
    if r == Pid(p):
      if (status and 0xff) != 0x7f:
        failHook("P ended before it forked, status=" & $status)
        return 0
      let event = (status shr 16) and 0xff
      if event == PtraceEventFork or event == PtraceEventVfork:
        var msg: culong
        if ptrace(PtraceGetEventMsg, Pid(p), nil, addr msg) != 0:
          failHook("PTRACE_GETEVENTMSG failed: errno=" & $errno)
          return 0
        return int(msg)
      let sig = if event == 0: int((status shr 8) and 0xff) else: 0
      discard ptrace(PtraceCont, Pid(p), nil, cast[pointer](sig))
    elif r < 0:
      failHook("waitpid(P) failed: errno=" & $errno)
      return 0
    if deadlinePassed(t0, 10_000):
      failHook("P did not fork")
      return 0
    sleep(1)

proc awaitFirstStop(c: int): bool =
  ## C's first stop: the kernel holds a fork child of a seized tracee before
  ## it returns to user space, so before its atfork handler.
  let t0 = getMonoTime()
  while true:
    var status: cint
    let r = posix.waitpid(Pid(c), status, WNOHANG or WaitAll)
    if r == Pid(c):
      if (status and 0xff) == 0x7f: return true
      failHook("C ended before its first stop, status=" & $status)
      return false
    if r < 0 or deadlinePassed(t0, 10_000):
      failHook("C did not stop: errno=" & $errno)
      return false
    sleep(1)

proc sweepHook(pid: int) {.nimcall, gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    if hookMode.len == 0 or hookDone: return
    try:
      if pPid == 0:
        let words = readFile(pidFile).splitWhitespace()
        pPid = parseInt(words[0])
        rootPid = parseInt(words[1])
      if pid != pPid: return
      hookDone = true
      sweptWhenActed = pid
      case hookMode
      of "fork-killed":
        # P stops itself before it forks; seize it there.
        if not awaitState(pPid, {'T', 't'}): return
        if ptrace(PtraceSeize, Pid(pPid), nil,
            cast[pointer](PtraceOTraceFork or PtraceOTraceVfork)) != 0:
          failHook("PTRACE_SEIZE failed: errno=" & $errno)
          return
        if not placeNextPidBelow(pPid): return
        discard posix.kill(Pid(pPid), SIGCONT)
        cPid = awaitForkEvent(pPid)
        if cPid == 0: return
        # P is stopped inside the kernel's fork, its ledger write for C not yet
        # made: kill it there, as an outside SIGKILL in that window would.
        discard posix.kill(Pid(pPid), SIGKILL)
        if not awaitGone(pPid): return
        discard awaitFirstStop(cPid)
      of "fork-exit":
        if not awaitState(pPid, {'T'}): return
        if not placeNextPidBelow(pPid): return
        discard posix.kill(Pid(pPid), SIGCONT)
        discard awaitGone(pPid)
      of "kill":
        discard posix.kill(Pid(pPid), SIGKILL)
        discard awaitGone(pPid)
      else:
        failHook("unknown hook mode " & hookMode)
    except CatchableError as e:
      failHook(e.msg)

proc reapAll() =
  ## This process is pid 1 of its namespace, so orphans of the tree are its
  ## children: reap whatever has exited.
  var status: cint
  while posix.waitpid(Pid(-1), status, WNOHANG or WaitAll) > 0: discard

if getEnv(InnerEnv) != "1":
  suite "Linux descendant guard: a process that vanished during the sweep":
    test "runs in a private user and pid namespace":
      let flags = @["--pid", "--fork", "--mount-proc", "--propagation",
        "slave"]
      let refusal = usernsRefusal(flags)
      if refusal.len > 0:
        skipOrRequireUserns(refusal)
      else:
        let buildShim = execCmdEx("bash " & quoteShell(repoRoot / "scripts" /
          "build_shim.sh"))
        check buildShim.exitCode == 0
        if buildShim.exitCode != 0: echo buildShim.output
        putEnv(InnerEnv, "1")
        let p = startProcess(findExe("unshare"),
          args = @["--user", "--map-root-user"] & flags & @[getAppFilename()],
          options = {poParentStreams})
        let code = p.waitForExit()
        p.close()
        delEnv(InnerEnv)
        check code == 0
else:
  suite "Linux descendant guard: a process that vanished during the sweep":
    doAssert getCurrentProcessId() == 1,
      "the inner run must be pid 1 of its own pid namespace"
    doAssert findShimLibrary().len > 0
    let work = expandFilename(createTempDir("io-mon-linux-sweep-vanish-", ""))
    let sh = findExe("sh")
    doAssert sh.len > 0
    # Use and free a few low pids, so a free pid below P exists.
    for _ in 0 ..< 4: discard execCmd("true")
    putEnv("IO_MON_LINUX_DESCENDANT_GRACE_MS", "0")
    putEnv("IO_MON_LINUX_DESCENDANT_POLL_MS", "10")
    linuxTreeGuardSweepHook = sweepHook

    var serial = 0
    var marker: string

    proc capture(mode: string): MonitorResult =
      ## The root starts P detached, writes "P root" to the pid file and
      ## exits. P stops itself; continued, it forks C (`sh -c … &`) and exits.
      ## C stops itself; continued, it writes `marker`.
      inc serial
      hookMode = mode
      hookDone = false
      hookError = ""
      rootPid = 0
      pPid = 0
      cPid = 0
      sweptWhenActed = 0
      pidFile = work / ("p-" & $serial & ".pid")
      marker = work / ("marker-" & $serial)
      let cScript = "kill -STOP $$; echo escaped > \"$1\""
      let pScript = "kill -STOP $$; sh -c \"$2\" sh \"$1\" & exit 0"
      let rootScript = "sh -c \"$1\" sh \"$2\" \"$3\" " &
        "</dev/null >/dev/null 2>&1 & echo $! $$ > \"$4\""
      result = runMonitored(FsSnoopRequest(
        command: @[sh, "-c", rootScript, "sh", pScript, marker, cScript,
          pidFile],
        depFilePath: work / ("capture-" & $serial & ".iomon")))
      hookMode = ""

    proc releaseC(c: int): bool =
      ## Let C (detached from this tracer if it is held) write its marker.
      if procState(c) == 't':
        discard ptrace(PtraceDetach, Pid(c), nil, nil)
      let t0 = getMonoTime()
      while not fileExists(marker) and not deadlinePassed(t0, 10_000):
        if procState(c) == 'T': discard posix.kill(Pid(c), SIGCONT)
        sleep(5)
      sleep(20)
      reapAll()
      fileExists(marker) and readFile(marker) == "escaped\n"

    teardown:
      reapAll()

    test "1. a child created behind the sweep by a process killed during it " &
        "is not missed":
      let res = capture("fork-killed")
      let ls = res.depFile.losses
      checkpoint("hook error: " & hookError)
      checkpoint("P=" & $pPid & " C=" & $cPid & " acted at sweep pid=" &
        $sweptWhenActed)
      checkpoint("completeness=" & $res.completeness & " losses=" &
        ls.join(" | "))
      check hookError == ""
      check res.exitCode == 0
      # The scenario happened: the sweep reached P, P forked C behind it.
      check sweptWhenActed == pPid and pPid > 0
      check cPid > 0 and cPid < pPid
      let named = ls.anyIt(cPid in it.pidsNamed(StillLive) or
        cPid in it.pidsNamed(RecordedLive))
      # C was alive when the capture closed: released now, it does I/O.
      let cRan = releaseC(cPid)
      check cRan
      if res.completeness == mcComplete:
        checkpoint("ESCAPE: the guard graded the capture mcComplete while C " &
          "(pid " & $cPid & "), forked behind the /proc sweep by P (pid " &
          $pPid & ", SIGKILLed during that sweep), was alive; C wrote " &
          marker & " after the capture closed: " & $cRan)
      check res.completeness == mcIncomplete
      check named

    test "2. control: a child whose creator exited normally is named":
      let res = capture("fork-exit")
      let ls = res.depFile.losses
      checkpoint("hook error: " & hookError)
      checkpoint("completeness=" & $res.completeness & " losses=" &
        ls.join(" | "))
      check hookError == ""
      check res.exitCode == 0
      check sweptWhenActed == pPid and pPid > 0
      # C's pid is whatever the ledger and the sweep name; it is the one
      # live process of the tree.
      var named: seq[int]
      for l in ls:
        named.add l.pidsNamed(StillLive)
        named.add l.pidsNamed(RecordedLive)
      check res.completeness == mcIncomplete
      check named.len > 0
      check named.allIt(it < pPid)
      check named.len == 0 or releaseC(named[0])

    test "3. control: a process killed during the sweep with no child is " &
        "complete":
      let res = capture("kill")
      checkpoint("hook error: " & hookError)
      checkpoint("losses=" & res.depFile.losses.join(" | "))
      check hookError == ""
      check res.exitCode == 0
      check sweptWhenActed == pPid and pPid > 0
      check res.completeness == mcComplete
      check res.depFile.losses.len == 0
