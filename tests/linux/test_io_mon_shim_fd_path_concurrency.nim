## test_io_mon_shim_fd_path_concurrency — regression test (Linux) for the
## shim's allocator-free fd -> path tables.
##
## Guards the Linux LD_PRELOAD shim's fd -> path tracking table against
## cross-thread ORC heap corruption (a sibling of the anonymous-mmap
## ownership-table bug that test_io_mon_shim_thread_local_teardown guards, at a
## different site).
##
## ROOT CAUSE (see io-mon/src/io_mon/shim/linux_pod_tables.nim): the shim's
## ``fdPaths`` map used to be a process-global ``Table[cint, string]`` (and
## ``dirPaths`` / ``streamPaths`` / the observed-input dedup set / the
## empty-fd + inherited-fd sets were process-global ``Table`` / ``HashSet``
## values too). ``updateFdPath`` / ``removeFdPath`` run from EVERY host
## thread's ``open`` / ``close`` hook. Under ``--mm:orc`` the ``Table``
## backing seq and the ``string`` payloads live in the thread-local
## ``MemRegion`` of whichever thread first allocated them, but a ``Table``
## rehash / ``string`` ``=sink`` from a DIFFERENT thread frees a chunk in
## the wrong region and corrupts its free-list — even though ``fdLock``
## serialises access, because the lock does not change which region owns the
## chunk (the shared-heap lock is compiled out under ``gcDestructors``).
##
## This crashed live-Vulkan replay under the monitor: Mesa's
## ``VkLayer_MESA_device_select`` opens ``/sys`` PCI files concurrently
## while the executor runs, so a SIGSEGV surfaced in ``rawDealloc`` off
## ``updateFdPath`` -> ``Table.[]=`` -> ``string`` ``=sink`` (confirmed by
## gdb on ``test_feedback_loop_vk``: 6/6 SIGSEGV pre-fix, 0/6 post-fix).
##
## The fix moves those tables to ``linux_pod_tables``: fixed-capacity
## POD storage whose variable-length path payloads use libc ``malloc`` /
## ``free`` (which IS safe for cross-thread free), so no Nim GC heap is
## touched on the mutation path.
##
## The reproducer is an ORC + threads Nim program whose workers churn the
## shim's fd->path table cross-thread: each iteration opens a long,
## unique-path descriptor plus a ``/dev/null`` descriptor, then drops BOTH
## via ``close_range`` — a close variant the shim does NOT hook, so the
## table entries go stale and the reused fd numbers get their (cross-thread)
## string payloads freed on the next thread's ``open`` overwrite. With the
## fragment writer active (``REPRO_MONITOR_FRAGMENT_DIR`` set) the extra
## record-building heap churn makes the cross-thread free reliably fatal on
## the OLD shim within a few child runs; on the fixed shim it is stable.
##
## BOUNDED RUNTIME. The case states its own bound and ends within it, so that a
## stall is reported as THIS test's failure, with the state it reached, rather
## than as the suite's cap. Before, it read each child's output to the end and
## waited for it with no limit; on a heavily loaded host (load 225-360 on 128
## cores) each child took about 8 minutes, and the 12 runs outlived a 40-minute
## and an 8-hour cap with nothing in the log but the suite header, so nobody
## could say whether the shim had hung or was only slow. Now:
##
## * the child prints `progress <opens done>` every 250 ms, and the watchdog
##   in tests/helpers/watched_child.nim kills a child whose counter has not
##   grown for `StallLimit` and fails the case as a STALL, with every thread's
##   state and backtrace. No load makes eight worker threads complete no
##   `open` at all for that long, so that is a hang, not slowness;
## * child runs start only while the case is inside `SoakBudget`, so a slow
##   host runs fewer of them instead of overrunning; each run keeps the full
##   per-child workload. A child still advancing at `CaseBound` is killed and
##   the case fails as over its bound, with the same state;
## * every child run prints one line with its duration and progress, so the
##   log alone separates a slow run from a stuck one.
##
## The second case proves the watchdog is not vacuous: it builds the shim with
## `-d:ioMonShimFdPathStallTest`, which leaves the fd->path lock held after a
## few thousand updates (a real deadlock in the shim), and requires the run to
## be reported as stalled within `StallLimitDeadlockCase`, with the worker
## threads parked on a futex.

import foreign_preload_isolation

import std/[monotimes, os, osproc, streams, strtabs, strutils, times, unittest]

import io_mon
import build_test_shim
import watched_child

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc buildNim(work, name, source: string): string =
  result = work / name
  let sourcePath = work / (name & ".nim")
  writeFile(sourcePath, source)
  let built = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--mm:orc", "-d:release",
    "--threads:on", "-o:" & result, sourcePath])
  checkpoint(name & " nim c: " & built.output)
  require built.code == 0
  require fileExists(result)

proc ensureShim(): string =
  let buildShim = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
  checkpoint(buildShim.output)
  check buildShim.code == 0
  findShimLibrary()

proc childEnvWith(shimLib, fragDir: string): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): result[k] = v
  result["REPRO_MONITOR_SHIM_LIB"] = shimLib
  result["LD_PRELOAD"] = shimLib
  # The fragment writer must be active: its per-record heap churn is what
  # makes the cross-thread fd->path free reliably fatal on the old shim.
  result["REPRO_MONITOR_FRAGMENT_DIR"] = fragDir
  result["REPRO_MONITOR_SESSION"] = "fd-path-concurrency-run"

const
  Threads = 8
  Batches = 4
  ItersPerThread = 40000
  OpensPerChild = Threads * Batches * ItersPerThread * 2
  ChildRunsMax = 12
    ## The workload of a full run: 12 children of ~2.56 million hooked opens.
  SoakBudget = initDuration(minutes = 10)
    ## No child run STARTS after this much of the case has passed. About 28 s
    ## per child on a lightly loaded 32-core host, so the full 12 fit; a host
    ## where one child takes 8 minutes runs two.
  CaseBound = initDuration(minutes = 25)
    ## The case's own bound: a child still running here is killed and the
    ## case fails, naming the state it reached.
  StallLimit = initDuration(minutes = 3)
    ## No progress at all for this long is a hang, under any load.
  StallLimitDeadlockCase = initDuration(seconds = 20)
    ## The deadlock case knows its child stops; a short limit keeps it quick.

const reproducerNim = """
import std/[atomics, os, posix, strutils]

proc c_syscall(n: clong): clong
  {.importc: "syscall", varargs, header: "<unistd.h>".}
proc prctl(option: cint; arg2: culong): cint
  {.importc: "prctl", varargs, header: "<sys/prctl.h>".}

const
  SYS_close_range = 436   # x86_64
  Threads = """ & $Threads & "\n  Batches = " & $Batches & "\n" & """
  # PR_SET_PTRACER / PR_SET_PTRACER_ANY: let the test's gdb take this
  # process's backtraces under Yama ptrace_scope=1.
  PR_SET_PTRACER = cint(0x59616d61)
  PR_SET_PTRACER_ANY = culong.high

var opensDone: Atomic[int]
var iters: int

proc worker(idx: int) {.thread.} =
  # Long, unique paths -> large heap string payloads. Each iteration
  # registers a fresh fd; close_range drops it WITHOUT the shim's close hook
  # so the table entry goes stale and the reused fd number's (cross-thread)
  # string is freed on the next open's overwrite ``=sink``.
  let pad = "/some/deliberately/long/nonexistent/path/segment/to/force/" &
    "large/heap/string/allocations/for/the/fd/path/table/entry/"
  for i in 0 ..< iters:
    let path = pad & $idx & "_" & $i
    let fd = open(path.cstring, O_RDONLY, 0.Mode)
    let rfd = open(cstring("/dev/null"), O_RDONLY, 0.Mode)
    if rfd >= 0:
      discard c_syscall(SYS_close_range, cuint(rfd), cuint(rfd), cint(0))
    if fd >= 0:
      discard c_syscall(SYS_close_range, cuint(fd), cuint(fd), cint(0))
    discard opensDone.fetchAdd(2, moRelaxed)

proc main() =
  discard prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)
  iters = parseInt(paramStr(1))
  var rl: RLimit
  if getrlimit(RLIMIT_NOFILE, rl) == 0:
    rl.rlim_cur = rl.rlim_max
    discard setrlimit(RLIMIT_NOFILE, rl)
  for batch in 0 ..< Batches:
    var th: array[Threads, Thread[int]]
    for i in 0 ..< Threads:
      createThread(th[i], worker, i)
    # Report progress while the batch runs: the test's watchdog tells a slow
    # child (the counter grows) from a stuck one (it does not).
    var running = true
    while running:
      sleep(250)
      running = false
      for i in 0 ..< Threads:
        if th[i].running: running = true
      stdout.write "progress " & $opensDone.load(moRelaxed) & "\n"
      stdout.flushFile()
    joinThreads(th)

main()
"""

proc watchedFailure(it: int; r: WatchedRun): string =
  ## The account of a child run the watchdog ended, for the case's failure.
  "child run " & $it & " " & r.summary & "\n" & r.threads &
    "\nchild output other than progress (tail):\n" & r.outputTail

suite "io-mon shim fd->path table cross-thread safety":
  let work = getTempDir() / ("io-mon-fd-path-" & $getCurrentProcessId())
  createDir(work)

  test "t_shim_fd_path_concurrency_no_segv":
    let caseStart = getMonoTime()
    let shimLib = ensureShim()
    let child = buildNim(work, "fd_path_child", reproducerNim)
    let caseDeadline = caseStart + CaseBound

    var runs = 0
    var crashes = 0
    var firstBadCode = 0
    var watchdogFired = false
    while runs < ChildRunsMax and getMonoTime() - caseStart < SoakBudget:
      let it = runs
      let fragDir = work / ("frags-" & $it)
      createDir(fragDir)
      let env = childEnvWith(shimLib, fragDir)
      let r = runWatched(child, @[$ItersPerThread], env, StallLimit,
        caseDeadline)
      removeDir(fragDir)   # bound disk use to a single run's fragments
      echo "  child run ", it, ": ", r.summary
      if r.ended != wcExited:
        watchdogFired = true
        checkpoint(watchedFailure(it, r))
        break
      inc runs
      if r.code != 0:
        inc crashes
        if firstBadCode == 0:
          firstBadCode = r.code
          checkpoint("iteration " & $it & " exited with code " & $r.code &
            "\n" & r.output)
      elif r.progress != OpensPerChild:
        # Anti-vacuity: a clean exit must have done the whole workload.
        checkpoint("child run " & $it & " exited 0 after only " &
          $r.progress & " of " & $OpensPerChild & " opens")
        inc crashes
    echo "  ", runs, " of ", ChildRunsMax, " child runs in ",
      (getMonoTime() - caseStart).inSeconds, " s"

    check not watchdogFired
    check runs >= 1
    check crashes == 0
    check firstBadCode == 0

  test "t_shim_fd_path_concurrency_reports_a_deadlocked_shim_as_stalled":
    # The negative control for the watchdog above: a shim that really
    # deadlocks on its fd->path lock must end in a STALL report naming the
    # parked threads, within the stall limit, and never wait forever.
    let shimLib = buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonShimFdPathStallTest"])
    let child = buildNim(work, "fd_path_child", reproducerNim)
    let fragDir = work / "frags-deadlock"
    createDir(fragDir)
    let env = childEnvWith(shimLib, fragDir)
    let r = runWatched(child, @[$ItersPerThread], env,
      StallLimitDeadlockCase, getMonoTime() + initDuration(minutes = 10))
    removeDir(fragDir)
    echo "  deadlocked shim: ", r.summary
    checkpoint(watchedFailure(0, r))
    check r.ended == wcStalled
    # Stopped well short of the full workload: the stall is the shim's.
    check r.progress < OpensPerChild
    # Reported within the stall limit plus the time to describe the threads.
    check r.elapsed < StallLimitDeadlockCase + initDuration(seconds = 90)
    # The workers are parked on the lock the shim never released.
    var parked = 0
    for line in r.threads.splitLines():
      if "wchan=" in line and "futex" in line.split("wchan=")[^1]:
        inc parked
    check parked >= Threads
    # Where gdb could attach, the backtraces name the table update the
    # workers are parked in (gdb is optional: the state lines above are not).
    if "gdb (exit 0)" in r.threads:
      check "podFdPathSet" in r.threads
