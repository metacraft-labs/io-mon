## test_io_mon_merge_never_blocks_on_a_special_entry — the merge reads only
## regular files from a capture directory, never blocks on any other entry,
## and grades an entry it cannot use as event loss.
##
## WHY. A monitored command can write to its own fragment directory (the
## shim needs it writable; `REPRO_MONITOR_FRAGMENT_DIR` names it). The merge
## walks that directory with `walkDir`, which reports a FIFO, a socket or a
## device node as `pcFile`, and it used to read every `*.iomon-frag` entry
## with `readFile`. `open(O_RDONLY)` on a FIFO with no writer does not
## return, so a command that ran
##
##   mkfifo "$REPRO_MONITOR_FRAGMENT_DIR/zz.iomon-frag"
##
## left its monitor driver, and any build waiting on it, blocked for ever
## once the command exited. Measured with `io-mon run` built from io-mon
## `cff8eb7`: killed by a 30 s timeout, exit 137; the same command without
## the `mkfifo` exits 0. The breakaway-report fold reads its directory the
## same way, so a FIFO named like a report stalled it too.
##
## THE RULE GRADED HERE. The merge opens each entry without blocking and
## without following a link (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW`) and reads
## it only when `fstat` says it is a regular file. A fragment-named entry that
## is anything else (a FIFO, a symlink, a directory) is evidence the merge
## cannot use, so the capture is graded `mcIncomplete`, exactly as for a
## fragment it cannot read; the readable fragments beside it are still
## merged. A report-named entry is never opened at all: no version 1 report
## is trusted, so whatever is there is only named in an event loss. Nothing
## blocks: a watchdog alarm fails this
## program if any merge does not return.
##
## The shim obeys the same rule on its side: it opens its fragment with
## `O_NONBLOCK` and accepts only a regular file, and opens each loss frame
## with `O_NONBLOCK`, so a FIFO the command leaves at one of those names
## cannot block the command inside its monitor either. The shared
## dependency set's shard files obey it too (nim-shm-gset opens them by name
## only as regular files, without blocking): the last case.
##
## NO MOCKS: the real merge over real FIFOs, links and directories, and, on
## Linux, the real `io-mon run` CLI with the real shim over a real shell.

import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strtabs, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer
import build_test_cli
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  WatchdogSeconds = 120
    ## Far longer than any merge here takes (milliseconds). The alarm is what
    ## turns the defect, a merge that never returns, into a failing exit.

var watchdogCase: array[256, char]
  ## The case the watchdog names when it fires. A fixed buffer, so the
  ## signal handler reads it without touching the allocator.

proc setWatchdogCase(name: string) =
  let n = min(name.len, watchdogCase.len - 1)
  for i in 0 ..< n: watchdogCase[i] = name[i]
  watchdogCase[n] = '\0'

proc c_strlen(s: cstring): csize_t {.importc: "strlen", header: "<string.h>".}

proc onWatchdog(sig: cint) {.noconv.} =
  const prefix = "\nWATCHDOG: the merge blocked; case: "
  discard posix.write(2, prefix.cstring, prefix.len)
  discard posix.write(2, addr watchdogCase[0], int(c_strlen(cast[cstring](addr watchdogCase[0]))))
  discard posix.write(2, "\n".cstring, 1)
  exitnow(3)

proc armWatchdog(name: string) =
  setWatchdogCase(name)
  discard alarm(WatchdogSeconds.cint)

proc disarmWatchdog() =
  discard alarm(0)

signal(SIGALRM, onWatchdog)

proc start(pid: uint64): MonitorRecord =
  MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart, osPid: pid)

proc makeFifo(path: string) =
  if mkfifo(path.cstring, 0o644.Mode) != 0:
    raiseOSError(osLastError(), "mkfifo " & path)

proc lossDetails(dep: MonitorDepFile): seq[string] =
  for r in dep.records:
    if r.kind == mrEventLoss: result.add r.detail

proc hasStart(dep: MonitorDepFile; pid: uint64): bool =
  for r in dep.records:
    if r.kind == mrProcessStart and r.osPid == pid: return true

suite "io-mon merge — a non-regular entry in the fragment directory":
  var work, frag: string

  setup:
    work = createTempDir("io-mon-merge-special-", "")
    frag = work / "frags"
    createDir(frag)
    # A readable fragment beside the hostile entry: its evidence must survive.
    appendFragmentRecord(frag, start(4321'u64))

  teardown:
    disarmWatchdog()
    removeDir(work)

  test "control: a fragment directory of regular fragments stays complete":
    armWatchdog("control")
    let dep = mergeFragments(frag, work / "out.iomon")
    disarmWatchdog()
    check dep.completeness == mcComplete
    check dep.hasStart(4321'u64)

  test "a FIFO named like a fragment: the merge returns, graded incomplete":
    makeFifo(frag / "zz.iomon-frag")
    armWatchdog("FIFO fragment")
    let dep = mergeFragments(frag, work / "out.iomon")
    disarmWatchdog()
    check dep.completeness == mcIncomplete
    check dep.hasStart(4321'u64)
    var named = false
    for d in dep.lossDetails:
      if "zz.iomon-frag" in d: named = true
    checkpoint($dep.lossDetails)
    check named

  test "a symlink named like a fragment, to a FIFO, is not followed":
    makeFifo(work / "elsewhere-fifo")
    createSymlink(work / "elsewhere-fifo", frag / "ln.iomon-frag")
    armWatchdog("symlink to FIFO")
    let dep = mergeFragments(frag, work / "out.iomon")
    disarmWatchdog()
    check dep.completeness == mcIncomplete
    check dep.hasStart(4321'u64)

  test "a symlink named like a fragment, to a valid fragment, is not followed":
    # The target decodes cleanly; the link is still not an entry the producer
    # writes, so its records are not taken and the capture is incomplete.
    let other = work / "other"
    createDir(other)
    appendFragmentRecord(other, start(777'u64))
    var target = ""
    for kind, p in walkDir(other):
      if p.endsWith(".iomon-frag"): target = p
    require target.len > 0
    closeFragmentSlot()
    createSymlink(target, frag / "ln2.iomon-frag")
    armWatchdog("symlink to fragment")
    let dep = mergeFragments(frag, work / "out.iomon")
    disarmWatchdog()
    check dep.completeness == mcIncomplete
    check not dep.hasStart(777'u64)

  test "a directory named like a fragment is graded incomplete":
    createDir(frag / "d.iomon-frag")
    armWatchdog("directory fragment")
    let dep = mergeFragments(frag, work / "out.iomon")
    disarmWatchdog()
    check dep.completeness == mcIncomplete

  test "a FIFO named like a breakaway report: the merge returns":
    let reports = work / "reports"
    createDir(reports)
    makeFifo(reports / "report-1-2-0.io-mon-report")
    armWatchdog("FIFO report")
    let dep = mergeFragments(frag, work / "out.iomon", reports)
    disarmWatchdog()
    # The merge never opens a report file: a version 1 report cannot be
    # attributed to its writer, so whatever is there is named in an event
    # loss (docs/contributors/breakaway-report-authentication.md §5) and the
    # grade is `mcIncomplete`. (It used to be read and found empty, leaving
    # the grade to the fragments; naming it instead is the fix.)
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      it.detail == V1BreakawayReportLossDetail &
        (reports / "report-1-2-0.io-mon-report"))
    check dep.hasStart(4321'u64)

when defined(linux):
  proc descendants(root: int): seq[int] =
    ## Every live descendant of `root`, from each `/proc/<pid>/stat`'s ppid
    ## field (proc(5)). Read before any is killed, so none is reparented.
    var parentOf: seq[(int, int)]
    for kind, path in walkDir("/proc"):
      let name = extractFilename(path)
      if kind != pcDir or name.len == 0 or not name[0].isDigit: continue
      try:
        let stat = readFile(path / "stat")
        let fields = stat[stat.rfind(')') + 2 .. ^1].splitWhitespace()
        parentOf.add (parseInt(name), parseInt(fields[1]))
      except CatchableError:
        discard
    var frontier = @[root]
    while frontier.len > 0:
      let p = frontier.pop()
      for (child, parent) in parentOf:
        if parent == p:
          result.add child
          frontier.add child

  proc runBounded(cmd: string; args: seq[string]; env: StringTableRef;
                  limitMs: int): tuple[code: int; timedOut: bool] =
    ## Run the CLI and kill it if it outlives `limitMs`: a stalled driver must
    ## fail the test, not hang it. On a timeout the whole tree is killed, so
    ## a monitored process blocked inside its shim does not outlive the test.
    let p = startProcess(cmd, args = args, env = env,
      options = {poParentStreams})
    var waited = 0
    while p.running and waited < limitMs:
      sleep(50)
      inc waited, 50
    if p.running:
      for d in descendants(p.processID):
        discard posix.kill(Pid(d), SIGKILL)
      p.kill()
      discard p.waitForExit()
      p.close()
      return (-1, true)
    result = (p.waitForExit(), false)
    p.close()

  suite "io-mon run — a command that leaves a FIFO in its fragment directory":
    let cli = buildTestCli(repoRoot)
    let shim = buildPrivateLinuxShim(repoRoot)

    for shmDisabled in [false, true]:
      let transport = if shmDisabled: "file transport" else: "default transport"
      test "the driver exits and grades the capture incomplete (" & transport & ")":
        let work = createTempDir("io-mon-run-fifo-", "")
        defer: removeDir(work)
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs():
          if not k.startsWith("REPRO_MONITOR_") and k != "LD_PRELOAD":
            env[k] = v
        env["REPRO_MONITOR_SHIM_LIB"] = shim
        if shmDisabled:
          env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
        # Control first: the same command without the FIFO is complete.
        let ctlDep = work / "control.iomon"
        let ctl = runBounded(cli, @["run", "--depfile", ctlDep, "--",
          "/bin/sh", "-c", "true"], env, 60_000)
        require not ctl.timedOut
        check ctl.code == 0
        check readMonitorDepFile(ctlDep).completeness == mcComplete
        let dep = work / "fifo.iomon"
        let r = runBounded(cli, @["run", "--depfile", dep, "--",
          "/bin/sh", "-c", "mkfifo \"$REPRO_MONITOR_FRAGMENT_DIR/zz.iomon-frag\""],
          env, 60_000)
        check not r.timedOut
        if not r.timedOut:
          require fileExists(dep)
          check readMonitorDepFile(dep).completeness == mcIncomplete

    test "a FIFO at the root's own fragment name does not block its shim (file transport)":
      # On the file transport the root shell's shim has already written its
      # fragment `repro-monitor-<pid>-<tid>.iomon-frag`. The shell swaps it for
      # a FIFO and execs, so the shim reopens that name for appending. A
      # write-only open of a FIFO with no reader blocks, which held the
      # monitored process (and so the driver waiting on it) for ever.
      # Measured at io-mon `cff8eb7`: killed by a 20 s timeout. The open is
      # now non-blocking and accepts only a regular file, and the merge grades
      # the FIFO it finds there as event loss.
      let work = createTempDir("io-mon-run-own-fifo-", "")
      defer: removeDir(work)
      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs():
        if not k.startsWith("REPRO_MONITOR_") and k != "LD_PRELOAD":
          env[k] = v
      env["REPRO_MONITOR_SHIM_LIB"] = shim
      env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
      let script = "cd \"$REPRO_MONITOR_FRAGMENT_DIR\" || exit 9; " &
        "n=0; for f in repro-monitor-*.iomon-frag; do " &
        "[ -f \"$f\" ] || continue; unlink \"$f\"; mkfifo \"$f\"; n=$((n+1)); " &
        "done; [ $n -gt 0 ] || exit 8; exec /bin/sh -c :"
      let dep = work / "own-fifo.iomon"
      let r = runBounded(cli, @["run", "--depfile", dep, "--",
        "/bin/sh", "-c", script], env, 60_000)
      check not r.timedOut
      if not r.timedOut:
        # 8 or 9 would mean the scenario never set up its FIFO.
        check r.code == 0
        require fileExists(dep)
        check readMonitorDepFile(dep).completeness == mcIncomplete

    when defined(amd64):
      test "a FIFO at a loss frame's name does not block the shim's loss writer":
        # Besides its ordinary fragment, the Linux shim writes a loss frame
        # into `repro-monitor-<pid>-<tid><suffix>.iomon-frag` when a thread
        # enters an image it cannot follow (here: an exec of a freestanding
        # static binary from a thread whose recording is disabled, the
        # suffix `-exec-loss`). The command knows its pid and tid, so it can
        # plant a FIFO at that name first. The loss writer opened it
        # write-only without `O_NONBLOCK`, which waits for a reader for ever.
        # Measured with io-mon `cff8eb7` plus the merge fix above: killed by
        # a timeout on both transports. Control: the same program with no
        # FIFO exits 0 with the loss written.
        #
        # The thread is muted through `repro_test_shim_mute_current_thread`,
        # which only a shim built with the test-only define
        # `-d:ioMonShimMuteTest` exports. It used to use
        # `repro_monitor_shim_disable_current_thread`, which every shim
        # exported to every program until that was removed as a way for a
        # program to hide its own reads. Without the entry the program exits
        # 7 and the case fails.
        let muteShim = buildPrivateLinuxShimWithFlags(repoRoot,
          ["-d:ioMonShimMuteTest"])
        let work = createTempDir("io-mon-run-loss-fifo-", "")
        defer: removeDir(work)
        let cc = getEnv("CC", "cc")
        let staticExit = work / "static-exit"
        writeFile(staticExit & ".c",
          "__asm__(\".text\\n.global _start\\n_start:\\n  mov $60, %eax\\n" &
          "  xor %edi, %edi\\n  syscall\\n  hlt\\n\");\n")
        let plant = work / "plant"
        writeFile(plant & ".c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
/* argv[1]: the static binary to exec; argv[2], when present: plant a FIFO at
 * this thread's exec-loss frame name first. */
int main(int argc, char **argv) {
  const char *dir = getenv("REPRO_MONITOR_FRAGMENT_DIR");
  if (!dir) return 9;
  char p[4096];
  long pid = getpid(), tid = syscall(SYS_gettid);
  snprintf(p, sizeof p, "%s/repro-monitor-%ld-%ld-exec-loss.iomon-frag",
           dir, pid, tid);
  if (argc > 2 && mkfifo(p, 0644) != 0) return 8;
  void (*disable)(void) = (void (*)(void))dlsym(
      RTLD_DEFAULT, "repro_test_shim_mute_current_thread");
  if (!disable) return 7;
  disable();
  char *a[] = {argv[1], NULL};
  execv(argv[1], a);
  return 6;
}
""")
        for (src, flags) in [(staticExit, @["-static", "-nostdlib",
            "-nostartfiles", "-fno-pie", "-no-pie"]), (plant, @["-ldl"])]:
          let built = execCmdEx(quoteShellCommand(@[cc] & flags &
            @[src & ".c", "-o", src]))
          checkpoint(built.output)
          require built.exitCode == 0
        for shmDisabled in [false, true]:
          checkpoint("file transport: " & $shmDisabled)
          var env = newStringTable(modeCaseSensitive)
          for k, v in envPairs():
            if not k.startsWith("REPRO_MONITOR_") and k != "LD_PRELOAD":
              env[k] = v
          env["REPRO_MONITOR_SHIM_LIB"] = muteShim
          if shmDisabled:
            env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
          let ctlDep = work / ("ctl-" & $shmDisabled & ".iomon")
          let ctl = runBounded(cli, @["run", "--depfile", ctlDep, "--",
            plant, staticExit], env, 60_000)
          require not ctl.timedOut
          check ctl.code == 0
          let dep = work / ("fifo-" & $shmDisabled & ".iomon")
          let r = runBounded(cli, @["run", "--depfile", dep, "--",
            plant, staticExit, "fifo"], env, 60_000)
          check not r.timedOut
          if not r.timedOut:
            check r.code == 0
            require fileExists(dep)
            check readMonitorDepFile(dep).completeness == mcIncomplete

    test "a FIFO in place of the dependency set's shard0 does not block a growing producer":
      # On the default transport the records go into the shared dependency
      # set, whose first shard (`*.shard0`) lives in the fragment directory.
      # The command swaps it for a FIFO, then emits enough distinct records
      # to make the set grow; growing takes the chain lock by opening shard0,
      # and a read-only open of a FIFO with no writer waits for ever.
      # Measured with io-mon `95e6329` (nim-shm-gset `b95bb35`): the shell
      # sat in `wait_for_partner` until a 120 s timeout. Control: the same
      # loop without the swap exits 0, `mcComplete`, in under a second. Fixed
      # in nim-shm-gset (its opens by name accept only a regular file and
      # never block); the grower then counts a growth failure.
      let work = createTempDir("io-mon-run-shard-fifo-", "")
      defer: removeDir(work)
      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs():
        if not k.startsWith("REPRO_MONITOR_") and k != "LD_PRELOAD":
          env[k] = v
      env["REPRO_MONITOR_SHIM_LIB"] = shim
      const grow = "i=0; while [ $i -lt 20000 ]; do " &
        "[ -e \"/nonexistent-io-mon-probe-$i\" ]; i=$((i+1)); done"
      let ctlDep = work / "control.iomon"
      let ctl = runBounded(cli, @["run", "--depfile", ctlDep, "--",
        "/bin/sh", "-c", grow], env, 60_000)
      require not ctl.timedOut
      check ctl.code == 0
      check readMonitorDepFile(ctlDep).completeness == mcComplete
      let script = "cd \"$REPRO_MONITOR_FRAGMENT_DIR\" || exit 9; n=0; " &
        "for f in *.shard0; do [ -f \"$f\" ] || continue; " &
        "unlink \"$f\"; mkfifo \"$f\"; n=$((n+1)); done; " &
        "[ $n -gt 0 ] || exit 8; cd /; " & grow
      let dep = work / "shard-fifo.iomon"
      let r = runBounded(cli, @["run", "--depfile", dep, "--",
        "/bin/sh", "-c", script], env, 60_000)
      check not r.timedOut
      if not r.timedOut:
        # 8 or 9 would mean the scenario never set up its FIFO.
        check r.code == 0
        require fileExists(dep)
        check readMonitorDepFile(dep).completeness == mcIncomplete
