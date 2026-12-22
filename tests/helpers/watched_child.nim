## watched_child — run a long child process under a progress watchdog and a
## deadline, so a stress test ends within a bound it states itself.
##
## A stress test that only waits for its child (read the output to the end,
## then `waitForExit`) cannot tell a child that is slow from one that has
## stopped: both leave nothing in the log until the suite's own cap kills the
## run. `runWatched` instead reads the child's output as it arrives and
## expects the child to print `progress <n>` lines, where `<n>` is a counter
## of completed work that only grows. It ends the child, and says which way it
## ended, when:
##
## * the counter has not grown for `stallLimit` (`wcStalled`): the child is
##   not making progress at all, which no amount of load explains; or
## * `deadline` has passed while the counter still grows (`wcOverDeadline`):
##   the child is slow, not stopped.
##
## In both cases the child's threads are described before it is killed: each
## thread's scheduler state and kernel wait channel from `/proc`, and, where
## `gdb` is on `PATH` and the child allowed it to attach, every thread's
## backtrace. Under Yama `ptrace_scope = 1` (the common default) only an
## ancestor may attach, and the `gdb` started here is the child's sibling, so
## a child that wants its backtraces taken calls
## `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` first
## (https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html). That is the evidence that
## separates a lock convoy (threads parked, the holder runnable and advancing)
## from a deadlock (a holder that does not advance, or a lock no thread holds).
##
## Linux only: it reads `/proc/<pid>/task`.

import std/[monotimes, os, osproc, posix, strtabs, strutils, times]

type
  WatchedEnd* = enum
    wcExited        ## the child exited (or was killed by a signal) by itself
    wcStalled       ## no progress for `stallLimit`; killed by the watchdog
    wcOverDeadline  ## still progressing at `deadline`; killed by the watchdog

  WatchedRun* = object
    ended*: WatchedEnd
    code*: int              ## exit code (`-1` when the watchdog killed it)
    output*: string         ## everything the child wrote to stdout + stderr
    progress*: int64        ## the last `progress <n>` the child printed
    progressLines*: int     ## how many `progress` lines it printed
    elapsed*: Duration
    sinceProgress*: Duration  ## how long the counter had not grown at the end
    threads*: string        ## the thread description, when the watchdog fired

const ProgressPrefix* = "progress "

proc readSmall(path: string): string =
  try: readFile(path).strip() except CatchableError: "?"

proc describeThreads*(pid: int): string =
  ## One line per thread of `pid`: tid, name, scheduler state (`R` running,
  ## `S` sleeping, `D` uninterruptible, ...) and the kernel function it waits
  ## in (`futex_wait...` for a thread parked on a lock); then, when `gdb` is
  ## available and allowed to attach, every thread's backtrace.
  let taskDir = "/proc/" & $pid & "/task"
  var lines: seq[string]
  try:
    for kind, path in walkDir(taskDir):
      let tid = path.extractFilename
      let stat = readSmall(path / "stat")
      # Field 3 (state) follows the parenthesised comm, which may hold spaces.
      let close = stat.rfind(')')
      let state =
        if close >= 0 and close + 2 < stat.len: $stat[close + 2] else: "?"
      lines.add tid & " " & readSmall(path / "comm") & " state=" & state &
        " wchan=" & readSmall(path / "wchan")
  except CatchableError as e:
    lines.add "cannot list " & taskDir & ": " & e.msg
  result = "threads of " & $pid & ":\n  " & lines.join("\n  ")
  # Not following symlinks: under Nix `timeout` is a link to the coreutils
  # multi-call binary, which picks the tool by the name it was started as.
  let gdb = findExe("gdb", followSymlinks = false)
  let timeoutExe = findExe("timeout", followSymlinks = false)
  if gdb.len == 0 or timeoutExe.len == 0:
    result.add "\n(no backtraces: gdb or timeout is not on PATH)"
    return
  # Bounded, so a gdb that cannot attach never becomes the next hang.
  let (bt, code) = execCmdEx(quoteShell(timeoutExe) & " 60 " &
    quoteShell(gdb) & " -nx -batch -p " & $pid &
    " -ex 'set pagination off' -ex 'thread apply all bt'")
  result.add "\ngdb (exit " & $code & "):\n" & bt

proc killTree(pid: int) =
  ## SIGKILL `pid` and every process descended from it, children first found
  ## through `/proc/<pid>/task/*/children`.
  var frontier = @[pid]
  var all: seq[int]
  while frontier.len > 0:
    let p = frontier.pop()
    all.add p
    try:
      for kind, task in walkDir("/proc/" & $p & "/task"):
        for child in readSmall(task / "children").splitWhitespace():
          try: frontier.add parseInt(child) except ValueError: discard
    except CatchableError:
      discard
  for p in all:
    discard posix.kill(Pid(p), SIGKILL)

proc scanProgress(run: var WatchedRun; fromPos: int): int =
  ## Parse the complete lines of `run.output` starting at `fromPos`; update
  ## `run.progress` from `progress <n>` lines. Returns where the next
  ## (incomplete) line starts.
  result = fromPos
  while true:
    let nl = run.output.find('\n', result)
    if nl < 0: break
    let line = run.output[result ..< nl].strip()
    if line.startsWith(ProgressPrefix):
      try:
        run.progress = parseBiggestInt(line[ProgressPrefix.len .. ^1].strip())
        inc run.progressLines
      except ValueError:
        discard
    result = nl + 1

proc runWatched*(cmd: string; args: seq[string]; env: StringTableRef;
                 stallLimit: Duration; deadline: MonoTime): WatchedRun =
  ## Run `cmd` and watch it; see the module documentation. The child's stdout
  ## and stderr are merged into `result.output`.
  let started = getMonoTime()
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut})
  let fd = p.outputHandle
  var lastAdvance = started
  var lastProgress = -1'i64
  var scanned = 0
  var buf: array[65536, char]
  var eof = false
  while not eof:
    var pfd = TPollfd(fd: fd, events: POLLIN)
    let ready = posix.poll(addr pfd, 1, 250)
    if ready > 0:
      let n = posix.read(fd, addr buf[0], buf.len)
      if n > 0:
        let at = result.output.len
        result.output.setLen(at + n)
        copyMem(addr result.output[at], addr buf[0], n)
        scanned = scanProgress(result, scanned)
      elif n == 0 or (n < 0 and errno != EINTR and errno != EAGAIN):
        eof = true
    elif ready < 0 and errno != EINTR:
      eof = true
    let now = getMonoTime()
    if result.progress > lastProgress:
      lastProgress = result.progress
      lastAdvance = now
    if eof:
      break
    let stalled = now - lastAdvance >= stallLimit
    if stalled or now >= deadline:
      result.ended = if stalled: wcStalled else: wcOverDeadline
      result.threads = describeThreads(p.processID)
      killTree(p.processID)
      discard p.waitForExit()
      p.close()
      result.code = -1
      result.elapsed = getMonoTime() - started
      result.sinceProgress = getMonoTime() - lastAdvance
      return
  result.ended = wcExited
  result.code = p.waitForExit()
  p.close()
  result.elapsed = getMonoTime() - started
  result.sinceProgress = getMonoTime() - lastAdvance

proc outputTail*(run: WatchedRun; maxLines = 40): string =
  ## The last `maxLines` lines the child wrote other than its `progress`
  ## lines: what it said about itself, for a failure report.
  var kept: seq[string]
  for line in run.output.splitLines():
    if not line.startsWith(ProgressPrefix) and line.len > 0:
      kept.add line
  kept[max(0, kept.len - maxLines) .. ^1].join("\n")

proc summary*(run: WatchedRun): string =
  ## A one-line account of how `run` ended, for a test's log and checkpoints.
  let how = case run.ended
    of wcExited: "exited with code " & $run.code
    of wcStalled: "STALLED (no progress for " &
      $run.sinceProgress.inSeconds & " s), killed"
    of wcOverDeadline: "still progressing at the deadline, killed"
  how & " after " & $run.elapsed.inMilliseconds & " ms at progress " &
    $run.progress & " (" & $run.progressLines & " progress lines)"
