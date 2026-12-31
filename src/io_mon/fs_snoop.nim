import std/[atomics, os, osproc, strtabs, strutils, times]
from io_mon/paths import extendedPath

import io_mon/reader
import io_mon/render
import io_mon/types
import io_mon/writer
import io_mon/shm/dep_queue
import io_mon/shim_discovery
import io_mon/blessed_daemon
from io_mon/scratch_reclaim import reclaimStaleScratchDirsAtMostEvery
import io_mon/capture_budget
import io_mon/shm/dep_set_policy
import io_mon/shm/blessed_pin_words
import io_mon/fault_deaths
when defined(macosx) or defined(linux):
  import std/importutils
  import io_mon/nested_capture
export shim_discovery  ## `findShimLibrary`/`ShimLibOverrideEnv` moved to their
                       ## own module (capture-machinery-free so a `--mm:refc`
                       ## consumer can locate the shim without compiling the
                       ## by-value `=destroy`); re-exported here so existing
                       ## `import io_mon` / `import io_mon/fs_snoop` callers are
                       ## unaffected.
# The CONSUMER hosts a nim-shm-gset (the SET transport, a shared-memory
# grow-only set) as the primary Linux dependency channel; it decodes the merged
# set with dep_queue's `decodeDepRecord`. `shmGSetSupported` gates the Linux
# arm; `transport` is nim-shm-gset's host lifecycle.
import shm_gset as shmset_core
import shm_gset/transport as shmset

when defined(linux) or defined(windows) or defined(macosx):
  proc envInt(name: string; defaultValue, minValue: int): int =
    ## A knob of the detached-descendant guard
    ## (docs/contributors/event-transport-and-loss-freedom.md §4.1): unset or
    ## unparsable -> `defaultValue`, below `minValue` -> `minValue`. Shared by
    ## the Linux scan, the Windows job guard and the macOS census so every
    ## platform reads its knobs by one rule.
    let raw = getEnv(name)
    if raw.len == 0:
      return defaultValue
    try:
      result = parseInt(raw)
      if result < minValue:
        result = minValue
    except ValueError:
      result = defaultValue

when defined(linux):
  import std/[algorithm, monotimes, posix, sequtils]
  import io_mon/sha256
  import io_mon/tree_ledger
  import io_mon/inline_site_table
  from io_mon/proc_start_time import predatesRoot
  import io_mon/exec_image_injectability
  import io_mon/linux_reaper_host
  import io_mon/linux_inherited_ignores
  import io_mon/monitor_settings

  const
    LinuxInjectedDescendantGraceMsDefault = 500
    LinuxInjectedDescendantPollMsDefault = 25
    LinuxInjectedDescendantGraceCeilingMsDefault = 5000
      ## The hard ceiling on the extended window (see
      ## `waitForLinuxInjectedDescendants`, "WHY A ROUND THAT ONLY SAW THE
      ## LEDGER GROW DOES NOT END THE WINDOW"). Never below the grace window.
    ## `/proc/<pid>/stat` is one generated line: a 16-byte comm plus ~50 numeric
    ## fields, so 4 KiB holds it with room to spare. A pid whose line somehow did
    ## NOT fit still yields its run state (field 3, immediately after the comm)
    ## and is then treated as "start time unknown", which keeps it a CANDIDATE —
    ## the safe direction, and the same answer HEAD gave.
    ProcStatBufLen = 4096
    ## STARTING capacity for the `/proc/<pid>/environ` read, not a cap: the
    ## read loop doubles the buffer whenever it fills, so an environ larger than
    ## this is read WHOLE and a needle sitting past 64 KiB is still found. That
    ## matters — environs here reach 244 KiB, and a truncating read would be a
    ## missed descendant, i.e. a false `mcComplete`. Sized so the common case
    ## takes one allocation. With the prune armed only a handful of processes
    ## per sweep get this far; with it disabled (`rootStartTicks == 0`) every
    ## process whose environ is readable does.
    ##
    ## THE GROWTH IS NOT PINNED BY THE SUITE, and the reason is worth knowing
    ## before someone "simplifies" it away. Replacing the doubling with a
    ## `break` reddens NOTHING in the tree — not because the fixtures' environs
    ## are small (they are not; a fixture given 320 KiB through
    ## `FsSnoopRequest.env` really carries it) but because `childEnv` composes a
    ## `StringTable` and the two needles land at whatever byte offsets its
    ## iteration order gives them. Measured across padded runs, the SESSION
    ## needle lands late (110 KiB / 543 KiB / 1018 KiB for 360 KiB / 843 KiB /
    ## 1647 KiB environs) while the FRAGMENT_DIR needle lands at 123 B / 4 KiB /
    ## 12 KiB — so the OR of the two conjuncts finds the descendant through the
    ## early needle no matter how badly the read truncates. That is an accident
    ## of hashing over a caller-controlled key set, not a property anything
    ## guarantees, so the growth stays. It IS measured, by driving
    ## `liveInjectedDescendants` directly against a carrier whose ONLY needle
    ## sits at the end of a 400 KiB environ; that check fails without the
    ## doubling and passes with it.
    ProcEnvironChunkLen = 64 * 1024

  proc openat(dirfd: cint; path: cstring; flags: cint): cint
    {.importc, header: "<fcntl.h>", sideEffect.}
  let AT_FDCWD {.importc, header: "<fcntl.h>".}: cint
  proc dirfd(dirp: ptr DIR): cint
    {.importc, header: "<dirent.h>", sideEffect.}

  proc readProcFileAt(dirfd: cint; relPath: cstring; buf: var openArray[char]):
      int =
    ## open+read+close one small `/proc` file into a caller-owned buffer.
    ## `-1` means "could not read it", which every caller treats exactly as the
    ## old `readFile` exception did: skip this pid.
    ##
    ## The point of doing this by hand rather than with `readFile` is that a
    ## `/proc` sweep performs 2-3 of these PER PROCESS ON THE MACHINE, and
    ## `readFile` on a procfs file (apparent size 0) allocates a string, grows
    ## it, and copies — measured at roughly 2x the raw syscall cost, on top of
    ## the GC traffic.
    let fd = openat(dirfd, relPath, O_RDONLY or O_CLOEXEC)
    if fd < 0:
      return -1
    let n = posix.read(fd, addr buf[0], buf.len)
    discard posix.close(fd)
    if n <= 0:
      return -1
    int(n)

  proc parseProcStat(buf: openArray[char]; n: int;
                     state: var char; startTicks: var uint64): bool =
    ## Pull field 3 (run state) and field 22 (start time, in USER_HZ ticks since
    ## boot) out of one `/proc/<pid>/stat` line. Both live after the ')' that
    ## closes the comm field, which is the only field that may itself contain
    ## spaces or parentheses — hence the scan from the END for ')'.
    ##
    ## The RESULT reports only whether the run state was recovered, because that
    ## is the conjunct HEAD's `linuxProcState` gated on and skipped the pid for.
    ## The start time is reported out-of-band: `startTicks = 0` means "could not
    ## tell", and every caller reads that as "do not prune this pid". So a stat
    ## line this parser cannot fully understand costs a wasted environ read, not
    ## a missed descendant.
    startTicks = 0
    var closeParen = -1
    for i in countdown(n - 1, 0):
      if buf[i] == ')':
        closeParen = i
        break
    if closeParen < 0 or closeParen + 2 >= n:
      return false
    state = buf[closeParen + 2]
    var idx = closeParen + 2
    var field = 3
    while idx < n and field < 22:
      while idx < n and buf[idx] != ' ': inc idx
      while idx < n and buf[idx] == ' ': inc idx
      inc field
    if field != 22 or idx >= n:
      return true
    var value = 0'u64
    var digits = 0
    while idx < n and buf[idx] in {'0' .. '9'}:
      value = value * 10 + uint64(ord(buf[idx]) - ord('0'))
      inc idx
      inc digits
    if digits > 0:
      startTicks = value
    true

  proc procStartTicks(pid: uint64): uint64 =
    ## Field 22 of `/proc/<pid>/stat`: when this process was created, in USER_HZ
    ## ticks since boot. `0` means "unknown" (the process is already gone, or
    ## `/proc` is not mounted), and every caller reads `0` as "do not filter" —
    ## i.e. the old exhaustive sweep, never a narrower one.
    ##
    ## PRIVATE on purpose, like `liveInjectedDescendants` itself: `io_mon`
    ## re-exports all of `fs_snoop`, so a `*` here would put a raw `/proc` reader
    ## on the package's public surface for no caller that needs it.
    var buf {.noinit.}: array[ProcStatBufLen, char]
    let path = "/proc/" & $pid & "/stat"
    let n = readProcFileAt(AT_FDCWD, path.cstring, buf)
    if n <= 0:
      return 0
    var state = '\0'
    var ticks = 0'u64
    if not parseProcStat(buf, n, state, ticks):
      return 0
    ticks

  proc environCarriesInvocation(buf: openArray[char]; n: int;
                                sessionNeedle, fragmentNeedle: string): bool =
    ## Does this `/proc/<pid>/environ` image contain either needle as a WHOLE
    ## NUL-delimited entry? Same predicate as the old
    ## `environ.split('\0')` + `==` loop, without materialising one Nim string
    ## per environment variable: environs on a dev box routinely run to 200 KiB,
    ## and the split alone measured ~76 ms across one machine's processes.
    var start = 0
    while start < n:
      var stop = start
      while stop < n and buf[stop] != '\0': inc stop
      let entryLen = stop - start
      if entryLen == sessionNeedle.len and
         equalMem(unsafeAddr buf[start], unsafeAddr sessionNeedle[0],
                  entryLen):
        return true
      if entryLen == fragmentNeedle.len and
         equalMem(unsafeAddr buf[start], unsafeAddr fragmentNeedle[0],
                  entryLen):
        return true
      start = stop + 1
    false

  proc liveInjectedDescendants(runId, fragmentDir: string; rootPid: uint64;
                               minStartTicks: uint64):
      tuple[pids: seq[int]; scanFailed: bool] =
    ## The detached-descendant detector (event-transport-and-loss-freedom.md
    ## §4.1): which processes on this machine still carry THIS monitor's
    ## injection markers in their environment?
    ##
    ## ── THE PREDICATE (unchanged) ──────────────────────────────────────────
    ## A pid counts iff its `/proc/<pid>/stat` is readable, its run state is not
    ## `Z`, its `/proc/<pid>/environ` is readable, and that environ contains
    ## `REPRO_MONITOR_SESSION=<runId>` or `REPRO_MONITOR_FRAGMENT_DIR=<dir>` as
    ## a whole entry. Every one of those conjuncts is still evaluated here, and
    ## a pid failing any of them is skipped exactly as before. What changed is
    ## the ORDER and the START-TIME PRUNE below, not the answer.
    ##
    ## ── WHY THE ORDER CHANGED ──────────────────────────────────────────────
    ## This sweep is O(processes on the machine) and it runs on the critical
    ## path of every `finishMonitor`. The old shape cost ~105 ms per monitored
    ## action on a 900-process box and ~160 ms on the same box at ~1100
    ## processes — measured — because it read `/proc/<pid>/stat` AND the full
    ## `/proc/<pid>/environ` for every process, then split each environ into one
    ## Nim string per variable. Where that time went, measured at 900 processes
    ## by building each step on its own (medians of 25 sweeps):
    ##
    ##   ~105 ms   HEAD
    ##    ~43 ms   raw syscalls instead of `readFile`/`walkDir`/`split`, old
    ##             conjunct order  (so the allocation and copying were the
    ##             LARGEST single item, not the wasted opens)
    ##    ~29 ms   + conjuncts evaluated cheapest-first (below)
    ##   5-11 ms   + the start-time prune
    ##
    ## So the conjuncts are now evaluated cheapest-first:
    ##
    ##   1. `openat` the environ. Failure here is the same skip the old code
    ##      took when `readFile` raised, so this is the SAME test, moved
    ##      earlier: it costs one failed `open` (~10 us) instead of a stat read
    ##      plus a failed open, and on a shared machine it retires ~90% of pids.
    ##   2. read `/proc/<pid>/stat` (state AND start time, one read).
    ##   3. the START-TIME PRUNE (below).
    ##   4. only now, read the environ and scan it.
    ##
    ## ── WHY THE START-TIME PRUNE IS SOUND ──────────────────────────────────
    ## `minStartTicks` is the monitored ROOT's own start time, taken from field
    ## 22 of its `/proc/<pid>/stat` in `startMonitor`. Both needles are minted
    ## before the spawn and travel ONLY through the spawn's environment
    ## (nothing outside `childEnv` writes either name into any
    ## environment), so a process can carry one only by having inherited it
    ## from the root — i.e. only by being a descendant of the root,
    ## and therefore only by having been created after the root was. A process
    ## whose start time is strictly less than the root's is not a descendant of
    ## the root; it is a fact about process creation, not a heuristic, and it
    ## does not depend on permissions, pid ordering, pid reuse, or the clock
    ## (both values are the same kernel counter, in the same units, read from
    ## the same file).
    ##
    ## `minStartTicks == 0` disables the prune entirely, which is what a handle
    ## carries when the root's start time could not be read. That degrades to
    ## the old full sweep — slower, never blinder.
    ##
    ## The prune's soundness is a CROSS-MILESTONE dependency, not a local one:
    ## it holds only because nothing outside `childEnv` ever writes either
    ## needle into any environment. See the note on `childEnv`, which is
    ## where a future editor would break it.
    ##
    ## ── AN OPTIMISATION DELIBERATELY NOT TAKEN ─────────────────────────────
    ## A UID pre-filter — skip any pid whose `/proc/<pid>` is not owned by us,
    ## before doing anything else — was built and measured, and is REJECTED.
    ## It is not even faster once the start-time prune is in place: on a
    ## 900-process box, medians of 25 sweeps, 5.0-6.4 ms with the uid filter
    ## against 5.5-10.7 ms without it, which is inside the run-to-run spread.
    ## And it would not be worth taking if it were, because its premise is not
    ## a fact about process creation but a fact about ptrace permissions: "a
    ## descendant running as another user is one whose environ we could not
    ## have read anyway". That is true for an ordinary host and
    ## FALSE for a privileged one — a host holding `CAP_SYS_PTRACE` (or running
    ## as root) passes `ptrace_may_access` for any pid, so it CAN read the
    ## environ of a setuid or `sudo`-launched descendant that the uid filter
    ## would have skipped. The guard would then be narrowest on exactly the
    ## hosts that can see the most, and nothing here would say why. The
    ## start-time prune has no such dependency: a descendant cannot predate its
    ## own ancestor whatever the caller's capabilities are.
    var dir = opendir("/proc")
    if dir == nil:
      return (@[], true)
    defer: discard closedir(dir)
    let fd = dirfd(dir)
    if fd < 0:
      return (@[], true)
    let selfPid = getCurrentProcessId()
    let sessionNeedle = "REPRO_MONITOR_SESSION=" & runId
    let fragmentNeedle = "REPRO_MONITOR_FRAGMENT_DIR=" & fragmentDir
    var statBuf {.noinit.}: array[ProcStatBufLen, char]
    var envBuf = newSeq[char](ProcEnvironChunkLen)
    var relPath {.noinit.}: array[32, char]
    while true:
      # `readdir` answers `nil` both for "end of directory" and for a read
      # error, told apart only by `errno` — so zeroing it before every call is
      # load-bearing, not hygiene. A read error must become `scanFailed`, which
      # is what publishes an `mrEventLoss` instead of a silent "no descendants".
      #
      # This is STRICTER than HEAD rather than a translation of it. HEAD walked
      # `/proc` with `walkDir`, whose `checkDir` parameter defaults to FALSE: a
      # failed `opendir` yields nothing and raises nothing, and the read loop is
      # `if x == nil: break` with no `errno` check at all — so HEAD's `except
      # OSError` never fired for either fault, and both were reported as "no
      # descendants live", i.e. a silent `mcComplete`. Measured by fault
      # injection on this box (an `LD_PRELOAD` failing `opendir("/proc")` with
      # `EACCES`, and one returning `nil` + `EIO` from the 20th `readdir` on
      # that `DIR*`): HEAD grades `mcComplete` with no marker under both, this
      # shape grades `mcIncomplete` with `linux injected-descendant /proc scan
      # failed` under both, and both grade `mcComplete` with the injector loaded
      # but disarmed. NOT covered by any test in the suite — forcing a `readdir`
      # error needs an out-of-tree `LD_PRELOAD`, and the suite has no hook for
      # one.
      errno = 0.cint
      let entry = readdir(dir)
      if entry == nil:
        if errno != 0.cint:
          return (@[], true)
        break
      let name = cast[cstring](addr entry.d_name[0])
      if name[0] notin {'0' .. '9'}:
        continue
      # A real pid fits in 7 digits (`pid_max` maxes out at 2^22); the loop
      # bound below is 10, the point at which a name has stopped being plausibly
      # a pid at all. Either figure keeps `pid` far from overflow and `relPath`
      # far from its 32-byte capacity (10 digits + "/environ" + NUL = 19).
      var pid = 0
      var i = 0
      var numeric = true
      while name[i] != '\0':
        if name[i] notin {'0' .. '9'} or i >= 10:
          numeric = false
          break
        pid = pid * 10 + (ord(name[i]) - ord('0'))
        inc i
      if not numeric or i == 0:
        continue
      if pid == selfPid or uint64(pid) == rootPid:
        continue

      # (1) Can we read this process's environment at all? The old code found
      # this out by letting `readFile` raise after it had already read the stat
      # file; asking first is the same question, one syscall earlier.
      for k in 0 ..< i: relPath[k] = char(name[k])
      var w = i
      for c in "/environ": relPath[w] = c; inc w
      relPath[w] = '\0'
      let envFd = openat(fd, cast[cstring](addr relPath[0]),
                         O_RDONLY or O_CLOEXEC)
      if envFd < 0:
        continue

      # (2) run state + start time, from ONE read of `/proc/<pid>/stat`.
      w = i
      for c in "/stat": relPath[w] = c; inc w
      relPath[w] = '\0'
      let statLen = readProcFileAt(fd, cast[cstring](addr relPath[0]), statBuf)
      var state = '\0'
      var startTicks = 0'u64
      if statLen <= 0 or not parseProcStat(statBuf, statLen, state, startTicks):
        discard posix.close(envFd)
        continue
      if state == 'Z':
        discard posix.close(envFd)
        continue

      # (3) the start-time prune. `startTicks == 0` is "this stat line did not
      # tell us", and it keeps the pid as a CANDIDATE — an unparseable stat line
      # must never be the reason a live descendant goes unreported.
      if predatesRoot(startTicks, minStartTicks):
        discard posix.close(envFd)
        continue

      # (4) only now is the environ worth reading.
      var total = 0
      while true:
        if total == envBuf.len:
          envBuf.setLen(envBuf.len * 2)
        let r = posix.read(envFd, addr envBuf[total], envBuf.len - total)
        if r <= 0:
          break
        total += int(r)
      discard posix.close(envFd)
      if total > 0 and
         environCarriesInvocation(envBuf, total, sessionNeedle, fragmentNeedle):
        result.pids.add pid

  proc emitLauncherLossToSet(path0: string; rec: MonitorRecord): bool =
    ## Insert a consumer-side
    ## launcher event-loss marker into the edge's consumer-owned `nim-shm-gset` (the
    ## same set the shim's producers publish into), so `runFsSnoop`'s finalize
    ## `snapshot` folds it into the depfile as an `mrEventLoss` → `mcIncomplete`,
    ## with NO `.iomon-frag` file. Attaches a short-lived producer to the host's
    ## `path0` (the host is still alive here — `finish()` runs later, on proc exit),
    ## emits ONE idempotent element, and detaches. Returns true when the marker is
    ## durable in consumer-owned memory (LF-3). The element is run-stamped in
    ## `rec.detail`, so `mergeFragments`' run-scoping keeps it for this run.
    if path0.len == 0:
      return false
    var prod = shmset.attachProducerT(path0, IoMonKey)
    if not prod.available:
      prod.detach()
      return false
    #
    # The element key is composed by `writer.encodeDepSetElement`, the
    # ONE site that decides what a key carries, rather than by calling the
    # identity encoder directly and hard-coding "no incarnation suffix" here.
    # The bytes are unchanged: this runs in the HOST process, which loads no
    # shim, so `setDepSetIncarnationImage` was never called and the incarnation
    # is empty — the difference is that the emptiness is now a fact ABOUT THIS
    # PROCESS that the shared rule reads, instead of an answer this site
    # asserted on its own. `mrEventLoss` keeps an incarnation, so before the element
    # key had a single composer this site and `rebuildDepSetLossElem` gave OPPOSITE answers to the same
    # question for the same kind.
    var buf {.noinit.}: array[512, byte]
    let n = encodeDepSetElement(rec, buf)
    result = false
    if n >= 0:
      case prod.emit(buf.toOpenArray(0, n - 1))
      of emInserted, emExists, emSaturated, emConsumerGone:
        result = true
      of emOversize, emUnavailable:
        result = false
    prod.detach()

  proc appendLauncherEventLoss*(fragmentDir, runId, detail: string;
      depSetPath0 = "") =
    ## Record a launcher-side event-loss for THIS run. On Linux the loss is
    ## published into the consumer-owned `nim-shm-gset` at `depSetPath0` (the
    ## file-free Linux transport), so `writer.hostUsesFileFallback` is `false` and no
    ## `.iomon-frag` is written. The `.iomon-frag` writer is used ONLY as the fallback
    ## when the set is unavailable (the `REPRO_MONITOR_DEP_SHM_DISABLE` pure-file
    ## baseline) — matching the shared file producer that macOS/Windows still use.
    let rec = MonitorRecord(
      kind: mrEventLoss,
      observationKind: moEventLoss,
      osPid: uint64(getCurrentProcessId()),
      detail: detail & " run=" & runId)
    if not hostUsesFileFallback and emitLauncherLossToSet(depSetPath0, rec):
      return
    appendFragmentRecord(fragmentDir, rec)

  proc liveLedgerEntries(ledger: seq[TreeLedgerEntry]; rootPid: uint64;
                         minStartTicks: uint64): seq[int] =
    ## The tree-ledger entries (`io_mon/tree_ledger`) that are a LIVE process
    ## now: `/proc/<pid>/stat` readable, run state not `Z`, and the same start
    ## time as the entry. An entry whose start time the writer could not read
    ## (0) matches any live process with that pid that is not provably older
    ## than the root, which can only err towards "live". The root itself has
    ## been reaped before the guard runs, and is skipped.
    var statBuf {.noinit.}: array[ProcStatBufLen, char]
    for e in ledger:
      if e.pid <= 0 or uint64(e.pid) == rootPid:
        continue
      let path = "/proc/" & $e.pid & "/stat"
      let n = readProcFileAt(AT_FDCWD, path.cstring, statBuf)
      if n <= 0:
        continue                          # gone
      var state = '\0'
      var ticks = 0'u64
      if not parseProcStat(statBuf, n, state, ticks):
        result.add e.pid                  # unreadable state: count it live
        continue
      if state == 'Z':
        continue
      if e.startUsec != 0:
        if ticks != 0 and ticks != e.startUsec:
          continue                        # the pid was reused
      elif predatesRoot(ticks, minStartTicks):
        continue
      result.add e.pid

  when defined(ioMonLinuxTreeGuardFaultTest):
    var linuxTreeGuardRoundHook*: proc (fragmentDir: string; round: int)
      {.nimcall, gcsafe, raises: [].}
      ## TEST SEAM, compiled only under `-d:ioMonLinuxTreeGuardFaultTest`
      ## (`tests/linux/test_io_mon_linux_tree_guard_settle.nims`), so it is
      ## absent from every shipped artefact and every other test binary. Called
      ## in each guard round after the first ledger read has been checked and
      ## before the second read, which is exactly where a tree process that
      ## writes its own entry (a fork child before it runs program code) can
      ## land on a loaded host. The hook lets a test put an entry there on a
      ## chosen round instead of waiting for the scheduler to do it.

  proc waitForLinuxInjectedDescendants(fragmentDir, runId: string;
      rootPid: uint64; minStartTicks: uint64; depSetPath0 = "";
      rootUninjectable = false) =
    ## The Linux descendant guard. Each round reads the TREE LEDGER, sweeps `/proc`
    ## for this run's needles (`liveInjectedDescendants`), checks every ledger
    ## entry for liveness (`liveLedgerEntries`) and reads the ledger again. A
    ## round is conclusive only when the sweep finds no carrier, no entry is
    ## live, and the second read found no entry the first did not.
    ##
    ## WHY THE LEDGER: `/proc/<pid>/environ` is the process's
    ## own stack (`env_start..env_end`), not a copy taken at exec, so a
    ## descendant that overwrites its `REPRO_MONITOR_*` strings in place, or
    ## reuses the argv+environ area for a process title as PostgreSQL does
    ## (`PS_USE_CLOBBER_ARGV`), is invisible to the needle sweep while it
    ## keeps running. The ledger is evidence outside its memory: the shim
    ## writes an entry per process it saw come into existence (shim init and
    ## the fork child for itself, the parent of a hooked fork / posix_spawn
    ## for the child before the call returns, the exec hook for itself); the
    ## soundness argument is `io_mon/macos_tree_guard`'s, case by case. A
    ## ledger that cannot be read, or that has no entry for the root, proves
    ## nothing and fails closed. The one exception is a root the spawn site
    ## already reported as an image the shim cannot enter
    ## (`rootUninjectable`): its missing entry is that loss, not a second
    ## one, and the guard goes on to check the descendants it can see.
    ##
    ## WHY A ROUND THAT ONLY SAW THE LEDGER GROW DOES NOT END THE WINDOW. An
    ## entry the second read finds and the first did not belongs to a process
    ## this round has not checked: a fork child writes its own entry before it
    ## runs program code, and may clear its needles right after, so the round
    ## can see neither its needles nor its entry. Such a round says nothing
    ## about the new entries, and ending the window on it reported a live
    ## descendant as "could not settle" whenever the scheduler put that write
    ## at the end of the window (a loaded host). So once the window has
    ## closed, a round whose ONLY obstacle is ledger growth is followed by
    ## another, until a round reads the same ledger twice and is classified
    ## like any other, or until the ceiling `IO_MON_LINUX_DESCENDANT_GRACE_
    ## CEILING_MS` (never below the window). The ledger can only keep growing
    ## while some process of the tree is alive to write entries, and that
    ## process is checked in every round, so the ceiling is reached only by a
    ## tree that keeps creating processes faster than a round runs while none
    ## of them is caught live. The extension cannot complete a capture by
    ## itself: completion still needs a round with no carrier, no live entry
    ## and no growth, exactly as within the window. A live carrier or live
    ## entry ends the window as before.
    let graceMs = envInt("IO_MON_LINUX_DESCENDANT_GRACE_MS",
      LinuxInjectedDescendantGraceMsDefault, 0)
    let pollMs = envInt("IO_MON_LINUX_DESCENDANT_POLL_MS",
      LinuxInjectedDescendantPollMsDefault, 1)
    let ceilingMs = max(graceMs,
      envInt("IO_MON_LINUX_DESCENDANT_GRACE_CEILING_MS",
        LinuxInjectedDescendantGraceCeilingMsDefault, 0))
    let start = getMonoTime()
    let ownPidNs = linuxSelfPidNamespace()
    var round = 0
    while true:
      var before, after: seq[TreeLedgerEntry]
      if not readTreeLedger(fragmentDir, before):
        appendLauncherEventLoss(fragmentDir, runId,
          "linux descendant guard failed: the tree ledger could not be read",
          depSetPath0)
        return
      # A ledger pid is relative to its writer's pid namespace
      # (`TreeLedgerPidNsPrefix`). When any writer ran in a namespace other
      # than this guard's, its pids name processes this guard cannot see by
      # those numbers (pid 1 in the tree's namespace is not the host's init),
      # so the ledger proves nothing here. Fail closed at once, with that
      # reason: waiting out the grace window cannot change the answer, and
      # checking the pids would report unrelated host processes as live.
      var pidNamespaces: seq[uint64]
      if not readTreeLedgerPidNamespaces(fragmentDir, pidNamespaces):
        appendLauncherEventLoss(fragmentDir, runId,
          "linux descendant guard failed: the tree ledger could not be read",
          depSetPath0)
        return
      if ownPidNs != 0:
        let foreign = pidNamespaces.filterIt(it != ownPidNs)
        if foreign.len > 0:
          appendLauncherEventLoss(fragmentDir, runId,
            "linux descendant guard failed: the monitored tree ran processes " &
              "in another pid namespace pidns=" & foreign.join(",") &
              " (this guard's pidns=" & $ownPidNs & "), whose pids it " &
              "cannot check", depSetPath0)
          return
      if rootPid > 0 and not rootUninjectable and
          not before.anyIt(uint64(it.pid) == rootPid):
        # The root loads the shim before `main`, and shim init writes the
        # root's entry or publishes a loss for the failed write. A ledger
        # without it was not kept (a shim that predates the ledger, or a root
        # that never loaded the shim), so it cannot prove anything here. A
        # root the spawn site classified as uninjectable never loaded it, and
        # that loss is already published, so it is not reported twice.
        appendLauncherEventLoss(fragmentDir, runId,
          "linux descendant guard failed: the tree ledger has no entry for " &
            "the root pid=" & $rootPid, depSetPath0)
        return
      let live = liveInjectedDescendants(runId, fragmentDir, rootPid,
        minStartTicks)
      if live.scanFailed:
        appendLauncherEventLoss(fragmentDir, runId,
          "linux injected-descendant /proc scan failed", depSetPath0)
        return
      let recorded = liveLedgerEntries(before, rootPid, minStartTicks)
      when defined(ioMonLinuxTreeGuardFaultTest):
        if linuxTreeGuardRoundHook != nil:
          linuxTreeGuardRoundHook(fragmentDir, round)
      inc round
      if not readTreeLedger(fragmentDir, after):
        appendLauncherEventLoss(fragmentDir, runId,
          "linux descendant guard failed: the tree ledger could not be read",
          depSetPath0)
        return
      let ledgerGrew = after != before
      if live.pids.len == 0 and recorded.len == 0 and not ledgerGrew:
        return
      let elapsedMs = int(inMilliseconds(getMonoTime() - start))
      let onlyGrowth = live.pids.len == 0 and recorded.len == 0
      if elapsedMs >= graceMs and not (onlyGrowth and elapsedMs < ceilingMs):
        let ledgerOnly = recorded.filterIt(it notin live.pids)
        if live.pids.len > 0:
          var detail = "linux injected descendants still live after root " &
            "exit pids=" & live.pids.join(",")
          if ledgerOnly.len > 0:
            detail.add " recorded-pids=" & ledgerOnly.join(",")
          appendLauncherEventLoss(fragmentDir, runId, detail, depSetPath0)
        elif ledgerOnly.len > 0:
          # Alive, in this run's ledger, and NOT found by the needle sweep:
          # its environment no longer carries the needles.
          appendLauncherEventLoss(fragmentDir, runId,
            "linux recorded descendants still live after root exit pids=" &
              ledgerOnly.join(","), depSetPath0)
        else:
          appendLauncherEventLoss(fragmentDir, runId,
            "linux descendant guard could not settle the tree ledger: " &
              "entries kept appearing after root exit entries=" & $after.len &
              " grace-ms=" & $elapsedMs & " ceiling-ms=" & $ceilingMs,
            depSetPath0)
        return
      # Past the window, only new entries are left to check: the next round
      # checks them, after one poll interval (never past the ceiling).
      let windowEnd = if elapsedMs >= graceMs: ceilingMs else: graceMs
      sleep(min(pollMs, windowEnd - elapsedMs))

# Windows: pull in the CreateRemoteThread+LoadLibraryW injector that
# substitutes for the macOS DYLD_INSERT_LIBRARIES env-var injection.
when defined(windows):
  import stackable_hooks/windows_injector
  # The Windows tree-lifetime guard's Job Object mechanics. Its DECISIONS stay
  # in this module, private, inside the evidence funnel: see
  # `settleMonitorDescendants`, and docs/usage.md "The Windows tree-lifetime
  # guard (normative)" for the user contract.
  import io_mon/windows_job_guard

  const
    ## The same defaults as the Linux grace window, so a descendant gets
    ## the same chance to exit on both platforms.
    WindowsDescendantGraceMsDefault = 500
    WindowsDescendantPollMsDefault = 25

# macOS: prepare a sandbox-tools directory holding non-SIP drop-ins for the
# common system binaries that show up in monitored subprocess trees. The
# shim's spawn hook (see repro_monitor_hooks/macos_interpose_runtime.nim)
# rewrites SIP-protected exec paths to these drop-ins (``rewriteExecPathForSip``
# → ``rewriteSipPath``) so that DYLD_INSERT_LIBRARIES is not stripped on the way
# into /bin/sh, /bin/cat and friends — the same path-rewriting bypass
# CodeTracer's own interposer uses.
#
# WHY a drop-in and not a copy (SIP/AMFI rationale): on macOS 26 / Apple
# Silicon, System Integrity Protection strips DYLD_INSERT_LIBRARIES when a
# binary under /bin, /sbin, /usr/bin or /usr/sbin is exec'd, AND AMFI SIGKILLs
# a *copy* of a restricted platform binary on launch even when ad-hoc re-signed
# (measured). So the drop-in MUST be a NON-SIP binary we resolve elsewhere —
# typically the Nix-provided coreutils/bash in the dev shell, or a portable
# bundle built by scripts/build-sandbox-tools.sh. ``findNonSipAlternative``
# resolves it on PATH; ``populateReproSandboxTools`` symlinks each SIP path to
# that non-SIP instance.
#
# COVERAGE: a monitored test process tree shells out far past the four shells
# the original route-B populate covered — a bare ``system("cat X")`` or
# ``head``/``grep``/``sed`` in a Makefile recipe would otherwise exec the SIP
# binary, lose DYLD_INSERT_LIBRARIES, and go blind for that whole subtree. We
# therefore drop in the realistic POSIX/coreutils tool set at BOTH its /bin and
# /usr/bin SIP locations (macOS ships many tools at both, and a given test may
# invoke either path). The list is data-driven so it stays DRY and is easy to
# extend; each entry is verified to exist before being dropped in.
#
# FAIL-SAFE (preserved): a tool with no non-SIP alternative on PATH (and whose
# byte-copy fallback is AMFI-killed at launch) is simply NOT dropped in. Its
# exec then runs the SIP original, the shim falls silent for that subtree, and
# the monitored action re-runs — never a fabricated/false "captured nothing"
# skip. Coverage only ever makes MORE of the tree observable; it never makes a
# previously-correct capture wrong.

# The /usr/bin names ``populateAppleToolchainDropIns`` drops in (macOS only).
# Declared here, outside the macOS block, so a test on any POSIX host can
# check which names the set covers.
const AppleToolchainDropIns* = [
  # Apple's own toolchain, reached at the path Apple already installs it at.
  # Each of these also exists under /usr/bin as a tiny `xcode_select` SHIM
  # (`/usr/bin/cc` is 118 KB and signed `com.apple.dt.xcode_select.tool-shim-public`);
  # the shim is SIP-protected, so exec'ing it strips DYLD_INSERT_LIBRARIES
  # and the real compiler it then exec's never sees the shim library either.
  # The compiler ITSELF lives under the active developer directory, outside
  # every SIP prefix, and is signed with `flags=0x0(none)` — no hardened
  # runtime, no library validation — so it takes the injection normally.
  #
  # Measured: `bash -c '/usr/bin/cc --version'` under the monitor reports one
  # unknown-scope loss; with `usr/bin/cc` dropped in as a symlink to
  # `xcrun -f clang` it reports none. On a dev-env activation that one loss
  # was the difference between a provider compile that publishes to the
  # action cache and one that recompiles on every new shell (20.5 s).
  #
  # `gcc` and `g++` are the same `xcode_select` shims, and builds reach them:
  # reprobuild's C conventions run a bare `gcc`, and a Nix dev shell's clang
  # wrapper provides `cc` and `clang` but not `gcc`, so `gcc` resolves to
  # `/usr/bin/gcc`. Without a drop-in that root keeps its SIP path, the
  # capture reports an unknown-scope loss, and the edge is never cached.
  # What their drop-ins run is `appleToolchainExecTarget`'s concern.
  "cc", "clang", "c++", "clang++", "gcc", "g++", "cpp",
  "ld", "as", "ar", "nm", "strip", "lipo", "libtool",
]

func appleToolchainExecTarget*(name: string): string =
  ## The developer-directory tool the drop-in for ``/usr/bin/<name>`` runs:
  ## ``name`` itself, except for ``gcc`` and ``g++``.
  ##
  ## ``xcrun -f gcc`` names ``<developer dir>/usr/bin/gcc`` (``g++`` is a
  ## symlink to it), in an Xcode.app selection and a Command Line Tools one
  ## alike. That file is not a compiler but a 51-101 KB trampoline signed
  ## ``com.apple.gcc``: it runs ``/usr/bin/xcode-select -print-path`` and then
  ## execs ``/usr/bin/xcrun clang`` (``clang++`` when called as ``g++``).
  ## Both are SIP binaries, so a drop-in that execs the trampoline loses the
  ## injection one exec later; the capture then reports the trampoline's
  ## exec as one without a post-exec process start, and the compile goes
  ## unobserved. The drop-in therefore runs what the trampoline ends up
  ## running, the toolchain's ``clang`` / ``clang++``. That is the same
  ## compiler, not a substitute: measured on macOS 26.5 (Xcode 26.6 and
  ## Command Line Tools selections), ``gcc -### -c x.c`` and
  ## ``xcrun clang -### -c x.c`` print identical command lines, as do
  ## ``g++`` and ``xcrun clang++``.
  case name
  of "gcc": "clang"
  of "g++": "clang++"
  else: name

proc renderAppleToolchainDropIn*(shell, tool, defaultSdk: string): string =
  ## The body of one Apple toolchain drop-in (see
  ## ``populateAppleToolchainDropIns``): a POSIX shell script, run by the
  ## non-SIP ``shell``, that applies the environment the ``xcode_select`` shim
  ## at ``/usr/bin/<tool>`` would have applied and then execs ``tool``, the
  ## compiler, linker or assembler that shim would have exec'd.
  ##
  ## What the shim applies, measured through ``/usr/bin/xcrun env`` (the same
  ## code path) with Xcode 26.6 selected on macOS 26.5; a Command Line Tools
  ## selection has not been measured:
  ##
  ## * ``SDKROOT`` unset or empty: ``SDKROOT`` becomes the active developer
  ##   directory's default SDK (``xcrun --show-sdk-path``), and
  ##   ``/usr/local/include`` / ``/usr/local/lib`` are APPENDED to ``CPATH`` /
  ##   ``LIBRARY_PATH``, keeping any value already there in front.
  ## * ``SDKROOT`` set: it is kept, and nothing else changes.
  ##
  ## The toolchain binaries have no built-in SDK of their own, so without the
  ## first case a compile run with ``SDKROOT`` unset cannot find
  ## ``<stdlib.h>``. ``defaultSdk`` is that default SDK, resolved once by the
  ## caller. A non-path ``SDKROOT`` (an SDK *name* such as ``macosx``, which
  ## xcrun would turn into a path) is passed through unchanged; resolving it
  ## would mean running xcrun inside the monitored action.
  ##
  ## Platform-neutral so the shell semantics can be exercised on any POSIX
  ## host; only macOS populates drop-ins with it.
  result = "#!" & shell & "\n" &
    "# io-mon Apple toolchain drop-in. Generated; do not edit.\n" &
    "# Applies the SDK selection of the /usr/bin xcode_select shim, then\n" &
    "# execs the toolchain binary that shim would have run.\n" &
    "if [ -z \"${SDKROOT:-}\" ]; then\n" &
    "  SDKROOT=" & quoteShellPosix(defaultSdk) & "\n" &
    "  CPATH=\"${CPATH:+$CPATH:}/usr/local/include\"\n" &
    "  LIBRARY_PATH=\"${LIBRARY_PATH:+$LIBRARY_PATH:}/usr/local/lib\"\n" &
    "  export SDKROOT CPATH LIBRARY_PATH\n" &
    "fi\n" &
    "exec " & quoteShellPosix(tool) & " \"$@\"\n"

when defined(macosx):
  import stackable_hooks/propagation as ct_propagation
  # The macOS tree-lifetime guard's census. Its DECISIONS stay in
  # `settleMonitorDescendants`; see `io_mon/macos_tree_guard`.
  import io_mon/macos_tree_guard

  const reproSandboxBinaries = [
    # Shells (the original route-B set — the most common SIP exec target via
    # ``osproc.execCmdEx`` / ``quoteShellCommand`` and ``system(3)``).
    "/bin/sh",
    "/bin/bash",
    "/bin/dash",
    "/bin/zsh",
    "/bin/csh",
    "/bin/tcsh",
    "/bin/ksh",
    # Core file utilities at their /bin SIP locations.
    "/bin/cat",
    "/bin/ls",
    "/bin/cp",
    "/bin/mv",
    "/bin/rm",
    "/bin/mkdir",
    "/bin/rmdir",
    "/bin/ln",
    "/bin/pwd",
    "/bin/echo",
    "/bin/date",
    "/bin/sleep",
    "/bin/df",
    "/bin/chmod",
    # POSIX/coreutils tools at their /usr/bin SIP locations. A Makefile recipe,
    # configure probe, or test harness commonly reaches for these via the shell.
    "/usr/bin/env",
    "/usr/bin/which",
    "/usr/bin/cat",
    "/usr/bin/head",
    "/usr/bin/tail",
    "/usr/bin/wc",
    "/usr/bin/sort",
    "/usr/bin/uniq",
    "/usr/bin/cut",
    "/usr/bin/tr",
    "/usr/bin/basename",
    "/usr/bin/dirname",
    "/usr/bin/sed",
    "/usr/bin/grep",
    "/usr/bin/egrep",
    "/usr/bin/fgrep",
    "/usr/bin/awk",
    "/usr/bin/find",
    "/usr/bin/xargs",
    "/usr/bin/tar",
    "/usr/bin/gzip",
    "/usr/bin/gunzip",
    "/usr/bin/touch",
    "/usr/bin/true",
    "/usr/bin/false",
    "/usr/bin/test",
    "/usr/bin/printf",
    "/usr/bin/tee",
    "/usr/bin/expr",
    "/usr/bin/seq",
    "/usr/bin/comm",
    "/usr/bin/join",
    "/usr/bin/paste",
    "/usr/bin/od",
    "/usr/bin/cmp",
    "/usr/bin/diff",
    "/usr/bin/sleep",
    # Apple packaging/query tools. The reprobuild sandbox-tools bundle may
    # seed non-SIP drop-ins for these paths; when it does, honor them through
    # the same rewrite path as POSIX tools. When it does not, macOS fallback
    # copying is deliberately disabled below because AMFI can reject copied
    # platform binaries.
    "/usr/bin/iconutil",
    "/usr/bin/hdiutil",
    "/usr/bin/sw_vers",
    "/usr/bin/codesign"
  ]

  proc findNonSipAlternative(binaryName: string): string =
    ## Walk PATH looking for an instance of ``binaryName`` that lives
    ## outside the SIP-protected prefixes (``/bin``, ``/sbin``,
    ## ``/usr/bin``, ``/usr/sbin``). On macOS 26 / arm64e, byte-copies
    ## of system binaries refuse to execute (the kernel rejects them),
    ## so the sandbox-tools tree has to symlink to a non-SIP alternative
    ## — typically the Nix-provided shell on developer machines or the
    ## Homebrew copy on others. Returns an empty string if no candidate
    ## exists, in which case the caller falls back to a byte-copy.
    let pathEnv = getEnv("PATH")
    if pathEnv.len == 0:
      return ""
    for entry in pathEnv.split(PathSep):
      if entry.len == 0:
        continue
      let candidate = entry / binaryName
      if not fileExists(candidate):
        continue
      if ct_propagation.isSipProtected(candidate):
        continue
      return candidate
    ""

  proc resolveAppleToolchainTool*(name: string): string =
    ## Exported for the test that asserts the resolved path is outside every
    ## SIP prefix — the one property the whole mechanism rests on, and one that
    ## cannot be observed from the outside without re-running `xcrun`.
    ##
    ## Absolute path, inside the ACTIVE developer directory, of the binary
    ## the ``/usr/bin/<name>`` shim ends up running: ``xcrun -f`` of
    ## ``appleToolchainExecTarget(name)``, which is ``name`` itself except
    ## for ``gcc`` / ``g++`` (whose developer-directory entry is a trampoline
    ## back into ``/usr/bin/xcrun clang``; see there). ``xcrun -f`` is the
    ## only correct resolver: the toolchain path depends on
    ## `xcode-select -p` (Xcode.app vs CommandLineTools) and on the selected
    ## toolchain, and hardcoding either spelling breaks on the other.
    ##
    ## ``xcrun`` itself is SIP-protected, which does not matter: this runs in
    ## the monitor host at populate time, not inside a monitored action — the
    ## same reasoning that lets ``findNonSipAlternative`` above consult the
    ## developer's own PATH.
    var resolved = ""
    try:
      let probe = execCmdEx("/usr/bin/xcrun -f " &
        quoteShell(appleToolchainExecTarget(name)) & " 2>/dev/null")
      if probe.exitCode != 0:
        return ""
      resolved = probe.output.strip()
    except CatchableError, Defect:
      return ""
    if resolved.len == 0 or not fileExists(extendedPath(resolved)):
      return ""
    # A resolver that answered with a SIP path would defeat the whole point,
    # so the guard is explicit rather than assumed from the directory layout.
    if ct_propagation.isSipProtected(resolved):
      return ""
    resolved

  proc resolveAppleDefaultSdk(): string =
    ## The SDK the ``/usr/bin`` shims select when the environment names none:
    ## the active developer directory's default, ``xcrun --show-sdk-path``
    ## with ``SDKROOT`` removed from the probe's environment (an ``SDKROOT``
    ## inherited by the monitor host says nothing about the action, whose
    ## own ``SDKROOT``, if any, the drop-in honours at run time).
    ##
    ## Empty when there is no developer directory or no SDK in it.
    var resolved = ""
    try:
      let probe = execCmdEx("/usr/bin/env -u SDKROOT /usr/bin/xcrun " &
        "--show-sdk-path 2>/dev/null")
      if probe.exitCode != 0:
        return ""
      resolved = probe.output.strip()
    except CatchableError, Defect:
      return ""
    if resolved.len == 0 or not resolved.isAbsolute or
        not dirExists(extendedPath(resolved)):
      return ""
    resolved

  proc resolveAppleDropInShell(sandboxDir: string): string =
    ## A non-SIP POSIX shell to run the drop-in scripts, by canonical path.
    ## The shebang must name it directly: the kernel, not the shim, resolves
    ## a script's interpreter, so a ``#!/bin/sh`` would run the SIP shell,
    ## strip the injection, and leave the compile it then execs unobserved.
    ## The sandbox's own ``/bin/sh`` drop-in, the operator bundle and the
    ## shipped bundle are tried first (``resolveSipReplacement``), then the
    ## caller's ``PATH``, as ``populateReproSandboxTools`` does. Empty when
    ## there is none.
    var candidates: seq[string] = @[]
    let replacement = ct_propagation.resolveSipReplacement("/bin/sh",
      sandboxDir)
    if replacement != "/bin/sh":
      candidates.add(replacement)
    candidates.add(findNonSipAlternative("sh"))
    candidates.add(findNonSipAlternative("bash"))
    for candidate in candidates:
      if candidate.len == 0 or
          not ct_propagation.isValidSipReplacement(candidate):
        continue
      try:
        let canonical = expandFilename(candidate)
        # A path with whitespace cannot be named on a `#!` line.
        if canonical.len > 0 and not canonical.contains({' ', '\t', '\n'}):
          return canonical
      except OSError:
        discard
    ""

  # Separates the staging names of concurrent populates of one sandbox: an
  # operator's CT_SANDBOX_TOOLS_DIR is shared by every monitor that names it,
  # including monitors running concurrently in this process.
  var dropInStagingNonce: Atomic[uint64]

  proc writeAppleToolchainDropIn(destPath, body: string): bool =
    ## Write one drop-in script, executable, or report failure. The file is
    ## written beside its final name and renamed into place, so a monitored
    ## process that resolves the drop-in never execs a partial script, and a
    ## concurrent populate never writes into this one's staging file.
    let nonce = dropInStagingNonce.fetchAdd(1'u64) + 1'u64
    let staging = destPath & ".partial-" & $getCurrentProcessId() & "-" &
      $nonce
    try:
      writeFile(extendedPath(staging), body)
      setFilePermissions(extendedPath(staging), {fpUserRead, fpUserWrite,
        fpUserExec, fpGroupRead, fpGroupExec, fpOthersRead, fpOthersExec})
      moveFile(extendedPath(staging), extendedPath(destPath))
      true
    except OSError, IOError:
      try:
        removeFile(extendedPath(staging))
      except OSError:
        discard
      false

  proc populateAppleToolchainDropIns*(sandboxDir: string) =
    ## Drop each Apple toolchain tool into the sandbox at its /usr/bin
    ## spelling, so ``rewriteSipPath("/usr/bin/cc", dir)`` resolves.
    ##
    ## Each drop-in runs APPLE'S OWN BINARY, the one the shim would have
    ## exec'd, which is what makes this sound where a substitution would not
    ## be: the monitored action runs the same compiler, linker and assembler
    ## it would have run through the shim, with the same SDK resolution and
    ## the same defaults. Nothing about the build changes; only whether we can
    ## see it. Substituting a DIFFERENT compiler (a nixpkgs clang, say) would
    ## change what gets built, and is deliberately not what happens here.
    ##
    ## "The same SDK resolution" is the reason a drop-in is a script and not
    ## a symlink. The shim sets ``SDKROOT`` before exec'ing the toolchain
    ## binary, and that binary has no default SDK of its own: a symlink
    ## straight to it, run with ``SDKROOT`` unset (as an action environment
    ## that scrubs ``SDKROOT`` runs it), fails on the first libc header. The
    ## script applies what the shim applies (``renderAppleToolchainDropIn``)
    ## and then execs the binary. The default SDK path in it is resolved once
    ## here. The SDK stays visible to the monitor the ordinary way: the
    ## compiler opens its headers and the linker its stubs, and those reads
    ## are recorded like any other.
    ##
    ## Absent toolchain, absent entry: a host with no developer directory
    ## simply gets no drop-in, exactly as for any other unresolvable tool.
    ## With a toolchain but no SDK, the drop-in is a plain symlink: there is
    ## no SDK for it to carry, and the shim would supply none either. With an
    ## SDK but no non-SIP shell to run the script, the tool gets no drop-in:
    ## its exec then goes through the shim, which builds correctly but
    ## unobserved, and the capture reports that loss instead of a compile
    ## that cannot find its headers.
    if sandboxDir.len == 0:
      return
    let destDir = sandboxDir / "usr" / "bin"
    try:
      createDir(extendedPath(destDir))
    except OSError, IOError:
      return
    var sdkResolved = false
    var defaultSdk = ""
    var shell = ""
    for name in AppleToolchainDropIns:
      let destPath = destDir / name
      if fileExists(destPath) or symlinkExists(destPath):
        continue
      let resolved = resolveAppleToolchainTool(name)
      if resolved.len == 0:
        continue
      if not sdkResolved:
        # Once per populate, and only when some tool needs a drop-in.
        sdkResolved = true
        defaultSdk = resolveAppleDefaultSdk()
        if defaultSdk.len > 0:
          shell = resolveAppleDropInShell(sandboxDir)
      if defaultSdk.len == 0:
        try:
          createSymlink(resolved, destPath)
        except OSError, IOError:
          discard
      elif shell.len > 0:
        discard writeAppleToolchainDropIn(destPath,
          renderAppleToolchainDropIn(shell, resolved, defaultSdk))

  proc populateReproSandboxTools(sandboxDir: string) =
    ## Drop in a non-SIP instance of every entry in ``reproSandboxBinaries``
    ## under ``sandboxDir``, mirroring the original SIP layout so
    ## ``rewriteSipPath`` resolves (``/bin/cat`` → ``<sandboxDir>/bin/cat``,
    ## ``/usr/bin/grep`` → ``<sandboxDir>/usr/bin/grep``). Each entry is a
    ## symlink to the non-SIP alternative found on PATH. Entries without a
    ## non-SIP source are left absent on macOS: a byte-copy of an Apple platform
    ## binary is not a valid monitorable drop-in on recent systems.
    ##
    ## Idempotent: an entry that already exists in ``sandboxDir`` (e.g. seeded
    ## by a pre-built portable bundle pointed at via CT_SANDBOX_TOOLS_DIR) is
    ## left untouched, so a distribution-grade bundle is never clobbered by the
    ## dev-shell PATH symlinks. Fail-safe: an entry with no resolvable non-SIP
    ## drop-in is simply skipped (its subtree stays unmonitored → re-run, never
    ## a false skip).
    if sandboxDir.len == 0:
      return
    # The per-entry ``createDir(destPath.parentDir)`` below makes both ``bin``
    # and ``usr/bin`` (and any future prefix) on demand; seed ``bin`` up front
    # so a sandboxDir that cannot be created at all fails fast and silently.
    try:
      createDir(extendedPath(sandboxDir / "bin"))
    except OSError, IOError:
      return
    for src in reproSandboxBinaries:
      if not fileExists(src):
        continue
      let destPath = sandboxDir / src.strip(leading = true, trailing = false,
                                            chars = {'/'})
      if fileExists(destPath) or symlinkExists(destPath):
        continue
      try:
        createDir(extendedPath(destPath.parentDir))
      except OSError, IOError:
        continue
      let basename = src.extractFilename
      let alternative = findNonSipAlternative(basename)
      if alternative.len > 0:
        try:
          createSymlink(alternative, destPath)
          continue
        except OSError, IOError:
          discard
      # No non-SIP alternative on PATH. On macOS, copying a protected Apple
      # platform binary is not a valid substitute: recent AMFI policy can
      # kill that copy at launch, and even where it runs it is still not the
      # portable drop-in promised by CT_SANDBOX_TOOLS_DIR. Leave the entry
      # absent so the spawn hook falls back transparently and completeness
      # accounting can make the action non-cacheable/incomplete as needed.
      when not defined(macosx):
        try:
          discard ct_propagation.prepareSandboxCopy(src, sandboxDir)
        except OSError, IOError:
          discard

    # The toolchain is resolved through the developer directory rather than
    # PATH, so it is a separate pass over a separate name list.
    populateAppleToolchainDropIns(sandboxDir)

  proc resolveExecutableInPath(name: string): string =
    ## Resolve ``name`` against PATH the way ``posix_spawnp`` would so we
    ## can read the file's shebang before the kernel does. Returns ``""``
    ## when no executable instance is found. Skips path components that
    ## look like absolute paths already so the caller can avoid double
    ## resolution.
    if name.len == 0:
      return ""
    if name.contains('/'):
      if fileExists(name):
        return name
      return ""
    let pathEnv = getEnv("PATH")
    if pathEnv.len == 0:
      return ""
    for entry in pathEnv.split(PathSep):
      if entry.len == 0:
        continue
      let candidate = entry / name
      if fileExists(candidate):
        return candidate
    ""

  proc readShebangInterpreter(scriptPath: string): tuple[interpreter: string;
      extraArg: string] =
    ## Read the ``#!`` line at the head of ``scriptPath``. Returns the
    ## interpreter path (first token) and an optional second token (e.g.
    ## ``/usr/bin/env python3`` → ("/usr/bin/env", "python3")). Returns
    ## empty strings if the file is not a script or cannot be read.
    var f: File
    if not open(f, scriptPath, fmRead):
      return ("", "")
    defer: close(f)
    var firstLine = ""
    try:
      if not f.readLine(firstLine):
        return ("", "")
    except IOError:
      return ("", "")
    if not firstLine.startsWith("#!"):
      return ("", "")
    let body = firstLine[2 .. ^1].strip()
    if body.len == 0:
      return ("", "")
    let parts = body.splitWhitespace()
    if parts.len == 0:
      return ("", "")
    if parts.len == 1:
      (parts[0], "")
    else:
      (parts[0], parts[1 .. ^1].join(" "))

  proc rewriteScriptCommandForSip(command: seq[string];
                                  sandboxDir: string): seq[string] =
    ## Detect whether ``command[0]`` (or, after PATH resolution) is a
    ## shell-style script whose shebang interpreter falls under a
    ## SIP-protected prefix. If so, rewrite the command to invoke the
    ## non-SIP sandbox copy of the interpreter directly. This sidesteps
    ## the kernel's shebang re-exec — which strips
    ## ``DYLD_INSERT_LIBRARIES`` because the interpreter lives at
    ## ``/bin/sh`` etc. — so the shim loads in the interpreter process
    ## and observes the child's reads/writes.
    ##
    ## Returns ``command`` unchanged when the rewrite cannot be applied
    ## (no script, interpreter is not SIP-protected, or no sandbox copy
    ## exists).
    if command.len == 0 or sandboxDir.len == 0:
      return command
    let resolved = resolveExecutableInPath(command[0])
    if resolved.len == 0:
      return command
    let (interpreter, extraArg) = readShebangInterpreter(resolved)
    if interpreter.len == 0:
      return command
    if not ct_propagation.isSipProtected(interpreter):
      return command
    let sandboxInterpreter = ct_propagation.resolveSipReplacement(interpreter,
      sandboxDir)
    if sandboxInterpreter == interpreter or
        not fileExists(sandboxInterpreter):
      return command
    result = @[sandboxInterpreter]
    if extraArg.len > 0:
      result.add(extraArg)
    result.add(resolved)
    if command.len > 1:
      result.add(command[1 .. ^1])

  proc rewriteRootCommandForSip(command: seq[string];
                                sandboxDir: string): seq[string] =
    ## The monitored ROOT's spawn boundary. The shim's spawn hook rewrites
    ## every SIP-protected exec *inside* the monitored tree to its non-SIP
    ## drop-in, but the root is spawned here, by the host, where no hook
    ## runs. So the same rewrite is applied to the root itself:
    ##
    ## * ``command[0]`` (after PATH resolution, as ``posix_spawnp`` would
    ##   resolve it) is itself a SIP-protected executable — ``/bin/sh``,
    ##   ``/bin/cat``, ``/usr/bin/env`` … — so the kernel would strip
    ##   ``DYLD_INSERT_LIBRARIES`` and the root, with its whole tree, would
    ##   run unobserved. It is replaced by the drop-in the propagation
    ##   resolver names (``resolveSipReplacement``: this invocation's
    ##   sandbox, then ``STACKABLE_HOOKS_TOOLS_DIR``, then the shipped
    ##   bundle), keeping the remaining arguments.
    ## * otherwise ``command[0]`` may be a script whose shebang names a SIP
    ##   interpreter; ``rewriteScriptCommandForSip`` handles that.
    ##
    ## A SIP root with no valid replacement (for itself or, for a script, for
    ## its interpreter) keeps its original path, so the
    ## merge's missing-root accounting still reports the run incomplete:
    ## a root the monitor cannot observe fails closed rather than being
    ## spawned some other way.
    if command.len == 0 or sandboxDir.len == 0:
      return command
    let resolved = resolveExecutableInPath(command[0])
    if resolved.len > 0 and ct_propagation.isSipProtected(resolved):
      let replacement = ct_propagation.resolveSipReplacement(resolved,
        sandboxDir)
      if replacement != resolved:
        result = @[replacement]
        if command.len > 1:
          result.add(command[1 .. ^1])
        return
    # Not SIP, or SIP without a drop-in of its own: a SIP-protected script
    # (``/usr/bin/<tool>`` with ``#!/bin/sh``) is still observable through
    # its interpreter's drop-in.
    rewriteScriptCommandForSip(command, sandboxDir)

# ATOMIC, because `runMonitored` is now a concurrently-callable host API.
# Two monitors racing in one process must not be handed the same scratch name;
# the timestamp alone does not separate them (two calls can land in the same
# nanosecond bucket, and `getTime().nanosecond` resolution is not guaranteed).
var tempDirNonce: Atomic[uint64]
tempDirNonce.store(uint64(getCurrentProcessId()))

proc createLocalTempDir*(prefix: string): string =
  ## A fresh directory under the temporary directory, named `<prefix>-<pid>-
  ## <time>-<nonce>` so concurrent callers in one process never share one.
  ## Exported for the CLI (`io_mon/cli`), which keeps a `run` without
  ## `--depfile` in such a directory.
  let nonce = tempDirNonce.fetchAdd(1'u64) + 1'u64
  let now = getTime()
  result = getTempDir() / (prefix & "-" & $getCurrentProcessId() & "-" &
    $now.toUnix & "-" & $now.nanosecond & "-" & $nonce)
  createDir(extendedPath(result))

when defined(posix):
  # The two errors `rmdir` returns for a directory that is not empty (POSIX
  # allows either), from the C header: this module imports `std/posix` on
  # Linux only.
  var
    ErrDirNotEmpty {.importc: "ENOTEMPTY", header: "<errno.h>".}: cint
    ErrDirExists {.importc: "EEXIST", header: "<errno.h>".}: cint

type
  ScratchRemoval = enum
    ## How `removeScratchDir` ended.
    srRemoved      ## the directory is gone
    srStillWritten ## POSIX: still not empty when the retry window closed
    srFailed       ## any other failure, and every Windows one

proc removeScratchDir(path: string): ScratchRemoval =
  ## Delete a scratch directory of a capture. Cleanup
  ## must not replace the monitored command's result, so a removal that
  ## cannot finish is reported on stderr, naming the directory and the
  ## operation, and never raised.
  ##
  ## The removal can race a writer that outlives the capture. On POSIX a
  ## descendant the guard reported live (and graded the capture incomplete
  ## for) keeps starting monitored processes, and each writes its tree-ledger
  ## entry into the fragment directory (`io_mon/tree_ledger`): an entry
  ## created behind the directory walk makes the final `rmdir` fail with
  ## ENOTEMPTY. On Windows a recently-exited producer or a file scanner can
  ## briefly hold a fragment without delete sharing. Each pass deletes what
  ## the previous one missed, so the removal is retried for a short window
  ## while the error is one of those. A tree that writes for longer leaves the
  ## directory behind; once this host has exited, the scratch reclaimer
  ## deletes it (`io_mon/scratch_reclaim`). Whether a late writer means the
  ## capture's grade was wrong is the caller's to judge (`releaseMonitor`).
  const
    CleanupRetryMs = 2_000
    CleanupPollMs = 20
  when defined(windows):
    const
      WindowsAccessDenied = 5'i32
      WindowsSharingViolation = 32'i32
      WindowsLockViolation = 33'i32
      WindowsDirNotEmpty = 145'i32
  var waitedMs = 0
  while true:
    try:
      removeDir(extendedPath(path))
      return srRemoved
    except OSError as error:
      if not dirExists(extendedPath(path)):
        return srRemoved
      let retryable =
        when defined(windows):
          error.errorCode == WindowsAccessDenied or
            error.errorCode == WindowsSharingViolation or
            error.errorCode == WindowsLockViolation or
            error.errorCode == WindowsDirNotEmpty
        else:
          error.errorCode == ErrDirNotEmpty or error.errorCode == ErrDirExists
      if not retryable or waitedMs >= CleanupRetryMs:
        stderr.writeLine("io-mon: warning: could not remove temporary " &
          "directory " & path & "; it is left for the scratch reclaimer: " &
          error.msg.replace("\n", "; "))
        when defined(windows):
          return srFailed
        else:
          return (if retryable: srStillWritten else: srFailed)
      let delayMs = min(CleanupPollMs, CleanupRetryMs - waitedMs)
      sleep(delayMs)
      inc(waitedMs, delayMs)

proc removeLocalTempDir*(path: string): bool {.discardable.} =
  ## Delete a scratch directory of a capture, as `removeScratchDir` does;
  ## true when it is gone. Never raises.
  removeScratchDir(path) == srRemoved

proc parseOutputMode*(value: string): FsSnoopOutputMode =
  ## Decode a `--format` (`--events`) value of `io-mon run`: `none`, `text`,
  ## `jsonl`, `binary` or its synonym `binary-stream`. The CLI declares the
  ## same five values, so its parser refuses anything else first.
  case value
  of "none":
    fsoNone
  of "text":
    fsoText
  of "jsonl":
    fsoJsonl
  of "binary", "binary-stream":
    fsoBinaryStream
  else:
    raise newException(ValueError, "unsupported event mode: " & value)

proc parseInterestFlag*(value: string): set[EventCategory] =
  ## Decode `--interest`'s value — the SAME comma-separated token vocabulary
  ## `REPRO_MONITOR_INTEREST` uses (`file-reads`, `path-probes`, `file-writes`,
  ## `proc`, `lib`, `env`, `entropy`, `ambient`, plus the pre-split aliases
  ## `file` / `nondet` / `ipc`), decoded by the one codec both channels share
  ## (`parseInterestTokens`; see
  ## `docs/contributors/event-interest-filter.md` §3).
  ##
  ## One VOCABULARY, two ENCODERS — the env channel additionally carries
  ## back-compat padding for a pre-split shim (`interestToShimTokens`), which is
  ## why `--interest`'s value and the child's `REPRO_MONITOR_INTEREST` are not
  ## expected to be the same string. The vocabulary quoted to an operator in the
  ## diagnostics below is `interestToTokens(FullInterest)`, the canonical one:
  ## the padding is not a set of categories anyone can ask for.
  ##
  ## ABSENT FLAG ⇒ `FullInterest`, and that is a deliberate choice rather than a
  ## default that fell out. `FsSnoopRequest.interest` zero-initialises to `{}`,
  ## which `normalizeInterest` already turns into "capture everything", so every
  ## caller that does not pass the flag keeps EXACTLY the behaviour it has today
  ## — `io-mon run`, the `run`-less legacy form, and every embedder of
  ## `io_mon/cli.runFsSnoopCli`. The cost is that a consumer wanting a reduced set must SAY
  ## so on every invocation; that is the right way round, because the failure
  ## mode of forgetting is over-capture (a slower, larger, still-honest
  ## dependency set) and never under-capture (a missing input under
  ## `mcComplete`, the cardinal sin). An empty VALUE means the same thing as an
  ## absent flag, for the same reason.
  ##
  ## A value naming at least one known token but also an unknown one is accepted
  ## and the unknown token ignored — the forward-compatibility rule
  ## `parseInterestTokens` implements for the env channel, and it matters
  ## equally here now that a NEWER consumer can hand this flag to an OLDER
  ## io-mon. A value naming NO known token at all is refused instead: it is
  ## almost always an operator typo, and silently widening a typo to
  ## `FullInterest` would discard the caller's reduction without a word — which
  ## is the exact class of silent discard this flag exists to end.
  ##
  ## THAT SENTENCE USED TO READ "that cannot be version skew (skew keeps the
  ## tokens it already had and adds one)", AND THE CONSUMER SPLIT OF THE
  ## CATEGORIES RETIRED THE ASSUMPTION. Skew
  ## kept the tokens it already had until a release RENAMED six of the eight, and
  ## a value written entirely in a vocabulary this build has dropped is exactly a
  ## value naming no known token. The aliases are what keep the claim true for
  ## THIS rename — every pre-split spelling still parses, so no pre-split command
  ## line reaches the refusal — but "no known token ⇒ typo" is now a property the
  ## alias table maintains, not one the shape of version skew guarantees. Retire
  ## a spelling without an alias and this refusal starts rejecting correct
  ## callers. The same assumption on the ENV channel had teeth rather than
  ## manners: there the reader is a shim, refusal is not available to it, and
  ## honouring a renamed vocabulary cost every file record. See
  ## `types.interestToShimTokens`.
  ##
  ## A VALUE NAMING ONLY RETIRED CATEGORIES IS REFUSED TOO, and gets its
  ## own sentence rather than the typo one. `--interest ipc` used to be a legal
  ## request; today `mrIpcConnect` is ungate-able (see `categoryOf`), so the
  ## value is recognised, expands to no category, and there is nothing this
  ## build can be asked to do with it. Widening it to `FullInterest` would
  ## discard the operator's reduction silently and refusing it as a typo would
  ## send them looking for a misspelling that is not there, so it is refused
  ## with the reason.
  let trimmed = value.strip()
  if trimmed.len == 0:
    return FullInterest
  # The back-compat fence is a wire marker, not a category, and on this flag it
  # would SUPPRESS the aliases beside it — so `--interest legacy-padding,file`
  # would quietly mean `{}` rather than the file categories. Refused here rather
  # than reinterpreted, because an operator who types it has been reading the
  # env value and deserves to be told what it is.
  for raw in trimmed.split(','):
    if raw.strip() == LegacyPaddingToken:
      raise newException(ValueError,
        "--interest names `" & LegacyPaddingToken & "`, which is not an event" &
        " category: it is the internal marker io-mon puts in a child's" &
        " REPRO_MONITOR_INTEREST to separate the categories from the" &
        " back-compat spellings an older shim needs. Pass the categories only." &
        " (known categories: " & interestToTokens(FullInterest) & ")")
  result = parseInterestTokens(trimmed)
  if result == {}:
    var namedRetired = false
    for raw in trimmed.split(','):
      let tok = raw.strip()
      for legacy in LegacyEventCategory:
        if tok == legacyInterestToken(legacy) and
           legacyInterestExpansion(legacy) == {}:
          namedRetired = true
    if namedRetired:
      raise newException(ValueError,
        "--interest names only categories that no longer exist: " & value &
        " — the record kinds they gated are now ungate-able (they are what" &
        " io-mon derives its event-loss markers from), so they are always" &
        " captured. Drop them from the value, or omit --interest entirely." &
        " (known categories: " & interestToTokens(FullInterest) & ")")
    raise newException(ValueError,
      "--interest names no known event category: " & value &
      " (expected a comma-separated subset of " &
      interestToTokens(FullInterest) & ")")

proc parseEvidenceScopeFlag*(value: string): EvidenceScope =
  ## Decode `--evidence`'s value — the SAME token vocabulary
  ## `REPRO_MONITOR_EVIDENCE` and the depfile's `evidence=` stamp use
  ## (`full`, `reads-only`), so the CLI, the env channel and the wire format are
  ## one vocabulary with one codec (`evidenceScopeToken` /
  ## `parseEvidenceScopeToken`).
  ##
  ## ABSENT FLAG ⇒ `esFull`, and like `--interest` that is a deliberate choice
  ## rather than a default that fell out. `FsSnoopRequest.evidenceScope`
  ## zero-initialises to `esFull`, so every caller that does not pass the flag
  ## keeps EXACTLY today's behaviour. The failure mode of forgetting the flag is
  ## over-capture — slower, larger, still honest — and never under-capture.
  ##
  ## AN UNKNOWN VALUE IS REFUSED, unlike `--interest`'s tolerance of an unknown
  ## token BESIDE known ones. There is no "beside" here: the flag names exactly
  ## one scope, so an unrecognised value is either an operator typo or a scope
  ## this build genuinely cannot implement, and in both cases silently widening
  ## it to `esFull` would discard the caller's reduction without a word. This is
  ## also what keeps `esUnrecognized` unreachable from the request side, which
  ## the gate and the stamp both rely on.
  ##
  ## AN EMPTY VALUE IS REFUSED TOO, AND IN THE SCOPE VOCABULARY. `--evidence=`
  ## and `--evidence ""` are not the absent flag: the operator WROTE the flag and
  ## named no scope, so the honest diagnostic is the one this flag owns rather
  ## than a generic "unsupported argument" refusal, which told them
  ## the flag does not exist when in fact only the value was missing. BOTH
  ## spellings, because the two forms of every other flag here mean the same
  ## thing and a diagnostic that depended on which one was typed would be its own
  ## defect.
  ##
  ## DELIBERATELY UNLIKE `parseInterestFlag` DIRECTLY ABOVE, which widens an
  ## empty value to `FullInterest`. That is right there and wrong here for a
  ## reason about the TYPES, not about taste: `--interest` names a SET, the empty
  ## set is a legal value of that type, and `normalizeInterest` has always read
  ## it as "unset". `--evidence` names exactly ONE scope; there is no empty
  ## scope, so an empty value is not a value at all.
  ##
  ## Also deliberately the OPPOSITE of `parseEvidenceScopeToken("")`: on the ENV
  ## channel an empty `REPRO_MONITOR_EVIDENCE` means "nothing was said, write
  ## everything down", while on a command line the flag's PRESENCE already proves
  ## the operator meant to say something. Same overload, and each of the three
  ## channels resolves it as its own evidence demands — the depfile channel the
  ## third way again (`;evidence=` reads back as `esUnrecognized`, never as full
  ## scope).
  let trimmed = value.strip()
  if trimmed.len == 0:
    raise newException(ValueError,
      "--evidence names no evidence scope: the value is empty" &
      " (expected one of " & evidenceScopeToken(esFull) & ", " &
      evidenceScopeToken(esReadsOnly) & ")")
  result = parseEvidenceScopeToken(trimmed)
  if result == esUnrecognized:
    raise newException(ValueError,
      "--evidence names no known evidence scope: " & value &
      " (expected one of " & evidenceScopeToken(esFull) & ", " &
      evidenceScopeToken(esReadsOnly) & ")")

proc ensureParentDir(path: string) =
  let parent = parentDir(path)
  if parent.len > 0:
    createDir(extendedPath(parent))

# `ShimLibOverrideEnv`, `candidateShimLibraries` and `findShimLibrary` moved to
# `io_mon/shim_discovery` (imported and re-exported above).

# ---------------------------------------------------------------------------
# Per-call injection environment.
#
# The injection variables used to be published by mutating the HOSTING process's
# environment (`putEnv`) for the duration of the run and restoring it afterwards.
# That made `runMonitored` un-runnable concurrently: two monitors in one process
# overwrite each other's `LD_PRELOAD` / `REPRO_MONITOR_*`, so one tree attaches
# the other's dependency set and both edges report a set that is not theirs. The
# restore-on-exit `defer` made the damage invisible AFTER the fact but did
# nothing DURING it, and a host that never opted out could not avoid it.
#
# The variables are therefore computed into a child-only environment table and
# handed to the spawn. `runMonitored` performs NO `putEnv` on ANY arm: the two
# POSIX arms pass the table to `osproc.startProcess(env = …)`, and the Windows
# arm passes it to `runWithMonitorShim(env = …)`, which encodes it into an
# explicit `CreateProcessW` environment block. Windows was the last holdout —
# its injector took no `env` at all until nim-stackable-hooks 6a53408 — and
# `childEnv` below is the single composition all three share.
# ---------------------------------------------------------------------------

proc requestEnvValue(request: FsSnoopRequest; name: string): string =
  ## The value `name` would have in the child BEFORE io-mon's own injection: the
  ## request's override when it supplies one (last wins), else the hosting
  ## process's value, which the child inherits. Reads only — never mutates.
  for i in countdown(request.env.high, 0):
    if request.env[i][0] == name:
      return request.env[i][1]
  getEnv(name)

proc windowsHiddenEnvEntry(value: string): tuple[name, value: string] =
  ## Undo `envPairs`' index-0 split of a Windows HIDDEN environment variable.
  ##
  ## Windows keeps variables whose NAME BEGINS WITH `=`: the per-drive current
  ## directories (`=C:=C:\some\dir`), `cmd.exe`'s `=ExitCode=00000000`, and
  ## `=::=::\`. `std/envvars.envPairsImpl` reads `GetEnvironmentStringsW` and
  ## splits every entry on the FIRST `=` (`substr(kv, 0, p-1)` /
  ## `substr(kv, p+1)`); for these p is 0, so it yields an EMPTY name with the
  ## real name folded into the front of the value. This proc takes that value
  ## and returns the pair the entry actually encoded.
  ##
  ## It is load-bearing rather than cosmetic. `encodeWindowsEnvironmentBlock`
  ## REFUSES an empty name — it would frame as a leading `=VALUE` entry — and
  ## `runWithMonitorShim` turns that `ValueError` into an `OSError`. So without
  ## this repair a host launched from `cmd.exe`, where these entries are normal
  ## and inherited, could not spawn a monitored child AT ALL: `childEnv` would
  ## carry the empty name straight into the block encoder. Both directions are
  ## pinned, EXECUTABLY on a POSIX host, by
  ## `tests/portable/test_io_mon_windows_child_env_block.nim`.
  ##
  ## An entry with no `=` anywhere is dropped (`("", "")`), not guessed: it is
  ## not a well-formed Win32 entry, and emitting a name of `=` with the whole
  ## text as its value would invent a variable the parent never had.
  ##
  ## Not gated behind `when defined(windows)` deliberately — it is pure string
  ## work, and gating it would put the one piece of the Windows spawn path this
  ## workspace can actually EXECUTE behind a `when` that never fires here.
  ## The split must be on the FIRST `=`, mirroring the one `envPairs` made: the
  ## VALUE may legally contain further `=` characters (a directory named `a=b`
  ## in a per-drive entry is a valid NTFS path), and splitting on the last one
  ## would fold them into the NAME — where an `=` past index 0 is exactly what
  ## `encodeWindowsEnvironmentBlock` rejects, turning a repairable entry back
  ## into the `OSError` this proc exists to prevent.
  let sep = value.find('=')
  if sep < 0:
    return ("", "")
  ("=" & value[0 ..< sep], value[sep + 1 .. ^1])

proc addHostEnvEntry(dest: StringTableRef; key, value: string) =
  ## Put ONE entry of the hosting process's environment into the child's table.
  ##
  ## Split out of `childEnv` so it can be EXERCISED: `envPairs()` on a POSIX
  ## development host never yields the empty-named entry the repair below
  ## exists for, so a test driving `childEnv` cannot reach that branch and
  ## unwiring the repair reddened nothing. Called directly, it can. See
  ## `tests/portable/test_io_mon_windows_child_env_block.nim`.
  if key.len == 0:
    # A Windows hidden `=NAME=VALUE` entry, which `envPairs` reports with an
    # empty name (see `windowsHiddenEnvEntry`). Repairing it rather than
    # dropping it keeps the child's per-drive current directories intact AND
    # keeps the empty name — which the block encoder rejects — out of the
    # table. Unreachable on POSIX, where `environ` has no such entries.
    let hidden = windowsHiddenEnvEntry(value)
    if hidden.name.len > 0:
      dest[hidden.name] = hidden.value
  else:
    dest[key] = value

# The name-matching discipline the child's environment table uses: Windows
# environment variable names are case-INSENSITIVE, every POSIX arm's are not.
#
# Named, and a parameter of `childEnv` below, rather than written inline as a
# `when` inside the constructor call. The reason is testability, and it was
# found by mutation: flipping the Windows arm of that inline `when` to
# `modeCaseSensitive` reddened NOTHING — not the suite (the branch is not
# compiled on a POSIX host) and not `nim check --os:windows` (both mode names
# are valid `StringTableMode` values, so the swap type-checks). Meanwhile
# `docs/usage.md` promises callers a behaviour that rests entirely on it: on
# Windows a `Path` entry in `request.env` OVERRIDES the inherited `PATH`
# instead of joining the table as a second, competing variable — and, more to
# the point, a caller cannot dodge io-mon's injection by spelling
# `repro_monitor_shim_lib` in a different case.
#
# With the mode as an argument, that promise is EXECUTABLE on any host: see
# `tests/portable/test_io_mon_child_env_layering.nim`, which composes under
# `modeCaseInsensitive` explicitly. What stays compile-only is one thing only —
# that Windows is the arm that selects it.
const ChildEnvMode =
  when defined(windows): modeCaseInsensitive else: modeCaseSensitive

proc unsetEnvHas(names: openArray[string]; key: string;
                 mode: StringTableMode): bool =
  ## Is `key` one of the host names `FsSnoopRequest.unsetEnv` removes? Compared
  ## the way the child's table compares names, so Windows folds case and POSIX
  ## keeps it.
  for name in names:
    if mode == modeCaseInsensitive:
      if cmpIgnoreCase(name, key) == 0:
        return true
    elif name == key:
      return true
  false

proc toldInterest(request: FsSnoopRequest): set[EventCategory] =
  ## The interest this host tells its shims for `request` (a nested capture
  ## aside, see `monitoredInterestOf`): the request, plus the categories of the
  ## AUTHORSHIP kinds (`authorshipCategories`) while a breakaway report
  ## directory is set. The merge folds a report only when the producers were
  ## told those categories (`authorshipEvidenceMonitored`): a current shim
  ## publishes the write records under every interest anyway, but one built
  ## before its gate exempted them only publishes what it is told, and the
  ## authorship check needs them. The host filter still narrows the depfile to
  ## the request. `mergeFragments` reads the directory from
  ## `IoMonBreakawayReportDirEnv`, the variable read here at launch and again
  ## by `monitoredInterestOf` at the merge.
  if getEnv(IoMonBreakawayReportDirEnv).len > 0:
    normalizeInterest(request.interest) + authorshipCategories()
  else:
    request.interest

proc childEnv(request: FsSnoopRequest;
              injected: openArray[(string, string)];
              mode: StringTableMode = ChildEnvMode): StringTableRef =
  ## The COMPLETE environment for the monitored child: the hosting process's
  ## environment, then the caller's per-call `request.env`, then io-mon's own
  ## injection variables (which win, so a caller cannot switch monitoring off by
  ## accident). Nothing here is visible to the hosting process.
  ##
  ## ONE implementation for all three arms. Linux and macOS hand the result to
  ## `osproc.startProcess(env = …)`; Windows hands it to `runWithMonitorShim`'s
  ## `env`, which encodes it into an explicit `CreateProcessW` environment
  ## block. Composing the child environment in one place is the point: the
  ## layering rule above is a correctness rule (injection must WIN), and three
  ## copies of it are three chances for one arm to drift into letting a caller
  ## switch monitoring off.
  ##
  ## `mode` defaults to `ChildEnvMode`, which is what every production call
  ## passes; it is a parameter so a test can drive the WINDOWS discipline on a
  ## POSIX host (see `ChildEnvMode`).
  ##
  ## **The descendant guard's start-time prune (event-transport-and-loss-freedom.md
  ## §4.1) depends on this proc being the ONLY route by which an injection
  ## needle reaches a process.** `liveInjectedDescendants`
  ## skips every process that PREDATES the monitored root, which is sound only
  ## because `REPRO_MONITOR_SESSION` and `REPRO_MONITOR_FRAGMENT_DIR` travel
  ## exclusively through this child-only environment — so a carrier is
  ## necessarily a descendant, and a descendant is necessarily younger than its
  ## root. A `putEnv`/`setenv` of either name in the HOSTING process, followed
  ## by any spawn at all, would put a needle in a process that is not descended
  ## from the root; the prune would then drop it silently and the edge would
  ## grade `mcComplete` with a live escapee — the cardinal sin. If a host-side
  ## write of either name ever becomes necessary, the prune has to go first.
  ## (The shim's own `setenv("REPRO_MONITOR_EXEC_GEN", …)` in
  ## `hooks/linux_preload_runtime.nim` is not a needle and runs only inside
  ## processes that are already descendants, so it does not bear on this.)
  result = newStringTable(mode)
  if not request.isolateEnv:
    for key, value in envPairs():
      # `unsetEnv` removes host names before anything is layered, so a name the
      # caller removes is absent and a name it also sets comes from `env`. Only
      # the host copy is filtered: the injection below still wins, and no
      # needle is ever copied in from anywhere but this loop.
      if not unsetEnvHas(request.unsetEnv, key, mode):
        addHostEnvEntry(result, key, value)
  for (key, value) in request.env:
    result[key] = value
  for (key, value) in injected:
    result[key] = value
  # The event-interest set is an io-mon injection variable (so it WINS over any
  # caller `request.env`, exactly like the other REPRO_MONITOR_* needles) that the
  # shim reads at init to gate which observation categories it captures. Never
  # empty even for `FullInterest`, so the shim distinguishes "capture all" from
  # "unset". See docs/contributors/event-interest-filter.md.
  #
  # ENCODED BY `interestToShimTokens`, NOT BY `interestToTokens`, AND THE TWO
  # MUST NOT BE MERGED. The depfile stamp is a claim a consumer can be made to
  # ACCEPT too readily, so it is spelled only in this build's own vocabulary; the
  # env value is an instruction a shim can be made to obey too NARROWLY, so it
  # additionally carries the pre-split spellings for every legacy category holding
  # a kind this interest wants. A shim built before the split then over-captures
  # and the filter below narrows it, instead of recognising two of eight tokens
  # and gating away every file read under a stamp claiming full scope. The two
  # channels want opposite answers; one encoder cannot give both.
  result["REPRO_MONITOR_INTEREST"] = interestToShimTokens(toldInterest(request))
  # The evidence scope, on the same io-mon injection channel and for the
  # same reason: it is the SHIM's to read at init, not the caller's to set in
  # this process's environment, so the injection deliberately wins over any
  # inherited value. Always written (never empty, even for `esFull`) so the shim
  # can tell "record everything" from "unset" without the two colliding — the
  # same property `interestToTokens` gives the interest channel. A shim that
  # predates this variable simply ignores it and records everything; the
  # host-side filter below then produces the correctly narrowed result anyway,
  # which is why the stamp describes the host's scope and not the shim's.
  result["REPRO_MONITOR_EVIDENCE"] = evidenceScopeToken(request.evidenceScope)
  # Collection is host-owned; inherited internal policy cannot redirect a new run.
  result["REPRO_MONITOR_COLLECTION_EVIDENCE"] = ""
  # io_uring is the host's to allow, on the same channel and for the same
  # reason: always written, so an inherited `allow` never reaches a run whose
  # host did not choose it.
  result["REPRO_MONITOR_IO_URING"] =
    if request.ioUring == iuAllow: "allow" else: "refuse"

proc injectionValue(shimLib, existing: string): string =
  ## Prepend the shim to whatever the child's preload list would otherwise be.
  ## `existing` comes from `requestEnvValue`, so a per-call `LD_PRELOAD` is
  ## extended exactly like an inherited one — the injection never silently
  ## discards a caller's preload.
  if existing.len == 0:
    shimLib
  else:
    shimLib & $PathSep & existing

# The run identity has to be unique per CALL, not merely per wall-clock
# instant. `$epochTime()` alone is not: two concurrent `runMonitored` calls can
# read the same value.
#
# What that costs is a FABRICATED event loss, not a naming clash. The run id no
# longer names anything on disk — since nim-shm-gset moved the run id out of
# the shard file names the chain is
# `{appId}~{chainSeq}.{boot}.{pid}.shardN` and the run id lives in shard0's
# HEADER, so two chains may legally share one (`shm_gset.createSetT`). The
# load-bearing use is the detached-descendant guard
# (event-transport-and-loss-freedom.md §4.1):
# `liveInjectedDescendants` walks ALL of `/proc` — not a process subtree — and
# claims every process whose `environ` carries `REPRO_MONITOR_SESSION=<runId>`
# (or `REPRO_MONITOR_FRAGMENT_DIR=<dir>`; `createLocalTempDir`'s nonce is atomic
# for the same reason). Two monitors sharing either value cross-attribute: the
# one whose root exits first sees the OTHER's still-live child as its own
# escapee, and `waitForLinuxInjectedDescendants` invents an `mrEventLoss` past
# the grace window — a false `mcIncomplete` on an edge that lost nothing.
# Measured; regression-tested by
# `tests/linux/test_io_mon_per_call_env_and_cwd.nim`
# (`t_concurrent_runs_do_not_fabricate_an_event_loss`), which reddens under a
# forced collision of EITHER value.
#
# Uniqueness argument: `nonce` is distinct within a process (atomic fetch-add)
# and `pid` is distinct between processes that are alive at the same time, so no
# two CONCURRENT runs can collide — which is the only window in which the /proc
# scan can misattribute. `epochTime` then separates same-pid runs across a pid
# recycle.
var runIdNonce: Atomic[uint64]

proc newRunId(): string =
  let nonce = runIdNonce.fetchAdd(1'u64) + 1'u64
  $epochTime() & "-" & $getCurrentProcessId() & "-" & $nonce

proc renderStreamToPath(depfilePath: string; mode: FsSnoopOutputMode;
                        streamPath: string) =
  case mode
  of fsoNone:
    discard
  of fsoBinaryStream:
    if streamPath.len == 0:
      raise newException(ValueError,
        "--events binary requires --event-stream so child output stays separate")
    ensureParentDir(streamPath)
    writeFile(extendedPath(streamPath), readFile(extendedPath(depfilePath)))
  of fsoText, fsoJsonl:
    var lines: seq[string] = @[]
    for item in streamMonitorDepFile(depfilePath):
      if mode == fsoText:
        lines.add(renderMonitorStreamItemText(item))
      else:
        lines.add(renderMonitorStreamItemJsonl(item))
    if streamPath.len > 0:
      ensureParentDir(streamPath)
      writeFile(extendedPath(streamPath), lines.join("\n") & "\n")
    else:
      for line in lines:
        stderr.writeLine(line)

type
  MonitorResult* = object
    ## Result of a completed `runMonitored` host run (the batch entry point of
    ## the parent-host library, event-transport-and-loss-freedom.md §6).
    ## Carries the monitored command's exit status plus the canonical depfile
    ## the host wrote — so a parent gets the depfile path, the decoded records,
    ## and the honest completeness signal without re-reading the file or
    ## reasoning about the shm/fragment lifecycle itself.
    exitCode*: int              ## the monitored command's exit status
    depFilePath*: string        ## where the canonical iomon depfile was written
    depFile*: MonitorDepFile    ## the merged depfile: `.records`, `.completeness`, …
    captureBudget*: CaptureBudgetUsage
      ## The run's byte budget and what the capture used of it
      ## (`io_mon/capture_budget`). `present` is false where no budget page
      ## applies (the shared-memory transport keeps its own bound).
    fragmentCount*: int
      ## How many fragment files the capture wrote, for the budget report.
    captureTransport*: CaptureTransport
      ## The transport this run's records actually used (`ctSharedMemory` or
      ## `ctFiles`), whatever was asked for.

proc completeness*(r: MonitorResult): MonitorCompleteness =
  ## Convenience accessor: the honest completeness of the captured dependency
  ## set (`mcComplete` ⇒ the observed set may be trusted; `mcIncomplete` ⇒ the
  ## consumer must conservatively re-run).
  r.depFile.completeness

proc records*(r: MonitorResult): seq[MonitorRecord] =
  ## Convenience accessor: the merged, canonicalised dependency records.
  r.depFile.records

# ---------------------------------------------------------------------------
# The lifecycle behind a handle.
#
# `runMonitored` used to BE the lifecycle: one call created the consumer, spawned
# the tree, blocked on it, and finalised the evidence. That is unusable for a
# build engine, whose scheduler polls N in-flight children in one loop — calling
# a blocking `runMonitored` per action serialises the whole build.
#
# So the lifecycle is now three steps a caller can interleave:
#
#     var h = startMonitor(request)        # consumer up, tree spawned
#     while not pollMonitor(h): ...        # non-blocking; poll N of these
#     let res = finishMonitor(move h)      # evidence
#
# and `runMonitored` is `finishMonitor(startMonitor(request))` — the SAME code
# path, not a second implementation of it (see its docstring, and
# `tests/linux/test_io_mon_decomposed_host_api.nim`, which asserts the
# delegation at RUNTIME through the lifecycle counters below).
# ---------------------------------------------------------------------------

var
  monitorsStartedCount: Atomic[uint64]
  monitorsFinishedCount: Atomic[uint64]
  monitorsReleasedCount: Atomic[uint64]
  monitorsSettledCount: Atomic[uint64]

proc monitorLifecycleCounts*():
    tuple[started, finished, released, live, settled: int] =
  ## Process-wide census of monitors handled by THIS module.
  ##
  ## `started` counts `startMonitor` calls that got as far as owning something
  ## (past shim resolution); `finished` counts `finishMonitor` calls;
  ## `released` counts monitors whose consumer structure and scratch state have
  ## been torn down — by `finishMonitor` OR by a dropped handle's destructor.
  ## `live` is `started - released`. `settled` counts monitors whose
  ## detached-descendant guard (event-transport-and-loss-freedom.md §4.1) has
  ## run (`settleMonitorDescendants`).
  ##
  ## Three jobs, all real rather than test-only:
  ##
  ##  * a long-lived host can assert `live == 0` at shutdown, which is the LF-2
  ##    property stated as a number it can check;
  ##  * `finished < released` is exactly "somebody dropped a handle", which is a
  ##    host bug worth reporting even though this module survives it; and
  ##  * `settled == finished` is the unskippable-guard property stated as a number: every
  ##    monitor that produced evidence went through the descendant guard first.
  ##    It cannot be violated by a host — the guard is inside the funnel every
  ##    `MonitorResult` comes out of (see `collectMonitorEvidence`) — so what
  ##    this number catches is a change to THIS module, which is the only way it
  ##    could be violated at all.
  ##
  ## It is also what pins `runMonitored`'s delegation executably: a
  ## reimplementation that stopped going through `startMonitor`/`finishMonitor`
  ## would stop moving these numbers.
  let started = int(monitorsStartedCount.load())
  let finished = int(monitorsFinishedCount.load())
  let released = int(monitorsReleasedCount.load())
  let settled = int(monitorsSettledCount.load())
  (started: started, finished: finished, released: released,
   live: started - released, settled: settled)

type
  MonitorHandle* = object
    ## A monitor whose WAIT the caller owns: `startMonitor` produces one,
    ## `pollMonitor` advances it without blocking, `finishMonitor` consumes it
    ## and yields the `MonitorResult`.
    ##
    ## ── THE LF-2 GUARANTEE, RESTATED FOR A CALLER-OWNED WAIT ───────────────
    ##
    ## `runMonitored` could promise "a producer never runs without a consumer"
    ## the easy way: it OWNED the whole lifecycle, so the consumer-owned
    ## `nim-shm-gset` and the fragment directory were created and destroyed
    ## inside one call and no caller could ever hold one end of it. Moving the
    ## wait out is precisely what re-opens that window. A host that starts a
    ## monitor and then loses interest — an early `return`, a raised exception,
    ## a `break` out of its poll loop — would release (or, on process exit,
    ## simply abandon) the consumer while the monitored tree is still running
    ## and still publishing. The incident in event-transport-and-loss-freedom.md
    ## §4.1 is that shape: a descendant appending to an unlinked `.iomon-frag`
    ## until it filled the root tmpfs.
    ##
    ## A documented "you must always call `finishMonitor`" would not hold that
    ## line, so the type holds it instead. Three properties, none of them a rule
    ## a caller can forget:
    ##
    ##  1. **The handle is the only way to reach a producer.** `startMonitor` is
    ##     the sole spawn site for a monitored tree in this module, and it
    ##     hands back the consumer's owner in the same value. "Spawned but
    ##     unowned" is not a state that can be constructed. The fields are
    ##     private and there is no public constructor, so a caller cannot
    ##     assemble a half-handle either.
    ##  2. **The handle cannot be copied** — `=copy` is `{.error.}`. Two owners
    ##     of one consumer cannot be written down, so "the other copy will
    ##     finish it" is never an argument. Non-copyability propagates
    ##     transitively through `seq`, arrays and any wrapping object, so the
    ##     `seq[MonitorHandle]` an N-way poll loop holds is itself exclusive.
    ##     (Prior art: `nim-shm-gset`'s `SetLease`, which made "two leases over
    ##     one chain" unrepresentable in the same way.)
    ##  3. **Dropping the handle FINISHES it** — `=destroy` runs the safety half
    ##     of the lifecycle: it waits for the monitored root to exit, and only
    ##     then marks the consumer gone and removes the fragment directory. So
    ##     the ordering that makes an orphan possible — release the consumer
    ##     while a producer still runs — is not reachable by dropping,
    ##     returning early, unwinding, or moving the handle somewhere it is
    ##     never finished. What a dropped handle costs is the WAIT the caller
    ##     was trying to skip and the EVIDENCE it never asked for; what it can
    ##     never cost is an orphaned producer.
    ##
    ## Point 3 is why the destructor waits rather than killing the tree: killing
    ## would make dropping a handle destroy the caller's work, and `runMonitored`
    ## does not kill either. Note the honest consequence — a dropped handle whose
    ## child never exits blocks in the destructor exactly as long as
    ## `runMonitored` would have blocked in the wait.
    ##
    ## ── WHAT IS NOT COVERED ────────────────────────────────────────────────
    ## A host killed with `SIGKILL` runs no destructor; that is the reaper's job
    ## (`shm_gset`'s cross-restart sweep), not this type's, and it is unchanged
    ## from `runMonitored`.
    active: bool                   ## owns something releasable
    exited: bool                   ## the monitored root has been reaped
    settled: bool                  ## the descendant grace has run
                                   ## (event-transport-and-loss-freedom.md §4.1).
                                   ## Written ONLY by `settleMonitorDescendants`
                                   ## and read by `collectMonitorEvidence`'s
                                   ## gate — the mechanism that makes the
                                   ## guard unskippable rather than merely
                                   ## present.
    exitCode: int
    rootSignal: int                ## the signal that ended the root, from its
                                   ## RAW wait status (0: it exited); written
                                   ## only by `recordRootExit`
    rootPid: uint64
    runId: string
    fragmentDir: string
    evidenceComplete: bool
      ## Set by `finishMonitor` once the evidence is graded complete:
      ## `releaseMonitor` reports files still appearing in the fragment
      ## directory after that as a monitor defect.
    budgetPage: CaptureBudgetPageOutcome
    budgetPageName: string
      ## Linux: the name of the page the host made, for the merge and the
      ## removal (never the directory's pointer, which the command can
      ## rewrite).
      ## Linux: whether the host made this run's capture-budget page on tmpfs
      ## (`io_mon/capture_budget`); when it did, the merge must find it, and
      ## when every name it tried was taken, the run is graded incomplete.
    request: FsSnoopRequest
    transportUsed: CaptureTransport
      ## How this run's records actually reach the host: `ctSharedMemory`
      ## when the set is live, else `ctFiles` (the evidence records
      ## the transport that ran, not only the one asked for).
    when defined(linux) or defined(macosx):
      process: Process
      nestedCapture: NestedCapture
    pinContent: string
      ## The pin the host wrote for the root (`hostPinContent`): the file in
      ## the fragment directory on every platform, and on Linux the set's
      ## control words too, checked again after the run.
    when defined(linux):
      depSet: SetHostT[IoMonKey]
      depSetLive: bool
      depSetBudget: int64
        ## The run's byte budget, as the set's chain budget (`chainBudgetBytes`).
      depSetGrowthFailed: bool
      reaper: ReaperLink       ## The per-monitor reaper, the root's parent
                               ## (`io_mon/linux_reaper_host`). Inactive for a
                               ## nested host, which spawns the root itself.
      reaperLost: string       ## Why the reaper's account of the tree is
                               ## incomplete; empty when it is whole.
        ## The set refused growth (the budget, or the per-shard cap) during
        ## the run; read by `finishMonitor` for the budget report.
      rootStartTicks: uint64   ## The monitored ROOT's own start time (field 22
                               ## of `/proc/<rootPid>/stat`, USER_HZ ticks since
                               ## boot), captured immediately after the spawn.
                               ## The detached-descendant sweep
                               ## (event-transport-and-loss-freedom.md §4.1) uses it
                               ## to skip processes that
                               ## PREDATE the root and therefore cannot be its
                               ## descendants — see `liveInjectedDescendants`.
                               ## `0` means "unknown", which disables the skip
                               ## and restores the exhaustive sweep.
      siteTableFd: cint        ## This host's descriptor of the sealed inline
                               ## site table it names to the tree, -1 (or 0
                               ## in a default handle, never opened) when none.
      settingsDigest: string   ## The digest of the settings file this
                               ## host wrote (`io_mon/monitor_settings`): every
                               ## process must report it, or it is a loss.
      listedImageTokens: seq[string] ## The image list this host wrote
                               ## (`writeListedImages`), as `exemptImageToken`s:
                               ## the merge accepts no other exemption.
      siteTableIdentity: string ## `<dev>:<ino>` of that table: the only table
                               ## whose served-records the merge accepts.
      launcherPreloads: string   ## This launcher's own LD_PRELOAD, when it
                                 ## differs from `inheritedPreloads`.
      inheritedPreloads: string  ## The child's LD_PRELOAD before io-mon's
                                 ## own shim is put in front (SEC-818).
      ownCRuntimeUnknown: bool   ## This launcher could not establish its own
                                 ## C runtime (`ownCRuntimeFile`).
      rootUninjectable: bool   ## The root image is one the loader will not
                               ## preload the shim into, and that loss is
                               ## already published: its shim init cannot have
                               ## written the root's tree-ledger entry, so the
                               ## guard does not report the missing entry as a
                               ## second loss (it still checks everything else).
    when defined(macosx):
      sandboxDir: string
      ownsSandboxDir: bool
      rootStartAbs: uint64     ## The monitored ROOT's MONOTONIC kernel start
                               ## time (mach absolute time), captured
                               ## immediately after the spawn. The macOS
                               ## tree-lifetime guard's census skips every
                               ## process that started before it. Monotonic,
                               ## so a wall-clock step cannot move it. `0`
                               ## means "unknown" and disables that skip.
      rootUniqueId: uint64     ## The ROOT's kernel unique id, captured with
                               ## its start time. The census classifies an
                               ## unreadable orphan whose creator's id is
                               ## below it (a creator older than the root) as
                               ## a non-member. `0` disables that rule.
    when defined(windows):
      shimLib: string
      spawnEnv: StringTableRef
      injection: WindowsInjectionResult
      spawned: bool
      treeJob: TreeJob         ## The root's tree-lifetime Job Object.
                               ## Created at the spawn, read by the
                               ## detached-descendant guard
                               ## (event-transport-and-loss-freedom.md §4.1), closed
                               ## by `releaseMonitor`.
      treeJobFailure: string   ## Why the tree has no usable job (F1..F6),
                               ## without `run=`; empty when it has one.
                               ## Written only at the spawn.

proc `=copy`*(dst: var MonitorHandle; src: MonitorHandle) {.error:
  "a MonitorHandle exclusively owns one live monitor: `move` it (or take it by " &
  "`sink`), or start another monitor. Copying would give two owners to one " &
  "consumer, which is how a producer ends up with none (LF-2).".}

proc live*(h: MonitorHandle): bool =
  ## Does this handle still own a monitor? False for a default-constructed
  ## handle, for one that has been moved from, and for one already finished.
  h.active

proc hasExited*(h: MonitorHandle): bool =
  ## Has the monitored ROOT been reaped? Equivalent to the last `pollMonitor`
  ## result, without polling again.
  h.exited

proc rootPid*(h: MonitorHandle): uint64 =
  ## The monitored root's OS pid — what the R1 root-guard is stated over, and
  ## what a scheduler reports in its own diagnostics. `0` when nothing has been
  ## spawned yet (which on Windows is the whole window between `startMonitor`
  ## and the first `pollMonitor`; see `pollMonitor`).
  h.rootPid

proc captureTransport*(h: MonitorHandle): CaptureTransport =
  ## The transport this run's records actually use (`ctSharedMemory` or
  ## `ctFiles`), fixed once `startMonitor` returns (the evidence
  ## records the transport that ran). `finishMonitor` reports the same value
  ## as `MonitorResult.captureTransport`.
  h.transportUsed

proc recordRootExit(h: var MonitorHandle; code: int; signal: int) =
  ## **The ONLY writer of `h.exitCode`, `h.rootSignal` and `h.exited`.**
  ##
  ## `signal` is the signal that ended the root, read from its RAW wait status
  ## (`rawSignal`), never from `code`: the shell folds a signal into 128+n,
  ## which cannot be told from a process that called exit(139). The evidence
  ## funnel reports a root ended by a fault signal (`isRootFaultSignal`) as a
  ## loss.
  ##
  ## The root's exit status used to have TWO writers: `pollMonitor` on the polled
  ## path and `waitForMonitorRoot` on the batch path. They agreed, and nothing
  ## pinned that they must — which matters more here than it would elsewhere,
  ## because the two launch paths differ ONLY in which of them runs
  ## (`waitForMonitorRoot` returns at its `if h.exited: return` for a handle a
  ## host already polled). So a change to either one is a change to ONE launch
  ## path's evidence and not the other's, and the launch-path comparison's whole claim is that the two
  ## agree. That is the same shape as the `h.settled` divergence measured earlier,
  ## one field over; folding both writers into one makes the agreement true by
  ## construction instead of by coincidence.
  ##
  ## Reaping the `Process` belongs here too, so "the monitored root has exited"
  ## is ONE state transition rather than a four-line sequence each caller
  ## repeats — and so a caller that reaps without recording, or records without
  ## reaping, is not a shape that can be written.
  h.exitCode = code
  h.rootSignal = signal
  h.exited = true
  when defined(linux) or defined(macosx):
    if h.process != nil:
      close(h.process)
      h.process = nil

when defined(linux) or defined(macosx):
  proc rawWaitStatus(p: Process): cint =
    ## The raw wait status osproc keeps after `waitForExit`/`peekExitCode`,
    ## whose results are folded like the shell's. A rename of this private
    ## field in the standard library fails this compile, not a capture.
    privateAccess(Process)
    p.exitStatus

  proc osprocRootSignal(h: MonitorHandle): int =
    ## The signal that ended the root osproc reaped (0: it exited).
    rawSignal(rawWaitStatus(h.process))

when defined(linux):
  proc reaperRootEnded(link: ReaperLink): bool = link.exitSeen or link.eof

  proc reaperRootStatus(h: var MonitorHandle): tuple[code, signal: int] =
    ## The root's status as the reaper reported it, for `recordRootExit`. A
    ## reaper that ended without reporting it (killed, or a defect) leaves the
    ## root's fate and the tree's unknown: the capture records that as a loss,
    ## and the exit code is the reaper's own.
    if h.reaper.exitSeen:
      let raw = h.reaper.rawStatus
      return (int(exitStatusLikeShell(raw)), rawSignal(raw))
    h.reaper.reap()
    h.reaperLost = "the monitor's reaper ended before the root (reaper " &
      "status " & $h.reaper.reaperStatus & ")"
    (int(exitStatusLikeShell(h.reaper.reaperStatus)), 0)

proc waitForMonitorRoot(h: var MonitorHandle) =
  ## BLOCK until the monitored root has exited, and record its status.
  ## Idempotent: a root already reaped by `pollMonitor` is not waited on twice.
  ##
  ## This is the first half of the safety teardown, and the reason the second
  ## half is safe: nothing that releases the consumer runs before this returns.
  ##
  ## NOTE for anyone changing this proc — the early return below is not merely
  ## an idempotence guard. It is the ONE code-level seam
  ## along which the two launch paths can differ: `h.exited` is `false` here for
  ## `runMonitored` (so the whole body runs) and `true` for a host that polled
  ## (so this returns at its first statement). **Any state a change puts after
  ## it executes on the batch path and is skipped on the polled one**, which is
  ## how an earlier version produced a false `mcComplete` on one path while the other
  ## stayed honest. Put per-run state transitions in `recordRootExit`, which both
  ## paths reach, not after the guard.
  if h.exited:
    return
  when defined(linux):
    if h.reaper.active:
      discard h.reaper.readUntil(reaperRootEnded, -1)
      let status = reaperRootStatus(h)
      recordRootExit(h, status.code, status.signal)
    elif h.process != nil:
      let code = waitForExit(h.process)
      recordRootExit(h, code, osprocRootSignal(h))
  elif defined(macosx):
    if h.process != nil:
      let code = waitForExit(h.process)
      recordRootExit(h, code, osprocRootSignal(h))
  elif defined(windows):
    # The Windows spawn is `stackable_hooks/windows_injector.runWithMonitorShim`,
    # which spawns AND waits in one blocking call and returns only a completed
    # `WindowsInjectionResult`. There is no handle to poll, so this arm performs
    # the SPAWN here rather than in `startMonitor` — see `pollMonitor` for what
    # that costs and why it is still the honest shape.
    if not h.spawned:
      h.spawned = true
      # THE TREE-LIFETIME JOB. One fresh, unnamed job per spawn, refusing
      # breakaway, entered before the root runs its first instruction;
      # created here because this is the module's only Windows spawn site, so
      # no launch path can reach a root that was not offered one. The launcher
      # assigns the root while it is still suspended — before the loader, the
      # shim or the program has run a single instruction — so every process
      # the tree creates is created by a member. A job that cannot be
      # established does NOT stop the run: it is recorded here and turned into
      # a specific loss by `settleMonitorDescendants`, so the capture fails
      # closed while the command still does its work.
      h.treeJob = openTreeJob()
      h.treeJobFailure = h.treeJob.failure
      # The handle the injector assigns the root with. Always the job itself,
      # except in the fault-seam test build, where F5 hands over a duplicate
      # that may not assign (`io_mon/windows_job_guard`).
      var assignJob = h.treeJob.handle
      when defined(ioMonWindowsJobGuardFaultTest):
        assignJob = faultAssignmentHandle(h.treeJob.handle)
        # Released however the spawn ends, a raise included. The job itself
        # is captured now, before F8 below may close the recorded one.
        let seamJob = h.treeJob.handle
        defer: releaseFaultAssignmentHandle(seamJob, assignJob)
      # onBorrowTimeout is NAMED here, not left to the library default: when a
      # call borrowed on the root's parked main thread outlives the deadline,
      # io-mon's policy is to TERMINATE and let runWithMonitorShim raise, never
      # to let the root run unmonitored. Same justification as the shim's
      # spawnInjectionConfig (see windows_interpose).
      h.injection = runWithMonitorShim(h.request.command, h.shimLib,
                                       cwd = h.request.cwd,
                                       captureStdio = h.request.captureChildStdio,
                                       captureStdioPath = h.request.captureStdioPath,
                                       env = h.spawnEnv,
                                       job = assignJob,
                                       onBorrowTimeout = btpTerminate)
      if h.treeJob.handle != nil and not h.injection.jobAssigned:
        h.treeJobFailure = assignmentFailure(h.injection.jobAssignError,
          h.injection.jobAssignRootMembership)
      when defined(ioMonWindowsJobGuardFaultTest):
        # F8: no job recorded for the spawned root, and no failure either.
        if faultDropsRecordedJob():
          closeTreeJob(h.treeJob)
          h.treeJobFailure = ""
      h.rootPid =
        if h.injection.monitoringSkipped: 0'u64 else: h.injection.rootPid
      recordRootExit(h, h.injection.exitCode, 0)

when defined(linux):
  proc settleReaper(h: var MonitorHandle) =
    ## The reaper's account of the tree, after the guard above: within the
    ## same grace window, the tree ends (EMPTY) and every death the reaper saw
    ## is in hand. A tree that outlives the window is DETACHED, not killed: the
    ## reaper reports each live subtree and exits, and they keep running, as
    ## they did before the reaper existed. Their later I/O is not captured, so
    ## the evidence funnel reports them as a loss.
    if not h.reaper.active or h.reaper.reaped:
      return
    let graceMs = envInt("IO_MON_LINUX_DESCENDANT_GRACE_MS",
      LinuxInjectedDescendantGraceMsDefault, 0)
    if h.reaper.readUntil(proc (l: ReaperLink): bool = l.emptySeen, graceMs):
      discard h.reaper.readUntil(proc (l: ReaperLink): bool = l.eof, -1)
      h.reaper.reap()
    else:
      h.reaper.detach()
    if not h.reaper.emptySeen and not h.reaper.detached and
       h.reaperLost.len == 0:
      h.reaperLost = "the monitor's reaper ended before the tree did " &
        "(reaper status " & $h.reaper.reaperStatus & ")"

proc settleMonitorDescendants(h: var MonitorHandle) =
  ## The detached-descendant guard (event-transport-and-loss-freedom.md §4.1).
  ## Idempotent.
  ##
  ## This is an EVIDENCE step, not a safety step, which is why the evidence
  ## funnel runs it and a dropped handle's destructor does not: what it produces
  ## is an `mrEventLoss` marker that downgrades the edge to `mcIncomplete`, and a
  ## dropped handle publishes no edge for it to downgrade. The safety of a
  ## surviving descendant is provided by the release order instead — the root is
  ## reaped first, and a descendant that outlives the consumer then fast-fails
  ## with `emConsumerGone` (LF-4).
  ##
  ## **This is the guard an external host must not be able to skip.**
  ## `waitForLinuxInjectedDescendants` and its detector `liveInjectedDescendants`
  ## stay PRIVATE deliberately: exporting them would hand a host a proc it can
  ## forget to call, which reproduces the false-`mcComplete` hazard one level up
  ## instead of closing it. The guard is instead the FIRST act of
  ## `collectMonitorEvidence`, the single funnel every `MonitorResult` is
  ## produced through, and that funnel REFUSES to merge for a handle this proc
  ## has not marked. So "a host that owns its own spawn" is not a configuration
  ## the public surface can reach: `startMonitor` is the only spawn site, and
  ## `finishMonitor` is the only exit.
  ##
  ## `h.settled` is the flag the funnel's gate reads, and this proc is its ONLY
  ## writer — which is what makes the gate a check on the guard rather than a
  ## restatement of it.
  ##
  ## Per platform: Linux scans `/proc` for this run's injected descendants;
  ## Windows waits for the root's Job Object to report no active process (the
  ## job is created and the root assigned at the module's only Windows spawn
  ## site, `waitForMonitorRoot`); macOS sweeps the kernel's process list for
  ## this run's needles (`io_mon/macos_tree_guard`). Each platform publishes no
  ## loss here only on a measured, empty tree.
  if h.settled:
    return
  h.settled = true
  discard monitorsSettledCount.fetchAdd(1'u64)
  when defined(linux):
    let launcherLossPath0 =
      if h.depSetLive and h.depSet.available: h.depSet.path0 else: ""
    waitForLinuxInjectedDescendants(h.fragmentDir, h.runId, h.rootPid,
      h.rootStartTicks, launcherLossPath0, h.rootUninjectable)
    settleReaper(h)
  elif defined(windows):
    # THE WINDOWS TREE-LIFETIME GUARD (user contract: docs/usage.md, "The
    # Windows tree-lifetime guard (normative)"). The root was assigned,
    # suspended, to a fresh job that refuses breakaway, so the job holds every
    # process the tree created; `ActiveProcesses == 0` after the root exited
    # is therefore a PROOF that nothing is still working outside the evidence.
    # It is the only outcome that publishes no loss. Everything else — no job
    # (F1..F6), a failed census (F7), members still alive when the window
    # closes (F9) — records its own specific loss before the merge, so the
    # capture fails closed with a diagnostic that says WHICH proof is missing.
    var lossDetail = h.treeJobFailure
    if lossDetail.len == 0:
      if h.treeJob.handle == nil:
        # F8: no job and no recorded reason. Unreachable while the spawn site
        # above is the only writer of both fields; fail closed regardless
        # rather than treat "no guard" as "nothing to guard".
        lossDetail = "windows tree-lifetime guard unavailable: the root was " &
          "never assigned to a job"
      else:
        let graceMs = envInt("IO_MON_WINDOWS_DESCENDANT_GRACE_MS",
          WindowsDescendantGraceMsDefault, 0)
        let pollMs = envInt("IO_MON_WINDOWS_DESCENDANT_POLL_MS",
          WindowsDescendantPollMsDefault, 1)
        let settled = waitForTreeJobQuiescence(h.treeJob.handle, graceMs,
          pollMs)
        if not settled.quiesced:
          lossDetail = settled.lossDetail
    if lossDetail.len > 0:
      appendFragmentRecord(h.fragmentDir, MonitorRecord(
        kind: mrEventLoss, observationKind: moEventLoss,
        osPid: uint64(getCurrentProcessId()),
        detail: lossDetail & " run=" & h.runId))
  elif defined(macosx):
    # THE macOS TREE-LIFETIME GUARD (docs/usage.md, "The macOS tree-lifetime
    # guard (normative)"; mechanics and soundness argument in
    # `io_mon/macos_tree_guard`). The root has been reaped; sweep the kernel's
    # process list for live processes carrying this run's injection needles,
    # and check every process in this run's tree ledger (`io_mon/tree_ledger`)
    # for liveness against the same snapshot, until one round is conclusive
    # and empty, or the window closes. Only a conclusive empty round publishes
    # no loss. A failed census or ledger read, a ledger without the root's
    # entry, members or ledger processes still alive at the end of the window,
    # or young processes the census could not classify each record their own
    # specific loss before the merge.
    let graceMs = envInt("IO_MON_MACOS_DESCENDANT_GRACE_MS",
      MacosDescendantGraceMsDefault, 0)
    let pollMs = envInt("IO_MON_MACOS_DESCENDANT_POLL_MS",
      MacosDescendantPollMsDefault, 1)
    # The ceiling of the window's extension while only unclassified young
    # processes remain and that set keeps changing (a starved host), see
    # `waitForTreeQuiescence`. Waiting longer can never complete a capture
    # without a conclusive empty sweep.
    let ceilingMs = envInt("IO_MON_MACOS_DESCENDANT_GRACE_CEILING_MS",
      MacosDescendantGraceCeilingMsDefault, 0)
    let settled = waitForTreeQuiescence(h.runId, h.fragmentDir,
      int(h.rootPid), h.rootStartAbs, graceMs, pollMs, ceilingMs,
      h.rootUniqueId)
    if not settled.quiesced:
      appendFragmentRecord(h.fragmentDir, MonitorRecord(
        kind: mrEventLoss, observationKind: moEventLoss,
        osPid: uint64(getCurrentProcessId()),
        detail: settled.lossDetail & " run=" & h.runId))

proc releaseMonitor(h: var MonitorHandle) =
  ## Release everything the monitor owns: mark the consumer gone and unmap it,
  ## then delete the scratch directories. Idempotent.
  ##
  ## MUST NOT be called while the monitored root can still be running — that
  ## ordering IS the LF-2 hazard. Every caller goes through `endMonitor` or
  ## `finishMonitor`, both of which reap the root first.
  ##
  ## The order inside mirrors what `runMonitored`'s `defer`s executed in before
  ## the lifecycle was split into steps (consumer first, then sandbox, then fragment dir), so the decomposition
  ## did not quietly reorder teardown.
  if not h.active:
    return
  h.active = false
  when defined(linux):
    # A handle dropped without its evidence: its reaper must not outlive it.
    # It is detached, so whatever is still alive keeps running, as before.
    h.reaper.detach()
    if h.siteTableFd > 0:
      discard posix.close(h.siteTableFd)
      h.siteTableFd = -1
    if h.depSetLive:
      h.depSetLive = false
      # Announce the consumer is gone (a late orphan `emit` then fast-fails with
      # `emConsumerGone` instead of growing the set — LF-4), then unmap.
      h.depSet.finish()
  when defined(macosx):
    if h.ownsSandboxDir and h.sandboxDir.len > 0:
      removeLocalTempDir(h.sandboxDir)
      h.sandboxDir = ""
      h.ownsSandboxDir = false
  when defined(windows):
    # Release the tree-lifetime job, which this handle owns. Closing the handle does NOT
    # terminate a surviving descendant: the job has no KILL_ON_JOB_CLOSE, so
    # it lives on for as long as members remain and they keep running,
    # exactly as a Linux descendant outlives its scan.
    closeTreeJob(h.treeJob)
  if h.fragmentDir.len > 0:
    # On Linux the budget page is on tmpfs, outside the directory
    # (`io_mon/capture_budget`, "WHERE THE PAGE LIVES"). The host's own
    # mapping of it, if it wrote a record there, goes too.
    releaseCaptureBudget(h.fragmentDir)
    removeCaptureBudget(h.fragmentDir, h.budgetPageName)
    if removeScratchDir(h.fragmentDir) == srStillWritten and
        h.evidenceComplete:
      # Only the monitored tree writes this directory. Files that kept
      # appearing for the whole retry window after the capture was graded
      # complete came from a process the descendant guard did not see: the
      # grade was wrong. Said loudly, like a budget hit, rather than left as
      # a cleanup warning. This MAY report a miss, no more: one whose late
      # files the retry did delete goes unreported, and the grade already
      # issued is not corrected (recorded in io-mon's issues/).
      stderr.writeLine("io-mon: MONITOR DEFECT: files kept appearing in " &
        "the fragment directory " & h.fragmentDir & " after the capture " &
        "was graded complete, so a process of the tree outlived the " &
        "descendant guard unseen and that grade is wrong. This is " &
        "presumed to be a defect in io-mon; please file an issue with " &
        "this line.")
    h.fragmentDir = ""
  discard monitorsReleasedCount.fetchAdd(1'u64)

proc endMonitor(h: var MonitorHandle) =
  ## The SAFETY half of the lifecycle, whole and in order: reap the root, THEN
  ## release the consumer. `finishMonitor` runs these same two steps with the
  ## evidence collected between them, and `=destroy` runs them alone — so the
  ## ordering that LF-2 depends on has ONE implementation, not one per path.
  if not h.active:
    return
  waitForMonitorRoot(h)
  releaseMonitor(h)

proc `=destroy`*(h: MonitorHandle) =
  ## Dropping a live handle finishes it — see `MonitorHandle`, point 3. This is
  ## what makes an LF-2 orphan unrepresentable rather than merely forbidden: the
  ## producer is reaped before the consumer is released, on EVERY path out of the
  ## scope that owns the handle, including an exception unwinding through it.
  ##
  ## A handle that `finishMonitor` already consumed, and one that was moved from
  ## (`wasMoved` zeroes it), is inactive here, so this is a no-op for it — no
  ## double release, no double wait.
  let self = cast[ptr MonitorHandle](addr h)
  try:
    endMonitor(self[])
  except CatchableError as err:
    try:
      stderr.writeLine("io-mon: warning: a dropped MonitorHandle could not be " &
        "released cleanly: " & err.msg)
    except CatchableError:
      discard
  # Release every field GENERICALLY. A custom `=destroy` suppresses the
  # compiler's own field destruction (measured: 200k drops of an object with a
  # string and a seq leak ~28 MB when the hook forgets them), and this handle
  # carries strings, a `seq`, a `Process` ref and a `StringTableRef`. Walking
  # `fieldPairs` means a field added later cannot silently start leaking.
  for name, value in fieldPairs(self[]):
    `=destroy`(value)

when defined(linux):
  proc gnuDevMajor(dev: Dev): cuint
    {.importc: "gnu_dev_major", header: "<sys/sysmacros.h>".}
  proc gnuDevMinor(dev: Dev): cuint
    {.importc: "gnu_dev_minor", header: "<sys/sysmacros.h>".}
  var ONoFollowFlag {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

  proc dladdrInfo(address: pointer): tuple[file: string; base: uint] =
    type DlInfo {.importc: "Dl_info", header: "<dlfcn.h>".} = object
      dli_fname: cstring
      dli_fbase: pointer
      dli_sname: cstring
      dli_saddr: pointer
    proc dladdr(address: pointer; info: ptr DlInfo): cint
      {.importc, header: "<dlfcn.h>".}
    var info: DlInfo
    if dladdr(address, addr info) != 0 and info.dli_fname != nil:
      result = ($info.dli_fname, cast[uint](info.dli_fbase))

  proc dladdrFile(address: pointer): string =
    dladdrInfo(address).file

  proc elfDefinesFunctionAt(path, name: string; value: uint64): bool =
    ## The ELF64 little-endian file at `path` defines `name` in its own
    ## `.dynsym` as a global or weak function (not an IFUNC) whose `st_value`
    ## is exactly `value`.
    var f: File
    if not open(f, path, fmRead):
      return false
    defer: f.close()
    try:
      let size = getFileSize(f)
      if size < 64 or size > 1 shl 30:
        return false
      var b = newString(int(size))
      if f.readBuffer(addr b[0], b.len) != b.len:
        return false
      if b[0 .. 3] != "\x7fELF" or b[4] != '\x02' or b[5] != '\x01':
        return false
      proc u16(at: int): int = int(b[at].uint8) or (int(b[at+1].uint8) shl 8)
      proc u32(at: int): uint64 =
        uint64(b[at].uint8) or (uint64(b[at+1].uint8) shl 8) or
          (uint64(b[at+2].uint8) shl 16) or (uint64(b[at+3].uint8) shl 24)
      proc u64(at: int): uint64 = u32(at) or (u32(at + 4) shl 32)
      let shoff = int(u64(0x28))
      let shentsize = u16(0x3a)
      let shnum = u16(0x3c)
      if shentsize != 64 or shoff <= 0 or shoff + shnum * 64 > b.len:
        return false
      for i in 0 ..< shnum:
        let sh = shoff + i * 64
        if u32(sh + 4) != 11: continue                 # SHT_DYNSYM
        let symoff = int(u64(sh + 0x18))
        let symsize = int(u64(sh + 0x20))
        let strsh = shoff + int(u32(sh + 0x28)) * 64
        if strsh + 64 > b.len: return false
        let stroff = int(u64(strsh + 0x18))
        let strsize = int(u64(strsh + 0x20))
        if symoff + symsize > b.len or stroff + strsize > b.len:
          return false
        var k = 0
        while k + 24 <= symsize:
          let sym = symoff + k
          k += 24
          let info = int(b[sym + 4].uint8)
          let shndx = u16(sym + 6)
          if shndx == 0 or (info and 0xf) != 2 or
              ((info shr 4) != 1 and (info shr 4) != 2) or
              u64(sym + 8) != value:
            continue
          let at = stroff + int(u32(sym))
          if at + name.len >= stroff + strsize: continue
          if b[at ..< at + name.len] == name and b[at + name.len] == '\0':
            return true
      false
    except IOError, OSError:
      false

  proc elfSoname(path: string): string =
    ## The DT_SONAME of the ELF64 little-endian file at `path`, read from the
    ## file's own `.dynamic` section and the string table it links, no loader
    ## call; "" when it has none or cannot be read.
    var f: File
    if not open(f, path, fmRead):
      return
    defer: f.close()
    try:
      let size = getFileSize(f)
      if size < 64 or size > 1 shl 30:
        return
      var b = newString(int(size))
      if f.readBuffer(addr b[0], b.len) != b.len:
        return
      if b[0 .. 3] != "\x7fELF" or b[4] != '\x02' or b[5] != '\x01':
        return
      proc u16(at: int): int = int(b[at].uint8) or (int(b[at+1].uint8) shl 8)
      proc u32(at: int): uint64 =
        uint64(b[at].uint8) or (uint64(b[at+1].uint8) shl 8) or
          (uint64(b[at+2].uint8) shl 16) or (uint64(b[at+3].uint8) shl 24)
      proc u64(at: int): uint64 = u32(at) or (u32(at + 4) shl 32)
      let shoff = int(u64(0x28))
      let shentsize = u16(0x3a)
      let shnum = u16(0x3c)
      if shentsize != 64 or shoff <= 0 or shoff + shnum * 64 > b.len:
        return
      for i in 0 ..< shnum:
        let sh = shoff + i * 64
        if u32(sh + 4) != 6: continue                  # SHT_DYNAMIC
        let dynoff = int(u64(sh + 0x18))
        let dynsize = int(u64(sh + 0x20))
        let strsh = shoff + int(u32(sh + 0x28)) * 64
        if strsh + 64 > b.len or dynoff + dynsize > b.len: return
        let stroff = int(u64(strsh + 0x18))
        let strsize = int(u64(strsh + 0x20))
        if stroff + strsize > b.len: return
        var k = 0
        while k + 16 <= dynsize:
          let tag = u64(dynoff + k)
          if tag == 0: break                             # DT_NULL
          if tag == 14:                                  # DT_SONAME
            let at = int(u64(dynoff + k + 8))
            if at >= strsize: return
            var e = stroff + at
            while e < stroff + strsize and b[e] != '\0': inc e
            if e >= stroff + strsize: return
            return b[stroff + at ..< e]
          k += 16
        return
    except IOError, OSError:
      discard

  proc c_dlsym(handle: pointer; name: cstring): pointer
    {.importc: "dlsym", header: "<dlfcn.h>".}
  proc c_dlopen(path: cstring; flags: cint): pointer
    {.importc: "dlopen", header: "<dlfcn.h>".}
  proc c_dlclose(handle: pointer): cint
    {.importc: "dlclose", header: "<dlfcn.h>".}

  proc ownCRuntimeFile(): string =
    ## The C runtime this launcher runs on, from libc's OWN object (the one
    ## loaded as `libc.so.6`, asked for its own `getpid`), never from this
    ## process's global binding of `getpid`: a library this launcher was
    ## started with in `LD_PRELOAD` that defines `getpid` (an interposer, or
    ## any agent-harbor stackable-hooks participant, whose stubs export it)
    ## captures that binding, and listing it in place of libc would leave the
    ## real C runtime unlisted in the monitored process (SEC-818).
    ## The answer counts only when the file `dladdr` names defines `getpid`
    ## in its own `.dynsym` at exactly that address, which refuses an answer
    ## that is no definition of `getpid` at all, and that file's own
    ## DT_SONAME (read from the file) is `libc.so.6`, glibc's C runtime
    ## soname on every supported target (glibc only: a musl launcher lists
    ## none), which refuses a preload answering with its own `getpid`.
    ## Otherwise "": no C runtime of the launcher's own is listed (the
    ## child's is then not identified, unless the host's is listed), and the
    ## capture records the loss (`ownCRuntimeUnknown`). The answer is the
    ## launcher's own loader's: a library preloaded into the launcher that
    ## answers these lookups falsely is trusted like the launcher itself (the
    ## soname is the file's to choose), and the capture names every preload
    ## the launcher was started with, so the evidence shows it.
    const RtldLazy = 1.cint
    const RtldNoload = 4.cint
    let handle = c_dlopen("libc.so.6", RtldLazy or RtldNoload)
    if handle == nil:
      return
    let own = c_dlsym(handle, "getpid")
    if own != nil:
      let (file, base) = dladdrInfo(own)
      let at = cast[uint](own)
      if file.len > 0 and base != 0 and at > base and
          elfDefinesFunctionAt(file, "getpid", uint64(at - base)) and
          elfSoname(file) == "libc.so.6":
        result = file
    discard c_dlclose(handle)

  proc enclosingListTokens(): seq[string] =
    ## The tokens of the list of the run this process is itself captured by
    ## (its REPRO_MONITOR_FRAGMENT_DIR), or none.
    let dir = getEnv("REPRO_MONITOR_FRAGMENT_DIR")
    if dir.len == 0:
      return
    var mountNamespace = 0'u64
    try:
      for line in lines(dir / ListedImagesFileName):
        if line.startsWith("mnt-namespace "):
          mountNamespace = uint64(parseBiggestUInt(line[14 .. ^1]))
          continue
        let monitorShim = line.startsWith(MonitorShimListPrefix)
        let entry =
          if monitorShim: line[MonitorShimListPrefix.len .. ^1] else: line
        let f = entry.split(' ', 8)
        if f.len < 9: continue
        let ctime = f[5].split('.')
        let mapsDev = f[6].split(':')
        if ctime.len != 2 or mapsDev.len != 2: continue
        result.add exemptImageToken(uint32(parseUInt(f[0])),
          uint32(parseUInt(f[1])), uint64(parseBiggestUInt(f[2])),
          exemptImageIdentity(f[7], uint64(parseBiggestUInt(f[3])),
            int64(parseBiggestInt(ctime[0])), uint32(parseUInt(ctime[1])),
            uint32(parseUInt(mapsDev[0])), uint32(parseUInt(mapsDev[1])),
            mountNamespace, f[8], monitorShim))
    except CatchableError:
      result.setLen(0)

  type CStatfs {.importc: "struct statfs", header: "<sys/vfs.h>".} = object
    f_type: clong
  proc c_fstatfs(fd: cint; buf: ptr CStatfs): cint
    {.importc: "fstatfs", header: "<sys/vfs.h>".}

  proc ownMapsText(): string =
    ## This process's /proc/self/maps, read from a descriptor that is on
    ## procfs (else "": a file or another file system mounted over it is
    ## not this process's view), as the shim reads its own.
    let fd = posix.open("/proc/self/maps", O_RDONLY or O_CLOEXEC)
    if fd < 0:
      return
    defer: discard posix.close(fd)
    var st: CStatfs
    if c_fstatfs(fd, addr st) != 0 or (int64(st.f_type) and 0xffffffff) != 0x9fa0:
      return
    var buf = newString(65536)
    while true:
      let got = posix.read(fd, addr buf[0], buf.len)
      if got <= 0:
        break
      result.add buf[0 ..< got]

  proc ownProcessShims(): seq[string] =
    ## The io-mon shim this launcher's own process runs under (a launcher
    ## monitored by an outer capture carries the outer monitor's shim, which
    ## its runs then meet beside their own): the object holding the
    ## definition of the shim's image marker that the loader's own lookup
    ## resolves, identified by the /proc/self/maps mapping that holds that
    ## address (never by a path spelling). One lookup, no probing of other
    ## mappings. A candidate only: it is listed only when the enclosing run's
    ## list names it. A process under two shims yields the first; the other
    ## then stays unlisted, and is patched (a loss, never a silent gap).
    let marker = cast[uint](c_dlsym(nil, "repro_linux_monitor_shim_image_marker"))
    if marker == 0:
      return
    try:
      for line in ownMapsText().splitLines():
        let at = line.find('/')
        if at < 0: continue
        let range = line.split(' ', 1)[0].split('-')
        if range.len != 2: continue
        if marker >= uint(parseHexInt(range[0])) and
            marker < uint(parseHexInt(range[1])):
          let path = line[at .. ^1]
          if not path.endsWith(" (deleted)"):
            result.add path
          return
    except CatchableError:
      discard

  proc c_getpid(): Pid {.importc: "getpid", header: "<unistd.h>".}
  proc c_getauxval(kind: culong): culong
    {.importc: "getauxval", header: "<sys/auxv.h>".}

  const HostCRuntimePaths = [
    "/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/lib64/libc.so.6", "/usr/lib64/libc.so.6",
    "/lib/aarch64-linux-gnu/libc.so.6", "/usr/lib/aarch64-linux-gnu/libc.so.6",
    "/lib/arm-linux-gnueabihf/libc.so.6",
    "/usr/lib/arm-linux-gnueabihf/libc.so.6",
    "/usr/lib/libc.so.6", "/lib/libc.so.6",
    "/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/usr/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
    "/usr/lib/ld-linux-aarch64.so.1",
    "/lib/ld-linux-armhf.so.3", "/lib/arm-linux-gnueabihf/ld-linux-armhf.so.3",
    "/usr/lib/ld-linux-x86-64.so.2"]
    ## The host system's C runtime and loader at the places the major
    ## distributions install them, listed by default (each only if present)
    ## so that host programs (a /usr/bin tool on a distribution host) run on
    ## a listed C runtime.

  proc elfInterpreter*(path: string): string =
    ## The program interpreter (PT_INTERP) an ELF executable names, or "".
    ## Exported for tests/helpers/control_shell.nim.
    var f: File
    if not open(f, path, fmRead):
      return
    defer: f.close()
    try:
      var ident: array[64, byte]
      if f.readBytes(ident, 0, 64) != 64 or ident[0] != 0x7f'u8 or
          ident[1] != byte('E') or ident[2] != byte('L') or ident[3] != byte('F'):
        return
      let is64 = ident[4] == 2
      if ident[5] != 1: return                       # little-endian only
      proc u16(b: openArray[byte]; at: int): int = int(b[at]) or (int(b[at+1]) shl 8)
      proc u32(b: openArray[byte]; at: int): int64 =
        int64(b[at]) or (int64(b[at+1]) shl 8) or (int64(b[at+2]) shl 16) or
          (int64(b[at+3]) shl 24)
      proc u64(b: openArray[byte]; at: int): int64 =
        u32(b, at) or (u32(b, at + 4) shl 32)
      let phoff = if is64: u64(ident, 32) else: u32(ident, 28)
      let phentsize = if is64: u16(ident, 54) else: u16(ident, 42)
      let phnum = if is64: u16(ident, 56) else: u16(ident, 44)
      if phentsize < (if is64: 56 else: 32) or phnum > 512: return
      var ph = newSeq[byte](phentsize)
      for i in 0 ..< phnum:
        f.setFilePos(phoff + int64(i * phentsize))
        if f.readBytes(ph, 0, phentsize) != phentsize: return
        if u32(ph, 0) != 3: continue               # PT_INTERP
        let off = if is64: u64(ph, 8) else: u32(ph, 4)
        let size = if is64: u64(ph, 32) else: u32(ph, 16)
        if size <= 1 or size > 4096: return
        var text = newString(int(size))
        f.setFilePos(off)
        if f.readChars(toOpenArray(text, 0, text.len - 1)) != text.len: return
        return $cstring(text)
    except IOError, OSError:
      return

  proc rootOwnedChain(path: string): bool =
    ## `path` and every directory above it, along the path as given and
    ## along its symlinks resolved, are owned by root and writable by no one
    ## else (the one group-writable directory allowed is /nix/store, sticky,
    ## whose entries the Nix daemon creates root-owned): a file only the
    ## system can have put there.
    var real = ""
    try:
      real = expandFilename(path)
    except OSError:
      return false
    for chain in [path, real]:
      var at = chain
      var first = true
      while at.len > 0:
        var st: Stat
        if lstat(cstring(at), st) != 0 or st.st_uid != 0:
          return false
        let mode = int(st.st_mode)
        if not S_ISLNK(st.st_mode):
          if (mode and 0o002) != 0:
            return false
          if (mode and 0o020) != 0 and
              (first or (mode and 0o1000) == 0 or at != "/nix/store"):
            return false
        first = false
        if at == "/":
          break
        at = at.parentDir
        if at.len == 0: at = "/"
    true

  proc glibcCompanions(libc: string): seq[string] =
    ## glibc's own `libm.so.6` and `libmvec.so.1`, trusted as part of the C
    ## runtime `libc` is (SEC-835): their IFUNC resolvers run while the
    ## loader relocates them, before the shim's first scan, and a capture
    ## would otherwise weigh them like a program's. Only when `libc` is
    ## glibc's C runtime (its own DT_SONAME `libc.so.6`) and each is in the
    ## SAME directory as `libc`, symlinks resolved (on Nix, the same store
    ## path: the same glibc package), names itself with its own DT_SONAME,
    ## and is root-owned all the way up (`rootOwnedChain`). A look-alike
    ## anywhere else, or one replaced since (the shim checks the listed
    ## identity), is weighed like any other object.
    var dir = ""
    try:
      dir = expandFilename(libc).parentDir
    except OSError:
      return
    if elfSoname(libc) != "libc.so.6":
      return
    for name in ["libm.so.6", "libmvec.so.1"]:
      let path = dir / name
      if not fileExists(path):
        continue
      var real = ""
      try:
        real = expandFilename(path)
      except OSError:
        continue
      if real.parentDir == dir and elfSoname(path) == name and
          rootOwnedChain(path):
        result.add path

  proc defaultListedImages*(): seq[string] =
    ## The C runtimes and loaders this launcher trusts, never one derived
    ## from the command it launches (the program chooses that): the C
    ## runtime and loader it runs on itself; the host system's at the places
    ## distributions install them; and those the system's own /bin/sh and
    ## /usr/bin/env name (PT_INTERP, and the libc.so.6 beside it), only when
    ## the program, the interpreter and the libc are root-owned all the way
    ## up (`rootOwnedChain`), as on a NixOS host whose system C runtime lives
    ## in the Nix store. Any other runtime, a build's toolchain C runtime
    ## included, is listed by its launcher (`FsSnoopRequest.exemptImages`).
    ##
    ## Ownership is read as this process sees it. In a user namespace that
    ## does not map root (bwrap, an unprivileged container), a root-owned
    ## file shows the overflow uid, so a store-resident system C runtime is
    ## not listed there (unless it is the one this launcher runs on), and a
    ## process running on it is graded incomplete ("C runtime could not be
    ## identified") unless its launcher lists that runtime. Exported so that
    ## a test can choose which case its host is in by this rule itself.
    let own = ownCRuntimeFile()
    if own.len > 0: result.add own
    let base = c_getauxval(7) # AT_BASE
    if base != 0:
      let loader = dladdrFile(cast[pointer](base))
      if loader.len > 0: result.add loader
    for path in HostCRuntimePaths:
      if fileExists(path): result.add path
    for program in ["/bin/sh", "/usr/bin/env"]:
      if not rootOwnedChain(program):
        continue
      let interp = elfInterpreter(program)
      if interp.len == 0 or not rootOwnedChain(interp):
        continue
      result.add interp
      let libc = interp.parentDir / "libc.so.6"
      if fileExists(libc) and rootOwnedChain(libc):
        result.add libc
    # glibc's libm and libmvec beside each C runtime listed above.
    var companions: seq[string]
    for path in result:
      if path.extractFilename == "libc.so.6":
        for c in glibcCompanions(path):
          if c notin result and c notin companions:
            companions.add c
    result.add companions

  proc listedImageLine(path: string; mountNamespace: uint64;
                       monitorShim = false): tuple[token, line: string] =
    ## One listed file, from ONE descriptor: fstat, sha256 of the bytes read
    ## through it, fstat again; a file that changed meanwhile, or that cannot
    ## be read, is not listed (its object is then scanned like any other).
    let fd = posix.open(cstring(path), O_RDONLY or O_CLOEXEC)
    if fd < 0:
      return
    defer: discard posix.close(fd)
    var before, after: Stat
    if fstat(fd, before) != 0 or not S_ISREG(before.st_mode):
      return
    var state = initSha256()
    var buf = newSeq[byte](1 shl 20)
    while true:
      let n = posix.read(fd, addr buf[0], buf.len)
      if n < 0:
        return
      if n == 0:
        break
      state.update(buf.toOpenArray(0, n - 1))
    if fstat(fd, after) != 0:
      return
    for (a, b) in [(int64(before.st_dev), int64(after.st_dev)),
                   (int64(before.st_ino), int64(after.st_ino)),
                   (int64(before.st_size), int64(after.st_size)),
                   (int64(before.st_mtim.tv_sec), int64(after.st_mtim.tv_sec)),
                   (int64(before.st_mtim.tv_nsec), int64(after.st_mtim.tv_nsec)),
                   (int64(before.st_ctim.tv_sec), int64(after.st_ctim.tv_sec)),
                   (int64(before.st_ctim.tv_nsec), int64(after.st_ctim.tv_nsec))]:
      if a != b:
        return
    let sha = sha256Hex(state.finish())
    # The device and inode /proc/self/maps names for a mapping of this very
    # descriptor: what the shim compares a mapping's own identity with
    # (btrfs and an overlay without xino name another device there).
    if after.st_size <= 0:
      return
    let mapped = mmap(nil, 1, PROT_READ, MAP_PRIVATE, fd, 0)
    if mapped == MAP_FAILED:
      return
    var mapsMajor, mapsMinor = -1
    var displayed = ""
    try:
      let at = cast[uint](mapped)
      for line in ownMapsText().splitLines():
        let fields = line.splitWhitespace()
        if fields.len < 5: continue
        let range = fields[0].split('-')
        if range.len != 2: continue
        if at >= uint(parseHexInt(range[0])) and at < uint(parseHexInt(range[1])):
          let dev = fields[3].split(':')
          if dev.len == 2 and parseBiggestUInt(fields[4]) == uint64(after.st_ino):
            mapsMajor = parseHexInt(dev[0])
            mapsMinor = parseHexInt(dev[1])
            # The path this line displays: the rest after the inode column.
            var at = 0
            for _ in 0 ..< 5:
              while at < line.len and line[at] in Whitespace: inc at
              while at < line.len and line[at] notin Whitespace: inc at
            while at < line.len and line[at] in Whitespace: inc at
            displayed = line[at .. ^1]
          break
    except CatchableError:
      discard
    discard munmap(mapped, 1)
    # The path is the one maps displays (symlinks resolved): a shared-device
    # entry matches only a mapping displaying exactly it.
    if mapsMajor < 0 or not displayed.startsWith("/") or
        displayed.endsWith(" (deleted)") or '\n' in displayed:
      return
    let major = uint32(gnuDevMajor(after.st_dev))
    let minor = uint32(gnuDevMinor(after.st_dev))
    let ctimeSec = int64(after.st_ctim.tv_sec)
    let ctimeNsec = uint32(after.st_ctim.tv_nsec)
    result.token = exemptImageToken(major, minor, uint64(after.st_ino),
      exemptImageIdentity(sha, uint64(after.st_size), ctimeSec, ctimeNsec,
        uint32(mapsMajor), uint32(mapsMinor), mountNamespace, displayed,
        monitorShim))
    result.line = $major & " " & $minor & " " & $after.st_ino & " " &
      $after.st_size & " " & $after.st_mtim.tv_sec.int64 & "." &
      $after.st_mtim.tv_nsec.int64 & " " & $ctimeSec & "." & $ctimeNsec &
      " " & $mapsMajor & ":" & $mapsMinor & " " & sha & " " & displayed

  proc writeListedImages(fragmentDir: string; paths: seq[string];
                         injectedShims: seq[string] = @[]): seq[string] =
    ## Write the image list (`ListedImagesFileName`) into the run's fragment
    ## directory, mode 0400: the files the request names and the default C
    ## runtimes (`defaultListedImages`), each by stat identity and content
    ## (`listedImageLine`); return the host's own copy as
    ## `exemptImageToken`s, against which the merge checks every exemption
    ## reported in-band.
    # The mount namespace the identities were recorded in: an entry whose
    # maps device differs from its stat device is honoured only there.
    var lines = ""
    var mountNamespace = 0'u64
    try:
      let ns = expandSymlink("/proc/self/ns/mnt")
      let open = ns.find('[')
      if open >= 0 and ns.endsWith("]"):
        mountNamespace = uint64(parseBiggestUInt(ns[open + 1 .. ^2]))
        lines.add "mnt-namespace " & $mountNamespace & "\n"
    except CatchableError:
      discard
    var seen: seq[string]
    # A shim this launcher's own process runs under (a launcher inside an
    # outer capture carries the outer monitor's shim, which its runs meet
    # beside their own) is listed only when the ENCLOSING run's list already
    # names that identity: what this process runs under is otherwise chosen
    # by whoever started it. The enclosing merge checks every exemption a
    # nested run reports against the enclosing launcher's own copy, so a list
    # file altered to admit another image is still a loss there.
    let enclosing = enclosingListTokens()
    let nested = getEnv("REPRO_MONITOR_FRAGMENT_DIR").len > 0
    # The shim this launcher injects is listed outright only at top level,
    # where it comes from the operator's configuration; a launcher inside an
    # outer capture had REPRO_MONITOR_SHIM_LIB set by whoever started it,
    # so its shim follows the same rule as the one it runs under.
    for path in injectedShims:
      let entry = listedImageLine(path, mountNamespace, monitorShim = true)
      if entry.token.len > 0 and (not nested or entry.token in enclosing) and
          entry.token notin seen:
        seen.add entry.token
        result.add entry.token
        lines.add MonitorShimListPrefix & entry.line & "\n"
    for path in ownProcessShims():
      let entry = listedImageLine(path, mountNamespace, monitorShim = true)
      if entry.token.len > 0 and entry.token in enclosing and
          entry.token notin seen:
        seen.add entry.token
        result.add entry.token
        lines.add MonitorShimListPrefix & entry.line & "\n"
    for path in paths & defaultListedImages():
      let entry = listedImageLine(path, mountNamespace)
      if entry.token.len == 0 or entry.token in seen:
        continue
      seen.add entry.token
      result.add entry.token
      lines.add entry.line & "\n"
    let file = fragmentDir / ListedImagesFileName
    let fd = posix.open(cstring(file), O_WRONLY or O_CREAT or O_EXCL or
                        O_CLOEXEC or ONoFollowFlag, 0o400)
    if fd < 0:
      raise newException(OSError, "cannot create " & file)
    var at = 0
    while at < lines.len:
      let n = posix.write(fd, unsafeAddr lines[at], lines.len - at)
      if n <= 0:
        discard posix.close(fd)
        raise newException(OSError, "cannot write " & file)
      at += n
    discard posix.close(fd)

  proc writeMonitorImageList*(fragmentDir: string;
                              paths: seq[string] = @[]): seq[string] =
    ## For a host that sets up a monitored run itself (the launcher does this
    ## in `startMonitor`): write the run's image list (`writeListedImages`). A run without
    ## one is graded incomplete (SEC-747); pass the returned tokens to
    ## `mergeFragments` (`listedImages`).
    ## A host inside an enclosing capture must treat its own grade as
    ## contingent (`NestedContingentLoss`): `startMonitor` records that loss.
    writeListedImages(fragmentDir, paths)

when defined(linux):
  var ownLauncherDigest {.threadvar.}: tuple[key, digest: string]
    ## This executable's content digest, kept per thread with the stat
    ## identity it was computed for, so a host that starts many monitors
    ## hashes its own file once.

  proc ownLauncherSha256(): string =
    ## The sha256 of the file this process runs (`/proc/self/exe`), or "".
    let fd = posix.open("/proc/self/exe", O_RDONLY or O_CLOEXEC)
    if fd < 0:
      return ""
    defer: discard posix.close(fd)
    var st: Stat
    if fstat(fd, st) != 0:
      return ""
    let key = $st.st_dev & ":" & $st.st_ino & ":" & $st.st_size & ":" &
      $st.st_mtim.tv_sec.int64 & "." & $st.st_mtim.tv_nsec.int64 & ":" &
      $st.st_ctim.tv_sec.int64 & "." & $st.st_ctim.tv_nsec.int64
    if ownLauncherDigest.key == key:
      return ownLauncherDigest.digest
    result = contentSha256(fd)
    if result.len > 0:
      ownLauncherDigest = (key, result)

  proc nestedLauncherList(paths: seq[string]): string =
    ## The run's `NestedLaunchersEnvVar`: this host's executable, then each
    ## requested one, by content. A file that cannot be hashed is left out
    ## (a nested capture it starts is then a loss, never trusted by name).
    var digests: seq[string]
    for d in @[ownLauncherSha256()] & paths.mapIt(fileContentSha256(it)):
      if d.len == 64 and d notin digests:
        digests.add d
    digests.join(",")

  proc announceNestedSettings(path: string): cint =
    ## Announce this run's settings file to the enclosing shim loaded into
    ## this process (`repro_linux_monitor_announce_settings`, in the shim). 0
    ## when accepted; -1 when no shim here exports the call (an older one).
    type AnnounceProc = proc (path: cstring): cint {.cdecl, gcsafe, raises: [].}
    proc dlsymDefault(handle: pointer; name: cstring): pointer
      {.importc: "dlsym", header: "<dlfcn.h>".}
    let rtldDefault = cast[pointer](0)
    let sym = dlsymDefault(rtldDefault, "repro_linux_monitor_announce_settings")
    if sym == nil:
      return -1
    cast[AnnounceProc](sym)(cstring(path))

proc startMonitorInner(h: var MonitorHandle; request: FsSnoopRequest) =
  h.request = request
  h.transportUsed = ctFiles
  when defined(macosx):
    let shimLib = requestedShimLibrary(request.shimLibrary)
    if shimLib.len == 0:
      raise newException(IOError,
        "cannot find librepro_monitor_shim.dylib; run just build or set " &
          "REPRO_MONITOR_SHIM_LIB")

    h.fragmentDir = createLocalTempDir("repro-fs-snoop-fragments")
    # The run's byte budget, before anything is spawned (`io_mon/capture_budget`).
    createCaptureBudget(h.fragmentDir, request.captureBudgetBytes)
    # The action's blessing, pinned by the host before the root exists
    # (`io_mon/blessed_daemon`): the shims honour only this value.
    h.pinContent = hostPinContent(
      requestEnvValue(request, BlessedDaemonEnvVar),
      getEnv("REPRO_MONITOR_DEP_SHM"), getEnv("REPRO_MONITOR_FRAGMENT_DIR"))
    discard writeBlessedPinContent(h.fragmentDir, h.pinContent)
    h.active = true
    discard monitorsStartedCount.fetchAdd(1'u64)
    ensureParentDir(request.depFilePath)

    # SIP bypass: ensure CT_SANDBOX_TOOLS_DIR exists and contains non-SIP
    # copies of the shell binaries that monitored subprocesses commonly
    # exec. Without this, /bin/sh (used by osproc.execCmdEx) loses
    # DYLD_INSERT_LIBRARIES and the shim falls silent for the rest of
    # the process tree.
    var sandboxDir = requestEnvValue(request, "CT_SANDBOX_TOOLS_DIR")
    h.ownsSandboxDir = sandboxDir.len == 0
    if h.ownsSandboxDir:
      sandboxDir = createLocalTempDir("repro-fs-snoop-sandbox-tools")
    # Only the fallback created by this invocation belongs to io-mon.  An
    # operator-provided CT_SANDBOX_TOOLS_DIR may be a persistent, pre-built
    # bundle and must never be removed.  Recording ownership on the HANDLE
    # before populating the tree is what releases the same invocation-local
    # path on setup failures, spawn failures, non-zero child exits, successful
    # runs — and now on a dropped handle too.
    h.sandboxDir = sandboxDir
    populateReproSandboxTools(sandboxDir)

    # The macOS injection set, threaded through the SPAWN. Six variables;
    # no `putEnv`, so the hosting process's own `DYLD_INSERT_LIBRARIES` is never
    # briefly pointed at the shim (which would have injected the monitor into
    # anything else the host spawned in that window).
    h.runId = newRunId()
    h.nestedCapture = startNestedCapture(getEnv("REPRO_MONITOR_FRAGMENT_DIR"),
      getEnv("REPRO_MONITOR_SESSION"), h.runId)
    let injected = @[
      ("CT_SANDBOX_TOOLS_DIR", sandboxDir),
      ("DYLD_INSERT_LIBRARIES",
        injectionValue(shimLib,
          requestEnvValue(request, "DYLD_INSERT_LIBRARIES"))),
      ("REPRO_MONITOR_FRAGMENT_DIR", h.fragmentDir),
      ("REPRO_MONITOR_OUTPUT", request.depFilePath),
      ("REPRO_MONITOR_SESSION", h.runId),
      ("REPRO_MONITOR_SHIM_LIB", shimLib)
    ]
    let spawnEnv = childEnv(request, injected)

    if h.nestedCapture.active:
      # Capture enough for both consumers. The ordinary host-side filter still
      # narrows the inner depfile to its own request after the observed evidence
      # has reached its parent. No host environment variable is changed.
      spawnEnv["REPRO_MONITOR_INTEREST"] = interestToShimTokens(FullInterest)
      # Keep the requesting child's public evidence scope unchanged.

    # SIP root bypass: if the root is itself a SIP-protected executable
    # (``/bin/sh -c …``), or a script whose interpreter (``#!/bin/sh``
    # etc.) lives under a SIP-protected prefix, ``posix_spawnp`` would
    # exec — directly or through the kernel's shebang re-exec — a SIP
    # image, stripping ``DYLD_INSERT_LIBRARIES`` so the shim never loads
    # anywhere in the tree. Rewriting the invocation to the non-SIP
    # drop-in (typically a symlink to a Nix or Homebrew tool, dropped into
    # ``CT_SANDBOX_TOOLS_DIR`` by ``populateReproSandboxTools``) sidesteps
    # that strip, exactly as the shim's spawn hook does for descendants.
    let effectiveCommand = rewriteRootCommandForSip(request.command,
      sandboxDir)
    let childArgs =
      if effectiveCommand.len > 1:
        effectiveCommand[1 .. ^1]
      else:
        @[]
    h.process = startProcess(effectiveCommand[0],
      workingDir = request.cwd,
      args = childArgs,
      env = spawnEnv,
      options = {poUsePath, poParentStreams})
    # ROUND-2 R1 — remember the root pid so the merge can PROVE the root was
    # monitored. A SIP/hardened/notarized root (e.g. /bin/cat) strips
    # DYLD_INSERT_LIBRARIES and emits no process-start; passing its pid to
    # mergeFragments downgrades that case to mcIncomplete instead of asserting a
    # false mcComplete over an empty record set.
    h.rootPid = uint64(h.process.processID)
    # The root is our unreaped child, so its kernel entry (and start time)
    # exists until `waitForMonitorRoot` reaps it, even if it already exited.
    h.rootStartAbs = processStartAbs(h.process.processID)
    h.rootUniqueId = processUniqueId(h.process.processID)
  elif defined(linux):
    let shimLib = requestedShimLibrary(request.shimLibrary)
    if shimLib.len == 0:
      raise newException(IOError,
        "cannot find librepro_monitor_shim.so; run just build or set " &
          "REPRO_MONITOR_SHIM_LIB")

    h.fragmentDir = createLocalTempDir("repro-fs-snoop-fragments")
    # The action's blessing, pinned by the host before the root exists
    # (`io_mon/blessed_daemon`): the shims honour only this value.
    # On Linux a nested host judges the enclosing blessing by the enclosing
    # set's words, never by a pin found by path (links can forge one).
    h.pinContent = hostPinContentFromWords(
      requestEnvValue(request, BlessedDaemonEnvVar),
      getEnv("REPRO_MONITOR_DEP_SHM"), getEnv("REPRO_MONITOR_FRAGMENT_DIR"))
    discard writeBlessedPinContent(h.fragmentDir, h.pinContent)
    h.active = true
    discard monitorsStartedCount.fetchAdd(1'u64)
    ensureParentDir(request.depFilePath)

    # The Linux injection set, threaded through the SPAWN. Seven
    # variables in the fully-enabled case (`REPRO_MONITOR_DEP_SHM` and
    # `REPRO_MONITOR_APP_ID` only when the shm-gset host came up); no `putEnv`,
    # so a second monitor running concurrently in this process is unaffected.
    h.runId = newRunId()
    h.nestedCapture = startNestedCapture(getEnv("REPRO_MONITOR_FRAGMENT_DIR"),
      getEnv("REPRO_MONITOR_SESSION"), h.runId)
    var injected = @[
      ("LD_PRELOAD",
        injectionValue(shimLib, requestEnvValue(request, "LD_PRELOAD"))),
      ("REPRO_MONITOR_FRAGMENT_DIR", h.fragmentDir),
      ("REPRO_MONITOR_OUTPUT", request.depFilePath),
      ("REPRO_MONITOR_SESSION", h.runId),
      ("REPRO_MONITOR_EXEC_GEN", "0")
    ]

    # The CONSUMER hosts the edge's
    # shared-memory SET (nim-shm-gset) BEFORE launching
    # the process tree, and names it via REPRO_MONITOR_DEP_SHM = its shard0 path
    # (ends `.shard0`, which is how the shim's producer selects the set over the
    # legacy ring). Producers IDEMPOTENTLY INSERT each observed record into this
    # consumer-owned set as their ONLY channel; anything they cannot publish
    # (oversize encoding for the stack buffer, or a saturated/gone set) is a
    # signalled loss that grades the edge incomplete, never a `.iomon-frag` file
    # (LF-2; the file transport is used only when no set is named at all,
    # event-transport-and-loss-freedom.md §4.2). Unlike
    # the ring, the set needs NO drain loop — it dedups at source and grows by
    # sharding — so we simply `snapshot` it ONCE at finalize and decode each
    # element back to a `MonitorRecord`. The set lives in consumer-owned memory
    # that outlives every producer, so a producer SIGKILLed after publishing loses
    # ZERO records (LF-3). DISABLED (no set hosted, and an inherited
    # REPRO_MONITOR_DEP_SHM removed from the child's environment after
    # `childEnv` below) when REPRO_MONITOR_DEP_SHM_DISABLE is set — the
    # pure-file baseline that LF-6 (the set route's depfile is equivalent to
    # the file route's, not byte-identical to it) is measured against.
    #
    # The variable is consulted ONLY for a run whose starter named
    # no transport (`ctUnspecified`, a standalone run). A program that starts
    # the monitor on behalf of a build engine names the transport the engine
    # chose, and then neither the request's environment nor the one this
    # host inherited (a caller's shell, a request forwarded to a daemon)
    # changes it.
    let depSetEnabled = shmGSetSupported and
      (case request.captureTransport
       of ctFiles: false
       of ctSharedMemory: true
       of ctUnspecified:
         requestEnvValue(request, "REPRO_MONITOR_DEP_SHM_DISABLE").len == 0)
    if depSetEnabled:
      # The appId scopes the SET's cross-restart reaper so one application never
      # reaps another's shared-memory segments (segment name gains an `{appId}~`
      # prefix; content is unaffected). Defaults to "io-mon"; a consumer that
      # shares a segments directory (reprobuild/codetracer) overrides it via
      # REPRO_MONITOR_APP_ID so its reaper stays scoped to its own segments.
      var depSetAppId = requestEnvValue(request, "REPRO_MONITOR_APP_ID")
      if depSetAppId.len == 0:
        depSetAppId = "io-mon"
      # The run's byte budget (src/io_mon/capture_budget.nim) bounds the set's
      # shard files too: growth past it is the set's signalled saturation,
      # already graded incomplete below.
      h.depSetBudget =
        if request.captureBudgetBytes > 0: request.captureBudgetBytes
        else: DefaultCaptureBudgetBytes
      h.depSet = startHostT(h.fragmentDir, h.runId, IoMonKey,
        appId = depSetAppId, chainBudgetBytes = uint64(h.depSetBudget))
      # The action's blessing pin in the set itself, before the root exists
      # (`io_mon/shm/blessed_pin_words`): the only write of those words.
      if h.depSet.available:
        discard hostWritePinWords(h.depSet.path0, h.pinContent)
      # From here the CONSUMER structure exists, so the handle owns it: every
      # exit from this proc, and every exit from the caller's scope, goes
      # through `releaseMonitor`'s `finish()` (markConsumerGone + unmap).
      h.depSetLive = h.depSet.available
      if h.depSetLive:
        h.transportUsed = ctSharedMemory
        injected.add ("REPRO_MONITOR_DEP_SHM", h.depSet.path0)
        # Export the resolved appId too, so a producer that re-derives the
        # reaper scope (or an in-tree consumer that shares the segments dir)
        # sees the SAME tag the host created shard0 under — part of the host
        # owning the whole structure lifecycle, not just naming it
        # (event-transport-and-loss-freedom.md §6).
        injected.add ("REPRO_MONITOR_APP_ID", depSetAppId)
    injected.add ("REPRO_MONITOR_SHIM_LIB", shimLib)
    # The inline site table, when the caller supplied a usable one: opened by
    # THIS process, checked to be sealed and of this build's scanner, and named
    # to the tree through this process's own descriptor, so what the tree
    # reads cannot change while it runs. A table the host cannot use is not
    # named at all: the shim then decodes every image, as without one.
    h.siteTableFd = -1
    when defined(amd64):
      if request.inlineSiteTables.len > 0:
        let fd = posix.open(cstring(request.inlineSiteTables),
                            O_RDONLY or O_CLOEXEC)
        if fd >= 0:
          let identity = sealedSiteTableIdentity(fd)
          if identity.ok:
            h.siteTableFd = fd
            h.siteTableIdentity = $identity.dev & ":" & $identity.ino
            injected.add (SiteTableEnv,
              "/proc/" & $getCurrentProcessId() & "/fd/" & $fd)
          else:
            discard posix.close(fd)
    # Always: the list carries the default C runtimes, which the shim leaves
    # untrapped and counts as covered only when listed.
    # The shim this launcher injects is the monitor's own machinery too
    # (top level, or vouched for by the enclosing run's list).
    h.listedImageTokens = writeListedImages(h.fragmentDir,
      request.exemptImages, @[shimLib])
    # What the child inherits besides io-mon's own shim (SEC-818): recorded
    # in the evidence, never listed; preloads are ordinary images there. An
    # audit library is a loss, reported by each process itself, which sees
    # its real environment and every object's dynamic section.
    h.inheritedPreloads = requestEnvValue(request, "LD_PRELOAD")
    # The launcher's own, when the request gives the child others: whatever
    # the launcher was started with is named in the evidence too.
    let own = getEnv("LD_PRELOAD")
    if own.len > 0 and own != h.inheritedPreloads:
      h.launcherPreloads = own
    h.ownCRuntimeUnknown = ownCRuntimeFile().len == 0
    let spawnEnv = childEnv(request, injected)
    # Set below for this root alone, never inherited from an enclosing host.
    spawnEnv.del(SigpipeDefaultEnvVar)
    if not h.depSetLive:
      # No set of our own (`REPRO_MONITOR_DEP_SHM_DISABLE`, or the host could
      # not create one): the child must write to THIS run's fragment
      # directory. The shim picks the set whenever this variable names one,
      # so a value inherited from an enclosing monitor, or passed in
      # `request.env`, would send this run's records into a set this run
      # never reads (event-transport-and-loss-freedom.md §4.2).
      spawnEnv.del("REPRO_MONITOR_DEP_SHM")
      # The file transport's budget page, as on macOS and Windows
      # (`io_mon/capture_budget`): the producers charge what they write to it,
      # and count there the records they could not write.
      h.budgetPage = createCaptureBudgetPage(h.fragmentDir,
                                             request.captureBudgetBytes,
                                             h.budgetPageName)
    if h.nestedCapture.active:
      # Observe the enclosing run's full evidence before the existing inner
      # host filter narrows its own result; no parent environment is changed.
      spawnEnv["REPRO_MONITOR_INTEREST"] = interestToShimTokens(FullInterest)
      spawnEnv["REPRO_MONITOR_COLLECTION_EVIDENCE"] = "full:" & h.runId
    # THE RUN'S CAPTURE SETTINGS (io_mon/monitor_settings), from exactly the
    # values the child is given, written before the tree exists. The shim
    # takes its capture values from this file alone and reports its digest;
    # this host keeps the digest, so a process that used any other settings,
    # or none, is a loss in the merge.
    # The executables that may start a nested capture in this run: this
    # host's own and the request's, by content (`nestedLauncherList`).
    spawnEnv[NestedLaunchersEnvVar] = nestedLauncherList(request.nestedLaunchers)
    spawnEnv[LibraryPathEnvVar] = spawnEnv.getOrDefault("LD_LIBRARY_PATH")
    let settingsFile = writeSettingsFile(h.fragmentDir,
      proc (name: string): string = spawnEnv.getOrDefault(name))
    h.settingsDigest = settingsFile.digest
    spawnEnv[SettingsEnvVar] = settingsFile.path
    if h.nestedCapture.active:
      # A host inside an enclosing capture announces these settings through
      # the enclosing shim before it starts anything, so the enclosing merge
      # can accept the digest its tree reports. A refusal is the enclosing
      # shim's to record; this host starts its tree either way.
      discard announceNestedSettings(settingsFile.path)

    let childArgs =
      if request.command.len > 1:
        request.command[1 .. ^1]
      else:
        @[]
    # An UNINJECTABLE ROOT is event-loss, recorded here because nothing else
    # can see it. If the root image is one the loader will not preload the
    # shim into (another ELF class or machine, static, static-pie, or a `#!`
    # script whose interpreter is one of those), it runs unobserved; and if it
    # then execs a monitored image in the same pid, that image's shim emits
    # the root pid's `process-start`, which satisfies the root-spawn signal in
    # the merge. Only this spawn site knows which image the root started as.
    # The target is resolved the way `startProcess` resolves it below (see
    # `resolveSpawnTarget`), and classified by the classifier the shim uses
    # for its own exec entries (exec_image_injectability.h).
    let rootLoss = uninjectableImageDetail(
      resolveSpawnTarget(request.command[0], request.cwd))
    if rootLoss.len > 0:
      appendLauncherEventLoss(h.fragmentDir, h.runId,
        "uninjectable image: root spawn: " & rootLoss,
        if h.depSetLive and h.depSet.available: h.depSet.path0 else: "")
      h.rootUninjectable = true
    var reaperRefusal = ""
    if not h.nestedCapture.active:
      # THE PER-MONITOR REAPER (docs/contributors/architecture.md,
      # "Processes killed by a fault signal"): the shim file, run directly,
      # becomes the root's parent and a child subreaper, so it sees how the
      # root and every orphan of the tree ended. The root is started exactly
      # as `startProcess(poUsePath)` started it: `request.command[0]` found
      # on this process's PATH from `request.cwd` (`resolveSpawnTarget`), the
      # same arguments, exactly `spawnEnv`, this process's stdio. The
      # reaper is the shim this run uses, the one the request named
      # (`request.shimLibrary`), never one looked up again.
      let target =
        if '/' in request.command[0]: request.command[0]
        else: resolveSpawnTarget(request.command[0], request.cwd)
      if target.len == 0:
        raiseOSError(OSErrorCode(ENOENT), request.command[0])
      var env: seq[string] = @[]
      for key, value in spawnEnv.pairs:
        env.add key & "=" & value
      try:
        h.reaper = spawnReaper(shimLib,
          if '/' in request.command[0]: target else: absolutePath(target),
          request.cwd, @[request.command[0]] & childArgs, env)
        # ROUND-2 R1 — see the macOS branch: prove the root was monitored.
        h.rootPid = uint64(h.reaper.rootPid)
      except ReaperUnavailable as refusal:
        # A shim the host cannot run (installed without its execute bit, or
        # on a file system that refuses to execute it) still monitors the
        # tree; only the reaper's account of it is missing, which the
        # capture records as a loss.
        reaperRefusal = refusal.msg
    if h.nestedCapture.active or reaperRefusal.len > 0:
      if reaperRefusal.len > 0:
        h.reaperLost = "the monitor's reaper could not run: " &
          reaperRefusal & "; orphans of the tree are not observed"
      # A host that is itself monitored spawns its root directly. The
      # reaper runs without a loader, so the enclosing shim would see an
      # image it cannot enter and report the enclosing capture incomplete.
      # This capture is graded by the enclosing one anyway
      # (`NestedContingentLoss`), and the enclosing monitor's reaper receives
      # this tree's orphans. The root itself is still graded from its raw
      # wait status.
      # `osproc` gives the root this process's SIGPIPE disposition, which is
      # Nim's ignore. The shim in the root sets the default action back; a
      # root the shim cannot enter keeps the ignore.
      if not hostInheritedIgnore(SIGPIPE):
        spawnEnv[SigpipeDefaultEnvVar] = $getCurrentProcessId()
      h.process = startProcess(request.command[0],
        workingDir = request.cwd,
        args = childArgs,
        env = spawnEnv,
        options = {poUsePath, poParentStreams})
      # ROUND-2 R1 — see the macOS branch: prove the root was monitored.
      h.rootPid = uint64(h.process.processID)
    # The root's own creation time, read the moment it exists. Every process
    # that can carry this monitor's injection markers is a descendant of this
    # root, so none of them can be older than it — which is what lets the
    # detached-descendant sweep (event-transport-and-loss-freedom.md §4.1)
    # skip the (overwhelming) majority of the machine's processes without
    # narrowing the guard by one pid. Reading it here rather than at settle time
    # is not an optimisation but a necessity: by then the root is gone.
    #
    # A `0` (the root exited between `startProcess` returning and this read —
    # a real race, just a vanishingly rare one) disables the skip for this
    # monitor and it pays the old exhaustive sweep. Slower, never blinder.
    h.rootStartTicks = procStartTicks(h.rootPid)
    # A nested hand-off is named by the root it covers (`nested_capture`).
    setNestedRoot(h.nestedCapture, h.rootPid, h.rootStartTicks)
  elif defined(windows):
    # Windows: same end-to-end flow as macOS, but the injection uses
    # CreateProcess(CREATE_SUSPENDED) + CreateRemoteThread(LoadLibraryW)
    # instead of the DYLD_INSERT_LIBRARIES env var. Fragment-dir + output
    # path env vars are still set so the in-DLL hook bodies know where to
    # append iomon fragments.
    h.shimLib = requestedShimLibrary(request.shimLibrary)
    if h.shimLib.len == 0:
      raise newException(IOError,
        "cannot find librepro_monitor_shim.dll; run just build or set " &
          "REPRO_MONITOR_SHIM_LIB")

    h.fragmentDir = createLocalTempDir("repro-fs-snoop-fragments")
    # The run's byte budget, before anything is spawned (`io_mon/capture_budget`):
    # Windows writes the same per-process fragment files as macOS.
    createCaptureBudget(h.fragmentDir, request.captureBudgetBytes)
    # The action's blessing, pinned by the host before the root exists
    # (`io_mon/blessed_daemon`): the shims honour only this value.
    h.pinContent = hostPinContent(
      requestEnvValue(request, BlessedDaemonEnvVar),
      getEnv("REPRO_MONITOR_DEP_SHM"), getEnv("REPRO_MONITOR_FRAGMENT_DIR"))
    discard writeBlessedPinContent(h.fragmentDir, h.pinContent)
    h.active = true
    discard monitorsStartedCount.fetchAdd(1'u64)
    ensureParentDir(request.depFilePath)

    # The Windows injection set, threaded through the SPAWN. Four
    # variables: REPRO_MONITOR_FRAGMENT_DIR, REPRO_MONITOR_OUTPUT,
    # REPRO_MONITOR_SESSION, REPRO_MONITOR_SHIM_LIB. (There is no preload
    # variable — injection is CreateRemoteThread + LoadLibraryW — and no
    # DEP_SHM/APP_ID, because the shm-gset arm is Linux only.)
    #
    # This arm used to be the ONE that still mutated the hosting process's
    # environment, scope-restored by a `defer`: the spawn is not
    # `osproc.startProcess` but `stackable_hooks/windows_injector`'s
    # `runWithMonitorShim`, whose `CreateProcessW` passed
    # `lpEnvironment = nil`, so the child could only receive the variables by
    # inheriting the parent's block. Two concurrent `runMonitored` calls
    # therefore clobbered each other's monitoring, and the restore made the
    # damage invisible AFTER the fact while doing nothing DURING it.
    #
    # `runWithMonitorShim` now takes an `env` (nim-stackable-hooks 6a53408): a
    # non-nil table is the child's COMPLETE environment, encoded into an
    # explicit `CreateProcessW` block. `nil` still means "inherit", so the
    # parameter costs nothing to callers that do not use it. We compose that
    # table with the SAME `childEnv` the two POSIX arms use, so the layering
    # rule (host env, then `request.env`, then io-mon's injection, injection
    # winning) has one implementation rather than three. NO arm mutates the
    # host any more.
    h.runId = newRunId()
    let injected = @[
      ("REPRO_MONITOR_FRAGMENT_DIR", h.fragmentDir),
      ("REPRO_MONITOR_OUTPUT", request.depFilePath),
      ("REPRO_MONITOR_SESSION", h.runId),
      ("REPRO_MONITOR_SHIM_LIB", h.shimLib)
    ]
    h.spawnEnv = childEnv(request, injected)

    # NOTE (executable resolution, unchanged by the above): a bare
    # `request.command[0]` is resolved from the HOST's `PATH`, not `spawnEnv`'s.
    # `CreateProcessW` is called with `lpApplicationName = NULL`, whose
    # documented search runs in the CALLING process and never consults
    # `lpEnvironment`; `runWithMonitorShim`'s MSYS/Cygwin fork-runtime check
    # resolves the same bare name with `findExe`, i.e. from that same host
    # `PATH`. The two therefore agree on WHICH image is being talked about,
    # which is what matters — the upstream `env`/`findExe` hazard note is about
    # a caller whose `env` PATH disagrees with the host's, and here that
    # disagreement cannot separate the checked image from the launched one.
    # It does mean a `PATH` in `request.env` changes what the CHILD sees but
    # not which binary is launched. The POSIX arms answer the same way, though
    # by different routes — Linux `findExe`s in the forked child (whose
    # `environ` is still the parent's) and then `execve`s; macOS uses
    # `posix_spawnp`, which reads `PATH` from the CALLING process, not from the
    # `envp` it is given. Same answer on all three, three mechanisms; see
    # `types.nim`'s `env*`. Pass an absolute `command[0]` when that distinction
    # matters.
    #
    # THE SPAWN ITSELF IS DEFERRED to `waitForMonitorRoot` on this arm, because
    # `runWithMonitorShim` spawns and waits in one blocking call. See
    # `pollMonitor`.
  else:
    raise newException(OSError,
      "fs-snoop hooks backend currently supports macOS, Linux, and Windows only")

proc startMonitor*(request: FsSnoopRequest): MonitorHandle =
  ## **Public parent-host API.** Bring the
  ## consumer up and launch the monitored process tree, returning the handle
  ## that owns both. Does NOT wait.
  ##
  ## Everything `runMonitored` does before its wait happens here: the shim is
  ## resolved, the fragment directory is created, on Linux the consumer-owned
  ## `nim-shm-gset` is created via `transport.startHost`, the injection
  ## variables are composed into a CHILD-ONLY environment (no `putEnv` on
  ## any arm) and the tree is spawned with `request.cwd` as its working
  ## directory.
  ##
  ## The returned handle must be finished — but "must" here is a description of
  ## what happens, not an obligation on the caller: dropping it runs the same
  ## safety teardown, in the same order (see `MonitorHandle`). A caller that
  ## wants the EVIDENCE calls `finishMonitor`.
  ##
  ## Raises on a genuine setup failure (no shim, unsupported platform). A raise
  ## here leaves nothing behind: the partially-built handle is released on the
  ## way out, so a failed start cannot leave a spawned tree, a mapped consumer,
  ## or a scratch directory.
  ##
  ## **WINDOWS.** `runWithMonitorShim` spawns and waits in one call, so this arm
  ## prepares the injection and defers the spawn to the first `pollMonitor` /
  ## `finishMonitor`. Nothing is running when this returns there.
  ##
  ## A start first reclaims the scratch directories of hosts that died without
  ## releasing (`io_mon/scratch_reclaim`), at most once per interval per
  ## temporary directory. That never fails or delays a start beyond listing
  ## the directory.
  discard reclaimStaleScratchDirsAtMostEvery(getTempDir())
  try:
    startMonitorInner(result, request)
  except CatchableError as err:
    # Release whatever was built before the failure — including a tree that was
    # spawned before a later step raised, which `endMonitor` reaps before
    # letting go of the consumer. The cleanup's own failure must not REPLACE
    # the diagnostic the caller needs, so it is swallowed and `err` is re-raised
    # explicitly rather than with a bare `raise`.
    try:
      endMonitor(result)
    except CatchableError:
      discard
    raise err

proc pollMonitor*(handle: var MonitorHandle): bool =
  ## Advance the monitor WITHOUT blocking. `true` means the monitored root has
  ## exited, i.e. `finishMonitor` will not block on it.
  ##
  ## This is the whole point of the decomposed API: a scheduler holding N handles polls them
  ## in one loop and finishes each as it completes, instead of serialising the
  ## build behind N blocking `runMonitored` calls.
  ##
  ## Polling is NOT required — `finishMonitor` waits by itself, which is exactly
  ## what `runMonitored` relies on. It is also not a drain: the `nim-shm-gset`
  ## transport dedups at the producer and is snapshotted once at finish, so
  ## there is no consumer-side work that polling more often would get done
  ## sooner. What polling buys is the caller's own scheduling.
  ##
  ## Raises `ValueError` for a handle that is not live (default-constructed,
  ## moved-from, or already finished) rather than answering `true`, which would
  ## read as "your monitor is done".
  ##
  ## **WINDOWS — this call BLOCKS.** `runWithMonitorShim` gives no pollable
  ## handle: it spawns the child, waits for it and returns a completed result.
  ## So the first poll on that arm performs the whole run and returns `true`,
  ## and an N-way poll loop there executes serially. Stated as a limit rather
  ## than hidden behind a `false`, which would spin forever. Lifting it needs a
  ## non-blocking spawn in nim-stackable-hooks and is out of this API's scope.
  if not handle.active:
    raise newException(ValueError,
      "pollMonitor: this MonitorHandle does not own a live monitor (it was " &
        "default-constructed, moved from, or already finished)")
  if handle.exited:
    return true
  when defined(linux):
    if handle.reaper.active:
      handle.reaper.readFrames(0)
      if not reaperRootEnded(handle.reaper):
        return false
      # Through the SAME writer the batch path uses, so the two launch
      # paths cannot disagree about the status they report.
      let status = reaperRootStatus(handle)
      recordRootExit(handle, status.code, status.signal)
      return true
  when defined(linux) or defined(macosx):
    if handle.process == nil:
      return true
    let code = peekExitCode(handle.process)
    if code < 0:
      return false
    # Through the SAME writer the batch path uses, so the two launch
    # paths cannot disagree about the status they report.
    recordRootExit(handle, code, osprocRootSignal(handle))
    return true
  elif defined(windows):
    waitForMonitorRoot(handle)
    return true
  else:
    return true

proc cancelMonitor*(handle: var MonitorHandle) =
  ## Ends the monitored tree now: the root and every process it created. The
  ## handle is still finished as usual (`finishMonitor`), and its root is graded
  ## from how it ended (a root killed here died by SIGKILL, which is not a
  ## fault). On Linux the reaper kills the tree: the root's process group while
  ## the root is unreaped, then each process it holds, including any that left
  ## the group, until none is left. A nested host, and macOS, kill the root.
  ## Windows: not yet; the call does nothing. A tree whose root has exited is
  ## still ended on Linux: the reaper holds what is left of it.
  if not handle.active:
    return
  when defined(linux):
    if handle.reaper.active:
      handle.reaper.cancel()
      return
  if handle.exited:
    return
  when defined(linux) or defined(macosx):
    if handle.process != nil:
      kill(handle.process)

proc monitoredInterestOf(h: MonitorHandle): set[EventCategory] =
  ## The interest this host told its shims: every category when it hosts a
  ## nested capture (both spawn sites hand the child `FullInterest` then), else
  ## `toldInterest` of its request. The merge folds breakaway reports only when
  ## this includes the AUTHORSHIP categories (`mergeFragments`'s
  ## `monitoredInterest`, `authorshipEvidenceMonitored`).
  when defined(linux) or defined(macosx):
    if h.nestedCapture.active:
      return FullInterest
  normalizeInterest(toldInterest(h.request))

proc faultDeathLosses(h: MonitorHandle): seq[string] =
  ## The deaths this monitor saw from outside the dying process
  ## (`io_mon/fault_deaths`), and what keeps that account from being whole.
  if isRootFaultSignal(h.rootSignal):
    result.add faultDeathDetail(int64(h.rootPid), h.rootSignal)
  when defined(linux):
    for death in h.reaper.deaths:
      if isDescendantFaultSignal(death.signal):
        result.add faultDeathDetail(death.pid, death.signal)
    if h.reaperLost.len > 0:
      result.add h.reaperLost
    # A frame out of the protocol's order is never applied; that the report
    # was not what the reaper wrote is itself a loss.
    var seen: seq[string] = @[]
    for why in h.reaper.invalid:
      if why notin seen:
        seen.add why
        result.add "the monitor's reaper report was not valid (" & why & ")"
    if h.reaper.hostLost:
      # The host is alive (it is reading this), so the reaper ended the tree
      # for a host loss that did not happen.
      result.add "the monitor's reaper took the host for gone and ended the " &
        "tree"
    if h.reaper.listFailed:
      result.add "the monitor's reaper could not list the processes that " &
        "outlived the root"
    if h.reaper.lingered:
      result.add "the monitored tree did not end within the cancel's bound; " &
        "it was killed until none was left"
    if h.reaper.survivors.len > 0:
      # `key=value` tokens (writer.nim's `detailToken` convention), so a
      # reader can take the pids out of the text.
      var pids, commands: seq[string] = @[]
      for survivor in h.reaper.survivors:
        pids.add $survivor.pid
        var command = survivor.comm
        for c in command.mitems:
          if c in {' ', '\t', ','}: c = '_'
        commands.add command
      result.add $h.reaper.survivors.len & " process(es) outlived the root " &
        "and were detached pids=" & pids.join(",") & " commands=" &
        commands.join(",")

proc collectMonitorEvidence(h: var MonitorHandle): MonitorDepFile =
  ## **The single funnel every `MonitorResult`'s evidence comes out of.**
  ## Runs the detached-descendant guard, then merges the edge's evidence into
  ## the canonical depfile.
  ##
  ## WHY THIS PROC EXISTS AT ALL — it would be shorter to inline these steps back
  ## into `finishMonitor`, and that is exactly what an earlier version had.
  ## The problem with an
  ## inlined guard is that it is a STATEMENT: it holds only while the statement
  ## is where somebody put it, and the failure mode of losing it is the cardinal
  ## sin — a `mcComplete` edge over a dependency set a detached descendant was
  ## still adding to. So the guard and the merge are made ONE step with the guard
  ## first, and the step is gated on the guard's own flag:
  ##
  ##  * `settleMonitorDescendants` is the only writer of `h.settled`;
  ##  * nothing here merges anything for a handle where that flag is false;
  ##  * `finishMonitor` contains no merge of its own, so there is no second
  ##    route to a `MonitorDepFile` for a handle.
  ##
  ## What each half catches is different, and both are needed. Deleting or
  ## reordering the guard call trips the gate, so a bypass surfaces as a LOUD
  ## `ValueError` on every arm instead of a quiet false `mcComplete` — the
  ## cardinal sin is converted into a crash. A guard that is called but does
  ## nothing still passes the gate, and that is what
  ## `tests/linux/test_io_mon_external_host_descendant_guard.nim` catches, by
  ## running a real detached descendant past a real grace window and demanding
  ## the `mcIncomplete` downgrade.
  ##
  ## ORDER IS LOAD-BEARING ON LINUX, which is the other reason this is one proc.
  ## The guard publishes its `mrEventLoss` INTO the consumer-owned `nim-shm-gset`
  ## (`appendLauncherEventLoss` → `emitLauncherLossToSet`), and the snapshot
  ## below is taken ONCE. A settle that ran after the snapshot would insert a
  ## marker nobody ever reads: `summarizeRecords` would never count it into
  ## `eventLossCount`, and the edge would publish `mcComplete`. So "the guard
  ## ran" and "the guard ran in time" are the same requirement here, and keeping
  ## both inside one proc is what stops them drifting apart.
  settleMonitorDescendants(h)
  if not h.settled:
    # Unreachable while `settleMonitorDescendants` is what runs above — which is
    # the point. This is not a defensive nicety: it is the mechanism that makes
    # the guard unskippable rather than merely present, and it fails CLOSED.
    raise newException(ValueError,
      "io-mon internal invariant: refusing to produce evidence for a monitor " &
        "whose detached-descendant guard has not run — that would risk a " &
        "false mcComplete over a set a detached descendant is still growing")
  when defined(macosx):
    var launcherRecords: seq[MonitorRecord] = @[]
    for detail in faultDeathLosses(h):
      launcherRecords.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss, detail: detail)
    result = mergeFragments(h.fragmentDir, h.request.depFilePath,
      expectedRootPid = h.rootPid, currentRunId = h.runId,
      setRecords = launcherRecords,
      observedInterest = normalizeInterest(h.request.interest),
      observedEvidenceScope = h.request.evidenceScope,
      monitoredInterest = monitoredInterestOf(h))
  elif defined(linux):
    # SINGLE-THREADED final merge over
    # the SET's DISTINCT elements. The DEP-FLUSH shutdown guarantees every producer
    # published its last record, so snapshot the deduped union of all shards and
    # decode each element (identity element-key + trailing incarnation-image bytes)
    # back to a `MonitorRecord` (seq reconstructs as 0). These fold into the
    # merge via the `setRecords` argument.
    #
    # The guard above already ran, so a launcher-side event-loss (a descendant
    # still alive past the grace window) is ALREADY in the consumer-owned set and
    # this snapshot picks it up — file-free end-to-end on Linux, no `.iomon-frag`.
    #
    # DETERMINISM: `snapshot` yields elements in hash-slot order (non-deterministic
    # across runs), and two DISTINCT elements can tie in `canonicalOrder` because
    # the identity key drops `seq` (decoded to 0). Sort the distinct elements in a
    # total order (detail, then raw bytes; see below), so the stable
    # canonical sort in `writeCanonicalInPlace` breaks those ties deterministically
    # and the depfile is byte-reproducible (the golden-regression invariant).
    var depDrained: seq[MonitorRecord] = @[]
    if h.depSetLive:
      # The pin words are written once, by the host, before the spawn; a
      # different value now means a process wrote the monitor's own state.
      if not hostPinWordsIntact(h.depSet, h.pinContent):
        depDrained.add MonitorRecord(kind: mrEventLoss,
          observationKind: moEventLoss,
          detail: "dep-set blessing pin words changed during the run")
      var elems = h.depSet.snapshot()
      proc rawOrder(a, b: seq[byte]): int =
        let m = min(a.len, b.len)
        for i in 0 ..< m:
          if a[i] != b[i]: return cmp(a[i], b[i])
        cmp(a.len, b.len)
      # Words changed and then restored before the run ended pass the check
      # above; the stamps every blessed process put on its records catch them
      # in the merge (`expectedPinStamp` below).
      # `elem` is an index into `elems`, so the sort does not copy the bytes.
      var decoded: seq[tuple[rec: MonitorRecord, elem: int]] = @[]
      var undecodable = 0
      for i, elem in elems:
        var ok = false
        let rec = decodeDepRecord(elem, ok)
        if ok:
          decoded.add (rec, i)
        else:
          inc undecodable
      # The tie order is the record's `detail` first, and the raw bytes only
      # after it. The raw bytes alone are not a content order: the element
      # carries `detail` behind its LEB128 length, low 7 bits first, so two
      # tied records were ordered by their detail lengths modulo 128. A
      # detail carries the run id (`run=` token, `newRunId`), whose length
      # varies from run to run (`$epochTime()` drops trailing zeros), so
      # adding the same few bytes to every detail could move one across a
      # multiple of 128 and swap two tied records: one process's in-band
      # image-exemption reports (kind, pid, thread and path equal, seq 0)
      # came out in a different order on two runs of one action, measured
      # by tests/linux/test_io_mon_evidence_identical_across_launch_paths.
      # The run id is the same in every record of a run, so comparing the
      # details as strings orders such records by what they report.
      decoded.sort(proc (a, b: typeof(decoded[0])): int =
        result = cmp(a.rec.detail, b.rec.detail)
        if result == 0:
          result = rawOrder(elems[a.elem], elems[b.elem]))
      for d in decoded:
        depDrained.add d.rec
      # A SIGNALLED growth failure is never a silent drop: the set lacks an
      # element a producer had. It is an OOM growth failure, or an element a
      # producer published with `emitNoGrow` (the shim's descriptor-free loss
      # channel) that shard0 could not take. Either way the capture is
      # incomplete, so it goes into the merge as event-loss, not only stderr.
      let growthFailed = h.depSet.growthFailures()
      h.depSetGrowthFailed = growthFailed > 0'u64
      if growthFailed > 0'u64:
        stderr.writeLine("io-mon: dep-set growth failed " & $growthFailed &
          " time(s); dependency capture may be incomplete for this edge")
        depDrained.add MonitorRecord(kind: mrEventLoss,
          observationKind: moEventLoss,
          detail: "dep-set growth failed " & $growthFailed & " time(s)")
      # A producer published something this host cannot read: a record kind of
      # a newer shim, or a damaged element. What it said is unknown, so the
      # capture cannot claim to hold everything that was reported.
      if undecodable > 0:
        depDrained.add MonitorRecord(kind: mrEventLoss,
          observationKind: moEventLoss,
          detail: "dep-set held " & $undecodable &
            " element(s) this host cannot decode")
    case h.budgetPage
    of cbpNameTaken:
      # Another user may have taken every name tried: never silent.
      depDrained.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss, detail: CaptureBudgetPageDeniedDetail)
    of cbpUnavailable:
      # No page was made; said in the evidence, never silent.
      depDrained.add MonitorRecord(kind: mrCapabilityGap,
        observationKind: moCapabilityGap,
        detail: CaptureBudgetPageUnavailableDetail)
    of cbpMade, cbpNotAsked:
      discard
    if h.nestedCapture.active:
      # This capture's grade is not its own (`NestedContingentLoss`).
      depDrained.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss, detail: NestedContingentLoss)
    if h.inheritedPreloads.len > 0:
      depDrained.add MonitorRecord(kind: mrCapabilityGap,
        observationKind: moCapabilityGap,
        detail: "backend=linux-preload-hooks;capability=adversarial-raw-" &
          "syscall;required=false;input=false;reason=launcher inherited " &
          "preloads: " & h.inheritedPreloads)
    if h.launcherPreloads.len > 0:
      depDrained.add MonitorRecord(kind: mrCapabilityGap,
        observationKind: moCapabilityGap,
        detail: "backend=linux-preload-hooks;capability=adversarial-raw-" &
          "syscall;required=false;input=false;reason=launcher's own " &
          "preloads: " & h.launcherPreloads)
    for detail in faultDeathLosses(h):
      depDrained.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss, detail: detail)
    if h.ownCRuntimeUnknown:
      depDrained.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss,
        detail: "the launcher could not establish its own C runtime from " &
          "libc's own object: none of its own is listed")
    result = mergeFragments(h.fragmentDir, h.request.depFilePath,
      expectedRootPid = h.rootPid, currentRunId = h.runId,
      setRecords = depDrained, budgetPageExpected = h.budgetPage == cbpMade,
      budgetPageName = h.budgetPageName,
      observedInterest = normalizeInterest(h.request.interest),
      observedEvidenceScope = h.request.evidenceScope,
      monitoredInterest = monitoredInterestOf(h),
      acceptedSiteTable = h.siteTableIdentity,
      listedImages = h.listedImageTokens,
      expectedSettingsDigest = h.settingsDigest,
      # On both Linux transports every record a blessing changed carries the
      # pin its process read; each must be the pin this host wrote.
      expectedPinStamp = pinStamp(pinDigestWords(h.pinContent)))
  elif defined(windows):
    var launcherRecords: seq[MonitorRecord] = @[]
    if h.injection.monitoringSkipped:
      launcherRecords.add MonitorRecord(
        kind: mrEventLoss,
        observationKind: moEventLoss,
        osPid: uint64(getCurrentProcessId()),
        detail: "unmonitored subtree/peer (" & h.injection.skipReason & ")")
    # ROUND-2 R1, applied to Windows. macOS and Linux have always passed the
    # root pid so the merge can PROVE the root reported; Windows did not, and
    # the asymmetry hid a real failure: a WOW64 child whose shim loaded but
    # never initialised emitted nothing at all, and with no expected pid to
    # miss, the merge asserted mcComplete over a record set containing only
    # the backend-provenance banner. An injected root that reports nothing is
    # the one case where "no evidence" and "no dependencies" look identical
    # from the inside, so the launcher has to supply the pid that should have
    # appeared.
    #
    # Skipped when monitoring was deliberately skipped (an MSYS/Cygwin fork
    # runtime): that subtree is already recorded as an unmonitored-peer loss
    # just above, and demanding a process-start from a process we chose not
    # to inject would report the same gap twice. `h.rootPid` is already 0 in
    # that case (`waitForMonitorRoot`).
    #
    # ARMED SINCE per-call environments reached Windows — this is new capability, not a restored
    # regression. nim-stackable-hooks 485a30c added `rootPid` (the pid
    # `CreateProcessW` already produces, `pi.dwProcessId`), so the pid exists to
    # pass. What changes: an injected root that emits NOTHING used to be
    # published as `mcComplete` over an empty record set — a zero-effort false
    # cache hit for the whole action — and is now downgraded to `mcIncomplete`.
    result = mergeFragments(h.fragmentDir, h.request.depFilePath,
      expectedRootPid = h.rootPid, setRecords = launcherRecords,
      currentRunId = h.runId,
      observedInterest = normalizeInterest(h.request.interest),
      observedEvidenceScope = h.request.evidenceScope)

  # The merge above has published this run's depfile, but the evidence is not
  # settled until a nested capture is closed and a narrowed depfile rewritten.
  # When either raises, the run fails before its final depfile is published
  # (docs/usage.md, "`io-mon run`"): withdraw the one the merge published
  # rather than leave an unnarrowed depfile at the path.
  var evidenceSettled = false
  defer:
    if not evidenceSettled and h.request.depFilePath.len > 0:
      try:
        clearDepFilePath(h.request.depFilePath)
      except CatchableError:
        discard

  when defined(macosx) or defined(linux):
    finishNestedCapture(h.nestedCapture, result.records)

  # Host-side event-interest filter (belt-and-suspenders — see
  # docs/contributors/event-interest-filter.md §5). The shim is meant to skip
  # emitting the categories the consumer did not ask for, so when the shims
  # were told the request, a current shim leaves this only the LIFECYCLE kinds
  # and the AUTHORSHIP records to drop: it publishes `mrProcessStart` /
  # `mrProcessExec` / `mrProcessSpawn` under every interest
  # (`shimRecordWanted`), because `mergeFragments` above grades the tree from
  # them, and every write record (`AuthorshipObservations`: an `mrFileOpen` for
  # writing, an `mrFileWrite`) because the merge checks who wrote a breakaway
  # report against them. This filter is the one place `proc`, and `file-reads`
  # or `file-writes` for those records, takes effect. A host with a nested
  # capture tells its shims every category
  # (`monitoredInterestOf`), so there this drops every kind outside the request,
  # after the parent has received the full evidence. In both cases the HOST is
  # also the source of truth for "the depfile contains only requested
  # categories": an OLDER shim that ignores REPRO_MONITOR_INTEREST, or honours
  # it and OVER-captures, still yields a correctly-filtered result. META/loss
  # records (`recordWanted` returns true) are never dropped, so completeness is
  # unaffected — disabling a category is a consumer choice, not data loss. Only
  # when the interest is reduced AND something was actually dropped do we
  # re-summarize and re-write the on-disk depfile to match the in-memory result.
  #
  # THE GUARANTEE IS ONE-DIRECTIONAL, AND THIS LOOP IS WHY: its only operation
  # is to REMOVE a record. Over-capture is repaired here; UNDER-capture cannot
  # be, because there is nothing to restore a record the shim never emitted.
  # "The host is the source of truth" is therefore a statement about what the
  # depfile CONTAINS and says nothing about what it is MISSING — which is how a
  # shim honouring REPRO_MONITOR_INTEREST in a pre-split vocabulary produced a
  # 14-record capture graded `mcComplete` with no file records in it at all. The
  # encoder in `childEnv` (`interestToShimTokens`) is what keeps that shim on the
  # over-capture side; nothing downstream of here could have.
  #
  # THE SAME ARGUMENT ON THE OTHER AXIS, and the reason both filters are
  # one pass. The shim also skips FAILED EXISTENCE LOOKUPS under
  # `--evidence=reads-only`, so with a current shim nothing is dropped here
  # either; but the host is equally the source of truth for what the depfile
  # contains, and an older shim that ignores REPRO_MONITOR_EVIDENCE must still
  # yield a correctly narrowed result. The two predicates are COMPOSED, never
  # conflated: `recordWanted` gates on the record's KIND, `recordInEvidenceScope`
  # on its RESULT, and no category gate can express the second (success is not a
  # kind — a category split was measured reaching 41,736 records where
  # `reads-only` means 23,049).
  #
  # `completeness` IS DELIBERATELY NOT RECOMPUTED. Both predicates keep every
  # META/loss record by construction, so `summarizeRecords` returns the same
  # `eventLossCount` over the kept set and nothing here could move the grade even
  # if it were recomputed — but the stronger statement is the intended one: a
  # narrowing is the operator asking a narrower question, not the monitor failing
  # to observe something, and only the latter is what `mcIncomplete` means.
  let evidenceScope = h.request.evidenceScope
  if normalizeInterest(h.request.interest) != FullInterest or
     evidenceScope != esFull:
    var kept: seq[MonitorRecord] = @[]
    var dropped = false
    for rec in result.records:
      if recordWanted(h.request.interest, rec.kind) and
         recordInEvidenceScope(evidenceScope, rec):
        kept.add rec
      else:
        dropped = true
    if dropped:
      result.records = kept
      result.summary = summarizeRecords(kept)
      if h.request.depFilePath.len > 0:
        writeCanonical(h.request.depFilePath, kept)
  evidenceSettled = true

proc finishMonitor*(handle: sink MonitorHandle): MonitorResult =
  ## **Public parent-host API.** Consume the
  ## handle and produce the evidence: wait for the root if it has not exited,
  ## run the detached-descendant grace, snapshot the consumer-owned set,
  ## write the canonical depfile, and release everything.
  ##
  ## Takes the handle by `sink`: the result is obtainable only by GIVING UP the
  ## handle, so a caller cannot keep polling (or finishing) a monitor whose
  ## consumer has been released. Pass a `move`d handle when the caller's binding
  ## is not dead at the call site.
  ##
  ## The steps are the same procs a dropped handle's destructor runs, in the
  ## same order, with the evidence collected between them — `waitForMonitorRoot`
  ## then `releaseMonitor` — so LF-2's ordering has one implementation and this
  ## path cannot drift from that one.
  ##
  ## **The detached-descendant guard is NOT SKIPPABLE from out here.** It is
  ## not a step this proc politely remembers to take: the evidence is produced by
  ## `collectMonitorEvidence`, whose first act is the guard and which refuses to
  ## merge for a handle the guard has not marked. Combined with `startMonitor`
  ## being the module's only spawn site and this proc being the only producer of
  ## a `MonitorResult`, a host CANNOT reach an edge's completeness verdict along
  ## a path the guard did not run on — which is why
  ## `waitForLinuxInjectedDescendants` / `liveInjectedDescendants` stay private
  ## rather than being exported for hosts to call themselves.
  ##
  ## Raises `ValueError` for a handle that is not live.
  var h = move(handle)
  if not h.active:
    raise newException(ValueError,
      "finishMonitor: this MonitorHandle does not own a live monitor (it was " &
        "default-constructed, moved from, or already finished)")
  discard monitorsFinishedCount.fetchAdd(1'u64)
  result.depFilePath = h.request.depFilePath

  waitForMonitorRoot(h)
  result.exitCode = h.exitCode
  result.captureTransport = h.transportUsed

  # The evidence is produced HERE and only here, by the one funnel that
  # runs the detached-descendant guard (event-transport-and-loss-freedom.md
  # §4.1) first and refuses to merge without it. There
  # is deliberately no per-arm merge in this proc: a second route to a
  # `MonitorDepFile` is a second route around the guard.
  result.depFile = collectMonitorEvidence(h)
  h.evidenceComplete = result.depFile.completeness == mcComplete

  renderStreamToPath(h.request.depFilePath, h.request.streamMode,
    h.request.eventStreamPath)
  # Read before the release deletes the fragment directory.
  if h.fragmentDir.len > 0:
    result.captureBudget = captureBudgetUsage(h.fragmentDir,
                                              h.budgetPageName)
    when defined(linux):
      # The set transport: the budget is the chain's, and a refused growth is
      # the hit. The shard files sit in the fragment directory.
      if h.depSetBudget > 0 and not result.captureBudget.present:
        var used = 0'i64
        try:
          for kind, path in walkDir(h.fragmentDir):
            if kind == pcFile and ".shard" in path.extractFilename and
                ".shardtmp." notin path.extractFilename:
              used += getFileSize(path)
        except OSError:
          discard
        result.captureBudget = CaptureBudgetUsage(present: true,
          exceeded: h.depSetGrowthFailed, used: used, budget: h.depSetBudget)
    try:
      for kind, path in walkDir(h.fragmentDir):
        if kind == pcFile and path.endsWith(".iomon-frag"):
          inc result.fragmentCount
    except OSError:
      discard
  releaseMonitor(h)

proc runMonitored*(request: FsSnoopRequest): MonitorResult =
  ## **Public parent-host API.**
  ##
  ## The blessed BATCH consumer-side entry point: run one monitored command to
  ## completion and return its evidence. It is the CLI's entry point
  ## (`runFsSnoopCli`) and the reference behaviour every other launch path is
  ## diffed against.
  ##
  ## It is **exactly** `finishMonitor(startMonitor(request))` — one
  ## expression, and the ONLY implementation of the lifecycle lives in those two
  ## procs. That is deliberate rather than tidy: a batch form and a decomposed
  ## form maintained side by side would drift, and the whole premise of the launch-path comparison
  ## (byte-identical evidence from an external host) is that they agree. The
  ## delegation is asserted at RUNTIME, not just here, by
  ## `tests/linux/test_io_mon_decomposed_host_api.nim` via
  ## `monitorLifecycleCounts`.
  ##
  ## What the two halves do, unchanged from when this was a single proc:
  ##
  ##   1. resolve the interpose shim (`findShimLibrary`);
  ##   2. on Linux, CREATE the consumer-owned `nim-shm-gset` (via
  ##      `transport.startHost`, appId defaulting to `"io-mon"` or
  ##      `REPRO_MONITOR_APP_ID`) and export `REPRO_MONITOR_DEP_SHM` +
  ##      `REPRO_MONITOR_APP_ID` so the shim's producers attach the RIGHT set;
  ##   3. inject the shim and SPAWN the monitored process tree;
  ##   4. wait for the tree, run the descendant grace
  ##      (event-transport-and-loss-freedom.md §4.1), SNAPSHOT the deduped
  ##      set, and write the canonical depfile via `mergeFragments` (passing the
  ##      spawned root pid as the R1 root-guard, so an un-monitored root
  ##      downgrades to `mcIncomplete` instead of a false `mcComplete`);
  ##   5. on FINISH call `SetHost.finish` (`markConsumerGone` + detach), so a
  ##      late orphan `emit` fast-fails with `emConsumerGone` (LF-4) and the
  ##      consumer-owned memory is released.
  ##
  ## **LF-2 (no orphan spill) and LF-4 (consumer liveness) still hold by
  ## construction** — but for a different reason than before the split, and the
  ## difference matters to anyone reading this as the reference. It used to be
  ## that this proc owned the whole lifecycle so no caller could hold one end of
  ## it. Now the GUARANTEE lives in `MonitorHandle`: it cannot be copied and
  ## dropping it reaps the monitored root before releasing the consumer. This
  ## proc inherits that like any other host; it is not privileged.
  ##
  ## Never spawns a consumer-less producer; still raises on a genuine setup
  ## failure (no shim, unsupported platform) — the CLI wrapper `runFsSnoopCli`
  ## converts those to a diagnostic + non-zero exit.
  ##
  ## **CONCURRENCY.** On ALL THREE arms this
  ## proc mutates NOTHING process-global: the injection variables and
  ## `request.env` are composed into a child-only environment handed to the
  ## spawn, and `request.cwd` is the child's working directory. Two (or N) calls
  ## may therefore run concurrently on separate threads of one host process and
  ## each gets its own complete, uncontaminated evidence. With the decomposed
  ## API a host does
  ## not even need the threads: `startMonitor` + `pollMonitor` interleaves N
  ## monitors in ONE thread.
  ##
  ## One residual, documented exception: **macOS** inherits `osproc`'s own
  ## global `setCurrentDir` around its `posix_spawn` path, so a non-empty
  ## `request.cwd` is not thread-safe there. Linux forks and `chdir`s in the
  ## child and Windows passes `lpCurrentDirectory`, so both are.
  finishMonitor(startMonitor(request))
