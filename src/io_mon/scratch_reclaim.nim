## Reclaims the scratch directories of an io-mon host that is gone.
##
## Every host keeps its per-capture scratch in directories under the
## temporary directory, named by `fs_snoop.createLocalTempDir` as
## `<prefix>-<pid>-<unix>-<ns>-<nonce>`: the fragment directory
## (`repro-fs-snoop-fragments-…`), on macOS the sandbox-tools directory
## (`repro-fs-snoop-sandbox-tools-…`), and the CLI's depfile root when no
## `--depfile` was given (`repro-fs-snoop-…`). The host deletes them when it
## releases the capture. A host that never releases (SIGKILL, a crash, a power
## cut) leaves them behind, and before this module nothing removed them. On
## macOS one such fragment directory held 18 GB.
##
## The cross-restart reaper for the dependency set's shard files
## (`reapStaleSegments`) collects a dead owner's files by its pid. This module
## applies the same rule to these directories, using the two facts their
## names carry:
##
## * the creator's pid. A creator that is not running is gone;
## * the creation time. A running process with that pid that started AFTER
##   the directory was created is a different process (the pid was reused),
##   so the creator is gone too. The name holds no boot id; after a reboot
##   the pid is either not running or started later, so this check covers it.
##
## Anything doubtful is kept: a name that does not parse, a directory that
## is a symlink or is not owned by this user, a creator whose start time
## cannot be read, a start in the same second as the creation. Removing a
## directory that a surviving descendant of a dead host still writes into is
## safe on POSIX: its writes go to an unlinked file whose space returns when
## it exits, and that capture was already graded incomplete when its host
## died.
##
## The sweep is rate-limited by the modification time of a stamp file in the
## same directory (`ReclaimStampName`), so a build that starts thousands of
## monitors lists the temporary directory about once per `ReclaimInterval`,
## not once per monitor.
##
## POSIX only. On Windows nothing is reclaimed; the Windows leak while a
## descendant still holds a fragment is a separate, open question.

import std/[os, strutils, times]
from io_mon/capture_budget import removeCaptureBudget
when defined(posix):
  import std/posix
when defined(macosx):
  import io_mon/macos_tree_guard

const
  ScratchDirPrefix* = "repro-fs-snoop-"
    ## Common to every directory `createLocalTempDir` names for a host.
  ReclaimStampName* = "repro-fs-snoop-reclaim.stamp"
    ## A file, not a directory, and its name does not parse as a scratch
    ## directory's, so the sweep never touches it.
  ReclaimInterval* = initDuration(minutes = 10)

type ScratchDirName* = object
  creatorPid*: int
  createdUnix*: int64

proc allDigits(s: string): bool =
  s.len > 0 and s.allCharsInSet(Digits)

proc parseScratchDirName*(name: string; parsed: var ScratchDirName): bool =
  ## Parse `<ScratchDirPrefix><kind>-<pid>-<unix>-<ns>-<nonce>`, where
  ## `<kind>-` may be absent or itself contain dashes. The four numeric fields
  ## are taken from the end.
  if not name.startsWith(ScratchDirPrefix):
    return false
  let fields = name[ScratchDirPrefix.len .. ^1].split('-')
  if fields.len < 4:
    return false
  let tail = fields[^4 .. ^1]
  for f in tail:
    if not allDigits(f):
      return false
  try:
    parsed.creatorPid = parseInt(tail[0])
    parsed.createdUnix = parseBiggestInt(tail[1])
  except ValueError:
    return false
  parsed.creatorPid > 0

when defined(linux):
  proc linuxProcessStartUnix(pid: int): int64 =
    ## Wall-clock start of `pid` in seconds since the epoch, from
    ## `/proc/<pid>/stat` field 22 (start time in clock ticks since boot) and
    ## `/proc/stat`'s `btime`. 0 when unknown. See proc(5).
    var stat, sys: string
    try:
      stat = readFile("/proc/" & $pid & "/stat")
      sys = readFile("/proc/stat")
    except IOError, OSError:
      return 0
    # The command name (field 2) is in parentheses and may contain spaces, so
    # fields are counted from the last ')'.
    let close = stat.rfind(')')
    if close < 0:
      return 0
    let rest = stat[close + 1 .. ^1].splitWhitespace()
    # rest[0] is field 3 (state), so field 22 is rest[19].
    if rest.len < 20:
      return 0
    var btime = 0'i64
    for line in sys.splitLines():
      if line.startsWith("btime "):
        try: btime = parseBiggestInt(line[6 .. ^1].strip())
        except ValueError: return 0
    let hz = sysconf(SC_CLK_TCK)
    if btime <= 0 or hz <= 0:
      return 0
    try:
      btime + parseBiggestInt(rest[19]) div int64(hz)
    except ValueError:
      0

proc processStartUnix(pid: int): int64 =
  ## Wall-clock start of a RUNNING `pid`, in seconds since the epoch; 0 when
  ## unknown.
  when defined(macosx):
    int64(processStartEpochUsec(pid) div 1_000_000'u64)
  elif defined(linux):
    linuxProcessStartUnix(pid)
  else:
    0

proc creatorIsGone*(name: ScratchDirName): bool =
  ## True only when the creator is known not to be running: no such process,
  ## or the running process with its pid started after the directory was
  ## created. False whenever that cannot be established.
  when defined(posix):
    if posix.kill(Pid(name.creatorPid), 0) != 0:
      return errno == ESRCH
    let started = processStartUnix(name.creatorPid)
    started > 0 and started > name.createdUnix
  else:
    false

proc reclaimStaleScratchDirs*(root: string): seq[string] =
  ## Remove every scratch directory directly under `root` whose creator is
  ## gone, and return the names removed. Never raises: a directory that cannot
  ## be listed or removed is left as it is.
  when defined(posix):
    let selfPid = getCurrentProcessId()
    let uid = getuid()
    try:
      for kind, path in walkDir(root):
        if kind != pcDir:
          continue  # symlinks to directories are pcLinkToDir: never followed
        let base = path.extractFilename
        var name: ScratchDirName
        if not parseScratchDirName(base, name) or name.creatorPid == selfPid:
          continue
        var st: Stat
        if lstat(path.cstring, st) != 0 or st.st_uid != uid:
          continue
        if not creatorIsGone(name):
          continue
        # A Linux run's budget page is on tmpfs, named by a pointer in its
        # fragment directory (`io_mon/capture_budget`): a host that was
        # killed left it. Read the pointer before the directory goes.
        removeCaptureBudget(path)
        try:
          removeDir(path)
          result.add(base)
        except OSError:
          discard
    except OSError:
      discard

proc reclaimStaleScratchDirsAtMostEvery*(root: string;
    interval = ReclaimInterval): seq[string] =
  ## `reclaimStaleScratchDirs(root)`, unless one ran within `interval`, as
  ## recorded by the stamp file's modification time. The stamp is touched
  ## before the sweep, so concurrent starts do not all sweep. Never raises.
  let stamp = root / ReclaimStampName
  try:
    if fileExists(stamp) and
        getTime() - getLastModificationTime(stamp) < interval:
      return
    writeFile(stamp, "")
  except IOError, OSError:
    return
  reclaimStaleScratchDirs(root)
