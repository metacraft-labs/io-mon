## The in-flight words: how a capture tells that a monitored process died
## between a hooked call's real call and the publish of its record.
##
## WHY THEY EXIST. The shim records an observation after the real call returns
## (`docs/contributors/event-transport-and-loss-freedom.md` §2). A producer
## killed in between leaves nothing in the set, yet the call may already have
## had its effect: a mutating call (`unlink`, `rename`, `mkdir`, a `write`) has
## changed the filesystem, and a read buffer may have reached another thread,
## or another process through shared memory or a kernel-side transfer. No
## record marks that instant, so without the words such a death left the
## capture `mcComplete` (LF-1: no silent drop).
##
## THE PROTOCOL. Each hooked call on the shared-set route holds a word in a
## table the HOST owns: the shim sets a word before the real call and clears
## it after the call's record is published ("THE IN-FLIGHT WORDS" in
## `src/io_mon/hooks/linux_preload_runtime.nim`). The table
## is a file in the run's fragment directory, created by the host before it
## spawns the root and mapped shared by every producer, so a store into it is
## in the host's pages at once and survives the producer that made it, as a
## record in the set does (LF-3). After the run the merge reads the table
## (`writer.mergeFragments`): a word still set means a producer died with a
## call in flight, which is event loss. Its scope is unknown, because the word
## does not name the call: the lost call may have been a write anywhere on the
## host. A producer that died, by a signal or otherwise, with no word set lost
## nothing it had not already published, and its capture is graded on what it
## published.
##
## A call that does not return when it succeeds (`execve` and its kin, `exit`,
## `_exit`, `exit_group`) publishes its record before the real call and holds
## no word across it.
##
## LAYOUT (native-endian 64-bit words; the producers and the host share one
## machine):
##   header, `InFlightHeaderBytes` bytes:
##     word 0  `InFlightMagic`
##     word 1  `InFlightVersion`
##     word 2  the number of slots
##     word 3  the overflow count: calls in flight that found no free slot
##   then the slots, one word per `InFlightSlotStride` bytes (a cache line, so
##   two threads' words never share one). A slot holds 0 when free, otherwise
##   the claiming thread's `(pid shl 32) or tid`.
##
## Only the host creates the file and only the merge reads it; the shim maps
## it at init (`src/io_mon/shim/linux_preload.nim`, which passes these
## constants to the runtime's `ct_linux_inflight_attach`).
##
## THE FILE IS FULLY ALLOCATED. A store through `MAP_SHARED` into a page the
## filesystem has not allocated faults with SIGBUS when the filesystem is
## full: it is not an error return the shim could see. So the host reserves
## every page with `posix_fallocate` (or writes them) when it creates the
## table, and a full `$TMPDIR` fails the creation instead of killing a
## monitored program later. The shim refuses to map a table whose pages are
## not all allocated (`stx_blocks`), whoever created it, and reports it as
## `InFlightTableLossDetail`.
##
## THE HOST HOLDS THE TABLE OPEN. `createInFlightTable` returns the open
## descriptor and the file's identity, the host keeps it until the merge, and
## the merge reads the words through it (`scanInFlightTable(InFlightTable)`).
## A process of the tree that removes or replaces the file therefore cannot
## hide a word: the merge still reads the host's table, and a table that is no
## longer at its path, or a different file there, is itself reported as
## `InFlightTableLossDetail` (producers started after the change cannot have
## mapped the host's table).

import std/[os, strutils]
import io_mon/types

const
  InFlightTableName* = "in-flight-calls.iomon-words"
    ## The table's name in the fragment directory. It does not end in
    ## `.iomon-frag`, so the fragment walk never decodes it as a fragment.
  InFlightMagic* = 0x57464E4F4D4F4931'u64
    ## "1IOMONFW" read as a little-endian word.
  InFlightVersion* = 1'u64
  InFlightHeaderBytes* = 64
  InFlightSlotStride* = 64
  InFlightSlotCount* = 4096
    ## Slots are claimed per call, not per thread, so this bounds the calls in
    ## flight at one instant across the whole tree, not the threads it ever
    ## had. A call that finds every slot taken counts itself in the overflow
    ## word instead, which the merge reads the same way.
  InFlightOverflowWord* = 3
    ## Index of the overflow count in the header.
  InFlightTableBytes* = InFlightHeaderBytes + InFlightSlotCount *
    InFlightSlotStride

  InFlightLossDetail* = "monitored call in flight at producer death"
    ## The event-loss detail the merge writes for a word left set (and for a
    ## nonzero overflow count). Followed by ` pid=<p> tid=<t>` for a slot,
    ## ` calls=<n> without a slot` for the overflow count.
  InFlightTableLossDetail* = "in-flight word table unavailable"
    ## The event loss a producer on the shared-set route publishes when it
    ## cannot map the table, and the merge writes when the table it finds is
    ## not one the host wrote: calls then ran without a word.

type
  InFlightTable* = object
    ## The table a host created for one run, held open until its merge.
    ## The default value is "no table": the merge then reads the fragment
    ## directory's table by path, as for a host that does not pass one.
    expected*: bool
      ## The host meant this run to have a table: one it could not create is
      ## loss, as is one that is not at its path at the merge.
    held*: bool
      ## `fd` is open on the table the host created.
    fd*: cint
    dev*, ino*: uint64
    path*: string

  InFlightScan* = object
    present*: bool
      ## False when the fragment directory holds no table (the file
      ## transport, macOS, Windows, or a host that provides no set).
    valid*: bool
      ## The table has the host's header and size.
    setWords*: seq[uint64]
      ## Every slot still set, in slot order.
    overflow*: uint64
    problem*: string
      ## Why the table cannot be trusted to hold every word of the run, or
      ## empty. Reported as `InFlightTableLossDetail` with this reason; the
      ## words read are still reported.

proc inFlightTablePath*(fragmentDir: string): string =
  fragmentDir / InFlightTableName

proc inFlightTablePathForSet*(setPath0: string): string =
  ## The table a producer publishing into the set whose first shard is
  ## `setPath0` maps. The host creates the set's shards and the table in the
  ## same directory, the run's fragment directory, so the table goes with
  ## the set. A descendant that points REPRO_MONITOR_FRAGMENT_DIR elsewhere
  ## while it keeps publishing into the inherited set still holds its words
  ## in the table the merge of that set reads.
  inFlightTablePath(setPath0.parentDir)

when defined(posix):
  import std/posix

  proc reserveTableBytes(fd: cint): bool =
    ## Allocates every byte of the table so no store through a shared mapping
    ## can fault on a full filesystem. glibc already writes the range itself
    ## where the filesystem has no `fallocate`; the explicit writes below only
    ## cover a libc that reports EOPNOTSUPP or EINVAL instead.
    let rc = posix_fallocate(fd, Off(0), Off(InFlightTableBytes))
    if rc == 0:
      return true
    if rc != EOPNOTSUPP and rc != EINVAL:
      return false
    var zeros: array[4096, byte]
    var off = 0
    while off < InFlightTableBytes:
      let n = min(zeros.len, InFlightTableBytes - off)
      if posix.pwrite(fd, addr zeros[0], n, Off(off)) != n:
        return false
      off += n
    true

  proc createInFlightTable*(fragmentDir: string): InFlightTable =
    ## Creates the run's table, all slots free, BEFORE the root is spawned,
    ## and returns it held open (close it with `closeInFlightTable` after the
    ## merge). Called by the host only. A table left by an earlier run in a
    ## reused directory is replaced, never reused. When the file cannot be
    ## created or fully allocated (a full `$TMPDIR`), `held` is false and no
    ## file is left: the producers find no table and report it themselves,
    ## and the merge reports it for a host that passes the result
    ## (`InFlightTableLossDetail`), so a missing table is never silent.
    let path = inFlightTablePath(fragmentDir)
    result = InFlightTable(expected: true, held: false, fd: -1, path: path)
    discard posix.unlink(cstring(path))
    let fd = posix.open(cstring(path),
      O_RDWR or O_CREAT or O_EXCL or O_CLOEXEC, 0o600)
    if fd < 0:
      return
    var header: array[InFlightHeaderBytes div 8, uint64]
    header[0] = InFlightMagic
    header[1] = InFlightVersion
    header[2] = uint64(InFlightSlotCount)
    var ok = reserveTableBytes(fd)
    if ok:
      let wrote = posix.pwrite(fd, addr header[0], sizeof(header), Off(0))
      ok = wrote == sizeof(header)
    var st: Stat
    if ok:
      ok = posix.fstat(fd, st) == 0
    if not ok:
      discard posix.close(fd)
      discard posix.unlink(cstring(path))
      return
    result.held = true
    result.fd = fd
    result.dev = uint64(st.st_dev)
    result.ino = uint64(st.st_ino)

  proc closeInFlightTable*(t: var InFlightTable) =
    if t.held:
      discard posix.close(t.fd)
    t.held = false
    t.fd = -1
else:
  proc closeInFlightTable*(t: var InFlightTable) =
    t.held = false

proc wordAt(data: string; index: int): uint64 =
  copyMem(addr result, unsafeAddr data[index * 8], 8)

proc parseTable(scan: var InFlightScan; data: string) =
  if data.len != InFlightTableBytes or wordAt(data, 0) != InFlightMagic or
      wordAt(data, 1) != InFlightVersion or
      wordAt(data, 2) != uint64(InFlightSlotCount):
    return
  scan.valid = true
  scan.overflow = wordAt(data, InFlightOverflowWord)
  for slot in 0 ..< InFlightSlotCount:
    let w = wordAt(data, (InFlightHeaderBytes + slot * InFlightSlotStride) div 8)
    if w != 0:
      scan.setWords.add w

proc scanInFlightTable*(fragmentDir: string): InFlightScan =
  ## Reads the table after the run. Every producer is gone by then (the
  ## host's descendant guard has settled), so a word still set was left by a
  ## producer that died with its call in flight.
  let path = inFlightTablePath(fragmentDir)
  if not fileExists(path):
    return
  result.present = true
  var data: string
  try:
    data = readFile(path)
  except IOError, OSError:
    return
  parseTable(result, data)

when defined(posix):
  proc scanInFlightTable*(t: InFlightTable): InFlightScan =
    ## Reads the table a host created and held open (`createInFlightTable`).
    ## The words are read through the host's own descriptor, so removing or
    ## replacing the file during the run hides none of them; that change is
    ## reported as a problem of its own.
    if not t.expected:
      return
    result.present = true
    if not t.held:
      result.problem = "the host could not create a fully allocated table"
      return
    var data = newString(InFlightTableBytes)
    var got = 0
    while got < InFlightTableBytes:
      let n = posix.pread(t.fd, addr data[got], InFlightTableBytes - got,
        Off(got))
      if n <= 0:
        break
      got += n
    if got != InFlightTableBytes:
      result.problem = "the host's table could not be read"
      return
    parseTable(result, data)
    if not result.valid:
      return
    var atPath: Stat
    if posix.stat(cstring(t.path), atPath) != 0:
      result.problem = "the table was removed during the run"
    elif uint64(atPath.st_dev) != t.dev or uint64(atPath.st_ino) != t.ino:
      result.problem = "the table was replaced during the run"
else:
  proc scanInFlightTable*(t: InFlightTable): InFlightScan =
    discard

proc inFlightLossRecords*(scan: InFlightScan): seq[MonitorRecord] =
  ## The event losses a scan stands for: one per word left set, one for a
  ## nonzero overflow count, one for a table that is not the host's. None
  ## when no table exists. The records carry no pid of their own (the pid is
  ## in the detail), so the merge's run scoping keeps them.
  if not scan.present:
    return
  if scan.problem.len > 0:
    result.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: InFlightTableLossDetail & " (" & scan.problem & ")")
  if not scan.valid:
    if scan.problem.len == 0:
      result.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
        detail: InFlightTableLossDetail & " (the table after the run is not " &
          "the one the host created)")
    return
  for w in scan.setWords:
    result.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: InFlightLossDetail & " pid=" & $(w shr 32) & " tid=" &
        $(w and 0xffff_ffff'u64))
  if scan.overflow != 0:
    result.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: InFlightLossDetail & " calls=" & $scan.overflow &
        " without a slot")

proc inFlightLossRecords*(fragmentDir: string): seq[MonitorRecord] =
  inFlightLossRecords(scanInFlightTable(fragmentDir))

proc inFlightLossRecords*(fragmentDir: string; t: InFlightTable):
    seq[MonitorRecord] =
  ## The merge's entry: the held table when the host passed one, otherwise
  ## the fragment directory's table by path.
  if t.expected:
    inFlightLossRecords(scanInFlightTable(t))
  else:
    inFlightLossRecords(scanInFlightTable(fragmentDir))

proc isInFlightLossDetail*(detail: string): bool =
  detail.startsWith(InFlightLossDetail)
