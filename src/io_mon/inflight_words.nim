## THE IN-FLIGHT WORDS (LF-7): the host's half and the merge's half.
##
## The Linux shim records an observation after the real call returns. A
## producer killed between the kernel completing the call and the publishing
## store therefore leaves no element. That is a loss whenever the call's
## effect reached someone other than the killed thread: a mutation (unlink,
## write, rename) other processes see, a `sendfile` into a pipe another process
## reads, a read whose buffer a second thread or another process consumes.
## Without a trace of the window, the capture graded `mcComplete`.
##
## So every hooked thread owns a word in a table that lives in the run's
## fragment directory. The host creates the table before the spawn
## (`createInFlightTable`), every producer maps it at shim init, and the merge
## reads it after every producer is gone (`inFlightLossRecords`). The word
## holds the thread's identity from before the real call until the call's
## records are published, and is clear otherwise. A word a dead producer left
## set becomes one `mrEventLoss` whose detail starts with
## `InFlightLossDetail`, which grades the edge `mcIncomplete`. A producer that
## died with every word clear lost nothing in flight, so a death by a signal is
## not by itself a loss. The producer side, and the list of which calls hold a
## word, is "THE IN-FLIGHT WORD" in `hooks/linux_preload_runtime.nim`. Each
## slot has a second word for the file transport. The writer holds it while
## the thread's batch holds records its fragment does not (`writer.nim`,
## `FragmentSlot.inFlightToken`).
##
## Layout, in native-endian u64 words, all zero except the header:
##   header (`InFlightHeaderBytes`): word 0 magic, 1 version, 2 slot count,
##     3 slot bytes; word 8 the bump cursor, word 16 the call-overflow counter,
##     word 24 the batch-overflow counter (each on a cache line of its own);
##   slots (`InFlightSlotBytes` each): the call word, then the batch word; a
##     set word holds `(pid shl 32) or tid`.
## A thread claims the next slot at its first use. Once the table is full,
## a thread counts itself in the overflow counter while its word would be set.
## The merge reads that counter too, so a full table loses its pid and tid
## diagnostics, never a loss.

import std/os
from io_mon/paths import extendedPath
import io_mon/types

when defined(posix):
  import std/posix

const
  InFlightTableName* = "io-mon-inflight.words"
    ## In the fragment directory. Not a `.iomon-frag`, so the fragment walk
    ## in `mergeFragments` passes it by.
  InFlightMagic* = 0x4c46494e4f4d4f49'u64 ## "IOMONIFL" in memory order
  InFlightVersion* = 1'u64
  InFlightHeaderBytes* = 4096
  InFlightSlotBytes* = 16
  InFlightSlotCount* = 65536
    ## Threads that claim a slot in one run before the overflow counters take
    ## over: 1 MiB of slots, allocated up front so a full filesystem cannot
    ## fault a producer's store.
  InFlightLossDetail* = "monitored call in flight at producer death"
    ## The detail every in-flight loss starts with.
  cursorWord = 8
  callOverflowWord = 16
  batchOverflowWord = 24

when defined(linux):
  # The batch word's producer half for the file transport's writer
  # (`ct_inflight_batch_mark` in hooks/linux_preload_runtime.nim). Defined
  # only where the Linux preload runtime is linked in, the shim; weak, so every
  # other program that links the writer marks nothing. Here and not in
  # writer.nim, which holds no triple-quoted string
  # (tests/portable/test_io_mon_dep_set_element_key.nim).
  {.emit: """
extern unsigned long long ct_inflight_batch_mark(void) __attribute__((weak));
extern void ct_inflight_batch_unmark(unsigned long long token)
    __attribute__((weak));
static unsigned long long iomon_inflight_batch_mark(void) {
  return ct_inflight_batch_mark != 0 ? ct_inflight_batch_mark() : 0ULL;
}
static void iomon_inflight_batch_unmark(unsigned long long token) {
  if (token != 0ULL && ct_inflight_batch_unmark != 0)
    ct_inflight_batch_unmark(token);
}
""".}
  proc cBatchMark(): culonglong
    {.importc: "iomon_inflight_batch_mark", nodecl, raises: [].}
  proc cBatchUnmark(token: culonglong)
    {.importc: "iomon_inflight_batch_unmark", nodecl, raises: [].}

  proc inFlightBatchMark*(): uint64 {.raises: [].} =
    ## Set the calling thread's batch word. Answers the token that clears it
    ## from any thread (`inFlightBatchUnmark`), 0 when nothing was set.
    uint64(cBatchMark())

  proc inFlightBatchUnmark*(token: uint64) {.raises: [].} =
    ## Clear the batch word `token` names. Token 0 names none.
    cBatchUnmark(culonglong(token))
else:
  proc inFlightBatchMark*(): uint64 {.raises: [].} = 0
  proc inFlightBatchUnmark*(token: uint64) {.raises: [].} = discard

proc inFlightTablePath*(fragmentDir: string): string =
  fragmentDir / InFlightTableName

proc inFlightTableBytes*(slots = InFlightSlotCount): int =
  InFlightHeaderBytes + slots * InFlightSlotBytes

when defined(posix):
  proc createInFlightTable*(fragmentDir: string;
                            slots = InFlightSlotCount): string =
    ## Create this run's table in `fragmentDir`: allocated in full, zeroed,
    ## with its header written. Answers "" on success, else why not. Called
    ## by the host before it spawns the tree.
    let path = inFlightTablePath(fragmentDir)
    let fd = posix.open(path.cstring, O_RDWR or O_CREAT or O_TRUNC or O_CLOEXEC,
                        Mode(0o600))
    if fd < 0:
      return "create " & path & ": " & $strerror(errno)
    defer: discard posix.close(fd)
    let bytes = inFlightTableBytes(slots)
    let rc = posix_fallocate(fd, 0, Off(bytes))
    if rc != 0:
      return "allocate " & $bytes & " bytes for " & path & ": " & $strerror(rc)
    var header = [InFlightMagic, InFlightVersion, uint64(slots),
                  uint64(InFlightSlotBytes)]
    if pwrite(fd, addr header[0], sizeof(header), 0) != sizeof(header):
      return "write the header of " & path & ": " & $strerror(errno)
    ""

proc wordAt(data: string; byteOffset: int): uint64 =
  if byteOffset >= 0 and byteOffset + 8 <= data.len:
    copyMem(addr result, unsafeAddr data[byteOffset], 8)

proc inFlightLoss(detail: string): MonitorRecord =
  ## Pid 0 and no run stamp, so `dropStaleRunRecords` keeps it.
  MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
    detail: InFlightLossDetail & " " & detail)

proc inFlightLossRecords*(fragmentDir: string): seq[MonitorRecord] =
  ## One event-loss for each word the table in `fragmentDir` holds set, and
  ## one for each non-zero overflow counter. A run whose host created no
  ## table yields none. A table that cannot be read, or does not parse, yields
  ## a loss: every producer of the run held its words there.
  ## Read after every producer is gone (`collectMonitorEvidence` settles the
  ## tree first), so a set word is one its thread can no longer clear.
  if fragmentDir.len == 0:
    return
  let path = extendedPath(inFlightTablePath(fragmentDir))
  var data: string
  try:
    if not fileExists(path):
      return
    data = readFile(path)
  except IOError, OSError:
    return @[inFlightLoss("(table " & InFlightTableName & " unreadable)")]
  if data.len < InFlightHeaderBytes or wordAt(data, 0) != InFlightMagic or
      wordAt(data, 8) != InFlightVersion or
      wordAt(data, 24) != uint64(InFlightSlotBytes):
    return @[inFlightLoss("(table " & InFlightTableName & " malformed)")]
  let fit = uint64((data.len - InFlightHeaderBytes) div InFlightSlotBytes)
  let used = int(min(min(wordAt(data, 16), fit),
                     wordAt(data, cursorWord * 8)))
  for i in 0 ..< used:
    let at = InFlightHeaderBytes + i * InFlightSlotBytes
    for (offset, what) in [(0, "call"), (8, "batch")]:
      let v = wordAt(data, at + offset)
      if v != 0:
        result.add inFlightLoss("pid=" & $(v shr 32) & " tid=" &
          $(v and 0xffff_ffff'u64) & " (" & what & ")")
  for (word, what) in [(callOverflowWord, "call"),
                       (batchOverflowWord, "batch")]:
    let n = wordAt(data, word * 8)
    if n != 0:
      result.add inFlightLoss("count=" & $cast[int64](n) &
        " thread(s) past the table (" & what & ")")
