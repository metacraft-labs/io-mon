## test_io_mon_fragment_writer_collapses_repeated_observations — the fragment
## file writer records a repeated observation once per producer thread.
##
## WHY. The shared-memory set (Linux) inserts each record under its identity
## key, so a probe storm collapses to its distinct observations at the source.
## The fragment FILE writer, the transport on macOS, appended every record. A
## nested `repro build` monitored on macOS wrote a 1.83 GB fragment for one
## process: 13,774,654 records, 76,819 of them distinct, 98% of them path
## probes of the same few ancestor directories. One test action's fragments
## reached 18 GB and filled the host's disk. The merged depfile is a set, so
## every repeat after the first is pure cost.
##
## WHAT IS PINNED.
## * A repeated pure observation (path probe, directory enumeration, open,
##   read, environment read) is written once per (process, thread), under the
##   same identity the set uses (`encodeDepSetElement`), so the two transports
##   agree on what "the same record" means.
## * Distinct observations are all kept, including the same path with a
##   different probe result.
## * Kinds whose occurrences matter (writes, process lifecycle) are never
##   collapsed.
## * A storm and the distinct set merge to byte-identical depfiles, so the
##   collapse changes no evidence (lossless output must stay byte-identical).
##
## No mocks: the real writer, real fragment files and the real merge, in a
## temporary directory.

import foreign_preload_isolation

import std/[os, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer

proc probe(seq, osPid, threadId: uint64; path: string;
           res = prExistingDirectory): MonitorRecord =
  MonitorRecord(kind: mrPathProbe, observationKind: moPathProbe, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 0,
    probeResult: res, path: path)

proc opened(seq, osPid, threadId: uint64; path: string): MonitorRecord =
  MonitorRecord(kind: mrFileOpen, observationKind: moFileOpen, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 3,
    probeResult: prUnknown, path: path)

proc written(seq, osPid, threadId: uint64; path: string): MonitorRecord =
  MonitorRecord(kind: mrFileWrite, observationKind: moFileWrite, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 1,
    probeResult: prUnknown, path: path)

proc countKind(path: string; kind: MonitorRecordKind; prefix = ""): int =
  for r in readFragmentRecords(path):
    if r.kind == kind and r.path.startsWith(prefix):
      inc result

template withDir(name: string; body: untyped) =
  closeFragmentSlot()
  let dir {.inject.} = createTempDir(name, "")
  try:
    body
  finally:
    closeFragmentSlot()
    try: removeDir(dir)
    except CatchableError: discard

suite "io-mon fragment writer — a repeated observation is written once":

  test "a probe storm on one path leaves one record":
    withDir("io_mon_dedup_storm_"):
      let (osPid, tid) = (5151'u64, 3'u64)
      for i in 1 .. 100_000:
        appendFragmentRecord(dir, probe(uint64(i), osPid, tid, "/Users"))
      flushFragmentBatch()
      closeFragmentSlot()
      let frag = fragmentPath(dir, osPid, tid)
      checkpoint("fragment bytes " & $getFileSize(frag))
      check countKind(frag, mrPathProbe, "/Users") == 1

  test "distinct observations are all kept, repeats are not":
    withDir("io_mon_dedup_distinct_"):
      let (osPid, tid) = (5252'u64, 4'u64)
      var s = 0'u64
      for round in 1 .. 20:
        for i in 1 .. 1_000:
          inc s
          appendFragmentRecord(dir, opened(s, osPid, tid, "/inc/h-" & $i & ".h"))
      flushFragmentBatch()
      closeFragmentSlot()
      check countKind(fragmentPath(dir, osPid, tid), mrFileOpen, "/inc/") == 1_000

  test "the same path with a different probe result is a different record":
    withDir("io_mon_dedup_result_"):
      let (osPid, tid) = (5353'u64, 5'u64)
      for i in 1 .. 50:
        appendFragmentRecord(dir, probe(uint64(2 * i), osPid, tid, "/x", prExistingFile))
        appendFragmentRecord(dir, probe(uint64(2 * i + 1), osPid, tid, "/x", prAbsent))
      flushFragmentBatch()
      closeFragmentSlot()
      check countKind(fragmentPath(dir, osPid, tid), mrPathProbe, "/x") == 2

  test "writes are never collapsed":
    withDir("io_mon_dedup_writes_"):
      let (osPid, tid) = (5454'u64, 6'u64)
      for i in 1 .. 3:
        appendFragmentRecord(dir, written(uint64(i), osPid, tid, "/out/a"))
      flushFragmentBatch()
      closeFragmentSlot()
      check countKind(fragmentPath(dir, osPid, tid), mrFileWrite, "/out/a") == 3

  test "another thread records its own first observation":
    withDir("io_mon_dedup_threads_"):
      let osPid = 5555'u64
      for tid in [7'u64, 8'u64]:
        for i in 1 .. 10:
          appendFragmentRecord(dir, probe(uint64(i), osPid, tid, "/shared"))
        flushFragmentBatch()
      closeFragmentSlot()
      check countKind(fragmentPath(dir, osPid, 7), mrPathProbe, "/shared") == 1
      check countKind(fragmentPath(dir, osPid, 8), mrPathProbe, "/shared") == 1

  test "a storm and its distinct set merge to the same depfile":
    closeFragmentSlot()
    let root = createTempDir("io_mon_dedup_merge_", "")
    defer:
      closeFragmentSlot()
      try: removeDir(root)
      except CatchableError: discard
    let (osPid, tid) = (5656'u64, 9'u64)
    let paths = ["/Users", "/Users/z", "/nix/store", "/inc/a.h", "/inc/b.h"]
    proc fill(dir: string; repeats: int) =
      var s = 0'u64
      for r in 1 .. repeats:
        for p in paths:
          inc s
          appendFragmentRecord(dir, probe(s, osPid, tid, p))
          inc s
          appendFragmentRecord(dir, opened(s, osPid, tid, p))
      flushFragmentBatch()
      closeFragmentSlot()
    let stormDir = root / "storm"
    let onceDir = root / "once"
    fill(stormDir, 5_000)
    fill(onceDir, 1)
    discard mergeFragments(stormDir, root / "storm.iomon")
    discard mergeFragments(onceDir, root / "once.iomon")
    let storm = readMonitorDepFile(root / "storm.iomon")
    let once = readMonitorDepFile(root / "once.iomon")
    checkpoint("storm: bytes=" & $getFileSize(root / "storm.iomon") & " records=" &
      $storm.records.len & " summary=" & $storm.summary & " completeness=" & $storm.completeness)
    checkpoint("once:  bytes=" & $getFileSize(root / "once.iomon") & " records=" &
      $once.records.len & " summary=" & $once.summary & " completeness=" & $once.completeness)
    check readFile(root / "storm.iomon") == readFile(root / "once.iomon")

  test "a hot observation survives a table that fills with cold ones":
    # The table is bounded; a single table that clears when full forgot the
    # hot keys with the cold ones and rewrote them after every clear. The
    # engine's ancestor-directory probes are exactly that shape: a handful of
    # paths probed constantly among tens of thousands of distinct ones. With
    # two generations a key seen at least once per generation is never
    # forgotten.
    withDir("io_mon_dedup_hot_"):
      let (osPid, tid) = (5858'u64, 11'u64)
      var s = 0'u64
      for i in 1 .. 100_000:
        inc s
        appendFragmentRecord(dir, probe(s, osPid, tid, "/cold/" & $i))
        if i mod 100 == 0:
          inc s
          appendFragmentRecord(dir, probe(s, osPid, tid, "/Users"))
      flushFragmentBatch()
      closeFragmentSlot()
      let frag = fragmentPath(dir, osPid, tid)
      check countKind(frag, mrPathProbe, "/Users") == 1
      check countKind(frag, mrPathProbe, "/cold/") == 100_000
