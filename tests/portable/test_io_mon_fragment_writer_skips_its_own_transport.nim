## test_io_mon_fragment_writer_skips_its_own_transport — a record about the
## active run's fragment directory is never written.
##
## WHY. A host nested inside a monitored tree publishes its evidence into the
## ENCLOSING run's fragment directory (`nested_capture`) through stdio, one
## `write` per buffer, and the enclosing shim recorded each of those writes as
## the nested process's own output: in one macOS capture, 75,636 write records
## naming `<outer fragment dir>/nested-…-1.iomon-frag.partial`, a channel that
## grows with the nested capture itself. Everything in the fragment directory
## is the monitor's transport, never an action's dependency or output.
##
## No mocks: the real writer and real fragment files in a temporary directory.

import foreign_preload_isolation

import std/[os, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer
from io_mon/paths import extendedPath

proc opened(seq, osPid, threadId: uint64; path: string): MonitorRecord =
  MonitorRecord(kind: mrFileOpen, observationKind: moFileOpen, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 3,
    probeResult: prUnknown, path: path)

proc written(seq, osPid, threadId: uint64; path: string): MonitorRecord =
  MonitorRecord(kind: mrFileWrite, observationKind: moFileWrite, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 1,
    probeResult: prUnknown, path: path)

template withDir(name: string; body: untyped) =
  closeFragmentSlot()
  let dir {.inject.} = createTempDir(name, "")
  try:
    body
  finally:
    closeFragmentSlot()
    try: removeDir(dir)
    except CatchableError: discard

proc mutation(seq, osPid, threadId: uint64; path: string): MonitorRecord =
  MonitorRecord(kind: mrPathMutation, observationKind: moFileWrite, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 0,
    probeResult: prUnknown, path: path)

suite "io-mon fragment writer — the monitor's own transport is not evidence":

  test "I/O on the active fragment directory leaves no record; outside it does":
    withDir("io_mon_transport_"):
      let (osPid, tid) = (5757'u64, 10'u64)
      var s = 0'u64
      for i in 1 .. 100:
        inc s
        appendFragmentRecord(dir, written(s, osPid, tid,
          dir / "nested-1.2-77-1.iomon-frag.partial"))
      inc s
      appendFragmentRecord(dir, mutation(s, osPid, tid, dir / "nested-1.2-77-1.iomon-frag"))
      inc s
      appendFragmentRecord(dir, opened(s, osPid, tid, dir / "blessed-daemon"))
      when defined(windows):
        # The spelling a nested host's own writes arrive in: it opens its
        # fragments through `paths.extendedPath` (`\\?\` prefix), and a
        # Windows path may differ in letter case and separator.
        inc s
        appendFragmentRecord(dir, written(s, osPid, tid,
          extendedPath(dir / "nested-1.2-78-1.iomon-frag.partial")))
        inc s
        appendFragmentRecord(dir, written(s, osPid, tid,
          (dir / "NESTED-1.2-79-1.iomon-frag").toUpperAscii.replace('\\', '/')))
      # Not inside it: a sibling whose name only shares the prefix, and a real
      # output elsewhere.
      inc s
      appendFragmentRecord(dir, written(s, osPid, tid, dir & "-other" / "out"))
      inc s
      appendFragmentRecord(dir, written(s, osPid, tid, "/work/out/a.o"))
      flushFragmentBatch()
      closeFragmentSlot()
      var inside, outside = 0
      for r in readFragmentRecords(fragmentPath(dir, osPid, tid)):
        # `dir / x` joins with `DirSep` (`\` on Windows); `/` is accepted too.
        # A spelling the writer failed to drop is not in `dir`'s exact form,
        # so it counts as outside and fails the check below.
        if r.path.startsWith(dir & DirSep) or r.path.startsWith(dir & "/"):
          inc inside
        elif r.path.len > 0: inc outside
      check inside == 0
      check outside == 2
