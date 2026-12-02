## test_io_mon_blessing_pin_stamps — the host grades every record a blessing
## changed whose pin is not the host's (`blessingPinStampLossCount`).
##
## WHY. On the file transport a record in the host's directory may have been
## written elsewhere, under a pin a build step chose, and moved or linked in.
## Every record a blessing changes (a `blessed=1` connect, a participant
## elision) and the process start of every process that asked for one carry
## the pin the process read; the host compares each with its own.
##
## NO MOCKS: plain records through the real function and the real merge.

import foreign_preload_isolation

import std/[os, strutils, tempfiles, unittest]

import io_mon
import io_mon/writer

const
  Host = "0123456789abcdef0123456789abcdef"
  Forged = "fedcba9876543210fedcba9876543210"

proc rec(kind: MonitorRecordKind; detail: string): MonitorRecord =
  MonitorRecord(kind: kind, osPid: 7, parentOsPid: 1, threadId: 7,
    detail: detail)

suite "the blessing pin stamps the host checks":

  test "records stamped with the host's pin, or unstamped and unblessed, pass":
    let records = [
      rec(mrProcessStart, "linux-preload-hooks pin=" & Host),
      rec(mrProcessStart, "linux-preload-hooks"),
      rec(mrIpcConnect, "connect af_unix blessed=1 pin=" & Host),
      rec(mrIpcConnect, "connect af_unix blessed=refused"),
      rec(mrIpcConnect, "connect af_unix"),
      rec(mrParticipantElision, "pin=" & Host & " run=r")]
    check blessingPinStampLossCount(records, Host) == 0

  test "a blessed record under another pin, or under none, is counted":
    check blessingPinStampLossCount(
      [rec(mrIpcConnect, "blessed=1 pin=" & Forged)], Host) == 1
    check blessingPinStampLossCount([rec(mrIpcConnect, "blessed=1")],
      Host) == 1
    check blessingPinStampLossCount(
      [rec(mrParticipantElision, "pin=" & Forged)], Host) == 1
    check blessingPinStampLossCount([rec(mrParticipantElision, "")],
      Host) == 1

  test "a duplicated stamp on a blessed record is counted, whichever comes first":
    check blessingPinStampLossCount(
      [rec(mrIpcConnect, "blessed=1 pin=" & Host & " pin=" & Forged)],
      Host) == 1
    check blessingPinStampLossCount(
      [rec(mrParticipantElision, "pin=" & Host & " pin=" & Host)], Host) == 1

  test "a process start is not graded: an honest nested host's pin differs":
    # A nested host pins `refused` for its own action; its processes' starts
    # carry that pin's stamp into the enclosing capture.
    check blessingPinStampLossCount(
      [rec(mrProcessStart, "linux-preload-hooks pin=" & Forged)], Host) == 0

  test "no expected stamp checks nothing":
    check blessingPinStampLossCount(
      [rec(mrIpcConnect, "blessed=1 pin=" & Forged)], "") == 0

  test "the merge grades a forged stamp as a loss":
    let dir = createTempDir("io_mon_pin_stamps_", "")
    defer: removeDir(dir)
    let merged = mergeFragments(dir, dir / "m.iomon",
      setRecords = [rec(mrIpcConnect, "blessed=1 pin=" & Forged)],
      expectedPinStamp = Host)
    check merged.completeness == mcIncomplete
    var found = false
    for r in merged.records:
      if r.kind == mrEventLoss and r.detail.startsWith(BlessingPinLossDetail):
        found = true
    check found
