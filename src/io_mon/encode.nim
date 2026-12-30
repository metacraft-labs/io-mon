## The pure `.iomon` file codec: record/frame encoding + decoding, canonical
## ordering, summarisation, and the depfile envelope writer.
##
## This module is TRANSPORT-FREE: it touches only `MonitorRecord` /
## `MonitorDepFile` / `MonitorSummary` and the low-level LE codec. It does NOT
## import the shim capture runtime (`writer`), the process driver (`fs_snoop`),
## or the shared-memory dependency transport (`shm_gset` / `dep_queue`), so the
## format cluster (types/codec/encode/reader/render) can be consumed without
## dragging in any shared-memory machinery.

import std/[algorithm, atomics, os, sets, strutils]
from io_mon/paths import extendedPath

import io_mon/codec
import io_mon/types
import io_mon/capabilities

when defined(posix):
  from std/posix import nil

const
  CanonicalFileKind = 1'u16
  FnvOffset = 14695981039346656037'u64
  FnvPrime = 1099511628211'u64

proc checksumUpdate(seed: uint64; bytes: openArray[byte]): uint64 =
  result = seed
  for b in bytes:
    result = result xor uint64(b)
    result = result * FnvPrime

proc checksum*(bytes: openArray[byte]): uint64 =
  checksumUpdate(FnvOffset, bytes)

proc writeBytes(outp: var File; bytes: seq[byte]) =
  if bytes.len == 0:
    return
  let written = outp.writeBuffer(unsafeAddr bytes[0], bytes.len)
  if written != bytes.len:
    raiseEnvelopeError(eeMalformed, "short write to iomon depfile")

# --------------------------------------------------------------------------
# The FIXED frame header, stored/loaded at compile-time offsets.
#
# A frame is
#
#     u32 payloadLen | <---------------- payload ---------------------------->
#                    | 60-byte fixed record header | u32 | path | u32 | detail
#
# so 4 + 60 + 4 + 4 = 72 bytes of every frame are a FIXED header whose field
# offsets are known at compile time — 39.1% of a 12.6 MB capture measured while
# shrinking the wire encoding, and six of its `u64`s are overwhelmingly zero. It was serialised field
# by field through the cursor codec, i.e. 72 `seq.add` calls (each a length
# bump, a capacity test and a store) per record. These offsets let the whole
# header be stored into one already-sized buffer and loaded back with one
# machine-word access per field.
#
# THE WIRE IS UNCHANGED. The constants below restate the existing layout; they
# do not choose it. `codec.storeU*Le` / `codec.loadU*Le` carry the endianness
# argument (see their comment) — nothing here blits a Nim object, so no struct
# padding or field-ordering decision can leak into the file.
# --------------------------------------------------------------------------
const
  RecordFixedHeaderLen* = 60
    ## Bytes of a record PAYLOAD preceding the two length-prefixed strings:
    ## kind(2) obs(2) seq(8) osPid(8) parentOsPid(8) threadId(8) childOsPid(8)
    ## result(8) flags(4) probeResult(4).
  FrameFixedHeaderLen* = 4 + RecordFixedHeaderLen
    ## …plus the frame's own `u32` length prefix.
  # Field offsets WITHIN the payload.
  OffKind = 0
  OffObservationKind = 2
  OffSeq = 4
  OffOsPid = 12
  OffParentOsPid = 20
  OffThreadId = 28
  OffChildOsPid = 36
  OffResult = 44
  OffFlags = 52
  OffProbeResult = 56

proc storeRecordFixedHeader(buf: var openArray[byte]; base: int;
                            record: MonitorRecord) {.inline.} =
  ## Write the 60-byte fixed record header at `base`. The caller guarantees
  ## `base + RecordFixedHeaderLen <= buf.len`.
  storeU16Le(buf, base + OffKind, uint16(ord(record.kind)))
  storeU16Le(buf, base + OffObservationKind, uint16(ord(record.observationKind)))
  storeU64Le(buf, base + OffSeq, record.seq)
  storeU64Le(buf, base + OffOsPid, record.osPid)
  storeU64Le(buf, base + OffParentOsPid, record.parentOsPid)
  storeU64Le(buf, base + OffThreadId, record.threadId)
  storeU64Le(buf, base + OffChildOsPid, record.childOsPid)
  storeU64Le(buf, base + OffResult, cast[uint64](record.result))
  storeU32Le(buf, base + OffFlags, record.flags)
  storeU32Le(buf, base + OffProbeResult, uint32(ord(record.probeResult)))

proc encodeRecordPayload*(record: MonitorRecord): seq[byte] =
  result = newSeqOfCap[byte](RecordFixedHeaderLen + 8 +
    record.path.len + record.detail.len)
  result.setLen(RecordFixedHeaderLen)
  storeRecordFixedHeader(result, 0, record)
  result.writeString(record.path)
  result.writeString(record.detail)

proc decodeRecordPayload*(payload: openArray[byte]): MonitorRecord =
  if payload.len < RecordFixedHeaderLen:
    # Same EnvelopeError kind, and the same "truncated" substring the reader's
    # `classifyEnvelopeError` maps to `mrTruncated`, as the per-field
    # `readU*Le` bounds checks this replaces.
    raiseEnvelopeError(eeMalformed, "truncated iomon record header")
  let kindOrd = loadU16Le(payload, OffKind)
  let obsOrd = loadU16Le(payload, OffObservationKind)
  if kindOrd < uint16(ord(low(MonitorRecordKind))) or
      kindOrd > uint16(ord(high(MonitorRecordKind))):
    raiseEnvelopeError(eeUnknownType, "unknown iomon record kind")
  if obsOrd < uint16(ord(low(MonitorObservationKind))) or
      obsOrd > uint16(ord(high(MonitorObservationKind))):
    raiseEnvelopeError(eeUnknownType, "unknown iomon observation kind")

  result.kind = MonitorRecordKind(kindOrd.int)
  result.observationKind = MonitorObservationKind(obsOrd.int)
  result.seq = loadU64Le(payload, OffSeq)
  result.osPid = loadU64Le(payload, OffOsPid)
  result.parentOsPid = loadU64Le(payload, OffParentOsPid)
  result.threadId = loadU64Le(payload, OffThreadId)
  result.childOsPid = loadU64Le(payload, OffChildOsPid)
  result.result = cast[int64](loadU64Le(payload, OffResult))
  result.flags = loadU32Le(payload, OffFlags)
  let probeOrd = loadU32Le(payload, OffProbeResult)
  if probeOrd > uint32(ord(high(ProbeResult))):
    raiseEnvelopeError(eeUnknownType, "unknown iomon probe result")
  result.probeResult = ProbeResult(probeOrd.int)
  var pos = RecordFixedHeaderLen
  result.path = readString(payload, pos)
  result.detail = readString(payload, pos)
  if pos != payload.len:
    raiseEnvelopeError(eeMalformed, "iomon record has trailing bytes")

proc encodeFrame*(record: MonitorRecord): seq[byte] =
  ## One sized allocation, one bulk header store. The frame's `u32`
  ## length prefix and the 60-byte record header are written at fixed offsets
  ## instead of appended field by field, and the payload is built in place
  ## rather than encoded into a second `seq` and copied.
  ##
  ## Byte-identical to the previous `writeU32Le(payload.len); add(payload)`:
  ## the payload's length is fully determined by the fixed header plus the two
  ## length-prefixed strings, so `payloadLen` below is by construction the
  ## `encodeRecordPayload(record).len` it replaces.
  let payloadLen = RecordFixedHeaderLen + 4 + record.path.len +
    4 + record.detail.len
  result = newSeqOfCap[byte](4 + payloadLen)
  result.setLen(FrameFixedHeaderLen)
  storeU32Le(result, 0, uint32(payloadLen))
  storeRecordFixedHeader(result, 4, record)
  result.writeString(record.path)
  result.writeString(record.detail)

proc decodeFrames*(bytes: openArray[byte]): seq[MonitorRecord] =
  var pos = 0
  while pos < bytes.len:
    let declared = readU32Le(bytes, pos)
    if declared == 0 or not lengthFits(declared, bytes.len - pos):
      raiseEnvelopeError(eeMalformed, "truncated iomon record frame")
    let length = int(declared)
    result.add decodeRecordPayload(bytes.toOpenArray(pos, pos + length - 1))
    pos += length

proc decodeFramesTolerant*(bytes: openArray[byte]; cleanEof: var bool):
    seq[MonitorRecord] =
  ## Like ``decodeFrames`` but stops at the first
  ## truncated trailing frame instead of raising. This is the crash-
  ## recovery path: a SIGKILL between ``writeBuffer`` and ``flushFile``
  ## may leave the fragment with a partial length-prefix or partial
  ## payload at the tail. Every complete frame ahead of it remains
  ## byte-identical to what the producer wrote.
  ##
  ## ``cleanEof`` reports whether decoding consumed the WHOLE buffer with
  ## no leftover bytes. ``false`` means the fragment ended with bytes that
  ## could not be decoded as a complete frame — a partial iomon write (e.g.
  ## a SIGKILL'd shim) or outright corruption. The monitor's failure contract
  ## says partial iomon writes MUST fail reader validation and a shim crash
  ## MUST reject cache publication, so the caller
  ## MUST treat ``cleanEof == false`` as monitor-evidence incompleteness so
  ## the action fails closed and is not published to the cache. We still
  ## recover every complete leading frame so diagnostics/streaming can show
  ## what was captured before the truncation point.
  cleanEof = true
  var pos = 0
  while pos < bytes.len:
    if pos + 4 > bytes.len:
      # A trailing run of < 4 bytes can never form a frame's length
      # prefix: the producer was cut mid-write. Surface as not-clean.
      cleanEof = false
      break
    var lengthCursor = pos
    let declared = readU32Le(bytes, lengthCursor)
    if declared == 0 or not lengthFits(declared, bytes.len - lengthCursor):
      # Either a zero length (corruption) or a length
      # prefix promising more payload bytes than remain (truncated tail).
      # Both leave the fragment not cleanly consumed.
      cleanEof = false
      break
    let length = int(declared)
    try:
      result.add decodeRecordPayload(
        bytes.toOpenArray(lengthCursor, lengthCursor + length - 1))
    except EnvelopeError:
      # A length that points at a payload the codec rejects is corruption,
      # not a clean tail truncation. Stop and flag incompleteness.
      cleanEof = false
      break
    pos = lengthCursor + length

proc decodeFramesTolerant*(bytes: openArray[byte]): seq[MonitorRecord] =
  ## Backwards-compatible overload that discards the clean-EOF signal.
  ## Prefer the ``cleanEof``-aware overload on any path that decides cache
  ## publication; this one is for callers that only want the recovered
  ## records (e.g. record-level parity assertions).
  var cleanEof: bool
  decodeFramesTolerant(bytes, cleanEof)

proc canonicalOrder(a, b: MonitorRecord): int =
  result = cmp(a.osPid, b.osPid)
  if result != 0: return
  result = cmp(a.threadId, b.threadId)
  if result != 0: return
  result = cmp(a.seq, b.seq)
  if result != 0: return
  result = cmp(ord(a.kind), ord(b.kind))
  if result != 0: return
  result = cmp(a.path, b.path)

proc summarizeRecords*(records: openArray[MonitorRecord]): MonitorSummary =
  result.recordCount = uint64(records.len)
  # Drive-by fix: use a HashSet instead of `seq.find`. The
  # previous O(N^2) scan (`processPids.find(...) < 0`) is O(N * P) where
  # N is total records and P is unique-pid count. For a monitored
  # reproos-image build (7.7 GB depfile ≈ ~10⁸ records over ~10⁴
  # unique pids) this is ~10¹² comparisons and effectively hangs the
  # merge (measured 22 GB RSS + 30+ min CPU-bound with zero I/O
  # progress on a full ReproOS image rebuild). HashSet incl+contains is
  # O(1) amortised so the whole summarise pass drops to O(N).
  var processPids = initHashSet[uint64]()
  for record in records:
    if record.osPid != 0:
      processPids.incl record.osPid
    if record.kind == mrEventLoss or record.observationKind == moEventLoss:
      inc result.eventLossCount
    else:
      inc result.observationCount
  result.processCount = uint64(processPids.len)

proc observedInterestFromRecords(records: openArray[MonitorRecord]):
    tuple[stated: bool, tokens: string, categories: set[EventCategory]] =
  ## Read the capture-scope stamp off the backend-profile record.
  ##
  ## The depfile envelope carries ONLY records: `depFileFromOwnedRecords`
  ## reconstructs `profile`, `capabilityGaps`, `requiredFeatures`,
  ## `completeness` and `summary` from them. So the scope rides on a record too,
  ## as an `interest=` token in the `;`-separated profile detail. That is why
  ## this needed no envelope version bump and breaks no wire compatibility:
  ## `profileFromRecords` already ignores unknown keys (`else: discard`), and
  ## `parseInterestTokens` already ignores unknown tokens, so an older reader
  ## skips the stamp and a newer reader tolerates a category it does not know.
  ##
  ## RETURNS `stated` SEPARATELY FROM THE PARSED SET, and that separation is the
  ## whole point. "No stamp at all" and "a stamp naming only categories this
  ## build has never heard of" both parse to `{}`, and they mean opposite things:
  ## the first is an old file that must read as full scope, the second is a
  ## NARROWED capture from a newer io-mon that must not. Collapsing them let
  ## `interest=gpu` be accepted by a full-scope consumer — the same false
  ## complete this stamp exists to end, pointing forward in time instead of
  ## backward. `tokens` carries the raw value so the unnamable scope can be
  ## REPORTED rather than merely detected.
  ##
  ## An `interest=` key with an EMPTY value counts as stated. `parseInterestTokens`
  ## widens an empty string to `FullInterest` for the env channel (an absent
  ## `REPRO_MONITOR_INTEREST` means "capture everything"), but here the key's
  ## presence already proves the producer meant to say something, so the empty
  ## value is an unevaluable statement rather than a claim of full scope.
  for record in records:
    if record.kind == mrBackendProfile:
      for part in record.detail.split(';'):
        let pair = part.split("=", 1)
        if pair.len == 2 and pair[0] == "interest":
          if pair[1].strip().len == 0:
            return (true, pair[1], {})
          return (true, pair[1], parseInterestTokens(pair[1]))
  (false, "", {})

proc observedEvidenceScopeFromRecords(records: openArray[MonitorRecord]):
    tuple[stated: bool, token: string, scope: EvidenceScope] =
  ## Read the evidence-scope stamp off the backend-profile record.
  ##
  ## Rides on a RECORD for the same reason the capture-scope stamp does, and this is the reason
  ## neither needed an envelope version bump: THE `.iomon` ENVELOPE CARRIES ONLY
  ## RECORDS. `depFileFromOwnedRecords` reconstructs `profile`,
  ## `capabilityGaps`, `requiredFeatures`, `completeness` and `summary` from
  ## them, so a new depfile field is added by putting it on a record, never by
  ## growing the header. `profileFromRecords` discards keys it does not know
  ## (`else: discard`), so an older reader skips this stamp entirely.
  ##
  ## RETURNS `stated` SEPARATELY FROM THE PARSED VALUE, which is the whole point
  ## and the finding the capture-scope stamp paid for. "No stamp at all" and "a stamp naming a
  ## scope this build has never heard of" are opposite facts: the first is an
  ## old file, or a full capture, that must read as `esFull`; the second is a
  ## NARROWED capture from a newer io-mon that must not. A single field cannot
  ## hold both, and collapsing them is a live false-accept — `evidence=
  ## writes-only` read as full scope and accepted by a full-evidence consumer.
  ## `token` carries the raw value so the residual is NAMEABLE: a consumer can
  ## say "declares `writes-only`, which I cannot evaluate".
  ##
  ## An `evidence=` key with an EMPTY value counts as STATED and unevaluable.
  ## `parseEvidenceScopeToken` widens an empty string to `esFull` for the env
  ## channel (an absent `REPRO_MONITOR_EVIDENCE` means "write everything down"),
  ## but here the key's PRESENCE already proves the producer meant to say
  ## something, so an empty value is a statement this build cannot evaluate
  ## rather than a claim of full scope. The capture-scope stamp shipped this branch's twin
  ## undefended and a deletion of it left the whole suite green while
  ## `interest=` read as full scope; `test_io_mon_evidence_scope.nim` grades
  ## this one.
  for record in records:
    if record.kind == mrBackendProfile:
      for part in record.detail.split(';'):
        let pair = part.split("=", 1)
        if pair.len == 2 and pair[0] == "evidence":
          if pair[1].strip().len == 0:
            return (true, pair[1], esUnrecognized)
          return (true, pair[1], parseEvidenceScopeToken(pair[1]))
  (false, "", esFull)

proc depFileFromOwnedRecords*(records: sink seq[MonitorRecord]): MonitorDepFile =
  let summary = summarizeRecords(records)
  let scope = observedInterestFromRecords(records)
  let evidence = observedEvidenceScopeFromRecords(records)
  # The required-set is NOT empty, and that is the whole point. Deriving the
  # profile with `{}` meant no declared capability gap could ever mark itself
  # `required`, so none of them could ever clear `evidenceComplete` — the
  # architecture doc's "every uncertainty downgrades to mcIncomplete" was
  # stated but not wired. `InputEvidenceCapabilities` is the set whose absence
  # means an input channel is unobserved, so a backend missing one of them
  # cannot report `mcComplete` regardless of what the consumer asked for. A
  # consumer wanting a WIDER bar still calls `evaluateMonitorEvidence` with its
  # own set; this is the floor, not a ceiling.
  var profile = profileFromRecords(records, InputEvidenceCapabilities)
  if summary.eventLossCount != 0:
    profile.evidenceComplete = false
  result = MonitorDepFile(
    version: IomonVersion,
    producerVersion: IoMonDepfileProducer,
    backendFamily: profile.backendFamily,
    requiredFeatures: profile.requiredCapabilities,
    completeness: if profile.evidenceComplete and summary.eventLossCount == 0:
        mcComplete
      else:
        mcIncomplete,
    profile: profile,
    capabilityGaps: profile.gaps,
    summary: summary,
    observedInterest: scope.categories,
    observedInterestStated: scope.stated,
    observedInterestTokens: scope.tokens,
    # The evidence scope is read here and NOWHERE feeds `completeness`
    # above. A narrowed capture is an honest answer to a narrower question, not
    # a monitor failure, and `mcIncomplete` means the latter.
    observedEvidenceScope: evidence.scope,
    observedEvidenceScopeStated: evidence.stated,
    observedEvidenceScopeToken: evidence.token)
  result.records = move(records)

proc depFileFromRecords*(records: openArray[MonitorRecord]): MonitorDepFile =
  var owned = @records
  depFileFromOwnedRecords(move(owned))

proc encodeCanonical*(records: openArray[MonitorRecord]): seq[byte] =
  var ordered = @records
  ordered.sort(canonicalOrder)
  for i in 0 ..< ordered.len:
    ordered[i].seq = uint64(i + 1)

  var body: seq[byte] = @[]
  for record in ordered:
    body.add encodeFrame(record)

  result = @[]
  result.add IomonMagic.toBytes()
  result.writeU16Le(IomonVersion)
  result.writeU16Le(CanonicalFileKind)
  result.writeU64Le(uint64(ordered.len))
  result.writeU64Le(uint64(body.len))
  result.add body
  result.add IomonTrailerMagic.toBytes()
  result.writeU64Le(uint64(ordered.len))
  result.writeU64Le(checksum(body))

# --------------------------------------------------------------------------
# Publishing a depfile.
#
# A depfile path holds one run's depfile or nothing (docs/usage.md, "`io-mon
# run`"). A writer never opens the path itself: it writes a temporary file in
# the same directory and renames it onto the path only once the whole file is
# written and flushed, so a reader of the path sees the earlier file or the new
# one, whole, and never a torn mixture. A writer that fails before the rename
# removes its temporary file and leaves the path as it was.

var depFilePartialNonce: Atomic[uint64]
  ## Separates the temporary files of writers in one process, so two writes
  ## (to one path or to two in one directory) never share one.

proc c_fflush(f: File): cint {.importc: "fflush", header: "<stdio.h>".}
proc c_ferror(f: File): cint {.importc: "ferror", header: "<stdio.h>".}
proc c_fclose(f: File): cint {.importc: "fclose", header: "<stdio.h>".}

proc depFilePartialPath*(outputPath: string): string =
  ## The temporary file a write of ``outputPath`` goes to: in the same
  ## directory (a rename does not cross file systems), hidden, and named
  ## after the depfile, the process and a per-process counter, so it can be
  ## told apart from the depfile and from every other writer's.
  let (dir, name) = splitPath(outputPath)
  let nonce = depFilePartialNonce.fetchAdd(1'u64) + 1'u64
  dir / ("." & name & ".partial-" & $getCurrentProcessId() & "-" & $nonce)

proc openDepFilePartial(path: string; outp: var File): bool =
  ## Create ``path`` for writing only if nothing is there. Returns true when
  ## this call created it, false when the name is taken; any other failure
  ## raises `OSError`. On POSIX the create is exclusive (`O_CREAT | O_EXCL`,
  ## https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html),
  ## which also refuses a symbolic link at the name, so a write never lands in
  ## a file another writer made or a link points to. That holds across PID
  ## namespaces sharing one directory too, where two writers can have the same
  ## pid and so try the same name.
  when defined(posix):
    let fd = posix.open(path.cstring,
      posix.O_WRONLY or posix.O_CREAT or posix.O_EXCL or posix.O_CLOEXEC,
      posix.Mode(0o666))
    if fd < 0:
      if posix.errno == posix.EEXIST:
        return false
      raiseOSError(osLastError(), path)
    if not open(outp, FileHandle(fd), fmWrite):
      let err = osLastError()
      discard posix.close(fd)
      try: removeFile(path)
      except OSError: discard
      raiseOSError(err, path)
    true
  else:
    # Windows: a process id is not reused while its process lives, and the
    # counter separates the writers of one process, so a taken name belongs to
    # a temporary file that a writer which was killed left behind. It is
    # skipped, never written through.
    if fileExists(path):
      return false
    if not open(outp, path, fmWrite):
      raiseOSError(osLastError(), path)
    true

when defined(posix):
  proc leadsThroughSystemEntry(path: string): bool =
    ## Whether ``path``, or a link it leads through, is an entry of `/dev`,
    ## of `/dev/fd` or of `/proc`: `/dev/stdout`, `/proc/self/fd/3`, or a link
    ## of the caller's to one of them. Such a name stands for a descriptor or a
    ## device, whatever kind of file is behind it now: `/dev/stdout` leads to a
    ## regular file when the output is redirected to one. Directories below
    ## `/dev` that hold ordinary files, `/dev/shm` for one, do not count.
    ##
    ## Each link is read by itself and its directory resolved by the system, so
    ## a `..` after a linked directory means what it means to open(2).
    const MaxLinks = 40            # as Linux follows (path_resolution(7))
    var at = if path.isAbsolute: path else: getCurrentDir() & "/" & path
    for _ in 0 .. MaxLinks:
      let (dir, _) = splitPath(at)
      var real: string
      try:
        real = expandFilename(if dir.len == 0: "/" else: dir)
      except OSError:
        return false               # no such directory: nothing is there
      if real in ["/dev", "/dev/fd", "/proc"] or real.startsWith("/proc/"):
        return true
      if not symlinkExists(at):
        return false
      var target: string
      try:
        target = expandSymlink(at)
      except OSError:
        return false
      at = if target.isAbsolute: target else: real & "/" & target
    false

proc isSpecialDepFilePath(path: string): bool =
  ## Whether ``path`` is not io-mon's to remove or replace, but written to as
  ## it is: it leads to a device, a pipe or a socket, or through an entry of
  ## `/dev` or `/proc` (`leadsThroughSystemEntry`). A link is followed, as a
  ## write to it would be.
  when defined(posix):
    var st: posix.Stat
    if posix.stat(path.cstring, st) == 0 and
        not posix.S_ISREG(st.st_mode) and not posix.S_ISDIR(st.st_mode):
      return true
    leadsThroughSystemEntry(path)
  else:
    false

proc clearDepFilePath*(outputPath: string) =
  ## Remove whatever file is at ``outputPath``: the step `io-mon run` takes
  ## once its arguments are accepted, before it starts the command, so a run
  ## that fails at any later point leaves no depfile at the path, never an
  ## earlier run's. A missing file is not an error; a path that cannot be
  ## cleared (a directory, no permission) raises, and the run must not start.
  ## A path that is not io-mon's to remove (`isSpecialDepFilePath`) is left
  ## alone.
  if outputPath.len == 0 or isSpecialDepFilePath(outputPath):
    return
  try:
    removeFile(extendedPath(outputPath))
  except OSError as err:
    raiseEnvelopeError(eeMalformed, "cannot remove the earlier depfile at " &
      outputPath & ": " & err.msg)

proc writeCanonicalInPlace*(outputPath: string; records: var seq[MonitorRecord]) =
  ## Write the canonical iomon envelope without materializing the full body/file,
  ## and publish it at ``outputPath`` (see "Publishing a depfile" above).
  ##
  ## Large monitored builds can produce enough frames that `encodeCanonical`'s
  ## ordered copy + body buffer + final file buffer dominate the monitor process'
  ## RSS. The merge path already owns its record seq, so sort it in place, compute
  ## body length/checksum in one frame-at-a-time pass, then stream the envelope to
  ## disk in a second pass.
  records.sort(canonicalOrder)
  for i in 0 ..< records.len:
    records[i].seq = uint64(i + 1)

  var bodyLen = 0'u64
  var bodyChecksum = FnvOffset
  for record in records:
    let frame = encodeFrame(record)
    bodyLen += uint64(frame.len)
    bodyChecksum = checksumUpdate(bodyChecksum, frame)

  if outputPath.len == 0:
    raiseEnvelopeError(eeMalformed, "cannot open iomon depfile for write: " &
      "no path given")
  let direct = isSpecialDepFilePath(outputPath)
  var partial = ""
  var published = false
  try:
    var outp: File
    try:
      if direct:
        if not open(outp, outputPath, fmWrite):
          raiseOSError(osLastError(), outputPath)
      else:
        # A taken name (one a killed writer left, or another writer's) is
        # skipped for the next; 64 taken in a row is not a collision.
        for attempt in 0 ..< 64:
          let candidate = depFilePartialPath(outputPath)
          if openDepFilePartial(extendedPath(candidate), outp):
            partial = candidate
            break
    except OSError as err:
      raiseEnvelopeError(eeMalformed, "cannot open iomon depfile for write: " &
        outputPath & ": " & err.msg)
    if not direct and partial.len == 0:
      raiseEnvelopeError(eeMalformed, "cannot open iomon depfile for write: " &
        outputPath & ": every temporary name beside it is taken")
    try:
      var header: seq[byte] = @[]
      header.add IomonMagic.toBytes()
      header.writeU16Le(IomonVersion)
      header.writeU16Le(CanonicalFileKind)
      header.writeU64Le(uint64(records.len))
      header.writeU64Le(bodyLen)
      outp.writeBytes(header)

      for record in records:
        outp.writeBytes(encodeFrame(record))

      var trailer: seq[byte] = @[]
      trailer.add IomonTrailerMagic.toBytes()
      trailer.writeU64Le(uint64(records.len))
      trailer.writeU64Le(bodyChecksum)
      outp.writeBytes(trailer)
      # The stream's buffer is written here, not by `close`: `flushFile` and
      # `close` both discard the C library's error, so a write the file
      # system refused in the last buffer (a full disk, a file-size limit)
      # would otherwise go unnoticed and a truncated file would be renamed
      # into place as a complete one.
      if c_fflush(outp) != 0 or c_ferror(outp) != 0:
        raiseEnvelopeError(eeMalformed, "short write to iomon depfile: " &
          outputPath)
      # The close is checked too: a file system that writes back late (NFS,
      # a quota) can report the failure of an earlier write only here.
      let closed = c_fclose(outp)
      outp = nil
      if closed != 0:
        raiseEnvelopeError(eeMalformed, "short write to iomon depfile: " &
          outputPath)
    finally:
      if not outp.isNil:
        close(outp)
    if not direct:
      try:
        moveFile(extendedPath(partial), extendedPath(outputPath))
      except OSError as err:
        raiseEnvelopeError(eeMalformed, "cannot publish iomon depfile at " &
          outputPath & ": " & err.msg)
    published = true
  finally:
    if not published and partial.len > 0:
      try:
        removeFile(extendedPath(partial))
      except OSError:
        discard

proc writeCanonical*(outputPath: string; records: openArray[MonitorRecord]) =
  var owned = @records
  writeCanonicalInPlace(outputPath, owned)
