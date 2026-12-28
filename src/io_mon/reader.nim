import std/[os, options, strutils]
from io_mon/paths import extendedPath

import io_mon/codec
import io_mon/types
import io_mon/encode

proc classifyEnvelopeError(err: ref EnvelopeError): MonitorDepFileReaderErrorKind =
  case err.kind
  of eeUnknownMagic:
    mrBadMagic
  of eeUnsupportedVersion:
    mrUnsupportedVersion
  of eeUnknownType:
    mrSemanticValidationFailed
  of eeMalformed:
    if err.msg.contains("truncated"):
      mrTruncated
    elif err.msg.contains("checksum"):
      mrChecksumMismatch
    else:
      mrSemanticValidationFailed

proc validateSequenceOrder(records: openArray[MonitorRecord]) =
  var expected = 1'u64
  for record in records:
    if record.seq != expected:
      raiseMonitorDepFileReaderError(mrRecordOrderInvalid,
        "iomon record sequence is not canonical")
    inc expected

type IomonBody = object
  ## A depfile whose envelope has been checked: `bytes[first ..< past]` holds
  ## the record frames.
  version: uint16
  recordCount: uint64
  first, past: int

proc checkEnvelope(bytes: openArray[byte];
                   options: MonitorDepFileReaderOptions): IomonBody =
  ## Everything both readers check before the first record: magic, version,
  ## record limit, body length, trailer and checksum.
  if bytes.len < 44:
    raiseMonitorDepFileReaderError(mrTruncated, "iomon file is too short")
  if fromBytes(bytes.toOpenArray(0, 3)) != IomonMagic:
    raiseMonitorDepFileReaderError(mrBadMagic, "unknown iomon magic")

  var pos = 4
  result.version = readU16Le(bytes, pos)
  if not iomonVersionReadable(result.version):
    raiseMonitorDepFileReaderError(mrUnsupportedVersion, "unsupported iomon version")
  discard readU16Le(bytes, pos)
  result.recordCount = readU64Le(bytes, pos)
  let declaredBodyLen = readU64Le(bytes, pos)
  if result.recordCount > options.maxObservationCount:
    raiseMonitorDepFileReaderError(mrRecordLimitExceeded,
      "iomon record count exceeds configured limit")
  # The file is at least 44 bytes, so what is left for the body is >= 0. The
  # declared length is compared as the unsigned value it is, never converted
  # to `int`: from 2^63 on that is a `RangeDefect` (see `lengthFits`).
  let available = bytes.len - pos - 20
  if declaredBodyLen != uint64(available):
    raiseMonitorDepFileReaderError(mrTruncated,
      "iomon body length/trailer mismatch")

  result.first = pos
  result.past = pos + available
  pos = result.past
  if fromBytes(bytes.toOpenArray(pos, pos + 3)) != IomonTrailerMagic:
    raiseMonitorDepFileReaderError(mrTruncated, "missing iomon trailer")
  pos += 4
  let trailerCount = readU64Le(bytes, pos)
  let trailerChecksum = readU64Le(bytes, pos)
  if trailerCount != result.recordCount:
    raiseMonitorDepFileReaderError(mrSemanticValidationFailed,
      "iomon record count mismatch")
  if options.requireTrailerChecksum:
    let bodyChecksum =
      if available == 0: checksum(newSeq[byte]())
      else: checksum(bytes.toOpenArray(result.first, result.past - 1))
    if trailerChecksum != bodyChecksum:
      raiseMonitorDepFileReaderError(mrChecksumMismatch, "iomon checksum mismatch")

proc decodeMonitorDepFile(bytes: openArray[byte];
                          options: MonitorDepFileReaderOptions): MonitorDepFile =
  let body = checkEnvelope(bytes, options)
  var records: seq[MonitorRecord]
  try:
    if body.first == body.past:
      records = @[]
    else:
      records = decodeFrames(bytes.toOpenArray(body.first, body.past - 1))
  except EnvelopeError as err:
    raiseMonitorDepFileReaderError(classifyEnvelopeError(err), err.msg)
  if uint64(records.len) != body.recordCount:
    raiseMonitorDepFileReaderError(mrSemanticValidationFailed,
      "iomon frame count mismatch")
  validateSequenceOrder(records)

  result = depFileFromOwnedRecords(move(records))
  result.version = body.version

proc readMonitorDepFile*(path: string;
                         options: MonitorDepFileReaderOptions): MonitorDepFile =
  if not fileExists(extendedPath(path)):
    raiseMonitorDepFileReaderError(mrMissingFile,
      "iomon file does not exist: " & path)
  decodeMonitorDepFile(readFile(extendedPath(path)).toBytes(), options)

proc readMonitorDepFile*(path: string): MonitorDepFile =
  readMonitorDepFile(path, defaultMonitorDepFileReaderOptions())

proc tryReadMonitorDepFile*(path: string;
                            options: MonitorDepFileReaderOptions):
                            MonitorDepFileReaderResult =
  try:
    result.depFile = some(readMonitorDepFile(path, options))
  except MonitorDepFileReaderError as err:
    result.depFile = none(MonitorDepFile)
    result.diagnostics.add MonitorDiagnostic(level: mdlError, message: err.msg)

iterator streamMonitorDepFile*(path: string;
                               options: MonitorDepFileReaderOptions):
                               FsSnoopStreamItem =
  let dep = readMonitorDepFile(path, options)
  for record in dep.records:
    case record.kind
    of mrProcessStart:
      yield FsSnoopStreamItem(kind: fsiProcessStarted, record: record)
    of mrProcessExec, mrProcessSpawn:
      yield FsSnoopStreamItem(kind: fsiObservation, record: record)
    of mrEventLoss:
      yield FsSnoopStreamItem(kind: fsiEventLoss, record: record)
    else:
      if record.observationKind == moEventLoss:
        yield FsSnoopStreamItem(kind: fsiEventLoss, record: record)
      else:
        yield FsSnoopStreamItem(kind: fsiObservation, record: record)
  yield FsSnoopStreamItem(kind: fsiSummary, summary: dep.summary)

iterator streamMonitorDepFile*(path: string): FsSnoopStreamItem =
  for item in streamMonitorDepFile(path, defaultMonitorDepFileReaderOptions()):
    yield item

iterator streamMonitorDepFileRecords*(path: string;
                                      options: MonitorDepFileReaderOptions):
                                      MonitorRecord =
  ## Decode a depfile ONE record per frame, yielding each without ever building
  ## the full `seq[MonitorRecord]`.
  ##
  ## This is the memory-frugal read for a consumer that folds each record into a
  ## reduction (path sets + completeness) and keeps nothing else. A large
  ## provider depfile touches many source/toolchain files, and
  ## `readMonitorDepFile` (and `streamMonitorDepFile`, which is built on it)
  ## retains every decoded record — each with its own `path`/`detail` strings —
  ## at once. This walks the frames and hands the caller one record at a time, so
  ## only the raw file bytes plus a single record are live.
  ##
  ## Validation is identical to `readMonitorDepFile` — magic, version,
  ## count/length, trailer magic, record-count agreement, body checksum, and
  ## canonical (1..N) sequence order — and is performed up front (checksum,
  ## counts) and per frame (sequence order, frame bounds). The ONLY difference
  ## from the materializing readers is that the records are not accumulated. A
  ## consumer that breaks early skips the terminal `decoded == headerCount`
  ## agreement check, exactly as with any partial iteration.
  if not fileExists(extendedPath(path)):
    raiseMonitorDepFileReaderError(mrMissingFile, "iomon file does not exist: " & path)
  let bytes = readFile(extendedPath(path)).toBytes()
  let body = checkEnvelope(bytes, options)
  var framePos = body.first
  var expectedSeq = 1'u64
  var decoded = 0'u64
  while framePos < body.past:
    var payloadPos = framePos
    var record: MonitorRecord
    try:
      # Bounded by the body, so that a cut prefix is not completed from the
      # trailer.
      let declared = readU32Le(bytes.toOpenArray(0, body.past - 1), payloadPos)
      if declared == 0 or not lengthFits(declared, body.past - payloadPos):
        raiseEnvelopeError(eeMalformed, "truncated iomon record frame")
      framePos = payloadPos + int(declared)
      record = decodeRecordPayload(bytes.toOpenArray(payloadPos, framePos - 1))
    except EnvelopeError as err:
      raiseMonitorDepFileReaderError(classifyEnvelopeError(err), err.msg)
    if record.seq != expectedSeq:
      raiseMonitorDepFileReaderError(mrRecordOrderInvalid,
        "iomon record sequence is not canonical")
    inc expectedSeq
    inc decoded
    yield record
  if decoded != body.recordCount:
    raiseMonitorDepFileReaderError(mrSemanticValidationFailed,
      "iomon frame count mismatch")

iterator streamMonitorDepFileRecords*(path: string): MonitorRecord =
  for record in streamMonitorDepFileRecords(path,
      defaultMonitorDepFileReaderOptions()):
    yield record
