import std/[json, strutils]

import io_mon/capabilities
import io_mon/types
import io_mon/reader

proc recordKindName(record: MonitorRecord): string =
  case record.kind
  of mrProcessStart: "process-start"
  of mrProcessExec: "process-exec"
  of mrProcessSpawn: "process-spawn"
  of mrFileOpen: "file-open"
  of mrFileRead: "file-read"
  of mrPathProbe: "path-probe"
  of mrFileWrite: "file-write"
  of mrEventLoss: "event-loss"
  of mrDirectoryEnumerate: "directory-enumerate"
  of mrBackendProfile: "backend-profile"
  of mrCapabilityGap: "capability-gap"
  of mrIpcConnect: "ipc-connect"
  of mrLibraryLoad: "library-load"
  of mrEnvRead: "env-read"
  of mrSysctlRead: "sysctl-read"
  of mrNonDeterministic: "non-deterministic"
  of mrTimeRead: "time-read"
  of mrExternalContent: "external-content"
  of mrPathMutation: "path-mutation"
  of mrConnectAttempt: "connect-attempt"
  of mrParticipantElision: "participant-elision"

proc observationKindName(record: MonitorRecord): string =
  case record.observationKind
  of moProcessStart: "process-start"
  of moExecute: "execute"
  of moFileOpen: "file-open"
  of moFileRead: "file-read"
  of moPathProbe: "path-probe"
  of moFileWrite: "file-write"
  of moEventLoss: "event-loss"
  of moDirectoryEnumerate: "directory-enumerate"
  of moBackendProfile: "backend-profile"
  of moCapabilityGap: "capability-gap"
  of moIpcConnect: "ipc-connect"
  of moEnvRead: "env-read"
  of moSysctlRead: "sysctl-read"
  of moNonDeterministic: "non-deterministic"
  of moTimeRead: "time-read"
  of moExternalContent: "external-content"
  of moPathMutation: "path-mutation"
  of moConnectAttempt: "connect-attempt"
  of moParticipantElision: "participant-elision"

proc itemKindName(kind: FsSnoopStreamItemKind): string =
  case kind
  of fsiChildStdout: "child-stdout"
  of fsiChildStderr: "child-stderr"
  of fsiProcessStarted: "process-started"
  of fsiProcessExited: "process-exited"
  of fsiObservation: "observation"
  of fsiEventLoss: "event-loss"
  of fsiDiagnostic: "diagnostic"
  of fsiSummary: "summary"

proc summaryJson(summary: MonitorSummary): JsonNode =
  result = newJObject()
  result["recordCount"] = %summary.recordCount
  result["processCount"] = %summary.processCount
  result["observationCount"] = %summary.observationCount
  result["eventLossCount"] = %summary.eventLossCount

proc capabilitySetJson(capabilities: set[MonitorCapability]): JsonNode =
  result = newJArray()
  for capability in capabilities:
    result.add(%capabilityId(capability))

proc diagnosticJson(diagnostic: MonitorDiagnostic): JsonNode =
  result = newJObject()
  result["level"] = %($diagnostic.level)
  result["message"] = %diagnostic.message

proc capabilityGapJson(gap: MonitorCapabilityGap): JsonNode =
  result = newJObject()
  result["backendFamily"] = %backendFamilyId(gap.backendFamily)
  result["capability"] = %capabilityId(gap.capability)
  result["required"] = %gap.required
  # Whether the shortfall is on the INPUT side. `required` says only whether
  # the caller asked for the capability, so without this a consumer had to
  # read the English `reason` to tell an unobserved input from output-side
  # bookkeeping.
  result["inputChannel"] = %gap.inputChannel
  result["reason"] = %gap.reason

proc backendProfileJson(profile: MonitorBackendProfile): JsonNode =
  result = newJObject()
  result["profileName"] = %profile.profileName
  result["backendFamily"] = %backendFamilyId(profile.backendFamily)
  result["supportedCapabilities"] = capabilitySetJson(profile.supportedCapabilities)
  result["requiredCapabilities"] = capabilitySetJson(profile.requiredCapabilities)
  result["evidenceComplete"] = %profile.evidenceComplete
  var gaps = newJArray()
  for gap in profile.gaps:
    gaps.add capabilityGapJson(gap)
  result["gaps"] = gaps
  var diagnostics = newJArray()
  for diagnostic in profile.diagnostics:
    diagnostics.add diagnosticJson(diagnostic)
  result["diagnostics"] = diagnostics

proc recordJson*(record: MonitorRecord): JsonNode =
  ## Numbers keep the width they have in the file. A damaged file can hold any
  ## value there, and converting one that does not fit `int` is a Defect.
  result = newJObject()
  result["seq"] = %record.seq
  result["recordKind"] = %recordKindName(record)
  result["observationKind"] = %observationKindName(record)
  result["osPid"] = %record.osPid
  result["parentOsPid"] = %record.parentOsPid
  result["threadId"] = %record.threadId
  result["childOsPid"] = %record.childOsPid
  result["result"] = %record.result
  result["flags"] = %uint64(record.flags)
  result["probeResult"] = %($record.probeResult)
  result["path"] = %record.path
  result["detail"] = %record.detail

proc streamItemJson*(item: FsSnoopStreamItem): JsonNode =
  result = newJObject()
  result["kind"] = %itemKindName(item.kind)
  case item.kind
  of fsiSummary:
    result["summary"] = summaryJson(item.summary)
  of fsiDiagnostic:
    result["message"] = %item.diagnostic
  else:
    result["record"] = recordJson(item.record)

proc renderMonitorRecordText*(record: MonitorRecord): string =
  var parts = @[
    "#" & $record.seq,
    recordKindName(record),
    "pid=" & $record.osPid,
    "tid=" & $record.threadId
  ]
  if record.childOsPid != 0:
    parts.add("child=" & $record.childOsPid)
  if record.path.len > 0:
    parts.add("path=" & record.path)
  if record.probeResult != prUnknown:
    parts.add("probe=" & $record.probeResult)
  if record.result != 0:
    parts.add("result=" & $record.result)
  if record.detail.len > 0:
    parts.add("detail=" & record.detail)
  parts.join(" ")

proc renderMonitorStreamItemText*(item: FsSnoopStreamItem): string =
  case item.kind
  of fsiSummary:
    "summary records=" & $item.summary.recordCount &
      " processes=" & $item.summary.processCount &
      " observations=" & $item.summary.observationCount &
      " eventLoss=" & $item.summary.eventLossCount
  of fsiDiagnostic:
    "diagnostic " & item.diagnostic
  else:
    itemKindName(item.kind) & " " & renderMonitorRecordText(item.record)

proc renderMonitorStreamItemJsonl*(item: FsSnoopStreamItem): string =
  $streamItemJson(item)

proc renderMonitorDepFileText*(dep: MonitorDepFile): string =
  var lines: seq[string] = @[
    "iomon version=" & $dep.version &
      " records=" & $dep.summary.recordCount &
      " completeness=" & $dep.completeness
  ]
  for record in dep.records:
    lines.add(renderMonitorRecordText(record))
  lines.add("summary records=" & $dep.summary.recordCount &
    " processes=" & $dep.summary.processCount &
    " observations=" & $dep.summary.observationCount &
    " eventLoss=" & $dep.summary.eventLossCount)
  lines.join("\n")

proc renderMonitorDepFileJson*(dep: MonitorDepFile): string =
  var root = newJObject()
  root["format"] = %"iomon"
  root["version"] = %int(dep.version)
  root["producerVersion"] = %dep.producerVersion
  root["backendFamily"] = %backendFamilyId(dep.backendFamily)
  root["completeness"] = %($dep.completeness)
  root["backendProfile"] = backendProfileJson(dep.profile)
  var gaps = newJArray()
  for gap in dep.capabilityGaps:
    gaps.add capabilityGapJson(gap)
  root["capabilityGaps"] = gaps
  root["summary"] = summaryJson(dep.summary)
  var records = newJArray()
  for record in dep.records:
    records.add(recordJson(record))
  root["records"] = records
  $root

proc renderMonitorDepFile*(path, format: string): string =
  let dep = readMonitorDepFile(path)
  case format
  of "text":
    renderMonitorDepFileText(dep)
  of "json":
    renderMonitorDepFileJson(dep)
  else:
    raise newException(ValueError, "unsupported inspect format: " & format)
