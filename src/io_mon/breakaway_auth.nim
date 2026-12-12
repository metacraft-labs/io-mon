## Breakaway report authentication: the pure half.
##
## A breakaway report is how a trusted daemon outside the monitored tree tells
## io-mon what it read for a monitored client. It counts only when the kernel
## says it was sent by a daemon the invoker named, identified before the
## monitored command started
## (docs/contributors/breakaway-report-authentication.md).
##
## This module holds everything about that decision that needs no system
## call: the names of the variables, the identities being compared, the
## parsing of a `/proc/<pid>/stat` line and of a version 2 report, and the
## acceptance rules of breakaway-report-authentication.md §5. The probes and
## the run's report socket, which do need the operating system, are in
## `io_mon/breakaway_socket`; the fold into the depfile is `mergeFragments`
## (`io_mon/writer`). Keeping the rules here lets them be tested on every
## platform with no daemon running.

import std/[sets, strutils]

const
  IoMonBreakawayDaemonsEnv* = "IO_MON_BREAKAWAY_DAEMONS"
    ## The trusted daemons' Unix-socket endpoints, colon-separated, each
    ## optionally pinned to the daemon's pid as `<path>@<pid>`, or to its pid
    ## and start time as `<path>@<pid>+<start>`. Read by the
    ## host from its own environment and removed from the monitored command's.
  IoMonBreakawayReportSocketEnv* = "IO_MON_BREAKAWAY_REPORT_SOCKET"
    ## Set by the host for the monitored command: the socket it serves for the
    ## run. Knowing it grants nothing.
  BreakawayReportMagicV2* = "io-mon-breakaway-report v2"
    ## Required first non-empty line of a report delivered over the socket.
  BreakawayReportMaxBytes* = 1024 * 1024
    ## The most the host reads from one report connection. A longer report is
    ## not a report: it is refused whole.
  BreakawayReportLossPrefix* = "breakaway-report "
    ## Prefix of every event loss the breakaway machinery adds, so a consumer
    ## can classify them together.

type
  DaemonEndpoint* = object
    ## One entry of `IO_MON_BREAKAWAY_DAEMONS`.
    path*: string
    pin*: uint64
      ## The daemon's pid as whatever started it knows it; 0 when unpinned.
    pinStartTime*: uint64
      ## The start time the pin names, in `DaemonIdentity.startTime`'s units;
      ## 0 when the pin names a pid only.

  DaemonIdentity* = object
    ## What the host recorded for one endpoint named in
    ## `IO_MON_BREAKAWAY_DAEMONS`, before the monitored command existed.
    endpoint*: string
    pin*: uint64
    trusted*: bool
      ## False when the endpoint could not be reached, its listener could not
      ## be identified, or the listener is not one the host may trust
      ## (`decideDaemonTrust`); such an entry never matches a sender.
    pid*: uint64
    uid*: int64
    startTime*: uint64
      ## Linux: field 22 of `/proc/<pid>/stat` (clock ticks since boot).
      ## macOS: `proc_pidinfo(PROC_PIDTBSDINFO)` start, in microseconds.
    failure*: string
      ## Why the endpoint is not trusted, for the diagnostics.

  SenderCredentials* = object
    ## The kernel's account of who sent a report: taken from the accepted
    ## connection, with the start time of that pid read at accept time.
    pid*: uint64
    uid*: int64
    startTime*: uint64

  ReportDelivery* = object
    ## One report read from the run's socket, with the credentials of the
    ## connection it came over.
    sender*: SenderCredentials
    bytes*: string

  BreakawayReportV2* = object
    run*: string
    client*: uint64
    daemon*: uint64
    nonce*: string
    reads*: seq[string]
    complete*: bool

  RecordedConnection* = object
    ## One `mrIpcConnect` record, reduced to what acceptance rule 4 reads.
    client*: uint64   ## the monitored process that connected (`osPid`)
    peer*: uint64     ## the kernel's peer pid (`childOsPid`)
    nonce*: string    ## the nonce the shim recorded for it, "" when none

  BreakawayVerdict* = object
    accepted*: bool
    reason*: string    ## why it was refused; "" when accepted
    daemon*: DaemonIdentity
    report*: BreakawayReportV2

proc parsePositive(digits: string): uint64 =
  ## `digits` as a number above 0, or 0 when it is empty, holds anything but
  ## the digits 0-9, is 0, or does not fit.
  if digits.len == 0 or not allCharsInSet(digits, {'0' .. '9'}):
    return 0
  try:
    uint64(parseBiggestUInt(digits))
  except ValueError:
    0

proc parseDaemonEndpoint*(entry: string): DaemonEndpoint =
  ## One entry: `<path>`, `<path>@<pid>` or `<path>@<pid>+<start>`. The pin is
  ## what follows the LAST '@'; within it, '+' separates the pid from the
  ## start time. Both must be all digits and above 0. When what follows the
  ## last '@' is anything else, there is no pin and the whole entry is the
  ## path (so a path containing '@' is written with a pin).
  let at = entry.rfind('@')
  if at <= 0:
    return DaemonEndpoint(path: entry)
  let pinText = entry[at + 1 .. ^1]
  let plus = pinText.find('+')
  let pidText = if plus < 0: pinText else: pinText[0 ..< plus]
  let pid = parsePositive(pidText)
  if pid == 0:
    return DaemonEndpoint(path: entry)
  if plus < 0:
    return DaemonEndpoint(path: entry[0 ..< at], pin: pid)
  let start = parsePositive(pinText[plus + 1 .. ^1])
  if start == 0:
    return DaemonEndpoint(path: entry)
  DaemonEndpoint(path: entry[0 ..< at], pin: pid, pinStartTime: start)

proc parseDaemonEndpoints*(value: string): seq[DaemonEndpoint] =
  ## `IO_MON_BREAKAWAY_DAEMONS` split on ':', each item one entry
  ## (`parseDaemonEndpoint`). Empty entries are dropped; the order and any
  ## repeats are kept (a repeat is probed twice and matches the same
  ## listener).
  for part in value.split(':'):
    if part.len > 0:
      result.add parseDaemonEndpoint(part)

proc parseProcStatusUidCaps*(status: string): tuple[known: bool; caps: uint64] =
  ## The union of the `CapEff`, `CapPrm`, `CapInh` and (when present) `CapAmb`
  ## masks of `/proc/self/status`: what the process may use now, make usable,
  ## or pass on to a program it runs, to start a process as another uid.
  ## `known` is false, and the caller must then assume the worst, when
  ## `CapEff`, `CapPrm` or `CapInh` is missing, or any of the four lines is
  ## not a hex mask.
  var seen: set[0 .. 2]
  result.known = true
  for line in status.splitLines():
    for i, key in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"]:
      if line.startsWith(key):
        let text = line[key.len .. ^1].strip()
        if text.len == 0 or text.len > 16 or
            not allCharsInSet(text, HexDigits):
          result.known = false
          continue
        try:
          result.caps = result.caps or uint64(parseHexInt(text))
        except ValueError:
          result.known = false
          continue
        if i < 3: seen.incl i
  if seen != {0, 1, 2}:
    result.known = false

const
  CapSetgidBit* = 6'u64   ## CAP_SETGID
  CapSetuidBit* = 7'u64   ## CAP_SETUID

func hostCanStartOtherUid*(uids: openArray[int64]; uidCaps: uint64;
                           capsKnown = true): bool =
  ## Can the host (or a process it starts) run something as another uid? True
  ## when any of `uids` (real, effective, saved) is 0, when `uidCaps`
  ## (`parseProcStatusUidCaps`) holds `CAP_SETUID` or `CAP_SETGID`, and when
  ## the capabilities could not be read (`capsKnown` false: fail closed).
  ## Such a host trusts no unpinned endpoint and no pid-only pin
  ## (breakaway-report-authentication.md §3).
  if not capsKnown:
    return true
  for uid in uids:
    if uid == 0:
      return true
  (uidCaps and (1'u64 shl CapSetuidBit)) != 0 or
    (uidCaps and (1'u64 shl CapSetgidBit)) != 0

func endpointPathTamperable*(known, isSymlink: bool; dirUid: int64;
                             dirMode: int; hostUid: int64): bool =
  ## Could a process of the host's uid have swapped the socket at an
  ## endpoint's path? True when the path is a symbolic link, when its
  ## directory belongs to the host's uid (its owner can always make it
  ## writable), or is writable by group or others, and when any of that
  ## could not be read (`known` false). An unpinned endpoint with such a path
  ## is not trusted (breakaway-report-authentication.md §3).
  not known or isSymlink or dirUid == hostUid or (dirMode and 0o022) != 0

proc decideDaemonTrust*(endpoint: DaemonEndpoint; listener: SenderCredentials;
                        hostUid: int64;
                        hostCanSwitchUid: bool;
                        endpointTamperable: bool): DaemonIdentity =
  ## breakaway-report-authentication.md §3: may the host trust `listener`,
  ## the process the kernel named for `endpoint` before the command started?
  ## A listener of pid 0 is one the probe could not identify, and a start time
  ## of 0 one whose start time it could not read.
  ##
  ## Pinned: only when the listener's pid is the pin, and its start time the
  ## pin's when the pin names one. Unpinned: only when the listener runs as
  ## another uid than the host AND the host cannot start processes as another
  ## uid (`hostCanSwitchUid`, `hostCanStartOtherUid`): a process of the host's
  ## own uid (an earlier build step's detached helper, or a daemon the build
  ## itself started on demand) could have put a same-uid listener there, and
  ## on a host that can switch uids, a listener of any uid.
  result.endpoint = endpoint.path
  result.pin = endpoint.pin
  if listener.pid == 0:
    result.failure = "the kernel named no listener"
    return
  if listener.startTime == 0:
    result.failure = "the listener's start time cannot be read"
    return
  result.pid = listener.pid
  result.uid = listener.uid
  result.startTime = listener.startTime
  if endpoint.pin != 0:
    if listener.pid != endpoint.pin:
      result.failure = "the listener is pid " & $listener.pid &
        ", not the pinned pid " & $endpoint.pin
      return
    if endpoint.pinStartTime != 0 and
        listener.startTime != endpoint.pinStartTime:
      result.failure = "the listener started at " & $listener.startTime &
        ", not at the pinned start time " & $endpoint.pinStartTime
      return
    if endpoint.pinStartTime == 0 and hostCanSwitchUid:
      result.failure = "the host can start processes as another uid, so " &
        "a pin must carry the daemon's start time (<path>@<pid>+<start>)"
      return
  elif hostCanSwitchUid:
    result.failure = "the host can start processes as another uid, so " &
      "only a pinned endpoint is trusted"
    return
  elif listener.uid == hostUid:
    result.failure = "the listener runs as the host's own uid " & $hostUid &
      " and the endpoint is not pinned to a pid"
    return
  elif endpointTamperable:
    result.failure = "the endpoint is not pinned and its path is a symbolic " &
      "link or in a directory the host's uid, group or others can change"
    return
  result.trusted = true

proc parseProcStatStartTime*(stat: string): uint64 =
  ## Field 22 (`starttime`) of one `/proc/<pid>/stat` line, or 0 when it
  ## cannot be read. The second field (`comm`) is the only one that may hold
  ## spaces or parentheses, so the fields are counted from the LAST ')'.
  let close = stat.rfind(')')
  if close < 0:
    return 0
  let rest = stat[close + 1 .. ^1].splitWhitespace()
  # rest[0] is field 3 (state), so field 22 is rest[19].
  if rest.len < 20:
    return 0
  try:
    result = uint64(parseBiggestUInt(rest[19]))
  except ValueError:
    result = 0

proc identitiesEqual*(sender: SenderCredentials;
                      daemon: DaemonIdentity): bool =
  ## Is `sender` the process the host identified as `daemon`? All three of
  ## pid, uid and start time must be known and equal: a pid alone could be a
  ## recycled one, and an untrusted endpoint matches nothing.
  daemon.trusted and daemon.pid != 0 and daemon.startTime != 0 and
    sender.pid == daemon.pid and sender.uid == daemon.uid and
    sender.startTime == daemon.startTime

proc matchTrustedDaemon*(sender: SenderCredentials;
                         trusted: openArray[DaemonIdentity]): int =
  ## The index of the trusted daemon `sender` is, or -1.
  for i, daemon in trusted:
    if identitiesEqual(sender, daemon):
      return i
  -1

proc parseBreakawayReportV2*(text: string;
                             report: var BreakawayReportV2): bool =
  ## Parse a version 2 report. The grammar is version 1's: one directive per
  ## line, `run`, `client`, `daemon` and `nonce` exactly once each, any number
  ## of `read <path>` (a path may hold spaces), and `complete` as the last
  ## non-empty line. `nonce` is required. Anything else, a repeated singleton
  ## or a line after `complete`, makes the whole report malformed.
  report = BreakawayReportV2()
  var sawHeader, sawRun, sawClient, sawDaemon, sawNonce = false
  for rawLine in text.splitLines():
    let line = rawLine.strip()
    if line.len == 0:
      continue
    if not sawHeader:
      # The header is compared verbatim, not stripped: a padded header is a
      # different header.
      if rawLine != BreakawayReportMagicV2:
        return false
      sawHeader = true
      continue
    if report.complete:
      return false
    if line == "complete":
      report.complete = true
      continue
    let toks = line.splitWhitespace()
    if toks.len < 2:
      return false
    if toks[0] == "read":
      let path = line["read".len .. ^1].strip()
      if path.len == 0:
        return false
      report.reads.add path
      continue
    if toks.len != 2:
      return false
    case toks[0]
    of "run":
      if sawRun: return false
      sawRun = true
      report.run = toks[1]
    of "nonce":
      if sawNonce: return false
      sawNonce = true
      report.nonce = toks[1]
    of "client", "daemon":
      var value: uint64
      try:
        value = uint64(parseBiggestUInt(toks[1]))
      except ValueError:
        return false
      if toks[0] == "client":
        if sawClient: return false
        sawClient = true
        report.client = value
      else:
        if sawDaemon: return false
        sawDaemon = true
        report.daemon = value
    else:
      return false
  sawHeader and sawRun and sawClient and sawDaemon and sawNonce and
    report.nonce.len > 0

proc judgeBreakawayDelivery*(delivery: ReportDelivery;
                             trusted: openArray[DaemonIdentity];
                             runId: string;
                             monitored: HashSet[uint64];
                             connections: openArray[RecordedConnection]):
    BreakawayVerdict =
  ## The acceptance rules of breakaway-report-authentication.md §5, in order.
  ## A refused report exempts nothing and folds nothing.
  # 1. It arrived from a connection whose kernel credentials are a trusted
  #    daemon's. Nothing else in the report can stand in for this.
  let idx = matchTrustedDaemon(delivery.sender, trusted)
  if idx < 0:
    result.reason = "sender pid=" & $delivery.sender.pid & " uid=" &
      $delivery.sender.uid & " is not a trusted daemon"
    return
  result.daemon = trusted[idx]
  if delivery.bytes.len > BreakawayReportMaxBytes:
    result.reason = "report larger than " & $BreakawayReportMaxBytes & " bytes"
    return
  if not parseBreakawayReportV2(delivery.bytes, result.report):
    result.reason = "malformed version 2 report"
    return
  # 2. It names the daemon it was authenticated as.
  if result.report.daemon != trusted[idx].pid:
    result.reason = "report names daemon " & $result.report.daemon &
      " but was sent by " & $trusted[idx].pid
    return
  # 3. It is this run's.
  if runId.len == 0 or result.report.run != runId:
    result.reason = "report is for another run"
    return
  # 4. Its client is monitored and made a recorded connection to this daemon
  #    that carries the report's nonce.
  if result.report.client == 0 or result.report.client notin monitored:
    result.reason = "client " & $result.report.client & " is not monitored"
    return
  var bound = false
  for c in connections:
    if c.client == result.report.client and c.peer == trusted[idx].pid and
        c.nonce.len > 0 and c.nonce == result.report.nonce:
      bound = true
      break
  if not bound:
    result.reason = "no recorded connection from client " &
      $result.report.client & " to daemon " & $trusted[idx].pid &
      " carries the report's nonce"
    return
  # 5. It claims completeness and accounts for at least one read.
  if not result.report.complete or result.report.reads.len == 0:
    result.reason = "report is not complete or lists no read"
    return
  result.accepted = true

func exemptConnectionKey*(client, peer: uint64; nonce: string): string =
  ## The key of the one connection an accepted report exempts.
  $client & ":" & $peer & ":" & nonce
