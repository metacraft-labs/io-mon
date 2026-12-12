## The launcher's settings for one monitored run, as one file (SEC-742).
##
## The capture settings (where records go, what is captured, which images are
## exempt from raw-syscall coverage) are written by the launcher into a file it
## creates, mode 0400, in the run's fragment directory before the tree starts
## (`MonitorSettingsFileName`), and named to the tree by one variable
## (`MonitorSettingsEnv`). The shim reads them at its earliest point and they
## take precedence over the per-setting `REPRO_MONITOR_*` variables, which the
## launcher still sets as the fallback for a launcher that writes no file.
##
## What makes the settings hold is the CONSUMER's check, not the file: every
## process reports the digest of the settings it used in its process-start
## record (`SettingsToken`), and when the launcher issued a file, the merge
## grades any process whose digest differs from the launcher's own copy, or
## that reports none or an invalid file, as event loss. The file's mode, owner
## and digest line only let a shim fail early with a clear reason.
##
## Format (version 1): ASCII lines `key value`, each ended by '\n'; the value is
## everything after the first space, verbatim. The first line is
## `io-mon-settings 1`, the last `digest <sha256 hex of every byte before
## that line>`. Every key is known; every key but `exempt-image` appears at
## most once. A value never contains '\n' or NUL: the launcher refuses such a
## value instead of escaping it.

import std/strutils
import io_mon/sha256

const
  MonitorSettingsFileName* = "monitor-settings"
  MonitorSettingsEnv* = "REPRO_MONITOR_SETTINGS"
    ## The one variable that names the file to the tree.
  SettingsToken* = "settings"
    ## The process-start detail token: `settings=<digest>`, `settings=none`
    ## (no file was named) or `settings=invalid` (named but not usable).
  SettingsNone* = "none"
  SettingsInvalid* = "invalid"
  NestedAnnounceSymbol* = "repro_monitor_shim_announce_nested"
    ## The shim export a launcher calls, before it spawns a tree of its own
    ## inside a monitored run, to announce that tree's settings digest. It
    ## is accepted only in a verified launcher (`launcherImages`), and every
    ## later spawn record the announcing thread makes carries
    ## `nested=<digest>` of its most recent announcement.
  NestedToken* = "nested"
  LauncherToken* = "launcher"
    ## `launcher=verified` in the process-start of a verified launcher.
  MonitorSettingsMagic = "io-mon-settings 1"

type
  ExemptImageEntry* = object
    major*, minor*: uint32
    inode*: uint64
    buildIdHex*: string
    path*: string

  MonitorSettings* = object
    runId*: string
    fragmentDir*: string
    output*: string
    interest*: string            ## the shim's interest tokens
    evidence*: string            ## `full` or `reads-only`
    collectionEvidence*: string  ## "" or `full:<runId>`
    depShm*: string
    appId*: string
    shimLib*: string
    shimIdentity*: string
      ## `<dev major> <dev minor> <inode> <id>` of the shim file the
      ## launcher preloads, `<id>` its GNU build-id or, for a file without
      ## one, `c<ctime sec>.<ctime nsec>z<size>`: a shim whose own image is
      ## another file reports the settings invalid, so a path string never
      ## stands for the shim.
    siteTables*: string
    exemptImages*: seq[ExemptImageEntry]
    monitorShims*: seq[ExemptImageEntry]
      ## Other io-mon shim files that may be loaded in this tree, by
      ## identity: the shim of the run that encloses this one, when the
      ## launcher itself runs under a monitor. Like this run's own shim
      ## (`shimIdentity`), no raw-syscall scan patches them: their raw system
      ## calls are the monitor's own, not the program's.
    launcherImages*: seq[ExemptImageEntry]
      ## The io-mon launcher executables that may host a nested capture in
      ## this run, by CONTENT: the identity field is `s<size>-<sha256 of the
      ## file's bytes>` (device and inode are informational), so any copy of a
      ## listed launcher verifies and a file with other bytes never does. Only
      ## a process running one of them (its executable as the kernel maps it,
      ## /proc/self/exe), with no preload but the shim, may announce a nested
      ## capture's settings (`NestedAnnounceSymbol`). The launcher lists its
      ## own executable and `FsSnoopRequest.nestedLaunchers`.

  SettingsParse* = object
    ok*: bool
    settings*: MonitorSettings
    digest*: string      ## the sha256 of the bytes before the digest line
    error*: string

proc hexDigest(data: string): string =
  const digits = "0123456789abcdef"
  for b in sha256(data):
    result.add digits[int(b shr 4)]
    result.add digits[int(b and 15)]

proc checkValue(key, value: string) =
  if '\n' in value or '\0' in value:
    raise newException(ValueError,
      "monitor setting " & key & " contains a newline or NUL: " & value.escape)

proc encodeMonitorSettings*(s: MonitorSettings): tuple[text, digest: string] =
  ## The file's text and its digest. Raises ValueError for a value that the
  ## format cannot carry (a newline or NUL).
  var body = MonitorSettingsMagic & "\n"
  proc add(key, value: string) =
    checkValue(key, value)
    body.add key & " " & value & "\n"
  add("run-id", s.runId)
  add("fragment-dir", s.fragmentDir)
  add("output", s.output)
  add("interest", s.interest)
  add("evidence", s.evidence)
  add("collection-evidence", s.collectionEvidence)
  add("dep-shm", s.depShm)
  add("app-id", s.appId)
  add("shim-lib", s.shimLib)
  if s.shimIdentity.len > 0:
    add("shim-identity", s.shimIdentity)
  add("site-tables", s.siteTables)
  for (key, list) in [("launcher-image", s.launcherImages),
                      ("monitor-shim", s.monitorShims)]:
    for e in list:
      if ' ' in e.buildIdHex or e.buildIdHex.len == 0:
        raise newException(ValueError, key & " without an identity: " & e.path)
      add(key, $e.major & " " & $e.minor & " " & $e.inode & " " &
        e.buildIdHex & " " & e.path)
  for e in s.exemptImages:
    if ' ' in e.buildIdHex or e.buildIdHex.len == 0:
      raise newException(ValueError, "exempt image without a build-id: " &
        e.path)
    add("exempt-image", $e.major & " " & $e.minor & " " & $e.inode & " " &
      e.buildIdHex & " " & e.path)
  let digest = hexDigest(body)
  (body & "digest " & digest & "\n", digest)

proc parseMonitorSettings*(text: string): SettingsParse =
  ## Parse a settings file's text. `digest` is computed here from the bytes
  ## before the digest line; the line itself must match it (an accident
  ## check only: the consumer's comparison with its own copy is the control).
  proc fail(why: string): SettingsParse =
    SettingsParse(ok: false, error: why)
  let at = text.rfind("\ndigest ")
  if at < 0 or not text.endsWith("\n"):
    return fail("no digest line")
  let body = text[0 .. at]
  let stated = text[at + "\ndigest ".len .. ^2]
  let digest = hexDigest(body)
  if stated != digest:
    return fail("digest line does not match the contents")
  let lines = body[0 .. ^2].split('\n')
  if lines.len == 0 or lines[0] != MonitorSettingsMagic:
    return fail("not an io-mon settings file of version 1")
  var seen: seq[string]
  var s: MonitorSettings
  for line in lines[1 .. ^1]:
    let space = line.find(' ')
    if space <= 0:
      return fail("malformed line: " & line.escape)
    let key = line[0 ..< space]
    let value = line[space + 1 .. ^1]
    if key notin ["exempt-image", "launcher-image", "monitor-shim"]:
      if key in seen:
        return fail("duplicate key: " & key)
      seen.add key
    case key
    of "run-id": s.runId = value
    of "fragment-dir": s.fragmentDir = value
    of "output": s.output = value
    of "interest": s.interest = value
    of "evidence": s.evidence = value
    of "collection-evidence": s.collectionEvidence = value
    of "dep-shm": s.depShm = value
    of "app-id": s.appId = value
    of "shim-lib": s.shimLib = value
    of "shim-identity": s.shimIdentity = value
    of "site-tables": s.siteTables = value
    of "exempt-image", "launcher-image", "monitor-shim":
      let f = value.split(' ', 4)
      if f.len != 5:
        return fail("malformed " & key & ": " & value.escape)
      var entry: ExemptImageEntry
      try:
        entry = ExemptImageEntry(
          major: uint32(parseUInt(f[0])), minor: uint32(parseUInt(f[1])),
          inode: uint64(parseBiggestUInt(f[2])), buildIdHex: f[3], path: f[4])
      except ValueError:
        return fail("malformed " & key & ": " & value.escape)
      if key == "exempt-image": s.exemptImages.add entry
      elif key == "launcher-image": s.launcherImages.add entry
      else: s.monitorShims.add entry
    else:
      return fail("unknown key: " & key)
  SettingsParse(ok: true, settings: s, digest: digest)
