## Actual Linux public monitor host inside an actual outer monitored process.
## Real nested data is published through pending/checked-close/rename handoff;
## dropping the handle must keep the parent loss marker, not forge completion.
import foreign_preload_isolation

import std/[os, osproc, sequtils, sets, strutils, unittest]
import io_mon
import ../helpers/[capture_control_fixtures, control_shell]

# Fixture paths/modes are inputs, not test-name filters. Run every named oracle.
disableParamFiltering()

var mode, reader, routeDriver, work: string
if paramCount() == 0:
  mode = "outer"
  work = captureFixtureDirectory()
  reader = compileCaptureDriver(work, "nested_child_reader.c")
  routeDriver = compileCaptureDriver(work, "explicit_child_capture_driver.c")
  activateCaptureFixtureShim()
elif paramCount() == 4 and paramStr(1).startsWith("inner-"):
  mode = paramStr(1)
  reader = absolutePath(paramStr(2))
  routeDriver = absolutePath(paramStr(3))
  work = absolutePath(paramStr(4))
else:
  raise newException(ValueError, "only actual nested-child fixture handoff accepts arguments")
let input = work / "nested-input.txt"
let output = work / "nested-output.txt"
if mode.startsWith("inner-"):
  var request: FsSnoopRequest
  request.command = @[reader, input, output]
  if mode == "inner-loss":
    request.command = @[routeDriver, "spawn", "partial", routeDriver, input]
  request.depFilePath = work / "inner.iomon"
  request.streamMode = fsoNone
  request.interest = {ecFileReads}
  if mode == "inner-bless":
    # A descendant that starts a monitor host of its own and asks it to bless
    # a daemon socket of its own for its root. The enclosing capture blesses
    # nothing, so the inner host must not either (io_mon/blessed_daemon
    # `hostPinContent`).
    let sock = getEnv("INNER_BLESS_SOCK")
    request.command = @[getEnv("INNER_BLESS_CLIENT"), sock, input]
    request.interest = FullInterest
    request.env = @[("REPRO_MONITOR_BLESSED_DAEMON", "endpoint=unix:" & sock &
      ";client=/nix/store/x-agent-harbor-cli/lib/libah_command_trace_shim.so")]
    discard runMonitored(request)
    quit(0)
  if mode == "inner-abandon":
    block:
      var handle = startMonitor(request)
      discard handle.rootPid
    quit(0)
  if mode == "inner-finish-failure":
    let parentFragments = getEnv("REPRO_MONITOR_FRAGMENT_DIR")
    doAssert parentFragments.len > 0
    var previous = initHashSet[string]()
    for kind, path in walkDir(parentFragments):
      previous.incl(path)
    var handle = startMonitor(request)
    var pending: seq[string] = @[]
    for kind, path in walkDir(parentFragments):
      if kind == pcFile and path notin previous and
          path.extractFilename.startsWith("nested-") and
          path.endsWith("-pending.iomon-frag"):
        pending.add(path)
    doAssert pending.len == 1
    doAssert not symlinkExists(pending[0])
    let pendingIdentity = getFileInfo(pending[0], followSymlink = false)
    let pendingBytes = readFile(pending[0])
    doAssert pendingIdentity.kind == pcFile and pendingBytes.len > 0
    let suffix = "-pending.iomon-frag"
    let blockedPublication = pending[0][0..<(pending[0].len - suffix.len)] & ".iomon-frag"
    createDir(blockedPublication)
    var refused = false
    try:
      discard finishMonitor(move(handle))
    except IOError, OSError:
      refused = true
    doAssert refused
    doAssert fileExists(pending[0]) and not symlinkExists(pending[0])
    let retainedIdentity = getFileInfo(pending[0], followSymlink = false)
    doAssert retainedIdentity.id == pendingIdentity.id
    doAssert retainedIdentity.permissions == pendingIdentity.permissions
    doAssert readFile(pending[0]) == pendingBytes
    quit(0)
  let observed = runMonitored(request)
  doAssert observed.exitCode == 0
  # A capture inside an enclosing one is never graded complete on its own:
  # its grade is the enclosing capture's (`NestedContingentLoss`).
  doAssert observed.completeness == mcIncomplete
  doAssert observed.records.anyIt(it.kind == mrEventLoss and
    it.detail == NestedContingentLoss)
  if mode != "inner-loss":
    doAssert observed.records.filterIt(it.kind == mrEventLoss).mapIt(
      it.detail) == @[NestedContingentLoss]
    doAssert observed.records.anyIt(it.kind == mrFileRead and it.path == input)
    doAssert not observed.records.anyIt(it.kind == mrFileWrite and it.path == output)
  quit(0)

if mode != "outer":
  raise newException(ValueError, "unknown mode")
writeFile(input, "genuine nested input\n")

proc onlySettingsLosses(observed: MonitorResult): bool =
  ## The capture has losses, and every one is that a process captured with
  ## settings this launcher did not issue.
  let losses = observed.records.filterIt(it.kind == mrEventLoss)
  losses.len > 0 and losses.allIt(it.detail.startsWith(
    "capture settings the launcher did not issue"))

suite "Linux actual cooperating nested capture":
  test "finished narrower inner capture supplies genuine full evidence to parent":
    var request: FsSnoopRequest
    request.command = @[getAppFilename(), "inner-finish", reader, routeDriver, work]
    request.depFilePath = work / "outer-complete.iomon"
    request.streamMode = fsoNone
    let observed = runMonitored(request)
    check observed.exitCode == 0
    check observed.records.anyIt(it.kind == mrFileRead and it.path == input)
    check observed.records.anyIt(it.kind == mrFileWrite and it.path == output)
    # The inner tree captured with the inner host's settings, which this
    # launcher did not issue, and nothing yet lets it verify the inner host:
    # that is the capture's one loss.
    check onlySettingsLosses(observed)
    check observed.completeness == mcIncomplete
  test "an honest inner host under a blessing on the file transport adds no loss":
    # The enclosing capture names a blessing (no process connects to it) and
    # runs on the file transport, so an inner host passes none down: it pins
    # `refused`, and its processes, which inherit the variable, stamp that
    # pin on their process starts. Those records are folded into the
    # enclosing capture. A pin read is not a blessing acted on, so they are
    # not graded (`blessingPinStampLossCount`), and the capture is complete.
    var request: FsSnoopRequest
    request.command = @[getAppFilename(), "inner-finish", reader, routeDriver, work]
    request.depFilePath = work / "outer-blessed-file.iomon"
    request.streamMode = fsoNone
    request.env = @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1"),
      ("REPRO_MONITOR_BLESSED_DAEMON", "endpoint=unix:" & work / "nobody.sock" &
        ";client=/nix/store/x-agent-harbor-cli/lib/libah_command_trace_shim.so")]
    let observed = runMonitored(request)
    checkpoint($observed.records.filterIt(it.kind == mrEventLoss or
      it.kind == mrProcessStart).mapIt(it.detail))
    check observed.exitCode == 0
    # Not vacuous: the inner processes did stamp the inner host's pin.
    check observed.records.anyIt(it.kind == mrProcessStart and
      "pin=" in it.detail)
    check not observed.records.anyIt(it.kind == mrEventLoss and
      BlessingPinLossDetail in it.detail)
    # As above: the inner host's settings are the capture's one loss.
    check onlySettingsLosses(observed)
    check observed.completeness == mcIncomplete
  for forged in [false, true]:
    test "an inner host cannot bless what the enclosing capture does not" &
        (if forged: ", even beside a pin forged with links" else: ""):
      # With `forged`, the outer root links the enclosing set's shards into
      # a directory of its own beside a pin it forged for the inner blessing,
      # and starts the inner host with REPRO_MONITOR_DEP_SHM naming the link:
      # the inner host judges the enclosing blessing by the enclosing set's
      # words, which the link reaches, so it still refuses.
      let tag = if forged: "-forged" else: ""
      let corpus = currentSourcePath().parentDir().parentDir().parentDir() /
        "research" / "adversarial-2026-06" / "adv_proctree"
      let daemonBin = work / "bless-daemon"
      let clientBin = work / "bless-client"
      for (src, bin) in [(corpus / "daemon.c", daemonBin),
                         (corpus / "client.c", clientBin)]:
        let built = execShellCmd(quoteShell(getEnv("CC", "cc")) & " " &
          quoteShell(src) & " -o " & quoteShell(bin))
        require built == 0
      let sock = work / ("bless" & tag & ".sock")
      let ready = work / ("bless" & tag & ".ready")
      removeFile(ready)
      let daemon = startProcess(daemonBin, args = @[sock, ready],
        options = {poStdErrToStdOut})
      for _ in 0 ..< 200:
        if fileExists(ready): break
        sleep(25)
      var request: FsSnoopRequest
      let inner = @[getAppFilename(), "inner-bless", reader, routeDriver, work]
      if forged:
        let own = work / "forged-outer"
        let innerValue = "endpoint=unix:" & sock &
          ";client=/nix/store/x-agent-harbor-cli/lib/libah_command_trace_shim.so"
        request.command = @[controlShell(), "-c",
          "mkdir -p " & quoteShell(own) & " && ln -s \"$(dirname " &
          "\"$REPRO_MONITOR_DEP_SHM\")\"/*.shard* " & quoteShell(own) &
          "/ && printf %s " & quoteShell("set:" & innerValue) & " > " &
          quoteShell(own / "blessed-daemon") & " && REPRO_MONITOR_DEP_SHM=" &
          quoteShell(own) & "/\"$(basename \"$REPRO_MONITOR_DEP_SHM\")\" exec " &
          inner.mapIt(quoteShell(it)).join(" ")]
      else:
        request.command = inner
      request.depFilePath = work / ("outer-bless" & tag & ".iomon")
      request.streamMode = fsoNone
      request.env = @[("INNER_BLESS_SOCK", sock), ("INNER_BLESS_CLIENT", clientBin),
        ("REPRO_MONITOR_BLESSED_DAEMON", "")]
      let observed = runMonitored(request)
      discard execShellCmd(quoteShell(clientBin) & " " & quoteShell(sock) &
        " __QUIT__")
      discard daemon.waitForExit()
      daemon.close()
      let connects = observed.records.filterIt(it.kind == mrIpcConnect)
      checkpoint($connects.mapIt(it.path & " | " & it.detail))
      # The inner client's connect reached the enclosing capture, unblessed.
      require connects.anyIt(it.path == sock)
      check not connects.anyIt("blessed=1" in it.detail)
      check observed.completeness == mcIncomplete
      # Not because of the C runtime of the tools the outer root ran.
      check observed.records.runtimeLosses.len == 0
  for nestedMode in ["inner-abandon", "inner-loss", "inner-finish-failure"]:
    test nestedMode & " remains incomplete in parent":
      var request: FsSnoopRequest
      request.command = @[getAppFilename(), nestedMode, reader, routeDriver, work]
      request.depFilePath = work / (nestedMode & "-parent.iomon")
      request.streamMode = fsoNone
      let observed = runMonitored(request)
      check observed.exitCode == 0
      check observed.completeness == mcIncomplete
      check observed.records.anyIt(it.kind == mrEventLoss)
      if nestedMode in ["inner-abandon", "inner-finish-failure"]:
        check observed.records.anyIt(it.kind == mrEventLoss and
          "nested monitor evidence handoff pending" in it.detail)
