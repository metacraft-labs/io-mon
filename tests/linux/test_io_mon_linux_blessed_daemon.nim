## test_io_mon_linux_blessed_daemon — the one daemon an agent harness names
## in `REPRO_MONITOR_BLESSED_DAEMON` is not an out-of-tree IPC loss on Linux,
## and nothing else is excused.
##
## WHY. An agent harness (Agent Harbor) injects a tracer into every process of
## a build action, and the tracer talks to the harness's daemon over one Unix
## socket. A connect to a daemon outside the monitored tree is a monitor loss,
## so under such a harness no action was ever published. The harness names its
## endpoint, and the shim, inside the monitored process, blesses a connect to
## exactly that endpoint when its identity holds: the dialled path matches
## byte for byte, it is a socket and not a symlink, it is owned by the
## process's uid, and the peer's uid (`SO_PEERCRED`) is that uid too. The
## macOS shim does the same with `getpeereid`
## (tests/macos/test_io_mon_macos_blessed_daemon.nim); this is the Linux side.
##
## WHAT IS GRADED, on the real shim against a real daemon outside the tree:
##   * named, intact: the connect carries `blessed=1` and the capture has no
##     IPC loss (`mcComplete`);
##   * the same client with the variable unset: the loss, as before;
##   * the variable names another endpoint: the loss;
##   * the variable does not parse: `blessed=refused` and the loss;
##   * the client reaches the real socket through a symlink the variable
##     names: the identity check refuses it, and the loss stands;
##   * a blessed connect and an unblessed one in the same action: the blessed
##     one does not excuse the other.
##
## No mocks: the daemon, socket, client, compiler and shim are all real. The
## daemon is the adversarial corpus's `daemon.c`, started outside the shim.
## Linux-only; a no-op pass elsewhere.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

when defined(linux):
  import io_mon
  import io_mon/blessed_daemon
  from build_test_shim import buildPrivateLinuxShim,
    buildPrivateLinuxShimWithFlags

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  corpus = repoRoot / "research" / "adversarial-2026-06" / "adv_proctree"
  testRunId = "io-mon-linux-blessed-daemon-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"
  SomeClient = "/nix/store/x-agent-harbor-cli/lib/libah_command_trace_shim.so"

when defined(linux):
  proc cc(src, bin: string) =
    let (output, code) = execCmdEx(quoteShell(getEnv("CC", "cc")) & " " &
      quoteShell(src) & " -o " & quoteShell(bin))
    doAssert code == 0, "cc failed (" & src & "): " & output

  proc waitForFile(path: string; expectedPid: int): bool =
    for _ in 0 ..< 200:
      if fileExists(path) and readFile(path).strip() == $expectedPid:
        return true
      sleep(25)
    false

  proc cleanEnv(): StringTableRef =
    ## This process's environment without a harness's own tracer: run in an
    ## Agent Harbor session, `LD_PRELOAD` carries the harness's shim and the
    ## `AH_*` variables name its socket, and that shim would connect to its
    ## daemon from every process here, one more out-of-tree peer in every
    ## case and not this test's subject.
    result = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      if not k.startsWith("AH_"):
        result[k] = v
    result.del("LD_PRELOAD")
    result.del(BlessedVar)

  proc startDaemon(daemonBin, sock, ready: string): Process =
    removeFile(ready)
    result = startProcess(daemonBin, args = @[sock, ready], env = cleanEnv(),
      options = {poStdErrToStdOut})
    doAssert waitForFile(ready, result.processID), "daemon did not start"

  proc stopDaemon(daemon: Process; clientBin, sock: string) =
    discard execCmdEx(quoteShell(clientBin) & " " & quoteShell(sock) &
      " __QUIT__")
    discard daemon.waitForExit()
    daemon.close()

  proc runUnderShim(shim, frag: string; blessed: string;
                    cmd: seq[string]): MonitorDepFile =
    createDir(frag)
    # What the monitor host does before it spawns the root: pin the root's
    # blessing in the fragment directory (io_mon/blessed_daemon).
    doAssert writeBlessedPin(frag, blessed)
    let env = cleanEnv()
    env["LD_PRELOAD"] = shim
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frag
    env["REPRO_MONITOR_SESSION"] = testRunId
    if blessed.len > 0:
      env[BlessedVar] = blessed
    let p = startProcess(cmd[0], args = cmd[1 .. ^1], env = env,
      options = {poStdErrToStdOut})
    let outText = p.outputStream.readAll()
    let code = p.waitForExit()
    p.close()
    checkpoint("under the shim: " & outText)
    doAssert code == 0, "the command under the shim should exit 0"
    mergeFragments(frag, frag & ".iomon", currentRunId = testRunId)

  proc captureClient(shim, clientBin, sock, connectPath, input, frag: string;
                     blessed: string; daemonBin: string): MonitorDepFile =
    ## Start the daemon outside the shim on `sock`, run the client under the
    ## shim against `connectPath` with `blessed` as the variable ("" = unset),
    ## stop the daemon, and merge the capture.
    let daemon = startDaemon(daemonBin, sock, frag & ".ready")
    result = runUnderShim(shim, frag, blessed,
      @[clientBin, connectPath, input])
    stopDaemon(daemon, clientBin, sock)

  proc connectDetails(dep: MonitorDepFile): seq[string] =
    for r in dep.records:
      if r.kind == mrIpcConnect:
        result.add(r.path & " | " & r.detail)

suite "the blessed daemon connection on Linux":
  when defined(linux):
    # The blessing is refused by the production shim until the pin can be
    # trusted on every transport (see the shim); the machinery it governs
    # is tested with the test build that trusts a pin on the file transport.
    let shim = buildPrivateLinuxShimWithFlags(repoRoot,
      ["-d:ioMonTrustBlessedPinOnFileTransport"])
    # Short: an AF_UNIX path is capped at 108 bytes on Linux.
    let work = "/tmp" / ("iomlb-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    let daemonBin = work / "daemon"
    let clientBin = work / "client"
    cc(corpus / "daemon.c", daemonBin)
    cc(corpus / "client.c", clientBin)
    let input = work / "input.txt"
    writeFile(input, "served-by-the-daemon\n")

    test "a connect to the named endpoint, identity intact, is no loss":
      let sock = work / "a.sock"
      let dep = captureClient(shim, clientBin, sock, sock, input, work / "fa",
        "endpoint=unix:" & sock & ";client=" & SomeClient, daemonBin)
      let connects = connectDetails(dep)
      checkpoint($connects)
      require connects.len >= 1
      check connects.anyIt("blessed=1" in it)
      check unmonitoredSubtreeLossCount(dep.records) == 0
      check dep.completeness == mcComplete
      # The identity check's own lstat is muted: no probe of the socket.
      check not dep.records.anyIt(it.kind == mrPathProbe and it.path == sock)

    test "the same client with the variable unset is still a loss":
      let sock = work / "b.sock"
      let dep = captureClient(shim, clientBin, sock, sock, input, work / "fb",
        "", daemonBin)
      checkpoint($connectDetails(dep))
      check not connectDetails(dep).anyIt("blessed=" in it)
      check unmonitoredSubtreeLossCount(dep.records) == 1
      check dep.completeness == mcIncomplete

    test "a variable naming another endpoint excuses nothing":
      let sock = work / "c.sock"
      let dep = captureClient(shim, clientBin, sock, sock, input, work / "fc",
        "endpoint=unix:" & work / "other.sock" & ";client=" & SomeClient,
        daemonBin)
      checkpoint($connectDetails(dep))
      check not connectDetails(dep).anyIt("blessed=1" in it)
      check unmonitoredSubtreeLossCount(dep.records) == 1

    test "a variable that does not parse is refused and excuses nothing":
      let sock = work / "d.sock"
      let dep = captureClient(shim, clientBin, sock, sock, input, work / "fd",
        "endpoint=unix:" & sock, daemonBin) # no client: refused whole
      checkpoint($connectDetails(dep))
      check connectDetails(dep).anyIt("blessed=refused" in it)
      check unmonitoredSubtreeLossCount(dep.records) == 1

    test "the named path reached through a symlink fails the identity check":
      let sock = work / "e.sock"
      let link = work / "e-link.sock"
      removeFile(link)
      createSymlink(sock, link)
      let dep = captureClient(shim, clientBin, sock, link, input, work / "fe",
        "endpoint=unix:" & link & ";client=" & SomeClient, daemonBin)
      checkpoint($connectDetails(dep))
      check connectDetails(dep).anyIt("blessed=refused" in it)
      check unmonitoredSubtreeLossCount(dep.records) == 1

    test "a blessed connect does not excuse another daemon in the same action":
      let blessedSock = work / "g.sock"
      let otherSock = work / "h.sock"
      let blessedDaemon = startDaemon(daemonBin, blessedSock, work / "g.ready")
      let otherDaemon = startDaemon(daemonBin, otherSock, work / "h.ready")
      let script = quoteShell(clientBin) & " " & quoteShell(blessedSock) &
        " " & quoteShell(input) & " && " & quoteShell(clientBin) & " " &
        quoteShell(otherSock) & " " & quoteShell(input)
      let dep = runUnderShim(shim, work / "fg",
        "endpoint=unix:" & blessedSock & ";client=" & SomeClient,
        @["/bin/sh", "-c", script])
      stopDaemon(blessedDaemon, clientBin, blessedSock)
      stopDaemon(otherDaemon, clientBin, otherSock)
      let connects = connectDetails(dep)
      checkpoint($connects)
      check connects.anyIt(it.startsWith(blessedSock) and "blessed=1" in it)
      check connects.anyIt(it.startsWith(otherSock) and "blessed=" notin it)
      check unmonitoredSubtreeLossCount(dep.records) == 1
      check dep.completeness == mcIncomplete

    test "a child that re-points the variable is not blessed (the root's value wins)":
      # A build step can set the variable for its own children, naming a
      # socket it reaches as the same uid: the identity checks would pass.
      # The root (this shell) is blessed for one endpoint; its child names
      # another, a daemon of its own. The child's blessing is not the
      # root's, so its connect stays a loss, refused by name, and its
      # process start says the blessing diverged.
      let rootSock = work / "r.sock"
      let ownSock = work / "o.sock"
      let ownDaemon = startDaemon(daemonBin, ownSock, work / "o.ready")
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      let script = BlessedVar & "=" & quoteShell(childValue) & " " &
        quoteShell(clientBin) & " " & quoteShell(ownSock) & " " &
        quoteShell(input)
      let dep = runUnderShim(shim, work / "fr",
        "endpoint=unix:" & rootSock & ";client=" & SomeClient,
        @["/bin/sh", "-c", script])
      stopDaemon(ownDaemon, clientBin, ownSock)
      let connects = connectDetails(dep)
      checkpoint($connects)
      check connects.anyIt(it.startsWith(ownSock) and "blessed=refused" in it)
      check not connects.anyIt("blessed=1" in it)
      check unmonitoredSubtreeLossCount(dep.records) == 1
      check dep.records.anyIt(it.kind == mrProcessStart and
        "blessed=diverged" in it.detail)
      # The root itself matched its own pin.
      check dep.records.anyIt(it.kind == mrProcessStart and
        "blessed=" notin it.detail)

    template redirectCase(tag: string; forgePin: bool) =
      ## Through the monitor host (`runMonitored`), so the records travel the
      ## way they do in a build: the shared-memory set the host names. The
      ## child points REPRO_MONITOR_FRAGMENT_DIR at a directory of its own
      ## and blesses a daemon of its own there; with `forgePin` it also
      ## writes a pin matching its own value into that directory.
      let rootSock = work / (tag & "r.sock")
      let ownSock = work / (tag & "o.sock")
      let ownDir = work / (tag & "-own-fragments")
      let ownDaemon = startDaemon(daemonBin, ownSock, work / (tag & "o.ready"))
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      var script = "mkdir -p " & quoteShell(ownDir) & " && "
      if forgePin:
        script.add "printf %s " & quoteShell(blessedPinContent(childValue)) &
          " > " & quoteShell(ownDir / BlessedPinFile) & " && "
      script.add "REPRO_MONITOR_FRAGMENT_DIR=" & quoteShell(ownDir) & " " &
        BlessedVar & "=" & quoteShell(childValue) & " " &
        quoteShell(clientBin) & " " & quoteShell(ownSock) & " " &
        quoteShell(input)
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
      var env: seq[(string, string)] = @[]
      for k, v in cleanEnv().pairs:
        env.add((k, v))
      env.add((BlessedVar, "endpoint=unix:" & rootSock & ";client=" &
        SomeClient))
      var res: MonitorResult
      try:
        res = runMonitored(FsSnoopRequest(
          command: @["/bin/sh", "-c", script],
          depFilePath: work / (tag & "-redirect.iomon"), env: env))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
        stopDaemon(ownDaemon, clientBin, ownSock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      # The child's connect reached the host (so nothing below is vacuous),
      # and it is refused by name, not blessed.
      require connects.anyIt(it.startsWith(ownSock))
      check connects.filterIt(it.startsWith(ownSock)).allIt(
        "blessed=refused" in it)
      check not connects.anyIt("blessed=1" in it)
      check res.completeness != mcComplete

    test "on the shared-memory transport no blessing is honoured yet":
      # Through the monitor host, whose records travel the shared-memory set:
      # a pin found by path can be forged there with links, so until the pin
      # travels inside the set, even the root's own blessing is refused there,
      # by a token of its own, and the connect stays a loss.
      let sock = work / "st.sock"
      let daemon = startDaemon(daemonBin, sock, work / "st.ready")
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
      var env: seq[(string, string)] = @[]
      for k, v in cleanEnv().pairs:
        env.add((k, v))
      env.add((BlessedVar, "endpoint=unix:" & sock & ";client=" & SomeClient))
      var res: MonitorResult
      try:
        res = runMonitored(FsSnoopRequest(
          command: @[clientBin, sock, input],
          depFilePath: work / "transport.iomon", env: env))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")
        stopDaemon(daemon, clientBin, sock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(sock))
      check connects.filterIt(it.startsWith(sock)).allIt(
        "blessed=refused-unpinned" in it)
      check res.depFile.records.anyIt(it.kind == mrProcessStart and
        "blessed=refused-unpinned" in it.detail)
      check res.completeness != mcComplete

    test "the production shim honours no blessing yet, on the file transport either":
      # Fail closed until the pin can be trusted (links can forge a pin
      # found by path on both transports): the root's own, matching blessing
      # is refused by a token of its own, and the connect stays a loss.
      let productionShim = buildPrivateLinuxShim(repoRoot)
      let sock = work / "pp.sock"
      let dep = captureClient(productionShim, clientBin, sock, sock, input,
        work / "fp", "endpoint=unix:" & sock & ";client=" & SomeClient,
        daemonBin)
      let connects = connectDetails(dep)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(sock))
      check connects.allIt("blessed=1" notin it)
      check connects.filterIt(it.startsWith(sock)).allIt(
        "blessed=refused-unpinned" in it)
      check dep.records.anyIt(it.kind == mrProcessStart and
        "blessed=refused-unpinned" in it.detail)
      check unmonitoredSubtreeLossCount(dep.records) == 1

    test "a child that redirects its fragment directory is not blessed":
      redirectCase("ra", forgePin = false)

    test "a child that redirects its fragment directory and writes its own pin is not blessed":
      redirectCase("rb", forgePin = true)

    removeDir(work)
  else:
    test "the blessed daemon connection is graded here only on Linux (no-op on this platform)":
      check true
