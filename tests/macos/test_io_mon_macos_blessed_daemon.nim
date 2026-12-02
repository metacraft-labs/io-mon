## test_io_mon_macos_blessed_daemon — the one daemon an agent harness names
## in `REPRO_MONITOR_BLESSED_DAEMON` is not an out-of-tree IPC loss, and
## nothing else is excused.
##
## WHY. An agent harness (Agent Harbor) injects a tracer into every process of
## a build action, and the tracer talks to the harness's daemon over one Unix
## socket. A connect to a daemon outside the monitored tree is a monitor loss
## (test_io_mon_macos_ipc_breakaway), so under such a harness no action was ever
## published. The harness now names its endpoint, and the shim, inside the
## monitored process, blesses a connect to exactly that endpoint when its
## identity holds: the path matches byte for byte, it is a socket and not a
## symlink, it is owned by the process's uid, and the peer's uid
## (`getpeereid`) is that uid too.
##
## NOT HONOURED YET. The variable is in the environment, so any build step
## can set it for its own children, naming a socket it serves and its own
## library as a client. Until the shim checks it against a pin the monitor's
## host writes for the action, it cannot tell the harness's value from a
## step's, so it obeys neither: a variable that parses is refused, its
## connects carry `blessed=refused-unpinned`, and so does every process start.
##
## WHAT IS GRADED, on the real shim against a real daemon outside the tree:
##   * named, intact: NOT obeyed. The connect carries
##     `blessed=refused-unpinned`, the process start says so too, and the IPC
##     loss stands, exactly as a step's own variable must;
##   * the same client with the variable unset: the loss, as before;
##   * the variable names another endpoint: the loss;
##   * the variable does not parse: `blessed=refused` and the loss;
##   * the client reaches the real socket through a symlink the variable
##     names: the identity check refuses it, and the loss stands.
##
## No mocks: the daemon, socket, client, compiler and shim are all real. The
## daemon is the adversarial corpus's `daemon.c`, started outside the shim.
## macOS-only; a no-op pass elsewhere.
import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

when defined(macosx):
  import io_mon
  import macos_backend_toggle

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  corpus = repoRoot / "research" / "adversarial-2026-06" / "adv_proctree"
  testRunId = "io-mon-blessed-daemon-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"
  SomeClient = "/nix/store/x-agent-harbor-cli/lib/libah_command_trace_shim.dylib"

when defined(macosx):
  from build_test_shim import buildPrivateMacosShim

  proc cc(src, bin: string) =
    let (output, code) = execCmdEx(quoteShell(getEnv("CC", "cc")) &
      " -arch arm64 " & quoteShell(src) & " -o " & quoteShell(bin))
    doAssert code == 0, "cc failed (" & src & "): " & output

  proc waitForFile(path: string; expectedPid: int): bool =
    for _ in 0 ..< 200:
      if fileExists(path) and readFile(path).strip() == $expectedPid:
        return true
      sleep(25)
    false

  proc captureClient(shim, clientBin, sock, connectPath, input, frag: string;
                     blessed: string; daemonBin: string): MonitorDepFile =
    ## Start the daemon outside the shim on `sock`, run the client under the
    ## shim against `connectPath` with `blessed` as the variable ("" = unset),
    ## stop the daemon, and merge the capture.
    let ready = frag & ".ready"
    removeFile(ready)
    let daemon = startProcess(daemonBin, args = @[sock, ready],
      options = {poStdErrToStdOut})
    doAssert waitForFile(ready, daemon.processID), "daemon did not start"
    createDir(frag)
    let env = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      # Run in an Agent Harbor session, this process carries the harness's
      # own tracer, which re-inserts itself into the client and connects to
      # the harness's daemon: one more out-of-tree peer in every case, and
      # not this test's subject. Without its `AH_*` variables the tracer has
      # no socket and connects nowhere. (Its blessing is graded against the
      # real harness by reprobuild's end-to-end gate.)
      if not k.startsWith("AH_"):
        env[k] = v
    env.del("CT_SANDBOX_TOOLS_DIR")
    env.del(BlessedVar)
    env["DYLD_INSERT_LIBRARIES"] = shim
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frag
    env["REPRO_MONITOR_SESSION"] = testRunId
    if blessed.len > 0:
      env[BlessedVar] = blessed
    applyMacosBackendToggle(env, "both")
    let p = startProcess(clientBin, args = @[connectPath, input], env = env,
      options = {poStdErrToStdOut})
    let outText = p.outputStream.readAll()
    let code = p.waitForExit()
    p.close()
    checkpoint("client: " & outText)
    doAssert code == 0, "client should exit 0"
    discard execCmdEx(quoteShell(clientBin) & " " & quoteShell(sock) &
      " __QUIT__")
    discard daemon.waitForExit()
    daemon.close()
    mergeFragments(frag, frag & ".iomon", currentRunId = testRunId)

  proc connectDetails(dep: MonitorDepFile): seq[string] =
    for r in dep.records:
      if r.kind == mrIpcConnect:
        result.add(r.path & " | " & r.detail)

suite "the blessed daemon connection on macOS":
  when defined(macosx):
    let shim = buildPrivateMacosShim(repoRoot)
    # Short: an AF_UNIX path is capped at 104 bytes on macOS.
    let work = "/tmp" / ("iomb-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    let daemonBin = work / "daemon"
    let clientBin = work / "client"
    cc(corpus / "daemon.c", daemonBin)
    cc(corpus / "client.c", clientBin)
    let input = work / "input.txt"
    writeFile(input, "served-by-the-daemon\n")

    test "a variable a step could have set is not obeyed: the loss stands":
      # The identity checks all hold here (the endpoint is a real socket of
      # this uid, served by a peer of this uid), which is exactly what a build
      # step serving its own socket can arrange. Without a host-written pin
      # the shim cannot tell this value from the harness's.
      let sock = work / "a.sock"
      let dep = captureClient(shim, clientBin, sock, sock, input, work / "fa",
        "endpoint=unix:" & sock & ";client=" & SomeClient, daemonBin)
      let connects = connectDetails(dep)
      checkpoint($connects)
      require connects.len >= 1
      check connects.anyIt("blessed=refused-unpinned" in it)
      check not connects.anyIt("blessed=1" in it)
      check dep.records.anyIt(it.kind == mrProcessStart and
        "blessed=refused-unpinned" in it.detail)
      check unmonitoredSubtreeLossCount(dep.records) == 1
      check dep.completeness == mcIncomplete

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

    removeDir(work)
  else:
    test "the blessed daemon connection is graded here only on macOS (no-op on this platform)":
      check true
