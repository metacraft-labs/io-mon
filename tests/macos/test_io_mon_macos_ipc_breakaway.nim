## test_io_mon_macos_ipc_breakaway — T3a: close the DAEMON-OVER-SOCKET /
## out-of-tree breakaway escape (round-1 break #1), the CRITICAL break that
## DEFEATS the subtree fail-safe. Phase T3a of the macOS adversarial-hardening
## campaign (probes that look for a dependency the monitor misses while still
## reporting mcComplete).
##
## # The escape (research/adversarial-2026-06/adv_proctree/)
##
## A persistent daemon (daemon.c) is started OUTSIDE the monitored invocation; a
## monitored client (client.c, run UNDER the shim) sends it a path over an
## AF_UNIX socket; the DAEMON opens+reads the file and returns the bytes, which
## the client folds into its output (a real data dependency). Before T3a io-mon
## recorded the client's socket send/recv as PATH-LESS file-write/file-read but
## NOT the file, saw NO process-start for the daemon (it predates the tree), and
## stamped the depfile `mcComplete` — a PROVEN false cache hit (two different
## daemon-side inputs produced byte-identical "complete" depfiles).
##
## T3a hooks connect(2): a successful connect records an `mrIpcConnect` carrying
## the destination and the PEER PID (AF_UNIX via LOCAL_PEERPID). At merge time a
## peer with NO matching `mrProcessStart` (or an unknown peer) is an out-of-tree
## breakaway ⇒ event-loss ⇒ `mcIncomplete` (a conservative re-run).
##
## This suite proves three things on the REAL shim:
##   1. REGRESSION: the adv_proctree escape now yields `mcIncomplete` (was
##      `mcComplete`), and two different daemon inputs no longer both publish as
##      complete — the false cache hit is closed.
##   2. CARDINAL SIN: a build where a monitored parent talks to a monitored child
##      over a socket STAYS `mcComplete` (no false downgrade on intra-tree IPC).
##   3. REPORT FILE: a cooperating daemon that writes a version 1 report FILE
##      no longer keeps the build `mcComplete`. A file cannot be attributed to
##      its writer, so a monitored command could forge one (with a raw
##      write(2), or from a helper it detached); it folds nothing, the
##      connection stays a loss and the file is named in an event loss
##      (docs/contributors/breakaway-report-authentication.md). This case used
##      to expect `mcComplete`; the change is the fix.
##   4. VERSION 2: a daemon pinned in `IO_MON_BREAKAWAY_DAEMONS` that delivers
##      its report over the run's socket keeps the build `mcComplete` and adds
##      the dependency: the positive control.
##
## No mocks: real daemons, sockets, compiler and shim.
## macOS-only; a no-op pass elsewhere.

import std/[os, osproc, streams, strtabs, strutils, unittest]

when defined(macosx):
  import io_mon
  import io_mon/breakaway_socket
  import macos_backend_toggle

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  corpus = repoRoot / "research" / "adversarial-2026-06" / "adv_proctree"
  # ROUND-2 R8 — a fixed run id shared between the shim env and the cooperating
  # trusted daemon so its run-scoped breakaway report authenticates.
  testRunId = "io-mon-ipc-test-run"

when defined(macosx):
  from build_test_shim import buildPrivateMacosShim

  proc buildShim(): string =
    buildPrivateMacosShim(repoRoot)

  proc cc(src, bin: string) =
    let ccBin = getEnv("CC", "cc")
    let (output, code) = execCmdEx(quoteShell(ccBin) & " -arch arm64 " &
      quoteShell(src) & " -o " & quoteShell(bin))
    doAssert code == 0, "cc failed (" & src & "): " & output

  proc waitForFile(path: string; timeoutMs = 5000; expectedPid = 0): bool =
    ## Poll until `path` exists (a daemon writes its ready file after listen()).
    proc isReady(): bool =
      fileExists(path) and (expectedPid == 0 or
        readFile(path).strip() == $expectedPid)
    var waited = 0
    while waited < timeoutMs:
      if isReady():
        return true
      sleep(25)
      waited += 25
    isReady()

  proc shimEnv(shim, fragmentDir: string): StringTableRef =
    ## Environment that runs a child UNDER the shim with direct DYLD injection and
    ## NO sandbox-tools rewrite (mirrors the build engine launching an action).
    result = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): result[k] = v
    result.del("CT_SANDBOX_TOOLS_DIR")
    result["DYLD_INSERT_LIBRARIES"] = shim
    result["REPRO_MONITOR_SHIM_LIB"] = shim
    result["REPRO_MONITOR_FRAGMENT_DIR"] = fragmentDir
    # ROUND-2 R8 — give the invocation a run id so the shim stamps `run=` on its
    # records and the trusted-daemon report (run-scoped) authenticates.
    result["REPRO_MONITOR_SESSION"] = testRunId
    applyMacosBackendToggle(result, "both")

  proc runUnderShim(shim, prog: string; args: seq[string];
      fragmentDir: string; extraEnv: seq[(string, string)] = @[]): string =
    ## Run `prog args` under the shim; return its merged-into-nothing stdout. The
    ## caller merges `fragmentDir` itself (so it can pass a report dir).
    let env = shimEnv(shim, fragmentDir)
    for (k, v) in extraEnv: env[k] = v
    let p = startProcess(prog, args = args, env = env,
      options = {poStdErrToStdOut})
    let outText = p.outputStream.readAll()
    let code = p.waitForExit()
    p.close()
    doAssert code == 0, "child should exit 0 (out=" & outText & ")"
    outText

suite "io-mon macOS IPC / daemon-over-socket breakaway (T3a, break #1)":
  when defined(macosx):
    let shim = buildShim()
    let work = getTempDir() / ("io-mon-ipc-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let daemonBin = work / "daemon"
    let clientBin = work / "client"
    let pairBin = work / "ipc_pair"
    let trustedBin = work / "trusted_daemon"
    cc(corpus / "daemon.c", daemonBin)
    cc(corpus / "client.c", clientBin)
    cc(corpus / "ipc_pair.c", pairBin)
    cc(corpus / "trusted_daemon.c", trustedBin)

    proc startPlainDaemon(sock, ready: string): Process =
      ## Start daemon.c OUTSIDE the shim (the test process carries no DYLD inject).
      ## Readiness belongs to this process's private test directory. A shared
      ## /tmp marker races other suites and may belong to another runner user.
      removeFile(ready)
      result = startProcess(daemonBin, args = @[sock, ready],
        options = {poStdErrToStdOut})
      if not waitForFile(ready, expectedPid = result.processID):
        result.terminate()
        if result.waitForExit(5000) == -1:
          result.kill()
          discard result.waitForExit()
        let output = result.outputStream.readAll()
        result.close()
        doAssert false, "daemon did not become ready: " & output
      doAssert readFile(ready).strip() == $result.processID,
        "readiness must identify the daemon this test started"

    proc quitDaemon(sock: string; daemon: Process) =
      ## Graceful shutdown: a __QUIT__ request is processed only AFTER the daemon
      ## has finished (and reported) the preceding connection — so by the time the
      ## daemon exits, any breakaway report is flushed to disk.
      discard execCmdEx(quoteShell(clientBin) & " " & quoteShell(sock) &
        " __QUIT__")
      discard daemon.waitForExit()
      daemon.close()

    test "REGRESSION: adv_proctree escape now downgrades to mcIncomplete":
      let ready = work / "daemon.ready"
      let sock = work / "regress.sock"
      let inputA = work / "inputA.txt"
      writeFile(inputA, "secret-input-A-distinct-bytes\n")
      let daemon = startPlainDaemon(sock, ready)
      let fragA = work / "fragA"
      createDir(fragA)
      let outA = runUnderShim(shim, clientBin, @[sock, inputA], fragA)
      checkpoint("client A: " & outA)
      quitDaemon(sock, daemon)

      let depA = mergeFragments(fragA, work / "A.iomon", currentRunId = testRunId)
      # An mrIpcConnect to the out-of-tree daemon was captured (peer pid known)…
      var sawConnect = false
      for r in depA.records:
        if r.kind == mrIpcConnect:
          sawConnect = true
      check sawConnect
      # …and it downgrades completeness — the false cache hit is closed.
      check depA.completeness == mcIncomplete

    test "false-cache-hit demo closed: two different daemon inputs both re-run":
      let ready = work / "daemon.ready"
      let inputA = work / "inA.txt"
      let inputB = work / "inB.txt"
      writeFile(inputA, "AAAA-distinct\n")
      writeFile(inputB, "BBBB-totally-different-and-longer\n")

      proc captureFor(input, sock, frag: string): MonitorCompleteness =
        let daemon = startPlainDaemon(sock, ready)
        createDir(frag)
        discard runUnderShim(shim, clientBin, @[sock, input], frag)
        quitDaemon(sock, daemon)
        mergeFragments(frag, frag / "out.iomon", currentRunId = testRunId).completeness

      let cA = captureFor(inputA, work / "demoA.sock", work / "demoFragA")
      let cB = captureFor(inputB, work / "demoB.sock", work / "demoFragB")
      # Before T3a both were mcComplete with byte-identical depfiles (a false
      # cache hit). Now at least one is mcIncomplete ⇒ a re-run, so a stale cache
      # entry can never be served. (Both are in fact mcIncomplete.)
      check cA == mcIncomplete
      check cB == mcIncomplete

    test "CARDINAL SIN: intra-tree socket IPC stays mcComplete (no false re-run)":
      # A monitored parent posix_spawns a monitored child; the child connects back
      # over an AF_UNIX socket. Both load the shim and emit process-start, so the
      # connect's peer pid (the parent) IS in the injected set ⇒ NO downgrade.
      let sock = work / "pair.sock"
      let frag = work / "pairFrag"
      createDir(frag)
      let outP = runUnderShim(shim, pairBin, @[sock], frag)
      checkpoint("ipc_pair: " & outP)
      let dep = mergeFragments(frag, work / "pair.iomon", currentRunId = testRunId)
      # The intra-tree connect was recorded…
      var sawConnect = false
      for r in dep.records:
        if r.kind == mrIpcConnect:
          sawConnect = true
      check sawConnect
      # …but it must NOT downgrade — the whole point of the peer-set guard.
      check dep.completeness == mcComplete

    test "REPORT FILE: a daemon's version 1 report file exempts nothing":
      let sock = work / "trusted.sock"
      let ready = work / "trusted.ready"
      let reportDir = work / "reports"
      createDir(reportDir)
      let served = work / "served-header.h"
      writeFile(served, "// served by the trusted daemon\n")
      removeFile(ready)
      let daemon = startProcess(trustedBin, args = @[sock, ready],
        env = (block:
          var e = newStringTable(modeCaseSensitive)
          for k, v in envPairs(): e[k] = v
          e["IO_MON_BREAKAWAY_REPORT_DIR"] = reportDir
          # ROUND-2 R8 — the daemon echoes this run id so its report is
          # scoped to (and authenticates against) THIS invocation.
          e["REPRO_MONITOR_SESSION"] = testRunId
          e),
        options = {poStdErrToStdOut})
      doAssert waitForFile(ready), "trusted daemon did not become ready"

      let frag = work / "trustedFrag"
      createDir(frag)
      discard runUnderShim(shim, clientBin, @[sock, served], frag)
      # Graceful quit so the served connection's report is flushed before merge.
      discard execCmdEx(quoteShell(clientBin) & " " & quoteShell(sock) &
        " __QUIT__")
      discard daemon.waitForExit()
      daemon.close()

      # WITHOUT the report dir the out-of-tree daemon would downgrade…
      check mergeFragments(frag, work / "tNo.iomon", currentRunId = testRunId).completeness == mcIncomplete
      # …and WITH it: the file cannot be attributed to the daemon, so nothing
      # is folded, the connection keeps its downgrade, and the file is named.
      let dep = mergeFragments(frag, work / "tYes.iomon", reportDir, currentRunId = testRunId)
      check dep.completeness == mcIncomplete
      var sawServed, sawFileLoss = false
      for r in dep.records:
        if r.path == served and r.observationKind == moFileRead:
          sawServed = true
        if r.kind == mrEventLoss and
            r.detail.startsWith(V1BreakawayReportLossDetail):
          sawFileLoss = true
      check not sawServed
      check sawFileLoss

    test "VERSION 2: a pinned daemon's report over the run's socket keeps mcComplete":
      # The positive control the report-file case above no longer is: the
      # daemon fixture of the authentication tests, pinned to its pid, delivers
      # a version 2 report over a report server this test runs (what the host
      # does in `startMonitor`); its sender is identified by its audit token.
      let fixtures = repoRoot / "tests" / "fixtures" / "breakaway_auth"
      let v2Daemon = work / "v2daemon"
      let v2Client = work / "v2client"
      cc(fixtures / "daemon.c", v2Daemon)
      cc(fixtures / "client.c", v2Client)
      let sock = work / "v2.sock"
      let ready = work / "v2.ready"
      let served = work / "v2-served.h"
      writeFile(served, "// served by the pinned daemon\n")
      let d = startProcess(v2Daemon, args = @[sock, ready],
        options = {poStdErrToStdOut})
      try:
        doAssert waitForFile(ready, expectedPid = d.processID),
          "the version 2 daemon did not become ready"
        let trusted = probeDaemonEndpoints(sock & "@" & $d.processID)
        check trusted.len == 1
        check trusted.len == 1 and trusted[0].trusted
        var server = startReportServer(trusted)
        let frag = work / "v2Frag"
        createDir(frag)
        discard runUnderShim(shim, v2Client, @["honest", sock, served], frag,
          @[("IO_MON_BREAKAWAY_REPORT_SOCKET", server.path)])
        let stopped = stopReportServer(server)
        check stopped.deliveries.len == 1
        check mergeFragments(frag, work / "v2No.iomon",
          currentRunId = testRunId).completeness == mcIncomplete
        let dep = mergeFragments(frag, work / "v2Yes.iomon",
          currentRunId = testRunId, breakawayDeliveries = stopped.deliveries,
          trustedDaemons = trusted)
        check dep.completeness == mcComplete
        var sawServed = false
        for r in dep.records:
          if r.path == served and r.observationKind == moFileRead:
            sawServed = true
        check sawServed
      finally:
        d.kill()
        discard d.waitForExit()
        d.close()

    removeDir(work)
  else:
    test "IPC-breakaway detection is macOS-only (no-op on this platform)":
      check true
