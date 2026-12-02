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
  import io_mon/shm/dep_set_policy
  import io_mon/shm/blessed_pin_words
  import shm_gset
  import shm_gset/transport
  from build_test_shim import buildPrivateLinuxShim,
    buildPrivateLinuxShimWithFlags

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  corpus = repoRoot / "research" / "adversarial-2026-06" / "adv_proctree"
  testRunId = "io-mon-linux-blessed-daemon-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"
  SomeClient = "/nix/store/x-agent-harbor-cli/lib/libah_command_trace_shim.so"

  # A client that reads its blessing ONCE, at start (shim init), then waits
  # for a go-file before it connects: what the set's words were when it
  # started is what governs its connect, whatever they are by then. It first
  # writes the set's shard0 path where the test can find it.
  WaitClientSource = """
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 5) return 2;
  const char *dep = getenv("REPRO_MONITOR_DEP_SHM");
  FILE *f = fopen(argv[3], "w");
  if (!f) return 3;
  fputs(dep ? dep : "", f);
  fclose(f);
  for (int i = 0; i < 4000 && access(argv[4], F_OK) != 0; i++) usleep(5000);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[1], sizeof(a.sun_path) - 1);
  if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) return 1;
  dprintf(s, "%s\n", argv[2]);
  char buf[256]; while (read(s, buf, sizeof buf) > 0) {}
  close(s);
  return 0;
}
"""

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
    let waitClientBin = work / "waitclient"
    writeFile(work / "waitclient.c", WaitClientSource)
    cc(work / "waitclient.c", waitClientBin)
    # The production shim, for the cases about what it honours.
    let productionShim = buildPrivateLinuxShim(repoRoot)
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

    proc hostRun(command: seq[string]; extra: openArray[(string, string)];
                 depfile: string): MonitorResult =
      ## Through the monitor host, so the records travel the shared-memory
      ## set and the pin is the host's, in the set's own words.
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", productionShim)
      var env: seq[(string, string)] = @[]
      for k, v in cleanEnv().pairs:
        env.add((k, v))
      for (k, v) in extra:
        env.add((k, v))
      try:
        result = runMonitored(FsSnoopRequest(command: command,
          depFilePath: depfile, env: env))
      finally:
        if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
        else: delEnv("REPRO_MONITOR_SHIM_LIB")

    test "on the shared-memory transport the host's pin is honoured":
      # The production shim: the pin travels in the set, so the root's own
      # blessing, which the host wrote into the set's words, is honoured.
      let sock = work / "st.sock"
      let daemon = startDaemon(daemonBin, sock, work / "st.ready")
      var res: MonitorResult
      try:
        res = hostRun(@[clientBin, sock, input],
          [(BlessedVar, "endpoint=unix:" & sock & ";client=" & SomeClient)],
          work / "transport.iomon")
      finally:
        stopDaemon(daemon, clientBin, sock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      # The connect reached the host, so nothing below is vacuous.
      require connects.anyIt(it.startsWith(sock))
      check connects.filterIt(it.startsWith(sock)).allIt("blessed=1" in it)
      check not res.depFile.records.anyIt(it.kind == mrProcessStart and
        "blessed=" in it.detail)
      check unmonitoredSubtreeLossCount(res.depFile.records) == 0
      check res.completeness == mcComplete

    test "a pin forged with links to the host's shards is refused":
      # The child links the host's shard files into a directory of its own,
      # writes a pin of its own beside them, and names its link: its records
      # still land in the host's set, whose words hold the ROOT's pin.
      let rootSock = work / "fr.sock"
      let ownSock = work / "fo.sock"
      let ownDir = work / "forged-shards"
      let ownDaemon = startDaemon(daemonBin, ownSock, work / "fo.ready")
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      let script = "mkdir -p " & quoteShell(ownDir) & " && " &
        "ln -s \"$(dirname \"$REPRO_MONITOR_DEP_SHM\")\"/*.shard* " &
        quoteShell(ownDir) & "/ && printf %s " &
        quoteShell(blessedPinContent(childValue)) & " > " &
        quoteShell(ownDir / BlessedPinFile) & " && " &
        "REPRO_MONITOR_DEP_SHM=" & quoteShell(ownDir) &
        "/\"$(basename \"$REPRO_MONITOR_DEP_SHM\")\" " &
        BlessedVar & "=" & quoteShell(childValue) & " " &
        quoteShell(clientBin) & " " & quoteShell(ownSock) & " " &
        quoteShell(input)
      var res: MonitorResult
      try:
        res = hostRun(@["/bin/sh", "-c", script],
          [(BlessedVar, "endpoint=unix:" & rootSock & ";client=" & SomeClient)],
          work / "forged.iomon")
      finally:
        stopDaemon(ownDaemon, clientBin, ownSock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(ownSock))
      # Refused because the set's words are not its pin, not because the
      # transport honours nothing (`refused-unpinned`).
      check connects.filterIt(it.startsWith(ownSock)).allIt(
        "blessed=refused" in it and "blessed=refused-unpinned" notin it)
      check not connects.anyIt("blessed=1" in it)
      check res.depFile.records.anyIt(it.kind == mrProcessStart and
        "blessed=diverged" in it.detail)
      check res.completeness != mcComplete

    test "a producer built for the previous set layout is refused":
      # io-mon's set carries the pin words under its own key policy, so a
      # producer of the old layout cannot attach and misread them.
      let dir = work / "layout"
      createDir(dir)
      var host = startHostT(dir, "layout-run", IoMonKey)
      defer: host.finish()
      require host.available
      var old = attachProducer(host.path0)
      check not old.available
      check old.attachFailure == afKeyDisciplineSkew
      var current = attachProducerT(host.path0, IoMonKey)
      check current.available
      current.detach()

    test "words changed during the run are ignored by an attached shim and recorded as a loss":
      # A process that writes the set's words through the library (a
      # producer holds the set mapped writable) changes nothing for a shim
      # that already read them at init, and the host, re-reading them after
      # the run, records the change as a loss.
      let sock = work / "wb.sock"
      let daemon = startDaemon(daemonBin, sock, work / "wb.ready")
      let pathFile = work / "wb.path"
      let goFile = work / "wb.go"
      removeFile(pathFile)
      removeFile(goFile)
      var res: MonitorResult
      var bumper: Thread[(string, string)]
      proc bump(args: (string, string)) {.thread.} =
        {.cast(gcsafe).}:
          let (pathFile, goFile) = args
          for _ in 0 ..< 400:
            if fileExists(pathFile) and readFile(pathFile).len > 0: break
            sleep(25)
          var s = attachSetT(readFile(pathFile), IoMonKey)
          if s.available:
            discard s.controlWordFetchAdd(1, 1)
            s.detach()
          writeFile(goFile, "go")
      createThread(bumper, bump, (pathFile, goFile))
      try:
        res = hostRun(@[waitClientBin, sock, input, pathFile, goFile],
          [(BlessedVar, "endpoint=unix:" & sock & ";client=" & SomeClient)],
          work / "bumped.iomon")
      finally:
        joinThread(bumper)
        stopDaemon(daemon, clientBin, sock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(sock))
      # Read once, at init, before the change: still the host's pin.
      check connects.filterIt(it.startsWith(sock)).allIt("blessed=1" in it)
      check res.depFile.records.anyIt(it.kind == mrEventLoss and
        "blessing pin words changed" in it.detail)
      check res.completeness == mcIncomplete

    test "words forged for a child and restored before the run ends are caught":
      # A process that writes the set's words (same uid, the set mapped
      # writable) sets them to the digest of a child's own blessing, lets the
      # child start (its init reads and caches them), and restores the host's
      # words before the run ends. The words then look intact; the stamp the
      # child put on its process start does not.
      let rootSock = work / "fx.sock"
      let ownSock = work / "fo2.sock"
      let ownDaemon = startDaemon(daemonBin, ownSock, work / "fo2.ready")
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      let pathFile = work / "fx.path"
      let childPathFile = work / "fx.child"
      let forgedFile = work / "fx.forged"
      let goFile = work / "fx.go"
      for f in [pathFile, childPathFile, forgedFile, goFile]: removeFile(f)
      # The root records the set's path, waits until the words are forged,
      # then starts the child with its own blessing.
      let script = "printf %s \"$REPRO_MONITOR_DEP_SHM\" > " &
        quoteShell(pathFile) & "; while [ ! -e " & quoteShell(forgedFile) &
        " ]; do sleep 0.02; done; " & BlessedVar & "=" &
        quoteShell(childValue) & " " & quoteShell(waitClientBin) & " " &
        quoteShell(ownSock) & " " & quoteShell(input) & " " &
        quoteShell(childPathFile) & " " & quoteShell(goFile)
      proc waitFor(path: string) =
        for _ in 0 ..< 800:
          if fileExists(path) and readFile(path).len > 0: return
          sleep(25)
      proc forgeAndRestore(args: (string, string, string, string, string))
          {.thread.} =
        {.cast(gcsafe).}:
          let (pathFile, childPathFile, forgedFile, goFile, childValue) = args
          waitFor(pathFile)
          var s = attachSetT(readFile(pathFile), IoMonKey)
          let host = (s.controlWord(0), s.controlWord(1))
          let child = pinDigestWords(blessedPinContent(childValue))
          # Wrapping additions: to the child's digest, and back exactly.
          discard s.controlWordFetchAdd(0, child.w0 - host[0])
          discard s.controlWordFetchAdd(1, child.w1 - host[1])
          writeFile(forgedFile, "forged")
          waitFor(childPathFile)
          discard s.controlWordFetchAdd(0, host[0] - child.w0)
          discard s.controlWordFetchAdd(1, host[1] - child.w1)
          s.detach()
          writeFile(goFile, "go")
      var forger: Thread[(string, string, string, string, string)]
      createThread(forger, forgeAndRestore,
        (pathFile, childPathFile, forgedFile, goFile, childValue))
      var res: MonitorResult
      try:
        res = hostRun(@["/bin/sh", "-c", script],
          [(BlessedVar, "endpoint=unix:" & rootSock & ";client=" & SomeClient)],
          work / "forged-restored.iomon")
      finally:
        joinThread(forger)
        stopDaemon(ownDaemon, clientBin, ownSock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(ownSock))
      # The words were restored, so they look intact ...
      check not res.depFile.records.anyIt(it.kind == mrEventLoss and
        "pin words changed" in it.detail)
      # ... but the child's stamp says what it read, and the host catches it.
      check res.depFile.records.anyIt(it.kind == mrEventLoss and
        "pin words read by" in it.detail)
      check res.completeness == mcIncomplete

    test "the production shim honours no blessing yet, on the file transport either":
      # Fail closed until the pin can be trusted (links can forge a pin
      # found by path on both transports): the root's own, matching blessing
      # is refused by a token of its own, and the connect stays a loss.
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
