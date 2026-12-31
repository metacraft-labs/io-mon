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
##     one does not excuse the other;
##   * on either transport, only the pin the monitor's host wrote counts: in
##     the shared-memory set's words, or in the fragment directory, read
##     through the handle every fragment is written through, so a pin a step
##     forges in a directory of its own cannot bless records that a symlink
##     or a hard link at a fragment's name would carry to the host.
##
## No mocks: the daemon, socket, client, compiler and shim are all real. The
## daemon is the adversarial corpus's `daemon.c`, started outside the shim.
## Linux-only; a no-op pass elsewhere.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]
import control_shell
import monitor_image_list

when defined(linux):
  import io_mon
  import io_mon/blessed_daemon
  from io_mon/monitor_settings import SettingsEnvVar
  import io_mon/shm/dep_set_policy
  import io_mon/shm/blessed_pin_words
  import shm_gset
  import shm_gset/transport
  from build_test_shim import buildPrivateLinuxShim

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
    # blessing in the fragment directory (io_mon/blessed_daemon), and write
    # the run's image list.
    doAssert writeBlessedPin(frag, blessed)
    let listed = imageListFor(frag)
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
    mergeFragments(frag, frag & ".iomon", currentRunId = testRunId,
      listedImages = listed)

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
    let shim = buildPrivateLinuxShim(repoRoot)
    # Below TMPDIR, where the monitor host makes its fragment directory: the
    # hard-link cases need both on one file system. Short names: an AF_UNIX
    # path is capped at 108 bytes on Linux, its NUL included.
    let tmp = getEnv("TMPDIR")
    let work = (if tmp.len > 0: tmp else: "/tmp") /
      ("iomlb-" & $getCurrentProcessId())
    doAssert work.len + len("/e-link.sock") <= 107,
      "TMPDIR is too long for a Unix socket below it: " & tmp
    removeDir(work)
    createDir(work)
    let daemonBin = work / "daemon"
    let clientBin = work / "client"
    cc(corpus / "daemon.c", daemonBin)
    cc(corpus / "client.c", clientBin)
    let waitClientBin = work / "waitclient"
    writeFile(work / "waitclient.c", WaitClientSource)
    cc(work / "waitclient.c", waitClientBin)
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
        @[controlShell(), "-c", script])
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
        @[controlShell(), "-c", script])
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
      ## writes a pin matching its own value into that directory. The step
      ## drops the launcher's settings for the child, which would otherwise
      ## give it the run's directory and blessing (io_mon/monitor_settings);
      ## a child whose directory differs from the run's does not get them
      ## back from the spawn hook.
      let rootSock = work / (tag & "r.sock")
      let ownSock = work / (tag & "o.sock")
      let ownDir = work / (tag & "-own-fragments")
      let ownDaemon = startDaemon(daemonBin, ownSock, work / (tag & "o.ready"))
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      var script = "unset " & SettingsEnvVar & "; mkdir -p " &
        quoteShell(ownDir) & " && "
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
          command: @[controlShell(), "-c", script],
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
      check res.depFile.records.anyIt(it.kind == mrEventLoss and
        "capture settings the launcher did not issue" in it.detail)

    proc hostRun(command: seq[string]; extra: openArray[(string, string)];
                 depfile: string): MonitorResult =
      ## Through the monitor host, so the records travel the way they do in a
      ## build and the pin is the host's: in the set's own words, or, with
      ## `REPRO_MONITOR_DEP_SHM_DISABLE` among `extra`, in the fragment
      ## directory as the file `blessed-daemon`.
      let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
      putEnv("REPRO_MONITOR_SHIM_LIB", shim)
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

    test "a pin forged with links to the host's shards changes nothing: the child keeps the run's blessing":
      # The child links the host's shard files into a directory of its own,
      # writes a pin of its own beside them, and names its link and its own
      # blessing in the environment of the program it starts. The shim takes
      # the set and the blessing from the launcher's settings file
      # (io_mon/monitor_settings), not from its environment, so neither
      # reaches it: the program keeps the root's blessing, under the root's
      # pin, and its connect to its own daemon is blessed by nothing.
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
        res = hostRun(@[controlShell(), "-c", script],
          [(BlessedVar, "endpoint=unix:" & rootSock & ";client=" & SomeClient)],
          work / "forged.iomon")
      finally:
        stopDaemon(ownDaemon, clientBin, ownSock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(ownSock))
      check not connects.anyIt("blessed=1" in it)
      # The program read the root's blessing against the root's pin: no
      # start says the pin it read differed.
      check not res.depFile.records.anyIt(it.kind == mrProcessStart and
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

    test "words forged for a child and restored before the run ends bless nothing, and the child's start says so":
      # A process that writes the set's words (same uid, the set mapped
      # writable) sets them to the digest of a child's own blessing, lets the
      # child start (its init reads and caches them), and restores the host's
      # words before the run ends. The child's blessing comes from the
      # launcher's settings, the root's, so the forged words do not match it:
      # its shim blesses nothing and marks its start `blessed=diverged`.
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
        res = hostRun(@[controlShell(), "-c", script],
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
      # ... but the child read the forged words, and its start says so.
      check res.depFile.records.anyIt(it.kind == mrProcessStart and
        "blessed=diverged" in it.detail)
      check not connects.anyIt("blessed=1" in it)
      check res.completeness == mcIncomplete

    test "on the file transport the host's pin is honoured":
      # Through the monitor host with the set disabled: the host writes the
      # pin into its fragment directory, and the shim reads it through the
      # handle it writes its records through.
      let sock = work / "ft.sock"
      let daemon = startDaemon(daemonBin, sock, work / "ft.ready")
      var res: MonitorResult
      try:
        res = hostRun(@[clientBin, sock, input],
          [(BlessedVar, "endpoint=unix:" & sock & ";client=" & SomeClient),
           ("REPRO_MONITOR_DEP_SHM_DISABLE", "1")],
          work / "file-transport.iomon")
      finally:
        stopDaemon(daemon, clientBin, sock)
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(sock))
      check connects.filterIt(it.startsWith(sock)).allIt("blessed=1" in it)
      check not res.depFile.records.anyIt(it.kind == mrProcessStart and
        "blessed=" in it.detail)
      check unmonitoredSubtreeLossCount(res.depFile.records) == 0
      check res.completeness == mcComplete

    proc linkForgeRun(tag: string; hard, respell: bool):
        tuple[res: MonitorResult; ownDir: string] =
      ## The root shell, on the file transport, makes a directory of its own
      ## with a pin matching a blessing of its own, and places at its OWN
      ## fragment name there (pid and main thread id `$$`) a link to the
      ## same name in the host's directory: a symlink, or a hard link to the
      ## file the shell has been writing. Then it execs, keeping its pid, a
      ## client that names that directory and that blessing and connects to
      ## a daemon of its own. A shim that read the pin and opened its
      ## fragments by path would find a matching pin and write `blessed=1`
      ## records, through the link, where the host merges them. With
      ## `respell`, the directory is named `<parent>//<name>`: the same
      ## directory, spelled so that it does not compare equal to the
      ## fragment paths built from it.
      let rootSock = work / (tag & "r.sock")
      let ownSock = work / (tag & "o.sock")
      let ownDir = work / (tag & "-own")
      let spelled =
        if respell: work & "//" & (tag & "-own") else: ownDir
      let ownDaemon = startDaemon(daemonBin, ownSock, work / (tag & "o.ready"))
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      let name = "repro-monitor-$$-$$.iomon-frag"
      var script = "H=\"$REPRO_MONITOR_FRAGMENT_DIR\"; mkdir -p " &
        quoteShell(ownDir) & " && printf %s " &
        quoteShell(blessedPinContent(childValue)) & " > " &
        quoteShell(ownDir / BlessedPinFile) & " && "
      if hard:
        script.add "{ [ -e \"$H/" & name & "\" ] || : >> \"$H/" & name &
          "\"; } && ln \"$H/" & name & "\" " & quoteShell(ownDir) & "/" &
          name & " && "
      else:
        script.add "ln -s \"$H/" & name & "\" " & quoteShell(ownDir) & "/" &
          name & " && "
      # The marker says the link was in place, of the kind asked for, when
      # the shell reached the exec. Checked here: the host consumes its own
      # fragments when it merges, so a hard link's count is gone afterwards.
      if hard:
        script.add "[ \"$(stat -c %h " & quoteShell(ownDir) & "/" & name &
          ")\" = 2 ] && "
      else:
        script.add "[ -L " & quoteShell(ownDir) & "/" & name & " ] && "
      script.add ": > " & quoteShell(ownDir / "reached") & " && " &
        "export REPRO_MONITOR_FRAGMENT_DIR=" & quoteShell(spelled) & " " &
        BlessedVar & "=" & quoteShell(childValue) & " && exec " &
        quoteShell(clientBin) & " " & quoteShell(ownSock) & " " &
        quoteShell(input)
      result.ownDir = ownDir
      try:
        result.res = hostRun(@[controlShell(), "-c", script],
          [(BlessedVar, "endpoint=unix:" & rootSock & ";client=" & SomeClient),
           ("REPRO_MONITOR_DEP_SHM_DISABLE", "1")],
          work / (tag & "-linkforge.iomon"))
      finally:
        stopDaemon(ownDaemon, clientBin, ownSock)

    template checkLinkForgeRefused(run: tuple[res: MonitorResult;
                                              ownDir: string]) =
      let forged = run # evaluated once: `run` starts a capture
      let res = forged.res
      # The forge was in place (the link was there, of the kind asked for,
      # when the shell reached the exec) and the client ran to completion.
      checkpoint("exit " & $res.exitCode)
      check res.exitCode == 0
      check fileExists(forged.ownDir / "reached")
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      checkpoint($res.depFile.records.filterIt(it.kind == mrProcessStart or
        it.kind == mrEventLoss).mapIt($it.kind & " " & it.detail))
      # Nothing the forged pin blessed reaches the host's capture, and the
      # capture is not complete: the client's own records never arrived.
      check not connects.anyIt("blessed=1" in it)
      check not res.depFile.records.anyIt("busy=" in it.detail or
        it.kind == mrParticipantElision)
      check res.completeness != mcComplete
      # Not because of the C runtime of the tools that built the link.
      check res.depFile.records.runtimeLosses.len == 0

    test "a symlink at a fragment's name does not carry a forged pin's records to the host":
      checkLinkForgeRefused(linkForgeRun("ls", hard = false, respell = false))

    test "a hard link at a fragment's name does not carry a forged pin's records to the host":
      checkLinkForgeRefused(linkForgeRun("lh", hard = true, respell = false))

    test "the same directory spelled differently does not reopen the link route (symlink)":
      checkLinkForgeRefused(linkForgeRun("ss", hard = false, respell = true))

    test "the same directory spelled differently does not reopen the link route (hard link)":
      checkLinkForgeRefused(linkForgeRun("sh", hard = true, respell = true))

    template checkForgedStampCaught(res: MonitorResult) =
      ## The forged blessing's records DID reach the host (so nothing below is
      ## vacuous), each says which pin it was blessed under, and the host
      ## grades every one whose pin is not its own as a loss.
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      checkpoint($res.depFile.records.filterIt(it.kind == mrEventLoss).mapIt(
        it.detail))
      require connects.anyIt("blessed=1" in it)
      check res.depFile.records.anyIt(it.kind == mrEventLoss and
        BlessingPinLossDetail in it.detail)
      check res.completeness == mcIncomplete

    test "records written under a step's own pin and moved to the host afterwards are a loss":
      # Nothing is linked at an open: the child writes its records, honestly,
      # in the step's directory beside the step's pin, and the step moves its
      # fragments into the host's directory after the child has exited. The
      # step also drops the launcher's settings for the child: a child that
      # keeps them takes its directory and its blessing from them, not from
      # its environment (io_mon/monitor_settings), and could not do this.
      let rootSock = work / "mvr.sock"
      let ownSock = work / "mvo.sock"
      let ownDir = work / "mv-own"
      let ownDaemon = startDaemon(daemonBin, ownSock, work / "mvo.ready")
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      let script = "H=\"$REPRO_MONITOR_FRAGMENT_DIR\"; unset " &
        SettingsEnvVar & "; mkdir -p " &
        quoteShell(ownDir) & " && printf %s " &
        quoteShell(blessedPinContent(childValue)) & " > " &
        quoteShell(ownDir / BlessedPinFile) & " && REPRO_MONITOR_FRAGMENT_DIR=" &
        quoteShell(ownDir) & " " & BlessedVar & "=" & quoteShell(childValue) &
        " " & quoteShell(clientBin) & " " & quoteShell(ownSock) & " " &
        quoteShell(input) & " && mv " & quoteShell(ownDir) &
        "/*.iomon-frag \"$H/\""
      var res: MonitorResult
      try:
        res = hostRun(@[controlShell(), "-c", script],
          [(BlessedVar, "endpoint=unix:" & rootSock & ";client=" & SomeClient),
           ("REPRO_MONITOR_DEP_SHM_DISABLE", "1")],
          work / "moved.iomon")
      finally:
        stopDaemon(ownDaemon, clientBin, ownSock)
      check res.exitCode == 0
      checkForgedStampCaught(res)
      # The child started without the launcher's settings, which is itself
      # a loss.
      check res.depFile.records.anyIt(it.kind == mrEventLoss and
        "capture settings the launcher did not issue" in it.detail)

    test "a pin file rewritten during the run blesses nothing, and the child's start says so":
      # The step overwrites the host's own pin with a value of its own, then
      # starts a child carrying that value in the host's directory: the
      # child reads the rewritten pin through the genuine handle. Its
      # blessing comes from the launcher's settings (io_mon/monitor_settings),
      # the root's, which the spawn hook gives back to a child that keeps the
      # run's directory even if the step unsets the variable; so the
      # rewritten pin does not match it, nothing is blessed, and the child's
      # start is marked `blessed=diverged`.
      let rootSock = work / "rwr.sock"
      let ownSock = work / "rwo.sock"
      let ownDaemon = startDaemon(daemonBin, ownSock, work / "rwo.ready")
      let childValue = "endpoint=unix:" & ownSock & ";client=" & SomeClient
      let script = "printf %s " & quoteShell(blessedPinContent(childValue)) &
        " > \"$REPRO_MONITOR_FRAGMENT_DIR/" & BlessedPinFile & "\" && " &
        BlessedVar & "=" & quoteShell(childValue) & " " &
        quoteShell(clientBin) & " " & quoteShell(ownSock) & " " &
        quoteShell(input)
      var res: MonitorResult
      try:
        res = hostRun(@[controlShell(), "-c", script],
          [(BlessedVar, "endpoint=unix:" & rootSock & ";client=" & SomeClient),
           ("REPRO_MONITOR_DEP_SHM_DISABLE", "1")],
          work / "rewritten.iomon")
      finally:
        stopDaemon(ownDaemon, clientBin, ownSock)
      check res.exitCode == 0
      let connects = connectDetails(res.depFile)
      checkpoint($connects)
      require connects.anyIt(it.startsWith(ownSock))
      check not connects.anyIt("blessed=1" in it)
      check res.depFile.records.anyIt(it.kind == mrProcessStart and
        "blessed=diverged" in it.detail)
      check res.completeness == mcIncomplete

    test "a child that redirects its fragment directory is not blessed":
      redirectCase("ra", forgePin = false)

    test "a child that redirects its fragment directory and writes its own pin is not blessed":
      redirectCase("rb", forgePin = true)

    removeDir(work)
  else:
    test "the blessed daemon connection is graded here only on Linux (no-op on this platform)":
      check true
