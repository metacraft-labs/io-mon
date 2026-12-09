## A terminated CLI host ends its capture: the monitored tree is stopped and
## the scratch directories are deleted, and the host still dies by the signal.
##
## No mocks: the real CLI, built privately from `cmd/io_mon_snoop.nim`,
## monitors this executable, which records its pid and sleeps. The host gets a
## private `TMPDIR`, so every `repro-fs-snoop-*` directory it creates can be
## counted, and none belonging to another process can be.
##
## Before the fix, a SIGTERM to the host ended it at once: the sleeping child
## ran on as an orphan, and the fragment directory (on macOS, the sandbox-tools
## directory too) stayed in `TMPDIR`. A host stopped that way during a large
## test action on macOS left 18 GB behind.
import foreign_preload_isolation

import std/[os, osproc, posix, sequtils, strtabs, strutils, tempfiles, times,
  unittest]
import io_mon
import fixture_cleanup

if paramCount() == 2 and paramStr(1) == "--sleeping-child":
  writeFile(paramStr(2), $getCurrentProcessId())
  sleep(60_000)
  quit(0)

proc scratchDirs(root: string): seq[string] =
  for kind, path in walkDir(root):
    if kind == pcDir and path.extractFilename.startsWith("repro-fs-snoop-"):
      result.add(path.extractFilename)

proc alive(pid: int): bool =
  pid > 0 and posix.kill(Pid(pid), 0) == 0

proc waitUntil(deadline: Duration; cond: proc (): bool): bool =
  let stop = getTime() + deadline
  while getTime() < stop:
    if cond():
      return true
    sleep(50)
  cond()

suite "a terminated CLI host ends its capture":
  # SIGINT matters on its own: its disposition in a Nim program is the
  # runtime's handler, not SIG_DFL, and the host must still take it over.
  for sigName in ["SIGTERM", "SIGHUP", "SIGINT"]:
    test "on " & sigName & " the tree is stopped, the scratch is deleted, " &
        "and the host dies by the signal":
      let sig =
        case sigName
        of "SIGTERM": SIGTERM
        of "SIGHUP": SIGHUP
        else: SIGINT
      let work = createTempDir("io-mon-cli-term-", "")
      defer: removeFixtureTree(work)
      let tmp = work / "tmp"
      createDir(tmp)
      let repo = currentSourcePath.parentDir.parentDir.parentDir
      var cli = getEnv("IO_MON_TERMINATION_CLI")
      if cli.len == 0:
        cli = work / "io-mon"
        let build = execCmdEx(quoteShellCommand(@[findExe("nim"), "c",
          "--hints:off", "--threads:on", "--nimcache:" & work / "nimcache",
          "--out:" & cli, repo / "cmd" / "io_mon_snoop.nim"]))
        checkpoint(build.output)
        require build.exitCode == 0
      let buildShim = execCmdEx(quoteShellCommand(@["bash",
        repo / "scripts" / "build_shim.sh"]), workingDir = repo)
      checkpoint(buildShim.output)
      require buildShim.exitCode == 0
      let shimLib = findShimLibrary()
      require shimLib.len > 0
      let pidFile = work / "child.pid"
      var env = newStringTable(modeCaseSensitive)
      for k, v in envPairs():
        env[k] = v
      env["TMPDIR"] = tmp
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib
      let host = startProcess(cli, env = env, args = @["run",
        "--depfile", work / "evidence.iomon", "--", getAppFilename(),
        "--sleeping-child", pidFile], options = {poParentStreams})
      var childPid = 0
      defer:
        if alive(childPid):
          discard posix.kill(Pid(childPid), SIGKILL)
        if host.running:
          host.kill()
        host.close()
      require waitUntil(initDuration(seconds = 60), proc (): bool =
        fileExists(pidFile) and readFile(pidFile).len > 0)
      childPid = parseInt(readFile(pidFile).strip)
      check alive(childPid)
      # Positive control: the host did create scratch in the private TMPDIR,
      # so "none left" below is a statement about these directories.
      check scratchDirs(tmp).anyIt(it.startsWith("repro-fs-snoop-fragments-"))
      checkpoint("scratch while running: " & scratchDirs(tmp).join(" "))

      require posix.kill(Pid(host.processID), sig) == 0
      require waitUntil(initDuration(seconds = 30), proc (): bool =
        not host.running)
      let code = host.waitForExit()
      checkpoint("host exit code " & $code)
      # osproc reports a signalled process the way a shell does.
      check code == 128 + int(sig)
      check waitUntil(initDuration(seconds = 10), proc (): bool =
        not alive(childPid))
      checkpoint("scratch after: " & scratchDirs(tmp).join(" "))
      check scratchDirs(tmp).len == 0

# The same guarantee for a host that is itself monitored: the CLI run inside an
# enclosing `io-mon run`, as it runs inside a monitored build or test action.
# The enclosing Linux shim installs its own flush-and-re-raise handler for
# SIGHUP, SIGINT and SIGTERM in every process it enters, the host included, so
# the host's guard has to recognise that handler as the default disposition.
# Before it did, SIGTERM and SIGHUP ended such a host at once: the child ran on
# and the scratch stayed (SIGINT passed only because the Nim runtime replaces
# the shim's SIGINT handler with its own). Linux only: the macOS and Windows
# shims install no handler for these signals.
when defined(linux):
  suite "a terminated CLI host under an enclosing io-mon capture ends its capture":
    for sigName in ["SIGTERM", "SIGHUP", "SIGINT"]:
      test "on " & sigName & " the inner tree is stopped and the inner " &
          "scratch is deleted":
        let sig =
          case sigName
          of "SIGTERM": SIGTERM
          of "SIGHUP": SIGHUP
          else: SIGINT
        let work = createTempDir("io-mon-cli-term-nested-", "")
        defer: removeFixtureTree(work)
        # The inner host's TMPDIR is its own, so the enclosing host's scratch
        # is never counted below.
        let tmp = work / "tmp"
        let outerTmp = work / "outer-tmp"
        createDir(tmp)
        createDir(outerTmp)
        let repo = currentSourcePath.parentDir.parentDir.parentDir
        var cli = getEnv("IO_MON_TERMINATION_CLI")
        if cli.len == 0:
          cli = work / "io-mon"
          let build = execCmdEx(quoteShellCommand(@[findExe("nim"), "c",
            "--hints:off", "--threads:on", "--nimcache:" & work / "nimcache",
            "--out:" & cli, repo / "cmd" / "io_mon_snoop.nim"]))
          checkpoint(build.output)
          require build.exitCode == 0
        let buildShim = execCmdEx(quoteShellCommand(@["bash",
          repo / "scripts" / "build_shim.sh"]), workingDir = repo)
        checkpoint(buildShim.output)
        require buildShim.exitCode == 0
        let shimLib = findShimLibrary()
        require shimLib.len > 0
        let pidFile = work / "child.pid"
        var env = newStringTable(modeCaseSensitive)
        for k, v in envPairs():
          env[k] = v
        env["TMPDIR"] = outerTmp
        env["REPRO_MONITOR_SHIM_LIB"] = shimLib
        # The shell execs the inner host in place, so the sleeping child's
        # parent is the inner host itself.
        let inner = "TMPDIR=" & quoteShell(tmp) & " exec " & quoteShellCommand(
          @[cli, "run", "--depfile", work / "evidence.iomon", "--",
          getAppFilename(), "--sleeping-child", pidFile])
        let outer = startProcess(cli, env = env, args = @["run",
          "--depfile", work / "outer.iomon", "--", "/bin/sh", "-c", inner],
          options = {poParentStreams})
        var childPid = 0
        defer:
          if alive(childPid):
            discard posix.kill(Pid(childPid), SIGKILL)
          if outer.running:
            outer.kill()
          outer.close()
        require waitUntil(initDuration(seconds = 60), proc (): bool =
          fileExists(pidFile) and readFile(pidFile).len > 0)
        childPid = parseInt(readFile(pidFile).strip)
        check alive(childPid)
        # The inner host is the child's parent. Confirm it is the CLI before
        # signalling it, so the test can never signal some other process.
        let stat = readFile("/proc/" & $childPid & "/stat")
        let innerHost = parseInt(stat[stat.rfind(')') + 2 .. ^1].
          splitWhitespace()[1])
        require expandSymlink("/proc/" & $innerHost & "/exe") ==
          expandFilename(cli)
        # Positive controls: the inner host runs under the enclosing shim,
        # whose handler holds the signal before the guard is consulted, and it
        # did create scratch in its private TMPDIR.
        check "librepro_monitor_shim" in readFile("/proc/" & $innerHost & "/maps")
        check scratchDirs(tmp).anyIt(it.startsWith("repro-fs-snoop-fragments-"))
        checkpoint("scratch while running: " & scratchDirs(tmp).join(" "))

        require posix.kill(Pid(innerHost), sig) == 0
        # The enclosing host finishes once its root, the inner host, has ended.
        require waitUntil(initDuration(seconds = 30), proc (): bool =
          not outer.running)
        let outerCode = outer.waitForExit()
        checkpoint("enclosing host exit code " & $outerCode)
        # The enclosing host reports its root's status as a shell does, so
        # this says the inner host still died by the signal: the shim's
        # handler, restored on release, re-raised it under `SIG_DFL`.
        check outerCode == 128 + int(sig)
        check waitUntil(initDuration(seconds = 10), proc (): bool =
          not alive(childPid))
        checkpoint("scratch after: " & scratchDirs(tmp).join(" "))
        check scratchDirs(tmp).len == 0
