## A monitor start reclaims the scratch directories of a host that is gone.
##
## A host that dies without releasing (SIGKILL, a crash, a power cut) leaves
## its `repro-fs-snoop-*` directories in the temporary directory. Their names
## carry the creating host's pid and creation time
## (`<prefix>-<pid>-<unix>-<ns>-<nonce>`), which is enough to tell a dead
## creator from a live one. Before this, nothing ever removed them; on macOS
## one such directory held 18 GB of fragments.
##
## No mocks: the real CLI, built privately, runs one monitored command in a
## private `TMPDIR` holding planted directories. Which of them survive is the
## assertion. The dead pid is a real process this test started and reaped.
import foreign_preload_isolation

import std/[algorithm, os, osproc, strtabs, strutils, tempfiles, times,
  unittest]
import io_mon
import fixture_cleanup

proc entries(root: string): seq[string] =
  for kind, path in walkDir(root):
    if kind == pcDir:
      result.add(path.extractFilename)
  result.sort()

proc plant(root, name: string) =
  createDir(root / name)
  writeFile(root / name / "fragment.iomon-frag", "x")

suite "a monitor start reclaims a dead host's scratch":
  test "dead and reused creators are reclaimed, live ones and others kept":
    let work = createTempDir("io-mon-reclaim-", "")
    defer: removeFixtureTree(work)
    let tmp = work / "tmp"
    createDir(tmp)
    let repo = currentSourcePath.parentDir.parentDir.parentDir
    var cli = getEnv("IO_MON_RECLAIM_CLI")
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

    # A real pid that is now dead: started, then reaped.
    let gone = startProcess("/bin/sh", args = @["-c", "exit 0"])
    let deadPid = gone.processID
    discard gone.waitForExit()
    gone.close()
    let selfPid = getCurrentProcessId()
    let now = getTime().toUnix
    let deadFragments = "repro-fs-snoop-fragments-" & $deadPid & "-" & $now & "-1-1"
    let deadSandbox = "repro-fs-snoop-sandbox-tools-" & $deadPid & "-" & $now & "-2-2"
    let deadCliRoot = "repro-fs-snoop-" & $deadPid & "-" & $now & "-3-3"
    # This process is alive and started before `now`: its directory is kept.
    let liveFragments = "repro-fs-snoop-fragments-" & $selfPid & "-" & $now & "-4-4"
    # The same live pid, but the directory predates the process by a day: the
    # pid was reused, so the directory's creator is gone.
    let reusedFragments = "repro-fs-snoop-fragments-" & $selfPid & "-" &
      $(now - 86_400) & "-5-5"
    let unrelated = "repro-fs-snoop-notes"
    for name in [deadFragments, deadSandbox, deadCliRoot, liveFragments,
                 reusedFragments, unrelated]:
      plant(tmp, name)

    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      env[k] = v
    env["TMPDIR"] = tmp
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    proc runOnce(tag: string): int =
      let p = startProcess(cli, env = env, args = @["run", "--depfile",
        work / (tag & ".iomon"), "--", "/bin/sh", "-c", "exit 0"],
        options = {poParentStreams})
      result = p.waitForExit()
      p.close()

    check runOnce("first") == 0
    checkpoint("after first run: " & entries(tmp).join(" "))
    check entries(tmp) == @[liveFragments, unrelated].sorted()

    # Rate limit: a start within the sweep interval does not sweep again, so a
    # dead directory planted now survives the next run.
    let laterDead = "repro-fs-snoop-fragments-" & $deadPid & "-" & $now & "-6-6"
    plant(tmp, laterDead)
    check runOnce("second") == 0
    checkpoint("after second run: " & entries(tmp).join(" "))
    check laterDead in entries(tmp)
