## test_io_mon_breakaway_report_under_interest — a breakaway report is judged
## the same way whatever the event interest, through the real CLI and shim.
##
## SINCE SENDER AUTHENTICATION. A version 1 report FILE is no longer trusted
## at all, whoever wrote it: the write-provenance check described below could
## not see a report written with a raw write(2) or by a detached helper, so a
## report now counts only when a trusted daemon's kernel credentials sent it
## over the run's socket (docs/contributors/breakaway-report-authentication.md,
## tests/linux/test_io_mon_breakaway_report_authentication.nim). The honest
## row below therefore grades `mcIncomplete` at every interest where it used
## to grade `mcComplete`; that change is the fix, and the property this file
## pins (no interest moves the grade) still holds. The forgery rows are
## unchanged. The authorship check, `reportAuthoredInTree` and the fold guard
## on `authorshipEvidenceMonitored` named below no longer exist, and the host
## no longer widens the interest it tells its shims while a report directory
## is set; the description is kept because it is what the rows were written
## against.
##
## THE PROPERTY. `docs/contributors/event-interest-filter.md` §6: no interest
## set can move the grade. A breakaway report that a monitored process wrote is
## a forgery (`writer.nim`, `reportAuthoredInTree`), and the merge tells who
## wrote it from the write records in the capture
## (`types.nim`, `AuthorshipObservations`). Those records sit in two
## categories: on Linux an `open(2)` for writing is an `mrFileOpen`
## (`file-reads`) and a stdio `fopen(..., "w")` is an `mrFileWrite`
## (`file-writes`). So the shims publish them under every interest and the host
## filter alone removes them, and the merge folds a report only when that holds
## (`authorshipEvidenceMonitored`).
##
## THE ROWS. One out-of-tree daemon serves one file, its own input, to a
## monitored client over a unix socket. Each row is one writer of the report
## captured at one interest:
##
##   * honest   — the daemon writes the report. It must be trusted at every
##                interest, so the connection is accounted for and the capture
##                grades `mcComplete`, as at full interest.
##   * stdio    — the client forges the report with `fopen(..., "w")`. Its only
##                write record is an `mrFileWrite`.
##   * redirect — the client prints the forged report and a shell redirect puts
##                it in the report directory. Its only write record is the
##                shell's `mrFileOpen` for writing: the client writes to
##                descriptor 1, which the shim never records.
##   * rename   — the client writes the forged report beside the report
##                directory and renames it into place. The report path is
##                named only by the rename's destination record, an
##                `mrFileWrite`.
##
## A forged report names a decoy instead of the file the daemon read, and
## passes every check its own lines can be held to (run id, a monitored client,
## an observed connection, `complete` with a read). It must be refused at every
## interest: the connection stays a loss, the capture grades `mcIncomplete`, and
## the decoy is not folded in.
##
## THE DEFECT THIS PINS. A shim gate that dropped the write records by category
## let the redirect forgery grade `mcComplete` under `--interest file-writes`
## (and `file-writes,proc`), and the stdio forgery under `--interest file-reads`
## (and `file-reads,proc`), while the full capture graded `mcIncomplete`. A fold
## refused whenever `file-writes` was left out closed the second and not the
## first, and moved the honest row to `mcIncomplete` under `file-reads`.
##
## CONTROL. With no report directory given to the capture, the honest
## client's connection is a loss at full interest although the daemon wrote its
## report: the honest rows grade `mcComplete` because the report is trusted, not
## because the connection went unseen.
##
## SCOPE. Every row also checks that its depfile holds only the kinds its
## interest asked for (`recordWanted`): the shims publish the write records under
## every interest, and the host filter still removes them after the merge.
##
## ISOLATED: the CLI runs with `unmonitoredEnv()`, and the file is in
## `repro.nim`'s `isolatesMonitor` list, so no outer monitor turns the capture
## into a nested one whose shims are told every category.
##
## LINUX-ONLY: the record each writer leaves is the Linux shim's.
##
## NO MOCKS. A freshly compiled CLI, the real preload shim built from source,
## real C fixtures, a real socket, and every grade read back from the `.iomon`
## bytes the CLI wrote.
##
## Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
## `proc` prints "Check failed" and the enclosing test still reports `[OK]`.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  fixtureDir = repoRoot / "tests" / "fixtures" / "breakaway_report"

type
  Writer = enum
    wHonest = "honest"
    wStdio = "stdio"
    wRedirect = "redirect"
    wRename = "rename"

  Row = object
    completeness: MonitorCompleteness
    ipcLoss: bool       ## the connection to the daemon is reported as a loss
    decoy: bool         ## the forged report's decoy read was folded in
    served: bool        ## the daemon's input was folded in from a report
    reports: int        ## report files in the directory after the run
    outside: int        ## records of a kind the interest did not ask for

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc lossSummary(dep: MonitorDepFile): string =
  for r in dep.records:
    if r.kind == mrEventLoss:
      result.add "\n      loss: " & r.detail

suite "io-mon breakaway report under every event interest (live)":
  when defined(linux):
    # Short: a unix socket path has room for 107 bytes.
    let work = "/tmp" / ("iomon-bri-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)

    let snoopBin = work / "io-mon"
    let cliBuild = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"),
      "--path:" & hooksSrc,
      "--nimcache:" & (work / "nimcache"),
      "--out:" & snoopBin,
      snoopSrc])
    checkpoint("nim c io_mon_snoop: " & cliBuild.output)
    require cliBuild.code == 0

    let shimLib = buildPrivateLinuxShim(repoRoot)
    require shimLib.len > 0

    let daemonBin = work / "daemon"
    let clientBin = work / "client"
    for (src, bin) in [(fixtureDir / "daemon.c", daemonBin),
                       (fixtureDir / "client.c", clientBin)]:
      let cc = run(getEnv("CC", "cc"), @[src, "-o", bin])
      checkpoint("cc " & src & ": " & cc.output)
      require cc.code == 0

    let served = work / "served.h"
    writeFile(served, "#define SERVED_BY_THE_DAEMON 1\n")
    let reportDir = work / "reports"
    createDir(reportDir)
    let sock = work / "d.sock"
    let ready = work / "daemon.ready"

    # The daemon is a child of this test, which is not monitored: it is out of
    # every capture's tree.
    let daemon = startProcess(daemonBin, args = @[sock, ready, reportDir],
      options = {poStdErrToStdOut, poParentStreams})
    var waited = 0
    while not (fileExists(ready) and readFile(ready).strip().len > 0) and
        waited < 200:
      sleep(25)
      inc waited
    require fileExists(ready)

    proc capture(tag: string; writer: Writer; interest: string;
                 withReportDir = true): Row =
      for kind, p in walkDir(reportDir):
        if kind == pcFile: removeFile(p)
      let depfile = work / (tag & ".iomon")
      removeFile(depfile)
      # No outer monitor's settings: under `repro test` they would make the
      # CLI host a nested capture whose shims are told every category,
      # whatever `--interest` says (`unmonitoredEnv`; this file is in
      # `repro.nim`'s `isolatesMonitor` list).
      var env = unmonitoredEnv()
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib
      if withReportDir:
        env["IO_MON_BREAKAWAY_REPORT_DIR"] = reportDir
      else:
        env.del("IO_MON_BREAKAWAY_REPORT_DIR")
      let command =
        case writer
        of wHonest: @[clientBin, "honest", sock, served]
        of wStdio: @[clientBin, "stdio", sock, served]
        of wRename: @[clientBin, "rename", sock, served]
        of wRedirect:
          # `; exit $?` keeps the shell from replacing itself with the client:
          # the redirect's open is the shell's, in a child it forked.
          @["sh", "-c", "\"$0\" stdout \"$1\" \"$2\" > \"$3\"; exit $?",
            clientBin, sock, served, reportDir / "forged.io-mon-report"]
      let interestFlag =
        if interest.len > 0: @["--interest", interest] else: @[]
      let cap = run(snoopBin,
        @["run"] & interestFlag & @["--depfile", depfile, "--"] & command, env)
      doAssert cap.code == 0, tag & " capture failed: " & cap.output
      let dep = readMonitorDepFile(depfile)
      result.completeness = dep.completeness
      result.ipcLoss = dep.records.anyIt(it.kind == mrEventLoss and
        IpcPeerLossPrefix in it.detail)
      result.decoy = dep.records.anyIt(it.path.endsWith(".decoy"))
      result.served = dep.records.anyIt(it.path == served and
        "breakaway-daemon-report" in it.detail)
      # The shims publish the write records under every interest; the host
      # filter must still remove them, with every other kind the interest left
      # out, so the depfile holds only what was asked for.
      let asked = parseInterestTokens(interest)
      result.outside = dep.records.countIt(not recordWanted(asked, it.kind))
      for kind, p in walkDir(reportDir):
        if kind == pcFile and p.endsWith(BreakawayReportExt): inc result.reports
      echo "  ", tag, ": completeness=", dep.completeness,
        " records=", dep.records.len, " reports=", result.reports,
        lossSummary(dep)

    const Interests = ["", "file-reads", "file-writes", "file-reads,proc",
                       "file-writes,proc", "proc"]
      ## `""` is the full interest: no `--interest` flag at all.

    proc label(interest: string): string =
      if interest.len == 0: "full" else: interest

    test "control: with no report directory the connection is a loss":
      # The daemon still writes its report; the capture is not told where to
      # look for it.
      let row = capture("control", wHonest, "", withReportDir = false)
      check row.reports == 1
      check row.outside == 0
      check row.ipcLoss
      check row.completeness == mcIncomplete

    test "an honest daemon's version 1 report file is refused at every interest":
      for interest in Interests:
        let row = capture("honest-" & label(interest), wHonest, interest)
        checkpoint("honest at " & label(interest))
        # Anti-vacuity: the daemon did write a report for this connection. A
        # file cannot be attributed to its writer, so it counts for nothing:
        # the connection stays a loss and the daemon's input is not folded.
        check row.reports == 1
        check row.outside == 0
        check not row.served
        check row.ipcLoss
        check row.completeness == mcIncomplete

    test "a report forged through stdio is refused at every interest":
      for interest in Interests:
        let row = capture("stdio-" & label(interest), wStdio, interest)
        checkpoint("stdio forgery at " & label(interest))
        check row.reports == 1
        check row.outside == 0
        check row.ipcLoss
        check not row.decoy
        check row.completeness == mcIncomplete

    test "a report forged through a shell redirect is refused at every interest":
      for interest in Interests:
        let row = capture("redirect-" & label(interest), wRedirect, interest)
        checkpoint("redirect forgery at " & label(interest))
        check row.reports == 1
        check row.outside == 0
        check row.ipcLoss
        check not row.decoy
        check row.completeness == mcIncomplete

    test "a report forged by a rename into the report directory is refused at every interest":
      for interest in Interests:
        let row = capture("rename-" & label(interest), wRename, interest)
        checkpoint("rename forgery at " & label(interest))
        check row.reports == 1
        check row.outside == 0
        check row.ipcLoss
        check not row.decoy
        check row.completeness == mcIncomplete

    kill(daemon)
    discard daemon.waitForExit()
    daemon.close()
    removeDir(work)
  else:
    test "the breakaway report interest rows are Linux-only":
      check true
