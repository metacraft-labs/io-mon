## The strict expected-failure marker (`tests/helpers/expected_failure.nim`)
## reports each of its three outcomes the way the suite needs.
##
## A case marked `expectedFailure` keeps the assertion the fix must satisfy
## (`checkFixed`). The suite stays green only while the defect is present and
## the fixture holds. It goes red when the defect is fixed without the case
## being made must-pass (UNEXPECTED PASS), and when the fixture breaks. The
## marker reads `std/unittest` internals, so this runs on every OS and catches
## a Nim upgrade that changes them.
##
## Mocks: none. The fixture program is compiled with the real compiler and run
## as a child, and each outcome is read from its exit status and its output.
import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  fixtureSrc = repoRoot / "tests" / "fixtures" / "expected_failure_marker" /
    "marker_fixture.nim"
  CaseName = "EXPECTED FAILURE: the fixed behaviour holds"

suite "the strict expected-failure marker":
  let work = getTempDir() / ("io-mon-xfail-marker-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let bin = work / "marker_fixture".addFileExt(ExeExt)
  let nim = findExe("nim")
  require nim.len > 0
  let (buildOut, buildCode) = execCmdEx(quoteShell(nim) &
    " c --hints:off --warnings:off" &
    " --path:" & quoteShell(repoRoot / "tests" / "helpers") &
    " --nimcache:" & quoteShell(work / "nimcache") &
    " --out:" & quoteShell(bin) & " " & quoteShell(fixtureSrc))
  checkpoint("nim c marker_fixture: " & buildOut)
  require buildCode == 0

  proc runMode(mode: string): tuple[output: string; code: int] =
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["IO_MON_MARKER_FIXTURE_MODE"] = mode
    let p = startProcess(bin, env = env, options = {poStdErrToStdOut})
    result.output = p.outputStream.readAll()
    result.code = p.waitForExit()
    p.close()
    echo "  [", mode, "] exit ", result.code
    for line in result.output.splitLines():
      if line.len > 0: echo "    | ", line

  test "while the defect is present the case is green and says so":
    let r = runMode("defect-present")
    check r.code == 0
    check "[DEFECT STILL PRESENT]" in r.output
    check "marker_fixture.nim(" in r.output
    check "[OK] " & CaseName in r.output
    check "[OK] a must-pass neighbour" in r.output
    check "[EXPECTED-FAILURE] 1 known defect(s)" in r.output
    check "UNEXPECTED PASS" notin r.output

  test "once the defect is fixed the case is red with UNEXPECTED PASS":
    let r = runMode("fixed")
    check r.code != 0
    check "UNEXPECTED PASS" in r.output
    check "[FAILED] " & CaseName in r.output
    check "[OK] a must-pass neighbour" in r.output
    check "[DEFECT STILL PRESENT]" notin r.output

  test "a broken fixture is red and is not taken for the defect":
    let r = runMode("fixture-broken")
    check r.code != 0
    check "Check failed" in r.output
    check "[FAILED] " & CaseName in r.output
    check "UNEXPECTED PASS" notin r.output
    check "[EXPECTED-FAILURE]" notin r.output

  removeDir(work)
