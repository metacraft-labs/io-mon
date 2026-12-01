## STRICT EXPECTED FAILURE: a case that demonstrates a known defect that is
## not fixed yet. It stays in the suite without turning it red, and a fix (or
## an accidental one) cannot go unnoticed.
##
## `std/unittest` has no expected-failure marker, and the two obvious
## substitutes are both wrong. A skipped case asserts nothing in either
## direction. A case whose assertion is inverted (`check not fixed`) asserts the
## DEFECT: the fix turns it red for the wrong reason, and a reader takes the
## defect for the specification. This module keeps the assertion as the fix
## must satisfy it and changes only how its outcome is reported:
##
##   * `checkFixed cond` is the claim the defect breaks, written the way the fix
##     must make it hold. While `cond` is false it prints
##     `[DEFECT STILL PRESENT] <file>(<line>): <cond>` and the case goes on.
##   * Every ordinary `check` and `require` in the case is the FIXTURE: the
##     setup really did what the scenario needs (the capture ran, the input was
##     read, the child was killed where it had to be). A failing `check` fails
##     the case as usual, so a broken fixture is never taken for the defect.
##   * The case passes, reported as `[OK] EXPECTED FAILURE: <name>`, only when
##     every `check` held AND at least one `checkFixed` did not.
##   * When every `checkFixed` holds, the case FAILS with `UNEXPECTED PASS`, and
##     so does the test program, the suite and CI. That is the signal that the
##     defect is gone: make the case must-pass by renaming `expectedFailure` to
##     `test` and each `checkFixed` to `check`, with no assertion weakened.
##
## A module that uses this calls `reportExpectedFailures()` once at its end, so
## the roll-up of defects still present is printed after the unittest output
## and cannot be read as part of the [OK] count.
##
## It reads unittest's injected `testStatusIMPL` after the body, which is
## internal to `std/unittest`. `tests/portable/test_expected_failure_marker.nim`
## runs all three outcomes on every OS, so a Nim upgrade that breaks this is red.
##
## Ported from nim-shm-gset `tests/expected_failure.nim`.

import std/unittest

var gDefectsSeen: seq[string]
var gInExpectedFailure: bool
var gExpectedFailures: seq[string]

template checkFixed*(cond: untyped) =
  ## The assertion the fix must satisfy. Only valid inside `expectedFailure`.
  bind gDefectsSeen, gInExpectedFailure
  doAssert gInExpectedFailure, "checkFixed used outside expectedFailure"
  if not (cond):
    let ii = instantiationInfo(fullPaths = false)
    let msg = ii.filename & "(" & $ii.line & "): " & astToStr(cond)
    echo "    [DEFECT STILL PRESENT] ", msg
    gDefectsSeen.add msg

template expectedFailure*(name: string; body: untyped) =
  ## A `test` that demonstrates a defect that is not fixed yet. See the module
  ## header for what passes, what fails and what to do on an unexpected pass.
  bind gDefectsSeen, gInExpectedFailure, gExpectedFailures
  test "EXPECTED FAILURE: " & name:
    gDefectsSeen.setLen(0)
    gInExpectedFailure = true
    try:
      body
    finally:
      gInExpectedFailure = false
    if testStatusIMPL == TestStatus.OK:
      if gDefectsSeen.len > 0:
        gExpectedFailures.add name
      else:
        checkpoint("UNEXPECTED PASS: every checkFixed assertion holds, so " &
          "the defect this case demonstrates looks fixed. Make the case " &
          "must-pass (rename expectedFailure to test and each checkFixed " &
          "to check) and close the record that describes the defect.")
        fail()

proc reportExpectedFailures*() =
  ## Print the roll-up of the defects this module demonstrated. Call once, at
  ## the end of a test module that uses `expectedFailure`.
  if gExpectedFailures.len > 0:
    echo ""
    echo "[EXPECTED-FAILURE] ", gExpectedFailures.len,
      " known defect(s) are still present; each case asserts the fixed ",
      "behaviour and turns red when that behaviour arrives:"
    for n in gExpectedFailures: echo "    - ", n
