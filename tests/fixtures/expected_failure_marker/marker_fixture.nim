## The program `tests/portable/test_expected_failure_marker.nim` builds and runs
## to see the marker's three outcomes. `IO_MON_MARKER_FIXTURE_MODE` selects the
## state of the "defect" (an environment variable, because `std/unittest` reads
## command-line arguments as test filters):
##
##   * `defect-present`: the fixture holds and the fixed behaviour does not.
##   * `fixed`:          the fixture holds and so does the fixed behaviour.
##   * `fixture-broken`: the fixture does not hold (and the defect is present).
import std/[os, unittest]

import expected_failure

let mode = getEnv("IO_MON_MARKER_FIXTURE_MODE")
doAssert mode in ["defect-present", "fixed", "fixture-broken"], mode

suite "expected-failure marker fixture":
  test "a must-pass neighbour":
    check true

  expectedFailure "the fixed behaviour holds":
    check mode != "fixture-broken"
    checkFixed mode == "fixed"

reportExpectedFailures()
