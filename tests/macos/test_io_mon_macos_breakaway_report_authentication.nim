## test_io_mon_macos_breakaway_report_authentication — the macOS run of the
## breakaway report authentication rows
## (docs/contributors/breakaway-report-authentication.md).
##
## The same rows as the Linux test
## (`tests/linux/test_io_mon_breakaway_report_authentication.nim`, which says
## what each one pins), from the one body in
## `tests/helpers/breakaway_auth_live.nim`, against the macOS shim and CLI:
## the pinned honest daemon's connection is exempt and its read folded; a
## version 1 file written out of the shim's sight, and a detached helper's
## version 2 report, are refused; an unpinned same-uid endpoint and an
## endpoint taken over before the run are not trusted. On macOS the host
## identifies the sender by its audit token (`LOCAL_PEERTOKEN`), the listener
## at the probe likewise, and the start time comes from
## `proc_pidinfo(PROC_PIDTBSDINFO)`.
##
## This is the only runtime verification of the macOS side; it must be run on
## a macOS host (breakaway-report-authentication.md §7).
##
## NO MOCKS. A freshly compiled CLI, the real interpose shim built from
## source, real C fixtures and sockets.

import std/[os, unittest]

when defined(macosx):
  import build_test_shim
  import breakaway_auth_live

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

suite "io-mon macOS breakaway report authentication (live)":
  when defined(macosx):
    # The v1raw row runs a test-only build that can mute its thread
    # (`-d:ioMonShimMuteTest`); see `breakawayAuthLiveSuite`.
    breakawayAuthLiveSuite(repoRoot, buildPrivateMacosShim(repoRoot),
      buildPrivateMacosShimWithFlags(repoRoot, ["-d:ioMonShimMuteTest"]), @[])
  else:
    test "the macOS breakaway report authentication rows are macOS-only":
      check true
