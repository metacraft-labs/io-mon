## test_io_mon_breakaway_report_authentication — a breakaway report counts only
## when a trusted daemon's kernel credentials sent it, through the real CLI,
## shim and socket.
##
## THE PROPERTY (docs/contributors/breakaway-report-authentication.md). A
## report decides which inputs a daemon's work adds to the depfile and whether
## a connection to a process io-mon cannot see costs completeness. So it may
## count only when io-mon established, by means the monitored command cannot
## influence, that a daemon the invoker configured sent it: the host takes the
## listener's pid, uid and start time for each endpoint in
## `IO_MON_BREAKAWAY_DAEMONS` before the command starts, and compares them
## with the kernel's credentials for each connection to the run's report
## socket (`IO_MON_BREAKAWAY_REPORT_SOCKET`). Nothing the command can see (the
## run id, the socket path, the nonce, its own records) stands in for that.
##
## THE ROWS. One out-of-tree daemon, a child of this unmonitored test and named
## in `IO_MON_BREAKAWAY_DAEMONS` pinned to its pid and start time
## (`<socket>@<pid>+<start>`, the start read as a launcher would), serves
## one file to a monitored client over a unix socket. The client reads the nonce of its connection back from the
## shim. Each row is one author of the report:
##
##   * v1raw         the client forges a version 1 report file in
##                   `IO_MON_BREAKAWAY_REPORT_DIR` that no write record names:
##                   it switches the shim's recording off for its thread,
##                   creates the file and writes it with a raw
##                   `syscall(SYS_write)`. The shim exported such a switch
##                   (`repro_monitor_shim_disable_current_thread`) to every
##                   process when this row was written; it is removed, so the
##                   row now runs a private shim built with the test-only
##                   define `-d:ioMonShimMuteTest`, whose
##                   `repro_test_shim_mute_current_thread` stands for any
##                   write the capture does not see. Its checks are
##                   unchanged.
##                   The old check (refusing a report file a monitored process
##                   was recorded writing, ROUND-3 S3a) cannot see that author,
##                   and accepted the report: at the parent of the commit that
##                   added this file the forgery graded `mcComplete` with the
##                   decoy folded in. It is now refused, as every version 1
##                   file is, and named in an event loss.
##   * helper-self   a helper the client detached (fork, setsid, fork)
##                   delivers a version 2 report over the run's socket naming
##                   itself as the daemon;
##   * helper-daemon the same helper names the real daemon's pid, with the
##                   client's real nonce: only the kernel's account of the
##                   sender tells it from the daemon. The helper's own
##                   connection to the report socket is a loss in both, so
##                   what the authentication alone decides is that the decoy
##                   is not folded in;
##   * unpinned      the real daemon, named without a pin: it runs as the
##                   test's own uid, so it could be anyone's and is not
##                   trusted;
##   * rebound       another listener took the endpoint over before the run
##                   (as a helper left by an earlier build step could): not
##                   trusted unpinned, nor pinned to the original daemon;
##   * wrong-start   (Linux) the right pid with another start time, as when
##                   the daemon died and its pid was reused: not trusted;
##   * reuse         a descriptor number reused after close(2), or replaced
##                   by dup2(2), never hands out a stale nonce.
##   * honest        the CONTROL: the daemon delivers a version 2 report for
##                   the recorded connection and its nonce. The connection is
##                   exempt and the daemon's input is folded in, so the capture
##                   grades `mcComplete`, at every event interest.
##
## A forged report names a decoy instead of the file the daemon read. It must
## be refused: the connection stays a loss, the capture grades `mcIncomplete`,
## and the decoy is not in the depfile.
##
## ANTI-VACUITY. Without `IO_MON_BREAKAWAY_DAEMONS` the honest daemon's report
## counts for nothing (the connection is a loss), so the control grades
## `mcComplete` because the report is trusted, not because the connection went
## unseen. A falsifying mutation that makes the credential comparison of
## breakaway-report-authentication.md §4 always succeed (`identitiesEqual` in
## `io_mon/breakaway_auth`) turns the helper-daemon and rebound rows red.
##
## ISOLATED: the CLI runs with `unmonitoredEnv()`, and the file is in
## `repro.nim`'s `isolatesMonitor` list, so no outer monitor turns the capture
## into a nested one.
##
## The rows themselves are in `tests/helpers/breakaway_auth_live.nim`, shared
## with the macOS test
## (`tests/macos/test_io_mon_macos_breakaway_report_authentication.nim`).
##
## NO MOCKS. A freshly compiled CLI, the real preload shim built from source,
## real C fixtures, real sockets, and every grade read back from the `.iomon`
## bytes the CLI wrote.

import foreign_preload_isolation

import std/[os, unittest]

import build_test_shim
import breakaway_auth_live

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

suite "io-mon breakaway report authentication (live)":
  when defined(linux):
    breakawayAuthLiveSuite(repoRoot, buildPrivateLinuxShim(repoRoot),
      buildPrivateLinuxShimWithFlags(repoRoot, ["-d:ioMonShimMuteTest"]),
      @["-ldl"])
  else:
    test "breakaway report authentication rows are Linux-only here":
      check true
