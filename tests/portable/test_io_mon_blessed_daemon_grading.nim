## A connect the shim found to be the blessed daemon is not an out-of-tree
## IPC loss; every other connect is graded exactly as before.
##
## The shim decides, inside the monitored process, whether a connect reached
## the endpoint named in `REPRO_MONITOR_BLESSED_DAEMON` with its identity
## intact (an exact path, a socket owned by and peered with the process's own
## uid), and marks such a record `blessed=1`. This file grades the WRITER's
## side of that contract on synthetic records: only an unambiguous mark
## exempts, and only the record that carries it.
##
## NO MOCKS: `unmonitoredSubtreeLossDetails` is the production grading, fed
## records shaped as the shim writes them.

import foreign_preload_isolation

import std/[strutils, unittest]

import io_mon/types
import io_mon/writer

const
  Sock = "/var/folders/xy/T/ah/trace-AbC/cmdtrace.sock"
  Other = "/var/run/some-other-daemon.sock"

proc connectTo(path: string; detail: string): MonitorRecord =
  MonitorRecord(kind: mrIpcConnect, observationKind: moIpcConnect,
    osPid: 10, childOsPid: 4242, path: path,
    detail: "connect af_unix peer=4242 " & detail)

suite "the blessed daemon connection is not an IPC loss":
  test "a connect the shim marked blessed is no loss":
    check unmonitoredSubtreeLossDetails(
      [connectTo(Sock, "blessed=1 nonce=1")]).len == 0

  test "the same connect without the mark is still a loss":
    let details = unmonitoredSubtreeLossDetails(
      [connectTo(Sock, "nonce=1")])
    check details.len == 1

  test "only the value 1 blesses":
    for detail in ["blessed=0", "blessed=", "blessed=yes", "blessed=11"]:
      checkpoint detail
      check unmonitoredSubtreeLossDetails(
        [connectTo(Sock, detail & " nonce=1")]).len == 1

  test "a duplicated mark is ambiguous and fails closed":
    check unmonitoredSubtreeLossDetails(
      [connectTo(Sock, "blessed=1 blessed=1 nonce=1")]).len == 1

  test "a blessed connect does not excuse a connect to another endpoint":
    let details = unmonitoredSubtreeLossDetails([
      connectTo(Sock, "blessed=1 nonce=1"),
      connectTo(Other, "nonce=2")])
    require details.len == 1
    check Other in details[0]
