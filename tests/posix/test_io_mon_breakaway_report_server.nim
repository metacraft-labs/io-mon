## test_io_mon_breakaway_report_server — the run's breakaway report socket
## stops in bounded time, whatever is connecting to it
## (docs/contributors/breakaway-report-authentication.md §4).
##
## The host serves the socket from before the monitored command starts until
## the merge, and the merge waits for it to stop. Anything in the tree, of the
## host's own uid, can connect to it. So a flood of connections must not keep
## the host serving: it accepts at most 32 connections per wake-up, closes
## every connection that is not from a trusted daemon unread, and after the
## stop accepts at most the listen backlog once and closes the socket. A
## trusted daemon that never finishes its report is cut off at its deadline.
##
## The rows:
##
##   * flood    four threads connect and disconnect as fast as they can while
##              the host stops: the stop returns well inside a second.
##   * stalled  a connection from a trusted sender (this process, pinned to
##              its own pid) that never reaches end-of-file: the stop returns
##              once its deadline (`ReportConnectionDeadlineMs`) is up, and
##              the report is discarded, not delivered.
##   * control  the same trusted sender waiting for the acknowledgement,
##              writing a report and closing: the report is delivered, so the
##              stalled row is about the deadline and not about a sender the
##              server never accepted.
##   * early    a trusted sender that closes without waiting for the
##              acknowledgement: refused and counted as a lost sender, and
##              the stop does not wait for it.
##
## No mocks: the real server, real sockets.

import foreign_preload_isolation

import std/[atomics, monotimes, net, os, posix, times, unittest]

when defined(linux) or defined(macosx):
  import io_mon/breakaway_auth
  import io_mon/breakaway_socket

  var flooding: Atomic[bool]

  proc flood(path: string) {.thread.} =
    while flooding.load():
      try:
        let s = newSocket(Domain.AF_UNIX, SockType.SOCK_STREAM, Protocol.IPPROTO_IP)
        try:
          s.connectUnix(path)
        except OSError:
          discard
        s.close()
      except OSError:
        discard

  proc selfIdentity(): seq[DaemonIdentity] =
    ## This process as a trusted daemon: a probe, pinned to its own pid, of
    ## a socket it listens on itself (another report server's).
    var probeServer = startReportServer(@[])
    result = @[probeDaemonEndpoint(
      # With the start time where it can be read (Linux), so a host that can
      # switch uids (a CI runner as root) still takes the pin.
      DaemonEndpoint(path: probeServer.path, pin: uint64(getpid()),
        pinStartTime: startTimeOf(uint64(getpid()))),
      hostUid = int64(geteuid()), hostCanSwitchUid = hostCanSwitchUid())]
    discard stopReportServer(probeServer)

suite "breakaway report socket stops in bounded time":
  when defined(linux) or defined(macosx):
    test "a flood of connections does not keep the host serving":
      var server = startReportServer(@[])
      flooding.store(true)
      var threads: array[4, Thread[string]]
      for t in threads.mitems:
        createThread(t, flood, server.path)
      sleep(300)
      let started = getMonoTime()
      let stopped = stopReportServer(server)
      let took = (getMonoTime() - started).inMilliseconds
      flooding.store(false)
      joinThreads(threads)
      echo "  stop took ", took, " ms; refused ", stopped.refusedSenders,
        " connection(s)"
      # Anti-vacuity: the flood reached the server.
      check stopped.refusedSenders > 0
      check stopped.deliveries.len == 0
      check took < 1000

    test "the identity of this process is a trusted one":
      let ids = selfIdentity()
      check ids.len == 1
      check ids[0].trusted

    test "control: a trusted sender's finished report is delivered":
      var server = startReportServer(selfIdentity())
      let s = newSocket(Domain.AF_UNIX, SockType.SOCK_STREAM, Protocol.IPPROTO_IP)
      s.connectUnix(server.path)
      # The protocol: wait for the acknowledgement, then send.
      check s.recv(1, timeout = 2000) == "k"
      s.send("io-mon-breakaway-report v2\n")
      s.close()
      sleep(100)
      let stopped = stopReportServer(server)
      check stopped.deliveries.len == 1
      if stopped.deliveries.len == 1:
        check stopped.deliveries[0].bytes == "io-mon-breakaway-report v2\n"
        check stopped.deliveries[0].sender.pid == uint64(getpid())

    test "a trusted sender that closes without waiting is refused and recorded":
      # It neither waits for the acknowledgement nor sends a report. Whether
      # the host sees the close before or after writing the acknowledgement,
      # the sender is refused and counted; on macOS a sender that has closed
      # cannot even be identified, which is why the protocol has the
      # acknowledgement at all.
      var server = startReportServer(selfIdentity())
      let s = newSocket(Domain.AF_UNIX, SockType.SOCK_STREAM, Protocol.IPPROTO_IP)
      s.connectUnix(server.path)
      s.close()
      sleep(100)
      let started = getMonoTime()
      let stopped = stopReportServer(server)
      let took = (getMonoTime() - started).inMilliseconds
      echo "  stop took ", took, " ms"
      check stopped.deliveries.len == 0
      check stopped.lostSenders == 1
      check took < 1000

    test "a trusted sender that never finishes is cut off at its deadline":
      var server = startReportServer(selfIdentity())
      let s = newSocket(Domain.AF_UNIX, SockType.SOCK_STREAM, Protocol.IPPROTO_IP)
      s.connectUnix(server.path)
      # The protocol: wait for the acknowledgement, then send.
      check s.recv(1, timeout = 2000) == "k"
      s.send("io-mon-breakaway-report v2\n")
      sleep(100)
      let started = getMonoTime()
      let stopped = stopReportServer(server)
      let took = (getMonoTime() - started).inMilliseconds
      s.close()
      echo "  stop took ", took, " ms"
      check stopped.deliveries.len == 0
      check stopped.discardedReports == 1
      check took < ReportConnectionDeadlineMs + 1000
  else:
    test "the breakaway report socket is Linux and macOS only":
      check true
