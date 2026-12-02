## The blessed daemon connection's variable is read exactly as specified, and
## anything else blesses nothing.
##
## WHY. An agent harness that wraps a build (Agent Harbor) runs a tracer shim
## in every process of the action, and the shim talks to the harness's daemon
## over one Unix socket. That connect would otherwise make every such action a
## monitor loss. The harness names its one daemon endpoint, and the client
## libraries it injects, in `REPRO_MONITOR_BLESSED_DAEMON`. Because a blessing
## exempts evidence, the variable is parsed strictly: one endpoint, one to
## three clients, absolute paths, no patterns. A value that does not parse
## blesses NOTHING, and it is refused whole, never partly honoured.
##
## Format: `endpoint=unix:<absolute path>;client=<absolute path>[;client=...]`.
##
## NO MOCKS: the parser is a pure function of the string.

import foreign_preload_isolation

import std/[options, strutils, unittest]

import io_mon/blessed_daemon

const
  Sock = "/var/folders/xy/T/ah/trace-AbC/cmdtrace.sock"
  ShimA = "/nix/store/abc-agent-harbor-cli-0.6.17/lib/libah_command_trace_shim.dylib"
  ShimB = "/nix/store/abc-agent-harbor-cli-0.6.17/lib/libah_sandbox_interpose_shim.dylib"
  ShimC = "/nix/store/abc-agent-harbor-cli-0.6.17/lib/libagentharborfs_interpose_shim.dylib"

proc refusal(value: string): string =
  let parsed = parseBlessedDaemon(value)
  check parsed.blessed.isNone
  check parsed.refusal.len > 0
  parsed.refusal

suite "the blessed daemon variable":
  test "its name is one constant":
    check BlessedDaemonEnvVar == "REPRO_MONITOR_BLESSED_DAEMON"

  test "one endpoint and one client":
    let parsed = parseBlessedDaemon("endpoint=unix:" & Sock & ";client=" & ShimA)
    check parsed.refusal == ""
    require parsed.blessed.isSome
    check parsed.blessed.get.endpoint == Sock
    check parsed.blessed.get.clients == @[ShimA]

  test "up to three clients, in order":
    let parsed = parseBlessedDaemon("endpoint=unix:" & Sock & ";client=" &
      ShimA & ";client=" & ShimB & ";client=" & ShimC)
    require parsed.blessed.isSome
    check parsed.blessed.get.clients == @[ShimA, ShimB, ShimC]

  test "the endpoint may come after the clients":
    let parsed = parseBlessedDaemon("client=" & ShimA & ";endpoint=unix:" & Sock)
    require parsed.blessed.isSome
    check parsed.blessed.get.endpoint == Sock

  test "an unset or empty value blesses nothing":
    check parseBlessedDaemon("").blessed.isNone
    check "empty" in refusal("")

  test "every malformed shape is refused whole":
    # A missing endpoint, a repeated endpoint, no client, a fourth client.
    check "endpoint" in refusal("client=" & ShimA)
    check "endpoint" in refusal("endpoint=unix:" & Sock & ";endpoint=unix:" &
      Sock & ";client=" & ShimA)
    check "client" in refusal("endpoint=unix:" & Sock)
    check "client" in refusal("endpoint=unix:" & Sock & ";client=" & ShimA &
      ";client=" & ShimB & ";client=" & ShimC & ";client=" & ShimA)
    # An unknown key, and an entry with no `=`.
    check "unknown" in refusal("endpoint=unix:" & Sock & ";client=" & ShimA &
      ";pattern=*")
    check refusal("endpoint=unix:" & Sock & ";client=" & ShimA & ";stray").len > 0
    # Only `unix:` endpoints.
    check "unix:" in refusal("endpoint=tcp:127.0.0.1:9;client=" & ShimA)
    check "unix:" in refusal("endpoint=" & Sock & ";client=" & ShimA)

  test "every path is absolute and free of the separators":
    check "absolute" in refusal("endpoint=unix:relative/cmdtrace.sock;client=" &
      ShimA)
    check "absolute" in refusal("endpoint=unix:" & Sock & ";client=lib.dylib")
    # A path containing `=` (`;` cannot reach a value: it splits the entry).
    check "=" in refusal("endpoint=unix:" & Sock & ";client=/nix/store/a=b.dylib")
    # An empty path.
    check refusal("endpoint=unix:;client=" & ShimA).len > 0
    check refusal("endpoint=unix:" & Sock & ";client=").len > 0

  test "no pattern is ever accepted as a path":
    for wild in ["/var/folders/*/cmdtrace.sock", "/var/folders/?/c.sock",
                 "/var/folders/[ab]/c.sock"]:
      checkpoint wild
      check refusal("endpoint=unix:" & wild & ";client=" & ShimA).len > 0

suite "a blessed client's package root":
  test "a client under /nix/store owns its store path, and only that":
    check clientPackageRoot("/nix/store/abc123-agent-harbor-cli-0.6.17/lib/libah.dylib") ==
      "/nix/store/abc123-agent-harbor-cli-0.6.17/"

  test "a client anywhere else owns no prefix, only its exact image":
    check clientPackageRoot("/opt/homebrew/lib/libah.dylib") == ""
    check clientPackageRoot("/tmp/x/libsynthpart.dylib") == ""

  test "the store directory itself, or a malformed store path, owns nothing":
    check clientPackageRoot("/nix/store/") == ""
    check clientPackageRoot("/nix/store/abc") == ""
    check clientPackageRoot("/nix/storefoo/abc/lib.dylib") == ""

  test "an image belongs to the client by exact path or under its root":
    let images = @["/nix/store/abc-ah/lib/libah.dylib", "/tmp/x/libother.dylib"]
    check isClientImage("/nix/store/abc-ah/lib/libah.dylib", images)
    check isClientImage("/nix/store/abc-ah/lib/libgcc_s.dylib", images)
    check isClientImage("/tmp/x/libother.dylib", images)
    check not isClientImage("/tmp/x/libneighbour.dylib", images)
    check not isClientImage("/nix/store/def-gcc/lib/libgcc_s.dylib", images)
    check not isClientImage("/nix/store/abc-ahx/lib/libz.dylib", images)
