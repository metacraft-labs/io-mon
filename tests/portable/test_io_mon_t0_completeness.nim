## test_io_mon_t0_completeness — unit coverage for the T0 earned-completeness
## logic (`unmonitoredSubtreeLossCount`) on SYNTHETIC record sets, independent
## of any platform/shim. Locks in the exact downgrade algorithm (phase T0 of the
## macOS adversarial hardening, "Earn mcComplete"): an un-injected spawn child,
## or an exec/SETEXEC into an un-injectable image, each yields one event-loss so
## `mergeFragments` downgrades completeness to `mcIncomplete` — while a
## fully-monitored tree stays clean.
##
## ── TEETH, NOT A RENAME ───────────────────────────────────────────────────
##
## The dependency-identity scope's verification reported this file as naming an
## invariant it does not protect. Its incarnation-drop
## mutation — `depIdentityKeepsIncarnation ≡ false`, dropping the per-exec
## incarnation from every element key — breaks `startCount == 1 + execCount` for
## every real process, because a pid's pre-exec and post-exec `mrProcessStart`
## are BYTE-IDENTICAL after decode and the incarnation suffix is the only thing
## keeping them two elements. This file stayed GREEN under it, because every
## suite above hands `unmonitoredSubtreeLossCount` a `seq[MonitorRecord]` that
## was never published through an element key. The algorithm was covered; the
## thing that feeds it was not.
##
## The name was the honest one, so the file was given the teeth rather than
## renamed: the final suite publishes synthetic records through the REAL producer
## composition (`writer.encodeDepSetElement`, the single element-key site),
## unions the element bytes the only way a G-Set can (an idempotent claim on the
## whole element), sorts by raw bytes as the consumer does, decodes with the REAL
## `decodeDepRecord`, and only THEN runs the T0 algorithm. Under that mutation the two
## process-starts of one pid arrive as one record and the suite goes red.
##
## What this is NOT: the real container. The union here is a `HashSet` of element
## bytes, which is the G-Set's algebra but not `nim-shm-gset` itself — the real
## shared-memory container is exercised by `tests/linux/test_io_mon_dep_set` and
## the live shim tests, which cannot run in the portable tier. What is real here
## is the composition, the codec and the algorithm, i.e. everything that mutation touches.

import foreign_preload_isolation

import std/[algorithm, options, os, sets, strutils, unittest]
import io_mon
import io_mon/shm/dep_queue

proc start(pid: uint64): MonitorRecord =
  MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart, osPid: pid)

proc spawn(parent, child: uint64): MonitorRecord =
  MonitorRecord(kind: mrProcessSpawn, observationKind: moExecute,
    osPid: parent, childOsPid: child)

proc execRec(pid: uint64): MonitorRecord =
  MonitorRecord(kind: mrProcessExec, observationKind: moExecute, osPid: pid)

proc execAt(pid: uint64; image: string): MonitorRecord =
  ## An exec whose target image the backend resolved — the shape every real
  ## `mrProcessExec` has, and the input the image note is derived from.
  MonitorRecord(kind: mrProcessExec, observationKind: moExecute, osPid: pid,
    path: image)

proc ipc(pid, peer: uint64; dest = "/tmp/d.sock"): MonitorRecord =
  ## An mrIpcConnect from `pid` to a peer whose pid is `peer` (0 ⇒ unknown peer,
  ## e.g. an INET socket where LOCAL_PEERPID is unobtainable).
  MonitorRecord(kind: mrIpcConnect, observationKind: moIpcConnect,
    osPid: pid, childOsPid: peer, path: dest)

# ROUND-2 R7 helpers — records carrying the (pid, start-time) identity tokens the
# shim stamps. Used to prove a recycled (wrapped) pid no longer false-matches.
proc startAt(pid: uint64; startUsec: string; run = ""): MonitorRecord =
  result = MonitorRecord(kind: mrProcessStart, observationKind: moProcessStart,
    osPid: pid, detail: "shim-loaded start=" & startUsec)
  if run.len > 0: result.detail.add " run=" & run

proc spawnChildAt(parent, child: uint64; childStartUsec: string): MonitorRecord =
  MonitorRecord(kind: mrProcessSpawn, observationKind: moExecute,
    osPid: parent, childOsPid: child,
    detail: "posix_spawn childstart=" & childStartUsec)

proc ipcPeerAt(pid, peer: uint64; peerStartUsec: string;
    dest = "/tmp/d.sock"; run = ""; nonce = ""): MonitorRecord =
  result = MonitorRecord(kind: mrIpcConnect, observationKind: moIpcConnect,
    osPid: pid, childOsPid: peer, path: dest,
    detail: "connect af_unix peer=" & $peer & " peerstart=" & peerStartUsec)
  if run.len > 0: result.detail.add " run=" & run
  if nonce.len > 0: result.detail.add " nonce=" & nonce

suite "io-mon T0 earned-completeness (unmonitoredSubtreeLossCount)":
  test "a fully monitored fork+exec tree yields NO loss":
    # parent 100 forks child 200 (which emits its own start), then 200 execs into
    # an injectable image (a fresh post-exec start), runs and exits.
    let records = @[
      start(100), spawn(100, 200), start(200), execRec(200), start(200)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "a spawn child with no process-start yields one loss":
    # posix_spawn 100 → 300 where 300 (a hardened binary) never loaded the shim.
    let records = @[start(100), spawn(100, 300)]
    check unmonitoredSubtreeLossCount(records) == 1

  test "unmonitored subtree loss details identify the triggering record":
    let records = @[start(100), spawnChildAt(100, 300, "123456")]
    let details = unmonitoredSubtreeLossDetails(records)
    check details.len == 1
    check "spawn child missing process-start" in details[0]
    check "parent=100" in details[0]
    check "child=300" in details[0]
    check "childstart=123456" in details[0]

  test "an exec into an un-injectable image yields one loss":
    # 100 starts then execs (SETEXEC or execve) into a hardened image — no
    # post-exec start, so execCount(100)=1 >= startCount(100)=1.
    #
    # The root-spawn synthetic (mrProcessSpawn osPid=0
    # childOsPid=100 that mergeFragments injects for the launcher-expected
    # root pid) anchors pid 100's initial-start invariant, so the strict
    # `execs >= starts` T0 signal (b) trips as before. Without the
    # anchoring spawn record the signal loosens to `execs > starts` to
    # avoid false-positives on vfork'd children whose fork-time start
    # was skipped because the fork mechanism (Python's
    # `_posixsubprocess.fork_exec`) bypasses our LD_PRELOAD fork hook.
    let records = @[spawn(0, 100), start(100), execRec(100)]
    check unmonitoredSubtreeLossCount(records) == 1

  test "the exec loss names the image that swallowed the subtree":
    # The pid in the detail is dead by the time anyone reads the depfile; the
    # IMAGE is what a consumer can act on. Without it, learning that a macOS
    # dev-env activation was uncacheable because `/usr/bin/cc` is SIP-protected
    # meant reading a 57k-record depfile and cross-referencing pids by hand —
    # so reprobuild's diagnostic could only say "unknown-scope loss" and stop.
    let records = @[
      spawn(0, 100), start(100), execAt(100, "/usr/bin/cc")]
    let details = unmonitoredSubtreeLossDetails(records)
    check details.len == 1
    check "exec without post-exec process-start" in details[0]
    check "pid=100" in details[0]
    check "image=/usr/bin/cc" in details[0]

  test "the last successful image wins when a pid execs more than once":
    # A PATH search execs each candidate in turn; only the final, successful
    # image is the one that went un-injected, so that is the one named.
    let records = @[
      spawn(0, 100), start(100),
      execAt(100, "/nix/store/does-not-matter/bin/arch"),
      execAt(100, "/usr/bin/arch")]
    let details = unmonitoredSubtreeLossDetails(records)
    check details.len == 1
    check "image=/usr/bin/arch" in details[0]

  test "an exec loss with no recorded image still reports, without an image note":
    # Older depfiles (and any record whose path the backend could not resolve)
    # carry no path. The loss must still be reported — dropping it would turn a
    # correctness downgrade into silence — just without the note.
    let records = @[spawn(0, 100), start(100), execRec(100)]
    let details = unmonitoredSubtreeLossDetails(records)
    check details.len == 1
    check "exec without post-exec process-start" in details[0]
    check "image=" notin details[0]

  test "a SETEXEC into an injectable image (post-exec start) yields NO loss":
    let records = @[spawn(0, 100), start(100), execRec(100), start(100)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "vfork-style child with no spawn record + wrapper chain (execs==starts) yields NO loss":
    # Python's `_posixsubprocess.fork_exec` uses vfork+execvp on Linux; the
    # vfork isn't hooked so no spawn record fires. The child then execs
    # gcc-wrapper (bash reading shebang), the wrapper's bash execs real gcc.
    # Each successful exec transition emits one process-start (shim reload).
    # Without the vfork loosening this pattern trips T0 signal (b)
    # spuriously (2 execs >= 2 starts), as measured on the pixman meson
    # setup of a ReproOS image build.
    let records = @[start(200), start(200), execRec(200), execRec(200)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "unanchored pid with genuinely trailing exec (no spawn) is NOT tripped":
    # Policy: T0 signal (b) applies only to anchored pids
    # (those with a matching mrProcessSpawn record). Unanchored pids —
    # typically vfork'd children where Python's fork_exec emits N
    # spurious PATH-search execs before the successful one — are
    # exempt from signal (b). The residual coverage gap (an
    # unanchored pid that legitimately execs into a hardened image
    # without a spawn record) is bounded by signals (a) and (c),
    # both of which remain active. See writer.nim's execCount block
    # for the rationale.
    let records = @[start(200), execRec(200), execRec(200)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "unanchored pid with any exec is exempt from signal (b)":
    # A subsumed test: unanchored + one exec + one start (the classical
    # un-injectable exec case that would trip if pid 200 was anchored)
    # does not trip because signal (b) is disabled for unanchored pids.
    # If the caller wants this pid to trip, they must include an
    # mrProcessSpawn anchor (either from a monitored parent or the
    # root synthetic).
    let records = @[start(200), execRec(200)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "bash configure platform-probe (fork + failed exec) yields NO loss":
    # Bash's Autotools ./configure script forks 12+ children that
    # attempt to execve platform-detection binaries (``/bin/uname``,
    # ``/usr/bin/oslevel``, ``/usr/bin/hostinfo``,
    # ``/usr/convex/getsysinfo``, ``/bin/machine``, ...) that don't
    # exist on the target host (e.g. NixOS). Each fork emits a
    # spawn+start pair, then the child's execve fails ENOENT.
    #
    # The shim's ``repro_hook_execve`` pre-emits ``mrProcessExec``
    # BEFORE calling next (needed for durability across a successful
    # exec's address-space swap). When execve fails, control returns
    # to the hook and it emits a follow-up ``mrProcessExec`` carrying
    # ``execstatus=failed`` in the detail. The signal-(b) tally
    # subtracts failed execs from the effective count so the
    # anchored `start=1, exec=1(success-preflush), exec=1(failed)`
    # shape (effective execs = 0) does NOT trip.
    let failedExec = MonitorRecord(kind: mrProcessExec,
      observationKind: moExecute, osPid: 200,
      detail: "execstatus=failed errno=2")
    let records = @[start(100), spawn(100, 200), start(200), execRec(200),
      failedExec]
    check unmonitoredSubtreeLossCount(records) == 0

  test "bash configure regression pin (12 platform probes)":
    # A bash configure run in a ReproOS image build showed 12 anchored pids each
    # with ``execs=1, starts=1`` for platform-probe execve calls
    # that fail ENOENT. Without the failed-exec follow-up handling,
    # this class trips signal (b) 12 times per bash configure. With
    # the failed-exec handling in place, all 12 are exempted because
    # each has a matching ``execstatus=failed`` follow-up.
    proc probe(child: uint64): seq[MonitorRecord] =
      @[spawn(100, child), start(child), execRec(child),
        MonitorRecord(kind: mrProcessExec, observationKind: moExecute,
          osPid: child, detail: "execstatus=failed errno=2")]
    var records = @[start(100)]
    for i in 0 ..< 12:
      records.add probe(200'u64 + i.uint64)
    check unmonitoredSubtreeLossCount(records) == 0

  test "successful exec into un-injectable image STILL trips":
    # A pid that spawns + starts + execs into an un-injectable image
    # (no post-exec start, no failed-exec follow-up) STILL trips
    # signal (b) — the classical un-injectable-exec detection
    # remains active. The failed-exec exemption ONLY applies when a
    # matching ``execstatus=failed`` follow-up marker is present.
    let records = @[start(100), spawn(100, 200), start(200), execRec(200)]
    check unmonitoredSubtreeLossCount(records) == 1

  test "mix of successful un-injectable + failed execs counted correctly":
    # Two anchored pids: pid 200 hits an un-injectable image (should
    # trip); pid 300 hits a nonexistent path (failed exec, exempt).
    # Expected: 1 loss total (pid 200 only).
    let failedExec300 = MonitorRecord(kind: mrProcessExec,
      observationKind: moExecute, osPid: 300,
      detail: "execstatus=failed errno=2")
    let records = @[start(100),
      spawn(100, 200), start(200), execRec(200),
      spawn(100, 300), start(300), execRec(300), failedExec300]
    check unmonitoredSubtreeLossCount(records) == 1

  test "a process that starts and exits (no spawn/exec) yields NO loss":
    check unmonitoredSubtreeLossCount(@[start(100)]) == 0

  test "multiple distinct un-injected children each count once":
    let records = @[start(100), spawn(100, 200), spawn(100, 300),
      spawn(100, 200)] # 200 repeated → counted once
    check unmonitoredSubtreeLossCount(records) == 2

  test "fork child (childOsPid == its own start) is never spuriously flagged":
    # The fork parent records the spawn; the child emits its own start.
    let records = @[start(1), spawn(1, 2), start(2)]
    check unmonitoredSubtreeLossCount(records) == 0

  # A raw vfork (or CLONE_VM | CLONE_VFORK clone) made through syscall(2) or
  # an inline `syscall` is recorded by the parent as a spawn marked
  # `vfork=1`. Its child runs in the parent's memory until it execs or exits
  # and records a process-start only if it execs, so it is graded as the
  # child of glibc's unhooked vfork(3), which has no spawn record, for
  # signal (a). Signal (b) holds its pid to the vfork form: every monitored
  # image it execs adds one start to one exec, so `execs > starts` means its
  # last exec ran unmonitored (stricter than vfork(3), which has none).
  proc vforkSpawn(parent, child: uint64): MonitorRecord =
    MonitorRecord(kind: mrProcessSpawn, observationKind: moExecute,
      osPid: parent, childOsPid: child, result: int64(child),
      detail: "vfork route=syscall vfork=1")

  test "a vfork spawn whose child exited without exec'ing yields NO loss":
    let records = @[start(1), vforkSpawn(1, 2)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "a vfork spawn whose child exec'd through a hooked exec yields NO loss":
    # The exec record and the new image's start: one each, as for vfork(3).
    let records = @[start(1), vforkSpawn(1, 2), execRec(2), start(2)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "a vfork child whose exec has no post-exec process-start is a loss":
    # The exec'd image never loaded the shim (a setuid or otherwise
    # uninjectable image): one exec, no start.
    let records = @[start(1), vforkSpawn(1, 2), execRec(2)]
    let details = unmonitoredSubtreeLossDetails(records)
    check details.len == 1
    check details.len == 1 and
      details[0].startsWith("exec without post-exec process-start pid=2 ")

  test "a vfork child whose LAST exec has no post-exec start is a loss":
    # A monitored image, then an exec into an unmonitored one.
    let records = @[start(1), vforkSpawn(1, 2), execRec(2), start(2),
      execRec(2)]
    check unmonitoredSubtreeLossCount(records) == 1

  test "a vfork child whose exec failed yields NO loss":
    # The attempt and its `execstatus=failed` follow-up, then a raw exit.
    let failed = MonitorRecord(kind: mrProcessExec, observationKind: moExecute,
      osPid: 2, result: -2, detail: "execstatus=failed errno=2")
    let records = @[start(1), vforkSpawn(1, 2), execRec(2), failed]
    check unmonitoredSubtreeLossCount(records) == 0

  test "only `vfork=1` exempts a spawn; the same child unmarked is checked":
    let marked = vforkSpawn(1, 2)
    var unmarked = marked
    unmarked.detail = "vfork route=syscall vfork=0"
    check unmonitoredSubtreeLossCount(@[start(1), unmarked]) == 1
    check unmonitoredSubtreeLossCount(
      @[start(1), unmarked, execRec(2), start(2)]) == 1

suite "io-mon T3a IPC-breakaway downgrade (unmonitoredSubtreeLossCount)":
  test "connect to an OUT-OF-TREE daemon (peer pid not in set) yields one loss":
    # The adv_proctree escape: client 100 connects to daemon pid 999 which never
    # loaded the shim (no process-start) → out-of-tree breakaway → downgrade.
    let records = @[start(100), ipc(100, 999)]
    check unmonitoredSubtreeLossCount(records) == 1

  test "connect to an UNKNOWN peer (INET, pid 0) yields one loss":
    # An AF_INET socket whose LOCAL_PEERPID is unobtainable is treated
    # conservatively as out-of-tree.
    let records = @[start(100), ipc(100, 0, "1.2.3.4:80")]
    check unmonitoredSubtreeLossCount(records) == 1

  test "CARDINAL SIN: intra-tree IPC (peer is a monitored process) yields NO loss":
    # Two monitored processes (both emitted process-start) talking over a socket
    # must NOT downgrade — else every socket-using build re-runs forever.
    let records = @[start(100), start(200), ipc(200, 100)]
    check unmonitoredSubtreeLossCount(records) == 0

  test "repeated connects to the SAME out-of-tree peer count once":
    let records = @[start(100), ipc(100, 999), ipc(100, 999), ipc(100, 999)]
    check unmonitoredSubtreeLossCount(records) == 1

  test "distinct out-of-tree peers each count once":
    let records = @[start(100), ipc(100, 999), ipc(100, 888)]
    check unmonitoredSubtreeLossCount(records) == 2

  test "ONE activator serving TWO endpoints counts as two losses":
    # Socket activation: systemd (pid 1) accepts on behalf of every service it
    # activates, so SO_PEERCRED names pid 1 for all of them. Keyed on the pid
    # alone these collapsed into ONE loss, and a consumer that forgave one
    # endpoint (a trusted daemon's) forgave the other with it. Keyed per
    # endpoint, each stays its own loss, because a consumer identifies a
    # trusted daemon by its socket address.
    let records = @[start(100),
      ipc(100, 1, "/nix/var/nix/daemon-socket/socket"),
      ipc(100, 1, "/run/some-other-service.sock")]
    check unmonitoredSubtreeLossCount(records) == 2
    # The same endpoint dialled repeatedly still counts once.
    let repeated = @[start(100),
      ipc(100, 1, "/nix/var/nix/daemon-socket/socket"),
      ipc(100, 1, "/nix/var/nix/daemon-socket/socket")]
    check unmonitoredSubtreeLossCount(repeated) == 1

  test "an IPC-peer loss names the endpoint and the peer uid":
    # What a consumer needs to attribute the loss to a declared endpoint:
    # the dialled path and the kernel-reported uid of whoever accepted.
    var rec = ipc(100, 1, "/nix/var/nix/daemon-socket/socket")
    rec.detail = "connect af_unix peer=1 peeruid=0"
    let details = unmonitoredSubtreeLossDetails(@[start(100), rec])
    check details.len == 1
    check " peeruid=0 " in details[0]
    check details[0].endsWith(" path=/nix/var/nix/daemon-socket/socket")

  test "a TRUSTED daemon (reported its reads) is exempt from downgrade":
    # The peer pid 999 is out-of-tree, but a breakaway report accounted for its
    # reads, so it is trusted and does NOT downgrade (BuildXL Trusted-Tools).
    var trusted = initHashSet[uint64]()
    trusted.incl 999'u64
    let records = @[start(100), ipc(100, 999)]
    check unmonitoredSubtreeLossCount(records, trusted) == 0
    # …while an UNTRUSTED peer still downgrades even with a trusted set present.
    let records2 = @[start(100), ipc(100, 999), ipc(100, 777)]
    check unmonitoredSubtreeLossCount(records2, trusted) == 1

  test "IPC and spawn/exec losses accumulate independently":
    # The root-spawn synthetic anchors pid 100's initial-start
    # invariant so the strict `execs >= starts` T0 signal (b) still trips.
    let records = @[spawn(0, 100), start(100), spawn(100, 300),
      ipc(100, 999), execRec(100)]
    # spawn 300 (no start) + exec into un-injectable + connect to 999 = 3 losses.
    check unmonitoredSubtreeLossCount(records) == 3

suite "io-mon R1 ROOT-process completeness guard (mergeFragments)":
  # ROUND-2 R1 — a SIP/hardened/notarized ROOT (e.g. /bin/cat) strips DYLD inject,
  # loads no shim, emits NO process-start, leaving an EMPTY fragment set that the
  # old merge published as mcComplete (a zero-effort false cache hit). The launcher
  # passes the root pid; the merge proves the root was monitored or downgrades.
  test "an un-monitored root (no process-start) downgrades to mcIncomplete":
    let work = getTempDir() / ("io-mon-r1-sip-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)            # empty fragment set — the SIP-root reality
    let dep = mergeFragments(frag, work / "out.iomon", expectedRootPid = 4321'u64)
    check dep.completeness == mcIncomplete
    removeDir(work)

  test "a monitored root (its process-start present) stays mcComplete":
    # The no-false-downgrade guard: a normal user-binary root DOES load the shim
    # and emits its own process-start, so the synthetic root-spawn is matched.
    let work = getTempDir() / ("io-mon-r1-ok-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(4321'u64, "9000"))
    let dep = mergeFragments(frag, work / "out.iomon", expectedRootPid = 4321'u64)
    check dep.completeness == mcComplete
    removeDir(work)

  test "expectedRootPid=0 preserves legacy behaviour (no synthetic spawn)":
    let work = getTempDir() / ("io-mon-r1-legacy-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, start(4321'u64))
    check mergeFragments(frag, work / "out.iomon").completeness == mcComplete
    removeDir(work)

suite "io-mon R7 (pid, start-time) identity (defeat pid-reuse)":
  # macOS pids WRAP (~40k allocs); a recycled pid otherwise false-matches a stale
  # monitored process-start, so the subtree/IPC checks pass and the unmonitored
  # child/peer is hidden (the round-2 R7 defeat). The merge now keys matching on
  # (pid, kernel-start-time). The full pid-wrap exploit is impractical to script,
  # so these unit tests construct records with the SAME pid but DIFFERENT start
  # times and assert NO false match — while a genuine in-tree match still holds.
  test "spawn child with RECYCLED pid (different start time) is NOT matched":
    # A stale monitored process-start for pid 200 @ t=1000 exists; later an
    # un-injectable child REUSES pid 200 with start time t=2000. The spawn names
    # (200, 2000) which is NOT the stale (200, 1000) ⇒ one loss (was 0 under the
    # old bare-pid match — the defeat).
    let records = @[startAt(200, "1000"), spawnChildAt(100, 200, "2000")]
    check unmonitoredSubtreeLossCount(records) == 1

  test "genuine in-tree child (matching pid AND start time) is still matched":
    # The cardinal-sin guard: a real fork/spawn child whose start time matches its
    # own process-start must NOT downgrade.
    let records = @[startAt(200, "2000"), spawnChildAt(100, 200, "2000")]
    check unmonitoredSubtreeLossCount(records) == 0

  test "IPC peer with RECYCLED pid (different start time) is out-of-tree":
    let records = @[startAt(999, "1000"), startAt(100, "5000"),
      ipcPeerAt(100, 999, "2000")]
    check unmonitoredSubtreeLossCount(records) == 1

  test "IPC peer that is a genuine in-tree process (pid+start match) → NO loss":
    let records = @[startAt(999, "2000"), startAt(100, "5000"),
      ipcPeerAt(100, 999, "2000")]
    check unmonitoredSubtreeLossCount(records) == 0

  test "missing start-time token falls back to bare-pid (no false downgrade)":
    # A record predating the identity stamp (or where proc_pidinfo failed) carries
    # no start token; matching degrades to bare pid, preserving old behaviour.
    let records = @[start(200), spawn(100, 200)]   # no start tokens anywhere
    check unmonitoredSubtreeLossCount(records) == 0

suite "io-mon R8 authenticated breakaway-report folding (mergeFragments)":
  # ROUND-2 R8 — the un-authenticated fold was DEFEATED by a forged no-reads
  # report (3b) and a stale cross-run report (3c). The checks added then (run
  # scoping, an OBSERVED connection, `complete` with ≥1 read) all read values
  # the monitored command can produce, so a command could still forge a report
  # file that met them. A report is now authenticated by the kernel
  # credentials of the daemon that sent it over the run's report socket
  # (docs/contributors/breakaway-report-authentication.md, and
  # tests/portable/test_io_mon_breakaway_auth.nim for those rules). A version 1
  # report FILE in the report directory cannot be attributed to its writer, so
  # it folds nothing and exempts nothing, and is named in an event loss.
  #
  # THE BEHAVIOUR CHANGE IS THE FIX: the first case below used to show a
  # well-formed version 1 file keeping `mcComplete`; it now shows it exempting
  # nothing. The forged, partial, malformed and stale cases keep their old
  # expectation (refused), now for the stronger reason.
  # Synthetic records belong to this fixture, even under an outer monitor.
  const runId = "session-abc-123"

  proc clientFrag(work: string; clientPid, daemonPid: uint64): string =
    ## A client fragment: process-start (run-stamped) + an ipc-connect to an
    ## OUT-OF-TREE daemon (so without a valid report the merge downgrades).
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(clientPid, "7000", runId))
    appendFragmentRecord(frag, ipcPeerAt(clientPid, daemonPid, "8000",
      "/tmp/sccache.sock", runId, "noncedeadbeef"))
    frag

  test "a well-formed version 1 report file exempts nothing and folds nothing":
    let work = getTempDir() / ("io-mon-r8-ok-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    let served = "/some/served/header.h"
    writeFile(reportDir / "report-4242-9999-0.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId & "\nclient 4242\ndaemon 9999\n" &
        "read " & served & "\ncomplete\n")
    # WITHOUT the report the out-of-tree peer downgrades…
    check mergeFragments(frag, work / "no.iomon", currentRunId = runId).completeness == mcIncomplete
    # …and WITH it too: anything could have written the file, so the
    # connection keeps its downgrade, the read is not folded, and the file is
    # named in an event loss.
    let dep = mergeFragments(frag, work / "yes.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    var sawServed, sawIpcLoss, sawFileLoss = false
    for r in dep.records:
      if r.path == served and r.observationKind == moFileRead: sawServed = true
      if r.kind == mrEventLoss and IpcPeerLossPrefix in r.detail: sawIpcLoss = true
      if r.kind == mrEventLoss and
          r.detail.startsWith(V1BreakawayReportLossDetail) and
          r.detail.endsWith("report-4242-9999-0.io-mon-report"):
        sawFileLoss = true
    check not sawServed
    check sawIpcLoss
    check sawFileLoss
    removeDir(work)

  test "3b FORGED: a report with NO reads does NOT suppress the downgrade":
    # The malicious_client.c forgery: it names itself client + the daemon, but
    # lists no reads and makes no completeness claim ⇒ untrusted ⇒ mcIncomplete.
    let work = getTempDir() / ("io-mon-r8-forge-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    writeFile(reportDir / "forged.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId & "\nclient 4242\ndaemon 9999\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    removeDir(work)

  test "3b PARTIAL: reads present but NOT declared complete ⇒ untrusted":
    let work = getTempDir() / ("io-mon-r8-partial-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    writeFile(reportDir / "partial.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId &
        "\nclient 4242\ndaemon 9999\nread /x/y.h\n")  # no `complete`
    check mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId).completeness ==
      mcIncomplete
    removeDir(work)

  test "MALFORMED: otherwise-valid report without magic header is ignored":
    let work = getTempDir() / ("io-mon-r8-nohdr-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    let decoy = "/tmp/io-mon-breakaway-decoy.h"
    writeFile(reportDir / "no-header.io-mon-report",
      "run " & runId & "\nclient 4242\ndaemon 9999\n" &
        "read " & decoy & "\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != decoy
    removeDir(work)

  test "MALFORMED: whitespace-padded magic header is ignored":
    let work = getTempDir() / ("io-mon-r8-paddedhdr-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    let decoy = "/tmp/io-mon-breakaway-padded-decoy.h"
    writeFile(reportDir / "padded-header.io-mon-report",
      " " & BreakawayReportMagic & "\nrun " & runId &
        "\nclient 4242\ndaemon 9999\nread " & decoy & "\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != decoy
    removeDir(work)

  test "3c STALE: a report from ANOTHER run is not folded (run mismatch)":
    let work = getTempDir() / ("io-mon-r8-stale-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    # Same client pid (a collision) and a full report — but a DIFFERENT run id.
    writeFile(reportDir / "stale.io-mon-report",
      "io-mon-breakaway-report v1\nrun OLD-SESSION-999\nclient 4242\ndaemon 9999\n" &
        "read /stale/build/file.h\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != "/stale/build/file.h"
    removeDir(work)

  test "MALFORMED: duplicate run lines reject the whole report":
    # Old behavior overwrote reportRun while parsing, so OLD then CURRENT could
    # make a stale/ambiguous report look current. Duplicate singleton structural
    # fields are now untrusted, so the out-of-tree daemon still downgrades.
    let work = getTempDir() / ("io-mon-r8-dup-run-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    let decoy = "/stale/build/duplicate-run.h"
    writeFile(reportDir / "duplicate-run.io-mon-report",
      "io-mon-breakaway-report v1\nrun OLD-SESSION-999\nrun " & runId &
        "\nclient 4242\ndaemon 9999\nread " & decoy & "\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != decoy
    removeDir(work)

  test "MALFORMED: unknown structural line rejects the whole report":
    let work = getTempDir() / ("io-mon-r8-unknown-line-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)
    let decoy = "/stale/build/unknown-line.h"
    writeFile(reportDir / "unknown-line.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId &
        "\nclient 4242\ndaemon 9999\nunexpected structural-field\nread " &
        decoy & "\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != decoy
    removeDir(work)

  test "a complete report for an UN-OBSERVED daemon (no connect) is rejected":
    # Connection binding: the report names a daemon the client never connected to.
    let work = getTempDir() / ("io-mon-r8-noconn-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 4242'u64, 9999'u64)  # client connected to 9999
    writeFile(reportDir / "wrong.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId &
        "\nclient 4242\ndaemon 7777\nread /x.h\ncomplete\n")  # daemon 7777!
    check mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId).completeness ==
      mcIncomplete
    removeDir(work)

  test "a report for ANOTHER build's client pid is ignored (per-build isolation)":
    let work = getTempDir() / ("io-mon-r8-iso-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = clientFrag(work, 5151'u64, 9999'u64)
    writeFile(reportDir / "foreign.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId &
        "\nclient 1111\ndaemon 9999\nread /other/build/file.h\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    for r in dep.records:
      check r.path != "/other/build/file.h"
    removeDir(work)

suite "io-mon R5 kill-before-flush durability (in-fragment marker)":
  # ROUND-2 R5 / ROUND-5 F — a monitored process whose MAIN thread buffered read
  # records is SIGKILLed before its tail batch flushes (no dyld exit destructor)
  # leaves the early-flushed process-start on disk but loses the un-flushed reads.
  # The old merge published mcComplete MINUS those reads (r2_machinery/kill_probe.c).
  #
  # ROUND-5 F replaced the defeatable round-2 sidecar sentinel FILE (a tracee could
  # `unlink` its world-predictable path or `chmod` the dir to block its best-effort
  # create — research/adversarial-2026-07-round5/machinery sab_*) with an IN-FRAGMENT
  # marker: the writer writes a durable `read-tail-pending` mrEventLoss frame INTO the
  # fragment the instant a batch turns dirty, and a `read-tail-committed` frame after
  # the flush makes the reads durable. mergeFragments NETS pending vs committed per
  # (osPid, threadId): an unmatched pending proves a kill-before-flush → event-loss →
  # downgrade. Corrupting/removing the marker fails closed (it rides in the fragment
  # whose truncation already downgrades). The marker lifecycle and the merge netting
  # are platform-independent, so these tests reproduce the defeat deterministically.

  proc readRec(pid: uint64; path: string): MonitorRecord =
    MonitorRecord(kind: mrFileRead, observationKind: moFileRead,
      osPid: pid, path: path)

  proc fragHas(frag: string; pid, tid: uint64; detail: string): bool =
    ## True iff this thread's fragment file contains an mrEventLoss marker `detail`.
    let path = fragmentPath(frag, pid, tid)
    if not fileExists(path): return false
    for r in readFragmentRecords(path):
      if r.kind == mrEventLoss and r.detail == detail:
        return true

  test "a dirty batch writes a PENDING marker; a flush writes a COMMITTED marker":
    let work = getTempDir() / ("io-mon-r5-life-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    # A buffered (un-flushed) record turns the batch dirty → a durable pending
    # marker is written straight to the fragment (the read record is still buffered).
    appendFragmentRecord(frag, readRec(700'u64, "/dep/header.h"))
    check fragHas(frag, 700'u64, 0'u64, ReadTailPendingDetail)
    check not fragHas(frag, 700'u64, 0'u64, ReadTailCommittedDetail)
    # An explicit flush makes the tail durable → a committed marker is appended.
    flushFragmentBatch()
    check fragHas(frag, 700'u64, 0'u64, ReadTailCommittedDetail)
    closeFragmentSlot()
    removeDir(work)

  test "an unmatched PENDING (killed pre-flush) downgrades to mcIncomplete":
    # Model the kill on-disk (like the round-2 test manually dropped a sidecar): a
    # durable process-start (early-flushed, survives the kill) + a durable pending
    # marker (the dirty-batch signal), but NO committed marker — the un-flushed read
    # tail the dead process never persisted. The merge MUST downgrade, NOT publish a
    # false mcComplete minus the lost read.
    let work = getTempDir() / ("io-mon-r5-kill-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(700'u64, "1000"))
    flushFragmentBatch()          # process-start durable + this cycle's pair netted
    # The killed process's un-committed pending: append it straight to the fragment
    # file (the durable state a SIGKILL leaves — pending on disk, no committed).
    let path = fragmentPath(frag, 700'u64, 0'u64)
    let frame = encodeFrame(MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss, osPid: 700'u64, threadId: 0'u64,
      detail: ReadTailPendingDetail))
    var f: File
    doAssert open(f, path, fmAppend)
    doAssert f.writeBuffer(unsafeAddr frame[0], frame.len) == frame.len
    close(f)
    let dep = mergeFragments(frag, work / "out.iomon")
    check dep.completeness == mcIncomplete
    # A kill-before-flush event-loss was injected; no read-tail bookkeeping leaked.
    var sawKill = false
    for r in dep.records:
      check r.detail != ReadTailPendingDetail
      check r.detail != ReadTailCommittedDetail
      if r.detail.contains("kill-before-flush"): sawKill = true
    check sawKill
    removeDir(work)

  test "a clean flushed run nets to zero and stays mcComplete":
    # The no-false-downgrade guard: a process that started, read a file and flushed
    # cleanly writes a pending+committed pair that NETS to zero, so its build is
    # complete and NO kill-before-flush is injected.
    let work = getTempDir() / ("io-mon-r5-clean-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(700'u64, "1000"))
    appendFragmentRecord(frag, readRec(700'u64, "/dep/header.h"))
    flushFragmentBatch()
    let dep = mergeFragments(frag, work / "out.iomon")
    check dep.completeness == mcComplete
    # The pending/committed bookkeeping markers are stripped from the output, and no
    # kill-before-flush was injected (the netting cancelled cleanly).
    for r in dep.records:
      check r.detail != ReadTailPendingDetail
      check r.detail != ReadTailCommittedDetail
      check not r.detail.contains("kill-before-flush")
    removeDir(work)

  test "MANY dirty→clean cycles net to zero (no false downgrade at scale)":
    # The netting must cancel across THOUSANDS of batch cycles (a real build): every
    # pending is matched by a committed, so a large build with many flushes stays
    # mcComplete. Guards the cardinal-sin inverse — a leak here re-runs every build.
    let work = getTempDir() / ("io-mon-r5-many-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(700'u64, "1000"))
    for i in 0 ..< 500:
      appendFragmentRecord(frag, readRec(700'u64, "/dep/h" & $i & ".h"))
      flushFragmentBatch()   # each cycle: pending (on dirty) + committed (on flush)
    let dep = mergeFragments(frag, work / "out.iomon")
    check dep.completeness == mcComplete
    var kills = 0
    for r in dep.records:
      if r.detail.contains("kill-before-flush"): inc kills
    check kills == 0
    removeDir(work)

suite "io-mon S3a self-authored breakaway-report forgery (write provenance)":
  # SUPERSEDED BY SENDER AUTHENTICATION. The write-provenance check this suite
  # was written for could not see a report written with a raw write(2) or by a
  # detached helper, so a version 1 report file is no longer trusted at all
  # (docs/contributors/breakaway-report-authentication.md §5). The forged
  # cases keep their expectation (refused, decoy not folded). The honest
  # out-of-tree daemon's FILE, which this suite used to show honoured, now
  # exempts nothing either: that is the fix, and a daemon delivers its report
  # over the run's socket instead (tests/portable/test_io_mon_breakaway_auth.nim,
  # tests/linux/test_io_mon_breakaway_report_authentication.nim). The original
  # header follows.
  #
  # ROUND-3 S3a — the res4_forge break: an in-tree client reads REPRO_MONITOR_SESSION
  # from its env, REALLY connects to an out-of-tree daemon (so the connection is
  # observed), then forges a `complete` report listing a DECOY read and OMITTING the
  # file the daemon truly served — defeating every R8 auth criterion (a client-side
  # nonce is recorded in the client's OWN fragment, so it is no secret from an
  # in-tree forger). The structural closure: a genuine cooperating daemon is OUT OF
  # TREE, so the shim never records it writing its report; an in-tree forger IS
  # monitored, so the shim DID record the write of its report file. A report whose
  # own file is an in-tree output write is therefore rejected as a forgery. These
  # platform-independent tests drive the exact write-provenance discriminator.
  # Synthetic records belong to this fixture, even under an outer monitor.
  const runId = "session-s3a-xyz"

  proc clientFragWithWrite(work, reportPath: string;
      clientPid, daemonPid: uint64): string =
    ## A client fragment: process-start + an ipc-connect to an OUT-OF-TREE daemon
    ## (so without a valid report the merge downgrades) + a WRITE of `reportPath`
    ## (the forger authoring its own report file — the in-tree provenance signal).
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(clientPid, "7000", runId))
    appendFragmentRecord(frag, ipcPeerAt(clientPid, daemonPid, "8000",
      "/tmp/sccache.sock", runId, "noncedeadbeef"))
    # The forger's own report-file WRITE, recorded by the shim (moFileWrite). Carries
    # a (dev, ino) so the alias-proof backstop is exercised too.
    appendFragmentRecord(frag, MonitorRecord(kind: mrFileWrite,
      observationKind: moFileWrite, osPid: clientPid, path: reportPath,
      detail: "dev=99 ino=12345"))
    frag

  test "FORGED: an in-tree-AUTHORED complete report is rejected (mcIncomplete)":
    let work = getTempDir() / ("io-mon-s3a-forge-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let reportPath = reportDir / "forged.io-mon-report"
    let frag = clientFragWithWrite(work, reportPath, 4242'u64, 9999'u64)
    # A report passing ALL R8 criteria (run, observed peer, complete, a read) — but
    # its own file was written in-tree, so it is a forgery.
    writeFile(reportPath,
      "io-mon-breakaway-report v1\nrun " & runId & "\nclient 4242\ndaemon 9999\n" &
        "read /tmp/DECOY.txt\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    # The decoy must NOT have been folded as a dependency.
    for r in dep.records:
      check r.path != "/tmp/DECOY.txt"
    removeDir(work)

  test "FORGED by (dev,ino) alias: a /private vs /tmp spelling is still rejected":
    # The report path the shim recorded differs in spelling from the walked path, so
    # only the (dev, ino) backstop can catch it. We point the recorded WRITE path at
    # a non-matching string but stamp the SAME (dev, ino) the report file will have.
    let work = getTempDir() / ("io-mon-s3a-ino-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let reportPath = reportDir / "aliased.io-mon-report"
    writeFile(reportPath,
      "io-mon-breakaway-report v1\nrun " & runId & "\nclient 4242\ndaemon 9999\n" &
        "read /tmp/DECOY.txt\ncomplete\n")
    let info = getFileInfo(reportPath)
    let dev = $cast[uint64](info.id.device)
    let ino = $cast[uint64](info.id.file)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(4242'u64, "7000", runId))
    appendFragmentRecord(frag, ipcPeerAt(4242'u64, 9999'u64, "8000",
      "/tmp/sccache.sock", runId, "noncedeadbeef"))
    # A DIFFERENT path spelling, but the SAME (dev, ino) as the report file.
    appendFragmentRecord(frag, MonitorRecord(kind: mrFileWrite,
      observationKind: moFileWrite, osPid: 4242'u64,
      path: "/some/other/spelling.io-mon-report",
      detail: "dev=" & dev & " ino=" & ino))
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    removeDir(work)

  test "an out-of-tree daemon's report FILE (no in-tree write) exempts nothing":
    # The daemon is out of tree, so NO write record for its report file exists.
    # That used to authenticate the file; it does not any more, because the
    # absence of a write record is equally the result of a raw write(2) or a
    # detached helper. The connection keeps its downgrade and nothing is folded.
    let work = getTempDir() / ("io-mon-s3a-legit-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(4242'u64, "7000", runId))
    appendFragmentRecord(frag, ipcPeerAt(4242'u64, 9999'u64, "8000",
      "/tmp/sccache.sock", runId, "noncedeadbeef"))
    let served = "/some/served/header.h"
    writeFile(reportDir / "report-4242-9999-0.io-mon-report",
      "io-mon-breakaway-report v1\nrun " & runId & "\nclient 4242\ndaemon 9999\n" &
        "read " & served & "\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir, currentRunId = runId)
    check dep.completeness == mcIncomplete
    var sawServed = false
    for r in dep.records:
      if r.path == served and r.observationKind == moFileRead: sawServed = true
    check not sawServed
    removeDir(work)

  proc mergeWithReport(observed, monitored: set[EventCategory];
                       authorship = none(MonitorRecordKind)):
      tuple[completeness: MonitorCompleteness, served, decoy: bool] =
    ## The records and the report of the honoured case above, merged under the
    ## given interests. With `authorship`, the client also wrote the report
    ## itself, recorded as that kind with a write observation, and the report
    ## names a decoy instead of the served file: a forgery. Returns the grade
    ## and which read was folded; the caller checks them (a `check` in a proc
    ## fails nothing).
    const served = "/some/served/header.h"
    const decoy = "/some/served/decoy.h"
    let work = getTempDir() / ("io-mon-s3a-interest-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let reportDir = work / "reports"
    createDir(reportDir)
    let frag = work / "frags"
    createDir(frag)
    let reportPath = reportDir / "report-4242-9999-0.io-mon-report"
    appendFragmentRecord(frag, startAt(4242'u64, "7000", runId))
    appendFragmentRecord(frag, ipcPeerAt(4242'u64, 9999'u64, "8000",
      "/tmp/sccache.sock", runId, "noncedeadbeef"))
    if authorship.isSome:
      # The write the shim publishes under every interest: an `open(2)` for
      # writing (a shell redirect leaves only this) or a stdio/`write(2)` write.
      appendFragmentRecord(frag, MonitorRecord(kind: authorship.get,
        observationKind: moFileWrite, osPid: 4242'u64, path: reportPath))
    writeFile(reportPath,
      "io-mon-breakaway-report v1\nrun " & runId & "\nclient 4242\ndaemon 9999\n" &
        "read " & (if authorship.isSome: decoy else: served) & "\ncomplete\n")
    let dep = mergeFragments(frag, work / "out.iomon", reportDir,
      currentRunId = runId, observedInterest = observed,
      monitoredInterest = monitored)
    result.completeness = dep.completeness
    for r in dep.records:
      if r.path == served: result.served = true
      if r.path == decoy: result.decoy = true
    removeDir(work)

  func interestSet(bits: uint16): set[EventCategory] =
    for cat in EventCategory:
      if (bits and (1'u16 shl uint16(ord(cat)))) != 0: result.incl(cat)

  test "a version 1 report file is refused the same under every interest set":
    # The grade does not move with the interest (event-interest-filter.md §6):
    # an out-of-tree daemon's version 1 report file folds nothing at any of
    # the 256 depfile interests, as at full interest. (It used to be folded at
    # every interest; refusing it everywhere is the fix.)
    var refused = 0
    for bits in 0'u16 ..< 256'u16:
      let observed = interestSet(bits)
      let monitored = normalizeInterest(observed) + authorshipCategories()
      let got = mergeWithReport(observed, monitored)
      checkpoint($observed & " / " & $monitored & " -> " &
        $got.completeness & " served=" & $got.served)
      check got.completeness == mcIncomplete
      check not got.served
      if got.completeness == mcIncomplete and not got.served: inc refused
    check refused == 256

  test "producers told less than the authorship categories fold no report":
    # The guard's refusing side. Producers that were not told both `file-reads`
    # and `file-writes` may include a shim that gated a write record away by
    # its category, so the merge does not trust a report from such a capture:
    # the peer stays a loss and the served read is not folded in.
    var refused = 0
    for bits in 1'u16 ..< 256'u16:
      let monitored = interestSet(bits)
      if authorshipCategories() <= monitored: continue
      let got = mergeWithReport(FullInterest, monitored)
      checkpoint($monitored & " -> " & $got.completeness &
        " served=" & $got.served)
      check got.completeness == mcIncomplete
      check not got.served
      if got.completeness == mcIncomplete and not got.served: inc refused
    check refused == 255 - 64

  test "a self-authored report is refused under every interest set":
    # Whichever record carries the client's write of its own report — the
    # `mrFileOpen` a shell redirect leaves (`file-reads`) or the `mrFileWrite`
    # a stdio write leaves (`file-writes`) — the merge has it under every
    # interest and refuses the forgery: the peer stays a loss and the decoy is
    # not folded in. The producers are told what a host with a report
    # directory tells them, so the fold guard passes and the author check is
    # what refuses.
    var refused = 0
    for kind in [mrFileOpen, mrFileWrite]:
      for bits in 0'u16 ..< 256'u16:
        let observed = interestSet(bits)
        let monitored = normalizeInterest(observed) + authorshipCategories()
        let got = mergeWithReport(observed, monitored, some(kind))
        checkpoint($kind & " " & $observed & " / " & $monitored & " -> " &
          $got.completeness & " decoy=" & $got.decoy)
        check got.completeness == mcIncomplete
        check not got.decoy
        if got.completeness == mcIncomplete and not got.decoy: inc refused
    check refused == 2 * 256

suite "io-mon S3c warm-restart stale-fragment guard (mergeFragments run-id)":
  # ROUND-3 S3c — mergeFragments consumes the kill-sentinels but does NOT delete the
  # `.iomon-frag` files, so a library caller that RE-MERGES a reused fragment dir
  # (a warm restart) would fold a PRIOR run's records (merge_attack.nim): a stale
  # run-1 process-start makes a run-2 out-of-tree breakaway peer look in-tree ⇒ a
  # FALSE mcComplete, plus the stale reads pollute the depfile. The guard namespaces
  # by the invocation run id and drops records owned by a different run.
  proc readRec(pid: uint64; path: string): MonitorRecord =
    MonitorRecord(kind: mrFileRead, observationKind: moFileRead,
      osPid: pid, path: path)

  test "a stale prior-run fragment is NOT folded; the breakaway downgrades":
    let work = getTempDir() / ("io-mon-s3c-warm-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    # RUN 1: pid 500 is a monitored in-tree process of run "r1" that reads /fileA.
    appendFragmentRecord(frag, startAt(500'u64, "111", "r1"))
    appendFragmentRecord(frag, readRec(500'u64, "/fileA"))
    closeFragmentSlot()
    check mergeFragments(frag, work / "r1.iomon", currentRunId = "r1").completeness ==
      mcComplete
    # RUN 2 reuses the SAME dir (warm restart). A DIFFERENT client pid 600 connects
    # to an OUT-OF-TREE daemon whose pid is 500 (recycled) — the stale run-1
    # process-start for pid 500 would otherwise mask the out-of-tree peer.
    appendFragmentRecord(frag, startAt(600'u64, "222", "r2"))
    appendFragmentRecord(frag, ipcPeerAt(600'u64, 500'u64, "", "/tmp/d.sock", "r2"))
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "r2.iomon", currentRunId = "r2")
    # The stale run-1 start for pid 500 is dropped, so peer 500 is out-of-tree…
    check dep.completeness == mcIncomplete
    # …and the stale run-1 read /fileA is NOT folded into run-2's depfile.
    for r in dep.records:
      check r.path != "/fileA"
    removeDir(work)

  test "a clean current-run dir is unaffected (no false downgrade)":
    # The fresh-dir guarantee the CLI relies on: every fragment belongs to the
    # current run, so nothing is dropped and a fully-monitored read stays complete.
    let work = getTempDir() / ("io-mon-s3c-fresh-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(700'u64, "1000", "r2"))
    appendFragmentRecord(frag, readRec(700'u64, "/dep/header.h"))
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "out.iomon", currentRunId = "r2")
    check dep.completeness == mcComplete
    var sawDep = false
    for r in dep.records:
      if r.path == "/dep/header.h": sawDep = true
    check sawDep
    removeDir(work)

  test "same-pid stale/current reuse drops ambiguous prior reads and fails closed":
    # RUN OLD and CURRENT both have pid 500 in a reused fragment dir. A stale read
    # from OLD lacks its own run token, so pid ownership alone cannot prove it
    # belongs to CURRENT. The merge must not fold it into CURRENT as mcComplete.
    let work = getTempDir() / ("io-mon-s3c-samepid-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(500'u64, "111", "OLD"))
    appendFragmentRecord(frag, readRec(500'u64, "/old/stale.h"))
    closeFragmentSlot()
    appendFragmentRecord(frag, startAt(500'u64, "222", "CURRENT"))
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "current.iomon",
      currentRunId = "CURRENT")
    check dep.completeness == mcIncomplete
    var sawAmbiguousLoss = false
    for r in dep.records:
      check r.path != "/old/stale.h"
      if r.kind == mrEventLoss and
          "ambiguous unstamped fragment record" in r.detail:
        sawAmbiguousLoss = true
    check sawAmbiguousLoss
    removeDir(work)

  test "same-pid explicit current records survive stale records":
    # Linux stamps each emitted record with the current run. A same-pid stale
    # fragment from a prior run must not force a downgrade when the current read
    # is explicitly scoped to CURRENT and therefore unambiguous.
    let work = getTempDir() / ("io-mon-s3c-samepid-stamped-" &
      $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    # Each simulated run's shim stamps the read-tail markers with its own run token
    # (as the real per-invocation shim does), so dropStaleRunRecords drops the OLD
    # run's markers in this reused dir and keeps only CURRENT's.
    setFragmentRunToken(" run=OLD")
    appendFragmentRecord(frag, startAt(501'u64, "111", "OLD"))
    var staleRead = readRec(501'u64, "/old/stale.h")
    staleRead.detail = "run=OLD"
    appendFragmentRecord(frag, staleRead)
    closeFragmentSlot()
    setFragmentRunToken(" run=CURRENT")
    appendFragmentRecord(frag, startAt(501'u64, "222", "CURRENT"))
    var currentRead = readRec(501'u64, "/current/header.h")
    currentRead.detail = "run=CURRENT"
    appendFragmentRecord(frag, currentRead)
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "current.iomon",
      currentRunId = "CURRENT")
    check dep.completeness == mcComplete
    var sawCurrent = false
    for r in dep.records:
      check r.path != "/old/stale.h"
      if r.path == "/current/header.h":
        sawCurrent = true
      check not (r.kind == mrEventLoss and
        "ambiguous unstamped fragment record" in r.detail)
    check sawCurrent
    setFragmentRunToken("")   # reset the process-global for later tests
    removeDir(work)

  test "duplicate-run stale read is not accepted as a current dependency":
    # Old behavior accepted the first run token, so a stale record stamped
    # "run=CURRENT run=OLD" was folded into CURRENT and could publish mcComplete
    # with /old/stale.h in the dependency set. Duplicate identity tokens are now
    # rejected as ambiguous evidence and force a conservative incomplete verdict.
    let work = getTempDir() / ("io-mon-s3c-dup-read-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(502'u64, "111", "OLD"))
    var staleRead = readRec(502'u64, "/old/stale.h")
    staleRead.detail = "run=CURRENT run=OLD"
    appendFragmentRecord(frag, staleRead)
    closeFragmentSlot()
    appendFragmentRecord(frag, startAt(502'u64, "222", "CURRENT"))
    var currentRead = readRec(502'u64, "/current/header.h")
    currentRead.detail = "run=CURRENT"
    appendFragmentRecord(frag, currentRead)
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "current.iomon",
      currentRunId = "CURRENT")
    check dep.completeness == mcIncomplete
    var sawCurrent = false
    var sawDuplicateLoss = false
    for r in dep.records:
      check r.path != "/old/stale.h"
      if r.path == "/current/header.h":
        sawCurrent = true
      if r.kind == mrEventLoss and "duplicate identity token" in r.detail:
        sawDuplicateLoss = true
    check sawCurrent
    check sawDuplicateLoss
    removeDir(work)

  test "duplicate-run stale process-start does not mask out-of-tree peer":
    # Old behavior treated the stale process-start as CURRENT because the first
    # run token matched, making a recycled daemon pid look in-tree and yielding a
    # false mcComplete. The duplicate-run start is now untrusted and dropped.
    let work = getTempDir() / ("io-mon-s3c-dup-start-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    var staleStart = startAt(900'u64, "111")
    staleStart.detail.add " run=CURRENT run=OLD"
    appendFragmentRecord(frag, staleStart)
    closeFragmentSlot()
    appendFragmentRecord(frag, startAt(503'u64, "222", "CURRENT"))
    appendFragmentRecord(frag, ipcPeerAt(503'u64, 900'u64, "",
      "/tmp/d.sock", "CURRENT"))
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "current.iomon",
      currentRunId = "CURRENT")
    check dep.completeness == mcIncomplete
    var sawDuplicateLoss = false
    for r in dep.records:
      check r.path != "/old/stale.h"
      if r.kind == mrEventLoss and "duplicate identity token" in r.detail:
        sawDuplicateLoss = true
    check sawDuplicateLoss
    removeDir(work)

  test "without a run id (legacy fresh-dir callers) nothing is filtered":
    # Empty currentRunId + no env ⇒ legacy behaviour: the merge folds every fragment
    # exactly as before, so a single-run dir is unaffected.
    let work = getTempDir() / ("io-mon-s3c-legacy-" & $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(800'u64, "1000", "r9"))
    appendFragmentRecord(frag, readRec(800'u64, "/dep/x.h"))
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "out.iomon")
    check dep.completeness == mcComplete
    removeDir(work)

  test "large token-free fragments merge without identity-token churn":
    # Most file observations carry no detail tokens. A regression in merge-time
    # identity checks split every empty detail once per identity key, making
    # provider/coreutils-sized traces appear hung in dropStaleRunRecords.
    let work = getTempDir() / ("io-mon-s3c-token-free-" &
      $getCurrentProcessId())
    removeDir(work); createDir(work)
    let frag = work / "frags"
    createDir(frag)
    appendFragmentRecord(frag, startAt(801'u64, "444", "CURRENT"))
    for i in 0 ..< 5000:
      appendFragmentRecord(frag, MonitorRecord(kind: mrFileRead,
        observationKind: moFileRead, osPid: 801'u64,
        path: "/deps/header-" & $i & ".h"))
    closeFragmentSlot()
    let dep = mergeFragments(frag, work / "current.iomon",
      currentRunId = "CURRENT")
    check dep.completeness == mcComplete
    var sawLast = false
    for r in dep.records:
      if r.path == "/deps/header-4999.h":
        sawLast = true
    check sawLast
    removeDir(work)

# ---------------------------------------------------------------------------
# The element key, exercised.
#
# Everything above reasons over records that were never published. The producer
# does not publish records: it publishes ELEMENT KEYS, and two records with the
# same key become one. That step is where `startCount == 1 + execCount` can be
# destroyed without any of the suites above noticing, so it is reproduced here
# exactly as the Linux producer/consumer pair performs it.
# ---------------------------------------------------------------------------

const DepSetElemBufBytes = 16384
  ## `writer.SetProducerBufBytes` — the shim's publish-before-return buffer.

proc byteCmp(a, b: seq[byte]): int =
  let n = min(a.len, b.len)
  for i in 0 ..< n:
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(a.len, b.len)

proc throughTheDepSet(published: openArray[
    tuple[rec: MonitorRecord; image: string]]): seq[MonitorRecord] =
  ## Publish → union → snapshot → decode, the way the Linux arm really does it.
  ##
  ##   * publish: `writer.encodeDepSetElement`, the single element-key site,
  ##     with the publishing incarnation installed the way the shim installs it
  ##     at init and after every exec;
  ##   * union: an idempotent claim keyed on the WHOLE element — the only
  ##     operation `nim-shm-gset` performs, so a repeat insert is a no-op;
  ##   * snapshot: sorted by raw element bytes, which is how `fs_snoop` restores
  ##     ordering determinism after `seq` is forced to 0;
  ##   * decode: the real `decodeDepRecord`, which ignores the trailing
  ##     incarnation bytes.
  var elems: seq[seq[byte]]
  var claimed = initHashSet[seq[byte]]()
  for entry in published:
    setDepSetIncarnationImage(entry.image)
    var buf {.noinit.}: array[DepSetElemBufBytes, byte]
    let n = encodeDepSetElement(entry.rec, buf)
    doAssert n > 0, "record could not be framed as an element"
    var elem = newSeq[byte](n)
    for i in 0 ..< n:
      elem[i] = buf[i]
    if not claimed.containsOrIncl(elem):
      elems.add elem
  setDepSetIncarnationImage("")
  elems.sort(byteCmp)
  for elem in elems:
    var ok = false
    let rec = decodeDepRecord(elem, ok)
    doAssert ok, "consumer could not decode an element it was handed"
    result.add rec

proc countKind(records: openArray[MonitorRecord];
               kind: MonitorRecordKind; pid: uint64): int =
  for r in records:
    if r.kind == kind and r.osPid == pid:
      inc result

const
  imageA = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash-5.2/bin/bash\x1f0"
  imageB = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-gcc-13.2.0/bin/gcc\x1f1"

suite "io-mon T0 completeness THROUGH the dep-set element key":

  test "startCount == 1 + execCount survives the element key (the incarnation-drop mutation's target)":
    # pid 100 starts under image A, execs into image B, and the new incarnation
    # emits its own process-start. The two starts are byte-identical records —
    # same pid/ppid/tid, empty path, same detail — so the ONLY thing that can
    # keep them two elements is the per-exec incarnation suffix.
    let published = @[
      (spawn(0, 100), imageA),
      (start(100), imageA),
      (execRec(100), imageA),
      (start(100), imageB)]
    let decoded = throughTheDepSet(published)

    let starts = countKind(decoded, mrProcessStart, 100)
    let execs = countKind(decoded, mrProcessExec, 100)
    echo "T0: published 4 records -> ", decoded.len,
      " elements; pid 100 starts=", starts, " execs=", execs
    check starts == 1 + execs        # the named invariant, on published data
    check decoded.len == 4
    check unmonitoredSubtreeLossCount(decoded) == 0

  test "an exec whose new image was NOT injectable still downgrades":
    # The positive control for the case above: with no post-exec start there is
    # nothing for the incarnation suffix to keep apart, and T0 must still fire.
    # Without this, "two starts survived" and "the algorithm cannot see an exec"
    # would be indistinguishable.
    let published = @[
      (spawn(0, 100), imageA),
      (start(100), imageA),
      (execRec(100), imageA)]
    let decoded = throughTheDepSet(published)
    check decoded.len == 3
    check unmonitoredSubtreeLossCount(decoded) == 1

  test "two DIFFERENT pids' process-starts are never folded together":
    # `mrProcessStart` is process-scoped: the pid is the evidence, and folding it
    # would delete the process census T0 reads. Same incarnation on purpose, so
    # only the pid can keep these apart.
    let published = @[
      (spawn(0, 100), imageA),
      (start(100), imageA),
      (spawn(100, 200), imageA),
      (start(200), imageA)]
    let decoded = throughTheDepSet(published)
    check decoded.len == 4
    check unmonitoredSubtreeLossCount(decoded) == 0

  test "a fact-scoped observation folds across processes AND incarnations":
    # The other side of the same predicate (another of the dependency-identity scope's mutations). A DSO's identity is its
    # path and contents; keeping either the pid or the incarnation in the key
    # would split one fact into one element per observer — measured on a real
    # `nim c` as ~7,200 duplicate library-load records created by the suffix
    # alone, before any pid was considered.
    proc dso(pid: uint64): MonitorRecord =
      MonitorRecord(kind: mrLibraryLoad, observationKind: moFileRead,
        osPid: pid, parentOsPid: 1, threadId: pid, path: "/lib/libc.so.6",
        detail: "dyld-add-image run=abc")
    let published = @[
      (dso(100), imageA), (dso(200), imageB), (dso(300), imageA),
      (dso(100), imageB)]
    let decoded = throughTheDepSet(published)
    echo "T0: 4 library-loads over 3 pids x 2 incarnations -> ",
      decoded.len, " element(s)"
    check decoded.len == 1
    check decoded[0].osPid == 0
    check decoded[0].path == "/lib/libc.so.6"

  test "a probe storm collapses without losing a distinct path":
    # The cardinal-sin control for the path-scoped class: repetition collapses,
    # distinct facts do not.
    proc probe(pid: uint64; path: string; present: bool): MonitorRecord =
      MonitorRecord(kind: mrPathProbe, observationKind: moPathProbe,
        osPid: pid, threadId: pid, path: path,
        result: if present: 0 else: -1,
        probeResult: if present: prExistingFile else: prAbsent)
    var published: seq[tuple[rec: MonitorRecord; image: string]]
    for i in 0 ..< 500:
      for pid in [100'u64, 200'u64, 300'u64]:
        published.add (probe(pid, "/usr/include/stdio.h", true), imageA)
        published.add (probe(pid, "/usr/include/absent.h", false), imageA)
    published.add (probe(400'u64, "/usr/include/stdio.h", true), imageB)
    let decoded = throughTheDepSet(published)
    echo "T0: 3001 probes -> ", decoded.len, " elements"
    # 2 facts under incarnation A, plus the same present-file fact seen from a
    # DIFFERENT incarnation, which path-scoping deliberately does NOT fold.
    check decoded.len == 3
    var paths = initHashSet[string]()
    for r in decoded:
      paths.incl r.path
      check r.osPid == 0
    check paths.len == 2
