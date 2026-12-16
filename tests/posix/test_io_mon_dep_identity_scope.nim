## test_io_mon_dep_identity_scope — the representation half of the campaign: **stop writing the same fact down once
## per process**, without erasing the process attribution the completeness
## machinery reads.
##
## THE DEFECT, MEASURED. `shm/dep_queue.nim :: encodeDepRecordIdentity` used to
## drop the process-local coordinates for only three record kinds
## (`mrFileOpen` / `mrFileRead` / `mrPathProbe`). Every other kind carried
## `osPid` into the gset element key, so one fact observed by N processes became
## N elements. On a real `nim c` (2,435 processes, 123,837 records) that was
## 33,128 `library-load` records over **26** DSOs, 19,339 `env-read` records
## over 56 names, 3,220 `sysctl-read` over 4 and 1,615 `time-read` over 3.
##
## THE HAZARD THIS FILE EXISTS TO GUARD. Widening the dedup blindly would erase
## the evidence `unmonitoredSubtreeLossDetails` reads to decide whether an IPC
## peer is INSIDE the monitored tree — the peer pid is matched against the set
## of `mrProcessStart` pids — and it would break toward `mcComplete`, which is
## the cardinal sin. So the dedup is per-kind (`depIdentityScope`), and the
## second test here is the assertion that keeps it honest.
##
## NO MOCKS. The shim is the real `LD_PRELOAD` shim built from source, the
## fan-out is real `fork`+`execve`, the shared object is really loaded by the
## dynamic loader, the sockets are real `AF_UNIX` sockets, and every assertion
## reads the canonical depfile io-mon actually wrote.
##
## ── THE FOUR CASES ─────────────────────────────────────────────────────────
##
##   t_one_fact_observed_by_many_processes_is_one_element
##       The headline, shaped like the measurement: `FanOut` processes across
##       TWO DIFFERENT executables all load ONE shared object and all read ONE
##       environment variable — while still showing `FanOut + 1` distinct
##       monitored processes, so it cannot pass by the fan-out having failed to
##       happen.
##
##       THE ASSERTION IS A CHECKED CLAIM, IN BOTH DIRECTIONS.
##       `backendFoldsObservationIdentity` states per family whether a capture
##       folds, and this case grades the DECLARATION against the observed
##       behaviour whichever way it points: declares folding ⇒ exactly one
##       record; declares not folding ⇒ the repetition must really be present.
##
##       THE SECOND ARM ALREADY DID ITS JOB, AND THAT IS WHY IT IS NOW
##       UNREACHABLE FOR EVERY NAMED FAMILY. It was written to redden "the day
##       someone brings the fold to a file-transport backend"; the merge-time fold is that
##       day. The fold used to be a property of the TRANSPORT alone — only the
##       Linux backend published into a `nim-shm-gset` whose element key IS the
##       observation identity, while macOS and Windows wrote `.iomon-frag`
##       frames through a writer that encodes every field verbatim, with no
##       dedup step anywhere on the file/merge path. It now also lives at merge
##       time (`writer.foldObservationIdentity`), so the declaration moved with
##       it and the non-folding arm is left standing for `mbfUnknown` and for
##       the next backend that arrives without one.
##
##       The non-folding arm's bound is `>= FanOut`, not `>= FanOut div 2`: every
##       one of the `FanOut` children links the shared object and reads the
##       marker, so a per-observation transport owes at least one record per
##       child, and a loader closure can only add to that. A halved bound would
##       stay green against a backend that folded 12 into 6.
##
##       Note what the non-folding arm is NOT: it is not a correctness failure.
##       Nothing goes unobserved on those backends; records repeat rather than
##       going missing, completeness is unaffected, and consumers already fold
##       by path. It is a cost and size shortfall, declared as such — see
##       `backendFoldsObservationIdentity` for why the capability must never
##       join `InputEvidenceCapabilities`.
##
##       Two executables rather than one is deliberate: the element key also
##       carries the caller's per-exec incarnation identity (`setElemImage`),
##       so a fixture with a single image would stay green even if that suffix
##       still split the elements. Mutation-checked both ways — see the
##       milestone report.
##
##   t_the_file_merge_transport_folds_the_same_fact_to_one_record
##       The merge-time fold's own case, and the reason the macOS answer is gradeable here:
##       `REPRO_MONITOR_DEP_SHM_DISABLE` puts a LINUX capture on the very
##       `.iomon-frag` merge path macOS uses. Measured at io-mon `9c1d52b`,
##       before the merge-time fold existed, the identical fixture yielded 1 + 1
##       records on the set and **12 + 12** on the file path. Both are 1 + 1
##       now. The case carries its own anti-vacuity control, because after the
##       fix the two transports are indistinguishable by count and a knob that
##       silently stopped working would grade the set path twice.
##
##   t_completeness_is_unchanged
##       Two opposed runs of the SAME pair of programs. In-tree: a monitored
##       runner spawns both the socket server and its client, and the peer must
##       still be recognised as in-tree — asserted POSITIVELY (the recorded
##       peer pid is one of this run's `mrProcessStart` pids), not merely as
##       the absence of a loss, which would pass vacuously if the connect were
##       never observed at all. Out-of-tree: the identical client connects to a
##       server started OUTSIDE the monitor, and the loss must still be
##       reported and still downgrade to `mcIncomplete`.
##
##   t_evidence_identity_across_launch_paths_holds
##       The dedup happens in the producer, which both launch paths share — but
##       "shared" is a claim about the code, so it is measured: the same
##       fan-out action is captured through `runMonitored` AND through
##       `startMonitor` → `pollMonitor` → `finishMonitor`, and the two must
##       agree on the deduped fact set, on the per-kind record counts, and on
##       completeness. io-mon's full launch-path comparison
##       (`test_io_mon_evidence_identical_across_launch_paths`) still owns the
##       byte-for-byte version; this case is the dependency-identity echo of it, so
##       a regression in the dedup shows up here as well as there.
##
## Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
## `proc` prints "Check failed" and the enclosing test still reports `[OK]`.

import foreign_preload_isolation

import descendant_guard_expectations
import std/[algorithm, os, osproc, sequtils, sets, streams, strtabs, strutils,
            tables, times, unittest]

import io_mon
import io_mon/shm/dep_queue
import build_test_shim
import unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  FanOut = 12
    ## Enough processes that "one element" is unmistakably not "one process".
  EnvMarkerName = "DA1B_FIXTURE_MARKER"
  IpcLossPrefix = "ipc peer outside monitored tree"
  FactLibName = "da1bfact"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil;
         workDir = ""): tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env, workingDir = workDir,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

template buildC(work, name, source: string; extra: seq[string]): string =
  ## Compile `source` to `work/name`. A TEMPLATE so its `check`s belong to the
  ## calling test body.
  let src = work / (name & ".c")
  writeFile(src, source)
  let outPath = work / name
  let built = run(getEnv("CC", "cc"), @[src, "-o", outPath] & extra)
  checkpoint(name & " cc: " & built.output)
  check built.code == 0
  check fileExists(outPath)
  outPath

# The extension the HOST's linker will actually find behind a `-l` flag.
#
# The capture-scope stamp's second verification round recorded this as an
# open question and the merge-time fold closes it: the fixture used to build
# `lib<name>.so` and link it with `-l<name>` on every POSIX host, and Apple's `ld64` searches `.tbd`, `.dylib`
# and `.a` for `-l` — never `.so`. So on macOS the child images could not link
# at all, and this whole file's headline case had very likely never EXECUTED
# there. Since macOS is the platform the fold declaration is about, a fixture
# that cannot build there is the one thing that keeps the owed measurement
# un-takeable.
#
# NOT VERIFIED ON A DARWIN HOST — no macOS machine was available. The Linux arm
# is measured; the macOS arm is this file's documented intent, and the first
# darwin run is what confirms it.
const SharedLibExt = when defined(macosx): ".dylib" else: ".so"

template buildSharedC(work, name, source: string): string =
  let src = work / (name & ".c")
  writeFile(src, source)
  let outPath = work / ("lib" & name & SharedLibExt)
  var sharedArgs = @["-fPIC", "-shared", src, "-o", outPath]
  when defined(macosx):
    # An absolute install name means the child images record where the dylib
    # really is and the loader needs no rpath search — one fewer thing that can
    # differ between the two platforms while the RECORD COUNTS are being
    # compared.
    sharedArgs.add "-Wl,-install_name," & outPath
  let built = run(getEnv("CC", "cc"), sharedArgs)
  checkpoint(name & " shared cc: " & built.output)
  check built.code == 0
  check fileExists(outPath)
  outPath

# ---------------------------------------------------------------------------
# Fixtures.
# ---------------------------------------------------------------------------

const
  FactLibSrc = """
int da1b_fact(void) { return 42; }
"""

  FactChildSrc = """
/* Loads libda1bfact.so (via DT_NEEDED, so the real loader maps it) and reads
   one environment variable. Both observations are FACT-scoped: what is
   observed does not depend on which process observed it. */
#include <stdlib.h>
extern int da1b_fact(void);
int main(void) {
  const char *marker = getenv("DA1B_FIXTURE_MARKER");
  if (marker == 0) return 4;
  return da1b_fact() == 42 ? 0 : 1;
}
"""

  FanOutSrc = """
/* argv[1] argv[2] = two child images; argv[3] = how many children to run.
   Alternates between the two images so the fan-out spans more than one
   executable incarnation. */
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
  if (argc < 4) return 90;
  int n = atoi(argv[3]);
  for (int i = 0; i < n; i++) {
    const char *exe = (i % 2 == 0) ? argv[1] : argv[2];
    pid_t p = fork();
    if (p < 0) return 91;
    if (p == 0) { execl(exe, exe, (char *)0); _exit(127); }
    int st = 0;
    if (waitpid(p, &st, 0) < 0) return 92;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 93;
  }
  return 0;
}
"""

  SocketServerSrc = """
/* argv[1] = unix socket path, argv[2] = ready-marker path. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
int main(int argc, char **argv) {
  if (argc < 3) return 90;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 91;
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof addr);
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof addr.sun_path, "%s", argv[1]);
  unlink(argv[1]);
  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) return 92;
  if (listen(fd, 8) != 0) return 93;
  FILE *f = fopen(argv[2], "w");
  if (f == 0) return 94;
  fputs("ready\n", f);
  fclose(f);
  int c = accept(fd, 0, 0);
  if (c < 0) return 95;
  char buf[16];
  ssize_t r = read(c, buf, sizeof buf);
  (void)r;
  close(c);
  close(fd);
  unlink(argv[1]);
  return 0;
}
"""

  SocketClientSrc = """
/* argv[1] = unix socket path. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
int main(int argc, char **argv) {
  if (argc < 2) return 90;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return 91;
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof addr);
  addr.sun_family = AF_UNIX;
  snprintf(addr.sun_path, sizeof addr.sun_path, "%s", argv[1]);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) return 92;
  if (write(fd, "hi", 2) != 2) return 93;
  close(fd);
  return 0;
}
"""

  IpcRunnerSrc = """
/* argv[1] = server image, argv[2] = client image, argv[3] = socket path,
   argv[4] = ready marker. Runs BOTH ends inside the monitored tree. */
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
  if (argc < 5) return 90;
  pid_t s = fork();
  if (s < 0) return 91;
  if (s == 0) { execl(argv[1], argv[1], argv[3], argv[4], (char *)0); _exit(127); }
  for (int i = 0; i < 20000; i++) {
    if (access(argv[4], F_OK) == 0) break;
    usleep(1000);
  }
  pid_t c = fork();
  if (c < 0) return 92;
  if (c == 0) { execl(argv[2], argv[2], argv[3], (char *)0); _exit(127); }
  int st = 0;
  if (waitpid(c, &st, 0) < 0) return 93;
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 94;
  int st2 = 0;
  if (waitpid(s, &st2, 0) < 0) return 95;
  if (!WIFEXITED(st2) || WEXITSTATUS(st2) != 0) return 96;
  return 0;
}
"""

# ---------------------------------------------------------------------------
# Depfile queries.
# ---------------------------------------------------------------------------

proc recordsOfKind(dep: MonitorDepFile; kind: MonitorRecordKind):
    seq[MonitorRecord] =
  dep.records.filterIt(it.kind == kind)

proc libraryLoadsNamed(dep: MonitorDepFile; needle: string): seq[MonitorRecord] =
  dep.records.filterIt(it.kind == mrLibraryLoad and needle in it.path)

proc envReadsNamed(dep: MonitorDepFile; name: string): seq[MonitorRecord] =
  dep.records.filterIt(it.kind == mrEnvRead and it.path == name)

proc ipcLosses(dep: MonitorDepFile): seq[string] =
  unmonitoredSubtreeLossDetails(dep.records).filterIt(
    it.startsWith(IpcLossPrefix))

proc factCensus(dep: MonitorDepFile): CountTable[string] =
  ## Per-kind record counts, keyed by the rendered kind name — the shape the
  ## two launch paths must agree on.
  result = initCountTable[string]()
  for r in dep.records:
    result.inc $r.kind

proc factSet(dep: MonitorDepFile): HashSet[string] =
  ## Facts whose identity is independent of the observing process. Process
  ## events carry real per-run start times and are counted by factCensus;
  ## comparing their timestamp bytes across runs would compare different facts.
  result = initHashSet[string]()
  for r in dep.records:
    if depIdentityScope(r.kind) != disFactScoped: continue
    var detail: seq[string]
    for tok in r.detail.splitWhitespace():
      if tok.startsWith("run="): continue
      detail.add tok
    result.incl $r.kind & "|" & $ord(r.observationKind) & "|" &
      r.path & "|" & detail.join(" ")

proc reportCensus(label: string; dep: MonitorDepFile) =
  ## The merge-time fold's "cheap first measurement", made obtainable from a GREEN run.
  ##
  ## `checkpoint` prints NOTHING unless a case fails, so a passing capture
  ## yields no numbers — and the measurement the fold still owes is a COMPARISON of
  ## record counts between a macOS host and a Linux one, both of which are
  ## expected to pass. Opt in with `IO_MON_RECORD_CENSUS=1` and every run prints
  ## its own census on stdout; leave it unset and test output is unchanged.
  ##
  ## Counts, never times: a count is load-insensitive, and this fixture is
  ## meant to be compared across two machines that will never be equally busy.
  ##
  ## THE RECIPE, so the owed measurement is a command rather than an intention.
  ## From the repository root, on EITHER host — the two `--path` switches come
  ## from `config.nims`, so the second line is the whole invocation:
  ##
  ##   IO_MON_RECORD_CENSUS=1 nim c -r tests/posix/test_io_mon_dep_identity_scope.nim
  ##
  ## The fixture builds its own production shim and compiler cache, then pins
  ## that library in each capture request. Concurrent fixtures may rebuild
  ## `build/lib` without changing the library this test loads.
  ## Compare the `IOMON-CENSUS` lines between
  ## the two hosts; `default-transport` and `file-transport` are the same
  ## capture path on macOS (there is no set producer there), so a macOS run
  ## prints the same census twice and that is the expected shape, not a bug.
  if getEnv("IO_MON_RECORD_CENSUS").len == 0:
    return
  var perKind = initCountTable[string]()
  var startPids = initHashSet[uint64]()
  for r in dep.records:
    perKind.inc $r.kind
    if r.kind == mrProcessStart: startPids.incl r.osPid
  var kinds = toSeq(perKind.pairs)
  kinds.sort(proc (a, b: (string, int)): int = cmp(a[0], b[0]))
  echo "IOMON-CENSUS ", label,
    " backend=", dep.backendFamily,
    " declaresFold=", backendFoldsObservationIdentity(dep.backendFamily),
    " completeness=", dep.completeness,
    " records=", dep.records.len,
    " processes=", startPids.len,
    " lib=", libraryLoadsNamed(dep, "lib" & FactLibName & SharedLibExt).len,
    " env=", envReadsNamed(dep, EnvMarkerName).len
  for (k, n) in kinds:
    echo "IOMON-CENSUS ", label, "   ", k, "=", n

proc awaitFile(path: string; timeoutMs = 20000) =
  let deadline = epochTime() + float(timeoutMs) / 1000.0
  while epochTime() < deadline:
    if fileExists(path): return
    sleep(5)

# ---------------------------------------------------------------------------

suite "io-mon dependency-identity scope":

  let work = getTempDir() / ("io-mon-da1b-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  # This transport-owning fixture runs outside the enclosing monitor. Its
  # shim must also be private: another fixture may relink build/lib while
  # the file-transport fan-out is loading its library.
  let shimLib =
    when defined(macosx): buildPrivateMacosShim(repoRoot)
    else: buildPrivateLinuxShim(repoRoot)
  require fileExists(shimLib)
  # The host resolves its injected library from the parent environment.
  putEnv("REPRO_MONITOR_SHIM_LIB", shimLib)

  proc requestEnv(extra: openArray[(string, string)] = []): seq[(string, string)] =
    result = @[("REPRO_MONITOR_SHIM_LIB", shimLib)]
    for kv in extra: result.add kv

  test "t_one_fact_observed_by_many_processes_is_one_element":
    discard buildSharedC(work, FactLibName, FactLibSrc)
    let childArgs = @["-L", work, "-l" & FactLibName, "-Wl,-rpath," & work]
    let childA = buildC(work, "da1b_child_a", FactChildSrc, childArgs)
    let childB = buildC(work, "da1b_child_b", FactChildSrc, childArgs)
    let fanOut = buildC(work, "da1b_fanout", FanOutSrc, @[])

    var req: FsSnoopRequest
    req.command = @[fanOut, childA, childB, $FanOut]
    req.depFilePath = work / "fanout.iomon"
    req.streamMode = fsoNone
    req.env = requestEnv({EnvMarkerName: "da1b"})
    let res = runMonitored(req)
    check res.exitCode == 0
    let dep = res.depFile
    reportCensus("default-transport", dep)

    # ANTI-VACUITY FIRST: the fan-out must really have happened, on two
    # distinct images, or "one element" would be trivially true.
    var startPids = initHashSet[uint64]()
    for r in recordsOfKind(dep, mrProcessStart):
      check r.osPid != 0
      startPids.incl r.osPid
    checkpoint("monitored processes: " & $startPids.len &
      "  processCount=" & $dep.summary.processCount)
    check startPids.len >= FanOut + 1
    check dep.summary.processCount >= uint64(FanOut + 1)
    var execImages = initHashSet[string]()
    for r in recordsOfKind(dep, mrProcessExec):
      if r.path.len > 0: execImages.incl r.path
    checkpoint("exec images: " & $execImages)
    check toSeq(execImages.items).anyIt("da1b_child_a" in it)
    check toSeq(execImages.items).anyIt("da1b_child_b" in it)

    # THE HEADLINE, AND IT IS A CHECKED CLAIM IN BOTH DIRECTIONS.
    #
    # `backendFoldsObservationIdentity` states, per backend family, whether this
    # capture folds repeated observations of one fact into one record. A
    # declaration nobody checks rots into a permanent exemption, so this case
    # grades the declaration against what the monitor ACTUALLY produced — in
    # whichever direction the declaration points:
    #
    #   declares folding      => exactly ONE record for the shared object.
    #   declares NOT folding  => the repetition must really be there.
    #
    # That second arm is the one that matters for the future. The day someone
    # brings the fold to a file-transport backend, this reddens and says the
    # declaration is now stale, instead of silently blessing a platform that
    # quietly started behaving differently from what it advertises.
    let folds = backendFoldsObservationIdentity(dep.backendFamily)
    checkpoint("backend " & $dep.backendFamily & " declares fold=" & $folds)

    let loads = libraryLoadsNamed(dep, "lib" & FactLibName & SharedLibExt)
    checkpoint("library-load records for lib" & FactLibName & SharedLibExt &
      ": " &
      $loads.len & " (" & loads.mapIt(it.path).deduplicate.join(", ") & ")")
    let envReads = envReadsNamed(dep, EnvMarkerName)
    checkpoint("env-read records for " & EnvMarkerName & ": " & $envReads.len)

    if folds:
      # One shared object, loaded by `FanOut` processes running two different
      # executables — one element, therefore one record.
      check loads.len == 1
      check loads[0].osPid == 0
      check loads[0].parentOsPid == 0
      check loads[0].threadId == 0
      check envReads.len == 1
      check envReads[0].osPid == 0
    else:
      # The declaration says this backend writes one record per observing
      # process. Prove it rather than assuming it: a backend that quietly began
      # folding would otherwise keep passing while its advertised capability set
      # told consumers the opposite.
      #
      # MERGE-TIME FOLD NOTE: no backend this build can NAME reaches this arm any more —
      # the merge-time fold made every named family answer `true`. It is kept
      # for `mbfUnknown` and for the next backend that arrives before its fold
      # does, and the bound below is kept as written for that backend.
      #
      # THE BOUND IS `>= FanOut`, AND THE LOADER-CLOSURE ARGUMENT IS WHY. Each of
      # the `FanOut` children `execve`s an image that links `libda1bfact.so`
      # through DT_NEEDED/LC_LOAD_DYLIB and calls `getenv` on the marker, so on a
      # transport that writes one record per OBSERVATION every child contributes
      # at least one record of each kind — that is what "does not fold" MEANS.
      # A re-exec's loader closure can only ADD records; it cannot remove one.
      # So the closure variation argues against pinning `== FanOut`, and FOR
      # `>= FanOut`. It was previously written `>= FanOut div 2` citing that same
      # variation, which is the one bound the argument does not support: as
      # written the arm passed against a backend that folded 12 observations down
      # to 6 — precisely the "quietly started folding while advertising
      # otherwise" drift it exists to catch.
      check loads.len >= FanOut
      check envReads.len >= FanOut

    # And the fact-scoped kinds as a class: every one of them must be
    # observer-free, and every process-scoped kind that named a process must
    # still name it. This is what stops a future kind being added on the wrong
    # side of the line without anything going red.
    var factScopedWithPid = 0
    var processScopedWithPid = 0
    for r in dep.records:
      case depIdentityScope(r.kind)
      of disFactScoped:
        if r.osPid != 0 or r.parentOsPid != 0 or r.threadId != 0 or
            r.childOsPid != 0:
          inc factScopedWithPid
      of disProcessScoped:
        if r.osPid != 0: inc processScopedWithPid
      of disPathScoped: discard
    checkpoint("fact-scoped records still naming a process: " &
      $factScopedWithPid)
    if folds:
      check factScopedWithPid == 0
    else:
      # On a non-folding backend neither the identity codec nor the merge-time
      # fold is consulted, so the observer is still there. That is the same
      # fact as the branch above, seen from the record side, and asserting it
      # keeps this arm from passing vacuously.
      check factScopedWithPid > 0
    # Process attribution survives on EVERY backend. This is the assertion that
    # would catch a fold widened until it swallowed the evidence the
    # completeness machinery reads.
    check processScopedWithPid > 0

  test "t_completeness_is_unchanged":
    let server = buildC(work, "da1b_ipc_server", SocketServerSrc, @[])
    let client = buildC(work, "da1b_ipc_client", SocketClientSrc, @[])
    let runner = buildC(work, "da1b_ipc_runner", IpcRunnerSrc, @[])

    # ── IN-TREE: both ends inside the monitored tree ────────────────────────
    let inSock = work / "in.sock"
    let inReady = work / "in.ready"
    removeFile(inSock)
    removeFile(inReady)
    var inReq: FsSnoopRequest
    inReq.command = @[runner, server, client, inSock, inReady]
    inReq.depFilePath = work / "ipc-in-tree.iomon"
    inReq.streamMode = fsoNone
    inReq.env = requestEnv()
    let inRes = runMonitored(inReq)
    check inRes.exitCode == 0
    let inDep = inRes.depFile

    # POSITIVE, not merely the absence of a loss: the connect WAS observed, it
    # named a peer, and that peer pid is one of THIS run's monitored
    # process-start pids. That is the evidence the in-tree decision reads, and
    # it is exactly what a careless widening of the dedup would erase.
    var inTreeStartPids = initHashSet[uint64]()
    for r in recordsOfKind(inDep, mrProcessStart):
      inTreeStartPids.incl r.osPid
    let inConnects = recordsOfKind(inDep, mrIpcConnect)
    checkpoint("in-tree ipc-connect records: " & $inConnects.len)
    check inConnects.len > 0
    var sawInTreePeer = false
    for r in inConnects:
      checkpoint("  connect osPid=" & $r.osPid & " peer=" & $r.childOsPid &
        " path=" & r.path)
      check r.osPid != 0
      if r.childOsPid != 0 and r.childOsPid in inTreeStartPids:
        sawInTreePeer = true
    check sawInTreePeer
    # …and therefore no downgrade.
    checkpoint("in-tree losses: " & $ipcLosses(inDep))
    check ipcLosses(inDep).len == 0
    check subsystemEvidence(inDep).completeness == mcComplete

    # ── OUT-OF-TREE: the same client, a server started outside the monitor ──
    let outSock = work / "out.sock"
    let outReady = work / "out.ready"
    removeFile(outSock)
    removeFile(outReady)
    let daemon = startProcess(server, args = @[outSock, outReady],
      options = {poStdErrToStdOut})
    awaitFile(outReady)
    check fileExists(outReady)

    var outReq: FsSnoopRequest
    outReq.command = @[client, outSock]
    outReq.depFilePath = work / "ipc-out-of-tree.iomon"
    outReq.streamMode = fsoNone
    outReq.env = requestEnv()
    let outRes = runMonitored(outReq)
    discard daemon.waitForExit()
    daemon.close()
    check outRes.exitCode == 0
    let outDep = outRes.depFile

    let losses = ipcLosses(outDep)
    checkpoint("out-of-tree losses: " & $losses)
    check losses.len >= 1
    check subsystemEvidence(outDep).completeness == mcIncomplete
    # The peer really was named and really was outside the tree — so the
    # downgrade is the guard firing, not a capture failure.
    var outTreeStartPids = initHashSet[uint64]()
    for r in recordsOfKind(outDep, mrProcessStart):
      outTreeStartPids.incl r.osPid
    var sawOutOfTreePeer = false
    for r in recordsOfKind(outDep, mrIpcConnect):
      if r.childOsPid != 0 and r.childOsPid notin outTreeStartPids:
        sawOutOfTreePeer = true
    check sawOutOfTreePeer

  test "t_evidence_identity_across_launch_paths_holds":
    let childArgs = @["-L", work, "-l" & FactLibName, "-Wl,-rpath," & work]
    let childA = buildC(work, "da1b_dh4_a", FactChildSrc, childArgs)
    let childB = buildC(work, "da1b_dh4_b", FactChildSrc, childArgs)
    let fanOut = buildC(work, "da1b_dh4_fanout", FanOutSrc, @[])

    proc requestFor(tag: string): FsSnoopRequest =
      result.command = @[fanOut, childA, childB, $FanOut]
      result.depFilePath = work / ("dh4-" & tag & ".iomon")
      result.streamMode = fsoNone
      result.env = @[("REPRO_MONITOR_SHIM_LIB", shimLib),
                     (EnvMarkerName, "da1b")]

    let batch = runMonitored(requestFor("batch"))
    check batch.exitCode == 0

    var handle = startMonitor(requestFor("polled"))
    while not pollMonitor(handle):
      sleep(5)
    let polled = finishMonitor(move(handle))
    check polled.exitCode == 0

    # The dedup lives in the producer, which both paths share — so the deduped
    # FACT SET, the per-kind census and the verdict must all agree.
    check batch.depFile.completeness == polled.depFile.completeness
    let batchFacts = factSet(batch.depFile)
    let polledFacts = factSet(polled.depFile)
    checkpoint("batch facts=" & $batchFacts.len &
      " polled facts=" & $polledFacts.len)
    check batchFacts == polledFacts

    let batchCensus = factCensus(batch.depFile)
    let polledCensus = factCensus(polled.depFile)
    for kindName, n in batchCensus:
      checkpoint("  " & kindName & ": batch=" & $n & " polled=" &
        $polledCensus.getOrDefault(kindName))
    check toSeq(batchCensus.pairs).sorted == toSeq(polledCensus.pairs).sorted

    # And whatever this backend declares, BOTH launch paths must do the same
    # thing — otherwise the two agree on a census while disagreeing about the
    # fold, which is the drift this case exists to catch.
    let batchLoads = libraryLoadsNamed(batch.depFile, "lib" & FactLibName & SharedLibExt)
    let polledLoads = libraryLoadsNamed(polled.depFile, "lib" & FactLibName & SharedLibExt)
    check batchLoads.len == polledLoads.len
    if backendFoldsObservationIdentity(batch.depFile.backendFamily):
      check batchLoads.len == 1
      check polledLoads.len == 1
    else:
      check batchLoads.len > 1

  test "t_the_file_merge_transport_folds_the_same_fact_to_one_record":
    # THE macOS ARM, EXECUTED FROM LINUX.
    #
    # macOS and Windows have no set producer: `attachDepQueueForShim` is called
    # from exactly one place (`shim/linux_preload.nim`),
    # `REPRO_MONITOR_DEP_SHM` appears 0x in `macos_interpose.nim`, and macOS's
    # `collectMonitorEvidence` calls `mergeFragments` with NO `setRecords`. So
    # every observation on those backends travels the `.iomon-frag` file writer
    # and arrives at the same merge. `REPRO_MONITOR_DEP_SHM_DISABLE` puts a
    # LINUX capture on that identical file/merge path, which is what makes the
    # macOS behaviour gradeable on a host that is not macOS — the same move that
    # makes `backendFoldsObservationIdentity` assertable as data.
    #
    # MEASURED BEFORE THE FIX, on this fixture at io-mon `9c1d52b`: the SET
    # transport produced 1 library-load + 1 env-read for the marked fact and the
    # FILE transport produced 12 + 12, both with 13 monitored processes. The
    # fold now lives in `mergeFragments` (`foldObservationIdentity`), so both
    # columns are 1 + 1 and the process census is untouched.
    let childArgs = @["-L", work, "-l" & FactLibName, "-Wl,-rpath," & work]
    let childA = buildC(work, "da10_child_a", FactChildSrc, childArgs)
    let childB = buildC(work, "da10_child_b", FactChildSrc, childArgs)
    let fanOut = buildC(work, "da10_fanout", FanOutSrc, @[])

    # ANTI-VACUITY FIRST, AND IT IS THE WHOLE RISK OF THIS CASE. After the fix
    # the two transports produce the SAME counts, so no assertion below can tell
    # them apart — a knob that silently stopped working would leave this case
    # green while grading the set path twice. Prove the knob switches the
    # transport by asking the CHILD what it was given: the consumer injects
    # `REPRO_MONITOR_DEP_SHM` only when it actually hosted a set.
    when defined(linux):
      proc childSeesDepShm(disable: bool): int =
        var probe: FsSnoopRequest
        probe.command = @["/bin/sh", "-c",
          "if [ -n \"$REPRO_MONITOR_DEP_SHM\" ]; then exit 3; else exit 4; fi"]
        probe.depFilePath = work / ("da10-probe-" & $disable & ".iomon")
        probe.streamMode = fsoNone
        probe.env = requestEnv()
        if disable:
          probe.env.add ("REPRO_MONITOR_DEP_SHM_DISABLE", "1")
        runMonitored(probe).exitCode
      let withSet = childSeesDepShm(false)
      let withoutSet = childSeesDepShm(true)
      checkpoint("child saw REPRO_MONITOR_DEP_SHM: default=" & $withSet &
        " disabled=" & $withoutSet & "  (3 = present, 4 = absent)")
      check withSet == 3        # the set transport really is the default here
      check withoutSet == 4     # …and the knob really removes it

    var req: FsSnoopRequest
    req.command = @[fanOut, childA, childB, $FanOut]
    req.depFilePath = work / "da10-file-transport.iomon"
    req.streamMode = fsoNone
    req.env = requestEnv({EnvMarkerName: "da1b",
                          "REPRO_MONITOR_DEP_SHM_DISABLE": "1"})
    let res = runMonitored(req)
    check res.exitCode == 0
    let dep = res.depFile
    reportCensus("file-transport", dep)

    # The fan-out really happened, on two images — otherwise "one record" is
    # trivially true, exactly as in the headline case.
    var startPids = initHashSet[uint64]()
    for r in recordsOfKind(dep, mrProcessStart):
      startPids.incl r.osPid
    checkpoint("file-transport monitored processes: " & $startPids.len &
      "  processCount=" & $dep.summary.processCount)
    check startPids.len >= FanOut + 1
    check dep.summary.processCount >= uint64(FanOut + 1)
    var execImages = initHashSet[string]()
    for r in recordsOfKind(dep, mrProcessExec):
      if r.path.len > 0: execImages.incl r.path
    check toSeq(execImages.items).anyIt("da10_child_a" in it)
    check toSeq(execImages.items).anyIt("da10_child_b" in it)

    let loads = libraryLoadsNamed(dep, "lib" & FactLibName & SharedLibExt)
    let envReads = envReadsNamed(dep, EnvMarkerName)
    checkpoint("file transport: library-load=" & $loads.len &
      " env-read=" & $envReads.len & " (was " & $FanOut & " + " & $FanOut & ")")
    check loads.len == 1
    check envReads.len == 1
    check loads[0].osPid == 0
    check envReads[0].osPid == 0

    # THE DIRECTION THAT WOULD BE THE CARDINAL SIN. The fold must not have
    # touched the process attribution the completeness machinery reads, and the
    # verdict must not have moved.
    var processScopedWithPid = 0
    var factScopedWithPid = 0
    for r in dep.records:
      case depIdentityScope(r.kind)
      of disProcessScoped:
        if r.osPid != 0: inc processScopedWithPid
      of disFactScoped:
        if r.osPid != 0 or r.parentOsPid != 0 or r.threadId != 0 or
            r.childOsPid != 0:
          inc factScopedWithPid
      of disPathScoped: discard
    check processScopedWithPid > 0
    check factScopedWithPid == 0
    check subsystemEvidence(dep).completeness == mcComplete

  removeDir(work)

# ----------------------------------------------------------------------
# The grade-invariance block (SEC-743), folded in from
# test_io_mon_grade_is_invariant_under_interest.nim:
# it needs the same isolation from an outer monitor as this program, and
# one isolated program keeps the CI inventory unchanged.
block gradeIsInvariantUnderInterest:
  # test_io_mon_grade_is_invariant_under_interest — the completeness grade of a
  # capture does not depend on the event interest it was asked for.
  #
  # THE PROPERTY. `docs/contributors/event-interest-filter.md` §6 "Completeness
  # semantics": "no interest set can move the grade". §1.2 gives the reason a
  # kind must never be gated at the producer: the shim's gate runs at
  # `emitRecord`, BEFORE the merge, so gating a kind a loss marker is derived
  # from "deletes the input a loss marker would have been derived from".
  #
  # WHAT THIS TEST PROVOKES. The process lifecycle kinds (`mrProcessStart`,
  # `mrProcessExec`, `mrProcessSpawn`) are such inputs: the launcher's root guard
  # (`mergeFragments`, `expectedRootPid`) reports a loss unless an
  # `mrProcessStart` for the root is present. They keep their `ecProcessTree`
  # category, and event-interest-filter.md §1.2 classes them LIFECYCLE: the
  # shim's gate passes them under every interest, and `proc` is applied only by
  # the host filter after the merge (§4, §5). So one command captured twice
  # through the real CLI, at full interest and at `--interest file-reads`, must
  # grade the same, and the narrowed depfile must still carry no process record.
  #
  # THE DEFECT THIS PINS. The shims' gate used to decline the three kinds when
  # `proc` was left out, so the narrowed capture lost the root's
  # `mrProcessStart` at the producer and the merge reported the monitored root as
  # an unmonitored subtree: `mcIncomplete` ("spawn child missing process-start")
  # where the full capture grades `mcComplete`.
  #
  # WHAT REDDENS THIS TEST. Two changes closed the defect, and this test sees
  # them only together: the shims' gate passes the kinds (`shimRecordWanted`),
  # and the value a host hands the child names `proc` for every interest
  # (`interestToShimTokens`). A host built from this tree therefore never shows
  # a shim a value without `proc`, so reverting the gate alone leaves this test
  # green; the main case fails as above only when both are reverted. The gate
  # alone is pinned by the lifecycle-shim-gate block of
  # `tests/linux/test_io_mon_evidence_scope_shim_gate.nim`, which
  # sets the value by hand with no host.
  #
  # BREAKAWAY REPORTS, not exercised here: this fixture talks to no daemon. The
  # same property for a tree that does, with an honest report and with reports
  # forged in the tree, is the breakaway-report block of
  # `tests/linux/test_io_mon_evidence_scope_older_shim.nim`.
  #
  # CONTROL. The same two captures with `--interest file-reads,proc`, which never
  # gated the kinds, grade the same. That shows a failure of the main case is
  # the gating of `proc`, not the fixture or the narrowing as such.
  #
  # ISOLATED: the CLI runs with `unmonitoredEnv()`, and this file is in both
  # of `repro.nim`'s `isolatesMonitor` lists (Linux and macOS). Under an outer
  # monitor an inherited `REPRO_MONITOR_FRAGMENT_DIR` and `REPRO_MONITOR_SESSION`
  # would make every capture a nested one, whose children are told every
  # category whatever `--interest` says, and the narrowed case could not fail.
  #
  # NOT COVERED: the macOS exec-into-an-uninjectable-image count check, which
  # needs a SIP or hardened image on a macOS host.
  #
  # NO MOCKS. A freshly compiled CLI, the real preload/interpose shim built from
  # source, the real C fixture used by `test_io_mon_cli_interest_stamp`, and
  # every grade read back from the `.iomon` bytes the CLI wrote.
  #
  # Assertion helpers are `template`s, never `proc`s: a `check` inside a plain
  # `proc` prints "Check failed" and the enclosing test still reports `[OK]`.
  const
    repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
    hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
    snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
    fixtureC = repoRoot / "tests" / "fixtures" / "fs_snoop_tool" / "fs_snoop_tool.c"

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
        result.add "\n    loss: " & r.detail

  suite "io-mon grade is invariant under the event interest (live)":
    let work = getTempDir() / ("io-mon-grade-interest-" & $getCurrentProcessId())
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

    let shimBuild = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
    checkpoint("build_shim: " & shimBuild.output)
    require shimBuild.code == 0
    let shimLib = findShimLibrary()
    require shimLib.len > 0

    let userBin = work / "fs-snoop-tool"
    let ccRes = run(getEnv("CC", "cc"), @[fixtureC, "-o", userBin])
    checkpoint("cc fixture: " & ccRes.output)
    require ccRes.code == 0

    let inputPath = work / "input.txt"
    writeFile(inputPath, "io-mon grade/interest invariance fixture\n")

    proc capture(tag: string; interestFlag: seq[string]): MonitorDepFile =
      let depfile = work / (tag & ".iomon")
      let outputPath = work / (tag & ".out")
      removeFile(depfile)
      removeFile(outputPath)
      var childEnv = unmonitoredEnv()
      childEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib
      let cap = run(snoopBin,
        @["run"] & interestFlag & @["--depfile", depfile, "--",
          userBin, inputPath, outputPath], childEnv)
      doAssert cap.code == 0, tag & " capture failed: " & cap.output
      doAssert fileExists(outputPath), tag & ": the monitored command did not run"
      result = readMonitorDepFile(depfile)
      echo "  ", tag, ": completeness=", result.completeness,
        " records=", result.records.len, lossSummary(result)

    template capturedTheInput(dep: MonitorDepFile): bool =
      dep.records.anyIt(it.path.len > 0 and inputPath in it.path and
        (it.observationKind == moFileOpen or it.observationKind == moFileRead))

    template carriesProcessRecords(dep: MonitorDepFile): bool =
      dep.records.anyIt(it.kind in {mrProcessStart, mrProcessExec, mrProcessSpawn})

    template shimProcessStarts(dep: MonitorDepFile): int =
      ## The `mrProcessStart` records a shim published. The fixture spawns
      ## nothing, so this is the root's. Not `carriesProcessRecords`: the merge
      ## adds a synthetic `mrProcessSpawn` naming the root (the root guard's
      ## `io-mon-root-spawn`), which a capture whose shim published nothing
      ## would still carry.
      dep.records.countIt(it.kind == mrProcessStart and it.osPid != 0)

    template rootGuardFired(dep: MonitorDepFile): bool =
      ## The loss the root guard reports for a root with no `mrProcessStart`.
      ## Loss records are META, so the host filter keeps them in every depfile.
      dep.records.anyIt(it.kind == mrEventLoss and
        "spawn child missing process-start" in it.detail)

    let full = capture("full", @[])

    test "control: a narrowing that keeps proc grades as the full capture does":
      let withProc = capture("file-reads-proc", @["--interest", "file-reads,proc"])
      check capturedTheInput(full)
      check capturedTheInput(withProc)
      check not rootGuardFired(withProc)
      check withProc.completeness == full.completeness

    test "a narrowing without proc grades as the full capture does":
      let narrow = capture("file-reads", @["--interest", "file-reads"])
      # Anti-vacuity: both arms are real captures of the input read, and the
      # full capture does carry process records for the narrowing to remove.
      check capturedTheInput(full)
      check capturedTheInput(narrow)
      check shimProcessStarts(full) >= 1
      check not rootGuardFired(full)
      # The property (event-interest-filter.md §6): the shim passed the root's
      # mrProcessStart, so the root guard saw a monitored root. Asserted on the
      # loss itself as well as on the grade: two captures that are both
      # `mcIncomplete` for some other reason would compare equal.
      check not rootGuardFired(narrow)
      check narrow.completeness == full.completeness
      # `proc` still narrows the consumer's projection (event-interest-filter.md
      # §1.2, §5): the host filter removed the lifecycle records after the merge
      # graded them.
      check not carriesProcessRecords(narrow)

    removeDir(work)
