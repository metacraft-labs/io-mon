## test_io_mon_macos_participant_busy_depth — what a stackable-hooks
## coordination participant does for ITSELF inside a monitored program is not
## the program's input, and is counted; everything else is recorded as before.
##
## WHY. An agent harness's tracer (Agent Harbor) runs inside every process of a
## build action and does work of its own there: it reads its `AH_*`
## environment variables, probes `/proc`-style paths, reads entropy. None of
## that is the action's input, yet recorded as such it changes every key and
## keeps every record from being shared. It cannot be told apart by the image
## that made the call, because the same tracer forwards the program's own
## calls from inside its image. The coordination ABI v1 therefore
## defines a per-thread "participant-busy depth": a participant raises it
## around its own work and forwards at depth zero. io-mon, while a blessed
## daemon is named (`REPRO_MONITOR_BLESSED_DAEMON`), writes an observation made
## at a non-zero depth as an `mrParticipantElision` record instead: no path,
## no detail, the elided kind in `flags`, its ordinal in `result`.
##
## THE PARTICIPANT IS SYNTHETIC, and follows the ABI's busy depth exactly: it exports
## `__STACKABLE_BUSY` (`{pthread_once_t; pthread_key_t}`), creates the key
## through `pthread_once`, raises the depth around its own work and restores
## it. Agent Harbor implements its side only after the ABI is approved, and
## what is under test is io-mon's reading of the depth, not the harness. The
## shim, the program, the compiler and the merge are all real.
##
## THE PIN. Any build step can set the variable for its children, naming its
## own library as a client, so the shim honours it only when it equals the pin
## the monitor's host writes in the fragment directory. These cases write that
## pin the way the host does (`writeBlessedPinContent`), or leave it out.
##
## WHAT IS GRADED, with one program that does the same three things itself
## (environment read, path probe, entropy read, under its own names) and asks
## the participant to do three of its own:
##   * blessed and pinned, depth raised: the participant's names are absent,
##     three or more elisions are recorded with the elided kinds, and the
##     program's own observations are all there;
##   * blessed and pinned, depth zero: its names are recorded;
##   * blessed with no pin, or a pin for another value: nothing is elided, and
##     the process start says `blessed=unverified` / `blessed=diverged`;
##   * not blessed, depth raised: nothing is elided;
##   * a connect made busy to a peer that is not the endpoint stays a loss;
##   * a depth from a participant that is not a named client elides nothing.
## macOS-only; a no-op pass elsewhere.
import std/[net, os, osproc, sequtils, streams, strtabs, strutils, unittest]

when defined(macosx):
  import io_mon
  import io_mon/blessed_daemon
  import macos_backend_toggle

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  testRunId = "io-mon-participant-busy-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"
  PinAsHost = "\0as-host"
    ## `capture`'s default: write the pin the host would write.

  ParticipantSource = """
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct { pthread_once_t once; pthread_key_t key; } StackableBusy;
__attribute__((visibility("default")))
StackableBusy __STACKABLE_BUSY = { PTHREAD_ONCE_INIT, 0 };

static void create_key(void) { pthread_key_create(&__STACKABLE_BUSY.key, 0); }

static uintptr_t depth(void) {
  pthread_once(&__STACKABLE_BUSY.once, create_key);
  return (uintptr_t)pthread_getspecific(__STACKABLE_BUSY.key);
}
static void set_depth(uintptr_t d) {
  pthread_once(&__STACKABLE_BUSY.once, create_key);
  pthread_setspecific(__STACKABLE_BUSY.key, (void *)d);
}

/* The participant's own work: raise the depth unless told to work at zero. */
__attribute__((visibility("default")))
int synth_dep_value(void);
int synth_shared_value(void);
void participant_own_work(const char *probe, int raise, const char *late,
                          const char *sock) {
  (void)synth_dep_value();
  (void)synth_shared_value();
  uintptr_t saved = depth();
  if (raise) set_depth(saved + 1);
  struct stat st;
  (void)getenv("SYNTH_PARTICIPANT_OWN_VAR");
  (void)getenv("SYNTH_SHARED_VAR");  /* the program reads it too, later */
  (void)stat(probe, &st);
  /* A different entropy source from the program's, so the participant's read
     is not folded into an observation of the same source already made. */
  unsigned char b[8];
  (void)getentropy(b, sizeof b);
  /* A library the program will load too, later: loaded here first, busy. */
  (void)dlopen(late, RTLD_NOW);
  /* A connect, busy, to a peer that is NOT the blessed endpoint. */
  if (sock[0] != 0) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, sock, sizeof a.sun_path - 1);
    (void)connect(fd, (struct sockaddr *)&a, sizeof a);
    close(fd);
  }
  set_depth(saved);
}
"""

  # The participant's own dependency, and one it shares with the program.
  DepSource = "int synth_dep_value(void) { return 1; }\n"
  SharedSource = "int synth_shared_value(void) { return 2; }\n"

  ProgramSource = """
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <dlfcn.h>
void participant_own_work(const char *probe, int raise, const char *late,
                          const char *sock);
int synth_shared_value(void);
int main(int argc, char **argv) {
  (void)synth_shared_value();
  struct stat st;
  /* The participant's work FIRST: what it reads must not hide the same read
     made by the program afterwards. */
  participant_own_work(argv[2], strcmp(argv[3], "raise") == 0, argv[4], argv[5]);
  /* The program's own load of the library the participant loaded first. */
  (void)dlopen(argv[4], RTLD_NOW);
  /* The program's own work, at depth zero. */
  (void)getenv("SYNTH_PROGRAM_OWN_VAR");
  (void)getenv("SYNTH_SHARED_VAR");
  (void)stat(argv[1], &st);
  unsigned char b[8];
  arc4random_buf(b, sizeof b);
  (void)getentropy(b, sizeof b);  /* the participant's source, read again */
  return 0;
}
"""

when defined(macosx):
  from build_test_shim import buildPrivateMacosShim

  proc sh(cmd: string) =
    let (output, code) = execCmdEx(cmd)
    doAssert code == 0, cmd & "\n" & output

  proc capture(shim, program, work, programProbe, participantProbe: string;
               raiseDepth: bool; blessed: string; tag: string;
               sock = ""; pin = PinAsHost): MonitorDepFile =
    ## `pin`: `PinAsHost` writes the pin the monitor's host would write for
    ## `blessed`; "" writes none; anything else is written as the content.
    let frag = work / ("frag-" & tag)
    createDir(frag)
    let content = if pin == PinAsHost: blessedPinContent(blessed) else: pin
    if content.len > 0:
      doAssert writeBlessedPinContent(frag, content)
    let env = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      # The harness this may run under has its own tracer, which is not this
      # test's subject (see test_io_mon_macos_blessed_daemon).
      if not k.startsWith("AH_"):
        env[k] = v
    env.del("CT_SANDBOX_TOOLS_DIR")
    env.del(BlessedVar)
    env["DYLD_INSERT_LIBRARIES"] = shim
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frag
    env["REPRO_MONITOR_SESSION"] = testRunId
    env["DYLD_LIBRARY_PATH"] = work
    if blessed.len > 0:
      env[BlessedVar] = blessed
    applyMacosBackendToggle(env, "both")
    let p = startProcess(program,
      args = @[programProbe, participantProbe,
        (if raiseDepth: "raise" else: "zero"), work / "libsynthlate.dylib", sock],
      env = env, options = {poStdErrToStdOut})
    let outText = p.outputStream.readAll()
    let code = p.waitForExit()
    p.close()
    checkpoint("program: " & outText)
    doAssert code == 0
    mergeFragments(frag, frag & ".iomon", currentRunId = testRunId)

  proc mentions(dep: MonitorDepFile; needle: string): bool =
    dep.records.anyIt(needle in it.path or needle in it.detail)

  proc elisions(dep: MonitorDepFile): seq[MonitorRecord] =
    dep.records.filterIt(it.kind == mrParticipantElision)

suite "the participant-busy depth on macOS":
  when defined(macosx):
    let shim = buildPrivateMacosShim(repoRoot)
    let work = "/tmp" / ("iompb-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    writeFile(work / "participant.c", ParticipantSource)
    writeFile(work / "program.c", ProgramSource)
    writeFile(work / "dep.c", DepSource)
    writeFile(work / "shared.c", SharedSource)
    writeFile(work / "late.c", "int synth_late_value(void) { return 3; }\n")
    let cc = quoteShell(getEnv("CC", "cc"))
    for lib in ["dep", "shared", "late"]:
      sh(cc & " -arch arm64 -dynamiclib -install_name @rpath/libsynth" & lib &
        ".dylib " & quoteShell(work / (lib & ".c")) & " -o " &
        quoteShell(work / ("libsynth" & lib & ".dylib")))
    sh(cc & " -arch arm64 -dynamiclib -install_name @rpath/libsynthpart.dylib " &
      quoteShell(work / "participant.c") & " -L" & quoteShell(work) &
      " -lsynthdep -lsynthshared -Wl,-rpath," & quoteShell(work) & " -o " &
      quoteShell(work / "libsynthpart.dylib"))
    sh(cc & " -arch arm64 " & quoteShell(work / "program.c") & " -L" &
      quoteShell(work) & " -lsynthpart -lsynthshared -Wl,-rpath," &
      quoteShell(work) & " -o " & quoteShell(work / "program"))
    let programProbe = work / "program-own-probe"
    let participantProbe = work / "participant-own-probe"
    let blessed = "endpoint=unix:" & work / "never.sock" & ";client=" &
      work / "libsynthpart.dylib"

    test "blessed, depth raised: the participant's own work is elided and counted":
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, blessed, "a")
      check not dep.mentions("participant-own-probe")
      check not dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      let elided = dep.elisions()
      checkpoint($elided.mapIt(it.flags))
      check elided.len >= 3
      check elided.anyIt(it.flags == uint32(ord(mrEnvRead)))
      check elided.anyIt(it.flags == uint32(ord(mrPathProbe)))
      check elided.anyIt(it.flags == uint32(ord(mrNonDeterministic)))
      check elided.allIt(it.path.len == 0 and it.detail.len == 0)
      # The ordinals are distinct, so the count survives the set transport.
      check elided.mapIt(it.result).deduplicate().len == elided.len
      # The program's own work is all still there, including the reads of the
      # same name and source the participant had made (and had elided) first.
      check dep.mentions("program-own-probe")
      check dep.mentions("SYNTH_PROGRAM_OWN_VAR")
      check dep.records.anyIt(it.kind == mrEnvRead and
        "SYNTH_SHARED_VAR" in it.path & it.detail)
      check dep.records.anyIt(it.kind == mrNonDeterministic and
        "getentropy" in it.path & it.detail)
      # The loader's maps, attributed by image only: the client image itself
      # is the client's (elided, counted). A library only the client links,
      # but outside the client's own package (no /nix/store root here), is
      # recorded: the program may load it later, after the loader has
      # reported it for the last time. The shared one is the program's too.
      check not dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthpart.dylib"))
      check dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthdep.dylib"))
      check dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthshared.dylib"))
      check elided.countIt(it.flags == uint32(ord(mrLibraryLoad))) == 1
      # A library the participant loaded first, busy, and the program loaded
      # afterwards: the loader reports it once, and that once is the program's
      # input. Library loads are never elided by depth.
      check dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthlate.dylib"))

    test "blessed, depth zero: the participant's work is recorded":
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = false, blessed, "b")
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      # Its work at depth zero is not elided. Its loader-time maps still are:
      # with a blessing, the client's own image and the library only it needs
      # are the client's whatever the depth, because no depth can mark a map
      # the loader made before the client's code ran.
      check dep.elisions().allIt(it.flags == uint32(ord(mrLibraryLoad)))

    test "blessed with no pin, depth raised: nothing is elided, unverified":
      # No pin from the monitor's host: the variable could be a build step's
      # own, so it is refused and the depth is never read.
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, blessed, "n", pin = "")
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      check dep.elisions().len == 0
      check dep.records.anyIt(it.kind == mrProcessStart and
        "blessed=unverified" in it.detail)

    test "a pin for another value, depth raised: nothing is elided, diverged":
      # A child re-pointed the variable: the host's pin names the action's
      # value, not this one.
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, blessed, "v",
        pin = blessedPinContent(""))
      check dep.mentions("participant-own-probe")
      check dep.elisions().len == 0
      check dep.records.anyIt(it.kind == mrProcessStart and
        "blessed=diverged" in it.detail)

    test "not blessed, depth raised: nothing is elided":
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, "", "c")
      for lib in ["libsynthpart", "libsynthdep", "libsynthshared"]:
        checkpoint lib
        check dep.records.anyIt(it.kind == mrLibraryLoad and
          it.path.endsWith("/" & lib & ".dylib"))
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      check dep.elisions().len == 0

    test "a connect made busy to an unblessed peer stays a loss":
      # Only the identity-checked endpoint blessing exempts a connect; the
      # depth never does. The peer here is a listener this test holds, not
      # the blessed endpoint and outside the monitored tree.
      let sockPath = work / "peer.sock"
      removeFile(sockPath)
      let listener = newSocket(Domain.AF_UNIX, SockType.SOCK_STREAM,
        Protocol.IPPROTO_IP)
      listener.bindUnix(sockPath)
      listener.listen()
      defer: listener.close()
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, blessed, "d", sock = sockPath)
      check dep.records.anyIt(it.kind == mrIpcConnect and it.path == sockPath)
      check not dep.elisions().anyIt(it.flags == uint32(ord(mrIpcConnect)))
      check unmonitoredSubtreeLossDetails(dep.records).anyIt(sockPath in it)

    test "a depth from a non-client participant elides nothing":
      # The blessing names another client library, so the canonical
      # __STACKABLE_BUSY (in libsynthpart) is not a client's: its depth is not
      # honoured, and the participant's own reads are recorded.
      let notUs = "endpoint=unix:" & work / "never.sock" & ";client=" &
        work / "libsynthshared.dylib"
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, notUs, "e")
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      check not dep.elisions().anyIt(it.flags != uint32(ord(mrLibraryLoad)))

    removeDir(work)
  else:
    test "the participant-busy depth is graded here only on macOS (no-op on this platform)":
      check true
