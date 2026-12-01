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
## calls from inside its image. The coordination ABI v1 (§3a) therefore
## defines a per-thread "participant-busy depth": a participant raises it
## around its own work and forwards at depth zero. io-mon, while a blessed
## daemon is named (`REPRO_MONITOR_BLESSED_DAEMON`), writes an observation made
## at a non-zero depth as an `mrParticipantElision` record instead: no path,
## no detail, the elided kind in `flags`, its ordinal in `result`.
##
## THE PARTICIPANT IS SYNTHETIC, and follows §3a exactly: it exports
## `__STACKABLE_BUSY` (`{pthread_once_t; pthread_key_t}`), creates the key
## through `pthread_once`, raises the depth around its own work and restores
## it. Agent Harbor implements its side only after the ABI is approved, and
## what is under test is io-mon's reading of the depth, not the harness. The
## shim, the program, the compiler and the merge are all real.
##
## WHAT IS GRADED, with one program that does the same three things itself
## (environment read, path probe, entropy read, under its own names) and asks
## the participant to do three of its own:
##   * blessed, depth raised: the participant's names are absent from the
##     capture, three or more elisions are recorded with the elided kinds, and
##     the program's own three observations are all there;
##   * blessed, the participant's work at depth zero: its names are recorded;
##   * not blessed, depth raised: its names are recorded and nothing is
##     elided.
## macOS-only; a no-op pass elsewhere.
import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

when defined(macosx):
  import io_mon
  import macos_backend_toggle

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  testRunId = "io-mon-participant-busy-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"

  ParticipantSource = """
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/stat.h>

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
void participant_own_work(const char *probe, int raise) {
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
void participant_own_work(const char *probe, int raise);
int synth_shared_value(void);
int main(int argc, char **argv) {
  (void)synth_shared_value();
  struct stat st;
  /* The participant's work FIRST: what it reads must not hide the same read
     made by the program afterwards. */
  participant_own_work(argv[2], strcmp(argv[3], "raise") == 0);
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
               raiseDepth: bool; blessed: string; tag: string): MonitorDepFile =
    let frag = work / ("frag-" & tag)
    createDir(frag)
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
      args = @[programProbe, participantProbe, (if raiseDepth: "raise" else: "zero")],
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
    let cc = quoteShell(getEnv("CC", "cc"))
    for lib in ["dep", "shared"]:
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
      # The loader's maps: the participant and the library only it needs are
      # its own (elided, counted as library loads); the one the program also
      # links is the program's input and stays.
      check not dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthpart.dylib"))
      check not dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthdep.dylib"))
      check dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthshared.dylib"))
      check elided.countIt(it.flags == uint32(ord(mrLibraryLoad))) >= 2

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

    removeDir(work)
  else:
    test "the participant-busy depth is graded here only on macOS (no-op on this platform)":
      check true
