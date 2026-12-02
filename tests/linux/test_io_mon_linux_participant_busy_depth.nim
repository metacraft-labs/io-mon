## test_io_mon_linux_participant_busy_depth — what a stackable-hooks
## coordination participant does for ITSELF inside a monitored program is not
## the program's input on Linux, and is counted; everything else is recorded
## as before.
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
## the elided kind in `flags`, its ordinal in `result`. On Linux its detail is
## only the run stamp every Linux record carries, which scopes it to its run.
## The macOS shim does the same (test_io_mon_macos_participant_busy_depth).
##
## THE PARTICIPANT IS SYNTHETIC, and follows §3a exactly: it exports
## `__STACKABLE_BUSY` (`{pthread_once_t; pthread_key_t}`), creates the key
## through `pthread_once`, raises the depth around its own work and restores
## it. What is under test is io-mon's reading of the depth, not the harness.
## The shim, the program, the compiler and the merge are all real.
##
## WHAT IS GRADED, with one program that does the same things itself
## (environment read, path probe, entropy read, under its own names) and asks
## the participant to do its own first:
##   * blessed, depth raised: the participant's names are absent from the
##     capture, three or more elisions are recorded with the elided kinds and
##     distinct ordinals, and the program's own observations are all there,
##     including the reads of the name and source the participant made first;
##   * blessed, the participant's work at depth zero: its names are recorded;
##   * not blessed, depth raised: its names are recorded and nothing is
##     elided;
##   * the loader's maps, which no depth can mark: with a blessing, the
##     participant's own image and the library only it needs are elided and
##     counted, while a library the program also links stays the program's
##     input; with nothing blessed, all three are recorded.
## Linux-only; a no-op pass elsewhere.
import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

when defined(linux):
  import io_mon
  from build_test_shim import buildPrivateLinuxShim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  testRunId = "io-mon-linux-participant-busy-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"

  ParticipantSource = """
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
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

int synth_dep_value(void);
int synth_shared_value(void);
/* The participant's own work: raise the depth unless told to work at zero. */
__attribute__((visibility("default")))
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
#include <sys/stat.h>
#include <unistd.h>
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

when defined(linux):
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
      # test's subject (see test_io_mon_linux_blessed_daemon).
      if not k.startsWith("AH_"):
        env[k] = v
    env.del(BlessedVar)
    env["LD_PRELOAD"] = shim
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frag
    env["REPRO_MONITOR_SESSION"] = testRunId
    if blessed.len > 0:
      env[BlessedVar] = blessed
    let p = startProcess(program,
      args = @[programProbe, participantProbe,
               (if raiseDepth: "raise" else: "zero")],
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

  proc onlyRunStamp(detail: string): bool =
    ## An elision names nothing: its detail is empty, or only the run stamp.
    detail.splitWhitespace().allIt(it.startsWith("run="))

suite "the participant-busy depth on Linux":
  when defined(linux):
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = "/tmp" / ("iomlpb-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    writeFile(work / "participant.c", ParticipantSource)
    writeFile(work / "program.c", ProgramSource)
    writeFile(work / "dep.c", DepSource)
    writeFile(work / "shared.c", SharedSource)
    let cc = quoteShell(getEnv("CC", "cc"))
    for lib in ["dep", "shared"]:
      sh(cc & " -shared -fPIC " & quoteShell(work / (lib & ".c")) & " -o " &
        quoteShell(work / ("libsynth" & lib & ".so")))
    sh(cc & " -shared -fPIC " & quoteShell(work / "participant.c") & " -L" &
      quoteShell(work) & " -lsynthdep -lsynthshared -Wl,-rpath," &
      quoteShell(work) & " -o " & quoteShell(work / "libsynthpart.so"))
    sh(cc & " " & quoteShell(work / "program.c") & " -L" & quoteShell(work) &
      " -lsynthpart -lsynthshared -Wl,-rpath," & quoteShell(work) & " -o " &
      quoteShell(work / "program"))
    let programProbe = work / "program-own-probe"
    let participantProbe = work / "participant-own-probe"
    let blessed = "endpoint=unix:" & work / "never.sock" & ";client=" &
      work / "libsynthpart.so"

    test "blessed, depth raised: the participant's own work is elided and counted":
      let dep = capture(shim, work / "program", work, programProbe,
        participantProbe, raiseDepth = true, blessed, "a")
      check not dep.mentions("participant-own-probe")
      check not dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      let elided = dep.elisions()
      checkpoint($elided.mapIt((it.flags, it.result, it.detail)))
      check elided.len >= 3
      check elided.anyIt(it.flags == uint32(ord(mrEnvRead)))
      check elided.anyIt(it.flags == uint32(ord(mrPathProbe)))
      check elided.anyIt(it.flags == uint32(ord(mrNonDeterministic)))
      check elided.allIt(it.path.len == 0 and onlyRunStamp(it.detail))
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
        it.path.endsWith("/libsynthpart.so"))
      check not dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthdep.so"))
      check dep.records.anyIt(it.kind == mrLibraryLoad and
        it.path.endsWith("/libsynthshared.so"))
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
          it.path.endsWith("/" & lib & ".so"))
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      check dep.elisions().len == 0

    removeDir(work)
  else:
    test "the participant-busy depth is graded here only on Linux (no-op on this platform)":
      check true
