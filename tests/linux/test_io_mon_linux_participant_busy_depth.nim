## test_io_mon_linux_participant_busy_depth — what a stackable-hooks
## coordination participant does for ITSELF inside a monitored program is not
## the program's input on Linux, and is counted; everything else, and every
## later use of the same inputs by the program, is recorded as before.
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
## the elided kind in `flags`, its ordinal in `result`. On Linux its detail is
## only the run stamp every Linux record carries, which scopes it to its run.
## The macOS shim does the same (test_io_mon_macos_participant_busy_depth).
##
## WHAT MUST NEVER BE ELIDED. Eliding an observation is only sound when it
## cannot be the program's. So:
##   * the depth is honoured only when the canonical `__STACKABLE_BUSY` is
##     defined in a named client image; one defined elsewhere is refused
##     (`busy=refused` on the blessed connect) and elides nothing;
##   * library loads are never elided by depth, and are elided by image only
##     when they are a client's own (its exact image, or a library under its
##     own `/nix/store/<hash>-<name>/` directory): a library from another
##     prefix that only the client needs is the program's input too;
##   * a connect is never elided by depth: a connect to an unblessed peer made
##     at a non-zero depth is still a loss;
##   * an elided read never stands in for the program's later use of the same
##     input: the same environment name, entropy source, resolved path,
##     inherited descriptor or `dlopen`ed library.
##
## THE PARTICIPANT IS SYNTHETIC, and follows the ABI's busy depth exactly: it exports
## `__STACKABLE_BUSY` (`{pthread_once_t; pthread_key_t}`), creates the key
## through `pthread_once`, raises the depth around its own work and restores
## it. What is under test is io-mon's reading of the depth, not the harness.
## The shim, the program, the compiler, the daemon, the Nix store and the
## merge are all real.
## Linux-only; a no-op pass elsewhere.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]
import monitor_image_list

when defined(linux):
  import io_mon
  import io_mon/blessed_daemon
  import io_mon/shm/blessed_pin_words
  from build_test_shim import buildPrivateLinuxShim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  corpus = repoRoot / "research" / "adversarial-2026-06" / "adv_proctree"
  testRunId = "io-mon-linux-participant-busy-test-run"
  BlessedVar = "REPRO_MONITOR_BLESSED_DAEMON"

  # `PARTICIPANT_EXTERN_BUSY` builds a participant that uses a canonical
  # object defined in ANOTHER library (`libsynthbusy.so`), not in itself.
  ParticipantSource = """
#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct { pthread_once_t once; pthread_key_t key; } StackableBusy;
#ifdef PARTICIPANT_EXTERN_BUSY
extern StackableBusy __STACKABLE_BUSY;
#else
__attribute__((visibility("default")))
StackableBusy __STACKABLE_BUSY = { PTHREAD_ONCE_INIT, 0 };
#endif

static void create_key(void) { pthread_key_create(&__STACKABLE_BUSY.key, 0); }
static uintptr_t depth(void) {
  pthread_once(&__STACKABLE_BUSY.once, create_key);
  return (uintptr_t)pthread_getspecific(__STACKABLE_BUSY.key);
}
static void set_depth(uintptr_t d) {
  pthread_once(&__STACKABLE_BUSY.once, create_key);
  pthread_setspecific(__STACKABLE_BUSY.key, (void *)d);
}
#define OWN_WORK_BEGIN uintptr_t saved = depth(); if (raise) set_depth(saved + 1);
#define OWN_WORK_END set_depth(saved);

int synth_dep_value(void);
int synth_shared_value(void);

__attribute__((visibility("default")))
void participant_own_work(const char *probe, int raise) {
  (void)synth_dep_value();
  (void)synth_shared_value();
  OWN_WORK_BEGIN
  struct stat st;
  (void)getenv("SYNTH_PARTICIPANT_OWN_VAR");
  (void)getenv("SYNTH_SHARED_VAR");  /* the program reads it too, later */
  (void)stat(probe, &st);
  unsigned char b[8];
  (void)getentropy(b, sizeof b);
  OWN_WORK_END
}
__attribute__((visibility("default")))
void participant_resolve(const char *path, int raise) {
  OWN_WORK_BEGIN
  char out[PATH_MAX];
  (void)realpath(path, out);
  OWN_WORK_END
}
__attribute__((visibility("default")))
void participant_read_fd(int fd, int raise) {
  OWN_WORK_BEGIN
  char b[4];
  /* Twice: the first read of an inherited descriptor names its file (the
     inherited-descriptor record); the second goes through the ordinary
     read path, which must not mark the descriptor read either. */
  (void)pread(fd, b, sizeof b, 0);
  (void)pread(fd, b, sizeof b, 0);
  OWN_WORK_END
}
__attribute__((visibility("default")))
void participant_dlopen(const char *lib, int raise) {
  OWN_WORK_BEGIN
  (void)dlopen(lib, RTLD_NOW);
  OWN_WORK_END
}
/* The participant ends the process from its own code, at its depth: the
   exit-time drain of deferred raw-syscall events then runs on this thread. */
__attribute__((visibility("default")))
void participant_exit(int raise) {
  OWN_WORK_BEGIN
  exit(0);
}
__attribute__((visibility("default")))
void participant_connect(const char *sock, int raise) {
  OWN_WORK_BEGIN
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
  strncpy(a.sun_path, sock, sizeof(a.sun_path) - 1);
  if (connect(s, (struct sockaddr *)&a, sizeof a) == 0) {
    (void)write(s, "/dev/null\n", 10);
    char b[16]; while (read(s, b, sizeof b) > 0) {}
  }
  close(s);
  OWN_WORK_END
}
"""

  BusySource = """
#include <pthread.h>
typedef struct { pthread_once_t once; pthread_key_t key; } StackableBusy;
__attribute__((visibility("default")))
StackableBusy __STACKABLE_BUSY = { PTHREAD_ONCE_INIT, 0 };
"""

  # The participant's own dependency, and one it shares with the program.
  DepSource = "int synth_dep_value(void) { return 1; }\n"
  SharedSource = "int synth_shared_value(void) { return 2; }\n"
  ExtraSource = "int synth_extra_value(void) { return 3; }\n"

  ProgramSource = """
#include <dlfcn.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
void participant_own_work(const char *probe, int raise);
void participant_resolve(const char *path, int raise);
void participant_read_fd(int fd, int raise);
void participant_dlopen(const char *lib, int raise);
void participant_connect(const char *sock, int raise);
void participant_exit(int raise);
int synth_shared_value(void);

#if defined(__x86_64__)
/* A raw inline system call, as a program that bypasses libc makes it: the
   shim traps it and classifies the event later, at exit or exec. */
static long raw_syscall3(long n, long a, long b, long c) {
  long ret;
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
}
static void raw_read_file(const char *path) {
  long fd = raw_syscall3(257 /* openat */, -100 /* AT_FDCWD */, (long)path, 0);
  if (fd >= 0) {
    char b[16];
    (void)raw_syscall3(0 /* read */, fd, (long)b, sizeof b);
    (void)raw_syscall3(3 /* close */, fd, 0, 0);
  }
}
#endif
int main(int argc, char **argv) {
  (void)synth_shared_value();
  int raise = strcmp(argv[3], "raise") == 0;
  struct stat st;
  /* The participant's work FIRST: what it uses must not hide the same use
     made by the program afterwards. */
  participant_own_work(argv[2], raise);
  const char *resolve = getenv("SYNTH_RESOLVE");
  const char *fdText = getenv("SYNTH_FD");
  const char *lib = getenv("SYNTH_DLOPEN");
  const char *sock = getenv("SYNTH_CONNECT");
  if (resolve) participant_resolve(resolve, raise);
  if (fdText) participant_read_fd(atoi(fdText), raise);
  if (lib) participant_dlopen(lib, raise);
  if (sock) participant_connect(sock, raise);
  /* The program's own work, at depth zero. */
  (void)getenv("SYNTH_PROGRAM_OWN_VAR");
  (void)getenv("SYNTH_SHARED_VAR");
  (void)stat(argv[1], &st);
  unsigned char b[8];
  arc4random_buf(b, sizeof b);
  (void)getentropy(b, sizeof b);  /* the participant's source, read again */
  if (resolve) { char out[PATH_MAX]; (void)realpath(resolve, out); }
  if (fdText) { char c[4]; (void)read(atoi(fdText), c, sizeof c); }
  if (lib) (void)dlopen(lib, RTLD_NOW);
#if defined(__x86_64__)
  /* Last: the program reads a file with raw inline system calls, then the
     participant ends the process at its depth, so the drain that classifies
     the program's read runs at a non-zero depth. */
  const char *rawRead = getenv("SYNTH_RAW_READ");
  if (rawRead) { raw_read_file(rawRead); participant_exit(raise); }
#endif
  return 0;
}
"""

when defined(linux):
  proc sh(cmd: string): string =
    let (output, code) = execCmdEx(cmd)
    doAssert code == 0, cmd & "\n" & output
    output.strip()

  proc cleanEnv(): StringTableRef =
    ## The harness this may run under has its own tracer, which is not this
    ## test's subject (see test_io_mon_linux_blessed_daemon).
    result = newStringTable(modeCaseSensitive)
    for k, v in envPairs():
      if not k.startsWith("AH_"):
        result[k] = v
    result.del("LD_PRELOAD")
    result.del(BlessedVar)

  proc capture(shim, program, programProbe, participantProbe: string;
               raiseDepth: bool; blessed, frag: string;
               extra: openArray[(string, string)] = [];
               inheritFile = ""): MonitorDepFile =
    ## Run `program` under the shim. With `inheritFile`, the program inherits
    ## it open on descriptor 3 from a shell that is NOT monitored, so the
    ## program's only record of it is its inherited-descriptor read.
    createDir(frag)
    let listed = imageListFor(frag)
    # What the monitor host does before it spawns the root: pin the root's
    # blessing in the fragment directory (io_mon/blessed_daemon).
    doAssert writeBlessedPin(frag, blessed)
    let env = cleanEnv()
    env["REPRO_MONITOR_SHIM_LIB"] = shim
    env["REPRO_MONITOR_FRAGMENT_DIR"] = frag
    env["REPRO_MONITOR_SESSION"] = testRunId
    if blessed.len > 0:
      env[BlessedVar] = blessed
    for (k, v) in extra:
      env[k] = v
    let mode = if raiseDepth: "raise" else: "zero"
    let p =
      if inheritFile.len > 0:
        env["SYNTH_SHIM"] = shim
        env["SYNTH_FD"] = "3"
        startProcess("/bin/sh", args = @["-c",
          "exec 3< \"$1\"; LD_PRELOAD=\"$SYNTH_SHIM\" exec \"$2\" \"$3\" \"$4\" \"$5\"",
          "sh", inheritFile, program, programProbe, participantProbe, mode],
          env = env, options = {poStdErrToStdOut})
      else:
        env["LD_PRELOAD"] = shim
        startProcess(program, args = @[programProbe, participantProbe, mode],
          env = env, options = {poStdErrToStdOut})
    let outText = p.outputStream.readAll()
    let code = p.waitForExit()
    p.close()
    checkpoint("program: " & outText)
    doAssert code == 0
    # As the Linux host merges: every record a blessing changed must carry
    # the stamp of the pin written above.
    mergeFragments(frag, frag & ".iomon", currentRunId = testRunId,
      listedImages = listed,
      expectedPinStamp = pinStamp(pinDigestWords(blessedPinContent(blessed))))

  proc mentions(dep: MonitorDepFile; needle: string): bool =
    dep.records.anyIt(needle in it.path or needle in it.detail)

  proc elisions(dep: MonitorDepFile): seq[MonitorRecord] =
    dep.records.filterIt(it.kind == mrParticipantElision)

  proc onlyStamps(detail: string): bool =
    ## An elision names nothing: its detail is the run stamp and the stamp of
    ## the pin its blessing was honoured under, which it must carry.
    let tokens = detail.splitWhitespace()
    tokens.anyIt(it.startsWith("pin=")) and
      tokens.allIt(it.startsWith("run=") or it.startsWith("pin="))

  proc loads(dep: MonitorDepFile; name: string): bool =
    dep.records.anyIt(it.kind == mrLibraryLoad and it.path.endsWith("/" & name))

  proc waitForFile(path: string; expectedPid: int): bool =
    for _ in 0 ..< 200:
      if fileExists(path) and readFile(path).strip() == $expectedPid:
        return true
      sleep(25)
    false

suite "the participant-busy depth on Linux":
  when defined(linux):
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = "/tmp" / ("iomlpb-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    writeFile(work / "participant.c", ParticipantSource)
    writeFile(work / "busy.c", BusySource)
    writeFile(work / "program.c", ProgramSource)
    writeFile(work / "dep.c", DepSource)
    writeFile(work / "shared.c", SharedSource)
    writeFile(work / "extra.c", ExtraSource)
    let cc = quoteShell(getEnv("CC", "cc"))
    let w = quoteShell(work)
    # The adversarial corpus's daemon (started outside the shim) and client.
    discard sh(cc & " " & quoteShell(corpus / "daemon.c") & " -o " &
      quoteShell(work / "daemon"))
    discard sh(cc & " " & quoteShell(corpus / "client.c") & " -o " &
      quoteShell(work / "client"))
    for lib in ["dep", "shared", "extra", "busy"]:
      discard sh(cc & " -shared -fPIC " & quoteShell(work / (lib & ".c")) &
        " -o " & quoteShell(work / ("libsynth" & lib & ".so")))
    # The participant, defining the canonical object itself.
    discard sh(cc & " -shared -fPIC " & quoteShell(work / "participant.c") &
      " -L" & w & " -lsynthdep -lsynthshared -ldl -Wl,-rpath," & w & " -o " &
      quoteShell(work / "libsynthpart.so"))
    discard sh(cc & " " & quoteShell(work / "program.c") & " -L" & w &
      " -lsynthpart -lsynthshared -ldl -Wl,-rpath," & w & " -o " &
      quoteShell(work / "program"))
    # A participant whose canonical object is defined in ANOTHER library.
    createDir(work / "ext")
    discard sh(cc & " -shared -fPIC -DPARTICIPANT_EXTERN_BUSY " &
      quoteShell(work / "participant.c") & " -L" & w &
      " -lsynthbusy -lsynthdep -lsynthshared -ldl -Wl,-rpath," & w & " -o " &
      quoteShell(work / "ext" / "libsynthpart.so"))
    discard sh(cc & " " & quoteShell(work / "program.c") & " -L" &
      quoteShell(work / "ext") & " -L" & w &
      " -lsynthpart -lsynthbusy -lsynthshared -ldl -Wl,-rpath," &
      quoteShell(work / "ext") & " -Wl,-rpath," & w & " -o " &
      quoteShell(work / "ext" / "program"))
    # A participant IN THE NIX STORE with a library of its own beside it: the
    # store directory is the client's own prefix.
    let pkg = work / "pkg"
    createDir(pkg / "lib")
    discard sh(cc & " -shared -fPIC " & quoteShell(work / "dep.c") &
      " -o " & quoteShell(pkg / "lib" / "libsynthown.so"))
    discard sh(cc & " -shared -fPIC " &
      quoteShell(work / "participant.c") & " -L" & quoteShell(pkg / "lib") &
      " -L" & w & " -lsynthown -lsynthshared -ldl" &
      " -Wl,-rpath,'$ORIGIN' -Wl,-rpath," & w & " -o " &
      quoteShell(pkg / "lib" / "libsynthpart.so"))
    # A symlink in the client's own store directory that points OUT of it:
    # what it names is another package's library, matched by realpath.
    createSymlink(work / "libsynthextra.so", pkg / "lib" / "libsynthlinked.so")
    let added = execCmdEx("nix --extra-experimental-features nix-command " &
      "store add-path --name iomon-test-participant " & quoteShell(pkg))
    let storePkg =
      if added.exitCode == 0 and added.output.strip().startsWith("/nix/store/"):
        added.output.strip()
      else: ""
    let storeSkipReason = "no Nix store to add the participant to: " &
      added.output.strip()
    if storePkg.len > 0:
      discard sh(cc & " " & quoteShell(work / "program.c") & " -L" &
        quoteShell(storePkg / "lib") & " -L" & w &
        " -lsynthpart -lsynthshared -ldl -Wl,-rpath," &
        quoteShell(storePkg / "lib") & " -Wl,-rpath," & w & " -o " &
        quoteShell(work / "program-store"))

    let programProbe = work / "program-own-probe"
    let participantProbe = work / "participant-own-probe"
    let blessed = "endpoint=unix:" & work / "never.sock" & ";client=" &
      work / "libsynthpart.so"

    test "blessed, depth raised: the participant's own work is elided and counted":
      let dep = capture(shim, work / "program", programProbe,
        participantProbe, raiseDepth = true, blessed, work / "frag-a")
      check not dep.mentions("participant-own-probe")
      check not dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      let elided = dep.elisions()
      checkpoint($elided.mapIt((it.flags, it.result, it.detail)))
      check elided.len >= 3
      check elided.anyIt(it.flags == uint32(ord(mrEnvRead)))
      check elided.anyIt(it.flags == uint32(ord(mrPathProbe)))
      check elided.anyIt(it.flags == uint32(ord(mrNonDeterministic)))
      check elided.allIt(it.path.len == 0 and onlyStamps(it.detail))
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
      # The loader's maps: the participant's own image is its own (elided,
      # counted as a library load); the library only it needs comes from
      # another prefix and is recorded, as is the one the program links too.
      check not dep.loads("libsynthpart.so")
      check dep.loads("libsynthdep.so")
      check dep.loads("libsynthshared.so")
      check elided.countIt(it.flags == uint32(ord(mrLibraryLoad))) >= 1

    test "blessed, depth zero: the participant's work is recorded":
      let dep = capture(shim, work / "program", programProbe,
        participantProbe, raiseDepth = false, blessed, work / "frag-b")
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      # Its work at depth zero is not elided. Its own image still is: the
      # loader mapped it before any of its code ran, so no depth could.
      check dep.elisions().allIt(it.flags == uint32(ord(mrLibraryLoad)))

    test "not blessed, depth raised: nothing is elided":
      let dep = capture(shim, work / "program", programProbe,
        participantProbe, raiseDepth = true, "", work / "frag-c")
      for lib in ["libsynthpart.so", "libsynthdep.so", "libsynthshared.so"]:
        checkpoint lib
        check dep.loads(lib)
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      check dep.elisions().len == 0

    test "a client in the Nix store: only its own directory's libraries are its own":
      if storePkg.len == 0:
        checkpoint storeSkipReason
        skip()
      else:
        let storeBlessed = "endpoint=unix:" & work / "never.sock" &
          ";client=" & storePkg / "lib" / "libsynthpart.so"
        let dep = capture(shim, work / "program-store", programProbe,
          participantProbe, raiseDepth = true, storeBlessed, work / "frag-d",
          extra = [("SYNTH_DLOPEN", storePkg / "lib" / "libsynthlinked.so")])
        checkpoint storePkg
        check not dep.loads("libsynthpart.so")
        check not dep.loads("libsynthown.so")
        check dep.loads("libsynthshared.so")
        check dep.elisions().countIt(it.flags == uint32(ord(mrLibraryLoad))) >= 2
        # Libraries of OTHER store paths stay the program's: libc among them
        # (a prefix rule that matched all of /nix/store would elide it).
        check dep.records.anyIt(it.kind == mrLibraryLoad and
          "/libc.so" in it.path)
        # The symlink in the client's directory names another package's
        # library: matched by its realpath, it is the program's input.
        check dep.records.anyIt(it.kind == mrLibraryLoad and
          (it.path.endsWith("/libsynthlinked.so") or
           it.path.endsWith("/libsynthextra.so")))

    test "a canonical object defined outside every client image elides nothing":
      # The blessed client is the participant in `ext/`; the object it raises
      # lives in libsynthbusy.so, which is not named, so the depth is refused.
      let sock = work / "busy.sock"
      let ready = work / "busy.ready"
      let daemon = startProcess(work / "daemon", args = @[sock, ready],
        env = cleanEnv(), options = {poStdErrToStdOut})
      doAssert waitForFile(ready, daemon.processID), "daemon did not start"
      let extBlessed = "endpoint=unix:" & sock & ";client=" &
        work / "ext" / "libsynthpart.so"
      let dep = capture(shim, work / "ext" / "program", programProbe,
        participantProbe, raiseDepth = true, extBlessed, work / "frag-e",
        extra = [("SYNTH_CONNECT", sock)])
      discard execCmdEx(quoteShell(work / "client") & " " & quoteShell(sock) &
        " __QUIT__")
      discard daemon.waitForExit()
      daemon.close()
      check dep.mentions("participant-own-probe")
      check dep.mentions("SYNTH_PARTICIPANT_OWN_VAR")
      check dep.elisions().allIt(it.flags == uint32(ord(mrLibraryLoad)))
      check dep.records.anyIt(it.kind == mrIpcConnect and
        "busy=refused" in it.detail)

    test "a connect at depth raised to an unblessed peer is still a loss":
      let sock = work / "peer.sock"
      let ready = work / "peer.ready"
      let daemon = startProcess(work / "daemon", args = @[sock, ready],
        env = cleanEnv(), options = {poStdErrToStdOut})
      doAssert waitForFile(ready, daemon.processID), "daemon did not start"
      let dep = capture(shim, work / "program", programProbe,
        participantProbe, raiseDepth = true, blessed, work / "frag-f",
        extra = [("SYNTH_CONNECT", sock)])
      discard execCmdEx(quoteShell(work / "client") & " " & quoteShell(sock) &
        " __QUIT__")
      discard daemon.waitForExit()
      daemon.close()
      checkpoint($dep.records.filterIt(it.kind == mrIpcConnect).mapIt(
        it.path & " | " & it.detail))
      check dep.records.anyIt(it.kind == mrIpcConnect and it.path == sock)
      check not dep.elisions().anyIt(it.flags == uint32(ord(mrIpcConnect)))
      check unmonitoredSubtreeLossCount(dep.records) == 1

    test "an elided use never hides the program's later use of the same input":
      writeFile(work / "inherited.txt", "inherited\n")
      writeFile(work / "resolved.txt", "resolved\n")
      # Resolved through a symlink: its record carries the link's target,
      # and only such a record is remembered per process, so it is what a
      # dedup that remembered the participant's resolution would lose.
      removeFile(work / "resolve-link")
      createSymlink(work / "resolved.txt", work / "resolve-link")
      let dep = capture(shim, work / "program", programProbe,
        participantProbe, raiseDepth = true, blessed, work / "frag-g",
        extra = [("SYNTH_RESOLVE", work / "resolve-link"),
                 ("SYNTH_DLOPEN", work / "libsynthextra.so")],
        inheritFile = work / "inherited.txt")
      # The inherited descriptor: the participant read it first (elided);
      # the program's own read is its only record of the file.
      check dep.records.anyIt(it.kind == mrFileRead and
        it.path.endsWith("/inherited.txt"))
      # The resolved symlink: the participant resolved it first (elided);
      # the program's own resolution records the link and its target.
      checkpoint($dep.records.filterIt(it.kind == mrPathProbe and
        "resolve-link" in it.path).mapIt(it.path & " | " & it.detail))
      check dep.records.anyIt(it.kind == mrPathProbe and
        it.path.endsWith("/resolve-link") and "symlink target=" in it.detail)
      # The `dlopen`ed library: the participant loaded it first, at depth;
      # library loads are never elided by depth, so it is recorded.
      check dep.loads("libsynthextra.so")

    test "a deferred raw-syscall read drained at a participant's depth is recorded":
      when defined(amd64):
        # The program's raw inline `openat`/`read` is trapped and classified
        # later, by the exit-time drain; the participant calls `exit` at its
        # depth, so the drain runs on a thread at a non-zero depth. The depth
        # of the draining thread says nothing about who made the call.
        writeFile(work / "raw-input.txt", "raw\n")
        let dep = capture(shim, work / "program", programProbe,
          participantProbe, raiseDepth = true, blessed, work / "frag-h",
          extra = [("SYNTH_RAW_READ", work / "raw-input.txt")])
        checkpoint($dep.records.filterIt("raw-input" in it.path).mapIt(
          $it.kind & " " & it.detail))
        check dep.records.anyIt(it.kind in {mrFileOpen, mrFileRead} and
          it.path.endsWith("/raw-input.txt"))
      else:
        skip()

    removeDir(work)
  else:
    test "the participant-busy depth is graded here only on Linux (no-op on this platform)":
      check true
