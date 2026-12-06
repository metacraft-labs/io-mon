## Linux: a loader-internal load whose closing library scan never runs must
## still downgrade the capture.
##
## THE PROPERTY. `docs/cases/linux-library-load-observation.md` ("Fix",
## "Coverage is proven, not assumed."): a load the shim cannot observe, glibc's
## internal `__libc_dlopen_mode` for NSS or gconv modules, is detected by the
## shortfall between the loader's `dlpi_adds` counter and the scans, and "emits
## an event-loss marker that downgrades the capture. The one case this design
## cannot observe, it detects." `docs/contributors/architecture.md`: "Every
## uncertainty downgrades to `mcIncomplete`."
##
## WHAT THIS TEST PROVOKES. The shortfall is only counted by the closing
## (`"shutdown"`) scan. Nothing records that a library-load account is open, so
## a process that ends without that scan leaves no trace. Two ways to end it:
##
## * the child is `SIGKILL`ed after the internal load;
## * the child `exec`s after the internal load (the exec hooks flush, but run
##   no library scan, and the new image starts with fresh counters).
##
## In both the monitored root exits 0. The capture must either record the
## module or be `mcIncomplete`.
##
## The internal load is simulated the way
## `test_io_mon_library_load_closure.nim` ("an UNOBSERVABLE load DOWNGRADES")
## simulates it: libc's own `dlopen`/`dlclose`, fetched with `dlsym` and called
## directly, which bypasses the interposed wrapper exactly as libc's internal
## path does, and the object is unmapped again before the process ends.
##
## CONTROL. The same child exiting normally after the internal load. The
## shutdown scan sees the shortfall and the capture is `mcIncomplete` today.
##
## EXPECTED-FAILURE STATUS. On the current head the kill and exec cases grade
## `mcComplete` with no record of the module, so the
## defect is present. Each of the two cases is a strict expected failure
## (`tests/helpers/expected_failure.nim`): each is green while `checkFixed` fails
## and every fixture `check` holds, and it turns the suite red with UNEXPECTED
## PASS once the fix makes `checkFixed` hold. The fix then renames
## `expectedFailure` to `test` and `checkFixed` to `check`, weakening nothing.
##
## NO MOCKS. Real `cc`-built objects, the real shim, the real `io-mon run`
## driver and the real loader.

import foreign_preload_isolation

import std/[os, osproc, sequtils, sets, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim
import expected_failure

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc canonical(path: string): string =
  try: expandFilename(path)
  except OSError, IOError: path

proc libraryLoads(dep: MonitorDepFile): HashSet[string] =
  for r in dep.records:
    if r.kind == mrLibraryLoad and r.path.len > 0:
      result.incl canonical(r.path)

const appSource = """
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* argv: app <mode> <plugin> <libc>.  mode: exit | kill | exec | noop */
static int hidden_load(const char *plugin, const char *libc_path) {
  void *(*raw_dlopen)(const char *, int);
  int (*raw_dlclose)(void *);
  void *libc = dlopen(libc_path, RTLD_NOW);  /* observed: goes through the shim */
  void *h;
  if (libc == NULL) { fprintf(stderr, "libc-handle-failed: %s\n", dlerror()); return 2; }
  raw_dlopen = (void *(*)(const char *, int))dlsym(libc, "dlopen");
  raw_dlclose = (int (*)(void *))dlsym(libc, "dlclose");
  if (raw_dlopen == NULL || raw_dlclose == NULL) { fprintf(stderr, "no-raw-dl\n"); return 3; }
  h = raw_dlopen(plugin, RTLD_NOW);         /* NOT observed: bypasses the shim */
  if (h == NULL) { fprintf(stderr, "raw-dlopen-failed: %s\n", dlerror()); return 4; }
  raw_dlclose(h);                           /* and unmapped again */
  return 0;
}

int main(int argc, char **argv) {
  pid_t pid;
  int status = 0;
  if (argc >= 2 && strcmp(argv[1], "noop") == 0) return 0;
  if (argc < 4) { fprintf(stderr, "usage\n"); return 64; }
  pid = fork();
  if (pid < 0) { perror("fork"); return 5; }
  if (pid == 0) {
    int rc = hidden_load(argv[2], argv[3]);
    if (rc != 0) _exit(rc);
    if (strcmp(argv[1], "kill") == 0) {
      kill(getpid(), SIGKILL);
      _exit(90);                              /* not reached */
    }
    if (strcmp(argv[1], "exec") == 0) {
      execl(argv[0], argv[0], "noop", (char *)NULL);
      _exit(91);
    }
    return 0;                                 /* "exit": normal exit */
  }
  if (waitpid(pid, &status, 0) != pid) { perror("waitpid"); return 6; }
  if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
    fprintf(stderr, "child failed rc=%d\n", WEXITSTATUS(status));
    return 7;
  }
  printf("child status=%d signaled=%d\n", status, WIFSIGNALED(status) ? WTERMSIG(status) : 0);
  return 0;                                   /* the root exits 0 */
}
"""

suite "io-mon Linux library-load account when the closing scan never runs":
  let work = getTempDir() / ("io-mon-libload-kill-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)

  let cc = getEnv("CC", "cc")
  let shimLib = buildPrivateLinuxShim(repoRoot)

  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--nimcache:" & (work / "nimcache"),
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  let plugSrc = work / "hidden.c"
  let plug = work / "libhidden.so"
  writeFile(plugSrc, "int hidden_answer(void) { return 99; }\n")
  let plugBuilt = run(cc, @["-shared", "-fPIC", plugSrc, "-o", plug])
  checkpoint(plugBuilt.output)
  require plugBuilt.code == 0

  let app = work / "hidden_fork_app"
  writeFile(work / "hidden_fork_app.c", appSource)
  let appBuilt = run(cc, @[work / "hidden_fork_app.c", "-o", app, "-ldl"])
  checkpoint(appBuilt.output)
  require appBuilt.code == 0

  let lddOut = run("bash", @["-c",
    "ldd " & app & " | grep -o '/[^ ]*libc\\.so[^ ]*' | head -1"])
  let libcPath = lddOut.output.strip()
  checkpoint("libc: " & libcPath)
  require libcPath.len > 0

  proc capture(mode: string): MonitorDepFile =
    let depfile = work / (mode & ".iomon")
    removeFile(depfile)
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let res = run(snoopBin, @["run", "--depfile", depfile, "--",
      app, mode, plug, libcPath], env)
    doAssert res.code == 0, mode & " capture failed: " & res.output
    doAssert fileExists(depfile), mode & ": no depfile: " & res.output
    result = readMonitorDepFile(depfile)
    var losses = ""
    for r in result.records:
      if r.kind == mrEventLoss: losses.add "\n    loss: " & r.detail
    echo "  ", mode, ": ", res.output.strip(), " completeness=",
      result.completeness, " module-recorded=",
      canonical(plug) in libraryLoads(result), losses

  template observedOrDowngraded(dep: MonitorDepFile): bool =
    canonical(plug) in libraryLoads(dep) or dep.completeness == mcIncomplete

  test "control: a child that exits normally after an internal load downgrades":
    let dep = capture("exit")
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and "library-load" in it.detail)

  expectedFailure "a child killed after an internal load is observed or downgrades":
    let dep = capture("kill")
    checkFixed observedOrDowngraded(dep)

  expectedFailure "a child that execs after an internal load is observed or downgrades":
    let dep = capture("exec")
    checkFixed observedOrDowngraded(dep)

  removeDir(work)

reportExpectedFailures()
