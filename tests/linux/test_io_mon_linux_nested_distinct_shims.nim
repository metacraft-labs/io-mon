## Two separately identified io-mon shims meeting in one nested capture.
##
## An outer monitor (shim A) runs a host that starts an inner monitor with its
## own shim B, the way a development build of a tool meets an installed one.
## The inner monitor's child is then preloaded with both images, and a
## monitored process must carry exactly one ACTIVE io-mon shim: the child is
## recorded by the inner run alone, and the outer run sees it through the
## nested handoff.
##
## B is a copy of A with its own SONAME (`patchelf --set-soname`), so the
## loader treats the two as distinct objects, as it does a separately built
## shim; a plain byte copy is the weaker fixture the macOS port warned about.
## Two hosts meet the two shims in different preload orders:
##
## - `inherited`: io-mon's own host (`runMonitored`) prepends B to the
##   LD_PRELOAD it inherited from A's process, so the child gets `B:A`. Run
##   over both dependency transports: the shared-memory set deduplicates
##   identical records, so only the file fragments show a record written by
##   both images (two active images write two process-starts for the
##   reader's pid).
## - `engine-route`: a host that keeps A as its own shim seeds a complete
##   route naming B into the child's environment, the way a build engine seeds
##   an action's environment, and spawns the child itself. The spawn passes
##   through shim A's hook, which must hand the child to B rather than put A
##   in front of it. The host merges the inner fragments and hands them to the
##   outer run through the nested handoff, as an inner monitor does. File
##   fragments only: the set is created by a monitor host, and this host is
##   not one.
##
## The outer monitor's shim in the inner run's processes is the monitor's own
## machinery, but no file name says so (SEC-747): the nested launcher lists
## it only because the enclosing run's list already names that identity, and
## the enclosing merge checks every exemption the nested run reports against
## the enclosing launcher's own copy. Two orders exercise that rule against a
## library that only pretends to be a shim (it exports the shim's marker):
##
## - `fake-preload`: the nested launcher's own process also preloads it; it
##   is not on the enclosing list, so the nested launcher does not list it
##   and no capture exempts it.
## - `forged-outer`: the program rewrites the enclosing run's list file to
##   name the INNER shim as a monitor shim too, so the nested launcher lists
##   it and the nested run reports it exempt; the enclosing merge, which
##   checks against its launcher's own copy, does not hold it: a loss there.
##
## The inner capture's own grade is never final (its list came partly from
## the enclosing run's file): it carries `NestedContingentLoss` and is
## incomplete when read alone; the enclosing capture is graded on its own
## merge, which does not receive that loss.
##
## No mocks: the production shim, real processes, real captures. Every launch
## is bounded by the 30-second wait below.
import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
            times, unittest]
import monitor_image_list
import io_mon
import io_mon/nested_capture
import io_mon/monitor_settings
import build_test_shim
import std/[posix]
import build_test_cli
import control_shell
import unmonitored_env

proc procStartTicks(pid: int): uint64 =
  ## Field 22 of /proc/<pid>/stat: the process's start time, as the shim and
  ## the launcher read it.
  let stat = readFile("/proc/" & $pid & "/stat")
  let fields = stat[stat.rfind(')') + 2 .. ^1].splitWhitespace()
  uint64(parseBiggestUInt(fields[19]))


const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
const FakeShimEnv = "IO_MON_TEST_FAKE_SHIM"

proc mappedShimImages(): seq[string] =
  ## The io-mon shim files mapped into this process, from /proc/self/maps.
  for line in lines("/proc/self/maps"):
    let at = line.find('/')
    if at < 0: continue
    let path = line[at .. ^1]
    if path.extractFilename == "librepro_monitor_shim.so" and path notin result:
      result.add path

type ActiveQuery = proc (): cint {.cdecl, raises: [].}
proc dlopen(path: cstring; flags: cint): pointer
  {.importc, header: "<dlfcn.h>".}
proc dlsym(handle: pointer; name: cstring): pointer
  {.importc, header: "<dlfcn.h>".}
proc dlclose(handle: pointer): cint {.importc, header: "<dlfcn.h>".}
let rtldNow {.importc: "RTLD_NOW", header: "<dlfcn.h>".}: cint
let rtldNoload {.importc: "RTLD_NOLOAD", header: "<dlfcn.h>".}: cint

proc activeShimImages(): seq[string] =
  ## The mapped shim images that report themselves active. An image that does
  ## not export the query, such as an older shim build, initialises its
  ## recording runtime unconditionally and is counted as active.
  for path in mappedShimImages():
    let image = dlopen(path.cstring, rtldNow or rtldNoload)
    doAssert image != nil, "mapped shim is not loaded: " & path
    let query = dlsym(image, "repro_linux_monitor_shim_is_active")
    # dlsym on an image handle may resolve through the image's dependencies;
    # only a definition inside this image answers for it.
    if query == nil or cast[ActiveQuery](query)() != 0:
      result.add path
    discard dlclose(image)

proc patchedSitesByImage(): string =
  ## For a failure to explain itself: per code mapping of this process, how
  ## many raw syscall sites the active shim patched (the file holds `0f 05`,
  ## memory holds the trap byte `cc 05` there).
  for line in lines("/proc/self/maps"):
    let fields = line.splitWhitespace()
    if fields.len < 6 or fields[1].len < 3 or fields[1][2] != 'x': continue
    let path = fields[5 .. ^1].join(" ")
    if not path.startsWith("/") or path.endsWith(" (deleted)"): continue
    let range = fields[0].split('-')
    let lo = parseHexInt(range[0])
    let hi = parseHexInt(range[1])
    let offset = parseHexInt(fields[2])
    var file = newString(hi - lo)
    try:
      let f = open(path)
      f.setFilePos(offset)
      file.setLen(f.readBuffer(addr file[0], file.len))
      f.close()
    except CatchableError:
      continue
    var patched = 0
    let mem = cast[ptr UncheckedArray[char]](lo)
    for k in 0 ..< file.len - 1:
      if file[k] == '\x0f' and file[k + 1] == '\x05' and mem[k] == '\xcc':
        inc patched
    result.add path & " dev=" & fields[3] & " ino=" & fields[4] &
      " patched=" & $patched & "\n"

if paramCount() == 3 and paramStr(1) == "--reader":
  # The inner monitor's child.
  let work = paramStr(2)
  let order = paramStr(3)
  try:
    writeFile(work / "reader-diag.txt", "list:\n" &
      readFile(getEnv("REPRO_MONITOR_FRAGMENT_DIR") / ListedImagesFileName) &
      "patched:\n" & patchedSitesByImage())
  except CatchableError as e:
    writeFile(work / "reader-diag.txt", "diag failed: " & e.msg)
  let mapped = mappedShimImages()
  if order in ["inherited", "fake-preload", "forged-outer"]:
    # The child inherits shim A from its host's LD_PRELOAD and gets B in
    # front of it: it carries both images, or this order proves nothing
    # about their coexistence.
    doAssert mapped.len == 2, "mapped shims: " & $mapped & " LD_PRELOAD=" &
      getEnv("LD_PRELOAD")
  else:
    # The route named B alone; A's spawn hook must not have added itself.
    doAssert mapped.len == 1, "mapped shims: " & $mapped & " LD_PRELOAD=" &
      getEnv("LD_PRELOAD")
  let active = activeShimImages()
  doAssert active.len == 1, "active shims: " & $active & " LD_PRELOAD=" &
    getEnv("LD_PRELOAD")
  # The active image is the one the inner monitor asked for.
  doAssert sameFile(active[0], getEnv("REPRO_MONITOR_SHIM_LIB")),
    "active=" & active[0] & " requested=" & getEnv("REPRO_MONITOR_SHIM_LIB") &
    " LD_PRELOAD=" & getEnv("LD_PRELOAD")
  doAssert readFile(work / "inner-input") == "inner"
  writeFile(work / "inner-output", "written")
  quit(0)

if paramCount() == 4 and paramStr(1) == "--host":
  # Runs under the outer monitor (shim A); starts the inner run with shim B.
  let work = paramStr(2)
  let order = paramStr(3)
  let innerShim = paramStr(4)
  let reader = @["--reader", work, order]
  if order == "forged-outer":
    # The program rewrites the enclosing run's list (it runs as the same
    # user) to name the inner shim as a monitor shim as well.
    let list = getEnv("REPRO_MONITOR_FRAGMENT_DIR") / ListedImagesFileName
    let text = readFile(list)
    removeFile(list)
    writeFile(list, text & MonitorShimListPrefix & listLineFor(innerShim) & "\n")
  if order != "engine-route":
    putEnv("REPRO_MONITOR_SHIM_LIB", innerShim)
    let inner = runMonitored(FsSnoopRequest(
      command: @[getAppFilename()] & reader,
      depFilePath: work / "inner.iomon",
      streamMode: fsoNone))
    doAssert inner.exitCode == 0, "inner reader failed"
  else:
    # This process's own REPRO_MONITOR_SHIM_LIB stays A. The child's route is
    # a new run: its own fragment directory and session, shim B, B preloaded.
    let session = "engine-route-" & $getCurrentProcessId()
    let fragments = work / "inner-fragments"
    createDir(fragments)
    let listed = imageListFor(fragments)
    let capture = startNestedCapture(getEnv("REPRO_MONITOR_FRAGMENT_DIR"),
      getEnv("REPRO_MONITOR_SESSION"), session)
    var env = newStringTable(modeCaseSensitive)
    for key, value in envPairs(): env[key] = value
    # The enclosing route's other controls name A's run, not this one.
    for name in ["REPRO_MONITOR_INTEREST", "REPRO_MONITOR_EVIDENCE",
                 "REPRO_MONITOR_DEP_SHM", "REPRO_MONITOR_APP_ID",
                 "REPRO_MONITOR_COLLECTION_EVIDENCE", "REPRO_MONITOR_OUTPUT"]:
      env.del(name)
    env["REPRO_MONITOR_FRAGMENT_DIR"] = fragments
    env["REPRO_MONITOR_SESSION"] = session
    env["REPRO_MONITOR_SHIM_LIB"] = innerShim
    env["REPRO_MONITOR_EXEC_GEN"] = "0"
    env["LD_PRELOAD"] = innerShim
    # A route of its own has settings of its own, as `startMonitor` writes
    # them (io_mon/monitor_settings). This host does not announce them, as
    # `startMonitor` would, so the enclosing run cannot accept its tree.
    let settingsFile = writeSettingsFile(fragments,
      proc (name: string): string = env.getOrDefault(name))
    env[SettingsEnvVar] = settingsFile.path
    let child = startProcess(getAppFilename(), args = reader, env = env,
      options = {poParentStreams})
    let childPid = child.processID
    var handOff = capture
    setNestedRoot(handOff, uint64(childPid), procStartTicks(childPid))
    let code = child.waitForExit()
    child.close()
    doAssert code == 0, "inner reader failed"
    # A host inside an enclosing capture records that its grade is the
    # enclosing capture's, as `startMonitor` does.
    let inner = mergeFragments(fragments, work / "inner.iomon",
      expectedRootPid = uint64(childPid), currentRunId = session,
      setRecords = @[MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss, detail: NestedContingentLoss)],
      listedImages = listed)
    finishNestedCapture(handOff, inner.records)
  doAssert readFile(work / "outer-input") == "outer"
  quit(0)

if paramCount() == 5 and paramStr(1) == "--outer":
  let work = paramStr(2)
  putEnv("REPRO_MONITOR_SHIM_LIB", paramStr(3))
  if paramStr(4) == "fake-preload":
    # The nested launcher's own process (the host) carries the fake shim.
    putEnv("LD_PRELOAD", getEnv(FakeShimEnv))
  let outer = runMonitored(FsSnoopRequest(
    command: @[getAppFilename(), "--host", work, paramStr(4), paramStr(5)],
    depFilePath: work / "outer.iomon",
    streamMode: fsoNone))
  doAssert outer.exitCode == 0, "outer host failed"
  quit(0)

proc copyLinuxShimAsDistinctImage(shim, dest: string) =
  ## A second, separately identified shim: same code, its own SONAME.
  copyFileWithPermissions(shim, dest)
  let (output, code) = execCmdEx(quoteShellCommand(["patchelf",
    "--set-soname", "librepro_monitor_shim_inner.so", dest]))
  doAssert code == 0, "patchelf: " & output
  let (soname, sonameCode) = execCmdEx(quoteShellCommand(["patchelf",
    "--print-soname", dest]))
  doAssert sonameCode == 0 and soname.strip == "librepro_monitor_shim_inner.so",
    "SONAME of " & dest & ": " & soname

suite "Linux nested capture with two distinct shims":
  let work = createTempDir("io-mon-nested-distinct-shims-", "")
  defer: removeDir(work)
  let shim = buildPrivateLinuxShim(repoRoot)
  createDir(work / "inner-shim")
  let second = work / "inner-shim" / "librepro_monitor_shim.so"
  copyLinuxShimAsDistinctImage(shim, second)
  # A library that is not a shim but exports the shim's image marker.
  let fake = work / "fake" / "libfake_monitor_shim.so"
  createDir(work / "fake")
  writeFile(work / "fake.c", """
void repro_linux_monitor_shim_image_marker(void) {}
""")
  block:
    let (output, code) = execCmdEx(quoteShellCommand([findExe("gcc"),
      "-shared", "-fPIC", "-O1", work / "fake.c", "-o", fake]))
    doAssert code == 0, output
  putEnv(FakeShimEnv, fake)
  let fakePrefix = exemptionPrefix(fake)

  for (order, transport) in [("inherited", "set"), ("inherited", "files"),
                             ("engine-route", "files"),
                             ("fake-preload", "files"),
                             ("forged-outer", "files")]:
    test order & " preload order, " & transport &
        " transport: one active shim":
      let nested = work / (order & "-" & transport)
      createDir(nested)
      writeFile(nested / "inner-input", "inner")
      writeFile(nested / "outer-input", "outer")
      # The monitors read the transport switch from the environment they
      # inherit.
      var env = newStringTable(modeCaseSensitive)
      for key, value in envPairs(): env[key] = value
      if transport == "files": env["REPRO_MONITOR_DEP_SHM_DISABLE"] = "1"
      else: env.del("REPRO_MONITOR_DEP_SHM_DISABLE")
      let started = epochTime()
      let runner = startProcess(getAppFilename(), args = @["--outer", nested,
        shim, order, second], env = env, options = {poStdErrToStdOut})
      # IO_MON_TEST_NESTED_BOUND_S widens the bound for a diagnostic run.
      var bound = 30
      try:
        bound = parseInt(getEnv("IO_MON_TEST_NESTED_BOUND_S", "30"))
      except ValueError:
        discard
      var code = runner.waitForExit(bound * 1000)
      var bounded = false
      if code == -1:
        bounded = true
        runner.kill()
        code = runner.waitForExit()
      let output = runner.outputStream.readAll()
      runner.close()
      let elapsed = epochTime() - started
      checkpoint("exit=" & $code & " after " & formatFloat(elapsed, ffDecimal, 1) &
        " s" & (if bounded: " (killed by this test's " & $bound & "-s bound)" else: "") &
        " output=" & output)
      if fileExists(nested / "reader-diag.txt"):
        checkpoint("reader: " & readFile(nested / "reader-diag.txt"))
      for name in ["inner.iomon", "outer.iomon"]:
        if code != 0 and fileExists(nested / name):
          checkpoint(name & " losses=" & $readMonitorDepFile(nested / name).records.
            filterIt(it.kind == mrEventLoss).mapIt(it.detail))
      require code == 0

      let inner = readMonitorDepFile(nested / "inner.iomon")
      checkpoint("inner losses=" &
        $inner.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail))
      if order == "forged-outer":
        # The nested run trusted the rewritten list; the enclosing merge,
        # which checks against its launcher's own copy, does not.
        let outer = readMonitorDepFile(nested / "outer.iomon")
        checkpoint("outer losses=" &
          $outer.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail))
        check inner.records.exemptionsOf(exemptionPrefix(second)) >= 1
        check outer.records.anyIt(it.kind == mrEventLoss and
          "launcher did not list" in it.detail)
        check outer.completeness == mcIncomplete
      else:
        if order == "fake-preload":
          check inner.records.exemptionsOf(fakePrefix) == 0
        # The inner capture's grade is the enclosing capture's: its one loss
        # says so, and nothing reading it alone may take it as complete.
        check inner.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail) ==
          @[NestedContingentLoss]
        check inner.completeness == mcIncomplete
        check not inner.profile.evidenceComplete
        check inner.records.anyIt(it.kind == mrFileRead and
          it.path == nested / "inner-input")
        check inner.records.anyIt(it.kind == mrFileWrite and
          it.path == nested / "inner-output")
        # Two active shims in the reader would each record its start.
        let starts = inner.records.filterIt(it.kind == mrProcessStart)
        check starts.len == starts.mapIt(it.osPid).deduplicate.len
        # The shims are the monitor's own machinery, not the child's inputs.
        check not inner.records.anyIt(it.kind == mrLibraryLoad and
          it.path in [shim, second, expandFilename(shim), expandFilename(second)])

        let outer = readMonitorDepFile(nested / "outer.iomon")
        let outerLosses = outer.records.filterIt(it.kind == mrEventLoss).
          mapIt(it.detail)
        checkpoint("outer losses=" & $outerLosses)
        if order == "fake-preload":
          check outer.records.exemptionsOf(fakePrefix) == 0
        # The enclosing capture is graded on its own merge: the inner run's
        # contingency is not forwarded to it.
        check not outer.records.anyIt(it.detail == NestedContingentLoss)
        check outer.records.anyIt(it.kind == mrFileRead and
          it.path == nested / "outer-input")
        case order
        of "inherited":
          # `startMonitor` in this program, which the enclosing run lists as
          # its own launcher, announced the inner settings: the enclosing
          # run accepts the inner tree and holds its evidence.
          check outerLosses.len == 0
          check outer.completeness == mcComplete
          check outer.records.anyIt(it.kind == mrFileRead and
            it.path == nested / "inner-input")
        of "fake-preload":
          # The nested host started with a preload beside the shim, so the
          # enclosing shim refused its announcement.
          check outerLosses.anyIt(it.startsWith(
            "nested launcher announcement refused: this process started " &
            "with a preload other than this shim"))
          check outer.completeness == mcIncomplete
        else:
          # A route built by hand is never announced.
          check outerLosses.anyIt("has no announcement" in it)
          check outer.completeness == mcIncomplete

# ----------------------------------------------------------------------
# The second-shim-image block, folded in from
# test_io_mon_second_shim_image_sites_stay_recorded.nim: it needs the same
# isolation from an outer monitor as this program (an enclosing shim would be
# a third image, whose own stub pool changes which sites fit in the site
# registry), and one isolated program keeps the CI inventory unchanged.
when defined(amd64):
  # The library and the probe use x86-64 `syscall` instructions.
  block secondShimImageSites:
    # Linux: a raw-syscall site the shim patches must be one its trap handler
    # takes, even when a second io-mon shim image in the process fills the
    # shim's site registry.
    #
    # WHAT BROKE. `io-mon run` prepends its shim to the `LD_PRELOAD` it inherits,
    # so a process that already carried another copy of the shim (another build,
    # or the same file under another path) runs with two distinct shim images.
    # The copy `io-mon run` did not list is not exempt from raw-syscall coverage
    # (docs/contributors/architecture.md § Raw Syscall Hooking): it is code like
    # any other image's, and the running shim patches its raw syscalls. That copy
    # holds a pool of 95 per-site `syscall` stubs for each of the 4096 entries of
    # the site registry (`ct_inline_clone_stubs`), about 389,000 `syscall`s, so
    # the registry was full long before the scan had finished. The scan wrote the
    # `int3` first and recorded the site after, and a full registry refused the
    # record while the `int3` stayed. The trap handler takes only recorded
    # sites and gives every other trap to the program. Run, such a site either
    # killed the process with SIGTRAP (the default disposition) or, when the
    # program's own handler returned, resumed one byte into the patched
    # `syscall` and ran the rest of it as other code: a wrong result, a SIGSEGV,
    # or, in the original report, a shell spinning at 100% CPU in its `execve`
    # under the distinct-preloads test.
    #
    # WHAT THIS CHECKS. Under `io-mon run` with a second copy of the shim
    # inherited in `LD_PRELOAD`, in both preload orders and through a real
    # `/bin/sh -c exec` as in the original report, a program loads a library with
    # an inline `syscall` after start-up (so its site is scanned after the second
    # image's stub pool) and runs it. Its SIGTRAP handler returns, as a program
    # that handles the signal may, and counts what reaches it: a trap the shim
    # does not take is the program's. The call must return the real pid with no
    # trap reaching the program. The capture must still say what was left
    # uncovered: a site the registry had no room for stays unpatched, which is a
    # coverage gap, so the capture is graded incomplete.
    #
    # RELOADED CODE AT A RECORDED ADDRESS. The registry outlives the code it
    # describes: after a `dlclose` and a `dlopen` at the same base the recorded
    # addresses hold fresh `syscall`s. Such an address is patched again into its
    # own entry, not skipped as "already recorded": a program reloads a library
    # with a raw `openat` at the same base, and both files it opens must be in
    # the capture, which must stay complete.
    #
    # A single shim image is the control: the same program under `io-mon run`
    # alone returns the pid, reaches no program handler and is graded complete.
    #
    # NO MOCKS. The real shim, built from this checkout and copied to a second
    # path, the real `io-mon run`, the real loader, `cc` and `/bin/sh`.
    const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

    # The library's only function is an inline `syscall` (getpid), the kind of
    # raw call a static runtime or a JIT makes without libc.
    const librarySource = """
    long raw_getpid(void) {
      long result;
      __asm__ volatile("syscall" : "=a"(result) : "a"(39L)
                       : "rcx", "r11", "memory");
      return result;
    }
    """

    # A raw `openat(AT_FDCWD, path, O_RDONLY)`, issued by an inline `syscall`.
    const openLibrarySource = """
    long raw_open(const char *path) {
      long result;
      register long flags __asm__("rdx") = 0;
      __asm__ volatile("syscall" : "=a"(result)
                       : "a"(257L), "D"(-100L), "S"(path), "r"(flags)
                       : "rcx", "r11", "memory");
      return result;
    }
    """

    # Loads the library, opens the first file through it, unloads it, loads it
    # again and opens the second. The second load must be at the first's base,
    # or the case tests nothing: the probe says where each load landed.
    const reloadSource = """
    #define _GNU_SOURCE
    #include <dlfcn.h>
    #include <stdio.h>
    #include <unistd.h>

    static long open_with(const char *library, const char *path, void **at) {
      void *handle = dlopen(library, RTLD_NOW);
      if (!handle) return -1000;
      long (*raw_open)(const char *) =
          (long (*)(const char *))dlsym(handle, "raw_open");
      if (!raw_open) return -1001;
      *at = (void *)raw_open;
      long fd = raw_open(path);
      if (fd >= 0) close((int)fd);
      if (dlclose(handle)) return -1002;
      return fd;
    }

    int main(int argc, char **argv) {
      if (argc != 4) return 10;
      void *first = 0, *second = 0;
      long a = open_with(argv[1], argv[2], &first);
      long b = open_with(argv[1], argv[3], &second);
      printf("reload: first=%ld second=%ld same-base=%d\n", a, b,
             first == second);
      return a >= 0 && b >= 0 ? 0 : 20;
    }
    """

    const programSource = """
    #define _GNU_SOURCE
    #include <dlfcn.h>
    #include <signal.h>
    #include <stdio.h>
    #include <string.h>
    #include <unistd.h>

    static volatile long traps;

    /* A program's own SIGTRAP handler that returns. Any trap that reaches it is
     * one the shim did not take. Resuming continues one byte into the
     * instruction that trapped, which can bring the process back here again;
     * the guard makes such a loop end with a named status. */
    static void on_trap(int signum) {
      (void)signum;
      if (++traps >= 10000) {
        static const char message[] = "probe: SIGTRAP keeps coming back\n";
        (void)!write(2, message, sizeof(message) - 1);
        _exit(77);
      }
    }

    int main(int argc, char **argv) {
      if (argc != 2) return 10;
      struct sigaction action;
      memset(&action, 0, sizeof(action));
      action.sa_handler = on_trap;
      if (sigaction(SIGTRAP, &action, NULL)) return 11;
      void *library = dlopen(argv[1], RTLD_NOW);
      if (!library) {
        fprintf(stderr, "probe: %s\n", dlerror());
        return 12;
      }
      long (*raw_getpid)(void) = (long (*)(void))dlsym(library, "raw_getpid");
      if (!raw_getpid) return 13;
      long pid = raw_getpid();
      if (pid != (long)getpid()) {
        fprintf(stderr, "probe: raw getpid %ld, getpid %ld\n", pid,
                (long)getpid());
        return 14;
      }
      printf("probe: raw syscall returned the pid, traps reaching the program=%ld\n",
             traps);
      return traps == 0 ? 0 : 15;
    }
    """

    proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
        tuple[output: string; code: int] =
      ## Bounded, so a spin the probe's guard does not catch still fails the
      ## test instead of hanging it.
      ## Each command runs in a process group of its own (`poDaemon`), so a
      ## hang is ended for the whole tree, not only the first process. No
      ## external `setsid`: an isolated build environment may not have one.
      let p = startProcess(cmd, args = args, env = env,
        options = {poStdErrToStdOut, poUsePath, poDaemon})
      var code = p.waitForExit(120_000)
      if code == -1 and p.running:
        discard posix.kill(-Pid(p.processID), SIGKILL)
        discard p.waitForExit()
        code = -1
      let output = p.outputStream.readAll()
      p.close()
      (output, code)

    suite "Linux: a second io-mon shim image leaves no unrecorded patched site":
      let work = createTempDir("io-mon-second-shim-sites-", "")
      let cc = getEnv("CC", "cc")
      let library = work / "libraw_getpid.so"
      let program = work / "probe"
      writeFile(work / "library.c", librarySource)
      writeFile(work / "program.c", programSource)
      let libraryBuilt = run(cc, @["-shared", "-fPIC", work / "library.c", "-o",
        library])
      checkpoint(libraryBuilt.output)
      require libraryBuilt.code == 0
      let programBuilt = run(cc, @[work / "program.c", "-o", program, "-ldl"])
      checkpoint(programBuilt.output)
      require programBuilt.code == 0
      let openLibrary = work / "libraw_open.so"
      let reloader = work / "reloader"
      writeFile(work / "open_library.c", openLibrarySource)
      writeFile(work / "reloader.c", reloadSource)
      let openBuilt = run(cc, @["-shared", "-fPIC", work / "open_library.c",
        "-o", openLibrary])
      checkpoint(openBuilt.output)
      require openBuilt.code == 0
      let reloaderBuilt = run(cc, @[work / "reloader.c", "-o", reloader, "-ldl"])
      checkpoint(reloaderBuilt.output)
      require reloaderBuilt.code == 0

      let original = buildPrivateLinuxShim(repoRoot)
      var shims: array[2, string]
      for i in 0 .. 1:
        let dir = work / $i
        createDir(dir)
        shims[i] = dir / "librepro_monitor_shim.so"
        copyFileWithPermissions(original, shims[i])
      let snoopBin = buildTestCli(repoRoot)

      proc monitored(name, inherited, shim: string): tuple[output: string;
          code: int; dep: MonitorDepFile] =
        ## `program` under `io-mon run` with `shim` as the run's own image and
        ## `inherited` (or nothing) already in `LD_PRELOAD`, through a shell.
        var env = unmonitoredEnv()
        if inherited.len > 0:
          env["LD_PRELOAD"] = inherited
        env["REPRO_MONITOR_SHIM_LIB"] = shim
        let depfile = work / (name & ".iomon")
        let ran = run(snoopBin, @["run", "--depfile", depfile, "--",
          controlShell(), "-c", "exec " & quoteShellCommand([program, library])], env)
        checkpoint(name & ": exit " & $ran.code & ": " & ran.output)
        result.output = ran.output
        result.code = ran.code
        # Required: an absent depfile would read as the default grade, which is
        # `mcComplete`.
        require fileExists(depfile)
        result.dep = readMonitorDepFile(depfile)

      test "control: one shim image returns the pid and completes":
        let single = monitored("single", "", shims[0])
        check single.code == 0
        check "raw syscall returned the pid, traps reaching the program=0" in
          single.output
        check single.dep.completeness == mcComplete

      test "a second shim image inherited by io-mon run, in both orders":
        for first in 0 .. 1:
          let second = 1 - first
          let both = monitored("inherited-" & $first, shims[second], shims[first])
          # Before the fix (measured at io-mon e14da95): exit 139 in both
          # orders. The library's site was patched but not recorded, its trap
          # reached the probe's handler, and the rest of the patched `syscall`
          # ran as other code.
          check both.code == 0
          check "SIGTRAP keeps coming back" notin both.output
          check "raw syscall returned the pid, traps reaching the program=0" in
            both.output
          # The sites the full registry had no room for are a coverage gap the
          # capture must own, never a silent complete grade.
          check both.dep.completeness == mcIncomplete
          # And it is that gap which makes it incomplete: the scan reports the
          # sites it could not record (`first-patch=invalid-argument`, the full
          # registry), not only some unrelated loss.
          var registryFull = false
          for record in both.dep.records:
            if record.kind == mrEventLoss and
                "inline raw-syscall scanner unavailable" in record.detail and
                "first-patch=invalid-argument" in record.detail:
              registryFull = true
          check registryFull

      test "a library reloaded at the same base is trapped again":
        let fileA = work / "opened-by-the-first-load"
        let fileB = work / "opened-by-the-second-load"
        writeFile(fileA, "a\n")
        writeFile(fileB, "b\n")
        var env = unmonitoredEnv()
        env["REPRO_MONITOR_SHIM_LIB"] = shims[0]
        let depfile = work / "reload.iomon"
        let ran = run(snoopBin, @["run", "--depfile", depfile, "--", reloader,
          openLibrary, fileA, fileB], env)
        checkpoint("reload: exit " & $ran.code & ": " & ran.output)
        check ran.code == 0
        # Without the same base the second load's sites are new addresses and
        # the case would prove nothing.
        require "same-base=1" in ran.output
        require fileExists(depfile)
        let dep = readMonitorDepFile(depfile)
        var seenA, seenB = false
        for record in dep.records:
          if record.path == fileA: seenA = true
          if record.path == fileB: seenB = true
        check seenA
        # A scan that skips addresses the registry already records (measured
        # with that skip put back) leaves the second load's `openat` unpatched,
        # with no loss: B is missing from a capture graded complete.
        check seenB
        check dep.completeness == mcComplete

      removeDir(work)
