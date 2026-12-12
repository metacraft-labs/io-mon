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
import build_test_shim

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
    let child = startProcess(getAppFilename(), args = reader, env = env,
      options = {poParentStreams})
    let childPid = child.processID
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
    finishNestedCapture(capture, inner.records)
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
  copyFile(shim, dest)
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
        checkpoint("outer losses=" &
          $outer.records.filterIt(it.kind == mrEventLoss).mapIt(it.detail))
        if order == "fake-preload":
          check outer.records.exemptionsOf(fakePrefix) == 0
        # The enclosing capture is graded on its own merge: the inner run's
        # contingency is not forwarded to it.
        check not outer.records.anyIt(it.detail == NestedContingentLoss)
        check outer.completeness == mcComplete
        check outer.records.anyIt(it.kind == mrFileRead and
          it.path == nested / "outer-input")
        check outer.records.anyIt(it.kind == mrFileRead and
          it.path == nested / "inner-input")
