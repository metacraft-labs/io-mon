## test_io_mon_windows_spawn_abandoned_injection — a child the injector had
## to TERMINATE fails the spawn; it is never resumed.
##
## THE DEFECT
## ----------
## The injector (nim-stackable-hooks) maps this shim into a child by borrowing
## the child's parked main thread for ``LoadLibraryW`` and then for
## ``repro_runtime_init``. It used to give up after 5 s, return
## ``ioInjectFailed`` / ``ioInitFailed`` with the thread suspended MID-CALL,
## and leave ``snoopCreateProcessW``'s ``finally`` to resume it. The child
## then finished the borrowed call and returned into its real entry point on
## the borrowed stack. On an I/O-starved Windows CI host that is how gcc died,
## with "SIGSEGV: Illegal storage access" printed by this shim's own Nim signal
## handler (the shim was built without ``-d:noSignalHandler``; see
## ``src/io_mon/shim/windows_interpose.nim.cfg``).
##
## The injector now waits while the child lives. When a borrowed call outlives
## the HARD deadline, it terminates the child instead of resuming it
## (``ioChildTerminated``). This file pins the shim's half of that contract,
## through both spawn hooks: ``CreateProcessW`` and ``CreateProcessA`` must
## FAIL, returning ``FALSE`` with ``ERROR_TIMEOUT``, with the handles closed
## and ``PROCESS_INFORMATION`` zeroed. The resume the hook owes the child is
## cancelled, and the child's own exit code is never observed.
##
## The spawn record must say what the caller got: one record after the merge,
## ``result`` 0, ``err=1460``, the caller's own creation flags and
## ``inject=ioChildTerminated``, and the capture is graded incomplete.
##
## THE INJECTING PROCESS ENDS DURING THE INJECTION
## -----------------------------------------------
## The last two cases, one per hook, end the spawning process and the child
## while the borrowed ``LoadLibraryW`` is running, the parent first. Nothing of
## the spawn is left but what reached the disk before the injection started.
## The merge must still name the child as lost and grade the capture
## incomplete. The control ends the same process, with the same evidence but
## no spawn: that capture is graded complete, so the grade in the two cases
## comes from the spawn record and not from the kill.
##
## HOW THE SLOW PATH IS FORCED, FOR REAL
## -------------------------------------
## ``selfDllPath()`` is pointed at ``tests/windows/fixtures/slow_load_lib.nim``,
## a real DLL whose ``DllMain`` sleeps for ``IO_MON_TEST_SLOW_LOAD_MS``. The
## child is this executable in its exit-42 fixture mode. The spawn record is
## read back from a real fragment directory, through ``mergeFragments``, as
## every consumer reads it. The park is real,
## as are the borrowed ``LoadLibraryW``, the deadline and the termination. The only thing
## the test changes is ``spawnInjectionConfig.parkTimeoutMs``, shortened so
## the deadline expires in seconds rather than minutes.
##
## MOCKS, AND WHY THIS ONE IS JUSTIFIED
## -----------------------------------
## One, the same as ``test_io_mon_windows_spawn_resume``: the hook chain's
## ``original`` is a stub that calls the REAL ``kernel32!CreateProcessW``.
## Patching this test process's own ``kernel32`` would instrument the test
## runner itself. The stub also opens its own handle to the child, so the test
## can read the exit code after the hook has closed the caller's handles.
##
## WHAT IS NOT STAGED HERE
## -----------------------
## The slow-but-successful path. It would reach ``repro_runtime_init``, whose
## address the injector computes from THIS test executable's export table
## (``selfDllPath`` is normally this very DLL), so it would call garbage in
## the fixture. nim-stackable-hooks' ``test_windows_entry_park_slow_call``
## covers that path with a slow ``LoadLibraryW`` and no init.

when not defined(windows):
  {.error: "windows-only test".}

import std/[os, osproc, strutils, tempfiles, unittest]
import ../helpers/windows_fixture_child

include io_mon/shim/windows_interpose

const
  CREATE_NO_WINDOW = 0x08000000'u32
  WAIT_OBJECT_0 = 0x00000000'u32
  SYNCHRONIZE = 0x00100000'u32
  PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000'u32
  ChildExitCode = 42'u32
  SlowLoadEnvVar = "IO_MON_TEST_SLOW_LOAD_MS"
  # Far past the shortened hard deadline, so the deadline is the only way
  # out of the borrowed LoadLibraryW.
  WedgedMs = 120_000
  ShortHardDeadlineMs = 1_500'u32
  ChildRunBudgetMs = 60_000'u32

proc RealCreateProcessW(lpApplicationName: LPCWSTR, lpCommandLine: LPWSTR,
                        lpProcessAttributes: LPSECURITY_ATTRIBUTES,
                        lpThreadAttributes: LPSECURITY_ATTRIBUTES,
                        bInheritHandles: BOOL, dwCreationFlags: DWORD,
                        lpEnvironment: LPVOID, lpCurrentDirectory: LPCWSTR,
                        lpStartupInfo: ptr STARTUPINFOW,
                        lpProcessInformation: ptr PROCESS_INFORMATION): BOOL
  {.importc: "CreateProcessW", stdcall, dynlib: "kernel32".}
proc RealCreateProcessA(lpApplicationName: LPCSTR, lpCommandLine: LPSTR,
                        lpProcessAttributes: LPSECURITY_ATTRIBUTES,
                        lpThreadAttributes: LPSECURITY_ATTRIBUTES,
                        bInheritHandles: BOOL, dwCreationFlags: DWORD,
                        lpEnvironment: LPVOID, lpCurrentDirectory: LPCSTR,
                        lpStartupInfo: ptr STARTUPINFOA,
                        lpProcessInformation: ptr PROCESS_INFORMATION): BOOL
  {.importc: "CreateProcessA", stdcall, dynlib: "kernel32".}
proc OpenProcess(access: DWORD, inherit: BOOL, pid: DWORD): HANDLE
  {.importc, stdcall, dynlib: "kernel32".}
proc GetExitCodeProcess(hProcess: HANDLE, lpExitCode: ptr DWORD): BOOL
  {.importc, stdcall, dynlib: "kernel32".}
proc TerminateProcess(hProcess: HANDLE, uExitCode: DWORD): BOOL
  {.importc, stdcall, dynlib: "kernel32".}

var
  gChildHandle: HANDLE = nil
  gChildFlags: DWORD = 0

proc originalCreateProcessWStub(ctx: var hr.HookContext) {.raises: [].} =
  let pi = cast[ptr PROCESS_INFORMATION](ctx.args[9])
  gChildFlags = DWORD(ctx.args[5])
  let r = RealCreateProcessW(
    cast[LPCWSTR](ctx.args[0]), cast[LPWSTR](ctx.args[1]),
    cast[LPSECURITY_ATTRIBUTES](ctx.args[2]),
    cast[LPSECURITY_ATTRIBUTES](ctx.args[3]),
    BOOL(ctx.args[4]), DWORD(ctx.args[5]), cast[LPVOID](ctx.args[6]),
    cast[LPCWSTR](ctx.args[7]), cast[ptr STARTUPINFOW](ctx.args[8]), pi)
  ctx.result = uint64(uint32(r))
  if r != 0:
    # Our own handle, independent of the ones the hook may close.
    gChildHandle = OpenProcess(SYNCHRONIZE or
      PROCESS_QUERY_LIMITED_INFORMATION, BOOL(0), pi[].dwProcessId)

proc originalCreateProcessAStub(ctx: var hr.HookContext) {.raises: [].} =
  let pi = cast[ptr PROCESS_INFORMATION](ctx.args[9])
  gChildFlags = DWORD(ctx.args[5])
  let r = RealCreateProcessA(
    cast[LPCSTR](ctx.args[0]), cast[LPSTR](ctx.args[1]),
    cast[LPSECURITY_ATTRIBUTES](ctx.args[2]),
    cast[LPSECURITY_ATTRIBUTES](ctx.args[3]),
    BOOL(ctx.args[4]), DWORD(ctx.args[5]), cast[LPVOID](ctx.args[6]),
    cast[LPCSTR](ctx.args[7]), cast[ptr STARTUPINFOA](ctx.args[8]), pi)
  ctx.result = uint64(uint32(r))
  if r != 0:
    gChildHandle = OpenProcess(SYNCHRONIZE or
      PROCESS_QUERY_LIMITED_INFORMATION, BOOL(0), pi[].dwProcessId)

proc CreateEventW(attrs: pointer; manualReset, initial: BOOL; name: LPCWSTR):
  HANDLE {.importc, stdcall, dynlib: "kernel32".}

type ProcessEntry32WForTest {.bycopy.} = object
  ## PROCESSENTRY32W.
  dwSize, cntUsage, th32ProcessID: DWORD
  th32DefaultHeapID: uint
  th32ModuleID, cntThreads, th32ParentProcessID: DWORD
  pcPriClassBase: int32
  dwFlags: DWORD
  szExeFile: array[260, uint16]

proc CreateToolhelp32SnapshotForTest(flags, pid: DWORD): HANDLE
  {.importc: "CreateToolhelp32Snapshot", stdcall, dynlib: "kernel32".}
proc Process32FirstWForTest(snap: HANDLE;
    entry: ptr ProcessEntry32WForTest): BOOL
  {.importc: "Process32FirstW", stdcall, dynlib: "kernel32".}
proc Process32NextWForTest(snap: HANDLE;
    entry: ptr ProcessEntry32WForTest): BOOL
  {.importc: "Process32NextW", stdcall, dynlib: "kernel32".}

proc toWide(s: string): seq[uint16] =
  result = newSeq[uint16](s.len + 1)
  for i, c in s:
    result[i] = uint16(ord(c))
  result[s.len] = 0'u16

proc buildFixtureDll(): string =
  let root = currentSourcePath().parentDir()
  result = getTempDir() / "io-mon-slow-load" / "slow_load_lib.dll"
  createDir(result.parentDir)
  let p = startProcess(findExe("nim"), args = @["c", "--hints:off",
    "--app:lib", "--threads:on", "--mm:orc", "--out:" & result,
    root / "fixtures" / "slow_load_lib.nim"],
    options = {poUsePath, poParentStreams})
  let rc = waitForExit(p)
  close(p)
  doAssert rc == 0, "building the slow-load fixture failed with " & $rc
  doAssert fileExists(result)

proc armShim(dll: string) =
  ## A live, injected shim's state WITHOUT any kernel32 patch, as in
  ## `test_io_mon_windows_spawn_resume.armShim`. `fragmentDir` is empty here,
  ## so nothing is written; each case points it at a temp directory of its
  ## own to read its spawn record back. `selfDllPathW` names the slow fixture: it
  ## is what the hook injects.
  if not locksReady:
    initLock(initLockVar)
    initLock(recordLock)
    initLock(fdLock)
    locksReady = true
  initialized = true
  disabled = 0
  selfDllPathW = toWide(dll)
  selfDllPathReady = true
  hr.initShimRegistry()
  # Once per process: the registry keeps every callback it is given, so a
  # second registration would run the hook nested in itself.
  if hr.hookCount(hr.HookCreateProcessW) == 0:
    hr.setOriginalCallback(hr.HookCreateProcessW, originalCreateProcessWStub)
    hr.registerMonitorHook(hr.HookCreateProcessW, snoopCreateProcessW)
    hr.setOriginalCallback(hr.HookCreateProcessA, originalCreateProcessAStub)
    hr.registerMonitorHook(hr.HookCreateProcessA, snoopCreateProcessA)
  doAssert hr.hookCount(hr.HookCreateProcessW) == 1
  doAssert hr.hookCount(hr.HookCreateProcessA) == 1

proc spawnRecordsIn(dir, entry: string): seq[MonitorRecord] =
  ## The spawn records the `entry` hook wrote into the fragment directory
  ## `dir`, read the way every consumer reads them: through the merge.
  closeFragmentSlot()
  let merged = mergeFragments(dir, dir / "merged.iomon")
  for r in merged.records:
    if r.kind == mrProcessSpawn and
        (r.detail == entry or r.detail.startsWith(entry & " ")):
      result.add r

proc lostChildren(dir: string; childPid: uint64): int =
  ## How often the merge of `dir` names `childPid` as a child nobody reported.
  let merged = mergeFragments(dir, dir / "merged.iomon")
  for r in merged.records:
    if r.kind == mrEventLoss and
        "spawn child missing process-start" in r.detail and
        detailToken(r.detail, "child") == $childPid:
      inc result

template checkFailedSpawnRecord(dir, entry: string; callerFlags: uint32) =
  ## One spawn record after the merge, the final one: it says what the caller
  ## got, the child is lost once, and the capture is incomplete.
  let spawns = spawnRecordsIn(dir, entry)
  for r in spawns:
    checkpoint("spawn record: result=" & $r.result & " flags=" & $r.flags &
      " detail=" & r.detail)
  check spawns.len == 1
  if spawns.len == 1:
    check spawns[0].result == 0
    check detailToken(spawns[0].detail, "err") == $shProp.ERROR_TIMEOUT
    check spawns[0].flags == callerFlags
    check detailToken(spawns[0].detail, "inject") == "ioChildTerminated"
    check lostChildren(dir, spawns[0].childOsPid) == 1
  check mergeFragments(dir, dir / "merged.iomon").completeness == mcIncomplete

const
  SpawnerFlag = "--io-mon-spawner"
  LoadEventEnvVar = "IO_MON_TEST_LOAD_EVENT"
  ReadyBudgetMs = 60_000'u32

proc runSpawner(mode, dll, evidence, eventName: string) =
  ## The process that is ended during its injection: this executable, with the
  ## shim's state armed as in the cases below. It records its own start, then
  ## spawns through the hook `mode` names and waits in the injection until the
  ## test ends it. With mode "none" it announces itself and waits.
  armShim(dll)
  fragmentDir = evidence
  recordProcessStart()
  let childCommand = windowsFixtureCommand(int(ChildExitCode))
  var pi: PROCESS_INFORMATION
  var ctx = hr.HookContext(args: newSeq[uint64](10))
  ctx.args[5] = uint64(CREATE_NO_WINDOW)
  ctx.args[9] = cast[uint64](addr pi)
  case mode
  of "W":
    var app = toWide(childCommand[0])
    var cmd = toWide(quoteShellCommand(childCommand))
    var si = STARTUPINFOW(cb: DWORD(sizeof(STARTUPINFOW)))
    ctx.args[0] = cast[uint64](addr app[0])
    ctx.args[1] = cast[uint64](addr cmd[0])
    ctx.args[8] = cast[uint64](addr si)
    hr.dispatchShimHook(hr.HookCreateProcessW, ctx)
  of "A":
    var app = childCommand[0]
    var cmd = quoteShellCommand(childCommand)
    var si = STARTUPINFOA(cb: DWORD(sizeof(STARTUPINFOA)))
    ctx.args[0] = cast[uint64](app.cstring)
    ctx.args[1] = cast[uint64](cmd.cstring)
    ctx.args[8] = cast[uint64](addr si)
    hr.dispatchShimHook(hr.HookCreateProcessA, ctx)
  else:
    writeFile(evidence / "ready.tmp", "")
    moveFile(evidence / "ready.tmp", evidence / "ready")
    sleep(WedgedMs)
  # Only reached when nobody ended this process in time.
  quit(3)

if paramCount() == 5 and paramStr(1) == SpawnerFlag:
  runSpawner(paramStr(2), paramStr(3), paramStr(4), paramStr(5))

suite "windows CreateProcess snoop: an injection that had to kill the child fails the spawn":

  test "W: ioChildTerminated -> CreateProcessW returns FALSE/ERROR_TIMEOUT":
    let dll = buildFixtureDll()
    armShim(dll)
    putEnv(SlowLoadEnvVar, $WedgedMs)
    defer: putEnv(SlowLoadEnvVar, "0")
    let savedCfg = spawnInjectionConfig
    spawnInjectionConfig.parkTimeoutMs = ShortHardDeadlineMs
    defer: spawnInjectionConfig = savedCfg

    let childCommand = windowsFixtureCommand(int(ChildExitCode))
    var app = toWide(childCommand[0])
    var cmd = toWide(quoteShellCommand(childCommand))
    var si = STARTUPINFOW(cb: DWORD(sizeof(STARTUPINFOW)))
    var pi: PROCESS_INFORMATION
    let evidence = createTempDir("io-mon-abandoned-w-", "")
    fragmentDir = evidence
    defer: fragmentDir = ""
    var ctx = hr.HookContext(args: newSeq[uint64](10))
    ctx.args[0] = cast[uint64](addr app[0])
    ctx.args[1] = cast[uint64](addr cmd[0])
    ctx.args[5] = uint64(CREATE_NO_WINDOW)
    ctx.args[8] = cast[uint64](addr si)
    ctx.args[9] = cast[uint64](addr pi)
    gChildHandle = nil
    hr.dispatchShimHook(hr.HookCreateProcessW, ctx)
    let err = GetLastError()
    defer:
      if gChildHandle != nil:
        if WaitForSingleObject(gChildHandle, 0) != WAIT_OBJECT_0:
          discard TerminateProcess(gChildHandle, 1)
        discard CloseHandle(gChildHandle)

    checkpoint("result=" & $ctx.result & " lastError=" & $err)
    # The child really was created, and created suspended by the hook, so
    # the deadline path was genuinely reached rather than skipped.
    require gChildHandle != nil
    check (gChildFlags and CREATE_SUSPENDED) != 0
    # The spawn failed, visibly and with a meaningful error.
    check (ctx.result and 0xFFFF_FFFF'u64) == 0'u64
    check err == shProp.ERROR_TIMEOUT
    # The caller gets nothing it could act on.
    check pi.hProcess == nil
    check pi.hThread == nil
    check pi.dwProcessId == 0
    # The child died of the deadline, and was never resumed into its own
    # `main`: its own exit code is never observed.
    check WaitForSingleObject(gChildHandle, ChildRunBudgetMs) == WAIT_OBJECT_0
    var code: DWORD = 0
    check GetExitCodeProcess(gChildHandle, addr code) != 0
    checkpoint("child exit code: " & $code)
    check code == shProp.InjectionAbandonedExitCode
    check code != ChildExitCode
    # The evidence says what the caller got.
    checkFailedSpawnRecord(evidence, "CreateProcessW", CREATE_NO_WINDOW)

  test "A: ioChildTerminated -> CreateProcessA returns FALSE/ERROR_TIMEOUT, and its record says so":
    let dll = buildFixtureDll()
    armShim(dll)
    putEnv(SlowLoadEnvVar, $WedgedMs)
    defer: putEnv(SlowLoadEnvVar, "0")
    let savedCfg = spawnInjectionConfig
    spawnInjectionConfig.parkTimeoutMs = ShortHardDeadlineMs
    defer: spawnInjectionConfig = savedCfg

    let childCommand = windowsFixtureCommand(int(ChildExitCode))
    var app = childCommand[0]
    var cmd = quoteShellCommand(childCommand)
    var si = STARTUPINFOA(cb: DWORD(sizeof(STARTUPINFOA)))
    var pi: PROCESS_INFORMATION
    let evidence = createTempDir("io-mon-abandoned-a-", "")
    fragmentDir = evidence
    defer: fragmentDir = ""
    var ctx = hr.HookContext(args: newSeq[uint64](10))
    ctx.args[0] = cast[uint64](app.cstring)
    ctx.args[1] = cast[uint64](cmd.cstring)
    ctx.args[5] = uint64(CREATE_NO_WINDOW)
    ctx.args[8] = cast[uint64](addr si)
    ctx.args[9] = cast[uint64](addr pi)
    gChildHandle = nil
    hr.dispatchShimHook(hr.HookCreateProcessA, ctx)
    let err = GetLastError()
    defer:
      if gChildHandle != nil:
        if WaitForSingleObject(gChildHandle, 0) != WAIT_OBJECT_0:
          discard TerminateProcess(gChildHandle, 1)
        discard CloseHandle(gChildHandle)

    checkpoint("result=" & $ctx.result & " lastError=" & $err)
    # `check`, not `require`: a failed `require` would stop the whole file.
    check gChildHandle != nil
    check (gChildFlags and CREATE_SUSPENDED) != 0
    check (ctx.result and 0xFFFF_FFFF'u64) == 0'u64
    check err == shProp.ERROR_TIMEOUT
    check pi.hProcess == nil
    check pi.hThread == nil
    check pi.dwProcessId == 0
    if gChildHandle != nil:
      check WaitForSingleObject(gChildHandle, ChildRunBudgetMs) == WAIT_OBJECT_0
      var code: DWORD = 0
      check GetExitCodeProcess(gChildHandle, addr code) != 0
      checkpoint("child exit code: " & $code)
      check code == shProp.InjectionAbandonedExitCode
    # The rule this case is for: the record says the call failed.
    checkFailedSpawnRecord(evidence, "CreateProcessA", CREATE_NO_WINDOW)

  proc childOfSpawner(parent: int): seq[DWORD] =
    ## The live children of `parent` that run this executable, from the
    ## system, not from the evidence. The name is part of the match because
    ## Windows keeps a dead parent's id and reuses ids: a process that only
    ## seems to be the spawner's child must not be ended by this test.
    let ownImage = getAppFilename().extractFilename.toLowerAscii
    const TH32CS_SNAPPROCESS = 0x2'u32
    let snap = CreateToolhelp32SnapshotForTest(TH32CS_SNAPPROCESS, 0)
    if snap == cast[HANDLE](-1): return
    defer: discard CloseHandle(snap)
    var entry = ProcessEntry32WForTest()
    entry.dwSize = DWORD(sizeof(entry))
    var more = Process32FirstWForTest(snap, addr entry)
    while more != 0:
      if entry.th32ParentProcessID == DWORD(parent) and
          widePtrToString(cast[LPCWSTR](addr entry.szExeFile[0]))
            .toLowerAscii == ownImage:
        result.add entry.th32ProcessID
      more = Process32NextWForTest(snap, addr entry)

  template endDuringInjection(mode, entry: string) =
    let dll = buildFixtureDll()
    let evidence = createTempDir("io-mon-ended-parent-", "")
    defer: removeDir(evidence)
    let eventName = "io-mon-load-" & $getCurrentProcessId() & "-" & mode
    var eventNameW = toWide(eventName)
    let loading = CreateEventW(nil, BOOL(1), BOOL(0),
      cast[LPCWSTR](addr eventNameW[0]))
    require loading != nil
    defer: discard CloseHandle(loading)
    putEnv(SlowLoadEnvVar, $WedgedMs)
    putEnv(LoadEventEnvVar, eventName)
    defer:
      putEnv(SlowLoadEnvVar, "0")
      delEnv(LoadEventEnvVar)
    let spawner = startProcess(getAppFilename(),
      args = @[SpawnerFlag, mode, dll, evidence, eventName],
      options = {poParentStreams})
    defer:
      if spawner.running: spawner.kill()
      discard spawner.waitForExit()
      spawner.close()
    # The child is inside the borrowed LoadLibraryW: the injection is running.
    check WaitForSingleObject(loading, ReadyBudgetMs) == WAIT_OBJECT_0
    let children = childOfSpawner(spawner.processID)
    check children.len == 1
    var childHandles: seq[HANDLE]
    for pid in children:
      let h = OpenProcess(SYNCHRONIZE or 0x0001'u32, BOOL(0), pid)
      check h != nil
      if h != nil: childHandles.add h
    # The parent first, so it can't write anything about the child's end.
    check spawner.running
    spawner.kill()
    discard spawner.waitForExit()
    for h in childHandles:
      # It may already have ended with its injector; that is as good.
      discard TerminateProcess(h, 1)
      check WaitForSingleObject(h, ChildRunBudgetMs) == WAIT_OBJECT_0
      discard CloseHandle(h)
    # What is left on disk still names the child, and the grade says so.
    let merged = mergeFragments(evidence, evidence / "merged.iomon")
    var starts, spawns = 0
    for r in merged.records:
      if r.kind == mrProcessStart: inc starts
      if r.kind == mrProcessSpawn and r.detail.startsWith(entry):
        inc spawns
        check detailToken(r.detail, "inject") == "pending"
        check children.len == 1 and r.childOsPid == uint64(children[0])
    check starts == 1
    check spawns == 1
    check merged.completeness == mcIncomplete
    if children.len == 1:
      check lostChildren(evidence, uint64(children[0])) == 1

  test "control: the same process ended without a spawn is graded complete":
    let dll = buildFixtureDll()
    let evidence = createTempDir("io-mon-ended-control-", "")
    defer: removeDir(evidence)
    let spawner = startProcess(getAppFilename(),
      args = @[SpawnerFlag, "none", dll, evidence, "-"],
      options = {poParentStreams})
    defer:
      if spawner.running: spawner.kill()
      discard spawner.waitForExit()
      spawner.close()
    for _ in 1 .. 600:
      if fileExists(evidence / "ready"): break
      sleep(100)
    check fileExists(evidence / "ready")
    check spawner.running
    spawner.kill()
    discard spawner.waitForExit()
    let merged = mergeFragments(evidence, evidence / "merged.iomon")
    var starts = 0
    for r in merged.records:
      if r.kind == mrProcessStart: inc starts
    check starts == 1
    check merged.completeness == mcComplete

  test "W: parent and child ended during the injection: the child is graded lost":
    endDuringInjection("W", "CreateProcessW")

  test "A: parent and child ended during the injection: the child is graded lost":
    endDuringInjection("A", "CreateProcessA")
