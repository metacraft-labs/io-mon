## Fixture DLL for ``tests/windows/test_io_mon_windows_spawn_abandoned_injection.nim``.
##
## Loading it is SLOW: its module initialiser, which the Nim runtime runs
## from ``DllMain(DLL_PROCESS_ATTACH)`` and therefore inside the child's
## ``LoadLibraryW``, sleeps for ``IO_MON_TEST_SLOW_LOAD_MS``
## milliseconds. That makes the borrowed ``LoadLibraryW`` a real, slow call
## in a real child, which is the situation an I/O-starved build host
## produced by accident: a healthy child whose injection takes longer than
## the injector used to be willing to wait.
##
## The value is read from the CHILD's environment, which it inherits from
## the test, so each test case picks its own delay. Before it sleeps it sets
## the event the test names in ``IO_MON_TEST_LOAD_EVENT``, if any.
##
## Win32 is called directly rather than through ``std/os`` so that the
## fixture does as little as possible under the loader lock.

when not defined(windows):
  {.error: "slow_load_lib is a Windows fixture".}

proc GetEnvironmentVariableW(name: ptr uint16; buf: ptr uint16;
                             size: uint32): uint32
  {.importc, stdcall, dynlib: "kernel32".}
proc Sleep(ms: uint32) {.importc, stdcall, dynlib: "kernel32".}

proc slowLoadMs(): uint32 =
  const name = "IO_MON_TEST_SLOW_LOAD_MS"
  var nameW: array[name.len + 1, uint16]
  for i, c in name:
    nameW[i] = uint16(c)
  var buf: array[32, uint16]
  let n = GetEnvironmentVariableW(addr nameW[0], addr buf[0],
    uint32(buf.len))
  if n == 0 or n >= uint32(buf.len):
    return 0
  for i in 0 ..< int(n):
    let d = buf[i]
    if d < uint16('0') or d > uint16('9'):
      return 0
    result = result * 10 + uint32(d - uint16('0'))

proc SetEvent(h: pointer): int32 {.importc, stdcall, dynlib: "kernel32".}
proc OpenEventW(access: uint32; inherit: int32; name: ptr uint16): pointer
  {.importc, stdcall, dynlib: "kernel32".}

proc announceLoad() =
  ## Set the event named by ``IO_MON_TEST_LOAD_EVENT``, if there is one: a
  ## test that ends the injecting process DURING this load waits for it.
  const name = "IO_MON_TEST_LOAD_EVENT"
  var nameW: array[name.len + 1, uint16]
  for i, c in name:
    nameW[i] = uint16(c)
  var buf: array[128, uint16]
  let n = GetEnvironmentVariableW(addr nameW[0], addr buf[0],
    uint32(buf.len))
  if n == 0 or n >= uint32(buf.len):
    return
  let event = OpenEventW(0x0002'u32, 0, addr buf[0])  # EVENT_MODIFY_STATE
  if event != nil:
    discard SetEvent(event)

let delay = slowLoadMs()
if delay > 0:
  announceLoad()
  Sleep(delay)

proc slow_load_lib_marker(): int32 {.exportc, dynlib, stdcall.} =
  ## Present so the image has an export table like a real shim's; unused.
  42
