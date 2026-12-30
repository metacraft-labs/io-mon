## test_io_mon_windows_spawn_record — what the Windows shim's spawn record says
## about a `CreateProcessW` / `CreateProcessA` call beyond its result: the
## creation flags the caller passed, and the Win32 error of a call that failed.
##
## WHY A UNIT TEST. The live arm is case 4 of
## `tests/windows/test_io_mon_windows_tree_lifetime_guard.nim`, where the
## guard's job really refuses a `CREATE_BREAKAWAY_FROM_JOB` request, through the
## real injected shim, on both creation paths the shim hooks. It runs only on a
## Windows host. The rule both hooks call is the production function in
## `src/io_mon/windows_spawn_record.nim`, which imports nothing Windows-only, so
## it is pinned here on every OS. No mock: the records are ordinary
## `MonitorRecord` values, built as the hooks build them, and the detail is
## read back with the writer's own `detailToken`.

import foreign_preload_isolation

import std/unittest

import io_mon/types
import io_mon/writer
import io_mon/windows_spawn_record

const
  CREATE_BREAKAWAY_FROM_JOB = 0x01000000'u32
  CREATE_UNICODE_ENVIRONMENT = 0x00000400'u32
  ERROR_ACCESS_DENIED = 5'u32

proc spawnRecord(entry: string; created: bool): MonitorRecord =
  ## A spawn record as the hooks build it before the annotation: the call's
  ## BOOL in `result`, the entry point first in `detail`.
  result = MonitorRecord(kind: mrProcessSpawn, observationKind: moExecute,
    osPid: 4242, result: (if created: 1 else: 0),
    childOsPid: (if created: 4343'u64 else: 0'u64),
    path: "C:\\tools\\child.exe", detail: entry)

suite "Windows spawn record annotation":
  test "a refused breakaway names the caller's flags and the error":
    var r = spawnRecord("CreateProcessW", created = false)
    annotateWindowsSpawn(r, CREATE_BREAKAWAY_FROM_JOB, ERROR_ACCESS_DENIED)
    check r.flags == CREATE_BREAKAWAY_FROM_JOB
    check detailToken(r.detail, SpawnErrorToken) == "5"
    # The call's own outcome and the rest of the detail are untouched.
    check r.result == 0
    check r.detail == "CreateProcessW err=5"

  test "a spawn that succeeded carries the caller's flags and no error":
    var r = spawnRecord("CreateProcessA", created = true)
    # A stale error value from an earlier call: it must not reach the record.
    annotateWindowsSpawn(r, CREATE_UNICODE_ENVIRONMENT, ERROR_ACCESS_DENIED)
    check r.flags == CREATE_UNICODE_ENVIRONMENT
    check detailToken(r.detail, SpawnErrorToken) == ""
    check r.result == 1
    check r.detail == "CreateProcessA"

  test "the error token follows the tokens the hook already wrote":
    var r = spawnRecord("CreateProcessW fork-runtime=msys-2.0.dll",
      created = false)
    annotateWindowsSpawn(r, 0'u32, 2'u32)   # ERROR_FILE_NOT_FOUND
    check detailToken(r.detail, "fork-runtime") == "msys-2.0.dll"
    check detailToken(r.detail, SpawnErrorToken) == "2"
    check r.flags == 0'u32
