## test_io_mon_windows_shim_exports_only_reviewed_symbols — the Windows shim
## DLL exports exactly a reviewed list of names.
##
## WHY. The shim is loaded into every monitored process, and any name in its
## export table can be found by that process with `GetProcAddress` and
## called. An entry point that changes what the shim records must therefore
## not be exported; the Linux and macOS shims hold the same rule
## (`tests/linux/test_io_mon_shim_exports_only_reviewed_symbols.nim`,
## `tests/macos/test_io_mon_macos_shim_exports_only_reviewed_symbols.nim`).
## In particular the Nim runtime's own `NimMain` and `NimDestroyGlobals`,
## which a library build exports by default, are not exported: only the
## DLL's `DllMain` runs them.
##
## HOW. The test reads the export directory of the DLLs `scripts/build_shim.sh`
## publishes (`build/lib/librepro_monitor_shim.dll`, and the 32-bit companion
## when it was built) straight from the PE file, and compares the names with
## the reviewed list below. A name added to or removed from the export table
## fails it until the list is reviewed and updated.
##
## Anti-vacuity: the list must be non-empty and contain the injector's entry
## point, `repro_runtime_init`, so an unreadable export directory cannot pass.
##
## Mocks: none. The published DLL, read as bytes.

import std/[algorithm, os, sequtils, strutils, unittest]

const reviewedExports = [
  # The injector's entry point (CreateRemoteThread after LoadLibraryW).
  "repro_runtime_init",
  # The monitor control surface shared with the Linux and macOS shims: none
  # of these narrows what is recorded.
  "repro_monitor_shim_init",
  "repro_monitor_shim_flush",
  "repro_monitor_shim_shutdown",
  "repro_monitor_shim_version",
  # The hook-install audit, read back by tests.
  "repro_monitor_shim_audit_failures",
  "repro_monitor_shim_audit_failing_names",
  # ABI-parity stubs with the macOS shim: each returns -1 (or 0) and records
  # nothing.
  "repro_hook_open",
  "repro_hook_openat",
  "repro_hook_read",
  "repro_hook_write",
  "repro_hook_stat",
  "repro_hook_fork",
  "repro_hook_execve",
  "repro_hook_posix_spawn",
]

let libDir = currentSourcePath.parentDir.parentDir.parentDir / "build" / "lib"

proc u16(b: string; o: int): int = int(b[o].uint8) or (int(b[o+1].uint8) shl 8)
proc u32(b: string; o: int): int =
  int(b[o].uint8) or (int(b[o+1].uint8) shl 8) or
    (int(b[o+2].uint8) shl 16) or (int(b[o+3].uint8) shl 24)

proc peExportNames(path: string): seq[string] =
  ## The names in the PE file's export directory.
  let b = readFile(path)
  doAssert b.len > 0x40 and b[0] == 'M' and b[1] == 'Z', path & ": not a PE file"
  let pe = u32(b, 0x3c)
  doAssert b[pe ..< pe + 4] == "PE\0\0", path & ": no PE signature"
  let coff = pe + 4
  let sections = u16(b, coff + 2)
  let optSize = u16(b, coff + 16)
  let opt = coff + 20
  let magic = u16(b, opt)
  # The data directories follow the fixed part of the optional header:
  # 96 bytes for PE32, 112 for PE32+. Entry 0 is the export directory.
  let dirs = opt + (if magic == 0x20b: 112 else: 96)
  let exportRva = u32(b, dirs)
  if exportRva == 0: return @[]
  let sectionTable = opt + optSize
  proc offset(rva: int): int =
    for i in 0 ..< sections:
      let s = sectionTable + i * 40
      let va = u32(b, s + 12)
      let size = max(u32(b, s + 8), u32(b, s + 16))
      if rva >= va and rva < va + size:
        return rva - va + u32(b, s + 20)
    doAssert false, path & ": RVA outside every section"
  let dir = offset(exportRva)
  let count = u32(b, dir + 24)
  let names = offset(u32(b, dir + 32))
  for i in 0 ..< count:
    var p = offset(u32(b, names + 4 * i))
    var name = ""
    while b[p] != '\0':
      name.add b[p]
      inc p
    result.add name

suite "the Windows shim exports only reviewed names":
  test "the reviewed list names the injector's entry point":
    check reviewedExports.len > 0
    check "repro_runtime_init" in reviewedExports

  for dll in ["librepro_monitor_shim.dll", "librepro_monitor_shim32.dll"]:
    let path = libDir / dll
    test dll & " exports exactly the reviewed list":
      if dll.endsWith("32.dll") and not fileExists(path):
        skip()
      else:
        require fileExists(path)
        let exported = peExportNames(path).sorted
        let reviewed = reviewedExports.toSeq.sorted
        checkpoint("exported but not reviewed: " &
          $exported.filterIt(it notin reviewed))
        checkpoint("reviewed but not exported: " &
          $reviewed.filterIt(it notin exported))
        check exported == reviewed
