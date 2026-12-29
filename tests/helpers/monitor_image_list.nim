## For a test that sets up a monitored run by hand (its own fragment
## directory and REPRO_MONITOR_* environment, then `mergeFragments`): write
## the run's image list as the launcher does, and return the tokens to pass to
## `mergeFragments(listedImages = ...)`. A recording shim grades a run without
## the list incomplete, and the merge checks every exemption the shim reports
## (the loader and C runtime included) against these tokens (SEC-747).
## `listLineFor` writes one list line as a program that forges the list would.
import std/[os, posix, sequtils, strutils]
import io_mon/[fs_snoop, sha256, types, writer]

proc gnuDevMajor(d: Dev): cuint {.importc: "gnu_dev_major",
  header: "<sys/sysmacros.h>".}
proc gnuDevMinor(d: Dev): cuint {.importc: "gnu_dev_minor",
  header: "<sys/sysmacros.h>".}

proc imageListFor*(fragmentDir: string;
                   paths: seq[string] = @[]): seq[string] =
  ## `paths`: further files the run's launcher lists, such as the C runtime
  ## of the toolchain a fixture was built with (`toolchainRuntimeOf`).
  when defined(linux):
    writeMonitorImageList(fragmentDir, paths)
  else:
    discard fragmentDir
    discard paths

proc toolchainRuntimeOf*(exe: string): seq[string] =
  ## The loader `exe` names (its PT_INTERP) and the `libc.so.6` beside it,
  ## each only if present: the C runtime of the toolchain that built `exe`.
  ## The launcher lists the C runtime it runs on itself, and a test program
  ## need not run on the one its `cc` links fixtures against (a build
  ## system's own Nim toolchain, say), so a test that launches a fixture
  ## lists the fixture's, as a build's launcher lists its toolchain's.
  var f: File
  if not open(f, exe, fmRead):
    return
  defer: f.close()
  var ident: array[64, byte]
  if f.readBytes(ident, 0, 64) != 64 or ident[0] != 0x7f'u8 or
      ident[1] != byte('E') or ident[2] != byte('L') or ident[3] != byte('F') or
      ident[4] != 2 or ident[5] != 1:
    return                               # 64-bit little-endian ELF only
  proc u16(b: openArray[byte]; at: int): int =
    int(b[at]) or (int(b[at + 1]) shl 8)
  proc u64(b: openArray[byte]; at: int): int64 =
    for k in countdown(7, 0): result = (result shl 8) or int64(b[at + k])
  let phoff = u64(ident, 32)
  let phentsize = u16(ident, 54)
  let phnum = u16(ident, 56)
  if phentsize < 56 or phnum > 512:
    return
  var ph = newSeq[byte](phentsize)
  for i in 0 ..< phnum:
    f.setFilePos(phoff + int64(i * phentsize))
    if f.readBytes(ph, 0, phentsize) != phentsize: return
    if (u64(ph, 0) and 0xffffffff'i64) != 3: continue   # PT_INTERP
    let size = u64(ph, 32)
    if size <= 1 or size > 4096: return
    var text = newString(int(size))
    f.setFilePos(u64(ph, 8))
    if f.readChars(toOpenArray(text, 0, text.len - 1)) != text.len: return
    let interp = $cstring(text)
    for path in [interp, interp.parentDir / "libc.so.6"]:
      if fileExists(path): result.add path
    return

proc listLineFor*(path: string): string =
  ## A list line for `path` in the launcher's format (io_mon/fs_snoop,
  ## `listedImageLine`): its stat identity, the device /proc/self/maps names
  ## for a mapping of it, the sha256 of its bytes and the path maps displays.
  var st: Stat
  doAssert stat(cstring(path), st) == 0, path
  let fd = posix.open(cstring(path), O_RDONLY)
  doAssert fd >= 0, path
  let mapped = mmap(nil, 1, PROT_READ, MAP_PRIVATE, fd, 0)
  discard posix.close(fd)
  doAssert mapped != MAP_FAILED, path
  var mapsDev, displayed = ""
  let at = cast[uint](mapped)
  for line in lines("/proc/self/maps"):
    let fields = line.splitWhitespace()
    let range = fields[0].split('-')
    if at >= uint(parseHexInt(range[0])) and at < uint(parseHexInt(range[1])):
      let dev = fields[3].split(':')
      mapsDev = $parseHexInt(dev[0]) & ":" & $parseHexInt(dev[1])
      displayed = fields[5 .. ^1].join(" ")
      break
  discard munmap(mapped, 1)
  doAssert mapsDev.len > 0, path
  $gnuDevMajor(st.st_dev) & " " & $gnuDevMinor(st.st_dev) & " " &
    $st.st_ino & " " & $st.st_size & " " & $st.st_mtim.tv_sec.int64 & "." &
    $st.st_mtim.tv_nsec.int64 & " " & $st.st_ctim.tv_sec.int64 & "." &
    $st.st_ctim.tv_nsec.int64 & " " & mapsDev & " " &
    sha256Hex(sha256(readFile(path))) & " " & displayed

proc mapsShowsStatDevice*(path: string): bool =
  ## Whether /proc/self/maps names a mapping of `path` by the device stat
  ## reports. It does not on btrfs, whose subvolumes share the device maps
  ## shows: there a maps device and inode do not name one file, and the shim
  ## honours a list entry only in the mount namespace and under the path it was
  ## recorded in and under.
  let fields = listLineFor(path).split(' ', 8)
  fields[0] & ":" & fields[1] == fields[6]

proc cRuntimeKnownInOtherNamespace*(exe: string): bool =
  ## Whether a process of `exe` in another mount namespace than the launcher's
  ## can tell its C runtime by the launcher's list (`mapsShowsStatDevice`). If
  ## not, the shim may patch none of its raw system calls; it then records that
  ## the C runtime could not be identified, and the capture is incomplete.
  let runtime = toolchainRuntimeOf(exe)
  doAssert runtime.len == 2, "no loader and C runtime found for " & exe
  runtime.allIt(mapsShowsStatDevice(it))

proc exemptionPrefix*(path: string): string =
  ## The start of the in-band exemption report for the file now at `path`
  ## (`ExemptImageKey`, `exemptImageToken`): its stat device and inode.
  ## Taken before a run that may remove or replace the file.
  var st: Stat
  doAssert stat(cstring(path), st) == 0, path
  ExemptImageKey & "=" & $gnuDevMajor(st.st_dev) & ":" &
    $gnuDevMinor(st.st_dev) & ":" & $st.st_ino & ":"

proc exemptionsOf*(records: openArray[MonitorRecord]; prefix: string): int =
  ## How many in-band exemption reports name the image `prefix` was taken
  ## for (`exemptionPrefix`): the covered loader and C runtime every process
  ## reports are not counted.
  for record in records:
    if record.kind == mrCapabilityGap and prefix in record.detail:
      inc result

proc ownMountNamespace*(): uint64 =
  ## The inode of this process's mount namespace.
  let ns = expandSymlink("/proc/self/ns/mnt")
  uint64(parseBiggestUInt(ns[ns.find('[') + 1 .. ^2]))

proc listTextFor*(path: string; mountNamespace = ownMountNamespace()): string =
  ## A whole list naming `path`, as the launcher writes it: the mount
  ## namespace line, then `listLineFor(path)` (no trailing newline).
  "mnt-namespace " & $mountNamespace & "\n" & listLineFor(path)
