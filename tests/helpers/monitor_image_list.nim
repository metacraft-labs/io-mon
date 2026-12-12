## For a test that sets up a monitored run by hand (its own fragment
## directory and REPRO_MONITOR_* environment, then `mergeFragments`): write
## the run's image list as the launcher does, and return the tokens to pass to
## `mergeFragments(listedImages = ...)`. A recording shim grades a run without
## the list incomplete, and the merge checks every exemption the shim reports
## (the loader and C runtime included) against these tokens (SEC-747).
## `listLineFor` writes one list line as a program that forges the list would.
import std/[os, posix, strutils]
import io_mon/[fs_snoop, sha256, types, writer]

proc gnuDevMajor(d: Dev): cuint {.importc: "gnu_dev_major",
  header: "<sys/sysmacros.h>".}
proc gnuDevMinor(d: Dev): cuint {.importc: "gnu_dev_minor",
  header: "<sys/sysmacros.h>".}

proc imageListFor*(fragmentDir: string): seq[string] =
  when defined(linux):
    writeMonitorImageList(fragmentDir)
  else:
    discard fragmentDir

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
