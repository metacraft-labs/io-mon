## Reading an entry of a capture directory without letting the monitored
## command decide whether the read returns.
##
## The host (the driver that merges a capture) reads files from directories a
## monitored command can write to: the fragment directory, whose path the
## command is handed in `REPRO_MONITOR_FRAGMENT_DIR`, and the breakaway-report
## directory. `readFile` opens with `fopen`, which follows symlinks and, on a
## FIFO with no writer, does not return: POSIX `open(2)` blocks a read-only
## open of a FIFO until a writer appears
## (https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html,
## `O_NONBLOCK`). A command that ran `mkfifo` at a name the host reads left
## the host blocked for ever after the command had exited.
##
## `readRegularFile` checks the entry with `lstat` first, so it does not even
## open anything that is not a regular file (opening a device node can have
## side effects of its own), then opens it with
## `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` and checks the open descriptor with
## `fstat`, which closes the race of an entry swapped between the two. It
## never blocks on an entry that is not a regular file, and never follows a
## link. Any such entry raises `NonRegularEntryError`, which callers grade:
## the merge counts a fragment-named one as event loss, the report fold skips
## a report-named one.
##
## Windows has no FIFOs in the file namespace (named pipes live under
## `\\.\pipe\`), so there it is `readFile`.

when defined(posix):
  import std/os
  from std/posix import nil

  var O_NOFOLLOW_R {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
    ## Not in `std/posix` on every platform.
else:
  from io_mon/paths import extendedPath

type
  NonRegularEntryError* = object of IOError
    ## The entry exists but is not a regular file (a FIFO, a socket, a device
    ## node, a directory or a symbolic link). It is an `IOError`, so a caller
    ## that does not tell it apart still treats it as a failed read; it is
    ## never a "vanished" entry.

proc raiseNonRegular(path, what: string) {.noreturn.} =
  raise newException(NonRegularEntryError,
    "not a regular file (" & what & "): " & path)

when defined(posix):
  proc describeMode(mode: posix.Mode): string =
    if posix.S_ISLNK(mode): "symbolic link"
    elif posix.S_ISFIFO(mode): "FIFO"
    elif posix.S_ISSOCK(mode): "socket"
    elif posix.S_ISDIR(mode): "directory"
    elif posix.S_ISCHR(mode) or posix.S_ISBLK(mode): "device node"
    else: "special file"

proc readRegularFile*(path: string): string =
  ## The whole content of `path` if it is a regular file. Raises
  ## `NonRegularEntryError` for any other entry, without blocking and
  ## without following a link; raises `OSError` / `IOError` as `readFile`
  ## does when the entry cannot be opened or read (for instance because it
  ## has vanished).
  when defined(posix):
    var st: posix.Stat
    if posix.lstat(path.cstring, st) != 0:
      raiseOSError(osLastError(), path)
    if not posix.S_ISREG(st.st_mode):
      raiseNonRegular(path, describeMode(st.st_mode))
    var fd: cint
    while true:
      fd = posix.open(path.cstring, posix.O_RDONLY or posix.O_NONBLOCK or
        O_NOFOLLOW_R or posix.O_CLOEXEC)
      if fd >= 0 or osLastError() != OSErrorCode(posix.EINTR):
        break
    if fd < 0:
      let err = osLastError()
      # `O_NOFOLLOW` on a symlink: ELOOP (Linux, macOS); FreeBSD says EMLINK.
      # Either way the entry was swapped for a link after the `lstat`.
      if err == OSErrorCode(posix.ELOOP) or err == OSErrorCode(posix.EMLINK):
        raiseNonRegular(path, "symbolic link")
      raiseOSError(err, path)
    try:
      if posix.fstat(fd, st) != 0:
        raiseOSError(osLastError(), path)
      if not posix.S_ISREG(st.st_mode):
        raiseNonRegular(path, describeMode(st.st_mode))
      # `O_NONBLOCK` has no effect on a regular file: reads below return data
      # or 0 at end of file, never EAGAIN.
      result = newStringOfCap(max(0, int(st.st_size)))
      var buf: array[16384, char]
      while true:
        let n = posix.read(fd, addr buf[0], buf.len)
        if n > 0:
          let old = result.len
          result.setLen(old + n)
          copyMem(addr result[old], addr buf[0], n)
        elif n == 0:
          break
        elif osLastError() != OSErrorCode(posix.EINTR):
          raiseOSError(osLastError(), path)
    finally:
      discard posix.close(fd)
  else:
    readFile(extendedPath(path))
