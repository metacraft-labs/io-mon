## The shell a test runs a monitored command through when the shell itself is
## not what the test is about.
##
## WHY NOT ALWAYS `/bin/sh`. The shim trusts a C runtime only when the
## launcher listed it, and the launcher lists its own and the host system's
## (`defaultListedImages`). A host's `/bin/sh` can run on another glibc than
## the test program does, and the launcher cannot always list that one: in a
## user namespace that does not map root, root's files look like anyone's. The
## capture is then graded incomplete because of the shell. A control that
## expects `mcComplete` fails for no reason of the subject's, and, worse, a
## case that expects `mcIncomplete` passes whatever its subject does.
##
## So this picks a shell whose C runtime is the test program's own, or, where
## there is none, one whose C runtime the launcher lists. With neither it
## fails: no case may run on a shell that decides its verdict.
##
## The programs a command starts (mkfifo, ln, mkdir) can bring another C
## runtime too. A case that expects `mcIncomplete` checks that
## `runtimeLosses` is empty, so that its own subject made the capture so.

import std/strutils

import io_mon

proc runtimeLosses*(records: openArray[MonitorRecord]): seq[string] =
  ## The losses recorded because a C runtime was not one the launcher lists,
  ## or because the shim could not tell which one a program runs on.
  for r in records:
    if r.kind == mrEventLoss and
        ("C runtime object not on the launcher's image list" in r.detail or
         "C runtime could not be identified" in r.detail):
      result.add r.detail

when defined(linux):
  import std/os
  import io_mon/fs_snoop

  proc ownLoader(): string =
    for line in lines("/proc/self/maps"):
      let path = line.splitWhitespace()[^1]
      if path.startsWith("/") and path.extractFilename.startsWith("ld-linux"):
        return path

  proc controlShell*(): string =
    ## `sh` from PATH or `/bin/sh`, whichever satisfies the rule above; the
    ## test program's own C runtime is preferred to one that is only listed.
    let loader = ownLoader()
    doAssert loader.len > 0, "this test program has no ld-linux loader"
    let listed = defaultListedImages()
    proc isListed(path: string): bool =
      for image in listed:
        if fileExists(image) and sameFile(image, path): return true
    var refused: seq[string]
    var onListed = ""
    for shell in [findExe("sh"), "/bin/sh"]:
      if shell.len == 0 or not fileExists(shell): continue
      let interp = elfInterpreter(shell)
      if interp.len == 0 or not fileExists(interp):
        refused.add shell & " (no loader)"
      elif sameFile(interp, loader):
        return shell
      else:
        let libc = expandFilename(interp).parentDir / "libc.so.6"
        if isListed(interp) and fileExists(libc) and isListed(libc):
          if onListed.len == 0: onListed = shell
        else:
          refused.add shell & " (" & interp & ")"
    doAssert onListed.len > 0, "no shell runs on this test program's C " &
      "runtime (" & loader & ") or on one the launcher lists: " &
      refused.join(", ")
    onListed
else:
  proc controlShell*(): string = "/bin/sh"
