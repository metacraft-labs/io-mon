## Build the real CLI from this checkout before a test launches it. Checking
## for an existing binary alone can accept a stale build or fail a clean CI job,
## so every call builds (nothing is skipped when the binary is up to date; the
## compiler's own cache keeps a repeated build short).
##
## Test programs call this concurrently: an isolated run starts several at
## once, and each builds the same `build/bin/io-mon`. A build that wrote that
## file in place left it half-linked, and not executable, while another
## program was already starting it (EACCES), and the concurrent compiles shared
## one compiler cache. So on POSIX each build runs under an exclusive lock on
## a file beside the binary, compiles to a name of its own in the same
## directory, and renames it over `build/bin/io-mon`: rename(2) replaces the
## file atomically, so a program either starts the previous complete binary
## or the new one, never a partial one. The lock and the temporary name live
## in this worktree's `build/bin`, so worktrees never contend. A failed build
## removes its temporary file and leaves the previous binary in place.
import std/[os, osproc, strutils]
import process_close_once

when defined(posix):
  import std/posix
  proc c_flock(fd, operation: cint): cint
    {.importc: "flock", header: "<sys/file.h>".}
  var
    LOCK_EX {.importc: "LOCK_EX", header: "<sys/file.h>".}: cint
    LOCK_UN {.importc: "LOCK_UN", header: "<sys/file.h>".}: cint

proc compileCli(nim, output, repoRoot: string) =
  # Callers build from several threads at once, so the compiler's process is
  # released without osproc's double close (process_close_once).
  let (log, code) = execCmdExCloseOnce(quoteShell(nim) &
    " c --threads:on --out:" & quoteShell(output) & " " &
    quoteShell(repoRoot / "cmd" / "io_mon_snoop.nim"))
  doAssert code == 0, "CLI fixture compilation failed: " & log
  doAssert fileExists(output), "CLI fixture was not produced: " & output

proc buildTestCli*(repoRoot: string): string =
  let nim = findExe("nim")
  doAssert nim.len > 0, "Nim compiler is required for the CLI fixture"
  # `ExeExt` has no leading dot ("exe" on Windows); see addFileExt.
  result = repoRoot / "build" / "bin" / "io-mon".addFileExt(ExeExt)
  createDir(result.parentDir)
  when defined(posix):
    let lockPath = result & ".build-lock"
    let lock = posix.open(cstring(lockPath), O_RDWR or O_CREAT or O_CLOEXEC,
                          Mode(0o644))
    doAssert lock >= 0, "cannot open the CLI build lock " & lockPath &
      ": " & osErrorMsg(osLastError())
    defer: discard posix.close(lock)
    while c_flock(lock, LOCK_EX) != 0:
      doAssert osLastError() == OSErrorCode(EINTR),
        "cannot lock " & lockPath & ": " & osErrorMsg(osLastError())
    defer: discard c_flock(lock, LOCK_UN)
    let staging = result & "." & $getCurrentProcessId() & ".building"
    try:
      compileCli(nim, staging, repoRoot)
      moveFile(staging, result)     # rename(2): atomic over the old binary
    finally:
      if fileExists(staging):
        removeFile(staging)
  else:
    compileCli(nim, result, repoRoot)
