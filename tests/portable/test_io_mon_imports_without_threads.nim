## `import io_mon` compiles without `--threads:on`, for the two POSIX arms.
##
## A host program chooses its own `--threads` setting, and importing io-mon
## does not choose it for the host. On Linux and macOS, `fs_snoop` imports the
## stdio capture (`io_mon/stdio_capture`), whose drain runs on a thread of its
## own. That drain used to start through `std/typedthreads`, which refuses to
## compile without `--threads:on`, so `nim check --threads:off src/io_mon.nim`
## failed once the capture was added, and passed before it. The drain is now
## a POSIX thread that runs no Nim runtime code, so it does not need the
## setting.
##
## `nim check` needs no C compiler, so both targets are checked from any host.
## The Windows arm does not import the capture and is not checked here.

import foreign_preload_isolation

import std/[os, osproc, strutils, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

proc checkWithoutThreads(targetOs: string): tuple[output: string; code: int] =
  ## `nim check` of the library's entry module for `targetOs`, from the
  ## repository root so its `config.nims` puts the siblings on the path.
  let p = startProcess(getEnv("NIM", "nim"), workingDir = repoRoot,
    args = @["check", "--hints:off", "--warnings:off", "--threads:off",
      "--os:" & targetOs, repoRoot / "src" / "io_mon.nim"],
    options = {poStdErrToStdOut, poUsePath})
  var output = ""
  for line in p.lines(keepNewLines = true):
    output.add(line)
  let code = p.waitForExit()
  p.close()
  (output, code)

suite "io-mon compiles without --threads:on":
  for targetOs in ["linux", "macosx"]:
    test "nim check --threads:off src/io_mon.nim for " & targetOs:
      let (output, code) = checkWithoutThreads(targetOs)
      checkpoint(output)
      check code == 0
      check "requires --threads:on" notin output
