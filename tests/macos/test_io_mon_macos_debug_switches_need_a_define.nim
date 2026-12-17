## A shipped macOS shim ignores the IO_MON_DEBUG_* disable toggles.
##
## WHY. `IO_MON_DEBUG_DISABLE_INTERPOSE`, `IO_MON_DEBUG_DISABLE_BODYPATCH` and
## `IO_MON_DEBUG_SKIP` switch the shim's monitoring mechanisms off, for A/B
## diagnosis. They used to be read by every non-release shim, and the flake
## package builds the shim without `-d:release`, so a shipped shim obeyed
## them. The monitored program writes its children's environment, so it could
## set both disable toggles for a child and the child's reads went unrecorded.
## The reads are now compiled in only with the explicit
## `-d:ioMonDebugEnvSwitches` (`buildPrivateMacosShimWithDebugSwitches`).
##
## WHAT THIS GRADES. A shim built as a consumer builds it (`build_shim.sh`,
## default debug mode) runs a reader with both disable toggles and a
## body-patch skip list set: the read is recorded and the capture is complete. Control: the same reader under a `-d:ioMonDebugEnvSwitches` shim
## with both toggles set records no read of the file (so the toggles are the
## thing being ignored, not unused).
##
## macOS-only; a no-op pass elsewhere. Mocks: none.

import std/[os, osproc, sequtils, strtabs, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

when defined(macosx):
  import io_mon
  from build_test_shim import buildPrivateMacosShim,
    buildPrivateMacosShimWithDebugSwitches

  const readerSource = """
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char buf[16];
  if (argc != 2) return 2;
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) return 3;
  if (read(fd, buf, sizeof buf) <= 0) return 4;
  close(fd);
  return 0;
}
"""

  proc capture(shim, reader, input, depfile: string): MonitorResult =
    let prior = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", shim)
    var req: FsSnoopRequest
    req.command = @[reader, input]
    req.depFilePath = depfile
    req.streamMode = fsoNone
    for key, value in envPairs():
      if not key.startsWith("REPRO_MONITOR_") and
          not key.startsWith("DYLD_"):
        req.env.add (key, value)
    req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
    req.env.add ("IO_MON_DEBUG_DISABLE_INTERPOSE", "1")
    req.env.add ("IO_MON_DEBUG_DISABLE_BODYPATCH", "1")
    req.env.add ("IO_MON_DEBUG_SKIP", "open,openat,read,open$NOCANCEL")
    result = runMonitored(req)
    if prior.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", prior)
    else: delEnv("REPRO_MONITOR_SHIM_LIB")
    checkpoint(shim & ": exit=" & $result.exitCode & " completeness=" &
      $result.completeness)

  proc inputRead(r: MonitorResult; input: string): bool =
    r.depFile.records.anyIt(it.kind == mrFileOpen and it.path == input)

  suite "io-mon macOS: debug disable toggles need an explicit define":
    let work = createTempDir("io-mon-macos-debug-switches-", "")
    let reader = work / "reader"
    writeFile(reader & ".c", readerSource)
    let built = execCmdEx(getEnv("CC", "cc") & " -arch arm64 -O1 " &
      quoteShell(reader & ".c") & " -o " & quoteShell(reader))
    doAssert built.exitCode == 0, built.output
    let input = work / "input.txt"
    writeFile(input, "input\n")

    test "a shipped shim ignores the toggles":
      let r = capture(buildPrivateMacosShim(repoRoot), reader, input,
        work / "shipped.iomon")
      check r.exitCode == 0
      check inputRead(r, input)
      check r.completeness == mcComplete

    test "control: a -d:ioMonDebugEnvSwitches shim obeys them":
      let r = capture(buildPrivateMacosShimWithDebugSwitches(repoRoot), reader,
        input, work / "switches.iomon")
      check r.exitCode == 0
      check not inputRead(r, input)

    removeDir(work)
else:
  suite "io-mon macOS: debug disable toggles need an explicit define":
    test "macOS only":
      skip()
