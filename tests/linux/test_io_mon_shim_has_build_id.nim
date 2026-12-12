## Linux: the shim and the io-mon CLI carry a GNU build-id (SEC-742).
##
## A launcher's settings name the shim, and the launchers that may host a
## nested capture, by device, inode and GNU build-id
## (io_mon/monitor_settings.nim). A file without a build-id is named by its
## change time and size instead, which every copy or rewrite of the file
## changes; so the shim and the CLI are linked with one, and this holds it.
import foreign_preload_isolation

import std/[os, osproc, unittest]
import ../../src/io_mon/elf_build_id
import ../helpers/[capture_control_fixtures, build_test_shim]

suite "the shim and the CLI carry a build-id":
  test "the shim built as scripts/build_shim.sh builds it":
    let shim = buildPrivateLinuxShim(captureRepoRoot)
    check elfBuildIdHex(shim).len >= 16

  test "the io-mon CLI":
    let work = captureFixtureDirectory()
    let cli = work / "io-mon"
    let built = execCmdEx(quoteShellCommand(@[findExe("nim"), "c",
      "--hints:off", "--warnings:off", "--threads:on",
      "--nimcache:" & work / "nimcache", "--out:" & cli,
      captureRepoRoot / "cmd" / "io_mon_snoop.nim"]))
    require built.exitCode == 0
    check elfBuildIdHex(cli).len >= 16

  test "control: a file linked without one has none":
    let work = captureFixtureDirectory()
    writeFile(work / "x.c", "int main(void){return 0;}\n")
    let r = execCmdEx(quoteShellCommand(@[findExe("gcc"), "-Wl,--build-id=none",
      work / "x.c", "-o", work / "x"]))
    require r.exitCode == 0
    check elfBuildIdHex(work / "x") == ""
