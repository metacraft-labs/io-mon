## The macOS shim exports exactly a reviewed set of symbols.
##
## WHY. Any symbol the injected dylib exports can be found with `dlsym` and
## called by the program the shim monitors. The shim used to export every C
## function it defines, among them `repro_macos_set_interpose_disabled`,
## which made every interposed call forward without recording, and the
## private heap's self-test, which takes and reclaims the heap's locks. The
## build now exports only the names `macos_interpose.nim.cfg` lists with
## `-exported_symbol`: the control ABI `repro_monitor_shim_*`, the
## shim-image query `repro_macos_shim_is_constructed` that a second shim image
## reads by name, and the `repro_test_*` entries of test-only builds. Interposition needs no exports
## (the `__DATA,__interpose` tuples and the body patches hold addresses).
##
## WHAT THIS GRADES. The production shim built here (`build_shim.sh`, as a
## consumer builds it) exports exactly `Reviewed`, no more and no fewer
## (`nm -gU`: defined external symbols). A new export, or one that
## disappears, fails until the list is updated in review, with the reason.
## `LinkerProvided` names are allowed but not required: symbols the linker
## itself may define in a dylib.
##
## Measured on a macOS arm64 host at the commit that introduced the list
## (exactly the four `repro_monitor_shim_*` names then); the two names added
## since are the breakaway connection nonce and the shim-image query.
##
## macOS-only; a no-op pass elsewhere. Mocks: none.

import std/[algorithm, os, osproc, sequtils, strutils, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const Reviewed = [
  "repro_monitor_shim_flush",
    # Writes the calling thread's buffered records out. Drops nothing.
  "repro_monitor_shim_init",
    # Initialises the image once; returns at once afterwards. Never resets.
  "repro_monitor_shim_shutdown",
    # The exit flush of the calling thread's buffered records. Drops nothing.
  "repro_monitor_shim_version",
    # A constant string.
  "repro_monitor_shim_connection_nonce",
    # Copies the nonce the shim recorded for a connection on `fd` into the
    # caller's buffer (breakaway report authentication). Reads only.
  "repro_macos_shim_is_constructed",
    # Reads one flag: whether this image's constructor has run. A second
    # shim image looks it up by name (`repro_macos_later_shim_is_pending`),
    # and it marks an image as an io-mon shim (`repro_macos_capture_shim_
    # image`); hiding it broke the nested-capture and distinct-image tests.
]

const LinkerProvided = ["_mh_dylib_header"]
  ## Without its leading underscore, as `exportedNames` strips one.

when defined(macosx):
  from build_test_shim import buildPrivateMacosShim

  proc exportedNames(lib: string): seq[string] =
    ## The defined external symbols of `lib` (`nm -gU`), each without the
    ## leading underscore the Mach-O C symbol carries.
    let (output, code) = execCmdEx("nm -gU " & quoteShell(lib))
    doAssert code == 0, output
    for line in output.splitLines():
      let fields = line.splitWhitespace()
      if fields.len >= 3:
        var name = fields[^1]
        if name.startsWith("_"): name = name[1 .. ^1]
        result.add name
    result.sort()

  suite "io-mon macOS: the shim's exported symbols":
    test "the export table is the reviewed list":
      let shim = buildPrivateMacosShim(repoRoot)
      let exported = exportedNames(shim)
      checkpoint("exported: " & exported.join(" "))
      let added = exported.filterIt(it notin Reviewed and
        it notin LinkerProvided)
      let removed = Reviewed.filterIt(it notin exported)
      checkpoint("exported but not reviewed: " & added.join(" "))
      checkpoint("reviewed but not exported: " & removed.join(" "))
      check added.len == 0
      check removed.len == 0
      check "repro_macos_set_interpose_disabled" notin exported
else:
  suite "io-mon macOS: the shim's exported symbols":
    test "macOS only":
      skip()
