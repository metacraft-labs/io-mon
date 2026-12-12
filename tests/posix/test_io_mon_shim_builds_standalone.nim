## test_io_mon_shim_builds_standalone — the RELOCATED interpose shim builds as a
## drop-in shared library on nim-stackable-hooks, with NO dependency on
## reprobuild, and exports the byte-identical interpose ABI.
##
## Reprobuild's `repro_monitor_shim` + `repro_monitor_hooks`
## interpose closure was relocated into io-mon (`io_mon/shim/*`, `io_mon/hooks/*`), completing
## the io-mon library (the depfile half had moved first). The shim is an
## `--app:lib` entry point with a `{.emit.}` constructor and (on macOS) a
## `__DATA,__interpose` section, so it cannot be `import`ed into a unittest
## runner; instead this test drives `nim c --app:lib` on the platform shim
## module and asserts:
##
##   1. it COMPILES with ONLY `--path:src` (io-mon) + the nim-stackable-hooks
##      source path (direnv's `STACKABLE_HOOKS_SRC` or the sibling checkout) and
##      NO reprobuild path — a lingering `repro_*` import would fail to resolve
##      (the standalone contract: stackable_hooks yes, reprobuild no);
##   2. the produced shared library exports the historical interpose-control
##      ABI (`repro_monitor_shim_init` / `_version`), kept byte-identical so the
##      swap from reprobuild's own shim to this one is drop-in;
##   3. the shared-library FILE NAME is `librepro_monitor_shim.<ext>` — the
##      drop-in name every consumer (incl. io-mon's own `fs_snoop`) locates.
##
## A LIVE interpose run (the shim actually injecting into a real recorded
## process via DYLD_INSERT_LIBRARIES / LD_PRELOAD) is NOT exercised here — that
## needs the platform injection path + entitlements and is gated, mirroring how
## the campaign gates platform-specific runs. This test proves the shim BUILDS
## and exports the right ABI, which is the strongest standalone-relocation proof
## runnable on a build host.

import foreign_preload_isolation

import std/[os, osproc, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

let hooksSrc = getEnv("STACKABLE_HOOKS_SRC",
  repoRoot.parentDir() / "nim-stackable-hooks" / "src")

proc platformShimModule(): string =
  ## The `--app:lib` entry point for the current platform's interpose shim.
  when defined(macosx):
    repoRoot / "src" / "io_mon" / "shim" / "macos_interpose.nim"
  elif defined(linux):
    repoRoot / "src" / "io_mon" / "shim" / "linux_preload.nim"
  elif defined(windows):
    repoRoot / "src" / "io_mon" / "shim" / "windows_interpose.nim"
  else:
    ""

proc sharedLibExt(): string =
  when defined(macosx): ".dylib"
  elif defined(windows): ".dll"
  else: ".so"

suite "io-mon shim standalone relocation":

  test "nim-stackable-hooks source path is present":
    # The shim builds ON nim-stackable-hooks. Without it the relocation can't be
    # validated, so make the prerequisite explicit rather than silently skipping.
    check dirExists(hooksSrc)

  test "the relocated shim builds as a drop-in shared library, no reprobuild path":
    let shimModule = platformShimModule()
    check shimModule.len > 0
    check fileExists(shimModule)

    let outName = "librepro_monitor_shim" & sharedLibExt()
    let outDir = createTempDir("io-mon-shim-build", "")
    defer: removeDir(outDir)
    let outPath = outDir / outName
    let nimcache = outDir / "nimcache"

    var args = @[
      "c",
      "--app:lib",
      # `scripts/build_shim.sh` passes this, and `linux_preload.nim` refuses to
      # compile as a library without it: the shim runs inside a process whose
      # allocator it does not own, so Nim's per-thread regions are replaced by
      # the C heap. This test exists to prove the shim builds standalone, so it
      # has to build it the way the real build does — otherwise it proves that
      # some *other* configuration builds, which is not the claim.
      "-d:useMalloc",
      "--threads:on",
      "--hints:off",
      "--path:" & (repoRoot / "src"),
      "--path:" & hooksSrc,
      "--nimcache:" & nimcache,
      "--out:" & outPath,
    ]
    when defined(macosx):
      if hostCPU == "arm64":
        # arm64e is required so the dylib loads into SIP'd / hardened processes
        # — preserved from the relocated build recipe.
        args.add(["--passC:-arch arm64", "--passC:-arch arm64e",
                  "--passL:-arch arm64", "--passL:-arch arm64e"])
    when defined(linux):
      let versionScript =
        repoRoot / "src" / "io_mon" / "hooks" / "linux_preload_versions.map"
      args.add("--passL:-Wl,--version-script=" & versionScript)
    args.add(shimModule)

    # Deliberately do NOT put any reprobuild path on the command line: the only
    # non-stdlib path is io-mon's own src + nim-stackable-hooks. If the shim
    # still pulled a `repro_*` module, the compile would fail here.
    let (output, exitCode) = execCmdEx("nim " & quoteShellCommand(args))
    checkpoint("nim compile output:\n" & output)
    check exitCode == 0
    check fileExists(outPath)

    when defined(macosx) or defined(linux):
      # The interpose-control ABI must be exported under its historical names so
      # the swap from reprobuild's own shim to this one is drop-in.
      when defined(macosx):
        let (syms, symRc) = execCmdEx("nm -gU " & quoteShell(outPath))
      else:
        let (syms, symRc) = execCmdEx("nm -D " & quoteShell(outPath))
      check symRc == 0
      check syms.contains("repro_monitor_shim_init")
      check syms.contains("repro_monitor_shim_version")
      when defined(linux):
        # The hook substrate is linked in, but is no longer exported: the
        # version script keeps it out of the dynamic symbol table, because
        # a monitored program could call it (`stackable_linux_preload_enter_hook`
        # alone mutes the calling thread). The reviewed export list is
        # `tests/linux/test_io_mon_shim_exports_only_reviewed_symbols.nim`.
        check not syms.contains("stackable_linux_")
