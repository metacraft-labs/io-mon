## zig as the C compiler of a Nim compile, for the tests that build the shim
## with it.

import std/os

proc testZig*(): string =
  ## The zig the dev shell and the Reprobuild graph provide on x86-64 Linux
  ## (`IO_MON_TEST_ZIG`, `io-mon-test-zig`), or "".
  getEnv("IO_MON_TEST_ZIG", findExe("io-mon-test-zig"))

proc zigCcFlags*(work, zig, target: string): seq[string] =
  ## The Nim flags that compile and link with `zig cc -target <target>`. zig
  ## is one program with a `cc` subcommand, so Nim gets a script that names
  ## it. The script and zig's caches are in `work`, which must exist.
  let driver = work / "zig-cc"
  writeFile(driver, "#!" & findExe("sh") & "\n" &
    "export ZIG_GLOBAL_CACHE_DIR=" & quoteShell(work / "zig-global-cache") &
    "\nexport ZIG_LOCAL_CACHE_DIR=" & quoteShell(work / "zig-local-cache") &
    "\nexec " & quoteShell(zig) & " cc -target " & quoteShell(target) &
    " \"$@\"\n")
  inclFilePermissions(driver, {fpUserExec})
  # zig's linker refuses the shim's `-z initfirst` (linux_preload.nim.cfg).
  @["--cc:clang", "--clang.exe:" & driver, "--clang.linkerexe:" & driver,
    "-d:ioMonLinkerLacksInitFirst"]
