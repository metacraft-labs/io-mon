## test_io_mon_named_shim_is_used_as_given.
##
## The monitor that records an action is chosen by the program that starts
## the monitor, and handed over as an argument: `FsSnoopRequest.shimLibrary`
## on the library API, `runFsSnoopCli`'s `shimLibrary` on the command line a
## program mounts. A named shim is used exactly as given: neither
## `REPRO_MONITOR_SHIM_LIB` in the hosting process's environment nor a
## discovered candidate replaces it, and a name that does not exist fails the
## start rather than falling through to another shim. With no name, the
## standalone lookup (`findShimLibrary`, which honours the variable) is kept.
##
## Real files in a temporary directory; `requestedShimLibrary` is the one
## resolver every hosting arm of `startMonitorInner` calls.

import foreign_preload_isolation

import std/[os, tempfiles, unittest]

import io_mon/shim_discovery

suite "a shim named by the starting program is used as given":
  setup:
    let dir = createTempDir("io-mon-named-shim-", "")
    let named = dir / "named.so"
    let fromEnv = dir / "from-env.so"
    writeFile(named, "named\n")
    writeFile(fromEnv, "from the environment\n")
    let saved = getEnv(ShimLibOverrideEnv)
    let hadSaved = existsEnv(ShimLibOverrideEnv)
    putEnv(ShimLibOverrideEnv, fromEnv)
  teardown:
    if hadSaved: putEnv(ShimLibOverrideEnv, saved)
    else: delEnv(ShimLibOverrideEnv)
    removeDir(dir)

  test "the named shim wins over REPRO_MONITOR_SHIM_LIB":
    check requestedShimLibrary(named) == named
    check requestedShimLibrary(named) != fromEnv

  test "a named shim that does not exist fails rather than falling through":
    expect IOError:
      discard requestedShimLibrary(dir / "missing.so")

  test "with no name the standalone lookup is kept":
    check requestedShimLibrary("") == fromEnv
