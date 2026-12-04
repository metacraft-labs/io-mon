## test_io_mon_builds_without_nim_shm_queue — io-mon builds with no
## nim-shm-queue source tree anywhere it would look.
##
## io-mon used nim-shm-queue's `shm_queue/ring` for its DEP-SHM dependency
## ring. io-mon dd13f68 removed that ring (the dependency channel is the
## nim-shm-gset set, docs/contributors/event-transport-and-loss-freedom.md),
## so no io-mon module imports `shm_queue` any more. The dependency outlived
## the import: `scripts/build_shim.sh` still exited 2 with
## "missing nim-shm-queue at …; set SHM_QUEUE_SRC" when the directory was
## absent, so building the shim required a checkout that nothing compiled
## (reprobuild-pm issue
## 2026-11-28-io-mon-still-requires-nim-shm-queue-though-no-io-mon-module-imports-it).
##
## The test builds the shim through the real `scripts/build_shim.sh`, and the
## `io-mon` CLI through `nim c` with the repository's `config.nims`, with
## `SHM_QUEUE_SRC` naming a directory that does not exist. Both must succeed.
## The sibling `../nim-shm-queue` checkout may still be present in a
## workspace, but nothing puts it on a `--path` any more, so a reintroduced
## `import shm_queue/...` fails these compiles too ("cannot open file").
##
## NO MOCKS: the production build script and compiler, private output and
## nimcache directories so a parallel fixture's shim is never replaced.

import foreign_preload_isolation

import std/[os, osproc, strtabs, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

proc buildEnv(work: string): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for key, value in envPairs(): result[key] = value
  # A path that cannot exist: the build must not need nim-shm-queue at all.
  result["SHM_QUEUE_SRC"] = work / "no-nim-shm-queue-here" / "src"
  result["IO_MON_SHIM_OUT_DIR"] = work / "lib"
  result["IO_MON_SHIM_NIMCACHE_DIR"] = work / "nimcache"

proc sharedLibName(): string =
  when defined(macosx): "librepro_monitor_shim.dylib"
  else: "librepro_monitor_shim.so"

suite "io-mon does not require nim-shm-queue":

  test "build_shim.sh builds the shim with SHM_QUEUE_SRC naming no directory":
    let work = createTempDir("io-mon-no-shm-queue-shim-", "")
    defer: removeDir(work)
    let env = buildEnv(work)
    check not dirExists(env["SHM_QUEUE_SRC"])
    let (output, code) = execCmdEx(
      "bash " & quoteShell(repoRoot / "scripts" / "build_shim.sh"),
      env = env, workingDir = repoRoot)
    checkpoint("build_shim.sh output:\n" & output)
    check code == 0
    check not output.contains("missing nim-shm-queue")
    check fileExists(work / "lib" / sharedLibName())

  test "the io-mon CLI builds with SHM_QUEUE_SRC naming no directory":
    let work = createTempDir("io-mon-no-shm-queue-cli-", "")
    defer: removeDir(work)
    let env = buildEnv(work)
    let binary = work / "io-mon"
    let (output, code) = execCmdEx(quoteShellCommand([
      getEnv("NIM", "nim"), "c", "--hints:off", "--warnings:off",
      "--threads:on", "--nimcache:" & (work / "cli-nimcache"),
      "--out:" & binary, repoRoot / "cmd" / "io_mon_snoop.nim"]),
      env = env, workingDir = repoRoot)
    checkpoint("nim c output:\n" & output)
    check code == 0
    check fileExists(binary)
