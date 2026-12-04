## test_io_mon_build_shim_tolerates_compiler_byproducts — `build_shim.sh`
## publishes the Linux shim whatever else the compiler writes beside `--out`.
##
## On Linux, `scripts/build_shim.sh` compiles the shim with
## `--out:<out>/.io-mon-publish-<id>/librepro_monitor_shim.so`, moves the
## image into `<out>`, and then removed the staging directory with `rmdir`.
## Some Nim compilers write a by-product next to `--out`: the CodeTracer Nim
## fork before its commit 94c35f7753 (2026-10-02) wrote
## `macro_sourcemap_<out name>.json` there. Under such a compiler the shim was
## already published when `rmdir` failed with "Directory not empty", and
## `set -e` turned that into exit 1. reprobuild's `scripts/build_apps.sh`
## then reported "no usable build was produced", although the shim it needed
## was in place. The script must not fail a consumer's build because that consumer compiles
## with a different Nim (io-mon docs/contributors/building-and-testing.md,
## "What the shim builder publishes").
##
## THE ONE STAND-IN, and why. The compiler that showed the failure is a
## specific historical build of the fork; no pin this repository or its
## consumers read still names it, so a test that required it could not run.
## The test instead puts a `nim` first on PATH that runs the REAL compiler
## (the one this test would otherwise use, by absolute path) with the same
## arguments and, when it succeeds, writes `macro_sourcemap_<out name>.json`
## beside `--out` exactly as that fork did. Everything else is real: the
## production build script, the real compile and link, the real filesystem.
## A negative control compiles the shim with the real compiler alone, so a
## failure the stand-in introduced by itself cannot pass as the defect.

import foreign_preload_isolation

import std/[os, osproc, strtabs, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  shimName = "librepro_monitor_shim.so"
  byproductPrefix = "macro_sourcemap_"

proc realNim(): string =
  ## The compiler this test would use itself, as an absolute path, so the
  ## stand-in cannot find itself through PATH.
  result = findExe(getEnv("NIM", "nim"))
  doAssert result.len > 0, "no nim on PATH"

proc writeByproductNim(binDir: string) =
  ## A `nim` that runs the real compiler, then writes the by-product beside
  ## the `--out:` path the way the pre-94c35f7753 CodeTracer fork did.
  createDir(binDir)
  let script = binDir / "nim"
  writeFile(script, """#!/usr/bin/env bash
set -euo pipefail
""" & quoteShell(realNim()) & """ "$@"
out=""
for arg in "$@"; do
  case "$arg" in
    --out:*|-o:*) out="${arg#*:}" ;;
  esac
done
if [ -n "$out" ]; then
  name="$(basename -- "$out")"
  name="${name%.*}"
  printf '{"schema": 2}\n' >"$(dirname -- "$out")/""" & byproductPrefix &
    """${name}.json"
fi
""")
  setFilePermissions(script, {fpUserRead, fpUserWrite, fpUserExec})

proc buildEnv(work: string; pathPrefix = ""): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for key, value in envPairs(): result[key] = value
  result["IO_MON_SHIM_OUT_DIR"] = work / "lib"
  result["IO_MON_SHIM_NIMCACHE_DIR"] = work / "nimcache"
  # The script runs plain `nim`; pin the variable to what PATH resolves.
  result.del("NIM")
  if pathPrefix.len > 0:
    result["PATH"] = pathPrefix & ":" & getEnv("PATH")

proc runBuildShim(env: StringTableRef): tuple[output: string, exitCode: int] =
  execCmdEx("bash " & quoteShell(repoRoot / "scripts" / "build_shim.sh"),
            env = env, workingDir = repoRoot)

proc outDirEntries(work: string): seq[string] =
  for kind, path in walkDir(work / "lib", relative = true):
    result.add path

suite "build_shim.sh publishes the Linux shim beside compiler by-products":

  test "negative control: the real compiler alone publishes only the shim":
    let work = createTempDir("io-mon-shim-byproduct-control-", "")
    defer: removeDir(work)
    let (output, code) = runBuildShim(buildEnv(work))
    checkpoint("build_shim.sh output:\n" & output)
    check code == 0
    check outDirEntries(work) == @[shimName]

  test "a compiler that writes beside --out does not fail the build":
    let work = createTempDir("io-mon-shim-byproduct-", "")
    defer: removeDir(work)
    let binDir = work / "bin"
    writeByproductNim(binDir)
    let env = buildEnv(work, binDir)
    # Anti-vacuity: the stand-in is what the script will run, and it does
    # write the by-product beside --out.
    let probeOut = work / "probe" / "out.so"
    createDir(probeOut.parentDir)
    let (resolved, _) = execCmdEx("command -v nim", env = env)
    check resolved.strip == binDir / "nim"
    let (probeOutput, probeCode) = execCmdEx(quoteShellCommand([
      binDir / "nim", "--version", "--out:" & probeOut]), env = env)
    checkpoint("stand-in probe:\n" & probeOutput)
    check probeCode == 0
    check fileExists(work / "probe" / (byproductPrefix & "out.json"))

    let (output, code) = runBuildShim(env)
    checkpoint("build_shim.sh output:\n" & output)
    check code == 0
    check not output.contains("Directory not empty")
    check fileExists(work / "lib" / shimName)
    # Published alone: no staging directory and no by-product left in the
    # consumer's output directory.
    let entries = outDirEntries(work)
    checkpoint("output directory: " & entries.join(", "))
    check entries == @[shimName]
