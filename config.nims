import std/os

switch("path", "src")
switch("path", getEnv("STACKABLE_HOOKS_SRC", "../nim-stackable-hooks/src"))
switch("path", "tests/helpers")

# The SET transport (metacraft-labs/nim-shm-gset, a shared-memory grow-only set
# that deduplicates at the source) is the PRIMARY Linux dependency channel. It
# replaced the shared-memory dependency ring as the producer→consumer fast path, and the
# per-process dependency-fragment files that preceded both are gone. In
# this `repro`-managed workspace the sibling lives at ../nim-shm-gset/src; a
# consumer building io-mon from a read-only store path (Nix flake input)
# overrides that with $SHM_GSET_SRC — mirrors how scripts/build_shim.sh resolves
# STACKABLE_HOOKS_SRC. The path is added even when the dir is absent so a clear
# "cannot open file" surfaces rather than a silent wrong build.
#
# io-mon does not use nim-shm-queue: the shared-memory dependency ring that imported
# `shm_queue/ring` was removed in io-mon dd13f68, and nothing puts that library
# on the path (tests/posix/test_io_mon_builds_without_nim_shm_queue.nim).
let shmGSetSrc = getEnv("SHM_GSET_SRC", "../nim-shm-gset/src")
switch("path", shmGSetSrc)

# The command line of the `io-mon` binary (`io_mon/cli`) is described in
# clispec (metacraft-labs/nim-cli-spec, a leaf library that depends on nothing
# but the standard library, so io-mon's one-way dependency rule holds: io-mon
# depends on neither reprobuild nor codetracer). Same sibling-checkout /
# $CLI_SPEC_SRC override discipline as $SHM_GSET_SRC above. The library API
# (`import io_mon`) does not import it; only `io_mon/cli` and the binary do.
let cliSpecSrc = getEnv("CLI_SPEC_SRC", "../nim-cli-spec/src")
switch("path", cliSpecSrc)

## Worktree-local nimcache: every Nim compile inside this checkout keeps its
## intermediate files (its nimcache) INSIDE this checkout.
##
## WHY.  Nim's default nimcache is `$XDG_CACHE_HOME/nim/<project>_d` (`_r` for
## -d:release; `%USERPROFILE%\nimcache\<project>_d` on Windows).  It is keyed by
## the project NAME only, and the generated file names inside it do not depend
## on the checkout path either.  So two worktrees or clones of this repository
## that build the same project at the same time write, compile and link each
## other's intermediate files.  Measured on 2026-09-26 in a sibling repository:
## ten concurrent builds of two worktrees that differed in a few places gave
## four correct binaries, two that exited 0 with the OTHER worktree's code
## linked in (one of them a mix of both), two compile failures on
## half-rewritten generated C and two link failures.
##
## WHAT.  `<checkout>/.nimcache/<directory of the main module, relative to the
## checkout>/<module name><suffix>`, where the suffix is Nim's own: `_check`
## for `nim check`, `_r` for -d:release or -d:danger, `_d` otherwise.  The
## directory is part of the key, so same-named modules in different directories
## no longer share a cache either.  Only the intermediates move; build outputs
## stay where they were.  An explicit `--nimcache:` on the command line still
## wins, because Nim applies the command line again after the config files.
## `nim js` and project-less invocations are left alone.
##
## HOW IT IS PICKED UP.  Nim runs the `config.nims` of every PARENT directory of
## the compiled module, outermost first, then the one in the module's own
## directory.  So this file applies to every compile under this checkout,
## `just`, `nimble`, CI and a bare `nim c` alike, whatever the working directory.
## `--skipParentCfg` switches it off for modules below the checkout root, so a
## recipe that passes that flag must name its own checkout-local `--nimcache:`.
## Nothing in this repository passes `--skipParentCfg` today; tests that compile
## helpers with an explicit `--nimcache:` keep their own directories.
## `tests/portable/test_nimcache_is_worktree_local.nim` checks the layout, and fails if the
## config is bypassed; its `--skipParentCfg` negative control proves the probe
## can see a shared cache at all.
##
## WINDOWS.  Nim turns the `/` below into `\` on a Windows host.  The layout adds
## `\.nimcache\<module dir>\<module>_d\` in front of Nim's own object file names,
## so keep the checkout root short (about 80 characters) to stay inside MAX_PATH.
block worktreeLocalNimcache:
  var project = projectName()
  if project.len > 4 and project[^4 .. ^1] == ".nim":
    project = project[0 ..< ^4]
  # No project (`nim dump` with no file): nothing to place.  The JS backend
  # has its own convention (a cache next to its output).  `nim e` never
  # generates C, so it never creates the directory.
  if project.len == 0 or getCommand() == "js":
    break worktreeLocalNimcache

  # Plain "/" joins, NOT std/os `/`: NimScript's `/` follows the TARGET OS,
  # so a `--os:windows` cross-compile on a POSIX host would get backslashes.
  let root = thisDir()
  let projDir = projectDir()
  var rel = ""
  if projDir.len >= root.len and projDir[0 ..< root.len] == root:
    rel = projDir[root.len .. ^1]
  else:
    # Cannot happen for a project Nim found this file for (this file is read
    # because it sits in a parent of the project directory).  Stay inside
    # the checkout and stay unique anyway.
    rel = "_outside/"
    for c in projDir:
      rel.add(if c in {'/', '\\', ':'}: '_' else: c)
  while rel.len > 0 and rel[0] in {'/', '\\'}:
    rel = rel[1 .. ^1]

  let suffix =
    if getCommand() == "check": "_check"
    elif defined(release) or defined(danger): "_r"
    else: "_d"
  var cacheDir = root & "/.nimcache"
  if rel.len > 0:
    cacheDir.add("/" & rel)
  switch("nimcache", cacheDir & "/" & project & suffix)

## 32-bit ARM: 64-bit atomics (`__atomic_*_8` on the shared-memory headers of
## nim-shm-gset) compile to out-of-line libatomic calls with
## GCC's ARMv6 baseline, which is what Raspberry Pi OS's native `gcc` targets;
## without the library every native link of the shim, the CLI or a test ends
## in `undefined reference to __atomic_load_8`. clang -march=armv7-a inlines
## them and the library is then merely unused. Measured on rpi2, 2026-10-30.
when defined(linux) and defined(arm):
  switch("passL", "-latomic")

# Linux launchers (the `io-mon` CLI, and every test program that is one) carry
# a GNU build-id, so a launcher's settings name them by it (see
# src/io_mon/shim/linux_preload.nim.cfg, which does the same for the shim).
when defined(linux):
  switch("passL", "-Wl,--build-id")
