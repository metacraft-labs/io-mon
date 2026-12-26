# Standard Justfile for io-mon

stackable_hooks_src := env_var_or_default("STACKABLE_HOOKS_SRC", "../nim-stackable-hooks/src")
build_mode          := env_var_or_default("IO_MON_BUILD_MODE", "debug")

# Default target: build all components
build: build-shim build-snoop

# Build the injected shim shared library
build-shim:
    IO_MON_BUILD_MODE={{quote(build_mode)}} STACKABLE_HOOKS_SRC={{quote(stackable_hooks_src)}} scripts/build_shim.sh

# Build the standalone io-mon CLI
build-snoop:
    nim c {{quote("--path:" + stackable_hooks_src)}} --path:src --threads:on --out:build/bin/io-mon cmd/io_mon_snoop.nim

# Run the test suite
test:
    nim e scripts/run_tests.nims

# Real-build completeness oracle — fast fixtures + class-(a) gate by
# default. `just test-realbuild-oracle --full` adds the B/C/D differentials
# (toolchain dep data, `strace -f`, the SIGKILL battery); CI runs `--full` on
# the Linux Nix leg of ci.yml's Test job.
#
# Needs io-mon's OWN devShell: the real builds it drives use cc, cmake, ninja,
# cargo, rustc (+ strace for --full), and those are pinned in this repo's
# flake.nix, not in the workspace shell. Run it as
#   nix develop <io-mon> -c just test-realbuild-oracle
# From a shell without them the script aborts naming the missing tool, so an
# environment gap can never be misread as an io-mon capture gap.
test-realbuild-oracle tier="--fast":
    tests/realbuild/run_oracle.sh {{tier}}

# Run portable tests only. A developer convenience: `test` (which CI runs)
# runs every directory this selects, so CI covers it.
# ci-test-audit: covered-by test
test-portable:
    nim e -d:ioMonPortableTests scripts/run_tests.nims

# Run platform tests only. A developer convenience: `test` (which CI runs)
# runs every directory this selects, so CI covers it.
# ci-test-audit: covered-by test
test-platform:
    nim e -d:ioMonPlatformTests scripts/run_tests.nims

# Grade the foreign-preload isolation against agent-harbor's REAL
# command-trace shim (tests/linux/test_io_mon_foreign_preload_isolation.nim,
# built with -d:ioMonRealAgentHarborShim). Linux only. Run it in an
# agent-harbor session, or with IO_MON_TEST_AGENT_HARBOR_SHIM naming the shim's
# file; without one it fails. CI hosts have no agent-harbor, so no workflow
# runs it (docs/contributors/building-and-testing.md, manual-only recipes).
# ci-test-audit: manual-only (needs agent-harbor's command-trace shim, which CI hosts lack)
test-real-agent-harbor-shim:
    nim c -r --path:tests/helpers -d:ioMonRealAgentHarborShim --out:build/manual/test_io_mon_foreign_preload_isolation_real_shim tests/linux/test_io_mon_foreign_preload_isolation.nim

# Lint all files
lint: lint-nix lint-private-references

# Format all files
format: format-nix

# Internal lint recipes
lint-nix:
    nixfmt --check flake.nix

# io-mon is public: no file may cite a private planning repository, its
# specifications, plans or issues. State the reason in place instead.
lint-private-references:
    bash scripts/check_private_references.sh

# Internal format recipes
format-nix:
    nixfmt flake.nix

# Short aliases
alias t := test
alias fmt := format

# Dev-shell properties: entering the shell from another git repository writes
# nothing there, the shell's `nimble` runs a package task instead of crashing
# in its TLS setup (Darwin), and an ASan+UBSan program built by the shell's
# compiler reaches main (the compiler-rt startup hang on macOS 26). All run
# `nix develop`, so they are not part of the in-shell test recipes.
test-dev-shell:
    bash tests/test_dev_shell_writes_nothing_elsewhere.sh
    bash tests/test_dev_shell_nimble_runs_tasks.sh
    bash tests/test_dev_shell_asan_program_reaches_main.sh
    bash tests/test_downstream_lane_substitutes_io_mon.sh

# The downstream lane: build and test one of io-mon's consumers
# (.github/downstream-consumers: reprobuild, codetracer) against this commit.
# Needs the consumer checked out beside this one (../<consumer>), committed
# work in both, and nix. See docs/contributors/building-and-testing.md.
test-downstream consumer:
    bash scripts/downstream_lane.sh {{consumer}}

# Linux recipe/compiler integration, using the Reprobuild on PATH (or the
# source-built CLI selected by IO_MON_TEST_REPRO). CI supplies its pinned CLI.
test-repro-shim-compiler:
    bash tests/test_dev_shell_repro_shim_compiler.sh

# Documentation-site recipes (delegating to docs/site)
dev-docs *args:
    just -f docs/site/Justfile --working-directory docs/site dev-docs {{args}}

build-docs:
    just -f docs/site/Justfile --working-directory docs/site build

serve-docs:
    just -f docs/site/Justfile --working-directory docs/site serve-docs

open-docs *args:
    just -f docs/site/Justfile --working-directory docs/site open-docs {{args}}

# The docs site builds only from its committed flake lock, as the Pages
# workflow builds it. Runs `nix develop` itself, so run it outside the dev shell.
test-docs-site:
    python3 tests/test_docs_site_flake_is_locked.py --build

# Compile the CI engine's real reader (the fleet Reprobuild pin) against the
# shipping lock. Needs adjacent metacraft-github-actions (pins/reprobuild.json)
# and Reprobuild Git checkouts, the latter containing the pinned revision.
test-ci-engine-lock:
    python3 tests/test_ci_engine_reads_committed_lock.py

# The check-license pre-commit hook, exactly as the flake generates it, runs
# and fails on a repository with no LICENSE (and passes with one). Evaluates
# the flake with `nix` (nothing is built); needs prek or pre-commit on PATH.
test-check-license-hook:
    python3 tests/test_check_license_hook_fires.py
