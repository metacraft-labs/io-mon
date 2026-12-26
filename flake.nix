{
  description = "Filesystem and process monitoring library and tools";

  inputs = {
    # Keep the shipped SIP replacements available when a child has an empty PATH.
    stackable-hooks-macos-tools = {
      url = "github:metacraft-labs/stackable-hooks-macos-tools/1ad378d58776ec9b6cc73e1c27b8e53c15676f03";
    };
    nixos-modules.url = "github:metacraft-labs/devops-modules";
    nixpkgs.follows = "nixos-modules/nixpkgs-unstable";
    # The nixpkgs revision whose `go` Reprobuild's stdlib `go` package
    # realizes (`CanonicalNixpkgsRev` in repro_dsl_stdlib/nixpkgs_pin.nim of
    # the Reprobuild that evaluates repro.nim, addf7cf5 since reprobuild
    # bc474ec2). The dev shell takes `go` from it, so `just test` in this
    # shell and `repro test` build the trap-signal gate's cgo host with the
    # same Go derivation. Move it whenever that package changes.
    nixpkgs-repro-go.url = "github:NixOS/nixpkgs/addf7cf5f383a3101ecfba091b98d0a1263dc9b8";
    flake-parts.follows = "nixos-modules/flake-parts";
    git-hooks.follows = "nixos-modules/git-hooks-nix";
    stackable-hooks-src = {
      # Keep release payloads and ordinary CI on the same qualified hook
      # source: captured-output lifetime, initialized injection permits and
      # one preparation per executable page. Match .github/sibling-repos,
      # the ordinary Windows checkout and the committed Repro lock.
      # Bumped 059c549 -> 3af8a4e (2026-10-30, nim-stackable-hooks `agents`):
      # the 32-bit ARM (armhf) raw-syscall substrate this shim's Linux inline
      # trap and syscall(2) owner protocol compile against on `__arm__`.
      # 3af8a4e -> 7533478 (2026-10-30): review fixes of that substrate (ARM
      # body patch writes its target word first; idempotent restore).
      # 7533478 -> c1d55ce (2026-11-01): `platform/linux_image_code_ranges`,
      # the executable-section ranges of a mapped ELF image, so the Linux
      # inline raw-syscall scanner decodes code and never the `.rodata` /
      # `.eh_frame` a BOLT or `-z noseparate-code` executable segment carries
      # (the rustc 1.94.0 jump-table SIGILL).
      # c1d55ce -> c34e325 (2026-11-15): the raw syscall entries are
      # hand-written on x86-64 and 32-bit ARM, so nothing runs between the
      # syscall instruction and the return; a CLONE_VM clone forwarded by
      # this shim's syscall(2) replacement no longer writes into its
      # parent's frame when the library is built at -O0.
      # c34e325 -> 0ada76e (2026-11-25): the Windows on Arm64 backend this
      # shim's ARM64 build injects and audits with (the ARM64 inline hook,
      # the ARM64 entry park and borrowed calls), and the root injector's
      # machine gate: a root no shim of the injecting process can serve,
      # including a hybrid ARM64X image run as x64, is resumed uninjected
      # and reported through `monitoringSkipped` instead of failing the
      # command. Before it, such a root (a native ARM64 child of an x64
      # monitor emulated on Windows on Arm, for one) failed the injection
      # as a setup failure, so the whole monitored command failed instead
      # of running unmonitored with the gap reported.
      # 0ada76e -> ec6b02d (2026-11-25): grandchild propagation applies the
      # same machine gate (`injectShimIntoChildReport` returns
      # `ioUnsupportedMachine`), which this shim's spawn hook now relies on
      # instead of a process-machine check of its own.
      # ec6b02d -> cbcc139 (2026-11-30): the SIP-replacement check
      # canonicalises into a buffer it allocated, so the macOS shim's private
      # heap never frees the C library's `realpath(path, NULL)` result.
      # cbcc139 -> 88de09a (2026-12-05): documentation only; the `agents` tip
      # the workspace's ../nim-stackable-hooks sibling sits on, which the
      # engine refuses when it differs from this pin.
      # 88de09a -> af4cc49 (2026-12-10, `agents`): safe_tls refuses a pthread
      # key outside the inline range.
      url = "github:metacraft-labs/nim-stackable-hooks/af4cc49aec9b72db67fbb394a4e56967834a0bce";
      flake = false;
    };
    shm-gset-src = {
      # Bumped 43a61120 -> 6333cc9 (2026-10-30, `agents`): shard files are backed
      # with storage at creation (`posix_fallocate`), so a full tmpfs fragment
      # directory makes the dependency set unavailable (and the shim fall back to
      # its file transport) instead of killing the monitor root with SIGBUS --
      # the ~1-in-5 cold `repro infra plan` failure measured on rpi2.
      # Bumped 6333cc9 -> 7bc81ad (`agents`): `emitNoGrow`, the
      # async-signal-safe set insert the Linux shim's inline-syscall loss
      # report uses when no armed-loss file can be created.
      # Bumped 7bc81ad -> 803a4fa (2026-11-27, promotion agents-to-dev-2026-11-26):
      # the revision reprobuild v0.2.36 (37a109c4, ci-reprobuild.yml's engine)
      # pins. That engine judges this checkout's ../nim-shm-gset sibling against
      # its own pin and refuses one behind it ("no acceptable source for
      # SHM_GSET_SRC"); 803a4fa adds four reader/flatten/insert fixes.
      # Bumped 803a4fa -> fbb5cf9 (2026-12-02, `agents`): a producer can read
      # a policy control word through its own mapping (`readPolicyWord` on
      # SetProducerT), which the Linux shim uses to read the action's
      # blessing pin from the set its records go into.
      # Bumped fbb5cf9 -> 693906d (2026-12-07, `agents`): an optional chain
      # byte budget in shard0's header, enforced wherever the chain grows,
      # which carries a run's capture budget on the Linux set transport.
      # Bumped 693906d -> d0bef92 (2026-12-07, `agents`): a pool retires a
      # chain that grew on release instead of keeping it idle with all its
      # shards, so one runaway capture is not held resident afterwards.
      # Bumped d0bef92 -> b95bb35 (`agents`): shard linking and chain
      # retirement are serialized under a per-chain lock.
      # Bumped b95bb35 -> f514975 -> b87e0d7 (`agents`): a shard opened by
      # name is accepted only as a regular file and opened without blocking,
      # so a monitored command that puts a FIFO in shard0's place cannot hang
      # its own producer; b87e0d7 follows a symlink to a real shard again.
      url = "github:metacraft-labs/nim-shm-gset/b87e0d78fcf6682099bdb3fe03cbcfb36cddd7e1";
      flake = false;
    };
    cli-spec-src = {
      # The clispec library (the `cli:` description language, its generated
      # parser and help) the `io-mon` binary's command line is declared in
      # (`src/io_mon/cli_description.nim`, `src/io_mon/cli.nim`). A leaf
      # library: it depends on nothing but the standard library. fcd5b30 was
      # the first revision with `clispec/splice` (`cliUnbound`), which the
      # description uses. 6e0b4e7 (2026-11-27, promotion
      # agents-to-dev-2026-11-26) is the revision reprobuild v0.2.36
      # (37a109c4), which mounts the same description, pins: completion,
      # errors and program fixes on top of fcd5b30, without the API change of
      # f1abde5. That engine refuses a ../nim-cli-spec sibling behind its pin.
      # 6e0b4e7 -> 4b25b3f (2026-12-05, `agents`): the revision reprobuild
      # `agents` and the org's pinned repro 0.2.38 (3e219067) use. That
      # engine extracts this repository's repro.nim against the sibling and
      # needs `CliCommandLocations` (f1abde5), so at 6e0b4e7
      # tests/test_dev_shell_repro_shim_compiler.sh could not run.
      # 4b25b3f -> 636f937 (`agents`): completion and program-note changes;
      # the opt-in `clispec/program_note` now imports nim-exec-protocols,
      # which io-mon does not import.
      url = "github:metacraft-labs/nim-cli-spec/636f937563bda303983a6aa939ed63f546c7e9e7";
      flake = false;
    };
  };

  outputs =
    inputs@{ flake-parts, nixos-modules, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        nixos-modules.modules.flake.git-hooks
      ];

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem =
        {
          pkgs,
          config,
          system,
          ...
        }:
        let
          version = builtins.replaceStrings [ "\n" "\r" ] [ "" "" ] (builtins.readFile ./version.txt);
          # git-hooks.nix installs `.pre-commit-config.yaml` and git hooks into
          # `git rev-parse --show-toplevel` of the directory the shell is entered
          # from, so `nix develop /path/to/this-repo` run inside another checkout
          # would plant this repository's hooks there. `ownRepoOnly` runs a snippet
          # only when that toplevel is this repository, recognised by a `flake.nix`
          # identical to the one this shell was evaluated from; anything it cannot
          # establish counts as another repository, so it fails safe.
          # tests/test_dev_shell_writes_nothing_elsewhere.sh
          ownRepoOnly = script: ''
            _own_repo_root="$(${pkgs.git}/bin/git rev-parse --show-toplevel 2>/dev/null || true)"
            if [ -n "$_own_repo_root" ] && [ -f "$_own_repo_root/flake.nix" ] \
              && [ "$(${pkgs.coreutils}/bin/sha256sum "$_own_repo_root/flake.nix" | ${pkgs.coreutils}/bin/cut -d' ' -f1)" \
                = "${builtins.hashFile "sha256" ./flake.nix}" ]; then
            ${script}
            # git-hooks.nix's installer leaves core.hooksPath as the RELATIVE
            # `.git/hooks`, in the config every worktree shares. A linked worktree
            # cannot resolve it (there `.git` is a file), so git silently runs no
            # hooks there. Point it at the common hooks directory instead.
            if [ "$(${pkgs.git}/bin/git config --local --get core.hooksPath 2>/dev/null)" = .git/hooks ]; then
              ${pkgs.git}/bin/git config --local core.hooksPath "$(${pkgs.git}/bin/git rev-parse --path-format=absolute --git-common-dir)/hooks"
            fi
            # The installer moves each Reprobuild hook dispatcher aside to
            # `<hook>.legacy` and puts pre-commit's shim in its slot, so the managed
            # hook (for pre-push, the publication gate) runs only by accident. Put the
            # dispatcher back and chain the shim as `<hook>.repro-local`, which the
            # dispatcher runs: the layout `repro hooks ensure --vcs` produces.
            _hooks="$(${pkgs.git}/bin/git rev-parse --path-format=absolute --git-path hooks 2>/dev/null || true)"
            for _legacy in "$_hooks"/*.legacy; do
              [ -f "$_legacy" ] && grep -q 'reprobuild hook dispatcher' "$_legacy" || continue
              _slot="''${_legacy%.legacy}"
              if [ -f "$_slot" ] && grep -q 'reprobuild hook dispatcher' "$_slot"; then
                rm -f "$_legacy"
              elif [ ! -e "$_slot" ] || grep -Eq '^# File generated by (pre-commit|prek)' "$_slot"; then
                if [ -f "$_slot.repro-local" ] && ! grep -Eq '^# File generated by (pre-commit|prek)' "$_slot.repro-local"; then
                  echo "git-hooks: $_slot.repro-local is your own hook; run 'repro hooks ensure --vcs' to reconcile." >&2
                  continue
                fi
                if [ -e "$_slot" ]; then mv -f "$_slot" "$_slot.repro-local"; fi
                mv -f "$_legacy" "$_slot"
              else
                echo "git-hooks: $_slot is not a pre-commit shim; run 'repro hooks ensure --vcs' to reconcile." >&2
              fi
            done
            unset _hooks _legacy _slot
            fi
            unset _own_repo_root
          '';
          # Nimble 0.20.1 dynamically looks up TLS methods as well as linking
          # OpenSSL. On Darwin its unconstrained lookup finds system LibreSSL,
          # then passes that library's method to OpenSSL 3 and crashes before
          # executing a task. Bind both lookups to the Nix OpenSSL ABI.
          nimble = pkgs.nimble.overrideAttrs (old: {
            nimFlags = (old.nimFlags or [ ]) ++ [ "-d:sslVersion=3" ];
          });
          # On macOS 26 the ASan runtime of nixpkgs' compiler-rt 21.1.8 hangs
          # every instrumented program before main: InitializeShadowMemory ->
          # get_dyld_hdr walks the shared cache with
          # dyld_shared_cache_iterate_text, whose _Block_copy mallocs, and that
          # malloc re-enters AsanInitFromRtl and spins on the init mutex it
          # holds. scripts/run_sanitizer_tests.sh then never runs a test.
          # Upstream LLVM 2e7d07a33725 ("Adopt _dyld_get_dyld_header", first
          # released in 22.1.3) asks dyld for its header instead; this is that
          # change backported to 21.x, minus its lib/tsan/go/buildgo.sh hunk
          # (the Go race runtime, which this CMake build does not produce).
          # Darwin only: on Linux the dev shell's derivation changes only by
          # the flake.nix hash its git-hook guard embeds.
          #
          # The patched runtime must replace the one the stdenv's wrapper
          # links into its resource-root, which is NOT
          # `pkgs.llvmPackages.compiler-rt` (a different derivation), so it is
          # taken from the wrapper's own arguments. Evaluation fails rather
          # than silently shipping the hang if the wrapper stops having
          # exactly one compiler-rt, if the replacement does not take, or once
          # compiler-rt leaves 21.x: at 22.1.3+ the fix is upstream and this
          # whole override should be deleted.
          # tests/test_dev_shell_asan_program_reaches_main.sh
          darwinSanitizerCc = pkgs.stdenv.cc.override (
            old:
            let
              inherit (pkgs) lib;
              crts = builtins.filter (p: lib.hasPrefix "compiler-rt" (p.pname or "")) old.extraPackages;
              crt =
                if builtins.length crts == 1 then
                  builtins.head crts
                else
                  throw "io-mon flake.nix: expected exactly one compiler-rt in stdenv.cc's extraPackages, found ${toString (builtins.length crts)}; re-derive the ASan startup-hang override";
              patched =
                if lib.versions.major crt.version == "21" then
                  crt.overrideAttrs (a: {
                    patches = (a.patches or [ ]) ++ [ ./nix/patches/compiler-rt-21-darwin-dyld-get-dyld-header.patch ];
                  })
                else
                  throw "io-mon flake.nix: stdenv.cc's compiler-rt is ${crt.version}, not 21.x. 22.1.3+ carries the _dyld_get_dyld_header fix upstream: drop darwinSanitizerCc and its patch; otherwise port the patch.";
              extraBuildCommands = builtins.replaceStrings [ "${crt}" ] [ "${patched}" ] old.extraBuildCommands;
            in
            if
              extraBuildCommands == old.extraBuildCommands
              || lib.hasInfix (builtins.unsafeDiscardStringContext "${crt}") extraBuildCommands
            then
              throw "io-mon flake.nix: stdenv.cc's resource-root no longer links ${crt}; re-derive the ASan startup-hang override"
            else
              {
                inherit extraBuildCommands;
                extraPackages = map (p: if p.outPath == crt.outPath then patched else p) old.extraPackages;
              }
          );
          # A C compiler that targets musl, for
          # tests/linux/test_io_mon_linux_shim_refuses_non_glibc.nim. A CROSS
          # compiler (it runs on glibc, targets musl), not pkgsMusl's native
          # one: a musl-hosted gcc cannot start under a glibc LD_PRELOAD, such
          # as a command tracer that re-injects itself into every child. The
          # test only compiles, so the compiler's own host libc is irrelevant.
          muslTestCc =
            if system == "x86_64-linux" then
              "${pkgs.pkgsCross.musl64.stdenv.cc}/bin/x86_64-unknown-linux-musl-gcc"
            else if system == "aarch64-linux" then
              "${pkgs.pkgsCross.aarch64-multiplatform-musl.stdenv.cc}/bin/aarch64-unknown-linux-musl-gcc"
            else
              null;
          # A glibc C compiler for 32-bit ARM (armv7l, hard-float) and the
          # qemu-arm user-mode emulator, for
          # tests/linux/test_io_mon_linux_arm_time64_waits_strip_the_trap_signal.nim,
          # which builds the trap-signal virtualisation for armhf and runs it:
          # its time64 entries exist only there, and the CI hosts are x86-64.
          armhfTestCc =
            if system == "x86_64-linux" then
              "${pkgs.pkgsCross.armv7l-hf-multiplatform.stdenv.cc}/bin/armv7l-unknown-linux-gnueabihf-gcc"
            else
              null;
          qemuArmTest = if system == "x86_64-linux" then "${pkgs.qemu-user}/bin/qemu-arm" else null;
          # zig (its `cc`, which carries an AArch64 musl libc) and the
          # qemu-aarch64 user-mode emulator, for
          # tests/linux/test_io_mon_linux_syscall_front_probe.nim, which builds
          # the shim's hand-written syscall(2) front for AArch64 and runs it:
          # the CI hosts are x86-64. Two more tests there build the whole shim
          # with zig: test_io_mon_shim_needs_only_the_c_runtime.nim and
          # test_io_mon_shim_private_heap.nim. Both tools are already in the
          # dev shell's closure (zig, and qemu-user for qemu-arm).
          zigTest = if system == "x86_64-linux" then "${pkgs.zig}/bin/zig" else null;
          qemuAarch64Test = if system == "x86_64-linux" then "${pkgs.qemu-user}/bin/qemu-aarch64" else null;
          # The dev shell's `cc`/`clang`, and so the sanitizer arm's, is
          # darwinSanitizerCc on Darwin.
          mkDevShell =
            if pkgs.stdenv.isDarwin then
              pkgs.mkShell.override { stdenv = pkgs.overrideCC pkgs.stdenv darwinSanitizerCc; }
            else
              pkgs.mkShell;
        in
        {
          pre-commit.settings.hooks = {
            shellcheck.enable = true;
            nixfmt.enable = true;
            check-license = {
              enable = true;
              name = "Check License File";
              entry = "bash -c 'if [ ! -f LICENSE ] && [ ! -f LICENSE-APACHE ] && [ ! -f LICENSE-MIT ]; then echo \"Error: No license file (LICENSE, LICENSE-APACHE, LICENSE-MIT) found in repository root!\"; exit 1; fi'";
              files = "^$";
              pass_filenames = false;
              always_run = true;
            };
          };

          packages = {
            default = pkgs.stdenv.mkDerivation {
              pname = "io-mon";
              inherit version;
              src = ./.;

              nativeBuildInputs = [
                pkgs.just
                pkgs.nim2
              ];

              STACKABLE_HOOKS_BUILT_TOOLS_DIR =
                if pkgs.stdenv.isDarwin then
                  "${inputs.stackable-hooks-macos-tools.packages.${system}.default}"
                else
                  "";
              STACKABLE_HOOKS_SRC = "${inputs.stackable-hooks-src}/src";
              SHM_GSET_SRC = "${inputs.shm-gset-src}/src";
              CLI_SPEC_SRC = "${inputs.cli-spec-src}/src";

              postPatch = ''
                patchShebangs scripts/build_shim.sh
              '';

              buildPhase = ''
                runHook preBuild
                just build
                runHook postBuild
              '';

              installPhase = ''
                runHook preInstall
                mkdir -p "$out/bin" "$out/lib"
                if [ -f build/bin/io-mon ]; then
                  install -m755 build/bin/io-mon "$out/bin/io-mon"
                fi
                for lib in build/lib/*; do
                  [ -e "$lib" ] || continue
                  install -m755 "$lib" "$out/lib/$(basename "$lib")"
                done
                runHook postInstall
              '';
            };
          }
          // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
            # The entry-loss oracle needs a real 32-bit image, also when the
            # engine runs outside the dev shell. A distinct name avoids
            # shadowing the ordinary 64-bit bash used by its controls.
            io-mon-test-i686-sh = pkgs.runCommand "io-mon-test-i686-sh" { } ''
              mkdir -p "$out/bin"
              ln -s ${pkgs.pkgsi686Linux.bash}/bin/bash "$out/bin/io-mon-test-i686-sh"
            '';
            # The armhf compiler and qemu-arm (see armhfTestCc). Distinct
            # names keep them from shadowing the host `gcc`.
            io-mon-test-armhf-cc = pkgs.runCommand "io-mon-test-armhf-cc" { } ''
              mkdir -p "$out/bin"
              ln -s ${armhfTestCc} "$out/bin/io-mon-test-armhf-cc"
            '';
            io-mon-test-qemu-arm = pkgs.runCommand "io-mon-test-qemu-arm" { } ''
              mkdir -p "$out/bin"
              ln -s ${qemuArmTest} "$out/bin/io-mon-test-qemu-arm"
            '';
            # zig and qemu-aarch64 (see zigTest), under distinct names.
            io-mon-test-zig = pkgs.runCommand "io-mon-test-zig" { } ''
              mkdir -p "$out/bin"
              ln -s ${zigTest} "$out/bin/io-mon-test-zig"
            '';
            io-mon-test-qemu-aarch64 = pkgs.runCommand "io-mon-test-qemu-aarch64" { } ''
              mkdir -p "$out/bin"
              ln -s ${qemuAarch64Test} "$out/bin/io-mon-test-qemu-aarch64"
            '';
          }
          // pkgs.lib.optionalAttrs (system == "x86_64-linux" || system == "aarch64-linux") {
            # A musl C compiler, for the test that the Linux shim refuses a
            # libc other than glibc. A distinct name keeps it from shadowing
            # the glibc `gcc` every other edge compiles with.
            io-mon-test-musl-cc = pkgs.runCommand "io-mon-test-musl-cc" { } ''
              mkdir -p "$out/bin"
              ln -s ${muslTestCc} "$out/bin/io-mon-test-musl-cc"
            '';
          };

          devShells.default = mkDevShell {
            STACKABLE_HOOKS_BUILT_TOOLS_DIR =
              if pkgs.stdenv.isDarwin then
                "${inputs.stackable-hooks-macos-tools.packages.${system}.default}"
              else
                "";
            RELEASE_STACKABLE_HOOKS_SRC = "${inputs.stackable-hooks-src}/src";
            RELEASE_SHM_GSET_SRC = "${inputs.shm-gset-src}/src";
            RELEASE_CLI_SPEC_SRC = "${inputs.cli-spec-src}/src";
            # A dynamically linked 32-bit (i686) shell. glibc's loader refuses a
            # 64-bit LD_PRELOAD object in it ("wrong ELF class: ignored") and
            # runs it anyway, so it is the canonical image the shim cannot
            # enter. tests/linux/test_io_mon_uninjectable_image_entry.nim
            # requires it on x86_64-linux (a missing value fails that test
            # there) and skips on every other system, where it is empty.
            IO_MON_TEST_I686_SH =
              if system == "x86_64-linux" then "${pkgs.pkgsi686Linux.bash}/bin/bash" else "";
            # A musl C compiler. tests/linux/test_io_mon_linux_shim_refuses_non_glibc.nim
            # requires it on x86_64-linux and aarch64-linux (a missing value
            # fails that test there) and skips elsewhere, where it is empty.
            IO_MON_TEST_MUSL_CC = if muslTestCc == null then "" else "${muslTestCc}";
            # An armhf glibc compiler and qemu-arm.
            # tests/linux/test_io_mon_linux_arm_time64_waits_strip_the_trap_signal.nim
            # requires both on x86_64-linux (a missing value fails that test
            # there) and skips elsewhere, where they are empty.
            IO_MON_TEST_ARMHF_CC = if armhfTestCc == null then "" else "${armhfTestCc}";
            IO_MON_TEST_QEMU_ARM = if qemuArmTest == null then "" else "${qemuArmTest}";
            # zig and qemu-aarch64.
            # tests/linux/test_io_mon_linux_syscall_front_probe.nim requires
            # both on x86_64-linux (a missing value fails that test there) and
            # skips elsewhere, where they are empty. zig is required the same
            # way by test_io_mon_shim_needs_only_the_c_runtime.nim and
            # test_io_mon_shim_private_heap.nim.
            IO_MON_TEST_ZIG = if zigTest == null then "" else "${zigTest}";
            IO_MON_TEST_QEMU_AARCH64 = if qemuAarch64Test == null then "" else "${qemuAarch64Test}";
            # Paired workspace editing keeps using siblings. Release scripts
            # explicitly select the immutable inputs exported above.
            shellHook = ''
              ${ownRepoOnly config.pre-commit.installationScript}
              if [ -z "''${STACKABLE_HOOKS_SRC:-}" ]; then
                if [ -d ../nim-stackable-hooks/src ]; then
                  export STACKABLE_HOOKS_SRC="$(cd ../nim-stackable-hooks/src && pwd)"
                else
                  export STACKABLE_HOOKS_SRC="$RELEASE_STACKABLE_HOOKS_SRC"
                fi
              fi
              if [ -z "''${SHM_GSET_SRC:-}" ]; then
                if [ -d ../nim-shm-gset/src ]; then
                  export SHM_GSET_SRC="$(cd ../nim-shm-gset/src && pwd)"
                else
                  export SHM_GSET_SRC="$RELEASE_SHM_GSET_SRC"
                fi
              fi
              if [ -z "''${CLI_SPEC_SRC:-}" ]; then
                if [ -d ../nim-cli-spec/src ]; then
                  export CLI_SPEC_SRC="$(cd ../nim-cli-spec/src && pwd)"
                else
                  export CLI_SPEC_SRC="$RELEASE_CLI_SPEC_SRC"
                fi
              fi
            '';
            # Not `inputsFrom = [ config.pre-commit.devShell ]`: that shell's
            # hook installs the git hooks without `ownRepoOnly` (the guarded
            # install is the first line of `shellHook` above). Its packages are
            # appended to `packages` below.
            packages = [
              pkgs.just
              pkgs.nim2
              nimble
              # The macOS directory-transparency regression starts real Python
              # under the production shim; absence must fail, never skip it.
              pkgs.python3
              pkgs.git
              # `just lint` lists the organisation's private repositories and
              # planning documents through the GitHub API, so that it can
              # refuse any citation of them (scripts/check_private_references.sh).
              pkgs.gh
              pkgs.nixfmt
              pkgs.nodejs
              # tests/linux/test_io_mon_library_load_closure.nim derives its
              # ground truth from `strace -f -e trace=openat`: the loader
              # closure io-mon claims to observe is compared against the one
              # the kernel actually opened. Without strace in the shell that
              # comparison cannot run, and CI failed with "Could not find
              # command: 'strace'" while it passed on developer machines that
              # happened to have it on PATH.
              # The REAL-BUILD COMPLETENESS ORACLE
              # (`just test-realbuild-oracle`, tests/realbuild/run_oracle.sh) —
              # the cardinal-sin gate: it drives real cmake+ninja and cargo
              # builds under the shim and checks io-mon's captured input set
              # against the toolchain's OWN dependency data (`ninja -t deps`,
              # cargo/rustc `--emit=dep-info`) and against `strace -f`.
              #
              # These were left to the AMBIENT environment, and the result was a
              # documented `just` target that could not run from ANY shell:
              # measured, `just test-realbuild-oracle` exited 2 with
              # "missing required tool(s) from the ambient environment: cmake
              # cargo rustc" in io-mon's own devShell AND in a bare workspace
              # shell. The script also pulled ninja in with
              # `nix shell nixpkgs#ninja`, a MUTABLE FLAKE-REGISTRY lookup that
              # resolves against whatever nixpkgs the machine last synced.
              #
              # Pinning them is not merely convenience. The oracle's verdict is
              # a comparison against the toolchain's own dep data, so the
              # toolchain is part of the EXPERIMENT: an unpinned cmake/rustc/
              # ninja means the gate measures a different thing on every
              # machine, and a capture gap could appear or vanish with a
              # compiler bump rather than with an io-mon change.
              pkgs.cmake
              pkgs.ninja
              pkgs.cargo
              pkgs.rustc
            ]
            ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
              # The sanitizer startup probe exercises both GCC's cc and Clang.
              # Keep GCC ahead of Clang's cc alias on the shell's PATH.
              # Darwin already supplies clang through darwinSanitizerCc.
              pkgs.stdenv.cc
              pkgs.clang
              pkgs.strace
              # The cgo hosts of the trap-signal gate
              # (tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim)
              # and of
              # tests/linux/test_io_mon_shim_inline_shared_stack_child_and_sigaltstack.nim:
              # the Go repro.nim's `uses: "go"` realizes (see the
              # nixpkgs-repro-go input).
              inputs.nixpkgs-repro-go.legacyPackages.${system}.go
              pkgs.zig
              pkgs.patchelf
              pkgs.binutils
              pkgs.dpkg
              pkgs.rpm
              # mkfs.btrfs for scripts/ci_provide_btrfs.sh, which gives the CI
              # leg the btrfs that tests/linux/test_io_mon_image_exemption_by_identity.nim's
              # shared-device suite requires there.
              pkgs.btrfs-progs
            ]
            ++ config.pre-commit.settings.enabledPackages
            ++ [ config.pre-commit.settings.package ];
          };
        };
    };
}
