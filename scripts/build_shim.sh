#!/usr/bin/env bash
# Build the io-mon interpose shim shared library.
#
# This is the RELOCATED counterpart of reprobuild's
# scripts/build_apps.sh shim section. It produces a shared library named
# `librepro_monitor_shim.{dylib,so,dll}` — the name is kept BYTE-IDENTICAL
# to reprobuild's historical shim so swapping to it is drop-in: every consumer
# that locates the shim by that filename (including io-mon's own
# `fs_snoop.findShimLibrary`) keeps working unchanged.
#
# The shim's interpose ABI (the exported `repro_monitor_shim_*` /
# `repro_hook_*` / `repro_macos_*` / `ct_linux_preload_*` symbols and, on
# macOS, the `__DATA,__interpose` section) is preserved verbatim from the
# relocation, so the runtime contract is identical to reprobuild's shim.
#
# The shim builds on nim-stackable-hooks. In the repo-managed workspace the
# sibling lives at ../nim-stackable-hooks/src (override with
# $STACKABLE_HOOKS_SRC). io-mon's own sources are on --path:src.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"

# Both the output library dir and the nimcache dir are overridable with
# ABSOLUTE paths so a consumer can build this shim while io-mon's own source
# tree is READ-ONLY (e.g. when io-mon is a Nix flake input / store path, as in
# reprobuild's package build and dev shell). Defaulting nimcache to the
# relative `build/nimcache` would `mkdir`/write inside the read-only source and
# fail with "Permission denied" / "Read-only file system".
out_dir="${IO_MON_SHIM_OUT_DIR:-build/lib}"
nimcache_dir="${IO_MON_SHIM_NIMCACHE_DIR:-build/nimcache}"
mkdir -p "$out_dir" "$nimcache_dir"

stackable_hooks_src="${STACKABLE_HOOKS_SRC:-../nim-stackable-hooks/src}"
if [ ! -d "$stackable_hooks_src" ]; then
  echo "missing nim-stackable-hooks at $stackable_hooks_src; set STACKABLE_HOOKS_SRC" >&2
  exit 2
fi

# The shim's dependency producer publishes into the nim-shm-gset SET transport (io_mon/writer attaches it when
# REPRO_MONITOR_DEP_SHM names a `.shard0` path). Pure std/posix on the insert hot
# path — serialization-free, fork/orc-safe. Sibling at ../nim-shm-gset/src;
# override with $SHM_GSET_SRC when building from a read-only store path.
shm_gset_src="${SHM_GSET_SRC:-../nim-shm-gset/src}"
if [ ! -d "$shm_gset_src" ]; then
  echo "missing nim-shm-gset at $shm_gset_src; set SHM_GSET_SRC" >&2
  exit 2
fi

nim_mode_flags=()
case "${IO_MON_BUILD_MODE:-debug}" in
  debug)
    c_optimisation_level=0
    ;;
  release)
    nim_mode_flags+=("-d:release")
    c_optimisation_level=3
    ;;
  *)
    echo "unsupported IO_MON_BUILD_MODE=${IO_MON_BUILD_MODE}; expected debug or release" >&2
    exit 2
    ;;
esac

# The C compiler's optimisation level and _FORTIFY_SOURCE are stated here,
# for every shim image, because otherwise the compiler wrapper picks them.
#
# nixpkgs' cc-wrapper turns its `fortify`/`fortify3` hardening flags into
# `-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=<n>` placed BEFORE the caller's
# arguments (`hardeningCFlagsBefore` in pkgs/build-support/cc-wrapper/
# add-hardening.sh), and it reads NIX_HARDENING_ENABLE only for the roles a
# stdenv shell activates. A debug build passes Nim no `-O` at all, so the
# same `repro build` produced a shim at -O2 with fortify from a `nix
# develop` shell and at -O0 without either from a plain shell: the -O0 one
# crashed on a nim-stackable-hooks raw-syscall defect the -O2 one hid.
#
#   * debug is -O0. It is the lane that exposes code relying on what the
#     optimiser happens to keep in registers, so it stays unoptimised.
#   * release is -O3, the level Nim's -d:release (--opt:speed) already asks
#     for; it is restated so the level is read here, not from a config file.
#   * _FORTIFY_SOURCE is off in both. It has no effect at -O0, so leaving it
#     to the toolchain in release would make the two lanes call different
#     libc entry points (`__read_chk` for `read`, ...). The non-Nix
#     toolchains the shim is also built with never enabled it. It is set to
#     0 rather than only undefined because Apple's SDK headers define it
#     themselves when it is absent.
#
# The `-O` level is a compiler argument: the wrapper's `-O2` comes before
# ours, and the last `-O` wins. `_FORTIFY_SOURCE` cannot be settled that way,
# because the wrapper appends its `-D_FORTIFY_SOURCE=<n>` AFTER the caller's
# arguments (`hardeningCFlagsAfter`). So `fortify` and `fortify3` are removed
# from every NIX_HARDENING_ENABLE* variable for the shim's compiles, which
# also withdraws the wrapper's `-O2`. The other hardening flags are left as
# the toolchain sets them; they do not change what the code computes.
#
# tests/linux/test_io_mon_shim_optimisation_level_is_stated.nim builds the
# shim with and without the wrapper's fortify hardening and requires the
# same code from both.
nim_c_level_flags=(
  "--passC:-O${c_optimisation_level}"
  "--passC:-U_FORTIFY_SOURCE"
  "--passC:-D_FORTIFY_SOURCE=0"
)
for hardening_var in ${!NIX_HARDENING_ENABLE@}; do
  hardening_kept=()
  for hardening_flag in ${!hardening_var}; do
    case "$hardening_flag" in
      fortify|fortify3) ;;
      *) hardening_kept+=("$hardening_flag") ;;
    esac
  done
  export "$hardening_var=${hardening_kept[*]-}"
done

# The shim runs on threads it does not own, so it must not own a heap per
# thread.
#
# Nim's default allocator keeps one MemRegion PER THREAD, in that thread's
# TLS, and frees a cell by handing it back to the region that allocated it --
# through a pointer into that region (`addToSharedFreeList`). Inside an
# injected library the threads are the HOST's: they start and exit on the
# host's schedule, and when one exits the loader frees its TLS block, region
# included. Every cell that thread allocated into shim-global state now names
# a region that no longer exists, and the first foreign thread to free one of
# them faults.
#
# MEASURED, in powershell.exe hosting a 300-child `nim c`: .NET Framework
# finalizes every remaining SafeHandle on ITS finalizer thread at shutdown,
# including pipe and process handles opened by threadpool threads that
# retired long before. Each `CloseHandle` reached `forgetHandlePath`, which
# freed a path string allocated by one of those dead threads; WER recorded
# the 0xC0000005 inside `addToSharedFreeList__system` in this DLL, every
# time. Under the same monitor the identical compile launched from bash (no
# .NET, no thread churn) never faulted -- which is why it presented as an
# intermittent "compiler crash" for days rather than as what it is.
#
# `-d:useMalloc` replaces the per-thread regions with the process's C heap:
# one heap, owned by the process, alive until the process is. It applies to
# every platform's shim, not just Windows, because the hazard is the
# allocator's design and only the trigger is Windows-specific: a Linux or
# macOS host that frees another thread's cell after that thread exits is
# exposed the same way, and nothing today proves no host does. Each shim
# entry module refuses to compile as a library without the define, so a
# build path that bypasses this script cannot quietly reintroduce it.
nim_shim_alloc_flags=("-d:useMalloc")

# Platform/arch detection must not depend on an external ``uname``.
#
# This script is invoked by reprobuild's scripts/build_apps.sh, which runs both
# directly and as a MONITORED build action under ``repro build``. In the
# monitored case on macOS the engine injects this very shim into every child
# process, and ``$(uname -s)`` has been observed to expand to the EMPTY string
# there: reprobuild's v0.1.3 release failed with
#
#   unsupported platform  for the io-mon shim
#
# -- note the doubled space where the platform name belongs -- roughly three
# minutes after this same script had completed successfully outside the engine
# in the same job. Depending on a forked binary to learn what OS we are on is
# the fragile part; ``$OSTYPE`` and ``$HOSTTYPE`` are bash builtins that need
# no fork, no PATH lookup, and offer nothing for a monitoring shim to
# interpose.
#
# ``uname`` remains the fallback, and an unresolvable platform is a hard error
# rather than a guess -- the ``*)`` arm below is a real "unsupported OS", so
# silently landing there because a subprocess returned nothing would report the
# wrong cause (which is exactly what happened).
io_mon_host_platform() {
  case "${OSTYPE:-}" in
    darwin*) printf 'darwin\n'; return 0 ;;
    linux*) printf 'linux\n'; return 0 ;;
    msys*|cygwin*|win32) printf 'windows\n'; return 0 ;;
  esac
  case "$(uname -s 2>/dev/null || true)" in
    Darwin) printf 'darwin\n'; return 0 ;;
    Linux) printf 'linux\n'; return 0 ;;
    MINGW*|MSYS*|CYGWIN*|Windows_NT) printf 'windows\n'; return 0 ;;
  esac
  return 1
}

io_mon_host_is_arm64() {
  case "${HOSTTYPE:-}${MACHTYPE:-}" in
    *arm64*|*aarch64*) return 0 ;;
  esac
  case "$(uname -m 2>/dev/null || true)" in
    arm64|aarch64) return 0 ;;
  esac
  return 1
}

if ! io_mon_host_platform_name="$(io_mon_host_platform)"; then
  echo "error: cannot determine the host platform for the io-mon shim." >&2
  echo "       \$OSTYPE='${OSTYPE:-}'; 'uname -s' gave '$(uname -s 2>/dev/null || true)'." >&2
  echo "       This is a detection failure, NOT an unsupported OS -- refusing to" >&2
  echo "       report the wrong cause. If this fired under 'repro build', the" >&2
  echo "       action environment is not resolving subprocesses." >&2
  exit 2
fi

case "${io_mon_host_platform_name}" in
  darwin)
    macos_shim_arch_flags=()
    if [ "${IO_MON_TARGET_CPU:-}" != amd64 ] && io_mon_host_is_arm64; then
      macos_shim_arch_flags+=(
        "--passC:-arch arm64"
        "--passC:-arch arm64e"
        "--passL:-arch arm64"
        "--passL:-arch arm64e"
      )
    fi
    nim c \
      ${nim_mode_flags[@]+"${nim_mode_flags[@]}"} \
      ${nim_shim_alloc_flags[@]+"${nim_shim_alloc_flags[@]}"} \
      ${nim_c_level_flags[@]+"${nim_c_level_flags[@]}"} \
      ${macos_shim_arch_flags[@]+"${macos_shim_arch_flags[@]}"} \
      --app:lib \
      --threads:on \
      --path:src \
      --path:"${stackable_hooks_src}" \
      --path:"${shm_gset_src}" \
      --nimcache:"${nimcache_dir}/io-mon-shim-dylib" \
      --out:"${out_dir}/librepro_monitor_shim.dylib" \
      "$@" \
      src/io_mon/shim/macos_interpose.nim
    ;;
  linux)
    # The link template that puts --as-needed ahead of Nim's automatic
    # -lm/-lrt/-ldl/-pthread, and -static-libgcc, are NOT set here: they are
    # in src/io_mon/shim/linux_preload.nim.cfg, which every compile of the
    # shim reads, so a consumer that compiles linux_preload.nim without this
    # script links the same way (that file says why each is needed).
    #
    # The Linux shim is glibc-only (docs/contributors/architecture.md, "glibc
    # only"), so its private heap and its symbol-version script are passed on
    # every Linux build, with no probe of the build host. The shim's C code
    # decides glibc at compile time, from the libc headers the compiler uses:
    # the hook runtime and the private heap stop with an `#error` naming the
    # reason under any other libc, and the runtime always emits
    # `.symver ...,dlsym@@GLIBC_2.34`, which needs the version node the map
    # defines. A host test such as `getconf GNU_LIBC_VERSION` asks a different
    # question; when it failed against a glibc compiler (no `getconf` on a
    # hermetic action PATH), the map was dropped and `ld` stopped on
    # "version node not found for symbol dlsym@@GLIBC_2.34", and the private
    # heap was dropped without a word.
    # Test: tests/linux/test_io_mon_build_shim_needs_no_getconf.nim.
    linux_shim_link_flags=(
      "-d:ioMonGlibcPrivateHeap"
      "--passL:-Wl,--version-script=${here}/src/io_mon/hooks/linux_preload_versions.map"
    )
    # The shim is published without a static symbol table (`.symtab`): it is
    # loaded into every monitored program, and that table names every
    # internal function by address. The dynamic symbol table, which the
    # loader needs, is kept. A test that has to locate an internal function
    # builds a private shim with IO_MON_SHIM_KEEP_SYMBOLS=1
    # (`buildPrivateLinuxShimWithSymbols` in tests/helpers/build_test_shim.nim);
    # nothing ships that way. Checked by
    # tests/linux/test_io_mon_program_cannot_disable_recording.nim.
    if [ "${IO_MON_SHIM_KEEP_SYMBOLS:-0}" != 1 ]; then
      linux_shim_link_flags+=("--passL:-Wl,--strip-all")
    fi
    # Each concurrent constructor owns its compiler cache and publishes only
    # a complete canonical image. Readers of the prior inode remain valid.
    linux_cache_parent="${nimcache_dir}/io-mon-shim-so"
    mkdir -p "$linux_cache_parent"
    linux_build_id="${BASHPID}-${RANDOM}-${RANDOM}"
    linux_private_cache="${linux_cache_parent}/build-${linux_build_id}"
    linux_publish_dir="${out_dir}/.io-mon-publish-${linux_build_id}"
    mkdir "$linux_private_cache" "$linux_publish_dir"
    # Both directories belong to this run alone: the build id is random, so
    # no later run reuses the cache, and the publish directory exists only
    # to stage the image before its atomic rename. Remove them however the
    # run ends; otherwise every build leaves its object files behind and
    # every failed or refused link leaves a staged image in the output
    # directory.
    linux_discard_private_dirs() {
      rm -rf -- "$linux_private_cache" "$linux_publish_dir"
    }
    trap linux_discard_private_dirs EXIT
    # No search path of the linker wrapper's making. The shim is LD_PRELOADed
    # into programs built elsewhere, so its C-runtime dependencies must
    # resolve through the program that loads it, and ANY DT_RUNPATH on it
    # stops that: glibc's loader consults the DT_RPATHs of the requesting
    # object's loaders (the program included) only when the requesting
    # object has no DT_RUNPATH (ld.so(8),
    # https://man7.org/linux/man-pages/man8/ld.so.8.html). A program that
    # finds its own glibc through its DT_RPATH then dies before main with
    # "libm.so.6: cannot open shared object file". A nixpkgs dev shell adds
    # two runpaths to every link: the `ld` wrapper's entry for each `-L`
    # directory, the C runtime's included (NIX_DONT_SET_RPATH=1 stops it),
    # and stdenv's `-rpath $out/lib` in NIX_LDFLAGS, `$out` being the
    # nonexistent `<checkout>/outputs/out` (removed with every NIX_LDFLAGS*
    # variable; the shim's link needs nothing they carry). Both are inert
    # under other toolchains; the check after the link is the guarantee.
    #
    # The wrapper does not read NIX_DONT_SET_RPATH itself. It reads
    # NIX_DONT_SET_RPATH_<suffix>, <suffix> being its target triple with `-`
    # and `.` turned into `_`, and its add-flags.sh copies the unsuffixed
    # value there only for the roles a stdenv shell activates
    # (NIX_BINTOOLS_WRAPPER_TARGET_{BUILD,HOST,TARGET}_<suffix>). A plain
    # shell activates none, nor does a `repro` action launched from one, so
    # there the unsuffixed name alone is ignored and the runpath comes back.
    # Set the suffixed name too, for every wrapper this link can run: each
    # names its own suffix in its script, as the guard
    # NIX_BINTOOLS_WRAPPER_FLAGS_SET_<suffix> (the compiler wrapper sources
    # the linker wrapper's add-flags.sh under that guard, so the compiler's
    # script carries the linker's suffix). A suffix no wrapper of this link
    # reads is harmless, which is why the candidate list may over-approximate.
    linux_link_env=(NIX_DONT_SET_RPATH=1)
    linux_link_drivers=(gcc clang cc ld)
    [ -n "${CC:-}" ] && linux_link_drivers+=("$CC")
    for linux_arg in "$@"; do
      # The compiler and linker executables the caller binds explicitly:
      # `--gcc.exe:gcc`, `--clang.linkerexe:/path/clang`, ...
      case "$linux_arg" in
        --*.exe:*|--*.linkerexe:*) linux_link_drivers+=("${linux_arg#*:}") ;;
      esac
    done
    for linux_driver in "${linux_link_drivers[@]}"; do
      linux_driver_path="$(command -v -- "$linux_driver" 2>/dev/null)" || continue
      [ -f "$linux_driver_path" ] && [ -r "$linux_driver_path" ] || continue
      # Wrappers are bash scripts; skip compiled drivers without scanning them.
      # Bash builtins only: the shim action does not declare grep.
      IFS= read -r linux_line <"$linux_driver_path" || true
      [ "${linux_line:0:2}" = '#!' ] || continue
      while IFS= read -r linux_line || [ -n "$linux_line" ]; do
        if [[ "$linux_line" =~ NIX_BINTOOLS_WRAPPER_FLAGS_SET_([A-Za-z0-9_]+) ]]; then
          linux_link_env+=("NIX_DONT_SET_RPATH_${BASH_REMATCH[1]}=1")
        fi
      done <"$linux_driver_path"
    done
    for linux_ldflags_var in ${!NIX_LDFLAGS@}; do
      linux_link_env=(-u "$linux_ldflags_var" "${linux_link_env[@]}")
    done
    env "${linux_link_env[@]}" \
    nim c \
      ${nim_mode_flags[@]+"${nim_mode_flags[@]}"} \
      ${nim_shim_alloc_flags[@]+"${nim_shim_alloc_flags[@]}"} \
      ${nim_c_level_flags[@]+"${nim_c_level_flags[@]}"} \
      ${linux_shim_link_flags[@]+"${linux_shim_link_flags[@]}"} \
      --app:lib \
      --threads:on \
      --path:src \
      --path:"${stackable_hooks_src}" \
      --path:"${shm_gset_src}" \
      --nimcache:"${linux_private_cache}" \
      --out:"${linux_publish_dir}/librepro_monitor_shim.so" \
      "$@" \
      src/io_mon/shim/linux_preload.nim
    # Refuse to publish a shim that carries a DT_RUNPATH, whatever it names
    # (see above). `readelf` names the tag; when it is missing the check is
    # refused rather than skipped, because a shim with a runpath loads fine
    # into every program built here and fails only in somebody else's.
    if ! command -v readelf >/dev/null 2>&1; then
      echo "build_shim.sh: readelf is not on PATH, so the built shim cannot be checked for a DT_RUNPATH" >&2
      exit 1
    fi
    linux_runpath="$(LC_ALL=C readelf -d -W "${linux_publish_dir}/librepro_monitor_shim.so" |
      sed -n 's/.*(RUNPATH).*Library runpath: \[\(.*\)\]/\1/p')"
    if [ -n "$linux_runpath" ]; then
      echo "build_shim.sh: the built shim carries DT_RUNPATH ${linux_runpath}; a preloaded library must carry none, or programs that find their C runtime through their own DT_RPATH cannot load it. The link must not add one." >&2
      exit 1
    fi
    mv --no-copy -f -- "${linux_publish_dir}/librepro_monitor_shim.so" "${out_dir}/librepro_monitor_shim.so"
    # The image is the only thing published. Whatever else the compiler wrote
    # beside `--out` stays private to this run and goes with the staging
    # directory: some Nim compilers write by-products there (the CodeTracer
    # fork before its 94c35f7753 wrote `macro_sourcemap_<name>.json`), and a
    # consumer that builds with one must still get its shim. An `rmdir` here
    # failed such builds after the shim was already in place.
    rm -rf -- "$linux_publish_dir"
    ;;
  windows)
    # -static-libgcc: the shim is LoadLibraryW'd into arbitrary children by the
    # engine, so it must resolve with no help from the child's DLL search path.
    # Linked dynamically it imports libgcc_s_seh-1.dll, which lives in whichever
    # mingw bin dir built it and is NOT on the PATH the engine composes for a
    # monitored action -- the child then fails with
    #   repro internal io monitor: error: LoadLibraryW in child returned NULL
    # and every monitored action on Windows fails. Static-linking the gcc
    # runtime leaves only KERNEL32 + the api-ms-win-crt-* UCRT stubs, all of
    # which the system resolves unconditionally.
    nim c \
      ${nim_mode_flags[@]+"${nim_mode_flags[@]}"} \
      ${nim_shim_alloc_flags[@]+"${nim_shim_alloc_flags[@]}"} \
      ${nim_c_level_flags[@]+"${nim_c_level_flags[@]}"} \
      --app:lib \
      --threads:on \
      --mm:orc \
      --cc:gcc \
      --passL:"-static-libgcc" \
      --path:src \
      --path:"${stackable_hooks_src}" \
      --path:"${shm_gset_src}" \
      --nimcache:"${nimcache_dir}/io-mon-shim-dll" \
      --out:"${out_dir}/librepro_monitor_shim.dll" \
      "$@" \
      src/io_mon/shim/windows_interpose.nim

    # 32-bit (WOW64) companions.
    #
    # A 64-bit shim cannot be injected into a 32-bit child: LoadLibraryW
    # returns NULL on the machine-type mismatch, the child is left
    # unmonitored, and the action is graded an unmonitored-subtree loss --
    # which costs the whole build its cache publication. 32-bit children are
    # not exotic on Windows: PATH trampolines (scoop shims) and older
    # toolchain binaries (the ezwinports make.exe) are routinely i386.
    #
    # Two artefacts, both found by convention rather than configuration --
    # see the WOW64 section of nim-stackable-hooks'
    # src/stackable_hooks/windows_injector.nim:
    #
    #   librepro_monitor_shim32.dll         the 32-bit shim
    #   stackable_hooks_wow64_probe32.exe   reports the 32-bit kernel32
    #                                       proc addresses the injector
    #                                       cannot resolve for itself,
    #                                       via its exit code
    #
    # Optional: a host with no i686 toolchain still gets a working 64-bit
    # shim, and the injector fails with a specific "32-bit shim is missing,
    # build it with --cpu:i386" message if it ever meets a 32-bit child.
    # Install one with: pacman -S mingw-w64-i686-gcc
    i686_gcc="${IO_MON_I686_GCC:-}"
    if [ -z "${i686_gcc}" ] && command -v i686-w64-mingw32-gcc >/dev/null 2>&1; then
      i686_gcc="$(command -v i686-w64-mingw32-gcc)"
    fi
    if [ -n "${i686_gcc}" ]; then
      # The i686 gcc.exe links its own libgcc_s_dw2-1.dll +
      # libwinpthread-1.dll from its bin dir. nim spawns the compiler with
      # the ambient PATH, so without that directory on it the compiler fails
      # to START -- exit 1 with no diagnostic, which reads as a compile error
      # against whichever .c file happened to be first. Scope the addition to
      # the 32-bit invocations only: on the global PATH it makes the 64-bit
      # build pick up the i686 compiler and fail on a pointer-size assert.
      i686_bin="$(dirname "${i686_gcc}")"
      # A bash PATH is colon-separated, so a Windows-style "D:/..." entry
      # would split at the drive colon into "D" and "/...". Convert to the
      # shell's own path form where cygpath is available (MSYS2 / git-bash).
      if command -v cygpath >/dev/null 2>&1; then
        i686_bin="$(cygpath -u "${i686_bin}")"
      fi
      # --kill-at: 32-bit mingw decorates stdcall exports with the callee's
      # argument-byte count, so `repro_runtime_init` (a stdcall entry taking
      # one pointer) is exported as `repro_runtime_init@4`, while the 64-bit
      # build -- where there is no stdcall to decorate -- exports it plain.
      # Every lookup asks for the undecorated name: the shim resolves its own
      # init to compute the RVA it starts in the child, and the spawn hook
      # passes the literal string to injectShimIntoChild. Both would return
      # NULL against a decorated export, and neither failure is visible from
      # outside -- LoadLibraryW succeeds, the DLL sits in the child with no
      # hooks installed, and the process reports no records at all while the
      # run still grades mcComplete. Stripping the decoration keeps ONE export
      # name across both bitnesses, which is what the injector's naming
      # convention already assumes.
      PATH="${i686_bin}:${PATH}" \
      nim c \
        ${nim_mode_flags[@]+"${nim_mode_flags[@]}"} \
        ${nim_shim_alloc_flags[@]+"${nim_shim_alloc_flags[@]}"} \
        ${nim_c_level_flags[@]+"${nim_c_level_flags[@]}"} \
        --app:lib \
        --threads:on \
        --mm:orc \
        --cpu:i386 \
        --cc:gcc \
        --gcc.exe:"${i686_gcc}" \
        --gcc.linkerexe:"${i686_gcc}" \
        --passL:"-static-libgcc" \
        --passL:"-Wl,--kill-at" \
        --path:src \
        --path:"${stackable_hooks_src}" \
        --path:"${shm_gset_src}" \
        --nimcache:"${nimcache_dir}/io-mon-shim-dll32" \
        --out:"${out_dir}/librepro_monitor_shim32.dll" \
        src/io_mon/shim/windows_interpose.nim

      PATH="${i686_bin}:${PATH}" \
      nim c \
        --app:console \
        --cpu:i386 \
        --cc:gcc \
        --gcc.exe:"${i686_gcc}" \
        --gcc.linkerexe:"${i686_gcc}" \
        --passL:"-static-libgcc" \
        --nimcache:"${nimcache_dir}/wow64-probe32" \
        --out:"${out_dir}/stackable_hooks_wow64_probe32.exe" \
        "${stackable_hooks_src}/stackable_hooks/tools/wow64_proc_probe.nim"

      echo "built 32-bit WOW64 shim + probe into ${out_dir}"

      # The 64-bit injection helper. Built here, in the 32-bit block, because
      # its only caller is the 32-bit shim: a WOW64 process cannot inject
      # into a 64-bit child itself (its VirtualAllocEx / CreateRemoteThread
      # go through the WOW64 thunk layer, which does not reach a 64-bit
      # address space), so it delegates the whole operation. Without a
      # 32-bit shim there is nothing to delegate, hence nothing to build.
      #
      # Compiled 64-bit, i.e. with the DEFAULT toolchain and no i686 PATH.
      nim c \
        --app:console \
        --passL:"-static-libgcc" \
        --nimcache:"${nimcache_dir}/inject-helper64" \
        --out:"${out_dir}/stackable_hooks_inject64.exe" \
        "${stackable_hooks_src}/stackable_hooks/tools/inject_helper.nim"

      echo "built 64-bit injection helper into ${out_dir}"
    else
      echo "note: no i686 toolchain found (set IO_MON_I686_GCC or install" \
        "mingw-w64-i686-gcc); 32-bit children will not be injectable" >&2
    fi
    ;;
  *)
    # Reachable only for a platform we genuinely do not support: detection
    # itself already failed hard above, so this can no longer be reached by a
    # subprocess returning nothing.
    echo "unsupported platform ${io_mon_host_platform_name} for the io-mon shim" >&2
    exit 2
    ;;
esac

echo "built io-mon shim into ${out_dir}"
