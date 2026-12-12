## test_io_mon_inline_patch_predicate — toolchain-exclusion precedence regression pin.
##
## Locks in the CORRECTED precedence order between the
## `isSystemRuntimeMappingPath` / `isMonitorShimMappingPath` exclusions
## and the executable-mapping short-circuit inside
## `shouldPatchInlineSyscallMapping`.
##
## Pre-fix, the executable short-circuit ran BEFORE the system-runtime
## exclusion. When a monitored subtree's top-of-tree exec was a
## nix-store toolchain binary (e.g. `/nix/store/…-gcc-14.3.0/…/cc1`),
## the executable short-circuit patched cc1's `.text` even though
## `isSystemRuntimeMappingPath` classified `/nix/store/` as toolchain
## runtime. Cc1's `init_emit_regs` contained a byte sequence the
## conservative `looksLikeLinuxX8664Syscall` predicate false-positived
## on (`0F 05 XX` with `XX != 0x00` at a non-instruction boundary);
## INT3 replacement mid-instruction crashed the FIRST meson
## `sanitycheckc.c` compile with `internal compiler error: Segmentation
## fault` at `init_emit_regs()` (SEGV_MAPERR, si_addr=0x3a0).
##
## After the order swap: the system-runtime / monitor-shim
## exclusions take precedence over the executable short-circuit. A
## nix-store toolchain executable is now correctly excluded from
## inline-syscall INT3 patching.
##
## The user-app inline-syscall regression pin
## (`test_io_mon_linux_inline_asm_exit_group.nim`) still passes: its
## probe lives under `/tmp/`, outside every `isSystemRuntimeMappingPath`
## prefix, so its executable IS still patched.

import foreign_preload_isolation

import std/[unittest]

import io_mon/hooks/linux_mapping_policy
import stackable_hooks/platform/linux_raw_syscalls

# No mocks or link-only stubs: test the production mapping policy directly.
# The runtime imports this same module; libc interposition stays in its own
# integration tests so the outer build monitor can observe this test normally.

proc mapping(path: string; writable = false; privateMapping = true;
             readable = true; executable = true;
             start = 0x1000'u; stop = 0x2000'u;
             device = "fd:01"; inode = 0'u64): LinuxExecutableMapping =
  LinuxExecutableMapping(
    path: path,
    start: start,
    stop: stop,
    readable: readable,
    writable: writable,
    executable: executable,
    privateMapping: privateMapping,
    device: device,
    inode: inode,
  )

# The cases below test the path policy, so no running image is identified:
# exactly what the scan sees when `ownImageOf` finds no mapping.
const noOwn = OwnImage()

suite "inline-syscall patch predicate precedence":

  test "isSystemRuntimeMappingPath classifies the documented prefixes":
    check isSystemRuntimeMappingPath("/lib/x86_64-linux-gnu/libc.so.6")
    check isSystemRuntimeMappingPath("/lib64/ld-linux-x86-64.so.2")
    check isSystemRuntimeMappingPath("/usr/lib/libpthread.so.0")
    check isSystemRuntimeMappingPath("/usr/lib64/libstdc++.so.6")
    check isSystemRuntimeMappingPath(
      "/nix/store/kzq78n13l8w24jn8bx4djj79k5j717f1-gcc-14.3.0" &
      "/libexec/gcc/x86_64-unknown-linux-gnu/14.3.0/cc1")
    # Not-covered prefixes:
    check not isSystemRuntimeMappingPath("/opt/repro/reprobuild/build/lib/foo.so")
    check not isSystemRuntimeMappingPath("/tmp/probe/user_app")
    check not isSystemRuntimeMappingPath("/home/user/project/main")

  test "source-built dynamic runtimes are excluded outside system prefixes":
    let sourceGlibc = "/home/user/reprobuild/recipes/packages/source/glibc" &
      "/.repro/output/install/usr/lib"
    check isSystemRuntimeMappingPath(sourceGlibc & "/libc.so.6")
    check isSystemRuntimeMappingPath(
      sourceGlibc & "/ld-linux-x86-64.so.2")
    for runtime in ["libdl.so.2", "libm.so.6", "libpthread.so.0", "librt.so.1"]:
      check isSystemRuntimeMappingPath(sourceGlibc & "/" & runtime)
    check isSystemRuntimeMappingPath(
      "/home/user/musl/output/lib/ld-musl-x86_64.so.1")
    check not isSystemRuntimeMappingPath(sourceGlibc & "/libuser.so.1")

  test "isMonitorShimMappingPath recognises the canonical shim filename":
    check isMonitorShimMappingPath(
      "/opt/repro/reprobuild/build/lib/librepro_monitor_shim.so")
    check isMonitorShimMappingPath(
      "/opt/repro/reprobuild/build/lib/librepro_monitor_shim.so (deleted)")
    check isMonitorShimMappingPath("/tmp/librepro_monitor_shim.debug")
    # Non-canonical variants do not match the NAME test. A renamed shim is
    # excluded by the address test instead (`OwnImage`, the suite below):
    check not isMonitorShimMappingPath(
      "/opt/repro/reprobuild/build/lib/shim.so")
    check not isMonitorShimMappingPath(
      "/opt/repro/reprobuild/build/lib/librepro_monitor.so")
    check not isMonitorShimMappingPath(
      "/opt/repro/reprobuild/build/lib/librepro_shim.so")

  test "nix-store toolchain executable is EXCLUDED even when it " &
       "matches executablePath":
    ## The core regression pin. A toolchain binary at a `/nix/store/`
    ## path was, before the order swap, patched via the executable short-circuit,
    ## crashing cc1 at `init_emit_regs`. After the order swap, the
    ## system-runtime exclusion wins.
    let cc1 = "/nix/store/kzq78n13l8w24jn8bx4djj79k5j717f1-gcc-14.3.0" &
      "/libexec/gcc/x86_64-unknown-linux-gnu/14.3.0/cc1"
    let m = mapping(cc1)
    check not shouldPatchInlineSyscallMapping(m, executablePath = cc1, own = noOwn)

  test "shim's own mapping is EXCLUDED regardless of executablePath":
    let shim = "/opt/repro/reprobuild/build/lib/librepro_monitor_shim.so"
    check not shouldPatchInlineSyscallMapping(
      mapping(shim),
      executablePath = "/opt/repro/reprobuild/build/bin/repro", own = noOwn)

  test "user-app executable outside system-runtime prefixes IS patched":
    ## The inline-asm exit_group pin lives under `/tmp/`.
    ## Its patching MUST still happen after the order swap so
    ## the shim can still catch that class of inline syscalls.
    let userApp = "/tmp/probe_dir/inline_asm_exit_group"
    check shouldPatchInlineSyscallMapping(mapping(userApp),
      executablePath = userApp, own = noOwn)

  test "arbitrary user-owned .so (not shim, not system runtime) IS patched":
    let libFoo = "/opt/repro/reprobuild/build/lib/libfoo.so"
    check shouldPatchInlineSyscallMapping(mapping(libFoo),
      executablePath = "/opt/repro/reprobuild/build/bin/repro", own = noOwn)

  test "system-runtime .so is EXCLUDED":
    let libc = "/nix/store/xx7cm72qy2c0643cm1ipngd87aqwkcdp-glibc-2.40-66" &
      "/lib/libc.so.6"
    check not shouldPatchInlineSyscallMapping(mapping(libc),
      executablePath = "/opt/repro/reprobuild/build/bin/repro", own = noOwn)

  test "source-built glibc runtime is EXCLUDED":
    let sourceGlibc = "/home/user/reprobuild/recipes/packages/source/glibc" &
      "/.repro/output/install/usr/lib/libc.so.6"
    check not shouldPatchInlineSyscallMapping(mapping(sourceGlibc),
      executablePath = "/opt/repro/reprobuild/build/bin/repro", own = noOwn)

  test "writable / shared / anonymous mappings are always EXCLUDED":
    let userApp = "/tmp/probe_dir/foo"
    check not shouldPatchInlineSyscallMapping(
      mapping(userApp, writable = true), executablePath = userApp, own = noOwn)
    check not shouldPatchInlineSyscallMapping(
      mapping(userApp, privateMapping = false), executablePath = userApp, own = noOwn)
    check not shouldPatchInlineSyscallMapping(
      mapping("[heap]"), executablePath = userApp, own = noOwn)
    check not shouldPatchInlineSyscallMapping(
      mapping(""), executablePath = userApp, own = noOwn)

suite "the raw syscalls of excluded images, once the process has a site":
  ## An image the program scan excludes by its directory (a runtime under
  ## `/nix/store`, `/lib` or `/usr/lib`) can issue a raw `rt_sigaction` or
  ## `rt_sigprocmask` that takes the trap signal away from every patched
  ## site, so `shouldTrapExcludedImageMapping` selects it for the pass that
  ## patches such images' raw syscalls. The C runtime, the loader and the
  ## shim stay unpatched: the shim's own interposers reach the kernel
  ## through them. `tests/linux/test_io_mon_linux_excluded_image_signal_calls.nim`
  ## drives the real shim; these cases pin the selection.
  let exe = "/opt/app/bin/app"

  test "a runtime excluded by its directory is selected":
    for path in ["/nix/store/aaaa-go-1.25/lib/libgo-runtime.so",
                 "/usr/lib/x86_64-linux-gnu/libclang_rt.asan.so",
                 "/lib/libfoo.so.1", "/usr/lib64/libbar.so"]:
      let m = mapping(path)
      check not shouldPatchInlineSyscallMapping(m, exe, noOwn)
      check shouldTrapExcludedImageMapping(m, exe, noOwn)

  test "a store executable is selected, as cc1 is excluded from the program scan":
    let cc1 = "/nix/store/aaaa-gcc-14.3.0/libexec/gcc/x86_64/14.3.0/cc1"
    check shouldTrapExcludedImageMapping(mapping(cc1), cc1, noOwn)

  test "an executable mapping that is neither the executable nor a .so is selected":
    check shouldTrapExcludedImageMapping(mapping("/opt/app/plugin.bundle"),
                                         exe, noOwn)

  test "the C runtime and the loader are never selected, wherever they are":
    for path in ["/nix/store/aaaa-glibc-2.40/lib/libc.so.6",
                 "/usr/lib/x86_64-linux-gnu/libc.so.6",
                 "/lib64/ld-linux-x86-64.so.2",
                 "/nix/store/aaaa-glibc-2.40/lib/libpthread.so.0",
                 "/usr/lib/libnss_files.so.2", "/opt/glibc/lib/librt.so.1"]:
      check isLibcRuntimeMappingPath(path)
      check not shouldTrapExcludedImageMapping(mapping(path), exe, noOwn)
    check not isLibcRuntimeMappingPath("/nix/store/aaaa-go/lib/libgo.so")

  test "a monitor shim is never selected, by name or by address":
    check not shouldTrapExcludedImageMapping(
      mapping("/nix/store/aaaa-io-mon/lib/librepro_monitor_shim.so"), exe,
      noOwn)
    let renamed = mapping("/nix/store/aaaa-x/lib/renamed.so",
                          start = 0x7f0000001000'u, stop = 0x7f0000080000'u,
                          inode = 9)
    let own = ownImageOf([renamed], 0x7f0000002000'u)
    check shouldTrapExcludedImageMapping(renamed, exe, noOwn)
    check not shouldTrapExcludedImageMapping(renamed, exe, own)

  test "a mapping the program scan patches is not selected twice":
    check not shouldTrapExcludedImageMapping(mapping("/opt/app/lib/libfoo.so"),
                                             exe, noOwn)
    check not shouldTrapExcludedImageMapping(mapping(exe), exe, noOwn)

  test "writable, shared, anonymous and non-code mappings are never selected":
    let store = "/nix/store/aaaa-go/lib/libgo.so"
    check not shouldTrapExcludedImageMapping(mapping(store, writable = true),
                                             exe, noOwn)
    check not shouldTrapExcludedImageMapping(
      mapping(store, privateMapping = false), exe, noOwn)
    check not shouldTrapExcludedImageMapping(mapping(""), exe, noOwn)
    check not shouldTrapExcludedImageMapping(mapping("[vdso]"), exe, noOwn)
    check not shouldTrapExcludedImageMapping(
      mapping(store, executable = false), exe, noOwn)

suite "the running image is excluded by address, not by file name":
  ## The shim used to recognise its own mapping by file name, so a copy of the
  ## shim under any other file name patched its own raw-syscall sites and died
  ## of SIGTRAP.
  ## `tests/linux/test_io_mon_shim_renamed_copy_runs.nim` drives the real
  ## shim; these cases pin the policy that decides it.
  let renamed = "/tmp/x/other-name.so"
  let shimText = mapping(renamed, start = 0x7f0000001000'u,
                         stop = 0x7f0000080000'u, inode = 4242)
  let shimOtherText = mapping(renamed, start = 0x7f0000100000'u,
                              stop = 0x7f0000110000'u, inode = 4242)
  let libFoo = mapping("/opt/app/lib/libfoo.so", start = 0x7f0000200000'u,
                       stop = 0x7f0000210000'u, inode = 77)
  let mappings = [libFoo, shimText, shimOtherText]
  let handler = 0x7f0000002345'u
  let exe = "/opt/app/bin/app"

  test "ownImageOf finds the mapping that contains the address":
    let own = ownImageOf(mappings, handler)
    check own.known
    check own.start == shimText.start
    check own.stop == shimText.stop
    check own.inode == 4242
    check not ownImageOf(mappings, 0x10'u).known
    check not ownImageOf(mappings, 0'u).known
    # `stop` is exclusive, as in /proc/self/maps.
    check not ownImageOf([shimText], shimText.stop).known

  test "a renamed shim is not patched, though the name test misses it":
    let own = ownImageOf(mappings, handler)
    check not isMonitorShimMappingPath(renamed)
    check shouldPatchInlineSyscallMapping(shimText, exe, own = noOwn)
    check not shouldPatchInlineSyscallMapping(shimText, exe, own)
    # Every mapping of the same file is the same image.
    check not shouldPatchInlineSyscallMapping(shimOtherText, exe, own)
    # Other libraries are still patched.
    check shouldPatchInlineSyscallMapping(libFoo, exe, own)

  test "the running image is excluded even when it is the executable":
    let own = ownImageOf(mappings, handler)
    check not shouldPatchInlineSyscallMapping(shimText, renamed, own)

  test "a different file with the same inode on another device is patched":
    let own = ownImageOf(mappings, handler)
    let elsewhere = mapping("/mnt/b/libbar.so", start = 0x7f0000300000'u,
                            stop = 0x7f0000310000'u, device = "fd:02",
                            inode = 4242)
    check shouldPatchInlineSyscallMapping(elsewhere, exe, own)

  test "an image without an inode is matched by its range only":
    let anonShim = mapping(renamed, start = 0x7f0000001000'u,
                           stop = 0x7f0000080000'u, inode = 0)
    let other = mapping("/opt/app/lib/libz.so", start = 0x7f0000400000'u,
                        stop = 0x7f0000410000'u, inode = 0)
    let own = ownImageOf([anonShim, other], handler)
    check not shouldPatchInlineSyscallMapping(anonShim, exe, own)
    check shouldPatchInlineSyscallMapping(other, exe, own)

  test "the name test still excludes a canonical shim the address missed":
    let shim = mapping("/opt/repro/lib/librepro_monitor_shim.so",
                       start = 0x7f0000500000'u, stop = 0x7f0000510000'u,
                       inode = 9)
    check not shouldPatchInlineSyscallMapping(shim, exe,
      ownImageOf(mappings, handler))

suite "pieces of one file mapping are joined before a late scan":
  # The startup patch `mprotect`s each patched page, which leaves it a mapping
  # of its own; a late scan joins the pieces so its decoder starts where the
  # startup scan's did, not at a page boundary inside an instruction
  # (`test_io_mon_late_inline_scan_keeps_instruction_sync`).
  proc piece(start, stop, offset: uint; path = "/opt/app/bin/app";
             inode = 77'u64; device = "fd:01"; writable = false):
      LinuxExecutableMapping =
    result = mapping(path, start = start, stop = stop, inode = inode,
                     device = device, writable = writable)
    result.offset = offset

  test "contiguous pieces of one file are joined":
    let joined = coalesceSplitImageMappings([
      piece(0x1000, 0x3000, 0x1000),
      piece(0x3000, 0x4000, 0x3000),
      piece(0x4000, 0x8000, 0x4000)])
    check joined.len == 1
    check joined[0].start == 0x1000'u
    check joined[0].stop == 0x8000'u
    check joined[0].offset == 0x1000'u

  test "pieces that do not continue each other stay apart":
    # A gap in the file offsets, another inode, another device, other
    # permissions, a gap in the addresses, an anonymous range.
    for second in [piece(0x3000, 0x4000, 0x5000),
                   piece(0x3000, 0x4000, 0x3000, inode = 78),
                   piece(0x3000, 0x4000, 0x3000, device = "fd:02"),
                   piece(0x3000, 0x4000, 0x3000, writable = true),
                   piece(0x3001, 0x4000, 0x3000),
                   piece(0x3000, 0x4000, 0x3000, path = "", inode = 0)]:
      check coalesceSplitImageMappings(
        [piece(0x1000, 0x3000, 0x1000), second]).len == 2
