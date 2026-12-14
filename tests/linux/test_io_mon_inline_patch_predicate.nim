## test_io_mon_inline_patch_predicate — the raw-syscall scan's mapping policy.
##
## Which code mappings the inline-syscall scan patches is decided by what an
## image IS, never by its file name or directory, which the program chooses
## (SEC-747): every file-backed private code mapping is patched except the
## running image (by address), the process's C runtime and loader
## (`meCRuntime`: the loader at AT_BASE and the image the shim's
## relocation-time libc bindings lie in), and objects the launcher listed by
## identity (`meListed`), which only the pass over excluded images patches. The
## identities themselves are established by the runtime
## (`mappingExemption`); `tests/linux/test_io_mon_image_exemption_by_identity.nim`
## drives that end to end. This file pins the policy given an identity.
import foreign_preload_isolation

import std/[unittest]

import io_mon/hooks/linux_mapping_policy
import stackable_hooks/platform/linux_raw_syscalls

# No mocks or link-only stubs: test the production mapping policy directly.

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

# No running image identified: what the scan sees when `ownImageOf` finds
# no mapping.
const noOwn = OwnImage()

suite "no name or directory exempts a mapping":
  let exe = "/opt/app/bin/app"
  test "any file-backed code mapping without an exemption is patched":
    for path in ["/opt/app/bin/app", "/opt/app/lib/libfoo.so",
                 "/nix/store/aaaa-gcc-14.3.0/libexec/gcc/cc1",
                 "/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/libstdc++.so.6",
                 "/tmp/build/libc.so.6", "/tmp/build/ld-linux-x86-64.so.2",
                 "/tmp/build/libnss_files.so.2", "/opt/app/plugin.bin",
                 "/opt/repro/lib/librepro_monitor_shim.so"]:
      checkpoint(path)
      check shouldPatchInlineSyscallMapping(mapping(path), exe, noOwn, meNone)

  test "the C runtime is never patched, by either pass":
    for path in ["/lib/x86_64-linux-gnu/libc.so.6", "/opt/whatever/name"]:
      check not shouldPatchInlineSyscallMapping(mapping(path), exe, noOwn,
                                                meCRuntime)
      check not shouldTrapExcludedImageMapping(mapping(path), exe, noOwn,
                                               meCRuntime)

  test "a shim the launcher listed as one is never patched, by either pass":
    for path in ["/nix/store/aaaa-io-mon/lib/librepro_monitor_shim.so",
                 "/opt/whatever/name"]:
      check not shouldPatchInlineSyscallMapping(mapping(path), exe, noOwn,
                                                meMonitorShim)
      check not shouldTrapExcludedImageMapping(mapping(path), exe, noOwn,
                                               meMonitorShim)

  test "a listed object is left to the pass over excluded images":
    let tool = mapping("/nix/store/aaaa-llvm/lib/libLLVM.so.21.1")
    check not shouldPatchInlineSyscallMapping(tool, exe, noOwn, meListed)
    check shouldTrapExcludedImageMapping(tool, exe, noOwn, meListed)

  test "an object that is not listed is not for the excluded pass":
    for path in ["/nix/store/aaaa-go/lib/libgo.so", "/opt/app/lib/libfoo.so"]:
      check not shouldTrapExcludedImageMapping(mapping(path), exe, noOwn,
                                               meNone)

  test "writable, shared, anonymous and non-code mappings are never selected":
    let store = "/nix/store/aaaa-go/lib/libgo.so"
    for exemption in [meNone, meListed]:
      for m in [mapping(store, writable = true),
                mapping(store, privateMapping = false), mapping(""),
                mapping("[vdso]"), mapping(store, executable = false)]:
        check not shouldPatchInlineSyscallMapping(m, exe, noOwn, exemption)
        check not shouldTrapExcludedImageMapping(m, exe, noOwn, exemption)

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
    check shouldPatchInlineSyscallMapping(shimText, exe, noOwn, meNone)
    check not shouldPatchInlineSyscallMapping(shimText, exe, own, meNone)
    # Every mapping of the same file is the same image.
    check not shouldPatchInlineSyscallMapping(shimOtherText, exe, own, meNone)
    # Other libraries are still patched.
    check shouldPatchInlineSyscallMapping(libFoo, exe, own, meNone)

  test "the running image is excluded even when it is the executable":
    let own = ownImageOf(mappings, handler)
    check not shouldPatchInlineSyscallMapping(shimText, renamed, own, meNone)

  test "a different file with the same inode on another device is patched":
    let own = ownImageOf(mappings, handler)
    let elsewhere = mapping("/mnt/b/libbar.so", start = 0x7f0000300000'u,
                            stop = 0x7f0000310000'u, device = "fd:02",
                            inode = 4242)
    check shouldPatchInlineSyscallMapping(elsewhere, exe, own, meNone)

  test "an image without an inode is matched by its range only":
    let anonShim = mapping(renamed, start = 0x7f0000001000'u,
                           stop = 0x7f0000080000'u, inode = 0)
    let other = mapping("/opt/app/lib/libz.so", start = 0x7f0000400000'u,
                        stop = 0x7f0000410000'u, inode = 0)
    let own = ownImageOf([anonShim, other], handler)
    check not shouldPatchInlineSyscallMapping(anonShim, exe, own, meNone)
    check shouldPatchInlineSyscallMapping(other, exe, own, meNone)

  test "a shim's file name is not the running image: it is patched":
    # Only the address identifies the running image (SEC-747): any other
    # object named like a shim is the program's to name, and is scanned.
    let shim = mapping("/opt/repro/lib/librepro_monitor_shim.so",
                       start = 0x7f0000500000'u, stop = 0x7f0000510000'u,
                       inode = 9)
    check shouldPatchInlineSyscallMapping(shim, exe,
      ownImageOf(mappings, handler), meNone)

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
