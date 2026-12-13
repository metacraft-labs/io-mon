## Mapping selection shared by the Linux interposer and its policy tests.
## Importing this module does not export libc interposers or install hooks.

when not defined(linux):
  {.error: "io_mon/hooks/linux_mapping_policy is Linux-only".}

import std/[os, strutils]
import stackable_hooks/platform/linux_raw_syscalls

proc normalizeMappingPath(path: string): string {.raises: [].} =
  if path.len == 0:
    return ""
  try:
    result = expandSymlink(path)
  except CatchableError:
    result = path

proc isLibcRuntimeMappingPath*(path: string): bool {.raises: [].} =
  ## Whether `path` names a component of the C runtime itself: glibc's
  ## libraries and the dynamic loader, by file name, wherever they are
  ## installed. The shim's own interposers reach the kernel through these
  ## images (`real_sigaction` is libc's `sigaction`, whose `syscall`
  ## instruction is in libc.so.6), so a trap in one of them would trap the
  ## shim inside its own interposer. They are never patched, not even by the
  ## pass over excluded images (`shouldTrapExcludedImageMapping`).
  let filename = path.extractFilename
  filename in [
      "libanl.so.1", "libBrokenLocale.so.1", "libc.so.6", "libdl.so.2",
      "libm.so.6", "libmvec.so.1", "libpthread.so.0", "libresolv.so.2",
      "librt.so.1", "libthread_db.so.1", "libutil.so.1",
    ] or
    filename.startsWith("libnss_") or
    filename.startsWith("ld-linux-") or
    filename.startsWith("ld-musl-")

proc isSystemRuntimeMappingPath*(path: string): bool {.raises: [].} =
  ## Keep startup DSO scanning out of loader/libc/toolchain runtime mappings.
  ## io-mon can safely classify file syscalls once a selected site traps, but
  ## broad runtime-library patching would turn ordinary libc/loader internals
  ## into false raw-syscall event-loss for every monitored process.
  ##
  ## An image excluded here by its directory alone (not by
  ## `isLibcRuntimeMappingPath`) is still patched once the process has a
  ## patched site, by the pass over excluded images
  ## (`shouldTrapExcludedImageMapping`): its own raw `rt_sigaction` or
  ## `rt_sigprocmask` could otherwise take the trap signal away.
  ##
  ## Exported for a regression test
  ## (`tests/linux/test_io_mon_inline_patch_predicate.nim`) so the
  ## precedence order between this predicate and the
  ## `executable-mapping-short-circuit` in
  ## `shouldPatchInlineSyscallMapping` stays under regression cover.
  isLibcRuntimeMappingPath(path) or
    path.startsWith("/lib/") or path.startsWith("/lib64/") or
    path.startsWith("/usr/lib/") or path.startsWith("/usr/lib64/") or
    path.startsWith("/nix/store/")

proc isMonitorShimMappingPath*(path: string): bool {.raises: [].} =
  ## The second line of the shim's exclusion: a mapping whose path names a
  ## shim by its canonical file name. The first line is the address test
  ## (`OwnImage`), which finds the running image whatever its name. This one
  ## still matters for a canonically named shim the address test does not
  ## cover: the running image when its address was not placed in any
  ## enumerated mapping, and a second, inactive shim image in the same
  ## process (a nested monitor's distinct copy).
  ##
  ## Exported alongside `isSystemRuntimeMappingPath` for the same
  ## regression test.
  path.contains("/librepro_monitor_shim.") or
    path.endsWith("/librepro_monitor_shim.so") or
    path.endsWith("/librepro_monitor_shim.so (deleted)")

type
  OwnImage* = object
    ## The file the code doing the inline-syscall scan was loaded from: the
    ## shim, or any other hook library built over the preload runtime. Its
    ## text holds the SIGTRAP handler and the raw-syscall helpers the
    ## installer itself runs, so patching any of it with `int3` makes the
    ## installer trap on its own next syscall before the handler can take it.
    ## Recognising the image by its file name was not enough: a renamed copy of
    ## the shim patched itself and trapped. The shim itself must be excluded
    ## whatever its file is called, so the image is found by address: the
    ## mapping that contains an address inside the runtime.
    known*: bool
      ## False when no enumerated mapping contained the address; the policy
      ## then falls back to the file-name test alone.
    start*, stop*: uint
      ## The mapping that contains the address.
    device*: string
    inode*: uint64
      ## The backing file's identity as `/proc/self/maps` prints it. Every
      ## other mapping of the same file is the same image (a non-default
      ## layout can give an image more than one executable segment).

proc coalesceSplitImageMappings*(mappings: openArray[LinuxExecutableMapping]):
    seq[LinuxExecutableMapping] {.raises: [].} =
  ## The mappings with every run of adjacent pieces of one file mapping joined
  ## back into one: same path, device, inode and permissions, each piece
  ## starting where the previous one stops and at the file offset that
  ## continues it.
  ##
  ## WHY. Patching a site `mprotect`s its page writable and back, and the
  ## kernel then keeps that page as a mapping of its own, so after the startup
  ## scan one code mapping can show in `/proc/self/maps` as three. A later scan
  ## (a `dlopen` or `dlmopen`) that decoded each piece on its own would
  ## start the instruction-length decoder at a page boundary, which can fall
  ## inside an instruction, lose instruction sync, and patch a `0f 05` it then
  ## meets inside code it had already patched. Joined, the pieces give back the mapping the startup scan
  ## decoded, from the start of each executable section.
  result = @[]
  for mapping in mappings:
    if result.len > 0:
      let last = addr result[^1]
      if mapping.path.len > 0 and mapping.path[0] == '/' and
          mapping.path == last[].path and mapping.inode == last[].inode and
          mapping.inode != 0 and mapping.device == last[].device and
          mapping.readable == last[].readable and
          mapping.writable == last[].writable and
          mapping.executable == last[].executable and
          mapping.privateMapping == last[].privateMapping and
          mapping.start == last[].stop and last[].stop > last[].start and
          mapping.offset == last[].offset + (last[].stop - last[].start):
        last[].stop = mapping.stop
        continue
    result.add mapping

proc ownImageOf*(mappings: openArray[LinuxExecutableMapping];
                 address: uint): OwnImage {.raises: [].} =
  ## The image among `mappings` that contains `address`. The caller passes an
  ## address in its own text (the trap handler's), so the result is the
  ## image the caller runs from, found the way `dladdr(3)` would find it
  ## (https://man7.org/linux/man-pages/man3/dladdr.3.html): by range, not by
  ## name.
  if address == 0:
    return
  for mapping in mappings:
    if address >= mapping.start and address < mapping.stop:
      return OwnImage(known: true, start: mapping.start, stop: mapping.stop,
                      device: mapping.device, inode: mapping.inode)

proc isOwnImageMapping*(mapping: LinuxExecutableMapping;
                        own: OwnImage): bool {.raises: [].} =
  ## Whether `mapping` belongs to the running image `own`: it is the mapping
  ## that contains the image's address, or another mapping of the same file.
  if not own.known:
    return false
  if mapping.start == own.start and mapping.stop == own.stop:
    return true
  own.inode != 0 and mapping.inode == own.inode and
    mapping.device == own.device

proc shouldPatchInlineSyscallMapping*(mapping: LinuxExecutableMapping;
                                      executablePath: string;
                                      own: OwnImage): bool {.raises: [].} =
  ## Whether the startup / post-loader scan patches `mapping`'s inline
  ## syscalls. `own` is the image the scan runs from (`ownImageOf`); it is
  ## never patched, whatever its file name.
  if not (mapping.readable and mapping.executable):
    return false
  if mapping.writable or mapping.path.len == 0 or not mapping.privateMapping:
    return false
  if mapping.path[0] == '[' or mapping.path[0] != '/':
    return false
  # The running image first: it is excluded even when it is the executable
  # (a program that links the runtime in) and even under a file name the
  # name test below does not know.
  if isOwnImageMapping(mapping, own):
    return false
  if executablePath.len == 0:
    return false
  let normalized = normalizeMappingPath(mapping.path)
  # The system-runtime / monitor-shim exclusions MUST take
  # precedence over the executable short-circuit. When a monitored
  # subtree's top-of-tree exec is itself a toolchain binary (e.g. Nix's
  # `/nix/store/…-gcc-14.3.0/…/cc1`) we still want the `isSystemRuntime`
  # policy to apply: patching a `/nix/store/…/cc1` false-positive `0F 05
  # XX` byte sequence (from `looksLikeLinuxX8664Syscall`) mid-instruction
  # corrupts cc1 and crashes it at `init_emit_regs` on the FIRST
  # sanitycheckc.c meson build. The crash was byte-identical across runs
  # and depended only on the path the compiler was loaded from, which is
  # what pins it on the mapping rather than on the program.
  if isMonitorShimMappingPath(normalized) or isSystemRuntimeMappingPath(normalized):
    return false
  if normalized == executablePath:
    return true
  normalized.endsWith(".so") or normalized.contains(".so.")

proc isPatchExemptImagePath*(path: string): bool {.raises: [].} =
  ## Whether the image at `path` is one `shouldPatchInlineSyscallMapping`
  ## never patches by its path: a monitor shim, or an image under the system
  ## prefixes (`isSystemRuntimeMappingPath`). Such an image's initializers
  ## are not weighed against the program's raw syscall sites
  ## (`inspectLibraryInitializerWindow`).
  let normalized = normalizeMappingPath(path)
  isMonitorShimMappingPath(normalized) or isSystemRuntimeMappingPath(normalized)

proc isLibraryImageMapping*(mapping: LinuxExecutableMapping;
                            executablePath: string): bool {.raises: [].} =
  ## Whether `mapping` is of a file-backed image other than the executable: a
  ## shared object, whose initializers the loader runs before the shim can
  ## scan its code (every startup object is initialised before the shim,
  ## every `dlopen`'d one before its hook returns).
  mapping.path.len > 0 and mapping.path[0] == '/' and
    normalizeMappingPath(mapping.path) != executablePath

proc shouldTrapExcludedImageMapping*(mapping: LinuxExecutableMapping;
                                     executablePath: string;
                                     own: OwnImage): bool {.raises: [].} =
  ## Whether the pass over excluded images patches `mapping`'s raw syscalls:
  ## a file-backed code mapping that `shouldPatchInlineSyscallMapping` leaves
  ## alone (a runtime under `/nix/store`, `/lib` or `/usr/lib`, or an
  ## executable mapping whose file is neither the executable nor a `.so`),
  ## other than the C runtime, the loader and any monitor shim.
  ##
  ## WHY. A patched site is only as safe as the trap signal's disposition and
  ## mask, and the shim keeps both by interposing every call that changes
  ## them and by trapping the raw ones at patched sites. A raw `rt_sigaction`
  ## or `rt_sigprocmask` in an image the scan excluded was neither: another
  ## runtime under `/nix/store` could install its own SIGTRAP handler or
  ## block the signal for real, and the next patched site in the program
  ## then killed the process (exit 139 or 132 / 133 under the shim, 0
  ## without it).
  ## Such an image's raw syscalls are patched like any other once the
  ## process has a patched site to protect (`installInlineSyscallPatches`),
  ## and not before: a process with no patched site has nothing the trap
  ## signal's state can break, and scanning every runtime image of every
  ## compiler process would cost its start-up time.
  ##
  ## The C runtime and the loader stay unpatched (`isLibcRuntimeMappingPath`).
  if not (mapping.readable and mapping.executable):
    return false
  if mapping.writable or mapping.path.len == 0 or not mapping.privateMapping:
    return false
  if mapping.path[0] != '/':
    return false
  if isOwnImageMapping(mapping, own):
    return false
  if shouldPatchInlineSyscallMapping(mapping, executablePath, own):
    return false
  let normalized = normalizeMappingPath(mapping.path)
  not (isMonitorShimMappingPath(normalized) or
       isLibcRuntimeMappingPath(normalized) or
       isLibcRuntimeMappingPath(mapping.path) or
       isMonitorShimMappingPath(mapping.path))
