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

type
  MappingExemption* = enum
    ## Why the raw-syscall scan leaves an image alone, decided by what the
    ## image IS (SEC-747), never by its file name or directory, which the
    ## program chooses: any image of any name in any directory is scanned
    ## unless it is one of these.
    meNone      ## scanned and patched like the program's own code
    meCRuntime  ## the loader or a C runtime object the loader resolved for
                ## this process (`noteCRuntimeImages`): never patched, since
                ## the shim's own interposers reach the kernel through it
    meListed    ## an object the launcher listed, matched by identity
                ## (`setListedImages`): patched only by the pass over
                ## excluded images, once the process has a patched site
    meMonitorShim ## an io-mon shim the launcher listed as one (a
                ## `monitor-shim` line, matched by identity like any listed
                ## object): the monitor's own machinery, never patched, as
                ## the shim scanning the process is not (an outer monitor's
                ## shim that stood down in a nested capture)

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
                                      own: OwnImage;
                                      exemption: MappingExemption): bool
    {.raises: [].} =
  ## Whether the startup / post-loader scan patches `mapping`'s inline
  ## syscalls: every file-backed private code mapping except the running
  ## image (`own`, by address, whatever its file name) and an image exempt by
  ## identity (`exemption`). The executable is one such mapping. No file name
  ## and no directory exempts anything (SEC-747).
  if not (mapping.readable and mapping.executable):
    return false
  if mapping.writable or mapping.path.len == 0 or not mapping.privateMapping:
    return false
  if mapping.path[0] != '/':
    return false
  if isOwnImageMapping(mapping, own):
    return false
  exemption == meNone

proc isSystemRuntimeMappingPath*(path: string): bool {.deprecated:
    "no image is exempt from raw-syscall coverage by its path (SEC-747); " &
    "exemptions are decided by identity at run time (MappingExemption)".} =
  ## Kept for callers that used it to skip work for images the shim would
  ## not scan (an inline-site table precomputed off-line): no path names
  ## such an image any more, so the answer is always false. The images the
  ## shim does not patch (the process's C runtime, the shims, the objects the
  ## launcher lists) are recognised in the process, by identity.
  discard path
  false

proc isMonitorShimMappingPath*(path: string): bool {.deprecated:
    "no image is exempt from raw-syscall coverage by its path (SEC-747); " &
    "the shims are recognised by identity at run time (MappingExemption)".} =
  ## As `isSystemRuntimeMappingPath`: always false.
  discard path
  false

proc isLibraryImageMapping*(mapping: LinuxExecutableMapping;
                            executable: LinuxExecutableMapping): bool
    {.raises: [].} =
  ## Whether `mapping` is of a file-backed image other than the executable: a
  ## shared object, whose initializers the loader runs before the shim can
  ## scan its code (every startup object is initialised before the shim,
  ## every `dlopen`'d one before its hook returns). The executable is the
  ## file of `executable`, the mapping that holds AT_PHDR in the same
  ## verified view, by its device and inode: never a path, since another file
  ## can be mounted at the executable's (SEC-747).
  mapping.path.len > 0 and mapping.path[0] == '/' and
    # MUTATION (SEC-747): the executable is told by its path.
    normalizeMappingPath(mapping.path) != normalizeMappingPath(executable.path)

proc shouldTrapExcludedImageMapping*(mapping: LinuxExecutableMapping;
                                     executablePath: string;
                                     own: OwnImage;
                                     exemption: MappingExemption): bool
    {.raises: [].} =
  ## Whether the pass over excluded images patches `mapping`'s raw syscalls:
  ## a file-backed code mapping of an object the launcher listed
  ## (`meListed`). The C runtime and the loader stay unpatched (`meCRuntime`).
  ##
  ## WHY. A patched site is only as safe as the trap signal's disposition and
  ## mask, and a listed image's own raw `rt_sigaction` or `rt_sigprocmask`
  ## could otherwise take the trap signal away: such an image's raw syscalls
  ## are patched like any other once the process has a patched site to
  ## protect (`installInlineSyscallPatches`), and not before, since a process
  ## with no patched site has nothing the trap signal's state can break.
  if not (mapping.readable and mapping.executable):
    return false
  if mapping.writable or mapping.path.len == 0 or not mapping.privateMapping:
    return false
  if mapping.path[0] != '/':
    return false
  if isOwnImageMapping(mapping, own):
    return false
  exemption == meListed
