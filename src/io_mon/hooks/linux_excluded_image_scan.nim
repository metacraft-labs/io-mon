## The raw `syscall` sites of an image the startup scan excludes (Linux
## x86-64), found without decoding the whole image.
##
## WHY THESE IMAGES ARE SCANNED AT ALL. A patched site is a trap instruction,
## so it is only as safe as the trap signal's disposition and mask. The shim
## keeps both virtual (`linux_trap_signal.c`) by interposing the libc calls
## that change them and by trapping the raw ones at patched sites. A raw
## `rt_sigaction` or `rt_sigprocmask` in an image the scan excluded (another
## runtime's own code under `/nix/store`) was neither, so it could install a
## foreign SIGTRAP handler or block the signal for real, and the next patched
## site then killed the process. Once a process has a patched site, every
## raw `syscall` of such an image is patched too
## (`shouldTrapExcludedImageMapping` selects the images). All of them, not only
## those that load a signal call's number just before: a runtime's generic
## wrapper takes the number in a register, and code reached by a jump can
## arrive with another number than the one loaded on the straight path.
##
## WHY NOT DECODE THE WHOLE IMAGE. The startup scan decodes every executable
## section from its start, which is how it stays on instruction boundaries.
## Excluded images include the largest libraries a process loads: decoding
## libLLVM's 200 MB file took 1.1 s on x86-64, while searching it for the byte
## pair `0f 05` took 25 ms and found 3270 pairs. So this module searches for
## the pair, and decodes only from the start of the function that holds each
## one, read from the image's unwind table (`ct_linux_function_start`), up to
## the pair. A function start is an instruction boundary, so the decode is in
## step with the code when it reaches the pair: a pair inside a longer
## instruction is stepped over, and a real `syscall` is landed on. Where the
## table names no function, the decode starts at the start of the section, as
## the startup scan does.

when not defined(linux):
  {.error: "io_mon/hooks/linux_excluded_image_scan is Linux-only".}

import stackable_hooks/platform/linux_raw_syscalls

type
  FunctionStartLookup* = proc(address, floor: uint): uint
    {.closure, raises: [].}
    ## The highest instruction boundary known to start a function at or
    ## below `address` and not below `floor`; `floor` when none is known.
  PatchedSiteLookup* = proc(address: uint): bool {.closure, raises: [].}
    ## Whether `address` is a site this process patched: it reads `cc 05`
    ## where the code read `0f 05`, and the decoder would take the `cc` as a
    ## one-byte `int3` and the `05` as the start of a five-byte instruction.

proc c_memchr(s: pointer; c: cint; n: csize_t): pointer
  {.importc: "memchr", header: "<string.h>", raises: [].}

when defined(amd64):
  proc ctIldDecodeLen(code: pointer; maxLen: csize_t): cint
    {.importc: "ct_ild_decode", cdecl, raises: [].}
    ## The scanner's own length decoder (nim-stackable-hooks
    ## `inline_hook/windows/length_decoder.c`, which
    ## `stackable_hooks/platform/linux_raw_syscalls` compiles in).

proc visitExcludedImageSyscalls*(start, stop: uint;
                                 functionStart: FunctionStartLookup;
                                 patchedSite: PatchedSiteLookup;
                                 visitor: proc(site: LinuxSyscallSite): bool
                                   {.closure, raises: [].}) {.raises: [].} =
  ## Visit every raw `syscall` instruction in the code range `[start, stop)`
  ## of an excluded image, in address order. A site is what the startup
  ## scan's sweep reports (`visitLinuxX8664SyscallMemory`): a two-byte
  ## `0f 05` instruction followed by a byte other than `00`, and not the
  ## displacement of a `call` / `jmp rel32`. Returning `false` from `visitor`
  ## stops the walk.
  when defined(amd64):
    if stop <= start or stop - start < 3 or visitor == nil:
      return
    let base = cast[ptr UncheckedArray[byte]](start)
    template at(a: uint): byte = base[int(a - start)]
    # `cursor` is an instruction boundary the decode from `cursorFrom` has
    # reached; candidates come in address order, so one decode serves every
    # pair of a function. A pair in another function restarts the decode at
    # that function's start, even when the cursor is already past it: the
    # cursor got there by decoding bytes of the function before (data or
    # padding at its end can carry the decode across the boundary), and is in
    # step only with that function's instructions.
    var cursor = start
    var cursorFrom = start
    var cursorValid = false
    var search = start + 1
    while search < stop:
      let hit = c_memchr(cast[pointer](search), cint(linuxSyscallOpcode1),
                         csize_t(stop - search))
      if hit == nil:
        return
      let second = cast[uint](hit)
      search = second + 1
      let c = second - 1
      if at(c) != linuxSyscallOpcode0:
        continue
      if c + 2 >= stop:
        return
      let fs = if functionStart == nil: start
               else: max(start, min(c, functionStart(c, start)))
      if not cursorValid or fs != cursorFrom:
        cursor = fs
        cursorFrom = fs
        cursorValid = true
      while cursor < c:
        var step: uint
        if at(cursor) == linuxInt3Opcode and cursor + 1 < stop and
            at(cursor + 1) == linuxSyscallOpcode1 and patchedSite != nil and
            patchedSite(cursor):
          step = 2
        else:
          let ilen = int(ctIldDecodeLen(cast[pointer](cursor),
                                        csize_t(min(stop - cursor, 15'u))))
          step = if ilen <= 0: 1'u else: uint(ilen)
        cursor += step
      if cursor != c:
        continue                       # inside a longer instruction
      let ilen = int(ctIldDecodeLen(cast[pointer](c),
                                    csize_t(min(stop - c, 15'u))))
      if ilen != 2:
        continue
      cursor = c + 2
      if at(c + 2) == 0x00'u8:
        continue
      if c > start and (at(c - 1) == linuxCallRel32Opcode or
                        at(c - 1) == linuxJmpRel32Opcode):
        continue
      if not visitor(LinuxSyscallSite(address: c, offset: int(c - start),
                                      nextByte: at(c + 2))):
        return
  else:
    discard start
    discard stop
    discard functionStart == nil
    discard patchedSite == nil
    discard visitor == nil
