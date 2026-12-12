## The raw `syscall` sites of an excluded image are found from function
## starts, on instruction boundaries.
##
## WHY. Once a process has a patched site, the raw syscalls of the images the
## program scan excludes are patched too, so that a runtime's own
## `rt_sigaction` or `rt_sigprocmask` cannot take the trap signal away
## (src/io_mon/hooks/linux_preload_runtime.nim, "THE TRAP SIGNAL'S GUARD").
## Those images include the largest a process loads: decoding a 200 MB
## libLLVM in full took 1.1 s, so `visitExcludedImageSyscalls`
## (src/io_mon/hooks/linux_excluded_image_scan.nim) searches for the byte
## pair `0f 05` and decodes only from the start of the function that holds
## each one. Patching a pair that is not an instruction corrupts the code, so
## the decode must reach each pair in step with the instructions.
##
## WHAT THIS TEST GRADES, on byte buffers laid out by hand (the decoder reads
## memory, so no image needs to be mapped):
##   - a pair inside a longer instruction (`mov $0x050f0000, %eax`) is not
##     reported, and the real `syscall` after it is;
##   - the decode starts at the function start the lookup gives: a stray byte
##     before a function that would swallow its `syscall` when decoded from
##     the range's start does not;
##   - a pair in a later function is decoded from that function's start,
##     even when the decode toward a pair of the function before it ran past
##     that start;
##   - a site this process already patched (`cc 05`) is stepped over as the
##     two-byte instruction it was, so a real `syscall` right after it is
##     still found (decoded as `int3` then `add eax, imm32`, it was not);
##   - the predicate is the startup scan's: no pair followed by `00`, none
##     preceded by a `call`/`jmp rel32` opcode byte, none in the last two
##     bytes of the range;
##   - a visitor that returns false stops the walk.
## Falsifying mutations: starting every decode at the range's start (ignore
## `functionStart`) fails the function-start case; keeping a cursor that is
## already past the next function's start fails the next-function case;
## dropping the
## `patchedSite` step fails the patched-site case; reporting every pair
## without decoding fails the inside-an-instruction case.
##
## Mocks: the function-start and patched-site lookups are plain closures over
## the test's own layout, standing in for the image's unwind table and the
## process's site registry, which a hand-made buffer has neither of. The
## decoder is the real one.
##
## x86_64 only: the routine decodes x86-64 instructions.

import foreign_preload_isolation

import std/[unittest]

import stackable_hooks/platform/linux_raw_syscalls
import io_mon/hooks/linux_excluded_image_scan

when defined(linux) and defined(amd64):
  proc sitesIn(code: openArray[byte]; functionStarts: seq[int] = @[];
               patched: seq[int] = @[]; stopAfter = -1): seq[int] =
    ## The offsets the walk reports in `code`.
    let base = cast[uint](unsafeAddr code[0])
    let stop = base + uint(code.len)
    let starts = functionStarts
    let lookup: FunctionStartLookup =
      proc(address, floor: uint): uint {.closure, raises: [].} =
        result = floor
        for s in starts:
          let a = base + uint(s)
          if a <= address and a >= result:
            result = a
    let marked = patched
    let known: PatchedSiteLookup =
      proc(address: uint): bool {.closure, raises: [].} =
        for p in marked:
          if base + uint(p) == address:
            return true
        false
    var found: seq[int] = @[]
    let limit = stopAfter
    visitExcludedImageSyscalls(base, stop, lookup, known,
      proc(site: LinuxSyscallSite): bool {.closure, raises: [].} =
        found.add int(site.address - base)
        limit < 0 or found.len < limit)
    found

  suite "the raw syscall sites of an excluded image":
    test "a pair inside an instruction is not a site; the syscall after it is":
      # mov $0x050f0000, %eax ; syscall ; ret ; nop padding
      let code = [0xb8'u8, 0x00, 0x00, 0x0f, 0x05, 0x0f, 0x05, 0xc3,
                  0x90, 0x90]
      check sitesIn(code) == @[5]

    test "the decode starts at the function start":
      # A stray 0xb8 byte before the function; decoded from the range's
      # start it is `mov $imm32, %eax` and swallows the syscall.
      let code = [0xb8'u8, 0x0f, 0x05, 0xc3, 0x90, 0x90, 0x90, 0x90]
      check sitesIn(code).len == 0
      check sitesIn(code, functionStarts = @[1]) == @[1]

    test "a pair in the next function restarts the decode at its start":
      # Function A: ret, then the bytes `b8 0f 05` after it (data, or
      # padding its unwind entry still covers), which decode as a five-byte
      # `mov $imm32, %eax` reaching past the start of function B at 4. B is
      # `syscall; ret`. The decode toward A's pair at 2 ends at 6, past B's
      # start; carried over, it would step over B's syscall.
      let code = [0xc3'u8, 0xb8, 0x0f, 0x05, 0x0f, 0x05, 0xc3, 0x90, 0x90,
                  0x90]
      check sitesIn(code, functionStarts = @[0, 4]) == @[4]

    test "a site this process patched is stepped over whole":
      # int3; 05 (a patched syscall) ; syscall ; ret ; padding
      let code = [0xcc'u8, 0x05, 0x0f, 0x05, 0xc3, 0x90, 0x90, 0x90, 0x90]
      check sitesIn(code).len == 0
      check sitesIn(code, patched = @[0]) == @[2]

    test "the predicate is the startup scan's":
      # syscall followed by 00
      check sitesIn([0x0f'u8, 0x05, 0x00, 0x90, 0x90]).len == 0
      # mov $0xe8, %al ; syscall ; ret: a boundary after an e8 byte
      check sitesIn([0xb0'u8, 0xe8, 0x0f, 0x05, 0xc3, 0x90]).len == 0
      # a syscall in the last two bytes of the range
      check sitesIn([0x90'u8, 0x90, 0x0f, 0x05]).len == 0
      # every syscall of several functions, in order
      let code = [0x0f'u8, 0x05, 0xc3, 0xb8, 0x0d, 0x00, 0x00, 0x00, 0x0f,
                  0x05, 0xc3, 0x90]
      check sitesIn(code) == @[0, 8]
      check sitesIn(code, functionStarts = @[0, 3]) == @[0, 8]

    test "a visitor that returns false stops the walk":
      let code = [0x0f'u8, 0x05, 0xc3, 0x0f, 0x05, 0xc3, 0x90]
      check sitesIn(code) == @[0, 3]
      check sitesIn(code, stopAfter = 1) == @[0]
