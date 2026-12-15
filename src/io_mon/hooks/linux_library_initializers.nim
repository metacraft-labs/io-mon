## Linux: did the toolchain supply every initializer of a shared object?
##
## WHY. The shim patches a shared object's raw `syscall` instructions only
## after the loader has run the object's initializers (at shim start-up for a
## `DT_NEEDED` library, after the `dlopen` for a loaded one). Until then those
## sites run untrapped, so a capture is graded incomplete when an initializer
## that ran before the scan could have reached one
## (docs/contributors/architecture.md, Linux, "Library initializers"). An
## initializer the toolchain links into every shared object cannot: `_init`
## (the `.init` section assembled from the C runtime's `crti.o` and `crtn.o`,
## which calls `__gmon_start__` when profiling is linked in and nothing else)
## and `frame_dummy` (GCC's `crtbegin.o`, which registers the object's
## exception frames and transactional-memory clones). Every other entry is the
## program's code, and may.
##
## A name alone is not proof, because both can be imitated by ordinary code:
## any object file can append instructions to `.init` (the linker
## concatenates every input's `.init` between `crti.o`'s prologue and
## `crtn.o`'s epilogue, so `_init` then runs them), and a program may name a
## constructor of its own `frame_dummy`. So `_init` counts as the toolchain's
## only when the whole `.init` section is one of the known `crti.o` + `crtn.o`
## sequences for the object's machine (`initTemplates`; any other machine, or
## any extra byte, answers "may reach"), and `frame_dummy` only when its symbol
## belongs to the C runtime's `crtbegin` object: local symbols are grouped by
## input file after that file's `STT_FILE` symbol (ELF gABI, "Symbol Table"),
## and the group must be `crtbegin*.o`, `crtbegin.c` or `crtstuff.c`.
##
## Not covered, because only code using names reserved to the implementation
## can reach it: `_init` calls whichever `__gmon_start__` the process defines
## (normally none; a profiling executable's comes from `gcrt1.o`), and
## `frame_dummy` calls `__register_frame_info` and
## `_ITM_registerTMCloneTable` when they are defined.
##
## WHAT IT READS. The caller takes the entries from the mapped object: the
## `DT_INIT` address and the relocated `DT_INIT_ARRAY` slots, as link-time
## addresses (ELF gABI, "Dynamic Section" and "Initialization and Termination
## Functions",
## https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.dynamic.html). This
## module names each entry from the object FILE's `.symtab`, which is not
## loaded into memory: a function symbol (`STT_FUNC`) whose value is the
## entry's address, in the section the toolchain places it in (`.init` for
## `_init`, `.text` for `frame_dummy`). The file is the one the mapping came
## from: the caller passes the mapping's inode and an opened file whose
## `fstat(2)` inode differs is not read.
##
## FAIL-CLOSED. Anything this module cannot establish (no symbol table, an
## unreadable or malformed file, an entry no symbol names, a file replaced
## since it was mapped) answers "may reach": a cache miss, never a false
## complete grade.

import std/[posix, strutils]
import stackable_hooks/platform/linux_image_code_ranges
import stackable_hooks/platform/linux_raw_syscalls

type
  InitializerRole* = enum
    irDtInit = "DT_INIT"
    irInitArray = "DT_INIT_ARRAY"

  InitializerEntry* = object
    role*: InitializerRole
    vaddr*: uint64
      ## The entry's link-time address: its run-time address less the
      ## object's load bias.

  LoadSegment* = object
    ## A PT_LOAD of a mapped object, from the loader's program headers.
    vaddr*, memsz*, offset*, filesz*: uint64

  MappedImageLayout* = object
    ## Where a mapped object's dynamic section and loadable segments are
    ## (link-time addresses), from the loader's program headers.
    hasDynamic*: bool
    dynVaddr*, dynSize*: uint64
    loads*: seq[LoadSegment]
    tooManyLoads*: bool

  InitializerJudgement* = object
    toolchainOnly*: bool
      ## Every entry is one the toolchain supplies (`_init` or
      ## `frame_dummy`), so none of them can reach the object's raw syscall
      ## sites or another object's.
    detail*: string
      ## When not `toolchainOnly`: the first entry that may, or why the
      ## entries could not be named.

const
  shtSymtab = 2'u32
  sttFunc = 2'u8
  sttFile = 4'u8
  stbLocal = 0'u8
  emArm = 40'u16
  emX86_64 = 62'u16
  maxInitSectionBytes = 64
    ## Larger than every `initTemplates` entry; a bigger `.init` is not one.
  shnLoreserve = 0xff00'u16
  maxSectionCount = 4096
    ## As in `linux_image_code_ranges`: linked images carry tens of sections.
    ## More, or the gABI's extended numbering (`e_shnum == 0`), answers
    ## "may reach".
  maxSymtabBytes = 512'u64 * 1024 * 1024
    ## A symbol table larger than this is not read; the answer is "may
    ## reach". The largest observed (libLLVM's) is under 50 MiB.
  symbolChunk = 2048
    ## Symbols read per `pread`.
  maxNameBytes = 64

type
  ToolchainInitializer = object
    role: InitializerRole
    name: string
    section: string

const toolchainInitializers = [
  ToolchainInitializer(role: irDtInit, name: "_init", section: ".init"),
  ToolchainInitializer(role: irInitArray, name: "frame_dummy",
                       section: ".text"),
]

const
  wild = -1
    ## A byte of an `initTemplates` entry that varies by link: the operand of
    ## a PC-relative load or branch to the C runtime's own data or code.
  endbr64 = [0xf3, 0x0f, 0x1e, 0xfa]
  glibcX86_64Init = [
    0x48, 0x83, 0xec, 0x08,                 # sub $8, %rsp
    0x48, 0x8b, 0x05, wild, wild, wild, wild, # mov __gmon_start__@GOT(%rip), %rax
    0x48, 0x85, 0xc0,                       # test %rax, %rax
    0x74, 0x02,                             # je +2
    0xff, 0xd0,                             # call *%rax
    0x48, 0x83, 0xc4, 0x08,                 # add $8, %rsp   (crtn.o)
    0xc3]                                   # ret
  muslX86_64Init = [
    0x50,                                   # push %rax
    0x58, 0xc3]                             # pop %rax; ret  (crtn.o)
  glibcArmInit = [
    0x08, 0x40, 0x2d, 0xe9,                 # push {r3, lr}
    wild, wild, wild, 0xeb,                 # bl call_weak_fn (crti.o's own)
    0x08, 0x80, 0xbd, 0xe8]                 # pop {r3, pc}   (crtn.o)
  muslArmInit = [
    0x01, 0x40, 0x2d, 0xe9,                 # push {r0, lr}
    0x01, 0x40, 0xbd, 0xe8,                 # pop {r0, lr}   (crtn.o)
    0x1e, 0xff, 0x2f, 0xe1]                 # bx lr

proc initTemplates(machine: uint16): seq[seq[int]] =
  ## The `.init` sections a C runtime's `crti.o` and `crtn.o` assemble on
  ## their own, by ELF machine: glibc's (sysdeps/x86_64/crti.S and crtn.S,
  ## with and without the CET `endbr64` landing pad; sysdeps/arm/crti.S and
  ## crtn.S) and musl's (crt/x86_64/crti.s and crtn.s, crt/arm/crti.s and
  ## crtn.s). The glibc ones were read from objects linked by GCC 15 on
  ## x86_64 and armv7l. Anything appended to `.init` makes it match none.
  case machine
  of emX86_64:
    @[@glibcX86_64Init, @endbr64 & @glibcX86_64Init,
      @muslX86_64Init, @endbr64 & @muslX86_64Init]
  of emArm:
    @[@glibcArmInit, @muslArmInit]
  else:
    @[]

proc matchesTemplate(code: openArray[byte]; tmpl: openArray[int]): bool =
  if code.len != tmpl.len:
    return false
  for i in 0 ..< code.len:
    if tmpl[i] != wild and int(code[i]) != tmpl[i]:
      return false
  true

proc isCrtbeginFile(name: string): bool =
  ## Whether an `STT_FILE` name is the input GCC's or compiler-rt's
  ## `frame_dummy` comes from: the object (`crtbegin.o`, `crtbeginS.o`,
  ## `crtbeginT.o`) or its source (`crtstuff.c`, `crtbegin.c`).
  name == "crtstuff.c" or name == "crtbegin.c" or
    (name.startsWith("crtbegin") and name.endsWith(".o"))

proc readU16(b: openArray[byte]; at: int): uint16 {.inline.} =
  uint16(b[at]) or (uint16(b[at + 1]) shl 8)

proc readU32(b: openArray[byte]; at: int): uint32 {.inline.} =
  var v = 0'u32
  for i in 0 ..< 4: v = v or (uint32(b[at + i]) shl (8 * i))
  v

proc readU64(b: openArray[byte]; at: int): uint64 {.inline.} =
  var v = 0'u64
  for i in 0 ..< 8: v = v or (uint64(b[at + i]) shl (8 * i))
  v

proc mayReach(detail: string): InitializerJudgement =
  InitializerJudgement(toolchainOnly: false, detail: detail)

proc hex(v: uint64): string =
  const digits = "0123456789abcdef"
  if v == 0: return "0x0"
  var x = v
  var s = ""
  while x != 0:
    s = digits[int(x and 0xf)] & s
    x = x shr 4
  "0x" & s

proc readCString(read: LinuxImageReader; offset, limit: uint64;
                 name: var string): bool {.raises: [].} =
  ## The NUL-terminated string at `offset` of the file, up to `maxNameBytes`
  ## and never past `limit` (the end of its string table). `false` when it
  ## cannot be read or does not end within the bound.
  name.setLen(0)
  if offset >= limit:
    return false
  let span = int(min(uint64(maxNameBytes), limit - offset))
  var buf: array[maxNameBytes, byte]
  # The window is clipped to the string table, so a name near its end is
  # read without reading past it.
  if not read(offset, addr buf[0], span):
    return false
  for i in 0 ..< span:
    if buf[i] == 0:
      return true
    name.add char(buf[i])
  false

proc judgeInitializersFromReader*(entries: openArray[InitializerEntry];
                                  read: LinuxImageReader):
    InitializerJudgement {.raises: [].} =
  ## The pure algorithm over a reader of the object's file: whether each of
  ## `entries` is named by a toolchain initializer's symbol. Exposed so a test
  ## can drive it over a real compiled object.
  if entries.len == 0:
    return InitializerJudgement(toolchainOnly: true)
  if read == nil:
    return mayReach("no file to read the initializers' names from")
  var ehdr: array[64, byte]
  if not read(0, addr ehdr[0], 52):
    return mayReach("ELF header unreadable")
  if ehdr[0] != 0x7f or ehdr[1] != byte('E') or ehdr[2] != byte('L') or
      ehdr[3] != byte('F') or ehdr[5] != 1:
    return mayReach("not a little-endian ELF file")
  let elf64 = ehdr[4] == 2
  if not elf64 and ehdr[4] != 1:
    return mayReach("unknown ELF class")
  if elf64 and not read(0, addr ehdr[0], 64):
    return mayReach("ELF header unreadable")
  let machine = readU16(ehdr, 0x12)
  let shoff = if elf64: readU64(ehdr, 0x28) else: uint64(readU32(ehdr, 0x20))
  let shentsize = int(readU16(ehdr, if elf64: 0x3a else: 0x2e))
  let shnum = int(readU16(ehdr, if elf64: 0x3c else: 0x30))
  let shstrndx = int(readU16(ehdr, if elf64: 0x3e else: 0x32))
  let wantShent = if elf64: 64 else: 40
  if shoff == 0 or shnum == 0:
    return mayReach("no section header table")
  if shentsize != wantShent or shnum > maxSectionCount or shstrndx >= shnum:
    return mayReach("malformed section header table")
  var shdrs = newSeq[byte](shnum * shentsize)
  if not read(shoff, addr shdrs[0], shdrs.len):
    return mayReach("section header table unreadable")

  type Section = object
    kind: uint32
    nameOff: uint32
    address, offset, size, entsize: uint64
    link: int
  proc section(i: int): Section =
    let at = i * shentsize
    if elf64:
      Section(nameOff: readU32(shdrs, at), kind: readU32(shdrs, at + 4),
              address: readU64(shdrs, at + 16),
              offset: readU64(shdrs, at + 24), size: readU64(shdrs, at + 32),
              link: int(readU32(shdrs, at + 40)),
              entsize: readU64(shdrs, at + 56))
    else:
      Section(nameOff: readU32(shdrs, at), kind: readU32(shdrs, at + 4),
              address: uint64(readU32(shdrs, at + 12)),
              offset: uint64(readU32(shdrs, at + 16)),
              size: uint64(readU32(shdrs, at + 20)),
              link: int(readU32(shdrs, at + 24)),
              entsize: uint64(readU32(shdrs, at + 36)))

  var symtab = -1
  for i in 0 ..< shnum:
    if section(i).kind == shtSymtab:
      symtab = i
      break
  if symtab < 0:
    return mayReach("no symbol table (.symtab) to name the initializers")
  let sym = section(symtab)
  let symSize = if elf64: 24 else: 16
  if sym.entsize != uint64(symSize) or sym.link <= 0 or sym.link >= shnum or
      sym.size > maxSymtabBytes or sym.size mod uint64(symSize) != 0:
    return mayReach("malformed symbol table")
  let strtab = section(sym.link)
  let shstr = section(shstrndx)

  # Per entry: whether a toolchain symbol names it, and the first function
  # name found at its address (for the loss detail).
  var named = newSeq[bool](entries.len)
  var firstName = newSeq[string](entries.len)
  var name = ""
  var secName = ""
  var fileName = ""
  var fileNameOff = -1'i64
    ## The string-table offset of the last `STT_FILE` symbol's name: the
    ## input file whose local symbols follow it.

  proc isToolchainCode(t: ToolchainInitializer; value: uint64;
                       shndx: uint16; info: byte): bool =
    ## The checks a name alone cannot make (see the module header).
    case t.role
    of irDtInit:
      # `_init` must start the `.init` section, and the section must be
      # exactly a C runtime's prologue and epilogue.
      let s = section(int(shndx))
      if s.address != value or s.size == 0 or
          s.size > uint64(maxInitSectionBytes):
        return false
      var code: array[maxInitSectionBytes, byte]
      if not read(s.offset, addr code[0], int(s.size)):
        return false
      for tmpl in initTemplates(machine):
        if matchesTemplate(code.toOpenArray(0, int(s.size) - 1), tmpl):
          return true
      false
    of irInitArray:
      # `frame_dummy` must be among the C runtime's `crtbegin` locals. It is
      # `static` there; a global one follows every file's locals, whatever
      # `STT_FILE` came last.
      if fileNameOff < 0 or (info shr 4) != stbLocal:
        return false
      readCString(read, strtab.offset + uint64(fileNameOff),
                  strtab.offset + strtab.size, fileName) and
        isCrtbeginFile(fileName)
  var chunk = newSeq[byte](symbolChunk * symSize)
  let count = int(sym.size div uint64(symSize))
  var base = 0
  while base < count:
    let n = min(symbolChunk, count - base)
    if not read(sym.offset + uint64(base * symSize), addr chunk[0],
                n * symSize):
      return mayReach("symbol table unreadable")
    for k in 0 ..< n:
      let at = k * symSize
      let value = if elf64: readU64(chunk, at + 8)
                  else: uint64(readU32(chunk, at + 4))
      let info = if elf64: chunk[at + 4] else: chunk[at + 12]
      if (info and 0xf) == sttFile:
        fileNameOff = int64(readU32(chunk, at))
        continue
      if (info and 0xf) != sttFunc:
        continue
      var hit = -1
      for e in 0 ..< entries.len:
        if entries[e].vaddr == value:
          hit = e
          break
      if hit < 0:
        continue
      let shndx = if elf64: readU16(chunk, at + 6) else: readU16(chunk, at + 14)
      if not readCString(read, strtab.offset + uint64(readU32(chunk, at)),
                         strtab.offset + strtab.size, name):
        continue
      secName.setLen(0)
      if shndx != 0 and shndx < shnLoreserve and int(shndx) < shnum:
        discard readCString(read,
          shstr.offset + uint64(section(int(shndx)).nameOff),
          shstr.offset + shstr.size, secName)
      # Every entry at this address (an array can list one function twice).
      for e in 0 ..< entries.len:
        if entries[e].vaddr != value:
          continue
        if firstName[e].len == 0:
          firstName[e] = name
        for t in toolchainInitializers:
          if t.role == entries[e].role and t.name == name and
              t.section == secName and isToolchainCode(t, value, shndx, info):
            named[e] = true
    base += n

  for e in 0 ..< entries.len:
    if not named[e]:
      let what = if firstName[e].len > 0: firstName[e]
                 else: "an unnamed function"
      return mayReach($entries[e].role & " entry " & what & " at " &
        hex(entries[e].vaddr) & " is not a toolchain initializer")
  InitializerJudgement(toolchainOnly: true)

# IFUNC RESOLVERS THAT RAN BEFORE A SCAN (SEC-835).
#
# The loader runs an IFUNC resolver while it relocates an object: for each
# IRELATIVE relocation (the object's own local ifuncs), and for each eager
# binding (GLOB_DAT, or JUMP_SLOT under BIND_NOW) to a symbol defined
# STT_GNU_IFUNC. At start-up that is before the shim's first scan; for an
# object a `dlopen` loads it is inside the call, before the scan that
# follows. So a resolver is weighed like an initializer that ran before the
# scan, and none is the toolchain's: GCC's `target_clones` and `ifunc`
# attribute generate one per function, in the program's code. The test is per
# object and conservative: an object that has an IRELATIVE relocation (in an
# allocated REL or RELA section) or defines a symbol STT_GNU_IFUNC in its
# `.dynsym` "may reach", whether or not that resolver was bound eagerly. Read
# from the object FILE, through the same reader and identity check as the
# initializers; anything this cannot establish answers "may reach".

const
  shtRela = 4'u32
  shtRel = 9'u32
  shtDynsym = 11'u32
  shfAlloc = 2'u64
  sttGnuIfunc = 10'u8
  emI386 = 3'u16
  emAarch64 = 183'u16
  emRiscv = 243'u16
  maxRelocBytes = 512'u64 * 1024 * 1024
    ## A relocation section larger than this is not read ("may reach").

proc irelativeType(machine: uint16; known: var bool): uint32 =
  ## The machine's IRELATIVE relocation type (its psABI); `known` is false
  ## for a machine this module does not know.
  known = true
  case machine
  of emX86_64: 37'u32
  of emI386: 42'u32
  of emAarch64: 1032'u32
  of emArm: 160'u32
  of emRiscv: 58'u32
  else:
    known = false
    0'u32

proc judgeMappedResolversFrom*(layout: MappedImageLayout; bias: uint;
                               mapped, file: LinuxImageReader):
    InitializerJudgement {.raises: [].} =
  ## Whether the MAPPED object has an IFUNC resolver the loader runs while
  ## relocating it (see the note above): `toolchainOnly` when it has none.
  ## What to examine is taken from the mapped object itself, never from its
  ## file's section headers: its dynamic section (`layout`, from the loader's
  ## program headers) names the relocation tables (DT_RELA, DT_REL, DT_JMPREL
  ## with DT_PLTREL) and the dynamic symbol table (DT_SYMTAB, its length from
  ## DT_HASH or DT_GNU_HASH), and every entry of them is judged, read through
  ## `mapped` (by link-time address). Every byte judged must also equal the
  ## object FILE's byte at the offset its segment maps it from (`file`): that
  ## catches tables rewritten in memory after a resolver ran. Anything that
  ## cannot be read or parsed answers "may reach". Exposed so a test can
  ## drive it over a real loaded object.
  if layout.tooManyLoads:
    return mayReach("it has more loadable segments than the shim inspects")
  if not layout.hasDynamic:
    return InitializerJudgement(toolchainOnly: true)
  if mapped == nil or file == nil:
    return mayReach("no reader of the mapped object or its file")
  proc loadOf(v, len: uint64): int =
    for i, l in layout.loads:
      if v >= l.vaddr and len <= l.memsz and v - l.vaddr <= l.memsz - len:
        return i
    -1
  proc sameInFile(v: uint64; bytes: openArray[byte]): bool =
    ## The file's bytes behind link-time address `v` equal `bytes`.
    let i = loadOf(v, uint64(bytes.len))
    if i < 0 or bytes.len == 0:
      return false
    let l = layout.loads[i]
    if v - l.vaddr + uint64(bytes.len) > l.filesz:
      return false
    var fromFile = newSeq[byte](bytes.len)
    if not file(l.offset + (v - l.vaddr), addr fromFile[0], fromFile.len):
      return false
    for k in 0 ..< bytes.len:
      if fromFile[k] != bytes[k]:
        return false
    true
  proc readChecked(v: uint64; dest: var seq[byte]): bool =
    ## `dest.len` mapped bytes at `v`, which must equal the file's.
    dest.len > 0 and loadOf(v, uint64(dest.len)) >= 0 and
      mapped(v, addr dest[0], dest.len) and sameInFile(v, dest)
  # The ELF header, from the segment that maps the file's start.
  var headerAt = -1
  for i, l in layout.loads:
    if l.offset == 0 and l.filesz >= 52:
      headerAt = i
      break
  if headerAt < 0:
    return mayReach("no loadable segment holds its ELF header")
  var ehdr = newSeq[byte](52)
  if not readChecked(layout.loads[headerAt].vaddr, ehdr):
    return mayReach("its mapped ELF header cannot be read, or differs from " &
      "its file's")
  if ehdr[0] != 0x7f or ehdr[1] != byte('E') or ehdr[2] != byte('L') or
      ehdr[3] != byte('F') or ehdr[5] != 1:
    return mayReach("not a little-endian ELF object")
  let elf64 = ehdr[4] == 2
  if not elf64 and ehdr[4] != 1:
    return mayReach("unknown ELF class")
  let machine = readU16(ehdr, 0x12)
  var knownMachine = false
  let irelative = irelativeType(machine, knownMachine)
  let word = if elf64: 8 else: 4
  # The dynamic section, as the loader left it in memory.
  if layout.dynSize == 0 or layout.dynSize > 1024 * 1024 or
      layout.dynSize mod uint64(2 * word) != 0:
    return mayReach("malformed dynamic section")
  var dyn = newSeq[byte](int(layout.dynSize))
  # Not compared with the file: the loader rewrites its pointers.
  if loadOf(layout.dynVaddr, layout.dynSize) < 0 or
      not mapped(layout.dynVaddr, addr dyn[0], dyn.len):
    return mayReach("its dynamic section cannot be read")
  proc entry(i: int): (uint64, uint64) =
    if elf64: (readU64(dyn, i * 16), readU64(dyn, i * 16 + 8))
    else: (uint64(readU32(dyn, i * 8)), uint64(readU32(dyn, i * 8 + 4)))
  const
    dtNull = 0'u64
    dtPltrelsz = 2'u64
    dtHash = 4'u64
    dtSymtab = 6'u64
    dtRela = 7'u64
    dtRelasz = 8'u64
    dtSyment = 11'u64
    dtRel = 17'u64
    dtRelsz = 18'u64
    dtPltrel = 20'u64
    dtJmprel = 23'u64
    dtGnuHash = 0x6ffffef5'u64
  var rela, relasz, rel, relsz, jmprel, pltrelsz, pltrel, symtab, hash,
      gnuHash, syment = 0'u64
  var hasRela, hasRel, hasJmprel, hasSymtab, hasHash, hasGnuHash = false
  for i in 0 ..< dyn.len div (2 * word):
    let (tag, value) = entry(i)
    case tag
    of dtNull: break
    of dtRela: rela = value; hasRela = true
    of dtRelasz: relasz = value
    of dtRel: rel = value; hasRel = true
    of dtRelsz: relsz = value
    of dtJmprel: jmprel = value; hasJmprel = true
    of dtPltrelsz: pltrelsz = value
    of dtPltrel: pltrel = value
    of dtSymtab: symtab = value; hasSymtab = true
    of dtHash: hash = value; hasHash = true
    of dtGnuHash: gnuHash = value; hasGnuHash = true
    of dtSyment: syment = value
    else: discard
  var ambiguous = false
  proc linkTime(v: uint64): uint64 =
    ## A pointer of the dynamic section as a link-time address: glibc stores
    ## absolute ones on most machines (it relocates them), link-time ones on
    ## a few; whichever lies in the object's segments is the one.
    let asLink = loadOf(v, 1) >= 0
    let asAbs = bias != 0 and v >= uint64(bias) and
      loadOf(v - uint64(bias), 1) >= 0
    if asLink and asAbs:
      ambiguous = true
    if asAbs: v - uint64(bias) else: v
  let relocSize = if elf64: 24 else: 12
  let relSize = if elf64: 16 else: 8
  var tables: seq[(uint64, uint64, int)]
  if hasRela: tables.add (linkTime(rela), relasz, relocSize)
  if hasRel: tables.add (linkTime(rel), relsz, relSize)
  if hasJmprel:
    if pltrel != dtRela and pltrel != dtRel:
      return mayReach("its PLT relocations are of an unknown kind")
    tables.add (linkTime(jmprel), pltrelsz,
                if pltrel == dtRela: relocSize else: relSize)
  if ambiguous:
    return mayReach("its dynamic section's addresses are ambiguous")
  var highestSymbol = -1
    ## The highest symbol index any relocation names: a symbol past the
    ## hash table's reach is still bound when a relocation names it.
  for (at, size, entsize) in tables:
    if size == 0:
      continue
    if not knownMachine:
      return mayReach("its relocations are for a machine whose IRELATIVE " &
        "type is unknown")
    if size mod uint64(entsize) != 0 or size > maxRelocBytes:
      return mayReach("malformed relocation table")
    let count = int(size div uint64(entsize))
    var chunk = newSeq[byte](0)
    var base = 0
    while base < count:
      let n = min(symbolChunk, count - base)
      chunk.setLen(n * entsize)
      if not readChecked(at + uint64(base * entsize), chunk):
        return mayReach("its relocations cannot be read, or differ from " &
          "its file's")
      for k in 0 ..< n:
        let r = k * entsize
        let info = if elf64: readU64(chunk, r + 8)
                   else: uint64(readU32(chunk, r + 4))
        let rtype = if elf64: uint32(info and 0xffffffff'u64)
                    else: uint32(info and 0xff'u64)
        if rtype == irelative:
          return mayReach("it has an IRELATIVE relocation, whose resolver " &
            "the loader runs when it relocates the object")
        let symbol = if elf64: int(info shr 32) else: int(info shr 8)
        highestSymbol = max(highestSymbol, symbol)
      base += n
  # The dynamic symbols: how many, from a hash table.
  if not hasSymtab:
    return InitializerJudgement(toolchainOnly: true)
  let symSize = if elf64: 24 else: 16
  if syment != 0 and syment != uint64(symSize):
    return mayReach("malformed dynamic symbol table")
  var symCount = -1
  if hasHash:
    var h = newSeq[byte](8)
    if not readChecked(linkTime(hash), h):
      return mayReach("its symbol hash table cannot be read")
    symCount = int(readU32(h, 4))
  elif hasGnuHash:
    let at = linkTime(gnuHash)
    var h = newSeq[byte](16)
    if not readChecked(at, h):
      return mayReach("its GNU hash table cannot be read")
    let nbuckets = int(readU32(h, 0))
    let symoffset = int(readU32(h, 4))
    let bloomSize = int(readU32(h, 8))
    if nbuckets <= 0 or nbuckets > 1 shl 24 or bloomSize > 1 shl 24:
      return mayReach("malformed GNU hash table")
    let bucketsAt = at + 16'u64 + uint64(bloomSize * word)
    var buckets = newSeq[byte](nbuckets * 4)
    if not readChecked(bucketsAt, buckets):
      return mayReach("its GNU hash buckets cannot be read")
    var last = 0
    for b in 0 ..< nbuckets:
      last = max(last, int(readU32(buckets, b * 4)))
    if last < symoffset:
      symCount = symoffset
    else:
      let chainAt = bucketsAt + uint64(nbuckets * 4)
      var idx = last
      var link = newSeq[byte](4)
      while true:
        if idx - symoffset > 1 shl 24:
          return mayReach("malformed GNU hash chain")
        if not readChecked(chainAt + uint64((idx - symoffset) * 4), link):
          return mayReach("its GNU hash chain cannot be read")
        if (readU32(link, 0) and 1) != 0:
          break
        inc idx
      symCount = idx + 1
  if ambiguous:
    return mayReach("its dynamic section's addresses are ambiguous")
  if symCount < 0:
    return mayReach("no hash table gives its dynamic symbol count")
  if highestSymbol >= symCount:
    if highestSymbol >= 1 shl 24:
      return mayReach("a relocation names an implausible symbol index")
    symCount = highestSymbol + 1
  let symAt = linkTime(symtab)
  if ambiguous:
    return mayReach("its dynamic section's addresses are ambiguous")
  var chunk = newSeq[byte](0)
  var base = 0
  while base < symCount:
    let n = min(symbolChunk, symCount - base)
    chunk.setLen(n * symSize)
    if not readChecked(symAt + uint64(base * symSize), chunk):
      return mayReach("its dynamic symbols cannot be read, or differ from " &
        "its file's")
    for k in 0 ..< n:
      let sAt = k * symSize
      let info = if elf64: chunk[sAt + 4] else: chunk[sAt + 12]
      let shndx = if elf64: readU16(chunk, sAt + 6) else: readU16(chunk, sAt + 14)
      if (info and 0xf) == sttGnuIfunc and shndx != 0:
        return mayReach("it defines an IFUNC symbol, whose resolver the " &
          "loader runs when it binds it")
    base += n
  InitializerJudgement(toolchainOnly: true)

type CStatfsLi {.importc: "struct statfs", header: "<sys/vfs.h>".} = object
  f_type: clong
var
  SYS_fstatfs_li {.importc: "SYS_fstatfs", header: "<sys/syscall.h>".}: cint
  SYS_getpid_li {.importc: "SYS_getpid", header: "<sys/syscall.h>".}: cint
  SYS_process_vm_readv_li {.importc: "SYS_process_vm_readv",
                            header: "<sys/syscall.h>".}: cint
  ## Raw system calls, never libc's entries, which the program or a
  ## preload can interpose.

proc sameMappedFile(fd: cint; st: Stat; mapsDevice: string;
                    inode: uint64): bool =
  ## Whether the file opened as `fd` (`st`) is the one a mapping names: the
  ## same inode, and the same device as `/proc/self/maps` shows ("MM:mm", in
  ## hex). btrfs, bcachefs and an overlay show another device there than
  ## stat does, so on them the inode alone decides, as it did before.
  if inode != 0 and uint64(st.st_ino) != inode:
    return false
  let parts = mapsDevice.split(':')
  if parts.len != 2:
    return false
  var major, minor: int
  try:
    major = parseHexInt(parts[0])
    minor = parseHexInt(parts[1])
  except ValueError:
    return false
  let dev = uint64(st.st_dev)
  # glibc's makedev encoding.
  let statMajor = int(((dev shr 8) and 0xfff) or ((dev shr 32) and not 0xfff'u64))
  let statMinor = int((dev and 0xff) or ((dev shr 12) and not 0xff'u64))
  if statMajor == major and statMinor == minor:
    return true
  var fs: CStatfsLi
  if rawSyscall6(int(SYS_fstatfs_li), int(fd), cast[int](addr fs), 0, 0, 0,
                 0) != 0:
    return false
  let magic = uint64(fs.f_type) and 0xffffffff'u64
  magic == 0x9123683E'u64 or magic == 0xca451a4e'u64 or
    magic == 0x794c7630'u64

proc judgeMappedResolvers*(path, mapsDevice: string; inode: uint64;
                           bias: uint; layout: MappedImageLayout):
    InitializerJudgement {.raises: [].} =
  ## `judgeMappedResolversFrom` over the object mapped at `bias` (read with
  ## process_vm_readv on this process: an unmapped or unreadable range fails,
  ## never faults), cross-checked against the file at `path`, which must be
  ## the mapped one (`sameMappedFile`: the mapping's inode and device).
  if path.len == 0 or path[0] != '/':
    return mayReach("the object has no file path")
  let fd = posix.open(cstring(path), O_RDONLY or O_CLOEXEC)
  if fd < 0:
    return mayReach("cannot open " & path)
  defer: discard posix.close(fd)
  var st: Stat
  if fstat(fd, st) != 0:
    return mayReach("cannot stat " & path)
  if not sameMappedFile(fd, st, mapsDevice, inode):
    return mayReach(path & " was replaced since it was mapped")
  let reader: LinuxImageReader = proc(offset: uint64; dest: pointer;
                                      len: int): bool
      {.closure, raises: [].} =
    var done = 0
    while done < len:
      let got = pread(fd, cast[pointer](cast[uint](dest) + uint(done)),
                      len - done, Off(offset + uint64(done)))
      if got <= 0:
        return false
      done += int(got)
    true
  let pid = rawSyscall6(int(SYS_getpid_li), 0, 0, 0, 0, 0, 0)
  let mapped: LinuxImageReader = proc(offset: uint64; dest: pointer;
                                      len: int): bool
      {.closure, raises: [].} =
    var local = IOVec(iov_base: dest, iov_len: csize_t(len))
    var remote = IOVec(iov_base: cast[pointer](bias + uint(offset)),
                       iov_len: csize_t(len))
    rawSyscall6(int(SYS_process_vm_readv_li), pid, cast[int](addr local), 1,
                cast[int](addr remote), 1, 0) == len
  result = judgeMappedResolversFrom(layout, bias, mapped, reader)
  if not result.toolchainOnly:
    result.detail = result.detail & " (" & path & ")"

proc judgeResolversFromSectionHeaders*(read: LinuxImageReader;
                               mapped: LinuxImageReader = nil):
    InitializerJudgement {.raises: [].} =
  ## Whether the object in `read` has an IFUNC resolver the loader runs while
  ## relocating it (see the note above): `toolchainOnly` when it has none.
  ## With `mapped` (a reader of the object's mapped image, by link-time
  ## address), every byte judged must equal the byte mapped at its section's
  ## address: `.dynsym` and the relocation sections are loaded and never
  ## rewritten by the loader, so that proves the file read is the one mapped,
  ## on any file system, and catches tables rewritten in memory; a mismatch,
  ## or a mapped range that cannot be read, answers "may reach". Exposed so a
  ## test can drive it over a real compiled object.
  if read == nil:
    return mayReach("no file to read its relocations from")
  var ehdr: array[64, byte]
  if not read(0, addr ehdr[0], 52):
    return mayReach("ELF header unreadable")
  if ehdr[0] != 0x7f or ehdr[1] != byte('E') or ehdr[2] != byte('L') or
      ehdr[3] != byte('F') or ehdr[5] != 1:
    return mayReach("not a little-endian ELF file")
  let elf64 = ehdr[4] == 2
  if not elf64 and ehdr[4] != 1:
    return mayReach("unknown ELF class")
  if elf64 and not read(0, addr ehdr[0], 64):
    return mayReach("ELF header unreadable")
  let machine = readU16(ehdr, 0x12)
  var knownMachine = false
  let irelative = irelativeType(machine, knownMachine)
  let shoff = if elf64: readU64(ehdr, 0x28) else: uint64(readU32(ehdr, 0x20))
  let shentsize = int(readU16(ehdr, if elf64: 0x3a else: 0x2e))
  let shnum = int(readU16(ehdr, if elf64: 0x3c else: 0x30))
  let wantShent = if elf64: 64 else: 40
  if shoff == 0 or shnum == 0:
    return mayReach("no section header table")
  if shentsize != wantShent or shnum > maxSectionCount:
    return mayReach("malformed section header table")
  var shdrs = newSeq[byte](shnum * shentsize)
  if not read(shoff, addr shdrs[0], shdrs.len):
    return mayReach("section header table unreadable")
  let symSize = if elf64: 24 else: 16
  for i in 0 ..< shnum:
    let at = i * shentsize
    let kind = readU32(shdrs, at + 4)
    let flags = if elf64: readU64(shdrs, at + 8) else: uint64(readU32(shdrs, at + 8))
    let offset = if elf64: readU64(shdrs, at + 24) else: uint64(readU32(shdrs, at + 16))
    let size = if elf64: readU64(shdrs, at + 32) else: uint64(readU32(shdrs, at + 20))
    let entsize = if elf64: readU64(shdrs, at + 56) else: uint64(readU32(shdrs, at + 36))
    let address = if elf64: readU64(shdrs, at + 16) else: uint64(readU32(shdrs, at + 12))
    proc sameAsMapped(chunk: openArray[byte]; at: uint64): bool =
      ## The section's bytes at offset `at` equal the mapped ones.
      if mapped == nil:
        return true
      if address == 0 or chunk.len == 0:
        return false
      var image = newSeq[byte](chunk.len)
      if not mapped(address + at, addr image[0], image.len):
        return false
      for i in 0 ..< chunk.len:
        if image[i] != chunk[i]:
          return false
      true
    if kind == shtDynsym:
      if entsize != uint64(symSize) or size mod uint64(symSize) != 0 or
          size > maxSymtabBytes:
        return mayReach("malformed dynamic symbol table")
      var chunk = newSeq[byte](symbolChunk * symSize)
      let count = int(size div uint64(symSize))
      var base = 0
      while base < count:
        let n = min(symbolChunk, count - base)
        if not read(offset + uint64(base * symSize), addr chunk[0],
                    n * symSize):
          return mayReach("dynamic symbol table unreadable")
        if not sameAsMapped(chunk.toOpenArray(0, n * symSize - 1),
                            uint64(base * symSize)):
          return mayReach("its dynamic symbol table differs from the mapped " &
            "object's, or the mapped one cannot be read")
        for k in 0 ..< n:
          let s = k * symSize
          let info = if elf64: chunk[s + 4] else: chunk[s + 12]
          let shndx = if elf64: readU16(chunk, s + 6) else: readU16(chunk, s + 14)
          if (info and 0xf) == sttGnuIfunc and shndx != 0:
            return mayReach("it defines an IFUNC symbol, whose resolver " &
              "the loader runs when it binds it")
        base += n
    elif (kind == shtRela or kind == shtRel) and (flags and shfAlloc) != 0:
      if not knownMachine:
        return mayReach("its relocations are for a machine whose IRELATIVE " &
          "type is unknown")
      let relSize = if kind == shtRela: (if elf64: 24 else: 12)
                    else: (if elf64: 16 else: 8)
      if entsize != uint64(relSize) or size mod uint64(relSize) != 0 or
          size > maxRelocBytes:
        return mayReach("malformed relocation section")
      var chunk = newSeq[byte](symbolChunk * relSize)
      let count = int(size div uint64(relSize))
      var base = 0
      while base < count:
        let n = min(symbolChunk, count - base)
        if not read(offset + uint64(base * relSize), addr chunk[0],
                    n * relSize):
          return mayReach("relocation section unreadable")
        if not sameAsMapped(chunk.toOpenArray(0, n * relSize - 1),
                            uint64(base * relSize)):
          return mayReach("its relocations differ from the mapped object's, " &
            "or the mapped ones cannot be read")
        for k in 0 ..< n:
          let r = k * relSize
          let rtype = if elf64: uint32(readU64(chunk, r + 8) and 0xffffffff'u64)
                      else: readU32(chunk, r + 4) and 0xff'u32
          if rtype == irelative:
            return mayReach("it has an IRELATIVE relocation, whose resolver " &
              "the loader runs when it relocates the object")
        base += n
  InitializerJudgement(toolchainOnly: true)

proc judgeResolvers*(path, mapsDevice: string; inode: uint64; bias: uint):
    InitializerJudgement {.raises: [].} =
  ## `judgeResolversFromReader` over the file at `path`, which must be the
  ## mapped one (`sameMappedFile`: the mapping's inode and device), and
  ## whose judged bytes must equal those mapped at `bias` plus their link-time
  ## addresses, read with process_vm_readv on this process (an unmapped or
  ## unreadable range fails, never faults).
  if path.len == 0 or path[0] != '/':
    return mayReach("the object has no file path")
  let fd = posix.open(cstring(path), O_RDONLY or O_CLOEXEC)
  if fd < 0:
    return mayReach("cannot open " & path)
  defer: discard posix.close(fd)
  var st: Stat
  if fstat(fd, st) != 0:
    return mayReach("cannot stat " & path)
  if not sameMappedFile(fd, st, mapsDevice, inode):
    return mayReach(path & " was replaced since it was mapped")
  let reader: LinuxImageReader = proc(offset: uint64; dest: pointer;
                                      len: int): bool
      {.closure, raises: [].} =
    var done = 0
    while done < len:
      let got = pread(fd, cast[pointer](cast[uint](dest) + uint(done)),
                      len - done, Off(offset + uint64(done)))
      if got <= 0:
        return false
      done += int(got)
    true
  let pid = int(getpid())
  let mapped: LinuxImageReader = proc(offset: uint64; dest: pointer;
                                      len: int): bool
      {.closure, raises: [].} =
    var local = IOVec(iov_base: dest, iov_len: csize_t(len))
    var remote = IOVec(iov_base: cast[pointer](bias + uint(offset)),
                       iov_len: csize_t(len))
    rawSyscall6(int(SYS_process_vm_readv_li), pid, cast[int](addr local), 1,
                cast[int](addr remote), 1, 0) == len
  result = judgeResolversFromSectionHeaders(reader, mapped)
  if not result.toolchainOnly:
    result.detail = result.detail & " (" & path & ")"

proc judgeInitializers*(path: string; inode: uint64;
                        entries: openArray[InitializerEntry];
                        mapsDevice: string): InitializerJudgement
    {.raises: [].} =
  ## `judgeInitializersFromReader` over the file at `path`, which must be the
  ## mapped one: its inode must be `inode` (the mapping's, from
  ## `/proc/self/maps`), as `linuxImageCodeRanges` checks. Runs where the
  ## shim's inline-syscall scans run (its constructor and its `dlopen`
  ## hooks), through the same calls.
  if entries.len == 0:
    return InitializerJudgement(toolchainOnly: true)
  if path.len == 0 or path[0] != '/':
    return mayReach("the object has no file path")
  let fd = posix.open(cstring(path), O_RDONLY or O_CLOEXEC)
  if fd < 0:
    return mayReach("cannot open " & path)
  defer: discard posix.close(fd)
  var st: Stat
  if fstat(fd, st) != 0:
    return mayReach("cannot stat " & path)
  if not sameMappedFile(fd, st, mapsDevice, inode):
    return mayReach(path & " was replaced since it was mapped")
  let reader: LinuxImageReader = proc(offset: uint64; dest: pointer;
                                      len: int): bool
      {.closure, raises: [].} =
    var done = 0
    while done < len:
      let got = pread(fd, cast[pointer](cast[uint](dest) + uint(done)),
                      len - done, Off(offset + uint64(done)))
      if got <= 0:
        return false
      done += int(got)
    true
  result = judgeInitializersFromReader(entries, reader)
  if not result.toolchainOnly:
    result.detail = result.detail & " (" & path & ")"

# THE WINDOW: WHICH OBJECTS' INITIALIZERS RAN SINCE THE LAST SCAN.
#
# The loader's link map is read with `dl_iterate_phdr(3)`
# (https://man7.org/linux/man-pages/man3/dl_iterate_phdr.3.html), which
# glibc walks over every namespace. An object is in the window when its
# (load bias, name) pair was not in the previous snapshot: at shim start-up
# that is the whole start-up closure, after a `dlopen` it is what the call
# added. The shim takes a snapshot just before forwarding each `dlopen`, so
# an object unloaded and loaded again at the same address is in the window
# of the call that reloaded it, whose initializers ran again.
#
# The callback reads each object's initializers while the loader lock is
# held, so the object cannot be unloaded under the read: the `PT_DYNAMIC`
# segment's `DT_INIT`, `DT_INIT_ARRAY` and `DT_INIT_ARRAYSZ`, and the
# array's slots. glibc runs `l_addr + d_ptr` for both tags and never
# rewrites them in the mapped dynamic section (elf/dl-init.c,
# `call_init`), so `d_ptr` is a link-time address; the slots are relocated
# by the time an object's initializers can have run, so each holds a
# run-time address, and the module stores it less the load bias. Every
# address is checked against the object's own `PT_LOAD` segments before it
# is read or recorded: an entry outside the object's executable segments is
# not one this module can name.
#
# The state is C-owned plain data, like `ct_linux_library_scan`'s: a scan
# runs on whichever thread called `dlopen`, and a long-lived Nim heap object
# shared between threads would be allocated on one and freed on another. A
# static mutex serialises the inspections. The caller holds it from the
# snapshot until it has recorded its verdict on every object the snapshot
# took (`lockLibraryInitializerWindow`): once one thread's snapshot has taken
# an object, no other thread's finds it new, so the verdict must be visible
# before any other thread can scan past the object. A fork child whose
# parent had another thread holding it treats the shim's state as torn
# (`libraryInitializerWindowLockFree`).

{.emit: """
#include <link.h>
#include <pthread.h>
#include <string.h>

#define CT_LI_MAX_OBJECTS 512
#define CT_LI_NAME_BYTES (64 * 1024)
#define CT_LI_MAX_ENTRIES 4096
#define CT_LI_MAX_PER_OBJECT 256
#define CT_LI_MAX_LOADS 8

/* Why an object's entries cannot be named (ct_li_object.flags). */
#define CT_LI_OUTSIDE_CODE 1   /* an entry outside its executable segments */
#define CT_LI_UNREADABLE 2     /* its dynamic section or array not readable */
#define CT_LI_TOO_MANY 4       /* more entries than the tables hold */

typedef struct {
  unsigned long addr;
  int name_off;
  int flags;
  int has_init;
  unsigned long init_vaddr;
  int entry_off;
  int entry_count;
  int is_new;
  int has_code;              /* an executable PT_LOAD */
  unsigned long code_vaddr;  /* its p_vaddr: where the object's file is mapped */
  /* Where its dynamic section and loadable segments are (link-time), so the
     IFUNC check reads the MAPPED object's own tables (SEC-835). */
  int has_dynamic;
  unsigned long dyn_vaddr, dyn_size;
  int load_count;            /* -1: more PT_LOADs than CT_LI_MAX_LOADS */
  unsigned long load_vaddr[CT_LI_MAX_LOADS], load_memsz[CT_LI_MAX_LOADS];
  unsigned long load_offset[CT_LI_MAX_LOADS], load_filesz[CT_LI_MAX_LOADS];
} ct_li_object;

static pthread_mutex_t ct_li_mutex = PTHREAD_MUTEX_INITIALIZER;
static ct_li_object ct_li_cur[CT_LI_MAX_OBJECTS];
static char ct_li_cur_names[CT_LI_NAME_BYTES];
static unsigned long ct_li_entries[CT_LI_MAX_ENTRIES];
static int ct_li_cur_count, ct_li_cur_used, ct_li_entries_used, ct_li_overflow;
static unsigned long ct_li_prev_addr[CT_LI_MAX_OBJECTS];
static int ct_li_prev_off[CT_LI_MAX_OBJECTS];
static char ct_li_prev_names[CT_LI_NAME_BYTES];
static int ct_li_prev_count;

/* Whether [vaddr, vaddr + size) lies in one PT_LOAD whose flags include
   `need`. */
static int ct_li_in_segment(const struct dl_phdr_info *info,
                            ElfW(Addr) vaddr, ElfW(Addr) size, ElfW(Word) need) {
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD || (ph->p_flags & need) != need) continue;
    if (vaddr >= ph->p_vaddr && size <= ph->p_memsz &&
        vaddr - ph->p_vaddr <= ph->p_memsz - size)
      return 1;
  }
  return 0;
}

static void ct_li_read_initializers(const struct dl_phdr_info *info,
                                    ct_li_object *o) {
  const ElfW(Phdr) *dynamic = NULL;
  for (int i = 0; i < info->dlpi_phnum; i++)
    if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) dynamic = &info->dlpi_phdr[i];
  if (dynamic == NULL) return;  /* no dynamic section: no DT_INIT either */
  if (dynamic->p_memsz < sizeof(ElfW(Dyn)) ||
      !ct_li_in_segment(info, dynamic->p_vaddr, dynamic->p_memsz, PF_R)) {
    o->flags |= CT_LI_UNREADABLE;
    return;
  }
  const ElfW(Dyn) *dyn = (const ElfW(Dyn) *)(info->dlpi_addr + dynamic->p_vaddr);
  size_t n = dynamic->p_memsz / sizeof(ElfW(Dyn));
  ElfW(Addr) array = 0, array_size = 0;
  int has_array = 0;
  for (size_t i = 0; i < n && dyn[i].d_tag != DT_NULL; i++) {
    if (dyn[i].d_tag == DT_INIT) {
      o->has_init = 1;
      o->init_vaddr = dyn[i].d_un.d_ptr;
    } else if (dyn[i].d_tag == DT_INIT_ARRAY) {
      has_array = 1;
      array = dyn[i].d_un.d_ptr;
    } else if (dyn[i].d_tag == DT_INIT_ARRAYSZ) {
      array_size = dyn[i].d_un.d_val;
    }
  }
  if (o->has_init && !ct_li_in_segment(info, o->init_vaddr, 1, PF_X))
    o->flags |= CT_LI_OUTSIDE_CODE;
  if (!has_array || array_size == 0) return;
  if (array_size % sizeof(ElfW(Addr)) != 0 ||
      !ct_li_in_segment(info, array, array_size, PF_R)) {
    o->flags |= CT_LI_UNREADABLE;
    return;
  }
  size_t count = array_size / sizeof(ElfW(Addr));
  if (count > CT_LI_MAX_PER_OBJECT ||
      ct_li_entries_used + (int)count > CT_LI_MAX_ENTRIES) {
    o->flags |= CT_LI_TOO_MANY;
    return;
  }
  const ElfW(Addr) *slots = (const ElfW(Addr) *)(info->dlpi_addr + array);
  o->entry_off = ct_li_entries_used;
  for (size_t i = 0; i < count; i++) {
    ElfW(Addr) v = slots[i] - info->dlpi_addr;
    if (!ct_li_in_segment(info, v, 1, PF_X)) o->flags |= CT_LI_OUTSIDE_CODE;
    ct_li_entries[ct_li_entries_used++] = (unsigned long)v;
  }
  o->entry_count = (int)count;
}

static int ct_li_collect(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size; (void)data;
  if (ct_li_cur_count >= CT_LI_MAX_OBJECTS) { ct_li_overflow = 1; return 1; }
  const char *name = info->dlpi_name != NULL ? info->dlpi_name : "";
  size_t len = strlen(name);
  if (ct_li_cur_used + (int)len + 1 > CT_LI_NAME_BYTES) {
    ct_li_overflow = 1;
    return 1;
  }
  ct_li_object *o = &ct_li_cur[ct_li_cur_count];
  memset(o, 0, sizeof *o);
  o->addr = (unsigned long)info->dlpi_addr;
  o->name_off = ct_li_cur_used;
  memcpy(ct_li_cur_names + ct_li_cur_used, name, len + 1);
  ct_li_cur_used += (int)len + 1;
  ct_li_read_initializers(info, o);
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
    if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X) != 0 && ph->p_memsz > 0 &&
        !o->has_code) {
      o->has_code = 1;
      o->code_vaddr = (unsigned long)ph->p_vaddr;
    }
    if (ph->p_type == PT_DYNAMIC) {
      o->has_dynamic = 1;
      o->dyn_vaddr = (unsigned long)ph->p_vaddr;
      o->dyn_size = (unsigned long)ph->p_memsz;
    }
    if (ph->p_type == PT_LOAD && o->load_count >= 0) {
      if (o->load_count == CT_LI_MAX_LOADS) {
        o->load_count = -1;
      } else {
        int k = o->load_count++;
        o->load_vaddr[k] = (unsigned long)ph->p_vaddr;
        o->load_memsz[k] = (unsigned long)ph->p_memsz;
        o->load_offset[k] = (unsigned long)ph->p_offset;
        o->load_filesz[k] = (unsigned long)ph->p_filesz;
      }
    }
  }
  ct_li_cur_count++;
  return 0;
}

/* Snapshot the link map and mark the objects absent from the previous one.
   Returns the number of objects, or -1 when the tables overflowed (nothing
   is then known about the window; the previous snapshot is kept). Called
   with ct_li_mutex held. */
static int ct_li_snapshot(void) {
  ct_li_cur_count = 0;
  ct_li_cur_used = 0;
  ct_li_entries_used = 0;
  ct_li_overflow = 0;
  dl_iterate_phdr(ct_li_collect, NULL);
  if (ct_li_overflow) return -1;
  for (int i = 0; i < ct_li_cur_count; i++) {
    const char *name = ct_li_cur_names + ct_li_cur[i].name_off;
    int seen = 0;
    for (int j = 0; j < ct_li_prev_count && !seen; j++)
      seen = ct_li_prev_addr[j] == ct_li_cur[i].addr &&
             strcmp(ct_li_prev_names + ct_li_prev_off[j], name) == 0;
    ct_li_cur[i].is_new = !seen;
  }
  memcpy(ct_li_prev_names, ct_li_cur_names, (size_t)ct_li_cur_used);
  for (int i = 0; i < ct_li_cur_count; i++) {
    ct_li_prev_addr[i] = ct_li_cur[i].addr;
    ct_li_prev_off[i] = ct_li_cur[i].name_off;
  }
  ct_li_prev_count = ct_li_cur_count;
  return ct_li_cur_count;
}

static void ct_li_lock(void) { pthread_mutex_lock(&ct_li_mutex); }
static void ct_li_unlock(void) { pthread_mutex_unlock(&ct_li_mutex); }
static int ct_li_lock_free(void) {
  if (pthread_mutex_trylock(&ct_li_mutex) != 0) return 0;
  pthread_mutex_unlock(&ct_li_mutex);
  return 1;
}
static int ct_li_is_new(int i) { return ct_li_cur[i].is_new; }
static unsigned long ct_li_addr(int i) { return ct_li_cur[i].addr; }
static const char *ct_li_name(int i) { return ct_li_cur_names + ct_li_cur[i].name_off; }
static int ct_li_flags(int i) { return ct_li_cur[i].flags; }
static int ct_li_has_init(int i) { return ct_li_cur[i].has_init; }
static unsigned long ct_li_init_vaddr(int i) { return ct_li_cur[i].init_vaddr; }
static int ct_li_entry_count(int i) { return ct_li_cur[i].entry_count; }
static int ct_li_has_code(int i) { return ct_li_cur[i].has_code; }
static int ct_li_has_dynamic(int i) { return ct_li_cur[i].has_dynamic; }
static unsigned long ct_li_dyn_vaddr(int i) { return ct_li_cur[i].dyn_vaddr; }
static unsigned long ct_li_dyn_size(int i) { return ct_li_cur[i].dyn_size; }
static int ct_li_load_count(int i) { return ct_li_cur[i].load_count; }
static unsigned long ct_li_load(int i, int k, int field) {
  const ct_li_object *o = &ct_li_cur[i];
  switch (field) {
  case 0: return o->load_vaddr[k];
  case 1: return o->load_memsz[k];
  case 2: return o->load_offset[k];
  default: return o->load_filesz[k];
  }
}
static unsigned long ct_li_code_vaddr(int i) { return ct_li_cur[i].code_vaddr; }
static unsigned long ct_li_entry(int i, int k) {
  return ct_li_entries[ct_li_cur[i].entry_off + k];
}
""".}

proc cLiLock() {.importc: "ct_li_lock", nodecl, raises: [].}
proc cLiUnlock() {.importc: "ct_li_unlock", nodecl, raises: [].}
proc cLiLockFree(): cint {.importc: "ct_li_lock_free", nodecl, raises: [].}
proc cLiSnapshot(): cint {.importc: "ct_li_snapshot", nodecl, raises: [].}
proc cLiIsNew(i: cint): cint {.importc: "ct_li_is_new", nodecl, raises: [].}
proc cLiAddr(i: cint): culong {.importc: "ct_li_addr", nodecl, raises: [].}
proc cLiName(i: cint): cstring {.importc: "ct_li_name", nodecl, raises: [].}
proc cLiFlags(i: cint): cint {.importc: "ct_li_flags", nodecl, raises: [].}
proc cLiHasInit(i: cint): cint {.importc: "ct_li_has_init", nodecl, raises: [].}
proc cLiInitVaddr(i: cint): culong
  {.importc: "ct_li_init_vaddr", nodecl, raises: [].}
proc cLiEntryCount(i: cint): cint
  {.importc: "ct_li_entry_count", nodecl, raises: [].}
proc cLiEntry(i, k: cint): culong {.importc: "ct_li_entry", nodecl, raises: [].}
proc cLiHasCode(i: cint): cint {.importc: "ct_li_has_code", nodecl, raises: [].}
proc cLiHasDynamic(i: cint): cint
  {.importc: "ct_li_has_dynamic", nodecl, raises: [].}
proc cLiDynVaddr(i: cint): culong
  {.importc: "ct_li_dyn_vaddr", nodecl, raises: [].}
proc cLiDynSize(i: cint): culong
  {.importc: "ct_li_dyn_size", nodecl, raises: [].}
proc cLiLoadCount(i: cint): cint
  {.importc: "ct_li_load_count", nodecl, raises: [].}
proc cLiLoad(i, k, field: cint): culong
  {.importc: "ct_li_load", nodecl, raises: [].}
proc cLiCodeVaddr(i: cint): culong
  {.importc: "ct_li_code_vaddr", nodecl, raises: [].}

type
  WindowObject* = object
    ## An object that joined the link map in the window, with its
    ## initializers.
    name*: string
      ## As the loader names it: "" for the main program.
    bias*: uint
    flags*: int
      ## Non-zero when its entries could not be read or lie outside its
      ## code (`flagsText`).
    entries*: seq[InitializerEntry]
    codeVaddr*: uint64
      ## The link-time address of its first executable segment, which
      ## locates its file's mapping when it has no initializer to do so
      ## (its IFUNC resolvers are weighed too); 0 with `hasCode` false when
      ## it has none.
    hasCode*: bool
    image*: MappedImageLayout
      ## Where its dynamic section and loadable segments are, from the
      ## loader's program headers: the IFUNC check reads the mapped object's
      ## own tables (`judgeMappedResolvers`).

  LibraryInitializerWindow* = object
    overflowed*: bool
      ## The link map did not fit the snapshot tables: the window is unknown.
    objects*: seq[WindowObject]
      ## The objects new since the previous snapshot that have code, at
      ## least one initializer, or initializers that could not be read.

proc flagsText*(flags: int): string =
  ## Why an object's initializers cannot be named, for a loss detail.
  if (flags and 2) != 0: "its initializers could not be read"
  elif (flags and 4) != 0: "it has more initializers than the shim inspects"
  elif (flags and 1) != 0: "an initializer lies outside its own code"
  else: ""

proc lockLibraryInitializerWindow*() {.raises: [].} =
  ## Take the window's mutex. Hold it across `takeLibraryInitializerWindow`
  ## and the recording of its verdict.
  cLiLock()

proc unlockLibraryInitializerWindow*() {.raises: [].} =
  cLiUnlock()

proc libraryInitializerWindowLockFree*(): bool {.raises: [].} =
  ## In a fork child, the only thread of its process: whether no parent
  ## thread held the window's mutex at the fork, so its snapshot and the
  ## verdicts recorded under it are as some complete inspection left them.
  cLiLockFree() != 0

when defined(ioMonShimForkLockTest):
  proc libraryInitializerWindowTestHoldLock*(hold: bool) {.raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): take or give back the
    ## window's mutex on the calling thread.
    if hold: cLiLock() else: cLiUnlock()

proc takeLibraryInitializerWindow*(): LibraryInitializerWindow
    {.raises: [].} =
  ## Snapshot the link map and return the objects that joined it since the
  ## previous call, with their initializers. The caller holds
  ## `lockLibraryInitializerWindow`. Plain data only crosses from C; the
  ## result is built and freed by the caller on its own thread.
  let count = cLiSnapshot()
  if count < 0:
    result.overflowed = true
    return
  for i in 0'i32 ..< count:
    if cLiIsNew(i) == 0:
      continue
    let flags = int(cLiFlags(i))
    let arrayCount = cLiEntryCount(i)
    let hasCode = cLiHasCode(i) != 0
    if cLiHasInit(i) == 0 and arrayCount == 0 and flags == 0 and not hasCode:
      continue
    var o = WindowObject(name: $cLiName(i), bias: uint(cLiAddr(i)),
                         flags: flags, hasCode: hasCode,
                         codeVaddr: uint64(cLiCodeVaddr(i)))
    o.image.hasDynamic = cLiHasDynamic(i) != 0
    o.image.dynVaddr = uint64(cLiDynVaddr(i))
    o.image.dynSize = uint64(cLiDynSize(i))
    let loads = cLiLoadCount(i)
    o.image.tooManyLoads = loads < 0
    for k in 0'i32 ..< max(loads, 0):
      o.image.loads.add LoadSegment(vaddr: uint64(cLiLoad(i, k, 0)),
        memsz: uint64(cLiLoad(i, k, 1)), offset: uint64(cLiLoad(i, k, 2)),
        filesz: uint64(cLiLoad(i, k, 3)))
    if cLiHasInit(i) != 0:
      o.entries.add InitializerEntry(role: irDtInit,
                                     vaddr: uint64(cLiInitVaddr(i)))
    for k in 0'i32 ..< arrayCount:
      o.entries.add InitializerEntry(role: irInitArray,
                                     vaddr: uint64(cLiEntry(i, k)))
    result.objects.add o
