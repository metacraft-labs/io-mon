## The GNU build-id of an ELF file, read from its program headers' `PT_NOTE`
## segments: the bytes the loader maps, so the same bytes the shim reads from
## the loaded object (`ct_linux_loaded_build_id`). Used by a launcher to list
## an object by identity (SEC-747, `FsSnoopRequest.exemptImages`).

import std/streams

proc u16(s: string; at: int; le: bool): int =
  let b0 = int(uint8(s[at]))
  let b1 = int(uint8(s[at + 1]))
  if le: b0 or (b1 shl 8) else: (b0 shl 8) or b1

proc u32(s: string; at: int; le: bool): uint64 =
  var v = 0'u64
  for i in 0 .. 3:
    let b = uint64(uint8(s[at + (if le: i else: 3 - i)]))
    v = v or (b shl (8 * i))
  v

proc u64v(s: string; at: int; le: bool): uint64 =
  var v = 0'u64
  for i in 0 .. 7:
    let b = uint64(uint8(s[at + (if le: i else: 7 - i)]))
    v = v or (b shl (8 * i))
  v

proc elfBuildIdHex*(path: string): string =
  ## The build-id of the ELF file at `path`, as lower-case hex; "" when the
  ## file is not ELF or carries none. Raises IOError when it cannot be read.
  let data = readFile(path)
  if data.len < 64 or data[0 .. 3] != "\x7fELF":
    return ""
  let is64 = data[4] == '\x02'
  let le = data[5] == '\x01'
  let phoff = if is64: int(u64v(data, 32, le)) else: int(u32(data, 28, le))
  let phentsize = if is64: u16(data, 54, le) else: u16(data, 42, le)
  let phnum = if is64: u16(data, 56, le) else: u16(data, 44, le)
  const PtNote = 4'u64
  for i in 0 ..< phnum:
    let ph = phoff + i * phentsize
    if ph + phentsize > data.len:
      return ""
    if u32(data, ph, le) != PtNote:
      continue
    let offset = if is64: int(u64v(data, ph + 8, le)) else: int(u32(data, ph + 4, le))
    let size = if is64: int(u64v(data, ph + 32, le)) else: int(u32(data, ph + 16, le))
    var at = offset
    let stop = min(offset + size, data.len)
    while at + 12 <= stop:
      let namesz = int(u32(data, at, le))
      let descsz = int(u32(data, at + 4, le))
      let kind = u32(data, at + 8, le)
      let name = at + 12
      let desc = name + ((namesz + 3) and not 3)
      let next = desc + ((descsz + 3) and not 3)
      if next > stop or next <= at:
        break
      if kind == 3 and namesz == 4 and data[name .. name + 3] == "GNU\0":
        const digits = "0123456789abcdef"
        for k in 0 ..< descsz:
          let b = uint8(data[desc + k])
          result.add digits[int(b shr 4)]
          result.add digits[int(b and 15)]
        return
      at = next
  ""
