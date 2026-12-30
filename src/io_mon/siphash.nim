## SipHash-2-4, a keyed pseudorandom function with a 128-bit key and a 64-bit
## output.
##
## io-mon uses it to make a name that another local user cannot predict from
## what it can see (src/io_mon/capture_budget.nim, "WHERE THE PAGE LIVES"):
## the key is secret, so outputs reveal nothing about the key or about the
## next output, even to someone who sees earlier ones. A plain hash such as
## FNV-1a has no key and is invertible step by step, so it cannot do this.
##
## Specification and test vectors: Jean-Philippe Aumasson and Daniel J.
## Bernstein, "SipHash: a fast short-input PRF" (2012),
## https://www.aumasson.jp/siphash/siphash.pdf, and the reference
## implementation, https://github.com/veorq/SipHash. Pure computation: no
## allocation and no system call, so it is safe anywhere.

type SipKey* = array[16, byte]

proc rotl(x: uint64; b: int): uint64 {.inline.} =
  (x shl b) or (x shr (64 - b))

proc loadLe(data: openArray[byte]; at: int): uint64 {.inline.} =
  for i in countdown(7, 0):
    result = (result shl 8) or uint64(data[at + i])

proc sipHash24*(key: SipKey; data: openArray[byte]): uint64 {.raises: [].} =
  ## SipHash-2-4 of `data` under `key`: two compression rounds per 8-byte
  ## word, four finalization rounds (section 2 of the paper).
  let k0 = loadLe(key, 0)
  let k1 = loadLe(key, 8)
  var
    v0 = k0 xor 0x736f6d6570736575'u64
    v1 = k1 xor 0x646f72616e646f6d'u64
    v2 = k0 xor 0x6c7967656e657261'u64
    v3 = k1 xor 0x7465646279746573'u64
  template round() =
    v0 += v1; v1 = rotl(v1, 13); v1 = v1 xor v0; v0 = rotl(v0, 32)
    v2 += v3; v3 = rotl(v3, 16); v3 = v3 xor v2
    v0 += v3; v3 = rotl(v3, 21); v3 = v3 xor v0
    v2 += v1; v1 = rotl(v1, 17); v1 = v1 xor v2; v2 = rotl(v2, 32)
  let whole = data.len - data.len mod 8
  var at = 0
  while at < whole:
    let m = loadLe(data, at)
    v3 = v3 xor m
    round(); round()
    v0 = v0 xor m
    at += 8
  # The last word: the remaining bytes, and the length's low byte on top.
  var last = uint64(data.len and 0xff) shl 56
  for i in 0 ..< data.len - whole:
    last = last or (uint64(data[whole + i]) shl (8 * i))
  v3 = v3 xor last
  round(); round()
  v0 = v0 xor last
  v2 = v2 xor 0xff
  round(); round(); round(); round()
  v0 xor v1 xor v2 xor v3
