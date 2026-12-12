## SHA-256 (io_mon/sha256) against the FIPS 180-4 example vectors
## (https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values):
## the empty message, "abc", the 448-bit and 896-bit two-block messages, and a
## million "a"s. The blessing pin's digest rests on it.
import foreign_preload_isolation

import std/[strutils, unittest]
import io_mon/sha256

proc hex(d: array[32, byte]): string =
  for b in d: result.add toHex(int(b), 2).toLowerAscii

suite "sha256":
  test "FIPS 180-4 example vectors":
    check hex(sha256("")) ==
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    check hex(sha256("abc")) ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    check hex(sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    check hex(sha256("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn" &
        "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")) ==
      "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    check hex(sha256(repeat('a', 1_000_000))) ==
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"

  test "incremental updates in any split give the one-shot digest":
    # A launcher image is hashed in fixed-size reads (io_mon/fs_snoop,
    # `launcherIdentityEntry`; the shim, `exeIsListedLauncher`): every split,
    # across and inside the 64-byte block, must hash as the whole.
    var data = newString(1000)
    for i in 0 ..< data.len: data[i] = char(i mod 251)
    let whole = sha256(data)
    for chunk in [1, 7, 63, 64, 65, 200, 1000]:
      var st = initSha256()
      var off = 0
      while off < data.len:
        let n = min(chunk, data.len - off)
        st.update(data.toOpenArrayByte(off, off + n - 1))
        off += n
      check st.finish() == whole
    check sha256Hex(whole) == hex(whole)
    # The 1 000 000-'a' vector, in 4096-byte reads.
    var st = initSha256()
    let block4k = repeat('a', 4096)
    var left = 1_000_000
    while left > 0:
      let n = min(4096, left)
      st.update(block4k.toOpenArrayByte(0, n - 1))
      left -= n
    check hex(st.finish()) ==
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
