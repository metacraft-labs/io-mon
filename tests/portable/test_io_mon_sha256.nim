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
