## io-mon's key policy for its shared-memory dependency set.
##
## Specification: reprobuild-pm `spec/io-mon-Lossless-Event-Capture.md`
## § 4.3.1a. Element identity is `IdentityKey`'s (the whole record is the
## key, and the home-slot hash is the identity fingerprint), so elements,
## probes and de-duplication are unchanged. What differs is the control block:
## two extra words carry the action's blessing pin
## (`io_mon/shm/blessed_pin_words`), so the format version is io-mon's own and
## a producer built for the previous layout is refused at attach
## (`afKeyDisciplineSkew`) rather than misreading the control block.
import shm_gset

type IoMonKey* = object
  ## Phantom policy type; nothing at run time.

proc identityFp*(_: typedesc[IoMonKey]; blob: openArray[byte];
    keyHash: uint64): uint64 {.inline.} =
  ## As `IdentityKey`'s: key ≡ element, so the home-slot hash is the identity
  ## fingerprint.
  keyHash

proc keyFormatVersion*(_: typedesc[IoMonKey]): uint32 {.inline.} =
  ## "IOM" and layout 1: `IdentityKey`'s discipline plus two control words.
  0x494F4D01'u32

proc extraControlWords*(_: typedesc[IoMonKey]): int {.inline.} =
  ## The blessing pin's two words (`io_mon/shm/blessed_pin_words`).
  2
