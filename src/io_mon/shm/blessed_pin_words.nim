## The action's blessing pin, carried in io-mon's shared-memory set. The pin
## records the `REPRO_MONITOR_BLESSED_DAEMON` value the action was started
## with; the shim honours that variable only when it equals the pin (see
## `REPRO_MONITOR_BLESSED_DAEMON` in docs/usage.md).
##
## A pin found by path can be forged with links: a step links the host's
## shard files into a directory of its own beside a pin of its own, names the
## link in REPRO_MONITOR_DEP_SHM, and its records still land in the host's
## set. So on this transport the pin travels in the set: two control words of
## shard0 (`IoMonKey`) hold the first 128 bits of SHA-256 over the pin content
## (`io_mon/blessed_daemon.blessedPinContent`), with the top bit of the first
## word set so a written pin is never 0 ("no pin").
##
## WHO WRITES THEM: ONLY THE HOST, once, after it creates the set and before
## it spawns the root (`hostWritePinWords`). No producer path writes them, and
## that is the protection, not the library's monotonic update: a producer holds
## the set mapped writable and could raise the words to a digest of its own.
## `tests/portable/test_io_mon_pin_words_have_one_writer.nim` checks the
## sources: the write primitive is called here, in `hostWritePinWords`, and
## nowhere else in io-mon.
##
## WHO READS THEM: the shim, once, at init, through its producer's own mapping
## (`producerPinWords`), comparing for equality; and the host after the run
## (`hostPinWordsIntact`), which treats a change as a loss.
import std/strutils
import shm_gset
import shm_gset/transport
import ../sha256
import ../blessed_daemon
import ./dep_set_policy

type PinWords* = object
  ok*: bool
    ## False when the words could not be read (the set is unavailable).
  w0*, w1*: uint64

const PinWordsMarker = 1'u64 shl 63
  ## Set in a written pin's first word, so a written pin is never 0.

proc pinDigestWords*(content: string): PinWords =
  ## The words for pin `content`: the first 128 bits of its SHA-256, big
  ## endian, with `PinWordsMarker` set in the first.
  let d = sha256(content)
  var w0, w1: uint64
  for i in 0 ..< 8:
    w0 = (w0 shl 8) or uint64(d[i])
    w1 = (w1 shl 8) or uint64(d[8 + i])
  PinWords(ok: true, w0: w0 or PinWordsMarker, w1: w1)

const PinStampToken* = "pin"
  ## The process-start token carrying the words a shim read (`pinStamp`).

proc pinStamp*(w: PinWords): string =
  ## The words as the process-start token's value: 32 hex digits.
  toHex(w.w0, 16).toLowerAscii & toHex(w.w1, 16).toLowerAscii

proc hostWritePinWords*(path0, content: string): bool =
  ## THE ONE WRITER. Called by the monitor host after it created the set at
  ## `path0` and BEFORE it spawns the root, so no other process has the set
  ## mapped yet. Writes through a core attachment of its own shard0, then
  ## reads the words back. False when the set is unavailable or the words do
  ## not read back as written; the shims then find no matching pin and bless
  ## nothing (fail closed).
  let want = pinDigestWords(content)
  var s = attachSetT(path0, IoMonKey)
  if not s.available:
    return false
  # From 0, before any producer exists: the monotonic update is just a store
  # here. It is not what protects the words (see the module comment).
  discard s.controlWordBumpTo(0, want.w0)
  discard s.controlWordBumpTo(1, want.w1)
  let ok = s.controlWord(0) == want.w0 and s.controlWord(1) == want.w1
  s.detach()
  ok

proc producerPinWords*(p: var SetProducerT[IoMonKey]): PinWords =
  ## The words as the producer `p` sees them, through its own mapping (the
  ## set its records go into). Read-only.
  let a = p.readPolicyWord(0)
  let b = p.readPolicyWord(1)
  if a.status != pwrRead or b.status != pwrRead:
    return PinWords(ok: false)
  PinWords(ok: true, w0: a.value, w1: b.value)

proc hostPinContentFromWords*(requested, enclosingDepShm,
                               enclosingFragmentDir: string): string =
  ## The pin content a monitor host on Linux writes for a root given the
  ## variable value `requested` (compare `blessed_daemon.hostPinContent`, the
  ## file-transport rule). A host that is itself inside a capture passes the
  ## blessing down only when it is the enclosing capture's, judged against the
  ## enclosing set's WORDS, read through a producer attachment of the set the
  ## host's own records go into, never against a pin found by path (which
  ## links can forge). A host inside a capture on the file transport passes
  ## no blessing down: it would have to judge by the enclosing pin file, and
  ## the host process reads that by path, not through the handle its shim
  ## writes its records through. Otherwise, and on any failure to read the
  ## words, `RefusedPinContent`.
  let wanted = blessedPinContent(requested)
  if enclosingDepShm.endsWith(".shard0"):
    var p = attachProducerT(enclosingDepShm, IoMonKey)
    let have = if p.available: producerPinWords(p) else: PinWords(ok: false)
    p.detach()
    let want = pinDigestWords(wanted)
    if have.ok and have.w0 == want.w0 and have.w1 == want.w1: wanted
    else: RefusedPinContent
  elif enclosingFragmentDir.len > 0:
    RefusedPinContent
  else:
    wanted

proc hostPinWordsIntact*(h: var SetHostT[IoMonKey]; content: string): bool =
  ## Whether the words still hold the pin the host wrote for `content`. Read
  ## after the run, before the shards are unioned: anything else means a
  ## process wrote the monitor's own state.
  let want = pinDigestWords(content)
  let a = h.readPolicyWord(0)
  let b = h.readPolicyWord(1)
  a.status == pwrRead and b.status == pwrRead and a.value == want.w0 and
    b.value == want.w1
