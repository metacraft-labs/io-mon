import std/[algorithm, atomics, locks, monotimes, os, sets, strutils, tables,
            times]
from io_mon/paths import extendedPath
from io_mon/nested_capture import NestedFolderPrefix, NestedFolderSuffix,
  NestedPendingName, nestedRootEvidenceName
import io_mon/regular_file
export regular_file.NonRegularEntryError

import io_mon/codec
import io_mon/capabilities
import io_mon/types
import io_mon/windows_spawn_record
import io_mon/encode
import io_mon/capture_budget
export encode
import io_mon/shm/dep_queue
# The SET transport (nim-shm-gset, a shared-memory grow-only set) is the
# PRIMARY Linux dependency channel. The producer publishes each observed record
# into a consumer-owned grow-only set through nim-shm-gset's transport surface;
# the shared-memory dependency ring (`dep_queue`) is retained only for
# the legacy ring tests / any non-`.shard0` segment. We still reuse `dep_queue`'s
# `encodeDepRecord` codec to turn a `MonitorRecord` into the opaque element bytes.
import shm_gset/transport as shmset
import io_mon/shm/dep_set_policy
import io_mon/shm/blessed_pin_words

const
  hostUsesFileFallback* = not defined(linux)
    ## The platform boundary for
    ## the ``.iomon-frag`` FILE producer / DEP-FLUSH read-tail / ``.io-mon-reading``
    ## sentinel / sig-safe committed frame / ``FragmentMaxBytesDefault`` byte-cap
    ## and ``mergeFragments``' fragment-dir SCAN + netting.
    ##
    ## ``true``  on macOS / Windows — those shims (``macos_interpose.nim`` /
    ##           ``windows_interpose.nim``) still PRODUCE ``.iomon-frag`` fragments
    ##           (they have no shared-memory producer yet), so the whole file subsystem is
    ##           live for them and the reader still SCANS + NETS the fragment dir.
    ## ``false`` on Linux — the producer publishes into the consumer-owned
    ##           ``nim-shm-gset`` and the CONSUMER's launcher-
    ##           side event-loss also goes into that set (``fs_snoop`` no longer
    ##           writes a ``.iomon-frag``), so the REAL Linux shim flow is file-free
    ##           end-to-end and never scans a fragment dir it did not fill.
    ##
    ## RETIREMENT (per platform, as each arm lands): flip the corresponding OS out
    ## of this predicate and DELETE its file writer + reader scan. Until then the
    ## shared file writer / merge-scan machinery stay COMPILED on every platform —
    ## macOS/Windows NEED them, and io-mon's Linux-run PORTABLE unit tests
    ## (``t0_completeness`` / ``s1_external_content`` / ``parity_with_fs_snoop`` /
    ## ``rd_classification`` / ``sig_safe_committed_frame`` / ``post_fork_sentinel_
    ## hygiene``) drive ``appendFragmentRecord`` / ``mergeFragments`` DIRECTLY as
    ## pure-logic coverage of that shared code, so guarding the symbols off the
    ## Linux build would delete ~90 [OK] of verifiable coverage. Leaving that code
    ## compiled-but-runtime-dead on Linux is deliberate conservative under-guarding.

# Fragment-log performance: the fragment log
# was opened, written, and closed once per emitted record. cmake's
# qt6-base configure issues tens of thousands of probes, so the per-
# record open/close traffic itself doubled the syscalls the monitor
# was supposed to observe — qt6-base configure wall-clock became
# impractical on Linux/macOS hosts (the fragment-dir lookup also
# touched ``createDir`` on every record).
#
# Fix: cache the fragment-log file handle per thread. The fragment
# path is a deterministic function of ``(fragmentDir, osPid,
# threadId)`` and each emitting thread only ever writes to its own
# fragment, so a threadvar slot avoids any cross-thread contention.
# We open lazily with ``fmAppend`` on first emit, encode the record
# into a stack-sized buffer, write the whole frame in a single
# ``writeBuffer`` call, and ``flushFile`` so a SIGKILL leaves any
# committed bytes intact in the OS page cache.
#
# Crash recovery: ``mergeFragments`` uses ``decodeFragmentRecordsTolerant``
# (NEW), which stops at the first truncated frame instead of raising.
# The fragment-log frame format already starts with a u32 length
# prefix, so a partial write is detected by ``pos + length > bytes.len``.
#
# Fragment-log write batching: qt6-base
# configure issues millions of file probes, and even with the
# single-fd-per-thread cache above the per-record
# ``writeBuffer`` + ``flushFile`` call pair drives two syscalls per
# emit (write + fdatasync-style fflush). Throughput plateaued around
# 946K emits/s in the single-fd microbench; for qt6-base + the KF6
# cascade we need another 10x.
#
# Fix: accumulate up to ``FragmentBatchBufLen`` bytes (64 KiB) of
# encoded frames in a per-thread stack-resident byte buffer and flush
# the entire batch in a single ``writeBuffer`` (followed by a single
# ``flushFile``). The encoded-frame protocol is unchanged so the
# tolerant reader continues to recover whole frames from a crash-
# truncated tail. A monotone-clock check on each emit forces a flush
# every ``FragmentBatchMaxAgeNs`` (default 100 ms) so a long-running
# producer with sparse emits doesn't lose more than the most recent
# ~6.4 ms of frames on SIGKILL (per the 64 KiB / 10 MB/s estimate),
# and never more than 100 ms regardless of write rate.
#
# Determinism guard: each batch flush is a contiguous append to the
# per-thread fragment file. Order within a thread is preserved by the
# in-batch buffer order (frames are appended bottom-to-top to a flat
# byte array). Cross-thread order is irrelevant — each thread writes
# to its own fragment file under a deterministic path
# (``fragmentPath(dir, osPid, threadId)``) and the merge step sorts
# by ``(osPid, threadId, seq, kind, path)`` in ``canonicalOrder``, so
# the on-disk batch boundaries leave the canonical depfile byte-
# identical regardless of when each thread flushed.
#
# Crash safety: ``writeBuffer`` of a 64 KiB block is not atomic with
# respect to SIGKILL (POSIX ``write`` may complete partially before
# a kill signal preempts the process). The tolerant reader handles
# this — any partial frame at the tail of the buffer is dropped at
# the next length-prefix boundary that overruns the file. Every
# frame ahead of the partial-tail boundary is byte-identical to what
# the producer wrote.
const
  FragmentDirBufLen = 4096
  FragmentBatchBufLen = 64 * 1024
  ObservationKeySlots = 2048
    ## Size of the table of pure observations a producer thread has already
    ## written to its current fragment (`seenObservationBefore`), kept inline
    ## in the slot: 2048 entries of 16 bytes, 32 KiB. Most processes never
    ## need more. A power of two: the probe is `hash and (cap - 1)`.
  ObservationHeapMaxSlots = 262144
    ## The cap of the heap table a thread moves to when the inline one fills:
    ## it doubles from 4x the inline size up to this (4 MiB, about 196k keys).
    ## Measured on macOS: a monitored build engine's thread observed about
    ## 115k distinct records in four minutes and repeated them far apart, so
    ## a fixed window of a few thousand keys left 2.8x repeats.
  ObservationTableMaxFillPercent = 75
    ## Grow (or, at the cap, clear) past this fill. Clearing can only repeat a
    ## record, never lose one.
  FragmentBatchMaxAgeNs = 100_000_000'i64  # 100 ms
  BatchStalenessProbeInterval = 64        # check time every 64 emits
  FragmentMaxBytesDefault = 2'i64 * 1024 * 1024 * 1024  # 2 GiB
    ## LEAK-GUARD — default hard cap on the on-disk size of a SINGLE
    ## (osPid, threadId) `.iomon-frag` file. The batch buffer above bounds only
    ## the in-MEMORY tail; nothing bounded the FILE, so a monitored process that
    ## OUTLIVES its monitor (a daemon the launcher gave up waiting for — see
    ## `fs_snoop.waitForLinuxInjectedDescendants`, whose grace-period timeout
    ## then removes the fragment dir) kept appending to its cached fd forever.
    ## With the dir gone the fragment inode is UNLINKED but still open, so the
    ## blocks are never reclaimed while the daemon lives — the live-workstation
    ## incident grew ONE such fragment to ~61 GiB and filled the tmpfs. Once a
    ## fragment reaches this cap the producer writes a single event-loss marker
    ## (`mergeFragments` ⇒ `mcIncomplete`, the fail-incomplete contract) and
    ## CLOSES the fd (releasing a deleted inode's blocks); further records for
    ## that producer thread are dropped rather than reopened. The file path is
    ## only the FALLBACK for the shared-memory dep queue, so a well-behaved run
    ## never approaches this. Overridable per process via
    ## `IO_MON_FRAGMENT_MAX_BYTES` (bytes) or `setFragmentByteCap` (tests).
  SigSafeCommittedBufLen* = 256
    ## Max bytes of the pre-encoded async-signal-safe
    ## `read-tail-committed` marker frame stored per fragment slot. The
    ## frame is `4 (length prefix) + 58 (fixed record header) + 4
    ## (empty path len) + 4 (detail len) + detail-bytes`. With
    ## `read-tail-committed run=<64-char-token>`, the detail fits
    ## comfortably under this cap (< 100 bytes); the extra headroom
    ## covers longer run tokens without risking silent truncation.
  ReadingSentinelExt* = ".io-mon-reading"
    ## ROUND-2 R5 — extension of the per-thread "un-flushed read tail" sentinel
    ## file (see `FragmentSlot.readingSentinelActive`). Distinct from `.iomon-frag`
    ## and `.io-mon-report` so the merge's fragment / report scans never collide
    ## with it. RETAINED for warm-restart cleanup of any stale round-2 sidecars;
    ## the live kill-before-flush guard is now the in-fragment marker below.
  ReadTailPendingDetail* = "read-tail-pending"
    ## ROUND-5 F — the in-fragment kill-before-flush marker. A monitored process
    ## that buffers read records writes THIS marker (an `mrEventLoss` frame)
    ## DIRECTLY to its fragment file and flushes it the instant a batch goes
    ## empty→dirty — BEFORE the buffered reads are durable. A matching
    ## `ReadTailCommittedDetail` marker is written after the batch flush makes the
    ## reads durable. `mergeFragments` NETS pending vs committed per (osPid,
    ## threadId): an unmatched pending means the process was killed (SIGKILL / raw
    ## exit / abort — no destructor) with reads still buffered, so the reads were
    ## lost and a real kill-before-flush event-loss is injected (downgrade).
    ##
    ## This replaces the round-2 sidecar sentinel FILE, which a monitored process
    ## could DEFEAT: its path was world-predictable (`repro-reading-<pid>-<tid>`
    ## in the inherited `REPRO_MONITOR_FRAGMENT_DIR`) so a tracee could `unlink`
    ## it, and its create was best-effort so a tracee could `chmod` the dir to make
    ## the create silently fail (research/adversarial-2026-07-round5/machinery
    ## sab_overflow/sab_unlink/sab_chmod). The in-fragment marker rides in the same
    ## file whose truncation/corruption ALREADY fails closed (the corrupt-fragment
    ## downgrade), and it is written through the ALREADY-OPEN fragment fd so a dir
    ## chmod cannot block it. Removing the marker requires corrupting the fragment
    ## (fails closed) or forging a committed frame through the shim's private,
    ## unpredictable fragment fd — far beyond `unlink(predictable-path)`.
  ReadTailCommittedDetail* = "read-tail-committed"
    ## ROUND-5 F — the durability-confirming counterpart of ReadTailPendingDetail;
    ## written directly to the fragment (and flushed) AFTER a batch flush makes the
    ## buffered reads durable. See ReadTailPendingDetail.
  FragmentCapReachedDetail* = "fragment-byte-cap-reached "
    ## LEAK-GUARD — detail prefix of the event-loss marker written when a fragment
    ## reaches `FragmentMaxBytesDefault`/`fragmentByteCap`. It deliberately does
    ## NOT start with `ReadTailPendingDetail`/`ReadTailCommittedDetail`, so the
    ## read-tail netting in `mergeFragments` leaves it in the record set as a REAL
    ## `mrEventLoss`, forcing `mcIncomplete` (fail-incomplete): the capped run is
    ## honestly reported as needing a re-run rather than a false `mcComplete`.

const fragmentFileIsFd = not defined(windows)
  ## HOW THE FRAGMENT WRITER TALKS TO ITS FILE — and why not through stdio on
  ## Linux and macOS.
  ##
  ## The fragment writer runs inside a hook, i.e. inside whatever the host was
  ## doing when it made the observed call — possibly while holding its own
  ## allocator's lock (PartitionAlloc calls `syscall(SYS_mprotect)` under its
  ## lock; rustc's allocator calls `clock_gettime` under its lock). The shim's
  ## OWN allocations are kept off the host's allocator by
  ## `shim/linux_private_heap.c`, but stdio is not the shim's code: glibc's
  ## `fopen` allocates the `FILE` with `malloc`, and glibc routes its internal
  ## `malloc` calls to whatever `malloc` the executable interposes. Opening a
  ## fragment with `open(File)` from such a hook therefore re-entered the host's
  ## allocator and deadlocked it
  ## (`tests/linux/test_io_mon_shim_host_allocator_isolation`).
  ##
  ## So on Linux the fragment handle is a plain file descriptor written with
  ## `write(2)`; nothing on the path allocates outside the shim. Flushing is a
  ## no-op there because nothing is buffered in user space: `write` has
  ## already handed the bytes to the kernel, which is the durability point the
  ## stdio `flushFile` reached (a SIGKILL after it loses nothing).
  ##
  ## macOS has the same hazard through libmalloc: Darwin's `fopen` allocates
  ## the `FILE` and its buffer with `malloc`, and a hook that records from a
  ## signal handler which interrupted the host inside `malloc` would take the
  ## zone lock its own thread holds (libmalloc then kills the process;
  ## `tests/macos/test_io_mon_macos_signal_reentry`). A worker thread opens
  ## and closes its fragment around every record, so any of its records could
  ## be that one. The macOS shim's own allocations come from its private heap
  ## (`shim/macos_private_heap.c`), and its fragment handle is a descriptor
  ## too. The Windows shim keeps `File`: its writer does not have this hazard
  ## under the hosts it monitors today, and its file arm is being retired in
  ## favour of the shared-memory set (`hostUsesFileFallback`).

when fragmentFileIsFd:
  from std/posix import nil

  type FragFile = distinct cint
    ## An open fragment descriptor, or -1. Same verbs as `File` below, so the
    ## writer's call sites read the same on every platform.

  template noFragFile(): FragFile = FragFile(-1)

  proc isNil(f: FragFile): bool {.inline, raises: [].} = cint(f) < 0

  proc getFileHandle(f: FragFile): cint {.inline, raises: [].} = cint(f)

  # THE PINNED FRAGMENT DIRECTORY. A shim that reads a pin from its fragment
  # directory (the blessed daemon's, `io_mon/blessed_daemon`) must write its
  # records into the same directory, or the pin proves nothing: fragment names
  # are predictable, so a build step could make a directory of its own with a
  # matching pin and place, at its child's fragment names, a symlink into the
  # host's directory or a hard link to one of the host's fragment files. So the
  # shim opens its directory ONCE (`openFragmentDirHandle`), and every fragment
  # in it is then opened relative to that handle with `O_NOFOLLOW` and accepted
  # only as a regular file with a single link. While a handle is open, a
  # fragment anywhere else is refused, never opened by path: the same directory
  # spelled differently (`a//b`, `a/./b`, `x/../b`) would otherwise compare
  # unequal and fall back to an open that follows links. With no handle open,
  # fragments are opened by path as before.
  #
  # NO INITIALIZERS: the shim calls in from its dyld constructor, before this
  # module's top-level statements have run, and an initializer would reset what
  # it set. The handle is stored plus one, so the zero value means "none".
  var
    gFragDirFdPlus1: cint
      ## The pinned directory's descriptor plus one; 0 when none is open.
    gFragDirPath: string
      ## The path it was opened by, normalised as `fragmentPath` joins it, so
      ## that the parent of every fragment path built from it compares equal.
    gFragDirOpenPath: string
      ## The path exactly as it was opened, to reopen it by (`pinnedDirFd`):
      ## the kernel resolves `x/..` through `x`, the lexical form does not.
    gFragDirDev: posix.Dev
    gFragDirIno: posix.Ino
      ## Its identity, to tell it from whatever a program leaves at the same
      ## descriptor number after closing it.

  proc openatC(dirFd: cint; path: cstring; flags: cint; mode: posix.Mode): cint
    {.importc: "openat", header: "<fcntl.h>", varargs.}

  var O_DIRECTORY_C {.importc: "O_DIRECTORY", header: "<fcntl.h>".}: cint
    ## Not in `std/posix` on every platform.
  var O_NOFOLLOW_C {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

  template DirOpenFlags(): cint =
    posix.O_RDONLY or O_DIRECTORY_C or O_NOFOLLOW_C or posix.O_CLOEXEC

  proc closeFragmentDirHandle*() {.raises: [].} =
    ## Forget the pinned directory; fragments are opened by path again.
    if gFragDirFdPlus1 > 0:
      discard posix.close(gFragDirFdPlus1 - 1)
    gFragDirFdPlus1 = 0
    gFragDirPath.setLen(0)
    gFragDirOpenPath.setLen(0)

  proc openFragmentDirHandle*(dir: string): cint {.raises: [].} =
    ## Pin `dir` as the fragment directory and return its descriptor (for the
    ## caller to read the blessed-daemon pin from with `readBlessedPinAt`), or
    ## -1 when it cannot be opened as a directory, a symlink included. The
    ## writer owns the descriptor; it is closed on exec (`O_CLOEXEC`).
    closeFragmentDirHandle()
    let fd = posix.open(cstring(dir), DirOpenFlags)
    if fd < 0:
      return -1
    var st: posix.Stat
    if posix.fstat(fd, st) != 0 or not posix.S_ISDIR(st.st_mode):
      discard posix.close(fd)
      return -1
    gFragDirFdPlus1 = fd + 1
    # As `fragmentPath`'s parent will spell it: joined, then the parent.
    gFragDirPath = parentDir(dir / "f")
    gFragDirOpenPath = dir
    gFragDirDev = st.st_dev
    gFragDirIno = st.st_ino
    fd

  proc pinnedDirFd(): cint {.raises: [].} =
    ## The pinned directory's descriptor, checked to still be that directory.
    ## A program may close descriptors it does not know about, and the number
    ## may then name something else; the directory is then reopened by its
    ## path and accepted only if it is the same directory. -1 when it is gone.
    var st: posix.Stat
    let fd = gFragDirFdPlus1 - 1
    if posix.fstat(fd, st) == 0 and st.st_dev == gFragDirDev and
        st.st_ino == gFragDirIno:
      return fd
    let again = posix.open(cstring(gFragDirOpenPath), DirOpenFlags)
    if again < 0:
      return -1
    if posix.fstat(again, st) != 0 or st.st_dev != gFragDirDev or
        st.st_ino != gFragDirIno:
      discard posix.close(again)
      return -1
    # The old number is not closed: it may now be the program's.
    gFragDirFdPlus1 = again + 1
    again

  proc open(f: var FragFile; path: string; mode: FileMode): bool
      {.raises: [].} =
    ## Append-only open, matching `fopen(path, "a")` plus Nim's default of
    ## not leaking the descriptor into exec'd children (O_CLOEXEC). While a
    ## fragment directory is pinned, only a fragment in it is opened, relative
    ## to its handle: no symlink is followed, only a regular file with one
    ## link is accepted, and a path anywhere else is refused.
    ##
    ## `O_NONBLOCK`, and only a regular file is accepted on either branch.
    ## The monitored command can write the fragment directory, so it can put
    ## a FIFO at its own fragment's name; a write-only open of a FIFO with no
    ## reader would otherwise block this process in its own monitor for ever
    ## (POSIX `open(2)`, `O_NONBLOCK`:
    ## https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html).
    ## With `O_NONBLOCK` that open fails (ENXIO) and any other non-regular
    ## entry is refused after `fstat`, so the append fails as for any other
    ## open failure, and the merge grades the entry left at that name as
    ## event loss. `O_NONBLOCK` changes nothing for a regular file.
    doAssert mode == fmAppend
    let Flags = posix.O_WRONLY or posix.O_CREAT or posix.O_APPEND or
      posix.O_CLOEXEC or posix.O_NONBLOCK
    f = noFragFile()
    if gFragDirFdPlus1 > 0:
      if parentDir(path) != gFragDirPath:
        return false
      let dirFd = pinnedDirFd()
      if dirFd < 0:
        return false
      let fd = openatC(dirFd, cstring(extractFilename(path)),
        Flags or O_NOFOLLOW_C, posix.Mode(0o666))
      if fd < 0:
        return false
      var st: posix.Stat
      if posix.fstat(fd, st) != 0 or not posix.S_ISREG(st.st_mode) or
          st.st_nlink != 1:
        discard posix.close(fd)
        return false
      f = FragFile(fd)
      return true
    let fd = posix.open(cstring(path), Flags, posix.Mode(0o666))
    if fd < 0:
      return false
    var st: posix.Stat
    if posix.fstat(fd, st) != 0 or not posix.S_ISREG(st.st_mode):
      discard posix.close(fd)
      return false
    f = FragFile(fd)
    true

  proc writeBuffer(f: FragFile; buffer: pointer; len: Natural): int
      {.raises: [].} =
    ## Write all of `buffer`, retrying on EINTR and short writes; returns the
    ## bytes written (less than `len` only on an error), like `fwrite`.
    var done = 0
    while done < len:
      let n = posix.write(cint(f),
        cast[pointer](cast[uint](buffer) + uint(done)), len - done)
      if n < 0:
        if posix.errno == posix.EINTR: continue
        break
      if n == 0: break
      done += n
    done

  proc flushedToFile(f: FragFile): bool {.inline, raises: [].} =
    ## Nothing is buffered in user space; see `fragmentFileIsFd`.
    true

  proc close(f: FragFile) {.raises: [].} =
    discard posix.close(cint(f))

  proc getFileInfo(f: FragFile): FileInfo {.raises: [OSError].} =
    getFileInfo(FileHandle(cint(f)))
else:
  type FragFile = File
  template noFragFile(): FragFile = nil

  proc c_fflush(f: File): cint
    {.importc: "fflush", header: "<stdio.h>", raises: [].}

  proc flushedToFile(f: FragFile): bool {.inline, raises: [].} =
    ## Hand what stdio buffered to the file. False when that failed (a full
    ## disk), so the bytes are gone although `writeBuffer` accepted them;
    ## `flushFile` does not report it.
    c_fflush(f) == 0

  proc closeFragmentDirHandle*() {.raises: [].} = discard
    ## Windows keeps opening fragments by path (see `fragmentFileIsFd`).

  proc openFragmentDirHandle*(dir: string): cint {.raises: [].} = -1
    ## No pinned directory on Windows: its shim reads no blessed-daemon pin.

type
  ObservationKey = object
    a, b: uint64

  FragmentSlot = object
    # The slot is per-thread state; with ``--mm:orc`` + the
    # ``--app:lib`` LD_PRELOAD shim build, a Nim ``string`` field on
    # a threadvar can trip the orc collector when cmake spawns and
    # tears down hundreds of worker threads (the qtbase configure
    # forks aggressively to run feature probes). Storing the
    # ``fragmentDir`` as a fixed-size POD char buffer plus a length
    # counter keeps the threadvar free of any Nim-runtime heap
    # pointer — every field is a flat value type whose destruction
    # at thread exit is a no-op. The buffer is sized for typical
    # absolute paths plus PATH_MAX headroom; an overrun aborts
    # cleanly before writing anything.
    #
    # Being pure POD is also what lets the ELF arm keep the slot on the C heap
    # (see `fragmentSlotOnHeap`): `calloc` yields a valid all-default slot and
    # `free` needs no destructor.
    isOpen: bool
    file: FragFile
      ## A descriptor on Linux and macOS, a `File` on Windows — see
      ## `fragmentFileIsFd`.
      ## Zero-filled memory is NOT "no file" on Linux (fd 0); `isOpen` is
      ## what says whether `file` is meaningful.
    fileDevice: uint64
    fileId: uint64
    fragmentDirLen: int
    fragmentDirBuf: array[FragmentDirBufLen, char]
    osPid: uint64
    threadId: uint64
    ownerPid: int
      ## The process that OPENED this slot. A fork child inherits the slot
      ## (the parent's descriptor and its in-flight batch) with a different
      ## pid; see `slotInheritedAcrossFork`.
    # Per-thread batch buffer. ``batchLen`` records how
    # many bytes of ``batchBuf`` are currently populated; flush
    # consumes the populated prefix and resets ``batchLen`` to 0.
    # ``batchOpenedAtNs`` records the monotone-clock timestamp at
    # which the first frame of the current batch was appended; the
    # next emit forces a flush when ``now - batchOpenedAtNs`` exceeds
    # ``FragmentBatchMaxAgeNs``.
    batchLen: int
    batchOpenedAtNs: int64
    # Amortise the staleness clock-read over many emits.
    # Reading the monotone clock on every emit costs ~20 ns/call which
    # is the dominant per-record cost once the inlined encoder lands;
    # we instead skip the staleness check entirely until at least
    # ``BatchStalenessProbeInterval`` records have been buffered. The
    # worst-case staleness window is bounded above by 100 ms +
    # (interval * per-emit-cost), still well below the SIGKILL data-
    # loss budget for any realistic emit rate.
    batchProbeCountdown: int
    # ROUND-2 R5 (kill-before-flush): `readingSentinelActive` tracks whether this
    # thread currently has a NON-DURABLE (un-flushed) batch tail on disk-backing.
    # When the batch transitions empty→dirty we drop a tiny sidecar sentinel file
    # next to the fragment; when the batch is flushed (overflow / 100 ms age /
    # explicit flush / clean exit) we remove it. A SIGKILL runs NO destructor, so
    # a process that buffered reads and was killed before its tail flushed leaves
    # the sentinel behind — `mergeFragments` then injects an event-loss and the
    # build downgrades to `mcIncomplete` instead of falsely publishing `mcComplete`
    # minus the lost reads (the round-2 r2_machinery/kill_probe.c defeat). The flag
    # makes the create/remove cost ONE pair of file ops per dirty→clean cycle (≈ per
    # 64 KiB batch on the main thread), not per record.
    readingSentinelActive: bool
    # Async-signal-safe kill-before-flush recovery. The
    # `committedFrame` buffer holds a pre-encoded `read-tail-committed`
    # marker frame for THIS slot's (osPid, threadId), sized to hold the
    # header + a modest run-token suffix. `openFragmentSlot` fills it
    # once; a signal handler can then write it verbatim via raw
    # `write(2)` on the slot's fd — no allocation, no fflush, no locks.
    # A signal-death path uses `committedFrameLen` to bound the write.
    committedFrameLen: int32
    committedFrame: array[SigSafeCommittedBufLen, byte]
    # Index (1-based) of this slot's entry in the process-
    # global open-slot registry, or 0 when the slot is not registered. The
    # registry lets `repro_monitor_shim_shutdown` reach EVERY live thread's
    # batch at process exit (a single call otherwise sees only its own
    # threadvar). Storing the index (not a pointer) keeps the unregister
    # path O(1) and the threadvar free of any Nim runtime heap pointer.
    registryIndex: int
    # LEAK-GUARD — running total of bytes this thread has written to the CURRENT
    # (osPid, threadId) fragment file. `openFragmentSlot` resets it to 0; each
    # successful flush / giant-frame write adds the bytes committed. Once it
    # reaches `fragmentByteCap` the slot is retired (fd closed, `overCap` set).
    fragmentBytes: int64
    # LEAK-GUARD — true once this fragment hit the byte cap and its fd was
    # closed. While set (for the SAME osPid/threadId/fragmentDir) further
    # `appendFragmentRecord` calls are DROPPED instead of reopening the fragment
    # and resuming unbounded growth. A key change (fork child, new thread id)
    # opens a fresh slot via `openFragmentSlot`, which clears this.
    overCap: bool
    batchBuf: array[FragmentBatchBufLen, byte]
    # The pure observations this producer thread has already written to its
    # CURRENT fragment, as two independent 64-bit hashes of their identity key
    # (see `seenObservationBefore`). All zero is empty, which is what `calloc`
    # and a fresh threadvar give. Cleared by `openFragmentSlot`, so a new
    # fragment (a fork child, a new thread, a retired slot) starts empty.
    obsKeys: array[ObservationKeySlots, ObservationKey]
    obsKeyCount: int
    obsHeap: ptr UncheckedArray[ObservationKey]
      ## The grown table (`c_malloc`), nil while the inline one suffices.
    obsHeapCap: int

const
  # Fixed-size process-global registry of open fragment
  # slots. A fixed table (per the milestone spec's "fixed table" option)
  # allocates NO Nim heap on the hot path: registration happens once per
  # thread at first slot open, and each entry is a raw `ptr FragmentSlot`
  # to that thread's slot (its TLS on macOS/Windows, its heap block on
  # the ELF arm — see `fragmentSlotOnHeap`). The cap is generous relative to any realistic
  # monitored-process thread count (cmake/ninja worker pools top out in
  # the low thousands); an overflow simply leaves the extra thread
  # unregistered — its batch still flushes on the eager per-record path
  # and via its own pthread-key thread-exit destructor, so correctness is
  # preserved (only the process-exit sweep can't reach it).
  MaxFragmentSlots = 8192

const fragmentSlotOnHeap = not (defined(macosx) or defined(windows))
  ## WHERE A THREAD'S `FragmentSlot` LIVES — and why it is not plain TLS on
  ## Linux.
  ##
  ## The slot is ~70 KB, almost all of it `batchBuf`. As a `{.threadvar.}` it
  ## lands in the shim's ELF `PT_TLS` segment, and a library loaded through
  ## `LD_PRELOAD` is part of the initial link map, so glibc puts that segment
  ## in the STATIC TLS block. nptl carves the static TLS block out of EVERY
  ## thread's stack, and `allocate_stack` fails `pthread_create` with EINVAL
  ## when a caller-requested stack cannot hold
  ## `guard + static TLS + MINIMAL_REST_STACK`:
  ##   https://sourceware.org/git/?p=glibc.git;a=blob;f=nptl/allocatestack.c
  ## So the shim made every host thread created with an explicit stack of
  ## 64 KiB or less fail — Node 24 printed `pthread_create: Invalid argument`
  ## and a Playwright Chromium launch timed out under monitoring
  ## (regression test
  ## `tests/linux/test_io_mon_shim_static_tls_small_stack_threads`). And the
  ## cost was paid by every thread of every monitored process even though the
  ## Linux shim publishes through the shared-memory set and never opens a
  ## fragment on the normal path.
  ##
  ## On the ELF arm, therefore, TLS holds only a POINTER, and the slot is
  ## `calloc`ed on the thread's first fragment open (`obtainFragmentSlot`) and
  ## freed by the thread-exit destructor (`threadExitFlushSlot`). A thread
  ## that never writes a fragment never allocates one.
  ##
  ## macOS and Windows keep the slot in TLS. Neither carves TLS out of the
  ## thread's stack (dyld allocates a thread's `__thread` block lazily from
  ## the heap; the Windows loader allocates implicit TLS from the process
  ## heap), so they never had this failure — and the macOS shim has no
  ## thread-exit hook that could free a heap slot (worker threads close their
  ## slot after every emit but keep its identity; see
  ## `closeFragmentSlot(retainIdentity)`), so moving it there would only
  ## trade a non-problem for a per-thread leak.

when fragmentSlotOnHeap:
  var fragmentSlotPtr {.threadvar.}: ptr FragmentSlot
    ## nil until this thread's first fragment open; reset to nil by
    ## `releaseFragmentSlot` BEFORE the block is freed.
else:
  var fragmentSlotStorage {.threadvar.}: FragmentSlot

var
  fragmentOpenCount: Atomic[uint64]
  fragmentCloseCount: Atomic[uint64]
  fragmentWriteCount: Atomic[uint64]
  fragmentFlushCount: Atomic[uint64]
  fragmentHandleProbeCount: Atomic[uint64]
  # The registry itself. Guarded by `registryLock`; entries
  # hold the address of a thread's slot (nil == free).
  # `registryCount` is the high-water mark of used indices so the sweep
  # only scans the populated prefix.
  registryLock: Lock
  registryLockReady = false
  registrySlots: array[MaxFragmentSlots, ptr FragmentSlot]
  registryCount: int
  # The process-global producer view of the
  # edge's shared-memory SET (nim-shm-gset), the PRIMARY dependency transport.
  # Attached by `attachDepQueueForShim` when REPRO_MONITOR_DEP_SHM names a
  # `.shard0` path (a set) rather than a legacy ring segment.
  #
  # Unbuffered publish-before-return, and no orphan spill. `appendFragmentRecord` publishes each record here
  # UNBUFFERED and returns; a durable insert (`emInserted`/`emExists`) does NOT
  # travel the file path. On the ACTIVE set path (any `.shard0` REPRO_MONITOR_DEP_SHM,
  # even one that failed to map) the producer NEVER spills to a `.iomon-frag` file
  # (LF-2): a capture that cannot be published is surfaced as `mcIncomplete` (a
  # loss-marker element for oversize, the SIGNALLED `growthFailures` counter for
  # OOM saturation, or — when the shim could not attach at all — the absence of the
  # root process-start that the consumer's root-spawn guard downgrades on). The
  # dormant `.iomon-frag` writer + DEP-FLUSH machinery below stay COMPILED but are
  # reachable only via the legacy ring path or REPRO_MONITOR_DEP_SHM_DISABLE (the
  # golden pure-file baseline).
  setProducer: shmset.SetProducerT[IoMonKey]
  setProducerAttached = false
  # The per-process-INCARNATION identity appended to a SET element
  # (to every element EXCEPT a fact-scoped kind's — see
  # `depIdentityKeepsIncarnation`, and `appendFragmentRecord` for why):
  # the process's real on-disk image path (`/proc/self/exe`, set by the shim via
  # `setDepSetIncarnationImage` at init and re-captured after every exec). This is
  # the REAL exec identity, NOT a synthetic nonce. It exists to keep the pre-exec
  # and post-exec `process-start` of ONE pid distinct: those two records share
  # `seq` (both reset to 1) and pid/ppid/tid, and their `path` (the resolved
  # image) differs only when the image does — a same-image re-exec, or a shim
  # that predates the image field (empty path), makes them byte-identical — so
  # the identity element-key alone could DEDUP the second and break the completeness
  # invariant `startCount == 1 + execCount` — the exec-collision part 1 patched with
  # a random tag. Because the image is per-INCARNATION-constant, a probe storm
  # WITHIN one incarnation still collapses (Candidate-C source-dedup), while a
  # DIFFERENT exec'd image yields a distinct element. It is NOT part of the decoded
  # `MonitorRecord` (`decodeDepRecord` ignores the trailing bytes). Exec
  # generation: the shim now also folds a per-pid EXEC GENERATION (REPRO_MONITOR_EXEC_GEN,
  # incremented across each exec through the child env) into this identity, so a
  # pid that re-execs the SAME image path (the Nix gcc/rustc bash-wrapper that
  # re-execs the real compiler in-place) keeps those byte-identical process-starts
  # DISTINCT — closing the part-2a over-downgrade to `mcIncomplete` that defeated
  # caching for every Nix-toolchain build. The generation is opaque identity bytes
  # here (the shim composes `<image>\x1f<gen>`); the writer stays image-agnostic.
  setElemImage: string
  # A pre-encoded event-loss SET element (built once at attach, so the
  # rare oversize/hard-fail path allocates nothing): inserted when a real record
  # cannot be framed for the set, so the consumer's merge sees `mrEventLoss` and
  # downgrades the edge to `mcIncomplete` (LF-2), never a silent drop.
  setLossElem: array[DepFixedHeaderLen + 64, byte]
  setLossElemLen = 0
  # LEAK-GUARD — process-global per-fragment on-disk byte cap. Resolved ONCE
  # from IO_MON_FRAGMENT_MAX_BYTES on the first fragment open (never from a
  # signal handler) or forced by `setFragmentByteCap`.
  fragmentByteCap: int64 = FragmentMaxBytesDefault
  fragmentByteCapResolved = false

proc c_calloc(count, size: csize_t): pointer
  {.importc: "calloc", header: "<stdlib.h>", raises: [].}
proc c_free(p: pointer) {.importc: "free", header: "<stdlib.h>", raises: [].}
  # The C allocator directly, not Nim's: the block must not belong to a Nim
  # thread-local heap region (it can be reached from the process-exit sweep
  # on another thread), and in the Linux shim `calloc`/`free` are linked to
  # the shim's own mmap-backed heap, which touches neither the host's
  # allocator nor the program break (see `shim/linux_private_heap.c`).

proc peekFragmentSlot(): ptr FragmentSlot {.inline, raises: [].} =
  ## The calling thread's slot, or nil when it has none yet (ELF arm only;
  ## always non-nil on macOS/Windows). NEVER allocates, so it is the accessor
  ## for every path that only inspects or tears down — including the
  ## async-signal-safe `sigSafe*` accessors, for which "no slot" reads exactly
  ## like "slot closed".
  when fragmentSlotOnHeap:
    fragmentSlotPtr
  else:
    addr fragmentSlotStorage

proc obtainFragmentSlot(): ptr FragmentSlot {.raises: [].} =
  ## The calling thread's slot, allocating it on first use (ELF arm). Returns
  ## nil when the allocation fails; the caller must then fall back without a
  ## slot (see `appendFragmentRecordUnbuffered`). Only the fragment-OPEN path
  ## calls this, and that path already heap-allocates (the fragment path
  ## string, `createDir`), so this adds no allocation to a context that had
  ## none. `calloc` zero-fills, which is the slot's default state.
  when fragmentSlotOnHeap:
    if fragmentSlotPtr == nil:
      fragmentSlotPtr = cast[ptr FragmentSlot](
        c_calloc(1, csize_t(sizeof(FragmentSlot))))
    fragmentSlotPtr
  else:
    addr fragmentSlotStorage

proc releaseFragmentSlot() {.raises: [].} =
  ## Free the calling thread's heap slot (ELF arm; a no-op elsewhere, where
  ## the TLS slot dies with the thread). The caller guarantees the slot is
  ## closed AND unregistered: the process-exit sweep only dereferences
  ## registry entries while holding `registryLock`, and `unregisterFragmentSlot`
  ## removes the entry under that same lock, so once it has returned no sweep
  ## can still hold this pointer.
  ##
  ## The TLS pointer is cleared BEFORE the free, behind a signal fence, so a
  ## terminating-signal handler that interrupts this thread sees either the
  ## (closed) live block or nil — never a freed block.
  when fragmentSlotOnHeap:
    let slot = fragmentSlotPtr
    if slot == nil:
      return
    fragmentSlotPtr = nil
    signalFence(moSequentiallyConsistent)
    c_free(slot)

const
  SetProducerBufBytes = 16384
    ## The largest dep-set element key (identity encoding plus the
    ## incarnation-image suffix) the producer frames. A record whose key
    ## exceeds it (a pathological path+detail) is surfaced as a loss element
    ## (LF-2), never a file spill.
  SetProducerStackBytes = 1024
    ## How much of that is encoded on the stack. The key used to be built in a
    ## 16 KiB stack array, which every hooked call that records paid on
    ## whatever stack the HOST gave its thread: a thread created with
    ## PTHREAD_STACK_MIN (16 KiB on x86_64) overflowed its stack inside a
    ## hooked `open` and the process died with SIGSEGV
    ## (`tests/linux/test_io_mon_shim_static_tls_small_stack_threads`).
    ## Real keys are a few hundred bytes (header, a path, the image path), so
    ## a key that does not fit here is retried in a heap buffer of the full
    ## `SetProducerBufBytes`; which records are framable is unchanged.

proc c_malloc(size: csize_t): pointer
  {.importc: "malloc", header: "<stdlib.h>", raises: [].}


proc resolveFragmentByteCap() =
  ## LEAK-GUARD — resolve the per-fragment byte cap ONCE per process from
  ## `IO_MON_FRAGMENT_MAX_BYTES` (a positive byte count; absent / <= 0 /
  ## unparseable ⇒ the built-in default). Called on the first fragment open, so
  ## never from signal context.
  if fragmentByteCapResolved:
    return
  fragmentByteCapResolved = true
  let raw = getEnv("IO_MON_FRAGMENT_MAX_BYTES")
  if raw.len > 0:
    try:
      let n = parseBiggestInt(raw)
      if n > 0: fragmentByteCap = int64(n)
    except ValueError:
      discard

proc setFragmentByteCap*(n: int64) =
  ## LEAK-GUARD — override the per-fragment on-disk byte cap. `n <= 0` restores
  ## the built-in default. Public so regression tests can exercise the cap
  ## without writing gigabytes; also marks the cap resolved so a later open does
  ## not clobber it from the environment.
  fragmentByteCap = if n > 0: n else: FragmentMaxBytesDefault
  fragmentByteCapResolved = true

proc fragmentByteCapValue*(): int64 =
  ## Test/introspection — the currently-effective per-fragment byte cap.
  fragmentByteCap

proc fragmentSlotIsOverCap*(): bool =
  ## Test/introspection — true once the calling thread's fragment hit the byte
  ## cap and its fd was closed (LEAK-GUARD retirement). `sigSafeSlotIsOpen`
  ## reads false in the same state.
  let slot = peekFragmentSlot()
  slot != nil and slot.overCap

type
  DepSetElemFit* = enum
    ## What an element-key call site does when the key does not fit the
    ## buffer it supplied. This is an OVERFLOW policy and nothing else; it says
    ## nothing about what belongs in the key.
    dseRequireFit      ## the whole key must fit or the record is unframable
                       ## (-1): a truncated key for a REAL record could collide
                       ## with another record's, so the caller publishes a loss
                       ## marker instead.
    dseTruncateSuffix  ## fold in as much of the incarnation suffix as fits.
                       ## Only sound where the element merely has to be
                       ## DISTINCT, not faithful — i.e. the loss marker.

proc encodeDepSetElement*(record: MonitorRecord; buf: var openArray[byte];
                          fit = dseRequireFit): int =
  ## **THE** composer of a dep-set element key. Returns the number of
  ## bytes written to `buf`, or -1 if the key does not fit (`dseRequireFit`) or
  ## the record itself cannot be framed.
  ##
  ## WHY THIS PROC EXISTS. Three sites used to encode "what goes in an element
  ## key", and only one of them consulted the predicate that decides it:
  ##
  ##   | site                             | incarnation suffix | consulted it |
  ##   | `appendFragmentRecord` (below)   | per predicate      | yes          |
  ##   | `rebuildDepSetLossElem` (below)  | ALWAYS appended    | no           |
  ##   | `fs_snoop.emitLauncherLossToSet` | NEVER appended     | no           |
  ##
  ## That was harmless only because the latter two publish `mrEventLoss` alone,
  ## which is process-scoped either way — an accident of one kind's
  ## classification, not a property anyone had arranged. The per-fact dedup's
  ## landing comment first claimed `depIdentityScope` was "the one place the decision lives",
  ## review found that false, and the comment was corrected to describe the
  ## duplication. This proc makes the original claim TRUE instead: all three sites
  ## now call this proc, so the answer to "does this kind's key carry the
  ## observer's incarnation?" is derived from `depIdentityKeepsIncarnation`
  ## exactly once, and a kind that changes class moves all three together.
  ##
  ## THE INCARNATION IS NOT A PARAMETER, deliberately. `setElemImage` is read
  ## from here rather than passed in, so a caller cannot supply the wrong one,
  ## and "which incarnation" is not a question a call site is allowed to answer.
  ## In the SHIM it is `<realpath(/proc/self/exe)>\x1f<execGen>`, set by
  ## `setDepSetIncarnationImage` at init and after every exec. In the HOST
  ## process (`fs_snoop`'s launcher-side loss marker) it is EMPTY, because the
  ## host loads no shim and nothing sets it there — so the host's key is the
  ## bare identity, which is byte-for-byte what that site produced before this
  ## composer existed.
  ##
  ## NO HEAP: the caller supplies a stack buffer, keeping this fork/orc-safe on
  ## the shim's publish-before-return hot path.
  let n = encodeDepRecordIdentity(record, buf)
  if n < 0:
    return -1
  if not depIdentityKeepsIncarnation(record.kind):
    # A fact-scoped kind drops the incarnation for the same reason it
    # drops the pid: appending it would defeat the dedup with the very
    # coordinate `depIdentityScope` just ruled incidental.
    return n
  var total = n
  case fit
  of dseRequireFit:
    if n + setElemImage.len > buf.len:
      return -1
    for i in 0 ..< setElemImage.len:
      buf[total] = byte(setElemImage[i]); inc total
  of dseTruncateSuffix:
    var i = 0
    while i < setElemImage.len and total < buf.len:
      buf[total] = byte(setElemImage[i]); inc total; inc i
  total

const CollapsedObservationKinds = {mrPathProbe, mrDirectoryEnumerate,
                                   mrFileOpen, mrFileRead, mrEnvRead}
  ## The record kinds the fragment writer writes once per producer thread and
  ## fragment. Each is a pure input observation whose meaning in the depfile is
  ## "this was observed", which is a set: the shared-memory transport already
  ## keeps one copy per identity key. Kinds whose occurrences or order matter
  ## (process lifecycle, writes, losses, read-tail markers) are not here.

proc observationKeyOf(data: openArray[byte]): ObservationKey {.raises: [].} =
  ## Two independent 64-bit hashes of an identity key: FNV-1a, and a
  ## multiply-xorshift mix with a different seed. A false match would drop a
  ## distinct observation, so 128 bits are kept rather than 64; `a` is forced
  ## odd so no key is the all-zero empty entry.
  var a = 0xcbf29ce484222325'u64
  var b = 0x9e3779b97f4a7c15'u64 xor uint64(data.len)
  for x in data:
    a = (a xor uint64(x)) * 0x100000001b3'u64
    b = (b xor uint64(x)) * 0xff51afd7ed558ccd'u64
    b = b xor (b shr 29)
  ObservationKey(a: a or 1'u64, b: b)

proc emitDepSetElement(record: MonitorRecord): bool {.raises: [].} =
  ## Encode `record`'s dep-set element key and publish it. True when the
  ## outcome needs no loss marker (inserted, already present, saturation that
  ## the producer signals itself, or a consumer that is gone); false when the
  ## record is unframable, the heap retry could not allocate, or the emit was
  ## oversize/unavailable — the caller then publishes the loss element (LF-2).
  ##
  ## The heap retry allocates on the record path, which already allocates
  ## (the record's own strings), from the C heap like the fragment slot, and
  ## frees before returning, so it adds no allocation hazard and no state
  ## that a nested call could clobber. No nested call can occur anyway: every
  ## shim reaches this from `emitRecord` inside `withShimMuted`, so a hook
  ## re-entered on this thread (including from a signal handler) bypasses
  ## recording instead of emitting.
  const durable = {emInserted, emExists, emSaturated, emConsumerGone}
  var small {.noinit.}: array[SetProducerStackBytes, byte]
  let total = encodeDepSetElement(record, small, dseRequireFit)
  if total >= 0:
    return setProducer.emit(small.toOpenArray(0, total - 1)) in durable
  let big = cast[ptr UncheckedArray[byte]](
    c_malloc(csize_t(SetProducerBufBytes)))
  if big == nil:
    return false
  let bigTotal = encodeDepSetElement(record,
    big.toOpenArray(0, SetProducerBufBytes - 1), dseRequireFit)
  if bigTotal >= 0:
    result = setProducer.emit(big.toOpenArray(0, bigTotal - 1)) in durable
  c_free(big)

proc rebuildDepSetLossElem*() =
  ## (LF-2) Pre-encode the event-loss SET element ONCE per attach so
  ## the hot oversize/hard-fail path allocates nothing. The element is a compact
  ## `mrEventLoss` identity record plus whatever of the incarnation-image suffix
  ## the predicate calls for; when a real record cannot be framed for the set,
  ## the producer inserts this so the consumer's merge downgrades the edge to
  ## `mcIncomplete` (never a silent drop).
  ##
  ## The suffix is no longer appended unconditionally here. Composition
  ## goes through `encodeDepSetElement`, so this site derives the answer from
  ## `depIdentityKeepsIncarnation` like every other. It is byte-identical today
  ## (`mrEventLoss` is process-scoped, so the predicate says "keep"), and it
  ## stays correct if that ever stops being true.
  ##
  ## Exported for `tests/portable/test_io_mon_dep_set_element_key`, which grades
  ## this site against the shared composer: dropping the incarnation here used to
  ## redden nothing at all (the per-fact dedup's mutation pass reported
  ## it INERT).
  let lossRec = MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
    detail: "dep-set-capture-loss")
  var buf {.noinit.}: array[DepFixedHeaderLen + 64, byte]
  # `dseTruncateSuffix`: the loss marker's exactness does not matter (ANY
  # distinct mrEventLoss element forces mcIncomplete), so a suffix clipped to
  # the small pre-encoded buffer is harmless — unlike a real record's.
  let total = encodeDepSetElement(lossRec, buf, dseTruncateSuffix)
  # The length is published last, with release order: a signal handler that
  # reads it (`repro_dep_set_signal_loss`) sees either 0 or the whole element.
  atomicStoreN(addr setLossElemLen, 0, ATOMIC_RELEASE)
  if total < 0: return
  for k in 0 ..< total:
    setLossElem[k] = buf[k]
  atomicStoreN(addr setLossElemLen, total, ATOMIC_RELEASE)

proc repro_dep_set_signal_loss*(): cint {.exportc, cdecl, raises: [].} =
  ## Publish the pre-encoded event-loss element into the edge's shared-memory
  ## SET without growing it (`emitNoGrow`), for the Linux shim's inline-syscall
  ## loss reports when no file descriptor can be opened. When shard0 cannot
  ## take the element, the set's growth-failure counter is bumped instead,
  ## which the consumer also grades `mcIncomplete`; in that case the counter
  ## means "the set lacks an element a producer had", not only an OOM growth
  ## failure. Returns 1 when the capture will now read incomplete, 0 when this
  ## process has no set to publish to (file transport, never attached, or the
  ## consumer is gone).
  ##
  ## Async-signal-safe: it reads two plain globals and the producer's cached
  ## shard0 mapping. No allocation, lock, descriptor or system call.
  if not atomicLoadN(addr setProducerAttached, ATOMIC_ACQUIRE):
    return 0
  let n = atomicLoadN(addr setLossElemLen, ATOMIC_ACQUIRE)
  if n <= 0 or n > setLossElem.len:
    return 0
  case setProducer.emitNoGrow(setLossElem.toOpenArray(0, n - 1))
  of emInserted, emExists, emSaturated: 1
  of emConsumerGone, emOversize, emUnavailable: 0

proc depSetLossElement*(): seq[byte] =
  ## Test/introspection — a copy of the currently pre-encoded event-loss SET
  ## element (empty when none is built). Exists so the loss-element key can be
  ## graded against `encodeDepSetElement`; not used on any production path.
  result = newSeq[byte](setLossElemLen)
  for i in 0 ..< setLossElemLen:
    result[i] = setLossElem[i]

proc depSetIncarnationImage*(): string =
  ## Test/introspection — this process's current incarnation identity, i.e. the
  ## suffix `encodeDepSetElement` appends for a kind that keeps one. Empty in any
  ## process that never loaded the shim (every HOST process).
  setElemImage

proc setDepSetIncarnationImage*(image: string) =
  ## Record THIS incarnation's real on-disk image path
  ## (`/proc/self/exe`), the per-incarnation identity appended to every SET
  ## element key (see `setElemImage`). Called by the shim at init and after every
  ## exec (the constructor re-runs), BEFORE the incarnation's process-start is
  ## emitted, so the pre/post-exec process-starts land as DISTINCT set elements
  ## without any synthetic tag. Rebuilds the pre-encoded loss element to carry the
  ## fresh image suffix.
  setElemImage = image
  if setProducerAttached:
    rebuildDepSetLossElem()

proc attachDepQueueForShim*(segmentPath: string) =
  ## Attach the calling PROCESS to the edge's shared-memory dependency SET at
  ## `segmentPath` (the value of `REPRO_MONITOR_DEP_SHM`). Called from
  ## `repro_monitor_shim_init`, and from the fork-child atfork handler after a
  ## detach, so the child maps the segment FRESH rather than inheriting the
  ## parent's fd/mapping. Idempotent.
  ##
  ## TRANSPORT SELECTION by segment name. The
  ## io-mon consumer (fs_snoop) creates a nim-shm-gset and names it via
  ## REPRO_MONITOR_DEP_SHM = its shard0 path (ends `.shard0`), so a `.shard0` value
  ## ⇒ attach the SET (the sole Linux dependency channel; the superseded
  ## shared-memory dependency ring has been removed). A non-`.shard0` value names no transport this
  ## producer understands, so the shim stays on the file path (macOS/Windows arms).
  if segmentPath.len == 0:
    return
  if segmentPath.endsWith(".shard0"):
    if setProducerAttached and setProducer.available:
      return
    setProducer = shmset.attachProducerT(segmentPath, IoMonKey)
    # Release order: `repro_dep_set_signal_loss` may run in a signal handler
    # and must see the whole producer once it sees the flag.
    atomicStoreN(addr setProducerAttached, true, ATOMIC_RELEASE)
    rebuildDepSetLossElem()

proc depSetPinWords*(): PinWords =
  ## The blessing pin's words as THIS process's producer sees them, through
  ## the mapping its records go into (`io_mon/shm/blessed_pin_words`). `ok`
  ## is false when no set is attached. Read-only.
  if not setProducerAttached or not setProducer.available:
    return PinWords(ok: false)
  producerPinWords(setProducer)

proc discardDepQueueAfterFork*(segmentPath: string) =
  ## A fork CHILD inherited the parent's dep-SET mapping COW. Detach it and (if a
  ## segment path is known) re-attach FRESH so the child never publishes through
  ## the parent's inherited fd. Coordinated with the DEP-FLUSH atfork handler
  ## (`discardFragmentSlotAfterFork`) on the platforms that still use the file arm.
  if setProducerAttached:
    atomicStoreN(addr setProducerAttached, false, ATOMIC_RELEASE)
    setProducer.detach()
  attachDepQueueForShim(segmentPath)

proc depSetIsActive*(): bool =
  ## True when the producer attached
  ## to a live nim-shm-gset (the primary transport). Test/introspection.
  setProducerAttached and setProducer.available

proc ensureRegistryLock() {.raises: [].} =
  ## Lazily initialise the registry lock. Idempotent; called
  ## under the same one-time-init discipline as the shim's other locks.
  if not registryLockReady:
    initLock(registryLock)
    registryLockReady = true

proc resetFragmentRegistryLockAfterFork*() {.raises: [].} =
  ## In a fork CHILD, from its atfork child handler: re-initialise the registry
  ## lock if a parent thread held it at the fork instant. That thread does not
  ## exist in the child, so the inherited copy would stay locked forever, and
  ## the child's first record would wait on it while (un)registering its slot.
  ## What the lock guards is reset by the child anyway
  ## (`discardFragmentSlotAfterFork`), so nothing half-updated is used. Only the
  ## macOS shim calls it: POSIX leaves re-initialising a locked mutex undefined
  ## (https://pubs.opengroup.org/onlinepubs/9799919799/functions/pthread_mutex_init.html),
  ## Darwin's `pthread_mutex_init` rewrites the mutex in place, and a fork child
  ## has a single thread, so nothing else is using the old state.
  if not registryLockReady:
    return
  if tryAcquire(registryLock):
    release(registryLock)
  else:
    registryLockReady = false   # `ensureRegistryLock` re-initialises it

when defined(ioMonShimForkLockTest):
  proc fragmentRegistryTestHoldLock*(take: bool) {.raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): take or give back the registry
    ## lock on the calling thread, so a test can fork while it is held.
    ensureRegistryLock()
    if take: acquire(registryLock) else: release(registryLock)

proc registerFragmentSlot(slot: ptr FragmentSlot) {.raises: [].} =
  ## Self-register the CALLING thread's slot in the process-
  ## global registry on first open. Idempotent (a slot already carrying a
  ## registryIndex is left untouched). One lock acquisition per thread per
  ## open, never per emit, so the hot path stays alloc- and contention-free.
  if slot == nil or slot.registryIndex != 0:
    return
  ensureRegistryLock()
  acquire(registryLock)
  var idx = -1
  # Reuse a freed slot if one exists in the populated prefix.
  for i in 0 ..< registryCount:
    if registrySlots[i] == nil:
      idx = i
      break
  if idx < 0 and registryCount < MaxFragmentSlots:
    idx = registryCount
    inc registryCount
  if idx >= 0:
    registrySlots[idx] = slot
    slot.registryIndex = idx + 1   # 1-based; 0 == unregistered.
  release(registryLock)

proc unregisterFragmentSlot() {.raises: [].} =
  ## Self-unregister the calling thread's slot (close /
  ## fork-child reset / thread-exit). Clears the table entry so the
  ## process-exit sweep never dereferences a stale slot pointer — and, on the
  ## ELF arm, so `releaseFragmentSlot` may free the block once this returns.
  let slot = peekFragmentSlot()
  if slot == nil or slot.registryIndex == 0:
    return
  ensureRegistryLock()
  acquire(registryLock)
  let idx = slot.registryIndex - 1
  if idx >= 0 and idx < registryCount and
      registrySlots[idx] == slot:
    registrySlots[idx] = nil
  slot.registryIndex = 0
  release(registryLock)

proc slotFragmentDirEquals(slot: var FragmentSlot; s: string): bool =
  if slot.fragmentDirLen != s.len:
    return false
  for i in 0 ..< s.len:
    if slot.fragmentDirBuf[i] != s[i]:
      return false
  true

proc slotFragmentDirAssign(slot: var FragmentSlot; s: string): bool =
  if s.len >= FragmentDirBufLen:
    return false
  for i in 0 ..< s.len:
    slot.fragmentDirBuf[i] = s[i]
  slot.fragmentDirBuf[s.len] = '\0'
  slot.fragmentDirLen = s.len
  true

proc slotFragmentDir(slot: FragmentSlot): string =
  ## Recover the slot's fragment directory as a string from its POD char buffer.
  result = newString(slot.fragmentDirLen)
  for i in 0 ..< slot.fragmentDirLen:
    result[i] = slot.fragmentDirBuf[i]

proc readingSentinelPath*(fragmentDir: string; osPid, threadId: uint64): string =
  ## ROUND-2 R5 — deterministic path of a thread's "un-flushed read tail" sentinel
  ## file inside `fragmentDir`. Keyed on (osPid, threadId) like the fragment file
  ## itself so one process's worker threads never clobber each other's sentinel.
  fragmentDir / ("repro-reading-" & $osPid & "-" & $threadId & ReadingSentinelExt)

proc fragmentPath*(fragmentDir: string; osPid, threadId: uint64): string
    {.raises: [].}
  ## Forward declaration for cached-handle recovery.

var fragmentRunToken: string
  ## ROUND-5 F — the ` run=<id>` suffix (from the shim's REPRO_MONITOR_SESSION) that
  ## the read-tail markers carry so `dropStaleRunRecords` scopes them to their run,
  ## exactly like process-start. Without it an unstamped marker for a pid that spans
  ## two runs in a REUSED fragment dir is "ambiguous" (dropped + a spurious
  ## downgrade), and a stale killed run could false-downgrade the current one. Set
  ## once by the shim at init via `setFragmentRunToken`; empty for legacy callers.

proc setFragmentRunToken*(token: string) =
  ## Publish the current invocation's ` run=<id>` token (or "") to the fragment
  ## writer so the kill-before-flush markers are run-scoped. Idempotent; call once.
  fragmentRunToken = token

# Precise-attribution diagnostic for kill-before-flush residuals.
#
# The two shim-side upstream fixes (direct-exit + pre-exec flush) cover ONE
# class of escape. Pixman's __repro_provider_compile reproducibly leaves 182
# unmatched read-tail-pending markers. To bisect between the two remaining
# candidates without speculation:
#
#   Candidate 2 (execve flush-vs-exec-transition race): shim's execve hook
#     bailed on shouldBypass() BEFORE flushing, or the flush raced the kernel
#     exec transition. Escape signature: pending marker's ctx carries
#     `phase=execve`.
#
#   Candidate 3 (TLS-inherited shouldBypass gating): child inherits
#     `inForkChild=true` or `disabled>0` after a fork; every hook (including
#     repro_hook_exit) bails, so closeFragmentSlot / matching committed
#     marker are never written. Escape signature: pending marker's ctx
#     carries `bypassed=1` at the last-hook-context sample.
#
# Mechanism: the shim publishes a per-thread "diagnostic context" string via
# setKillDiagContext (called on every hook enter that could alter shouldBypass
# state). writeReadTailMarker embeds it in the marker's detail when
# IO_MON_KILL_DIAG=1 is set. mergeFragments extracts the last-seen ctx from
# each mismatched pending and copies it into the synthetic event-loss detail.
# The kill-before-flush attribution then counts markers by ctx to identify the
# dominant candidate.

const
  KillDiagEnvVar* = "IO_MON_KILL_DIAG"
  KillDiagDeepEnvVar* = "IO_MON_KILL_DIAG_DEEP"
    ## Opt-in super-set of KillDiagEnvVar. When set, the shim's
    ## per-thread diagnostic ctx is augmented with much richer state:
    ## argv[0] + full-argv snapshot at shim init, per-thread last-emit
    ## `record.kind` + `record.path` head, per-thread emit counter,
    ## pid/ppid/tid snapshot. Enables killDiag as well, so a single env
    ## var enables the full attribution path.
  KillDiagCtxTag* = " ctx="
    ## Prefix used in the pending marker's detail to carry the shim's
    ## last-observed diagnostic context; matches `mergeFragments`' regex-free
    ## split so the tag survives the ` run=<id>` suffix.

var killDiagEnabled: bool
var killDiagDeepEnabled: bool
var killDiagChecked: bool

proc killDiagIsOn*(): bool =
  if not killDiagChecked:
    killDiagChecked = true
    let v = getEnv(KillDiagEnvVar)
    let vDeep = getEnv(KillDiagDeepEnvVar)
    killDiagDeepEnabled = vDeep.len > 0 and vDeep != "0"
    # Deep implies base (deep is a super-set of the base ctx sampling).
    killDiagEnabled = killDiagDeepEnabled or (v.len > 0 and v != "0")
  killDiagEnabled

proc killDiagDeepIsOn*(): bool =
  ## TRUE when `IO_MON_KILL_DIAG_DEEP` was set to a non-empty,
  ## non-`0` value at first `killDiagIsOn()` evaluation. Same
  ## check-once-cache semantics as `killDiagIsOn`.
  discard killDiagIsOn()
  killDiagDeepEnabled

var killDiagContext {.threadvar.}: string
  ## Per-thread diagnostic context sampled by the shim on every hook entry
  ## that could change shouldBypass()'s value. writeReadTailMarker embeds
  ## this into the pending marker so kill-before-flush event-loss records
  ## carry attribution when the process later dies un-flushed.

# Extra per-thread deep-attribution slots. All fixed-size POD
# so they survive on threadvar without any Nim runtime allocation and
# they refresh cheaply on every emitRecord. Each is opt-in behind
# `killDiagDeepIsOn()` so the base kill-diag path stays cheap.
const
  DeepArgvBufLen* = 240
    ## Fixed buffer for a cmdline snapshot ("argv0 \x00 argv1 \x00 ..."
    ## as pulled from /proc/self/cmdline, NULs rewritten to spaces).
  DeepLastPathBufLen* = 160
    ## Fixed buffer for the last-observed captured-dependency record's
    ## path prefix.

var killDiagDeepArgvBuf {.threadvar.}: array[DeepArgvBufLen, char]
var killDiagDeepArgvLen {.threadvar.}: int
var killDiagDeepArgvSampled {.threadvar.}: bool
var killDiagDeepLastPathBuf {.threadvar.}: array[DeepLastPathBufLen, char]
var killDiagDeepLastPathLen {.threadvar.}: int
var killDiagDeepLastKind {.threadvar.}: int
var killDiagDeepEmitCount {.threadvar.}: uint32
var killDiagDeepLastHook {.threadvar.}: array[32, char]
var killDiagDeepLastHookLen {.threadvar.}: int
var killDiagDeepSignalCode {.threadvar.}: int
var killDiagDeepShimState {.threadvar.}: int
  ## Bit flags — see `KillDiagShimState*` below. Refreshed at init.

const
  KillDiagShimStateInitialized* = 0x1
  KillDiagShimStateSigHandlersInstalled* = 0x2
  KillDiagShimStateInlinePatchesInstalled* = 0x4

proc setKillDiagContext*(ctx: string) =
  ## Publish the calling thread's diagnostic context. Cheap no-op when
  ## `IO_MON_KILL_DIAG` is off. Callers pass short tokens like
  ## "hook=read bypassed=0" — space-separated key=value pairs.
  if not killDiagIsOn():
    return
  killDiagContext = ctx

proc setKillDiagDeepArgv*(cstrBuf: ptr UncheckedArray[byte]; len: int)
    {.raises: [].} =
  ## Copy up to DeepArgvBufLen-1 bytes of the raw
  ## /proc/self/cmdline snapshot into the thread's argv slot. NUL bytes
  ## are rewritten to spaces on copy so the resulting string is a
  ## single space-separated token. `sampled` toggles TRUE so subsequent
  ## re-invocations are no-ops (argv doesn't change post-exec).
  if not killDiagDeepIsOn():
    return
  if killDiagDeepArgvSampled:
    return
  var n = len
  if n < 0: n = 0
  if n >= DeepArgvBufLen: n = DeepArgvBufLen - 1
  for i in 0 ..< n:
    let b = cstrBuf[i]
    killDiagDeepArgvBuf[i] = (if b == 0'u8: ' ' else: char(b))
  killDiagDeepArgvBuf[n] = '\0'
  killDiagDeepArgvLen = n
  killDiagDeepArgvSampled = true

proc setKillDiagDeepLastPath*(path: string; kind: int) {.raises: [].} =
  ## Remember the last captured-dependency path (up to
  ## DeepLastPathBufLen-1 bytes) + the record kind, so a subsequent
  ## pending marker carries the last-seen emit target. Overwrites on
  ## every call (the marker only needs the latest one).
  if not killDiagDeepIsOn():
    return
  var n = path.len
  if n >= DeepLastPathBufLen: n = DeepLastPathBufLen - 1
  for i in 0 ..< n:
    killDiagDeepLastPathBuf[i] = path[i]
  if n < DeepLastPathBufLen:
    killDiagDeepLastPathBuf[n] = '\0'
  killDiagDeepLastPathLen = n
  killDiagDeepLastKind = kind
  inc killDiagDeepEmitCount

proc setKillDiagDeepLastHook*(hook: string) {.raises: [].} =
  ## Remember the last shim hook the thread entered.
  ## Kept separate from the string ctx (phase=) so a hook that
  ## doesn't own a sampleKillDiag call site can still populate this.
  if not killDiagDeepIsOn():
    return
  var n = hook.len
  if n >= killDiagDeepLastHook.len: n = killDiagDeepLastHook.len - 1
  for i in 0 ..< n:
    killDiagDeepLastHook[i] = hook[i]
  if n < killDiagDeepLastHook.len:
    killDiagDeepLastHook[n] = '\0'
  killDiagDeepLastHookLen = n

proc setKillDiagDeepSignalCode*(signum: int) {.raises: [].} =
  ## Remember the last terminating-signal number the
  ## async-signal-safe handler saw before flushing. Zero means no
  ## signal has arrived.
  if not killDiagDeepIsOn():
    return
  killDiagDeepSignalCode = signum

proc setKillDiagDeepShimState*(state: int) {.raises: [].} =
  ## Refresh the shim's state bitmap (initialized /
  ## sig-handlers installed / inline patches installed) at each
  ## setup milestone in the shim's constructor.
  if not killDiagDeepIsOn():
    return
  killDiagDeepShimState = state

proc appendDeepAscii(buf: var string; src: openArray[char]; maxLen: int) =
  ## Local helper — append at most `maxLen` chars from `src`, replacing
  ## any character NOT in {printable-ASCII except `[` `]`} with `?` so
  ## the ctx string stays regex-safe on the merge side.
  var i = 0
  while i < src.len and i < maxLen:
    let c = src[i]
    if c == '\0': break
    if c >= ' ' and c < 127.char and c != '[' and c != ']':
      buf.add c
    else:
      buf.add '?'
    inc i

proc killDiagContextForMarker(): string =
  if not killDiagIsOn():
    return ""
  if killDiagContext.len == 0 and not killDiagDeepIsOn():
    return ""
  result = KillDiagCtxTag
  if killDiagContext.len > 0:
    result.add killDiagContext
  if killDiagDeepIsOn():
    result.add " emits=" & $killDiagDeepEmitCount
    result.add " shimState=0x" & toHex(killDiagDeepShimState, 2)
    if killDiagDeepSignalCode != 0:
      result.add " sig=" & $killDiagDeepSignalCode
    if killDiagDeepLastKind != 0:
      result.add " lastKind=" & $killDiagDeepLastKind
    if killDiagDeepLastHookLen > 0:
      result.add " lastHook="
      appendDeepAscii(result, killDiagDeepLastHook, killDiagDeepLastHookLen)
    if killDiagDeepLastPathLen > 0:
      result.add " lastPath="
      appendDeepAscii(result, killDiagDeepLastPathBuf,
        killDiagDeepLastPathLen)
    if killDiagDeepArgvLen > 0:
      result.add " argv="
      appendDeepAscii(result, killDiagDeepArgvBuf, killDiagDeepArgvLen)

# Async-signal-safe accessors. A shim signal handler (see
# `installTerminatingSignalHandlers` in linux_preload.nim) can query these
# to write the calling thread's pre-encoded committed-marker frame + any
# in-flight batch buffer to the fragment fd via raw write(2), then close
# the fd — all without allocation, without fflush, without lock acquisition.
# Every accessor returns fixed-size data or bounded pointers into the
# calling thread's slot; no accessor allocates (they use
# `peekFragmentSlot`, never `obtainFragmentSlot`), and a thread with no slot
# yet reads as closed.

proc sigSafeSlotIsOpen*(): bool {.raises: [].} =
  let slot = peekFragmentSlot()
  slot != nil and slot.isOpen

proc sigSafeSlotFd*(): cint {.raises: [].} =
  ## Returns the OS-level file descriptor of the calling thread's
  ## fragment slot, or -1 if no slot is open. `File.getFileHandle` on
  ## POSIX is a thin wrapper around `fileno(3)` — signal-safe per
  ## POSIX.1-2017 Table 2-4.
  let slot = peekFragmentSlot()
  if slot == nil or not slot.isOpen:
    return cint(-1)
  try:
    result = cint(slot.file.getFileHandle())
  except IOError:
    result = cint(-1)

# A thread with no slot yet (ELF arm) reads as closed: device/id 0, nil
# buffers, zero lengths. The C handler checks `sigSafeSlotIsOpen` /
# `sigSafeSlotFd` first, so it never reaches a nil buffer with a non-zero
# length.

proc sigSafeSlotDevice*(): uint64 {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil: 0'u64 else: slot.fileDevice

proc sigSafeSlotFileId*(): uint64 {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil: 0'u64 else: slot.fileId

proc sigSafeBatchPtr*(): pointer {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil: nil else: addr slot.batchBuf[0]

proc sigSafeBatchLen*(): int {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil: 0 else: slot.batchLen

proc sigSafeCommittedPtr*(): pointer {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil: nil else: addr slot.committedFrame[0]

proc sigSafeCommittedLen*(): int {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil: 0 else: int(slot.committedFrameLen)

proc sigSafeMarkSlotClosed*() {.raises: [].} =
  ## Called by the signal handler AFTER it has written the batch +
  ## committed marker + closed the fd via raw syscalls. Marks the slot
  ## bookkeeping as closed so any post-recovery code path (unlikely on
  ## a terminating signal) sees a consistent view. Does NOT close the
  ## Nim `File` handle — the raw `close(2)` already did — so the finalizer
  ## is a POD-only reset. All assignments to fixed-size fields are
  ## async-signal-safe.
  let slot = peekFragmentSlot()
  if slot == nil:
    return
  slot.isOpen = false
  slot.batchLen = 0
  slot.readingSentinelActive = false
  slot.committedFrameLen = 0

const
  DroppedRecordLossSuffix* = "-dropped-record-loss.iomon-frag"
    ## Suffix of the Linux writer's dropped-record files,
    ## `repro-monitor-<pid>-r<run hash>-dropped-record-loss.iomon-frag`: this
    ## process had records it could not write and no budget page to count them
    ## in. Empty; the merge reads its existence (`noteDroppedRecord`).
  DroppedRecordLossDetail* = "monitor records dropped: their fragment " &
    "could not be written"

var droppedRecordRunId: string
  ## The run id a dropped-record file is scoped to (`setDroppedRecordRunId`).

proc setDroppedRecordRunId*(runId: string) =
  ## Name the run whose records this process writes, so that a dropped-record
  ## file left in a reused fragment directory counts for its own run only. Set
  ## once by the shim at init; empty means the run is not known.
  droppedRecordRunId = runId

proc runIdHash(runId: string): string {.raises: [].} =
  ## The run id as a fixed part of a file name (`fnv1aHex`); empty when the
  ## run is not known.
  if runId.len == 0:
    return ""
  fnv1aHex(runId)

when defined(linux):
  type RawSyscall6* = proc (nr, a1, a2, a3, a4, a5, a6: clong): clong
    {.cdecl, gcsafe, raises: [].}
    ## A system call with the kernel's return convention (`-errno`).

  var
    SYS_mknodat_C {.importc: "SYS_mknodat", header: "<sys/syscall.h>".}: clong
    AT_FDCWD_C {.importc: "AT_FDCWD", header: "<fcntl.h>".}: cint
    droppedRecordSyscall: RawSyscall6
      ## The shim's raw entry (`setDroppedRecordSyscall`), nil in a host.

  proc c_syscall(number: clong): clong
    {.importc: "syscall", header: "<unistd.h>", varargs, raises: [].}
    ## `mknodat` itself is a glibc symbol only from 2.33 on.

  proc setDroppedRecordSyscall*(entry: RawSyscall6) =
    ## The shim defines the preloaded `syscall`, so libc's name would lead the
    ## writer back into the shim's own hook. It names its raw entry here, once
    ## at init.
    droppedRecordSyscall = entry

  proc createDroppedRecordFile(fragmentDir: string): bool {.raises: [].} =
    ## True when this process's dropped-record file exists afterwards. Creating
    ## a regular file with mknod(2) opens nothing, so it works in a process
    ## that has no descriptor left. https://man7.org/linux/man-pages/man2/mknod.2.html
    let name = "repro-monitor-" & $getCurrentProcessId() & "-r" &
      runIdHash(droppedRecordRunId) & DroppedRecordLossSuffix
    let dirFd = if gFragDirFdPlus1 > 0: pinnedDirFd() else: -1'i32
    let path = if dirFd >= 0: name else: fragmentDir / name
    let at = clong(if dirFd >= 0: dirFd else: AT_FDCWD_C)
    let mode = clong(posix.S_IFREG or 0o600)
    if droppedRecordSyscall != nil:
      let r = droppedRecordSyscall(SYS_mknodat_C, at,
        cast[clong](cstring(path)), mode, 0, 0, 0)
      return r == 0 or r == -clong(posix.EEXIST)
    c_syscall(SYS_mknodat_C, at, cstring(path), mode, clong(0)) == 0 or
      posix.errno == posix.EEXIST

type
  DroppedRecordCallGate* = proc (strict: bool): bool
    {.cdecl, gcsafe, raises: [].}
    ## Opens a bracket of system calls made for the capture-budget page or a
    ## report: true when they may be made, and `DroppedRecordCallsDone` must
    ## follow. False while an install is pending, and once a seccomp filter
    ## may forbid them: with `strict`, any filter that may be active; without,
    ## only one installed since the image started (`setDroppedRecordCallGate`;
    ## hooks/linux_preload_runtime.nim, "SECCOMP SEEN").
  DroppedRecordCallsDone* = proc () {.cdecl, gcsafe, raises: [].}
  DroppedRecordCallsOk* = proc (): bool {.cdecl, gcsafe, raises: [].}
    ## Inside an open bracket, before each call: false once a filter has been
    ## installed since it opened (an install whose wait ran out), when no
    ## further call may be made.

var
  droppedRecordCallGate: DroppedRecordCallGate
    ## The shim's gate, nil outside a shim (a host process, a test): there
    ## every call may be made.
  droppedRecordCallsDone: DroppedRecordCallsDone
  droppedRecordCallsOk: DroppedRecordCallsOk

proc setDroppedRecordCallGate*(gate: DroppedRecordCallGate;
                               done: DroppedRecordCallsDone;
                               ok: DroppedRecordCallsOk = nil) =
  ## The Linux shim names, once at init, the bracket that tells whether a
  ## seccomp filter was active when it initialised or has been installed
  ## since. A filter can kill the program for any call it does not expect,
  ## so a report with no mapped page then makes none (`noteDroppedRecord`).
  ## The bracket also holds an install back until the calls in flight end,
  ## so a filter another thread installs cannot land between the check and
  ## the call (hooks/linux_preload_runtime.nim, "THE HANDSHAKE"); `ok` is
  ## asked again before each call, here and in the page's mapping
  ## (`capture_budget.setBudgetCallCheck`), and stops the report once a
  ## filter landed anyway.
  droppedRecordCallGate = gate
  droppedRecordCallsDone = done
  droppedRecordCallsOk = ok
  setBudgetCallCheck(ok)

type DroppedRecordCallBracket = enum
  dcRefused   ## no call may be made
  dcFree      ## no gate: calls may be made, nothing was counted
  dcCounted   ## the gate counted the calls in flight: end must uncount

proc beginDroppedRecordCalls(strict: bool): DroppedRecordCallBracket
    {.raises: [].} =
  let gate = droppedRecordCallGate
  if gate == nil: dcFree
  elif gate(strict): dcCounted
  else: dcRefused

proc endDroppedRecordCalls(bracket: DroppedRecordCallBracket) {.raises: [].} =
  ## Uncounts only what `beginDroppedRecordCalls` counted, so a gate set
  ## between the two cannot unbalance the count.
  if bracket == dcCounted:
    droppedRecordCallsDone()

proc mapCaptureBudgetUnderGate*(fragmentDir: string) {.raises: [].} =
  ## Map the run's budget page unless an install is pending or a seccomp
  ## filter was installed since the image started: its calls could then
  ## kill the program (`beginDroppedRecordCalls`). The Linux shim calls it
  ## at init, and the writer at each thread's first fragment open.
  let bracket = beginDroppedRecordCalls(strict = false)
  if bracket == dcRefused:
    return
  try:
    when defined(posix):
      mapCaptureBudget(if gFragDirFdPlus1 > 0: pinnedDirFd() else: -1'i32,
                       fragmentDir)
    else:
      mapCaptureBudget(-1'i32, fragmentDir)
  finally:
    endDroppedRecordCalls(bracket)

proc noteDroppedRecord(fragmentDir: string) {.raises: [].}

when defined(ioMonReportCallsRaceTest):
  proc noteDroppedRecordForTest*(fragmentDir: string) {.raises: [].} =
    ## TEST-ONLY (-d:ioMonReportCallsRaceTest): a report of a dropped
    ## record made with no lock of the shim held, as the eager flush of a
    ## thread other than the main one, a slot's close and the shutdown sweep
    ## make theirs (tests/linux/test_io_mon_linux_dropped_record_is_a_loss.nim).
    noteDroppedRecord(fragmentDir)

proc noteDroppedRecord(fragmentDir: string) {.raises: [].} =
  ## A record of this process could not be written to `fragmentDir`. LEAVE THE
  ## LOSS HERE, not at the caller: the shims swallow every error of this writer
  ## (a monitor must not break the program), so an error alone is a silent drop
  ## (LF-1). The loss must hold whatever the process does next, `_exit` and a
  ## kill included, so nothing is kept in memory to be written later.
  ##
  ## The count in the run's budget page comes first. The page is mapped with
  ## the process's first fragment or inherited across fork, and when it is
  ## mapped the report makes NO system call (`noteDroppedRecordInMappedBudget`):
  ## a program whose seccomp filter kills it for an unexpected call must not
  ## die of a report. A process that has not mapped the page tries to map it
  ## now, and failing that, on Linux, creates an empty file, which needs no
  ## descriptor. Both make system calls, so neither is tried once a seccomp
  ## filter may be active (`beginDroppedRecordCalls`). Where no route is
  ## open the drop is a stated limit, not a report: see
  ## docs/contributors/event-transport-and-loss-freedom.md §4.3.
  if fragmentDir.len == 0:
    return
  if noteDroppedRecordInMappedBudget(fragmentDir):
    return
  let bracket = beginDroppedRecordCalls(strict = true)
  if bracket == dcRefused:
    return
  try:
    when defined(posix):
      mapCaptureBudget(if gFragDirFdPlus1 > 0: pinnedDirFd() else: -1'i32,
                       fragmentDir)
    else:
      mapCaptureBudget(-1'i32, fragmentDir)
    # Counted only in THIS directory's page: another thread of the process
    # may have published another directory's page meanwhile (a host running
    # two runs at once).
    let counted = noteDroppedRecordInMappedBudget(fragmentDir)
    when defined(linux):
      if not counted and (droppedRecordCallsOk == nil or
                          droppedRecordCallsOk()):
        discard createDroppedRecordFile(fragmentDir)
  finally:
    endDroppedRecordCalls(bracket)

proc fragmentHandleIsCurrent(): bool {.raises: [].}
proc reopenFragmentHandle(): bool {.raises: [].}

proc writeReadTailMarker(detail: string) =
  ## ROUND-5 F — write a kill-before-flush bookkeeping marker (`mrEventLoss` with
  ## `detail`, stamped with the current run token) DIRECTLY to the calling thread's
  ## already-open fragment file and flush it, so it is durable independently of the
  ## batch buffer. Keyed on the slot's (osPid, threadId) — and run-scoped via the
  ## token — so `mergeFragments` can net pending vs committed per thread within the
  ## run. Best-effort at the syscall level (a short write / flush failure is
  ## swallowed — it never aborts the monitored process), but UNLIKE the round-2
  ## sidecar it does not depend on a writable directory: the fd is already open, so a
  ## tracee that chmod's the fragment dir cannot block it. A marker that could not be
  ## written is a dropped record like any other (`noteDroppedRecord`), except the
  ## `read-tail-committed` one: without it the pending marker stays unmatched, which
  ## already grades the run incomplete.
  let slot = peekFragmentSlot()
  if slot == nil or not slot.isOpen:
    return
  var written = false
  defer:
    if not written and detail != ReadTailCommittedDetail:
      noteDroppedRecord(slotFragmentDir(slot[]))
  if not fragmentHandleIsCurrent() and not reopenFragmentHandle():
    return
  let marker = MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
    osPid: slot.osPid, threadId: slot.threadId,
    detail: detail & fragmentRunToken & killDiagContextForMarker())
  let frame = encodeFrame(marker)
  try:
    let n = slot.file.writeBuffer(unsafeAddr frame[0], frame.len)
    written = n == frame.len and flushedToFile(slot.file)
  except IOError, OSError:
    discard

proc kindCarriesCapturedDependency(k: MonitorRecordKind): bool {.inline.} =
  ## The kill-before-flush pending sentinel is a CACHE-KEY
  ## soundness guard: an unmatched pending means the process died with
  ## un-flushed CAPTURED-DEPENDENCY records, so `mergeFragments`
  ## downgrades to `mcIncomplete` (re-run the build). But process-
  ## lifecycle records (mrProcessStart, mrProcessExec, mrProcessSpawn,
  ## mrBackendProfile, mrCapabilityGap) DO NOT carry captured
  ## dependencies — losing one only omits a redundant restatement of
  ## the process tree already recorded via its parent's process-spawn
  ## + the ancestor exec events. Firing the pending sentinel for those
  ## records over-nets: a fresh-exec'd process that ONLY got as far as
  ## its shim constructor (`recordProcessStart`) before dying via a
  ## path outside our reach (raw syscall(SYS_exit_group), etc.) writes
  ## a pending it never retires, and mergeFragments false-downgrades
  ## the whole build to mcIncomplete on 182 identical shim-only pids in
  ## the pixman workload of a ReproOS image build (measured by
  ## attributing each of those pids to the shim's exit path).
  ##
  ## Fire the pending sentinel ONLY for records that would actually
  ## lose captured dependencies. The dependency-emitting kinds are the
  ## ones a downstream consumer folds into its cache key:
  ##   mrFileOpen, mrFileRead, mrPathProbe, mrDirectoryEnumerate,
  ##   mrFileWrite, mrIpcConnect, mrLibraryLoad, mrEnvRead,
  ##   mrSysctlRead, mrTimeRead, mrNonDeterminismConsume.
  ## Lifecycle + backend + explicit-loss kinds are excluded.
  case k
  of mrProcessStart, mrProcessExec, mrProcessSpawn,
     mrBackendProfile, mrCapabilityGap, mrEventLoss:
    false
  else:
    true

const LocalFdCreateDetailPrefix* = "chan=localfd role=create"
  ## The exact `detail` prefix the shims stamp on a
  ## local-IPC-fd CREATE record. The run token is appended AFTER the existing
  ## detail (`stampRunId`), so a prefix match identifies the class unambiguously.

proc recordSuppressesOnlyADowngrade(record: MonitorRecord): bool {.inline.} =
  ## True for a record whose ONLY effect downstream is to SUPPRESS a
  ## downgrade, never to add a dependency or to cause one.
  ##
  ## `chan=localfd role=create` is the sole member today: `externalContentLossCount`
  ## consults it exclusively as the right-hand side of a pairing, so losing one can
  ## only leave a consume UNPAIRED — a conservative extra re-run. It can never
  ## produce a false `mcComplete`. Contrast the other `mrExternalContent` roles
  ## (`opaque read`, `shm attach`, `fifo read`), each of which is the thing that
  ## CAUSES a downgrade: losing one of those DOES risk the cardinal sin, so they
  ## stay fully sentinel-guarded.
  record.kind == mrExternalContent and
    record.detail.startsWith(LocalFdCreateDetailPrefix)

proc markReadingSentinel(record: MonitorRecord) =
  ## ROUND-5 F — record that this thread's batch now holds non-durable
  ## CAPTURED-DEPENDENCY bytes, by writing a durable `read-tail-pending`
  ## marker INTO the fragment ONCE per dirty cycle (see
  ## ReadTailPendingDetail for why in-fragment, not a sidecar file).
  ##
  ## Refinement: gate on `kindCarriesCapturedDependency` so a
  ## process-lifecycle-only batch (e.g. shim init emitted its
  ## process-start and the process then died via raw exit_group) does
  ## not fire a pending sentinel it can never retire. The flag itself
  ## still switches only ONCE per dirty→clean cycle (any subsequent
  ## dep-emitting record in the same cycle is a no-op).
  ##
  ## Recording local-fd creates extends the same reasoning from record KIND to a record whose loss is
  ## provably fail-safe: a `localfd create` (see
  ## `recordSuppressesOnlyADowngrade`). Without this, arming the sentinel for a
  ## create re-creates the original sentinel's over-netting in a new place — a process that
  ## calls `pipe()` and then loses its fragment descriptor (the
  ## `test_io_mon_linux_fragment_fd_reuse` tracee hijacks it with `dup2`) writes a
  ## pending it can never retire, and the run false-downgrades on a record that
  ## could not have mattered.
  if not kindCarriesCapturedDependency(record.kind):
    return
  if recordSuppressesOnlyADowngrade(record):
    return
  let slot = peekFragmentSlot()
  if slot == nil or slot.readingSentinelActive or not slot.isOpen:
    return
  writeReadTailMarker(ReadTailPendingDetail)
  slot.readingSentinelActive = true

proc clearReadingSentinel() =
  ## ROUND-5 F — the batch just became durable (flushed); write a matching
  ## `read-tail-committed` marker so `mergeFragments` nets this cycle to zero (a
  ## clean continuation / exit is NOT mistaken for a kill-before-flush).
  let slot = peekFragmentSlot()
  if slot == nil or not slot.readingSentinelActive:
    return
  writeReadTailMarker(ReadTailCommittedDetail)
  slot.readingSentinelActive = false

proc fragmentLogOpenCount*(): uint64 =
  ## Return the lifetime number of fragment-log
  ## ``open()`` calls observed in this process. Tests assert this stays
  ## constant across a burst of ``appendFragmentRecord`` calls on the
  ## same (osPid, threadId, fragmentDir) — the previous implementation
  ## incremented this once per call; the cached implementation
  ## increments it exactly once per (thread, fragmentDir) pair.
  fragmentOpenCount.load(moRelaxed)

proc resetFragmentLogOpenCount*() =
  ## Test-only — reset the open counter between scenarios.
  fragmentOpenCount.store(0, moRelaxed)

proc fragmentLogCloseCount*(): uint64 =
  ## Return the lifetime number of times the writer closed a fragment handle
  ## that `fragmentLogOpenCount` counted as opened. Each handle is closed
  ## exactly once, so the close count never exceeds the open count; a close
  ## count above it is a second close of a descriptor number the tracee may
  ## already have reused. It can fall below: `reopenFragmentHandle` detaches a
  ## replaced handle without closing it, and the signal handler's raw
  ## `close(2)` (`sigSafeMarkSlotClosed`) is not counted.
  fragmentCloseCount.load(moRelaxed)

proc resetFragmentLogCloseCount*() =
  ## Test-only — reset the close counter between scenarios.
  fragmentCloseCount.store(0, moRelaxed)

proc fragmentLogWriteCount*(): uint64 =
  ## Return the lifetime number of underlying
  ## ``writeBuffer`` calls the batched fragment writer issued. Tests
  ## assert this rises slowly relative to record count (a burst of N
  ## records that fit in the batch buffer should issue ceil(N / B)
  ## writes, not N).
  fragmentWriteCount.load(moRelaxed)

proc resetFragmentLogWriteCount*() =
  ## Test-only — reset the write counter between scenarios.
  fragmentWriteCount.store(0, moRelaxed)

proc fragmentLogFlushCount*(): uint64 =
  ## Return the lifetime number of
  ## ``flushFile`` calls the batched writer issued. One flush per
  ## batch write.
  fragmentFlushCount.load(moRelaxed)

proc resetFragmentLogFlushCount*() =
  ## Test-only — reset the flush counter between scenarios.
  fragmentFlushCount.store(0, moRelaxed)

proc fragmentLogHandleProbeCount*(): uint64 =
  ## Return the lifetime number of descriptor-identity probes
  ## (``fragmentHandleIsCurrent``, one ``fstat`` each) the fragment writer
  ## issued. Every probe is a syscall, so tests assert it scales with the
  ## number of flushes and markers, never with the number of appended
  ## records: a per-record probe puts a syscall back on the batched hot path
  ## that write batching exists to keep syscall-free.
  fragmentHandleProbeCount.load(moRelaxed)

proc resetFragmentLogHandleProbeCount*() =
  ## Test-only — reset the identity-probe counter between scenarios.
  fragmentHandleProbeCount.store(0, moRelaxed)

proc captureFragmentHandleIdentity(): bool {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil:
    return false
  try:
    let info = getFileInfo(slot.file)
    slot.fileDevice = uint64(info.id.device)
    slot.fileId = uint64(info.id.file)
    result = true
  except IOError, OSError:
    result = false

proc fragmentHandleIsCurrent(): bool {.raises: [].} =
  let slot = peekFragmentSlot()
  if slot == nil or not slot.isOpen or slot.file.isNil:
    return false
  discard fragmentHandleProbeCount.fetchAdd(1, moRelaxed)
  try:
    let info = getFileInfo(slot.file.getFileHandle())
    result = uint64(info.id.device) == slot.fileDevice and
      uint64(info.id.file) == slot.fileId
  except IOError, OSError:
    result = false

proc reopenFragmentHandle(): bool {.raises: [].} =
  ## The descriptor may have been replaced through a hidden libc call or raw
  ## syscall. Do not fclose the stale FILE because that descriptor number may
  ## now belong to the tracee; detach it and reopen the same fragment instead.
  let slot = peekFragmentSlot()
  if slot == nil:
    return false
  let path = fragmentPath(slotFragmentDir(slot[]),
    slot.osPid, slot.threadId)
  var reopened = false
  defer:
    # The batch goes with the slot (the next open starts an empty one), and
    # not every caller raises.
    if not reopened and slot.batchLen > 0:
      noteDroppedRecord(slotFragmentDir(slot[]))
  slot.file = noFragFile()
  try:
    if not open(slot.file, extendedPath(path), fmAppend):
      slot.isOpen = false
      unregisterFragmentSlot()
      return false
  except IOError, OSError, ValueError:
    slot.isOpen = false
    unregisterFragmentSlot()
    return false
  if not captureFragmentHandleIdentity():
    try: close(slot.file)
    except IOError, OSError: discard
    slot.file = noFragFile()
    slot.isOpen = false
    unregisterFragmentSlot()
    return false
  discard fragmentOpenCount.fetchAdd(1, moRelaxed)
  reopened = true
  true

proc fragmentSlotOwnsDescriptor*(fd: cint): bool {.raises: [].} =
  ## True when ``fd`` is the calling thread's open fragment descriptor AND it
  ## still refers to the fragment file. A shim ``close`` hook asks this before
  ## routing a tracee's ``close(fd)`` through ``closeFragmentSlot``.
  ##
  ## The number alone is not ownership: the tracee can replace the descriptor
  ## (``dup2`` over it, or a raw close followed by an open that reuses the
  ## number) and later close ITS file under that number. The append path does
  ## not probe identity per record, so the slot can still name a replaced
  ## number when that close arrives. Here the stale handle is detached and the
  ## fragment reopened on a fresh descriptor (never closed — the number is the
  ## tracee's), and the answer is false, so the hook lets the tracee's close
  ## proceed instead of swallowing it and leaking the tracee's descriptor.
  let slot = peekFragmentSlot()
  if fd < 0 or slot == nil or not slot.isOpen or slot.file.isNil:
    return false
  if sigSafeSlotFd() != fd:
    return false
  if fragmentHandleIsCurrent():
    return true
  discard reopenFragmentHandle()
  false

proc retireFragmentSlot(slot: ptr FragmentSlot; detail: string) {.raises: [].}

proc accountFragmentBytes(written: int) =
  ## LEAK-GUARD — record `written` on-disk bytes against the calling thread's
  ## current fragment and, once the running total reaches `fragmentByteCap`,
  ## RETIRE the fragment: write a single event-loss marker so `mergeFragments`
  ## downgrades the run to `mcIncomplete` (fail-incomplete), then CLOSE the fd.
  ##
  ## Closing the fd is the load-bearing half of the fix: if the launcher already
  ## removed the fragment dir (the daemon-outlives-monitor case), the fragment
  ## inode is unlinked and only this fd keeps its blocks alive; closing releases
  ## them and stops all further growth. The slot keeps its
  ## (osPid, threadId, fragmentDir) key plus `overCap`, so `appendFragmentRecord`
  ## drops later records for this producer thread instead of reopening and
  ## resuming unbounded growth. A different key (fork child / new thread) opens a
  ## fresh, uncapped fragment via `openFragmentSlot`.
  let slot = peekFragmentSlot()
  if slot == nil or slot.overCap or not slot.isOpen:
    return
  # The run's byte budget (`io_mon/capture_budget`): every producer adds what
  # it wrote; past the budget each retires its fragment with a named loss.
  var budgetUsed, budget: int64
  if chargeCaptureBudget(written, budgetUsed, budget):
    retireFragmentSlot(slot, CaptureBudgetLossDetail & "used=" & $budgetUsed &
      " budget=" & $budget & " ")
    return
  slot.fragmentBytes += int64(written)
  if slot.fragmentBytes < fragmentByteCap:
    return
  # Cap reached — mark the run incomplete through the already-open fd (a dir
  # chmod / removal cannot block it), then retire the fd.
  retireFragmentSlot(slot, FragmentCapReachedDetail)

proc retireFragmentSlot(slot: ptr FragmentSlot; detail: string) {.raises: [].} =
  ## Retire this producer thread's fragment: write one loss record with
  ## `detail` through the open descriptor (none when `detail` is empty), then
  ## close it and mark the slot `overCap`, so `appendFragmentRecord` drops this
  ## key's later records instead of reopening the fragment.
  if detail.len > 0:
    writeReadTailMarker(detail)
  slot.overCap = true
  clearReadingSentinel()
  try:
    close(slot.file)
  except IOError, OSError:
    discard
  discard fragmentCloseCount.fetchAdd(1, moRelaxed)
  slot.isOpen = false
  slot.batchLen = 0
  slot.batchOpenedAtNs = 0
  slot.batchProbeCountdown = 0
  slot.readingSentinelActive = false
  # Leave osPid/threadId/fragmentDir set so the drop guard in
  # `appendFragmentRecord` recognises this retired producer key.
  unregisterFragmentSlot()

proc discardFragmentSlotAfterFork*() {.raises: [].}

proc slotInheritedAcrossFork(slot: ptr FragmentSlot): bool {.inline.} =
  ## Is this open slot the PARENT's, inherited by a fork child? Its batch
  ## then holds the parent's frames (the parent flushes its own copy) and
  ## its descriptor shares the parent's open file description, so the same
  ## file offset: flushing it from the child duplicates the parent's frames
  ## and races the parent's writes into an interleaved, corrupt fragment.
  ## Checked where a batch would be flushed, because a fork child can emit
  ## (and exit) before any fork hook of its own runs: on macOS, libsystem's
  ## fork child handlers read the environment, which the shim records.
  ##
  ## On Linux the slot may instead be the parent's OWN memory: a `vfork`
  ## child (and a CLONE_VM process) runs in the suspended parent's address
  ## space and sees its thread's slot under the parent's pid. Nothing here
  ## can tell that from a private copy, so on Linux such a slot is never
  ## flushed, dropped or closed by the child (the FOREIGN SLOT note in
  ## `appendFragmentRecord`).
  slot.isOpen and slot.ownerPid != 0 and
    slot.ownerPid != getCurrentProcessId()

proc flushFragmentBatch*() =
  ## Flush the in-flight batch buffer (if any)
  ## to the cached fragment file. Public so external code (close,
  ## merge, test teardown) can force a sync point without closing the
  ## file handle. If the slot is not open or the batch is empty, the
  ## call is a no-op.
  let slot = peekFragmentSlot()
  if slot == nil or not slot.isOpen or slot.batchLen == 0:
    return
  if slotInheritedAcrossFork(slot):
    when defined(linux):
      # Another process's batch: the parent flushes it, from its private copy
      # after a fork or from this very memory after a vfork child's exec or
      # exit. Leave it exactly as it is (the FOREIGN SLOT note in
      # `appendFragmentRecord`).
      return
    else:
      # A fork child flushing the parent's batch: drop it, never write it.
      discardFragmentSlotAfterFork()
      return
  if not fragmentHandleIsCurrent() and not reopenFragmentHandle():
    raiseEnvelopeError(eeMalformed,
      "cannot recover externally replaced iomon fragment handle")
  let bufLen = slot.batchLen
  var written = false
  try:
    written = slot.file.writeBuffer(addr slot.batchBuf[0], bufLen) == bufLen and
      flushedToFile(slot.file)
  except IOError, OSError:
    discard                              # stdio's writeBuffer raises
  if not written:
    # Drain whatever we managed, reset the buffer so we don't replay
    # bytes on the next flush, and raise — the producer cannot
    # recover from a short write, so its records are a loss.
    noteDroppedRecord(slotFragmentDir(slot[]))
    slot.batchLen = 0
    slot.batchOpenedAtNs = 0
    raiseEnvelopeError(eeMalformed,
      "short write to iomon fragment for osPid=" & $slot.osPid &
      " threadId=" & $slot.threadId)
  discard fragmentWriteCount.fetchAdd(1, moRelaxed)
  discard fragmentFlushCount.fetchAdd(1, moRelaxed)
  slot.batchLen = 0
  slot.batchOpenedAtNs = 0
  slot.batchProbeCountdown = 0
  # ROUND-2 R5 — the buffered tail is now on disk; the kill-before-flush window
  # is closed for this batch, so retire the sentinel.
  clearReadingSentinel()
  # LEAK-GUARD — account the just-committed bytes; retires the fragment (closes
  # the fd, drops further records) once it reaches `fragmentByteCap`.
  accountFragmentBytes(bufLen)

proc resetObservationTable(slot: ptr FragmentSlot) {.raises: [].}

proc closeFragmentSlot*(retainIdentity = false) =
  ## Force the calling thread's cached fragment-log handle (if any) to
  ## close. Called on shim shutdown / thread exit / test teardown.
  ## Flush any in-flight batch buffer before closing so
  ## the on-disk fragment includes every appended frame.
  ## `retainIdentity` releases a macOS worker's resources after an emit while
  ## retaining its cumulative byte budget for the next emit on that thread.
  let slot = peekFragmentSlot()
  if slot == nil:
    # ELF arm: this thread never opened a fragment, so there is nothing to
    # flush, close or unregister.
    return
  when defined(linux):
    if slotInheritedAcrossFork(slot):
      # Another process's slot, possibly its own memory under a vfork child
      # (the exec hook and the `_exit` hook both come here): closing it would
      # mark the parent's descriptor closed while the parent still holds it
      # open, and the parent's batch would never be written. The parent
      # closes it itself (the FOREIGN SLOT note in `appendFragmentRecord`).
      return
  if slot.isOpen:
    if not fragmentHandleIsCurrent() and not reopenFragmentHandle():
      return
    try:
      flushFragmentBatch()
    except EnvelopeError, IOError, OSError:
      discard
    # Defensive: flush above clears the sentinel on the normal path; ensure no
    # stale sentinel survives a flush that raised / early-returned.
    clearReadingSentinel()
    # A flush that reaches the byte cap has already closed this handle.
    if slot.isOpen:
      try:
        close(slot.file)
      except IOError, OSError:
        discard
      discard fragmentCloseCount.fetchAdd(1, moRelaxed)
    slot.isOpen = false
    if not retainIdentity:
      slot.fragmentDirLen = 0
      slot.fragmentDirBuf[0] = '\0'
      # The grown collapse table is this fragment's; free it with the slot.
      resetObservationTable(slot)
      slot.osPid = 0
      slot.threadId = 0
    slot.batchLen = 0
    slot.batchOpenedAtNs = 0
    slot.batchProbeCountdown = 0
    slot.readingSentinelActive = false
    # Workers close synchronously while their TLS is alive. Retain their key
    # and cumulative byte budget so reopening cannot evade the fragment cap.
    if not retainIdentity:
      slot.fragmentBytes = 0
      slot.overCap = false
  # A cap-triggered flush also closes the slot. Its TLS must leave the registry
  # before a worker exits, even when the handle was already closed on entry.
  unregisterFragmentSlot()

proc discardFragmentSlotAfterFork*() {.raises: [].} =
  ## Reset the calling thread's fragment slot in a fork CHILD WITHOUT flushing
  ## the in-flight batch. The child inherited the slot copy-on-write; its
  ## buffered frames belong to the PARENT (which flushes its own copy), so
  ## flushing here would duplicate them and interleave the parent's fragment
  ## file. Drop the batch and close the inherited handle so the child's next
  ## append opens a fresh fragment under the child's own (osPid, threadId).
  ## (Between batches the stdio buffer is already empty — flushFragmentBatch
  ## ends with flushFile — so close() writes none of the parent's frames.)
  # The forking thread's slot is a COW copy in the child: on the ELF arm a
  # copy of the parent's heap block, owned by the child from here on and
  # reused by its next open (it is NOT freed here — this also runs inside
  # fork's atfork child handler). A thread that never opened a fragment
  # has no slot to reset, but the inherited registry below must still be
  # cleared.
  let slot = peekFragmentSlot()
  if slot != nil:
    if slot.isOpen:
      try:
        close(slot.file)
      except IOError, OSError:
        discard
      discard fragmentCloseCount.fetchAdd(1, moRelaxed)
    slot.isOpen = false
    slot.fragmentDirLen = 0
    slot.fragmentDirBuf[0] = '\0'
    slot.osPid = 0
    slot.threadId = 0
    slot.ownerPid = 0
    slot.batchLen = 0
    slot.batchOpenedAtNs = 0
    slot.batchProbeCountdown = 0
    # LEAK-GUARD — the child gets a clean byte budget under its own identity; a
    # parent that hit the cap must not leave the child stuck dropping records.
    slot.fragmentBytes = 0
    slot.overCap = false
    # ROUND-5 F (post-fork sentinel-state hygiene) — the child inherits the
    # parent's `readingSentinelActive` value via copy-on-write. Without
    # resetting it here, the child's first `markReadingSentinel` bails on
    # the "already active" guard and NEVER writes its own pending marker;
    # then the child's subsequent flush retires a phantom "cycle" by
    # writing an orphan committed marker under the CHILD's (osPid,
    # threadId). mergeFragments' pending-vs-committed netting is
    # per-(osPid, threadId), so the orphan committed is harmless
    # (max(0, -1) clamps to 0), but every intermediate child batch cycle
    # is UN-BOOKKEEPED — a kill-before-flush IN the child on any of
    # those cycles goes silently un-detected. Reset the flag so the
    # child's first read faithfully re-marks the sentinel under its own
    # identity. `closeFragmentSlot` (line 346) already does this on the
    # parent's flush path; parity below matches it on the fork-child path.
    slot.readingSentinelActive = false
  # The child inherited a COW copy of the WHOLE registry
  # table (holding the addresses of the PARENT's per-thread slots, which
  # in the child belong to threads that do not exist and must never be
  # swept). Reset the
  # entire registry to empty so a shutdown sweep in the child can only
  # ever reach the child's OWN re-registered slot. The registry lock is
  # also reset: a sibling parent thread could have held it at fork time,
  # leaving the inherited copy locked forever (classic fork-in-locked
  # state). The single-threaded-parent fork path is the only caller, so a
  # bare re-init is safe.
  registryLockReady = false
  for i in 0 ..< registryCount:
    registrySlots[i] = nil
  registryCount = 0
  if slot != nil:
    slot.registryIndex = 0

proc flushAllRegisteredSlots*() =
  ## Flush the in-flight batch of EVERY slot currently in the
  ## process-global registry (including the caller's), then, for the
  ## caller's own slot, close it. Invoked by `repro_monitor_shim_shutdown`
  ## on the process-exit path so a short-lived multi-threaded process does
  ## not strand any thread's buffered tail. Best-effort: a slot whose owning
  ## thread already exited went through the pthread-key destructor
  ## (the per-thread exit flush) and is no longer registered, so the sweep only touches
  ## still-live threads' batches.
  ##
  ## Cross-thread flush safety: each entry is a raw `ptr FragmentSlot` to
  ## another thread's slot. Flushing it issues `writeBuffer`+`flushFile` on
  ## that slot's already-open fd. At a true process-exit point (destructor /
  ## exit hook) no other thread is making forward progress, so the sweep is
  ## quiescent; the append-only fd + length-prefixed frames + tolerant
  ## reader mean even a rare overlap can at worst re-flush already-durable
  ## bytes, never lose or duplicate a committed frame.
  ##
  ## Lifetime: on the ELF arm an entry points at a heap block its owning
  ## thread frees on exit (`threadExitFlushSlot`). The owner unregisters under
  ## `registryLock` before freeing, and this loop dereferences entries only
  ## while holding that lock, so an entry seen here is never a freed block.
  ensureRegistryLock()
  let own = peekFragmentSlot()
  acquire(registryLock)
  for i in 0 ..< registryCount:
    let slot = registrySlots[i]
    if slot == nil:
      continue
    if slot == own:
      # Defer the caller's own slot to the close below so it gets ONE
      # consistent teardown (flush + close + unregister).
      continue
    if slotInheritedAcrossFork(slot):
      # A fork child that never reset the inherited registry (it forked
      # without the hook and never emitted): this is a PARENT thread's slot.
      # Its batch is the parent's to flush (see `slotInheritedAcrossFork`).
      continue
    if slot.isOpen and slot.batchLen > 0:
      let bufLen = slot.batchLen
      try:
        let written = slot.file.writeBuffer(addr slot.batchBuf[0], bufLen)
        if written == bufLen and flushedToFile(slot.file):
          discard fragmentWriteCount.fetchAdd(1, moRelaxed)
          discard fragmentFlushCount.fetchAdd(1, moRelaxed)
          # ROUND-2 R5, cross-thread arm — RETIRE THE SWEPT THREAD'S
          # READ-TAIL SENTINEL.
          #
          # The sweep just made that thread's buffered reads durable. Its
          # `read-tail-pending` marker asserts the opposite ("this thread
          # has non-durable captured-dependency bytes"), and nothing else
          # will ever contradict it: `clearReadingSentinel` writes through
          # `writeReadTailMarker`, which only ever addresses the CALLING
          # thread's own slot. So without this, every batch
          # a sweep rescued was ALSO reported as a kill-before-flush loss —
          # the run paid for the rescue with a downgrade, and a monitored
          # shell that reads on more than one thread could not reach
          # `mcComplete` at all.
          #
          # `committedFrame` is precisely the tool for it: a frame
          # pre-encoded for THIS slot's own (osPid, threadId) at open time,
          # exactly so a non-owning context can write it verbatim with no
          # allocation and no threadvar access. `mergeFragments` nets
          # pending against committed per (osPid, threadId), so one frame
          # retires one pending.
          #
          # THE ORDER AND THE CONDITIONS ARE THE SOUNDNESS ARGUMENT, not
          # housekeeping. The marker claims durability, so it is written
          # ONLY after this thread's `writeBuffer` returned the full length
          # AND `flushedToFile` succeeded — i.e. only where the claim is already
          # true. A short write, a raise, or a `committedFrameLen` of 0 (an
          # over-long run token the pre-encode refused) all leave the
          # pending UNMATCHED and the run honestly `mcIncomplete`. Nothing
          # here can turn an un-flushed batch into a clean grade; it can
          # only stop a FLUSHED batch from being reported as un-flushed.
          if slot.readingSentinelActive and slot.committedFrameLen > 0:
            let markerLen = int(slot.committedFrameLen)
            let markerWritten = slot.file.writeBuffer(
              addr slot.committedFrame[0], markerLen)
            if markerWritten == markerLen and flushedToFile(slot.file):
              slot.readingSentinelActive = false
        else:
          noteDroppedRecord(slotFragmentDir(slot[]))
        slot.batchLen = 0
        slot.batchOpenedAtNs = 0
        slot.batchProbeCountdown = 0
      except IOError, OSError:
        noteDroppedRecord(slotFragmentDir(slot[]))
        slot.batchLen = 0
  release(registryLock)
  # Close the caller's own slot (flushes its batch + retires its sentinel +
  # unregisters) on the normal path.
  closeFragmentSlot()

proc threadExitFlushSlot*() =
  ## Flush + close + unregister the CALLING thread's slot.
  ## Wired to a `pthread_key_create` destructor in the shim so a worker
  ## thread that emits records then exits (returns from its start routine
  ## or calls `pthread_exit`) durably writes its batch BEFORE its TLS is
  ## torn down — the process-exit destructor (main thread) cannot reach an
  ## already-dead worker's slot. `closeFragmentSlot` already flushes the
  ## batch, retires the reading sentinel, closes the fd and unregisters, so
  ## this is a thin, intention-revealing wrapper the shim can name.
  ##
  ## On the ELF arm it also FREES the thread's heap slot (see
  ## `fragmentSlotOnHeap`): this destructor is the last point at which the
  ## thread runs shim code, so it is where the block's lifetime ends. The
  ## explicit unregister covers the one `closeFragmentSlot` exit that does not
  ## reach its own unregister (a replaced descriptor that cannot be
  ## reopened), so the block is never freed while still in the registry. A
  ## record emitted by a LATER destructor on this thread allocates a fresh
  ## slot; the shim re-arms its thread-exit key for that case (see
  ## `repro_linux_thread_exit_flush`), and libc runs key destructors again
  ## while values remain set.
  closeFragmentSlot()
  unregisterFragmentSlot()
  releaseFragmentSlot()

proc fragmentSlotIsRegistered*(): bool =
  ## Test/introspection helper — true when the calling thread's slot holds
  ## a live registry index.
  let slot = peekFragmentSlot()
  slot != nil and slot.registryIndex != 0

proc fragmentPath*(fragmentDir: string; osPid, threadId: uint64): string =
  fragmentDir / ("repro-monitor-" & $osPid & "-" & $threadId & ".iomon-frag")

proc precomputeSigSafeCommittedFrame(slot: var FragmentSlot) =
  ## Pre-encode the `read-tail-committed` marker frame for
  ## this slot's (osPid, threadId) into a fixed byte buffer inside the
  ## slot itself. An async-signal-safe kill-before-flush recovery handler
  ## can then write this frame verbatim via raw `write(2)` — no
  ## allocation, no fflush, no lock acquisition. The detail carries the
  ## current run token (`read-tail-committed run=<id>`); diag context is
  ## intentionally omitted because a signal-death path has no way to
  ## sample it safely, and the ctx-tag is only used for pending markers
  ## anyway (`mergeFragments` extracts it from unmatched pending, not
  ## from committed).
  const RecordHeaderBytes = 2 + 2 + 8 + 8 + 8 + 8 + 8 + 8 + 4 + 4
  let detail = ReadTailCommittedDetail & fragmentRunToken
  let detailLen = detail.len
  let payloadLen = RecordHeaderBytes + 4 + 0 + 4 + detailLen
  let frameLen = 4 + payloadLen
  if frameLen > SigSafeCommittedBufLen:
    # Would overflow the async-signal-safe buffer; leave len=0 so the
    # signal handler skips the committed emit. Netting will remain
    # "one unmatched pending" for such an extreme run token — safer to
    # under-net (a spurious event-loss, mcIncomplete) than to
    # over-write past the buffer.
    slot.committedFrameLen = 0
    return
  var cursor = 0
  template putByte(b: byte) =
    slot.committedFrame[cursor] = b
    inc cursor
  template putU16Le(v: uint16) =
    putByte(byte(v and 0xFF'u16))
    putByte(byte((v shr 8) and 0xFF'u16))
  template putU32Le(v: uint32) =
    putByte(byte(v and 0xFF'u32))
    putByte(byte((v shr 8) and 0xFF'u32))
    putByte(byte((v shr 16) and 0xFF'u32))
    putByte(byte((v shr 24) and 0xFF'u32))
  template putU64Le(v: uint64) =
    putByte(byte(v and 0xFF'u64))
    putByte(byte((v shr 8) and 0xFF'u64))
    putByte(byte((v shr 16) and 0xFF'u64))
    putByte(byte((v shr 24) and 0xFF'u64))
    putByte(byte((v shr 32) and 0xFF'u64))
    putByte(byte((v shr 40) and 0xFF'u64))
    putByte(byte((v shr 48) and 0xFF'u64))
    putByte(byte((v shr 56) and 0xFF'u64))
  # Frame length prefix.
  putU32Le(uint32(payloadLen))
  # Record header — MUST match `encode.storeRecordFixedHeader`'s `Off*` layout
  # (the compact-encoding work moved the field order out of
  # `encodeRecordPayload`'s statement order and into named offsets; the bytes are unchanged) / appendFragmentRecord.
  putU16Le(uint16(ord(mrEventLoss)))
  putU16Le(uint16(ord(moEventLoss)))
  putU64Le(0'u64)                          # seq
  putU64Le(slot.osPid)
  putU64Le(0'u64)                          # parentOsPid
  putU64Le(slot.threadId)
  putU64Le(0'u64)                          # childOsPid
  putU64Le(0'u64)                          # result
  putU32Le(0'u32)                          # flags
  putU32Le(0'u32)                          # probeResult
  putU32Le(0'u32)                          # path len
  putU32Le(uint32(detailLen))
  if detailLen > 0:
    copyMem(addr slot.committedFrame[cursor],
            unsafeAddr detail[0], detailLen)
    cursor += detailLen
  slot.committedFrameLen = int32(cursor)

proc openFragmentSlot(slot: ptr FragmentSlot; fragmentDir: string;
                      osPid, threadId: uint64; path: string): bool =
  ## `slot` is the calling thread's slot from `obtainFragmentSlot` (non-nil).
  # A new fragment starts with no observations written to it.
  resetObservationTable(slot)
  let sameIdentity = slotFragmentDirEquals(slot[], fragmentDir) and
    slot.osPid == osPid and slot.threadId == threadId
  if not open(slot.file, extendedPath(path), fmAppend):
    return false
  if not captureFragmentHandleIdentity():
    try: close(slot.file)
    except IOError, OSError: discard
    slot.file = noFragFile()
    return false
  if not slotFragmentDirAssign(slot[], fragmentDir):
    # fragmentDir overflows the fixed-size buffer — close and bail out;
    # the caller falls back to the no-cache (raise) path.
    try: close(slot.file)
    except IOError, OSError: discard
    return false
  slot.isOpen = true
  slot.osPid = osPid
  slot.threadId = threadId
  slot.ownerPid = getCurrentProcessId()
  slot.batchLen = 0
  slot.batchOpenedAtNs = 0
  slot.batchProbeCountdown = 0
  slot.readingSentinelActive = false
  # Only a different fragment starts a new budget. macOS worker threads close
  # after every emit and can reopen this same fragment many times.
  resolveFragmentByteCap()
  if not sameIdentity:
    slot.fragmentBytes = 0
    slot.overCap = false
  # The run's byte budget page, mapped once per process and directory (the
  # Linux shim maps it at init already). Windows writes fragments too, so it
  # is charged there as well; it has no pinned directory handle and maps the
  # page by path. Not once a filter was installed since the image started
  # (`mapCaptureBudgetUnderGate`).
  mapCaptureBudgetUnderGate(fragmentDir)
  precomputeSigSafeCommittedFrame(slot[])
  # Join the process-global registry so a shutdown sweep on
  # ANY thread can reach this batch. No-op after the first open per thread.
  registerFragmentSlot(slot)
  discard fragmentOpenCount.fetchAdd(1, moRelaxed)
  true

proc monoNowNs(): int64 =
  ## Monotone-clock read used to time-bound
  ## batch staleness. ``std/monotimes.getMonoTime`` calls
  ## ``clock_gettime(CLOCK_MONOTONIC)`` on POSIX and
  ## ``QueryPerformanceCounter`` on Windows; both are vDSO-resolved /
  ## userspace-fast and add ~ns of overhead to the hot path.
  cast[int64]((getMonoTime() - MonoTime()).inNanoseconds)

proc appendFragmentRecordUnbuffered(path: string; record: MonitorRecord) =
  ## The no-slot fallback of `appendFragmentRecord` (ELF arm only): the
  ## thread's slot could not be allocated, so there is no batch, cached
  ## descriptor or sentinel bookkeeping to use. Rather than lose the record,
  ## append its frame to the fragment with a private open/write/close. The
  ## frame is durable when this returns, so no read-tail sentinel is needed,
  ## and the descriptor is never cached, so fd-reuse cannot touch it. It does
  ## not count toward the LEAK-GUARD byte cap (that budget lives in the slot);
  ## a thread only takes this path while allocation keeps failing, or, on
  ## Linux, while its slot belongs to another process (the FOREIGN SLOT note
  ## in `appendFragmentRecord`). A failure here raises exactly like a failed
  ## fragment open on the normal path.
  let frame = encodeFrame(record)
  var f: FragFile
  if not open(f, extendedPath(path), fmAppend):
    raiseEnvelopeError(eeMalformed,
      "cannot open iomon fragment for append: " & path)
  try:
    if f.writeBuffer(unsafeAddr frame[0], frame.len) != frame.len:
      raiseEnvelopeError(eeMalformed,
        "short write to iomon fragment for osPid=" & $record.osPid &
        " threadId=" & $record.threadId)
    discard fragmentWriteCount.fetchAdd(1, moRelaxed)
  finally:
    close(f)

proc observationTable(slot: ptr FragmentSlot):
    (ptr UncheckedArray[ObservationKey], int) {.raises: [].} =
  if slot.obsHeap != nil: (slot.obsHeap, slot.obsHeapCap)
  else: (cast[ptr UncheckedArray[ObservationKey]](addr slot.obsKeys[0]),
         ObservationKeySlots)

proc resetObservationTable(slot: ptr FragmentSlot) {.raises: [].} =
  ## Forget every key (a new fragment, a closed slot, or a full table at the
  ## cap) and free the grown table.
  if slot.obsHeap != nil:
    c_free(slot.obsHeap)
    slot.obsHeap = nil
    slot.obsHeapCap = 0
  zeroMem(addr slot.obsKeys[0], sizeof(slot.obsKeys))
  slot.obsKeyCount = 0

proc growObservationTable(slot: ptr FragmentSlot): bool {.raises: [].} =
  ## Move to a heap table twice the size (4x the inline one at first) and
  ## rehash. False at the cap, or when `c_malloc` fails.
  let (oldTab, oldCap) = observationTable(slot)
  let newCap = if slot.obsHeap == nil: ObservationKeySlots * 4
               else: slot.obsHeapCap * 2
  if newCap > ObservationHeapMaxSlots:
    return false
  let bytes = csize_t(newCap * sizeof(ObservationKey))
  let fresh = cast[ptr UncheckedArray[ObservationKey]](c_malloc(bytes))
  if fresh == nil:
    return false
  zeroMem(fresh, int(bytes))
  for k in 0 ..< oldCap:
    if oldTab[k].a != 0:
      var j = int(oldTab[k].b and uint64(newCap - 1))
      while fresh[j].a != 0:
        j = (j + 1) and (newCap - 1)
      fresh[j] = oldTab[k]
  if slot.obsHeap != nil:
    c_free(slot.obsHeap)
  slot.obsHeap = fresh
  slot.obsHeapCap = newCap
  true

proc seenObservationBefore(slot: ptr FragmentSlot;
                           record: MonitorRecord): bool {.raises: [].} =
  ## True when `record` is a pure observation (`CollapsedObservationKinds`)
  ## this producer thread has already written to its current fragment, under
  ## the identity the shared-memory set uses (`encodeDepSetElement`, which
  ## drops `seq`). The first occurrence is recorded and answers false.
  ##
  ## WHY. The set transport (Linux) keeps one copy of each identity, so a probe
  ## storm costs its distinct observations. The fragment file wrote every one:
  ## a nested `repro build` monitored on macOS wrote a 1.83 GB fragment for one
  ## process, 13,774,654 records of which 76,819 were distinct, and one test
  ## action's fragments filled the host's disk. The depfile kept every repeat
  ## too, so the same workload produced a different depfile on each transport.
  ##
  ## A key that does not fit the stack buffer is not collapsed (always
  ## written). The table starts inline and grows on the heap only for a
  ## thread that needs it, up to `ObservationHeapMaxSlots`; full at the cap,
  ## it is cleared, which can only repeat a record, never lose one.
  if record.kind notin CollapsedObservationKinds:
    return false
  var buf {.noinit.}: array[SetProducerStackBytes, byte]
  let n = encodeDepSetElement(record, buf, dseRequireFit)
  if n <= 0:
    return false
  let key = observationKeyOf(buf.toOpenArray(0, n - 1))
  var (tab, cap) = observationTable(slot)
  var i = int(key.b and uint64(cap - 1))
  while tab[i].a != 0:
    if tab[i].a == key.a and tab[i].b == key.b:
      return true
    i = (i + 1) and (cap - 1)
  if slot.obsKeyCount * 100 >= cap * ObservationTableMaxFillPercent:
    if not growObservationTable(slot):
      resetObservationTable(slot)
    (tab, cap) = observationTable(slot)
    i = int(key.b and uint64(cap - 1))
    while tab[i].a != 0:
      i = (i + 1) and (cap - 1)
  tab[i] = key
  inc slot.obsKeyCount
  false

proc recordNamesTransport(record: MonitorRecord;
                          fragmentDir: string): bool {.raises: [].} =
  ## True when `record` names a path inside `fragmentDir`, the active run's
  ## fragment directory: the monitor's own transport. Matched on whole path
  ## components, so `<dir>-other/x` is not inside `<dir>`.
  ##
  ## WHY. A host nested inside a monitored tree publishes its evidence into the
  ## ENCLOSING run's fragment directory (`io_mon/nested_capture`) through
  ## stdio, one `write` per buffer, and the enclosing shim recorded each one as
  ## the nested process's write: 75,636 write records naming
  ## `<fragment dir>/nested-…-1.iomon-frag.partial` in one capture, a channel
  ## that grows with the nested capture itself. Nothing in the fragment
  ## directory is an action's dependency or output, so no record about it is
  ## evidence.
  ##
  ## On Windows a path names the same file under more than one spelling, and
  ## the shim records the spelling the process passed: `\` and `/` are both
  ## separators, ASCII letters compare without case (as NTFS and the Win32
  ## path layer do), and a `\\?\` (Win32) or `\??\` (NT) prefix only selects
  ## the namespace. A nested host opens its fragments through
  ## `paths.extendedPath`, so the very writes this rule exists for arrive with
  ## the `\\?\` prefix. Comparing bytes with only `/` as the separator matched
  ## nothing on Windows, where the directory is `C:\…\repro-fs-snoop-…`.
  ## Allocation-free: this runs on every record.
  when defined(windows):
    template isSep(c: char): bool = c == '/' or c == '\\'
    template fold(c: char): char =
      (if c == '/': '\\'
       elif c in {'A' .. 'Z'}: chr(ord(c) + 32)
       else: c)
    proc namespacePrefixLen(p: string): int {.raises: [].} =
      # `\\?\` or `\??\`, the separators spelled either way.
      if p.len >= 4 and isSep(p[0]) and isSep(p[3]) and
          ((isSep(p[1]) and p[2] == '?') or (p[1] == '?' and p[2] == '?')):
        4
      else:
        0
  else:
    template isSep(c: char): bool = c == '/'
    template fold(c: char): char = c
    proc namespacePrefixLen(p: string): int {.raises: [].} = 0
  let dirStart = namespacePrefixLen(fragmentDir)
  let pathStart = namespacePrefixLen(record.path)
  var d = fragmentDir.len
  while d > dirStart + 1 and isSep(fragmentDir[d - 1]):
    dec d
  let n = d - dirStart
  if n <= 0 or record.path.len - pathStart <= n or
      not isSep(record.path[pathStart + n]):
    return false
  for i in 0 ..< n:
    if fold(record.path[pathStart + i]) != fold(fragmentDir[dirStart + i]):
      return false
  true

proc appendRecord(fragmentDir: string; record: MonitorRecord) =
  ## The body of `appendFragmentRecord`. Emit ``record`` to the (osPid, threadId)
  ## fragment under ``fragmentDir``. The file handle is cached in a
  ## per-thread slot; the directory is only ``createDir``-ed on the
  ## open path. Truncated trailing bytes are tolerated by
  ## ``decodeFragmentRecordsTolerant`` (used by ``mergeFragments``).
  ##
  ## Frames are appended to a per-thread
  ## ``FragmentBatchBufLen``-byte stack buffer; the batch is flushed
  ## to the file in a single ``writeBuffer`` + ``flushFile`` pair
  ## when (a) the next frame would overflow the buffer, (b) the
  ## (osPid, threadId, fragmentDir) key changes (so each fragment
  ## file receives only its own frames), (c) ``flushFragmentBatch``
  ## / ``closeFragmentSlot`` / ``mergeFragments`` is invoked, or
  ## (d) the current batch has been open for longer than
  ## ``FragmentBatchMaxAgeNs`` (default 100 ms) — bounding the worst-
  ## case data-loss window on SIGKILL.
  ##
  ## Appending into the batch issues no syscall per record. The cached
  ## descriptor's identity (it may have been replaced by the tracee) is
  ## validated at every point that touches the descriptor — flush, marker
  ## write, close, oversize direct write — not on every append.
  # The monitor's own transport is never evidence (`recordNamesTransport`).
  if recordNamesTransport(record, fragmentDir):
    return
  # PRIMARY path is the SET transport
  # (nim-shm-gset). The superseded shared-memory dependency ring has been removed, so the only channels are the SET (Linux) and the
  # `.iomon-frag` file writer below (the retained macOS/Windows arm + the Linux
  # launcher-side loss marker).
  #
  # LF-7 (unbuffered publish-before-return): encode the record's DEDUP element-key
  # with `encodeDepRecordIdentity` (drops `seq`, so exact-duplicate probe storms
  # collapse) into a STACK buffer (no heap — fork/orc-safe), append this
  # incarnation's real image path (`setElemImage`, the per-exec identity that keeps
  # the pre/post-exec process-starts distinct without any synthetic tag) FOR THE
  # KINDS WHOSE IDENTITY KEEPS ONE (`depIdentityKeepsIncarnation`), then
  # `emit` the opaque bytes with a SINGLE idempotent insert. No batch, no flush:
  # the hook has already run the syscall but returns the result to the process only
  # AFTER this publish, so the dependency is recorded before the observed data is
  # handed back.
  #
  # LF-2 (unattached ⇒ hard fail, NO file spill): once we are on the active set
  # path (`setProducerAttached` — REPRO_MONITOR_DEP_SHM named a `.shard0`), a record
  # NEVER falls through to the `.iomon-frag` writer. A durable insert returns; any
  # capture failure is surfaced as `mcIncomplete` instead of a silent file spill:
  #   * emInserted/emExists  — durable in consumer-owned memory (LF-3). Return.
  #   * emSaturated          — OOM growth failure, SIGNALLED via `growthFailures()`;
  #                            the consumer reads it and downgrades. Return.
  #   * emConsumerGone       — the consumer marked itself gone (run teardown / the
  #                            orphan class, LF-4). The run's depfile is already
  #                            written; drop, bounded. Return.
  #   * emOversize/emUnavailable, or an unframable record — insert the pre-encoded
  #                            loss element so the merge sees `mrEventLoss` and
  #                            downgrades. Return.
  # If the set was named but could not be MAPPED (`not setProducer.available`), the
  # shim emitted nothing at all — including no root process-start — and the
  # consumer's root-spawn completeness guard downgrades the edge. Still no file.
  if setProducerAttached:
    if setProducer.available:
      # The incarnation suffix is a process-local coordinate, so it
      # is appended only for the kinds whose identity keeps one. Appending it to
      # a FACT-scoped kind would defeat that kind's dedup with exactly the
      # coordinate `depIdentityScope` just ruled incidental: measured on a real
      # `nim c`, `library-load`'s 33,128 elements decoded to only 25,883 distinct
      # records, i.e. ~7,200 records were duplicates the suffix alone created,
      # before any pid was considered.
      #
      # That decision is no longer made HERE. `encodeDepSetElement` is the
      # single composer of an element key — this site, `rebuildDepSetLossElem`
      # and `fs_snoop.emitLauncherLossToSet` all go through it — so
      # `depIdentityKeepsIncarnation` is consulted in exactly one place and no
      # site can hard-code an answer that silently disagrees with the others.
      # `dseRequireFit`: a REAL record's key must be whole or it is unframable,
      # because a clipped key can collide with a different record's.
      #
      # `decodeDepRecord` reads only the record's own fields (seq reconstructs as
      # 0) and IGNORES the trailing image bytes, so a decoded element is a
      # faithful MonitorRecord for the merge. (Encoding and the emit status
      # mapping live in `emitDepSetElement`.)
      if emitDepSetElement(record):
        return
      # Unframable (path+detail too large) or a non-durable emit status: surface a
      # loss element so the edge is honestly `mcIncomplete` (LF-2), never a spill.
      if setLossElemLen > 0:
        discard setProducer.emit(setLossElem.toOpenArray(0, setLossElemLen - 1))
    # Active set path: do NOT fall through to the dormant file writer (LF-2).
    return

  # FOREIGN SLOT (Linux): this thread's slot was opened by another process.
  # After `vfork` (dash starts its external commands that way, and glibc's
  # `vfork` runs no atfork handler to reset the slot) it is the suspended
  # parent's own memory, batch and all; dropping it to open the child's
  # fragment, as a fork child did, destroyed the parent's unflushed records
  # (its process-start among them) and left its read-tail sentinel pending,
  # so the capture read as a kill-before-flush loss. So
  # neither the batch nor the descriptor is touched, and the record is
  # appended straight to its own fragment file; the parent finds its slot as
  # it left it. A private copy after a fork is left alone the same way: every
  # glibc fork child resets the slot in the atfork child handler before it
  # emits, so only a fork made where the shim sees nothing writes this way,
  # one write per record until it execs.
  var slot = peekFragmentSlot()
  when defined(linux):
    if slot != nil and slotInheritedAcrossFork(slot):
      createDir(extendedPath(fragmentDir))
      appendFragmentRecordUnbuffered(
        fragmentPath(fragmentDir, record.osPid, record.threadId), record)
      return

  # LEAK-GUARD — this producer thread already blew the per-fragment byte cap for
  # THIS (osPid, threadId, fragmentDir); its fd is closed. Drop the record rather
  # than reopen the fragment and resume unbounded growth (the run is already
  # flagged incomplete by the cap marker). A DIFFERENT key (fork child / new
  # thread) falls through and opens a fresh, uncapped fragment below.
  # `slot` is nil on the ELF arm until this thread's first open (see
  # `fragmentSlotOnHeap`); it is obtained on the open path below.
  if slot != nil and slot.overCap and
      slotFragmentDirEquals(slot[], fragmentDir) and
      slot.osPid == record.osPid and
      slot.threadId == record.threadId:
    return

  # Descriptor identity (`fragmentHandleIsCurrent`, one `fstat`) is checked
  # only where this path TOUCHES the descriptor — before closing it on a key
  # change and before the oversize direct write below — never once per record.
  # Appending into the batch buffer touches no descriptor, and every other
  # descriptor use (`flushFragmentBatch`, `writeReadTailMarker`,
  # `closeFragmentSlot`) validates it itself. A per-record probe here put a
  # syscall back on the hot path batching exists to keep syscall-free: on
  # macOS / APFS it held the batched writer to ~2.2x the unbatched one.
  let needsReopen = slot == nil or not slot.isOpen or
    not slotFragmentDirEquals(slot[], fragmentDir) or
    slot.osPid != record.osPid or
    slot.threadId != record.threadId
  if needsReopen:
    if slot != nil and slotInheritedAcrossFork(slot):
      # A fork child's first record: the open slot is the parent's. Drop it
      # without flushing (see `slotInheritedAcrossFork`).
      discardFragmentSlotAfterFork()
    if slot != nil and slot.isOpen:
      # The descriptor may have been replaced since the last flush; closing it
      # unchecked would close a descriptor that now belongs to the tracee.
      if not fragmentHandleIsCurrent() and not reopenFragmentHandle():
        raiseEnvelopeError(eeMalformed,
          "cannot recover externally replaced iomon fragment handle")
      # Flush the in-flight batch BEFORE we close — otherwise the
      # buffered frames belong to the previous (osPid, threadId)
      # fragment but the close path drops them on the floor.
      try: flushFragmentBatch()
      except EnvelopeError, IOError, OSError: discard
      # A flush that reaches the byte cap has already closed this handle
      # (`accountFragmentBytes`), as has a failed recovery inside the flush.
      # Closing it again would close a descriptor number the tracee may have
      # reused since, which is the hazard the identity check above prevents.
      if slot.isOpen:
        try: close(slot.file)
        except IOError, OSError: discard
        discard fragmentCloseCount.fetchAdd(1, moRelaxed)
      slot.isOpen = false
    createDir(extendedPath(fragmentDir))
    let path = fragmentPath(fragmentDir, record.osPid, record.threadId)
    if slot == nil:
      slot = obtainFragmentSlot()
      if slot == nil:
        # No memory for a slot: write this record straight to the fragment
        # instead of dropping it (see `appendFragmentRecordUnbuffered`).
        appendFragmentRecordUnbuffered(path, record)
        return
    if not openFragmentSlot(slot, fragmentDir, record.osPid, record.threadId,
                            path):
      raiseEnvelopeError(eeMalformed,
        "cannot open iomon fragment for append: " & path)

  # The run is past its byte budget: this producer writes nothing more.
  if captureBudgetExceeded():
    if slot.isOpen:
      retireFragmentSlot(slot, "")
    return

  # A pure observation this thread already wrote to this fragment adds nothing
  # to the depfile (a set); see `seenObservationBefore`.
  if seenObservationBefore(slot, record):
    return

  # Compute exact frame size first (4-byte length prefix
  # + fixed 58-byte header + 4 + path-bytes + 4 + detail-bytes) so we
  # can encode straight into the batch buffer without an intermediate
  # ``seq[byte]`` allocation. The frame layout matches
  # ``encodeFrame`` byte-for-byte; the unit tests assert the on-disk
  # bytes stay byte-identical to what the legacy ``encodeFrame`` +
  # ``copyMem`` path produced (the determinism test) so the inlined
  # encode is observably equivalent.
  const RecordHeaderBytes = 2 + 2 + 8 + 8 + 8 + 8 + 8 + 8 + 4 + 4
  let pathLen = record.path.len
  let detailLen = record.detail.len
  let payloadLen = RecordHeaderBytes + 4 + pathLen + 4 + detailLen
  let frameLen = 4 + payloadLen
  if frameLen == 0:
    return

  if frameLen > FragmentBatchBufLen:
    # Pathological case — a single frame larger than the batch buf.
    # Flush whatever is pending, then write the giant frame directly
    # via the legacy ``encodeFrame`` path to keep the file's frame-
    # boundary invariant.
    flushFragmentBatch()
    # `flushFragmentBatch` validates the descriptor only when it had bytes to
    # write; this direct write must not reach a replaced descriptor either.
    if not fragmentHandleIsCurrent() and not reopenFragmentHandle():
      raiseEnvelopeError(eeMalformed,
        "cannot recover externally replaced iomon fragment handle")
    let frame = encodeFrame(record)
    let n = slot.file.writeBuffer(unsafeAddr frame[0], frame.len)
    if n != frame.len or not flushedToFile(slot.file):
      raiseEnvelopeError(eeMalformed,
        "short write to iomon fragment for osPid=" & $record.osPid &
        " threadId=" & $record.threadId)
    discard fragmentWriteCount.fetchAdd(1, moRelaxed)
    discard fragmentFlushCount.fetchAdd(1, moRelaxed)
    # LEAK-GUARD — a single oversize frame counts toward the cap too.
    accountFragmentBytes(frame.len)
    return

  if slot.batchLen + frameLen > FragmentBatchBufLen:
    flushFragmentBatch()
  elif slot.batchLen > 0:
    # Buffer non-empty + frame fits — but is the batch stale? If the
    # first frame of this batch landed more than ``FragmentBatchMaxAgeNs``
    # ago, force a flush so a sparse-emit producer doesn't sit on
    # buffered frames forever.
    #
    # The staleness check reads the monotone clock once per
    # ``BatchStalenessProbeInterval`` emits to amortise the vDSO
    # call cost across the steady-state hot path. ``batchProbeCountdown``
    # is initialised to 0 on batch-start so the FIRST post-start emit
    # always probes (catches the sparse-emit producer that lingers
    # past 100 ms between calls), then refreshes the countdown to the
    # full interval on a not-stale result.
    if slot.batchProbeCountdown <= 0:
      let nowNs = monoNowNs()
      if nowNs - slot.batchOpenedAtNs > FragmentBatchMaxAgeNs:
        flushFragmentBatch()
      else:
        slot.batchProbeCountdown = BatchStalenessProbeInterval
    else:
      dec slot.batchProbeCountdown

  if slot.batchLen == 0:
    slot.batchOpenedAtNs = monoNowNs()
    # Countdown starts at 0 so the first post-batch-start emit always
    # probes the clock — this catches sparse-emit producers whose
    # inter-emit gap exceeds the 100 ms staleness threshold and
    # ensures bounded data loss on SIGKILL.
    slot.batchProbeCountdown = 0

  # Inline little-endian encode straight into the batch buffer at the
  # current offset. ``cursor`` is a local copy so we can store it
  # back to ``batchLen`` as a single write at the end.
  var cursor = slot.batchLen
  template putByte(b: byte) =
    slot.batchBuf[cursor] = b
    inc cursor
  template putU16Le(v: uint16) =
    putByte(byte(v and 0xFF'u16))
    putByte(byte((v shr 8) and 0xFF'u16))
  template putU32Le(v: uint32) =
    putByte(byte(v and 0xFF'u32))
    putByte(byte((v shr 8) and 0xFF'u32))
    putByte(byte((v shr 16) and 0xFF'u32))
    putByte(byte((v shr 24) and 0xFF'u32))
  template putU64Le(v: uint64) =
    putByte(byte(v and 0xFF'u64))
    putByte(byte((v shr 8) and 0xFF'u64))
    putByte(byte((v shr 16) and 0xFF'u64))
    putByte(byte((v shr 24) and 0xFF'u64))
    putByte(byte((v shr 32) and 0xFF'u64))
    putByte(byte((v shr 40) and 0xFF'u64))
    putByte(byte((v shr 48) and 0xFF'u64))
    putByte(byte((v shr 56) and 0xFF'u64))
  template putString(s: string) =
    putU32Le(uint32(s.len))
    if s.len > 0:
      copyMem(addr slot.batchBuf[cursor], unsafeAddr s[0], s.len)
      cursor += s.len

  # Frame length prefix.
  putU32Le(uint32(payloadLen))
  # Record header — order MUST match `encode.storeRecordFixedHeader`'s `Off*`
  # layout exactly (the compact-encoding work moved the field order out of
  # `encodeRecordPayload`'s statement order and into named offsets; the bytes are unchanged).
  putU16Le(uint16(ord(record.kind)))
  putU16Le(uint16(ord(record.observationKind)))
  putU64Le(record.seq)
  putU64Le(record.osPid)
  putU64Le(record.parentOsPid)
  putU64Le(record.threadId)
  putU64Le(record.childOsPid)
  putU64Le(cast[uint64](record.result))
  putU32Le(record.flags)
  putU32Le(uint32(ord(record.probeResult)))
  putString(record.path)
  putString(record.detail)

  slot.batchLen = cursor
  # ROUND-2 R5 — the batch now holds a non-durable tail; mark the kill-before-flush
  # sentinel (once per dirty cycle). A subsequent flush retires it; an uncatchable
  # SIGKILL leaves it behind for `mergeFragments` to detect.
  #
  # Only mark the sentinel when the record actually carries
  # captured-dependency evidence (mrFileRead / mrFileOpen / mrPathProbe /
  # …). A process-lifecycle-only batch (e.g. shim init emitted only
  # recordProcessStart before the process died via raw exit_group) does
  # NOT need to be nettable: losing the batch omits only a redundant
  # restatement of the process tree already recorded via its parent's
  # process-spawn + the ancestor exec chain. Fixes the pixman kill-before-flush
  # residual of 182 shim-only escapees; regression pin in
  # tests/portable/test_io_mon_sig_safe_committed_frame.nim.
  markReadingSentinel(record)

proc appendFragmentRecord*(fragmentDir: string; record: MonitorRecord) =
  ## Emit ``record`` to the run's transport: the set when this process is
  ## attached to one, else its thread's fragment file under ``fragmentDir``
  ## (`appendRecord`). A record that cannot be written raises, and the run is
  ## then already marked incomplete (`noteDroppedRecord`), so a caller may
  ## swallow the error without losing the record silently.
  var handled = false
  try:
    appendRecord(fragmentDir, record)
    handled = true
  finally:
    if not handled:
      noteDroppedRecord(fragmentDir)

proc readFragmentRecords*(path: string): seq[MonitorRecord] =
  ## Raises `NonRegularEntryError` for an entry that is not a regular file
  ## (`regular_file.readRegularFile`): it never blocks on a FIFO and never
  ## follows a link.
  let raw = readRegularFile(extendedPath(path)).toBytes()
  decodeFrames(raw)

proc readFragmentRecordsTolerant*(path: string; cleanEof: var bool):
    seq[MonitorRecord] =
  ## Crash-recovery sibling of
  ## ``readFragmentRecords``. Stops at the first truncated frame
  ## instead of raising, so a SIGKILL'd producer's fragment can still
  ## be merged into the canonical depfile. ``cleanEof`` reports whether
  ## the fragment decoded fully (see ``decodeFramesTolerant``); a
  ## ``false`` value MUST block cache publication (fail-closed). Raises
  ## `NonRegularEntryError` for an entry that is not a regular file, without
  ## blocking on it (`regular_file.readRegularFile`).
  let raw = readRegularFile(extendedPath(path)).toBytes()
  decodeFramesTolerant(raw, cleanEof)

proc readFragmentRecordsTolerant*(path: string): seq[MonitorRecord] =
  ## Records-only overload; discards the clean-EOF signal.
  var cleanEof: bool
  readFragmentRecordsTolerant(path, cleanEof)

when defined(windows):
  const
    FragmentReadRetryMs = 2_000
    FragmentReadPollMs = 20

proc readFragmentRecordsForMerge(path: string; cleanEof: var bool):
    seq[MonitorRecord] =
  ## Windows scanners and recently-exited producers can retain a non-sharing
  ## handle briefly after the root process signals. Wait for that bounded race;
  ## all other errors remain visible to the fail-closed merge accounting.
  when defined(windows):
    var waitedMs = 0
    while true:
      try:
        return readFragmentRecordsTolerant(path, cleanEof)
      except IOError:
        # std/syncio.readFile reports every failed fopen as IOError without the
        # underlying GetLastError code. Retry that open failure only here; the
        # merge converts a persistent failure into explicit event loss below.
        if waitedMs >= FragmentReadRetryMs:
          raise
        let delayMs = min(FragmentReadPollMs, FragmentReadRetryMs - waitedMs)
        sleep(delayMs)
        inc(waitedMs, delayMs)
      except OSError as error:
        if (error.errorCode != 32'i32 and error.errorCode != 33'i32) or
            waitedMs >= FragmentReadRetryMs:
          raise
        let delayMs = min(FragmentReadPollMs, FragmentReadRetryMs - waitedMs)
        sleep(delayMs)
        inc(waitedMs, delayMs)
  else:
    readFragmentRecordsTolerant(path, cleanEof)

proc monitoredStartPids*(records: openArray[MonitorRecord]): HashSet[uint64] =
  ## The set of osPids that emitted an `mrProcessStart` — i.e. every process that
  ## actually loaded the shim and is therefore INSIDE the monitored injected tree.
  ## Shared by the subtree-loss check and the breakaway-report folding (DRY).
  result = initHashSet[uint64]()
  for r in records:
    if r.kind == mrProcessStart:
      result.incl r.osPid

const
  # ROUND-2 R7/R8 — identity metadata is carried as space-separated `key=value`
  # tokens APPENDED to a record's free-form `detail` field rather than as new
  # struct fields, so the iomon wire format (magic/version/payload layout) stays
  # BYTE-STABLE and every existing reader/codec path is untouched (the
  # dgNoRuntimeDependencies / mrIpcConnect "append, never renumber" lesson applied
  # to record metadata). A record that predates these tokens simply lacks them and
  # the merge degrades to the pre-round-2 bare-pid matching for it — never a false
  # downgrade. See `detailToken`.
  StartTimeToken = "start"          ## process-start: this pid's kernel start usec
  ChildStartTimeToken = "childstart" ## spawn: the CHILD pid's kernel start usec
  PeerStartTimeToken = "peerstart"  ## ipc-connect: the PEER pid's kernel start usec
  PeerUidToken = "peeruid"          ## ipc-connect: the PEER's uid (SO_PEERCRED)
  BlessedToken* = "blessed"         ## ipc-connect: `1` when the shim found the
                                    ## connect to be the blessed daemon (see
                                    ## io_mon/blessed_daemon)
  RunIdToken = "run"                ## process-start / ipc-connect: invocation run id
  NonceToken = "nonce"              ## ipc-connect: per-connection nonce (R8)
  ChanToken = "chan"                ## ROUND-3 S1: external-content channel class
  RoleToken = "role"                ## ROUND-3 S1: external-content channel side
  VforkSpawnToken* = "vfork"        ## spawn: `1` when the child shares its
                                    ## creator's memory until it execs or
                                    ## exits (vfork, or a CLONE_VM |
                                    ## CLONE_VFORK clone): it records a
                                    ## process-start only if it execs, so the
                                    ## subtree check expects none from it
  ExecStatusToken = "execstatus"    ## Process-exec follow-up marker
                                    ## (``failed`` = execve returned an error,
                                    ## e.g. ENOENT for bash configure's platform
                                    ## probes into /bin/uname, /usr/bin/oslevel,
                                    ## etc.)

proc detailHasTokenSyntax(detail: string): bool {.inline.} =
  detail.find('=') >= 0

proc isDetailSpace(c: char): bool {.inline.} =
  c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == '\v' or c == '\f'

template detailTokens(detail: string; body: untyped) =
  var i = 0
  while i < detail.len:
    while i < detail.len and isDetailSpace(detail[i]):
      inc i
    let tokStart {.inject.} = i
    while i < detail.len and not isDetailSpace(detail[i]):
      inc i
    let tokEnd {.inject.} = i
    if tokStart < tokEnd:
      body

proc tokenStartsWith(detail: string; tokStart, tokEnd: int;
                     needle: string): bool =
  let tokLen = tokEnd - tokStart
  if tokLen <= needle.len:
    return false
  if tokStart + needle.len > detail.len:
    return false
  for j in 0 ..< needle.len:
    if detail[tokStart + j] != needle[j]:
      return false
  true

proc detailToken*(detail, key: string): string =
  ## Extract the value of a `key=value` token from a record's `detail` field
  ## (ROUND-2 R7/R8). Tokens are whitespace-separated and values contain no
  ## whitespace (pids, start-usec, run ids and nonces are all bare integers/ids).
  ## Returns "" when the key is absent. Single source of truth so every identity
  ## read is consistent (DRY).
  if not detailHasTokenSyntax(detail):
    return ""
  let needle = key & "="
  detailTokens(detail):
    if tokenStartsWith(detail, tokStart, tokEnd, needle):
      return detail[tokStart + needle.len ..< tokEnd]
  ""

proc detailTokenDuplicate(detail, key: string): bool =
  ## True when `detail` carries more than one `key=value` token. Identity tokens
  ## with duplicates are ambiguous attacker-controlled evidence: callers that use
  ## them for trust decisions must fail closed instead of accepting the first one.
  if not detailHasTokenSyntax(detail):
    return false
  let needle = key & "="
  var seen = false
  detailTokens(detail):
    if tokenStartsWith(detail, tokStart, tokEnd, needle):
      if seen:
        return true
      seen = true
  false

proc isVforkSpawn(record: MonitorRecord): bool =
  ## A spawn whose child shares its creator's memory until it execs or exits
  ## (`VforkSpawnToken`). Exempting it from the subtree check weakens nothing
  ## a program could not weaken by omitting the record, so a duplicate token
  ## needs no fail-closed treatment beyond requiring the value `1`.
  record.kind == mrProcessSpawn and
    detailToken(record.detail, VforkSpawnToken) == "1"

proc trustedDetailToken(detail, key: string): string =
  ## Extract a detail token only when it is unique. Duplicate identity tokens are
  ## not equivalent to "missing": most trust checks must avoid falling back to a
  ## weaker bare-pid match when this returns "" because a duplicate was present.
  if detailTokenDuplicate(detail, key):
    ""
  else:
    detailToken(detail, key)

const BlessingPinLossDetail* = "blessing pin read by"
  ## The prefix of the loss `blessingPinStampLossCount` grades.

proc blessingPinStampLossCount*(records: openArray[MonitorRecord];
                                expectedPinStamp: string): int =
  ## How many records carry a blessing the monitor's host did not pin. Every
  ## record a blessing changes, a `blessed=1` connect and a participant
  ## elision, carries the pin its process read (`pin=<32 hex>`,
  ## `blessed_pin_words.pinStamp`); it must carry exactly one, and it must be
  ## the host's (`expectedPinStamp`).
  ##
  ## ONLY THOSE RECORDS. A process start carries a stamp too, but a pin its
  ## process read is evidence of nothing until the process acts on it, and
  ## every act of a blessing is one of the records above. An honest nested
  ## host pins `refused` for its own action (`hostPinContentFromWords`), and
  ## its processes' starts, folded into the enclosing capture, carry that
  ## pin's stamp: grading them would make every such capture incomplete.
  ##
  ## WHY A STAMP ON EVERY SUCH RECORD. On the file transport a record's place
  ## in the host's directory says nothing about where it was written: a step
  ## can run a child under a pin of its own in a directory of its own and
  ## then link or move that child's fragments into the host's directory. The
  ## records are genuine, so only what they say about the pin they were
  ## blessed under gives them away. On the shared-memory transport the same
  ## stamp catches pin words changed for a child and restored before the run
  ## ended.
  ##
  ## Empty `expectedPinStamp` checks nothing: a host whose shims do not stamp
  ## (macOS, for now) passes none.
  if expectedPinStamp.len == 0:
    return 0
  for r in records:
    let dependent =
      r.kind == mrParticipantElision or
      (r.kind == mrIpcConnect and detailToken(r.detail, BlessedToken) == "1")
    if dependent and (detailTokenDuplicate(r.detail, PinStampToken) or
        detailToken(r.detail, PinStampToken) != expectedPinStamp):
      inc result

proc settleWindowsSpawnRecords*(records: var seq[MonitorRecord]): seq[string] =
  ## Fold the two records a Windows spawn leaves when the shim is mapped into
  ## its child (`io_mon/windows_spawn_record`, "THE PAIR") into the final one,
  ## so a consumer sees one record per spawn, and answer one loss detail for
  ## every pending record that has no final one: the process that wrote it was
  ## ended in between, or its record was lost, so nobody can say whether the
  ## child was observed. Such a pending record stays in the evidence, since it
  ## names the child.
  ##
  ## Records are COUNTED per (writer, child, spawn id), not looked up: process
  ## ids are reused, and one finished spawn must not settle another's pending
  ## record. A pending record without one usable id settles with nothing.
  type SpawnKey = tuple[parent, child: uint64, id: string]
  func isPending(r: MonitorRecord): bool =
    (SpawnInjectToken & "=" & SpawnInjectPending) in r.detail.splitWhitespace()
  proc keyOf(r: MonitorRecord): SpawnKey =
    (r.osPid, r.childOsPid, trustedDetailToken(r.detail, SpawnIdToken))
  var finals: CountTable[SpawnKey]
  var paired = false
  for r in records:
    if r.kind == mrProcessSpawn and (SpawnIdToken & "=") in r.detail:
      paired = true
      if not isPending(r) and keyOf(r).id.len > 0:
        finals.inc keyOf(r)
  if not paired:
    return
  var kept = newSeqOfCap[MonitorRecord](records.len)
  for r in records:
    if r.kind != mrProcessSpawn or (SpawnIdToken & "=") notin r.detail:
      kept.add r
      continue
    let key = keyOf(r)
    if isPending(r):
      if key.id.len > 0 and finals.getOrDefault(key) > 0:
        finals.inc(key, -1)
        continue
      result.add "windows spawn without a final record parent=" & $r.osPid &
        " child=" & $r.childOsPid & " path=" & r.path
    var settled = r
    var tokens: seq[string]
    for token in r.detail.splitWhitespace():
      if not token.startsWith(SpawnIdToken & "="): tokens.add token
    settled.detail = tokens.join(" ")
    kept.add settled
  records = kept

proc hasDuplicateIdentityToken(detail: string): bool =
  for key in [RunIdToken, StartTimeToken, ChildStartTimeToken,
      PeerStartTimeToken, NonceToken]:
    if detailTokenDuplicate(detail, key):
      return true
  false

type
  ProcIdentity = tuple[pid: uint64, startTime: string]
    ## ROUND-2 R7 — a process is identified by (osPid, kernel-start-time), NOT the
    ## bare osPid, because macOS pids wrap and a recycled pid otherwise false-matches
    ## a stale monitored process-start. `startTime` is the decimal start-usec token
    ## ("" when the producer could not obtain it — then we fall back to bare-pid).

proc processStartIdentities(records: openArray[MonitorRecord]):
    tuple[idents: HashSet[ProcIdentity]; pids: HashSet[uint64]] =
  ## ROUND-2 R7 — collect the (pid, start-time) identities of every monitored
  ## process (those that emitted `mrProcessStart`) plus the bare-pid set used as a
  ## fallback when a counterpart record carries no start-time token. Shared by the
  ## spawn-child and IPC-peer checks (DRY).
  result.idents = initHashSet[ProcIdentity]()
  result.pids = initHashSet[uint64]()
  for r in records:
    if r.kind == mrProcessStart:
      if hasDuplicateIdentityToken(r.detail):
        continue
      result.pids.incl r.osPid
      result.idents.incl (r.osPid, trustedDetailToken(r.detail, StartTimeToken))

proc childIsMonitored(childPid: uint64; childStart: string;
    idents: HashSet[ProcIdentity]; pids: HashSet[uint64]): bool =
  ## ROUND-2 R7 — is a spawned child / IPC peer one of THIS run's monitored
  ## processes? With a known start-time we require an EXACT (pid, start-time)
  ## match, so a recycled pid whose start-time differs from the stale monitored
  ## process is correctly seen as un-monitored. With no start-time (the producer
  ## could not query it, or a pre-round-2 record) we degrade to bare-pid membership
  ## — preserving the original behaviour and never introducing a false downgrade.
  if childStart.len > 0:
    (childPid, childStart) in idents
  else:
    childPid in pids

proc unmonitoredSubtreeLossDetails*(records: openArray[MonitorRecord];
    trustedPeerPids: HashSet[uint64] = initHashSet[uint64]()): seq[string] =
  ## T0 — EARN mcComplete. A successful child exit MUST NOT hide a monitor
  ## failure: a capture is complete only when the evidence shows it is.
  ##
  ## The monitor must not ASSERT `mcComplete`; it must EARN it. The cross-process
  ## merge sees every monitored process's fragments, so it can PROVE the process
  ## tree was fully monitored. This returns the number of synthetic event-loss
  ## records to inject — one per piece of DIRECT EVIDENCE that some child/exec
  ## subtree ran UN-monitored — so the existing event-loss → `mcIncomplete` path
  ## (`summarizeRecords` → `depFileFromRecords`) downgrades completeness to a
  ## CONSERVATIVE RE-RUN instead of a silent false skip (the cardinal sin).
  ##
  ## THREE independent signals, all keyed purely on records io-mon already emits.
  ## The machinery is deliberately generic, so Phase 2's IPC break (#1) reuses it:
  ## a `connect` to a peer with NO `process-start` in the injected set is
  ## structurally identical to an un-injected spawn child here.
  ##
  ## (c) IPC-CONNECT to an out-of-tree / opaque peer (T3a, round-1 break #1 —
  ##     the DAEMON-OVER-SOCKET breakaway that DEFEATS the subtree fail-safe). A
  ##     monitored client `connect`s to a persistent daemon (sccache/ccache server,
  ##     distcc/icecc, the Gradle daemon, a Bazel persistent worker, tsserver,
  ##     watchman, the nix daemon, …) started OUTSIDE the invocation; the daemon
  ##     opens+reads files on the client's behalf and returns the bytes, so the
  ##     real file dependency is invisible AND there is no spawn to anchor the
  ##     subtree check on. Each `mrIpcConnect` carries the PEER PID in `childOsPid`
  ##     (AF_UNIX via LOCAL_PEERPID; 0/unknown for INET). The peer is INSIDE the
  ##     tree iff its pid has a matching `mrProcessStart` — then two MONITORED
  ##     processes are legitimately talking over a socket and we must NOT downgrade
  ##     (the cardinal-sin guard). Otherwise (peer pid known but NOT in the set, OR
  ##     peer pid UNKNOWN) the peer is an out-of-tree breakaway ⇒ one loss ⇒
  ##     `mcIncomplete` (a conservative re-run). `trustedPeerPids` exempts peers a
  ##     COOPERATING daemon has reported its reads for (BuildXL Trusted-Tools /
  ##     Shared-Compilation breakaway compensation; see `mergeFragments` +
  ##     `loadBreakawayReports`): an accounted-for daemon need not force a re-run.
  ##
  ## (a) SPAWN with no child process-start. Every INJECTED process emits an
  ##     `mrProcessStart` with its own osPid. A recorded `mrProcessSpawn`
  ##     (fork/posix_spawn) names the child in `childOsPid`; if NO `mrProcessStart`
  ##     with `osPid == childOsPid` exists, that child never loaded the shim — its
  ##     whole subtree (and every file it read) ran unmonitored (a posix_spawn into
  ##     a hardened/notarized binary, or break #1's spawn arm). A fork child is
  ##     safe: it inherits the loaded shim and emits its OWN process-start, so it
  ##     is always matched. A spawn marked `vfork=1` (`VforkSpawnToken`) is not
  ##     checked here: its child runs in the creator's memory until it execs
  ##     or exits and records a process-start only if it execs, so a child
  ##     that exited without exec'ing has none. Its pid is held to the vfork
  ##     form of (b) instead.
  ##
  ## (b) EXEC into an un-injectable image. An exec — `execve`, or a
  ##     POSIX_SPAWN_SETEXEC spawn (break #2) — REPLACES the current image in the
  ##     SAME pid. If the new image is injectable, the re-loaded shim emits a fresh
  ##     `mrProcessStart` for that pid; so while every image in a pid stays
  ##     monitored, that pid's `process-start` count is exactly one greater than
  ##     its exec count. The instant an exec lands in an un-injectable image (no
  ##     post-exec start), the exec count CATCHES UP. Hence
  ##     `execCount(pid) >= startCount(pid)` (with execCount > 0) means the LAST
  ##     exec in that pid ran un-monitored — catching a SETEXEC into a hardened
  ##     binary (break #2, which the subtree fail-safe alone misses) AND a plain
  ##     execve into one. A pid named only by `vfork=1` spawns starts with no
  ##     process-start of its own, so there every monitored image keeps its
  ##     starts EQUAL to its execs, and `execCount(pid) > startCount(pid)`
  ##     means its last exec ran unmonitored. That is stricter than the child
  ##     of glibc's unhooked vfork(3), which has no spawn record and so no
  ##     form of (b) at all (see below), and it never trips on a child that
  ##     exits without exec'ing (no execs) or whose execs all failed.
  # ROUND-2 R7 — match on (pid, kernel-start-time), not the bare pid, so a wrapped
  # (recycled) child/peer pid cannot false-match a stale monitored process-start.
  let (startIdents, startPids) = processStartIdentities(records)
  var startCount = initCountTable[uint64]()
  var execCount = initCountTable[uint64]()
  var execFailedCount = initCountTable[uint64]()
  var lastExecPath = initTable[uint64, string]()
  for r in records:
    case r.kind
    of mrProcessStart:
      startCount.inc r.osPid
    of mrProcessExec:
      # A follow-up mrProcessExec with
      # ``execstatus=failed`` is emitted by the shim WHEN execve
      # returned to the caller (i.e. failed). Successful execve
      # replaces the address space so control never returns; those
      # exec records have no follow-up. Track failed execs separately
      # so the T0 signal (b) `execs >= starts` invariant subtracts
      # them from the pid's exec tally. Without this, bash configure's
      # 12+ platform probes (fork → execve /bin/uname etc. that don't
      # exist on NixOS) each falsely trip signal (b) even though the
      # exec never landed in an un-injectable image — it failed
      # ENOENT before landing anywhere.
      if detailToken(r.detail, ExecStatusToken) == "failed":
        execFailedCount.inc r.osPid
      else:
        execCount.inc r.osPid
        # The image the pid last exec'd SUCCESSFULLY. When signal (b) trips
        # below, this is the binary that swallowed the subtree — the single
        # most useful fact about the loss, and the one a consumer previously
        # had to reconstruct by hand from the pid. (Measured cost of not
        # carrying it: reading a 57k-record depfile and cross-referencing
        # pids to learn that a dev-env activation was uncacheable because
        # `/usr/bin/cc` is SIP-protected.) Overwritten on each exec so the
        # LAST one wins, which is the one the invariant is about.
        if r.path.len > 0:
          lastExecPath[r.osPid] = r.path
    else: discard
  result = @[]
  # (a) spawned children with no matching process-start (count each child once).
  # Keyed on the child's (pid, start-time) identity: a recycled pid whose
  # start-time differs from a stale monitored process is correctly un-monitored.
  var flaggedChildren: HashSet[ProcIdentity]
  for r in records:
    if r.kind == mrProcessSpawn and r.childOsPid != 0 and
        r.childOsPid != r.osPid and not isVforkSpawn(r):
      let duplicateChildStart = detailTokenDuplicate(r.detail, ChildStartTimeToken)
      let childStart = trustedDetailToken(r.detail, ChildStartTimeToken)
      let ident = (r.childOsPid, childStart)
      if (duplicateChildStart or
          not childIsMonitored(r.childOsPid, childStart, startIdents, startPids)) and
          ident notin flaggedChildren:
        flaggedChildren.incl ident
        result.add("spawn child missing process-start parent=" & $r.osPid &
          " child=" & $r.childOsPid & " childstart=" & childStart &
          " path=" & r.path)
  # (b) execs whose last image was un-injectable (one loss per such pid).
  #
  # Semantic invariant: for a monitored pid, `startCount == 1 + execCount`
  # (the +1 accounts for the initial shim init on process image load).
  # `execCount >= startCount` means the last exec had no post-exec shim
  # reload → un-injectable image.
  #
  # This invariant assumed the initial process-image load
  # always emits a mrProcessStart. In practice, Python's
  # `_posixsubprocess.fork_exec` uses `vfork+execve` on Linux which —
  # because vfork temporarily shares the parent's memory and Python's
  # C code short-circuits the exec discovery loop — can produce a child
  # whose recorded starts + execs come out matched (starts == execs)
  # for a fully-monitored wrapper chain (bash-wrapping-gcc → real gcc).
  # Measured on the pixman meson setup of a ReproOS image build.
  #
  # Distinguish the vfork case from the classical un-injectable case
  # (`start(100), exec(100)` in tests) by whether the pid has a
  # matching monitored-parent SPAWN record:
  #
  #   * Spawn record exists (classical fork/posix_spawn): the parent
  #     recorded the spawn, so we KNOW the initial-shim-load start
  #     should have fired. If `execs >= starts`, the last exec
  #     was un-injectable — trip.
  #
  #   * No spawn record (vfork or other non-hooked spawn mechanism):
  #     we cannot rely on the initial-shim-load start being present,
  #     so require strict `execs > starts`. A monitored wrapper chain
  #     with 2 execs + 2 starts passes; a genuinely un-injectable exec
  #     with 1 exec + 0 starts still trips (via signal (a) if the
  #     parent's spawn was recorded, or here if the pid emitted only
  #     an exec and no start).
  # Build the set of pids for which the initial-shim-load start invariant
  # holds — either the pid is the root (has an `io-mon-root-spawn`
  # synthetic spawn record with osPid=0) or a monitored parent recorded a
  # spawn for it (osPid != 0). For those pids, the strict `execs >=
  # starts` T0 signal (b) applies.
  #
  # For pids with no spawn record at all (vfork'd by an unhooked
  # mechanism like Python's `_posixsubprocess.fork_exec`), the initial-
  # start assumption doesn't hold. In addition, Python's PATH-search
  # loop emits N failed `execve()` calls per PATH candidate before the
  # successful one — each of those hits our LD_PRELOAD execve
  # interposer OUTSIDE our dispatch_execvp bracket (Python doesn't call
  # libc's execvp), so N-1 spurious `mrProcessExec` records land in the
  # depfile per successful transition. On the pixman meson setup of a
  # ReproOS image build one pid emitted 4 execs for 1 real transition,
  # because $PATH had ~4 candidates.
  #
  # Rather than pre-check execs in the shim (an access(X_OK)
  # attempt regressed gcc-14.3.0's cc1 startup with an internal
  # compiler error), disable T0 signal (b) entirely for unanchored
  # pids. The classical un-injectable-exec case that signal (b)
  # originally caught (root monitored process execs into hardened
  # image) is still detected via anchored pids. The residual coverage
  # gap — an unanchored pid that legitimately execs into a hardened
  # image — is bounded because:
  #   * Signal (a) still catches un-injectable SPAWNS from monitored
  #     parents (mrProcessSpawn childOsPid with no matching start).
  #   * Signal (c) still catches breakaway-daemon IPC connects.
  #   * The unanchored+un-injectable case requires Python-style
  #     vfork+execve into a hardened image, which is rare in build
  #     workloads and would still show up as an out-of-tree IPC
  #     connect if the child does any real I/O.
  var pidsWithAnchoredSpawn = initHashSet[uint64]()
  # Pids named by a `vfork=1` spawn (and by no other): their initial image
  # records no process-start, so each monitored exec adds one start to one
  # exec, and only `execs > starts` means the last exec ran unmonitored.
  var pidsWithVforkSpawn = initHashSet[uint64]()
  for r in records:
    if r.kind == mrProcessSpawn and r.childOsPid != 0 and
        r.childOsPid != r.osPid:
      if isVforkSpawn(r):
        pidsWithVforkSpawn.incl r.childOsPid
      else:
        pidsWithAnchoredSpawn.incl r.childOsPid
  for pid, execs in execCount:
    let anchored = pid in pidsWithAnchoredSpawn
    if not anchored and pid notin pidsWithVforkSpawn:
      continue
    # Subtract failed execs (execve returned an error) from
    # the tally: the exec never landed in an un-injectable image, so
    # it must not falsely trip signal (b). The pre-flush mrProcessExec
    # record is always emitted (needed for durability across a
    # successful address-space swap); the shim emits a follow-up
    # ``execstatus=failed`` record iff control returned from callNext,
    # proving the exec failed.
    let failedExecs = execFailedCount.getOrDefault(pid)
    let effectiveExecs = execs - failedExecs
    if effectiveExecs <= 0:
      continue
    let starts = startCount.getOrDefault(pid)
    if (anchored and effectiveExecs >= starts) or
        (not anchored and effectiveExecs > starts):
      # Name the image, not just the pid. The pid is dead by the time anyone
      # reads this; the path is what the operator can act on (provision a
      # non-SIP build of it, or accept that this action cannot be cached).
      let image = lastExecPath.getOrDefault(pid)
      let imageNote = if image.len > 0: " image=" & image else: ""
      result.add("exec without post-exec process-start pid=" & $pid &
        " execs=" & $effectiveExecs & " starts=" & $starts & imageNote)
  # (c) IPC-connect to an out-of-tree / opaque / un-reported peer (break #1).
  # Dedup so a client that connects to the same daemon many times counts once:
  # key on the peer pid when known, else on the destination (an unknown-peer
  # socket is keyed by its address/path). A peer that is a monitored in-tree
  # process (its pid emitted process-start) OR a trusted daemon that reported its
  # reads is fully accounted for and never downgrades — the cardinal-sin guard.
  var flaggedPeers: HashSet[string]
  for r in records:
    if r.kind == mrIpcConnect:
      let peer = r.childOsPid
      let duplicatePeerStart = detailTokenDuplicate(r.detail, PeerStartTimeToken)
      let peerStart = trustedDetailToken(r.detail, PeerStartTimeToken)
      # A peer is INSIDE the tree iff its (pid, start-time) identity matches a
      # monitored process-start (R7 — a recycled peer pid with a different start
      # time is NOT in-tree), OR a trusted daemon accounted for its reads. Either
      # way: no downgrade (the cardinal-sin guard for legitimate intra-tree IPC).
      if peer != 0 and not duplicatePeerStart and
          (childIsMonitored(peer, peerStart, startIdents, startPids) or
           peer in trustedPeerPids):
        continue
      # The blessed daemon connection (io_mon/blessed_daemon): the shim, inside
      # the monitored process, found this connect to be to the one endpoint
      # the agent harness named, with its identity checked (an exact path, a
      # socket owned by and peered with the process's own uid). Only an
      # unambiguous `blessed=1` exempts: a duplicated token is attacker-shaped
      # and stays a loss, and the exemption covers this record only.
      if not detailTokenDuplicate(r.detail, BlessedToken) and
          trustedDetailToken(r.detail, BlessedToken) == "1":
        continue
      # The ENDPOINT is part of the key whenever it is known. On a
      # socket-activated host every service's peer is the activator (pid 1),
      # so a pid-only key collapsed connections to DIFFERENT services into one
      # loss, and a consumer that forgives one endpoint (a trusted daemon's)
      # would thereby have forgiven the others. Keyed per endpoint, each one
      # stays its own loss and is judged on its own.
      let key =
        if peer != 0:
          "pid:" & $peer & "@" & peerStart &
            (if r.path.len > 0: "|dest:" & r.path else: "")
        else: "dest:" & r.path
      if key in flaggedPeers:
        continue
      flaggedPeers.incl key
      let peerUid = trustedDetailToken(r.detail, PeerUidToken)
      result.add(IpcPeerLossPrefix & "pid=" & $r.osPid &
        " peer=" & $peer & " peerstart=" & peerStart &
        (if peerUid.len > 0: " peeruid=" & peerUid else: "") &
        " path=" & r.path)

proc unmonitoredSubtreeLossCount*(records: openArray[MonitorRecord];
    trustedPeerPids: HashSet[uint64] = initHashSet[uint64]()): int =
  unmonitoredSubtreeLossDetails(records, trustedPeerPids).len

proc nonDeterminismObservationCount*(records: openArray[MonitorRecord]): int =
  ## Count observed non-deterministic inputs without making a cache policy
  ## decision. `mrNonDeterministic` means io-mon saw the entropy source; it is not
  ## evidence that monitoring was incomplete.
  result = 0
  for r in records:
    if r.kind == mrNonDeterministic:
      inc result

proc nonDeterminismLossCount*(records: openArray[MonitorRecord]): int
    {.deprecated: "mrNonDeterministic is policy evidence, not monitoring loss; use nonDeterminismObservationCount".} =
  ## Compatibility shim for older callers. Non-file observations no longer inject
  ## event-loss or force `mcIncomplete`; callers decide whether entropy, clock,
  ## environment, or system-configuration observations invalidate their cache key.
  discard records
  0

proc externalContentLossCount*(records: openArray[MonitorRecord];
    trustedPeerPids: HashSet[uint64] = initHashSet[uint64]()): int =
  ## ROUND-3 S1 (content-channel downgrade) — returns the number of synthetic
  ## event-loss records to inject because the merged evidence proves the build
  ## CONSUMED CONTENT from a channel whose producer is OUTSIDE the monitored tree:
  ## a POSIX shm object it did not create in-tree (S1b), a FIFO with no in-tree
  ## writer (S1d), or an inherited socket/pipe (S1c). Each is an INVISIBLE input
  ## (no read(2) of a named file), so — reusing the IPC-breakaway machinery — one
  ## loss forces `mcIncomplete`, a conservative re-run.
  ##
  ## THE CARDINAL-SIN GUARD is cross-process PAIRING (the whole point of routing
  ## this through the merge rather than downgrading at the shim): a channel a
  ## MONITORED process itself created/fed is fully accounted for and must NEVER
  ## downgrade —
  ##   * shm: an `attach` (consume) whose name has a matching in-tree `create`
  ##     (shm_open with O_CREAT) is self-produced ⇒ no loss. Only an UNPAIRED
  ##     attach (the out-of-tree producer of probeC) downgrades.
  ##   * fifo: a `read` whose path has a matching in-tree `write` open is an
  ##     in-tree pipeline ⇒ no loss. Only a read with no in-tree writer (the
  ##     out-of-tree feeder of probeD) downgrades.
  ## Dedup keys collapse a channel touched many times to a single loss.
  ##
  ## ROUND-4 IP1 — `chan=opaque` (an inherited socket/pipe read with no in-tree
  ## open) is NOW a downgrade signal WHEN UNPAIRED, paired against an in-tree
  ## `chan=localfd role=create` (a pipe/socketpair/socket/accept a monitored
  ## process made itself, keyed by the fd's `dev:ino` identity). This closes the
  ## round-4 IP1 re-break: an inherited pipe from an OUT-OF-TREE writer
  ## (r4_residual/pipe_launcher) has NO in-tree create ⇒ it downgrades; an entirely
  ## in-tree pipeline — the clang driver↔cc1 pipes, an in-tree `pipe()+fork`, an
  ## intra-tree socket IPC whose parent accept()s — IS paired ⇒ NO downgrade (the
  ## cardinal-sin guard). The round-3 stance ("socket provenance is owned by the
  ## IPC-connect machinery") still holds for the out-of-tree-PEER socket case: the
  ## socket fd a monitored client created itself is paired here (no IP1 downgrade),
  ## while `unmonitoredSubtreeLossCount` independently downgrades a connect to an
  ## out-of-tree breakaway peer. An opaque read whose fd's (dev,ino) was
  ## unobtainable carries an EMPTY key and is NOT downgraded (fail-safe toward
  ## mcComplete — a possible missed dep, never a false re-run of a normal build).
  ##
  ## PROCESS-TREE MEMBERSHIP, not only fd pairing.
  ## The create/write pairing above is a PROXY for the question that actually
  ## matters, "was the producer one of us?", and the proxy is only as good as the
  ## set of channel-creating calls somebody has interposed. Every channel class
  ## with no create hook (on Linux: `socket`/`accept`, which macOS does record)
  ## re-breaks it in exactly the way recording `pipe` creates fixed for `pipe`, and the NEXT
  ## uninterposed class would break it again.
  ##
  ## So ask the question directly whenever the channel can answer it: an
  ## `mrExternalContent` consume carries its producer's pid in `childOsPid` when
  ## the kernel could name one (`SO_PEERCRED` / `LOCAL_PEERPID` on a unix socket;
  ## 0 for a pipe, a FIFO or an inet socket). A consume whose producer emitted an
  ## `mrProcessStart` — or is a `trustedPeerPids` daemon that accounted for its own
  ## reads — is inside the monitored tree, its inputs were captured with it, and it
  ## must NOT downgrade, PAIRED OR NOT. This is the same cardinal-sin guard, and
  ## the same (pid, start-time) identity test, that `unmonitoredSubtreeLossCount`
  ## case (c) already applies to `mrIpcConnect` peers.
  ##
  ## Both directions still fail safe. An unknown producer (`childOsPid == 0`) falls
  ## through to the unchanged pairing logic, so a genuinely external channel — an
  ## inherited pipe, or a socket whose creator is out of the tree — still
  ## downgrades. The suppression fires only on kernel-supplied evidence that the
  ## bytes came from a process io-mon was already watching.
  let (startIdents, startPids) = processStartIdentities(records)
  var shmCreates = initHashSet[string]()
  var fifoWrites = initHashSet[string]()
  var localFdCreates = initHashSet[string]()
  for r in records:
    if r.kind != mrExternalContent:
      continue
    let chan = detailToken(r.detail, ChanToken)
    let role = detailToken(r.detail, RoleToken)
    if chan == "shm" and role == "create":
      shmCreates.incl r.path
    elif chan == "fifo" and role == "write":
      fifoWrites.incl r.path
    elif chan == "localfd" and role == "create":
      localFdCreates.incl r.path
  result = 0
  var flagged = initHashSet[string]()
  for r in records:
    if r.kind != mrExternalContent:
      continue
    let chan = detailToken(r.detail, ChanToken)
    let role = detailToken(r.detail, RoleToken)
    var key = ""
    if chan == "shm" and role == "attach":
      if r.path notin shmCreates:
        key = "shm:" & r.path
    elif chan == "fifo" and role == "read":
      if r.path notin fifoWrites:
        key = "fifo:" & r.path
    elif chan == "opaque" and role == "read":
      # ROUND-4 IP1 — an inherited pipe/socket read. Downgrade ONLY when it has a
      # resolved (dev,ino) key (r.path non-empty) AND no in-tree create produced
      # that object. An empty key (fstat failed) never downgrades (fail-safe).
      if r.path.len > 0 and r.path notin localFdCreates:
        key = r.path
    if key.len == 0:
      continue
    # The producer is a monitored in-tree process ⇒ nothing is invisible,
    # whether or not anyone interposed the call that made this channel. Mirrors
    # the `mrIpcConnect` peer check: identity is (pid, kernel start-time) when the
    # producer supplied one, bare pid otherwise, and a DUPLICATE `peerstart` token
    # is ambiguous attacker-controlled evidence that must fail CLOSED (downgrade)
    # rather than silently degrade to the weaker bare-pid match.
    let producer = r.childOsPid
    if producer != 0 and not detailTokenDuplicate(r.detail, PeerStartTimeToken):
      let producerStart = detailToken(r.detail, PeerStartTimeToken)
      if childIsMonitored(producer, producerStart, startIdents, startPids) or
          producer in trustedPeerPids:
        continue
    if key notin flagged:
      flagged.incl key
      inc result

const
  BreakawayReportExt* = ".io-mon-report"
    ## File extension a COOPERATING daemon writes its breakaway report under,
    ## inside the `IO_MON_BREAKAWAY_REPORT_DIR`. Distinct from `.iomon-frag` so the
    ## report scan never collides with the per-process fragment files.
  BreakawayReportMagic* = "io-mon-breakaway-report v1"
    ## Required first non-empty line of a trusted-daemon breakaway report.
  IoMonBreakawayReportDirEnv* = "IO_MON_BREAKAWAY_REPORT_DIR"
    ## Env var naming the directory a trusted daemon drops breakaway reports into
    ## (and that the merge folds them from). See `loadBreakawayReports`.

type
  BreakawayFold = object
    ## Result of folding a directory of cooperating-daemon breakaway reports into
    ## a merge: synthetic file-read records to ADD to the depfile (so the
    ## daemon-served files become visible dependencies) and the set of daemon pids
    ## that accounted for their reads (so the IPC-connect check does NOT downgrade
    ## a connection to such a trusted daemon).
    reads: seq[MonitorRecord]
    trustedPeerPids: HashSet[uint64]

  BreakawayAuthContext* = object
    ## ROUND-2 R8 — the per-invocation facts a breakaway report must be checked
    ## against before it is trusted. Derived purely from the merged records, so the
    ## authentication uses what the SHIM observed, not what a report CLAIMS.
    runId*: string
      ## This invocation's run id (the `run=` token the shim stamped on its
      ## `mrProcessStart` / `mrIpcConnect` records, sourced from
      ## REPRO_MONITOR_SESSION). Empty when no monitored process recorded one.
    connectedPeers*: HashSet[string]
      ## "client:daemon" pid pairs the shim OBSERVED the client connect to (from
      ## `mrIpcConnect`). A report is bound to a real, recorded connection.
    validNonces*: HashSet[string]
      ## The per-connection nonces the shim recorded on `mrIpcConnect`. A report
      ## that carries a `nonce` must echo one of these.
    inTreeOutputPaths*: HashSet[string]
      ## ROUND-3 S3a — every path WRITTEN by a monitored in-tree process
      ## (`observationKind == moFileWrite`, both the raw and the F_GETPATH-canonical
      ## spelling the shim records). A breakaway report whose OWN file path is in
      ## this set was AUTHORED INSIDE the monitored tree — but a genuine
      ## out-of-tree daemon's report write is INVISIBLE to the shim — so such a
      ## report is a SELF-AUTHORED FORGERY and is rejected. This is the structural
      ## discriminator that closes res4_forge: an in-tree client can read the run id
      ## / nonce and forge every field, but it cannot write its report file without
      ## the shim recording that write.
    inTreeOutputInos*: HashSet[string]
      ## ROUND-3 S3a — `dev:ino` identities of in-tree-written files (the shim
      ## stamps `dev=`/`ino=` on write opens). An alias-proof backstop to the path
      ## set so a `/tmp` vs `/private/tmp` (or symlink) spelling of the report path
      ## is still recognised as in-tree-authored.

const
  BreakawayReportCompleteToken* = "complete"
    ## ROUND-2 R8 — a cooperating daemon MUST emit a bare `complete` line to assert
    ## "this report fully accounts for everything I did on this client's behalf".
    ## A report lacking it (the round-2 malicious_client.c forgery, which lists NO
    ## reads and makes no completeness claim) is treated as untrusted, so the
    ## client's connect still downgrades.

proc comparableReportPath(path: string): string =
  ## Filesystem iteration uses extended paths on Windows, while monitor records
  ## deliberately retain ordinary paths. Normalize both spellings before using
  ## them as report-authentication identities.
  when defined(windows):
    var ordinary = path
    if ordinary.startsWith("\\\\?\\UNC\\"):
      ordinary = "\\\\" & ordinary[8 .. ^1]
    elif ordinary.startsWith("\\\\?\\"):
      ordinary = ordinary[4 .. ^1]
    normalizedPath(absolutePath(ordinary)).toLowerAscii()
  else:
    path

proc breakawayAuthContext*(records: openArray[MonitorRecord]):
    BreakawayAuthContext =
  ## ROUND-2 R8 — extract the report-authentication context from the merged
  ## records (DRY: one source of truth shared by `mergeFragments`).
  result.connectedPeers = initHashSet[string]()
  result.validNonces = initHashSet[string]()
  result.inTreeOutputPaths = initHashSet[string]()
  result.inTreeOutputInos = initHashSet[string]()
  for r in records:
    # ROUND-3 S3a — any path a monitored process WROTE is an in-tree-authored
    # identity. A breakaway report file with such an identity is a self-authored
    # forgery (an honest out-of-tree daemon's report write is never recorded). Both
    # the raw and the F_GETPATH-canonical write records carry `moFileWrite`, so this
    # captures both spellings; the (dev, ino) the shim stamps gives an alias-proof
    # backstop. The shims publish these observations under every interest
    # (`AuthorshipObservations`), so a narrowed capture still carries them.
    if r.observationKind in AuthorshipObservations and r.path.len > 0:
      result.inTreeOutputPaths.incl r.path
      result.inTreeOutputPaths.incl comparableReportPath(r.path)
      let dev = detailToken(r.detail, "dev")
      let ino = detailToken(r.detail, "ino")
      if dev.len > 0 and ino.len > 0:
        result.inTreeOutputInos.incl(dev & ":" & ino)
    case r.kind
    of mrProcessStart:
      if result.runId.len == 0:
        let run = trustedDetailToken(r.detail, RunIdToken)
        if run.len > 0:
          result.runId = run
    of mrIpcConnect:
      if r.childOsPid != 0:
        result.connectedPeers.incl($r.osPid & ":" & $r.childOsPid)
      let nonce = trustedDetailToken(r.detail, NonceToken)
      if nonce.len > 0:
        result.validNonces.incl nonce
      if result.runId.len == 0:
        let run = trustedDetailToken(r.detail, RunIdToken)
        if run.len > 0:
          result.runId = run
    else: discard

proc reportAuthoredInTree(reportPath: string;
    auth: BreakawayAuthContext): bool =
  ## ROUND-3 S3a — true iff `reportPath` was WRITTEN by a monitored in-tree process
  ## (and is therefore a self-authored forgery, not a genuine out-of-tree daemon's
  ## report). Matches on the path in any spelling (the verbatim walked path, plus
  ## its realpath, against the raw AND F_GETPATH-canonical write paths the shim
  ## records) and, as an alias-proof backstop, on the file's (dev, ino) identity.
  ## Defensive: a stat/realpath failure (a vanished report, a permission quirk) is
  ## treated as NOT-in-tree so a benign race never spuriously rejects an honest
  ## report — the fail-safe direction here is to fall through to the existing R8
  ## auth criteria, which still gate the report.
  if auth.inTreeOutputPaths.len == 0 and auth.inTreeOutputInos.len == 0:
    return false
  if reportPath in auth.inTreeOutputPaths:
    return true
  if comparableReportPath(reportPath) in auth.inTreeOutputPaths:
    return true
  # Realpath the report so a /tmp vs /private/tmp (or symlink) spelling matches the
  # shim's F_GETPATH-canonical write record.
  try:
    let real = expandFilename(reportPath)
    if real in auth.inTreeOutputPaths:
      return true
  except OSError, IOError, ValueError:
    discard
  if auth.inTreeOutputInos.len > 0:
    try:
      let info = getFileInfo(extendedPath(reportPath), followSymlink = true)
      let key = $cast[uint64](info.id.device) & ":" & $cast[uint64](info.id.file)
      if key in auth.inTreeOutputInos:
        return true
    except OSError, IOError:
      discard
  false

proc loadBreakawayReports*(reportDir: string; monitored: HashSet[uint64];
    auth: BreakawayAuthContext): BreakawayFold =
  ## BuildXL-style TRUSTED-DAEMON breakaway compensation (T3a), AUTHENTICATED
  ## (ROUND-2 R8). A cooperating daemon (e.g. a future io-mon-aware sccache) that
  ## serves a monitored client writes a small text report into `reportDir`:
  ##
  ##   io-mon-breakaway-report v1
  ##   run <run-id>            # this invocation's REPRO_MONITOR_SESSION
  ##   client <client-pid>
  ##   daemon <daemon-pid>
  ##   nonce <nonce>           # optional: a per-connection nonce the shim recorded
  ##   read <abs-path>
  ##   read <abs-path>
  ##   complete                # asserts the report fully accounts for its reads
  ##
  ## (BuildXL prior art: "Trusted Tools / Shared Compilation" + breakaway-process
  ## compensation, PR #1175.)
  ##
  ## ROUND-2 R8 — a round-2 adversarial campaign DEFEATED the un-authenticated
  ## fold two ways (research/.../r2_machinery):
  ##   (3b) an in-tree UNTRUSTED tool dropped a report naming itself as client and
  ##        the out-of-tree daemon as daemon, with ZERO read lines — suppressing the
  ##        IPC downgrade and yielding a false `mcComplete` with the served file
  ##        missing (malicious_client.c);
  ##   (3c) a STALE report from a PREVIOUS run was folded into a later run via pid
  ##        collision.
  ## A report is now trusted ONLY when ALL hold (else it is ignored, so the
  ## client's connect still downgrades — fail-closed, a conservative re-run):
  ##   1. its CLIENT pid is one of THIS invocation's monitored processes;
  ##   2. it carries a `run` matching this invocation's run id — and the run id is
  ##      known (defeats 3c: a stale/cross-run report carries a different run id);
  ##   3. the shim actually OBSERVED the client connect to that daemon pid
  ##      (`mrIpcConnect` peer binding) — a report cannot be fabricated for a
  ##      connection the monitor never saw;
  ##   4. if it carries a `nonce`, the nonce matches one the shim recorded for an
  ##      observed connection (per-connection binding strengthening);
  ##   5. it explicitly asserts `complete` AND lists ≥1 `read` — a report that makes
  ##      no completeness claim or accounts for nothing is not evidence of coverage
  ##      (defeats 3b: the no-reads forgery).
  ##
  ## ROUND-3 S3a — criteria 1–5 were DEFEATED by the res4_forge probe
  ## (research/.../r3_residual): an in-tree client reads REPRO_MONITOR_SESSION from
  ## its env, REALLY connects to the daemon (so the connection is observed), then
  ## forges a `complete` report that lists a DECOY read and OMITS the file the daemon
  ## truly served — a false `mcComplete` with the real input invisible. The nonce
  ## (criterion 4) did not help: the shim records the nonce in the CLIENT's own
  ## fragment, which the in-tree client can read, so no client-side nonce is ever a
  ## secret from an in-tree forger. We close this STRUCTURALLY instead
  ## (`reportAuthoredInTree`, applied FIRST): a genuine cooperating daemon is OUT OF
  ## TREE, so the shim never sees it WRITE its report; an in-tree forger IS
  ## monitored, so the shim DID record it writing this very report file. A report
  ## whose own file is an in-tree output write is therefore rejected as a forgery.
  ##
  ## HONEST LIMITATION (documented, not hidden): this closes a forger that writes the
  ## report through the ordinary file API the shim hooks. A forger that writes its
  ## report via a RAW write(2) syscall (bypassing the libsystem entry the shim
  ## interposes — the structurally-unfixable raw-syscall gap, finding #6), or that
  ## delegates the report write to an out-of-tree helper it spawns, would still slip
  ## a forged report past this check. Fully closing those requires out-of-band kernel
  ## observation (the EndpointSecurity backend, which accounts the daemon's reads
  ## directly and needs no client-authored report at all). That is the tracked
  ## structural endgame; the checks here reject the res4_forge probe and every report
  ## that does not non-trivially and run-correctly account for an observed connection.
  result.reads = @[]
  result.trustedPeerPids = initHashSet[uint64]()
  if reportDir.len == 0 or not dirExists(extendedPath(reportDir)):
    return
  for kind, path in walkDir(extendedPath(reportDir)):
    if kind != pcFile or not path.endsWith(BreakawayReportExt):
      continue
    # ---- ROUND-3 S3a: reject a SELF-AUTHORED (in-tree-written) report ----------
    # The strongest in-process closure of the res4_forge break: a genuine
    # cooperating daemon is OUT OF TREE, so the shim never records it writing its
    # report file; an in-tree forger, by contrast, IS monitored, so the shim DID
    # record the write of this very report file. If this report's path (in any
    # spelling) — or its (dev, ino) identity — appears among the in-tree output
    # writes, it was authored inside the monitored tree and is a forgery, so we skip
    # it (the client's connect then still downgrades). See the HONEST LIMITATION
    # note below for the residual (a raw-syscall / out-of-tree-helper write).
    if reportAuthoredInTree(path, auth):
      continue
    var content = ""
    try:
      content = readRegularFile(extendedPath(path))
    except IOError, OSError:
      # A report that vanished / is unreadable carries no evidence; skip it
      # rather than abort the whole merge (benign producer race). That
      # includes an entry that is not a regular file (`NonRegularEntryError`):
      # a FIFO named like a report is skipped without opening it for a
      # blocking read, which would never return with no writer.
      continue
    var hasMagic = false
    for rawLine in content.splitLines():
      if rawLine.strip().len == 0:
        continue
      hasMagic = rawLine == BreakawayReportMagic
      break
    if not hasMagic:
      continue
    var clientPid, daemonPid: uint64 = 0
    var reportRun, reportNonce: string = ""
    var declaredComplete = false
    var sawClient, sawDaemon, sawRun, sawNonce = false
    var malformedReport = false
    var readPaths: seq[string] = @[]
    for rawLine in content.splitLines():
      let line = rawLine.strip()
      if line.len == 0 or line == BreakawayReportMagic:
        continue
      if line == BreakawayReportCompleteToken:
        if declaredComplete:
          malformedReport = true
          break
        declaredComplete = true
        continue
      let toks = line.splitWhitespace()
      if toks.len < 2:
        malformedReport = true
        break
      if toks[0] != "read" and toks.len != 2:
        malformedReport = true
        break
      if toks[0] == "read":
        # A read path may itself contain spaces, so take everything after the
        # directive verbatim rather than relying on the whitespace split.
        let readPath = line[("read".len) .. ^1].strip()
        if readPath.len == 0:
          malformedReport = true
          break
        readPaths.add readPath
        continue
      case toks[0]
      of "client":
        if sawClient:
          malformedReport = true
          break
        sawClient = true
        try: clientPid = uint64(parseBiggestUInt(toks[1]))
        except ValueError:
          malformedReport = true
          break
      of "daemon":
        if sawDaemon:
          malformedReport = true
          break
        sawDaemon = true
        try: daemonPid = uint64(parseBiggestUInt(toks[1]))
        except ValueError:
          malformedReport = true
          break
      of "run":
        if sawRun:
          malformedReport = true
          break
        sawRun = true
        reportRun = toks[1]
      of "nonce":
        if sawNonce:
          malformedReport = true
          break
        sawNonce = true
        reportNonce = toks[1]
      else:
        malformedReport = true
        break
    if malformedReport:
      continue
    # ---- ROUND-2 R8 authentication (fail-closed: any unmet criterion ⇒ ignore) --
    # 1. client must be a monitored process of THIS invocation.
    if clientPid == 0 or clientPid notin monitored:
      continue
    # 2. run-id scoping — defeats stale / cross-run folding (3c).
    if auth.runId.len == 0 or reportRun != auth.runId:
      continue
    # 3. the connection must have been OBSERVED by the shim.
    if daemonPid == 0 or
        ($clientPid & ":" & $daemonPid) notin auth.connectedPeers:
      continue
    # 4. a supplied nonce must match a recorded one (optional strengthening).
    if reportNonce.len > 0 and reportNonce notin auth.validNonces:
      continue
    # 5. explicit completeness + non-trivial coverage — defeats the no-reads
    #    forgery (3b). A report that lists nothing accounts for nothing.
    var hasRead = false
    for rp in readPaths:
      if rp.len > 0:
        hasRead = true
        break
    if not declaredComplete or not hasRead:
      continue
    # Authenticated — trust the daemon and fold its reads in as real dependencies.
    result.trustedPeerPids.incl daemonPid
    for rp in readPaths:
      if rp.len == 0:
        continue
      result.reads.add MonitorRecord(kind: mrFileRead,
        observationKind: moFileRead, osPid: clientPid, path: rp,
        detail: "breakaway-daemon-report daemon=" & $daemonPid)

proc fragmentRunIds(records: openArray[MonitorRecord]): Table[uint64, HashSet[string]] =
  ## ROUND-3 S3c — map each monitored osPid to the run id its `mrProcessStart`
  ## carries (the `run=` token the shim stamps from REPRO_MONITOR_SESSION). Used by
  ## the warm-restart stale-fragment guard to recognise records left in a REUSED
  ## fragment dir by a PRIOR invocation. A pid can appear under more than one run
  ## when the OS recycles it and a caller reuses a fragment dir, so keep every run
  ## id instead of collapsing pid ownership to one value.
  result = initTable[uint64, HashSet[string]]()
  for r in records:
    if r.kind == mrProcessStart:
      if hasDuplicateIdentityToken(r.detail):
        continue
      let run = trustedDetailToken(r.detail, RunIdToken)
      if run.len == 0:
        continue
      if not result.hasKey(r.osPid):
        result[r.osPid] = initHashSet[string]()
      result[r.osPid].incl run

proc dropStaleRunRecords(records: seq[MonitorRecord];
    currentRunId: string): seq[MonitorRecord] =
  ## ROUND-3 S3c — drop records left in a REUSED fragment dir by a PRIOR run.
  ##
  ## `mergeFragments` consumes the `.io-mon-reading` kill-sentinels but does NOT
  ## delete the `.iomon-frag` fragment files, so a caller that RE-MERGES a fragment
  ## dir (a warm restart, a library `mergeFragments` over a reused dir) would fold a
  ## prior run's records into THIS verdict (research/.../r3_merge/merge_attack.nim:
  ## a stale run-1 process-start makes a run-2 out-of-tree breakaway peer look
  ## in-tree ⇒ a FALSE mcComplete, plus the stale reads pollute the depfile). We
  ## namespace by the invocation run id (approach (b), non-destructive and
  ## re-merge-idempotent). Records that carry their own run token are kept only
  ## when it matches `currentRunId`. Records without a per-record token are scoped
  ## through their pid's run-stamped process-starts. If a reused dir contains the
  ## same pid under both OLD and CURRENT runs, an unstamped record for that pid is
  ## ambiguous: it might be stale, so we drop it and inject event-loss to fail
  ## closed rather than fold a prior run's file reads into a false mcComplete.
  ##
  ## Records with no determinable run at all (no run-stamped process-start for
  ## their pid, e.g. legacy/no-run fresh-dir callers) are KEPT, preserving the
  ## existing no-run behavior. Duplicate identity tokens are never kept: accepting
  ## the first value would let stale records masquerade as current-run evidence.
  if currentRunId.len == 0:
    result = @[]
    var duplicateIdentityLossPids = initHashSet[uint64]()
    for r in records:
      if hasDuplicateIdentityToken(r.detail):
        duplicateIdentityLossPids.incl r.osPid
        continue
      result.add r
    for pid in duplicateIdentityLossPids:
      result.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss,
        osPid: pid,
        detail: "duplicate identity token in fragment record")
    return
  let runsByPid = fragmentRunIds(records)
  var ambiguousLossPids = initHashSet[uint64]()
  var duplicateIdentityLossPids = initHashSet[uint64]()
  result = @[]
  for r in records:
    if hasDuplicateIdentityToken(r.detail):
      duplicateIdentityLossPids.incl r.osPid
      continue
    let recordRun = trustedDetailToken(r.detail, RunIdToken)
    if recordRun.len > 0:
      if recordRun != currentRunId:
        continue
      result.add r
      continue
    if r.osPid != 0 and runsByPid.hasKey(r.osPid):
      let pidRuns = runsByPid[r.osPid]
      if currentRunId notin pidRuns:
        continue # stale prior-run record in a reused dir — do not fold
      if pidRuns.len > 1:
        ambiguousLossPids.incl r.osPid
        continue
    result.add r
  for pid in ambiguousLossPids:
    result.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      osPid: pid,
      detail: "ambiguous unstamped fragment record for reused pid in run " &
        currentRunId)
  for pid in duplicateIdentityLossPids:
    result.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      osPid: pid,
      detail: "duplicate identity token in fragment record for run " &
        currentRunId)

const
  ArmedInlineLossSuffix* = "-armed-inline-loss.iomon-frag"
    ## Suffix of the Linux shim's ARMED inline-syscall loss files,
    ## `repro-monitor-<pid>-<epoch>-armed-inline-loss.iomon-frag` and
    ## `repro-monitor-<pid>-s<starttime>-exec-armed-inline-loss.iomon-frag`.
    ## A process creates one before it replays a trapped inline syscall and
    ## deletes it once a drain has classified everything it trapped
    ## (`linux_preload_runtime.nim`, "AN ARMED LOSS"). One left behind means
    ## the process died with trapped calls it never classified. It is created
    ## empty, with `mknodat` on its absolute path (no descriptor needed), so
    ## the merge reads its existence, not its contents.
  ArmedInlineLossDetail* = "inline raw syscall events unclassified at image end"
    ## Detail of the loss an armed file stands for: the same text the shim's
    ## immediate report writes, so either form reads the same downstream.

proc armedInlineLossRecord*(fileName: string): MonitorRecord =
  ## The event-loss an armed inline-loss file stands for. The pid comes from
  ## the name (`repro-monitor-<pid>-...`), so the run scoping in
  ## `mergeFragments` keeps it for a pid of this run and drops it for a pid
  ## seen only in a prior run's leftovers; an unparsable name keeps pid 0 and
  ## is kept (fail closed).
  result = MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
    detail: ArmedInlineLossDetail & " (armed " & fileName & ")")
  const prefix = "repro-monitor-"
  if fileName.startsWith(prefix):
    var pid = 0'u64
    var i = prefix.len
    while i < fileName.len and fileName[i] in {'0' .. '9'}:
      pid = pid * 10 + uint64(ord(fileName[i]) - ord('0'))
      inc i
    if i > prefix.len and i < fileName.len and fileName[i] == '-':
      result.osPid = pid
      result.threadId = pid

const
  PrearmLossSuffix* = "-prearm-loss.iomon-frag"
    ## Suffix of the Linux shim's pre-arming loss files,
    ## `repro-monitor-<pid>-p<image nonce>-prearm-loss.iomon-frag`. A process
    ## creates one, empty, on the first call its interposers forward before
    ## the shim's hooks are armed (`linux_preload.nim`, "HOOKS ARMED"), and
    ## deletes it once its initialisation has recorded those calls or
    ## reported them in-band. One left behind means the image ended (an exec
    ## by any route, an exit, a kill) before that, so the calls are unrecorded.
  PrearmLossDetail* = "calls made before the shim's hooks were armed were " &
    "not recorded: the image ended before its shim initialised"
  PrearmDetailToken* = "prearm"
    ## `prearm=1` in the detail of a record of a call made before the shim's
    ## hooks were armed, kept and recorded once they were (`linux_preload.nim`,
    ## "READS BEFORE ARMING").

const
  ListedImagesFileName* = "listed-images"
    ## The launcher's list of objects exempt from raw-syscall coverage
    ## (SEC-747), written mode 0400 into the run's fragment directory before
    ## the tree starts: a `mnt-namespace <inode>` line, then one object per
    ## line, `<dev major> <dev minor> <inode> <size> <mtime> <ctime> <maps
    ## major>:<maps minor> <sha256> <path>` (io_mon/fs_snoop,
    ## `writeListedImages`). The shim exempts a mapping only when it matches a
    ## line (`linux_mapping_policy.nim`, `MappingExemption`), and reports each
    ## exemption in-band (`ExemptImageKey`); the launcher keeps its own copy
    ## and grades any exemption not on it as a loss.
  MonitorShimListPrefix* = "monitor-shim "
    ## The prefix of a list line (`ListedImagesFileName`) naming an io-mon
    ## shim the launcher lists as the monitor's own machinery: the shim
    ## that it injects, or an outer monitor's shim the enclosing run's list
    ## names. Such an image is never patched (`meMonitorShim`); any other
    ## listed image is left to the pass over excluded images.
  ExemptImageKey* = "exempt-image"
    ## The key of the in-band exemption report, in a capability-gap record's
    ## detail: `exempt-image=<exemptImageToken>`.

proc exemptImageToken*(major, minor: uint32; inode: uint64;
                       identity: string): string =
  ## A listed image as the launcher holds it and the shim reports it: its
  ## stat device and inode, then `identity` (`exemptImageIdentity`).
  $major & ":" & $minor & ":" & $inode & ":" & identity

proc exemptImageIdentity*(sha256Hex: string; size: uint64; ctimeSec: int64;
                          ctimeNsec: uint32; mapsMajor, mapsMinor: uint32;
                          mountNamespace: uint64; path: string;
                          monitorShim = false): string =
  ## The rest of a listed image's identity in the token: the sha256 of its
  ## bytes, its size and change time (so a file rewritten in place is another
  ## entry), the device /proc/self/maps names for a mapping of it, and the
  ## mount namespace and the path (hex) the list was recorded in and under.
  ## The last two are what the shim relies on where a maps device and inode
  ## do not name one file, so a list naming another namespace or path than
  ## the launcher's does not pass the merge either. Last, the class the list
  ## gave the image (a `monitor-shim` line, never patched, or a plain listed
  ## one), so a list re-marking an image does not pass the merge.
  result = sha256Hex & ":" & $size & ":" & $ctimeSec & "." & $ctimeNsec & ":" &
    $mapsMajor & ":" & $mapsMinor & ":" & $mountNamespace & ":"
  const digits = "0123456789abcdef"
  for c in path:
    result.add digits[ord(c) shr 4]
    result.add digits[ord(c) and 15]
  result.add(if monitorShim: ":monitor-shim" else: ":listed")

proc prearmLossRecord*(fileName: string): MonitorRecord =
  ## The event-loss a pre-arming loss file stands for, scoped to the pid in
  ## its name exactly as `armedInlineLossRecord` scopes an armed file.
  result = armedInlineLossRecord(fileName)
  result.detail = PrearmLossDetail & " (" & fileName & ")"

proc droppedRecordFileIsStale*(fileName, runScope: string): bool =
  ## Whether a dropped-record file was left by another run than `runScope`, in
  ## a reused fragment directory. A file or a merge that names no run cannot
  ## be told apart, so the file counts (fail closed).
  let nameEnd = fileName.len - DroppedRecordLossSuffix.len
  let at = fileName.rfind("-r", last = nameEnd - 1)
  if at < 0 or runScope.len == 0:
    return false
  let hash = fileName[at + 2 ..< nameEnd]
  hash.len > 0 and hash != runIdHash(runScope)

proc droppedRecordLossRecord*(fileName, runScope: string): MonitorRecord =
  ## The event-loss a dropped-record file of this run stands for. It carries
  ## the run's stamp, so `dropStaleRunRecords` keeps it even when its pid is
  ## known only from an earlier run: a process that could write nothing has no
  ## process-start of its own.
  result = armedInlineLossRecord(fileName)
  result.detail = DroppedRecordLossDetail & " (" & fileName & ")"
  if runScope.len > 0:
    result.detail.add " " & RunIdToken & "=" & runScope

proc foldObservationIdentity*(records: openArray[MonitorRecord]):
    seq[MonitorRecord] =
  ## THE IDENTITY FOLD ON THE FILE/MERGE PATH, so a backend that has no
  ## set producer stops writing one fact down once per observing process.
  ##
  ## WHY THIS EXISTS AT ALL. `encodeDepRecordIdentity` is reached only under
  ## `setProducerAttached`, which only `linux_preload` ever sets, and
  ## `appendFragmentRecord`'s file writer encodes `osPid` / `parentOsPid` /
  ## `threadId` / `childOsPid` verbatim with the record's real `seq`. So every
  ## backend on the `.iomon-frag` transport — macOS, Windows, and Linux with
  ## `REPRO_MONITOR_DEP_SHM_DISABLE` set — got NO identity dedup whatsoever.
  ## MEASURED on the per-fact dedup fan-out fixture (12 children across two images, one
  ## shared object, one environment variable), io-mon `9c1d52b`: the SET
  ## transport yields **1** `library-load` + **1** `env-read` record for the
  ## marked fact, the FILE transport yields **12 + 12**, both with the same 13
  ## monitored processes. That is the whole defect, and it is a COST defect: no
  ## fact was missing, each was simply written down twelve times.
  ##
  ## WHICH KINDS ARE FOLDED, AND WHY THE LINE IS EXACTLY THERE. The fold keys on
  ## `encodeDepSetElement` — the per-fact element key through its SINGLE composer,
  ## unchanged and reused, not a second opinion about what makes two
  ## observations the same fact. It is
  ## applied to exactly the kinds for which `depIdentityKeepsIncarnation` is
  ## FALSE (the `disFactScoped` four: `mrLibraryLoad`, `mrEnvRead`,
  ## `mrSysctlRead`, `mrTimeRead`), because those are precisely the kinds whose
  ## COMPLETE set element key is the identity bytes and nothing else. For every
  ## other kind `writer.encodeDepSetElement` appends the observer's per-exec
  ## incarnation (`setElemImage`: the real image path plus the exec generation),
  ## and the fragment writer carries no incarnation coordinate at all — so the
  ## SET key is not reconstructible here, and folding without it would collapse
  ## observations the SET transport deliberately keeps apart. That would be a
  ## NEW dedup decision the per-fact dedup never took, taken silently, on the platform with
  ## the least coverage. It is not taken here either.
  ##
  ## AND IT GOES THROUGH THE COMPOSER, NOT AROUND IT. The single composer's whole point is
  ## that `encodeDepSetElement` is the ONE site that answers "does this kind's
  ## key carry the observer's incarnation?", enforced by measurement in
  ## `test_io_mon_dep_set_element_key :: `
  ## `t_encodeDepRecordIdentity_is_called_from_exactly_one_place`. Calling
  ## `encodeDepRecordIdentity` directly from here compiled, produced the right
  ## bytes, and REDDENED that audit — correctly, because it would have made this
  ## a second site that hard-codes "no incarnation" and could then drift from
  ## the predicate. Going through the composer instead costs nothing (for a kind
  ## whose `depIdentityKeepsIncarnation` is false it returns at the identity
  ## bytes, before `setElemImage` is read at all) and upgrades "these are the
  ## bytes the SET transport would have produced" from an argument into a shared
  ## code path. `dseRequireFit` for the same reason the shim's hot path uses it:
  ## a clipped key can collide with a different record's, and a collision here
  ## is a dropped fact.
  ##
  ## WHY IT DOES NOT WEAKEN LF-1. A record is dropped only when another record
  ## already in the output encodes to the SAME per-fact identity key, i.e. the same
  ## kind, observation kind, path, detail (run stamp included), result, flags and
  ## probe result, with the observer coordinates ruled incidental FOR THAT KIND
  ## by an argument that is written out per kind in `depIdentityScope` and tested
  ## in `test_io_mon_dep_set_element_key`. The fold therefore removes repetition,
  ## never a fact — and it cannot manufacture an `mcComplete`, because it touches
  ## no kind any completeness signal reads:
  ##   * `processStartIdentities` / `monitoredStartPids` /
  ##     `unmonitoredSubtreeLossDetails` key on `mrProcessStart`, `mrProcessExec`,
  ##     `mrProcessSpawn`, `mrIpcConnect`;
  ##   * `externalContentLossCount` on `mrExternalContent`;
  ##   * `breakawayAuthContext` on `mrIpcConnect` / `mrProcessStart`;
  ##   * the read-tail net and every corrupt/unreadable/subtree downgrade on
  ##     `mrEventLoss`.
  ## All of those are `disProcessScoped`, so `depIdentityKeepsIncarnation` is
  ## true for them and this proc hands them through untouched. `summarizeRecords`
  ## derives `processCount` from any record with a non-zero `osPid`, and every
  ## monitored process emits its own `mrProcessStart`, so the process census does
  ## not move either — asserted, not argued, by the fan-out fixture's
  ## `startPids.len >= FanOut + 1`.
  ##
  ## AND IT NEVER DROPS A RECORD IT COULD NOT ENCODE. A record whose identity key
  ## does not fit the buffer, or that does not decode back, is passed through in
  ## its original form rather than discarded: "unframable" must cost bytes, not
  ## evidence.
  ##
  ## DETERMINISM. A folded record has `osPid = threadId = seq = 0`, so several of
  ## them can tie in `canonicalOrder`, and fragment files are read in `walkDir`
  ## order — which is not stable across runs. `fs_snoop`'s set arm already solves
  ## this by sorting the raw distinct elements before decoding; this does the
  ## same, over the same bytes, so the folded group lands in a total order and
  ## the depfile stays byte-reproducible. For a fact-scoped kind the raw set
  ## element IS the identity key (no incarnation suffix is appended), so the two
  ## arms sort the same group the same way and a Linux SET capture's bytes are
  ## unchanged by this proc.
  ##
  ## IDEMPOTENT, deliberately: a record that already travelled the SET transport
  ## is already in identity form, re-encodes to the same key, and survives as
  ## itself. That is what lets this run unconditionally on every merge instead of
  ## being gated on a platform — the gate would be the thing that rots.
  var kept = newSeqOfCap[MonitorRecord](records.len)
  var firstSeen = initTable[string, MonitorRecord]()
  var keys: seq[string] = @[]
  var buf: seq[byte] = @[]
  for r in records:
    if depIdentityKeepsIncarnation(r.kind):
      kept.add r
      continue
    # `DepFixedHeaderLen` + two varint length prefixes + the two payloads. A
    # varint for a length that fits in an `int` never exceeds 10 bytes.
    let need = DepFixedHeaderLen + 20 + r.path.len + r.detail.len
    if buf.len < need:
      buf.setLen(need)
    let n = encodeDepSetElement(r, buf, dseRequireFit)
    if n < 0:
      kept.add r                        # unframable: keep it, never drop it.
      continue
    var key = newString(n)
    for i in 0 ..< n:
      key[i] = char(buf[i])
    if firstSeen.hasKey(key):
      continue
    firstSeen[key] = r
    keys.add key
  keys.sort()
  result = kept
  for key in keys:
    var bytes = newSeq[byte](key.len)
    for i in 0 ..< key.len:
      bytes[i] = byte(key[i])
    var ok = false
    let decoded = decodeDepRecord(bytes, ok)
    # Decode from the identity bytes rather than editing the original, so a
    # folded record is byte-for-byte the record the SET transport would have
    # delivered for the same fact (`seq = 0`, observer coordinates zeroed,
    # `result`/`flags` through `identityNormalizedOutcome`) instead of a second
    # implementation of the same normalisation. A key that does not decode is a
    # codec bug, not a reason to lose the fact: fall back to the record as it
    # arrived.
    result.add (if ok: decoded else: firstSeen[key])

# NESTED CAPTURES (docs/contributors/architecture.md, "Nested launchers"). A
# nested io-mon host announces its settings through the enclosing shim, and
# the exec that enters its tree carries the announcement: the nested digest,
# the nested run and the exec'ing process's start time
# (`monitor_settings.AnnounceToken`). The merge trusts an announcement only
# when the process that made it captured with this launcher's settings and
# its recorded parents lead to this run's root; it then reads that nested
# run's hand-off from the nested host's own folder, and only the file named
# for the announced process, and accepts the nested digest only for that
# process and its recorded descendants in the hand-off.
const
  SettingsKey = "settings"            ## monitor_settings.SettingsToken
  AnnounceKey = "announce"            ## monitor_settings.AnnounceToken
  AnnounceRunKey = "announce-run"     ## monitor_settings.AnnounceRunToken
  AnnounceStartKey = "announce-start" ## monitor_settings.AnnounceStartToken
  NestedRunKey = "nested-run"         ## nested_capture.parentDetail
  MaxTreeWalk = 4096

type NestedAnnouncement = object
  pid: uint64
  startTicks: uint64
  digest: string

proc isShimProcessStart(r: MonitorRecord): bool =
  r.kind == mrProcessStart and r.detail.startsWith("linux-preload-hooks")

const ParentConflict = high(uint64)
  ## A pid recorded with two different parents (a reused pid).

proc parentsByPid(records: openArray[MonitorRecord];
                  keep: proc (r: MonitorRecord): bool): Table[uint64, uint64] =
  ## The recorded parent of each pid among the process starts `keep` admits,
  ## or `ParentConflict`.
  for r in records:
    if isShimProcessStart(r) and keep(r):
      let parent = result.getOrDefault(r.osPid, r.parentOsPid)
      result[r.osPid] =
        if parent == r.parentOsPid: parent else: ParentConflict

proc reachesAncestor(parents: Table[uint64, uint64];
                     pid, ancestor: uint64): bool =
  ## Whether `pid`'s recorded parent chain, within `parents`, reaches
  ## `ancestor`. A pid with no record, or with two different parents (a reused
  ## pid), ends the chain unanswered.
  var at = pid
  for _ in 0 ..< MaxTreeWalk:
    if at == ancestor:
      return true
    let parent = parents.getOrDefault(at, ParentConflict)
    if parent == ParentConflict:
      return false
    at = parent
  false

proc nestedAnnouncements(records: openArray[MonitorRecord];
                         ownDigest: string; rootPid: uint64;
                         losses: var seq[string]): Table[string, NestedAnnouncement] =
  ## The accepted announcements by nested run. One that a process outside
  ## this run's recorded tree made, that is malformed, or that disagrees with
  ## another for the same run, is a loss and accepts nothing.
  # Built only when some exec announces: an ordinary run pays nothing here.
  var own: Table[uint64, uint64]
  var ownBuilt = false
  var refused = initHashSet[string]()
  for r in records:
    if r.kind != mrProcessExec or detailToken(r.detail, AnnounceKey).len == 0:
      continue
    let run = detailToken(r.detail, AnnounceRunKey)
    let digest = detailToken(r.detail, AnnounceKey)
    let start = detailToken(r.detail, AnnounceStartKey)
    var ticks: BiggestUInt = 0
    if start.len in 1 .. 19 and start.allCharsInSet(Digits):
      ticks = parseBiggestUInt(start)
    if run.len == 0 or digest.len != 64 or ticks == 0 or
        detailTokenDuplicate(r.detail, AnnounceKey) or
        detailTokenDuplicate(r.detail, AnnounceRunKey) or
        detailTokenDuplicate(r.detail, AnnounceStartKey):
      losses.add "a malformed nested-capture announcement, pid " & $r.osPid
      if run.len > 0: refused.incl run
      continue
    if not ownBuilt:
      own = parentsByPid(records, proc (r: MonitorRecord): bool =
        detailToken(r.detail, SettingsKey) == ownDigest and
          detailToken(r.detail, NestedRunKey).len == 0)
      ownBuilt = true
    if rootPid == 0 or not own.hasKey(r.osPid) or
        not reachesAncestor(own, r.osPid, rootPid):
      losses.add "a nested capture was announced by pid " & $r.osPid &
        ", which is not a recorded descendant of this run's root"
      refused.incl run
      continue
    let a = NestedAnnouncement(pid: r.osPid, startTicks: uint64(ticks),
      digest: digest)
    if result.hasKey(run) and result[run] != a:
      losses.add "two different announcements of nested run " & run
      refused.incl run
      continue
    result[run] = a
  for run in refused:
    result.del run

when defined(posix):
  from std/posix import nil

proc privateOwnFolder(path: string): bool =
  ## A directory (not a link) of this user that no one else can write or list.
  when defined(posix):
    var st: posix.Stat
    posix.lstat(cstring(path), st) == 0 and posix.S_ISDIR(st.st_mode) and
      st.st_uid == posix.geteuid() and (int(st.st_mode) and 0o077) == 0
  else:
    dirExists(path)

proc mergeFragments*(fragmentDir, outputPath: string;
    breakawayReportDir = ""; expectedRootPid: uint64 = 0;
    currentRunId = "";
    setRecords: openArray[MonitorRecord] = @[];
    observedInterest: set[EventCategory] = {};
    observedEvidenceScope: EvidenceScope = esFull;
    acceptedSiteTable = "";
    expectedPinStamp = "";
    monitoredInterest: set[EventCategory] = {};
    listedImages: openArray[string] = @[];
    budgetPageExpected = false;
    budgetPageName = "";
    expectedSettingsDigest = ""): MonitorDepFile =
  ## `budgetPageExpected`: the host made this run's capture-budget page
  ## (`createCaptureBudget` returned true), so a page missing or malformed
  ## now is a loss. `budgetPageName` (Linux): the name of the page the host
  ## made, read instead of the one the directory's pointer names now; a
  ## pointer changed since is a loss (`captureBudgetPointerChanged`).
  ##
  ## `expectedSettingsDigest` is the digest of the settings file the launcher
  ## wrote (`io_mon/monitor_settings`). Every Linux process-start must carry
  ## exactly that digest in its `settings=` token: a process that captured
  ## with any other settings, or none, is a loss. Empty checks nothing.
  ##
  ## `listedImages` is the launcher's own copy of the image list it wrote
  ## (`ListedImagesFileName`), as `exemptImageToken`s. Every in-band report
  ## of an object the shim exempted (`ExemptImageKey`) must name one of them;
  ## any other is one loss (the list it was read from is not the one this
  ## host wrote). With no list issued, every such report is a loss.
  ##
  ## `expectedPinStamp` is the stamp of the blessing pin this capture's host
  ## wrote (`blessed_pin_words.pinStamp`); every record whose stamp differs
  ## is graded as one loss (`blessingPinStampLossCount`). Empty checks
  ## nothing.
  ##
  ## `acceptedSiteTable` is the `<dev>:<ino>` of the sealed inline site table
  ## this capture's host issued (`FsSnoopRequest.inlineSiteTables`). A shim
  ## that patched a mapping from a table reports it with an event-loss record
  ## (`SiteTableServedDetail`); the record is dropped when it names this table
  ## and kept, as a loss, when it names any other or the host issued none.
  ##
  ## `setRecords` are the DISTINCT records the
  ## consumer decoded from the edge's shared-memory SET (nim-shm-gset) snapshot
  ## (the sole Linux dependency transport; see fs_snoop). They are folded into the
  ## SAME record set as the file fragments BEFORE the run-scoping, read-tail
  ## netting, and canonical ordering — so a record that travelled the set is
  ## indistinguishable in the output from one that travelled the file path, and the
  ## final depfile is reprobuild-invariant (LF-6). Set records are the SAME
  ## `MonitorRecord` shape (run-stamped detail included, since `stampRunId` runs
  ## before the producer emits); they carry no read-tail bookkeeping markers (those
  ## are file-only, macOS/Windows arm), so the netting below is unaffected. Empty
  ## (the default) preserves the pure-file behaviour.
  ##
  ## ROUND-3 S3c (warm-restart stale-fragment guard) — `currentRunId` scopes the
  ## merge to THIS invocation's run id (the value the launcher put in
  ## REPRO_MONITOR_SESSION). When non-empty (or, if empty, when the env var is set),
  ## records left in a REUSED fragment dir by a PRIOR run are dropped before the
  ## completeness check, so a re-merge / warm restart cannot fold a stale
  ## process-start (masking an out-of-tree breakaway) or stale reads. Empty + no env
  ## var ⇒ legacy behaviour (no filtering), which is correct for the CLI's fresh
  ## per-run temp dir. CONTRACT FOR LIBRARY CALLERS that REUSE a fragment dir
  ## (reprobuild's `monitoredAction`, the codetracer runner): pass the invocation's
  ## run id as `currentRunId` (or export REPRO_MONITOR_SESSION) so the guard engages.
  ##
  ## ROUND-2 R1 (ROOT-process completeness guard) — `expectedRootPid` is the pid of
  ## the top-level process the LAUNCHER spawned (io-mon's own `run` driver, the
  ## reprobuild engine's `monitoredAction`, or the codetracer runner). The shim
  ## NEVER loads into a SIP/hardened/notarized root binary (e.g. `/bin/cat`):
  ## DYLD_INSERT_LIBRARIES is stripped, so NO `mrProcessStart` is emitted and the
  ## fragment set is EMPTY — yet the old merge asserted `mcComplete` for an empty
  ## record set (processes=0), a zero-effort false cache hit for the ROOT.
  ##
  ## When `expectedRootPid != 0`, the merge injects a synthetic `mrProcessSpawn`
  ## naming the root as its child, so the EXISTING un-injected-spawn-child check
  ## (`unmonitoredSubtreeLossCount`) fires unless the root actually emitted a
  ## process-start — downgrading an un-monitored root to `mcIncomplete` instead of
  ## a false skip. A root that DID load the shim has a matching process-start, so
  ## the synthetic spawn is matched and there is NO false downgrade.
  ##
  ## CONTRACT FOR LAUNCHERS: any launcher that wraps a root command MUST pass the
  ## pid it spawned as `expectedRootPid` (io-mon's `runMonitoredCommand` already
  ## does). Passing 0 (the default) preserves the legacy behaviour for callers that
  ## merge fragment dirs without having spawned a single known root (e.g. tests
  ## merging hand-built fragments).
  ##
  ## `observedInterest` is the interest the HOST asked this capture for; `{}`
  ## means none was stated and reads as every category. It is stamped into the
  ## depfile. `monitoredInterest` is the interest the host told the producers,
  ## where that differs: a nested capture's inner shims are told every
  ## category while its depfile is narrowed to its request. `{}` means the same
  ## as `observedInterest`. Breakaway reports are folded only when the
  ## producers were told every category whose records the authorship check
  ## reads (`authorshipEvidenceMonitored` of that interest, see the fold
  ## below). The CLI host adds those categories to what it tells its shims
  ## whenever a report directory is set, so its captures fold at every
  ## `--interest`; a caller that narrows the shims' interest must pass it.
  #
  # Close the calling thread's cached fragment
  # handle before merging so any post-SIGKILL or pre-close buffered
  # bytes are visible to the read path. ``readFragmentRecordsTolerant``
  # then surfaces all complete frames, dropping only the last partial
  # frame (if any).
  closeFragmentSlot()
  # The run this merge is for (see "warm-restart stale-fragment guard" below).
  let runScope =
    if currentRunId.len > 0: currentRunId else: getEnv("REPRO_MONITOR_SESSION")
  var records: seq[MonitorRecord] = @[]
  # Fail-closed accounting: any fragment that does not decode cleanly to EOF
  # is a partial or corrupt iomon write. The monitor's failure contract says
  # partial iomon writes MUST fail reader validation, a shim crash MUST reject
  # cache publication, and a successful child exit MUST NOT hide a monitor
  # failure, so such evidence MUST NOT be published. We surface
  # it in-band as event-loss so the existing completeness machinery
  # (``summarizeRecords`` → ``depFileFromRecords``) marks the depfile
  # ``mcIncomplete``, which the build engine already rejects for caching.
  # Recovered complete frames are still kept for diagnostics/streaming.
  var corruptFragments = 0
  var unreadableFragments = 0
  # Fragment-named entries that are not regular files. A monitored command
  # can write its own fragment directory, so it can leave a FIFO, a socket, a
  # symlink or a directory at a fragment's name. `walkDir` reports a FIFO,
  # socket or device as `pcFile`. Reading such an entry with `readFile` used
  # to block for ever (a read-only open of a FIFO waits for a writer), so the
  # read goes through `readRegularFile`, which never blocks and never follows
  # a link. Each such entry is evidence the merge cannot use, so it is graded
  # as event loss, like a fragment that cannot be read; it is never skipped
  # silently and never followed.
  var nonRegularFragments: seq[string] = @[]
  # Nested hosts' hand-off folders (`nested_capture`), read below once the
  # announcements this run's records hold are known.
  var nestedFolders: seq[tuple[kind: PathComponent, path: string]]
  if dirExists(extendedPath(fragmentDir)):
    for kind, path in walkDir(extendedPath(fragmentDir)):
      let entryName = extractFilename(path)
      if kind in {pcDir, pcLinkToDir} and entryName.startsWith(NestedFolderPrefix) and
          entryName.endsWith(NestedFolderSuffix) and
          entryName.len > NestedFolderPrefix.len + NestedFolderSuffix.len:
        nestedFolders.add (kind, path)
      elif kind != pcFile and path.endsWith(".iomon-frag"):
        # A symlink (to anything) or a directory at a fragment's name. The
        # producer writes neither, and following the link would read evidence
        # from outside this capture.
        nonRegularFragments.add extractFilename(path)
      elif kind == pcFile and path.endsWith(".iomon-frag"):
        # TOCTOU tolerance: a monitored build spawns many short-lived children,
        # each writing its own .iomon-frag. A producer can remove/rotate its
        # fragment (or its whole per-process fragment dir) between this walkDir
        # enumeration and the read below — `readRegularFile` then raises IOError
        # ("cannot open"). A vanished fragment carries no recoverable records, so
        # skip it rather than abort the WHOLE merge (which would fail the entire
        # monitored run on a benign cleanup race). OSError covers a directory
        # entry that disappeared underneath the walk.
        # An armed inline-syscall loss (the Linux shim): its EXISTENCE is the
        # loss, whatever it holds -- it is created empty, with no descriptor.
        let fragName = extractFilename(path)
        if fragName.endsWith(ArmedInlineLossSuffix):
          records.add armedInlineLossRecord(fragName)
        elif fragName.endsWith(PrearmLossSuffix):
          records.add prearmLossRecord(fragName)
        elif fragName.endsWith(DroppedRecordLossSuffix) and
            not droppedRecordFileIsStale(fragName, runScope):
          records.add droppedRecordLossRecord(fragName, runScope)
        try:
          var cleanEof = true
          records.add readFragmentRecordsForMerge(path, cleanEof)
          if not cleanEof:
            inc corruptFragments
        except NonRegularEntryError:
          nonRegularFragments.add fragName
        except IOError, OSError:
          # A vanished entry is the benign walk/read race described above. Any
          # fragment that still exists but cannot be read is missing evidence,
          # so retain the recovered fragments and force this depfile incomplete.
          var vanished = false
          try:
            vanished = not fileExists(extendedPath(path))
          except OSError:
            discard
          if not vanished:
            inc unreadableFragments
  # Fold the SET-decoded records into the SAME
  # set as the file fragments. They are appended AS-IS (already run-stamped by the
  # producer) so they pass through the identical run-scoping / read-tail-net /
  # canonical-order pipeline below; the merged output is reprobuild-invariant
  # whether a record arrived via the set or the file.
  if setRecords.len > 0:
    for r in setRecords:
      records.add r
  # ROUND-3 S3c — warm-restart stale-fragment guard. `mergeFragments` does not
  # delete `.iomon-frag` files, so a REUSED fragment dir can carry a PRIOR run's
  # records (merge_attack.nim). Drop records whose owning process started under a
  # DIFFERENT run id before any completeness reasoning sees them. The run id is the
  # explicit `currentRunId` arg, else REPRO_MONITOR_SESSION.
  #
  # PASS `currentRunId`; do NOT rely on the env fallback. Since requests
  # carry per-call environments, ALL THREE arms of `runMonitored` publish the
  # injection variables to the CHILD's environment only, so REPRO_MONITOR_SESSION
  # is no longer set in the MERGING process on any platform. (The Windows arm was
  # the last to stop `putEnv`-ing it, once `runWithMonitorShim` gained an `env`
  # parameter.) The fallback now engages only for a caller that exports the
  # variable itself. Every `runMonitored` arm passes its handle's `currentRunId`
  # explicitly. A fresh fragment directory alone is insufficient: an inherited
  # outer session would otherwise filter out this child's valid records.
  #
  # Empty ⇒ no filtering (the CLI's fresh-dir case). This
  # runs BEFORE the corrupt-fragment loss injection below so a real corrupt fragment
  # of the CURRENT run is still counted.
  records = dropStaleRunRecords(records, runScope)
  # NESTED HAND-OFFS (see "NESTED CAPTURES" above). Without a launcher
  # digest (a host that merges by hand) every folder is read as before. With
  # one, a folder is read only for an announcement this run's tree made, and
  # only its pending marker and the file named for the announced process.
  var nestedLosses: seq[string]
  let announced =
    if expectedSettingsDigest.len > 0:
      nestedAnnouncements(records, expectedSettingsDigest, expectedRootPid,
        nestedLosses)
    else:
      initTable[string, NestedAnnouncement]()
  var foldersSeen = initHashSet[string]()
  for (kind, folder) in nestedFolders:
    let folderName = extractFilename(folder)
    let run = folderName[NestedFolderPrefix.len ..< folderName.len -
      NestedFolderSuffix.len]
    foldersSeen.incl run
    if kind != pcDir or not privateOwnFolder(folder):
      nestedLosses.add "nested hand-off " & folderName &
        " is not a private folder of this user"
      continue
    var wanted = ""
    if expectedSettingsDigest.len > 0:
      if not announced.hasKey(run):
        nestedLosses.add "nested hand-off " & folderName &
          " has no announcement from this run's tree"
        continue
      let a = announced[run]
      wanted = nestedRootEvidenceName(a.pid, a.startTicks)
    var folderRecords: seq[MonitorRecord]
    var handedOff = false
    var entries: seq[(PathComponent, string)]
    try:
      for entryKind, entry in walkDir(folder, checkDir = true):
        entries.add (entryKind, entry)
    except OSError:
      nestedLosses.add "nested hand-off " & folderName & " could not be listed"
      continue
    for (entryKind, entry) in entries:
      let entryName = extractFilename(entry)
      if not entryName.endsWith(".iomon-frag"):
        continue
      if entryName != NestedPendingName and wanted.len > 0 and
          entryName != wanted:
        nestedLosses.add "nested hand-off " & folderName & " holds " &
          entryName & ", which is not the announced process's"
        continue
      if entryKind != pcFile:
        nonRegularFragments.add folderName & "/" & entryName
        continue
      if entryName != NestedPendingName:
        handedOff = true
      try:
        var cleanEof = true
        folderRecords.add readFragmentRecordsForMerge(entry, cleanEof)
        if not cleanEof:
          inc corruptFragments
      except NonRegularEntryError:
        nonRegularFragments.add folderName & "/" & entryName
      except IOError, OSError:
        inc unreadableFragments
    if wanted.len > 0 and not handedOff:
      nestedLosses.add "nested capture " & run &
        " was announced, but its hand-off names no announced process"
    if wanted.len > 0:
      # An announced hand-off speaks for this run and for its own nested run
      # only. A record stamped otherwise (a nested host that took another
      # run's name from its environment) is not a stale leftover to drop
      # quietly: the announced tree would vanish from the merge with it.
      var stamped: seq[MonitorRecord]
      var misstamped = 0
      for r in folderRecords:
        if detailTokenDuplicate(r.detail, "run") or
            detailTokenDuplicate(r.detail, NestedRunKey) or
            (runScope.len > 0 and detailToken(r.detail, "run") != runScope) or
            detailToken(r.detail, NestedRunKey) != run:
          inc misstamped
        else:
          stamped.add r
      if misstamped > 0:
        nestedLosses.add "nested hand-off " & folderName & " holds " &
          $misstamped & " record(s) stamped for another run"
      folderRecords = move(stamped)
    records.add dropStaleRunRecords(folderRecords, runScope)
  for run in announced.keys:
    if run notin foldersSeen:
      nestedLosses.add "nested capture " & run &
        " was announced, but left no hand-off folder"
  for loss in nestedLosses:
    records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: loss)
  if acceptedSiteTable.len > 0:
    var kept = newSeqOfCap[MonitorRecord](records.len)
    for r in records:
      if not (r.kind == mrEventLoss and
          r.detail.startsWith(SiteTableServedDetail & " ") and
          detailToken(r.detail, "table") == acceptedSiteTable):
        kept.add r
    records = move(kept)
  # After the stale-run drop too: an exemption a previous run reported in a
  # reused directory is not this run's.
  var unlistedExemptions = 0
  for r in records:
    if r.kind == mrCapabilityGap:
      for part in r.detail.split(';'):
        if part.startsWith(ExemptImageKey & "=") and
            part[ExemptImageKey.len + 1 .. ^1] notin listedImages:
          inc unlistedExemptions
  if unlistedExemptions > 0:
    records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: "an object was exempted from raw-syscall coverage that the " &
        "launcher did not list (" & $unlistedExemptions & " report(s))")
  # The list this host wrote must still be there: the program runs as the
  # same user and can remove it, and a process that then finds none reports
  # its own loss, but one already past its start would not.
  if listedImages.len > 0 and
      not fileExists(fragmentDir / ListedImagesFileName):
    records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: "launcher image list unavailable: " & ListedImagesFileName &
        " was removed during the capture")
  # EVERY PROCESS CAPTURED WITH THE LAUNCHER'S SETTINGS. A process that read
  # another settings file, or none, may have captured less than the launcher
  # asked for, sent its records elsewhere, or named another run; what it
  # recorded here cannot stand for what it did. One loss names them. After
  # the stale-run drop, so a previous run's processes in a reused directory
  # are not counted. (`settings` is `monitor_settings.SettingsToken`.)
  # A nested run's processes carry its digest instead, and are accepted only
  # as the announced process and its recorded descendants in that run's
  # hand-off ("NESTED CAPTURES" above).
  if expectedSettingsDigest.len > 0:
    var nestedParents: Table[string, Table[uint64, uint64]]
    for key, a in announced:
      let run = key
      let digest = a.digest
      nestedParents[run] = parentsByPid(records, proc (r: MonitorRecord): bool =
        detailToken(r.detail, NestedRunKey) == run and
          detailToken(r.detail, SettingsKey) == digest)
    var foreign = 0
    var pids: seq[string]
    for r in records:
      if not isShimProcessStart(r):
        continue
      let digest = detailToken(r.detail, SettingsKey)
      let run = detailToken(r.detail, NestedRunKey)
      let accepted =
        if detailTokenDuplicate(r.detail, SettingsKey) or
            detailTokenDuplicate(r.detail, NestedRunKey):
          false
        elif digest == expectedSettingsDigest and run.len == 0:
          true
        elif announced.hasKey(run) and digest == announced[run].digest:
          reachesAncestor(nestedParents[run], r.osPid, announced[run].pid)
        else:
          false
      if not accepted:
        inc foreign
        if pids.len < 8:
          pids.add $r.osPid
    if foreign > 0:
      records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
        detail: "capture settings the launcher did not issue: " & $foreign &
          " process start(s), pid(s) " & pids.join(","))
  # After the stale-run drop, so a previous run's stamps in a reused directory
  # are not this run's evidence.
  let forgedPinReads = blessingPinStampLossCount(records, expectedPinStamp)
  if forgedPinReads > 0:
    records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: BlessingPinLossDetail & " " & $forgedPinReads &
        " record(s) differ from the host's")
  # FOLD THE FACT-SCOPED OBSERVATIONS, whichever transport carried them.
  # The `.iomon-frag` writer has no dedup step at all, so every backend without a
  # set producer wrote one record per observing process; `foldObservationIdentity`
  # applies the per-fact element key to exactly the kinds whose key needs no
  # incarnation coordinate. See that proc for the per-kind argument, for why no
  # completeness signal is reachable from the folded kinds, and for why running it
  # unconditionally leaves a Linux SET capture's bytes unchanged.
  #
  # ORDER: AFTER `dropStaleRunRecords`, and that is load-bearing in both
  # directions. The run guard keys on `r.osPid` to scope an UNSTAMPED record
  # through its pid's run-stamped process-starts, and the fold zeroes that pid —
  # so folding first would make an unstamped fact-scoped record unscopeable and
  # fold a prior run's evidence into this verdict. BEFORE the synthetic
  # event-loss / breakaway / subtree passes, because none of them reads a
  # fact-scoped kind and all of them are cheaper over the smaller set.
  records = foldObservationIdentity(records)
  if corruptFragments > 0:
    # One synthetic event-loss record per corrupt fragment. ``mrEventLoss``
    # makes ``summarizeRecords`` count event loss, forcing ``mcIncomplete``.
    for _ in 0 ..< corruptFragments:
      records.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss,
        detail: "corrupt or partial iomon fragment in " & fragmentDir)
  if unreadableFragments > 0:
    for _ in 0 ..< unreadableFragments:
      records.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss,
        detail: "unreadable iomon fragment in " & fragmentDir)
  # Drops the producers counted in the budget page (`noteDroppedRecord`).
  # The host writes a fresh page for every run, so the count is this run's.
  # `budgetPageName`: the page the host made, read whatever the directory's
  # pointer, which the monitored command can rewrite, names now.
  let budgetUsage = captureBudgetUsage(fragmentDir, budgetPageName)
  if captureBudgetPointerChanged(fragmentDir, budgetPageName):
    records.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      detail: "the capture-budget page name in " & fragmentDir & " was " &
        "changed during the run: producers that read it counted their " &
        "drops in a page this run's host does not read")
  let droppedInBudget = budgetUsage.dropped
  # `budgetPageExpected`: the host made a page for this run. One that is gone
  # or malformed now took its counts with it (anything of the host's uid can
  # remove a file in /dev/shm), so the run cannot be shown complete.
  if budgetPageExpected and not budgetUsage.present:
    records.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      detail: "the capture-budget page this run's host made is missing or " &
        "malformed at the merge: its drop and budget counts are unknown")
  # A page marked exceeded is a loss by itself: the producer that crossed
  # the budget may have died before its own loss record was written.
  if budgetUsage.exceeded:
    var named = false
    for r in records:
      if r.kind == mrEventLoss and r.detail.startsWith(CaptureBudgetLossDetail):
        named = true
        break
    if not named:
      records.add MonitorRecord(kind: mrEventLoss,
        observationKind: moEventLoss,
        detail: CaptureBudgetLossDetail & "used=" & $budgetUsage.used &
          " budget=" & $budgetUsage.budget & " (from the capture-budget page)")
  if droppedInBudget != 0:
    records.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      detail: DroppedRecordLossDetail & " (" & $droppedInBudget &
        " report(s) in the capture-budget page)")
  for name in nonRegularFragments:
    records.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      detail: "iomon fragment entry is not a regular file: " & name &
        " in " & fragmentDir)
  # ROUND-5 F (kill-before-flush) — net the IN-FRAGMENT read-tail markers. A
  # monitored process that buffered read records wrote a durable `read-tail-pending`
  # marker to its fragment the instant a batch went dirty, and a `read-tail-committed`
  # marker after the batch flush made those reads durable. Netting per (osPid,
  # threadId): an UNMATCHED pending means the process was killed by an uncatchable
  # path (SIGKILL / raw exit / abort — no destructor) with reads still buffered, so
  # the early-flushed process-start survived but the reads were lost — a false
  # `mcComplete` minus those reads. One synthetic kill-before-flush event-loss per
  # unmatched pending forces `mcIncomplete` (the conservative re-run machinery). The
  # bookkeeping markers are STRIPPED from the record set FIRST — they are `mrEventLoss`
  # frames and `summarizeRecords` would otherwise count each pending/committed pair as
  # real loss and false-downgrade EVERY normal build (the cardinal-sin inverse). The
  # mark/clear alternate strictly per thread, so the leftover is 0 or 1 per thread.
  #
  # This replaces the round-2 sidecar sentinel FILE (defeatable by unlink / dir chmod
  # — research/adversarial-2026-07-round5/machinery sab_*). A stale `.io-mon-reading`
  # sidecar from an OLD-version run is still honoured (removed + counted) as the SAFE
  # direction for a warm restart — never a false mcComplete.
  block readTailNet:
    var pendingByThread = initCountTable[(uint64, uint64)]()
    var committedByThread = initCountTable[(uint64, uint64)]()
    # Remember the most-recent ctx tag observed on each thread's
    # pending markers so an unmatched leftover carries the shim's last-seen
    # diagnostic attribution into the synthetic event-loss detail. Empty when
    # IO_MON_KILL_DIAG was off at capture time.
    var lastPendingCtx = initTable[(uint64, uint64), string]()
    var cleaned = newSeqOfCap[MonitorRecord](records.len)
    # The marker detail is "<kind> run=<id>[ ctx=<...>]" (run-stamped + optional
    # diagnostic context suffix), so match by PREFIX. The run scoping is already
    # applied by dropStaleRunRecords above, so only this run's markers reach here.
    for r in records:
      if r.kind == mrEventLoss and r.detail.startsWith(ReadTailPendingDetail):
        pendingByThread.inc((r.osPid, r.threadId))
        let ctxAt = r.detail.find(KillDiagCtxTag)
        if ctxAt >= 0:
          lastPendingCtx[(r.osPid, r.threadId)] =
            r.detail[ctxAt + KillDiagCtxTag.len .. ^1]
      elif r.kind == mrEventLoss and r.detail.startsWith(ReadTailCommittedDetail):
        committedByThread.inc((r.osPid, r.threadId))
      else:
        cleaned.add r
    records = cleaned
    for key, pcount in pendingByThread:
      let leftover = pcount - committedByThread.getOrDefault(key, 0)
      for _ in 0 ..< max(0, leftover):
        var detail =
          "process killed with an un-flushed read batch (kill-before-flush)"
        let ctx = lastPendingCtx.getOrDefault(key, "")
        if ctx.len > 0:
          detail.add " diag-ctx=[" & ctx & "]"
        records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
          osPid: key[0], threadId: key[1],
          detail: detail)
  # Legacy: consume + honour any stale round-2 `.io-mon-reading` sidecar (a warm
  # restart from a pre-round-5 shim). Removing it and counting it is the SAFE
  # direction; the current shim writes no sidecars, so this is dormant in steady use.
  var killedReaders = 0
  if dirExists(extendedPath(fragmentDir)):
    for kind, path in walkDir(extendedPath(fragmentDir)):
      if kind == pcFile and path.endsWith(ReadingSentinelExt):
        inc killedReaders
        try: removeFile(extendedPath(path))
        except OSError: discard
  for _ in 0 ..< killedReaders:
    records.add MonitorRecord(kind: mrEventLoss, observationKind: moEventLoss,
      detail: "process killed with an un-flushed read batch (kill-before-flush)")
  # ROUND-2 R1 (ROOT-process completeness guard) — inject a synthetic spawn naming
  # the launcher-spawned root as its child, BEFORE the breakaway fold and the
  # subtree-loss check, so a root that never loaded the shim (no process-start) is
  # caught by the existing un-injected-spawn-child path. See the proc doc.
  if expectedRootPid != 0:
    records.add MonitorRecord(kind: mrProcessSpawn, observationKind: moExecute,
      osPid: 0, childOsPid: expectedRootPid,
      detail: "io-mon-root-spawn launcher-expected-root")
  # T3a — TRUSTED-DAEMON breakaway compensation (BuildXL Trusted-Tools prior
  # art). Fold any cooperating-daemon reports from `breakawayReportDir` (an
  # explicit arg, else the `IO_MON_BREAKAWAY_REPORT_DIR` env var) into the merge
  # BEFORE the completeness check: the daemon-reported reads become real
  # dependencies in the depfile, and the reporting daemons' pids are exempted
  # from the IPC-connect downgrade so an accounted-for daemon need not force a
  # re-run. See loadBreakawayReports.
  let reportDir =
    if breakawayReportDir.len > 0: breakawayReportDir
    else: getEnv(IoMonBreakawayReportDirEnv)
  var trustedPeerPids = initHashSet[uint64]()
  # Breakaway reports are folded only when the producers published every record
  # the authorship check (ROUND-3 S3a, `breakawayAuthContext`) reads: the write
  # observations (`AuthorshipObservations`), carried by an `mrFileOpen` for
  # writing (`file-reads`) as well as by an `mrFileWrite` (`file-writes`). A
  # current shim publishes those under every interest (`shimRecordWanted`), but
  # one built before that gates them by category, so the fold also requires
  # that the producers were TOLD both categories (`authorshipEvidenceMonitored`).
  # The CLI host adds them whenever a report directory is set (fs_snoop's
  # `toldInterest`), so the fold, like the grade, is the same whatever
  # `--interest` asked for. A capture whose producers were told less folds no
  # report: a peer the tree talked to stays unaccounted for and the capture
  # grades `mcIncomplete`, as with no report directory, rather than trust a
  # report whose author may have gone unrecorded. The test is on the interest
  # the HOST told the producers, never on anything a producer reports, and `{}`
  # (none stated) reads as every category.
  let foldInterest =
    if monitoredInterest != {}: monitoredInterest else: observedInterest
  if reportDir.len > 0 and
      authorshipEvidenceMonitored(normalizeInterest(foldInterest)):
    # ROUND-2 R8 — authenticate reports against what the shim actually observed
    # (run id, connected peers, recorded nonces) so a forged / partial / stale
    # report can no longer suppress the downgrade. See loadBreakawayReports.
    let fold = loadBreakawayReports(reportDir, monitoredStartPids(records),
      breakawayAuthContext(records))
    for rd in fold.reads:
      records.add rd
    trustedPeerPids = fold.trustedPeerPids
  # T0/T3a — downgrade completeness when the merged evidence proves some
  # spawn/exec subtree ran UN-monitored (un-injectable spawn child or a
  # SETEXEC/execve into a hardened image) OR a client talked to an out-of-tree
  # breakaway daemon over a socket (IPC break #1). One synthetic event-loss per
  # piece of evidence forces `mcIncomplete` via the SAME event-loss machinery as
  # the corrupt-fragment path, so the breakaway becomes a conservative re-run
  # rather than a false skip — self-flagged by io-mon, not left solely to the
  # consumer. See
  # unmonitoredSubtreeLossCount.
  # The two records of a Windows spawn become one first; a pending one without
  # its final one is a loss of the same kind (`settleWindowsSpawnRecords`).
  let unsettledSpawns = settleWindowsSpawnRecords(records)
  let subtreeLosses = unmonitoredSubtreeLossDetails(records, trustedPeerPids)
  for loss in unsettledSpawns & subtreeLosses:
    records.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      detail: UnmonitoredSubtreeLossPrefix & loss)
  # ROUND-3 S1 — DOWNGRADE on out-of-tree CONTENT CHANNELS: a POSIX shm object not
  # created in-tree, or a FIFO with no in-tree writer. The producer is outside the
  # monitored tree so the consumed content is an invisible input. One synthetic
  # event-loss per unpaired channel forces `mcIncomplete` via the SAME machinery as
  # the IPC-breakaway downgrade — a conservative re-run. A
  # channel a monitored process itself created+fed is paired and does NOT downgrade
  # (the cardinal-sin guard); an inherited socket/pipe is record-not-downgrade
  # (socket provenance is owned by the IPC-connect machinery). Tree membership: a consume
  # whose PRODUCER is a monitored pid (or a trusted reporting daemon) does not
  # downgrade either, pairing or no pairing — hence `trustedPeerPids` is threaded
  # in, exactly as it is for the subtree check above. See
  # externalContentLossCount.
  let externalContentLosses = externalContentLossCount(records, trustedPeerPids)
  for _ in 0 ..< externalContentLosses:
    records.add MonitorRecord(kind: mrEventLoss,
      observationKind: moEventLoss,
      detail: "out-of-tree content channel consumed (POSIX shm not created " &
        "in-tree, FIFO with no in-tree writer, or an inherited pipe/socket with " &
        "no in-tree create) — the real input is invisible, re-run")
  records.add profileRecords(defaultHooksMonitorProfile(
    when defined(linux): LinuxPreloadSupportedCapabilities
    elif defined(windows): WindowsInterposeSupportedCapabilities
    else: MacosMonitorShimTaxonomyCapabilities))

  # STAMP WHAT THIS CAPTURE WAS ASKED TO RECORD, before the write, so
  # the on-disk depfile and the returned value cannot disagree.
  #
  # The HOST's normalized interest, never the shim's: the host-side filter is
  # already the declared source of truth for "the depfile contains only
  # requested categories" (an older shim that ignores REPRO_MONITOR_INTEREST
  # still yields a correctly filtered result), so the stamp must describe THE
  # RESULT rather than the request. `{}` means the caller said nothing, and is
  # left unstamped so a library caller that never passes it keeps exactly the
  # previous behaviour instead of having `FullInterest` asserted on its behalf.
  # "Unstamped" is a READABLE state rather than an absence the reader has to
  # guess about: it yields `observedInterestStated = false`, which is what
  # distinguishes it from a stamp whose categories the reader cannot name (see
  # `effectiveObservedInterest`).
  #
  # GRADED END TO END, not only from hand-built records:
  # `tests/posix/test_io_mon_cli_interest_stamp.nim` runs the real CLI twice on
  # one command and compares the two depfiles' stamps, and the portable fold test
  # pins the unstamped case through this proc. Deleting this block, or the
  # `!= {}` guard on it, reddens those.
  if observedInterest != {}:
    let interestToken = ";interest=" & interestToTokens(observedInterest)
    for record in records.mitems:
      if record.kind == mrBackendProfile:
        record.detail.add interestToken

  # STAMP HOW MUCH OF WHAT WAS OBSERVED THIS CAPTURE WROTE DOWN, in the
  # same place and before the same write, so the on-disk depfile and the
  # returned value cannot disagree about it either.
  #
  # THE HOST'S SCOPE, never the shim's, for the reason the interest stamp gives
  # one line up: the host-side filter in `fs_snoop` is the declared source of
  # truth for what the depfile contains — an older shim that ignores
  # REPRO_MONITOR_EVIDENCE still yields a correctly filtered result — so the
  # stamp must describe THE RESULT rather than the request.
  #
  # ONLY A NARROWING IS STATED. `esFull` is left unstamped because "not stated"
  # has always meant exactly `esFull` (see `effectiveObservedEvidenceScope`), so
  # stamping it would say nothing new while changing the profile-detail bytes of
  # every capture that exists — and the depfile is byte-reproducible on purpose.
  # `esUnrecognized` is not a scope this build can be asked for and has no
  # spelling (`evidenceScopeToken` returns ""), so the guard excludes it too
  # rather than writing an empty `evidence=` that would read back as unevaluable.
  #
  # THE GUARD TESTS THE VALUE WHILE THE HAZARD IS THE TOKEN'S EMPTINESS, and
  # those are the SAME statement rather than an approximation of one, because
  # `types.nim` makes them so: `evidenceScopeToken` is an exhaustive `case` and
  # the `static:` block below `parseEvidenceScopeToken` requires every arm but
  # `esUnrecognized`'s to be a token that ROUND-TRIPS THROUGH THE WIRE — not
  # merely a non-empty one. That distinction was MEASURED here: `writes;only`
  # is non-empty and round-trips in memory, and it still arrived at this line
  # and wrote a stamp the decoder reads back as `esUnrecognized` named `writes`.
  # A future member the codec cannot spell is therefore a COMPILE error and can
  # never arrive here — which is the only reason this guard may go on naming
  # values.
  #
  # BE PRECISE ABOUT THE ALTERNATIVE, because the obvious summary of it is
  # false in one direction. WITHOUT that coupling, testing the token instead was
  # MEASURED to be strictly worse: the stamp is silently omitted, the capture
  # reads as NOT STATED, `effectiveObservedEvidenceScope` defines that as
  # `esFull`, and a full-evidence consumer then ACCEPTS a narrowed capture —
  # this milestone's own cardinal defect shape, so there was no safe default
  # here at all. WITH it the two spellings are provably equivalent (empty token
  # ⟺ `esUnrecognized`), and substituting one for the other reddens nothing —
  # also measured. The equivalence is the fix; neither spelling of this line is
  # load-bearing by itself, and a reader who changes it should change the
  # `static:` block's mind first.
  #
  # GRADED END TO END: `tests/posix/test_io_mon_cli_evidence_scope.nim` runs the
  # real CLI twice on one command and compares the two depfiles' stamps against
  # what was asked for on the command line. Deleting this block reddens it.
  if observedEvidenceScope != esFull and observedEvidenceScope != esUnrecognized:
    let evidenceToken = ";evidence=" & evidenceScopeToken(observedEvidenceScope)
    for record in records.mitems:
      if record.kind == mrBackendProfile:
        record.detail.add evidenceToken

  writeCanonicalInPlace(outputPath, records)
  depFileFromOwnedRecords(move(records))
