when not defined(macosx):
  {.error: "repro_monitor_shim/macos_interpose is macOS-only".}

# The shim is loaded into processes whose threads it does not own, and Nim's
# default allocator owns one heap per thread: a cell freed on a thread other
# than its allocator's is handed back through a pointer into the OWNING
# thread's TLS, which the loader discards when that thread exits. Measured as
# a 0xC0000005 in `addToSharedFreeList` on .NET's finalizer thread -- see
# scripts/build_shim.sh. Only the library build is held to this: a test that
# imports the module into a console binary runs on threads Nim created.
when appType == "lib" and not defined(useMalloc):
  {.error: "the io-mon shim must be built with -d:useMalloc; " &
    "scripts/build_shim.sh sets it, and says why".}

# The shim's private heap (macos_private_heap.c): `-d:useMalloc`'s calls,
# and every other allocation the shim's C makes, are renamed to it by
# macos_interpose.nim.cfg, so no hook allocates from libmalloc, whose locks a
# signal handler's interrupted thread may hold. The object is named after a
# hash of its sources, so a C-only edit always rebuilds it (a plain
# `{.compile.}` trusts the object's newer mtime; see io_mon/macos_tree_guard).
import std/hashes
const MacosPrivateHeapCHash = $cast[uint](hash(
  staticRead("macos_private_heap.c") & staticRead("private_heap_core.h")))
{.compile: ("macos_private_heap.c",
            "macos_private_heap_" & MacosPrivateHeapCHash & ".o").}

import std/[locks, os, sets, strutils, tables]
from io_mon/paths import extendedPath

import io_mon/hooks/macos_interpose_runtime
import stackable_hooks/platform/macos_bodypatch
import io_mon/types
import io_mon/writer
import io_mon/tree_ledger
import io_mon/posix_connect
import io_mon/blessed_daemon
from std/options import isSome, get
from std/posix import Stat, lstat, S_ISSOCK, getuid, Uid, Gid, realpath

{.emit: """
#include <copyfile.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pthread/introspection.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/xattr.h>
#include <time.h>
#include <mach/mach_time.h>
#include <unistd.h>

/*
 * ROUND-5 P2 — SecRandomCopyBytes (Security.framework) and CCRandomGenerateBytes
 * (libcommonCrypto) are framework entropy APIs. We forward-declare them
 * `weak_import` so the __DATA,__interpose tuple that references their address
 * LINKS without adding a hard `-framework Security` / CommonCrypto dependency to
 * the shim's own closure (which we must not grow). At load, dyld fixes up the
 * `(const void *)Sec…/CC…` interpose replacee: if the monitored program imports
 * the symbol (the only case where interposing it matters) it resolves to the
 * genuine framework address and the tuple fires; if the program does NOT link the
 * framework the reference is NULL and dyld silently interposes nothing — exactly
 * the desired "only fires for programs that use it" behaviour. The forward path
 * still resolves the real entry via the shim-skipping image walk (see the runtime
 * forwarders), never by name, to avoid re-entering our own interpose binding.
 */
extern int SecRandomCopyBytes(const void *rnd, size_t count, void *bytes)
  __attribute__((weak_import));
extern int CCRandomGenerateBytes(void *bytes, size_t count)
  __attribute__((weak_import));

static int repro_monitor_get_errno(void) {
  return errno;
}

static void repro_monitor_set_errno(int value) {
  errno = value;
}

/*
 * ROUND-5 B — a PURE-C mirror of "does this fd have an in-tree open record"
 * (the Nim `fdPaths` table's membership). The mmap thunk (`repro_wrap_mmap`)
 * consults it to keep a MAP_PRIVATE file mapping of an IN-TREE-opened fd OUT of the
 * Nim runtime: entering a Nim proc for such a mapping re-triggers the deterministic
 * rustc/clang dyld-TLV mmap crash (a rustc worker maps its own in-tree-opened rlibs
 * MAP_PRIVATE from a context where the `inMmapHook` threadvar first-touch mallocs —
 * verified: routing fd>=0 MAP_PRIVATE maps into Nim SIGSEGVs rustc 8/8). Only an
 * OUT-OF-TREE fd (inherited across exec / passed via SCM_RIGHTS, never opened
 * through the hooked open) is ABSENT from this table, and ONLY those private
 * mappings enter the Nim hook to be F_GETPATH-recovered and recorded (the Break-B
 * fix). Those are the program's own explicit `mmap()` calls in a benign context,
 * never a libmalloc-reentrant one, so entering Nim there is crash-safe.
 *
 * A fixed byte array indexed by fd: mark/clear/has are lock-free plain stores/loads
 * — no malloc, no threadvar, no lock — so they are safe to call from the mmap thunk
 * and cheap on the open/close hot path. The Nim `updateFdPath`/`removeFdPath`/
 * `copyFdPath` procs (the SOLE mutators of `fdPaths`) mirror every membership change
 * here, so the table is complete for in-tree fds. An fd at/above the cap is reported
 * PRESENT (skip) so a pathological fd count can never route a map into Nim and
 * re-crash — the fail-safe direction is "don't enter Nim," at worst missing a
 * Break-B capture for an absurdly high fd number.
 */
#define REPRO_INTREE_FD_CAP 65536
static volatile unsigned char repro_intree_fd_table[REPRO_INTREE_FD_CAP];
void repro_intree_fd_mark(int fd) {
  if (fd >= 0 && fd < REPRO_INTREE_FD_CAP) repro_intree_fd_table[fd] = 1;
}
void repro_intree_fd_clear(int fd) {
  if (fd >= 0 && fd < REPRO_INTREE_FD_CAP) repro_intree_fd_table[fd] = 0;
}
static int repro_intree_fd_has(int fd) {
  if (fd < 0) return 0;
  if (fd >= REPRO_INTREE_FD_CAP) return 1;
  return repro_intree_fd_table[fd];
}

/*
 * PURE-C mprotect/munmap range gate for file-backed MAP_SHARED
 * mappings. The common mprotect path is crash-sensitive for the same reason as
 * mmap: libmalloc/dyld use it internally, and entering Nim there can first-touch a
 * dyld TLV and re-enter malloc. So the mprotect thunk forwards first, then checks
 * this fixed table with plain integer loads only. It calls Nim only when a
 * successful PROT_WRITE protection range intersects a tracked MAP_SHARED file map.
 *
 * The table intentionally stores only address ranges, not paths. Nim owns the
 * stable-path table and emits records after the C gate proves the call is relevant.
 * If the table is full we fail closed (no C entry, no later mprotect attribution)
 * rather than risk false stable write evidence.
 */
#define REPRO_SHARED_MMAP_CAP 4096
typedef struct {
  uintptr_t start;
  uintptr_t end;
} repro_shared_mmap_range;
static volatile repro_shared_mmap_range repro_shared_mmap_table[REPRO_SHARED_MMAP_CAP];

static int repro_range_valid(uintptr_t start, uintptr_t end) {
  return start != 0 && end > start;
}

static int repro_range_intersects(uintptr_t a0, uintptr_t a1,
                                  uintptr_t b0, uintptr_t b1) {
  return repro_range_valid(a0, a1) && repro_range_valid(b0, b1) &&
         a0 < b1 && b0 < a1;
}

static int repro_range_from_addr_len(void *addr, size_t len,
                                     uintptr_t *start, uintptr_t *end) {
  uintptr_t s = (uintptr_t)addr;
  uintptr_t e = s + (uintptr_t)len;
  if (len == 0 || e <= s) return 0;
  *start = s;
  *end = e;
  return 1;
}

int repro_shared_mmap_add(void *addr, size_t len) {
  uintptr_t start, end;
  if (!repro_range_from_addr_len(addr, len, &start, &end)) return 0;
  for (int i = 0; i < REPRO_SHARED_MMAP_CAP; i++) {
    uintptr_t s = repro_shared_mmap_table[i].start;
    uintptr_t e = repro_shared_mmap_table[i].end;
    if (s == start && e == end) return 1;
  }
  for (int i = 0; i < REPRO_SHARED_MMAP_CAP; i++) {
    if (repro_shared_mmap_table[i].start == 0) {
      repro_shared_mmap_table[i].end = end;
      repro_shared_mmap_table[i].start = start;
      return 1;
    }
  }
  return 0;
}

int repro_shared_mmap_overlaps(void *addr, size_t len) {
  uintptr_t start, end;
  if (!repro_range_from_addr_len(addr, len, &start, &end)) return 0;
  for (int i = 0; i < REPRO_SHARED_MMAP_CAP; i++) {
    uintptr_t s = repro_shared_mmap_table[i].start;
    uintptr_t e = repro_shared_mmap_table[i].end;
    if (repro_range_intersects(start, end, s, e)) return 1;
  }
  return 0;
}

void repro_shared_mmap_remove_overlaps(void *addr, size_t len) {
  uintptr_t start, end;
  if (!repro_range_from_addr_len(addr, len, &start, &end)) return;
  for (int i = 0; i < REPRO_SHARED_MMAP_CAP; i++) {
    uintptr_t s = repro_shared_mmap_table[i].start;
    uintptr_t e = repro_shared_mmap_table[i].end;
    if (repro_range_intersects(start, end, s, e)) {
      repro_shared_mmap_table[i].start = 0;
      repro_shared_mmap_table[i].end = 0;
    }
  }
}
""".}

const
  OAccMode = 0x0003.cint
  OWrOnly = 0x0001.cint
  ORdWr = 0x0002.cint
  OCreat = 0x0200.cint
  OTrunc = 0x0400.cint
  OAppend = 0x0008.cint
  # Darwin address-family + errno constants used by the IPC-connect hook (T3a).
  # AF_UNIX=1, AF_INET=2, AF_INET6=30, EINPROGRESS=36 on macOS/arm64 (stable
  # ABI values in <sys/socket.h> / <sys/errno.h>); inlined here so the Nim hook
  # need not pull the headers into its own scope.
  AfUnix = 1.cint
  AfInet = 2.cint
  AfInet6 = 30.cint
  EInProgress = 36.cint
  EIntr = 4.cint
  # ROUND-2 R4 — `fstatat`'s AT_FDCWD sentinel (<fcntl.h>, -2 on Darwin). The
  # fstatat canonicalisation is applied only for ABSOLUTE paths or AT_FDCWD, since
  # realpath resolves a relative path against the CWD, not an arbitrary `dirfd`.
  AtFdCwd = -2.cint
  # ROUND-3 S2d — fcntl(2) fd-duplication commands (<fcntl.h>, stable Darwin ABI:
  # F_DUPFD=0, F_DUPFD_CLOEXEC=67). Both return a NEW fd that refers to the SAME
  # open file as the source fd (so a read/write via it must be attributed to the
  # source's path). Every OTHER fcntl command is passed through untouched.
  FDupFd = 0.cint
  FDupFdCloexec = 67.cint
  # ROUND-2 R4 — cap on the canonical-path memo; cleared wholesale when exceeded
  # (a crude but O(1)-amortised, memory-bounded eviction — the working set of a
  # build's probed inputs is far below this).
  CanonicalCacheCap = 8192
  # ROUND-2 R-D — cap on the per-process observed-input dedup set
  # (`seenObservedInputs`). getenv/clock_gettime are HOT; the dedup records each
  # DISTINCT key once, so the set's working size is tiny (a few dozen env-var
  # names + a handful of sysctl/clock sources). Cleared wholesale when exceeded —
  # the same O(1)-amortised, memory-bounded eviction as CanonicalCacheCap.
  ObservedInputCacheCap = 8192
  # ROUND-2 R9 — mmap classification constants (<sys/mman.h>, stable Darwin ABI).
  # A MAP_SHARED|PROT_WRITE FILE mapping changes the file's CONTENT with NO
  # write(2) syscall (ld64 writes its output executable this way; r2_mmap probeC),
  # so the open alone does not convey the write. PROT_READ/MAP_PRIVATE/MAP_ANON
  # mappings are NOT recorded (a read mapping is already covered by the open; a
  # private/anon mapping never reaches the backing file).
  ProtRead = 0x01.cint
  ProtWrite = 0x02.cint
  # PROT_EXEC (<sys/mman.h>) — dyld maps a dylib's __TEXT and a JIT maps its code
  # buffer with PROT_EXEC. A ROUND-5 B file-read capture skips these: a code
  # mapping is never a plain data input, and dependent-dylib loads are already the
  # T3b `_dyld` add-image library-load capture's job (avoid a per-image flood).
  ProtExec = 0x04.cint
  MapShared = 0x0001.cint
  MapAnon = 0x1000.cint

  # ROUND-4 S1' — SYSTEM POSIX shm objects the OS/libsystem maps on essentially
  # every process. These are NOT build inputs — a build's output never depends on
  # the notification-center contents — so recording them as out-of-tree content
  # channels would DOWNGRADE EVERY cc/clang/tool run (the cardinal sin).
  #
  # THE ROUND-4 S1' RE-BREAK (research/adversarial-2026-06-round4/r4_residual):
  # round-3 exempted any shm whose name STARTS WITH `apple.shm.` / `com.apple.`.
  # That is the SAME "exempt-by-name (prefix)" weakness that fell for the S0
  # com.apple.* allowlist — an out-of-tree producer simply names its object
  # `apple.shm.evil`, a monitored consumer mmaps+reads it, and the prefix carve-out
  # exempts it → a false `mcComplete` with the secret input absent.
  #
  # THE FIX (apply the pair/verify lesson — EXACT, not prefix): we drop the prefix
  # carve-out and exempt ONLY the EXACT, attacker-unforgeable WHOLE NAMES of the
  # genuine system shm objects (the whole-name analog of S0's whole-token SIP
  # check). The pairing in `externalContentLossCount` already keeps a self-produced
  # shm (in-tree create+consume) `mcComplete`; the exact allowlist is needed ONLY
  # for the system objects that have NO in-tree create (libsystem attaches them).
  #
  # ENUMERATION (empirical, macOS 26, 2026-06-30 through 2026-07-04):
  # libnotify reaches `apple.shm.notification_center`; CFPreferences/cfprefsd
  # reaches `apple.cfprefs.daemonv1` plus per-user `apple.cfprefs.<uid>v1`;
  # `com.apple.AppleDatabaseChanged` is the other documented CFPreferences
  # change-notification object. These are OS preference/notification channels, not
  # build inputs. A leading '/' is stripped before the match.
  #
  # RESIDUAL (documented, fail-safe direction differs from round-3): an attacker
  # who could make a monitored build read BUILD CONTENT specifically through the
  # genuine `apple.shm.notification_center` object would still bypass — but that is
  # a far narrower, more contrived residual than the prefix carve-out (it must hit
  # the EXACT real system name AND the consumer must read it as a build input), the
  # whole-name analog of S0's "an attacker registers a real SIP-declared name"
  # residual. The structural endgame remains the EndpointSecurity backend (T3c).
  SystemShmExactNames = [
    "apple.cfprefs.daemonv1",
    "apple.shm.notification_center",
    "com.apple.AppleDatabaseChanged"]
  # ROUND-3 S1a — the macOS resource-fork access path. A read of
  # `<file>/..namedfork/rsrc` (FILE_FLAGS_OFFSET) opens the file's resource fork
  # (the com.apple.ResourceFork extended attribute) under a NON-CANONICAL path
  # whose fd carries the FORK's inode, so the dependency would be attributed to an
  # opaque fork path rather than the underlying file. We normalise it to the base
  # `<file>` (research/adversarial-2026-06-round3/r3_xattr/rsrc_read.c).
  ResourceForkSuffix = "/..namedfork/rsrc"

  # ROUND-3 S0 — Mach/XPC service-name discrimination (close the round-2 R-C
  # `com.apple.*` prefix-filter break, see machServiceRecordable). Every Apple
  # service name begins with this prefix.
  AppleServicePrefix = "com.apple."
  # SIP-protected launchd plist directories. System Integrity Protection forbids
  # ANY process (even root) from creating or modifying files here, so the set of
  # `com.apple.*` MachServices DECLARED by these Apple-signed plists is an
  # ATTACKER-UNFORGEABLE allowlist of genuine system services. The round-3 S0
  # finding (research/adversarial-2026-06-round3/r3_residual): the round-2 blunt
  # `com.apple.*` name-prefix exemption let ANY unsigned process
  # `bootstrap_register` an UNUSED `com.apple.<custom>` name and serve a monitored
  # client a delegated file read with NO downgrade (verified: bootstrap_register
  # of an arbitrary com.apple.* name succeeds from an unsigned binary). We now
  # exempt a `com.apple.*` lookup ONLY when its name is declared in these
  # SIP-protected plists — a real system service the attacker cannot impersonate.
  SipLaunchdDirs = [
    "/System/Library/LaunchDaemons",
    "/System/Library/LaunchAgents"]
  # Cap on the per-process Mach-service decision memo; cleared wholesale when
  # exceeded (the same O(1)-amortised, memory-bounded eviction as the other caps).
  # The working set is tiny: a build's DIRECT com.apple.* lookups are rare (the
  # pervasive system lookups are libsystem-INTERNAL and never reach this
  # interpose-only hook), so this is essentially never hit.
  MachServiceCacheCap = 4096

type
  SharedMmapRange = object
    start, finish: uint
    path: string
    mprotectWriteEmitted: bool

var
  initialized = false
  locksReady = false
  globalEnvp: ptr cstring = nil
  initLockVar: Lock
  recordLock: Lock
  fdLock: Lock
  dirLock: Lock
  mmapLock: Lock
  # ROUND-2 R4 — a bounded per-process realpath MEMO for the path-probe-family
  # canonicalisation. Maps a raw probe path → its realpath (the empty string when
  # realpath failed). Bounds the cost of canonicalising successful stat/lstat/
  # access probes: a repeated probe of the same file (ubiquitous in builds — make
  # re-stats the same inputs many times) is then O(1) instead of paying realpath
  # (a per-component lstat chain) every time. See `canonicalPathFor`.
  canonicalLock: Lock
  canonicalCache = initTable[string, string]()
  # ROUND-2 R-D (break R10) — per-process DEDUP set for the observed non-file
  # determinism inputs (env-var / sysctl / uname names, entropy sources, time
  # sources). getenv is HOT (a build re-reads PATH/HOME/etc thousands of times),
  # so the recorder records each DISTINCT key once and bails on a repeat — bounding
  # the perf. Keys are category-prefixed ("env:NAME", "sysctl:NAME", "nd:SOURCE",
  # "time:SOURCE") so one structure dedupes all four categories. Guarded by
  # `observedLock`; cleared wholesale at ObservedInputCacheCap.
  observedLock: Lock
  seenObservedInputs = initHashSet[string]()
  # ROUND-3 S0 — guards the lazily-built SIP-declared Apple-service set and the
  # per-name decision memo used by machServiceRecordable / isDeclaredAppleService.
  machServiceLock: Lock
  # The concatenated raw bytes of every SIP-protected launchd plist (binary or
  # XML), built ONCE lazily on the first DIRECT `com.apple.*` lookup that reaches
  # the interpose hook (normal builds make none, so this stays empty and costs
  # nothing). A service name present as a whole token in these bytes is a genuine,
  # SIP-declared Apple system service. See buildAppleServiceBlob.
  appleServiceBlobBuilt = false
  appleServiceBlob: string = ""
  # Per-name decision memo (name → "is a genuine SIP-declared Apple service"),
  # bounded by MachServiceCacheCap.
  appleServiceDecision = initTable[string, bool]()
  # ROUND-4 S0' — xpc_connection_t pointer → the SIP-declared `com.apple.*` service
  # name it was created for and EXEMPTED at create time. Populated ONLY for an
  # exempted com.apple.* XPC connection (a normal build creates none, so this stays
  # empty and costs nothing). The S0' XPC reply hook consults it: when the
  # monitored program's OWN synchronous reply reveals the peer is AUTHORITATIVELY
  # non-platform (an attacker-owned `com.apple.*` responder), the create-time
  # exemption was wrong, so the connection is recorded + downgrades. Guarded by
  # `machServiceLock`; cleared wholesale at MachServiceCacheCap (a pointer may be
  # reused after xpc release — a stale entry only risks re-recording an already
  # paired-down breakaway, never a false skip). See repro_hook_xpc_*.
  pendingAppleXpc = initTable[uint, string]()
  fragmentDir: string
  # The consumer's event-interest set (REPRO_MONITOR_INTEREST), set once at init
  # and only read in `emitRecord` thereafter. `FullInterest` by default so a shim
  # never told an interest captures everything. See
  # docs/contributors/event-interest-filter.md.
  gInterest: set[EventCategory] = FullInterest
  nextProcessSeq: uint64 = 0
  fdPaths = initTable[cint, string]()
  dirPaths = initTable[uint, string]()
  # ROUND-4 RW2 (break D1) — per-DIR* enumerated-directory metadata, captured ONCE
  # at opendir (a ` mtime=<n> size=<n>` token string) and reused on every readdir
  # record for that DIR*. This is the cardinal-sin guard for D1: the dir stat fires
  # ONCE PER ENUMERATION (at opendir), NOT per readdir() return, so a 10k-entry
  # directory pays one fstat, not ten thousand. The dir's mtime BUMPS on any
  # add/remove, so a net-zero swap (remove b.c, add x.c — same entry count) changes
  # the recorded directory dependency that the bare per-readdir count signal hid
  # (research/adversarial-2026-06-round4/r4_dir/glob_probe.c). Guarded by `dirLock`
  # (same critical section as dirPaths — all DIR*-keyed shim state).
  dirMeta = initTable[uint, string]()
  # ROUND-3 S1b — fds returned by shm_open, mapped to their shm object name. Lets
  # recordMmap record a CONTENT READ for a read-only MAP_SHARED mapping of an
  # shm-backed fd (a plain memory load, no read(2)). Guarded by `fdLock` (same
  # critical sections as fdPaths/the empty-fd set — all fd-keyed shim state).
  shmFds = initTable[cint, string]()
  # ROUND-3 S1c — fds whose EMPTY-PATH read has already been classified as an
  # out-of-tree opaque source (socket / pipe). Once flagged we emit the downgrade
  # signal ONCE and then skip the fstat/F_GETPATH on every subsequent read of that
  # fd — keeping the hot read path a single set lookup. A regular-file empty-path
  # fd is instead given its resolved path via updateFdPath, so it naturally takes
  # the fast (non-empty) path thereafter. Guarded by `fdLock`.
  classifiedEmptyFds = initHashSet[cint]()
  # Nim side of the C-gated file-backed MAP_SHARED range table. The
  # C table decides whether mprotect/munmap may enter Nim; this table carries the
  # stable path and the per-mapping "promotion write already emitted" bit.
  sharedMmaps: seq[SharedMmapRange] = @[]
  # The OS thread id of the thread that ran the dyld constructor (the "main"
  # thread). Captured once at init. The fragment writer batches a thread's
  # records into a per-thread buffer that is otherwise flushed only on overflow /
  # 100 ms age / explicit flush; the dyld process-exit destructor flushes ONLY
  # the main thread's batch. A WORKER thread (pthread_create'd by the monitored
  # program) that emits a few records and then exits BEFORE process teardown
  # would lose its buffered tail — and crucially we CANNOT flush it from a
  # pthread-key thread-exit destructor, because macOS tears down a non-Nim
  # thread's Nim runtime TLS before pthread destructors run, so any Nim call from
  # there faults. We therefore flush and close a worker thread's slot SYNCHRONOUSLY on
  # every emit (see emitRecord): the main thread keeps the batching win (the
  # millions of single-threaded configure probes the optimization targeted),
  # while worker threads trade batching for capture of their reads and writes without
  # retaining descriptors or registry pointers after they exit. This closes the threaded-write
  # capture gap without a teardown-time Nim call.
  mainThreadId: uint64 = 0
  # Set only in a fork child, by the atfork child handler, when a thread of the
  # parent held one of the table locks below at the fork instant (see
  # `repro_macos_atfork_child`). That thread does not exist in the child, so the
  # lock stays held forever and the table it guards may be half-updated: every
  # hook then forwards without touching shim tables until exec replaces the image.
  # Process-wide rather than per-thread because the suspect tables are, and it
  # is written only in the child, which has one thread when it is written.
  forkChildBypass = false
  # Whether this bypassed fork child already reported the evidence it skipped
  # (`reportForkChildSkippedEvidence`): once per process is enough to grade the
  # capture incomplete.
  forkChildLossReported = false
  # The file THIS image runs (`ct_macos_self_image_path`, read once at init;
  # empty when it could not be read). The `path` of every `mrProcessStart`
  # this image emits, its fork children's included. See `recordProcessStart`.
  selfImagePath: string
  selfImagePathRead = false
  # ROUND-2 R8 — this invocation's RUN ID, read once from REPRO_MONITOR_SESSION at
  # init. Stamped (as a `run=` token) onto every process-start and IPC-connect
  # record so the merge can scope trusted-daemon breakaway reports to THIS run and
  # reject stale / cross-run reports. Empty when the launcher set no session.
  runId: string = ""

var disabled {.threadvar.}: int
  ## Global shim-mute depth (suppresses ALL recording while > 0; emitRecord bails).
var inMmapHook {.threadvar.}: int
  ## ROUND-2 R9 — mmap-hook re-entrancy depth. The mmap recording path allocates
  ## (and malloc mmaps), which would re-enter the hook; while > 0 a nested mmap
  ## takes the plain forward without recording. Separate from `disabled` because
  ## the OUTER call must still record (emitRecord bails on disabled>0). See
  ## repro_hook_mmap.
var shimLockDepth {.threadvar.}: int
  ## How many shim table locks this thread holds right now (`shimAcquire`).
  ## A hook entered while it is above zero is a SAME-THREAD re-entry: a signal
  ## handler that interrupted the shim inside a critical section and called an
  ## interposed function (bash's SIGCHLD handler calls `waitpid`, and another
  ## interposer's `waitpid` calls `write`). Every shim lock is non-recursive,
  ## so such a hook must not take one: it forwards to the real call (see
  ## `shouldBypass` / `bypassEvidence`). The locked sections only update
  ## tables and call nothing interposed, so nothing else enters a hook while a
  ## shim lock is held.
var shimReentrySkipped {.threadvar.}: bool
  ## Set when a re-entered hook forwarded without recording or without
  ## updating a shim table. Reported as one event-loss once this thread holds
  ## no shim lock again (`shimRelease`), so the capture is graded incomplete
  ## rather than silently missing what the handler did.

var inProcessSeq {.threadvar.}: bool
  ## True while this thread holds `recordLock` (it is taken only by
  ## `processSeq`). Emitting a record takes it, so a report made from a
  ## re-entered hook (`reportPendingReentry`) must not be made while it is set.
var reentryUnreported: int
  ## Process-wide: how many threads have a re-entry skip not yet reported. A
  ## thread's own report clears its share. The last-chance report at the end
  ## of the image (`reportPendingReentry`) uses it for a thread that can no
  ## longer report itself: one whose handler left a critical section by
  ## `siglongjmp`, so its lock count never returns to zero.
var reentryLastChanceDone: bool
  ## The process-wide last-chance report was made (at most once).

const ReentrySkippedDetail* =
  "macos hook re-entered under a shim lock skipped evidence"
  ## The event-loss detail of `reportReentrySkippedEvidence`. With signals
  ## held during the shim's work (`holdAsyncSignals`) only a synchronous
  ## fault signal raised inside that work can still produce it.
const AbandonedForwardDetail* =
  "macos hook abandoned after its call and before its record"
  ## The event-loss detail of `reportAbandonedForwards`.
const AbandonedShimWorkDetail* =
  "macos shim work abandoned by a jump out of a fault-signal handler"
  ## The event-loss detail of a jump that leaves the shim's own work
  ## (`repro_hook_abandoning_exit`).

# --- Signals are held while the shim works on a thread ----------------------
#
# A signal handler must never run while this thread is inside the shim's own
# work: holding a shim lock (the handler's hook would wait on it forever, or
# leave it held if the handler `siglongjmp`s), inside a muted region (the
# handler's hooks would forward without recording, silently), or between a
# hook's forwarded call and its record (a handler that `siglongjmp`s would
# discard the record). So the shim blocks every asynchronous signal for the
# length of that work and restores the thread's own mask when it ends; a
# signal that arrives meanwhile stays pending and is delivered the moment the
# mask is restored, outside the shim, where the handler's calls are hooked
# and recorded like any others.
#
# The forwarded call itself runs with the program's own mask (`forward`), so
# a call that blocks (a `read` on a pipe, a `waitpid`) is interrupted by a
# signal exactly as it would be unmonitored. That leaves one window: after
# the call has returned and before the hook records it. A handler run there
# that does not return (it `siglongjmp`s, execs, `_exit`s, or ends the
# thread) abandons the record; `pendingForwards` counts the calls in that
# state, and `reportAbandonedForwards` reports them as an event loss.
#
# Synchronous signals (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS,
# SIGEMT) are never held: a fault raised while its signal is blocked is not
# delivered, and the faulting instruction runs again forever (measured on
# macOS 26.5.1 with SIGSEGV). SIGABRT is held: no fault raises it, and
# abort(3) unblocks it before raising it.
#
# Costs: one `pthread_sigmask` pair (about 0.2 us on an M-series host) per
# outermost section, muted region or recorded hook.

proc c_hold_async_signals(saved: ptr uint32)
  {.importc: "repro_macos_hold_async_signals", cdecl, raises: [].}
proc c_restore_signal_mask(saved: ptr uint32)
  {.importc: "repro_macos_restore_signal_mask", cdecl, raises: [].}
proc c_set_program_mask(saved: ptr uint32)
  {.importc: "repro_macos_set_program_mask", cdecl, raises: [].}

var sigHoldDepth {.threadvar.}: int
  ## How many holds this thread has open (`holdAsyncSignals`); the signals
  ## are blocked while it is above zero.
var sigHoldSaved {.threadvar.}: uint32
  ## The thread's own mask from before the outermost hold (`sigset_t` is 32
  ## bits on Darwin), restored when the last hold ends.
var hookHolds {.threadvar.}: int
  ## Holds taken by `forward` after a forwarded call, still open.
var hookHoldBase {.threadvar.}: int
  ## `hookHolds` when the innermost `hookScope` began: the holds above it
  ## belong to that hook and end with it.
var internalMuteDepth {.threadvar.}: int
  ## The part of `disabled` this thread's own muted regions hold
  ## (`muteBegin`). Nothing else raises `disabled` today: the shim exports no
  ## entry that turns recording off ("NO ENTRY POINT TURNS RECORDING OFF").
var pendingForwards {.threadvar.}: int
  ## Forwarded calls on this thread that have taken effect (or may have)
  ## and whose record is still to be made. Above zero only while a hook is
  ## between its call and its record, or nested inside such a call.

proc holdAsyncSignals() {.inline, raises: [].} =
  ## Open a hold: block every asynchronous signal on this thread until the
  ## matching `releaseAsyncSignals`. Nests; only the outermost one touches
  ## the mask.
  if sigHoldDepth == 0:
    c_hold_async_signals(addr sigHoldSaved)
  inc sigHoldDepth

proc releaseAsyncSignals() {.inline, raises: [].} =
  ## Close a hold. The last one restores the thread's own mask, and a signal
  ## that arrived meanwhile is delivered at that instant.
  dec sigHoldDepth
  if sigHoldDepth == 0:
    c_restore_signal_mask(addr sigHoldSaved)

template muteBegin() =
  ## Start an internal muted region: hooks the shim's own calls reach forward
  ## without recording. Signals are held first, so no handler runs muted.
  holdAsyncSignals()
  inc disabled
  inc internalMuteDepth

template muteEnd() =
  dec internalMuteDepth
  dec disabled
  releaseAsyncSignals()

proc reportReentrySkippedEvidence() {.raises: [].}

proc markReentrySkipped() {.inline, raises: [].} =
  ## A re-entered hook forwarded without its work: remember to report it.
  if not shimReentrySkipped:
    shimReentrySkipped = true
    atomicInc(reentryUnreported)

template shimAcquire(lock: var Lock) =
  ## Take a shim table lock. Asynchronous signals are held first, so no
  ## handler runs on this thread while it waits for or holds the lock. The
  ## count is a second guard, for a synchronous fault signal raised inside
  ## the section: a hook its handler reaches forwards instead of taking the
  ## lock again.
  holdAsyncSignals()
  inc shimLockDepth
  acquire(lock)

template shimRelease(lock: var Lock) =
  ## Give back a shim table lock taken with `shimAcquire`; the signals held
  ## for it are let in once this thread's last hold ends. When it was the
  ## last lock and a re-entered hook skipped work meanwhile, report that now:
  ## this thread can record again.
  release(lock)
  dec shimLockDepth
  releaseAsyncSignals()
  if shimLockDepth == 0 and shimReentrySkipped:
    reportReentrySkippedEvidence()

when defined(ioMonShimReentryTest):
  proc c_raise(sig: cint): cint {.importc: "raise", header: "<signal.h>",
    raises: [].}
  var reentryTestSite: cint = 0
  var reentryTestSignal: cint = 0

  proc repro_test_raise_at_shim_site(site, signo: cint): cint
      {.exportc, cdecl, dynlib, raises: [].} =
    ## Test-only (`-d:ioMonShimReentryTest`): on the next pass through `site`
    ## raise `signo` on the calling thread, as a signal arriving at that
    ## instant would. Once. The sites: 1 `pathForFd` (holding `fdLock`; a
    ## read or write hook naming its descriptor), 2 `removeFdPath` (holding
    ## `fdLock`; the close hook), 3 `processSeq` (holding `recordLock`; every
    ## record), 4 the muted realpath of `canonicalPathFor`, 5 the instant a
    ## hook's forwarded call has returned, before the hook records it, 6 the
    ## opendir hook's muted region, just before its forwarded call. 1 on
    ## success, 0 for an unknown site.
    if site notin [1.cint, 2, 3, 4, 5, 6]:
      return 0
    reentryTestSignal = signo
    reentryTestSite = site
    1

  template reentryTestPoint(site: cint) =
    if reentryTestSignal != 0 and reentryTestSite == site:
      let signo = reentryTestSignal
      reentryTestSignal = 0
      discard c_raise(signo)
else:
  template reentryTestPoint(site: cint) = discard

proc reportAbandonedForwards() {.raises: [].}

template hookScope() =
  ## The first statement of a hook after its bypass gate: the holds the
  ## hook's `forward`s take end when the hook returns, by any path.
  let ioMonOuterHoldBase = hookHoldBase
  hookHoldBase = hookHolds
  defer:
    while hookHolds > hookHoldBase:
      dec hookHolds
      releaseAsyncSignals()
    hookHoldBase = ioMonOuterHoldBase

template withProgramMask(call: untyped): untyped =
  ## Run an exec or a spawn with the program's own signal mask even if this
  ## thread has a hold open: the new image inherits the calling thread's
  ## mask, and must never start with the shim's hold. Normally no hold is
  ## open there (`forwardCall` has just ended this hook's), so this is one
  ## comparison. Only for those calls: any other call made inside a hold
  ## (a muted region's forward) must stay held, or a handler could run
  ## muted. Inside a fault-signal handler the program's mask is the thread's
  ## current mask without the bits the shim's hold added
  ## (`repro_macos_set_program_mask`), so the faulting signal stays blocked
  ## for the new image as it would unmonitored; an asynchronous signal the
  ## handler's `sa_mask` added cannot be told from the hold, and is let in.
  block:
    let ioMonHeld = sigHoldDepth > 0
    if ioMonHeld:
      c_set_program_mask(addr sigHoldSaved)
    when typeof(call) is void:
      call
      if ioMonHeld:
        var ioMonUnused: uint32
        c_hold_async_signals(addr ioMonUnused)
    else:
      let ioMonResult = call
      if ioMonHeld:
        var ioMonUnused: uint32
        c_hold_async_signals(addr ioMonUnused)
      ioMonResult

template forwardReturned(pending: bool) =
  ## The forwarded call has returned: hold the signals for the hook's record.
  reentryTestPoint(5)
  holdAsyncSignals()
  inc hookHolds
  if pending and pendingForwards > 0:
    dec pendingForwards

template forwardCall(pending: bool; call: untyped): untyped =
  ## Make a hook's forwarded call with the program's own signal mask, then
  ## hold the signals for the rest of the hook's work (its record). `pending`
  ## is false only for a call whose record the hook made before it (the exec
  ## family): such a call leaves nothing to abandon.
  while hookHolds > hookHoldBase:
    dec hookHolds
    releaseAsyncSignals()
  let ioMonPending = pending
  if ioMonPending:
    inc pendingForwards
  when typeof(call) is void:
    call
    forwardReturned(ioMonPending)
  else:
    let ioMonForwarded = call
    forwardReturned(ioMonPending)
    ioMonForwarded


template forward(call: untyped): untyped =
  ## `forwardCall` for a hook that records after its call.
  forwardCall(true, call)

template forwardPrerecorded(call: untyped): untyped =
  ## `forwardCall` for a call whose record was already made (exec family).
  forwardCall(false, call)

proc c_getpid(): cint {.importc: "getpid", header: "<unistd.h>".}
proc c_getppid(): cint {.importc: "getppid", header: "<unistd.h>".}
proc pthread_threadid_np(thread: pointer; threadId: ptr uint64): cint
  {.importc: "pthread_threadid_np", header: "<pthread.h>".}
proc getErrno(): cint {.importc: "repro_monitor_get_errno", cdecl.}
proc setErrno(value: cint) {.importc: "repro_monitor_set_errno", cdecl.}

proc currentThreadId(): uint64 =
  var tid: uint64 = 0
  if pthread_threadid_np(nil, addr tid) == 0:
    result = tid

proc processSeq(): uint64 =
  shimAcquire(recordLock)
  inProcessSeq = true
  reentryTestPoint(3)
  inc nextProcessSeq
  result = nextProcessSeq
  inProcessSeq = false
  shimRelease(recordLock)

template withShimMuted(body: untyped) =
  muteBegin()
  try:
    try:
      body
    except CatchableError:
      discard
  finally:
    muteEnd()

proc baseRecord(kind: MonitorRecordKind; observationKind: MonitorObservationKind): MonitorRecord =
  MonitorRecord(
    kind: kind,
    observationKind: observationKind,
    seq: processSeq(),
    osPid: uint64(c_getpid()),
    parentOsPid: uint64(c_getppid()),
    threadId: currentThreadId(),
    probeResult: prUnknown)

# The participant-busy depth of the stackable-hooks coordination ABI v1.
# Every participant exports `__STACKABLE_BUSY`, a
# `{pthread_once_t; pthread_key_t}` whose canonical instance is the one
# `dlsym(RTLD_DEFAULT, ...)` returns; the depth of the current thread is
# `(uintptr_t) pthread_getspecific(key)` after `pthread_once` has created the
# key. A participant raises the depth around its OWN work and runs every call
# it forwards for the program at depth zero, so a non-zero depth means "this
# observation is the participant's, not the program's". A process with no
# participant has no symbol and reads as depth zero.
{.emit: """
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
typedef struct { pthread_once_t once; pthread_key_t key; } repro_stackable_busy_t;
static repro_stackable_busy_t *repro_busy_canon = 0;
static void repro_busy_create_key(void) {
  (void)pthread_key_create(&repro_busy_canon->key, 0);
}
static void repro_busy_resolve(void) {
  repro_busy_canon = (repro_stackable_busy_t *)dlsym(RTLD_DEFAULT, "__STACKABLE_BUSY");
}
/* The image that defines the canonical object; "" when none. */
static const char *repro_busy_owner(void) {
  Dl_info info;
  if (repro_busy_canon == 0 || dladdr((const void *)repro_busy_canon, &info) == 0 ||
      info.dli_fname == 0) return "";
  return info.dli_fname;
}
/* Stop honouring the depth (its object is not a blessed client's). */
static void repro_busy_disable(void) { repro_busy_canon = 0; }
static uintptr_t repro_busy_depth(void) {
  if (repro_busy_canon == 0) return 0;
  (void)pthread_once(&repro_busy_canon->once, repro_busy_create_key);
  return (uintptr_t)pthread_getspecific(repro_busy_canon->key);
}
""".}
proc repro_busy_resolve() {.importc, nodecl.}
proc repro_busy_depth(): uint {.importc, nodecl.}
proc repro_busy_owner(): cstring {.importc, nodecl.}
proc repro_busy_disable() {.importc, nodecl.}

var gClientImages: seq[string]
  ## The blessed client libraries' realpaths; empty when nothing is blessed.
  ## A library load is the client's own when `isClientImage` places it under
  ## one of them (written once at init, zero-initialised: see
  ## `gBlessedEndpoint`).

var gParticipantElisions: int64
  ## How many observations this process elided at a non-zero depth; each one's
  ## ordinal goes into its `mrParticipantElision` record (zero-initialised:
  ## see `gBlessedEndpoint`).

const ParticipantElidableKinds = {mrFileOpen, mrFileRead, mrPathProbe,
  mrFileWrite, mrDirectoryEnumerate, mrPathMutation, mrEnvRead,
  mrSysctlRead, mrTimeRead, mrNonDeterministic, mrExternalContent}
  ## What a participant's own work can produce in a program's process. Not the
  ## process tree (a participant forwards every exec at depth zero, and a
  ## process's existence is never "its own work"), and never a META or loss
  ## record. Never a connect: only the identity-checked endpoint blessing
  ## exempts one, so a participant's connect to any other peer stays a loss.
  ## Never a library load: the loader reports an image once, so a load
  ## elided because a participant made it first would hide the program's own
  ## later load of the same library; loads are attributed by image only.

proc participantElision(record: MonitorRecord): MonitorRecord {.raises: [].} =
  ## The record written in place of `record` when a participant was busy: its
  ## process and thread, the elided kind in `flags`, and its ordinal in this
  ## process in `result`. No path and no detail: the observation is not an
  ## input of the program, and what it named is the participant's business.
  inc gParticipantElisions
  MonitorRecord(kind: mrParticipantElision,
    observationKind: moParticipantElision,
    osPid: record.osPid, parentOsPid: record.parentOsPid,
    threadId: record.threadId, result: gParticipantElisions,
    flags: uint32(ord(record.kind)))

proc emitRecord(record: MonitorRecord) {.raises: [].} =
  if not initialized or fragmentDir.len == 0 or disabled > 0:
    return
  # Event-interest gate — skip a category the consumer did not ask for before the
  # fragment write. `shimRecordWanted` returns true for META/loss kinds, so an
  # `mrEventLoss` is never suppressed (LF-1), and for the LIFECYCLE kinds
  # (`mrProcessStart`/`Exec`/`Spawn`) under every interest: the merge grades
  # the tree from them (the root guard, the exec count against the starts, the
  # IPC in-tree test), and the host filter removes them from the depfile
  # afterwards when `proc` was not asked for. So are the write records
  # (`AuthorshipObservations`): the merge checks who wrote a breakaway report
  # against them. See docs/contributors/event-interest-filter.md §1.2, §4.
  if not shimRecordWanted(gInterest, record.kind, record.observationKind):
    return
  # A stackable-hooks participant's OWN work (the busy depth is non-zero) is
  # not the program's input: it is written as a counted `mrParticipantElision`
  # instead. The depth is resolved only when a blessed daemon is named, so
  # without one this is a zero test and nothing changes.
  let written =
    if record.kind in ParticipantElidableKinds and repro_busy_depth() > 0:
      participantElision(record)
    elif record.kind == mrLibraryLoad and gClientImages.len > 0 and
        isClientImage(record.path, gClientImages):
      # A map of a blessed client image, or of a library in the client's own
      # package: the client's, though no depth could mark it.
      participantElision(record)
    else:
      record
  withShimMuted:
    appendFragmentRecord(fragmentDir, written)
    # Threaded-write capture fix: if this record was emitted from a WORKER thread
    # (not the main/constructor thread), flush and close its fragment slot
    # synchronously. The batch is otherwise flushed only on overflow / 100 ms age
    # / process-exit, and the process-exit destructor flushes only the MAIN
    # thread's batch — a worker thread that exits early would lose its buffered
    # tail (the threaded-write gap). We must flush here (while the thread is
    # alive) rather than from a pthread thread-exit destructor, because macOS
    # tears down a non-Nim thread's Nim-runtime TLS before pthread destructors
    # run, so a Nim flush call from there faults. The main thread keeps the
    # batching win (the single-threaded configure probe storm the optimization
    # targeted); worker-thread I/O is comparatively rare, so per-record flushing
    # there is an acceptable trade for guaranteed capture of its reads AND writes.
    if record.threadId != mainThreadId:
      # Flush and release the descriptor AND registry pointer while worker TLS
      # is valid. A flush alone leaks one handle for every exited worker.
      closeFragmentSlot(retainIdentity = true)

# --- Fork children of multi-threaded processes -------------------------------
#
# POSIX lets the child of a multi-threaded `fork` call only async-signal-safe
# functions until it execs, because every lock another thread held at the fork
# is copied into the child held, with no thread left to release it
# (https://pubs.opengroup.org/onlinepubs/9799919799/functions/fork.html, and the
# RATIONALE of
# https://pubs.opengroup.org/onlinepubs/9799919799/functions/pthread_atfork.html).
# The shim's hooks run in that window: Rust's `Command::spawn` closes and
# `dup2`s descriptors between its fork and exec, and so does Go's
# `syscall.forkExec`. Each of those reached `removeFdPath` / `copyFdPath`, and
# when another thread of the parent held `fdLock` at the fork, the child waited
# on it forever.
#
# The textbook remedy -- take every lock in a `pthread_atfork` prepare handler
# and release it in the parent and child handlers -- is not safe here. On macOS
# the client prepare handlers run FIRST, and libsystem's own (`_dyld_atfork_prepare`,
# xpc, dispatch, malloc) run after them while ours would still hold the shim's
# locks. A thread inside `dlopen` holds dyld's API lock and calls the shim's
# add-image callback, which takes `recordLock`; holding `recordLock` across
# `_dyld_atfork_prepare` would deadlock the PARENT against that thread instead.
#
# So, as the Linux shim does, nothing is held across the fork. The prepare
# handler mutes the forking thread, so that hooks reached from libsystem's own
# fork handlers (which run before ours in the child, and read the environment)
# forward without taking a lock. The child handler then looks at each lock:
#
#  * `recordLock` guards only the process sequence counter, and the fragment
#    registry lock guards the registry the child discards anyway
#    (`discardFragmentSlotAfterFork`). Both are re-initialised when held. POSIX
#    leaves re-initialising a locked mutex undefined
#    (https://pubs.opengroup.org/onlinepubs/9799919799/functions/pthread_mutex_init.html);
#    Darwin's `pthread_mutex_init` rewrites the mutex in place, and in a child
#    with a single thread nothing else can be using the old state.
#  * every other lock guards a table a vanished thread may have left
#    half-updated. When all of them are free the tables are as some complete
#    update left them, and the child records like the child of a
#    single-threaded parent. When one is held, the child stops using shim
#    tables until exec (`forkChildBypass`), and a hook that would have produced
#    evidence reports the skip once (`bypassEvidence`), so the capture is graded
#    incomplete instead of silently missing what the child did.

proc lockIsFree(lock: var Lock): bool {.raises: [].} =
  ## Whether `lock` is unheld: take it and give it straight back. Meant for a
  ## fork child, the only thread of its process, where a lock found taken was
  ## held by a parent thread that does not exist here.
  if not tryAcquire(lock):
    return false
  release(lock)
  true

proc shimTableLocksFreeInForkChild(): bool {.raises: [].} =
  ## In a fork child: whether no parent thread held any lock guarding a shim
  ## table at the fork instant. `recordLock` and the fragment registry lock are
  ## not checked; the child handler re-initialises them (see above). The
  ## held-lock test (`repro_test_fork_hold_lock`) covers each lock checked here.
  lockIsFree(initLockVar) and lockIsFree(fdLock) and lockIsFree(dirLock) and
    lockIsFree(mmapLock) and lockIsFree(canonicalLock) and
    lockIsFree(observedLock) and lockIsFree(machServiceLock)

proc reportForkChildSkippedEvidence() {.raises: [].} =
  ## Once per bypassed fork child: an event-loss record saying the child made a
  ## call the shim would have recorded, and did not. `emitRecord` touches only
  ## `recordLock`, the fragment registry and this thread's own fragment slot,
  ## all of which the atfork child handler left usable; a record from a thread
  ## other than the parent's main thread is flushed at once, so the record
  ## survives an exec that follows.
  if forkChildLossReported:
    return
  forkChildLossReported = true
  var loss = baseRecord(mrEventLoss, moEventLoss)
  loss.detail = "macos fork child skipped evidence before exec"
  emitRecord(loss)

proc shouldBypass(): bool {.inline, raises: [].} =
  ## Whether a hook must forward without touching shim state: the calling
  ## thread is muted, or this is a fork child whose tables are suspect, or the
  ## hook re-entered this thread while it holds a shim lock (a signal handler;
  ## see `shimLockDepth`), when the skipped table update is reported as loss.
  ## For hooks that only maintain bookkeeping (close, dup, closedir, munmap)
  ## and for the fork hook. (`repro_hook_execve` reports its skip; see there.)
  if disabled > 0 or forkChildBypass:
    return true
  if shimLockDepth > 0:
    markReentrySkipped()
    return true
  false

proc bypassEvidence(): bool {.raises: [].} =
  ## `shouldBypass` for a hook that produces evidence: in a bypassed fork child
  ## it also reports, once, that evidence was skipped.
  if disabled > 0:
    return true
  if forkChildBypass:
    reportForkChildSkippedEvidence()
    return true
  if shimLockDepth > 0:
    # Re-entered from a signal handler inside a shim critical section: taking
    # the lock again would wait on this thread forever. Forward, and report
    # the evidence skipped once the outer critical section ends.
    markReentrySkipped()
    return true
  false

proc reproMacosSnapshotRouteSeeds()
  {.importc: "repro_macos_snapshot_route_seeds", cdecl, raises: [].}

const RouteNarrowedLossDetail =
  "macos child capture route invalid (the child's environment changed a " &
  "capture setting of this route, such as REPRO_MONITOR_INTEREST or " &
  "REPRO_MONITOR_EVIDENCE; the child was given this route's own values)"

proc repro_macos_note_route_narrowed() {.exportc, cdecl, raises: [].} =
  ## Called by `repro_macos_env_with_preload` when a child environment that
  ## names this route changed one of its capture settings: the child is
  ## given the route's values back, and the attempt is an event loss.
  var loss = baseRecord(mrEventLoss, moEventLoss)
  loss.detail = RouteNarrowedLossDetail
  emitRecord(loss)

proc reportReentrySkippedEvidence() {.raises: [].} =
  ## One event-loss for the hooks that re-entered this thread under a shim
  ## lock and forwarded without recording. The flag is cleared first: the
  ## record's own sequence number takes `recordLock` through `shimAcquire`.
  if shimReentrySkipped:
    shimReentrySkipped = false
    atomicDec(reentryUnreported)
  var loss = baseRecord(mrEventLoss, moEventLoss)
  loss.detail = ReentrySkippedDetail
  emitRecord(loss)

proc reportPendingReentry() {.raises: [].} =
  ## The last chance to report a re-entry skip, where the process image is
  ## about to end before the outer critical section can finish: a handler
  ## that calls `execve` or `_exit`, the dyld destructor and the explicit
  ## flush. This thread's own skip first; otherwise, once per process, a
  ## skip another thread could not report. Never while this thread holds
  ## `recordLock`, which the report itself takes; that one is lost, and only
  ## a handler that ends the image from inside `processSeq` can cause it.
  ##
  ## When this thread still holds another shim lock the report is made from
  ## inside a handler that interrupted the shim. Taking `recordLock` is then
  ## safe, but the allocation the record needs runs on an interrupted
  ## thread; it is done because the image is ending and the alternative is a
  ## capture graded complete with the handler's work missing.
  if inProcessSeq:
    return
  if shimReentrySkipped:
    reportReentrySkippedEvidence()
  elif reentryUnreported > 0 and not reentryLastChanceDone:
    reentryLastChanceDone = true
    var loss = baseRecord(mrEventLoss, moEventLoss)
    loss.detail = ReentrySkippedDetail
    emitRecord(loss)


proc reportAbandonedForwards() {.raises: [].} =
  ## Hooks on this thread made their forwarded call and will never make
  ## its record: a signal handler run in that window `siglongjmp`s out of it,
  ## execs, `_exit`s or ends the thread (or a callback inside a forwarded call
  ## does). Report one event loss for them, so the capture is not graded
  ## complete without the call. Conservative, never the other way: the count
  ## is raised before the call, so a handler that jumps out of a call it
  ## interrupted (an `alarm` timeout around a blocking `read`, which returned
  ## EINTR and did nothing) is reported as well, and so is a jump whose
  ## target lies inside the same window.
  if pendingForwards <= 0:
    return
  pendingForwards = 0
  if not initialized or disabled > 0 or inProcessSeq:
    return
  var loss = baseRecord(mrEventLoss, moEventLoss)
  loss.detail = AbandonedForwardDetail
  emitRecord(loss)

proc repro_hook_abandoning_exit*() {.exportc, cdecl, dynlib, raises: [].} =
  ## Called by the `longjmp` / `_longjmp` / `siglongjmp` / `pthread_exit`
  ## interpose thunks before they forward: frames are about to be discarded.
  ##
  ## With a hold open, the jump leaves the shim's own work: only a handler
  ## for a fault signal, which is never held, can run there. The holds and
  ## internal mutes it leaves would never end, so every later hold would
  ## miss the mask and a later spawn would leave the program's signals
  ## blocked. They are ended here, the program's mask is restored (a
  ## `siglongjmp` restores its own saved mask after this), and the abandoned
  ## work is reported. A shim lock the work held stays held: its table may
  ## be half updated, so this thread's hooks keep forwarding through the
  ## lock count (`shimLockDepth`), and that skip is reported at the end of
  ## the image.
  if sigHoldDepth > 0:
    c_restore_signal_mask(addr sigHoldSaved)
    sigHoldDepth = 0
    hookHolds = 0
    hookHoldBase = 0
    disabled -= internalMuteDepth
    internalMuteDepth = 0
    if shimLockDepth > 0:
      markReentrySkipped()
    elif initialized and disabled == 0:
      var loss = baseRecord(mrEventLoss, moEventLoss)
      loss.detail = AbandonedShimWorkDetail
      emitRecord(loss)
  reportAbandonedForwards()

proc repro_forward_window_begin*() {.exportc, cdecl, dynlib, raises: [].} =
  ## The C `mprotect` / `munmap` thunks: a tracked mapping's call is about to
  ## be made and recorded after it (see `pendingForwards`).
  inc pendingForwards

proc repro_forward_window_end*() {.exportc, cdecl, dynlib, raises: [].} =
  if pendingForwards > 0:
    dec pendingForwards

proc repro_macos_instantiate_thread_locals*() {.exportc, cdecl, raises: [].} =
  ## Called on every new thread before it runs anything of its own (the
  ## pthread introspection hook, THREAD_START), so dyld allocates this
  ## image's thread-local block then, from an ordinary context. Its first
  ## touch would otherwise happen in whatever hook the thread reaches first,
  ## and when that is a signal handler interrupting `malloc`, dyld's
  ## allocation of the block takes the zone lock the thread already holds
  ## and the process is killed (measured on macOS 26.5.1).
  let p = addr sigHoldDepth
  doAssert p != nil

proc repro_macos_atfork_prepare() {.cdecl, raises: [].} =
  ## Runs on the forking thread, before libsystem's own fork prepare handlers.
  ## Mute it: the hooks libsystem's fork handlers reach (in the parent and,
  ## before our child handler runs, in the child) then forward without a lock.
  muteBegin()

proc repro_macos_atfork_parent() {.cdecl, raises: [].} =
  muteEnd()

proc repro_macos_atfork_child() {.cdecl, raises: [].} =
  ## Runs in the child, after libsystem's own fork child handlers and before
  ## `fork` returns to the program, on the child's only thread.
  if not lockIsFree(recordLock):
    initLock(recordLock)
  resetFragmentRegistryLockAfterFork()
  # The once-per-process report is per process: a child of a bypassed child
  # reports its own skips.
  forkChildLossReported = false
  if not shimTableLocksFreeInForkChild():
    forkChildBypass = true
  muteEnd()

proc pthread_atfork(prepare, parent, child: pointer): cint
  {.importc: "pthread_atfork", header: "<pthread.h>", raises: [].}

when defined(ioMonShimForkLockTest):
  proc repro_test_fork_hold_lock(which, hold: cint): cint
      {.exportc, cdecl, dynlib, raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): take (`hold` != 0) or give back
    ## shim lock `which` on the calling thread, so a test can fork while
    ## another thread holds it: 0 init, 1 fd, 2 dir, 3 mmap, 4 canonical,
    ## 5 observed, 6 mach service (the table locks the child checks), 7 record
    ## and 8 the fragment registry (the two the child re-initialises). 1 on
    ## success, 0 for an unknown index.
    let take = hold != 0
    template toggle(lock: untyped) =
      if take: acquire(lock) else: release(lock)
    case which
    of 0: toggle(initLockVar)
    of 1: toggle(fdLock)
    of 2: toggle(dirLock)
    of 3: toggle(mmapLock)
    of 4: toggle(canonicalLock)
    of 5: toggle(observedLock)
    of 6: toggle(machServiceLock)
    of 7: toggle(recordLock)
    of 8: fragmentRegistryTestHoldLock(take)
    else: return 0
    1

proc runIdToken(): string {.raises: [].} =
  ## ROUND-2 R8 — the ` run=<id>` detail suffix (empty when no run id). Single
  ## source of truth so process-start and IPC-connect stamp it identically.
  if runId.len > 0: " run=" & runId else: ""

proc markTreeLedgerEntry(pid: cint; startUsec: uint64) {.raises: [].} =
  ## Write the tree-ledger entry for (pid, startUsec) (`io_mon/tree_ledger`):
  ## the evidence the host's tree-lifetime guard checks for liveness after the
  ## root exits, which, unlike this process's environment, the program cannot
  ## overwrite. Synchronous and NOT gated by the event interest. A failed write
  ## is published as a loss and flushed at once, so a capture whose ledger may
  ## be short is never graded complete.
  if not initialized or fragmentDir.len == 0 or pid <= 0:
    return
  var err: cint = 0
  withShimMuted:
    err = markTreeLedger(fragmentDir, int(pid), startUsec)
  if err != 0:
    var loss = baseRecord(mrEventLoss, moEventLoss)
    loss.detail = "macos tree ledger write failed errno=" & $err &
      " pid=" & $pid
    emitRecord(loss)
    withShimMuted:
      flushFragmentBatch()

var
  gBlessedEndpoint: string
    ## The blessed daemon's socket path, "" when nothing is blessed. Written
    ## once at init, single-threaded, and only read afterwards.
    ##
    ## NO INITIALIZER, deliberately, on both. Shim init runs from the dyld
    ## constructor before this module's top-level statements have all run,
    ## and an initializer is such a statement: `= ""` re-assigned the endpoint
    ## after init had parsed it, so a valid variable blessed nothing (measured;
    ## a refused one survived only because `false` is the zero value and emits
    ## no assignment). Zero-initialised globals are written by no code.
  gBlessedRefused: bool
    ## `BlessedDaemonEnvVar` was set but did not parse.
  gBlessedVerdict: string
    ## Why a `BlessedDaemonEnvVar` that parsed is NOT honoured, or "" when it
    ## is (or is unset). Any build step can set the variable for its children,
    ## naming a socket it serves and its own library as a client, so the
    ## value counts only when it equals the pin the monitor's host wrote for
    ## the action (`BlessedPinFile`, read through the pinned fragment
    ## directory): "diverged" when the pin says otherwise (or `refused`),
    ## "unverified" when there is no usable pin. Refused, nothing is blessed,
    ## the depth is never read, and the endpoint is kept only so its connects
    ## say why.
  gBusyRefused: bool
    ## A canonical busy-depth object exists but is not a blessed client's, so
    ## its depth is not honoured.

proc recordProcessStart() {.raises: [].} =
  var record = baseRecord(mrProcessStart, moProcessStart)
  # ROUND-2 R7/R8 — stamp this process's (pid, kernel-start-time) identity and the
  # invocation run id. The merge keys monitored-process matching on (pid,
  # start-time) so a wrapped/recycled pid cannot false-match a stale process-start,
  # and scopes trusted-daemon reports to `run`.
  let selfPid = c_getpid()
  let selfStart = ct_macos_proc_start_usec(selfPid)
  # The tree-ledger entry first: it is the guard's liveness evidence, and it
  # must exist before this process runs any program code (shim init runs
  # before `main`; the fork child's call runs before `fork` returns there).
  markTreeLedgerEntry(selfPid, selfStart)
  record.detail = "shim-loaded start=" & $selfStart & runIdToken()
  # A parsed blessed-daemon variable this process refused because the host's
  # pin does not confirm it (`gBlessedVerdict`): said once per process, so a
  # refusal is visible even when no connect to the named endpoint follows.
  if gBlessedVerdict.len > 0:
    record.detail.add " " & BlessedToken & "=" & gBlessedVerdict
  # THE RESOLVED IMAGE (docs/usage.md, "The process-start image"). The exec
  # and spawn records carry what the program PASSED: a bare name looked up in
  # the program's own PATH, or a path relative to its working directory, which
  # nothing records. `proc_pidpath` is the kernel's answer: the absolute,
  # physical path of the executable it activated, symlinks resolved. Read once,
  # at the first process-start of this image (init, single-threaded); a fork
  # child runs the same file, so it reuses the value. An unreadable path is
  # recorded as an empty path plus `image=unresolved`.
  if not selfImagePathRead:
    selfImagePath = ct_macos_self_image_path()
    selfImagePathRead = true
  record.path = selfImagePath
  if selfImagePath.len == 0:
    record.detail.add " image=unresolved"
  emitRecord(record)

proc observationForOpen(flags: cint): MonitorObservationKind =
  ## Classify an open's PRIMARY observation.
  ##
  ## ROUND-2 R3 — a pure `O_RDWR` open (no O_CREAT/O_TRUNC/O_APPEND) is classified
  ## as an INPUT (`moFileOpen`), NOT a write. The round-1 code collapsed ANY
  ## O_RDWR/O_WRONLY/O_CREAT/O_TRUNC/O_APPEND open to `moFileWrite`, so a file
  ## opened O_RDWR but only READ (SQLite opens its DB O_RDWR even read-only;
  ## lockfiles; editors; the defensive lock-then-read idiom) was recorded purely as
  ## an OUTPUT — and a downstream "inputs = read AND NOT written" fold then EXCLUDED
  ## a genuine input that changes ⇒ a false cache hit (demonstrated in
  ## research/.../r2_mmap probeA/probeB). The DANGEROUS direction is dropping it
  ## from INPUTS, so a plain O_RDWR is an input by default; an ACTUAL write on the
  ## fd — a `write(2)` (recorded by repro_hook_write) or a MAP_SHARED|PROT_WRITE
  ## mmap (recorded by repro_hook_mmap, R9) — is what marks the path WRITTEN, so a
  ## genuine in-place O_RDWR edit is still an output. O_CREAT/O_TRUNC/O_APPEND and a
  ## pure O_WRONLY remain unambiguous OUTPUTS.
  if (flags and (OCreat or OTrunc or OAppend)) != 0:
    moFileWrite
  else:
    let acc = flags and OAccMode
    if acc == OWrOnly:
      moFileWrite
    else:
      # O_RDONLY and pure O_RDWR are both inputs (the latter writable only if an
      # actual write/mmap-write is later observed on the fd — see above).
      moFileOpen

proc metaSuffix(detail: string; mtime, size: uint64): string {.raises: [].} =
  ## ROUND-4 RW2 (break D2/D1) — append a ` mtime=<n> size=<n>` token pair to
  ## `detail`. mtime is the full-resolution (nanosecond) modification time. Unlike
  ## (dev, ino) — which are STABLE across content/mtime changes — mtime+size CHANGE
  ## when a directory gains/loses an entry or a stat-only file's content changes,
  ## so the consumer (folding mtime/size into its key) re-runs iff they changed.
  ## Same whitespace-separated `key=value` wire encoding as devInoSuffix (read back
  ## via writer.detailToken), so no iomon wire-format field is added.
  result = detail
  if result.len > 0: result.add ' '
  result.add "mtime=" & $mtime & " size=" & $size

proc recordDirectoryEnumeration(path: cstring) {.raises: [].} =
  if path == nil or not ct_macos_interpose_path_is_dir(path):
    return
  var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
  record.path = $path
  record.result = 1
  # ROUND-4 RW2 (break D1) — stamp the directory's mtime+size (raw stat, once per
  # open) so a directory dependency observed via a plain open() of the dir carries
  # the add/remove-sensitive signal too.
  var mtime, size: uint64
  if ct_macos_stat_path_mtime_size(path, addr mtime, addr size):
    record.detail = metaSuffix("directory-open", mtime, size)
  else:
    record.detail = "directory-open"
  emitRecord(record)

# ROUND-5 B — the pure-C in-tree-fd mirror the mmap thunk consults (defined in
# the top emit block). `fdPaths` membership is mirrored here from its SOLE mutators
# below so a MAP_PRIVATE mapping of an in-tree-opened fd is decided-and-skipped in C,
# never entering the Nim runtime (the rustc/clang mmap crash guard).
proc reproIntreeFdMark(fd: cint) {.importc: "repro_intree_fd_mark", cdecl.}
proc reproIntreeFdClear(fd: cint) {.importc: "repro_intree_fd_clear", cdecl.}
proc reproSharedMmapAdd(adr: pointer; length: csize_t): cint
  {.importc: "repro_shared_mmap_add", cdecl.}

proc updateFdPath(fd: cint; path: cstring) =
  if fd < 0 or path == nil:
    return
  shimAcquire(fdLock)
  fdPaths[fd] = $path
  shimRelease(fdLock)
  reproIntreeFdMark(fd)

proc removeFdPath(fd: cint) =
  shimAcquire(fdLock)
  reentryTestPoint(2)
  fdPaths.del(fd)
  reproIntreeFdClear(fd)
  # ROUND-3 S1 — drop any shm / empty-fd-classification state on close so a
  # recycled fd number never inherits a stale shm name or opaque classification.
  shmFds.del(fd)
  classifiedEmptyFds.excl fd
  shimRelease(fdLock)

proc pathForFd(fd: cint): string =
  shimAcquire(fdLock)
  reentryTestPoint(1)
  result = fdPaths.getOrDefault(fd, "")
  shimRelease(fdLock)

proc copyFdPath(oldfd, newfd: cint) =
  ## ROUND-3 S2d — after a successful dup/dup2/fcntl(F_DUPFD*), mirror the source
  ## fd's recorded path (and shm name) onto the NEW fd, so a read/write through the
  ## duplicate is attributed to the SAME file as the source (round-3 r3_fd
  ## p_dup/p_dup2/p_fdupfd: a read via a dup'd fd otherwise had no path).
  ##
  ## CRITICAL for dup2/dup3-style reuse (p_dup2swap): `dup2(A, B)` where B is
  ## already open makes B refer to A AND closes the OLD B INTERNALLY in the kernel —
  ## that internal close NEVER reaches the hooked `close`, so the stale `fdPaths[B]`
  ## (pointing at B's old file) would otherwise persist and MISATTRIBUTE a read of A
  ## via B to B's old file. We therefore CLEAR all stale destination state first,
  ## then copy the source's. The source is read BEFORE the clear so the dup2(fd, fd)
  ## no-op (oldfd == newfd) preserves the entry. All under the single fdLock
  ## critical section so a concurrent close/read sees a consistent table.
  if newfd < 0:
    return
  shimAcquire(fdLock)
  let srcPath = fdPaths.getOrDefault(oldfd, "")
  let srcShm = shmFds.getOrDefault(oldfd, "")
  # Drop any stale destination state left by the kernel's internal close of an
  # already-open destination fd (the hooked close never saw it).
  fdPaths.del(newfd)
  shmFds.del(newfd)
  classifiedEmptyFds.excl newfd
  if srcPath.len > 0:
    fdPaths[newfd] = srcPath
  if srcShm.len > 0:
    shmFds[newfd] = srcShm
  shimRelease(fdLock)
  # ROUND-5 B — mirror the newfd's fdPaths membership into the C in-tree table
  # (a dup of an in-tree fd is itself in-tree; a dup of an out-of-tree fd stays out).
  if srcPath.len > 0: reproIntreeFdMark(newfd)
  else: reproIntreeFdClear(newfd)

proc addShmFd(fd: cint; name: string) =
  ## ROUND-3 S1b — remember that `fd` is backed by the POSIX shm object `name`,
  ## so a later read-only MAP_SHARED mmap of it is recorded as a content read.
  if fd < 0:
    return
  shimAcquire(fdLock)
  shmFds[fd] = name
  shimRelease(fdLock)

proc shmNameForFd(fd: cint): string =
  ## The shm object name `fd` was shm_open'd against, or "" if `fd` is not shm.
  shimAcquire(fdLock)
  result = shmFds.getOrDefault(fd, "")
  shimRelease(fdLock)

proc markEmptyFdClassified(fd: cint) =
  ## ROUND-3 S1c — record that `fd`'s empty-path read was classified opaque, so
  ## subsequent reads skip the (re-)classification on the hot path.
  if fd < 0:
    return
  shimAcquire(fdLock)
  classifiedEmptyFds.incl fd
  shimRelease(fdLock)

proc emptyFdAlreadyClassified(fd: cint): bool =
  shimAcquire(fdLock)
  result = fd in classifiedEmptyFds
  shimRelease(fdLock)

proc dirKey(dirp: pointer): uint =
  cast[uint](dirp)

proc updateDirPath(dirp: pointer; path: cstring) =
  if dirp == nil or path == nil:
    return
  shimAcquire(dirLock)
  dirPaths[dirKey(dirp)] = $path
  shimRelease(dirLock)

proc removeDirPath(dirp: pointer) =
  shimAcquire(dirLock)
  dirPaths.del(dirKey(dirp))
  # ROUND-4 RW2 (break D1) — drop the cached dir-mtime metadata on closedir so a
  # recycled DIR* pointer never inherits a stale enumeration's mtime/size.
  dirMeta.del(dirKey(dirp))
  shimRelease(dirLock)

proc pathForDir(dirp: pointer): string =
  shimAcquire(dirLock)
  result = dirPaths.getOrDefault(dirKey(dirp), "")
  shimRelease(dirLock)

proc updateDirMeta(dirp: pointer; path: cstring) {.raises: [].} =
  ## ROUND-4 RW2 (break D1) — capture the enumerated directory's (mtime, size)
  ## ONCE at opendir and remember it keyed by the DIR* pointer, so every readdir
  ## record for this enumeration can carry it WITHOUT a per-readdir stat (the
  ## cardinal-sin guard — one fstat per enumeration, not per entry). The raw
  ## SYS_stat64 is reentrancy-free (it bypasses every hook), so no muting is
  ## needed. A failed stat simply leaves no metadata (the record falls back to the
  ## pre-existing count signal).
  if dirp == nil or path == nil:
    return
  var mtime, size: uint64
  if not ct_macos_stat_path_mtime_size(path, addr mtime, addr size):
    return
  let meta = metaSuffix("", mtime, size)
  shimAcquire(dirLock)
  dirMeta[dirKey(dirp)] = meta
  shimRelease(dirLock)

proc metaForDir(dirp: pointer): string =
  shimAcquire(dirLock)
  result = dirMeta.getOrDefault(dirKey(dirp), "")
  shimRelease(dirLock)

proc rangeEnd(start: uint; length: csize_t): uint {.inline.} =
  start + uint(length)

proc rangesIntersect(a0, a1, b0, b1: uint): bool {.inline.} =
  a0 < b1 and b0 < a1

proc probeFromResult(callResult: cint): ProbeResult =
  if callResult == 0:
    prExistingOther
  else:
    prAbsent

# --- Shared recording helpers (DRY, high fan-in) -------------------------
#
# Each syscall family has exactly ONE hook function (see "Unified hooks"
# below), and each hook builds its record through ONE of these helpers, so no
# record-building body is duplicated. The helpers take the already-computed
# call result + path/mode so the hook stays a thin "forward then record".

proc devInoSuffix(detail: string; dev, ino: uint64): string {.raises: [].} =
  ## Append a ` dev=<n> ino=<n>` token pair to `detail` (ROUND-2 R4 hardlink
  ## identity). The tokens are whitespace-separated `key=value` pairs read back via
  ## writer.detailToken, exactly like the round-2 R7/R8 start/peer tokens — so no
  ## wire-format field is added (iomon stays byte-stable). realpath collapses two
  ## NAMES of one file to one canonical path, but it CANNOT collapse a HARDLINK
  ## (distinct directory entries, same inode); the (dev, ino) lets a consumer match
  ## that alternate-name case by inode identity.
  result = detail
  if result.len > 0: result.add ' '
  result.add "dev=" & $dev & " ino=" & $ino

proc statDetail(detail: string; buf: pointer; ok: bool): string {.raises: [].} =
  ## `detail` with the stat buffer's (dev, ino) (ROUND-2 R4) AND its (mtime, size)
  ## (ROUND-4 RW2 / break D2) appended when the probe succeeded and a buffer is
  ## available. Single source of truth for the stat-family hooks. (dev, ino) give
  ## hardlink identity; mtime+size make a dir mtime bump / a stat-only content
  ## change detectable (a make/ninja "source newer than target" dependency that
  ## (dev, ino) alone hid — r4_dir/{mtime_probe,scope_probe}.c).
  if not ok or buf == nil:
    return detail
  result = detail
  var dev, ino: uint64
  if ct_macos_stat_dev_ino(buf, addr dev, addr ino):
    result = devInoSuffix(result, dev, ino)
  var mtime, size: uint64
  if ct_macos_stat_mtime_size(buf, addr mtime, addr size):
    result = metaSuffix(result, mtime, size)

proc canonicalPathFor(rawPath: string): string {.raises: [].} =
  ## ROUND-2 R4 — the realpath of `rawPath`, memoised in a bounded per-process LRU
  ## (canonicalCache). Returns "" when realpath failed OR the path is already
  ## canonical. realpath's internal lstat is body-patched, so the resolution runs
  ## with the shim MUTED (disabled>0) to avoid recursing into recording. The memo
  ## bounds cost: a build re-stats the same inputs many times, and each repeat is
  ## then O(1); the first touch of a distinct successful path pays one realpath.
  ## (Failed/ENOENT probes never reach here — see recordCanonicalPathProbe — so the
  ## configure/find_program probe storm, dominated by absent paths, costs nothing.)
  # A RELATIVE path reaches here only when the hook could not anchor it
  # (anchoredPath has already downgraded the capture). realpath would resolve
  # it against the cwd NOW — the wrong directory for a dirfd-relative call —
  # and the memo, keyed on the raw string, would serve that answer after any
  # later chdir. Name nothing rather than guess.
  if rawPath.len == 0 or rawPath[0] != '/':
    return ""
  # Cache representation: the stored value is the realpath when it DIFFERS from the
  # raw path, otherwise `rawPath` itself — a self-sentinel meaning "already
  # canonical / unresolvable, no companion needed". getOrDefault("") therefore
  # cleanly distinguishes a MISS ("") from a stored skip (== rawPath), without the
  # KeyError-raising `[]` (illegal in this raises:[] proc).
  shimAcquire(canonicalLock)
  let cached = canonicalCache.getOrDefault(rawPath, "")
  shimRelease(canonicalLock)
  if cached.len > 0:
    return (if cached == rawPath: "" else: cached)
  var buf: array[1024, char]
  # Mute the shim around realpath: its internal lstat is body-patched and would
  # otherwise record a path-probe for every component (and risk recursion). Manual
  # inc/dec (not the withShimMuted template) keeps this value-returning raises:[]
  # proc free of an enclosing try/finally.
  muteBegin()
  reentryTestPoint(4)
  let ok = ct_macos_canonical_path(cstring(rawPath), addr buf[0],
    csize_t(buf.len)) != 0
  muteEnd()
  let canonical = if ok: $cast[cstring](addr buf[0]) else: ""
  let stored = if canonical.len > 0 and canonical != rawPath: canonical
               else: rawPath
  shimAcquire(canonicalLock)
  if canonicalCache.len >= CanonicalCacheCap:
    canonicalCache.clear()
  canonicalCache[rawPath] = stored
  shimRelease(canonicalLock)
  if stored == rawPath: "" else: stored

proc lexicalCanonicalPathFor(rawPath: string): string {.raises: [].} =
  ## ROUND-5 P1 — the LEXICAL canonical form of a path recorded WITHOUT a live fd
  ## (an ENOENT stat/lstat/access/fstatat probe, or a failed open). For an EXISTENT
  ## file the shim canonicalises via F_GETPATH (recordCanonicalTarget) / realpath
  ## (canonicalPathFor); a NON-existent target has no fd and realpath would itself
  ## ENOENT, so the RAW caller string was recorded verbatim — a relative path left
  ## UNANCHORED (no cwd record anywhere ⇒ un-re-anchorable) and an absolute path left
  ## un-firmlinked (/tmp vs io-mon's own /private/tmp), so the SAME logical file got
  ## two key strings depending on existence ⇒ a realpath-keying consumer could not
  ## match ⇒ a false cache hit once the absent file appears (research/.../pathfidelity).
  ##
  ## The hooks already anchor relatives. Resolve the prefix through the last
  ## ".." with a directory fd (a link changes its meaning), then normalise the suffix
  ## and the /tmp,/var,/etc prefixes. Omit the companion when that prefix cannot
  ## be resolved; the raw failed observation remains. Paths without ".." keep
  ## the filesystem-free lexical fast path. Never memoised: a link may change
  ## between failed probes, including from dangling to resolvable.
  ##
  ## Like `canonicalPathFor`, it refuses a RELATIVE input: the hooks pass
  ## anchored paths, and a path still relative is one whose directory could not
  ## be named (anchoredPath) — anchoring it on the cwd now could name the wrong
  ## directory (a dirfd-relative call).
  if rawPath.len == 0 or rawPath[0] != '/':
    return ""
  var buf: array[1024, char]
  if ct_macos_lexical_canonical_path(cstring(rawPath), addr buf[0],
      csize_t(buf.len)) == 0:
    return ""
  let canonical = $cast[cstring](addr buf[0])
  if canonical.len == 0 or canonical == rawPath: "" else: canonical

var unanchoredPathFlagged {.threadvar.}: bool
  ## Once-per-thread guard for the unanchored-path downgrade in `anchoredPath`
  ## (one event-loss already forces mcIncomplete; repeating it only grows the
  ## depfile), as `rawSyscallFileOpFlagged` does for the syscall(2) hatch.

proc anchoredPath(dirfd: cint; path: cstring): string {.raises: [].} =
  ## The path a hooked call named, as every recorder must store it: ABSOLUTE,
  ## anchored on the directory the kernel resolved it against AT THE TIME OF
  ## THE CALL — the cwd for AT_FDCWD and the plain-path calls, else `dirfd`'s
  ## directory — with "//" and "." squeezed out and leading ".." applied to
  ## that directory (see `repro_macos_anchored_path` for why a later ".." is
  ## kept). An absolute path is returned as is (no syscall), so the common case
  ## costs nothing.
  ##
  ## The shim tracks the cwd because a relative path can only be normalized
  ## against the directory it resolved against at the time of the call; the
  ## Linux shim does the same in `pathForAt`. A relative string recorded
  ## verbatim can only be re-anchored later on a cwd the process may have LEFT:
  ## after `git -C repo` chdir()s and opens `.git/HEAD`, a consumer joining that
  ## onto the action's cwd keys on a phantom `<cwd>/.git/HEAD`. It also keeps
  ## `canonicalPathFor`'s memo, keyed on the raw string, from serving a realpath
  ## computed under an earlier cwd.
  ##
  ## No firmlink rewrite: this is the as-passed record. The canonical
  ## companions (F_GETPATH, realpath, the lexical form) keep that job.
  ##
  ## FAIL-SAFE: when the anchor directory cannot be named (the cwd cannot be
  ## opened — EMFILE, a removed directory —, a dirfd that is not open, or a
  ## deep cwd plus a long relative path that does not fit) the record keeps
  ## the caller's RELATIVE string, which no consumer can resolve correctly,
  ## and the capture is downgraded with an event-loss (architecture.md: every
  ## uncertainty downgrades to mcIncomplete). The canonical companions refuse
  ## a relative input (`canonicalPathFor`, `lexicalCanonicalPathFor`), so no
  ## record guesses a directory either.
  if path == nil:
    return ""
  result = $path
  if result.len == 0 or result[0] == '/':
    return
  # Twice MAXPATHLEN: the kernel limits the relative argument, not the cwd
  # plus it. Built in place by the C helper, which needs no buffer of its own.
  var buf: array[2048, char]
  if ct_macos_anchored_path(dirfd, path, addr buf[0], csize_t(buf.len)) != 0:
    result = $cast[cstring](addr buf[0])
  elif not unanchoredPathFlagged:
    unanchoredPathFlagged = true
    var loss = baseRecord(mrEventLoss, moEventLoss)
    loss.path = result
    loss.detail = "relative path could not be anchored on its directory " &
      "at call time (dirfd=" & $dirfd & "); its records cannot be resolved"
    emitRecord(loss)

proc anchoredExecPath(path: cstring; pathSearched: bool): string {.raises: [].} =
  ## `anchoredPath` for an exec/spawn target. execve(2) and posix_spawn(2)
  ## never search PATH: any relative name, a bare `tool` included, resolves
  ## against the cwd, so it is anchored. Only a PATH-SEARCHING call
  ## (`pathSearched`: posix_spawnp) given a name WITHOUT a slash looks the name
  ## up on PATH instead, and that name is kept as spelled — anchoring it would
  ## invent a `<cwd>/tool` the kernel never opened. (execvp and friends search
  ## PATH inside libc and reach the execve hook with each candidate's full
  ## path, so they need no case here.)
  if path == nil:
    return ""
  result = $path
  if not pathSearched or '/' in result:
    result = anchoredPath(AtFdCwd, path)

proc recordExternalContent(chan, role, path: string; fd: cint) {.raises: [].} =
  ## ROUND-3 S1 — emit one `mrExternalContent` describing a content-channel event.
  ## `chan` is the channel class (shm/fifo/opaque), `role` the side
  ## (create/attach/write/read), `path` the channel identity (shm name / FIFO path
  ## / "" for an anonymous socket-pipe). The fd is stamped into `flags` so the merge
  ## can dedup an anonymous source by (pid, fd). The merge — NOT the shim — decides
  ## whether this downgrades (the in-tree-provenance pairing is cross-process); the
  ## shim only reports the observed fact, so a self-produced channel stays
  ## mcComplete. See writer.externalContentLossCount.
  var record = baseRecord(mrExternalContent, moExternalContent)
  record.path = path
  record.flags = uint32(fd)
  record.detail = "chan=" & chan & " role=" & role
  emitRecord(record)

proc localFdKey(dev, ino: uint64): string {.raises: [].} =
  ## ROUND-4 IP1 — the cross-process pairing key for a LOCAL IPC fd (anonymous
  ## pipe / socketpair / socket / accepted connection). Keyed on the kernel
  ## (dev,ino) identity of the fd's underlying file object: an inherited read of
  ## the SAME object — even in a different in-tree process — fstats the same
  ## (dev,ino), so an in-tree CREATE and a later opaque READ pair regardless of
  ## which process did each. Mirrors the `shm:`/`fifo:` channel-identity keys.
  "localfd:" & $dev & ":" & $ino

proc recordLocalFdCreate(fd: cint) {.raises: [].} =
  ## ROUND-4 IP1 — record that a monitored (in-tree) process CREATED a local IPC
  ## fd (via pipe/socketpair/socket/accept), stamping its (dev,ino) identity so
  ## the merge can PAIR a later inherited `chan=opaque role=read` against it. This
  ## is the cardinal-sin guard for IP1: an in-tree pipe/socketpair pipeline (or a
  ## socket/accept a monitored process made itself) is paired and NEVER downgrades;
  ## only an opaque read whose object has NO in-tree create — an fd inherited from
  ## an OUT-OF-TREE parent — downgrades. The fstat is a raw syscall
  ## (reentrancy-free); a failure is swallowed (at worst a missed pairing ⇒ a
  ## conservative re-run, never a false skip).
  if fd < 0:
    return
  var dev, ino: uint64
  var kind: FdKind
  if not ct_macos_fd_dev_ino_kind(fd, addr dev, addr ino, addr kind):
    return
  recordExternalContent("localfd", "create", localFdKey(dev, ino), fd)

proc recordFifoChannel(fd: cint; path: cstring; flags: cint) {.raises: [].} =
  ## ROUND-3 S1d — a hooked open whose target is a FIFO. A FIFO read open consumes
  ## content from a WRITER: if the writer is an out-of-tree process the real input
  ## is invisible. We record the open's DIRECTION (read/write) keyed on the FIFO
  ## path; the merge downgrades a FIFO READ whose path has NO in-tree WRITE open
  ## (an out-of-tree feeder) and leaves an entirely in-tree pipeline alone (the
  ## cardinal-sin guard). `path` is the as-opened path; an empty path is skipped.
  ## macOS compiler/linker wrappers also read shell-created pipes through
  ## `/dev/fd/N` process-substitution paths. Those are not stable filesystem
  ## FIFO names, so key read-side records by the fd identity just like inherited
  ## opaque pipes; the merge can then pair them with `localfd` creates from the
  ## same monitored process tree instead of treating `/dev/fd/63` as an external
  ## producer.
  if path == nil:
    return
  let p = $path
  if p.len == 0:
    return
  let acc = flags and OAccMode
  # A FIFO opened O_WRONLY (or O_RDWR — the writer end) is the in-tree feeder; any
  # other access (O_RDONLY) is a read/consume that may pull out-of-tree content.
  let role = if acc == OWrOnly or acc == ORdWr: "write" else: "read"
  if role == "read" and (p.startsWith("/dev/fd/") or p.startsWith("/private/dev/fd/")):
    var dev, ino: uint64
    var kind: FdKind
    if ct_macos_fd_dev_ino_kind(fd, addr dev, addr ino, addr kind):
      recordExternalContent("opaque", "read", localFdKey(dev, ino), fd)
      return
  recordExternalContent("fifo", role, p, fd)

proc recordResourceForkBase(path: cstring) {.raises: [].} =
  ## ROUND-3 S1a — when a hooked open targets `<file>/..namedfork/rsrc`, ALSO record
  ## a content read on the underlying `<file>` (the resource fork is the
  ## com.apple.ResourceFork extended attribute of that file). Without this the
  ## dependency is attributed only to the opaque fork path carrying the fork's
  ## inode, so editing the resource fork would not match a consumer keyed on the
  ## real file. No-op for any other path.
  if path == nil:
    return
  let raw = $path
  if not raw.endsWith(ResourceForkSuffix):
    return
  let base = raw[0 ..< raw.len - ResourceForkSuffix.len]
  if base.len == 0:
    return
  let canonical = canonicalPathFor(base)
  let p = if canonical.len > 0: canonical else: base
  var record = baseRecord(mrFileRead, moFileRead)
  record.path = p
  record.result = 0
  record.detail = "resource-fork com.apple.ResourceFork"
  emitRecord(record)

proc recordOpen(callResult: cint; path: cstring; flags: cint; detail: string) {.raises: [].} =
  ## Record an mrFileOpen observation. Shared by the open/openat hooks. The
  ## fd→path map update and directory-enumeration follow-up are done by the
  ## caller (they need the live fd/path before this record is emitted).
  var d = detail
  # ROUND-2 R4 — stamp the opened file's (dev, ino) via a raw fstat
  # (reentrancy-free) so a hardlink-alternate-name open is matchable by inode
  # identity (realpath cannot collapse a hardlink). ROUND-3 S1d — the SAME fstat
  # also classifies the fd so a FIFO open is detected with NO extra syscall on the
  # hot open path. Only on a successful open.
  var isFifo = false
  if callResult >= 0:
    var dev, ino: uint64
    var kind: FdKind
    if ct_macos_fd_dev_ino_kind(callResult, addr dev, addr ino, addr kind):
      d = devInoSuffix(d, dev, ino)
      isFifo = kind == fkFifo
  var record = baseRecord(mrFileOpen, observationForOpen(flags))
  record.result = callResult.int64
  record.flags = uint32(flags)
  if path != nil:
    record.path = $path
  if d.len > 0:
    record.detail = d
  emitRecord(record)
  if callResult >= 0:
    # ROUND-3 S1d — a FIFO open: record its direction so the merge can downgrade a
    # read whose out-of-tree feeder is invisible (an entirely in-tree pipeline is
    # paired and left alone — the cardinal-sin guard).
    if isFifo:
      recordFifoChannel(callResult, path, flags)
    # ROUND-3 S1a — a `<file>/..namedfork/rsrc` open is a resource-fork read; also
    # record the dependency against the underlying file (com.apple.ResourceFork).
    recordResourceForkBase(path)

proc recordPathProbe(callResult: cint; path: cstring; mode: cint; detail: string) {.raises: [].} =
  ## Record an mrPathProbe observation for the stat/lstat/fstatat/access family.
  ## `mode` is stored in `flags` (meaningful only for access(2); pass 0 for the
  ## stat family). Single source of truth for the probe record body.
  var record = baseRecord(mrPathProbe, moPathProbe)
  record.result = callResult.int64
  record.probeResult = probeFromResult(callResult)
  record.flags = uint32(mode)
  if path != nil:
    record.path = $path
  if detail.len > 0:
    record.detail = detail
  emitRecord(record)

proc recordSpawn(childPid: PidT; callResult: cint; path: cstring; detail: string;
    pathSearched = false) {.raises: [].} =
  ## Record an mrProcessSpawn (moExecute) observation for fork/posix_spawn(p).
  ## Single source of truth for the spawn record body.
  var record = baseRecord(mrProcessSpawn, moExecute)
  record.childOsPid = uint64(childPid)
  record.result = callResult.int64
  # posix_spawn has returned, but the caller's cwd is still the one the child
  # was launched from, so a relative program path anchors correctly here.
  let spawnPath = anchoredExecPath(path, pathSearched)
  if path != nil:
    record.path = spawnPath
  var d = detail
  # ROUND-2 R7 — stamp the CHILD's kernel start time so the merge matches the
  # spawn against the child's own process-start by (pid, start-time), not bare
  # pid. The child pid exists the instant posix_spawn/fork returns, so its start
  # time is queryable now. A recycled child pid whose start time differs from a
  # stale monitored process-start is then correctly seen as un-monitored.
  if childPid > 0:
    let childStart = ct_macos_proc_start_usec(cint(childPid))
    # The child's tree-ledger entry, written by the PARENT before fork /
    # posix_spawn returns to the program: the child may not have run yet, and
    # by the time it does the parent may have exited.
    markTreeLedgerEntry(cint(childPid), childStart)
    if childStart != 0:
      if d.len > 0: d.add ' '
      d.add "childstart=" & $childStart
  if d.len > 0:
    record.detail = d
  emitRecord(record)
  # ROUND-3 S2c — for posix_spawn(p) ALSO record the SYMLINK/realpath-RESOLVED
  # launched binary's BYTES as a CONTENT read (the same path-fidelity hole as
  # execve): the verbatim `path` may name a wrapper symlink whose real target's
  # bytes the build truly depends on. canonicalPathFor realpath-resolves it (returns
  # "" for a nil path — fork —, an already-canonical path, or a path still
  # RELATIVE: posix_spawnp's PATH-searched bare name, which realpath would
  # otherwise resolve against the CWD and so name a `./tool` the spawn never ran).
  #
  # Recorded as mrFileRead/moFileRead (a CONTENT dependency, like recordLibraryLoad),
  # DELIBERATELY NOT a second mrProcessSpawn: a duplicate spawn naming the same
  # `childOsPid` would look like an unmatched child to the merge
  # (writer.unmonitoredSubtreeLossCount case (a)) and FALSELY downgrade a normal
  # compile to mcIncomplete (the cardinal sin — observed: a real cc compile that
  # posix_spawns its subprocesses). A content read participates in no process-tree
  # check, so completeness is unchanged while the binary bytes bust the cache on a
  # content swap.
  if path != nil:
    let canonical = canonicalPathFor(spawnPath)
    if canonical.len > 0:
      var resolved = baseRecord(mrFileRead, moFileRead)
      resolved.result = 0
      resolved.path = canonical
      resolved.detail = "spawn resolved-target"
      emitRecord(resolved)

proc recordRename(callResult: cint; fromPath, toPath: cstring; detail: string) {.raises: [].} =
  ## Record a rename(2)/renameat(2) as an OUTPUT WRITE on the DESTINATION path.
  ##
  ## A rename is an output move: the build's atomic-write idiom
  ## (`chmod a-w $@t; mv $@t $@`, ubiquitous in gnulib/autotools makefiles) writes
  ## a temp file then rename(2)s it onto the final output path. For complete
  ## output coverage the dependency that matters is the DESTINATION (the output
  ## that materialises), so — consistent with the existing write/output handling
  ## (recordOpen's moFileWrite, repro_hook_write) — we classify it as an
  ## moFileWrite on the destination. The source temp path is preserved in `detail`
  ## for provenance (a rename also removes the source, but the source is a
  ## throwaway temp the build just created, so the destination write is the
  ## coverage-relevant fact). `result` carries the call outcome (only a
  ## successful rename, result == 0, actually materialises the destination).
  var record = baseRecord(mrFileWrite, moFileWrite)
  record.result = callResult.int64
  if toPath != nil:
    record.path = $toPath
  var d = detail
  if fromPath != nil:
    if d.len > 0: d.add ' '
    d.add "from=" & $fromPath
  if d.len > 0:
    record.detail = d
  emitRecord(record)

proc enableBlessedClients(clients: openArray[string]) {.raises: [].} =
  ## Turn on what a blessing covers beyond its endpoint: the clients' images
  ## (by realpath) and the participant-busy depth, honoured only when the
  ## canonical depth object is a client's own (otherwise `busy=refused`).
  ## Called only once the variable is known to be the action's own: the
  ## host's pin equals it (`gBlessedVerdict`).
  for c in clients:
    var buf: array[1024, char]
    if realpath(cstring(c), cast[cstring](addr buf[0])) != nil:
      gClientImages.add($cast[cstring](addr buf[0]))
  repro_busy_resolve()
  let owner = $repro_busy_owner()
  if owner.len > 0:
    var obuf: array[1024, char]
    let ownerReal =
      if realpath(cstring(owner), cast[cstring](addr obuf[0])) != nil:
        $cast[cstring](addr obuf[0])
      else: owner
    if ownerReal notin gClientImages:
      repro_busy_disable()
      gBusyRefused = true

proc getpeereidC(fd: cint; euid: var Uid; egid: var Gid): cint
  {.importc: "getpeereid", header: "<unistd.h>".}

proc blessedConnectToken(fd: cint; path: string): string {.raises: [].} =
  ## The `blessed=` token for an AF_UNIX connect to `path`, or "" when the
  ## variable is unset or names another endpoint. `blessed=1` only when every
  ## identity check holds, read in THIS process (so in its own user
  ## namespace): the path is the endpoint byte for byte; it is a socket and
  ## not a symlink; it is owned by `getuid()`; and the connected peer's
  ## effective uid (`getpeereid`, macOS's LOCAL_PEERCRED) is `getuid()` too.
  ## Any failed check, and a refused variable, is `blessed=refused`, which the
  ## writer grades as the loss it always was.
  if gBlessedRefused:
    return " " & BlessedToken & "=refused"
  if gBlessedEndpoint.len == 0 or path != gBlessedEndpoint:
    return ""
  if gBlessedVerdict.len > 0:
    return " " & BlessedToken & "=refused"
  let uid = getuid()
  var st: Stat
  var ok = false
  # The check's own lstat must not be recorded as the program's probe.
  muteBegin()
  if lstat(cstring(path), st) == 0:
    ok = S_ISSOCK(st.st_mode) and st.st_uid == uid
  muteEnd()
  if ok:
    var euid: Uid
    var egid: Gid
    ok = getpeereidC(fd, euid, egid) == 0 and euid == uid
  " " & BlessedToken & "=" & (if ok: "1" else: "refused") &
    (if gBusyRefused: " busy=refused" else: "")

const ConnectionNonceFds = 4096
  ## Descriptors below this keep the nonce of their last connect for
  ## `repro_monitor_shim_connection_nonce`. A connection on a higher
  ## descriptor is still recorded with its nonce; only the lookup misses.

var
  connectionNonces: array[ConnectionNonceFds, array[2, uint64]]
    ## POD, zero-filled at load: nothing for Nim's module init to assign.
  connectionNonceKnown: array[ConnectionNonceFds, bool]

proc hexNonce(words: array[2, uint64]): string {.raises: [].} =
  const digits = "0123456789abcdef"
  result = newString(32)
  var i = 0
  for w in words:
    for shift in countdown(60, 0, 4):
      result[i] = digits[int((w shr uint64(shift)) and 0xf'u64)]
      inc i

proc forgetConnectionNonce(fd: cint) {.inline, raises: [].} =
  ## A descriptor's nonce dies with it: at close(2), and when dup2(2) puts
  ## another file on its number, so a reused number never hands out a stale
  ## nonce. An exec starts a fresh image of the shim, so no entry outlives one.
  if fd >= 0 and fd < ConnectionNonceFds:
    connectionNonceKnown[fd] = false

proc freshConnectionNonce(fd: cint): string {.raises: [].} =
  ## The per-connection nonce of breakaway-report-authentication.md §6: 128
  ## bits from a raw getentropy(2) (`ct_macos_random_bytes`), as 32 hex
  ## digits, remembered for `fd` when `fd >= 0`. "" when the draw fails: the
  ## connection then carries no nonce, never a guessable one.
  ##
  ## ROUND-2 R-D — the shim's OWN nonce randomness must NEVER be recorded as
  ## the program's non-determinism (it would self-downgrade this capture — the
  ## cardinal sin). `repro_macos_random_bytes` issues the raw syscall,
  ## bypassing the interposed entropy entry points; muting is the
  ## belt-and-suspenders guard.
  var words: array[2, uint64]
  muteBegin()
  let drawn = ct_macos_random_bytes(addr words[0], sizeof(words))
  muteEnd()
  if not drawn:
    return ""
  if fd >= 0 and fd < ConnectionNonceFds:
    connectionNonces[fd] = words
    connectionNonceKnown[fd] = true
  hexNonce(words)

proc repro_monitor_shim_connection_nonce*(fd: cint; buf: ptr char;
    cap: csize_t): cint {.exportc, dynlib, raises: [].} =
  ## How a cooperating client learns the nonce the shim recorded for the
  ## connection on `fd`, to hand it to the daemon with its request
  ## (breakaway-report-authentication.md §6). Writes 32 hex digits and a NUL
  ## into `buf` and returns 32; returns 0 when `cap` is under 33 or no
  ## connect on `fd` was recorded. Knowing a nonce authenticates nothing: a
  ## report counts only when a trusted daemon sends it.
  if buf == nil or cap < 33 or fd < 0 or fd >= ConnectionNonceFds or
      not connectionNonceKnown[fd]:
    return 0
  let text = hexNonce(connectionNonces[fd])
  copyMem(buf, unsafeAddr text[0], 32)
  cast[ptr UncheckedArray[char]](buf)[32] = '\0'
  32

proc recordIpcConnect(fd: cint; address: pointer; addrLen: uint32;
    callResult: cint) {.raises: [].} =
  ## Record a successful (or in-flight non-blocking) connect(2) to an
  ## AF_UNIX / AF_INET(6) peer — the DAEMON-OVER-SOCKET breakaway hook (T3a,
  ## round-1 break #1; see the runtime C doc for the full threat model).
  ##
  ## `childOsPid` carries the PEER PID (AF_UNIX via LOCAL_PEERPID; 0/unknown for
  ## INET). This deliberately mirrors `recordSpawn`'s use of `childOsPid` so the
  ## SAME merge-time peer-set machinery (writer.unmonitoredSubtreeLossCount) can
  ## decide INSIDE-vs-OUTSIDE the injected tree: a peer pid with a matching
  ## `mrProcessStart` is a monitored in-tree process (FINE — no downgrade, the
  ## cardinal-sin guard for legitimate intra-tree IPC); a peer pid NOT in the set,
  ## or an UNKNOWN peer, is an out-of-tree breakaway that may have read files on
  ## our behalf ⇒ the merge injects an event-loss ⇒ mcIncomplete (a conservative
  ## RE-RUN, never a false skip: missing child propagation MUST emit event-loss
  ## evidence).
  if address == nil:
    return
  var dest: array[1024, char]
  dest[0] = '\0'
  var peerPid: cint = 0
  let family = ct_macos_socket_describe(fd, address, addrLen,
    addr dest[0], csize_t(dest.len), addr peerPid)
  # Only socket families that can carry a file-serving peer are interesting:
  # AF_UNIX (local build daemons) and AF_INET/INET6 (remote/loopback services).
  # Other families (AF_ROUTE, AF_SYSTEM, …) and bad-arg (-1) returns are skipped.
  if family != AfUnix and family != AfInet and family != AfInet6:
    return
  var record = baseRecord(mrIpcConnect, moIpcConnect)
  record.result = callResult.int64
  record.flags = uint32(family)
  record.childOsPid = uint64(peerPid)        # peer pid (0 ⇒ unobtainable)
  record.path = $cast[cstring](addr dest[0]) # socket path or "ip:port"
  # A relative AF_UNIX sun_path is resolved against the cwd at connect time,
  # exactly like a relative open, so it is anchored the same way (see
  # anchoredPath). sun_path is capped at 104 bytes; the anchored record is not.
  if family == AfUnix and record.path.len > 0 and record.path[0] != '/':
    record.path = anchoredPath(AtFdCwd, cstring(record.path))
  # ROUND-2 R7 — stamp the PEER's (pid, start-time) so the merge matches an
  # in-tree peer by identity, not bare pid (a recycled peer pid with a different
  # start time is correctly out-of-tree). ROUND-2 R8 — stamp the run id (report
  # scoping) and an unguessable per-connection nonce (recorded so the merge can
  # reject a trusted-daemon report whose nonce does not match an OBSERVED
  # connection). See writer.unmonitoredSubtreeLossCount / foldBreakawayDeliveries.
  var d =
    (if family == AfUnix: "connect af_unix" else: "connect af_inet") &
    (if peerPid != 0: " peer=" & $peerPid else: " peer=unknown")
  if peerPid != 0:
    let peerStart = ct_macos_proc_start_usec(peerPid)
    if peerStart != 0:
      d.add " peerstart=" & $peerStart
  d.add runIdToken()
  if family == AfUnix:
    d.add blessedConnectToken(fd, record.path)
  # The shim's own randomness, never recorded as the program's (ROUND-2 R-D):
  # see freshConnectionNonce.
  let nonce = freshConnectionNonce(fd)
  if nonce.len > 0:
    d.add " nonce=" & nonce
  record.detail = d
  emitRecord(record)

proc recordConnectAttempt(fd: cint; address: pointer; addrLen: uint32;
    callResult: cint; err: cint) {.raises: [].} =
  ## A FAILED connect(2) to an AF_INET/AF_INET6 destination: an
  ## attempt that reached nobody, recorded as `mrConnectAttempt` with the
  ## destination in the same "ip:port" spelling `recordIpcConnect` uses. Not
  ## an `mrIpcConnect` — there is no peer to be out of tree — so the merge
  ## never derives a loss from it. Other families are skipped.
  if address == nil:
    return
  var dest: array[1024, char]
  dest[0] = '\0'
  var peerPid: cint = 0
  let family = ct_macos_socket_describe(fd, address, addrLen,
    addr dest[0], csize_t(dest.len), addr peerPid)
  if family != AfInet and family != AfInet6:
    return
  var record = baseRecord(mrConnectAttempt, moConnectAttempt)
  record.result = callResult.int64
  record.flags = uint32(family)
  record.path = $cast[cstring](addr dest[0])
  if record.path.len == 0:
    return
  record.detail = "connect-attempt af_inet errno=" & $err
  emitRecord(record)

# --- ROUND-3 S0 — Mach/XPC service-name discrimination ----------------------
#
# Close the round-2 R-C CRITICAL regression: the blunt `com.apple.*` name-prefix
# exemption (the round-2 "system baseline" filter) is trivially bypassable. ANY
# unsigned third-party process can `bootstrap_register` an arbitrary UNUSED
# `com.apple.<custom>` name (verified on macOS 26: bootstrap_register of e.g.
# `com.apple.r3residual.<pid>` returns KERN_SUCCESS from an unsigned binary). A
# monitored client that looks that name up, and to which the registering daemon
# serves a delegated file read over Mach IPC, produced NO `mrIpcConnect` record
# (the com.apple.* prefix exempted it) → a false `mcComplete` with the secret
# input absent. (research/adversarial-2026-06-round3/r3_residual.)
#
# THE DISCRIMINATOR (owner-identity vs allowlist — both evaluated):
#  * OWNER IDENTITY is the gold standard but is NOT cheaply obtainable in-process
#    for EITHER path: a `bootstrap_look_up` returns only a bare Mach SEND port,
#    and `pid_for_task` on a service port fails (KERN_FAILURE, verified) — launchd
#    brokers the connection and never exposes the server pid; `csops`/
#    CS_PLATFORM_BINARY needs that pid. The XPC create entry is LAZY (no peer, no
#    audit token until a message round-trips, which we must not force). So neither
#    path yields the owner cheaply.
#  * DATA-DRIVEN ALLOWLIST (chosen): a GENUINE `com.apple.*` service is DECLARED
#    (as a MachServices key) inside an Apple-signed launchd plist under a
#    SIP-protected directory (SipLaunchdDirs). System Integrity Protection forbids
#    even root from writing those directories, so the attacker's runtime-registered
#    name is provably ABSENT from them. We therefore exempt a `com.apple.*` lookup
#    iff its name occurs as a WHOLE TOKEN in those plists' bytes. This is strictly
#    more robust than a hand-curated allowlist (it auto-covers every real Apple
#    launchd service and cannot be evaded by choosing an allowlisted prefix).
#
# WHY THIS DOES NOT FALSE-DOWNGRADE NORMAL BUILDS (the cardinal sin): the hooks
# are INTERPOSE-ONLY (not body-patched), so they see ONLY the program's OWN direct
# `bootstrap_look_up` / `xpc_connection_create_mach_service` calls crossing an
# import stub — NEVER the pervasive libsystem-INTERNAL `com.apple.*` lookups every
# process performs at startup (those are shared-cache-internal). Empirically a
# trivial program, a normal file-reading program, and a real `cc`/`clang` compile
# make ZERO direct `com.apple.*` lookups reaching this hook, so the SIP set is
# never even built for them. The set is consulted only on the RARE deliberate
# direct lookup (e.g. a tool that talks to cfprefsd / the notification center),
# where it keeps the genuine Apple service exempt while catching the attacker's
# undeclared name.
#
# RESIDUAL (documented): the SIP set covers the launchd LaunchDaemons/LaunchAgents
# MachServices. A genuine Apple service declared ONLY in a framework XPCServices
# bundle (not in those two dirs) and looked up DIRECTLY by a program would be
# conservatively recorded → a redundant re-run (the FAIL-SAFE direction), never a
# false skip. The structural endgame remains the EndpointSecurity backend (T3c).

proc isSvcContinuationByte(c: char): bool {.inline.} =
  ## True if `c` can continue a Mach service-name token to the RIGHT. Service
  ## names use the reverse-DNS charset `[A-Za-z0-9._-]`; a binary-plist length/
  ## type marker or a separator (NUL, tab, `<`, …) is NOT in it and ends a token.
  c in {'A'..'Z', 'a'..'z', '0'..'9', '.', '_', '-'}

proc isSvcLeftBoundaryByte(c: char): bool {.inline.} =
  ## True if `c` extends a Mach service-name token to the LEFT (so the candidate
  ## is a SUFFIX of a longer token, e.g. `com.apple.cfprefsd` inside
  ## `…cfprefsd.daemon` — which must NOT count as a whole-token match). `_` is
  ## DELIBERATELY excluded: the binary-plist ASCII-string marker is 0x5f (`_`) and
  ## legitimately immediately precedes a stored service name, so it is a boundary.
  c in {'A'..'Z', 'a'..'z', '0'..'9', '.', '-'}

proc blobContainsWholeToken(blob, name: string): bool {.raises: [].} =
  ## True iff `name` occurs in `blob` as a WHOLE service-name token — i.e. not as a
  ## sub-token of a longer name. The byte before the match must not extend the
  ## token left (isSvcLeftBoundaryByte) and the byte after must not extend it right
  ## (isSvcContinuationByte). This prevents an attacker's `com.apple.cfprefsd`
  ## (a prefix of the real `com.apple.cfprefsd.daemon`) from being falsely exempted
  ## by a bare substring hit, and tolerates the binary-plist framing around a
  ## genuine name.
  if name.len == 0 or blob.len < name.len:
    return false
  var i = 0
  while i <= blob.len - name.len:
    let idx = blob.find(name, i)
    if idx < 0:
      break
    let beforeOk = idx == 0 or not isSvcLeftBoundaryByte(blob[idx - 1])
    let afterIdx = idx + name.len
    let afterOk = afterIdx >= blob.len or not isSvcContinuationByte(blob[afterIdx])
    if beforeOk and afterOk:
      return true
    i = idx + 1
  false

proc buildAppleServiceBlob() {.raises: [].} =
  ## Lazily read every SIP-protected launchd plist into the cached `appleServiceBlob`
  ## byte buffer, with the shim MUTED so the scan's OWN file I/O is not recorded as a
  ## build dependency (and cannot recurse into recording). SIP guarantees an attacker
  ## cannot inject a plist here, so a `com.apple.*` whole-token present in these bytes
  ## is a genuine system service. Called ONCE, under `machServiceLock`. A per-file /
  ## per-dir failure is swallowed (a missing/unreadable plist must never break the
  ## decision — at worst a name is treated as undeclared ⇒ a conservative re-run).
  # Capacity for the concatenated SIP plist bytes. The two launchd dirs hold
  # ~1.3 MB of plist content today; 8 MB leaves generous headroom and is allocated
  # ONLY when a direct com.apple.* lookup first reaches the hook (normal builds
  # make none, so this is never allocated for them). A name truncated at the cap is
  # treated as undeclared ⇒ a conservative re-run, never a false skip.
  const SipBlobCap = 8 * 1024 * 1024
  var buf = newString(SipBlobCap)
  var pos: csize_t = 0
  # The C helper enumerates + reads via PURE RAW SYSCALLS (SYS_open(O_DIRECTORY) +
  # SYS_getdirentries64 + SYS_open/read/close), bypassing libsystem opendir/readdir
  # entirely — under the shim BOTH dlsym and the image walk resolve a `readdir`
  # whose record layout is off by one (drops d_name's first byte), and raw syscalls
  # never fire a file-I/O hook. We still mute around the call as belt-and-suspenders.
  withShimMuted:
    for dir in SipLaunchdDirs:
      pos = ct_macos_concat_sip_plists(cstring(dir), addr buf[0],
        csize_t(SipBlobCap), pos)
  buf.setLen(int(pos))
  appleServiceBlob = buf
  appleServiceBlobBuilt = true

proc isDeclaredAppleService(name: string): bool {.raises: [].} =
  ## True if `name` is a GENUINE `com.apple.*` system service declared (as a whole
  ## token) in the SIP-protected launchd plists — and therefore EXEMPT from the
  ## breakaway downgrade. The SIP set is built once, lazily; the decision is memoised
  ## per name (bounded by MachServiceCacheCap). All under `machServiceLock`.
  shimAcquire(machServiceLock)
  defer: shimRelease(machServiceLock)
  if appleServiceDecision.hasKey(name):
    return appleServiceDecision.getOrDefault(name, false)
  if not appleServiceBlobBuilt:
    buildAppleServiceBlob()
  result = blobContainsWholeToken(appleServiceBlob, name)
  if appleServiceDecision.len >= MachServiceCacheCap:
    appleServiceDecision.clear()
  appleServiceDecision[name] = result

proc machServiceRecordable(serviceName: cstring): bool {.raises: [].} =
  ## ROUND-3 S0 — decide whether a `bootstrap_look_up` / XPC connection to
  ## `serviceName` must be RECORDED as a potential out-of-tree breakaway:
  ##  * a NON-`com.apple.*` name is ALWAYS recorded (the round-2 behaviour:
  ##    sccache/distcc/icecc/custom build daemons + the r2_xpc `com.example.*`
  ##    break) — a normal compile/link/make never resolves one directly.
  ##  * a `com.apple.*` name is recorded ONLY when it is NOT a genuine, SIP-declared
  ##    Apple system service (isDeclaredAppleService). This closes the round-3 S0
  ##    break: the attacker's unsigned-process `bootstrap_register`-ed
  ##    `com.apple.<custom>` name is absent from the SIP-protected plists ⇒ recorded
  ##    ⇒ downgrade; the real `com.apple.*` baseline stays exempt ⇒ no false
  ##    downgrade. See the threat-model block above.
  if serviceName == nil or serviceName[0] == '\0':
    return false
  let n = $serviceName
  if not n.startsWith(AppleServicePrefix):
    return true
  not isDeclaredAppleService(n)

proc emitMachBreakaway(serviceName: cstring; callResult: cint;
    peerDetail: string) {.raises: [].} =
  ## Emit the `mrIpcConnect` mach-service breakaway record (the shared body of
  ## recordMachLookup, also reused by the ROUND-4 S0' XPC peer-verification path).
  ## The CALLER owns the exemption decision (machServiceRecordable for the lookup
  ## path; an authoritative non-platform peer for the S0' path), so this function
  ## ALWAYS emits. `peerDetail` documents what is known about the peer
  ## (`peer=unknown` for a launchd-brokered send port; `peer=non-platform pid=N`
  ## for a verified forged `com.apple.*` XPC responder).
  if serviceName == nil or serviceName[0] == '\0':
    return
  var record = baseRecord(mrIpcConnect, moIpcConnect)
  record.result = callResult.int64
  record.flags = 0                              # no socket family (Mach lookup)
  record.childOsPid = 0                         # launchd-brokered peer ⇒ unknown
  record.path = $serviceName                    # the mach service name
  # ROUND-2 R8 — stamp the run id (report scoping) and an unguessable
  # per-connection nonce, mirroring recordIpcConnect, so a future cooperating
  # daemon could authenticate a breakaway report for this lookup.
  var d = "connect mach-service " & peerDetail & " service=" & $serviceName
  d.add runIdToken()
  # ROUND-2 R-D — the shim's own nonce randomness (see freshConnectionNonce).
  # A mach lookup has no descriptor, so there is nothing to remember it for.
  let nonce = freshConnectionNonce(-1)
  if nonce.len > 0:
    d.add " nonce=" & nonce
  record.detail = d
  emitRecord(record)

proc recordMachLookup(serviceName: cstring; callResult: cint) {.raises: [].} =
  ## ROUND-2 R-C — record a successful `bootstrap_look_up` / XPC mach-service
  ## connection-establishment to an OUT-OF-TREE service as an `mrIpcConnect`
  ## breakaway, the XPC/Mach-port analog of the connect(2) daemon-over-socket hook
  ## (round-1 break #1). XPC and raw Mach RPC never issue connect(2) — they
  ## resolve a service name to a send port via bootstrap + mach_msg — so the
  ## connect hook is blind to them; a monitored client that delegates a file read
  ## to an out-of-tree service (the confirmed r2_xpc break) otherwise produces a
  ## false `mcComplete`. See the runtime C doc for the full threat model.
  ##
  ## We REUSE the `mrIpcConnect` record kind so the SAME merge-time downgrade
  ## machinery (`writer.unmonitoredSubtreeLossCount` case (c)) fires with ZERO
  ## merge changes and NO wire-format change: a Mach peer pid is launchd-brokered
  ## and NOT knowable from the send port, so `childOsPid` is 0 (unknown peer) and
  ## the merge keys the downgrade on the destination (the service name). An
  ## unknown peer is treated conservatively as out-of-tree ⇒ one event-loss ⇒
  ## `mcIncomplete` (a conservative RE-RUN, never a false skip) — the same
  ## downgrade-on-uncertainty stance as the INET-peer-unknown connect(2) case.
  ##
  ## The CARDINAL-SIN guard lives in `machServiceRecordable` (ROUND-3 S0): a
  ## NON-`com.apple.*` service, OR a `com.apple.*` name NOT declared in the
  ## SIP-protected launchd plists (the attacker's forged name), is recorded; the
  ## genuine SIP-declared `com.apple.*` baseline is exempt, so a normal build —
  ## which makes NO direct `com.apple.*` lookups through this interpose-only hook —
  ## is NEVER downgraded. Pre-init / muted lookups never reach here (the hooks bail
  ## on `not initialized` / `disabled > 0`).
  if serviceName == nil or serviceName[0] == '\0':
    return
  if not machServiceRecordable(serviceName):
    return
  emitMachBreakaway(serviceName, callResult, "peer=unknown")

proc recordLibraryLoad(path: cstring) {.raises: [].} =
  ## Record a dyld-mapped DEPENDENT DYLIB (or a dlopen'd image) as a CONTENT
  ## (read) dependency — round-1 break #4 (a real clang/ld64 link mmaps ~620
  ## toolchain dylibs — libLLVM, libclang-cpp, … — that NEVER pass through the
  ## hooked open) plus the dlopen arm of break #7. dyld maps these via low-level
  ## kernel mmap, bypassing every open/openat hook, so the ONLY way to see them is
  ## the `_dyld` add-image callback (see `repro_hook_dyld_add_image`).
  ##
  ## The record carries the dylib's REAL on-disk path and uses `observationKind ==
  ## moFileRead` so that an existing read-dependency consumer fingerprints the
  ## dylib BYTES — directly closing the stale-cache hole (an in-place
  ## libclang.dylib upgrade beside a stable driver path MUST bust the cache). The
  ## distinct `mrLibraryLoad` record kind keeps it identifiable for inspection and
  ## for the no-flooding tests. The aggressive FILTER (the runtime C helper) has
  ## already dropped the ~600-image system baseline, so this fires only for real
  ## non-system on-disk dylibs — no gratuitous noise.
  if path == nil or path[0] == '\0':
    return
  var record = baseRecord(mrLibraryLoad, moFileRead)
  record.path = $path
  record.detail = "library-load dyld-image"
  emitRecord(record)

proc repro_hook_dyld_add_image*(mh: pointer; slide: int)
    {.exportc, cdecl, dynlib.} =
  ## dyld add-image callback (T3b). Registered via
  ## `_dyld_register_func_for_add_image` in the shim constructor: dyld invokes it
  ## ONCE for every image already loaded at registration time (the executable's
  ## full dependent-dylib closure — complete here because dyld maps all static
  ## dependencies BEFORE running initializers/this constructor) AND again for
  ## every future `dlopen`. A single code path therefore covers BOTH break #4 (the
  ## static toolchain-dylib closure) and the dlopen arm of break #7.
  ##
  ## SAFETY (this runs in dyld's image-loading context, dyld holding its loader
  ## lock):
  ##   * fail-safe: bail before the recording runtime is live (`initialized`).
  ##   * reentrancy: if a record-emit ever re-entered dyld (it should not — it does
  ##     only file I/O), `emitRecord` raises `disabled` for its append, so a nested
  ##     callback sees `disabled > 0` and bails — no loop.
  ##   * deadlock: all work is MINIMAL and dyld-free — the C classifier uses dladdr
  ##     + a raw stat (never the `_dyld` image walk), and the emit is plain file
  ##     I/O. No heavy work, no dlopen, no symbol resolution here.
  if not initialized or bypassEvidence():
    return
  hookScope()
  var buf: array[1024, char]
  buf[0] = '\0'
  # ROUND-2 R6 — the filter now realpath-CANONICALISES the candidate path (so a
  # `..`-laden or /private/var/…/usr/lib/… path cannot dodge/falsely-trip the
  # baseline prefix tests). realpath's internal lstat is body-patched, so we MUTE
  # the shim around the C call: a muted lstat forwards without recording (no
  # recursion), and we un-mute before recordLibraryLoad so the library-load record
  # is actually emitted.
  muteBegin()
  let recordable = ct_macos_dyld_image_dep_path(mh, addr buf[0], csize_t(buf.len)) != 0
  muteEnd()
  if recordable:
    recordLibraryLoad(cast[cstring](addr buf[0]))
    # This image is NON-SYSTEM (it passed the same /usr/lib + /System +
    # shared-cache + shim filter the library-load record uses), so its slid
    # __TEXT range is registered for entropy caller-attribution -- whether it is
    # a LINK-TIME dependency or a DLOPEN'd one, and wherever it is installed.
    #
    # Rounds 3 and 4 exempted link-time images under a "toolchain" prefix
    # (/nix/store, /opt/homebrew, /usr/local, the Xcode trees), on the premise
    # that a Nix clang's libLLVM/libc++ draw only benign temp-name entropy. That
    # decided, by path and on macOS only, what the CONSUMER decides per tool
    # with a stated justification (reprobuild's entropy blessings, attributed
    # through the pid's `mrProcessExec`): clang's temp-file draw in libLLVM was
    # seen and discarded, and an edge with no blessing published over it, while
    # the Linux preload shim reports the very same draw. The startup baseline
    # the cardinal-sin guard exists for lives in /usr/lib and the shared cache,
    # never in a registered image, so it stays excluded. The rule: an entropy
    # draw is reported as non-deterministic when its return address lies in
    # a non-system image (the main executable, or any image not under
    # /usr/lib or /System, not in the shared cache and not this shim), and no
    # install prefix such as /nix/store or /opt/homebrew is exempt.
    # getsegmentdata is a lock-free memory walk, safe in the dyld add-image
    # callback.
    ct_macos_register_nonsystem_image(mh)

proc repro_monitor_shim_init*(configPath: cstring): cint {.exportc, dynlib.} =
  if not locksReady:
    initLock(initLockVar)
    initLock(recordLock)
    initLock(fdLock)
    initLock(dirLock)
    initLock(mmapLock)
    initLock(canonicalLock)   # ROUND-2 R4 — guards the realpath memo
    initLock(observedLock)    # ROUND-2 R-D — guards the observed-input dedup set
    initLock(machServiceLock) # ROUND-3 S0 — guards the SIP Apple-service set/memo
    # Keeps a fork child of a multi-threaded process off the locks a vanished
    # parent thread held at the fork (see `repro_macos_atfork_child`). Once per
    # process: a fork child inherits the registration. A failed registration
    # leaves the shim as it was before these handlers existed.
    discard pthread_atfork(cast[pointer](repro_macos_atfork_prepare),
      cast[pointer](repro_macos_atfork_parent),
      cast[pointer](repro_macos_atfork_child))
    locksReady = true
  acquire(initLockVar)
  defer: release(initLockVar)
  if initialized:
    return 0
  withShimMuted:
    # This route's capture settings as the launcher left them, before program
    # code can change the environment; exec and spawn hooks hand them to
    # children (`repro_macos_env_with_preload`).
    reproMacosSnapshotRouteSeeds()
    fragmentDir = getEnv("REPRO_MONITOR_FRAGMENT_DIR")
    # `shimInterestFromEnv`, not `parseInterestTokens`: a value naming nothing
    # this build knows is read as "capture everything" rather than "capture
    # nothing". The shim has no way to refuse, and only one of the two readings
    # can be wrong in a direction the host filter cannot undo.
    gInterest = shimInterestFromEnv(getEnv("REPRO_MONITOR_INTEREST"))
    # The fragment directory, pinned: the blessed daemon's pin is read
    # through this handle and every fragment is written through it, so a
    # forged pin can only govern records that land beside it, never in the
    # host's directory (io_mon/writer, `openFragmentDirHandle`).
    var fragDirFd: cint = -1
    if fragmentDir.len > 0:
      createDir(extendedPath(fragmentDir))
      fragDirFd = openFragmentDirHandle(fragmentDir)
    # ROUND-2 R8 — capture the invocation run id for report authentication.
    runId = getEnv("REPRO_MONITOR_SESSION")
    # The blessed daemon connection (io_mon/blessed_daemon), read once. An
    # unset variable blesses nothing; a set one that does not parse blesses
    # nothing either, and every connect it would have covered says so.
    let blessedValue = getEnv(BlessedDaemonEnvVar)
    if blessedValue.len > 0:
      let parsed = parseBlessedDaemon(blessedValue)
      if parsed.blessed.isSome:
        gBlessedEndpoint = parsed.blessed.get.endpoint
        # Honoured only when the host's pin, read through the pinned
        # directory, is exactly this value. No usable pin fails closed.
        let pin =
          if fragDirFd >= 0: readBlessedPinAt(fragDirFd)
          else: BlessedPinRead()
        if not pin.ok:
          gBlessedVerdict = "unverified"
        elif pin.content != blessedPinContent(blessedValue):
          gBlessedVerdict = "diverged"
        else:
          enableBlessedClients(parsed.blessed.get.clients)
      else:
        gBlessedRefused = true
    # ROUND-5 F — publish the run token to the fragment writer so the kill-before-
    # flush markers are run-scoped (dropStaleRunRecords drops a stale run's markers
    # in a reused fragment dir, so a prior killed run cannot false-downgrade this one).
    setFragmentRunToken(runIdToken())
  # Record the constructor thread as the "main" thread. Its fragment batch is
  # flushed by the dyld process-exit destructor; worker threads (which the
  # destructor cannot reach safely) flush and close per record in emitRecord. Init
  # runs in the dyld constructor, single-threaded, so this captures the main
  # thread id before any worker thread can emit.
  mainThreadId = currentThreadId()
  # ROUND-2 R6 — capture the shim's OWN (mach_header, realpath) NOW, single-threaded
  # at init and BEFORE the body-patch install / add-image registration, so the
  # library-load filter excludes our shim by unspoofable identity (header pointer /
  # exact realpath) rather than the round-1 substring test that false-dropped
  # genuine dependency dylibs whose path merely contained "librepro_monitor_shim".
  # realpath here reaches genuine libsystem (body-patch is not yet installed and the
  # interpose wrappers passthrough while runtime_ready is 0), so it cannot recurse.
  ct_macos_capture_shim_image()
  # ROUND-2 R-D — capture the main executable's __TEXT range NOW (single-threaded,
  # before runtime_ready) so the entropy hooks can attribute a caller to the
  # program's OWN code by a pure pointer-range compare — the crash-safe
  # cardinal-sin guard (see ct_macos_addr_in_program).
  ct_macos_capture_main_image()
  # ROUND-5 D — scan the main executable's own code for inline `svc #0x80`. A binary
  # that issues file syscalls DIRECTLY (Go / musl-static / an adversarial probe)
  # bypasses every interpose + body-patch hook, so the monitor cannot prove it saw
  # the binary's file I/O — a structural blind spot of the in-process interpose
  # backend. Scanned once here (single-threaded, before runtime_ready).
  ct_macos_scan_main_text_for_raw_syscall()
  initialized = true
  recordProcessStart()
  # If the scan found inline raw syscalls, downgrade this process to mcIncomplete
  # (conservative re-run) rather than silently publish mcComplete minus the reads it
  # issued via svc. This is the honest fail-safe until the kernel-sourced
  # EndpointSecurity backend (which observes below the libsystem/raw-syscall split)
  # ships. A normal dynamically-linked build tool routes every syscall through
  # libsystem and scans clean, so this never false-downgrades a normal build.
  if ct_macos_main_text_has_raw_syscall():
    var rawSysRec = baseRecord(mrEventLoss, moEventLoss)
    rawSysRec.detail = "monitored binary issues inline raw syscalls; interpose " &
      "cannot observe its file I/O (raw-syscall blind spot; EndpointSecurity backend)"
    emitRecord(rawSysRec)
  result = 0

proc repro_monitor_shim_flush*(): cint {.exportc, dynlib.} =
  ## Flush the calling thread's in-flight fragment batch to disk. The fragment
  ## writer batches frames into a per-thread buffer that is otherwise only
  ## flushed on overflow / 100 ms age / key change. A process that does a small
  ## amount of I/O and exits promptly (the common body-patch case — a tiny
  ## tool that opens a few files and returns) would otherwise lose its buffered
  ## records, so we flush explicitly here (and from the destructor below).
  ## A re-entry skip not yet reported is reported first (`reportPendingReentry`).
  if initialized and disabled == 0:
    reportPendingReentry()
    # `exit` from a signal handler run between a hook's call and its record
    # reaches the destructor's flush on that thread with the record unmade.
    reportAbandonedForwards()
  withShimMuted:
    closeFragmentSlot()
  result = 0

proc repro_monitor_shim_shutdown*(): cint {.exportc, dynlib.} =
  ## Flush + close the calling thread's fragment slot on shutdown so no
  ## buffered records are dropped.
  withShimMuted:
    closeFragmentSlot()
  result = 0
when defined(ioMonPrivateHeapSelftest):
  # Test-only: export the private heap's self-test, which takes and reclaims
  # the heap's locks the way a fork child would, and so must never be callable
  # in a shipped shim (it is not in the export list of macos_interpose.nim.cfg).
  {.passL: "-Wl,-exported_symbol,_repro_macos_private_heap_selftest".}

when defined(ioMonShimMuteTest):
  # Test-only (`-d:ioMonShimMuteTest`), never in a shipped shim: leave the
  # calling thread in the state of one inside the shim's own muted region, so
  # a test can make a write the capture does not see (the breakaway report
  # forgery fixture). Exported only because the build's `repro_test_*`
  # export pattern matches it.
  proc repro_test_shim_mute_current_thread() {.exportc, cdecl, dynlib.} =
    inc disabled
  proc repro_test_shim_unmute_current_thread() {.exportc, cdecl, dynlib.} =
    if disabled > 0:
      dec disabled

# NO ENTRY POINT TURNS RECORDING OFF. The shim used to export
# `repro_monitor_shim_disable_current_thread` / `_enable_current_thread`;
# any monitored program could look them up and call them, and the shim then
# recorded nothing for that thread and reported no loss, so the capture was
# graded complete without those records. They are removed: only the shim's
# own muted regions (`muteBegin`) raise `disabled`. The Linux shim
# made the same change; its live test is
# `tests/linux/test_io_mon_program_cannot_disable_recording.nim`.
proc repro_monitor_shim_version*(): cstring {.exportc, dynlib.} =
  "repro_monitor_shim_m11"

# --- T2 content/metadata recording helpers (round-1 breaks #3/#5/#7) ---
#
# Each new hook family routes through ONE of these helpers, mirroring the
# recordOpen/recordPathProbe/recordSpawn pattern (DRY: one record-builder per
# record classification).

proc recordContentCopy(callResult: cint; src, dst, detail: string) {.raises: [].} =
  ## Classify a clonefile/link/copyfile-CLONE as a CONTENT (read) dependency on
  ## the SOURCE plus an output WRITE on the DESTINATION. An APFS clonefile clone
  ## reads ZERO source bytes (copy-on-write) and a hardlink merely aliases the
  ## inode, so the call itself is the ONLY evidence the source content is a
  ## dependency (round-1 break #3). Only a successful call (result == 0)
  ## consumes the source / materialises the destination; the result is recorded
  ## so the consumer can tell. Empty path components (e.g. an unmapped fd) are
  ## skipped rather than recording a blank dependency.
  if src.len > 0:
    var rd = baseRecord(mrFileRead, moFileRead)
    rd.path = src
    rd.result = callResult.int64
    if detail.len > 0: rd.detail = detail & " src"
    emitRecord(rd)
  if dst.len > 0:
    var wr = baseRecord(mrFileWrite, moFileWrite)
    wr.path = dst
    wr.result = callResult.int64
    if detail.len > 0: wr.detail = detail & " dst"
    emitRecord(wr)

proc recordDirEnumByFd(fd: cint; detail: string) {.raises: [].} =
  ## Record a directory enumeration keyed on an OPEN dir fd (getattrlistbulk /
  ## getdirentries). opendir/readdir are already hooked, but these bulk-scan a
  ## dir via a plain open()ed fd with no readdir call; the dir open IS captured
  ## (so pathForFd resolves the dir), and we add a directory-enumerate record to
  ## match the opendir/readdir granularity. Per-child name extraction from the
  ## packed attribute buffer is deferred (T2 left per-entry records partial).
  let p = pathForFd(fd)
  if p.len == 0:
    return
  var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
  record.path = p
  record.result = 1
  # ROUND-4 RW2 (break D1) — stamp the enumerated directory's mtime+size via a raw
  # fstat on the dir fd (reentrancy-free). getdirentries/getattrlistbulk refill in
  # BATCHES (this fires once per syscall, not per entry), so the cost is bounded —
  # and scandir's libsystem-internal opendir is body-patch-only (no DIR* tracked),
  # so this fd arm is what carries the dir-mtime for the scandir/bulk path. A
  # net-zero add+remove bumps the mtime, making the swap detectable.
  var mtime, size: uint64
  if ct_macos_fd_mtime_size(fd, addr mtime, addr size):
    record.detail = metaSuffix(detail, mtime, size)
  else:
    record.detail = detail
  emitRecord(record)

proc recordCanonicalTarget(fd: cint; original: cstring;
    obs: MonitorObservationKind) {.raises: [].} =
  ## After a successful open, resolve the fd's canonical real path via
  ## fcntl(F_GETPATH). When it differs from the caller-supplied path the open
  ## traversed a SYMLINK, a /.vol/<dev>/<inode> firmlink, OR — ROUND-3 S2a/S2b — a
  ## `dirfd`-relative (`openat`) or cwd-relative path that names the file only by a
  ## bare/relative component: record an ADDITIONAL file dependency on the resolved
  ## ABSOLUTE target and re-point the fd→path map at it, so subsequent reads/writes
  ## — and the dependency set — name the REAL canonical file, not the opaque
  ## link/inode or unmatchable relative path. fcntl is not hooked (raw syscall), so
  ## this is reentrancy-free.
  ##
  ## ROUND-3 S2b — this now runs for ALL successful opens (READ and WRITE), not only
  ## read-ish opens. A WRITE open via `openat(dirfd, "rel/out", …)` or a relative
  ## cwd path otherwise recorded its OUTPUT under a bare/relative path that no
  ## consumer's canonical cache key matches (a false cache hit / stale artifact).
  ## The companion carries the open's OWN observation kind (`obs`) so a write
  ## target's canonical companion stays a WRITE (moFileWrite) and a read target's an
  ## INPUT (moFileOpen) — the canonicalisation is ADDITIVE and never reclassifies.
  ## F_GETPATH is a single cheap raw fcntl (no realpath cost on this hot path).
  if fd < 0:
    return
  var buf: array[1024, char]
  if ct_macos_fd_real_path(fd, addr buf[0], csize_t(buf.len)) == 0:
    return
  let canonical = $cast[cstring](addr buf[0])
  if canonical.len == 0 or (original != nil and canonical == $original):
    return
  updateFdPath(fd, cstring(canonical))
  var record = baseRecord(mrFileOpen, obs)
  record.path = canonical
  record.result = fd.int64
  record.detail = "resolved-target"
  emitRecord(record)

proc recordFailedOpenCanonical(callResult: cint; path: cstring;
    flags: cint) {.raises: [].} =
  ## ROUND-5 P1 — a FAILED open (ENOENT) is a negative-existence dependency: an
  ## `open("foo.h")` that misses now, but whose later appearance changes the build
  ## (the include-search miss/hit universal to compilers). recordOpen already emits
  ## the RAW failed open (result < 0), but — with no fd — the F_GETPATH companion
  ## (recordCanonicalTarget, live-fd only) never runs, so the raw string is recorded
  ## verbatim: unanchored (relative) or un-firmlinked (/tmp vs /private/tmp). We add a
  ## canonical companion matching the F_GETPATH spelling the file would get
  ## once it exists, so a realpath-keying consumer matches the SAME key across the
  ## absent-open → present-read transition. The hook passes the path already
  ## anchored (anchoredPath: on the cwd, or on the dirfd's directory for openat).
  if callResult >= 0 or path == nil:
    return
  let raw = $path
  if raw.len == 0:
    return
  let canonical = lexicalCanonicalPathFor(raw)
  if canonical.len == 0 or canonical == raw:
    return
  var record = baseRecord(mrFileOpen, observationForOpen(flags))
  record.result = callResult.int64
  record.flags = uint32(flags)
  record.path = canonical
  record.detail = "canon=lexical"
  emitRecord(record)

proc recordCanonicalProbe(callResult: cint; path: cstring) {.raises: [].} =
  ## For a successful lstat of a SYMLINK, ALSO record a path-probe on the
  ## realpath-resolved target (round-1 break #7 / mcapSymlink): editing the
  ## target while the link is unchanged must remain a visible dependency.
  ## realpath's internal lstat calls are body-patched, so the canonicalisation is
  ## done with the shim MUTED (disabled>0) to avoid recursion; the probe is then
  ## emitted with the shim un-muted.
  if callResult != 0 or path == nil:
    return
  var buf: array[1024, char]
  var ok = false
  withShimMuted:
    ok = ct_macos_canonical_path(path, addr buf[0], csize_t(buf.len)) != 0
  if not ok:
    return
  let canonical = $cast[cstring](addr buf[0])
  if canonical.len == 0 or canonical == $path:
    return
  recordPathProbe(callResult, cstring(canonical), 0, "resolved-target")

proc recordCanonicalPathProbe(callResult: cint; path: cstring; mode: cint;
    detail: string) {.raises: [].} =
  ## ROUND-2 R4 — for a SUCCESSFUL stat/lstat/fstatat/access probe whose raw path
  ## is NON-CANONICAL, ALSO record a path-probe on the realpath-canonical form, so
  ## a metadata-only dependency (existence/mtime — HUGE in builds: make/ninja mtime
  ## checks, compiler include-search via access/stat, `configure`'s `test -f`)
  ## stays matchable when the consumer keys on the canonical path. Round 1
  ## canonicalised OPENS (the F_GETPATH companion) but the PATH-PROBE family
  ## recorded the RAW path verbatim, so `/dir/./file`, a case-folded `FILE.TXT` on
  ## case-insensitive APFS, a mid-path symlink, or a relative-after-chdir path never
  ## matched a canonical cache key ⇒ a changed dependency was MISSED → a false skip
  ## (research/.../r2_path). We record BOTH the as-passed (recordPathProbe in the
  ## caller) AND the canonical path here, mirroring the open #7/#8 dual record, so a
  ## consumer keyed on EITHER matches.
  ##
  ## Perf is bounded (stat storms are large): a SUCCESS resolves via the realpath
  ## memo in canonicalPathFor. `detail` carries the as-passed probe's (dev, ino) so
  ## the canonical companion is inode-matchable too.
  ##
  ## ROUND-5 P1 — a FAILED probe (ENOENT: stat/lstat/access of a MISSING file — a
  ## real negative-existence dependency, universal in compiler include-path search)
  ## has no fd and realpath would itself ENOENT, so lexicalCanonicalPathFor
  ## canonicalises the missing path
  ## (firmlink + dot-collapse, after resolving the directory through any "..")
  ## to the SAME spelling F_GETPATH yields for
  ## the file once it appears. Without this the raw string was recorded verbatim —
  ## unanchored (relative) or un-firmlinked (/tmp vs /private/tmp) — so the absent
  ## probe and a later existent read keyed differently ⇒ false cache hit. Tagged
  ## `canon=lexical` (vs the success `resolved-target`) so the two are distinguishable
  ## on the wire.
  if path == nil:
    return
  let raw = $path
  if raw.len == 0:
    return
  if callResult == 0:
    let canonical = canonicalPathFor(raw)
    if canonical.len == 0 or canonical == raw:
      return
    recordPathProbe(callResult, cstring(canonical), mode,
      (if detail.len > 0: detail & " resolved-target" else: "resolved-target"))
  else:
    let canonical = lexicalCanonicalPathFor(raw)
    if canonical.len == 0 or canonical == raw:
      return
    recordPathProbe(callResult, cstring(canonical), mode,
      (if detail.len > 0: detail & " canon=lexical" else: "canon=lexical"))

proc recoverNamedFdFile(fd: cint; kind: FdKind; detail: string): bool
    {.raises: [].} =
  ## ROUND-3 S1c / ROUND-5 B — resolve an fd that has NO in-tree open record to
  ## its backing NAMEABLE file (a regular file or a char/block device) via F_GETPATH,
  ## record a content READ on the recovered canonical path, and re-point the fd→path
  ## map so later reads take the fast path. Returns true iff a named file was
  ## recorded. Returns false — WITHOUT any record — for a socket / pipe / directory /
  ## unnameable object (kind not file-like) or a failed F_GETPATH; the CALLER decides
  ## what a non-file means in its context: a read(2) of an inherited unnameable source
  ## is an opaque IPC channel (classifyEmptyFdRead downgrades), whereas an mmap simply
  ## has nothing to name and records nothing (an mmap is not an IPC channel — it must
  ## NOT trigger the IPC-channel downgrade). ONE F_GETPATH-recovery recorder shared by
  ## both paths (DRY). `kind` is passed in so the caller's single fstat is reused.
  if kind notin {fkRegular, fkCharDevice, fkBlockDevice}:
    return false
  var buf: array[1024, char]
  if ct_macos_fd_real_path(fd, addr buf[0], csize_t(buf.len)) == 0:
    return false
  let resolved = $cast[cstring](addr buf[0])
  if resolved.len == 0:
    return false
  updateFdPath(fd, cstring(resolved))   # future reads/writes take the fast path
  var record = baseRecord(mrFileRead, moFileRead)
  record.path = resolved
  record.result = 0
  record.flags = uint32(fd)
  record.detail = detail
  emitRecord(record)
  true

proc rememberSharedMmap(callResult: pointer; length: csize_t; prot: cint;
    path: string) {.raises: [].} =
  ## After a successful file-backed MAP_SHARED mmap with a stable
  ## path, publish the range to the pure-C mprotect gate and remember the path in
  ## Nim. The C publish can fail when the fixed table is full; that fails closed
  ## (no later mprotect write evidence) rather than risking a false attribution.
  if callResult == nil or length == 0 or path.len == 0:
    return
  let start = cast[uint](callResult)
  let finish = rangeEnd(start, length)
  if finish <= start:
    return
  if reproSharedMmapAdd(callResult, length) == 0:
    return
  shimAcquire(mmapLock)
  for m in sharedMmaps.mitems:
    if m.start == start and m.finish == finish and m.path == path:
      if (prot and ProtWrite) != 0:
        m.mprotectWriteEmitted = true
      shimRelease(mmapLock)
      return
  sharedMmaps.add SharedMmapRange(
    start: start,
    finish: finish,
    path: path,
    mprotectWriteEmitted: (prot and ProtWrite) != 0)
  shimRelease(mmapLock)

proc emitMprotectPromotions(adr: pointer; length: csize_t) {.raises: [].} =
  ## Called ONLY from the C-gated mprotect thunk after a successful
  ## mprotect(..., PROT_WRITE) intersects at least one tracked MAP_SHARED file
  ## mapping. Deduping is per tracked mapping/path, so repeated mprotect calls on
  ## the same range do not produce duplicate writes.
  if adr == nil or length == 0:
    return
  let start = cast[uint](adr)
  let finish = rangeEnd(start, length)
  if finish <= start:
    return
  var writes: seq[SharedMmapRange] = @[]
  shimAcquire(mmapLock)
  for m in sharedMmaps.mitems:
    if not m.mprotectWriteEmitted and
        rangesIntersect(start, finish, m.start, m.finish):
      m.mprotectWriteEmitted = true
      writes.add m
  shimRelease(mmapLock)
  for m in writes:
    var record = baseRecord(mrFileWrite, moFileWrite)
    record.path = m.path
    record.result = 0
    record.detail = "mprotect MAP_SHARED promoted writable"
    emitRecord(record)

proc forgetSharedMmaps(adr: pointer; length: csize_t) {.raises: [].} =
  ## Cleanup for successful munmap calls that intersect the C range table. We drop
  ## every intersecting Nim entry rather than trying to split partial unmaps:
  ## losing future promotion evidence is safer than keeping stale same-address
  ## attribution after the kernel has unmapped any part of the old range.
  if adr == nil or length == 0:
    return
  let start = cast[uint](adr)
  let finish = rangeEnd(start, length)
  if finish <= start:
    return
  shimAcquire(mmapLock)
  var kept: seq[SharedMmapRange] = @[]
  for m in sharedMmaps:
    if not rangesIntersect(start, finish, m.start, m.finish):
      kept.add m
  sharedMmaps = kept
  shimRelease(mmapLock)

proc recordMmap(callResult: pointer; length: csize_t; prot, flags, fd: cint)
    {.raises: [].} =
  ## Classify an `mmap` of a FILE-backed fd (fd >= 0). An mmap can carry THREE facts
  ## no other syscall does, all handled here:
  ##
  ##  * ROUND-5 B — a mapping READS the file's bytes straight through the page
  ##    cache with NO read(2). When the fd was opened IN-TREE the open hook already
  ##    recorded the dependency, but an fd opened OUT-OF-TREE (inherited across exec
  ##    or passed via SCM_RIGHTS) and consumed ONLY via mmap left the dependency
  ##    INVISIBLE → a false `mcComplete` with the input absent (research/adversarial-
  ##    2026-07-round5/ipc F3_client/F2_client). We recover the backing path via
  ##    F_GETPATH (`classifyEmptyFdRead`, the SAME S1c machinery the read hook uses)
  ##    and record a content READ. Anti-flood: PROT_EXEC maps (dyld/JIT code) are
  ##    skipped — a code map is never a plain data input and dependent-dylib loads
  ##    are already the T3b library-load capture's job; and an IN-TREE fd
  ##    (`pathForFd` non-empty, e.g. G_intree_mmap) is skipped because its open
  ##    already covers the read — no double-record.
  ##  * ROUND-2 R9 — a MAP_SHARED|PROT_WRITE mapping mutates the file's CONTENT with
  ##    NO write(2)/pwrite(2) (ld64 writes its output executable this way; r2_mmap
  ##    probeC), so the open alone does not convey the write.
  ##  * A MAP_SHARED mapping made read-only at mmap time can be turned
  ##    writable LATER via `mprotect(PROT_WRITE)` and mutated with no write(2) and no
  ##    PROT_WRITE-at-mmap. We still do NOT over-record read-only MAP_SHARED here:
  ##    that would misclassify a genuine INPUT as an output. Instead, when a stable
  ##    path exists, this proc tracks the mapping range in a fixed C gate and a Nim
  ##    path table; the mprotect thunk forwards first and enters Nim only after the
  ##    C gate proves the successful PROT_WRITE range intersects one of these maps.
  ##
  ## Anonymous / fd-less mappings never reach here: the C thunk `repro_wrap_mmap`
  ## forwards every `fd < 0` mapping via the raw syscall WITHOUT entering Nim — the
  ## crash guard (libmalloc issues only anonymous maps; entering Nim there touches a
  ## dyld TLV that re-enters the allocator → heap corruption). See that thunk.
  if callResult == cast[pointer](-1) or fd < 0:   # MAP_FAILED or no backing fd
    return
  if (flags and MapAnon) != 0:                    # anonymous: no file backing
    return
  # ROUND-3 S1b — an shm object is NOT a regular file the open hook saw. A read-only
  # MAP_SHARED mapping of one IS a content read (the consumer reads the producer's
  # bytes via a plain memory load, no read(2) — research/.../r3_channel/
  # probeC_shm_consumer.c); record it on the shm name (the shm_open already emitted
  # the out-of-tree provenance the merge downgrades on). A writable shm mapping is
  # the PRODUCER side and carries no file dependency. Either way an shm fd is fully
  # handled here and is never treated as a regular file below.
  let shm = shmNameForFd(fd)
  if shm.len > 0:
    if (prot and ProtWrite) == 0:
      var rd = baseRecord(mrFileRead, moFileRead)
      rd.path = "shm:" & shm
      rd.result = 0
      rd.flags = uint32(fd)
      rd.detail = "shm-mmap MAP_SHARED|PROT_READ"
      emitRecord(rd)
    return
  # ROUND-5 B — capture the file content a mapping reads. Skip PROT_EXEC code
  # maps; an IN-TREE fd is already covered by its open, so recover + record ONLY the
  # OUT-OF-TREE fd (pathForFd empty). recoverNamedFdFile F_GETPATH-resolves a NAMED
  # regular/device fd, emits the read, AND re-points fdPaths — so the Break-G
  # write-intent below (and any later read(2)) sees the resolved path on the fast
  # path. Unlike classifyEmptyFdRead it does NOT downgrade a socket/pipe fd: an mmap
  # of an unnameable object simply has nothing to name (an mmap is not an IPC
  # channel), so it records nothing rather than false-flagging an opaque channel.
  if (prot and ProtExec) == 0 and pathForFd(fd).len == 0:
    var mdev, mino: uint64
    var mkind: FdKind
    if ct_macos_fd_dev_ino_kind(fd, addr mdev, addr mino, addr mkind):
      discard recoverNamedFdFile(fd, mkind, "mmap-inherited-fd")
  var mappedPath = pathForFd(fd)
  if (flags and MapShared) != 0 and mappedPath.len > 0:
    rememberSharedMmap(callResult, length, prot, mappedPath)

  # ROUND-2 R9 — a MAP_SHARED|PROT_WRITE file mapping mutates the file's CONTENT with
  # NO write(2) (ld64 writes its output executable this way). Record an output WRITE.
  if (flags and MapShared) != 0 and (prot and ProtWrite) != 0:
    if mappedPath.len > 0:
      var record = baseRecord(mrFileWrite, moFileWrite)
      record.path = mappedPath
      record.result = 0
      record.flags = uint32(fd)
      record.detail = "mmap-write MAP_SHARED|PROT_WRITE"
      emitRecord(record)

proc repro_hook_mprotect_promote*(adr: pointer; length: csize_t; prot: cint)
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence() or (prot and ProtWrite) == 0:
    return
  hookScope()
  emitMprotectPromotions(adr, length)

proc repro_hook_munmap_cleanup*(adr: pointer; length: csize_t)
    {.exportc, cdecl, dynlib.} =
  if not initialized or shouldBypass():
    return
  hookScope()
  forgetSharedMmaps(adr, length)

proc recordSetexecExec(attrp: pointer; path: cstring;
    pathSearched: bool) {.raises: [].} =
  ## If a posix_spawn(p) sets POSIX_SPAWN_SETEXEC it REPLACES the calling
  ## process image and NEVER returns on success — so (mirroring repro_hook_execve
  ## exactly) emit the exec record AND FLUSH it BEFORE the forward, else the
  ## record dies with the old image's in-flight fragment batch and the launched
  ## binary's dependency is lost (round-1 break #2). `childOsPid` is set to
  ## this pid: a SETEXEC re-images THIS process, and T0's exec-coverage check
  ## (writer.unmonitoredSubtreeLossCount) then downgrades completeness to a
  ## conservative re-run if the new image is un-injectable (no post-exec
  ## process-start), while an injectable child re-loads the shim and is captured.
  if not ct_macos_spawnattr_has_setexec(attrp):
    return
  var record = baseRecord(mrProcessExec, moExecute)
  if path != nil:
    record.path = anchoredExecPath(path, pathSearched)
  record.childOsPid = uint64(c_getpid())
  record.detail = "posix_spawn-setexec"
  emitRecord(record)
  discard repro_monitor_shim_flush()

const
  # copyfile(3) clone-mode flags (<copyfile.h>): these clone via the APFS CoW
  # path and issue NO internal open/read on the source, so the source dependency
  # is invisible unless recorded. The DATA/ALL data modes DO open+read
  # internally (already captured), so we record only for the clone modes to avoid
  # double-counting (round 1 verified that path as already covered).
  CopyfileClone = 1'u32 shl 24
  CopyfileCloneForce = 1'u32 shl 25

# --- ROUND-3 S1 — content-channel recorders ---------------------------------
#
# Close the round-3 S1 false negatives (research/adversarial-2026-06-round3):
# CONTENT that reaches a build WITHOUT a hooked read(2) of a named file —
# extended-attribute values (S1a), POSIX shared memory (S1b), inherited
# socket/pipe fds (S1c), FIFOs and the sendfile/pread/readv zero-copy/positioned
# reads (S1d). Two response classes, mirroring the round-2 split:
#   * RECORD (no downgrade): an xattr read is a precise, attributable dependency
#     (resolved path + attr name) and a sendfile/pread/readv is a normal content
#     read on a NAMED in-tree file — these are added to the dependency set exactly
#     like a read(2), never downgraded.
#   * DOWNGRADE (reuse the IPC-breakaway machinery): a shm object / FIFO / inherited
#     socket-pipe whose producer is OUT OF THE MONITORED TREE is an INVISIBLE input
#     ⇒ emit an `mrExternalContent` the merge pairs against the in-tree create/write
#     side; an UNPAIRED consume injects one event-loss ⇒ `mcIncomplete` (a
#     conservative re-run). The CARDINAL-SIN GUARD is the pairing: an shm/FIFO a
#     monitored process itself created+fed is fully accounted for and NEVER
#     downgrades (see writer.externalContentLossCount).

proc isSystemShmName(name: string): bool {.raises: [].} =
  ## ROUND-4 S1' — true for a GENUINE SYSTEM shm object the OS/libsystem maps on
  ## every process. Exempted from the out-of-tree downgrade so a normal build is
  ## never falsely flagged (the cardinal-sin guard). Matches the EXACT whole name
  ## against `SystemShmExactNames` — NOT a prefix — closing the round-4 S1' re-break
  ## where an `apple.shm.evil` out-of-tree object slipped through the old prefix
  ## carve-out (the same exempt-by-name weakness as S0). A leading '/' is stripped
  ## first (shm names are conventionally `/name`).
  let n = if name.len > 0 and name[0] == '/': name[1 .. ^1] else: name
  for sys in SystemShmExactNames:
    if n == sys:
      return true
  const CfprefsPrefix = "apple.cfprefs."
  const CfprefsSuffix = "v1"
  if n.startsWith(CfprefsPrefix) and n.endsWith(CfprefsSuffix):
    let userPart = n[CfprefsPrefix.len ..< n.len - CfprefsSuffix.len]
    if userPart.len > 0 and allCharsInSet(userPart, Digits):
      return true
  false

proc recordShmOpen(fd: cint; name: cstring; flags: cint) {.raises: [].} =
  ## ROUND-3 S1b — record a POSIX `shm_open`. An shm_open WITH O_CREAT is the
  ## CREATE side (in-tree provenance evidence; the cardinal-sin guard data); WITHOUT
  ## O_CREAT it is an ATTACH/consume side. The fd→name map lets a subsequent
  ## read-only MAP_SHARED mmap of the object be recorded as a content read
  ## (recordMmap). Only a successful open (fd >= 0) is recorded. A SYSTEM shm
  ## (apple.shm.* / com.apple.*) is NOT recorded as a content channel at all (it is
  ## not a build input — see isSystemShmName), so it neither downgrades nor adds a
  ## spurious content read.
  if fd < 0 or name == nil:
    return
  let shmName = $name
  if isSystemShmName(shmName):
    return
  addShmFd(fd, shmName)
  let role = if (flags and OCreat) != 0: "create" else: "attach"
  recordExternalContent("shm", role, "shm:" & shmName, fd)

proc recordXattr(callResult: int; path: cstring; attrName: cstring;
    valueLen: int; isList, isWrite: bool; detail: string) {.raises: [].} =
  ## ROUND-3 S1a — record an extended-attribute access as a DEPENDENCY keyed on the
  ## (resolved path, attribute name). An xattr VALUE is build-relevant content the
  ## round-2 hook set missed entirely (getxattr never even open(2)s the file), so a
  ## build that reads a dep from an xattr produced ZERO records → a proven false
  ## cache hit (research/.../r3_xattr). We classify it as a PATH-PROBE on the file
  ## with the attr name (and the value LENGTH for content sensitivity) in `detail`,
  ## so a consumer folds the attr's value into its cache key. A READ xattr
  ## (getxattr/listxattr) is a probe/input; a WRITE (setxattr/removexattr) is
  ## additionally recorded as an output write on the file. Only a successful read
  ## (callResult >= 0) / successful write (callResult == 0) is recorded.
  if path == nil:
    return
  let raw = $path
  if raw.len == 0:
    return
  # Normalise to the realpath so the dependency matches a consumer keyed on the
  # canonical path (mirrors the round-2 path-probe canonicalisation). Muted inside
  # canonicalPathFor; falls back to the raw path when realpath cannot resolve it.
  let canonical = canonicalPathFor(raw)
  let p = if canonical.len > 0: canonical else: raw
  var d = detail
  if isList:
    if d.len > 0: d.add ' '
    d.add "xattr-list"
  elif attrName != nil and ($attrName).len > 0:
    if d.len > 0: d.add ' '
    d.add "xattr=" & $attrName
  if valueLen >= 0:
    d.add " vlen=" & $valueLen
  if isWrite and callResult == 0:
    var wr = baseRecord(mrFileWrite, moFileWrite)
    wr.path = p
    wr.result = callResult.int64
    wr.detail = d
    emitRecord(wr)
  else:
    recordPathProbe(cint(if callResult >= 0: 0 else: -1), cstring(p), 0, d)

proc classifyEmptyFdRead(fd: cint) {.raises: [].} =
  ## ROUND-3 S1c — a read on an fd with NO in-tree open record (`pathForFd` empty):
  ## an inherited / dup'd fd the monitored process never open(2)'d (e.g. `tool <
  ## input` redirected by an out-of-tree launcher, or process substitution).
  ## Resolve the fd:
  ##   * a REGULAR file or a CHAR/BLOCK device (stdin redirected from a file, a
  ##     dup'd fd, /dev/null, a tty) → recover the backing path via F_GETPATH,
  ##     record a CONTENT READ on it, and re-point the fd→path map so subsequent
  ##     reads take the fast path. NO downgrade — the real input is now named.
  ##   * a SOCKET / PIPE (FIFO/anonymous) → the source cannot be named. We emit an
  ##     opaque `mrExternalContent` marker (RECORD-not-downgrade): socket provenance
  ##     is owned by the IPC-connect machinery, which keeps intra-tree socket IPC
  ##     mcComplete and downgrades only an out-of-tree breakaway peer — so flagging
  ##     a downgrade here too would FALSE-FLAG every intra-tree socket/pipe exchange
  ##     (the cardinal sin). See writer.externalContentLossCount. Flagged ONCE per
  ##     fd so the hot read path stays cheap.
  ## The fstat + F_GETPATH are raw syscalls (reentrancy-free) and run ONLY on the
  ## empty-path branch (never on a normal in-tree read), so the hot path is intact.
  if fd < 0 or emptyFdAlreadyClassified(fd):
    return
  var dev, ino: uint64
  var kind: FdKind
  if not ct_macos_fd_dev_ino_kind(fd, addr dev, addr ino, addr kind):
    # fstat failed: cannot classify. Flag once so we do not retry per read.
    markEmptyFdClassified(fd)
    return
  case kind
  of fkRegular, fkCharDevice, fkBlockDevice:
    # Recover the backing path via F_GETPATH + record a content read (shared with
    # the Break-B mmap path — recoverNamedFdFile is the single F_GETPATH-recover
    # recorder). If it cannot be named, flag once (do not re-stat every read).
    if not recoverNamedFdFile(fd, kind, "inherited-fd"):
      markEmptyFdClassified(fd)
  of fkSocket, fkFifo, fkOther:
    # An inherited/dup'd socket or pipe whose source is not a named file. A named
    # FIFO opened in-tree goes through the open hook (recordFifoChannel) with its
    # path, so reaching here means the fd was INHERITED with no in-tree open.
    #
    # ROUND-4 IP1 — stamp the fd's (dev,ino) identity so the merge can PAIR this
    # opaque read against an in-tree pipe/socketpair/socket/accept CREATE: an
    # entirely in-tree pipeline (the clang driver↔cc1 pipes, an in-tree socket
    # IPC, a `pipe()+fork` pipeline) is paired and stays mcComplete, while an
    # opaque read whose object has NO in-tree create — an fd inherited from an
    # OUT-OF-TREE parent (the r4_residual pipe_launcher feeder) — DOWNGRADES.
    # This closes the round-4 IP1 re-break (an inherited pipe from an out-of-tree
    # writer was recorded `chan=opaque` but, before the pairing, never paired so
    # never downgraded). `dev`/`ino` are valid here (the fstat above succeeded).
    # See writer.externalContentLossCount and recordLocalFdCreate.
    recordExternalContent("opaque", "read", localFdKey(dev, ino), fd)
    markEmptyFdClassified(fd)
  of fkDirectory:
    markEmptyFdClassified(fd)

proc recordFdRead(fd: cint; nbytes: int) {.raises: [].} =
  ## ROUND-3 S1c/S1d — shared content-read recorder for read/pread/preadv/readv/
  ## sendfile. When the fd has an in-tree open path, record a normal mrFileRead
  ## (the round-2 behaviour, now reused by the positioned/zero-copy reads so
  ## pread/readv/sendfile carry a file-READ, not just the file-open). When the path
  ## is EMPTY, classify the inherited/dup'd fd (resolve a real file, else downgrade
  ## an opaque source). Hot path: a single table lookup for the common in-tree fd.
  let p = pathForFd(fd)
  if p.len > 0:
    var record = baseRecord(mrFileRead, moFileRead)
    record.path = p
    record.result = nbytes.int64
    record.flags = uint32(fd)
    emitRecord(record)
  else:
    classifyEmptyFdRead(fd)

proc recordFdWrite(fd: cint; nbytes: int; detail = "") {.raises: [].} =
  ## ROUND-4 RW1 — shared content-WRITE recorder for write/pwrite/pwritev/writev/
  ## ftruncate. The write-side mirror of `recordFdRead`: emit an
  ## `mrFileWrite`/`moFileWrite` on the fd's open path so a positioned/vectored
  ## write (pwrite/pwritev/writev) or an fd-based size mutation (ftruncate) marks
  ## the path WRITTEN — upgrading a pure `O_RDWR` open from INPUT (moFileOpen) to
  ## OUTPUT exactly as `write(2)`/the MAP_SHARED|PROT_WRITE mmap already do.
  ##
  ## THE ROUND-4 W1 BREAK (research/adversarial-2026-06-round4/r4_write): an
  ## `O_RDWR` file mutated ONLY via pwrite (SQLite/LMDB page writes), writev
  ## (linkers/archivers/log writers) or ftruncate (the ld64 "open O_RDWR, ftruncate
  ## to size, mmap-write" idiom) carried NO `write(2)`, so the open's `moFileOpen`
  ## was the only record and a downstream "inputs = read AND NOT written" fold left
  ## the produced output OUT of the action's output set → a SKIP candidate on
  ## rebuild → stale content / downstream false-skip. Recording the write here is
  ## the fix (io-mon records the write EVENT on the right path; the consumer
  ## re-reads the content). `detail` tags non-`write(2)` mutations (e.g. ftruncate).
  ##
  ## `fd <= 2` (the std streams) are skipped: a write to stdout/stderr is not a
  ## file output. This mirrors `repro_hook_write`'s `fd > 2` guard exactly — the
  ## two hooks therefore never disagree about which fds count, and (being DISTINCT
  ## syscalls) they never double-record the same byte transfer.
  if fd <= 2:
    return
  var record = baseRecord(mrFileWrite, moFileWrite)
  record.path = pathForFd(fd)
  record.result = nbytes.int64
  record.flags = uint32(fd)
  if detail.len > 0:
    record.detail = detail
  emitRecord(record)

proc recordPathWrite(path: cstring; size: int64; detail: string) {.raises: [].} =
  ## ROUND-4 RW1 — emit an `moFileWrite` for a PATH-based content mutation that
  ## carries no fd and no `write(2)`: `truncate(2)` shrinks (destroying tail bytes)
  ## or zero-extends a pre-existing file's content. round-4 r4_write
  ## (path_truncate.c / clean_truncate.c) found such a mutation left ZERO records
  ## referencing the output. The path is CANONICALIZED (mirroring the rename-dest
  ## output handling, `recordRename`) so it matches the consumer's view of the
  ## file. `size` (the new length) is stamped into `result` for provenance.
  if path == nil:
    return
  var record = baseRecord(mrFileWrite, moFileWrite)
  let raw = $path
  let canonical = canonicalPathFor(raw)
  record.path = if canonical.len > 0: canonical else: raw
  record.result = size
  if detail.len > 0:
    record.detail = detail
  emitRecord(record)

# --- ROUND-4 RW2 (break D3) output-directory mutation recorders --------------
#
# mkdir/mkdirat/rmdir/unlink/unlinkat take real effect on the output tree but
# round-3 produced NO record (only rename among the mutation surface was hooked),
# and the depfile self-declared a path-mutation gap marked required=false, so an
# unhooked mutation silently coexisted with mcComplete
# (research/adversarial-2026-06-round4/r4_dir/misc_probe.c). These record each
# successful mutation as an `mrPathMutation`/`moPathMutation` OUTPUT fact on the
# canonical path. Recording (not downgrading) is correct: a normal build creates
# dirs + removes temp files, so downgrading on a mutation would re-run every build
# (the cardinal sin); the merge ignores the kind, so a normal build stays
# mcComplete while the output-dir state is now tracked.

proc canonicalChildPath(raw: string): string {.raises: [].} =
  ## Canonicalise a path whose LEAF may not exist after the call (a removed
  ## file/dir post-unlink/rmdir) by canonicalising the PARENT directory — which
  ## always still exists — and rejoining the basename. For mkdir the created leaf
  ## also canonicalises this way. Falls back to the raw path when the parent
  ## cannot be resolved, so the record is at worst the as-passed path, never empty.
  ## Reuses the bounded realpath memo (canonicalPathFor, which mutes the shim).
  if raw.len == 0:
    return raw
  let slash = raw.rfind('/')
  if slash < 0:
    # Still a bare name: the hook could not anchor it (anchoredPath found no
    # nameable cwd), so nothing here can either. Resolving "." through the
    # realpath memo would answer with whatever cwd first filled that entry.
    return raw
  if slash == 0:
    return raw                       # "/leaf" — parent is root, already absolute
  let parent = raw[0 ..< slash]
  let base = raw[slash + 1 .. ^1]
  let cdir = canonicalPathFor(parent)
  (if cdir.len > 0: cdir & "/" & base else: raw)

proc emitPathMutation(absOrRaw: string; callResult: cint;
    detail: string) {.raises: [].} =
  ## Emit one `mrPathMutation` output record on the canonicalised path. Shared by
  ## the path- and `*at`-form mutation hooks.
  if absOrRaw.len == 0:
    return
  var record = baseRecord(mrPathMutation, moPathMutation)
  record.path = canonicalChildPath(absOrRaw)
  record.result = callResult.int64
  record.detail = detail
  emitRecord(record)

proc recordPathMutation(callResult: cint; path: cstring;
    detail: string) {.raises: [].} =
  ## Record a mkdir/rmdir/unlink/symlink output mutation and their `*at` forms.
  ## The hook passes the path already anchored (anchoredPath: on the cwd, or on
  ## the dirfd's directory). Only a SUCCESSFUL call (result == 0) actually
  ## mutates the output tree.
  ##
  ## ROUND-5 P1 (deliberate) — a FAILED mutation against an absent target (an
  ## `unlink`/`rmdir` returning ENOENT) is NOT recorded. It mutated nothing, so an
  ## `mrPathMutation` (an OUTPUT record) would be a false output; and it names the
  ## build's OWN output/temp namespace (the ubiquitous `rm -f $@t` clean idiom), where
  ## a negative-existence dep is noise, not a build-input the output depends on. It
  ## creates no false `mcComplete` (the process read nothing), so omitting it does not
  ## violate the correctness contract. Genuine negative-existence INPUT deps are the
  ## stat/access/open ENOENT probes, which ARE recorded (see recordCanonicalPathProbe /
  ## recordFailedOpenCanonical). A build that branches on unlink's errno is pathological
  ## and would stat/access the same path anyway.
  if path == nil or callResult != 0:
    return
  emitPathMutation($path, callResult, detail)

# --- ROUND-2 R-D (break R10) non-file determinism recorders -----------------
#
# THE NON-FILE OBSERVATION SPLIT (the crux — io-mon records evidence and leaves
# invalidation policy to callers). All four categories route through ONE shared
# per-process DEDUP
# (`recordObservedOnce`) so a HOT source (getenv, clock_gettime) records each
# DISTINCT key ONCE — cheap, bounded, muted:
#   1. env vars / sysctl / uname → OBSERVED DECLARED INPUTS (record, do NOT
#      downgrade). The consumer folds the queried value into its cache key
#      (BuildXL observed-environment model). Closes SOURCE_DATE_EPOCH / $CFLAGS /
#      hw.ncpu / uname PRECISELY — a benign PATH read just adds PATH to the key.
#   2. randomness (getentropy/arc4random*) → OBSERVED ENTROPY evidence. Caller
#      attribution avoids reporting the system-library startup baseline.
#   3. wall clock (clock_gettime/gettimeofday/time/mach_absolute_time) → OBSERVED
#      TIME evidence.

const
  # The shim's OWN monitoring / injection environment variables are NOT build
  # inputs (they are control vars the launcher sets per-run). Recording them as
  # observed inputs would fold a per-run injection path into the consumer's cache
  # key, busting the cache on EVERY run — effectively the cardinal sin via the
  # consumer. We therefore DENYLIST them (BuildXL likewise excludes its sandbox's
  # own control variables). A program legitimately reading DYLD_INSERT_LIBRARIES is
  # excluded too (our injection must never leak into the build's cache key).
  ObservedEnvDenylistPrefixes = [
    "REPRO_MONITOR_", "CT_SANDBOX_TOOLS_DIR", "IO_MON_",
    "DYLD_INSERT_LIBRARIES"]

proc isDenylistedEnvName(name: string): bool {.raises: [].} =
  for prefix in ObservedEnvDenylistPrefixes:
    if name.startsWith(prefix):
      return true
  false

proc recordObservedOnce(kind: MonitorRecordKind; obs: MonitorObservationKind;
    dedupKey, namePath, detail: string) {.raises: [].} =
  ## Shared per-process DEDUP + emit for the R-D records (DRY: one builder for all
  ## four categories). Records `dedupKey` ONCE per process; a repeat bails before
  ## emit (bounding the cost of a HOT source like getenv). The dedup set is bounded
  ## (ObservedInputCacheCap, cleared wholesale). The dedup lookup is done OUTSIDE
  ## emit so the emit's own muting does not interfere.
  if not initialized or fragmentDir.len == 0 or disabled > 0:
    return
  if kind in ParticipantElidableKinds and repro_busy_depth() > 0:
    # A participant's own read is elided (see `emitRecord`) and must NOT mark
    # the key as seen: a later read of the same name by the program would
    # otherwise be the repeat that bails here, and the program's input would
    # be lost.
    var record = baseRecord(kind, obs)
    record.path = namePath
    record.detail = detail
    emitRecord(record)
    return
  var fresh = false
  shimAcquire(observedLock)
  if dedupKey notin seenObservedInputs:
    if seenObservedInputs.len >= ObservedInputCacheCap:
      seenObservedInputs.clear()
    seenObservedInputs.incl dedupKey
    fresh = true
  shimRelease(observedLock)
  if not fresh:
    return
  var record = baseRecord(kind, obs)
  record.path = namePath
  record.detail = detail
  emitRecord(record)

proc recordEnvRead(name: cstring) {.raises: [].} =
  ## Record a getenv query as an OBSERVED DECLARED INPUT (do NOT downgrade). The
  ## env-var NAME is recorded (deduped) so the CONSUMER folds the var's VALUE (or
  ## its absence) into the cache key — closing the SOURCE_DATE_EPOCH / $CFLAGS
  ## breaks precisely without over-re-running. The shim's own injection vars are
  ## denylisted (see ObservedEnvDenylistPrefixes).
  if name == nil or name[0] == '\0':
    return
  let n = $name
  if isDenylistedEnvName(n):
    return
  recordObservedOnce(mrEnvRead, moEnvRead, "env:" & n, n, "env-read")

proc recordSysctlRead(name: string) {.raises: [].} =
  ## Record a sysctl/uname/gethostname/gethostuuid query as an OBSERVED DECLARED
  ## INPUT (do NOT downgrade). `name` is the sysctl name ("hw.ncpu"), the integer
  ## MIB identity ("mib:6.5"), or the source ("uname"/"gethostname"/"gethostuuid").
  if name.len == 0:
    return
  recordObservedOnce(mrSysctlRead, moSysctlRead, "sysctl:" & name, name,
    "sysctl-read")

proc recordNonDeterministic(source: string) {.raises: [].} =
  ## Record the program's consumption of ENTROPY (getentropy/arc4random*) as
  ## policy evidence. This does not mean monitoring was incomplete; callers decide
  ## whether their cache/build policy invalidates on this observation.
  if source.len == 0:
    return
  recordObservedOnce(mrNonDeterministic, moNonDeterministic, "nd:" & source,
    source, NonDeterministicEntropyDetail)

type TimeSource = enum
  tsClockGettime = "clock_gettime"
  tsGettimeofday = "gettimeofday"
  tsTime = "time"

var timeReadRecorded: array[TimeSource, bool]
  ## A source whose read this process has recorded. Its record is made once
  ## per process (`recordObservedOnce`), so a later read of it has nothing to
  ## record, and its hook forwards at once: no hook scope, no signal hold, no
  ## lock. Programs read the clock in tight loops, and the hold alone would
  ## cost them about 0.2 us per read. Written once per source; a stale
  ## `false` read on another thread only takes the full path.

template timeHook(source: TimeSource; call: untyped): untyped =
  ## The body of a wall-clock hook (after its bypass gate).
  if timeReadRecorded[source]:
    return call
  hookScope()
  result = forward call
  let savedErrno = getErrno()
  recordTimeRead($source)
  # Not when a participant made the read: it was elided, and the program's own
  # first read of this source must still be recorded.
  if fragmentDir.len > 0 and repro_busy_depth() == 0:
    timeReadRecorded[source] = true
  setErrno(savedErrno)

proc recordTimeRead(source: string) {.raises: [].} =
  ## Record a WALL-CLOCK read (clock_gettime/gettimeofday/time/mach_absolute_time)
  ## as a marker but DO NOT downgrade — almost every program reads a clock for
  ## benign timing whose value never reaches the output, so auto-downgrading would
  ## re-run everything (the cardinal sin). Deduped per process per source.
  if source.len == 0:
    return
  recordObservedOnce(mrTimeRead, moTimeRead, "time:" & source, source, "time-read")

# ROUND-2 R-D CARDINAL-SIN FIX — a /dev/urandom / /dev/random OPEN is DELIBERATELY
# NOT recorded as mrNonDeterministic. The original R-D flagged it on the premise
# that opening it signals intent to consume entropy. Measured against a real
# toolchain that premise is unsafe: a normal `cc`/`clang` compile opens /dev/urandom
# via `mktemp` (coreutils) to pick a RANDOM TEMP-FILE NAME — a build intermediate
# whose name never reaches the output — so treating a /dev/urandom open as an
# entropy observation would pollute essentially every build that uses a temp file.
# Caller-image attribution does not help here (mktemp is a non-system /nix/store
# binary opening it from its OWN code). The /dev/urandom open/read is STILL captured
# as a normal file dependency; we just do not treat it as a non-determinism
# downgrade. A program that embeds /dev/urandom bytes in its output is therefore a
# documented observation gap (it should use getentropy/arc4random, which ARE
# flagged, or declare the dependency) — far cheaper than the false positive.

proc repro_hook_open*(path: cstring; flags, mode: cint): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_interpose_real_open(path, flags, mode)
  hookScope()
  result = forward ct_macos_interpose_real_open(path, flags, mode)
  let savedErrno = getErrno()
  # Every record and the fd table name the ABSOLUTE path, anchored on the cwd
  # the open resolved against (see anchoredPath).
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  updateFdPath(result, path)
  recordOpen(result, path, flags, "")
  if result >= 0:
    recordDirectoryEnumeration(path)
    # ROUND-3 S2b — canonicalise EVERY successful open (read AND write) via
    # F_GETPATH, so a symlink/.vol target OR a relative-cwd OUTPUT is recorded
    # under its canonical absolute path and the fd→path map names the real file.
    # One cheap raw fcntl per open; the companion carries the open's own
    # observation kind so the write/read classification is preserved.
    recordCanonicalTarget(result, path, observationForOpen(flags))
  else:
    # ROUND-5 P1 — a FAILED open (ENOENT) is a negative-existence dep; with no fd the
    # F_GETPATH companion cannot run, so add the LEXICAL-canonical companion.
    recordFailedOpenCanonical(result, path, flags)
  setErrno(savedErrno)

proc repro_hook_openat*(dirfd: cint; path: cstring; flags, mode: cint): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_interpose_real_openat(dirfd, path, flags, mode)
  hookScope()
  result = forward ct_macos_interpose_real_openat(dirfd, path, flags, mode)
  let savedErrno = getErrno()
  # A dirfd-relative path is anchored on the dirfd's directory, an AT_FDCWD
  # one on the cwd (see anchoredPath).
  let anchored = anchoredPath(dirfd, path)
  let path = cstring(anchored)
  updateFdPath(result, path)
  recordOpen(result, path, flags, "dirfd=" & $dirfd)
  if result >= 0:
    recordDirectoryEnumeration(path)
    # ROUND-3 S2a/S2b — F_GETPATH on the resulting fd yields the canonical ABSOLUTE
    # path regardless of `dirfd`, closing the round-2 dirfd-relative residual for
    # BOTH read and write openat (r3_fd p_oat / p_oatw / p_normw): a dirfd-relative
    # input or output is now recorded under, and its fd mapped to, the real file.
    recordCanonicalTarget(result, path, observationForOpen(flags))
  else:
    # ROUND-5 P1 — a FAILED openat (ENOENT) is a negative-existence dep; with no fd,
    # canonicalise LEXICALLY (the path is already anchored on the dirfd above).
    recordFailedOpenCanonical(result, path, flags)
  setErrno(savedErrno)

proc repro_hook_read*(fd: cint; buf: pointer; count: csize_t): int {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_interpose_real_read(fd, buf, count)
  hookScope()
  result = forward ct_macos_interpose_real_read(fd, buf, count)
  let savedErrno = getErrno()
  if result >= 0:
    # ROUND-3 S1c — recordFdRead names an in-tree fd's read normally and resolves /
    # downgrades an inherited empty-path fd (the F_GETPATH work runs ONLY on the
    # empty-path branch, so the common in-tree read stays a single table lookup).
    recordFdRead(fd, result)
  setErrno(savedErrno)

proc repro_hook_write*(fd: cint; buf: pointer; count: csize_t): int {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_interpose_real_write(fd, buf, count)
  hookScope()
  result = forward ct_macos_interpose_real_write(fd, buf, count)
  if result >= 0:
    # ROUND-4 RW1 — write(2) and the new positioned/vectored write hooks share one
    # recorder (recordFdWrite), which applies the `fd > 2` std-stream guard.
    recordFdWrite(fd, result)

proc repro_hook_close*(fd: cint): cint {.exportc, cdecl, dynlib.} =
  forgetConnectionNonce(fd)
  if not initialized or shouldBypass():
    return ct_macos_interpose_real_close(fd)
  hookScope()
  result = forward ct_macos_interpose_real_close(fd)
  removeFdPath(fd)

proc repro_hook_dup*(fd: cint): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S2d — dup(2): the new fd refers to the SAME open file as `fd`. Mirror
  ## the source's path onto it so a read/write via the duplicate is attributed to
  ## the right file (r3_fd p_dup). Errno is preserved across the bookkeeping.
  if not initialized or shouldBypass():
    return ct_macos_real_dup(fd)
  hookScope()
  result = forward ct_macos_real_dup(fd)
  let savedErrno = getErrno()
  if result >= 0:
    copyFdPath(fd, result)
  setErrno(savedErrno)

proc repro_hook_dup2*(oldfd, newfd: cint): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S2d — dup2(2): `newfd` is closed (INTERNALLY in the kernel, bypassing
  ## the hooked close) and made to refer to `oldfd`'s file. copyFdPath clears the
  ## stale destination entry first, so a read of A via a swapped fd B is attributed
  ## to A, not B's old file (r3_fd p_dup2 / p_dup2swap). On success result == newfd.
  if oldfd != newfd:
    forgetConnectionNonce(newfd)
  if not initialized or shouldBypass():
    return ct_macos_real_dup2(oldfd, newfd)
  hookScope()
  result = forward ct_macos_real_dup2(oldfd, newfd)
  let savedErrno = getErrno()
  if result >= 0:
    copyFdPath(oldfd, result)
  setErrno(savedErrno)

proc repro_hook_fcntl*(fd, cmd: cint; arg: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S2d — fcntl(2): hooked ONLY to catch the fd-DUPLICATION commands
  ## F_DUPFD / F_DUPFD_CLOEXEC (which return a NEW fd referring to `fd`'s file —
  ## r3_fd p_fdupfd). EVERY other command is forwarded and PASSED THROUGH untouched
  ## (the raw fcntl forwarder is faithful for all commands). The variadic third
  ## argument is read as a void* by the interpose thunk and forwarded verbatim.
  if not initialized or shouldBypass():
    return ct_macos_real_fcntl(fd, cmd, arg)
  hookScope()
  result = forward ct_macos_real_fcntl(fd, cmd, arg)
  let savedErrno = getErrno()
  if result >= 0 and (cmd == FDupFd or cmd == FDupFdCloexec):
    copyFdPath(fd, result)
  setErrno(savedErrno)

# --- ROUND-3 S1 content-channel hooks (interpose-only, like connect/copyfile) ---
#
# These are thin libsystem wrappers over their syscalls, so each forwards via the
# RAW syscall (reentrancy-free, never re-enters its own interpose wrapper) and
# then records. They are INTERPOSE-only: build tools call getxattr/shm_open/
# sendfile/pread/readv DIRECTLY (not via shared-cache-internal libsystem paths the
# way fopen reaches read), so the interpose tuple captures the program's own calls
# and body-patching them would add early-init risk for no coverage gain — the same
# rationale as the connect / R-D hooks.

proc repro_hook_getxattr*(path, name: cstring; value: pointer; size: csize_t;
    position: uint32; options: cint): int {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a — getxattr(2): reads an extended-attribute VALUE (codesign /
  ## quarantine / ditto / custom build metadata). Recorded as a (resolved path,
  ## attr name, value length) dependency so a consumer folds the value into its key.
  if not initialized or bypassEvidence():
    return ct_macos_real_getxattr(path, name, value, size, position, options)
  hookScope()
  result = forward ct_macos_real_getxattr(path, name, value, size, position, options)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordXattr(result, path, name, (if result >= 0: result else: -1),
    isList = false, isWrite = false, detail = "")
  setErrno(savedErrno)

proc repro_hook_fgetxattr*(fd: cint; name: cstring; value: pointer;
    size: csize_t; position: uint32; options: cint): int
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a — fgetxattr(2): the fd variant. Resolve fd→path (the open's
  ## recorded path, else F_GETPATH) so the dependency names the real file.
  if not initialized or bypassEvidence():
    return ct_macos_real_fgetxattr(fd, name, value, size, position, options)
  hookScope()
  result = forward ct_macos_real_fgetxattr(fd, name, value, size, position, options)
  let savedErrno = getErrno()
  var p = pathForFd(fd)
  if p.len == 0:
    var buf: array[1024, char]
    if ct_macos_fd_real_path(fd, addr buf[0], csize_t(buf.len)) != 0:
      p = $cast[cstring](addr buf[0])
  if p.len > 0:
    recordXattr(result, cstring(p), name, (if result >= 0: result else: -1),
      isList = false, isWrite = false, detail = "fd")
  setErrno(savedErrno)

proc repro_hook_listxattr*(path: cstring; namebuf: pointer; size: csize_t;
    options: cint): int {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a — listxattr(2): a NAMESET dependency on the file (the output may
  ## branch on whether an attr is present, as in r3_xattr/list_read.c).
  if not initialized or bypassEvidence():
    return ct_macos_real_listxattr(path, namebuf, size, options)
  hookScope()
  result = forward ct_macos_real_listxattr(path, namebuf, size, options)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordXattr(result, path, nil, (if result >= 0: result else: -1),
    isList = true, isWrite = false, detail = "")
  setErrno(savedErrno)

proc repro_hook_flistxattr*(fd: cint; namebuf: pointer; size: csize_t;
    options: cint): int {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a — flistxattr(2): the fd variant of the nameset dependency.
  if not initialized or bypassEvidence():
    return ct_macos_real_flistxattr(fd, namebuf, size, options)
  hookScope()
  result = forward ct_macos_real_flistxattr(fd, namebuf, size, options)
  let savedErrno = getErrno()
  var p = pathForFd(fd)
  if p.len == 0:
    var buf: array[1024, char]
    if ct_macos_fd_real_path(fd, addr buf[0], csize_t(buf.len)) != 0:
      p = $cast[cstring](addr buf[0])
  if p.len > 0:
    recordXattr(result, cstring(p), nil, (if result >= 0: result else: -1),
      isList = true, isWrite = false, detail = "fd")
  setErrno(savedErrno)

proc repro_hook_setxattr*(path, name: cstring; value: pointer; size: csize_t;
    position: uint32; options: cint): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a (output side) — setxattr(2) writes an xattr VALUE: an OUTPUT write
  ## on the file keyed on the attr name (so a build that emits a dep into an xattr
  ## is matchable too).
  if not initialized or bypassEvidence():
    return ct_macos_real_setxattr(path, name, value, size, position, options)
  hookScope()
  result = forward ct_macos_real_setxattr(path, name, value, size, position, options)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordXattr(int(result), path, name, int(size), isList = false,
    isWrite = true, detail = "xattr-set")
  setErrno(savedErrno)

proc repro_hook_fsetxattr*(fd: cint; name: cstring; value: pointer;
    size: csize_t; position: uint32; options: cint): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a (output side) — fsetxattr(2): the fd variant.
  if not initialized or bypassEvidence():
    return ct_macos_real_fsetxattr(fd, name, value, size, position, options)
  hookScope()
  result = forward ct_macos_real_fsetxattr(fd, name, value, size, position, options)
  let savedErrno = getErrno()
  var p = pathForFd(fd)
  if p.len == 0:
    var buf: array[1024, char]
    if ct_macos_fd_real_path(fd, addr buf[0], csize_t(buf.len)) != 0:
      p = $cast[cstring](addr buf[0])
  if p.len > 0:
    recordXattr(int(result), cstring(p), name, int(size), isList = false,
      isWrite = true, detail = "xattr-set fd")
  setErrno(savedErrno)

proc repro_hook_removexattr*(path, name: cstring; options: cint): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a (output side) — removexattr(2): an OUTPUT mutation of the file.
  if not initialized or bypassEvidence():
    return ct_macos_real_removexattr(path, name, options)
  hookScope()
  result = forward ct_macos_real_removexattr(path, name, options)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordXattr(int(result), path, name, -1, isList = false, isWrite = true,
    detail = "xattr-remove")
  setErrno(savedErrno)

proc repro_hook_fremovexattr*(fd: cint; name: cstring; options: cint): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1a (output side) — fremovexattr(2): the fd variant.
  if not initialized or bypassEvidence():
    return ct_macos_real_fremovexattr(fd, name, options)
  hookScope()
  result = forward ct_macos_real_fremovexattr(fd, name, options)
  let savedErrno = getErrno()
  var p = pathForFd(fd)
  if p.len == 0:
    var buf: array[1024, char]
    if ct_macos_fd_real_path(fd, addr buf[0], csize_t(buf.len)) != 0:
      p = $cast[cstring](addr buf[0])
  if p.len > 0:
    recordXattr(int(result), cstring(p), name, -1, isList = false,
      isWrite = true, detail = "xattr-remove fd")
  setErrno(savedErrno)

proc repro_hook_shm_open*(name: cstring; oflag, mode: cint): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1b — shm_open(3). An shm object NOT created in-tree (no in-tree
  ## shm_open(O_CREAT) for that name) is an OUT-OF-TREE content source the merge
  ## downgrades on; a self-produced shm (create AND consume in-tree) is paired and
  ## stays mcComplete (the cardinal-sin guard). See recordShmOpen.
  if not initialized or bypassEvidence():
    return ct_macos_real_shm_open(name, oflag, mode)
  hookScope()
  result = forward ct_macos_real_shm_open(name, oflag, mode)
  let savedErrno = getErrno()
  recordShmOpen(result, name, oflag)
  setErrno(savedErrno)

proc repro_hook_sendfile*(fd, s: cint; offset: int64; len: ptr int64;
    hdtr: pointer; flags: cint): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1d — sendfile(2) zero-copy: the kernel reads the SOURCE fd's content
  ## (arg 1) and writes it to the socket with NO read(2). Record a content read on
  ## the source so its classification matches a normal read (today the source left
  ## only its open record). research/.../r3_channel/probeB_sendfile.c.
  if not initialized or bypassEvidence():
    return ct_macos_real_sendfile(fd, s, offset, len, hdtr, flags)
  hookScope()
  result = forward ct_macos_real_sendfile(fd, s, offset, len, hdtr, flags)
  let savedErrno = getErrno()
  if result == 0:
    let moved = if len != nil: int(len[]) else: 0
    recordFdRead(fd, moved)
  setErrno(savedErrno)

proc repro_hook_pread*(fd: cint; buf: pointer; count: csize_t;
    offset: int64): int {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1d — pread(2) positioned read: content via the source fd with NO
  ## read(2). Record an mrFileRead on the fd's path (probeA_pread.c).
  if not initialized or bypassEvidence():
    return ct_macos_real_pread(fd, buf, count, offset)
  hookScope()
  result = forward ct_macos_real_pread(fd, buf, count, offset)
  let savedErrno = getErrno()
  if result >= 0:
    recordFdRead(fd, result)
  setErrno(savedErrno)

proc repro_hook_preadv*(fd: cint; iov: pointer; iovcnt: cint;
    offset: int64): int {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1d — preadv(2): positioned scatter read.
  if not initialized or bypassEvidence():
    return ct_macos_real_preadv(fd, iov, iovcnt, offset)
  hookScope()
  result = forward ct_macos_real_preadv(fd, iov, iovcnt, offset)
  let savedErrno = getErrno()
  if result >= 0:
    recordFdRead(fd, result)
  setErrno(savedErrno)

proc repro_hook_readv*(fd: cint; iov: pointer; iovcnt: cint): int
    {.exportc, cdecl, dynlib.} =
  ## ROUND-3 S1d — readv(2): scatter read (NOT the hooked read(2)). probeA_pread.c.
  if not initialized or bypassEvidence():
    return ct_macos_real_readv(fd, iov, iovcnt)
  hookScope()
  result = forward ct_macos_real_readv(fd, iov, iovcnt)
  let savedErrno = getErrno()
  if result >= 0:
    recordFdRead(fd, result)
  setErrno(savedErrno)

# --- ROUND-4 RW1 write-side content hooks (symmetric to the S1d read hooks) -----
#
# Round-3 added the READ-side positioned/vectored hooks (pread/preadv/readv/
# sendfile) but NO write-side equivalents, so an O_RDWR file mutated ONLY via a
# positioned/vectored write or a size mutation was recorded as a pure INPUT (the
# open's moFileOpen) and folded out of the action's output set
# (research/adversarial-2026-06-round4/r4_write). These hooks close that gap. Like
# the read hooks they are INTERPOSE-ONLY: build tools call pwrite/writev/ftruncate/
# truncate DIRECTLY (not via shared-cache-internal libsystem paths the way fopen
# reaches read), so the interpose tuple captures the program's own calls and
# body-patching them would add early-init risk for no coverage gain. Each forwards
# via its RAW syscall (reentrancy-free, never re-entering its own interpose
# wrapper) and preserves errno across the recording bookkeeping (the shim's own
# writes stay muted under the `disabled`/withShimMuted guard).
#
# pwritev2(2) is NOT hooked: it is a Linux-only API with no macOS symbol or
# syscall (the macOS uio.h declares only readv/preadv/writev/pwritev).

proc repro_hook_pwrite*(fd: cint; buf: pointer; count: csize_t;
    offset: int64): int {.exportc, cdecl, dynlib.} =
  ## ROUND-4 RW1 — pwrite(2): positioned write. The SQLite/LMDB in-place page-write
  ## idiom (open O_RDWR, pwrite the changed page) mutates a pre-existing file's
  ## content with NO write(2); r4_write rdwr_pwrite.c / clean_pwrite.c recorded it
  ## as a pure INPUT. recordFdWrite marks the path written (INPUT→OUTPUT).
  if not initialized or bypassEvidence():
    return ct_macos_real_pwrite(fd, buf, count, offset)
  hookScope()
  result = forward ct_macos_real_pwrite(fd, buf, count, offset)
  let savedErrno = getErrno()
  if result >= 0:
    recordFdWrite(fd, result)
  setErrno(savedErrno)

proc repro_hook_pwritev*(fd: cint; iov: pointer; iovcnt: cint;
    offset: int64): int {.exportc, cdecl, dynlib.} =
  ## ROUND-4 RW1 — pwritev(2): positioned scatter/gather write (macOS 11+).
  if not initialized or bypassEvidence():
    return ct_macos_real_pwritev(fd, iov, iovcnt, offset)
  hookScope()
  result = forward ct_macos_real_pwritev(fd, iov, iovcnt, offset)
  let savedErrno = getErrno()
  if result >= 0:
    recordFdWrite(fd, result)
  setErrno(savedErrno)

proc repro_hook_writev*(fd: cint; iov: pointer; iovcnt: cint): int
    {.exportc, cdecl, dynlib.} =
  ## ROUND-4 RW1 — writev(2): vectored write (NOT the hooked write(2)). The
  ## linker/archiver/log-writer idiom; r4_write rdwr_writev.c recorded it as INPUT.
  if not initialized or bypassEvidence():
    return ct_macos_real_writev(fd, iov, iovcnt)
  hookScope()
  result = forward ct_macos_real_writev(fd, iov, iovcnt)
  let savedErrno = getErrno()
  if result >= 0:
    recordFdWrite(fd, result)
  setErrno(savedErrno)

proc repro_hook_ftruncate*(fd: cint; length: int64): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-4 RW1 — ftruncate(2): an fd-based size/content mutation. The ld64 linker
  ## idiom is "open O_RDWR, ftruncate to final size, mmap-write" — R9 catches the
  ## mmap region but a ftruncate-only shrink (destroying tail bytes) or zero-extend
  ## escaped (r4_write rdwr_ftruncate.c / clean_ftruncate.c). Record a write on the
  ## fd's path; `length` (the new size) is stamped for provenance.
  if not initialized or bypassEvidence():
    return ct_macos_real_ftruncate(fd, length)
  hookScope()
  result = forward ct_macos_real_ftruncate(fd, length)
  let savedErrno = getErrno()
  if result == 0:
    recordFdWrite(fd, int(length), "ftruncate")
  setErrno(savedErrno)

proc repro_hook_truncate*(path: cstring; length: int64): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-4 RW1 — truncate(2): a PATH-based size/content mutation with no fd and
  ## no write(2). r4_write path_truncate.c / clean_truncate.c left ZERO records
  ## referencing the mutated output. Record a write on the CANONICAL path
  ## (mirroring the rename-dest output handling).
  if not initialized or bypassEvidence():
    return ct_macos_real_truncate(path, length)
  hookScope()
  result = forward ct_macos_real_truncate(path, length)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  if result == 0:
    recordPathWrite(path, length, "truncate")
  setErrno(savedErrno)

proc repro_hook_mmap*(adr: pointer; length: csize_t; prot, flags, fd: cint;
    offset: int64): pointer {.exportc, cdecl, dynlib.} =
  ## ROUND-2 R9 — the output-via-memory blind spot. A file modified through a
  ## MAP_SHARED|PROT_WRITE mapping changes content with NO write(2) syscall, so the
  ## round-1 hook set saw only the open. We forward via the inline-asm BSD mmap
  ## syscall (full 64-bit return, allocation-free) then classify the mapping (see
  ## recordMmap): a MAP_SHARED|PROT_WRITE file mapping is recorded as a content
  ## WRITE on the fd's path; read-only/private/anonymous mappings are intentionally
  ## NOT recorded (the open already covers a read mapping — no double-record).
  ##
  ## mmap is INTERPOSE-only (not body-patched): build tools call mmap directly, so
  ## the __interpose tuple sees the program's own MAP_SHARED writes; mmap is also a
  ## very hot, early-init libsystem entry (dyld/malloc map heavily before main), so
  ## body-patching it would add early-init risk for no coverage gain.
  ##
  ## RE-ENTRANCY (critical): the recording path (recordMmap → baseRecord/emitRecord)
  ## ALLOCATES, and malloc mmaps, so a naive hook would re-enter itself and recurse
  ## to a stack-overflow crash. `inMmapHook` (a thread-local depth) makes any mmap
  ## issued WHILE recording take the plain forward (no record), so the outer call
  ## records exactly once and the inner allocations just map. The global `disabled`
  ## guard is NOT reused for this because emitRecord bails when disabled>0 (it would
  ## suppress the very record we want); `inMmapHook` gates ONLY the re-entry.
  # Only FILE-backed (fd >= 0) mappings reach this Nim hook — the C thunk
  # `repro_wrap_mmap` forwards every anonymous/fd-less mapping (incl. every libmalloc
  # arena-grow mmap) via the raw syscall WITHOUT entering Nim. That gate is
  # load-bearing: touching the `inMmapHook` {.threadvar.} below from inside libmalloc
  # (a macOS dyld-TLV first-touch mallocs) re-enters the allocator under its own lock
  # and corrupts the heap → SIGSEGV (see repro_wrap_mmap). libmalloc issues ONLY
  # anonymous (fd < 0) mappings, so a fd >= 0 mapping is never issued from within
  # libmalloc and this hook — and its threadvar — only runs in a re-entrancy-safe
  # context. `inMmapHook` still guards the recording path's own allocations
  # (recordMmap → baseRecord/emitRecord mmap → this hook) from recursion.
  if not initialized or bypassEvidence() or inMmapHook > 0:
    return ct_macos_real_mmap(adr, length, prot, flags, fd, offset)
  hookScope()
  inc inMmapHook
  result = forward ct_macos_real_mmap(adr, length, prot, flags, fd, offset)
  let savedErrno = getErrno()
  recordMmap(result, length, prot, flags, fd)
  setErrno(savedErrno)
  dec inMmapHook

proc repro_hook_opendir*(path: cstring): pointer {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_interpose_real_opendir(path)
  hookScope()
  muteBegin()
  try:
    reentryTestPoint(6)
    result = forward ct_macos_interpose_real_opendir(path)
  finally:
    muteEnd()
  if result != nil:
    # Remember the ABSOLUTE directory (anchored on the cwd at opendir time):
    # every readdir record of this DIR* names it, possibly after a chdir.
    let savedErrno = getErrno()
    let anchored = anchoredPath(AtFdCwd, path)
    updateDirPath(result, cstring(anchored))
    # ROUND-4 RW2 (break D1) — snapshot the directory's mtime+size ONCE here so
    # every readdir record can carry it without a per-entry stat.
    updateDirMeta(result, cstring(anchored))
    setErrno(savedErrno)

proc repro_hook_readdir*(dirp: pointer): pointer {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_interpose_real_readdir(dirp)
  hookScope()
  let dirPath = pathForDir(dirp)
  # ROUND-4 RW2 (break D1) — the dir's mtime+size, captured once at opendir (NOT
  # re-stat'd per readdir). A net-zero add+remove bumps the dir mtime, so this
  # makes a glob-based dependency that the bare count signal hid detectable.
  let dirMetaStr = metaForDir(dirp)
  muteBegin()
  try:
    result = forward ct_macos_interpose_real_readdir(dirp)
  finally:
    muteEnd()
  if result != nil:
    var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
    record.path = dirPath
    record.result = 1
    record.detail = if dirMetaStr.len > 0: "readdir " & dirMetaStr else: "readdir"
    emitRecord(record)

proc repro_hook_closedir*(dirp: pointer): cint {.exportc, cdecl, dynlib.} =
  if not initialized or shouldBypass():
    return ct_macos_interpose_real_closedir(dirp)
  hookScope()
  muteBegin()
  try:
    result = forward ct_macos_interpose_real_closedir(dirp)
  finally:
    muteEnd()
  removeDirPath(dirp)

# --- Unified stat-family hooks (interpose + body-patch share ONE hook) ---
#
# There is exactly ONE hook per stat-family call, used by BOTH the static
# __DATA,__interpose tuples AND the body-patch install. Each forwards to the
# kernel via the RAW stat64/lstat64/fstatat64/access syscall
# (ct_macos_bodypatch_real_*), NOT via the named symbol / dlsym.
#
# WHY the forward MUST bypass the named entry: body-patch (always installed by
# default) REPLACES the named stat/lstat/fstatat/access entry points. If this
# hook forwarded via the by-name real (ct_macos_interpose_real_stat, which
# resolves the symbol with dlsym / NSLookupSymbolInImage), the resolved address
# would BE the body-patched entry → the call would re-enter THIS hook → the
# record would be emitted TWICE (the double-processing bug). Forwarding via the
# raw syscall reaches the kernel directly, so a given stat() records EXACTLY ONCE
# regardless of which mechanism's entry it arrived through and never re-enters.
# The *64 syscall variants fill the modern 64-bit-inode `struct stat` the caller
# expects (see macos_interpose_runtime.nim).

proc repro_hook_stat*(path: cstring; buf: pointer): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_bodypatch_real_stat(path, buf)
  hookScope()
  result = forward ct_macos_bodypatch_real_stat(path, buf)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  # ROUND-2 R4 — record the as-passed probe (with (dev, ino)) AND, when the raw
  # path is non-canonical, a companion probe on the realpath form. stat()'s path
  # resolves against the CWD, exactly as realpath does, so both absolute and
  # relative (post-chdir) paths canonicalise correctly.
  let dino = statDetail("", buf, result == 0)
  recordPathProbe(result, path, 0, dino)
  recordCanonicalPathProbe(result, path, 0, dino)
  setErrno(savedErrno)

proc repro_hook_lstat*(path: cstring; buf: pointer): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_bodypatch_real_lstat(path, buf)
  hookScope()
  result = forward ct_macos_bodypatch_real_lstat(path, buf)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  let dino = statDetail("", buf, result == 0)
  recordPathProbe(result, path, 0, dino)
  # If the lstat'd object IS a symlink, also record its resolved target so
  # editing the target (while the link is unchanged) stays a visible dependency
  # (round-1 break #7 / mcapSymlink). Gated on S_ISLNK so realpath is only
  # paid for actual symlinks, never the stat-probe storm.
  if result == 0 and ct_macos_stat_is_symlink(buf):
    recordCanonicalProbe(result, path)
  else:
    # ROUND-2 R4 — for a non-symlink lstat, the canonical-companion (a mid-path
    # symlink, case-fold, `.`/`..`) is still relevant; recordCanonicalProbe already
    # covered the symlink-leaf case above, so avoid emitting it twice.
    recordCanonicalPathProbe(result, path, 0, dino)
  setErrno(savedErrno)

proc repro_hook_fstatat*(dirfd: cint; path: cstring; buf: pointer;
    flag: cint): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_bodypatch_real_fstatat(dirfd, path, buf, flag)
  hookScope()
  result = forward ct_macos_bodypatch_real_fstatat(dirfd, path, buf, flag)
  let savedErrno = getErrno()
  let anchored = anchoredPath(dirfd, path)
  let path = cstring(anchored)
  let dino = statDetail("fstatat dirfd=" & $dirfd, buf, result == 0)
  recordPathProbe(result, path, 0, dino)
  # ROUND-3 S2a — the canonical companion. `path` is already anchored on the
  # dirfd's directory (or the cwd for AT_FDCWD) above, which closes the round-2
  # residual where a dirfd-relative fstatat recorded only the bare relative
  # component; realpath (or the lexical form for a miss) then canonicalises it
  # exactly as for stat.
  recordCanonicalPathProbe(result, path, 0, dino)
  setErrno(savedErrno)

proc repro_hook_access*(path: cstring; mode: cint): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_bodypatch_real_access(path, mode)
  hookScope()
  result = forward ct_macos_bodypatch_real_access(path, mode)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  # access has no stat buffer, so no (dev, ino) is available. ROUND-4 RW2 (break
  # D2): on SUCCESS, raw-stat the path (reentrancy-free, bounded — only on success,
  # so the ENOENT probe storm is skipped) to fold in the same mtime+size signal a
  # stat() probe gets, making a stat-only file's content change / a dir's mtime
  # bump detectable through an access()-based existence probe too
  # (r4_dir/neg_probe.c, misc_probe.c). Record the raw probe and, on success, the
  # canonical companion (ROUND-2 R4).
  var detail = ""
  if result == 0:
    var mtime, size: uint64
    if ct_macos_stat_path_mtime_size(path, addr mtime, addr size):
      detail = metaSuffix("", mtime, size)
  recordPathProbe(result, path, mode, detail)
  recordCanonicalPathProbe(result, path, mode, detail)
  setErrno(savedErrno)

proc repro_hook_statfs*(path: cstring; buf: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-5 P2 — statfs(path) probes the filesystem containing `path` (fstype,
  ## mount point, block counts). The metadata gap is that the TARGET PATH was
  ## unrecorded, so a build gated on `statfs` (e.g. picking a code path by
  ## filesystem type) named no dependency at all. Record the path as an
  ## mrPathProbe, canonicalised exactly like stat/access: the raw probe AND —
  ## success or ENOENT — the realpath / lexical-canonical companion (reusing the
  ## Phase-1 lexical helper for the missing-path case) so a canonical-keying
  ## consumer matches. `struct statfs` is NOT a `struct stat`, so no (dev,ino) is
  ## extracted; the detail tags the source.
  if not initialized or bypassEvidence():
    return ct_macos_bodypatch_real_statfs(path, buf)
  hookScope()
  result = forward ct_macos_bodypatch_real_statfs(path, buf)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordPathProbe(result, path, 0, "statfs")
  recordCanonicalPathProbe(result, path, 0, "statfs")
  setErrno(savedErrno)

proc repro_hook_fstatfs*(fd: cint; buf: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-5 P2 — fstatfs(fd) is the fd form; recover the fd's canonical path via
  ## F_GETPATH (a raw fcntl, reentrancy-free) and record it as an mrPathProbe so
  ## the filesystem probe names the same canonical path the by-path form would.
  ## An fd with no recoverable path (e.g. a socket/pipe) records nothing.
  if not initialized or bypassEvidence():
    return ct_macos_bodypatch_real_fstatfs(fd, buf)
  hookScope()
  result = forward ct_macos_bodypatch_real_fstatfs(fd, buf)
  let savedErrno = getErrno()
  var pbuf: array[1024, char]
  if fd >= 0 and ct_macos_fd_real_path(fd, addr pbuf[0], csize_t(pbuf.len)) != 0:
    let p = $cast[cstring](addr pbuf[0])
    if p.len > 0:
      recordPathProbe(result, cstring(p), 0, "fstatfs fd=" & $fd)
  setErrno(savedErrno)

# --- Unified rename-family hooks (interpose + body-patch share ONE hook) ---
#
# gnulib/autotools makefiles materialise outputs atomically via the
# `chmod a-w $@t; mv $@t $@` idiom (e.g. lib/configmake.h, version.c) — an
# mv that issues rename(2)/renameat(2). Monitoring rename closes the coverage
# gap these output moves would otherwise leave AND ensures the body-patch backend
# does not BREAK the move (the keystone failure was the body-patch corrupting
# subprocesses during exactly such a make). As with the stat family, each hook
# forwards to the kernel via the RAW rename/renameat syscall
# (ct_macos_real_rename*), NOT the named symbol, so a single rename records
# EXACTLY ONCE on every backend and never re-enters the (possibly patched) entry.

proc repro_hook_rename*(fromPath, toPath: cstring): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_rename(fromPath, toPath)
  hookScope()
  result = forward ct_macos_real_rename(fromPath, toPath)
  let savedErrno = getErrno()
  let anchoredFrom = anchoredPath(AtFdCwd, fromPath)
  let anchoredTo = anchoredPath(AtFdCwd, toPath)
  let fromPath = cstring(anchoredFrom)
  let toPath = cstring(anchoredTo)
  recordRename(result, fromPath, toPath, "rename")
  setErrno(savedErrno)

proc repro_hook_renameat*(fromfd: cint; fromPath: cstring; tofd: cint;
    toPath: cstring): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_renameat(fromfd, fromPath, tofd, toPath)
  hookScope()
  result = forward ct_macos_real_renameat(fromfd, fromPath, tofd, toPath)
  let savedErrno = getErrno()
  let anchoredFrom = anchoredPath(fromfd, fromPath)
  let anchoredTo = anchoredPath(tofd, toPath)
  let fromPath = cstring(anchoredFrom)
  let toPath = cstring(anchoredTo)
  recordRename(result, fromPath, toPath,
    "renameat fromfd=" & $fromfd & " tofd=" & $tofd)
  setErrno(savedErrno)

# --- Unified path-mutation hooks (ROUND-4 RW2 / break D3) -----------------
#
# mkdir / mkdirat / rmdir / unlink / unlinkat are the output-directory MUTATION
# surface round-3 left entirely unhooked (only rename was covered), so a build's
# mkdir/unlink/rmdir took real effect with NO record while the depfile declared a
# `path-mutation` gap marked required=false — letting an unhooked mutation
# coexist with mcComplete (r4_dir/misc_probe.c). Like the stat/rename family each
# is a thin syscall wrapper, so the hook forwards via the RAW syscall
# (ct_macos_real_*), NOT the named symbol, so a single mutation records EXACTLY
# ONCE on every backend and never re-enters a body-patched entry. Each records an
# `mrPathMutation` OUTPUT fact (it does NOT downgrade — a normal build mutates its
# output tree, so flagging it would re-run everything: the cardinal sin).

proc repro_hook_mkdir*(path: cstring; mode: cint): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_mkdir(path, mode)
  hookScope()
  result = forward ct_macos_real_mkdir(path, mode)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordPathMutation(result, path, "mkdir")
  setErrno(savedErrno)

proc repro_hook_mkdirat*(dirfd: cint; path: cstring; mode: cint): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_mkdirat(dirfd, path, mode)
  hookScope()
  result = forward ct_macos_real_mkdirat(dirfd, path, mode)
  let savedErrno = getErrno()
  let anchored = anchoredPath(dirfd, path)
  let path = cstring(anchored)
  recordPathMutation(result, path, "mkdirat dirfd=" & $dirfd)
  setErrno(savedErrno)

proc repro_hook_rmdir*(path: cstring): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_rmdir(path)
  hookScope()
  result = forward ct_macos_real_rmdir(path)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordPathMutation(result, path, "rmdir")
  setErrno(savedErrno)

proc repro_hook_unlink*(path: cstring): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_unlink(path)
  hookScope()
  result = forward ct_macos_real_unlink(path)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordPathMutation(result, path, "unlink")
  setErrno(savedErrno)

proc repro_hook_unlinkat*(dirfd: cint; path: cstring; flags: cint): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_unlinkat(dirfd, path, flags)
  hookScope()
  result = forward ct_macos_real_unlinkat(dirfd, path, flags)
  let savedErrno = getErrno()
  let anchored = anchoredPath(dirfd, path)
  let path = cstring(anchored)
  # AT_REMOVEDIR (flags & 0x80 on Darwin) makes unlinkat behave like rmdir; the
  # detail records the flags for provenance either way.
  recordPathMutation(result, path,
    "unlinkat dirfd=" & $dirfd & " flags=" & $flags)
  setErrno(savedErrno)

# symlink / symlinkat ADD a directory entry — the create-side mirror of the
# unlink/rmdir remove-side: a build that lays down a versioned-library symlink
# (libfoo.dylib -> libfoo.N.dylib), an `ln -s` install step, or any tool that
# materializes a symlink into the output tree mutates the namespace exactly as
# unlink does. They were the one common mutation the round-4 RW2 surface still
# left unhooked, so without them advertising mcapPathMutation as "supported" (no
# required=false gap) would overclaim the mutation coverage. The MUTATION is the
# newly created LINK path (`symlink(target, linkpath)` — arg 2; `symlinkat(target,
# dirfd, linkpath)` — arg 3); `target` is the link's CONTENTS, kept in the detail
# for provenance. Each forwards via the RAW syscall (body-patch-safe) and records
# an `mrPathMutation` OUTPUT fact (no downgrade — same rationale as mkdir/unlink).

proc repro_hook_symlink*(target, linkpath: cstring): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_symlink(target, linkpath)
  hookScope()
  result = forward ct_macos_real_symlink(target, linkpath)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, linkpath)
  let linkpath = cstring(anchored)
  recordPathMutation(result, linkpath, "symlink target=" & $target)
  setErrno(savedErrno)

proc repro_hook_symlinkat*(target: cstring; dirfd: cint; linkpath: cstring): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_symlinkat(target, dirfd, linkpath)
  hookScope()
  result = forward ct_macos_real_symlinkat(target, dirfd, linkpath)
  let savedErrno = getErrno()
  let anchored = anchoredPath(dirfd, linkpath)
  let linkpath = cstring(anchored)
  recordPathMutation(result, linkpath,
    "symlinkat dirfd=" & $dirfd & " target=" & $target)
  setErrno(savedErrno)

# --- Unified clonefile / link / copyfile hooks (content dependency, #3) ---
#
# Each forwards via the body-patch-safe path (raw syscall for clonefile/link;
# the resolved genuine libsystem entry for copyfile — copyfile is interpose-only
# and never body-patched, see its forwarder doc) and classifies the SOURCE as a
# content read + the DESTINATION as an output write.

proc repro_hook_clonefile*(src, dst: cstring; flags: cint): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_clonefile(src, dst, flags)
  hookScope()
  result = forward ct_macos_real_clonefile(src, dst, flags)
  let savedErrno = getErrno()
  recordContentCopy(result, anchoredPath(AtFdCwd, src),
    anchoredPath(AtFdCwd, dst), "clonefile")
  setErrno(savedErrno)

proc repro_hook_clonefileat*(srcfd: cint; src: cstring; dstfd: cint;
    dst: cstring; flags: cint): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_clonefileat(srcfd, src, dstfd, dst, flags)
  hookScope()
  result = forward ct_macos_real_clonefileat(srcfd, src, dstfd, dst, flags)
  let savedErrno = getErrno()
  recordContentCopy(result, anchoredPath(srcfd, src), anchoredPath(dstfd, dst),
    "clonefileat srcfd=" & $srcfd & " dstfd=" & $dstfd)
  setErrno(savedErrno)

proc repro_hook_fclonefileat*(srcfd, dstfd: cint; dst: cstring;
    flags: cint): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_fclonefileat(srcfd, dstfd, dst, flags)
  hookScope()
  result = forward ct_macos_real_fclonefileat(srcfd, dstfd, dst, flags)
  let savedErrno = getErrno()
  # The source is named only by fd; record its mapped path (empty ⇒ skipped).
  recordContentCopy(result, pathForFd(srcfd), anchoredPath(dstfd, dst),
    "fclonefileat srcfd=" & $srcfd)
  setErrno(savedErrno)

proc repro_hook_link*(src, dst: cstring): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_link(src, dst)
  hookScope()
  result = forward ct_macos_real_link(src, dst)
  let savedErrno = getErrno()
  recordContentCopy(result, anchoredPath(AtFdCwd, src),
    anchoredPath(AtFdCwd, dst), "link")
  setErrno(savedErrno)

proc repro_hook_linkat*(fd1: cint; src: cstring; fd2: cint; dst: cstring;
    flag: cint): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_linkat(fd1, src, fd2, dst, flag)
  hookScope()
  result = forward ct_macos_real_linkat(fd1, src, fd2, dst, flag)
  let savedErrno = getErrno()
  recordContentCopy(result, anchoredPath(fd1, src), anchoredPath(fd2, dst),
    "linkat fd1=" & $fd1 & " fd2=" & $fd2)
  setErrno(savedErrno)

proc repro_hook_copyfile*(src, dst: cstring; state: pointer;
    flags: uint32): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_copyfile(src, dst, state, flags)
  hookScope()
  result = forward ct_macos_real_copyfile(src, dst, state, flags)
  let savedErrno = getErrno()
  if (flags and (CopyfileClone or CopyfileCloneForce)) != 0:
    recordContentCopy(result, anchoredPath(AtFdCwd, src),
      anchoredPath(AtFdCwd, dst), "copyfile-clone")
  setErrno(savedErrno)

proc repro_hook_fcopyfile*(srcfd, dstfd: cint; state: pointer;
    flags: uint32): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_fcopyfile(srcfd, dstfd, state, flags)
  hookScope()
  result = forward ct_macos_real_fcopyfile(srcfd, dstfd, state, flags)
  let savedErrno = getErrno()
  if (flags and (CopyfileClone or CopyfileCloneForce)) != 0:
    recordContentCopy(result, pathForFd(srcfd), pathForFd(dstfd),
      "fcopyfile srcfd=" & $srcfd & " dstfd=" & $dstfd)
  setErrno(savedErrno)

# --- Unified getattrlist-family hooks (path-probe, break #5) -------------
# getattrlist/getattrlistat/fgetattrlist are an existence+metadata probe with NO
# stat record, so a tool that checks "does this exist / what is its mtime" via
# them hides the dependency. Classify as a path-probe (like stat). Each forwards
# via the RAW syscall, bypassing any body-patched named entry.

proc repro_hook_getattrlist*(path: cstring; al, buf: pointer; size: csize_t;
    opts: culong): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_getattrlist(path, al, buf, size, opts)
  hookScope()
  result = forward ct_macos_real_getattrlist(path, al, buf, size, opts)
  let savedErrno = getErrno()
  let anchored = anchoredPath(AtFdCwd, path)
  let path = cstring(anchored)
  recordPathProbe(result, path, 0, "getattrlist")
  setErrno(savedErrno)

proc repro_hook_getattrlistat*(fd: cint; path: cstring; al, buf: pointer;
    size: csize_t; opts: culong): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_getattrlistat(fd, path, al, buf, size, opts)
  hookScope()
  result = forward ct_macos_real_getattrlistat(fd, path, al, buf, size, opts)
  let savedErrno = getErrno()
  let anchored = anchoredPath(fd, path)
  let path = cstring(anchored)
  let d = "getattrlistat dirfd=" & $fd
  recordPathProbe(result, path, 0, d)
  # ROUND-3 S2a — same canonical companion as fstatat (the path is anchored on the
  # dirfd above), so a dirfd-relative getattrlistat metadata probe is matchable
  # against a canonical cache key.
  recordCanonicalPathProbe(result, path, 0, d)
  setErrno(savedErrno)

proc repro_hook_fgetattrlist*(fd: cint; al, buf: pointer; size: csize_t;
    opts: culong): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_fgetattrlist(fd, al, buf, size, opts)
  hookScope()
  result = forward ct_macos_real_fgetattrlist(fd, al, buf, size, opts)
  let savedErrno = getErrno()
  let p = pathForFd(fd)
  if p.len > 0:
    recordPathProbe(result, cstring(p), 0, "fgetattrlist fd=" & $fd)
  setErrno(savedErrno)

# --- Per-entry directory enumeration (getattrlistbulk / getdirentries) ---
# The libsystem-wrapper call sites are reachable; a program issuing the RAW
# getdirentries64 syscall inline is the structurally-unfixable raw-syscall gap
# (#6). Records the dir as enumerated (per-child parsing deferred — see
# recordDirEnumByFd).

proc repro_hook_getattrlistbulk*(dirfd: cint; al, buf: pointer; size: csize_t;
    opts: uint64): cint {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_getattrlistbulk(dirfd, al, buf, size, opts)
  hookScope()
  result = forward ct_macos_real_getattrlistbulk(dirfd, al, buf, size, opts)
  if result > 0:
    recordDirEnumByFd(dirfd, "getattrlistbulk")

proc repro_hook_getdirentries*(fd: cint; buf: pointer; nbytes: cint;
    basep: ptr clong): cint {.exportc, cdecl, dynlib.} =
  ## Hook for the LEGACY 32-bit-inode `getdirentries` (#196) entry. Forwards via
  ## the matching legacy raw syscall so a 32-bit-inode caller's buffer keeps the
  ## layout it expects. NOTE: modern `readdir`/`readdir_r`/`scandir` do NOT reach
  ## here — they use `__getdirentries64` (see repro_hook_getdirentries64).
  if not initialized or bypassEvidence():
    return ct_macos_real_getdirentries(fd, buf, nbytes, basep)
  hookScope()
  result = forward ct_macos_real_getdirentries(fd, buf, nbytes, basep)
  if result > 0:
    recordDirEnumByFd(fd, "getdirentries")

proc repro_hook_getdirentries64*(fd: cint; buf: pointer; bufsize: csize_t;
    basep: ptr clong): clong {.exportc, cdecl, dynlib.} =
  ## Hook for the PRIVATE 64-bit-inode `___getdirentries64` (#344) entry that
  ## modern `readdir$INODE64`/`readdir_r`/`scandir` use to refill their buffer.
  ##
  ## ROUND-4 P0 TRANSPARENCY FIX (correctness): the body-patch backend overwrites
  ## `___getdirentries64` in place. The earlier code routed BOTH `getdirentries`
  ## and `__getdirentries64` through ONE hook that forwarded via the LEGACY
  ## 32-bit-inode `SYS_getdirentries` (#196). The 32-bit record layout is
  ## incompatible with the 64-bit one `readdir` then parses, so under the shim a
  ## monitored program's directory listing was CORRUPTED — every entry name lost
  ## its leading byte, `..` was dropped, and large directories lost entries. That
  ## is a transparency violation (a monitor must not change observable behavior):
  ## it broke real tools (CPython 3.12 failed to import `encodings`; GNU `ls`
  ## returned garbage). Forwarding via the matching `SYS_getdirentries64` here
  ## makes the buffer BYTE-IDENTICAL to an unmonitored call while still recording
  ## the directory-enumerate dependency.
  if not initialized or bypassEvidence():
    return ct_macos_real_getdirentries64(fd, buf, bufsize, basep)
  hookScope()
  result = forward ct_macos_real_getdirentries64(fd, buf, bufsize, basep)
  if result > 0:
    recordDirEnumByFd(fd, "getdirentries64")

# --- Unified connect hook (IPC / breakaway detection, T3a / break #1) -----
# There is exactly ONE connect hook, used by BOTH the static __DATA,__interpose
# tuple AND the body-patch install. connect is a thin syscall wrapper, so — like
# the stat/rename/clonefile families — the hook forwards via the RAW SYS_connect
# syscall (ct_macos_real_connect), bypassing any body-patched libsystem `connect`
# entry so a single connect records EXACTLY ONCE and never re-enters the patch.

proc repro_hook_connect*(fd: cint; address: pointer; addrLen: uint32): cint
    {.exportc, cdecl, dynlib.} =
  if not initialized or bypassEvidence():
    return ct_macos_real_connect(fd, address, addrLen)
  hookScope()
  result = forward ct_macos_real_connect(fd, address, addrLen)
  let savedErrno = getErrno()
  # Record an ESTABLISHED connection (result == 0 — the blocking daemon/sccache
  # case), an in-flight NON-BLOCKING one (result < 0 && EINPROGRESS — the
  # connection will complete asynchronously; the peer pid may not be resolvable
  # yet, which the merge treats conservatively as out-of-tree), or a BLOCKING
  # one interrupted by a caught signal (EINTR), which POSIX says is not aborted
  # but "established asynchronously"
  # (https://pubs.opengroup.org/onlinepubs/9799919799/functions/connect.html),
  # so it is in flight exactly as EINPROGRESS is. Leaving EINTR out recorded
  # nothing at all for it, so a handler installed without SA_RESTART made an
  # undeclared connection invisible. A hard failure (ECONNREFUSED, …) reached
  # no peer and is NOT an `mrIpcConnect`.
  if result == 0 or (result < 0 and
      (savedErrno == EInProgress or savedErrno == EIntr)):
    recordIpcConnect(fd, address, addrLen, result)
  elif result < 0 and connectFailureReadAddress(savedErrno):
    # Only a failure the protocol returned: after EFAULT, EINVAL, EBADF, ...
    # the address may never have been readable, and reading it here would
    # crash the program (`io_mon/posix_connect`).
    # A failed AF_INET/AF_INET6 connect is recorded as an ATTEMPT
    # (`mrConnectAttempt`), never as an `mrIpcConnect`: it reached no peer,
    # so it must not downgrade, but it is the evidence that the process
    # tried (the Linux and Windows shims record the same).
    recordConnectAttempt(fd, address, addrLen, result, savedErrno)
  setErrno(savedErrno)

# --- ROUND-4 IP1 — local-IPC-fd CREATE hooks (pipe/socket/socketpair/accept) ---
#
# Close the round-4 IP1 re-break (research/adversarial-2026-06-round4/r4_residual/
# pipe_launcher.c + pipe_client.c): an out-of-tree launcher creates a pipe, writes
# a build-relevant marker, clears CLOEXEC on the read end, and execs a MONITORED
# client which reads the inherited fd and bakes it into its output. The read was
# recorded `chan=opaque role=read` but — because an inherited pipe has NO connect()
# (the IPC-connect machinery is blind) and NO in-tree create — nothing ever paired
# it, so it never downgraded ⇒ a false `mcComplete` with the secret input absent.
#
# THE FIX (apply the pair-not-name lesson): these hooks record EVERY in-tree
# creation of a local IPC fd, stamping the fd's (dev,ino) identity so the merge can
# PAIR a later inherited opaque read against it. An opaque read whose object has an
# in-tree create (the clang driver↔cc1 pipes, an in-tree `pipe()+fork` pipeline, an
# in-tree socket IPC / accept) is paired and stays mcComplete — the CARDINAL-SIN
# guard; an opaque read whose object has NO in-tree create (the out-of-tree
# pipe_launcher's pipe) DOWNGRADES. The cardinal-sin guard rides entirely on the
# pairing, exactly like shm (create vs attach) and FIFO (write vs read).
#
# All INTERPOSE-ONLY (like connect/shm_open): build tools call pipe/socket/
# socketpair/accept DIRECTLY, so the interpose tuple captures the program's own
# calls; a libsystem-INTERNAL pipe/socketpair (dispatch/xpc plumbing) is
# shared-cache-internal and never reaches here — and even if one did, it would only
# ADD an in-tree create (which can never CAUSE a downgrade — it only suppresses
# one), so it is fail-safe. Each forwards via the genuine entry (raw syscall for the
# thin wrappers; the shim-skipping image walk for `pipe`, whose Darwin arm64 ABI
# returns both fds in registers) so it never re-enters its own interpose binding.

proc repro_hook_pipe*(fds: ptr cint): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-4 IP1 — pipe(2). On success records BOTH fds as in-tree local-fd
  ## creates (the two ends have DISTINCT inodes on macOS, and the inherited READ
  ## end is what a downstream consumer fstats, so both must be paired).
  if not initialized or bypassEvidence():
    return ct_macos_real_pipe(fds)
  hookScope()
  result = forward ct_macos_real_pipe(fds)
  let savedErrno = getErrno()
  if result == 0 and fds != nil:
    let arr = cast[ptr UncheckedArray[cint]](fds)
    recordLocalFdCreate(arr[0])
    recordLocalFdCreate(arr[1])
  setErrno(savedErrno)

proc repro_hook_socketpair*(domain, typ, protocol: cint; sv: ptr cint): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-4 IP1 — socketpair(2). Records BOTH ends as in-tree local-fd creates
  ## (distinct inodes), so an inherited end read in-tree pairs and does not
  ## downgrade while an out-of-tree socketpair inherited by a monitored child does.
  if not initialized or bypassEvidence():
    return ct_macos_real_socketpair(domain, typ, protocol, sv)
  hookScope()
  result = forward ct_macos_real_socketpair(domain, typ, protocol, sv)
  let savedErrno = getErrno()
  if result == 0 and sv != nil:
    let arr = cast[ptr UncheckedArray[cint]](sv)
    recordLocalFdCreate(arr[0])
    recordLocalFdCreate(arr[1])
  setErrno(savedErrno)

proc repro_hook_socket*(domain, typ, protocol: cint): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-4 IP1 — socket(2). Records the new socket fd as an in-tree create so a
  ## later read on a socket a monitored process created itself (a connect-client
  ## reading its peer's reply, etc.) is paired — the IPC-connect machinery still
  ## owns the out-of-tree-PEER downgrade decision; this only suppresses a SPURIOUS
  ## IP1 opaque-read downgrade of an in-tree-created socket.
  if not initialized or bypassEvidence():
    return ct_macos_real_socket(domain, typ, protocol)
  hookScope()
  result = forward ct_macos_real_socket(domain, typ, protocol)
  let savedErrno = getErrno()
  if result >= 0:
    recordLocalFdCreate(result)
  setErrno(savedErrno)

proc repro_hook_accept*(s: cint; address: pointer; addrLen: ptr uint32): cint
    {.exportc, cdecl, dynlib.} =
  ## ROUND-4 IP1 — accept(2). The accepted connection is a NEW fd (distinct inode)
  ## a monitored SERVER created itself; recording it keeps an in-tree server's
  ## read of an accepted connection mcComplete (the cardinal-sin guard for the
  ## intra-tree IPC pair probe, whose parent accept()s then read()s).
  if not initialized or bypassEvidence():
    return ct_macos_real_accept(s, address, addrLen)
  hookScope()
  result = forward ct_macos_real_accept(s, address, addrLen)
  let savedErrno = getErrno()
  if result >= 0:
    recordLocalFdCreate(result)
  setErrno(savedErrno)

# --- XPC / Mach-port breakaway hooks (R-C, round-2 break R2) --------------
# XPC and raw Mach RPC bottom out in mach_msg to launchd's bootstrap port and
# NEVER call connect(2), so the connect hook above is blind to a monitored
# client that delegates a file read to an out-of-tree Mach/XPC service (the
# confirmed r2_xpc break). We hook the cheap connection-establishment boundary —
# bootstrap_look_up (raw-Mach clients) and xpc_connection_create_mach_service
# (the XPC client entry) — NOT the hot mach_msg send path. Both are
# INTERPOSE-ONLY (not body-patched): the program's own direct call to either is
# caught by the __interpose tuple; a shared-cache-INTERNAL bootstrap_look_up
# (e.g. a framework that internally brokers an XPC connection) is a documented
# residual for the EndpointSecurity backend (T3c). Each forwards via the GENUINE
# libsystem entry (resolved through the shim-skipping image walk), never a
# by-name call that could re-enter the shim's own interpose binding.

proc repro_hook_bootstrap_look_up*(bp: uint32; serviceName: cstring;
    sp: ptr uint32): cint {.exportc, cdecl, dynlib.} =
  ## bootstrap_look_up hook (R-C): a raw-Mach client resolving a service name to a
  ## send port. Record only a SUCCESSFUL lookup (KERN_SUCCESS == 0 and a non-null
  ## returned port) of a NON-`com.apple.*` service as an out-of-tree breakaway
  ## (see recordMachLookup / the cardinal-sin filter). A failed lookup reached no
  ## peer and is not recorded.
  if not initialized or bypassEvidence():
    return ct_macos_real_bootstrap_look_up(bp, serviceName, sp)
  hookScope()
  result = forward ct_macos_real_bootstrap_look_up(bp, serviceName, sp)
  let savedErrno = getErrno()
  if result == 0 and sp != nil and sp[] != 0'u32:
    recordMachLookup(serviceName, result)
  setErrno(savedErrno)

const
  # XPC_CONNECTION_MACH_SERVICE_LISTENER (<xpc/connection.h>, 1<<0): the SERVER
  # side — a monitored process OFFERING a mach service, not delegating a read to
  # one. A listener is not a breakaway-via-delegation, so it is NOT recorded
  # (recording it could falsely downgrade a monitored tool that hosts a service).
  XpcMachServiceListener = 1'u64

proc trackPendingAppleXpc(conn: pointer; name: string) {.raises: [].} =
  ## ROUND-4 S0' — remember that the exempted SIP-declared `com.apple.*` XPC
  ## connection `conn` is for `name`, so the reply hook can later verify its peer's
  ## signature. Bounded by MachServiceCacheCap (cleared wholesale when exceeded).
  if conn == nil:
    return
  shimAcquire(machServiceLock)
  if pendingAppleXpc.len >= MachServiceCacheCap:
    pendingAppleXpc.clear()
  pendingAppleXpc[cast[uint](conn)] = name
  shimRelease(machServiceLock)

proc pendingAppleXpcName(conn: pointer): string {.raises: [].} =
  ## ROUND-4 S0' — the exempted `com.apple.*` service name `conn` was created for,
  ## or "" if `conn` is not a tracked exempted Apple XPC connection.
  if conn == nil:
    return ""
  shimAcquire(machServiceLock)
  result = pendingAppleXpc.getOrDefault(cast[uint](conn), "")
  shimRelease(machServiceLock)

proc repro_hook_xpc_connection_create_mach_service*(name: cstring;
    targetq: pointer; flags: uint64): pointer {.exportc, cdecl, dynlib.} =
  ## xpc_connection_create_mach_service hook (R-C): the XPC CLIENT entry. XPC sits
  ## on Mach, but modern libxpc resolves the service via an internal
  ## (shared-cache) lookup path that the interposed `bootstrap_look_up` does not
  ## see, so we hook the XPC create entry directly. We record the INTENT to talk
  ## to a non-system mach service at connection-create time (the connection is
  ## lazy; recording at create is conservative — write-intent style — and cannot
  ## miss a later send). A successful create returns a non-nil xpc_connection_t.
  ## A LISTENER connection (the server role) is skipped (see XpcMachServiceListener).
  ##
  ## ROUND-4 S0' — a SIP-declared `com.apple.*` connection is still EXEMPTED here
  ## (machServiceRecordable returns false ⇒ recordMachLookup emits nothing), BUT it
  ## is now TRACKED so the reply hook can VERIFY the peer's signature once the
  ## monitored program's own traffic establishes it: the create-time exemption
  ## trusts the NAME, and S0' showed an attacker can register a genuine declared
  ## name, so the name-trust is provisional pending an owner check.
  if not initialized or bypassEvidence():
    return ct_macos_real_xpc_create_mach_service(name, targetq, flags)
  hookScope()
  result = forward ct_macos_real_xpc_create_mach_service(name, targetq, flags)
  if result != nil and (flags and XpcMachServiceListener) == 0:
    recordMachLookup(name, 0)
    # Track the EXEMPTED SIP-declared com.apple.* connections for S0' peer
    # verification (recordMachLookup recorded the non-exempt ones already).
    if name != nil and ($name).startsWith(AppleServicePrefix) and
        not machServiceRecordable(name):
      trackPendingAppleXpc(result, $name)

proc repro_hook_xpc_connection_send_message_with_reply_sync*(conn: pointer;
    message: pointer): pointer {.exportc, cdecl, dynlib.} =
  ## ROUND-4 S0' — XPC synchronous request/reply hook. This is the point where the
  ## monitored program's OWN message round-trip establishes the connection's peer,
  ## so `xpc_connection_get_audit_token` finally yields the responder's pid (it is 0
  ## at create/resume — the connection is lazy). We NEVER inject a message: we
  ## piggyback the program's own reply.
  ##
  ## If `conn` is a SIP-declared `com.apple.*` connection that was EXEMPTED at
  ## create time, and the peer is now AUTHORITATIVELY NON-platform (csops succeeded
  ## and CS_PLATFORM_BINARY is clear — an attacker-owned process serving a forged
  ## `com.apple.*` name, the S0' break), the name-based exemption was WRONG: we
  ## record the breakaway so it downgrades. A platform peer (genuine Apple service)
  ## or any UNCERTAIN result (-1: no peer yet / csops failed) is the fail-safe — NO
  ## downgrade — so a normal build talking to a real com.apple.* service is never
  ## falsely re-run. Recorded once per connection (the entry is consumed).
  if not initialized or bypassEvidence():
    return ct_macos_real_xpc_reply_sync(conn, message)
  hookScope()
  result = forward ct_macos_real_xpc_reply_sync(conn, message)
  let name = pendingAppleXpcName(conn)
  if name.len == 0:
    return
  let status = ct_macos_xpc_peer_platform_status(conn)
  if status == 0:
    # AUTHORITATIVE non-platform peer for a com.apple.* name → forged service.
    var pid = 0
    let audit = ct_macos_xpc_peer_pid(conn)
    if audit > 0: pid = audit
    emitMachBreakaway(cstring(name), 0,
      "peer=non-platform pid=" & $pid & " forged-apple-xpc")
  if status != -1:
    # Verified (platform OR authoritative non-platform): drop the pending entry so
    # the breakaway is recorded at most once. An UNKNOWN (-1) keeps it pending in
    # case a later reply establishes the peer.
    shimAcquire(machServiceLock)
    pendingAppleXpc.del(cast[uint](conn))
    shimRelease(machServiceLock)

# --- ROUND-2 R-D (break R10) non-file determinism hooks -------------------
#
# All INTERPOSE-ONLY (NOT body-patched). This is DELIBERATE and is the heart of
# the cardinal-sin guard for the randomness arm: interpose sees ONLY the
# program's OWN direct call (an import-stub crossing), never a libsystem-INTERNAL
# one. So malloc's internal arc4random (zone cookies), stack-guard setup, mktemp,
# and DNS query-id randomness — all direct intra-dylib calls inside libsystem —
# are NEVER misattributed to the program. Each hook forwards via the genuine
# libsystem entry (ct_macos_real_*, resolved shim-skipping) so it never re-enters
# its own wrapper, then routes through the deduped recorder. errno is preserved
# around the recording for the functions that report via errno.

var rawSyscallFileOpFlagged {.threadvar.}: bool
  ## ROUND-5 D — once-per-thread guard so a program that pumps file `syscall(2)`
  ## calls emits ONE downgrade record, not one per call (keeps the hot path + the
  ## depfile bounded). A downgrade is idempotent — one event-loss already forces
  ## mcIncomplete — so flagging once is sufficient.

proc repro_hook_syscall*(number, a1, a2, a3, a4, a5, a6, a7: clong): clong
    {.exportc, cdecl, dynlib.} =
  ## ROUND-5 D — the `syscall(2)` escape hatch. A program can reach a file through
  ## the (non-inlined) libsystem `syscall` indirect trap instead of the named
  ## `open`/`read`/… entries the hooks cover, leaving the dependency INVISIBLE → a
  ## false mcComplete (research/adversarial-2026-07-round5/unhooked p_syscall*). We
  ## cannot faithfully re-attribute an arbitrary indirect syscall to a path/fd here
  ## (the arg shape is number-specific and the fd→path map may not hold it), so for a
  ## FILE-family number we DOWNGRADE (conservative re-run) — the honest fail-safe,
  ## symmetric with the inline-svc __text scan. Non-file numbers forward untouched.
  ## Forwarded via the raw `svc` (ct_macos_real_syscall), never a patched named
  ## symbol, so there is no re-entry. (An INLINE svc in the program's own code never
  ## reaches here — it is caught at load by the main-__text scan.)
  if not initialized or bypassEvidence():
    return ct_macos_real_syscall(number, a1, a2, a3, a4, a5, a6, a7)
  hookScope()
  if ct_macos_syscall_is_file_op(number) and not rawSyscallFileOpFlagged:
    rawSyscallFileOpFlagged = true
    var rec = baseRecord(mrEventLoss, moEventLoss)
    rec.detail = "monitored binary reads files via the syscall(2) escape hatch; " &
      "interpose cannot attribute them (raw-syscall blind spot; EndpointSecurity)"
    emitRecord(rec)
  result = forward ct_macos_real_syscall(number, a1, a2, a3, a4, a5, a6, a7)

proc repro_hook_getenv*(name: cstring): cstring {.exportc, cdecl, dynlib.} =
  ## Observed declared input (env). Forwards via the genuine getenv (environ walk)
  ## then records the queried NAME (deduped, denylisted). Does NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_getenv(name)
  hookScope()
  result = forward ct_macos_real_getenv(name)
  let savedErrno = getErrno()
  recordEnvRead(name)
  setErrno(savedErrno)

proc repro_hook_sysctlbyname*(name: cstring; oldp: pointer; oldlenp: ptr csize_t;
    newp: pointer; newlen: csize_t): cint {.exportc, cdecl, dynlib.} =
  ## Observed declared input (sysctl by name, e.g. "hw.ncpu"). Does NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_sysctlbyname(name, oldp, oldlenp, newp, newlen)
  hookScope()
  result = forward ct_macos_real_sysctlbyname(name, oldp, oldlenp, newp, newlen)
  let savedErrno = getErrno()
  if name != nil:
    recordSysctlRead($name)
  setErrno(savedErrno)

proc repro_hook_sysctl*(name: ptr cint; namelen: cuint; oldp: pointer;
    oldlenp: ptr csize_t; newp: pointer; newlen: csize_t): cint
    {.exportc, cdecl, dynlib.} =
  ## Observed declared input (integer-MIB sysctl form). The MIB ints are rendered
  ## to a stable "mib:6.5" identity for the cache key. Does NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_sysctl(name, namelen, oldp, oldlenp, newp, newlen)
  hookScope()
  result = forward ct_macos_real_sysctl(name, namelen, oldp, oldlenp, newp, newlen)
  let savedErrno = getErrno()
  var buf: array[128, char]
  if ct_macos_sysctl_mib_describe(name, namelen, addr buf[0],
      csize_t(buf.len)) > 0:
    recordSysctlRead($cast[cstring](addr buf[0]))
  setErrno(savedErrno)

proc repro_hook_uname*(buf: pointer): cint {.exportc, cdecl, dynlib.} =
  ## Observed declared input (machine config). Does NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_uname(buf)
  hookScope()
  result = forward ct_macos_real_uname(buf)
  let savedErrno = getErrno()
  recordSysctlRead("uname")
  setErrno(savedErrno)

proc repro_hook_gethostname*(name: cstring; namelen: csize_t): cint
    {.exportc, cdecl, dynlib.} =
  ## Observed declared input (host identity). Does NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_gethostname(name, namelen)
  hookScope()
  result = forward ct_macos_real_gethostname(name, namelen)
  let savedErrno = getErrno()
  recordSysctlRead("gethostname")
  setErrno(savedErrno)

proc repro_hook_gethostuuid*(uuid: pointer; timeout: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## Observed declared input (host uuid). Does NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_gethostuuid(uuid, timeout)
  hookScope()
  result = forward ct_macos_real_gethostuuid(uuid, timeout)
  let savedErrno = getErrno()
  recordSysctlRead("gethostuuid")
  setErrno(savedErrno)

# ROUND-2 R-D CARDINAL-SIN FIX — the entropy hooks emit policy evidence, so false
# positives still matter. The original "interpose only sees the
# program's own call" premise was WRONG: /usr/lib/libobjc, /usr/lib/swift,
# /usr/lib/system/libsystem_malloc / _trace call arc4random_buf and
# /usr/lib/system/libcorecrypto calls getentropy on EVERY process startup, all
# cross-dylib (so they DO cross the interpose stub) — which downgraded every real
# program. We therefore
# ATTRIBUTE each entropy call to its CALLER (the `caller` return address the C
# wrapper passes via __builtin_return_address) and flag ONLY when the caller lies in
# a NON-SYSTEM image's __TEXT. The benign libsystem/libobjc/libswift baseline lands
# in a system dylib and is excluded; the program's own (or its plugins'/toolchain
# dylibs') direct arc4random/getentropy is still recorded. The check is a pure
# pointer-range scan (ct_macos_addr_in_nonsystem) — these hooks fire UNDER dyld's
# loader lock during image init, where a dladdr-based check would risk re-entering
# dyld; a range scan touches no dyld/malloc/lock and is re-entry-safe.
#
# ROUND-3 S3b — the attribution was WIDENED from main-exe-only
# (ct_macos_addr_in_program) to ANY NON-SYSTEM image (ct_macos_addr_in_nonsystem):
# a dlopen'd compiler pass-plugin or a non-system toolchain dylib that draws entropy
# and bakes it into output (research/.../res1_dylib_entropy) is now flagged too,
# closing the round-2 documented false-negative. The non-system image __TEXT ranges
# are pre-registered from the dyld add-image hook (the SAME classification the
# library-load filter uses), so the hot path stays a pure range scan.

proc repro_hook_getentropy*(buf: pointer; len: csize_t; caller: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## NON-DETERMINISM (entropy) evidence, but ONLY for the program's own use
  ## (ROUND-3 S3b: caller in ANY non-system image — the main exe OR a dylib/plugin).
  ## Forward genuine, conditionally flag.
  if not initialized or bypassEvidence():
    return ct_macos_real_getentropy(buf, len)
  hookScope()
  result = forward ct_macos_real_getentropy(buf, len)
  let savedErrno = getErrno()
  if ct_macos_addr_in_nonsystem(caller):
    recordNonDeterministic("getentropy")
  setErrno(savedErrno)

proc repro_hook_arc4random*(caller: pointer): cuint {.exportc, cdecl, dynlib.} =
  ## NON-DETERMINISM (entropy) evidence for the program's own use only.
  if not initialized or bypassEvidence():
    return ct_macos_real_arc4random()
  hookScope()
  result = forward ct_macos_real_arc4random()
  if ct_macos_addr_in_nonsystem(caller):
    recordNonDeterministic("arc4random")

proc repro_hook_arc4random_buf*(buf: pointer; n: csize_t; caller: pointer)
    {.exportc, cdecl, dynlib.} =
  ## NON-DETERMINISM (entropy) evidence for the program's own use only. The
  ## shim's OWN nonce randomness bypasses this wrapper (repro_macos_random_bytes
  ## issues a raw getentropy); the libsystem/libobjc/libswift startup baseline is
  ## excluded by the caller-image check (its caller is in /usr/lib).
  if not initialized or bypassEvidence():
    ct_macos_real_arc4random_buf(buf, n)
    return
  hookScope()
  forward ct_macos_real_arc4random_buf(buf, n)
  if ct_macos_addr_in_nonsystem(caller):
    recordNonDeterministic("arc4random_buf")

proc repro_hook_arc4random_uniform*(upper: cuint; caller: pointer): cuint
    {.exportc, cdecl, dynlib.} =
  ## NON-DETERMINISM (entropy) evidence for the program's own use only.
  if not initialized or bypassEvidence():
    return ct_macos_real_arc4random_uniform(upper)
  hookScope()
  result = forward ct_macos_real_arc4random_uniform(upper)
  if ct_macos_addr_in_nonsystem(caller):
    recordNonDeterministic("arc4random_uniform")

proc repro_hook_secrandom*(rnd: pointer; count: csize_t; bytes: pointer;
    caller: pointer): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-5 P2 — SecRandomCopyBytes (Security.framework, Apple's RECOMMENDED
  ## entropy API). NON-DETERMINISM (entropy) evidence, recorded like
  ## getentropy/arc4random and — same as them — ONLY when the caller lies in a
  ## NON-SYSTEM image (caller attribution), so a libsystem/framework startup
  ## baseline is excluded and a normal cc/clang compile is never falsely flagged
  ## (the cardinal-sin guard). Deduped once per process.
  if not initialized or bypassEvidence():
    return ct_macos_real_secrandom(rnd, count, bytes)
  hookScope()
  result = forward ct_macos_real_secrandom(rnd, count, bytes)
  let savedErrno = getErrno()
  if ct_macos_addr_in_nonsystem(caller):
    recordNonDeterministic("SecRandomCopyBytes")
  setErrno(savedErrno)

proc repro_hook_ccrandom*(bytes: pointer; count: csize_t;
    caller: pointer): cint {.exportc, cdecl, dynlib.} =
  ## ROUND-5 P2 — CCRandomGenerateBytes (CommonCrypto). NON-DETERMINISM (entropy)
  ## evidence, recorded like SecRandomCopyBytes with the same caller attribution +
  ## per-process dedup.
  if not initialized or bypassEvidence():
    return ct_macos_real_ccrandom(bytes, count)
  hookScope()
  result = forward ct_macos_real_ccrandom(bytes, count)
  let savedErrno = getErrno()
  if ct_macos_addr_in_nonsystem(caller):
    recordNonDeterministic("CCRandomGenerateBytes")
  setErrno(savedErrno)

proc repro_hook_clock_gettime*(clk: cint; ts: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## WALL-CLOCK read — RECORD but do NOT downgrade (the cardinal-sin guard: almost
  ## every program times a loop benignly). The shim's own monoNowNs clock reads run
  ## under `disabled` (during emit), so they forward without recording.
  if not initialized or bypassEvidence():
    return ct_macos_real_clock_gettime(clk, ts)
  timeHook(tsClockGettime, ct_macos_real_clock_gettime(clk, ts))

proc repro_hook_gettimeofday*(tp: pointer; tzp: pointer): cint
    {.exportc, cdecl, dynlib.} =
  ## WALL-CLOCK read — RECORD but do NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_gettimeofday(tp, tzp)
  timeHook(tsGettimeofday, ct_macos_real_gettimeofday(tp, tzp))

proc repro_hook_time*(tloc: pointer): clonglong {.exportc, cdecl, dynlib.} =
  ## WALL-CLOCK read — RECORD but do NOT downgrade.
  if not initialized or bypassEvidence():
    return ct_macos_real_time(tloc)
  timeHook(tsTime, ct_macos_real_time(tloc))

# NOTE: mach_absolute_time / mach_continuous_time are intentionally NOT hooked.
# ROUND-5 P2 attempted to record them as TIME evidence but the interpose is FATAL:
# dyld's __DATA,__interpose binding is GLOBAL, so it rebinds libdispatch/libsystem's
# OWN mach_absolute_time calls (their hottest inner loops, and early libSystem init)
# to our wrapper, which deterministically SIGKILLs rustc/clang (the mmap-reentrancy
# cardinal guard, tests/macos/test_io_mon_macos_mmap_reentrancy). This was
# empirically re-confirmed across every mitigation — a dlsym-free inline CNTVCT
# early forward, C-side caller attribution keeping system callers entirely in C,
# and a pure-inline system forward all still crash — so the intervention is fatal
# regardless of what the wrapper does. mach_*_time is also a monotonic tick counter
# (not a wall clock) with no raw-syscall forward, so the gettimeofday/time/
# clock_gettime wall-clock signals cover the surface that matters. See the runtime
# C note (R-D) — this is a documented residual.

# --- Unified spawn-family hooks ------------------------------------------
#
# There is exactly ONE hook per spawn-family call, used by BOTH the static
# __DATA,__interpose tuples AND the body-patch install. They close the
# SHARED-CACHE-INTERNAL spawn blind spot: a
# `system()`/`popen()`/`NSTask` launch issues its `posix_spawn`/`fork`+`execve`
# INSIDE libsystem, never through the program's own import stubs, so the static
# `__DATA,__interpose` section never sees it — the child (e.g. a SIP-protected
# `/bin/sh`) would get NEITHER re-propagation NOR SIP-rewrite, and its whole
# subtree would run unmonitored (a FALSE SKIP). Body-patching the spawn-family
# ENTRY points catches the internal caller and re-applies propagation + rewrite.
#
# Forwarding constraint (WHY each hook bypasses the named entry): body-patch
# (always installed by default) has REPLACED the named
# fork/execve/posix_spawn symbols. If a hook forwarded through the named symbol
# / dlsym (e.g. ct_macos_interpose_real_fork, which resolves via
# NSLookupSymbolInImage), that address would BE the body-patched entry → the
# call would re-enter THIS SAME hook → the record would be emitted TWICE and
# env-propagation / SIP-rewrite would be applied twice (the double-processing
# bug). So each hook forwards via a body-patch-SAFE path that reaches the kernel
# / original body WITHOUT going through the (possibly patched) named entry:
#   * execve     -> the raw-syscall forwarder (raw `SYS_execve`, which itself
#                   re-adds DYLD_INSERT_LIBRARIES + CT_SANDBOX_TOOLS_DIR and
#                   SIP-rewrites the path before the kernel call). execve does
#                   not return on success, so its record is emitted FIRST.
#   * fork       -> raw `SYS_fork` (a fork child inherits the loaded shim+env;
#                   only RECORDING is needed).
#   * posix_spawn-> rewrite env+path ONCE, then forward via a TRAMPOLINE into the
#                   original wrapper body so libsystem's own
#                   `_posix_spawn_args_desc` marshalling runs. When no trampoline
#                   was built (interpose-only backend, where the entry is NOT
#                   patched) the by-name real (ct_macos_interpose_real_posix_spawn)
#                   is re-entry-free and already rewrites, so it is used instead.

var bodypatchPosixSpawnTramp: pointer = nil
  ## Trampoline into the ORIGINAL posix_spawn body (set at install time, before
  ## the entry is patched). nil ⇒ trampoline build was skipped (non-relocatable
  ## prologue / failure) OR the body-patch backend is not installed
  ## (interpose-only), and the hook then degrades to the by-name forwarder (the
  ## named entry is NOT patched in that case, so by-name is re-entry-free).
var bodypatchPosixSpawnpTramp: pointer = nil

proc repro_hook_execve*(path: cstring; argv, envp: cstringArray): cint
    {.exportc, cdecl, dynlib.} =
  ## Unified execve hook (interpose + body-patch). Record the exec, then forward
  ## via the raw-syscall forwarder (raw `SYS_execve`, which re-adds the injection
  ## env vars and SIP-rewrites the path). The raw syscall bypasses the possibly
  ## body-patched named `execve` entry, so there is no re-entry under `both`.
  ##
  ## execve does not return on success — it REPLACES the process image — so the
  ## record must be both EMITTED *and* FLUSHED before the forward. Emitting only
  ## appends to the per-thread fragment BUFFER, which the new image never flushes
  ## (it loses the old image's in-flight batch); the buffered exec record would
  ## then be dropped, and with it the launched-binary dependency for this exec
  ## (an input the evidence must not lose). We therefore flush the in-flight
  ## batch to disk before forwarding.
  ## (The fork+exec case is the important one: a forked child's exec record lives
  ## only in that child's buffer, which exec would otherwise discard.)
  if not initialized or disabled > 0:
    return withProgramMask ct_macos_interpose_real_execve(path, argv, envp)
  hookScope()
  # An exec between a hook's call and its record (a signal handler's)
  # replaces the image before the record is made.
  reportAbandonedForwards()
  if shimLockDepth > 0:
    # A signal handler execs while this thread is inside a shim critical
    # section: recording the exec would take `recordLock` or `canonicalLock`,
    # which may be the one held. Report the skip (the image is about to be
    # replaced, so this is the last chance), flush, and forward.
    markReentrySkipped()
    discard repro_monitor_shim_flush()
    return forwardPrerecorded withProgramMask ct_macos_interpose_real_execve(path, argv, envp)
  if forkChildBypass:
    # A fork child that bypasses shim tables records no exec. When the new
    # image loads the shim it records itself, but when it cannot (a binary
    # without a drop-in that strips the injection, a static one) the missing
    # exec record is the only trace of an unmonitored subtree: the merge's
    # exec-coverage check needs it to see the loss. So report the skip, and
    # flush it now, because the exec discards this image's buffer.
    reportForkChildSkippedEvidence()
    discard repro_monitor_shim_flush()
    return forwardPrerecorded withProgramMask ct_macos_interpose_real_execve(path, argv, envp)
  # The tree-ledger entry for THIS pid, before the image is replaced: an exec
  # keeps the pid and start time, so the entry stays valid for the new image
  # even if it never loads the shim. Usually already there (shim init or the
  # fork hook wrote it); a `vfork` child runs no fork hook and gets it here.
  markTreeLedgerEntry(c_getpid(), ct_macos_proc_start_usec(c_getpid()))
  var record = baseRecord(mrProcessExec, moExecute)
  # A relative program path is resolved against the cwd now; record it so.
  let execPath = anchoredExecPath(path, pathSearched = false)
  if path != nil:
    record.path = execPath
  record.detail = "execve"
  emitRecord(record)
  # ROUND-3 S2c — ALSO record the SYMLINK/realpath-RESOLVED launched binary's BYTES
  # as a CONTENT read. execve records `path` verbatim, so `execve("/dir/tool_link",
  # …)` where tool_link→tool named only the LINK; swapping the real binary's bytes
  # (toolchain wrapper symlinks, busybox-style multi-call dispatch, /usr/bin
  # symlinks) was invisible → a false skip (r3_fd p_symexec). canonicalPathFor
  # realpath-resolves the path (returns "" when already canonical or unresolvable —
  # e.g. a non-existent / PATH-searched name — so no spurious companion).
  #
  # It is recorded as mrFileRead/moFileRead (the launched binary's CONTENT is the
  # dependency — mirroring recordLibraryLoad), DELIBERATELY NOT a second
  # mrProcessExec: a duplicate process-exec for this pid would inflate the merge's
  # exec-coverage count (writer.unmonitoredSubtreeLossCount case (b)) and FALSELY
  # downgrade a normal compile to mcIncomplete (the cardinal sin — observed). A
  # content read participates in no process-tree check, so completeness is unchanged
  # while the binary's bytes bust the cache on a content swap. Emitted BEFORE the
  # flush below because execve does not return on success. (fexecve/execveat do not
  # exist on macOS and /dev/fd/N exec fails natively, so the symlink is the live
  # Darwin vector.)
  if path != nil:
    let canonical = canonicalPathFor(execPath)
    if canonical.len > 0:
      var resolved = baseRecord(mrFileRead, moFileRead)
      resolved.result = 0
      resolved.path = canonical
      resolved.detail = "execve resolved-target"
      emitRecord(resolved)
  discard repro_monitor_shim_flush()
  result = forwardPrerecorded withProgramMask ct_macos_interpose_real_execve(path, argv, envp)

proc repro_hook_exit*(status: cint) {.exportc, cdecl, dynlib, noreturn.} =
  ## ROUND-4 V1 — unified `_exit`/`_Exit` hook (interpose + body-patch). `_exit(2)`
  ## terminates the process IMMEDIATELY, running NEITHER libc atexit handlers NOR
  ## the dyld destructor — so the destructor's fragment flush (which closes the
  ## kill-before-flush window for a normal `exit()`/`return`) never fires, and any
  ## records this process buffered but did not yet flush are lost. The dominant
  ## real case is a `vfork` child: it shares the parent's address space (and the
  ## shim's per-thread fragment batch), does a little file I/O, and is REQUIRED by
  ## POSIX to leave only via `_exit`/exec. Its buffered reads then vanished ~1/3 of
  ## the time while the merge still reported mcComplete — a false-completeness
  ## integrity gap (the cardinal sin). The `vfork`+exec case already held because
  ## the exec hook flushes first; this closes the `vfork`+`_exit` (no-exec) case.
  ##
  ## FIX: flush the in-flight batch SYNCHRONOUSLY, then forward via the raw
  ## `SYS_exit` trap. We flush the BATCH ONLY (`flushFragmentBatch`, under the
  ## shim mute so its own `write()` does not recurse) — NOT `closeFragmentSlot`:
  ## in a vfork child the slot state and fragment fd are SHARED with the suspended
  ## parent, so closing/resetting the slot would yank the parent's open fragment.
  ## Flushing the batch writes the buffered frames to the still-open fd and only
  ## resets `batchLen`, leaving the parent's slot intact to keep appending. The
  ## flush is allocation-free (a `writeBuffer` into an already-open file), hence
  ## async-signal-safe enough for the vfork-child context. Forwarding via the raw
  ## syscall (not the possibly body-patched libsystem `_exit`) avoids re-entry.
  if initialized and disabled == 0:
    # A handler that `_exit`s from inside a shim critical section ends the
    # image before the section reports its re-entry skip.
    reportPendingReentry()
    # One that `_exit`s between a hook's call and its record abandons it.
    reportAbandonedForwards()
    withShimMuted:
      try:
        flushFragmentBatch()
      except CatchableError, Defect:
        # Never let a flush failure prevent termination — degrade to the
        # (already-broken) prior behaviour rather than hang the exiting process.
        discard
  ct_macos_real_exit(status)

var bodypatchForkTramp: pointer = nil
  ## Trampoline into the ORIGINAL libsystem `fork` body (set at install time,
  ## before the entry is patched). The fork hook forwards through this so
  ## libsystem's `pthread_atfork` + malloc fork handlers run — WITHOUT it, a raw
  ## `SYS_fork` leaves the child's libsystem_malloc state inconsistent and the
  ## child SIGTRAPs (`brk`) on its first allocation (observed crashing bash/sh
  ## subshells during a monitored gnulib make on macOS 26). nil ⇒ the trampoline
  ## build was skipped (the C forwarder then falls back to the raw syscall) OR the
  ## body-patch backend is not installed (interpose-only — the named entry is NOT
  ## patched, so the by-name real is re-entry-free).

proc repro_hook_fork*(): PidT {.exportc, cdecl, dynlib.} =
  ## Unified fork hook (interpose + body-patch). Forward through the fork
  ## TRAMPOLINE into libsystem's own `fork` body so its `pthread_atfork` + malloc
  ## fork handlers run (resetting the allocator across the fork); the raw
  ## `SYS_fork` forwarder previously skipped that and crashed fork children in
  ## libsystem_malloc. The trampoline bypasses the (possibly body-patched) named
  ## `fork` entry, so there is no re-entry under `both`. A fork child inherits the
  ## already-loaded shim + env, so NO propagation is needed — only recording
  ## (process-tree accounting: every process of the tree is in the evidence).
  ## When no trampoline was built (interpose-only, or the build was skipped)
  ## the C forwarder falls back to a re-entry-free path (the named entry is not
  ## patched there).
  if not initialized or shouldBypass():
    return ct_macos_bodypatch_call_fork(bodypatchForkTramp)
  hookScope()
  result = forward ct_macos_bodypatch_call_fork(bodypatchForkTramp)
  if result > 0:
    recordSpawn(result, result, nil, "fork")
  elif result == 0:
    # (The child's first record drops the inherited fragment slot without
    # flushing it: `writer.slotInheritedAcrossFork`.) Also in a child that
    # bypasses shim tables (`forkChildBypass`): the process-start and its
    # tree-ledger entry use only `recordLock`, the fragment registry and this
    # thread's own slot, which the atfork child handler left usable.
    recordProcessStart()

var inSpawnForward {.threadvar.}: int
  ## Spawn-forward re-entrancy depth. The trampoline forward runs the ORIGINAL
  ## libsystem posix_spawn body, which on macOS re-invokes the public
  ## posix_spawn(p) symbol internally (the PATH-search / arg-desc wrapper funnels
  ## back through it). Because the SAME unified hook is installed on BOTH the
  ## body-patched entry AND the global __DATA,__interpose binding, that internal
  ## re-invocation lands back in this hook.
  ##
  ## Under the body-patch backend the re-entry MUST forward through the TRAMPOLINE
  ## (which holds the relocated original prologue and jumps PAST the patch) — the
  ## only genuinely re-entry-free path. The by-name "real" forwarder
  ## (ct_macos_interpose_real_posix_spawn) is NOT safe here: body-patch overwrites
  ## the libsystem posix_spawn body IN PLACE, so a by-name forward resolves the
  ## patched entry and loops back into this hook forever (observed as a
  ## spawn-hook <-> repro_macos_real_posix_spawn infinite recursion). The by-name
  ## path is reserved for the INTERPOSE-ONLY backend, where the named symbol is
  ## unpatched and dyld's __interpose tuples do not apply to the shim's own
  ## image-local lookup. The depth counter still gates env/path rewriting and the
  ## spawn record to the OUTERMOST (depth-0) forward, so the internal
  ## re-invocation is forwarded verbatim and recorded exactly once.

proc spawnForward(tramp: pointer; pid: ptr PidT; path: cstring;
    fileActions, attrp: pointer; argv, envp: cstringArray;
    byName: proc(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                 argv, envp: cstringArray): cint {.nimcall.};
    detail: string; pathSearched: bool): cint =
  ## Shared posix_spawn(p) forwarding core (DRY between the two variants).
  ## `pathSearched` is true for posix_spawnp, whose slash-less `path` is a PATH
  ## lookup rather than a cwd-relative name (see anchoredExecPath).
  ##
  ## Apply env-propagation + SIP-rewrite EXACTLY ONCE, forward to the real
  ## implementation via a path that bypasses the possibly body-patched named
  ## entry, then record the spawn:
  ##   * tramp != nil (body-patch active), outermost call: the named entry IS
  ##     patched, so we pre-rewrite env+path here and forward through the
  ##     TRAMPOLINE into the original wrapper body (the trampoline does NOT
  ##     rewrite). The original body re-invokes the public symbol internally; see
  ##     `inSpawnForward` for why the re-entry must NOT re-use the trampoline.
  ##   * tramp == nil (interpose-only / trampoline build skipped) OR a re-entry
  ##     while a forward is already in flight: forward through the by-name real
  ##     (which itself rewrites once and is re-entry-free), WITHOUT pre-rewriting,
  ##     so the rewrite still happens exactly once.
  ## Recording the spawn once, at the OUTERMOST forward only, keeps a single
  ## source of truth for the record (no duplication, no double-record under
  ## `both`, and no spurious record for the internal re-invocation).
  ##
  ## The record needs the child's pid even when the caller passes a NULL pid
  ## pointer, which POSIX permits: the outermost forward lends the call a slot
  ## then, so the spawn is recorded whether or not the caller asked for the pid.
  ## The caller never sees the slot: it is local to this frame, and an internal
  ## re-invocation (depth > 0) forwards whatever pointer it was handed, which
  ## under body-patch is the lent one.
  let outermost = inSpawnForward == 0
  # A SETEXEC spawn replaces this image on success; its exec was recorded
  # before the call (`recordSetexecExec`), so it leaves nothing to abandon,
  # and a call still pending on this thread is abandoned by it.
  let setexec = ct_macos_spawnattr_has_setexec(attrp)
  if setexec:
    reportAbandonedForwards()
  var lentPid: PidT
  let callPid = if outermost and pid == nil: addr lentPid else: pid
  if tramp == nil:
    # Interpose-only backend: the named ``posix_spawn`` symbol is NOT patched,
    # and dyld's __interpose tuples do not apply to the shim's OWN image-local
    # lookup, so the by-name real forwarder reaches the genuine libsystem entry
    # and is re-entry-free. (Pre-rewrite is skipped here: the by-name forwarder
    # rewrites env+path itself, exactly once.)
    result = forwardCall(not setexec, withProgramMask(
      byName(callPid, path, fileActions, attrp, argv, envp)))
  else:
    # Body-patch active (``both`` / ``bodypatch``). The libsystem ``posix_spawn``
    # body is patched IN PLACE, so the by-name "real" forwarder is NOT re-entry
    # free under this backend — it resolves the patched entry and loops back into
    # this hook forever (observed as a spawn-hook ↔ ``repro_macos_real_posix_spawn``
    # infinite recursion). The TRAMPOLINE (which holds the relocated original
    # prologue and jumps PAST the patch) is the only re-entry-free path into the
    # original marshalling body, so BOTH the outermost forward AND any in-flight
    # re-entry must go through it. The ``inSpawnForward`` depth still gates env+
    # path rewriting to EXACTLY ONCE (outermost only): the original body re-invokes
    # the public symbol internally, and that internal re-invocation must forward
    # the already-rewritten env/path verbatim rather than rewrite again.
    inc inSpawnForward
    try:
      if outermost:
        var effectiveEnvp: cstringArray = nil
        let effectivePath =
          ct_macos_bodypatch_spawn_rewrite(path, envp, addr effectiveEnvp)
        result = forwardCall(not setexec, withProgramMask(
          ct_macos_bodypatch_call_posix_spawn(tramp, callPid,
          effectivePath, fileActions, attrp, argv, effectiveEnvp)))
      else:
        # Internal re-invocation of the already-rewritten spawn: forward verbatim
        # through the trampoline (no second rewrite, no re-entry into the patch).
        result = forwardCall(not setexec, withProgramMask(
          ct_macos_bodypatch_call_posix_spawn(tramp, callPid, path,
          fileActions, attrp, argv, envp)))
    finally:
      dec inSpawnForward
  if outermost and result == 0 and callPid[] > 0:
    recordSpawn(callPid[], result, path, detail, pathSearched)

proc spawnForwardMuted(tramp: pointer; pid: ptr PidT; path: cstring;
    fileActions, attrp: pointer; argv, envp: cstringArray;
    byName: proc(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                 argv, envp: cstringArray): cint {.nimcall.}): cint =
  ## Forward a posix_spawn(p) WITHOUT recording (the shim is muted), reusing the
  ## SAME re-entry discipline as `spawnForward`. The trampoline path is taken
  ## only at the OUTERMOST forward and MUST bump `inSpawnForward` for its whole
  ## duration: libsystem's original body re-invokes the public symbol, which —
  ## because both the body-patched entry and the __interpose binding route here —
  ## lands back in this hook. Without the depth bump a muted spawn would re-enter
  ## the trampoline at depth 0 forever; with it, the re-entry stays on the
  ## trampoline (the only re-entry-free path under body-patch — the by-name real
  ## resolves the IN-PLACE patched entry and would loop). Only the interpose-only
  ## backend (``tramp == nil``) uses the by-name path, where the named symbol is
  ## unpatched and the forward is genuinely re-entry-free (mirrors the unmuted
  ## core, DRY).
  if tramp != nil:
    let outermost = inSpawnForward == 0
    if outermost: inc inSpawnForward
    try:
      result = withProgramMask(ct_macos_bodypatch_call_posix_spawn(tramp,
        pid, path, fileActions, attrp, argv, envp))
    finally:
      if outermost: dec inSpawnForward
  else:
    result = withProgramMask(byName(pid, path, fileActions, attrp, argv,
      envp))

proc repro_hook_posix_spawn*(pid: ptr PidT; path: cstring;
    fileActions, attrp: pointer; argv, envp: cstringArray): cint
    {.exportc, cdecl, dynlib.} =
  ## Unified posix_spawn hook (interpose + body-patch). Re-propagate injection +
  ## SIP-rewrite ONCE, forward via the trampoline (body-patch) or the by-name
  ## real (interpose-only / re-entry), record the spawn. The detail tag reflects
  ## which forward was taken so downstream can tell a body-patch-intercepted
  ## internal spawn from an interpose-visible one.
  if not initialized or bypassEvidence():
    # Muted: forward only (no record), via the depth-guarded muted forwarder so
    # the trampoline path cannot re-enter itself at depth 0 (see
    # `spawnForwardMuted` / `inSpawnForward`).
    return spawnForwardMuted(bodypatchPosixSpawnTramp, pid, path, fileActions,
      attrp, argv, envp, ct_macos_interpose_real_posix_spawn)
  hookScope()
  # A POSIX_SPAWN_SETEXEC spawn re-images THIS process and never returns on
  # success — record + flush the exec BEFORE forwarding (break #2).
  #
  # Only at the OUTERMOST forward, for the same reason `spawnForward` applies
  # env-propagation and the SIP rewrite exactly once: `posix_spawnp` reaches
  # the real implementation through libSystem's internal `posix_spawn`, which
  # the body patch also intercepts, so one user-level spawn fires both hooks.
  # Recording in both emitted the identical exec record twice, and a duplicate
  # is not cosmetic here — T0's coverage check compares exec and start tallies
  # (`execs >= starts` ⇒ unmonitored subtree), so a fully monitored
  # `arch -arch arm64 prog` chain came out as execs=3 starts=3 and was reported
  # as a loss. The subtree was captured; only the arithmetic said otherwise.
  if inSpawnForward == 0:
    recordSetexecExec(attrp, path, pathSearched = false)
  let detail =
    if bodypatchPosixSpawnTramp != nil and inSpawnForward == 0:
      "bodypatch-posix_spawn"
    else:
      "posix_spawn"
  spawnForward(bodypatchPosixSpawnTramp, pid, path, fileActions, attrp,
    argv, envp, ct_macos_interpose_real_posix_spawn, detail,
    pathSearched = false)

proc repro_hook_posix_spawnp*(pid: ptr PidT; path: cstring;
    fileActions, attrp: pointer; argv, envp: cstringArray): cint
    {.exportc, cdecl, dynlib.} =
  ## Unified posix_spawnp hook: as `repro_hook_posix_spawn` for the
  ## PATH-searching variant.
  if not initialized or bypassEvidence():
    # Muted: forward only (no record), via the depth-guarded muted forwarder
    # (see `spawnForwardMuted` / `inSpawnForward`).
    return spawnForwardMuted(bodypatchPosixSpawnpTramp, pid, path, fileActions,
      attrp, argv, envp, ct_macos_interpose_real_posix_spawnp)
  hookScope()
  # Outermost only — see the note in `repro_hook_posix_spawn`.
  if inSpawnForward == 0:
    recordSetexecExec(attrp, path, pathSearched = true)
  let detail =
    if bodypatchPosixSpawnpTramp != nil and inSpawnForward == 0:
      "bodypatch-posix_spawnp"
    else:
      "posix_spawnp"
  spawnForward(bodypatchPosixSpawnpTramp, pid, path, fileActions, attrp,
    argv, envp, ct_macos_interpose_real_posix_spawnp, detail,
    pathSearched = true)

proc reproRuntimeInit(envp: ptr cstring) {.exportc, raises: [].} =
  globalEnvp = envp
  discard repro_monitor_shim_init(nil)

# --- Monitoring mechanisms + DEBUG-ONLY per-mechanism diagnostic toggles ---
#
# On macOS the shim ALWAYS runs BOTH monitoring mechanisms by default — there is
# NO user-facing backend selector:
#   * interpose  — the static `__DATA,__interpose` section is linked into the
#                  shim unconditionally (it cannot be added or removed at
#                  runtime), so dyld always rebinds the monitored binary's own
#                  import stubs to the `repro_wrap_*` thunks.
#   * body-patch — the constructor ALWAYS runs `installBodypatchHooks`, which
#                  overwrites the libsystem syscall-wrapper entry points so that
#                  shared-cache-INTERNAL callers (which interpose never sees) are
#                  also captured.
# The two are additive: a given call is recorded by exactly one mechanism at its
# own layer, so the union is the full picture with no de-duplication needed.
#
# For DIAGNOSIS ONLY — and ONLY in NON-release (debug) builds — each mechanism
# has its own opt-in disable toggle. They let a developer perform a clean A/B to
# attribute a capture (or a regression) to a specific mechanism:
#   * IO_MON_DEBUG_DISABLE_BODYPATCH=1 → skip the body-patch install entirely
#     (→ interpose-only); proves which records come from interpose alone.
#   * IO_MON_DEBUG_DISABLE_INTERPOSE=1 → keep the static `__interpose` section
#     linked (it cannot be removed) but make the `repro_wrap_*` thunks STOP
#     RECORDING: instead of calling the recording `repro_hook_*`, they forward to
#     the REAL libsystem function via the (possibly body-patched) NAMED entry, so
#     body-patch records the call if it is active and nothing is recorded if it
#     is not. See `repro_interpose_disabled` in the C section for the exact
#     mechanism and re-entrancy handling.
#   * IO_MON_DEBUG_SKIP=<names> → comma-separated body-patch target names to skip
#     installing (finer-grained body-patch diagnosis).
# The clean A/B matrix these produce:
#   * neither disabled (DEFAULT)      — both mechanisms record at their own layer.
#   * body-patch disabled             — interpose only.
#   * interpose disabled              — body-patch only.
#   * both disabled                   — monitoring effectively off.
#
# DEFINE GATING: every `IO_MON_DEBUG_*` disable read is wrapped in
# `when defined(ioMonDebugEnvSwitches)`. In every other build, debug or
# release, the reads are not compiled in, the toggles are hard-wired off, and
# BOTH mechanisms are always on. Release-vs-debug is not the gate: a debug
# shim is shipped too (the flake package builds one), and the monitored
# program writes its children's environment, so a toggle it could set would
# let it switch monitoring off for them. Adding a future mechanism's toggle
# is a one-liner via `debugToggleEnabled` below.

type BodypatchHookSpec = object
  names: seq[string]   ## libsystem symbol variants that share this ABI
  hook: pointer        ## the body-hook to branch to

const BodypatchExcludeImage = "librepro_monitor_shim"

proc getEnvironValChar(envp: ptr cstring, key: cstring): cstring {.raises: [].} =
  if envp != nil:
    let envArr = cast[ptr UncheckedArray[cstring]](envp)
    var i = 0
    while true:
      let entry = envArr[i]
      if entry == nil:
        break
      var match = true
      var j = 0
      while key[j] != '\0':
        if entry[j] == '\0' or entry[j] != key[j]:
          match = false
          break
        inc j
      if match and entry[j] == '=':
        return cast[cstring](cast[int](entry) + j + 1)
      inc i
  return nil

proc shimLog(msg: string) {.raises: [].} =
  ## Emit a diagnostic line to the log file specified by `IO_MON_DEBUG_LOG_FILE`
  ## under the shim-muted guard, using raw system call wrappers so it bypasses
  ## any active hook interception.
  if globalEnvp == nil:
    return
  let logFileVal = getEnvironValChar(globalEnvp, "IO_MON_DEBUG_LOG_FILE")
  if logFileVal == nil or logFileVal[0] == '\0':
    return
  withShimMuted:
    let flags = OWrOnly or OCreat or OAppend
    let mode = 0o644.cint
    let fd = ct_macos_interpose_real_open(logFileVal, flags, mode)
    if fd >= 0:
      var line = msg & "\n"
      discard ct_macos_interpose_real_write(fd, addr line[0], csize_t(line.len))
      discard ct_macos_interpose_real_close(fd)

proc debugToggleEnabled(name: string): bool {.raises: [].} =
  ## Read a DEBUG-ONLY per-mechanism diagnostic toggle (`name` is the full env
  ## var, e.g. "IO_MON_DEBUG_DISABLE_BODYPATCH"). A toggle is honoured ONLY when
  ## its env var is exactly "1". Single source of truth for every `IO_MON_DEBUG_*`
  ## switch so adding a future mechanism's toggle is one call.
  ##
  ## DEFINE GATING: the env read is compiled in ONLY with the explicit
  ## `-d:ioMonDebugEnvSwitches`; every other build, debug or release, ALWAYS
  ## returns false, so both mechanisms stay on. It must not follow
  ## release-vs-debug: a debug shim is a shipped shim too (the flake package
  ## builds one), and the monitored program sets its children's environment,
  ## so a toggle read there would let the program turn monitoring off for its
  ## children. Tests that need the toggles build a private shim with the
  ## define (`buildPrivateMacosShimWithDebugSwitches`).
  when defined(ioMonDebugEnvSwitches):
    var value = ""
    withShimMuted:
      value = getEnv(name)
    result = value == "1"
  else:
    discard name
    result = false

proc setInterposeDisabledC(disabled: cint)
  {.importc: "repro_macos_set_interpose_disabled", cdecl.}
  ## Publish the interpose-disable diagnostic state to the C interpose thunks
  ## (see `repro_interpose_disabled`). Called once from the constructor.

proc setInterposeDisabled(disabled: bool) =
  setInterposeDisabledC(if disabled: 1.cint else: 0.cint)

proc bodypatchEnabled(): bool {.raises: [].} =
  ## Returns true unless the body-patch mechanism is disabled for diagnosis via
  ## the DEBUG-only `IO_MON_DEBUG_DISABLE_BODYPATCH` toggle (always true in a
  ## release build — body-patch is unconditionally installed there).
  not debugToggleEnabled("IO_MON_DEBUG_DISABLE_BODYPATCH")

proc reproBodypatchOpenHookAddr(): pointer
    {.importc: "repro_macos_bodypatch_open_hook_addr_fn", cdecl.}
  ## Address of the VARIADIC `repro_wrap_open` thunk. The body-patch backend must
  ## branch the patched libsystem `open`/`open$NOCANCEL`/`__open_nocancel` entries
  ## here (NOT to the fixed-3-arg `repro_hook_open`): on the arm64 Apple ABI a
  ## variadic `mode` argument is passed on the STACK, so the fixed-arg hook would
  ## read garbage from x2 and create `O_CREAT` files with a corrupt permission
  ## mode (the `both`-backend nimcache EACCES defect). The thunk reads `mode` via
  ## `va_arg` only when the flags require it, matching the interpose path.

proc reproBodypatchOpenatHookAddr(): pointer
    {.importc: "repro_macos_bodypatch_openat_hook_addr_fn", cdecl.}
  ## Address of the VARIADIC `repro_wrap_openat` thunk (same rationale as
  ## `reproBodypatchOpenHookAddr`, for the `openat` family).

proc installBodypatchHooks(envp: ptr cstring) {.exportc: "repro_monitor_install_bodypatch", raises: [].} =
  ## Install every file-relevant libsystem syscall-wrapper body patch. Runs in
  ## the constructor, single-threaded (dyld runs constructors before main and
  ## before any monitored thread starts), so the patcher's registry is
  ## race-free. Every failure is non-fatal: a reduced/empty capture degrades to
  ## "re-run" downstream, never a false skip.
  #
  # Publish the interpose-disable diagnostic state to the C thunks FIRST, while
  # still single-threaded in the constructor (before main / any monitored
  # thread). In release this is always false (the toggle is compiled out), so the
  # interpose thunks always record. When true (debug + IO_MON_DEBUG_DISABLE_INTERPOSE)
  # the `repro_wrap_*` thunks forward to the named entry without recording, so
  # only body-patch (if installed) contributes records.
  setInterposeDisabled(debugToggleEnabled("IO_MON_DEBUG_DISABLE_INTERPOSE"))

  if not bodypatchEnabled():
    # DEBUG-only diagnostic state (IO_MON_DEBUG_DISABLE_BODYPATCH): body-patch is
    # skipped so only the static interpose mechanism records. In release builds
    # `bodypatchEnabled` is always true, so this branch is unreachable there.
    shimLog("io-mon: macOS body-patch not installed [debug] body-patch disabled")
    return

  # Each spec lists the distinct named entry points that share one ABI and
  # therefore one hook. open / open$NOCANCEL / __open_nocancel are DISTINCT
  # addresses (stdio's fopen/fread reach the $NOCANCEL variants), so all must
  # be patched. Symbols absent on this OS (dlsym → NULL) are skipped.
  # open/openat are VARIADIC libsystem entries (`open(const char *, int, ...)`).
  # The body-patch hook MUST be the variadic `repro_wrap_open(at)` thunk — which
  # reads `mode` from the stack via `va_arg` (the arm64 Apple ABI passes ALL
  # variadic args on the stack) ONLY when `O_CREAT` requires it — and NOT the
  # fixed-3-arg `repro_hook_open(at)`, which would read `mode` from register x2
  # (garbage) and create `O_CREAT` files with a corrupt permission mode. That
  # corruption is the body-patch nimcache `Permission denied`
  # defect: `fopen("...","w")` inside libsystem (a shared-cache-internal caller
  # interpose never sees) passes `mode=0666` on the stack, so the fixed-arg hook
  # mis-created the `.nim.c` `0404` and the compiler's later read got EACCES. The
  # accessors return the SAME thunks the interpose tuples use (DRY) so both
  # backends compute `mode` identically.
  let openHook = reproBodypatchOpenHookAddr()
  let openatHook = reproBodypatchOpenatHookAddr()
  let specs = @[
    BodypatchHookSpec(
      names: @["open", "open$NOCANCEL", "__open_nocancel"],
      hook: openHook),
    BodypatchHookSpec(
      names: @["openat", "openat$NOCANCEL", "__openat_nocancel"],
      hook: openatHook),
    BodypatchHookSpec(
      names: @["read", "read$NOCANCEL", "__read_nocancel"],
      hook: cast[pointer](repro_hook_read)),
    BodypatchHookSpec(
      names: @["write", "write$NOCANCEL", "__write_nocancel"],
      hook: cast[pointer](repro_hook_write)),
    BodypatchHookSpec(
      names: @["close", "close$NOCANCEL", "__close_nocancel"],
      hook: cast[pointer](repro_hook_close)),
    BodypatchHookSpec(
      names: @["stat", "stat64", "stat$INODE64"],
      hook: cast[pointer](repro_hook_stat)),
    BodypatchHookSpec(
      names: @["lstat", "lstat64", "lstat$INODE64"],
      hook: cast[pointer](repro_hook_lstat)),
    BodypatchHookSpec(
      names: @["fstatat", "fstatat64", "fstatat$INODE64"],
      hook: cast[pointer](repro_hook_fstatat)),
    BodypatchHookSpec(
      names: @["access"],
      hook: cast[pointer](repro_hook_access)),
    # ROUND-5 P2 — statfs/fstatfs filesystem probes. Thin syscall wrappers like
    # the stat family, so the hook forwards via the RAW *64 syscall and the PLAIN
    # body patch (no trampoline) suffices, catching shared-cache-internal callers
    # too. The 64-bit-inode userland entry is `statfs$INODE64` (the default), with
    # the legacy `statfs`/`statfs64` names patched too when present.
    BodypatchHookSpec(
      names: @["statfs", "statfs64", "statfs$INODE64"],
      hook: cast[pointer](repro_hook_statfs)),
    BodypatchHookSpec(
      names: @["fstatfs", "fstatfs64", "fstatfs$INODE64"],
      hook: cast[pointer](repro_hook_fstatfs)),
    # rename / renameat: the gnulib/autotools atomic-output move
    # (`chmod a-w $@t; mv $@t $@`). These are thin syscall wrappers, so — like
    # open/read/stat — the hook forwards via the RAW rename/renameat syscall and
    # the PLAIN installer (no trampoline, no prologue copy) suffices. The plain
    # body patch overwrites the entry's first 16 bytes with the branch stub and
    # never needs a relocatable prologue, so rename/renameat ARE fully
    # body-patched (catching shared-cache-internal callers too), unlike the spawn
    # family whose trampoline DOES need relocatability.
    BodypatchHookSpec(
      names: @["rename"],
      hook: cast[pointer](repro_hook_rename)),
    BodypatchHookSpec(
      names: @["renameat"],
      hook: cast[pointer](repro_hook_renameat)),
    # ROUND-4 RW2 (break D3) output-directory mutation surface. Like rename these
    # are thin syscall wrappers, so the hook forwards via the RAW syscall and the
    # PLAIN body patch (no trampoline) suffices — catching shared-cache-internal
    # callers too (e.g. libc `remove(3)`, which calls unlink/rmdir INSIDE
    # libsystem and never crosses the program's import stubs the interpose tuple
    # sees). Each records an `mrPathMutation` output fact.
    BodypatchHookSpec(
      names: @["mkdir"],
      hook: cast[pointer](repro_hook_mkdir)),
    BodypatchHookSpec(
      names: @["mkdirat"],
      hook: cast[pointer](repro_hook_mkdirat)),
    BodypatchHookSpec(
      names: @["rmdir"],
      hook: cast[pointer](repro_hook_rmdir)),
    BodypatchHookSpec(
      names: @["unlink"],
      hook: cast[pointer](repro_hook_unlink)),
    BodypatchHookSpec(
      names: @["unlinkat"],
      hook: cast[pointer](repro_hook_unlinkat)),
    # symlink/symlinkat — the create-side mirror of unlink/rmdir (see the hooks).
    BodypatchHookSpec(
      names: @["symlink"],
      hook: cast[pointer](repro_hook_symlink)),
    BodypatchHookSpec(
      names: @["symlinkat"],
      hook: cast[pointer](repro_hook_symlinkat)),
    # Spawn family (closes the shared-cache-internal spawn blind spot): execve
    # forwards via raw `SYS_execve` (it replaces the process image and never
    # returns on success, so no trampoline and no malloc-fork concern);
    # installed with the plain installer below.
    # `fork` is NOT installed here — it needs a TRAMPOLINE into the libsystem fork
    # body so the malloc/atfork handlers run (a raw `SYS_fork` left the child's
    # libsystem_malloc state inconsistent → `brk` SIGTRAP in fork children, which
    # broke a monitored gnulib make). fork is installed via the trampoline
    # installer below, alongside posix_spawn / posix_spawnp.
    BodypatchHookSpec(
      names: @["execve"],
      hook: cast[pointer](repro_hook_execve)),
    # ROUND-4 V1 immediate-termination flush hook. `_exit`/`_Exit` end the process
    # WITHOUT atexit handlers or the dyld destructor, so the destructor's fragment
    # flush never runs and a short-lived process' (esp. a `vfork` child's) buffered
    # reads were lost while the merge still reported mcComplete. The hook flushes
    # the batch then forwards via raw `SYS_exit`. Names are the C symbols `_exit`
    # (installer resolves asm `__exit`) and `_Exit` (`__Exit`) — DELIBERATELY NOT
    # `exit` (asm `_exit` = C `exit`), which runs atexit + destructors: bypassing
    # THOSE would drop the monitored program's own cleanup (a transparency break).
    BodypatchHookSpec(
      names: @["_exit", "_Exit"],
      hook: cast[pointer](repro_hook_exit)),
    # T2 content/metadata hooks (round-1 breaks #3/#5/#7). Like the
    # stat/rename family these are thin syscall wrappers, so the hook forwards
    # via the RAW syscall and the PLAIN body patch (no trampoline) suffices —
    # catching shared-cache-internal callers (e.g. ditto/cp internals) too. The
    # body-patch branches directly to the recording repro_hook_* (each forwards
    # via its raw-syscall forwarder, bypassing the patched entry). copyfile /
    # fcopyfile are DELIBERATELY absent: copyfile(3) is not a thin syscall (no
    # faithful raw forward), so it is interpose-only and forwards via the
    # resolved genuine libsystem entry — see its forwarder doc.
    BodypatchHookSpec(
      names: @["clonefile"],
      hook: cast[pointer](repro_hook_clonefile)),
    BodypatchHookSpec(
      names: @["clonefileat"],
      hook: cast[pointer](repro_hook_clonefileat)),
    BodypatchHookSpec(
      names: @["fclonefileat"],
      hook: cast[pointer](repro_hook_fclonefileat)),
    BodypatchHookSpec(
      names: @["link"],
      hook: cast[pointer](repro_hook_link)),
    BodypatchHookSpec(
      names: @["linkat"],
      hook: cast[pointer](repro_hook_linkat)),
    BodypatchHookSpec(
      names: @["getattrlist"],
      hook: cast[pointer](repro_hook_getattrlist)),
    BodypatchHookSpec(
      names: @["getattrlistat"],
      hook: cast[pointer](repro_hook_getattrlistat)),
    BodypatchHookSpec(
      names: @["fgetattrlist"],
      hook: cast[pointer](repro_hook_fgetattrlist)),
    BodypatchHookSpec(
      names: @["getattrlistbulk"],
      hook: cast[pointer](repro_hook_getattrlistbulk)),
    # Directory enumeration is split by inode width into TWO separate specs: the
    # LEGACY 32-bit-inode `getdirentries` (#196) and the PRIVATE 64-bit-inode
    # `__getdirentries64` (#344) return INCOMPATIBLE record layouts (d_ino:4 vs
    # d_ino:8, and a different field order/sizes), so each MUST be branched to the
    # hook that forwards via its MATCHING raw syscall and exposes its MATCHING ABI
    # (`int(int,void*,int,long*)` vs `ssize_t(int,void*,size_t,off_t*)`).
    #
    # ROUND-4 P0 TRANSPARENCY FIX (correctness): the earlier code listed BOTH
    # names in ONE spec branching to `repro_hook_getdirentries`, so the patched
    # `__getdirentries64` body — the entry modern `readdir$INODE64`/`readdir_r`/
    # `scandir` use to refill their buffer — refilled it through the LEGACY 32-bit
    # `SYS_getdirentries`. `readdir` then parsed those 32-bit records as 64-bit,
    # mis-laying-out every entry (each name lost its leading byte, `..` dropped,
    # large dirs truncated). That changed monitored programs' directory listings
    # (a transparency violation) and broke real tools: CPython 3.12 failed to
    # import `encodings`, GNU `ls` returned garbage. See repro_hook_getdirentries64.
    BodypatchHookSpec(
      names: @["getdirentries"],
      hook: cast[pointer](repro_hook_getdirentries)),
    BodypatchHookSpec(
      names: @["__getdirentries64"],
      hook: cast[pointer](repro_hook_getdirentries64)),
    # T3a IPC-breakaway hook (round-1 break #1). connect is a thin syscall
    # wrapper, so the hook forwards via raw SYS_connect and the PLAIN body patch
    # (no trampoline) suffices — catching shared-cache-internal callers (e.g. a
    # daemon-client library that issues connect from inside a dylib) too. The
    # $NOCANCEL / __ variants are the cancellation-point entries stdio-ish code
    # reaches; all share the connect ABI and one hook.
    BodypatchHookSpec(
      names: @["connect", "connect$NOCANCEL", "__connect_nocancel"],
      hook: cast[pointer](repro_hook_connect)),
  ]

  # Diagnostic gate: IO_MON_DEBUG_SKIP is a comma-separated list of body-patch
  # target names to SKIP installing (e.g. "posix_spawn,posix_spawnp,fork"). It
  # exists for root-causing host-specific body-patch faults; an empty/unset value
  # installs everything. Like the other IO_MON_DEBUG_* knobs it is honoured ONLY
  # in a build with `-d:ioMonDebugEnvSwitches` (the read is compiled out of
  # every other build, debug or release), so it can never relax a shipped
  # capture. Even in debug it never relaxes safety
  # (skipping only REDUCES capture, which degrades to a fail-safe re-run, never a
  # false skip).
  var debugSkip = ""
  when defined(ioMonDebugEnvSwitches):
    withShimMuted:
      debugSkip = getEnv("IO_MON_DEBUG_SKIP", "")
  proc skipped(name: string): bool =
    debugSkip.len > 0 and (name in debugSkip.split(','))

  var installed, failed, absent: cint = 0
  for spec in specs:
    for name in spec.names:
      if skipped(name):
        continue
      stackableMacosBodypatchInstallNamedExcluding(cstring(name), spec.hook,
        cstring(BodypatchExcludeImage), addr installed, addr failed, addr absent)

  # posix_spawn / posix_spawnp: the trampoline path. posix_spawn is NOT a thin
  # syscall wrapper (it marshals a private _posix_spawn_args_desc), so the hook
  # must forward into the ORIGINAL body via a trampoline rather than a raw
  # syscall. If the trampoline cannot be built (non-relocatable prologue) the
  # function is left interpose-only — a safe degradation (the trampoline pointer
  # stays nil, the hook falls back to the by-name forwarder, and the fail-safe
  # re-runs any unmonitored subtree). $NOCANCEL/`__` variants do not exist for
  # posix_spawn, so we patch just the two named entry points.
  # fork: TRAMPOLINE install. The fork hook MUST forward into the libsystem fork
  # body (via the trampoline) so the malloc/atfork child handlers run; a raw
  # `SYS_fork` corrupted the child allocator and crashed fork children. The fork
  # prologue (`pacibsp; stp; stp; add`) is relocatable, so the trampoline builds;
  # if it ever could not, fork is left interpose-only (the hook then forwards via
  # the re-entry-free by-name real) — a safe degradation.
  if not skipped("fork"):
    stackableMacosBodypatchInstallNamedTrampExcluding(cstring("fork"),
      cast[pointer](repro_hook_fork), cstring(BodypatchExcludeImage),
      addr bodypatchForkTramp, addr installed, addr failed, addr absent)
  if not skipped("posix_spawn"):
    stackableMacosBodypatchInstallNamedTrampExcluding(cstring("posix_spawn"),
      cast[pointer](repro_hook_posix_spawn), cstring(BodypatchExcludeImage),
      addr bodypatchPosixSpawnTramp, addr installed, addr failed, addr absent)
  if not skipped("posix_spawnp"):
    stackableMacosBodypatchInstallNamedTrampExcluding(cstring("posix_spawnp"),
      cast[pointer](repro_hook_posix_spawnp), cstring(BodypatchExcludeImage),
      addr bodypatchPosixSpawnpTramp, addr installed, addr failed, addr absent)

  # In a `-d:ioMonDebugEnvSwitches` build, if interpose has been disabled for diagnosis
  # (IO_MON_DEBUG_DISABLE_INTERPOSE), append a clear note so the A/B state is
  # visible in the banner. The static `__interpose` section stays linked; the
  # note means its `repro_wrap_*` thunks forward to the named entry WITHOUT
  # recording (body-patch records instead). In every other build the toggle is
  # a no-op and this note never appears.
  var interposeNote = ""
  when defined(ioMonDebugEnvSwitches):
    if debugToggleEnabled("IO_MON_DEBUG_DISABLE_INTERPOSE"):
      interposeNote = " [debug] interpose disabled"

  shimLog("io-mon: macOS body-patch installed=" & $installed &
    " failed=" & $failed & " absent=" & $absent &
    " fork_tramp=" & (if bodypatchForkTramp != nil: "ok" else: "skip") &
    " spawn_tramp=" & (if bodypatchPosixSpawnTramp != nil: "ok" else: "skip") &
    " spawnp_tramp=" &
      (if bodypatchPosixSpawnpTramp != nil: "ok" else: "skip") &
    interposeNote)

{.emit: """
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <string.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <xpc/xpc.h>

static int repro_monitor_runtime_ready = 0;
static int repro_macos_this_shim_constructed = 0;

__attribute__((visibility("default")))
int repro_macos_shim_is_constructed(void) {
  return repro_macos_this_shim_constructed;
}

/* Whether image `mh` carries exactly the code of image `self_mh`: the same
 * __TEXT,__text bytes. Another copy of this shim build does; a library that
 * only defines the shim's exported names does not, and is not waited for. */
static int repro_macos_same_shim_code(const struct mach_header *self_mh,
                                      const struct mach_header *mh) {
  if (self_mh == NULL || mh == NULL) return 0;
  unsigned long a_size = 0, b_size = 0;
  const uint8_t *a = getsectiondata((const struct mach_header_64 *)self_mh,
                                    "__TEXT", "__text", &a_size);
  const uint8_t *b = getsectiondata((const struct mach_header_64 *)mh,
                                    "__TEXT", "__text", &b_size);
  return a != NULL && b != NULL && a_size != 0 && a_size == b_size &&
         memcmp(a, b, a_size) == 0;
}

static int repro_macos_later_shim_is_pending(void) {
  Dl_info self_di;
  const struct mach_header *self_mh = NULL;
  if (dladdr((const void *)&repro_macos_shim_is_constructed, &self_di)) {
    self_mh = (const struct mach_header *)self_di.dli_fbase;
  }
  uint32_t count = _dyld_image_count();
  for (uint32_t i = 0; i < count; i++) {
    const struct mach_header *mh = _dyld_get_image_header(i);
    if (mh == NULL || mh == self_mh) continue;
    NSSymbol sym = NSLookupSymbolInImage(mh, "_repro_macos_shim_is_constructed",
      NSLOOKUPSYMBOLINIMAGE_OPTION_BIND |
      NSLOOKUPSYMBOLINIMAGE_OPTION_RETURN_ON_ERROR);
    if (!sym) continue;
    if (!repro_macos_same_shim_code(self_mh, mh)) continue;
    int (*fn)(void) = (int (*)(void))NSAddressOfSymbol(sym);
    if (fn && fn != &repro_macos_shim_is_constructed && !fn()) return 1;
  }
  return 0;
}

/* The launch forwarders call this AFTER environment/path rewriting, which
 * can emit new sandbox path probes after the exec hook's first flush. Never
 * enter the Nim writer before its runtime is ready. */
extern int repro_monitor_shim_flush(void);
void repro_macos_flush_before_image_replacement(void) {
  if (repro_monitor_runtime_ready) (void)repro_monitor_shim_flush();
}
extern void NimMain(void);
extern void repro_monitor_install_bodypatch(char **envp);
extern int repro_monitor_shim_flush(void);
extern void *repro_macos_resolve_libsystem_symbol(const char *symbol);
extern void *repro_macos_real_opendir(char *path);
extern void *repro_macos_real_readdir(void *dirp);
extern int repro_macos_real_closedir(void *dirp);
extern int repro_macos_real_copyfile_call(char *from, char *to, void *state,
    uint32_t flags);
extern int repro_macos_real_fcopyfile_call(int from, int to, void *state,
    uint32_t flags);
/* R-C: forwarders to the genuine libsystem bootstrap/XPC entries (defined in the
 * macos_interpose_runtime translation unit), used by the not-ready interpose
 * thunks below before the recording runtime is live. */
extern kern_return_t repro_macos_real_bootstrap_look_up_call(mach_port_t bp,
    char *name, mach_port_t *sp);
extern void *repro_macos_real_xpc_create_mach_service_call(char *name,
    void *targetq, unsigned long long flags);
/* ROUND-4 S0' — genuine xpc reply-sync forwarder (interpose-only; image walk). */
extern void *repro_macos_real_xpc_reply_sync_call(void *conn, void *message);
/* ROUND-4 IP1: genuine `pipe` forwarder (image-walk; defined in the
 * macos_interpose_runtime TU). The not-ready pipe thunk forwards through it. */
extern int repro_macos_real_pipe_call(int fds[2]);
/* ROUND-2 R-D: genuine-entry forwarders for the non-file-determinism hooks
 * (defined in the macos_interpose_runtime TU). The not-ready interpose thunks
 * forward through these before the recording runtime is live; the ready thunks
 * branch to the recording repro_hook_* (which forward through these too, so the
 * recording hook never re-enters its own wrapper). */
extern char *repro_macos_real_getenv(const char *name);
extern long repro_macos_real_syscall(long number, long a1, long a2, long a3,
    long a4, long a5, long a6, long a7);
extern int repro_macos_real_sysctlbyname_call(const char *name, void *oldp,
    size_t *oldlenp, void *newp, size_t newlen);
extern int repro_macos_real_sysctl_call(int *name, unsigned int namelen,
    void *oldp, size_t *oldlenp, void *newp, size_t newlen);
extern int repro_macos_real_uname_call(void *buf);
extern int repro_macos_real_gethostname_call(char *name, size_t namelen);
extern int repro_macos_real_gethostuuid_call(unsigned char *uuid,
    const void *timeout);
extern int repro_macos_real_getentropy_call(void *buf, size_t len);
extern unsigned int repro_macos_real_arc4random_call(void);
extern void repro_macos_real_arc4random_buf_call(void *buf, size_t n);
extern unsigned int repro_macos_real_arc4random_uniform_call(unsigned int upper);
extern int repro_macos_real_clock_gettime_call(int clk, void *ts);
extern int repro_macos_real_gettimeofday_call(void *tp, void *tzp);
extern long long repro_macos_real_time_call(void *tloc);
/* ROUND-5 P2 — framework-entropy genuine-entry forwarders. */
extern int repro_macos_real_secrandom_call(void *rnd, size_t count,
    void *bytes);
extern int repro_macos_real_ccrandom_call(void *bytes, size_t count);
/* T3b: the dyld add-image callback `repro_hook_dyld_add_image` is a Nim exportc
 * proc whose prototype is already emitted (N_LIB_EXPORT) earlier in this same
 * translation unit, so no re-declaration is needed here; we cast its function
 * pointer to dyld's expected signature when registering below. */

/*
 * Interpose-DISABLE diagnostic state (debug-only; see the Nim section's
 * `debugToggleEnabled` / IO_MON_DEBUG_DISABLE_INTERPOSE). When set, the
 * `repro_wrap_*` interpose thunks STOP RECORDING: instead of calling the
 * recording `repro_hook_*`, the OUTERMOST thunk invocation forwards to the REAL
 * libsystem function at its resolved entry ADDRESS (which body-patch overwrites
 * in place). Effect:
 *   * body-patch active  → the forward lands on the patched entry → body-patch
 *                          records the call (interpose contributes nothing).
 *   * body-patch disabled→ the forward lands on genuine libsystem → NO record
 *                          (monitoring effectively off for this call).
 * The static `__DATA,__interpose` section cannot be removed at runtime, so this
 * is how "interpose disabled" is realised: the section stays linked but its
 * thunks become non-recording pass-throughs. In RELEASE builds the toggle is
 * compiled out and this flag stays 0 (both mechanisms always record).
 *
 * `repro_wrap_reentry` is a per-thread guard that breaks the open-family loop:
 * for open/openat the body-patch hook IS `repro_wrap_open`/`repro_wrap_openat`,
 * so forwarding to the patched `_open` re-enters the SAME thunk. The guard makes
 * the re-entry (depth > 0) fall through to the recording `repro_hook_*` (that IS
 * the body-patch recording), so a single call records exactly once and never
 * loops. For the other families the body-patch hook is a distinct `repro_hook_*`
 * that never re-enters the wrapper, so the guard simply stays balanced.
 */
static int repro_interpose_disabled = 0;
static __thread int repro_wrap_reentry = 0;

/* Hidden: setting the flag makes every `repro_wrap_*` thunk forward without
 * recording, so it must not be in the dylib's export table, where the
 * monitored program could look it up and call it. Only the constructor sets
 * it, from the `-d:ioMonDebugEnvSwitches` toggle. */
__attribute__((visibility("hidden")))
void repro_macos_set_interpose_disabled(int value) {
  /* Set once, by the constructor; any later call changes nothing. */
  static int repro_interpose_disabled_set = 0;
  if (__atomic_exchange_n(&repro_interpose_disabled_set, 1, __ATOMIC_ACQ_REL))
    return;
  repro_interpose_disabled = value ? 1 : 0;
}

/*
 * Forward an interposed call to the REAL libsystem function via its resolved
 * entry ADDRESS (NOT the named symbol reference, which could be re-interposed,
 * and NOT a raw syscall, which would bypass the body-patch entry and so never
 * let body-patch record). Returns 1 if `*out_fn` was populated, 0 if the symbol
 * could not be resolved (the caller then degrades to the normal recording hook).
 * The resolved pointer is cached per symbol (resolution is a dyld image walk;
 * this path is debug-only, but caching keeps repeated calls cheap and the cache
 * is written single-threaded-equivalently — a benign racey re-resolve yields the
 * same address).
 */
#define REPRO_INTERPOSE_FORWARD_BEGIN \
  (repro_interpose_disabled && repro_wrap_reentry == 0)

/*
 * Threaded-write capture: why the flush is SYNCHRONOUS (in emitRecord), not a
 * pthread thread-exit destructor.
 *
 * The fragment writer (io_mon/writer.nim) batches a thread's records into a
 * per-thread (threadvar) buffer that is otherwise flushed only on overflow
 * (64 KiB), a 100 ms staleness age-check (LAZY — it only fires on the NEXT
 * emit), a fragment-key change, or an explicit flush. The dyld
 * `__attribute__((destructor))` at process exit flushes ONLY the calling (main)
 * thread's slot, because a threadvar names a DIFFERENT object per thread. So a
 * WORKER thread (a `pthread_create`d child of the monitored program) that emits
 * a few records and then EXITS before process teardown would leave its buffered
 * tail unflushed — its reads AND writes silently LOST. That is the tracked
 * "threaded-write capture gap".
 *
 * The obvious fix — a `pthread_key_t` whose destructor flushes on thread exit —
 * does NOT work here: a worker thread is a non-Nim thread, and macOS tears down
 * its Nim-runtime TLS BEFORE pthread key destructors run, so ANY Nim proc call
 * from such a destructor (even a trivial `raises: []` one) faults (verified
 * empirically on this host: the destructor ran but the Nim flush call never
 * entered its body). We therefore flush and close the worker thread's slot SYNCHRONOUSLY
 * inside `emitRecord` — while the thread is still alive and its Nim runtime is
 * intact — for every record whose `threadId` differs from the main/constructor
 * thread. The main thread keeps the full batching win (the single-threaded
 * configure probe storm the write-batching optimization targeted); worker-thread I/O
 * is comparatively rare, so per-record flushing there is an acceptable trade for
 * capture and bounded descriptor ownership. A flush alone leaves the cached
 * FILE and registry pointer behind after TLS destruction, leaking one handle
 * per exited worker. Synchronous close retains the fragment byte budget across
 * reopens. See `mainThreadId` / `emitRecord` in the Nim section.
 */

typedef DIR *(*repro_real_opendir_fn)(const char *);
typedef struct dirent *(*repro_real_readdir_fn)(DIR *);
typedef int (*repro_real_closedir_fn)(DIR *);
typedef pid_t (*repro_real_fork_fn)(void);
typedef int (*repro_real_posix_spawn_fn)(pid_t *, const char *,
  const posix_spawn_file_actions_t *, const posix_spawnattr_t *,
  char *const [], char *const []);

/*
 * Cached libsystem entry-address resolvers for the interpose-disable forward.
 * Each returns the patched-in-place libsystem entry for its symbol (or NULL if
 * unresolved), via the shared shim-skipping resolver. Used ONLY on the debug-only
 * interpose-disabled path; the cache makes repeated calls cheap.
 */
typedef int (*repro_open_var_fn)(const char *, int, ...);
typedef ssize_t (*repro_rw_fn)(int, void *, size_t);
typedef int (*repro_close_fn)(int);

static repro_open_var_fn repro_libsystem_open(void) {
  static repro_open_var_fn fn = NULL;
  if (!fn) fn = (repro_open_var_fn)repro_macos_resolve_libsystem_symbol("_open");
  return fn;
}
static int (*repro_libsystem_openat_fn)(int, const char *, int, ...) = NULL;
static int repro_libsystem_openat_call(int dirfd, const char *p, int fl, int m) {
  if (!repro_libsystem_openat_fn)
    repro_libsystem_openat_fn = (int (*)(int, const char *, int, ...))
      repro_macos_resolve_libsystem_symbol("_openat");
  if (!repro_libsystem_openat_fn) return -1;
  return repro_libsystem_openat_fn(dirfd, p, fl, m);
}
static repro_rw_fn repro_libsystem_read(void) {
  static repro_rw_fn fn = NULL;
  if (!fn) fn = (repro_rw_fn)repro_macos_resolve_libsystem_symbol("_read");
  return fn;
}
static repro_rw_fn repro_libsystem_write(void) {
  static repro_rw_fn fn = NULL;
  if (!fn) fn = (repro_rw_fn)repro_macos_resolve_libsystem_symbol("_write");
  return fn;
}
static repro_close_fn repro_libsystem_close(void) {
  static repro_close_fn fn = NULL;
  if (!fn) fn = (repro_close_fn)repro_macos_resolve_libsystem_symbol("_close");
  return fn;
}

static int repro_wrap_open(const char *path, int flags, ...) {
  int mode = 0;
  if (flags & O_CREAT) {
    va_list ap;
    va_start(ap, flags);
    mode = va_arg(ap, int);
    va_end(ap);
  }
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_open, (long)path, flags, mode,
                                         0, 0, 0, 0);
  }
  /* Interpose disabled (debug A/B): forward to the libsystem open entry (which
   * body-patch may have replaced) WITHOUT recording here. Pass `mode` as a
   * variadic arg so the arm64 Apple ABI places it on the STACK exactly where a
   * va_arg reader expects it (see the open-mode rationale below). */
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    repro_open_var_fn fn = repro_libsystem_open();
    if (fn) {
      repro_wrap_reentry++;
      int r = fn(path, flags, mode);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_open((char *)path, flags, mode);
}

static int repro_wrap_openat(int dirfd, const char *path, int flags, ...) {
  int mode = 0;
  if (flags & O_CREAT) {
    va_list ap;
    va_start(ap, flags);
    mode = va_arg(ap, int);
    va_end(ap);
  }
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_openat, dirfd, (long)path, flags,
                                         mode, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    repro_wrap_reentry++;
    int r = repro_libsystem_openat_call(dirfd, path, flags, mode);
    repro_wrap_reentry--;
    return r;
  }
  return repro_hook_openat(dirfd, (char *)path, flags, mode);
}

static ssize_t repro_wrap_read(int fd, void *buf, size_t count) {
  if (!repro_monitor_runtime_ready) {
    return (ssize_t)repro_macos_real_syscall(SYS_read, fd, (long)buf,
                                             (long)count, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    repro_rw_fn fn = repro_libsystem_read();
    if (fn) {
      repro_wrap_reentry++;
      ssize_t r = fn(fd, buf, count);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_read(fd, buf, count);
}

static ssize_t repro_wrap_write(int fd, const void *buf, size_t count) {
  if (!repro_monitor_runtime_ready) {
    return (ssize_t)repro_macos_real_syscall(SYS_write, fd, (long)buf,
                                             (long)count, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    repro_rw_fn fn = repro_libsystem_write();
    if (fn) {
      repro_wrap_reentry++;
      ssize_t r = fn(fd, (void *)buf, count);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_write(fd, (void *)buf, count);
}

static int repro_wrap_close(int fd) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_close, fd, 0, 0, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    repro_close_fn fn = repro_libsystem_close();
    if (fn) {
      repro_wrap_reentry++;
      int r = fn(fd);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_close(fd);
}

/*
 * ROUND-3 S2d — fd-duplication interpose thunks (dup/dup2/fcntl). Like the
 * connect / content-channel thunks these are INTERPOSE-ONLY (dup/dup2/fcntl are
 * thin syscall wrappers build tools call directly; never body-patched), so each
 * forwards via the RAW syscall before the recording runtime is live and then
 * branches to the recording repro_hook_*. They omit the debug-only
 * interpose-DISABLE A/B forward (moot for an interpose-only hook).
 */
static int repro_wrap_dup(int fd) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_dup, fd, 0, 0, 0, 0, 0, 0);
  }
  return repro_hook_dup(fd);
}

static int repro_wrap_dup2(int oldfd, int newfd) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_dup2, oldfd, newfd, 0, 0, 0, 0, 0);
  }
  return repro_hook_dup2(oldfd, newfd);
}

/*
 * fcntl is VARIADIC (int fcntl(int, int, ...)). The optional third argument is an
 * int for some commands (F_DUPFD, F_SETFD, …) and a pointer for others (F_GETPATH,
 * F_PREALLOCATE, …); on the arm64 Apple ABI it lives on the STACK, so we read it
 * via va_arg as a void*-sized value (libsystem's own fcntl stub marshals it the
 * same way) and forward it verbatim — faithful for EVERY command. We hook fcntl
 * solely to observe F_DUPFD/F_DUPFD_CLOEXEC fd duplication; all other commands
 * pass straight through repro_hook_fcntl untouched.
 */
static int repro_wrap_fcntl(int fd, int cmd, ...) {
  va_list ap;
  va_start(ap, cmd);
  void *arg = va_arg(ap, void *);
  va_end(ap);
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_fcntl, fd, cmd, (long)arg,
                                         0, 0, 0, 0);
  }
  return repro_hook_fcntl(fd, cmd, arg);
}

/*
 * ROUND-2 R9 mmap interpose thunk. Like the T2/T3a thunks it forwards to the
 * kernel before the recording runtime is live, then branches to the recording
 * repro_hook_mmap (which forwards via the genuine libsystem mmap). It omits the
 * debug-only interpose-DISABLE A/B forward (REPRO_INTERPOSE_FORWARD_*): mmap is
 * interpose-only (never body-patched), and the knob attributes a capture to
 * interpose-vs-body-patch, which is moot for an interpose-only hook. The signature
 * matches `void *mmap(void *, size_t, int, int, int, off_t)`.
 */
extern void *repro_macos_real_mmap_syscall(void *addr, size_t len, int prot,
                                           int flags, int fd, long long offset);
extern void repro_hook_mprotect_promote(void *addr, size_t len, int prot);
extern void repro_hook_munmap_cleanup(void *addr, size_t len);
extern void repro_forward_window_begin(void);
extern void repro_forward_window_end(void);

static void *repro_wrap_mmap(void *addr, size_t len, int prot, int flags,
                             int fd, off_t offset) {
  /* CRITICAL — the common mmap MUST NOT reach any Nim code (fixes a deterministic
   * rustc/clang/LLVM SIGSEGV). mmap is issued from INSIDE libmalloc, which grows an
   * arena via mmap WHILE HOLDING its arena lock. The Nim hook `repro_hook_mmap`
   * touches the `inMmapHook` {.threadvar.} (a re-entrancy guard). On macOS a
   * threadvar / `__thread` in a dlopen'd dylib is a dyld TLV, and the FIRST access
   * on a given thread calls tlv_get_addr → tlv_allocate_and_initialize_for_key →
   * malloc. So a rustc worker thread's first mmap re-enters libmalloc while it
   * already holds its lock → heap corruption → SIGSEGV. This is an APPLICATION-level
   * threadvar access, not compiler-injected proc-entry machinery, which is why it
   * survives --stackTrace:off, --exceptions:quirky, --tlsEmulation:off and -d:danger
   * (all verified on the generated C). Heavy multi-threaded allocators reproduce it;
   * light programs and the read/write/open thunks — never called from inside malloc
   * — do not.
   *
   * Decide in PURE C — no threadvar, no allocation, no Nim — whether this mapping
   * must enter the Nim hook, keeping every crash-hazardous mapping out of the Nim
   * runtime. Three exclusions, each empirically load-bearing:
   *
   *   1. fd < 0 (ANONYMOUS). libmalloc grows its arena via an anonymous mmap WHILE
   *      HOLDING its arena lock; entering Nim there touches the `inMmapHook` dyld
   *      TLV whose first per-thread access mallocs → re-enters libmalloc under its
   *      own lock → heap corruption → SIGSEGV. libmalloc issues ONLY anonymous maps,
   *      so "never enter Nim for fd < 0" keeps the allocator-reentrant path in C.
   *
   *   2. A MAP_PRIVATE file map of an IN-TREE-opened fd (repro_intree_fd_has). This
   *      is the SAME crash by a second route: a rustc worker maps its own
   *      in-tree-opened rlibs MAP_PRIVATE from a context where the `inMmapHook` TLV
   *      first-touch mallocs unsafely (verified: routing fd>=0 MAP_PRIVATE maps into
   *      Nim SIGSEGVs rustc 8/8). The open already recorded the dependency, so there
   *      is nothing to gain by entering Nim — we skip in C. A PROT_EXEC map (dyld
   *      __TEXT / JIT code) is skipped for the same safety reason and because a code
   *      map is never a plain data input (dependent dylibs are the T3b capture).
   *
   * What REMAINS and enters Nim: (a) ANY MAP_SHARED file mapping — the proven-safe
   * ROUND-2 R9 path (a program's own MAP_SHARED content-write / mprotect-escalatable
   * ROUND-5 G intent / MAP_SHARED shm read); rustc issues none from a hostile
   * context. (b) A MAP_PRIVATE, non-PROT_EXEC mapping of an OUT-OF-TREE fd (inherited
   * / SCM_RIGHTS-passed, absent from the in-tree table) — the ROUND-5 B input
   * that no open ever saw. Both are the program's own explicit mmap() calls in a
   * benign, non-allocator-reentrant context, so entering Nim there is crash-safe. */
  if (!repro_monitor_runtime_ready || fd < 0) {
    return repro_macos_real_mmap_syscall(addr, len, prot, flags, fd,
                                         (long long)offset);
  }
  if ((flags & MAP_SHARED) == 0 &&
      ((prot & PROT_EXEC) != 0 || repro_intree_fd_has(fd))) {
    return repro_macos_real_mmap_syscall(addr, len, prot, flags, fd,
                                         (long long)offset);
  }
  return repro_hook_mmap(addr, len, prot, flags, fd, (long long)offset);
}

/*
 * The mprotect promotion hook. The common path forwards via the raw
 * syscall and returns without touching Nim. Only after a successful PROT_WRITE
 * call does the pure-C fixed range table decide whether the protected range
 * intersects a file-backed MAP_SHARED mapping recorded by repro_hook_mmap.
 */
static int repro_wrap_mprotect(void *addr, size_t len, int prot) {
  /* Decided before the call, in C: only a tracked MAP_SHARED mapping is
   * recorded, and libmalloc never mprotects one, so its calls touch no
   * thread-local. A tracked call is pending until its record is made. */
  int tracked = repro_monitor_runtime_ready && (prot & PROT_WRITE) != 0 &&
                repro_shared_mmap_overlaps(addr, len);
  if (tracked) repro_forward_window_begin();
  int r = (int)repro_macos_real_syscall(SYS_mprotect, (long)addr, (long)len,
                                        prot, 0, 0, 0, 0);
  int saved_errno = errno;
  if (tracked && r == 0) repro_hook_mprotect_promote(addr, len, prot);
  if (tracked) repro_forward_window_end();
  errno = saved_errno;
  return r;
}

/*
 * The munmap cleanup. Forward first; after a successful unmap, clean
 * only if the C range table says the unmapped range intersects tracked MAP_SHARED
 * state. Removing all intersecting ranges is fail-closed for partial unmaps and
 * prevents same-address reuse from inheriting stale path attribution.
 */
static int repro_wrap_munmap(void *addr, size_t len) {
  /* As for mprotect: a tracked range is pending until its bookkeeping is
   * done, so a jump out of the gap is reported rather than leaving a stale
   * attribution behind unreported. */
  int tracked = repro_monitor_runtime_ready &&
                repro_shared_mmap_overlaps(addr, len);
  if (tracked) repro_forward_window_begin();
  int r = (int)repro_macos_real_syscall(SYS_munmap, (long)addr, (long)len,
                                        0, 0, 0, 0, 0);
  int saved_errno = errno;
  if (tracked && r == 0) {
    repro_shared_mmap_remove_overlaps(addr, len);
    repro_hook_munmap_cleanup(addr, len);
  }
  if (tracked) repro_forward_window_end();
  errno = saved_errno;
  return r;
}

/* Cached libsystem entry-address resolvers for the remaining wrap families
 * (interpose-disable forward). Each lands on the patched-in-place body-patch
 * entry when body-patch is active, or genuine libsystem when it is not — both
 * bypassing the __interpose tuple. */
static DIR *(*repro_libsystem_opendir_fn)(const char *) = NULL;
static struct dirent *(*repro_libsystem_readdir_fn)(DIR *) = NULL;
static int (*repro_libsystem_closedir_fn)(DIR *) = NULL;
static int (*repro_libsystem_stat_fn)(const char *, struct stat *) = NULL;
static int (*repro_libsystem_lstat_fn)(const char *, struct stat *) = NULL;
static int (*repro_libsystem_statfs_fn)(const char *, struct statfs *) = NULL;
static int (*repro_libsystem_fstatfs_fn)(int, struct statfs *) = NULL;
static pid_t (*repro_libsystem_fork_fn)(void) = NULL;
static int (*repro_libsystem_rename_fn)(const char *, const char *) = NULL;
static int (*repro_libsystem_renameat_fn)(int, const char *, int,
                                          const char *) = NULL;
/* ROUND-4 RW2 (break D3) — path-mutation entry resolvers (interpose-disable
 * forward), same pattern as the rename resolvers above. */
static int (*repro_libsystem_mkdir_fn)(const char *, mode_t) = NULL;
static int (*repro_libsystem_mkdirat_fn)(int, const char *, mode_t) = NULL;
static int (*repro_libsystem_rmdir_fn)(const char *) = NULL;
static int (*repro_libsystem_unlink_fn)(const char *) = NULL;
static int (*repro_libsystem_unlinkat_fn)(int, const char *, int) = NULL;
static int (*repro_libsystem_symlink_fn)(const char *, const char *) = NULL;
static int (*repro_libsystem_symlinkat_fn)(const char *, int,
                                           const char *) = NULL;
static int (*repro_libsystem_execve_fn)(const char *, char *const [],
                                        char *const []) = NULL;

static DIR *repro_wrap_opendir(const char *path) {
  if (!repro_monitor_runtime_ready) {
    return (DIR *)repro_macos_real_opendir((char *)path);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_opendir_fn)
      repro_libsystem_opendir_fn = (DIR *(*)(const char *))
        repro_macos_resolve_libsystem_symbol("_opendir");
    if (repro_libsystem_opendir_fn) {
      repro_wrap_reentry++;
      DIR *r = repro_libsystem_opendir_fn(path);
      repro_wrap_reentry--;
      return r;
    }
  }
  return (DIR *)repro_hook_opendir((char *)path);
}

static struct dirent *repro_wrap_readdir(DIR *dirp) {
  if (!repro_monitor_runtime_ready) {
    return (struct dirent *)repro_macos_real_readdir((void *)dirp);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_readdir_fn)
      repro_libsystem_readdir_fn = (struct dirent *(*)(DIR *))
        repro_macos_resolve_libsystem_symbol("_readdir");
    if (repro_libsystem_readdir_fn) {
      repro_wrap_reentry++;
      struct dirent *r = repro_libsystem_readdir_fn(dirp);
      repro_wrap_reentry--;
      return r;
    }
  }
  return (struct dirent *)repro_hook_readdir(dirp);
}

static int repro_wrap_closedir(DIR *dirp) {
  if (!repro_monitor_runtime_ready) {
    return repro_macos_real_closedir((void *)dirp);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_closedir_fn)
      repro_libsystem_closedir_fn = (int (*)(DIR *))
        repro_macos_resolve_libsystem_symbol("_closedir");
    if (repro_libsystem_closedir_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_closedir_fn(dirp);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_closedir(dirp);
}

static int repro_wrap_stat(const char *path, struct stat *buf) {
  if (!repro_monitor_runtime_ready) {
#ifdef SYS_stat64
    return (int)repro_macos_real_syscall(SYS_stat64, (long)path, (long)buf,
                                         0, 0, 0, 0, 0);
#else
    return (int)repro_macos_real_syscall(SYS_stat, (long)path, (long)buf,
                                         0, 0, 0, 0, 0);
#endif
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_stat_fn)
      repro_libsystem_stat_fn = (int (*)(const char *, struct stat *))
        repro_macos_resolve_libsystem_symbol("_stat");
    if (repro_libsystem_stat_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_stat_fn(path, buf);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_stat((char *)path, buf);
}

static int repro_wrap_lstat(const char *path, struct stat *buf) {
  if (!repro_monitor_runtime_ready) {
#ifdef SYS_lstat64
    return (int)repro_macos_real_syscall(SYS_lstat64, (long)path, (long)buf,
                                         0, 0, 0, 0, 0);
#else
    return (int)repro_macos_real_syscall(SYS_lstat, (long)path, (long)buf,
                                         0, 0, 0, 0, 0);
#endif
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_lstat_fn)
      repro_libsystem_lstat_fn = (int (*)(const char *, struct stat *))
        repro_macos_resolve_libsystem_symbol("_lstat");
    if (repro_libsystem_lstat_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_lstat_fn(path, buf);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_lstat((char *)path, buf);
}

static pid_t repro_wrap_fork(void) {
  if (!repro_monitor_runtime_ready) {
    if (!repro_libsystem_fork_fn)
      repro_libsystem_fork_fn = (pid_t (*)(void))
        repro_macos_resolve_libsystem_symbol("_fork");
    return repro_libsystem_fork_fn ? repro_libsystem_fork_fn() : -1;
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_fork_fn)
      repro_libsystem_fork_fn = (pid_t (*)(void))
        repro_macos_resolve_libsystem_symbol("_fork");
    if (repro_libsystem_fork_fn) {
      repro_wrap_reentry++;
      pid_t r = repro_libsystem_fork_fn();
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_fork();
}

static int repro_wrap_rename(const char *from, const char *to) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_rename, (long)from, (long)to,
                                         0, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_rename_fn)
      repro_libsystem_rename_fn = (int (*)(const char *, const char *))
        repro_macos_resolve_libsystem_symbol("_rename");
    if (repro_libsystem_rename_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_rename_fn(from, to);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_rename((char *)from, (char *)to);
}

static int repro_wrap_renameat(int fromfd, const char *from, int tofd,
                               const char *to) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_renameat, fromfd, (long)from,
                                         tofd, (long)to, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_renameat_fn)
      repro_libsystem_renameat_fn = (int (*)(int, const char *, int,
        const char *))repro_macos_resolve_libsystem_symbol("_renameat");
    if (repro_libsystem_renameat_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_renameat_fn(fromfd, from, tofd, to);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_renameat(fromfd, (char *)from, tofd, (char *)to);
}

/* ROUND-4 RW2 (break D3) — path-mutation thunks. Like rename/renameat these are
 * body-patched too, so they use the REPRO_INTERPOSE_FORWARD_BEGIN diagnostic path
 * (forward to the resolved libsystem entry WITHOUT recording when interpose is
 * disabled for A/B, so body-patch records instead); otherwise they branch to the
 * recording repro_hook_*, which forwards via the raw syscall. */
static int repro_wrap_mkdir(const char *path, mode_t mode) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_mkdir, (long)path, mode,
                                         0, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_mkdir_fn)
      repro_libsystem_mkdir_fn = (int (*)(const char *, mode_t))
        repro_macos_resolve_libsystem_symbol("_mkdir");
    if (repro_libsystem_mkdir_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_mkdir_fn(path, mode);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_mkdir((char *)path, (int)mode);
}

static int repro_wrap_mkdirat(int dirfd, const char *path, mode_t mode) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_mkdirat, dirfd, (long)path, mode,
                                         0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_mkdirat_fn)
      repro_libsystem_mkdirat_fn = (int (*)(int, const char *, mode_t))
        repro_macos_resolve_libsystem_symbol("_mkdirat");
    if (repro_libsystem_mkdirat_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_mkdirat_fn(dirfd, path, mode);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_mkdirat(dirfd, (char *)path, (int)mode);
}

static int repro_wrap_rmdir(const char *path) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_rmdir, (long)path,
                                         0, 0, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_rmdir_fn)
      repro_libsystem_rmdir_fn = (int (*)(const char *))
        repro_macos_resolve_libsystem_symbol("_rmdir");
    if (repro_libsystem_rmdir_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_rmdir_fn(path);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_rmdir((char *)path);
}

static int repro_wrap_unlink(const char *path) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_unlink, (long)path,
                                         0, 0, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_unlink_fn)
      repro_libsystem_unlink_fn = (int (*)(const char *))
        repro_macos_resolve_libsystem_symbol("_unlink");
    if (repro_libsystem_unlink_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_unlink_fn(path);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_unlink((char *)path);
}

static int repro_wrap_unlinkat(int dirfd, const char *path, int flags) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_unlinkat, dirfd, (long)path,
                                         flags, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_unlinkat_fn)
      repro_libsystem_unlinkat_fn = (int (*)(int, const char *, int))
        repro_macos_resolve_libsystem_symbol("_unlinkat");
    if (repro_libsystem_unlinkat_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_unlinkat_fn(dirfd, path, flags);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_unlinkat(dirfd, (char *)path, flags);
}

static int repro_wrap_symlink(const char *target, const char *linkpath) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_symlink, (long)target,
                                         (long)linkpath, 0, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_symlink_fn)
      repro_libsystem_symlink_fn = (int (*)(const char *, const char *))
        repro_macos_resolve_libsystem_symbol("_symlink");
    if (repro_libsystem_symlink_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_symlink_fn(target, linkpath);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_symlink((char *)target, (char *)linkpath);
}

static int repro_wrap_symlinkat(const char *target, int dirfd,
                                const char *linkpath) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_symlinkat, (long)target, dirfd,
                                         (long)linkpath, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_symlinkat_fn)
      repro_libsystem_symlinkat_fn = (int (*)(const char *, int, const char *))
        repro_macos_resolve_libsystem_symbol("_symlinkat");
    if (repro_libsystem_symlinkat_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_symlinkat_fn(target, dirfd, linkpath);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_symlinkat((char *)target, dirfd, (char *)linkpath);
}

static int repro_wrap_execve(const char *path, char *const argv[], char *const envp[]) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_execve, (long)path, (long)argv,
                                         (long)envp, 0, 0, 0, 0);
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_execve_fn)
      repro_libsystem_execve_fn = (int (*)(const char *, char *const [],
        char *const []))repro_macos_resolve_libsystem_symbol("_execve");
    if (repro_libsystem_execve_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_execve_fn(path, argv, envp);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_execve((char *)path, (char **)argv, (char **)envp);
}

/*
 * ROUND-4 V1 — `_exit`/`_Exit` interpose thunk. Both public symbols map to the
 * same immediate-termination syscall (no atexit, no dyld destructor), so both
 * rebind here. Unlike the recording thunks there is nothing to record and no
 * REPRO_INTERPOSE_FORWARD_BEGIN reentry dance: the hook only FLUSHES the
 * in-flight fragment batch (durability) and terminates. The flush is wanted
 * even when interpose recording is diagnostically disabled — it is not a record,
 * it is the last chance to persist a buffered read before a `vfork` child dies.
 * If the runtime is not yet ready (constructor not run) forward the raw syscall
 * so termination is never blocked. noreturn matches `_exit`'s ABI.
 */
__attribute__((noreturn))
static void repro_wrap_exit_(int status) {
  if (repro_monitor_runtime_ready) {
    repro_hook_exit(status); /* flushes, then raw SYS_exit — never returns */
  }
  (void)repro_macos_real_syscall(SYS_exit, status, 0, 0, 0, 0, 0, 0);
  __builtin_unreachable();
}

static repro_real_posix_spawn_fn repro_libsystem_posix_spawn_fn = NULL;
static repro_real_posix_spawn_fn repro_libsystem_posix_spawnp_fn = NULL;

static int repro_wrap_posix_spawn(pid_t *pid, const char *path,
  const posix_spawn_file_actions_t *file_actions,
  const posix_spawnattr_t *attrp,
  char *const argv[], char *const envp[]) {
  if (!repro_monitor_runtime_ready) {
    if (!repro_libsystem_posix_spawn_fn)
      repro_libsystem_posix_spawn_fn = (repro_real_posix_spawn_fn)
        repro_macos_resolve_libsystem_symbol("_posix_spawn");
    return repro_libsystem_posix_spawn_fn
      ? repro_libsystem_posix_spawn_fn(pid, path, file_actions, attrp, argv, envp)
      : -1;
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_posix_spawn_fn)
      repro_libsystem_posix_spawn_fn = (repro_real_posix_spawn_fn)
        repro_macos_resolve_libsystem_symbol("_posix_spawn");
    if (repro_libsystem_posix_spawn_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_posix_spawn_fn(pid, path, file_actions, attrp,
        argv, envp);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_posix_spawn(pid, (char *)path, (void *)file_actions,
    (void *)attrp, (char **)argv, (char **)envp);
}

static int repro_wrap_posix_spawnp(pid_t *pid, const char *path,
  const posix_spawn_file_actions_t *file_actions,
  const posix_spawnattr_t *attrp,
  char *const argv[], char *const envp[]) {
  if (!repro_monitor_runtime_ready) {
    if (!repro_libsystem_posix_spawnp_fn)
      repro_libsystem_posix_spawnp_fn = (repro_real_posix_spawn_fn)
        repro_macos_resolve_libsystem_symbol("_posix_spawnp");
    return repro_libsystem_posix_spawnp_fn
      ? repro_libsystem_posix_spawnp_fn(pid, path, file_actions, attrp, argv, envp)
      : -1;
  }
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_posix_spawnp_fn)
      repro_libsystem_posix_spawnp_fn = (repro_real_posix_spawn_fn)
        repro_macos_resolve_libsystem_symbol("_posix_spawnp");
    if (repro_libsystem_posix_spawnp_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_posix_spawnp_fn(pid, path, file_actions, attrp,
        argv, envp);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_posix_spawnp(pid, (char *)path, (void *)file_actions,
    (void *)attrp, (char **)argv, (char **)envp);
}

/*
 * T2 content/metadata interpose thunks (round-1 breaks #3/#5/#7).
 *
 * These are the __DATA,__interpose replacements for the clonefile/link/copyfile/
 * getattrlist families. They mirror the existing thunks' not-ready passthrough
 * (forward to the kernel/genuine entry before the recording runtime is live)
 * then branch to the recording repro_hook_*. UNLIKE the original thunks they do
 * NOT carry the debug-only interpose-DISABLE forward (REPRO_INTERPOSE_FORWARD_*):
 * that A/B knob attributes a capture to interpose-vs-body-patch, and these
 * Phase-1 hardening hooks are exercised only under the default `both` and the
 * `interpose` arms (where they correctly record via interpose). Omitting it
 * keeps them simple and cannot weaken a production capture (both mechanisms are
 * always on in release).
 */
static int repro_wrap_clonefile(const char *src, const char *dst, int flags) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_clonefileat, AT_FDCWD, (long)src,
                                         AT_FDCWD, (long)dst, flags, 0, 0);
  }
  return repro_hook_clonefile((char *)src, (char *)dst, flags);
}

static int repro_wrap_clonefileat(int srcfd, const char *src, int dstfd,
                                  const char *dst, int flags) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_clonefileat, srcfd, (long)src,
                                         dstfd, (long)dst, flags, 0, 0);
  }
  return repro_hook_clonefileat(srcfd, (char *)src, dstfd, (char *)dst, flags);
}

static int repro_wrap_fclonefileat(int srcfd, int dstfd, const char *dst,
                                   int flags) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_fclonefileat, srcfd, dstfd,
                                         (long)dst, flags, 0, 0, 0);
  }
  return repro_hook_fclonefileat(srcfd, dstfd, (char *)dst, flags);
}

static int repro_wrap_link(const char *src, const char *dst) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_link, (long)src, (long)dst,
                                         0, 0, 0, 0, 0);
  }
  return repro_hook_link((char *)src, (char *)dst);
}

static int repro_wrap_linkat(int fd1, const char *src, int fd2,
                             const char *dst, int flag) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_linkat, fd1, (long)src, fd2,
                                         (long)dst, flag, 0, 0);
  }
  return repro_hook_linkat(fd1, (char *)src, fd2, (char *)dst, flag);
}

static int repro_wrap_copyfile(const char *from, const char *to,
                               copyfile_state_t state, copyfile_flags_t flags) {
  if (!repro_monitor_runtime_ready) {
    return repro_macos_real_copyfile_call((char *)from, (char *)to,
                                          (void *)state, (uint32_t)flags);
  }
  return repro_hook_copyfile((char *)from, (char *)to, (void *)state,
    (uint32_t)flags);
}

static int repro_wrap_fcopyfile(int from, int to, copyfile_state_t state,
                                copyfile_flags_t flags) {
  if (!repro_monitor_runtime_ready) {
    return repro_macos_real_fcopyfile_call(from, to, (void *)state,
                                           (uint32_t)flags);
  }
  return repro_hook_fcopyfile(from, to, (void *)state, (uint32_t)flags);
}

static int repro_wrap_getattrlist(const char *path, void *al, void *buf,
                                  size_t size, unsigned long opts) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_getattrlist, (long)path, (long)al,
                                         (long)buf, (long)size, (long)opts, 0, 0);
  }
  return repro_hook_getattrlist((char *)path, al, buf, size, opts);
}

static int repro_wrap_getattrlistat(int fd, const char *path, void *al,
                                    void *buf, size_t size, unsigned long opts) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_getattrlistat, fd, (long)path,
                                         (long)al, (long)buf, (long)size,
                                         (long)opts, 0);
  }
  return repro_hook_getattrlistat(fd, (char *)path, al, buf, size, opts);
}

static int repro_wrap_fgetattrlist(int fd, void *al, void *buf, size_t size,
                                   unsigned long opts) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_fgetattrlist, fd, (long)al,
                                         (long)buf, (long)size, (long)opts, 0, 0);
  }
  return repro_hook_fgetattrlist(fd, al, buf, size, opts);
}

static int repro_wrap_getattrlistbulk(int dirfd, void *al, void *buf,
                                      size_t size, uint64_t opts) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_getattrlistbulk, dirfd, (long)al,
                                         (long)buf, (long)size, (long)opts, 0, 0);
  }
  return repro_hook_getattrlistbulk(dirfd, al, buf, size, opts);
}

/*
 * T3a IPC-breakaway interpose thunk (round-1 break #1). Mirrors the T2
 * thunks: forward to the kernel before the recording runtime is live, then
 * branch to the recording repro_hook_connect (which itself forwards via raw
 * SYS_connect, bypassing any body-patched entry). It deliberately omits the
 * debug-only interpose-DISABLE A/B forward (REPRO_INTERPOSE_FORWARD_*) — this is
 * a hardening hook exercised under the default `both` and `interpose` arms, and
 * omitting the knob cannot weaken a production capture (both mechanisms are
 * always on in release).
 */
static int repro_wrap_connect(int fd, const struct sockaddr *addr,
                              socklen_t addrlen) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_connect, fd, (long)addr,
                                         addrlen, 0, 0, 0, 0);
  }
  return repro_hook_connect(fd, (void *)addr, (unsigned int)addrlen);
}

/*
 * ROUND-4 IP1 local-IPC-fd CREATE interpose thunks (pipe/socket/socketpair/
 * accept). Mirror the connect thunk: forward to the kernel before the recording
 * runtime is live, then branch to the recording repro_hook_* (which forwards via
 * the genuine entry — raw syscall, or the image walk for pipe — so it never
 * re-enters its own wrapper). Recording an in-tree create can only SUPPRESS an
 * IP1 downgrade, never cause one, so these are purely the cardinal-sin guard for
 * the opaque-read pairing.
 */
static int repro_wrap_pipe(int fds[2]) {
  if (!repro_monitor_runtime_ready) {
    return repro_macos_real_pipe_call(fds);
  }
  return repro_hook_pipe(fds);
}
static int repro_wrap_socketpair(int domain, int type, int protocol,
                                 int sv[2]) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_socketpair, domain, type, protocol,
                                         (long)sv, 0, 0, 0);
  }
  return repro_hook_socketpair(domain, type, protocol, sv);
}
static int repro_wrap_socket(int domain, int type, int protocol) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_socket, domain, type, protocol,
                                         0, 0, 0, 0);
  }
  return repro_hook_socket(domain, type, protocol);
}
static int repro_wrap_accept(int s, struct sockaddr *addr, socklen_t *addrlen) {
  if (!repro_monitor_runtime_ready) {
    return (int)repro_macos_real_syscall(SYS_accept, s, (long)addr,
                                         (long)addrlen, 0, 0, 0, 0);
  }
  return repro_hook_accept(s, (void *)addr, (unsigned int *)addrlen);
}

/*
 * R-C XPC / Mach-port breakaway interpose thunks (round-2 break R2). Mirror the
 * T3a connect thunk: forward to the GENUINE libsystem entry before the recording
 * runtime is live, then branch to the recording repro_hook_*. These are
 * INTERPOSE-ONLY (bootstrap_look_up / xpc_connection_create_mach_service are not
 * thin syscall wrappers and are not body-patched), so the not-ready forward uses
 * the shim-skipping genuine-entry forwarder. Like the other hardening thunks
 * they omit the debug-only interpose-DISABLE A/B forward.
 */
static kern_return_t repro_wrap_bootstrap_look_up(mach_port_t bp,
    const char *name, mach_port_t *sp) {
  if (!repro_monitor_runtime_ready) {
    return repro_macos_real_bootstrap_look_up_call(bp, (char *)name, sp);
  }
  return repro_hook_bootstrap_look_up(bp, (char *)name, sp);
}

static xpc_connection_t repro_wrap_xpc_connection_create_mach_service(
    const char *name, dispatch_queue_t targetq, uint64_t flags) {
  if (!repro_monitor_runtime_ready) {
    return (xpc_connection_t)repro_macos_real_xpc_create_mach_service_call(
      (char *)name, (void *)targetq, (unsigned long long)flags);
  }
  return (xpc_connection_t)repro_hook_xpc_connection_create_mach_service(
     (char *)name, (void *)targetq, (unsigned long long)flags);
}

/*
 * ROUND-4 S0' XPC synchronous-reply interpose thunk. Interpose-only (like the
 * create entry). Forwards via the shim-skipping genuine entry before the runtime
 * is live, then branches to the recording hook (which verifies the peer's
 * signature on the program's OWN reply and downgrades a forged com.apple.* peer).
 */
static xpc_object_t repro_wrap_xpc_connection_send_message_with_reply_sync(
    xpc_connection_t conn, xpc_object_t message) {
  if (!repro_monitor_runtime_ready) {
    return (xpc_object_t)repro_macos_real_xpc_reply_sync_call(
      (void *)conn, (void *)message);
  }
  return (xpc_object_t)repro_hook_xpc_connection_send_message_with_reply_sync(
    (void *)conn, (void *)message);
}

/*
 * ROUND-2 R-D (break R10) non-file-determinism interpose thunks. Each mirrors the
 * existing hardening thunks: forward to the GENUINE libsystem entry before the
 * recording runtime is live, then branch to the recording repro_hook_* (which
 * itself forwards via the genuine entry, so the recording hook never re-enters its
 * own wrapper). All are INTERPOSE-ONLY (not body-patched), so they see only the
 * monitored program's OWN direct call — the basis of the no-false-downgrade guard
 * for the randomness arm (libsystem-internal benign randomness is never seen).
 * Like the other hardening thunks they omit the debug-only interpose-DISABLE A/B
 * forward (it attributes a capture to interpose-vs-body-patch, moot here).
 */
static char *repro_wrap_getenv(const char *name) {
  if (!repro_monitor_runtime_ready) return repro_macos_real_getenv(name);
  return repro_hook_getenv((char *)name);
}

/* syscall(int, ...) uses Apple's variadic ABI: arguments after the number live
 * on the stack, even when registers are free. Marshal its seven slots before
 * entering the fixed-signature dispatcher. Loading them in assembly mirrors
 * libsyscall's own entry without va_arg reads past a C argument list's end:
 * https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/custom/__syscall.s
 * The kernel decides how many slots the selected call actually consumes.
 * Pre-runtime dispatch stays in C and raw assembly (no allocation or Nim TLS). */
static long __attribute__((used, noinline)) repro_dispatch_syscall(
    long number, long a1, long a2, long a3, long a4, long a5, long a6, long a7) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_syscall(number, a1, a2, a3, a4, a5, a6, a7);
  return repro_hook_syscall(number, a1, a2, a3, a4, a5, a6, a7);
}

#if defined(__arm64__) || defined(__aarch64__)
static long __attribute__((naked)) repro_wrap_syscall(int number, ...) {
  __asm__ volatile(
    "sxtw x0, w0\n\t"
    "ldp x1, x2, [sp]\n\t"
    "ldp x3, x4, [sp, #16]\n\t"
    "ldp x5, x6, [sp, #32]\n\t"
    "ldr x7, [sp, #48]\n\t"
    "b _repro_dispatch_syscall\n\t");
}
#else
/* Intel forwarding is still unsupported (the raw helper returns ENOSYS). */
static long repro_wrap_syscall(int number, ...) {
  errno = ENOSYS;
  return -1;
}
#endif

static int repro_wrap_sysctlbyname(const char *name, void *oldp,
    size_t *oldlenp, void *newp, size_t newlen) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_sysctlbyname_call(name, oldp, oldlenp, newp, newlen);
  return repro_hook_sysctlbyname((char *)name, oldp, oldlenp, newp, newlen);
}

static int repro_wrap_sysctl(int *name, unsigned int namelen, void *oldp,
    size_t *oldlenp, void *newp, size_t newlen) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_sysctl_call(name, namelen, oldp, oldlenp, newp, newlen);
  return repro_hook_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

static int repro_wrap_uname(struct utsname *buf) {
  if (!repro_monitor_runtime_ready) return repro_macos_real_uname_call(buf);
  return repro_hook_uname((void *)buf);
}

static int repro_wrap_gethostname(char *name, size_t namelen) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_gethostname_call(name, namelen);
  return repro_hook_gethostname(name, namelen);
}

static int repro_wrap_gethostuuid(unsigned char *uuid,
    const struct timespec *timeout) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_gethostuuid_call(uuid, (const void *)timeout);
  return repro_hook_gethostuuid((void *)uuid, (void *)timeout);
}

/* The entropy wrappers capture __builtin_return_address(0) — the address of the
 * instruction after the PROGRAM's call to the entropy API (the interpose binding
 * lands the program's call directly on this wrapper). It is passed to the recording
 * hook for CALLER-IMAGE ATTRIBUTION so only the program's OWN entropy use is flagged
 * (the /usr/lib libsystem/libobjc/libswift startup baseline is excluded) — the fix
 * for the cardinal-sin false downgrade of every real cc/clang/ld/bash run. */
static int repro_wrap_getentropy(void *buf, size_t len) {
  void *ra = __builtin_return_address(0);
  if (!repro_monitor_runtime_ready) return repro_macos_real_getentropy_call(buf, len);
  return repro_hook_getentropy(buf, len, ra);
}

static uint32_t repro_wrap_arc4random(void) {
  void *ra = __builtin_return_address(0);
  if (!repro_monitor_runtime_ready) return repro_macos_real_arc4random_call();
  return repro_hook_arc4random(ra);
}

static void repro_wrap_arc4random_buf(void *buf, size_t n) {
  void *ra = __builtin_return_address(0);
  if (!repro_monitor_runtime_ready) { repro_macos_real_arc4random_buf_call(buf, n); return; }
  repro_hook_arc4random_buf(buf, n, ra);
}

static uint32_t repro_wrap_arc4random_uniform(uint32_t upper) {
  void *ra = __builtin_return_address(0);
  if (!repro_monitor_runtime_ready) return repro_macos_real_arc4random_uniform_call(upper);
  return repro_hook_arc4random_uniform(upper, ra);
}

static int repro_wrap_clock_gettime(clockid_t clk, struct timespec *ts) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_clock_gettime_call((int)clk, (void *)ts);
  return repro_hook_clock_gettime((int)clk, (void *)ts);
}

static int repro_wrap_gettimeofday(struct timeval *tp, void *tzp) {
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_gettimeofday_call((void *)tp, tzp);
  return repro_hook_gettimeofday((void *)tp, tzp);
}

static time_t repro_wrap_time(time_t *tloc) {
  if (!repro_monitor_runtime_ready)
    return (time_t)repro_macos_real_time_call((void *)tloc);
  return (time_t)repro_hook_time((void *)tloc);
}

/* mach_absolute_time / mach_continuous_time are intentionally NOT interposed:
 * dyld's __interpose is GLOBAL and rebinds libdispatch/libsystem's own hot
 * mach-clock calls to our wrapper, which deterministically SIGKILLs rustc/clang.
 * See the Nim/runtime R-D notes (a documented residual). */

/* ROUND-5 P2 — SecRandomCopyBytes / CCRandomGenerateBytes entropy APIs. Like the
 * getentropy/arc4random wrappers they capture __builtin_return_address(0) for
 * CALLER-IMAGE ATTRIBUTION so only the program's OWN entropy use is flagged (the
 * framework/libsystem baseline is excluded — the cardinal-sin guard). Not-ready
 * forwards via the image-walk resolver. */
static int repro_wrap_secrandom(const void *rnd, size_t count, void *bytes) {
  void *ra = __builtin_return_address(0);
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_secrandom_call((void *)rnd, count, bytes);
  return repro_hook_secrandom((void *)rnd, count, bytes, ra);
}

static int repro_wrap_ccrandom(void *bytes, size_t count) {
  void *ra = __builtin_return_address(0);
  if (!repro_monitor_runtime_ready)
    return repro_macos_real_ccrandom_call(bytes, count);
  return repro_hook_ccrandom(bytes, count, ra);
}

/* ROUND-5 P2 — statfs / fstatfs. Thin syscall wrappers like stat/fstatat, so the
 * not-ready path forwards via the RAW *64 syscall and the interpose-disable A/B
 * forward resolves the genuine libsystem entry (re-entry-guarded), else the
 * recording hook runs (which itself forwards via the raw syscall). Both backends
 * (interpose + body-patch) share the recording hook. */
static int repro_wrap_statfs(const char *path, struct statfs *buf) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_statfs64, (long)path, (long)buf,
                                         0, 0, 0, 0, 0);
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_statfs_fn)
      repro_libsystem_statfs_fn = (int (*)(const char *, struct statfs *))
        repro_macos_resolve_libsystem_symbol("_statfs$INODE64");
    if (!repro_libsystem_statfs_fn)
      repro_libsystem_statfs_fn = (int (*)(const char *, struct statfs *))
        repro_macos_resolve_libsystem_symbol("_statfs");
    if (repro_libsystem_statfs_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_statfs_fn(path, buf);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_statfs((char *)path, buf);
}

static int repro_wrap_fstatfs(int fd, struct statfs *buf) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_fstatfs64, fd, (long)buf,
                                         0, 0, 0, 0, 0);
  if (REPRO_INTERPOSE_FORWARD_BEGIN) {
    if (!repro_libsystem_fstatfs_fn)
      repro_libsystem_fstatfs_fn = (int (*)(int, struct statfs *))
        repro_macos_resolve_libsystem_symbol("_fstatfs$INODE64");
    if (!repro_libsystem_fstatfs_fn)
      repro_libsystem_fstatfs_fn = (int (*)(int, struct statfs *))
        repro_macos_resolve_libsystem_symbol("_fstatfs");
    if (repro_libsystem_fstatfs_fn) {
      repro_wrap_reentry++;
      int r = repro_libsystem_fstatfs_fn(fd, buf);
      repro_wrap_reentry--;
      return r;
    }
  }
  return repro_hook_fstatfs(fd, buf);
}

/*
 * ROUND-3 S1 content-channel interpose thunks. Each forwards to the GENUINE entry
 * (the raw-syscall forwarder) before the recording runtime is live, then branches
 * to the recording repro_hook_* (which itself forwards via the raw syscall, so it
 * never re-enters this wrapper). INTERPOSE-ONLY (see the Nim hook docs); like the
 * other hardening thunks they omit the debug-only interpose-DISABLE A/B forward.
 */
static ssize_t repro_wrap_getxattr(const char *path, const char *name,
    void *value, size_t size, uint32_t position, int options) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_getxattr, (long)path,
      (long)name, (long)value, (long)size, position, options, 0);
  return repro_hook_getxattr((char *)path, (char *)name, value, size, position,
    options);
}
static ssize_t repro_wrap_fgetxattr(int fd, const char *name, void *value,
    size_t size, uint32_t position, int options) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_fgetxattr, fd, (long)name,
      (long)value, (long)size, position, options, 0);
  return repro_hook_fgetxattr(fd, (char *)name, value, size, position, options);
}
static ssize_t repro_wrap_listxattr(const char *path, char *namebuf,
    size_t size, int options) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_listxattr, (long)path,
      (long)namebuf, (long)size, options, 0, 0, 0);
  return repro_hook_listxattr((char *)path, namebuf, size, options);
}
static ssize_t repro_wrap_flistxattr(int fd, char *namebuf, size_t size,
    int options) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_flistxattr, fd,
      (long)namebuf, (long)size, options, 0, 0, 0);
  return repro_hook_flistxattr(fd, namebuf, size, options);
}
static int repro_wrap_setxattr(const char *path, const char *name, void *value,
    size_t size, uint32_t position, int options) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_setxattr, (long)path, (long)name,
      (long)value, (long)size, position, options, 0);
  return repro_hook_setxattr((char *)path, (char *)name, value, size, position,
    options);
}
static int repro_wrap_fsetxattr(int fd, const char *name, void *value,
    size_t size, uint32_t position, int options) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_fsetxattr, fd, (long)name,
      (long)value, (long)size, position, options, 0);
  return repro_hook_fsetxattr(fd, (char *)name, value, size, position, options);
}
static int repro_wrap_removexattr(const char *path, const char *name,
    int options) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_removexattr, (long)path,
      (long)name, options, 0, 0, 0, 0);
  return repro_hook_removexattr((char *)path, (char *)name, options);
}
static int repro_wrap_fremovexattr(int fd, const char *name, int options) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_fremovexattr, fd, (long)name,
      options, 0, 0, 0, 0);
  return repro_hook_fremovexattr(fd, (char *)name, options);
}

/* shm_open is VARIADIC (int shm_open(const char *, int, ...)); mode is supplied
 * only with O_CREAT and — on the arm64 Apple ABI — lives on the STACK, so we read
 * it via va_arg (exactly like repro_wrap_open). */
static int repro_wrap_shm_open(const char *name, int oflag, ...) {
  int mode = 0;
  if (oflag & O_CREAT) {
    va_list ap;
    va_start(ap, oflag);
    mode = va_arg(ap, int);
    va_end(ap);
  }
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_shm_open, (long)name, oflag,
      mode, 0, 0, 0, 0);
  return repro_hook_shm_open((char *)name, oflag, mode);
}

static int repro_wrap_sendfile(int fd, int s, off_t offset, off_t *len,
    void *hdtr, int flags) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_sendfile, fd, s, (long)offset,
      (long)len, (long)hdtr, flags, 0);
  return repro_hook_sendfile(fd, s, (long long)offset, (long long *)len, hdtr,
    flags);
}
static ssize_t repro_wrap_pread(int fd, void *buf, size_t count, off_t offset) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_pread, fd, (long)buf,
      (long)count, (long)offset, 0, 0, 0);
  return repro_hook_pread(fd, buf, count, (long long)offset);
}
static ssize_t repro_wrap_preadv(int fd, const struct iovec *iov, int iovcnt,
    off_t offset) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_preadv, fd, (long)iov,
      iovcnt, (long)offset, 0, 0, 0);
  return repro_hook_preadv(fd, (void *)iov, iovcnt, (long long)offset);
}
static ssize_t repro_wrap_readv(int fd, const struct iovec *iov, int iovcnt) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_readv, fd, (long)iov,
      iovcnt, 0, 0, 0, 0);
  return repro_hook_readv(fd, (void *)iov, iovcnt);
}

/* ROUND-4 RW1 write-side content thunks (symmetric to the pread/preadv/readv read
 * thunks): forward via the RAW syscall before the recording runtime is live, then
 * branch to the recording repro_hook_*. Interpose-only, like the read side. */
static ssize_t repro_wrap_pwrite(int fd, const void *buf, size_t count,
    off_t offset) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_pwrite, fd, (long)buf,
      (long)count, (long)offset, 0, 0, 0);
  return repro_hook_pwrite(fd, (void *)buf, count, (long long)offset);
}
static ssize_t repro_wrap_pwritev(int fd, const struct iovec *iov, int iovcnt,
    off_t offset) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_pwritev, fd, (long)iov,
      iovcnt, (long)offset, 0, 0, 0);
  return repro_hook_pwritev(fd, (void *)iov, iovcnt, (long long)offset);
}
static ssize_t repro_wrap_writev(int fd, const struct iovec *iov, int iovcnt) {
  if (!repro_monitor_runtime_ready)
    return (ssize_t)repro_macos_real_syscall(SYS_writev, fd, (long)iov,
      iovcnt, 0, 0, 0, 0);
  return repro_hook_writev(fd, (void *)iov, iovcnt);
}
static int repro_wrap_ftruncate(int fd, off_t length) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_ftruncate, fd, (long)length,
      0, 0, 0, 0, 0);
  return repro_hook_ftruncate(fd, (long long)length);
}
static int repro_wrap_truncate(const char *path, off_t length) {
  if (!repro_monitor_runtime_ready)
    return (int)repro_macos_real_syscall(SYS_truncate, (long)path, (long)length,
      0, 0, 0, 0, 0);
  return repro_hook_truncate((char *)path, (long long)length);
}

/*
 * Body-patch hook ADDRESS accessors for the VARIADIC open/openat wrappers.
 *
 * Why the body-patch backend MUST use the variadic repro_wrap_open(at) thunks --
 * and NOT the fixed-3-arg repro_hook_open(at) -- for the open family:
 *
 * Apple's libsystem open / open$NOCANCEL / openat / ... are VARIADIC entries
 * (open(const char *, int, ...)). On the arm64 Apple platform ABI, ALL variadic
 * arguments are passed on the STACK, never in argument registers (contrary to
 * the AAPCS64 default; see Apple's "Writing ARM64 Code for Apple Platforms" --
 * variadic args live at [sp], so x2 is NOT the mode). A caller that supplies
 * mode (e.g. libsystem_c's fopen, which emits movz w8,#0666; str x8,[sp]; bl
 * open$NOCANCEL) therefore places mode on the stack, while register x2 holds an
 * UNRELATED value.
 *
 * The body-patch overwrites the libsystem open$NOCANCEL entry so that ALL
 * callers -- including shared-cache-internal ones like fopen that interpose
 * never sees -- branch to our hook. If that hook is the fixed-3-arg
 * repro_hook_open(path, flags, mode), it reads mode from x2 (garbage) and
 * forwards open(path, flags, <garbage>) to the kernel. For an O_CREAT open that
 * CREATES the file with a corrupt permission mode (e.g. fopen(p,"w") yielding
 * 0404 instead of 0644), so the compiler's later read of its own just-written
 * nimcache .nim.c fails with EACCES ("Permission denied") -- the exact
 * body-patch defect. The interpose path never hit this because
 * repro_wrap_open already reads mode via va_arg (stack-correct); only the
 * body-patched shared-cache-internal callers were affected.
 *
 * The fix routes the body-patch open/openat hooks through the SAME variadic
 * repro_wrap_open(at) thunks the interpose tuples use (DRY): they read mode via
 * va_arg ONLY when O_CREAT requires it, then forward to repro_hook_open(at) with
 * the CORRECT mode. The thunks are static, so we expose their addresses through
 * these tiny accessor functions for the Nim-side body-patch installer.
 */
void *repro_macos_bodypatch_open_hook_addr_fn(void) {
  return (void *)repro_wrap_open;
}

void *repro_macos_bodypatch_openat_hook_addr_fn(void) {
  return (void *)repro_wrap_openat;
}

extern ssize_t write(int fd, const void *buf, size_t count);

extern void reproRuntimeInit(char **envp);

/* ---- Signals held while the shim works (see `holdAsyncSignals`) --------- */

_Static_assert(sizeof(sigset_t) == sizeof(uint32_t),
               "the shim keeps a thread's saved mask as 32 bits");

/* Never held: a fault signal raised while blocked is not delivered and the
 * faulting instruction runs again forever (measured on macOS 26.5.1). SIGABRT
 * is held like any asynchronous signal: no fault raises it, and abort(3)
 * unblocks it itself before raising it. */
#define REPRO_SYNCHRONOUS_SIGNALS                                            \
  (sigmask(SIGSEGV) | sigmask(SIGBUS) | sigmask(SIGILL) | sigmask(SIGFPE) |  \
   sigmask(SIGTRAP) | sigmask(SIGSYS) | sigmask(SIGEMT))

void repro_macos_hold_async_signals(sigset_t *saved) {
  sigset_t hold = ~(sigset_t)REPRO_SYNCHRONOUS_SIGNALS;
  (void)pthread_sigmask(SIG_BLOCK, &hold, saved);
}

void repro_macos_restore_signal_mask(sigset_t *saved) {
  (void)pthread_sigmask(SIG_SETMASK, saved, NULL);
}

/* The thread's mask as the program would have it: the current mask without
 * the bits the shim's hold added (held signals the program's own mask did
 * not block). In a fault-signal handler this keeps the faulting signal
 * blocked, as the kernel set it. */
void repro_macos_set_program_mask(sigset_t *saved) {
  sigset_t current;
  (void)pthread_sigmask(SIG_SETMASK, NULL, &current);
  sigset_t hold = ~(sigset_t)REPRO_SYNCHRONOUS_SIGNALS;
  sigset_t program = current & ~(hold & ~*saved);
  (void)pthread_sigmask(SIG_SETMASK, &program, NULL);
}

/* ---- The shim's thread-local block exists before a thread runs ---------- */

/* dyld allocates an image's thread-local block, with malloc, the first time a
 * thread touches one of its thread-locals. In the shim that first touch would
 * be whatever hook the thread reaches first; when that is a signal handler
 * that interrupted malloc, dyld's allocation takes the zone lock the thread
 * already holds and libmalloc kills the process. The pthread introspection
 * hook runs on every new thread (pthread_create and dispatch workers alike)
 * before its start routine, from an ordinary context, so the block is made
 * there. The main thread's is made by the constructor. The previous hook,
 * if another library installed one, is called as before. */
extern void repro_macos_instantiate_thread_locals(void);
static pthread_introspection_hook_t repro_prev_introspection_hook = NULL;

static void repro_thread_introspection(unsigned int event, pthread_t thread,
                                       void *addr, size_t size) {
  if (event == PTHREAD_INTROSPECTION_THREAD_START &&
      repro_monitor_runtime_ready)
    repro_macos_instantiate_thread_locals();
  if (repro_prev_introspection_hook != NULL)
    repro_prev_introspection_hook(event, thread, addr, size);
}

/* ---- Frames discarded between a hook's call and its record -------------- */

/* A signal handler that runs in a hook's forward window (the call has
 * returned, the record is not yet made) and leaves by siglongjmp, longjmp or
 * pthread_exit discards that hook's frame and its record. These thunks report
 * it (`repro_hook_abandoning_exit`) and then make the call. The shim's own
 * references to the names are not rebound by its __interpose tuples (dyld
 * never interposes the interposing image), and none of these is body-patched,
 * so calling the name reaches libsystem. */
extern void repro_hook_abandoning_exit(void);

__attribute__((noreturn))
static void repro_wrap_longjmp(jmp_buf env, int value) {
  if (repro_monitor_runtime_ready) repro_hook_abandoning_exit();
  longjmp(env, value);
}

__attribute__((noreturn))
static void repro_wrap__longjmp(jmp_buf env, int value) {
  if (repro_monitor_runtime_ready) repro_hook_abandoning_exit();
  _longjmp(env, value);
}

__attribute__((noreturn))
static void repro_wrap_siglongjmp(sigjmp_buf env, int value) {
  if (repro_monitor_runtime_ready) repro_hook_abandoning_exit();
  siglongjmp(env, value);
}

__attribute__((noreturn))
static void repro_wrap_pthread_exit(void *value) {
  if (repro_monitor_runtime_ready) repro_hook_abandoning_exit();
  pthread_exit(value);
}

__attribute__((constructor))
static void repro_monitor_shim_constructor(int argc, const char **argv, char **envp) {
  /*
   * When nested monitoring loads multiple distinct shim images via
   * DYLD_INSERT_LIBRARIES=<shimA>:<shimB>, dyld applies each image's
   * __DATA,__interpose table in order so the LAST shim image (`shimB`) wins the
   * monitored program's Mach-O import stubs, while dyld runs constructors in
   * load order (`shimA` first, `shimB` last). If both shims initialised their
   * Nim runtime, fragment writer, and body-patch hooks, both would open the same
   * `<pid>-<tid>.iomon-frag` file and overwrite each other's libSystem
   * prologues. Mark this image constructed and yield if another loaded shim
   * image has not run its constructor yet, so only the last shim image (`shimB`,
   * which owns the program's interpose bindings) activates while earlier shim
   * images remain pure pass-throughs (`repro_monitor_runtime_ready == 0`).
   */
  repro_macos_this_shim_constructed = 1;
  if (repro_macos_later_shim_is_pending()) {
    return;
  }
  NimMain();
  reproRuntimeInit(envp);
  repro_monitor_runtime_ready = 1;
  /* Every thread started from here on gets the shim's thread-local block
   * before it runs (see repro_thread_introspection); this one already has it
   * (NimMain touched it). */
  repro_prev_introspection_hook =
    pthread_introspection_hook_install(repro_thread_introspection);
  /*
   * Install the body-patch backend AFTER the runtime is ready: the unified
   * repro_hook_* functions (used by BOTH the __interpose tuples and the
   * body-patch install) require the recording runtime to be live, and
   * runtime_ready=1 ensures the interpose wrappers route through the hooks too.
   * Runs single-threaded here (dyld constructors execute before
   * main and before any monitored thread starts), so the patcher's registry is
   * race-free. A failed install is non-fatal — it logs and degrades to reduced
   * capture (the downstream runner re-runs; it never treats this as a skip).
   */
  repro_monitor_install_bodypatch(envp);
  /*
   * T3b (round-1 break #4 + the dlopen arm of #7): capture the dyld IMAGE
   * SET — dependent dylibs that dyld maps via low-level kernel mmap (bypassing
   * every open/openat hook) plus future dlopen'd images.
   * _dyld_register_func_for_add_image invokes the callback ONCE for each image
   * ALREADY loaded (the executable's full dependent-dylib closure — complete at
   * this point because dyld maps all static dependencies before running
   * initializers/this constructor, so a separate _dyld_image_count() sweep would
   * only re-deliver the same images and risk double-recording) AND again for
   * every later dlopen — one path covers both breaks. Registered LAST so the
   * recording runtime (runtime_ready / shim_init) is fully live when the initial
   * burst of callbacks fires; the callback itself filters out the ~600-image
   * system baseline. The cast adapts the Nim proc's ABI to dyld's expected
   * `void(*)(const struct mach_header *, intptr_t)` (register-compatible).
   */
  _dyld_register_func_for_add_image(
    (void (*)(const struct mach_header *, intptr_t))repro_hook_dyld_add_image);
}

/*
 * Flush the fragment batch buffer at process exit. The writer batches frames
 * per-thread and only flushes on overflow / 100 ms age / explicit flush; a
 * short-lived monitored process that opens a few files and exits would
 * otherwise lose its buffered records before the parent's mergeFragments runs.
 * Registering this as a dyld destructor closes that window for the common
 * fast-exit case. (It runs only for normal returns / exit(); it cannot run on
 * _exit/signal — those windows are bounded by the 100 ms age flush.)
 */
__attribute__((destructor))
static void repro_monitor_shim_destructor(void) {
  if (repro_monitor_runtime_ready) {
    repro_monitor_shim_flush();
  }
}

__attribute__((used))
static struct {
  const void *replacement;
  const void *replacee;
} repro_monitor_interposers[] __attribute__((section("__DATA,__interpose"))) = {
  { (const void *)repro_wrap_open, (const void *)open },
  { (const void *)repro_wrap_openat, (const void *)openat },
  { (const void *)repro_wrap_read, (const void *)read },
  { (const void *)repro_wrap_write, (const void *)write },
  { (const void *)repro_wrap_close, (const void *)close },
  { (const void *)repro_wrap_dup, (const void *)dup },
  { (const void *)repro_wrap_dup2, (const void *)dup2 },
  { (const void *)repro_wrap_fcntl, (const void *)fcntl },
  /* ROUND-2 R9 — mmap output-via-memory hook (MAP_SHARED|PROT_WRITE content
   * write with no write() syscall). Interpose-only (not body-patched). */
  { (const void *)repro_wrap_mmap, (const void *)mmap },
  /* C-gated mprotect promotion + munmap cleanup for file-backed
   * MAP_SHARED mappings. Interpose-only; the common paths stay in C. */
  { (const void *)repro_wrap_mprotect, (const void *)mprotect },
  { (const void *)repro_wrap_munmap, (const void *)munmap },
  { (const void *)repro_wrap_opendir, (const void *)opendir },
  { (const void *)repro_wrap_readdir, (const void *)readdir },
  { (const void *)repro_wrap_closedir, (const void *)closedir },
  { (const void *)repro_wrap_stat, (const void *)stat },
  { (const void *)repro_wrap_lstat, (const void *)lstat },
  /* ROUND-5 P2 — statfs/fstatfs filesystem probes. The target path was
   * previously unrecorded; record it as a path-probe (canonicalised like the stat
   * family). Also body-patched (thin syscall wrappers). */
  { (const void *)repro_wrap_statfs, (const void *)statfs },
  { (const void *)repro_wrap_fstatfs, (const void *)fstatfs },
  { (const void *)repro_wrap_fork, (const void *)fork },
  { (const void *)repro_wrap_rename, (const void *)rename },
  { (const void *)repro_wrap_renameat, (const void *)renameat },
  /* ROUND-4 RW2 (break D3) output-directory mutation hooks. mkdir/mkdirat/rmdir/
   * unlink/unlinkat/symlink/symlinkat take real effect on the output tree;
   * round-3 recorded none. symlink/symlinkat ADD an entry as unlink REMOVES one. */
  { (const void *)repro_wrap_mkdir, (const void *)mkdir },
  { (const void *)repro_wrap_mkdirat, (const void *)mkdirat },
  { (const void *)repro_wrap_rmdir, (const void *)rmdir },
  { (const void *)repro_wrap_unlink, (const void *)unlink },
  { (const void *)repro_wrap_unlinkat, (const void *)unlinkat },
  { (const void *)repro_wrap_symlink, (const void *)symlink },
  { (const void *)repro_wrap_symlinkat, (const void *)symlinkat },
  { (const void *)repro_wrap_execve, (const void *)execve },
  /* ROUND-4 V1 — flush the fragment batch before an atexit/destructor-less
   * `_exit`/`_Exit` (esp. a vfork child's mandatory `_exit`). Both public symbols
   * map to the same immediate-termination syscall. */
  { (const void *)repro_wrap_exit_, (const void *)_exit },
  { (const void *)repro_wrap_exit_, (const void *)_Exit },
  /* Frames discarded between a hook's call and its record (see the thunks). */
  { (const void *)repro_wrap_longjmp, (const void *)longjmp },
  { (const void *)repro_wrap__longjmp, (const void *)_longjmp },
  { (const void *)repro_wrap_siglongjmp, (const void *)siglongjmp },
  { (const void *)repro_wrap_pthread_exit, (const void *)pthread_exit },
  { (const void *)repro_wrap_posix_spawn, (const void *)posix_spawn },
  { (const void *)repro_wrap_posix_spawnp, (const void *)posix_spawnp },
  /* T2 content/metadata hooks (round-1 breaks #3/#5/#7). */
  { (const void *)repro_wrap_clonefile, (const void *)clonefile },
  { (const void *)repro_wrap_clonefileat, (const void *)clonefileat },
  { (const void *)repro_wrap_fclonefileat, (const void *)fclonefileat },
  { (const void *)repro_wrap_link, (const void *)link },
  { (const void *)repro_wrap_linkat, (const void *)linkat },
  { (const void *)repro_wrap_copyfile, (const void *)copyfile },
  { (const void *)repro_wrap_fcopyfile, (const void *)fcopyfile },
  { (const void *)repro_wrap_getattrlist, (const void *)getattrlist },
  { (const void *)repro_wrap_getattrlistat, (const void *)getattrlistat },
  { (const void *)repro_wrap_fgetattrlist, (const void *)fgetattrlist },
  { (const void *)repro_wrap_getattrlistbulk, (const void *)getattrlistbulk },
  /* T3a IPC-breakaway hook (round-1 break #1). */
  { (const void *)repro_wrap_connect, (const void *)connect },
  /* ROUND-4 IP1 local-IPC-fd CREATE hooks (pipe/socket/socketpair/accept). Record
   * an in-tree create of a local IPC fd's (dev,ino) so the merge PAIRS an
   * inherited `chan=opaque role=read` against it — an inherited pipe/socket from
   * an OUT-OF-TREE parent (no in-tree create) downgrades, an in-tree pipeline
   * stays mcComplete. Interpose-only (see the thunks). */
  { (const void *)repro_wrap_pipe, (const void *)pipe },
  { (const void *)repro_wrap_socketpair, (const void *)socketpair },
  { (const void *)repro_wrap_socket, (const void *)socket },
  { (const void *)repro_wrap_accept, (const void *)accept },
  /* R-C XPC / Mach-port breakaway hooks (round-2 break R2). bootstrap_look_up
   * (raw-Mach clients) + xpc_connection_create_mach_service (the XPC client
   * entry) — the connection-establishment boundary the connect(2) hook is blind
   * to. Interpose-only (see the thunks). */
  { (const void *)repro_wrap_bootstrap_look_up,
    (const void *)bootstrap_look_up },
  { (const void *)repro_wrap_xpc_connection_create_mach_service,
    (const void *)xpc_connection_create_mach_service },
  /* ROUND-4 S0' — XPC synchronous request/reply: verify the peer's signature on
   * the monitored program's OWN reply (audit token → pid → csops platform check)
   * and downgrade a forged com.apple.* peer. Interpose-only (see the thunk). */
  { (const void *)repro_wrap_xpc_connection_send_message_with_reply_sync,
    (const void *)xpc_connection_send_message_with_reply_sync },
  /* ROUND-2 R-D (break R10) non-file observation hooks. Interpose-only (NOT
   * body-patched) so only the program's OWN direct calls are seen. Env/sysctl/uname
   * are observed declared INPUTS; getentropy/arc4random* are entropy evidence;
   * clock_gettime/gettimeofday/time/mach_absolute_time are time evidence. Under the
   * evidence model the monitor RECORDS these (mrNonDeterministic / observed inputs);
   * the CONSUMER folds them into its cache-key / invalidation policy. */
  { (const void *)repro_wrap_getenv, (const void *)getenv },
  { (const void *)repro_wrap_clock_gettime, (const void *)clock_gettime },
  { (const void *)repro_wrap_gettimeofday, (const void *)gettimeofday },
  { (const void *)repro_wrap_time, (const void *)time },
  /* mach_absolute_time / mach_continuous_time are DELIBERATELY absent: the global
   * interpose rebinds libdispatch's own hot mach-clock calls and SIGKILLs
   * rustc/clang. A documented residual — see the Nim/runtime R-D notes. */
  { (const void *)repro_wrap_sysctlbyname, (const void *)sysctlbyname },
  { (const void *)repro_wrap_sysctl, (const void *)sysctl },
  { (const void *)repro_wrap_uname, (const void *)uname },
  /* ROUND-5 D — the syscall(2) escape hatch: a file syscall issued via the
   * libsystem `syscall` indirect trap bypasses the named-symbol hooks. Cast through
   * void* because syscall's public prototype is variadic. Interpose-only. */
  { (const void *)repro_wrap_syscall, (const void *)syscall },
  { (const void *)repro_wrap_gethostname, (const void *)gethostname },
  { (const void *)repro_wrap_gethostuuid, (const void *)gethostuuid },
  { (const void *)repro_wrap_getentropy, (const void *)getentropy },
  { (const void *)repro_wrap_arc4random, (const void *)arc4random },
  { (const void *)repro_wrap_arc4random_buf, (const void *)arc4random_buf },
  { (const void *)repro_wrap_arc4random_uniform,
    (const void *)arc4random_uniform },
  /* ROUND-5 P2 — SecRandomCopyBytes (Security.framework) / CCRandomGenerateBytes
   * (libcommonCrypto) entropy APIs. The replacee is a weak_import reference
   * (declared at the top of this file): dyld fixes it up to the genuine address
   * when the program links the framework and to NULL (a no-op interpose) when it
   * does not — so the tuple fires ONLY for programs that use the API and the shim
   * gains NO hard framework link dependency. Recorded as entropy evidence with
   * caller attribution. */
  { (const void *)repro_wrap_secrandom, (const void *)SecRandomCopyBytes },
  { (const void *)repro_wrap_ccrandom, (const void *)CCRandomGenerateBytes },
  /* ROUND-3 S1 content-channel hooks. xattr family (S1a — metadata reads/writes),
   * shm_open (S1b — POSIX shared memory), and the sendfile/pread/preadv/readv
   * zero-copy/positioned reads (S1d — content classification). Interpose-only
   * (see the thunks). The FIFO (S1d) and inherited socket/pipe (S1c) downgrades
   * ride the existing open/read hooks, so they need no new tuple entry. */
  { (const void *)repro_wrap_getxattr, (const void *)getxattr },
  { (const void *)repro_wrap_fgetxattr, (const void *)fgetxattr },
  { (const void *)repro_wrap_listxattr, (const void *)listxattr },
  { (const void *)repro_wrap_flistxattr, (const void *)flistxattr },
  { (const void *)repro_wrap_setxattr, (const void *)setxattr },
  { (const void *)repro_wrap_fsetxattr, (const void *)fsetxattr },
  { (const void *)repro_wrap_removexattr, (const void *)removexattr },
  { (const void *)repro_wrap_fremovexattr, (const void *)fremovexattr },
  { (const void *)repro_wrap_shm_open, (const void *)shm_open },
  { (const void *)repro_wrap_sendfile, (const void *)sendfile },
  { (const void *)repro_wrap_pread, (const void *)pread },
  { (const void *)repro_wrap_preadv, (const void *)preadv },
  { (const void *)repro_wrap_readv, (const void *)readv },
  /* ROUND-4 RW1 write-side content hooks. pwrite/pwritev/writev positioned/
   * vectored writes + ftruncate/truncate size mutations. An O_RDWR file mutated
   * ONLY via these (SQLite/LMDB pwrite, linker/archiver writev, the ld64 ftruncate
   * idiom, a path-based truncate) carried no write(2) and was recorded as a pure
   * INPUT, folding out of the action's output set (research/.../r4_write).
   * Interpose-only (build tools call these directly), like the read hooks above. */
  { (const void *)repro_wrap_pwrite, (const void *)pwrite },
  { (const void *)repro_wrap_pwritev, (const void *)pwritev },
  { (const void *)repro_wrap_writev, (const void *)writev },
  { (const void *)repro_wrap_ftruncate, (const void *)ftruncate },
  { (const void *)repro_wrap_truncate, (const void *)truncate }
  /* getdirentries is intentionally NOT in the interpose tuple: the SDK header
   * poisons the symbol under 64-bit inodes (`getdirentries_is_not_available…`),
   * so it cannot be referenced here. It is body-patched by string name instead
   * (see the BodypatchHookSpec list). The raw-syscall getdirentries call site is
   * the structurally-unfixable #6 gap regardless. */
};
""".}
