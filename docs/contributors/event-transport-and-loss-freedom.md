# io-mon Event Transport & Loss-Freedom

This document specifies **how observed events travel from a monitored process to
the consumer, and why that channel must lose nothing.** It complements
[architecture.md](architecture.md) (which defines the _observation_ mechanisms
and the `mcComplete` / `mcIncomplete` correctness contract) by defining the
_transport_ underneath that contract.

Read this before touching `src/io_mon/writer.nim`, `src/io_mon/shm/dep_queue.nim`,
`src/io_mon/fs_snoop.nim`, or the `nim-shm-gset` set transport.

---

## 1. The requirement: capture every event

io-mon's whole value is an **honest, complete** dependency set. A consumer
(reprobuild's engine, CodeTracer's incremental test runner) uses the captured
read/write/probe set to decide what to cache or skip. A single missed input
that is still reported under `mcComplete` is the **cardinal sin**: a false cache
hit / false skip (architecture.md §2).

Therefore the transport has exactly one hard invariant:

> **LF-1 (loss-freedom).** Every record a monitored process emits either
> (a) reaches the consumer, or (b) is accounted for by an explicit event-loss
> marker that downgrades the edge to `mcIncomplete`. There is no third outcome.
> In particular, **there is no silent drop and no write-only spill that no one
> reads.**

Everything below exists to uphold LF-1 while staying fast enough to sit in the
hot path of `fork`-heavy `configure`/`cmake`/`cargo`/`nim` probe storms.

### 1.1 "Dropping events is fine" is wrong for io-mon — and why we ever thought otherwise

For io-mon's dependency channel, **dropping a record is data loss, and data loss
is the cardinal sin.** There is no reprobuild use case in which silently dropping
a discovered input is acceptable: the whole point of the channel is completeness.

The historical design (the change that moved dependency records from
per-process files onto a shared-memory ring) nonetheless shipped a
**bounded, drop-on-full** ring. That was only self-consistent because it was
paired with a **file fallback**: `dep_queue.tryPushRecord` returns `dpsDropped`
on a full ring, and the caller was _required_ to re-emit the dropped record to a
per-thread `.iomon-frag` file (`writer.nim`). Under that two-channel design a ring
drop was **not** a loss event — the file caught it — so the ring's drop-on-full
looked "signalled, never silent, never lossy."

That reasoning inherited a premise we now reject: **that the file fallback should
exist at all.** Once the fallback is removed (§4), a ring drop becomes real,
unrecoverable data loss, and drop-on-full is simply incorrect for this channel.
The same fallback is also what produced the production incident that motivated
this work (§4.1). So the corrected model is: **the ring is the single channel,
and the ring must be lossless.**

Note the contrast that makes this subtle: the _same ring shape_ is reused by
reprobuild's **action-cache submission ring**, where drop-on-full **is** correct
— a dropped cache submission is a missed optimization (a later build recomputes),
never a correctness violation. Two consumers, two truths. If the shm ring is kept
as the transport, §3 Candidate A resolves this with a compile-time policy so each
gets optimal, correct code; the other candidates sidestep it entirely (io-mon
gets its own structure, the action cache keeps its ring).

---

## 2. Topology and the shape of the data

```
   monitored process tree (many producers: processes × threads)
        │  each observed op → one MonitorRecord
        ▼
   ┌───────────────────────────────────────────────┐
   │  shared IPC structure  (TRANSPORT — see §3)    │  ← consumer-owned memory,
   │  many producers, one consumer                  │    outlives every producer
   └───────────────────────────────────────────────┘
        │  single consumer reads/drains
        ▼
   io-mon run driver / reprobuild engine  →  canonical iomon depfile + completeness
```

- **Producers** are the shim instances injected into every process/thread of the
  monitored tree (`src/io_mon/shim/*`). They only ever _emit_.
- **Consumer** is the single process that launched the monitor and owns the
  shared structure. It sets `REPRO_MONITOR_DEP_SHM` to the segment path
  immediately before spawning the tree (`fs_snoop.nim`) and writes the canonical
  depfile itself.
- The structure lives in **consumer-owned memory that outlives every producer**,
  so a producer that is `SIGKILL`ed _after publishing a record_ loses nothing —
  the record is already in the consumer's memory. With `MAP_SHARED` a store lands
  directly in the pages the consumer maps: no flush, no `fsync`, no page-cache
  window. This is **strictly more crash-safe than a buffered file** — the file
  fallback needed a flush protocol precisely because its writes were _not_
  synchronous to consumer-visible state.

**No shim buffering (retires read-tail netting).** Because a store is instantly
consumer-visible, the shim does **not batch**. It publishes each input observation
**before returning the observed data to the monitored process** (record the
read/stat/mmap dependency, then hand back the syscall result). So the calling
thread can never act on data whose dependency is not already in consumer-owned
memory, and the whole file-era batch apparatus (64 KiB/100 ms buffer,
`read-tail-pending`/`read-tail-committed` markers, `.io-mon-reading` sentinel,
sig-safe committed frame, `mergeFragments` netting — the
file-era flush-robustness protocol) has no place in the design. Idempotency,
not batching, is the throughput mechanism.

Publishing before the hook returns is not publishing before every effect of the
call. Some effects exist before the hook regains control: a mutating call (write,
rename, unlink, mkdir), a kernel-side transfer (`sendfile`, `copy_file_range`,
`splice`) whose bytes another process can already read, and a read whose buffer
another thread, or another process through shared memory, consumes. A producer
killed after the real call returns and before the publishing release-store leaves
no element, or a torn slot the consumer skips. It loses nothing only when the
data had reached no one but the killed thread, or the element was already in the
set. Otherwise it is an event loss, and LF-1 applies: the route detects the open
window and the edge is `mcIncomplete`.

**The data is a set, not a stream.** The high-volume traffic is file
reads/writes/probes; the deliverable is the _distinct_ input set (reduction — a
path read _and_ written — is derived at the single-threaded final merge, §3
Candidate C). `configure`/`cmake` probes read the same handful of files thousands
of times, so _events_ ≫ _distinct dependencies_. A lower-volume second class
(process-tree edges `exec`/`fork`/`childOsPid`; IPC peers; event-loss markers) is
also set-shaped under its own keys. This set-accumulation shape drives the
transport decision in §3.

---

## 3. Transport

> **Decided: Candidate C.** Dependency records travel in the consumer-owned
> `nim-shm-gset` set. Three candidate transports satisfy the loss-freedom
> requirements (§1); they differ in how, and in how much mechanism the "capture
> everything without dropping" property costs. A head-to-head benchmark of A and
> C under a real probe storm chose C. The candidates and their trade-offs are
> kept below because they are the reasons for the choice. Which platforms
> already produce into the set, and which still write the per-process file, is
> §5.

### Candidate A — SHM ring + compile-time backpressure policy

Reuse the `nim-shm-queue` Layer 1 `ShmRing` (already shared with the action
cache) with **two behaviors selected at compile time**, so each instantiation is
monomorphized to optimal branch-free code — no runtime policy check on the hot
path.

```nim
type
  OverflowPolicy* = enum
    opDropSignalled   ## bounded: on full, bump the atomic `dropped` counter and
                      ## return prDropped. Correct where loss = missed
                      ## optimization (action-cache submission ring).
    opBlockProducer   ## lossless: on full, the producer WAITS for the consumer
                      ## to free a slot (bounded spin → futex), then publishes.
                      ## Correct where loss = missed dependency (io-mon deps).

  ShmRing*[policy: static OverflowPolicy] = object
    seg: ShmSegment
    ...
```

The push path branches with `when`, so only the selected policy's code is
emitted:

```nim
proc tryPush*[p: static OverflowPolicy](r: var ShmRing[p];
                                        blob: openArray[byte]): PushResult =
  when p == opDropSignalled:
    # existing behavior: CAS a ticket iff not full; else bump `dropped`, prDropped
    ...
  elif p == opBlockProducer:
    # reserve a ticket; if full, wait for `head` to advance (see §3.1), re-try;
    # never return prDropped — only prPushed, prOversize, or prConsumerGone
    ...
```

- **Action cache** instantiates `ShmRing[opDropSignalled]` — unchanged semantics.
- **io-mon dep queue** instantiates `ShmRing[opBlockProducer]` — lossless.

`prOversize` and the drain path are identical for both policies (§3.2, §3.3).
The consumer side is policy-agnostic: a single-consumer `head`-advance drain.

### 3.1 Backpressure without hanging the tracee

`opBlockProducer` means the producer waits for a slot. Waiting must never wedge a
monitored process against a **dead or absent** consumer, so the wait is bounded
and liveness-gated:

1. **Bounded spin.** Spin `N` times attempting the CAS reservation. The common
   case (consumer keeps up) resolves here with no syscall.
2. **Futex wait.** If still full, `futex_wait` on the ring's `head` word with a
   timeout. The consumer, after advancing `head`, issues a `futex_wake` gated by
   a `waiters` atomic so the uncontended fast path costs nothing.
3. **Liveness re-check on every wake.** Re-check (a) a slot freed → publish;
   (b) the **consumer-liveness token** in the segment header (consumer pid +
   boot-guarded heartbeat/epoch). If the consumer is gone, stop: return
   `prConsumerGone`. The producer must **not** spin forever and must **not**
   spill to a file (§4).

**Contract:** consumer alive ⇒ the producer waits and every record is captured;
consumer dead ⇒ the producer fails fast (`prConsumerGone`) and the tree keeps
doing its real work. A dead consumer means nobody will ever read the data, so
producing it is pointless — this is the deliberate replacement for the old
"spill to a file no one drains" behavior.

### 3.2 Oversize records must not be lost either

LF-1 forbids losing an oversize record just because it exceeds a slot. Two
mechanisms, in order of preference:

- **Size the slot for the worst case.** `DepSlotRecCap` must bound any real
  `MonitorRecord` (path ≤ `PATH_MAX`, plus detail/run-token suffix). If the slot
  always fits, `prOversize` is unreachable in practice.
- **Jumbo framing (fallback within the ring, never a file).** For a genuinely
  oversize record, publish it as a length-prefixed run of consecutive slots that
  the consumer reassembles. This keeps loss-freedom inside the ring.

An `prOversize` that is _not_ handled by one of the above MUST become an
event-loss marker → `mcIncomplete`, never a silent drop.

### 3.3 Torn / crashed producers

The ticket-CAS protocol already tolerates a producer that dies mid-write: the
slot's `ready` word is published via a release-store only after the blob is
fully written, so the consumer skips an unpublished/torn slot (`drEmpty`) rather
than reading garbage. A producer killed _before_ the release-store loses only
that one in-flight record — which becomes an `mcIncomplete` downgrade if it was
material: an accounted loss, never a silent one.

**Known weakness of Candidate A.** Loss-freedom on a lock-free ring means bolting
a _blocking_ discipline onto a structure designed to be _non-blocking_. The
result is busy-waiting on both sides: the producer bounded-spins then futex-waits
(§3.1); the consumer must drain continuously (today a 2 ms poll in `fs_snoop`) or
the ring backs up and stalls every producer. Backpressure is not the ring's
native mode — it is grafted on. Candidates B and C avoid this.

### Candidate B — OS-primitive MPSC queue (kernel-backed backpressure)

Use a traditional kernel IPC queue — a POSIX message queue (`mq_open`/`mq_send`/
`mq_receive`), or a Unix-domain socket / pipe drained via `epoll` — as the
transport. The kernel provides **correct blocking backpressure for free**:
`mq_send` blocks (or `EAGAIN`s) when the queue is full, `mq_receive` blocks when
empty. No hand-rolled spin loop, no consumer poll, no busy-wait on either side —
the kernel does the waiting.

- **Pro:** backpressure and blocking are the primitive's native semantics, not a
  graft. Liveness is also native — if the consumer dies its endpoint closes and
  producers get `EPIPE`/`ECONNRESET` (a clean `prConsumerGone` equivalent),
  killing the orphan class (LF-2) without a heartbeat protocol.
- **Con:** **a syscall per event.** Under a fork/probe storm that is millions of
  `mq_send`s — precisely the per-record syscall churn the shared-memory ring was
  introduced to _avoid_ (the file path's syscall-per-record cost was a named
  motivation). Also: `mq` depth/size caps are sysctl-bounded; datagram sockets
  need framing; `SCM_RIGHTS` is not needed but message-boundary handling is.
- This con is only fatal **at event volume.** If the set-accumulation channel
  dedups at the source (Candidate C), the surviving volume is distinct-deps, not
  events, and a syscall-per-_distinct-dep_ is cheap. B is most attractive for the
  _small ordered_ channel (§2), where volume is low and native ordering + native
  backpressure are exactly what is wanted.

### Candidate C — new `nim-shm-gset`: an append-only shared-memory set

Model the channel as what the data actually is (§2): a **set**. Formally a
**grow-only set (G-Set)** — a state-based CRDT whose state is a bounded
join-semilattice and whose merge is **union**: insert is idempotent, nothing is
ever deleted, merge is order-independent. That algebra is what makes the sharded
design below correct regardless of write order, writer, or duplication. It is a
**new standalone library, `nim-shm-gset`** (`metacraft-labs/nim-shm-gset`, sibling
to `nim-shm-queue`).

**Pure membership (chosen).** The element is the full observation tuple
(`path`, `obsKind`, `flags`, `result`); the only shared-memory operation is an
**idempotent slot-claim**: write the element's arena record in full, then publish
it with one release CAS of an empty slot to the record's offset; a live slot whose
record matches the element byte for byte ⇒ done. A slot is either empty or points at
a fully written record, so no producer can find a claimed slot whose element is not
yet visible. There is **no per-element mutable value and no atomic value
read-modify-write**, so the lost-update race class simply does not exist. Any
reduction (deriving that a path was read _and_ written from two membership
elements) is done in the single-threaded final merge, where there is no
concurrency. (There is no read-tail pending/committed netting to do — LF-7 removes
buffering, so the markers are never emitted.) (The
G-Map alternative — key by `path`, carry a joinable value — dedups harder but
reintroduces the concurrent value RMW; not worth it unless the element count
proves a problem.)

- **Idempotent inserts eliminate the backpressure problem at the source.**
  Re-observing a key is a no-op — the set is bounded by _distinct_ dependencies
  (thousands), not _events_ (millions). The thousandth `stat` of the same header
  is one CAS that finds the key present and returns; the probe storm collapses.
- **No consumer drain loop.** The consumer does not race the producers; it
  snapshots at edge end (or reads live for progress). No poll, no busy-wait on
  either side — the cleanest answer to the two-sided busy-wait critique.
- **Append-only ⇒ tractable lock-free design.** No deletion ⇒ no tombstones: CAS
  an empty slot to a fully written record (linear probe on collision); a matching
  record is a duplicate. That is the only concurrent operation.

**Growth by sharding, not migration.** "Full" must never mean drop (LF-1). Instead
of the concurrent-resize hazard (lost value-joins during the copy, per-slot
sealing, robust-mutex recovery), the set **shards**: when the newest shard crosses
a load threshold (~0.5), a producer atomically links a **new, larger shard**
(growth factor 4–8) onto a chain and inserts continue there. Producers that have
not noticed keep writing older shards — harmless, because there is no migration to
race and the reader unions all shards. This _defers_ the merge work to a single
place instead of doing it eagerly under contention, and keeps pure append-only
lock-freedom.

- **Saturation is signalled outside the set.** When an element cannot be
  published (growth fails, the newest shard will not map, or a no-grow insert finds
  shard0 full), the producer bumps the growth-failure counter in shard0's header.
  The bump allocates nothing and is async-signal-safe, so it works in exactly the
  condition that stopped the insert. The consumer reads the counter after the
  union, independently of enumerating the set, and a non-zero count makes the edge
  `mcIncomplete`.

- **An element the consumer cannot decode is a loss.** It is damaged, or it holds a
  record kind of a newer shim. The consumer counts such elements, and a non-zero
  count makes the edge `mcIncomplete`.

- **Loose shards, tight tally.** Shards run at low load factor (short probes; and
  the sum of shard capacities exceeds the true distinct-key count, so the final
  table is guaranteed room). The parent's final merge is **single-threaded** —
  no CAS, no atomics — so it packs at a **high load factor (~0.9)** and only needs
  to be ≥ distinct keys (grow it trivially if short). All concurrency slack lives
  in the shards; the source-of-truth table sheds it.
- **Control block in the first shard.** No separate anchor segment: the first
  shard is the well-known `REPRO_MONITOR_DEP_SHM` name, is never migrated/replaced
  (only appended past), and its header is the stable anchor — chain head,
  generation/shard count, consumer-liveness token, reaper metadata. Producers
  resolve the live shard through it; the parent walks the chain.
- **Publish-before-write.** Link a new shard into the chain (release-ordered)
  _before_ any insert lands in it, so a producer that dies right after allocating
  cannot strand data the reader can't discover.

**Cross-OS lifetime — file-backed on all three OSes.** Named shared-memory
lifetime is _not_ uniform: POSIX `shm_open`/file-backed mmap persists until
`shm_unlink`/delete independent of mapping count, but a **Windows page-file-backed
section** (`CreateFileMapping(INVALID_HANDLE_VALUE,…)`) is **handle-refcounted** —
the last handle closing destroys it, so all producers dying would lose the data
before the parent maps it. The set is therefore **file-backed** (one file per
shard in a parent-owned dir; POSIX `mmap(MAP_SHARED)`; Windows `CreateFileMapping`
over a real `CreateFile` handle). Then "persists" == "the file exists" everywhere,
decoupled from mapping count, surviving producer death and `exec`; it also dodges
macOS's 31-char `shm_open` name limit and Windows' namespace privileges, and
matches io-mon's existing treatment of `REPRO_MONITOR_DEP_SHM` as a _path_. Notes:
prefer a **tmpfs** dir on Linux (`/dev/shm`) to avoid writeback;
`FILE_ATTRIBUTE_TEMPORARY` on Windows; open with `FILE_SHARE_DELETE` so the reaper
can unlink a mapped file.

**Reaper (cross-restart GC).** LF-2 stops a _live_ orphan; the reaper cleans up
after the _consumer_ (the reprobuild daemon) crashing and leaving shard files
behind. `reapStaleSegments(dir, appId)` — called by the daemon on startup and
periodically — reaps a run's shards (named `{appId}~{runId}.{creatorBootId}.{ownerPid}.shardN`)
when `creatorBootId != currentBootId` (survived a reboot) or the owner pid is dead
on the current boot; live-owner runs are left alone; an `flock` guards a starting
run. The reaper is SCOPED to its `appId`: segments tagged with any other appId
are ignored entirely (never reaped, never even liveness-checked), so one
application cannot reap another's segments when they share a directory and
cross-app pid reuse can no longer misfire. This is the existing boot-guarded
staleness lifted to directory scope, then narrowed to per-app scope.

The per-capture scratch DIRECTORIES (the fragment directory, the macOS
sandbox-tools directory, the CLI's depfile root) follow the same owner-pid rule,
from `io_mon/scratch_reclaim`, called at every `startMonitor` and rate-limited by
a stamp file. Their names (`<prefix>-<pid>-<unix>-<ns>-<nonce>`) carry no boot
id, so the creation time stands in for it: a directory is reclaimed when its
creator pid is not running, or is running but started after the directory was
created (a reused pid, which also covers a reboot). Doubtful cases are kept. A
host that is terminated rather than killed does not need the reaper: it forwards
the signal to its tree and releases before dying (`io_mon/host_termination`).

**The monitor's own transport is not evidence.** A record that names a path
inside the active run's fragment directory is never written
(`writer.recordNamesTransport`). Everything there (the per-process fragments, a
nested host's published evidence, the blessing pin, the tree ledger) belongs to
the monitor, not to the action. A host nested inside a monitored tree publishes
its evidence into the enclosing run's fragment directory through stdio, one
`write` per buffer; before this rule the enclosing shim recorded each of those
writes as the nested process's output, a channel that grew with the nested
capture itself (75,636 write records in one measured macOS capture). On Windows
the match treats `\` and `/` alike, ignores ASCII case and a `\\?\` or `\??\`
prefix, because a nested host opens its fragments by the extended-length form.

**Open questions for the transport choice:** (1) **variable-length keys** — a shared append-only
**intern arena** (buckets store an offset) vs fixed `PATH_MAX` buckets;
(2) **membership sufficiency** — confirm every record class is derivable from set
membership at the single-threaded final merge, needing no arrival order.
Process-tree edges and IPC peers are plainly sets under their own keys. The
file-era read-tail **pending/committed netting** does **not** carry over: LF-7
removes shim buffering, so there is no un-flushed read tail and the markers are
never emitted — nothing to net. That leaves no record class needing arrival order,
so the Candidate-B side channel (§1.1) is not built; the current analysis confirms
it.

**Concurrency verification.** This is a lock-free, **multi-process**, weak-memory,
crash-exposed structure; functional tests pass for months while a missing fence
waits to fault on ARM64. The verification plan requires: a **TLA+** protocol
model + **stateless model checking** (GenMC/CDSChecker) of the _shipped_ C11
atomics core on a tiny forced-collision table + **litmus tests** (herd7) for
every release→acquire pair;
**position-independence** (map at different bases in producer vs consumer, offsets
only — no absolute pointer may live in shared memory); structure-specific
adversarial interleavings (slot-claim race, torn key, the intern arena as its own
lock-free structure, sharding double-grow with **no leaked shard file**, reaper
races) via deterministic schedule hooks _and_ stress; **real multi-process
(fork+exec)** SIGKILL fault injection at every publish point; the **LF-7
publish-before-return** shim test; a `final == union(intended)` oracle + a
multi-hour `rr`-chaos **soak**; a **real-build completeness oracle** (ninja-cmake /
cargo validated against the toolchain's own dep data + `strace` — the under-capture
/ cardinal-sin gate); TSAN (thread harness only — it does not cross
processes) + ASan/UBSan + DRD. **Mandatory on x86 AND ARM64.**

### Comparison and leaning

|                   | A: SHM ring + backpressure        | B: OS-primitive MPSC queue | C: `nim-shm-gset` (sharded append-only set) |
| ----------------- | --------------------------------- | -------------------------- | ------------------------------------------- |
| Backpressure      | hand-rolled, busy-wait both sides | native (kernel blocks)     | moot (idempotent inserts)                   |
| Cost per event    | zero-syscall push                 | **one syscall per event**  | one CAS; dup = one CAS, no growth           |
| Volume handled    | every event                       | every event                | **distinct deps only**                      |
| Ordering          | preserved                         | preserved                  | irrelevant (set; final merge canonicalizes) |
| Consumer          | continuous drain (poll)           | blocking `recv`            | snapshot + merge at end (no loop)           |
| Growth / full     | must not drop (block)             | kernel-bounded             | shard + link (never drop)                   |
| Liveness / orphan | heartbeat + `prConsumerGone`      | native (`EPIPE`)           | consumer-owned; reaper for cross-restart    |
| Complexity        | ring + grafted blocking           | lowest                     | set + shards + intern arena                 |

**Decision:** Candidate **C**, the sharded `nim-shm-gset`, carries the
file-dependency **set**: dedup at the source dissolves the backpressure and
volume problems that A must solve with blocking. A Candidate-B ordered side
channel is needed only for a folded field that is not a semilattice join. The
loss-freedom requirements (§1) and the no-file / no-orphan-spill rules (§4) do
not depend on the transport, and the interface (§6) keeps it swappable.

---

## 4. No fallback file

**The `.iomon-frag` per-process file spill is removed as a producer path**
wherever a set is provided (§4.2 lists the Linux paths that provide none). Its
two historical jobs are both subsumed:

- _Durability across producer death_ → provided by consumer-owned ring memory
  (§2).
- _Overflow capture_ → provided by lossless backpressure (§3.1) and jumbo
  framing (§3.2).

What remains on disk is only the **canonical final depfile** the consumer writes
after draining — that is output, not a per-producer spill.

A producer **told to use a set that it cannot attach** (`dpsUnavailable`: a
`REPRO_MONITOR_DEP_SHM` that names a set which cannot be mapped, or a set whose
consumer is gone) treats it as a **hard error, not a reason to write a file**:

> **LF-2 (no orphan spill).** If a producer finds no ring to attach, it was not
> launched under a real io-mon consumer. There is therefore no one to read
> anything it produces. It MUST NOT create a spill file; it fails fast (and, if
> monitoring was required for the edge, the edge is `mcIncomplete`, and a
> consumer that requires complete monitoring refuses to cache or publish it).

### 4.1 The incident this closes

A long-lived `repro-full daemon serve --dev` was left as an **orphaned monitored
descendant**: its monitor's root command had exited, the grace period lapsed, and
`fs_snoop` removed the fragment directory — but the descendant kept running and
kept appending to its now-_unlinked_ `.iomon-frag` fd. With no consumer draining
it, that single fragment grew to **~61 GiB** and filled the root tmpfs. This is
exactly the `dpsUnavailable`/orphan class: a producer on the file fallback with
no consumer. LF-2 makes it structurally impossible — there is no file to grow.

The interim `FragmentMaxBytesDefault` byte-cap leak-guard added to `writer.nim`
(cap the fragment, write a `fragment-byte-cap-reached` loss marker, close the fd)
is a **stopgap for platforms still on the file path** (§5). On Linux it still
guards the file paths §4.2 lists, and goes when they do.

### 4.2 Where Linux still writes fragments

On Linux the shim chooses its transport from one variable. When
`REPRO_MONITOR_DEP_SHM` names a set, every record goes into it and nothing goes
to a file (LF-2 above). When the variable is **absent**, the shim writes
`.iomon-frag` files into `REPRO_MONITOR_FRAGMENT_DIR`, the same file transport
macOS and Windows use. Three Linux paths reach it:

- **`REPRO_MONITOR_DEP_SHM_DISABLE`.** `runMonitored` hosts no set and the
  launcher's own loss markers go to the fragment directory too. This is the
  pure-file baseline that LF-6 (§7) is measured against, and the tests that
  grade the file writer use it.
- **A host that provides no set.** A host other than `runMonitored` that sets
  `REPRO_MONITOR_FRAGMENT_DIR` and no `REPRO_MONITOR_DEP_SHM` gets the file
  transport, and reads its fragments with `mergeFragments`.
- **A set the host could not create.** When `runMonitored` fails to create
  its set, it names none, and the run takes the file transport as it would
  under `REPRO_MONITOR_DEP_SHM_DISABLE`.

None is an orphan spill: on each, the host that named the fragment directory
is the consumer that reads it. Nor is any a per-record fallback: the choice is
made once, when the producer starts, and a record on the set route never moves
to a file.

A host that hosts no set must therefore make sure its child does not see
someone else's. `runMonitored` removes `REPRO_MONITOR_DEP_SHM` from the child's
environment whenever it hosts no set of its own, whether the value was
inherited from an enclosing monitor or passed in `FsSnoopRequest.env`.
Otherwise the inner run's shims would publish into the enclosing run's set, the
inner run would read an empty fragment directory, and the enclosing run would
gain records of a process tree that is not its own.

### 4.3 A fragment that cannot be written

A producer on the file transport can fail to write: its thread has no
descriptor left to open its fragment, the disk is full, or the program made the
directory read-only. The shims swallow every writer error, because a monitor
must not break the program it observes, so LF-1 is met inside the writer
(`noteDroppedRecord`, `src/io_mon/writer.nim`) before the error is raised:

1. The writer counts the drop in the run's budget page, which the process
   mapped at shim init (Linux) or with its first fragment, or inherited across
   `fork`. When the page of this fragment directory is mapped, the report is a
   load, a compare and an atomic add: no descriptor and no system call of its
   own (the error the writer then raises allocates, as any raise does), so a
   program under a strict seccomp filter is not killed for a call it never
   made. A non-zero count is an event loss.
2. A process that has not mapped the page tries to map it now. Failing that,
   a Linux process creates an empty file,
   `repro-monitor-<pid>-r<run hash>-dropped-record-loss.iomon-frag`, with
   `mknodat`, which opens nothing. The merge reads the file's existence as an
   event loss. The run hash makes a file left in a reused directory count for
   its own run only. Both steps make system calls, so neither is taken once a
   seccomp filter may be active in the process: the Linux shim reads the
   `Seccomp` field of `/proc/thread-self/status` at init, and notes every
   `prctl(PR_SET_SECCOMP)` and `seccomp(2)` install it sees (a filter can
   kill the program for a call it does not expect).

Neither is kept in memory for a later report, so the loss holds for a process
that then ends in `_exit`, `exit_group` or a kill.

**Which installs the shim sees.** An install is noted before its call on
every route the Linux shim intercepts: its `prctl` interposer; `syscall(2)`,
whether the shim's own interposer runs it or, on x86-64 and ARM32, the
replacement the shim patches into libc's `syscall` body (which notes first,
before anything else it does, also in a process the shim does not record);
and a system-call instruction the shim trapped and replays. A raw call the
shim hears of only afterwards is noted then.

**A provisional mark.** The note before the call marks the install as
pending, and a pending install closes the report routes as a filter does.
After the call the mark is settled: a call that succeeded marks the process
for good (a filter is never removed), and one that failed withdraws its
pending mark and leaves nothing. A `SECCOMP_FILTER_FLAG_TSYNC` install that
fails because another thread cannot be synchronised returns that thread's
id, which is not an error code, and is taken for a filter: that costs only
a report route. libseccomp probes the kernel with calls that
are meant to fail (no program, an unknown flag), and those do not close the
routes.

**The install handshake.** On Linux the calls of step 2, and the page mapping
of a later fragment open, are bracketed: the writer counts them in flight,
and an install marks itself pending and then waits for the calls in flight
to end. Both sides store, then load the other side's word, sequentially
consistent, so either the writer sees the pending install and makes no call,
or the install waits for it. Another thread's `SECCOMP_FILTER_FLAG_TSYNC`
install therefore cannot land between a check and its call. The writer also
checks, before each call of a report, that no filter was installed since the
report began. The wait does not count the waiting thread's own report calls
(a signal handler that installs a filter on a thread in the middle of a
report would otherwise wait for itself); it spins briefly without a system
call, then polls every 50 µs, bounded at two seconds and at as many polls
(a clock that cannot be read neither ends the wait early nor makes it
endless), past which the install goes ahead. A report in progress then stops before its next call
until that install is settled. Once a filter is in place an install does
not wait at all: every report since is refused, and the wait's own calls
would run under that filter. A fork child with its own
address space starts with no calls in flight, on every fork route (`fork`,
`_Fork`, a fork-like `clone`, `syscall(SYS_fork)`), and takes an install
another thread had pending at the fork for a filter.

**One state per process.** Two shim images can be loaded at once (an inner
monitor's and an outer one's). Each image keeps its marks and counts in a
state of its own, which only it changes, and every decision reads them across
all images loaded into the process's global scope: each image exports its
state and, in its constructor, enters it in a list held by the first
definition the dynamic linker finds there. So an install one image sees
closes the other's report routes, and waits for its calls. Nothing is copied
from one state to another when an image joins, so no count can be lost or
end off by one, and calls an image had in flight before it joined are waited
for from then on. Because the images then read each other's state for the
life of the process, neither may be unloaded. An image linked `-z nodelete` never
is, and every shim whose linker supports `-z initfirst` is linked so. For any
other image (a shim linked by `zig cc`), the joining image first pins itself and
the root (`RTLD_NOLOAD | RTLD_NODELETE`), so a `dlclose` of either never unmaps a
state another image reads; an image that cannot pin both does not join. A pinned
image's destructors therefore run at process exit, not at its `dlclose`. The pin
can name the image only by its file path, which the loader resolves in the
caller's namespace: from a copy of the root's own file opened with `dlmopen`, the
root's path names that copy itself. So a pin holds only when the handle it gets is
the image's own link map, and a `dlmopen` copy of such a root's file stays on its
own. The bracket depth that the wait subtracts is per image. In
a fork child, the first image to run clears every image's counts.

**Where the page lives.** On macOS and Windows it is `capture-budget` in the
fragment directory. On Linux it is on tmpfs, under a name no other user can
guess: `/dev/shm/repro-monitor-budget-<euid>-<16 hex digits>`, the digits a
SipHash-2-4 of the host's pid, the time and a counter, keyed with the 16
random bytes the kernel gives every process (`AT_RANDOM`, read with
`getauxval`, so no `getrandom` call is made and the host's own capture
records no entropy read; a process given no `AT_RANDOM` has no key, and
makes no page rather than a name anyone could compute). `/dev/shm` is
writable by every user, and a name
derived from the fragment directory alone could be created first by another
user, leaving the run without a page. The host creates the page with
`O_EXCL`, tries a fresh name when one is taken (16 at most), and never
removes an entry it did not make. When every name is taken it makes no page
and grades the run incomplete, saying why (`CaptureBudgetPageDeniedDetail`).
When it makes no page for another reason (`/dev/shm` is not tmpfs, is full,
or refused the file, or there was no key) the run's evidence records a
capability gap saying so
(`CaptureBudgetPageUnavailableDetail`).

The host writes the page whole, closes it, and only then publishes its name in
the fragment directory: `capture-budget-page`, written under a temporary name
and renamed into place. A producer finds the page by that file, which travels
with the fragment directory every producer is already given, so nothing else
has to reach it (an environment variable can be scrubbed on the way). A
producer reads that file without following a link and only if it is a regular
file, and takes a name only of the exact form above with its own euid; it then
maps the page only if it is a regular file with one link, owned by its euid,
at least a page long, and on tmpfs (`fstatfs`). A page whose name is not yet
published is one the host has not finished writing, so a producer never maps
a partly written page.

A producer writes the page through a shared mapping, and on a copy-on-write
file system (btrfs, ZFS) writing a mapped page can need new space; on a full
disk that fault is SIGBUS in the program, in the very case the page reports.
The host writes every byte of the tmpfs page before the tree starts, so a
later write fault needs no space, even when `/dev/shm` fills afterwards. A
host that made a page grades a run whose page is gone or malformed at the
merge incomplete. Without a page the run has no byte budget on that transport
and drops go to step 2. The host unmaps its own mapping of the page (it maps
it when it writes a record there itself) and removes the page, then the name
file, when it releases the run, and a later host's scratch reclaim removes the
page of a run whose host was killed: the one that run's name file names. The
command could have rewritten that file to name another page of its own uid,
which it could have removed itself.

**Calls on the normal path.** On Linux the shim's init makes one `openat`,
`read` and `close` of `/proc/thread-self/status`, then maps the page: an
`openat`, `fstat`, `read` and `close` of the name file, then an `open` of the
page, `fstat`, `geteuid`, `fstatfs`, a shared writable `mmap` and `close`,
before the program's code runs; on the shared-memory transport the shim makes
none of them. Elsewhere the page is mapped at the first fragment open,
relative to the pinned directory. A process that has no page mapped tries
again at each thread's first fragment open (on Linux not once a filter was
installed since the image started) and at each report. A report itself makes
no call while the page is mapped.

**Limits.** In these cases a drop is not reported, the run can read
complete, or the program can be harmed:

- a Linux process with no page mapped in which a seccomp filter may be
  active, or in which the shim could not read `/proc/thread-self/status` at
  init, or did not (its `REPRO_MONITOR_DEP_SHM` names a set it then fails to
  use, so it writes fragments without having probed).
  Where every process starts under a filter (a container's default profile,
  systemd's `SystemCallFilter=`, Nix's build sandbox, a sandbox's
  user-notification filter), step 2 is closed for every process, and only the
  page counts a drop;
- a filter set before the exec that started the program, which kills one of
  the page mapping's calls that the shim's own init does not also make
  (`geteuid`, `fstatfs`, which the shim's init makes only on some file
  systems, a shared writable `mmap`): the program is killed at shim init.
  A filter that kills `openat`, `fstat`, `read` or `close` kills it there
  already, without the page;
- a filter installed by a raw system-call instruction the shim does not
  intercept, or by a `prctl` call that does not reach the shim's interposer
  (from statically linked code, or through a libc-internal entry), which the
  shim does not see; an install that outlasted the handshake's bounded wait
  (the report then stops before its next call, but a call already made
  cannot be recalled); and an install made from a signal handler that runs
  on a reporting thread between the report's check before a call and that
  call (the handler's install does not wait for its own thread). Such a
  process can still be killed by step 2. An install past the bound is
  counted, but the count is not in the run's evidence;
- a shim image loaded outside the global scope (`dlopen` with
  `RTLD_LOCAL` before any image in the global scope), one built before the
  shared state, one that could not pin itself or the root, or one past the
  fifteenth, keeps a state of its own and does not see the other image's
  installs; and an install made from a signal handler, through one image, on
  a thread that is in the middle of another image's report, waits out the
  bound;
- a signal handler that leaves an install's wait with `siglongjmp` leaves its
  pending mark set: every later report of the process is refused, and that
  is not in the run's evidence either;
- a `vfork` or `CLONE_VM` child that installs a filter: it shares its
  parent's marks, so its install marks the parent too (whose reports are
  then refused), and one killed between its note and its call leaves the
  parent's pending mark set;
- a fork child whose pid equals the pid an ancestor recorded when it, as a
  fork child, cleared the counts (pid 1 of a nested pid namespace, whose
  parent was pid 1 of its own): the child does not clear the counts it
  inherited, so its installs wait out the bound, and an install another
  thread had pending keeps its reports refused. Both fail closed;
- a Linux run with no page: `/dev/shm` is not tmpfs or is full, another local
  user took every name tried, or a producer runs as another uid than the
  host. A producer that sees another `/dev/shm` than its host (a child
  started in a mount namespace with a fresh `/dev`: bubblewrap, a container,
  systemd's `PrivateDevices=`) has no page either, though it sees the
  fragment directory;
- a process with no page and a directory that takes no new file;
- on macOS and Windows, a process that could never map the page, because
  step 2 is Linux only;
- a monitored program that rewrites its page's counts or deletes its marker
  files, which it can, as it can rewrite its own fragments (one that rewrites
  the page's name file is seen: the host reads and removes the page it made,
  whatever the file says, and grades a changed file as a loss); and one that
  truncates the page, which it can as the page's owner, after which a
  producer's next write to it is SIGBUS.

A page outlives its run until reboot when its host was killed and its scratch
directory is gone before the next reclaim. A process that survived an earlier
run in a reused fragment directory, and maps the page late, counts in the new
run's page; that makes the new run incomplete, never complete.

A host other than `runMonitored` must call `createCaptureBudget` on the
directory before it starts the tree, and `releaseCaptureBudget` and
`removeCaptureBudget` (before it removes the directory) after it reads the
page, or step 1 does not exist.

`tests/linux/test_io_mon_linux_dropped_record_is_a_loss.nim` drives both steps
with real limits, a filter set before exec (with and without a page, and in an
image that can open no fragment at all), filters installed with `prctl` and
with `syscall(SYS_seccomp)`, installs that fail (which leave the report
open), and `/dev/shm` filled after the page was made; its race cases park a
report or an install at a test-only futex (`-d:ioMonReportCallsRaceTest`,
never in a shipped build) and check that an install on each route the shim
notes (libc's patched `syscall`, the shim's own `syscall(2)`, `prctl` and an
inline instruction) waits for the report, that a report made while an
install is pending makes no call, that a fork child on each route finds no
call in flight, that two shim images each see the install the other has
pending, and that a `dlclose` of a joined image or of a `dlopen`ed root
leaves the remaining image's install and report unharmed. The cases that need step 2 skip when
the test itself runs under a filter.
`tests/linux/test_io_mon_linux_capture_budget_page.nim` covers the page's
name, its publication and every check a producer makes before it maps it.
`tests/portable/test_io_mon_dropped_record_loss.nim` pins the merge's half.

---

## 5. Per-OS producer arms

Loss-freedom is delivered per platform; the file path is only retired on a
platform once that platform's set producer exists.

| Platform    | Producer mechanism                                        | Set producer                                   | File fallback                                 |
| ----------- | --------------------------------------------------------- | ---------------------------------------------- | --------------------------------------------- |
| **Linux**   | `LD_PRELOAD` shim + raw-syscall substrate                 | present (attaches via `REPRO_MONITOR_DEP_SHM`) | **removed** from the set route; §4.2          |
| **macOS**   | interpose + `mach_vm_remap` body-patch / EndpointSecurity | not yet                                        | retained until the macOS set producer lands   |
| **Windows** | injected hooks (`CreateRemoteThread` + `LoadLibraryW`)    | not yet                                        | retained until the Windows set producer lands |

Under a host that provides a set, the Linux producer publishes into the set and
writes no `.iomon-frag`, and the launcher's own loss markers go into the same
set. The file writer remains reachable on Linux only where no set is provided
at all: the LF-6 baseline, a host without a set, and a set the host could not
create (§4.2). The table is updated
as each producer arm lands.

---

## 6. The parent-host library (don't re-implement the protocol)

A parent that wants io-mon's guarantees must not hand-roll the ring lifecycle
(create segment → set `REPRO_MONITOR_DEP_SHM` → spawn → drain → finalize). A
hand-rolled host that forgets a step is exactly how a producer ends up with no
consumer (LF-2). io-mon therefore exposes the host orchestration as a **public
library API**, not only a CLI:

- **Producer side** is already a drop-in: the shim is built `--app:lib` and the
  parent reimplements nothing; it sets env and launches.
- **Protocol** is one shared library (`nim-shm-gset`), with io-mon's record
  codec in `src/io_mon/shm/dep_queue.nim` — the wire format is not duplicated
  per repo.
- **Consumer/host side** is now exported (Linux x86-64).
  The batch host API is public in `fs_snoop.nim` and re-exported from `io_mon`:

  ```nim
  proc runMonitored*(req: FsSnoopRequest): MonitorResult   ## owns set lifecycle
  type MonitorResult* = object
    exitCode*: int
    depFilePath*: string
    depFile*: MonitorDepFile     ## .records, .completeness, …
  ```

  `runMonitored` owns the entire lifecycle — on Linux it **creates** the
  consumer-owned `nim-shm-gset` (via `transport.startHost`, appId defaulting to
  `"io-mon"` or `REPRO_MONITOR_APP_ID`), **exports** `REPRO_MONITOR_DEP_SHM` +
  `REPRO_MONITOR_APP_ID`, **spawns** the tree, **snapshots** the deduped set,
  **writes** the canonical depfile (with the spawned root pid as the R1
  root-guard), and on **finish** calls `markConsumerGone` + detach. The CLI
  `runFsSnoopCli` (`io_mon/cli`) is now a thin wrapper over it (`runMonitored(req).exitCode`) —
  no duplicated lifecycle. Because the consumer structure is created, named, and
  torn down inside this proc, **LF-2** (no orphan spill: a producer never runs
  without a consumer) and **LF-4** (consumer liveness) hold _by construction_
  for any well-formed parent: "the set was never set up" is structurally
  impossible. See `io-mon/docs/usage.md` → _The public host API_ for the caller
  contract, and `tests/linux/test_io_mon_public_host_api.nim` for the end-to-end
  proof (public-surface-only: `mcComplete`, inputs captured, no `.iomon-frag`
  spill).

  `FsSnoopRequest` also carries a per-call `env` and `cwd`. On **all
  three** arms the injection variables travel through the spawn and
  `runMonitored` mutates nothing process-global, so N monitors can run
  concurrently in one host process without clobbering each other's `LD_PRELOAD`
  / `REPRO_MONITOR_*`. Windows was the last arm to get there:
  `stackable_hooks.runWithMonitorShim` now takes an `env` (a non-nil table being
  the child's _complete_ environment, encoded into an explicit `CreateProcessW`
  environment block), so its four injection variables no longer need a
  scope-restored `putEnv`. One `childEnv` helper composes the child environment
  for every arm, so there is a single layering rule (host env, then
  `request.env`, then io-mon's injection, injection winning) rather than three
  that can drift.

  The **decomposed** form has landed: `startMonitor` → `pollMonitor` →
  `finishMonitor`, so a caller can own the wait and interleave N monitors in one
  poll loop — the shape the build engine's scheduler needs. `runMonitored` is
  now literally `finishMonitor(startMonitor(req))`, so there is still exactly
  one implementation of the lifecycle.

  Moving ownership of the wait out is precisely what makes an LF-2 orphan
  reachable again, so the guarantee moved into the TYPE rather than into a rule
  callers are asked to follow. `MonitorHandle` cannot be copied (`=copy` is
  `{.error.}`, propagating through `seq`s, arrays and wrapping objects, so "the
  other copy will finish it" is not an argument that can be made), and dropping
  one runs `=destroy`, which **reaps the monitored root before releasing the
  consumer** — on every path out of the owning scope, including an unwinding
  exception. The ordering that produced §4.1's incident (release the consumer
  and delete the fragment directory while a producer is still publishing into
  it) is therefore not reachable by forgetting anything: a dropped handle costs
  the caller the wait and the evidence, never an orphan. The wait/release
  ordering has ONE implementation (`endMonitor`), shared by `finishMonitor` and
  the destructor, so the two cannot drift.

  Pinned by `tests/linux/test_io_mon_decomposed_host_api.nim` (a handle dropped
  over a demonstrably-live producer, three monitors interleaved in one poll
  loop, and `runMonitored`'s delegation asserted both at runtime and at source
  level) and `tests/portable/test_io_mon_monitor_handle_exclusivity.nim` (the
  real compiler refusing every copy of a handle, with positive controls).

  **The §4.1 descendant guard is unskippable from outside.** The
  detector (`liveInjectedDescendants`) and its grace wait
  (`waitForLinuxInjectedDescendants`) are private, and stay private: exporting
  them would hand a host a proc it can forget to call, which reproduces the
  false-`mcComplete` hazard one level up instead of closing it. Instead the
  guard is the FIRST act of `collectMonitorEvidence` — the single funnel every
  `MonitorResult`'s evidence is produced by — and that funnel refuses to merge
  for a monitor the guard has not marked, so a bypass surfaces as a loud raise
  rather than a quiet false `mcComplete`. With `startMonitor` the only spawn
  site and `finishMonitor` the only producer of a `MonitorResult`, "a host that
  owns its own spawn" is not a configuration the public surface can reach, and a
  decomposed host grades a detached descendant exactly as `runMonitored` does.
  Order is load-bearing on Linux and is held by the same proc: the guard
  publishes its `mrEventLoss` INTO the consumer-owned set, which is snapshotted
  once, so a settle that ran after the snapshot would publish a marker nothing
  ever reads. Pinned by
  `tests/linux/test_io_mon_external_host_descendant_guard.nim` — a real
  detached descendant held alive across a real grace window, graded by both
  launch paths, with a quiescing control; the structural claim asserted against
  the source; and LF-4's `markConsumerGone` pinned by a real producer whose
  late `emit` must answer `emConsumerGone`.

**Windows: a Job Object guard, in the same funnel.** Windows proves the same
property with a kernel primitive instead of a scan. The launcher assigns the
root, still suspended, to a fresh job that refuses breakaway, and the guard
waits for the job's `ActiveProcesses` to reach zero. The job is created at the
module's only Windows spawn site and waited on inside
`settleMonitorDescendants`, so the unskippable-guard argument above holds unchanged: no
exported proc creates, assigns, polls or skips it. Its contract (knobs, the
named-survivor loss, the failure diagnostics, what it does not cover) is
normative in `docs/usage.md`, "The Windows tree-lifetime guard (normative)".

**macOS: a kernel census, in the same funnel.** macOS has no Job Object and no
subreaper, so it proves the property the way Linux does, by scanning, with one
rule Linux lacks, plus a second source of evidence. After the root is reaped,
the guard takes a single `sysctl(KERN_PROC_ALL)` snapshot, skips processes that
started before the root (by the kernel's monotonic start time, so a wall-clock
step cannot hide a descendant), and reads each remaining process's live
argument/environment area (`KERN_PROCARGS2`) for this run's needles. A sweep
counts only if it finds no carrier AND no young process it could not classify.
A young process that vanished between the snapshot and its read counts as
unclassified, because it may have forked after the snapshot, so a clean sweep
proves that no carrier was alive at the snapshot instant.

That area is the process's own memory, and a process can overwrite its needles
in place (setproctitle-style; PostgreSQL does it on Darwin), after which the
census cannot tell it from an unrelated process. So the same snapshot is also
checked against the run's **tree ledger** (`src/io_mon/tree_ledger.nim`): one
file per process the shim saw come into existence, named by (pid, kernel start
time), written synchronously before the creating call or shim init returns to
the program, and not gated by the event interest. A live ledger process is a
live descendant whatever its memory says. The `mrProcessStart` /
`mrProcessSpawn` records carry the same identities but cannot serve: they are
batched until the producer flushes, which a quiet live process never does. Which mechanism catches which descendant,
and the one residual case (a raw-syscall fork whose child also overwrites its
area), is argued in the header of `src/io_mon/macos_tree_guard.nim`. Linux's
`/proc/<pid>/environ` scan reads live memory too, so the Linux guard checks the
same ledger (`waitForLinuxInjectedDescendants`; the Linux writers are listed in
the header of `src/io_mon/tree_ledger.nim`).

The census and the ledger check run inside `settleMonitorDescendants`, so the
unskippable-guard argument above holds unchanged. While SIP is on, platform (SIP) binaries
hide their environment from it. They are covered by the unmonitored-subtree
accounting instead, whose creating record survives a creator SIGKILLed right
after the spawn (a pinned case). Its
contract (knobs, the named-survivor loss, the failure diagnostics, what it does
not cover) is normative in `docs/usage.md`, "The macOS tree-lifetime guard
(normative)". The retired blanket marker
(`detached-descendant quiescence cannot be established: macos backend has no
complete tree-lifetime guard`) is no longer published.

A DROPPED handle deliberately does NOT run the guard: it is an evidence step
and a dropped handle publishes no edge for a loss marker to downgrade. That
asymmetry is asserted, not just documented (the census's `settled` counter).

**And the two launch paths are now measured against each other.** That
the guard is unskippable says the decomposed host CANNOT miss it; it does not
by itself say the two paths agree about everything else. The comparison renders every
field of both edges — records, completeness, loss markers, backend
diagnostics — and compares them byte for byte for the same action, including
the detached-descendant case
(`tests/linux/test_io_mon_evidence_identical_across_launch_paths.nim`). Only
kernel-allocated identifiers that cannot be equal are normalised (pids, the
per-call run id, a `localfd:` inode), each through a bijection, and the file
perturbs the real evidence to prove the comparison still sees a dropped
record, a flipped verdict, a changed path or two processes collapsed into one.

Three seams make that agreement a property to hold rather than a formality.
`waitForMonitorRoot`'s `if h.exited: return` is the ONE code-level place the
paths differ, so state added after it runs on the batch path only. The root's
exit status now has a SINGLE writer (`recordRootExit`), reached by both paths,
so they cannot disagree about it. And the grace window opens when
`finishMonitor` runs, which a polled host chooses — a descendant that dies in
that interval is graded differently by the two paths with nothing wrong, which
is inherent to owning the wait and is documented for callers in
`docs/usage.md` rather than papered over.

---

## 7. Invariants checklist (for reviewers)

These are the loss-freedom invariants that code, tests and the other documents
in this repository cite as `LF-<n>`. This list is where each number is defined;
a new citation of a number not listed here is a defect.

- **LF-1 (loss-freedom)** every event reaches the consumer or becomes an
  `mcIncomplete` marker; no silent drop, no write-only spill (§1).
- **LF-2 (no orphan spill)** unattached ring ⇒ hard fail, never a spill file
  (§4).
- **Transport** is the `nim-shm-gset` set (§3); §1/§4 hold on it.
- **LF-3 (consumer-owned durability)** the set lives in memory the consumer
  owns and maps for the whole run, and a producer's store lands directly in
  those shared pages. A record is durable the moment its insert returns
  `emInserted` / `emExists`: a producer killed after that loses nothing, with
  no flush, `fsync` or page-cache window in between. This is what lets LF-7
  drop shim-side buffering.
- **LF-4 (consumer liveness)** a blocked/waiting producer waits only while the
  consumer is alive; dead consumer ⇒ `prConsumerGone` / `emConsumerGone` (or
  native `EPIPE`), never a hang. A descendant that outlives its monitor
  therefore fails fast on its next insert instead of growing the set.
- **LF-5 (oversize is not loss)** handled by worst-case slot sizing or jumbo
  framing, else `mcIncomplete` — never a silent drop (§3.2).
- **LF-6 (consumer-invariant depfile)** the canonical depfile written from the
  set is equivalent, as its consumer reads it, to the one the file transport
  writes for the same run: the same records once exact duplicates (records that
  differ only in their per-thread `seq`) are folded, so the same cache key and
  the same invalidation decision. It is not byte-identical to the append-only
  stream, and need not be. The pure-file baseline
  (`REPRO_MONITOR_DEP_SHM_DISABLE`) exists to measure this.
- **LF-7 (unbuffered publish-before-return)** on the set route the shim does
  not batch: each observation is published into the set BEFORE the hooked call
  hands its result back to the monitored process. The thread that made the
  call can therefore never act on data whose dependency is not already durable
  (LF-3), and the file-era machinery that compensated for a buffer — the
  read-tail pending/committed markers and their netting in `mergeFragments`, and
  the exit-time flush — has nothing to do on that route. Idempotent inserts,
  not batching, are what keep it fast: a re-observed path is one
  compare-and-swap that finds the element present.
- **No file producer on a platform whose set producer exists** (Linux today;
  macOS/Windows tracked per-OS in §5), except where no set is provided at all
  (§4.2).
