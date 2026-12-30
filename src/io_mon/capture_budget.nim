## Per-run capture byte budget for the fragment-file transport.
##
## WHY. The per-fragment byte cap (`writer.FragmentMaxBytesDefault`) bounds
## each `.iomon-frag` file, but nothing bounded a run: one test action on
## macOS wrote 47,752 fragments, 18 GB, and filled the host's disk. The
## operator decided on a per-run budget covering everything a capture writes,
## 8 GiB by default and raisable by the action, past which writes stop and the
## edge is graded incomplete, never cached. A budget hit is presumed to be a
## defect in the monitor or its transport, not a genuine workload, so the
## loss names the bytes for the report.
##
## HOW. Summing the fragment directory on a timer would cost a `stat` per
## fragment per tick. Instead the host writes a one-page **budget page**
## (`capture-budget`) into the fragment directory before it spawns the tree,
## and every producer process maps it shared (the Linux shim at init, else
## the first fragment open) and adds the bytes it writes, atomically. The page:
##
## | offset | field    | written by                            |
## |--------|----------|---------------------------------------|
## | 0      | magic    | host                                  |
## | 8      | budget   | host (bytes)                          |
## | 16     | used     | producers, atomic add                 |
## | 24     | exceeded | the producer that crossed it (0 or 1) |
## | 32     | dropped  | producers, atomic add                 |
##
## `dropped` counts the reports of records a producer could not write
## (`writer.noteDroppedRecord`). While the page of the report's fragment
## directory is mapped, a report needs no descriptor and no system call
## (`noteDroppedRecordInMappedBudget`); a non-zero count grades the run
## incomplete.
##
## A missing or malformed page means no budget is enforced; the host's report
## says so (`captureBudgetUsage(...).present`).
##
## WHERE THE PAGE LIVES. On macOS and Windows it is `capture-budget` in the
## fragment directory. On Linux it is on tmpfs, never on the fragment
## directory's file system. The reason is the write fault. A producer writes
## the page through a shared mapping, and on a copy-on-write file system
## (btrfs, ZFS) writing a mapped page can need new space; on a full disk the
## fault is SIGBUS in the monitored program, in exactly the case the page
## exists to report. A tmpfs page the host wrote in full is already
## allocated, so a later write fault needs no space. The host checks that
## `/dev/shm` is tmpfs (`fstatfs`) and makes no page when it is not or when
## it is full (`cbpUnavailable`, a capability gap in the evidence).
##
## AN UNGUESSABLE NAME. `/dev/shm` is writable by every user and sticky, so a
## name another user can compute could be taken first, and the host could
## neither use nor remove it. The name is
## `repro-monitor-budget-<euid>-<16 hex digits>`, the digits a SipHash-2-4
## (io_mon/siphash) of the host's pid, the monotonic time, a counter and the
## attempt, keyed with the 16 bytes the kernel puts in every process's
## auxiliary vector (`AT_RANDOM`, read with `getauxval`: no system call, so a
## host that is itself monitored records no `getrandom` and keeps its
## cacheability). An image given no `AT_RANDOM` has no key, and makes no
## page (`cbpUnavailable`) rather than a name anyone could compute. The host
## creates it with `O_EXCL` and tries a fresh name
## when one is taken, up to `BudgetPageNameAttempts`; when every one is
## taken it makes no page and the run is graded incomplete, saying why
## (`cbpNameTaken`, `CaptureBudgetPageDeniedDetail`). It never removes an
## entry it did not create.
##
## HOW A PRODUCER FINDS IT. Only once the page is written in full and closed
## does the host publish its name in the fragment directory, in the file
## `capture-budget-page` (`CaptureBudgetPointerName`), written to a temporary
## name with `O_EXCL` and renamed into place. A producer already knows the
## fragment directory, so nothing else has to reach it (the environment can
## be scrubbed between the host and a producer). A producer maps a page only
## when: the name file is a regular file, not a link, shorter than
## `BudgetPointerBufLen`, holding exactly a name of the form above with its
## own euid; and the page is a regular file, not a link, with one link,
## owned by its euid, at least `BudgetPageBytes` long, and on tmpfs. A
## producer running as another uid (a setuid program, a user namespace that
## maps it to another id) has no page. With no page the run has no budget on
## that transport, and a drop goes to the marker file
## (`writer.noteDroppedRecord`). The host that made a page grades a run whose
## page is gone or malformed at the merge incomplete (`mergeFragments`,
## `budgetPageExpected`).
##
## A same-uid program can truncate the page, after which a producer's next
## write to it is SIGBUS; that is a stated limit, as is its rewriting the
## counts (event-transport-and-loss-freedom.md §4.3).
##
## Producer-side state is process-global and has NO initializers: the shim
## reaches the writer from its dyld constructor, before module top-level
## statements run (as `writer`'s pinned-directory state does). A fork child
## inherits the shared mapping, which is the same counter, as it should be.
## An exec drops it; the new image maps the page again on its first open.

when not defined(linux):
  # The page's path and read on macOS and Windows; Linux reads its own.
  import std/os
  import io_mon/regular_file
when defined(posix):
  import std/posix

const
  CaptureBudgetFileName* = "capture-budget"
  CaptureBudgetLossDetail* = "capture-budget-exceeded "
    ## Detail prefix of the loss record written when the budget is crossed.
    ## Not a read-tail marker prefix, so the merge keeps it as a real
    ## `mrEventLoss` and grades the run incomplete.
  DefaultCaptureBudgetBytes* = 8'i64 * 1024 * 1024 * 1024
  BudgetMagic = 0x55424e4f4d4f49'u64   # "IOMONBU", little-endian
  BudgetPageBytes = 4096

type
  BudgetPage = object
    magic: uint64
    budget: int64
    used: int64
    exceeded: int64
    dropped: int64

  CaptureBudgetUsage* = object
    present*: bool    ## a well-formed page exists
    exceeded*: bool
    used*: int64      ## bytes the producers reported writing
    budget*: int64
    dropped*: int64
      ## reports of records the producers could not write

proc hex16(h: uint64): string {.raises: [].} =
  const digits = "0123456789ABCDEF"
  var h = h
  result = newString(16)
  for i in countdown(15, 0):
    result[i] = digits[int(h and 0xf)]
    h = h shr 4

proc fnv1aHex*(text: string): string {.raises: [].} =
  ## FNV-1a, 64 bits, as 16 upper-case hex digits: a string of any length and
  ## any characters as a fixed part of a file name.
  ## https://datatracker.ietf.org/doc/html/draft-eastlake-fnv
  var h = 0xcbf29ce484222325'u64
  for c in text:
    h = (h xor uint64(ord(c))) * 0x100000001b3'u64
  hex16(h)

type CaptureBudgetPageOutcome* = enum
  ## What `createCaptureBudgetPage` did.
  cbpNotAsked     ## no page was asked for (the default: a run on another
                  ## transport); never returned by `createCaptureBudgetPage`
  cbpMade         ## the page exists
  cbpUnavailable  ## Linux: no page (`/dev/shm` is not tmpfs, is full, or
                  ## would not take the file, or the image has no
                  ## `AT_RANDOM` to key a name with); the run has no byte
                  ## budget
  cbpNameTaken    ## Linux: every name tried was taken by an entry this
                  ## process cannot use; a loss (`CaptureBudgetPageDeniedDetail`)

const CaptureBudgetPageDeniedDetail* =
  "no capture-budget page could be made for this run: every name tried in " &
  "/dev/shm was already taken, so the run has no byte budget and its " &
  "producers no page to count a dropped record in"
  ## The loss the Linux host records for `cbpNameTaken`.

const CaptureBudgetPageUnavailableDetail* =
  "backend=linux-preload-hooks;capability=capture-budget-page;" &
  "required=false;input=false;reason=no capture-budget page was made for " &
  "this run (/dev/shm is not tmpfs, is full, or refused the file), so the " &
  "run has no byte budget and a producer counts a record it cannot write " &
  "only with its marker file"
  ## The capability gap the Linux host records for `cbpUnavailable`: the run
  ## stays gradable (a dropped record still leaves its marker, route 2), but
  ## the evidence says that no page was made.

type BudgetCallCheck* = proc (): bool {.cdecl, gcsafe, raises: [].}

var budgetCallCheck: BudgetCallCheck
  ## The shim's check before each producer call (writer.nim,
  ## `DroppedRecordCallsOk`); nil in a host, where every call may be made.

proc setBudgetCallCheck*(check: BudgetCallCheck) {.raises: [].} =
  budgetCallCheck = check

template callsOk(): bool =
  budgetCallCheck == nil or budgetCallCheck()

when defined(linux):
  import std/strutils
  import io_mon/siphash

  const
    BudgetPageShmDir = "/dev/shm"
    BudgetPageNamePrefix = "repro-monitor-budget-"
    BudgetPageNameAttempts = 16
      ## Fresh names the host tries before it gives up (`cbpNameTaken`).
    BudgetPointerBufLen = 96
      ## Longer than any well-formed name; a longer pointer is refused.
    TmpfsMagic = 0x01021994'i64
      ## statfs(2) `f_type` of tmpfs, linux/magic.h.
    AtRandom = 25'u
      ## getauxval(3) `AT_RANDOM`, elf.h.

  const CaptureBudgetPointerName* = "capture-budget-page"
    ## In the fragment directory: the base name of the run's page in
    ## `/dev/shm`. The host writes it once the page is complete.

  type StatFsBuf {.importc: "struct statfs", header: "<sys/vfs.h>", final,
                   pure.} = object
    f_type: clong
  proc fstatfsC(fd: cint; buf: var StatFsBuf): cint
    {.importc: "fstatfs", header: "<sys/vfs.h>", raises: [].}
  proc getauxvalC(kind: culong): culong
    {.importc: "getauxval", header: "<sys/auxv.h>", raises: [].}
  proc openatL(dirFd: cint; path: cstring; flags: cint): cint
    {.importc: "openat", header: "<fcntl.h>", varargs, raises: [].}
  proc renameC(oldPath, newPath: cstring): cint
    {.importc: "rename", header: "<stdio.h>", raises: [].}
  var O_NOFOLLOW_L {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

  proc onTmpfs(fd: cint): bool {.raises: [].} =
    var buf: StatFsBuf
    fstatfsC(fd, buf) == 0 and int64(buf.f_type) == TmpfsMagic

  when defined(ioMonCaptureBudgetTest):
    # TEST-ONLY seams (tests/linux/test_io_mon_linux_capture_budget_page.nim
    # and its .nims). They exist only under this define, so no shipped build
    # has them.
    var
      budgetPageTestShmDir*: string
        ## Where pages are made and looked for instead of /dev/shm.
      budgetPageTestOwner* = -1
        ## The uid a page must belong to instead of this process's euid: an
        ## injected other user.
      budgetPageTestName*: proc (attempt: int): string {.raises: [].}
        ## The name to try at `attempt` instead of a random one.
      budgetPageTestMidWrite*: proc () {.raises: [].}
        ## Called when the host has written half of the page.
      budgetPageTestNoRandom*: bool
        ## As if the kernel had given this image no `AT_RANDOM`.

  proc shmDir(): string {.raises: [].} =
    when defined(ioMonCaptureBudgetTest):
      if budgetPageTestShmDir.len > 0:
        return budgetPageTestShmDir
    BudgetPageShmDir

  proc expectedOwner(): Uid {.raises: [].} =
    when defined(ioMonCaptureBudgetTest):
      if budgetPageTestOwner >= 0:
        return Uid(budgetPageTestOwner)
    posix.geteuid()

  proc ownNamePrefix(): string {.raises: [].} =
    BudgetPageNamePrefix & $int(posix.geteuid()) & "-"

  proc wellFormedPageName(name: string): bool {.raises: [].} =
    ## `repro-monitor-budget-<this euid>-<16 hex digits>`, and nothing else:
    ## no separator, no other user's prefix.
    let prefix = ownNamePrefix()
    if name.len != prefix.len + 16 or not name.startsWith(prefix):
      return false
    for c in name.toOpenArray(prefix.len, name.high):
      if c notin {'0' .. '9', 'A' .. 'F'}:
        return false
    true

  var budgetNameCounter: uint64
    ## Distinguishes the names one process asks for in the same nanosecond.

  proc budgetPageCandidate(attempt: int): string {.raises: [].} =
    ## A name no other user can predict: SipHash-2-4 (`io_mon/siphash`) of
    ## this process's pid, the monotonic clock, a counter and `attempt`,
    ## keyed by the 16 random bytes the kernel gave this image (`AT_RANDOM`,
    ## getauxval(3)). The key is in this process's memory only, so seeing
    ## earlier names tells nobody the next one; no system call reads
    ## entropy, so a host that is itself monitored records no
    ## nondeterministic input for it. "" when the kernel gave no
    ## `AT_RANDOM`: a fixed key would make every name predictable, so no
    ## page is made then.
    when defined(ioMonCaptureBudgetTest):
      if budgetPageTestName != nil:
        return budgetPageTestName(attempt)
    var key: SipKey
    var random = getauxvalC(culong(AtRandom))
    when defined(ioMonCaptureBudgetTest):
      if budgetPageTestNoRandom:
        random = 0
    if random == 0:
      return ""
    copyMem(addr key[0], cast[pointer](random), sizeof(key))
    var now: Timespec
    discard clock_gettime(CLOCK_MONOTONIC, now)
    var words = [uint64(posix.getpid()), uint64(now.tv_sec),
      uint64(now.tv_nsec), atomicAddFetch(addr budgetNameCounter, 1'u64, ATOMIC_RELAXED),
      uint64(attempt)]
    var message: array[sizeof(words), byte]
    copyMem(addr message[0], addr words[0], sizeof(words))
    ownNamePrefix() & hex16(sipHash24(key, message))

  proc readBudgetPointer(dirFd: cint; fragmentDir: string): string
      {.raises: [].} =
    ## The page the fragment directory's pointer names, as a path, or "":
    ## read relative to `dirFd` (the pinned fragment directory) when it is
    ## valid, else by path; without following a link or blocking, only from
    ## a regular file, and only a well-formed name of this uid.
    let flags = posix.O_RDONLY or O_NOFOLLOW_L or posix.O_CLOEXEC or
      posix.O_NONBLOCK
    if not callsOk():
      return ""
    let fd =
      if dirFd >= 0: openatL(dirFd, cstring(CaptureBudgetPointerName), flags)
      else: posix.open(cstring(fragmentDir & "/" & CaptureBudgetPointerName),
                       flags)
    if fd < 0:
      return ""
    var st: posix.Stat
    var buf: array[BudgetPointerBufLen, char]
    var n = -1
    # A check that fails leaves the descriptor open: a call now could kill
    # the program, and a leaked descriptor cannot.
    if not callsOk():
      return ""
    if posix.fstat(fd, st) == 0 and posix.S_ISREG(st.st_mode) and callsOk():
      n = posix.read(fd, addr buf[0], buf.len)
    if not callsOk():
      return ""
    discard posix.close(fd)
    if n <= 0 or n >= buf.len:
      return ""
    var name = newString(n)
    copyMem(addr name[0], addr buf[0], n)
    if not callsOk():                  # the name check asks for the euid
      return ""
    if not wellFormedPageName(name):
      return ""
    shmDir() & "/" & name

  proc publishBudgetPointer(fragmentDir, name: string): bool {.raises: [].} =
    ## Write the pointer under a temporary name and rename it into place, so
    ## a reader sees no pointer or a whole one.
    let tmp = fragmentDir & "/" & CaptureBudgetPointerName & ".tmp"
    let fd = posix.open(cstring(tmp), posix.O_WRONLY or posix.O_CREAT or
      posix.O_EXCL or O_NOFOLLOW_L or posix.O_CLOEXEC, 0o600)
    if fd < 0:
      return false
    let n = posix.write(fd, unsafeAddr name[0], name.len)
    discard posix.close(fd)
    if n == name.len and renameC(cstring(tmp),
        cstring(fragmentDir & "/" & CaptureBudgetPointerName)) == 0:
      return true
    discard posix.unlink(cstring(tmp))
    false

proc captureBudgetPagePath*(fragmentDir: string): string {.raises: [].} =
  ## The budget page of the run whose fragment directory is `fragmentDir`
  ## (see "WHERE THE PAGE LIVES" above). On Linux, the page the directory's
  ## pointer names, or "" when there is no well-formed pointer.
  when defined(linux):
    readBudgetPointer(-1, fragmentDir)
  else:
    fragmentDir / CaptureBudgetFileName

proc hostBudgetPagePath(fragmentDir, pageName: string): string
    {.raises: [].} =
  ## The page a host reads or removes: the one it made, named by
  ## `createCaptureBudgetPage` (`pageName`), never the one the directory's
  ## pointer names now, which the monitored command can rewrite. Without a
  ## name (a host that did not keep it, scratch reclaim), the pointer's.
  when defined(linux):
    if pageName.len > 0:
      return if wellFormedPageName(pageName): shmDir() & "/" & pageName
             else: ""
  captureBudgetPagePath(fragmentDir)

proc captureBudgetPointerChanged*(fragmentDir, pageName: string): bool
    {.raises: [].} =
  ## Host side, at the merge: true when the host made the page `pageName` and
  ## the directory's pointer no longer names it. Producers that mapped the
  ## page the pointer names then counted their drops where the host does not
  ## read them, so the run is graded incomplete.
  when defined(linux):
    pageName.len > 0 and
      captureBudgetPagePath(fragmentDir) != hostBudgetPagePath(fragmentDir,
                                                                pageName)
  else:
    false

when defined(linux):
  proc openOwnBudgetPage(path: string; flags: cint; checkTmpfs: bool): cint
      {.raises: [].} =
    ## A descriptor of the page at `path`, or -1: opened without following a
    ## link and without blocking, and accepted only as a regular file with one
    ## link, owned by this process's uid and at least a page long; with
    ## `checkTmpfs`, only on tmpfs as well. A file reaches a page's length
    ## only with the host's last write, and its name is published only after
    ## that write (`createCaptureBudgetPage`), so a producer never maps a
    ## page the host is still writing. `/dev/shm` is shared by every user;
    ## its sticky bit keeps another user from replacing or removing a file of
    ## ours, and the uid check keeps a file another user made from being read
    ## or counted in as ours.
    if path.len == 0 or not callsOk():
      return -1
    let fd = posix.open(cstring(path), flags or O_NOFOLLOW_L or
      posix.O_CLOEXEC or posix.O_NONBLOCK)
    if fd < 0:
      return -1
    var st: posix.Stat
    if not callsOk():
      return -1                        # leaked rather than closed, as above
    if posix.fstat(fd, st) != 0 or not posix.S_ISREG(st.st_mode) or
        st.st_nlink != 1 or not callsOk() or st.st_uid != expectedOwner() or
        st.st_size < BudgetPageBytes or
        (checkTmpfs and not (callsOk() and onTmpfs(fd))):
      if callsOk():
        discard posix.close(fd)
      return -1
    fd

proc createCaptureBudgetPage*(fragmentDir: string; budgetBytes: int64;
                              pageName: var string): CaptureBudgetPageOutcome =
  ## As below; `pageName` receives, on Linux, the name of the page made
  ## (else ""), for `captureBudgetUsage` and `removeCaptureBudget`.
  pageName = ""
  ## Host side: write the run's budget page, before the tree is spawned.
  ## `budgetBytes <= 0` selects `DefaultCaptureBudgetBytes`. On Linux nothing
  ## is raised: a page that cannot be made on tmpfs is not made
  ## (`cbpUnavailable`, the run then has no budget there, as before the page
  ## existed), and a run for which every fresh name was taken gets none
  ## either (`cbpNameTaken`, which the host grades as a loss). Elsewhere a
  ## failure raises, as it always did.
  let budget = if budgetBytes > 0: budgetBytes else: DefaultCaptureBudgetBytes
  var page = newString(BudgetPageBytes)
  var header = BudgetPage(magic: BudgetMagic, budget: budget)
  copyMem(addr page[0], addr header, sizeof(header))
  when defined(linux):
    for attempt in 0 ..< BudgetPageNameAttempts:
      let name = budgetPageCandidate(attempt)
      if name.len == 0:
        return cbpUnavailable          # no key: no name nobody can predict
      let path = shmDir() & "/" & name
      let fd = posix.open(cstring(path), posix.O_RDWR or posix.O_CREAT or
        posix.O_EXCL or O_NOFOLLOW_L or posix.O_CLOEXEC, 0o600)
      if fd < 0:
        if posix.errno == posix.EEXIST:
          continue                     # taken: another name
        return cbpUnavailable
      var done = 0
      if onTmpfs(fd):
        # Every byte is written, so every page of the file is allocated now
        # and a producer's later write fault needs no space. In two halves,
        # so a test can look between them.
        while done < page.len:
          let chunk =
            if done < page.len div 2: page.len div 2 - done
            else: page.len - done
          let n = posix.write(fd, addr page[done], chunk)
          if n <= 0:
            break
          done += n
          when defined(ioMonCaptureBudgetTest):
            if done == page.len div 2 and budgetPageTestMidWrite != nil:
              budgetPageTestMidWrite()
      discard posix.close(fd)
      # Named only now that it is whole: producers find it by the pointer.
      if done != page.len or not publishBudgetPointer(fragmentDir, name):
        discard posix.unlink(cstring(path))
        return cbpUnavailable
      pageName = name
      return cbpMade
    cbpNameTaken
  else:
    writeFile(captureBudgetPagePath(fragmentDir), page)
    cbpMade

proc createCaptureBudgetPage*(fragmentDir: string;
                              budgetBytes: int64): CaptureBudgetPageOutcome =
  ## `createCaptureBudgetPage` for a host that does not keep the page's name.
  var pageName: string
  createCaptureBudgetPage(fragmentDir, budgetBytes, pageName)

proc createCaptureBudget*(fragmentDir: string; budgetBytes: int64): bool
    {.discardable.} =
  ## `createCaptureBudgetPage`, true when the page exists.
  createCaptureBudgetPage(fragmentDir, budgetBytes) == cbpMade

proc removeCaptureBudget*(fragmentDir: string; pageName = "") {.raises: [].} =
  ## Host side, at the end of the run and BEFORE the fragment directory is
  ## removed: remove a page that does not live in the fragment directory
  ## (Linux): the one the host made (`pageName`), or, without it, the one the
  ## directory's pointer names. The monitored command can rewrite the
  ## pointer, but only to a well-formed page name of this uid, so at worst
  ## the pointer leads to another page of this uid, which the command could
  ## remove itself; a host that kept the name removes its own page whatever
  ## the pointer says. Elsewhere the page goes with the directory, and this
  ## does nothing.
  when defined(linux):
    let path = hostBudgetPagePath(fragmentDir, pageName)
    if path.len > 0:
      discard posix.unlink(cstring(path))
  else:
    discard fragmentDir

proc captureBudgetUsage*(fragmentDir: string;
                         pageName = ""): CaptureBudgetUsage =
  ## Host side: read the page back after the run (or at any time).
  ##
  ## The monitored command can write the fragment directory, so it can put a
  ## FIFO or a link where the page was. `readRegularFile` reads only a regular
  ## file, never blocks and never follows a link; any other entry reads as no
  ## page (`present: false`), the same answer as a page that is missing. On
  ## Linux the page is read only if it is one this uid made on tmpfs
  ## (`openOwnBudgetPage`): the one the host made (`pageName`), or, without
  ## it, the one the directory's pointer names.
  var data: string
  when defined(linux):
    let fd = openOwnBudgetPage(hostBudgetPagePath(fragmentDir, pageName),
                               posix.O_RDONLY, checkTmpfs = true)
    if fd < 0:
      return
    data = newString(sizeof(BudgetPage))
    let n = posix.read(fd, addr data[0], data.len)
    discard posix.close(fd)
    if n != data.len:
      return
  else:
    try:
      data = readRegularFile(captureBudgetPagePath(fragmentDir))
    except IOError, OSError:
      return
  if data.len < sizeof(BudgetPage):
    return
  var page: BudgetPage
  copyMem(addr page, addr data[0], sizeof(page))
  if page.magic != BudgetMagic or page.budget <= 0:
    return
  CaptureBudgetUsage(present: true, exceeded: page.exceeded != 0,
    used: page.used, budget: page.budget, dropped: page.dropped)

const
  BudgetDirBufLen = 4096
    ## Room for the remembered fragment directory. The writer refuses a
    ## fragment directory of this length or longer before it maps the page
    ## (`writer.FragmentDirBufLen`, the same bound), so only a direct caller
    ## can pass one; it is then mapped without being remembered.

var
  gBudgetPage: ptr BudgetPage
    ## This process's mapping of the run's page, or nil. Any thread may map
    ## and read it, with no lock, so it is published by one compare-and-swap
    ## and never unmapped while the fragment directory stays the same.
  gBudgetDirBuf: array[BudgetDirBufLen, char]
  gBudgetDirLen: int
    ## The fragment directory the mapping (or the remembered miss) belongs
    ## to; `-1` means none is remembered. 0 is also never a match, because
    ## `mapCaptureBudget` is only ever called with a non-empty directory.
    ##
    ## WHY A FIXED BUFFER AND NOT A `string`. The first fragment open of the
    ## process maps the page, and that open runs on whichever thread writes
    ## first; a `string` assigned there is a block of THAT thread's Nim heap.
    ## The heap region that owns it is a threadvar of that thread, and it goes
    ## away when the thread exits. Freeing the block afterwards, which the
    ## main thread does when it destroys the module's globals at exit, writes
    ## into the dead region (`alloc.nim`, `addToSharedFreeList` through
    ## `c.owner`): it crashed the Windows suite with SIGSEGV after
    ## `test_io_mon_cross_thread_sweep_sentinel`'s worker had exited, and
    ## Valgrind shows the same invalid read on Linux under `--tlsEmulation:on`.
    ## A fixed buffer in the data segment belongs to no thread and is never
    ## freed.

proc budgetPage(): ptr BudgetPage {.inline, raises: [].} =
  atomicLoadN(addr gBudgetPage, ATOMIC_ACQUIRE)

proc rememberBudgetDir(fragmentDir: string) {.raises: [].} =
  if fragmentDir.len >= BudgetDirBufLen:
    gBudgetDirLen = -1
    return
  for i in 0 ..< fragmentDir.len:
    gBudgetDirBuf[i] = fragmentDir[i]
  gBudgetDirLen = fragmentDir.len

proc isRememberedBudgetDir(fragmentDir: string): bool {.raises: [].} =
  if gBudgetDirLen <= 0 or gBudgetDirLen != fragmentDir.len:
    return false
  for i in 0 ..< fragmentDir.len:
    if gBudgetDirBuf[i] != fragmentDir[i]:
      return false
  true

when defined(posix):
  proc openatC(dirFd: cint; path: cstring; flags: cint): cint
    {.importc: "openat", header: "<fcntl.h>", varargs.}
  var O_NOFOLLOW_B {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

  proc unmapBudgetPage(p: pointer) {.raises: [].} =
    discard munmap(p, BudgetPageBytes)

  proc mapBudgetPage(dirFd: cint; fragmentDir: string): pointer
      {.raises: [].} =
    ## The page, mapped shared and writable, or nil. On Linux the page the
    ## fragment directory's pointer names (read relative to `dirFd` when it is
    ## valid), accepted by `openOwnBudgetPage` with its tmpfs check: a
    ## producer, too, maps only a page on tmpfs. That `fstatfs` is a call the
    ## shim's own /proc and file-identity readers already make at init, so a
    ## filter set before exec that the monitored program started under allows
    ## it. Elsewhere opened relative to `dirFd` (the pinned
    ## fragment directory) when it is valid, else by path; `O_NOFOLLOW`, and
    ## accepted only as a regular file with a single link.
    when defined(linux):
      let fd = openOwnBudgetPage(readBudgetPointer(dirFd, fragmentDir),
                                 posix.O_RDWR, checkTmpfs = true)
      if fd < 0:
        return nil
    else:
      let flags = posix.O_RDWR or O_NOFOLLOW_B or posix.O_CLOEXEC or
        posix.O_NONBLOCK
      let fd =
        if dirFd >= 0: openatC(dirFd, cstring(CaptureBudgetFileName), flags)
        else: posix.open(cstring(fragmentDir / CaptureBudgetFileName), flags)
      if fd < 0:
        return nil
      var st: posix.Stat
      if posix.fstat(fd, st) != 0 or not posix.S_ISREG(st.st_mode) or
          st.st_nlink != 1 or st.st_size < BudgetPageBytes:
        discard posix.close(fd)
        return nil
    if not callsOk():
      return nil
    let p = mmap(nil, BudgetPageBytes, PROT_READ or PROT_WRITE, MAP_SHARED,
                 fd, 0)
    if callsOk():
      discard posix.close(fd)
    if p == MAP_FAILED: nil else: p

elif defined(windows):
  # The Windows arm of the same page. Every process that maps a view of the
  # same FILE shares one section object, so the views are coherent across
  # processes, and coherent with `ReadFile` of the file (the host's
  # `captureBudgetUsage`): Microsoft documents both under "Creating a File
  # View", https://learn.microsoft.com/en-us/windows/win32/memory/creating-a-file-view
  # and CreateFileMappingW's remarks,
  # https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw
  # The view outlives both handles, which are closed at once, so this
  # process holds no handle that would keep the host from removing the
  # directory once the view is unmapped.
  import std/winlean
  from io_mon/paths import extendedPath

  proc unmapBudgetPage(p: pointer) {.raises: [].} =
    discard unmapViewOfFile(p)

  proc mapBudgetPage(dirFd: cint; fragmentDir: string): pointer
      {.raises: [].} =
    ## The page, mapped shared and writable, or nil. `dirFd` is unused: there
    ## is no pinned directory handle on Windows. Opened by path without
    ## following a reparse point, and accepted only as a regular file (no
    ## reparse point, not a directory) with a single link, as on POSIX.
    var path: string
    try:
      path = extendedPath(fragmentDir / CaptureBudgetFileName)
    except CatchableError:
      return nil
    let h = createFileW(newWideCString(path), GENERIC_READ or GENERIC_WRITE,
      FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil,
      OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, Handle(0))
    if h == INVALID_HANDLE_VALUE:
      return nil
    var info: BY_HANDLE_FILE_INFORMATION
    if getFileInformationByHandle(h, addr info) == 0 or
        (info.dwFileAttributes and (FILE_ATTRIBUTE_REPARSE_POINT or
          FILE_ATTRIBUTE_DIRECTORY)) != 0 or
        info.nNumberOfLinks != 1 or
        (info.nFileSizeHigh == 0 and
          uint32(info.nFileSizeLow) < uint32(BudgetPageBytes)):
      discard closeHandle(h)
      return nil
    let section = createFileMappingW(h, nil, PAGE_READWRITE, 0, 0, nil)
    discard closeHandle(h)
    if section == Handle(0):
      return nil
    let p = mapViewOfFileEx(section, FILE_MAP_READ or FILE_MAP_WRITE, 0, 0,
                            BudgetPageBytes, nil)
    discard closeHandle(section)
    p

when defined(posix) or defined(windows):
  proc closeCaptureBudget*() {.raises: [].} =
    ## Drop this process's mapping (tests, and a change of fragment directory).
    ## No other thread may be using the page.
    let page = atomicExchangeN(addr gBudgetPage, nil, ATOMIC_ACQ_REL)
    if page != nil:
      unmapBudgetPage(page)
    gBudgetDirLen = -1

  proc mapCaptureBudget*(dirFd: cint; fragmentDir: string) {.raises: [].} =
    ## Producer side: map `fragmentDir`'s budget page, once per directory.
    ## `dirFd` is the pinned fragment directory on POSIX (`-1` when there is
    ## none, and always on Windows). A page that is missing, not a plain
    ## file, not on tmpfs (Linux), or has no valid header leaves the run
    ## without a budget, as before this existed.
    let old = budgetPage()
    if old != nil:
      # A page is published only after its directory was remembered, so one
      # that does not match is another directory's (tests, a second host).
      if isRememberedBudgetDir(fragmentDir):
        return
      # Withdrawn but NOT unmapped: another thread may be adding to it right
      # now, with no lock (`budgetPage`). The page is 4 KiB and this happens
      # only when one process writes to more than one fragment directory.
      # Only the thread whose swap withdrew it forgets the directory: one
      # whose swap failed raced a thread that already published another
      # page, with its directory remembered.
      if atomicCompareExchangeN(addr gBudgetPage, addr old, nil, false,
                                ATOMIC_ACQ_REL, ATOMIC_ACQUIRE):
        gBudgetDirLen = -1
    let p = mapBudgetPage(dirFd, fragmentDir)
    if p == nil:
      # Remembered, but nothing is published, so the next fragment open or
      # report of the process tries again: a run with no page pays one
      # failed open per thread's first fragment and per report.
      rememberBudgetDir(fragmentDir)
      return
    let page = cast[ptr BudgetPage](p)
    if page.magic != BudgetMagic or page.budget <= 0:
      unmapBudgetPage(p)
      rememberBudgetDir(fragmentDir)
      return
    rememberBudgetDir(fragmentDir)
    var expected: ptr BudgetPage = nil
    if not atomicCompareExchangeN(addr gBudgetPage, addr expected, page, false,
                                  ATOMIC_ACQ_REL, ATOMIC_ACQUIRE):
      unmapBudgetPage(p)                 # another thread mapped it first

  proc releaseCaptureBudget*(fragmentDir: string) {.raises: [].} =
    ## Host side, when a run ends: unmap this process's mapping of
    ## `fragmentDir`'s page, if that is the one mapped. A host writes
    ## fragment records itself (a launcher's loss), which maps the run's page
    ## in the host; without this, each run would leave its page mapped there
    ## once the next run withdrew it. No thread may still write to
    ## `fragmentDir`.
    let page = budgetPage()
    if page == nil or not isRememberedBudgetDir(fragmentDir):
      return
    var expected = page
    if atomicCompareExchangeN(addr gBudgetPage, addr expected, nil, false,
                              ATOMIC_ACQ_REL, ATOMIC_ACQUIRE):
      gBudgetDirLen = -1
      unmapBudgetPage(page)

  proc captureBudgetExceeded*(): bool {.raises: [].} =
    let page = budgetPage()
    page != nil and atomicLoadN(addr page.exceeded, ATOMIC_SEQ_CST) != 0

  proc chargeCaptureBudget*(bytes: int; used, budget: var int64): bool
      {.raises: [].} =
    ## Add `bytes` written to the run's total. True when the budget is now
    ## exceeded (crossed by this charge or earlier); `used` and `budget` then
    ## hold the figures for the loss record.
    let page = budgetPage()
    if page == nil:
      return false
    used = atomicAddFetch(addr page.used, int64(bytes), ATOMIC_SEQ_CST)
    budget = page.budget
    if used >= budget:
      atomicStoreN(addr page.exceeded, 1, ATOMIC_SEQ_CST)
      return true
    atomicLoadN(addr page.exceeded, ATOMIC_SEQ_CST) != 0

  proc noteDroppedRecordInBudget*(): bool {.raises: [].} =
    ## Count one report of dropped records in the mapped page. False when no
    ## page is mapped, so nothing was counted.
    let page = budgetPage()
    if page == nil:
      return false
    discard atomicAddFetch(addr page.dropped, 1'i64, ATOMIC_SEQ_CST)
    true

  proc noteDroppedRecordInMappedBudget*(fragmentDir: string): bool
      {.raises: [].} =
    ## As `noteDroppedRecordInBudget`, only when `fragmentDir`'s page is the
    ## one already mapped, and with no system call at all: a load, a compare
    ## of the remembered directory, and an atomic add.
    let page = budgetPage()
    if page == nil or not isRememberedBudgetDir(fragmentDir):
      return false
    discard atomicAddFetch(addr page.dropped, 1'i64, ATOMIC_SEQ_CST)
    true

else:
  proc closeCaptureBudget*() {.raises: [].} = discard
  proc releaseCaptureBudget*(fragmentDir: string) {.raises: [].} = discard
  proc mapCaptureBudget*(dirFd: cint; fragmentDir: string) {.raises: [].} =
    discard
  proc captureBudgetExceeded*(): bool {.raises: [].} = false
  proc chargeCaptureBudget*(bytes: int; used, budget: var int64): bool
      {.raises: [].} = false
  proc noteDroppedRecordInBudget*(): bool {.raises: [].} = false
  proc noteDroppedRecordInMappedBudget*(fragmentDir: string): bool
      {.raises: [].} = false
