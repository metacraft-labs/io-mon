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
## and every producer process maps it shared on its first fragment open and
## adds the bytes it writes, atomically. The page:
##
## | offset | field    | written by                            |
## |--------|----------|---------------------------------------|
## | 0      | magic    | host                                  |
## | 8      | budget   | host (bytes)                          |
## | 16     | used     | producers, atomic add                 |
## | 24     | exceeded | the producer that crossed it (0 or 1) |
##
## A missing or malformed page means no budget is enforced; the host's report
## says so (`captureBudgetUsage(...).present`).
##
## Producer-side state is process-global and has NO initializers: the shim
## reaches the writer from its dyld constructor, before module top-level
## statements run (as `writer`'s pinned-directory state does). A fork child
## inherits the shared mapping, which is the same counter, as it should be.
## An exec drops it; the new image maps the page again on its first open.

import std/os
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

  CaptureBudgetUsage* = object
    present*: bool    ## a well-formed page exists
    exceeded*: bool
    used*: int64      ## bytes the producers reported writing
    budget*: int64

proc createCaptureBudget*(fragmentDir: string; budgetBytes: int64) =
  ## Host side: write the budget page into `fragmentDir`, before the tree is
  ## spawned. `budgetBytes <= 0` selects `DefaultCaptureBudgetBytes`.
  let budget = if budgetBytes > 0: budgetBytes else: DefaultCaptureBudgetBytes
  var page = newString(BudgetPageBytes)
  var header = BudgetPage(magic: BudgetMagic, budget: budget)
  copyMem(addr page[0], addr header, sizeof(header))
  writeFile(fragmentDir / CaptureBudgetFileName, page)

proc captureBudgetUsage*(fragmentDir: string): CaptureBudgetUsage =
  ## Host side: read the page back after the run (or at any time).
  let path = fragmentDir / CaptureBudgetFileName
  var data: string
  try:
    data = readFile(path)
  except IOError, OSError:
    return
  if data.len < sizeof(BudgetPage):
    return
  var page: BudgetPage
  copyMem(addr page, addr data[0], sizeof(page))
  if page.magic != BudgetMagic or page.budget <= 0:
    return
  CaptureBudgetUsage(present: true, exceeded: page.exceeded != 0,
    used: page.used, budget: page.budget)

when defined(posix):
  var
    gBudgetPage: ptr BudgetPage
      ## This process's mapping of the run's page, or nil.
    gBudgetDir: string
      ## The fragment directory it belongs to.

  proc openatC(dirFd: cint; path: cstring; flags: cint): cint
    {.importc: "openat", header: "<fcntl.h>", varargs.}
  var O_NOFOLLOW_B {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

  proc closeCaptureBudget*() {.raises: [].} =
    ## Drop this process's mapping (tests, and a change of fragment directory).
    if gBudgetPage != nil:
      discard munmap(gBudgetPage, BudgetPageBytes)
    gBudgetPage = nil
    gBudgetDir.setLen(0)

  proc mapCaptureBudget*(dirFd: cint; fragmentDir: string) {.raises: [].} =
    ## Producer side: map `fragmentDir`'s budget page, once per directory.
    ## Opened relative to `dirFd` (the pinned fragment directory) when it is
    ## valid, else by path; `O_NOFOLLOW`, and accepted only as a regular file
    ## with a single link and a valid header. Anything else leaves the run
    ## without a budget, as before this existed.
    if gBudgetPage != nil and gBudgetDir == fragmentDir:
      return
    closeCaptureBudget()
    let flags = posix.O_RDWR or O_NOFOLLOW_B or posix.O_CLOEXEC
    let fd =
      if dirFd >= 0: openatC(dirFd, cstring(CaptureBudgetFileName), flags)
      else: posix.open(cstring(fragmentDir / CaptureBudgetFileName), flags)
    if fd < 0:
      gBudgetDir = fragmentDir   # remember the miss: no retry per open
      return
    var st: posix.Stat
    if posix.fstat(fd, st) != 0 or not posix.S_ISREG(st.st_mode) or
        st.st_nlink != 1 or st.st_size < BudgetPageBytes:
      discard posix.close(fd)
      gBudgetDir = fragmentDir
      return
    let p = mmap(nil, BudgetPageBytes, PROT_READ or PROT_WRITE, MAP_SHARED,
                 fd, 0)
    discard posix.close(fd)
    if p == MAP_FAILED:
      gBudgetDir = fragmentDir
      return
    let page = cast[ptr BudgetPage](p)
    if page.magic != BudgetMagic or page.budget <= 0:
      discard munmap(p, BudgetPageBytes)
      gBudgetDir = fragmentDir
      return
    gBudgetPage = page
    gBudgetDir = fragmentDir

  proc captureBudgetExceeded*(): bool {.raises: [].} =
    gBudgetPage != nil and
      atomicLoadN(addr gBudgetPage.exceeded, ATOMIC_SEQ_CST) != 0

  proc chargeCaptureBudget*(bytes: int; used, budget: var int64): bool
      {.raises: [].} =
    ## Add `bytes` written to the run's total. True when the budget is now
    ## exceeded (crossed by this charge or earlier); `used` and `budget` then
    ## hold the figures for the loss record.
    if gBudgetPage == nil:
      return false
    used = atomicAddFetch(addr gBudgetPage.used, int64(bytes), ATOMIC_SEQ_CST)
    budget = gBudgetPage.budget
    if used >= budget:
      atomicStoreN(addr gBudgetPage.exceeded, 1, ATOMIC_SEQ_CST)
      return true
    atomicLoadN(addr gBudgetPage.exceeded, ATOMIC_SEQ_CST) != 0

else:
  proc closeCaptureBudget*() {.raises: [].} = discard
  proc mapCaptureBudget*(dirFd: cint; fragmentDir: string) {.raises: [].} =
    discard
  proc captureBudgetExceeded*(): bool {.raises: [].} = false
  proc chargeCaptureBudget*(bytes: int; used, budget: var int64): bool
      {.raises: [].} = false
