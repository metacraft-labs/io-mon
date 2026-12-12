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
  ##
  ## The monitored command can write the fragment directory, so it can put a
  ## FIFO or a link where the page was. `readRegularFile` reads only a regular
  ## file, never blocks and never follows a link; any other entry reads as no
  ## page (`present: false`), the same answer as a page that is missing.
  let path = fragmentDir / CaptureBudgetFileName
  var data: string
  try:
    data = readRegularFile(path)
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

const
  BudgetDirBufLen = 4096
    ## Room for the remembered fragment directory. The writer refuses a
    ## fragment directory of this length or longer before it maps the page
    ## (`writer.FragmentDirBufLen`, the same bound), so only a direct caller
    ## can pass one; it is then mapped without being remembered.

var
  gBudgetPage: ptr BudgetPage
    ## This process's mapping of the run's page, or nil.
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
    ## The page, mapped shared and writable, or nil. Opened relative to
    ## `dirFd` (the pinned fragment directory) when it is valid, else by path;
    ## `O_NOFOLLOW`, and accepted only as a regular file with a single link.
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
    let p = mmap(nil, BudgetPageBytes, PROT_READ or PROT_WRITE, MAP_SHARED,
                 fd, 0)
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
    if gBudgetPage != nil:
      unmapBudgetPage(gBudgetPage)
    gBudgetPage = nil
    gBudgetDirLen = -1

  proc mapCaptureBudget*(dirFd: cint; fragmentDir: string) {.raises: [].} =
    ## Producer side: map `fragmentDir`'s budget page, once per directory.
    ## `dirFd` is the pinned fragment directory on POSIX (`-1` when there is
    ## none, and always on Windows). A page that is missing, not a plain
    ## file, or has no valid header leaves the run without a budget, as
    ## before this existed.
    if gBudgetPage != nil and isRememberedBudgetDir(fragmentDir):
      return
    closeCaptureBudget()
    let p = mapBudgetPage(dirFd, fragmentDir)
    if p == nil:
      rememberBudgetDir(fragmentDir)   # remember the miss: no retry per open
      return
    let page = cast[ptr BudgetPage](p)
    if page.magic != BudgetMagic or page.budget <= 0:
      unmapBudgetPage(p)
      rememberBudgetDir(fragmentDir)
      return
    gBudgetPage = page
    rememberBudgetDir(fragmentDir)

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
