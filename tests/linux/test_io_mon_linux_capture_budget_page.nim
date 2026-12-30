## The Linux capture-budget page: no other user can deny a run its page, and
## a producer maps only a page the host verified and finished writing.
##
## WHY. The page lives in `/dev/shm`, which every user can write (sticky,
## mode 1777). Its name used to be the host's euid and a hash of the fragment
## directory, so anyone could compute it and create that name first: the
## host's exclusive create then failed, the host could not remove another
## user's file, and the run silently had no byte budget and no page to count
## a drop in. The name is now unpredictable, a fresh one is tried when one is
## taken, and producers learn it from the fragment directory
## (src/io_mon/capture_budget.nim, "WHERE THE PAGE LIVES").
##
## WHAT IS PINNED:
## * a name squatted at the old predictable path does not deny the page;
## * names that are taken are skipped, and a run for which every name tried
##   was taken is graded incomplete by a loss that says so;
## * a producer maps only a regular, single-link file of its own uid, on
##   tmpfs, at least a page long, named by a well-formed pointer; and only
##   once the host has written all of it.
##
## Another user is simulated two ways, both without root: a directory at the
## name (the host can neither remove it nor create over it, exactly as with
## another user's file in a sticky directory), and an injected owner for the
## producer's uid check. The seams that inject names, the owner and the
## directory exist only under `-d:ioMonCaptureBudgetTest`
## (test_io_mon_linux_capture_budget_page.nims), so no shipped build has them.
## Otherwise no mocks: real files on the real /dev/shm, the real writer,
## merge, host and shim.
import foreign_preload_isolation

import std/[os, osproc, strutils, tempfiles, unittest]
import posix except Time

import io_mon
import io_mon/writer
import io_mon/capture_budget
import io_mon/siphash
from build_test_shim import buildPrivateLinuxShim

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

proc oldPredictableName(dir: string): string =
  "/dev/shm/repro-monitor-budget-" & $int(geteuid()) & "-" & fnv1aHex(dir)

proc resetSeams() =
  budgetPageTestShmDir = ""
  budgetPageTestOwner = -1
  budgetPageTestName = nil
  budgetPageTestMidWrite = nil
  budgetPageTestNoRandom = false

template withDir(body: untyped) =
  closeFragmentSlot()
  closeCaptureBudget()
  resetSeams()
  let dir {.inject.} = createTempDir("io_mon_budget_page_", "")
  try:
    body
  finally:
    closeFragmentSlot()
    closeCaptureBudget()
    removeCaptureBudget(dir)
    resetSeams()
    removeDir(dir)

proc ownName(tail: string): string =
  ## A well-formed page name of this uid ending in `tail` (hex digits).
  "repro-monitor-budget-" & $int(geteuid()) & "-" &
    align(tail, 16, '0')

proc pointerOf(dir: string): string =
  let p = dir / CaptureBudgetPointerName
  if fileExists(p): readFile(p) else: ""

proc writePointer(dir, name: string) =
  writeFile(dir / CaptureBudgetPointerName, name)

proc fsType(path: string): string =
  execProcess("stat", args = ["-f", "-c", "%T", path],
              options = {poUsePath}).strip

proc mapsPage(dir: string): bool =
  ## Whether a producer of `dir` maps a page now (and counts a drop in it).
  closeCaptureBudget()
  mapCaptureBudget(-1'i32, dir)
  result = noteDroppedRecordInMappedBudget(dir)
  closeCaptureBudget()

suite "the Linux capture-budget page":
  test "a name taken at the old predictable path does not deny the run its page":
    withDir:
      let squat = oldPredictableName(dir)
      createDir(squat)
      try:
        check createCaptureBudget(dir, 0)
        check captureBudgetUsage(dir).present
        check mapsPage(dir)
        check captureBudgetUsage(dir).dropped == 1
      finally:
        removeDir(squat)

  test "names that are taken are skipped, and the pointer names the one made":
    withDir:
      var tried: seq[int]
      budgetPageTestName = proc (attempt: int): string =
        {.cast(raises: []).}:
          tried.add attempt
        ownName("A" & $attempt)
      for i in 0 .. 2:
        createDir("/dev/shm" / ownName("A" & $i))
      try:
        check createCaptureBudgetPage(dir, 0) == cbpMade
        check tried == @[0, 1, 2, 3]
        check pointerOf(dir) == ownName("A3")
        check mapsPage(dir)
      finally:
        for i in 0 .. 2:
          removeDir("/dev/shm" / ownName("A" & $i))

  test "without AT_RANDOM there is no page, and no pointer":
    withDir:
      budgetPageTestNoRandom = true
      check createCaptureBudgetPage(dir, 0) == cbpUnavailable
      check pointerOf(dir) == ""
      check not captureBudgetUsage(dir).present

  test "when every name is taken there is no page, and no pointer":
    withDir:
      var squatted: seq[string]
      budgetPageTestName = proc (attempt: int): string =
        ownName("B" & $attempt)
      for i in 0 ..< 64:
        squatted.add "/dev/shm" / ownName("B" & $i)
        createDir(squatted[^1])
      try:
        check createCaptureBudgetPage(dir, 0) == cbpNameTaken
        check not createCaptureBudget(dir, 0)
        check pointerOf(dir) == ""
        check not captureBudgetUsage(dir).present
      finally:
        for p in squatted: removeDir(p)

  test "a run whose every page name was taken is graded incomplete, saying why":
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io_mon_budget_denied_", "")
    var squatted: seq[string]
    budgetPageTestName = proc (attempt: int): string =
      ownName("C" & $attempt)
    for i in 0 ..< 64:
      squatted.add "/dev/shm" / ownName("C" & $i)
      createDir(squatted[^1])
    let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", shim)
    try:
      proc run(tag: string): MonitorResult =
        runMonitored(FsSnoopRequest(command: @["/bin/sh", "-c", "exit 0"],
          depFilePath: work / (tag & ".iomon"),
          env: @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1")]))
      proc named(r: MonitorResult): bool =
        for rec in r.depFile.records:
          if rec.kind == mrEventLoss and
              rec.detail == CaptureBudgetPageDeniedDetail:
            return true
      let denied = run("denied")
      checkpoint("denied: exit " & $denied.exitCode & " " &
        $denied.depFile.completeness)
      check denied.exitCode == 0
      check denied.named
      check denied.depFile.completeness == mcIncomplete
      # Control: the same run with names free is complete and says nothing.
      budgetPageTestName = nil
      let free = run("free")
      checkpoint("free: exit " & $free.exitCode & " " &
        $free.depFile.completeness)
      check free.exitCode == 0
      check not free.named
      check free.depFile.completeness == mcComplete
    finally:
      resetSeams()
      if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
      for p in squatted: removeDir(p)
      removeDir(work)

  test "a run for which no page could be made says so, and stays gradable":
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io_mon_budget_unavailable_", "")
    # A directory on the file system the tests run from (not tmpfs here: the
    # not-tmpfs test below requires it), standing in for /dev/shm.
    let notTmpfs = createTempDir("io_mon_not_shm_", "", getCurrentDir())
    let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", shim)
    try:
      proc run(tag: string): MonitorResult =
        runMonitored(FsSnoopRequest(command: @["/bin/sh", "-c", "exit 0"],
          depFilePath: work / (tag & ".iomon"),
          env: @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1")]))
      proc named(r: MonitorResult): bool =
        for rec in r.depFile.records:
          if rec.kind == mrCapabilityGap and
              rec.detail == CaptureBudgetPageUnavailableDetail:
            return true
      budgetPageTestShmDir = notTmpfs
      let unavailable = run("unavailable")
      checkpoint("unavailable: exit " & $unavailable.exitCode & " " &
        $unavailable.depFile.completeness)
      check unavailable.exitCode == 0
      check unavailable.named
      check unavailable.depFile.completeness == mcComplete
      # Control: with a page made, nothing is said.
      budgetPageTestShmDir = ""
      let made = run("made")
      check made.exitCode == 0
      check not made.named
      check made.depFile.completeness == mcComplete
      # And a run on the shared-memory set asks for no page at all.
      let onSet = runMonitored(FsSnoopRequest(
        command: @["/bin/sh", "-c", "exit 0"],
        depFilePath: work / "set.iomon"))
      check onSet.exitCode == 0
      check not onSet.named
      check onSet.depFile.completeness == mcComplete
    finally:
      resetSeams()
      if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
      removeDir(notTmpfs)
      removeDir(work)

  test "a name file the command rewrites does not lead the host astray":
    let shim = buildPrivateLinuxShim(repoRoot)
    let work = createTempDir("io_mon_budget_rewritten_", "")
    let forged = ownName("F0F0")
    let previousShim = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", shim)
    # The host's pages go to a private directory on tmpfs, so the list below
    # holds this run's page and nothing another run on the host makes or
    # removes meanwhile (a neighbour's pages in /dev/shm would change it).
    # The command never maps the page: it only rewrites the pointer.
    let shm = createTempDir("io_mon_budget_rewritten_shm_", "", "/dev/shm")
    budgetPageTestShmDir = shm
    proc ownPages(): seq[string] =
      for kind, entry in walkDir(shm):
        let name = entry.extractFilename
        if name.startsWith(ownName("")[0 ..< ownName("").len - 16]):
          result.add name
    try:
      let before = ownPages()
      let r = runMonitored(FsSnoopRequest(command: @["/bin/sh", "-c",
          "printf %s " & forged & " > \"$REPRO_MONITOR_FRAGMENT_DIR/" &
          CaptureBudgetPointerName & "\""],
        depFilePath: work / "rewritten.iomon",
        env: @[("REPRO_MONITOR_DEP_SHM_DISABLE", "1")]))
      var named = false
      for rec in r.depFile.records:
        if rec.kind == mrEventLoss and "was changed during the run" in rec.detail:
          named = true
      checkpoint("exit " & $r.exitCode & " " & $r.depFile.completeness)
      check r.exitCode == 0
      check named
      check r.depFile.completeness == mcIncomplete
      check r.captureBudget.present        # the host read its own page
      check ownPages() == before           # and removed it
    finally:
      resetSeams()
      if previousShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", previousShim)
      else: delEnv("REPRO_MONITOR_SHIM_LIB")
      removeDir(shm)
      removeDir(work)

  test "names are unpredictable: keyed, fresh for every run, never the old name":
    withDir:
      let other = createTempDir("io_mon_budget_page_other_", "")
      try:
        require createCaptureBudget(dir, 0)
        require createCaptureBudget(other, 0)
        let a = pointerOf(dir)
        let b = pointerOf(other)
        check a.startsWith(ownName("")[0 ..< ^16])
        check a.len == ownName("").len
        check a != b
        check "/dev/shm" / a != oldPredictableName(dir)
      finally:
        removeCaptureBudget(other)
        removeDir(other)

suite "a producer maps only a verified, finished page":
  test "control: the page the host made is mapped":
    withDir:
      require createCaptureBudget(dir, 0)
      check mapsPage(dir)

  test "no pointer, or a malformed one, maps nothing":
    withDir:
      require createCaptureBudget(dir, 0)
      let good = pointerOf(dir)
      removeFile(dir / CaptureBudgetPointerName)
      check not mapsPage(dir)
      for bad in ["../" & good, good & "0", good.toLowerAscii,
                  good.replace("-" & $int(geteuid()) & "-",
                               "-" & $(int(geteuid()) + 1) & "-"),
                  good & "\n", ""]:
        writePointer(dir, bad)
        checkpoint("pointer " & bad.escape)
        check not mapsPage(dir)
      writePointer(dir, good)
      check mapsPage(dir)

  test "a pointer that is a link or a FIFO is not read":
    withDir:
      require createCaptureBudget(dir, 0)
      let good = pointerOf(dir)
      writeFile(dir / "elsewhere", good)
      removeFile(dir / CaptureBudgetPointerName)
      createSymlink(dir / "elsewhere", dir / CaptureBudgetPointerName)
      check not mapsPage(dir)
      removeFile(dir / CaptureBudgetPointerName)
      require mkfifo(cstring(dir / CaptureBudgetPointerName), 0o600) == 0
      check not mapsPage(dir)       # and does not block

  test "a page that is a directory, a link or a FIFO is not mapped":
    withDir:
      let name = ownName("D1")
      let page = "/dev/shm" / name
      writePointer(dir, name)
      try:
        createDir(page)
        check not mapsPage(dir)
        removeDir(page)
        let real = createTempDir("io_mon_budget_page_real_", "")
        try:
          require createCaptureBudget(real, 0)
          createSymlink(captureBudgetPagePath(real), page)
          check not mapsPage(dir)
          removeFile(page)
          require mkfifo(cstring(page), 0o600) == 0
          check not mapsPage(dir)
        finally:
          removeCaptureBudget(real)
          removeDir(real)
      finally:
        discard posix.unlink(cstring(page))
        try: removeDir(page)
        except OSError: discard

  test "a page with a second link is not mapped":
    withDir:
      require createCaptureBudget(dir, 0)
      let page = captureBudgetPagePath(dir)
      let second = page & "-second"
      require posix.link(cstring(page), cstring(second)) == 0
      try:
        check not mapsPage(dir)
        check not captureBudgetUsage(dir).present
      finally:
        discard posix.unlink(cstring(second))
      check mapsPage(dir)

  test "a page shorter than a page is not mapped":
    withDir:
      require createCaptureBudget(dir, 0)
      let page = captureBudgetPagePath(dir)
      let whole = readFile(page)
      writeFile(page, whole[0 ..< 2048])
      check not mapsPage(dir)
      writeFile(page, whole)
      check mapsPage(dir)

  test "a page of another uid is not mapped (injected owner)":
    withDir:
      require createCaptureBudget(dir, 0)
      budgetPageTestOwner = int(geteuid()) + 1
      check not mapsPage(dir)
      check not captureBudgetUsage(dir).present
      budgetPageTestOwner = -1
      check mapsPage(dir)

  test "a page that is not on tmpfs is made by no host and mapped by no producer":
    var where = ""
    for candidate in [getCurrentDir(), repoRoot, getHomeDir()]:
      if dirExists(candidate) and fsType(candidate) notin ["tmpfs", "ramfs"]:
        where = candidate
        break
    if where.len == 0:
      skip()                        # nothing but tmpfs to test against
    else:
      withDir:
        let shm = createTempDir("io_mon_budget_not_tmpfs_", "", where)
        try:
          checkpoint("not tmpfs: " & shm & " (" & fsType(shm) & ")")
          # The host refuses.
          budgetPageTestShmDir = shm
          check createCaptureBudgetPage(dir, 0) == cbpUnavailable
          check pointerOf(dir) == ""
          # A whole, valid page put there anyway: the producer refuses it
          # because of where it is, and only because of that (the same
          # bytes under the same name on tmpfs are mapped).
          budgetPageTestShmDir = ""
          require createCaptureBudget(dir, 0)
          let name = pointerOf(dir)
          copyFile("/dev/shm" / name, shm / name)
          budgetPageTestShmDir = shm
          check not mapsPage(dir)
          let tmpfsCopy = createTempDir("io_mon_budget_tmpfs_", "", "/dev/shm")
          try:
            copyFile(shm / name, tmpfsCopy / name)
            budgetPageTestShmDir = tmpfsCopy
            check mapsPage(dir)
          finally:
            removeDir(tmpfsCopy)
          budgetPageTestShmDir = ""
        finally:
          budgetPageTestShmDir = ""
          removeDir(shm)

  test "while the host is still writing the page, no producer maps it":
    withDir:
      # Each guard on its own: no name is published while the host writes,
      # and a half-written page that a forged name points at anyway is too
      # short to be mapped.
      var looked = 0
      var mappedEarly, publishedEarly, forgedMapped = false
      budgetPageTestMidWrite = proc () =
        {.cast(raises: []).}:
          inc looked
          publishedEarly = pointerOf(dir) != ""
          mappedEarly = mapsPage(dir)
          for kind, entry in walkDir("/dev/shm"):
            let name = entry.extractFilename
            if name.startsWith(ownName("")[0 ..< ownName("").len - 16]) and
                getFileSize(entry) == 4096 div 2:   # half of the page
              writePointer(dir, name)
              forgedMapped = mapsPage(dir)
              removeFile(dir / CaptureBudgetPointerName)
      require createCaptureBudget(dir, 0)
      check looked == 1
      check not publishedEarly
      check not mappedEarly
      check not forgedMapped
      check mapsPage(dir)

suite "SipHash-2-4":
  test "the reference test vectors (key 00..0f, message 00..len-1)":
    var key: SipKey
    for i in 0 ..< 16: key[i] = byte(i)
    var message: seq[byte]
    for i in 0 ..< 64: message.add byte(i)
    # https://github.com/veorq/SipHash/blob/master/vectors.h, as integers
    check sipHash24(key, message.toOpenArray(0, -1)) == 0x726fdb47dd0e0e31'u64
    check sipHash24(key, message.toOpenArray(0, 0)) == 0x74f839c593dc67fd'u64
    check sipHash24(key, message.toOpenArray(0, 14)) == 0xa129ca6149be45e5'u64
