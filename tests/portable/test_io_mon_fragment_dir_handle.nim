## test_io_mon_fragment_dir_handle — once a process has pinned its fragment
## directory, every fragment it writes lands in that directory and nowhere
## else, whatever links a program places in it.
##
## WHY. A pin the monitor's host writes in the fragment directory tells the
## shim which blessed daemon, if any, the action was started with. The pin is
## only worth something if the records the shim writes go to the SAME
## directory the pin was read from. Fragment files are opened by name, and
## the names are predictable (process id and thread id). So a build step can
## make a directory of its own, write a matching pin there, and pre-place at
## its child's fragment names either a symlink into the host's directory or a
## hard link to one of the host's fragment files. The child then reads the
## forged pin while its frames land where the host merges them.
##
## THE RULE GRADED HERE. `openFragmentDirHandle(dir)` opens the directory once
## (`O_DIRECTORY | O_NOFOLLOW`) and records its identity. From then on a
## fragment in that directory is opened relative to that handle with
## `O_NOFOLLOW`, and accepted only as a regular file with one link. A symlink
## or a hard link at a fragment's name is refused: the append raises, and
## nothing is written through the link. If the directory's path is later made
## to point elsewhere, records still go to the directory that was pinned.
##
## NO MOCKS: the real writer, the real filesystem, real links.
## POSIX only; a no-op pass on Windows, whose shim keeps its own writer.

import foreign_preload_isolation

import std/[os, tempfiles, unittest]

import io_mon
import io_mon/writer

proc writeRecord(seq: uint64; osPid, threadId: uint64;
                 path: string): MonitorRecord =
  # Callers name paths outside the fragment directory: a record about the
  # fragment directory itself is the monitor's transport and is never written
  # (`writer.recordNamesTransport`), and these tests are about where the
  # fragment lands, not about what it records.
  # A write, not a read: reads raise the read-tail sentinel, whose marker is a
  # file of its own and not this test's subject.
  MonitorRecord(kind: mrFileWrite, observationKind: moFileWrite, seq: seq,
    osPid: osPid, parentOsPid: 1, threadId: threadId, result: 3,
    probeResult: prUnknown, path: path)

template appendRefused(dir: string; rec: MonitorRecord) =
  ## The append must raise, and the caller then checks that nothing was
  ## written through the link. A template, so a failed `check` fails the
  ## enclosing test.
  var raised = false
  try:
    appendFragmentRecord(dir, rec)
    flushFragmentBatch()
  except CatchableError:
    raised = true
  check raised

when defined(posix):
  suite "io-mon fragment writer — a pinned fragment directory":

    setup:
      closeFragmentSlot()
      closeFragmentDirHandle()
      setFragmentRunToken("")

    teardown:
      closeFragmentSlot()
      closeFragmentDirHandle()

    test "a plain fragment is written in the pinned directory, one link":
      let dir = createTempDir("io_mon_dirhandle_plain_", "")
      defer: removeDir(dir)
      check openFragmentDirHandle(dir) >= 0
      appendFragmentRecord(dir, writeRecord(1, 100, 200, "/work/a"))
      closeFragmentSlot()
      let frag = fragmentPath(dir, 100, 200)
      check fileExists(frag)
      check getFileInfo(frag, followSymlink = false).kind == pcFile
      check getFileInfo(frag).linkCount == 1
      check mergeFragments(dir, dir / "m.iomon").records.len >= 1

    test "a symlink at a fragment's name is refused, nothing written through it":
      let dir = createTempDir("io_mon_dirhandle_sym_", "")
      let host = createTempDir("io_mon_dirhandle_host_", "")
      defer:
        removeDir(dir)
        removeDir(host)
      let target = host / "stolen.iomon-frag"
      createSymlink(target, fragmentPath(dir, 101, 200))
      check openFragmentDirHandle(dir) >= 0
      appendRefused(dir, writeRecord(1, 101, 200, "/work/b"))
      check not fileExists(target)

    test "a hard link at a fragment's name is refused, the linked file unchanged":
      let dir = createTempDir("io_mon_dirhandle_hard_", "")
      let host = createTempDir("io_mon_dirhandle_host_", "")
      defer:
        removeDir(dir)
        removeDir(host)
      let hostFrag = host / "host.iomon-frag"
      writeFile(hostFrag, "host-bytes")
      createHardlink(hostFrag, fragmentPath(dir, 102, 200))
      check openFragmentDirHandle(dir) >= 0
      appendRefused(dir, writeRecord(1, 102, 200, "/work/c"))
      check readFile(hostFrag) == "host-bytes"

    test "re-pointing the directory's path does not move the records":
      # The pinned directory is moved away and its path made a symlink to
      # another directory. The fragment still lands in the pinned directory.
      let base = createTempDir("io_mon_dirhandle_move_", "")
      defer: removeDir(base)
      let dir = base / "frag"
      let moved = base / "frag-moved"
      let other = base / "other"
      createDir(dir)
      createDir(other)
      check openFragmentDirHandle(dir) >= 0
      moveDir(dir, moved)
      createSymlink(other, dir)
      appendFragmentRecord(dir, writeRecord(1, 103, 200, "/work/d"))
      closeFragmentSlot()
      check fileExists(fragmentPath(moved, 103, 200))
      check not fileExists(fragmentPath(other, 103, 200))

    test "the pinned directory spelled differently still refuses a link":
      # `a//b`, `a/./b` and `b/.` name the pinned directory but do not
      # compare equal to it as strings; none may fall back to an open by
      # path, which would follow the link.
      for spelling in ["//", "/./", "/x/../"]:
        let base = createTempDir("io_mon_dirhandle_spell_", "")
        let host = createTempDir("io_mon_dirhandle_host_", "")
        defer:
          removeDir(base)
          removeDir(host)
        createDir(base / "x")
        createDir(base / "frag")
        let spelled = base & spelling & "frag"
        let target = host / "stolen.iomon-frag"
        createSymlink(target, fragmentPath(base / "frag", 104, 200))
        check openFragmentDirHandle(spelled) >= 0
        appendRefused(spelled, writeRecord(1, 104, 200, "/work/e"))
        check not fileExists(target)
        closeFragmentSlot()
        closeFragmentDirHandle()

    test "a fragment outside the pinned directory is refused, not opened by path":
      let dir = createTempDir("io_mon_dirhandle_out_", "")
      let other = createTempDir("io_mon_dirhandle_other_", "")
      defer:
        removeDir(dir)
        removeDir(other)
      check openFragmentDirHandle(dir) >= 0
      appendRefused(other, writeRecord(1, 105, 200, "/work/f"))
      check not fileExists(fragmentPath(other, 105, 200))

    test "a directory path that is a symlink cannot be pinned":
      let base = createTempDir("io_mon_dirhandle_link_", "")
      defer: removeDir(base)
      createDir(base / "real")
      createSymlink(base / "real", base / "link")
      check openFragmentDirHandle(base / "link") < 0
else:
  suite "io-mon fragment writer — a pinned fragment directory":
    test "graded on POSIX only (no-op on this platform)":
      check true
