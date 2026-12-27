## `tests/helpers/process_close_once`: releasing a child closes each of its
## descriptors exactly once, so a test whose threads start processes at the
## same time never closes another thread's descriptor.
##
## THE VICTIM TECHNIQUE. Between the two closes of a merged-stderr child,
## another thread can be handed the number just freed. The test makes that
## happen deterministically: it closes the output stream (what osproc's
## `close` does first), `dup2`s an unrelated descriptor onto that number (the
## other thread's new pipe), then releases the child, and checks the victim
## is still open.
##
## A CONTROL shows the technique sees the defect: osproc's own `close` must
## close the victim. If a Nim release fixes `close`, that control turns red,
## and the helper can go.
##
## No mocks: real children, real descriptors.

import foreign_preload_isolation

import std/[osproc, posix, streams, strutils, unittest]
import process_close_once

proc isOpen(fd: cint): bool =
  fcntl(fd, F_GETFD) != -1

proc placeVictimAt(fd: cint): cint =
  ## What another thread's pipe() or open() does: an unrelated descriptor
  ## now owns `fd`.
  let source = posix.open("/dev/null", O_RDONLY)
  doAssert source >= 0
  # If open() returned `fd` itself, closing `source` would close the victim.
  doAssert source != fd
  doAssert dup2(source, fd) == fd
  discard posix.close(source)
  fd

proc lowestFreeDescriptor(): cint =
  ## The number the next open() gets. The same before and after a call means
  ## the call neither leaked a descriptor nor closed one it did not own.
  result = posix.open("/dev/null", O_RDONLY)
  doAssert result >= 0
  discard posix.close(result)

proc startMerged(): Process =
  result = startProcess("/bin/sh", args = ["-c", "echo out; echo err >&2"],
                        options = {poStdErrToStdOut})
  doAssert result.outputStream.readAll() == "out\nerr\n"
  discard result.waitForExit()

suite "a child is released with each descriptor closed once":
  test "control: osproc's close closes the merged descriptor a second time":
    let p = startMerged()
    let merged = cint(p.outputHandle)
    p.outputStream.close()             # what close does first ...
    let victim = placeVictimAt(merged) # ... another thread owns it now
    close(p)                           # ... and close closes it again
    check not isOpen(victim)           # the defect the helper exists for

  test "closeProcessOnce leaves the next owner of the merged number alone":
    let p = startMerged()
    let merged = cint(p.outputHandle)
    check cint(p.errorHandle) == merged
    p.outputStream.close()
    let victim = placeVictimAt(merged)
    closeProcessOnce(p)
    check isOpen(victim)
    discard posix.close(victim)

  test "closeProcessOnce releases every pipe of a merged child, once":
    let before = lowestFreeDescriptor()
    let p = startMerged()
    let fds = [cint(p.inputHandle), cint(p.outputHandle)]
    closeProcessOnce(p)
    for fd in fds:
      check not isOpen(fd)
    check lowestFreeDescriptor() == before
    var victims: seq[cint]
    for fd in fds:
      victims.add placeVictimAt(fd)
    closeProcessOnce(p)                # a second call closes nothing
    for fd in victims:
      check isOpen(fd)
      discard posix.close(fd)

  test "closeProcessOnce releases all three pipes of a separate-stderr child, once":
    let p = startProcess("/bin/sh", args = ["-c", "echo out; echo err >&2"],
                         options = {})
    check p.outputStream.readAll() == "out\n"
    check p.errorStream.readAll() == "err\n"
    discard p.waitForExit()
    let fds = [cint(p.inputHandle), cint(p.outputHandle),
               cint(p.errorHandle)]
    check fds[1] != fds[2]
    closeProcessOnce(p)
    for fd in fds:
      check not isOpen(fd)
    var victims: seq[cint]
    for fd in fds:
      victims.add placeVictimAt(fd)
    closeProcessOnce(p)
    for fd in victims:
      check isOpen(fd)
      discard posix.close(fd)

  test "closeProcessOnce leaves the parent's stdio alone (poParentStreams)":
    let p = startProcess("true", options = {poParentStreams, poUsePath})
    discard p.waitForExit()
    closeProcessOnce(p)
    for fd in [cint(0), 1, 2]:
      check isOpen(fd)

  test "execCmdExCloseOnce gives execCmdEx's result and leaks nothing":
    const script = "echo out; echo err >&2; printf 'no-newline'; exit 3"
    let before = lowestFreeDescriptor()
    let ours = execCmdExCloseOnce(script)
    check lowestFreeDescriptor() == before
    check ours == execCmdEx(script)
    check ours.exitCode == 3
    check "err" in ours.output
    check execCmdExCloseOnce("cat", input = "one\ntwo\n") ==
      (output: "one\ntwo\n", exitCode: 0)
    check execCmdExCloseOnce("echo out; echo err >&2",
                             options = {poUsePath}) ==
      (output: "out\n", exitCode: 0)
    check lowestFreeDescriptor() == before
