## Releasing a child started with `osproc` without closing a descriptor twice,
## for test programs that start processes from more than one thread.
##
## THE DEFECT (Nim's standard library, POSIX `close(p: Process)`):
## `startProcess` with `poStdErrToStdOut` makes the error handle the SAME
## descriptor as the output handle. `close` first closes the output (through
## its stream when one exists), then closes the error handle, so the same
## descriptor number is closed a second time. The Windows `close` checks
## `outHandle != errHandle`; the POSIX one does not. `execCmdEx` (whose
## default options include `poStdErrToStdOut`) inherits it. Code:
## https://github.com/nim-lang/Nim/blob/devel/lib/pure/osproc.nim
## (`proc close(p: Process)`, POSIX branch).
##
## With one thread the second close only fails with EBADF. With several, the
## number can be handed to another thread between the two closes (its own
## `pipe()` in `startProcess`, an `open()`), and the second close then closes
## that thread's descriptor. In `test_io_mon_test_cli_build_is_atomic`, whose
## threads build and start the CLI at once, one start failed with
## "Could not find command ... Bad file descriptor": its forked child's
## `dup2` of a pipe end another thread had just closed.
##
## So a test that starts or releases processes while another of its threads
## does the same releases them with `closeProcessOnce`, or runs a command
## with `execCmdExCloseOnce`. Single-threaded tests are not affected.
## `tests/posix/test_io_mon_close_process_once.nim` checks both.

import std/[osproc, streams, strtabs]

when defined(posix):
  import std/importutils

proc closeProcessOnce*(p: Process) =
  ## Release `p`'s pipes, closing each descriptor exactly once: a replacement
  ## for `osproc.close` for any option set (merged or separate stderr,
  ## streams created or not, `poParentStreams`). Every descriptor is closed
  ## through its stream, and a closed `FileStream` forgets its file, so a
  ## second call closes nothing. (The `*Stream` accessors create the stream
  ## on first use, so this also works when nothing read from the child.)
  ##
  ## For a merged child, do not call `errorStream` before this: it would make
  ## a second stream over the output descriptor, which is left unclosed here
  ## and whose own close would close that number again. No caller does.
  ## Creating a stream here can raise (fdopen out of memory); `osproc.close`
  ## cannot.
  when defined(posix):
    privateAccess(Process)         # for p.options
    if poParentStreams in p.options:
      return                       # nothing of ours to release, as in close
    let merged = p.errorHandle == p.outputHandle
    try:
      p.inputStream.close()
    finally:
      try:
        p.outputStream.close()
      finally:
        if not merged:
          # A separate stderr pipe is a descriptor of its own. The merged
          # one is the output's, closed just above.
          p.errorStream.close()
  else:
    close(p)                       # Windows' close is correct

proc execCmdExCloseOnce*(command: string;
                         options: set[ProcessOption] = {poStdErrToStdOut,
                                                        poUsePath};
                         env: StringTableRef = nil; workingDir = "";
                         input = ""): tuple[output: string, exitCode: int] =
  ## `osproc.execCmdEx`, with the same signature, defaults and result, whose
  ## child is released by `closeProcessOnce`. The body follows the
  ## standard library's; the release also runs when reading raises.
  let p = startProcess(command, options = options + {poEvalCommand},
                       workingDir = workingDir, env = env)
  try:
    let output = p.outputStream
    if input.len > 0:
      p.inputStream.write(input)
    p.inputStream.close()
    result = ("", -1)
    var line = newStringOfCap(120)
    while true:
      if output.readLine(line):
        result.output.add line
        result.output.add '\n'
      else:
        result.exitCode = peekExitCode(p)
        if result.exitCode != -1:
          break
  finally:
    closeProcessOnce(p)
