## The blessing pin's words in io-mon's shared-memory set have ONE writer.
##
## The pin is two control words in the set, holding a digest of the action's
## blessing pin, so that a step cannot forge the pin by linking the host's
## shard files beside a pin of its own. The protection of the pin is not the library's monotonic update
## (a producer holds the set mapped writable): it is that only the monitor
## host writes the two words, once, before it spawns the root, and that the
## shim compares for equality. So no io-mon source outside the host's one
## writer may call a primitive that writes policy control words, and only the
## host calls that writer. This checks the sources, so a new producer-side
## write fails here rather than in review.
import foreign_preload_isolation

import std/[os, strutils, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  WritePrimitives = ["controlWordBumpTo", "controlWordFetchAdd",
    "forceGenerationForTest"]
  WriterModule = "src/io_mon/shm/blessed_pin_words.nim"
  HostModule = "src/io_mon/fs_snoop.nim"

proc repoRel(path: string): string =
  ## `path` relative to the repository, with `/` separators. `relativePath`
  ## uses the host separator, so on Windows it yields `src\io_mon\...`, which
  ## would never equal the `/`-separated module constants above.
  relativePath(path, repoRoot).replace('\\', '/')

proc codeLines(path: string): seq[(int, string)] =
  ## Lines of `path` that are not wholly a comment, so the module comments
  ## that NAME the primitives do not count as calls. A line is kept whole
  ## otherwise: cutting it at a `#` would also cut at one inside a string or an
  ## `{.emit.}` block and hide a call after it, and a trailing comment that
  ## names a primitive only errs on the side of a failure.
  var n = 0
  for line in readFile(path).splitLines():
    inc n
    let code = line.strip()
    if code.len > 0 and not code.startsWith('#'):
      result.add((n, line))

suite "the pin words have one writer":
  test "no io-mon source writes policy control words but the host's writer":
    var checked = 0
    var writerCalls = 0
    for path in walkDirRec(repoRoot / "src"):
      if not path.endsWith(".nim"): continue
      inc checked
      let rel = repoRel(path)
      for (n, code) in codeLines(path):
        for prim in WritePrimitives:
          if prim in code:
            if rel == WriterModule:
              inc writerCalls
            else:
              checkpoint(rel & ":" & $n & " calls " & prim)
              check false
    check checked > 10
    # The writer itself writes the two words, and nothing else does.
    check writerCalls == 2

  test "only the host calls the writer":
    for path in walkDirRec(repoRoot / "src"):
      if not path.endsWith(".nim"): continue
      let rel = repoRel(path)
      if rel == WriterModule: continue
      for (n, code) in codeLines(path):
        if "hostWritePinWords" in code and rel != HostModule:
          checkpoint(rel & ":" & $n & " calls hostWritePinWords")
          check false
    var hostCalls = 0
    for (n, code) in codeLines(repoRoot / HostModule):
      if "hostWritePinWords" in code: inc hostCalls
    check hostCalls == 1
