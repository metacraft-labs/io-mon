## macOS: what a library's initializer reads is recorded, or the capture is
## graded `mcIncomplete`. Never `mcComplete` without it.
##
## The Linux counterpart, `tests/linux/test_io_mon_library_initializer_reads.nim`,
## says why: an initializer is the program's code, run by the loader. The
## macOS arm meets the requirement by its design, and this file measures that:
##
##   * `dlopen` is not interposed. Loads are observed through dyld's add-image
##     callback, so a `dlopen`'d image's initializers run at the program's own
##     depth and reach the hooks like any other program call.
##   * dyld initialises inserted libraries (`DYLD_INSERT_LIBRARIES`) and their
##     dependencies before the main executable's closure, so the shim's
##     constructor has armed the hooks before a dylib the program links runs
##     its initializer. That order is dyld's, so the start-up case asserts the
##     requirement itself (recorded, or graded incomplete), not the order.
##
## NO MOCKS: real `cc`-built dylibs and programs, the real shim, real dyld,
## `runMonitored`. Each case first runs its program unmonitored and checks
## the initializer really read the file (it prints what it read).

import std/[os, osproc, sequtils, strutils, tempfiles, unittest]

when defined(macosx):
  import io_mon
  import build_test_shim

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
const InputEnv = "IO_MON_TEST_INITIALIZER_INPUT"

const readerSource = """
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
static char data[64];
__attribute__((constructor)) static void read_in_constructor(void) {
  const char *path = getenv("""" & InputEnv & """");
  if (path == NULL) return;
  int fd = open(path, O_RDONLY);
  if (fd < 0) _exit(41);
  if (read(fd, data, sizeof data - 1) <= 0) _exit(42);
  close(fd);
}
const char *initializer_data(void) { return data; }
"""

const loaderSource = """
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 3) return 2;
  if (strcmp(argv[1], "read") == 0) {
    char b[64] = {0};
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof b - 1) <= 0) return 3;
    printf("main-read=%s", b);
    return 0;
  }
  void *h = dlopen(argv[2], RTLD_NOW);
  if (h == NULL) { fprintf(stderr, "dlerror: %s\n", dlerror()); return 4; }
  const char *(*data)(void) = (const char *(*)(void))dlsym(h, "initializer_data");
  printf("initializer-read=%s", data == NULL ? "?" : data());
  return 0;
}
"""

const startupSource = """
#include <stdio.h>
const char *initializer_data(void);
int main(void) { printf("initializer-read=%s", initializer_data()); return 0; }
"""

when defined(macosx):
  proc run(cmd: string; args: seq[string]): tuple[output: string; code: int] =
    let ran = execCmdEx((@[cmd] & args).mapIt(quoteShell(it)).join(" "))
    (ran.output, ran.exitCode)

  suite "macOS: a library initializer's reads are recorded or graded incomplete":
    let work = createTempDir("io-mon-initializer-", "")
    let cc = getEnv("CC", "cc")
    let readerLib = work / "libreader.dylib"
    writeFile(work / "reader.c", readerSource)
    writeFile(work / "loader.c", loaderSource)
    writeFile(work / "startup.c", startupSource)
    # The install name is the dylib's own absolute path, so dyld finds the
    # linked copy there and dladdr names that path.
    var built = run(cc, @["-dynamiclib", work / "reader.c", "-install_name",
                          readerLib, "-o", readerLib])
    doAssert built.code == 0, built.output
    let loader = work / "loader"
    built = run(cc, @[work / "loader.c", "-o", loader])
    doAssert built.code == 0, built.output
    let startup = work / "startup"
    built = run(cc, @[work / "startup.c", readerLib, "-o", startup])
    doAssert built.code == 0, built.output
    let input = work / "initializer-input.txt"
    writeFile(input, "initializer input\n")
    putEnv("REPRO_MONITOR_SHIM_LIB", buildPrivateMacosShim(repoRoot))

    var runs = 0
    proc monitored(command: seq[string]; env: seq[(string, string)]):
        MonitorResult =
      inc runs
      result = runMonitored(FsSnoopRequest(command: command, env: env,
        depFilePath: work / ("run-" & $runs & ".iomon")))
      checkpoint("monitored " & $command & ": exit=" & $result.exitCode &
        " completeness=" & $result.completeness)
      for record in result.records:
        if record.kind == mrEventLoss:
          checkpoint("  loss: " & record.detail)

    proc unmonitored(command: seq[string]; env: seq[(string, string)]): string =
      var args = @["-u", "DYLD_INSERT_LIBRARIES"]
      for (k, v) in env: args.add(k & "=" & v)
      let ran = run("env", args & command)
      checkpoint("unmonitored " & $command & ": " & ran.output)
      doAssert ran.code == 0, ran.output
      ran.output

    proc mentions(r: MonitorResult; path: string): bool =
      let canonical = expandFilename(path)
      r.records.anyIt(it.kind != mrEventLoss and
        (it.path == path or it.path == canonical))

    test "a dlopen'd library's constructor read is recorded":
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in
        unmonitored(@[loader, "dlopen", readerLib], env)
      let r = monitored(@[loader, "dlopen", readerLib], env)
      check r.exitCode == 0
      check r.mentions(input)
      check r.completeness == mcComplete

    test "a linked library's constructor read is recorded or graded incomplete":
      let env = @[(InputEnv, input)]
      check "initializer-read=initializer input" in unmonitored(@[startup], env)
      let r = monitored(@[startup], env)
      check r.exitCode == 0
      check r.mentions(input) or r.completeness == mcIncomplete

    test "control: the program's own read":
      let r = monitored(@[loader, "read", input], @[])
      check r.exitCode == 0
      check r.mentions(input)
      check r.completeness == mcComplete

    test "control: a dlopen whose constructor reads nothing":
      let r = monitored(@[loader, "dlopen", readerLib], @[])
      check r.exitCode == 0
      check not r.mentions(input)
      check r.completeness == mcComplete
