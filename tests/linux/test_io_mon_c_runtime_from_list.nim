## Linux: the C runtime is located from the launcher's list, trusted only by
## identity, and a foreign preload after the shim does not change which
## image it is (SEC-818).
##
## The shim leaves the C runtime unpatched, because its own calls reach the
## kernel through it. It locates it from the list: for each listed file, the
## loader's `dlsym` answers for `getpid`, `getppid` and `sched_yield` on the
## object already loaded from that file, accepted only when all three lie in
## the one mapping that is that listed file and the file's own `.dynsym`
## defines each name at exactly that address (architecture.md, "Raw Syscall
## Hooking"). Before this, the shim located it from its own relocation-time
## bindings of those names, which a preload loaded after the shim captures
## when it defines one of them, and every such capture graded incomplete.
##
## What each case pins, and the mutation it catches:
##   - the anchors are plain functions in this glibc (an IFUNC would be
##     refused by the `.dynsym` rule, failing closed);
##   - a preload defining all three names is not the C runtime: its raw
##     syscall is trapped, the capture is complete, and the in-band report
##     names libc as the C runtime (anchors alone: incomplete);
##   - an interposed `dlsym` answering with an address in the listed loader
##     is refused (the `.dynsym` check dropped: the loader is taken);
##   - an interposed `dlsym` answering with an unlisted library's own
##     definitions is refused (the identity check dropped: that library is
##     taken, and graded as an unlisted C runtime);
##   - two listed images that both hold leave the C runtime unidentified
##     (first-wins: complete);
##   - libc loaded through a symlinked directory is still located.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, tempfiles,
            unittest]

import io_mon
import build_test_cli
import build_test_shim
import monitor_image_list
import unmonitored_env

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

# A preload with the shape of agent-harbor's: it defines the anchor names
# and forwards them through RTLD_NEXT. FOREIGN_DLSYM selects an interposed
# `dlsym` for the anchor names: "loader" answers with an address in the
# dynamic loader, "decoy" with a library of its own's definitions.
const hookSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static void *(*real_dlsym)(void *, const char *);

static void find_real_dlsym(void) {
  if (real_dlsym != NULL) return;
  static const char *const versions[] = {"GLIBC_2.34", "GLIBC_2.17",
                                         "GLIBC_2.2.5", NULL};
  for (int i = 0; versions[i] != NULL && real_dlsym == NULL; ++i)
    real_dlsym = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym",
                                                         versions[i]);
}

#ifdef FOREIGN_DEFINES_ANCHORS
pid_t getpid(void) {
  find_real_dlsym();
  return ((pid_t (*)(void))real_dlsym(RTLD_NEXT, "getpid"))();
}
pid_t getppid(void) {
  find_real_dlsym();
  return ((pid_t (*)(void))real_dlsym(RTLD_NEXT, "getppid"))();
}
int sched_yield(void) {
  find_real_dlsym();
  return ((int (*)(void))real_dlsym(RTLD_NEXT, "sched_yield"))();
}
#endif

#ifdef FOREIGN_DLSYM
static void *decoy;

static int anchor(const char *name) {
  return strcmp(name, "getpid") == 0 || strcmp(name, "getppid") == 0 ||
         strcmp(name, "sched_yield") == 0;
}
/* The decoy is opened on first use, through the loader's own dlopen (the
 * next one after this library, past any interposer before it), so it is
 * there whichever constructor asks first. */
static void open_decoy(void) {
  const char *path = getenv("FOREIGN_DECOY");
  if (decoy != NULL || path == NULL) return;
  static const char *const versions[] = {"GLIBC_2.34", "GLIBC_2.17",
                                         "GLIBC_2.2.5", NULL};
  void *(*real_dlopen)(const char *, int) = NULL;
  for (int i = 0; versions[i] != NULL && real_dlopen == NULL; ++i)
    real_dlopen = (void *(*)(const char *, int))dlvsym(RTLD_NEXT, "dlopen",
                                                       versions[i]);
  if (real_dlopen != NULL) decoy = real_dlopen(path, RTLD_NOW | RTLD_LOCAL);
}
void *dlsym(void *handle, const char *name) {
  find_real_dlsym();
  const char *mode = getenv("FOREIGN_DLSYM");
  if (mode != NULL && anchor(name)) {
    /* An export of the dynamic loader on x86_64 and aarch64. */
    if (strcmp(mode, "loader") == 0)
      return real_dlsym(RTLD_DEFAULT, "__tls_get_addr");
    if (strcmp(mode, "decoy") == 0) {
      open_decoy();
      if (decoy != NULL) return real_dlsym(decoy, name);
    }
  }
  return real_dlsym(handle, name);
}
#endif

/* A raw open: recorded only when this library's code is patched. */
long foreign_raw_open(const char *path) {
  long fd;
#if defined(__x86_64__)
  register long r10 __asm__("r10") = 0;
  __asm__ volatile("syscall"
                   : "=a"(fd)
                   : "0"((long)SYS_openat), "D"((long)-100), "S"(path),
                     "d"((long)0), "r"(r10)
                   : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  register long x8 __asm__("x8") = SYS_openat;
  register long x0 __asm__("x0") = -100;
  register long x1 __asm__("x1") = (long)path;
  register long x2 __asm__("x2") = 0;
  register long x3 __asm__("x3") = 0;
  __asm__ volatile("svc 0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                   : "memory");
  fd = x0;
#else
#error "unsupported architecture"
#endif
  if (fd >= 0) close((int)fd);
  return fd;
}
"""

# Defines the anchor names itself; loaded RTLD_LOCAL by the hook (decoy).
const decoySource = """
#include <sys/types.h>
pid_t getpid(void) { return 1; }
pid_t getppid(void) { return 1; }
int sched_yield(void) { return 0; }
"""

const probeSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sched.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  if (getpid() <= 0 || getppid() <= 0) return 3;
  sched_yield();
  Dl_info libc;
  if (!dladdr((void *)&fopen, &libc)) return 4;
  printf("libc=%s\n", libc.dli_fname);
  Dl_info loader;
  if (dladdr((void *)getauxval(AT_BASE), &loader) && loader.dli_fname)
    printf("loader=%s\n", loader.dli_fname);
  long (*raw_open)(const char *) =
      (long (*)(const char *))dlsym(RTLD_DEFAULT, "foreign_raw_open");
  if (raw_open == NULL) return 5;
  printf("raw-open=%ld\n", raw_open(argv[1]));
  return 0;
}
"""

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  var code = p.waitForExit(120_000)
  if code == -1 and p.running:
    p.kill()
    discard p.waitForExit()
    code = -1
  let output = p.outputStream.readAll()
  p.close()
  (output, code)

proc envWith(extra: openArray[(string, string)]): StringTableRef =
  result = unmonitoredEnv()
  for (key, value) in extra: result[key] = value

proc line(output, key: string): string =
  for candidate in output.splitLines():
    if candidate.startsWith(key & "="):
      return candidate[key.len + 1 .. ^1]
  "(missing)"

proc u16(b: string; at: int): int = int(b[at].uint8) or (int(b[at+1].uint8) shl 8)
proc u32(b: string; at: int): uint64 =
  uint64(b[at].uint8) or (uint64(b[at+1].uint8) shl 8) or
    (uint64(b[at+2].uint8) shl 16) or (uint64(b[at+3].uint8) shl 24)
proc u64(b: string; at: int): uint64 = u32(b, at) or (u32(b, at + 4) shl 32)

proc dynsymTypes(path, name: string): seq[int] =
  ## The ELF symbol types (STT_*) of every defined `.dynsym` entry named
  ## `name` in the ELF64 little-endian file at `path`.
  let f = readFile(path)
  doAssert f.len > 64 and f[0 .. 3] == "\x7fELF" and f[4] == '\x02' and
    f[5] == '\x01', path & " is not ELF64 little-endian"
  let shoff = int(u64(f, 0x28))
  let shentsize = u16(f, 0x3a)
  let shnum = u16(f, 0x3c)
  for i in 0 ..< shnum:
    let sh = shoff + i * shentsize
    if u32(f, sh + 4) != 11: continue                    # SHT_DYNSYM
    let symoff = int(u64(f, sh + 0x18))
    let symsize = int(u64(f, sh + 0x20))
    let link = int(u32(f, sh + 0x28))
    let strsh = shoff + link * shentsize
    let stroff = int(u64(f, strsh + 0x18))
    var k = 0
    while k + 24 <= symsize:
      let s = symoff + k
      let nameAt = stroff + int(u32(f, s))
      let shndx = u16(f, s + 6)
      let info = int(f[s + 4].uint8)
      var e = nameAt
      while f[e] != '\0': inc e
      if shndx != 0 and f[nameAt ..< e] == name:
        result.add info and 0xf
      k += 24

proc cRuntimeReports(records: seq[MonitorRecord]; prefix: string): int =
  for r in records:
    if r.kind == mrCapabilityGap and prefix in r.detail and
        ";runtime=c-runtime" in r.detail:
      inc result

suite "io-mon Linux: the C runtime from the launcher's list":
  let work = createTempDir("io-mon-c-runtime-list-", "")
  let cc = getEnv("CC", "cc")
  let input = work / "input.txt"
  writeFile(input, "read through a raw open\n")
  writeFile(work / "hook.c", hookSource)
  writeFile(work / "decoy.c", decoySource)
  writeFile(work / "probe.c", probeSource)
  proc build(args: seq[string]) =
    let r = run(cc, args)
    checkpoint(r.output)
    require r.code == 0
  let anchorsHook = work / "libforeign_anchors.so"
  let dlsymHook = work / "libforeign_dlsym.so"
  let decoy = work / "libforeign_decoy.so"
  let probe = work / "probe"
  build(@["-shared", "-fPIC", "-DFOREIGN_DEFINES_ANCHORS", work / "hook.c",
    "-o", anchorsHook, "-ldl"])
  build(@["-shared", "-fPIC", "-DFOREIGN_DLSYM", work / "hook.c", "-o",
    dlsymHook, "-ldl"])
  build(@["-shared", "-fPIC", work / "decoy.c", "-o", decoy])
  build(@[work / "probe.c", "-o", probe, "-ldl"])

  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = buildTestCli(repoRoot)

  # Ground truth, unmonitored: the probe runs under each preload, and names
  # the C runtime it runs on.
  let bare = run(probe, @[input], envWith([("LD_PRELOAD", anchorsHook)]))
  checkpoint("unmonitored: " & bare.output)
  require bare.code == 0
  let libcPath = bare.output.line("libc")
  require libcPath.startsWith("/") and fileExists(libcPath)
  require parseInt(bare.output.line("raw-open")) >= 0
  let libcPrefix = exemptionPrefix(libcPath)
  let loaderPath = bare.output.line("loader")
  require loaderPath.startsWith("/") and fileExists(loaderPath)

  proc monitored(tag: string; preload: string;
                 extra: openArray[(string, string)] = [];
                 cliArgs: seq[string] = @[]): MonitorDepFile =
    let depfile = work / (tag & ".iomon")
    var env = @[("LD_PRELOAD", preload), ("REPRO_MONITOR_SHIM_LIB", shimLib)]
    for e in extra: env.add e
    let r = run(snoopBin, @["run", "--depfile", depfile] & cliArgs &
      @["--", probe, input], envWith(env))
    checkpoint(tag & ": " & r.output)
    check r.code == 0
    require fileExists(depfile)
    result = readMonitorDepFile(depfile)
    for rec in result.records:
      if rec.kind in {mrEventLoss, mrCapabilityGap}:
        checkpoint(tag & " " & $rec.kind & ": " & rec.detail)

  test "the anchors are plain functions in this glibc, not IFUNCs":
    for name in ["getpid", "getppid", "sched_yield"]:
      let types = dynsymTypes(libcPath, name)
      checkpoint(name & ": " & $types)
      check types.len > 0
      check types.allIt(it == 2)                         # STT_FUNC

  test "a preload that defines the anchor names is not the C runtime":
    let dep = monitored("anchors", anchorsHook)
    check dep.completeness == mcComplete
    # The preload's raw open was trapped: its code was patched.
    check dep.records.anyIt(it.path == input)
    check cRuntimeReports(dep.records, libcPrefix) > 0

  test "an interposed dlsym answering inside the loader is refused":
    let dep = monitored("loader", dlsymHook, [("FOREIGN_DLSYM", "loader")])
    check dep.completeness == mcComplete
    check cRuntimeReports(dep.records, libcPrefix) > 0
    # The loader is listed (reported as the covered loader): so accepting an
    # answer that lies in it without the `.dynsym` check would take a listed
    # image, and this case is what refuses that.
    check dep.records.anyIt(it.kind == mrCapabilityGap and
      exemptionPrefix(loaderPath) in it.detail and
      ";runtime=loader" in it.detail)

  test "an interposed dlsym answering with an unlisted library is refused":
    let dep = monitored("decoy", dlsymHook, [("FOREIGN_DLSYM", "decoy"),
      ("FOREIGN_DECOY", decoy)])
    check dep.completeness == mcComplete
    check cRuntimeReports(dep.records, libcPrefix) > 0

  test "two listed images that both hold leave the C runtime unidentified":
    let dep = monitored("two", anchorsHook,
      cliArgs = @["--exempt-image", anchorsHook])
    check dep.completeness == mcIncomplete
    check dep.records.anyIt(it.kind == mrEventLoss and
      "C runtime could not be identified" in it.detail)

  test "libc loaded through a symlinked directory is still located":
    let linked = work / "linked-lib"
    createDir(linked)
    createSymlink(libcPath, linked / extractFilename(libcPath))
    let dep = monitored("symlink", anchorsHook,
      [("LD_LIBRARY_PATH", linked)])
    check dep.completeness == mcComplete
    check cRuntimeReports(dep.records, libcPrefix) > 0
