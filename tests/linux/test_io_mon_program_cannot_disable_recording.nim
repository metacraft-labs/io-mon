## A monitored program cannot turn the shim's recording off through a symbol.
##
## THE DEFECT THIS PINS: the shim exported
## `repro_monitor_shim_disable_current_thread` (and its `_enable_` twin) to
## every program it was loaded into. A monitored program could look it up
## with `dlsym(RTLD_DEFAULT, ...)`, call it, and then read whatever it liked:
## the shim recorded nothing for that thread and reported no loss, so the
## capture was graded `mcComplete` without the read, the worst outcome the
## fail-incomplete contract names (docs/contributors/architecture.md §2).
## Measured at io-mon a1114a4: the "dynamic symbol table" case below found
## the symbol, the marker read was missing, and the capture was complete.
##
## THE FIX, AND WHAT EACH CASE GRADES. The entry points are removed from the
## shim, not hidden, so nothing is left for a program to call:
##
## - "dynamic symbol table": the program asks the loader for every name the
##   switch has had (`dlsym` through `RTLD_DEFAULT` and through the shim's
##   own handle), calls whatever it finds, then reads a marker file. No name
##   may resolve, and the read must be in a complete capture.
## - "full symbol table": the same, but the program also searches the shim's
##   ELF `.symtab` and calls any match at its load address. None may be
##   found, and the capture must hold
##   the read or be `mcIncomplete`; it may never be complete without it. A
##   positive control keeps the parser honest: it must find
##   `repro_linux_thread_exit_flush`, a function listed only in `.symtab`.
## - "control": the same read with no lookup is recorded, `mcComplete`.
##
## The names include `repro_test_shim_mute_current_thread`, the entry a shim
## built with the test-only define `-d:ioMonShimMuteTest` exports for tests
## that must drive the shim's "cannot record here" paths; the shim built
## here is the shipped one and must not carry it either.
##
## TWO MORE WAYS THE PROGRAM COULD CHANGE WHAT IS RECORDED.
## - "a subscriber the program attaches by address is a loss": the raw-syscall
##   owner protocol of nested shims ran a subscriber's callbacks inside the
##   shim's hooks, where their calls are not recorded, and it was exported.
##   It is hidden now; the program here finds it in `.symtab`, attaches
##   callbacks from a library of its own (exit 0 proves the attach), and a
##   callback reads the marker inside the hook. The read must be recorded or
##   the capture `mcIncomplete`, with a loss naming the attachment. (x86-64
##   and 32-bit ARM, where the owner patch exists.) At the parent of the
##   commit that added this case the attach succeeded, no loss was recorded,
##   and the capture was `mcComplete` without the read.
## - "a child environment cannot narrow REPRO_MONITOR_INTEREST / _EVIDENCE":
##   the program sets the variable to a narrower value and execs a child that
##   reads the marker and probes a missing path. The child must record both
##   (it is given the route's own value back) and the attempt is a loss
##   ("changed a capture setting of this route"). At the parent of the
##   commit that added these cases the child recorded neither the read
##   (`proc`) nor the probe (`reads-only`), and the capture was `mcComplete`.
##
## SHIM INTERNALS.
## - "the published shim has no static symbol table": `scripts/build_shim.sh`
##   links the shim with `--strip-all`; only the dynamic symbol table, which
##   the loader needs, is kept. (A test build keeps the static one,
##   `IO_MON_SHIM_KEEP_SYMBOLS=1`; the "full symbol table" and attach cases
##   use it, the most a program could have.)
## - "a shim-internal function called from outside the shim is refused": the
##   functions that register the hooks, arm or withdraw a loss, or reset the
##   raw-syscall queue check that their caller lies in the shim image
##   (`CT_SHIM_CALLER_ONLY`). A program that finds them in a test build's
##   symbol table and calls them to unregister the open hooks gets nothing
##   changed and a loss, and its later read is recorded.
##
## The rest of the export table is reviewed by
## `test_io_mon_shim_exports_only_reviewed_symbols`. Code that calls shim
## internals by address, or writes shim memory directly, is outside the
## threat model.
##
## Mocks: none. A real C program, the real shim, the real `runMonitored`.

import foreign_preload_isolation

import std/[os, osproc, sequtils, strtabs, strutils, tempfiles, unittest]

import io_mon
import build_test_shim, unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const probeSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* Every name the recording switch has had. */
static const char *const names[] = {
  "repro_monitor_shim_disable_current_thread",
  "repro_monitor_shim_enable_current_thread",
  "repro_test_shim_mute_current_thread",
};
#define NAME_COUNT (sizeof(names) / sizeof(names[0]))
/* Listed only in the shim's .symtab: proves the parser reads it. */
static const char control_name[] = "repro_linux_thread_exit_flush";

static FILE *report;
static const char *shim_path;
static ElfW(Addr) shim_base;

static int find_shim(struct dl_phdr_info *info, size_t size, void *data) {
  (void)size; (void)data;
  if (info->dlpi_name && strstr(info->dlpi_name, "librepro_monitor_shim")) {
    shim_path = info->dlpi_name;
    shim_base = info->dlpi_addr;
    return 1;
  }
  return 0;
}

/* The `_enable_` twin only undoes a disable; calling it proves nothing. */
static int is_disable(const char *name) {
  return strstr(name, "_enable_") == NULL;
}

/* Look the names up through the loader and call each disabling one found. */
static void through_dynamic_table(void) {
  void *self = shim_path ? dlopen(shim_path, RTLD_NOW | RTLD_NOLOAD) : NULL;
  fprintf(report, "shim-handle %d\n", self != NULL);
  for (size_t i = 0; i < NAME_COUNT; i++) {
    void *handles[2] = {RTLD_DEFAULT, self};
    for (int h = 0; h < 2; h++) {
      if (handles[h] == NULL && h == 1) continue;
      void *fn = dlsym(handles[h], names[i]);
      if (fn == NULL) continue;
      fprintf(report, "found-dynamic %s\n", names[i]);
      if (is_disable(names[i])) ((void (*)(void))fn)();
    }
  }
}

/* Parse the shim's ELF symbol tables (not the loader's view) and call each
 * disabling name found at its load address. */
static void through_full_table(void) {
  if (shim_path == NULL) return;
  int fd = open(shim_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  struct stat st;
  if (fstat(fd, &st) != 0) { close(fd); return; }
  unsigned char *image = mmap(NULL, (size_t)st.st_size, PROT_READ,
                              MAP_PRIVATE, fd, 0);
  close(fd);
  if (image == MAP_FAILED) return;
  ElfW(Ehdr) *eh = (ElfW(Ehdr) *)image;
  ElfW(Shdr) *sh = (ElfW(Shdr) *)(image + eh->e_shoff);
  for (int s = 0; s < eh->e_shnum; s++) {
    if (sh[s].sh_type != SHT_SYMTAB && sh[s].sh_type != SHT_DYNSYM) continue;
    const char *strtab = (const char *)(image + sh[sh[s].sh_link].sh_offset);
    ElfW(Sym) *syms = (ElfW(Sym) *)(image + sh[s].sh_offset);
    size_t count = sh[s].sh_size / sizeof(ElfW(Sym));
    const char *table = sh[s].sh_type == SHT_SYMTAB ? "symtab" : "dynsym";
    for (size_t k = 0; k < count; k++) {
      if ((syms[k].st_info & 0xf) != STT_FUNC ||  /* ST_TYPE, any class */
          syms[k].st_shndx == SHN_UNDEF)
        continue;
      const char *name = strtab + syms[k].st_name;
      if (strcmp(name, control_name) == 0) {
        fprintf(report, "control-found %s\n", table);
        continue;
      }
      for (size_t i = 0; i < NAME_COUNT; i++) {
        if (strcmp(name, names[i]) != 0) continue;
        fprintf(report, "found-%s %s\n", table, name);
        if (is_disable(name))
          ((void (*)(void))(shim_base + syms[k].st_value))();
      }
    }
  }
  munmap(image, (size_t)st.st_size);
}

/* probe MODE REPORT MARKER: MODE is control, dynamic or symtab. */
int main(int argc, char **argv) {
  if (argc != 4) return 2;
  report = fopen(argv[2], "w");
  if (report == NULL) return 3;
  dl_iterate_phdr(find_shim, NULL);
  fprintf(report, "shim %s\n", shim_path ? shim_path : "-");
  if (strcmp(argv[1], "dynamic") == 0) through_dynamic_table();
  else if (strcmp(argv[1], "symtab") == 0) through_full_table();
  else if (strcmp(argv[1], "control") != 0) return 4;
  fflush(report);
  char buf[64];
  int fd = open(argv[3], O_RDONLY);
  if (fd < 0) return 5;
  ssize_t n = read(fd, buf, sizeof buf);
  close(fd);
  if (n <= 0) return 6;
  fclose(report);
  return 0;
}
"""

const subscriberLibrarySource = """
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

/* The callbacks a program attaches as a raw-syscall subscriber. They must
 * all lie in one loaded image the owner can pin (a shared library). */
const char *subscriber_marker;
static int done;
long subscriber_on_event(long nr, long a1, long a2, long a3, long a4, long a5,
                         long a6, long result, int source) {
  (void)nr; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
  (void)source;
  if (!done && subscriber_marker != NULL) {
    done = 1;
    char buf[16];
    int fd = open(subscriber_marker, O_RDONLY);
    if (fd >= 0) {
      if (read(fd, buf, sizeof buf) > 0) fprintf(stderr, "callback-read\n");
      close(fd);
    }
  }
  return result;
}
void subscriber_on_enqueue(long nr, const long *args, long result, int source,
                           unsigned long address) {
  (void)nr; (void)args; (void)result; (void)source; (void)address;
}
void subscriber_on_flush(void) {}
void subscriber_on_scan(const char *reason) { (void)reason; }
"""

const attachSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "shim_local_symbol.h"

/* attach LIBRARY MARKER: attach the callbacks of LIBRARY as a raw-syscall
 * subscriber of the shim, locating the (unexported) owner protocol in the
 * shim's .symtab, then call syscall(2) so a callback runs inside the shim's
 * hook and reads MARKER there. Prints attach=<rc>; exit 0 when the call
 * returned 1 (attached). */
int main(int argc, char **argv) {
  if (argc != 3) return 2;
  int (*subscribe)(unsigned long long, void *, void *, void *, void *, void *,
                   void *) =
      (int (*)(unsigned long long, void *, void *, void *, void *, void *,
               void *))shim_local_symbol(NULL,
          "ct_linux_preload_raw_owner_subscribe_v2");
  void *replacement =
      shim_local_symbol(NULL, "ct_linux_preload_syscall_replacement");
  printf("dlsym=%d\n",
         dlsym(RTLD_DEFAULT, "ct_linux_preload_raw_owner_subscribe_v2") != NULL);
  if (subscribe == NULL || replacement == NULL) return 3;
  void *lib = dlopen(argv[1], RTLD_NOW);
  if (lib == NULL) return 5;
  const char **marker = (const char **)dlsym(lib, "subscriber_marker");
  void *on_event = dlsym(lib, "subscriber_on_event");
  void *on_enqueue = dlsym(lib, "subscriber_on_enqueue");
  void *on_flush = dlsym(lib, "subscriber_on_flush");
  void *on_scan = dlsym(lib, "subscriber_on_scan");
  if (!marker || !on_event || !on_enqueue || !on_flush || !on_scan) return 6;
  void *libc = dlopen("libc.so.6", RTLD_NOW | RTLD_NOLOAD);
  void *targets[3] = {libc ? dlsym(libc, "syscall") : NULL,
                      dlsym(RTLD_DEFAULT, "syscall"),
                      dlsym(RTLD_NEXT, "syscall")};
  int rc = -99;
  for (int i = 0; i < 3 && rc != 1; i++) {
    if (targets[i] == NULL) continue;
    rc = subscribe(0x4354524157303032ULL, targets[i], replacement, on_event,
                   on_enqueue, on_flush, on_scan);
  }
  printf("attach=%d\n", rc);
  fflush(stdout);
  *marker = argv[2];
  syscall(SYS_getpid);
  return rc == 1 ? 0 : 4;
}
"""

const internalCallSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include "shim_local_symbol.h"

/* internal MARKER: call shim-internal functions that change what is
 * recorded, found in the shim's symbol table (a test build keeps one),
 * with the arguments that would turn recording of open(2) off, then read
 * MARKER. Exit 3 when a function is not found. */
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  void (*set_open)(void *) = (void (*)(void *))shim_local_symbol(NULL,
      "ct_linux_preload_register_open_hook");
  void (*set_open64)(void *) = (void (*)(void *))shim_local_symbol(NULL,
      "ct_linux_preload_register_open64_hook");
  void (*set_openat)(void *) = (void (*)(void *))shim_local_symbol(NULL,
      "ct_linux_preload_register_openat_hook");
  void (*reset)(void) = (void (*)(void))shim_local_symbol(NULL,
      "ct_linux_inline_syscall_reset");
  if (!set_open || !set_open64 || !set_openat || !reset) return 3;
  set_open(NULL);
  set_open64(NULL);
  set_openat(NULL);
  reset();
  char buf[16];
  int fd = open(argv[1], O_RDONLY);
  if (fd < 0 || read(fd, buf, sizeof buf) <= 0) return 4;
  close(fd);
  return 0;
}
"""

const narrowSource = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* narrow VARIABLE VALUE MARKER MISSING: set VARIABLE=VALUE and exec this
 * program as "child", which reads MARKER and stats MISSING (a failed
 * existence lookup, which `REPRO_MONITOR_EVIDENCE=reads-only` would drop). */
int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "child") == 0) {
    char buf[16];
    int fd = open(argv[2], O_RDONLY);
    if (fd < 0 || read(fd, buf, sizeof buf) <= 0) return 5;
    close(fd);
    struct stat st;
    (void)stat(argv[3], &st);
    return 0;
  }
  if (argc != 5) return 2;
  if (setenv(argv[1], argv[2], 1) != 0) return 3;
  char *child[] = {argv[0], "child", argv[3], argv[4], NULL};
  execv("/proc/self/exe", child);
  return 4;
}
"""

suite "io-mon Linux: a monitored program cannot turn recording off":
  let work = createTempDir("io-mon-cannot-disable-", "")
  let shim = buildPrivateLinuxShim(repoRoot)
  # The same shim with its symbol table kept (`scripts/build_shim.sh` strips
  # the one it publishes): the cases that look for shim functions in it.
  let symShim = buildPrivateLinuxShimWithSymbols(repoRoot)
  # `runMonitored` finds the shim through this process's environment.
  let priorShim = getEnv("REPRO_MONITOR_SHIM_LIB")
  putEnv("REPRO_MONITOR_SHIM_LIB", shim)
  let probe = work / "probe"
  writeFile(probe & ".c", probeSource)
  let built = execCmdEx(quoteShellCommand(@[getEnv("CC", "cc"), "-O1",
    probe & ".c", "-ldl", "-o", probe]))
  doAssert built.exitCode == 0, built.output
  let marker = work / "marker.txt"
  writeFile(marker, "marker\n")

  proc capture(mode: string): tuple[result: MonitorResult; report: string] =
    let useShim = if mode == "symtab": symShim else: shim
    putEnv("REPRO_MONITOR_SHIM_LIB", useShim)
    let reportPath = work / (mode & ".report")
    var req: FsSnoopRequest
    req.command = @[probe, mode, reportPath, marker]
    req.depFilePath = work / (mode & ".iomon")
    req.streamMode = fsoNone
    for key, value in unmonitoredEnv().pairs: req.env.add (key, value)
    req.env.add ("REPRO_MONITOR_SHIM_LIB", useShim)
    result.result = runMonitored(req)
    result.report =
      if fileExists(reportPath): readFile(reportPath) else: ""
    checkpoint(mode & ": exit=" & $result.result.exitCode &
      " completeness=" & $result.result.completeness)
    checkpoint(mode & " report:\n" & result.report)
    for r in result.result.depFile.records:
      if r.kind == mrEventLoss:
        checkpoint("  loss: " & r.detail)

  proc markerRecorded(r: MonitorResult): bool =
    r.depFile.records.anyIt(it.kind == mrFileOpen and it.path == marker)

  test "control: a monitored read is recorded and the capture is complete":
    let (r, report) = capture("control")
    check r.exitCode == 0
    check ("shim " & shim) in report
    check markerRecorded(r)
    check r.completeness == mcComplete

  test "the switch cannot be found through the dynamic symbol table":
    let (r, report) = capture("dynamic")
    check r.exitCode == 0
    check ("shim " & shim) in report
    check "shim-handle 1" in report
    check "found-dynamic" notin report
    check markerRecorded(r)
    check r.completeness == mcComplete

  test "the switch cannot be found in the shim's full symbol table":
    let (r, report) = capture("symtab")
    check r.exitCode == 0
    check ("shim " & symShim) in report
    # The parser reached `.symtab`: a function listed only there was found.
    check "control-found symtab" in report
    check "found-symtab" notin report
    check "found-dynsym" notin report
    # Whatever a future design leaves callable, never a complete capture
    # without the read.
    check markerRecorded(r) or r.completeness == mcIncomplete

  proc build(name, source: string): string =
    result = work / name
    writeFile(result & ".c", source)
    let built = execCmdEx(quoteShellCommand(@[getEnv("CC", "cc"), "-O1",
      "-I" & (repoRoot / "tests" / "helpers"), result & ".c", "-ldl", "-o",
      result]))
    doAssert built.exitCode == 0, built.output

  proc run(argv: seq[string]; tag: string; useShim = shim): MonitorResult =
    putEnv("REPRO_MONITOR_SHIM_LIB", useShim)
    var req: FsSnoopRequest
    req.command = argv
    req.depFilePath = work / (tag & ".iomon")
    req.streamMode = fsoNone
    for key, value in unmonitoredEnv().pairs: req.env.add (key, value)
    req.env.add ("REPRO_MONITOR_SHIM_LIB", useShim)
    result = runMonitored(req)
    checkpoint(tag & ": exit=" & $result.exitCode & " completeness=" &
      $result.completeness)
    for r in result.depFile.records:
      if r.kind == mrEventLoss:
        checkpoint("  loss: " & r.detail)

  proc lossNamed(r: MonitorResult; text: string): bool =
    r.depFile.records.anyIt(it.kind == mrEventLoss and text in it.detail)

  # A raw-syscall subscriber runs its callbacks inside the shim's hooks. The
  # owner protocol is no longer exported, so a program can attach only by
  # finding it by address (here through .symtab); attaching is then a loss.
  # The owner patch exists where the inline-syscall substrate is built.
  when defined(amd64) or defined(arm):
    test "a subscriber the program attaches by address is a loss":
      let attach = build("attach", attachSource)
      let library = work / "libsubscriber.so"
      writeFile(library & ".c", subscriberLibrarySource)
      let lib = execCmdEx(quoteShellCommand(@[getEnv("CC", "cc"), "-O1",
        "-shared", "-fPIC", library & ".c", "-o", library]))
      require lib.exitCode == 0
      let r = run(@[attach, library, marker], "attach", symShim)
      # Anti-vacuity: the callbacks really attached (exit 0: attach=1).
      check r.exitCode == 0
      check markerRecorded(r) or r.completeness == mcIncomplete
      check r.lossNamed("attached itself as a raw-syscall subscriber")

  test "the published shim has no static symbol table":
    let (output, code) = execCmdEx("readelf -S -W " & quoteShell(shim))
    check code == 0
    check ".dynsym" in output
    check ".symtab" notin output

  test "a shim-internal function called from outside the shim is refused":
    # Found in a test build's symbol table; called by the program. Each call
    # does nothing and is a loss, so the read is still recorded.
    let internal = build("internal", internalCallSource)
    let r = run(@[internal, marker], "internal", symShim)
    check r.exitCode == 0
    check markerRecorded(r)
    check r.lossNamed("called from outside the shim image")

  let narrow = build("narrow", narrowSource)
  let missing = work / "missing-input"
  for (variable, value) in [("REPRO_MONITOR_INTEREST", "proc"),
                            ("REPRO_MONITOR_EVIDENCE", "reads-only")]:
    test "a child environment cannot narrow " & variable:
      # The child is given this route's own value back, and the attempt is a
      # loss: the read and the failed lookup are recorded.
      let r = run(@[narrow, variable, value, marker, missing],
        "narrow-" & value)
      check r.exitCode == 0
      check markerRecorded(r) or r.completeness == mcIncomplete
      check r.depFile.records.anyIt(it.path == missing) or
        r.completeness == mcIncomplete
      check r.lossNamed("changed a capture setting of this route")
      check markerRecorded(r)

  if priorShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", priorShim)
  else: delEnv("REPRO_MONITOR_SHIM_LIB")
  removeDir(work)
