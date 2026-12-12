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
## - "full symbol table": the same, but the program looks for the names where
##   the loader does not: it parses the shim's ELF `.symtab` (the shipped
##   shim is not stripped, so its local and hidden functions are listed there)
##   and calls any match at its load address. That is how a hidden function
##   would still be reached. None may be found, and the capture must hold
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
## Not covered here: program code that runs inside a hook (a signal handler
## that interrupts one) and leaves it with a longjmp; that is reported as a
## loss, not prevented (`test_io_mon_program_leaves_a_hook`, and
## issues/2026-12-12-linux-signal-handler-inside-a-hook-runs-unrecorded.md).
## The rest of the export table is reviewed by
## `test_io_mon_shim_exports_only_reviewed_symbols`.
##
## Not covered, by design: a program that writes the shim's per-thread
## counter directly (its address can be worked out from `.symtab` and the
## thread's TLS block). That is arbitrary in-process memory corruption, which
## can equally unpatch hooks or forge records; an in-process monitor cannot
## defend against it, and it is outside io-mon's default threat model, like
## an adversarial raw syscall.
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

suite "io-mon Linux: a monitored program cannot turn recording off":
  let work = createTempDir("io-mon-cannot-disable-", "")
  let shim = buildPrivateLinuxShim(repoRoot)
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
    let reportPath = work / (mode & ".report")
    var req: FsSnoopRequest
    req.command = @[probe, mode, reportPath, marker]
    req.depFilePath = work / (mode & ".iomon")
    req.streamMode = fsoNone
    for key, value in unmonitoredEnv().pairs: req.env.add (key, value)
    req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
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
    check ("shim " & shim) in report
    # The parser reached `.symtab`: a function listed only there was found.
    check "control-found symtab" in report
    check "found-symtab" notin report
    check "found-dynsym" notin report
    # Whatever a future design leaves callable, never a complete capture
    # without the read.
    check markerRecorded(r) or r.completeness == mcIncomplete

  if priorShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", priorShim)
  else: delEnv("REPRO_MONITOR_SHIM_LIB")
  removeDir(work)
