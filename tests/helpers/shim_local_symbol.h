/* shim_local_symbol.h -- test-only: find a function the io-mon Linux shim
 * defines but does not export.
 *
 * The shim's version script keeps its internals out of the dynamic symbol
 * table, so a monitored program cannot reach them through `dlsym`
 * (src/io_mon/hooks/linux_preload_versions.map). A few tests still call one
 * of them on purpose, to drive a path the shim normally takes itself. They
 * find it here instead, in the shim file's own symbol table, relocated by
 * the load address `dl_iterate_phdr` reports. The published shim has no
 * such table (`scripts/build_shim.sh` strips it); these tests build theirs
 * with `IO_MON_SHIM_KEEP_SYMBOLS=1` (`buildPrivateLinuxShimWithSymbols`).
 *
 * shim_local_symbol(image, name): `image` is the path the shim was loaded
 * from, as the loader reports it, or NULL for the first loaded object whose
 * path contains "librepro_monitor_shim". Returns NULL when no such object is
 * loaded or it defines no function `name`. Not async-signal-safe. */
#ifndef IO_MON_TEST_SHIM_LOCAL_SYMBOL_H
#define IO_MON_TEST_SHIM_LOCAL_SYMBOL_H

/* dl_iterate_phdr is a GNU extension: <link.h> declares it only under
 * _GNU_SOURCE, which must be defined before the first system header. */
#ifndef _GNU_SOURCE
#error "define _GNU_SOURCE before including any header to use shim_local_symbol.h"
#endif

#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct shim_local_symbol_query {
  const char *image;
  const char *path;
  ElfW(Addr) base;
};

static int shim_local_symbol_find_image(struct dl_phdr_info *info, size_t size,
                                        void *data) {
  struct shim_local_symbol_query *q = data;
  (void)size;
  if (info->dlpi_name == NULL || info->dlpi_name[0] == '\0') return 0;
  if (q->image != NULL ? strcmp(info->dlpi_name, q->image) != 0
                       : strstr(info->dlpi_name, "librepro_monitor_shim") == NULL)
    return 0;
  q->path = info->dlpi_name;
  q->base = info->dlpi_addr;
  return 1;
}

static void *shim_local_symbol(const char *image, const char *name) {
  struct shim_local_symbol_query q = {image, NULL, 0};
  dl_iterate_phdr(shim_local_symbol_find_image, &q);
  if (q.path == NULL) return NULL;
  int fd = open(q.path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  if (fstat(fd, &st) != 0) { close(fd); return NULL; }
  unsigned char *file = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE,
                             fd, 0);
  close(fd);
  if (file == MAP_FAILED) return NULL;
  void *found = NULL;
  ElfW(Ehdr) *eh = (ElfW(Ehdr) *)file;
  ElfW(Shdr) *sh = (ElfW(Shdr) *)(file + eh->e_shoff);
  for (int s = 0; s < eh->e_shnum && found == NULL; s++) {
    if (sh[s].sh_type != SHT_SYMTAB) continue;
    const char *strtab = (const char *)(file + sh[sh[s].sh_link].sh_offset);
    ElfW(Sym) *syms = (ElfW(Sym) *)(file + sh[s].sh_offset);
    size_t count = sh[s].sh_size / sizeof(ElfW(Sym));
    for (size_t k = 0; k < count; k++) {
      /* ST_TYPE is the low four bits in either ELF class. */
      if ((syms[k].st_info & 0xf) != STT_FUNC || syms[k].st_shndx == SHN_UNDEF)
        continue;
      if (strcmp(strtab + syms[k].st_name, name) == 0) {
        found = (void *)(q.base + syms[k].st_value);
        break;
      }
    }
  }
  munmap(file, (size_t)st.st_size);
  return found;
}

#endif
