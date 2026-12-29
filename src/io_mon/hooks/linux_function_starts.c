/* WHERE A FUNCTION STARTS, FROM THE IMAGE'S UNWIND TABLE (Linux).
 *
 * The pass over excluded images (linux_preload_runtime.nim,
 * `visitExcludedImageSyscalls`) decodes only the code around each `0f 05`
 * byte pair, not a whole executable section: a 100 MB runtime library such
 * as libLLVM takes about a second to decode in full, and a byte search for
 * the pair takes a few tens of milliseconds. The decoder must still start on
 * an instruction boundary, or a `0f 05` inside a longer instruction reads as
 * a `syscall` and patching it corrupts the instruction. The start of a
 * function is such a boundary, and every image built with unwind tables
 * lists its functions' starts in `.eh_frame_hdr`: a table sorted by start
 * address that the unwinder binary-searches, found through the image's
 * PT_GNU_EH_FRAME program header.
 *
 * Format: the Linux Standard Base Core Specification, "Exception Frames",
 * section 10.6.2 "The .eh_frame_hdr section"
 * (https://refspecs.linuxfoundation.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic/ehframechpt.html)
 * and the DWARF pointer encodings it uses (DW_EH_PE_*, same chapter, 10.5).
 * GNU ld, gold, lld and mold all write the search table as
 * DW_EH_PE_datarel | DW_EH_PE_sdata4 entries; any other encoding, or an image
 * without the header, gives no answer, and the caller decodes from the start
 * of the section instead, as the startup scan does.
 *
 * Only the table is read, never an FDE, and every read stays inside the
 * PT_GNU_EH_FRAME segment the loader mapped. Called from the scan, outside
 * any signal handler; dl_iterate_phdr takes the loader's lock. */

#define _GNU_SOURCE
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CT_FS_HIDDEN __attribute__((visibility("hidden")))

/* DWARF exception-header pointer encodings (LSB Core, 10.5.1). */
/* linux_preload_runtime.nim: non-zero when dl_iterate_phdr would wait for ever
 * for a lock held by no thread of this process. */
extern int ct_linux_loader_lock_orphaned(void) CT_FS_HIDDEN;

#define CT_DW_EH_PE_omit 0xff
#define CT_DW_EH_PE_udata4 0x03
#define CT_DW_EH_PE_sdata4 0x0b
#define CT_DW_EH_PE_pcrel 0x10
#define CT_DW_EH_PE_datarel 0x30

struct ct_fs_query {
  uintptr_t address;
  uintptr_t hdr;      /* the .eh_frame_hdr of the image holding `address` */
  uintptr_t hdr_size; /* its PT_GNU_EH_FRAME p_memsz */
};

static int ct_fs_find_image(struct dl_phdr_info *info, size_t size,
                            void *data) {
  (void)size;
  struct ct_fs_query *q = (struct ct_fs_query *)data;
  int holds = 0;
  const ElfW(Phdr) *eh = NULL;
  for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
    if (ph->p_type == PT_LOAD) {
      uintptr_t lo = info->dlpi_addr + ph->p_vaddr;
      if (q->address >= lo && q->address - lo < ph->p_memsz) holds = 1;
    } else if (ph->p_type == PT_GNU_EH_FRAME) {
      eh = ph;
    }
  }
  if (!holds) return 0;
  if (eh != NULL) {
    q->hdr = info->dlpi_addr + eh->p_vaddr;
    q->hdr_size = eh->p_memsz;
  }
  return 1; /* the image is found, with or without a header */
}

static int32_t ct_fs_sdata4(uintptr_t at) {
  int32_t v;
  memcpy(&v, (const void *)at, sizeof(v));
  return v;
}

/* The highest function start listed in the unwind table of the image that
 * holds `address` that is at most `address` and at least `floor`; `floor`
 * when the image lists none there or has no table this reads. */
CT_FS_HIDDEN unsigned long
ct_linux_function_start(unsigned long address, unsigned long floor) {
  if (address < floor || ct_linux_loader_lock_orphaned()) return floor;
  struct ct_fs_query q;
  memset(&q, 0, sizeof(q));
  q.address = (uintptr_t)address;
  dl_iterate_phdr(ct_fs_find_image, &q);
  if (q.hdr == 0 || q.hdr_size < 12) return floor;
  const unsigned char *h = (const unsigned char *)q.hdr;
  /* version, eh_frame_ptr_enc, fde_count_enc, table_enc */
  if (h[0] != 1) return floor;
  unsigned char ptr_enc = h[1], count_enc = h[2], table_enc = h[3];
  if (table_enc != (CT_DW_EH_PE_datarel | CT_DW_EH_PE_sdata4)) return floor;
  uintptr_t at = q.hdr + 4;
  /* eh_frame_ptr: skipped; only its size matters. */
  if (ptr_enc == CT_DW_EH_PE_omit) return floor;
  if ((ptr_enc & 0x0f) != CT_DW_EH_PE_sdata4 &&
      (ptr_enc & 0x0f) != CT_DW_EH_PE_udata4)
    return floor;
  at += 4;
  if (count_enc != CT_DW_EH_PE_udata4 && count_enc != CT_DW_EH_PE_sdata4)
    return floor;
  uint32_t count;
  memcpy(&count, (const void *)at, sizeof(count));
  at += 4;
  /* Each entry is (initial_location, fde_address), both sdata4 relative to
   * the header's start; the table must lie inside the segment. */
  uintptr_t table = at;
  uintptr_t end = q.hdr + q.hdr_size;
  if (table > end || count > (end - table) / 8) return floor;
  if (count == 0) return floor;
  /* The last entry whose start is <= address. */
  size_t lo = 0, hi = count; /* answer in [lo, hi) once found */
  int found = 0;
  size_t best = 0;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    uintptr_t start = q.hdr + (intptr_t)ct_fs_sdata4(table + mid * 8);
    if (start <= q.address) {
      best = mid;
      found = 1;
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  if (!found) return floor;
  uintptr_t start = q.hdr + (intptr_t)ct_fs_sdata4(table + best * 8);
  return start >= floor ? (unsigned long)start : floor;
}
