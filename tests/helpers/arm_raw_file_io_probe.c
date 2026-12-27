/* arm_raw_file_io_probe.c -- the shim's raw fstat and pread64, and its
 * exec-target classifier on top of them (src/io_mon/hooks/linux_raw_file_io.h,
 * src/io_mon/exec_image_injectability.h), run on their own for
 * tests/linux/test_io_mon_linux_arm_raw_file_io.nim.
 *
 *   fstat <path>             prints mode=<octal> size=<n> ino=<n>
 *   pread <path> <off> <n>   prints the n bytes read at <off>, in brackets
 *   interp <elf>             prints interp=<PT_INTERP, or nothing>, found
 *                            through the program headers at their own offset
 *   classify <path>          prints verdict=<IOMON_EXEC_*> <detail>
 *
 * `ct_raw_syscall6` below stands in for the shim's own of that name: the same
 * instruction and registers. Everything else is the shipped code. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long ct_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
                            long a5, long a6) {
#if defined(__arm__)
  register long r0 __asm__("r0") = a1;
  register long r1 __asm__("r1") = a2;
  register long r2 __asm__("r2") = a3;
  register long r3 __asm__("r3") = a4;
  register long r4 __asm__("r4") = a5;
  register long r5 __asm__("r5") = a6;
  register long r6 __asm__("r6") = nr;
  __asm__ volatile("push {r7}\n\tmov r7, r6\n\tsvc 0\n\tpop {r7}"
                   : "+r"(r0)
                   : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r6)
                   : "memory", "cc");
  return r0;
#else
#error "this probe is for 32-bit ARM"
#endif
}

#include "exec_image_injectability.h"
#include "linux_raw_file_io.h"

static int open_or_die(const char *path) {
  long fd = ct_exec_io_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    printf("open failed: %ld\n", fd);
    exit(3);
  }
  return (int)fd;
}

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *mode = argv[1], *path = argv[2];
  if (strcmp(mode, "fstat") == 0) {
    ct_kernel_stat st;
    memset(&st, 0xa5, sizeof st);
    long rc = ct_raw_fstat(open_or_die(path), &st);
    if (rc != 0) return 4;
    printf("mode=%o size=%llu ino=%llu\n", (unsigned)st.st_mode,
           (unsigned long long)st.st_size, (unsigned long long)st.st_ino);
    return 0;
  }
  if (strcmp(mode, "pread") == 0 && argc == 5) {
    char buf[64];
    unsigned long offset = strtoul(argv[3], NULL, 10);
    unsigned long want = strtoul(argv[4], NULL, 10);
    if (want > sizeof buf) return 2;
    long n = ct_raw_pread64(open_or_die(path), buf, want, offset);
    if (n < 0) return 4;
    printf("[%.*s]\n", (int)n, buf);
    return 0;
  }
  if (strcmp(mode, "interp") == 0) {
    int fd = open_or_die(path);
    ElfW(Ehdr) eh;
    if (ct_raw_pread64(fd, &eh, sizeof eh, 0) != (long)sizeof eh) return 4;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
      ElfW(Phdr) ph;
      if (ct_raw_pread64(fd, &ph, sizeof ph, eh.e_phoff + i * sizeof ph) !=
          (long)sizeof ph)
        return 4;
      if (ph.p_type != PT_INTERP) continue;
      char name[256];
      if (ph.p_filesz == 0 || ph.p_filesz > sizeof name) return 5;
      if (ct_raw_pread64(fd, name, ph.p_filesz, ph.p_offset) !=
          (long)ph.p_filesz)
        return 4;
      printf("interp=%.*s\n", (int)ph.p_filesz - 1, name);
      return 0;
    }
    printf("interp=\n");
    return 0;
  }
  if (strcmp(mode, "classify") == 0) {
    char detail[1024];
    int verdict = iomon_exec_image_classify(&ct_exec_raw_io, AT_FDCWD, path, 0,
                                            NULL, detail, sizeof detail);
    printf("verdict=%d %s\n", verdict, detail);
    return 0;
  }
  return 2;
}
