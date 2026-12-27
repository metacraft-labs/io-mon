/* Raw fstat and pread64 for the Linux shim, and the exec-target classifier's
 * file access (exec_image_injectability.h) made of raw system calls.
 *
 * Two of these calls are not the same call on every architecture the shim
 * supports (x86-64, AArch64, 32-bit ARM EABI), so they are written once, here:
 *
 *   fstat.  The structure a system call fills is the KERNEL's. On x86-64 and
 *   AArch64 the C library's `struct stat` is that structure for SYS_fstat. On
 *   32-bit ARM it is not: SYS_fstat there fills an older structure with
 *   16-bit modes at another offset, and the C library's `struct stat` has the
 *   layout of neither. SYS_fstat64 with `struct stat64` is the pair that
 *   agrees (arch/arm/include/uapi/asm/stat.h).
 *
 *   pread64.  A 64-bit argument on 32-bit ARM EABI takes an even/odd pair of
 *   registers. The offset is the fourth argument, r3 would be odd, so r3 is
 *   skipped and the offset goes in r4 and r5, in the order the two halves
 *   have in memory (syscall(2), "Architecture-specific requirements"). An
 *   offset passed in r3 is ignored, and the read is made at offset 0.
 *
 * The includer provides `ct_raw_syscall6(nr, a1 .. a6)`, returning what the
 * kernel does (-errno on failure), and includes exec_image_injectability.h
 * first. Everything is `static`; nothing here touches errno. */
#ifndef IOMON_LINUX_RAW_FILE_IO_H
#define IOMON_LINUX_RAW_FILE_IO_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(SYS_fstat64)
typedef struct stat64 ct_kernel_stat;
#define CT_SYS_FSTAT SYS_fstat64
#else
typedef struct stat ct_kernel_stat;
#define CT_SYS_FSTAT SYS_fstat
#endif
#if defined(__arm__)
/* The kernel writes 104 bytes, with the mode at 16. */
_Static_assert(offsetof(ct_kernel_stat, st_mode) == 16 &&
                   sizeof(ct_kernel_stat) >= 104,
               "ct_kernel_stat is not the kernel's struct stat64");
#endif

static long ct_raw_fstat(long fd, ct_kernel_stat *st) {
  return ct_raw_syscall6(CT_SYS_FSTAT, fd, (long)st, 0, 0, 0, 0);
}

/* `offset` is unsigned: on a 32-bit build an ELF32 file offset uses all 32
 * bits, and its upper half is then zero, not a sign. */
static long ct_raw_pread64(long fd, void *buf, unsigned long len,
                           unsigned long offset) {
#if defined(__arm__) && defined(__ARMEB__)
  return ct_raw_syscall6(SYS_pread64, fd, (long)buf, (long)len, 0, 0,
                         (long)offset);
#elif defined(__arm__)
  return ct_raw_syscall6(SYS_pread64, fd, (long)buf, (long)len, 0,
                         (long)offset, 0);
#else
  return ct_raw_syscall6(SYS_pread64, fd, (long)buf, (long)len, (long)offset,
                         0, 0);
#endif
}

static long ct_exec_io_openat(int dirfd, const char *path, int flags) {
  /* O_LARGEFILE: the kernel runs an image of 2 GiB or more, and a 32-bit
   * process may open one only with this flag. It is 0 on 64-bit builds. */
  return ct_raw_syscall6(SYS_openat, dirfd, (long)path, flags | O_LARGEFILE, 0,
                         0, 0);
}
static long ct_exec_io_pread(int fd, void *buf, unsigned long len,
                             long offset) {
  long n;
  do {
    n = ct_raw_pread64(fd, buf, len, (unsigned long)offset);
  } while (n == -EINTR);
  return n;
}
static long ct_exec_io_is_regular(int fd) {
  ct_kernel_stat st;
  long rc = ct_raw_fstat(fd, &st);
  return rc < 0 ? rc : (S_ISREG(st.st_mode) ? 1 : 0);
}
static long ct_exec_io_access_x(int dirfd, const char *path) {
  return ct_raw_syscall6(SYS_faccessat, dirfd, (long)path, X_OK, 0, 0, 0);
}
static void ct_exec_io_close(int fd) {
  (void)ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
}
static const iomon_exec_io ct_exec_raw_io = {
  ct_exec_io_openat, ct_exec_io_pread, ct_exec_io_is_regular,
  ct_exec_io_access_x, ct_exec_io_close
};

#endif /* IOMON_LINUX_RAW_FILE_IO_H */
