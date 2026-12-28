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
 *   agrees (arch/arm/include/uapi/asm/stat.h). fstatfs and the four id calls
 *   of the classifier's secure-execution check are likewise their 64-bit and
 *   32-bit-id variants where the ABI has them: SYS_fstatfs64 into
 *   `struct statfs64`, and SYS_getuid32 and its siblings.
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
#include <sys/statfs.h>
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

#if defined(SYS_fstatfs64)
typedef struct statfs64 ct_kernel_statfs;
#define CT_RAW_FSTATFS(fd, buf)                                               \
  ct_raw_syscall6(SYS_fstatfs64, (fd), sizeof(ct_kernel_statfs), (long)(buf), \
                  0, 0, 0)
#else
typedef struct statfs ct_kernel_statfs;
#define CT_RAW_FSTATFS(fd, buf) \
  ct_raw_syscall6(SYS_fstatfs, (fd), (long)(buf), 0, 0, 0, 0)
#endif
#if defined(SYS_getuid32)
#define CT_SYS_GETUID SYS_getuid32
#define CT_SYS_GETEUID SYS_geteuid32
#define CT_SYS_GETGID SYS_getgid32
#define CT_SYS_GETEGID SYS_getegid32
#else
#define CT_SYS_GETUID SYS_getuid
#define CT_SYS_GETEUID SYS_geteuid
#define CT_SYS_GETGID SYS_getgid
#define CT_SYS_GETEGID SYS_getegid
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
static long ct_exec_io_owner(int fd, unsigned *mode, unsigned *uid,
                             unsigned *gid) {
  ct_kernel_stat st;
  long rc = ct_raw_fstat(fd, &st);
  if (rc < 0) return rc;
  *mode = (unsigned)st.st_mode;
  *uid = (unsigned)st.st_uid;
  *gid = (unsigned)st.st_gid;
  return 0;
}
static long ct_exec_io_nosuid(int fd) {
  /* f_flags carries the ST_* mount flags (ST_NOSUID is 2). */
  ct_kernel_statfs sf;
  long rc = CT_RAW_FSTATFS(fd, &sf);
  return rc < 0 ? rc : ((sf.f_flags & 2) ? 1 : 0);
}
static long ct_exec_io_file_caps(int fd) {
  long n = ct_raw_syscall6(SYS_fgetxattr, fd, (long)"security.capability",
                           0, 0, 0, 0);
  return n > 0 ? 1 : (n == 0 || n == -ENODATA || n == -EOPNOTSUPP) ? 0 : n;
}
static void ct_exec_io_cred(struct iomon_exec_cred *cred) {
  cred->ruid = (unsigned)ct_raw_syscall6(CT_SYS_GETUID, 0, 0, 0, 0, 0, 0);
  cred->euid = (unsigned)ct_raw_syscall6(CT_SYS_GETEUID, 0, 0, 0, 0, 0, 0);
  cred->rgid = (unsigned)ct_raw_syscall6(CT_SYS_GETGID, 0, 0, 0, 0, 0, 0);
  cred->egid = (unsigned)ct_raw_syscall6(CT_SYS_GETEGID, 0, 0, 0, 0, 0, 0);
}
static long ct_exec_io_no_new_privs(void) {
  /* PR_GET_NO_NEW_PRIVS is 39. */
  return ct_raw_syscall6(SYS_prctl, 39, 0, 0, 0, 0, 0);
}
static const iomon_exec_io ct_exec_raw_io = {
  ct_exec_io_openat, ct_exec_io_pread, ct_exec_io_is_regular,
  ct_exec_io_access_x, ct_exec_io_close, ct_exec_io_owner, ct_exec_io_nosuid,
  ct_exec_io_file_caps, ct_exec_io_cred, ct_exec_io_no_new_privs
};

#endif /* IOMON_LINUX_RAW_FILE_IO_H */
