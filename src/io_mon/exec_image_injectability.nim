## Consumer-side access to the exec-target classifier (Linux).
##
## `exec_image_injectability.h` is the one definition of "an image the shim
## cannot enter" (other ELF class/machine, static, static-pie, or a `#!`
## script whose interpreter is one of those); read its header comment for
## the rules and their residual. The shim includes the same file into its
## runtime and reads files with raw system calls; this module includes it
## into the consumer and reads with plain libc, which is right here: the
## consumer is an ordinary process, and when it itself runs under an outer
## monitor those reads are ordinary, recordable file reads.

when not defined(linux):
  {.error: "io_mon/exec_image_injectability is Linux-only".}

import std/[os, strutils]

import ./exec_image_header

{.emit: execImageIncludeDirective.}

{.emit: """
#include <errno.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>

/* A 32-bit glibc's plain calls refuse a file of 2 GiB or more, which the
 * kernel runs all the same; these are the calls that take one. */
#if defined(__GLIBC__) && __SIZEOF_LONG__ < 8
#define IOMON_LIBC_PREAD pread64
#define IOMON_LIBC_FSTAT fstat64
#define IOMON_LIBC_STAT stat64
typedef struct stat64 iomon_libc_stat;
typedef off64_t iomon_libc_off;
#else
#define IOMON_LIBC_PREAD pread
#define IOMON_LIBC_FSTAT fstat
#define IOMON_LIBC_STAT stat
typedef struct stat iomon_libc_stat;
typedef off_t iomon_libc_off;
#endif

/* libc file access for the classifier: -errno on failure, errno kept. */
static long iomon_exec_libc_openat(int dirfd, const char *path, int flags) {
  int saved = errno;
  int fd = openat(dirfd, path, flags | O_LARGEFILE);
  long rc = fd >= 0 ? fd : -(long)errno;
  errno = saved;
  return rc;
}
static long iomon_exec_libc_pread(int fd, void *buf, unsigned long len,
                                  long offset) {
  int saved = errno;
  ssize_t n;
  do {
    n = IOMON_LIBC_PREAD(fd, buf, (size_t)len,
                         (iomon_libc_off)(unsigned long)offset);
  }
  while (n < 0 && errno == EINTR);
  long rc = n >= 0 ? (long)n : -(long)errno;
  errno = saved;
  return rc;
}
static long iomon_exec_libc_is_regular(int fd) {
  int saved = errno;
  iomon_libc_stat st;
  long rc = IOMON_LIBC_FSTAT(fd, &st) == 0 ? (S_ISREG(st.st_mode) ? 1 : 0)
                                           : -(long)errno;
  errno = saved;
  return rc;
}
static long iomon_exec_libc_access_x(int dirfd, const char *path) {
  int saved = errno;
  long rc = faccessat(dirfd, path, X_OK, 0) == 0 ? 0 : -(long)errno;
  errno = saved;
  return rc;
}
/* What `fileExists` answers, for a file of any size. */
static int iomon_exec_libc_file_exists(const char *path) {
  int saved = errno;
  iomon_libc_stat st;
  int found = IOMON_LIBC_STAT(path, &st) == 0 && S_ISREG(st.st_mode);
  errno = saved;
  return found;
}
static void iomon_exec_libc_close(int fd) {
  int saved = errno;
  close(fd);
  errno = saved;
}
static long iomon_exec_libc_owner(int fd, unsigned *mode, unsigned *uid,
                                  unsigned *gid) {
  int saved = errno;
  struct stat st;
  long rc = fstat(fd, &st) == 0 ? 0 : -(long)errno;
  if (rc == 0) {
    *mode = (unsigned)st.st_mode;
    *uid = (unsigned)st.st_uid;
    *gid = (unsigned)st.st_gid;
  }
  errno = saved;
  return rc;
}
static long iomon_exec_libc_nosuid(int fd) {
  int saved = errno;
  struct statvfs sv;
  long rc = fstatvfs(fd, &sv) == 0 ? ((sv.f_flag & ST_NOSUID) ? 1 : 0)
                                   : -(long)errno;
  errno = saved;
  return rc;
}
static long iomon_exec_libc_file_caps(int fd) {
  int saved = errno;
  ssize_t n = fgetxattr(fd, "security.capability", NULL, 0);
  long rc = n > 0 ? 1
          : (n == 0 || errno == ENODATA || errno == ENOTSUP ||
             errno == EOPNOTSUPP) ? 0 : -(long)errno;
  errno = saved;
  return rc;
}
static void iomon_exec_libc_cred(struct iomon_exec_cred *cred) {
  int saved = errno;
  cred->ruid = (unsigned)getuid();
  cred->euid = (unsigned)geteuid();
  cred->rgid = (unsigned)getgid();
  cred->egid = (unsigned)getegid();
  errno = saved;
}
static long iomon_exec_libc_no_new_privs(void) {
  int saved = errno;
  int n = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
  long rc = n < 0 ? -(long)errno : n;
  errno = saved;
  return rc;
}
static const iomon_exec_io iomon_exec_libc_io = {
  iomon_exec_libc_openat, iomon_exec_libc_pread, iomon_exec_libc_is_regular,
  iomon_exec_libc_access_x, iomon_exec_libc_close, iomon_exec_libc_owner,
  iomon_exec_libc_nosuid, iomon_exec_libc_file_caps, iomon_exec_libc_cred,
  iomon_exec_libc_no_new_privs
};

static int iomon_exec_libc_classify(const char *path, char *detail,
                                    size_t cap) {
  return iomon_exec_image_classify(&iomon_exec_libc_io, AT_FDCWD, path, 0,
                                   NULL, detail, cap);
}
""".}

proc cClassify(path: cstring; detail: cstring; cap: csize_t): cint
  {.importc: "iomon_exec_libc_classify", nodecl, raises: [].}

proc cFileExists(path: cstring): cint
  {.importc: "iomon_exec_libc_file_exists", nodecl, raises: [].}

const detailCap = 4096 + 512
  ## A full path plus the reason and a `#!` script's path.

proc uninjectableImageDetail*(path: string): string {.raises: [].} =
  ## "" when the shim can enter what `execve(path)` would run; otherwise
  ## "<reason> image=<image>[ script=<#! file>]", naming the image the loader
  ## will not inject and why. `path` is used as the kernel would, relative to
  ## this process's working directory when it is not absolute.
  if path.len == 0:
    return ""
  var buf = newString(detailCap)
  if cClassify(cstring(path), cstring(buf), csize_t(buf.len)) == 0:
    return ""
  result = $cstring(buf)

proc resolveSpawnTarget*(command, cwd: string): string {.raises: [].} =
  ## The file `osproc.startProcess(command, workingDir = cwd,
  ## options = {poUsePath})` executes on Linux: the child chdirs to `cwd`
  ## and then runs `findExe(command)` on the parent's PATH (it is a fork of
  ## the parent), so a path with a slash, and every relative PATH entry, is
  ## taken relative to `cwd`. "" when nothing would be found (the spawn
  ## fails, and there is nothing to classify).
  if command.len == 0:
    return ""
  proc anchored(p: string): string =
    if p.isAbsolute or cwd.len == 0: p else: cwd / p
  if '/' in command:
    let candidate = anchored(command)
    return (if cFileExists(cstring(candidate)) != 0: candidate else: "")
  for entry in getEnv("PATH").split(PathSep):
    if entry.len == 0:
      continue
    let candidate = anchored(expandTilde(entry) / command)
    if cFileExists(cstring(candidate)) != 0:
      return candidate
  ""
