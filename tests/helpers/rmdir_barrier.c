/* rmdir_barrier: run a command with every directory removal it makes held
 * at a barrier, so a test can write into a directory at the one moment a
 * recursive delete has emptied it and is about to remove it.
 *
 * usage: rmdir_barrier MODE REPORT TARGET -- COMMAND [ARG...]
 *   MODE    once    create one file in the target, at the first stop that
 *                   finds it empty;
 *           always  create a new file there at every such stop;
 *           deny    at the first such stop, make the target's parent
 *                   read-only (0555), so the removal fails with EACCES; the
 *                   caller restores the mode.
 *   REPORT  file this program writes "held=N injected=N denied=N\n" to when
 *           COMMAND has exited.
 *   TARGET  a directory, or DIR/PREFIX* for every directory in DIR whose name
 *           starts with PREFIX.
 *
 * HOW. The child installs a seccomp filter (no new privileges, so no
 * privilege is needed) that turns rmdir(2) and unlinkat(2) with AT_REMOVEDIR
 * into user notifications, hands the listener to this process over a socket,
 * and execs COMMAND. The filter is inherited by everything COMMAND starts.
 * Each removal then stops in the kernel until this process has looked at the
 * targets, acted on one that exists and is empty, and answered with
 * SECCOMP_USER_NOTIF_FLAG_CONTINUE, which lets the call run unchanged
 * (Linux 5.5 or later). The file is created before the call proceeds, so it is
 * always there when the kernel checks the directory: the race is forced, not
 * sampled. The file is named like a tree-ledger entry, the kind of file a
 * late process of a monitored tree writes there.
 *
 * Exit: COMMAND's status (128 + the signal when it was killed); 70 on a setup
 * failure; 71 when this kernel refuses the filter (the reason is on stderr).
 *
 * See seccomp(2) and seccomp_unotify(2).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#define BARRIER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define BARRIER_ARCH AUDIT_ARCH_AARCH64
#else
#error "rmdir_barrier: add this architecture's AUDIT_ARCH value"
#endif

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define ARG2_LOW (offsetof(struct seccomp_data, args[2]) + 4)
#else
#define ARG2_LOW offsetof(struct seccomp_data, args[2])
#endif

static int install_filter(void) {
  struct sock_filter code[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
#ifdef __NR_rmdir
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, BARRIER_ARCH, 0, 6),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rmdir, 3, 0),
#else
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, BARRIER_ARCH, 0, 5),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#endif
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unlinkat, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG2_LOW),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, AT_REMOVEDIR, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(code) / sizeof(code[0])),
    .filter = code,
  };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                      SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

static int send_fd(int sock, int fd) {
  char byte = 'F';
  struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
  union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
  memset(&u, 0, sizeof(u));
  struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = u.buf, .msg_controllen = sizeof(u.buf) };
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  c->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(c), &fd, sizeof(int));
  return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

static int recv_fd(int sock) {
  char byte = 0;
  struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
  union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
  struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = u.buf, .msg_controllen = sizeof(u.buf) };
  if (recvmsg(sock, &msg, 0) != 1 || byte != 'F') return -1;
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  if (c == NULL || c->cmsg_type != SCM_RIGHTS) return -1;
  int fd;
  memcpy(&fd, CMSG_DATA(c), sizeof(int));
  return fd;
}

static const char *mode;
static char target_dir[4096];    /* the directory, or DIR of DIR/PREFIX* */
static char target_prefix[256];  /* PREFIX, empty for an exact directory */
static int by_prefix;
static unsigned long held, injected, denied;

static int is_empty_dir(const char *path) {
  DIR *d = opendir(path);
  if (d == NULL) return 0;
  struct dirent *e;
  int empty = 1;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) {
      empty = 0;
      break;
    }
  }
  closedir(d);
  return empty;
}

/* Act on one target that exists and is empty right now. */
static void act_on(const char *path) {
  if (!is_empty_dir(path)) return;
  if (strcmp(mode, "deny") == 0) {
    if (denied > 0) return;
    char parent[4352];
    if ((size_t)snprintf(parent, sizeof(parent), "%s", path) >= sizeof(parent))
      return;
    char *slash = strrchr(parent, '/');
    if (slash == NULL || slash == parent) return;
    *slash = '\0';
    if (chmod(parent, 0555) == 0) denied++;
    return;
  }
  if (strcmp(mode, "once") == 0 && injected > 0) return;
  char file[4608];
  if ((size_t)snprintf(file, sizeof(file),
                        "%s/repro-tree-999999999-%lu.iomon-tree", path,
                        injected + 1) >= sizeof(file))
    return;
  int fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  if (fd >= 0) {
    close(fd);
    injected++;
  }
}

static void act(void) {
  if (!by_prefix) {
    act_on(target_dir);
    return;
  }
  DIR *d = opendir(target_dir);
  if (d == NULL) return;
  struct dirent *e;
  size_t n = strlen(target_prefix);
  while ((e = readdir(d)) != NULL) {
    if (strncmp(e->d_name, target_prefix, n) != 0) continue;
    char path[4352];
    if ((size_t)snprintf(path, sizeof(path), "%s/%s", target_dir,
                          e->d_name) >= sizeof(path))
      continue;
    struct stat st;
    if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) act_on(path);
  }
  closedir(d);
}

int main(int argc, char **argv) {
  if (argc < 6 || strcmp(argv[4], "--") != 0) {
    fprintf(stderr, "usage: rmdir_barrier once|always|deny REPORT TARGET"
                    " -- COMMAND [ARG...]\n");
    return 70;
  }
  mode = argv[1];
  if (strcmp(mode, "once") != 0 && strcmp(mode, "always") != 0 &&
      strcmp(mode, "deny") != 0) {
    fprintf(stderr, "rmdir_barrier: unknown mode %s\n", mode);
    return 70;
  }
  const char *report = argv[2];
  const char *target = argv[3];
  size_t tl = strlen(target);
  if (tl == 0 || tl >= sizeof(target_dir)) return 70;
  if (target[tl - 1] == '*') {
    const char *slash = strrchr(target, '/');
    if (slash == NULL || slash == target) return 70;
    by_prefix = 1;
    snprintf(target_dir, sizeof(target_dir), "%.*s", (int)(slash - target),
              target);
    snprintf(target_prefix, sizeof(target_prefix), "%.*s",
              (int)(tl - 1 - (size_t)(slash + 1 - target)), slash + 1);
  } else {
    snprintf(target_dir, sizeof(target_dir), "%s", target);
  }

  struct seccomp_notif_sizes sizes;
  if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0) {
    perror("rmdir_barrier: SECCOMP_GET_NOTIF_SIZES");
    return 71;
  }
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return 70;
  pid_t child = fork();
  if (child < 0) return 70;
  if (child == 0) {
    close(sv[0]);
    int listener = install_filter();
    if (listener < 0) {
      perror("rmdir_barrier: seccomp user notification");
      _exit(71);
    }
    if (send_fd(sv[1], listener) != 0) _exit(70);
    close(listener);
    close(sv[1]);
    execvp(argv[5], &argv[5]);
    perror("rmdir_barrier: exec");
    _exit(127);
  }
  close(sv[1]);
  int listener = recv_fd(sv[0]);
  close(sv[0]);
  if (listener < 0) {
    int status = 0;
    waitpid(child, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 71 ? 71 : 70;
  }

  struct seccomp_notif *req = calloc(1, sizes.seccomp_notif);
  struct seccomp_notif_resp *resp = calloc(1, sizes.seccomp_notif_resp);
  int status = 0;
  int reaped = 0;
  /* Set when the barrier cannot go on: 70 for a setup or receive failure,
      71 when this kernel refuses SECCOMP_USER_NOTIF_FLAG_CONTINUE (before
      Linux 5.5). Closing the listener then makes every held and later call
      fail with ENOSYS, so COMMAND ends instead of waiting forever. */
  int failed = (req == NULL || resp == NULL) ? 70 : 0;
  while (!failed) {
    struct pollfd p = { .fd = listener, .events = POLLIN };
    int r = poll(&p, 1, 100);
    if (r > 0 && (p.revents & POLLIN)) {
      memset(req, 0, sizes.seccomp_notif);
      if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, req) != 0) {
        if (errno == EINTR || errno == ENOENT) continue;
        perror("rmdir_barrier: NOTIF_RECV");
        failed = 70;
        break;
      }
      held++;
      act();
      memset(resp, 0, sizes.seccomp_notif_resp);
      resp->id = req->id;
      resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
      /* ENOENT: the caller died meanwhile; nothing to answer. */
      if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, resp) != 0 &&
          errno != ENOENT) {
        perror("rmdir_barrier: NOTIF_SEND with FLAG_CONTINUE");
        failed = 71;
        break;
      }
      continue;
    }
    if (r > 0 && (p.revents & (POLLHUP | POLLERR))) {
      /* No process holds the filter any more. */
      if (!reaped && waitpid(child, &status, 0) == child) reaped = 1;
      break;
    }
    if (!reaped && waitpid(child, &status, WNOHANG) == child) reaped = 1;
    /* Once COMMAND has exited, a quiet listener means its tree is done
        removing directories: stop. */
    if (reaped && r == 0) break;
  }
  close(listener);
  if (!reaped) waitpid(child, &status, 0);
  if (failed) return failed;
  FILE *f = fopen(report, "w");
  if (f != NULL) {
    fprintf(f, "held=%lu injected=%lu denied=%lu\n", held, injected, denied);
    fclose(f);
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 70;
}
