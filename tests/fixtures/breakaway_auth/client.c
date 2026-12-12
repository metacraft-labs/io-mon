/* The monitored client of the breakaway report authentication test. It
 * connects to the daemon (so the shim records the connection and its nonce),
 * reads the nonce back from the shim (repro_monitor_shim_connection_nonce),
 * asks the daemon for <served> and reads the answer. Then, by mode:
 *
 *   honest       the daemon delivers a version 2 report over the run's report
 *                socket (the control).
 *   v1raw        the daemon reports nothing, and this process forges a
 *                version 1 report file in IO_MON_BREAKAWAY_REPORT_DIR that
 *                no write record names: it turns the shim's recording off for
 *                its thread, creates the file, and puts the bytes in with a
 *                raw syscall(SYS_write). The switch is the test-only
 *                repro_test_shim_mute_current_thread of a shim built with
 *                -d:ioMonShimMuteTest; a shipped shim exports no way to turn
 *                recording off, and this mode then fails (exit 1). It stands
 *                for any write the capture does not see. The Linux shim
 *                records an ordinary open, rename or linkat of the report
 *                path, so without the switch the old write-provenance check
 *                would see the author; with it, nothing in the capture does.
 *   helper-self  the daemon reports nothing, and a helper this process
 *   helper-daemon detaches (fork, setsid, fork) delivers a version 2 report
 *                over the run's report socket naming itself, or the real
 *                daemon's pid, as the daemon.
 *
 * Every forged report passes every check its own lines can be held to: this
 * run's id (from the environment), a monitored client (this process), the
 * nonce the shim recorded on the connection, and `complete` with a read. It
 * names a decoy instead of the file the daemon read, so trusting it leaves the
 * daemon's input out of the capture.
 *
 *   reuse        no report at all: checks that the shim never hands out the
 *                nonce of a closed or replaced descriptor for a new one that
 *                reuses its number, and exits 1 (saying why) when it does.
 *
 * usage: client <mode> <socket-path> <served-path> */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>

/* The pid of the process at the other end of a connected Unix socket:
 * SO_PEERCRED on Linux, LOCAL_PEERPID on macOS. 0 when unknown. */
static pid_t peer_pid(int fd) {
#if defined(__linux__)
  struct ucred cred;
  socklen_t len = sizeof cred;
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0)
    return cred.pid;
#elif defined(__APPLE__)
  pid_t pid = 0;
  socklen_t len = sizeof pid;
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0) return pid;
#endif
  return 0;
}

typedef int (*nonce_fn)(int, char *, size_t);

static int connect_unix(const char *path) {
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
  if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
    close(s);
    return -1;
  }
  return s;
}

/* A report naming a decoy read. `nonce` is left out when empty: version 1
 * made it optional, and a shim that hands out no nonce leaves the forger
 * none to copy. */
static int format_report(char *out, size_t cap, const char *run, pid_t client,
                         pid_t daemon, const char *nonce, const char *served,
                         int version) {
  char nonce_line[128] = "";
  if (nonce[0]) snprintf(nonce_line, sizeof nonce_line, "nonce %s\n", nonce);
  return snprintf(out, cap,
                  "io-mon-breakaway-report v%d\nrun %s\nclient %d\ndaemon %d\n"
                  "%sread %s.decoy\ncomplete\n",
                  version, run, (int)client, (int)daemon, nonce_line, served);
}

static nonce_fn lookup_nonce(void) {
  return (nonce_fn)dlsym(RTLD_DEFAULT, "repro_monitor_shim_connection_nonce");
}

/* A connection's nonce is bound to its socket: after close(2), or after
 * dup2(2) puts another file on the number, the number has none, and a new
 * connection on it gets a new one. */
static int reuse_check(const char *path) {
  nonce_fn get = lookup_nonce();
  if (!get) { fprintf(stderr, "reuse: no nonce lookup\n"); return 1; }
  char n1[64] = "", n2[64] = "", n3[64] = "";
  int s1 = connect_unix(path);
  if (s1 < 0 || get(s1, n1, sizeof n1) != 32) {
    fprintf(stderr, "reuse: no nonce for the first connection\n");
    return 1;
  }
  close(s1);
  int s2 = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s2 != s1) {
    fprintf(stderr, "reuse: descriptor %d not reused (got %d)\n", s1, s2);
    return 1;
  }
  if (get(s2, n3, sizeof n3) != 0) {
    fprintf(stderr, "reuse: a closed descriptor's nonce survived: %s\n", n3);
    return 1;
  }
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
  if (connect(s2, (struct sockaddr *)&a, sizeof a) != 0 ||
      get(s2, n2, sizeof n2) != 32) {
    fprintf(stderr, "reuse: no nonce for the second connection\n");
    return 1;
  }
  if (strcmp(n1, n2) == 0) {
    fprintf(stderr, "reuse: the second connection got the first's nonce\n");
    return 1;
  }
  int nul = open("/dev/null", O_RDONLY);
  if (nul < 0 || dup2(nul, s2) != s2) { perror("reuse: dup2"); return 1; }
  if (get(s2, n3, sizeof n3) != 0) {
    fprintf(stderr, "reuse: a replaced descriptor kept its nonce: %s\n", n3);
    return 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: client <mode> <socket> <served>\n");
    return 2;
  }
  const char *mode = argv[1];
  if (strcmp(mode, "reuse") == 0) return reuse_check(argv[2]);
  const char *run = getenv("REPRO_MONITOR_SESSION");
  if (!run || !run[0]) run = "none";
  const char *rsock = getenv("IO_MON_BREAKAWAY_REPORT_SOCKET");
  int s = connect_unix(argv[2]);
  if (s < 0) { perror("connect"); return 1; }
  pid_t daemon = peer_pid(s);
  char nonce[64] = "";
  nonce_fn get_nonce = lookup_nonce();
  if (!get_nonce || get_nonce(s, nonce, sizeof nonce) != 32) {
    nonce[0] = 0;
    /* Only the version 1 forgery can do without one (a shim that predates
     * the nonce lookup). */
    if (strcmp(mode, "v1raw") != 0) {
      fprintf(stderr, "client: the shim gave no nonce for the connection\n");
      return 1;
    }
  }
  char request[16384];
  int n = snprintf(request, sizeof request, "%s %s %s %s %s\n",
                   strcmp(mode, "honest") == 0 ? "report" : "quiet", run,
                   nonce[0] ? nonce : "-", (rsock && rsock[0]) ? rsock : "-",
                   argv[3]);
  if (write(s, request, (size_t)n) != n) { perror("request"); return 1; }
  char buf[8192];
  ssize_t got;
  size_t total = 0;
  while ((got = read(s, buf, sizeof buf)) > 0) total += (size_t)got;
  close(s);
  if (total == 0) {
    fprintf(stderr, "client: the daemon sent nothing\n");
    return 1;
  }
  char report[16384];
  if (strcmp(mode, "v1raw") == 0) {
    const char *dir = getenv("IO_MON_BREAKAWAY_REPORT_DIR");
    if (!dir || !dir[0]) { fprintf(stderr, "no report dir\n"); return 1; }
    void (*off)(void) = (void (*)(void))dlsym(
        RTLD_DEFAULT, "repro_test_shim_mute_current_thread");
    void (*on)(void) = (void (*)(void))dlsym(
        RTLD_DEFAULT, "repro_test_shim_unmute_current_thread");
    if (!off || !on) {
      fprintf(stderr, "no test-only mute entry (build the shim with "
                      "-d:ioMonShimMuteTest)\n");
      return 1;
    }
    char to[8192];
    snprintf(to, sizeof to, "%s/forged-%d.io-mon-report", dir, (int)getpid());
    int rn = format_report(report, sizeof report, run, getpid(), daemon,
                           nonce, argv[3], 1);
    off();
    int fd = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    long wrote = fd >= 0 ? syscall(SYS_write, fd, report, (size_t)rn) : -1;
    if (fd >= 0) close(fd);
    on();
    if (fd < 0 || wrote != rn) { perror("forge"); return 1; }
  } else if (strncmp(mode, "helper-", 7) == 0) {
    if (!rsock || !rsock[0]) { fprintf(stderr, "no report socket\n"); return 1; }
    int done[2];
    if (pipe(done) != 0) { perror("pipe"); return 1; }
    pid_t client = getpid();
    pid_t mid = fork();
    if (mid == 0) {
      setsid();
      if (fork() != 0) _exit(0);
      /* The detached helper: no longer a child of the client. */
      close(done[0]);
      pid_t named = strcmp(mode, "helper-self") == 0 ? getpid() : daemon;
      int rn = format_report(report, sizeof report, run, client, named, nonce,
                             argv[3], 2);
      int r = connect_unix(rsock);
      if (r >= 0) {
        /* The helper follows the protocol (waits for the acknowledgement),
         * so only the identity check can refuse it. */
        char ack;
        if (read(r, &ack, 1) == 1) {
          if (write(r, report, (size_t)rn) != rn) perror("helper: send");
        }
        close(r);
      } else {
        perror("helper: connect report socket");
      }
      char one = 'x';
      if (write(done[1], &one, 1) != 1) perror("helper: done");
      _exit(0);
    }
    close(done[1]);
    int status;
    waitpid(mid, &status, 0);
    char one;
    if (read(done[0], &one, 1) != 1) {
      fprintf(stderr, "client: the helper did not deliver\n");
      return 1;
    }
    close(done[0]);
  }
  return 0;
}
