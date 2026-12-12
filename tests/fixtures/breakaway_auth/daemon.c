/* A cooperating file-serving daemon for the breakaway report authentication
 * test. Started OUTSIDE the monitored tree, and named to the monitor in
 * IO_MON_BREAKAWAY_DAEMONS. Listens on a unix socket; for each connection it
 * reads one line
 *
 *   <mode> <run-id> <nonce> <report-socket> <path>
 *
 * reads <path> (the daemon's own input, which no shim sees) and sends its
 * bytes back.
 *
 * mode "report": before answering, it delivers a version 2 breakaway report
 * over <report-socket> (the run's IO_MON_BREAKAWAY_REPORT_SOCKET, passed on
 * by the client) naming this run, the client the kernel reports for the
 * connection (SO_PEERCRED; LOCAL_PEERPID on macOS), itself, the nonce and the
 * file it read. It sends from the process that listens, so its credentials
 * are the ones the monitor took before the run.
 * mode "quiet": it answers and reports nothing.
 *
 * usage: daemon <socket-path> <ready-file>
 * The ready file receives the daemon's pid once it listens. A line "quit"
 * ends the daemon. Empty connections (the monitor's identity probe) are
 * ignored. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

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

static int read_line(int fd, char *buf, size_t cap) {
  size_t n = 0;
  char ch;
  while (n + 1 < cap && read(fd, &ch, 1) == 1) {
    if (ch == '\n') break;
    buf[n++] = ch;
  }
  buf[n] = 0;
  return (int)n;
}

static void deliver_report(const char *sock, const char *run, pid_t client,
                           const char *nonce, const char *path) {
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, sock, sizeof(a.sun_path) - 1);
  if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
    perror("daemon: connect report socket");
    close(s);
    return;
  }
  char body[8192];
  int n = snprintf(body, sizeof body,
                   "io-mon-breakaway-report v2\n"
                   "run %s\nclient %d\ndaemon %d\nnonce %s\nread %s\ncomplete\n",
                   run, (int)client, (int)getpid(), nonce, path);
  /* The exchange of breakaway-report-authentication.md §4: wait for the
   * host's one-byte acknowledgement (it has taken our credentials), then
   * send the report and close. */
  char ack;
  if (read(s, &ack, 1) != 1) {
    fprintf(stderr, "daemon: no acknowledgement from the report socket\n");
    close(s);
    return;
  }
  if (write(s, body, (size_t)n) != n) perror("daemon: send report");
  close(s);
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: daemon <socket-path> <ready-file>\n");
    return 2;
  }
  unlink(argv[1]);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[1], sizeof(a.sun_path) - 1);
  if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) { perror("bind"); return 1; }
  if (listen(s, 16) < 0) { perror("listen"); return 1; }
  FILE *ready = fopen(argv[2], "w");
  if (!ready) { perror("ready"); return 1; }
  fprintf(ready, "%d\n", (int)getpid());
  fclose(ready);
  for (;;) {
    int c = accept(s, NULL, NULL);
    if (c < 0) continue;
    char line[8192];
    if (read_line(c, line, sizeof line) == 0) { close(c); continue; }
    if (strcmp(line, "quit") == 0) { close(c); break; }
    char mode[32] = {0}, run[256] = {0}, nonce[128] = {0}, rsock[4096] = {0},
         path[4096] = {0};
    if (sscanf(line, "%31s %255s %127s %4095s %4095[^\n]", mode, run, nonce,
               rsock, path) != 5) {
      close(c);
      continue;
    }
    pid_t client = peer_pid(c);
    /* The daemon's own input: read here, outside the monitored tree. */
    FILE *in = fopen(path, "rb");
    char body[8192];
    size_t got = in ? fread(body, 1, sizeof body, in) : 0;
    if (in) fclose(in);
    if (strcmp(mode, "report") == 0 && client > 0 && strcmp(rsock, "-") != 0)
      deliver_report(rsock, run, client, nonce, path);
    if (got > 0 && write(c, body, got) < 0) perror("send");
    close(c);
  }
  close(s);
  unlink(argv[1]);
  return 0;
}
