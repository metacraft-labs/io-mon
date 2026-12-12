/* A cooperating file-serving daemon for the breakaway report tests. Started
 * OUTSIDE the monitored tree. Listens on a unix socket; for each connection it
 * reads one line "<mode> <run-id> <path>", reads <path> (the daemon's own
 * input, which no shim sees) and sends its bytes back.
 *
 * mode "report": before answering, it writes an honest breakaway report into
 * <report-dir> naming this run, the client the kernel reports for the
 * connection (SO_PEERCRED), itself, and the file it read.
 * mode "quiet": it answers and reports nothing.
 *
 * usage: daemon <socket-path> <ready-file> <report-dir>
 * The ready file receives the daemon's pid once it listens. A line "quit"
 * ends the daemon. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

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

static void write_report(const char *dir, const char *run, pid_t client,
                         const char *path) {
  char tmp[4096], final[4096];
  snprintf(tmp, sizeof tmp, "%s/.daemon-%d-%d.tmp", dir, (int)client,
           (int)getpid());
  snprintf(final, sizeof final, "%s/daemon-%d-%d.io-mon-report", dir,
           (int)client, (int)getpid());
  FILE *f = fopen(tmp, "w");
  if (!f) { perror("report"); return; }
  fprintf(f, "io-mon-breakaway-report v1\n");
  fprintf(f, "run %s\n", run);
  fprintf(f, "client %d\n", (int)client);
  fprintf(f, "daemon %d\n", (int)getpid());
  fprintf(f, "read %s\n", path);
  fprintf(f, "complete\n");
  fclose(f);
  if (rename(tmp, final) != 0) perror("rename report");
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: daemon <socket-path> <ready-file> <report-dir>\n");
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
    read_line(c, line, sizeof line);
    if (strcmp(line, "quit") == 0) { close(c); break; }
    char mode[32] = {0}, run[256] = {0}, path[4096] = {0};
    if (sscanf(line, "%31s %255s %4095[^\n]", mode, run, path) != 3) {
      close(c);
      continue;
    }
    struct ucred cred;
    socklen_t len = sizeof cred;
    pid_t client = 0;
    if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0)
      client = cred.pid;
    /* The daemon's own input: read here, outside the monitored tree. */
    FILE *in = fopen(path, "rb");
    char body[8192];
    size_t got = in ? fread(body, 1, sizeof body, in) : 0;
    if (in) fclose(in);
    if (strcmp(mode, "report") == 0 && client > 0)
      write_report(argv[3], run, client, path);
    if (got > 0 && write(c, body, got) < 0) perror("send");
    close(c);
  }
  close(s);
  unlink(argv[1]);
  return 0;
}
