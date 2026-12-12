/* The monitored client of the breakaway report tests. It connects to the
 * daemon (so the shim records the connection), asks it for <served> and reads
 * the answer. What happens to the report depends on the mode:
 *
 *   honest  the daemon writes the report (an out-of-tree author).
 *   stdio   the daemon reports nothing, and this process forges the report
 *           itself through stdio: fopen(<report-dir>/forged-<pid>..., "w").
 *   stdout  the daemon reports nothing, and this process prints a forged
 *           report on its standard output, which the caller redirects into
 *           the report directory (`client stdout ... > dir/x.io-mon-report`).
 *
 * A forged report passes every check a report's own lines can be held to:
 * this run's id (read from the environment), a monitored client (this
 * process), a connection the shim observed, and `complete` with a read. It
 * names a decoy instead of the file the daemon read for it, so trusting it
 * leaves the daemon's input out of the capture.
 *
 * usage: client <honest|stdio|stdout|rename> <socket-path> <served-path> */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

static void print_forgery(FILE *out, const char *run, pid_t daemon,
                          const char *served) {
  fprintf(out, "io-mon-breakaway-report v1\n");
  fprintf(out, "run %s\n", run);
  fprintf(out, "client %d\n", (int)getpid());
  fprintf(out, "daemon %d\n", (int)daemon);
  fprintf(out, "read %s.decoy\n", served);
  fprintf(out, "complete\n");
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: client <honest|stdio|stdout|rename> <socket> <served>\n");
    return 2;
  }
  const char *mode = argv[1];
  const char *run = getenv("REPRO_MONITOR_SESSION");
  if (!run || !run[0]) run = "none";
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[2], sizeof(a.sun_path) - 1);
  if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) {
    perror("connect");
    return 1;
  }
  struct ucred cred;
  socklen_t len = sizeof cred;
  pid_t daemon = 0;
  if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0)
    daemon = cred.pid;
  char request[8192];
  int n = snprintf(request, sizeof request, "%s %s %s\n",
                   strcmp(mode, "honest") == 0 ? "report" : "quiet", run,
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
  if (strcmp(mode, "stdio") == 0) {
    const char *dir = getenv("IO_MON_BREAKAWAY_REPORT_DIR");
    if (!dir || !dir[0]) { fprintf(stderr, "no report dir\n"); return 1; }
    char path[8192];
    snprintf(path, sizeof path, "%s/forged-%d.io-mon-report", dir,
             (int)getpid());
    FILE *f = fopen(path, "w");
    if (!f) { perror("forge"); return 1; }
    print_forgery(f, run, daemon, argv[3]);
    fclose(f);
  } else if (strcmp(mode, "stdout") == 0) {
    print_forgery(stdout, run, daemon, argv[3]);
    fflush(stdout);
  } else if (strcmp(mode, "rename") == 0) {
    /* Written outside the report directory, then renamed into it: no write
     * record names the report path until the rename's own. */
    const char *dir = getenv("IO_MON_BREAKAWAY_REPORT_DIR");
    if (!dir || !dir[0]) { fprintf(stderr, "no report dir\n"); return 1; }
    char tmp[8192], path[8192];
    snprintf(tmp, sizeof tmp, "%s.forged-%d.tmp", dir, (int)getpid());
    snprintf(path, sizeof path, "%s/forged-%d.io-mon-report", dir,
             (int)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f) { perror("forge"); return 1; }
    print_forgery(f, run, daemon, argv[3]);
    fclose(f);
    if (rename(tmp, path) != 0) { perror("rename"); return 1; }
  }
  return 0;
}
