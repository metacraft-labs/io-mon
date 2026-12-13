/* A launcher that forks one child, which execs <program> with the remaining
 * arguments, and waits for it. It prints the child's pid on standard output
 * ("child=<pid>") so a test can find the child's records, and exits with the
 * child's exit status.
 *
 * Under the preload shim this produces each process lifecycle record: the
 * parent's mrProcessSpawn naming the child (childOsPid), the child's
 * mrProcessExec, and the exec'd image's mrProcessStart.
 *
 * usage: spawn_exec <program> [args...] */
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: spawn_exec <program> [args...]\n");
    return 2;
  }
  fflush(stdout);
  pid_t child = fork();
  if (child < 0) {
    perror("fork");
    return 1;
  }
  if (child == 0) {
    execv(argv[1], argv + 1);
    perror("execv");
    _exit(127);
  }
  int status = 0;
  if (waitpid(child, &status, 0) != child) {
    perror("waitpid");
    return 1;
  }
  printf("child=%d\n", (int)child);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
