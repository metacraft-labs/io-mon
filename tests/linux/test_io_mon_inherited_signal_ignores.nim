## A monitored tree starts with the signal dispositions it would have without
## the monitor (Linux).
##
## `execve` keeps an ignored signal ignored and resets a handled one to its
## default action (execve(2)). Two parts of io-mon come between the caller and
## the tree, and each could change what the tree inherits:
##
## - the shim's handlers for terminating signals. Installed over an inherited
##   ignore, they would take it away from every program the process starts, so
##   what runs under `nohup` would end at the hangup;
## - the host, a Nim program. Nim's start-up code ignores SIGPIPE, and the
##   monitored command would inherit that.
##
## A small launcher sets the dispositions and starts a program that names the
## signals it finds ignored, then starts itself once more to say the same for a
## child. SIGPIPE is judged by what a write to a closed pipe does, because a
## handler of the shim's hides an ignore from the kernel's list. It is judged
## for the command only: the shim still takes an inherited SIGPIPE ignore away
## from the programs the command starts. The same command runs without a monitor, under one, and under one
## that is itself monitored (that inner host starts its command directly,
## without the reaper). All three must print the same.
##
## Mocks: none. Linux only.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir.parentDir.parentDir
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  source = """
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static const struct { const char *name; int number; } signals[] = {
  {"HUP", SIGHUP}, {"INT", SIGINT}, {"QUIT", SIGQUIT}, {"PIPE", SIGPIPE},
  {"TERM", SIGTERM}, {"USR1", SIGUSR1}};
enum { COUNT = sizeof signals / sizeof *signals };
/* The kernel's own answer (proc_pid_status(5)), not what a hook reports. */
static unsigned long long ignored(void) {
  char line[256]; unsigned long long mask = 0; int found = 0;
  FILE *f = fopen("/proc/self/status", "r");
  if (!f) exit(20);
  while (fgets(line, sizeof line, f))
    found += sscanf(line, "SigIgn: %llx", &mask) == 1;
  fclose(f);
  if (found != 1) exit(21);
  return mask;
}
static void say(const char *who) {
  unsigned long long mask = ignored();
  printf("%s ignores", who);
  for (int i = 0; i < COUNT; ++i)
    if (mask >> (signals[i].number - 1) & 1) printf(" %s", signals[i].name);
  printf("\n"); fflush(stdout);
}
int main(int argc, char **argv) {
  if (argc >= 4 && !strcmp(argv[1], "start")) {
    /* start <names or none> <command>...: these ignored, the others default */
    for (int i = 0; i < COUNT; ++i)
      signal(signals[i].number,
             strstr(argv[2], signals[i].name) ? SIG_IGN : SIG_DFL);
    execv(argv[3], argv + 3);
    return 22;
  }
  if (argc == 2 && !strcmp(argv[1], "child")) { say("child"); return 0; }
  if (argc == 2 && !strcmp(argv[1], "hangup")) {
    /* A child that gets a hangup, as every program of a session does. */
    pid_t p = fork();
    if (p == 0) { execl(argv[0], argv[0], "hung-up", (char *)0); _exit(23); }
    int status;
    if (waitpid(p, &status, 0) != p) return 24;
    printf("child %s\n", WIFSIGNALED(status) ? "ended by the signal" : "lives");
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "ignore-pipe")) {
    /* Its own wish: it holds across the exec, whatever the host asked for. */
    signal(SIGPIPE, SIG_IGN); execl(argv[0], argv[0], "pipe", (char *)0);
    return 23;
  }
  if (argc == 2 && !strcmp(argv[1], "pipe")) {
    int ends[2];
    if (pipe(ends)) return 25;
    close(ends[0]);
    if (write(ends[1], "x", 1) >= 0) return 26;
    printf("the write failed\n"); return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "hung-up")) { raise(SIGHUP); return 0; }
  say("command");
  pid_t p = fork();
  if (p == 0) { execl(argv[0], argv[0], "child", (char *)0); _exit(23); }
  int status;
  if (waitpid(p, &status, 0) != p || status != 0) return 24;
  return 0;
}
"""

proc run(args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(args[0], args = args[1 .. ^1], env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

when defined(linux):
  let work = expandFilename(getTempDir()) /
    ("io-mon-signal-ignores-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let snoopBin = work / "io-mon"
  let program = work / "program"
  var env = newStringTable(modeCaseSensitive)

  proc monitored(name: string; command: seq[string]): seq[string] =
    @[snoopBin, "run", "--depfile", work / (name & ".iomon"), "--"] & command

suite "io-mon Linux: a monitored tree inherits signal dispositions":
  when not defined(linux):
    test "t_skipped": skip()
  else:
    test "t_the_program_and_the_host_are_built":
      let shimLib = buildPrivateLinuxShim(repoRoot)
      let cli = run(@["nim", "c", "--hints:off", "--warnings:off",
        "--threads:on", "--out:" & snoopBin, snoopSrc])
      checkpoint(cli.output)
      require cli.code == 0
      writeFile(program & ".c", source)
      let built = run(@["gcc", "-o", program, program & ".c"])
      checkpoint(built.output)
      require built.code == 0
      for k, v in envPairs(): env[k] = v
      env.del("LD_PRELOAD")
      env["REPRO_MONITOR_SHIM_LIB"] = shimLib

    for ignored in ["none", "HUP", "INT", "QUIT", "TERM", "HUP,INT"]:
      test "t_ignored_" & ignored.replace(',', '_').toLowerAscii():
        var names = ""
        for name in ["HUP", "INT", "QUIT", "TERM"]:
          if name in ignored: names.add " " & name
        let expected = "command ignores" & names & "\nchild ignores" & names &
          "\n"
        let start = @[program, "start", ignored]
        # The control: the program itself says what it was given.
        check run(start & @[program], env) == (expected, 0)
        check run(start & monitored("one", @[program]), env) == (expected, 0)
        # The monitor really was in both programs.
        let dep = readMonitorDepFile(work / "one.iomon")
        check dep.completeness == mcComplete
        check dep.records.countIt(it.kind == mrProcessStart) >= 2
        check run(start & monitored("outer", monitored("inner", @[program])),
          env) == (expected, 0)

    for (ignored, answer) in [("none", "child ended by the signal\n"),
                              ("HUP", "child lives\n")]:
      test "t_hangup_" & ignored.toLowerAscii():
        let start = @[program, "start", ignored]
        let command = @[program, "hangup"]
        check run(start & command, env) == (answer, 0)
        check run(start & monitored("hangup", command), env) == (answer, 0)

    for (ignored, mode, answer) in [
        ("none", "pipe", ("", 128 + 13)),
        ("PIPE", "pipe", ("the write failed\n", 0)),
        ("none", "ignore-pipe", ("the write failed\n", 0))]:
      test "t_sigpipe_" & ignored.toLowerAscii() & "_" & mode.replace('-', '_'):
        let start = @[program, "start", ignored]
        let command = @[program, mode]
        check run(start & command, env) == answer
        check run(start & monitored("pipe", command), env) == answer
        check run(start & monitored("outer", monitored("inner", command)),
          env) == answer

    test "t_clean_up":
      removeDir(work)
