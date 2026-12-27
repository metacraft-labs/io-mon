## A program started with a function taken from libc's own handle is monitored.
##
## WHY. `dlsym(dlopen("libc.so.6"), "execve")` answered with libc's function,
## so the exec reached none of the shim's handling. With an environment that
## did not name the shim, the new program ran unmonitored and the capture
## still graded complete.
##
## WHAT THIS TEST GRADES. A host forks. The child starts a program that reads
## one file, with the shim stripped from its environment:
##   * `bound`: `execve` as the loader binds it, the control that has always
##     been hooked;
##   * `execve`, `execvpe`, `posix_spawn`: from the libc handle.
## For each, the program's read must be in the capture and the grade complete.
## `names` compares, for every start function, the handle's answer with the one
## a program gets when the loader binds the name: they must be the same. The
## host is position independent: in another program, taking the address of
## `execve` gives the program its own entry for it.
## `other` asks the same handle for functions that start no program, `open` and
## `read` among them, which the shim does hook. It must get libc's own.
##
## THE HOOK LIBRARY BEHIND THE SHIM. `behind` runs the host with a second
## preload that defines `execve` and forwards to the one it finds through the
## libc handle. It must get libc's: with the shim's, the two would call each
## other until the stack ends. `behind-execv` defines `execve` as well, but
## forwards to libc's `execv`: the name it asks for has no other definition
## behind the shim, and the shim's `execv` forwards to the next `execve`, so
## answering with it would be the same endless call. Both cases fail if the
## host does not finish.
##
## Mocks: none. Real programs, real shim, real files.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]

import io_mon
import build_test_shim

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = repoRoot.parentDir() / "nim-stackable-hooks" / "src"
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const hostSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
typedef int (*execve_fn)(const char *, char *const *, char *const *);
typedef int (*spawn_fn)(pid_t *, const char *, const void *, const void *,
                        char *const *, char *const *);

int main(int argc, char **argv) {
  if (argc < 4) return 2;
  const char *mode = argv[1], *child = argv[2];
  void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
  if (libc == NULL) return 3;
  if (strcmp(mode, "other") == 0) {
    Dl_info where, base;
    const char *others[] = {"getppid", "open", "read", "gnu_get_libc_version"};
    void *g = dlsym(libc, "gnu_get_libc_version");
    if (g == NULL || !dladdr(g, &base)) return 4;
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
      void *f = dlsym(libc, others[i]);
      if (f == NULL || !dladdr(f, &where)) return 4;
      if (where.dli_fbase != base.dli_fbase) return 5;
    }
    return 0;
  }
  if (strcmp(mode, "names") == 0) {
    const char *starts[] = {"execve", "execv", "execvp", "execvpe", "execl",
      "execle", "execlp", "fexecve", "execveat", "posix_spawn",
      "posix_spawnp", "pidfd_spawn", "pidfd_spawnp"};
    int bad = 0;
    for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) {
      (void)dlerror();
      void *f = dlsym(libc, starts[i]);
      if (f == NULL) { /* an older libc lacks it */
        printf("no %s in this libc\n", starts[i]);
        continue;
      }
      if (dlerror() != NULL) {
        printf("%s: found, and still an error\n", starts[i]);
        bad = 1;
      }
      if (f != dlsym(RTLD_DEFAULT, starts[i])) {
        printf("%s: not the function a bound call gets\n", starts[i]);
        bad = 1;
      }
    }
    return bad ? 12 : 0;
  }
  /* The second hook library looks its function up now, before any function
   * that starts a program is called. */
  void (*prepare)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "behind_prepare");
  if (prepare != NULL) prepare();
  size_t n = 0, k = 0;
  while (environ[n] != NULL) n++;
  char **envp = calloc(n + 1, sizeof(char *));
  if (envp == NULL) return 6;
  for (size_t i = 0; i < n; i++)
    if (strncmp(environ[i], "LD_PRELOAD=", 11) != 0) envp[k++] = environ[i];
  char *cargv[] = {(char *)child, argv[3], NULL};
  pid_t pid = 0;
  if (strcmp(mode, "posix_spawn") == 0) {
    spawn_fn start = (spawn_fn)dlsym(libc, "posix_spawn");
    if (start == NULL || start(&pid, child, NULL, NULL, cargv, envp) != 0)
      return 7;
  } else {
    execve_fn start = execve;
    if (strcmp(mode, "bound") != 0) start = (execve_fn)dlsym(libc, mode);
    if (start == NULL) return 8;
    pid = fork();
    if (pid < 0) return 9;
    if (pid == 0) {
      start(child, cargv, envp);
      _exit(126);
    }
  }
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) return 10;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 11;
}
"""

const childSource = """
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char buf[16];
  int fd = argc < 2 ? -1 : open(argv[1], O_RDONLY);
  if (fd < 0) return 21;
  return read(fd, buf, sizeof(buf)) > 0 ? 0 : 22;
}
"""

const behindSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#ifdef THROUGH_EXECV
#include <unistd.h>
typedef int (*execv_fn)(const char *, char *const *);
static execv_fn own = NULL;
void behind_prepare(void) {
  void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
  if (libc != NULL) own = (execv_fn)dlsym(libc, "execv");
}
int execve(const char *path, char *const argv[], char *const envp[]) {
  environ = (char **)envp;
  return own == NULL ? -1 : own(path, argv);
}
#else
typedef int (*execve_fn)(const char *, char *const *, char *const *);
static execve_fn own = NULL;
void behind_prepare(void) {
  void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
  if (libc != NULL) own = (execve_fn)dlsym(libc, "execve");
}
int execve(const char *path, char *const argv[], char *const envp[]) {
  return own == NULL ? -1 : own(path, argv, envp);
}
#endif
"""

suite "io-mon Linux shim: a start function taken from libc's handle":
  let work = expandFilename(getTempDir()) /
    ("io-mon-libc-handle-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  let shimLib = buildPrivateLinuxShim(repoRoot)
  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--out:" & snoopBin, snoopSrc])
  doAssert cli.code == 0, cli.output
  let cc = getEnv("CC", "cc")

  proc build(name, source: string; args: seq[string]): string =
    result = work / name
    writeFile(result & ".c", source)
    let built = run(cc, @[result & ".c", "-o", result] & args)
    doAssert built.code == 0, built.output

  let
    host = build("host", hostSource, @["-O0", "-fPIE", "-pie", "-ldl"])
    child = build("child", childSource, @[])
    behind = build("behind.so", behindSource, @["-shared", "-fPIC", "-ldl"])
    behindExecv = build("behind-execv.so", behindSource,
      @["-DTHROUGH_EXECV", "-shared", "-fPIC", "-ldl"])

  proc capture(mode: string; preload = ""):
      tuple[code: int; dep: MonitorDepFile; input: string] =
    let label = mode &
      (if preload.len > 0: "-" & preload.splitFile.name else: "")
    result.input = work / (label & ".txt")
    writeFile(result.input, "input\n")
    var env = newStringTable(modeCaseSensitive)
    for k, v in envPairs(): env[k] = v
    env.del("LD_PRELOAD")
    if preload.len > 0: env["LD_PRELOAD"] = preload
    env["REPRO_MONITOR_SHIM_LIB"] = shimLib
    let depfile = work / (label & ".iomon")
    let cap = run(snoopBin, @["run", "--depfile", depfile, "--", host, mode,
      child, result.input], env)
    checkpoint(cap.output)
    result.code = cap.code
    if fileExists(depfile):
      result.dep = readMonitorDepFile(depfile)
      for r in result.dep.records:
        if r.kind in {mrEventLoss, mrProcessExec, mrProcessStart,
                      mrProcessSpawn}:
          checkpoint($r.kind & " pid=" & $r.osPid & " " & r.path & " " &
            r.detail)

  for mode in ["bound", "execve", "execvpe", "posix_spawn"]:
    test "t_the_started_program_is_monitored_" & mode:
      let c = capture(mode)
      check c.code == 0
      check c.dep.records.anyIt(it.kind == mrFileOpen and it.path == c.input)
      check c.dep.completeness == mcComplete

  test "t_another_function_is_still_libcs_own":
    check capture("other").code == 0

  test "t_every_start_function_is_the_shims_from_the_handle":
    check capture("names").code == 0

  test "t_a_hook_library_behind_the_shim_does_not_call_itself":
    let c = capture("bound", preload = behind)
    check c.code == 0
    check c.dep.records.anyIt(it.kind == mrFileOpen and it.path == c.input)

  test "t_a_hook_library_that_forwards_to_another_name_does_not_either":
    let c = capture("bound", preload = behindExecv)
    check c.code == 0
    check c.dep.records.anyIt(it.kind == mrFileOpen and it.path == c.input)

  removeDir(work)
