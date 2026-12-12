## The Linux shim exports exactly a reviewed set of symbols.
##
## WHY. Every symbol in the shim's dynamic symbol table can be found with
## `dlsym` and called by the program the shim monitors. The shim used to
## export about 450 of them, and several let a program hide its own reads
## with no loss: `repro_monitor_shim_disable_current_thread` (removed),
## `stackable_linux_preload_enter_hook` (mutes the calling thread),
## `ct_linux_inline_syscall_reset` with `ct_linux_retract_inline_loss_if_drained`
## (forget trapped raw-syscall reads and withdraw their loss), the
## `ct_linux_preload_real_*` entry points (the real libc call, unrecorded), the
## hook-registration and code-patching functions, and the raw-syscall owner
## protocol of nested shims (`ct_linux_preload_raw_owner_subscribe_v2`: a
## program could attach its own callbacks, which the shim then runs inside
## its hooks, unrecorded). The version script
## (`src/io_mon/hooks/linux_preload_versions.map`) now keeps the internals
## local. It cannot use `local: *` with an explicit `global:` list: a symbol
## listed in a named version node is bound to that version, and the
## interposers must stay unversioned so that a program's reference to any
## glibc version of `open`, `stat` or `posix_spawn` binds to them.
##
## WHAT THIS GRADES.
## - "the dynamic symbol table is the reviewed list": the production shim
##   built here exports exactly the names below, no more and no fewer. A new
##   export, or one that disappears, fails this case until the list is
##   updated, in review, with a reason for each non-libc name.
## - "every reviewed non-libc export leaves the capture whole": a monitored
##   program looks each of them up with `dlsym` and calls it with the
##   arguments its API allows, between two reads; both reads must be recorded
##   and the capture complete. It also checks that none of the internals
##   above can be found by name. (The libc interposers are exercised by every
##   other live test.)
##
## The lists are per CPU; they were read from the shim built for x86-64 and
## for AArch64. 32-bit ARM (armhf) has NO reviewed list: no CI leg runs this
## test there, and the test fails on any CPU without a list, naming the
## names to review, rather than pass unreviewed.
##
## Mocks: none. The real shim, `nm`, a real C program and `runMonitored`.

import foreign_preload_isolation

import std/[algorithm, os, osproc, sequtils, sets, strtabs, strutils,
            tempfiles, unittest]

import io_mon
import build_test_shim, unmonitored_env

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

const InterposersAllCpus = [
  ## Interposed libc entry points, on every supported CPU.
  "__lxstat", "__open64_2", "__open_2", "__openat64_2", "__openat_2",
  "__pread64_chk", "__pread_chk", "__read_chk", "__readlink_chk",
  "__readlinkat_chk", "__realpath_chk", "__xstat", "_exit", "_Exit", "_Fork",
  "access", "arc4random", "arc4random_buf", "arc4random_uniform",
  "canonicalize_file_name", "clock_gettime", "clone", "close", "closedir",
  "connect", "copy_file_range", "creat", "creat64", "dlmopen", "dlopen",
  "dlsym@@GLIBC_2.34", "eventfd", "execl", "execle", "execlp", "execv",
  "execve", "execveat", "execvp", "execvpe", "faccessat", "fclose",
  "fdopendir", "fexecve", "fopen", "fopen64", "fork", "fread", "fstatat",
  "fstatat64", "getentropy", "getenv", "getrandom", "gettimeofday", "glob",
  "glob64", "link", "linkat", "lstat", "lstat64", "mkdir", "mkdirat",
  "mkdtemp", "mkostemp", "mkostemp64", "mkostemps", "mkostemps64", "mkstemp",
  "mkstemp64", "mkstemps", "mkstemps64", "mmap", "mmap64", "mprotect",
  "mremap", "munmap", "open", "open64", "openat", "openat64", "opendir",
  "pidfd_spawn", "pidfd_spawnp", "pipe", "pipe2", "pkey_mprotect", "popen",
  "posix_spawn", "posix_spawnp", "pread", "pread64", "preadv", "preadv64",
  "read", "readdir", "readdir64", "readlink", "readlinkat", "readv",
  "realpath", "remove", "rename", "renameat", "renameat2", "rmdir",
  "scandir", "scandir64", "sendfile", "sendfile64", "socketpair", "splice",
  "stat", "stat64", "statx", "symlink", "symlinkat", "syscall", "sysconf",
  "system", "time", "timerfd_create", "truncate", "truncate64", "uname",
  "unlink", "unlinkat", "wordexp", "write"
]
const InterposersTrapSignalCpus = [
  ## The trap-signal, signal-mask and longjmp interposers of
  ## `src/io_mon/hooks/linux_trap_signal.c`, which x86-64 builds and AArch64
  ## does not (measured on both).
  "__longjmp_chk", "__ppoll_chk", "__sigaction", "__sigsetjmp",
  "__xpg_sigpause", "_longjmp", "bsd_signal", "epoll_pwait", "epoll_pwait2",
  "getcontext", "longjmp", "posix_spawnattr_setsigmask", "ppoll", "pselect",
  "pthread_attr_destroy", "pthread_attr_getsigmask_np", "pthread_attr_init",
  "pthread_attr_setsigmask_np", "pthread_create", "pthread_sigmask",
  "setcontext", "setjmp", "sigaction", "sigandset", "sigblock", "sigdelset",
  "sigemptyset", "sigfillset", "siggetmask", "sighold", "sigignore",
  "siginterrupt", "sigisemptyset", "sigismember", "siglongjmp", "signal",
  "signalfd", "sigorset", "sigpause", "sigpending", "sigprocmask",
  "sigrelse", "sigset", "sigsetmask", "sigsuspend", "sigtimedwait",
  "sigwait", "sigwaitinfo", "swapcontext"
]

const ReviewedNonLibc = [
  ## Every exported name that is not an interposed libc function, and why
  ## the program gains nothing by calling it (each is also called by the
  ## second case below).
  "repro_monitor_shim_init",
    # The historical control ABI (tests/posix/test_io_mon_shim_builds_
    # standalone.nim). Returns at once once the image is initialised; only
    # initialises, never resets.
  "repro_monitor_shim_version",
    # A constant string.
  "repro_monitor_shim_flush",
    # Writes the calling thread's buffered records out; later records open
    # the fragment again. Drops nothing.
  "repro_monitor_shim_shutdown",
    # The exit flush: writes every thread's buffered records out, after the
    # closing library scan. Drops nothing.
  "repro_linux_monitor_shim_image_marker",
    # An empty function: its address marks "an io-mon shim image" for the
    # one-active-shim check and the host (src/io_mon/host_termination.nim).
  "repro_linux_monitor_shim_is_active",
    # Reads whether this image records the process.
  "repro_linux_monitor_shim_restores_default_disposition",
    # Reads the saved signal table for the host. Async-signal-safe, no write.
  "repro_monitor_shim_connection_nonce",
    # Copies the nonce the shim recorded for a connection on `fd` into the
    # caller's buffer (breakaway report authentication). Reads only.
]


const InterposersX86_64Only = ["dlsym@GLIBC_2.2.5"]
  ## The base version of the interposed `dlsym` differs per CPU.
const InterposersAArch64Only = ["dlsym@GLIBC_2.17"]

proc reviewedExports(): seq[string] =
  when defined(amd64):
    @InterposersAllCpus & @InterposersTrapSignalCpus & @InterposersX86_64Only &
      @ReviewedNonLibc
  elif defined(arm64):
    @InterposersAllCpus & @InterposersAArch64Only & @ReviewedNonLibc
  else:
    @[]

proc exportedNames(lib: string): seq[string] =
  ## The defined symbols of `lib`'s dynamic symbol table, with their version
  ## (`dlsym@GLIBC_2.2.5`), without the version-definition entries (`A`).
  let (output, code) = execCmdEx("nm -D --defined-only " & quoteShell(lib))
  doAssert code == 0, output
  for line in output.splitLines():
    let fields = line.splitWhitespace()
    if fields.len == 3 and fields[1] != "A":
      result.add fields[2]
  result.sort()

const probeSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static int read_file(const char *path) {
  char buf[16];
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  ssize_t n = read(fd, buf, sizeof buf);
  close(fd);
  return n > 0;
}

#define LOOKUP(name) dlsym(RTLD_DEFAULT, name)

/* Internals that used to be exported and could change what is recorded:
 * none may be found by name. */
static const char *const hidden[] = {
  "ct_linux_preload_raw_owner_subscribe_v2",
  "ct_linux_preload_syscall_replacement",
  "ct_linux_preload_library_scan_owner",
  "stackable_linux_preload_enter_hook",
  "ct_linux_inline_syscall_reset",
  "ct_linux_retract_inline_loss_if_drained",
  "ct_linux_preload_real_open",
  "repro_monitor_shim_disable_current_thread",
};

/* probe BEFORE AFTER: read BEFORE, call every reviewed non-libc export with
 * the arguments its API allows, read AFTER. Exit 10 + i when export i is
 * missing, 40 + i when hidden name i is found. */
int main(int argc, char **argv) {
  if (argc != 3) return 2;
  if (!read_file(argv[1])) return 3;
  for (unsigned i = 0; i < sizeof hidden / sizeof hidden[0]; i++)
    if (LOOKUP(hidden[i]) != NULL) return 40 + (int)i;
  const char *(*version)(void) = LOOKUP("repro_monitor_shim_version");
  int (*init)(const char *) = LOOKUP("repro_monitor_shim_init");
  int (*flush)(void) = LOOKUP("repro_monitor_shim_flush");
  int (*shutdown)(void) = LOOKUP("repro_monitor_shim_shutdown");
  int (*nonce)(int, char *, size_t) =
      LOOKUP("repro_monitor_shim_connection_nonce");
  void (*marker)(void) = LOOKUP("repro_linux_monitor_shim_image_marker");
  int (*active)(void) = LOOKUP("repro_linux_monitor_shim_is_active");
  int (*restores)(int) =
      LOOKUP("repro_linux_monitor_shim_restores_default_disposition");
  void *all[] = {version, init, flush, shutdown, nonce, marker, active,
                 restores};
  for (unsigned i = 0; i < sizeof all / sizeof all[0]; i++)
    if (all[i] == NULL) return 10 + (int)i;
  printf("%s %d %d\n", version(), active(), restores(SIGTERM));
  marker();
  init(NULL);
  init("/nonexistent/io-mon-config");
  int pair[2];
  char buf[64];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return 30;
  printf("nonce=%d %d\n", nonce(pair[0], buf, sizeof buf),
         nonce(-1, buf, sizeof buf));
  close(pair[0]);
  close(pair[1]);
  flush();
  shutdown();
  if (!read_file(argv[2])) return 4;
  return 0;
}
"""

suite "io-mon Linux: the shim's exported symbols":
  let work = createTempDir("io-mon-shim-exports-", "")
  let shim = buildPrivateLinuxShim(repoRoot)

  test "the dynamic symbol table is the reviewed list":
    let reviewed = reviewedExports()
    let exported = exportedNames(shim)
    checkpoint("exported: " & $exported.len)
    if reviewed.len == 0:
      checkpoint("no reviewed list for this CPU; review and add these: " &
        exported.join(" "))
      fail()
    else:
      let added = exported.filterIt(it notin reviewed.toHashSet)
      let removed = reviewed.filterIt(it notin exported.toHashSet)
      checkpoint("exported but not reviewed: " & added.join(" "))
      checkpoint("reviewed but not exported: " & removed.join(" "))
      check added.len == 0
      check removed.len == 0

  test "every reviewed non-libc export leaves the capture whole":
    let probe = work / "probe"
    writeFile(probe & ".c", probeSource)
    let built = execCmdEx(quoteShellCommand(@[getEnv("CC", "cc"), "-O1",
      probe & ".c", "-ldl", "-o", probe]))
    checkpoint(built.output)
    require built.exitCode == 0
    let before = work / "before.txt"
    let after = work / "after.txt"
    writeFile(before, "before\n")
    writeFile(after, "after\n")
    let priorShim = getEnv("REPRO_MONITOR_SHIM_LIB")
    putEnv("REPRO_MONITOR_SHIM_LIB", shim)
    var req: FsSnoopRequest
    req.command = @[probe, before, after]
    req.depFilePath = work / "probe.iomon"
    req.streamMode = fsoNone
    for key, value in unmonitoredEnv().pairs: req.env.add (key, value)
    req.env.add ("REPRO_MONITOR_SHIM_LIB", shim)
    let r = runMonitored(req)
    if priorShim.len > 0: putEnv("REPRO_MONITOR_SHIM_LIB", priorShim)
    else: delEnv("REPRO_MONITOR_SHIM_LIB")
    checkpoint("exit=" & $r.exitCode & " completeness=" & $r.completeness)
    for rec in r.depFile.records:
      if rec.kind == mrEventLoss: checkpoint("  loss: " & rec.detail)
    check r.exitCode == 0
    for path in [before, after]:
      check r.depFile.records.anyIt(it.kind == mrFileOpen and it.path == path)
    check r.completeness == mcComplete

  removeDir(work)
