## A raw signal call in an image the scan excludes keeps the trap signal the
## shim's.
##
## WHY. On Linux the inline raw-syscall scan replaces each raw `syscall` of a
## monitored program with `int3`, so a patched site is only as safe as
## SIGTRAP's disposition and mask. The shim keeps both virtual
## (src/io_mon/hooks/linux_trap_signal.c): it interposes the libc calls that
## change them and traps the raw ones at patched sites. The scan used to skip
## every image under `/nix/store`, `/lib` and `/usr/lib` entirely, and such an
## image (another runtime's own code: Go's `runtime·rt_sigaction`, a
## sanitizer's `internal_sigaction`) issues `rt_sigaction` and
## `rt_sigprocmask` as raw system calls that were neither interposed nor
## trapped. Measured at io-mon `8decbfc` with this test's library on an
## excluded path: installing its own SIGTRAP handler made the program's next
## patched site end the process under `io-mon run` (0 without it): the
## library's handler returned into the second byte of the patched
## instruction, which exited 139 (SIGSEGV) in this test's build and 132
## (SIGILL) in another, as the bytes after the site decide; blocking SIGTRAP
## made it exit 133. The fix
## (src/io_mon/hooks/linux_preload_runtime.nim, "THE TRAP SIGNAL'S GUARD"):
## once the process has a patched site, every raw syscall of such an image is
## patched too (the C runtime and the loader excepted), and whatever it
## changed before its sites were patched is taken into the virtual view.
##
## WHAT THIS TEST GRADES. A small shared object, `libexcl.so`, issues its own
## raw system calls: the number loaded just before the instruction (as Go's
## runtime does) and through a generic wrapper that takes the number in a
## register. It is installed under `/usr/lib/`, one of the excluded prefixes.
## A test cannot write there, so this test process moves into a private user
## and mount namespace and mounts an overlay over `/usr` whose upper layer is
## a tmpfs; every program, the unmonitored control included, runs inside it.
## `/usr/lib` is given its own copy in the upper layer first: where it exists
## below (every distribution but NixOS) it belongs to the host's root, whom
## the namespace does not map, and nothing could be created in it.
## Where the host refuses an unprivileged user namespace or those mounts,
## every case reports an explicit skip, and a run that sets
## `IO_MON_TEST_REQUIRE_USERNS=1` (CI does) fails them instead
## (`tests/helpers/userns_requirement.nim`).
##
## Each case runs a host first unmonitored (the control) and then under
## `io-mon run`, which must give the same output and exit status:
##   - handler / handler-generic: the library installs its own SIGTRAP
##     handler by a raw `rt_sigaction` (immediate number / generic wrapper),
##     sigaction(3) reads that handler back, then the host reaches its own
##     patched site, whose open the capture must record;
##   - mask: the library blocks SIGTRAP by a raw `rt_sigprocmask`, the host's
##     mask query shows it blocked, then it reaches its patched site;
##   - samask: the library installs a SIGUSR1 handler whose sa_mask holds
##     SIGTRAP, and that handler reaches the host's patched site;
##   - excl-open: the library opens a file through its generic wrapper, and
##     the capture records that open: the excluded image's raw syscalls are
##     observed now, not only guarded;
##   - late-handler / late-mask: a host with no raw syscall of its own lets
##     the library change SIGTRAP's state while nothing is patched, then
##     `dlopen`s a library outside the excluded prefixes whose raw `syscall`
##     becomes the process's first patched site; the state the library set
##     is taken into the virtual view (`ct_trapsig_resync`), and the site
##     works;
##   - late-thread: as late-mask, but another thread blocks SIGTRAP for real
##     and then calls the new site and a raw syscall of the excluded library.
##     No thread can change another's mask, so the scan patches neither (their
##     calls go unobserved), reported as event loss, and the program runs as
##     it does unmonitored.
## Two more cases grade the scope: `site-byte` reads the library's own
## `syscall` instruction and finds it patched (`cc`) under the monitor in a
## process with a patched site, and `nosite` finds it untouched (`0f`) in a
## process with none, which the scan leaves alone.
##
## Falsifying mutations, each measured to turn the named cases red: removing
## the `scanExcludedImages` call from `ensureTrapSignalGuard` (handler,
## handler-generic, mask, samask, excl-open, site-byte); removing
## `cTrapSignalResync()` there (late-handler and late-mask exit 133);
## making `otherThreadBlockingTrapSignal` return 0 (late-thread exits 133);
## reading the other threads' masks only after the excluded images are
## patched (late-thread exits 133 at the library's site).
##
## x86_64 only: the excluded-image pass on 32-bit ARM scans `svc #0` words as
## the program's own scan does, and no CI host runs it.
##
## Mocks: none. Real shim, real programs and compilers, a real overlay mount
## in a real user namespace, and the real kernel.

import foreign_preload_isolation

import std/[os, osproc, sequtils, streams, strtabs, strutils, unittest]
import std/posix except unshare

import io_mon
import build_test_shim
import unmonitored_env
import userns_requirement

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  hooksSrc = getEnv("STACKABLE_HOOKS_SRC",
    repoRoot.parentDir() / "nim-stackable-hooks" / "src")
  snoopSrc = repoRoot / "cmd" / "io_mon_snoop.nim"
  excludedDir = "/usr/lib/io-mon-excluded-image-test"
    ## Where the excluded library is mounted. No directory excludes an image
    ## (SEC-747): it is excluded because the launcher lists it
    ## (`--exempt-image`), by identity and build-id.

proc cRuntimeObjects(): seq[string] =
  ## This process's C runtime files: those mapped with a glibc soname as file
  ## name, and the loader.
  for line in lines("/proc/self/maps"):
    let path = line.splitWhitespace()[^1]
    if not path.startsWith("/"): continue
    let name = path.extractFilename
    if (name in ["libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0",
                 "librt.so.1", "libresolv.so.2"] or
        name.startsWith("ld-linux-")) and path notin result:
      result.add path

proc unshare(flags: cint): cint {.importc, header: "<sched.h>".}
proc mount(source, target, fstype: cstring; flags: culong; data: cstring): cint
  {.importc, header: "<sys/mount.h>".}
{.passc: "-D_GNU_SOURCE".}

const
  cloneNewUser = 0x10000000.cint
  cloneNewNs = 0x00020000.cint
  msRec = 0x4000.culong
  msSlave = 0x80000.culong

proc run(cmd: string; args: seq[string]; env: StringTableRef = nil):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

const excludedSource = """
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Raw system calls as another runtime issues them, from its own
 * instructions. The first two load the number just before the `syscall`
 * (Go's runtime·rt_sigaction does); excl_raw4 is a generic wrapper that
 * takes it in a register; excl_getpid's site is read by the host. */
long excl_rt_sigaction(long sig, const void *act, void *oact, long size);
long excl_rt_sigprocmask(long how, const void *set, void *oset, long size);
long excl_raw4(long nr, long a1, long a2, long a3, long a4);
long excl_getpid(void);
extern const unsigned char excl_getpid_site[];
void excl_restorer(void);
__asm__(
  ".text\n"
  ".globl excl_rt_sigaction\n"
  ".type excl_rt_sigaction,@function\n"
  "excl_rt_sigaction:\n"
  " .cfi_startproc\n"
  " mov %rcx, %r10\n"
  " mov $13, %eax\n"
  " syscall\n"
  " ret\n"
  " .cfi_endproc\n"
  ".globl excl_rt_sigprocmask\n"
  ".type excl_rt_sigprocmask,@function\n"
  "excl_rt_sigprocmask:\n"
  " .cfi_startproc\n"
  " mov %rcx, %r10\n"
  " mov $14, %eax\n"
  " syscall\n"
  " ret\n"
  " .cfi_endproc\n"
  ".globl excl_raw4\n"
  ".type excl_raw4,@function\n"
  "excl_raw4:\n"
  " .cfi_startproc\n"
  " mov %rdi, %rax\n"
  " mov %rsi, %rdi\n"
  " mov %rdx, %rsi\n"
  " mov %rcx, %rdx\n"
  " mov %r8, %r10\n"
  " syscall\n"
  " ret\n"
  " .cfi_endproc\n"
  ".globl excl_getpid\n"
  ".type excl_getpid,@function\n"
  "excl_getpid:\n"
  " .cfi_startproc\n"
  " mov $39, %eax\n"
  ".globl excl_getpid_site\n"
  "excl_getpid_site:\n"
  " syscall\n"
  " ret\n"
  " .cfi_endproc\n"
  ".globl excl_restorer\n"
  ".type excl_restorer,@function\n"
  "excl_restorer:\n"
  " mov $15, %eax\n"
  " syscall\n");

struct kact { void *handler; unsigned long flags; void *restorer;
              unsigned long mask; };
#define KSA_RESTORER 0x04000000UL

static volatile int lib_traps = 0;
static void lib_trap(int sig, siginfo_t *info, void *uc) {
  (void)sig; (void)info; (void)uc;
  lib_traps++;
}

void *excl_trap_handler(void) { return (void *)lib_trap; }

long excl_install_trap_handler(int generic) {
  struct kact k = { (void *)lib_trap, SA_SIGINFO | KSA_RESTORER,
                    (void *)excl_restorer, 0 };
  return generic ? excl_raw4(SYS_rt_sigaction, SIGTRAP, (long)&k, 0, 8)
                 : excl_rt_sigaction(SIGTRAP, &k, 0, 8);
}

long excl_block_trap(void) {
  unsigned long set = 1UL << (SIGTRAP - 1);
  return excl_rt_sigprocmask(SIG_BLOCK, &set, 0, 8);
}

long excl_install_usr1(void (*handler)(int)) {
  struct kact k = { (void *)handler, KSA_RESTORER, (void *)excl_restorer,
                    1UL << (SIGTRAP - 1) };
  return excl_rt_sigaction(SIGUSR1, &k, 0, 8);
}

int excl_open(const char *path) {
  long fd = excl_raw4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
  if (fd < 0) return 0;
  excl_raw4(SYS_close, fd, 0, 0, 0);
  return 1;
}

int excl_site_byte(void) {
  (void)excl_getpid();
  return *(volatile const unsigned char *)excl_getpid_site;
}
"""

const hostSource = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

void *excl_trap_handler(void);
long excl_install_trap_handler(int generic);
long excl_block_trap(void);
long excl_install_usr1(void (*handler)(int));
int excl_open(const char *path);
int excl_site_byte(void);

#if HOST_HAS_SITE
/* The host's one raw `syscall` instruction: the shim patches it. */
static long __attribute__((noinline))
raw4(long nr, long a0, long a1, long a2, long a3) {
  register long r10 __asm__("r10") = a3;
  long ret;
  __asm__ volatile("syscall" : "=a"(ret)
                   : "0"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
                   : "rcx", "r11", "memory");
  return ret;
}
static int site_open(const char *name) {
  long fd = raw4(SYS_openat, AT_FDCWD, (long)name, O_RDONLY, 0);
  if (fd < 0) return 0;
  close((int)fd);
  return 1;
}
#else
/* No raw syscall of its own: its first patched site comes from libprog. */
static int (*site_open)(const char *name);
static void load_prog(const char *path) {
  void *h = dlopen(path, RTLD_NOW);
  if (h == NULL) { printf("dlopen: %s\n", dlerror()); _exit(5); }
  site_open = (int (*)(const char *))dlsym(h, "prog_open");
}
#endif

static int trap_blocked(void) {
  sigset_t m;
  sigemptyset(&m);
  pthread_sigmask(SIG_BLOCK, NULL, &m);
  return sigismember(&m, SIGTRAP);
}

static int handler_is_lib(void) {
  struct sigaction q;
  memset(&q, 0, sizeof q);
  sigaction(SIGTRAP, NULL, &q);
  return (void *)q.sa_sigaction == excl_trap_handler();
}

static volatile int usr1_open = 0;
static void on_usr1(int sig) { (void)sig; usr1_open = site_open("in-samask.txt"); }

#if !HOST_HAS_SITE
static int ready[2], go[2];
static void *blocking_thread(void *arg) {
  (void)arg;
  char c = 0;
  /* Nothing on this thread reads its mask before the scan: a query through
   * the shim would take the real block into the view and lift it. */
  long r = excl_block_trap();
  if (write(ready[1], &c, 1) != 1) return NULL;
  if (read(go[0], &c, 1) != 1) return NULL;
  int opened = site_open("in-late-thread-t.txt");
  /* A raw syscall of the excluded image too: it must not have been patched
   * either, or this thread dies at it. */
  int excl = excl_site_byte();
  int blocked = trap_blocked();
  printf("thread rc=%ld trap-blocked=%d open=%d excl-site=%02x\n", r, blocked,
         opened, excl);
  fflush(stdout);
  return NULL;
}
#endif

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  const char *mode = argv[1];
  if (chdir(argv[2]) != 0) return 3;
  setvbuf(stdout, NULL, _IONBF, 0);
#if HOST_HAS_SITE
  if (strcmp(mode, "handler") == 0 || strcmp(mode, "handler-generic") == 0) {
    long r = excl_install_trap_handler(mode[7] == '-');
    int lib = handler_is_lib();
    int opened = site_open(mode[7] == '-' ? "in-handler-generic.txt"
                                          : "in-handler.txt");
    printf("rc=%ld handler-is-lib=%d open=%d\n", r, lib, opened);
    return 0;
  }
  if (strcmp(mode, "mask") == 0) {
    long r = excl_block_trap();
    int blocked = trap_blocked();
    int opened = site_open("in-mask.txt");
    printf("rc=%ld trap-blocked=%d open=%d\n", r, blocked, opened);
    return 0;
  }
  if (strcmp(mode, "samask") == 0) {
    long r = excl_install_usr1(on_usr1);
    struct sigaction q;
    memset(&q, 0, sizeof q);
    sigaction(SIGUSR1, NULL, &q);
    int held = sigismember(&q.sa_mask, SIGTRAP);
    raise(SIGUSR1);
    printf("rc=%ld samask-trap=%d usr1-open=%d\n", r, held, usr1_open);
    return 0;
  }
  if (strcmp(mode, "excl-open") == 0) {
    int lib = excl_open("in-excl-open.txt");
    int opened = site_open("in-excl-open-host.txt");
    printf("excl-open=%d open=%d\n", lib, opened);
    return 0;
  }
  if (strcmp(mode, "where") == 0) {
    Dl_info info;
    memset(&info, 0, sizeof info);
    dladdr(excl_trap_handler(), &info);
    printf("lib=%s\n", info.dli_fname ? info.dli_fname : "?");
    return 0;
  }
  if (strcmp(mode, "site-byte") == 0) {
    int opened = site_open("in-site-byte.txt");
    printf("site=%02x open=%d\n", excl_site_byte(), opened);
    return 0;
  }
#else
  if (strcmp(mode, "nosite") == 0) {
    printf("site=%02x\n", excl_site_byte());
    return 0;
  }
  if (argc < 4) return 2;
  if (strcmp(mode, "late-handler") == 0) {
    long r = excl_install_trap_handler(0);
    load_prog(argv[3]);
    int opened = site_open("in-late-handler.txt");
    printf("rc=%ld handler-is-lib=%d open=%d\n", r, handler_is_lib(), opened);
    return 0;
  }
  if (strcmp(mode, "late-mask") == 0) {
    long r = excl_block_trap();
    load_prog(argv[3]);
    int opened = site_open("in-late-mask.txt");
    printf("rc=%ld trap-blocked=%d open=%d\n", r, trap_blocked(), opened);
    return 0;
  }
  if (strcmp(mode, "late-thread") == 0) {
    if (pipe(ready) != 0 || pipe(go) != 0) return 4;
    pthread_t t;
    pthread_create(&t, NULL, blocking_thread, NULL);
    char c = 0;
    if (read(ready[0], &c, 1) != 1) return 4;
    load_prog(argv[3]);
    if (write(go[1], &c, 1) != 1) return 4;
    pthread_join(t, NULL);
    printf("open=%d\n", site_open("in-late-thread.txt"));
    return 0;
  }
#endif
  return 2;
}
"""

const progSource = """
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A raw `syscall` outside the excluded prefixes: the program scan patches
 * it when the library is loaded. */
int prog_open(const char *name) {
  register long r10 __asm__("r10") = 0;
  long fd;
  __asm__ volatile("syscall" : "=a"(fd)
                   : "0"((long)SYS_openat), "D"((long)AT_FDCWD),
                     "S"(name), "d"((long)O_RDONLY), "r"(r10)
                   : "rcx", "r11", "memory");
  if (fd < 0) return 0;
  close((int)fd);
  return 1;
}
"""

proc enterExcludedPrefix(work, library: string): tuple[ok: bool; why: string] =
  ## Move this test process into a private user and mount namespace, mount
  ## an overlay over `/usr` whose upper layer is a tmpfs, and install
  ## `library` in `excludedDir` there. The process itself moves, so every
  ## program the test starts, the unmonitored control included, sees the
  ## same files. Returns false, with the reason, when the host refuses an
  ## unprivileged user namespace or the mounts made in it.
  let uid = getuid()
  let gid = getgid()
  if unshare(cloneNewUser or cloneNewNs) != 0:
    let err = errno
    # EINVAL is a multi-threaded caller: a defect of this test, not the host.
    doAssert err != EINVAL, "unshare refused: this test process has threads"
    return (false, "unprivileged user namespaces are unavailable: " &
      $strerror(err))
  try:
    writeFile("/proc/self/setgroups", "deny")
    writeFile("/proc/self/uid_map", "0 " & $uid & " 1")
    writeFile("/proc/self/gid_map", "0 " & $gid & " 1")
  except IOError as e:
    return (false, "the user namespace cannot map this user: " & e.msg)
  # Slave, not private: a private copy would keep every host mount it copied
  # mounted for as long as this process lives.
  if mount("none", "/", nil, msRec or msSlave, nil) != 0:
    return (false, "cannot make / a slave mount: " & $strerror(errno))
  let upper = work / "usr-upper"
  createDir(upper)
  if mount("tmpfs", cstring(upper), "tmpfs", 0, nil) != 0:
    return (false, "cannot mount a tmpfs: " & $strerror(errno))
  createDir(upper / "u")
  createDir(upper / "w")
  # Give each directory between `/usr` and `excludedDir` that already exists
  # under `/usr` (`/usr/lib` on a conventional distribution; NixOS has none)
  # its own copy in the upper layer, with the same permissions. An overlay
  # directory that exists only in the lower layer carries the lower one's
  # owner, here the host's root, which this user namespace does not map, so
  # creating an entry in it is refused (EACCES) even to the namespace's root:
  # its capabilities apply only to inodes whose owner the namespace maps
  # (capabilities(7), "Interaction with user namespaces";
  # https://man7.org/linux/man-pages/man7/user_namespaces.7.html). A
  # directory present in the upper layer is owned by this namespace's root,
  # and the overlay still shows the lower directory's entries through it
  # (https://docs.kernel.org/filesystems/overlayfs.html, "Directories").
  # The overlay root itself is the upper layer's root, so `/usr` needs none.
  var below = ""
  for part in parentDir(excludedDir).relativePath("/usr").split('/'):
    below = below / part
    let lower = "/usr" / below
    if not dirExists(lower):
      break
    createDir(upper / "u" / below)
    setFilePermissions(upper / "u" / below, getFilePermissions(lower))
  let options = "lowerdir=/usr,upperdir=" & upper / "u" & ",workdir=" &
    upper / "w" & ",xino=off"
  if mount("overlay", "/usr", "overlay", 0, cstring(options)) != 0:
    return (false, "unprivileged overlay mounts are unavailable: " &
      $strerror(errno))
  createDir(excludedDir)
  copyFile(library, excludedDir / library.extractFilename)
  (true, "")

proc lineValue(output, key: string): string =
  ## The value after `key=` on the first line that has it, up to a space.
  for line in output.splitLines():
    for field in line.splitWhitespace():
      if field.startsWith(key & "="):
        return field[key.len + 1 .. ^1]
  ""

suite "a raw signal call in an excluded image keeps the trap signal the shim's":
  when defined(linux) and defined(amd64):
    let work = expandFilename(getTempDir()) /
      ("io-mon-excluded-image-" & $getCurrentProcessId())
    removeDir(work)
    createDir(work)
    let shimLib = buildPrivateLinuxShim(repoRoot)
    let snoopBin = work / "io-mon"
    let cli = run("nim", @[
      "c", "--hints:off", "--warnings:off", "--threads:on",
      "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
      "--nimcache:" & (work / "nimcache"), "--out:" & snoopBin, snoopSrc])
    checkpoint(cli.output)
    doAssert cli.code == 0, "io-mon CLI build failed"
    let cc = getEnv("CC", "cc")
    proc compile(args: seq[string]) =
      let r = run(cc, args)
      checkpoint(r.output)
      doAssert r.code == 0, "compile failed: " & args.join(" ")
    let libDir = work / "lib"
    createDir(libDir)
    let excluded = libDir / "libexcl.so"
    writeFile(work / "libexcl.c", excludedSource)
    compile(@[work / "libexcl.c", "-O1", "-shared", "-fPIC",
              "-Wl,--build-id", "-o", excluded])
    let prog = work / "libprog.so"
    writeFile(work / "libprog.c", progSource)
    compile(@[work / "libprog.c", "-O1", "-shared", "-fPIC", "-o", prog])
    writeFile(work / "host.c", hostSource)
    let host = work / "host"
    compile(@[work / "host.c", "-O1", "-DHOST_HAS_SITE=1", "-pthread",
              "-L" & libDir, "-lexcl", "-Wl,-rpath," & excludedDir,
              "-o", host])
    let lateHost = work / "late-host"
    compile(@[work / "host.c", "-O1", "-DHOST_HAS_SITE=0", "-pthread",
              "-L" & libDir, "-lexcl", "-ldl", "-Wl,-rpath," & excludedDir,
              "-o", lateHost])
    let tree = work / "tree"
    createDir(tree)
    for name in ["handler", "handler-generic", "mask", "samask", "excl-open",
                 "excl-open-host", "site-byte", "late-handler", "late-mask",
                 "late-thread", "late-thread-t"]:
      writeFile(tree / ("in-" & name & ".txt"), name)
    let entered = enterExcludedPrefix(work, excluded)
    let bareEnv = unmonitoredEnv()
    let monitoredEnv = unmonitoredEnv()
    monitoredEnv["REPRO_MONITOR_SHIM_LIB"] = shimLib

    proc bare(bin, mode: string): tuple[output: string; code: int] =
      result = run(bin, @[mode, tree, prog], bareEnv)
      checkpoint("unmonitored " & bin.extractFilename & " " & mode &
                 ": exit " & $result.code & ": " & result.output)

    proc monitored(bin, mode: string; depfile: var string):
        tuple[output: string; code: int] =
      depfile = work / (bin.extractFilename & "-" & mode & ".iomon")
      var args = @["run", "--depfile", depfile, "--exempt-image",
                   excludedDir / "libexcl.so"]
      # A list given must name the C runtime too (SEC-747): the objects of
      # this process with a glibc soname as file name, and the loader (the
      # host is built against the same C runtime).
      for path in cRuntimeObjects():
        args.add @["--exempt-image", path]
      result = run(snoopBin, args & @["--", bin, mode, tree, prog],
                   monitoredEnv)
      if fileExists(depfile):
        for r in readMonitorDepFile(depfile).records:
          if r.kind == mrEventLoss:
            checkpoint("  loss: " & r.detail)
      checkpoint("monitored " & bin.extractFilename & " " & mode & ": exit " &
                 $result.code & ": " & result.output)

    proc sameAsBare(bin, mode: string; depfile: var string):
        tuple[output: string; code: int] =
      let control = bare(bin, mode)
      result = monitored(bin, mode, depfile)
      check result.code == control.code
      check result.output == control.output

    proc recordedOpen(depfile, name: string): bool =
      ## The capture recorded the open of `in-<name>.txt`.
      let dep = readMonitorDepFile(depfile)
      dep.records.anyIt(it.kind == mrFileOpen and
                        it.path == tree / ("in-" & name & ".txt"))

    proc lossNamed(depfile, text: string): bool =
      let dep = readMonitorDepFile(depfile)
      dep.records.anyIt(it.kind == mrEventLoss and text in it.detail)

    proc noTrapGuardLoss(depfile: string): bool =
      not lossNamed(depfile, "trap signal is blocked for real")

    test "the library is mapped from the excluded prefix":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(host, "where", depfile)
      check r.code == 0
      check r.output.strip == "lib=" & excludedDir / "libexcl.so"

    test "a raw rt_sigaction of SIGTRAP in an excluded image leaves the sites working":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(host, "handler", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 handler-is-lib=1 open=1"
      check recordedOpen(depfile, "handler")

    test "the same call through the image's generic syscall wrapper":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(host, "handler-generic", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 handler-is-lib=1 open=1"
      check recordedOpen(depfile, "handler-generic")

    test "a raw rt_sigprocmask blocking SIGTRAP in an excluded image leaves the sites working":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(host, "mask", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 trap-blocked=1 open=1"
      check recordedOpen(depfile, "mask")

    test "a handler an excluded image installs with SIGTRAP in its sa_mask reaches a site":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(host, "samask", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 samask-trap=1 usr1-open=1"
      check recordedOpen(depfile, "samask")

    test "an excluded image's own raw open is observed":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(host, "excl-open", depfile)
      check r.code == 0
      check r.output.strip == "excl-open=1 open=1"
      check recordedOpen(depfile, "excl-open")
      check recordedOpen(depfile, "excl-open-host")
      check readMonitorDepFile(depfile).completeness == mcComplete

    test "an excluded image is patched in a process with a site, and only there":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      check bare(host, "site-byte").output.strip == "site=0f open=1"
      let withSite = monitored(host, "site-byte", depfile)
      check withSite.code == 0
      check withSite.output.strip == "site=cc open=1"
      check bare(lateHost, "nosite").output.strip == "site=0f"
      let without = monitored(lateHost, "nosite", depfile)
      check without.code == 0
      check without.output.strip == "site=0f"

    test "a handler an excluded image installed before the first site is adopted":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(lateHost, "late-handler", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 handler-is-lib=1 open=1"
      check recordedOpen(depfile, "late-handler")
      check noTrapGuardLoss(depfile)

    test "a block an excluded image made before the first site is adopted":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(lateHost, "late-mask", depfile)
      check r.code == 0
      check r.output.strip == "rc=0 trap-blocked=1 open=1"
      check recordedOpen(depfile, "late-mask")
      check noTrapGuardLoss(depfile)

    test "another thread's real block leaves the first sites unpatched, as loss":
      if not entered.ok:
        skipOrRequireUserns(entered.why)
      var depfile: string
      let r = sameAsBare(lateHost, "late-thread", depfile)
      check r.code == 0
      check r.output.strip.splitLines ==
        @["thread rc=0 trap-blocked=1 open=1 excl-site=0f", "open=1"]
      check lossNamed(depfile, "trap signal is blocked for real")
      let named = readMonitorDepFile(depfile).records.filterIt(
        it.kind == mrEventLoss and "trap signal" in it.detail)
      check named.len > 0
      check named.allIt(lineValue(it.detail, "tid") notin ["", "0"])
      check readMonitorDepFile(depfile).completeness != mcComplete
      check not recordedOpen(depfile, "late-thread-t")
