## Linux: the monitor must not change how the monitored process resolves a
## `dlopen`.
##
## glibc resolves a BARE soname handed to `dlopen` against the DT_RPATH /
## DT_RUNPATH of the object that CALLED dlopen, expanding `$ORIGIN` against that
## object's directory. It identifies that object from dlopen's RETURN ADDRESS.
##
## The LD_PRELOAD shim interposes `dlopen`, so before the fix the return address
## glibc saw belonged to `librepro_monitor_shim.so`: the monitored program's own
## RUNPATH stopped governing the lookup and a `dlopen("libfoo.so")` that succeeds
## unmonitored failed under the monitor with "cannot open shared object file".
##
## That is a monitor changing the behaviour of the process it observes — the one
## thing a monitor may never do. Every dependency set captured from such a run
## describes a DIFFERENT execution than the unmonitored one, so a consumer
## (reprobuild) caching against it caches a fiction. Consumers had been papering
## over it by listing the toolchain's private libraries on the process-wide
## LD_LIBRARY_PATH, which only ever covers the libraries someone remembered to
## enumerate.
##
## NO MOCKS. Real `cc`-built shared objects, the real shim, the real `io-mon run`
## driver, and the real dynamic loader. The assertions below compare the
## MONITORED outcome against the UNMONITORED outcome measured in the same run,
## so the test states the invariant ("observation does not perturb") rather than
## a hard-coded expectation.

import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, unittest]

import io_mon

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

proc childEnvWith(extra: openArray[(string, string)]): StringTableRef =
  result = newStringTable(modeCaseSensitive)
  for k, v in envPairs(): result[k] = v
  for (k, v) in extra: result[k] = v

suite "io-mon Linux dlopen caller-relative resolution":
  let work = getTempDir() / ("io-mon-dlopen-runpath-" & $getCurrentProcessId())
  removeDir(work)
  createDir(work)
  createDir(work / "privlib")
  createDir(work / "envlib")

  let cc = getEnv("CC", "cc")

  # Two DIFFERENT `libplug.so` builds with the same soname. `plug_answer`
  # returns a different value from each, so the test can tell WHICH copy the
  # loader picked — that is what makes the LD_LIBRARY_PATH-precedence assertion
  # falsifiable rather than a smoke test.
  proc buildPlug(dir: string; answer: int) =
    let src = work / ("plug" & $answer & ".c")
    writeFile(src, "int plug_answer(void) { return " & $answer & "; }\n")
    let built = run(cc, @["-shared", "-fPIC", src, "-o", dir / "libplug.so"])
    checkpoint("plug " & $answer & ": " & built.output)
    require built.code == 0

  buildPlug(work / "privlib", 42)
  buildPlug(work / "envlib", 7)

  const appSource = """
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
  void *h = dlopen("libplug.so", RTLD_NOW);
  if (h == NULL) { fprintf(stderr, "dlopen-failed: %s\n", dlerror()); return 1; }
  int (*answer)(void) = (int (*)(void))dlsym(h, "plug_answer");
  if (answer == NULL) { fprintf(stderr, "dlsym-failed\n"); return 2; }
  printf("plug_answer=%d\n", answer());
  return 0;
}
"""

  # `--enable-new-dtags` emits DT_RUNPATH (the modern tag, searched AFTER
  # LD_LIBRARY_PATH); `--disable-new-dtags` emits legacy DT_RPATH (searched
  # BEFORE it). glibc treats the two differently, the fix reproduces both
  # orderings, so both get their own binary.
  proc buildApp(name: string; dtagFlag: string;
      searchPath = "$ORIGIN/privlib"): string =
    result = work / name
    let src = work / (name & ".c")
    writeFile(src, appSource)
    let built = run(cc, @[src, "-o", result, "-ldl",
      "-Wl," & dtagFlag, "-Wl,-rpath," & searchPath])
    checkpoint(name & ": " & built.output)
    require built.code == 0

  let runpathApp = buildApp("runpath_app", "--enable-new-dtags")
  let rpathApp = buildApp("rpath_app", "--disable-new-dtags")

  # Sanity: the fixtures really do carry the tag each case is about. Without
  # this a toolchain default flip would silently turn both cases into the same
  # test.
  let runpathTags = run("readelf", @["-d", runpathApp])
  check "RUNPATH" in runpathTags.output
  let rpathTags = run("readelf", @["-d", rpathApp])
  check "RPATH" in rpathTags.output
  check "RUNPATH" notin rpathTags.output

  # Build the CLI and the shim once for the whole suite.
  let snoopBin = work / "io-mon"
  let cli = run("nim", @[
    "c", "--hints:off", "--warnings:off", "--threads:on",
    "--path:" & (repoRoot / "src"), "--path:" & hooksSrc,
    "--out:" & snoopBin, snoopSrc])
  checkpoint(cli.output)
  require cli.code == 0

  let shimBuild = run("bash", @[repoRoot / "scripts" / "build_shim.sh"])
  checkpoint(shimBuild.output)
  require shimBuild.code == 0
  let shimLib = findShimLibrary()

  proc captureRun(app, depfile: string; extraEnv: openArray[(string, string)] = []):
      tuple[output: string; code: int] =
    run(snoopBin, @["run", "--depfile", depfile, "--", app],
      childEnvWith(@[("REPRO_MONITOR_SHIM_LIB", shimLib)] & @extraEnv))

  test "DT_RUNPATH soname resolves identically monitored and unmonitored":
    let bare = run(runpathApp, @[])
    checkpoint("unmonitored: " & bare.output)
    # Establishes the ground truth in this environment rather than assuming it.
    require bare.code == 0
    require "plug_answer=42" in bare.output

    let depfile = work / "runpath.iomon"
    let monitored = captureRun(runpathApp, depfile)
    checkpoint("monitored: " & monitored.output)

    # THE regression: before the fix this exited 1 with
    # "dlopen-failed: libplug.so: cannot open shared object file".
    check monitored.code == bare.code
    check "dlopen-failed" notin monitored.output
    check monitored.output.strip() == bare.output.strip()

    # And the capture itself must still be produced and honest.
    check fileExists(depfile)
    let dep = readMonitorDepFile(depfile)
    check dep.completeness == mcComplete

  test "legacy DT_RPATH soname resolves identically monitored and unmonitored":
    let bare = run(rpathApp, @[])
    checkpoint("unmonitored: " & bare.output)
    require bare.code == 0
    require "plug_answer=42" in bare.output

    let depfile = work / "rpath.iomon"
    let monitored = captureRun(rpathApp, depfile)
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check "dlopen-failed" notin monitored.output
    check monitored.output.strip() == bare.output.strip()

  test "LD_LIBRARY_PATH still beats DT_RUNPATH under the monitor":
    # glibc searches LD_LIBRARY_PATH BEFORE DT_RUNPATH. Restoring the caller's
    # RUNPATH must not promote it over LD_LIBRARY_PATH: the monitored process
    # must load the SAME copy the unmonitored one does. `envlib` answers 7,
    # `privlib` (the RUNPATH dir) answers 42, so the two are distinguishable.
    let envDir = work / "envlib"
    let bare = run(runpathApp, @[],
      childEnvWith([("LD_LIBRARY_PATH", envDir)]))
    checkpoint("unmonitored: " & bare.output)
    require bare.code == 0
    require "plug_answer=7" in bare.output

    let depfile = work / "precedence.iomon"
    let monitored = captureRun(runpathApp, depfile,
      [("LD_LIBRARY_PATH", envDir)])
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()

  test "a genuinely missing soname still fails identically under the monitor":
    # The fix must not paper over real failures: an unresolvable soname has to
    # keep failing, and with the monitored exit status matching the unmonitored
    # one. Otherwise "does not perturb" would be satisfiable by a resolver that
    # invents libraries.
    let missingApp = work / "missing_app"
    let src = work / "missing_app.c"
    writeFile(src, appSource.replace("libplug.so", "libnosuchplug.so"))
    let built = run(cc, @[src, "-o", missingApp, "-ldl",
      "-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/privlib"])
    checkpoint(built.output)
    require built.code == 0

    let bare = run(missingApp, @[])
    require bare.code == 1
    require "dlopen-failed" in bare.output

    let depfile = work / "missing.iomon"
    let monitored = captureRun(missingApp, depfile)
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check "dlopen-failed" in monitored.output
    # Comparing the whole message, not just the failure, is what makes this
    # falsifiable: a resolver that rewrote the unresolvable soname into a
    # RUNPATH-relative path would still fail, but `dlerror` would name that
    # invented path instead of the soname the program asked for.
    check monitored.output.strip() == bare.output.strip()

  test "both RPATH tags skip an incompatible ELF class before a native library":
    # Mutate only EI_CLASS in a real shared object. The real native loader must
    # demonstrate that this candidate is skippable before we grade the shim.
    # No mock loader and no multilib toolchain prerequisite are involved.
    createDir(work / "otherclass")
    var incompatible = readFile(work / "privlib" / "libplug.so")
    require incompatible.len >= 64
    require incompatible[0 .. 3] == "\x7fELF"
    require incompatible[4] in {'\x01', '\x02'}
    incompatible[4] = if incompatible[4] == '\x02': '\x01' else: '\x02'
    writeFile(work / "otherclass" / "libplug.so", incompatible)
    for (name, tag) in [("class_runpath", "--enable-new-dtags"),
                        ("class_rpath", "--disable-new-dtags")]:
      let app = buildApp(name, tag, "$ORIGIN/otherclass:$ORIGIN/privlib")
      let bare = run(app, @[])
      checkpoint(name & " native: " & bare.output)
      require bare.code == 0
      require "plug_answer=42" in bare.output
      let depfile = work / (name & ".iomon")
      let monitored = captureRun(app, depfile)
      checkpoint(name & " monitored: " & monitored.output)
      check monitored.code == bare.code
      check monitored.output.strip() == bare.output.strip()
      require fileExists(depfile)
      check readMonitorDepFile(depfile).completeness == mcComplete

    let searchEnv = [("LD_LIBRARY_PATH", work / "otherclass")]
    let bare = run(runpathApp, @[], childEnvWith(searchEnv))
    require bare.code == 0
    require "plug_answer=42" in bare.output
    let monitored = captureRun(runpathApp, work / "envclass.iomon", searchEnv)
    checkpoint("environment monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()

  test "a library for another processor is passed over, as natively":
    # Only e_machine differs (bytes 18 and 19): the same class and byte order.
    # With another byte of e_ident changed as well the loader reports an error.
    createDir(work / "othermachine")
    var other = readFile(work / "privlib" / "libplug.so")
    require other.len >= 64
    let machine = ord(other[18]) or (ord(other[19]) shl 8)
    let foreign = if machine == 183: 62 else: 183  # EM_X86_64, EM_AARCH64
    other[18] = chr(foreign and 255)
    other[19] = chr(foreign shr 8)
    writeFile(work / "othermachine" / "libplug.so", other)
    for (name, tag) in [("machine_runpath", "--enable-new-dtags"),
                        ("machine_rpath", "--disable-new-dtags")]:
      let app = buildApp(name, tag, "$ORIGIN/othermachine:$ORIGIN/privlib")
      let bare = run(app, @[])
      checkpoint(name & " native: " & bare.output)
      require bare.code == 0
      require "plug_answer=42" in bare.output
      let monitored = captureRun(app, work / (name & ".iomon"))
      checkpoint(name & " monitored: " & monitored.output)
      check monitored.code == bare.code
      check monitored.output.strip() == bare.output.strip()
    # The GNU ABI, version 1: passed over like the plain one.
    var gnu = other
    gnu[7] = '\x03'
    gnu[8] = '\x01'
    # The byte order, the OS ABI (FreeBSD), the ABI's version, the padding.
    for (name, bytes, code) in [("gnu", gnu, 0),
        ("order", other[0 .. 4] & (if other[5] == '\x01': '\x02' else: '\x01') &
          other[6 .. ^1], 1),
        ("osabi", other[0 .. 6] & '\x09' & other[8 .. ^1], 1),
        ("abiversion", other[0 .. 6] & "\x00\x01" & other[9 .. ^1], 1),
        ("padding", other[0 .. 14] & '\x01' & other[16 .. ^1], 1)]:
      createDir(work / "ident-" & name)
      writeFile(work / "ident-" & name / "libplug.so", bytes)
      let app = buildApp("ident_" & name, "--enable-new-dtags",
        "$ORIGIN/ident-" & name & ":$ORIGIN/privlib")
      let bare = run(app, @[])
      checkpoint(name & " native: " & bare.output)
      require bare.code == code
      let monitored = captureRun(app, work / (name & "-ident.iomon"))
      checkpoint(name & " monitored: " & monitored.output)
      check monitored.code == bare.code

  test "a malformed candidate remains fatal even before a working library":
    createDir(work / "malformed")
    # Enough bytes to distinguish invalid magic from an accidentally short file.
    writeFile(work / "malformed" / "libplug.so", repeat('x', 128))
    let app = buildApp("malformed_app", "--enable-new-dtags",
      "$ORIGIN/malformed:$ORIGIN/privlib")
    let bare = run(app, @[])
    checkpoint("malformed native: " & bare.output)
    require bare.code == 1
    require "invalid ELF header" in bare.output
    let monitored = captureRun(app, work / "malformed.iomon")
    checkpoint("malformed monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()

  test "the search runs no getenv or access hook of another library":
    # The loader's search runs no hook, so neither may the shim's. A hook that
    # calls `dlopen` itself, as these do, otherwise starts the next search,
    # until the stack overflows. The program counts the hooks that run while
    # its `dlopen` is under way, and once outside it to prove they are in place.
    # `open` and `readlink` are not counted: after the load, outside the search,
    # the shim uses them to inspect the library.
    let hookLib = work / "libloads.so"
    writeFile(work / "loads.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <unistd.h>
#define NEXT(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))
int hook_calls;
static void load(void) {
  void *h = dlopen("libplug.so", RTLD_LAZY | RTLD_NOLOAD);
  if (h) dlclose(h);
}
char *getenv(const char *name) {
  hook_calls++; load();
  return NEXT(getenv)(name);
}
int access(const char *path, int mode) {
  hook_calls++; load();
  return NEXT(access)(path, mode);
}
ssize_t readlink(const char *path, char *out, size_t size) {
  load();
  return NEXT(readlink)(path, out, size);
}
int open(const char *path, int flags, ...) {
  int mode = 0;
  if (flags & O_CREAT) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  load();
  return NEXT(open)(path, flags, mode);
}
""")
    # Its own search list, so that its lookups are searched for as well.
    let built = run(cc, @["-shared", "-fPIC", work / "loads.c", "-o", hookLib,
      "-ldl", "-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/privlib"])
    checkpoint(built.output)
    require built.code == 0
    writeFile(work / "counting.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
/* Volatile, or the compiler drops calls whose result is not used. */
static char *(*volatile own_getenv)(const char *) = getenv;
static int (*volatile own_access)(const char *, int) = access;
int main(void) {
  volatile int *calls = (volatile int *)dlsym(RTLD_DEFAULT, "hook_calls");
  if (!calls) return 3;
  *calls = 0;
  own_getenv("HOME");
  own_access("/", F_OK);
  int outside = *calls;
  *calls = 0;
  void *h = dlopen("libplug.so", RTLD_NOW);
  int during = *calls;
  if (!h) return 4;
  printf("outside=%d during=%d answer=%d\n", outside >= 2, during,
         ((int (*)(void))dlsym(h, "plug_answer"))());
  return 0;
}
""")
    let counting = work / "counting"
    let program = run(cc, @[work / "counting.c", "-o", counting, "-ldl",
      "-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/privlib"])
    checkpoint(program.output)
    require program.code == 0
    let bare = run(counting, @[], childEnvWith([("LD_PRELOAD", hookLib)]))
    checkpoint("unmonitored: " & bare.output)
    require bare.output.strip() == "outside=1 during=0 answer=42"
    let monitored = captureRun(counting, work / "loads.iomon",
      [("LD_PRELOAD", hookLib)])
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()

  test "a name that is loaded already is the loaded library, not a search":
    # The loader answers the name of a loaded object with that object, also
    # when the caller's own search list holds another file of that name.
    for (dir, answer) in {"privlib": "42", "envlib": "7"}:
      writeFile(work / "same.c", "int same_answer(void) { return " & answer &
        "; }\n")
      let built = run(cc, @["-shared", "-fPIC", work / "same.c",
        "-Wl,-soname,libsame.so.1", "-o", work / dir / "libsame.so.1"])
      checkpoint(built.output)
      require built.code == 0
    writeFile(work / "loaded.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
  void *first = dlopen(argv[1], RTLD_NOW);
  if (!first) return 3;
  void *noload = dlopen("libsame.so.1", RTLD_NOW | RTLD_NOLOAD);
  void *again = dlopen("libsame.so.1", RTLD_NOW);
  void *base = dlmopen(LM_ID_BASE, "libsame.so.1", RTLD_NOW);
  void *own = dlmopen(LM_ID_NEWLM, "libsame.so.1", RTLD_NOW);
  if (!again || !own) return 4;
  printf("noload=%d again=%d base=%d own=%d\n", noload == first,
         again == first, base == first,
         ((int (*)(void))dlsym(own, "same_answer"))());
  return 0;
}
""")
    let loaded = work / "loaded"
    let program = run(cc, @[work / "loaded.c", "-o", loaded, "-ldl",
      "-Wl,--enable-new-dtags", "-Wl,-rpath,$ORIGIN/privlib"])
    checkpoint(program.output)
    require program.code == 0
    let first = work / "envlib" / "libsame.so.1"
    let bare = run(loaded, @[first])
    checkpoint("unmonitored: " & bare.output)
    require bare.output.strip() == "noload=1 again=1 base=1 own=42"
    let monitored = run(snoopBin, @["run", "--depfile", work / "loaded.iomon",
      "--", loaded, first], childEnvWith([("REPRO_MONITOR_SHIM_LIB", shimLib)]))
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()

  test "the name a library was opened by is the loaded library everywhere":
    # The program opens libopened.so through its own search list. Its soname is
    # another name. A library without a search list then asks for that name:
    # the loader knows it while the library is loaded, and not afterwards.
    writeFile(work / "opened.c", "int opened_answer(void) { return 5; }\n")
    writeFile(work / "asker.c", """
#define _GNU_SOURCE
#include <dlfcn.h>
void *ask(int flags) {
  void *volatile found = dlopen("libopened.so", RTLD_NOW | flags);
  return found;
}
void *ask_base(void) {
  void *volatile found = dlmopen(LM_ID_BASE, "libopened.so", RTLD_NOW);
  return found;
}
""")
    writeFile(work / "opener.c", """
#include <dlfcn.h>
#include <stdio.h>
void *ask(int flags);
void *ask_base(void);
int main(void) {
  int before = ask(RTLD_NOLOAD) != NULL;
  void *first = dlopen("libopened.so", RTLD_NOW);
  if (!first) return 3;
  void *noload = ask(RTLD_NOLOAD), *again = ask(0), *base = ask_base();
  printf("before=%d noload=%d again=%d base=%d", before, noload == first,
         again == first, base == first);
  if (noload) dlclose(noload);
  if (again) dlclose(again);
  if (base) dlclose(base);
  dlclose(first);
  printf(" after=%d\n", ask(0) != NULL);
  return 0;
}
""")
    for args in [@["-shared", "-fPIC", work / "opened.c",
          "-Wl,-soname,libopened.so.1", "-o", work / "privlib" / "libopened.so"],
        @["-shared", "-fPIC", work / "asker.c", "-ldl", "-o",
          work / "libasker.so"],
        @[work / "opener.c", work / "libasker.so", "-ldl", "-o",
          work / "opener", "-Wl,--enable-new-dtags",
          "-Wl,-rpath,$ORIGIN/privlib:$ORIGIN"]]:
      let built = run(cc, args)
      checkpoint(built.output)
      require built.code == 0
    let bare = run(work / "opener", @[])
    checkpoint("unmonitored: " & bare.output)
    require bare.output.strip() == "before=0 noload=1 again=1 base=1 after=0"
    let monitored = captureRun(work / "opener", work / "opener.iomon")
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()

  test "a library the program may not read is passed over, as natively":
    createDir(work / "unreadable")
    let unreadable = work / "unreadable" / "libplug.so"
    copyFile(work / "privlib" / "libplug.so", unreadable)
    setFilePermissions(unreadable, {})
    var probe: File
    if probe.open(unreadable):          # root reads it all the same
      probe.close()
      skip()
    else:
      let app = buildApp("unreadable_app", "--enable-new-dtags",
        "$ORIGIN/unreadable:$ORIGIN/privlib")
      let bare = run(app, @[])
      checkpoint("unmonitored: " & bare.output)
      require "plug_answer=42" in bare.output
      let depfile = work / "unreadable.iomon"
      let monitored = captureRun(app, depfile)
      checkpoint("monitored: " & monitored.output)
      check monitored.code == bare.code
      check monitored.output.strip() == bare.output.strip()
      check readMonitorDepFile(depfile).completeness == mcComplete

  test "a file that cannot be opened ends its list, not the search":
    # A link to itself: open fails with ELOOP, neither absent nor forbidden.
    createDir(work / "loop")
    createSymlink("libplug.so", work / "loop" / "libplug.so")
    # In LD_LIBRARY_PATH: the loader goes on to the RUNPATH.
    let env = [("LD_LIBRARY_PATH", work / "loop")]
    let bare = run(runpathApp, @[], childEnvWith(env))
    checkpoint("unmonitored: " & bare.output)
    require "plug_answer=42" in bare.output
    let monitored = captureRun(runpathApp, work / "loop.iomon", env)
    checkpoint("monitored: " & monitored.output)
    check monitored.code == bare.code
    check monitored.output.strip() == bare.output.strip()
    # Ahead of a good directory in the same list: that list is over.
    let app = buildApp("loop_app", "--enable-new-dtags",
      "$ORIGIN/loop:$ORIGIN/privlib")
    let bareList = run(app, @[])
    checkpoint("same list, unmonitored: " & bareList.output)
    require "dlopen-failed" in bareList.output
    let monitoredList = captureRun(app, work / "looplist.iomon")
    checkpoint("same list, monitored: " & monitoredList.output)
    check monitoredList.code == bareList.code
    # A directory that cannot be reached is passed over instead.
    createSymlink("loopdir", work / "loopdir")
    let dirApp = buildApp("loopdir_app", "--enable-new-dtags",
      "$ORIGIN/loopdir:$ORIGIN/privlib")
    let bareDir = run(dirApp, @[])
    checkpoint("directory, unmonitored: " & bareDir.output)
    require "plug_answer=42" in bareDir.output
    let monitoredDir = captureRun(dirApp, work / "loopdir.iomon")
    checkpoint("directory, monitored: " & monitoredDir.output)
    check monitoredDir.code == bareDir.code
    check monitoredDir.output.strip() == bareDir.output.strip()
