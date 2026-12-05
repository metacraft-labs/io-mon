## On 32-bit ARM, the time64 mask-taking waits strip the trap signal too.
##
## WHY. The shim keeps its trap signal (SIGILL on 32-bit ARM) out of every
## real mask, the temporary mask of ppoll, pselect and epoll_pwait2 included
## (src/io_mon/hooks/linux_trap_signal.c; docs/contributors/architecture.md,
## "The trap signal stays the shim's"). A 32-bit ARM program built with
## `_TIME_BITS=64`, which is all of Debian's armhf userland since trixie, does
## not call glibc's `ppoll`, `__ppoll_chk`, `pselect` or `epoll_pwait2`: it
## calls `__ppoll64`, `__ppoll64_chk`, `__pselect64` and
## `__epoll_pwait2_time64`, and glibc's `__ppoll64` and `__pselect64` issue
## the raw `ppoll_time64` and `pselect6_time64`, which a program can also make
## through syscall(2). The shim interposed none of them, so a temporary mask
## that blocks SIGILL blocked it for real for the whole wait, and a patched
## site reached by a handler that interrupted the wait killed the process.
## x86-64 has no such entries, and the CI hosts are x86-64, so nothing ran
## this path.
##
## WHAT THIS TEST GRADES, with a real armv7l glibc cross compiler (the dev
## shell's `IO_MON_TEST_ARMHF_CC` or the recipe's `io-mon-test-armhf-cc`) and
## the real `qemu-arm` user-mode emulator (`IO_MON_TEST_QEMU_ARM` /
## `io-mon-test-qemu-arm`):
##   * coverage: linux_trap_signal.c compiles for armv7l (`-Wall -Werror`),
##     and for every entry glibc's armhf libc.so.6 exports that is a time64
##     spelling (`__X64`, `__X_time64`, `__X64_chk`) of a function the object
##     defines, the object defines that entry too. The list is read from the
##     glibc the compiler links against, not written down here, so a glibc
##     that adds a time64 twin of an interposed wait fails this case. With
##     glibc 2.42 the required set is `__ppoll64`, `__ppoll64_chk`,
##     `__pselect64`, `__epoll_pwait2_time64` and `__sigtimedwait64`; the
##     test also requires that set to be non-empty and to hold
##     `__sigtimedwait64` (a vacuity guard: a rule that matched nothing would
##     pass every object);
##   * behaviour, under qemu-arm: tests/helpers/arm_time64_wait_probe.c,
##     linked with linux_trap_signal.c, activates the virtualisation as the
##     runtime does and waits in each entry with a temporary mask that blocks
##     SIGILL while another thread sends it a SIGILL. A stripped mask lets
##     the delivery end the wait at once with EINTR, and the virtual view
##     holds it until the wait restores the program's mask
##     (`r=-1 errno=4 eintr=1 got-at-return=1`); an unstripped one keeps it
##     blocked until the 3 s timeout (`r=0`). The plain `ppoll` is the
##     positive control (interposed before this fix, it must pass, so the
##     probe can see a strip). qemu 10.2 does not implement epoll_pwait2
##     (ENOSYS), so for `__epoll_pwait2_time64` (and its plain control
##     `epoll_pwait2`) the probe instead records the mask the shim forwards
##     to glibc: it must be forwarded, without SIGILL (`forwarded=0`); before
##     the fix the call never reached the shim (`forwarded=-1`). The probe's
##     forward mode is checked for the other three libc entries as well.
##
## Falsifying mutation: removing the `__ppoll64` / `__ppoll64_chk` /
## `__pselect64` / `__epoll_pwait2_time64` definitions from
## linux_trap_signal.c fails the coverage case (MISSING) and their behaviour
## and forward cases (`r=0`, `forwarded=-1`); removing the `SYS_ppoll_time64`
## / `SYS_pselect6_time64` arms of ct_trapsig_filter_syscall fails the two raw
## cases (`r=0`). Measured at io-mon `79559c3` (before the fix): exactly
## those failures, while the `ppoll` control passed.
##
## No mocks in the coverage and wait cases: the real cross compiler, the real
## glibc's export table, the real kernel through qemu's user-mode emulation.
## The probe replaces two runtime entries the C file imports (the raw system
## call and the RTLD_NEXT resolver) with direct libc calls, which is what
## those entries do in the shim. Its forward mode replaces glibc's function
## with a recorder: justified because the emulator cannot run epoll_pwait2,
## and the recorder reads exactly the value at issue, the mask the shim hands
## to glibc.
##
## The armhf compiler and qemu-arm are required on x86_64-linux, where the
## flake provides them (a missing value FAILS the test there), and the test
## skips on other systems, where they are not provisioned.

import foreign_preload_isolation

import std/[os, osproc, sets, streams, strutils, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  applicable = defined(linux) and defined(amd64)
  trapSignalC = repoRoot / "src" / "io_mon" / "hooks" / "linux_trap_signal.c"
  probeC = repoRoot / "tests" / "helpers" / "arm_time64_wait_probe.c"
  # The armhf baseline the shim is built for (docs/contributors/
  # architecture.md, "32-bit glibc (armhf)").
  armFlags = ["-O2", "-Wall", "-Wextra", "-Werror", "-march=armv7-a",
              "-mfpu=vfpv3-d16", "-mfloat-abi=hard"]

proc run(exe: string, args: openArray[string]): tuple[output: string,
    code: int] =
  ## Runs `exe` with stdout and stderr merged (for compiler diagnostics).
  let p = startProcess(exe, workingDir = repoRoot, args = args,
    options = {poStdErrToStdOut, poUsePath})
  defer: p.close()
  result.output = p.outputStream.readAll()
  result.code = p.waitForExit()

proc runStdout(exe: string, args: openArray[string]): tuple[stdout,
    stderr: string, code: int] =
  ## Runs `exe` keeping stdout apart: the probe's verdict line is on stdout.
  let p = startProcess(exe, workingDir = repoRoot, args = args,
    options = {poUsePath})
  defer: p.close()
  result.stdout = p.outputStream.readAll()
  result.stderr = p.errorStream.readAll()
  result.code = p.waitForExit()

proc definedGlobals(readelf, obj: string): HashSet[string] =
  ## The global, default-visibility symbols `obj` defines (`readelf -sW`,
  ## columns: Num Value Size Type Bind Vis Ndx Name), version suffix removed.
  let (output, code) = run(readelf, ["-sW", "--dyn-syms", obj])
  doAssert code == 0, output
  for line in output.splitLines():
    let f = line.splitWhitespace()
    if f.len < 8 or f[4] notin ["GLOBAL", "WEAK"] or f[5] != "DEFAULT" or
        f[6] == "UND":
      continue
    result.incl f[7].split('@')[0]

proc plainTwins(entry: string): seq[string] =
  ## The plain names a glibc time64 entry is the twin of: `__X64_chk` ->
  ## `__X_chk`; `__X64` and `__X_time64` -> `X`, `__X`. Empty for any other
  ## name.
  if not entry.startsWith("__"): return
  let body = entry[2 .. ^1]
  if body.endsWith("64_chk") and body.len > "64_chk".len:
    return @["__" & body[0 ..< body.len - "64_chk".len] & "_chk"]
  for suffix in ["_time64", "64"]:
    if body.endsWith(suffix) and body.len > suffix.len:
      let base = body[0 ..< body.len - suffix.len]
      return @[base, "__" & base]

proc verdictLine(stdout, prefix: string): string =
  for line in stdout.splitLines():
    if line.startsWith(prefix):
      return line

suite "on 32-bit ARM the time64 waits strip the trap signal":
  when not applicable:
    test "skipped: the armhf cross compiler and qemu-arm are provisioned on x86_64-linux only":
      skip()
  else:
    let cc = getEnv("IO_MON_TEST_ARMHF_CC", findExe("io-mon-test-armhf-cc"))
    let qemu = getEnv("IO_MON_TEST_QEMU_ARM", findExe("io-mon-test-qemu-arm"))
    let readelf = findExe("readelf")
    let work = repoRoot / "build" / "arm-time64-waits"

    proc requireTools() =
      checkpoint("IO_MON_TEST_ARMHF_CC=" & cc)
      checkpoint("IO_MON_TEST_QEMU_ARM=" & qemu)
      require cc.len > 0 and fileExists(cc)
      require qemu.len > 0 and fileExists(qemu)
      require readelf.len > 0

    proc compileTrapSignal(): string =
      ## linux_trap_signal.c as an armv7l object; its path.
      result = work / "linux_trap_signal.o"
      if fileExists(result): return
      createDir(work)
      let (output, code) = run(cc, @armFlags & @["-c", trapSignalC, "-o",
        result])
      checkpoint(output)
      require code == 0

    proc buildProbe(): string =
      result = work / "arm_time64_wait_probe"
      if fileExists(result): return
      let obj = compileTrapSignal()
      let probeObj = work / "arm_time64_wait_probe.o"
      let (cOut, cCode) = run(cc, @armFlags & @["-c", probeC, "-o", probeObj])
      checkpoint(cOut)
      require cCode == 0
      let (lOut, lCode) = run(cc, @armFlags & @[obj, probeObj, "-o", result,
        "-lpthread", "-ldl"])
      checkpoint(lOut)
      require lCode == 0

    removeDir(work)

    test "every time64 twin of an interposed glibc entry is interposed":
      requireTools()
      let obj = compileTrapSignal()
      let (libcOut, libcCode) = run(cc, ["-print-file-name=libc.so.6"])
      require libcCode == 0
      let libc = libcOut.strip()
      checkpoint("armhf libc: " & libc)
      require fileExists(libc)
      let shim = definedGlobals(readelf, obj)
      let glibc = definedGlobals(readelf, libc)
      require "ppoll" in shim and "sigtimedwait" in shim
      var required, missing: seq[string]
      for entry in glibc:
        for twin in plainTwins(entry):
          if twin in shim:
            required.add entry
            if entry notin shim: missing.add entry
            break
      checkpoint("required time64 entries: " & $required)
      checkpoint("MISSING from linux_trap_signal.c: " & $missing)
      # Vacuity guard: the rule must find the entry interposed before this
      # fix.
      check "__sigtimedwait64" in required
      for entry in ["__ppoll64", "__ppoll64_chk", "__pselect64",
                    "__epoll_pwait2_time64"]:
        check entry in required
      check missing.len == 0

    proc probe(mode, entry: string): string =
      let exe = buildProbe()
      let (stdout, stderr, code) = runStdout(qemu, [exe, mode, entry])
      checkpoint(mode & " " & entry & " (exit " & $code & "):\n" & stdout &
        stderr)
      require code == 0
      verdictLine(stdout, if mode == "wait": "r=" else: "forwarded=")

    const stripped = "r=-1 errno=4 eintr=1 got-at-return=1 got=1"
    # The plain ppoll is the control; the rest are what the fix interposes.
    for entry in ["ppoll", "__ppoll64", "__ppoll64_chk", "__pselect64",
                  "raw-ppoll_time64", "raw-pselect6_time64"]:
      test "a SIGILL ends a wait in " & entry & " whose mask blocks it":
        requireTools()
        check probe("wait", entry) == stripped

    for entry in ["epoll_pwait2", "__ppoll64", "__ppoll64_chk", "__pselect64",
                  "__epoll_pwait2_time64"]:
      test entry & " forwards its temporary mask without SIGILL":
        requireTools()
        check probe("forward", entry) == "forwarded=0"
