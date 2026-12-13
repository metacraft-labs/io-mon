## The syscall(2) front's registers and stack, on every architecture it is
## written for.
##
## WHY. Both of the shim's syscall(2) entries (the runtime's replacement and
## the `syscall` interposer) are an assembly front
## (src/io_mon/hooks/linux_syscall_front.h): a call whose child shares the
## caller's stack is issued by the front itself and its child returns
## straight to the caller, and every other call is handed to the C entry
## with its arguments as they arrived. The front is hand-written for x86-64,
## 32-bit ARM (in ARM or Thumb-2 state, as the surrounding C is) and
## AArch64. CI hosts are x86-64, so the other two would otherwise be
## assembled by nobody, and an argument passed on the stack, a register the
## parent needs after the call or a callee-saved register is easy to get
## wrong without anything failing on x86-64.
## test_io_mon_linux_syscall_vfork_on_callers_stack.nim grades the shim's
## behaviour on x86-64; this test grades the plumbing on all three.
##
## WHAT IS GRADED. tests/helpers/linux_syscall_front_probe.c instantiates the
## front with stub prepare, finish and body functions that record what they
## receive, and calls it from an assembly harness that sets every
## callee-saved register first and checks it afterwards (its header lists
## the cases: an ordinary call reaches the body with all seven arguments,
## on x86-64 a clone3 with CLONE_CLEAR_SIGHAND's child reaches its C on the
## copy slot's stack with every signal blocked,
## a4..a6 from the stack on 32-bit ARM; vfork, a CLONE_VM | CLONE_VFORK
## clone and clone3 return 0 in the child and the pid in the parent, and
## finish runs once, in the parent, with the number, the arguments and the
## result; a failing clone reaches finish with its error). The probe must
## print `ok=1` for every case and exit 0:
##   * natively on x86-64, at -O0 and at -O2 with `-fcf-protection=full`
##     (the endbr64 variant; `-Werror` at -O2 only: a hardening wrapper
##     defines _FORTIFY_SOURCE, which glibc warns about without
##     optimisation), where vfork really shares the stack, so the
##     finish count also shows the child ran no stub;
##   * for armv7l with the dev shell's armhf glibc compiler
##     (`IO_MON_TEST_ARMHF_CC`), `-Wall -Wextra -Werror`, once with `-marm`
##     and once with `-mthumb`, run under `qemu-arm`
##     (`IO_MON_TEST_QEMU_ARM`), which turns a vfork into a fork: there it
##     grades the plumbing, not the sharing;
##   * for AArch64 with `zig cc -target aarch64-linux-musl`
##     (`IO_MON_TEST_ZIG`) under `qemu-aarch64` (`IO_MON_TEST_QEMU_AARCH64`),
##     with zig's caches in this test's own directory;
##   * both real instantiations
##     (src/io_mon/hooks/linux_syscall_replacement_front.c and
##     src/io_mon/shim/linux_syscall_interposer_front.c) compile with
##     `-Wall -Wextra -Werror` for armv7l (ARM and Thumb-2) and, with zig,
##     for AArch64.
##
## Mocks: the stub prepare, finish and body stand in for the shim's. That is
## the point of the probe: the stubs record exactly the values at issue (the
## frame, the result, which side called them), which the shim's own
## functions consume without reporting; the shim's behaviour is graded
## through the real shim by the test named above. The kernel (or qemu's
## emulation of it) and the compilers are real.
##
## The armhf compiler, qemu-arm, zig and qemu-aarch64 are required on
## x86_64-linux, where the flake provides them to the dev shell and to the
## `repro test` graph (a missing value FAILS the test there); the test skips
## on other systems.

import foreign_preload_isolation

import std/[os, osproc, streams, strtabs, strutils, tempfiles, unittest]

const
  repoRoot = currentSourcePath().parentDir().parentDir().parentDir()
  applicable = defined(linux) and defined(amd64)
  hooksDir = repoRoot / "src" / "io_mon" / "hooks"
  probeC = repoRoot / "tests" / "helpers" / "linux_syscall_front_probe.c"
  instantiations = [
    hooksDir / "linux_syscall_replacement_front.c",
    repoRoot / "src" / "io_mon" / "shim" / "linux_syscall_interposer_front.c"]
  strict = ["-Wall", "-Wextra", "-Werror"]
  # The armhf baseline the shim is built for (docs/contributors/
  # architecture.md, "32-bit glibc (armhf)").
  armFlags = ["-O2", "-march=armv7-a", "-mfpu=vfpv3-d16", "-mfloat-abi=hard"]

proc run(exe: string; args: openArray[string];
         env: StringTableRef = nil): tuple[output: string; code: int] =
  let p = startProcess(exe, workingDir = repoRoot, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  defer: p.close()
  result.output = p.outputStream.readAll()
  result.code = p.waitForExit()

proc caseLines(output: string): seq[string] =
  for line in output.splitLines():
    if line.startsWith("case="): result.add line

template checkProbe(output: string; code: int; extra: seq[string] = @[]) =
  ## Every case the probe knows is reported, and each is ok. `extra` names
  ## the cases of one architecture only (x86-64's `clone3-clear`).
  let lines = caseLines(output)
  let names = @["ordinary", "vfork", "clone", "clone3", "failed"] & extra
  check lines.len == names.len
  for name in names:
    var seen = false
    for line in lines:
      if line.startsWith("case=" & name & " "):
        seen = true
        check " ok=1 " in line & " "
    check seen
  check code == 0

suite "the syscall(2) front's registers and stack":
  when not applicable:
    test "skipped: the cross compilers and qemu are provisioned on " &
        "x86_64-linux only":
      skip()
  else:
    let work = createTempDir("io-mon-syscall-front-probe-", "")
    let cc = getEnv("CC", "cc")
    let armCc = getEnv("IO_MON_TEST_ARMHF_CC",
      findExe("io-mon-test-armhf-cc"))
    let qemuArm = getEnv("IO_MON_TEST_QEMU_ARM",
      findExe("io-mon-test-qemu-arm"))
    let zig = getEnv("IO_MON_TEST_ZIG", findExe("io-mon-test-zig"))
    let qemuAarch64 = getEnv("IO_MON_TEST_QEMU_AARCH64",
      findExe("io-mon-test-qemu-aarch64"))

    # The -O0 build is not -Werror: a hardening compiler wrapper (nixpkgs')
    # appends -D_FORTIFY_SOURCE after the caller's flags, and glibc's headers
    # then warn that it needs optimisation.
    for (tag, flags) in [("O0", @["-O0", "-Wall", "-Wextra"]),
                         ("O2-cet", @["-O2", "-fcf-protection=full"] &
                                    @strict)]:
      test "x86-64 (" & tag & "): a real vfork shares the stack; every " &
          "case is ok":
        let exe = work / ("probe-x86_64-" & tag)
        let built = run(cc, flags & @["-I" & hooksDir, probeC, "-o", exe])
        checkpoint(built.output)
        require built.code == 0
        let (output, code) = run(exe, [])
        checkpoint(output)
        checkProbe(output, code, @["clone3-clear", "clone3-clear-child"])

    proc requireArm() =
      checkpoint("IO_MON_TEST_ARMHF_CC=" & armCc)
      checkpoint("IO_MON_TEST_QEMU_ARM=" & qemuArm)
      require armCc.len > 0 and fileExists(armCc)
      require qemuArm.len > 0 and fileExists(qemuArm)

    for isa in ["-marm", "-mthumb"]:
      test "32-bit ARM (" & isa & "): the instantiations compile and " &
          "every case is ok under qemu-arm":
        requireArm()
        for source in instantiations:
          let obj = work / (source.extractFilename & isa & ".o")
          let built = run(armCc, @armFlags & @strict & @[isa, "-c", source,
            "-o", obj])
          checkpoint(source & ": " & built.output)
          check built.code == 0
        let exe = work / ("probe-arm" & isa)
        let built = run(armCc, @armFlags & @strict & @[isa, "-I" & hooksDir,
          probeC, "-o", exe])
        checkpoint(built.output)
        require built.code == 0
        let (output, code) = run(qemuArm, [exe])
        checkpoint(output)
        checkProbe(output, code)

    test "AArch64: the instantiations compile and every case is ok under " &
        "qemu-aarch64":
      checkpoint("IO_MON_TEST_ZIG=" & zig)
      checkpoint("IO_MON_TEST_QEMU_AARCH64=" & qemuAarch64)
      require zig.len > 0 and fileExists(zig)
      require qemuAarch64.len > 0 and fileExists(qemuAarch64)
      # zig keeps its caches under $HOME by default; keep them in this
      # test's directory, which it removes.
      let zigEnv = newStringTable(modeCaseSensitive)
      for key, value in envPairs(): zigEnv[key] = value
      zigEnv["ZIG_GLOBAL_CACHE_DIR"] = work / "zig-global-cache"
      zigEnv["ZIG_LOCAL_CACHE_DIR"] = work / "zig-local-cache"
      let target = @["cc", "-target", "aarch64-linux-musl"]
      for source in instantiations:
        let obj = work / (source.extractFilename & "-aarch64.o")
        let built = run(zig, target & @["-O2"] & @strict & @["-c", source,
          "-o", obj], zigEnv)
        checkpoint(source & ": " & built.output)
        check built.code == 0
      let exe = work / "probe-aarch64"
      let built = run(zig, target & @["-O2", "-static"] & @strict &
        @["-I" & hooksDir, probeC, "-o", exe], zigEnv)
      checkpoint(built.output)
      require built.code == 0
      let (output, code) = run(qemuAarch64, [exe])
      checkpoint(output)
      checkProbe(output, code)

    removeDir(work)
