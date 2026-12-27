## On 32-bit ARM the shim's raw fstat and pread64 read what they are asked
## for, and an exec of a static program is told from one of a dynamic program.
##
## WHY. The shim decides whether the program an exec starts can be monitored
## by reading that program's file with raw system calls
## (src/io_mon/exec_image_injectability.h). Two of them are different calls on
## 32-bit ARM (src/io_mon/hooks/linux_raw_file_io.h):
##   * SYS_fstat fills a structure that is not the C library's `struct stat`;
##     SYS_fstat64 with `struct stat64` is the pair that agrees;
##   * a 64-bit argument takes an even/odd register pair, so pread64's offset
##     goes in r4 and r5, after an unused r3.
## The shim's private heap test runs that shim on 32-bit ARM too, but reads no
## file through either call.
##
## WHAT IS GRADED, under `qemu-arm`:
##   * the shipped header in a small probe
##     (tests/helpers/arm_raw_file_io_probe.c), built by `zig cc`, the
##     compiler that builds the 32-bit ARM shim: fstat's mode, size and inode
##     against this host's own stat; pread64 at offsets past 0, one of them
##     past 2 GiB; a program's PT_INTERP, found through its program headers;
##     and the classifier's verdict on real dynamic and static programs and
##     on a script naming each;
##   * the whole shim, built by zig for 32-bit ARM and preloaded into an ARM
##     program that execs each of the two: the static one is recorded as an
##     uninjectable image, the dynamic one is not. The shim decides before the
##     exec, so whether the host can then run an ARM program does not matter.
## `readelf` is the independent word on what the two programs are.
##
## NOT GRADED: that the classifier opens files with O_LARGEFILE. qemu-arm opens
## them through the host's 64-bit kernel, which does not need the flag.
##
## Falsifying mutations: SYS_fstat in place of SYS_fstat64 fails the fstat
## case and grades the static program injectable; passing the offset in r3
## reads at offset 0, which fails the pread64 and PT_INTERP cases and grades
## the dynamic program static.
##
## No mocks: real compilers, programs and files; the kernel is reached through
## qemu's user-mode emulation. zig, the armhf compiler and qemu-arm are
## required on x86_64-linux, where the flake provides them; elsewhere the test
## skips.

import foreign_preload_isolation

import std/[os, osproc, posix, streams, strtabs, strutils, tempfiles,
            unittest]
import unmonitored_env
import zig_cc

const repoRoot = currentSourcePath().parentDir().parentDir().parentDir()

proc run(cmd: string; args: seq[string]; env: StringTableRef):
    tuple[output: string; code: int] =
  let p = startProcess(cmd, args = args, env = env,
    options = {poStdErrToStdOut, poUsePath})
  defer: p.close()
  result.output = p.outputStream.readAll()
  result.code = p.waitForExit()

suite "raw file access on 32-bit ARM":
  when not (defined(linux) and defined(amd64)):
    test "skipped: zig and the ARM tools are provisioned on x86_64-linux only":
      skip()
  else:
    let zig = testZig()
    let armCc = getEnv("IO_MON_TEST_ARMHF_CC", findExe("io-mon-test-armhf-cc"))
    let qemu = getEnv("IO_MON_TEST_QEMU_ARM", findExe("io-mon-test-qemu-arm"))
    let env = unmonitoredEnv()
    let work = createTempDir("io-mon-arm-file-io-", "")

    proc zigDriver(name, target: string): string =
      ## `zig cc -target <target>` as one program.
      let dir = work / name
      createDir(dir)
      discard zigCcFlags(dir, zig, target)
      dir / "zig-cc"

    template build(cmd: string; args: seq[string]) =
      let built = run(cmd, args, env)
      checkpoint(cmd & " " & args.join(" ") & ":\n" & built.output)
      require built.code == 0

    template fixtures(body: untyped) =
      ## Fails the case, naming the tool, when one is missing.
      checkpoint("zig=" & zig & " armhf cc=" & armCc & " qemu-arm=" & qemu)
      require fileExists(zig) and fileExists(armCc) and fileExists(qemu)
      if not fileExists(work / "probe"):
        writeFile(work / "trivial.c", "int main(void) { return 0; }\n")
        let gnu = zigDriver("gnu", "arm-linux-gnueabihf.2.38")
        let musl = zigDriver("musl", "arm-linux-musleabihf")
        build(gnu, @["-O1", work / "trivial.c", "-o", work / "dynamic"])
        build(musl, @["-O1", "-static", "-no-pie", work / "trivial.c", "-o",
          work / "static"])
        for kind in ["dynamic", "static"]:
          writeFile(work / (kind & "-script"), "#!" & work / kind & "\n")
          setFilePermissions(work / (kind & "-script"),
            {fpUserRead, fpUserWrite, fpUserExec})
        build(gnu, @["-O1", "-I" & repoRoot / "src" / "io_mon",
          "-I" & repoRoot / "src" / "io_mon" / "hooks",
          repoRoot / "tests" / "helpers" / "arm_raw_file_io_probe.c",
          "-o", work / "probe"])
      body

    proc probe(args: varargs[string]): string =
      ## The probe's output. zig links for the standard loader path, which an
      ## x86-64 host does not have, so the armhf compiler's loader runs it.
      let libc = run(armCc, @["-print-file-name=libc.so.6"], env).output.strip()
      let lib = libc.parentDir
      let r = run(qemu, @[lib / "ld-linux-armhf.so.3", "--library-path", lib,
        work / "probe"] & @args, env)
      checkpoint("probe " & @args.join(" ") & " (exit " & $r.code & "): " &
        r.output)
      doAssert r.code == 0, r.output
      r.output.strip()

    proc programHeaders(path: string): string =
      let r = run("readelf", @["-hlW", path], env)
      doAssert r.code == 0, r.output
      r.output

    test "the fixtures are a dynamic and a static ARM program":
      fixtures:
        let dynamic = programHeaders(work / "dynamic")
        let staticOne = programHeaders(work / "static")
        for headers in [dynamic, staticOne]:
          check "ELF32" in headers
          check "ARM" in headers
        check "INTERP" in dynamic
        check "INTERP" notin staticOne
        check "EXEC (" in staticOne

    test "raw fstat reads the file's own mode, size and inode":
      fixtures:
        let file = work / "stat-me"
        writeFile(file, repeat('x', 12345))
        setFilePermissions(file, {fpUserRead, fpUserWrite, fpGroupRead})
        for path in [file, work, "/dev/null"]:
          var st: Stat
          require stat(cstring(path), st) == 0
          check probe("fstat", path) == "mode=" & toOct(int(st.st_mode), 7).
            strip(trailing = false, chars = {'0'}) & " size=" & $st.st_size &
            " ino=" & $st.st_ino

    test "raw pread64 reads at the offset it is given":
      fixtures:
        let file = work / "offsets"
        var content = ""
        for i in 0 ..< 2000: content.add align($i, 7, '0') & ";"
        writeFile(file, content)
        for offset in [0, 8, 4099, 15000]:
          check probe("pread", file, $offset, "16") ==
            "[" & content[offset ..< offset + 16] & "]"
        # An ELF32 offset is unsigned: one with its top bit set is past 2 GiB,
        # not negative. The file is sparse.
        let far = work / "far"
        const farOffset = 0x8000_0005'i64
        let f = open(far, fmWrite)
        f.write("at the start")
        f.setFilePos(farOffset)
        f.write("past two gibibytes")
        f.close()
        check probe("pread", far, $farOffset, "18") == "[past two gibibytes]"
        removeFile(far)

    test "a program's PT_INTERP is read through its program headers":
      fixtures:
        check probe("interp", work / "dynamic") ==
          "interp=/lib/ld-linux-armhf.so.3"
        check probe("interp", work / "static") == "interp="

    test "the classifier tells a static program from a dynamic one":
      fixtures:
        check probe("classify", work / "dynamic") == "verdict=0"
        check probe("classify", work / "dynamic-script") == "verdict=0"
        let direct = probe("classify", work / "static")
        check direct.startsWith("verdict=2 statically linked")
        check direct.endsWith("image=" & work / "static")
        let script = probe("classify", work / "static-script")
        check script.startsWith("verdict=2 statically linked")
        check script.endsWith("image=" & work / "static" & " script=" &
          work / "static-script")

    test "the 32-bit ARM shim records an exec of a static program as a loss":
      fixtures:
        let shimDir = work / "shim"
        createDir(shimDir)
        var buildEnv = unmonitoredEnv()
        buildEnv["IO_MON_BUILD_MODE"] = "release"
        buildEnv["IO_MON_SHIM_OUT_DIR"] = shimDir / "lib"
        buildEnv["IO_MON_SHIM_NIMCACHE_DIR"] = shimDir / "nimcache"
        let built = run("bash", @[repoRoot / "scripts" / "build_shim.sh"] &
          zigCcFlags(shimDir, zig, "arm-linux-gnueabihf.2.38") &
          @["--os:linux", "--cpu:arm"], buildEnv)
        checkpoint(built.output)
        require built.code == 0
        let shim = shimDir / "lib" / "librepro_monitor_shim.so"
        writeFile(work / "execer.c", """
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  puts("about to exec");
  fflush(stdout);
  execv(argv[1], argv + 1);
  return 0; /* a host with no handler for ARM programs refuses the exec */
}
""")
        build(armCc, @["-O1", work / "execer.c", "-o", work / "execer"])

        proc recorded(kind: string): string =
          ## The bytes of every fragment the shim wrote (file transport).
          let frag = work / ("fragments-" & kind)
          createDir(frag)
          var runEnv = unmonitoredEnv()
          runEnv["REPRO_MONITOR_FRAGMENT_DIR"] = frag
          runEnv["REPRO_MONITOR_SESSION"] = "io-mon-arm-raw-file-io"
          let r = run(qemu, @["-E", "LD_PRELOAD=" & shim, work / "execer",
            work / kind], runEnv)
          checkpoint(kind & " (exit " & $r.code & "): " & r.output)
          # The exit status is not graded: where the host has a handler for
          # ARM programs the exec succeeds, and the program may then find no
          # loader. The shim has recorded its verdict before that.
          doAssert "about to exec" in r.output, r.output
          for file in walkDirRec(frag): result.add readFile(file)

        let ofStatic = recorded("static")
        let ofDynamic = recorded("dynamic")
        # Both execs reached the shim, so neither verdict below is vacuous.
        check (work / "static") in ofStatic
        check (work / "dynamic") in ofDynamic
        check "uninjectable image: exec: statically linked" in ofStatic
        check "uninjectable image" notin ofDynamic

    removeDir(work)
