## A glibc C compiler for 32-bit ARM (armv7l, hard-float) and the qemu-arm
## user-mode emulator, for the test that the trap-signal virtualisation's
## time64 waits strip the trap signal on 32-bit ARM. Distinct names keep them
## from shadowing the host `gcc`.
import repro_project_dsl

package `io-mon-test-armhf-cc`:
  provisioning:
    nixPackage ".#io-mon-test-armhf-cc",
      executablePath = "bin/io-mon-test-armhf-cc"

package `io-mon-test-qemu-arm`:
  provisioning:
    nixPackage ".#io-mon-test-qemu-arm",
      executablePath = "bin/io-mon-test-qemu-arm"

## zig (its `cc` carries an AArch64 musl libc) and the qemu-aarch64 user-mode
## emulator, for the test that builds the shim's syscall(2) front for AArch64
## and runs it. Two more tests build the whole shim with zig.
package `io-mon-test-zig`:
  provisioning:
    nixPackage ".#io-mon-test-zig",
      executablePath = "bin/io-mon-test-zig"

package `io-mon-test-qemu-aarch64`:
  provisioning:
    nixPackage ".#io-mon-test-qemu-aarch64",
      executablePath = "bin/io-mon-test-qemu-aarch64"
