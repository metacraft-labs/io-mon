/* The shim's `syscall` interposer: the definition of syscall(2) a program
 * reaches through the preload.
 *
 * It is the assembly front of ../hooks/linux_syscall_front.h, so a call
 * whose child shares the caller's stack (syscall(SYS_vfork), or a clone or
 * clone3 with CLONE_VM and no child stack) runs no C in the child; every
 * other call goes on to repro_linux_syscall_body, the C interposer
 * (linux_preload.nim). The prepare and finish halves of a shared-stack call
 * are repro_linux_syscall_front_prepare and repro_linux_syscall_front_finish,
 * next to it.
 *
 * Where the runtime installs its syscall(2) patch (x86-64 and 32-bit ARM),
 * the patch overwrites the start of this entry with a jump to the runtime's
 * replacement, which has the same front; this one runs where no patch is
 * installed: on AArch64, before the runtime has installed it, and when
 * installing it failed. */
#include "../hooks/linux_syscall_front.h"

CT_LINUX_SYSCALL_FRONT(syscall, repro_linux_syscall_front_prepare,
                        repro_linux_syscall_front_finish,
                        repro_linux_syscall_body);
