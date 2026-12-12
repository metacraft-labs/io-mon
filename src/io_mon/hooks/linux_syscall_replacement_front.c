/* ct_linux_preload_syscall_replacement: the entry the runtime's syscall(2)
 * patch jumps to (linux_preload_runtime.nim, installRawSyscallWrapperPatch).
 *
 * It is the assembly front of linux_syscall_front.h, so a call whose child
 * shares the caller's stack (syscall(SYS_vfork), or a clone or clone3 with
 * CLONE_VM and no child stack) runs no C in the child; every other call goes
 * on to ct_linux_preload_syscall_body, the C replacement. The prepare and
 * finish halves of a shared-stack call are
 * ct_linux_preload_syscall_front_prepare and
 * ct_linux_preload_syscall_front_finish, next to the body in
 * linux_preload_runtime.nim.
 *
 * The exported name and its default visibility are part of the raw-owner
 * protocol: a second image compares the patch's target with this symbol, by
 * address and through dladdr (ct_linux_preload_raw_owner_join). */
#include "linux_syscall_front.h"

CT_LINUX_SYSCALL_FRONT(ct_linux_preload_syscall_replacement,
                        ct_linux_preload_syscall_front_prepare,
                        ct_linux_preload_syscall_front_finish,
                        ct_linux_preload_syscall_body);
