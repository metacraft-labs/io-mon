/* A syscall(2) CHILD THAT SHARES THE CALLER'S STACK RUNS NO C (Linux).
 *
 * The shim answers libc's syscall(2) with C: its `syscall` interposer
 * (shim/linux_preload.nim) and, once the runtime has redirected that entry
 * with an absolute jump, the runtime's ct_linux_preload_syscall_replacement
 * (linux_preload_runtime.nim). Both issue the call and then do their
 * bookkeeping after it returns. A call that makes a child which runs on the
 * CALLER'S stack -- syscall(SYS_vfork), or a clone or clone3 with CLONE_VM
 * and no child stack -- returns twice on one stack. The parent is suspended
 * inside the call (until the child execs or exits, with CLONE_VFORK), and its
 * frames, including the return address into the program, sit below the
 * caller's stack pointer. The child, still in the C function, ran that
 * function's bookkeeping there: every call it made pushed frames over the
 * suspended parent's, and the parent then returned through a slot the child
 * had overwritten (a program that vforks through syscall(2) died with
 * SIGSEGV under the shim, and ran unmonitored).
 *
 * glibc's own syscall(2) is a leaf: after the `syscall` instruction it
 * touches no memory and returns through the return address, so a child that
 * leaves at once (raw exit, raw execve) is safe there. This file gives the
 * shim's entry the same shape for such a call. The entry is a short assembly
 * FRONT, instantiated once for each of the two C entries by
 * CT_LINUX_SYSCALL_FRONT(name, prepare, finish, body):
 *
 *   1. It stores {nr, a1, ..., a6} in a frame on the stack and calls
 *      `int prepare(long *frame)`. prepare classifies the call
 *      (CT_SYSCALL_FRONT_ORDINARY or one of the shared-stack kinds below)
 *      and, for a shared-stack call, does the work the C entry does before
 *      the call. For an ordinary call the front restores every argument
 *      register and the stack exactly as they were at entry and TAIL-JUMPS
 *      to `long body(long nr, long a1, ..., long a6)`, the C entry as it
 *      was, which is the same ABI as syscall(2)'s.
 *   2. For a shared-stack call it pops its frame, so the stack pointer is
 *      the caller's again with only the return address below it, loads the
 *      kernel's registers and issues the call itself.
 *   3. The child (result 0) returns to the caller with 0 at once: no memory
 *      write, no call, as from glibc's syscall(2). On 32-bit ARM the front
 *      restores r4-r7 from the stack first, as glibc's syscall(2) does: the
 *      four words it pushed before the call, above anything the parent
 *      writes after it.
 *   4. The parent (any other result, an error included) may use the stack
 *      again: with CLONE_VFORK it resumes only after the child has exec'd
 *      or exited. It rebuilds the frame from the registers the kernel
 *      preserved and calls `long finish(long result, const long *frame)`,
 *      which does the creator's work after the call and returns syscall(2)'s
 *      value (-1 with errno set on an error); the front returns that.
 *
 * Between the system call and the child's return nothing needed lives in
 * memory. The number is gone from the result register, so on x86-64 each
 * kind has its own `syscall` instruction and the parent's path sets the
 * number again; the arguments stay in the registers the kernel preserves
 * (x86-64: rdi, rsi, rdx, r10, r8, r9; 32-bit ARM: r1-r5, with a1 copied to
 * r6, and the number in r7; AArch64: x1-x5, a1 copied to x9, the number in
 * x8). The return address stays where the caller put it on x86-64, and in
 * lr / x30 on ARM and AArch64. Callee-saved registers are never changed
 * (32-bit ARM saves and restores r4-r7 around the call, as glibc does).
 * Assembled for ARM or Thumb-2 as the surrounding C is, so the branches to
 * prepare, finish and body need no interworking veneer.
 *
 * A CLONE_VM child without CLONE_VFORK runs while the parent's finish does;
 * both use the stack below the caller's stack pointer, as they would after
 * glibc's syscall(2) returned in both. Such a child must not use the stack
 * in either case.
 *
 * prepare, finish and body are referenced only from this assembly, which a
 * compiler does not read, so their C definitions are marked `used`: an
 * optimising (or link-time optimising) build must not drop them as
 * unreferenced.
 *
 * The runtime's syscall(2) patch overwrites the first bytes of the
 * interposer's front (14 on x86-64, 8 on 32-bit ARM). Nothing branches into
 * them: they are straight-line stores before the call to prepare.
 *
 * A CLONE3 IS ISSUED FROM A COPY. For every clone3, prepare reads the
 * program's clone_args once into a slot of the runtime's clone3 copy table,
 * classifies the call from that copy and puts the copy's address and size
 * in frame[1] and frame[2], so the front's own `syscall` (a shared-stack
 * call) and the C body (any other) give the kernel exactly the block that
 * was classified, even if the program rewrites its own meanwhile; finish
 * and the body put the program's pointer back from the slot before they
 * record the call (linux_preload_runtime.nim, "A syscall(2) CLONE3 IS
 * ISSUED FROM A SLOT'S COPY").
 *
 * A CLONE3 WITH CLONE_CLEAR_SIGHAND (x86-64). The flag resets every
 * signal action of the child that is not SIG_IGN before the child runs
 * (clone(2)), the shim's handler of the trap signal included, and the child
 * is then killed at the first `syscall` site of the program's own that the
 * shim patched to trap. So where the trap handler is installed, prepare
 * clears the flag in the slot's copy and returns
 * CT_SYSCALL_FRONT_CLONE3_CLEAR, whatever the child's stack and memory; the
 * parent's finish puts the program's pointer back from the slot. The child
 * applies the flag itself, through the trap-signal virtualisation, before
 * it returns to the caller with 0:
 *
 *   a. with rdi still the copy's address (the kernel preserves it), it
 *      blocks every signal with a raw rt_sigprocmask, saving its mask in
 *      the slot, so no handler runs on the stack it is about to use;
 *   b. it saves its stack pointer in the slot and switches to a stack the
 *      slot owns (mapped by prepare, kept with the slot), so it writes
 *      nothing to the caller's stack, which a CLONE_VM child without a
 *      stack of its own shares with its parent, nor to a child stack the
 *      program sized for its own code;
 *   c. it calls ct_linux_syscall_front_clear_child(block), which resets
 *      the actions as the kernel would and, in a fork-like child, first
 *      does the child's bookkeeping the C entry does; it returns the block;
 *   d. it takes its stack pointer back from the slot, restores its mask
 *      from the slot and returns 0 through the caller's return address,
 *      as every other child of the front does.
 *
 * Only rax, rcx, rdx, rsi, rdi and r8-r11 change, which syscall(2)'s
 * caller does not expect to keep. A signal sent to the child before (a)
 * finds the parent's actions, which the kernel would already have reset:
 * the same window of a few instructions the inline route has (see that
 * route's comment in linux_preload_runtime.nim).
 *
 * The x86-64 calling and system-call conventions are in syscall(2)
 * ("Architecture calling conventions") and the System V AMD64 psABI; 32-bit
 * ARM's in the AAPCS and the EABI syscall convention (number in r7,
 * arguments in r0-r5); AArch64's in the AAPCS64 (number in x8, arguments in
 * x0-x5). The clone3 layout is struct clone_args in <linux/sched.h>
 * (clone3(2)): flags at offset 0, stack at offset 40, and 64 bytes in its
 * first version. */
#ifndef IO_MON_LINUX_SYSCALL_FRONT_H
#define IO_MON_LINUX_SYSCALL_FRONT_H

/* What prepare returns. Any non-zero value is a shared-stack call; x86-64
 * uses the kind to choose the `syscall` instruction whose number its parent
 * path restores. */
#define CT_SYSCALL_FRONT_ORDINARY 0
#define CT_SYSCALL_FRONT_VFORK 1
#define CT_SYSCALL_FRONT_CLONE 2
#define CT_SYSCALL_FRONT_CLONE3 3
/* x86-64 only: a clone3 with CLONE_CLEAR_SIGHAND, issued from a copy of its
 * block without the flag (see "A CLONE3 WITH CLONE_CLEAR_SIGHAND" below). */
#define CT_SYSCALL_FRONT_CLONE3_CLEAR 4

/* The fields of that copy's slot (struct ct_clone3_copy,
 * linux_preload_runtime.nim) the front reads and writes, as offsets from
 * the copy's block, whose address is the call's first argument. The
 * runtime checks them with _Static_assert. */
#define CT_SYSCALL_FRONT_SLOT_STACK_TOP -24
#define CT_SYSCALL_FRONT_SLOT_SAVED_SP -16
#define CT_SYSCALL_FRONT_SLOT_SAVED_MASK -8

/* struct clone_args (clone3(2)): the fields the classification reads. */
#define CT_SYSCALL_FRONT_CLONE3_FLAGS_OFFSET 0
#define CT_SYSCALL_FRONT_CLONE3_STACK_OFFSET 40
#define CT_SYSCALL_FRONT_CLONE3_SIZE_VER0 64

/* The frame prepare and finish receive: nr, then a1..a6. */
#define CT_SYSCALL_FRONT_FRAME_WORDS 7

#define CT_SYSCALL_FRONT_STR2(x) #x
#define CT_SYSCALL_FRONT_STR(x) CT_SYSCALL_FRONT_STR2(x)

#if defined(__x86_64__)

/* x86-64 numbers (arch/x86/entry/syscalls/syscall_64.tbl). */
#define CT_SYSCALL_FRONT_NR_CLONE 56
#define CT_SYSCALL_FRONT_NR_VFORK 58
#define CT_SYSCALL_FRONT_NR_CLONE3 435

/* An -fcf-protection build marks its objects IBT-compatible, so an entry
 * reached through the PLT starts with endbr64 (as nim-stackable-hooks' raw
 * syscall entry does). */
#if defined(__CET__) && (__CET__ & 1)
#define CT_SYSCALL_FRONT_ENDBR "  endbr64\n"
#else
#define CT_SYSCALL_FRONT_ENDBR ""
#endif

/* One kind's system call: the child returns 0 at once; the parent puts the
 * number in rcx (the kernel clobbered it) and goes to the parent path. */
#define CT_SYSCALL_FRONT_X86_ISSUE(name, kind, nr)                            \
  ".L" #name "_" #kind ":\n"                                                  \
  "  movl $" CT_SYSCALL_FRONT_STR(nr) ", %eax\n"                              \
  "  syscall\n"                                                               \
  "  testq %rax, %rax\n"                                                      \
  "  jnz .L" #name "_" #kind "_parent\n"                                      \
  "  ret\n"                                                                   \
  ".L" #name "_" #kind "_parent:\n"                                           \
  "  movl $" CT_SYSCALL_FRONT_STR(nr) ", %ecx\n"                              \
  "  jmp .L" #name "_parent\n"

/* The clone3 with CLONE_CLEAR_SIGHAND (above). The unwind information
 * marks the return address undefined while the child runs on the slot's
 * stack, where nothing links back to the caller's frames. */
#define CT_SYSCALL_FRONT_X86_ISSUE_CLEAR(name)                                \
  ".L" #name "_clone3_clear:\n"                                              \
  "  movl $" CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_NR_CLONE3) ", %eax\n"     \
  "  syscall\n"                                                              \
  "  testq %rax, %rax\n"                                                     \
  "  jnz .L" #name "_clone3_clear_parent\n"                                  \
  /* a. rt_sigprocmask(SIG_BLOCK, all, &slot mask, 8). */                    \
  "  movq %rdi, %r8\n"                                                       \
  "  movl $14, %eax\n"                                                       \
  "  xorl %edi, %edi\n"                                                      \
  "  leaq .L" #name "_all_signals(%rip), %rsi\n"                             \
  "  leaq " CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_SLOT_SAVED_MASK)            \
  "(%r8), %rdx\n"                                                            \
  "  movl $8, %r10d\n"                                                       \
  "  syscall\n"                                                              \
  /* b. To the slot's stack. */                                              \
  "  movq %rsp, " CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_SLOT_SAVED_SP)        \
  "(%r8)\n"                                                                  \
  "  movq " CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_SLOT_STACK_TOP)             \
  "(%r8), %rsp\n"                                                            \
  "  .cfi_remember_state\n"                                                  \
  "  .cfi_undefined rip\n"                                                   \
  /* c. */                                                                   \
  "  movq %r8, %rdi\n"                                                       \
  "  call ct_linux_syscall_front_clear_child\n"                              \
  /* d. Back to the child's own stack and mask, then 0 to the caller. */     \
  "  movq %rax, %r8\n"                                                       \
  "  movq " CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_SLOT_SAVED_SP)              \
  "(%r8), %rsp\n"                                                            \
  "  .cfi_restore_state\n"                                                   \
  "  movl $14, %eax\n"                                                       \
  "  movl $2, %edi\n"                                                        \
  "  leaq " CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_SLOT_SAVED_MASK)            \
  "(%r8), %rsi\n"                                                            \
  "  xorl %edx, %edx\n"                                                      \
  "  movl $8, %r10d\n"                                                       \
  "  syscall\n"                                                              \
  "  xorl %eax, %eax\n"                                                      \
  "  ret\n"                                                                  \
  ".L" #name "_clone3_clear_parent:\n"                                       \
  "  movl $" CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_NR_CLONE3) ", %ecx\n"     \
  "  jmp .L" #name "_parent\n"

/* Entry: rdi = nr, rsi..r9 = a1..a5, 8(%rsp) = a6, rsp = 8 (mod 16). The
 * frame is 72 bytes: seven words and the padding that aligns the calls. */
#define CT_LINUX_SYSCALL_FRONT(name, prepare, finish, body)                   \
  __asm__(                                                                    \
      ".text\n"                                                               \
      ".globl " #name "\n"                                                    \
      ".type " #name ", @function\n"                                          \
      ".p2align 4\n"                                                          \
      #name ":\n"                                                             \
      "  .cfi_startproc\n"                                                    \
      CT_SYSCALL_FRONT_ENDBR                                                  \
      "  subq $72, %rsp\n"                                                    \
      "  .cfi_adjust_cfa_offset 72\n"                                         \
      "  movq %rdi, 0(%rsp)\n"                                                \
      "  movq %rsi, 8(%rsp)\n"                                                \
      "  movq %rdx, 16(%rsp)\n"                                               \
      "  movq %rcx, 24(%rsp)\n"                                               \
      "  movq %r8, 32(%rsp)\n"                                                \
      "  movq %r9, 40(%rsp)\n"                                                \
      "  movq 80(%rsp), %rax\n"                                               \
      "  movq %rax, 48(%rsp)\n"                                               \
      "  movq %rsp, %rdi\n"                                                   \
      "  call " #prepare "\n"                                                 \
      "  testl %eax, %eax\n"                                                  \
      "  jnz .L" #name "_shared\n"                                            \
      /* An ordinary call: the entry state again, then the C entry. */        \
      "  movq 0(%rsp), %rdi\n"                                                \
      "  movq 8(%rsp), %rsi\n"                                                \
      "  movq 16(%rsp), %rdx\n"                                               \
      "  movq 24(%rsp), %rcx\n"                                               \
      "  movq 32(%rsp), %r8\n"                                                \
      "  movq 40(%rsp), %r9\n"                                                \
      "  addq $72, %rsp\n"                                                    \
      "  .cfi_adjust_cfa_offset -72\n"                                        \
      "  jmp " #body "\n"                                                     \
      "  .cfi_adjust_cfa_offset 72\n"                                         \
      ".L" #name "_shared:\n"                                                 \
      "  movq 8(%rsp), %rdi\n"                                                \
      "  movq 16(%rsp), %rsi\n"                                               \
      "  movq 24(%rsp), %rdx\n"                                               \
      "  movq 32(%rsp), %r10\n"                                               \
      "  movq 40(%rsp), %r8\n"                                                \
      "  movq 48(%rsp), %r9\n"                                                \
      "  addq $72, %rsp\n"                                                    \
      "  .cfi_adjust_cfa_offset -72\n"                                        \
      "  cmpl $" CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_VFORK) ", %eax\n"      \
      "  je .L" #name "_vfork\n"                                              \
      "  cmpl $" CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_CLONE) ", %eax\n"      \
      "  je .L" #name "_clone\n"                                              \
      "  cmpl $" CT_SYSCALL_FRONT_STR(CT_SYSCALL_FRONT_CLONE3_CLEAR)          \
      ", %eax\n"                                                              \
      "  je .L" #name "_clone3_clear\n"                                       \
      CT_SYSCALL_FRONT_X86_ISSUE(name, clone3, CT_SYSCALL_FRONT_NR_CLONE3)    \
      CT_SYSCALL_FRONT_X86_ISSUE(name, clone, CT_SYSCALL_FRONT_NR_CLONE)      \
      CT_SYSCALL_FRONT_X86_ISSUE(name, vfork, CT_SYSCALL_FRONT_NR_VFORK)      \
      CT_SYSCALL_FRONT_X86_ISSUE_CLEAR(name)                                  \
      /* The parent: rax = result, rcx = nr, a1..a6 where the kernel kept  \
       * them. */                                                             \
      ".L" #name "_parent:\n"                                                 \
      "  subq $72, %rsp\n"                                                    \
      "  .cfi_adjust_cfa_offset 72\n"                                         \
      "  movq %rcx, 0(%rsp)\n"                                                \
      "  movq %rdi, 8(%rsp)\n"                                                \
      "  movq %rsi, 16(%rsp)\n"                                               \
      "  movq %rdx, 24(%rsp)\n"                                               \
      "  movq %r10, 32(%rsp)\n"                                               \
      "  movq %r8, 40(%rsp)\n"                                                \
      "  movq %r9, 48(%rsp)\n"                                                \
      "  movq %rax, %rdi\n"                                                   \
      "  movq %rsp, %rsi\n"                                                   \
      "  call " #finish "\n"                                                  \
      "  addq $72, %rsp\n"                                                    \
      "  .cfi_adjust_cfa_offset -72\n"                                        \
      "  ret\n"                                                               \
      "  .cfi_endproc\n"                                                      \
      ".size " #name ", .-" #name "\n"                                        \
      /* The full signal set CT_SYSCALL_FRONT_X86_ISSUE_CLEAR blocks. */      \
      ".pushsection .rodata\n"                                                \
      ".p2align 3\n"                                                          \
      ".L" #name "_all_signals:\n"                                            \
      "  .quad -1\n"                                                          \
      ".popsection\n")

#elif defined(__arm__) && defined(__ARM_EABI__)

/* The instruction set the surrounding C uses, so `bl`/`b` to it need no
 * veneer. Thumb-2 needs .thumb_func on the label for its address to carry
 * bit 0. */
#if defined(__thumb__)
#define CT_SYSCALL_FRONT_ISA ".thumb\n"
#define CT_SYSCALL_FRONT_FUNC ".thumb_func\n"
#else
#define CT_SYSCALL_FRONT_ISA ".arm\n"
#define CT_SYSCALL_FRONT_FUNC ""
#endif

/* Entry: r0 = nr, r1-r3 = a1-a3, [sp], [sp+4], [sp+8] = a4-a6, sp 8-byte
 * aligned. r4-r7 are pushed first and stay there until the front returns
 * (16 bytes below the caller's sp, as glibc's syscall(2) pushes them); the
 * 32-byte frame below them holds nr, a1..a6 and lr. */
#define CT_LINUX_SYSCALL_FRONT(name, prepare, finish, body)                   \
  __asm__(                                                                    \
      ".text\n"                                                               \
      ".syntax unified\n"                                                     \
      CT_SYSCALL_FRONT_ISA                                                    \
      ".p2align 2\n"                                                          \
      ".globl " #name "\n"                                                    \
      ".type " #name ", %function\n"                                          \
      CT_SYSCALL_FRONT_FUNC                                                   \
      #name ":\n"                                                             \
      "  .cfi_startproc\n"                                                    \
      "  push {r4, r5, r6, r7}\n"                                             \
      "  .cfi_adjust_cfa_offset 16\n"                                         \
      "  .cfi_rel_offset r4, 0\n"                                             \
      "  .cfi_rel_offset r5, 4\n"                                             \
      "  .cfi_rel_offset r6, 8\n"                                             \
      "  .cfi_rel_offset r7, 12\n"                                            \
      "  sub sp, sp, #32\n"                                                   \
      "  .cfi_adjust_cfa_offset 32\n"                                         \
      "  str r0, [sp]\n"                                                      \
      "  str r1, [sp, #4]\n"                                                  \
      "  str r2, [sp, #8]\n"                                                  \
      "  str r3, [sp, #12]\n"                                                 \
      "  ldr ip, [sp, #48]\n"                                                 \
      "  str ip, [sp, #16]\n"                                                 \
      "  ldr ip, [sp, #52]\n"                                                 \
      "  str ip, [sp, #20]\n"                                                 \
      "  ldr ip, [sp, #56]\n"                                                 \
      "  str ip, [sp, #24]\n"                                                 \
      "  str lr, [sp, #28]\n"                                                 \
      "  .cfi_rel_offset lr, 28\n"                                            \
      "  mov r0, sp\n"                                                        \
      "  bl " #prepare "\n"                                                   \
      "  cmp r0, #0\n"                                                        \
      "  bne .L" #name "_shared\n"                                            \
      /* An ordinary call: the entry state again, then the C entry. */        \
      "  ldr r0, [sp]\n"                                                      \
      "  ldr r1, [sp, #4]\n"                                                  \
      "  ldr r2, [sp, #8]\n"                                                  \
      "  ldr r3, [sp, #12]\n"                                                 \
      "  ldr lr, [sp, #28]\n"                                                 \
      "  .cfi_remember_state\n"                                               \
      "  .cfi_restore lr\n"                                                   \
      "  add sp, sp, #32\n"                                                   \
      "  .cfi_adjust_cfa_offset -32\n"                                        \
      "  pop {r4, r5, r6, r7}\n"                                              \
      "  .cfi_adjust_cfa_offset -16\n"                                        \
      "  .cfi_restore r4\n"                                                   \
      "  .cfi_restore r5\n"                                                   \
      "  .cfi_restore r6\n"                                                   \
      "  .cfi_restore r7\n"                                                   \
      "  b " #body "\n"                                                       \
      "  .cfi_restore_state\n"                                                \
      ".L" #name "_shared:\n"                                                 \
      "  ldr lr, [sp, #28]\n"                                                 \
      "  .cfi_restore lr\n"                                                   \
      "  ldr r7, [sp]\n"                                                      \
      "  ldr r0, [sp, #4]\n"                                                  \
      "  ldr r1, [sp, #8]\n"                                                  \
      "  ldr r2, [sp, #12]\n"                                                 \
      "  ldr r3, [sp, #16]\n"                                                 \
      "  ldr r4, [sp, #20]\n"                                                 \
      "  ldr r5, [sp, #24]\n"                                                 \
      "  mov r6, r0\n"                                                        \
      "  add sp, sp, #32\n"                                                   \
      "  .cfi_adjust_cfa_offset -32\n"                                        \
      "  svc #0\n"                                                            \
      "  cmp r0, #0\n"                                                        \
      "  bne .L" #name "_parent\n"                                            \
      /* The child: only glibc's own epilogue. */                             \
      "  .cfi_remember_state\n"                                               \
      "  pop {r4, r5, r6, r7}\n"                                              \
      "  .cfi_adjust_cfa_offset -16\n"                                        \
      "  .cfi_restore r4\n"                                                   \
      "  .cfi_restore r5\n"                                                   \
      "  .cfi_restore r6\n"                                                   \
      "  .cfi_restore r7\n"                                                   \
      "  bx lr\n"                                                             \
      "  .cfi_restore_state\n"                                                \
      /* The parent: r0 = result, r7 = nr, r6 = a1, r1-r5 = a2-a6. */        \
      ".L" #name "_parent:\n"                                                 \
      "  sub sp, sp, #32\n"                                                   \
      "  .cfi_adjust_cfa_offset 32\n"                                         \
      "  str r7, [sp]\n"                                                      \
      "  str r6, [sp, #4]\n"                                                  \
      "  str r1, [sp, #8]\n"                                                  \
      "  str r2, [sp, #12]\n"                                                 \
      "  str r3, [sp, #16]\n"                                                 \
      "  str r4, [sp, #20]\n"                                                 \
      "  str r5, [sp, #24]\n"                                                 \
      "  str lr, [sp, #28]\n"                                                 \
      "  .cfi_rel_offset lr, 28\n"                                            \
      "  mov r1, sp\n"                                                        \
      "  bl " #finish "\n"                                                    \
      "  ldr lr, [sp, #28]\n"                                                 \
      "  .cfi_restore lr\n"                                                   \
      "  add sp, sp, #32\n"                                                   \
      "  .cfi_adjust_cfa_offset -32\n"                                        \
      "  pop {r4, r5, r6, r7}\n"                                              \
      "  .cfi_adjust_cfa_offset -16\n"                                        \
      "  .cfi_restore r4\n"                                                   \
      "  .cfi_restore r5\n"                                                   \
      "  .cfi_restore r6\n"                                                   \
      "  .cfi_restore r7\n"                                                   \
      "  bx lr\n"                                                             \
      "  .cfi_endproc\n"                                                      \
      ".size " #name ", .-" #name "\n")

#elif defined(__aarch64__)

/* A BTI-enforcing image needs a landing pad where the PLT branches to. */
#if defined(__ARM_FEATURE_BTI_DEFAULT) && __ARM_FEATURE_BTI_DEFAULT
#define CT_SYSCALL_FRONT_BTI "  hint #34\n" /* bti c */
#else
#define CT_SYSCALL_FRONT_BTI ""
#endif

/* Entry: x0 = nr, x1-x6 = a1-a6, x30 = return address. The 80-byte frame
 * holds x29, x30 and, from offset 16, nr and a1..a6. */
#define CT_LINUX_SYSCALL_FRONT(name, prepare, finish, body)                   \
  __asm__(                                                                    \
      ".text\n"                                                               \
      ".p2align 2\n"                                                          \
      ".globl " #name "\n"                                                    \
      ".type " #name ", %function\n"                                          \
      #name ":\n"                                                             \
      "  .cfi_startproc\n"                                                    \
      CT_SYSCALL_FRONT_BTI                                                    \
      "  stp x29, x30, [sp, #-80]!\n"                                         \
      "  .cfi_def_cfa_offset 80\n"                                            \
      "  .cfi_offset x29, -80\n"                                              \
      "  .cfi_offset x30, -72\n"                                              \
      "  mov x29, sp\n"                                                       \
      "  stp x0, x1, [sp, #16]\n"                                             \
      "  stp x2, x3, [sp, #32]\n"                                             \
      "  stp x4, x5, [sp, #48]\n"                                             \
      "  str x6, [sp, #64]\n"                                                 \
      "  add x0, sp, #16\n"                                                   \
      "  bl " #prepare "\n"                                                   \
      "  cbnz w0, .L" #name "_shared\n"                                       \
      /* An ordinary call: the entry state again, then the C entry. */        \
      "  ldp x0, x1, [sp, #16]\n"                                             \
      "  ldp x2, x3, [sp, #32]\n"                                             \
      "  ldp x4, x5, [sp, #48]\n"                                             \
      "  ldr x6, [sp, #64]\n"                                                 \
      "  ldp x29, x30, [sp], #80\n"                                           \
      "  .cfi_remember_state\n"                                               \
      "  .cfi_def_cfa_offset 0\n"                                             \
      "  .cfi_restore x29\n"                                                  \
      "  .cfi_restore x30\n"                                                  \
      "  b " #body "\n"                                                       \
      "  .cfi_restore_state\n"                                                \
      ".L" #name "_shared:\n"                                                 \
      "  ldr x8, [sp, #16]\n"                                                 \
      "  ldp x0, x1, [sp, #24]\n"                                             \
      "  ldp x2, x3, [sp, #40]\n"                                             \
      "  ldp x4, x5, [sp, #56]\n"                                             \
      "  mov x9, x0\n"                                                        \
      "  ldp x29, x30, [sp], #80\n"                                           \
      "  .cfi_def_cfa_offset 0\n"                                             \
      "  .cfi_restore x29\n"                                                  \
      "  .cfi_restore x30\n"                                                  \
      "  svc #0\n"                                                            \
      "  cbnz x0, .L" #name "_parent\n"                                       \
      "  ret\n"                                                               \
      /* The parent: x0 = result, x8 = nr, x9 = a1, x1-x5 = a2-a6. */        \
      ".L" #name "_parent:\n"                                                 \
      "  stp x29, x30, [sp, #-80]!\n"                                         \
      "  .cfi_def_cfa_offset 80\n"                                            \
      "  .cfi_offset x29, -80\n"                                              \
      "  .cfi_offset x30, -72\n"                                              \
      "  mov x29, sp\n"                                                       \
      "  stp x8, x9, [sp, #16]\n"                                             \
      "  stp x1, x2, [sp, #32]\n"                                             \
      "  stp x3, x4, [sp, #48]\n"                                             \
      "  str x5, [sp, #64]\n"                                                 \
      "  add x1, sp, #16\n"                                                   \
      "  bl " #finish "\n"                                                    \
      "  ldp x29, x30, [sp], #80\n"                                           \
      "  .cfi_def_cfa_offset 0\n"                                             \
      "  .cfi_restore x29\n"                                                  \
      "  .cfi_restore x30\n"                                                  \
      "  ret\n"                                                               \
      "  .cfi_endproc\n"                                                      \
      ".size " #name ", .-" #name "\n")

#else
#error "io-mon: no syscall(2) front for this architecture (see the header)"
#endif

#endif /* IO_MON_LINUX_SYSCALL_FRONT_H */
