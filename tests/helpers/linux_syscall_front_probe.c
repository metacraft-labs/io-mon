/* linux_syscall_front_probe.c -- the register and stack plumbing of the
 * syscall(2) front (src/io_mon/hooks/linux_syscall_front.h), for
 * tests/linux/test_io_mon_linux_syscall_front_probe.nim.
 *
 * The probe instantiates the front with stub prepare, finish and body
 * functions that record what they were given, and calls it from an assembly
 * harness that loads distinct values into every callee-saved register first
 * and checks them after the front returns. Built for x86-64 (run natively,
 * where vfork really shares the stack), 32-bit ARM in ARM and in Thumb-2
 * state and AArch64 (run under qemu user-mode emulation, which turns a vfork
 * or a CLONE_VM | CLONE_VFORK clone into a fork, so there it checks the
 * plumbing, not the sharing).
 *
 * Each case prints one line, `case=<name> ok=<0|1> ...`, and the probe exits
 * 0 when every case is ok:
 *   ordinary  a number the stub prepare calls ordinary: body receives the
 *             seven arguments as given (a4..a6 from the stack on 32-bit
 *             ARM), its value is returned, finish is not called;
 *   vfork     SYS_vfork (not on AArch64, which has none): the child gets 0
 *             from the front (the harness then leaves with a raw exit_group,
 *             7 when every callee-saved register still held its value, 8
 *             otherwise), the parent gets the child's pid; finish is called
 *             once, in the parent, with the number, the six arguments and
 *             the result; body is not called;
 *   clone     SYS_clone with CLONE_VM | CLONE_VFORK | SIGCHLD and no stack:
 *             the same (its a3..a6 are ignored by the kernel without the
 *             flags that read them, so they carry sentinels);
 *   clone3    SYS_clone3 with CLONE_VM | CLONE_VFORK and no stack: the
 *             same, or, where the kernel or the emulator refuses clone3,
 *             finish with that error;
 *   failed    SYS_clone with CLONE_VM | CLONE_VFORK | CLONE_THREAD (no
 *             CLONE_SIGHAND), which fails: finish is called with the error;
 *   clone3-clear  (x86-64 only) SYS_clone3 that the stub prepare answers
 *             with CT_SYSCALL_FRONT_CLONE3_CLEAR, from a block laid out as
 *             the runtime's copy slot (its stack, saved stack pointer and
 *             saved mask at the offsets the header names), with
 *             CLONE_VM | CLONE_VFORK: as `clone3`, and the child's
 *             ct_linux_syscall_front_clear_child stub runs once, with the
 *             block's address, on the slot's stack, with every signal
 *             blocked, and the child's own stack pointer saved in the slot.
 * In every case the callee-saved registers the harness set are intact in
 * the caller. Where vfork shares memory (native), finish's count also shows
 * the child did not run it. */
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "linux_syscall_front.h"

#define WORDS CT_SYSCALL_FRONT_FRAME_WORDS
#define ORDINARY_NR 4095L /* no system call; the stub body answers it */

/* What the stubs saw. Written only by the parent, except where the child
 * shares memory and wrongly ran a stub: then the counts show it. */
volatile int prepare_calls, finish_calls, body_calls;
long prepare_frame[WORDS], finish_frame[WORDS], body_frame[WORDS];
long finish_result;
long finish_pid;

#if defined(__x86_64__)
/* clone3-clear: a block laid out as the runtime's struct ct_clone3_copy
 * from its front_stack_top on (linux_preload_runtime.nim), and the stack
 * its child runs the stub on. */
struct probe_slot {
  unsigned long stack_top, saved_sp;
  unsigned long long saved_mask;
  unsigned long long block[16];
};
_Static_assert(offsetof(struct probe_slot, stack_top) -
                        offsetof(struct probe_slot, block) ==
                    (size_t)(CT_SYSCALL_FRONT_SLOT_STACK_TOP),
                "slot stack top");
_Static_assert(offsetof(struct probe_slot, saved_sp) -
                        offsetof(struct probe_slot, block) ==
                    (size_t)(CT_SYSCALL_FRONT_SLOT_SAVED_SP),
                "slot saved sp");
_Static_assert(offsetof(struct probe_slot, saved_mask) -
                        offsetof(struct probe_slot, block) ==
                    (size_t)(CT_SYSCALL_FRONT_SLOT_SAVED_MASK),
                "slot saved mask");
static struct probe_slot clear_slot;
static char clear_stack[64 * 1024] __attribute__((aligned(16)));
/* What the child's stub saw (the child shares this memory natively). */
volatile int clear_child_calls, clear_child_block_ok, clear_child_on_stack,
    clear_child_mask_full;

/* The front's call in the child (linux_syscall_front.h, step c). */
long ct_linux_syscall_front_clear_child(long block) {
  char here;
  unsigned long sp = (unsigned long)&here;
  unsigned long long mask = 0;
  clear_child_calls++;
  clear_child_block_ok = block == (long)clear_slot.block;
  clear_child_on_stack = sp > (unsigned long)clear_stack &&
                          sp < (unsigned long)clear_stack + sizeof clear_stack;
  if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &mask, 8) == 0)
    clear_child_mask_full = (mask | (1ull << (SIGKILL - 1)) |
                              (1ull << (SIGSTOP - 1))) == ~0ull;
  return block;
}
#endif

int probe_prepare(long *frame) {
  memcpy(prepare_frame, frame, sizeof prepare_frame);
  prepare_calls++;
  long nr = frame[0], a1 = frame[1], a2 = frame[2];
#if defined(__x86_64__)
  if (nr == SYS_clone3 && a1 == (long)clear_slot.block)
    return CT_SYSCALL_FRONT_CLONE3_CLEAR;
#endif
#ifdef SYS_vfork
  if (nr == SYS_vfork) return CT_SYSCALL_FRONT_VFORK;
#endif
  if (nr == SYS_clone && (a1 & CLONE_VM) != 0 && a2 == 0)
    return CT_SYSCALL_FRONT_CLONE;
#ifdef SYS_clone3
  if (nr == SYS_clone3) return CT_SYSCALL_FRONT_CLONE3;
#endif
  return CT_SYSCALL_FRONT_ORDINARY;
}

long probe_finish(long result, const long *frame) {
  memcpy(finish_frame, frame, sizeof finish_frame);
  finish_result = result;
  finish_pid = getpid();
  finish_calls++;
  return result;
}

#define BODY_VALUE 0x5eedL
long probe_body(long nr, long a1, long a2, long a3, long a4, long a5,
                long a6) {
  long args[WORDS] = {nr, a1, a2, a3, a4, a5, a6};
  memcpy(body_frame, args, sizeof body_frame);
  body_calls++;
  return BODY_VALUE;
}

CT_LINUX_SYSCALL_FRONT(probe_front, probe_prepare, probe_finish, probe_body);

/* long probe_call(const long args[7], int *regs_ok): probe_front(args...)
 * with every callee-saved register set to a known value. In the parent it
 * stores whether they all came back (and the frame pointer on AArch64) and
 * returns the front's value; in the child (value 0) it leaves through a raw
 * exit_group, 7 if they all came back and 8 if not, touching no memory. */
long probe_call(const long *args, int *regs_ok);

#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl probe_call\n"
    ".type probe_call, @function\n"
    "probe_call:\n"
    "  pushq %rbx\n"
    "  pushq %rbp\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  pushq %rsi\n"     /* regs_ok; rsp = 0 (mod 16) */
    "  subq $8, %rsp\n"
    "  pushq 48(%rdi)\n" /* a6 at [rsp] when the call is made */
    "  movabsq $0x1b1b1b1b1b1b1b01, %rbx\n"
    "  movabsq $0x1b1b1b1b1b1b1b02, %rbp\n"
    "  movabsq $0x1b1b1b1b1b1b1b03, %r12\n"
    "  movabsq $0x1b1b1b1b1b1b1b04, %r13\n"
    "  movabsq $0x1b1b1b1b1b1b1b05, %r14\n"
    "  movabsq $0x1b1b1b1b1b1b1b06, %r15\n"
    "  movq %rdi, %rax\n"
    "  movq 0(%rax), %rdi\n"
    "  movq 8(%rax), %rsi\n"
    "  movq 16(%rax), %rdx\n"
    "  movq 24(%rax), %rcx\n"
    "  movq 32(%rax), %r8\n"
    "  movq 40(%rax), %r9\n"
    "  call probe_front\n"
    "  addq $16, %rsp\n"
    /* rbx = OR of (register XOR expected): 0 when all came back. */
    "  movabsq $0x1b1b1b1b1b1b1b01, %rdx\n"
    "  xorq %rdx, %rbx\n"
    "  movabsq $0x1b1b1b1b1b1b1b02, %rdx\n"
    "  xorq %rdx, %rbp\n"
    "  orq %rbp, %rbx\n"
    "  movabsq $0x1b1b1b1b1b1b1b03, %rdx\n"
    "  xorq %rdx, %r12\n"
    "  orq %r12, %rbx\n"
    "  movabsq $0x1b1b1b1b1b1b1b04, %rdx\n"
    "  xorq %rdx, %r13\n"
    "  orq %r13, %rbx\n"
    "  movabsq $0x1b1b1b1b1b1b1b05, %rdx\n"
    "  xorq %rdx, %r14\n"
    "  orq %r14, %rbx\n"
    "  movabsq $0x1b1b1b1b1b1b1b06, %rdx\n"
    "  xorq %rdx, %r15\n"
    "  orq %r15, %rbx\n"
    "  testq %rax, %rax\n"
    "  jnz 1f\n"
    "  xorl %edi, %edi\n"
    "  testq %rbx, %rbx\n"
    "  setne %dil\n"
    "  addl $7, %edi\n"
    "  movl $231, %eax\n" /* exit_group */
    "  syscall\n"
    "  ud2\n"
    "1:\n"
    "  popq %rsi\n"
    "  xorl %ecx, %ecx\n"
    "  testq %rbx, %rbx\n"
    "  sete %cl\n"
    "  movl %ecx, (%rsi)\n"
    "  popq %r15\n"
    "  popq %r14\n"
    "  popq %r13\n"
    "  popq %r12\n"
    "  popq %rbp\n"
    "  popq %rbx\n"
    "  ret\n"
    ".size probe_call, .-probe_call\n");
#elif defined(__arm__)
/* ARM state whatever the C uses: `bl` to a Thumb front becomes `blx`, and
 * the `pop {..., pc}` return interworks. */
#define PROBE_ARM_SET(reg, hi, lo) \
  "  movw " #reg ", #" #lo "\n  movt " #reg ", #" #hi "\n"
#define PROBE_ARM_CHECK(reg, hi, lo)                             \
  "  movw r2, #" #lo "\n  movt r2, #" #hi "\n  eor r2, r2, " #reg \
  "\n  orr r1, r1, r2\n"
__asm__(
    ".text\n"
    ".syntax unified\n"
    ".arm\n"
    ".p2align 2\n"
    ".globl probe_call\n"
    ".type probe_call, %function\n"
    "probe_call:\n"
    "  push {r1, r4, r5, r6, r7, r8, r9, r10, r11, lr}\n" /* 40 bytes */
    "  sub sp, sp, #16\n"                                 /* 8-aligned */
    "  mov ip, r0\n"
    "  ldr r0, [ip, #16]\n"
    "  str r0, [sp]\n"
    "  ldr r0, [ip, #20]\n"
    "  str r0, [sp, #4]\n"
    "  ldr r0, [ip, #24]\n"
    "  str r0, [sp, #8]\n"
    "  ldr r0, [ip]\n"
    "  ldr r1, [ip, #4]\n"
    "  ldr r2, [ip, #8]\n"
    "  ldr r3, [ip, #12]\n"
    PROBE_ARM_SET(r4, 0x4b4b, 0x0004)
    PROBE_ARM_SET(r5, 0x4b4b, 0x0005)
    PROBE_ARM_SET(r6, 0x4b4b, 0x0006)
    PROBE_ARM_SET(r7, 0x4b4b, 0x0007)
    PROBE_ARM_SET(r8, 0x4b4b, 0x0008)
    PROBE_ARM_SET(r9, 0x4b4b, 0x0009)
    PROBE_ARM_SET(r10, 0x4b4b, 0x000a)
    PROBE_ARM_SET(r11, 0x4b4b, 0x000b)
    "  bl probe_front\n"
    "  add sp, sp, #16\n"
    "  mov r1, #0\n"
    PROBE_ARM_CHECK(r4, 0x4b4b, 0x0004)
    PROBE_ARM_CHECK(r5, 0x4b4b, 0x0005)
    PROBE_ARM_CHECK(r6, 0x4b4b, 0x0006)
    PROBE_ARM_CHECK(r7, 0x4b4b, 0x0007)
    PROBE_ARM_CHECK(r8, 0x4b4b, 0x0008)
    PROBE_ARM_CHECK(r9, 0x4b4b, 0x0009)
    PROBE_ARM_CHECK(r10, 0x4b4b, 0x000a)
    PROBE_ARM_CHECK(r11, 0x4b4b, 0x000b)
    "  cmp r0, #0\n"
    "  bne 1f\n"
    "  cmp r1, #0\n"
    "  moveq r0, #7\n"
    "  movne r0, #8\n"
    "  mov r7, #248\n" /* exit_group */
    "  svc #0\n"
    "  udf #0\n"
    "1:\n"
    "  pop {r2}\n"
    "  cmp r1, #0\n"
    "  moveq r3, #1\n"
    "  movne r3, #0\n"
    "  str r3, [r2]\n"
    "  pop {r4, r5, r6, r7, r8, r9, r10, r11, pc}\n"
    ".size probe_call, .-probe_call\n"
#if defined(__thumb__)
    ".thumb\n"
#endif
);
#elif defined(__aarch64__)
#define PROBE_A64_SET(reg, n) \
  "  mov " #reg ", #" #n "\n  movk " #reg ", #0x6b6b, lsl #48\n"
#define PROBE_A64_CHECK(reg, n)                                            \
  "  mov x11, #" #n "\n  movk x11, #0x6b6b, lsl #48\n  eor x11, x11, " #reg \
  "\n  orr x10, x10, x11\n"
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".globl probe_call\n"
    ".type probe_call, %function\n"
    "probe_call:\n"
    "  stp x29, x30, [sp, #-112]!\n"
    "  mov x29, sp\n"
    "  stp x19, x20, [sp, #16]\n"
    "  stp x21, x22, [sp, #32]\n"
    "  stp x23, x24, [sp, #48]\n"
    "  stp x25, x26, [sp, #64]\n"
    "  stp x27, x28, [sp, #80]\n"
    "  str x1, [sp, #96]\n"
    "  mov x9, x0\n"
    "  ldp x0, x1, [x9]\n"
    "  ldp x2, x3, [x9, #16]\n"
    "  ldp x4, x5, [x9, #32]\n"
    "  ldr x6, [x9, #48]\n"
    PROBE_A64_SET(x19, 19) PROBE_A64_SET(x20, 20) PROBE_A64_SET(x21, 21)
    PROBE_A64_SET(x22, 22) PROBE_A64_SET(x23, 23) PROBE_A64_SET(x24, 24)
    PROBE_A64_SET(x25, 25) PROBE_A64_SET(x26, 26) PROBE_A64_SET(x27, 27)
    PROBE_A64_SET(x28, 28)
    "  bl probe_front\n"
    "  mov x10, sp\n"
    "  eor x10, x10, x29\n" /* the frame pointer came back too */
    PROBE_A64_CHECK(x19, 19) PROBE_A64_CHECK(x20, 20)
    PROBE_A64_CHECK(x21, 21) PROBE_A64_CHECK(x22, 22)
    PROBE_A64_CHECK(x23, 23) PROBE_A64_CHECK(x24, 24)
    PROBE_A64_CHECK(x25, 25) PROBE_A64_CHECK(x26, 26)
    PROBE_A64_CHECK(x27, 27) PROBE_A64_CHECK(x28, 28)
    "  cbnz x0, 1f\n"
    "  mov x0, #7\n"
    "  mov x11, #8\n"
    "  cmp x10, #0\n"
    "  csel x0, x0, x11, eq\n"
    "  mov x8, #94\n" /* exit_group */
    "  svc #0\n"
    "  brk #0\n"
    "1:\n"
    "  ldr x1, [sp, #96]\n"
    "  cmp x10, #0\n"
    "  cset w2, eq\n"
    "  str w2, [x1]\n"
    "  ldp x19, x20, [sp, #16]\n"
    "  ldp x21, x22, [sp, #32]\n"
    "  ldp x23, x24, [sp, #48]\n"
    "  ldp x25, x26, [sp, #64]\n"
    "  ldp x27, x28, [sp, #80]\n"
    "  ldp x29, x30, [sp], #112\n"
    "  ret\n"
    ".size probe_call, .-probe_call\n");
#else
#error "linux_syscall_front_probe.c: no harness for this architecture"
#endif

static void reset(void) {
  prepare_calls = finish_calls = body_calls = 0;
  memset(prepare_frame, 0, sizeof prepare_frame);
  memset(finish_frame, 0, sizeof finish_frame);
  memset(body_frame, 0, sizeof body_frame);
  finish_result = 0;
  finish_pid = 0;
}

static int same(const long *a, const long *b) {
  return memcmp(a, b, WORDS * sizeof(long)) == 0;
}

/* Distinct argument values, with high bits set where a long has them. */
static long sentinel(int i) {
  unsigned long v = 0x5a000000ul | (unsigned long)(0x100 + i);
  if (sizeof(long) == 8) v |= (unsigned long)0x7e5a3c00ul << 16 << 16;
  return (long)v;
}

static int all_ok = 1;

static void report(const char *name, int ok, const char *detail) {
  printf("case=%s ok=%d %s\n", name, ok, detail);
  if (!ok) all_ok = 0;
}

/* A call that makes a child: the parent's view. */
static void shared_case(const char *name, const long *args, int may_fail) {
  char detail[256];
  int regs_ok = 0;
  reset();
  long r = probe_call(args, &regs_ok);
  int status = -1, waited = 0;
  if (r > 0) {
    int st = 0;
    waited = waitpid((pid_t)r, &st, __WALL) == (pid_t)r;
    status = WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
  }
  int finished = finish_calls == 1 && finish_result == r &&
                  finish_pid == (long)getpid() && same(finish_frame, args);
  int ok = regs_ok && body_calls == 0 && prepare_calls == 1 &&
            same(prepare_frame, args) && finished &&
            (r > 0 ? waited && status == 7 : may_fail && r < 0);
  snprintf(detail, sizeof detail,
            "result=%s waited=%d child-status=%d regs=%d prepare=%d "
            "finish=%d body=%d frame=%d",
            r > 0 ? "pid" : r == 0 ? "0" : "error", waited, status, regs_ok,
            prepare_calls, finish_calls, body_calls,
            same(finish_frame, args));
  report(name, ok, detail);
}

int main(void) {
  char detail[256];
  int regs_ok = 0;

  long ordinary[WORDS] = {ORDINARY_NR, sentinel(1), sentinel(2), sentinel(3),
                          sentinel(4), sentinel(5), sentinel(6)};
  reset();
  long r = probe_call(ordinary, &regs_ok);
  snprintf(detail, sizeof detail, "value=%d regs=%d prepare=%d finish=%d "
            "body=%d args=%d", r == BODY_VALUE, regs_ok, prepare_calls,
            finish_calls, body_calls, same(body_frame, ordinary));
  report("ordinary",
          r == BODY_VALUE && regs_ok && prepare_calls == 1 &&
              same(prepare_frame, ordinary) && finish_calls == 0 &&
              body_calls == 1 && same(body_frame, ordinary),
          detail);

#ifdef SYS_vfork
  long vfork_args[WORDS] = {SYS_vfork, sentinel(11), sentinel(12),
                            sentinel(13), sentinel(14), sentinel(15),
                            sentinel(16)};
  shared_case("vfork", vfork_args, 0);
#else
  printf("case=vfork ok=1 absent\n");
#endif

  long clone_args[WORDS] = {SYS_clone, CLONE_VM | CLONE_VFORK | SIGCHLD, 0,
                            sentinel(23), sentinel(24), sentinel(25),
                            sentinel(26)};
  shared_case("clone", clone_args, 0);

#ifdef SYS_clone3
  static unsigned long long clone3_block[11];
  clone3_block[0] = CLONE_VM | CLONE_VFORK; /* flags */
  clone3_block[4] = SIGCHLD;                /* exit_signal */
  long clone3_args[WORDS] = {SYS_clone3, (long)clone3_block,
                              (long)sizeof clone3_block, sentinel(33),
                              sentinel(34), sentinel(35), sentinel(36)};
  shared_case("clone3", clone3_args, 1);
#else
  printf("case=clone3 ok=1 absent\n");
#endif

  long failed_args[WORDS] = {SYS_clone,
                              CLONE_VM | CLONE_VFORK | CLONE_THREAD | SIGCHLD,
                              0, sentinel(43), sentinel(44), sentinel(45),
                              sentinel(46)};
  shared_case("failed", failed_args, 1);

#if defined(__x86_64__)
  clear_slot.stack_top = (unsigned long)clear_stack + sizeof clear_stack;
  clear_slot.block[0] = CLONE_VM | CLONE_VFORK; /* flags */
  clear_slot.block[4] = SIGCHLD;                /* exit_signal */
  long clear_args[WORDS] = {SYS_clone3, (long)clear_slot.block,
                            (long)sizeof clear_slot.block, sentinel(53),
                            sentinel(54), sentinel(55), sentinel(56)};
  clear_child_calls = clear_child_block_ok = clear_child_on_stack =
      clear_child_mask_full = 0;
  shared_case("clone3-clear", clear_args, 1);
  if (finish_result > 0) {
    /* The kernel made a child: it ran the stub as described above. */
    snprintf(detail, sizeof detail,
              "calls=%d block=%d on-slot-stack=%d mask-full=%d saved-sp=%d",
              clear_child_calls, clear_child_block_ok, clear_child_on_stack,
              clear_child_mask_full, clear_slot.saved_sp != 0);
    report("clone3-clear-child",
            clear_child_calls == 1 && clear_child_block_ok &&
                clear_child_on_stack && clear_child_mask_full &&
                clear_slot.saved_sp != 0,
            detail);
  } else {
    printf("case=clone3-clear-child ok=1 no-child\n");
  }
#endif

  return all_ok ? 0 : 1;
}
