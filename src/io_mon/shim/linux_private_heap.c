/* The shim's private heap: every allocation the shim makes for itself.
 *
 * WHY THE SHIM NEEDS ITS OWN HEAP. The shim records observations from inside
 * hooks, i.e. inside whatever the host was doing when it made the observed
 * call, and allocating from the host's allocator there is not safe:
 *
 *   - Hosts make hooked calls while holding their allocator's lock. rustc's
 *     allocator calls clock_gettime under its lock; Chromium's PartitionAlloc
 *     calls syscall(SYS_mprotect) under its lock. If recording that call
 *     allocates from the host's allocator, the host waits on a lock its own
 *     caller holds, forever (Chromium 143 headless hung under the shim;
 *     tests/linux/test_io_mon_shim_host_allocator_isolation).
 *
 *   - Hosts own the program break. A host with its own sbrk-based allocator
 *     — bash 5.2 built with its bundled malloc (lib/malloc/malloc.c), as the
 *     nixpkgs stdenv bash that runs every gcc-wrapper is — grows the heap
 *     with sbrk(n) and, when it frees the block at the top of what IT last
 *     allocated, gives memory back with sbrk(-n) (`lesscore`). It assumes
 *     nobody else moved the break in between. The previous version of this
 *     file allocated from glibc's main arena, which ALSO grows with sbrk
 *     (`__default_morecore`): glibc's region ended up above bash's, bash's
 *     sbrk(-n) cut into it, and both allocators then handed out the same
 *     memory. `gcc --version` through such a wrapper died with SIGSEGV in
 *     bash's internal_malloc (measured on x86_64 NixOS, glibc 2.35 and 2.37
 *     wrappers, with gdb tracing every sbrk caller; making glibc avoid the
 *     break with GLIBC_TUNABLES=glibc.malloc.mmap_threshold=0 made the crash
 *     disappear). Regression test:
 *     tests/linux/test_io_mon_shim_host_allocator_isolation.
 *
 * So the shim's heap must use neither the host's allocator nor glibc's, and
 * must never touch the program break. The allocator, which this file shares
 * with the macOS shim, is in private_heap_core.h; this file supplies its
 * mappings and clock as raw system calls (this DSO interposes mmap/munmap,
 * and those interpositions record), and the raw-clone reclaim below.
 *
 * HOW CALLS GET HERE. The entry points below are also this image's own hidden
 * definitions of the symbols malloc, calloc, realloc and free. A linker takes
 * a definition in an object file over one in a shared library, so every
 * reference in the image binds to them: the shim's C, Nim's `-d:useMalloc`
 * runtime, calls the compiler makes up, and any archive linked in (libgcc,
 * compiler-rt). Hidden symbols never reach the dynamic symbol table, so the
 * host and every other library keep their own allocator. No linker option is
 * involved: GNU ld's `--wrap` did the same, and `zig cc` refuses it.
 * macos_interpose.nim.cfg renames the four with -D instead, which reaches
 * only what is compiled with the flag, and every identifier spelled that way.
 * tests/linux/test_io_mon_shim_needs_only_the_c_runtime checks the linked
 * image.
 *
 * OWNERSHIP. Memory from this heap never leaves the shim, and the shim never
 * frees memory it did not allocate here. In particular every hook hands the
 * host libc's own results untouched (scandir's namelist, realpath's buffer,
 * fdopendir's DIR*, getenv's string), and the exec hooks do not replace the
 * host's `environ` (see ct_linux_preload_dispatch_execvp). Nim useMalloc
 * cells, linux_pod_tables copies, raw-syscall snapshots, the dlopen-resolver
 * scratch and the exec environments passed to execve are all allocated and
 * freed within the shim. Keep that invariant when adding foreign APIs.
 */
#define _GNU_SOURCE
#include <features.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#ifndef __GLIBC__
#error "The private heap is only built for glibc shims"
#endif

/* The shim's portable raw-syscall wrapper (linux_preload.nim). */
extern long repro_linux_raw_syscall6(long nr, long a1, long a2, long a3,
                                      long a4, long a5, long a6);


/* 32-bit ARM (and other ILP32 ABIs) have no SYS_mmap, only SYS_mmap2, whose
 * last argument is the offset in 4096-byte units. Every mapping here is
 * anonymous at offset 0, so the two calls are the same request. */
#if defined(SYS_mmap)
#define PH_SYS_MMAP SYS_mmap
#else
#define PH_SYS_MMAP SYS_mmap2
#endif

static void *ph_map(size_t bytes) {
  long p = repro_linux_raw_syscall6(PH_SYS_MMAP, 0, (long)bytes,
                                    PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p < 0 && p > -4096) return NULL; /* -errno */
  return (void *)p;
}

static void ph_unmap(void *p, size_t bytes) {
  (void)repro_linux_raw_syscall6(SYS_munmap, (long)p, (long)bytes, 0, 0, 0, 0);
}

static int64_t ph_now_ns(void) {
  struct timespec ts;
  if (repro_linux_raw_syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts,
                                0, 0, 0, 0) != 0)
    return 0;
  return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void ph_yield(void) {
  (void)repro_linux_raw_syscall6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
}

#define PH_ENTRY_MALLOC io_mon_linux_ph_malloc
#define PH_ENTRY_CALLOC io_mon_linux_ph_calloc
#define PH_ENTRY_REALLOC io_mon_linux_ph_realloc
#define PH_ENTRY_FREE io_mon_linux_ph_free
#define PH_EXPORT_MALLOC_ENTRY repro_linux_private_heap_malloc_entry
#define PH_EXPORT_SELFTEST repro_linux_private_heap_selftest
#define PH_RECLAIM_ORPHANS_FOR_TEST() \
  repro_linux_private_heap_after_raw_fork_child()
__attribute__((visibility("hidden")))
void repro_linux_private_heap_after_raw_fork_child(void);

#include "private_heap_core.h"

/* The four symbols the shim's references carry, as hidden aliases of the
 * entry points. The entry points keep names of their own because a compiler
 * treats a function called `malloc` as its builtin: it may delete the
 * selftest's allocations or turn the allocator's own code into a call to
 * itself. LLVM goes by the assembler name, so an `__asm__("malloc")` on the
 * entry point is not enough (the selftest then failed in optimised Clang and
 * zig builds). */
#define PH_SYMBOL(entry, symbol, target)                             \
  extern __typeof__(entry) entry##_symbol __asm__(symbol)            \
      __attribute__((alias(target), visibility("hidden")))
PH_SYMBOL(io_mon_linux_ph_malloc, "malloc", "io_mon_linux_ph_malloc");
PH_SYMBOL(io_mon_linux_ph_calloc, "calloc", "io_mon_linux_ph_calloc");
PH_SYMBOL(io_mon_linux_ph_realloc, "realloc", "io_mon_linux_ph_realloc");
PH_SYMBOL(io_mon_linux_ph_free, "free", "io_mon_linux_ph_free");

/* For the shim's raw fork/clone observers (linux_preload_runtime.nim): in a
 * child created without CLONE_VM by a raw system call, no atfork handler
 * ran. The calling thread is in a hook, not in this allocator, so every held
 * lock is orphaned. Must not be called for CLONE_VM children, which share
 * the parent's live locks. */
__attribute__((visibility("hidden")))
void repro_linux_private_heap_after_raw_fork_child(void) {
  ph_reclaim_orphaned_locks();
}

/* Called by the shim's own initialisation, which may have to wait for other
 * libraries before it calls libc (linux_preload.nim, "WAITING FOR THE OTHER
 * LIBRARIES"). */
__attribute__((visibility("hidden")))
void repro_linux_private_heap_register_fork_handlers(void) {
  static int registered = 0;
  if (registered) return;
  registered = 1;
  pthread_atfork(ph_atfork_prepare, ph_atfork_parent, ph_atfork_child);
}

/* A program that links this heap without the shim registers them itself. */
extern void repro_linux_monitor_shim_image_marker(void) __attribute__((weak));
__attribute__((constructor(101)))
static void repro_linux_private_heap_init(void) {
  if (repro_linux_monitor_shim_image_marker == NULL)
    repro_linux_private_heap_register_fork_handlers();
}
