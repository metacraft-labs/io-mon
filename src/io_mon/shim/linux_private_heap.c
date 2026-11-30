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
 * HOW CALLS GET HERE. GNU ld --wrap=malloc,calloc,realloc,free
 * (linux_preload.nim) redirects THIS DSO's own references to the __wrap_*
 * functions below; it does not change the host's allocator.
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

#define PH_ENTRY_MALLOC __wrap_malloc
#define PH_ENTRY_CALLOC __wrap_calloc
#define PH_ENTRY_REALLOC __wrap_realloc
#define PH_ENTRY_FREE __wrap_free
#define PH_EXPORT_MALLOC_ENTRY repro_linux_private_heap_malloc_entry
#define PH_EXPORT_SELFTEST repro_linux_private_heap_selftest
#define PH_RECLAIM_ORPHANS_FOR_TEST() \
  repro_linux_private_heap_after_raw_fork_child()
__attribute__((visibility("hidden")))
void repro_linux_private_heap_after_raw_fork_child(void);

#include "private_heap_core.h"

/* For the shim's raw fork/clone observers (linux_preload_runtime.nim): in a
 * child created without CLONE_VM by a raw system call, no atfork handler
 * ran. The calling thread is in a hook, not in this allocator, so every held
 * lock is orphaned. Must not be called for CLONE_VM children, which share
 * the parent's live locks. */
__attribute__((visibility("hidden")))
void repro_linux_private_heap_after_raw_fork_child(void) {
  ph_reclaim_orphaned_locks();
}

__attribute__((constructor(101)))
static void repro_linux_private_heap_init(void) {
  pthread_atfork(ph_atfork_prepare, ph_atfork_parent, ph_atfork_child);
}
