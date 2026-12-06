/* The macOS shim's private heap: every allocation the shim makes for itself.
 *
 * WHY THE SHIM NEEDS ITS OWN HEAP. The shim records observations from inside
 * hooks, i.e. inside whatever the host was doing when it made the observed
 * call, and allocating from the host's allocator there is not safe. On macOS
 * that allocator is libmalloc, whose zones are guarded by non-recursive
 * locks:
 *
 *   - A signal handler may make a hooked call (write, open, stat, rename and
 *     the other async-signal-safe functions) while the thread it interrupted
 *     is inside malloc, holding a zone lock. If recording that call allocated
 *     from libmalloc, the handler would take the same lock again on the same
 *     thread. libmalloc stops the process when it detects that (measured on
 *     macOS 26.5.1: a thread that took every zone lock with
 *     `_malloc_fork_prepare` and then allocated was killed, exit 137) and
 *     waits forever when it does not.
 *     tests/macos/test_io_mon_macos_signal_reentry drives such a handler on the
 *     main thread, a fresh pthread and a dispatch worker.
 *   - The same holds for a hooked call the host makes from inside its own
 *     allocator's critical section, as Chromium's PartitionAlloc and rustc's
 *     allocator do on Linux.
 *
 * So the shim allocates from this heap, which uses no libmalloc function and
 * no lock libmalloc or the host can hold. The allocator is shared with the
 * Linux shim (private_heap_core.h); this file supplies its mappings, its
 * clock and its yield, and the entry points the shim's allocations reach.
 *
 * HOW CALLS GET HERE. macos_interpose.nim.cfg compiles every C file of the
 * shim with malloc, calloc, realloc and free defined as the
 * io_mon_macos_ph_* names below, so the shim's own references (Nim's
 * `-d:useMalloc` runtime, the writer's buffers, the exec-environment copies)
 * call this heap. ld64 has no `--wrap`, so the rename is made by the
 * preprocessor; it does not change the host's allocator, and nothing outside
 * the shim's image can call these hidden names.
 *
 * OWNERSHIP. Memory from this heap never leaves the shim, and the shim never
 * frees memory it did not allocate here: every hook hands the host libc's own
 * results untouched, and the shim's libc calls that could return allocated
 * memory are made with caller-supplied buffers (realpath with a buffer,
 * getcwd with a buffer). A pointer this heap did not hand out stops the
 * process (`__builtin_trap`) rather than corrupt it.
 *
 * MAPPINGS. The shim interposes mmap and munmap, so the heap maps and unmaps
 * through the BSD system calls directly (`svc #0x80`), as the shim's own mmap
 * forwarder does, and never reaches its own hooks.
 */
/* Every C file of the shim is compiled with malloc & co. renamed to the
 * entry points below (macos_interpose.nim.cfg). This file defines those
 * entry points, so the system headers must declare the real names here. */
#undef malloc
#undef calloc
#undef realloc
#undef free

#include <errno.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#if !(defined(__arm64__) || defined(__aarch64__))
#error "The macOS shim is built for arm64 only"
#endif

/* The shim's raw BSD mmap (macos_interpose_runtime.nim). */
extern void *repro_macos_real_mmap_syscall(void *addr, size_t len, int prot,
                                           int flags, int fd,
                                           long long offset);

static void *ph_map(size_t bytes) {
  int saved = errno; /* a failed refill is not the host's error */
  void *p = repro_macos_real_mmap_syscall(NULL, bytes, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANON, -1, 0);
  errno = saved;
  return p == MAP_FAILED ? NULL : p;
}

static void ph_unmap(void *p, size_t bytes) {
  register long x0 __asm__("x0") = (long)p;
  register long x1 __asm__("x1") = (long)bytes;
  register long x16 __asm__("x16") = SYS_munmap;
  __asm__ volatile("svc #0x80\n"
                   : "+r"(x0)
                   : "r"(x1), "r"(x16)
                   : "cc", "memory");
}

/* mach_absolute_time reads the commpage: no system call, nothing hooked.
 * The timebase is fixed for the life of the process; it is read in the
 * constructor below, and a clock read before that returns 0, which the lock
 * loop treats as "no clock" and bounds by yields instead. */
static mach_timebase_info_data_t ph_timebase;

static int64_t ph_now_ns(void) {
  if (ph_timebase.denom == 0) return 0;
  return (int64_t)(mach_absolute_time() * ph_timebase.numer /
                   ph_timebase.denom);
}

static void ph_yield(void) { (void)sched_yield(); }

#define PH_ENTRY_MALLOC io_mon_macos_ph_malloc
#define PH_ENTRY_CALLOC io_mon_macos_ph_calloc
#define PH_ENTRY_REALLOC io_mon_macos_ph_realloc
#define PH_ENTRY_FREE io_mon_macos_ph_free
#define PH_EXPORT_MALLOC_ENTRY repro_macos_private_heap_malloc_entry
#define PH_EXPORT_SELFTEST repro_macos_private_heap_selftest
/* No raw fork on macOS: every fork the shim forwards runs libsystem's fork
 * body and so the atfork handlers. The selftest reclaims as a fork child
 * would. */
#define PH_RECLAIM_ORPHANS_FOR_TEST() ph_reclaim_orphaned_locks()

#include "private_heap_core.h"

__attribute__((constructor(101)))
static void repro_macos_private_heap_init(void) {
  (void)mach_timebase_info(&ph_timebase);
  pthread_atfork(ph_atfork_prepare, ph_atfork_parent, ph_atfork_child);
}
