when not defined(linux):
  {.error: "repro_monitor_shim/linux_preload is Linux-only".}

# 32-bit x86 is not a target of the Linux shim (the targets are x86-64,
# AArch64 and 32-bit ARM; docs/contributors/architecture.md, "Supported CPUs").
# Nothing builds, tests or ships an i386 shim, and nothing needs one: a 32-bit
# x86 program started by a monitored x86-64 process is an image the 64-bit
# shim cannot enter, which the monitor reports as event-loss
# ("uninjectable image"), so its step is re-run rather than cached. Refuse it
# here by name, as the first error, instead of on whichever undeclared
# per-architecture symbol (the syscall table below) the compiler meets first.
when defined(linux) and defined(i386):
  {.error: "io-mon's Linux shim does not support 32-bit x86 (i386); its " &
    "Linux targets are x86-64, AArch64 and 32-bit ARM. See " &
    "docs/contributors/architecture.md, \"Supported CPUs\".".}

# The shim is loaded into processes whose threads it does not own, and Nim's
# default allocator owns one heap per thread: a cell freed on a thread other
# than its allocator's is handed back through a pointer into the OWNING
# thread's TLS, which the loader discards when that thread exits. Measured as
# a 0xC0000005 in `addToSharedFreeList` on .NET's finalizer thread -- see
# scripts/build_shim.sh. Only the library build is held to this: a test that
# imports the module into a console binary runs on threads Nim created.
when appType == "lib" and not defined(useMalloc):
  {.error: "the io-mon shim must be built with -d:useMalloc; " &
    "scripts/build_shim.sh sets it, and says why".}

when defined(ioMonGlibcPrivateHeap):
  # The heap's object defines this image's own hidden malloc, calloc, realloc
  # and free; linking it is all it takes, whatever the linker.
  #
  # Object named after a hash of the C sources (the file and the allocator
  # core it includes), so a C-only edit always rebuilds it (a plain
  # `{.compile.}` trusts the object's newer mtime; see io_mon/macos_tree_guard
  # for the failure).
  import std/hashes
  const PrivateHeapCHash = $cast[uint](hash(staticRead("linux_private_heap.c") &
    staticRead("private_heap_core.h")))
  {.compile: ("linux_private_heap.c",
              "linux_private_heap_" & PrivateHeapCHash & ".o").}

# The `syscall` interposer's assembly front (a child that shares the
# caller's stack runs no C): see ../hooks/linux_syscall_front.h. Its object
# is named after a hash of the file and that header, as above.
import std/hashes as syscallFrontHashes
const SyscallInterposerFrontCHash = $cast[uint](syscallFrontHashes.hash(
  staticRead("linux_syscall_interposer_front.c") &
  staticRead("../hooks/linux_syscall_front.h")))
{.compile: ("linux_syscall_interposer_front.c",
            "linux_syscall_interposer_front_" & SyscallInterposerFrontCHash &
            ".o").}

# The per-monitor reaper: a second entry point of this file, which the host
# runs directly (linux_preload.nim.cfg sets the entry; see
# ../hooks/linux_reaper.c). It runs no code in a monitored process.
const ReaperCHash = $cast[uint](syscallFrontHashes.hash(
  staticRead("../hooks/linux_reaper.c")))
{.compile: ("../hooks/linux_reaper.c", "linux_reaper_" & ReaperCHash & ".o").}

import std/[locks, os, strutils]
from io_mon/paths import anchoredRelativePath, extendedPath,
  startsWithParentRef

import io_mon/types
import io_mon/fault_deaths
import io_mon/linker_flag_probe
import io_mon/tree_ledger
import io_mon/posix_connect
import io_mon/writer
import io_mon/blessed_daemon
import io_mon/shm/blessed_pin_words
from std/options import isSome, get
from std/posix import Stat, lstat, S_ISSOCK, getuid, realpath
import io_mon/hooks/linux_preload_runtime
import io_mon/inline_site_table
import io_mon/monitor_settings
import io_mon/shim/linux_pod_tables
import stackable_hooks/platform/linux_raw_syscalls

# Raw syscall numbers used by the classifier, the vDSO replacements and the
# raw-syscall helpers. They are PER ARCHITECTURE: x86_64 has its own table
# and arm64 uses the asm-generic one, which also drops the legacy
# open/stat/lstat/access/readlink/time calls entirely. (Before, the x86_64
# numbers were used everywhere, so on arm64 e.g. nr 2 — io_submit — was
# classified as open(2) and `getcwd` was issued as nr 79, which is fstatat
# there.) A Nim `case` needs compile-time constants, so the numbers are
# spelled out here, and the `_Static_assert`s emitted below compare every
# one with `SYS_*` from <sys/syscall.h> when the shim's C is compiled: the
# table cannot drift from the kernel headers of the architecture being
# built. A syscall the architecture lacks gets a distinct negative sentinel
# no kernel number can equal.
when defined(amd64):
  const
    LinuxSysRead                  = 0.clong
    LinuxSysWrite                 = 1.clong
    LinuxSysPwrite64              = 18.clong
    LinuxSysWritev                = 20.clong
    LinuxSysPwritev               = 296.clong
    LinuxSysOpen                  = 2.clong
    LinuxSysClose                 = 3.clong
    LinuxSysStat                  = 4.clong
    LinuxSysLstat                 = 6.clong
    LinuxSysMmap                  = 9.clong
    LinuxSysMprotect              = 10.clong
    LinuxSysMunmap                = 11.clong
    LinuxSysAccess                = 21.clong
    LinuxSysGetpid                = 39.clong
    LinuxSysSendfile              = 40.clong
    LinuxSysGetcwd                = 79.clong
    LinuxSysReadlink              = 89.clong
    LinuxSysGettimeofday          = 96.clong
    LinuxSysCapget                = 125.clong
    LinuxSysCapset                = 126.clong
    LinuxSysRtSigaction           = 13.clong
    LinuxSysRtSigprocmask         = 14.clong
    LinuxSysGettid                = 186.clong
    LinuxSysTime                  = 201.clong
    LinuxSysFutex                 = 202.clong
    LinuxSysGetdents64            = 217.clong
    LinuxSysClockGettime          = 228.clong
    LinuxSysClockGetres           = 229.clong
    LinuxSysOpenat                = 257.clong
    LinuxSysNewfstatat            = 262.clong
    LinuxSysReadlinkat            = 267.clong
    LinuxSysFaccessat             = 269.clong
    LinuxSysSplice                = 275.clong
    LinuxSysEventfd2              = 290.clong
    LinuxSysGetcpu                = 309.clong
    LinuxSysRenameat2             = 316.clong
    LinuxSysGetrandom             = 318.clong
    LinuxSysMemfdCreate           = 319.clong
    LinuxSysCopyFileRange         = 326.clong
    LinuxSysPkeyMprotect          = 329.clong
    LinuxSysPkeyAlloc             = 330.clong
    LinuxSysPkeyFree              = 331.clong
    LinuxSysStatx                 = 332.clong
    LinuxSysIoUringSetup          = 425.clong
    LinuxSysIoUringEnter          = 426.clong
    LinuxSysIoUringRegister       = 427.clong
    LinuxSysOpenat2               = 437.clong
    LinuxSysLandlockCreateRuleset = 444.clong
    LinuxSysLandlockAddRule       = 445.clong
    LinuxSysLandlockRestrictSelf  = 446.clong
    LinuxSysTruncate              = 76.clong
    LinuxSysMkdir                 = 83.clong
    LinuxSysRmdir                 = 84.clong
    LinuxSysCreat                 = 85.clong
    LinuxSysUnlink                = 87.clong
    LinuxSysSymlink               = 88.clong
    LinuxSysMkdirat               = 258.clong
    LinuxSysUnlinkat              = 263.clong
    LinuxSysSymlinkat             = 266.clong
    LinuxSysClone                 = 56.clong
    LinuxSysFork                  = 57.clong
    LinuxSysVfork                 = 58.clong
    LinuxSysClone3                = 435.clong
    # The 32-bit `*64` stat/mmap calls are armhf-only compat syscalls; x86-64
    # has only the native forms, so these are negative sentinels here.
    LinuxSysStat64                = -2001.clong  # no SYS_stat64 on this architecture
    LinuxSysLstat64               = -2002.clong  # no SYS_lstat64 on this architecture
    LinuxSysFstat64               = -2003.clong  # no SYS_fstat64 on this architecture
    LinuxSysFstatat64             = -2004.clong  # no SYS_fstatat64 on this architecture
    LinuxSysMmap2                 = -2005.clong  # no SYS_mmap2 on this architecture
elif defined(arm64):
  const
    LinuxSysRead                  = 63.clong
    LinuxSysWrite                 = 64.clong
    LinuxSysPwrite64              = 68.clong
    LinuxSysWritev                = 66.clong
    LinuxSysPwritev               = 70.clong
    LinuxSysOpen                  = -1001.clong  # no SYS_open on this architecture
    LinuxSysClose                 = 57.clong
    LinuxSysStat                  = -1002.clong  # no SYS_stat on this architecture
    LinuxSysLstat                 = -1003.clong  # no SYS_lstat on this architecture
    LinuxSysMmap                  = 222.clong
    LinuxSysMprotect              = 226.clong
    LinuxSysMunmap                = 215.clong
    LinuxSysAccess                = -1004.clong  # no SYS_access on this architecture
    LinuxSysGetpid                = 172.clong
    LinuxSysSendfile              = 71.clong
    LinuxSysGetcwd                = 17.clong
    LinuxSysReadlink              = -1005.clong  # no SYS_readlink on this architecture
    LinuxSysGettimeofday          = 169.clong
    LinuxSysCapget                = 90.clong
    LinuxSysCapset                = 91.clong
    LinuxSysRtSigaction           = 134.clong
    LinuxSysRtSigprocmask         = 135.clong
    LinuxSysGettid                = 178.clong
    LinuxSysTime                  = -1006.clong  # no SYS_time on this architecture
    LinuxSysFutex                 = 98.clong
    LinuxSysGetdents64            = 61.clong
    LinuxSysClockGettime          = 113.clong
    LinuxSysClockGetres           = 114.clong
    LinuxSysOpenat                = 56.clong
    LinuxSysNewfstatat            = 79.clong
    LinuxSysReadlinkat            = 78.clong
    LinuxSysFaccessat             = 48.clong
    LinuxSysSplice                = 76.clong
    LinuxSysEventfd2              = 19.clong
    LinuxSysGetcpu                = 168.clong
    LinuxSysRenameat2             = 276.clong
    LinuxSysGetrandom             = 278.clong
    LinuxSysMemfdCreate           = 279.clong
    LinuxSysCopyFileRange         = 285.clong
    LinuxSysPkeyMprotect          = 288.clong
    LinuxSysPkeyAlloc             = 289.clong
    LinuxSysPkeyFree              = 290.clong
    LinuxSysStatx                 = 291.clong
    LinuxSysIoUringSetup          = 425.clong
    LinuxSysIoUringEnter          = 426.clong
    LinuxSysIoUringRegister       = 427.clong
    LinuxSysOpenat2               = 437.clong
    LinuxSysLandlockCreateRuleset = 444.clong
    LinuxSysLandlockAddRule       = 445.clong
    LinuxSysLandlockRestrictSelf  = 446.clong
    LinuxSysTruncate              = 45.clong
    LinuxSysMkdir                 = -1007.clong  # no SYS_mkdir on this architecture
    LinuxSysRmdir                 = -1008.clong  # no SYS_rmdir on this architecture
    LinuxSysCreat                 = -1009.clong  # no SYS_creat on this architecture
    LinuxSysUnlink                = -1010.clong  # no SYS_unlink on this architecture
    LinuxSysSymlink               = -1011.clong  # no SYS_symlink on this architecture
    LinuxSysMkdirat               = 34.clong
    LinuxSysUnlinkat              = 35.clong
    LinuxSysSymlinkat             = 36.clong
    LinuxSysClone                 = 220.clong
    LinuxSysFork                  = -1012.clong  # no SYS_fork on this architecture
    LinuxSysVfork                 = -1013.clong  # no SYS_vfork on this architecture
    LinuxSysClone3                = 435.clong
    # asm-generic (arm64) has only the native stat/mmap forms; the 32-bit
    # `*64` compat calls do not exist, so these are negative sentinels.
    LinuxSysStat64                = -2001.clong  # no SYS_stat64 on this architecture
    LinuxSysLstat64               = -2002.clong  # no SYS_lstat64 on this architecture
    LinuxSysFstat64               = -2003.clong  # no SYS_fstat64 on this architecture
    LinuxSysFstatat64             = -2004.clong  # no SYS_fstatat64 on this architecture
    LinuxSysMmap2                 = -2005.clong  # no SYS_mmap2 on this architecture
elif defined(arm):
  # 32-bit ARM, EABI (armhf / armel). The legacy calls exist here, but
  # `mmap` (only `mmap2`), `time` and `newfstatat` (only `fstatat64`) do not.
  # Generated from <sys/syscall.h> on Raspberry Pi OS 13 (armhf) and checked
  # by the `_Static_assert`s below on every build.
  const
    LinuxSysRead                  = 3.clong
    LinuxSysWrite                 = 4.clong
    LinuxSysPwrite64              = 181.clong
    LinuxSysWritev                = 146.clong
    LinuxSysPwritev               = 362.clong
    LinuxSysOpen                  = 5.clong
    LinuxSysClose                 = 6.clong
    LinuxSysStat                  = 106.clong
    LinuxSysLstat                 = 107.clong
    LinuxSysMmap                  = -1001.clong  # no SYS_mmap on this architecture
    LinuxSysMprotect              = 125.clong
    LinuxSysMunmap                = 91.clong
    LinuxSysAccess                = 33.clong
    LinuxSysGetpid                = 20.clong
    LinuxSysSendfile              = 187.clong
    LinuxSysGetcwd                = 183.clong
    LinuxSysReadlink              = 85.clong
    LinuxSysGettimeofday          = 78.clong
    LinuxSysCapget                = 184.clong
    LinuxSysCapset                = 185.clong
    LinuxSysRtSigaction           = 174.clong
    LinuxSysRtSigprocmask         = 175.clong
    LinuxSysGettid                = 224.clong
    LinuxSysTime                  = -1002.clong  # no SYS_time on this architecture
    LinuxSysFutex                 = 240.clong
    LinuxSysGetdents64            = 217.clong
    LinuxSysClockGettime          = 263.clong
    LinuxSysClockGetres           = 264.clong
    LinuxSysOpenat                = 322.clong
    LinuxSysNewfstatat            = -1003.clong  # no SYS_newfstatat on this architecture
    LinuxSysReadlinkat            = 332.clong
    LinuxSysFaccessat             = 334.clong
    LinuxSysSplice                = 340.clong
    LinuxSysEventfd2              = 356.clong
    LinuxSysGetcpu                = 345.clong
    LinuxSysRenameat2             = 382.clong
    LinuxSysGetrandom             = 384.clong
    LinuxSysMemfdCreate           = 385.clong
    LinuxSysCopyFileRange         = 391.clong
    LinuxSysPkeyMprotect          = 394.clong
    LinuxSysPkeyAlloc             = 395.clong
    LinuxSysPkeyFree              = 396.clong
    LinuxSysStatx                 = 397.clong
    LinuxSysIoUringSetup          = 425.clong
    LinuxSysIoUringEnter          = 426.clong
    LinuxSysIoUringRegister       = 427.clong
    LinuxSysOpenat2               = 437.clong
    LinuxSysLandlockCreateRuleset = 444.clong
    LinuxSysLandlockAddRule       = 445.clong
    LinuxSysLandlockRestrictSelf  = 446.clong
    LinuxSysTruncate              = 92.clong
    LinuxSysMkdir                 = 39.clong
    LinuxSysRmdir                 = 40.clong
    LinuxSysCreat                 = 8.clong
    LinuxSysUnlink                = 10.clong
    LinuxSysSymlink               = 83.clong
    LinuxSysMkdirat               = 323.clong
    LinuxSysUnlinkat              = 328.clong
    LinuxSysSymlinkat             = 331.clong
    LinuxSysClone                 = 120.clong
    LinuxSysFork                  = 2.clong
    LinuxSysVfork                 = 190.clong
    LinuxSysClone3                = 435.clong
    # 32-bit ARM EABI has no SYS_stat/lstat (native 64-bit-offset variants),
    # only the `*64` forms, and uses SYS_mmap2 rather than SYS_mmap. Their raw
    # numbers from arch/arm/tools/syscall.tbl, checked by the `_Static_assert`s.
    LinuxSysStat64                = 195.clong
    LinuxSysLstat64               = 196.clong
    LinuxSysFstat64               = 197.clong
    LinuxSysFstatat64             = 327.clong
    LinuxSysMmap2                 = 192.clong
else:
  {.error: "io-mon's Linux shim needs this architecture's syscall numbers".}

{.emit: ["""
#include <sys/syscall.h>
_Static_assert(""", LinuxSysRenameat2, """ == SYS_renameat2, "LinuxSysRenameat2 != SYS_renameat2");
#ifdef SYS_clone
_Static_assert(""", LinuxSysClone, """ == SYS_clone, "LinuxSysClone != SYS_clone");
#else
_Static_assert(""", LinuxSysClone, """ < 0, "LinuxSysClone: SYS_clone is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_fork
_Static_assert(""", LinuxSysFork, """ == SYS_fork, "LinuxSysFork != SYS_fork");
#else
_Static_assert(""", LinuxSysFork, """ < 0, "LinuxSysFork: SYS_fork is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_vfork
_Static_assert(""", LinuxSysVfork, """ == SYS_vfork, "LinuxSysVfork != SYS_vfork");
#else
_Static_assert(""", LinuxSysVfork, """ < 0, "LinuxSysVfork: SYS_vfork is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_clone3
_Static_assert(""", LinuxSysClone3, """ == SYS_clone3, "LinuxSysClone3 != SYS_clone3");
#else
_Static_assert(""", LinuxSysClone3, """ < 0, "LinuxSysClone3: SYS_clone3 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_truncate
_Static_assert(""", LinuxSysTruncate, """ == SYS_truncate, "LinuxSysTruncate != SYS_truncate");
#else
_Static_assert(""", LinuxSysTruncate, """ < 0, "LinuxSysTruncate: SYS_truncate is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_mkdir
_Static_assert(""", LinuxSysMkdir, """ == SYS_mkdir, "LinuxSysMkdir != SYS_mkdir");
#else
_Static_assert(""", LinuxSysMkdir, """ < 0, "LinuxSysMkdir: SYS_mkdir is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_rmdir
_Static_assert(""", LinuxSysRmdir, """ == SYS_rmdir, "LinuxSysRmdir != SYS_rmdir");
#else
_Static_assert(""", LinuxSysRmdir, """ < 0, "LinuxSysRmdir: SYS_rmdir is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_creat
_Static_assert(""", LinuxSysCreat, """ == SYS_creat, "LinuxSysCreat != SYS_creat");
#else
_Static_assert(""", LinuxSysCreat, """ < 0, "LinuxSysCreat: SYS_creat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_unlink
_Static_assert(""", LinuxSysUnlink, """ == SYS_unlink, "LinuxSysUnlink != SYS_unlink");
#else
_Static_assert(""", LinuxSysUnlink, """ < 0, "LinuxSysUnlink: SYS_unlink is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_symlink
_Static_assert(""", LinuxSysSymlink, """ == SYS_symlink, "LinuxSysSymlink != SYS_symlink");
#else
_Static_assert(""", LinuxSysSymlink, """ < 0, "LinuxSysSymlink: SYS_symlink is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_mkdirat
_Static_assert(""", LinuxSysMkdirat, """ == SYS_mkdirat, "LinuxSysMkdirat != SYS_mkdirat");
#else
_Static_assert(""", LinuxSysMkdirat, """ < 0, "LinuxSysMkdirat: SYS_mkdirat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_unlinkat
_Static_assert(""", LinuxSysUnlinkat, """ == SYS_unlinkat, "LinuxSysUnlinkat != SYS_unlinkat");
#else
_Static_assert(""", LinuxSysUnlinkat, """ < 0, "LinuxSysUnlinkat: SYS_unlinkat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_symlinkat
_Static_assert(""", LinuxSysSymlinkat, """ == SYS_symlinkat, "LinuxSysSymlinkat != SYS_symlinkat");
#else
_Static_assert(""", LinuxSysSymlinkat, """ < 0, "LinuxSysSymlinkat: SYS_symlinkat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_read
_Static_assert(""", LinuxSysRead, """ == SYS_read, "LinuxSysRead != SYS_read");
#else
_Static_assert(""", LinuxSysRead, """ < 0, "LinuxSysRead: SYS_read is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_open
_Static_assert(""", LinuxSysOpen, """ == SYS_open, "LinuxSysOpen != SYS_open");
#else
_Static_assert(""", LinuxSysOpen, """ < 0, "LinuxSysOpen: SYS_open is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_close
_Static_assert(""", LinuxSysClose, """ == SYS_close, "LinuxSysClose != SYS_close");
#else
_Static_assert(""", LinuxSysClose, """ < 0, "LinuxSysClose: SYS_close is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_stat
_Static_assert(""", LinuxSysStat, """ == SYS_stat, "LinuxSysStat != SYS_stat");
#else
_Static_assert(""", LinuxSysStat, """ < 0, "LinuxSysStat: SYS_stat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_lstat
_Static_assert(""", LinuxSysLstat, """ == SYS_lstat, "LinuxSysLstat != SYS_lstat");
#else
_Static_assert(""", LinuxSysLstat, """ < 0, "LinuxSysLstat: SYS_lstat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_mmap
_Static_assert(""", LinuxSysMmap, """ == SYS_mmap, "LinuxSysMmap != SYS_mmap");
#else
_Static_assert(""", LinuxSysMmap, """ < 0, "LinuxSysMmap: SYS_mmap is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_mprotect
_Static_assert(""", LinuxSysMprotect, """ == SYS_mprotect, "LinuxSysMprotect != SYS_mprotect");
#else
_Static_assert(""", LinuxSysMprotect, """ < 0, "LinuxSysMprotect: SYS_mprotect is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_munmap
_Static_assert(""", LinuxSysMunmap, """ == SYS_munmap, "LinuxSysMunmap != SYS_munmap");
#else
_Static_assert(""", LinuxSysMunmap, """ < 0, "LinuxSysMunmap: SYS_munmap is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_access
_Static_assert(""", LinuxSysAccess, """ == SYS_access, "LinuxSysAccess != SYS_access");
#else
_Static_assert(""", LinuxSysAccess, """ < 0, "LinuxSysAccess: SYS_access is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_getpid
_Static_assert(""", LinuxSysGetpid, """ == SYS_getpid, "LinuxSysGetpid != SYS_getpid");
#else
_Static_assert(""", LinuxSysGetpid, """ < 0, "LinuxSysGetpid: SYS_getpid is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_write
_Static_assert(""", LinuxSysWrite, """ == SYS_write, "LinuxSysWrite != SYS_write");
#else
_Static_assert(""", LinuxSysWrite, """ < 0, "LinuxSysWrite: SYS_write is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_pwrite64
_Static_assert(""", LinuxSysPwrite64, """ == SYS_pwrite64, "LinuxSysPwrite64 != SYS_pwrite64");
#else
_Static_assert(""", LinuxSysPwrite64, """ < 0, "LinuxSysPwrite64: SYS_pwrite64 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_writev
_Static_assert(""", LinuxSysWritev, """ == SYS_writev, "LinuxSysWritev != SYS_writev");
#else
_Static_assert(""", LinuxSysWritev, """ < 0, "LinuxSysWritev: SYS_writev is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_pwritev
_Static_assert(""", LinuxSysPwritev, """ == SYS_pwritev, "LinuxSysPwritev != SYS_pwritev");
#else
_Static_assert(""", LinuxSysPwritev, """ < 0, "LinuxSysPwritev: SYS_pwritev is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_sendfile
_Static_assert(""", LinuxSysSendfile, """ == SYS_sendfile, "LinuxSysSendfile != SYS_sendfile");
#else
_Static_assert(""", LinuxSysSendfile, """ < 0, "LinuxSysSendfile: SYS_sendfile is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_getcwd
_Static_assert(""", LinuxSysGetcwd, """ == SYS_getcwd, "LinuxSysGetcwd != SYS_getcwd");
#else
_Static_assert(""", LinuxSysGetcwd, """ < 0, "LinuxSysGetcwd: SYS_getcwd is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_readlink
_Static_assert(""", LinuxSysReadlink, """ == SYS_readlink, "LinuxSysReadlink != SYS_readlink");
#else
_Static_assert(""", LinuxSysReadlink, """ < 0, "LinuxSysReadlink: SYS_readlink is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_gettimeofday
_Static_assert(""", LinuxSysGettimeofday, """ == SYS_gettimeofday, "LinuxSysGettimeofday != SYS_gettimeofday");
#else
_Static_assert(""", LinuxSysGettimeofday, """ < 0, "LinuxSysGettimeofday: SYS_gettimeofday is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_capget
_Static_assert(""", LinuxSysCapget, """ == SYS_capget, "LinuxSysCapget != SYS_capget");
#else
_Static_assert(""", LinuxSysCapget, """ < 0, "LinuxSysCapget: SYS_capget is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_capset
_Static_assert(""", LinuxSysCapset, """ == SYS_capset, "LinuxSysCapset != SYS_capset");
#else
_Static_assert(""", LinuxSysCapset, """ < 0, "LinuxSysCapset: SYS_capset is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_rt_sigaction
_Static_assert(""", LinuxSysRtSigaction, """ == SYS_rt_sigaction, "LinuxSysRtSigaction != SYS_rt_sigaction");
#else
_Static_assert(""", LinuxSysRtSigaction, """ < 0, "LinuxSysRtSigaction: SYS_rt_sigaction is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_rt_sigprocmask
_Static_assert(""", LinuxSysRtSigprocmask, """ == SYS_rt_sigprocmask, "LinuxSysRtSigprocmask != SYS_rt_sigprocmask");
#else
_Static_assert(""", LinuxSysRtSigprocmask, """ < 0, "LinuxSysRtSigprocmask: SYS_rt_sigprocmask is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_gettid
_Static_assert(""", LinuxSysGettid, """ == SYS_gettid, "LinuxSysGettid != SYS_gettid");
#else
_Static_assert(""", LinuxSysGettid, """ < 0, "LinuxSysGettid: SYS_gettid is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_time
_Static_assert(""", LinuxSysTime, """ == SYS_time, "LinuxSysTime != SYS_time");
#else
_Static_assert(""", LinuxSysTime, """ < 0, "LinuxSysTime: SYS_time is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_futex
_Static_assert(""", LinuxSysFutex, """ == SYS_futex, "LinuxSysFutex != SYS_futex");
#else
_Static_assert(""", LinuxSysFutex, """ < 0, "LinuxSysFutex: SYS_futex is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_getdents64
_Static_assert(""", LinuxSysGetdents64, """ == SYS_getdents64, "LinuxSysGetdents64 != SYS_getdents64");
#else
_Static_assert(""", LinuxSysGetdents64, """ < 0, "LinuxSysGetdents64: SYS_getdents64 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_clock_gettime
_Static_assert(""", LinuxSysClockGettime, """ == SYS_clock_gettime, "LinuxSysClockGettime != SYS_clock_gettime");
#else
_Static_assert(""", LinuxSysClockGettime, """ < 0, "LinuxSysClockGettime: SYS_clock_gettime is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_clock_getres
_Static_assert(""", LinuxSysClockGetres, """ == SYS_clock_getres, "LinuxSysClockGetres != SYS_clock_getres");
#else
_Static_assert(""", LinuxSysClockGetres, """ < 0, "LinuxSysClockGetres: SYS_clock_getres is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_openat
_Static_assert(""", LinuxSysOpenat, """ == SYS_openat, "LinuxSysOpenat != SYS_openat");
#else
_Static_assert(""", LinuxSysOpenat, """ < 0, "LinuxSysOpenat: SYS_openat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_newfstatat
_Static_assert(""", LinuxSysNewfstatat, """ == SYS_newfstatat, "LinuxSysNewfstatat != SYS_newfstatat");
#else
_Static_assert(""", LinuxSysNewfstatat, """ < 0, "LinuxSysNewfstatat: SYS_newfstatat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_readlinkat
_Static_assert(""", LinuxSysReadlinkat, """ == SYS_readlinkat, "LinuxSysReadlinkat != SYS_readlinkat");
#else
_Static_assert(""", LinuxSysReadlinkat, """ < 0, "LinuxSysReadlinkat: SYS_readlinkat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_faccessat
_Static_assert(""", LinuxSysFaccessat, """ == SYS_faccessat, "LinuxSysFaccessat != SYS_faccessat");
#else
_Static_assert(""", LinuxSysFaccessat, """ < 0, "LinuxSysFaccessat: SYS_faccessat is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_splice
_Static_assert(""", LinuxSysSplice, """ == SYS_splice, "LinuxSysSplice != SYS_splice");
#else
_Static_assert(""", LinuxSysSplice, """ < 0, "LinuxSysSplice: SYS_splice is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_eventfd2
_Static_assert(""", LinuxSysEventfd2, """ == SYS_eventfd2, "LinuxSysEventfd2 != SYS_eventfd2");
#else
_Static_assert(""", LinuxSysEventfd2, """ < 0, "LinuxSysEventfd2: SYS_eventfd2 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_getcpu
_Static_assert(""", LinuxSysGetcpu, """ == SYS_getcpu, "LinuxSysGetcpu != SYS_getcpu");
#else
_Static_assert(""", LinuxSysGetcpu, """ < 0, "LinuxSysGetcpu: SYS_getcpu is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_getrandom
_Static_assert(""", LinuxSysGetrandom, """ == SYS_getrandom, "LinuxSysGetrandom != SYS_getrandom");
#else
_Static_assert(""", LinuxSysGetrandom, """ < 0, "LinuxSysGetrandom: SYS_getrandom is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_memfd_create
_Static_assert(""", LinuxSysMemfdCreate, """ == SYS_memfd_create, "LinuxSysMemfdCreate != SYS_memfd_create");
#else
_Static_assert(""", LinuxSysMemfdCreate, """ < 0, "LinuxSysMemfdCreate: SYS_memfd_create is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_copy_file_range
_Static_assert(""", LinuxSysCopyFileRange, """ == SYS_copy_file_range, "LinuxSysCopyFileRange != SYS_copy_file_range");
#else
_Static_assert(""", LinuxSysCopyFileRange, """ < 0, "LinuxSysCopyFileRange: SYS_copy_file_range is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_pkey_mprotect
_Static_assert(""", LinuxSysPkeyMprotect, """ == SYS_pkey_mprotect, "LinuxSysPkeyMprotect != SYS_pkey_mprotect");
#else
_Static_assert(""", LinuxSysPkeyMprotect, """ < 0, "LinuxSysPkeyMprotect: SYS_pkey_mprotect is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_pkey_alloc
_Static_assert(""", LinuxSysPkeyAlloc, """ == SYS_pkey_alloc, "LinuxSysPkeyAlloc != SYS_pkey_alloc");
#else
_Static_assert(""", LinuxSysPkeyAlloc, """ < 0, "LinuxSysPkeyAlloc: SYS_pkey_alloc is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_pkey_free
_Static_assert(""", LinuxSysPkeyFree, """ == SYS_pkey_free, "LinuxSysPkeyFree != SYS_pkey_free");
#else
_Static_assert(""", LinuxSysPkeyFree, """ < 0, "LinuxSysPkeyFree: SYS_pkey_free is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_statx
_Static_assert(""", LinuxSysStatx, """ == SYS_statx, "LinuxSysStatx != SYS_statx");
#else
_Static_assert(""", LinuxSysStatx, """ < 0, "LinuxSysStatx: SYS_statx is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_io_uring_setup
_Static_assert(""", LinuxSysIoUringSetup, """ == SYS_io_uring_setup, "LinuxSysIoUringSetup != SYS_io_uring_setup");
#else
_Static_assert(""", LinuxSysIoUringSetup, """ < 0, "LinuxSysIoUringSetup: SYS_io_uring_setup is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_io_uring_enter
_Static_assert(""", LinuxSysIoUringEnter, """ == SYS_io_uring_enter, "LinuxSysIoUringEnter != SYS_io_uring_enter");
#else
_Static_assert(""", LinuxSysIoUringEnter, """ < 0, "LinuxSysIoUringEnter: SYS_io_uring_enter is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_io_uring_register
_Static_assert(""", LinuxSysIoUringRegister, """ == SYS_io_uring_register, "LinuxSysIoUringRegister != SYS_io_uring_register");
#else
_Static_assert(""", LinuxSysIoUringRegister, """ < 0, "LinuxSysIoUringRegister: SYS_io_uring_register is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_openat2
_Static_assert(""", LinuxSysOpenat2, """ == SYS_openat2, "LinuxSysOpenat2 != SYS_openat2");
#else
_Static_assert(""", LinuxSysOpenat2, """ < 0, "LinuxSysOpenat2: SYS_openat2 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_landlock_create_ruleset
_Static_assert(""", LinuxSysLandlockCreateRuleset, """ == SYS_landlock_create_ruleset, "LinuxSysLandlockCreateRuleset != SYS_landlock_create_ruleset");
#else
_Static_assert(""", LinuxSysLandlockCreateRuleset, """ < 0, "LinuxSysLandlockCreateRuleset: SYS_landlock_create_ruleset is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_landlock_add_rule
_Static_assert(""", LinuxSysLandlockAddRule, """ == SYS_landlock_add_rule, "LinuxSysLandlockAddRule != SYS_landlock_add_rule");
#else
_Static_assert(""", LinuxSysLandlockAddRule, """ < 0, "LinuxSysLandlockAddRule: SYS_landlock_add_rule is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_landlock_restrict_self
_Static_assert(""", LinuxSysLandlockRestrictSelf, """ == SYS_landlock_restrict_self, "LinuxSysLandlockRestrictSelf != SYS_landlock_restrict_self");
#else
_Static_assert(""", LinuxSysLandlockRestrictSelf, """ < 0, "LinuxSysLandlockRestrictSelf: SYS_landlock_restrict_self is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_stat64
_Static_assert(""", LinuxSysStat64, """ == SYS_stat64, "LinuxSysStat64 != SYS_stat64");
#else
_Static_assert(""", LinuxSysStat64, """ < 0, "LinuxSysStat64: SYS_stat64 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_lstat64
_Static_assert(""", LinuxSysLstat64, """ == SYS_lstat64, "LinuxSysLstat64 != SYS_lstat64");
#else
_Static_assert(""", LinuxSysLstat64, """ < 0, "LinuxSysLstat64: SYS_lstat64 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_fstat64
_Static_assert(""", LinuxSysFstat64, """ == SYS_fstat64, "LinuxSysFstat64 != SYS_fstat64");
#else
_Static_assert(""", LinuxSysFstat64, """ < 0, "LinuxSysFstat64: SYS_fstat64 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_fstatat64
_Static_assert(""", LinuxSysFstatat64, """ == SYS_fstatat64, "LinuxSysFstatat64 != SYS_fstatat64");
#else
_Static_assert(""", LinuxSysFstatat64, """ < 0, "LinuxSysFstatat64: SYS_fstatat64 is absent, so the Nim value must be a negative sentinel");
#endif
#ifdef SYS_mmap2
_Static_assert(""", LinuxSysMmap2, """ == SYS_mmap2, "LinuxSysMmap2 != SYS_mmap2");
#else
_Static_assert(""", LinuxSysMmap2, """ < 0, "LinuxSysMmap2: SYS_mmap2 is absent, so the Nim value must be a negative sentinel");
#endif
"""].}

const
  OAccMode = 0x0003.cint
  OWrOnly = 0x0001.cint
  ORdWr = 0x0002.cint
  OCreat = 0x0040.cint
  OExcl = 0x0080.cint
  OTrunc = 0x0200.cint
  OAppend = 0x0400.cint
  LinuxAtFdcwd = -100.cint
  LinuxAtRemovedir = 0x200.cint
  LinuxEfault = 14.clong
  LinuxRenameExchange = 2'u32

type
  LinuxOpenHow = object
    flags: uint64
    mode: uint64
    resolve: uint64

var
  initialized = false
  locksReady = false
  initLockVar: Lock
  recordLock: Lock
  # The fd/dir/stream path maps, the observed-input dedup set, and
  # the empty-fd / inherited-fd sets moved to `linux_pod_tables`: they are
  # mutated from EVERY host thread's open/close/opendir/fopen/getenv hook,
  # and Nim `Table`/`HashSet`/`string` (ORC heap) corrupts the process
  # allocator when a chunk allocated on one thread is freed on another (the
  # mechanism behind the anonymous-mmap table fix — it crashed live-Vulkan replay in `rawDealloc` off
  # `updateFdPath`). Those tables now use libc-malloc'd payloads in
  # fixed-capacity POD storage, each guarded by its own lock inside the
  # module; the accessor procs below just forward to it.
  fragmentDir: string
  runId: string
  gBlessedEndpoint: string
    ## The blessed daemon's socket path (io_mon/blessed_daemon), "" when
    ## nothing is blessed. Written once at init and only read afterwards.
    ## No initializer, as in the macOS shim: an initializer is a module
    ## statement, and one that ran after init would erase the parsed value.
  gBlessedRefused: bool
    ## `BlessedDaemonEnvVar` was set but did not parse: nothing is blessed,
    ## and every AF_UNIX connect says so (`blessed=refused`).
  gBlessedNotPinned: bool
    ## This process's `BlessedDaemonEnvVar` is not the one the action's root
    ## pinned (`blessedPinVerdictAt`): its blessing is ignored, and a connect to
    ## the endpoint it named says so (`blessed=refused`).
  gBlessedPinToken: string
  gBlessedPinStampBare: string
    ## `gBlessedPinStamp` without its leading space: an elision's detail.
    ## Set with it, once, so an elision allocates nothing to carry it.
  gBlessedPinStamp: string
    ## " pin=<32 hex>": the pin as this process read it (the set's words, or
    ## the digest of the pin file read through the fragment directory's
    ## handle), on its process start and on every record its blessing
    ## changes (a `blessed=1` connect, a participant elision), so the host
    ## can check each against the pin it wrote (`blessingPinStampLossCount`).
    ## That catches words changed and restored before the run ends, a pin
    ## file rewritten during the run, and records written under a pin of a
    ## step's own and then linked or moved into the host's directory.
    ## " blessed=diverged" or " blessed=unverified" for the process-start
    ## record when the pin did not match; "" when it did.
  # The consumer's event-interest set (REPRO_MONITOR_INTEREST). Set ONCE at init
  # and only read thereafter, so the concurrent reads in `emitRecord` need no
  # lock. `FullInterest` until init runs and if the var is absent, so a shim that
  # is never told an interest captures everything (back-compat). See
  # docs/contributors/event-interest-filter.md.
  gInterest: set[EventCategory] = FullInterest
  # The consumer's evidence scope (REPRO_MONITOR_EVIDENCE). Same
  # discipline as `gInterest`: set ONCE at init and only read thereafter, so the
  # concurrent reads in `emitRecord` need no lock. `esFull` until init runs and
  # if the var is absent, so a shim that is never told a scope writes everything
  # down (back-compat).
  gEvidenceScope: EvidenceScope = esFull
  # The shared-memory dependency-queue segment path (the value of
  # REPRO_MONITOR_DEP_SHM). Empty when the engine did not create a ring, in
  # which case every record takes the file path unchanged. Remembered so the
  # fork-child atfork handler can RE-ATTACH the child fresh.
  depShmPath: string
  # This incarnation's EXEC GENERATION, read
  # from REPRO_MONITOR_EXEC_GEN at init (0 when unset — the root launch) and
  # incremented across each exec through the child env. Folded into the SET
  # element identity so two same-pid process-starts whose /proc/self/exe is
  # byte-identical (a Nix gcc/rustc bash-wrapper that re-execs the real compiler
  # in-place) remain DISTINCT elements instead of deduping down to mcIncomplete.
  currentExecGen: clong = 0
  # The file THIS image runs, as `readlink("/proc/self/exe")` named it at init
  # (empty when it could not be read whole). Recorded as the `path` of every
  # `mrProcessStart` this image emits, its fork children's included: a fork
  # child runs the same file. See `recordProcessStart`.
  selfImagePath: string
  nextProcessSeq: uint64 = 0
  rawSyscallCoverageRecorded = false
  inlineSyscallCoverageRecorded = false
  inlineSyscallTrapCoverageRecorded = false
  linuxVdsoPatchFailureDetails: seq[string] = @[]
  linuxVdsoPatchFailureEmitted = false
  # Thread id of the thread that ran the preload constructor (the process
  # main thread). Its fragment batch is flushed by the process-exit
  # destructor; worker threads flush eagerly per record (see emitRecord),
  # mirroring the macOS shim, because a pthread-key thread-exit destructor
  # cannot safely touch Nim TLS during teardown.
  mainThreadId: uint64 = 0

var
  disabled {.threadvar.}: int
  inDeferredDrain {.threadvar.}: bool
    ## This thread is classifying deferred inline raw-syscall events
    ## (`drainInlineRawSyscallEvents`). Those events were made by whatever
    ## thread trapped them, often not this one, so this thread's
    ## participant-busy depth says nothing about them: none is elided.
  # Set by the pthread_atfork child handler: no parent thread held any shim
  # lock at the fork, so every shim table is in a state some complete update
  # left it in, and the child can record like the child of a single-threaded
  # parent (`repro_hook_fork`). The forking thread is the child's only
  # thread, so a threadvar carries it from the handler to the hook.
  forkChildLocksFree {.threadvar.}: bool
  # Set once per thread after it first arms the pthread-key
  # thread-exit flush, so the arming call stays off the steady-state hot
  # path (one branch on a threadvar bool per emit).
  threadExitArmed {.threadvar.}: bool
  # Per-thread caches for the process/thread identity that
  # `baseRecord` stamps on EVERY record. `getpid(2)` / `getppid(2)` /
  # `gettid(2)` are un-cached raw syscalls in glibc (since 2.25) / musl, so
  # a recorder-heavy workload (the BEAM VM emitting a record per port write)
  # pays THREE extra syscalls per record. pid/ppid are process-constant and
  # tid is thread-constant for a thread's whole lifetime. After `fork`, the
  # pthread_atfork CHILD handler (`repro_linux_atfork_child`) resets them.
  # Exec records sample live identities instead: a vfork child shares these
  # caches with its parent and does not run the atfork handlers. A sentinel of 0
  # means "unset"; a real pid/tid is always > 0, so 0 unambiguously forces a
  # first fetch. The recorded VALUES are byte-identical to the un-cached path
  # — this is a pure syscall-count reduction, not a semantic change.
  cachedTid {.threadvar.}: uint64
  cachedPid {.threadvar.}: uint64
  cachedPpid {.threadvar.}: uint64

{.emit: """
#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdint.h>
#if defined(__SIZEOF_POINTER__) && __SIZEOF_POINTER__ == 4
#include <sys/sysmacros.h>
#include <linux/stat.h>   /* struct statx: see repro_linux_fd_identity_kind */
#endif

/* nim-stackable-hooks emits stackable_linux_raw_syscall6 (and the rest of its
 * raw-syscall substrate) only under
 * when defined(linux) and (defined(amd64) or defined(arm)). This file is
 * LD_PRELOADed, so an undefined symbol here is not a dormant reference -- the
 * loader binds it eagerly and the process dies before main. See the matching
 * guard in hooks/linux_preload_runtime.nim.
 *
 * repro_raw_syscall6 is the arch-portable spelling every call site below
 * uses. It forwards to the same hand-written entries as that file's
 * ct_raw_syscall6: nim-stackable-hooks' on x86-64 and 32-bit ARM, and the
 * runtime's hidden ct_linux_aarch64_raw_syscall6 on aarch64. Never C with an
 * inline syscall instruction: the libc-less fallback of the syscall
 * interposer below forwards clone and clone3 through here, and a CLONE_VM
 * child with a new stack would run that C body's post-syscall code against
 * the parent's frame (see ct_raw_syscall6).
 *
 * It must NOT fall back to libc syscall(2). THIS FILE defines
 * long syscall(long number, ...) with default visibility a few hundred lines
 * below -- that is the LD_PRELOAD interposer for libc's syscall. Because the
 * shim is preloaded it sits first in the lookup scope, so a call to syscall
 * from inside it binds back to that interposer and recurses until the stack
 * is gone. Several call sites here are also on the async-signal-safe flush
 * path, where that would be especially unpleasant. Every entry returns the
 * kernel's -errno convention, which every call site here tests against
 * (!= 0, < 0). */
#if defined(__x86_64__) || (defined(__arm__) && defined(__ARM_EABI__))
extern long stackable_linux_raw_syscall6(long nr, long a1, long a2, long a3,
                                         long a4, long a5, long a6);
#elif defined(__aarch64__)
extern long ct_linux_aarch64_raw_syscall6(long nr, long a1, long a2, long a3,
                                          long a4, long a5, long a6)
    __attribute__((visibility("hidden")));
#endif

static long repro_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
                               long a5, long a6) {
#if defined(__x86_64__) || (defined(__arm__) && defined(__ARM_EABI__))
  return stackable_linux_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
#elif defined(__aarch64__)
  return ct_linux_aarch64_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
#else
#error "io-mon: no raw syscall primitive for this architecture. Add one here \
rather than routing through libc syscall(2) -- this shim interposes that \
symbol, so calling it would recurse forever."
#endif
}

/* Exported so the Nim side can bind one always-present name rather than a
 * symbol that exists on only one architecture. */
long repro_linux_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
                              long a5, long a6) {
  return repro_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
}

/* AUDIT LIBRARIES (SEC-818). An rtld-audit library (LD_AUDIT, or DT_AUDIT /
 * DT_DEPAUDIT in the main executable's dynamic section, where glibc reads
 * them) sees and can rebind every symbol the loader resolves, the shim's
 * own included. Every loaded object is checked: an entry glibc ignores
 * costs at most a loss. The images
 * carrying a DT_AUDIT or DT_DEPAUDIT entry, as "<path> (DT_AUDIT)" joined
 * by "; ", into `out`; the count. Called from the constructor. */
#include <link.h>
#ifndef DT_AUDIT
#define DT_AUDIT 0x6ffffefc
#endif
#ifndef DT_DEPAUDIT
#define DT_DEPAUDIT 0x6ffffefb
#endif
struct repro_audit_scan { char *out; int cap; int len; int count; };
static void repro_audit_append(struct repro_audit_scan *s, const char *text) {
  int n = (int)strlen(text);
  if (s->len + n + 1 >= s->cap) return;
  memcpy(s->out + s->len, text, (size_t)n);
  s->len += n;
  s->out[s->len] = '\0';
}
static int repro_audit_visit(struct dl_phdr_info *info, size_t size,
                             void *data) {
  (void)size;
  struct repro_audit_scan *s = (struct repro_audit_scan *)data;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    if (info->dlpi_phdr[i].p_type != PT_DYNAMIC) continue;
    const ElfW(Dyn) *first =
        (const ElfW(Dyn) *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
    /* The string table, for the audit library's name: a d_ptr the loader
     * may or may not have relocated in place, and its size, which bounds
     * every offset read from it (a malformed object names none). */
    unsigned long strtab = 0, strsz = 0;
    for (const ElfW(Dyn) *d = first; d->d_tag != DT_NULL; ++d) {
      if (d->d_tag == DT_STRTAB) {
        strtab = (unsigned long)d->d_un.d_ptr;
        if (strtab < (unsigned long)info->dlpi_addr) strtab += info->dlpi_addr;
      } else if (d->d_tag == DT_STRSZ) {
        strsz = (unsigned long)d->d_un.d_val;
      }
    }
    const ElfW(Dyn) *dyn = first;
    for (; dyn->d_tag != DT_NULL; ++dyn) {
      const char *kind = dyn->d_tag == DT_AUDIT      ? "DT_AUDIT"
                         : dyn->d_tag == DT_DEPAUDIT ? "DT_DEPAUDIT"
                                                     : NULL;
      if (kind == NULL) continue;
      if (s->count > 0) repro_audit_append(s, "; ");
      repro_audit_append(s, info->dlpi_name != NULL && info->dlpi_name[0]
                                ? info->dlpi_name : "the executable");
      repro_audit_append(s, " (");
      repro_audit_append(s, kind);
      unsigned long off = (unsigned long)dyn->d_un.d_val;
      if (strtab != 0 && off < strsz &&
          memchr((const char *)(strtab + off), '\0', strsz - off) != NULL) {
        repro_audit_append(s, ": ");
        repro_audit_append(s, (const char *)(strtab + off));
      }
      repro_audit_append(s, ")");
      s->count++;
    }
  }
  return 0;
}
int repro_linux_audit_images(char *out, int cap) {
  struct repro_audit_scan s = {out, cap, 0, 0};
  if (cap > 0) out[0] = '\0';
  dl_iterate_phdr(repro_audit_visit, &s);
  return s.count;
}

long repro_linux_gettid(void) {
  return repro_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
}

/* The shim's own process ids, through the system call itself: libc's getpid
 * and getppid are looked up like any symbol, so a program or a preload that
 * defines either would otherwise receive the shim's own calls (SEC-818). */
long repro_linux_getpid(void) {
  return repro_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
}

long repro_linux_getppid(void) {
  return repro_raw_syscall6(SYS_getppid, 0, 0, 0, 0, 0, 0);
}

int repro_linux_get_errno(void) {
  return errno;
}

void repro_linux_set_errno(int value) {
  errno = value;
}

/* Whether a failed connect(2) may still reach its peer, so that it is recorded
 * as a connection (`mrIpcConnect`) rather than as an attempt that reached
 * nobody. EINPROGRESS / EALREADY / EWOULDBLOCK: a non-blocking connect still
 * in flight. EINTR: a BLOCKING connect interrupted by a caught signal, which
 * POSIX says "shall not be aborted, and the connection shall be established
 * asynchronously" (connect(), ERRORS / DESCRIPTION,
 * https://pubs.opengroup.org/onlinepubs/9799919799/functions/connect.html).
 * Leaving it out recorded nothing at all for it, so a signal handler installed
 * without SA_RESTART made an undeclared connection invisible. */
int repro_linux_errno_is_connect_in_progress(int value) {
  return value == EINPROGRESS || value == EALREADY || value == EWOULDBLOCK ||
         value == EINTR;
}

int repro_linux_sockaddr_family(void *addr, unsigned int addrlen) {
  if (addr == NULL || addrlen < sizeof(sa_family_t)) return 0;
  return ((struct sockaddr *)addr)->sa_family;
}

long repro_linux_socket_peer_pid(int fd) {
  struct ucred cred;
  socklen_t len = sizeof(cred);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0)
    return (long)cred.pid;
  return 0;
}

long repro_linux_socket_peer_uid(int fd) {
  struct ucred cred;
  socklen_t len = sizeof(cred);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0)
    return (long)cred.uid;
  return -1;
}

/* The AF_UNIX address a client dialled, as text: the filesystem path, or
   "@<name>" for an abstract-namespace address (leading NUL). Returns the
   length written (excluding the terminator), 0 for an unnamed or non-AF_UNIX
   address. Never reads past `addrlen`. */
int repro_linux_sockaddr_un_path(void *addr, unsigned int addrlen,
                                 char *out, int cap) {
  if (addr == NULL || out == NULL || cap < 2) return 0;
  if (addrlen <= sizeof(sa_family_t)) return 0;
  struct sockaddr_un *un = (struct sockaddr_un *)addr;
  if (un->sun_family != AF_UNIX) return 0;
  size_t avail = addrlen - offsetof(struct sockaddr_un, sun_path);
  if (avail > sizeof(un->sun_path)) avail = sizeof(un->sun_path);
  int n = 0;
  size_t i = 0;
  if (avail > 0 && un->sun_path[0] == '\0') {
    out[n++] = '@';
    i = 1;
    for (; i < avail && n < cap - 1; i++) {
      char c = un->sun_path[i];
      out[n++] = (c == '\0') ? '@' : c;
    }
  } else {
    for (; i < avail && n < cap - 1; i++) {
      char c = un->sun_path[i];
      if (c == '\0') break;
      out[n++] = c;
    }
  }
  out[n] = '\0';
  return n;
}

/* `inet_ntop` under its own, unfortified name.
 *
 * glibc 2.42 added a `_FORTIFY_SOURCE` wrapper for `inet_ntop`
 * (<bits/inet-fortified.h>) that redirects every call to `__inet_ntop_chk`, a
 * symbol that exists only as `__inet_ntop_chk@GLIBC_2.42`. The Nix compiler
 * wrapper fortifies by default, so calling `inet_ntop` here made the shim
 * itself require GLIBC_2.42, and the dynamic loader then refuses to preload it
 * into any process whose libc is older: on an Ubuntu 24.04 host (glibc 2.39)
 * `/bin/sh` died with "version `GLIBC_2.42' not found" before running a
 * single command. The shim is injected into whatever images a monitored
 * action runs, host binaries included, so its glibc floor is the floor of
 * every process it monitors, and a formatting call must not raise it.
 *
 * An asm label binds the call to the plain `inet_ntop` symbol
 * (inet_ntop@GLIBC_2.2.5 on x86_64), which the fortify wrapper — an inline
 * function named `inet_ntop` — never sees. Nothing is lost: the only caller
 * passes a buffer of exactly INET6_ADDRSTRLEN bytes and its true size, so the
 * object-size check the wrapper would add can never fire. */
extern const char *repro_linux_inet_ntop_plain(int af, const void *src,
                                               char *dst, socklen_t size)
    __asm__("inet_ntop");

/* The AF_INET / AF_INET6 destination a client dialled, as text — "a.b.c.d:port"
   or "[v6]:port", the spelling the macOS shim's `repro_macos_socket_describe`
   gives the same address, so a consumer compares one string on both. Returns the
   length written (excluding the terminator), 0 for any other family, a short
   address, or an output buffer too small. Never reads past `addrlen`; calls only
   `inet_ntop` (pure formatting, no allocation, no locale) — safe in a hook. */
int repro_linux_sockaddr_inet_dest(void *addr, unsigned int addrlen,
                                   char *out, int cap) {
  if (addr == NULL || out == NULL || cap < 64) return 0;
  if (addrlen < sizeof(sa_family_t)) return 0;
  sa_family_t family = ((struct sockaddr *)addr)->sa_family;
  char ip[INET6_ADDRSTRLEN];
  unsigned port;
  int n = 0;
  if (family == AF_INET) {
    if (addrlen < sizeof(struct sockaddr_in)) return 0;
    struct sockaddr_in *in4 = (struct sockaddr_in *)addr;
    if (repro_linux_inet_ntop_plain(AF_INET, &in4->sin_addr, ip, sizeof ip) == NULL)
      return 0;
    port = ntohs(in4->sin_port);
  } else if (family == AF_INET6) {
    if (addrlen < sizeof(struct sockaddr_in6)) return 0;
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)addr;
    if (repro_linux_inet_ntop_plain(AF_INET6, &in6->sin6_addr, ip, sizeof ip) ==
        NULL)
      return 0;
    port = ntohs(in6->sin6_port);
    out[n++] = '[';
  } else {
    return 0;
  }
  for (const char *c = ip; *c && n < cap - 9; c++) out[n++] = *c;
  if (family == AF_INET6) out[n++] = ']';
  out[n++] = ':';
  char digits[6];
  int d = 0;
  do { digits[d++] = (char)('0' + port % 10); port /= 10; } while (port && d < 5);
  while (d > 0) out[n++] = digits[--d];
  out[n] = '\0';
  return n;
}

/* `dev` and `ino` are 64-bit on every ABI (the Nim side passes `ptr uint64`);
 * `unsigned long` is 32 bits on ILP32 and would also make this definition
 * disagree with Nim's prototype for it.
 *
 * On ILP32 (32-bit ARM) the identity comes from statx(2), not fstat(2): there
 * glibc's `struct stat` is not the kernel's `fstat` layout (and differs again
 * under _FILE_OFFSET_BITS / _TIME_BITS), whereas `struct statx` is one fixed
 * layout on every architecture. `makedev` re-encodes the device exactly as
 * glibc encodes `st_dev`, so identities compare equal to the LP64 path's. */
int repro_linux_fd_identity_kind(int fd, uint64_t *dev,
                                 uint64_t *ino, int *kind) {
#if defined(__SIZEOF_POINTER__) && __SIZEOF_POINTER__ == 4
  struct statx stx;
  if (repro_raw_syscall6(SYS_statx, fd, (long)"", AT_EMPTY_PATH,
                         STATX_TYPE | STATX_INO, (long)&stx, 0) != 0)
    return 0;
  *dev = (uint64_t)makedev(stx.stx_dev_major, stx.stx_dev_minor);
  *ino = (uint64_t)stx.stx_ino;
  unsigned int mode = stx.stx_mode;
#else
  struct stat st;
  if (repro_raw_syscall6(SYS_fstat, fd, (long)&st, 0, 0, 0, 0) != 0)
    return 0;
  *dev = (uint64_t)st.st_dev;
  *ino = (uint64_t)st.st_ino;
  unsigned int mode = st.st_mode;
#endif
  if (S_ISREG(mode))
    *kind = 1;
  else if (S_ISFIFO(mode))
    *kind = 2;
  else if (S_ISSOCK(mode))
    *kind = 3;
  else if (S_ISDIR(mode))
    *kind = 4;
  else
    *kind = 5;
  return 1;
}

static int repro_linux_append_uint(char *buf, int pos, int limit, int value) {
  char tmp[32];
  int n = 0;
  if (value == 0) {
    tmp[n++] = '0';
  } else {
    while (value > 0 && n < (int)sizeof(tmp)) {
      tmp[n++] = (char)('0' + (value % 10));
      value /= 10;
    }
  }
  while (n > 0 && pos < limit)
    buf[pos++] = tmp[--n];
  return pos;
}

int repro_linux_fd_proc_path(int fd, void *raw_buf, size_t len) {
  const char prefix[] = "/proc/self/fd/";
  char *buf = (char *)raw_buf;
  char linkpath[64];
  int pos = 0;
  if (len == 0 || fd < 0)
    return 0;
  for (size_t i = 0; i + 1 < sizeof(prefix); ++i)
    linkpath[pos++] = prefix[i];
  pos = repro_linux_append_uint(linkpath, pos, (int)sizeof(linkpath) - 1, fd);
  linkpath[pos] = '\0';
  /* aarch64 (and other newer Linux ABIs) drop the legacy readlink syscall and
     only provide readlinkat; readlink(p,b,n) == readlinkat(AT_FDCWD,p,b,n).
     Keep the x86-64 path byte-identical to avoid any behavioral change there. */
#ifdef SYS_readlink
  long n = repro_raw_syscall6(SYS_readlink, (long)linkpath,
                                        (long)buf, (long)(len - 1),
                                        0, 0, 0);
#else
  long n = repro_raw_syscall6(SYS_readlinkat, (long)AT_FDCWD,
                                        (long)linkpath, (long)buf,
                                        (long)(len - 1), 0, 0);
#endif
  if (n <= 0)
    return 0;
  buf[n] = '\0';
  return 1;
}

/* Read THIS incarnation's real
 * on-disk image via a raw readlink("/proc/self/exe"). Used as the per-exec
 * identity appended to every SET dep element so the pre/post-exec process-start
 * of one pid stays distinct without a synthetic tag. Raw syscall (no libc, no
 * hooked call) keeps it re-entrancy-safe at constructor time. Returns the byte
 * length written (0 on failure). */
int repro_linux_self_exe_path(void *raw_buf, size_t len) {
  char *buf = (char *)raw_buf;
  if (len == 0)
    return 0;
  /* aarch64 (and other newer Linux ABIs) lack the legacy readlink syscall;
     readlink(p,b,n) == readlinkat(AT_FDCWD,p,b,n). x86-64 stays byte-identical. */
#ifdef SYS_readlink
  long n = repro_raw_syscall6(SYS_readlink, (long)"/proc/self/exe",
                                        (long)buf, (long)(len - 1),
                                        0, 0, 0);
#else
  long n = repro_raw_syscall6(SYS_readlinkat, (long)AT_FDCWD,
                                        (long)"/proc/self/exe", (long)buf,
                                        (long)(len - 1), 0, 0);
#endif
  if (n <= 0)
    return 0;
  return (int)n;
}

extern int repro_monitor_shim_init(char *configPath);
extern int repro_monitor_shim_shutdown(void);

/* Async-signal-safe kill-before-flush recovery.
 *
 * Attributing every remaining escape in a ReproOS image build's pixman
 * workload showed that each one
 * carries diag-ctx=[phase=init bypassed=0 inForkChild=0 disabled=0]. The
 * escape class is a process that (a) loaded the shim, (b) buffered reads,
 * (c) died WITHOUT entering fork / execve / exit hooks AND without the
 * libc destructor firing — i.e. terminating signals with default
 * disposition, or raw syscall(SYS_exit_group) that bypasses the shim.
 *
 * The handler below writes the calling thread's pre-encoded
 * `read-tail-committed` marker (populated at slot open by
 * precomputeSigSafeCommittedFrame in writer.nim) directly to the
 * fragment fd via raw `write(2)`, plus any in-flight batch buffer, and
 * closes the fd — all async-signal-safe. Then it restores the previous
 * handler and re-raises so WIFSIGNALED / WEXITSTATUS observers still see
 * the correct termination cause.
 *
 * Every raw-syscall used here (write, close, sigaction, kill,
 * sigemptyset, sigfillset) is on POSIX.1-2017 Table 2-4 (Signal Concepts
 * → Signal Actions) as async-signal-safe. Nim proc calls into
 * writer.nim's `sigSafeSlotFd` / `sigSafeBatchPtr` / etc. are pure POD
 * reads (no allocation, no lock acquisition) — see the writer-side
 * signature.
 *
 * Trapped inline syscalls still queued for classification are reported as
 * event-loss before the marker is written (see
 * repro_linux_sig_safe_flush_at_signal_death): a signal ends the image at
 * none of the points that classify them.
 *
 * SIGKILL and SIGSTOP are uncatchable by design; losses through those
 * paths remain inherent event-loss (correctly counted by mergeFragments).
 */

extern int repro_linux_sig_safe_slot_is_open(void);
extern int repro_linux_sig_safe_slot_fd(void);
extern int repro_linux_sig_safe_slot_identity_matches(void);
extern void* repro_linux_sig_safe_batch_ptr(void);
extern long repro_linux_sig_safe_batch_len(void);
extern void* repro_linux_sig_safe_committed_ptr(void);
extern long repro_linux_sig_safe_committed_len(void);
extern void repro_linux_sig_safe_mark_slot_closed(void);

#include <signal.h>
#include <string.h>

/* Previous-handler cache indexed by signal number. Signals we hook are
 * < 32 (standard POSIX signals); realtime signals are not in scope.
 * `struct sigaction` is a POD; a fixed-size array is safe at file scope
 * and initialisation is done once by installTerminatingSignalHandlers. */
static struct sigaction repro_prev_sigaction[32];
static int repro_prev_sigaction_valid[32];

extern int ct_linux_report_inline_events_into_fragment(int fd);

/* `commit` is 0 when the image ends with trapped inline events whose loss
 * could not be reported to a file of its own (see
 * repro_linux_sig_safe_flush_at_signal_death). The batch is still written,
 * then the loss frame goes into this fragment through the open descriptor;
 * only if that fails too is the committed marker withheld, so that a pending
 * sentinel this batch armed stays unretired and the merge grades the capture
 * incomplete. */
static void repro_linux_sig_safe_flush_impl(int commit) {
  int fd;
  long saved_errno = errno;
  if (!repro_linux_sig_safe_slot_is_open())
    return;
  fd = repro_linux_sig_safe_slot_fd();
  if (fd < 0)
    return;
  /* The tracee may have closed or replaced the cached descriptor through a
   * raw syscall or dup2. Never write monitor frames into its replacement. */
  if (!repro_linux_sig_safe_slot_identity_matches()) {
    repro_linux_sig_safe_mark_slot_closed();
    errno = (int)saved_errno;
    return;
  }
  /* Flush any in-flight batch buffer FIRST so buffered read records land
   * before the committed marker. Partial writes are best-effort at the
   * async-signal-safe level; the tolerant reader (decodeFramesTolerant)
   * drops a truncated tail cleanly, and mergeFragments treats the
   * committed marker's presence as retiring the pending sentinel. */
  {
    long len = repro_linux_sig_safe_batch_len();
    if (len > 0) {
      void *p = repro_linux_sig_safe_batch_ptr();
      long written = 0;
      while (written < len) {
        long n = repro_raw_syscall6(SYS_write, fd,
                                              (long)((char*)p + written),
                                              len - written, 0, 0, 0);
        if (n <= 0) break;
        written += n;
      }
    }
  }
  /* Inline events left unreported: put their loss frame into this
   * fragment, after the batch, through the descriptor checked above. */
  if (!commit)
    commit = ct_linux_report_inline_events_into_fragment(fd);
  /* Write the pre-encoded committed marker. Retires the ROUND-5 F pending
   * sentinel; mergeFragments' netting then sees a clean pending/committed
   * pair and doesn't inject a false kill-before-flush event-loss. */
  if (commit) {
    long len = repro_linux_sig_safe_committed_len();
    if (len > 0) {
      void *p = repro_linux_sig_safe_committed_ptr();
      long written = 0;
      while (written < len) {
        long n = repro_raw_syscall6(SYS_write, fd,
                                              (long)((char*)p + written),
                                              len - written, 0, 0, 0);
        if (n <= 0) break;
        written += n;
      }
    }
  }
  /* fsync so the writes are on-disk before the signal terminates the
   * process (the OS page cache would otherwise survive process death,
   * but a subsequent host crash would drop the tail). Best-effort. */
  repro_raw_syscall6(SYS_fsync, fd, 0, 0, 0, 0, 0);
  repro_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  repro_linux_sig_safe_mark_slot_closed();
  errno = (int)saved_errno;
}

/* Exported so the inline-syscall SIGTRAP handler in
 * `linux_preload_runtime.nim` can invoke the same async-signal-safe flush
 * before replaying an inline-asm SYS_exit_group / SYS_exit that would
 * otherwise terminate the process with an un-flushed read batch (the
 * pixman kill-before-flush residual, closed by this export). All other callers
 * remain inside this translation unit; the external symbol is only
 * consumed by the runtime's SIGTRAP handler through a matching extern
 * declaration. */
void repro_linux_sig_safe_flush(void) {
  repro_linux_sig_safe_flush_impl(1);
}

/* linux_preload_runtime.nim: reports this process's trapped inline syscalls
 * that are still queued as event-loss; 0 when some are queued and no loss
 * could be written. Async-signal-safe. */
extern int ct_linux_report_inline_events_at_signal_death(void);

/* The flush for an image a signal is about to terminate. A process killed by
 * a signal reaches none of the points that classify trapped inline syscalls
 * (the exit destructor, an exec, an inline exit_group), so what is still
 * queued would otherwise vanish under a committed marker and the capture
 * would read complete without it. Report it first, to a file of its own or,
 * when none can be created, into the fragment; when neither can be written,
 * withhold the marker instead. Async-signal-safe, lock-free and
 * allocation-free like the plain flush, and errno is preserved. Exported for
 * the runtime's trap handler, which ends a genuine trap-signal crash the
 * same way. */
void repro_linux_sig_safe_flush_at_signal_death(void) {
  repro_linux_sig_safe_flush_impl(
      ct_linux_report_inline_events_at_signal_death());
}

extern void repro_linux_sig_safe_note_signal(long signum);
extern int ct_linux_unseen_fork_signal_hands_off(void);

static void repro_linux_terminating_signal_handler(int signum) {
  /* Only bother flushing if the slot is open AND this is one of the
   * signals we installed for. The signum-bounds check is defensive —
   * we register for signums < 32 only. */
  repro_linux_sig_safe_note_signal((long)signum);
  /* The image dies here unless the disposition restored below ignores the
   * signal. When it does, the process carries on and later drains its
   * trapped events normally, so reporting them as lost would only make a
   * sound capture incomplete. A previous user handler may or may not end the
   * process, so it gets the report: a spurious loss is safe, a capture that
   * reads complete without the events is not. */
  /* A fork-like child the shim did not see created (SEC-818) writes
   * nothing: its buffered batch is a copy of its creator's. */
  if (ct_linux_unseen_fork_signal_hands_off())
    ;
  else if (signum > 0 && signum < 32 && repro_prev_sigaction_valid[signum] &&
      (repro_prev_sigaction[signum].sa_flags & SA_SIGINFO) == 0 &&
      repro_prev_sigaction[signum].sa_handler == SIG_IGN)
    repro_linux_sig_safe_flush();
  else
    repro_linux_sig_safe_flush_at_signal_death();
  if (signum > 0 && signum < 32 && repro_prev_sigaction_valid[signum]) {
    /* Restore the previously-installed handler + re-raise. If the
     * previous handler was SIG_DFL for a default-terminating signal
     * (SIGPIPE / SIGTERM / SIGSEGV / …), sigaction restore + kill
     * delivers the default termination with the correct WIFSIGNALED
     * status. If it was a user handler, we forward. */
    struct sigaction prev = repro_prev_sigaction[signum];
    sigaction(signum, &prev, NULL);
  } else {
    /* No cached prev — set to SIG_DFL and let re-raise terminate. */
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigaction(signum, &dfl, NULL);
  }
  /* Re-raise the signal via glibc's `raise(3)` — pthread_kill(self, sig)
   * under the hood; async-signal-safe per POSIX.1-2017 Table 2-4 and
   * simpler than piecing together kill(getpid(),sig) via raw syscalls
   * (which had a SYS_kill / SYS_getpid nesting artefact that mis-fired
   * on the first attempt). With SA_RESETHAND, disposition
   * has already reverted to whatever we sigaction()'d above (SIG_DFL
   * for a default-terminating signal), so the raise delivers the
   * default termination. */
  raise(signum);
}

static int repro_linux_install_one_signal_handler(int signum) {
  struct sigaction sa;
  struct sigaction prev;
  if (signum <= 0 || signum >= 32) return 0;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = repro_linux_terminating_signal_handler;
  sigemptyset(&sa.sa_mask);
  /* SA_RESETHAND — after handler fires once, disposition returns to
   * default. Belt-and-braces: even if our re-raise+restore path fails,
   * a second delivery kills the process. SA_NODEFER lets us fire even
   * if the caller is inside a masked signal region (rare in the target
   * workload — clang/meson/bash don't block SIGPIPE). */
  sa.sa_flags = SA_RESETHAND | SA_NODEFER;
  if (sigaction(signum, NULL, &prev) != 0) return 0;
  /* Found ignored: leave it ignored. execve keeps an ignore and resets a
   * handler to the default (execve(2)), so a handler here would take the
   * ignore away from every program this one starts, and a tree under `nohup`
   * would end at the hangup. An ignored signal of this group never ends the
   * process, so there is nothing to flush for. The fault signals are not in
   * the group: a real fault, and abort(), end the process although the signal
   * is ignored. Nor is SIGPIPE yet: a Nim program ignores it for itself and
   * hands that to what it starts, so a build tool written in Nim would have
   * its whole tree ignore it. The disposition is saved in every case, for the
   * query below. */
  if ((prev.sa_flags & SA_SIGINFO) == 0 && prev.sa_handler == SIG_IGN &&
      (signum == SIGHUP || signum == SIGINT || signum == SIGQUIT ||
       signum == SIGTERM)) {
    repro_prev_sigaction[signum] = prev;
    repro_prev_sigaction_valid[signum] = 1;
    return 0;
  }
  if (sigaction(signum, &sa, &prev) != 0) return 0;
  repro_prev_sigaction[signum] = prev;
  repro_prev_sigaction_valid[signum] = 1;
  return 1;
}

/* Undo the SIGPIPE ignore a Nim host has of its own and hands to its root
 * (linux_inherited_ignores.nim). */
void repro_linux_default_sigpipe(void) {
  struct sigaction dfl;
  memset(&dfl, 0, sizeof(dfl));
  dfl.sa_handler = SIG_DFL;
  sigaction(SIGPIPE, &dfl, NULL);
}

/* The set of terminating signals we hook. Deliberately CONSERVATIVE:
 *   - SIGKILL / SIGSTOP: uncatchable by kernel; inherent loss.
 *   - SIGCHLD / SIGURG / SIGCONT: default ignore/continue; not terminating.
 *   - SIGTRAP: io-mon's own inline-syscall trap coverage sets an internal
 *     disposition (recordInlineSyscallTrapCoverage). Hooking it here would
 *     race the shim's own probe and break the JIT-code adversarial tests.
 *   - SIGSYS: same reasoning as SIGTRAP — reserved for the shim's raw-
 *     syscall trap infrastructure. Also, seccomp-driven SIGSYS in a
 *     tracee is a legitimate observation, not a shim-recovery event.
 *   - SIGUSR1 / SIGUSR2 / SIGXFSZ / SIGXCPU / SIGVTALRM / SIGPROF /
 *     SIGALRM: default terminates, but real-world tracee code often
 *     installs its own handlers (POSIX timers, profiler probes,
 *     user-defined IPC). Hooking these would shadow legitimate user
 *     handlers via SA_RESETHAND. Deferred until evidence surfaces (the
 *     kill-before-flush attribution runs recorded none of these).
 *
 * The retained set is the DEFAULT=TERMINATE class that the kill-before-flush
 * attribution runs show is empirically triggered by the pixman /
 * meson / clang workload (shell pipelines → SIGPIPE, parent-driven
 * cancellations → SIGTERM/SIGINT/SIGHUP/SIGQUIT, crashes → SIGSEGV /
 * SIGABRT / SIGBUS / SIGFPE / SIGILL). */
static const int repro_linux_terminating_signals[] = {
  SIGHUP, SIGINT, SIGQUIT,
#if !defined(__arm__)
  /* On 32-bit ARM, SIGILL is the inline-syscall trap signal (the substrate
   * replaces `svc #0` with an undefined instruction, there being no one-byte
   * breakpoint and no catchable `bkpt` without a ptracer), exactly as SIGTRAP
   * is on x86-64. Hooking it here would REPLACE the trap handler that
   * `installInlineSyscallPatches` installed earlier in this constructor, and
   * every trapped inline syscall would then terminate the process (measured
   * on rpi2, 2026-10-30: exit 132 at the first inline `svc`). The trap
   * handler chains a SIGILL at a non-site address to the disposition it saved
   * and, failing that, runs the same sig-safe flush before re-raising, so the
   * genuine-crash coverage this entry gives on other architectures is kept. */
  SIGILL,
#endif
  SIGABRT, SIGFPE, SIGBUS, SIGSEGV,
  SIGPIPE, SIGTERM
};

/* Public query, looked up beside repro_linux_monitor_shim_image_marker:
 * whether this image's terminating-signal handler for `signum`, when it runs,
 * restores SIG_DFL before re-raising, so that it ends the process exactly as
 * the default disposition would. That is so when the disposition it found
 * and saved was SIG_DFL, or when it saved none (it then sets SIG_DFL). It is
 * not so when the saved disposition was SIG_IGN (an ignore the process
 * inherited, as under `nohup`): the handler then restores the ignore and the
 * re-raised signal is discarded. Nor when it was a handler of the program's.
 *
 * io-mon's CLI host (src/io_mon/host_termination.nim) takes a terminating
 * signal over only when the signal would otherwise end it. With this shim
 * loaded the kernel reports the shim's handler instead of the inherited
 * SIG_DFL or SIG_IGN, so the host asks here which of the two it replaced.
 * It only reads the saved table, so it is async-signal-safe. */
__attribute__((visibility("default")))
int repro_linux_monitor_shim_restores_default_disposition(int signum) {
  if (signum <= 0 || signum >= 32) return 0;
  if (!repro_prev_sigaction_valid[signum]) return 1;
  return (repro_prev_sigaction[signum].sa_flags & SA_SIGINFO) == 0 &&
         repro_prev_sigaction[signum].sa_handler == SIG_DFL;
}

/* Public query, for a monitored io-mon host (linux_inherited_ignores.nim):
 * whether this image found `signum` ignored when it was loaded. The host runs
 * after that, and sees this image's handler where the ignore was. */
__attribute__((visibility("default")))
int repro_linux_monitor_shim_found_ignored(int signum) {
  if (signum <= 0 || signum >= 32) return 0;
  return repro_prev_sigaction_valid[signum] &&
         (repro_prev_sigaction[signum].sa_flags & SA_SIGINFO) == 0 &&
         repro_prev_sigaction[signum].sa_handler == SIG_IGN;
}

int repro_linux_install_terminating_signal_handlers(void) {
  size_t i;
  int installed = 0;
  for (i = 0; i < sizeof(repro_linux_terminating_signals) / sizeof(int); i++) {
    installed += repro_linux_install_one_signal_handler(
        repro_linux_terminating_signals[i]);
  }
  return installed;
}

/* ONE ACTIVE SHIM PER PROCESS.
 *
 * Nested monitoring can preload two distinct io-mon shim images into one
 * process: a monitored host starts an inner monitor whose own shim (say an
 * installed build) is added to the LD_PRELOAD list the host inherited from
 * the outer monitor (a development build), or a parent's exec hook adds its
 * shim to the inner route's list. glibc loads both, because it identifies a
 * preload by its file, not by its SONAME. Both constructors would then
 * initialise from the same REPRO_MONITOR_* route, both would install raw and
 * inline syscall patches, and both would append to the same per-thread
 * fragment: the first image owns the program's symbols, and its
 * dlsym(RTLD_NEXT) forwarders reach the second image's interposers, which
 * would record every call a second time.
 *
 * So exactly one image is active: the one that owns the program's symbols.
 * The dynamic linker binds a symbol to the first definition in the global
 * lookup scope (the executable, then the LD_PRELOAD list in order, then the
 * initial dependencies; see ld.so(8) and the "Shared Object Dependencies"
 * section of the System V gABI,
 * https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.dynamic.html). A
 * lookup of a symbol only shims define, through the handle `dlopen(NULL)`
 * returns for the program, searches exactly that scope in that order (POSIX
 * dlopen: "the original program image file, and objects loaded at program
 * start-up",
 * https://pubs.opengroup.org/onlinepubs/9799919799/functions/dlopen.html),
 * so it names the owner whatever order the constructors run in. It must be
 * that handle and not RTLD_DEFAULT: this image links with -Bsymbolic, which
 * marks it DT_SYMBOLIC, and glibc searches a DT_SYMBOLIC caller's own
 * definitions first for RTLD_DEFAULT, so each image would find itself
 * (measured: with two preloads, each answered that the last image in the
 * dlsym forwarding chain owned the scope). Every other image stands down:
 * its constructor initialises nothing, and its interposers forward straight
 * to the next definition. An image outside the global scope (dlopen'd
 * RTLD_LOCAL) interposes nothing, and stands down too when a global shim
 * exists; with no global shim it is the only one, and stays active.
 *
 * The lookup goes through the real dlopen and dlsym, which are the next
 * images' interposers when another shim follows this one. Those images come
 * later in the scope, so they never own it, and they forward it unrecorded.
 *
 * The marker is a function, not data: -Bsymbolic binds this image's own
 * reference to its own definition, so `&marker` is this image's address. */
__attribute__((visibility("default"), noinline))
void repro_linux_monitor_shim_image_marker(void) {
  __asm__ volatile("");
}

/* A nested io-mon host announces the settings file of its own run before it
 * starts that run's tree (src/io_mon/monitor_settings.nim, "NESTED
 * LAUNCHER"). Returns 0 when this shim accepted it; a refusal is recorded by
 * the shim as a loss. The checks are in `repro_linux_announce_settings_impl`. */
#include <limits.h>
#include <stdlib.h>
extern int repro_linux_announce_settings_impl(char *path);
__attribute__((visibility("default")))
int repro_linux_monitor_announce_settings(const char *path) {
  return repro_linux_announce_settings_impl((char *)path);
}

/* The canonical path of this shim's own image, into `out`; its length, or -1. */
int repro_linux_own_shim_image(char *out, int cap) {
  Dl_info info;
  char real[PATH_MAX];
  if (dladdr((void *)&repro_linux_monitor_shim_image_marker, &info) == 0 ||
      info.dli_fname == 0 || realpath(info.dli_fname, real) == 0) return -1;
  size_t n = strlen(real);
  if (n + 1 > (size_t)cap) return -1;
  memcpy(out, real, n + 1);
  return (int)n;
}

extern void *ct_linux_preload_real_dlsym(void *handle, char *name);
extern void *ct_linux_preload_real_dlopen(char *path, int flags);

enum {
  REPRO_LINUX_IMAGE_UNDECIDED = 0,
  REPRO_LINUX_IMAGE_ACTIVE = 1,
  REPRO_LINUX_IMAGE_STANDING_DOWN = 2
};
static int repro_linux_image_state = REPRO_LINUX_IMAGE_UNDECIDED;
/* The lookup enters the dynamic linker, which may call interposed functions
 * (malloc, getenv) on this thread; those calls pass through unrecorded rather
 * than recursing into the decision. Per thread, so another thread's hooks are
 * never bypassed while one thread decides. */
static __thread int repro_linux_image_deciding = 0;

/* Whether this image is the process's active io-mon shim. Decided once, on
 * first use: normally by the constructor below, earlier when another
 * library's constructor reaches one of this image's interposers first. The
 * answer cannot change: the global scope's preload order is fixed before any
 * constructor runs, and a later dlopen appends after it. Concurrent first
 * uses compute the same answer, so the race is benign. */
__attribute__((visibility("hidden")))
int ct_linux_preload_image_active(void) {
  int state = __atomic_load_n(&repro_linux_image_state, __ATOMIC_ACQUIRE);
  if (state != REPRO_LINUX_IMAGE_UNDECIDED)
    return state == REPRO_LINUX_IMAGE_ACTIVE;
  if (repro_linux_image_deciding) return 0;
  repro_linux_image_deciding = 1;
  /* The program's handle names an object that is never unloaded, so it is
   * not closed: dlclose would only drop the reference dlopen added. */
  void *program = ct_linux_preload_real_dlopen(NULL, RTLD_LAZY);
  void *owner = program == NULL ? NULL : ct_linux_preload_real_dlsym(
      program, (char *)"repro_linux_monitor_shim_image_marker");
  repro_linux_image_deciding = 0;
  state = owner == NULL ||
          owner == (void *)&repro_linux_monitor_shim_image_marker
    ? REPRO_LINUX_IMAGE_ACTIVE : REPRO_LINUX_IMAGE_STANDING_DOWN;
  __atomic_store_n(&repro_linux_image_state, state, __ATOMIC_RELEASE);
  return state == REPRO_LINUX_IMAGE_ACTIVE;
}

/* Public query: whether the image it is looked up in records this process. */
__attribute__((visibility("default")))
int repro_linux_monitor_shim_is_active(void) {
  return ct_linux_preload_image_active();
}

/* HOOKS ARMED. The hooks are registered by this image's Nim module
 * initialisation, a constructor of this image. The loader runs the
 * initializers of the startup objects, dependencies first, and an LD_PRELOAD
 * object depends only on the C runtime. So unless this image is the one
 * initialised first ("THE FIRST INITIALIZER", below), every other DT_NEEDED
 * object of the program (and every later preload) is initialised BEFORE it
 * (measured with glibc 2.42: LD_DEBUG=files lists each "calling init" of the
 * program's own libraries ahead of the shim's). Their constructors already
 * reach this image's interposers, which forward unrecorded until the hooks
 * are registered. Arming the hooks from that first call would run this
 * image's whole initialisation inside a foreign constructor, possibly under
 * that library's own locks (an allocator initialising itself reads its
 * environment); so the call is forwarded instead. A call whose whole
 * evidence is a key (the name `getenv` looks up, the `sysconf` name, the
 * clock read) loses nothing by waiting: its key is kept here and recorded
 * once the shim records (`replayDeferredCalls`). Every other call, and a key
 * the table cannot hold, is COUNTED and reported as event loss
 * (`reportCallsBeforeArming`): the capture is never complete without it.
 * Measured with clang 21 and rustc 1.94 (libLLVM's static initializers look
 * up 17-18 names) and python 3.13 (mimalloc's process init reads clocks and
 * `sysconf`, and, through syscall(2), /proc/sys/vm/overcommit_memory and
 * getrandom, which "READS BEFORE ARMING" keeps): none is lost.
 *
 * The image's own initialisation makes interposed calls too (its C runtime
 * calls bind to its own interposers under -Bsymbolic); those are not the
 * program's. They run on the thread that runs this image's constructors,
 * which the first of them (priority 101, before every default-priority
 * constructor of this image) marks. Another thread's call before the hooks
 * are armed is the program's like a foreign constructor's. */
static int repro_linux_hooks_armed = 0;
static __thread int repro_linux_own_init_thread = 0;
static unsigned long repro_linux_unarmed_calls = 0;

#define REPRO_LINUX_DEFERRED_CAP 256
#define REPRO_LINUX_DEFERRED_NAME 128
typedef struct {
  int ready;
  int kind;
  long number;
  char name[REPRO_LINUX_DEFERRED_NAME];
} repro_linux_deferred_call;
static repro_linux_deferred_call repro_linux_deferred[REPRO_LINUX_DEFERRED_CAP];
static unsigned long repro_linux_deferred_reserved = 0;

/* THE FIRST INITIALIZER. This image is linked `-z initfirst`
 * (linux_preload.nim.cfg), and glibc runs the one start-up object it takes
 * for DF_1_INITFIRST before every other, the C runtime included (elf/dl-init.c,
 * `_dl_init`; when several ask, the one mapped last, elf/dl-load.c). Then no
 * initializer of the program's has run when this image patches the start-up
 * closure, and none runs before the hooks are armed.
 *
 * It can also not come first: the linker lacked the flag, the C runtime is not
 * glibc, another object asked too, or this image was loaded by `dlopen`. So
 * whether it did is observed, never assumed. glibc's own initializer sets
 * `__environ` and `program_invocation_name` (csu/init-first.c,
 * misc/init-misc.c), so both still being unset says that the C runtime, and
 * with it every library that depends on it, is not initialised yet.
 * `__environ` alone would not: a library initializer that calls clearenv(3)
 * leaves it NULL too, and an image that ran late would then take itself for
 * the first. Without an argv[0] the name is never set, so the C runtime may be
 * uninitialised but this image does not claim to be first. It is read as
 * `__environ`, libc's own name: a program can define an `environ` of its own.
 * What may still have run is another object with DF_1_INITFIRST; the start-up
 * scan looks for the flag in each object's file (`judgeInitFirst`). A build
 * without the flag never claims to be first.
 *
 * The C runtime sets `__environ` from the same vector afterwards, so giving it
 * the value now, which this image's own initialisation reads, changes nothing
 * the program sees. glibc passes (argc, argv, envp) to every initializer;
 * other C runtimes need not, so the arguments are read under glibc only.
 *
 * Until the C runtime is initialised, this image must not ask the loader for
 * a named object (linux_preload_runtime.nim, "NO LOADER CALL THAT NAMES A
 * FILE BEFORE THE C RUNTIME IS INITIALISED").
 *
 * With two io-mon shims preloaded, the last is initialised first and the
 * first owns the program ("ONE ACTIVE SHIM PER PROCESS"), so the active one
 * runs late and grades as it would without the flag. */
/* WAITING FOR THE OTHER LIBRARIES. An initialisation that comes first may
 * use no library that is not ready: when another object stands in for a libc
 * function this image calls, it is reached before its own initializer ran. A
 * hook library that looks up the next `open` in its constructor then calls
 * through NULL, and so do ThreadSanitizer's interceptors, which the
 * executable's .preinit_array sets up. So before anything else this image
 * looks for such an object (`repro_linux_foreign_interposer`), and when there
 * is one it initialises where it otherwise would have, after the libraries:
 * when the program's start code calls `__libc_start_main`, which this image
 * interposes for that only. It then grades as a late shim. A program with
 * such an object whose start code never calls `__libc_start_main` is not
 * recorded: the loss file it leaves ("THE PRE-ARMING LOSS FILE") makes the
 * capture incomplete. */
#if defined(__GLIBC__) && !defined(IO_MON_LINKER_LACKS_INIT_FIRST) && \
    !__GLIBC_PREREQ(2, 32)
/* Before 2.32 the C runtime's own initializer also sets up the thread's
 * <ctype.h> tables; since then the loader does it before any initializer
 * (__libc_early_init). A shim built against an older one could run on it. */
#error "build with -d:ioMonLinkerLacksInitFirst against a glibc before 2.32"
#endif
static int repro_linux_initialized_first = 0;
static int repro_linux_c_runtime_pending = 0;
static int repro_linux_start_waits = 0;

/* Also where the linker lacks init-first: the hook-library check below reads
 * the same tables. */
#if defined(__GLIBC__)
#include <link.h>
extern char **__environ;

/* The dynamic symbol table of a loaded object. No libc call here or in the
 * functions below: strcmp itself may be another object's. */
typedef struct {
  const ElfW(Sym) *symbols;
  const char *names;
  const uint32_t *gnu;    /* DT_GNU_HASH */
  const uint32_t *sysv;   /* DT_HASH */
  const char *soname;
  const ElfW(Half) *versions;           /* each symbol's version, or NULL */
  const ElfW(Verdef) *defined_versions; /* the versions it defines, or NULL */
  unsigned long defined_version_count;
} repro_linux_symbols;

static int repro_linux_same_text(const char *a, const char *b) {
  while (*a != 0 && *a == *b) { ++a; ++b; }
  return *a == *b;
}

static void repro_linux_symbols_of(const struct link_map *object,
                                   repro_linux_symbols *out) {
  ElfW(Addr) symbols = 0, names = 0, gnu = 0, sysv = 0, soname = 0;
  ElfW(Addr) versions = 0, defined = 0;
  unsigned long defined_count = 0;
  int has_soname = 0;
  for (const ElfW(Dyn) *d = object->l_ld; d->d_tag != DT_NULL; ++d) {
    if (d->d_tag == DT_SYMTAB) symbols = d->d_un.d_ptr;
    else if (d->d_tag == DT_STRTAB) names = d->d_un.d_ptr;
    else if (d->d_tag == DT_GNU_HASH) gnu = d->d_un.d_ptr;
    else if (d->d_tag == DT_HASH) sysv = d->d_un.d_ptr;
    else if (d->d_tag == DT_SONAME) { soname = d->d_un.d_val; has_soname = 1; }
    else if (d->d_tag == DT_VERSYM) versions = d->d_un.d_ptr;
    else if (d->d_tag == DT_VERDEF) defined = d->d_un.d_ptr;
    else if (d->d_tag == DT_VERDEFNUM) defined_count = d->d_un.d_val;
  }
  /* glibc rewrites these to addresses, except in a read-only dynamic section
   * (the vDSO's), where they are still offsets. */
#define REPRO_AT(p) ((p) == 0 ? 0 : (p) < object->l_addr ? \
                     (p) + object->l_addr : (p))
  out->symbols = (const ElfW(Sym) *)REPRO_AT(symbols);
  out->names = (const char *)REPRO_AT(names);
  out->gnu = (const uint32_t *)REPRO_AT(gnu);
  out->sysv = (const uint32_t *)REPRO_AT(sysv);
  out->versions = (const ElfW(Half) *)REPRO_AT(versions);
  out->defined_versions = (const ElfW(Verdef) *)REPRO_AT(defined);
  out->defined_version_count = defined_count;
#undef REPRO_AT
  out->soname = has_soname && out->names != NULL ? out->names + soname : "";
}

static int repro_linux_is_function(const ElfW(Sym) *sym) {
  int type = sym->st_info & 0xf;
  return type == STT_FUNC || type == STT_GNU_IFUNC || type == STT_NOTYPE;
}

/* Whether symbol `index` has the version asked for: NULL any, "" the one that
 * a lookup without a version finds, else the one of that name.
 * https://refspecs.linuxfoundation.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic/symversion.html */
static int repro_linux_version_fits(const repro_linux_symbols *in,
                                    uint32_t index, const char *version) {
  if (version == NULL || in->versions == NULL) return 1;
  if (version[0] == '\0') return (in->versions[index] & 0x8000) == 0;
  const char *at = (const char *)in->defined_versions;
  for (unsigned long v = 0; at != NULL && v < in->defined_version_count; ++v) {
    const ElfW(Verdef) *defined = (const ElfW(Verdef) *)at;
    if (defined->vd_ndx == (in->versions[index] & 0x7fff))
      return repro_linux_same_text(
          in->names + ((const ElfW(Verdaux) *)(at + defined->vd_aux))->vda_name,
          version);
    if (defined->vd_next == 0) break;
    at += defined->vd_next;
  }
  return 0;
}

/* The object's definition of `name` as a function in that version, or NULL. */
static const ElfW(Sym) *repro_linux_definition(const repro_linux_symbols *in,
                                               const char *name,
                                               const char *version) {
  if (in->gnu != NULL) {
    /* https://flapenguin.me/elf-dt-gnu-hash; binutils, bfd/elflink.c */
    uint32_t h = 5381;
    for (const unsigned char *c = (const unsigned char *)name; *c; ++c)
      h = h * 33 + *c;
    const uint32_t buckets = in->gnu[0], first = in->gnu[1],
                   words = in->gnu[2], shift = in->gnu[3];
    if (buckets == 0 || words == 0) return NULL;
    const ElfW(Addr) *bloom = (const ElfW(Addr) *)(in->gnu + 4);
    const unsigned bits = sizeof(ElfW(Addr)) * 8;
    const ElfW(Addr) word = bloom[(h / bits) % words];
    if (((word >> (h % bits)) & (word >> ((h >> shift) % bits)) & 1) == 0)
      return NULL;
    const uint32_t *bucket = (const uint32_t *)(bloom + words);
    const uint32_t *chain = bucket + buckets;
    uint32_t i = bucket[h % buckets];
    if (i < first) return NULL;
    for (;; ++i) {
      const uint32_t c = chain[i - first];
      if ((c | 1) == (h | 1) && in->symbols[i].st_shndx != SHN_UNDEF &&
          repro_linux_version_fits(in, i, version) &&
          repro_linux_is_function(&in->symbols[i]) &&
          repro_linux_same_text(in->names + in->symbols[i].st_name, name))
        return &in->symbols[i];
      if (c & 1) return NULL;
    }
  }
  /* https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.dynamic.html#hash */
  uint32_t h = 0;
  for (const unsigned char *c = (const unsigned char *)name; *c; ++c) {
    h = (h << 4) + *c;
    const uint32_t high = h & 0xf0000000u;
    if (high != 0) h ^= high >> 24;
    h &= ~high;
  }
  const uint32_t buckets = in->sysv[0], entries = in->sysv[1];
  if (buckets == 0) return NULL;
  for (uint32_t i = in->sysv[2 + h % buckets], seen = 0;
       i != 0 && i < entries && seen < entries;
       i = in->sysv[2 + buckets + i], ++seen)
    if (in->symbols[i].st_shndx != SHN_UNDEF &&
          repro_linux_version_fits(in, i, version) &&
        repro_linux_is_function(&in->symbols[i]) &&
        repro_linux_same_text(in->names + in->symbols[i].st_name, name))
      return &in->symbols[i];
  return NULL;
}

/* Whether the object defines `name` as a function. */
static int repro_linux_defines(const repro_linux_symbols *in,
                               const char *name) {
  return repro_linux_definition(in, name, NULL) != NULL;
}

/* The number of entries of this image's own symbol table. */
static uint32_t repro_linux_symbol_count(const repro_linux_symbols *in) {
  if (in->sysv != NULL) return in->sysv[1];
  const uint32_t buckets = in->gnu[0], first = in->gnu[1];
  const uint32_t *bucket =
    (const uint32_t *)((const ElfW(Addr) *)(in->gnu + 4) + in->gnu[2]);
  const uint32_t *chain = bucket + buckets;
  uint32_t last = 0;
  for (uint32_t b = 0; b < buckets; ++b)
    if (bucket[b] > last) last = bucket[b];
  if (last < first) return first;
  while ((chain[last - first] & 1) == 0) ++last;
  return last + 1;
}

/* The C runtime's own objects: they define what this image calls, and need no
 * initializer for it. By SONAME, and by a version named GLIBC_ that they
 * define, which a library that only took the name does not have. */
static int repro_linux_c_runtime(const repro_linux_symbols *object) {
  const char *soname = object->soname;
  static const char names[][24] = {
    "libc.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1", "libm.so.6",
    "ld-linux-x86-64.so.2", "ld-linux-armhf.so.3", "ld-linux-aarch64.so.1",
    "ld-linux.so.2", "ld-linux.so.3", "linux-vdso.so.1", "linux-gate.so.1"};
  for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
    if (repro_linux_same_text(soname, names[i])) {
      if (soname[0] == 'l' && soname[5] == '-') return 1;  /* the vDSO */
      const char *at = (const char *)object->defined_versions;
      for (unsigned long v = 0; at != NULL && v < object->defined_version_count;
           ++v) {
        const ElfW(Verdef) *version = (const ElfW(Verdef) *)at;
        const ElfW(Verdaux) *aux =
            (const ElfW(Verdaux) *)(at + version->vd_aux);
        const char *name = object->names + aux->vda_name;
        if (name[0] == 'G' && name[1] == 'L' && name[2] == 'I' &&
            name[3] == 'B' && name[4] == 'C' && name[5] == '_')
          return 1;
        if (version->vd_next == 0) break;
        at += version->vd_next;
      }
      return 0;
    }
  return 0;
}

/* Whether this image is a start-up object of the program: on the loader's
 * list for the base namespace (the first `_r_debug`), before any code of the
 * program ran that could have changed it. */
static const struct link_map *repro_linux_own_start_entry(void) {
  for (const struct link_map *m = _r_debug.r_map; m != NULL; m = m->l_next)
    if (m->l_ld == _DYNAMIC) return m;
  return NULL;
}

/* Whether an object other than the C runtime defines a function this image
 * reaches: one it imports (the executable's definition wins too), or one it
 * interposes and forwards to the next definition. An object whose symbols
 * cannot be looked up counts as one.
 *
 * The allocator is none of those names (this image has its own,
 * linux_private_heap.c), but libc allocates for this image's calls, a stream's
 * buffer or a failed dlsym's message, through the program's definition. A
 * library's counts. The executable's does not: the loader initialises the
 * executable last, so its allocator already has to serve every library's
 * initializer before its own runs (rustc's official build links jemalloc in
 * that way). */
static int repro_linux_foreign_interposer(const struct link_map *self) {
  repro_linux_symbols own;
  repro_linux_symbols_of(self, &own);
  if (own.symbols == NULL || own.names == NULL ||
      (own.gnu == NULL && own.sysv == NULL))
    return 1;
  const uint32_t count = repro_linux_symbol_count(&own);
  for (const struct link_map *m = _r_debug.r_map; m != NULL; m = m->l_next) {
    if (m == self || m->l_ld == NULL) continue;
    repro_linux_symbols other;
    repro_linux_symbols_of(m, &other);
    if (repro_linux_c_runtime(&other)) continue;
    const int executable = m == _r_debug.r_map;
    if (other.symbols == NULL || other.names == NULL ||
        (other.gnu == NULL && other.sysv == NULL)) {
      if (executable) continue;   /* it exports nothing */
      return 1;
    }
    static const char allocator[][20] = {
      "malloc", "free", "calloc", "realloc", "memalign", "aligned_alloc",
      "posix_memalign", "malloc_usable_size"};
    for (unsigned i = 0;
         !executable && i < sizeof(allocator) / sizeof(allocator[0]); ++i)
      if (repro_linux_defines(&other, allocator[i])) return 1;
    for (uint32_t i = 1; i < count; ++i) {
      const ElfW(Sym) *sym = &own.symbols[i];
      if (!repro_linux_is_function(sym) ||
          (executable && sym->st_shndx != SHN_UNDEF))
        continue;
      if (repro_linux_defines(&other, own.names + sym->st_name)) return 1;
    }
  }
  return 0;
}

/* HOOK LIBRARIES BEHIND THIS IMAGE. A start-up object behind this image that
 * defines a function this image hooks is followed by the hook runtime, or, for
 * a function it does not follow, reported as an event loss. The functions are
 * all that this image exports, less those that record nothing and those such a
 * library does not forward; the exceptions are named, and the list is checked
 * against the exports, by
 * tests/linux/test_io_mon_hook_library_beside_shim.nim. */
static const char repro_linux_evidence_functions[][24] = {
  "open", "open64", "openat", "openat64", "creat", "creat64", "__open_2",
  "__open64_2", "__openat_2", "__openat64_2", "fopen", "fopen64",
  "fdopendir", "opendir", "readdir", "readdir64", "scandir", "scandir64",
  "glob", "glob64", "__glob64_time64", "read", "pread", "pread64", "readv",
  "preadv", "preadv64", "fread", "__read_chk", "__pread_chk",
  "__pread64_chk", "write", "close", "fclose", "closedir", "stat", "stat64",
  "lstat", "lstat64", "fstatat", "fstatat64", "statx", "__xstat", "__lxstat",
  "__stat64_time64", "__lstat64_time64", "__fstatat64_time64", "access",
  "faccessat", "readlink", "readlinkat", "__readlink_chk",
  "__readlinkat_chk", "realpath", "__realpath_chk", "canonicalize_file_name",
  "link", "linkat", "symlink", "symlinkat", "rename", "renameat",
  "renameat2", "unlink", "unlinkat", "remove", "mkdir", "mkdirat", "rmdir",
  "truncate", "truncate64", "mkstemp", "mkstemp64", "mkstemps", "mkstemps64",
  "mkostemp", "mkostemp64", "mkostemps", "mkostemps64", "mkdtemp",
  "sendfile", "sendfile64", "copy_file_range", "splice", "connect", "pipe",
  "pipe2", "socketpair", "eventfd", "signalfd", "timerfd_create", "mmap",
  "mmap64", "mremap", "munmap", "mprotect", "pkey_mprotect", "dlopen",
  "dlmopen", "dlsym", "dlvsym", "getenv", "uname", "sysconf", "clock_gettime",
  "__clock_gettime64", "gettimeofday", "time", "__time64", "getrandom",
  "getentropy", "syscall", "fork", "_Fork", "clone", "execve", "execv",
  "execvp", "execvpe", "execl", "execle", "execlp", "fexecve", "execveat",
  "posix_spawn", "posix_spawnp", "pidfd_spawn", "pidfd_spawnp", "system",
  "popen", "pclose", "wordexp", "wait", "waitpid", "wait3", "wait4",
  "waitid", "_exit", "_Exit"};

/* Which of them the hook runtime follows through such a library
 * (linux_preload_runtime.nim, "Hook libraries beside the shim"): the program's
 * call is recorded once, and the library's own calls too. */
extern int ct_linux_preload_next_handles(const char *name)
    __attribute__((visibility("hidden")));

static const int repro_linux_evidence_count =
  sizeof(repro_linux_evidence_functions) /
  sizeof(repro_linux_evidence_functions[0]);

__attribute__((visibility("hidden")))
int ct_linux_preload_evidence_function(const char *name) {
  for (int i = 0; i < repro_linux_evidence_count; ++i)
    if (repro_linux_same_text(repro_linux_evidence_functions[i], name))
      return 1;
  return 0;
}

static int repro_linux_searchable(const repro_linux_symbols *object) {
  return object->symbols != NULL && object->names != NULL &&
         (object->gnu != NULL || object->sysv != NULL);
}

/* The first such function the object defines, NULL when there is none. With
 * `unfollowed`, the first the hook runtime does not follow. */
static const char *repro_linux_hooks(const repro_linux_symbols *object,
                                     int unfollowed) {
  for (int i = 0; i < repro_linux_evidence_count; ++i) {
    const char *name = repro_linux_evidence_functions[i];
    if (repro_linux_defines(object, name) &&
        !(unfollowed && ct_linux_preload_next_handles(name)))
      return name;
  }
  return NULL;
}

static int repro_linux_is_shim(const repro_linux_symbols *object) {
  return repro_linux_defines(object, "repro_linux_monitor_shim_image_marker");
}

/* The last start-up object on the loader's list, taken when this image is
 * initialised: what `dlopen` loads later is appended after it. */
static const struct link_map *repro_linux_last_start_object = NULL;

static void repro_linux_note_start_objects(void) {
  const struct link_map *last = _r_debug.r_map;
  while (last != NULL && last->l_next != NULL) last = last->l_next;
  const struct link_map *none = NULL;
  __atomic_compare_exchange_n(&repro_linux_last_start_object, &none, last, 0,
                              __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

/* 1: a start-up object behind this image; 2: one loaded later; 0: neither. */
static int repro_linux_place(const struct link_map *object) {
  if (__atomic_load_n(&repro_linux_last_start_object, __ATOMIC_ACQUIRE) == NULL)
    repro_linux_note_start_objects();
  const struct link_map *last =
      __atomic_load_n(&repro_linux_last_start_object, __ATOMIC_ACQUIRE);
  const struct link_map *self = repro_linux_own_start_entry();
  if (self == NULL) return 0;
  int place = 1, behind = 0;
  for (const struct link_map *m = _r_debug.r_map; m != NULL; m = m->l_next) {
    if (m == object) return place == 2 ? 2 : behind;
    if (m == self) behind = 1;
    if (m == last) place = 2;
  }
  return 0;
}

/* Every start-up object behind this image that the hook runtime cannot follow
 * in full, by index: 1 with its path and the function that is the reason, 0
 * when there is none. Reads the loader's list and symbol tables only. */
static int repro_linux_find_library_behind(int index, char **path,
                                           char **function) {
  const struct link_map *self = repro_linux_own_start_entry();
  if (self == NULL) return 0;
  for (const struct link_map *m = self->l_next; m != NULL; m = m->l_next) {
    if (m->l_ld == NULL) continue;
    repro_linux_symbols other;
    repro_linux_symbols_of(m, &other);
    const char *found = "unknown";        /* its symbols cannot be looked up */
    if (repro_linux_searchable(&other)) {
      if (repro_linux_c_runtime(&other) || repro_linux_is_shim(&other))
        continue;           /* another copy of this image is standing down */
      found = repro_linux_hooks(&other, 1);
    }
    if (found == NULL || index-- > 0) continue;
    *path = m->l_name != NULL ? m->l_name : (char *)"";
    *function = (char *)found;
    return 1;
  }
  return 0;
}

/* For the hook runtime: whether a start-up library behind this image defines
 * a function this image hooks. */
static int repro_linux_find_library_present(void) {
  const struct link_map *self = repro_linux_own_start_entry();
  if (self == NULL) return 0;
  for (const struct link_map *m = self->l_next; m != NULL; m = m->l_next) {
    repro_linux_symbols other;
    if (m->l_ld == NULL) continue;
    repro_linux_symbols_of(m, &other);
    if (repro_linux_searchable(&other) && !repro_linux_c_runtime(&other) &&
        !repro_linux_is_shim(&other) && repro_linux_hooks(&other, 0) != NULL)
      return 1;
  }
  return 0;
}

/* The hook library that holds `address`, when its next lookups pass this
 * image by: it is behind this image, or was loaded later. */
static int repro_linux_is_hook_library(const struct link_map *map) {
  if (repro_linux_place(map) == 0 || map->l_ld == NULL) return 0;
  repro_linux_symbols object;
  repro_linux_symbols_of(map, &object);
  return repro_linux_searchable(&object) && !repro_linux_c_runtime(&object) &&
         !repro_linux_is_shim(&object) &&
         repro_linux_hooks(&object, 0) != NULL;
}

/* For a hook library loaded later, why it cannot be followed in full, or
 * NULL. A start-up one is reported when this image initialises. */
static const char *repro_linux_find_late_gap(const struct link_map *map) {
  if (repro_linux_place(map) != 2) return NULL;
  repro_linux_symbols object;
  repro_linux_symbols_of(map, &object);
  return repro_linux_hooks(&object, 1);
}

/* 0 when the object has no such function, else the answer of
 * `ct_linux_preload_next_definition`. */
/* The kernel's image. The loader lists it and names it without a path, but no
 * lookup searches it. */
static int repro_linux_is_vdso(const struct link_map *object,
                               const repro_linux_symbols *in) {
  if (!repro_linux_same_text(in->soname, "linux-vdso.so.1") &&
      !repro_linux_same_text(in->soname, "linux-gate.so.1"))
    return 0;
  for (const char *c = object->l_name; c != NULL && *c != 0; ++c)
    if (*c == '/') return 0;
  return 1;
}

static int repro_linux_defined_at(const struct link_map *object,
                                  const char *name, const char *version,
                                  void **address) {
  repro_linux_symbols in;
  if (object->l_ld == NULL) return 0;
  repro_linux_symbols_of(object, &in);
  if (!repro_linux_searchable(&in) || repro_linux_is_vdso(object, &in))
    return 0;
  const ElfW(Sym) *found = repro_linux_definition(&in, name, version);
  if (found == NULL) return 0;
  if ((found->st_info & 0xf) == STT_GNU_IFUNC) return -1;
  *address = (void *)(object->l_addr + found->st_value);
  /* Another copy of this image only passes calls on. */
  return repro_linux_c_runtime(&in) || repro_linux_is_shim(&in) ? 1 : 2;
}

static const struct link_map *repro_linux_loaded_as(const char *needed) {
  for (const struct link_map *m = _r_debug.r_map; m != NULL; m = m->l_next) {
    repro_linux_symbols object;
    if (m->l_ld == NULL) continue;
    repro_linux_symbols_of(m, &object);
    if (repro_linux_same_text(object.soname, needed)) return m;
    const char *base = m->l_name != NULL ? m->l_name : "";
    for (const char *c = base; *c != '\0'; ++c)
      if (*c == '/') base = c + 1;
    if (repro_linux_same_text(base, needed) ||
        (m->l_name != NULL && repro_linux_same_text(m->l_name, needed)))
      return m;
  }
  return NULL;
}

/* The first definition on the loader's list from `from` to the last start-up
 * object. */
static int repro_linux_defined_from(const struct link_map *from,
                                    const char *name, const char *version,
                                    void **address) {
  const struct link_map *last =
      __atomic_load_n(&repro_linux_last_start_object, __ATOMIC_ACQUIRE);
  for (const struct link_map *m = from; m != NULL; m = m->l_next) {
    const int found = repro_linux_defined_at(m, name, version, address);
    if (found != 0) return found;
    if (m == last) break;
  }
  return 0;
}

/* The first definition among the objects `from` needs, breadth first
 * (dlopen(3), "dependency order"). */
static int repro_linux_defined_below(const struct link_map *from,
                                     const char *name, const char *version,
                                     void **address) {
  const struct link_map *queue[64];
  int count = 1;
  queue[0] = from;
  for (int at = 0; at < count; ++at) {
    if (at > 0) {
      const int found =
          repro_linux_defined_at(queue[at], name, version, address);
      if (found != 0) return found;
    }
    repro_linux_symbols object;
    if (queue[at]->l_ld == NULL) continue;
    repro_linux_symbols_of(queue[at], &object);
    if (object.names == NULL) continue;
    for (const ElfW(Dyn) *d = queue[at]->l_ld; d->d_tag != DT_NULL; ++d) {
      if (d->d_tag != DT_NEEDED) continue;
      const struct link_map *needed =
          repro_linux_loaded_as(object.names + d->d_un.d_val);
      int seen = needed == NULL;
      for (int i = 0; i < count && !seen; ++i) seen = queue[i] == needed;
      if (seen) continue;
      if (count == (int)(sizeof(queue) / sizeof(queue[0]))) return -1;
      queue[count++] = needed;
    }
  }
  return 0;
}

/* What the loader answers the object `map` (NULL: this image) for a lookup on
 * RTLD_NEXT (`next`) or RTLD_DEFAULT; see the declaration in
 * linux_preload_runtime.nim. A start-up object searches the start-up objects,
 * for the next one those after it. One loaded later searches them for the
 * default one, then itself and what it needs; for the next one, only what it
 * needs. */
static int repro_linux_find_definition_for(const struct link_map *from,
                                           int next, const char *name,
                                           const char *version,
                                           void **address) {
  if (from == NULL) from = repro_linux_own_start_entry();
  if (from == NULL) return 0;
  const int place = repro_linux_place(from);
  if (place != 2 && next)
    return from == __atomic_load_n(&repro_linux_last_start_object,
                                   __ATOMIC_ACQUIRE) ? 0
        : repro_linux_defined_from(from->l_next, name, version, address);
  if (!next) {
    int found = repro_linux_defined_from(_r_debug.r_map, name, version, address);
    if (found == 0 && place == 2)
      found = repro_linux_defined_at(from, name, version, address);
    if (found != 0 || place != 2) return found;
  }
  return repro_linux_defined_below(from, name, version, address);
}

/* The C runtime's definition: 1 with its address, -1 an IFUNC, 0 none. */
static int repro_linux_runtime_definition(const char *name, void **address) {
  int answer = 0;
  for (const struct link_map *m = _r_debug.r_map; m != NULL; m = m->l_next) {
    repro_linux_symbols object;
    if (m->l_ld == NULL) continue;
    repro_linux_symbols_of(m, &object);
    if (!repro_linux_searchable(&object) || !repro_linux_c_runtime(&object))
      continue;
    const int found = repro_linux_defined_at(m, name, "", address);
    if (found == 1) return 1;
    if (found != 0) answer = -1;
  }
  return answer;
}

/* THE LOADER'S LIST IS READ UNDER THE LOADER'S LOCK. dlclose in another thread
 * unlinks an object, unmaps it and frees its entry. It does so under the lock
 * that dl_iterate_phdr(3) holds while it calls back, and dlopen adds an object
 * under it, so the questions below, which the program's threads reach while it
 * runs, are answered inside such a callback. There no other lock is taken and
 * nothing is recorded. What only this image's start-up reads, before the
 * program has threads, is read without it.
 *
 * It is the C runtime's own dl_iterate_phdr: a preloaded library's could look
 * up the next one, and come back here. The C runtime is a start-up object, and
 * those are never unloaded, so finding it needs no lock.
 *
 * glibc's fork() does not reset this lock in the child. One that another
 * thread held at the fork is held there for ever, and the list cannot change
 * any more: it is read without the lock. When that is not known, a fork child
 * of one thread, which has nobody to exclude, does the same.
 *
 * Two limits. A fork in the middle of another thread's dlclose leaves the
 * child a half-changed list, and reading it can crash. And a lookup from a
 * hook library waits for a thread that stands in a callback of
 * dl_iterate_phdr, which the loader's own lookup does not. */
extern int ct_linux_loader_lock_orphaned(void)
    __attribute__((visibility("hidden")));

static int repro_linux_one_thread(void) {
  struct statx tasks;                    /* a directory per thread, and two */
  return repro_raw_syscall6(SYS_statx, AT_FDCWD, (long)"/proc/self/task", 0,
                            STATX_NLINK, (long)&tasks, 0) == 0 &&
         (tasks.stx_mask & STATX_NLINK) != 0 && tasks.stx_nlink == 3;
}

enum repro_linux_list_question {
  REPRO_LIST_BEHIND, REPRO_LIST_PRESENT, REPRO_LIST_HOOK_LIBRARY,
  REPRO_LIST_LATE_GAP, REPRO_LIST_DEFINITION, REPRO_LIST_RUNTIME
};
typedef struct {
  enum repro_linux_list_question question;
  const struct link_map *map;
  int number;                            /* the index, or `next` */
  const char *name, *version;
  void **address;
  char **path, **function;
  int asked, answer;
  const char *gap;
} repro_linux_list_query;

static int repro_linux_answer_from_list(struct dl_phdr_info *info, size_t size,
                                        void *data) {
  (void)info; (void)size;
  repro_linux_list_query *q = (repro_linux_list_query *)data;
  q->asked = 1;
  switch (q->question) {
  case REPRO_LIST_BEHIND:
    q->answer = repro_linux_find_library_behind(q->number, q->path, q->function);
    break;
  case REPRO_LIST_PRESENT:
    q->answer = repro_linux_find_library_present();
    break;
  case REPRO_LIST_HOOK_LIBRARY:
    q->answer = repro_linux_is_hook_library(q->map);
    break;
  case REPRO_LIST_LATE_GAP:
    q->gap = repro_linux_find_late_gap(q->map);
    break;
  case REPRO_LIST_DEFINITION:
    q->answer = repro_linux_find_definition_for(q->map, q->number, q->name,
                                                q->version, q->address);
    break;
  case REPRO_LIST_RUNTIME:
    q->answer = repro_linux_runtime_definition(q->name, q->address);
    break;
  }
  return 1;                              /* once, not for each object */
}

static int repro_linux_ask_list(repro_linux_list_query *q) {
  typedef int (*iterate_fn)(int (*)(struct dl_phdr_info *, size_t, void *),
                            void *);
  static void *iterate = NULL;
  void *real = __atomic_load_n(&iterate, __ATOMIC_ACQUIRE);
  if (real == NULL &&
      repro_linux_runtime_definition("dl_iterate_phdr", &real) == 1)
    __atomic_store_n(&iterate, real, __ATOMIC_RELEASE);
  const int orphaned = ct_linux_loader_lock_orphaned();
  if (real != NULL && orphaned != 1 &&
      !(orphaned != 0 && repro_linux_one_thread()))
    ((iterate_fn)real)(repro_linux_answer_from_list, q);
  if (!q->asked) repro_linux_answer_from_list(NULL, 0, q);
  return q->answer;
}

__attribute__((visibility("hidden")))
int repro_linux_hook_library_behind(int index, char **path, char **function) {
  repro_linux_list_query q = {.question = REPRO_LIST_BEHIND, .number = index,
                              .path = path, .function = function};
  return repro_linux_ask_list(&q);
}

__attribute__((visibility("hidden")))
int ct_linux_preload_hook_library_present(void) {
  repro_linux_list_query q = {.question = REPRO_LIST_PRESENT};
  return repro_linux_ask_list(&q);
}

/* dladdr1 takes the loader's other lock, so it is called before this one. */
__attribute__((visibility("hidden")))
const void *ct_linux_preload_hook_library_of(const void *address) {
  Dl_info info;
  struct link_map *map = NULL;
  if (!dladdr1(address, &info, (void **)&map, RTLD_DL_LINKMAP) || map == NULL)
    return NULL;
  repro_linux_list_query q = {.question = REPRO_LIST_HOOK_LIBRARY, .map = map};
  return repro_linux_ask_list(&q) ? map : NULL;
}

__attribute__((visibility("hidden")))
const char *ct_linux_preload_late_hook_gap(const void *library) {
  repro_linux_list_query q = {.question = REPRO_LIST_LATE_GAP,
                              .map = (const struct link_map *)library};
  (void)repro_linux_ask_list(&q);
  return q.gap;
}

__attribute__((visibility("hidden")))
int ct_linux_preload_definition_for(const void *map, int next, const char *name,
                                    const char *version, void **address) {
  repro_linux_list_query q = {.question = REPRO_LIST_DEFINITION,
                              .map = (const struct link_map *)map,
                              .number = next, .name = name, .version = version,
                              .address = address};
  return repro_linux_ask_list(&q);
}

__attribute__((visibility("hidden")))
void *ct_linux_preload_runtime_definition(const char *name) {
  void *address = NULL;
  repro_linux_list_query q = {.question = REPRO_LIST_RUNTIME, .name = name,
                              .address = &address};
  return repro_linux_ask_list(&q) == 1 ? address : NULL;
}

__attribute__((visibility("hidden")))
int ct_linux_preload_runtime_defines(const char *name) {
  void *address = NULL;
  repro_linux_list_query q = {.question = REPRO_LIST_RUNTIME, .name = name,
                              .address = &address};
  return repro_linux_ask_list(&q) != 0;
}

/* The function of the list above whose code is at `address` in the C runtime,
 * or NULL: the C runtime gives many of them a second name (`__open`). */
__attribute__((visibility("hidden")))
const char *ct_linux_preload_evidence_at(const void *address) {
  static void *at[sizeof(repro_linux_evidence_functions) /
                  sizeof(repro_linux_evidence_functions[0])];
  static int known = 0;
  if (address == NULL) return NULL;
  if (!__atomic_load_n(&known, __ATOMIC_ACQUIRE)) {
    for (int i = 0; i < repro_linux_evidence_count; ++i)
      __atomic_store_n(&at[i], ct_linux_preload_runtime_definition(
                                 repro_linux_evidence_functions[i]),
                       __ATOMIC_RELAXED);
    __atomic_store_n(&known, 1, __ATOMIC_RELEASE);
  }
  for (int i = 0; i < repro_linux_evidence_count; ++i)
    if (__atomic_load_n(&at[i], __ATOMIC_RELAXED) == address)
      return repro_linux_evidence_functions[i];
  return NULL;
}

/* THE VERSIONED LOOKUP. dlvsym(3) answers a pseudo-handle relative to its
 * caller, as dlsym does, so this image's definition is an entry stub that ends
 * in a jump to the C runtime's (linux_preload_runtime.nim, "RTLD_NEXT and
 * RTLD_DEFAULT are answered relative to the caller"). Only a hook library's
 * lookup of a function this image hooks is answered here. This image itself
 * calls the C runtime's through `ct_linux_preload_runtime_dlvsym`. */
extern void *ct_linux_preload_versioned_answer(void *handle, const char *name,
                                               const char *version,
                                               const void *caller,
                                               void *real_dlvsym)
    __attribute__((visibility("hidden")));
__attribute__((visibility("hidden"), used))
void *ct_linux_preload_dlvsym_entry_real = NULL;

__attribute__((visibility("hidden")))
void *ct_linux_preload_runtime_dlvsym(void) {
  void *real =
      __atomic_load_n(&ct_linux_preload_dlvsym_entry_real, __ATOMIC_ACQUIRE);
  if (real == NULL) {
    real = ct_linux_preload_runtime_definition("dlvsym");
    __atomic_store_n(&ct_linux_preload_dlvsym_entry_real, real,
                     __ATOMIC_RELEASE);
  }
  return real;
}

__attribute__((visibility("hidden"), used))
void *ct_linux_preload_versioned_lookup(void *handle, const char *name,
                                        const char *version,
                                        const void *caller) {
  int saved_errno = errno;
  void *answer = ct_linux_preload_versioned_answer(
      handle, name, version, caller, ct_linux_preload_runtime_dlvsym());
  errno = saved_errno;
  return answer;
}

#if defined(__x86_64__)
__asm__(
  ".pushsection .text\n"
  ".globl ct_linux_preload_public_dlvsym\n"
  ".type ct_linux_preload_public_dlvsym, @function\n"
  "ct_linux_preload_public_dlvsym:\n"
  "  .cfi_startproc\n"
  "  endbr64\n"
  "  pushq %rdi\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  pushq %rsi\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  pushq %rdx\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  movq 24(%rsp), %rcx\n"
  "  call ct_linux_preload_versioned_lookup\n"
  "  popq %rdx\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  popq %rsi\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  popq %rdi\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  testq %rax, %rax\n"
  "  jnz 1f\n"
  "  movq ct_linux_preload_dlvsym_entry_real(%rip), %rax\n"
  "  testq %rax, %rax\n"
  "  jz 1f\n"
  "  jmp *%rax\n"
  "1:\n"
  "  ret\n"
  "  .cfi_endproc\n"
  ".size ct_linux_preload_public_dlvsym, .-ct_linux_preload_public_dlvsym\n"
  ".popsection\n");
#elif defined(__aarch64__)
__asm__(
  ".pushsection .text\n"
  ".globl ct_linux_preload_public_dlvsym\n"
  ".type ct_linux_preload_public_dlvsym, %function\n"
  ".p2align 2\n"
  "ct_linux_preload_public_dlvsym:\n"
  "  .cfi_startproc\n"
  "  hint #34\n"
  "  stp x29, x30, [sp, #-48]!\n"
  "  .cfi_def_cfa_offset 48\n"
  "  .cfi_offset 29, -48\n"
  "  .cfi_offset 30, -40\n"
  "  mov x29, sp\n"
  "  stp x0, x1, [sp, #16]\n"
  "  str x2, [sp, #32]\n"
  "  mov x3, x30\n"
  "  bl ct_linux_preload_versioned_lookup\n"
  "  mov x17, x0\n"
  "  ldp x0, x1, [sp, #16]\n"
  "  ldr x2, [sp, #32]\n"
  "  ldp x29, x30, [sp], #48\n"
  "  .cfi_def_cfa_offset 0\n"
  "  .cfi_restore 29\n"
  "  .cfi_restore 30\n"
  "  cbnz x17, 1f\n"
  "  adrp x16, ct_linux_preload_dlvsym_entry_real\n"
  "  ldr x16, [x16, #:lo12:ct_linux_preload_dlvsym_entry_real]\n"
  "  cbz x16, 1f\n"
  "  br x16\n"
  "1:\n"
  "  mov x0, x17\n"
  "  ret\n"
  "  .cfi_endproc\n"
  ".size ct_linux_preload_public_dlvsym, .-ct_linux_preload_public_dlvsym\n"
  ".popsection\n");
#elif defined(__arm__) && defined(__ARM_EABI__)
__asm__(
  ".pushsection .text\n"
  ".arm\n"
  ".globl ct_linux_preload_public_dlvsym\n"
  ".type ct_linux_preload_public_dlvsym, %function\n"
  ".p2align 2\n"
  "ct_linux_preload_public_dlvsym:\n"
  "  push {r0, r1, r2, lr}\n"
  "  mov r3, lr\n"
  "  bl ct_linux_preload_versioned_lookup\n"
  "  mov r12, r0\n"
  "  pop {r0, r1, r2, lr}\n"
  "  cmp r12, #0\n"
  "  bne 1f\n"
  "  ldr r12, 3f\n"
  "0:\n"
  "  add r12, pc, r12\n"
  "  ldr r12, [r12]\n"
  "  cmp r12, #0\n"
  "  bxne r12\n"
  "1:\n"
  "  mov r0, r12\n"
  "  bx lr\n"
  "  .p2align 2\n"
  "3:\n"
  "  .word ct_linux_preload_dlvsym_entry_real - (0b + 8)\n"
  ".size ct_linux_preload_public_dlvsym, .-ct_linux_preload_public_dlvsym\n"
  ".popsection\n");
#endif
#if defined(__aarch64__)
#define REPRO_DLVSYM_BASE "GLIBC_2.17"
#elif defined(__arm__)
#define REPRO_DLVSYM_BASE "GLIBC_2.4"
#else
#define REPRO_DLVSYM_BASE "GLIBC_2.2.5"
#endif
#if defined(__x86_64__) || defined(__aarch64__) || \
    (defined(__arm__) && defined(__ARM_EABI__))
__asm__(
  ".globl ct_linux_preload_public_dlvsym_base\n"
  ".type ct_linux_preload_public_dlvsym_base, %function\n"
  ".set ct_linux_preload_public_dlvsym_base, ct_linux_preload_public_dlvsym\n"
  ".globl ct_linux_preload_public_dlvsym_2_34\n"
  ".type ct_linux_preload_public_dlvsym_2_34, %function\n"
  ".set ct_linux_preload_public_dlvsym_2_34, ct_linux_preload_public_dlvsym\n"
  ".symver ct_linux_preload_public_dlvsym_base,dlvsym@" REPRO_DLVSYM_BASE "\n"
  ".symver ct_linux_preload_public_dlvsym_2_34,dlvsym@@GLIBC_2.34\n");
#endif

/* `ct_linux_preload_image_active`'s answer, from the loader's list, which is
 * the global scope's order at start-up. A waiting image decides it here: a
 * library's constructor can reach an interposer of this image before the
 * object whose `dlopen` that lookup would call is set up. */
static void repro_linux_decide_image_from_list(const struct link_map *self) {
  const struct link_map *m = _r_debug.r_map;
  for (; m != NULL && m != self; m = m->l_next) {
    repro_linux_symbols other;
    if (m->l_ld == NULL) continue;
    repro_linux_symbols_of(m, &other);
    if (other.symbols != NULL && other.names != NULL &&
        (other.gnu != NULL || other.sysv != NULL) &&
        repro_linux_defines(&other, "repro_linux_monitor_shim_image_marker"))
      break;
  }
  __atomic_store_n(&repro_linux_image_state, m == self
      ? REPRO_LINUX_IMAGE_ACTIVE : REPRO_LINUX_IMAGE_STANDING_DOWN,
    __ATOMIC_RELEASE);
}
#endif

static void repro_linux_prearm_mark(void);

__attribute__((constructor(101)))
static void repro_linux_mark_own_init_thread(int argc, char **argv,
                                             char **envp) {
  (void)argc; (void)argv; (void)envp;
#if defined(__GLIBC__) && !defined(IO_MON_LINKER_LACKS_INIT_FIRST)
  extern char *program_invocation_name;
  const int named = argv != NULL && argv[0] != NULL;
  repro_linux_note_start_objects();
  if (__environ == NULL && envp != NULL &&
      (program_invocation_name == NULL || program_invocation_name[0] == 0)) {
    const struct link_map *self = repro_linux_own_start_entry();
    if (self != NULL && repro_linux_foreign_interposer(self)) {
      repro_linux_start_waits = 1;
      repro_linux_decide_image_from_list(self);
      /* Until it initialises, the process is unrecorded: say so on disk now,
       * for an image that ends first or whose start code never gets here. */
      if (__atomic_load_n(&repro_linux_image_state, __ATOMIC_ACQUIRE) ==
          REPRO_LINUX_IMAGE_ACTIVE)
        repro_linux_prearm_mark();
      return;
    }
    __environ = envp;
    repro_linux_c_runtime_pending = 1;
    /* An image that dlmopen loaded finds a new C runtime uninitialised, but
     * the program ran before it. */
    repro_linux_initialized_first = self != NULL && named;
  }
#endif
  repro_linux_own_init_thread = 1;
}

/* Whether this image was initialised before every other start-up object
 * (above), as far as the C runtime shows it. */
__attribute__((visibility("hidden")))
int repro_linux_ran_first(void) { return repro_linux_initialized_first; }

/* Whether the C runtime was not initialised yet when this image's
 * initialisation began. */
__attribute__((visibility("hidden")))
int repro_linux_c_runtime_uninitialized(void) {
  return repro_linux_c_runtime_pending;
}

/* Why it was not, for the start-up loss's detail; "" when it was. */
__attribute__((visibility("hidden")))
const char *repro_linux_not_first_reason(void) {
#ifdef IO_MON_LINKER_LACKS_INIT_FIRST
  return "; this shim was linked without -z initfirst, so the program's "
         "libraries are initialised before it";
#else
  if (repro_linux_start_waits)
    return "; another library or the executable defines a libc function this "
           "shim calls, so the shim waited for the libraries' initializers";
  return repro_linux_initialized_first ? ""
    : "; the loader did not initialise this shim before the program's "
      "libraries";
#endif
}

__attribute__((visibility("hidden")))
int ct_linux_preload_unarmed_program_call(void) {
  if (__atomic_load_n(&repro_linux_hooks_armed, __ATOMIC_ACQUIRE)) return 0;
  return !repro_linux_own_init_thread;
}

/* THE PRE-ARMING LOSS FILE: what was forwarded before arming survives the
 * image ending first. The counted calls and the kept keys live in this
 * image's memory until its initialisation reports or records them, and an
 * image can end before that: an exec (by any route, the raw instruction
 * included), an exit or a kill from a library initializer. So, as for an
 * armed inline loss (linux_preload_runtime.nim, "AN ARMED LOSS"), the loss
 * is written down BEFORE it can happen and retracted once it did not: the
 * first program call this process forwards before arming creates an empty
 * "repro-monitor-<pid>-p<nonce>-prearm-loss.iomon-frag" in the run's
 * fragment directory, and the initialisation unlinks it after recording the
 * kept keys and publishing the counted calls' loss in-band
 * (`retractPrearmLoss`). The merge reads a file left behind as event loss
 * (writer.nim, `PrearmLossSuffix`). Nothing the program passes to an exec
 * reaches it.
 *
 * The nonce is the image's AT_RANDOM bytes, so an image never takes over or
 * unlinks the file of an earlier image of the same pid (the process keeps
 * its pid across exec). The directory is read from /proc/self/environ, the
 * environment the kernel handed this image, not from `environ`, which a
 * library initialised before the shim can change. Raw system calls and
 * static buffers only: this runs inside a foreign constructor. */
#include <sys/auxv.h>
static long repro_linux_prearm_pid = 0;     /* the process that claimed it */
static int repro_linux_prearm_created = 0;  /* that claim created the file */
static char repro_linux_prearm_path[4096 + 96];

/* The value of `name` (with its '=') in the kernel-provided environment,
 * into `out`. 1 when found and it fits. */
static int repro_linux_initial_env_value(const char *name, char *out,
                                         size_t cap) {
  static char chunk[4096];
  long fd = repro_raw_syscall6(SYS_openat, AT_FDCWD,
                               (long)"/proc/self/environ",
                               O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  size_t matched = 0, len = 0;
  int at_start = 1, in_value = 0, skipping = 0, found = 0, overflow = 0;
  for (;;) {
    long n = repro_raw_syscall6(SYS_read, fd, (long)chunk, (long)sizeof(chunk),
                                0, 0, 0);
    if (n <= 0) break;
    for (long i = 0; i < n && !found; ++i) {
      char c = chunk[i];
      if (in_value) {
        if (c == '\0') { found = 1; break; }
        if (len + 1 < cap) out[len++] = c; else overflow = 1;
        continue;
      }
      if (c == '\0') { matched = 0; at_start = 1; skipping = 0; continue; }
      if (skipping) continue;
      if (at_start || matched > 0) {
        at_start = 0;
        if (c == name[matched]) {
          if (name[++matched] == '\0') in_value = 1;
        } else {
          skipping = 1;
        }
      }
    }
    if (found) break;
  }
  if (in_value) found = 1;
  repro_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  out[len] = '\0';
  return found && !overflow && len > 0;
}

static void repro_linux_prearm_append(char *out, size_t *at, size_t cap,
                                      const char *text) {
  while (*text != '\0' && *at + 1 < cap) out[(*at)++] = *text++;
  out[*at] = '\0';
}

static void repro_linux_prearm_mark(void) {
  long pid = repro_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long claimed = __atomic_load_n(&repro_linux_prearm_pid, __ATOMIC_ACQUIRE);
  if (claimed == pid) return;
  /* One thread per process creates it; a fork child (another pid) claims
   * again for itself. */
  if (!__atomic_compare_exchange_n(&repro_linux_prearm_pid, &claimed, pid, 0,
                                   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    return;
  repro_linux_prearm_created = 0;
  char *path = repro_linux_prearm_path;
  const size_t cap = sizeof(repro_linux_prearm_path);
  if (!repro_linux_initial_env_value("REPRO_MONITOR_FRAGMENT_DIR=", path,
                                     cap - 96) || path[0] != '/')
    return;
  size_t at = 0;
  while (path[at] != '\0') ++at;
  char digits[24];
  int n = 0;
  unsigned long value = (unsigned long)pid;
  do { digits[n++] = (char)('0' + value % 10); value /= 10; } while (value);
  repro_linux_prearm_append(path, &at, cap, "/repro-monitor-");
  while (n > 0 && at + 1 < cap) path[at++] = digits[--n];
  path[at] = '\0';
  repro_linux_prearm_append(path, &at, cap, "-p");
  const unsigned char *random =
      (const unsigned char *)getauxval(AT_RANDOM);
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < 8 && at + 3 < cap; ++i) {
    unsigned char b = random != NULL ? random[i] : 0;
    path[at++] = hex[b >> 4];
    path[at++] = hex[b & 15];
  }
  path[at] = '\0';
  repro_linux_prearm_append(path, &at, cap, "-prearm-loss.iomon-frag");
  long r = repro_raw_syscall6(SYS_mknodat, AT_FDCWD, (long)path,
                              S_IFREG | 0600, 0, 0, 0);
  __atomic_store_n(&repro_linux_prearm_created, r == 0, __ATOMIC_RELEASE);
}

/* Unlink this process's pre-arming loss file, once what it stood for has
 * been recorded or reported in-band. Only the file this process created. */
__attribute__((visibility("hidden")))
void repro_linux_prearm_retract(void) {
  long pid = repro_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  if (__atomic_load_n(&repro_linux_prearm_pid, __ATOMIC_ACQUIRE) != pid ||
      !__atomic_load_n(&repro_linux_prearm_created, __ATOMIC_ACQUIRE))
    return;
  repro_raw_syscall6(SYS_unlinkat, AT_FDCWD, (long)repro_linux_prearm_path, 0,
                     0, 0, 0);
  __atomic_store_n(&repro_linux_prearm_created, 0, __ATOMIC_RELEASE);
}

__attribute__((visibility("hidden")))
void ct_linux_preload_note_unarmed_call(void) {
  repro_linux_prearm_mark();
  /* Saturating, at the native word (lock-free on every supported CPU, 32-bit
   * ARM included, so safe in a signal handler and in need of no libatomic): a
   * count that wrapped to zero would read as no loss. */
  unsigned long seen =
      __atomic_load_n(&repro_linux_unarmed_calls, __ATOMIC_RELAXED);
  while (seen != ~0UL &&
         !__atomic_compare_exchange_n(&repro_linux_unarmed_calls, &seen,
                                      seen + 1, 1, __ATOMIC_RELAXED,
                                      __ATOMIC_RELAXED)) {
  }
}

/* No libc call: this runs inside a foreign constructor, before this image
 * has initialised anything. A slot is reserved by one atomic add and
 * published by a release store of `ready`, so concurrent callers never share
 * a slot. */
__attribute__((visibility("hidden")))
void ct_linux_preload_defer_unarmed_key(int kind, const char *name,
                                        long number) {
  repro_linux_prearm_mark();
  /* Saturating at the native word: never wraps back onto a published slot. */
  unsigned long slot =
      __atomic_load_n(&repro_linux_deferred_reserved, __ATOMIC_RELAXED);
  while (slot != ~0UL &&
         !__atomic_compare_exchange_n(&repro_linux_deferred_reserved, &slot,
                                      slot + 1, 1, __ATOMIC_RELAXED,
                                      __ATOMIC_RELAXED)) {
  }
  if (slot >= REPRO_LINUX_DEFERRED_CAP) {
    ct_linux_preload_note_unarmed_call();
    return;
  }
  repro_linux_deferred_call *call = &repro_linux_deferred[slot];
  size_t length = 0;
  if (name != NULL) {
    while (name[length] != '\0' && length < REPRO_LINUX_DEFERRED_NAME - 1) {
      call->name[length] = name[length];
      ++length;
    }
    if (name[length] != '\0') {
      /* Too long to keep: published as kind 0, which the replay skips. */
      ct_linux_preload_note_unarmed_call();
      kind = 0;
    }
  }
  call->name[length] = '\0';
  call->kind = kind;
  call->number = number;
  __atomic_store_n(&call->ready, 1, __ATOMIC_RELEASE);
}

#include <sys/uio.h>

/* CALLS BEFORE ARMING. A read, a write or a stat a library initialised before this
 * image makes through syscall(2) (python's mimalloc reads
 * /proc/sys/vm/overcommit_memory and draws getrandom that way, to stay off
 * its own allocator) is forwarded at once and KEPT here: the call, its
 * result, the absolute path it named (made absolute against the directory it
 * was relative to, as the kernel resolved it then) and the path a descriptor
 * it read named. Once the shim records, each is classified exactly as an
 * armed call (`replayPrearmRawCalls`), marked as made before arming, so it is
 * in the capture. The same calls made through this image's public functions
 * are kept too (`ct_linux_preload_keep_unarmed_call`), and a connect with its
 * peer. Every call not listed in `repro_linux_prearm_kind` stays a counted
 * loss; so does a call whose path or descriptor cannot be
 * read back, and one the fixed-size table or arena cannot hold. The pre-
 * arming loss file (THE PRE-ARMING LOSS FILE) stands for the table until the
 * replay, so an image that ends before arming still reports it. */
#define REPRO_LINUX_PREARM_RAW_CAP 256
#define REPRO_LINUX_PREARM_ARENA (64 * 1024)
typedef struct {
  int ready;
  long number;
  long args[6];
  long result;
  long path_off;          /* absolute path in the arena, or -1 */
  int path_arg;           /* index of the path argument, or -1 */
  int dirfd_arg;          /* index of the directory argument, or -1 */
  int fd;                 /* the descriptor read, or the one an open made */
  long fd_off;            /* what `fd` named (kernel spelling), or -1 */
  int closed;             /* a later kept close named the open's descriptor */
} repro_linux_prearm_raw;
static repro_linux_prearm_raw repro_linux_prearm_raws[REPRO_LINUX_PREARM_RAW_CAP];
static unsigned long repro_linux_prearm_raw_reserved = 0;
static char repro_linux_prearm_arena[REPRO_LINUX_PREARM_ARENA];
static unsigned long repro_linux_prearm_arena_used = 0;

enum {
  REPRO_PREARM_NONE = 0,   /* not kept: counted */
  REPRO_PREARM_PATH,       /* a path argument (open, stat family) */
  REPRO_PREARM_FD,         /* reads or writes a descriptor */
  REPRO_PREARM_CLOSE,
  REPRO_PREARM_PLAIN       /* nothing to capture (getrandom, fstat) */
};

/* How a pre-arming syscall(2) call is kept, and where its path and
 * directory arguments are. */
static int repro_linux_prearm_kind(long number, const long args[6],
                                   int *path_arg, int *dirfd_arg) {
  *path_arg = -1;
  *dirfd_arg = -1;
  long flags = -1;
  switch (number) {
#ifdef SYS_open
  case SYS_open:
    *path_arg = 0; flags = args[1];
    break;
#endif
#ifdef SYS_openat
  case SYS_openat:
    *dirfd_arg = 0; *path_arg = 1; flags = args[2];
    break;
#endif
#ifdef SYS_stat
  case SYS_stat:
#endif
#ifdef SYS_lstat
  case SYS_lstat:
#endif
#ifdef SYS_access
  case SYS_access:
#endif
#ifdef SYS_readlink
  case SYS_readlink:
#endif
#ifdef SYS_stat64
  case SYS_stat64:
#endif
#ifdef SYS_lstat64
  case SYS_lstat64:
#endif
    *path_arg = 0;
    return REPRO_PREARM_PATH;
#ifdef SYS_newfstatat
  case SYS_newfstatat:
#endif
#ifdef SYS_fstatat64
  case SYS_fstatat64:
#endif
#ifdef SYS_faccessat
  case SYS_faccessat:
#endif
#ifdef SYS_readlinkat
  case SYS_readlinkat:
#endif
#ifdef SYS_statx
  case SYS_statx:
#endif
    *dirfd_arg = 0; *path_arg = 1;
    return REPRO_PREARM_PATH;
#ifdef SYS_read
  case SYS_read:
#endif
#ifdef SYS_write
  case SYS_write:
#endif
    return REPRO_PREARM_FD;
#ifdef SYS_close
  case SYS_close:
    return REPRO_PREARM_CLOSE;
#endif
#ifdef SYS_getrandom
  case SYS_getrandom:
#endif
#ifdef SYS_fstat64
  case SYS_fstat64:
#endif
    return REPRO_PREARM_PLAIN;
  default:
    return REPRO_PREARM_NONE;
  }
  /* An open. The file O_TMPFILE makes has no name to keep. */
#ifdef O_TMPFILE
  if ((flags & O_TMPFILE) == O_TMPFILE) return REPRO_PREARM_NONE;
#endif
  return REPRO_PREARM_PATH;
}

/* Reserve `n` bytes of the arena; -1 when they do not fit. */
static long repro_linux_prearm_reserve(unsigned long n) {
  unsigned long off =
      __atomic_load_n(&repro_linux_prearm_arena_used, __ATOMIC_RELAXED);
  do {
    if (n > REPRO_LINUX_PREARM_ARENA || off > REPRO_LINUX_PREARM_ARENA - n)
      return -1;
  } while (!__atomic_compare_exchange_n(&repro_linux_prearm_arena_used, &off,
                                        off + n, 1, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED));
  return (long)off;
}

/* What descriptor `fd` names, as the kernel spells it in /proc/self/fd,
 * into the arena; -1 when it cannot be read. A descriptor that names no
 * path (pipe:[N], socket:[N], anon_inode:..., a deleted file) is kept as
 * the empty string, as `ct_raw_capture_fd` keeps it for trapped calls. */
static long repro_linux_prearm_fd_path(long fd) {
  char link[64];
  int n = snprintf(link, sizeof link, "/proc/self/fd/%ld", fd);
  if (n <= 0 || n >= (int)sizeof link) return -1;
  char target[4096];
  long got = repro_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)link,
                                (long)target, (long)sizeof target - 1, 0, 0);
  if (got < 0 || got >= (long)sizeof target - 1) return -1;
  target[got] = '\0';
  if (target[0] != '/' ||
      (got >= 10 && strcmp(target + got - 10, " (deleted)") == 0))
    got = 0;
  long off = repro_linux_prearm_reserve((unsigned long)got + 1);
  if (off < 0) return -1;
  memcpy(repro_linux_prearm_arena + off, target, (size_t)got);
  repro_linux_prearm_arena[off + got] = '\0';
  return off;
}

/* Copy the NUL-terminated string at `src`, which is the program's pointer
 * and may name unreadable memory, into `dst` (`cap` bytes) without faulting:
 * process_vm_readv on this process stops at the first unreadable page. Its
 * length, or -1 when it is unreadable or does not fit. */
static long repro_linux_prearm_copy_string(const char *src, char *dst,
                                           size_t cap) {
  if (src == NULL || cap < 2) return -1;
  long self = repro_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  size_t got = 0;
  while (got < cap - 1) {
    size_t chunk = 4096 - (((uintptr_t)(src + got)) & 4095);
    if (chunk > cap - 1 - got) chunk = cap - 1 - got;
    struct iovec local = {dst + got, chunk};
    struct iovec remote = {(void *)(src + got), chunk};
    long n = repro_raw_syscall6(SYS_process_vm_readv, self, (long)&local, 1,
                                (long)&remote, 1, 0);
    if (n <= 0) return -1;
    char *nul = memchr(dst + got, '\0', (size_t)n);
    if (nul != NULL) return (long)(nul - dst);
    got += (size_t)n;
  }
  return -1;
}

/* `path`, made absolute against the directory `dirfd` named (AT_FDCWD: the
 * working directory) when the call was made, into the arena; -1 when it
 * cannot be (an unreadable or too long path included: counted, never a
 * fault in the shim). */
static long repro_linux_prearm_abs_path(long dirfd, const char *program_path) {
  char path[4096];
  long copied = repro_linux_prearm_copy_string(program_path, path, sizeof path);
  if (copied < 0) return -1;
  size_t plen = (size_t)copied;
  char base[4096];
  long blen = 0;
  if (path[0] != '/') {
    if (dirfd == AT_FDCWD) {
      long got = repro_raw_syscall6(SYS_getcwd, (long)base, (long)sizeof base,
                                    0, 0, 0, 0);
      if (got <= 0) return -1;
      blen = (long)strnlen(base, sizeof base);
    } else {
      char link[64];
      int n = snprintf(link, sizeof link, "/proc/self/fd/%ld", dirfd);
      if (n <= 0 || n >= (int)sizeof link) return -1;
      blen = repro_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)link,
                                (long)base, (long)sizeof base - 1, 0, 0);
      if (blen <= 0 || blen >= (long)sizeof base - 1 || base[0] != '/')
        return -1;
    }
  }
  unsigned long total = (unsigned long)blen + (blen > 0 ? 1 : 0) + plen + 1;
  long off = repro_linux_prearm_reserve(total);
  if (off < 0) return -1;
  char *dst = repro_linux_prearm_arena + off;
  if (blen > 0) {
    memcpy(dst, base, (size_t)blen);
    dst[blen] = '/';
    dst += blen + 1;
  }
  memcpy(dst, path, plen);
  dst[plen] = '\0';
  return off;
}

/* Enter a kept call in the table; counted when it is full. */
static void repro_linux_prearm_publish(long number, const long args[6],
                                       long result, long path_off, int path_arg,
                                       int dirfd_arg, int fd, long fd_off) {
  unsigned long slot =
      __atomic_load_n(&repro_linux_prearm_raw_reserved, __ATOMIC_RELAXED);
  while (slot != ~0UL &&
         !__atomic_compare_exchange_n(&repro_linux_prearm_raw_reserved, &slot,
                                      slot + 1, 1, __ATOMIC_RELAXED,
                                      __ATOMIC_RELAXED)) {
  }
  if (slot >= REPRO_LINUX_PREARM_RAW_CAP) {
    ct_linux_preload_note_unarmed_call();
    return;
  }
  repro_linux_prearm_raw *call = &repro_linux_prearm_raws[slot];
  call->number = number;
  for (int i = 0; i < 6; ++i) call->args[i] = args[i];
  call->result = result;
  call->path_off = path_off;
  call->path_arg = path_arg;
  call->dirfd_arg = dirfd_arg;
  call->fd = fd;
  call->fd_off = fd_off;
  call->closed = 0;
  __atomic_store_n(&call->ready, 1, __ATOMIC_RELEASE);
}

/* Decided BEFORE a pre-arming syscall(2) call: 1 when it is kept (and
 * `repro_linux_prearm_keep` is called with its result), 0 when it is not. */
static int repro_linux_prearm_keepable(long number, const long args[6]) {
  int path_arg, dirfd_arg;
  return repro_linux_prearm_kind(number, args, &path_arg, &dirfd_arg) !=
         REPRO_PREARM_NONE;
}

/* Keep a pre-arming syscall(2) call that `repro_linux_prearm_keepable`
 * accepted, with its kernel-style result (a negative errno on failure). A
 * call that cannot be kept is counted. */
#define REPRO_PREARM_CONNECT_NUMBER (-1000L)

/* Whether the descriptor is a socket whose connect is kept in the table. */
static int repro_linux_prearm_connected(int fd) {
  uint64_t device = 0, inode = 0;
  int kind = 0;
  if (!repro_linux_fd_identity_kind(fd, &device, &inode, &kind)) return 0;
  unsigned long count =
      __atomic_load_n(&repro_linux_prearm_raw_reserved, __ATOMIC_ACQUIRE);
  if (count > REPRO_LINUX_PREARM_RAW_CAP) count = REPRO_LINUX_PREARM_RAW_CAP;
  for (unsigned long i = 0; i < count; ++i) {
    const repro_linux_prearm_raw *call = &repro_linux_prearm_raws[i];
    if (__atomic_load_n(&call->ready, __ATOMIC_ACQUIRE) &&
        call->number == REPRO_PREARM_CONNECT_NUMBER &&
        call->args[4] == (long)device && call->args[5] == (long)inode)
      return 1;
  }
  return 0;
}

static void repro_linux_prearm_keep(long number, const long args[6],
                                    long result) {
  int path_arg, dirfd_arg;
  int kind = repro_linux_prearm_kind(number, args, &path_arg, &dirfd_arg);
  if (kind == REPRO_PREARM_NONE) {
    ct_linux_preload_note_unarmed_call();
    return;
  }
  repro_linux_prearm_mark();
  long path_off = -1, fd_off = -1;
  int fd = -1;
  if (kind == REPRO_PREARM_PATH) {
    path_off = repro_linux_prearm_abs_path(dirfd_arg >= 0 ? args[dirfd_arg]
                                                          : AT_FDCWD,
                                           (const char *)args[path_arg]);
    if (path_off < 0) {
      ct_linux_preload_note_unarmed_call();
      return;
    }
    int opens = 0;
#ifdef SYS_open
    opens = opens || number == SYS_open;
#endif
#ifdef SYS_openat
    opens = opens || number == SYS_openat;
#endif
    if (opens) {
      if (result >= 0) {
        fd = (int)result;
        fd_off = repro_linux_prearm_fd_path(result);
        if (fd_off < 0) {
          ct_linux_preload_note_unarmed_call();
          return;
        }
      }
    }
  } else if (kind == REPRO_PREARM_FD) {
    fd = (int)args[0];
    if (result > 0) {
      fd_off = repro_linux_prearm_fd_path(args[0]);
      if (fd_off < 0) {
        ct_linux_preload_note_unarmed_call();
        return;
      }
      /* The answer of a peer whose connection is kept: that is its record. */
      if (number == SYS_read && repro_linux_prearm_arena[fd_off] == '\0' &&
          repro_linux_prearm_connected(fd))
        return;
    }
  } else if (kind == REPRO_PREARM_CLOSE) {
    fd = (int)args[0];
    if (result >= 0) {
      /* The open that made this descriptor no longer names it. */
      unsigned long count = __atomic_load_n(&repro_linux_prearm_raw_reserved,
                                            __ATOMIC_ACQUIRE);
      if (count > REPRO_LINUX_PREARM_RAW_CAP) count = REPRO_LINUX_PREARM_RAW_CAP;
      for (unsigned long i = 0; i < count; ++i) {
        repro_linux_prearm_raw *open_call = &repro_linux_prearm_raws[i];
        if (__atomic_load_n(&open_call->ready, __ATOMIC_ACQUIRE) &&
            open_call->path_off >= 0 && open_call->fd == fd &&
            open_call->result >= 0)
          open_call->closed = 1;
      }
    }
  }
  repro_linux_prearm_publish(number, args, result, path_off, path_arg,
                             dirfd_arg, fd, fd_off);
}

/* A call through this image's public function. */
__attribute__((visibility("hidden")))
void ct_linux_preload_keep_unarmed_call(long number, long a0, long a1, long a2,
                                        long a3, long result) {
  const long args[6] = {a0, a1, a2, a3, 0, 0};
  repro_linux_prearm_keep(number, args, result);
}

/* What a hook library did before arming that cannot be followed. `what` is a
 * literal; the name is kept as the entry of the list of recorded functions. */
static struct { const char *what, *name; int ready; }
  repro_linux_prearm_losses[32];
static int repro_linux_prearm_losses_reserved = 0;

__attribute__((visibility("hidden")))
int ct_linux_preload_keep_unarmed_loss(const char *what, const char *name) {
  const int cap = (int)(sizeof(repro_linux_prearm_losses) /
                        sizeof(repro_linux_prearm_losses[0]));
  const char *kept = NULL;
  for (int i = 0; i < repro_linux_evidence_count && kept == NULL; ++i)
    if (repro_linux_same_text(repro_linux_evidence_functions[i], name))
      kept = repro_linux_evidence_functions[i];
  if (kept == NULL) return 0;
  for (int i = 0; i < cap; ++i)
    if (__atomic_load_n(&repro_linux_prearm_losses[i].ready,
                        __ATOMIC_ACQUIRE) &&
        repro_linux_prearm_losses[i].name == kept &&
        repro_linux_prearm_losses[i].what == what)
      return 1;
  if (__atomic_load_n(&repro_linux_prearm_losses_reserved,
                      __ATOMIC_RELAXED) >= cap)
    return 0;
  const int at = __atomic_fetch_add(&repro_linux_prearm_losses_reserved, 1,
                                    __ATOMIC_RELAXED);
  if (at >= cap) return 0;
  repro_linux_prearm_mark();
  repro_linux_prearm_losses[at].what = what;
  repro_linux_prearm_losses[at].name = kept;
  __atomic_store_n(&repro_linux_prearm_losses[at].ready, 1, __ATOMIC_RELEASE);
  return 1;
}

/* The `index`th of them; 0 when there is none. */
__attribute__((visibility("hidden")))
int repro_linux_prearm_loss(int index, char **what, char **name) {
  if (index >= (int)(sizeof(repro_linux_prearm_losses) /
                     sizeof(repro_linux_prearm_losses[0])) ||
      !__atomic_load_n(&repro_linux_prearm_losses[index].ready,
                       __ATOMIC_ACQUIRE))
    return 0;
  *what = (char *)repro_linux_prearm_losses[index].what;
  *name = (char *)repro_linux_prearm_losses[index].name;
  return 1;
}

/* A connect before arming: the peer is asked for now, while the socket is
 * there. `error` is its errno, 0 when it connected. Kept under a number no
 * system call has, as the socket, the peer's pid and user, the address family
 * and the socket's identity, with the endpoint for a path. */
__attribute__((visibility("hidden")))
void ct_linux_preload_keep_unarmed_connect(int fd, void *address,
                                           unsigned int length, int error) {
  if (error != 0 && !repro_linux_errno_is_connect_in_progress(error)) {
    /* Nobody was reached. An address that was never read is not read here, and
     * what a refused one named is counted. */
    if (error != EFAULT && error != EINVAL && error != EBADF)
      ct_linux_preload_note_unarmed_call();
    return;
  }
  const int family = repro_linux_sockaddr_family(address, length);
  if (family == 0) return;            /* it dissolves the socket's peer */
  repro_linux_prearm_mark();
  char endpoint[256];
  int size = 0;
  if (family == AF_UNIX)
    size = repro_linux_sockaddr_un_path(address, length, endpoint,
                                        (int)sizeof(endpoint));
  else if (family == AF_INET || family == AF_INET6)
    size = repro_linux_sockaddr_inet_dest(address, length, endpoint,
                                          (int)sizeof(endpoint));
  if (size < 0) size = 0;
  const long at = repro_linux_prearm_reserve((unsigned long)size + 1);
  uint64_t device = 0, inode = 0;
  int kind = 0;
  if (at < 0 || !repro_linux_fd_identity_kind(fd, &device, &inode, &kind)) {
    ct_linux_preload_note_unarmed_call();
    return;
  }
  memcpy(repro_linux_prearm_arena + at, endpoint, (size_t)size);
  repro_linux_prearm_arena[at + size] = '\0';
  const long args[6] = {
    fd, family == AF_UNIX ? repro_linux_socket_peer_pid(fd) : 0,
    family == AF_UNIX ? repro_linux_socket_peer_uid(fd) : -1, family,
    (long)device, (long)inode};
  repro_linux_prearm_publish(REPRO_PREARM_CONNECT_NUMBER, args, 0, at, -1, -1,
                             fd, -1);
}

/* 1 when descriptor `fd` still names `expected` (a kept open's kernel
 * spelling): the open's descriptor survived to the replay unchanged. */
__attribute__((visibility("hidden")))
int repro_linux_fd_still_names(int fd, char *expected) {
  if (fd < 0 || expected == NULL || expected[0] == '\0') return 0;
  char link[64];
  int n = snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
  if (n <= 0 || n >= (int)sizeof link) return 0;
  char target[4096];
  long got = repro_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)link,
                                (long)target, (long)sizeof target - 1, 0, 0);
  if (got < 0 || got >= (long)sizeof target - 1) return 0;
  target[got] = '\0';
  return strcmp(target, expected) == 0;
}

/* For the Nim side: the kept calls, read once the shim records. */
__attribute__((visibility("hidden")))
unsigned long repro_linux_prearm_raw_count(void) {
  unsigned long count =
      __atomic_load_n(&repro_linux_prearm_raw_reserved, __ATOMIC_ACQUIRE);
  return count > REPRO_LINUX_PREARM_RAW_CAP ? REPRO_LINUX_PREARM_RAW_CAP
                                            : count;
}

/* Call `index`: 1 with its fields when it is complete, 0 when it is not
 * (still being written: counted by the caller as a loss). `path` and
 * `fd_path` are NULL when the call has none. */
__attribute__((visibility("hidden")))
int repro_linux_prearm_raw_at(unsigned long index, long *number, long *args,
                              long *result, char **path, int *path_arg,
                              int *dirfd_arg, int *fd, char **fd_path,
                              int *closed) {
  if (index >= REPRO_LINUX_PREARM_RAW_CAP) return 0;
  repro_linux_prearm_raw *call = &repro_linux_prearm_raws[index];
  if (!__atomic_load_n(&call->ready, __ATOMIC_ACQUIRE)) return 0;
  *number = call->number;
  for (int i = 0; i < 6; ++i) args[i] = call->args[i];
  *result = call->result;
  *path = call->path_off >= 0 ? repro_linux_prearm_arena + call->path_off
                              : NULL;
  *path_arg = call->path_arg;
  *dirfd_arg = call->dirfd_arg;
  *fd = call->fd;
  *fd_path = call->fd_off >= 0 ? repro_linux_prearm_arena + call->fd_off
                               : NULL;
  *closed = call->closed;
  return 1;
}

__attribute__((visibility("hidden")))
void repro_linux_arm_hooks(void) {
  __atomic_store_n(&repro_linux_hooks_armed, 1, __ATOMIC_RELEASE);
}

__attribute__((visibility("hidden")))
unsigned long repro_linux_unarmed_call_count(void) {
  return __atomic_load_n(&repro_linux_unarmed_calls, __ATOMIC_ACQUIRE);
}

__attribute__((visibility("hidden")))
unsigned long repro_linux_deferred_call_count(void) {
  unsigned long reserved =
      __atomic_load_n(&repro_linux_deferred_reserved, __ATOMIC_ACQUIRE);
  return reserved < REPRO_LINUX_DEFERRED_CAP ? reserved
                                             : REPRO_LINUX_DEFERRED_CAP;
}

extern int stackable_linux_preload_hooks_allowed(void);

/* The deferred call in `slot`: its kind (0 when it holds nothing to record),
 * or -1 while the thread that reserved it has not published it yet. */
__attribute__((visibility("hidden")))
int repro_linux_deferred_call_at(unsigned long slot, long *number,
                                 char **name) {
  repro_linux_deferred_call *call = &repro_linux_deferred[slot];
  if (!__atomic_load_n(&call->ready, __ATOMIC_ACQUIRE)) return -1;
  *number = call->number;
  *name = call->name;
  return call->kind;
}

/* Addendum to the kill-before-flush recovery — interpose libc's
 * `syscall(3)` wrapper so raw `syscall(SYS_exit_group, N)` and
 * `syscall(SYS_exit, N)` calls flush the fragment slot before the kernel
 * tears the process down. The
 * attribution run on pixman proved 182/182 escapees carry
 * `phase=emit kind=N` (a real captured mrFileOpen etc) with no
 * subsequent transition, i.e. the process died via a path outside every
 * hooked libc entry point AND outside every default-terminating signal
 * — the ONLY remaining route is a raw exit_group / exit syscall issued
 * via libc's `syscall(3)` wrapper (bash / gcc / clang / meson all use
 * it for niche error-exit fast paths). LD_PRELOAD lets us interpose
 * `syscall` by name because it's a real symbol in libc.
 *
 * Inline `syscall` assembly (a program that emits `syscall` opcode
 * directly from user code) STILL bypasses this — but no such
 * caller is present in the empirical pixman workload. If future evidence
 * surfaces one, seccomp-BPF is the next tier (kernel-side interception).
 */

#include <stdarg.h>
#include <stdint.h>

extern int ct_linux_drain_inline_events_before_image_end(void);
/* Classify a raw execve/execveat target and record an entry into an image
 * the shim cannot enter (linux_preload_runtime.nim). */
extern void ct_linux_check_raw_exec_entry(long nr, long a1, long a2, long a5)
    __attribute__((visibility("hidden")));
extern void ct_linux_preload_after_raw_fork_syscall(long, long, long);
/* linux_trap_signal.c (through linux_preload_runtime.nim): the program's
 * virtual view of the trap signal. rt_sigaction, rt_sigprocmask and the
 * mask-taking waits are rewritten here as their libc forms are; an exec
 * carries the virtual mask and a virtual SIG_IGN into the new image. */
struct ct_trapsig_exec_state { int blocked; int ignored; };
/* `ucontext` is NULL here: this is the syscall(2) route, which runs in the
 * program's own context, so a mask change is made to the real mask. Only a
 * trapped inline site passes its interrupted context. The prototype must
 * match the definition's four parameters: with three, the fourth argument
 * register is whatever the caller left there, and a non-NULL value sends
 * rt_sigprocmask to the in-context path with a garbage context. */
extern int ct_trapsig_filter_syscall(long nr, const long *args, long *result,
                                     void *ucontext)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_exec_prepare(struct ct_trapsig_exec_state *state)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_exec_failed(const struct ct_trapsig_exec_state *state)
    __attribute__((visibility("hidden")));

typedef long (*repro_libc_syscall_fn)(long, ...);
static repro_libc_syscall_fn repro_real_libc_syscall = NULL;

static void repro_linux_resolve_libc_syscall(void) {
  if (repro_real_libc_syscall != NULL) return;
  /* dlsym(RTLD_NEXT, ...) is standard LD_PRELOAD chain resolution. */
  repro_real_libc_syscall = (repro_libc_syscall_fn)
    dlsym(RTLD_NEXT, "syscall");
}

/* hooks/linux_preload_runtime.nim, "SECCOMP SEEN". */
extern int ct_linux_note_seccomp_call(long nr, long a1)
    __attribute__((visibility("hidden")));
extern void ct_linux_note_seccomp_call_done(int noted, long nr, long a1,
                                            long result)
    __attribute__((visibility("hidden")));

/* prctl(2) interposer. It only notes a PR_SET_SECCOMP before forwarding, so
 * that the fragment writer knows a filter may be active before it can be
 * (SECCOMP SEEN). glibc's prctl is a variadic wrapper that passes four
 * further words to the kernel whatever the option; this forwards the same
 * four to the next prctl in the lookup scope, or, if there is none, issues
 * the call itself in the kernel's convention. */
typedef int (*repro_libc_prctl_fn)(int, unsigned long, unsigned long,
                                   unsigned long, unsigned long);
static repro_libc_prctl_fn repro_real_libc_prctl = NULL;

static repro_libc_prctl_fn repro_linux_resolve_libc_prctl(void) {
  repro_libc_prctl_fn real = __atomic_load_n(&repro_real_libc_prctl,
                                             __ATOMIC_ACQUIRE);
  if (real == NULL) {
    real = (repro_libc_prctl_fn)dlsym(RTLD_NEXT, "prctl");
    __atomic_store_n(&repro_real_libc_prctl, real, __ATOMIC_RELEASE);
  }
  return real;
}

int prctl(int option, ...) {
  va_list ap;
  va_start(ap, option);
  unsigned long a2 = va_arg(ap, unsigned long);
  unsigned long a3 = va_arg(ap, unsigned long);
  unsigned long a4 = va_arg(ap, unsigned long);
  unsigned long a5 = va_arg(ap, unsigned long);
  va_end(ap);
#ifdef SYS_prctl
  int noted = ct_linux_note_seccomp_call(SYS_prctl, option);
#endif
  repro_libc_prctl_fn real = repro_linux_resolve_libc_prctl();
  long r;
  int v = 0;
  if (real != NULL) {
    v = real(option, a2, a3, a4, a5);
    r = v == -1 ? -errno : 0;  /* only success or failure is settled */
  } else {
    r = repro_raw_syscall6(SYS_prctl, option, (long)a2, (long)a3, (long)a4,
                           (long)a5, 0);
  }
#ifdef SYS_prctl
  if (noted) {
    int saved_errno = errno;
    ct_linux_note_seccomp_call_done(noted, SYS_prctl, option, r);
    errno = saved_errno;
  }
#endif
  if (real != NULL) return v;  /* the next prctl's answer, unchanged */
  if (r < 0 && r >= -4095) {
    errno = (int)-r;
    return -1;
  }
  return (int)r;
}

/* For shim init: resolve the next prctl now, not first in a signal handler. */
void repro_linux_prepare_prctl(void) { (void)repro_linux_resolve_libc_prctl(); }

/* The shim's `syscall` is an assembly front
 * (linux_syscall_interposer_front.c, ../hooks/linux_syscall_front.h): a call
 * whose child shares the caller's stack (syscall(SYS_vfork), or a clone or
 * clone3 with CLONE_VM and no child stack) is issued by the front itself, so
 * the child runs no C on the stack its suspended parent returns through;
 * every other call reaches repro_linux_syscall_body below with syscall(2)'s
 * arguments. */
extern int ct_linux_syscall_shares_callers_stack(long nr, long a1, long a2)
    __attribute__((visibility("hidden")));
/* linux_preload_runtime.nim, "A syscall(2) CLONE3 IS ISSUED FROM A SLOT'S
 * COPY": the front reads a clone3's block once, into a slot, and the
 * kernel is given that copy, whichever half issues the call; with
 * CLONE_CLEAR_SIGHAND the flag is removed from the copy and the child
 * applies it itself. */
extern int ct_linux_syscall_front_clone3_begin(long *frame, int route)
    __attribute__((visibility("hidden")));
extern int ct_linux_syscall_clone3_unwrap(long *args, long *kernel,
                                          int *child_class)
    __attribute__((visibility("hidden")));
extern void ct_linux_syscall_clone3_done(long handle, long result,
                                         int child_forks)
    __attribute__((visibility("hidden")));
extern int ct_linux_syscall_clone3_unprepared(const long *args, long *kernel,
                                              void *buf,
                                              unsigned long buf_size)
    __attribute__((visibility("hidden")));
#define REPRO_CLONE3_FRONT_ROUTE_INTERPOSER 2 /* CT_CLONE3_FRONT_ROUTE_* */
#define REPRO_RAW_CHILD_FORK 1                /* CT_RAW_CHILD_FORK */

/* Before every clone3, and a call whose child shares the caller's stack.
 * This entry does nothing before such a call but forward it (no exit, exec
 * or trap-signal work applies to a vfork or a clone), so only the
 * classification is left, and for the clone3 its copy. */
__attribute__((visibility("hidden"), used)) int
repro_linux_syscall_front_prepare(long *frame) {
  int kind = ct_linux_syscall_front_clone3_begin(
      frame, REPRO_CLONE3_FRONT_ROUTE_INTERPOSER);
  if (kind >= 0) return kind;
  return ct_linux_syscall_shares_callers_stack(frame[0], frame[1], frame[2]);
}

/* In the parent of such a call, or after it failed: what this entry does
 * after forwarding a call, its own raw-fork bookkeeping (a CLONE_VM
 * process's tree-ledger entry), with syscall(2)'s value. A standing-down
 * image gets here too: its front still issues the call itself, because
 * forwarding it would run C in the child, and the bookkeeping stands down
 * on its own (ct_note_vm_process_parent). The call is issued here rather
 * than through the next definition of syscall(2), so a foreign interposer
 * later in the lookup order does not see it; the runtime's replacement,
 * where the patch is installed, issues it itself for the same reason. */
static int repro_linux_syscall_before_arming(void);

__attribute__((visibility("hidden"), used)) long
repro_linux_syscall_front_finish(long result, const long *frame) {
  int saved_errno = errno;
  long program[7];
  memcpy(program, frame, sizeof(program));
  /* A clone3 issued from a copy: the program's pointer back, the slot freed
   * once its class has been used. */
  long kernel[2];
  int clone3_class = 0;
  int from_slot = 0;
#ifdef SYS_clone3
  if (program[0] == SYS_clone3)
    from_slot = ct_linux_syscall_clone3_unwrap(program + 1, kernel,
                                               &clone3_class);
#endif
  long value = result;
  if (result < 0 && result >= -4095) {
    saved_errno = (int)-result;
    value = -1;
  }
  /* A child made before the hooks are armed: as in the body below. */
  if (value >= 0 && repro_linux_syscall_before_arming())
    ct_linux_preload_note_unarmed_call();
  ct_linux_preload_after_raw_fork_syscall(program[0], program[1], value);
  if (from_slot) ct_linux_syscall_clone3_done(frame[1], value, 0);
  errno = saved_errno;
  return value;
}

#include <sys/mman.h>

/* A system call that creates a process: before arming, its child is a
 * process the shim records nothing of, counted once the call made one. */
static int repro_linux_syscall_creates_process(long number) {
  switch (number) {
#ifdef SYS_fork
  case SYS_fork:
#endif
#ifdef SYS_vfork
  case SYS_vfork:
#endif
#ifdef SYS_clone
  case SYS_clone:
#endif
#ifdef SYS_clone3
  case SYS_clone3:
#endif
    return 1;
  default:
    return 0;
  }
}

/* A program call through syscall(2) made before the hooks are armed. */
static int repro_linux_syscall_before_arming(void) {
  return ct_linux_preload_image_active() &&
         stackable_linux_preload_hooks_allowed() &&
         ct_linux_preload_unarmed_program_call();
}

static int repro_linux_syscall_is_clock_read(long number) {
#ifdef SYS_clock_gettime64
  if (number == SYS_clock_gettime64) return 1;
#endif
#ifdef SYS_clock_gettime
  if (number == SYS_clock_gettime) return 1;
#endif
  return 0;
}

/* System calls made through syscall(2) whose recording would carry no
 * evidence: thread and memory bookkeeping, as allocators and runtimes make
 * them while they initialise. A mapping counts unless it is anonymous and
 * not executable. Everything else is counted. */
static int repro_linux_syscall_is_evidence_free(long number, long prot,
                                                long fd) {
  switch (number) {
#ifdef SYS_futex
  case SYS_futex:
#endif
#ifdef SYS_gettid
  case SYS_gettid:
#endif
#ifdef SYS_getpid
  case SYS_getpid:
#endif
#ifdef SYS_sched_yield
  case SYS_sched_yield:
#endif
#ifdef SYS_membarrier
  case SYS_membarrier:
#endif
#ifdef SYS_rseq
  case SYS_rseq:
#endif
#ifdef SYS_madvise
  case SYS_madvise:
#endif
#ifdef SYS_munmap
  case SYS_munmap:
#endif
#ifdef SYS_brk
  case SYS_brk:
#endif
    return 1;
#ifdef SYS_mmap
  case SYS_mmap:
#endif
#ifdef SYS_mmap2
  case SYS_mmap2:
#endif
    return (prot & PROT_EXEC) == 0 && (int)fd < 0;
#ifdef SYS_mprotect
  case SYS_mprotect:
    return (prot & PROT_EXEC) == 0;
#endif
  default:
    return 0;
  }
}

extern void ct_linux_preload_defer_unarmed_clock_read(long clock_id);

static long repro_linux_syscall_body_calls(long number, long a0, long a1,
                                           long a2, long a3, long a4,
                                           long a5);

/* Where libc's syscall(2) is not patched to the runtime's replacement (the
 * replacement notes for itself, ct_linux_preload_syscall_body): a seccomp
 * install is noted before the call and settled with its result. */
__attribute__((visibility("hidden"), used)) long
repro_linux_syscall_body(long number, long a0, long a1, long a2, long a3,
                         long a4, long a5) {
  int noted = ct_linux_note_seccomp_call(number, a0);
  long r = repro_linux_syscall_body_calls(number, a0, a1, a2, a3, a4, a5);
  if (noted) {
    int saved_errno = errno;
    ct_linux_note_seccomp_call_done(noted, number, a0,
                                    r == -1 ? -saved_errno : r);
    errno = saved_errno;
  }
  return r;
}

static long repro_linux_syscall_body_calls(long number, long a0, long a1,
                                           long a2, long a3, long a4,
                                           long a5) {
  repro_linux_resolve_libc_syscall();
  /* A standing-down image records nothing and has nothing to flush: it only
   * forwards, still recognising its own raw-fork child below. */
  int active = ct_linux_preload_image_active();
  /* Before the hooks are armed, libc's syscall(2) is not yet redirected to
   * the recording replacement, so a program call through it is forwarded
   * unrecorded: it is kept (a clock read) or counted like any other call made
   * then (the note "HOOKS ARMED"). */
  int prearm_child = 0;
  int prearm_keep = 0;
  const long prearm_args[6] = {a0, a1, a2, a3, a4, a5};
  if (active && repro_linux_syscall_before_arming()) {
    if (repro_linux_syscall_creates_process(number))
      prearm_child = 1;   /* counted below, once a child exists */
    else if (repro_linux_syscall_is_clock_read(number))
      ct_linux_preload_defer_unarmed_clock_read(a0);
    else if (repro_linux_syscall_is_evidence_free(number, a2, a4))
      ;
    else if (repro_linux_prearm_keepable(number, prearm_args))
      prearm_keep = 1;    /* kept below, with its result (READS BEFORE ARMING) */
    else
      ct_linux_preload_note_unarmed_call();
  }
#ifdef SYS_exit_group
  if (active && number == SYS_exit_group) {
    /* Classify trapped inline syscalls first; when some cannot be (this
     * thread is inside a hook), withhold the commit so the loss shows. */
    if (ct_linux_drain_inline_events_before_image_end())
      repro_linux_sig_safe_flush();
  }
#endif
#ifdef SYS_exit
  if (active && number == SYS_exit) {
    repro_linux_sig_safe_flush();
  }
#endif
  if (active && (number == SYS_execve
#ifdef SYS_execveat
      || number == SYS_execveat
#endif
      )) {
    ct_linux_drain_inline_events_before_image_end();
    /* A raw exec reaches no exec hook: classify its target here. When this
     * image patched libc's syscall(2), this body is redirected to the
     * runtime's replacement, which does the same; when another image owns
     * that patch, both run and the loss is recorded twice, which is
     * harmless. */
    ct_linux_check_raw_exec_entry(number, a0, a1, a4);
  }
  {
    /* Handled in full here (the raw call included), so libc's syscall(2),
     * or the runtime's replacement it is redirected to, never sees it. */
    long trap_args[6] = {a0, a1, a2, a3, a4, a5};
    long trap_result;
    if (active && ct_trapsig_filter_syscall(number, trap_args, &trap_result,
                                            NULL)) {
      if (trap_result < 0 && trap_result >= -4095) {
        errno = (int)-trap_result;
        return -1;
      }
      return trap_result;
    }
  }
  int execs = active && (number == SYS_execve
#ifdef SYS_execveat
      || number == SYS_execveat
#endif
      );
  /* A clone3 the front prepared is forwarded with the copy it classified,
   * and its arguments are the program's from here on. */
  long kernel[2] = {a0, a1};
  long clone3_handle = 0;
  int clone3_class = 0;
#ifdef SYS_clone3
  /* Room for the copy of a block the kernel refuses (struct clone_args
   * past the runtime's 128-byte copy and its one extra word). */
  unsigned long long clone3_refused[32];
  if (number == SYS_clone3) {
    long program[2] = {a0, a1};
    if (ct_linux_syscall_clone3_unwrap(program, kernel, &clone3_class)) {
      clone3_handle = a0;
      a0 = program[0];
      a1 = program[1];
    } else if (!ct_linux_syscall_clone3_unprepared(
                   program, kernel, clone3_refused, sizeof(clone3_refused))) {
      /* The front found no slot for its copy (a failed mmap), and the
       * kernel would accept the block: failed as the kernel fails a clone
       * it cannot allocate for, and told to this entry's bookkeeping as
       * any failed call is. */
      ct_linux_preload_after_raw_fork_syscall(number, a0, -1);
      errno = ENOMEM;
      return -1;
    }
  }
#endif
  int child_forks = clone3_class == REPRO_RAW_CHILD_FORK;
  struct ct_trapsig_exec_state trap_exec;
  if (execs) ct_trapsig_exec_prepare(&trap_exec);
  long result;
  if (repro_real_libc_syscall != NULL) {
    result = repro_real_libc_syscall(number, kernel[0], kernel[1], a2, a3,
                                     a4, a5);
  } else {
    /* Fall back to the raw wrapper if libc's syscall wasn't dlsym-able
     * (extremely unusual — implies a statically-linked host or a stripped
     * libc). */
    result = repro_raw_syscall6(number, kernel[0], kernel[1], a2, a3, a4, a5);
  }
  if (prearm_child && result >= 0) ct_linux_preload_note_unarmed_call();
  if (prearm_keep) {
    /* The kernel's form: libc's syscall(2) answers -1 and errno, the raw
     * wrapper a negative errno. */
    int saved_errno = errno;
    repro_linux_prearm_keep(number, prearm_args,
                            repro_real_libc_syscall != NULL && result == -1
                                ? -(long)saved_errno
                                : result);
    errno = saved_errno;
  }
  if (execs) ct_trapsig_exec_failed(&trap_exec);
  /* An earlier image can own the libc patch while this entry point merely
   * forwards. It still must recognize its own raw-fork child before the
   * application resumes and reaches this image's other interposers. */
  ct_linux_preload_after_raw_fork_syscall(number, a0, result);
  if (clone3_handle != 0)
    ct_linux_syscall_clone3_done(clone3_handle, result, child_forks);
  return result;
}

extern void ct_linux_preload_prepare_real_connect(void);
extern void ct_linux_preload_prime_real_functions(void);
extern void ct_linux_seccomp_report_state_adopt(void);
extern void repro_linux_prepare_thread_exit_key(void);

/* Nim's own initialisation, of the runtime and of every module here. It is
 * not a constructor of its own (`--noMain`, linux_preload.nim.cfg), so that
 * it, too, can wait ("WAITING FOR THE OTHER LIBRARIES"). */
extern void NimMain(void);
extern void repro_linux_private_heap_register_fork_handlers(void);

static void repro_linux_initialize_image(void) {
  repro_linux_private_heap_register_fork_handlers();
  /* Resolve every "next" libc entry point the hooks forward to BEFORE any
   * host code runs. Resolving lazily means calling dlsym inside a hook, and
   * dlsym frees/allocates through the HOST's allocator, which the host may be
   * holding the lock of at that moment (PartitionAlloc's syscall(SYS_mprotect)
   * under its lock). See ct_linux_preload_prime_real_functions. The private
   * heap (linux_private_heap.c) needs no resolution: it is the shim's own
   * mmap-backed allocator, in need of no set-up. */
  ct_linux_preload_prime_real_functions();
  /* After the priming, never before it (see the function). */
  ct_linux_seccomp_report_state_adopt();
  repro_linux_resolve_libc_syscall();
  repro_linux_prepare_thread_exit_key();
  /* Only the image that owns the program's symbols records it (see "ONE
   * ACTIVE SHIM PER PROCESS"); the forwarders resolved above are all a
   * standing-down image needs. */
  if (ct_linux_preload_image_active()) repro_monitor_shim_init(NULL);
  ct_linux_preload_prepare_real_connect();
  /* Last: the end of this module's own initialisation arms the hooks, and a
   * library's thread can be calling them by now. */
  NimMain();
}

__attribute__((constructor))
static void repro_linux_monitor_constructor(void) {
  if (!repro_linux_start_waits) repro_linux_initialize_image();
}

#if defined(__GLIBC__) && !defined(IO_MON_LINKER_LACKS_INIT_FIRST)
/* The program's start code calls this after the loader ran every library's
 * initializer and before the executable's own (csu/libc-start.c). An image
 * that waits initialises here. The call is the program's and is forwarded
 * unchanged. */
typedef int (*repro_linux_start_main_fn)(int (*)(int, char **, char **), int,
                                         char **, void (*)(void),
                                         void (*)(void), void (*)(void),
                                         void *);
__attribute__((visibility("default")))
int __libc_start_main(int (*program_main)(int, char **, char **), int argc,
                      char **argv, void (*init)(void), void (*fini)(void),
                      void (*rtld_fini)(void), void *stack_end) {
  static int entered = 0;
  if (repro_linux_start_waits && !entered) {
    entered = 1;
    repro_linux_own_init_thread = 1;
    repro_linux_initialize_image();
  }
  repro_linux_start_main_fn next =
    (repro_linux_start_main_fn)dlsym(RTLD_NEXT, "__libc_start_main");
  if (next == NULL) _exit(127);   /* no C runtime could start the program */
  return next(program_main, argc, argv, init, fini, rtld_fini, stack_end);
}
#endif

extern void ct_linux_note_final_inline_drain(void);
extern int ct_linux_unseen_fork_hands_off(int skip_reset_child);

__attribute__((destructor))
static void repro_linux_monitor_destructor(void) {
  /* Flush EVERY registered thread's buffered fragment batch
     on process exit (via the registry sweep in repro_monitor_shim_shutdown)
     so a short-lived process (or the trailing batch of any process) does
     not drop its records — which would otherwise make a fast child look
     un-injected and downgrade completeness to mcIncomplete. A standing-down
     image opened nothing and trapped nothing. */
  if (!ct_linux_preload_image_active()) return;
  /* A fork-like child the shim did not see created (SEC-818) does no
   * shutdown work at all: it records nothing of its own, and the slots it
   * would flush hold its creator's records. The check is also what resets
   * it, when exit is the first thing it does. */
  if (ct_linux_unseen_fork_hands_off(1)) return;
  repro_monitor_shim_shutdown();
  /* Report trapped events the shutdown drain could not classify, and from
   * now on any event trapped after it (other threads still running, later
   * finalisers): nothing is guaranteed to drain them before the image ends. */
  ct_linux_note_final_inline_drain();
}

/* Per-thread exit flush via a pthread_key destructor.
 *
 * The FragmentSlot is POD per-thread state (heap-resident on Linux, reached
 * through a threadvar pointer; see `fragmentSlotOnHeap` in writer.nim); Nim
 * installs NO thread-exit finalizer for it (that is deliberate, for --mm:orc fork safety), so a
 * worker thread that emits a sub-64-KiB batch and returns before the
 * 100 ms staleness flush would lose its whole batch — and the process-exit
 * destructor (main thread) cannot reach an already-dead worker's TLS.
 *
 * We create ONE process-global pthread key whose value-destructor libc
 * invokes on EACH thread's exit (for threads that set a non-NULL value).
 * When a thread first opens its fragment slot it sets the key to a
 * non-NULL sentinel (repro_linux_arm_thread_exit_flush); on thread exit
 * libc calls repro_linux_thread_exit_destructor with that sentinel, which
 * flushes + closes + unregisters the calling thread's slot via the Nim
 * bridge. The key is created once, guarded by pthread_once. If key
 * creation fails (extremely unusual), arming is a no-op and worker
 * threads fall back to the eager per-record flush already in emitRecord —
 * correctness preserved, batching win lost only for that degenerate host.
 */
#include <pthread.h>

extern void repro_linux_thread_exit_flush(void);

static pthread_key_t repro_thread_exit_key;
static pthread_once_t repro_thread_exit_key_once = PTHREAD_ONCE_INIT;
static int repro_thread_exit_key_ready = 0;

/* The non-NULL sentinel stored in the key. Its ADDRESS is a stable,
 * process-unique value; libc only cares that it is non-NULL so the
 * destructor fires. */
static char repro_thread_exit_sentinel = 1;

static void repro_linux_thread_exit_destructor(void *value) {
  (void)value;
  repro_linux_thread_exit_flush();
}

/* glibc keeps the values of the first PTHREAD_KEY_2NDLEVEL_SIZE (32) keys in
 * the thread descriptor itself; for a higher key, a thread's FIRST
 * pthread_setspecific callocs a second-level block — with the process's
 * calloc, i.e. the HOST's if it replaces malloc
 * (https://sourceware.org/git/?p=glibc.git;a=blob;f=nptl/pthread_setspecific.c).
 * Arming happens inside emitRecord, inside a hook the host may have entered
 * while holding its allocator lock (see linux_private_heap.c), so arming must
 * not allocate. The key is therefore created from the shim's constructor —
 * before the host's own code has created its keys, so it normally gets a low
 * number — and arming is skipped when the key is nevertheless above the
 * in-descriptor range. Skipping costs the batching win on that host's worker
 * threads (emitRecord flushes a worker's batch after every record) and, on
 * the file transport only, leaves an exited worker's heap fragment slot
 * unfreed (writer.nim, fragmentSlotOnHeap). Neither loses a record. */
#define REPRO_THREAD_EXIT_KEY_INLINE_LIMIT 32

static void repro_linux_create_thread_exit_key(void) {
  if (pthread_key_create(&repro_thread_exit_key,
                         repro_linux_thread_exit_destructor) == 0)
    repro_thread_exit_key_ready = 1;
}

void repro_linux_prepare_thread_exit_key(void) {
  pthread_once(&repro_thread_exit_key_once,
               repro_linux_create_thread_exit_key);
}

/* Called (via the Nim bridge repro_linux_arm_thread_exit_flush) when a
 * thread first opens its fragment slot. Idempotent per thread: re-setting
 * the same non-NULL value is harmless. */
void repro_linux_arm_thread_exit_flush_c(void) {
  repro_linux_prepare_thread_exit_key();
  if (repro_thread_exit_key_ready &&
      (unsigned long)repro_thread_exit_key < REPRO_THREAD_EXIT_KEY_INLINE_LIMIT)
    pthread_setspecific(repro_thread_exit_key,
                        (void *)&repro_thread_exit_sentinel);
}

/* Called (via the Nim bridge) when a thread's slot is torn down normally
 * (close / shutdown), so libc does NOT double-invoke the destructor. */
void repro_linux_disarm_thread_exit_flush_c(void) {
  if (repro_thread_exit_key_ready)
    pthread_setspecific(repro_thread_exit_key, NULL);
}

/* The pthread_atfork child handler.
 *
 * The libc `fork` interpose hook (repro_hook_fork) already resets the
 * child's inherited fragment slot + registry. This atfork child handler is
 * a defensive SECOND line that also fires when a child is created through a
 * path the libc hook does not see (e.g. a direct clone(2) via pthread
 * internals). It runs in the CHILD right after fork, before the child
 * returns to user code, and resets the calling thread's slot + the whole
 * inherited registry so the child never replays the parent's buffered
 * frames nor writes through the COW-shared fd. Idempotent with the fork
 * hook's own reset (a second reset of an already-empty slot is a no-op). */
extern void repro_linux_atfork_child(void);
extern void ct_linux_report_calls_fork_child_reset(void);

void repro_linux_atfork_child_c(void) {
  ct_linux_report_calls_fork_child_reset();
  repro_linux_atfork_child();
}
""".}

proc c_getpid(): cint {.raises: [].} =
  ## Raw (`repro_linux_getpid`): never a program's or preload's `getpid`.
  proc raw(): clong {.importc: "repro_linux_getpid", raises: [].}
  cint(raw())
proc c_getppid(): cint {.raises: [].} =
  ## Raw (`repro_linux_getppid`): never a program's or preload's `getppid`.
  proc raw(): clong {.importc: "repro_linux_getppid", raises: [].}
  cint(raw())
proc c_gettid(): clong {.importc: "repro_linux_gettid", raises: [].}
proc c_fileno(stream: pointer): cint
  {.importc: "fileno", header: "<stdio.h>", raises: [].}
proc c_get_errno(): cint {.importc: "repro_linux_get_errno", raises: [].}
proc c_set_errno(value: cint) {.importc: "repro_linux_set_errno", raises: [].}
proc c_errno_is_connect_in_progress(value: cint): cint
  {.importc: "repro_linux_errno_is_connect_in_progress", raises: [].}
proc c_sockaddr_family(address: pointer; addrLen: uint32): cint
  {.importc: "repro_linux_sockaddr_family", raises: [].}
proc c_socket_peer_pid(fd: cint): clong
  {.importc: "repro_linux_socket_peer_pid", raises: [].}
proc c_socket_peer_uid(fd: cint): clong
  {.importc: "repro_linux_socket_peer_uid", raises: [].}
proc c_sockaddr_un_path(address: pointer; addrLen: uint32; buf: ptr char;
                        cap: cint): cint
  {.importc: "repro_linux_sockaddr_un_path", raises: [].}
proc c_sockaddr_inet_dest(address: pointer; addrLen: uint32; buf: ptr char;
                          cap: cint): cint
  {.importc: "repro_linux_sockaddr_inet_dest", raises: [].}
proc c_fd_identity_kind(fd: cint; dev, ino: ptr uint64; kind: ptr cint): cint
  {.importc: "repro_linux_fd_identity_kind", raises: [].}
proc c_fd_proc_path(fd: cint; buf: pointer; len: csize_t): cint
  {.importc: "repro_linux_fd_proc_path", raises: [].}
proc c_self_exe_path(buf: pointer; len: csize_t): cint
  {.importc: "repro_linux_self_exe_path", raises: [].}
proc c_seccomp_probe_at_init()
  {.importc: "ct_linux_seccomp_probe_at_init", cdecl, raises: [].}
proc c_prepare_prctl() {.importc: "repro_linux_prepare_prctl", cdecl,
                         raises: [].}

proc c_report_calls_begin(strict: cint): cint
  {.importc: "ct_linux_report_calls_begin", cdecl, gcsafe, raises: [].}
proc c_report_calls_end()
  {.importc: "ct_linux_report_calls_end", cdecl, gcsafe, raises: [].}

proc droppedRecordCallGate(strict: bool): bool {.cdecl, gcsafe, raises: [].} =
  ## The writer's `DroppedRecordCallGate`: no system call for the budget page
  ## or a report once a seccomp filter may forbid it
  ## (hooks/linux_preload_runtime.nim, "SECCOMP SEEN" and "THE HANDSHAKE").
  c_report_calls_begin(if strict: 1 else: 0) != 0

proc droppedRecordCallsDone() {.cdecl, gcsafe, raises: [].} =
  c_report_calls_end()

proc c_report_calls_ok(): cint
  {.importc: "ct_linux_report_calls_ok", cdecl, gcsafe, raises: [].}

proc droppedRecordCallsOk(): bool {.cdecl, gcsafe, raises: [].} =
  c_report_calls_ok() != 0

proc c_raw_syscall6(nr, a1, a2, a3, a4, a5, a6: clong): clong
  {.importc: "repro_linux_raw_syscall6", cdecl, gcsafe, raises: [].}
  ## Bound to the exported portable wrapper, NOT to
  ## ``stackable_linux_raw_syscall6`` directly and NOT to the ``static``
  ## ``repro_raw_syscall6``. nim-stackable-hooks emits the former only on amd64,
  ## and this binding has live call sites that are not behind an arch guard
  ## (``getcwd`` at minimum) — so binding it directly left an undefined symbol
  ## in an LD_PRELOADed object on aarch64.

# Bridge procs the C-side signal handler calls to reach into
# writer.nim's threadvar-resident fragment slot. Every proc is a pure POD
# read (no allocation, no lock acquisition), so calling from a signal
# context is async-signal-safe. Return-type mapping: `bool` → `int`
# (0/1), `pointer` → `pointer`, `int` → `long`.

proc repro_linux_sig_safe_slot_is_open(): cint {.exportc, cdecl, raises: [].} =
  if sigSafeSlotIsOpen(): 1 else: 0

proc repro_linux_sig_safe_slot_fd(): cint {.exportc, cdecl, raises: [].} =
  sigSafeSlotFd()

proc repro_linux_sig_safe_slot_identity_matches(): cint
    {.exportc, cdecl, raises: [].} =
  let fd = sigSafeSlotFd()
  if fd < 0:
    return 0
  var device, fileId: uint64
  var kind: cint
  if c_fd_identity_kind(fd, addr device, addr fileId, addr kind) != 1:
    return 0
  if kind == 1 and device == sigSafeSlotDevice() and
      fileId == sigSafeSlotFileId():
    return 1
  0

proc repro_linux_sig_safe_batch_ptr(): pointer {.exportc, cdecl, raises: [].} =
  sigSafeBatchPtr()

proc repro_linux_sig_safe_batch_len(): clong {.exportc, cdecl, raises: [].} =
  clong(sigSafeBatchLen())

proc repro_linux_sig_safe_committed_ptr(): pointer {.exportc, cdecl, raises: [].} =
  sigSafeCommittedPtr()

proc repro_linux_sig_safe_committed_len(): clong {.exportc, cdecl, raises: [].} =
  clong(sigSafeCommittedLen())

proc repro_linux_sig_safe_mark_slot_closed() {.exportc, cdecl, raises: [].} =
  sigSafeMarkSlotClosed()

proc repro_linux_sig_safe_note_signal(signum: clong)
    {.exportc, cdecl, raises: [].} =
  ## Bridge to record the last terminating signum in the
  ## per-thread deep-diag slot. Async-signal-safe: `setKillDiagDeepSignalCode`
  ## does a single POD integer store into a threadvar. Ignored when
  ## deep mode is off.
  setKillDiagDeepSignalCode(int(signum))

proc repro_linux_install_terminating_signal_handlers(): cint
  {.importc, cdecl, raises: [].}
proc repro_linux_default_sigpipe()
  {.importc, cdecl, raises: [].}

# C-side bridges (imported). The exported Nim halves that
# libc calls back into (`repro_linux_thread_exit_flush`,
# `repro_linux_atfork_child`) are defined AFTER `withShimMuted` below.
proc repro_linux_arm_thread_exit_flush_c()
  {.importc, cdecl, raises: [].}
proc repro_linux_disarm_thread_exit_flush_c()
  {.importc, cdecl, raises: [].}
proc c_pthread_atfork(prepare, parent, child: pointer): cint
  {.importc: "pthread_atfork", header: "<pthread.h>", raises: [].}
proc repro_linux_atfork_child_c() {.importc, cdecl, raises: [].}

type
  FdKind = enum
    fkUnknown = 0
    fkRegular = 1
    fkFifo = 2
    fkSocket = 3
    fkDirectory = 4
    fkOther = 5

proc currentThreadId(): uint64 =
  ## Thread-cached `gettid`. Stable for the thread's lifetime; the
  ## fork-child handler clears the cache so a child re-fetches its own tid.
  if cachedTid == 0:
    cachedTid = uint64(c_gettid())
  cachedTid

proc currentPid(): uint64 {.raises: [].} =
  ## Thread-cached `getpid`. Process-constant; reset in the fork child.
  if cachedPid == 0:
    cachedPid = uint64(c_getpid())
  cachedPid

proc currentPpid(): uint64 {.raises: [].} =
  ## Thread-cached `getppid`. Reset in the fork child so the child
  ## re-fetches (its parent is the process that forked it).
  if cachedPpid == 0:
    cachedPpid = uint64(c_getppid())
  cachedPpid

proc resetIdentityCaches() {.raises: [].} =
  ## Invalidate the pid/ppid/tid caches. Called from the
  ## pthread_atfork CHILD handler: the child has a new tid, a new pid, and a
  ## new parent, so all three must be re-fetched on next use.
  cachedTid = 0
  cachedPid = 0
  cachedPpid = 0

proc processSeq(): uint64 =
  ## The sequence number of the next record of this process: one atomic
  ## add, taking no lock. `baseRecord` calls it for EVERY record, in a
  ## process the monitor does not record too, from any hooked call,
  ## including one a signal handler makes, or one a thread makes while it
  ## holds a lock glibc's fork() takes after the pthread_atfork prepare
  ## handlers (the stdio list lock, a malloc arena lock). It used to take
  ## `recordLock`, which the shim's prepare handler holds across fork, so
  ## such a call waited for ever on a forking thread that waited for the
  ## glibc lock (`repro_linux_atfork_prepare`). Nothing relied on the lock
  ## here beyond each number being unique and increasing: the number is
  ## never paired with the order of publication, which the lock did not
  ## serialize either. A fork child copies the counter as it was at the fork
  ## and goes on counting from there, as before.
  atomicAddFetch(addr nextProcessSeq, 1'u64, ATOMIC_RELAXED)

const
  RecordLockLossDetail =
    "linux record lock held for over a second by one fork in progress, " &
    "or for over 30 seconds by one publication, or by a thread absent from " &
    "this fork child: a record was dropped rather than wait on a holder " &
    "that, most likely, waits for a lock the recording thread holds"

proc acquireRecordLockForPublication(): bool {.raises: [].} =
  ## `recordLock` for one publication, or false when the publication must
  ## drop its record: a hook MUST NOT wait on it without bound, because the
  ## atfork prepare handler holds it while the forking thread waits for
  ## glibc locks the hook's own thread may hold
  ## (`repro_linux_atfork_prepare`). So the wait on a hold the prepare
  ## handler took is bounded at one second, and a hold an earlier wait
  ## already gave up on is not waited on at all. Another publication's hold
  ## is waited on for 30 seconds: it waits for nothing a hook's thread can
  ## hold, and a thread descheduled while it publishes must not make the
  ## others drop records, but a signal handler on its thread can still wait
  ## for something a hook's thread holds. A wait in a fork child made while
  ## it waited gives up: the holder is not in the child. A thread that already holds or
  ## awaits the lock (a signal handler interrupted it) does not wait at all
  ## (C note "THE RECORD LOCK IS NEVER WAITED ON WITHOUT BOUND FROM A
  ## HOOK" in linux_preload_runtime.nim). A caller that gets false reports
  ## the loss (`reportRecordLockLoss`); one that gets true releases with
  ## `releaseRecordLock`.
  recordLockAcquireBounded(addr recordLock)

proc releaseRecordLock() {.raises: [].} =
  ## Give back a hold `acquireRecordLockForPublication` took.
  recordLockRelease(addr recordLock)

var inForkChild: bool
  ## This process is a fork child that skips monitor bookkeeping until it
  ## execs: another thread held a shim lock at the fork, the fork was
  ## INTERRUPTED (its prepare handler took no record lock), or a raw fork
  ## of a multi-threaded parent made it. PROCESS-WIDE, not per thread: a
  ## thread the child creates later must skip too, or it would record with
  ## the state the vanished thread was updating, or wait for ever on a lock
  ## that thread held. Set only in the child of a fork-like call, while the
  ## forking thread is the child's only thread (threads the child creates
  ## later see it through pthread_create), and never cleared: exec loads a
  ## fresh image. A child that shares its creator's memory (a vfork child, a
  ## CLONE_VM process) never sets it, so it cannot leak into the creator.

template withShimMuted(body: untyped) =
  inc disabled
  try:
    try:
      body
    except CatchableError:
      discard
  finally:
    dec disabled

proc shouldBypass(): bool {.inline, raises: [].} =
  # SEC-818: before anything else, whether this is a fork-like child the
  # shim did not see created (`unseenForkCheck`).
  if unseenForkCheck():
    return true
  disabled > 0 or inForkChild or ctUnseenForkChild != 0

proc bypassEvidence(): bool {.inline, raises: [].} =
  ## `shouldBypass` for a hook that produces evidence. A fork child skipping
  ## monitor bookkeeping (see `repro_hook_fork`) drops that evidence, so it
  ## reports event-loss, once per process, with raw syscalls only; nothing
  ## here takes a shim lock. Hooks that only maintain bookkeeping (close,
  ## munmap) and the process hooks (fork, exec, spawn, exit) keep the plain
  ## `shouldBypass`: the exec'd image records itself.
  if unseenForkCheck():
    return true
  if disabled > 0:
    return true
  if inForkChild or ctUnseenForkChild != 0:
    reportForkChildSkippedEvidence()
    return true
  false

proc repro_linux_thread_exit_flush() {.exportc, cdecl, raises: [].} =
  ## Invoked by libc from the pthread-key value-destructor on
  ## thread exit. Flushes + closes + unregisters the calling thread's slot
  ## so a short-lived worker thread's buffered batch is durable before its
  ## TLS is torn down. Muted so the teardown emits no new records.
  ##
  ## `threadExitFlushSlot` also frees the thread's heap-resident slot (see
  ## `fragmentSlotOnHeap` in writer.nim). libc cleared this key's value
  ## before calling us, so drop `threadExitArmed` too: if a later TLS
  ## destructor on this thread emits a record (allocating a fresh slot),
  ## `emitRecord` re-arms the key and libc's destructor loop (up to
  ## PTHREAD_DESTRUCTOR_ITERATIONS passes) calls us again to flush and free
  ## it, instead of leaking it.
  # SEC-818: first, and nothing at all in a fork-like child the shim did not
  # see created: the slot it would flush is a copy of its creator's.
  if unseenForkCheck() or ctUnseenForkChild != 0:
    return
  withShimMuted:
    try: threadExitFlushSlot()
    except CatchableError: discard
  threadExitArmed = false

proc armThreadExitFlush() {.raises: [].} =
  ## Set the pthread key to a non-NULL sentinel so libc fires
  ## the thread-exit destructor for THIS thread. Called once per thread,
  ## right after it first opens its fragment slot (see emitRecord).
  repro_linux_arm_thread_exit_flush_c()

var ledgerPidNsMarked: uint64 = 0
  ## The pid namespace this process last wrote a tree-ledger marker for. A
  ## fork child inherits it and still compares its own namespace, which
  ## differs after `unshare(CLONE_NEWPID)` + fork. Racing threads at worst
  ## both write the marker, and the second write is an "already there".
var forkChildLedgerPid: cint = 0
  ## The pid whose own entry the libc atfork child handler just wrote, so the
  ## hooked fork's child does not write it again in `recordProcessStart`.
  ## Written only in a fork child (private memory) and consumed by the same
  ## process; keyed by pid so a value left behind by an internal fork that
  ## never reached the fork hook is never taken for another process's.

type LedgerWrite = object
  err: cint          ## 0, or the errno of the failed write
  nsUnknown: bool    ## the failure is that this process's pid namespace
                     ## could not be read (`linuxPidNamespaceSys`)

# The ledger writes below run in fork children in any state and, for a
# CLONE_VM process, in its creator while the child already runs on the
# creator's TLS: raw system calls only, and no Nim stack-trace frame.
{.push stackTrace: off, lineTrace: off.}
proc ledgerSyscall(nr, a1, a2, a3, a4, a5, a6: clong): clong
    {.cdecl, gcsafe, raises: [].} =
  c_raw_syscall6(nr, a1, a2, a3, a4, a5, a6)

proc writeTreeLedgerEntryRaw(pid: int; startTicks: uint64): LedgerWrite
    {.raises: [].} =
  ## Write the entry for (pid, startTicks) and the marker of THIS process's
  ## pid namespace (the namespace `pid` is relative to), through raw system
  ## calls. Touches no thread-local state and takes no lock, so it is safe
  ## in a fork child before anything in it is consistent, in a signal
  ## handler, and beside a CLONE_VM child. A namespace that cannot be read is
  ## a failure: the entry would carry a pid the guard cannot place (see
  ## `linuxPidNamespaceSys`).
  result.err = markTreeLedgerSys(ledgerSyscall, cstring(fragmentDir), pid,
    startTicks)
  var ns = 0'u64
  let nsErr = linuxPidNamespaceSys(ledgerSyscall, ns)
  if result.err == 0 and nsErr != 0:
    result.err = nsErr
    result.nsUnknown = true
  if result.err == 0 and ns != 0 and ns != ledgerPidNsMarked:
    result.err = markTreeLedgerPidNamespaceSys(ledgerSyscall,
      cstring(fragmentDir), ns)
    if result.err == 0:
      ledgerPidNsMarked = ns
{.pop.}

proc markForkChildInTreeLedger() {.raises: [].} =
  ## This fork child's own tree-ledger entry (and its pid-namespace marker),
  ## written in ANY fork child before it runs program code: from the libc
  ## atfork child handler, which runs for every libc fork including the ones
  ## glibc makes internally through `__fork` (`daemon(3)`, `forkpty(3)`),
  ## which never reach `repro_hook_fork`; and from the raw-fork child
  ## callback (`syscall(SYS_fork / SYS_clone)`, a trapped inline clone,
  ## glibc's `clone(3)` without CLONE_VM, `_Fork(3)`), which runs no atfork
  ## handler and whose parent writes no entry either. Without it such a child
  ## had no entry at all, and once it cleared its `REPRO_MONITOR_*` needles
  ## the guard could not see it outlive the root.
  ##
  ## Allocation- and lock-free (`writeTreeLedgerEntryRaw`): the child may
  ## hold a lock image of another thread, and the private heap's own atfork
  ## handler may not have run yet. A failed write (including a pid namespace
  ## this child cannot read) cannot be recorded normally here, so it is
  ## reported through the pre-encoded fork-child loss frame
  ## (`reportForkChildSkippedEvidence`, raw syscalls): the capture is graded
  ## incomplete rather than missing the entry silently. A written entry is
  ## remembered (`forkChildLedgerPid`) so the hooked fork's child does not
  ## write it again in `recordProcessStart`.
  if not initialized or fragmentDir.len == 0:
    return
  let pid = c_getpid()
  if pid <= 0:
    return
  let w = writeTreeLedgerEntryRaw(int(pid),
    linuxProcStartTicksSys(ledgerSyscall, int(pid)))
  if w.err != 0:
    reportForkChildSkippedEvidence()
  else:
    forkChildLedgerPid = pid

proc repro_linux_atfork_prepare() {.cdecl, raises: [].} =
  # The shared table is atomic; its process-local mapped-shard sequence is
  # mutable. Fork must copy that view only between complete publications.
  #
  # LOCK ORDER WITH GLIBC'S FORK. glibc's fork() runs the prepare handlers
  # FIRST and takes its own stdio list lock and the malloc arena locks only
  # afterwards, so from here until the parent or child handler the forking
  # thread holds `recordLock` while it waits for those glibc locks. Another
  # thread may hold one of them and make a hooked call: a signal handler
  # that opens a file after interrupting malloc, or a fopencookie write
  # callback that fflush(NULL) or malloc_stats(3) runs under one of them.
  # Had that hook waited here without bound, neither thread would ever go
  # on. So no hook waits on `recordLock` without bound: a record's sequence
  # number takes no lock (`processSeq`), and a publication waits at most one
  # second on one hold this handler took, then drops its record and reports
  # the loss (`acquireRecordLockForPublication`).
  #
  # This handler's own wait follows the same rules
  # (`ct_record_lock_take`): it waits at most one second on another fork's
  # hold, since the forking thread may itself hold the glibc lock that fork
  # waits for (a cookie callback that fflush(NULL) runs calling fork()), and
  # 30 seconds on a publication's hold, which waits for nothing a hook's
  # thread can hold unless a signal handler on its thread does. It gives up in a fork child made while it waited (a
  # signal handler forked), whose copy of the lock is held by a thread that
  # is not there. On a thread already busy with the lock (a signal handler
  # forked while it held or awaited it) it takes nothing. A fork whose
  # prepare took nothing is INTERRUPTED: it goes on without the lock, and
  # its child skips monitor bookkeeping and reports a loss (C note "THE
  # RECORD LOCK IS NEVER WAITED ON WITHOUT BOUND FROM A HOOK").
  recordLockForkPrepare(addr recordLock)

proc repro_linux_atfork_parent() {.cdecl, raises: [].} =
  # Nothing to give back after an INTERRUPTED fork: the interrupted
  # publication still holds or awaits the lock and releases it itself.
  discard recordLockForkRelease(addr recordLock)

proc shimLocksFreeInForkChild(): bool {.raises: [].}

proc repro_linux_atfork_child() {.exportc, cdecl, raises: [].} =
  ## Reset the child's inherited slot + registry so it never
  ## replays the parent's buffered frames or writes through the COW-shared
  ## fd. Muted so no record is emitted during the reset.
  # The child has a fresh pid/ppid/tid; drop the inherited (COW) caches
  # so `baseRecord` re-fetches them for the child's records. Runs inside fork()
  # in the child before fork() returns, so every child record sees fresh values.
  # prepare acquired this lock on the forking thread, unless the fork was
  # INTERRUPTED (a signal handler forked while this thread held or awaited
  # the lock, or prepare's wait gave up). Release the child's copy before
  # detaching/re-attaching its private producer view. The hold's note goes
  # with it, so the child's own publications never take the copy for a hold
  # still in progress.
  let forkInterrupted = not recordLockForkRelease(addr recordLock)
  # This child was seen: a hook must not take it for an unseen one.
  noteForkChildReset()
  # Sampled before anything below can take a lock: the memory is the
  # parent's at the fork instant, so a lock found held here was held by a
  # parent thread that does not exist in the child.
  forkChildLocksFree = shimLocksFreeInForkChild()
  if not forkChildLocksFree:
    # Whatever called fork -- the hooked `fork`, or a libc-internal one such
    # as daemon(3)'s that never reaches `repro_hook_fork` -- this child must
    # not touch shim state a vanished thread was updating. It skips monitor
    # bookkeeping until exec and reports evidence it skips (`bypassEvidence`).
    inForkChild = true
  if forkInterrupted:
    # The fork went on without the record lock: the producer view this
    # child copied may be mid-update. And when a signal handler forked, the
    # interrupted publication goes on in this child too once the handler
    # returns, with the slot and the producer view it was using, and
    # releases its hold itself (a wait gives up here instead). So neither
    # is reset below, and the child skips monitor bookkeeping until exec,
    # as when another thread held a shim lock at the fork. It reports the
    # loss now, with raw system calls only, so its capture reads incomplete
    # even if it makes no hooked call before it ends.
    inForkChild = true
    reportForkChildSkippedEvidence()
  resetIdentityCaches()
  # Before anything else that could allocate, and before the program's own
  # atfork handlers and code: the needle sweep covers the child until then.
  inc disabled
  markForkChildInTreeLedger()
  dec disabled
  if forkInterrupted:
    return
  withShimMuted:
    try: discardFragmentSlotAfterFork()
    except CatchableError: discard
    # The child inherited the parent's dep-queue mapping COW; detach
    # + re-attach FRESH so the child publishes through its OWN fd, never the
    # parent's inherited handle. Empty path ⇒ no ring, a harmless no-op.
    try: discardDepQueueAfterFork(depShmPath)
    except CatchableError: discard

proc sampleKillDiag(phase: string) {.raises: [].} =
  ## Precise-attribution instrumentation for the parent-side
  ## kill-before-flush residual. Publishes the calling thread's current
  ## shim state ("phase=<name> bypassed=<0|1> inForkChild=<0|1>
  ## disabled=<N>") to the writer's per-thread diag context slot so any
  ## subsequent read-tail-pending marker carries this attribution. The
  ## writer's mergeFragments extracts the last-seen ctx from an unmatched
  ## pending marker and copies it into the synthetic event-loss detail;
  ## empty no-op when IO_MON_KILL_DIAG is off. Kept branch-cheap so the
  ## non-diagnostic build path pays only the env-var probe on first call.
  when false: # keep string ops out of hot builds
    discard
  var buf = "phase=" & phase &
    " bypassed=" & (if shouldBypass(): "1" else: "0") &
    " inForkChild=" & (if inForkChild: "1" else: "0") &
    " disabled=" & $disabled &
    " pid=" & $c_getpid() &
    " ppid=" & $c_getppid()
  setKillDiagContext(buf)
  setKillDiagDeepLastHook(phase)

proc readProcFile(path: cstring): string {.raises: [].} =
  ## The contents of a small procfs file, or "" on any error. Replaces
  ## `readFile` on the hook path: `readFile` goes through stdio, and glibc's
  ## `fopen` allocates its `FILE` with the process's `malloc` — the HOST's, if
  ## it replaces malloc — from inside a hook the host may have entered while
  ## holding its allocator lock (see `shim/linux_private_heap.c`). This reads
  ## with the real `open`/`read`/`close` into a Nim string, which the shim's
  ## private heap backs.
  const O_RDONLY_CLOEXEC = 0o2000000.cint   # O_RDONLY | O_CLOEXEC
  let fd = realOpen(path, O_RDONLY_CLOEXEC, 0)
  if fd < 0:
    return ""
  var used = 0
  result = newString(4096)
  while true:
    if used == result.len:
      result.setLen(result.len * 2)
    let n = realRead(fd, addr result[used], csize_t(result.len - used))
    if n < 0:
      if c_get_errno() == 4: continue   # EINTR
      used = 0
      break
    if n == 0:
      break
    used += int(n)
  discard realClose(fd)
  result.setLen(used)

proc sampleKillDiagArgvOnce() {.raises: [].} =
  ## One-shot per-thread /proc/self/cmdline snapshot. The
  ## cmdline stays constant after the last execve, so subsequent calls
  ## are no-ops (guarded inside `setKillDiagDeepArgv`). Silently returns
  ## on read failure so the shim never depends on procfs for
  ## correctness. `withShimMuted` prevents the read itself from being
  ## re-sampled by our own file-open hooks.
  if not killDiagDeepIsOn():
    return
  var content: string
  withShimMuted:
    content = readProcFile("/proc/self/cmdline")
  if content.len == 0:
    return
  let bufPtr =
    cast[ptr UncheckedArray[byte]](unsafeAddr content[0])
  setKillDiagDeepArgv(bufPtr, content.len)

proc baseRecord(kind: MonitorRecordKind;
                observationKind: MonitorObservationKind): MonitorRecord =
  result = MonitorRecord(
    kind: kind,
    observationKind: observationKind,
    seq: processSeq(),
    probeResult: prUnknown)
  if kind == mrProcessExec:
    # vfork shares the suspended parent's TLS and skips pthread_atfork.
    # Attribute both exec attempts and failures to the actual caller without
    # overwriting caches the parent will reuse when the child execs or exits.
    result.osPid = uint64(c_getpid())
    result.parentOsPid = uint64(c_getppid())
    result.threadId = uint64(c_gettid())
  else:
    result.osPid = currentPid()
    result.parentOsPid = currentPpid()
    result.threadId = currentThreadId()

proc stampRunId(record: var MonitorRecord) {.raises: [].} =
  ## Scope Linux records to the launcher's run id so reused fragment directories
  ## can be filtered without relying only on pid ownership.
  if runId.len == 0 or detailToken(record.detail, "run").len > 0:
    return
  if record.detail.len > 0:
    record.detail.add " "
  record.detail.add "run=" & runId

# The participant-busy depth of the stackable-hooks coordination ABI v1.
# Every participant exports `__STACKABLE_BUSY`, a
# `{pthread_once_t; pthread_key_t}` whose canonical instance is the one
# `dlsym(RTLD_DEFAULT, ...)` returns; the depth of the current thread is
# `(uintptr_t) pthread_getspecific(key)` after `pthread_once` has created the
# key. A participant raises the depth around its OWN work and runs every call
# it forwards for the program at depth zero, so a non-zero depth means "this
# observation is the participant's, not the program's". A process with no
# participant has no symbol and reads as depth zero. The same reading as the
# macOS shim's (`macos_interpose`).
#
# `dlsym` here is the shim's own export, which forwards `RTLD_DEFAULT` to the
# loader unchanged (a tail jump to the real `dlsym`, so the loader answers
# relative to the calling object, not the shim's `-Bsymbolic` scope), so the
# lookup searches the global scope exactly as a participant's own lookup does.
{.emit: """
#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef struct { pthread_once_t once; pthread_key_t key; } repro_stackable_busy_t;
static repro_stackable_busy_t *repro_busy_canon = 0;
static void repro_busy_create_key(void) {
  (void)pthread_key_create(&repro_busy_canon->key, 0);
}
/* The canonical object is honoured only when it is defined in one of the
   named client images (realpath-canonical). Returns 1 when honoured, 0 when
   there is no such object, -1 when one exists outside every client image
   (refused: the depth then reads as zero). `clients` is only read; it is
   `char **` because that is what Nim's `cstringArray` passes, and a
   `const char **` parameter makes the call an incompatible-pointer-types
   error under GCC 14 (C does not convert `char **` to `const char **`). */
static int repro_busy_resolve(char **clients, int nclients) {
  repro_busy_canon = 0;
  void *sym = dlsym(RTLD_DEFAULT, "__STACKABLE_BUSY");
  if (sym == 0) return 0;
  Dl_info info;
  char real[PATH_MAX];
  if (dladdr(sym, &info) == 0 || info.dli_fname == 0 ||
      realpath(info.dli_fname, real) == 0) return -1;
  for (int k = 0; k < nclients; k++) {
    if (strcmp(real, clients[k]) == 0) {
      repro_busy_canon = (repro_stackable_busy_t *)sym;
      return 1;
    }
  }
  return -1;
}
static uintptr_t repro_busy_depth(void) {
  if (repro_busy_canon == 0) return 0;
  (void)pthread_once(&repro_busy_canon->once, repro_busy_create_key);
  return (uintptr_t)pthread_getspecific(repro_busy_canon->key);
}
""".}
proc repro_busy_resolve(clients: cstringArray; nclients: cint): cint
  {.importc, nodecl, raises: [].}
proc repro_busy_depth(): uint {.importc, nodecl, raises: [].}

# The client's own images: the named `client=` libraries, and every library
# under a client's own Nix store directory (`/nix/store/<hash>-<name>/`). The
# loader maps a client and its libraries before any of its code runs, so no
# busy depth can mark those maps; they are attributed by image instead, and
# only these are. A client outside `/nix/store` covers its exact image only. A
# library from any other prefix, even one only a client needs (a `libgcc_s`
# from the toolchain's prefix), is recorded as the program's input: the
# program may use it later, already mapped, without any new load to record.
# The same rule as the macOS shim's.
var
  gClientImagePaths: seq[string]
    ## The clients' realpaths. Written once at init, on the initialising
    ## thread, and only read afterwards. Zero-initialised, like
    ## `gBlessedEndpoint`.
  gClientStorePrefixes: seq[string]
    ## `/nix/store/<hash>-<name>/` of each client in the store, with the
    ## trailing slash. Written and read like `gClientImagePaths`.
  gBusyRefused: bool
    ## A canonical `__STACKABLE_BUSY` exists but is defined in no client
    ## image, so the depth is not read (`repro_busy_resolve`).

const NixStorePrefix = "/nix/store/"

proc clientStorePrefix(real: string): string =
  ## `/nix/store/<hash>-<name>/` for a realpath in the store, else "".
  if not real.startsWith(NixStorePrefix):
    return ""
  let slash = real.find('/', NixStorePrefix.len)
  if slash <= NixStorePrefix.len:
    return ""
  real[0 .. slash]

proc pathIsClientImage(path: string): bool {.raises: [].} =
  for image in gClientImagePaths:
    if path == image:
      return true
  for prefix in gClientStorePrefixes:
    if path.startsWith(prefix):
      return true
  false

proc libraryIsClients(path: string): bool {.raises: [].} =
  ## Whether a loaded library is a client's own image (see above), by its
  ## REALPATH only, read muted so the resolution is not recorded as the
  ## program's. Not by the loader's path: a symlink inside a client's store
  ## directory that points into another package names that package's
  ## library, which is the program's input. A library whose realpath cannot
  ## be read is recorded.
  if gClientImagePaths.len == 0 or path.len == 0:
    return false
  # The PATH_MAX buffer realpath(3) writes into is on the heap, not in this
  # frame: the library scan runs it from inside the program's own `dlopen`
  # call, on whatever thread stack that is, and a 4 KiB array here was the
  # deepest frame a hooked call added (the stack budget of
  # tests/linux/test_io_mon_shim_static_tls_small_stack_threads.nim).
  var resolved = newString(4096)
  withShimMuted:
    if realpath(cstring(path), cstring(resolved)) != nil:
      resolved.setLen(len(cstring(resolved)))
    else:
      resolved.setLen(0)
  resolved.len > 0 and pathIsClientImage(resolved)

var gParticipantElisions: int
  ## How many observations this process elided at a non-zero depth; each
  ## one's ordinal goes into its `mrParticipantElision` record, so two
  ## elisions of one kind stay two set elements. Incremented atomically: any
  ## host thread may be doing a participant's work. Zero-initialised, like
  ## `gBlessedEndpoint`.

const ParticipantElidableKinds = {mrFileOpen, mrFileRead, mrPathProbe,
  mrFileWrite, mrDirectoryEnumerate, mrPathMutation,
  mrEnvRead, mrSysctlRead, mrTimeRead, mrNonDeterministic, mrExternalContent}
  ## What a participant's own work can produce in a program's process, and
  ## may be elided by depth. Not the process tree (a participant forwards
  ## every exec at depth zero, and a process's existence is never "its own
  ## work"), and never a META or loss record. The same set as the macOS shim's.
  ##
  ## NOT LIBRARY LOADS: they are attributed by image only (the client's own
  ## images, below). A Linux library-load record comes from a scan of the
  ## loader's link map, and a scan records every object new since the
  ## previous one, whoever loaded it, so a scan a busy participant triggered
  ## would elide libraries the program loaded through calls no hook sees
  ## (glibc's internal `__libc_dlopen`, for NSS modules); and a participant's
  ## `dlopen` of a library the program `dlopen`s later would leave the
  ## program's load nothing new to record.
  ##
  ## NOT CONNECTS: a connect is exempt only through the identity-checked
  ## blessed endpoint (`blessedConnectToken`). Elided by depth, a connect to
  ## any peer, blessed or not, would be excused unchecked.

proc participantBusy(kind: MonitorRecordKind): bool {.inline, raises: [].} =
  ## Whether an observation of `kind` made now is a coordination participant's
  ## own work. Always false unless a blessed daemon was named and parsed: the
  ## depth is resolved only then (`repro_monitor_shim_init`). Always false
  ## while a deferred event is classified (`inDeferredDrain`): the depth of
  ## the draining thread is not the depth of the thread that made the call,
  ## and an event drained at a participant's depth would otherwise be elided
  ## although the program made it. A participant's own raw inline syscalls
  ## are recorded instead, which over-records and is sound.
  kind in ParticipantElidableKinds and not inDeferredDrain and
    repro_busy_depth() > 0

proc participantElision(record: MonitorRecord): MonitorRecord {.raises: [].} =
  ## The record written in place of `record` when a participant was busy: its
  ## process and thread, the elided kind in `flags`, and its ordinal in this
  ## process in `result`. No path, and no detail but the pin this process's
  ## blessing was honoured under (`gBlessedPinStamp`): the observation is not
  ## an input of the program, and what it named is the participant's business.
  let ordinal = atomicInc(gParticipantElisions)
  MonitorRecord(kind: mrParticipantElision,
    observationKind: moParticipantElision,
    seq: record.seq,
    osPid: record.osPid, parentOsPid: record.parentOsPid,
    threadId: record.threadId, result: int64(ordinal),
    flags: uint32(ord(record.kind)),
    detail: gBlessedPinStampBare,
    probeResult: prUnknown)

proc readMarkIsNew(fd: cint): bool {.inline, raises: [].} =
  ## `podFileReadMarkIsNew`, except while a participant is busy: its read is
  ## elided (`publishRecord`) and must NOT mark the descriptor as read, or the
  ## program's own later read of it would be the repeat that records nothing.
  if participantBusy(mrFileRead): true
  else: podFileReadMarkIsNew(fd)

proc publishRecord(record: MonitorRecord): bool {.raises: [].} =
  ## `emitRecord`, answering whether the record was handed to the transport
  ## (true), or a gate below dropped it (false). A transport failure past the
  ## hand-off is reported as loss by the transport itself (on the file
  ## transport, `noteDroppedRecord` in writer.nim, before the error that
  ## `withShimMuted` discards here), so it counts as handed off. The
  ## resolution dedup remembers only a handed-off record.
  if not initialized or fragmentDir.len == 0 or shouldBypass():
    return false
  # Event-interest gate (docs/contributors/event-interest-filter.md §4). Skip
  # the whole record — construction already happened at the call site, but the
  # expensive publish (gset insert + dedup, or fragment write) is avoided — for a
  # category the consumer did not ask for. `shimRecordWanted` returns true for
  # META/loss kinds, so a suppressed interest can never drop an `mrEventLoss`
  # (LF-1: that would risk a false `mcComplete`), and for the LIFECYCLE kinds
  # (`mrProcessStart`/`Exec`/`Spawn`) under every interest: the merge grades
  # the tree from them, and the host filter removes them from the depfile
  # afterwards when `proc` was not asked for
  # (docs/contributors/event-interest-filter.md §1.2, §5). So are the write
  # records (`AuthorshipObservations`, whether an `mrFileOpen` for writing or an
  # `mrFileWrite`): the merge checks who wrote a breakaway report against them.
  if not shimRecordWanted(gInterest, record.kind, record.observationKind):
    return false
  # A stackable-hooks participant's OWN work (the busy depth is non-zero) is
  # not the program's input: it is written as a counted `mrParticipantElision`
  # instead. The depth is resolved only when a blessed daemon is named, so
  # without one this is a zero test and nothing changes.
  if participantBusy(record.kind):
    return publishRecord(participantElision(record))
  if record.kind == mrLibraryLoad and libraryIsClients(record.path):
    # A map of a blessed client's own image: the client's, though no depth
    # could mark it.
    return publishRecord(participantElision(record))
  # Evidence-scope gate, RIGHT HERE and not at the host, because the
  # whole point of `--evidence=reads-only` is to MEASURE what the records cost:
  # a mode that publishes the record and filters it later saves nothing and
  # measures nothing. So the expensive part — the gset insert + dedup, or the
  # fragment write — is what this skips.
  #
  # A DIFFERENT PREDICATE FROM THE ONE ABOVE, deliberately. `shimRecordWanted`
  # gates on the record's KIND; this gates on its RESULT, and no refinement of
  # `EventCategory` can do it because success is not a kind (measured: gating a
  # probes category yields 41,736 records where `reads-only` means 23,049,
  # discarding 2,066 successful probes and keeping 20,753 failed opens).
  #
  # `recordIsFailedExistenceLookup` answers false for every META kind BY
  # CONSTRUCTION — it asks `categoryOf`, the one definition of what META is — so
  # exactly as with `shimRecordWanted` above, a narrowed capture can never drop
  # an `mrEventLoss` and manufacture a false `mcComplete` (LF-1). That is
  # asserted exhaustively over `MonitorRecordKind` in
  # `tests/portable/test_io_mon_evidence_scope.nim`, not left to this comment.
  if not recordInEvidenceScope(gEvidenceScope, record):
    return false
  # Refresh the diagnostic context on every emit so an
  # unmatched pending marker carries the LAST-observed record kind
  # instead of the stale "phase=init" from the constructor. A process
  # that reads then dies via raw exit_group (bypassing every hook AND
  # the destructor AND the signal handler) will have the final pending
  # marker's ctx reflect the most recent record's `kind` — a class
  # signal for kill-before-flush attribution + a target for future
  # instrumentation. Cheap no-op when IO_MON_KILL_DIAG is off.
  when defined(io_mon_kill_diag_hot):
    sampleKillDiag("emit kind=" & $ord(record.kind))
  else:
    if killDiagIsOn():
      sampleKillDiag("emit kind=" & $ord(record.kind))
  # Always refresh the deep-diag last-emit slots when
  # deep mode is on. This runs OUTSIDE `withShimMuted` so the ctx and
  # last-path/kind slot both reflect the same emit even when the
  # process dies before the batch flushes. Non-deep mode: single
  # branch mispredict (killDiagDeepIsOn returns false).
  if killDiagDeepIsOn():
    setKillDiagDeepLastPath(record.path, ord(record.kind))
  withShimMuted:
    var stamped = record
    stampRunId(stamped)
    # All host threads share one producer. Its local shard mapping sequence
    # can grow even though the shared-memory inserts themselves are atomic.
    # Muting precedes the lock so allocation/file hooks cannot reenter it.
    #
    # The wait is bounded: the atfork prepare handler holds this lock while
    # its thread waits for glibc locks this thread may hold
    # (`repro_linux_atfork_prepare`). A record that cannot get the lock is
    # dropped, and the loss is reported without taking any lock, through
    # the pre-encoded frame this process armed at init, appended to a loss
    # file in the fragment directory, which the host merges whichever
    # transport the records take; or, when no file can be written, through
    # the dependency set's lock-free loss signal
    # (`repro_dep_set_signal_loss`); when neither can be written, the loss
    # stays pending until a later publication writes it (below) or
    # `reportShimSiteLosses` publishes it from normal context. Either way
    # the capture reads incomplete, never complete without the record. The
    # record was not handed off, so the resolution dedup must not remember
    # it.
    if not acquireRecordLockForPublication():
      reportRecordLockLoss()
      return false
    try:
      appendFragmentRecord(fragmentDir, stamped)
      # A record-lock loss still owed (no descriptor was left for its frame
      # and there is no dependency set) goes out beside this record, which
      # just reached the transport, and is flushed at once: waiting for the
      # next report would lose it in a process that then ends through a raw
      # exit_group or a fatal signal, which reach no report. Taken only
      # once it was written; a failure here leaves it owed.
      if recordLockLossIsPending():
        var loss = baseRecord(mrEventLoss, moEventLoss)
        loss.detail = RecordLockLossDetail
        stampRunId(loss)
        appendFragmentRecord(fragmentDir, loss)
        flushFragmentBatch()
        discard takeRecordLockLossPending()
    finally:
      releaseRecordLock()
    # Arm the pthread-key thread-exit flush once per thread,
    # right after this thread's slot is open (appendFragmentRecord opened /
    # registered it above). libc then fires the value-destructor on this
    # thread's exit, flushing + closing + unregistering its slot. This lets
    # a worker thread keep the 64 KiB batching win — its durability no
    # longer depends on the process-exit destructor (which cannot reach an
    # already-dead worker's TLS) nor on an eager per-record flush.
    if not threadExitArmed:
      armThreadExitFlush()
      threadExitArmed = true
    # Belt-and-braces: worker threads (non-main) ALSO flush eagerly per
    # record. On glibc/musl the pthread-key destructor above runs while
    # native TLS is still valid and makes this redundant, but the eager
    # flush is a zero-risk fallback for any exotic libc whose key-destructor
    # ordering we have not characterised. The main thread keeps a pure
    # batch (flushed by the process-exit destructor / registry sweep).
    if mainThreadId != 0 and record.threadId != mainThreadId:
      flushFragmentBatch()
  true

var gPrearmReplay: bool
  ## Set while a call kept before the hooks were armed is classified
  ## (`replayPrearmRawCalls`): every record it makes, other than a loss,
  ## carries ` prearm=1`, so the evidence says what was observed before
  ## arming. A plain global: replay runs on the arming thread only.

proc emitRecord(record: MonitorRecord) {.raises: [].} =
  if gPrearmReplay and record.kind != mrEventLoss:
    var marked = record
    if marked.detail.len > 0:
      marked.detail.add ' '
    marked.detail.add PrearmDetailToken & "=1"
    discard publishRecord(marked)
    return
  discard publishRecord(record)

proc markTreeLedgerEntry(pid: cint; startTicks: uint64) {.raises: [].} =
  ## Write the tree-ledger entry for (pid, startTicks) (`io_mon/tree_ledger`):
  ## the evidence the host's descendant guard checks for
  ## liveness after the root exits, which, unlike this process's
  ## `/proc/<pid>/environ` (its own stack), the program cannot overwrite.
  ## Synchronous and NOT gated by the event interest. A failed write is
  ## published as a loss and flushed at once, so a capture whose ledger may be
  ## short is never graded complete.
  ##
  ## The entry's pid is relative to this process's pid namespace, so the
  ## namespace is recorded too (`markTreeLedgerPidNamespace`), once per
  ## process and namespace: a guard in another namespace cannot check the pid
  ## and must say so instead of matching it against an unrelated process.
  if not initialized or fragmentDir.len == 0 or pid <= 0:
    return
  let w = writeTreeLedgerEntryRaw(int(pid), startTicks)
  if w.err != 0:
    var loss = baseRecord(mrEventLoss, moEventLoss)
    loss.detail = "linux tree ledger write failed errno=" & $w.err &
      " pid=" & $pid
    if w.nsUnknown:
      loss.detail.add " (this process's pid namespace could not be read, " &
        "so the guard could not place the pid)"
    emitRecord(loss)
    withShimMuted:
      try: flushFragmentBatch()
      except CatchableError: discard

proc markSelfInTreeLedger() {.raises: [].} =
  let selfPid = c_getpid()
  markTreeLedgerEntry(selfPid, linuxProcStartTicksSys(ledgerSyscall,
    int(selfPid)))

proc markChildInTreeLedger(childPid: int) {.raises: [].} =
  ## The child's entry, written by the PARENT before fork / posix_spawn
  ## returns to the program: the child may not have run yet, and by the time
  ## it does the parent may have exited.
  if childPid <= 0:
    return
  markTreeLedgerEntry(cint(childPid), linuxProcStartTicksSys(ledgerSyscall,
    childPid))

# THE LAUNCHER'S SETTINGS (io_mon/monitor_settings): read once at init, from
# the file `REPRO_MONITOR_SETTINGS` names. Every capture value below comes
# from it and from nothing else, so neither the program that started this
# process nor a library initialiser that ran first can change what it
# captures, where its records go or which run they belong to. Without usable
# settings the variables still route the records, so the consumer receives
# this process's report; the process-start record then says
# `settings=none`, and the launcher's merge grades that as a loss.
var launcherSettings: LauncherSettings

proc setting(name: string): string {.raises: [].} =
  if launcherSettings.ok: launcherSettings.value(name) else: getEnv(name)

proc recordProcessStart() {.raises: [].} =
  # The tree-ledger entry first: it is the guard's liveness evidence, and it
  # must exist before this process runs any program code (shim init runs
  # before `main`; the fork child's call runs before `fork` returns there).
  # In the child of a hooked fork the atfork child handler has just written
  # it (`markForkChildInTreeLedger`), so it is not written a second time.
  let selfPid = c_getpid()
  if forkChildLedgerPid != 0 and forkChildLedgerPid == selfPid:
    forkChildLedgerPid = 0
  else:
    markSelfInTreeLedger()
  var record = baseRecord(mrProcessStart, moProcessStart)
  record.detail = "linux-preload-hooks" & gBlessedPinToken & gBlessedPinStamp
  # The digest of the settings this process captures with, for the
  # launcher to compare with its own (`mergeFragments`).
  record.detail.add " " & SettingsToken & "=" &
    (if launcherSettings.ok: launcherSettings.digest else: SettingsNone)
  # THE RESOLVED IMAGE (docs/usage.md, "The process-start image"). The exec
  # and spawn records carry what the program PASSED: a bare name looked up in
  # the program's own PATH, or a path relative to its working directory, which
  # nothing records. The kernel's answer is `/proc/self/exe`: the absolute,
  # physical path of the file this image runs, symlinks resolved, read at
  # init. It covers every way in, `posix_spawnp`, the `execvp` family,
  # `fexecve`, `posix_spawn` with file actions, alike. An unreadable or
  # over-long link is recorded as an empty path plus `image=unresolved`, so a
  # consumer can tell it from a shim that predates the field.
  record.path = selfImagePath
  if selfImagePath.len == 0:
    record.detail.add " image=unresolved"
  emitRecord(record)

proc emitEventLoss(detail: string; result: int64 = 0) {.raises: [].} =
  var record = baseRecord(mrEventLoss, moEventLoss)
  record.detail = detail
  record.result = result
  emitRecord(record)

# A NESTED LAUNCHER (io_mon/monitor_settings, "NESTED LAUNCHER"). An io-mon
# host running in this run writes settings of its own for the tree it starts,
# so that tree reports another digest. The host announces its settings file
# here first. This shim accepts the announcement only when this process runs
# an executable the run's settings list, by content, and it started with no
# preload but this shim and no audit library. An accepted announcement is
# kept, and the exec that enters the nested tree with those settings carries
# it on its record (`emitExecAttempt`): the digest, the nested run and this
# process's start time. Nothing else is trusted: the enclosing merge accepts
# the nested digest only for that process and its recorded descendants, and
# only when the announcing process itself descends from the run's root.
type Announcement = object
  path, digest, run: string

const MaxAnnouncements = 256
  ## Slots are never reused (an exec in a fork child reads them without the
  ## lock); past this, an announcement is refused, a loss and not a hang.
var gAnnouncements: array[MaxAnnouncements, Announcement]
var gAnnouncementCount: int
  ## Entries below this are complete and never change; written under
  ## `gAnnounceLock` with a release store, read with an acquire load (an exec
  ## in a fork child reads them without the lock).
var gAnnounceLock: int32
var gExeIdentity, gExeDigest: string
  ## The last `/proc/self/exe` hashed, by `fileIdentity`, under the lock.
const AnnounceLockSpins = 200_000
  ## A fork child can inherit the lock held by a thread that does not exist
  ## in it; after this many yields the announcement is refused instead.

proc ownShimImage(output: cstring; cap: cint): cint
  {.importc: "repro_linux_own_shim_image", raises: [].}
proc c_realpath(path, resolved: cstring): cstring
  {.importc: "realpath", header: "<stdlib.h>", raises: [].}
proc c_strncmp(a, b: cstring; n: csize_t): cint
  {.importc: "strncmp", header: "<string.h>", raises: [].}
proc auditImageCount(output: cstring; cap: cint): cint
  {.importc: "repro_linux_audit_images", raises: [].}
proc c_sched_yield(): cint {.importc: "sched_yield", header: "<sched.h>",
  raises: [].}

proc narrowerThanThisRun(nested: LauncherSettings): string {.raises: [].} =
  ## Why the nested settings would capture less than this run does, or "".
  ## Interest, evidence and io_uring are compared here; a blessed daemon or a
  ## site table the nested host accepts is checked again by the enclosing
  ## merge, which decides exemptions itself.
  let interest = shimInterestFromEnv(nested.value("REPRO_MONITOR_INTEREST"))
  if not (gInterest <= interest):
    return "the announced settings capture fewer kinds of event than this run"
  let scope =
    if nested.value("REPRO_MONITOR_COLLECTION_EVIDENCE").len > 0: esFull
    else: parseEvidenceScopeToken(nested.value("REPRO_MONITOR_EVIDENCE"))
  if scope != esFull and scope != gEvidenceScope:
    return "the announced settings record less evidence than this run"
  if launcherSettings.value("REPRO_MONITOR_IO_URING") != "allow" and
      nested.value("REPRO_MONITOR_IO_URING") == "allow":
    return "the announced settings allow io_uring, which this run refuses"
  ""

proc announceSettingsLocked(path, listed: string): string {.raises: [].} =
  let identity = fileIdentity("/proc/self/exe")
  let exeDigest =
    if identity.len > 0 and identity == gExeIdentity: gExeDigest
    else: fileContentSha256("/proc/self/exe")
  if identity.len > 0 and exeDigest.len > 0:
    gExeIdentity = identity
    gExeDigest = exeDigest
  if not listsLauncher(listed, exeDigest):
    return "this executable is not a listed nested launcher (sha256 " &
      (if exeDigest.len > 0: exeDigest else: "unknown") & ")"
  # The environment this process STARTED with: a constructor that ran before
  # this shim's (glibc runs them in reverse load order) could have rewritten
  # the live one.
  let audit0 = initialEnvironment("LD_AUDIT")
  let preload0 = initialEnvironment("LD_PRELOAD")
  let libraryPath0 = initialEnvironment("LD_LIBRARY_PATH")
  if not (audit0.ok and preload0.ok and libraryPath0.ok):
    return "this process's starting environment cannot be read"
  if audit0.value.len > 0:
    return "this process started with LD_AUDIT"
  if libraryPath0.value != launcherSettings.value(LibraryPathEnvVar):
    return "this process started with an LD_LIBRARY_PATH the launcher did not give the tree"
  var audit = newString(256)
  if auditImageCount(cstring(audit), cint(audit.len)) > 0:
    return "a loaded object names an audit library"
  var own = newString(4096)
  let n = ownShimImage(cstring(own), cint(own.len))
  if n <= 0:
    return "this shim's own image cannot be resolved"
  own.setLen(n)
  var preloaded = false
  for entry in preload0.value.split({':', ' '}):
    if entry.len == 0:
      continue
    var real = newString(4096)
    if not entry.startsWith("/") or
        c_realpath(cstring(entry), cstring(real)) == nil or
        $cstring(real) != own:
      return "this process started with a preload other than this shim"
    preloaded = true
  if not preloaded:
    return "this process started without this shim in LD_PRELOAD"
  if path.len == 0 or path == getEnv(SettingsEnvVar):
    return "no settings of its own"
  let nested = readSettings(path)
  if not nested.ok:
    return "the announced settings are not a launcher's (" & nested.problem & ")"
  let run = nested.value("REPRO_MONITOR_SESSION")
  if run.len == 0 or run == runId or ' ' in run:
    return "the announced settings name no run of their own"
  let narrower = narrowerThanThisRun(nested)
  if narrower.len > 0:
    return narrower
  let count = atomicLoadN(addr gAnnouncementCount, ATOMIC_RELAXED)
  if count >= MaxAnnouncements:
    return "too many nested captures in one process"
  gAnnouncements[count] = Announcement(path: path, digest: nested.digest,
    run: run)
  atomicStoreN(addr gAnnouncementCount, count + 1, ATOMIC_RELEASE)
  ""

proc announceSettings(path: string): string {.raises: [].} =
  ## "" when accepted, else why not.
  if not launcherSettings.ok:
    return "this process captures without the launcher's settings"
  let listed = launcherSettings.value(NestedLaunchersEnvVar)
  if listed.len == 0:
    return "the run lists no nested launcher"
  var spins = 0
  var unlocked = 0'i32
  while not atomicCompareExchangeN(addr gAnnounceLock, addr unlocked, 1'i32,
                                   false, ATOMIC_ACQUIRE, ATOMIC_RELAXED):
    unlocked = 0'i32
    inc spins
    if spins > AnnounceLockSpins:
      return "another announcement in this process did not finish"
    discard c_sched_yield()
  result = announceSettingsLocked(path, listed)
  atomicStoreN(addr gAnnounceLock, 0'i32, ATOMIC_RELEASE)

proc repro_linux_announce_settings_impl(path: cstring): cint
    {.exportc, cdecl, raises: [].} =
  result = 1
  if not initialized or path == nil:
    return
  # Read and hashed muted (none of it is the program's I/O); the refusal is
  # recorded after, since a muted shim publishes nothing.
  var refusal = "the announcement could not be checked"
  withShimMuted:
    refusal = announceSettings($path)
  if refusal.len == 0:
    result = 0
  else:
    emitEventLoss("nested launcher announcement refused: " & refusal)

proc announcementTokens(envp: cstringArray): string {.raises: [].} =
  ## The tokens for an exec whose environment names an announced settings
  ## file, else "". Cheap when nothing was announced: one load.
  let count = atomicLoadN(addr gAnnouncementCount, ATOMIC_ACQUIRE)
  if count == 0 or envp == nil:
    return ""
  const prefix = SettingsEnvVar & "="
  var i = 0
  while envp[i] != nil:
    let entry = envp[i]
    if c_strncmp(entry, prefix, csize_t(prefix.len)) == 0:
      let value = $cast[cstring](cast[uint](entry) + uint(prefix.len))
      for k in 0 ..< count:
        if gAnnouncements[k].path == value:
          return AnnounceToken & "=" & gAnnouncements[k].digest & " " &
            AnnounceRunToken & "=" & gAnnouncements[k].run & " " &
            AnnounceStartToken & "=" &
            $linuxProcStartTicksSys(ledgerSyscall, int(c_getpid()))
      return ""
    inc i
  ""

# ---------------------------------------------------------------------------
# LIBRARY-LOAD OBSERVATION (`mcapLibraryLoad`) — see the long design note above
# `ct_linux_library_scan` in `linux_preload_runtime.nim` for WHY this asks the
# loader instead of hooking it, and for the coverage arithmetic it implements.
#
# NOTE ON WHERE THE STATE LIVES. The seen-set and the previous `dlpi_adds` are
# deliberately NOT Nim globals here; they are C-side POD (see that same note).
# A scan runs on whichever thread called `dlopen`, so long-lived Nim heap state
# shared between scans would be allocated on one thread and grown or freed on
# another — the cross-thread allocator-corruption class this file already warns about
# for the fd/dir/stream tables. Serialising with a lock orders the accesses; it
# does not make the ORC allocator cross-thread safe. What remains on the Nim
# side is per-record temporaries, created and released inside a single sink call
# on one thread, exactly like every other hook.
#
# Fork/exec: the C state is inherited across `fork` (correctly — the child has
# the same mappings and the same history) and reset by the constructor re-running
# after `exec` (correctly — a new image has a new link map).
# ---------------------------------------------------------------------------
var
  libScanLock: Lock
  libScanSinkFailed = false   ## plain bool, no heap: safe to touch from any thread

proc libraryLoadRecordablePath(path: string): bool {.raises: [].} =
  ## Which enumerated objects become `mrLibraryLoad` records.
  ##
  ## Excluded, and why each exclusion is not a coverage hole:
  ##   * the MAIN EXECUTABLE (`dlpi_name == ""`) — already captured as the
  ##     process image by `mrProcessExec` / `mrProcessStart`; recording it again
  ##     under a different kind would double-count, not add coverage.
  ##   * the VDSO (`linux-vdso.so.1`) — kernel-provided, has no on-disk file, so
  ##     there is nothing for a consumer to fingerprint.
  ##   * THIS SHIM — the monitor's own footprint. Recording it would make every
  ##     captured dependency set depend on the monitor binary, so upgrading
  ##     io-mon would invalidate every cached action for a reason that has
  ##     nothing to do with the action.
  ## Everything else — libc, the loader itself, every toolchain library — IS
  ## recorded. Unlike macOS's shared cache there is no Linux system-library blob
  ## that could justify a baseline exemption: on a Nix or container image the
  ## libc under `/nix/store` or `/usr/lib` is a genuine, upgradeable input.
  if path.len == 0: return false
  if not path.startsWith("/"): return false
  if path.endsWith("librepro_monitor_shim.so"): return false
  true

proc libraryScanSink(name: cstring; address: culong; reason: cstring)
    {.cdecl, raises: [].} =
  ## Invoked once per NEWLY-SEEN link-map entry, after `dl_iterate_phdr` has
  ## returned and the loader lock is released — so allocating and recording here
  ## is safe, and every allocation is freed on this same thread before returning.
  try:
    let path = if name == nil: "" else: $name
    if libraryLoadRecordablePath(path):
      var record = baseRecord(mrLibraryLoad, moFileRead)
      record.path = path
      record.detail = "library-load dl_iterate_phdr " &
        (if reason == nil: "" else: $reason)
      emitRecord(record)
    elif path.len > 0 and not path.startsWith("/") and
        not path.startsWith("linux-vdso") and not path.startsWith("linux-gate"):
      # An object the loader names relatively: it IS a real file dependency but
      # we cannot state WHICH one, because a relative name is only meaningful
      # against a working directory that has since moved on. Flagged, not
      # guessed — a wrong path in a dependency set is worse than a stated gap.
      libScanSinkFailed = true
  except CatchableError:
    libScanSinkFailed = true

proc scanLoadedLibraries(reason: cstring) {.raises: [].} =
  ## Enumerate the loader's link map, record every newly-seen object as a
  ## content dependency, and then PROVE that the enumeration covered every load
  ## the loader performed since the previous scan.
  ##
  ## The proof is what makes this honest rather than merely useful. Sampling the
  ## link map at chosen points leaves one question open — "what about an object
  ## loaded and unloaded between two samples?" — and an open question about
  ## input coverage may not be answered with `mcComplete`. Scanning immediately
  ## before and after interposed loader calls separates ordinary unload/reload
  ## transitions. The loader counters can then prove a gap only when more loads
  ## occurred than objects appeared since the preceding link-map snapshot and
  ## an unload confirms that an object could have vanished between scans.
  if not initialized or inForkChild:
    return
  acquire(libScanLock)
  defer: release(libScanLock)
  libScanSinkFailed = false
  var performed: uint64 = 0
  var removed: uint64 = 0
  var newlyActive: cint = 0
  var newlySeen: cint = 0
  var countersValid: cint = 0
  var overflow: cint = 0
  # NOT muted. The sink records on behalf of the monitored process, and
  # `emitRecord` is a no-op while the shim is muted. The loader walk itself
  # cannot re-enter the hooks: `dl_iterate_phdr` performs no file I/O and
  # resolves no symbols.
  let count = linuxLibraryScan(cast[pointer](libraryScanSink), reason,
                               addr performed, addr removed, addr newlyActive,
                               addr newlySeen, addr countersValid, addr overflow)
  let why = if reason == nil: "" else: $reason
  if count == -2:
    # The walk would wait for ever. What the child loaded and unloaded itself
    # stays unknown, so this is a loss.
    emitEventLoss("library-load scan not made: another thread held the " &
      "loader's lock when this process was forked, or may have (" & why & ")")
    return
  if count < 0:
    emitEventLoss("library-load scan failed (" & why & ")")
    return

  # --- coverage proof -----------------------------------------------------
  if libScanSinkFailed:
    emitEventLoss("library-load coverage gap: a loaded object could not be " &
      "recorded or is named only relatively by the loader, so the file behind " &
      "it cannot be identified (" & why & ")")
  elif overflow != 0:
    emitEventLoss("library-load enumeration overflowed its snapshot buffer: " &
      "the process has more loaded objects than the scan can hold (" &
      why & ")")
  elif countersValid == 0:
    emitEventLoss("library-load coverage is unprovable: this loader does not " &
      "report dlpi_adds/dlpi_subs, so a library loaded and unloaded between " &
      "scans would be undetectable (" & why & ")")
  elif uint64(newlyActive) < performed and removed > 0:
    emitEventLoss("library-load coverage gap: the loader performed " &
      $performed & " load(s) since the previous scan but only " &
      $newlyActive & " object(s) appeared in the link map (" &
      why & "); " & $removed & " object(s) were unloaded — at least one " &
      "shared object may have been loaded and unloaded without " &
      "being observed, so its bytes are an input this capture cannot name")

proc drainInlineRawSyscallEvents() {.raises: [].}
proc ctRetractInlineLossIfDrained()
  {.importc: "ct_linux_retract_inline_loss_if_drained", cdecl, raises: [].}
proc ctInlineClassifyBegin()
  {.importc: "ct_linux_inline_classify_begin", cdecl, raises: [].}
proc ctInlineClassifyEnd()
  {.importc: "ct_linux_inline_classify_end", cdecl, raises: [].}
proc ctInlineExecArmRetire()
  {.importc: "ct_linux_inline_exec_arm_retire", cdecl, raises: [].}
when defined(ioMonInlineWindowTest):
  proc c_window_test_usleep(us: cuint): cint
    {.importc: "usleep", header: "<unistd.h>", raises: [].}
  proc c_window_test_getenv(name: cstring): cstring
    {.importc: "getenv", header: "<stdlib.h>", raises: [].}
  proc windowTestClaimMicros(): cuint {.raises: [].} =
    ## Test-only: how long a drain holds a claimed event before recording it.
    ## 20 ms unless `IO_MON_INLINE_WINDOW_TEST_CLAIM_US` names another length
    ## in microseconds, so a test can hold the window open for as long as it
    ## needs to act inside it instead of racing a fixed 20 ms.
    let raw = c_window_test_getenv("IO_MON_INLINE_WINDOW_TEST_CLAIM_US")
    if raw == nil or raw[0] == '\0':
      return 20000
    var micros: uint64 = 0
    var i = 0
    while raw[i] != '\0':
      if raw[i] notin {'0' .. '9'} or micros > 100_000_000'u64:
        return 20000
      micros = micros * 10 + uint64(ord(raw[i]) - ord('0'))
      inc i
    cuint(micros)
proc installLinuxVdsoPatches() {.raises: [].}
proc emitLinuxVdsoPatchFailures(source: string) {.raises: [].}
# Defined next to the other `record*` helpers, below the vDSO block; forward
# declared because `classifyRawFileSyscall` (the raw-`syscall()` classifier)
# sits above it and must emit the same entropy observation the libc-symbol and
# vDSO entry points do.
proc recordNonDeterministic(source: string) {.raises: [].}
proc repro_vdso_clock_gettime*(clockId: cint; tp: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].}
proc repro_vdso_gettimeofday*(tv, tz: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].}
proc repro_vdso_time*(tloc: ptr clong): clong
    {.exportc, cdecl, dynlib, raises: [].}
proc repro_vdso_clock_getres*(clockId: cint; res: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].}
proc repro_vdso_getcpu*(cpu, node: ptr cuint; unused: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].}
proc repro_vdso_getrandom*(buf: pointer; buflen: csize_t; flags: cuint): clong
    {.exportc, cdecl, dynlib, raises: [].}

proc recordRawSyscallCoverage(status: RawSyscallPatchStatus) {.raises: [].} =
  if rawSyscallCoverageRecorded:
    return
  rawSyscallCoverageRecorded = true
  if status.installed:
    return
  emitEventLoss("linux raw-syscall wrapper patch unavailable diagnostic=" &
    $status.diagnostic & " stage=" & $status.stage &
    " errno=" & $status.osErrno & " ownerJoin=" & rawSyscallOwnerJoinReason() &
    " ownerImage=" & rawSyscallOwnerJoinImage())

proc emitThumbUnscannedLoss(status: InlineSyscallPatchStatus; source: string)
    {.raises: [].} =
  ## 32-bit ARM: an executable mapping the scanner took belongs to an image
  ## that may hold Thumb-state code, which the ARM-state `svc` scanner cannot
  ## discover. Fail closed: the capture grades `mcIncomplete` on this loss.
  if status.thumbUnscanned == 0:
    return
  emitEventLoss("linux inline raw-syscall scanner cannot cover Thumb-state " &
    "code source=" & source & " mappings=" & $status.thumbUnscanned &
    " first=" & firstThumbPathText(status))

proc emitUnscannedImagesLoss(status: InlineSyscallPatchStatus; source: string)
    {.raises: [].} =
  ## A file-backed executable mapping whose image has no readable ELF section
  ## table was not scanned at all: without the table the scanner cannot tell
  ## the image's code from the read-only data an `R E` segment may carry, and
  ## sweeping the data is what corrupted rustc 1.94.0's jump table. Fail
  ## closed: the capture grades `mcIncomplete` on this loss.
  if status.imagesUnscanned == 0:
    return
  emitEventLoss("linux inline raw-syscall scanner skipped image without a " &
    "readable executable-section table source=" & source &
    " images=" & $status.imagesUnscanned &
    " first=" & firstUnscannedImageText(status))

proc reproLinuxUnarmedCallCount(): culong
  {.importc: "repro_linux_unarmed_call_count", cdecl, raises: [].}
proc reproLinuxNoteUnarmedCall()
  {.importc: "ct_linux_preload_note_unarmed_call", cdecl, raises: [].}
proc reproLinuxDeferredCallCount(): culong
  {.importc: "repro_linux_deferred_call_count", cdecl, raises: [].}
proc reproLinuxDeferredCallAt(slot: culong; number: ptr clong;
                              name: ptr cstring): cint
  {.importc: "repro_linux_deferred_call_at", cdecl, raises: [].}
proc reproLinuxArmHooks() {.importc: "repro_linux_arm_hooks", cdecl, raises: [].}
proc reproLinuxPrearmRetract()
  {.importc: "repro_linux_prearm_retract", cdecl, raises: [].}

var unarmedCallsReported: culong = 0
  ## `repro_linux_unarmed_call_count` as of the last loss record emitted.
var deferredCallsReplayed: culong = 0
  ## How many slots of the deferred-call table have been replayed.
var loaderCallsInFlight = 0
  ## Interposed loader calls (`dlopen`, `dlmopen`, and the start-up scan)
  ## running now, on any thread. Atomic.
var loaderCallsOverlapped = false
  ## Set, for the life of the process, once two of them have run at the same
  ## time: `weighLateLibrarySites` then pairs sites and initializers without
  ## regard to order. Atomic.

proc enterLoaderCall() {.raises: [].} =
  if atomicInc(loaderCallsInFlight) > 1:
    atomicStoreN(addr loaderCallsOverlapped, true, ATOMIC_SEQ_CST)

proc leaveLoaderCall() {.raises: [].} =
  discard atomicDec(loaderCallsInFlight)

# Kinds of deferred key, as the runtime's `CT_UNARMED_*` names them.
const
  DeferredGetenv = 1
  DeferredSysconf = 2
  DeferredUname = 3
  DeferredClockGettime = 4
  DeferredGettimeofday = 5
  DeferredTime = 6

proc recordEnvRead(name: cstring) {.raises: [].}
proc recordSysconfRead(name: cint) {.raises: [].}
proc recordUnameRead() {.raises: [].}
proc recordTimeRead(source: string) {.raises: [].}

proc replayDeferredCalls() {.raises: [].} =
  ## Record the calls kept before the hooks were armed (the C note "HOOKS
  ## ARMED"), each as its hook would have. A slot its thread has not
  ## published yet is counted as unrecorded instead: waiting for a thread
  ## that may never return to the shim would stall this one.
  let reserved = reproLinuxDeferredCallCount()
  while deferredCallsReplayed < reserved:
    var number: clong = 0
    var name: cstring = nil
    let kind = reproLinuxDeferredCallAt(deferredCallsReplayed, addr number,
                                        addr name)
    inc deferredCallsReplayed
    case kind
    of DeferredGetenv: recordEnvRead(name)
    of DeferredSysconf: recordSysconfRead(cint(number))
    of DeferredUname: recordUnameRead()
    of DeferredClockGettime: recordTimeRead("clock_gettime:" & $number)
    of DeferredGettimeofday: recordTimeRead("gettimeofday")
    of DeferredTime: recordTimeRead("time")
    of -1: reproLinuxNoteUnarmedCall()
    else: discard

proc replayPrearmRawCalls() {.raises: [].}

const PrearmConnectNumber = clong(-1000)
  ## `REPRO_PREARM_CONNECT_NUMBER`: a connect kept before arming.
proc emitIpcConnect(fd, family: cint; endpoint: string; peerPid: uint64;
                    peerUid: clong) {.raises: [].}

proc reproLinuxHookLibraryBehind(index: cint; path, function: ptr cstring): cint
  {.importc: "repro_linux_hook_library_behind", cdecl, raises: [].}

proc reproLinuxPrearmLoss(index: cint; what, name: ptr cstring): cint
  {.importc: "repro_linux_prearm_loss", cdecl, raises: [].}

proc reportHookLibrariesBehind() {.raises: [].} =
  ## One event loss for each start-up library behind the shim that hooks
  ## something the shim cannot follow it through (the C note "HOOK LIBRARIES
  ## BEHIND THIS IMAGE").
  ## Asked once, at start-up; no call of the program pays for it.
  var index = 0.cint
  var path, function: cstring
  while reproLinuxHookLibraryBehind(index, addr path, addr function) != 0:
    emitEventLoss("hook library behind the shim: " & $path &
      " defines " & $function & " (startup)")
    inc index
  # What one did before the hooks were armed.
  index = 0
  while reproLinuxPrearmLoss(index, addr path, addr function) != 0:
    emitEventLoss("hook library beside the shim: " & $path & " " & $function &
      " (startup)")
    inc index

proc reportCallsBeforeArming(source: string) {.raises: [].} =
  ## The program calls that reached this image's interposers before its
  ## hooks were registered (the C note "HOOKS ARMED"), made by a library
  ## initialised before the shim. The deferred ones are recorded now; the
  ## rest were forwarded unrecorded, so each new batch of them is one event
  ## loss: the capture cannot be complete without them.
  if not initialized:
    return
  replayDeferredCalls()
  replayPrearmRawCalls()
  let calls = reproLinuxUnarmedCallCount()
  if calls <= unarmedCallsReported:
    return
  let fresh = calls - unarmedCallsReported
  unarmedCallsReported = calls
  emitEventLoss("library initializer ran before the shim's hooks were " &
    "armed: " & $fresh & " interposed call(s) forwarded unrecorded (" &
    source & ")")

proc retractPrearmLoss() {.raises: [].} =
  ## Unlink this process's pre-arming loss file (the C note "THE PRE-ARMING
  ## LOSS FILE") now that what it stood for is in the capture: the kept keys
  ## recorded and the counted calls reported, both in-band, before this runs.
  if initialized:
    reproLinuxPrearmRetract()

proc hexBytes(bytes: openArray[uint8]): string {.raises: [].} =
  const digits = "0123456789abcdef"
  for b in bytes:
    result.add digits[int(b shr 4)]
    result.add digits[int(b and 15)]

proc loadListedImages() {.raises: [].} =
  ## Read the launcher's list (`ListedImagesFileName`), once, before the
  ## first scan: lines of `<major> <minor> <inode> <size> <mtime> <ctime>
  ## <maps major>:<maps minor> <sha256> <path>` (io_mon/fs_snoop,
  ## `writeListedImages`). A process
  ## that records (it has a fragment directory) always has one: a missing,
  ## unreadable or malformed list is a loss and exempts nothing (the program
  ## can remove the file, and must not switch the coverage check off by it).
  if fragmentDir.len == 0:
    return
  let path = fragmentDir / ListedImagesFileName
  if not fileExists(path):
    emitEventLoss("launcher image list unavailable: " & path & " is missing")
    setListedImages([])
    return
  var entries: seq[ImageIdentity]
  var paths: seq[string]
  var mountNamespace = 0'u64
  try:
    for line in lines(path):
      if line.startsWith("mnt-namespace "):
        mountNamespace = uint64(parseBiggestUInt(line[14 .. ^1]))
        continue
      # The launcher marks the io-mon shims it lists (never patched).
      let monitorShim = line.startsWith(MonitorShimListPrefix)
      let entry = if monitorShim: line[MonitorShimListPrefix.len .. ^1] else: line
      let fields = entry.split(' ', 8)
      if fields.len < 9 or fields[7].len != 64:
        raise newException(ValueError, "malformed line")
      var id: ImageIdentity
      id.major = uint32(parseUInt(fields[0]))
      id.minor = uint32(parseUInt(fields[1]))
      id.inode = uint64(parseBiggestUInt(fields[2]))
      id.size = uint64(parseBiggestUInt(fields[3]))
      let ctime = fields[5].split('.')
      if ctime.len != 2:
        raise newException(ValueError, "malformed change time")
      id.ctimeSec = int64(parseBiggestInt(ctime[0]))
      id.ctimeNsec = uint32(parseUInt(ctime[1]))
      let mapsDev = fields[6].split(':')
      if mapsDev.len != 2:
        raise newException(ValueError, "malformed maps device")
      id.mapsMajor = uint32(parseUInt(mapsDev[0]))
      id.mapsMinor = uint32(parseUInt(mapsDev[1]))
      for k in 0 ..< 64:
        id.sha256[k] = fields[7][k]
      id.monitorShim = monitorShim
      entries.add id
      paths.add fields[8]
  except CatchableError:
    emitEventLoss("launcher image list unavailable: " & path &
      " could not be read")
    setListedImages([])
    return
  setListedImages(entries, paths, mountNamespace)

proc sha256Text(id: ImageIdentity): string {.raises: [].} =
  for c in id.sha256:
    if c == '\0': break
    result.add c

proc reportAuditLibraries() {.raises: [].} =
  ## SEC-818: an audit library, from the environment or from a dynamic
  ## section, is a loss naming where it came from (C note "AUDIT
  ## LIBRARIES"). Checked in the process itself, so the launcher's own
  ## environment handling cannot hide it.
  proc c_getenv(name: cstring): cstring {.importc: "getenv",
    header: "<stdlib.h>", raises: [].}
  proc auditImages(output: cstring; cap: cint): cint
    {.importc: "repro_linux_audit_images", raises: [].}
  let env = c_getenv("LD_AUDIT")
  if env != nil and env[0] != '\0':
    emitEventLoss("this process was started with LD_AUDIT=" & $env &
      ": an audit library can rebind the monitor's own symbols")
  var text = newString(1024)
  let n = auditImages(cstring(text), cint(text.len))
  if n > 0:
    emitEventLoss("an audit library is named in a loaded object's dynamic " &
      "section (" & $cstring(text) & "): it can rebind the monitor's own " &
      "symbols")

const
  CopyUncheckedDetail =
    "a program pointer could not be copied through the kernel: a call the " &
    "shim must inspect failed (EFAULT; ENOMEM for a clone3), or one it " &
    "only observes went to the kernel unread"

# io_uring (architecture.md, "io_uring rings are refused, or a loss";
# linux_preload_runtime.nim, "IO_URING RINGS ARE REFUSED, OR A LOSS"). The
# runtime decides before each call and writes the loss where it finds it;
# what it decided is reported here too, from normal context.
const
  IoUringSetupRefused = 1'u32
  IoUringSubmissions = 2'u32
  IoUringLossDetail = "io_uring submissions are not recorded"

var
  ioUringAllowed: bool
    ## The host allowed rings (REPRO_MONITOR_IO_URING=allow), read at init.
  ioUringPolicyReported: bool
  ioUringRefusalReported: bool

proc ioUringRecord(reason: string) {.raises: [].} =
  ## An informational io-uring record: it changes no grade.
  var record = baseRecord(mrCapabilityGap, moCapabilityGap)
  record.detail = "backend=linux-preload-hooks;capability=io-uring;" &
    "required=false;input=false;reason=" & reason
  emitRecord(record)

proc reportIoUring() {.raises: [].} =
  ## What the runtime decided about io_uring since the last report: the
  ## policy this process runs under (once), a refused setup (once), and
  ## submissions that are not recorded.
  if ioUringAllowed and not ioUringPolicyReported:
    ioUringPolicyReported = true
    ioUringRecord("io_uring rings allowed by the host")
  let flags = ioUringTakeFlags()
  if (flags and IoUringSetupRefused) != 0 and not ioUringRefusalReported:
    ioUringRefusalReported = true
    ioUringRecord("io_uring_setup refused under monitoring (ENOSYS)")
  if (flags and IoUringSubmissions) != 0:
    emitEventLoss(IoUringLossDetail)

proc reportShimSiteLosses() {.raises: [].} =
  ## The raw-syscall sites the patch visitor refused since the last report
  ## (SEC-818): at each scan's report, at shutdown and before an exec, so a
  ## refusal is never left unreported when the image ends. io_uring's
  ## answers are reported here too, for the same reason.
  reportIoUring()
  let undecided = takeShimSitesUndecided()
  if undecided > 0:
    emitEventLoss($undecided & " raw syscall site(s) left unpatched: " &
      "reached before the C runtime was found, or in the loader, the C " &
      "runtime or a monitor shim")
  var refused, unverifiable: int
  if takeShimSiteRefusals(refused, unverifiable):
    if refused > 0:
      emitEventLoss($refused & " raw syscall site(s) left unpatched: they " &
        "lie in the shim's own image or on the page of the restorer its " &
        "own signal handlers return through")
    if unverifiable > 0:
      emitEventLoss($unverifiable & " raw syscall site(s) left unpatched: " &
        "the shim could not read back its own signal restorers")
  # Raised where it happened, possibly in the trap handler, where only a
  # pre-encoded frame can be written, and that needs a descriptor, which may
  # be what was missing.
  if takeCopyUnchecked():
    emitEventLoss(CopyUncheckedDetail)
  # A record dropped because the record lock could not be taken, whose
  # lock-free report could not be written either (no descriptor, and no
  # dependency set to signal).
  if takeRecordLockLossPending():
    emitEventLoss(RecordLockLossDetail)

proc reportImageExemptions() {.raises: [].} =
  ## In-band, after each scan: each listed object exempted from raw-syscall
  ## coverage (the launcher checks these against its own copy of the list);
  ## the located C runtime when the launcher did not list it (unpatched, but
  ## not covered); and a C runtime that could not be located at all (then no
  ## site of this process is patched).
  var id: ImageIdentity
  # First the runtime images (loader, C runtime): a listed one is reported as
  # an exemption too (below), so the merge checks it against the launcher's
  # own copy of the list; an unlisted one is a loss naming it.
  var unlisted: seq[string]
  var image: RuntimeImage
  while takeUnlistedRuntimeImage(image):
    var path = ""
    for c in image.path:
      if c == '\0': break
      path.add c
    unlisted.add path & " " & exemptImageToken(image.file.major,
      image.file.minor, image.file.inode, "")
  while nextExemptionToReport(id):
    var record = baseRecord(mrCapabilityGap, moCapabilityGap)
    record.detail = "backend=linux-preload-hooks;capability=" &
      "adversarial-raw-syscall;required=false;input=false;" & ExemptImageKey &
      "=" & exemptImageToken(id.major, id.minor, id.inode,
        exemptImageIdentity(id.sha256Text, id.size, id.ctimeSec, id.ctimeNsec,
          id.mapsMajor, id.mapsMinor, listedNamespace(), listedPathOf(id),
          id.monitorShim)) &
      (case id.runtimeRole
       of rrLoader: ";runtime=loader"
       of rrCRuntime: ";runtime=c-runtime"
       of rrNone: "") &
      ";reason=raw syscalls of an object the launcher listed are not trapped"
    emitRecord(record)
  for entry in unlisted:
    emitEventLoss("C runtime object not on the launcher's image list: " &
      entry & " (left untrapped: the monitor's own calls reach the kernel " &
      "through it)")
  var viewProblem = ""
  if takeProcViewReport(viewProblem):
    emitEventLoss("this process's /proc view cannot be trusted (" &
      viewProblem & "): no raw-syscall site of this process is trapped " &
      "from here on")
  reportShimSiteLosses()
  if takeCRuntimeUnidentifiableReport():
    let found = unlistedCRuntimeCandidateText()
    emitEventLoss("C runtime could not be identified (neither the " &
      "launcher's list nor the libc functions the shim was bound to at " &
      "load lead to one C runtime image the launcher listed" &
      (if found.len > 0: "; they lead to " & found else: "") &
      "): no raw-syscall site of this process is trapped")

proc c_repro_linux_not_first_reason(): cstring
  {.importc: "repro_linux_not_first_reason", nodecl, raises: [].}
  ## Why it did not, for a loss detail; "" when it did.

proc reportLibrarySitesPatchedLate(source: string) {.raises: [].} =
  ## Raw-syscall sites in a shared object that a scan patched only after the
  ## loader had run the initializers of the objects in its window
  ## (`librarySitesPatchedCount`): until the scan those `syscall`
  ## instructions ran untrapped. That is an event loss when one of those
  ## initializers could have reached them, one the toolchain did not supply
  ## (`inspectLibraryInitializerWindow`, run before and after the scan).
  ## A start-up object was initialised before the shim only when the shim did
  ## not come first (the C note "THE FIRST INITIALIZER"; the loss then says
  ## why); a `dlopen`'d one is before its hook returns. `weighLateLibrarySites` says which sites are
  ## weighed against which initializers.
  let verdict = weighLateLibrarySites(
    atomicLoadN(addr loaderCallsOverlapped, ATOMIC_SEQ_CST))
  if not verdict.loss:
    return
  emitEventLoss("library raw syscall sites patched after the library's " &
    "initializers ran: " & $verdict.sites & " site(s) were live unrecorded " &
    "while " & $verdict.initializers & " object(s) ran an initializer the " &
    "toolchain did not supply or an IFUNC resolver; first: " &
    verdict.detail & " (" & source & ")" &
    (if source == "startup": $c_repro_linux_not_first_reason() else: ""))

var trapGuardRefusalsReported = 0
  ## `trapGuardRefusals` as of the last loss record emitted.

proc emitTrapGuardRefusalLoss(status: InlineSyscallPatchStatus; source: string)
    {.raises: [].} =
  ## A scan left the program's raw syscalls unpatched because another thread
  ## blocked the trap signal for real before the process's first site, by
  ## code the shim did not see (a raw rt_sigprocmask in an image the scan had
  ## not patched yet). A site reached on that thread would have ended the
  ## process, so the sites stay unpatched and their calls unobserved: the
  ## capture grades `mcIncomplete` on this loss.
  if status.trapGuardRefusals <= trapGuardRefusalsReported:
    return
  trapGuardRefusalsReported = status.trapGuardRefusals
  emitEventLoss("linux inline raw-syscall sites left unpatched: the trap " &
    "signal is blocked for real on another thread source=" & source &
    " tid=" & $status.trapGuardBlockedTid &
    " scans=" & $status.trapGuardRefusals)

var lateUnscannedImagesReported = 0
  ## `imagesUnscanned` as of the last loss record emitted: the startup record
  ## sets it, and a late scan emits again only when the count has grown, so
  ## an image reported at startup is not reported a second time on the first
  ## `dlopen`.

var inlineSiteTableServedReported = false

proc reportInlineSiteTableServed(status: InlineSyscallPatchStatus) {.raises: [].} =
  ## Once per process, when a mapping was patched from a site table: name the
  ## table. The record is an event loss unless the host recognises the table
  ## as the one it issued (`mergeFragments`' `acceptedSiteTable`), so a table
  ## any other party supplied leaves the capture incomplete.
  if status.tableServedMappings <= 0 or inlineSiteTableServedReported:
    return
  inlineSiteTableServedReported = true
  emitEventLoss(SiteTableServedDetail & " table=" & inlineSiteTableIdentity())

proc recordInlineSyscallCoverage(status: InlineSyscallPatchStatus) {.raises: [].} =
  if inlineSyscallCoverageRecorded:
    return
  inlineSyscallCoverageRecorded = true
  reportInlineSiteTableServed(status)
  emitThumbUnscannedLoss(status, "startup")
  emitUnscannedImagesLoss(status, "startup")
  lateUnscannedImagesReported = status.imagesUnscanned
  emitTrapGuardRefusalLoss(status, "startup")
  if status.handlerInstalled and status.scanDiagnostic == lrsOk and
      status.firstPatchDiagnostic == lrsOk:
    return
  emitEventLoss("linux inline raw-syscall scanner unavailable scan=" &
    $status.scanDiagnostic & " install=" & $status.installDiagnostic &
    " patched-sites=" & $status.patchedSites &
    " first-patch=" & $status.firstPatchDiagnostic &
    " stage=" & $status.firstPatchStage &
    " errno=" & $status.firstPatchErrno)

var lateThumbUnscannedReported = 0

proc recordLateInlineSyscallScanCoverage(status: InlineSyscallPatchStatus;
                                         source: string) {.raises: [].} =
  reportInlineSiteTableServed(status)
  # A late scan carries the cumulative count; report only what is new.
  if status.thumbUnscanned > lateThumbUnscannedReported:
    lateThumbUnscannedReported = status.thumbUnscanned
    emitThumbUnscannedLoss(status, source)
  if status.imagesUnscanned > lateUnscannedImagesReported:
    lateUnscannedImagesReported = status.imagesUnscanned
    emitUnscannedImagesLoss(status, source)
  emitTrapGuardRefusalLoss(status, source)
  if status.handlerInstalled and status.scanDiagnostic == lrsOk and
      status.firstPatchDiagnostic == lrsOk:
    return
  emitEventLoss("linux late inline raw-syscall scanner unavailable source=" &
    source & " scan=" & $status.scanDiagnostic &
    " install=" & $status.installDiagnostic &
    " patched-sites=" & $status.patchedSites &
    " first-patch=" & $status.firstPatchDiagnostic &
    " stage=" & $status.firstPatchStage &
    " errno=" & $status.firstPatchErrno)

proc recordInlineSyscallTrapCoverage() {.raises: [].} =
  # Drained whatever the trap count says: an event can also arrive from
  # another loaded io-mon shim that owns the trap and forwards it here
  # (`ct_linux_preload_raw_enqueue_v1`), and this shim's own count does not
  # include those.
  drainInlineRawSyscallEvents()
  if inlineSyscallTrapCoverageRecorded:
    return
  let traps = inlineSyscallTrapCount()
  let failures = inlineSyscallFailureCount()
  if traps == 0 and failures == 0:
    return
  inlineSyscallTrapCoverageRecorded = true
  if failures != 0:
    emitEventLoss("linux inline raw syscall replay failed nr=" &
      $inlineSyscallLastNumber() & " address=0x" &
      toHex(inlineSyscallLastAddress()) & " traps=" & $traps &
      " failures=" & $failures, int64(inlineSyscallLastNumber()))

proc observerLibraryScan(reason: cstring) {.cdecl, raises: [].} =
  scanLoadedLibraries(reason)

proc repro_monitor_shim_init*(configPath: cstring): cint
    {.exportc, dynlib, raises: [].}

proc ct_linux_preload_image_active(): cint {.importc, cdecl, raises: [].}
  ## Whether this image is the process's one active io-mon shim (the C note
  ## "ONE ACTIVE SHIM PER PROCESS" above the constructor).

proc c_repro_linux_c_runtime_uninitialized(): cint
  {.importc: "repro_linux_c_runtime_uninitialized", nodecl, raises: [].}
  ## Whether libc's own initializer was still to run when the shim's began.

proc c_repro_linux_ran_first(): cint
  {.importc: "repro_linux_ran_first", nodecl, raises: [].}
  ## Whether the loader initialised this image before every other start-up
  ## object (the C note "THE FIRST INITIALIZER").

proc ensureInitialized() {.raises: [].} =
  if not initialized:
    discard repro_monitor_shim_init(nil)

proc ensureInitializedPreservingErrno() {.raises: [].} =
  let savedErrno = c_get_errno()
  ensureInitialized()
  c_set_errno(savedErrno)

proc observationForOpen(flags: cint): MonitorObservationKind =
  if (flags and (OCreat or OTrunc or OAppend)) != 0:
    moFileWrite
  else:
    let acc = flags and OAccMode
    if acc == OWrOnly or acc == ORdWr:
      moFileWrite
    else:
      moFileOpen

proc updateFdPath(fd: cint; path: cstring) =
  if fd < 0 or path == nil:
    return
  podFileReadExcl(fd)
  podFdPathSet(fd, path)

proc removeFdPath(fd: cint) =
  podFdPathDel(fd)
  podEmptyFdExcl(fd)
  podInheritedFdExcl(fd)
  podFileReadExcl(fd)

proc pathForFd(fd: cint): string =
  podFdPathGet(fd)

proc markEmptyFdClassified(fd: cint) {.raises: [].} =
  podEmptyFdSet(fd)

proc emptyFdAlreadyClassified(fd: cint): bool {.raises: [].} =
  podEmptyFdContains(fd)

proc inheritedFd(fd: cint): bool {.raises: [].} =
  podInheritedFdContains(fd)

proc rememberInheritedOpenFds() {.raises: [].} =
  podInheritedFdClear()
  for fd in 0.cint .. 1024.cint:
    var dev, ino: uint64
    var kind: cint
    if c_fd_identity_kind(fd, addr dev, addr ino, addr kind) != 0:
      podInheritedFdSet(fd)

proc localFdKey(dev, ino: uint64): string {.raises: [].} =
  "localfd:" & $dev & ":" & $ino

proc recordExternalContent(chan, role, path: string; fd: cint;
                           peerPid: uint64 = 0) {.raises: [].} =
  ## `peerPid` (0 = unknown) names the process on the OTHER end of the channel,
  ## carried in `childOsPid` exactly as `mrIpcConnect` does. The merge uses it to answer "is the producer inside the monitored tree?"
  ## directly, instead of inferring it from an in-tree create record.
  var record = baseRecord(mrExternalContent, moExternalContent)
  record.path = path
  record.flags = uint32(fd)
  record.childOsPid = peerPid
  record.detail = "chan=" & chan & " role=" & role &
    (if peerPid == 0: "" else: " peer=" & $peerPid)
  emitRecord(record)

proc channelPeerPid(fd: cint; kind: FdKind): uint64 {.raises: [].} =
  ## The pid of the process on the other end of a
  ## content channel, or 0 when the channel cannot name it.
  ##
  ## Only an AF_UNIX socket can: `SO_PEERCRED` returns the KERNEL's record of the
  ## credentials the peer had when the connection was established (for an accepted
  ## fd, the connector; for a connector's fd, the listener; for a `socketpair`, its
  ## creator). It is stamped by the kernel, not by either userspace end, so it
  ## cannot be forged from inside the monitored tree, and it survives the peer's
  ## exit. A pipe, a FIFO, an AF_INET socket or any other fd fails the `getsockopt`
  ## and yields 0.
  ##
  ## Fails SAFE in one direction only: an unobtainable peer leaves the consume
  ## unattributed, which at worst costs a conservative re-run. It can never invent
  ## an in-tree producer.
  if kind != fkSocket:
    return 0
  let pid = c_socket_peer_pid(fd)
  if pid > 0: uint64(pid) else: 0

proc localFdChannelKey(fd: cint; dev, ino: uint64; kind: FdKind): string
    {.raises: [].}

proc recordLocalFdCreate(fd: cint) {.raises: [].} =
  ## Record that a monitored (in-tree) process
  ## CREATED a local IPC fd (`pipe`/`pipe2`/`socketpair`), stamping the kernel
  ## (dev,ino) identity of the underlying object so the merge can PAIR a later
  ## inherited `chan=opaque role=read` against it (writer.externalContentLossCount).
  ##
  ## This is the Linux arm of the in-tree pipeline pairing, mirroring
  ## `macos_interpose.recordLocalFdCreate`: an entirely in-tree pipeline —
  ## `sh -c 'echo hi | cat'`, a compiler driver's driver↔cc1 pipes — is paired and
  ## stays `mcComplete`, while an fd inherited from an OUT-OF-TREE creator has no
  ## in-tree create, stays unpaired, and still downgrades.
  ##
  ## Direction of failure is deliberately one-way: the `fstat` is a raw syscall and
  ## a failure is swallowed. A MISSING create can only leave a consume unpaired,
  ## i.e. a conservative re-run; it can never manufacture a pairing. Conversely an
  ## EXTRA create only suppresses a downgrade for an object the monitored tree
  ## demonstrably made itself, which is the whole point.
  if fd < 0:
    return
  var dev, ino: uint64
  var kind: cint
  if c_fd_identity_kind(fd, addr dev, addr ino, addr kind) == 0:
    return
  recordExternalContent("localfd", "create",
    localFdChannelKey(fd, dev, ino, FdKind(kind)), fd)

proc recordLocalFdPair(fds: ptr cint) {.raises: [].} =
  ## Record BOTH ends of a freshly created fd pair. On Linux the two ends of a
  ## `pipe` share ONE pipefs inode (so the second record dedups in the set), but a
  ## `socketpair`'s ends have DISTINCT inodes and the consumer may fstat either —
  ## so both are recorded unconditionally rather than relying on which end is
  ## which.
  if fds == nil:
    return
  let arr = cast[ptr UncheckedArray[cint]](fds)
  recordLocalFdCreate(arr[0])
  recordLocalFdCreate(arr[1])

proc hookScratchString(): string {.inline, raises: [].} =
  ## A PATH_MAX-sized byte buffer for a C helper to write a path into, as a
  ## heap-backed Nim string rather than a stack array.
  ##
  ## WHY. A hook runs on the stack of whatever HOST thread made the call, and a
  ## host may legally create that thread with PTHREAD_STACK_MIN (16 KiB on
  ## x86_64) — minus glibc's guard page, TCB and static TLS. Each 4 KiB path
  ## array on the hook path was a quarter of that; together with the 16 KiB
  ## dep-set key buffer in the writer they overflowed such a thread inside a
  ## hooked `open` (SIGSEGV), which
  ## `tests/linux/test_io_mon_shim_static_tls_small_stack_threads` now grades.
  ##
  ## SAFE HERE. Every caller already builds Nim strings from the result, so the
  ## path allocates on the same thread either way (the shim's allocator is the
  ## C heap: `-d:useMalloc`, routed to the shim's own mmap-backed heap by
  ## `linux_private_heap.c`). The string is a local, so it is neither shared
  ## with a nested hook nor live after the call returns.
  newString(4096)

proc isLinuxDeletedProcFdTarget(path: string): bool {.raises: [].} =
  path.endsWith(" (deleted)")

proc localFdChannelKey(fd: cint; dev, ino: uint64; kind: FdKind): string
    {.raises: [].} =
  ## The pairing key of a local channel object: its kernel `(dev, ino)`, and
  ## for an anonymous-inode object also its type as the kernel names it.
  ##
  ## WHY THE TYPE. Linux backs most anonymous-inode objects — eventfd, timerfd,
  ## signalfd, inotify, epoll, fanotify, bpf maps, ... — with ONE shared inode,
  ## so `(dev, ino)` alone names "some anonymous object", not this one. Keyed
  ## that way, an in-tree `eventfd` create (Chromium makes many) would pair
  ## with a read of ANY inherited anonymous-inode fd, including an inotify or
  ## fanotify descriptor handed in from outside the tree, whose reads carry
  ## external input. The `/proc/self/fd` link names the type
  ## (`anon_inode:[eventfd]`, `anon_inode:inotify`, ...), so a create only
  ## pairs with reads of the same kind of object. What remains coarse is
  ## within one type: an in-tree eventfd still pairs with an out-of-tree
  ## eventfd, which carries a counter, not content.
  ##
  ## Only `fkOther` fds are anonymous inodes; pipes, sockets and files keep
  ## the plain key (their inodes are per object). If the link cannot be read
  ## the plain key is used on both sides alike, which is the old behaviour.
  result = localFdKey(dev, ino)
  if kind != fkOther:
    return
  var buf = hookScratchString()
  if c_fd_proc_path(fd, addr buf[0], csize_t(buf.len)) == 0:
    return
  let target = $cast[cstring](addr buf[0])
  if target.startsWith("anon_inode:"):
    result.add ":" & target

proc recoverNamedFdRead(fd: cint; kind: FdKind): bool {.raises: [].} =
  ## Recover regular files and named devices after an inherited fd or an
  ## untracked dup replaced the descriptor that carried the original path.
  if kind notin {fkRegular, fkOther}:
    return false
  # Heap, not a stack array: this runs inside a hooked `read` on the HOST's
  # thread, whose stack may be as small as PTHREAD_STACK_MIN. See
  # `hookScratchString`.
  var buf = hookScratchString()
  if c_fd_proc_path(fd, addr buf[0], csize_t(buf.len)) == 0:
    return false
  let resolved = $cast[cstring](addr buf[0])
  if not resolved.isAbsolute or resolved.startsWith("anon_inode:") or
      isLinuxDeletedProcFdTarget(resolved):
    return false
  updateFdPath(fd, cstring(resolved))
  var record = baseRecord(mrFileRead, moFileRead)
  record.path = resolved
  record.result = 0
  record.flags = uint32(fd)
  record.detail = "inherited-fd"
  # Not marked when a participant made the read: its record is elided, and
  # this is the descriptor's only record of the file (see `readMarkIsNew`).
  if not participantBusy(mrFileRead):
    discard podFileReadMarkIsNew(fd)
  emitRecord(record)
  true

proc classifyEmptyFdRead(fd: cint): bool {.raises: [].} =
  if fd < 0 or emptyFdAlreadyClassified(fd):
    return false
  var dev, ino: uint64
  var rawKind: cint
  if c_fd_identity_kind(fd, addr dev, addr ino, addr rawKind) == 0:
    emitEventLoss("linux inherited fd read unresolved fd=" & $fd)
    markEmptyFdClassified(fd)
    return false
  let kind = FdKind(rawKind)
  if recoverNamedFdRead(fd, kind):
    return true
  if kind == fkRegular:
    emitEventLoss("linux inherited regular fd read unnamed key=" &
      localFdKey(dev, ino) & " fd=" & $fd)
    markEmptyFdClassified(fd)
  elif kind == fkFifo or kind == fkSocket or kind == fkOther:
    if not inheritedFd(fd):
      # A NON-inherited pipe/socket/other fd (BEAM opens its ports
      # AFTER shim init) never names a file, so it produces no dependency on
      # any read. Mark it classified so the enormous volume of subsequent
      # reads on the SAME hot fd skip the `fstat` in c_fd_identity_kind. The
      # bit is cleared by removeFdPath on close, so a later reuse of the fd
      # number re-classifies. No record is emitted here in either case, so
      # the recorded dependency set is byte-identical.
      markEmptyFdClassified(fd)
      return false
    recordExternalContent("opaque", "read",
      localFdChannelKey(fd, dev, ino, kind), fd, channelPeerPid(fd, kind))
    # Not classified when a participant made the read: its record is elided,
    # and the program's own later read must still be recorded.
    if not participantBusy(mrExternalContent):
      markEmptyFdClassified(fd)
  else:
    if not inheritedFd(fd):
      markEmptyFdClassified(fd)  # See the fifo/socket branch above.
      return false
    recordExternalContent("opaque", "read",
      localFdChannelKey(fd, dev, ino, kind), fd, channelPeerPid(fd, kind))
    # Not classified when a participant made the read: its record is elided,
    # and the program's own later read must still be recorded.
    if not participantBusy(mrExternalContent):
      markEmptyFdClassified(fd)
  false

proc kernelPathForFd(fd: cint): string {.raises: [].} =
  ## The absolute path the kernel's `/proc/self/fd/<fd>` link names, or ""
  ## when it names nothing attributable (no such fd, a deleted directory, a
  ## pipe/socket/anon inode, or a path too long for the link to carry). For
  ## a descriptor the shim did not see opened — inherited, opened inside
  ## libc, a `dup` (not interposed), or opened before the shim initialised —
  ## this is the only way to name it. The readlink is a raw syscall, so it
  ## leaves `errno` alone.
  # Heap, not a stack array — see `hookScratchString`.
  var buf = hookScratchString()
  if c_fd_proc_path(fd, addr buf[0], csize_t(buf.len)) == 0:
    return ""
  let resolved = $cast[cstring](addr buf[0])
  if resolved.isAbsolute and not isLinuxDeletedProcFdTarget(resolved):
    result = resolved

proc pathForAt(dirfd: cint; path: cstring): string {.raises: [].} =
  ## `path` made absolute against the directory it resolved against at the
  ## time of the call -- the working directory for `AT_FDCWD`, else
  ## `dirfd`'s directory -- as the kernel resolved it, walking a symlink's
  ## `..` the way `anchoredRelativePath` documents. An absolute path is
  ## returned as is (the kernel
  ## ignores `dirfd` for it); a relative one stays relative only when
  ## nothing can name the anchor directory.
  ##
  ## The join is `anchoredRelativePath`: a LEADING `..` pops a component of
  ## the anchor, and a `..` after a component of `path` is kept, because in
  ## `link/../x` it applies to where `link` points. Nim's `os./` folded that
  ## one too, and recorded `<cwd>/x` for a process that read the file beside
  ## the link's target (regression test
  ## `tests/linux/test_io_mon_linux_dotdot_after_symlink`). The macOS shim's
  ## `repro_macos_anchored_path` records the same string.
  ##
  ## Popping is exact only on a symlink-free anchor. `getcwd` is one. For a
  ## dirfd, the shim's recorded spelling (`pathForFd`) is the path the
  ## process opened it by, and may end in a symlink or keep a `..` (a
  ## directory opened as `link` or `link/../d`): popping it would be the
  ## same fold. So when `path` starts with `..` the anchor is the kernel's
  ## `/proc/self/fd` name for the descriptor. Otherwise nothing is popped
  ## and the recorded spelling stays the base: it is exact as spelled, and a
  ## file opened through a directory fd keeps the spelling that directory
  ## was opened by.
  if path == nil:
    return ""
  let raw = $path
  if raw.len == 0 or raw.isAbsolute:
    return raw
  if dirfd == LinuxAtFdcwd:
    # Heap, not a stack array — see `hookScratchString`.
    var cwdBuf = hookScratchString()
    let n = c_raw_syscall6(LinuxSysGetcwd,
      cast[clong](addr cwdBuf[0]), clong(cwdBuf.len), 0, 0, 0, 0)
    if n > 0:
      let cwd = $cast[cstring](addr cwdBuf[0])
      # A getcwd answer that is not absolute ("(unreachable)/…", a cwd
      # outside the process's root) names no directory to pop components
      # off; `anchoredRelativePath` then keeps every `..` as spelled.
      if cwd.len > 0:
        return anchoredRelativePath(cwd, raw)
    return raw
  if raw.startsWithParentRef:
    let named = kernelPathForFd(dirfd)
    if named.len > 0:
      return anchoredRelativePath(named, raw)
  var base = pathForFd(dirfd)
  if base.len == 0:
    # A directory fd the shim did not see opened (inherited, opened inside
    # libc, or before the shim initialised): ask the kernel what it names, as
    # `recordRawGetdents` does. Joining the relative path onto nothing would
    # leave it relative, and a consumer resolves a relative path against the
    # action's working directory -- a different file.
    base = kernelPathForFd(dirfd)
  if base.len == 0:
    return raw
  # Reached with a leading `..` only when the kernel could not name the
  # directory (a deleted one): keep every `..` as spelled rather than pop a
  # spelling that may end in a symlink.
  result = anchoredRelativePath(base, raw, popLeadingParents = false)

proc dirKey(dirp: pointer): uint =
  cast[uint](dirp)

proc updateDirPath(dirp: pointer; path: cstring) =
  if dirp == nil or path == nil:
    return
  podDirPathSet(dirKey(dirp), path)

proc removeDirPath(dirp: pointer) =
  podDirPathDel(dirKey(dirp))

proc pathForDir(dirp: pointer): string =
  podDirPathGet(dirKey(dirp))

proc streamKey(stream: pointer): uint =
  cast[uint](stream)

proc updateStreamPath(stream: pointer; path: cstring) =
  if stream == nil or path == nil:
    return
  podStreamPathSet(streamKey(stream), path)

proc removeStreamPath(stream: pointer) =
  podStreamPathDel(streamKey(stream))

proc pathForStream(stream: pointer): string =
  podStreamPathGet(streamKey(stream))

proc probeFromResult(callResult: cint): ProbeResult =
  if callResult == 0:
    prExistingOther
  else:
    prAbsent

const
  UnclassifiedInlineLossDetail =
    "inline raw syscall events unclassified at image end"
  ForkChildSkippedEvidenceDetail =
    "linux fork child skipped evidence before exec"
  UnseenForkChildDetail =
    "linux process created by a call the monitor did not see (an inline " &
    "fork or clone in code left unpatched): its creation is not recorded, " &
    "and it skips bookkeeping until exec"
  UninjectableExecUnrecordedDetail =
    "uninjectable image: an exec or spawn entered an image the loader will " &
    "not inject the shim into, where the shim could not record it by name " &
    "(inside a hook, or a fork child skipping bookkeeping)"
  VmProcessLossDetail =
    "linux CLONE_VM process (not a thread or vfork child): it shares its " &
    "creator's memory and thread state, which the shim cannot keep apart, " &
    "so its evidence may be missing or carry the creator's identity"
  VmProcessLedgerLossPrefix =
    "linux tree ledger write failed in the creator of a CLONE_VM process "
  VmProcessLedgerLossDetail = VmProcessLedgerLossPrefix &
    "(the entry of the process it created could not be written, so the " &
    "guard may not see that process outlive the root)"
  VmProcessLedgerPidNsLossDetail = VmProcessLedgerLossPrefix &
    "(the creator's pid namespace could not be read, so the guard could " &
    "not place the pid of the process it created)"
  LossFramePidMarker = 0x5A17C0DE5A17C0DE'u64
  LossFrameTidMarker = 0x7E1DC0DE7E1DC0DE'u64

proc leU64Offset(frame: openArray[byte]; value: uint64): int =
  ## The one offset at which `frame` holds `value` little-endian, or -1.
  result = -1
  for start in 0 .. frame.len - 8:
    var matches = true
    for k in 0 ..< 8:
      if frame[start + k] != byte((value shr (8 * k)) and 0xFF'u64):
        matches = false
        break
    if matches:
      if result >= 0:
        return -1
      result = start

var
  inlineLossReportArmed = true
  forkSkipLossReportArmed = true
  uninjectableExecReportArmed = true
  vmProcessReportArmed = true
  unseenForkReportArmed = true
  copyUncheckedReportArmed = true
  ioUringReportArmed = true
  recordLockReportArmed = true

proc encodeLossFrame(detail: string): tuple[frame: seq[byte];
                                            pidOffset, tidOffset: int] =
  ## A run-stamped event-loss frame with placeholder pid and thread id, and
  ## where the runtime must write the real ones (-1: the frame carries none).
  var record = MonitorRecord(kind: mrEventLoss,
    observationKind: moEventLoss, osPid: LossFramePidMarker,
    threadId: LossFrameTidMarker, detail: detail)
  stampRunId(record)
  result.frame = encodeFrame(record)
  result.pidOffset = leU64Offset(result.frame, LossFramePidMarker)
  result.tidOffset = leU64Offset(result.frame, LossFrameTidMarker)
  if result.pidOffset < 0 or result.tidOffset < 0:
    # The encoding moved the ids somewhere the markers cannot locate: a
    # frame without them still reports the loss.
    record.osPid = 0
    record.threadId = 0
    result.frame = encodeFrame(record)
    result.pidOffset = -1
    result.tidOffset = -1

proc armForkChildSkipLossReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame a fork child skipping monitor
  ## bookkeeping writes when it skips evidence (`bypassEvidence`). False when
  ## it could not be armed; the caller reports that.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(ForkChildSkippedEvidenceDetail)
    result = armForkSkipLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
    let subscriber = encodeLossFrame(ForkChildSkippedEvidenceDetail &
      ": distinct loaded shim subscriber (REPRO_MONITOR_SHIM_LIB mismatch)" &
      " override=" & getEnv("REPRO_MONITOR_SHIM_LIB"))
    result = armForkSkipLossReport(subscriber.frame, subscriber.pidOffset,
      subscriber.tidOffset, subscriber = true) and result
  except CatchableError:
    result = false

proc armUninjectableExecReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame the runtime writes for an exec or spawn
  ## into an image this shim cannot enter that it cannot record by name
  ## (`ct_linux_report_uninjectable_exec_frame`). False when it could not be
  ## armed; the caller reports that.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(UninjectableExecUnrecordedDetail)
    result = armUninjectableExecLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
  except CatchableError:
    result = false

proc armIoUringReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame written where io_uring submissions are
  ## not recorded (C note "IO_URING RINGS ARE REFUSED, OR A LOSS"). False
  ## when it could not be armed.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(IoUringLossDetail)
    result = armIoUringLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
  except CatchableError:
    result = false

proc armCopyUncheckedReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame written where a program pointer could
  ## not be copied through the kernel (C note "A PROGRAM POINTER IS COPIED
  ## THROUGH THE KERNEL"). False when it could not be armed.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(CopyUncheckedDetail)
    result = armCopyUncheckedLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
  except CatchableError:
    result = false

proc armRecordLockReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame written where a record is dropped
  ## because the record lock could not be taken
  ## (`acquireRecordLockForPublication`). False when it could not be armed.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(RecordLockLossDetail)
    result = armRecordLockLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
  except CatchableError:
    result = false

proc armUnseenForkReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame a fork-like child the shim did not see
  ## created writes at its first hook (SEC-818, `unseenForkCheck`). False
  ## when it could not be armed; the caller reports that.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(UnseenForkChildDetail)
    result = armUnseenForkLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
  except CatchableError:
    result = false

proc armVmProcessReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frames the creator of a CLONE_VM process
  ## writes: the process itself (see "A CLONE_VM PROCESS IS EVENT-LOSS" in
  ## the runtime), and a failed write of its tree-ledger entry (one frame
  ## for the entry, one for the pid namespace). False when any could not be
  ## armed; the caller reports that.
  if fragmentDir.len == 0:
    return true
  try:
    let encoded = encodeLossFrame(VmProcessLossDetail)
    result = armVmProcessLossReport(encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
    # The creator's failed write of that process's ledger entry
    # (`repro_linux_vm_process_parent`): frames of their own, so the loss
    # names that cause and not a fork child's skipped evidence, and one per
    # failure, as the hooked writer tells them apart (`markTreeLedgerEntry`).
    let ledger = encodeLossFrame(VmProcessLedgerLossDetail)
    result = armVmProcessLedgerLossReport(false, ledger.frame,
      ledger.pidOffset, ledger.tidOffset) and result
    let ledgerNs = encodeLossFrame(VmProcessLedgerPidNsLossDetail)
    result = armVmProcessLedgerLossReport(true, ledgerNs.frame,
      ledgerNs.pidOffset, ledgerNs.tidOffset) and result
  except CatchableError:
    result = false

proc armUnclassifiedInlineLossReport(): bool {.raises: [].} =
  ## Pre-encode the event-loss frame the runtime writes, with raw syscalls,
  ## when trapped inline syscalls cannot be classified before the image ends
  ## (see `ct_report_unclassified_inline_events`). Encoded here, outside any
  ## signal context, with placeholder pid and thread id the runtime fills in;
  ## run-stamped so the merge scopes it to this run. False when the report
  ## could not be armed (a fragment directory or frame longer than the
  ## runtime's fixed buffers), in which case the caller reports that.
  if fragmentDir.len == 0:
    return true
  try:
    let dir = absolutePath(fragmentDir)
    let encoded = encodeLossFrame(UnclassifiedInlineLossDetail)
    result = armInlineLossReport(dir, encoded.frame, encoded.pidOffset,
      encoded.tidOffset)
  except CatchableError:
    result = false

type BlessedPin = enum
  bpMatch, bpDiverged, bpUnverified

proc blessedPinVerdictAt(dirFd: cint; mine: string): BlessedPin
    {.raises: [].} =
  ## THE ACTION'S BLESSING IS THE ONE THE HOST PINNED. A build step can set
  ## `BlessedDaemonEnvVar` for its own children, naming a socket it serves
  ## as the same uid; the identity checks would pass, and its own work would
  ## be elided. So the monitor host writes the value it gives the action's
  ## root into the fragment directory before the spawn (`BlessedPinFile`),
  ## and this process's blessing counts only when its own value (`mine`,
  ## `blessedPinContent`) matches it byte for byte. The pin is read through
  ## `dirFd`, the fragment directory's handle (`openFragmentDirHandle`),
  ## which every fragment of this image is written through too. The shim
  ## never writes the pin. A process that redirected its fragment directory
  ## finds whatever pin is there, possibly a step's: its records then land
  ## beside it, and any that reach the host carry that pin's stamp. No
  ## handle, or no pin to honour
  ## (`readBlessedPinAt`), is `bpUnverified`: the blessing is ignored (fail
  ## closed). Records the stamp of what it read (`gBlessedPinStamp`). Called
  ## muted.
  if dirFd < 0:
    return bpUnverified
  let pin = readBlessedPinAt(dirFd)
  if pin.ok:
    gBlessedPinStampBare = PinStampToken & "=" &
      pinStamp(pinDigestWords(pin.content))
    gBlessedPinStamp = " " & gBlessedPinStampBare
  if not pin.ok: bpUnverified
  elif pin.content == mine: bpMatch
  else: bpDiverged

proc repro_monitor_shim_init*(configPath: cstring): cint
    {.exportc, dynlib, raises: [].} =
  # A standing-down image never initialises, however it is reached: through
  # its constructor, or lazily through a hook. Its `initialized` stays false,
  # so nothing it might still be handed is recorded (`emitRecord`).
  if ct_linux_preload_image_active() == 0:
    return 0
  if not locksReady:
    initLock(initLockVar)
    initLock(recordLock)
    initLock(libScanLock)
    initPodTables()
    locksReady = true
  acquire(initLockVar)
  defer: release(initLockVar)
  if initialized:
    return 0
  # Before any state a child could inherit (SEC-818, C note "A FORK-LIKE
  # CHILD THE SHIM DID NOT SEE CREATED RESETS ITSELF").
  armUnseenForkMarker(forceFallback = defined(ioMonUnseenForkFallbackTest))
  withShimMuted:
    let settingsPath = getEnv(SettingsEnvVar)
    launcherSettings = readSettings(settingsPath)
    fragmentDir = setting("REPRO_MONITOR_FRAGMENT_DIR")
    runId = setting("REPRO_MONITOR_SESSION")
    if launcherSettings.ok:
      setOwnCaptureRoute(cstring(fragmentDir), cstring(runId),
        cstring(settingsPath))
    setDroppedRecordRunId(runId)
    setDroppedRecordSyscall(c_raw_syscall6)
    # On the file transport only (no shared-memory set; on a set there is
    # no page and a record never fails to be written): whether a seccomp
    # filter is already active (set before the exec that started this
    # image), and the prctl the program may install one with. An image that
    # writes fragments although the variable is set (a value that names no
    # set) has not probed, and its reports then make no call at all
    # (hooks/linux_preload_runtime.nim, `ct_seccomp_probed`).
    let fileTransport = fragmentDir.len > 0 and
      setting("REPRO_MONITOR_DEP_SHM").len == 0
    if fileTransport:
      c_seccomp_probe_at_init()
    c_prepare_prctl()
    setDroppedRecordCallGate(droppedRecordCallGate, droppedRecordCallsDone,
                             droppedRecordCallsOk)
    # Map the run's budget page now, before the process-start record: a
    # process whose first fragment cannot be opened (no descriptor, a
    # directory that takes no new file) can then still count its drops with
    # no system call, also when a filter set before exec closes the marker
    # route (writer.nim, noteDroppedRecord).
    if fileTransport:
      mapCaptureBudgetUnderGate(fragmentDir)
    # The blessed daemon connection (io_mon/blessed_daemon), read once. An
    # unset variable blesses nothing; a set one that does not parse blesses
    # nothing either, and every connect it would have covered says so.
    # Attach the process to the edge's shared-memory dependency set. The
    # host created the set before launching us and named it via
    # REPRO_MONITOR_DEP_SHM; it is then this process's only channel, and a
    # set that cannot be mapped is a loss the host grades, never a reason to
    # write fragment files (LF-2, `appendFragmentRecord`). Only a process
    # given no set at all writes to REPRO_MONITOR_FRAGMENT_DIR
    # (event-transport-and-loss-freedom.md §4.2). Attached BEFORE the
    # blessing below, which reads the action's pin through this very mapping.
    depShmPath = setting("REPRO_MONITOR_DEP_SHM")
    if depShmPath.len > 0:
      attachDepQueueForShim(depShmPath)
    let blessedValue = setting(BlessedDaemonEnvVar)
    # The root's value is the action's (`blessedPinVerdictAt`): compared
    # before anything below acts on this process's own.
    # WHERE THE PIN IS READ is where this process's records go: in the
    # host's shared-memory set when it publishes there, else in the
    # fragment directory. A descendant that points either variable at a
    # place of its own, holding a pin of its own, publishes its records
    # there too, where the host never reads them: a loss, never a blessing.
    let depShm = setting("REPRO_MONITOR_DEP_SHM")
    # ON THE SHARED-MEMORY TRANSPORT THE PIN TRAVELS IN THE SET
    # (`io_mon/shm/blessed_pin_words`): two control words of shard0 that only
    # the host writes, before the spawn. They are read here, once, through
    # the producer mapping this process's records go into, and the verdict is
    # cached for the life of this image: a later change is ignored (the host
    # checks the words again after the run). A pin found by path is not
    # consulted on this transport: links can forge it, since a step can link
    # the host's shard files into a directory of its own beside a pin of its
    # own, and its records still land in the host's set.
    #
    # ON THE FILE TRANSPORT THE PIN IS READ THROUGH THE FRAGMENT DIRECTORY'S
    # HANDLE (`openFragmentDirHandle`, io_mon/writer): the directory is opened
    # once, the pin is read relative to that descriptor, and every fragment
    # this image writes there is opened relative to it too, refusing a
    # symlink or a hard link at a fragment's name. A step that makes a
    # directory of its own with a pin of its own can then only bless records
    # that land beside that pin, never in the host's directory, and the pin
    # stamp on every record its blessing changes gives away records linked or
    # moved there afterwards (`blessingPinStampLossCount`).
    # A process without the variable blesses nothing whatever the pin says,
    # so it opens no handle and reads no pin: no system call is added to an
    # ordinary start.
    let pin =
      if blessedValue.len == 0: bpUnverified
      elif depShm.endsWith(".shard0"):
        let have = depSetPinWords()
        if have.ok:
          gBlessedPinStampBare = PinStampToken & "=" & pinStamp(have)
          gBlessedPinStamp = " " & gBlessedPinStampBare
        let want = pinDigestWords(blessedPinContent(blessedValue))
        if not have.ok: bpUnverified
        elif have.w0 == want.w0 and have.w1 == want.w1: bpMatch
        else: bpDiverged
      elif fragmentDir.len > 0:
        blessedPinVerdictAt(openFragmentDirHandle(fragmentDir),
          blessedPinContent(blessedValue))
      else: bpUnverified
    # Stamped only when this process asks for a blessing: one without the
    # variable blesses nothing, so a missing or different pin changes
    # nothing for it, and a stamp would only be noise (a shim used without
    # the io-mon host has no pin at all).
    gBlessedPinToken =
      if blessedValue.len == 0: ""
      else:
        case pin
        of bpMatch: ""
        of bpDiverged: " " & BlessedToken & "=diverged"
        of bpUnverified: " " & BlessedToken & "=unverified"
    if blessedValue.len > 0:
      let parsed = parseBlessedDaemon(blessedValue)
      if parsed.blessed.isSome and pin != bpMatch:
        # Not the root's blessing: nothing is blessed, the depth is never
        # read and no image is the client's. The endpoint is kept only so
        # that a connect to it says it was refused.
        gBlessedEndpoint = parsed.blessed.get.endpoint
        gBlessedNotPinned = true
      elif parsed.blessed.isSome:
        gBlessedEndpoint = parsed.blessed.get.endpoint
        # The clients' own images, by realpath and store prefix, for the
        # maps no depth covers; before the startup library scan below, which
        # records those maps. A client that does not resolve names nothing.
        for c in parsed.blessed.get.clients:
          var buf: array[4096, char]
          if realpath(cstring(c), cast[cstring](addr buf[0])) != nil:
            let real = $cast[cstring](addr buf[0])
            gClientImagePaths.add(real)
            let prefix = clientStorePrefix(real)
            if prefix.len > 0:
              gClientStorePrefixes.add(prefix)
        # Only a named, parsed blessing turns the depth on, and only when the
        # canonical busy object is a client's own: a depth any other library
        # could raise would let it elide the program's inputs.
        if gClientImagePaths.len > 0:
          let arr = allocCStringArray(gClientImagePaths)
          gBusyRefused = repro_busy_resolve(arr,
            cint(gClientImagePaths.len)) < 0
          deallocCStringArray(arr)
      else:
        gBlessedRefused = true
    # `shimInterestFromEnv`, not `parseInterestTokens`: a value naming nothing
    # this build knows is read as "capture everything" rather than "capture
    # nothing". The shim has no way to refuse, and only one of the two readings
    # can be wrong in a direction the host filter cannot undo.
    gInterest = shimInterestFromEnv(setting("REPRO_MONITOR_INTEREST"))
    # Set by the host, never by a recipe; a program that sets it for its
    # children gains only losses, since every submission is still checked.
    ioUringAllowed = setting("REPRO_MONITOR_IO_URING") == "allow"
    ioUringSetAllow(ioUringAllowed)
    gEvidenceScope = parseEvidenceScopeToken(setting("REPRO_MONITOR_EVIDENCE"))
    let collection = setting("REPRO_MONITOR_COLLECTION_EVIDENCE")
    if collection.len > 0:
      # This can only broaden collection. It never grants capture completeness.
      # Tie the host collection request to this exact child capture route.
      gEvidenceScope = esFull
    if fragmentDir.len > 0:
      createDir(extendedPath(fragmentDir))
    inlineLossReportArmed = armUnclassifiedInlineLossReport()
    if inlineLossReportArmed:
      # An inline exec of the previous image of this process succeeded:
      # withdraw the loss it armed for the exec.
      ctInlineExecArmRetire()
    forkSkipLossReportArmed =
      inlineLossReportArmed and armForkChildSkipLossReport()
    uninjectableExecReportArmed =
      inlineLossReportArmed and armUninjectableExecReport()
    vmProcessReportArmed = inlineLossReportArmed and armVmProcessReport()
    unseenForkReportArmed = inlineLossReportArmed and armUnseenForkReport()
    copyUncheckedReportArmed =
      inlineLossReportArmed and armCopyUncheckedReport()
    ioUringReportArmed = inlineLossReportArmed and armIoUringReport()
    recordLockReportArmed = inlineLossReportArmed and armRecordLockReport()
    # Read THIS incarnation's exec generation
    # (REPRO_MONITOR_EXEC_GEN, set/incremented by the parent's exec hook through
    # the child env; absent ⇒ 0, the root launch). Folded into the incarnation
    # identity below so a same-pid, same-image re-exec (the Nix wrapper case)
    # yields DISTINCT process-start elements. Read inside `withShimMuted`, so the
    # getenv hook never records it as an observed dependency (golden depfiles are
    # unaffected).
    block:
      let g = getEnv("REPRO_MONITOR_EXEC_GEN")
      if g.len > 0:
        try: currentExecGen = clong(parseInt(g))
        except ValueError: currentExecGen = 0
    # Capture THIS incarnation's real
    # image (`/proc/self/exe`) and hand it to the writer as the per-exec identity
    # appended to every SET dep element. The constructor re-runs on every exec, so
    # a post-exec incarnation gets its NEW image here BEFORE its process-start is
    # emitted — keeping the pre/post-exec process-starts distinct set elements with
    # no synthetic tag (a real dedup element key). The exec generation is
    # appended so that even a SAME-image re-exec (identical `/proc/self/exe`) stays
    # a distinct element.
    block:
      # Heap, not a stack array: the constructor normally runs on the main
      # thread, but a hook that fires first initialises lazily on whatever
      # thread made the call. See `hookScratchString`.
      var exeBuf = hookScratchString()
      let n = c_self_exe_path(addr exeBuf[0], csize_t(exeBuf.len))
      var img = ""
      if n > 0:
        img = newString(n)
        for i in 0 ..< n: img[i] = exeBuf[i]
      # A full buffer may be a truncated name: never record a prefix as the
      # image (it could name a different file). The incarnation identity
      # below only needs distinct bytes, so it keeps them.
      selfImagePath = if n > 0 and n < cint(exeBuf.len) - 1: img else: ""
      # Separator (0x1f, unit-separator) cannot occur in a path; the generation
      # suffix keeps same-image re-execs on one pid distinct. Opaque identity
      # bytes only — `decodeDepRecord` ignores everything past the framed record.
      setDepSetIncarnationImage(img & '\x1f' & $int(currentExecGen))
    rememberInheritedOpenFds()
    # The host's inline site table, mapped before the startup scan below uses
    # it. Read here, muted, so neither the variable nor the table's descriptor
    # becomes evidence (the table is opened with raw system calls as well).
    let siteTablePath = setting(SiteTableEnv)
    if siteTablePath.len > 0:
      useInlineSiteTable(siteTablePath)
  initialized = true
  mainThreadId = currentThreadId()
  # Publish the deep shim-state bitmap early so a
  # pending marker written by the FIRST captured-dep emit already
  # carries "initialized=1", "sigHandlersInstalled=0",
  # "inlinePatchesInstalled=0", and any subsequent sample refines it.
  setKillDiagDeepShimState(KillDiagShimStateInitialized)
  # Snapshot argv[] before any of the sub-installers
  # can spawn a child. `sampleKillDiagArgvOnce` is a cheap no-op when
  # deep mode is off.
  sampleKillDiagArgvOnce()
  sampleKillDiag("init")
  recordProcessStart()
  if not inlineLossReportArmed:
    # Nothing could report trapped events that end up unclassified, so this
    # capture cannot claim it would have noticed losing them.
    emitEventLoss("inline raw syscall loss report unavailable")
  if not forkSkipLossReportArmed:
    # Likewise, a fork child could not report the evidence it skips.
    emitEventLoss("fork child skipped-evidence loss report unavailable")
  if not uninjectableExecReportArmed:
    # Likewise, an exec into an image the shim cannot enter, made where the
    # shim cannot record, could not be reported.
    emitEventLoss("uninjectable-image loss report unavailable")
  if not unseenForkReportArmed:
    # Likewise, a fork-like child the shim did not see created could not
    # report that.
    emitEventLoss("unseen fork child loss report unavailable")
  if not copyUncheckedReportArmed:
    # Likewise, a program pointer that could not be copied could not be
    # reported.
    emitEventLoss("pointer-copy loss report unavailable")
  if not ioUringReportArmed:
    # Likewise, io_uring submissions could not be reported where they are
    # found.
    emitEventLoss("io_uring loss report unavailable")
  if not vmProcessReportArmed:
    # Likewise, the creation of a CLONE_VM process could not be reported.
    emitEventLoss("CLONE_VM process loss report unavailable")
  if not recordLockReportArmed:
    # Likewise, a record dropped because the record lock could not be taken
    # could not be reported on the file transport (the set's loss signal
    # needs no frame).
    emitEventLoss("record-lock loss report unavailable")
  let collection = setting("REPRO_MONITOR_COLLECTION_EVIDENCE")
  if collection.len > 0 and collection != "full:" & runId:
    emitEventLoss("invalid internal collection scope for active capture route")
  # LIBRARY-LOAD OBSERVATION — the first scan, and the one that does the most
  # work. `ld.so` maps the ENTIRE initial closure before running any ELF
  # constructor, so by the time this shim's constructor runs, every DT_NEEDED of
  # the executable, every other `LD_PRELOAD`, and the loader itself are already
  # on the link map and are enumerated here. That is why "loaded before the shim
  # was initialised" is a covered case and not a hole: this design reads loader
  # STATE, and state includes everything that happened before it looked.
  # The test's process forks before its first scan.
  when not defined(ioMonNoStartupLibraryScanTest):
    scanLoadedLibraries("startup-closure")
  registerCooperativeLibraryScan(observerLibraryScan)
  # The list first: the start-up window's initializers are weighed by the
  # images' identity, the listed ones included (`mappingExemption`).
  loadListedImages()
  # Before the first scan, under the initialization lock only: these are
  # loader calls (the order is this lock, then the loader's).
  # Not when the C runtime is still uninitialised: they would initialise it.
  if c_repro_linux_c_runtime_uninitialized() != 0: locateListedCRuntimeFromFiles()
  else: locateListedCRuntime()
  when defined(ioMonListedAnswerTest):
    overwriteListedAnswersForTest()
  enterLoaderCall()
  inspectLibraryInitializerWindow(
    startupUninitialized = c_repro_linux_ran_first() != 0)
  let rawStatus = installRawSyscallWrapperPatch()
  recordRawSyscallCoverage(rawStatus)
  let inlineStatus = installInlineSyscallPatches()
  recordInlineSyscallCoverage(inlineStatus)
  inspectLibraryInitializerWindow(afterScan = true)
  reportImageExemptions()
  reportAuditLibraries()
  reportLibrarySitesPatchedLate("startup")
  leaveLoaderCall()
  reportCallsBeforeArming("startup")
  reportHookLibrariesBehind()
  retractPrearmLoss()
  installLinuxVdsoPatches()
  if killDiagDeepIsOn() and inlineStatus.handlerInstalled:
    setKillDiagDeepShimState(
      KillDiagShimStateInitialized or
      KillDiagShimStateInlinePatchesInstalled)
  # Install async-signal-safe terminating-signal handlers so
  # a process that dies via SIGPIPE / SIGTERM / SIGSEGV / SIGABRT / …
  # (default-terminating dispositions) still gets its ROUND-5 F pending
  # sentinel retired via a raw-syscall write of the pre-encoded committed
  # marker + close of the fragment fd. Falsifies the earlier residual
  # "182 kill-before-flush event-loss" class.
  # SIGKILL / SIGSTOP are uncatchable by design; losses through those
  # paths remain inherent-loss and are correctly counted.
  # Register the pthread_atfork child handler once. Defensive
  # second line behind the libc `fork` interpose hook: fires in any child,
  # including those spawned through a clone(2) path the hook does not see,
  # resetting the inherited slot + registry so the child never replays the
  # parent's buffered frames. Best-effort; a non-zero return is ignored.
  discard c_pthread_atfork(cast[pointer](repro_linux_atfork_prepare),
    cast[pointer](repro_linux_atfork_parent),
    cast[pointer](repro_linux_atfork_child_c))
  # A host that spawns its root without the reaper cannot give it the default
  # SIGPIPE action, so it asks for it here. Only the root itself, before its
  # first exec, is meant: its parent is that host and no exec has counted up.
  # A program the root starts gets what the root gives it.
  if currentExecGen == 0 and
      getEnv(SigpipeDefaultEnvVar) == $currentPpid():
    repro_linux_default_sigpipe()
  let sigInstalled = repro_linux_install_terminating_signal_handlers()
  if killDiagDeepIsOn() and sigInstalled > 0:
    # Correction: install returns the COUNT of successfully
    # installed handlers (>0 on any success), not a boolean. Refresh the
    # bitmap only when at least one handler landed.
    var state = KillDiagShimStateInitialized or
      KillDiagShimStateSigHandlersInstalled
    if inlineStatus.handlerInstalled:
      state = state or KillDiagShimStateInlinePatchesInstalled
    setKillDiagDeepShimState(state)
  result = 0

when defined(ioMonReportCallsRaceTest):
  proc repro_test_note_dropped_record*() {.exportc, dynlib, raises: [].} =
    ## TEST-ONLY (-d:ioMonReportCallsRaceTest): report a dropped record of
    ## this run as the writer's lock-free report sites do (writer.nim,
    ## `noteDroppedRecordForTest`), for a program that drives the races of
    ## hooks/linux_preload_runtime.nim, "THE HANDSHAKE".
    withShimMuted:
      noteDroppedRecordForTest(fragmentDir)

proc repro_monitor_shim_flush*(): cint {.exportc, dynlib, raises: [].} =
  ## Flush + close the calling thread's fragment slot so no buffered records
  ## are dropped (previously a no-op, which lost the batched tail).
  withShimMuted:
    try: closeFragmentSlot()
    except CatchableError: discard
  result = 0
proc repro_monitor_shim_shutdown*(): cint {.exportc, dynlib, raises: [].} =
  ## Process shutdown: flush the in-flight batch of EVERY
  ## thread's registered fragment slot, then close the calling thread's own
  ## slot. Invoked by the process-exit `__attribute__((destructor))` and the
  ## `exit`/`_exit` hook on the main thread. Sweeping the process-global
  ## registry (not just the caller's threadvar) means a short-lived multi-
  ## threaded process — the common cmake/configure/cargo probe shape — does
  ## not strand any live worker thread's buffered tail on exit. Muted so the
  ## teardown emits no new records (`withShimMuted`).
  # SEC-818: before anything allocates or locks, and not at all in a
  # fork-like child the shim did not see created (C note "A FORK-LIKE CHILD
  # THE SHIM DID NOT SEE CREATED RESETS ITSELF"): its slots hold its
  # creator's records.
  if unseenForkCheck() or ctUnseenForkChild != 0:
    return 0
  sampleKillDiag("shutdown-enter")
  recordInlineSyscallTrapCoverage()
  # A thread that counted a call while the hooks were being armed.
  reportCallsBeforeArming("shutdown")
  reportShimSiteLosses()
  # LIBRARY-LOAD OBSERVATION — the closing scan. Its job is less to find new
  # libraries (the load-time scans do that) than to CLOSE THE ACCOUNT: it is the
  # last chance to compare the loader's cumulative load counter against what was
  # enumerated, and so the point at which a load that never reached the
  # interposed `dlopen` — glibc's internal `__libc_dlopen_mode` for NSS or gconv
  # modules — is detected and downgrades the capture. Runs BEFORE the mute
  # below, because `emitRecord` is a no-op while the shim is muted.
  scanLoadedLibraries("shutdown")
  withShimMuted:
    try: flushAllRegisteredSlots()
    except CatchableError: discard
  result = 0
proc repro_monitor_shim_disable_current_thread*() {.exportc, dynlib, raises: [].} =
  inc disabled
proc repro_monitor_shim_enable_current_thread*() {.exportc, dynlib, raises: [].} =
  if disabled > 0:
    dec disabled
proc repro_monitor_shim_version*(): cstring {.exportc, dynlib, raises: [].} =
  "repro_monitor_shim_m11"

proc recordOpen(path: cstring; flags, mode, fd: cint;
                dirfd = LinuxAtFdcwd; trackFd = true) {.raises: [].} =
  ## `trackFd` false: the open is classified after the fact (a trapped inline
  ## syscall), when `fd` may already name another file; record it without
  ## entering it into the live descriptor table.
  ##
  ## A FAILED open (`fd < 0`) of a bare relative `-l<name>` token is the
  ## linker probing for a library, not a build input: it is dropped here, at
  ## capture time, so no record of it reaches the read or write evidence. Every
  ## other failed open, and every successful open, is recorded as before.
  if fd < 0 and path != nil and isLinkerFlagProbe($path):
    return
  let resolved = pathForAt(dirfd, path)
  if resolved.len > 0 and trackFd:
    updateFdPath(fd, cstring(resolved))
  var record = baseRecord(mrFileOpen, observationForOpen(flags))
  record.result = fd.int64
  record.flags = uint32(flags)
  record.path = resolved
  emitRecord(record)

proc repro_hook_open*(ctx: var OpenContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordOpen(ctx.path, ctx.flags, ctx.mode, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_open64*(ctx: var OpenContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordOpen(ctx.path, ctx.flags, ctx.mode, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_openat*(ctx: var OpenatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordOpen(ctx.path, ctx.flags, ctx.mode, ctx.result, ctx.dirfd)
  c_set_errno(savedErrno)

proc repro_hook_openat64*(ctx: var OpenatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordOpen(ctx.path, ctx.flags, ctx.mode, ctx.result, ctx.dirfd)
  c_set_errno(savedErrno)

proc recordFdRead(fd: cint; bytes: clong) {.raises: [].} =
  if bytes > 0:
    let path = pathForFd(fd)
    if path.len == 0:
      discard classifyEmptyFdRead(fd)
    elif readMarkIsNew(fd):
      var record = baseRecord(mrFileRead, moFileRead)
      record.path = path
      record.result = bytes.int64
      record.flags = uint32(fd)
      emitRecord(record)

proc recordFdWrite(fd: cint; bytes: clong) {.raises: [].} =
  if bytes >= 0 and fd > 2:
    let path = pathForFd(fd)
    # A write to an fd with no tracked path is a write to a
    # socket / pipe / port (the BEAM VM's dominant write target), never a
    # file, so it carries NO output dependency: every consumer already
    # filters `moFileWrite` records with an empty path (see writer.nim's
    # `breakawayAuthContext` / merge output-path folding), so these records
    # are pure noise that also floods the shared-memory dependency ring and forces the
    # file-fragment fallback. Skipping them here makes the libc-hook write
    # path consistent with the raw-syscall write path (`recordRawWrite`,
    # which already returns without emitting on an empty path) and leaves the
    # recorded dependency set byte-identical.
    if path.len == 0:
      return
    var record = baseRecord(mrFileWrite, moFileWrite)
    record.path = path
    record.result = bytes.int64
    record.flags = uint32(fd)
    emitRecord(record)

proc repro_hook_read*(ctx: var ReadContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFdRead(ctx.fd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_pread*(ctx: var PreadContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFdRead(ctx.fd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_readv*(ctx: var ReadvContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFdRead(ctx.fd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_preadv*(ctx: var PreadvContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFdRead(ctx.fd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_write*(ctx: var WriteContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFdWrite(ctx.fd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_close*(ctx: var CloseContext) {.raises: [].} =
  if shouldBypass():
    callNext(ctx)
    return
  # Generated configure scripts routinely close every descriptor above
  # stderr before creating command-substitution pipes. If one of those
  # descriptors is our cached fragment FILE, letting the raw close proceed
  # leaves FragmentSlot pointing at a descriptor number the shell can reuse.
  # Subsequent monitor frames then enter the shell pipe instead of the fragment
  # file. Close through the writer so it flushes and retires the slot first.
  # Only when the descriptor is still the fragment, though: if the tracee
  # replaced it (dup2 over the number), the close is the tracee's own and must
  # reach the kernel; `fragmentSlotOwnsDescriptor` detaches the stale handle.
  var ownsFragment = false
  if ctx.fd == sigSafeSlotFd():
    withShimMuted:
      ownsFragment = fragmentSlotOwnsDescriptor(ctx.fd)
  if ownsFragment:
    var closed = false
    withShimMuted:
      closeFragmentSlot()
      closed = true
    ctx.result = (if closed: 0.cint else: (-1).cint)
    removeFdPath(ctx.fd)
    return
  callNext(ctx)
  let savedErrno = c_get_errno()
  removeFdPath(ctx.fd)
  c_set_errno(savedErrno)

proc emitProbe(path: cstring; callResult: cint;
               dirfd = LinuxAtFdcwd) {.raises: [].} =
  var record = baseRecord(mrPathProbe, moPathProbe)
  record.result = callResult.int64
  record.probeResult = probeFromResult(callResult)
  record.path = pathForAt(dirfd, path)
  emitRecord(record)

# --- Path mutations: unlink, mkdir, rmdir, symlink, remove, truncate ---------
#
# These change the namespace or a file's size without opening anything, so no
# open/write record reaches the path. Each SUCCESSFUL call is recorded the way
# the macOS shim records it (`macos_interpose.nim`, the ROUND-4 RW2 block): a
# namespace change — a directory created or removed, an entry unlinked, a
# symbolic link created — is an `mrPathMutation` output fact on the path that
# changed; a `truncate` changes the bytes of an existing file, so it is a
# content write (`mrFileWrite`), as an `O_TRUNC` open is.
#
# A FAILED call is not recorded: it changed nothing, so an output record would
# be false, and the `rm -f` idiom would turn every absent temporary into one.
# What a build learns from a failure is read through stat/access/open probes,
# which are recorded. Neither kind downgrades completeness: a normal build
# creates directories and removes temporaries.

proc recordPathMutation(dirfd: cint; path: cstring; detail: string)
    {.raises: [].} =
  if path == nil or path[0] == '\0':
    return
  let resolved = pathForAt(dirfd, path)
  if not resolved.isAbsolute:
    # The directory it is relative to could not be named; a relative record
    # would be read as relative to the action's directory. Fail closed.
    emitEventLoss("path mutation relative to an unresolvable directory: " &
      detail)
    return
  var record = baseRecord(mrPathMutation, moPathMutation)
  record.path = resolved
  record.result = 0
  record.detail = detail
  emitRecord(record)

proc recordPathTruncate(path: cstring; length: int64; detail: string)
    {.raises: [].} =
  if path == nil or path[0] == '\0':
    return
  let resolved = pathForAt(LinuxAtFdcwd, path)
  if not resolved.isAbsolute:
    emitEventLoss("truncate relative to an unresolvable directory")
    return
  var record = baseRecord(mrFileWrite, moFileWrite)
  record.path = resolved
  record.result = length
  record.detail = detail
  emitRecord(record)

proc unlinkatDetail(dirfd, flags: cint): string {.raises: [].} =
  ## `unlinkat(..., AT_REMOVEDIR)` is rmdir; say which, for provenance.
  (if (flags and LinuxAtRemovedir) != 0: "rmdir " else: "") &
    "unlinkat dirfd=" & $dirfd & " flags=" & $flags

proc cstringArg(value: clong): cstring {.inline, raises: [].} =
  if value == 0:
    nil
  else:
    cast[cstring](cast[pointer](value))

proc resultLooksFaulted(callResult: clong): bool {.inline, raises: [].} =
  callResult == -LinuxEfault

proc probeResultFromRaw(callResult: clong): cint {.inline, raises: [].} =
  if callResult >= 0:
    0.cint
  else:
    (-1).cint

type
  RawFdPaths = object
    ## What up to two descriptors of a TRAPPED inline syscall named when it
    ## ran (`ct_raw_capture_fd`), in place of the shim's descriptor table,
    ## which by classification time may map those numbers to other files.
    ## `path` "" means the descriptor named no path (a pipe, a socket, a
    ## deleted file). An overridden descriptor is never looked up in, or
    ## written to, the live table.
    known0, known1: bool
    fd0, fd1: cint
    path0, path1: string

proc overridden(paths: RawFdPaths; fd: cint): bool {.inline, raises: [].} =
  (paths.known0 and fd == paths.fd0) or (paths.known1 and fd == paths.fd1)

proc rawFdPath(fd: cint; paths: RawFdPaths): string {.raises: [].} =
  if paths.known0 and fd == paths.fd0:
    paths.path0
  elif paths.known1 and fd == paths.fd1:
    paths.path1
  else:
    pathForFd(fd)

proc recordRawRead(fd: cint; callResult: clong;
                   paths = RawFdPaths()): bool {.raises: [].} =
  if callResult < 0:
    return true
  if fd <= 2:
    return true
  let path = rawFdPath(fd, paths)
  if path.len == 0:
    return false
  if not paths.overridden(fd) and not readMarkIsNew(fd):
    return true
  var record = baseRecord(mrFileRead, moFileRead)
  record.path = path
  record.result = callResult.int64
  record.flags = uint32(fd)
  emitRecord(record)
  true

proc recordRawWrite(fd: cint; callResult: clong;
                    paths = RawFdPaths()): bool {.raises: [].} =
  if callResult < 0:
    return true
  if fd <= 2:
    return true
  let path = rawFdPath(fd, paths)
  if path.len == 0:
    return false
  var record = baseRecord(mrFileWrite, moFileWrite)
  record.path = path
  record.result = callResult.int64
  record.flags = uint32(fd)
  emitRecord(record)
  true

proc recordRawFdWrite(fd: cint; callResult: clong;
                      paths = RawFdPaths()): bool {.raises: [].} =
  ## `write`/`pwrite64`/`writev`/`pwritev` reached through `syscall(2)` or an
  ## inline trap, recorded exactly as the libc `write` hook records the call
  ## (`recordFdWrite`): a write to a descriptor that names a file is an
  ## `mrFileWrite` output fact on that path, and a write to one that names no
  ## path (a pipe, a socket, a tty) is no filesystem event at all. Unlike
  ## `recordRawWrite`, an unnamed descriptor is NOT a loss: the zero-copy
  ## calls there move file bytes, while these are how a process talks to its
  ## peers. LD_PRELOADed tracers report process events this way — agent-
  ## harbor's command-trace shim writes one `syscall(SYS_write)` to its
  ## socket per `waitpid` — and each one made the whole capture incomplete,
  ## which made every action monitored in that session uncacheable.
  if callResult < 0 or fd <= 2:
    return true
  let path = rawFdPath(fd, paths)
  if path.len == 0:
    return true
  var record = baseRecord(mrFileWrite, moFileWrite)
  record.path = path
  record.result = callResult.int64
  record.flags = uint32(fd)
  emitRecord(record)
  true

proc recordRawFileCopy(inFd, outFd: cint; callResult: clong;
                       paths = RawFdPaths()): bool {.raises: [].} =
  if callResult <= 0:
    return callResult >= 0
  let readOk = recordRawRead(inFd, callResult, paths)
  let writeOk = recordRawWrite(outFd, callResult, paths)
  readOk and writeOk

proc recordRawSplice(fdIn, fdOut: cint; callResult: clong;
                     paths = RawFdPaths()): bool {.raises: [].} =
  if callResult <= 0:
    return callResult >= 0
  var recorded = false
  if fdIn > 2:
    let inPath = rawFdPath(fdIn, paths)
    if inPath.len > 0:
      recorded = true
      if paths.overridden(fdIn) or readMarkIsNew(fdIn):
        var record = baseRecord(mrFileRead, moFileRead)
        record.path = inPath
        record.result = callResult.int64
        record.flags = uint32(fdIn)
        emitRecord(record)
  if fdOut > 2:
    let outPath = rawFdPath(fdOut, paths)
    if outPath.len > 0:
      var record = baseRecord(mrFileWrite, moFileWrite)
      record.path = outPath
      record.result = callResult.int64
      record.flags = uint32(fdOut)
      emitRecord(record)
      recorded = true
  recorded

proc openHowFlags(howArg, callResult: clong; flags, mode: var cint): bool
    {.raises: [].} =
  if callResult < 0 or howArg == 0:
    return false
  let how = cast[ptr LinuxOpenHow](cast[pointer](howArg))
  flags = cint(how.flags)
  mode = cint(how.mode)
  true

const PrearmReplaySource = 2.cint
  ## The `inlineTrap` a call kept before arming is classified with
  ## (`replayPrearmRawCalls`): classified after the fact, from what was
  ## captured when it ran, like a trapped call.

proc rawSyscallSourceName(inlineTrap: cint): string {.raises: [].} =
  if inlineTrap == PrearmReplaySource:
    "libc raw syscall before arming"
  elif inlineTrap != 0:
    "inline raw syscall"
  else:
    "libc raw syscall"

# The memory-mapping lifecycle a call changed, observed AFTER the call, as the
# libc-symbol hooks (`repro_hook_mmap` & co.) record it. `observeMunmapResult`
# is shared with the raw-syscall classifier (see `LinuxSysMmap` there).
proc observeMmapResult(result: pointer; length: csize_t; prot, flags, fd: cint)
    {.raises: [].} =
  if isAnonymousPrivateMmap(flags, fd):
    recordAnonymousPrivateMmap(result, length)
    if protIncludesExec(prot):
      if protIncludesWrite(prot):
        emitEventLoss("linux anonymous executable mmap is writable; " &
          "raw syscall scan requires a later mprotect transition " &
          "source=mmap-anonymous-exec")
      let status = scanInlineSyscallPatchesForOwnedAnonymousRange(
        result, length)
      recordLateInlineSyscallScanCoverage(status, "mmap-anonymous-exec")

proc observeMprotectResult(address: pointer; length: csize_t; prot: cint;
                           result: cint) {.raises: [].} =
  if result == 0 and protIncludesExec(prot) and protIncludesWrite(prot):
    # Writable AND executable: the inline raw-syscall scan reads the code that
    # is there NOW, and a region that stays writable gets its code later — a
    # JIT writing in place (Node 24's V8 makes its whole 512 MiB code range
    # RWX this way). Nothing written after this point is ever scanned, so a
    # raw syscall in it would go unobserved. Fail closed, exactly as the mmap
    # hook already does for a writable executable mapping; scanning once and
    # trusting the result (what this path used to do for small ranges) is
    # unsound. A W^X JIT (RW -> RX transitions) is scanned at each RX
    # transition and stays complete; `node --jitless` makes no executable
    # anonymous memory at all.
    emitEventLoss("linux anonymous executable mprotect is writable; code " &
      "written into it later cannot be scanned for inline syscalls " &
      "source=mprotect-anonymous-writable-exec")
    return
  if result == 0 and protIncludesExec(prot):
    let coverage = liveAnonymousExecutableCoverage(address, length)
    if coverage.liveIntersects and coverage.mapsAvailable and
        coverage.fullyTracked:
      let status = scanInlineSyscallPatchesForTrackedMprotectRange(
        address, length)
      recordLateInlineSyscallScanCoverage(status, "mprotect-anonymous-exec")
    elif coverage.liveIntersects:
      emitEventLoss("linux anonymous executable mprotect is not owned by " &
        "the preload mmap lifecycle source=mprotect-anonymous-untracked")

proc observeMunmapResult(address: pointer; length: csize_t; result: cint)
    {.raises: [].} =
  if result == 0:
    removeAnonymousPrivateRange(address, length)

proc intArg(raw: clong): cint {.inline, raises: [].} =
  ## A raw syscall's `int`-typed argument, as the kernel reads it: the low 32
  ## bits of the register. A caller that passes an `int` through
  ## `syscall(2)`'s varargs leaves the upper half unspecified (a 32-bit move
  ## zero-extends, so `-1` arrives as 0xFFFFFFFF), and a checked `cint(raw)`
  ## then raises a RangeDefect inside the hook, which leaves the thread's Nim
  ## error state set and makes every later hook on that thread return without
  ## calling through.
  cast[cint](uint32(raw and 0xFFFF_FFFF'i64))

proc recordRawGetdents(fd: cint; callResult: clong;
                       paths = RawFdPaths()): bool {.raises: [].} =
  ## `getdents64(fd, ...)` classification; see `LinuxSysGetdents64`.
  if callResult <= 0:
    # Error, or end of directory: nothing was enumerated by this call.
    return true
  var path = rawFdPath(fd, paths)
  if path.len == 0 and not paths.overridden(fd):
    # Not opened through a hook (inherited across exec, or opened before the
    # shim initialised): ask the kernel which directory the fd names, as
    # `recoverNamedFdRead` does for reads. A deleted directory, or anything
    # that is not an absolute path, cannot be attributed: loss.
    path = kernelPathForFd(fd)
    if path.len > 0:
      updateFdPath(fd, cstring(path))
  if path.len == 0:
    return false
  var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
  record.path = path
  record.result = 1
  record.detail = "getdents64"
  emitRecord(record)
  true

proc rawSyscallFailed(callResult: clong): bool {.inline, raises: [].} =
  ## A raw syscall's -errno return (-4095 .. -1), as opposed to a value such
  ## as an mmap address that merely has the top bit set.
  callResult < 0 and callResult >= -4095

proc recordRenameat2Mutation(oldDirfd: cint; oldPath: cstring;
                             newDirfd: cint; newPath: cstring;
                             flags: uint32) {.raises: [].}

proc classifyRawPathMutation(number, a1, a2, a3, callResult: clong;
                             inlineTrap: cint): bool {.raises: [].} =
  ## The path-mutation syscalls reached through `syscall(2)` or an inline
  ## `syscall` instruction rather than the libc symbols, recorded exactly as
  ## the libc interpositions record them (`repro_linux_observe_mutation`).
  ## `creat` is `open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)` and is
  ## recorded as that open. For an inline trap the path arguments are the
  ## strings captured when it trapped (`classifyTrappedInlineEvent`).
  if resultLooksFaulted(callResult):
    return false
  if rawSyscallFailed(callResult):
    # It changed nothing; see the path-mutation block above.
    return true
  case number
  of LinuxSysCreat:
    recordOpen(cstringArg(a1), OCreat or OWrOnly or OTrunc, intArg(a2),
      cint(callResult), trackFd = inlineTrap == 0)
  of LinuxSysUnlink:
    recordPathMutation(LinuxAtFdcwd, cstringArg(a1), "unlink")
  of LinuxSysUnlinkat:
    recordPathMutation(intArg(a1), cstringArg(a2),
      unlinkatDetail(intArg(a1), intArg(a3)))
  of LinuxSysRmdir:
    recordPathMutation(LinuxAtFdcwd, cstringArg(a1), "rmdir")
  of LinuxSysMkdir:
    recordPathMutation(LinuxAtFdcwd, cstringArg(a1), "mkdir")
  of LinuxSysMkdirat:
    recordPathMutation(intArg(a1), cstringArg(a2),
      "mkdirat dirfd=" & $intArg(a1))
  of LinuxSysSymlink:
    recordPathMutation(LinuxAtFdcwd, cstringArg(a2),
      "symlink target=" & $cstringArg(a1))
  of LinuxSysSymlinkat:
    recordPathMutation(intArg(a2), cstringArg(a3),
      "symlinkat dirfd=" & $intArg(a2) & " target=" & $cstringArg(a1))
  of LinuxSysTruncate:
    recordPathTruncate(cstringArg(a1), int64(a2), "truncate")
  else:
    return false
  true

proc isRawChildCreation(number: clong): bool {.inline, raises: [].} =
  ## fork, vfork, clone and clone3: the calls that make a child process or
  ## thread. An architecture without one has a negative sentinel for it,
  ## which no call number equals.
  number == LinuxSysFork or number == LinuxSysVfork or
    number == LinuxSysClone or number == LinuxSysClone3

proc rawChildCreationName(number: clong): string {.raises: [].} =
  if number == LinuxSysFork: "fork"
  elif number == LinuxSysVfork: "vfork"
  elif number == LinuxSysClone3: "clone3"
  else: "clone"

proc classifyRawChildCreation(number, callResult: clong;
                              childClass: RawChildClass;
                              inlineTrap: cint): bool {.raises: [].} =
  ## A fork, vfork, clone or clone3 reached through syscall(2) or a trapped
  ## inline `syscall`, recorded as the libc hooks record the child-process
  ## relationship (`repro_hook_fork`, `repro_hook_posix_spawn`). Until this
  ## existed each was the event-loss `... unsupported nr=<n>`, which graded
  ## a capture incomplete although the shim does the child's bookkeeping.
  ## `childClass` is the class of child the call made, decided at the call
  ## and never read from program memory here (the C half's "THE CLASS OF
  ## CHILD"): an inline trap is classified after the fact, when a clone3's
  ## argument block may have been changed or freed.
  ##
  ## The rules, and why each holds:
  ##  * A failed call (-errno, EFAULT included) made no child: nothing to
  ##    record, and nothing lost. The libc fork hook records nothing either.
  ##  * The child's own return (0) records nothing: the parent's record
  ##    covers the call. The child is accounted for by itself: a FORK child
  ##    runs the raw-fork child callback (`repro_linux_raw_fork_child`),
  ##    which writes its tree-ledger entry and, when the parent was
  ##    single-threaded, its process-start, as a libc fork child does; a
  ##    child of a multi-threaded parent skips bookkeeping and reports what
  ##    it skips. A vfork child's exec'd image records itself.
  ##  * The parent (a child pid) of a FORK child records the spawn, naming the
  ##    child: `mrProcessSpawn`, `childOsPid` = `result` = the child, as the
  ##    libc fork hook does. On the syscall(2) route this runs in the creator
  ##    before syscall(2) returns to the program, so it also writes the
  ##    child's tree-ledger entry there, as the fork hook does (the child
  ##    writes the same entry; the second write finds it there). An inline
  ##    trap is classified only when the process drains its events, which
  ##    may be after the child exited and its pid was reused, so it writes
  ##    no entry: the child's own entry, written before it runs program
  ##    code, is the one the guard reads, as before.
  ##  * A VFORK child (vfork, or CLONE_VM | CLONE_VFORK) is recorded the same
  ##    way, marked `vfork=1`: it runs in the parent's memory until it execs
  ##    or exits and records a process-start only if it execs, so the merge
  ##    expects none from it (`VforkSpawnToken` in io_mon/writer). On the
  ##    syscall(2) route the parent has resumed, so the child has exec'd or
  ##    exited, and its entry is written as for a FORK child.
  ##  * A CLONE_VM process records nothing more: its creator has written its
  ##    entry and reported the CLONE_VM-process loss before the call returned
  ##    (`repro_linux_vm_process_parent`, the C half's "A CLONE_VM PROCESS IS
  ##    EVENT-LOSS"), and it shares the creator's memory, so the creator must
  ##    touch no more shared state than that.
  ##  * A THREAD (CLONE_THREAD) created outside pthread_create stays a loss.
  ##    It runs either on its creator's thread-local storage (without
  ##    CLONE_SETTLS), so the shim's per-thread state (the fragment slot and
  ##    its batch, the mute depth, the cached thread id) is shared by two
  ##    running threads, or on a thread pointer the program set up itself,
  ##    where the C library allocated no thread-local storage for the shim.
  ##    Either way its records may be dropped, corrupt the creator's, or
  ##    carry the creator's identity. A VFORK child with CLONE_SETTLS (a
  ##    sandbox helper on a minimal TLS block) is the second case, so it is
  ##    the same loss, not a `vfork=1` spawn: a hook it runs before it execs
  ##    cannot record soundly, and the merge would expect nothing from it.
  ##  * A class that could not be read: a loss, as an unclassified call.
  if callResult <= 0:
    # 0: the child; < 0: the kernel made no child.
    return true
  let route = if inlineTrap != 0: "inline" else: "syscall"
  case childClass
  of rccFork, rccVfork:
    let child = int(callResult)
    if inlineTrap == 0:
      markChildInTreeLedger(child)
    var record = baseRecord(mrProcessSpawn, moExecute)
    record.childOsPid = uint64(child)
    record.result = int64(child)
    record.detail = rawChildCreationName(number) & " route=" & route
    if childClass == rccVfork:
      record.detail.add " " & VforkSpawnToken & "=1"
    emitRecord(record)
    true
  of rccVmProcess:
    true
  of rccForeignTls:
    emitEventLoss(rawSyscallSourceName(inlineTrap) & " nr=" & $number &
      " created a task sharing its memory outside pthread_create " &
      "(CLONE_THREAD, or CLONE_VFORK with CLONE_SETTLS): it runs on " &
      "thread-local state the shim did not set up for it, so its evidence " &
      "may be missing or carry its creator's identity", int64(number))
    true
  of rccUnknown:
    false

proc classifyRawFileSyscall(number, a1, a2, a3, a4, a5, a6, callResult: clong;
                            inlineTrap: cint;
                            fdPaths = RawFdPaths()): bool {.raises: [].} =
  ## Classify one raw syscall. `inlineTrap` != 0: a trapped inline syscall,
  ## classified after the fact from what was captured when it trapped (see
  ## `classifyTrappedInlineEvent`), so its pathname arguments are already
  ## absolute and `fdPaths` says what its descriptors named. Such an event
  ## must not touch the live descriptor table: it describes descriptors as
  ## they were, and the numbers may name other files by now.
  let trackFd = inlineTrap == 0
  case number
  of LinuxSysOpen:
    # A failed open is a probe (a missing path is a negative dependency), and
    # it is recorded as the libc `open` hook records one: result -1. Only a
    # bad pathname pointer (EFAULT) names nothing to record.
    if resultLooksFaulted(callResult):
      return true
    if callResult < 0:
      recordOpen(cstringArg(a1), intArg(a2), intArg(a3), -1, trackFd = false)
      return true
    recordOpen(cstringArg(a1), intArg(a2), intArg(a3), cint(callResult),
      trackFd = trackFd)
    true
  of LinuxSysOpenat:
    if resultLooksFaulted(callResult):
      return true
    if callResult < 0:
      recordOpen(cstringArg(a2), intArg(a3), intArg(a4), -1, intArg(a1),
        trackFd = false)
      return true
    recordOpen(cstringArg(a2), intArg(a3), intArg(a4), cint(callResult),
      intArg(a1), trackFd)
    true
  of LinuxSysOpenat2:
    var flags, mode: cint
    if not openHowFlags(a3, callResult, flags, mode):
      return false
    recordOpen(cstringArg(a2), flags, mode, cint(callResult), intArg(a1),
      trackFd)
    true
  of LinuxSysRead:
    recordRawRead(intArg(a1), callResult, fdPaths)
  of LinuxSysWrite, LinuxSysPwrite64, LinuxSysWritev, LinuxSysPwritev:
    recordRawFdWrite(intArg(a1), callResult, fdPaths)
  of LinuxSysSendfile:
    recordRawFileCopy(intArg(a2), intArg(a1), callResult, fdPaths)
  of LinuxSysCopyFileRange:
    recordRawFileCopy(intArg(a1), intArg(a3), callResult, fdPaths)
  of LinuxSysSplice:
    recordRawSplice(intArg(a1), intArg(a3), callResult, fdPaths)
  of LinuxSysClose:
    if callResult >= 0 and trackFd:
      removeFdPath(intArg(a1))
    true
  of LinuxSysStat, LinuxSysLstat, LinuxSysAccess, LinuxSysReadlink,
      LinuxSysStat64, LinuxSysLstat64:
    # armhf has no native stat/lstat; a raw `syscall(SYS_stat64|SYS_lstat64,
    # path, buf)` probes the path exactly as stat/lstat does elsewhere.
    if resultLooksFaulted(callResult):
      return false
    emitProbe(cstringArg(a1), probeResultFromRaw(callResult))
    true
  of LinuxSysNewfstatat, LinuxSysFaccessat, LinuxSysReadlinkat, LinuxSysStatx,
      LinuxSysFstatat64:
    # A relative pathname is resolved against the directory fd (a1), as the
    # libc probe hooks resolve it, not against the working directory.
    if resultLooksFaulted(callResult):
      return false
    emitProbe(cstringArg(a2), probeResultFromRaw(callResult), intArg(a1))
    true
  of LinuxSysRenameat2:
    if resultLooksFaulted(callResult):
      return false
    if callResult == 0:
      recordRenameat2Mutation(intArg(a1), cstringArg(a2), intArg(a3),
        cstringArg(a4), cast[uint32](intArg(a5)))
    # An ordinary kernel failure changed no path. EFAULT remains a loss,
    # matching the conservative policy for other raw path-mutation calls.
    true
  of LinuxSysCreat, LinuxSysUnlink, LinuxSysUnlinkat, LinuxSysRmdir,
      LinuxSysMkdir, LinuxSysMkdirat, LinuxSysSymlink, LinuxSysSymlinkat,
      LinuxSysTruncate:
    classifyRawPathMutation(number, a1, a2, a3, callResult, inlineTrap)
  of LinuxSysGettid:
    # SYS_gettid (nr=186) returns the calling thread's tid: no I/O side
    # effects, no filesystem interaction, no observation to record. Classify
    # as supported so callers like meson's Python runtime (which invokes
    # `syscall(SYS_gettid)` per-thread) do not trip `unsupported nr=186`
    # event-loss. That was measured as the residual
    # `libc raw syscall unsupported nr=186` class on mesonbin-setup.
    true
  of LinuxSysGetrandom:
    # `getrandom(2)` reached through libc's raw `syscall()` rather than
    # through the `getrandom()` symbol. Nim's own `std/sysrand` does exactly
    # this (`syscall(SYS_getrandom, …)`), so every Nim binary that touches
    # `std/tempfiles` — including reprobuild's own monitored helper edges —
    # tripped `libc raw syscall unsupported nr=318`. Unknown loss details
    # classify as Level 2 (unknown scope) in the consumer, which sets
    # `disableCacheHits` and skips the action-cache publish: the edge could
    # never hit cache on this or any later build.
    #
    # This is a CLASSIFICATION gap, not a monitoring gap. The same call is
    # already observed on both other paths into it — `repro_hook_getrandom`
    # (the libc symbol) and `repro_vdso_getrandom` (the vDSO entry) — and
    # both record it as `mrNonDeterministic`. Do the same here so all three
    # entry points produce identical evidence.
    #
    # `mrNonDeterministic` is deliberately NOT a completeness downgrade
    # (`io_mon/types.nim`, record 16): io-mon OBSERVED the entropy read, so
    # nothing is missing; whether entropy invalidates a result is a caller
    # policy decision made on the record, not a loss.
    if callResult >= 0:
      recordNonDeterministic("getrandom")
    true
  of LinuxSysMmap, LinuxSysMmap2:
    # armhf has no SYS_mmap, only SYS_mmap2 (offset in pages); its `prot`
    # argument is a3, the same position as mmap, so the PROT_EXEC rule is
    # identical. `syscall(SYS_mmap|SYS_mprotect|SYS_munmap, ...)`: allocators issue the
    # memory syscalls directly — Chromium's PartitionAlloc calls
    # `syscall(SYS_mprotect)` under its lock — and these were all
    # `unsupported` event-loss, so every such host was permanently
    # mcIncomplete. What makes them matter is EXECUTABLE memory: the inline
    # raw-syscall scanner only trusts executable anonymous memory created
    # through the preload mmap lifecycle (the libc-symbol hooks), and a raw
    # syscall stays outside that lifecycle by design (the fail-closed cases in
    # `tests/linux/test_io_mon_linux_stdio_ipc`). So:
    #   * a mapping or protection change that does not grant PROT_EXEC reads
    #     no file and creates no code: supported, recorded as nothing, and the
    #     mapping stays UNTRACKED — if it is made executable later, the
    #     mprotect hook finds it untracked and fails closed exactly as before;
    #   * one that grants PROT_EXEC stays `unsupported` (fail closed);
    #   * munmap removes the range from the lifecycle table — the same update
    #     the munmap hook makes. Dropping ownership can only make a later
    #     check fail closed, so this is sound even on the inline-trap path,
    #     whose events are classified after the fact.
    # A file mapping without PROT_EXEC adds nothing the libc mmap hook would
    # record either: the descriptor's open was observed. A shared mapping of
    # an io_uring ring was flagged as a loss before the call.
    reportIoUring()
    not protIncludesExec(intArg(a3))
  of LinuxSysMprotect, LinuxSysPkeyMprotect:
    # pkey_mprotect is mprotect plus a protection key (V8/PartitionAlloc use
    # it for W^X): the same rule applies to its prot argument.
    not protIncludesExec(intArg(a3))
  of LinuxSysMunmap:
    observeMunmapResult(cast[pointer](a1), cast[csize_t](a2),
      (if rawSyscallFailed(callResult): -1.cint else: 0.cint))
    true
  of LinuxSysFstat64:
    # `fstat64(fd, buf)` queries an already-open descriptor. The file was
    # observed when it was opened (and its identity recorded then); fstat
    # introduces no new path dependency and reads no external input, so it is
    # classified as supported with nothing to record. armhf-only: the native
    # stat/lstat tables elsewhere have no plain fstat case either.
    true
  of LinuxSysGetpid, LinuxSysCapget, LinuxSysPkeyAlloc, LinuxSysPkeyFree:
    # Pure queries of the calling process's own state (its pid; its
    # capability sets) or management of its own protection-key slots. None
    # reads the filesystem or any external input, so there is no dependency
    # to record and nothing to lose. Node 24 calls capget at startup and
    # Chromium calls getpid/pkey_* through syscall(2); each used to make the
    # whole run mcIncomplete.
    true
  of LinuxSysRtSigaction, LinuxSysRtSigprocmask:
    # Change or query the calling process's signal dispositions or the
    # calling thread's signal mask. Chromium's process launcher resets every
    # handler this way in the child between fork and exec. Neither reads the
    # filesystem or any external input, so there is no dependency to record
    # and nothing to lose.
    true
  of LinuxSysCapset:
    # Changes the calling thread's capability sets (Chromium drops
    # capabilities at startup). It reads nothing; it can only change what
    # LATER calls are allowed to do, and those calls are observed through
    # their own hooks, failures included (a denied open is recorded as a
    # probe). So there is no dependency here either.
    true
  of LinuxSysEventfd2, LinuxSysMemfdCreate:
    # Create anonymous kernel objects — an event counter, or an anonymous
    # file that has no name in any filesystem. Neither depends on filesystem
    # state. The creation is recorded as an in-tree `localfd role=create`
    # as pipe/socketpair are, so a descendant that reads the fd it
    # inherited pairs with it instead of reporting an out-of-tree channel.
    # An executable mapping of a memfd is covered where mappings are.
    #
    # Not for an INLINE trap: those events are classified only at shutdown
    # (`drainInlineRawSyscallEvents`), when the descriptor number may name a
    # different object — possibly one received from outside the tree — and an
    # extra create would pair it. A missing create can only leave a later
    # read unpaired (a conservative re-run), so skipping is the safe side.
    if inlineTrap == 0 and callResult >= 0 and
        not rawSyscallFailed(callResult):
      recordLocalFdCreate(cint(callResult))
    true
  of LinuxSysGetdents64:
    # Directory enumeration through the raw syscall (Chromium's file
    # enumerator issues it directly). Recorded exactly as the libc readdir
    # hook records it: a directory-enumerate of the directory the fd names
    # (from the shim's fd table, else the kernel's /proc/self/fd link). An fd
    # that names no attributable directory stays a loss (fail closed).
    # An INLINE trap is classified after the fact, when the fd may have been
    # closed and reused for another directory, so it is attributed to the
    # directory captured when it trapped (`fdPaths`), never to the live
    # table; without that capture an enumeration that returned entries stays
    # a loss.
    if inlineTrap != 0 and callResult > 0 and not fdPaths.overridden(intArg(a1)):
      return false
    recordRawGetdents(intArg(a1), callResult, fdPaths)
  of LinuxSysFutex:
    # SYS_futex only coordinates threads through caller-owned memory. It does
    # not access filesystem state or introduce an external input, so treating
    # it as unknown event loss makes ordinary threaded tools permanently
    # non-cacheable without protecting any dependency channel.
    true
  of LinuxSysLandlockCreateRuleset, LinuxSysLandlockAddRule,
      LinuxSysLandlockRestrictSelf:
    # Landlock only narrows the caller's future filesystem access. Creating a
    # ruleset observes kernel capability state, adding a rule refers to an fd
    # whose open was already monitored, and restricting the current thread has
    # no filesystem read of its own. Subsequent allowed filesystem operations
    # still pass through the regular hooks; denied operations are captured as
    # probes. XZ uses these raw syscalls to install its optional sandbox.
    true
  of LinuxSysIoUringSetup, LinuxSysIoUringEnter, LinuxSysIoUringRegister:
    # Decided before the call (linux_preload_runtime.nim, "IO_URING RINGS
    # ARE REFUSED, OR A LOSS"): a setup the host did not allow was answered
    # ENOSYS without reaching the kernel, and an enter that submits is a
    # loss. Registering files, buffers or the ring's descriptor reads
    # nothing itself, and whatever uses them is submitted through an enter
    # or a mapped ring, which are losses.
    reportIoUring()
    true
  else:
    false

proc reproLinuxPrearmRawCount(): culong
  {.importc: "repro_linux_prearm_raw_count", cdecl, raises: [].}
proc reproLinuxPrearmRawAt(index: culong; number, args, callResult: ptr clong;
                           path: ptr cstring; pathArg, dirfdArg, fd: ptr cint;
                           fdPath: ptr cstring; closed: ptr cint): cint
  {.importc: "repro_linux_prearm_raw_at", cdecl, raises: [].}
proc reproLinuxFdStillNames(fd: cint; expected: cstring): cint
  {.importc: "repro_linux_fd_still_names", cdecl, raises: [].}

var prearmRawReplayed: culong
  ## Kept pre-arming calls already classified (`replayPrearmRawCalls`).

proc replayPrearmRawCalls() {.raises: [].} =
  ## Classify the syscall(2) calls kept before the hooks were armed (the C
  ## note "CALLS BEFORE ARMING") exactly as the armed calls are, from what
  ## was captured when each ran: its absolute path in place of the path
  ## argument (AT_FDCWD in place of its directory), and what a descriptor it
  ## read named. Each record carries ` prearm=1`. A kept open whose
  ## descriptor is still open, and still names the file it opened, is
  ## entered in the descriptor table under the recorded path, so a read
  ## after arming is attributed to it.
  let count = reproLinuxPrearmRawCount()
  while prearmRawReplayed < count:
    let index = prearmRawReplayed
    inc prearmRawReplayed
    var number, callResult: clong
    var args: array[6, clong]
    var path, fdPath: cstring
    var pathArg, dirfdArg, fd, closed: cint
    if reproLinuxPrearmRawAt(index, addr number, addr args[0],
        addr callResult, addr path, addr pathArg, addr dirfdArg, addr fd,
        addr fdPath, addr closed) == 0:
      reproLinuxNoteUnarmedCall()
      continue
    if number == PrearmConnectNumber:
      gPrearmReplay = true
      emitIpcConnect(cint(args[0]), cint(args[3]), $path,
        uint64(max(args[1], 0)), args[2])
      recordExternalContent("localfd", "create", localFdChannelKey(
        cint(args[0]), uint64(args[4]), uint64(args[5]), fkSocket),
        cint(args[0]))
      gPrearmReplay = false
      continue
    var a = args
    if path != nil and pathArg >= 0 and pathArg < 6:
      a[pathArg] = cast[clong](path)
      if dirfdArg >= 0 and dirfdArg < 6:
        a[dirfdArg] = clong(LinuxAtFdcwd)
    let opens = number == LinuxSysOpen or number == LinuxSysOpenat
    var fdPaths: RawFdPaths
    if fdPath != nil and not opens:
      fdPaths = RawFdPaths(known0: true, fd0: fd, path0: $fdPath)
    gPrearmReplay = true
    let classified = classifyRawFileSyscall(number, a[0], a[1], a[2], a[3],
      a[4], a[5], callResult, PrearmReplaySource, fdPaths)
    gPrearmReplay = false
    if not classified:
      emitEventLoss(rawSyscallSourceName(PrearmReplaySource) &
        " unsupported nr=" & $number, int64(number))
    if opens and callResult >= 0 and closed == 0 and path != nil and
        fdPath != nil and reproLinuxFdStillNames(cint(callResult), fdPath) != 0:
      let resolved = pathForAt(LinuxAtFdcwd, path)
      if resolved.len > 0:
        updateFdPath(cint(callResult), cstring(resolved))

proc recordRawSyscallClassification(number, a1, a2, a3, a4, a5, a6,
                                    callResult: clong; inlineTrap: cint)
    {.raises: [].} =
  if isRawChildCreation(number) and inlineTrap == 0:
    # Through syscall(2), classified in the creator right after the call:
    # the class captured before it (see `classifyRawChildCreation`). A
    # trapped call's class comes with its event (`classifyTrappedInlineEvent`).
    if classifyRawChildCreation(number, callResult,
        (if callResult > 0: rawSyscallChildClass(number, a1, a2)
         else: rccUnknown), inlineTrap):
      return
  elif classifyRawFileSyscall(number, a1, a2, a3, a4, a5, a6, callResult,
                              inlineTrap):
    return
  emitEventLoss(rawSyscallSourceName(inlineTrap) &
    " unsupported nr=" & $number, int64(number))

proc classifyTrappedInlineEvent(index: int; number: clong;
                                args: array[6, clong]; callResult: clong;
                                source: cint) {.raises: [].} =
  ## Classify trapped event `index` from what `ct_raw_capture_event` captured
  ## when it trapped, never from its raw arguments: by now a pathname pointer
  ## may name freed, reused or unmapped memory, the working directory may have
  ## changed, and a descriptor number may name another file. Each pathname is
  ## made absolute against the directory captured with it and passed in place
  ## of the pointer (with AT_FDCWD in place of the directory fd); a symlink
  ## target and openat2's open_how are passed the same way; what each
  ## descriptor named is passed as `RawFdPaths`. A capture the event needed
  ## but could not get is event-loss.
  var a = args
  if isRawChildCreation(number):
    # The class of child was captured when it trapped; its clone3 argument
    # block is not read again here (see `classifyRawChildCreation`).
    if not classifyRawChildCreation(number, callResult,
        rawSyscallEventChildClass(index), source):
      emitEventLoss(rawSyscallSourceName(source) & " unsupported nr=" &
        $number, int64(number))
    return
  case rawSyscallEventCaptureState(index)
  of rcsFailed:
    emitEventLoss(rawSyscallSourceName(source) & " nr=" & $number &
      " arguments not captured when it trapped", int64(number))
    return
  of rcsNone:
    recordRawSyscallClassification(number, a[0], a[1], a[2], a[3], a[4], a[5],
      callResult, source)
    return
  of rcsCaptured:
    discard
  let raw = rawSyscallEventCapture(index, rcsPath)
  let base = rawSyscallEventCapture(index, rcsBase)
  let target = rawSyscallEventCapture(index, rcsTarget)
  # The base is what `ct_raw_capture_fd` read when the call trapped: getcwd
  # or the kernel's `/proc/self/fd` name, an absolute spelling with no
  # symlink in it, so `anchoredRelativePath` may pop a leading `..` off it.
  # It keeps a `..` that follows a component of the caller's path, which
  # `os./` folded (`link/../x` recorded as `<base>/x`), exactly as
  # `pathForAt` does for an interposed call.
  let absolute =
    if raw.ok and base.ok and raw.text.len > 0 and not raw.text.isAbsolute:
      anchoredRelativePath(base.text, raw.text)
    else:
      raw.text
  var how: LinuxOpenHow
  var fdPaths: RawFdPaths
  let fd0 = rawSyscallEventCapture(index, rcsFd0)
  let fd1 = rawSyscallEventCapture(index, rcsFd1)
  template pathArg(): clong = cast[clong](cstring(absolute))
  template targetArg(): clong = cast[clong](cstring(target.text))
  template overrideFds(first, second: clong) =
    fdPaths.known0 = fd0.ok
    fdPaths.fd0 = cint(first)
    fdPaths.path0 = fd0.text
    fdPaths.known1 = fd1.ok
    fdPaths.fd1 = cint(second)
    fdPaths.path1 = fd1.text
  case number
  of LinuxSysOpen, LinuxSysCreat, LinuxSysUnlink, LinuxSysRmdir, LinuxSysMkdir,
      LinuxSysStat, LinuxSysLstat, LinuxSysAccess, LinuxSysReadlink,
      LinuxSysStat64, LinuxSysLstat64,
      LinuxSysTruncate:
    a[0] = pathArg()
  of LinuxSysOpenat, LinuxSysUnlinkat, LinuxSysMkdirat, LinuxSysNewfstatat,
      LinuxSysFaccessat, LinuxSysReadlinkat, LinuxSysStatx, LinuxSysFstatat64:
    a[0] = clong(LinuxAtFdcwd)
    a[1] = pathArg()
  of LinuxSysRenameat2:
    let rawNew = rawSyscallEventCapture(index, rcsNewPath)
    let baseNew = rawSyscallEventCapture(index, rcsNewBase)
    let absoluteNew =
      if rawNew.ok and baseNew.ok and rawNew.text.len > 0 and
          not rawNew.text.isAbsolute:
        anchoredRelativePath(baseNew.text, rawNew.text)
      else:
        rawNew.text
    # The classifier runs below while both owned strings are alive. Neither
    # pathname nor either directory fd may be consulted again at drain time.
    if classifyRawFileSyscall(number, clong(LinuxAtFdcwd), pathArg(),
        clong(LinuxAtFdcwd), cast[clong](cstring(absoluteNew)), a[4], a[5],
        callResult, source):
      return
    emitEventLoss(rawSyscallSourceName(source) & " unsupported nr=" & $number,
      int64(number))
    return
  of LinuxSysOpenat2:
    a[0] = clong(LinuxAtFdcwd)
    a[1] = pathArg()
    let captured = rawSyscallEventOpenHow(index)
    if captured.ok:
      how.flags = captured.flags
      how.mode = captured.mode
      a[2] = cast[clong](addr how)
    else:
      a[2] = 0
  of LinuxSysSymlink:
    a[0] = targetArg()
    a[1] = pathArg()
  of LinuxSysSymlinkat:
    a[0] = targetArg()
    a[1] = clong(LinuxAtFdcwd)
    a[2] = pathArg()
  of LinuxSysRead, LinuxSysGetdents64, LinuxSysWrite, LinuxSysPwrite64,
      LinuxSysWritev, LinuxSysPwritev:
    overrideFds(a[0], -1)
  of LinuxSysSendfile:
    overrideFds(a[1], a[0])   # sendfile(out_fd, in_fd, ...)
  of LinuxSysCopyFileRange, LinuxSysSplice:
    overrideFds(a[0], a[2])
  else:
    discard
  if classifyRawFileSyscall(number, a[0], a[1], a[2], a[3], a[4], a[5],
                            callResult, source, fdPaths):
    return
  emitEventLoss(rawSyscallSourceName(source) & " unsupported nr=" & $number,
    int64(number))

proc drainInlineRawSyscallEvents() {.raises: [].} =
  ## Classify every trapped inline syscall of THIS process not classified
  ## yet. Runs at process exit, before an exec, and before an exit or exec
  ## that would go around both (`ct_linux_drain_inline_events_before_image_end`).
  ## Events are taken one at a time (`rawSyscallEventClaim`), so two threads
  ## draining at once classify each event once; an event another process
  ## trapped (the copy a fork child inherits, or a vfork child's in the
  ## shared buffer) is left to that process.
  if shouldBypass():
    return
  # Counted as in flight from before the first claim until the last record:
  # a claimed event no longer shows as pending, so a concurrent drain must not
  # withdraw the armed loss while this one has not emitted its record yet.
  ctInlineClassifyBegin()
  let wasDraining = inDeferredDrain
  inDeferredDrain = true
  defer: inDeferredDrain = wasDraining
  if rawSyscallEventOverflowed():
    emitEventLoss("inline raw syscall event buffer overflow")
  let pid = rawCurrentPid()
  let count = rawSyscallEventCount()
  for i in 0 ..< count:
    case rawSyscallEventClaim(i, pid)
    of 1:
      when defined(ioMonInlineWindowTest):
        # Test-only: widen the window between the claim and the record.
        discard c_window_test_usleep(windowTestClaimMicros())
      let event = rawSyscallEventAt(i)
      if not event.ok:
        emitEventLoss("inline raw syscall event read failed index=" & $i)
        continue
      classifyTrappedInlineEvent(i, event.number,
        [event.a1, event.a2, event.a3, event.a4, event.a5, event.a6],
        event.result, event.source)
      let reaped = rawSyscallEventReaped(i)
      if isDescendantFaultSignal(reaped.signal):
        emitEventLoss(faultDeathDetail(reaped.pid, reaped.signal))
      elif reaped.signal < 0:
        emitEventLoss(unreadReapDetail(reaped.pid))
    of -1:
      # Another thread of this process is still writing it; whatever drain
      # this is, nothing later is guaranteed to see it.
      emitEventLoss("inline raw syscall event still being written index=" & $i)
    else:
      discard
  ctInlineClassifyEnd()
  # Everything this process trapped is classified (or reported): withdraw the
  # loss armed at its first trap. The runtime re-checks under its own protocol
  # and keeps the loss when a call or another drain is still in flight, or an
  # event is queued.
  ctRetractInlineLossIfDrained()

proc repro_linux_drain_inline_events() {.cdecl, raises: [].} =
  ## Registered with the runtime as the drain the exit/exec trap paths run.
  ensureInitializedPreservingErrno()
  drainInlineRawSyscallEvents()

proc repro_linux_record_uninjectable_exec(entry, detail: cstring): cint
    {.cdecl, raises: [].} =
  ## Registered with the runtime as the recorder for a raw execve/execveat
  ## (syscall(2) or an inline `syscall` instruction, which reach no exec
  ## hook) into an image this shim cannot enter. Runs inside a hook bracket,
  ## possibly in the inline-syscall trap handler, as the drain above does.
  ## Returns 0 when it cannot record (muted, or a fork child skipping
  ## bookkeeping), and the runtime writes the unnamed pre-encoded frame.
  if shouldBypass():
    return 0
  ensureInitializedPreservingErrno()
  emitEventLoss("uninjectable image: " & $entry & ": " & $detail)
  1

proc repro_hook_stat*(ctx: var StatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  emitProbe(ctx.path, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_lstat*(ctx: var StatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  emitProbe(ctx.path, ctx.result)
  c_set_errno(savedErrno)

proc c_dirfd(dirp: pointer): cint
  {.importc: "dirfd", header: "<dirent.h>", raises: [].}
  ## dirfd(3): the descriptor a DIR* reads. A field access in glibc and musl
  ## with no syscall; for an open DIR* it leaves errno alone (glibc sets
  ## EINVAL only for a DIR* whose fd is -1). Not interposed by the shim.

proc repro_hook_opendir*(ctx: var OpendirContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result != nil:
    # The stored path is what `repro_hook_readdir` records as the enumerated
    # directory, so it must be anchored NOW, on the cwd the process has at
    # the time of the call, exactly as `recordOpen` anchors a relative open.
    # Storing the caller's spelling left `chdir("repo");
    # opendir(".git/objects/pack")` (what `git -C repo` does) recorded as a
    # relative path, which a consumer can only resolve against the action's
    # cwd: a directory the process never looked at (regression test
    # `tests/linux/test_io_mon_linux_relative_directory_enumeration_anchor`).
    # `pathForAt` keeps the spelling relative when getcwd cannot
    # name the cwd; the kernel's name for the DIR*'s descriptor is the
    # fallback then, and only a directory nothing can name stays as spelled.
    var anchored = pathForAt(LinuxAtFdcwd, ctx.path)
    if anchored.len > 0 and not anchored.isAbsolute:
      let named = kernelPathForFd(c_dirfd(ctx.result))
      if named.len > 0:
        anchored = named
    updateDirPath(ctx.result, cstring(anchored))
  c_set_errno(savedErrno)

proc readdirDirPath(dirp: pointer): string {.raises: [].} =
  ## The directory a readdir on `dirp` enumerates.
  result = pathForDir(dirp)
  if result.len == 0 and dirp != nil:
    # A DIR* neither the opendir hook nor the fdopendir observer named (one
    # opened while the shim bypassed evidence, or over a descriptor nothing
    # can name at that point): name it by its descriptor now, and remember it
    # so later entries do not ask again. Without this the enumeration is
    # recorded with an empty path, which names no directory at all.
    result = kernelPathForFd(c_dirfd(dirp))
    if result.len > 0:
      updateDirPath(dirp, cstring(result))

proc emitReaddirRecord(dirPath: string) {.raises: [].} =
  var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
  record.path = dirPath
  record.result = 1
  record.detail = "readdir"
  emitRecord(record)

proc repro_hook_readdir*(ctx: var ReaddirContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  let dirPath = readdirDirPath(ctx.dirp)
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result != nil:
    emitReaddirRecord(dirPath)
  c_set_errno(savedErrno)

proc repro_hook_closedir*(ctx: var ClosedirContext) {.raises: [].} =
  if shouldBypass():
    callNext(ctx)
    return
  callNext(ctx)
  let savedErrno = c_get_errno()
  removeDirPath(ctx.dirp)
  c_set_errno(savedErrno)

proc modeLooksReadable(mode: cstring): bool =
  if mode == nil or mode[0] == '\0':
    return true
  if mode[0] == 'r':
    return true
  var i = 0
  while mode[i] != '\0':
    if mode[i] == '+':
      return true
    inc i
  result = false

proc modeLooksWritable(mode: cstring): bool =
  ## True when the stdio mode string grants WRITE access, i.e. the open is an
  ## OUTPUT-side event.
  ##
  ## `"w"`/`"w+"` create+truncate, `"a"`/`"a+"` create+append, and `"r+"` opens
  ## an existing file for update. `modeLooksReadable` is deliberately NOT the
  ## complement of this: `"w+"` and `"a+"` and `"r+"` are BOTH, and the two
  ## questions have to be asked separately or the answer to one silently
  ## overrides the other (see `recordFopen`).
  if mode == nil or mode[0] == '\0':
    return false
  if mode[0] in {'w', 'a'}:
    return true
  var i = 0
  while mode[i] != '\0':
    if mode[i] == '+':
      return true
    inc i
  result = false

proc recordFopen(path, mode: cstring; stream: pointer) {.raises: [].} =
  ## A SUCCESSFUL stdio open is recorded on EVERY access side the mode actually
  ## grants; a failed one as a failed open (see the last section).
  ##
  ## THE BUG THIS FIXES. The classification used to be a single either/or:
  ## `if modeLooksReadable(mode): moFileOpen else: moFileWrite`. `"w+"` is
  ## readable (it has a `+`), so a gcc-produced object file — which `as` opens
  ## through stdio as `"w+"` — took the `moFileOpen` arm and was recorded ONLY
  ## as an `mrFileOpen`, with the write-ness surviving nowhere but the free-text
  ## `detail=stdio:w+` string. So a file that was CREATED and TRUNCATED by the
  ## action produced no write-side record at all, while `mcapFileCreate` and
  ## `mcapFileTruncate` were both advertised Linux capabilities.
  ##
  ## The consumer consequence is the part that matters: reprobuild splits an
  ## action's INPUTS from its OUTPUTS by record kind. `mrFileOpen` is on the
  ## input side (see `oracle.nim:observedPaths`), and there was no `mrFileWrite`
  ## — so the compile's own product was classified as an input, or as neither,
  ## depending on how the consumer reads it. Free-text `detail` parsing is not a
  ## classification API and no consumer should have to do it.
  ##
  ## Both sides are now emitted when the mode grants both, because `"w+"`,
  ## `"a+"` and `"r+"` genuinely ARE both, and the set transport dedups them
  ## under distinct element keys.
  ##
  ## WHY `result` IS NO LONGER THE `FILE*`.
  ##
  ## These three records used to store `cast[int64](stream)`: the raw stdio
  ## handle, a per-process HEAP ADDRESS, in a field that is part of the
  ## dependency identity. Two consequences, one latent and one live:
  ##
  ##   * Latent. `mrFileOpen` is path-scoped, so the set encoder reduces its
  ##     `result` to success/failure and the address never reached the key —
  ##     laundered by luck, in an arm written for descriptor numbers. Path-scope
  ##     `mrFileWrite` (a plausible future milestone) with no such arm and the
  ##     address becomes the key outright.
  ##   * LIVE. `mrFileWrite` is process-scoped TODAY, so nothing normalised it
  ##     and the address travelled all the way into the depfile: every stdio
  ##     write record carried an ASLR-dependent value, so a depfile was not
  ##     reproducible across runs, and two `fopen(p, "w")` calls in one process
  ##     published two elements for one fact.
  ##
  ## A `FILE*` is not an observation. `updateStreamPath` already owns the
  ## stream→path mapping that the later `fwrite`/`fclose` hooks need, so nothing
  ## reads this field for a stdio record. It is now a plain success code.
  ##
  ## A FAILED `fopen` IS A FAILED OPEN. When `stream` is NULL nothing was opened,
  ## read or created, so the call is recorded as a failed `open`/`openat` of
  ## the same path is (`recordOpen` with `fd = -1`), except that `flags` stays
  ## 0, as it does for every stdio record, because the mode string is not an
  ## `O_*` value: ONE
  ## `mrFileOpen` with `result = -1`, observed as `moFileWrite` when the mode
  ## would have written and `moFileOpen` otherwise (the classification
  ## `observationForOpen` gives the equivalent `O_*` flags), and NO
  ## `mrFileWrite`, because no output exists. `-1` is the raw return of the
  ## failed `open` glibc made underneath, the same value `recordOpen` stores;
  ## the errno is not carried, as it is not for `open`.
  ##
  ## This used to be `result = 0` for success AND failure, so a compiler probing
  ## for an optional config file with `fopen(…, "rbe")` produced records that
  ## could not be told from successful opens, and the reads-only gate
  ## (`types.nim`, `recordIsFailedExistenceLookup`) had to keep every one of
  ## them as a read. With the failure negative, that gate drops it as an
  ## absence like any failed `open`. A SUCCESSFUL `fopen` still records 0 — a
  ## success code, never the descriptor — so a stream that landed on fd 0 is
  ## `result = 0` and is kept, as every non-negative open result is.
  let resolved = pathForAt(LinuxAtFdcwd, path)
  let detail = if mode != nil: "stdio:" & $mode else: ""
  if stream == nil:
    var record = baseRecord(mrFileOpen,
      if modeLooksWritable(mode): moFileWrite else: moFileOpen)
    record.result = -1
    record.path = resolved
    record.detail = detail
    emitRecord(record)
    return
  updateStreamPath(stream, cstring(resolved))
  if modeLooksReadable(mode):
    var record = baseRecord(mrFileOpen, moFileOpen)
    record.result = 0
    record.path = resolved
    record.detail = detail
    emitRecord(record)
  if modeLooksWritable(mode):
    var record = baseRecord(mrFileWrite, moFileWrite)
    record.result = 0
    record.path = resolved
    record.detail = detail
    emitRecord(record)
  if not modeLooksReadable(mode) and not modeLooksWritable(mode):
    # An unparseable / exotic mode string: record the open itself so the path is
    # never lost, and leave the access side unclaimed rather than guessed.
    var record = baseRecord(mrFileOpen, moFileOpen)
    record.result = 0
    record.path = resolved
    record.detail = detail
    emitRecord(record)

proc repro_hook_fopen*(ctx: var FopenContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFopen(ctx.path, ctx.mode, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_fopen64*(ctx: var FopenContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordFopen(ctx.path, ctx.mode, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_fread*(ctx: var FreadContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result > 0:
    var record = baseRecord(mrFileRead, moFileRead)
    record.path = pathForStream(ctx.stream)
    record.result = int64(ctx.result * ctx.size)
    emitRecord(record)
  c_set_errno(savedErrno)

proc repro_hook_fclose*(ctx: var FcloseContext) {.raises: [].} =
  if shouldBypass():
    callNext(ctx)
    return
  # `fclose` closes the stream's descriptor inside libc, where the `close` hook
  # never sees it. The descriptor's fd -> path entry must be dropped here, or the
  # next open that reuses the number inherits the OLD path and its raw
  # `write(2)`s are recorded against a file the process never wrote (the
  # libstdc++ ifstream-then-ofstream pattern). `fileno` must be read before the
  # stream is released.
  let fd = if ctx.stream == nil: -1.cint else: c_fileno(ctx.stream)
  callNext(ctx)
  let savedErrno = c_get_errno()
  removeStreamPath(ctx.stream)
  if fd >= 0:
    removeFdPath(fd)
  c_set_errno(savedErrno)

proc blessedConnectToken(path: string; peerUid: clong): string
    {.raises: [].} =
  ## The `blessed=` token for an AF_UNIX connect that dialled `path`, or ""
  ## when the variable is unset or names another endpoint. `blessed=1` only
  ## when every identity check holds, read in THIS process, so in its own
  ## user namespace: the dialled path is the endpoint byte for byte; it is a
  ## socket and not a symlink (`lstat`); it is owned by `getuid()`; and the
  ## connected peer's uid (`SO_PEERCRED`, read by the caller) is `getuid()`
  ## too. Any failed check, and a refused variable, is `blessed=refused`,
  ## which the writer grades as the loss it always was. An abstract-namespace
  ## address ("@name") never matches: a blessed endpoint is an absolute path.
  if gBlessedRefused:
    return " " & BlessedToken & "=refused"
  if gBlessedEndpoint.len == 0 or path != gBlessedEndpoint:
    return ""
  if gBlessedNotPinned:
    # This process named the endpoint, but no blessing it may honour.
    return " " & BlessedToken & "=refused"
  # Where a blessing outcome is reported, so is a refused busy depth: a
  # canonical `__STACKABLE_BUSY` exists but no client image defines it, so
  # nothing is elided by depth (`repro_busy_resolve`). No record and no
  # grade: the elision simply does not happen.
  let busyToken = if gBusyRefused: " busy=refused" else: ""
  let uid = getuid()
  var ok = false
  # The check's own lstat must not be recorded as the program's probe.
  withShimMuted:
    var st: Stat
    if lstat(cstring(path), st) == 0:
      ok = S_ISSOCK(st.st_mode) and st.st_uid == uid
  ok = ok and peerUid >= 0 and peerUid == clong(uid)
  # A blessed connect carries the pin its blessing was honoured under.
  " " & BlessedToken & "=" & (if ok: "1" & gBlessedPinStamp else: "refused") &
    busyToken

proc recordIpcConnect(fd: cint; address: pointer;
                      addrLen: uint32): bool {.raises: [].} =
  ## Records the connect and returns whether it did: false when the address
  ## names no family (AF_UNSPEC, which dissolves a datagram socket's peer, or
  ## an unreadable or short address), where no peer was judged.
  let family = c_sockaddr_family(address, addrLen)
  if family == 0:
    return false
  var peerPid: uint64 = 0
  var peerUid: clong = -1
  var endpoint = ""
  case family
  of 1: # AF_UNIX
    let pid = c_socket_peer_pid(fd)
    if pid > 0:
      peerPid = uint64(pid)
    peerUid = c_socket_peer_uid(fd)
    # The address the client DIALLED. On a socket-activated host every peer is
    # the activator (pid 1), so the pid cannot say which service was reached;
    # the endpoint can, and it is what a daemon trust declaration names
    # (a declared trusted daemon is identified by its socket address, not by a
    # pid). Carried in `path`, where the macOS
    # shim already records its endpoint.
    var buf: array[256, char]
    let n = c_sockaddr_un_path(address, addrLen, addr buf[0], cint(buf.len))
    if n > 0:
      endpoint = newString(n)
      copyMem(addr endpoint[0], addr buf[0], n)
  of 2, 10: # AF_INET / AF_INET6
    # The destination ("a.b.c.d:port" / "[v6]:port"), as the macOS and Windows
    # shims record it. The peer of an INET socket has no pid to name, so the
    # address is the only thing that says WHERE the client went: a consumer
    # that allows some destinations (a sandbox's declared egress) can tell
    # them from the rest, and the merge keys each out-of-tree peer on its own
    # destination instead of folding every INET peer into one loss.
    var buf: array[64, char]
    let n = c_sockaddr_inet_dest(address, addrLen, addr buf[0], cint(buf.len))
    if n > 0:
      endpoint = newString(n)
      copyMem(addr endpoint[0], addr buf[0], n)
  else:
    discard
  emitIpcConnect(fd, family, endpoint, peerPid, peerUid)
  true

proc emitIpcConnect(fd, family: cint; endpoint: string; peerPid: uint64;
                    peerUid: clong) {.raises: [].} =
  ## The record of one connection, from what `recordIpcConnect` or the call kept
  ## before arming learned of its peer.
  let familyName = case family
    of 1: "af_unix"
    of 2, 10: "af_inet"
    else: "af_other"
  var record = baseRecord(mrIpcConnect, moIpcConnect)
  record.childOsPid = peerPid
  record.result = int64(fd)
  record.path = endpoint
  record.detail = "connect " & familyName &
    (if peerPid == 0: " peer=unknown" else: " peer=" & $peerPid) &
    (if peerUid >= 0: " peeruid=" & $peerUid else: "")
  if family == 1:
    record.detail.add blessedConnectToken(endpoint, peerUid)
  emitRecord(record)

proc recordConnectAttempt(address: pointer; addrLen: uint32;
                          callResult: cint; err: cint) {.raises: [].} =
  ## A FAILED AF_INET/AF_INET6 connect: an attempt that reached no peer.
  ## Recorded as its own kind (`mrConnectAttempt`, see types.nim) so it never
  ## feeds the out-of-tree-peer downgrade an `mrIpcConnect` does. Any other
  ## family is skipped (a failed AF_UNIX probe is daemon-discovery noise).
  var buf: array[64, char]
  let n = c_sockaddr_inet_dest(address, addrLen, addr buf[0], cint(buf.len))
  if n <= 0:
    return
  var record = baseRecord(mrConnectAttempt, moConnectAttempt)
  record.path = newString(n)
  copyMem(addr record.path[0], addr buf[0], n)
  record.result = int64(callResult)
  record.detail = "connect-attempt af_inet errno=" & $err
  emitRecord(record)

proc repro_hook_connect*(ctx: var ConnectContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  # A connect that was made, or that may still complete (in flight, or
  # interrupted by a signal: `repro_linux_errno_is_connect_in_progress`), is a
  # connection; the merge treats an INET or unresolved peer as out of tree. A
  # failure the protocol returned reached nobody and is an attempt. Any other
  # failure (EFAULT, EINVAL, EBADF, ...) may mean the address was never
  # readable, so it is not touched (`io_mon/posix_connect`).
  if ctx.result == 0 or c_errno_is_connect_in_progress(savedErrno) != 0:
    let judged = recordIpcConnect(ctx.fd, ctx.address, ctx.addrLen)
    # The socket this process made and connected is now a local channel whose
    # remote peer the record above has just judged (an out-of-tree peer is a
    # loss of its own), so a later read of it through an inherited descriptor
    # number (bash `read <&4` after `exec 4<>/dev/tcp/…`) pairs with this
    # create instead of being graded an out-of-tree content channel. The create
    # is recorded HERE and not at `socket(2)`: a socket that was only bound
    # (UDP, a datagram AF_UNIX socket) has no judged peer, and a create at
    # `socket` would pair its reads and hide an out-of-tree sender. A connect
    # that named no family (`connect(AF_UNSPEC)` un-associates a UDP socket)
    # judged no peer, so it records no create either.
    if judged:
      recordLocalFdCreate(ctx.fd)
  elif connectFailureReadAddress(savedErrno):
    recordConnectAttempt(ctx.address, ctx.addrLen, ctx.result, savedErrno)
  c_set_errno(savedErrno)

proc repro_hook_pipe*(ctx: var PipeContext) {.raises: [].} =
  ## `pipe(2)`. Both fds are recorded as in-tree local-fd creates so a
  ## downstream in-tree consumer's inherited opaque read pairs and does not
  ## downgrade. Reads `ctx.fds` only after the real call reported success.
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordLocalFdPair(ctx.fds)
  c_set_errno(savedErrno)

proc repro_hook_pipe2*(ctx: var Pipe2Context) {.raises: [].} =
  ## `pipe2(2)`. Same as `pipe`; `O_CLOEXEC`/`O_NONBLOCK` in `ctx.flags`
  ## do not change the channel identity, so the flags are not consulted.
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordLocalFdPair(ctx.fds)
  c_set_errno(savedErrno)

proc repro_hook_socketpair*(ctx: var SocketpairContext) {.raises: [].} =
  ## `socketpair(2)`. The two ends have DISTINCT inodes, so both must be
  ## recorded for either end's inherited read to pair.
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordLocalFdPair(ctx.sv)
  c_set_errno(savedErrno)

proc repro_hook_sendfile*(ctx: var SendfileContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result > 0:
    recordFdRead(ctx.inFd, ctx.result)
    recordFdWrite(ctx.outFd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_copy_file_range*(ctx: var CopyFileRangeContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result > 0:
    recordFdRead(ctx.inFd, ctx.result)
    recordFdWrite(ctx.outFd, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_splice*(ctx: var SpliceContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result > 0:
    recordFdRead(ctx.fdIn, ctx.result)
    recordFdWrite(ctx.fdOut, ctx.result)
  c_set_errno(savedErrno)

proc recordPathRead(path, detail: string) {.raises: [].} =
  if path.len == 0:
    return
  var record = baseRecord(mrFileRead, moFileRead)
  record.path = path
  record.result = 0
  record.detail = detail
  emitRecord(record)

proc recordPathRead(path: cstring; detail: string) {.raises: [].} =
  if path == nil:
    return
  recordPathRead(pathForAt(LinuxAtFdcwd, path), detail)

proc recordPathWrite(path, detail: string) {.raises: [].} =
  if path.len == 0:
    return
  var record = baseRecord(mrFileWrite, moFileWrite)
  record.path = path
  record.result = 0
  record.detail = detail
  emitRecord(record)

proc recordPathWrite(path: cstring; detail: string) {.raises: [].} =
  if path == nil:
    return
  recordPathWrite(pathForAt(LinuxAtFdcwd, path), detail)

proc recordRenameat2Mutation(oldDirfd: cint; oldPath: cstring;
                             newDirfd: cint; newPath: cstring;
                             flags: uint32) {.raises: [].} =
  ## All renameat2 entry points share one evidence shape. An exchange mutates
  ## both names; treating its old path as an ordinary source misses an output.
  let oldName = pathForAt(oldDirfd, oldPath)
  let newName = pathForAt(newDirfd, newPath)
  let detail = "renameat2 olddirfd=" & $oldDirfd & " newdirfd=" & $newDirfd &
    " flags=" & $flags
  if (flags and LinuxRenameExchange) != 0'u32:
    recordPathWrite(oldName, detail & " exchange-left")
    recordPathWrite(newName, detail & " exchange-right")
  else:
    recordPathRead(oldName, detail & " source")
    recordPathWrite(newName, detail & " destination")

proc recordLinkMutation(resultCode: cint; oldPath, newPath: cstring;
                        detail: string) {.raises: [].} =
  if resultCode != 0:
    return
  recordPathRead(oldPath, detail & " source")
  recordPathWrite(newPath, detail & " alias")

proc recordRenameMutation(resultCode: cint; oldPath, newPath: cstring;
                          detail: string) {.raises: [].} =
  if resultCode != 0:
    return
  recordPathRead(oldPath, detail & " source")
  recordPathWrite(newPath, detail & " destination")

proc repro_hook_link*(ctx: var LinkContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordLinkMutation(ctx.result, ctx.oldPath, ctx.newPath, "link")
  c_set_errno(savedErrno)

proc repro_hook_linkat*(ctx: var LinkatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    let oldPath = pathForAt(ctx.oldDirfd, ctx.oldPath)
    let newPath = pathForAt(ctx.newDirfd, ctx.newPath)
    let detail = "linkat olddirfd=" & $ctx.oldDirfd & " newdirfd=" &
      $ctx.newDirfd & " flags=" & $ctx.flags
    recordPathRead(oldPath, detail & " source")
    recordPathWrite(newPath, detail & " alias")
  c_set_errno(savedErrno)

proc repro_hook_rename*(ctx: var RenameContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordRenameMutation(ctx.result, ctx.oldPath, ctx.newPath, "rename")
  c_set_errno(savedErrno)

proc repro_hook_renameat*(ctx: var RenameatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    let oldPath = pathForAt(ctx.oldDirfd, ctx.oldPath)
    let newPath = pathForAt(ctx.newDirfd, ctx.newPath)
    let detail = "renameat olddirfd=" & $ctx.oldDirfd & " newdirfd=" &
      $ctx.newDirfd
    recordPathRead(oldPath, detail & " source")
    recordPathWrite(newPath, detail & " destination")
  c_set_errno(savedErrno)

proc repro_hook_renameat2*(ctx: var RenameatContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordRenameat2Mutation(ctx.oldDirfd, ctx.oldPath, ctx.newDirfd,
      ctx.newPath, uint32(ctx.flags))
  c_set_errno(savedErrno)

proc repro_hook_dlopen*(ctx: var DlopenContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  enterLoaderCall()
  # Establish the exact pre-call link map. If an object was unloaded after the
  # preceding call, a reload now appears as a normal transition instead of an
  # unidentifiable load/unload window.
  cooperativeLibraryScan("pre-dlopen")
  inspectLibraryInitializerWindow()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result != nil:
    # LIBRARY-LOAD OBSERVATION — scan HERE, before the wrapper returns to the
    # caller. The object is mapped and the program has not yet been handed the
    # handle, so the dependency is published before the program can act on it
    # (the LF-7 publish-before-return discipline the read hooks follow), and the
    # object is still present so a later `dlclose` cannot make it unobservable.
    cooperativeLibraryScan("dlopen")
    inspectLibraryInitializerWindow()
    let status = scanInlineSyscallPatchesForNewMappings()
    recordLateInlineSyscallScanCoverage(status, "dlopen")
    inspectLibraryInitializerWindow(afterScan = true)
    reportImageExemptions()
    reportLibrarySitesPatchedLate("dlopen")
    if ctx.path != nil and ($ctx.path == "linux-vdso.so.1" or
        ($ctx.path).endsWith("/linux-vdso.so.1")):
      emitLinuxVdsoPatchFailures("dlopen")
  leaveLoaderCall()
  c_set_errno(savedErrno)

proc repro_hook_dlmopen*(ctx: var DlmopenContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  enterLoaderCall()
  cooperativeLibraryScan("pre-dlmopen")
  inspectLibraryInitializerWindow()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result != nil:
    cooperativeLibraryScan("dlmopen")
    inspectLibraryInitializerWindow()
    let status = scanInlineSyscallPatchesForNewMappings()
    recordLateInlineSyscallScanCoverage(status, "dlmopen")
    inspectLibraryInitializerWindow(afterScan = true)
    reportImageExemptions()
    reportLibrarySitesPatchedLate("dlmopen")
    if ctx.namespaceId != 0:
      emitEventLoss("linux dlmopen non-base namespace unmonitored " &
        "namespace-id=" & $ctx.namespaceId)
  leaveLoaderCall()
  c_set_errno(savedErrno)

proc linuxVdsoReplacementFor(name: cstring): pointer {.raises: [].} =
  if name == nil:
    return nil
  when defined(amd64):
    case $name
    of "__vdso_clock_gettime":
      cast[pointer](repro_vdso_clock_gettime)
    of "__vdso_gettimeofday":
      cast[pointer](repro_vdso_gettimeofday)
    of "__vdso_time":
      cast[pointer](repro_vdso_time)
    of "__vdso_clock_getres":
      cast[pointer](repro_vdso_clock_getres)
    of "__vdso_getcpu":
      cast[pointer](repro_vdso_getcpu)
    of "__vdso_getrandom":
      cast[pointer](repro_vdso_getrandom)
    else:
      nil
  else:
    nil

proc repro_hook_dlsym*(ctx: var DlsymContext) {.raises: [].} =
  if shouldBypass():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  let replacement = linuxVdsoReplacementFor(ctx.name)
  if replacement != nil and ctx.result != nil:
    if linuxVdsoPatchFailureDetails.len > 0:
      emitLinuxVdsoPatchFailures("dlsym")
    ctx.result = replacement
  # A program that takes `execve` or `posix_spawn` from libc's own handle must
  # still start its children through the shim.
  let startHook = startHookFor(ctx.name, ctx.result)
  if startHook != nil:
    ctx.result = startHook
  c_set_errno(savedErrno)

proc repro_hook_mmap*(ctx: var MmapContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  observeMmapResult(ctx.result, ctx.length, ctx.prot, ctx.flags, ctx.fd)
  # A shared mapping of an io_uring ring is a loss (see `reportIoUring`).
  ioUringCheckMapping(int(ctx.fd), int(ctx.flags))
  reportIoUring()
  c_set_errno(savedErrno)

proc repro_hook_mprotect*(ctx: var MprotectContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  observeMprotectResult(ctx.address, ctx.length, ctx.prot, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_munmap*(ctx: var MunmapContext) {.raises: [].} =
  if shouldBypass():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  observeMunmapResult(ctx.address, ctx.length, ctx.result)
  c_set_errno(savedErrno)

proc repro_hook_mremap*(ctx: var MremapContext) {.raises: [].} =
  if shouldBypass():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  let oldWasTracked = anonymousPrivateRangeFullyTracked(
    ctx.oldAddress, ctx.oldSize)
  let oldHadTrackedOverlap = anonymousPrivateRangeIntersects(
    ctx.oldAddress, ctx.oldSize)
  callNext(ctx)
  let savedErrno = c_get_errno()
  if isSuccessfulMmapResult(ctx.result):
    var movedPrecisely = false
    if oldWasTracked:
      movedPrecisely = remapAnonymousPrivateRange(
        ctx.oldAddress, ctx.oldSize, ctx.result, ctx.newSize)
      if not movedPrecisely:
        emitEventLoss("linux anonymous executable mremap could not preserve " &
          "precise mmap lifecycle ownership source=mremap-anonymous")
    elif oldHadTrackedOverlap:
      removeAnonymousPrivateRange(ctx.oldAddress, ctx.oldSize)
      emitEventLoss("linux anonymous executable mremap touched only part of " &
        "a preload-owned mapping source=mremap-anonymous")
    if movedPrecisely and liveAnonymousExecutableMappingIntersects(
        ctx.result, ctx.newSize):
      let status = scanInlineSyscallPatchesForTrackedMprotectRange(
        ctx.result, ctx.newSize)
      recordLateInlineSyscallScanCoverage(status, "mremap-anonymous-exec")
  c_set_errno(savedErrno)

proc recordObservedNonFile(kind: MonitorRecordKind;
                           observationKind: MonitorObservationKind;
                           path, detail: string) {.raises: [].} =
  if path.len == 0:
    return
  if participantBusy(kind):
    # A participant's own read is elided (`publishRecord`) and must NOT mark
    # the key as seen: a later read of the same name by the program would
    # otherwise be the repeat that returns below, and the program's input
    # would be lost.
    var record = baseRecord(kind, observationKind)
    record.path = path
    record.detail = detail
    emitRecord(record)
    return
  let key = $ord(kind) & ":" & path
  if not podObservedInsertIsNew(cstring(key)):
    return
  var record = baseRecord(kind, observationKind)
  record.path = path
  record.detail = detail
  emitRecord(record)

proc recordEnvRead(name: cstring) {.raises: [].} =
  if name == nil:
    return
  recordObservedNonFile(mrEnvRead, moEnvRead, $name, "linux getenv")

proc recordSysconfRead(name: cint) {.raises: [].} =
  recordObservedNonFile(mrSysctlRead, moSysctlRead, "sysconf:" & $name,
    "linux sysconf")

proc recordUnameRead() {.raises: [].} =
  recordObservedNonFile(mrSysctlRead, moSysctlRead, "uname", "linux uname")

proc recordTimeRead(source: string) {.raises: [].} =
  recordObservedNonFile(mrTimeRead, moTimeRead, source, "linux time")

proc recordNonDeterministic(source: string) {.raises: [].} =
  ## Record the program's consumption of ENTROPY as policy evidence, on the same
  ## terms as every other non-file observation and as the macOS shim
  ## (`io_mon/types.nim`, record 16): DEDUPED per process per source, `path` =
  ## the API name, `detail` = the shared `NonDeterministicEntropyDetail`.
  ##
  ## This used to build the record by hand and call `emitRecord` directly — the
  ## ONLY non-file recorder on this shim that skipped `recordObservedNonFile` —
  ## so a program drawing entropy in a loop or from N threads emitted N records
  ## for one fact, while the same program on macOS emitted one. Nothing needed
  ## the extra copies: the evidence is "this process consumed entropy from this
  ## API", and it is complete after the first observation.
  ##
  ## This does NOT downgrade completeness: io-mon SAW the entropy read, so
  ## nothing is missing; whether entropy invalidates a cached result is a caller
  ## policy decision made on the record.
  recordObservedNonFile(mrNonDeterministic, moNonDeterministic, source,
    NonDeterministicEntropyDetail)

proc ptrArg(value: pointer): clong {.inline, raises: [].} =
  clong(cast[int](value))

proc syscallResultToCint(ret: clong): cint {.inline, raises: [].} =
  if ret < 0 and ret >= -4095:
    c_set_errno(cint(-ret))
    return -1
  cint(ret)

proc syscallResultToClong(ret: clong): clong {.inline, raises: [].} =
  if ret < 0 and ret >= -4095:
    c_set_errno(cint(-ret))
    return -1
  ret

proc queueLinuxVdsoPatchFailure(detail: string) {.raises: [].} =
  linuxVdsoPatchFailureDetails.add detail

proc emitLinuxVdsoPatchFailures(source: string) {.raises: [].} =
  if linuxVdsoPatchFailureEmitted or linuxVdsoPatchFailureDetails.len == 0:
    return
  linuxVdsoPatchFailureEmitted = true
  for detail in linuxVdsoPatchFailureDetails:
    emitEventLoss(detail & " source=" & source)

proc queueLinuxVdsoPatchFailure(name: string; tx: LinuxVdsoPatchTransaction)
    {.raises: [].} =
  queueLinuxVdsoPatchFailure("linux vdso patch failed symbol=" & name &
    " diagnostic=" & $tx.diagnostic &
    " direct=" & $tx.directDiagnostic &
    " overlay=" & $tx.overlayDiagnostic &
    " path=" & $tx.path &
    " errno=" & $tx.osErrno)

proc queueLinuxVdsoResolveFailure(name: string;
                                   diagnostic: LinuxRawSyscallDiagnostic)
    {.raises: [].} =
  queueLinuxVdsoPatchFailure("linux vdso symbol resolve failed symbol=" & name &
    " diagnostic=" & $diagnostic)

proc installLinuxVdsoReplacement(image: LinuxVdsoImage; name: string;
                                 replacement: pointer) {.raises: [].} =
  let cname = cstring(name)
  let sym = resolveLinuxVdsoSymbol(image, cname)
  if sym.diagnostic == lrsVdsoSymbolNotFound:
    return
  if sym.diagnostic != lrsOk or sym.address == nil:
    queueLinuxVdsoResolveFailure(name, sym.diagnostic)
    return
  let tx = installLinuxVdsoSymbolPatchTransaction(image, cname, replacement,
    allowOverlay = true)
  if tx.diagnostic != lrsOk:
    queueLinuxVdsoPatchFailure(name, tx)

proc installLinuxVdsoPatches() {.raises: [].} =
  let image = locateLinuxVdsoImage()
  if image.diagnostic == lrsVdsoNotFound:
    return
  if image.diagnostic != lrsOk:
    queueLinuxVdsoPatchFailure("linux vdso image locate failed diagnostic=" &
      $image.diagnostic & " errno=" & $image.osErrno)
    return
  installLinuxVdsoReplacement(image, "__vdso_clock_gettime",
    cast[pointer](repro_vdso_clock_gettime))
  installLinuxVdsoReplacement(image, "__vdso_gettimeofday",
    cast[pointer](repro_vdso_gettimeofday))
  installLinuxVdsoReplacement(image, "__vdso_time",
    cast[pointer](repro_vdso_time))
  installLinuxVdsoReplacement(image, "__vdso_clock_getres",
    cast[pointer](repro_vdso_clock_getres))
  installLinuxVdsoReplacement(image, "__vdso_getcpu",
    cast[pointer](repro_vdso_getcpu))
  installLinuxVdsoReplacement(image, "__vdso_getrandom",
    cast[pointer](repro_vdso_getrandom))

proc repro_vdso_clock_gettime*(clockId: cint; tp: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].} =
  let ret = c_raw_syscall6(LinuxSysClockGettime, clong(clockId), ptrArg(tp),
    0, 0, 0, 0)
  result = syscallResultToCint(ret)
  let savedErrno = c_get_errno()
  if not bypassEvidence() and result == 0:
    recordTimeRead("clock_gettime:" & $clockId)
  c_set_errno(savedErrno)

proc repro_vdso_gettimeofday*(tv, tz: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].} =
  let ret = c_raw_syscall6(LinuxSysGettimeofday, ptrArg(tv), ptrArg(tz),
    0, 0, 0, 0)
  result = syscallResultToCint(ret)
  let savedErrno = c_get_errno()
  if not bypassEvidence() and result == 0:
    recordTimeRead("gettimeofday")
  c_set_errno(savedErrno)

proc repro_vdso_time*(tloc: ptr clong): clong
    {.exportc, cdecl, dynlib, raises: [].} =
  result = syscallResultToClong(c_raw_syscall6(LinuxSysTime, ptrArg(tloc),
    0, 0, 0, 0, 0))
  let savedErrno = c_get_errno()
  if not bypassEvidence() and result != -1:
    recordTimeRead("time")
  c_set_errno(savedErrno)

proc repro_vdso_clock_getres*(clockId: cint; res: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].} =
  let ret = c_raw_syscall6(LinuxSysClockGetres, clong(clockId), ptrArg(res),
    0, 0, 0, 0)
  result = syscallResultToCint(ret)
  let savedErrno = c_get_errno()
  if not shouldBypass() and result == 0:
    recordTimeRead("clock_getres:" & $clockId)
  c_set_errno(savedErrno)

proc repro_vdso_getcpu*(cpu, node: ptr cuint; unused: pointer): cint
    {.exportc, cdecl, dynlib, raises: [].} =
  let ret = c_raw_syscall6(LinuxSysGetcpu, ptrArg(cpu), ptrArg(node),
    ptrArg(unused), 0, 0, 0)
  result = syscallResultToCint(ret)
  let savedErrno = c_get_errno()
  if not bypassEvidence() and result == 0:
    recordObservedNonFile(mrSysctlRead, moSysctlRead, "getcpu",
      "linux vdso getcpu")
  c_set_errno(savedErrno)

proc repro_vdso_getrandom*(buf: pointer; buflen: csize_t; flags: cuint): clong
    {.exportc, cdecl, dynlib, raises: [].} =
  result = syscallResultToClong(c_raw_syscall6(LinuxSysGetrandom, ptrArg(buf),
    clong(buflen), clong(flags), 0, 0, 0))
  let savedErrno = c_get_errno()
  if not bypassEvidence() and result >= 0:
    recordNonDeterministic("getrandom")
  c_set_errno(savedErrno)

proc repro_hook_getenv*(ctx: var GetenvContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordEnvRead(ctx.name)
  c_set_errno(savedErrno)

proc repro_hook_uname*(ctx: var UnameContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordUnameRead()
  c_set_errno(savedErrno)

proc repro_hook_sysconf*(ctx: var SysconfContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  recordSysconfRead(ctx.name)
  c_set_errno(savedErrno)

proc repro_hook_clock_gettime*(ctx: var ClockGettimeContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordTimeRead("clock_gettime:" & $ctx.clockId)
  c_set_errno(savedErrno)

proc repro_hook_gettimeofday*(ctx: var GettimeofdayContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result == 0:
    recordTimeRead("gettimeofday")
  c_set_errno(savedErrno)

proc repro_hook_time*(ctx: var TimeContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result != -1:
    recordTimeRead("time")
  c_set_errno(savedErrno)

proc repro_hook_getrandom*(ctx: var GetrandomContext) {.raises: [].} =
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result >= 0:
    recordNonDeterministic("getrandom")
  c_set_errno(savedErrno)

proc repro_hook_entropy*(ctx: var EntropyContext) {.raises: [].} =
  ## ENTROPY-PARITY — getentropy / arc4random / arc4random_buf /
  ## arc4random_uniform, the glibc >= 2.36 BSD entropy set. These were
  ## previously INVISIBLE on Linux while macOS recorded all four, so a program
  ## seeding a PRNG through `arc4random_buf` was flagged as an entropy consumer
  ## on one platform and not the other.
  ##
  ## They do NOT reduce to the existing `getrandom` hook — by two DIFFERENT
  ## mechanisms, both read out of the shipped glibc 2.42 `libc.so.6`:
  ##   * `getentropy` issues `getrandom(2)` ITSELF, as an inline `syscall`
  ##     instruction in its own body (`mov $0x13e,%eax; syscall`). It never
  ##     calls the public `getrandom` symbol, and an instruction inside libc's
  ##     own text is not on the `syscall()`-wrapper path either
  ##     (`repro_hook_raw_syscall`), so the kernel entry happens with no
  ##     interposed frame anywhere in the chain.
  ##   * `arc4random` / `arc4random_buf` / `arc4random_uniform` funnel into
  ##     `__GI___arc4random_buf`, which calls `__getrandom_nocancel` — a LOCAL
  ##     symbol, absent from libc's DYNAMIC symbol table, so it cannot cross an
  ##     interposed PLT entry — and only when re-seeding its ChaCha20 stream:
  ##     2000 `arc4random*` calls made exactly 2 `getrandom` syscalls, so
  ##     nearly every call reaches the kernel not at all.
  ## Net effect, measured: a probe calling all four produced ZERO entropy
  ## records before this hook existed, even though a real `getrandom(2)`
  ## syscall demonstrably occurred inside it.
  ##
  ## `ctx.value`/`ctx.result` are the forwarded genuine results — the hook only
  ## observes. No caller attribution: LD_PRELOAD interposes the PUBLIC symbol,
  ## which libc's own internal users bypass, so what arrives here is the
  ## program's own call (see `io_mon/types.nim`, record 16).
  if bypassEvidence():
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  callNext(ctx)
  let savedErrno = c_get_errno()
  # `getentropy` is the only one of the four that can fail; a failed call
  # produced no entropy, so it is not evidence that the program consumed any.
  if ctx.source != lesGetentropy or ctx.result == 0:
    recordNonDeterministic($ctx.source)
  c_set_errno(savedErrno)

proc repro_hook_raw_syscall*(number, a1, a2, a3, a4, a5, a6,
                             callResult: clong; inlineTrap: cint)
    {.raises: [].} =
  if callResult == 0 and isRawChildCreation(number):
    # The child's own return from a fork / vfork / clone / clone3 carries no
    # evidence (its parent records the call; see `classifyRawChildCreation`).
    # Returned before `bypassEvidence`: in the child of a multi-threaded
    # parent, which skips bookkeeping, it is no evidence skipped either.
    return
  if bypassEvidence():
    return
  let savedErrno = c_get_errno()
  recordRawSyscallClassification(number, a1, a2, a3, a4, a5, a6, callResult,
    inlineTrap)
  c_set_errno(savedErrno)

proc processIsSingleThreaded(): bool {.raises: [].} =
  ## True iff the current process has exactly one thread. Read in the PARENT
  ## BEFORE fork so the child — which inherits the answer copy-on-write — knows
  ## whether the parent was single-threaded. That is the safety precondition for
  ## the child to keep recording: with no sibling threads, none could have held
  ## a Nim lock across the fork, so the child can do monitor bookkeeping without
  ## deadlock. Conservatively returns false (treat as multi-threaded) on any
  ## read error.
  var content: string
  withShimMuted:
    content = readProcFile("/proc/self/status")
  if content.len == 0:
    return false
  const key = "Threads:"
  let idx = content.find(key)
  if idx < 0:
    return false
  var i = idx + key.len
  while i < content.len and content[i] in {' ', '\t'}:
    inc i
  var n = 0
  var sawDigit = false
  while i < content.len and content[i] in {'0' .. '9'}:
    n = n * 10 + (ord(content[i]) - ord('0'))
    sawDigit = true
    inc i
  result = sawDigit and n == 1

proc shimLocksFreeInForkChild(): bool {.raises: [].} =
  ## In a fork child, whose only thread is the one that forked: whether no
  ## parent thread held any shim lock at the fork instant. Every shim table
  ## is guarded by one of these locks, so when all are free the child sees
  ## each table as some complete update left it. The registry lock is not
  ## checked: the child resets the registry (`discardFragmentSlotAfterFork`).
  ## The private heap's class locks are taken by its own atfork handlers, and
  ## glibc resets its malloc, stdio and loader locks in a fork child. Every
  ## other piece of shim state a recording child touches is either the
  ## forking thread's own (its fragment slot, reset by the atfork child
  ## handler), written only before the process starts threads (hook tables,
  ## configuration), a monotonic once-only flag, or lock-free shared memory
  ## whose writers are complete in the parent (the inline-event ring and
  ## capture arena, whose entries the child claims only under its own pid).
  ## `tests/linux/test_io_mon_shim_fork_child_evidence` forks with each lock
  ## held in turn (`repro_test_fork_hold_lock`).
  lockIsFree(initLockVar) and lockIsFree(recordLock) and
    lockIsFree(libScanLock) and podTablesLocksFree() and
    anonymousRangeLockFree() and libraryInitializerLockFree()

when defined(ioMonShimForkLockTest):
  proc repro_test_fork_hold_lock(which, hold: cint): cint
      {.exportc, cdecl, dynlib, raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): take (`hold` != 0) or give
    ## back shim lock `which` on the calling thread, so a test can fork while
    ## another thread holds it: 0 init, 1 library scan, 2..6 the POD tables'
    ## locks (`podTablesTestHoldLock` 0..4), 7 the anonymous executable range
    ## table, 8 the library-initializer window (`libraryInitializerLockFree`). The record lock has no index: the atfork prepare handler takes
    ## it, so no other thread can hold it across a libc fork
    ## (`repro_test_record_lock` drives it). 1 on success, 0 for
    ## an unknown index.
    let take = hold != 0
    case which
    of 0:
      if take: acquire(initLockVar) else: release(initLockVar)
    of 1:
      if take: acquire(libScanLock) else: release(libScanLock)
    of 2 .. 6:
      if not podTablesTestHoldLock(int(which) - 2, take): return 0
    of 7:
      anonymousRangeTestHoldLock(take)
    of 8:
      libraryInitializerTestHoldLock(take)
    else:
      return 0
    1

when defined(ioMonShimForkLockTest):
  proc repro_test_record_lock(op, arg: cint): clong
      {.exportc, cdecl, dynlib, raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): drive the record lock
    ## (`ct_linux_record_lock_test` in linux_preload_runtime.nim): take it
    ## on the calling thread as the fork's prepare handler does (1) or as a
    ## publication does (7), give it back (0), note a new fork hold while
    ## holding it (2), force or stop forcing the polling wait (3/4), deliver
    ## signal `arg` to the next thread that takes it for a publication,
    ## while it holds it (5), answer whether the clocklock wait is
    ## available (6), make the next publication wait `arg` ms at a
    ## cancellation point while it holds the lock (8), count the wait
    ## slices that used clocklock (9) or polled (10), deliver signal `arg`
    ## to the next publication after it marks its thread busy and before
    ## its first attempt (11), set (12) or read the default of (13) the
    ## patience on a publication's hold in ms, or withdraw the note of the
    ## calling thread's hold without releasing the lock (14).
    recordLockTest(addr recordLock, op, arg)

proc forkBegins(parentSingle: cint)
  {.importc: "ct_linux_preload_fork_begins", cdecl, raises: [].}
proc forkChildTake(): cint
  {.importc: "ct_linux_preload_fork_child_take", cdecl, raises: [].}

proc resumeForkChild(parentSingle: cint) {.cdecl, raises: [].} =
  ## What the child of a libc fork does before it may record. Run once, by the
  ## fork hook, or before it as soon as the real fork returns when a hook library
  ## forwards the fork and its own code comes first (C note "THE CHILD OF A FORK
  ## THAT A HOOK LIBRARY FORWARDS").
  let parentSingleThreaded = parentSingle != 0
  let locksFree = forkChildLocksFree
  forkChildLocksFree = false
  # `inForkChild` is already set when the atfork child handler found a lock
  # held, even by the forking thread itself in a single-threaded parent.
  if (parentSingleThreaded or locksFree) and not inForkChild:
    # Single-threaded parent ⇒ no sibling thread could hold a Nim lock across
    # the fork, so the child can safely keep recording. A multi-threaded
    # parent's child can too when no thread held a shim lock at the fork
    # instant (sampled by the atfork child handler): libc fork ran every
    # atfork handler, so glibc's and the private heap's own state is
    # consistent, and every shim table is as a complete update left it.
    # Reset the inherited
    # (copy-on-write) fragment slot so the child writes its OWN fragment, then
    # emit the child's process-start. This stops a fork-WITHOUT-exec child
    # (e.g. a nix cc/clang-wrapper command-substitution subshell) from being
    # flagged as an un-monitored subtree, and captures its I/O too. It only
    # ADDS evidence — a later exec re-runs the constructor (a second
    # process-start is expected and harmless; see t0-completeness).
    withShimMuted:
      discardFragmentSlotAfterFork()
      # Re-attach the dep queue fresh in the child so its records
      # publish through the child's own fd, not the parent's inherited mapping.
      try: discardDepQueueAfterFork(depShmPath)
      except CatchableError: discard
    sampleKillDiag("fork-child-single")
    recordProcessStart()
  else:
    # Multi-threaded parent and another thread held a shim lock at the fork:
    # the child must avoid monitor bookkeeping until exec loads a fresh
    # image and re-runs the preload constructor. A hook that would have
    # produced evidence meanwhile reports the loss (`bypassEvidence`).
    inForkChild = true
    sampleKillDiag("fork-child-multi")

proc repro_hook_fork*(ctx: var ForkContext) {.raises: [].} =
  # SEC-818: first, before the diagnostic below allocates
  # (`unseenForkCheck`).
  if unseenForkCheck():
    callNext(ctx)
    return
  sampleKillDiag("fork-enter")
  if shouldBypass():
    sampleKillDiag("fork-bypassed")
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  # Sampled in the parent, before the fork, and inherited by the child.
  let parentSingleThreaded = processIsSingleThreaded()
  # Flush the parent's in-flight batch BEFORE the fork so no
  # buffered frames straddle the boundary: after the fork the child holds a
  # COW copy of any un-flushed batch bytes + the shared fd, and (in the
  # single-threaded-parent path) discards them. Flushing here guarantees the
  # parent's buffered frames are durable in the PARENT's fragment and are
  # never the child's to replay.
  withShimMuted:
    try: flushFragmentBatch()
    except CatchableError: discard
  forkChildLocksFree = false
  forkBegins(cint(parentSingleThreaded))
  callNext(ctx)
  let savedErrno = c_get_errno()
  if ctx.result != 0:
    discard forkChildTake()
  if ctx.result > 0:
    markChildInTreeLedger(int(ctx.result))
    var record = baseRecord(mrProcessSpawn, moExecute)
    record.childOsPid = uint64(ctx.result)
    record.result = ctx.result.int64
    record.detail = "fork"
    emitRecord(record)
  elif ctx.result == 0:
    if forkChildTake() != 0:
      resumeForkChild(cint(parentSingleThreaded))
  c_set_errno(savedErrno)

proc repro_linux_raw_fork_sample(): cint {.cdecl, raises: [].} =
  ## Before a raw fork-like system call (syscall(SYS_clone), ...): whether
  ## this process is single-threaded, exactly as `repro_hook_fork` samples it.
  # SEC-818: the sampling allocates; first, whether this is an unseen child.
  if unseenForkCheck():
    return 0
  if processIsSingleThreaded(): 1 else: 0

proc repro_linux_raw_fork_child(parentSingleThreaded: cint)
    {.cdecl, raises: [].} =
  ## In the child of a raw fork-like system call (through syscall(2), an
  ## inline `syscall` the trap handler replays, glibc's clone(3) without
  ## CLONE_VM, or glibc's _Fork(3)), which ran no atfork handlers. A multi-threaded parent may have held any shim lock at that
  ## instant, and no libc atfork reset ran either (glibc's malloc and stdio
  ## locks may be held by vanished threads too), so the child skips monitor
  ## bookkeeping until exec, as the child of a libc fork does when a lock was
  ## held (`repro_hook_fork`), and reports any evidence it skips
  ## (`bypassEvidence`); recording the clone itself
  ## would otherwise wait on such a lock forever. A single-threaded parent's
  ## child keeps recording, under its own identity and into its own fragment,
  ## and records its process-start, as the child of a hooked fork does.
  # This child was seen (glibc's clone(3) and _Fork(3) reach here without
  # `ct_raw_fork_child_reset`): a hook must not take it for an unseen one.
  noteForkChildReset()
  if parentSingleThreaded == 0:
    inForkChild = true
    # Keep this transition allocation-free and out of libc: another loaded
    # shim has not necessarily received its own child notification yet.
    # Diagnostics here could enter that image through an interposed helper
    # before it knows to avoid the parent's inherited locks.
  # The pid, parent pid and thread id this thread cached are the parent's:
  # no atfork child handler ran to drop them (`repro_linux_atfork_child`).
  # Plain thread-local stores, so this is as safe as the flag above.
  resetIdentityCaches()
  # The child's own tree-ledger entry: no atfork handler ran and the parent
  # wrote none. Allocation-free; libc's getpid/open/read/readlink/close are
  # thin syscall wrappers that take no lock.
  inc disabled
  markForkChildInTreeLedger()
  dec disabled
  if parentSingleThreaded != 0 and initialized and not shouldBypass():
    # A single-threaded parent's child records like the child of a hooked
    # fork (`repro_hook_fork`): no other thread could hold a shim lock at
    # the call, and the caller has just reclaimed the private heap's locks.
    # Its records go to a fragment and a dep-set attachment of its own, not
    # the parent's inherited ones, and it records its own process-start, so
    # the parent's spawn record of it is matched (the raw-syscall
    # classifier's `classifyRawChildCreation`). Before this the child wrote
    # into the parent's slot under the parent's cached pid and recorded no
    # start. Not in a context that cannot record (`shouldBypass`): the
    # parent's spawn record is then unmatched, which grades the capture
    # incomplete rather than dropping anything silently. A trapped inline
    # call reaches here from its SIGTRAP handler, in the child's only
    # thread, interrupted at a patched site of the program's own code, never
    # inside the shim, so no shim lock is held there either. errno is the
    # program's (a signal handler must leave it as it found it).
    let savedErrno = c_get_errno()
    withShimMuted:
      discardFragmentSlotAfterFork()
      try: discardDepQueueAfterFork(depShmPath)
      except CatchableError: discard
    recordProcessStart()
    c_set_errno(savedErrno)

proc ct_linux_preload_register_raw_fork(sample, child: pointer)
  {.importc, cdecl, raises: [].}
ct_linux_preload_register_raw_fork(cast[pointer](repro_linux_raw_fork_sample),
  cast[pointer](repro_linux_raw_fork_child))

{.push stackTrace: off, lineTrace: off.}
proc repro_linux_vm_process_parent(childPid: clong) {.cdecl, raises: [].} =
  ## The creator of a CLONE_VM process that is neither a thread nor a vfork
  ## child writes that process's tree-ledger entry (see
  ## `ct_linux_preload_register_vm_process`): the child shares this memory
  ## and gets no fork-child notification, so it cannot write its own.
  ##
  ## The child is ALREADY RUNNING, in this memory and, unless it was created
  ## with CLONE_SETTLS, on this thread's TLS. So nothing here may touch shim
  ## state the child's own hooks read: not `disabled` (a muted section would
  ## make the child's hooks skip recording, silently), not the hook depth,
  ## not errno. `writeTreeLedgerEntryRaw` issues raw system calls only. It
  ## also runs in a fork child skipping bookkeeping (no lock is taken), so
  ## that child's CLONE_VM process gets its entry too. A failed write is
  ## reported through its own pre-encoded loss frame (raw syscalls, errno
  ## untouched), which names this cause rather than a fork child's skipped
  ## evidence: `VmProcessLedgerLossDetail` when the entry could not be
  ## written, `VmProcessLedgerPidNsLossDetail` when it was written but this
  ## process's pid namespace could not be read. Neither can carry an errno
  ## or the child's pid: the frame is encoded at init.
  if not initialized or fragmentDir.len == 0 or childPid <= 0:
    return
  let w = writeTreeLedgerEntryRaw(int(childPid),
    linuxProcStartTicksSys(ledgerSyscall, int(childPid)))
  if w.err != 0:
    reportVmProcessLedgerWriteFailed(w.nsUnknown)
{.pop.}

proc ct_linux_preload_register_vm_process(fn: pointer)
  {.importc, cdecl, raises: [].}
ct_linux_preload_register_vm_process(cast[pointer](repro_linux_vm_process_parent))

proc repro_linux_exec_env_for(envp: cstringArray): cstringArray
    {.cdecl, raises: [].} =
  ## The environment the PATH-searching exec family passes to glibc's execvpe:
  ## `envp` plus LD_PRELOAD and the next exec generation, exactly as the execve
  ## hook prepares it. See `ct_linux_preload_exec_with_prepared_env`.
  envWithExecGen(envp, currentExecGen + 1)

proc repro_linux_exec_env_release(prepared, envp: cstringArray)
    {.cdecl, raises: [].} =
  ## The exec failed: free what `repro_linux_exec_env_for` allocated.
  freeOwnedEnv(prepared, envp)

proc ct_linux_preload_register_exec_env(prepare, release: pointer)
  {.importc, cdecl, raises: [].}
ct_linux_preload_register_exec_env(cast[pointer](repro_linux_exec_env_for),
  cast[pointer](repro_linux_exec_env_release))

proc emitExecAttempt(path: cstring; envp: cstringArray) {.raises: [].} =
  ## The exec record, and a loss when the child's capture route is invalid.
  ## A proc of its own so that everything it allocates is freed before the
  ## exec: a successful exec never returns to the hook, and after vfork the
  ## hook's frame and heap are the suspended parent's, so anything still live
  ## across the exec would be leaked into the parent once per exec.
  var record = baseRecord(mrProcessExec, moExecute)
  if path != nil:
    record.path = $path
  # The exec that enters an announced nested capture says so.
  record.detail = announcementTokens(envp)
  emitRecord(record)
  # An exec into an image the loader will not inject this shim into (another
  # ELF class or machine, static, or a `#!` script whose interpreter is one of
  # those) runs unobserved, and the merge cannot infer that from the record
  # above: a monitored image the unobserved one execs later in this pid emits
  # the process-start that balances it. So the loss is recorded here, at the
  # entry, naming the image. See "AN EXEC INTO AN IMAGE THE SHIM CANNOT ENTER
  # IS EVENT-LOSS" in linux_preload_runtime.nim, which also resolves the
  # target the kernel will actually run.
  let uninjectable = execHookImageUninjectable(path)
  if uninjectable.len > 0:
    emitEventLoss("uninjectable image: exec: " & uninjectable)
  let routeStatus = childCaptureRouteStatus(envp)
  if routeStatus != 0:
    emitEventLoss("linux child capture route invalid code=" & $routeStatus)

proc repro_hook_execve*(ctx: var ExecveContext) {.raises: [].} =
  # SEC-818: first, before the diagnostic below allocates
  # (`unseenForkCheck`).
  if unseenForkCheck():
    callNext(ctx)
    return
  sampleKillDiag("execve-enter")
  if shouldBypass():
    sampleKillDiag("execve-bypassed")
    # No drain runs here (a fork child skips bookkeeping until exec): report
    # trapped events a successful exec would discard unclassified.
    reportInlineEventsIfPending()
    # A context that cannot record -- a fork child skipping bookkeeping, or
    # a thread inside a hook (a host signal handler that interrupted one) --
    # must still report an exec into an image the shim cannot enter: the
    # unnamed pre-encoded frame, allocation-free and async-signal-safe.
    reportExecHookEntryUnrecorded(ctx.path)
    callNext(ctx)
    return
  ensureInitializedPreservingErrno()
  # The tree-ledger entry for THIS pid, before the image is replaced: an exec
  # keeps the pid and start time, so the entry stays valid for the new image
  # even if it never loads the shim. Usually already there (shim init or the
  # fork hook wrote it); a `vfork` child runs no fork hook and gets it here.
  markSelfInTreeLedger()
  emitExecAttempt(ctx.path, ctx.envp)
  # Inject LD_PRELOAD AND an INCREMENTED exec
  # generation into the child env. exec replaces the address space in the SAME
  # pid, so without a per-exec generation a same-image re-exec (the Nix
  # gcc/rustc bash-wrapper) would emit a byte-identical post-exec process-start
  # that the SET source-dedup collapses → execs>=starts → mrEventLoss →
  # mcIncomplete. The PATH-searching exec family (execvp/execlp/execvpe) gets
  # the same prepared environment through `repro_linux_exec_env_for`; the
  # process's own `environ` is never replaced. Nothing allocated here may
  # stay live across `callNext` (see `emitExecAttempt`); the prepared
  # environment is released by the resuming parent after a vfork child's
  # successful exec (`ct_exec_env_pending`).
  let originalEnv = ctx.envp
  let preparedEnv = envWithExecGen(ctx.envp, currentExecGen + 1)
  ctx.envp = preparedEnv
  sampleKillDiag("execve-pre-flush")
  # A successful exec discards this image with every trapped inline syscall
  # not classified yet, and with any refused site not reported yet.
  drainInlineRawSyscallEvents()
  reportShimSiteLosses()
  discard repro_monitor_shim_flush()
  sampleKillDiag("execve-post-flush")
  callNext(ctx)
  # Control only returns here if the execve syscall FAILED
  # (successful execve replaces the address space; the caller never
  # comes back). Capture the failure so the writer's T0 signal (b)
  # invariant does not falsely count this as a "last exec was un-
  # injectable" trip. Bash configure's platform-probe cascade forks
  # 12+ children that execve nonexistent paths (/bin/uname,
  # /usr/bin/oslevel, /usr/bin/hostinfo, /usr/convex/getsysinfo, ...);
  # each fires a legitimate process-start after fork + a failed exec.
  # Under the previous shim the record shape (start=1, exec=1, no
  # post-exec start) tripped signal (b) 12 times per bash configure.
  #
  # Emit a follow-up mrProcessExec carrying an ``execstatus=failed``
  # detail token + result=-errno. The writer treats these as failed-
  # exec markers that RETRACT the preceding pre-flush exec record's
  # contribution to execCount for signal (b). See
  # writer.nim :: unmonitoredSubtreeLossCount.
  let execFailedErrno = c_get_errno()
  freeOwnedEnv(preparedEnv, originalEnv)
  ctx.envp = originalEnv
  sampleKillDiag("execve-failed")
  var failRecord = baseRecord(mrProcessExec, moExecute)
  if ctx.path != nil:
    failRecord.path = $ctx.path
  failRecord.result = -int64(execFailedErrno)
  failRecord.detail = "execstatus=failed errno=" & $execFailedErrno
  emitRecord(failRecord)
  c_set_errno(execFailedErrno)

proc spawnEntryName(usePath, pidfd: bool): string =
  ## The name a spawn record and a loss detail give the entry point.
  if pidfd:
    (if usePath: "pidfd_spawnp" else: "pidfd_spawn")
  else:
    (if usePath: "posix_spawnp" else: "posix_spawn")

proc recordPosixSpawn(ctx: var PosixSpawnContext; usePath: bool;
                      pidfd = false) {.raises: [].} =
  ## The body of the posix_spawn and posix_spawnp hooks (`usePath`: the
  ## latter, which searches the caller's PATH) and of pidfd_spawn and
  ## pidfd_spawnp (`pidfd`), which take the same arguments but return a pidfd
  ## through `ctx.pid` instead of a pid. The child's pid is then read from
  ## the descriptor, and a descriptor lent to a caller that asked for none is
  ## closed again.
  ensureInitializedPreservingErrno()
  let routeStatus = childCaptureRouteStatus(ctx.envp)
  if routeStatus != 0:
    emitEventLoss("linux child capture route invalid code=" & $routeStatus)
  # Classified before the spawn so the file inspected is the one about to
  # run; reported only if the spawn succeeded. glibc reports a failed exec
  # of the child as posix_spawn's result, so, unlike an execve, an image that
  # never ran leaves no loss. See `emitExecAttempt` for why the loss is
  # recorded at the entry.
  var uninjectable = spawnImageUninjectable(ctx.path, usePath)
  let originalEnv = ctx.envp
  let preparedEnv = envWithPreload(ctx.envp)
  ctx.envp = preparedEnv
  # The child's pid is needed below even when the caller passes no pid
  # pointer, so lend the call one and put the caller's NULL back afterwards.
  let callerPid = ctx.pid
  var lentPid: PidT
  if callerPid == nil:
    ctx.pid = addr lentPid
  callNext(ctx)
  let savedErrno = c_get_errno()
  let pidfdResult = if pidfd and ctx.result == 0: ctx.pid[] else: -1
  let childPid = if pidfd:
    (if pidfdResult >= 0: pidfdChildPid(pidfdResult) else: 0)
  else:
    int(ctx.pid[])
  if pidfd and callerPid == nil and pidfdResult >= 0:
    discard realClose(pidfdResult)
  ctx.pid = callerPid
  freeOwnedEnv(preparedEnv, originalEnv)
  ctx.envp = originalEnv
  # File actions may change the child's directory before its exec
  # (posix_spawn_file_actions_addchdir_np), and a relative name is then
  # resolved there, not here: classify again from the child itself (its
  # /proc exe and cwd; see `ct_linux_spawn_image_uninjectable`). The actions
  # are opaque, so this runs whenever there are any; it is only a second
  # lookup when the directory did not change.
  if ctx.result == 0 and ctx.fileActions != nil and childPid > 0 and
      uninjectable.len == 0:
    uninjectable = spawnImageUninjectable(ctx.path, usePath, childPid)
  if ctx.result == 0 and childPid > 0:
    markChildInTreeLedger(childPid)
  if ctx.result == 0 and pidfd and childPid <= 0:
    # Without the pid there is no ledger entry or spawn record for the child.
    emitEventLoss("pidfd spawn child pid unreadable: " &
      spawnEntryName(usePath, pidfd))
  # Gated on the child's pid, not on the caller's pointer: POSIX lets a caller
  # pass a NULL pid (fire-and-forget, or reaping with `wait`), and the slot
  # lent above names the child all the same. On Linux this record is the only
  # one naming the image a posix_spawn child runs (glibc's execve happens
  # below the interposed symbol), so a caller's NULL must not drop it.
  if ctx.result == 0 and childPid > 0:
    var record = baseRecord(mrProcessSpawn, moExecute)
    record.childOsPid = uint64(childPid)
    record.result = ctx.result.int64
    if ctx.path != nil:
      record.path = $ctx.path
    record.detail = spawnEntryName(usePath, pidfd)
    emitRecord(record)
  # Not inside the branch above: the child's pid may be unknown (a pidfd that
  # could not be read), and the child it started is just as unobserved.
  if ctx.result == 0 and uninjectable.len > 0:
    emitEventLoss("uninjectable image: " & spawnEntryName(usePath, pidfd) &
      ": " & uninjectable & (if childPid > 0: " child=" & $childPid else: ""))
  c_set_errno(savedErrno)

proc spawnWithoutRecording(ctx: var PosixSpawnContext; usePath: bool;
                           pidfd = false) {.raises: [].} =
  ## The posix_spawn hooks when this context cannot record (see
  ## `repro_hook_execve`): a spawn into an image the shim cannot enter is
  ## still reported, through the unnamed frame, once the spawn succeeded.
  ## Allocation-free, as `recordPosixSpawn` is not.
  let preFlagged = spawnEntryUnrecordedPre(ctx.path, usePath)
  let callerPid = ctx.pid
  var lentPid: PidT
  if callerPid == nil:
    ctx.pid = addr lentPid
  callNext(ctx)
  let savedErrno = c_get_errno()
  let pidfdResult = if pidfd and ctx.result == 0: ctx.pid[] else: -1
  let childPid = if pidfd:
    (if pidfdResult >= 0: pidfdChildPid(pidfdResult) else: 0)
  else:
    int(ctx.pid[])
  if pidfd and callerPid == nil and pidfdResult >= 0:
    discard realClose(pidfdResult)
  ctx.pid = callerPid
  reportSpawnEntryUnrecorded(ctx.path, usePath, preFlagged,
    succeeded = ctx.result == 0, hasFileActions = ctx.fileActions != nil,
    childPid = childPid)
  c_set_errno(savedErrno)

proc repro_hook_posix_spawn*(ctx: var PosixSpawnContext) {.raises: [].} =
  if shouldBypass():
    spawnWithoutRecording(ctx, usePath = false)
    return
  recordPosixSpawn(ctx, usePath = false)

proc repro_hook_posix_spawnp*(ctx: var PosixSpawnContext) {.raises: [].} =
  if shouldBypass():
    spawnWithoutRecording(ctx, usePath = true)
    return
  recordPosixSpawn(ctx, usePath = true)

proc repro_hook_pidfd_spawn*(ctx: var PosixSpawnContext) {.raises: [].} =
  if shouldBypass():
    spawnWithoutRecording(ctx, usePath = false, pidfd = true)
    return
  recordPosixSpawn(ctx, usePath = false, pidfd = true)

proc repro_hook_pidfd_spawnp*(ctx: var PosixSpawnContext) {.raises: [].} =
  if shouldBypass():
    spawnWithoutRecording(ctx, usePath = true, pidfd = true)
    return
  recordPosixSpawn(ctx, usePath = true, pidfd = true)

const
  wordexpNoCmd = 1 shl 2
    ## WRDE_NOCMD (<wordexp.h>): the expansion refuses a command
    ## substitution and starts nothing.
  wordexpShell = cstring("/bin/sh")
    ## `_PATH_BSHELL`, the image glibc's exec_comm runs for a substitution.

proc wordsHaveCommandSubstitution(words: cstring): bool {.raises: [].} =
  ## Whether `words` can make wordexp start its shell: a backquote or `$(`
  ## anywhere in it. Conservative on purpose (a quoted or escaped one is
  ## counted, as is the `$((` of an arithmetic expansion): the answer only
  ## decides whether the shell image is classified, and a classified shell
  ## that the shim can enter records nothing.
  if words == nil:
    return false
  let text = cast[ptr UncheckedArray[char]](words)
  var i = 0
  while text[i] != '\0':
    if text[i] == '`' or (text[i] == '$' and text[i + 1] == '('):
      return true
    inc i
  false

proc repro_hook_wordexp*(ctx: var WordexpContext) {.raises: [].} =
  ## wordexp(3) runs every command substitution as `/bin/sh -c` through an
  ## internal spawn that reaches no exported spawn hook, so a shell the shim
  ## cannot enter would run unobserved. Classify it at the entry, as the
  ## spec's "Entering An Image The Shim Cannot Enter" requires of every
  ## entry; a shell the shim can enter records itself.
  if (ctx.flags and wordexpNoCmd) == 0 and
      wordsHaveCommandSubstitution(ctx.words):
    if shouldBypass():
      let preFlagged = spawnEntryUnrecordedPre(wordexpShell, false)
      reportSpawnEntryUnrecorded(wordexpShell, false, preFlagged,
        succeeded = true, hasFileActions = false, childPid = 0)
    else:
      ensureInitializedPreservingErrno()
      let uninjectable = spawnImageUninjectable(wordexpShell, false)
      if uninjectable.len > 0:
        let savedErrno = c_get_errno()
        emitEventLoss("uninjectable image: wordexp: " & uninjectable)
        c_set_errno(savedErrno)
  callNext(ctx)

proc repro_hook_exit*(ctx: var ExitContext) {.raises: [].} =
  # SEC-818: first, before the diagnostic below allocates
  # (`unseenForkCheck`).
  if unseenForkCheck():
    callNext(ctx)
    return
  sampleKillDiag("exit-enter")
  if not shouldBypass():
    discard repro_monitor_shim_shutdown()
  else:
    sampleKillDiag("exit-bypassed")
  callNext(ctx)

setPreloadShimEnvVar("REPRO_MONITOR_SHIM_LIB")
# Observe-only interpositions (access, readlink, realpath, scandir, statx,
# fstatat, fdopendir, pkey_mprotect and the LFS aliases) — see "LARGE-FILE
# ALIASES AND OBSERVE-ONLY INTERPOSITIONS" in linux_preload_runtime.nim.
proc repro_linux_observe_probe(dirfd: cint; path: cstring; rc: cint)
    {.cdecl, raises: [].} =
  ## A path-probing call (access, readlink, realpath, statx, fstatat, ...)
  ## returned `rc`: record it as a path probe, like the stat hook does. An
  ## empty path with a dirfd (AT_EMPTY_PATH) inspects the descriptor, not a
  ## path, and is not a probe.
  if bypassEvidence() or path == nil or path[0] == '\0':
    return
  ensureInitializedPreservingErrno()
  emitProbe(path, (if rc >= 0: 0.cint else: -1.cint), dirfd)

proc linuxLstatKind(path: cstring): cint
  {.importc: "ct_linux_preload_lstat_kind", raises: [].}
proc linuxRealReadlink(path: cstring; buf: pointer; size: csize_t): clong
  {.importc: "ct_linux_preload_real_readlink", raises: [].}

const LinuxMaxSymlinkHops = 40
  ## glibc's MAXSYMLINKS / the kernel's limit; a walk past it is a loop that
  ## realpath itself reports as ELOOP.

proc unnormalizedPathForAt(dirfd: cint; path: cstring): string
    {.raises: [].} =
  ## `path` made absolute against `dirfd` (or the working directory) by plain
  ## concatenation, "" when the base is unknown. It keeps every component as
  ## spelled: in `link/../x` the kernel resolves `..` against where `link`
  ## POINTS, so dropping `link` before the walk would resolve a different
  ## path. `pathForAt` keeps that `..` too, but pops a LEADING `..` off its
  ## anchor; the walk below starts at the base instead, so the base's own
  ## components are walked (and probed) before a leading `..` leaves them.
  ## The dirfd base is the shim's recorded spelling, which may itself hold a
  ## symlink or a kept `..`; walked as spelled, it resolves as the kernel
  ## did.
  let raw = $path
  if raw.isAbsolute:
    return raw
  var base = ""
  if dirfd == LinuxAtFdcwd:
    # Heap, not a stack array — see `hookScratchString`.
    var cwdBuf = hookScratchString()
    let n = c_raw_syscall6(LinuxSysGetcwd,
      cast[clong](addr cwdBuf[0]), clong(cwdBuf.len), 0, 0, 0, 0)
    if n > 0:
      base = $cast[cstring](addr cwdBuf[0])
  else:
    base = pathForFd(dirfd)
  if not base.isAbsolute:
    return ""
  base & "/" & raw

proc pushResolutionComponents(pending: var seq[string]; spelled: string)
    {.raises: [].} =
  ## Queue the components of `spelled` so that the first is popped next.
  let parts = spelled.split('/')
  for i in countdown(parts.high, 0):
    if parts[i].len > 0 and parts[i] != ".":
      pending.add parts[i]

proc emitResolutionProbe(path: string; exists: bool; detail = "")
    {.raises: [].} =
  ## Record one observation of the resolution replay below, once per process.
  ## Every replay records the directories and links on its
  ## way, so a process resolving many paths under the same directories (a
  ## compiler canonicalising each header) would otherwise build, encode and
  ## publish the same record for every path. Within one process the record's
  ## set element key varies only by what the key below holds: the walk's
  ## answer for the name (present or absent), the name, and the link target
  ## in the detail. The pid and sequence number are not part of it, the
  ## incarnation is fixed until exec, which starts a fresh table, and the
  ## run stamp is fixed for the process. So a repeat is the element the
  ## transport already holds. The walk's `lstat` still runs every time: a
  ## component replaced between two walks answers differently, has a
  ## different key, and is recorded.
  ##
  ## The key must be unambiguous, not merely carry those fields: a file name
  ## or a link target may hold any byte but NUL (and a name any byte but
  ## `/`), so no separator byte can keep the name apart from the detail. A
  ## directory named `a<US>symlink target=x` and a link `a` to `x<US>` would
  ## share a separator-joined key, and the second, a different record, would
  ## be dropped. The name is therefore length-prefixed; the detail runs to
  ## the end, and the key is a C string, which neither field can contain a
  ## NUL of.
  let lengthText = $path.len
  var key = newStringOfCap(path.len + detail.len + lengthText.len + 2)
  key.add(if exists: '+' else: '-')
  key.add lengthText
  key.add ':'
  key.add path
  key.add detail
  if podResolutionSeen(cstring(key)):
    return
  let callResult = (if exists: 0.cint else: -1.cint)
  var record = baseRecord(mrPathProbe, moPathProbe)
  record.result = callResult.int64
  record.probeResult = probeFromResult(callResult)
  record.path = path
  record.detail = detail
  # A participant's resolution is elided and not remembered, so the program's
  # own later resolution of the same path is still recorded.
  let elided = participantBusy(mrPathProbe)
  if publishRecord(record) and not elided:
    podResolutionRemember(cstring(key))

proc repro_linux_observe_resolution(dirfd: cint; path: cstring;
                                    followFinal: cint) {.cdecl, raises: [].} =
  ## realpath, canonicalize_file_name and the readlink family resolve their
  ## path inside libc, so no interposition sees the components on the way.
  ## Replay that resolution (unrecorded lstat/readlink) and record what it
  ## depends on, as probes:
  ##
  ## * each component walked through that is NOT a link. The answer depends
  ##   on that too: a directory later replaced by a link to another directory
  ##   holding the same names changes what realpath returns, while every
  ##   name probed through it still exists. The consumer records the probe's
  ##   state (`lstat`), which tells a directory from a link to one;
  ## * each link met, with detail `symlink target=<target>`;
  ## * where the walk stops: the first absent component, or the path it
  ##   ends at once a link was followed (absent when it is);
  ## * for the readlink family, the link it reads, with its target.
  ##
  ## The final component is followed only when `followFinal` is set
  ## (realpath); readlink reads the link itself, so for it only the
  ## directories before the last component are resolved. The root is not
  ## recorded: it cannot be replaced. See path_resolution(7).
  if bypassEvidence() or path == nil or path[0] == '\0':
    return
  ensureInitializedPreservingErrno()
  let start = unnormalizedPathForAt(dirfd, path)
  if start.len == 0:
    return
  # Components still to resolve, last one first, so `pop` takes the next.
  var pending: seq[string] = @[]
  pushResolutionComponents(pending, start)
  var resolved = ""   # "" is the root directory
  var hops = 0
  var sawLink = false
  var target = hookScratchString()
  while pending.len > 0:
    let component = pending.pop()
    if component == "..":
      let cut = resolved.rfind('/')
      resolved = if cut <= 0: "" else: resolved[0 ..< cut]
      continue
    let candidate = resolved & "/" & component
    let isFinal = pending.len == 0
    if isFinal and followFinal == 0:
      # readlink reads this name itself rather than following it. What it
      # returns is the link's target, so record that, the same way a link met
      # on the way is recorded. A name that is not a link (EINVAL) or is
      # absent is already the probe the caller's call produced.
      if linuxLstatKind(cstring(candidate)) == 1:
        let n = linuxRealReadlink(cstring(candidate), addr target[0],
          csize_t(target.len - 1))
        if n > 0:
          emitResolutionProbe(candidate, true,
            "symlink target=" & target[0 ..< int(n)])
      resolved = candidate
      break
    let kind = linuxLstatKind(cstring(candidate))
    if kind < 0:
      # The walk stops where realpath fails: this name is part of the answer.
      emitResolutionProbe(candidate, false)
      return
    if kind == 0:
      # Not a link. The final component of a realpath walk is recorded once,
      # below or by the caller's own probe; a component on the way is
      # recorded here.
      if not isFinal:
        emitResolutionProbe(candidate, true)
      resolved = candidate
      continue
    inc hops
    if hops > LinuxMaxSymlinkHops:
      return
    let n = linuxRealReadlink(cstring(candidate), addr target[0],
      csize_t(target.len - 1))
    if n <= 0:
      return
    let link = target[0 ..< int(n)]
    sawLink = true
    emitResolutionProbe(candidate, true, "symlink target=" & link)
    if link.startsWith("/"):
      resolved = ""
    pushResolutionComponents(pending, link)
  if sawLink:
    # The walk's end: realpath's answer, or the name readlink reads. Its
    # existence is looked up rather than assumed, because readlink's last
    # component is never examined above and may well be absent.
    let final = if resolved.len == 0: "/" else: resolved
    let finalKind = linuxLstatKind(cstring(final))
    emitResolutionProbe(final, finalKind >= 0)

proc ct_linux_preload_register_resolution_observer(observer: pointer)
  {.importc, cdecl, raises: [].}
ct_linux_preload_register_resolution_observer(
  cast[pointer](repro_linux_observe_resolution))

proc repro_linux_observe_enumerate(dirfd: cint; path: cstring; rc: cint)
    {.cdecl, raises: [].} =
  ## scandir(path) returned `rc` entries (or -1): a successful one enumerated
  ## the directory, exactly what the readdir hook records per entry; a failed
  ## one is a probe of a path that is absent or unreadable.
  if bypassEvidence() or path == nil or path[0] == '\0':
    return
  ensureInitializedPreservingErrno()
  if rc < 0:
    emitProbe(path, -1.cint, dirfd)
    return
  var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
  record.path = pathForAt(dirfd, path)
  record.result = 1
  record.detail = "scandir"
  emitRecord(record)

proc repro_linux_observe_glob_scan(path, pattern: cstring)
    {.cdecl, raises: [].} =
  ## glob(3) opened `path` to match a pattern component against its entries
  ## (`glob` in linux_preload_runtime.nim). A relative path is glob's own
  ## spelling of a directory under the working directory.
  ##
  ## `pattern` is that component when the runtime could name it with
  ## certainty, and the record is then a PATTERN-SCOPED enumeration (detail
  ## `GlobPatternDetailPrefix & <component>`): the outcome depends only on
  ## which entries match the component. It holds only literals, `*` and `?`,
  ## and never a `/`. A nil `pattern` is a full enumeration, detail `glob`,
  ## which is what `opendir`/`readdir` would have recorded.
  if bypassEvidence() or path == nil or path[0] == '\0':
    return
  ensureInitializedPreservingErrno()
  var record = baseRecord(mrDirectoryEnumerate, moDirectoryEnumerate)
  record.path = pathForAt(LinuxAtFdcwd, path)
  record.result = 1
  record.detail =
    if pattern != nil and pattern[0] != '\0':
      GlobPatternDetailPrefix & $pattern
    else:
      "glob"
  emitRecord(record)

proc ct_linux_preload_register_glob_scan_observer(observer: pointer)
  {.importc, cdecl, raises: [].}
ct_linux_preload_register_glob_scan_observer(
  cast[pointer](repro_linux_observe_glob_scan))

proc repro_linux_observe_fdopendir(fd: cint; dirp: pointer)
    {.cdecl, raises: [].} =
  ## A DIR* now reads the directory `fd` names; let the readdir hook
  ## attribute its entries to that path.
  if bypassEvidence():
    return
  # The fd table holds the anchored path of every directory the shim saw
  # opened. A descriptor it did not see opened (a `dup`, which is not
  # interposed; an inherited fd; one opened inside libc) has no entry, and
  # leaving the DIR* without a path made every later `readdir` record an
  # EMPTY enumerated directory. Ask the kernel what the fd names instead, as
  # `pathForAt`'s dirfd branch and `recordRawGetdents` do.
  var path = pathForFd(fd)
  if path.len == 0:
    path = kernelPathForFd(fd)
  if path.len > 0:
    updateDirPath(dirp, cstring(path))

proc repro_linux_observe_mprotect(address: pointer; length: csize_t;
                                  prot: cint; rc: cint) {.cdecl, raises: [].} =
  ## pkey_mprotect: the same executable-lifecycle check as mprotect.
  if bypassEvidence():
    return
  ensureInitializedPreservingErrno()
  observeMprotectResult(address, length, prot, rc)

proc repro_linux_observe_localfd_create(fd: cint) {.cdecl, raises: [].} =
  ## eventfd/timerfd_create created a local channel in-tree (a local-fd create).
  if bypassEvidence():
    return
  ensureInitializedPreservingErrno()
  recordLocalFdCreate(fd)

# The operation codes `ct_mutation_observer_fn` passes; they must match the
# CT_MUTATION_* values in linux_preload_runtime.nim.
const
  MutationUnlink = 1.cint
  MutationUnlinkat = 2.cint
  MutationRmdir = 3.cint
  MutationMkdir = 4.cint
  MutationMkdirat = 5.cint
  MutationSymlink = 6.cint
  MutationSymlinkat = 7.cint
  MutationRemove = 8.cint
  MutationTruncate = 9.cint
  MutationMkdtemp = 10.cint
  MutationMkstemp = 11.cint

proc repro_linux_observe_mutation(op, dirfd: cint; path, target: cstring;
                                  arg: clong; rc: cint) {.cdecl, raises: [].} =
  ## A path-mutation call (unlink, mkdir, rmdir, symlink, remove, truncate and
  ## their *at forms) returned `rc`. `arg` is unlinkat's flags or truncate's
  ## length; `target` is a symlink's contents. See the path-mutation block
  ## above `classifyRawPathMutation` for what is recorded and why.
  if bypassEvidence() or rc != 0:
    return
  ensureInitializedPreservingErrno()
  case op
  of MutationUnlink:
    recordPathMutation(LinuxAtFdcwd, path, "unlink")
  of MutationUnlinkat:
    recordPathMutation(dirfd, path, unlinkatDetail(dirfd, cint(arg)))
  of MutationRmdir:
    recordPathMutation(LinuxAtFdcwd, path, "rmdir")
  of MutationMkdir:
    recordPathMutation(LinuxAtFdcwd, path, "mkdir")
  of MutationMkdirat:
    recordPathMutation(dirfd, path, "mkdirat dirfd=" & $dirfd)
  of MutationSymlink:
    recordPathMutation(LinuxAtFdcwd, path,
      "symlink target=" & (if target == nil: "" else: $target))
  of MutationSymlinkat:
    recordPathMutation(dirfd, path, "symlinkat dirfd=" & $dirfd &
      " target=" & (if target == nil: "" else: $target))
  of MutationRemove:
    # remove(3) is unlink, or rmdir for a directory; libc decides inside, so
    # the detail cannot say which.
    recordPathMutation(LinuxAtFdcwd, path, "remove")
  of MutationTruncate:
    recordPathTruncate(path, int64(arg), "truncate")
  of MutationMkdtemp:
    recordPathMutation(LinuxAtFdcwd, path, "mkdir mkdtemp")
  of MutationMkstemp:
    # The file mkstemp created and opened: `arg` is its descriptor, `dirfd`
    # mkostemp's extra flags (see `ct_report_mkstemp`).
    recordOpen(path, OCreat or OExcl or ORdWr or dirfd, 0o600, cint(arg))
  else:
    discard

proc ct_linux_preload_register_mutation_observer(observer: pointer)
  {.importc, cdecl, raises: [].}
ct_linux_preload_register_mutation_observer(
  cast[pointer](repro_linux_observe_mutation))

proc ct_linux_preload_register_observers(probe, enumerate, fdopendirFn,
                                         mprotectFn, createFn: pointer)
  {.importc, cdecl, raises: [].}

ct_linux_preload_register_observers(cast[pointer](repro_linux_observe_probe),
  cast[pointer](repro_linux_observe_enumerate),
  cast[pointer](repro_linux_observe_fdopendir),
  cast[pointer](repro_linux_observe_mprotect),
  cast[pointer](repro_linux_observe_localfd_create))

proc repro_hook_reaped(pid: clong; signal: cint) {.cdecl, raises: [].} =
  ## A child this process reaped through the C runtime's wait family, or
  ## through syscall(2), was killed by `signal` (`io_mon/fault_deaths`). Its parent is the only
  ## observer of that death: the monitor's reaper never sees it.
  ## A negative `signal`: a raw call reaped without a status buffer, so how
  ## the child ended cannot be known.
  if bypassEvidence():
    return
  if isDescendantFaultSignal(int(signal)):
    ensureInitializedPreservingErrno()
    emitEventLoss(faultDeathDetail(int64(pid), int(signal)))
  elif signal < 0:
    ensureInitializedPreservingErrno()
    emitEventLoss(unreadReapDetail(int64(pid)))

when sizeof(pointer) == 4:
  # ILP32 (32-bit ARM): what the large-file and 64-bit-time interpositions
  # report ("ILP32 LARGE-FILE AND 64-BIT-TIME ENTRY POINTS" in
  # linux_preload_runtime.nim). Each records exactly what the hook of its
  # plain twin records, so readdir64, mmap64, pread64 & co. and the time64
  # clocks leave the same evidence as readdir, mmap, pread and clock_gettime.
  proc repro_linux_observe_readdir(dirp: pointer) {.cdecl, raises: [].} =
    if bypassEvidence():
      return
    ensureInitializedPreservingErrno()
    emitReaddirRecord(readdirDirPath(dirp))

  proc repro_linux_observe_mmap(result: pointer; length: csize_t;
                                prot, flags, fd: cint) {.cdecl, raises: [].} =
    if bypassEvidence():
      return
    ensureInitializedPreservingErrno()
    observeMmapResult(result, length, prot, flags, fd)

  proc repro_linux_observe_fd_io(inFd, outFd: cint; bytes: clong)
      {.cdecl, raises: [].} =
    if bypassEvidence():
      return
    ensureInitializedPreservingErrno()
    if inFd >= 0:
      recordFdRead(inFd, bytes)
    if outFd >= 0:
      recordFdWrite(outFd, bytes)

  proc repro_linux_observe_time_read(which, clockId: cint)
      {.cdecl, raises: [].} =
    if bypassEvidence():
      return
    ensureInitializedPreservingErrno()
    case which
    of 0: recordTimeRead("clock_gettime:" & $clockId)
    of 1: recordTimeRead("gettimeofday")
    else: recordTimeRead("time")

  proc ct_linux_preload_register_ilp32_observers(readdirFn, mmapFn, fdIoFn,
                                                 timeReadFn: pointer)
    {.importc, cdecl, raises: [].}

  ct_linux_preload_register_ilp32_observers(
    cast[pointer](repro_linux_observe_readdir),
    cast[pointer](repro_linux_observe_mmap),
    cast[pointer](repro_linux_observe_fd_io),
    cast[pointer](repro_linux_observe_time_read))
registerOpenHook(repro_hook_open)
registerOpen64Hook(repro_hook_open64)
registerOpenatHook(repro_hook_openat)
registerOpenat64Hook(repro_hook_openat64)
registerReadHook(repro_hook_read)
registerPreadHook(repro_hook_pread)
registerReadvHook(repro_hook_readv)
registerPreadvHook(repro_hook_preadv)
registerWriteHook(repro_hook_write)
registerCloseHook(repro_hook_close)
registerStatHook(repro_hook_stat)
registerLstatHook(repro_hook_lstat)
registerOpendirHook(repro_hook_opendir)
registerReaddirHook(repro_hook_readdir)
registerClosedirHook(repro_hook_closedir)
registerFopenHook(repro_hook_fopen)
registerFopen64Hook(repro_hook_fopen64)
registerFreadHook(repro_hook_fread)
registerFcloseHook(repro_hook_fclose)
registerConnectHook(repro_hook_connect)
registerPipeHook(repro_hook_pipe)
registerReapedHook(repro_hook_reaped)
registerPipe2Hook(repro_hook_pipe2)
registerSocketpairHook(repro_hook_socketpair)
registerSendfileHook(repro_hook_sendfile)
registerCopyFileRangeHook(repro_hook_copy_file_range)
registerSpliceHook(repro_hook_splice)
registerLinkHook(repro_hook_link)
registerLinkatHook(repro_hook_linkat)
registerRenameHook(repro_hook_rename)
registerRenameatHook(repro_hook_renameat)
registerRenameat2Hook(repro_hook_renameat2)
registerDlopenHook(repro_hook_dlopen)
registerDlmopenHook(repro_hook_dlmopen)
registerDlsymHook(repro_hook_dlsym)
registerMmapHook(repro_hook_mmap)
registerMprotectHook(repro_hook_mprotect)
registerMunmapHook(repro_hook_munmap)
registerMremapHook(repro_hook_mremap)
registerGetenvHook(repro_hook_getenv)
registerUnameHook(repro_hook_uname)
registerSysconfHook(repro_hook_sysconf)
registerClockGettimeHook(repro_hook_clock_gettime)
registerGettimeofdayHook(repro_hook_gettimeofday)
registerTimeHook(repro_hook_time)
registerGetrandomHook(repro_hook_getrandom)
registerEntropyHook(repro_hook_entropy)
registerForkHook(repro_hook_fork)
registerExecveHook(repro_hook_execve)
registerPosixSpawnHook(repro_hook_posix_spawn)
registerPosixSpawnpHook(repro_hook_posix_spawnp)
registerPidfdSpawnHook(repro_hook_pidfd_spawn)
registerPidfdSpawnpHook(repro_hook_pidfd_spawnp)
registerWordexpHook(repro_hook_wordexp)
registerExitHook(repro_hook_exit)
registerRawSyscallHook(repro_hook_raw_syscall)
registerInlineRawSyscallDrain(repro_linux_drain_inline_events)
proc ct_linux_preload_register_fork_child_ready(fn: pointer)
  {.importc: "ct_linux_preload_register_fork_child_ready", raises: [].}
proc ct_linux_preload_register_before_exec(fn: pointer)
  {.importc: "ct_linux_preload_register_before_exec", raises: [].}
proc ct_linux_preload_register_next_loss(fn: pointer)
  {.importc: "ct_linux_preload_register_next_loss", raises: [].}

proc repro_linux_before_forwarded_exec() {.cdecl, raises: [].} =
  ## A hook library passes the program's exec on: write out what its function
  ## recorded after the exec hook flushed, before the image is gone.
  if shouldBypass():
    return
  drainInlineRawSyscallEvents()
  reportShimSiteLosses()
  discard repro_monitor_shim_flush()

proc repro_linux_hook_library_loss(what, name: cstring) {.cdecl, raises: [].} =
  if shouldBypass():
    return
  ensureInitializedPreservingErrno()
  emitEventLoss("hook library beside the shim: " & $what & " " & $name)

ct_linux_preload_register_fork_child_ready(cast[pointer](resumeForkChild))
ct_linux_preload_register_before_exec(
  cast[pointer](repro_linux_before_forwarded_exec))
ct_linux_preload_register_next_loss(cast[pointer](repro_linux_hook_library_loss))
registerUninjectableExecRecorder(repro_linux_record_uninjectable_exec)
# Last: every hook above is registered, so from here on a program call is
# recorded (the C note "HOOKS ARMED"). The calls that came earlier are
# reported now if the shim already records, else by its initialisation.
reproLinuxArmHooks()
reportCallsBeforeArming("armed")
retractPrearmLoss()
