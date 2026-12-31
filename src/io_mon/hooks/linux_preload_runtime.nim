when not defined(linux):
  {.error: "repro_monitor_hooks/linux_preload_runtime is Linux-only".}

import std/[algorithm, locks, os, strutils]

import stackable_hooks/platform/linux_preload
import stackable_hooks/platform/linux_raw_syscalls
import stackable_hooks/platform/linux_image_code_ranges
import io_mon/hooks/linux_arm_image
import ./linux_mapping_policy
import ./linux_excluded_image_scan
import ./linux_library_initializers
import ../exec_image_header
import ../inline_site_table

export linux_mapping_policy

# The trap signal's virtualisation (the trap signal stays the shim's for the
# life of the image): see linux_trap_signal.c's header. The
# object is named after a hash of the C source, so a C-only edit always
# rebuilds it (a plain `{.compile.}` trusts the object's newer mtime; see
# io_mon/macos_tree_guard for the failure).
import std/hashes as trapSignalHashes
const TrapSignalCHash =
  $cast[uint](trapSignalHashes.hash(staticRead("linux_trap_signal.c")))
when defined(ioMonCopyUncheckedTest):
  # Test-only: see repro_test_copy_unchecked_after.
  {.passC: "-DCT_KCOPY_TEST".}
when defined(ioMonReportCallsRaceTest):
  # Test-only: see CT_REPORT_CALLS_RACE_TEST ("THE HANDSHAKE").
  {.passC: "-DCT_REPORT_CALLS_RACE_TEST".}
{.compile: ("linux_trap_signal.c",
            "linux_trap_signal_" & TrapSignalCHash & ".o").}
# Function starts from an image's unwind table, for the pass over excluded
# images (linux_function_starts.c's header). Named after its hash for the
# same reason.
const FunctionStartsCHash =
  $cast[uint](trapSignalHashes.hash(staticRead("linux_function_starts.c")))
{.compile: ("linux_function_starts.c",
            "linux_function_starts_" & FunctionStartsCHash & ".o").}
# The syscall(2) replacement's assembly front (a child that shares the
# caller's stack runs no C): see linux_syscall_front.h. Named after a hash of
# the file and the header it instantiates, as above.
const SyscallFrontCHash = $cast[uint](trapSignalHashes.hash(
  staticRead("linux_syscall_replacement_front.c") &
  staticRead("linux_syscall_front.h")))
{.compile: ("linux_syscall_replacement_front.c",
            "linux_syscall_replacement_front_" & SyscallFrontCHash & ".o").}

const linuxPreloadBackend* = "stackable_hooks/platform/linux_preload"
const
  linuxProtWrite = 0x2
  linuxProtExec = 0x4
  linuxMapPrivate = 0x02
  linuxMapAnonymous = 0x20
  linuxInlineAnonScanMaxBytes = 64 * 1024 * 1024
static:
  doAssert compiles(currentPreloadHookDepth())
  doAssert compiles(installAbsoluteJumpPatchTransaction(nil, nil))

type
  PidT* = int32

  LinuxHookSymbol = enum
    lhsOpen, lhsOpen64, lhsOpenat, lhsOpenat64, lhsClose, lhsRead, lhsWrite,
    lhsStat, lhsLstat, lhsOpendir, lhsReaddir, lhsClosedir, lhsFork,
    lhsExecve, lhsPosixSpawn, lhsPosixSpawnp, lhsPidfdSpawn, lhsPidfdSpawnp,
    lhsWordexp, lhsFopen, lhsFopen64, lhsConnect,
    lhsDlopen, lhsDlmopen, lhsPread, lhsReadv, lhsPreadv, lhsSendfile,
    lhsCopyFileRange, lhsSplice, lhsLink, lhsLinkat, lhsRename, lhsRenameat,
    lhsRenameat2, lhsGetenv, lhsUname, lhsSysconf, lhsClockGettime,
    lhsGettimeofday, lhsTime, lhsGetrandom

  OpenContext* = object
    path*: cstring
    flags*: cint
    mode*: cint
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  OpenatContext* = object
    dirfd*: cint
    path*: cstring
    flags*: cint
    mode*: cint
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  CloseContext* = object
    fd*: cint
    result*: cint
    nextIndex: int

  ReadContext* = object
    fd*: cint
    buf*: pointer
    count*: csize_t
    result*: clong
    nextIndex: int

  PreadContext* = object
    fd*: cint
    buf*: pointer
    count*: csize_t
    offset*: clong
    result*: clong
    nextIndex: int

  ReadvContext* = object
    fd*: cint
    iov*: pointer
    iovcnt*: cint
    result*: clong
    nextIndex: int

  PreadvContext* = object
    fd*: cint
    iov*: pointer
    iovcnt*: cint
    offset*: clong
    result*: clong
    nextIndex: int

  WriteContext* = object
    fd*: cint
    buf*: pointer
    count*: csize_t
    result*: clong
    nextIndex: int

  StatContext* = object
    path*: cstring
    buf*: pointer
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  OpendirContext* = object
    path*: cstring
    result*: pointer
    nextIndex: int

  ReaddirContext* = object
    dirp*: pointer
    result*: pointer
    nextIndex: int

  ClosedirContext* = object
    dirp*: pointer
    result*: cint
    nextIndex: int

  FopenContext* = object
    path*: cstring
    mode*: cstring
    result*: pointer
    symbol: LinuxHookSymbol
    nextIndex: int

  FreadContext* = object
    data*: pointer
    size*: csize_t
    nmemb*: csize_t
    stream*: pointer
    result*: csize_t
    nextIndex: int

  FcloseContext* = object
    stream*: pointer
    result*: cint
    nextIndex: int

  ConnectContext* = object
    fd*: cint
    address*: pointer
    addrLen*: uint32
    result*: cint
    nextIndex: int

  PipeContext* = object
    ## `pipe(2)`. `fds` points at the caller's `int[2]`, filled by the
    ## real call; a hook reads it only AFTER `callNext`/`callReal` returns 0.
    fds*: ptr cint
    result*: cint
    nextIndex: int

  Pipe2Context* = object
    ## `pipe2(2)`. Separate from `PipeContext` because the extra `flags`
    ## argument is part of the ABI; the observation logic is identical.
    fds*: ptr cint
    flags*: cint
    result*: cint
    nextIndex: int

  SocketpairContext* = object
    ## `socketpair(2)`. `sv` points at the caller's `int[2]`.
    domain*: cint
    typ*: cint
    protocol*: cint
    sv*: ptr cint
    result*: cint
    nextIndex: int

  SendfileContext* = object
    outFd*: cint
    inFd*: cint
    offset*: pointer
    count*: csize_t
    result*: clong
    nextIndex: int

  CopyFileRangeContext* = object
    inFd*: cint
    offIn*: pointer
    outFd*: cint
    offOut*: pointer
    length*: csize_t
    flags*: cuint
    result*: clong
    nextIndex: int

  SpliceContext* = object
    fdIn*: cint
    offIn*: pointer
    fdOut*: cint
    offOut*: pointer
    length*: csize_t
    flags*: cuint
    result*: clong
    nextIndex: int

  LinkContext* = object
    oldPath*: cstring
    newPath*: cstring
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  LinkatContext* = object
    oldDirfd*: cint
    oldPath*: cstring
    newDirfd*: cint
    newPath*: cstring
    flags*: cint
    result*: cint
    nextIndex: int

  RenameContext* = object
    oldPath*: cstring
    newPath*: cstring
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  RenameatContext* = object
    oldDirfd*: cint
    oldPath*: cstring
    newDirfd*: cint
    newPath*: cstring
    flags*: cuint
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  DlopenContext* = object
    path*: cstring
    flags*: cint
    result*: pointer
    nextIndex: int

  DlmopenContext* = object
    namespaceId*: clong
    path*: cstring
    flags*: cint
    result*: pointer
    nextIndex: int

  DlsymContext* = object
    handle*: pointer
    name*: cstring
    result*: pointer
    nextIndex: int

  MmapContext* = object
    address*: pointer
    length*: csize_t
    prot*: cint
    flags*: cint
    fd*: cint
    offset*: clong
    result*: pointer
    nextIndex: int

  MprotectContext* = object
    address*: pointer
    length*: csize_t
    prot*: cint
    result*: cint
    nextIndex: int

  MunmapContext* = object
    address*: pointer
    length*: csize_t
    result*: cint
    nextIndex: int

  MremapContext* = object
    oldAddress*: pointer
    oldSize*: csize_t
    newSize*: csize_t
    flags*: cint
    newAddress*: pointer
    result*: pointer
    nextIndex: int

  GetenvContext* = object
    name*: cstring
    result*: cstring
    nextIndex: int

  UnameContext* = object
    buf*: pointer
    result*: cint
    nextIndex: int

  SysconfContext* = object
    name*: cint
    result*: clong
    nextIndex: int

  ClockGettimeContext* = object
    clockId*: cint
    timespecPtr*: pointer
    result*: cint
    nextIndex: int

  GettimeofdayContext* = object
    timevalPtr*: pointer
    timezonePtr*: pointer
    result*: cint
    nextIndex: int

  TimeContext* = object
    timePtr*: pointer
    result*: clong
    nextIndex: int

  GetrandomContext* = object
    buf*: pointer
    buflen*: csize_t
    flags*: cuint
    result*: clong
    nextIndex: int

  LinuxEntropySource* = enum
    ## The libc entropy entry points hooked BESIDES `getrandom` (which keeps its
    ## own context because it has three distinct entry paths: libc symbol, raw
    ## syscall and vDSO). The enum's string values are the exact names that go
    ## into the `mrNonDeterministic` record's `path`, so the recorded identity
    ## cannot drift from the symbol that was hooked.
    lesGetentropy = "getentropy"
    lesArc4random = "arc4random"
    lesArc4randomBuf = "arc4random_buf"
    lesArc4randomUniform = "arc4random_uniform"

  EntropyContext* = object
    ## One context for all four sources: they differ only in which fields are
    ## meaningful, and a hook that only records evidence reads `source` alone.
    source*: LinuxEntropySource
    buf*: pointer         ## getentropy / arc4random_buf destination
    length*: csize_t      ## getentropy / arc4random_buf byte count
    upper*: cuint         ## arc4random_uniform exclusive bound
    value*: cuint         ## arc4random / arc4random_uniform RESULT
    result*: cint         ## getentropy RESULT (0 on success, -1 on failure)
    nextIndex: int

  ForkContext* = object
    result*: PidT
    nextIndex: int

  ExecveContext* = object
    path*: cstring
    argv*: cstringArray
    envp*: cstringArray
    result*: cint
    nextIndex: int

  PosixSpawnContext* = object
    pid*: ptr PidT
    path*: cstring
    fileActions*: pointer
    attrp*: pointer
    argv*: cstringArray
    envp*: cstringArray
    result*: cint
    symbol: LinuxHookSymbol
    nextIndex: int

  WordexpContext* = object
    ## `wordexp(words, pwordexp, flags)`. glibc runs each command
    ## substitution in `words` as `/bin/sh -c`, through an internal spawn no
    ## exported spawn hook reaches.
    words*: cstring
    pwordexp*: pointer
    flags*: cint
    result*: cint
    nextIndex: int

  ExitContext* = object
    status*: cint
    nextIndex: int

  RawSyscallPatchStatus* = object
    installed*: bool
    diagnostic*: LinuxRawSyscallDiagnostic
    stage*: LinuxPatchStage
    osErrno*: cint
    target*: pointer

  InlineSyscallPatchStatus* = object
    attempted*: bool
    handlerInstalled*: bool
    patchedSites*: int
    scanDiagnostic*: LinuxRawSyscallDiagnostic
    installDiagnostic*: LinuxRawSyscallDiagnostic
    firstPatchDiagnostic*: LinuxRawSyscallDiagnostic
    firstPatchStage*: LinuxPatchStage
    firstPatchErrno*: cint
    firstPatchAddress*: uint
    thumbUnscanned*: int
      ## 32-bit ARM only: how many scanned executable mappings belong to an
      ## image that may hold Thumb-state code, which the scanner cannot cover
      ## (it recognises word-aligned ARM-state `svc #0` only). Such a mapping
      ## is a coverage gap, and the capture is graded `mcIncomplete` on it.
    firstThumbPath*: array[256, char]
      ## The first such mapping's path, with the reason the image was judged
      ## Thumb-capable, for the loss record. A fixed buffer, NOT a `string`:
      ## this object is the type of the global `inlineSyscallPatchStatus`,
      ## and a global with a GC-managed field is no longer a static C
      ## initializer -- Nim then assigns it at runtime in `NimMainInit`, which
      ## the shim's C file runs AFTER `repro_linux_monitor_constructor`, so
      ## the status the constructor stored was wiped (handler "not installed",
      ## no late patching, a loss on every dlopen) while the POD
      ## `inlineSyscallPatchAttempted` stayed true. Measured at io-mon
      ## 7a3e4c89 on both armhf and x86-64; `tests/linux/
      ## test_io_mon_shim_globals_are_static.nim` keeps every such global POD.
    imagesUnscanned*: int
      ## How many distinct file-backed executable mappings the scanner left
      ## untouched because the image's ELF section table could not be read, so
      ## its code bytes are unknown (`linuxImageCodeRanges` not `licrOk`). Each
      ## late scan re-enumerates every mapping, so a mapping is counted once
      ## (`unscannedImageAlreadyNoted`), not once per scan. The scanner
      ## decodes only `SHF_EXECINSTR` sections: a BOLT or `-z noseparate-code`
      ## image keeps `.rodata`/`.eh_frame` in its executable segment, and
      ## sweeping those bytes INT3-patched a jump-table entry of rustc 1.94.0,
      ## which then died on any crate with a `macro_rules!` (regression test
      ## `tests/linux/test_io_mon_linux_rustc_crates_under_shim`). An
      ## unreadable table is a coverage gap
      ## reported as event loss, never a reason to sweep the whole mapping.
    firstUnscannedImage*: array[256, char]
      ## The first such mapping's path with the diagnostic and errno, for the
      ## loss record. A fixed buffer for the same reason as `firstThumbPath`.
    tableServedMappings*: int
      ## How many file-backed mappings were patched from the inline site table
      ## the host handed this process (`io_mon/inline_site_table`) instead of
      ## being decoded. Each one received exactly the sites a decode would
      ## have found; the shim reports the table it used once per process.
    excludedImagesScanned*: int
      ## How many mappings of images the scan otherwise excludes
      ## (`shouldTrapExcludedImageMapping`) had their raw syscalls patched,
      ## once the process had a patched site to protect
      ## (`ensureTrapSignalGuard`).
    trapGuardRefusals*: int
      ## How many scans left every site of the program unpatched because,
      ## before the process's first site, another thread's real mask blocked
      ## the trap signal: code the shim did not see blocked it, and a site
      ## reached on that thread would have ended the process. Reported as
      ## event loss; a later scan tries again.
    trapGuardBlockedTid*: cint
      ## The first such thread, for the loss record.

  AnonymousExecutableRange = object
    start: uint
    stop: uint

  OpenHook* = proc(ctx: var OpenContext) {.raises: [].}
  OpenatHook* = proc(ctx: var OpenatContext) {.raises: [].}
  CloseHook* = proc(ctx: var CloseContext) {.raises: [].}
  ReadHook* = proc(ctx: var ReadContext) {.raises: [].}
  PreadHook* = proc(ctx: var PreadContext) {.raises: [].}
  ReadvHook* = proc(ctx: var ReadvContext) {.raises: [].}
  PreadvHook* = proc(ctx: var PreadvContext) {.raises: [].}
  WriteHook* = proc(ctx: var WriteContext) {.raises: [].}
  StatHook* = proc(ctx: var StatContext) {.raises: [].}
  OpendirHook* = proc(ctx: var OpendirContext) {.raises: [].}
  ReaddirHook* = proc(ctx: var ReaddirContext) {.raises: [].}
  ClosedirHook* = proc(ctx: var ClosedirContext) {.raises: [].}
  FopenHook* = proc(ctx: var FopenContext) {.raises: [].}
  FreadHook* = proc(ctx: var FreadContext) {.raises: [].}
  FcloseHook* = proc(ctx: var FcloseContext) {.raises: [].}
  ConnectHook* = proc(ctx: var ConnectContext) {.raises: [].}
  PipeHook* = proc(ctx: var PipeContext) {.raises: [].}
  Pipe2Hook* = proc(ctx: var Pipe2Context) {.raises: [].}
  SocketpairHook* = proc(ctx: var SocketpairContext) {.raises: [].}
  SendfileHook* = proc(ctx: var SendfileContext) {.raises: [].}
  CopyFileRangeHook* = proc(ctx: var CopyFileRangeContext) {.raises: [].}
  SpliceHook* = proc(ctx: var SpliceContext) {.raises: [].}
  LinkHook* = proc(ctx: var LinkContext) {.raises: [].}
  LinkatHook* = proc(ctx: var LinkatContext) {.raises: [].}
  RenameHook* = proc(ctx: var RenameContext) {.raises: [].}
  RenameatHook* = proc(ctx: var RenameatContext) {.raises: [].}
  DlopenHook* = proc(ctx: var DlopenContext) {.raises: [].}
  DlmopenHook* = proc(ctx: var DlmopenContext) {.raises: [].}
  DlsymHook* = proc(ctx: var DlsymContext) {.raises: [].}
  MmapHook* = proc(ctx: var MmapContext) {.raises: [].}
  MprotectHook* = proc(ctx: var MprotectContext) {.raises: [].}
  MunmapHook* = proc(ctx: var MunmapContext) {.raises: [].}
  MremapHook* = proc(ctx: var MremapContext) {.raises: [].}
  GetenvHook* = proc(ctx: var GetenvContext) {.raises: [].}
  UnameHook* = proc(ctx: var UnameContext) {.raises: [].}
  SysconfHook* = proc(ctx: var SysconfContext) {.raises: [].}
  ClockGettimeHook* = proc(ctx: var ClockGettimeContext) {.raises: [].}
  GettimeofdayHook* = proc(ctx: var GettimeofdayContext) {.raises: [].}
  TimeHook* = proc(ctx: var TimeContext) {.raises: [].}
  GetrandomHook* = proc(ctx: var GetrandomContext) {.raises: [].}
  EntropyHook* = proc(ctx: var EntropyContext) {.raises: [].}
  ForkHook* = proc(ctx: var ForkContext) {.raises: [].}
  ExecveHook* = proc(ctx: var ExecveContext) {.raises: [].}
  PosixSpawnHook* = proc(ctx: var PosixSpawnContext) {.raises: [].}
    ## Also the shape of a `pidfd_spawn{,p}` hook, whose context `pid` points
    ## at the caller's pidfd result rather than a pid.
  WordexpHook* = proc(ctx: var WordexpContext) {.raises: [].}
  ExitHook* = proc(ctx: var ExitContext) {.raises: [].}
  RawSyscallHook* = proc(number, a1, a2, a3, a4, a5, a6, result: clong;
                         inlineTrap: cint) {.raises: [].}

  OpenHookEntry = object
    priority: int
    callback: OpenHook
  OpenatHookEntry = object
    priority: int
    callback: OpenatHook
  CloseHookEntry = object
    priority: int
    callback: CloseHook
  ReadHookEntry = object
    priority: int
    callback: ReadHook
  PreadHookEntry = object
    priority: int
    callback: PreadHook
  ReadvHookEntry = object
    priority: int
    callback: ReadvHook
  PreadvHookEntry = object
    priority: int
    callback: PreadvHook
  WriteHookEntry = object
    priority: int
    callback: WriteHook
  StatHookEntry = object
    priority: int
    callback: StatHook
  OpendirHookEntry = object
    priority: int
    callback: OpendirHook
  ReaddirHookEntry = object
    priority: int
    callback: ReaddirHook
  ClosedirHookEntry = object
    priority: int
    callback: ClosedirHook
  FopenHookEntry = object
    priority: int
    callback: FopenHook
  FreadHookEntry = object
    priority: int
    callback: FreadHook
  FcloseHookEntry = object
    priority: int
    callback: FcloseHook
  ConnectHookEntry = object
    priority: int
    callback: ConnectHook
  PipeHookEntry = object
    priority: int
    callback: PipeHook
  Pipe2HookEntry = object
    priority: int
    callback: Pipe2Hook
  SocketpairHookEntry = object
    priority: int
    callback: SocketpairHook
  SendfileHookEntry = object
    priority: int
    callback: SendfileHook
  CopyFileRangeHookEntry = object
    priority: int
    callback: CopyFileRangeHook
  SpliceHookEntry = object
    priority: int
    callback: SpliceHook
  LinkHookEntry = object
    priority: int
    callback: LinkHook
  LinkatHookEntry = object
    priority: int
    callback: LinkatHook
  RenameHookEntry = object
    priority: int
    callback: RenameHook
  RenameatHookEntry = object
    priority: int
    callback: RenameatHook
  DlopenHookEntry = object
    priority: int
    callback: DlopenHook
  DlmopenHookEntry = object
    priority: int
    callback: DlmopenHook
  DlsymHookEntry = object
    priority: int
    callback: DlsymHook
  MmapHookEntry = object
    priority: int
    callback: MmapHook
  MprotectHookEntry = object
    priority: int
    callback: MprotectHook
  MunmapHookEntry = object
    priority: int
    callback: MunmapHook
  MremapHookEntry = object
    priority: int
    callback: MremapHook
  GetenvHookEntry = object
    priority: int
    callback: GetenvHook
  UnameHookEntry = object
    priority: int
    callback: UnameHook
  SysconfHookEntry = object
    priority: int
    callback: SysconfHook
  ClockGettimeHookEntry = object
    priority: int
    callback: ClockGettimeHook
  GettimeofdayHookEntry = object
    priority: int
    callback: GettimeofdayHook
  TimeHookEntry = object
    priority: int
    callback: TimeHook
  GetrandomHookEntry = object
    priority: int
    callback: GetrandomHook
  EntropyHookEntry = object
    priority: int
    callback: EntropyHook
  ForkHookEntry = object
    priority: int
    callback: ForkHook
  ExecveHookEntry = object
    priority: int
    callback: ExecveHook
  PosixSpawnHookEntry = object
    priority: int
    callback: PosixSpawnHook
  WordexpHookEntry = object
    priority: int
    callback: WordexpHook
  ExitHookEntry = object
    priority: int
    callback: ExitHook

when defined(ioMonInlineWindowTest):
  # Test-only widened windows (see CT_INLINE_WINDOW_TEST); never set by the
  # production build.
  {.emit: """
#define CT_INLINE_WINDOW_TEST 1
""".}

when defined(ioMonShimForkLockTest):
  # Test-only record-lock controls (`ct_linux_record_lock_test`); never set
  # by the production build.
  {.emit: """
#define IO_MON_SHIM_FORK_LOCK_TEST 1
""".}

{.emit: """
#define _GNU_SOURCE
#include <alloca.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <link.h>
#include <paths.h>
#include <signal.h>
#include <sys/wait.h>
#include <spawn.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/auxv.h>
#include <sys/utsname.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* The Linux shim is built for glibc only (docs/contributors/architecture.md,
 * "glibc only"). Every supported Linux target is glibc, and nothing builds or
 * tests the shim against another libc, so a path written for one would ship
 * unexercised. That has already gone wrong once: the real dlsym was found
 * through ct_resolve on a non-glibc libc, which reaches the shim's own
 * exported dlsym and recursed without end. The refusal is made here, from the
 * libc headers the compiler actually uses (<features.h>, included by every
 * header above, defines __GLIBC__), rather than from the build host, so a
 * cross or musl compiler on a glibc host is refused too. It also comes before
 * the first glibc-only type below, so the build fails with this message and
 * not with an unrelated "unknown type name". */
#ifndef __GLIBC__
#error "io-mon: the Linux shim supports glibc only; this compiler's C library is not glibc (see docs/contributors/architecture.md)"
#endif

extern char **environ;
""".}

# The exec-target classifier shared with the consumer's root spawn: see that
# file's header comment and "AN EXEC INTO AN IMAGE THE SHIM CANNOT ENTER IS
# EVENT-LOSS" below. Included (all `static`) rather than linked, so this shim
# exports no symbol of it.
{.emit: execImageIncludeDirective.}

# The syscall(2) front's kinds and clone3 layout, which the classification
# below shares with the front's assembly (linux_syscall_front.h). Included by
# absolute path, with the header's digest in the emitted text so an edit to
# it regenerates this module's C (as execImageIncludeDirective does).
const syscallFrontHeaderPath = currentSourcePath().parentDir() /
  "linux_syscall_front.h"
{.emit: "/* linux_syscall_front.h digest " &
  $trapSignalHashes.hash(staticRead(syscallFrontHeaderPath)) & " */\n" &
  "#include \"" & syscallFrontHeaderPath & "\"\n".}

{.emit: """
typedef long ssize_like_t;
typedef int (*ct_open_hook_fn)(char *, int, int);
typedef int (*ct_openat_hook_fn)(int, char *, int, int);
typedef int (*ct_close_hook_fn)(int);
typedef ssize_like_t (*ct_read_hook_fn)(int, void *, size_t);
typedef ssize_like_t (*ct_pread_hook_fn)(int, void *, size_t, long);
typedef ssize_like_t (*ct_readv_hook_fn)(int, void *, int);
typedef ssize_like_t (*ct_preadv_hook_fn)(int, void *, int, long);
typedef ssize_like_t (*ct_write_hook_fn)(int, void *, size_t);
typedef int (*ct_stat_hook_fn)(char *, void *);
typedef void *(*ct_opendir_hook_fn)(char *);
typedef void *(*ct_readdir_hook_fn)(void *);
typedef int (*ct_closedir_hook_fn)(void *);
typedef void *(*ct_fopen_hook_fn)(char *, char *);
typedef size_t (*ct_fread_hook_fn)(void *, size_t, size_t, void *);
typedef int (*ct_fclose_hook_fn)(void *);
typedef int (*ct_connect_hook_fn)(int, void *, unsigned int);
typedef int (*ct_pipe_hook_fn)(void *);
typedef int (*ct_pipe2_hook_fn)(void *, int);
typedef int (*ct_socketpair_hook_fn)(int, int, int, void *);
typedef ssize_like_t (*ct_sendfile_hook_fn)(int, int, void *, size_t);
typedef ssize_like_t (*ct_copy_file_range_hook_fn)(int, void *, int, void *,
                                                   size_t, unsigned int);
typedef ssize_like_t (*ct_splice_hook_fn)(int, void *, int, void *, size_t,
                                          unsigned int);
typedef int (*ct_link_hook_fn)(char *, char *);
typedef int (*ct_linkat_hook_fn)(int, char *, int, char *, int);
typedef int (*ct_rename_hook_fn)(char *, char *);
typedef int (*ct_renameat_hook_fn)(int, char *, int, char *);
typedef int (*ct_renameat2_hook_fn)(int, char *, int, char *, unsigned int);
typedef void *(*ct_dlopen_hook_fn)(char *, int);
typedef void *(*ct_dlmopen_hook_fn)(long, char *, int);
typedef void *(*ct_dlsym_hook_fn)(void *, char *);
typedef void *(*ct_mmap_hook_fn)(void *, size_t, int, int, int, long);
typedef int (*ct_mprotect_hook_fn)(void *, size_t, int);
typedef int (*ct_munmap_hook_fn)(void *, size_t);
typedef void *(*ct_mremap_hook_fn)(void *, size_t, size_t, int, void *);
typedef char *(*ct_getenv_hook_fn)(char *);
typedef int (*ct_uname_hook_fn)(void *);
typedef long (*ct_sysconf_hook_fn)(int);
typedef int (*ct_clock_gettime_hook_fn)(int, void *);
typedef int (*ct_gettimeofday_hook_fn)(void *, void *);
typedef long (*ct_time_hook_fn)(void *);
typedef ssize_like_t (*ct_getrandom_hook_fn)(void *, size_t, unsigned int);
/* ENTROPY-PARITY — glibc >= 2.36 exports the BSD entropy set
   (getentropy since 2.25; arc4random/arc4random_buf/arc4random_uniform since
   2.36) and real programs use it in preference to getrandom(2). The macOS shim
   has always recorded these APIs; Linux hooked only getrandom, so the SAME
   program was flagged as an entropy consumer on macOS and invisible here.
   They are hooked as four distinct symbols (not folded into getrandom) so the
   record names the API the program actually called. */
typedef int (*ct_getentropy_hook_fn)(void *, size_t);
typedef unsigned int (*ct_arc4random_hook_fn)(void);
typedef void (*ct_arc4random_buf_hook_fn)(void *, size_t);
typedef unsigned int (*ct_arc4random_uniform_hook_fn)(unsigned int);
typedef pid_t (*ct_fork_hook_fn)(void);
typedef int (*ct_execve_hook_fn)(char *, char **, char **);
typedef int (*ct_posix_spawn_hook_fn)(pid_t *, char *, void *, void *,
                                      char **, char **);
/* pidfd_spawn/pidfd_spawnp (glibc 2.39+) take posix_spawn's arguments, but
 * return a pidfd through the first one; `int *` is `pid_t *` in the type. */
typedef int (*ct_wordexp_hook_fn)(char *, void *, int);
typedef void (*ct_exit_hook_fn)(int);

typedef int (*ct_open_real_fn)(const char *, int, ...);
typedef int (*ct_openat_real_fn)(int, const char *, int, ...);
typedef int (*ct_close_real_fn)(int);
typedef ssize_t (*ct_read_real_fn)(int, void *, size_t);
typedef ssize_t (*ct_pread_real_fn)(int, void *, size_t, off_t);
typedef ssize_t (*ct_readv_real_fn)(int, const struct iovec *, int);
typedef ssize_t (*ct_preadv_real_fn)(int, const struct iovec *, int, off_t);
typedef ssize_t (*ct_write_real_fn)(int, const void *, size_t);
typedef int (*ct_stat_real_fn)(const char *, struct stat *);
typedef int (*ct_xstat_real_fn)(int, const char *, struct stat *);
typedef DIR *(*ct_opendir_real_fn)(const char *);
typedef struct dirent *(*ct_readdir_real_fn)(DIR *);
typedef int (*ct_closedir_real_fn)(DIR *);
typedef FILE *(*ct_fopen_real_fn)(const char *, const char *);
typedef size_t (*ct_fread_real_fn)(void *, size_t, size_t, FILE *);
typedef int (*ct_fclose_real_fn)(FILE *);
typedef int (*ct_connect_real_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*ct_pipe_real_fn)(int *);
typedef pid_t (*ct_waitpid_real_fn)(pid_t, int *, int);
typedef pid_t (*ct_wait4_real_fn)(pid_t, int *, int, void *);
typedef int (*ct_waitid_real_fn)(int, long, siginfo_t *, int);
/* A child this process reaped was killed by `signal` (processes killed by a
 * fault signal: docs/contributors/architecture.md). */
typedef void (*ct_reaped_hook_fn)(long pid, int signal);
typedef int (*ct_pipe2_real_fn)(int *, int);
typedef int (*ct_socketpair_real_fn)(int, int, int, int *);
typedef ssize_t (*ct_sendfile_real_fn)(int, int, off_t *, size_t);
typedef ssize_t (*ct_copy_file_range_real_fn)(int, off64_t *, int, off64_t *,
                                              size_t, unsigned int);
typedef ssize_t (*ct_splice_real_fn)(int, loff_t *, int, loff_t *, size_t,
                                     unsigned int);
typedef int (*ct_link_real_fn)(const char *, const char *);
typedef int (*ct_linkat_real_fn)(int, const char *, int, const char *, int);
typedef int (*ct_rename_real_fn)(const char *, const char *);
typedef int (*ct_renameat_real_fn)(int, const char *, int, const char *);
typedef int (*ct_renameat2_real_fn)(int, const char *, int, const char *,
                                    unsigned int);
typedef void *(*ct_dlopen_real_fn)(const char *, int);
typedef void *(*ct_dlmopen_real_fn)(Lmid_t, const char *, int);
typedef void *(*ct_dlsym_real_fn)(void *, const char *);
typedef void *(*ct_mmap_real_fn)(void *, size_t, int, int, int, off_t);
typedef int (*ct_mprotect_real_fn)(void *, size_t, int);
typedef int (*ct_munmap_real_fn)(void *, size_t);
typedef void *(*ct_mremap_real_fn)(void *, size_t, size_t, int, ...);
typedef char *(*ct_getenv_real_fn)(const char *);
typedef int (*ct_uname_real_fn)(struct utsname *);
typedef long (*ct_sysconf_real_fn)(int);
typedef int (*ct_clock_gettime_real_fn)(clockid_t, struct timespec *);
typedef int (*ct_gettimeofday_real_fn)(struct timeval *, void *);
typedef time_t (*ct_time_real_fn)(time_t *);
typedef ssize_t (*ct_getrandom_real_fn)(void *, size_t, unsigned int);
typedef int (*ct_getentropy_real_fn)(void *, size_t);
typedef unsigned int (*ct_arc4random_real_fn)(void);
typedef void (*ct_arc4random_buf_real_fn)(void *, size_t);
typedef unsigned int (*ct_arc4random_uniform_real_fn)(unsigned int);
typedef pid_t (*ct_fork_real_fn)(void);
typedef int (*ct_execve_real_fn)(const char *, char *const [], char *const []);
typedef int (*ct_execvp_real_fn)(const char *, char *const []);
typedef int (*ct_execvpe_real_fn)(const char *, char *const [], char *const []);
typedef int (*ct_fexecve_real_fn)(int, char *const [], char *const []);
typedef int (*ct_execveat_real_fn)(int, const char *, char *const [],
                                   char *const [], int);
typedef int (*ct_wordexp_real_fn)(const char *, void *, int);
typedef int (*ct_posix_spawn_real_fn)(pid_t *, const char *,
                                      const posix_spawn_file_actions_t *,
                                      const posix_spawnattr_t *,
                                      char *const [], char *const []);

static const char *ct_linux_preload_shim_env_name = NULL;

static ct_open_hook_fn ct_open_hook = NULL;
static ct_open_hook_fn ct_open64_hook = NULL;
static ct_openat_hook_fn ct_openat_hook = NULL;
static ct_openat_hook_fn ct_openat64_hook = NULL;
static ct_close_hook_fn ct_close_hook = NULL;
static ct_read_hook_fn ct_read_hook = NULL;
static ct_pread_hook_fn ct_pread_hook = NULL;
static ct_readv_hook_fn ct_readv_hook = NULL;
static ct_preadv_hook_fn ct_preadv_hook = NULL;
static ct_write_hook_fn ct_write_hook = NULL;
static ct_stat_hook_fn ct_stat_hook = NULL;
static ct_stat_hook_fn ct_lstat_hook = NULL;
static ct_opendir_hook_fn ct_opendir_hook = NULL;
static ct_readdir_hook_fn ct_readdir_hook = NULL;
static ct_closedir_hook_fn ct_closedir_hook = NULL;
static ct_fopen_hook_fn ct_fopen_hook = NULL;
static ct_fopen_hook_fn ct_fopen64_hook = NULL;
static ct_fread_hook_fn ct_fread_hook = NULL;
static ct_fclose_hook_fn ct_fclose_hook = NULL;
static ct_connect_hook_fn ct_connect_hook = NULL;
static ct_pipe_hook_fn ct_pipe_hook = NULL;
static ct_pipe2_hook_fn ct_pipe2_hook = NULL;
static ct_socketpair_hook_fn ct_socketpair_hook = NULL;
static ct_sendfile_hook_fn ct_sendfile_hook = NULL;
static ct_copy_file_range_hook_fn ct_copy_file_range_hook = NULL;
static ct_splice_hook_fn ct_splice_hook = NULL;
static ct_link_hook_fn ct_link_hook = NULL;
static ct_linkat_hook_fn ct_linkat_hook = NULL;
static ct_rename_hook_fn ct_rename_hook = NULL;
static ct_renameat_hook_fn ct_renameat_hook = NULL;
static ct_renameat2_hook_fn ct_renameat2_hook = NULL;
static ct_dlopen_hook_fn ct_dlopen_hook = NULL;
static ct_dlmopen_hook_fn ct_dlmopen_hook = NULL;
static ct_dlsym_hook_fn ct_dlsym_hook = NULL;
static ct_mmap_hook_fn ct_mmap_hook = NULL;
static ct_mprotect_hook_fn ct_mprotect_hook = NULL;
static ct_munmap_hook_fn ct_munmap_hook = NULL;
static ct_mremap_hook_fn ct_mremap_hook = NULL;
static ct_getenv_hook_fn ct_getenv_hook = NULL;
static ct_uname_hook_fn ct_uname_hook = NULL;
static ct_sysconf_hook_fn ct_sysconf_hook = NULL;
static ct_clock_gettime_hook_fn ct_clock_gettime_hook = NULL;
static ct_gettimeofday_hook_fn ct_gettimeofday_hook = NULL;
static ct_time_hook_fn ct_time_hook = NULL;
static ct_getrandom_hook_fn ct_getrandom_hook = NULL;
static ct_getentropy_hook_fn ct_getentropy_hook = NULL;
static ct_arc4random_hook_fn ct_arc4random_hook = NULL;
static ct_arc4random_buf_hook_fn ct_arc4random_buf_hook = NULL;
static ct_arc4random_uniform_hook_fn ct_arc4random_uniform_hook = NULL;
static ct_fork_hook_fn ct_fork_hook = NULL;
static ct_execve_hook_fn ct_execve_hook = NULL;
static ct_posix_spawn_hook_fn ct_posix_spawn_hook = NULL;
static ct_posix_spawn_hook_fn ct_posix_spawnp_hook = NULL;
static ct_posix_spawn_hook_fn ct_pidfd_spawn_hook = NULL;
static ct_posix_spawn_hook_fn ct_pidfd_spawnp_hook = NULL;
static ct_wordexp_hook_fn ct_wordexp_hook = NULL;
static ct_exit_hook_fn ct_exit_hook = NULL;
typedef void (*ct_raw_syscall_hook_fn)(long, long, long, long, long, long, long,
                                       long, int);
static ct_raw_syscall_hook_fn ct_raw_syscall_hook = NULL;
/* A libc syscall patch is process-wide; hook state belongs to each loaded
 * monitor. Keep the installing monitor and compatible subscribers together. */
#define CT_RAW_OWNER_ABI_V2 0x4354524157303032ULL
#include <pthread.h>
#include <linux/futex.h>
#include <sched.h>
#define CT_RAW_SUBSCRIBER_CAP 16
typedef void (*ct_raw_enqueue_fn)(long, const long *, long, int, unsigned long);
typedef void (*ct_raw_flush_fn)(void);
typedef void (*ct_library_scan_fn)(const char *);
static ct_library_scan_fn ct_library_scan;
static ct_library_scan_fn ct_library_subscriber_scan[CT_RAW_SUBSCRIBER_CAP];
static ct_library_scan_fn ct_library_owner_scan;
static ct_raw_syscall_hook_fn ct_raw_subscribers[CT_RAW_SUBSCRIBER_CAP];
static ct_raw_enqueue_fn ct_raw_subscriber_enqueue[CT_RAW_SUBSCRIBER_CAP];
static ct_raw_flush_fn ct_raw_subscriber_flush[CT_RAW_SUBSCRIBER_CAP];
static int ct_raw_subscriber_lock = 0;
static void *ct_raw_owner_target = NULL;
static void *ct_raw_owner_handle = NULL;
static void *ct_raw_self_handle = NULL;
static char *ct_raw_owner_join_reason = "not-attempted";
static char ct_raw_owner_join_image[4096];
static char ct_raw_owner_refusal[64];
char *ct_linux_preload_raw_owner_join_reason(void) {
  return ct_raw_owner_join_reason;
}
char *ct_linux_preload_raw_owner_join_image(void) {
  return ct_raw_owner_join_image;
}

#define CT_RAW_SYSCALL_EVENT_CAP 4096
#define CT_RAW_SYSCALL_SOURCE_LIBC 0
#define CT_RAW_SYSCALL_SOURCE_INLINE 1
/* TRAP-TIME CAPTURE. A trapped inline syscall is CLASSIFIED later, outside
 * signal context (`drainInlineRawSyscallEvents` in linux_preload.nim), but
 * everything the classification reads through a pointer or a descriptor is
 * taken HERE, while the trapped call's arguments still mean what they meant
 * to the kernel: the path strings, the directory a relative path was resolved
 * against (the working directory, or the directory fd's /proc/self/fd link),
 * a symbolic link's target, openat2's open_how, and the file each descriptor
 * of a read/copy named. Read later, a path pointer may name freed or reused
 * memory, or unmapped memory (a crash at exit); the working directory and the
 * descriptors may have changed. Each capture is a raw syscall or a memcpy of
 * memory the kernel just read for the same call, so it is async-signal-safe
 * and touches no allocator. The strings go to a static bump arena; one that
 * does not fit marks the event CT_RAW_CAPTURE_FAILED, which the classifier
 * reports as event-loss.
 *
 * Slots are reserved atomically and published with a release store of
 * `state`, so concurrent traps on several threads never share a slot and the
 * drain never reads a half-written one. `pid` scopes an event to the process
 * that trapped it: a fork child inherits a copy of the buffer, and a vfork
 * child shares it, and neither may classify (or claim) the parent's events. */
#define CT_RAW_ARENA_CAP (2ul << 20)
#define CT_RAW_CAPTURE_PATH_MAX 4096
#define CT_RAW_CAP_BASE 0   /* directory a relative path was resolved against */
#define CT_RAW_CAP_PATH 1   /* the pathname argument, as passed */
#define CT_RAW_CAP_TARGET 2 /* symlink(at)'s target */
#define CT_RAW_CAP_FD0 3    /* /proc/self/fd link of the first descriptor */
#define CT_RAW_CAP_FD1 4    /* ... of the second (sendfile/copy/splice) */
#define CT_RAW_CAP_NEW_PATH 5 /* renameat2 destination pathname */
#define CT_RAW_CAP_NEW_BASE 6 /* its independently captured directory base */
#define CT_RAW_CAP_SLOTS 7
#define CT_RAW_CAPTURE_NONE 0
#define CT_RAW_CAPTURE_OK 1
#define CT_RAW_CAPTURE_FAILED 2
#define CT_RAW_EVENT_FREE 0
#define CT_RAW_EVENT_READY 1
#define CT_RAW_EVENT_DRAINED 2
struct ct_raw_syscall_event {
  long nr;
  long args[6];
  long result;
  int source;
  unsigned long address;
  int pid;
  int state;
  int capture;
  int cap_mask;
  unsigned long cap_off[CT_RAW_CAP_SLOTS];
  unsigned long cap_len[CT_RAW_CAP_SLOTS];
  int how_set;
  unsigned long long how_flags;
  unsigned long long how_mode;
  /* A successful fork / vfork / clone / clone3 in its creator: the class of
   * child it made (CT_RAW_CHILD_*), decided when it trapped. */
  int child_class;
  /* A wait4 / waitid that reaped a child killed by a signal: the child and
   * the signal, read from the status the kernel wrote, when it trapped. */
  long reaped_pid;
  int reaped_signal;
};
static struct ct_raw_syscall_event ct_raw_syscall_events[CT_RAW_SYSCALL_EVENT_CAP];
static long ct_raw_syscall_event_reserved = 0;
static volatile sig_atomic_t ct_raw_syscall_event_overflow_value = 0;
static char ct_raw_capture_arena[CT_RAW_ARENA_CAP];
static unsigned long ct_raw_capture_arena_used = 0;

static ct_open_real_fn real_open_ptr = NULL;
static ct_open_real_fn real_open64_ptr = NULL;
static ct_openat_real_fn real_openat_ptr = NULL;
static ct_openat_real_fn real_openat64_ptr = NULL;
static ct_close_real_fn real_close_ptr = NULL;
static ct_read_real_fn real_read_ptr = NULL;
static ct_pread_real_fn real_pread_ptr = NULL;
static ct_pread_real_fn real_pread64_ptr = NULL;
static ct_readv_real_fn real_readv_ptr = NULL;
static ct_preadv_real_fn real_preadv_ptr = NULL;
static ct_preadv_real_fn real_preadv64_ptr = NULL;
static ct_write_real_fn real_write_ptr = NULL;
static ct_stat_real_fn real_stat_ptr = NULL;
static ct_stat_real_fn real_lstat_ptr = NULL;
static ct_xstat_real_fn real_xstat_ptr = NULL;
static ct_xstat_real_fn real_lxstat_ptr = NULL;
static ct_opendir_real_fn real_opendir_ptr = NULL;
static ct_readdir_real_fn real_readdir_ptr = NULL;
static ct_closedir_real_fn real_closedir_ptr = NULL;
typedef int (*ct_system_real_fn)(const char *);
typedef FILE *(*ct_popen_real_fn)(const char *, const char *);
typedef int (*ct_pclose_real_fn)(FILE *);
static ct_system_real_fn real_system_ptr = NULL;
static ct_popen_real_fn real_popen_ptr = NULL;
static ct_pclose_real_fn real_pclose_ptr = NULL;
static ct_fopen_real_fn real_fopen_ptr = NULL;
static ct_fopen_real_fn real_fopen64_ptr = NULL;
static ct_fread_real_fn real_fread_ptr = NULL;
static ct_fclose_real_fn real_fclose_ptr = NULL;
static ct_connect_real_fn real_connect_ptr = NULL;
static ct_pipe_real_fn real_pipe_ptr = NULL;
static ct_waitpid_real_fn real_waitpid_ptr = NULL;
static ct_wait4_real_fn real_wait4_ptr = NULL;
static ct_waitid_real_fn real_waitid_ptr = NULL;
static ct_reaped_hook_fn ct_reaped_hook = NULL;
static ct_pipe2_real_fn real_pipe2_ptr = NULL;
static ct_socketpair_real_fn real_socketpair_ptr = NULL;
static ct_sendfile_real_fn real_sendfile_ptr = NULL;
static ct_copy_file_range_real_fn real_copy_file_range_ptr = NULL;
static ct_splice_real_fn real_splice_ptr = NULL;
static ct_link_real_fn real_link_ptr = NULL;
static ct_linkat_real_fn real_linkat_ptr = NULL;
static ct_rename_real_fn real_rename_ptr = NULL;
static ct_renameat_real_fn real_renameat_ptr = NULL;
static ct_renameat2_real_fn real_renameat2_ptr = NULL;
static ct_dlopen_real_fn real_dlopen_ptr = NULL;
static ct_dlmopen_real_fn real_dlmopen_ptr = NULL;
static ct_dlsym_real_fn real_dlsym_ptr = NULL;
static ct_mmap_real_fn real_mmap_ptr = NULL;
static ct_mprotect_real_fn real_mprotect_ptr = NULL;
static ct_munmap_real_fn real_munmap_ptr = NULL;
static ct_mremap_real_fn real_mremap_ptr = NULL;
static ct_getenv_real_fn real_getenv_ptr = NULL;
static ct_uname_real_fn real_uname_ptr = NULL;
static ct_sysconf_real_fn real_sysconf_ptr = NULL;
static ct_clock_gettime_real_fn real_clock_gettime_ptr = NULL;
static ct_gettimeofday_real_fn real_gettimeofday_ptr = NULL;
static ct_time_real_fn real_time_ptr = NULL;
static ct_getrandom_real_fn real_getrandom_ptr = NULL;
static ct_getentropy_real_fn real_getentropy_ptr = NULL;
static ct_arc4random_real_fn real_arc4random_ptr = NULL;
static ct_arc4random_buf_real_fn real_arc4random_buf_ptr = NULL;
static ct_arc4random_uniform_real_fn real_arc4random_uniform_ptr = NULL;
static ct_fork_real_fn real_fork_ptr = NULL;
static ct_execve_real_fn real_execve_ptr = NULL;
static ct_execvp_real_fn real_execvp_ptr = NULL;
static ct_execvpe_real_fn real_execvpe_ptr = NULL;
static ct_fexecve_real_fn real_fexecve_ptr = NULL;
static ct_execveat_real_fn real_execveat_ptr = NULL;
static ct_posix_spawn_real_fn real_posix_spawn_ptr = NULL;
static ct_posix_spawn_real_fn real_posix_spawnp_ptr = NULL;
static ct_posix_spawn_real_fn real_pidfd_spawn_ptr = NULL;
static ct_posix_spawn_real_fn real_pidfd_spawnp_ptr = NULL;
static ct_wordexp_real_fn real_wordexp_ptr = NULL;

/* Entry points that are only OBSERVED (no hook chain): the real call runs,
 * then one observer callback records what it means. See "OBSERVE-ONLY
 * INTERPOSITIONS" below. */
typedef int (*ct_access_real_fn)(const char *, int);
typedef int (*ct_faccessat_real_fn)(int, const char *, int, int);
typedef ssize_t (*ct_readlink_real_fn)(const char *, char *, size_t);
typedef ssize_t (*ct_readlinkat_real_fn)(int, const char *, char *, size_t);
typedef char *(*ct_realpath_real_fn)(const char *, char *);
typedef char *(*ct_canonicalize_real_fn)(const char *);
typedef int (*ct_scandir_real_fn)(const char *, void *, void *, void *);
typedef DIR *(*ct_fdopendir_real_fn)(int);
typedef int (*ct_statx_real_fn)(int, const char *, int, unsigned int, void *);
typedef int (*ct_fstatat_real_fn)(int, const char *, void *, int);
typedef int (*ct_pkey_mprotect_real_fn)(void *, size_t, int, int);
typedef char *(*ct_realpath_chk_real_fn)(const char *, char *, size_t);
typedef int (*ct_eventfd_real_fn)(unsigned int, int);
typedef int (*ct_timerfd_create_real_fn)(int, int);
typedef ssize_t (*ct_readlink_chk_real_fn)(const char *, char *, size_t, size_t);
typedef ssize_t (*ct_readlinkat_chk_real_fn)(int, const char *, char *, size_t,
                                             size_t);
static ct_access_real_fn real_access_ptr = NULL;
static ct_faccessat_real_fn real_faccessat_ptr = NULL;
static ct_readlink_real_fn real_readlink_ptr = NULL;
static ct_readlinkat_real_fn real_readlinkat_ptr = NULL;
static ct_realpath_real_fn real_realpath_ptr = NULL;
static ct_canonicalize_real_fn real_canonicalize_file_name_ptr = NULL;
static ct_scandir_real_fn real_scandir_ptr = NULL;
static ct_scandir_real_fn real_scandir64_ptr = NULL;
/* glob/glob64 (see the glob interposition below). On LP64 glibc glob_t and
 * glob64_t share one layout, so one pointer type serves both. */
typedef int (*ct_glob_real_fn)(const char *, int, int (*)(const char *, int),
                               glob_t *);
static ct_glob_real_fn real_glob_ptr = NULL;
static ct_glob_real_fn real_glob64_ptr = NULL;
static ct_fdopendir_real_fn real_fdopendir_ptr = NULL;
static ct_statx_real_fn real_statx_ptr = NULL;
static ct_fstatat_real_fn real_fstatat_ptr = NULL;
static ct_fstatat_real_fn real_fstatat64_ptr = NULL;
static ct_pkey_mprotect_real_fn real_pkey_mprotect_ptr = NULL;
static ct_realpath_chk_real_fn real_realpath_chk_ptr = NULL;
static ct_eventfd_real_fn real_eventfd_ptr = NULL;
static ct_timerfd_create_real_fn real_timerfd_create_ptr = NULL;
static ct_readlink_chk_real_fn real_readlink_chk_ptr = NULL;
static ct_readlinkat_chk_real_fn real_readlinkat_chk_ptr = NULL;
typedef int (*ct_unlink_real_fn)(const char *);
typedef int (*ct_unlinkat_real_fn)(int, const char *, int);
typedef int (*ct_mkdir_real_fn)(const char *, mode_t);
typedef int (*ct_mkdirat_real_fn)(int, const char *, mode_t);
typedef int (*ct_symlink_real_fn)(const char *, const char *);
typedef int (*ct_symlinkat_real_fn)(const char *, int, const char *);
typedef int (*ct_truncate_real_fn)(const char *, off_t);
typedef int (*ct_creat_real_fn)(const char *, mode_t);
static ct_unlink_real_fn real_unlink_ptr = NULL;
static ct_unlinkat_real_fn real_unlinkat_ptr = NULL;
static ct_unlink_real_fn real_rmdir_ptr = NULL;
static ct_unlink_real_fn real_remove_ptr = NULL;
static ct_mkdir_real_fn real_mkdir_ptr = NULL;
static ct_mkdirat_real_fn real_mkdirat_ptr = NULL;
static ct_symlink_real_fn real_symlink_ptr = NULL;
static ct_symlinkat_real_fn real_symlinkat_ptr = NULL;
static ct_truncate_real_fn real_truncate_ptr = NULL;
static ct_creat_real_fn real_creat_ptr = NULL;
typedef int (*ct_mkstemp_real_fn)(char *);
typedef int (*ct_mkostemp_real_fn)(char *, int);
typedef int (*ct_mkstemps_real_fn)(char *, int);
typedef int (*ct_mkostemps_real_fn)(char *, int, int);
typedef char *(*ct_mkdtemp_real_fn)(char *);
static ct_mkstemp_real_fn real_mkstemp_ptr = NULL;
static ct_mkostemp_real_fn real_mkostemp_ptr = NULL;
static ct_mkstemps_real_fn real_mkstemps_ptr = NULL;
static ct_mkostemps_real_fn real_mkostemps_ptr = NULL;
static ct_mkdtemp_real_fn real_mkdtemp_ptr = NULL;

/* ILP32 (32-bit ARM): the large-file and 64-bit-time entry points get their
 * own interpositions (see "ILP32 LARGE-FILE AND 64-BIT-TIME ENTRY POINTS"
 * below); these are the real functions they forward to. */
#if !defined(__LP64__) && defined(__GLIBC__)
typedef int (*ct_ilp32_path_buf_fn)(const char *, void *);
typedef int (*ct_ilp32_at_path_buf_fn)(int, const char *, void *, int);
typedef void *(*ct_ilp32_readdir64_fn)(void *);
typedef void *(*ct_ilp32_mmap64_fn)(void *, size_t, int, int, int, long long);
typedef ssize_t (*ct_ilp32_pread64_fn)(int, void *, size_t, long long);
typedef ssize_t (*ct_ilp32_preadv64_fn)(int, const struct iovec *, int,
                                        long long);
typedef ssize_t (*ct_ilp32_sendfile64_fn)(int, int, long long *, size_t);
typedef int (*ct_ilp32_truncate64_fn)(const char *, long long);
typedef int (*ct_ilp32_clock_gettime64_fn)(int, void *);
typedef int (*ct_ilp32_gettimeofday64_fn)(void *, void *);
typedef long long (*ct_ilp32_time64_fn)(void *);
static ct_ilp32_path_buf_fn real_stat64_ptr = NULL;
static ct_ilp32_path_buf_fn real_lstat64_ptr = NULL;
static ct_ilp32_path_buf_fn real_stat64_time64_ptr = NULL;
static ct_ilp32_path_buf_fn real_lstat64_time64_ptr = NULL;
static ct_ilp32_at_path_buf_fn real_fstatat64_time64_ptr = NULL;
static ct_ilp32_readdir64_fn real_readdir64_ptr = NULL;
static ct_ilp32_mmap64_fn real_mmap64_ptr = NULL;
static ct_ilp32_pread64_fn real_ilp32_pread64_ptr = NULL;
static ct_ilp32_preadv64_fn real_ilp32_preadv64_ptr = NULL;
static ct_ilp32_sendfile64_fn real_sendfile64_ptr = NULL;
static ct_ilp32_truncate64_fn real_truncate64_ptr = NULL;
static ct_creat_real_fn real_creat64_ptr = NULL;
static ct_mkstemp_real_fn real_mkstemp64_ptr = NULL;
static ct_mkostemp_real_fn real_mkostemp64_ptr = NULL;
static ct_mkstemps_real_fn real_mkstemps64_ptr = NULL;
static ct_mkostemps_real_fn real_mkostemps64_ptr = NULL;
static ct_glob_real_fn real_glob64_time64_ptr = NULL;
static ct_ilp32_clock_gettime64_fn real_clock_gettime64_ptr = NULL;
static ct_ilp32_gettimeofday64_fn real_gettimeofday64_ptr = NULL;
static ct_ilp32_time64_fn real_time64_ptr = NULL;
#endif

#define CT_INLINE_SYSCALL_SITE_CAP 4096
static unsigned long ct_inline_syscall_sites[CT_INLINE_SYSCALL_SITE_CAP];
/* Up to CT_INLINE_SYSCALL_TAIL_BYTES bytes that followed each site's two
 * patched bytes when it was recorded, and how many were taken. A site is only
 * a real patch while those bytes still follow it
 * (ct_linux_inline_syscall_site_tail_matches). */
#define CT_INLINE_SYSCALL_TAIL_BYTES 4
static unsigned char ct_inline_syscall_tails[CT_INLINE_SYSCALL_SITE_CAP]
                                            [CT_INLINE_SYSCALL_TAIL_BYTES];
static unsigned char ct_inline_syscall_tail_lens[CT_INLINE_SYSCALL_SITE_CAP];
static volatile sig_atomic_t ct_inline_syscall_site_count_value = 0;
/* An index from a site's address to its registry entry (entry + 1; 0 is an
 * empty slot), open addressing with linear probing. Twice the registry's
 * capacity, so it is never more than half full: every entry is inserted at
 * most once, and an entry is never reused or emptied. It makes a lookup O(1), which
 * a scan needs for every site it visits, even once the registry is full: a
 * second shim image alone offers ~389,000 sites. */
#define CT_INLINE_SYSCALL_SITE_HASH_SLOTS (2 * CT_INLINE_SYSCALL_SITE_CAP)
static long ct_inline_syscall_site_hash[CT_INLINE_SYSCALL_SITE_HASH_SLOTS];
static volatile sig_atomic_t ct_inline_syscall_trap_count_value = 0;
static volatile sig_atomic_t ct_inline_syscall_failure_count_value = 0;
static volatile sig_atomic_t ct_inline_syscall_last_nr_value = -1;
static volatile sig_atomic_t ct_inline_syscall_overflow_value = 0;
static volatile unsigned long ct_inline_syscall_last_address_value = 0;

extern void *stackable_linux_preload_resolve_next(const char *name);
extern int stackable_linux_preload_hooks_allowed(void);
extern int stackable_linux_preload_current_depth(void);
extern void stackable_linux_preload_enter_hook(void);
extern void stackable_linux_preload_exit_hook(void);
/* The raw-syscall substrate below lives in nim-stackable-hooks'
 * ``platform/linux_raw_syscalls.nim``, whose ``{.emit.}`` body is guarded by
 * ``when defined(linux) and (defined(amd64) or defined(arm))``: x86-64 uses
 * `syscall` (`0f 05`) + INT3, and 32-bit ARM (armhf) uses `svc #0` + an
 * undefined instruction (UDF -> SIGILL). On any OTHER Linux architecture NONE
 * of these symbols exist, and the module's ``linuxRawSyscallSupported()``
 * reports ``lrsUnsupportedArchitecture``.
 *
 * The Nim side of this file already honours that predicate:
 * ``installRawSyscallWrapperPatch`` and ``installInlineSyscallPatches`` both
 * return early when ``linuxRawSyscallSupported() != lrsOk``, so on e.g. aarch64
 * the substrate is never *used*. But a runtime guard does not stop the C below
 * from being COMPILED and REFERENCING the symbols, and
 * ``librepro_monitor_shim.so`` is consumed via ``LD_PRELOAD`` — which binds
 * every undefined symbol eagerly. The result on ``eph-linux-arm64`` was that
 * the very first monitored process died before ``main``:
 *
 *   repro: symbol lookup error: .../build/lib/librepro_monitor_shim.so:
 *     undefined symbol: stackable_linux_chain_sigtrap
 *
 * So the reference has to disappear at COMPILE time, not merely go untaken at
 * run time. ``__x86_64__`` and ``__arm__`` are the C-preprocessor spellings of
 * Nim's ``amd64`` / ``arm`` defines, keeping this guard aligned with the
 * producing module's. Every entry point the Nim ``importc``s below still exists
 * on an unsupported architecture — the stubs just never touch the absent
 * substrate. */
#if defined(__x86_64__) || defined(__arm__)
extern long stackable_linux_raw_syscall6(long nr, long a1, long a2, long a3,
                                         long a4, long a5, long a6);
struct stackable_linux_syscall_regs {
  long nr;
  long args[6];
  long result;
  unsigned long trap_rip;
  unsigned long syscall_address;
  unsigned long resume_rip;
};
extern int stackable_linux_capture_syscall_regs_from_ucontext(
    void *ucontext_ptr, struct stackable_linux_syscall_regs *out);
extern long stackable_linux_replay_syscall_regs(
    const struct stackable_linux_syscall_regs *regs);
extern int stackable_linux_write_syscall_result_to_ucontext(
    void *ucontext_ptr, long result, unsigned long resume_rip);
extern int stackable_linux_chain_sigtrap(int signum, void *siginfo_ptr,
                                         void *ucontext_ptr);
#endif /* __x86_64__ || __arm__ */

/* linux_trap_signal.c: the program's virtual view of the trap signal (see
 * that file's header: the trap signal stays the shim's for the life of the
 * image). */
#define CT_TRAPSIG_HANDLED 0
#define CT_TRAPSIG_DIE 1
#define CT_TRAPSIG_INACTIVE 2
struct ct_trapsig_exec_state { int blocked; int ignored; };
extern void ct_trapsig_prime(void) __attribute__((visibility("hidden")));
extern int ct_trapsig_deliver(int signum, siginfo_t *info, void *ucontext)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_die(int signum) __attribute__((visibility("hidden")));
extern int ct_trapsig_filter_syscall(long nr, const long *args, long *result,
                                     void *ucontext)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_exec_prepare(struct ct_trapsig_exec_state *state)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_exec_failed(const struct ct_trapsig_exec_state *state)
    __attribute__((visibility("hidden")));
extern const posix_spawnattr_t *ct_trapsig_spawn_attr(
    const posix_spawnattr_t *attr, posix_spawnattr_t *storage)
    __attribute__((visibility("hidden")));
extern int ct_trapsig_shell_prepare(void) __attribute__((visibility("hidden")));
extern void ct_trapsig_shell_done(int blocked) __attribute__((visibility("hidden")));
/* A clone that gives a child sharing this memory a TLS of its own: the
 * creator's virtual trap bit is carried to the child (linux_trap_signal.c,
 * "A raw clone with a TLS of its own"). `before` runs in the creator before
 * the call; `after` runs only where the creator returns (it ignores a 0). */
extern void ct_trapsig_clone_before(long nr, const long *args)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_clone_after(long nr, const long *args, long result)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_libc_clone_before(int flags, void *tls)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_libc_clone_after(int flags, void *tls, long result)
    __attribute__((visibility("hidden")));

/* system and wordexp wait for their shell, and the wait is a cancellation
 * point (POSIX allows popen to be one too): a thread cancelled there unwinds
 * past the wrapper's ct_trapsig_shell_done, so the same undo is registered
 * as a cleanup handler (pthread_cleanup_push). Without it the thread would
 * run the program's own cleanup handlers and destructors with the trap
 * signal blocked for real, and the first patched site among them would
 * kill the process. */
static void ct_trapsig_shell_cleanup(void *blocked) {
  ct_trapsig_shell_done(*(int *)blocked);
}
#if defined(__x86_64__)
extern int ct_trapsig_active(void) __attribute__((visibility("hidden")));
extern int ct_trapsig_set_would_block_trap(long how, long set)
    __attribute__((visibility("hidden")));
extern int ct_trapsig_stub_mask_begin(const long *args, int *old_v,
                                      int *new_v, long *set_override)
    __attribute__((visibility("hidden")));
extern long ct_trapsig_stub_slot_release(long value)
    __attribute__((visibility("hidden")));
extern long ct_trapsig_stub_mask_end(const long *args, long result,
                                     int old_v, int new_v)
    __attribute__((visibility("hidden")));
extern int ct_trapsig_stub_wait_begin(long nr, const long *args, int *saved,
                                      long *override, int *override_arg)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_stub_wait_end(int saved)
    __attribute__((visibility("hidden")));
extern int ct_trapsig_stub_trap_wait_begin(const long *args)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_stub_trap_wait_end(void)
    __attribute__((visibility("hidden")));
extern void ct_trapsig_before_sigreturn(unsigned long sp)
    __attribute__((visibility("hidden")));
#endif

/* Provided by shim/linux_preload.nim. Async-signal-safe: writes the
 * batched read frames + the pre-encoded committed marker via raw
 * SYS_write, then fsync/close via raw syscalls, and marks the slot
 * closed. Safe to call from a SIGTRAP handler that is about to replay
 * an inline-asm SYS_exit_group / SYS_exit — retires the pending
 * read-tail sentinel so mergeFragments does not inject a synthetic
 * kill-before-flush event-loss (the SIGTRAP-flush wiring). No-op when the slot
 * is not open (e.g. shim not initialised) so the handler stays safe on
 * every code path. */
extern void repro_linux_sig_safe_flush(void);
/* Provided by shim/linux_preload.nim beside it: the same flush for an image
 * a signal is about to terminate. It first reports trapped inline events
 * still queued (ct_linux_report_inline_events_at_signal_death) and writes
 * the committed marker only when nothing is left unreported. Weak: a hook
 * library that builds this runtime without the shim supplies only
 * repro_linux_sig_safe_flush, and a strong reference here left it with an
 * undefined symbol at load. Without it the trap handler still reports the
 * queued inline events itself before the plain flush; only the shim's
 * fragment second channel and its withheld marker are absent. */
extern void repro_linux_sig_safe_flush_at_signal_death(void)
    __attribute__((weak));
/* Provided by shim/linux_preload.nim (Nim exportc, hence weak, as for
 * repro_linux_sig_safe_note_signal below): the calling thread's fragment slot,
 * read as plain data. Async-signal-safe. */
extern int repro_linux_sig_safe_slot_is_open(void) __attribute__((weak));
extern int repro_linux_sig_safe_slot_fd(void) __attribute__((weak));
extern int repro_linux_sig_safe_slot_identity_matches(void)
    __attribute__((weak));
/* Provided by writer.nim (weak for the same reason): publish the pre-encoded
 * event-loss element into the shared-memory dependency set without growing
 * it, or bump its growth-failure counter. Needs no file descriptor and is
 * async-signal-safe. 1 when the capture will now read incomplete. */
extern int repro_dep_set_signal_loss(void) __attribute__((weak));
/* Provided by shim/linux_preload.nim beside the flush: records the signal a
 * dying image is about to be terminated by (deep kill diagnostics). Weak: it is a Nim
 * exportc proc, hidden in the shim's dynamic table, so a program that links
 * this runtime against the built shim
 * (tests/helpers/owned_capture_environment_body.nim) cannot resolve it and
 * failed to link. Inside the shim it binds at link time as before. */
extern void repro_linux_sig_safe_note_signal(long signum) __attribute__((weak));

/* A raw fork-like call (fork, or clone/clone3 without CLONE_VM) creates a
 * process that runs no atfork handlers: it inherits every shim lock another
 * thread held at that instant, and recording anything there can wait on such
 * a lock forever. The libc fork hook samples whether the parent is
 * single-threaded and, when it is not, makes the child skip monitor
 * bookkeeping until exec (repro_hook_fork). These callbacks, registered by
 * linux_preload.nim, give the raw path the same treatment. */
typedef int (*ct_raw_fork_sample_fn)(void);
typedef void (*ct_raw_fork_child_fn)(int parentSingleThreaded);
static ct_raw_fork_sample_fn ct_raw_fork_sample = NULL;
static ct_raw_fork_child_fn ct_raw_fork_child = NULL;
static long ct_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
                            long a5, long a6);
static int ct_raw_fork_reset_pid = 0;
static int ct_raw_subscriber_fork_pid = 0;
void ct_linux_preload_register_raw_fork(ct_raw_fork_sample_fn sample,
                                        ct_raw_fork_child_fn child) {
  ct_raw_fork_sample = sample;
  ct_raw_fork_child = child;
}

/* A clone with CLONE_VM but neither CLONE_THREAD nor CLONE_VFORK creates a
 * PROCESS that shares the caller's memory and runs at once, without exec.
 * It runs no fork-child notification (it shares the parent's live state),
 * so it cannot write its own tree-ledger entry, and it can outlive the
 * root. Its creator writes the entry instead, before clone returns to it
 * (and so before the root can exit): ct_linux_preload_register_vm_process.
 * A CLONE_VFORK child suspends its parent until it execs or exits, and the
 * exec'd image writes its own entry; a CLONE_THREAD child is a thread.
 *
 * The child is already running while its creator writes the entry, in the
 * creator's memory and, without CLONE_SETTLS, on the creator's TLS too. So
 * the write enters no hook bookkeeping (no hook depth, no `disabled`, no
 * errno): the callback issues raw system calls only, and a hook the child
 * runs meanwhile sees the shim exactly as it was. That also makes it
 * async-signal-safe and reentrant, so it needs no hooks-allowed gate, which
 * would have dropped the entry silently when the clone came from inside a
 * hook (a V2 subscriber's report, ct_linux_preload_raw_enqueue_v1). */
typedef void (*ct_vm_process_parent_fn)(long child_pid);
static ct_vm_process_parent_fn ct_vm_process_parent = NULL;
void ct_linux_preload_register_vm_process(ct_vm_process_parent_fn fn) {
  ct_vm_process_parent = fn;
}

static int ct_clone_flags_make_vm_process(unsigned long long flags) {
  return (flags & CLONE_VM) != 0 && (flags & CLONE_THREAD) == 0 &&
         (flags & CLONE_VFORK) == 0;
}

extern int ct_linux_preload_image_active(void)
    __attribute__((weak, visibility("hidden")));
static void ct_report_vm_process(void);
static void ct_note_vm_process_parent(long child_pid) {
  if (child_pid <= 0 || ct_vm_process_parent == NULL) return;
  /* A standing-down image leaves the entry to the active one, which sees the
   * same call (its interposers or its trap handler). */
  if (ct_linux_preload_image_active != NULL && !ct_linux_preload_image_active())
    return;
  ct_report_vm_process();
  ct_vm_process_parent(child_pid);
}

/* Reads the first `n` bytes of a clone3 call's struct clone_args BEFORE
 * the kernel has accepted it, so the pointer is still the program's word
 * alone: copied through the kernel, a bad one makes this return -1 (the
 * call then fails in the kernel with EFAULT, as it does unmonitored)
 * instead of faulting inside the shim. process_vm_readv on the calling
 * process always passes the kernel's access check (same thread group;
 * ptrace(2) "Ptrace access mode checking"); where a seccomp filter refuses
 * it, the copy goes through a pipe made for it (ct_kernel_copy below).
 * When no copy can be made it returns CT_CLONE_ARGS_UNCHECKED: the block
 * is never read by the shim itself, and the call fails with ENOMEM, never
 * issued, since its flags decide where it may be issued. errno is not
 * touched (raw system calls). */
#define CT_CLONE_ARGS_UNCHECKED (-2)
/* A PROGRAM POINTER IS COPIED THROUGH THE KERNEL (architecture.md, "A
 * program pointer is copied through the kernel"). The shim never
 * dereferences a program pointer the kernel would refuse; it returns the
 * kernel's error. Its copies go through process_vm_readv / process_vm_writev
 * on the calling process, which always pass the kernel's access check (same
 * thread group; ptrace(2) "Ptrace access mode checking"). Where a seccomp
 * filter refuses those, ct_kernel_copy copies through a pipe made for the
 * copy (pipe2, O_CLOEXEC | O_NONBLOCK): write(from) reads the source and
 * read(to) writes the target, each refused with EFAULT by the kernel when
 * its pointer is bad. At most CT_KCOPY_MAX bytes, far below PIPE_BUF, so a
 * transfer is never split or blocked; a short one counts as a refused
 * pointer. Before each transfer, and before each close, the descriptor must
 * still be that pipe (fstat: a FIFO with the device and inode the pipe had),
 * so a copy never moves program bytes into a file a program thread reopened
 * under the same number, and never closes the program's descriptor. The
 * stat buffer is a raw scratch mapping, not the stack, which a hook shares
 * with the calling thread (test_io_mon_shim_static_tls_small_stack_threads).
 * Returns 0, -EFAULT, or CT_KCOPY_UNCHECKED when no copy could be made (no
 * descriptor, no mapping, fstat refused): that is reported as an event loss
 * (ct_linux_report_copy_unchecked), and each caller decides what the call
 * does without the copy. Raw system calls only: errno is untouched, and it
 * is safe in the trap handler. Defined here for every architecture; the
 * trap backend (linux_trap_signal.c) uses it too. */
#define CT_KCOPY_UNCHECKED 1 /* == linux_trap_signal.c's CT_COPY_UNCHECKED */
#define CT_KCOPY_MAX 128
""".}

# The raw fstat and pread64, whose system call or argument registers differ
# on 32-bit ARM, and the exec-target classifier's file access made of them:
# a header, so that a test can run them under qemu-arm on their own
# (tests/linux/test_io_mon_linux_arm_raw_file_io.nim). Included by absolute
# path with its digest, as linux_syscall_front.h above.
const rawFileIoHeaderPath = currentSourcePath().parentDir() /
  "linux_raw_file_io.h"
{.emit: "/* linux_raw_file_io.h digest " &
  $trapSignalHashes.hash(staticRead(rawFileIoHeaderPath)) & " */\n" &
  "#include \"" & rawFileIoHeaderPath & "\"\n".}

{.emit: """
static char *ct_proc_scratch_map(unsigned long size);
static void ct_proc_scratch_unmap(char *p, unsigned long size);
void ct_linux_report_copy_unchecked(void) __attribute__((visibility("hidden")));

static int ct_kcopy_is_pipe(long fd, ct_kernel_stat *st,
                            unsigned long long dev, unsigned long long ino) {
  if (ct_raw_fstat(fd, st) != 0)
    return 0;
  return S_ISFIFO(st->st_mode) && (unsigned long long)st->st_dev == dev &&
         (unsigned long long)st->st_ino == ino;
}

#if defined(CT_KCOPY_TEST)
/* Test-only (-d:ioMonCopyUncheckedTest): after `k` more copies through the
 * pipe, every copy answers that none could be made, so a test reaches each
 * read of a clone3 block (head, tail, byte scan) without a descriptor race.
 * k < 0 turns it off. */
static volatile long ct_kcopy_test_real_left = -1;
__attribute__((visibility("default"))) void
repro_test_copy_unchecked_after(long k) {
  __atomic_store_n(&ct_kcopy_test_real_left, k, __ATOMIC_SEQ_CST);
}
#endif

/* The copy, without the loss report: for a caller that has an answer of its
 * own when no copy can be made (ct_trapsig_before_sigreturn). */
long ct_kernel_copy_unreported(void *to, const void *from, unsigned long n)
    __attribute__((visibility("hidden"), noinline));
long ct_kernel_copy_unreported(void *to, const void *from, unsigned long n) {
  if (n == 0) return 0;
#if defined(CT_KCOPY_TEST)
  {
    long left = __atomic_load_n(&ct_kcopy_test_real_left, __ATOMIC_SEQ_CST);
    if (left == 0) return CT_KCOPY_UNCHECKED;
    if (left > 0) __atomic_sub_fetch(&ct_kcopy_test_real_left, 1, __ATOMIC_SEQ_CST);
  }
#endif
  long result = CT_KCOPY_UNCHECKED;
  int fds[2] = {-1, -1};
  int known = 0;
  unsigned long long dev = 0, ino = 0;
  ct_kernel_stat *st = NULL;
  if (n > CT_KCOPY_MAX) goto out;
  st = (ct_kernel_stat *)ct_proc_scratch_map(4096);
  if (st == NULL) goto out;
  if (ct_raw_syscall6(SYS_pipe2, (long)fds, O_CLOEXEC | O_NONBLOCK, 0, 0, 0,
                      0) != 0) {
    fds[0] = fds[1] = -1;
    goto out;
  }
  if (ct_raw_fstat(fds[0], st) != 0 || !S_ISFIFO(st->st_mode)) goto out;
  dev = (unsigned long long)st->st_dev;
  ino = (unsigned long long)st->st_ino;
  known = 1;
  if (!ct_kcopy_is_pipe(fds[1], st, dev, ino)) goto out;
  long w = ct_raw_syscall6(SYS_write, fds[1], (long)from, (long)n, 0, 0, 0);
  if (w == -EFAULT || (w >= 0 && w != (long)n)) {
    result = -EFAULT;
    goto out;
  }
  if (w < 0) goto out;
  if (!ct_kcopy_is_pipe(fds[0], st, dev, ino)) goto out;
  long r = ct_raw_syscall6(SYS_read, fds[0], (long)to, (long)n, 0, 0, 0);
  if (r == -EFAULT || (r >= 0 && r != (long)n)) {
    result = -EFAULT;
    goto out;
  }
  if (r < 0) goto out;
  result = 0;
out:
  /* Only the shim's own pipe is closed. Before its identity is known (the
   * first fstat refused, or the descriptor already gone) the two numbers
   * pipe2 just returned are closed: nothing of the program's has run since,
   * unless a program thread closed and reopened that very number in the
   * few instructions between, which the shim cannot tell apart. */
  for (int i = 0; i < 2; ++i)
    if (fds[i] >= 0 && (!known || ct_kcopy_is_pipe(fds[i], st, dev, ino)))
      (void)ct_raw_syscall6(SYS_close, fds[i], 0, 0, 0, 0, 0);
  ct_proc_scratch_unmap((char *)st, 4096);
  return result;
}

long ct_kernel_copy(void *to, const void *from, unsigned long n)
    __attribute__((visibility("hidden"), noinline));
long ct_kernel_copy(void *to, const void *from, unsigned long n) {
  long result = ct_kernel_copy_unreported(to, from, n);
  if (result == CT_KCOPY_UNCHECKED) ct_linux_report_copy_unchecked();
  return result;
}

static int ct_clone_args_read(void *dst, long a1, size_t n) {
  struct iovec local = {dst, n};
  struct iovec remote = {(void *)a1, n};
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long r = ct_raw_syscall6(SYS_process_vm_readv, pid, (long)&local, 1,
                           (long)&remote, 1, 0);
  if (r == (long)n) return 0;
  if (r >= 0 || r == -EFAULT) return -1; /* a partial copy too */
  long c = ct_kernel_copy(dst, (const void *)a1, (unsigned long)n);
  if (c == 0) return 0;
  return c == -EFAULT ? -1 : CT_CLONE_ARGS_UNCHECKED;
}

/* IO_URING RINGS ARE REFUSED, OR A LOSS (architecture.md, "io_uring rings
 * are refused, or a loss"). A ring's submissions reach the kernel through
 * memory the program shares with it, with no system call per operation the
 * shim could record, and the kernel's view of a ring cannot be inspected
 * without a parser of program-writable state. So no submission is inspected:
 *   - io_uring_setup is answered ENOSYS without reaching the kernel unless
 *     the host allowed rings (REPRO_MONITOR_IO_URING=allow, set at init by
 *     ct_linux_io_uring_set_allow); even then a ring with a kernel submission
 *     thread (IORING_SETUP_SQPOLL), or a setup whose parameters cannot be
 *     copied, is refused the same way;
 *   - an io_uring_enter that submits, on any ring, is the loss "io_uring
 *     submissions are not recorded": its to_submit, taken as the u32 the
 *     kernel takes, is not 0, or it wakes a kernel submission thread
 *     (IORING_ENTER_SQ_WAKEUP), which then takes what is pending;
 *   - so is a shared mapping of an io_uring descriptor: a program maps a ring
 *     to use it, and a ring with a kernel submission thread submits with no
 *     call at all. Such a ring can only come from a live process outside the
 *     tree (pidfd_getfd): one created here is refused, a ring's kernel thread
 *     ends with its creator's exec, and the kernel refuses to send an
 *     io_uring descriptor over a socket. A ring created with
 *     IORING_SETUP_NO_MMAP has no mapping, and is caught at its first enter.
 * The loss is written where it happens, from a frame pre-encoded at init
 * (ct_linux_preload_arm_io_uring_loss_report), so no exit path can drop it,
 * and reported again from normal context (ct_linux_io_uring_take_flags).
 * Raw system calls only: safe in the trap handler. */
#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif
#ifndef SYS_io_uring_enter
#define SYS_io_uring_enter 426
#endif
#define CT_IOU_SETUP_SQPOLL 2u /* IORING_SETUP_SQPOLL */
#define CT_IOU_ENTER_SQ_WAKEUP 2u /* IORING_ENTER_SQ_WAKEUP */
#define CT_IOU_SETUP_REFUSED 1u
#define CT_IOU_SUBMISSIONS 2u
static volatile int ct_iou_allow = 0;
static volatile unsigned ct_iou_flags = 0;
/* Flags the loss and writes its pre-encoded frame (defined beside the
 * other armed loss frames, below). */
static void ct_iou_submissions_lost(void);

__attribute__((visibility("hidden"))) void
ct_linux_io_uring_set_allow(int allow) {
  __atomic_store_n(&ct_iou_allow, allow != 0, __ATOMIC_RELEASE);
}
/* What was decided since the last call: a refused setup (1), submissions
 * that are not recorded (2). */
__attribute__((visibility("hidden"))) unsigned
ct_linux_io_uring_take_flags(void) {
  return __atomic_exchange_n(&ct_iou_flags, 0u, __ATOMIC_ACQ_REL);
}

/* A shared mapping of an io_uring descriptor (its link in the calling
 * thread's own descriptor table; the kernel takes the descriptor as an int). */
static void ct_iou_check_mapping(long fd_arg, long flags) {
  int fd = (int)fd_arg;
  if (fd < 0 || (flags & MAP_SHARED) == 0) return;
  char path[64], link[64];
  const char *prefix = "/proc/thread-self/fd/";
  int k = 0;
  for (const char *q = prefix; *q; ++q) path[k++] = *q;
  char digits[16];
  int d = 0;
  unsigned v = (unsigned)fd;
  do {
    digits[d++] = (char)('0' + v % 10);
    v /= 10;
  } while (v != 0 && d < 15);
  while (d > 0) path[k++] = digits[--d];
  path[k] = 0;
  long n = ct_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)path, (long)link,
                           (long)sizeof(link), 0, 0);
  static const char want[] = "anon_inode:[io_uring]";
  if (n != (long)sizeof(want) - 1) return;
  for (long i = 0; i < n; ++i)
    if (link[i] != want[i]) return;
  ct_iou_submissions_lost();
}
__attribute__((visibility("hidden"))) void
ct_linux_io_uring_check_mapping(long fd, long flags) {
  int saved_errno = errno;
  ct_iou_check_mapping(fd, flags);
  errno = saved_errno;
}

/* Before a raw call is issued, on every route (the syscall(2) replacement
 * and a trapped site): 1 when it is answered here without being issued,
 * with *result set; 0 to issue it. */
static int ct_io_uring_before(long nr, const long *args, long *result) {
  if (nr == SYS_io_uring_setup) {
    int refuse = !__atomic_load_n(&ct_iou_allow, __ATOMIC_ACQUIRE);
    if (!refuse) {
      /* struct io_uring_params: sq_entries, cq_entries, flags. */
      unsigned int head[3];
      refuse = args[1] == 0 ||
               ct_clone_args_read(head, args[1], sizeof(head)) != 0 ||
               (head[2] & CT_IOU_SETUP_SQPOLL) != 0;
    }
    if (!refuse) return 0;
    __atomic_fetch_or(&ct_iou_flags, CT_IOU_SETUP_REFUSED, __ATOMIC_ACQ_REL);
    *result = -ENOSYS;
    return 1;
  }
  if (nr == SYS_io_uring_enter) {
    if ((unsigned int)args[1] != 0 ||
        ((unsigned int)args[3] & CT_IOU_ENTER_SQ_WAKEUP) != 0)
      ct_iou_submissions_lost();
    return 0;
  }
#ifdef SYS_mmap
  if (nr == SYS_mmap) ct_iou_check_mapping(args[4], args[3]);
#endif
#ifdef SYS_mmap2
  if (nr == SYS_mmap2) ct_iou_check_mapping(args[4], args[3]);
#endif
  return 0;
}

/* THE CLASS OF CHILD A RAW fork / vfork / clone / clone3 MADE.
 *
 * The raw-syscall classifier (linux_preload.nim, classifyRawChildCreation)
 * records such a call by what the kernel made, which the call's flags decide
 * (clone(2)):
 *   CT_RAW_CHILD_FORK        no CLONE_VM: a process with a private copy of
 *                            the caller's memory (fork, a fork-like clone,
 *                            and CLONE_VFORK without CLONE_VM);
 *   CT_RAW_CHILD_VFORK       CLONE_VM | CLONE_VFORK, neither CLONE_THREAD
 *                            nor CLONE_SETTLS (vfork itself): a process
 *                            that runs in the caller's memory and on its
 *                            thread-local state, with the caller suspended,
 *                            until it execs or exits;
 *   CT_RAW_CHILD_VM_PROCESS  CLONE_VM, neither CLONE_THREAD nor CLONE_VFORK
 *                            (ct_clone_flags_make_vm_process);
 *   CT_RAW_CHILD_FOREIGN_TLS CLONE_THREAD (which the kernel accepts only
 *                            with CLONE_VM): a thread of the caller made
 *                            outside pthread_create; or CLONE_VM |
 *                            CLONE_VFORK with CLONE_SETTLS: a vfork child on
 *                            a thread pointer the program set up itself (a
 *                            sandbox helper's minimal TLS block), where the
 *                            C library allocated no thread-local storage for
 *                            the shim, so a hook the child runs before it
 *                            execs cannot record soundly;
 *   CT_RAW_CHILD_UNKNOWN     the flags could not be read.
 * A clone3's flags live in memory the call points at, which the program
 * may rewrite before the kernel reads it, and which a child that shares
 * that memory may change, or the program free or reuse, once the call
 * returns. So the shim reads the block once, before the call, decides the
 * class from that copy, and hands the kernel the same copy (see "A CLONE3
 * IS ISSUED FROM THE COPY THE SHIM CLASSIFIED" below): the class is the one
 * of the child the kernel made, on every route (the syscall(2) front and
 * body, a trapped call's resume stub, whose class the stub's index names,
 * and a trapped call replayed in place). A trapped call's class is captured
 * with its event, so the deferred classification of the event reads no
 * program memory. */
#define CT_RAW_CHILD_UNKNOWN 0
#define CT_RAW_CHILD_FORK 1
#define CT_RAW_CHILD_VM_PROCESS 2
#define CT_RAW_CHILD_VFORK 3
#define CT_RAW_CHILD_FOREIGN_TLS 4

static int ct_raw_child_class_of_flags(unsigned long long flags) {
  if ((flags & CLONE_VM) == 0) return CT_RAW_CHILD_FORK;
  if ((flags & CLONE_THREAD) != 0) return CT_RAW_CHILD_FOREIGN_TLS;
  if ((flags & CLONE_VFORK) != 0)
    return (flags & CLONE_SETTLS) != 0 ? CT_RAW_CHILD_FOREIGN_TLS
                                       : CT_RAW_CHILD_VFORK;
  return CT_RAW_CHILD_VM_PROCESS;
}

/* The class of child call `nr` makes, read now. `a1` / `a2` are its first
 * two arguments: clone's flags are a register value; clone3's are read from
 * its argument block through ct_clone_args_read, which cannot fault. Any
 * other call makes no child (CT_RAW_CHILD_UNKNOWN). */
static int ct_raw_child_class_now(long nr, long a1, long a2) {
  (void)a2;
#ifdef SYS_fork
  if (nr == SYS_fork) return CT_RAW_CHILD_FORK;
#endif
#ifdef SYS_vfork
  if (nr == SYS_vfork) return CT_RAW_CHILD_VFORK;
#endif
#ifdef SYS_clone
  if (nr == SYS_clone)
    return ct_raw_child_class_of_flags((unsigned long long)(unsigned long)a1);
#endif
#ifdef SYS_clone3
  if (nr == SYS_clone3) {
    unsigned long long flags;
    /* The kernel refuses a block smaller than its first version (EINVAL),
     * and such a call makes no child, so only a readable flags word counts. */
    if (a1 == 0 || (unsigned long)a2 < sizeof(flags) ||
        ct_clone_args_read(&flags, a1, sizeof(flags)) != 0)
      return CT_RAW_CHILD_UNKNOWN;
    return ct_raw_child_class_of_flags(flags);
  }
#endif
  return CT_RAW_CHILD_UNKNOWN;
}

/* A CLONE3 IS ISSUED FROM THE COPY THE SHIM CLASSIFIED.
 *
 * A clone3's flags and child stack live in the program's struct clone_args,
 * which the shim reads before the call (to decide the class of child, and
 * from it how to issue the call) and which the kernel reads again when the
 * call runs. Another thread of the program can rewrite the block in
 * between, and the kernel would then make a different child from the one
 * the shim classified and routed: a CLONE_VFORK the shim saw could become a
 * plain fork recorded as a vfork child, or a fork the trap handler replays
 * in place could become a vfork child created inside the handler. The class
 * the shim records must be the one of the child the kernel made.
 *
 * So the shim reads the block ONCE, into a private copy (a snapshot), takes
 * every decision about the call from that copy, and hands the kernel the
 * copy in place of the program's pointer. The kernel writes a clone3's
 * results only through the pointers inside the struct (pidfd, child_tid,
 * parent_tid), never into the struct, so the program cannot tell; the
 * program's pointer and size are put back wherever its code can see them
 * (the trapped route's argument registers) and are what the shim records.
 * The read goes through ct_clone_args_read, so a bad pointer cannot fault
 * in the shim. The kernel would refuse some blocks, and the copy handed to
 * it in their place is refused the same way (copy_clone_args_from_user and
 * copy_struct_from_user in kernel/fork.c and include/linux/uaccess.h), so
 * no call the kernel would refuse is made to succeed, or the reverse:
 *   - a size below the first version (64) or above a page: decided from the
 *     size register alone, before the kernel reads anything, so the call
 *     goes to the kernel as the program made it (EINVAL / E2BIG);
 *   - a block it cannot read: the kernel is given an address no process can
 *     map (CT_CLONE3_UNREADABLE_ARGS, past the user address space on every
 *     architecture this file supports), so it fails with EFAULT;
 *   - a block whose bytes past the copy are not all zero (the kernel
 *     refuses non-zero bytes past the struct it knows, E2BIG): the copy is
 *     given one more, non-zero word past CT_CLONE3_COPY_CAP;
 *   - otherwise the first CT_CLONE3_COPY_CAP bytes at most (struct
 *     clone_args is 88 bytes since Linux 5.7), with the program's size or
 *     that cap, whichever is smaller.
 * Only a readable block of an accepted size is classified; any other makes
 * no child (CT_RAW_CHILD_UNKNOWN).
 *
 * Where the copy lives depends on who still needs it after the call: the
 * trapped route's in-place replay and its own syscall(2) body keep it on the
 * stack of the code that issues the call; a call issued from a resume stub
 * or from the syscall(2) front (whose C has returned before the `syscall`
 * instruction runs), or prepared by the front for the body, uses a slot of
 * ct_clone3_copies below. */
#ifndef CLONE_CLEAR_SIGHAND
#define CLONE_CLEAR_SIGHAND 0x100000000ULL
#endif
#define CT_CLONE3_ARGS_SIZE_VER0 64
#define CT_CLONE3_FLAGS_OFFSET 0
#define CT_CLONE3_STACK_OFFSET 40
#define CT_CLONE3_COPY_CAP 128 /* struct clone_args is 88 bytes (Linux 5.7+) */
/* The copy, and the word past it that makes a refused tail visible. */
#define CT_CLONE3_COPY_WORDS (CT_CLONE3_COPY_CAP / 8 + 1)
#define CT_CLONE3_UNREADABLE_ARGS ((long)(~0UL << 12))

#define CT_CLONE3_SNAP_REGISTER 0   /* refused on its size: the program's */
#define CT_CLONE3_SNAP_COPY 1       /* block[] is what the kernel reads */
#define CT_CLONE3_SNAP_TAIL 2       /* refused (E2BIG): block[] says so too */
#define CT_CLONE3_SNAP_UNREADABLE 3 /* refused (EFAULT) */
#define CT_CLONE3_SNAP_UNCHECKED 4  /* no copy could be made: failed with
                                       ENOMEM, never issued (its flags, which
                                       decide where it may run, are unknown) */
struct ct_clone3_snapshot {
  int state;
  long program_args, program_size;
  long kernel_size;
  unsigned long long block[CT_CLONE3_COPY_WORDS];
};

/* The page size, the largest block the kernel accepts. */
static unsigned long ct_clone3_page_size(void) {
  static volatile unsigned long page = 0;
  unsigned long value = __atomic_load_n(&page, __ATOMIC_RELAXED);
  if (value == 0) {
    value = (unsigned long)getauxval(AT_PAGESZ);
    if (value == 0) value = 4096;
    __atomic_store_n(&page, value, __ATOMIC_RELAXED);
  }
  return value;
}

/* Reads clone3(a1, a2)'s block once (see above). errno is not touched. */
static void ct_clone3_snapshot_take(long a1, long a2,
                                    struct ct_clone3_snapshot *snap) {
  memset(snap, 0, sizeof(*snap));
  snap->program_args = a1;
  snap->program_size = a2;
  snap->kernel_size = a2;
  unsigned long size = (unsigned long)a2;
  if (size < CT_CLONE3_ARGS_SIZE_VER0 || size > ct_clone3_page_size()) {
    snap->state = CT_CLONE3_SNAP_REGISTER;
    return;
  }
  unsigned long head = size < CT_CLONE3_COPY_CAP ? size : CT_CLONE3_COPY_CAP;
  int head_read = a1 == 0 ? -1 : ct_clone_args_read(snap->block, a1, head);
  if (head_read == CT_CLONE_ARGS_UNCHECKED) {
    snap->state = CT_CLONE3_SNAP_UNCHECKED;
    return;
  }
  if (head_read != 0) {
    snap->state = CT_CLONE3_SNAP_UNREADABLE;
    return;
  }
  snap->state = CT_CLONE3_SNAP_COPY;
  snap->kernel_size = (long)head;
  /* The kernel checks the bytes past the struct it knows in order, and the
   * first fault or non-zero byte decides (check_zeroed_user). */
  for (unsigned long at = head; at < size; at += CT_CLONE3_COPY_CAP) {
    unsigned long long tail[CT_CLONE3_COPY_CAP / 8];
    unsigned long n = size - at < sizeof(tail) ? size - at : sizeof(tail);
    memset(tail, 0, sizeof(tail));
    int tail_read = ct_clone_args_read(tail, a1 + (long)at, n);
    if (tail_read == CT_CLONE_ARGS_UNCHECKED) {
      snap->state = CT_CLONE3_SNAP_UNCHECKED;
      snap->kernel_size = a2;
      return;
    }
    if (tail_read != 0) {
      /* A fault in this chunk: the kernel still refuses with E2BIG when a
       * non-zero byte comes before the first byte it cannot read. */
      for (unsigned long b = 0; b < n; ++b) {
        unsigned char byte = 0;
        int byte_read = ct_clone_args_read(&byte, a1 + (long)(at + b), 1);
        if (byte_read == CT_CLONE_ARGS_UNCHECKED) {
          snap->state = CT_CLONE3_SNAP_UNCHECKED;
          snap->kernel_size = a2;
          return;
        }
        if (byte_read != 0) break;
        if (byte != 0) {
          snap->state = CT_CLONE3_SNAP_TAIL;
          snap->block[CT_CLONE3_COPY_CAP / 8] = 1;
          snap->kernel_size = CT_CLONE3_COPY_CAP + 8;
          return;
        }
      }
      snap->state = CT_CLONE3_SNAP_UNREADABLE;
      snap->kernel_size = a2;
      return;
    }
    for (unsigned long k = 0; k < sizeof(tail) / 8; ++k)
      if (tail[k] != 0) {
        snap->state = CT_CLONE3_SNAP_TAIL;
        snap->block[CT_CLONE3_COPY_CAP / 8] = 1;
        snap->kernel_size = CT_CLONE3_COPY_CAP + 8;
        return;
      }
  }
}

/* The first two arguments the kernel is given for snap, its copy placed
 * at where. */
static void ct_clone3_snapshot_kernel_args(
    const struct ct_clone3_snapshot *snap, const unsigned long long *where,
    long *a1, long *a2) {
  switch (snap->state) {
  case CT_CLONE3_SNAP_COPY:
  case CT_CLONE3_SNAP_TAIL:
    *a1 = (long)where;
    *a2 = snap->kernel_size;
    break;
  case CT_CLONE3_SNAP_UNREADABLE:
    *a1 = CT_CLONE3_UNREADABLE_ARGS;
    *a2 = snap->program_size;
    break;
  default:
    *a1 = snap->program_args;
    *a2 = snap->program_size;
    break;
  }
}

static unsigned long long ct_clone3_snapshot_flags(
    const struct ct_clone3_snapshot *snap) {
  return snap->state == CT_CLONE3_SNAP_COPY
             ? snap->block[CT_CLONE3_FLAGS_OFFSET / 8]
             : 0;
}

static unsigned long long ct_clone3_snapshot_stack(
    const struct ct_clone3_snapshot *snap) {
  return snap->state == CT_CLONE3_SNAP_COPY
             ? snap->block[CT_CLONE3_STACK_OFFSET / 8]
             : 0;
}

static int ct_clone3_snapshot_class(const struct ct_clone3_snapshot *snap) {
  return snap->state == CT_CLONE3_SNAP_COPY
             ? ct_raw_child_class_of_flags(ct_clone3_snapshot_flags(snap))
             : CT_RAW_CHILD_UNKNOWN;
}

/* Whether call nr (clone's flags in a1; a clone3's class of child in
 * clone3_class, from its snapshot) makes a fork-like child, a process
 * with a private copy of the caller's memory. */
static int ct_raw_call_forks(long nr, long a1, int clone3_class) {
#ifdef SYS_fork
  if (nr == SYS_fork) return 1;
#endif
#ifdef SYS_clone
  if (nr == SYS_clone) return (a1 & CLONE_VM) == 0;
#endif
#ifdef SYS_clone3
  if (nr == SYS_clone3) return clone3_class == CT_RAW_CHILD_FORK;
#endif
  (void)a1;
  (void)clone3_class;
  return 0;
}

/* Whether a child with these flags runs beside its creator in the
 * creator's memory (a CLONE_VM process or a thread), rather than in a copy
 * of it or with its creator suspended (CLONE_VFORK). */
static int ct_clone_child_runs_beside_creator(unsigned long long flags) {
  return (flags & CLONE_VM) != 0 && (flags & CLONE_VFORK) == 0;
}

/* THE TABLE OF CLONE3 COPIES.
 *
 * A copy that must outlive the C that made it lives in a slot of this table.
 * It is needed until every side of the call that reads it back has done so:
 *   - the creator reads the program's pointer back after the call and frees
 *     the slot (a vfork parent after its child has exec'd or exited, so that
 *     child read it first);
 *   - a fork-like child reads its own private copy of the slot and frees it
 *     there;
 *   - a child that runs beside its creator in the same memory (a CLONE_VM
 *     process or a thread) and must read the slot after the call (a trapped
 *     call's child restores the program's registers from it; the syscall(2)
 *     front's CLONE_CLEAR_SIGHAND child runs on its stack) holds a reference
 *     of its own. A slot whose holder is gone without freeing it is taken
 *     back once that task no longer exists (ct_clone3_copy_claim).
 * The table grows by a mapped chunk when every slot is in use (a vfork
 * parent holds its slot until its child has exec'd), and chunks are never
 * unmapped, so a slot's address stays valid in every process that shares or
 * copied the memory. Only a failed mmap leaves a call without a slot; a
 * block the kernel would accept is then failed with ENOMEM, as the kernel
 * fails a clone it cannot allocate for, rather than issued from the
 * program's block, and one it would refuse is refused the same way from a
 * copy on the stack of the code that issues it. */
#define CT_CLONE3_COPY_SLOTS 64 /* per chunk */
struct ct_clone3_copy {
  /* The references still held (low 32 bits; 0: free) and, once its creator
   * has freed its own, the task id of a child that still holds one (high 32
   * bits). One word, so taking a slot back from a dead task cannot race with
   * the last reference being freed. */
  volatile unsigned long long state;
  long holder_tgid;       /* that child's thread group, for tgkill(2) */
  long program_args;      /* the program's first two arguments */
  long program_size;
  long kernel_args;       /* what the kernel is given in their place */
  long kernel_size;
  int child_class;        /* CT_RAW_CHILD_*, from the copy */
  int child_holds;        /* the child holds a reference of its own */
  /* The syscall(2) route's fields (see "A syscall(2) CLONE3 WITH
   * CLONE_CLEAR_SIGHAND"); the inline route leaves them alone. */
  int front_route;        /* CT_CLONE3_FRONT_ROUTE_* */
  int front_forks;        /* the replacement's fork sample was taken */
  int front_parent_single; /* and what it answered */
  int front_unused;
  /* Read and written by the assembly front (linux_syscall_front.h), at
   * the offsets from `block` it names CT_SYSCALL_FRONT_SLOT_*. */
  unsigned long front_stack_top; /* the child's stack: mapped once, kept */
  unsigned long front_saved_sp;  /* the child's own stack pointer */
  unsigned long long front_saved_mask; /* the child's signal mask */
  unsigned long long block[CT_CLONE3_COPY_WORDS];
};
#if defined(__x86_64__)
_Static_assert(offsetof(struct ct_clone3_copy, front_stack_top) -
                       offsetof(struct ct_clone3_copy, block) ==
                   (size_t)(CT_SYSCALL_FRONT_SLOT_STACK_TOP),
               "linux_syscall_front.h: CT_SYSCALL_FRONT_SLOT_STACK_TOP");
_Static_assert(offsetof(struct ct_clone3_copy, front_saved_sp) -
                       offsetof(struct ct_clone3_copy, block) ==
                   (size_t)(CT_SYSCALL_FRONT_SLOT_SAVED_SP),
               "linux_syscall_front.h: CT_SYSCALL_FRONT_SLOT_SAVED_SP");
_Static_assert(offsetof(struct ct_clone3_copy, front_saved_mask) -
                       offsetof(struct ct_clone3_copy, block) ==
                   (size_t)(CT_SYSCALL_FRONT_SLOT_SAVED_MASK),
               "linux_syscall_front.h: CT_SYSCALL_FRONT_SLOT_SAVED_MASK");
#endif
struct ct_clone3_chunk {
  struct ct_clone3_chunk *volatile next;
  struct ct_clone3_copy slots[CT_CLONE3_COPY_SLOTS];
};
static struct ct_clone3_chunk ct_clone3_copies;

/* A raw anonymous private mapping of size bytes, or a negative errno. */
static long ct_clone3_map(unsigned long size, int extra_flags) {
#ifdef SYS_mmap2
  return ct_raw_syscall6(SYS_mmap2, 0, (long)size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | extra_flags, -1, 0);
#else
  return ct_raw_syscall6(SYS_mmap, 0, (long)size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | extra_flags, -1, 0);
#endif
}

/* A free slot, or one whose holder is gone without freeing its reference,
 * claimed with `refs` references; a new chunk when every slot is in use;
 * NULL only when no chunk can be mapped. Raw system calls only: this runs
 * in the trap handler too. */
static struct ct_clone3_copy *ct_clone3_copy_claim(int refs) {
  for (struct ct_clone3_chunk *c = &ct_clone3_copies; c != NULL;
       c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
    for (int i = 0; i < CT_CLONE3_COPY_SLOTS; ++i) {
      unsigned long long expected = 0;
      if (__atomic_compare_exchange_n(&c->slots[i].state, &expected,
                                      (unsigned long long)refs, 0,
                                      __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return &c->slots[i];
    }
  }
  for (struct ct_clone3_chunk *c = &ct_clone3_copies; c != NULL;
       c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
    for (int i = 0; i < CT_CLONE3_COPY_SLOTS; ++i) {
      struct ct_clone3_copy *slot = &c->slots[i];
      unsigned long long state =
          __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
      long child = (long)(state >> 32);
      if ((state & 0xffffffffull) != 1 || child <= 0) continue;
      /* tgkill(2) with signal 0 asks whether that task exists; kill(2)
       * would not find a thread that is not its group's leader. */
      long tgid = __atomic_load_n(&slot->holder_tgid, __ATOMIC_ACQUIRE);
      if (ct_raw_syscall6(SYS_tgkill, tgid, child, 0, 0, 0, 0) != -ESRCH)
        continue;
      if (__atomic_compare_exchange_n(&slot->state, &state,
                                      (unsigned long long)refs, 0,
                                      __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return slot;
    }
  }
  /* Its first slot is claimed before the chunk is published. */
  long mem = ct_clone3_map(sizeof(struct ct_clone3_chunk), 0);
  if (mem < 0 && mem > -4096) return NULL;
  struct ct_clone3_chunk *grown = (struct ct_clone3_chunk *)mem;
  grown->slots[0].state = (unsigned long long)refs;
  struct ct_clone3_chunk *tail = &ct_clone3_copies;
  for (;;) {
    struct ct_clone3_chunk *expected = NULL;
    if (__atomic_compare_exchange_n(&tail->next, &expected, grown, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
      return &grown->slots[0];
    tail = expected;
  }
}

/* A slot claimed for snap, holding its copy, or NULL (see above). The
 * child holds a reference of its own when child_holds. */
static struct ct_clone3_copy *ct_clone3_copy_claim_for(
    const struct ct_clone3_snapshot *snap, int child_holds) {
  struct ct_clone3_copy *slot = ct_clone3_copy_claim(child_holds ? 2 : 1);
  if (slot == NULL) return NULL;
  slot->holder_tgid = 0;
  slot->program_args = snap->program_args;
  slot->program_size = snap->program_size;
  memcpy(slot->block, snap->block, sizeof(slot->block));
  ct_clone3_snapshot_kernel_args(snap, slot->block, &slot->kernel_args,
                                 &slot->kernel_size);
  slot->child_class = ct_clone3_snapshot_class(snap);
  slot->child_holds = child_holds;
  return slot;
}

/* Frees one reference of `slot`. holder > 0: the creator frees its own,
 * and names the child (task holder of thread group holder_tgid) that
 * still holds the other. */
static void ct_clone3_copy_release(struct ct_clone3_copy *slot, long holder,
                                   long holder_tgid) {
  if (holder > 0)
    __atomic_store_n(&slot->holder_tgid, holder_tgid, __ATOMIC_RELEASE);
  unsigned long long state = __atomic_load_n(&slot->state, __ATOMIC_ACQUIRE);
  for (;;) {
    unsigned long long refs = (state & 0xffffffffull) - 1;
    unsigned long long next =
        refs == 0 ? 0
        : holder > 0 ? ((unsigned long long)holder << 32) | refs
                     : (state & ~0xffffffffull) | refs;
    if (__atomic_compare_exchange_n(&slot->state, &state, next, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
      return;
  }
}

/* The creator's release after the call returned result to it: a failed
 * call made no child and frees the slot whole; a child that holds a
 * reference is named (a thread's group is the creator's). */
static void ct_clone3_copy_creator_done(struct ct_clone3_copy *slot,
                                        long result) {
  if (result < 0 || !slot->child_holds) {
    __atomic_store_n(&slot->state, 0, __ATOMIC_RELEASE);
    return;
  }
  long tgid = (slot->block[CT_CLONE3_FLAGS_OFFSET / 8] & CLONE_THREAD) != 0
                  ? ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0)
                  : result;
  ct_clone3_copy_release(slot, result, tgid);
}

/* The slot whose block is at block (a call's first argument, which the
 * kernel preserves), or NULL. */
static struct ct_clone3_copy *ct_clone3_copy_of(long block) {
  unsigned long at =
      (unsigned long)block - offsetof(struct ct_clone3_copy, block);
  if ((unsigned long)block < offsetof(struct ct_clone3_copy, block))
    return NULL;
  for (struct ct_clone3_chunk *c = &ct_clone3_copies; c != NULL;
       c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
    unsigned long base = (unsigned long)c->slots;
    if (at >= base && at < base + sizeof(c->slots) &&
        (at - base) % sizeof(struct ct_clone3_copy) == 0)
      return (struct ct_clone3_copy *)at;
  }
  return NULL;
}

/* Whether the kernel knows CLONE_CLEAR_SIGHAND: Linux 5.5 or later, read
 * once from uname(2). 1 yes, 2 no, 0 not yet read. */
static volatile int ct_clone3_clear_sighand_known = 0;
static int ct_kernel_has_clear_sighand(void) {
  int known = __atomic_load_n(&ct_clone3_clear_sighand_known, __ATOMIC_ACQUIRE);
  if (known != 0) return known == 1;
  struct utsname u;
  int yes = 0;
  if (ct_raw_syscall6(SYS_uname, (long)&u, 0, 0, 0, 0, 0) == 0) {
    const char *p = u.release;
    long major = 0, minor = 0;
    while (*p >= '0' && *p <= '9') major = major * 10 + (*p++ - '0');
    if (*p == '.') {
      ++p;
      while (*p >= '0' && *p <= '9') minor = minor * 10 + (*p++ - '0');
    }
    yes = major > 5 || (major == 5 && minor >= 5);
  }
  __atomic_store_n(&ct_clone3_clear_sighand_known, yes ? 1 : 2,
                   __ATOMIC_RELEASE);
  return yes;
}

/* Whether a clone3 whose copy says snap carries CLONE_CLEAR_SIGHAND that
 * the kernel would accept (Linux 5.5 or later, without CLONE_SIGHAND, which
 * it refuses with the flag: EINVAL), so the shim may remove it from the copy
 * (see "A CLONE3 WITH CLONE_CLEAR_SIGHAND"). */
static int ct_clone3_snapshot_clears_sighand(
    const struct ct_clone3_snapshot *snap) {
  unsigned long long flags = ct_clone3_snapshot_flags(snap);
  return snap->state == CT_CLONE3_SNAP_COPY &&
         (flags & CLONE_CLEAR_SIGHAND) != 0 && (flags & CLONE_SIGHAND) == 0 &&
         ct_kernel_has_clear_sighand();
}

/* The syscall(2) route's record of a clone3's class, taken from its copy
 * before the call by the front (ct_linux_syscall_front_clone3_begin) and
 * set again by whichever half issues or finishes it, and read by the
 * classifier the same call runs in the creator right after it
 * (ct_linux_raw_syscall_child_class). Per thread, and naming the program's
 * argument block it was taken for. It is never cleared: a child that
 * continues in the body's C on a new stack (a CLONE_VM clone that names
 * one) shares this storage when it was created without CLONE_SETTLS, and
 * clearing there could race the creator's read. A capture left from an
 * earlier call is never read for a later one, because the later one
 * captures first. */
static __thread long ct_raw_clone3_captured_args = 0;
static __thread int ct_raw_clone3_captured_class = CT_RAW_CHILD_UNKNOWN;

static void ct_raw_clone3_capture(long program_args, int child_class) {
  ct_raw_clone3_captured_class = child_class;
  ct_raw_clone3_captured_args =
      child_class == CT_RAW_CHILD_UNKNOWN ? 0 : program_args;
}

/* For the classifier of a call made through syscall(2) (not a trapped one,
 * whose class comes with its event): the class captured from this thread's
 * copy of this argument block, else read now (a route that captured
 * nothing: another image's). */
int ct_linux_raw_syscall_child_class(long nr, long a1, long a2) {
#ifdef SYS_clone3
  if (nr == SYS_clone3 && a1 != 0 && ct_raw_clone3_captured_args == a1)
    return ct_raw_clone3_captured_class;
#endif
  return ct_raw_child_class_now(nr, a1, a2);
}

/* A child cannot inherit a registration lock held by a vanished thread.
 * No loader call runs under the lock; unpublished POD slots remain invisible.
 * libc fork registers this child reset, and raw fork replay invokes it below. */
/* THE ARMED-LOSS STATE OF A PROCESS (see "AN ARMED LOSS" below): its armed
 * word, and its count of trapped calls in flight and drains classifying.
 *
 * The process that owns this memory image keeps one copy in static memory,
 * shared by all its threads. A process that runs in memory it does not own,
 * a vfork child or a CLONE_VM process, shares that static memory too, but
 * its calls are not the owner's. When its trap wrote the owner's word and
 * counted in the owner's count, the owner's retraction found a word naming
 * another pid and kept its armed file, and the child's retraction found the
 * count its suspended vfork parent holds across the vfork and kept the
 * child's: two losses in a run that lost nothing. So such a process keeps a
 * copy of its own in the thread-local storage of the thread it runs on,
 * which without CLONE_SETTLS is its creator's. A vfork child runs alone on
 * it while that thread is suspended in the vfork, and the owner's threads
 * never use that copy. The copy names the process it belongs to and is reset
 * when another pid finds it, so a later child of the same thread does not
 * inherit a count an earlier one left (an exec that succeeds never
 * decrements its own). CLONE_VM processes of one thread run at once on one
 * copy; each reset takes the copy from the other, whose retraction then
 * keeps its file: a spurious loss, never a missing one, in a capture the
 * CLONE_VM process has already made incomplete.
 *
 * `ct_inline_memory_owner_pid` names the owner. It is set when this image is
 * loaded and by every fork child's reset, before its count is reset; 0 means
 * not known yet, and every process then uses the static copy. */
struct ct_inline_arm_state {
  unsigned long long armed;   /* pid << 32 | epoch, see "AN ARMED LOSS";
                              * 64 bits on a 32-bit ABI too */
  long in_flight;
  long pid;              /* a borrowed-memory copy: the process it is for */
};
static long ct_inline_memory_owner_pid = 0;
static struct ct_inline_arm_state ct_inline_owner_arm_state;
static __thread struct ct_inline_arm_state ct_inline_guest_arm_state;

static __attribute__((constructor)) void ct_inline_note_memory_owner(void) {
  __atomic_store_n(&ct_inline_memory_owner_pid,
                   ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0),
                   __ATOMIC_SEQ_CST);
}

/* The armed-loss state of process `pid`, which must be the calling one. */
static struct ct_inline_arm_state *ct_inline_arm_state_of(long pid) {
  long owner = __atomic_load_n(&ct_inline_memory_owner_pid, __ATOMIC_SEQ_CST);
  if (owner == 0 || owner == pid) return &ct_inline_owner_arm_state;
  struct ct_inline_arm_state *guest = &ct_inline_guest_arm_state;
  if (__atomic_load_n(&guest->pid, __ATOMIC_SEQ_CST) != pid) {
    __atomic_store_n(&guest->pid, pid, __ATOMIC_SEQ_CST);
    __atomic_store_n(&guest->in_flight, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&guest->armed, (unsigned long long)pid << 32,
                     __ATOMIC_SEQ_CST);
  }
  return guest;
}

/* The calling process's count of trapped calls in flight. */
static long *ct_inline_in_flight_here(void) {
  return &ct_inline_arm_state_of(
              ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0))
              ->in_flight;
}

static void ct_raw_owner_after_fork_child(void) {
  __atomic_store_n(&ct_raw_subscriber_lock, 0, __ATOMIC_RELAXED);
  /* This process owns its private copy of the memory from now on. */
  ct_inline_note_memory_owner();
  /* The child has only the forking thread. Counts the parent's other threads
   * held at the fork would never be released here and would keep the armed
   * loss from ever being retracted. A trapped inline fork sets its own count
   * again right after this (see the trap handler). */
  __atomic_store_n(&ct_inline_owner_arm_state.in_flight, 0, __ATOMIC_SEQ_CST);
}

/* The shim's private heap (shim/linux_private_heap.c) reclaims class locks a
 * raw fork child inherited from threads that do not exist in it. Weak: the
 * heap is linked only into glibc shim builds. */
extern void repro_linux_private_heap_after_raw_fork_child(void)
    __attribute__((weak));

static void ct_unseen_fork_note_reset(void);
void ct_linux_report_calls_fork_child_reset(void)
    __attribute__((visibility("hidden")));
static void ct_raw_fork_child_reset(void) {
  ct_unseen_fork_note_reset();
  ct_linux_report_calls_fork_child_reset();
  ct_raw_owner_after_fork_child();
  if (repro_linux_private_heap_after_raw_fork_child != NULL)
    repro_linux_private_heap_after_raw_fork_child();
  ct_raw_fork_reset_pid = (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
}

/* The process-wide syscall owner already notifies its own image, but V2
 * subscribers receive only the completed syscall. Its successful child
 * return is also a lifecycle notification: reset THIS image before its first
 * Nim callback or queued event can touch an inherited lock. The owner sampled
 * its parent's thread count, not ours, so an unnotified subscriber uses the
 * conservative multi-threaded path and reports any skipped evidence.
 *
 * PID is only a deduplication key after a proven private-address-space fork;
 * a new PID alone is not sufficient (vfork/CLONE_VM share the parent's heap).
 * This also works when the process-wide owner is an older V2 image. */
/* SECCOMP SEEN. Whether a seccomp filter may be active in this process,
 * so that the fragment writer's report of a record it could not write makes
 * no system call that such a filter could kill the program for
 * (writer.nim, noteDroppedRecord). It is set from the Seccomp field of
 * /proc/thread-self/status at shim init (a filter installed before the exec
 * that started this image, or inherited), and by every route this image
 * sees a filter being installed: syscall(2), whether the shim's interposer
 * or the replacement patched into libc's body runs it; the prctl
 * interposer; and the inline-trap replay. Each notes the install BEFORE its
 * call (ct_linux_note_seccomp_call) and settles the note after it
 * (ct_linux_note_seccomp_call_done); a raw call this image only hears of
 * afterwards is marked then. A filter installed by a raw system-call
 * instruction this image does not intercept is not seen; that is a stated
 * limit (event-transport-and-loss-freedom.md §4.3).
 *
 * A PROVISIONAL MARK. An install is noted as pending (`installing`) before
 * its call, and a report is refused while any is pending. It becomes a
 * filter (CT_SECCOMP_INSTALLED, never cleared, because a filter is never
 * removed) only if the call succeeds; a call that fails -- libseccomp's
 * probes, which pass no program or an invalid flag to learn what the
 * kernel supports -- withdraws its pending mark and leaves nothing. So the
 * note precedes the call, and only a real filter closes the report routes
 * for good.
 *
 * THE HANDSHAKE. A report's calls are bracketed by
 * ct_linux_report_calls_begin / _end, which count them in flight; an
 * install marks itself pending and then waits for the calls in flight to
 * end. Both sides use sequentially consistent operations (a store, then a
 * load of the other side's word), so either the report sees the pending
 * install and makes no call, or the install waits for it. That closes the
 * window in which another thread installs a filter with
 * SECCOMP_FILTER_FLAG_TSYNC between a report's check and its call. A report
 * also checks before each of its calls that no filter has been installed
 * since (ct_linux_report_calls_ok), so one that landed anyway stops it.
 * The wait counts only other threads' calls (this thread's own bracket
 * depth is subtracted: a signal handler that installs a filter on a thread
 * in the middle of a report would otherwise wait for itself), and it is
 * bounded in time; past the bound the install goes ahead, and that window
 * is a stated limit.
 *
 * ONE STATE PER PROCESS. Two shim images can be loaded at once (an inner
 * monitor's and an outer one's), and each routes installs and reports of
 * its own. Each image changes only the words of its own state, and every
 * decision reads them across all images: every image defines
 * `repro_linux_seccomp_report_state_v1`, and at init (its constructor)
 * enters its own in the `joined` list of the definition the dynamic linker
 * finds first in the global scope (the root). No count ever moves from one
 * state to another, so none can be lost or end off by one, and a bracket an
 * image opened before it joined is seen by the others from then on. Until
 * it joins (and if the list is full) an image is on its own. An image
 * loaded with RTLD_LOCAL, or one older than this state, never joins; that
 * is a stated limit. */
#define CT_SECCOMP_AT_INIT 1
#define CT_SECCOMP_INSTALLED 2
struct ct_seccomp_report_state {
  int seen;            /* CT_SECCOMP_* bits, only ever set */
  int installing;      /* installs noted before their call, not yet settled */
  int in_flight;       /* report calls in flight, every thread and image */
  int bound_expired;   /* installs that went ahead past the wait's bound */
  int unwaited;        /* such installs not yet settled: their filter may be
                        * in place before their mark (ct_linux_report_calls_ok) */
  int reset_pid;       /* the root's only: the fork child that last reset
                        * the counts of every image */
  /* The root's only: the states of the other images that joined it, filled
   * from the front, once each, and never emptied. */
  struct ct_seccomp_report_state *joined[15];
};
struct ct_seccomp_report_state repro_linux_seccomp_report_state_v1
    __attribute__((visibility("default")));
/* This image's own state, the only one it changes. */
static struct ct_seccomp_report_state *const ct_srs =
    &repro_linux_seccomp_report_state_v1;
/* The state whose `joined` list is read: the root once this image joined
 * it, its own before (and if it is the root, or never joins). Written once,
 * by the constructor. */
static struct ct_seccomp_report_state *ct_srs_root =
    &repro_linux_seccomp_report_state_v1;

/* A word across every image: the root's, and each joined image's. */
enum { CT_SRS_SEEN, CT_SRS_INSTALLING, CT_SRS_IN_FLIGHT, CT_SRS_EXPIRED,
       CT_SRS_UNWAITED };
static int ct_srs_word(const struct ct_seccomp_report_state *st, int which) {
  switch (which) {
  case CT_SRS_SEEN: return __atomic_load_n(&st->seen, __ATOMIC_SEQ_CST);
  case CT_SRS_INSTALLING:
    return __atomic_load_n(&st->installing, __ATOMIC_SEQ_CST);
  case CT_SRS_IN_FLIGHT:
    return __atomic_load_n(&st->in_flight, __ATOMIC_SEQ_CST);
  case CT_SRS_EXPIRED:
    return __atomic_load_n(&st->bound_expired, __ATOMIC_SEQ_CST);
  default: return __atomic_load_n(&st->unwaited, __ATOMIC_SEQ_CST);
  }
}
/* The sum (or, for `seen`, the union) of one word over every image. */
static int ct_srs_all(int which) {
  struct ct_seccomp_report_state *root =
      __atomic_load_n(&ct_srs_root, __ATOMIC_SEQ_CST);
  int v = ct_srs_word(root, which);
  for (unsigned i = 0; i < sizeof(root->joined) / sizeof(root->joined[0]);
       ++i) {
    struct ct_seccomp_report_state *st =
        __atomic_load_n(&root->joined[i], __ATOMIC_SEQ_CST);
    if (st == NULL) break;
    if (which == CT_SRS_SEEN) v |= ct_srs_word(st, which);
    else v += ct_srs_word(st, which);
  }
  return v;
}
/* This thread's report brackets open in this image. */
static __thread int ct_report_depth = 0;
/* Whether this image's init ran the probe below (whatever it found). A
 * strict bracket fails closed without it: an image that writes fragments
 * without having probed (init took it for one on the shared-memory set)
 * cannot tell a filter set before exec from none. A fork child inherits it
 * with the answer; an exec'd image starts at 0 again. */
static int ct_seccomp_probed = 0;
/* The wait's bound: far beyond any report's few calls. */
static long ct_report_wait_bound_ns = 2000000000L;

#ifndef PR_SET_SECCOMP
#define PR_SET_SECCOMP 22
#endif
#ifndef SECCOMP_SET_MODE_STRICT
#define SECCOMP_SET_MODE_STRICT 0
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif

static void ct_mark_seccomp_seen(int bit) {
  __atomic_fetch_or(&ct_srs->seen, bit, __ATOMIC_SEQ_CST);
}

#ifdef CT_REPORT_CALLS_RACE_TEST
/* TEST-ONLY, never in a shipped build (-d:ioMonReportCallsRaceTest;
 * tests/linux/test_io_mon_linux_dropped_record_is_a_loss.nim). A program
 * finds these with dlsym. `repro_test_park_next_report(word)` parks the next
 * report whose bracket opens, right after its check and before its calls;
 * `repro_test_park_next_install(word)` parks the next install right after
 * its pending mark and before its wait. A parked thread stores 1 in *word,
 * wakes its waiters, and sleeps on the word until the program stores
 * anything else there and wakes it (futex(2), FUTEX_WAIT). The getters read
 * the shared state; REPRO_TEST_REPORT_WAIT_BOUND_MS sets the wait's bound. */
#include <linux/futex.h>
static int *ct_race_park_report = NULL;
static int *ct_race_park_install = NULL;

static void ct_race_park(int **slot) {
  int *word = __atomic_exchange_n(slot, NULL, __ATOMIC_SEQ_CST);
  if (word == NULL) return;
  __atomic_store_n(word, 1, __ATOMIC_SEQ_CST);
  ct_raw_syscall6(SYS_futex, (long)word, FUTEX_WAKE_PRIVATE, 1 << 30, 0, 0,
                  0);
  while (__atomic_load_n(word, __ATOMIC_SEQ_CST) == 1)
    ct_raw_syscall6(SYS_futex, (long)word, FUTEX_WAIT_PRIVATE, 1, 0, 0, 0);
}

void repro_test_park_next_report(int *word)
    __attribute__((visibility("default")));
void repro_test_park_next_report(int *word) {
  __atomic_store_n(&ct_race_park_report, word, __ATOMIC_SEQ_CST);
}
void repro_test_park_next_install(int *word)
    __attribute__((visibility("default")));
void repro_test_park_next_install(int *word) {
  __atomic_store_n(&ct_race_park_install, word, __ATOMIC_SEQ_CST);
}
int repro_test_report_calls_in_flight(void)
    __attribute__((visibility("default")));
int repro_test_report_calls_in_flight(void) {
  return ct_srs_all(CT_SRS_IN_FLIGHT);
}
int repro_test_report_installs_pending(void)
    __attribute__((visibility("default")));
int repro_test_report_installs_pending(void) {
  return ct_srs_all(CT_SRS_INSTALLING);
}
int repro_test_report_wait_bound_expired(void)
    __attribute__((visibility("default")));
int repro_test_report_wait_bound_expired(void) {
  return ct_srs_all(CT_SRS_EXPIRED);
}
void *repro_test_seccomp_report_state(void)
    __attribute__((visibility("default")));
void *repro_test_seccomp_report_state(void) {
  return __atomic_load_n(&ct_srs_root, __ATOMIC_SEQ_CST);
}
#endif

/* The state every shim image in the global scope shares: the definition
 * the dynamic linker finds first there (ONE STATE PER PROCESS). Called by
 * every image's constructor (repro_linux_monitor_constructor), whether or not
 * it goes on to monitor (an image that stands down still notes the installs
 * its syscall(2) and prctl see), and only AFTER
 * ct_linux_preload_prime_real_functions: its dlopen and dlsym go through
 * glibc's dlerror bookkeeping, which frees through the process's free, and a
 * static ASan runtime's free reads the clock, which must not be resolved
 * inside that free (tests/linux/test_io_mon_shim_static_asan_host). */
void *ct_linux_preload_real_dlsym(void *handle, char *name);
extern void *ct_linux_preload_runtime_definition(const char *name)
    __attribute__((weak, visibility("hidden")));
typedef void *(*ct_srs_dlopen_fn)(const char *, int);

/* Keeps the image that holds the given address loaded for the life of the
 * process: a dlopen of it, already loaded (RTLD_NOLOAD), with RTLD_NODELETE,
 * whose handle is never closed. The dlopen is the C runtime's own
 * definition. 1 when it holds. A state that another image reads must outlive every dlclose of
 * its image, or that read touches unmapped memory (SIGSEGV in the
 * program). A pinned image is never unmapped, so its destructors run at
 * process exit, not at its dlclose.
 *
 * The dlopen can only name the image by its file path, and the loader
 * resolves that name in the caller's link-map namespace. A copy of the
 * root's own file opened with dlmopen in a namespace of its own finds the
 * root's state through the main program's scope, but the root's path,
 * opened from its namespace, is that copy itself. So the pin holds only if the
 * handle is the image's own link map (dladdr1 RTLD_DL_LINKMAP, dlinfo
 * RTLD_DI_LINKMAP; https://man7.org/linux/man-pages/man3/dladdr.3.html and
 * dlinfo.3.html); any other image it names is not pinned for this one. That
 * dlopen has then pinned the other image instead, which only keeps it to
 * process exit.
 *
 * An image linked `-z nodelete` is never unmapped and needs no dlopen. That is
 * every shim whose linker knows `-z initfirst` (linux_preload.nim.cfg). A copy
 * of it opened with dlmopen can run this before its namespace's C runtime is
 * initialised, when no dlopen may name a file ("NO LOADER CALL THAT NAMES A
 * FILE BEFORE THE C RUNTIME IS INITIALISED"): the pin of any other image then
 * fails. (Of two preloaded shims each waits for the other libraries, so the C
 * runtime is initialised by then.) */
static int ct_c_runtime_uninitialized_at_start(void);
static int ct_srs_never_unloaded(const struct link_map *image) {
  if (image->l_ld == NULL) return 0;
  for (const ElfW(Dyn) *d = image->l_ld; d->d_tag != DT_NULL; ++d)
    if (d->d_tag == DT_FLAGS_1) return (d->d_un.d_val & DF_1_NODELETE) != 0;
  return 0;
}
static int ct_srs_pin_image(ct_srs_dlopen_fn real_open, const void *addr) {
  Dl_info info;
  struct link_map *image = NULL;
  struct link_map *held = NULL;
#ifdef CT_REPORT_CALLS_RACE_TEST
  /* TEST BUILDS ONLY: REPRO_TEST_SRS_PIN_FAILS=self or =root makes that pin
   * fail as a failed dlopen would, so a test can show that the image then
   * stays on its own and both images still work. */
  const char *fail = getenv("REPRO_TEST_SRS_PIN_FAILS");
  if (fail != NULL &&
      strcmp(fail, addr == (const void *)ct_srs ? "self" : "root") == 0)
    return 0;
#endif
  if (real_open == NULL ||
      !dladdr1(addr, &info, (void **)&image, RTLD_DL_LINKMAP) ||
      image == NULL)
    return 0;
  if (ct_srs_never_unloaded(image)) return 1;
  if (ct_c_runtime_uninitialized_at_start() || info.dli_fname == NULL ||
      info.dli_fname[0] == 0)
    return 0;
  void *handle =
      real_open(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE);
  return handle != NULL && dlinfo(handle, RTLD_DI_LINKMAP, &held) == 0 &&
         held == image;
}

void ct_linux_seccomp_report_state_adopt(void)
    __attribute__((visibility("hidden")));
void ct_linux_seccomp_report_state_adopt(void) {
  /* Looked up in the main program's scope, not with RTLD_DEFAULT: the shim
   * is linked -Bsymbolic (DT_SYMBOLIC), which puts the shim itself first in
   * the scope RTLD_DEFAULT searches for a caller inside it, so every image
   * would find its own. The dlopen is the C runtime's own definition, and so
   * is the lookup (ct_linux_preload_real_dlsym): no other preloaded library's
   * hook runs for them. */
  ct_srs_dlopen_fn real_open = ct_linux_preload_runtime_definition == NULL
      ? NULL
      : (ct_srs_dlopen_fn)ct_linux_preload_runtime_definition("dlopen");
  void *main_scope = real_open ? real_open(NULL, RTLD_LAZY) : NULL;
  void *shared = main_scope == NULL ? NULL :
      ct_linux_preload_real_dlsym(
          main_scope, (char *)"repro_linux_seccomp_report_state_v1");
  /* A failed lookup leaves an error on this thread; consume it so the
   * program's next dlerror() does not report a lookup the shim made. */
  (void)dlerror();
  if (shared == NULL || shared == (void *)ct_srs) return;
  /* Once joined, the root reads this image's state and this image reads
   * the root's, for as long as the process lives: both images are pinned
   * first, and an image that cannot pin both does not join (it stays on
   * its own, as an image outside the global scope does). A root loaded at
   * startup is never unloaded anyway; a root that was itself dlopen'ed
   * would otherwise go with its dlclose while this image still reads it. */
  /* When the root's pin fails after this image's own pin held, this image
   * stays pinned although it does not join: harmless, it only lives on to
   * process exit. */
  int pinned = ct_srs_pin_image(real_open, ct_srs) &&
               ct_srs_pin_image(real_open, shared);
  (void)dlerror();
  if (!pinned) return;
  /* This image's own state enters the root's list; nothing is copied, so a
   * count this image made before (its init can run from an interposer
   * before its constructors) stays where it is, and is read from now on. */
  struct ct_seccomp_report_state *root =
      (struct ct_seccomp_report_state *)shared;
  for (unsigned i = 0; i < sizeof(root->joined) / sizeof(root->joined[0]);
       ++i) {
    struct ct_seccomp_report_state *empty = NULL;
    if (__atomic_compare_exchange_n(&root->joined[i], &empty, ct_srs, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
      __atomic_store_n(&ct_srs_root, root, __ATOMIC_SEQ_CST);
      return;
    }
    if (empty == ct_srs) return;   /* joined already */
  }
}

static long ct_monotonic_ns(void) {
  struct timespec ts;
  if (ct_raw_syscall6(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&ts, 0, 0, 0,
                      0) != 0)
    return 0;
  return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

/* An install is about to be made: no other thread's report call may be in
 * flight once it is. Returns 0 when none is, 1 when the bound ran out first.
 * Once a filter is in place no wait is needed (every bracket opened since is
 * refused, and one opened before stops at its next ct_linux_report_calls_ok)
 * and none is made: a wait makes system calls, under that filter. It spins
 * first, with no system call, then polls every 50 microseconds, bounded both
 * in time and in polls: a clock that cannot be read (taken as 0) never ends
 * the wait early, and cannot make it endless either. */
static int ct_wait_report_calls(void) {
  long start = -1;
  long polls = 0;
  for (int spin = 0;; ++spin) {
    if (ct_srs_all(CT_SRS_SEEN) & CT_SECCOMP_INSTALLED) return 0;
    int others = ct_srs_all(CT_SRS_IN_FLIGHT) - ct_report_depth;
    if (others <= 0) return 0;
    if (spin < 1000) {
      __asm__ __volatile__("" ::: "memory");
      continue;
    }
    long now = ct_monotonic_ns();
    if (start < 0) start = now;
    if (now - start > ct_report_wait_bound_ns ||
        ++polls > ct_report_wait_bound_ns / 50000) {
      __atomic_add_fetch(&ct_srs->bound_expired, 1, __ATOMIC_SEQ_CST);
      return 1;
    }
    struct timespec pause = {0, 50000};
    ct_raw_syscall6(SYS_nanosleep, (long)&pause, 0, 0, 0, 0, 0);
  }
}

static int ct_is_seccomp_install(long nr, long a1) {
#ifdef SYS_seccomp
  if (nr == SYS_seccomp &&
      (a1 == SECCOMP_SET_MODE_STRICT || a1 == SECCOMP_SET_MODE_FILTER))
    return 1;
#endif
#ifdef SYS_prctl
  if (nr == SYS_prctl && a1 == PR_SET_SECCOMP) return 1;
#endif
  (void)nr;
  (void)a1;
  return 0;
}

/* BEFORE a call that may install a seccomp filter: seccomp(2) setting
 * strict or filter mode, or prctl(PR_SET_SECCOMP). Marks it pending, then
 * waits for report calls in flight (THE HANDSHAKE). Returns non-zero when it
 * noted one (2 when the wait ran out, and the install is also counted
 * `unwaited`), which the caller passes to ct_linux_note_seccomp_call_done
 * unchanged. */
int ct_linux_note_seccomp_call(long nr, long a1)
    __attribute__((visibility("hidden")));
int ct_linux_note_seccomp_call(long nr, long a1) {
  if (!ct_is_seccomp_install(nr, a1)) return 0;
  __atomic_add_fetch(&ct_srs->installing, 1, __ATOMIC_SEQ_CST);
#ifdef CT_REPORT_CALLS_RACE_TEST
  ct_race_park(&ct_race_park_install);
#endif
  if (ct_wait_report_calls()) {
    __atomic_add_fetch(&ct_srs->unwaited, 1, __ATOMIC_SEQ_CST);
    return 2;
  }
  return 1;
}

/* AFTER such a call: a filter if it succeeded (a call that returns a
 * listener's descriptor succeeded too; a TSYNC failure's thread id is
 * taken for one, which only costs a report route), and the pending mark
 * `noted` (ct_linux_note_seccomp_call's result) withdrawn. The bit is set
 * before the withdrawal, so a report never sees neither. */
void ct_linux_note_seccomp_call_done(int noted, long nr, long a1,
                                     long result)
    __attribute__((visibility("hidden")));
void ct_linux_note_seccomp_call_done(int noted, long nr, long a1,
                                     long result) {
  if (!ct_is_seccomp_install(nr, a1)) return;
  if (result >= 0) ct_mark_seccomp_seen(CT_SECCOMP_INSTALLED);
  if (noted == 2) __atomic_sub_fetch(&ct_srs->unwaited, 1, __ATOMIC_SEQ_CST);
  if (noted) __atomic_sub_fetch(&ct_srs->installing, 1, __ATOMIC_SEQ_CST);
}

/* At shim init: the Seccomp field of /proc/thread-self/status (proc(5);
 * seccomp is per thread, and this is the thread that will run the program),
 * or of /proc/self/status on a kernel without thread-self, read with raw
 * calls so no hook of this image runs. A field that is not 0, a file that
 * cannot be read, or one without the field all mark the process: the
 * report then stays silent rather than risk a killed program. */
static void ct_seccomp_probe_status(void);
void ct_linux_seccomp_probe_at_init(void)
    __attribute__((visibility("hidden")));
void ct_linux_seccomp_probe_at_init(void) {
#ifdef CT_REPORT_CALLS_RACE_TEST
  const char *bound = getenv("REPRO_TEST_REPORT_WAIT_BOUND_MS");
  if (bound != NULL) ct_report_wait_bound_ns = strtol(bound, NULL, 10) * 1000000L;
#endif
  /* An earlier constructor installed one through a route this image saw:
   * make no call under it. Otherwise the read is bracketed like a report's
   * calls, so an install on another thread waits for it (THE HANDSHAKE). */
  if (ct_srs_all(CT_SRS_SEEN) != 0 || ct_srs_all(CT_SRS_INSTALLING) != 0)
    return;
  ++ct_report_depth;
  __atomic_add_fetch(&ct_srs->in_flight, 1, __ATOMIC_SEQ_CST);
  if (ct_srs_all(CT_SRS_SEEN) == 0 && ct_srs_all(CT_SRS_INSTALLING) == 0) {
    ct_seccomp_probe_status();
    __atomic_store_n(&ct_seccomp_probed, 1, __ATOMIC_SEQ_CST);
  }
  __atomic_sub_fetch(&ct_srs->in_flight, 1, __ATOMIC_SEQ_CST);
  --ct_report_depth;
}

static void ct_seccomp_probe_status(void) {
  char buf[8192];
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD,
                            (long)"/proc/thread-self/status",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd == -ENOENT)
    fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/status",
                         O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) {
    ct_mark_seccomp_seen(CT_SECCOMP_AT_INIT);
    return;
  }
  long len = 0;
  while (len < (long)sizeof(buf) - 1) {
    long n = ct_raw_syscall6(SYS_read, fd, (long)(buf + len),
                             (long)sizeof(buf) - 1 - len, 0, 0, 0);
    if (n <= 0) break;
    len += n;
  }
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  buf[len] = 0;
  const char *field = strstr(buf, "\nSeccomp:");
  if (field == NULL) {
    ct_mark_seccomp_seen(CT_SECCOMP_AT_INIT);
    return;
  }
  field += strlen("\nSeccomp:");
  while (*field == ' ' || *field == '\t') ++field;
  if (*field != '0' || (field[1] != '\n' && field[1] != 0))
    ct_mark_seccomp_seen(CT_SECCOMP_AT_INIT);
}

/* Opens a bracket of report calls (THE HANDSHAKE): 1 when they may be
 * made, and ct_linux_report_calls_end must follow; 0 when not. Never while
 * an install is pending, nor once one has succeeded. `strict`: a filter
 * active since init forbids them too, as does an image that did not probe
 * (the marker's mknodat, which no program is expected to make); otherwise
 * it does not (mapping the budget page: openat, fstat, read, geteuid,
 * fstatfs, a shared writable mmap and close). A filter set before the exec
 * that let the program start may still forbid one of those: the shim's own
 * init makes openat, fstat, read and close calls under it, so such a filter
 * that kills them kills the program there already, but one that kills
 * geteuid, fstatfs (which the shim's init makes only on some file systems)
 * or a shared mmap, and nothing the shim's init needs, kills the program at
 * the page's mapping. That is a stated limit
 * (event-transport-and-loss-freedom.md §4.3). */
int ct_linux_report_calls_begin(int strict)
    __attribute__((visibility("hidden")));
int ct_linux_report_calls_begin(int strict) {
  /* This thread's depth first, so an install a signal handler makes on it
   * from here on never waits for this thread's own bracket. */
  ++ct_report_depth;
  __atomic_add_fetch(&ct_srs->in_flight, 1, __ATOMIC_SEQ_CST);
  int seen = ct_srs_all(CT_SRS_SEEN);
  int installing = ct_srs_all(CT_SRS_INSTALLING);
  if (strict && !__atomic_load_n(&ct_seccomp_probed, __ATOMIC_SEQ_CST))
    seen |= CT_SECCOMP_AT_INIT;
  if (installing != 0 ||
      (strict ? seen != 0 : (seen & CT_SECCOMP_INSTALLED) != 0)) {
    __atomic_sub_fetch(&ct_srs->in_flight, 1, __ATOMIC_SEQ_CST);
    --ct_report_depth;
    return 0;
  }
#ifdef CT_REPORT_CALLS_RACE_TEST
  ct_race_park(&ct_race_park_report);
#endif
  return 1;
}

/* Inside an open bracket, before each of its calls: 0 once a filter has
 * been installed since the bracket opened, or an install whose wait ran out
 * is under way (its filter may be in place before its mark), when the
 * report must make no further call. An install that is waiting for this
 * bracket does not stop it: it is waiting precisely so this report can
 * finish. */
int ct_linux_report_calls_ok(void) __attribute__((visibility("hidden")));
int ct_linux_report_calls_ok(void) {
  return (ct_srs_all(CT_SRS_SEEN) & CT_SECCOMP_INSTALLED) == 0 &&
         ct_srs_all(CT_SRS_UNWAITED) == 0;
}

void ct_linux_report_calls_end(void) __attribute__((visibility("hidden")));
void ct_linux_report_calls_end(void) {
  __atomic_sub_fetch(&ct_srs->in_flight, 1, __ATOMIC_SEQ_CST);
  --ct_report_depth;
}

/* In a fork child with its own address space (never a vfork or CLONE_VM
 * child, which shares the parent's count): the calls another thread of the
 * parent had in flight do not exist here, and a count left at 1 would make
 * every install of the child wait out the bound. An install another thread
 * had pending may have put its filter on this thread before the fork, so
 * it is taken for one. Called by every image of the child, and only once
 * the child is a single thread: the first image to run in this child clears
 * the shared words (`reset_pid` tells it is the first), and every image then
 * adds its own open brackets on this thread back, so one image's reset never
 * erases another's. */
static void ct_srs_fork_child_clear(struct ct_seccomp_report_state *st) {
  if (__atomic_load_n(&st->installing, __ATOMIC_SEQ_CST) != 0)
    __atomic_fetch_or(&st->seen, CT_SECCOMP_INSTALLED, __ATOMIC_SEQ_CST);
  __atomic_store_n(&st->installing, 0, __ATOMIC_SEQ_CST);
  __atomic_store_n(&st->unwaited, 0, __ATOMIC_SEQ_CST);
  __atomic_store_n(&st->in_flight, 0, __ATOMIC_SEQ_CST);
}

void ct_linux_report_calls_fork_child_reset(void) {
  int pid = (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  struct ct_seccomp_report_state *root =
      __atomic_load_n(&ct_srs_root, __ATOMIC_SEQ_CST);
  if (__atomic_exchange_n(&root->reset_pid, pid, __ATOMIC_SEQ_CST) != pid) {
    /* Every image's words, for an image whose hooks do not see this fork
     * (a raw one, issued through another image's route) resets none. */
    ct_srs_fork_child_clear(root);
    for (unsigned i = 0; i < sizeof(root->joined) / sizeof(root->joined[0]);
         ++i) {
      struct ct_seccomp_report_state *st =
          __atomic_load_n(&root->joined[i], __ATOMIC_SEQ_CST);
      if (st == NULL) break;
      ct_srs_fork_child_clear(st);
    }
  }
  __atomic_add_fetch(&ct_srs->in_flight, ct_report_depth, __ATOMIC_SEQ_CST);
}

void ct_linux_preload_after_raw_fork_syscall(long nr, long a1, long result)
    __attribute__((visibility("hidden")));
void ct_linux_preload_after_raw_fork_syscall(long nr, long a1, long result) {
  /* A raw call this image hears of only now (its pending mark, if a route
   * noted one, is settled by that route). */
  ct_linux_note_seccomp_call_done(0, nr, a1, result);
  /* A clone3's class from the copy its call was issued from, captured by
   * the syscall(2) route before the call (in a fork-like child, its copy of
   * the creator's capture), never from the program's block now. */
  int clone3_class = CT_RAW_CHILD_UNKNOWN;
#ifdef SYS_clone3
  if (nr == SYS_clone3 && result >= 0)
    clone3_class = ct_linux_raw_syscall_child_class(nr, a1,
                                                    CT_CLONE3_ARGS_SIZE_VER0);
#endif
  if (result > 0) {
#ifdef SYS_clone
    if (nr == SYS_clone && ct_clone_flags_make_vm_process((unsigned long)a1))
      ct_note_vm_process_parent(result);
#endif
#ifdef SYS_clone3
    if (nr == SYS_clone3 && clone3_class == CT_RAW_CHILD_VM_PROCESS)
      ct_note_vm_process_parent(result);
#endif
    return;
  }
  if (result != 0 || !ct_raw_call_forks(nr, a1, clone3_class)) return;
  int saved_errno = errno;
  int pid = (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  if (ct_raw_fork_reset_pid == pid) return;
  ct_raw_fork_child_reset();
  ct_raw_subscriber_fork_pid = pid;
  if (ct_raw_fork_child != NULL) ct_raw_fork_child(0);
  errno = saved_errno;
}

static ct_raw_syscall_hook_fn ct_raw_user_hook = NULL;
static void ct_raw_dispatch(long nr, long a1, long a2, long a3, long a4,
                            long a5, long a6, long result, int source) {
  ct_linux_preload_after_raw_fork_syscall(nr, a1, result);
  ct_raw_syscall_hook_fn hook = __atomic_load_n(&ct_raw_user_hook,
                                               __ATOMIC_ACQUIRE);
  if (hook != NULL) hook(nr, a1, a2, a3, a4, a5, a6, result, source);
}

/* In a call's child (result 0): a fork-like child (forks, from
 * ct_raw_call_forks) reclaims the shim state it inherited. A CLONE_VM child
 * shares the live parent lock, not an abandoned copy. */
static void ct_raw_owner_after_raw_fork(int forks, long result) {
  if (result == 0 && forks) ct_raw_fork_child_reset();
}

/* Resolution never re-enters itself on a thread.
 *
 * dlsym is not reentrant through the host: glibc's _dlerror_run frees the
 * thread's previous dlerror string with the process's free before it looks a
 * symbol up. When that free belongs to a runtime linked into the executable
 * (a static AddressSanitizer runtime, -static-libasan), it comes first in
 * symbol lookup and can call a hooked function before it returns: ASan's
 * quarantine refill reads clock_gettime. If that hook resolved its own real
 * function here, the nested dlsym would free the same dlerror string again,
 * and ASan aborts with "attempting double-free" before the host's main runs
 * (tests/linux/test_io_mon_shim_static_asan_host).
 *
 * So a resolution requested while another one is running on the same thread
 * returns NULL without calling dlsym. The slot stays empty and is resolved on
 * a later call; meanwhile the caller fails the call as for a missing symbol,
 * except the clock reads, which fall back to the raw system call
 * (ct_raw_clock_gettime) because allocators make them. Priming the clock
 * slots first does not avoid the nested call (measured: with the priming
 * reordered and no guard the test above still aborts), so the guard is what
 * stops it. The guard is a plain __thread int: the
 * shim's static TLS is set up before any hook runs, so reading it allocates
 * nothing. */
static __thread int ct_resolve_active = 0;

static void *ct_resolve(const char *name) {
  if (ct_resolve_active) return NULL;
  ct_resolve_active = 1;
  void *found = stackable_linux_preload_resolve_next(name);
  ct_resolve_active = 0;
  return found;
}

/* clock_gettime through the system call itself, for a clock read made while
 * the real function cannot be resolved (see ct_resolve). Returns -1 with
 * errno set on failure, as libc does. */
static int ct_raw_clock_gettime(clockid_t clock_id, struct timespec *tp) {
  long nr = SYS_clock_gettime;
#if defined(SYS_clock_gettime64) && __SIZEOF_LONG__ == 4
  /* A 32-bit build with a 64-bit time_t passes the 64-bit layout. */
  if (sizeof(tp->tv_sec) == 8) nr = SYS_clock_gettime64;
#endif
  long rc = ct_raw_syscall6(nr, (long)clock_id, (long)tp, 0, 0, 0, 0);
  if (rc < 0 && rc > -4096) { errno = (int)-rc; return -1; }
  return (int)rc;
}

/* Reserve `max` bytes of the capture arena; -1 when they do not fit. */
static long ct_raw_arena_reserve(unsigned long max) {
  unsigned long off = __atomic_load_n(&ct_raw_capture_arena_used,
                                      __ATOMIC_RELAXED);
  for (;;) {
    if (off > CT_RAW_ARENA_CAP || max > CT_RAW_ARENA_CAP - off) return -1;
    if (__atomic_compare_exchange_n(&ct_raw_capture_arena_used, &off,
                                    off + max, 1, __ATOMIC_ACQ_REL,
                                    __ATOMIC_RELAXED))
      return (long)off;
  }
}

/* Give back the unused tail of a reservation when nothing was reserved after
 * it (the common case); otherwise the tail is simply not reused. */
static void ct_raw_arena_shrink(unsigned long off, unsigned long max,
                                unsigned long used) {
  unsigned long expected = off + max;
  __atomic_compare_exchange_n(&ct_raw_capture_arena_used, &expected,
                              off + used, 0, __ATOMIC_ACQ_REL,
                              __ATOMIC_RELAXED);
}

static void ct_raw_capture_set(struct ct_raw_syscall_event *event, int slot,
                               unsigned long off, unsigned long len) {
  event->cap_off[slot] = off;
  event->cap_len[slot] = len;
  event->cap_mask |= 1 << slot;
}

/* Copy a NUL-terminated argument the kernel just accepted. */
static int ct_raw_capture_string(struct ct_raw_syscall_event *event, int slot,
                                 long value) {
  const char *text = (const char *)value;
  if (text == NULL) return 0;
  size_t len = strnlen(text, CT_RAW_CAPTURE_PATH_MAX);
  if (len >= CT_RAW_CAPTURE_PATH_MAX) return 0;
  long off = ct_raw_arena_reserve(len + 1);
  if (off < 0) return 0;
  memcpy(ct_raw_capture_arena + off, text, len);
  ct_raw_capture_arena[off + len] = '\0';
  ct_raw_capture_set(event, slot, (unsigned long)off, len);
  return 1;
}

/* What a descriptor names, from its /proc/self/fd link (AT_FDCWD: the working
 * directory). `require_path`: the answer must be a live absolute path (a
 * directory relative paths were resolved against); otherwise a link that is
 * not one -- pipe:[N], socket:[N], a deleted file -- is captured as EMPTY,
 * which tells the classifier the descriptor names no path. */
static int ct_raw_capture_fd(struct ct_raw_syscall_event *event, int slot,
                             long fd, int require_path) {
  long off = ct_raw_arena_reserve(CT_RAW_CAPTURE_PATH_MAX);
  if (off < 0) return 0;
  char *dst = ct_raw_capture_arena + off;
  long n;
  if ((int)fd == AT_FDCWD) {
    n = ct_raw_syscall6(SYS_getcwd, (long)dst, CT_RAW_CAPTURE_PATH_MAX, 0, 0,
                        0, 0);
    if (n > 0) n = (long)strnlen(dst, CT_RAW_CAPTURE_PATH_MAX);
  } else {
    char link[32] = "/proc/self/fd/";
    char digits[16];
    int nd = 0;
    unsigned long v = (unsigned long)(unsigned int)fd;
    if ((int)fd < 0) {
      ct_raw_arena_shrink((unsigned long)off, CT_RAW_CAPTURE_PATH_MAX, 0);
      return 0;
    }
    do { digits[nd++] = (char)('0' + v % 10); v /= 10; } while (v != 0);
    size_t at = strlen(link);
    while (nd > 0) link[at++] = digits[--nd];
    link[at] = '\0';
    n = ct_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)link, (long)dst,
                        CT_RAW_CAPTURE_PATH_MAX - 1, 0, 0);
    if (n > 0) dst[n] = '\0';
  }
  static const char deleted[] = " (deleted)";
  const size_t deleted_len = sizeof(deleted) - 1;
  int is_path = n > 0 && dst[0] == '/' &&
    !((size_t)n >= deleted_len &&
      memcmp(dst + n - deleted_len, deleted, deleted_len) == 0);
  if (n <= 0 || (!is_path && require_path)) {
    ct_raw_arena_shrink((unsigned long)off, CT_RAW_CAPTURE_PATH_MAX, 0);
    return 0;
  }
  if (!is_path) n = 0;
  dst[n] = '\0';
  ct_raw_arena_shrink((unsigned long)off, CT_RAW_CAPTURE_PATH_MAX,
                      (unsigned long)n + 1);
  ct_raw_capture_set(event, slot, (unsigned long)off, (unsigned long)n);
  return 1;
}

/* A pathname argument, and for a relative one the directory it was resolved
 * against (an empty pathname needs none: it is AT_EMPTY_PATH or ENOENT). */
static int ct_raw_capture_at_slots(struct ct_raw_syscall_event *event,
                                    long dirfd, long path,
                                    int path_slot, int base_slot) {
  if (!ct_raw_capture_string(event, path_slot, path)) return 0;
  const char *text = (const char *)path;
  if (text[0] == '\0' || text[0] == '/') return 1;
  return ct_raw_capture_fd(event, base_slot, dirfd, 1);
}

static int ct_raw_capture_at(struct ct_raw_syscall_event *event, long dirfd,
                             long path) {
  return ct_raw_capture_at_slots(event, dirfd, path,
                                 CT_RAW_CAP_PATH, CT_RAW_CAP_BASE);
}

/* Everything the deferred classification of `event` reads indirectly. The
 * set of syscalls here is exactly the set `classifyRawFileSyscall` reads a
 * pointer or a descriptor's path for; anything else needs no capture. */
/* A raw wait4 / waitid that reaped a child killed by a signal. The status is
 * read now, from the buffer the kernel just wrote (a fault there made the call
 * fail with EFAULT), because the program may reuse it before the event is
 * classified. A waitid with WNOWAIT reaps nothing: the reap that follows is
 * the one reported. A call that reached the kernel with no buffer for the
 * status (ct_reap_substitute gives one wherever the shim issues the call)
 * reaped a child whose end nobody can read any more: that is reported as
 * CT_REAPED_UNKNOWN, a loss. */
#define CT_REAPED_UNKNOWN (-1)
static void ct_raw_capture_reaped(struct ct_raw_syscall_event *event) {
  const long *a = event->args;
  long r = event->result;
  event->reaped_pid = 0;
  event->reaped_signal = 0;
#ifdef SYS_wait4
  if (event->nr == SYS_wait4 && r > 0) {
    event->reaped_pid = r;
    if (a[1] == 0) {
      event->reaped_signal = CT_REAPED_UNKNOWN;
    } else {
      int status;
      memcpy(&status, (const void *)a[1], sizeof status);
      if (WIFSIGNALED(status)) event->reaped_signal = WTERMSIG(status);
    }
  }
#endif
#ifdef SYS_waitid
  if (event->nr == SYS_waitid && r == 0 && (a[3] & WNOWAIT) == 0) {
    if (a[2] == 0) {
      event->reaped_signal = CT_REAPED_UNKNOWN;
    } else {
      /* The three fields, read through the pointer: no siginfo copy on
       * the program's stack, which the handler runs on. */
      const siginfo_t *si = (const siginfo_t *)a[2];
      pid_t reaped = si->si_pid;
      int code = si->si_code;
      int status = si->si_status;
      if (reaped != 0 && (code == CLD_KILLED || code == CLD_DUMPED)) {
        event->reaped_pid = reaped;
        event->reaped_signal = status;
      }
    }
  }
#endif
}

/* A raw wait4 / waitid whose caller gave the kernel no status buffer is
 * given one of the shim's own wherever the shim issues the call itself (the
 * syscall(2) replacement, a trapped call replayed in the handler), so how the
 * child ended is known and nothing has to be reported as unknown. The caller
 * asked for no status, so nothing is copied back to it. Only a call the
 * program's own context issues (a blocking call at a context stub) keeps its
 * null buffer; it reaped a child, and that is reported as unknown. */
struct ct_reap_buffers {
  int status;
  siginfo_t info;
};
/* The buffers live in a static pool, not on the stack of the hook that
 * issues the call (the trap handler's frame is on the program's stack, under
 * the hook stack budget). A buffer is busy from the call to its record, and
 * the call returns at once or blocks only in the syscall(2) body. With every
 * buffer busy the call keeps its null pointer, and its reap, if any, is
 * reported as unknown. */
#define CT_REAP_SLOTS 64
struct ct_reap_slot {
  volatile int busy;
  struct ct_reap_buffers buffers;
};
static struct ct_reap_slot ct_reap_slots[CT_REAP_SLOTS];

static struct ct_reap_buffers *ct_reap_take(void) {
  for (int i = 0; i < CT_REAP_SLOTS; ++i) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&ct_reap_slots[i].busy, &expected, 1, 0,
                                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      return &ct_reap_slots[i].buffers;
  }
  return NULL;
}

static void ct_reap_give(struct ct_reap_buffers *buffers) {
  if (buffers == NULL) return;
  struct ct_reap_slot *slot = (struct ct_reap_slot *)(
      (char *)buffers - offsetof(struct ct_reap_slot, buffers));
  __atomic_store_n(&slot->busy, 0, __ATOMIC_RELEASE);
}

/* Gives the call a buffer of the shim's own where it has none. Returns the
 * buffers taken (to be given back once the call is recorded), or NULL. */
static struct ct_reap_buffers *ct_reap_substitute(long nr, long *args) {
  int slot_arg = -1;
#ifdef SYS_wait4
  if (nr == SYS_wait4 && args[1] == 0) slot_arg = 1;
#endif
#ifdef SYS_waitid
  if (nr == SYS_waitid && args[2] == 0) slot_arg = 2;
#endif
  if (slot_arg < 0) return NULL;
  struct ct_reap_buffers *buffers = ct_reap_take();
  if (buffers == NULL) return NULL;
  buffers->status = 0;
  buffers->info.si_pid = 0;
  args[slot_arg] = slot_arg == 1 ? (long)&buffers->status
                                 : (long)&buffers->info;
  return buffers;
}

/* After a call ct_reap_substitute gave a buffer to: the arguments the call
 * is recorded with name that buffer again, where the program's null pointer
 * was put back. */
static void ct_reap_repoint(long nr, long *args,
                            struct ct_reap_buffers *buffers) {
  if (buffers == NULL) return;
#ifdef SYS_wait4
  if (nr == SYS_wait4 && args[1] == 0) args[1] = (long)&buffers->status;
#endif
#ifdef SYS_waitid
  if (nr == SYS_waitid && args[2] == 0) args[2] = (long)&buffers->info;
#endif
  (void)nr;
  (void)args;
  (void)buffers;
}

static void ct_raw_capture_event(struct ct_raw_syscall_event *event) {
  const long *a = event->args;
  long r = event->result;
  int needed = 1;
  int ok = 1;
  event->capture = CT_RAW_CAPTURE_NONE;
  event->cap_mask = 0;
  event->how_set = 0;
  ct_raw_capture_reaped(event);
  if (r == -EFAULT) return; /* the classifier treats a fault as loss */
  switch (event->nr) {
#ifdef SYS_open
  case SYS_open:
#endif
#ifdef SYS_creat
  case SYS_creat:
#endif
#ifdef SYS_unlink
  case SYS_unlink:
#endif
#ifdef SYS_rmdir
  case SYS_rmdir:
#endif
#ifdef SYS_mkdir
  case SYS_mkdir:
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
  case SYS_truncate:
    ok = ct_raw_capture_at(event, AT_FDCWD, a[0]);
    break;
  case SYS_renameat2:
    /* Only successful mutations need paths. A failed call may not have read
     * either pointer (e.g. EBADF), so do not dereference it here. EFAULT was
     * already left for the classifier's fail-closed handling above. */
    if (r == 0)
      ok = ct_raw_capture_at(event, a[0], a[1]) &&
           ct_raw_capture_at_slots(event, a[2], a[3],
                                   CT_RAW_CAP_NEW_PATH, CT_RAW_CAP_NEW_BASE);
    else
      needed = 0;
    break;
  case SYS_openat:
  case SYS_unlinkat:
  case SYS_mkdirat:
#ifdef SYS_newfstatat
  case SYS_newfstatat:
#endif
#ifdef SYS_fstatat64
  case SYS_fstatat64:
#endif
  case SYS_faccessat:
  case SYS_readlinkat:
#ifdef SYS_statx
  case SYS_statx:
#endif
    ok = ct_raw_capture_at(event, a[0], a[1]);
    break;
#ifdef SYS_openat2
  case SYS_openat2:
    ok = ct_raw_capture_at(event, a[0], a[1]);
    if (ok && r >= 0 && a[2] != 0) {
      /* struct open_how { u64 flags; u64 mode; u64 resolve; } (openat2(2)) */
      memcpy(&event->how_flags, (const void *)a[2], sizeof(event->how_flags));
      memcpy(&event->how_mode, (const char *)a[2] + 8,
             sizeof(event->how_mode));
      event->how_set = 1;
    }
    break;
#endif
#ifdef SYS_symlink
  case SYS_symlink:
    ok = ct_raw_capture_string(event, CT_RAW_CAP_TARGET, a[0]) &&
         ct_raw_capture_at(event, AT_FDCWD, a[1]);
    break;
#endif
  case SYS_symlinkat:
    ok = ct_raw_capture_string(event, CT_RAW_CAP_TARGET, a[0]) &&
         ct_raw_capture_at(event, a[1], a[2]);
    break;
  /* Descriptors: whenever the call succeeded, even with 0 bytes, so the
   * classifier never falls back to the live descriptor table, which by then
   * may map the number to another file. */
  case SYS_read:
  case SYS_getdents64:
  case SYS_write:
  case SYS_pwrite64:
  case SYS_writev:
  case SYS_pwritev:
    if (r >= 0) ok = ct_raw_capture_fd(event, CT_RAW_CAP_FD0, a[0], 0);
    break;
  case SYS_sendfile: /* sendfile(out_fd, in_fd, ...) */
    if (r >= 0)
      ok = ct_raw_capture_fd(event, CT_RAW_CAP_FD0, a[1], 0) &&
           ct_raw_capture_fd(event, CT_RAW_CAP_FD1, a[0], 0);
    break;
  case SYS_copy_file_range: /* (fd_in, off_in, fd_out, ...) */
  case SYS_splice:
    if (r >= 0)
      ok = ct_raw_capture_fd(event, CT_RAW_CAP_FD0, a[0], 0) &&
           ct_raw_capture_fd(event, CT_RAW_CAP_FD1, a[2], 0);
    break;
  default:
    needed = 0;
    break;
  }
  if (needed)
    event->capture = ok ? CT_RAW_CAPTURE_OK : CT_RAW_CAPTURE_FAILED;
}

/* UNCLASSIFIED EVENTS ARE REPORTED, NEVER DROPPED SILENTLY.
 *
 * A trapped event is classified later, outside signal context, by a drain
 * that takes the shim's locks. Some image ends cannot run that drain: the
 * thread is inside a hook (a host signal handler interrupted one, so the
 * locks may be held), the process is a fork child skipping monitor
 * bookkeeping until exec, or the event arrived after the process's final
 * drain. Withholding a fragment's commit marker shows nothing on the
 * shared-memory transport, which has no such marker, so those paths used to
 * end with a capture that was complete in name and silently lacked the
 * events.
 *
 * Instead they write one pre-encoded event-loss frame to a fragment file of
 * their own, with raw syscalls only (openat, writev, close), so the merge
 * downgrades the capture to incomplete. The frame is encoded once by the
 * shim at init (`ct_linux_preload_arm_inline_loss_report`); only the pid and
 * thread id are filled in here. Async-signal-safe, lock-free, no
 * allocation, a few hundred bytes of stack, errno preserved. */
#define CT_INLINE_LOSS_DIR_CAP 4096
#define CT_INLINE_LOSS_FRAME_CAP 4096
static char ct_inline_loss_dir[CT_INLINE_LOSS_DIR_CAP];
static unsigned char ct_inline_loss_frame[CT_INLINE_LOSS_FRAME_CAP];
static long ct_inline_loss_frame_len = 0;   /* 0: not armed */
static long ct_inline_loss_pid_offset = -1;
static long ct_inline_loss_tid_offset = -1;
static int ct_inline_final_drain_pid = 0;
/* The last (pid, reserved-count) reported, so the paths that can report
 * more than once for the same events (glibc's PATH search tries one execve
 * per candidate) write one frame. A race only duplicates a frame. */
static int ct_inline_loss_reported_pid = 0;
static long ct_inline_loss_reported_count = -1;
static int ct_report_unclassified_inline_events(void);

/* Arm the report. `dir` must be absolute (a host may chdir before it ends);
 * `pid_offset`/`tid_offset` locate the frame's little-endian u64 pid and
 * thread id, or are -1 when the frame carries none. Returns 1 when armed;
 * the shim reports a failure to arm as event-loss itself, since nothing
 * could report a later unclassified event. */
int ct_linux_preload_arm_inline_loss_report(const char *dir,
                                            const unsigned char *frame,
                                            long frame_len, long pid_offset,
                                            long tid_offset)
    __attribute__((visibility("default")));
int ct_linux_preload_arm_inline_loss_report(const char *dir,
                                            const unsigned char *frame,
                                            long frame_len, long pid_offset,
                                            long tid_offset) {
  __atomic_store_n(&ct_inline_loss_frame_len, 0, __ATOMIC_RELEASE);
  if (dir == NULL || dir[0] != '/' || frame == NULL || frame_len <= 0 ||
      frame_len > CT_INLINE_LOSS_FRAME_CAP)
    return 0;
  size_t dir_len = strlen(dir);
  if (dir_len >= CT_INLINE_LOSS_DIR_CAP) return 0;
  if (pid_offset < 0 || pid_offset + 8 > frame_len ||
      tid_offset < 0 || tid_offset + 8 > frame_len ||
      (pid_offset < tid_offset ? pid_offset + 8 > tid_offset
                               : tid_offset + 8 > pid_offset)) {
    pid_offset = -1;
    tid_offset = -1;
  }
  memcpy(ct_inline_loss_dir, dir, dir_len + 1);
  memcpy(ct_inline_loss_frame, frame, (size_t)frame_len);
  ct_inline_loss_pid_offset = pid_offset;
  ct_inline_loss_tid_offset = tid_offset;
  __atomic_store_n(&ct_inline_loss_frame_len, frame_len, __ATOMIC_RELEASE);
  return 1;
}

static long ct_inline_loss_append_decimal(char *out, long at, long cap,
                                          unsigned long value) {
  char digits[24];
  int n = 0;
  do {
    digits[n++] = (char)('0' + value % 10);
    value /= 10;
  } while (value != 0 && n < (int)sizeof(digits));
  while (n > 0 && at < cap) out[at++] = digits[--n];
  return at;
}

static long ct_inline_loss_append_text(char *out, long at, long cap,
                                       const char *text) {
  while (*text != '\0' && at < cap) out[at++] = *text++;
  return at;
}

/* Append one pre-encoded loss frame, with `pid`/`tid` filled in at the
 * offsets given (-1: none), to "repro-monitor-<pid>-<tid><suffix>" in the
 * armed fragment directory. Raw syscalls only; async-signal-safe, no locks,
 * no allocation. Returns 1 when the whole frame was written. */
static int ct_writev_loss_frame(long fd, const unsigned char *frame,
                                long frame_len, long po, long to, long pid,
                                long tid);
static int ct_write_loss_frame(const unsigned char *frame, long frame_len,
                               long po, long to, const char *suffix,
                               long pid, long tid) {
  /* The directory is opened first and the file created relative to it, so
   * only the short file name is built here, whatever the directory's
   * length. The name differs from the thread's ordinary fragment by its
   * suffix, and a reused pid/tid appends another whole frame to it
   * (O_APPEND), which the merge reads like any other.
   *
   * O_NONBLOCK: the monitored program knows its pid and tid, so it can put a
   * FIFO at this name first, and a write-only open of a FIFO with no reader
   * waits for one for ever (POSIX open(2), O_NONBLOCK). Non-blocking, that
   * open fails (ENXIO) and the frame is not written; the merge grades the
   * non-regular entry it finds at the name as event loss instead. A full
   * pipe with a reader fails the writev with EAGAIN the same way. It changes
   * nothing for a regular file. */
  char name[96];
  const long cap = (long)sizeof(name) - 1;
  long at = 0;
  at = ct_inline_loss_append_text(name, at, cap, "repro-monitor-");
  at = ct_inline_loss_append_decimal(name, at, cap, (unsigned long)pid);
  at = ct_inline_loss_append_text(name, at, cap, "-");
  at = ct_inline_loss_append_decimal(name, at, cap, (unsigned long)tid);
  at = ct_inline_loss_append_text(name, at, cap, suffix);
  name[at] = '\0';
  long dirfd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)ct_inline_loss_dir,
                               O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
  long fd = -1;
  if (dirfd >= 0) {
    fd = ct_raw_syscall6(SYS_openat, dirfd, (long)name,
                         O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC |
                             O_NOFOLLOW | O_NONBLOCK,
                         0600, 0, 0);
    ct_raw_syscall6(SYS_close, dirfd, 0, 0, 0, 0, 0);
  }
  if (fd < 0) return 0;
  int written = ct_writev_loss_frame(fd, frame, frame_len, po, to, pid, tid);
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  return written;
}

/* Write one pre-encoded loss frame, with `pid`/`tid` filled in at the
 * offsets given (-1: none), to the open descriptor `fd`. Raw syscalls only;
 * async-signal-safe, no locks, no allocation. Returns 1 when the whole frame
 * was written. */
static int ct_writev_loss_frame(long fd, const unsigned char *frame,
                                long frame_len, long po, long to, long pid,
                                long tid) {
  unsigned char pid_bytes[8], tid_bytes[8];
  for (int i = 0; i < 8; ++i) {
    pid_bytes[i] = (unsigned char)((unsigned long long)pid >> (8 * i));
    tid_bytes[i] = (unsigned char)((unsigned long long)tid >> (8 * i));
  }
  /* One writev, so the frame lands whole even if another thread appends
   * to the same file (O_APPEND). */
  struct iovec parts[5];
  int count = 0;
  if (po < 0) {
    parts[count].iov_base = (void *)frame;
    parts[count++].iov_len = (size_t)frame_len;
  } else {
    long first = po < to ? po : to, second = po < to ? to : po;
    unsigned char *first_bytes = po < to ? pid_bytes : tid_bytes;
    unsigned char *second_bytes = po < to ? tid_bytes : pid_bytes;
    parts[count].iov_base = (void *)frame;
    parts[count++].iov_len = (size_t)first;
    parts[count].iov_base = first_bytes;
    parts[count++].iov_len = 8;
    parts[count].iov_base = (void *)(frame + first + 8);
    parts[count++].iov_len = (size_t)(second - first - 8);
    parts[count].iov_base = second_bytes;
    parts[count++].iov_len = 8;
    parts[count].iov_base = (void *)(frame + second + 8);
    parts[count++].iov_len = (size_t)(frame_len - second - 8);
  }
  long written = ct_raw_syscall6(SYS_writev, fd, (long)parts, count, 0, 0, 0);
  return written == frame_len;
}

/* Report this process's unclassified trapped events as event-loss. `fd` < 0:
 * append to this thread's own loss file in the fragment directory, or, when
 * that file cannot be created, publish the loss into the dependency set
 * without growing it; otherwise write the frame to `fd` (the shim's open
 * fragment descriptor, when no new file can be created). Returns 1 when the loss is on disk: written now, or
 * already written for the same events. Returns 0 when the report is not
 * armed or the frame could not be written, so a caller that can withhold a
 * commit marker does. */
static int ct_report_unclassified_inline_events_to(long fd) {
  long frame_len = __atomic_load_n(&ct_inline_loss_frame_len,
                                   __ATOMIC_ACQUIRE);
  if (frame_len <= 0) return 0;
  int saved_errno = errno;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  long reserved = __atomic_load_n(&ct_raw_syscall_event_reserved,
                                  __ATOMIC_ACQUIRE);
  if (__atomic_load_n(&ct_inline_loss_reported_pid, __ATOMIC_ACQUIRE) ==
          (int)pid &&
      __atomic_load_n(&ct_inline_loss_reported_count, __ATOMIC_ACQUIRE) ==
          reserved) {
    errno = saved_errno;
    return 1;
  }
  int written =
      fd < 0 ? ct_write_loss_frame(ct_inline_loss_frame, frame_len,
                                   ct_inline_loss_pid_offset,
                                   ct_inline_loss_tid_offset,
                                   "-inline-loss.iomon-frag", pid, tid)
             : ct_writev_loss_frame(fd, ct_inline_loss_frame, frame_len,
                                    ct_inline_loss_pid_offset,
                                    ct_inline_loss_tid_offset, pid, tid);
  /* No file could be created (no descriptor left, or the directory refused
   * it): on the set transport the loss can still be published without one. */
  if (!written && fd < 0 && repro_dep_set_signal_loss != NULL)
    written = repro_dep_set_signal_loss();
  if (written) {
    __atomic_store_n(&ct_inline_loss_reported_count, reserved,
                     __ATOMIC_RELEASE);
    __atomic_store_n(&ct_inline_loss_reported_pid, (int)pid,
                     __ATOMIC_RELEASE);
  }
  errno = saved_errno;
  return written;
}

static int ct_report_unclassified_inline_events(void) {
  return ct_report_unclassified_inline_events_to(-1);
}

/* EVIDENCE A FORK CHILD SKIPPED IS REPORTED, NEVER DROPPED SILENTLY.
 *
 * A child forked from a multi-threaded process whose shim state another
 * thread was updating at the fork instant (or created by a raw fork-like
 * system call, which resets no libc state at all) skips monitor bookkeeping
 * until it execs: recording could wait forever on a lock held by a thread
 * that does not exist in the child. A hook that would have produced
 * evidence there reports, once per process, a pre-encoded event-loss frame
 * through the same raw-syscall writer as the inline report, so the capture
 * is incomplete rather than complete without the child's reads. Armed by the
 * shim at init (`ct_linux_preload_arm_fork_skip_loss_report`), after the
 * inline report, whose fragment directory it shares. */
typedef struct ct_fork_loss_frame {
  unsigned char bytes[CT_INLINE_LOSS_FRAME_CAP];
  long len;   /* 0: not armed */
  long pid_offset, tid_offset;
} ct_fork_loss_frame;
static ct_fork_loss_frame ct_fork_skip_loss[2];
static int ct_fork_skip_loss_reported_pid = 0;

int ct_linux_preload_arm_fork_skip_loss_report(const unsigned char *frame,
                                               long frame_len, long pid_offset,
                                               long tid_offset)
    __attribute__((visibility("default")));
static int ct_arm_loss_frame(ct_fork_loss_frame *slot,
    const unsigned char *frame, long frame_len, long pid_offset, long tid_offset) {
  __atomic_store_n(&slot->len, 0, __ATOMIC_RELEASE);
  if (ct_inline_loss_dir[0] != '/' || frame == NULL || frame_len <= 0 ||
      frame_len > CT_INLINE_LOSS_FRAME_CAP)
    return 0;
  if (pid_offset < 0 || pid_offset + 8 > frame_len ||
      tid_offset < 0 || tid_offset + 8 > frame_len ||
      (pid_offset < tid_offset ? pid_offset + 8 > tid_offset
                               : tid_offset + 8 > pid_offset)) {
    pid_offset = -1;
    tid_offset = -1;
  }
  memcpy(slot->bytes, frame, (size_t)frame_len);
  slot->pid_offset = pid_offset;
  slot->tid_offset = tid_offset;
  __atomic_store_n(&slot->len, frame_len, __ATOMIC_RELEASE);
  return 1;
}
int ct_linux_preload_arm_fork_skip_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_fork_skip_loss[0], frame, frame_len, pid_offset,
                           tid_offset);
}
int ct_linux_preload_arm_subscriber_fork_skip_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset)
    __attribute__((visibility("hidden")));
int ct_linux_preload_arm_subscriber_fork_skip_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_fork_skip_loss[1], frame, frame_len, pid_offset,
                           tid_offset);
}

void ct_linux_report_fork_child_skipped_evidence(void)
    __attribute__((visibility("default")));
void ct_linux_report_fork_child_skipped_evidence(void) {
  int saved_errno = errno;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  ct_fork_loss_frame *slot = &ct_fork_skip_loss[ct_raw_subscriber_fork_pid == pid];
  long frame_len = __atomic_load_n(&slot->len, __ATOMIC_ACQUIRE);
  if (frame_len <= 0) { errno = saved_errno; return; }
  if (__atomic_load_n(&ct_fork_skip_loss_reported_pid, __ATOMIC_ACQUIRE) !=
      (int)pid) {
    long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
    if (ct_write_loss_frame(slot->bytes, frame_len,
                            slot->pid_offset, slot->tid_offset,
                            "-fork-loss.iomon-frag", pid, tid))
      __atomic_store_n(&ct_fork_skip_loss_reported_pid, (int)pid,
                       __ATOMIC_RELEASE);
  }
  errno = saved_errno;
}

/* A FORK-LIKE CHILD THE SHIM DID NOT SEE CREATED RESETS ITSELF (SEC-818).
 *
 * Every path that resets a fork child's copy of shim state (the libc atfork
 * child handler, ct_raw_fork_child_reset for the syscall(2) route, the trap
 * handler and glibc's clone(3)/_Fork(3)) needs the shim to see the call.
 * An inline clone or fork in code the shim left unpatched is not seen: its
 * child (no CLONE_VM) runs the hooks on a copy of shim state in which a
 * lock another thread held at the call stays held for ever.
 *
 * So init maps one page of its own with MADV_WIPEONFORK and stores 1 in its
 * first word (`ct_unseen_fork_marker`). The kernel zeroes that page in every
 * child that does not share its creator's memory, however the child was
 * made; a CLONE_VM child (a vfork child, a CLONE_VM process, a thread) sees
 * the creator's 1 and is left as it is, since resetting state shared with
 * live threads would corrupt it, and its lock holders are live. Each reset
 * path stores 1 (ct_unseen_fork_note_reset). Every hook's first act loads
 * the word (`unseenForkCheck`): 0 is a fork-like child no reset reached, which
 * claims the word (0 to 2), resets as for a raw fork from a multi-threaded
 * parent, reports the loss below, and stores 1.
 *
 * Without the advice (madvise fails: before Linux 4.14, or a seccomp
 * filter), the whole process uses the fallback: every hook compares a raw
 * getpid with the pid its state belongs to (`ct_unseen_fork_state_pid`). A
 * mismatch cannot tell a fork-like child from a CLONE_VM one, so the hook
 * passes the call through untouched and reports the loss. The two modes are
 * never mixed.
 *
 * The program can write the word: 0 makes it take the conservative path
 * with the loss; 1 in a fork-like child makes only that child take the
 * normal path, as if it were reset. */
extern int *ct_unseen_fork_marker;
extern int ct_unseen_fork_fallback;
extern int ct_unseen_fork_child;
static int ct_unseen_fork_state_pid = 0;
/* While a thread resets this child the word holds 2 | (its thread id << 2),
 * published by the one compare-and-swap that claims it, so no instant has
 * the claim without its owner: the hooks the reset itself reaches (its
 * tree-ledger write, or a signal handler's call on that thread) pass
 * through on it rather than wait for a 1 only it can store. Thread ids fit:
 * pid_max is at most 2^22. */
#define CT_UNSEEN_CLAIMED(v) (((v) & 3) == 2)
static ct_fork_loss_frame ct_unseen_fork_loss;
static int ct_unseen_fork_loss_reported_pid = 0;

/* One more loss a process reports where it finds it, through a frame the
 * shim pre-encoded at init: raw system calls, no lock, no allocation, once
 * per process. A program pointer could not be copied (C note "A PROGRAM
 * POINTER IS COPIED THROUGH THE KERNEL"). */
static ct_fork_loss_frame ct_copy_unchecked_loss;
static int ct_copy_unchecked_loss_reported_pid = 0;
static void ct_report_armed_frame_once(ct_fork_loss_frame *slot,
                                       int *reported_pid, const char *suffix,
                                       long pid) {
  long frame_len = __atomic_load_n(&slot->len, __ATOMIC_ACQUIRE);
  if (frame_len <= 0) return;
  if (__atomic_load_n(reported_pid, __ATOMIC_ACQUIRE) == (int)pid) return;
  long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  if (ct_write_loss_frame(slot->bytes, frame_len, slot->pid_offset,
                          slot->tid_offset, suffix, pid, tid))
    __atomic_store_n(reported_pid, (int)pid, __ATOMIC_RELEASE);
}

int ct_linux_preload_arm_copy_unchecked_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset)
    __attribute__((visibility("hidden")));
int ct_linux_preload_arm_copy_unchecked_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_copy_unchecked_loss, frame, frame_len,
                           pid_offset, tid_offset);
}
/* io_uring submissions that are not recorded (C note "IO_URING RINGS ARE
 * REFUSED, OR A LOSS"): written where they are found, once per process. */
static ct_fork_loss_frame ct_iou_loss;
static int ct_iou_loss_reported_pid = 0;
int ct_linux_preload_arm_io_uring_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset)
    __attribute__((visibility("hidden")));
int ct_linux_preload_arm_io_uring_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_iou_loss, frame, frame_len, pid_offset,
                           tid_offset);
}
static void ct_iou_submissions_lost(void) {
  __atomic_fetch_or(&ct_iou_flags, CT_IOU_SUBMISSIONS, __ATOMIC_ACQ_REL);
  ct_report_armed_frame_once(&ct_iou_loss, &ct_iou_loss_reported_pid,
                             "-io-uring-loss.iomon-frag",
                             ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0));
}
/* THE RECORD LOCK IS NEVER WAITED ON WITHOUT BOUND FROM A HOOK.
 *
 * The shim's record lock (`recordLock` in linux_preload.nim) serializes the
 * publications of every host thread, and the shim's pthread_atfork prepare
 * handler holds it across fork() so that a fork child copies the shared
 * producer's process-local view only between complete publications. But
 * glibc's fork() runs the prepare handlers FIRST and only then takes its own
 * stdio list lock and the malloc arena locks, so a forking thread holds the
 * record lock while it waits for those. A thread that holds one of them and
 * makes a hooked call, such as a signal handler that opens a file after
 * interrupting malloc, a fopencookie write callback that fflush(NULL) runs
 * under the stdio list lock, or one that malloc_stats(3) runs under an
 * arena lock, would wait on the record lock while the forking thread waits
 * on it: the host would hang for ever. So would a second fork, made by a
 * thread that holds a lock a later prepare handler of the first fork waits
 * for (an application's handler, registered before the shim's): its own
 * prepare handler would wait on the first fork's hold.
 *
 * So every wait on the record lock, a publication's and the prepare
 * handler's alike (ct_record_lock_take), waits for at most
 * CT_RECORD_LOCK_PATIENCE_NS on any one hold the prepare handler took, and
 * at most CT_RECORD_LOCK_PUBLICATION_PATIENCE_NS on any one hold a
 * publication took (below). Every acquisition publishes a generation number
 * of its own (`ct_record_lock_hold`, with CT_RECORD_LOCK_FORK_HOLD set on
 * the prepare handler's) until it releases; a waiter that has seen the same
 * hold for its patience gives up and remembers its generation
 * (`ct_record_lock_abandoned`), and every later wait that finds that same
 * hold gives up without waiting. A hold that changes while a waiter waits
 * restarts its patience: the lock is making progress. A publication that
 * gives up drops its record and reports the loss
 * (ct_linux_report_record_lock_loss), so the capture reads incomplete. A
 * prepare handler that gives up takes nothing, as for an INTERRUPTED fork
 * (below): the fork goes on without the lock, and its child, whose copy of
 * the producer's view may be mid-update, skips monitor bookkeeping until
 * exec and reports a loss.
 *
 * ANOTHER PUBLICATION'S HOLD IS WAITED ON FOR LONG. A publication holds
 * the record lock only while it writes one record, and waits there for
 * nothing a hook's thread can hold: it takes no glibc lock (the fragment is
 * opened with open(2) and written with write(2), never through stdio; the
 * shim allocates from its private heap, whose waits are bounded themselves)
 * and makes no hooked call (it is muted). Nor can its thread be cancelled
 * while it holds the lock: open(2) and write(2) are cancellation points,
 * and a thread cancelled there would never release it, so a publication
 * disables cancellation (pthread_setcancelstate, which changes the thread's
 * own descriptor with atomic operations and takes no lock) from before its
 * wait until after its release. Its usual long holds are a thread
 * descheduled or stopped (by a debugger, say) while it publishes, and
 * dropping records while it does would make a loaded host report
 * incomplete captures for no cause: so its patience is long,
 * CT_RECORD_LOCK_PUBLICATION_PATIENCE_NS (30 s). It is not unbounded,
 * because a signal handler can still interrupt the publishing thread and
 * wait there for something a hook's thread holds: a mutex whose owner then
 * makes a hooked call waits on the record lock while the handler waits on
 * the mutex. A hold that is not noted (its owner is between the acquisition
 * and the note, or between the release's note and the unlock) is of no
 * known kind: it gets a publication's patience and, since 0 names no hold,
 * is never remembered as given up on. It is not waited on without bound,
 * because a signal handler can stop its owner in that window as well, and
 * a fork child can inherit a copy of the lock held there by a thread it
 * does not have. Code that takes a glibc lock, or
 * anything a hooked call can hold, under the record lock in a publication
 * would reopen the cycle above and must not be added.
 *
 * A WAIT ENDS IN A FORK CHILD. A signal handler can fork while its thread
 * waits for the record lock (in a publication or in the prepare handler).
 * In the child the interrupted wait resumes on a copy of the lock that a
 * thread of the parent holds, and that thread does not exist in the child:
 * the copy is never released. So every caller reads the process id with a
 * raw system call BEFORE it marks its thread busy with the lock (a handler
 * that forks after the mark makes an INTERRUPTED fork, whose child resumes
 * this wait), and the wait compares it after every slice and gives up once
 * it finds itself in another process. Read after the mark, the id could
 * already be the child's. Unlocking another thread's mutex, or
 * initializing a locked one, would be undefined behaviour instead.
 *
 * The wait itself is pthread_mutex_clocklock on CLOCK_MONOTONIC in short
 * slices, so an ordinary release wakes the waiter at once and no step of the
 * wall clock stretches a slice or the patience. pthread_mutex_clocklock
 * needs glibc 2.30 and the shim builds for 2.28, so the constructor resolves
 * it (real_pthread_mutex_clocklock_ptr, primed with the other real
 * functions: resolving it here could call into the host's allocator while
 * the host holds its lock). Where it is missing the waiter polls instead:
 * trylock, then a nap of CT_RECORD_LOCK_POLL_NS on CLOCK_MONOTONIC through
 * the system call itself. The patience is measured on CLOCK_MONOTONIC
 * through the system call too (ct_raw_clock_gettime). The clock reads take
 * no lock and resolve nothing. A clock that cannot be read counts as the
 * patience spent: the wait gives up, which costs a reported loss, never a
 * hang.
 *
 * A THREAD NEVER WAITS ON ITS OWN HOLD. A signal handler can interrupt a
 * publication, or a fork between its prepare and its parent or child
 * handler, on the thread that holds the record lock or waits for it. The
 * thread then marks itself busy with the lock (`ct_record_lock_busy`, set
 * before the first attempt and cleared after the release or the give-up),
 * and from inside the handler:
 *   - a publication gives up at once rather than wait on its own thread;
 *   - a fork() runs the prepare handler again, which takes nothing and
 *     notes the fork as INTERRUPTED, as the private heap's prepare handler
 *     does (PH_FORK_INTERRUPTED in private_heap_core.h). The parent handler
 *     then releases nothing, and the interrupted publication or prepare
 *     finishes and releases the lock itself in the parent; in the child,
 *     where the handler may return, an interrupted wait gives up (above)
 *     and an interrupted hold is released by its owner. The child handler
 *     releases nothing either, and the child skips monitor bookkeeping
 *     until exec and reports a loss, as a child does when another thread
 *     held a shim lock at the fork (repro_linux_atfork_child).
 * Forks nest that way (a handler's fork inside another fork's window), so
 * what each prepare did is kept per thread and per nesting level. */
#define CT_RECORD_LOCK_PATIENCE_NS 1000000000LL
#define CT_RECORD_LOCK_PUBLICATION_PATIENCE_NS 30000000000LL
#define CT_RECORD_LOCK_SLICE_NS 10000000LL
#define CT_RECORD_LOCK_POLL_NS 200000L
typedef int (*ct_mutex_clocklock_fn)(pthread_mutex_t *, clockid_t,
                                     const struct timespec *);
static ct_mutex_clocklock_fn real_pthread_mutex_clocklock_ptr = NULL;
static unsigned long long ct_record_lock_generation = 0;
static unsigned long long ct_record_lock_hold = 0;      /* 0: none noted */
static unsigned long long ct_record_lock_abandoned = 0; /* 0: none */
static __thread unsigned char ct_record_lock_busy;
/* The cancellation state a publication found, restored at its release. */
static __thread int ct_record_lock_cancel_state;
/* Bit n of ct_record_lock_fork_taken: the prepare handler at nesting level n
 * took the record lock (else it took nothing: its thread was busy, or the
 * wait gave up). */
static __thread unsigned ct_record_lock_fork_depth;
static __thread unsigned long long ct_record_lock_fork_taken;
#ifdef IO_MON_SHIM_FORK_LOCK_TEST
static volatile int ct_record_lock_force_poll = 0;
static volatile int ct_record_lock_signal_while_held = 0;
static volatile int ct_record_lock_sleep_while_held_ms = 0;
static unsigned long ct_record_lock_clocklock_slices = 0;
static unsigned long ct_record_lock_poll_slices = 0;
static volatile int ct_record_lock_signal_before_wait = 0;
static long long ct_record_lock_publication_patience_ns =
    CT_RECORD_LOCK_PUBLICATION_PATIENCE_NS;
#define CT_RECORD_LOCK_PUBLICATION_PATIENCE()                                \
  __atomic_load_n(&ct_record_lock_publication_patience_ns, __ATOMIC_RELAXED)
#else
#define CT_RECORD_LOCK_PUBLICATION_PATIENCE()                                \
  CT_RECORD_LOCK_PUBLICATION_PATIENCE_NS
#endif

/* A hold's generation counts in steps of 2 from 2, so 0 stays "no hold" and
 * bit 0 marks a hold the fork's prepare handler took. */
#define CT_RECORD_LOCK_FORK_HOLD 1ULL
static void ct_linux_record_lock_note_held(int fork_hold) {
  unsigned long long g =
      __atomic_add_fetch(&ct_record_lock_generation, 2, __ATOMIC_RELAXED);
  if (g == 0) /* a 64-bit counter never wraps; keep 0 "no hold" anyway */
    g = __atomic_add_fetch(&ct_record_lock_generation, 2, __ATOMIC_RELAXED);
  __atomic_store_n(&ct_record_lock_hold,
                   g | (fork_hold ? CT_RECORD_LOCK_FORK_HOLD : 0),
                   __ATOMIC_RELEASE);
}

static void ct_linux_record_lock_note_releasing(void) {
  __atomic_store_n(&ct_record_lock_hold, 0, __ATOMIC_RELEASE);
}

static long long ct_record_lock_mono_ns(void) {
  struct timespec ts;
  if (ct_raw_clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
  return (long long)ts.tv_sec * 1000000000LL + (long long)ts.tv_nsec;
}

/* One slice of the wait: 0 with the lock taken, ETIMEDOUT when the slice
 * passed without it, anything else when this wait cannot finish. */
static int ct_record_lock_wait_slice(pthread_mutex_t *lock) {
  ct_mutex_clocklock_fn clocklock =
      __atomic_load_n(&real_pthread_mutex_clocklock_ptr, __ATOMIC_RELAXED);
#ifdef IO_MON_SHIM_FORK_LOCK_TEST
  if (__atomic_load_n(&ct_record_lock_force_poll, __ATOMIC_RELAXED))
    clocklock = NULL;
#endif
  if (clocklock != NULL) {
#ifdef IO_MON_SHIM_FORK_LOCK_TEST
    __atomic_add_fetch(&ct_record_lock_clocklock_slices, 1, __ATOMIC_RELAXED);
#endif
    struct timespec until;
    if (ct_raw_clock_gettime(CLOCK_MONOTONIC, &until) != 0) return EINVAL;
    until.tv_nsec += CT_RECORD_LOCK_SLICE_NS;
    if (until.tv_nsec >= 1000000000L) {
      until.tv_sec += 1;
      until.tv_nsec -= 1000000000L;
    }
    return clocklock(lock, CLOCK_MONOTONIC, &until);
  }
#ifdef IO_MON_SHIM_FORK_LOCK_TEST
  __atomic_add_fetch(&ct_record_lock_poll_slices, 1, __ATOMIC_RELAXED);
#endif
  if (pthread_mutex_trylock(lock) == 0) return 0;
  struct timespec nap = {0, CT_RECORD_LOCK_POLL_NS};
  long nr = SYS_clock_nanosleep;
#if defined(SYS_clock_nanosleep_time64) && __SIZEOF_LONG__ == 4
  if (sizeof(nap.tv_sec) == 8) nr = SYS_clock_nanosleep_time64;
#endif
  /* An interrupted nap (EINTR) is a short slice: the caller loops. */
  (void)ct_raw_syscall6(nr, (long)CLOCK_MONOTONIC, 0, (long)&nap, 0, 0, 0);
  return pthread_mutex_trylock(lock) == 0 ? 0 : ETIMEDOUT;
}

/* Take `lock` (the record lock), noting the hold as a fork's (`fork_hold`,
 * the prepare handler) or a publication's. Returns 1 with the lock held, or
 * 0 when the wait must give up: the lock stayed with one hold for that
 * hold's whole patience, or with a hold some earlier wait already gave up
 * on, or the waiter finds itself in a process other than `pid`, which the
 * caller read before it marked its thread busy (a fork child made since).
 * errno is preserved. The caller deals with its thread's busy mark. */
static int ct_record_lock_take(pthread_mutex_t *lock, int fork_hold,
                               long pid) {
  int saved_errno = errno;
  int acquired = 0;
  if (pthread_mutex_trylock(lock) == 0) {
    ct_linux_record_lock_note_held(fork_hold);
    errno = saved_errno;
    return 1;
  }
  unsigned long long seen = __atomic_load_n(&ct_record_lock_hold,
                                            __ATOMIC_ACQUIRE);
  long long since = ct_record_lock_mono_ns();
  for (;;) {
    if (seen != 0 &&
        seen == __atomic_load_n(&ct_record_lock_abandoned, __ATOMIC_ACQUIRE)) {
      /* The hold an earlier wait outlasted: do not wait on it again,
       * unless it ended a moment ago. If it ended and another hold has
       * begun since `seen` was read, that new hold is not the one given up
       * on: wait for it with the whole patience. */
      if (pthread_mutex_trylock(lock) == 0) {
        acquired = 1;
        break;
      }
      unsigned long long now_hold = __atomic_load_n(&ct_record_lock_hold,
                                                    __ATOMIC_ACQUIRE);
      if (now_hold != seen) {
        seen = now_hold;
        since = ct_record_lock_mono_ns();
        continue;
      }
      break;
    }
    if (since < 0) break;
    int rc = ct_record_lock_wait_slice(lock);
    if (rc == 0) {
      acquired = 1;
      break;
    }
    if (rc != ETIMEDOUT) break; /* not a wait this can finish: give up */
    /* A signal handler forked while this thread waited, and this is the
     * child: the hold it waits on belongs to a thread that is not here. */
    if (ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0) != pid) break;
    unsigned long long now_hold = __atomic_load_n(&ct_record_lock_hold,
                                                  __ATOMIC_ACQUIRE);
    long long now = ct_record_lock_mono_ns();
    if (now < 0) break;
    if (now_hold != seen) {
      /* Another acquisition since: a new hold gets the whole patience. */
      seen = now_hold;
      since = now;
      continue;
    }
    /* A hold that is not noted (0) gets a publication's patience: it must
     * not be waited on without bound either (above). */
    long long patience = (seen & CT_RECORD_LOCK_FORK_HOLD)
                             ? CT_RECORD_LOCK_PATIENCE_NS
                             : CT_RECORD_LOCK_PUBLICATION_PATIENCE();
    if (now - since >= patience) {
      /* One hold for the whole patience of its kind. Remembered only when
       * it is known: 0 names no hold that a later wait could find. */
      if (seen != 0)
        __atomic_store_n(&ct_record_lock_abandoned, seen, __ATOMIC_RELEASE);
      break;
    }
  }
  if (acquired) ct_linux_record_lock_note_held(fork_hold);
  errno = saved_errno;
  return acquired;
}

/* Give back the record lock, whoever took it. */
static void ct_record_lock_unlock(pthread_mutex_t *lock) {
  ct_linux_record_lock_note_releasing();
  pthread_mutex_unlock(lock);
  ct_record_lock_busy = 0;
}

/* Take `lock` (the record lock) for a publication. Returns 1 with the lock
 * held, the hold noted, this thread marked busy and its cancellation
 * disabled until ct_linux_record_lock_release, or 0 when the publication
 * must give up: this thread already holds the lock or waits for it (a
 * signal handler interrupted that), or the wait gave up
 * (ct_record_lock_take). errno is preserved. */
int ct_linux_record_lock_acquire_bounded(pthread_mutex_t *lock)
    __attribute__((visibility("hidden")));
int ct_linux_record_lock_acquire_bounded(pthread_mutex_t *lock) {
  if (ct_record_lock_busy) return 0; /* never wait on this thread's own */
  int saved_errno = errno;
  /* Before the busy mark: see "A WAIT ENDS IN A FORK CHILD". */
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  ct_record_lock_busy = 1;
  int old_state = PTHREAD_CANCEL_ENABLE;
  (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_state);
#ifdef IO_MON_SHIM_FORK_LOCK_TEST
  /* Test only: deliver a signal to this thread after the busy mark and
   * before the first attempt, so a test can fork from a handler there. */
  int early_sig = __atomic_exchange_n(&ct_record_lock_signal_before_wait, 0,
                                      __ATOMIC_ACQ_REL);
  if (early_sig != 0)
    (void)ct_raw_syscall6(SYS_tgkill, pid,
                          ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0),
                          early_sig, 0, 0, 0);
#endif
  int acquired = ct_record_lock_take(lock, 0, pid);
  if (!acquired) {
    ct_record_lock_busy = 0;
    (void)pthread_setcancelstate(old_state, NULL);
    errno = saved_errno;
    return 0;
  }
  ct_record_lock_cancel_state = old_state;
#ifdef IO_MON_SHIM_FORK_LOCK_TEST
  /* Test only: deliver a signal to this thread while it holds the lock, so
   * a test can fork from a handler that interrupted a publication; or wait
   * at a cancellation point while holding it, so a test can cancel the
   * thread there. */
  int sig = __atomic_exchange_n(&ct_record_lock_signal_while_held, 0,
                                __ATOMIC_ACQ_REL);
  if (sig != 0)
    (void)ct_raw_syscall6(SYS_tgkill,
                          ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0),
                          ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0),
                          sig, 0, 0, 0);
  int sleep_ms = __atomic_exchange_n(&ct_record_lock_sleep_while_held_ms, 0,
                                     __ATOMIC_ACQ_REL);
  if (sleep_ms > 0) {
    struct timespec ts = {sleep_ms / 1000, (sleep_ms % 1000) * 1000000L};
    nanosleep(&ts, NULL); /* a cancellation point */
  }
#endif
  errno = saved_errno;
  return 1;
}

/* Give back a hold ct_linux_record_lock_acquire_bounded took, and the
 * thread's cancellation state with it. */
void ct_linux_record_lock_release(pthread_mutex_t *lock)
    __attribute__((visibility("hidden")));
void ct_linux_record_lock_release(pthread_mutex_t *lock) {
  int saved_errno = errno;
  int state = ct_record_lock_cancel_state;
  ct_record_lock_unlock(lock);
  (void)pthread_setcancelstate(state, NULL);
  errno = saved_errno;
}

/* The pthread_atfork prepare handler's part: take the record lock, unless
 * this thread is busy with it (a signal handler forked while the thread
 * held the lock or waited for it) or the wait gives up
 * (ct_record_lock_take: one hold for the whole patience of its kind, a
 * fork's or a publication's, or a fork child made while waiting). Taking
 * nothing makes the fork INTERRUPTED. */
void ct_linux_record_lock_fork_prepare(pthread_mutex_t *lock)
    __attribute__((visibility("hidden")));
void ct_linux_record_lock_fork_prepare(pthread_mutex_t *lock) {
  unsigned level = ct_record_lock_fork_depth++;
  int taken = 0;
  if (!ct_record_lock_busy && level < 64) {
    /* Before the busy mark: see "A WAIT ENDS IN A FORK CHILD". */
    long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    ct_record_lock_busy = 1;
    taken = ct_record_lock_take(lock, 1, pid);
    if (!taken) ct_record_lock_busy = 0;
  }
  if (level < 64) {
    if (taken) ct_record_lock_fork_taken |= 1ULL << level;
    else ct_record_lock_fork_taken &= ~(1ULL << level);
  }
}

/* The parent and child handlers' part: give back what the matching prepare
 * took. Returns 1 when it had taken the lock, 0 when that fork was
 * INTERRUPTED (nothing was taken, so nothing is released here). */
int ct_linux_record_lock_fork_release(pthread_mutex_t *lock)
    __attribute__((visibility("hidden")));
int ct_linux_record_lock_fork_release(pthread_mutex_t *lock) {
  if (ct_record_lock_fork_depth == 0) return 0; /* no matching prepare */
  unsigned level = --ct_record_lock_fork_depth;
  if (level >= 64 || !(ct_record_lock_fork_taken & (1ULL << level)))
    return 0;
  ct_record_lock_fork_taken &= ~(1ULL << level);
  ct_record_lock_unlock(lock);
  return 1;
}

#ifdef IO_MON_SHIM_FORK_LOCK_TEST
/* Test only: take the record lock as the fork's prepare handler does (1) or
 * as a publication does (7), or give it back (0), or (2) note a new fork
 * hold while still holding it, so a waiter sees the lock change hands;
 * force (3) or stop forcing (4) the polling wait; (5) deliver signal `arg`
 * to the next thread that takes the lock for a publication, while it holds
 * it; (6) whether the clocklock wait is available; (8) make the next
 * publication wait `arg` ms at a cancellation point while it holds the
 * lock; how many wait slices used clocklock (9) or polled (10); (11)
 * deliver signal `arg` to the next thread that takes the lock for a
 * publication, after it marks itself busy and before its first attempt;
 * (12) set the patience on a publication's hold to `arg` ms; (13) the
 * default patience on a publication's hold, in ms; (14) withdraw the note
 * of the hold the calling thread has, without releasing the lock, so a
 * waiter sees a hold that is not noted (as between a release's note and
 * its unlock). */
long ct_linux_record_lock_test(pthread_mutex_t *lock, int op, int arg)
    __attribute__((visibility("hidden")));
long ct_linux_record_lock_test(pthread_mutex_t *lock, int op, int arg) {
  switch (op) {
  case 0: ct_record_lock_unlock(lock); return 1;
  case 1:
  case 7:
    pthread_mutex_lock(lock);
    ct_record_lock_busy = 1;
    ct_linux_record_lock_note_held(op == 1);
    return 1;
  case 2: ct_linux_record_lock_note_held(1); return 1;
  case 3: __atomic_store_n(&ct_record_lock_force_poll, 1, __ATOMIC_RELAXED);
    return 1;
  case 4: __atomic_store_n(&ct_record_lock_force_poll, 0, __ATOMIC_RELAXED);
    return 1;
  case 5:
    __atomic_store_n(&ct_record_lock_signal_while_held, arg, __ATOMIC_RELEASE);
    return 1;
  case 6:
    return __atomic_load_n(&real_pthread_mutex_clocklock_ptr,
                           __ATOMIC_RELAXED) != NULL;
  case 8:
    __atomic_store_n(&ct_record_lock_sleep_while_held_ms, arg,
                     __ATOMIC_RELEASE);
    return 1;
  case 9:
    return (long)__atomic_load_n(&ct_record_lock_clocklock_slices,
                                 __ATOMIC_RELAXED);
  case 10:
    return (long)__atomic_load_n(&ct_record_lock_poll_slices,
                                 __ATOMIC_RELAXED);
  case 11:
    __atomic_store_n(&ct_record_lock_signal_before_wait, arg,
                     __ATOMIC_RELEASE);
    return 1;
  case 12:
    __atomic_store_n(&ct_record_lock_publication_patience_ns,
                     (long long)arg * 1000000LL, __ATOMIC_RELAXED);
    return 1;
  case 13: return (long)(CT_RECORD_LOCK_PUBLICATION_PATIENCE_NS / 1000000LL);
  case 14: ct_linux_record_lock_note_releasing(); return 1;
  default: return 0;
  }
}
#endif

/* A record dropped because the record lock could not be taken (above) is
 * reported through a frame the shim pre-encoded at init: appended with raw
 * system calls to this thread's own loss file in the fragment directory,
 * which the host merges on both transports. When that file cannot be
 * written (no descriptor left, or the report could not be armed), the loss
 * is published into the dependency set without growing it
 * (repro_dep_set_signal_loss), which the host grades incomplete too. When
 * neither could be written (a process on the file transport has no set),
 * the loss is left pending, and the shim writes it as an ordinary
 * event-loss record, flushed at once, beside the next record any thread of
 * the process publishes (`publishRecord`), and otherwise at its next report
 * from normal context, at the latest at shutdown or before an exec
 * (`reportShimSiteLosses`), as it does for a program pointer it could not
 * copy. A process that ends with no later publication and through no
 * report (a raw exit_group, a fatal signal) still loses it. No lock, no
 * allocation; once per
 * process, since one loss is enough to keep the capture from reading
 * complete. */
static ct_fork_loss_frame ct_record_lock_loss;
static int ct_record_lock_loss_reported_pid = 0;
static volatile int ct_record_lock_loss_pending = 0;
int ct_linux_record_lock_loss_is_pending(void)
    __attribute__((visibility("hidden")));
int ct_linux_record_lock_loss_is_pending(void) {
  return __atomic_load_n(&ct_record_lock_loss_pending, __ATOMIC_ACQUIRE) != 0;
}
int ct_linux_take_record_lock_loss_pending(void)
    __attribute__((visibility("hidden")));
int ct_linux_take_record_lock_loss_pending(void) {
  return __atomic_exchange_n(&ct_record_lock_loss_pending, 0,
                             __ATOMIC_SEQ_CST) != 0;
}
int ct_linux_preload_arm_record_lock_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset)
    __attribute__((visibility("hidden")));
int ct_linux_preload_arm_record_lock_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_record_lock_loss, frame, frame_len,
                           pid_offset, tid_offset);
}
void ct_linux_report_record_lock_loss(void)
    __attribute__((visibility("hidden")));
void ct_linux_report_record_lock_loss(void) {
  int saved_errno = errno;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  if (__atomic_load_n(&ct_record_lock_loss_reported_pid, __ATOMIC_ACQUIRE) ==
      (int)pid) {
    errno = saved_errno;
    return;
  }
  int written = 0;
  long frame_len = __atomic_load_n(&ct_record_lock_loss.len, __ATOMIC_ACQUIRE);
  if (frame_len > 0) {
    long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
    written = ct_write_loss_frame(ct_record_lock_loss.bytes, frame_len,
                                  ct_record_lock_loss.pid_offset,
                                  ct_record_lock_loss.tid_offset,
                                  "-record-lock-loss.iomon-frag", pid, tid);
  }
  if (!written && repro_dep_set_signal_loss != NULL)
    written = repro_dep_set_signal_loss();
  if (written)
    __atomic_store_n(&ct_record_lock_loss_reported_pid, (int)pid,
                     __ATOMIC_RELEASE);
  else
    __atomic_store_n(&ct_record_lock_loss_pending, 1, __ATOMIC_SEQ_CST);
  errno = saved_errno;
}

static volatile int ct_copy_unchecked_pending = 0;
/* Taken (and cleared) where the shim reports losses from normal context:
 * when no descriptor was available, the frame could not be written either. */
int ct_linux_take_copy_unchecked(void) {
  return __atomic_exchange_n(&ct_copy_unchecked_pending, 0,
                             __ATOMIC_SEQ_CST) != 0;
}
void ct_linux_report_copy_unchecked(void) __attribute__((visibility("hidden")));
void ct_linux_report_copy_unchecked(void) {
  int saved_errno = errno;
  __atomic_store_n(&ct_copy_unchecked_pending, 1, __ATOMIC_SEQ_CST);
  ct_report_armed_frame_once(&ct_copy_unchecked_loss,
                             &ct_copy_unchecked_loss_reported_pid,
                             "-copy-unchecked-loss.iomon-frag",
                             ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0));
  errno = saved_errno;
}
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

/* Whether /proc/self/smaps shows the `wf` (wipe-on-fork) flag on the VMA
 * that starts at `page`: madvise's 0 is not taken as proof (a seccomp filter
 * can answer 0 without running it, an emulator can ignore the advice).
 * Raw system calls; static buffers, since init runs under the init lock and
 * may run on a thread with a small stack. 0 when it cannot be read. */
static char ct_unseen_smaps_chunk[2048];
static char ct_unseen_smaps_line[256];
#include <sys/vfs.h>
static struct statfs ct_unseen_smaps_fs;
static int ct_unseen_fork_page_wipes(unsigned long page) {
  char prefix[24];
  int n = 0;
  char digits[20];
  int d = 0;
  unsigned long v = page;
  do {
    digits[d++] = "0123456789abcdef"[v & 15];
    v >>= 4;
  } while (v != 0);
  while (d < 8) digits[d++] = '0';
  while (d > 0) prefix[n++] = digits[--d];
  prefix[n++] = '-';
  prefix[n] = '\0';
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/smaps",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  /* Only procfs's own answer counts, as for the other /proc readers. */
  if (ct_raw_syscall6(SYS_fstatfs, fd, (long)&ct_unseen_smaps_fs, 0, 0, 0,
                      0) != 0 ||
      ct_unseen_smaps_fs.f_type != 0x9fa0 /* PROC_SUPER_MAGIC */) {
    ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
    return 0;
  }
  int len = 0, in_vma = 0, found = 0, done = 0;
  while (!done) {
    long got = ct_raw_syscall6(SYS_read, fd, (long)ct_unseen_smaps_chunk,
                               (long)sizeof(ct_unseen_smaps_chunk), 0, 0, 0);
    if (got <= 0) break;
    for (long i = 0; i < got && !done; ++i) {
      char c = ct_unseen_smaps_chunk[i];
      if (c != '\n') {
        if (len < (int)sizeof(ct_unseen_smaps_line) - 1)
          ct_unseen_smaps_line[len++] = c;
        continue;
      }
      ct_unseen_smaps_line[len] = '\0';
      char first = ct_unseen_smaps_line[0];
      int header = (first >= '0' && first <= '9') ||
                   (first >= 'a' && first <= 'f');
      if (header) {
        if (in_vma) done = 1;
        else in_vma = strncmp(ct_unseen_smaps_line, prefix, (size_t)n) == 0;
      } else if (in_vma &&
                 strncmp(ct_unseen_smaps_line, "VmFlags:", 8) == 0) {
        for (int k = 8; k + 2 < len + 1; ++k)
          if (ct_unseen_smaps_line[k] == ' ' &&
              ct_unseen_smaps_line[k + 1] == 'w' &&
              ct_unseen_smaps_line[k + 2] == 'f' &&
              (ct_unseen_smaps_line[k + 3] == ' ' ||
               ct_unseen_smaps_line[k + 3] == '\0'))
            found = 1;
        done = 1;
      }
      len = 0;
    }
  }
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  return found;
}

void ct_linux_unseen_fork_arm(int force_fallback)
    __attribute__((visibility("hidden")));
static int ct_fork_memory_pid = 0;   /* the fallback's: who armed it */
void ct_linux_unseen_fork_arm(int force_fallback) {
  if (__atomic_load_n(&ct_unseen_fork_marker, __ATOMIC_ACQUIRE) != NULL ||
      __atomic_load_n(&ct_unseen_fork_fallback, __ATOMIC_ACQUIRE) != 0)
    return;
  int saved_errno = errno;
  long m = ct_clone3_map(4096, 0);
  if (m < 0 && m > -4096) m = 0;
  if (m != 0) {
    *(volatile int *)m = 1;
    ((volatile int *)m)[1] = 1;      /* ct_linux_preload_fork_child_memory */
    if (!force_fallback &&
        ct_raw_syscall6(SYS_madvise, m, 4096, MADV_WIPEONFORK, 0, 0, 0) == 0 &&
        ct_unseen_fork_page_wipes((unsigned long)m)) {
      __atomic_store_n(&ct_unseen_fork_marker, (int *)m, __ATOMIC_RELEASE);
      errno = saved_errno;
      return;
    }
    ct_raw_syscall6(SYS_munmap, m, 4096, 0, 0, 0, 0);
  }
  __atomic_store_n(&ct_unseen_fork_state_pid,
                   (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0),
                   __ATOMIC_RELAXED);
  __atomic_store_n(&ct_fork_memory_pid,
                   (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0),
                   __ATOMIC_RELEASE);
  __atomic_store_n(&ct_unseen_fork_fallback, 1, __ATOMIC_RELEASE);
  errno = saved_errno;
}

/* 1 in a fork-like child and its own such children: memory that is a copy,
 * taken while another thread may have held a lock. The page's second word is
 * never stored again, so there it stays 0. A CLONE_VM child reads 1. In the
 * fallback a CLONE_VM child of another pid cannot be told apart and reads 1 as
 * well. 0 before the page is mapped. */
int ct_linux_preload_fork_child_memory(void)
    __attribute__((visibility("hidden")));
int ct_linux_preload_fork_child_memory(void) {
  int *m = __atomic_load_n(&ct_unseen_fork_marker, __ATOMIC_ACQUIRE);
  if (m != NULL) return ((volatile int *)m)[1] == 0;
  if (!__atomic_load_n(&ct_unseen_fork_fallback, __ATOMIC_ACQUIRE)) return 0;
  return (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0) !=
         __atomic_load_n(&ct_fork_memory_pid, __ATOMIC_ACQUIRE);
}

/* A LOADER LOCK THAT NOBODY WILL RELEASE. glibc's fork() sets the loader's
 * other locks free in the child, but not the one that dl_iterate_phdr(3) takes
 * (dl_load_write_lock). When another thread held it at the fork, the child
 * waits for ever at its first dl_iterate_phdr. So in memory that is a fork's
 * copy, ask here first.
 *
 * The lock has no public name. ct_loader_lock_find looks for it once, at
 * start-up, in the loader's own data (_rtld_global): inside a callback of
 * dl_iterate_phdr it is the one mutex that this thread holds once, and that is
 * free again after the call. A glibc mutex starts with three ints: the lock
 * word, the count and the owner's thread id. */
static volatile int *ct_loader_lock = NULL;
typedef struct {
  volatile int *words;
  size_t count;
  int tid, found;
  size_t at[16];
} ct_loader_lock_search;

static int ct_loader_lock_visit(struct dl_phdr_info *info, size_t size,
                                void *data) {
  (void)info; (void)size;
  ct_loader_lock_search *s = (ct_loader_lock_search *)data;
  for (size_t i = 0; i + 2 < s->count; i += 2) {
    if (s->words[i] == 0 || s->words[i + 1] != 1 || s->words[i + 2] != s->tid)
      continue;
    if (s->found < (int)(sizeof(s->at) / sizeof(s->at[0])))
      s->at[s->found] = i;
    s->found++;
  }
  return 1;
}

static ct_dlsym_real_fn ct_real_dlsym_fn(void);
static void ct_loader_lock_find(void) {
  static int asked = 0;
  /* Never in a fork's copy: the search itself takes the lock. */
  if (asked || ct_linux_preload_fork_child_memory()) return;
  asked = 1;
  ct_dlsym_real_fn lookup = ct_real_dlsym_fn();
  void *data = lookup != NULL ? lookup(RTLD_DEFAULT, "_rtld_global") : NULL;
  Dl_info info;
  const ElfW(Sym) *symbol = NULL;
  if (data == NULL ||
      dladdr1(data, &info, (void **)&symbol, RTLD_DL_SYMENT) == 0 ||
      symbol == NULL || (ElfW(Addr))info.dli_fbase != _r_debug.r_ldbase)
    return;
  ct_loader_lock_search s;
  memset(&s, 0, sizeof(s));
  s.words = (volatile int *)data;
  s.count = symbol->st_size / sizeof(int);
  s.tid = (int)ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  dl_iterate_phdr(ct_loader_lock_visit, &s);
  if (s.found > (int)(sizeof(s.at) / sizeof(s.at[0]))) return;
  volatile int *lock = NULL;
  int left = 0;
  for (int i = 0; i < s.found; ++i) {
    volatile int *at = s.words + s.at[i];
    if (at[0] == 0 && at[1] == 0 && at[2] == 0) { lock = at; ++left; }
  }
  if (left == 1) __atomic_store_n(&ct_loader_lock, lock, __ATOMIC_RELEASE);
}

/* 0: dl_iterate_phdr returns. 1: this memory is a fork's copy and the lock's
 * owner is not in this process, so it never does; nor can any thread here
 * change the loader's list. 2: a fork's copy, and the lock was not found.
 * 3: a fork's copy, and the lock is held but no owner was seen: the fork came
 * between the two writes, or a thread of this process was paused there.
 *
 * Limits. Thread ids belong to a PID namespace: in a child in a new one, a
 * thread can by chance have the old owner's id, and the child then waits. And a
 * fork made before this image was initialised, from a program's
 * DT_PREINIT_ARRAY, is not seen as one: that child waits too. */
int ct_linux_loader_lock_orphaned(void) __attribute__((visibility("hidden")));
int ct_linux_loader_lock_orphaned(void) {
  if (!ct_linux_preload_fork_child_memory()) return 0;
  volatile int *lock = __atomic_load_n(&ct_loader_lock, __ATOMIC_ACQUIRE);
  if (lock == NULL) return 2;
  const int pid = (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  /* The owner is written just after the lock word. A fork between the two
   * leaves none, for good; a thread of this process fills it in. */
  for (int tries = 0; tries < 1000; ++tries) {
    if (lock[0] == 0) return 0;
    const int owner = lock[2];
    if (owner != 0)
      return ct_raw_syscall6(SYS_tgkill, pid, owner, 0, 0, 0, 0) == -ESRCH;
    (void)ct_raw_syscall6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
  }
  return 3;
}

static void ct_unseen_fork_note_reset(void) {
  int *m = __atomic_load_n(&ct_unseen_fork_marker, __ATOMIC_ACQUIRE);
  if (m != NULL) {
    int zero = 0;
    __atomic_compare_exchange_n(m, &zero, 1, 0, __ATOMIC_RELEASE,
                                __ATOMIC_RELAXED);
  } else if (__atomic_load_n(&ct_unseen_fork_fallback, __ATOMIC_ACQUIRE)) {
    __atomic_store_n(&ct_unseen_fork_state_pid,
                     (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0),
                     __ATOMIC_RELAXED);
  }
}
void ct_linux_unseen_fork_note_reset(void)
    __attribute__((visibility("hidden")));
void ct_linux_unseen_fork_note_reset(void) { ct_unseen_fork_note_reset(); }

int ct_linux_preload_arm_unseen_fork_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset)
    __attribute__((visibility("hidden")));
int ct_linux_preload_arm_unseen_fork_loss_report(const unsigned char *frame,
    long frame_len, long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_unseen_fork_loss, frame, frame_len, pid_offset,
                           tid_offset);
}

static void ct_unseen_fork_report_loss(long pid) {
  long frame_len = __atomic_load_n(&ct_unseen_fork_loss.len, __ATOMIC_ACQUIRE);
  if (frame_len <= 0) return;
  if (__atomic_load_n(&ct_unseen_fork_loss_reported_pid, __ATOMIC_ACQUIRE) ==
      (int)pid)
    return;
  long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  if (ct_write_loss_frame(ct_unseen_fork_loss.bytes, frame_len,
                          ct_unseen_fork_loss.pid_offset,
                          ct_unseen_fork_loss.tid_offset,
                          "-unseen-fork-loss.iomon-frag", pid, tid))
    __atomic_store_n(&ct_unseen_fork_loss_reported_pid, (int)pid,
                     __ATOMIC_RELEASE);
}

/* A hook found the marker not 1, or (fallback) may be in a process its
 * state does not belong to. 1: pass the call through and touch nothing
 * (the fallback's mismatch); 0: go on, the child has been made conservative
 * (`ct_unseen_fork_child`), or nothing was wrong. Raw system calls, no lock,
 * no allocation; errno as found. */
int ct_linux_unseen_fork_slow(void) __attribute__((visibility("hidden")));
int ct_linux_unseen_fork_slow(void) {
  int saved_errno = errno;
  int *m = __atomic_load_n(&ct_unseen_fork_marker, __ATOMIC_ACQUIRE);
  if (m != NULL) {
    int expected = 0;
    long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
    int claim = (int)(2 | ((unsigned long)tid << 2));
    if (__atomic_load_n(m, __ATOMIC_ACQUIRE) == 0 &&
        __atomic_compare_exchange_n(m, &expected, claim, 0, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE)) {
      long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
      ct_raw_owner_after_fork_child();
      if (repro_linux_private_heap_after_raw_fork_child != NULL)
        repro_linux_private_heap_after_raw_fork_child();
      ct_raw_fork_reset_pid = (int)pid;
      __atomic_store_n(&ct_unseen_fork_child, 1, __ATOMIC_RELEASE);
      if (ct_raw_fork_child != NULL) ct_raw_fork_child(0);
      ct_unseen_fork_report_loss(pid);
      __atomic_store_n(m, 1, __ATOMIC_RELEASE);
    } else if (CT_UNSEEN_CLAIMED(__atomic_load_n(m, __ATOMIC_ACQUIRE))) {
      /* A hook the reset itself reaches: pass it through, touching
       * nothing. Another thread of this child waits for the 1. */
      if (__atomic_load_n(m, __ATOMIC_ACQUIRE) == claim) {
        errno = saved_errno;
        return 1;
      }
      while (CT_UNSEEN_CLAIMED(__atomic_load_n(m, __ATOMIC_ACQUIRE)))
        ct_raw_syscall6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    errno = saved_errno;
    return 0;
  }
  if (__atomic_load_n(&ct_unseen_fork_fallback, __ATOMIC_ACQUIRE)) {
    long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    if ((int)pid != __atomic_load_n(&ct_unseen_fork_state_pid,
                                    __ATOMIC_RELAXED)) {
      ct_unseen_fork_report_loss(pid);
      errno = saved_errno;
      return 1;
    }
  }
  errno = saved_errno;
  return 0;
}

/* For the terminating-signal handler, which must not reset anything: 1
 * when this is a fork-like child the shim did not see created (its word is
 * not 1, or in the fallback its pid is not the state's) or one the reset
 * made conservative. Its buffered batch is then its creator's, and the
 * handler must not write it. Raw system calls only; async-signal-safe. */
int ct_linux_unseen_fork_signal_hands_off(void)
    __attribute__((visibility("hidden")));
int ct_linux_unseen_fork_signal_hands_off(void) {
  int *m = __atomic_load_n(&ct_unseen_fork_marker, __ATOMIC_ACQUIRE);
  int unseen = 0;
  if (m != NULL) {
    unseen = __atomic_load_n(m, __ATOMIC_ACQUIRE) != 1;
  } else if (__atomic_load_n(&ct_unseen_fork_fallback, __ATOMIC_ACQUIRE)) {
    unseen = (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0) !=
             __atomic_load_n(&ct_unseen_fork_state_pid, __ATOMIC_RELAXED);
  }
  if (unseen) {
    /* It dies before any hook reset it: the loss is still written (raw,
     * once per pid). */
    int saved_errno = errno;
    ct_unseen_fork_report_loss(ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0));
    errno = saved_errno;
    return 1;
  }
  return __atomic_load_n(&ct_unseen_fork_child, __ATOMIC_ACQUIRE) != 0;
}

/* For C code that runs outside any hook (the exit destructor, the exec
 * guard): the same check as a hook's first act. 1: this process must touch
 * no shim state at all: the fallback's unseen child, or (`skip_reset_child`)
 * a child the reset made conservative, which records nothing of its own and
 * must not flush its creator's buffered records. */
int ct_linux_unseen_fork_hands_off(int skip_reset_child)
    __attribute__((visibility("hidden")));
int ct_linux_unseen_fork_hands_off(int skip_reset_child) {
  int *m = __atomic_load_n(&ct_unseen_fork_marker, __ATOMIC_ACQUIRE);
  int pass = 0;
  if ((m != NULL && __atomic_load_n(m, __ATOMIC_ACQUIRE) != 1) ||
      __atomic_load_n(&ct_unseen_fork_fallback, __ATOMIC_ACQUIRE))
    pass = ct_linux_unseen_fork_slow();
  if (pass) return 1;
  return skip_reset_child &&
         __atomic_load_n(&ct_unseen_fork_child, __ATOMIC_ACQUIRE) != 0;
}

/* AN EXEC INTO AN IMAGE THE SHIM CANNOT ENTER IS EVENT-LOSS.
 *
 * The loader drops LD_PRELOAD for an image of another ELF class or machine
 * ("wrong ELF class: ignored") and a static image has no loader at all, so
 * such an image runs with no shim and leaves no record. The merge's
 * process-tree accounting cannot tell: when that image later execs a
 * monitored one in the same pid, the monitored image emits the pid's
 * process-start and the unmonitored one emitted no exec, so starts and
 * execs balance. Only the monitored context that starts the image knows, so
 * every entry this shim sees classifies its target
 * (exec_image_injectability.h) and records event-loss naming the image:
 *   - the exec family, through the execve hook, which resolves what the
 *     kernel will run (the descriptor of fexecve/execveat, the caller's PATH
 *     for execvp): ct_linux_exec_hook_image_uninjectable;
 *   - posix_spawn/posix_spawnp, through their hooks, after a successful
 *     spawn: ct_linux_spawn_image_uninjectable;
 *   - system(3) and popen(3), whose `/bin/sh` libc starts through its own
 *     internal spawn, which reaches none of the hooks above:
 *     ct_report_shell_entry, below;
 *   - a raw execve/execveat (syscall(2), its patched replacement, and an
 *     inline `syscall` instruction the trap handler replays), which reach no
 *     exec hook: ct_linux_check_raw_exec_entry, below.
 * Files are read with raw system calls, so the classification neither
 * re-enters this shim's hooks nor is recorded as an observation, and it is
 * async-signal-safe for the trap handler.
 *
 * The record is emitted by the shim (ct_uninjectable_exec_observer) when it
 * can record: this thread is not inside a hook. Otherwise -- a host signal
 * handler that interrupted a hook, or a fork child skipping bookkeeping until
 * exec -- a pre-encoded event-loss frame is written instead, with raw
 * syscalls, as for unclassified inline events; it cannot name the image, but
 * the capture is still graded incomplete.
 *
 * The file access is linux_raw_file_io.h's ct_exec_raw_io. */

/* Room for the reason, an image path and a script path on the paths that
 * keep the detail on the stack (the trap handler may run on a small
 * alternate signal stack); a longer one is truncated, never overrun. */
#define CT_EXEC_DETAIL_CAP 1024

/* The shim's recorder (linux_preload.nim): emits the loss and flushes, and
 * returns 1, or returns 0 when it cannot record (then the frame is used). */
typedef int (*ct_uninjectable_exec_fn)(const char *entry, const char *detail);
static ct_uninjectable_exec_fn ct_uninjectable_exec_observer = NULL;
void ct_linux_preload_register_uninjectable_exec(ct_uninjectable_exec_fn fn)
    __attribute__((visibility("hidden")));
void ct_linux_preload_register_uninjectable_exec(ct_uninjectable_exec_fn fn) {
  __atomic_store_n(&ct_uninjectable_exec_observer, fn, __ATOMIC_RELEASE);
}

/* A CLONE_VM PROCESS IS EVENT-LOSS.
 *
 * A process created with CLONE_VM that is neither a thread nor a vfork child
 * runs at once, beside its creator, in the creator's memory: every shim
 * global (identity caches that name the creator's pid, fragment and producer
 * state) and, unless it was created with CLONE_SETTLS, every thread-local
 * value of the creating thread (`disabled`, the hook depth, the fragment
 * slot, errno). The shim keeps processes apart by their memory and threads by
 * their TLS, so it cannot keep this pair apart: a hook the child runs while
 * its creator is inside a muted section is skipped silently, concurrent
 * updates of the shared counters can be lost, and records can carry the
 * creator's identity. glibc is in the same position (errno, the malloc
 * caches), which is why such children are kept to a few raw calls, but a
 * capture cannot assume that. So the creator reports a pre-encoded loss, once
 * per process, with raw system calls (it must not touch the state the child
 * shares), and the capture is graded incomplete. The child's tree-ledger
 * entry is still written (ct_note_vm_process_parent), so a survivor is
 * named. */
static ct_fork_loss_frame ct_vm_process_loss;
static int ct_vm_process_reported_pid = 0;
int ct_linux_preload_arm_vm_process_loss_report(
    const unsigned char *frame, long frame_len, long pid_offset,
    long tid_offset) __attribute__((visibility("hidden")));
int ct_linux_preload_arm_vm_process_loss_report(
    const unsigned char *frame, long frame_len, long pid_offset,
    long tid_offset) {
  return ct_arm_loss_frame(&ct_vm_process_loss, frame, frame_len, pid_offset,
                           tid_offset);
}
static void ct_report_vm_process(void) {
  long frame_len = __atomic_load_n(&ct_vm_process_loss.len, __ATOMIC_ACQUIRE);
  if (frame_len <= 0) return;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  if (__atomic_load_n(&ct_vm_process_reported_pid, __ATOMIC_ACQUIRE) ==
      (int)pid)
    return;
  long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  if (ct_write_loss_frame(ct_vm_process_loss.bytes, frame_len,
                          ct_vm_process_loss.pid_offset,
                          ct_vm_process_loss.tid_offset,
                          "-vm-loss.iomon-frag", pid, tid))
    __atomic_store_n(&ct_vm_process_reported_pid, (int)pid, __ATOMIC_RELEASE);
}

/* The creator's write of a CLONE_VM process's tree-ledger entry failed
 * (repro_linux_vm_process_parent). Reported through frames of their own, not
 * the fork-child one, which would name a cause that did not happen. Two
 * frames, because the two failures differ for the guard, as the hooked
 * writer's message says: slot 0, the entry itself could not be written (the
 * guard may not see the process at all); slot 1, the entry was written but
 * the creator's pid namespace could not be read (the guard sees a pid it
 * cannot place). Written as ct_report_vm_process writes its frame, and for
 * the same reason: the child already runs on this memory and TLS, so raw
 * system calls only, and errno is left alone. Once per process and slot: a
 * pre-encoded frame cannot name the child, and one report already grades the
 * capture incomplete. */
static ct_fork_loss_frame ct_vm_process_ledger_loss[2];
static int ct_vm_process_ledger_reported_pid[2] = {0, 0};
int ct_linux_preload_arm_vm_process_ledger_loss_report(
    int ns_unknown, const unsigned char *frame, long frame_len,
    long pid_offset, long tid_offset) __attribute__((visibility("hidden")));
int ct_linux_preload_arm_vm_process_ledger_loss_report(
    int ns_unknown, const unsigned char *frame, long frame_len,
    long pid_offset, long tid_offset) {
  return ct_arm_loss_frame(&ct_vm_process_ledger_loss[ns_unknown != 0], frame,
                           frame_len, pid_offset, tid_offset);
}
void ct_linux_report_vm_process_ledger_write_failed(int ns_unknown)
    __attribute__((visibility("hidden")));
void ct_linux_report_vm_process_ledger_write_failed(int ns_unknown) {
  const int k = ns_unknown != 0;
  ct_fork_loss_frame *slot = &ct_vm_process_ledger_loss[k];
  long frame_len = __atomic_load_n(&slot->len, __ATOMIC_ACQUIRE);
  if (frame_len <= 0) return;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  if (__atomic_load_n(&ct_vm_process_ledger_reported_pid[k],
                      __ATOMIC_ACQUIRE) == (int)pid)
    return;
  long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  if (ct_write_loss_frame(slot->bytes, frame_len, slot->pid_offset,
                          slot->tid_offset, "-vm-ledger-loss.iomon-frag", pid,
                          tid))
    __atomic_store_n(&ct_vm_process_ledger_reported_pid[k], (int)pid,
                     __ATOMIC_RELEASE);
}

static ct_fork_loss_frame ct_uninjectable_exec_loss;
int ct_linux_preload_arm_uninjectable_exec_loss_report(
    const unsigned char *frame, long frame_len, long pid_offset,
    long tid_offset) __attribute__((visibility("hidden")));
int ct_linux_preload_arm_uninjectable_exec_loss_report(
    const unsigned char *frame, long frame_len, long pid_offset,
    long tid_offset) {
  return ct_arm_loss_frame(&ct_uninjectable_exec_loss, frame, frame_len,
                           pid_offset, tid_offset);
}

/* The unnamed fallback: one pre-encoded frame per uninjectable entry. */
void ct_linux_report_uninjectable_exec_frame(void)
    __attribute__((visibility("hidden")));
void ct_linux_report_uninjectable_exec_frame(void) {
  long frame_len = __atomic_load_n(&ct_uninjectable_exec_loss.len,
                                   __ATOMIC_ACQUIRE);
  if (frame_len <= 0) return;
  int saved_errno = errno;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  (void)ct_write_loss_frame(ct_uninjectable_exec_loss.bytes, frame_len,
                            ct_uninjectable_exec_loss.pid_offset,
                            ct_uninjectable_exec_loss.tid_offset,
                            "-exec-loss.iomon-frag", pid, tid);
  errno = saved_errno;
}

/* Record that `entry` is about to start the uninjectable image `detail`
 * describes: through the shim when this thread is not inside a hook (the
 * recorder takes the shim's locks), else through the frame. */
static void ct_report_uninjectable_exec(const char *entry,
                                        const char *detail) {
  ct_uninjectable_exec_fn observer =
      __atomic_load_n(&ct_uninjectable_exec_observer, __ATOMIC_ACQUIRE);
  if (observer != NULL && stackable_linux_preload_current_depth() == 0) {
    int saved_errno = errno;
    stackable_linux_preload_enter_hook();
    int recorded = observer(entry, detail);
    stackable_linux_preload_exit_hook();
    if (recorded) {
      /* The exec discards this image: make a batched record durable first
       * (the shared-memory set needs no flush; the file fallback does). */
      repro_linux_sig_safe_flush();
      errno = saved_errno;
      return;
    }
    errno = saved_errno;
  }
  ct_linux_report_uninjectable_exec_frame();
}

/* SYSTEM(3) AND POPEN(3) START A SHELL NO OTHER HOOK SEES.
 *
 * Both run `/bin/sh -c COMMAND`, and libc starts that shell from inside
 * itself: glibc's do_system and popen call posix_spawn by a direct,
 * PLT-less call (glibc 2.42: `call posix_spawn@@GLIBC_2.15` in do_system),
 * and musl's do the same, so the exported posix_spawn hook never runs. When
 * /bin/sh loads this shim, the shell records itself at shim init and nothing
 * is missed. When it cannot (a static shell, or one of another ELF class),
 * the shell and everything it starts ran unobserved and the capture could be
 * graded complete. So system and popen are interposed (their exported
 * wrappers, beside posix_spawn's) and classify the shell first, as every
 * other entry does.
 *
 * The shell is the file libc names, `_PATH_BSHELL` from <paths.h> of the
 * same libc, looked up as the kernel will (a symlink is followed, a `#!`
 * file's interpreter classified). A missing or non-executable /bin/sh is not
 * flagged: the spawn fails and nothing ran.
 *
 * system() reports at its entry, before the shell starts, the way the execve
 * hook does: the caller then waits for the whole shell, and a process killed
 * in that wait would otherwise never report it. A spawn that then fails (no
 * memory, no pids) leaves a loss for a shell that never ran, which grades the
 * capture incomplete without cause but never complete with one. popen()
 * reports once it has returned a stream: it returns as soon as the shell
 * started, and it can fail without spawning (an invalid mode), which a
 * report at the entry would turn into a false loss. errno is preserved. */
static void ct_report_shell_entry(const char *entry) {
  /* Nothing to report to: a shim family or test program that registered no
   * recorder and armed no frame. */
  if (__atomic_load_n(&ct_uninjectable_exec_observer, __ATOMIC_ACQUIRE) ==
          NULL &&
      __atomic_load_n(&ct_uninjectable_exec_loss.len, __ATOMIC_ACQUIRE) <= 0)
    return;
  int saved_errno = errno;
  char detail[CT_EXEC_DETAIL_CAP];
  if (iomon_exec_image_classify(&ct_exec_raw_io, AT_FDCWD, _PATH_BSHELL, 0,
                                NULL, detail, sizeof(detail)) !=
      IOMON_EXEC_INJECTABLE)
    ct_report_uninjectable_exec(entry, detail);
  errno = saved_errno;
}

/* A raw execve(path, ...) or execveat(dirfd, path, ..., flags) is about to
 * be issued (a1, a2, a5 are its first, second and fifth arguments). */
void ct_linux_check_raw_exec_entry(long nr, long a1, long a2, long a5)
    __attribute__((visibility("hidden")));
void ct_linux_check_raw_exec_entry(long nr, long a1, long a2, long a5) {
  int dirfd = AT_FDCWD, flags = 0;
  const char *path;
  const char *entry;
  if (nr == SYS_execve) {
    path = (const char *)a1;
    entry = "raw execve";
#ifdef SYS_execveat
  } else if (nr == SYS_execveat) {
    dirfd = (int)a1;
    path = (const char *)a2;
    flags = (int)a5;
    entry = "raw execveat";
#endif
  } else {
    return;
  }
  (void)a2;
  (void)a5;
  int saved_errno = errno;
  char detail[CT_EXEC_DETAIL_CAP];
  if (iomon_exec_image_classify(&ct_exec_raw_io, dirfd, path, flags, NULL,
                                detail, sizeof(detail)) !=
      IOMON_EXEC_INJECTABLE)
    ct_report_uninjectable_exec(entry, detail);
  errno = saved_errno;
}

/* AN ARMED LOSS: EVIDENCE THAT SURVIVES ANY DEATH.
 *
 * Trapped inline syscalls are classified only at a drain, and a drain runs
 * only where the image ends in an orderly way: the exit destructor, before an
 * exec, an inline exit_group or execve. A process that dies anywhere else
 * takes its queued events with it. The terminating-signal handler reports
 * what it can, but most deaths never reach it: SIGKILL, a default-terminating
 * signal the shim does not hook (SIGUSR1, SIGALRM, SIGXCPU, ...), or a
 * program's own handler, installed after the shim's, that restores SIG_DFL
 * and re-raises.
 *
 * So the loss is written BEFORE it can happen and retracted once it did not.
 * Before a process replays a trapped call, an armed loss file must exist for
 * it: "repro-monitor-<pid>-<epoch>-armed-inline-loss.iomon-frag" in the
 * fragment directory. A drain that leaves nothing pending unlinks it. Any
 * death that skips the drain leaves it on disk, and the merge reads the
 * existence of any "*-armed-inline-loss.iomon-frag" file as the
 * unclassified-events loss (writer.nim, `mergeFragments`). The file is
 * created EMPTY with mknodat on its absolute path: one system call and no
 * file descriptor, so a process that has run out of descriptors still arms.
 *
 * The state is one word per process (`armed` in its `ct_inline_arm_state`,
 * see "THE ARMED-LOSS STATE OF A PROCESS"): the pid in the high half, the
 * armed epoch in the low half (0: disarmed, CT_INLINE_ARMED_PERMANENT: no file
 * could be created and the loss was published through a channel that cannot
 * be retracted). The pid makes a fork child, which inherits the parent's
 * word, arm for itself. Each epoch names its own file, created exclusively
 * (mknodat fails with EEXIST), so an arm never takes over or unlinks a file
 * it did not create: not a dead predecessor's with the same pid, not a racing
 * thread's.
 *
 * `in_flight` counts this process's trapped calls between the arm
 * check and the record that queues them, and every drain from before it
 * claims the first event until it has classified the last. That closes the
 * windows in which a call has run (its read is done) but is not in the queue
 * yet, and in which a drain has claimed an event (the queue no longer shows
 * it) but not yet emitted its record. A retraction needs the count to be
 * zero. A read-only call that waits in the kernel (`read`, `poll`, `futex`,
 * ...) does not count while it waits: until it returns, nothing has been
 * handed to the program, so a process that dies there lost no dependency.
 * It counts again when it returns, and re-arms before it is queued.
 *
 * WHY A RETRACTION CANNOT STRAND A CONCURRENT TRAP OR DRAIN. The invariant
 * is: while any event of this process is in flight, queued, or claimed but
 * not yet recorded, some armed file exists. A trap (or a drain) increments
 * its process's `in_flight` before it loads the word (or claims an event). A
 * retraction CASes the word to disarmed and then loads `in_flight` and
 * rescans the queue. All of these accesses are sequentially consistent,
 * so at least one side sees the other (the store-buffer pattern). Either the
 * trap sees the word disarmed and arms a new epoch itself, or the retraction
 * sees the count (or the queued event) and puts its epoch back. If the word
 * has changed meanwhile and names this pid, a newer epoch's file already
 * exists (an arm creates its file before installing its epoch), so the older
 * file can go. If it names another pid (two CLONE_VM processes sharing one
 * borrowed copy of the state), the file is kept: a spurious loss, never a
 * missing one. A vfork child or CLONE_VM process arms, counts and retracts
 * in a copy of its own, so its parent's word and count stay the parent's.
 * A fork child's count is reset (it has only the forking
 * thread), in both the libc atfork child handler and the trap's fork path.
 *
 * AN INLINE EXEC is armed differently. A successful exec ends this image, so
 * an epoch file armed for it would outlive a process whose events were all
 * drained; a failed exec returns, and its event must be covered from before
 * the call until it is queued. So before the replay, the trap creates
 * "repro-monitor-<pid>-s<starttime>-exec-armed-inline-loss.iomon-frag", named
 * by the pid and the process start time (field 22 of /proc/self/stat), which
 * survive the exec and together never name another process. The new image's
 * shim deletes that file at init (ct_linux_inline_exec_arm_retire). A failed
 * exec arms an epoch file as usual and then deletes it. When the start time
 * cannot be read, the loss is published at once through a channel that
 * cannot be retracted.
 *
 * Hot path: one getpid, which also finds the process's state, one atomic
 * increment, one load and compare, and one decrement per trap. The file is
 * created once per process, and again only after a drain.
 *
 * Everything here is raw syscalls, atomics and stack buffers: no lock, no
 * allocation, errno preserved. It runs inside the trap handler. */
#define CT_INLINE_ARMED_EPOCH_MASK 0xffffffffUL
#define CT_INLINE_ARMED_PERMANENT 0xffffffffUL
static unsigned long ct_inline_arm_seq = 0;
static long ct_inline_starttime_pid = 0;
static unsigned long long ct_inline_starttime = 0;

/* The absolute path of an armed file: the fragment directory, then the name.
 * 1 when it fits `cap` (including the terminator). */
static int ct_inline_armed_path(char *out, long cap, const char *name) {
  long at = 0;
  at = ct_inline_loss_append_text(out, at, cap - 1, ct_inline_loss_dir);
  at = ct_inline_loss_append_text(out, at, cap - 1, "/");
  long before = at;
  at = ct_inline_loss_append_text(out, at, cap - 1, name);
  out[at] = '\0';
  return at - before == (long)strlen(name);
}

static void ct_inline_epoch_name(char *name, long cap, long pid,
                                 unsigned long epoch) {
  long at = 0;
  at = ct_inline_loss_append_text(name, at, cap - 1, "repro-monitor-");
  at = ct_inline_loss_append_decimal(name, at, cap - 1, (unsigned long)pid);
  at = ct_inline_loss_append_text(name, at, cap - 1, "-");
  at = ct_inline_loss_append_decimal(name, at, cap - 1, epoch);
  at = ct_inline_loss_append_text(name, at, cap - 1,
                                  "-armed-inline-loss.iomon-frag");
  name[at] = '\0';
}

static void ct_inline_exec_name(char *name, long cap, long pid,
                                unsigned long long starttime) {
  long at = 0;
  at = ct_inline_loss_append_text(name, at, cap - 1, "repro-monitor-");
  at = ct_inline_loss_append_decimal(name, at, cap - 1, (unsigned long)pid);
  at = ct_inline_loss_append_text(name, at, cap - 1, "-s");
  at = ct_inline_loss_append_decimal(name, at, cap - 1,
                                     (unsigned long)starttime);
  at = ct_inline_loss_append_text(name, at, cap - 1,
                                  "-exec-armed-inline-loss.iomon-frag");
  name[at] = '\0';
}

/* THE STACK THESE TWO HELPERS USE. They run inside the SIGTRAP handler, which
 * is installed without SA_ONSTACK and so runs on whatever stack the trapped
 * thread was on. That may be a program's own signal alternate stack (an inline
 * system call made by a handler that runs on a sigaltstack), which can be as
 * small as MINSIGSTKSZ. A PATH_MAX array here put 4 KiB on that stack, and a
 * compiler free to inline the helpers into `ct_inline_arm_loss` and the
 * handler would charge it to every trap. So the helpers are never inlined,
 * and the absolute path is built in a CT_INLINE_ARMED_PATH_CAP buffer, which
 * holds any fragment directory up to a few hundred bytes plus the longest
 * armed name. A longer directory takes the descriptor route below, which
 * needs no path buffer at all (the directory string is static, the name is
 * the caller's). A preallocated shared buffer is not used instead: two
 * threads may be in the handler at once, and a lock is not signal-safe.
 * `tests/linux/test_io_mon_shim_inline_trap_small_sigaltstack.nim` measures
 * how deep the first trap, the one that arms, uses an alternate stack. */
#define CT_INLINE_ARMED_PATH_CAP 512

/* Create the empty armed file `name`. 1: created; -1: it exists; 0: it could
 * not be created. No descriptor is used unless the absolute path does not fit
 * CT_INLINE_ARMED_PATH_CAP, in which case it is created relative to an O_PATH
 * descriptor of the directory. */
static __attribute__((noinline)) int ct_inline_armed_create(const char *name) {
  if (__atomic_load_n(&ct_inline_loss_frame_len, __ATOMIC_ACQUIRE) <= 0)
    return 0;   /* not armed: there is no fragment directory */
  char path[CT_INLINE_ARMED_PATH_CAP];
  long r;
  if (ct_inline_armed_path(path, (long)sizeof(path), name)) {
    r = ct_raw_syscall6(SYS_mknodat, AT_FDCWD, (long)path, S_IFREG | 0600, 0,
                        0, 0);
  } else {
    long dirfd = ct_raw_syscall6(SYS_openat, AT_FDCWD,
                                 (long)ct_inline_loss_dir,
                                 O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (dirfd < 0) return 0;
    r = ct_raw_syscall6(SYS_mknodat, dirfd, (long)name, S_IFREG | 0600, 0, 0,
                        0);
    ct_raw_syscall6(SYS_close, dirfd, 0, 0, 0, 0, 0);
  }
  if (r == 0) return 1;
  return r == -EEXIST ? -1 : 0;
}

static __attribute__((noinline)) void ct_inline_armed_unlink(
    const char *name) {
  char path[CT_INLINE_ARMED_PATH_CAP];
  if (ct_inline_armed_path(path, (long)sizeof(path), name)) {
    ct_raw_syscall6(SYS_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0);
    return;
  }
  long dirfd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)ct_inline_loss_dir,
                               O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
  if (dirfd < 0) return;
  ct_raw_syscall6(SYS_unlinkat, dirfd, (long)name, 0, 0, 0, 0);
  ct_raw_syscall6(SYS_close, dirfd, 0, 0, 0, 0, 0);
}

static void ct_inline_arm_unlink(long pid, unsigned long epoch) {
  char name[128];
  ct_inline_epoch_name(name, (long)sizeof(name), pid, epoch);
  ct_inline_armed_unlink(name);
}

/* No armed file could be created: publish the loss now, through a channel
 * that needs no new descriptor. That loss is permanent. 1 when published. */
static int ct_inline_arm_fallback(long pid) {
  if (repro_dep_set_signal_loss != NULL && repro_dep_set_signal_loss())
    return 1;
  if (repro_linux_sig_safe_slot_is_open != NULL &&
      repro_linux_sig_safe_slot_fd != NULL &&
      repro_linux_sig_safe_slot_identity_matches != NULL &&
      repro_linux_sig_safe_slot_is_open() &&
      repro_linux_sig_safe_slot_identity_matches()) {
    long fd = repro_linux_sig_safe_slot_fd();
    long frame_len = __atomic_load_n(&ct_inline_loss_frame_len,
                                     __ATOMIC_ACQUIRE);
    long tid = ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
    if (fd >= 0 && frame_len > 0 &&
        ct_writev_loss_frame(fd, ct_inline_loss_frame, frame_len,
                             ct_inline_loss_pid_offset,
                             ct_inline_loss_tid_offset, pid, tid))
      return 1;
  }
  return 0;
}

/* Make sure an armed loss covers process `pid`, the calling one, before a
 * trapped call runs. The caller has incremented that process's
 * `in_flight`. */
static void ct_inline_arm_loss_of(long pid) {
  if (__atomic_load_n(&ct_inline_loss_frame_len, __ATOMIC_ACQUIRE) <= 0)
    return;   /* not armed: init already published that it cannot report */
  unsigned long long *armed = &ct_inline_arm_state_of(pid)->armed;
  unsigned long long word = __atomic_load_n(armed, __ATOMIC_SEQ_CST);
  if ((long)(word >> 32) == pid && (word & CT_INLINE_ARMED_EPOCH_MASK) != 0)
    return;
  int saved_errno = errno;
  unsigned long epoch = 0;
  int created = 0;
  for (int attempt = 0; attempt < 64 && created == 0; ++attempt) {
    do {
      epoch = (__atomic_add_fetch(&ct_inline_arm_seq, 1, __ATOMIC_RELAXED)) &
              CT_INLINE_ARMED_EPOCH_MASK;
    } while (epoch == 0 || epoch == CT_INLINE_ARMED_PERMANENT);
    char name[128];
    ct_inline_epoch_name(name, (long)sizeof(name), pid, epoch);
    int r = ct_inline_armed_create(name);
    if (r == 1) created = 1;
    else if (r == 0) break;
  }
  if (!created) {
    /* Fail closed now, through a channel that cannot be retracted. When even
     * that fails, leave the word alone so the next trap tries again. */
    if (!ct_inline_arm_fallback(pid)) {
      errno = saved_errno;
      return;
    }
    epoch = CT_INLINE_ARMED_PERMANENT;
  }
  unsigned long long desired = ((unsigned long long)pid << 32) | epoch;
  for (;;) {
    unsigned long long cur = __atomic_load_n(armed, __ATOMIC_SEQ_CST);
    if ((long)(cur >> 32) == pid && (cur & CT_INLINE_ARMED_EPOCH_MASK) != 0) {
      /* Another thread armed first; its file covers this call too. */
      if (created) ct_inline_arm_unlink(pid, epoch);
      break;
    }
    if (__atomic_compare_exchange_n(armed, &cur, desired, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
      break;
  }
  errno = saved_errno;
}

static void ct_inline_arm_loss(void) {
  ct_inline_arm_loss_of(ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0));
}

/* This process's start time (field 22 of /proc/self/stat), cached per pid,
 * read with raw system calls into a stack buffer. 0 when it cannot be read.
 * See proc(5): the fields resume after the last ')' of the command name. */
static unsigned long long ct_inline_process_starttime(long pid) {
  if (__atomic_load_n(&ct_inline_starttime_pid, __ATOMIC_ACQUIRE) == pid)
    return ct_inline_starttime;
  char buf[512];
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/stat",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  long n = ct_raw_syscall6(SYS_read, fd, (long)buf, (long)sizeof(buf) - 1, 0,
                           0, 0);
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  if (n <= 0) return 0;
  buf[n] = '\0';
  char *p = strrchr(buf, ')');
  if (p == NULL) return 0;
  for (int field = 2; field < 22; ++field) {
    p = strchr(p + 1, ' ');
    if (p == NULL) return 0;
  }
  unsigned long long value = 0;
  int digits = 0;
  for (++p; *p >= '0' && *p <= '9'; ++p, ++digits)
    value = value * 10 + (unsigned long long)(*p - '0');
  if (digits == 0) return 0;
  ct_inline_starttime = value;
  __atomic_store_n(&ct_inline_starttime_pid, pid, __ATOMIC_RELEASE);
  return value;
}

/* Before an inline exec is replayed: create the exec-armed file (see "AN
 * INLINE EXEC" above), or, when that is impossible, publish the loss now.
 * Returns the start time used in the name, 0 when no file was created. */
static unsigned long long ct_inline_exec_arm(long pid) {
  if (__atomic_load_n(&ct_inline_loss_frame_len, __ATOMIC_ACQUIRE) <= 0)
    return 0;
  int saved_errno = errno;
  unsigned long long starttime = ct_inline_process_starttime(pid);
  if (starttime != 0) {
    char name[128];
    ct_inline_exec_name(name, (long)sizeof(name), pid, starttime);
    if (ct_inline_armed_create(name) != 0) {   /* created, or already there */
      errno = saved_errno;
      return starttime;
    }
  }
  /* No file: fail closed through a channel that cannot be retracted, and keep
   * the epoch word permanent so later traps do not retry. */
  if (ct_inline_arm_fallback(pid))
    __atomic_store_n(&ct_inline_arm_state_of(pid)->armed,
                     ((unsigned long long)pid << 32) | CT_INLINE_ARMED_PERMANENT,
                     __ATOMIC_SEQ_CST);
  errno = saved_errno;
  return 0;
}

static void ct_inline_exec_disarm(long pid, unsigned long long starttime) {
  if (starttime == 0) return;
  char name[128];
  ct_inline_exec_name(name, (long)sizeof(name), pid, starttime);
  ct_inline_armed_unlink(name);
}

/* Called by the shim's init in every new image: an inline exec that reached
 * this image succeeded, so the loss its old image armed for it is withdrawn.
 * The old image drained everything before the exec; any event another of its
 * threads queued after that drain is covered by an epoch file, which this
 * does not touch. */
void ct_linux_inline_exec_arm_retire(void)
    __attribute__((visibility("default")));
void ct_linux_inline_exec_arm_retire(void) {
  if (__atomic_load_n(&ct_inline_loss_frame_len, __ATOMIC_ACQUIRE) <= 0)
    return;
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  unsigned long long starttime = ct_inline_process_starttime(pid);
  if (starttime != 0) ct_inline_exec_disarm(pid, starttime);
}

/* A drain holds the in-flight count from before it claims the first event
 * until it has classified the last, so a concurrent drain that finds the
 * queue empty cannot retract while a claimed event has no record yet. */
void ct_linux_inline_classify_begin(void)
    __attribute__((visibility("default")));
void ct_linux_inline_classify_begin(void) {
  __atomic_add_fetch(ct_inline_in_flight_here(), 1, __ATOMIC_SEQ_CST);
}
void ct_linux_inline_classify_end(void)
    __attribute__((visibility("default")));
void ct_linux_inline_classify_end(void) {
  __atomic_sub_fetch(ct_inline_in_flight_here(), 1, __ATOMIC_RELEASE);
}

/* Read-only calls that may wait in the kernel: until one returns, nothing has
 * reached the program, so it need not count as in flight while it waits. */
static int ct_inline_call_is_read_only(long nr) {
  switch (nr) {
#ifdef SYS_read
  case SYS_read:
#endif
#ifdef SYS_pread64
  case SYS_pread64:
#endif
#ifdef SYS_readv
  case SYS_readv:
#endif
#ifdef SYS_preadv
  case SYS_preadv:
#endif
#ifdef SYS_recvfrom
  case SYS_recvfrom:
#endif
#ifdef SYS_recvmsg
  case SYS_recvmsg:
#endif
#ifdef SYS_poll
  case SYS_poll:
#endif
#ifdef SYS_ppoll
  case SYS_ppoll:
#endif
#ifdef SYS_select
  case SYS_select:
#endif
#ifdef SYS_pselect6
  case SYS_pselect6:
#endif
#ifdef SYS_epoll_wait
  case SYS_epoll_wait:
#endif
#ifdef SYS_epoll_pwait
  case SYS_epoll_pwait:
#endif
#ifdef SYS_wait4
  case SYS_wait4:
#endif
#ifdef SYS_waitid
  case SYS_waitid:
#endif
#ifdef SYS_nanosleep
  case SYS_nanosleep:
#endif
#ifdef SYS_clock_nanosleep
  case SYS_clock_nanosleep:
#endif
#ifdef SYS_futex
  case SYS_futex:
#endif
#ifdef SYS_pause
  case SYS_pause:
#endif
    return 1;
  default:
    return 0;
  }
}

static int ct_linux_inline_events_unclassified(int pid);

/* Retract this process's armed loss when a drain left nothing pending and no
 * trapped call or drain is in flight. Called after every drain.
 * Async-signal-safe; see "AN ARMED LOSS" for why it cannot strand a
 * concurrent trap. */
void ct_linux_retract_inline_loss_if_drained(void)
    __attribute__((visibility("default")));
void ct_linux_retract_inline_loss_if_drained(void) {
  long pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  struct ct_inline_arm_state *state = ct_inline_arm_state_of(pid);
  unsigned long long word = __atomic_load_n(&state->armed, __ATOMIC_SEQ_CST);
  unsigned long epoch = word & CT_INLINE_ARMED_EPOCH_MASK;
  if ((long)(word >> 32) != pid || epoch == 0 ||
      epoch == CT_INLINE_ARMED_PERMANENT)
    return;
  if (__atomic_load_n(&state->in_flight, __ATOMIC_SEQ_CST) != 0 ||
      ct_linux_inline_events_unclassified((int)pid))
    return;
  unsigned long long disarmed = (unsigned long long)pid << 32;
  unsigned long long expected = word;
  if (!__atomic_compare_exchange_n(&state->armed, &expected, disarmed, 0,
                                   __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
    return;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (__atomic_load_n(&state->in_flight, __ATOMIC_SEQ_CST) != 0 ||
      ct_linux_inline_events_unclassified((int)pid)) {
    unsigned long long back = disarmed;
    if (__atomic_compare_exchange_n(&state->armed, &back, word, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
      return;   /* restored: this epoch's file stays */
    /* The word changed. Only a newer epoch of THIS pid proves another file
     * covers the event; a word naming another pid (a vfork or CLONE_VM child)
     * does not, so the file stays. */
    if ((long)(back >> 32) != pid ||
        (back & CT_INLINE_ARMED_EPOCH_MASK) == 0)
      return;
  }
  int saved_errno = errno;
  ct_inline_arm_unlink(pid, epoch);
  errno = saved_errno;
}

/* `child_class`: for a fork / vfork / clone / clone3, the class of child
 * the call made, decided from the copy the call was issued from (see "A
 * CLONE3 IS ISSUED FROM THE COPY THE SHIM CLASSIFIED"); for a call that is
 * none of them, or a clone3 that made no child, CT_RAW_CHILD_UNKNOWN, and a
 * fork / vfork / clone is then classified here from its registers.
 * subscriber_args, when not NULL, are the arguments the kernel was given,
 * for the subscribers: another image classifies the call itself from them,
 * and a clone3's copy is still live here, where the program's block may
 * already say something else. */
static void ct_record_raw_syscall_event_child(long nr, const long args[6],
                                              long result, int source,
                                              unsigned long address,
                                              int child_class,
                                              const long *subscriber_args) {
  for (int i = 0; i < CT_RAW_SUBSCRIBER_CAP; ++i) {
    if (__atomic_load_n(&ct_raw_subscribers[i], __ATOMIC_ACQUIRE) != NULL)
      ct_raw_subscriber_enqueue[i](
          nr, subscriber_args != NULL ? subscriber_args : args, result,
          source, address);
  }
  long index = __atomic_fetch_add(&ct_raw_syscall_event_reserved, 1,
                                  __ATOMIC_ACQ_REL);
  if (index >= CT_RAW_SYSCALL_EVENT_CAP) {
    ct_raw_syscall_event_overflow_value = 1;
    return;
  }
  struct ct_raw_syscall_event *event = &ct_raw_syscall_events[index];
  /* Slots are never reused (reset happens only before any trap), so this one
   * is still FREE; its pid goes first so a drain in this process can tell an
   * event still being written here from one another process left behind. */
  __atomic_store_n(&event->pid,
                   (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0),
                   __ATOMIC_RELAXED);
  event->nr = nr;
  for (int i = 0; i < 6; i++) event->args[i] = args[i];
  event->result = result;
  event->source = source;
  event->address = address;
  ct_raw_capture_event(event);
  /* Only the creator of a child records it; the child (0) and a failed call
   * record nothing, so they need no class. */
  event->child_class =
      result <= 0 ? CT_RAW_CHILD_UNKNOWN
      : child_class != CT_RAW_CHILD_UNKNOWN ? child_class
#ifdef SYS_clone3
      : nr == SYS_clone3 ? CT_RAW_CHILD_UNKNOWN /* never the program's block */
#endif
                         : ct_raw_child_class_now(nr, args[0], args[1]);
  __atomic_store_n(&event->state, CT_RAW_EVENT_READY, __ATOMIC_RELEASE);
  /* Trapped after this process's final drain (another thread still running
   * while the main thread exits, or a later finaliser): no drain is
   * guaranteed to run before the image ends, so report it now. The fence
   * pairs with the one in ct_linux_note_final_inline_drain: either this
   * load sees the final-drain pid, or that function's scan sees this event
   * (store-load ordering needs a full fence on both sides). */
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (__atomic_load_n(&ct_inline_final_drain_pid, __ATOMIC_RELAXED) ==
      event->pid)
    ct_report_unclassified_inline_events();
}

static void ct_record_raw_syscall_event(long nr, const long args[6],
                                        long result, int source,
                                        unsigned long address) {
  ct_record_raw_syscall_event_child(nr, args, result, source, address,
                                    CT_RAW_CHILD_UNKNOWN, NULL);
}

void ct_linux_preload_raw_enqueue_v1(long nr, const long *args,
    long result, int source, unsigned long address)
    __attribute__((visibility("default")));
void ct_linux_preload_raw_enqueue_v1(long nr, const long *args,
    long result, int source, unsigned long address) {
  /* Another image owns the trap and has already run the call: ABI V2 hands a
   * subscriber only the completed call, with no callback before it. So this
   * image can arm only now, before the event is queued here, and a death
   * between the call and this arm would not be covered by THIS image's loss.
   *
   * That window is never open in a process, because no io-mon shim build
   * ever becomes a subscriber (see "WHO CAN JOIN AN OWNER" above
   * ct_linux_preload_raw_owner_join), so no pre-call callback is needed.
   * Were one ever to join an owner, the owner's own armed loss would cover
   * the window only when the owner arms (its in-flight count spans its
   * subscriber callbacks), and an owner that does not arm would need a
   * pre-call callback in the subscription ABI.
   *
   * The fork bookkeeping runs first: it resets the in-flight count of a fork
   * child, which must not undo the increment below. */
  ct_linux_preload_after_raw_fork_syscall(nr, args[0], result);
  long self = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long *in_flight = &ct_inline_arm_state_of(self)->in_flight;
  __atomic_add_fetch(in_flight, 1, __ATOMIC_SEQ_CST);
  ct_inline_arm_loss_of(self);
  ct_record_raw_syscall_event(nr, args, result, source, address);
  __atomic_sub_fetch(in_flight, 1, __ATOMIC_RELEASE);
}

/* CLASSIFY BEFORE THE IMAGE ENDS. Trapped events are classified at the
 * process-exit destructor and before a libc exec; an exit or exec that goes
 * around both (an inline or syscall(2) exit_group, execve or execveat) would
 * take every still-pending event with it, with no record and no loss. So
 * those paths drain first, through the observer linux_preload.nim registers.
 *
 * Only when this thread is not inside a hook: the classification takes the
 * shim's locks, and a thread already inside a hook (a host signal handler
 * that interrupted one) may hold them. Whenever events stay pending -- for
 * that reason, or because the drain itself skipped them (a fork child before
 * exec) -- they are reported as event-loss (see
 * ct_report_unclassified_inline_events) and this returns 0, so an exit_group
 * caller also withholds its commit marker; 1 when nothing is pending. */
static int ct_linux_raw_syscall_events_pending(int pid);
int ct_linux_raw_current_pid(void);
typedef void (*ct_inline_drain_fn)(void);
static ct_inline_drain_fn ct_inline_drain_observer = NULL;
void ct_linux_preload_register_inline_drain(ct_inline_drain_fn observer) {
  __atomic_store_n(&ct_inline_drain_observer, observer, __ATOMIC_RELEASE);
}

/* Events this process trapped and nobody classified, including any that did
 * not fit the buffer. */
static int ct_linux_inline_events_unclassified(int pid) {
  return ct_raw_syscall_event_overflow_value != 0 ||
         ct_linux_raw_syscall_events_pending(pid);
}

/* For an image end that runs no drain at all (a libc exec made from inside a
 * hook, or by a fork child skipping bookkeeping): report what is pending. */
void ct_linux_report_inline_events_if_pending(void)
    __attribute__((visibility("default")));
void ct_linux_report_inline_events_if_pending(void) {
  if (__atomic_load_n(&ct_inline_drain_observer, __ATOMIC_ACQUIRE) == NULL)
    return;
  if (ct_linux_inline_events_unclassified(ct_linux_raw_current_pid()))
    ct_report_unclassified_inline_events();
}

/* The process-exit destructor has run its drain: report anything it left,
 * and anything trapped from now on (ct_record_raw_syscall_event). */
void ct_linux_note_final_inline_drain(void)
    __attribute__((visibility("default")));
void ct_linux_note_final_inline_drain(void) {
  /* Mark first, then scan: an event recorded concurrently is either seen by
   * the scan or reports itself (see ct_record_raw_syscall_event). */
  __atomic_store_n(&ct_inline_final_drain_pid, ct_linux_raw_current_pid(),
                   __ATOMIC_RELAXED);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  ct_linux_report_inline_events_if_pending();
}

/* A PROCESS KILLED BY A SIGNAL. A catchable terminating signal (SIGSEGV,
 * SIGABRT, SIGTERM, ...) ends the image without the exit destructor, an exec
 * hook or an inline exit_group, so nothing classifies what is still queued.
 * The shim's terminating-signal handler calls this before it writes the
 * fragment's committed marker. Classifying here is not possible: it takes
 * the shim's locks and allocates, and the signal can arrive while this
 * thread holds either. So whatever is pending is reported as event-loss
 * through the pre-encoded frame (raw syscalls only, no lock, no allocation,
 * errno preserved).
 *
 * Unlike the drain's pending check, a slot inside the reserved count that
 * still carries no pid also counts: the signal may have interrupted
 * ct_record_raw_syscall_event between its reservation and its pid store,
 * after the call itself ran. Slots are reset only before any trap, so such
 * a slot is never a stale one.
 *
 * Returns 1 when nothing is pending or the loss is on disk; 0 when events
 * are pending and no loss could be written (not armed, or the write
 * failed). The caller then tries the fragment it is about to flush
 * (ct_linux_report_inline_events_into_fragment) and, failing that too,
 * withholds its commit marker. */
long ct_linux_raw_syscall_event_count(void);
int ct_linux_report_inline_events_at_signal_death(void)
    __attribute__((visibility("default")));
int ct_linux_report_inline_events_at_signal_death(void) {
  int pid = ct_linux_raw_current_pid();
  int pending = ct_raw_syscall_event_overflow_value != 0;
  long count = ct_linux_raw_syscall_event_count();
  for (long i = 0; !pending && i < count; ++i) {
    struct ct_raw_syscall_event *event = &ct_raw_syscall_events[i];
    int state = __atomic_load_n(&event->state, __ATOMIC_ACQUIRE);
    int owner = __atomic_load_n(&event->pid, __ATOMIC_RELAXED);
    if (state == CT_RAW_EVENT_DRAINED) continue;
    if (owner == pid || (owner == 0 && state == CT_RAW_EVENT_FREE))
      pending = 1;
  }
  if (!pending) return 1;
  return ct_report_unclassified_inline_events();
}

/* The second channel for the same report, used by the shim's signal-death
 * flush when the loss file could not be created (no descriptor left, or the
 * directory refused it): write the loss frame into the thread's own fragment
 * through its already-open descriptor `fd`, which the shim has checked is
 * still its own. Returns 1 when the whole frame was written. */
int ct_linux_report_inline_events_into_fragment(int fd)
    __attribute__((visibility("default")));
int ct_linux_report_inline_events_into_fragment(int fd) {
  if (fd < 0) return 0;
  return ct_report_unclassified_inline_events_to(fd);
}

int ct_linux_drain_inline_events_before_image_end(void)
    __attribute__((visibility("default")));
int ct_linux_drain_inline_events_before_image_end(void) {
  ct_inline_drain_fn observer =
      __atomic_load_n(&ct_inline_drain_observer, __ATOMIC_ACQUIRE);
  int pid = ct_linux_raw_current_pid();
  if (observer == NULL || !ct_linux_raw_syscall_events_pending(pid)) {
    ct_linux_retract_inline_loss_if_drained();
    return 1;
  }
  if (stackable_linux_preload_current_depth() == 0) {
    int saved_errno = errno;
    stackable_linux_preload_enter_hook();
    observer();
    stackable_linux_preload_exit_hook();
    errno = saved_errno;
    if (!ct_linux_raw_syscall_events_pending(pid)) return 1;
  }
  ct_report_unclassified_inline_events();
  return 0;
}

static void ct_raw_flush_observers(void) {
  repro_linux_sig_safe_flush();
  for (int i = 0; i < CT_RAW_SUBSCRIBER_CAP; ++i) {
    if (__atomic_load_n(&ct_raw_subscribers[i], __ATOMIC_ACQUIRE) != NULL)
      ct_raw_subscriber_flush[i]();
  }
}

long ct_linux_raw_syscall_event_count(void) {
  long reserved = __atomic_load_n(&ct_raw_syscall_event_reserved,
                                  __ATOMIC_ACQUIRE);
  return reserved < CT_RAW_SYSCALL_EVENT_CAP ? reserved
                                             : CT_RAW_SYSCALL_EVENT_CAP;
}

int ct_linux_raw_current_pid(void) {
  return (int)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
}

/* Take event `index` for classification by process `pid`: 1 when it is
 * ready, belongs to `pid` and nobody took it before; 0 when it belongs to
 * another process or was already taken; -1 when it is still being written. */
int ct_linux_raw_syscall_event_claim(long index, int pid) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count()) return 0;
  struct ct_raw_syscall_event *event = &ct_raw_syscall_events[index];
  int state = __atomic_load_n(&event->state, __ATOMIC_ACQUIRE);
  if (__atomic_load_n(&event->pid, __ATOMIC_RELAXED) != pid) return 0;
  if (state == CT_RAW_EVENT_FREE) return -1;
  if (state != CT_RAW_EVENT_READY) return 0;
  int expected = CT_RAW_EVENT_READY;
  return __atomic_compare_exchange_n(&event->state, &expected,
                                     CT_RAW_EVENT_DRAINED, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)
           ? 1 : 0;
}

/* Whether any event of `pid` is still waiting to be classified, or still
 * being written. */
static int ct_linux_raw_syscall_events_pending(int pid) {
  long count = ct_linux_raw_syscall_event_count();
  for (long i = 0; i < count; ++i) {
    struct ct_raw_syscall_event *event = &ct_raw_syscall_events[i];
    int state = __atomic_load_n(&event->state, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&event->pid, __ATOMIC_RELAXED) == pid &&
        state != CT_RAW_EVENT_DRAINED)
      return 1;
  }
  return 0;
}

int ct_linux_raw_syscall_event_capture_state(long index) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count()) return 0;
  return ct_raw_syscall_events[index].capture;
}

/* Captured string `slot` of event `index` (see CT_RAW_CAP_*): 1 and its bytes
 * when it was captured, 0 otherwise. */
int ct_linux_raw_syscall_event_capture(long index, int slot, char **text,
                                       long *len) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count() || slot < 0 ||
      slot >= CT_RAW_CAP_SLOTS)
    return 0;
  struct ct_raw_syscall_event *event = &ct_raw_syscall_events[index];
  if ((event->cap_mask & (1 << slot)) == 0) return 0;
  *text = ct_raw_capture_arena + event->cap_off[slot];
  *len = (long)event->cap_len[slot];
  return 1;
}

/* The class of child event `index` made (CT_RAW_CHILD_*; see "THE CLASS OF
 * CHILD"), captured when it trapped; CT_RAW_CHILD_UNKNOWN for any other. */
int ct_linux_raw_syscall_event_child_class(long index) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count())
    return CT_RAW_CHILD_UNKNOWN;
  return ct_raw_syscall_events[index].child_class;
}

/* The child event `index` reaped, killed by the signal returned; 0 when it
 * reaped none, or none that a signal killed; CT_REAPED_UNKNOWN when it may
 * have reaped one whose status it did not read (see ct_raw_capture_reaped). */
int ct_linux_raw_syscall_event_reaped(long index, long *pid) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count()) return 0;
  *pid = ct_raw_syscall_events[index].reaped_pid;
  return ct_raw_syscall_events[index].reaped_signal;
}

int ct_linux_raw_syscall_event_open_how(long index, unsigned long long *flags,
                                        unsigned long long *mode) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count()) return 0;
  struct ct_raw_syscall_event *event = &ct_raw_syscall_events[index];
  if (!event->how_set) return 0;
  *flags = event->how_flags;
  *mode = event->how_mode;
  return 1;
}

int ct_linux_raw_syscall_event_overflowed(void) {
  return ct_raw_syscall_event_overflow_value != 0;
}

int ct_linux_raw_syscall_event_at(long index, long *nr, long *a1, long *a2,
                                  long *a3, long *a4, long *a5, long *a6,
                                  long *result, int *source,
                                  unsigned long *address) {
  if (index < 0 || index >= ct_linux_raw_syscall_event_count()) return -1;
  struct ct_raw_syscall_event *event = &ct_raw_syscall_events[index];
  if (nr) *nr = event->nr;
  if (a1) *a1 = event->args[0];
  if (a2) *a2 = event->args[1];
  if (a3) *a3 = event->args[2];
  if (a4) *a4 = event->args[3];
  if (a5) *a5 = event->args[4];
  if (a6) *a6 = event->args[5];
  if (result) *result = event->result;
  if (source) *source = event->source;
  if (address) *address = event->address;
  return 0;
}

static unsigned long ct_inline_syscall_site_hash_slot(unsigned long address) {
  /* Fibonacci hashing of the address. */
  return (unsigned long)((address * 11400714819323198485ULL) >> 32) &
         (CT_INLINE_SYSCALL_SITE_HASH_SLOTS - 1);
}

static int ct_inline_syscall_site_index(unsigned long address) {
  /* An entry reserved but not yet published holds address 0, which no
   * trap has (see "A PATCHED SITE MUST BE IN THE REGISTRY"). */
  if (address == 0) return -1;
  unsigned long slot = ct_inline_syscall_site_hash_slot(address);
  for (int probes = 0; probes < CT_INLINE_SYSCALL_SITE_HASH_SLOTS; probes++) {
    long held = __atomic_load_n(&ct_inline_syscall_site_hash[slot],
                                __ATOMIC_ACQUIRE);
    if (held == 0) return -1;
    if (__atomic_load_n(&ct_inline_syscall_sites[held - 1], __ATOMIC_ACQUIRE) ==
        address)
      return (int)(held - 1);
    slot = (slot + 1) & (CT_INLINE_SYSCALL_SITE_HASH_SLOTS - 1);
  }
  return -1;
}

/* Index entry `index` under `address`: once per entry (a republished entry
 * finds its own slot). */
static void ct_inline_syscall_site_hash_insert(long index,
                                               unsigned long address) {
  unsigned long slot = ct_inline_syscall_site_hash_slot(address);
  for (int probes = 0; probes < CT_INLINE_SYSCALL_SITE_HASH_SLOTS; probes++) {
    long expected = 0;
    if (__atomic_compare_exchange_n(&ct_inline_syscall_site_hash[slot],
                                    &expected, index + 1, 0, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE))
      return;
    if (expected == index + 1) return;
    slot = (slot + 1) & (CT_INLINE_SYSCALL_SITE_HASH_SLOTS - 1);
  }
}

void ct_linux_inline_syscall_reset(void) {
  ct_inline_syscall_site_count_value = 0;
  memset((void *)ct_inline_syscall_site_hash, 0,
         sizeof(ct_inline_syscall_site_hash));
  ct_inline_syscall_trap_count_value = 0;
  ct_inline_syscall_failure_count_value = 0;
  ct_inline_syscall_last_nr_value = -1;
  ct_inline_syscall_overflow_value = 0;
  ct_inline_syscall_last_address_value = 0;
  for (int i = 0; i < CT_RAW_SYSCALL_EVENT_CAP; ++i)
    __atomic_store_n(&ct_raw_syscall_events[i].state, CT_RAW_EVENT_FREE,
                     __ATOMIC_RELAXED);
  __atomic_store_n(&ct_raw_syscall_event_reserved, 0, __ATOMIC_RELEASE);
  __atomic_store_n(&ct_raw_capture_arena_used, 0, __ATOMIC_RELEASE);
  ct_raw_syscall_event_overflow_value = 0;
}

/* SITES THE SHIM ITSELF RUNS THROUGH (SEC-818). A site is never patched when
 * it lies in the shim's own image, or on the page of the restorer that the
 * shim's own signal handlers return through (every standard signal whose
 * handler is in the shim's image, read back from the kernel with a raw
 * rt_sigaction): with that restorer
 * patched, every return from the trap handler traps again, without end.
 * The image's bounds are the linker's own (`__ehdr_start`, `_end`, hidden,
 * so they bind to this image); no loader call is made. 1: refused; 0:
 * allowed; -1: the restorers could not be read, so no site is allowed. */
extern char __ehdr_start[] __attribute__((visibility("hidden")));
extern char _end[] __attribute__((visibility("hidden")));
struct ct_kernel_sigaction {
  void *handler;
  unsigned long flags;
  void *restorer;
  unsigned char mask[8];   /* the kernel's 64 signals, whatever the word */
};
_Static_assert(sizeof(struct ct_kernel_sigaction) == 3 * sizeof(void *) + 8,
               "the kernel writes this much");
#ifndef CT_SA_RESTORER
#define CT_SA_RESTORER 0x04000000UL
#endif
/* The restorers' pages, read once per scan (and once the trap handler is
 * installed; ct_linux_site_forbidden_refresh) rather than per site: those of
 * every standard signal whose handler is in the shim's own image (the trap
 * signal's, and the terminating-signal handlers'). Each page is stored as
 * soon as it is read, never cleared first, and the state last, so a reader
 * sees the old page or the new one, never 0. */
#define CT_FORBIDDEN_SIGNALS 32
static unsigned long ct_forbidden_restorer_page[CT_FORBIDDEN_SIGNALS];
static int ct_forbidden_restorers_read = 0;  /* 1 read, -1 unreadable */

void ct_linux_site_forbidden_refresh(void) {
  unsigned long lo = (unsigned long)__ehdr_start;
  unsigned long hi = (unsigned long)_end;
  int state = 1;
  /* Each page is stored as soon as it is read, never cleared first, so a
   * concurrent reader sees the old page or the new one, never 0; no array
   * on this (scan-path) stack. */
  for (int sig = 1; sig < CT_FORBIDDEN_SIGNALS; ++sig) {
    if (sig == SIGKILL || sig == SIGSTOP) continue;
    struct ct_kernel_sigaction ks;
    memset(&ks, 0, sizeof ks);
    if (ct_raw_syscall6(SYS_rt_sigaction, sig, 0, (long)&ks, 8, 0, 0) != 0) {
      state = -1;
      continue;
    }
    unsigned long handler = (unsigned long)ks.handler;
    unsigned long page =
        handler >= lo && handler < hi && (ks.flags & CT_SA_RESTORER) &&
                ks.restorer != NULL
            ? (unsigned long)ks.restorer & ~4095UL
            : 0;
    __atomic_store_n(&ct_forbidden_restorer_page[sig], page, __ATOMIC_RELAXED);
  }
  __atomic_store_n(&ct_forbidden_restorers_read, state, __ATOMIC_RELEASE);
}

int ct_linux_site_forbidden(unsigned long address) {
  unsigned long lo = (unsigned long)__ehdr_start;
  unsigned long hi = (unsigned long)_end;
  if (address >= lo && address < hi) return 1;
  int state = __atomic_load_n(&ct_forbidden_restorers_read, __ATOMIC_ACQUIRE);
  if (state == 0) {
    ct_linux_site_forbidden_refresh();
    state = __atomic_load_n(&ct_forbidden_restorers_read, __ATOMIC_ACQUIRE);
  }
  if (state < 0) return -1;
  for (int i = 1; i < CT_FORBIDDEN_SIGNALS; ++i) {
    unsigned long page =
        __atomic_load_n(&ct_forbidden_restorer_page[i], __ATOMIC_RELAXED);
    /* The restorer's page, and the next in case it straddles. */
    if (page != 0 && address >= page && address < page + 8192) return 1;
  }
  return 0;
}

/* A PATCHED SITE MUST BE IN THE REGISTRY. The trap handler takes an `int3`
 * only at a recorded address; any other trap is the program's (see
 * ct_linux_inline_syscall_sigtrap_handler). A site patched but missing from
 * the registry is therefore delivered to the program's trap disposition: the
 * default one kills the process with the trap signal, and a handler that
 * returns resumes past the `int3`, which on x86-64 is one byte into the
 * patched `syscall`, so the rest of it runs as other code (a wrong result, a
 * fault, or a loop). A second io-mon shim image in the process fills the
 * registry on its own: its per-site stub pool (`ct_inline_clone_stubs`, 95
 * `syscall`s for each of the CT_INLINE_SYSCALL_SITE_CAP sites) is code like
 * any other image's, and is scanned like it.
 *
 * So an entry is RESERVED before the `int3` is written
 * (ct_linux_inline_syscall_reserve_site: -1 when the registry is full). The
 * site is PUBLISHED into it before
 * the `int3` is written (ct_linux_inline_syscall_publish_site), so a thread
 * that runs the site the moment the `int3` lands finds it; an entry for bytes
 * that are still `0f 05` is harmless, since only an `int3` traps, so an
 * entry stays published even when its `int3` never became live. It is never
 * withdrawn: another thread can have found the entry and patched the site
 * through it, and an emptied entry would leave that thread's live `int3`
 * unrecorded. Scans are
 * not serialised: a `dlopen`, `mmap`, `mprotect` or `mremap` hook on one
 * thread can scan while another thread's does. The reservation is one
 * compare-and-swap on the entry count, so two scans never get the same entry
 * and the count never passes the capacity. A site no entry can be reserved
 * for stays unpatched, and the full registry is flagged: the capture reports
 * the gap as a loss. An entry reserved and not yet published holds address
 * 0, which matches no trap.
 *
 * An address the registry already records is patched again, into its own
 * entry, and that entry's tail is refreshed: the registry outlives the code
 * it describes, so after a `dlclose` and a `dlopen` at the same base, or a
 * JIT page rewritten in place, the recorded address holds a fresh `0f 05`
 * that must be trapped like any other. The entry already makes its trap the
 * handler's. Such a site needs no new entry, so it is patched even when the
 * registry is full.
 *
 * Readers take the count with acquire and each address with acquire; an
 * entry's tail is written before its address is stored with release, so an
 * entry whose address is visible is complete. */
long ct_linux_inline_syscall_reserve_site(void) {
  sig_atomic_t count =
      __atomic_load_n(&ct_inline_syscall_site_count_value, __ATOMIC_ACQUIRE);
  for (;;) {
    if (count >= CT_INLINE_SYSCALL_SITE_CAP) {
      ct_inline_syscall_overflow_value = 1;
      return -1;
    }
    if (__atomic_compare_exchange_n(&ct_inline_syscall_site_count_value,
                                    &count, count + 1, 0, __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE)) {
      /* Empty until published, whatever an earlier registry left there. */
      __atomic_store_n(&ct_inline_syscall_sites[count], 0UL, __ATOMIC_RELEASE);
      return (long)count;
    }
  }
}

/* The entry recording `address`, -1 when none does. */
long ct_linux_inline_syscall_site_entry(unsigned long address) {
  return (long)ct_inline_syscall_site_index(address);
}

/* Publish `address` into the reserved entry `index`. `limit` is the end of
 * the mapping the site is in: the tail is read only below it. The bytes after
 * the two patched ones are the original code's. */
void ct_linux_inline_syscall_publish_site(long index, unsigned long address,
                                          unsigned long limit) {
  if (index < 0 || index >= CT_INLINE_SYSCALL_SITE_CAP || address == 0)
    return;
  unsigned long tail_start = address + 2;
  unsigned char tail_len = 0;
  if (limit > tail_start) {
    unsigned long avail = limit - tail_start;
    tail_len = avail < CT_INLINE_SYSCALL_TAIL_BYTES
                   ? (unsigned char)avail : CT_INLINE_SYSCALL_TAIL_BYTES;
    memcpy(ct_inline_syscall_tails[index], (const void *)tail_start, tail_len);
  }
  ct_inline_syscall_tail_lens[index] = tail_len;
  __atomic_store_n(&ct_inline_syscall_sites[index], address, __ATOMIC_RELEASE);
  ct_inline_syscall_site_hash_insert(index, address);
}

/* Whether the site at registry `index` still has, in memory below `limit`, the
 * bytes that followed it when it was patched. A registry entry outlives the
 * code it describes (an unmapped image, a JIT page rewritten in place), and a
 * real one-byte `int3` followed by `05 ...` reads like a patched site; the
 * code after it is what tells them apart. Only bytes below `limit` are read,
 * so a stale address is never read past the mapping the scan is in. */
int ct_linux_inline_syscall_site_tail_matches(long index, unsigned long limit) {
  if (index < 0 || index >= (long)ct_inline_syscall_site_count_value) return 0;
  unsigned long site =
      __atomic_load_n(&ct_inline_syscall_sites[index], __ATOMIC_ACQUIRE);
  if (site == 0) return 0;   /* reserved, never published */
  unsigned long tail_start = site + 2;
  unsigned long n = ct_inline_syscall_tail_lens[index];
  if (limit <= tail_start) return 1;
  if (limit - tail_start < n) n = limit - tail_start;
  const unsigned char *now = (const unsigned char *)tail_start;
  for (unsigned long i = 0; i < n; i++) {
    unsigned char was = ct_inline_syscall_tails[index][i];
    if (now[i] == was) continue;
    /* A site patched after this one was recorded (the scan patches in address
     * order, and this tail was taken before it) turned its `0f` into `cc`:
     * that is this site's own code, not a rewrite. */
    if (was == 0x0f && now[i] == 0xcc &&
        ct_inline_syscall_site_index(tail_start + i) >= 0)
      continue;
    return 0;
  }
  return 1;
}

#if defined(__x86_64__) || defined(__arm__)
/* Whether this process has exactly one thread, from field 20 (num_threads) of
 * /proc/self/stat. The inline-syscall trap handler runs in signal context, so
 * it cannot use the Nim sampler the syscall(2) replacement uses (that one
 * allocates); this reads with raw system calls into a stack buffer. Field 20
 * sits within the first ~420 bytes whatever the command name, because comm is
 * at most 16 bytes and the 17 fields before it are numbers. Any failure answers
 * "not single-threaded", the safe side. See proc(5). */
static int ct_raw_process_is_single_threaded(void) {
  char buf[512];
  long fd = stackable_linux_raw_syscall6(SYS_openat, AT_FDCWD,
                                         (long)"/proc/self/stat",
                                         O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  long n = stackable_linux_raw_syscall6(SYS_read, fd, (long)buf,
                                        (long)sizeof(buf) - 1, 0, 0, 0);
  stackable_linux_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  if (n <= 0) return 0;
  buf[n] = '\0';
  /* comm may contain spaces and parentheses; the fields resume after the
   * last ')'. That is field 2, so field 20 is the 18th field after it. */
  char *p = strrchr(buf, ')');
  if (p == NULL) return 0;
  for (int field = 2; field < 20; ++field) {
    p = strchr(p + 1, ' ');
    if (p == NULL) return 0;
  }
  return p[1] == '1' && p[2] == ' ';
}

#if defined(__x86_64__)
/* A TRAPPED CLONE THAT NAMES A CHILD STACK, OR SHARES THE CALLER'S, RUNS
 * OUTSIDE THE HANDLER.
 *
 * Every other trapped call is replayed inside the SIGTRAP handler. Two kinds
 * of child cannot be created there:
 *
 *   - A `clone` / `clone3` that names a child stack: the kernel starts the
 *     child at the instruction after the system call, which would be inside
 *     the handler, on the stack the program passed, where none of the
 *     handler's frames are; the child crashed as soon as the handler
 *     returned.
 *   - A child that shares the caller's memory AND its stack: `vfork`, or a
 *     `clone` / `clone3` with CLONE_VM and no child stack (Go's
 *     syscall.forkExec issues clone(CLONE_VM | CLONE_VFORK) with stack 0
 *     from a raw `syscall` in its own text). Created inside the handler, the
 *     child runs on the very memory that holds the suspended parent's signal
 *     frame and handler frames. Whatever it does next writes over them: its
 *     own function calls when that frame is on the program stack, and its
 *     next trapped call's signal frame, which the kernel puts at the top of
 *     the same alternate stack, when the handler runs there (SA_ONSTACK; a
 *     CLONE_VFORK child keeps its parent's sigaltstack). When the child
 *     execs, the parent resumes through the overwritten frames and returns
 *     from the signal into the CHILD's saved context: a cgo Go program that
 *     started a subprocess carried on along the child's path and exited 0
 *     without finishing its work. (Without CLONE_VM the child has a private
 *     copy of the handler's stack, as a fork child does, and is replayed in
 *     place.)
 *
 * So the handler does not replay such a call. It does the bookkeeping that
 * precedes the call, then returns from the signal to a RESUME STUB that
 * belongs to the trapped site: `syscall; int3`. The kernel restores the
 * program's complete state on the way (every register, the FPU/SIMD state,
 * the signal mask), the stub's `syscall` issues the call with it, and both
 * the parent and the child (the child on its new stack, or on the caller's
 * stack with the parent suspended, with the program's registers, as
 * unmonitored) stop at the stub's `int3`. No handler frame is live while
 * the child runs: a suspended vfork parent waits in the kernel, not in the
 * handler, so the child's traps may use the stack and the alternate stack
 * the parent will use again. That second trap
 * (ct_inline_clone_stub_trap) finishes the call: the parent records it and,
 * for a CLONE_VM process, writes the child's tree-ledger entry; a fork-like
 * child reclaims the shim state it inherited; a child that shares the
 * parent's memory touches nothing. Each then resumes after the trapped
 * site's `syscall` instruction.
 *
 * The stub must be the SITE'S own, and must say what the call was: at the
 * second trap nothing in the registers names the site (the call's result
 * replaced the number in rax, and `syscall` overwrote rcx and r11), the
 * child cannot be given a pointer to per-call memory (a CLONE_VM child
 * shares memory the parent reuses at once), and a clone3's flags live in
 * program memory that a child sharing it may already have changed. Only the
 * address the stub trapped at survives. So there is one stub per site, call
 * (clone, clone3, vfork) and class of child (below), at index
 * CT_INLINE_CLONE_STUBS_PER_SITE * site + CT_INLINE_CLONE_CLASSES * kind +
 * class, CT_INLINE_CLONE_STUB_SIZE bytes each, and after them the site's
 * sigaltstack stub, at slot CT_INLINE_SIGALTSTACK_STUB_SLOT. The table is
 * part of the shim's own text, which the inline scanner never patches (the
 * image that contains this file's trap handler: OwnImage /
 * isOwnImageMapping).
 *
 * The child's stop at the stub's `int3` runs this file's SIGTRAP handler in
 * the child, so the child must still have that handler when it gets there.
 * A clone3 with CLONE_CLEAR_SIGHAND would reset it to the default first,
 * and the child would be killed by SIGTRAP at the stub; such a call is
 * issued without the flag, and the child applies it at its trap (see "A
 * CLONE3 WITH CLONE_CLEAR_SIGHAND" below). */
/* The classes of call that a trapped site issues from a resume stub besides
 * the clones and sigaltstack (see "A TRAPPED CALL WHOSE EFFECT LIVES IN THE
 * INTERRUPTED CONTEXT RUNS OUTSIDE THE HANDLER" below). Each is a system
 * call number, a kind, and a parameter the stub's trap needs and cannot
 * read back from the registers:
 *   CT_CTX_PLAIN  the call, with nothing to finish but its record;
 *   CT_CTX_MASK   rt_sigprocmask under the trap-signal virtualisation; the
 *                 parameter is 2 * the virtual trap bit before the call +
 *                 the bit after it;
 *   CT_CTX_WAIT   a mask-taking wait under the virtualisation; the
 *                 parameter is the virtual trap bit to restore after it;
 *   CT_CTX_TWAIT  an rt_sigtimedwait whose set holds the trap signal, under
 *                 the virtualisation (linux_trap_signal.c, "Waits on the
 *                 trap signal"); no parameter.
 * Numbers newer than some C libraries' headers are spelt out (x86-64,
 * arch/x86/entry/syscalls/syscall_64.tbl). */
#ifndef SYS_io_pgetevents
#define SYS_io_pgetevents 333
#endif
#ifndef SYS_io_uring_enter
#define SYS_io_uring_enter 426
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441
#endif
#ifndef SYS_futex_waitv
#define SYS_futex_waitv 449
#endif
#define CT_CTX_PLAIN 0
#define CT_CTX_MASK 1
#define CT_CTX_WAIT 2
#define CT_CTX_TWAIT 3
#define CT_INLINE_CTX_CALLS(X)                                                \
  /* The signal mask, and an inline signal return's frame. */                 \
  X(SYS_rt_sigprocmask, CT_CTX_PLAIN, 0)                                      \
  X(SYS_rt_sigprocmask, CT_CTX_MASK, 0) X(SYS_rt_sigprocmask, CT_CTX_MASK, 1) \
  X(SYS_rt_sigprocmask, CT_CTX_MASK, 2) X(SYS_rt_sigprocmask, CT_CTX_MASK, 3) \
  /* Waits that take a temporary mask. */                                     \
  X(SYS_rt_sigsuspend, CT_CTX_PLAIN, 0)                                       \
  X(SYS_rt_sigsuspend, CT_CTX_WAIT, 0) X(SYS_rt_sigsuspend, CT_CTX_WAIT, 1)   \
  X(SYS_ppoll, CT_CTX_PLAIN, 0)                                               \
  X(SYS_ppoll, CT_CTX_WAIT, 0) X(SYS_ppoll, CT_CTX_WAIT, 1)                   \
  X(SYS_pselect6, CT_CTX_PLAIN, 0)                                            \
  X(SYS_pselect6, CT_CTX_WAIT, 0) X(SYS_pselect6, CT_CTX_WAIT, 1)             \
  X(SYS_epoll_pwait, CT_CTX_PLAIN, 0)                                         \
  X(SYS_epoll_pwait, CT_CTX_WAIT, 0) X(SYS_epoll_pwait, CT_CTX_WAIT, 1)       \
  X(SYS_epoll_pwait2, CT_CTX_PLAIN, 0)                                        \
  X(SYS_epoll_pwait2, CT_CTX_WAIT, 0) X(SYS_epoll_pwait2, CT_CTX_WAIT, 1)     \
  /* A signal the caller sends to itself, and waiting for one. */             \
  X(SYS_rt_sigtimedwait, CT_CTX_PLAIN, 0)                                     \
  X(SYS_rt_sigtimedwait, CT_CTX_TWAIT, 0)                                     \
  X(SYS_kill, CT_CTX_PLAIN, 0) X(SYS_tkill, CT_CTX_PLAIN, 0)                  \
  X(SYS_tgkill, CT_CTX_PLAIN, 0) X(SYS_rt_sigqueueinfo, CT_CTX_PLAIN, 0)      \
  X(SYS_rt_tgsigqueueinfo, CT_CTX_PLAIN, 0)                                   \
  /* Blocking calls a signal can interrupt (EINTR or a restart). */           \
  X(SYS_read, CT_CTX_PLAIN, 0) X(SYS_readv, CT_CTX_PLAIN, 0)                  \
  X(SYS_pread64, CT_CTX_PLAIN, 0) X(SYS_preadv, CT_CTX_PLAIN, 0)              \
  X(SYS_preadv2, CT_CTX_PLAIN, 0) X(SYS_write, CT_CTX_PLAIN, 0)               \
  X(SYS_writev, CT_CTX_PLAIN, 0) X(SYS_pwrite64, CT_CTX_PLAIN, 0)            \
  X(SYS_pwritev, CT_CTX_PLAIN, 0) X(SYS_pwritev2, CT_CTX_PLAIN, 0)            \
  X(SYS_open, CT_CTX_PLAIN, 0) X(SYS_openat, CT_CTX_PLAIN, 0)                 \
  X(SYS_openat2, CT_CTX_PLAIN, 0) X(SYS_creat, CT_CTX_PLAIN, 0)               \
  X(SYS_ioctl, CT_CTX_PLAIN, 0) X(SYS_fcntl, CT_CTX_PLAIN, 0)                 \
  X(SYS_flock, CT_CTX_PLAIN, 0) X(SYS_futex, CT_CTX_PLAIN, 0)                 \
  X(SYS_futex_waitv, CT_CTX_PLAIN, 0) X(SYS_poll, CT_CTX_PLAIN, 0)            \
  X(SYS_select, CT_CTX_PLAIN, 0) X(SYS_epoll_wait, CT_CTX_PLAIN, 0)           \
  X(SYS_pause, CT_CTX_PLAIN, 0) X(SYS_nanosleep, CT_CTX_PLAIN, 0)             \
  X(SYS_clock_nanosleep, CT_CTX_PLAIN, 0) X(SYS_wait4, CT_CTX_PLAIN, 0)       \
  X(SYS_waitid, CT_CTX_PLAIN, 0) X(SYS_connect, CT_CTX_PLAIN, 0)              \
  X(SYS_accept, CT_CTX_PLAIN, 0) X(SYS_accept4, CT_CTX_PLAIN, 0)              \
  X(SYS_sendto, CT_CTX_PLAIN, 0) X(SYS_recvfrom, CT_CTX_PLAIN, 0)             \
  X(SYS_sendmsg, CT_CTX_PLAIN, 0) X(SYS_recvmsg, CT_CTX_PLAIN, 0)             \
  X(SYS_sendmmsg, CT_CTX_PLAIN, 0) X(SYS_recvmmsg, CT_CTX_PLAIN, 0)           \
  X(SYS_sendfile, CT_CTX_PLAIN, 0) X(SYS_splice, CT_CTX_PLAIN, 0)             \
  X(SYS_tee, CT_CTX_PLAIN, 0) X(SYS_vmsplice, CT_CTX_PLAIN, 0)                \
  X(SYS_copy_file_range, CT_CTX_PLAIN, 0) X(SYS_msgsnd, CT_CTX_PLAIN, 0)      \
  X(SYS_msgrcv, CT_CTX_PLAIN, 0) X(SYS_semop, CT_CTX_PLAIN, 0)                \
  X(SYS_semtimedop, CT_CTX_PLAIN, 0) X(SYS_mq_timedsend, CT_CTX_PLAIN, 0)     \
  X(SYS_mq_timedreceive, CT_CTX_PLAIN, 0) X(SYS_io_getevents, CT_CTX_PLAIN, 0)\
  X(SYS_io_pgetevents, CT_CTX_PLAIN, 0) X(SYS_io_uring_enter, CT_CTX_PLAIN, 0)\
  X(SYS_getrandom, CT_CTX_PLAIN, 0)
struct ct_inline_ctx_call {
  long nr;
  int kind;
  int param;
};
#define CT_INLINE_CTX_ENTRY(nr, kind, param) {nr, kind, param},
static const struct ct_inline_ctx_call ct_inline_ctx_calls[] = {
    CT_INLINE_CTX_CALLS(CT_INLINE_CTX_ENTRY)};
#define CT_INLINE_CTX_COUNT_ONE(nr, kind, param) +1
#define CT_INLINE_CTX_CLASS_COUNT (0 CT_INLINE_CTX_CALLS(CT_INLINE_CTX_COUNT_ONE))
_Static_assert(sizeof(ct_inline_ctx_calls) / sizeof(ct_inline_ctx_calls[0]) ==
                   CT_INLINE_CTX_CLASS_COUNT,
               "one stub class per CT_INLINE_CTX_CALLS entry");

/* `syscall; int3; int3`: the second int3 is never executed. It keeps the
 * address a stub's trap reports (just past its first int3) off every stub's
 * entry. Without it that address would be the next stub's first byte, where
 * the handler returns a program to issue a call: an asynchronous SIGTRAP
 * (another thread's, or a process-directed one) delivered there, before the
 * stub's `syscall` ran, would be taken for the previous stub's trap, which
 * would record a call that never ran and skip the one that should. */
#define CT_INLINE_CLONE_STUB_SIZE 4
#define CT_INLINE_CLONE_STUB_TRAP_OFFSET 3 /* after `syscall` (2) + `int3` */
#define CT_INLINE_CLONE_KIND_CLONE 0
#define CT_INLINE_CLONE_KIND_CLONE3 1
#define CT_INLINE_CLONE_KIND_VFORK 2 /* always CT_INLINE_CLONE_VM_SHARED */
/* A clone3 with CLONE_CLEAR_SIGHAND, issued without the flag from a copy of
 * its argument block (see "A CLONE3 WITH CLONE_CLEAR_SIGHAND"). */
#define CT_INLINE_CLONE_KIND_CLONE3_CLEAR 3
#define CT_INLINE_CLONE_KINDS 4
/* The class of child, decided from the flags before the call runs. A
 * vfork child and a thread (or a vfork child on its own TLS block) are kept
 * apart, although the stub treats them alike, because the parent's record of the call differs (see "THE CLASS OF
 * CHILD"): at the second trap only the stub's index survives to say which. */
#define CT_INLINE_CLONE_FORK 0       /* no CLONE_VM: a private copy */
#define CT_INLINE_CLONE_VM_PROCESS 1 /* ct_clone_flags_make_vm_process */
#define CT_INLINE_CLONE_VM_SHARED 2  /* a CLONE_VM | CLONE_VFORK child */
/* A CLONE_THREAD child, or a CLONE_VFORK child with CLONE_SETTLS. */
#define CT_INLINE_CLONE_VM_FOREIGN_TLS 3
#define CT_INLINE_CLONE_CLASSES 4
/* After the clone stubs, each site has one stub for `sigaltstack` (see "A
 * TRAPPED sigaltstack RUNS OUTSIDE THE HANDLER" below), then one per class
 * of call in CT_INLINE_CTX_CALLS (see "A TRAPPED CALL WHOSE EFFECT LIVES IN
 * THE INTERRUPTED CONTEXT RUNS OUTSIDE THE HANDLER"). */
#define CT_INLINE_SIGALTSTACK_STUB_SLOT \
  (CT_INLINE_CLONE_KINDS * CT_INLINE_CLONE_CLASSES)
#define CT_INLINE_CTX_FIRST_SLOT (CT_INLINE_SIGALTSTACK_STUB_SLOT + 1)
#define CT_INLINE_CLONE_STUBS_PER_SITE \
  (CT_INLINE_CTX_FIRST_SLOT + CT_INLINE_CTX_CLASS_COUNT)
#define CT_INLINE_CLONE_STUB_COUNT \
  (CT_INLINE_CLONE_STUBS_PER_SITE * CT_INLINE_SYSCALL_SITE_CAP)
#define CT_STR2(x) #x
#define CT_STR(x) CT_STR2(x)
extern const unsigned char ct_inline_clone_stubs[]
    __attribute__((visibility("hidden")));
__asm__(
  ".pushsection .text.ct_inline_clone_stubs, \"ax\", @progbits\n"
  ".p2align 4\n"
  ".globl ct_inline_clone_stubs\n"
  ".hidden ct_inline_clone_stubs\n"
  ".type ct_inline_clone_stubs, @function\n"
  "ct_inline_clone_stubs:\n"
  ".rept 95 * " CT_STR(CT_INLINE_SYSCALL_SITE_CAP) "\n"
  "  syscall\n"
  "  int3\n"
  "  int3\n"
  ".endr\n"
  ".size ct_inline_clone_stubs, .-ct_inline_clone_stubs\n"
  /* An inline rt_sigreturn's `syscall` (see the SYS_rt_sigreturn case of
   * ct_linux_inline_syscall_sigtrap_handler). It
   * never returns, so it needs no per-site stub; the int3 is never reached. */
  ".globl ct_inline_sigreturn_stub\n"
  ".hidden ct_inline_sigreturn_stub\n"
  "ct_inline_sigreturn_stub:\n"
  "  syscall\n"
  "  int3\n"
  ".popsection\n");
extern const unsigned char ct_inline_sigreturn_stub[]
    __attribute__((visibility("hidden")));
_Static_assert(CT_INLINE_CLONE_STUBS_PER_SITE == 95,
               "the .rept count above spells CT_INLINE_CLONE_STUBS_PER_SITE");

/* Per site and kind, the tid of the thread that last sent a fork-like clone
 * through it if that thread was its process's only one, else 0. The child
 * reads it from its copy of the parent's memory, taken when the call ran: it
 * equals the child's getppid() only when the parent was single-threaded (its
 * only thread's tid is its pid), so any other value (a sibling's write, a
 * CLONE_PARENT child) takes the conservative multi-threaded path. */
static volatile long
    ct_inline_clone_single_tid[CT_INLINE_CLONE_KINDS * CT_INLINE_SYSCALL_SITE_CAP];

/* Whether this trapped call creates a child that cannot be created inside
 * the handler (see above): a clone that names a child stack, or a child that
 * shares the caller's memory and stack (vfork, or CLONE_VM without a child
 * stack), or a clone3 with CLONE_CLEAR_SIGHAND. Sets its kind and class of
 * child. A clone3's are read from snap, the copy of its block the kernel
 * will be given (see "A CLONE3 IS ISSUED FROM THE COPY THE SHIM
 * CLASSIFIED"); a clone3 whose block the kernel refuses (too small, too
 * large, unreadable, or with non-zero bytes past what it knows) makes no
 * child and is replayed in place. */
static int ct_inline_clone_runs_outside_handler(
    long nr, const long *args, const struct ct_clone3_snapshot *snap,
    int *kind, int *child_class) {
  unsigned long long flags = 0;
  int named = 0;
  int known = 0;
#ifdef SYS_vfork
  if (nr == SYS_vfork) {
    /* vfork(2) is clone(CLONE_VM | CLONE_VFORK | SIGCHLD) with no stack. */
    *kind = CT_INLINE_CLONE_KIND_VFORK;
    *child_class = CT_INLINE_CLONE_VM_SHARED;
    return 1;
  }
#endif
#ifdef SYS_clone
  if (nr == SYS_clone) {
    *kind = CT_INLINE_CLONE_KIND_CLONE;
    flags = (unsigned long)args[0];
    named = args[1] != 0;
    known = 1;
  }
#endif
#ifdef SYS_clone3
  if (nr == SYS_clone3 && snap->state == CT_CLONE3_SNAP_COPY) {
    flags = ct_clone3_snapshot_flags(snap);
    *kind = CT_INLINE_CLONE_KIND_CLONE3;
    named = ct_clone3_snapshot_stack(snap) != 0;
    known = 1;
  }
#endif
  (void)snap;
  /* A child with neither its own stack nor CLONE_VM gets a private copy of
   * the handler's frames and is replayed in place, unless it is a clone3
   * with CLONE_CLEAR_SIGHAND: replayed in place, the kernel would reset
   * this file's SIGTRAP handler in the child, which would then be killed at
   * the next patched site it reaches. It goes through the stub like a
   * fork-like child with a stack, and starts there on a private copy of the
   * program's own stack, as it would unmonitored (see "A CLONE3 WITH
   * CLONE_CLEAR_SIGHAND"). */
  if (!known || (!named && (flags & CLONE_VM) == 0 &&
                 (*kind != CT_INLINE_CLONE_KIND_CLONE3 ||
                  (flags & CLONE_CLEAR_SIGHAND) == 0)))
    return 0;
  switch (ct_raw_child_class_of_flags(flags)) {
  case CT_RAW_CHILD_FORK: *child_class = CT_INLINE_CLONE_FORK; break;
  case CT_RAW_CHILD_VM_PROCESS: *child_class = CT_INLINE_CLONE_VM_PROCESS; break;
  case CT_RAW_CHILD_FOREIGN_TLS:
    *child_class = CT_INLINE_CLONE_VM_FOREIGN_TLS;
    break;
  default: *child_class = CT_INLINE_CLONE_VM_SHARED; break;
  }
  return 1;
}

/* A CLONE3 WITH CLONE_CLEAR_SIGHAND.
 *
 * CLONE_CLEAR_SIGHAND (clone(2), Linux 5.5) resets every signal handler of
 * the child that is not SIG_IGN to SIG_DFL, with empty flags and mask,
 * before the child runs (kernel/signal.c, flush_signal_handlers(child, 0)).
 * glibc's posix_spawn issues clone3 with CLONE_CLEAR_SIGHAND | CLONE_VM |
 * CLONE_VFORK and a child stack, so a program that carries its own copy of
 * that code reaches this path. Given to the kernel as it is, the flag
 * resets this file's SIGTRAP handler too, and the child is killed by
 * SIGTRAP at its stub's `int3`; were it sent past the stub instead, it
 * would be killed at the next patched site it reaches (posix_spawn's child
 * issues several before its exec). That holds for a child replayed in the
 * handler too, so a fork-shaped call (no child stack, no CLONE_VM) with
 * the flag is sent through the stub as well
 * (ct_inline_clone_runs_outside_handler).
 *
 * So the kernel gets the call without the flag, and the child applies it
 * itself at its stub trap, through the trap-signal virtualisation
 * (ct_trapsig_clear_sighand, linux_trap_signal.c): every real handler goes
 * as the kernel would reset it, except the trap signal's, whose program
 * view (its virtual disposition) is reset in its place. The child then
 * sees what the kernel would have given it, and every patched site keeps
 * working in it. The parent's handlers are untouched, as with the flag.
 *
 * The flags live in the program's argument block, which the shim must not
 * write (a child sharing the memory, or another thread, may read it), and
 * every clone3 sent through a stub is issued from a copy of the block in a
 * slot of ct_clone3_copies anyway (see "A CLONE3 IS ISSUED FROM THE COPY
 * THE SHIM CLASSIFIED" and the next comment), so the flag is cleared in
 * that copy, and the call goes through its own stub class
 * (CT_INLINE_CLONE_KIND_CLONE3_CLEAR), which tells the child to apply it.
 * The call is made exactly as the kernel would make it with the flag in
 * every other respect, so the flag is removed only where the kernel would
 * accept it (ct_clone3_snapshot_clears_sighand: Linux 5.5 or later, without
 * CLONE_SIGHAND, which the kernel refuses with it, EINVAL); otherwise the
 * kernel refuses the call and it makes no child. */

/* A TRAPPED CLONE3 SENT THROUGH A STUB IS ISSUED FROM A SLOT'S COPY.
 *
 * The handler takes the block's copy (ct_clone3_snapshot_take) before it
 * decides anything about the call, and puts it in a slot of
 * ct_clone3_copies (it must outlive the handler, which has returned when the
 * stub's `syscall` runs). The copy's address goes in the argument register
 * (rdi) and its size in rsi. Both sides return from the call with that
 * address in rdi, so each one's stub trap finds the slot from it and puts
 * back the program's pointer and size before resuming, as an unmonitored
 * `syscall` leaves them. Who frees the slot is "THE TABLE OF CLONE3
 * COPIES": the creator at its trap; a fork-like child in its own copy; and
 * a child that runs beside its creator (a CLONE_VM process or a thread)
 * reads the slot at its own trap, so it holds a reference of its own and
 * frees it there. A child that shares the creator's memory otherwise
 * touches nothing at its trap; the slot is the shim's own table, written
 * only with atomic operations. A slot the handler cannot claim (a failed
 * mmap) fails the call with ENOMEM, replayed in place without issuing it. */
/* Linux_trap_signal.c: give the calling task what CLONE_CLEAR_SIGHAND would
 * have given it. */
extern void ct_trapsig_clear_sighand(void)
    __attribute__((visibility("hidden")));

/* Whether `pc` is the first instruction (the `syscall`) of a CT_CTX_TWAIT
 * stub of a patched site: an rt_sigtimedwait on the trap signal the handler
 * sent there and whose call has not run (linux_trap_signal.c,
 * ct_ts_complete_unissued_wait). The handler returns a program to that
 * address, and a signal delivered before the `syscall` runs reports it as
 * the interrupted instruction pointer. */
static int ct_inline_ctx_class(long nr, int kind, int param);
__attribute__((visibility("hidden"))) int
ct_inline_ctx_unissued_trap_wait(unsigned long pc) {
  unsigned long base = (unsigned long)ct_inline_clone_stubs;
  if (pc < base) return 0;
  unsigned long offset = pc - base;
  if (offset % CT_INLINE_CLONE_STUB_SIZE != 0) return 0;
  unsigned long index = offset / CT_INLINE_CLONE_STUB_SIZE;
  if (index >= (unsigned long)CT_INLINE_CLONE_STUB_COUNT) return 0;
  if (index / CT_INLINE_CLONE_STUBS_PER_SITE >=
      (unsigned long)ct_inline_syscall_site_count_value)
    return 0;
  int cls = ct_inline_ctx_class(SYS_rt_sigtimedwait, CT_CTX_TWAIT, 0);
  return cls >= 0 && index % CT_INLINE_CLONE_STUBS_PER_SITE ==
                         (unsigned long)(CT_INLINE_CTX_FIRST_SLOT + cls);
}

/* The stub index a trap at `trap_rip` came from, or -1. */
static long ct_inline_clone_stub_index(unsigned long trap_rip) {
  unsigned long base = (unsigned long)ct_inline_clone_stubs;
  if (trap_rip < base + CT_INLINE_CLONE_STUB_TRAP_OFFSET) return -1;
  unsigned long offset = trap_rip - CT_INLINE_CLONE_STUB_TRAP_OFFSET - base;
  if (offset % CT_INLINE_CLONE_STUB_SIZE != 0) return -1;
  unsigned long index = offset / CT_INLINE_CLONE_STUB_SIZE;
  if (index >= (unsigned long)CT_INLINE_CLONE_STUB_COUNT) return -1;
  return (long)index;
}

/* A TRAPPED sigaltstack RUNS OUTSIDE THE HANDLER.
 *
 * The alternate signal stack is per-thread kernel state that a signal
 * handler cannot change for the code it interrupted:
 *
 *   - rt_sigreturn restores the stack saved in the signal frame (uc_stack,
 *     the kernel's restore_altstack()), so a sigaltstack replayed inside
 *     this handler is undone on the way out (measured on Linux 6.18 on
 *     every thread but the main one);
 *   - this handler runs ON the alternate stack when the thread has one
 *     (SA_ONSTACK), where the kernel refuses to change or disable it
 *     (EPERM), and a query made there reports SS_ONSTACK for a program that
 *     was not on it.
 *
 * Go's runtime installs each thread's signal stack (minitSignalStack) and
 * disables it when a locked thread exits (unminitSignals), both with a raw
 * `sigaltstack` from its own text. In-handler replay left every thread of a
 * cgo Go program without a signal stack, and the first signal Go received
 * there (a SIGCHLD from a subprocess, a preemption SIGURG, a SIGSEGV it
 * turns into a panic) killed the process with "signal N received on thread
 * with no signal stack" / "fatal error: non-Go code disabled sigaltstack";
 * the disable failed with EPERM, on which Go's runtime crashes on purpose.
 *
 * So a trapped sigaltstack, a query included, is issued from the site's
 * sigaltstack stub as a clone is (above): the kernel restores the program's
 * own stack pointer and registers, the stub's `syscall` runs with exactly the
 * semantics it has without the shim, and the stub's `int3` (whose signal
 * frame now saves the new state, so its rt_sigreturn keeps it) records the
 * call and resumes after the site's `syscall`. */
static void ct_inline_sigaltstack_stub_trap(
    const struct stackable_linux_syscall_regs *stub_regs, long site,
    void *ucontext) {
  long result = stub_regs->nr;
  long args[6];
  memcpy(args, stub_regs->args, sizeof(args));
  unsigned long site_address = ct_inline_syscall_sites[site];
  ct_record_raw_syscall_event(SYS_sigaltstack, args, result,
                              CT_RAW_SYSCALL_SOURCE_INLINE, site_address);
  __atomic_sub_fetch(ct_inline_in_flight_here(), 1, __ATOMIC_RELEASE);
  if (stackable_linux_write_syscall_result_to_ucontext(
          ucontext, result, site_address + 2) == 0) {
    ct_inline_syscall_trap_count_value++;
  } else {
    ct_inline_syscall_failure_count_value++;
  }
}

/* A TRAPPED CALL WHOSE EFFECT LIVES IN THE INTERRUPTED CONTEXT RUNS OUTSIDE
 * THE HANDLER.
 *
 * A call replayed inside this handler runs in the handler's context, not
 * the program's, and some calls cannot be replayed there without the
 * program seeing the difference:
 *
 *   - A signal the call raises, or one that arrives while it waits, is
 *     delivered nested in this handler: the program's handler is given the
 *     shim handler's registers and FPU/SIMD state in its ucontext, and any
 *     change it makes to that context lands in the shim's frame. A program
 *     that sends itself a signal and checks the frame its handler gets (the
 *     codetracer native recorder's signal-FP probe: XMM0 seeded before an
 *     inline rt_sigqueueinfo) saw the wrong frame.
 *   - The signal mask in force after the call is the one this handler's
 *     rt_sigreturn restores from the interrupted context, so a change made
 *     here is undone (ct_ts_sigprocmask_in_context works around that for
 *     rt_sigprocmask, at the cost of the point above).
 *   - An inline rt_sigreturn (a program's own restorer, such as the probe's
 *     `mov $15,%eax; syscall`) reads its frame at the stack pointer; inside
 *     the handler that is the handler's stack.
 *
 * So these calls are issued from a resume stub of the site, as a clone that
 * names a child stack is (above): the handler does the pre-call bookkeeping
 * and returns from the signal to the stub; the kernel restores the
 * program's whole state on the way, the stub's `syscall` runs with it, any
 * signal it raises or that interrupts it is delivered in the program's own
 * context (registers, FPU/SIMD state, mask and stack; only the instruction
 * pointer is the stub's), and the stub's int3 records the result and
 * resumes after the site's `syscall`. A handler of the program that the
 * signal runs may make trapped calls of its own: the trap signal is never
 * blocked (SA_NODEFER, and the virtualisation keeps it out of every mask).
 *
 * The calls (CT_INLINE_CTX_CALLS): rt_sigprocmask; rt_sigsuspend,
 * rt_sigtimedwait and the mask-taking waits; a signal the caller sends to
 * itself (kill aimed at its own process or process group, tkill / tgkill /
 * rt_tgsigqueueinfo aimed at the calling thread, rt_sigqueueinfo aimed at
 * its own process); and the blocking calls a signal can interrupt (fcntl
 * only for its waiting lock commands, futex only for its waiting
 * operations). rt_sigreturn goes to a `syscall` of its own and never comes
 * back. Every other call is replayed in the handler as before; a signal
 * that happens to arrive during one of those still sees the handler's
 * context (the accepted cost of keeping them at one trap).
 *
 * The stub's trap must know the call, which nothing in the registers says
 * any more (rax holds the result), and what the virtualisation must finish:
 * the stub's address says it, one stub per site and class
 * (CT_INLINE_CTX_CALLS). The arguments survive `syscall`.
 *
 * In flight: a call that may wait and hands the program nothing a death
 * could lose (a read-only call, ct_inline_call_is_read_only, or a signal
 * call) does not count as in flight between the two traps, so a program
 * that leaves the stub with longjmp from a signal handler leaks no count;
 * it counts again and re-arms at the stub's trap, before its record. Any
 * other call stays in flight and armed until its record, as the in-handler
 * replay keeps it, so a death in between is reported as a loss; a longjmp
 * out of it leaves the loss armed (a spurious loss, never a missing one). */

/* Calls whose record never carries a dependency: they change or wait on
 * signal state only. */
static int ct_inline_ctx_is_signal_call(long nr) {
  switch (nr) {
  case SYS_rt_sigprocmask:
  case SYS_rt_sigsuspend:
  case SYS_rt_sigtimedwait:
  case SYS_kill:
  case SYS_tkill:
  case SYS_tgkill:
  case SYS_rt_sigqueueinfo:
  case SYS_rt_tgsigqueueinfo:
    return 1;
  default:
    return 0;
  }
}

static int ct_inline_ctx_holds_in_flight(long nr) {
  return !ct_inline_call_is_read_only(nr) && !ct_inline_ctx_is_signal_call(nr);
}

static int ct_inline_ctx_class(long nr, int kind, int param) {
  for (int i = 0; i < CT_INLINE_CTX_CLASS_COUNT; ++i)
    if (ct_inline_ctx_calls[i].nr == nr && ct_inline_ctx_calls[i].kind == kind &&
        ct_inline_ctx_calls[i].param == param)
      return i;
  return -1;
}

/* Whether a signal-sending call may be delivered to the calling thread:
 * aimed at it, or at its process (a process-directed signal may be
 * delivered to any of its threads), or at a process group it is in. kill
 * with -1 skips the caller (kernel/signal.c, kill_something_info). */
static int ct_inline_signal_targets_caller(long nr, const long *a) {
  switch (nr) {
  case SYS_kill:
    if (a[0] == 0) return 1;
    if (a[0] > 0) return a[0] == ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    return a[0] < -1 &&
           -a[0] == ct_raw_syscall6(SYS_getpgid, 0, 0, 0, 0, 0, 0);
  case SYS_rt_sigqueueinfo:
    return a[0] == ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  case SYS_tkill:
    return a[0] == ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  case SYS_tgkill:
  case SYS_rt_tgsigqueueinfo:
    return a[1] == ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
  default:
    return 0;
  }
}

/* Whether a call in the blocking list can block with these arguments. */
static int ct_inline_ctx_can_block(long nr, const long *a) {
  if (nr == SYS_fcntl) {
    /* F_SETLKW (7) and F_OFD_SETLKW (38) wait for a lock; nothing else
     * fcntl does waits. */
    return a[1] == 7 || a[1] == 38;
  }
  if (nr == SYS_futex) {
    /* futex(2): the operations that wait. FUTEX_PRIVATE_FLAG (128) and
     * FUTEX_CLOCK_REALTIME (256) do not change the operation. */
    long op = a[1] & ~(long)(128 | 256);
    return op == 0 /* WAIT */ || op == 6 /* LOCK_PI */ ||
           op == 9 /* WAIT_BITSET */ || op == 11 /* WAIT_REQUEUE_PI */ ||
           op == 13 /* LOCK_PI2 */;
  }
  /* A wait with WNOHANG returns at once. Replayed in the handler, it is given
   * the shim's own status buffer when the program passed none
   * (ct_reap_substitute), so a poll that reaped nothing is not reported as a
   * reap whose end is unknown. */
  if (nr == SYS_wait4) return (a[2] & WNOHANG) == 0;
  if (nr == SYS_waitid) return (a[3] & WNOHANG) == 0;
  return 1;
}

/* The argument registers, in the order of a system call's arguments
 * (x86-64: rdi, rsi, rdx, r10, r8, r9). */
static const int ct_inline_arg_regs[6] = {REG_RDI, REG_RSI, REG_RDX,
                                          REG_R10, REG_R8,  REG_R9};

/* Which argument the virtualisation may replace with a slot's copy of a
 * mask (see ct_trapsig_stub_slot_release): rt_sigprocmask's set; a wait's
 * temporary mask (pselect6: its { mask, size } pair). */
static int ct_inline_ctx_mask_arg(long nr) {
  switch (nr) {
  case SYS_rt_sigprocmask: return 1;
  case SYS_rt_sigsuspend: return 0;
  case SYS_ppoll: return 3;
  case SYS_pselect6: return 5;
  default: return 4;  /* epoll_pwait, epoll_pwait2 */
  }
}

/* The stub class a trapped call goes through, or -1 to replay it in the
 * handler. May begin the virtualisation's part of the call, and set
 * *override to a value that replaces argument *override_arg for the stub
 * (a slot's copy of a mask without the trap signal), else to 0. */
static int ct_inline_ctx_route(long nr, const long *args, long *override,
                               int *override_arg) {
  *override = 0;
  *override_arg = 0;
  if (nr == SYS_rt_sigprocmask) {
    if (!ct_trapsig_active() || args[3] != 8) {
      /* Without the virtualisation nothing strips the trap signal from the
       * set, and a mask that blocks it would make the stub's own int3
       * fatal: such a call is replayed in the handler, whose rt_sigreturn
       * restores the interrupted mask. */
      if (ct_trapsig_set_would_block_trap(args[0], args[1])) return -1;
      return ct_inline_ctx_class(nr, CT_CTX_PLAIN, 0);
    }
    int old_v = 0, new_v = 0;
    if (!ct_trapsig_stub_mask_begin(args, &old_v, &new_v, override))
      return -1;
    if (*override != 0) *override_arg = 1;
    return ct_inline_ctx_class(nr, CT_CTX_MASK, 2 * old_v + new_v);
  }
  if (nr == SYS_rt_sigsuspend || nr == SYS_ppoll || nr == SYS_pselect6 ||
      nr == SYS_epoll_pwait || nr == SYS_epoll_pwait2) {
    int saved = 0;
    int how = ct_trapsig_stub_wait_begin(nr, args, &saved, override,
                                         override_arg);
    if (how == 0) return -1;
    return how == 2 ? ct_inline_ctx_class(nr, CT_CTX_PLAIN, 0)
                    : ct_inline_ctx_class(nr, CT_CTX_WAIT, saved);
  }
  if (nr == SYS_rt_sigtimedwait) {
    /* A set that holds the trap signal is the virtualisation's
     * (linux_trap_signal.c, "Waits on the trap signal"): a delivery it
     * already holds is answered in the handler. */
    if (!ct_trapsig_active()) return ct_inline_ctx_class(nr, CT_CTX_PLAIN, 0);
    int how = ct_trapsig_stub_trap_wait_begin(args);
    if (how == 0) return -1;
    return ct_inline_ctx_class(nr, how == 2 ? CT_CTX_PLAIN : CT_CTX_TWAIT, 0);
  }
  if (nr == SYS_kill || nr == SYS_tkill || nr == SYS_tgkill ||
      nr == SYS_rt_sigqueueinfo || nr == SYS_rt_tgsigqueueinfo)
    return ct_inline_signal_targets_caller(nr, args)
               ? ct_inline_ctx_class(nr, CT_CTX_PLAIN, 0)
               : -1;
  if (!ct_inline_ctx_can_block(nr, args)) return -1;
  return ct_inline_ctx_class(nr, CT_CTX_PLAIN, 0);
}

/* The trap at a context stub: the call has run in the program's context.
 * `stub_regs->nr` is its result; its arguments are the ones it ran with. */
static void ct_inline_ctx_stub_trap(
    const struct stackable_linux_syscall_regs *stub_regs, long site, int cls,
    void *ucontext) {
  const struct ct_inline_ctx_call *call = &ct_inline_ctx_calls[cls];
  long result = stub_regs->nr;
  long args[6];
  memcpy(args, stub_regs->args, sizeof(args));
  if (call->kind == CT_CTX_MASK || call->kind == CT_CTX_WAIT) {
    /* The program's own value back in the register that carried a slot's
     * copy of its mask, where its code expects it (`syscall` preserves the
     * argument registers). */
    int arg = ct_inline_ctx_mask_arg(call->nr);
    long program_value = ct_trapsig_stub_slot_release(args[arg]);
    if (program_value != args[arg]) {
      ((ucontext_t *)ucontext)->uc_mcontext.gregs[ct_inline_arg_regs[arg]] =
          (greg_t)program_value;
      args[arg] = program_value;
    }
  }
  if (call->kind == CT_CTX_MASK)
    result = ct_trapsig_stub_mask_end(args, result, call->param >> 1,
                                      call->param & 1);
  else if (call->kind == CT_CTX_WAIT)
    ct_trapsig_stub_wait_end(call->param);
  else if (call->kind == CT_CTX_TWAIT)
    ct_trapsig_stub_trap_wait_end();
  unsigned long site_address = ct_inline_syscall_sites[site];
  int held = ct_inline_ctx_holds_in_flight(call->nr);
  long self = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long *in_flight = &ct_inline_arm_state_of(self)->in_flight;
  if (!held) {
    __atomic_add_fetch(in_flight, 1, __ATOMIC_SEQ_CST);
    ct_inline_arm_loss_of(self);
  }
  ct_record_raw_syscall_event(call->nr, args, result,
                              CT_RAW_SYSCALL_SOURCE_INLINE, site_address);
  __atomic_sub_fetch(in_flight, 1, __ATOMIC_RELEASE);
  if (stackable_linux_write_syscall_result_to_ucontext(
          ucontext, result, site_address + 2) == 0) {
    ct_inline_syscall_trap_count_value++;
  } else {
    ct_inline_syscall_failure_count_value++;
  }
}

/* The second trap of a clone sent through its site's stub (see above).
 * `stub_regs` was captured at the stub: its `nr` is the call's result (rax),
 * and its arguments are the call's own, which `syscall` preserves. */
static void ct_inline_clone_stub_trap(
    const struct stackable_linux_syscall_regs *stub_regs, long index,
    void *ucontext) {
  long site = index / CT_INLINE_CLONE_STUBS_PER_SITE;
  int slot = (int)(index % CT_INLINE_CLONE_STUBS_PER_SITE);
  int kind = slot / CT_INLINE_CLONE_CLASSES;
  int child_class = slot % CT_INLINE_CLONE_CLASSES;
  long nr = kind == CT_INLINE_CLONE_KIND_CLONE3 ||
                    kind == CT_INLINE_CLONE_KIND_CLONE3_CLEAR
                ? SYS_clone3
#ifdef SYS_vfork
            : kind == CT_INLINE_CLONE_KIND_VFORK ? SYS_vfork
#endif
                                                 : SYS_clone;
  long result = stub_regs->nr;
  unsigned long site_address = ct_inline_syscall_sites[site];
  unsigned long resume = site_address + 2; /* past the `0f 05` it replaced */
  long args[6];
  memcpy(args, stub_regs->args, sizeof(args));
  /* What the kernel was given; for a clone3, the slot's copy (see "A
   * TRAPPED CLONE3 SENT THROUGH A STUB IS ISSUED FROM A SLOT'S COPY"). */
  long kernel_args[6];
  memcpy(kernel_args, args, sizeof(kernel_args));
  struct ct_clone3_copy *copy = NULL;
  if (kind == CT_INLINE_CLONE_KIND_CLONE3 ||
      kind == CT_INLINE_CLONE_KIND_CLONE3_CLEAR) {
    /* The program's pointer and size go back where its code expects them,
     * on both sides. */
    copy = ct_clone3_copy_of(args[0]);
    if (copy != NULL) {
      args[0] = copy->program_args;
      args[1] = copy->program_size;
      greg_t *gregs = ((ucontext_t *)ucontext)->uc_mcontext.gregs;
      gregs[REG_RDI] = (greg_t)args[0];
      gregs[REG_RSI] = (greg_t)args[1];
    }
  }
  if (result == 0 && child_class != CT_INLINE_CLONE_FORK) {
    /* A child sharing the parent's memory (a thread, a vfork child or a
     * CLONE_VM process) and, without CLONE_SETTLS, its thread-local state
     * too: the parent does all the bookkeeping, and the child touches
     * nothing, not even a counter, but its own reference to the slot when
     * it holds one. With CLONE_CLEAR_SIGHAND (removed from the copy) it
     * applies the flag itself, its handler and all still in place. */
    if (copy != NULL && copy->child_holds) ct_clone3_copy_release(copy, 0, 0);
    if (kind == CT_INLINE_CLONE_KIND_CLONE3_CLEAR) ct_trapsig_clear_sighand();
    stackable_linux_write_syscall_result_to_ucontext(ucontext, 0, resume);
    return;
  }
  if (result == 0) {
    /* A fork-like child, as the in-place replay's child (the trap handler
     * below): reclaim inherited locks, then the fork-child callback with the
     * parent's thread count sampled before the call. A fork-like child's
     * table is its own copy, in which nothing else holds the slot. */
    long ppid = ct_raw_syscall6(SYS_getppid, 0, 0, 0, 0, 0, 0);
    int parent_single =
        ppid > 0 &&
        ct_inline_clone_single_tid[CT_INLINE_CLONE_KINDS * site + kind] == ppid;
    if (copy != NULL) __atomic_store_n(&copy->state, 0, __ATOMIC_RELEASE);
    ct_raw_owner_after_raw_fork(1, 0);
    if (ct_raw_fork_child != NULL) ct_raw_fork_child(parent_single);
    /* With CLONE_CLEAR_SIGHAND, after the shim state it inherited (which
     * the virtualisation's state is part of) is reclaimed. */
    if (kind == CT_INLINE_CLONE_KIND_CLONE3_CLEAR) ct_trapsig_clear_sighand();
    /* This thread, still in flight, is the only one: drop the counts the
     * parent's other threads held at the call. */
    __atomic_store_n(ct_inline_in_flight_here(), 1, __ATOMIC_SEQ_CST);
    ct_inline_arm_loss();
  } else if (result > 0 && child_class == CT_INLINE_CLONE_VM_PROCESS) {
    /* Before the clone returns to its creator, as on the syscall(2) route
     * (ct_linux_preload_after_raw_fork_syscall). */
    ct_note_vm_process_parent(result);
  }
  /* The creator (a failed call, or the parent of a child sharing this
   * memory): settle the trap bit it recorded for a child's own TLS, from
   * the block the kernel read. */
  if (child_class != CT_INLINE_CLONE_FORK)
    ct_trapsig_clone_after(nr, kernel_args, result);
  /* The class of child goes with the event as the stub's index names it,
   * decided from the copy the kernel was given. */
  static const int raw_class[CT_INLINE_CLONE_CLASSES] = {
      [CT_INLINE_CLONE_FORK] = CT_RAW_CHILD_FORK,
      [CT_INLINE_CLONE_VM_PROCESS] = CT_RAW_CHILD_VM_PROCESS,
      [CT_INLINE_CLONE_VM_SHARED] = CT_RAW_CHILD_VFORK,
      [CT_INLINE_CLONE_VM_FOREIGN_TLS] = CT_RAW_CHILD_FOREIGN_TLS};
  ct_record_raw_syscall_event_child(nr, args, result,
                                    CT_RAW_SYSCALL_SOURCE_INLINE,
                                    site_address, raw_class[child_class],
                                    kernel_args);
  /* The creator's reference goes last: the subscribers read the copy. */
  if (copy != NULL && result != 0) ct_clone3_copy_creator_done(copy, result);
  __atomic_sub_fetch(ct_inline_in_flight_here(), 1, __ATOMIC_RELEASE);
  if (stackable_linux_write_syscall_result_to_ucontext(ucontext, result,
                                                       resume) == 0) {
    ct_inline_syscall_trap_count_value++;
  } else {
    ct_inline_syscall_failure_count_value++;
  }
}
#endif /* __x86_64__ */

static void ct_linux_inline_syscall_sigtrap_handler(
    int signum, siginfo_t *info, void *ucontext) {
  struct stackable_linux_syscall_regs regs;
  int rc = stackable_linux_capture_syscall_regs_from_ucontext(ucontext, &regs);
#if defined(__x86_64__)
  if (rc == 0) {
    long stub = ct_inline_clone_stub_index(regs.trap_rip);
    if (stub >= 0 && stub / CT_INLINE_CLONE_STUBS_PER_SITE <
                         (long)ct_inline_syscall_site_count_value) {
      long slot = stub % CT_INLINE_CLONE_STUBS_PER_SITE;
      if (slot >= CT_INLINE_CTX_FIRST_SLOT)
        ct_inline_ctx_stub_trap(&regs, stub / CT_INLINE_CLONE_STUBS_PER_SITE,
                                (int)(slot - CT_INLINE_CTX_FIRST_SLOT),
                                ucontext);
      else if (slot == CT_INLINE_SIGALTSTACK_STUB_SLOT)
        ct_inline_sigaltstack_stub_trap(
            &regs, stub / CT_INLINE_CLONE_STUBS_PER_SITE, ucontext);
      else
        ct_inline_clone_stub_trap(&regs, stub, ucontext);
      return;
    }
  }
#endif
  if (rc != 0 || ct_inline_syscall_site_index(regs.syscall_address) < 0) {
    /* Not one of our sites: it goes to the program's virtual disposition,
     * as the kernel would have delivered it without the shim. Before the
     * virtualisation is active (the handler is being installed), the
     * disposition saved at installation is chained to as before. */
    int delivery = ct_trapsig_deliver(signum, info, ucontext);
    if (delivery == CT_TRAPSIG_HANDLED) return;
    rc = delivery == CT_TRAPSIG_DIE
             ? 1
             : stackable_linux_chain_sigtrap(signum, info, ucontext);
    if (rc != 0) {
      /* A genuine trap-signal crash (not one of our sites) with no previous
       * handler to chain to: the process is about to die by this signal, so
       * note the signal and retire the fragment slot first, exactly as the
       * terminating-signal handlers do. On 32-bit ARM this signal is SIGILL,
       * which those handlers leave to us, so this is the only record a real
       * illegal-instruction crash gets there. Trapped inline events still
       * queued are reported as event-loss first, as for any signal death.
       * Both calls are async-signal-safe; the flush itself is a no-op when
       * the slot is closed. */
      if (repro_linux_sig_safe_note_signal != NULL)
        repro_linux_sig_safe_note_signal((long)signum);
      if (repro_linux_sig_safe_flush_at_signal_death != NULL) {
        repro_linux_sig_safe_flush_at_signal_death();
      } else {
        (void)ct_linux_report_inline_events_at_signal_death();
        repro_linux_sig_safe_flush();
      }
      /* The real default and a re-raise, never through the interposed
       * signal(3), which would only change the virtual disposition. */
      ct_trapsig_die(signum);
    }
    return;
  }

  ct_inline_syscall_last_nr_value = (sig_atomic_t)regs.nr;
  ct_inline_syscall_last_address_value = regs.syscall_address;

  /* Exit-family syscalls REPLAYED HERE never return; the
   * kernel tears the thread/process down inside
   * stackable_linux_replay_syscall_regs. If we did not flush the
   * fragment slot FIRST, the buffered read frames + the pre-encoded
   * committed marker would die with the process and mergeFragments
   * would inject a synthetic kill-before-flush event-loss. Mirrors the
   * libc syscall(3) interposer's contract: catch SYS_exit_group
   * / SYS_exit, run the async-signal-safe flush, then delegate. Every
   * other syscall replays normally so its result can be written back to
   * the trapped ucontext.
   *
   * The flush is async-signal-safe: it uses raw SYS_write / SYS_fsync /
   * SYS_close through stackable_linux_raw_syscall6 and no libc /
   * malloc / lock is entered. It is a no-op when the slot is not open
   * so the handler is safe from all pre-init trap paths too. */
#ifdef SYS_exit_group
  if (regs.nr == SYS_exit_group) {
    /* Events that could not be classified must not be covered by a commit
     * marker: leaving this thread's batch uncommitted makes the merge report
     * the loss instead of a capture that silently lacks them. */
    if (ct_linux_drain_inline_events_before_image_end())
      ct_raw_flush_observers();
  }
#endif
#ifdef SYS_exit
  if (regs.nr == SYS_exit) {
    ct_raw_flush_observers();
  }
#endif
  /* A successful execve replaces this image and its event buffer. */
  if (regs.nr == SYS_execve
#ifdef SYS_execveat
      || regs.nr == SYS_execveat
#endif
      ) {
    ct_linux_drain_inline_events_before_image_end();
    /* No exec hook runs for a replayed inline exec: classify its target. */
    ct_linux_check_raw_exec_entry(regs.nr, regs.args[0], regs.args[1],
                                  regs.args[4]);
  }

  /* A clone3's block is read once, here, and every decision below and the
   * kernel take it from that copy (see "A CLONE3 IS ISSUED FROM THE COPY
   * THE SHIM CLASSIFIED"). */
  struct ct_clone3_snapshot clone3;
  int clone3_class = CT_RAW_CHILD_UNKNOWN;
#ifdef SYS_clone3
  if (regs.nr == SYS_clone3) {
    ct_clone3_snapshot_take(regs.args[0], regs.args[1], &clone3);
    clone3_class = ct_clone3_snapshot_class(&clone3);
  } else
#endif
    clone3.state = CT_CLONE3_SNAP_REGISTER;
  /* A trapped fork-like call (an inline `syscall` issuing clone/clone3
   * without CLONE_VM, or fork) gets what the syscall(2) replacement gives the
   * same call: the child reclaims the locks it inherited and, when the parent
   * had other threads, skips monitor bookkeeping until exec. */
  int child_forks = ct_raw_call_forks(regs.nr, regs.args[0], clone3_class);
  int forks = child_forks && ct_raw_fork_child != NULL;
  /* Set when the call is failed with ENOMEM without being issued: a clone3
   * sent through a stub whose copy has no slot to live in, or one whose
   * block could not be copied at all (C note "A PROGRAM POINTER IS COPIED
   * THROUGH THE KERNEL"): where a clone3 may be issued depends on its flags,
   * and replaying an unread one here could make a child that must never be
   * made inside this handler. */
  int unissued_nomem = 0;
#ifdef SYS_clone3
  if (regs.nr == SYS_clone3 && clone3.state == CT_CLONE3_SNAP_UNCHECKED)
    unissued_nomem = 1;
#endif
  /* An io_uring_setup refused here, or a call checked before it runs (see
   * "IO_URING RINGS ARE REFUSED, OR A LOSS"). */
  long iou_answer = 0;
  int unissued_iou = ct_io_uring_before(regs.nr, regs.args, &iou_answer);
  int parent_single = forks ? ct_raw_process_is_single_threaded() : 1;
  /* Arm the loss before the call runs (see "AN ARMED LOSS"). A call that
   * ends the image or the thread is not armed: the drains above have just
   * run, an exit never returns, and an armed file created now would outlive
   * a process whose events were all classified. An exec is armed through
   * its own exec-armed file, which the new image withdraws; a failed exec
   * arms an epoch file once it returns and then withdraws the exec file. A
   * read-only call that may wait in the kernel stops counting as in flight
   * once it is armed, and counts again (re-arming) when it returns. */
  int execs = regs.nr == SYS_execve
#ifdef SYS_execveat
              || regs.nr == SYS_execveat
#endif
      ;
  int exits = 0
#ifdef SYS_exit_group
              || regs.nr == SYS_exit_group
#endif
#ifdef SYS_exit
              || regs.nr == SYS_exit
#endif
      ;
  int read_only = !execs && !exits && ct_inline_call_is_read_only(regs.nr);
  /* This process and its armed-loss state, found once for the whole trap
   * (a fork child, the one process that changes, finds its own below). */
  long trap_pid = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  long *in_flight = &ct_inline_arm_state_of(trap_pid)->in_flight;
  unsigned long long exec_starttime = 0;
  if (!exits) __atomic_add_fetch(in_flight, 1, __ATOMIC_SEQ_CST);
  if (!execs && !exits) ct_inline_arm_loss_of(trap_pid);
  if (execs) exec_starttime = ct_inline_exec_arm(trap_pid);
#if defined(__x86_64__)
  /* A clone that names a child stack, or whose child shares this stack, is
   * issued from the site's resume stub, outside this handler (see "A TRAPPED
   * CLONE THAT NAMES A CHILD STACK, OR SHARES THE CALLER'S, RUNS OUTSIDE THE
   * HANDLER"). It stays in flight and armed until the stub's trap finishes
   * it. rax still holds the call's number. */
  int clone_kind = 0, clone_class = 0;
  struct ct_clone3_copy *clone3_slot = NULL;
  int outside = !read_only && !unissued_nomem &&
                ct_inline_clone_runs_outside_handler(
                    regs.nr, regs.args, &clone3, &clone_kind, &clone_class);
  if (outside && clone_kind == CT_INLINE_CLONE_KIND_CLONE3) {
    /* Issued from a slot's copy (see "A TRAPPED CLONE3 SENT THROUGH A STUB
     * IS ISSUED FROM A SLOT'S COPY"), without CLONE_CLEAR_SIGHAND where the
     * kernel would accept it (see "A CLONE3 WITH CLONE_CLEAR_SIGHAND"). */
    clone3_slot = ct_clone3_copy_claim_for(
        &clone3, ct_clone_child_runs_beside_creator(
                     ct_clone3_snapshot_flags(&clone3)));
    if (clone3_slot == NULL) {
      outside = 0;
      unissued_nomem = 1;
    } else {
      if (ct_clone3_snapshot_clears_sighand(&clone3)) {
        clone3_slot->block[CT_CLONE3_FLAGS_OFFSET / 8] &= ~CLONE_CLEAR_SIGHAND;
        clone_kind = CT_INLINE_CLONE_KIND_CLONE3_CLEAR;
      }
      greg_t *gregs = ((ucontext_t *)ucontext)->uc_mcontext.gregs;
      gregs[REG_RDI] = (greg_t)clone3_slot->kernel_args;
      gregs[REG_RSI] = (greg_t)clone3_slot->kernel_size;
    }
  }
  if (outside) {
    long site = ct_inline_syscall_site_index(regs.syscall_address);
    long stub = CT_INLINE_CLONE_STUBS_PER_SITE * site +
                CT_INLINE_CLONE_CLASSES * clone_kind + clone_class;
    ct_inline_clone_single_tid[CT_INLINE_CLONE_KINDS * site + clone_kind] =
        forks && parent_single
            ? ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0)
            : 0;
    if (clone_class != CT_INLINE_CLONE_FORK) {
      /* The block the kernel will read: the slot's copy. */
      long kernel_args[6];
      memcpy(kernel_args, regs.args, sizeof(kernel_args));
      if (clone3_slot != NULL) {
        kernel_args[0] = clone3_slot->kernel_args;
        kernel_args[1] = clone3_slot->kernel_size;
      }
      ct_trapsig_clone_before(regs.nr, kernel_args);
    }
    rc = stackable_linux_write_syscall_result_to_ucontext(
        ucontext, regs.nr,
        (unsigned long)ct_inline_clone_stubs +
            (unsigned long)stub * CT_INLINE_CLONE_STUB_SIZE);
    if (rc != 0) ct_inline_syscall_failure_count_value++;
    return;
  }
  /* So is every sigaltstack (see "A TRAPPED sigaltstack RUNS OUTSIDE THE
   * HANDLER"): in flight and armed until the stub's trap records it. */
  if (regs.nr == SYS_sigaltstack) {
    long site = ct_inline_syscall_site_index(regs.syscall_address);
    rc = stackable_linux_write_syscall_result_to_ucontext(
        ucontext, regs.nr,
        (unsigned long)ct_inline_clone_stubs +
            (unsigned long)(CT_INLINE_CLONE_STUBS_PER_SITE * site +
                            CT_INLINE_SIGALTSTACK_STUB_SLOT) *
                CT_INLINE_CLONE_STUB_SIZE);
    if (rc != 0) ct_inline_syscall_failure_count_value++;
    return;
  }
  /* An inline rt_sigreturn restores the frame at the program's stack
   * pointer and never returns: it is recorded now and issued from a
   * `syscall` in the shim's text, with the program's registers (see "A
   * TRAPPED CALL WHOSE EFFECT LIVES IN THE INTERRUPTED CONTEXT RUNS OUTSIDE
   * THE HANDLER"). */
  if (regs.nr == SYS_rt_sigreturn) {
    ct_trapsig_before_sigreturn(
        (unsigned long)((ucontext_t *)ucontext)->uc_mcontext.gregs[REG_RSP]);
    ct_record_raw_syscall_event(regs.nr, regs.args, 0,
                                CT_RAW_SYSCALL_SOURCE_INLINE,
                                regs.syscall_address);
    __atomic_sub_fetch(in_flight, 1, __ATOMIC_RELEASE);
    rc = stackable_linux_write_syscall_result_to_ucontext(
        ucontext, regs.nr, (unsigned long)ct_inline_sigreturn_stub);
    if (rc == 0) ct_inline_syscall_trap_count_value++;
    else ct_inline_syscall_failure_count_value++;
    return;
  }
  /* So is every other call whose effect lives in the interrupted context:
   * in flight and armed until the stub's trap records it, unless it may
   * wait and hands over nothing a death could lose. */
  {
    long override = 0;
    int override_arg = 0;
    int cls = ct_inline_ctx_route(regs.nr, regs.args, &override,
                                  &override_arg);
    if (cls >= 0) {
      long site = ct_inline_syscall_site_index(regs.syscall_address);
      if (!ct_inline_ctx_holds_in_flight(regs.nr))
        __atomic_sub_fetch(in_flight, 1, __ATOMIC_RELEASE);
      if (override != 0)
        ((ucontext_t *)ucontext)
            ->uc_mcontext.gregs[ct_inline_arg_regs[override_arg]] =
            (greg_t)override;
      rc = stackable_linux_write_syscall_result_to_ucontext(
          ucontext, regs.nr,
          (unsigned long)ct_inline_clone_stubs +
              (unsigned long)(CT_INLINE_CLONE_STUBS_PER_SITE * site +
                              CT_INLINE_CTX_FIRST_SLOT + cls) *
                  CT_INLINE_CLONE_STUB_SIZE);
      if (rc != 0) ct_inline_syscall_failure_count_value++;
      return;
    }
  }
#endif
#ifdef CT_INLINE_WINDOW_TEST
  /* Test-only (-d:ioMonInlineWindowTest): a marker `close(-4242)` holds its
   * in-flight count for 100 ms, so a test can fork while another thread is
   * in flight. */
  if (regs.nr == SYS_close && regs.args[0] == -4242) usleep(100000);
#endif
  if (read_only)
    __atomic_sub_fetch(in_flight, 1, __ATOMIC_RELEASE);
  /* A disposition or mask call is rewritten as its libc and syscall(2)
   * forms are (the program's view is virtual), and an exec carries the
   * program's view of the trap signal across. The interrupted context goes
   * with it: a mask change made here would be undone by this handler's
   * rt_sigreturn, so it is made to the context's uc_sigmask instead. */
  long result;
  struct ct_trapsig_exec_state trap_exec;
  if (execs) ct_trapsig_exec_prepare(&trap_exec);
  /* A clone3 replayed here is given its copy, on this handler's stack (a
   * fork-like child returns through its own copy of it), or the argument
   * the kernel refuses as it would the program's (see "A CLONE3 IS ISSUED
   * FROM THE COPY THE SHIM CLASSIFIED"); the program's pair goes back into
   * regs before the call is recorded. */
  long program_args[2] = {regs.args[0], regs.args[1]};
  long kernel_args[6];
  memcpy(kernel_args, regs.args, sizeof(kernel_args));
  /* Given back once the call is recorded below, which reads the status. */
  struct ct_reap_buffers *reap = NULL;
#ifdef SYS_clone3
  if (regs.nr == SYS_clone3) {
    ct_clone3_snapshot_kernel_args(&clone3, clone3.block, &kernel_args[0],
                                   &kernel_args[1]);
    regs.args[0] = kernel_args[0];
    regs.args[1] = kernel_args[1];
  }
#endif
  if (unissued_nomem) {
    result = -ENOMEM;
  } else if (unissued_iou) {
    result = iou_answer;
  } else {
    ct_trapsig_clone_before(regs.nr, kernel_args);
    reap = ct_reap_substitute(regs.nr, regs.args);
    /* A seccomp install replayed here is noted before it ("SECCOMP SEEN"). */
    int seccomp_noted = ct_linux_note_seccomp_call(regs.nr, regs.args[0]);
    if (!ct_trapsig_filter_syscall(regs.nr, regs.args, &result, ucontext))
      result = stackable_linux_replay_syscall_regs(&regs);
    ct_linux_note_seccomp_call_done(seccomp_noted, regs.nr, regs.args[0],
                                    result);
    ct_trapsig_clone_after(regs.nr, kernel_args, result);
  }
  regs.args[0] = program_args[0];
  regs.args[1] = program_args[1];
  /* The record reads the status from the buffer the kernel was given. */
  ct_reap_repoint(regs.nr, regs.args, reap);
  if (execs) ct_trapsig_exec_failed(&trap_exec);
  if (read_only)
    __atomic_add_fetch(in_flight, 1, __ATOMIC_SEQ_CST);
  ct_raw_owner_after_raw_fork(child_forks, result);
  if (forks && result == 0) ct_raw_fork_child(parent_single);
  if (result == 0 && child_forks) {
    /* A fork child has only this thread, which is still in flight: drop the
     * counts it inherited from the parent's other threads. It owns its
     * memory now (the reset above), so its state is the static one. */
    in_flight = ct_inline_in_flight_here();
    __atomic_store_n(in_flight, 1, __ATOMIC_SEQ_CST);
  }
#ifdef CT_INLINE_WINDOW_TEST
  /* Test-only: widen the window between a failed exec's return and its arm. */
  if (execs) usleep(20000);
#endif
  /* A failed exec, a read-only call that may have waited past a retraction,
   * or a call that returned 0 (a fork child among them, whose word still
   * names the parent; for any other process this is the fast path). */
  if (execs || read_only || result == 0) ct_inline_arm_loss();
  if (execs) ct_inline_exec_disarm(trap_pid, exec_starttime);
  ct_record_raw_syscall_event_child(regs.nr, regs.args, result,
                                    CT_RAW_SYSCALL_SOURCE_INLINE,
                                    regs.syscall_address, clone3_class,
                                    kernel_args);
  ct_reap_give(reap);
  if (!exits) __atomic_sub_fetch(in_flight, 1, __ATOMIC_RELEASE);
  rc = stackable_linux_write_syscall_result_to_ucontext(
      ucontext, result, regs.resume_rip);
  if (rc == 0) {
    ct_inline_syscall_trap_count_value++;
  } else {
    ct_inline_syscall_failure_count_value++;
  }
}

void *ct_linux_inline_syscall_handler_address(void) {
  return (void *)&ct_linux_inline_syscall_sigtrap_handler;
}
#else /* !(__x86_64__ || __arm__) */
/* No inline syscall-trap substrate on this architecture. Returning NULL is the
 * value ``installInlineSyscallPatches`` already treats as "no handler" — it
 * records ``lrsInvalidArgument`` and installs nothing. In practice that branch
 * is unreachable because the caller bails on
 * ``linuxRawSyscallSupported() != lrsOk`` first; this keeps the symbol defined
 * so the Nim ``importc`` binding resolves. */
void *ct_linux_inline_syscall_handler_address(void) { return NULL; }
#endif /* __x86_64__ || __arm__ */

long ct_linux_inline_syscall_site_count(void) {
  return (long)ct_inline_syscall_site_count_value;
}

/* Whether `address` is a site this process patched. */
int ct_linux_inline_syscall_site_known(unsigned long address) {
  return ct_inline_syscall_site_index(address) >= 0;
}

/* The address of the `index`th site this process patched, 0 out of range. */
unsigned long ct_linux_inline_syscall_site_at(long index) {
  if (index < 0 || index >= (long)ct_inline_syscall_site_count_value) return 0;
  return __atomic_load_n(&ct_inline_syscall_sites[index], __ATOMIC_ACQUIRE);
}

long ct_linux_inline_syscall_trap_count(void) {
  return (long)ct_inline_syscall_trap_count_value;
}

long ct_linux_inline_syscall_failure_count(void) {
  return (long)ct_inline_syscall_failure_count_value;
}

long ct_linux_inline_syscall_last_nr(void) {
  return (long)ct_inline_syscall_last_nr_value;
}

unsigned long ct_linux_inline_syscall_last_address(void) {
  return ct_inline_syscall_last_address_value;
}

int ct_linux_inline_syscall_overflowed(void) {
  return ct_inline_syscall_overflow_value != 0;
}

/* vfork shares TLS with its suspended parent. A successful exec never returns
 * through CT_CALL_HOOK, leaving that parent's guard raised, and neither does
 * the `_exit` that ends a vfork child whose exec failed. Remember the
 * guard depth before an exec or `_exit` dispatch and restore it when the
 * parent resumes.
 * Keep the guard during libc PATH lookup to suppress duplicate exec records.
 * Only an outstanding exec bracket needs the live PID check. */
static __thread pid_t ct_exec_guard_pid = 0;
static __thread int ct_exec_guard_resume_depth = 0;

/* The same holds for the environment an exec hook prepares on the shim's heap
 * (ct_linux_preload_exec_env_prepare): the hook frees it when the exec fails,
 * but after a successful exec in a vfork child nothing returns to free it, and
 * the child's heap is the suspended parent's. So the preparation is remembered
 * here, per thread, with the pid that made it; when the parent resumes it sees
 * a different pid and releases the orphan. At most one is outstanding per
 * thread, so a host looping vfork + exec does not grow. */
static __thread char **ct_exec_env_pending = NULL;
static __thread pid_t ct_exec_env_pending_pid = 0;
void ct_linux_preload_free_owned_env(char **entries, char *const original[]);

/* The pid, read with a raw system call. These guards run inside the
 * syscall(2) interposer (ct_raw_notify_libc_hooks), so libc's getpid, which
 * another preload can define (through syscall(2), say), would re-enter the
 * interposer, and that would call this guard again without end (SEC-821). */
static pid_t ct_exec_guard_raw_pid(void) {
  return (pid_t)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
}

static void ct_release_orphaned_exec_env(void) {
  if (ct_exec_env_pending != NULL &&
      ct_exec_env_pending_pid != ct_exec_guard_raw_pid()) {
    char **orphan = ct_exec_env_pending;
    ct_exec_env_pending = NULL;
    ct_exec_env_pending_pid = 0;
    ct_linux_preload_free_owned_env(orphan, NULL);
  }
}

int ct_linux_unseen_fork_hands_off(int skip_reset_child);
static void ct_restore_vfork_exec_guard(void) {
  /* An unseen fork-like child is reset (or, in the fallback, left alone)
   * before anything here frees or unwinds (SEC-818). */
  if (ct_linux_unseen_fork_hands_off(0)) return;
  if (ct_exec_env_pending != NULL) ct_release_orphaned_exec_env();
  if (ct_exec_guard_pid != 0 && ct_exec_guard_pid != ct_exec_guard_raw_pid()) {
    while (stackable_linux_preload_current_depth() > ct_exec_guard_resume_depth)
      stackable_linux_preload_exit_hook();
    ct_exec_guard_pid = 0;
    ct_exec_guard_resume_depth = 0;
  }
}

/* Defined by the io-mon monitor shim (its "ONE ACTIVE SHIM PER PROCESS"
 * note): whether this image is the process's one active io-mon shim. Weak,
 * because this runtime also serves other shim families and test programs
 * that link no monitor shim; there it is absent and every hook stays live. */
extern int ct_linux_preload_image_active(void)
    __attribute__((weak, visibility("hidden")));

/* Defined by the io-mon monitor shim (its "HOOKS ARMED" note). Weak for the
 * same reason as ct_linux_preload_image_active; absent, the hooks are taken
 * as armed. `unarmed_program_call`: whether a call is the program's, made
 * before the hooks are registered. `note_unarmed_call`: count one such call
 * as unrecorded. `defer_unarmed_key`: keep the key of one such call whose
 * whole evidence is that key, to record it once the shim records. */
extern int ct_linux_preload_unarmed_program_call(void)
    __attribute__((weak, visibility("hidden")));
extern void ct_linux_preload_note_unarmed_call(void)
    __attribute__((weak, visibility("hidden")));
extern void ct_linux_preload_defer_unarmed_key(int kind, const char *name,
                                               long number)
    __attribute__((weak, visibility("hidden")));

/* Kinds of deferred key, matched by the monitor shim's replay
 * (`replayDeferredCalls`). */
enum {
  CT_UNARMED_GETENV = 1,
  CT_UNARMED_SYSCONF = 2,
  CT_UNARMED_UNAME = 3,
  CT_UNARMED_CLOCK_GETTIME = 4,
  CT_UNARMED_GETTIMEOFDAY = 5,
  CT_UNARMED_TIME = 6
};

static int ct_preload_image_stands_down(void) {
  return ct_linux_preload_image_active != NULL &&
         !ct_linux_preload_image_active();
}

/* A call made by the program (depth zero, active image) before the hooks are
 * registered: a library initializer that runs before this image's. */
static int ct_preload_call_before_arming(void) {
  if (ct_linux_preload_unarmed_program_call == NULL) return 0;
  if (ct_preload_image_stands_down()) return 0;
  if (!stackable_linux_preload_hooks_allowed()) return 0;
  return ct_linux_preload_unarmed_program_call();
}

static void ct_preload_defer_before_arming(int kind, const char *name,
                                           long number) {
  int saved_errno = errno;
  ct_linux_preload_defer_unarmed_key(kind, name, number);
  errno = saved_errno;
}

/* A clock read through syscall(2) before arming (the shim's syscall(2)
 * body): kept by its clock id, as the clock_gettime interposer keeps one. */
void ct_linux_preload_defer_unarmed_clock_read(long clock_id) {
  ct_preload_defer_before_arming(CT_UNARMED_CLOCK_GETTIME, NULL, clock_id);
}

static int ct_preload_hooks_allowed(void) {
  ct_restore_vfork_exec_guard();
  /* A standing-down image forwards every call to the next definition
   * unrecorded and leaves the child environment of an exec or spawn as the
   * active image prepared it. */
  if (ct_preload_image_stands_down()) return 0;
  if (!stackable_linux_preload_hooks_allowed()) return 0;
  /* A program call made before the hooks are registered is forwarded
   * unrecorded, and the monitor shim reports it as a loss. The calls whose
   * evidence is only a key are deferred instead, by their wrappers. */
  if (ct_linux_preload_unarmed_program_call != NULL &&
      ct_linux_preload_unarmed_program_call()) {
    ct_linux_preload_note_unarmed_call();
    return 0;
  }
  return 1;
}

#define CT_BYPASS() (!ct_preload_hooks_allowed())
#define CT_CALL_HOOK(expr) ({ \
  stackable_linux_preload_enter_hook(); \
  __typeof__(expr) _ct_result = (expr); \
  stackable_linux_preload_exit_hook(); \
  _ct_result; \
})

#define CT_CALL_EXEC_HOOK(expr) ({ \
  ct_restore_vfork_exec_guard(); \
  pid_t _ct_previous_exec_pid = ct_exec_guard_pid; \
  int _ct_previous_exec_depth = ct_exec_guard_resume_depth; \
  if (ct_exec_guard_pid == 0) { \
    ct_exec_guard_pid = ct_exec_guard_raw_pid(); \
    ct_exec_guard_resume_depth = stackable_linux_preload_current_depth(); \
  } \
  __typeof__(expr) _ct_exec_result = CT_CALL_HOOK(expr); \
  ct_exec_guard_pid = _ct_previous_exec_pid; \
  ct_exec_guard_resume_depth = _ct_previous_exec_depth; \
  _ct_exec_result; \
})

/* --- Hook libraries beside the shim -----------------------------------------
 *
 * A preloaded library behind this image can define functions this image hooks
 * and forward them to the next definition. Then one call of the program passes
 * both, and the library makes calls of its own. Both must be in the capture,
 * the program's call once.
 *
 * Such a library asks dlsym for the next definition. It is given a function of
 * this image made for that library and that name (ct_next_entries, below the
 * public functions), which tells the two kinds of call apart:
 *
 *   - Before this image passes a call of the program on to such a library it
 *     notes the call: the function's family, what the record holds of its
 *     arguments (a path by its text), the thread and the stack position. A
 *     call that equals the note is the program's: the note is used up, nothing
 *     is recorded, and the call goes on to the definition that follows the
 *     library, with a new note when that is another such library.
 *   - Any other call is the library's own. It takes the path of a program call
 *     through the hooks, whose real call is the definition that follows the
 *     library (ct_next_base).
 *
 * The library's function runs at the program's hook depth, so its ordinary
 * calls are recorded like the program's. A note that is not used up is dropped
 * when the library returns. After a fork, in a vfork child, and when a jump has
 * left the library's function, it does not match: the call may then be
 * recorded twice.
 *
 * A call this image makes for its own work goes to the C runtime's definition
 * and never enters such a library.
 *
 * Without such a library the cost is one load and branch per forwarded call.
 * The loader's list is read by the monitor shim (linux_preload.nim, HOOK
 * LIBRARIES BEHIND THIS IMAGE), through the weak functions below. */

/* What the loader answers the object map (NULL: this image) for a function, on
 * RTLD_NEXT (next) or RTLD_DEFAULT, in a version (empty: the default one): 1 in
 * the C runtime, 2 in another object, 0 none, -1 one that cannot be called by
 * its address (an IFUNC). */
extern int ct_linux_preload_definition_for(const void *map, int next,
                                           const char *name,
                                           const char *version, void **address)
    __attribute__((weak, visibility("hidden")));
/* The C runtime's dlvsym: a call by name is this image's own entry. */
extern void *ct_linux_preload_runtime_dlvsym(void)
    __attribute__((weak, visibility("hidden")));
/* The recorded function whose code is at the address in the C runtime. */
extern const char *ct_linux_preload_evidence_at(const void *address)
    __attribute__((weak, visibility("hidden")));
/* The C runtime's own definition, or NULL. */
extern void *ct_linux_preload_runtime_definition(const char *name)
    __attribute__((weak, visibility("hidden")));
/* Whether it has one, an IFUNC included. */
extern int ct_linux_preload_runtime_defines(const char *name)
    __attribute__((weak, visibility("hidden")));
/* The hook library that holds an address, when a next lookup from it passes
 * this image by; else NULL. */
extern const void *ct_linux_preload_hook_library_of(const void *address)
    __attribute__((weak, visibility("hidden")));
/* Whether a start-up library behind this image is one. */
extern int ct_linux_preload_hook_library_present(void)
    __attribute__((weak, visibility("hidden")));
/* Why a hook library loaded later cannot be followed in full, or NULL. */
extern const char *ct_linux_preload_late_hook_gap(const void *map)
    __attribute__((weak, visibility("hidden")));
/* Whether the shim records calls of the function. */
extern int ct_linux_preload_evidence_function(const char *name)
    __attribute__((weak, visibility("hidden")));
/* Keep a call made before the hooks are registered, by its system call number,
 * arguments and kernel-style result, or count it when it cannot be kept. */
extern void ct_linux_preload_keep_unarmed_call(long number, long a0, long a1,
                                               long a2, long a3, long result)
    __attribute__((weak, visibility("hidden")));
extern void ct_linux_preload_keep_unarmed_connect(int fd, void *address,
                                                  unsigned int length, int rc)
    __attribute__((weak, visibility("hidden")));

/* The functions a hook library can forward through this image. */
#define CT_NEXT_FUNCTIONS(X) \
  X(open) X(open64) X(openat) X(openat64) X(read) X(write) X(close) \
  X(stat) X(lstat) X(access) X(connect) X(fork) X(clone) X(execve) \
  X(execvp) X(execvpe) X(fexecve) X(execveat) X(posix_spawn) \
  X(posix_spawnp) X(pidfd_spawn) X(pidfd_spawnp) X(system) X(popen) \
  X(pclose) X(wordexp) X(waitpid) X(wait4) X(waitid) X(_exit) X(_Exit)
/* More names a library can ask for, answered by one of the above. */
#ifdef __LP64__
#define CT_NEXT_ALIASES(X) \
  X(stat64) X(lstat64) X(execv) X(wait) X(wait3)
#else
#define CT_NEXT_ALIASES(X) X(execv) X(wait) X(wait3)
#endif

#define CT_NEXT_ID(name) CT_NEXT_##name,
enum ct_next_function {
  CT_NEXT_FUNCTIONS(CT_NEXT_ID)
  CT_NEXT_COUNT,
  CT_NEXT_ALIAS_BASE = CT_NEXT_COUNT - 1,
  CT_NEXT_ALIASES(CT_NEXT_ID)
  CT_NEXT_NAMES
};
#undef CT_NEXT_ID
#define CT_NEXT_NAME(name) #name,
static const char *const ct_next_names[CT_NEXT_NAMES] = {
  CT_NEXT_FUNCTIONS(CT_NEXT_NAME) CT_NEXT_ALIASES(CT_NEXT_NAME)
};
#undef CT_NEXT_NAME

/* Whether a hook library that defines the function needs no loss for it. The
 * three variadic ones are never forwarded here: such a library's own body runs
 * for its own calls only, and starts the program by another one. */
int ct_linux_preload_next_handles(const char *name)
    __attribute__((visibility("hidden")));
int ct_linux_preload_next_handles(const char *name) {
  for (int i = 0; i < CT_NEXT_NAMES; ++i)
    if (strcmp(name, ct_next_names[i]) == 0) return 1;
  return strcmp(name, "execl") == 0 || strcmp(name, "execle") == 0 ||
         strcmp(name, "execlp") == 0;
}

/* Families: functions a library can use one for another with the same
 * arguments (open for openat, waitpid for wait). */
enum ct_next_family {
  CT_FAMILY_NONE = 0, CT_FAMILY_OPEN, CT_FAMILY_READ, CT_FAMILY_WRITE,
  CT_FAMILY_CLOSE, CT_FAMILY_STAT, CT_FAMILY_ACCESS, CT_FAMILY_CONNECT,
  CT_FAMILY_FORK, CT_FAMILY_CLONE, CT_FAMILY_EXEC, CT_FAMILY_SPAWN,
  CT_FAMILY_SYSTEM, CT_FAMILY_POPEN, CT_FAMILY_PCLOSE, CT_FAMILY_WORDEXP,
  CT_FAMILY_WAIT, CT_FAMILY_WAITID, CT_FAMILY_EXIT
};

struct ct_next_call {
  int family;
  long thread;
  uintptr_t frame;
  uint64_t text;
  long a, b;
};

/* Entry 0 is this image; a hook library gets one of the others. */
#define CT_NEXT_LIBRARIES 4
struct ct_next_library {
  const void *map;
  void *target[CT_NEXT_COUNT];
  unsigned char hooked[CT_NEXT_COUNT];
};
static struct ct_next_library ct_next_library[CT_NEXT_LIBRARIES + 1];
static void *ct_next_runtime[CT_NEXT_COUNT];

enum { CT_NEXT_UNKNOWN = 0, CT_NEXT_ABSENT, CT_NEXT_PRESENT };
static int ct_next_state = CT_NEXT_UNKNOWN;

/* The program's call being passed on, and the library whose next definition is
 * the real call (0: this image), with the thread that set it: a vfork child
 * shares both with its parent. */
static __thread struct ct_next_call ct_next_program_call;
static __thread int ct_next_base = 0;
static __thread long ct_next_base_thread = 0;
/* Set by a hook just before its real call, and taken by that call. A real call
 * inside a hook without it is this image's own work. */
static __thread int ct_next_serving = 0;

static int ct_leave_hook_depth(void);
static void ct_resume_hook_depth(int depth);

static long ct_next_thread(void) {
  return ct_raw_syscall6(SYS_gettid, 0, 0, 0, 0, 0, 0);
}

static void ct_next_fill(int index, const void *map) {
  struct ct_next_library *library = &ct_next_library[index];
  for (int fn = 0; fn < CT_NEXT_COUNT; ++fn) {
    void *address = NULL;
    int found = ct_linux_preload_definition_for(map, 1, ct_next_names[fn],
                                                "", &address);
    __atomic_store_n(&library->hooked[fn], found == 2, __ATOMIC_RELAXED);
    __atomic_store_n(&library->target[fn], found > 0 ? address : NULL,
                     __ATOMIC_RELEASE);
    if (__atomic_load_n(&ct_next_runtime[fn], __ATOMIC_ACQUIRE) == NULL)
      __atomic_store_n(&ct_next_runtime[fn],
                       ct_linux_preload_runtime_definition(ct_next_names[fn]),
                       __ATOMIC_RELEASE);
  }
}

static int ct_next_supported(void) {
  return ct_linux_preload_definition_for != NULL &&
         ct_linux_preload_runtime_definition != NULL &&
         ct_linux_preload_runtime_defines != NULL &&
         ct_linux_preload_hook_library_of != NULL &&
         ct_linux_preload_hook_library_present != NULL &&
         ct_linux_preload_evidence_function != NULL &&
         ct_linux_preload_evidence_at != NULL;
}

/* Decided at the first forwarded call, or when this image initialises. Two
 * threads may both decide: they write the same. */
static int ct_next_learn(void) {
  int state = CT_NEXT_ABSENT;
  if (ct_next_supported() && !ct_preload_image_stands_down() &&
      ct_linux_preload_hook_library_present()) {
    ct_next_fill(0, NULL);
    state = CT_NEXT_PRESENT;
  }
  int unknown = CT_NEXT_UNKNOWN;
  __atomic_compare_exchange_n(&ct_next_state, &unknown, state, 0,
                              __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
  return __atomic_load_n(&ct_next_state, __ATOMIC_ACQUIRE) == CT_NEXT_PRESENT;
}

static inline int ct_next_on(void) {
  int state = __atomic_load_n(&ct_next_state, __ATOMIC_ACQUIRE);
  if (__builtin_expect(state == CT_NEXT_ABSENT, 1)) return 0;
  return state == CT_NEXT_PRESENT || ct_next_learn();
}

/* A digest of the text at the program's pointer (length < 0: a string). Read
 * with process_vm_readv, which reports an unreadable address the kernel would
 * answer EFAULT to; then, or where that call is refused, the pointer stands
 * for the text. first gets the first byte. */
static uint64_t ct_next_text(const char *text, long length, char *first) {
  uint64_t digest = 14695981039346656037ull;    /* FNV-1a, 64 bits */
  *first = '\0';
  if (text == NULL) return 0;
  long self = ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  char chunk[512];
  long at = 0;
  while (at < PATH_MAX && (length < 0 || at < length)) {
    size_t want = 4096 - ((uintptr_t)(text + at) & 4095);
    if (want > sizeof(chunk)) want = sizeof(chunk);
    if (length >= 0 && want > (size_t)(length - at)) want = (size_t)(length - at);
    struct iovec local = {chunk, want};
    struct iovec remote = {(void *)(text + at), want};
    long got = ct_raw_syscall6(SYS_process_vm_readv, self, (long)&local, 1,
                               (long)&remote, 1, 0);
    if (got <= 0) return (uint64_t)(uintptr_t)text;
    if (at == 0) *first = chunk[0];
    for (long i = 0; i < got; ++i) {
      if (length < 0 && chunk[i] == '\0') return digest;
      digest = (digest ^ (unsigned char)chunk[i]) * 1099511628211ull;
    }
    at += got;
  }
  return digest;
}

static void ct_next_describe(struct ct_next_call *call, int family,
                             const char *text, long length, long a, long b) {
  char first;
  call->text = ct_next_text(text, length, &first);
  /* An absolute path does not depend on the directory. */
  if (first == '/' && (family == CT_FAMILY_OPEN || family == CT_FAMILY_EXEC))
    a = AT_FDCWD;
  call->a = a;
  call->b = b;
  call->thread = ct_next_thread();
  call->family = family;
}

/* Whether the call is the program's call that was passed on; uses it up. */
static __attribute__((noinline)) int ct_next_take(int family, const char *text,
                                                  long length, long a, long b) {
  struct ct_next_call *noted = &ct_next_program_call;
  if (noted->family != family) return 0;
  int saved_errno = errno;
  struct ct_next_call call;
  ct_next_describe(&call, family, text, length, a, b);
  int same = noted->thread == call.thread &&
             noted->frame > (uintptr_t)__builtin_frame_address(0) &&
             noted->text == call.text && noted->a == call.a &&
             noted->b == call.b;
  if (same) noted->family = CT_FAMILY_NONE;
  errno = saved_errno;
  return same;
}

struct ct_onward {
  int entered;
  int depth;
  int base;
  long base_thread;
  struct ct_next_call noted;
};

static long ct_next_missing(void) {
  errno = ENOSYS;
  return -1;
}

/* The function a forwarded call goes to: first for this image, else the one
 * that follows the library the call came from. When it is a hook library's,
 * the call is noted and this image's state is set as the program's. */
static __attribute__((noinline)) void *ct_onward_begin(
    struct ct_onward *onward, int fn, void *first, int family,
    const char *text, long length, long a, long b) {
  int saved_errno = errno;
  int serving = ct_next_serving;
  ct_next_serving = 0;
  onward->entered = 0;
  if (ct_next_base != 0 && ct_next_base_thread != ct_next_thread())
    ct_next_base = 0;
  int base = ct_next_base;
  void *runtime = __atomic_load_n(&ct_next_runtime[fn], __ATOMIC_ACQUIRE);
  void *target = base == 0 ? first :
      __atomic_load_n(&ct_next_library[base].target[fn], __ATOMIC_ACQUIRE);
  if (target == NULL) target = runtime;
  if (target == NULL) target = (void *)ct_next_missing;
  if (__atomic_load_n(&ct_next_library[base].hooked[fn], __ATOMIC_ACQUIRE)) {
    if (!serving && stackable_linux_preload_current_depth() > 0) {
      if (runtime != NULL) target = runtime;    /* this image's own work */
    } else {
      onward->entered = 1;
      onward->noted = ct_next_program_call;
      onward->base = base;
      onward->base_thread = ct_next_base_thread;
      ct_next_describe(&ct_next_program_call, family, text, length, a, b);
      ct_next_program_call.frame = (uintptr_t)onward;
      ct_next_base = 0;
      onward->depth = ct_leave_hook_depth();
    }
  }
  errno = saved_errno;
  return target;
}

static void ct_onward_end(struct ct_onward *onward) {
  if (!onward->entered) return;
  int saved_errno = errno;
  /* A note of a frame that a jump has left is not taken up again. */
  if (onward->noted.frame > (uintptr_t)onward)
    ct_next_program_call = onward->noted;
  else
    ct_next_program_call.family = CT_FAMILY_NONE;
  ct_next_base = onward->base;
  ct_next_base_thread = onward->base_thread;
  ct_resume_hook_depth(onward->depth);
  errno = saved_errno;
}

/* The real call of a forwarder: the slot itself, or through the above. */
#define CT_ONWARD(fn, slot, family, text, length, a, b, ...) do { \
    if (__builtin_expect(ct_next_on(), 0)) { \
      struct ct_onward _onward; \
      __typeof__(slot) _onward_fn = (__typeof__(slot))ct_onward_begin( \
          &_onward, CT_NEXT_##fn, (void *)(slot), family, \
          (const char *)(text), (long)(length), (long)(a), (long)(b)); \
      __typeof__(_onward_fn(__VA_ARGS__)) _onward_result = \
          _onward_fn(__VA_ARGS__); \
      ct_onward_end(&_onward); \
      return _onward_result; \
    } \
    return (slot)(__VA_ARGS__); \
  } while (0)

/* Said by a hook right before its real call: that call serves the program. */
void ct_linux_preload_serve_program(void) __attribute__((visibility("hidden")));
void ct_linux_preload_serve_program(void) {
  if (__builtin_expect(ct_next_on(), 0)) ct_next_serving = 1;
}

/* THE CHILD OF A FORK THAT A HOOK LIBRARY FORWARDS returns through that
 * library's code before the fork hook sees it. What the hook does for a child
 * before it may record is therefore done as soon as the real fork returns. */
typedef void (*ct_fork_child_ready_fn)(int parent_single);
static ct_fork_child_ready_fn ct_fork_child_ready = NULL;
static __thread int ct_fork_child_pending = 0;
static __thread int ct_fork_parent_single = 0;

void ct_linux_preload_register_fork_child_ready(ct_fork_child_ready_fn fn)
    __attribute__((visibility("hidden")));
void ct_linux_preload_register_fork_child_ready(ct_fork_child_ready_fn fn) {
  ct_fork_child_ready = fn;
}
void ct_linux_preload_fork_begins(int parent_single)
    __attribute__((visibility("hidden")));
void ct_linux_preload_fork_begins(int parent_single) {
  ct_fork_parent_single = parent_single;
  ct_fork_child_pending = 1;
}
/* 1 when the child still has to be made ready; the caller does it. */
int ct_linux_preload_fork_child_take(void) __attribute__((visibility("hidden")));
int ct_linux_preload_fork_child_take(void) {
  int pending = ct_fork_child_pending;
  ct_fork_child_pending = 0;
  return pending;
}

/* Called right before an exec that a hook library passes on leaves this image:
 * what the library's function recorded is written out. */
typedef void (*ct_before_exec_fn)(void);
static ct_before_exec_fn ct_before_exec = NULL;
void ct_linux_preload_register_before_exec(ct_before_exec_fn fn)
    __attribute__((visibility("hidden")));
void ct_linux_preload_register_before_exec(ct_before_exec_fn fn) {
  ct_before_exec = fn;
}

/* A hook library that cannot be followed is an event loss, once per reason. */
typedef void (*ct_next_loss_fn)(const char *what, const char *name);
static ct_next_loss_fn ct_next_loss = NULL;
void ct_linux_preload_register_next_loss(ct_next_loss_fn fn)
    __attribute__((visibility("hidden")));
void ct_linux_preload_register_next_loss(ct_next_loss_fn fn) {
  __atomic_store_n(&ct_next_loss, fn, __ATOMIC_RELEASE);
}
/* Before the hooks are registered: 1 when the monitor shim keeps the loss and
 * reports it with its name at start-up. */
extern int ct_linux_preload_keep_unarmed_loss(const char *what,
                                              const char *name)
    __attribute__((weak, visibility("hidden")));
static void ct_next_report(const char *what, const char *name) {
  ct_next_loss_fn report = __atomic_load_n(&ct_next_loss, __ATOMIC_ACQUIRE);
  if (report == NULL || (ct_linux_preload_unarmed_program_call != NULL &&
                         ct_linux_preload_unarmed_program_call())) {
    if (ct_linux_preload_keep_unarmed_loss != NULL &&
        ct_linux_preload_keep_unarmed_loss(what, name))
      return;
    if (ct_linux_preload_note_unarmed_call != NULL)
      ct_linux_preload_note_unarmed_call();
    return;
  }
  CT_CALL_HOOK((report(what, name), 0));
}

/* The entry of a hook library, taken at its first lookup; 0 when all are
 * taken. A library that was unloaded leaves its entry to one mapped at the
 * same place, which fills it again. */
static int ct_next_library_index(const void *map) {
  for (int i = 1; i <= CT_NEXT_LIBRARIES; ++i) {
    const void *seen = NULL;
    const int fresh = __atomic_compare_exchange_n(&ct_next_library[i].map, &seen,
        map, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    if (!fresh && seen != map) continue;
    ct_next_fill(i, map);
    const char *gap = fresh && ct_linux_preload_late_hook_gap != NULL ?
        ct_linux_preload_late_hook_gap(map) : NULL;
    if (gap != NULL) ct_next_report("loaded later, and not followed through",
                                    gap);
    return i;
  }
  return 0;
}

/* A program call made before the hooks are registered: 1 for the caller to
 * keep (ct_linux_preload_keep_unarmed_call) once it has the result. */
static int ct_unarmed_call_to_keep(void) {
  return ct_linux_preload_keep_unarmed_call != NULL &&
         ct_linux_preload_unarmed_program_call != NULL &&
         ct_linux_preload_unarmed_program_call() &&
         ct_preload_call_before_arming();
}
#define CT_KEEP_UNARMED(type, call, number, a0, a1, a2, a3) \
  if (__builtin_expect(ct_unarmed_call_to_keep(), 0)) { \
    type _kept = (call); \
    int _kept_errno = errno; \
    ct_linux_preload_keep_unarmed_call((number), (long)(a0), (long)(a1), \
        (long)(a2), (long)(a3), _kept < 0 ? -(long)_kept_errno : (long)_kept); \
    errno = _kept_errno; \
    return _kept; \
  }
#ifdef SYS_newfstatat
#define CT_SYS_FSTATAT SYS_newfstatat
#else
#define CT_SYS_FSTATAT SYS_fstatat64
#endif

static int ct_starts_with(const char *value, const char *prefix) {
  return strncmp(value, prefix, strlen(prefix)) == 0;
}

static int ct_env_contains_shim(const char *entry, const char *shim) {
  const char *value = entry + strlen("LD_PRELOAD=");
  return strstr(value, shim) != NULL;
}

void ct_linux_preload_set_shim_env_name(const char *name) {
  ct_linux_preload_shim_env_name = name;
}

/* Only arrays returned as different from the supplied envp are owned.
 * Entry strings borrowed from envp/environ are never freed. */
typedef struct ct_owned_env {
  /* The preload entry and up to CT_CAPTURE_SEED_COUNT seeds (8), with room. */
  char *owned[10];
  size_t ownedCount;
  char **parent;
  char *entries[];
} ct_owned_env;
static char **ct_alloc_env(size_t count) {
  if (count > (SIZE_MAX - sizeof(ct_owned_env)) / sizeof(char *)) return NULL;
  ct_owned_env *owner = calloc(1, sizeof(ct_owned_env) + count * sizeof(char *));
  return owner != NULL ? owner->entries : NULL;
}
static ct_owned_env *ct_env_owner(char **entries) {
  return (ct_owned_env *)((char *)entries - offsetof(ct_owned_env, entries));
}
void ct_linux_preload_free_owned_env(char **entries, char *const original[]) {
  if (entries == NULL || entries == original) return;
  if (entries == ct_exec_env_pending) {
    ct_exec_env_pending = NULL;
    ct_exec_env_pending_pid = 0;
  }
  ct_owned_env *owner = ct_env_owner(entries);
  for (size_t i = 0; i < owner->ownedCount; ++i) free(owner->owned[i]);
  if (owner->parent != NULL) ct_linux_preload_free_owned_env(owner->parent, NULL);
  free(owner);
}

/* Explicit child routes are never combined with a parent's capture route. */
/* REPRO_MONITOR_SETTINGS names the launcher's settings file
 * (io_mon/monitor_settings), which is where the child's shim takes its
 * capture values from; the others still route the records. */
#define CT_CAPTURE_SEED_COUNT 8
static const char *ct_capture_seed_names[CT_CAPTURE_SEED_COUNT] = {
  "REPRO_MONITOR_FRAGMENT_DIR", "REPRO_MONITOR_SESSION",
  "REPRO_MONITOR_SHIM_LIB", "REPRO_MONITOR_INTEREST",
  "REPRO_MONITOR_EVIDENCE", "REPRO_MONITOR_DEP_SHM",
  "REPRO_MONITOR_COLLECTION_EVIDENCE", "REPRO_MONITOR_SETTINGS"
};

/* This process's own run, as its shim took it from the launcher's settings
 * at init (`ct_linux_preload_set_own_route`); never this process's current
 * environment, which the program rewrites (coreutils `env -i` clears its own
 * `environ` before the exec). Empty until init has run. */
static char ct_own_fragment[4096], ct_own_session[256], ct_own_settings[4096];

void ct_linux_preload_set_own_route(const char *fragment, const char *session,
                                    const char *settings) {
  ct_own_fragment[0] = ct_own_session[0] = ct_own_settings[0] = '\0';
  if (fragment == NULL || session == NULL || settings == NULL) return;
  if (strlen(fragment) >= sizeof ct_own_fragment ||
      strlen(session) >= sizeof ct_own_session ||
      strlen(settings) >= sizeof ct_own_settings) return;
  strcpy(ct_own_fragment, fragment);
  strcpy(ct_own_session, session);
  strcpy(ct_own_settings, settings);
}

static int ct_child_env_has(char *const source[], const char *name) {
  size_t n = strlen(name);
  for (char *const *it = source; *it != NULL; ++it)
    if (strncmp(*it, name, n) == 0 && (*it)[n] == '=') return 1;
  return 0;
}

/* The value of the first `name=` entry of `source`, or NULL. */
static const char *ct_child_env_value(char *const source[], const char *name) {
  size_t n = strlen(name);
  for (char *const *it = source; *it != NULL; ++it)
    if (strncmp(*it, name, n) == 0 && (*it)[n] == '=') return *it + n + 1;
  return NULL;
}

/* "REPRO_MONITOR_SETTINGS=<this run's file>", malloc'd, for a child given
 * this process's own route explicitly but no settings (a sandbox that clears
 * the environment and sets the route again, as coreutils `env -i` or
 * `bwrap --clearenv --setenv` do): it stays in this run, so it is given the
 * run's settings and nothing else. NULL for any other child. Compared with
 * the route the shim took from the launcher's settings at init, never with
 * this process's current environment, which such a sandbox has cleared. */
static char *ct_own_settings_seed(char *const source[]) {
  if (ct_linux_preload_shim_env_name == NULL ||
      strcmp(ct_linux_preload_shim_env_name, "REPRO_MONITOR_SHIM_LIB") != 0 ||
      ct_own_fragment[0] == '\0' || ct_own_session[0] == '\0' ||
      ct_own_settings[0] == '\0' ||
      ct_child_env_has(source, "REPRO_MONITOR_SETTINGS")) return NULL;
  const char *childFragment = ct_child_env_value(source, "REPRO_MONITOR_FRAGMENT_DIR");
  const char *childSession = ct_child_env_value(source, "REPRO_MONITOR_SESSION");
  if (childFragment == NULL || childSession == NULL ||
      strcmp(childFragment, ct_own_fragment) != 0 ||
      strcmp(childSession, ct_own_session) != 0) return NULL;
  size_t size = strlen("REPRO_MONITOR_SETTINGS=") + strlen(ct_own_settings) + 1;
  char *seed = (char *)malloc(size);
  if (seed != NULL) snprintf(seed, size, "REPRO_MONITOR_SETTINGS=%s", ct_own_settings);
  return seed;
}

/* `envp` (or `environ`) with only the settings seed added, for a child this
 * process injects no shim into; `envp` itself when no seed is due. */
static char **ct_env_with_own_settings(char *const envp[], char *const source[]) {
  char *seed = ct_own_settings_seed(source);
  if (seed == NULL) return (char **)envp;
  size_t count = 0;
  for (char *const *it = source; *it != NULL; ++it) ++count;
  char **result = ct_alloc_env(count + 2);
  if (result == NULL) { free(seed); return (char **)envp; }
  ct_owned_env *owner = ct_env_owner(result);
  owner->owned[owner->ownedCount++] = seed;
  size_t index = 0;
  for (char *const *it = source; *it != NULL; ++it) result[index++] = *it;
  result[index++] = seed;
  result[index] = NULL;
  return result;
}

/* The shim a child's LD_PRELOAD must carry, or NULL when this process injects
 * none. Normally this process's own shim. A child given a complete explicit
 * route into another run (an inner monitor's: REPRO_MONITOR_FRAGMENT_DIR and
 * REPRO_MONITOR_SESSION non-empty, the session not this process's own) that
 * names its own REPRO_MONITOR_SHIM_LIB is recorded by that run alone, through
 * that shim: adding this process's shim as well would load a second, distinct
 * image into it, and as the first preload that image would own the child's
 * symbols and record the inner run in its place. The enclosing run sees such
 * a child through the nested handoff, not through its own shim. A child that
 * stays in this process's run keeps this process's shim, whatever shim its
 * environment names. */
static const char *ct_linux_preload_injected_shim(char *const source[]) {
  if (ct_linux_preload_shim_env_name == NULL ||
      ct_linux_preload_shim_env_name[0] == '\0') return NULL;
  const char *own = getenv(ct_linux_preload_shim_env_name);
  if (own == NULL || own[0] == '\0') return NULL;
  if (source == NULL ||
      strcmp(ct_linux_preload_shim_env_name, "REPRO_MONITOR_SHIM_LIB") != 0)
    return own;
  const char *fragment = ct_child_env_value(source, "REPRO_MONITOR_FRAGMENT_DIR");
  const char *session = ct_child_env_value(source, "REPRO_MONITOR_SESSION");
  const char *requested = ct_child_env_value(source, "REPRO_MONITOR_SHIM_LIB");
  const char *own_session = getenv("REPRO_MONITOR_SESSION");
  if (fragment != NULL && fragment[0] != '\0' &&
      session != NULL && session[0] != '\0' &&
      (own_session == NULL || strcmp(session, own_session) != 0) &&
      requested != NULL && requested[0] != '\0')
    return requested;
  return own;
}

/* Report malformed routing to the active parent; application syscalls still
 * execute. Complete child routes are left to the existing nested handoff. */
int ct_linux_preload_child_capture_route_status(char *const envp[]) {
  if (ct_linux_preload_shim_env_name == NULL ||
      strcmp(ct_linux_preload_shim_env_name, "REPRO_MONITOR_SHIM_LIB") != 0) return 0;
  char *const *source = envp != NULL ? envp : environ;
  if (source == NULL) return 0;
  unsigned counts[CT_CAPTURE_SEED_COUNT] = {0};
  const char *values[CT_CAPTURE_SEED_COUNT] = {0};
  for (char *const *it = source; *it != NULL; ++it) {
    for (size_t i = 0; i < CT_CAPTURE_SEED_COUNT; ++i) {
      size_t n = strlen(ct_capture_seed_names[i]);
      if (strncmp(*it, ct_capture_seed_names[i], n) == 0 && (*it)[n] == '=') {
        if (++counts[i] > 1) return 1;
        values[i] = *it + n + 1;
      }
    }
  }
  if ((counts[0] != 0) != (counts[1] != 0)) return 2;
  if (counts[0] != 0) {
    if (values[0][0] == '\0' || values[1][0] == '\0') return 3;
    if (strpbrk(values[1], " \t\r\n") != NULL) return 4;
  } else {
    const char *fragment = getenv("REPRO_MONITOR_FRAGMENT_DIR");
    const char *session = getenv("REPRO_MONITOR_SESSION");
    int hasFragment = fragment != NULL && fragment[0] != '\0';
    int hasSession = session != NULL && session[0] != '\0';
    if (hasFragment != hasSession) return 5;
    if (hasFragment && hasSession) {
      for (size_t i = 2; i < CT_CAPTURE_SEED_COUNT; ++i) {
        const char *parent = getenv(ct_capture_seed_names[i]);
        if (counts[i] != 0 && (parent == NULL || strcmp(values[i], parent) != 0)) return 6;
      }
    }
  }
  return 0;
}

char **ct_linux_preload_env_with_preload(char *const envp[]) {
  char *const *source = envp != NULL ? envp : environ;
  if (source == NULL) return (char **)envp;
  const char *shim = ct_linux_preload_injected_shim(source);
  if (shim == NULL) return ct_env_with_own_settings(envp, source);

  const char *existing = NULL;
  size_t count = 0;
  for (char *const *it = source; *it != NULL; ++it) {
    if (ct_starts_with(*it, "LD_PRELOAD=")) existing = *it;
    else ++count;
  }
  /* This helper also serves other shim families; only the monitor's declared
   * constructor may propagate its capture controls. An explicit route, even
   * partial, stays untouched and must pass the actual capture protocol. */
  int inherit = strcmp(ct_linux_preload_shim_env_name,
                       "REPRO_MONITOR_SHIM_LIB") == 0 &&
    !ct_child_env_has(source, "REPRO_MONITOR_FRAGMENT_DIR") &&
    !ct_child_env_has(source, "REPRO_MONITOR_SESSION");
  char *seeds[CT_CAPTURE_SEED_COUNT] = {0};
  size_t seedCount = 0;
  if (inherit) {
    const char *fragment = getenv("REPRO_MONITOR_FRAGMENT_DIR");
    const char *session = getenv("REPRO_MONITOR_SESSION");
    inherit = fragment != NULL && fragment[0] != '\0' &&
              session != NULL && session[0] != '\0';
  }
  /* A child given this process's own route explicitly (a sandbox that clears
   * the environment and sets the route again) stays in this run: it is given
   * the settings file of this run as well, which it would otherwise lack, and
   * nothing else. A different route is another run's, and is left alone. */
  if (!inherit) {
    char *seed = ct_own_settings_seed(source);
    if (seed != NULL) seeds[seedCount++] = seed;
  }
  if (inherit) {
    for (size_t i = 0; i < CT_CAPTURE_SEED_COUNT; ++i) {
      const char *name = ct_capture_seed_names[i];
      const char *value = getenv(name);
      if (ct_child_env_has(source, name) || value == NULL) continue;
      size_t size = strlen(name) + strlen(value) + 2;
      seeds[seedCount] = (char *)malloc(size);
      if (seeds[seedCount] == NULL) goto seed_failure;
      snprintf(seeds[seedCount], size, "%s=%s", name, value);
      ++seedCount;
    }
  }
  if (existing != NULL && ct_env_contains_shim(existing, shim) &&
      seedCount == 0) return (char **)envp;
  const char *existingValue = existing != NULL ? existing + 11 : "";
  int already = existing != NULL && ct_env_contains_shim(existing, shim);
  size_t size = already ? strlen(existing) + 1 :
    strlen("LD_PRELOAD=") + strlen(shim) + strlen(existingValue) + 2;
  char *entry = (char *)malloc(size);
  if (entry == NULL) goto seed_failure;
  if (already) snprintf(entry, size, "%s", existing);
  else if (existingValue[0] != '\0')
    snprintf(entry, size, "LD_PRELOAD=%s:%s", shim, existingValue);
  else snprintf(entry, size, "LD_PRELOAD=%s", shim);
  char **result = ct_alloc_env(count + seedCount + 2);
  if (result == NULL) { free(entry); goto seed_failure; }
  ct_owned_env *owner = ct_env_owner(result);
  owner->owned[owner->ownedCount++] = entry;
  for (size_t i = 0; i < seedCount; ++i) owner->owned[owner->ownedCount++] = seeds[i];
  size_t index = 0;
  for (char *const *it = source; *it != NULL; ++it)
    if (!ct_starts_with(*it, "LD_PRELOAD=")) result[index++] = *it;
  result[index++] = entry;
  for (size_t i = 0; i < seedCount; ++i) result[index++] = seeds[i];
  result[index] = NULL;
  return result;
seed_failure:
  for (size_t i = 0; i < seedCount; ++i) free(seeds[i]);
  return (char **)envp;
}

/* Exec-generation identity — build the
 * child environment for an exec: inject LD_PRELOAD=shim (exactly like
 * ct_linux_preload_env_with_preload) AND set REPRO_MONITOR_EXEC_GEN=<nextGen>,
 * REPLACING any value inherited from the current incarnation.
 *
 * The generation exists so that two consecutive process-starts on the SAME
 * pid whose /proc/self/exe is byte-identical (the Nix gcc/rustc bash-wrapper
 * that re-execs the real compiler in-place) land as DISTINCT dep-set elements.
 * Without it the second, byte-identical process-start is deduped at the source
 * and the completeness accounting sees execs>=starts -> mrEventLoss ->
 * mcIncomplete for every Nix-toolchain build. The child reads this value in
 * its preload constructor and appends it to its own set-element identity.
 *
 * It does NOT touch the process's own `environ`: the PATH-searching exec
 * family is handed the array this returns instead (see
 * ct_linux_preload_dispatch_execvp). A previous version bumped `environ` with
 * an array from the shim's private heap, which handed the host an `environ`
 * its own allocator never allocated.
 *
 * Returns a freshly malloc'd, NULL-terminated array (leaked into the exec —
 * the kernel reclaims the pages when the image is replaced) or the plain
 * preload array on allocation failure. A stale generation can only ever cause
 * an over-conservative mcIncomplete, never a false mcComplete. */
char **ct_linux_preload_env_with_exec_gen(char *const envp[], long nextGen) {
  /* A newly declared public capture root has a distinct complete route and
   * an explicit zero incarnation. Do not carry its enclosing observer's exec
   * generation into that new route. Same-route descendants still advance. */
  const char *child_session = NULL, *child_generation = NULL, *child_fragment = NULL;
  unsigned session_count = 0, generation_count = 0, fragment_count = 0;
  if (envp != NULL) for (char *const *it = envp; *it != NULL; ++it) {
    if (ct_starts_with(*it, "REPRO_MONITOR_FRAGMENT_DIR=")) {
      child_fragment = *it + strlen("REPRO_MONITOR_FRAGMENT_DIR="); ++fragment_count;
    }
    if (ct_starts_with(*it, "REPRO_MONITOR_SESSION=")) {
      child_session = *it + strlen("REPRO_MONITOR_SESSION="); ++session_count;
    }
    if (ct_starts_with(*it, "REPRO_MONITOR_EXEC_GEN=")) {
      child_generation = *it + strlen("REPRO_MONITOR_EXEC_GEN="); ++generation_count;
    }
  }
  const char *parent_session = getenv("REPRO_MONITOR_SESSION");
  if (ct_linux_preload_shim_env_name != NULL &&
      strcmp(ct_linux_preload_shim_env_name, "REPRO_MONITOR_SHIM_LIB") == 0 &&
      fragment_count == 1 && child_fragment[0] != '\0' &&
      session_count == 1 && generation_count == 1 &&
      child_session[0] != '\0' && parent_session != NULL &&
      strcmp(child_session, parent_session) != 0 &&
      strcmp(child_generation, "0") == 0 &&
      ct_linux_preload_child_capture_route_status(envp) == 0)
    nextGen = 0;
  char genValue[32];
  snprintf(genValue, sizeof(genValue), "%ld", nextGen);
  size_t genEntryLen = strlen("REPRO_MONITOR_EXEC_GEN=") + strlen(genValue) + 1;

  /* The same shim ct_linux_preload_env_with_preload injects, so the entry
   * rebuilt below keeps what it prepared. */
  const char *shim =
    ct_linux_preload_injected_shim(envp != NULL ? envp : environ);

  char **prepared = ct_linux_preload_env_with_preload(envp);
  char *const *source = prepared != NULL ? prepared : environ;

  int count = 0;
  const char *existingPreload = NULL;
  if (source != NULL) {
    for (char *const *it = source; *it != NULL; it++) {
      if (ct_starts_with(*it, "LD_PRELOAD=")) {
        existingPreload = *it;
      } else if (ct_starts_with(*it, "REPRO_MONITOR_EXEC_GEN=")) {
        /* dropped — re-emitted with nextGen below */
      } else {
        count++;
      }
    }
  }

  /* LD_PRELOAD entry: keep the caller's value, prepend the shim if absent. */
  char *preloadEntry = NULL;
  if (shim != NULL) {
    const char *existingValue =
      existingPreload != NULL ? existingPreload + strlen("LD_PRELOAD=") : "";
    if (existingPreload != NULL && strstr(existingValue, shim) != NULL) {
      size_t n = strlen(existingPreload) + 1;
      preloadEntry = (char *)malloc(n);
      if (preloadEntry != NULL) memcpy(preloadEntry, existingPreload, n);
    } else {
      size_t entryLen = strlen("LD_PRELOAD=") + strlen(shim) + 1;
      if (existingValue[0] != '\0') entryLen += 1 + strlen(existingValue);
      preloadEntry = (char *)malloc(entryLen);
      if (preloadEntry != NULL) {
        if (existingValue[0] != '\0')
          snprintf(preloadEntry, entryLen, "LD_PRELOAD=%s:%s", shim, existingValue);
        else
          snprintf(preloadEntry, entryLen, "LD_PRELOAD=%s", shim);
      }
    }
  } else if (existingPreload != NULL) {
    size_t n = strlen(existingPreload) + 1;
    preloadEntry = (char *)malloc(n);
    if (preloadEntry != NULL) memcpy(preloadEntry, existingPreload, n);
  }

  char *genEntry = (char *)malloc(genEntryLen);
  if (genEntry != NULL)
    snprintf(genEntry, genEntryLen, "REPRO_MONITOR_EXEC_GEN=%s", genValue);

  if (genEntry == NULL || (existingPreload != NULL && preloadEntry == NULL)) {
    free(preloadEntry);
    free(genEntry);
    return prepared;
  }

  int extra = 1 /* gen */ + (preloadEntry != NULL ? 1 : 0);
  char **result =
    ct_alloc_env((size_t)count + (size_t)extra + 1);
  if (result == NULL) {
    free(preloadEntry);
    free(genEntry);
    return prepared;
  }
  ct_owned_env *owner = ct_env_owner(result);
  if (preloadEntry != NULL) owner->owned[owner->ownedCount++] = preloadEntry;
  owner->owned[owner->ownedCount++] = genEntry;
  if (prepared != NULL && prepared != envp) owner->parent = prepared;
  int index = 0;
  if (source != NULL) {
    /* Kept entries are borrowed pointers into `source`; only the entries
     * this function allocated are owned (and freed by
     * ct_linux_preload_free_owned_env if the exec fails). */
    for (char *const *it = source; *it != NULL; it++) {
      if (ct_starts_with(*it, "LD_PRELOAD=")) continue;
      if (ct_starts_with(*it, "REPRO_MONITOR_EXEC_GEN=")) continue;
      result[index++] = *it;
    }
  }
  if (preloadEntry != NULL) result[index++] = preloadEntry;
  result[index++] = genEntry;
  result[index] = NULL;
  return result;
}

/* ct_linux_preload_env_with_exec_gen for an exec hook: the preparation is
 * also remembered as outstanding until the hook frees it (exec failed) or the
 * process image is replaced; see ct_exec_env_pending. */
char **ct_linux_preload_exec_env_prepare(char *const envp[], long nextGen) {
  ct_release_orphaned_exec_env();
  char **prepared = ct_linux_preload_env_with_exec_gen(envp, nextGen);
  if (prepared != NULL && prepared != (char **)envp) {
    ct_exec_env_pending = prepared;
    ct_exec_env_pending_pid = ct_exec_guard_raw_pid();
  }
  return prepared;
}

void ct_linux_preload_register_open_hook(ct_open_hook_fn hook) { ct_open_hook = hook; }
void ct_linux_preload_register_open64_hook(ct_open_hook_fn hook) { ct_open64_hook = hook; }
void ct_linux_preload_register_openat_hook(ct_openat_hook_fn hook) { ct_openat_hook = hook; }
void ct_linux_preload_register_openat64_hook(ct_openat_hook_fn hook) { ct_openat64_hook = hook; }
void ct_linux_preload_register_close_hook(ct_close_hook_fn hook) { ct_close_hook = hook; }
void ct_linux_preload_register_read_hook(ct_read_hook_fn hook) { ct_read_hook = hook; }
void ct_linux_preload_register_pread_hook(ct_pread_hook_fn hook) { ct_pread_hook = hook; }
void ct_linux_preload_register_readv_hook(ct_readv_hook_fn hook) { ct_readv_hook = hook; }
void ct_linux_preload_register_preadv_hook(ct_preadv_hook_fn hook) { ct_preadv_hook = hook; }
void ct_linux_preload_register_write_hook(ct_write_hook_fn hook) { ct_write_hook = hook; }
void ct_linux_preload_register_stat_hook(ct_stat_hook_fn hook) { ct_stat_hook = hook; }
void ct_linux_preload_register_lstat_hook(ct_stat_hook_fn hook) { ct_lstat_hook = hook; }
void ct_linux_preload_register_opendir_hook(ct_opendir_hook_fn hook) { ct_opendir_hook = hook; }
void ct_linux_preload_register_readdir_hook(ct_readdir_hook_fn hook) { ct_readdir_hook = hook; }
void ct_linux_preload_register_closedir_hook(ct_closedir_hook_fn hook) { ct_closedir_hook = hook; }
void ct_linux_preload_register_fopen_hook(ct_fopen_hook_fn hook) { ct_fopen_hook = hook; }
void ct_linux_preload_register_fopen64_hook(ct_fopen_hook_fn hook) { ct_fopen64_hook = hook; }
void ct_linux_preload_register_fread_hook(ct_fread_hook_fn hook) { ct_fread_hook = hook; }
void ct_linux_preload_register_fclose_hook(ct_fclose_hook_fn hook) { ct_fclose_hook = hook; }
void ct_linux_preload_register_connect_hook(ct_connect_hook_fn hook) { ct_connect_hook = hook; }
void ct_linux_preload_register_pipe_hook(ct_pipe_hook_fn hook) { ct_pipe_hook = hook; }
void ct_linux_preload_register_reaped_hook(ct_reaped_hook_fn hook) {
  ct_reaped_hook = hook;
}
void ct_linux_preload_register_pipe2_hook(ct_pipe2_hook_fn hook) { ct_pipe2_hook = hook; }
void ct_linux_preload_register_socketpair_hook(ct_socketpair_hook_fn hook) { ct_socketpair_hook = hook; }
void ct_linux_preload_register_sendfile_hook(ct_sendfile_hook_fn hook) { ct_sendfile_hook = hook; }
void ct_linux_preload_register_copy_file_range_hook(ct_copy_file_range_hook_fn hook) { ct_copy_file_range_hook = hook; }
void ct_linux_preload_register_splice_hook(ct_splice_hook_fn hook) { ct_splice_hook = hook; }
void ct_linux_preload_register_link_hook(ct_link_hook_fn hook) { ct_link_hook = hook; }
void ct_linux_preload_register_linkat_hook(ct_linkat_hook_fn hook) { ct_linkat_hook = hook; }
void ct_linux_preload_register_rename_hook(ct_rename_hook_fn hook) { ct_rename_hook = hook; }
void ct_linux_preload_register_renameat_hook(ct_renameat_hook_fn hook) { ct_renameat_hook = hook; }
void ct_linux_preload_register_renameat2_hook(ct_renameat2_hook_fn hook) { ct_renameat2_hook = hook; }
void ct_linux_preload_register_dlopen_hook(ct_dlopen_hook_fn hook) { ct_dlopen_hook = hook; }
void ct_linux_preload_register_dlmopen_hook(ct_dlmopen_hook_fn hook) { ct_dlmopen_hook = hook; }
void ct_linux_preload_register_dlsym_hook(ct_dlsym_hook_fn hook) { ct_dlsym_hook = hook; }
void ct_linux_preload_register_mmap_hook(ct_mmap_hook_fn hook) { ct_mmap_hook = hook; }
void ct_linux_preload_register_mprotect_hook(ct_mprotect_hook_fn hook) { ct_mprotect_hook = hook; }
void ct_linux_preload_register_munmap_hook(ct_munmap_hook_fn hook) { ct_munmap_hook = hook; }
void ct_linux_preload_register_mremap_hook(ct_mremap_hook_fn hook) { ct_mremap_hook = hook; }
void ct_linux_preload_register_getenv_hook(ct_getenv_hook_fn hook) { ct_getenv_hook = hook; }
void ct_linux_preload_register_uname_hook(ct_uname_hook_fn hook) { ct_uname_hook = hook; }
void ct_linux_preload_register_sysconf_hook(ct_sysconf_hook_fn hook) { ct_sysconf_hook = hook; }
void ct_linux_preload_register_clock_gettime_hook(ct_clock_gettime_hook_fn hook) { ct_clock_gettime_hook = hook; }
void ct_linux_preload_register_gettimeofday_hook(ct_gettimeofday_hook_fn hook) { ct_gettimeofday_hook = hook; }
void ct_linux_preload_register_time_hook(ct_time_hook_fn hook) { ct_time_hook = hook; }
void ct_linux_preload_register_getrandom_hook(ct_getrandom_hook_fn hook) { ct_getrandom_hook = hook; }
void ct_linux_preload_register_getentropy_hook(ct_getentropy_hook_fn hook) { ct_getentropy_hook = hook; }
void ct_linux_preload_register_arc4random_hook(ct_arc4random_hook_fn hook) { ct_arc4random_hook = hook; }
void ct_linux_preload_register_arc4random_buf_hook(ct_arc4random_buf_hook_fn hook) { ct_arc4random_buf_hook = hook; }
void ct_linux_preload_register_arc4random_uniform_hook(ct_arc4random_uniform_hook_fn hook) { ct_arc4random_uniform_hook = hook; }
void ct_linux_preload_register_fork_hook(ct_fork_hook_fn hook) { ct_fork_hook = hook; }
void ct_linux_preload_register_execve_hook(ct_execve_hook_fn hook) { ct_execve_hook = hook; }
void ct_linux_preload_register_posix_spawn_hook(ct_posix_spawn_hook_fn hook) { ct_posix_spawn_hook = hook; }
void ct_linux_preload_register_posix_spawnp_hook(ct_posix_spawn_hook_fn hook) { ct_posix_spawnp_hook = hook; }
void ct_linux_preload_register_pidfd_spawn_hook(ct_posix_spawn_hook_fn hook) { ct_pidfd_spawn_hook = hook; }
void ct_linux_preload_register_pidfd_spawnp_hook(ct_posix_spawn_hook_fn hook) { ct_pidfd_spawnp_hook = hook; }
void ct_linux_preload_register_wordexp_hook(ct_wordexp_hook_fn hook) { ct_wordexp_hook = hook; }
void ct_linux_preload_register_exit_hook(ct_exit_hook_fn hook) { ct_exit_hook = hook; }
void ct_linux_preload_register_raw_syscall_hook(ct_raw_syscall_hook_fn hook) {
  __atomic_store_n(&ct_raw_user_hook, hook, __ATOMIC_RELEASE);
  __atomic_store_n(&ct_raw_syscall_hook, hook != NULL ? ct_raw_dispatch : NULL,
                    __ATOMIC_RELEASE);
}

void ct_linux_preload_real_exit(int status) __attribute__((noreturn));
void ct_linux_preload_real_exit(int status) {
#ifdef SYS_exit_group
  syscall(SYS_exit_group, status);
#endif
  syscall(SYS_exit, status);
  __builtin_unreachable();
}

/* Raw (un-interposed) syscall entry, returning the kernel's -errno
 * convention directly -- the convention every caller below tests against.
 *
 * It must NOT fall back to libc syscall(2). shim/linux_preload.nim DEFINES
 * long syscall(long, ...) with default visibility -- that is the LD_PRELOAD
 * interposer for libc's syscall. Since this shim is preloaded it is first in
 * the lookup scope, so a call to syscall from anywhere inside it binds back to
 * that interposer: unbounded recursion in every monitored process.
 *
 * The instruction itself is issued by a hand-written function, never by C
 * with an inline syscall instruction. The syscall(2) replacement below
 * forwards clone and clone3 through here, and a CLONE_VM child with a new
 * stack resumes after the instruction with its own stack pointer but the
 * parent's frame registers; whatever runs between the instruction and the
 * return runs in both, in one address space. A C body stored its result into
 * the parent's frame at -O0 (x86-64, a SIGSEGV at address 0 in the parent),
 * or restored sp from the parent's frame pointer at every level (32-bit ARM).
 *
 *   x86-64 and 32-bit ARM: nim-stackable-hooks' stackable_linux_raw_syscall6
 *     (see the extern block above for why it exists on exactly these two).
 *   aarch64: ct_linux_aarch64_raw_syscall6 below, the same shape as glibc's
 *     sysdeps/unix/sysv/linux/aarch64/syscall.S: number in x8, args in
 *     x0-x5, svc #0, result in x0; nothing touches memory between svc and
 *     ret. It is hidden: shim/linux_preload.nim, linked into the same image,
 *     is its only other user. bti c (a hint) is emitted only for a
 *     branch-protected build, whose objects are marked BTI-compatible. */
#if defined(__aarch64__)
long ct_linux_aarch64_raw_syscall6(long nr, long a1, long a2, long a3,
                                   long a4, long a5, long a6)
    __attribute__((visibility("hidden")));
__asm__(
  ".text\n"
  ".p2align 2\n"
  ".globl ct_linux_aarch64_raw_syscall6\n"
  ".hidden ct_linux_aarch64_raw_syscall6\n"
  ".type  ct_linux_aarch64_raw_syscall6, %function\n"
  "ct_linux_aarch64_raw_syscall6:\n"
  "    .cfi_startproc\n"
#if defined(__ARM_FEATURE_BTI_DEFAULT) && __ARM_FEATURE_BTI_DEFAULT
  "    hint  #34\n"
#endif
  "    mov   x8, x0\n"
  "    mov   x0, x1\n"
  "    mov   x1, x2\n"
  "    mov   x2, x3\n"
  "    mov   x3, x4\n"
  "    mov   x4, x5\n"
  "    mov   x5, x6\n"
  "    svc   #0\n"
  "    ret\n"
  "    .cfi_endproc\n"
  ".size ct_linux_aarch64_raw_syscall6, .-ct_linux_aarch64_raw_syscall6\n"
);
#endif

static long ct_raw_syscall6(long nr, long a1, long a2, long a3, long a4,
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

static long ct_linux_preload_raw_syscall6(long nr, long a1, long a2, long a3,
                                          long a4, long a5, long a6) {
  long result = ct_raw_syscall6(nr, a1, a2, a3, a4, a5, a6);
  if (result < 0 && result >= -4095) {
    errno = (int)-result;
    return -1;
  }
  return result;
}

/* Defined in assembly (linux_syscall_replacement_front.c): the front of
 * ct_linux_preload_syscall_body below. */
long ct_linux_preload_syscall_replacement(long nr, long a1, long a2, long a3,
                                          long a4, long a5, long a6)
    __attribute__((visibility("default")));
/* This protocol deliberately does not accept an arbitrary existing jump.
 * Both its destination and the owner ABI must resolve inside the same loaded
 * DSO; the owner then independently checks its live target/replacement pair. */
/* Decode the replacement address embedded in an installed syscall-wrapper body
 * patch, per architecture. x86-64: `ff 25 00 00 00 00 <abs64>`. 32-bit ARM:
 * `ldr pc,[pc,#-4]` (0xe51ff004) followed by `<abs32>` (see the ARM
 * `{.emit.}` block in nim-stackable-hooks). Returns 1 and *out on a match. */
static int ct_raw_decode_jump_target(void *target, void **out) {
  if (target == NULL || out == NULL) return 0;
#if defined(__x86_64__)
  static const unsigned char prefix[6] = {0xff, 0x25, 0, 0, 0, 0};
  if (memcmp(target, prefix, sizeof(prefix)) != 0) return 0;
  void *a = NULL;
  memcpy(&a, (unsigned char *)target + 6, sizeof(a));
  *out = a;
  return 1;
#elif defined(__arm__)
  uint32_t ins;
  memcpy(&ins, target, 4);
  if (ins != 0xe51ff004u) return 0;
  uint32_t a;
  memcpy(&a, (unsigned char *)target + 4, 4);
  *out = (void *)(uintptr_t)a;
  return 1;
#else
  (void)out;
  return 0;
#endif
}

static int ct_raw_patch_matches(void *target, void *replacement) {
#if defined(__x86_64__) || defined(__arm__)
  void *actual = NULL;
  if (target == NULL || replacement == NULL) return 0;
  if (!ct_raw_decode_jump_target(target, &actual)) return 0;
  return actual == replacement;
#else
  return 0;
#endif
}

/* Fixed source-owned POD lock: child reset has no opaque pthread layout.
 * Wait through a raw futex, not a CPU spin or a monitored libc syscall. */
static int ct_raw_subscribers_lock(void) {
  for (;;) {
    int empty = 0;
    if (__atomic_compare_exchange_n(&ct_raw_subscriber_lock, &empty, 1, 0,
          __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return 1;
    long waited = ct_raw_syscall6(SYS_futex, (long)&ct_raw_subscriber_lock,
                                  FUTEX_WAIT_PRIVATE, 1, 0, 0, 0);
    if (waited < 0 && waited != -EINTR && waited != -EAGAIN) return 0;
  }
}

static void ct_raw_subscribers_unlock(void) {
  __atomic_store_n(&ct_raw_subscriber_lock, 0, __ATOMIC_RELEASE);
  (void)ct_raw_syscall6(SYS_futex, (long)&ct_raw_subscriber_lock,
                        FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
}

/* NO LOADER CALL THAT NAMES A FILE BEFORE THE C RUNTIME IS INITIALISED. When
 * the loader initialises the shim first (shim/linux_preload.nim, "THE FIRST
 * INITIALIZER"), the C runtime is initialised after it. A dlopen of a named
 * object, RTLD_NOLOAD included, makes glibc run the initializers still due
 * for that object and its dependencies (elf/dl-open.c, `dl_open_worker`),
 * and passes them the argument vector libc keeps, which is not set yet. The C
 * runtime would then be initialised with argc 0 and argv NULL, and never
 * again: `program_invocation_name` stays empty, and every library the
 * program loads later gets a NULL argv in its constructor (measured with
 * glibc 2.38, 2.42 and 2.44; test_io_mon_first_initializer). So the shim's
 * own initialisation makes no such call when this is 1. dlopen(NULL) and
 * dlsym run no initializer. Weak: a hook library that builds this runtime
 * without the shim has no such constructor. */
extern int repro_linux_c_runtime_uninitialized(void) __attribute__((weak));
static int ct_c_runtime_uninitialized_at_start(void) {
  return repro_linux_c_runtime_uninitialized != NULL &&
         repro_linux_c_runtime_uninitialized();
}

int ct_linux_preload_raw_owner_prepare(void) {
  if (__atomic_load_n(&ct_raw_self_handle, __ATOMIC_ACQUIRE) != NULL) return 1;
  /* The handle only keeps this image from being unloaded. A shim that can be
   * initialised first is linked `-z nodelete` as well (linux_preload.nim.cfg),
   * so it needs none (and may not ask for one, above). */
  if (ct_c_runtime_uninitialized_at_start()) {
    if (pthread_atfork(NULL, NULL, ct_raw_owner_after_fork_child) != 0)
      return 0;
    __atomic_store_n(&ct_raw_self_handle, (void *)&ct_raw_self_handle,
                     __ATOMIC_RELEASE);
    return 1;
  }
  Dl_info self;
  if (!dladdr((void *)ct_linux_preload_syscall_replacement, &self)) return 0;
  ct_dlopen_real_fn open_fn = (ct_dlopen_real_fn)ct_resolve("dlopen");
  if (open_fn == NULL) return 0;
  void *pin = open_fn(self.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
  if (pin == NULL) return 0;
  if (pthread_atfork(NULL, NULL, ct_raw_owner_after_fork_child) != 0) {
    dlclose(pin);
    return 0;
  }
  void *empty = NULL;
  if (!__atomic_compare_exchange_n(&ct_raw_self_handle, &empty, pin, 0,
        __ATOMIC_RELEASE, __ATOMIC_RELAXED)) dlclose(pin);
  return 1;
}

void ct_linux_preload_raw_owner_commit(void *target) {
  __atomic_store_n(&ct_raw_owner_target, target, __ATOMIC_RELEASE);
}

typedef int (*ct_raw_owner_subscribe_fn)(unsigned long long, void *, void *,
                                        ct_raw_syscall_hook_fn,
                                        ct_raw_enqueue_fn, ct_raw_flush_fn, ct_library_scan_fn);
int ct_linux_preload_raw_owner_subscribe_v2(unsigned long long abi,
    void *target, void *replacement, ct_raw_syscall_hook_fn callback,
    ct_raw_enqueue_fn enqueue, ct_raw_flush_fn flush, ct_library_scan_fn scan)
    __attribute__((visibility("default")));
int ct_linux_preload_raw_owner_subscribe_v2(unsigned long long abi,
    void *target, void *replacement, ct_raw_syscall_hook_fn callback,
    ct_raw_enqueue_fn enqueue, ct_raw_flush_fn flush, ct_library_scan_fn scan) {
  Dl_info owner, subscriber, queue_image, flush_image, scan_image;
  if (abi != CT_RAW_OWNER_ABI_V2) return -1;
  if (callback == NULL || enqueue == NULL || flush == NULL || scan == NULL) return -2;
  if (target != __atomic_load_n(&ct_raw_owner_target, __ATOMIC_ACQUIRE)) return -3;
  if (replacement != (void *)ct_linux_preload_syscall_replacement) return -4;
  if (!ct_raw_patch_matches(target, replacement)) return -5;
  if (!dladdr(replacement, &owner) || !dladdr((void *)callback, &subscriber) ||
      !dladdr((void *)enqueue, &queue_image) ||
      !dladdr((void *)flush, &flush_image) ||
      !dladdr((void *)scan, &scan_image)) return -6;
  if (queue_image.dli_fbase != subscriber.dli_fbase ||
      flush_image.dli_fbase != subscriber.dli_fbase ||
      scan_image.dli_fbase != subscriber.dli_fbase) return -7;
  if (callback == __atomic_load_n(&ct_raw_syscall_hook, __ATOMIC_ACQUIRE))
    return 1;
  /* Resolve and pin outside the table lock: loader constructors may themselves
   * attach a monitor. The lock covers only bounded POD comparisons/publication. */
  ct_dlopen_real_fn open_fn = (ct_dlopen_real_fn)ct_resolve("dlopen");
  if (open_fn == NULL) return 0;
  void *pin = open_fn(subscriber.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
  if (pin == NULL) return 0;
  if (!ct_raw_subscribers_lock()) {
    dlclose(pin);
    return 0;
  }
  int attached = 0;
  int published = 0;
  int empty = -1;
  for (int i = 0; i < CT_RAW_SUBSCRIBER_CAP; ++i) {
    ct_raw_syscall_hook_fn found = __atomic_load_n(&ct_raw_subscribers[i],
                                                  __ATOMIC_ACQUIRE);
    if (found == callback) {
      attached = ct_raw_subscriber_enqueue[i] == enqueue &&
                 ct_raw_subscriber_flush[i] == flush &&
                 ct_library_subscriber_scan[i] == scan;
      empty = -1;
      break;
    }
    if (found == NULL && empty == -1) empty = i;
  }
  if (!attached && empty != -1) {
    ct_raw_subscriber_enqueue[empty] = enqueue;
    ct_raw_subscriber_flush[empty] = flush;
    ct_library_subscriber_scan[empty] = scan;
    __atomic_store_n(&ct_raw_subscribers[empty], callback, __ATOMIC_RELEASE);
    attached = published = 1;
  }
  ct_raw_subscribers_unlock();
  if (!published) dlclose(pin);
  return attached;
}

/* Callbacks are published with their pinned subscriber record. No loader or
 * registration lock is held while an observer enumerates its own link map. */
void ct_linux_preload_library_scan_owner(const char *reason)
    __attribute__((visibility("default")));
void ct_linux_preload_library_scan_owner(const char *reason) {
  int saved_errno = errno;
  ct_library_scan_fn primary = __atomic_load_n(&ct_library_scan, __ATOMIC_ACQUIRE);
  if (primary != NULL) primary(reason);
  for (int i = 0; i < CT_RAW_SUBSCRIBER_CAP; ++i) {
    if (__atomic_load_n(&ct_raw_subscribers[i], __ATOMIC_ACQUIRE) != NULL)
      ct_library_subscriber_scan[i](reason);
  }
  errno = saved_errno;
}
void ct_linux_preload_library_scan_register(ct_library_scan_fn scan) {
  __atomic_store_n(&ct_library_scan, scan, __ATOMIC_RELEASE);
}
void ct_linux_preload_library_scan_all(const char *reason) {
  ct_library_scan_fn owner = __atomic_load_n(&ct_library_owner_scan, __ATOMIC_ACQUIRE);
  if (owner != NULL) owner(reason);
  else ct_linux_preload_library_scan_owner(reason);
}

/* WHO CAN JOIN AN OWNER. This image joins only when the `syscall` entry it
 * resolved (resolveDefaultSymbol, a dlsym(RTLD_DEFAULT) made from inside
 * this image) already carries another image's jump. The shim links with
 * -Bsymbolic (linux_preload.nim.cfg), and glibc answers an RTLD_DEFAULT
 * lookup made from a DT_SYMBOLIC object with that object's own definition
 * first, so every shim image resolves its own `syscall` interposer and
 * patches it. Two shim images in one process therefore each own a patch of
 * their own and neither joins the other (measured at io-mon 3a8cbc3 with two
 * active images: each image's `syscall` jumps into its own replacement, and
 * both report "not-attempted"). Only an image that resolved `syscall`
 * through the global scope, which means one linked without -Bsymbolic,
 * could patch another image's entry. Such builds predate the subscription
 * API, so a join with one fails with "owner-api-unavailable", and the
 * caller reports that its raw-syscall coverage is incomplete. */
int ct_linux_preload_raw_owner_join(void *target) {
#if defined(__x86_64__) || defined(__arm__)
  void *replacement = NULL;
  Dl_info owner, api_image, scan_image;
  ct_raw_owner_join_reason = "target-not-absolute-jump";
  if (!ct_raw_decode_jump_target(target, &replacement)) return 0;
  ct_raw_owner_join_reason = "replacement-image-unavailable";
  if (replacement == NULL || !dladdr(replacement, &owner)) return 0;
  snprintf(ct_raw_owner_join_image, sizeof(ct_raw_owner_join_image), "%s",
           owner.dli_fname == NULL ? "" : owner.dli_fname);
  ct_dlopen_real_fn open_fn = (ct_dlopen_real_fn)ct_resolve("dlopen");
  ct_dlsym_real_fn symbol_fn = (ct_dlsym_real_fn)ct_resolve("dlsym");
  ct_raw_owner_join_reason = "loader-functions-unavailable";
  if (open_fn == NULL || symbol_fn == NULL) return 0;
  void *handle = open_fn(owner.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
  ct_raw_owner_join_reason = "owner-handle-unavailable";
  if (handle == NULL) return 0;
  void *owner_replacement = symbol_fn(handle, "ct_linux_preload_syscall_replacement");
  void *api = symbol_fn(handle, "ct_linux_preload_raw_owner_subscribe_v2");
  void *scan_api = symbol_fn(handle, "ct_linux_preload_library_scan_owner");
  ct_raw_owner_join_reason = "owner-replacement-symbol-mismatch";
  if (owner_replacement != replacement) { dlclose(handle); return 0; }
  ct_raw_owner_join_reason = "owner-api-unavailable";
  if (api == NULL || scan_api == NULL) { dlclose(handle); return 0; }
  ct_raw_owner_join_reason = "owner-api-image-mismatch";
  if (!dladdr(api, &api_image) || api_image.dli_fbase != owner.dli_fbase ||
      !dladdr(scan_api, &scan_image) || scan_image.dli_fbase != owner.dli_fbase) {
    dlclose(handle); return 0;
  }
  ct_raw_owner_join_reason = "owner-rejected-subscription";
  int joined = ((ct_raw_owner_subscribe_fn)api)(CT_RAW_OWNER_ABI_V2, target,
          replacement, __atomic_load_n(&ct_raw_syscall_hook, __ATOMIC_ACQUIRE),
          ct_linux_preload_raw_enqueue_v1, repro_linux_sig_safe_flush,
          __atomic_load_n(&ct_library_scan, __ATOMIC_ACQUIRE));
  if (joined != 1) {
    snprintf(ct_raw_owner_refusal, sizeof(ct_raw_owner_refusal),
              "owner-rejected-subscription:%d", joined);
    ct_raw_owner_join_reason = ct_raw_owner_refusal;
    dlclose(handle); return 0;
  }
  ct_raw_owner_join_reason = "attached";
  ct_raw_owner_handle = handle;
  __atomic_store_n(&ct_library_owner_scan, (ct_library_scan_fn)scan_api, __ATOMIC_RELEASE);
  return 1;
#else
  return 0;
#endif
}

/* Whether a syscall(2) call makes a child that runs on the CALLER'S stack:
 * vfork, or a clone with CLONE_VM and no child stack. Such a call must run
 * no C in the child (linux_syscall_front.h), so both syscall(2) entries --
 * the replacement below and the shim's `syscall` interposer -- send it
 * through their assembly front. Returns the front's kind
 * (CT_SYSCALL_FRONT_*), or CT_SYSCALL_FRONT_ORDINARY. A clone3 is decided by
 * ct_linux_syscall_front_clone3_begin from its copy, never here: this
 * answers CT_SYSCALL_FRONT_ORDINARY for it. */
__attribute__((visibility("hidden"))) int
ct_linux_syscall_shares_callers_stack(long nr, long a1, long a2) {
#ifdef SYS_vfork
  if (nr == SYS_vfork) return CT_SYSCALL_FRONT_VFORK;
#endif
#ifdef SYS_clone
  /* clone(flags, stack, ...) on every architecture this shim supports. */
  if (nr == SYS_clone)
    return (a1 & CLONE_VM) != 0 && a2 == 0 ? CT_SYSCALL_FRONT_CLONE
                                           : CT_SYSCALL_FRONT_ORDINARY;
#endif
  (void)a1;
  (void)a2;
  return CT_SYSCALL_FRONT_ORDINARY;
}

/* The primary raw-syscall hook and the subscribers, told of a call made
 * through syscall(2): they record it and, for a CLONE_VM process, write its
 * tree-ledger entry (ct_linux_preload_after_raw_fork_syscall); a fork-like
 * child's return is their lifecycle notification. The primary hook is this
 * image's and gets the program's arguments (a clone3's class is captured);
 * the subscribers are other images, which classify a clone3 themselves, so
 * they get kernel_args, the arguments the kernel was given, whose copy is
 * still live. */
static void ct_raw_notify_libc_hooks(long nr, const long *args,
                                     const long *kernel_args, long result) {
  ct_raw_syscall_hook_fn primary = __atomic_load_n(&ct_raw_syscall_hook, __ATOMIC_ACQUIRE);
  if (CT_BYPASS() || primary == NULL) return;
  CT_CALL_HOOK((primary(nr, args[0], args[1], args[2], args[3], args[4],
                        args[5], result, CT_RAW_SYSCALL_SOURCE_LIBC), 0));
  for (int i = 0; i < CT_RAW_SUBSCRIBER_CAP; ++i) {
    ct_raw_syscall_hook_fn callback = __atomic_load_n(&ct_raw_subscribers[i],
                                                      __ATOMIC_ACQUIRE);
    if (callback != NULL)
      CT_CALL_HOOK((callback(nr, kernel_args[0], kernel_args[1],
                             kernel_args[2], kernel_args[3], kernel_args[4],
                             kernel_args[5], result,
                             CT_RAW_SYSCALL_SOURCE_LIBC), 0));
  }
}

/* A syscall(2) CLONE3 IS ISSUED FROM A SLOT'S COPY.
 *
 * Both syscall(2) entries (the runtime's replacement and the shim's
 * `syscall` interposer) start in their assembly front, whose prepare runs
 * ct_linux_syscall_front_clone3_begin for a clone3. It reads the block once
 * (see "A CLONE3 IS ISSUED FROM THE COPY THE SHIM CLASSIFIED"), captures the
 * class from that copy, decides the route from it, and puts the copy in a
 * slot of ct_clone3_copies: the front issues a call whose child shares the
 * caller's stack after prepare's C has returned, and an ordinary call goes
 * on to the entry's C body, which must issue exactly the copy prepare
 * classified, not read the block again. So prepare rewrites the frame's
 * first two arguments to the slot's block and size; the front issues a
 * shared-stack call from them, and the body (ct_linux_syscall_clone3_unwrap)
 * finds the slot from the first one, issues the call with the arguments the
 * slot gives the kernel and records the program's own. The creator frees the
 * slot after the call (the body, or the front's finish in the parent), and a
 * fork-like child that continues in the body frees it in its own copy;
 * nothing else reads it after the call, but the CLONE_CLEAR_SIGHAND child
 * below. A slot prepare cannot claim (a failed mmap) leaves the frame as the
 * program made it, and the body then reads the block itself: one the kernel
 * would refuse is refused the same way, and any other fails the call with
 * ENOMEM (ct_linux_syscall_clone3_unprepared). */

/* A syscall(2) CLONE3 WITH CLONE_CLEAR_SIGHAND (x86-64).
 *
 * Given to the kernel as it is, the flag resets the child's handler of the
 * trap signal with every other one, and a program's own `syscall` site that
 * the shim has patched kills the child the first time it reaches one. The
 * trapped route already avoids that (see "A CLONE3 WITH
 * CLONE_CLEAR_SIGHAND"), and this route does the same: where the trap
 * handler is installed (ct_trapsig_active) and the kernel would accept the
 * flag, prepare clears it in the slot's copy and the front issues the call
 * from that copy, whatever the child's stack and memory
 * (CT_SYSCALL_FRONT_CLONE3_CLEAR). Without the handler no site is patched,
 * and the call is issued with the flag.
 *
 * The child applies the flag itself before it returns to the caller, as the
 * trapped route's child does at its stub trap, but on a stack the slot owns
 * (the front's steps a-d): the caller's stack is shared with the parent
 * when the call names no child stack and has CLONE_VM, and a child stack is
 * the program's, sized for the program's code. The slot's stack is mapped
 * the first time the slot is used on this route and kept with it, with a
 * guard page below it; it lives as long as the slot can be in use by a child:
 *   - the parent frees the slot when the call returns to it (finish); a
 *     vfork parent returns after its child has exec'd or exited, by which
 *     time the child has left the slot's stack;
 *   - a fork-like child runs on its private copy of the slot, and frees
 *     it there;
 *   - a CLONE_VM process runs beside its creator and holds a reference of
 *     its own, which it never frees: it would have to free it while still
 *     on the slot's stack, and another call could then claim the slot and
 *     its stack. The slot is taken back once that process is gone
 *     (ct_clone3_copy_claim), as the trapped route takes back the slot of a
 *     CLONE_VM process that died before its trap.
 * A failed mmap of a stack leaves the call without a slot, as a failed mmap
 * of a chunk of the table does (see "THE TABLE OF CLONE3 COPIES"). */
/* Which syscall(2) entry issued the call (`route` below). */
#define CT_CLONE3_FRONT_ROUTE_REPLACEMENT 1
#define CT_CLONE3_FRONT_ROUTE_INTERPOSER 2
#if defined(__x86_64__)
/* The slot's stack: what the child runs, the fork-like child's bookkeeping
 * (the fork-child callbacks) included, and a guard page below it. Mapped
 * once per slot; only the pages the child touches are ever backed. */
#define CT_CLONE3_FRONT_STACK_SIZE (1024 * 1024)
#define CT_CLONE3_FRONT_GUARD_SIZE 4096

static int ct_clone3_front_stack_ready(struct ct_clone3_copy *slot) {
  if (slot->front_stack_top != 0) return 1;
  long mem = ct_clone3_map(CT_CLONE3_FRONT_STACK_SIZE + CT_CLONE3_FRONT_GUARD_SIZE,
                           MAP_STACK);
  if (mem < 0 && mem > -4096) return 0;
  if (ct_raw_syscall6(SYS_mprotect, mem, CT_CLONE3_FRONT_GUARD_SIZE,
                      PROT_NONE, 0, 0, 0) != 0) {
    ct_raw_syscall6(SYS_munmap, mem,
                    CT_CLONE3_FRONT_STACK_SIZE + CT_CLONE3_FRONT_GUARD_SIZE,
                    0, 0, 0, 0);
    return 0;
  }
  slot->front_stack_top = (unsigned long)mem + CT_CLONE3_FRONT_GUARD_SIZE +
                          CT_CLONE3_FRONT_STACK_SIZE;
  return 1;
}
#endif

/* Prepare's half for a clone3 (see "A syscall(2) CLONE3 IS ISSUED FROM A
 * SLOT'S COPY"): -1 when `frame` ({nr, a1..a6}) is not a clone3; otherwise
 * the front's kind -- CT_SYSCALL_FRONT_CLONE3 for a child that shares the
 * caller's stack, CT_SYSCALL_FRONT_CLONE3_CLEAR (x86-64) for one whose
 * CLONE_CLEAR_SIGHAND the shim removes, CT_SYSCALL_FRONT_ORDINARY for any
 * other -- with frame[1] and frame[2] rewritten to the slot's copy, or left
 * alone when no slot could be claimed. `route` is the entry's
 * CT_CLONE3_FRONT_ROUTE_*: the replacement's fork-like CLONE_CLEAR_SIGHAND
 * child does the replacement body's child bookkeeping, and takes the fork
 * sample for it here. errno is the program's on return. */
__attribute__((visibility("hidden"))) int
ct_linux_syscall_front_clone3_begin(long *frame, int route) {
#ifdef SYS_clone3
  if (frame[0] != SYS_clone3) return -1;
  int saved_errno = errno;
  struct ct_clone3_snapshot snap;
  ct_clone3_snapshot_take(frame[1], frame[2], &snap);
  if (snap.state == CT_CLONE3_SNAP_UNCHECKED) {
    /* No copy could be made: the body fails it with ENOMEM
     * (ct_linux_syscall_clone3_unprepared), never issuing an unread one. */
    errno = saved_errno;
    return CT_SYSCALL_FRONT_ORDINARY;
  }
  unsigned long long flags = ct_clone3_snapshot_flags(&snap);
  ct_raw_clone3_capture(frame[1], ct_clone3_snapshot_class(&snap));
  int kind = CT_SYSCALL_FRONT_ORDINARY;
  if (snap.state == CT_CLONE3_SNAP_COPY && (flags & CLONE_VM) != 0 &&
      ct_clone3_snapshot_stack(&snap) == 0)
    kind = CT_SYSCALL_FRONT_CLONE3;
#if defined(__x86_64__)
  if (ct_trapsig_active() && ct_clone3_snapshot_clears_sighand(&snap))
    kind = CT_SYSCALL_FRONT_CLONE3_CLEAR;
#endif
  /* Only the CLONE_CLEAR_SIGHAND child reads the slot after the call. */
  struct ct_clone3_copy *slot = ct_clone3_copy_claim_for(
      &snap, kind == CT_SYSCALL_FRONT_CLONE3_CLEAR &&
                 ct_clone_child_runs_beside_creator(flags));
#if defined(__x86_64__)
  if (slot != NULL && kind == CT_SYSCALL_FRONT_CLONE3_CLEAR &&
      !ct_clone3_front_stack_ready(slot)) {
    __atomic_store_n(&slot->state, 0, __ATOMIC_RELEASE);
    slot = NULL;
  }
#endif
  if (slot == NULL) {
    /* The body reads the block itself (ct_linux_syscall_clone3_unprepared). */
    errno = saved_errno;
    return CT_SYSCALL_FRONT_ORDINARY;
  }
#if defined(__x86_64__)
  if (kind == CT_SYSCALL_FRONT_CLONE3_CLEAR) {
    slot->block[CT_CLONE3_FLAGS_OFFSET / 8] &= ~CLONE_CLEAR_SIGHAND;
    slot->front_route = route;
    slot->front_forks = 0;
    slot->front_parent_single = 1;
    if (route == CT_CLONE3_FRONT_ROUTE_REPLACEMENT &&
        (flags & CLONE_VM) == 0 && !CT_BYPASS() && ct_raw_fork_sample != NULL &&
        ct_raw_fork_child != NULL) {
      /* What ct_linux_preload_syscall_body samples before a fork-like call. */
      slot->front_forks = 1;
      slot->front_parent_single = CT_CALL_HOOK(ct_raw_fork_sample());
    }
  }
#endif
  (void)route;
  frame[1] = (long)slot->block;
  frame[2] = slot->kernel_size;
  errno = saved_errno;
  return kind;
#else
  (void)frame;
  (void)route;
  return -1;
#endif
}

/* For a clone3 a syscall(2) front prepared: args holds the first two
 * arguments as the front passed them on (the slot's block and size); they
 * are replaced with the program's, kernel gets the two the kernel is
 * given, child_class the class of child from the copy, and the class is
 * captured again for the program's block (a signal handler's clone3 on
 * this thread may have captured its own since prepare). Returns 0, with
 * nothing changed, when args names no slot: the front could not claim
 * one, and the caller fails the call with ENOMEM. errno is not touched. */
__attribute__((visibility("hidden"))) int
ct_linux_syscall_clone3_unwrap(long *args, long *kernel, int *child_class) {
  struct ct_clone3_copy *slot = ct_clone3_copy_of(args[0]);
  if (slot == NULL) return 0;
  args[0] = slot->program_args;
  args[1] = slot->program_size;
  kernel[0] = slot->kernel_args;
  kernel[1] = slot->kernel_size;
  *child_class = slot->child_class;
  ct_raw_clone3_capture(args[0], slot->child_class);
  return 1;
}

/* For a clone3 the front could not prepare (no slot for its copy: a failed
 * mmap): a block the kernel would refuse is refused the same way, from a
 * copy in buf (buf_size bytes, at least CT_CLONE3_COPY_WORDS words), and 1
 * is returned with kernel[0..1] set; a block the
 * kernel would accept, which could make a child, returns 0 and the caller
 * fails the call with ENOMEM, as the kernel fails a clone it cannot
 * allocate for. args are the program's first two arguments. errno is not
 * touched. */
__attribute__((visibility("hidden"))) int
ct_linux_syscall_clone3_unprepared(const long *args, long *kernel, void *buf,
                                   unsigned long buf_size) {
  struct ct_clone3_snapshot snap;
  ct_clone3_snapshot_take(args[0], args[1], &snap);
  /* A block that could not be copied is failed with ENOMEM too: its flags,
   * which decide where it may be issued, are unknown. */
  if (snap.state == CT_CLONE3_SNAP_COPY ||
      snap.state == CT_CLONE3_SNAP_UNCHECKED || buf_size < sizeof(snap.block))
    return 0;
  memcpy(buf, snap.block, sizeof(snap.block));
  ct_clone3_snapshot_kernel_args(&snap, (const unsigned long long *)buf,
                                 &kernel[0], &kernel[1]);
  ct_raw_clone3_capture(args[0], CT_RAW_CHILD_UNKNOWN);
  return 1;
}

/* After a clone3 issued from the slot whose block is handle returned
 * result here: the creator (any result but 0) frees it, a fork-like child
 * (child_forks) frees it in its own copy, and a child sharing the
 * creator's memory leaves it to the creator. */
__attribute__((visibility("hidden"))) void
ct_linux_syscall_clone3_done(long handle, long result, int child_forks) {
  struct ct_clone3_copy *slot = ct_clone3_copy_of(handle);
  if (slot == NULL) return;
  if (result != 0)
    ct_clone3_copy_creator_done(slot, result);
  else if (child_forks)
    __atomic_store_n(&slot->state, 0, __ATOMIC_RELEASE);
}

#if defined(__x86_64__)
/* The child's step c (see linux_syscall_front.h), on the slot's stack with
 * every signal blocked: what the kernel's CLONE_CLEAR_SIGHAND would have
 * given it (ct_trapsig_clear_sighand). A fork-like child first does what
 * its entry's C does in a fork-like child, which the virtualisation's state
 * is part of: the replacement's body reclaims the inherited shim state and
 * runs the fork-child callback with the parent's sample, then tells the
 * hooks of the child's return; the interposer runs
 * ct_linux_preload_after_raw_fork_syscall. It then frees the slot in its own
 * copy of the table. A child that shares the parent's memory touches
 * nothing else, not even errno: without CLONE_SETTLS its thread-local
 * storage is its creator's, and with it the program's. Returns `block`. */
__attribute__((visibility("hidden"), used)) long
ct_linux_syscall_front_clear_child(long block) {
  struct ct_clone3_copy *slot = (struct ct_clone3_copy *)(
      (unsigned long)block - offsetof(struct ct_clone3_copy, block));
  unsigned long long flags = slot->block[CT_CLONE3_FLAGS_OFFSET / 8];
  if ((flags & CLONE_VM) != 0) {
    ct_trapsig_clear_sighand();
    return block;
  }
  int saved_errno = errno;
  long args[6] = {slot->program_args, slot->program_size, 0, 0, 0, 0};
  long kernel_args[6] = {slot->kernel_args, slot->kernel_size, 0, 0, 0, 0};
  if (slot->front_route == CT_CLONE3_FRONT_ROUTE_REPLACEMENT) {
    ct_raw_owner_after_raw_fork(1, 0);
    if (slot->front_forks) ct_raw_fork_child(slot->front_parent_single);
    ct_trapsig_clear_sighand();
    ct_raw_notify_libc_hooks(SYS_clone3, args, kernel_args, 0);
  } else {
    ct_linux_preload_after_raw_fork_syscall(SYS_clone3, args[0], 0);
    ct_trapsig_clear_sighand();
  }
  __atomic_store_n(&slot->state, 0, __ATOMIC_RELEASE);
  errno = saved_errno;
  return block;
}
#endif

/* The replacement's front, before a call whose child shares the caller's
 * stack: what ct_linux_preload_syscall_body does before such a call (the
 * trap-signal record of a CLONE_SETTLS child's creator; nothing else of the
 * body applies to a vfork or a CLONE_VM clone, which is no fork, exec or
 * exit). `frame` is {nr, a1, ..., a6}; a clone3 is prepared first (see "A
 * syscall(2) CLONE3 IS ISSUED FROM A SLOT'S COPY"), so the trap-signal
 * record reads the copy the kernel is given. errno is the program's. */
__attribute__((visibility("hidden"), used)) int
ct_linux_preload_syscall_front_prepare(long *frame) {
  int kind = ct_linux_syscall_front_clone3_begin(
      frame, CT_CLONE3_FRONT_ROUTE_REPLACEMENT);
  if (kind < 0)
    kind = ct_linux_syscall_shares_callers_stack(frame[0], frame[1],
                                                 frame[2]);
  if (kind == CT_SYSCALL_FRONT_ORDINARY) return kind;
  int saved_errno = errno;
  ct_trapsig_clone_before(frame[0], frame + 1);
  errno = saved_errno;
  return kind;
}

/* The replacement's front, in the PARENT of such a call (or after it
 * failed): what ct_linux_preload_syscall_body does after the call for the
 * creator -- settle the trap-signal record, then the primary raw-syscall
 * hook and the subscribers with the result, which record the call and, for
 * a CLONE_VM process, write its tree-ledger entry
 * (ct_linux_preload_after_raw_fork_syscall). The child returned straight to
 * the program and did none of it, as the inline route's child does
 * (ct_inline_clone_stub_trap). A clone3 issued from a slot's copy is
 * recorded as the program's call, and the slot is freed last. Returns
 * syscall(2)'s value: -1 with errno for an error, otherwise the result with
 * errno as the parent found it here (a vfork child may have changed it, as
 * with glibc's syscall(2)). */
__attribute__((visibility("hidden"), used)) long
ct_linux_preload_syscall_front_finish(long result, const long *frame) {
  int saved_errno = errno;
  long program[CT_SYSCALL_FRONT_FRAME_WORDS];
  long kernel[CT_SYSCALL_FRONT_FRAME_WORDS];
  memcpy(program, frame, sizeof(program));
  memcpy(kernel, frame, sizeof(kernel));
  long nr = program[0];
  int clone3_class = CT_RAW_CHILD_UNKNOWN;
  int from_slot = 0;
#ifdef SYS_clone3
  if (nr == SYS_clone3)
    from_slot = ct_linux_syscall_clone3_unwrap(program + 1, kernel + 1,
                                               &clone3_class);
#endif
  ct_trapsig_clone_after(nr, kernel + 1, result);
  ct_raw_notify_libc_hooks(nr, program + 1, kernel + 1, result);
  if (from_slot) ct_linux_syscall_clone3_done(frame[1], result, 0);
  if (result < 0 && result >= -4095) {
    errno = (int)-result;
    return -1;
  }
  errno = saved_errno;
  return result;
}

/* A syscall(2) wait4 / waitid that reaped a child killed by a signal, told to
 * the shim like a reap through the C runtime's wait family ("THE WAIT
 * FAMILY"). A call left without a status buffer (every pooled buffer busy)
 * that reaped is told as a reap whose end is unknown. */
static void ct_raw_note_reaped(long nr, const long *kernel_args, long result);

static long ct_linux_preload_syscall_body_calls(long nr, long a1, long a2,
                                                long a3, long a4, long a5,
                                                long a6);

/* The C replacement: every call but one whose child shares the caller's
 * stack, which the front (ct_linux_preload_syscall_replacement,
 * linux_syscall_replacement_front.c) finishes itself. A seccomp install is
 * noted before anything else, whether or not this image records
 * (CT_BYPASS) and whatever hooks it has ("SECCOMP SEEN"), and settled with
 * the call's result. */
__attribute__((visibility("hidden"), used)) long
ct_linux_preload_syscall_body(long nr, long a1, long a2, long a3, long a4,
                              long a5, long a6) {
  int noted = ct_linux_note_seccomp_call(nr, a1);
  long r = ct_linux_preload_syscall_body_calls(nr, a1, a2, a3, a4, a5, a6);
  if (noted) {
    int saved_errno = errno;
    ct_linux_note_seccomp_call_done(noted, nr, a1, r);
    errno = saved_errno;
  }
  return r;
}

static long ct_linux_preload_syscall_body_calls(long nr, long a1, long a2,
                                                long a3, long a4, long a5,
                                                long a6) {
  int saved_errno = errno;
  /* The program's arguments, and the ones the kernel is given: they differ
   * only for a clone3, which the front prepared (see "A syscall(2) CLONE3
   * IS ISSUED FROM A SLOT'S COPY"). */
  long trap_args[6] = {a1, a2, a3, a4, a5, a6};
  long kernel_args[6] = {a1, a2, a3, a4, a5, a6};
  int clone3_class = CT_RAW_CHILD_UNKNOWN;
  long clone3_handle = 0;
#ifdef SYS_clone3
  unsigned long long clone3_refused[CT_CLONE3_COPY_WORDS];
  if (nr == SYS_clone3) {
    if (ct_linux_syscall_clone3_unwrap(trap_args, kernel_args,
                                       &clone3_class)) {
      clone3_handle = a1;
      a1 = trap_args[0];
      a2 = trap_args[1];
    } else if (!ct_linux_syscall_clone3_unprepared(
                   trap_args, kernel_args, clone3_refused,
                   sizeof(clone3_refused))) {
      /* The front found no slot for its copy (a failed mmap), and the
       * kernel would accept the block. */
      ct_raw_notify_libc_hooks(nr, trap_args, trap_args, -ENOMEM);
      errno = ENOMEM;
      return -1;
    }
  }
#endif
  /* Once installed, this replacement is what libc's syscall(2) -- and the
   * shim's own `syscall` interposer, whose body the same patch redirects --
   * runs, so the end-of-image work the interposer and the inline trap do
   * belongs here too: classify pending trapped events before an exit or
   * exec that bypasses the destructor and the exec hooks, and flush this
   * thread's batch before it exits (see the trap handler). */
#ifdef SYS_exit_group
  if (nr == SYS_exit_group) {
    if (ct_linux_drain_inline_events_before_image_end())
      ct_raw_flush_observers();
  }
#endif
#ifdef SYS_exit
  if (nr == SYS_exit) ct_raw_flush_observers();
#endif
  if (nr == SYS_execve
#ifdef SYS_execveat
      || nr == SYS_execveat
#endif
      ) {
    ct_linux_drain_inline_events_before_image_end();
    /* No exec hook runs for a raw exec: classify its target here. */
    ct_linux_check_raw_exec_entry(nr, a1, a2, a5);
  }
  int child_forks = ct_raw_call_forks(nr, a1, clone3_class);
  int forks = child_forks && !CT_BYPASS() && ct_raw_fork_sample != NULL &&
              ct_raw_fork_child != NULL;
  int parent_single = forks ? CT_CALL_HOOK(ct_raw_fork_sample()) : 1;
  int execs = nr == SYS_execve
#ifdef SYS_execveat
              || nr == SYS_execveat
#endif
      ;
  struct ct_trapsig_exec_state trap_exec;
  long result;
  if (execs) ct_trapsig_exec_prepare(&trap_exec);
  ct_trapsig_clone_before(nr, kernel_args);
  struct ct_reap_buffers *reap = ct_reap_substitute(nr, kernel_args);
  if (!ct_io_uring_before(nr, trap_args, &result) &&
      !ct_trapsig_filter_syscall(nr, trap_args, &result, NULL))
    result = ct_raw_syscall6(nr, kernel_args[0], kernel_args[1],
                             kernel_args[2], kernel_args[3], kernel_args[4],
                             kernel_args[5]);
  ct_trapsig_clone_after(nr, kernel_args, result);
  if (execs) ct_trapsig_exec_failed(&trap_exec);
  ct_raw_owner_after_raw_fork(child_forks, result);
  if (forks && result == 0) ct_raw_fork_child(parent_single);
  ct_raw_notify_libc_hooks(nr, trap_args, kernel_args, result);
  ct_raw_note_reaped(nr, kernel_args, result);
  ct_reap_give(reap);
  if (clone3_handle != 0)
    ct_linux_syscall_clone3_done(clone3_handle, result, child_forks);
  if (result < 0 && result >= -4095) {
    errno = (int)-result;
    return -1;
  }
  errno = saved_errno;
  return result;
}

/* glibc's clone(3) wrapper issues the clone system call from inside libc,
 * where neither the syscall(2) replacement nor the inline-syscall trap sees it.
 * A child created without CLONE_VM is a process, not a thread, and is in the
 * position the raw paths above handle: it ran no atfork handlers and inherits
 * every shim lock another thread held at that instant. So the interposition
 * runs the child's function through a trampoline that first gives the child
 * the same treatment (reclaim inherited locks; skip monitor bookkeeping until
 * exec when the parent had other threads). The trampoline's argument lives in
 * the caller's frame, which the child receives a copy of. A CLONE_VM child
 * shares the parent's memory and live locks, so it is passed through as is.
 * glibc passes the three optional arguments to the kernel unconditionally
 * (sysdeps/unix/sysv/linux/x86_64/clone.S), so forwarding them is exact. See
 * clone(2). */
typedef int (*ct_clone_fn)(int (*)(void *), void *, int, void *, ...);
static ct_clone_fn real_clone_ptr = NULL;

struct ct_clone_trampoline {
  int (*fn)(void *);
  void *arg;
  int parent_single;
};

static int ct_clone_child_entry(void *opaque) {
  struct ct_clone_trampoline call = *(struct ct_clone_trampoline *)opaque;
  ct_raw_fork_child_reset();
  if (ct_raw_fork_child != NULL) ct_raw_fork_child(call.parent_single);
  return call.fn(call.arg);
}

static int ct_go_clone(int (*fn)(void *), void *stack, int flags, void *arg,
                       void *parent_tid, void *tls, void *child_tid) {
  CT_ONWARD(clone, real_clone_ptr, CT_FAMILY_CLONE, NULL, 0, fn, flags,
            fn, stack, flags, arg, parent_tid, tls, child_tid);
}

int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...)
    __attribute__((visibility("default")));
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...) {
  va_list ap;
  va_start(ap, arg);
  pid_t *parent_tid = va_arg(ap, pid_t *);
  void *tls = va_arg(ap, void *);
  pid_t *child_tid = va_arg(ap, pid_t *);
  va_end(ap);
  if (real_clone_ptr == NULL) real_clone_ptr = (ct_clone_fn)ct_resolve("clone");
  if (real_clone_ptr == NULL) { errno = ENOSYS; return -1; }
  if ((flags & CLONE_VM) != 0 || fn == NULL) {
    /* A CLONE_SETTLS child gets its creator's virtual trap bit through the
     * clone table; only the creator returns here. */
    ct_trapsig_libc_clone_before(flags, tls);
    int pid = ct_go_clone(fn, stack, flags, arg, parent_tid, tls, child_tid);
    ct_trapsig_libc_clone_after(flags, tls, pid);
    if (pid > 0 && ct_clone_flags_make_vm_process((unsigned long)flags))
      ct_note_vm_process_parent(pid);
    return pid;
  }
  int saved_errno = errno;
  struct ct_clone_trampoline call = {fn, arg, 1};
  if (!CT_BYPASS() && ct_raw_fork_sample != NULL)
    call.parent_single = CT_CALL_HOOK(ct_raw_fork_sample());
  errno = saved_errno;
  return ct_go_clone(ct_clone_child_entry, stack, flags, &call, parent_tid, tls,
                     child_tid);
}

/* glibc 2.34's _Fork(3) is fork(2) without the atfork handlers, for code
 * that must fork from a signal handler. glibc's own fork() calls it
 * internally, never through this symbol, so only a program's direct call
 * lands here. Its child is in the position of a raw clone's: no atfork
 * handler ran, so neither the shim's nor the private heap's state was made
 * consistent, and a multi-threaded parent's other threads may have held any
 * shim lock. It gets the same treatment as glibc's clone(3) above (reclaim
 * the private heap's locks; skip monitor bookkeeping until exec, reporting
 * what it skips, when the parent had other threads). Without this, such a
 * child recorded straight through whatever state the fork caught. See
 * _Fork(3). */
typedef pid_t (*ct_underscore_fork_fn)(void);
static ct_underscore_fork_fn real_underscore_fork_ptr = NULL;

pid_t _Fork(void) __attribute__((visibility("default")));
pid_t _Fork(void) {
  ct_underscore_fork_fn real = __atomic_load_n(&real_underscore_fork_ptr,
                                               __ATOMIC_ACQUIRE);
  if (real == NULL) {
    /* Normally primed by ct_linux_preload_prime_real_functions; this lookup
     * covers a call made before the constructor ran. */
    real = (ct_underscore_fork_fn)ct_resolve("_Fork");
    __atomic_store_n(&real_underscore_fork_ptr, real, __ATOMIC_RELEASE);
  }
  if (real == NULL) { errno = ENOSYS; return -1; }
  int saved_errno = errno;
  int parent_single = 1;
  if (!CT_BYPASS() && ct_raw_fork_sample != NULL)
    parent_single = CT_CALL_HOOK(ct_raw_fork_sample());
  errno = saved_errno;
  pid_t pid = real();
  if (pid == 0) {
    saved_errno = errno;
    ct_raw_fork_child_reset();
    if (ct_raw_fork_child != NULL) ct_raw_fork_child(parent_single);
    errno = saved_errno;
  }
  return pid;
}

static int ct_open_flags_need_mode(int flags) {
  if ((flags & O_CREAT) != 0) return 1;
#ifdef O_TMPFILE
  if ((flags & O_TMPFILE) == O_TMPFILE) return 1;
#endif
  return 0;
}

/* What of the flags and of a buffer tells two calls apart. O_LARGEFILE does
 * not: open64 sets it for the library that uses it for open. */
#define CT_OPEN_KEY(flags) ((long)(flags) & ~(long)O_LARGEFILE)
#define CT_BUFFER_KEY(buf, count) ((long)(buf) * 31 + (long)(count))
#define CT_WAITID_KEY(type, options) ((long)(type) << 24 ^ (long)(options))

static int ct_real_open_common(ct_open_real_fn *slot, const char *symbol,
                               char *path, int flags, int mode) {
  if (*slot == NULL) *slot = (ct_open_real_fn)ct_resolve(symbol);
  if (*slot == NULL && strcmp(symbol, "open64") == 0)
    *slot = (ct_open_real_fn)ct_resolve("open");
  if (*slot == NULL) { errno = ENOSYS; return -1; }
  if (__builtin_expect(ct_next_on(), 0)) {
    if (!ct_open_flags_need_mode(flags)) mode = 0;
    if (slot == &real_open_ptr)
      CT_ONWARD(open, *slot, CT_FAMILY_OPEN, path, -1, AT_FDCWD,
                CT_OPEN_KEY(flags), path, flags, mode);
    CT_ONWARD(open64, *slot, CT_FAMILY_OPEN, path, -1, AT_FDCWD,
              CT_OPEN_KEY(flags), path, flags, mode);
  }
  return ct_open_flags_need_mode(flags) ? (*slot)(path, flags, mode) :
                                          (*slot)(path, flags);
}

int ct_linux_preload_real_open(char *path, int flags, int mode) {
  return ct_real_open_common(&real_open_ptr, "open", path, flags, mode);
}

int ct_linux_preload_real_open64(char *path, int flags, int mode) {
  return ct_real_open_common(&real_open64_ptr, "open64", path, flags, mode);
}

static int ct_real_openat_common(ct_openat_real_fn *slot, const char *symbol,
                                 int dirfd, char *path, int flags, int mode) {
  if (*slot == NULL) *slot = (ct_openat_real_fn)ct_resolve(symbol);
  if (*slot == NULL && strcmp(symbol, "openat64") == 0)
    *slot = (ct_openat_real_fn)ct_resolve("openat");
  if (*slot == NULL) { errno = ENOSYS; return -1; }
  if (__builtin_expect(ct_next_on(), 0)) {
    if (!ct_open_flags_need_mode(flags)) mode = 0;
    if (slot == &real_openat_ptr)
      CT_ONWARD(openat, *slot, CT_FAMILY_OPEN, path, -1, dirfd,
                CT_OPEN_KEY(flags), dirfd, path, flags, mode);
    CT_ONWARD(openat64, *slot, CT_FAMILY_OPEN, path, -1, dirfd,
              CT_OPEN_KEY(flags), dirfd, path, flags, mode);
  }
  return ct_open_flags_need_mode(flags) ? (*slot)(dirfd, path, flags, mode) :
                                          (*slot)(dirfd, path, flags);
}

int ct_linux_preload_real_openat(int dirfd, char *path, int flags, int mode) {
  return ct_real_openat_common(&real_openat_ptr, "openat", dirfd, path, flags, mode);
}

int ct_linux_preload_real_openat64(int dirfd, char *path, int flags, int mode) {
  return ct_real_openat_common(&real_openat64_ptr, "openat64", dirfd, path, flags, mode);
}

#define CT_REAL(name, slot, type) do { \
  if ((slot) == NULL) (slot) = (type)ct_resolve(name); \
  if ((slot) == NULL) { errno = ENOSYS; return -1; } \
} while (0)

ssize_like_t ct_linux_preload_real_read(int fd, void *buf, size_t count) {
  CT_REAL("read", real_read_ptr, ct_read_real_fn);
  CT_ONWARD(read, real_read_ptr, CT_FAMILY_READ, NULL, 0, fd,
            CT_BUFFER_KEY(buf, count), fd, buf, count);
}

ssize_like_t ct_linux_preload_real_pread(int fd, void *buf, size_t count,
                                         long offset) {
  CT_REAL("pread", real_pread_ptr, ct_pread_real_fn);
  return (ssize_like_t)real_pread_ptr(fd, buf, count, (off_t)offset);
}

ssize_like_t ct_linux_preload_real_pread64(int fd, void *buf, size_t count,
                                           long offset) {
#if !defined(__LP64__) && defined(__GLIBC__)
  /* ILP32: pread64 takes off64_t, which the off_t-typed pointer below
   * would pass in the wrong registers. */
  CT_REAL("pread64", real_ilp32_pread64_ptr, ct_ilp32_pread64_fn);
  return (ssize_like_t)real_ilp32_pread64_ptr(fd, buf, count, (long long)offset);
#endif
  if (real_pread64_ptr == NULL)
    real_pread64_ptr = (ct_pread_real_fn)ct_resolve("pread64");
  if (real_pread64_ptr == NULL)
    real_pread64_ptr = (ct_pread_real_fn)ct_resolve("pread");
  if (real_pread64_ptr == NULL) { errno = ENOSYS; return -1; }
  return (ssize_like_t)real_pread64_ptr(fd, buf, count, (off_t)offset);
}

ssize_like_t ct_linux_preload_real_readv(int fd, void *iov, int iovcnt) {
  CT_REAL("readv", real_readv_ptr, ct_readv_real_fn);
  return (ssize_like_t)real_readv_ptr(fd, (const struct iovec *)iov, iovcnt);
}

ssize_like_t ct_linux_preload_real_preadv(int fd, void *iov, int iovcnt,
                                          long offset) {
  CT_REAL("preadv", real_preadv_ptr, ct_preadv_real_fn);
  return (ssize_like_t)real_preadv_ptr(fd, (const struct iovec *)iov, iovcnt,
                                       (off_t)offset);
}

ssize_like_t ct_linux_preload_real_preadv64(int fd, void *iov, int iovcnt,
                                            long offset) {
#if !defined(__LP64__) && defined(__GLIBC__)
  CT_REAL("preadv64", real_ilp32_preadv64_ptr, ct_ilp32_preadv64_fn);
  return (ssize_like_t)real_ilp32_preadv64_ptr(fd, (const struct iovec *)iov,
                                               iovcnt, (long long)offset);
#endif
  if (real_preadv64_ptr == NULL)
    real_preadv64_ptr = (ct_preadv_real_fn)ct_resolve("preadv64");
  if (real_preadv64_ptr == NULL)
    real_preadv64_ptr = (ct_preadv_real_fn)ct_resolve("preadv");
  if (real_preadv64_ptr == NULL) { errno = ENOSYS; return -1; }
  return (ssize_like_t)real_preadv64_ptr(fd, (const struct iovec *)iov, iovcnt,
                                         (off_t)offset);
}

ssize_like_t ct_linux_preload_real_write(int fd, void *buf, size_t count) {
  CT_REAL("write", real_write_ptr, ct_write_real_fn);
  CT_ONWARD(write, real_write_ptr, CT_FAMILY_WRITE, NULL, 0, fd,
            CT_BUFFER_KEY(buf, count), fd, buf, count);
}

int ct_linux_preload_real_close(int fd) {
  CT_REAL("close", real_close_ptr, ct_close_real_fn);
  CT_ONWARD(close, real_close_ptr, CT_FAMILY_CLOSE, NULL, 0, fd, 0, fd);
}

/* Before glibc 2.33 the public stat/lstat entrypoints were header wrappers
 * around __xstat/__lxstat, not dynamically exported symbols. Newer build
 * headers no longer define _STAT_VER. Preserve the host libc's struct stat
 * ABI when forwarding into an older runtime. See glibc 2.31's
 * sysdeps/unix/sysv/linux/{x86,generic}/bits/stat.h. */
#if defined(_STAT_VER)
#define CT_STAT_VER _STAT_VER
#elif defined(__x86_64__)
#define CT_STAT_VER 1
#elif defined(__aarch64__)
#define CT_STAT_VER 0
#endif

int ct_linux_preload_real_stat(char *path, void *buf) {
  if (real_stat_ptr == NULL)
    real_stat_ptr = (ct_stat_real_fn)ct_resolve("stat");
  if (real_stat_ptr != NULL)
    CT_ONWARD(stat, real_stat_ptr, CT_FAMILY_STAT, path, -1, 0, 0, path,
              (struct stat *)buf);
#ifdef CT_STAT_VER
  if (real_xstat_ptr == NULL)
    real_xstat_ptr = (ct_xstat_real_fn)ct_resolve("__xstat");
  if (real_xstat_ptr != NULL)
    return real_xstat_ptr(CT_STAT_VER, path, (struct stat *)buf);
#endif
  errno = ENOSYS;
  return -1;
}

int ct_linux_preload_real_lstat(char *path, void *buf) {
  if (real_lstat_ptr == NULL)
    real_lstat_ptr = (ct_stat_real_fn)ct_resolve("lstat");
  if (real_lstat_ptr != NULL)
    CT_ONWARD(lstat, real_lstat_ptr, CT_FAMILY_STAT, path, -1, 0, 1, path,
              (struct stat *)buf);
#ifdef CT_STAT_VER
  if (real_lxstat_ptr == NULL)
    real_lxstat_ptr = (ct_xstat_real_fn)ct_resolve("__lxstat");
  if (real_lxstat_ptr != NULL)
    return real_lxstat_ptr(CT_STAT_VER, path, (struct stat *)buf);
#endif
  errno = ENOSYS;
  return -1;
}

void *ct_linux_preload_real_opendir(char *path) {
  if (real_opendir_ptr == NULL) real_opendir_ptr = (ct_opendir_real_fn)ct_resolve("opendir");
  if (real_opendir_ptr == NULL) { errno = ENOSYS; return NULL; }
  return (void *)real_opendir_ptr(path);
}

void *ct_linux_preload_real_readdir(void *dirp) {
  if (real_readdir_ptr == NULL) real_readdir_ptr = (ct_readdir_real_fn)ct_resolve("readdir");
  if (real_readdir_ptr == NULL) { errno = ENOSYS; return NULL; }
  return (void *)real_readdir_ptr((DIR *)dirp);
}

int ct_linux_preload_real_closedir(void *dirp) {
  CT_REAL("closedir", real_closedir_ptr, ct_closedir_real_fn);
  return real_closedir_ptr((DIR *)dirp);
}

void *ct_linux_preload_real_fopen(char *path, char *mode) {
  if (real_fopen_ptr == NULL)
    real_fopen_ptr = (ct_fopen_real_fn)ct_resolve("fopen");
  if (real_fopen_ptr == NULL) { errno = ENOSYS; return NULL; }
  return real_fopen_ptr(path, mode);
}

void *ct_linux_preload_real_fopen64(char *path, char *mode) {
  if (real_fopen64_ptr == NULL)
    real_fopen64_ptr = (ct_fopen_real_fn)ct_resolve("fopen64");
  if (real_fopen64_ptr == NULL) { errno = ENOSYS; return NULL; }
  return real_fopen64_ptr(path, mode);
}

size_t ct_linux_preload_real_fread(void *buf, size_t size, size_t nmemb, void *stream) {
  if (real_fread_ptr == NULL)
    real_fread_ptr = (ct_fread_real_fn)ct_resolve("fread");
  if (real_fread_ptr == NULL) { errno = ENOSYS; return 0; }
  return real_fread_ptr(buf, size, nmemb, (FILE *)stream);
}

int ct_linux_preload_real_fclose(void *stream) {
  CT_REAL("fclose", real_fclose_ptr, ct_fclose_real_fn);
  return real_fclose_ptr((FILE *)stream);
}

/* Resolve before application dlopen constructors can start a worker while
 * holding another library's lock. The normal next-object resolver and all
 * connect dispatch/monitoring remain unchanged. */
void ct_linux_preload_prepare_real_connect(void) {
  if (real_connect_ptr == NULL)
    real_connect_ptr = (ct_connect_real_fn)ct_resolve("connect");
}

int ct_linux_preload_real_connect(int fd, void *addr, unsigned int addrlen) {
  CT_REAL("connect", real_connect_ptr, ct_connect_real_fn);
  CT_ONWARD(connect, real_connect_ptr, CT_FAMILY_CONNECT, addr, addrlen, fd, 0,
            fd, (const struct sockaddr *)addr, (socklen_t)addrlen);
}

/* Genuine entries for the local-IPC-fd CREATE hooks. `pipe`/`pipe2`/
   `socketpair` are thin libc wrappers, but they are resolved through the same
   `ct_resolve` next-object walk as every other real forwarder so the shim never
   re-enters its own interposed symbol. */
pid_t ct_linux_preload_real_waitpid(pid_t pid, int *status, int options) {
  CT_REAL("waitpid", real_waitpid_ptr, ct_waitpid_real_fn);
  CT_ONWARD(waitpid, real_waitpid_ptr, CT_FAMILY_WAIT, NULL, 0, pid, options,
            pid, status, options);
}

pid_t ct_linux_preload_real_wait4(pid_t pid, int *status, int options,
                                  void *usage) {
  CT_REAL("wait4", real_wait4_ptr, ct_wait4_real_fn);
  CT_ONWARD(wait4, real_wait4_ptr, CT_FAMILY_WAIT, NULL, 0, pid, options,
            pid, status, options, usage);
}

int ct_linux_preload_real_waitid(int idtype, long id, siginfo_t *info,
                                 int options) {
  CT_REAL("waitid", real_waitid_ptr, ct_waitid_real_fn);
  CT_ONWARD(waitid, real_waitid_ptr, CT_FAMILY_WAITID, NULL, 0, id,
            CT_WAITID_KEY(idtype, options), idtype, id, info, options);
}

int ct_linux_preload_real_pipe(void *fds) {
  CT_REAL("pipe", real_pipe_ptr, ct_pipe_real_fn);
  return real_pipe_ptr((int *)fds);
}

int ct_linux_preload_real_pipe2(void *fds, int flags) {
  CT_REAL("pipe2", real_pipe2_ptr, ct_pipe2_real_fn);
  return real_pipe2_ptr((int *)fds, flags);
}

int ct_linux_preload_real_socketpair(int domain, int type, int protocol,
                                     void *sv) {
  CT_REAL("socketpair", real_socketpair_ptr, ct_socketpair_real_fn);
  return real_socketpair_ptr(domain, type, protocol, (int *)sv);
}

ssize_like_t ct_linux_preload_real_sendfile(int out_fd, int in_fd, void *offset,
                                            size_t count) {
  CT_REAL("sendfile", real_sendfile_ptr, ct_sendfile_real_fn);
  return (ssize_like_t)real_sendfile_ptr(out_fd, in_fd, (off_t *)offset, count);
}

ssize_like_t ct_linux_preload_real_copy_file_range(int in_fd, void *off_in,
                                                   int out_fd, void *off_out,
                                                   size_t length,
                                                   unsigned int flags) {
  CT_REAL("copy_file_range", real_copy_file_range_ptr,
          ct_copy_file_range_real_fn);
  return (ssize_like_t)real_copy_file_range_ptr(in_fd, (off64_t *)off_in,
                                                out_fd, (off64_t *)off_out,
                                                length, flags);
}

ssize_like_t ct_linux_preload_real_splice(int fd_in, void *off_in, int fd_out,
                                          void *off_out, size_t length,
                                          unsigned int flags) {
  CT_REAL("splice", real_splice_ptr, ct_splice_real_fn);
  return (ssize_like_t)real_splice_ptr(fd_in, (loff_t *)off_in, fd_out,
                                       (loff_t *)off_out, length, flags);
}

int ct_linux_preload_real_link(char *oldpath, char *newpath) {
  CT_REAL("link", real_link_ptr, ct_link_real_fn);
  return real_link_ptr(oldpath, newpath);
}

int ct_linux_preload_real_linkat(int olddirfd, char *oldpath, int newdirfd,
                                 char *newpath, int flags) {
  CT_REAL("linkat", real_linkat_ptr, ct_linkat_real_fn);
  return real_linkat_ptr(olddirfd, oldpath, newdirfd, newpath, flags);
}

int ct_linux_preload_real_rename(char *oldpath, char *newpath) {
  CT_REAL("rename", real_rename_ptr, ct_rename_real_fn);
  return real_rename_ptr(oldpath, newpath);
}

int ct_linux_preload_real_renameat(int olddirfd, char *oldpath, int newdirfd,
                                   char *newpath) {
  CT_REAL("renameat", real_renameat_ptr, ct_renameat_real_fn);
  return real_renameat_ptr(olddirfd, oldpath, newdirfd, newpath);
}

int ct_linux_preload_real_renameat2(int olddirfd, char *oldpath, int newdirfd,
                                    char *newpath, unsigned int flags) {
  CT_REAL("renameat2", real_renameat2_ptr, ct_renameat2_real_fn);
  return real_renameat2_ptr(olddirfd, oldpath, newdirfd, newpath, flags);
}

void *ct_linux_preload_real_dlopen(char *path, int flags) {
  if (real_dlopen_ptr == NULL)
    real_dlopen_ptr = (ct_dlopen_real_fn)ct_resolve("dlopen");
  if (real_dlopen_ptr == NULL) { errno = ENOSYS; return NULL; }
  return real_dlopen_ptr(path, flags);
}

void *ct_linux_preload_real_dlmopen(long namespace_id, char *path, int flags) {
  if (real_dlmopen_ptr == NULL)
    real_dlmopen_ptr = (ct_dlmopen_real_fn)ct_resolve("dlmopen");
  if (real_dlmopen_ptr == NULL) { errno = ENOSYS; return NULL; }
  return real_dlmopen_ptr((Lmid_t)namespace_id, path, flags);
}

/* The program's dlopen/dlmopen is forwarded at the program's hook depth, not
 * the hook's. The real loader runs the initializers of every object it loads
 * (ELF constructors, DT_INIT, DT_INIT_ARRAY) before it returns, and those are
 * the program's code: a constructor that opens and reads a file is the
 * program reading it, so its calls must reach the hooks like any other
 * program call.
 *
 * The hook dispatches only at depth zero (CT_BYPASS), so the depth this
 * drops is exactly the hook's own. Nothing of the shim's is held across the
 * call: the scan before it has released its lock, and the dlopen hook takes
 * the next one only after the loader returns. A constructor that leaves the
 * loader by a jump leaves the thread at depth zero, which is the program's
 * own depth. */
static int ct_leave_hook_depth(void) {
  int depth = stackable_linux_preload_current_depth();
  for (int i = 0; i < depth; ++i) stackable_linux_preload_exit_hook();
  return depth;
}

static void ct_resume_hook_depth(int depth) {
  while (stackable_linux_preload_current_depth() < depth)
    stackable_linux_preload_enter_hook();
}

__attribute__((visibility("hidden")))
void *ct_linux_preload_program_dlopen(char *path, int flags) {
  int depth = ct_leave_hook_depth();
  void *handle = ct_linux_preload_real_dlopen(path, flags);
  int saved_errno = errno;
  ct_resume_hook_depth(depth);
  errno = saved_errno;
  return handle;
}

__attribute__((visibility("hidden")))
void *ct_linux_preload_program_dlmopen(long namespace_id, char *path,
                                       int flags) {
  int depth = ct_leave_hook_depth();
  void *handle = ct_linux_preload_real_dlmopen(namespace_id, path, flags);
  int saved_errno = errno;
  ct_resume_hook_depth(depth);
  errno = saved_errno;
  return handle;
}

/* --- Monitor transparency: caller-scoped dlopen soname resolution -----------
 *
 * The shim interposes dlopen and forwards the real call to
 * dlsym(RTLD_NEXT, "dlopen"). glibc attributes the CALLING object by the
 * return address at the real dlopen call site — which is inside THIS shim —
 * and therefore resolves a bare-soname dlopen("libfoo.so.N") against the
 * SHIM's DT_RPATH/DT_RUNPATH instead of the monitored caller's. A program
 * that dlopens a library by soname relying on its OWN DT_RUNPATH then gets a
 * silent ENOENT under monitoring. That is a transparency violation: the
 * monitor must not change how the target resolves libraries.
 *
 * Fix: before entering the real dlopen, replicate glibc's caller-scoped
 * search order for a bare soname (no '/') using the ORIGINAL caller's
 * link_map (found from the wrapper's __builtin_return_address(0)). A name that
 * is loaded already is not searched for: glibc answers it with the loaded
 * object, whatever file the search would find.
 *   1. caller DT_RPATH   (only when the caller has NO DT_RUNPATH)
 *   2. LD_LIBRARY_PATH
 *   3. caller DT_RUNPATH
 * On a hit we hand the real dlopen an ABSOLUTE path, which glibc loads
 * verbatim independent of any object's search list. On a miss we return the
 * soname UNCHANGED so glibc's own ld.so.cache + default-path fallback (both
 * caller-independent) still apply. Any failure falls back to unmodified
 * behavior. $ORIGIN is expanded; $LIB / $PLATFORM dirs are left to glibc.
 *
 * The search reads files through raw system calls and LD_LIBRARY_PATH from
 * `environ`. The public open, access, readlink and getenv would run the hooks
 * of any other preloaded library, which the loader's own search never does,
 * and a hook that itself calls dlopen would start the next search without
 * end. dladdr1, which finds the calling object, is still the public one. */

/* LD_LIBRARY_PATH as the process has it now; NULL when unset. */
static const char *ct_dlopen_library_path(void) {
  static const char name[] = "LD_LIBRARY_PATH=";
  if (environ == NULL) return NULL;
  for (char **entry = environ; *entry != NULL; entry++)
    if (strncmp(*entry, name, sizeof(name) - 1) == 0)
      return *entry + sizeof(name) - 1;
  return NULL;
}

static const char *ct_dlopen_dyn_paths(struct link_map *lm,
                                       const char **rpath,
                                       const char **runpath) {
  /* Extract the DT_RPATH / DT_RUNPATH strings for `lm` by walking its dynamic
     section (lm->l_ld). The PUBLIC struct link_map does NOT expose glibc's
     private l_info[] array, so we scan l_ld directly. On x86_64 glibc
     (!DL_RO_DYN_SECTION) the loader relocates DT_STRTAB's d_ptr in place, so
     it is an absolute pointer; DT_RPATH/DT_RUNPATH carry byte offsets into it.
     Returns the strtab base (or NULL) and sets *rpath / *runpath. */
  *rpath = NULL;
  *runpath = NULL;
  if (lm == NULL || lm->l_ld == NULL) return NULL;
  const char *strtab = NULL;
  ElfW(Sxword) rpath_off = -1, runpath_off = -1;
  for (ElfW(Dyn) *d = lm->l_ld; d->d_tag != DT_NULL; d++) {
    switch (d->d_tag) {
      case DT_STRTAB:  strtab = (const char *)d->d_un.d_ptr; break;
      case DT_RPATH:   rpath_off = (ElfW(Sxword))d->d_un.d_val; break;
      case DT_RUNPATH: runpath_off = (ElfW(Sxword))d->d_un.d_val; break;
      default: break;
    }
  }
  if (strtab == NULL) return NULL;
  if (rpath_off >= 0) *rpath = strtab + rpath_off;
  if (runpath_off >= 0) *runpath = strtab + runpath_off;
  return strtab;
}

/* Working storage for one caller-relative dlopen resolution. It lives on the
   C heap for the duration of one interposed dlopen/dlmopen call (see
   ct_dlopen_scratch_new), not on the stack: as four PATH_MAX stack arrays
   spread over the hook and three helpers it took ~16 KiB of the CALLING
   thread's stack, which a host may legally have created with
   PTHREAD_STACK_MIN (16 KiB on x86_64). */
typedef struct {
  char resolved[PATH_MAX]; /* the path handed to the real loader */
  char origin[PATH_MAX];   /* $ORIGIN of the calling object */
  char exe[PATH_MAX];      /* readlink("/proc/self/exe") for the main program */
  char expanded[PATH_MAX]; /* one search-list entry with $ORIGIN expanded */
} ct_dlopen_scratch;

static int ct_dlopen_origin_dir(struct link_map *lm, char *out, size_t cap,
                                char *path, size_t path_cap) {
  /* Directory used to expand $ORIGIN for object `lm`: dirname(l_name) for a
     normal library, or dirname(readlink("/proc/self/exe")) for the main
     executable (l_name == ""). `path` is working space for the latter.
     Returns 1 on success. */
  const char *src = NULL;
  if (lm != NULL && lm->l_name != NULL && lm->l_name[0] != '\0') {
    src = lm->l_name;
  } else {
    long n = ct_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/exe",
                             (long)path, (long)(path_cap - 1), 0, 0);
    if (n <= 0) return 0;
    path[n] = '\0';
    src = path;
  }
  size_t len = strlen(src);
  while (len > 0 && src[len - 1] != '/') len--;
  if (len == 0) { if (cap < 2) return 0; out[0] = '.'; out[1] = '\0'; return 1; }
  size_t copy = (len > 1) ? len - 1 : len; /* strip trailing '/', keep root */
  if (copy >= cap) return 0;
  memcpy(out, src, copy);
  out[copy] = '\0';
  return 1;
}

/* What the loader's search does after looking at one candidate. */
enum { CT_DLOPEN_END_LIST = -1, CT_DLOPEN_NEXT_DIR = 0, CT_DLOPEN_HIT = 1 };

static int ct_dlopen_candidate(const char *dir, const char *path) {
  /* As glibc's open_path and open_verify (elf/dl-load.c) decide it for `path`
     in `dir`. A file that is absent or may not be read, a directory that
     cannot be reached, a different ELF class and another machine's file are
     passed over. Any other
     failure to open ends this search list, and the loader goes on to the
     next one. A short file and bad magic are real errors, so the search stops
     there. An existence-only probe changes a search into an absolute dlopen of (for
     example) a 32-bit library in a 64-bit process. Inspect bytes without
     executing any candidate's constructors. Leave every other validation
     decision to the real loader. */
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)path,
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd == -ENOENT || fd == -EACCES || fd == -ENOTDIR)
    return CT_DLOPEN_NEXT_DIR;
  if (fd < 0)
    return ct_raw_syscall6(SYS_faccessat, AT_FDCWD, (long)dir, F_OK, 0, 0, 0)
        == 0 ? CT_DLOPEN_END_LIST : CT_DLOPEN_NEXT_DIR;
  ElfW(Ehdr) header;
  size_t used = 0;
  while (used < sizeof(header)) {
    long n = ct_raw_syscall6(SYS_read, fd, (long)((char *)&header + used),
                             (long)(sizeof(header) - used), 0, 0, 0);
    if (n == -EINTR) continue;
    if (n <= 0) break;
    used += (size_t)n;
  }
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  if (used != sizeof(header) || memcmp(header.e_ident, ELFMAG, SELFMAG) != 0)
    return CT_DLOPEN_HIT;
  if (header.e_ident[EI_CLASS] !=
      (sizeof(void *) == 8 ? ELFCLASS64 : ELFCLASS32))
    return CT_DLOPEN_NEXT_DIR;
  /* This image's own header names the machine. glibc asks for it after the
     byte order, the versions, the OS ABI with its version and the padding,
     whose mismatch is an error. The highest version of the GNU ABI that it
     takes differs per release, so here any one passes. */
  const unsigned char *id = header.e_ident;
  int as_expected = (id[EI_OSABI] == ELFOSABI_SYSV && id[EI_ABIVERSION] == 0) ||
                    id[EI_OSABI] == ELFOSABI_GNU;
  for (int i = EI_PAD; i < EI_NIDENT; ++i) as_expected &= id[i] == 0;
  ElfW(Ehdr) own;
  memcpy(&own, __ehdr_start, sizeof(own));
  return as_expected && id[EI_DATA] == own.e_ident[EI_DATA] &&
         id[EI_VERSION] == EV_CURRENT &&
         header.e_version == EV_CURRENT && header.e_machine != own.e_machine
      ? CT_DLOPEN_NEXT_DIR : CT_DLOPEN_HIT;
}

static int ct_dlopen_try_dir(const char *dir, size_t dirlen,
                             const char *soname, const char *origin,
                             char *out, size_t cap, char *expanded,
                             size_t expanded_cap) {
  /* Expand $ORIGIN in `dir` into `expanded`; on an unsupported token
     ($LIB/$PLATFORM/unknown) return 0 (skip). Then write "dir/soname" into
     `out` and return what ct_dlopen_candidate says of it. */
  size_t pos = 0, i = 0;
  while (i < dirlen) {
    if (dir[i] == '$') {
      const char *tok = dir + i + 1;
      size_t rem = dirlen - i - 1;
      int brace = 0;
      if (rem > 0 && *tok == '{') { brace = 1; tok++; rem--; }
      if (rem >= 6 && strncmp(tok, "ORIGIN", 6) == 0) {
        size_t olen = strlen(origin);
        if (pos + olen >= expanded_cap) return 0;
        memcpy(expanded + pos, origin, olen); pos += olen;
        i += 1 + (brace ? 1 : 0) + 6 + (brace ? 1 : 0);
        continue;
      }
      return 0; /* $LIB / $PLATFORM / unknown — unsupported; skip this dir. */
    }
    if (pos + 1 >= expanded_cap) return 0;
    expanded[pos++] = dir[i++];
  }
  expanded[pos] = '\0';
  if (pos == 0) return 0;
  size_t name_len = strlen(soname);
  if (pos + 1 + name_len >= cap) return 0;
  memcpy(out, expanded, pos);
  out[pos] = '/';
  memcpy(out + pos + 1, soname, name_len + 1);
  return ct_dlopen_candidate(expanded, out);
}

static int ct_dlopen_search_list(const char *list, const char *soname,
                                 const char *origin, ct_dlopen_scratch *s) {
  /* Preserve the loader's fallback past incompatible ELF classes. A malformed
     candidate still wins here so the real loader reports its genuine error. */
  if (list == NULL) return 0;
  const char *p = list;
  while (*p) {
    const char *sep = strchr(p, ':');
    size_t len = sep ? (size_t)(sep - p) : strlen(p);
    int found = len == 0 ? CT_DLOPEN_NEXT_DIR :
        ct_dlopen_try_dir(p, len, soname, origin, s->resolved,
                          sizeof(s->resolved), s->expanded,
                          sizeof(s->expanded));
    if (found == CT_DLOPEN_HIT) return 1;
    if (found == CT_DLOPEN_END_LIST) return 0;
    if (!sep) break;
    p = sep + 1;
  }
  return 0;
}

/* Scratch for one resolution, or NULL when `path` needs none (absolute or
   relative-with-slash, which the loader opens as given) or when the
   allocation fails. In the failure case the resolver returns `path`
   unchanged, i.e. the loader searches with its own rules (this library's
   RUNPATH instead of the caller's) — only under memory exhaustion, in which
   case the dlopen that follows is unlikely to succeed either. The caller
   frees it with ct_dlopen_scratch_free AFTER the real loader call, because
   `resolved` is the path that call consumes.

   malloc here goes to the shim's private heap (linux_private_heap.c defines
   this DSO's malloc/free), is per call and is freed on the same thread before the
   hook returns, so there is no shared buffer a nested or concurrent dlopen
   could clobber. */
static ct_dlopen_scratch *ct_dlopen_scratch_new(const char *path) {
  if (path == NULL || strchr(path, '/') != NULL) return NULL;
  return (ct_dlopen_scratch *)malloc(sizeof(ct_dlopen_scratch));
}

static void ct_dlopen_scratch_free(ct_dlopen_scratch *s) {
  int saved_errno = errno; /* dlopen/dlerror state must survive the free */
  free(s);
  errno = saved_errno;
}

/* The bare names that this image's search resolved. The loader was given the
   path the search found, so unlike without the monitor it does not know the
   object by the name the program used. Changed and read only inside a callback
   of dl_iterate_phdr, whose lock also keeps the objects loaded. An object
   unloaded and loaded again at the same address, from the same path, between
   two uses of this list keeps its old names. */
typedef struct ct_dlopen_opened {
  struct ct_dlopen_opened *next;
  unsigned long addr;
  int loaded;               /* seen by the walk that is under way */
  size_t path_at;           /* the loader's name for it, after name */
  char name[];
} ct_dlopen_opened;
static ct_dlopen_opened *ct_dlopen_opened_names = NULL;

/* Whether the loader knows a bare name as a loaded object: 1 when it is the
   object's DT_SONAME, or a name that a loaded object needed; 2 when this image
   opened the object by that name, with the loader's path for it. */
struct ct_dlopen_loaded_query {
  const char *name;
  char *path;
  size_t cap;
  int found;
};
static int ct_dlopen_loaded_visit(struct dl_phdr_info *info, size_t size,
                                  void *data) {
  (void)size;
  struct ct_dlopen_loaded_query *query = (struct ct_dlopen_loaded_query *)data;
  const char *own = info->dlpi_name != NULL ? info->dlpi_name : "";
  for (ct_dlopen_opened *o = ct_dlopen_opened_names; o != NULL; o = o->next)
    if (o->addr == (unsigned long)info->dlpi_addr &&
        strcmp(o->name, query->name) == 0 &&
        strcmp(o->name + o->path_at, own) == 0 && strlen(own) < query->cap) {
      memcpy(query->path, own, strlen(own) + 1);
      query->found = 2;
      return 1;
    }
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    if (info->dlpi_phdr[i].p_type != PT_DYNAMIC) continue;
    const ElfW(Dyn) *dynamic = (const ElfW(Dyn) *)(info->dlpi_addr +
                                                   info->dlpi_phdr[i].p_vaddr);
    ElfW(Addr) names = 0;
    for (const ElfW(Dyn) *d = dynamic; d->d_tag != DT_NULL; ++d)
      if (d->d_tag == DT_STRTAB) names = d->d_un.d_ptr;
    if (names == 0) continue;
    if (names < info->dlpi_addr) names += info->dlpi_addr;  /* not relocated */
    for (const ElfW(Dyn) *d = dynamic; d->d_tag != DT_NULL; ++d)
      if ((d->d_tag == DT_SONAME || d->d_tag == DT_NEEDED) &&
          strcmp((const char *)names + d->d_un.d_val, query->name) == 0) {
        query->found = 1;
        return 1;
      }
  }
  return 0;
}

static int ct_dlopen_loaded(const char *name, ct_dlopen_scratch *s) {
  /* 1: only a loaded object can be opened then; glibc adds a new one under the
   * same lock. 2 and 3: not known, so the search decides. */
  const int orphaned = ct_linux_loader_lock_orphaned();
  if (orphaned != 0) return orphaned == 1;
  struct ct_dlopen_loaded_query query = {name, s->resolved,
                                         sizeof(s->resolved), 0};
  stackable_linux_preload_enter_hook();
  dl_iterate_phdr(ct_dlopen_loaded_visit, &query);
  stackable_linux_preload_exit_hook();
  return query.found;
}

/* Put the fresh entry first on the list, and take out every entry whose object
   is not loaded. */
struct ct_dlopen_opened_update { ct_dlopen_opened *fresh, *gone; int started; };
static int ct_dlopen_opened_visit(struct dl_phdr_info *info, size_t size,
                                  void *data) {
  (void)size;
  struct ct_dlopen_opened_update *u = (struct ct_dlopen_opened_update *)data;
  if (!u->started) {
    u->started = 1;
    u->fresh->next = ct_dlopen_opened_names;
    ct_dlopen_opened_names = u->fresh;
    for (ct_dlopen_opened *o = ct_dlopen_opened_names; o != NULL; o = o->next)
      o->loaded = 0;
  }
  const char *own = info->dlpi_name != NULL ? info->dlpi_name : "";
  for (ct_dlopen_opened *o = ct_dlopen_opened_names; o != NULL; o = o->next)
    if (o->addr == (unsigned long)info->dlpi_addr &&
        strcmp(o->name + o->path_at, own) == 0)
      o->loaded = 1;
  return 0;
}
static int ct_dlopen_opened_sweep(struct dl_phdr_info *info, size_t size,
                                  void *data) {
  /* The whole walk runs inside one call of the outer callback's lock: glibc's
     lock is recursive, so the list cannot change between the two. */
  (void)info; (void)size;
  struct ct_dlopen_opened_update *u = (struct ct_dlopen_opened_update *)data;
  dl_iterate_phdr(ct_dlopen_opened_visit, u);
  ct_dlopen_opened **at = &ct_dlopen_opened_names;
  while (*at != NULL) {
    ct_dlopen_opened *o = *at;
    if (o->loaded) { at = &o->next; continue; }
    *at = o->next;
    o->next = u->gone;
    u->gone = o;
  }
  return 1;
}

/* Remember the bare name that the loader's object was opened by. The list is
   read and changed only when dl_iterate_phdr is known to return. */
static void ct_dlopen_note_opened(const char *name, void *handle) {
  if (ct_linux_loader_lock_orphaned()) return;
  int saved_errno = errno;
  const struct link_map *map = (const struct link_map *)handle;
  const char *path = map->l_name != NULL ? map->l_name : "";
  size_t name_size = strlen(name) + 1, path_size = strlen(path) + 1;
  ct_dlopen_opened *entry = strchr(path, '/') == NULL ? NULL :
      (ct_dlopen_opened *)malloc(sizeof(*entry) + name_size + path_size);
  if (entry != NULL) {
    entry->next = NULL;
    entry->addr = (unsigned long)map->l_addr;
    entry->loaded = 0;
    entry->path_at = name_size;
    memcpy(entry->name, name, name_size);
    memcpy(entry->name + name_size, path, path_size);
    struct ct_dlopen_opened_update update = {entry, NULL, 0};
    stackable_linux_preload_enter_hook();
    dl_iterate_phdr(ct_dlopen_opened_sweep, &update);
    stackable_linux_preload_exit_hook();
    while (update.gone != NULL) {
      ct_dlopen_opened *next = update.gone->next;
      free(update.gone);
      update.gone = next;
    }
  }
  errno = saved_errno;
}

/* Returns `path` itself, or `s->resolved` holding the caller-relative
   resolution. */
const char *ct_linux_preload_resolve_dlopen_caller_path(const char *path,
                                                        void *caller,
                                                        ct_dlopen_scratch *s) {
  if (path == NULL || strchr(path, '/') != NULL || caller == NULL || s == NULL)
    return path;
  /* Nothing the resolution calls is recorded as the program's. */
  stackable_linux_preload_enter_hook();
  const char *out = path;
  Dl_info info;
  struct link_map *lm = NULL;
  if (dladdr1(caller, &info, (void **)&lm, RTLD_DL_LINKMAP) != 0 &&
      lm != NULL) {
    if (!ct_dlopen_origin_dir(lm, s->origin, sizeof(s->origin), s->exe,
                              sizeof(s->exe)))
      s->origin[0] = '\0';
    const char *rpath = NULL;
    const char *runpath = NULL;
    ct_dlopen_dyn_paths(lm, &rpath, &runpath);
    /* glibc honors DT_RPATH only when DT_RUNPATH is absent. */
    if (runpath == NULL && rpath != NULL &&
        ct_dlopen_search_list(rpath, path, s->origin, s))
      out = s->resolved;
    else if (ct_dlopen_search_list(ct_dlopen_library_path(), path, s->origin, s))
      out = s->resolved;
    else if (runpath != NULL &&
             ct_dlopen_search_list(runpath, path, s->origin, s))
      out = s->resolved;
  }
  stackable_linux_preload_exit_hook();
  return out;
}

/* ---------------------------------------------------------------------------
 * LIBRARY-LOAD OBSERVATION — ask the loader, do not interpose it.
 *
 * THE DEFECT THIS CLOSES. ld.so maps a shared object with its own internal
 * __mmap / __open64_nocancel calls, which do NOT traverse LD_PRELOAD
 * symbol interposition. So none of this shim's open/openat/mmap hooks
 * ever fire for a loader-driven load, and the runtime shared-library closure of
 * a monitored process was captured NOWHERE. Measured on this repo before the
 * fix: a monitored gcc -c loads ten shared objects (libisl, libmpfr, libmpc,
 * libgmp, libbfd, libz, libsframe, libc, libdl, libm — strace -f ground
 * truth) and the depfile contained ZERO .so paths while reporting
 * completeness=mcComplete. An in-place upgrade of any of those libraries
 * changes what the compiler DOES and busts nothing: a content-addressed
 * consumer serves a stale result. That is the cardinal sin.
 *
 * WHY dl_iterate_phdr AND NOT AN EVENT HOOK. The macOS shim already solved the
 * same problem the right way: _dyld_register_func_for_add_image asks dyld for
 * its image set instead of hooking the calls that produce it. dl_iterate_phdr
 * is the Linux equivalent — it walks the loader's OWN link map, so what it
 * reports is what the loader actually has, regardless of which code path put it
 * there. Three consequences matter:
 *
 *   1. It is STATE, not EVENTS. Objects mapped before this shim's constructor
 *      ran — every DT_NEEDED of the executable, every other LD_PRELOAD, the
 *      loader itself — are all visible at the first scan, because ld.so maps
 *      the entire initial closure BEFORE running any ELF initializer. An
 *      event hook can only ever see what happens after it is installed; a
 *      state scan sees what is there. This is what makes "loaded before we
 *      were initialised" a covered case rather than a hole.
 *   2. It cannot perturb. It resolves nothing, opens nothing, and returns the
 *      loader's already-resolved dlpi_name. Contrast the interposed dlopen
 *      immediately below, which had to be taught to reconstruct the caller's
 *      RUNPATH precisely because interposing a resolution path CHANGES it.
 *   3. It is not privileged and adds no process. LD_AUDIT's la_objopen sees
 *      strictly more (it fires for loader-internal __libc_dlopen_mode too),
 *      but an audit library is loaded into its OWN link-map namespace with its
 *      own libc, so it cannot share this shim's recording state and would have
 *      to attach to the shm transport independently — a second injected copy of
 *      io-mon in every monitored process. That cost buys coverage of a case
 *      this design DETECTS instead (see the accounting below), so it stays the
 *      documented future direction, not this change.
 *
 * THE ACCOUNTING — why sampling is honest here. Scanning at chosen points
 * would normally leave the question "what about a library loaded and unloaded
 * BETWEEN two scans?" unanswerable, and an unanswerable question about input
 * coverage must not be answered with mcComplete. struct dl_phdr_info
 * carries dlpi_adds and dlpi_subs: the loader's own cumulative counts of
 * objects added and removed. That turns the question into arithmetic. Between
 * two scans, adds - lastAdds reports load operations. Scans immediately before
 * and after interposed loader calls distinguish ordinary unload/reload cycles:
 * a reloaded object appears in the current link map relative to the pre-call
 * snapshot. A short newly-active count plus an unload therefore identifies a
 * load that may have disappeared without a scan and requires a downgrade.
 *
 * SAFETY. The dl_iterate_phdr callback runs with the loader's
 * dl_load_write_lock held. It therefore does only memcpy into a
 * preallocated buffer: no allocation, no Nim, no locks, no recording. The sink
 * — which allocates and records — is invoked AFTER dl_iterate_phdr returns
 * and the loader lock is released. (This is stricter than the macOS arm, which
 * records from inside dyld's add-image callback; on glibc a shim hook can
 * allocate while the loader lock is held, so the lock-ordering risk is real
 * enough to design out rather than argue about.)
 *
 * The snapshot buffer is a single static, and callers serialise scans, so
 * there is no per-scan allocation on any path. Overflowing it is treated as an
 * observation failure, not silently truncated.
 * ------------------------------------------------------------------------- */
#define CT_LL_MAX_OBJECTS 512
#define CT_LL_NAME_BYTES (128 * 1024)
#define CT_LL_SEEN_MAX 2048
#define CT_LL_SEEN_NAME_BYTES (256 * 1024)

typedef void (*ct_ll_sink_fn)(char *name, unsigned long address, char *reason);

typedef struct {
  unsigned long long adds;
  unsigned long long subs;
  int counters_valid;
  int count;
  int overflow;
  unsigned long addrs[CT_LL_MAX_OBJECTS];
  int name_off[CT_LL_MAX_OBJECTS];
  int name_used;
  char names[CT_LL_NAME_BYTES];
} ct_ll_snapshot;

static ct_ll_snapshot ct_ll_snap;

/* The PERSISTENT state -- the set of link-map entries already enumerated, and
   the loader's cumulative load/unload counts as of the previous scan -- live
   HERE, in C, and not in a Nim seq.
   That is not a style preference. A scan can run on ANY thread (the interposed
   dlopen fires on whichever thread called it), so a Nim heap object that
   survives between scans would be allocated on one thread and freed or grown on
   another. That is precisely the cross-thread allocator-corruption mechanism
   documented at the top of linux_preload.nim: an ORC chunk allocated on one
   thread and released on another corrupts the process allocator, and it
   crashed live-Vulkan replay in rawDealloc off updateFdPath. Keeping this state POD and C-owned removes the
   class rather than hoping the lock is enough -- the lock orders the accesses,
   it does not make the allocator cross-thread safe.
   Nim still allocates per RECORD, but those temporaries are created and
   released on the same thread inside one sink call, exactly like every other
   hook. */
static unsigned long ct_ll_seen_addr[CT_LL_SEEN_MAX];
static int ct_ll_seen_off[CT_LL_SEEN_MAX];
static char ct_ll_seen_names[CT_LL_SEEN_NAME_BYTES];
static int ct_ll_seen_count;
static int ct_ll_seen_used;
static unsigned long ct_ll_active_addr[CT_LL_MAX_OBJECTS];
static int ct_ll_active_off[CT_LL_MAX_OBJECTS];
static char ct_ll_active_names[CT_LL_NAME_BYTES];
static int ct_ll_active_count;
static unsigned long long ct_ll_last_adds;
static unsigned long long ct_ll_last_subs;

static int ct_ll_collect(struct dl_phdr_info *info, size_t size, void *data) {
  ct_ll_snapshot *s = (ct_ll_snapshot *)data;
  const char *name;
  size_t len;
  /* dlpi_adds/dlpi_subs are a later addition to the struct; a runtime whose
     struct stops short of them leaves counters_valid at 0, and the caller then
     treats coverage as UNPROVEN rather than assuming the counters were zero. */
  if (size >= offsetof(struct dl_phdr_info, dlpi_subs) +
                  sizeof(info->dlpi_subs)) {
    s->adds = (unsigned long long)info->dlpi_adds;
    s->subs = (unsigned long long)info->dlpi_subs;
    s->counters_valid = 1;
  }
  if (s->count >= CT_LL_MAX_OBJECTS) {
    s->overflow = 1;
    return 0;
  }
  name = (info->dlpi_name != NULL) ? info->dlpi_name : "";
  len = strlen(name);
  if (s->name_used + (int)len + 1 > CT_LL_NAME_BYTES) {
    s->overflow = 1;
    return 0;
  }
  s->addrs[s->count] = (unsigned long)info->dlpi_addr;
  s->name_off[s->count] = s->name_used;
  memcpy(s->names + s->name_used, name, len + 1);
  s->name_used += (int)len + 1;
  s->count++;
  return 0;
}

static int ct_ll_seen_has(unsigned long addr, const char *name) {
  int i;
  for (i = 0; i < ct_ll_seen_count; i++)
    if (ct_ll_seen_addr[i] == addr &&
        strcmp(ct_ll_seen_names + ct_ll_seen_off[i], name) == 0)
      return 1;
  return 0;
}

static int ct_ll_seen_add(unsigned long addr, const char *name) {
  size_t len = strlen(name);
  if (ct_ll_seen_count >= CT_LL_SEEN_MAX) return 0;
  if (ct_ll_seen_used + (int)len + 1 > CT_LL_SEEN_NAME_BYTES) return 0;
  ct_ll_seen_addr[ct_ll_seen_count] = addr;
  ct_ll_seen_off[ct_ll_seen_count] = ct_ll_seen_used;
  memcpy(ct_ll_seen_names + ct_ll_seen_used, name, len + 1);
  ct_ll_seen_used += (int)len + 1;
  ct_ll_seen_count++;
  return 1;
}

static int ct_ll_active_has(unsigned long addr, const char *name) {
  int i;
  for (i = 0; i < ct_ll_active_count; i++)
    if (ct_ll_active_addr[i] == addr &&
        strcmp(ct_ll_active_names + ct_ll_active_off[i], name) == 0)
      return 1;
  return 0;
}

static void ct_ll_replace_active_snapshot(void) {
  int i;
  ct_ll_active_count = ct_ll_snap.count;
  memcpy(ct_ll_active_names, ct_ll_snap.names, (size_t)ct_ll_snap.name_used);
  for (i = 0; i < ct_ll_snap.count; i++) {
    ct_ll_active_addr[i] = ct_ll_snap.addrs[i];
    ct_ll_active_off[i] = ct_ll_snap.name_off[i];
  }
}

/* Callers serialise scans with a lock on the Nim side, so no locking here.
   -2: not made, because no thread of this process may hold the loader's lock
   (ct_linux_loader_lock_orphaned). */
int ct_linux_library_scan(ct_ll_sink_fn sink, char *reason,
                          unsigned long long *performed,
                          unsigned long long *removed, int *newly_active,
                          int *newly_seen,
                          int *counters_valid, int *overflow) {
  int i, active_new = 0, seen_new = 0;
  ct_loader_lock_find();
  if (ct_linux_loader_lock_orphaned()) return -2;
  ct_ll_snap.count = 0;
  ct_ll_snap.name_used = 0;
  ct_ll_snap.overflow = 0;
  ct_ll_snap.adds = 0;
  ct_ll_snap.subs = 0;
  ct_ll_snap.counters_valid = 0;
  dl_iterate_phdr(ct_ll_collect, &ct_ll_snap);

  /* Optional bounded loader diagnostics report identities/counters, never
   * environment values or captured file contents. Keep writes outside hooks. */
  const char *debug_scan = secure_getenv("IO_MON_DIAGNOSTIC_LIBRARY_SCAN");
  if (debug_scan != NULL && strcmp(debug_scan, "1") == 0) {
    /* static, not a stack array: even an untaken branch's array is part of
       this function's frame, and scans run in the dlopen hook on the host's
       thread. Scans are serialised by the caller's lock, so one buffer is
       never in use twice. */
    static char line[4096];
    Dl_info self;
    const char *image = dladdr((void *)ct_linux_library_scan, &self)
                          ? self.dli_fname : "unknown";
    int used = snprintf(line, sizeof(line),
      "IO_MON_LL image=%s reason=%s adds=%llu subs=%llu last=%llu/%llu active=%d count=%d\n",
      image, reason == NULL ? "" : reason, ct_ll_snap.adds, ct_ll_snap.subs,
      ct_ll_last_adds, ct_ll_last_subs, ct_ll_active_count, ct_ll_snap.count);
    if (used > 0 && used < (int)sizeof(line))
      (void)ct_raw_syscall6(SYS_write, 2, (long)line, used, 0, 0, 0);
    for (int j = 0; j < ct_ll_snap.count; ++j) {
      const char *name = ct_ll_snap.names + ct_ll_snap.name_off[j];
      if (ct_ll_active_has(ct_ll_snap.addrs[j], name)) continue;
      used = snprintf(line, sizeof(line), "IO_MON_LL new=%s\n", name);
      if (used > 0 && used < (int)sizeof(line))
        (void)ct_raw_syscall6(SYS_write, 2, (long)line, used, 0, 0, 0);
    }
  }

  /* Sink calls happen HERE, with the loader lock already released. */
  for (i = 0; i < ct_ll_snap.count; i++) {
    const char *name = ct_ll_snap.names + ct_ll_snap.name_off[i];
    unsigned long addr = ct_ll_snap.addrs[i];
    if (!ct_ll_active_has(addr, name)) active_new++;
    if (ct_ll_seen_has(addr, name)) continue;
    if (!ct_ll_seen_add(addr, name)) {
      /* The seen-set is full: further entries cannot be tracked, so coverage
         is no longer provable. Reported as an overflow, never truncated
         silently. */
      ct_ll_snap.overflow = 1;
      break;
    }
    seen_new++;
    if (sink != NULL) sink((char *)name, addr, reason);
  }

  if (performed != NULL) {
    *performed = (ct_ll_snap.counters_valid && ct_ll_snap.adds >= ct_ll_last_adds)
                     ? ct_ll_snap.adds - ct_ll_last_adds
                     : 0;
  }
  if (removed != NULL) {
    *removed = (ct_ll_snap.counters_valid && ct_ll_snap.subs >= ct_ll_last_subs)
                   ? ct_ll_snap.subs - ct_ll_last_subs
                   : 0;
  }
  if (ct_ll_snap.counters_valid && ct_ll_snap.adds >= ct_ll_last_adds)
    ct_ll_last_adds = ct_ll_snap.adds;
  if (ct_ll_snap.counters_valid && ct_ll_snap.subs >= ct_ll_last_subs)
    ct_ll_last_subs = ct_ll_snap.subs;
  if (!ct_ll_snap.overflow) ct_ll_replace_active_snapshot();
  if (newly_active != NULL) *newly_active = active_new;
  if (newly_seen != NULL) *newly_seen = seen_new;
  if (counters_valid != NULL) *counters_valid = ct_ll_snap.counters_valid;
  if (overflow != NULL) *overflow = ct_ll_snap.overflow;
  return ct_ll_snap.count;
}

#if defined(__aarch64__)
#define CT_DLSYM_GLIBC_BASE "GLIBC_2.17"
#elif defined(__arm__)
/* 32-bit ARM EABI's oldest glibc symbol version (dlsym@GLIBC_2.4). */
#define CT_DLSYM_GLIBC_BASE "GLIBC_2.4"
#else
#define CT_DLSYM_GLIBC_BASE "GLIBC_2.2.5"
#endif

/* The real dlsym, for the caller-relative arm (RTLD_NEXT and RTLD_DEFAULT) of
 * the exported entry stub (below the public dlsym). Hidden, so the stub
 * reaches it PC-relatively with no GOT. */
__attribute__((visibility("hidden"), used))
void *ct_linux_preload_dlsym_entry_real = NULL;

static ct_dlsym_real_fn ct_real_dlsym_fn(void) {
  if (real_dlsym_ptr == NULL) {
    /* dlvsym does not pass through the shim's exported dlsym. Never fall
     * back to ct_resolve: it calls dlsym(RTLD_NEXT, ...), which the shim's
     * own calls bind to the shim's export, whose entry stub calls back here
     * while the pointer is unpublished -- unbounded recursion. That is why
     * the shim refuses any libc but glibc (the glibc-only #error at the top
     * of this file). ARM64's baseline is 2.17, not x86_64's 2.2.5. */
    void *(*versioned)(void *, const char *, const char *) = NULL;
    if (ct_linux_preload_runtime_dlvsym != NULL)
      versioned = (void *(*)(void *, const char *, const char *))
          ct_linux_preload_runtime_dlvsym();
    real_dlsym_ptr = (ct_dlsym_real_fn)(versioned != NULL ?
        versioned(RTLD_NEXT, "dlsym", CT_DLSYM_GLIBC_BASE) :
        dlvsym(RTLD_NEXT, "dlsym", CT_DLSYM_GLIBC_BASE));
    if (real_dlsym_ptr != NULL)
      __atomic_store_n(&ct_linux_preload_dlsym_entry_real,
                       (void *)real_dlsym_ptr, __ATOMIC_RELEASE);
  }
  return real_dlsym_ptr;
}

void *ct_linux_preload_real_dlsym(void *handle, char *name) {
  ct_dlsym_real_fn fn = ct_real_dlsym_fn();
  if (fn == NULL) { errno = ENOSYS; return NULL; }
  return fn(handle, name);
}

/* Called by the entry stub, with the caller's arguments saved, when an
 * RTLD_NEXT or RTLD_DEFAULT lookup arrives before anything resolved the real
 * dlsym: a constructor of a library loaded after the shim runs BEFORE the
 * shim's own constructor primes it. NULL sends the lookup down the hooked
 * path. */
__attribute__((visibility("hidden"), used))
void *ct_linux_preload_dlsym_entry_resolve(void) {
  int saved_errno = errno;
  void *fn = (void *)ct_real_dlsym_fn();
  errno = saved_errno;
  return fn;
}

void *ct_linux_preload_real_mmap(void *addr, size_t length, int prot, int flags,
                                 int fd, long offset) {
  if (real_mmap_ptr == NULL)
    real_mmap_ptr = (ct_mmap_real_fn)ct_resolve("mmap");
  if (real_mmap_ptr == NULL) { errno = ENOSYS; return MAP_FAILED; }
  return real_mmap_ptr(addr, length, prot, flags, fd, (off_t)offset);
}

int ct_linux_preload_real_mprotect(void *addr, size_t length, int prot) {
  CT_REAL("mprotect", real_mprotect_ptr, ct_mprotect_real_fn);
  return real_mprotect_ptr(addr, length, prot);
}

int ct_linux_preload_real_munmap(void *addr, size_t length) {
  CT_REAL("munmap", real_munmap_ptr, ct_munmap_real_fn);
  return real_munmap_ptr(addr, length);
}

void *ct_linux_preload_real_mremap(void *old_addr, size_t old_size,
                                   size_t new_size, int flags,
                                   void *new_addr) {
  if (real_mremap_ptr == NULL)
    real_mremap_ptr = (ct_mremap_real_fn)ct_resolve("mremap");
  if (real_mremap_ptr == NULL) { errno = ENOSYS; return MAP_FAILED; }
  if ((flags & MREMAP_FIXED) != 0)
    return real_mremap_ptr(old_addr, old_size, new_size, flags, new_addr);
  return real_mremap_ptr(old_addr, old_size, new_size, flags);
}

char *ct_linux_preload_real_getenv(char *name) {
  if (real_getenv_ptr == NULL)
    real_getenv_ptr = (ct_getenv_real_fn)ct_resolve("getenv");
  if (real_getenv_ptr == NULL) return NULL;
  return real_getenv_ptr(name);
}

int ct_linux_preload_real_uname(void *buf) {
  CT_REAL("uname", real_uname_ptr, ct_uname_real_fn);
  return real_uname_ptr((struct utsname *)buf);
}

long ct_linux_preload_real_sysconf(int name) {
  if (real_sysconf_ptr == NULL)
    real_sysconf_ptr = (ct_sysconf_real_fn)ct_resolve("sysconf");
  if (real_sysconf_ptr == NULL) { errno = ENOSYS; return -1; }
  return real_sysconf_ptr(name);
}

/* The clock reads fall back to the system call when their real function
 * cannot be resolved, which happens for a read made inside a resolution
 * (see ct_resolve): an allocator reads the clock from the free that dlsym
 * makes. The fallback reads the same clock; only the vDSO shortcut is lost. */
int ct_linux_preload_real_clock_gettime(int clock_id, void *tp) {
  if (real_clock_gettime_ptr == NULL)
    real_clock_gettime_ptr = (ct_clock_gettime_real_fn)ct_resolve("clock_gettime");
  if (real_clock_gettime_ptr == NULL)
    return ct_raw_clock_gettime((clockid_t)clock_id, (struct timespec *)tp);
  return real_clock_gettime_ptr((clockid_t)clock_id, (struct timespec *)tp);
}

int ct_linux_preload_real_gettimeofday(void *tv, void *tz) {
  if (real_gettimeofday_ptr == NULL)
    real_gettimeofday_ptr = (ct_gettimeofday_real_fn)ct_resolve("gettimeofday");
  if (real_gettimeofday_ptr == NULL) {
    /* tz is obsolete; glibc (2.31 and later, time/gettimeofday.c) zeroes a
     * non-NULL one, and so does this fallback. */
    if (tz != NULL) memset(tz, 0, sizeof(struct timezone));
    if (tv == NULL) return 0;
    struct timespec ts;
    if (ct_raw_clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    ((struct timeval *)tv)->tv_sec = ts.tv_sec;
    ((struct timeval *)tv)->tv_usec = ts.tv_nsec / 1000;
    return 0;
  }
  return real_gettimeofday_ptr((struct timeval *)tv, tz);
}

long ct_linux_preload_real_time(void *tloc) {
  if (real_time_ptr == NULL)
    real_time_ptr = (ct_time_real_fn)ct_resolve("time");
  if (real_time_ptr == NULL) {
    struct timespec ts;
    if (ct_raw_clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    if (tloc != NULL) *(time_t *)tloc = ts.tv_sec;
    return (long)ts.tv_sec;
  }
  return (long)real_time_ptr((time_t *)tloc);
}

ssize_like_t ct_linux_preload_real_getrandom(void *buf, size_t buflen,
                                             unsigned int flags) {
  CT_REAL("getrandom", real_getrandom_ptr, ct_getrandom_real_fn);
  return (ssize_like_t)real_getrandom_ptr(buf, buflen, flags);
}

/* ENTROPY-PARITY forwarders.
 *
 * Each resolves the genuine libc entry with ct_resolve (dlsym(RTLD_NEXT)), so a
 * program that supplies its own arc4random from a DSO loaded after the shim
 * still reaches ITS implementation. If no successor definition exists at all,
 * we fall back to real getrandom(2) rather than returning a value: these are
 * ENTROPY primitives, and handing a caller predictable bytes because a MONITOR
 * could not resolve a symbol would be a security defect, not a monitoring one.
 * The fallback is unreachable on any glibc >= 2.36 (all four symbols exist);
 * it exists so the failure mode is "still random" instead of "silently weak".
 */
static void ct_entropy_fallback_bytes(void *buf, size_t n) {
  unsigned char *out = (unsigned char *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_like_t got =
        ct_linux_preload_real_getrandom(out + done, n - done, 0);
    if (got <= 0) {
      if (errno == EINTR) continue;
      /* No entropy source at all. Returning would hand the caller
         uninitialised or predictable bytes; refuse instead. */
      abort();
    }
    done += (size_t)got;
  }
}

int ct_linux_preload_real_getentropy(void *buf, size_t len) {
  if (real_getentropy_ptr == NULL)
    real_getentropy_ptr = (ct_getentropy_real_fn)ct_resolve("getentropy");
  if (real_getentropy_ptr != NULL)
    return real_getentropy_ptr(buf, len);
  if (len > 256) { errno = EIO; return -1; }
  ct_entropy_fallback_bytes(buf, len);
  return 0;
}

unsigned int ct_linux_preload_real_arc4random(void) {
  unsigned int value = 0;
  if (real_arc4random_ptr == NULL)
    real_arc4random_ptr = (ct_arc4random_real_fn)ct_resolve("arc4random");
  if (real_arc4random_ptr != NULL)
    return real_arc4random_ptr();
  ct_entropy_fallback_bytes(&value, sizeof(value));
  return value;
}

void ct_linux_preload_real_arc4random_buf(void *buf, size_t n) {
  if (real_arc4random_buf_ptr == NULL)
    real_arc4random_buf_ptr =
        (ct_arc4random_buf_real_fn)ct_resolve("arc4random_buf");
  if (real_arc4random_buf_ptr != NULL) {
    real_arc4random_buf_ptr(buf, n);
    return;
  }
  ct_entropy_fallback_bytes(buf, n);
}

unsigned int ct_linux_preload_real_arc4random_uniform(unsigned int upper) {
  if (real_arc4random_uniform_ptr == NULL)
    real_arc4random_uniform_ptr =
        (ct_arc4random_uniform_real_fn)ct_resolve("arc4random_uniform");
  if (real_arc4random_uniform_ptr != NULL)
    return real_arc4random_uniform_ptr(upper);
  if (upper < 2) return 0;
  {
    /* Same modulo-bias rejection the BSD/glibc implementation uses. */
    unsigned int min = (unsigned int)(-upper) % upper;
    for (;;) {
      unsigned int r = ct_linux_preload_real_arc4random();
      if (r >= min) return r % upper;
    }
  }
}

pid_t ct_linux_preload_real_fork(void) {
  CT_REAL("fork", real_fork_ptr, ct_fork_real_fn);
  CT_ONWARD(fork, real_fork_ptr, CT_FAMILY_FORK, NULL, 0, 0, 0);
}

/* Set while the PATH-searching exec family runs the execve hook for a file
 * name without a slash. The hook records the exec and then calls the real
 * execve on the path it was given; for such a name that would resolve it
 * against the CURRENT DIRECTORY, which execvp never does (it searches PATH
 * only), and would run `./name` when one exists. The leaf below fails that
 * call with ENOENT instead, which is what it does whenever no `./name`
 * exists, and glibc's execvpe then runs the PATH search. See
 * ct_linux_preload_dispatch_execvp. */
static __thread int ct_exec_announce_only = 0;

/* Set while fexecve or execveat runs the execve hook (see
 * ct_linux_preload_dispatch_execveat). The hook records the exec, prepares
 * the environment, drains and flushes like for any execve, and its real
 * execve then performs THIS call, with the prepared environment, instead of
 * an execve of the path it was given (which only names the image for the
 * record). Matched on the identity of that path buffer, which only the
 * dispatcher has, and on the pid, so neither an execve from a signal handler
 * nor a parent resuming after a vfork child's exec can take it. Kept by
 * value: after vfork the thread's TLS is shared with the child. */
struct ct_exec_redirect {
  int active;
  pid_t pid;
  const char *announced;
  int fd;
  const char *path;
  int flags;
  int fexecve;
};
static __thread struct ct_exec_redirect ct_exec_redirect_state;
int ct_linux_preload_real_fexecve(int fd, char **argv, char **envp);
int ct_linux_preload_real_execveat(int dirfd, const char *path, char **argv,
                                   char **envp, int flags);

/* Every real exec: the program's view of the trap signal (a virtual mask
 * that blocks it, a virtual SIG_IGN) is applied to the real state just
 * before it, so the kernel carries it into the new image, and undone when
 * the exec returns (it failed). */
#define CT_TRAPSIG_EXEC(call) do { \
    struct ct_trapsig_exec_state _ct_trap_exec; \
    ct_trapsig_exec_prepare(&_ct_trap_exec); \
    int _ct_exec_rc = (call); \
    int _ct_exec_errno = errno; \
    ct_trapsig_exec_failed(&_ct_trap_exec); \
    errno = _ct_exec_errno; \
    return _ct_exec_rc; \
  } while (0)

static int ct_go_execve(char *path, char **argv, char **envp) {
  CT_ONWARD(execve, real_execve_ptr, CT_FAMILY_EXEC, path, -1, AT_FDCWD, 0,
            path, argv, envp);
}
static int ct_go_execvp(char *file, char **argv) {
  CT_ONWARD(execvp, real_execvp_ptr, CT_FAMILY_EXEC, file, -1, AT_FDCWD, 0,
            file, argv);
}
static int ct_go_execvpe(char *file, char **argv, char **envp) {
  CT_ONWARD(execvpe, real_execvpe_ptr, CT_FAMILY_EXEC, file, -1, AT_FDCWD, 0,
            file, argv, envp);
}
static int ct_go_fexecve(int fd, char **argv, char **envp) {
  CT_ONWARD(fexecve, real_fexecve_ptr, CT_FAMILY_EXEC, NULL, 0, fd, 0,
            fd, argv, envp);
}
static int ct_go_execveat(int dirfd, const char *path, char **argv, char **envp,
                          int flags) {
  CT_ONWARD(execveat, real_execveat_ptr, CT_FAMILY_EXEC, path, -1, dirfd, 0,
            dirfd, path, argv, envp, flags);
}

int ct_linux_preload_real_execve(char *path, char **argv, char **envp) {
  if (ct_exec_announce_only) {
    ct_next_serving = 0;
    errno = ENOENT;
    return -1;
  }
  if (ct_exec_redirect_state.active &&
      ct_exec_redirect_state.announced == path &&
      ct_exec_redirect_state.pid ==
          (pid_t)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0)) {
    struct ct_exec_redirect redirect = ct_exec_redirect_state;
    if (redirect.fexecve)
      return ct_linux_preload_real_fexecve(redirect.fd, argv, envp);
    return ct_linux_preload_real_execveat(redirect.fd, redirect.path, argv,
                                          envp, redirect.flags);
  }
  CT_REAL("execve", real_execve_ptr, ct_execve_real_fn);
  CT_TRAPSIG_EXEC(ct_go_execve(path, argv, envp));
}

int ct_linux_preload_real_execvp(char *file, char **argv) {
  CT_REAL("execvp", real_execvp_ptr, ct_execvp_real_fn);
  CT_TRAPSIG_EXEC(ct_go_execvp(file, argv));
}

int ct_linux_preload_real_execvpe(char *file, char **argv, char **envp) {
  CT_REAL("execvpe", real_execvpe_ptr, ct_execvpe_real_fn);
  CT_TRAPSIG_EXEC(ct_go_execvpe(file, argv, envp));
}

int ct_linux_preload_real_fexecve(int fd, char **argv, char **envp) {
  CT_REAL("fexecve", real_fexecve_ptr, ct_fexecve_real_fn);
  CT_TRAPSIG_EXEC(ct_go_fexecve(fd, argv, envp));
}

/* glibc has an execveat wrapper only since 2.34; before that, and in a libc
 * without one, the system call itself (execveat(2), Linux 3.19+). */
int ct_linux_preload_real_execveat(int dirfd, const char *path, char **argv,
                                   char **envp, int flags) {
  if (real_execveat_ptr == NULL)
    real_execveat_ptr = (ct_execveat_real_fn)ct_resolve("execveat");
  if (real_execveat_ptr != NULL)
    CT_TRAPSIG_EXEC(ct_go_execveat(dirfd, path, argv, envp, flags));
#ifdef SYS_execveat
  struct ct_trapsig_exec_state trap_exec;
  ct_trapsig_exec_prepare(&trap_exec);
  long rc = ct_raw_syscall6(SYS_execveat, dirfd, (long)path, (long)argv,
                            (long)envp, flags, 0);
  ct_trapsig_exec_failed(&trap_exec);
  if (rc < 0 && rc > -4096) {
    errno = (int)-rc;
    return -1;
  }
  return (int)rc;
#else
  errno = ENOSYS;
  return -1;
#endif
}

/* The caller's PATH, as glibc's execvpe and posix_spawnp read it
 * (getenv("PATH") of the process, never the envp passed to the call),
 * scanned from `environ` directly so the shim's getenv hook is not entered.
 * NULL when unset. */
static const char *ct_exec_caller_path(void) {
  if (environ == NULL) return NULL;
  for (char **entry = environ; *entry != NULL; entry++)
    if (strncmp(*entry, "PATH=", 5) == 0) return *entry + 5;
  return NULL;
}

/* Classify what a PATH-searching exec of `file`, run in the directory
 * `dirfd`, would run. */
static int ct_exec_classify_searched(int dirfd, const char *file,
                                     char *detail, size_t cap) {
  char resolved[PATH_MAX];
  if (!iomon_exec_search_path(&ct_exec_raw_io, dirfd, file,
                              ct_exec_caller_path(), resolved,
                              sizeof(resolved)))
    return IOMON_EXEC_INJECTABLE;
  return iomon_exec_image_classify(&ct_exec_raw_io, dirfd, resolved, 0,
                                   NULL, detail, cap);
}

/* For the execve hook: 1, with `detail` filled, when the exec it is about
 * to perform on `path` enters an image the shim cannot enter. The hook's
 * `path` is not always what the kernel runs, and this resolves the same
 * target the hook's real execve will:
 *   - fexecve/execveat (ct_exec_redirect_state): the descriptor and path of
 *     THAT call; `path` is only its label (ct_exec_image_label), kept for
 *     the detail;
 *   - execvp/execvpe/execlp of a name without a slash
 *     (ct_exec_announce_only): glibc's PATH search over the caller's PATH;
 *   - otherwise `path` itself, relative to the working directory.
 * errno is preserved. */
int ct_linux_exec_hook_image_uninjectable(const char *path, char *detail,
                                          size_t cap)
    __attribute__((visibility("hidden")));
int ct_linux_exec_hook_image_uninjectable(const char *path, char *detail,
                                          size_t cap) {
  int saved_errno = errno;
  int verdict;
  if (ct_exec_redirect_state.active &&
      ct_exec_redirect_state.announced == path &&
      ct_exec_redirect_state.pid ==
          (pid_t)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0)) {
    struct ct_exec_redirect redirect = ct_exec_redirect_state;
    verdict = iomon_exec_image_classify(&ct_exec_raw_io, redirect.fd,
                                        redirect.path, redirect.flags, path,
                                        detail, cap);
  } else if (ct_exec_announce_only && path != NULL &&
             strchr(path, '/') == NULL) {
    verdict = ct_exec_classify_searched(AT_FDCWD, path, detail, cap);
  } else {
    verdict = iomon_exec_image_classify(&ct_exec_raw_io, AT_FDCWD, path, 0,
                                        NULL, detail, cap);
  }
  errno = saved_errno;
  return verdict != IOMON_EXEC_INJECTABLE;
}

/* The execve hook's entry when it cannot record (a fork child skipping
 * bookkeeping until exec): classify, and report through the unnamed frame. */
void ct_linux_report_exec_hook_entry_unrecorded(const char *path)
    __attribute__((visibility("hidden")));
void ct_linux_report_exec_hook_entry_unrecorded(const char *path) {
  char detail[CT_EXEC_DETAIL_CAP];
  if (ct_linux_exec_hook_image_uninjectable(path, detail, sizeof(detail)))
    ct_linux_report_uninjectable_exec_frame();
}

/* Whether what a spawn of `file` runs depends on the directory it is
 * resolved in: a relative name with a slash, or a PATH search (`use_path`,
 * no slash) over a PATH holding a relative or empty element. */
static int ct_exec_name_depends_on_cwd(const char *file, int use_path) {
  if (file == NULL || file[0] == '\0') return 0;
  if (!use_path || strchr(file, '/') != NULL) return file[0] != '/';
  const char *p = ct_exec_caller_path();
  if (p == NULL) p = "/bin:/usr/bin";
  for (;;) {
    if (*p != '/') return 1;   /* empty (`::`, leading/trailing `:`) or relative */
    const char *end = strchr(p, ':');
    if (end == NULL) return 0;
    p = end + 1;
  }
}

/* "/proc/<pid>/<leaf>" into `out[cap]`. */
static void ct_proc_pid_path(char *out, size_t cap, long pid,
                             const char *leaf) {
  size_t at = iomon_exec_append(out, 0, cap, "/proc/");
  at = iomon_exec_append_dec(out, at, cap, (unsigned long)pid);
  at = iomon_exec_append(out, at, cap, "/");
  iomon_exec_append(out, at, cap, leaf);
}

/* For the posix_spawn/posix_spawnp hooks: 1, with `detail` filled, when the
 * spawn starts an image the shim cannot enter. posix_spawnp (`use_path`)
 * searches the caller's PATH as glibc's __spawni does.
 *
 * With `child_pid` 0 a relative `file` (or a candidate from a relative PATH
 * element) is looked up in the caller's working directory, which is right
 * unless a file action changed the child's directory first
 * (posix_spawn_file_actions_addchdir_np / addfchdir_np). For that case the
 * hook calls again after a successful spawn with the child's pid; glibc
 * returns only once the child has exec'd, so the kernel's answer is there:
 *   - /proc/<pid>/exe, the image the exec actually loaded (for a `#!` script,
 *     its interpreter), is classified first;
 *   - then the name is resolved in /proc/<pid>/cwd, which catches an
 *     uninjectable image that already exec'd on into a monitored one (the
 *     shape this whole check exists for), whose exe no longer names it;
 *   - when neither can be read (the child already exited) and the name
 *     depends on the directory, the entry cannot be verified and is flagged
 *     (fail closed), as an execute-only image is.
 * errno is preserved. */
int ct_linux_spawn_image_uninjectable(const char *file, int use_path,
                                      long child_pid, char *detail,
                                      size_t cap)
    __attribute__((visibility("hidden")));
int ct_linux_spawn_image_uninjectable(const char *file, int use_path,
                                      long child_pid, char *detail,
                                      size_t cap) {
  int saved_errno = errno;
  int verdict;
  if (cap > 0) detail[0] = '\0';
  if (child_pid <= 0) {
    verdict = use_path
        ? ct_exec_classify_searched(AT_FDCWD, file, detail, cap)
        : iomon_exec_image_classify(&ct_exec_raw_io, AT_FDCWD, file, 0, NULL,
                                    detail, cap);
    errno = saved_errno;
    return verdict != IOMON_EXEC_INJECTABLE;
  }
  char proc_path[48];
  ct_proc_pid_path(proc_path, sizeof(proc_path), child_pid, "exe");
  long exe = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)proc_path,
                             O_PATH | O_CLOEXEC, 0, 0, 0);
  int exe_readable = exe >= 0;
  if (exe_readable) (void)ct_raw_syscall6(SYS_close, exe, 0, 0, 0, 0, 0);
  verdict = exe_readable
      ? iomon_exec_image_classify(&ct_exec_raw_io, AT_FDCWD, proc_path, 0,
                                  file, detail, cap)
      : IOMON_EXEC_INJECTABLE;
  if (verdict == IOMON_EXEC_INJECTABLE) {
    ct_proc_pid_path(proc_path, sizeof(proc_path), child_pid, "cwd");
    long dirfd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)proc_path,
                                 O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (dirfd >= 0) {
      verdict = use_path
          ? ct_exec_classify_searched((int)dirfd, file, detail, cap)
          : iomon_exec_image_classify(&ct_exec_raw_io, (int)dirfd, file, 0,
                                      NULL, detail, cap);
      (void)ct_raw_syscall6(SYS_close, dirfd, 0, 0, 0, 0, 0);
    } else if (!exe_readable && ct_exec_name_depends_on_cwd(file, use_path)) {
      size_t at = iomon_exec_append(detail, 0, cap,
          "spawned image unverifiable: the child exited before the directory "
          "its file actions chose could be read image=");
      iomon_exec_append(detail, at, cap, file);
      verdict = IOMON_EXEC_UNREADABLE;
    }
  }
  errno = saved_errno;
  return verdict != IOMON_EXEC_INJECTABLE;
}

/* The posix_spawn hooks' path when they cannot record (a thread inside a
 * hook, e.g. a signal handler that interrupted one, or a fork child skipping
 * bookkeeping), split around the real call as the recording path is:
 * ct_linux_spawn_entry_unrecorded_pre classifies before the spawn, and
 * ct_linux_spawn_entry_unrecorded_post reports through the unnamed frame
 * only after the spawn succeeded, classifying again in the child's directory
 * when file actions may have changed it (see
 * ct_linux_spawn_image_uninjectable). Allocation-free; errno is preserved. */
int ct_linux_spawn_entry_unrecorded_pre(const char *file, int use_path)
    __attribute__((visibility("hidden")));
int ct_linux_spawn_entry_unrecorded_pre(const char *file, int use_path) {
  char detail[CT_EXEC_DETAIL_CAP];
  if (file == NULL) return 0;
  return ct_linux_spawn_image_uninjectable(file, use_path, 0, detail,
                                           sizeof(detail));
}
void ct_linux_spawn_entry_unrecorded_post(const char *file, int use_path,
                                          int pre_flagged, int succeeded,
                                          int has_file_actions,
                                          long child_pid)
    __attribute__((visibility("hidden")));
void ct_linux_spawn_entry_unrecorded_post(const char *file, int use_path,
                                          int pre_flagged, int succeeded,
                                          int has_file_actions,
                                          long child_pid) {
  char detail[CT_EXEC_DETAIL_CAP];
  if (!succeeded || file == NULL) return;
  if (pre_flagged ||
      (has_file_actions && child_pid > 0 &&
       ct_linux_spawn_image_uninjectable(file, use_path, child_pid, detail,
                                         sizeof(detail))))
    ct_linux_report_uninjectable_exec_frame();
}

static int ct_go_posix_spawn(int *child, const char *file, void *actions,
                     void *attributes, char **argv, char **envp) {
  CT_ONWARD(posix_spawn, real_posix_spawn_ptr, CT_FAMILY_SPAWN, file, -1, 0, 0,
            child, file, actions, attributes, argv, envp);
}
static int ct_go_posix_spawnp(int *child, const char *file, void *actions,
                     void *attributes, char **argv, char **envp) {
  CT_ONWARD(posix_spawnp, real_posix_spawnp_ptr, CT_FAMILY_SPAWN, file, -1, 0, 0,
            child, file, actions, attributes, argv, envp);
}
static int ct_go_pidfd_spawn(int *child, const char *file, void *actions,
                     void *attributes, char **argv, char **envp) {
  CT_ONWARD(pidfd_spawn, real_pidfd_spawn_ptr, CT_FAMILY_SPAWN, file, -1, 0, 0,
            child, file, actions, attributes, argv, envp);
}
static int ct_go_pidfd_spawnp(int *child, const char *file, void *actions,
                     void *attributes, char **argv, char **envp) {
  CT_ONWARD(pidfd_spawnp, real_pidfd_spawnp_ptr, CT_FAMILY_SPAWN, file, -1, 0, 0,
            child, file, actions, attributes, argv, envp);
}

int ct_linux_preload_real_posix_spawn(pid_t *pid, char *path,
                                      void *file_actions, void *attrp,
                                      char **argv, char **envp) {
  CT_REAL("posix_spawn", real_posix_spawn_ptr, ct_posix_spawn_real_fn);
  posix_spawnattr_t trap_attr;
  return ct_go_posix_spawn(pid, path, file_actions,
                (void *)ct_trapsig_spawn_attr(attrp, &trap_attr), argv, envp);
}

int ct_linux_preload_real_posix_spawnp(pid_t *pid, char *file,
                                       void *file_actions, void *attrp,
                                       char **argv, char **envp) {
  CT_REAL("posix_spawnp", real_posix_spawnp_ptr, ct_posix_spawn_real_fn);
  posix_spawnattr_t trap_attr;
  return ct_go_posix_spawnp(pid, file, file_actions,
                (void *)ct_trapsig_spawn_attr(attrp, &trap_attr), argv, envp);
}

/* The pid a pidfd names, read from the "Pid:" line of /proc/self/fdinfo/<fd>
 * (proc(5)) with raw system calls, as the posix_spawn hooks need the child's
 * pid and pidfd_spawn returns only a descriptor. 0 when it cannot be read.
 * Allocation-free; errno is preserved. */
long ct_linux_pidfd_child_pid(int pidfd)
    __attribute__((visibility("hidden")));
long ct_linux_pidfd_child_pid(int pidfd) {
  static const char prefix[] = "/proc/self/fdinfo/";
  char path[sizeof(prefix) + 12];
  char buf[512];
  int saved_errno = errno;
  long pid = 0;
  size_t n = sizeof(prefix) - 1;
  if (pidfd < 0) return 0;
  memcpy(path, prefix, n);
  {
    char digits[12];
    int count = 0;
    unsigned int v = (unsigned int)pidfd;
    do { digits[count++] = (char)('0' + v % 10); v /= 10; } while (v != 0);
    while (count > 0) path[n++] = digits[--count];
    path[n] = '\0';
  }
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)path,
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) { errno = saved_errno; return 0; }
  long got = ct_raw_syscall6(SYS_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  if (got > 0) {
    buf[got] = '\0';
    for (long i = 0; i + 4 < got; i++) {
      if ((i == 0 || buf[i - 1] == '\n') && memcmp(buf + i, "Pid:", 4) == 0) {
        long j = i + 4;
        while (buf[j] == ' ' || buf[j] == '\t') j++;
        int negative = buf[j] == '-';
        if (negative) j++;
        while (buf[j] >= '0' && buf[j] <= '9') pid = pid * 10 + (buf[j++] - '0');
        if (negative) pid = 0;
        break;
      }
    }
  }
  errno = saved_errno;
  return pid;
}

/* pidfd_spawn/pidfd_spawnp exist only in glibc 2.39+; on a libc without them
 * the slot stays NULL, CT_REAL fails the call with ENOSYS (the shim exports
 * the names, so a caller that probes for them must see the same answer the
 * kernel-less libc would give) and no hook ever runs. */
int ct_linux_preload_real_pidfd_spawn(int *pidfd, char *path,
                                      void *file_actions, void *attrp,
                                      char **argv, char **envp) {
  CT_REAL("pidfd_spawn", real_pidfd_spawn_ptr, ct_posix_spawn_real_fn);
  posix_spawnattr_t trap_attr;
  return ct_go_pidfd_spawn(pidfd, path, file_actions,
                (void *)ct_trapsig_spawn_attr(attrp, &trap_attr), argv, envp);
}

int ct_linux_preload_real_pidfd_spawnp(int *pidfd, char *file,
                                       void *file_actions, void *attrp,
                                       char **argv, char **envp) {
  CT_REAL("pidfd_spawnp", real_pidfd_spawnp_ptr, ct_posix_spawn_real_fn);
  posix_spawnattr_t trap_attr;
  return ct_go_pidfd_spawnp(pidfd, file, file_actions,
                (void *)ct_trapsig_spawn_attr(attrp, &trap_attr), argv, envp);
}

static int ct_go_wordexp(const char *words, void *pwordexp, int flags) {
  CT_ONWARD(wordexp, real_wordexp_ptr, CT_FAMILY_WORDEXP, words, -1, flags, 0,
            words, pwordexp, flags);
}

int ct_linux_preload_real_wordexp(char *words, void *pwordexp, int flags) {
  CT_REAL("wordexp", real_wordexp_ptr, ct_wordexp_real_fn);
  /* Its command substitutions start a shell through libc's internal
   * posix_spawn: see ct_trapsig_shell_prepare. */
  int trap_blocked = ct_trapsig_shell_prepare();
  int result;
  pthread_cleanup_push(ct_trapsig_shell_cleanup, &trap_blocked);
  result = ct_go_wordexp(words, pwordexp, flags);
  pthread_cleanup_pop(0);
  int saved_errno = errno;
  ct_trapsig_shell_done(trap_blocked);
  errno = saved_errno;
  return result;
}

/* Resolve EVERY real_*_ptr slot now, from the shim's constructor, instead of
 * on the first hooked call.
 *
 * WHY. Each slot is otherwise filled lazily by dlsym(RTLD_NEXT) the first
 * time its hook runs — i.e. inside whatever the host was doing. dlsym is not
 * allocation-free: glibc's _dlerror_run frees this thread's previous dlerror
 * result through the process's free (the host's, if it replaces malloc), and a
 * lookup that fails (__xstat on a modern glibc, arc4random on an old one)
 * allocates its error string through the process's malloc. A host that makes
 * its first mprotect or clock_gettime while holding its allocator lock — as
 * PartitionAlloc does — then waits on that lock inside our dlsym. Resolving
 * here, before any host code runs, leaves the hooks with nothing to resolve.
 *
 * The lazy paths stay as they are, as a fallback for a slot this list
 * misses; tests/linux/test_io_mon_shim_host_allocator_isolation checks that
 * every slot declared above is primed here. The fallback chains mirror the
 * lazy ones exactly (pread64 -> pread, stat -> __xstat, ...). */
#define CT_PRIME(slot, type, name) \
  do { if ((slot) == NULL) (slot) = (type)ct_resolve(name); } while (0)
void ct_linux_preload_prime_real_functions(void) {
  (void)ct_next_on();
  ct_trapsig_prime();
  CT_PRIME(real_open_ptr, ct_open_real_fn, "open");
  CT_PRIME(real_open64_ptr, ct_open_real_fn, "open64");
  CT_PRIME(real_open64_ptr, ct_open_real_fn, "open");
  CT_PRIME(real_openat_ptr, ct_openat_real_fn, "openat");
  CT_PRIME(real_openat64_ptr, ct_openat_real_fn, "openat64");
  CT_PRIME(real_openat64_ptr, ct_openat_real_fn, "openat");
  CT_PRIME(real_close_ptr, ct_close_real_fn, "close");
  CT_PRIME(real_read_ptr, ct_read_real_fn, "read");
  CT_PRIME(real_pread_ptr, ct_pread_real_fn, "pread");
  CT_PRIME(real_pread64_ptr, ct_pread_real_fn, "pread64");
  CT_PRIME(real_pread64_ptr, ct_pread_real_fn, "pread");
  CT_PRIME(real_readv_ptr, ct_readv_real_fn, "readv");
  CT_PRIME(real_preadv_ptr, ct_preadv_real_fn, "preadv");
  CT_PRIME(real_preadv64_ptr, ct_preadv_real_fn, "preadv64");
  CT_PRIME(real_preadv64_ptr, ct_preadv_real_fn, "preadv");
  CT_PRIME(real_write_ptr, ct_write_real_fn, "write");
  CT_PRIME(real_stat_ptr, ct_stat_real_fn, "stat");
  if (real_stat_ptr == NULL)
    CT_PRIME(real_xstat_ptr, ct_xstat_real_fn, "__xstat");
  CT_PRIME(real_lstat_ptr, ct_stat_real_fn, "lstat");
  if (real_lstat_ptr == NULL)
    CT_PRIME(real_lxstat_ptr, ct_xstat_real_fn, "__lxstat");
  CT_PRIME(real_opendir_ptr, ct_opendir_real_fn, "opendir");
  CT_PRIME(real_readdir_ptr, ct_readdir_real_fn, "readdir");
  CT_PRIME(real_closedir_ptr, ct_closedir_real_fn, "closedir");
  CT_PRIME(real_fopen_ptr, ct_fopen_real_fn, "fopen");
  CT_PRIME(real_fopen64_ptr, ct_fopen_real_fn, "fopen64");
  CT_PRIME(real_fread_ptr, ct_fread_real_fn, "fread");
  CT_PRIME(real_fclose_ptr, ct_fclose_real_fn, "fclose");
  CT_PRIME(real_connect_ptr, ct_connect_real_fn, "connect");
  CT_PRIME(real_pipe_ptr, ct_pipe_real_fn, "pipe");
  CT_PRIME(real_waitpid_ptr, ct_waitpid_real_fn, "waitpid");
  CT_PRIME(real_wait4_ptr, ct_wait4_real_fn, "wait4");
  CT_PRIME(real_waitid_ptr, ct_waitid_real_fn, "waitid");
  CT_PRIME(real_pipe2_ptr, ct_pipe2_real_fn, "pipe2");
  CT_PRIME(real_socketpair_ptr, ct_socketpair_real_fn, "socketpair");
  CT_PRIME(real_sendfile_ptr, ct_sendfile_real_fn, "sendfile");
  CT_PRIME(real_copy_file_range_ptr, ct_copy_file_range_real_fn,
           "copy_file_range");
  CT_PRIME(real_splice_ptr, ct_splice_real_fn, "splice");
  CT_PRIME(real_link_ptr, ct_link_real_fn, "link");
  CT_PRIME(real_linkat_ptr, ct_linkat_real_fn, "linkat");
  CT_PRIME(real_rename_ptr, ct_rename_real_fn, "rename");
  CT_PRIME(real_renameat_ptr, ct_renameat_real_fn, "renameat");
  CT_PRIME(real_renameat2_ptr, ct_renameat2_real_fn, "renameat2");
  CT_PRIME(real_dlopen_ptr, ct_dlopen_real_fn, "dlopen");
  CT_PRIME(real_dlmopen_ptr, ct_dlmopen_real_fn, "dlmopen");
  (void)ct_linux_preload_real_dlsym(RTLD_DEFAULT, "dlsym"); /* fills real_dlsym_ptr */
  CT_PRIME(real_mmap_ptr, ct_mmap_real_fn, "mmap");
  CT_PRIME(real_mprotect_ptr, ct_mprotect_real_fn, "mprotect");
  CT_PRIME(real_munmap_ptr, ct_munmap_real_fn, "munmap");
  CT_PRIME(real_mremap_ptr, ct_mremap_real_fn, "mremap");
  CT_PRIME(real_getenv_ptr, ct_getenv_real_fn, "getenv");
  CT_PRIME(real_uname_ptr, ct_uname_real_fn, "uname");
  CT_PRIME(real_sysconf_ptr, ct_sysconf_real_fn, "sysconf");
  CT_PRIME(real_clock_gettime_ptr, ct_clock_gettime_real_fn, "clock_gettime");
  CT_PRIME(real_gettimeofday_ptr, ct_gettimeofday_real_fn, "gettimeofday");
  CT_PRIME(real_time_ptr, ct_time_real_fn, "time");
  CT_PRIME(real_getrandom_ptr, ct_getrandom_real_fn, "getrandom");
  CT_PRIME(real_getentropy_ptr, ct_getentropy_real_fn, "getentropy");
  CT_PRIME(real_arc4random_ptr, ct_arc4random_real_fn, "arc4random");
  CT_PRIME(real_arc4random_buf_ptr, ct_arc4random_buf_real_fn, "arc4random_buf");
  CT_PRIME(real_arc4random_uniform_ptr, ct_arc4random_uniform_real_fn,
           "arc4random_uniform");
  CT_PRIME(real_fork_ptr, ct_fork_real_fn, "fork");
  CT_PRIME(real_execve_ptr, ct_execve_real_fn, "execve");
  CT_PRIME(real_execvp_ptr, ct_execvp_real_fn, "execvp");
  CT_PRIME(real_execvpe_ptr, ct_execvpe_real_fn, "execvpe");
  CT_PRIME(real_fexecve_ptr, ct_fexecve_real_fn, "fexecve");
  CT_PRIME(real_execveat_ptr, ct_execveat_real_fn, "execveat");
  CT_PRIME(real_posix_spawn_ptr, ct_posix_spawn_real_fn, "posix_spawn");
  CT_PRIME(real_posix_spawnp_ptr, ct_posix_spawn_real_fn, "posix_spawnp");
  CT_PRIME(real_pidfd_spawn_ptr, ct_posix_spawn_real_fn, "pidfd_spawn");
  CT_PRIME(real_pidfd_spawnp_ptr, ct_posix_spawn_real_fn, "pidfd_spawnp");
  CT_PRIME(real_wordexp_ptr, ct_wordexp_real_fn, "wordexp");
  CT_PRIME(real_system_ptr, ct_system_real_fn, "system");
  CT_PRIME(real_popen_ptr, ct_popen_real_fn, "popen");
  CT_PRIME(real_pclose_ptr, ct_pclose_real_fn, "pclose");
  CT_PRIME(real_access_ptr, ct_access_real_fn, "access");
  CT_PRIME(real_faccessat_ptr, ct_faccessat_real_fn, "faccessat");
  CT_PRIME(real_readlink_ptr, ct_readlink_real_fn, "readlink");
  CT_PRIME(real_readlinkat_ptr, ct_readlinkat_real_fn, "readlinkat");
  CT_PRIME(real_realpath_ptr, ct_realpath_real_fn, "realpath");
  CT_PRIME(real_canonicalize_file_name_ptr, ct_canonicalize_real_fn,
           "canonicalize_file_name");
  CT_PRIME(real_clone_ptr, ct_clone_fn, "clone");
  /* glibc 2.30 and later (libpthread before 2.34, libc since); NULL on an
   * older glibc, where the record lock's bounded wait polls instead (C note
   * "THE RECORD LOCK IS NEVER WAITED ON WITHOUT BOUND FROM A HOOK"). Never
   * resolved lazily: that wait can run while the host holds its allocator
   * lock. */
  CT_PRIME(real_pthread_mutex_clocklock_ptr, ct_mutex_clocklock_fn,
           "pthread_mutex_clocklock");
  /* _Fork exists only in glibc 2.34 and later, so on an older glibc this
   * slot stays NULL and the hook returns ENOSYS. The hook's own lazy lookup
   * stays as the fallback for a call made before this constructor ran. */
  CT_PRIME(real_underscore_fork_ptr, ct_underscore_fork_fn, "_Fork");
  CT_PRIME(real_scandir_ptr, ct_scandir_real_fn, "scandir");
  CT_PRIME(real_scandir64_ptr, ct_scandir_real_fn, "scandir64");
  CT_PRIME(real_glob_ptr, ct_glob_real_fn, "glob");
  CT_PRIME(real_glob64_ptr, ct_glob_real_fn, "glob64");
  CT_PRIME(real_fdopendir_ptr, ct_fdopendir_real_fn, "fdopendir");
  CT_PRIME(real_statx_ptr, ct_statx_real_fn, "statx");
  CT_PRIME(real_fstatat_ptr, ct_fstatat_real_fn, "fstatat");
  CT_PRIME(real_fstatat64_ptr, ct_fstatat_real_fn, "fstatat64");
  CT_PRIME(real_pkey_mprotect_ptr, ct_pkey_mprotect_real_fn, "pkey_mprotect");
  CT_PRIME(real_realpath_chk_ptr, ct_realpath_chk_real_fn, "__realpath_chk");
  CT_PRIME(real_eventfd_ptr, ct_eventfd_real_fn, "eventfd");
  CT_PRIME(real_timerfd_create_ptr, ct_timerfd_create_real_fn, "timerfd_create");
#if !defined(__LP64__) && defined(__GLIBC__)
  CT_PRIME(real_stat64_ptr, ct_ilp32_path_buf_fn, "stat64");
  CT_PRIME(real_lstat64_ptr, ct_ilp32_path_buf_fn, "lstat64");
  CT_PRIME(real_stat64_time64_ptr, ct_ilp32_path_buf_fn, "__stat64_time64");
  CT_PRIME(real_lstat64_time64_ptr, ct_ilp32_path_buf_fn, "__lstat64_time64");
  CT_PRIME(real_fstatat64_time64_ptr, ct_ilp32_at_path_buf_fn,
           "__fstatat64_time64");
  CT_PRIME(real_readdir64_ptr, ct_ilp32_readdir64_fn, "readdir64");
  CT_PRIME(real_mmap64_ptr, ct_ilp32_mmap64_fn, "mmap64");
  CT_PRIME(real_ilp32_pread64_ptr, ct_ilp32_pread64_fn, "pread64");
  CT_PRIME(real_ilp32_preadv64_ptr, ct_ilp32_preadv64_fn, "preadv64");
  CT_PRIME(real_sendfile64_ptr, ct_ilp32_sendfile64_fn, "sendfile64");
  CT_PRIME(real_truncate64_ptr, ct_ilp32_truncate64_fn, "truncate64");
  CT_PRIME(real_creat64_ptr, ct_creat_real_fn, "creat64");
  CT_PRIME(real_mkstemp64_ptr, ct_mkstemp_real_fn, "mkstemp64");
  CT_PRIME(real_mkostemp64_ptr, ct_mkostemp_real_fn, "mkostemp64");
  CT_PRIME(real_mkstemps64_ptr, ct_mkstemps_real_fn, "mkstemps64");
  CT_PRIME(real_mkostemps64_ptr, ct_mkostemps_real_fn, "mkostemps64");
  CT_PRIME(real_glob64_time64_ptr, ct_glob_real_fn, "__glob64_time64");
  CT_PRIME(real_clock_gettime64_ptr, ct_ilp32_clock_gettime64_fn,
           "__clock_gettime64");
  CT_PRIME(real_gettimeofday64_ptr, ct_ilp32_gettimeofday64_fn,
           "__gettimeofday64");
  CT_PRIME(real_time64_ptr, ct_ilp32_time64_fn, "__time64");
#endif
  CT_PRIME(real_readlink_chk_ptr, ct_readlink_chk_real_fn, "__readlink_chk");
  CT_PRIME(real_readlinkat_chk_ptr, ct_readlinkat_chk_real_fn,
           "__readlinkat_chk");
  CT_PRIME(real_unlink_ptr, ct_unlink_real_fn, "unlink");
  CT_PRIME(real_unlinkat_ptr, ct_unlinkat_real_fn, "unlinkat");
  CT_PRIME(real_rmdir_ptr, ct_unlink_real_fn, "rmdir");
  CT_PRIME(real_remove_ptr, ct_unlink_real_fn, "remove");
  CT_PRIME(real_mkdir_ptr, ct_mkdir_real_fn, "mkdir");
  CT_PRIME(real_mkdirat_ptr, ct_mkdirat_real_fn, "mkdirat");
  CT_PRIME(real_symlink_ptr, ct_symlink_real_fn, "symlink");
  CT_PRIME(real_symlinkat_ptr, ct_symlinkat_real_fn, "symlinkat");
  CT_PRIME(real_truncate_ptr, ct_truncate_real_fn, "truncate");
  CT_PRIME(real_creat_ptr, ct_creat_real_fn, "creat");
  CT_PRIME(real_mkstemp_ptr, ct_mkstemp_real_fn, "mkstemp");
  CT_PRIME(real_mkostemp_ptr, ct_mkostemp_real_fn, "mkostemp");
  CT_PRIME(real_mkstemps_ptr, ct_mkstemps_real_fn, "mkstemps");
  CT_PRIME(real_mkostemps_ptr, ct_mkostemps_real_fn, "mkostemps");
  CT_PRIME(real_mkdtemp_ptr, ct_mkdtemp_real_fn, "mkdtemp");
  /* The lookups above that failed (symbols this glibc does not have) left
   * an error on this thread; consume it so the host's next dlerror() does
   * not report a lookup the shim made. */
  (void)dlerror();
}
#undef CT_PRIME

ssize_t read(int fd, void *buf, size_t count) __attribute__((visibility("default")));
ssize_t read(int fd, void *buf, size_t count) {
  CT_KEEP_UNARMED(ssize_t, (ssize_t)ct_linux_preload_real_read(fd, buf, count),
                  SYS_read, fd, buf, count, 0);
  if (CT_BYPASS() || ct_read_hook == NULL)
    return (ssize_t)ct_linux_preload_real_read(fd, buf, count);
  return (ssize_t)CT_CALL_HOOK(ct_read_hook(fd, buf, count));
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset)
    __attribute__((visibility("default")));
ssize_t pread(int fd, void *buf, size_t count, off_t offset) {
  if (CT_BYPASS() || ct_pread_hook == NULL)
    return (ssize_t)ct_linux_preload_real_pread(fd, buf, count, (long)offset);
  return (ssize_t)CT_CALL_HOOK(ct_pread_hook(fd, buf, count, (long)offset));
}

/* ILP32 glibc: pread64 is not pread there (off64_t), so it is defined with
 * the other ILP32 entry points below. */
#ifdef __LP64__
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset)
    __attribute__((visibility("default")));
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset) {
  if (CT_BYPASS() || ct_pread_hook == NULL)
    return (ssize_t)ct_linux_preload_real_pread64(fd, buf, count, (long)offset);
  return (ssize_t)CT_CALL_HOOK(ct_pread_hook(fd, buf, count, (long)offset));
}
#endif

ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
    __attribute__((visibility("default")));
ssize_t readv(int fd, const struct iovec *iov, int iovcnt) {
  if (CT_BYPASS() || ct_readv_hook == NULL)
    return (ssize_t)ct_linux_preload_real_readv(fd, (void *)iov, iovcnt);
  return (ssize_t)CT_CALL_HOOK(ct_readv_hook(fd, (void *)iov, iovcnt));
}

ssize_t preadv(int fd, const struct iovec *iov, int iovcnt, off_t offset)
    __attribute__((visibility("default")));
ssize_t preadv(int fd, const struct iovec *iov, int iovcnt, off_t offset) {
  if (CT_BYPASS() || ct_preadv_hook == NULL)
    return (ssize_t)ct_linux_preload_real_preadv(fd, (void *)iov, iovcnt,
                                                 (long)offset);
  return (ssize_t)CT_CALL_HOOK(ct_preadv_hook(fd, (void *)iov, iovcnt,
                                              (long)offset));
}

/* ILP32 glibc: defined with the other ILP32 entry points below. */
#ifdef __LP64__
ssize_t preadv64(int fd, const struct iovec *iov, int iovcnt, off64_t offset)
    __attribute__((visibility("default")));
ssize_t preadv64(int fd, const struct iovec *iov, int iovcnt, off64_t offset) {
  if (CT_BYPASS() || ct_preadv_hook == NULL)
    return (ssize_t)ct_linux_preload_real_preadv64(fd, (void *)iov, iovcnt,
                                                   (long)offset);
  return (ssize_t)CT_CALL_HOOK(ct_preadv_hook(fd, (void *)iov, iovcnt,
                                              (long)offset));
}
#endif

ssize_t write(int fd, const void *buf, size_t count) __attribute__((visibility("default")));
ssize_t write(int fd, const void *buf, size_t count) {
  CT_KEEP_UNARMED(ssize_t,
      (ssize_t)ct_linux_preload_real_write(fd, (void *)buf, count),
      SYS_write, fd, buf, count, 0);
  if (CT_BYPASS() || ct_write_hook == NULL)
    return (ssize_t)ct_linux_preload_real_write(fd, (void *)buf, count);
  return (ssize_t)CT_CALL_HOOK(ct_write_hook(fd, (void *)buf, count));
}

static int ct_dispatch_open(const char *path, int flags, int mode) {
  CT_KEEP_UNARMED(int, ct_linux_preload_real_open((char *)path, flags, mode),
                  SYS_openat, AT_FDCWD, path, flags, mode);
  if (CT_BYPASS() || ct_open_hook == NULL)
    return ct_linux_preload_real_open((char *)path, flags, mode);
  return CT_CALL_HOOK(ct_open_hook((char *)path, flags, mode));
}

int open(const char *path, int flags, ...) __attribute__((visibility("default")));
int open(const char *path, int flags, ...) {
  int mode = 0;
  if (ct_open_flags_need_mode(flags)) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  return ct_dispatch_open(path, flags, mode);
}

static int ct_dispatch_open64(const char *path, int flags, int mode) {
  CT_KEEP_UNARMED(int, ct_linux_preload_real_open64((char *)path, flags, mode),
                  SYS_openat, AT_FDCWD, path, flags, mode);
  if (CT_BYPASS() || ct_open64_hook == NULL)
    return ct_linux_preload_real_open64((char *)path, flags, mode);
  return CT_CALL_HOOK(ct_open64_hook((char *)path, flags, mode));
}

int open64(const char *path, int flags, ...) __attribute__((visibility("default")));
int open64(const char *path, int flags, ...) {
  int mode = 0;
  if (ct_open_flags_need_mode(flags)) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  return ct_dispatch_open64(path, flags, mode);
}

static int ct_dispatch_openat(int dirfd, const char *path, int flags, int mode) {
  CT_KEEP_UNARMED(int,
      ct_linux_preload_real_openat(dirfd, (char *)path, flags, mode),
      SYS_openat, dirfd, path, flags, mode);
  if (CT_BYPASS() || ct_openat_hook == NULL)
    return ct_linux_preload_real_openat(dirfd, (char *)path, flags, mode);
  return CT_CALL_HOOK(ct_openat_hook(dirfd, (char *)path, flags, mode));
}

int openat(int dirfd, const char *path, int flags, ...) __attribute__((visibility("default")));
int openat(int dirfd, const char *path, int flags, ...) {
  int mode = 0;
  if (ct_open_flags_need_mode(flags)) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  return ct_dispatch_openat(dirfd, path, flags, mode);
}

static int ct_dispatch_openat64(int dirfd, const char *path, int flags, int mode) {
  CT_KEEP_UNARMED(int,
      ct_linux_preload_real_openat64(dirfd, (char *)path, flags, mode),
      SYS_openat, dirfd, path, flags, mode);
  if (CT_BYPASS() || ct_openat64_hook == NULL)
    return ct_linux_preload_real_openat64(dirfd, (char *)path, flags, mode);
  return CT_CALL_HOOK(ct_openat64_hook(dirfd, (char *)path, flags, mode));
}

int openat64(int dirfd, const char *path, int flags, ...) __attribute__((visibility("default")));
int openat64(int dirfd, const char *path, int flags, ...) {
  int mode = 0;
  if (ct_open_flags_need_mode(flags)) {
    va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
  }
  return ct_dispatch_openat64(dirfd, path, flags, mode);
}

int close(int fd) __attribute__((visibility("default")));
int close(int fd) {
  CT_KEEP_UNARMED(int, ct_linux_preload_real_close(fd), SYS_close, fd, 0, 0, 0);
  if (CT_BYPASS() || ct_close_hook == NULL)
    return ct_linux_preload_real_close(fd);
  return CT_CALL_HOOK(ct_close_hook(fd));
}

int stat(const char *path, struct stat *buf) __attribute__((visibility("default")));
int stat(const char *path, struct stat *buf) {
  CT_KEEP_UNARMED(int, ct_linux_preload_real_stat((char *)path, buf),
                  CT_SYS_FSTATAT, AT_FDCWD, path, buf, 0);
  if (CT_BYPASS() || ct_stat_hook == NULL)
    return ct_linux_preload_real_stat((char *)path, buf);
  return CT_CALL_HOOK(ct_stat_hook((char *)path, buf));
}

int lstat(const char *path, struct stat *buf) __attribute__((visibility("default")));
int lstat(const char *path, struct stat *buf) {
  CT_KEEP_UNARMED(int, ct_linux_preload_real_lstat((char *)path, buf),
                  CT_SYS_FSTATAT, AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW);
  if (CT_BYPASS() || ct_lstat_hook == NULL)
    return ct_linux_preload_real_lstat((char *)path, buf);
  return CT_CALL_HOOK(ct_lstat_hook((char *)path, buf));
}

int __xstat(int ver, const char *path, struct stat *buf) __attribute__((visibility("default")));
int __xstat(int ver, const char *path, struct stat *buf) {
  if (CT_BYPASS() || ct_stat_hook == NULL) {
    if (real_xstat_ptr == NULL) real_xstat_ptr = (ct_xstat_real_fn)ct_resolve("__xstat");
    if (real_xstat_ptr == NULL) return ct_linux_preload_real_stat((char *)path, buf);
    return real_xstat_ptr(ver, path, buf);
  }
  return CT_CALL_HOOK(ct_stat_hook((char *)path, buf));
}

int __lxstat(int ver, const char *path, struct stat *buf) __attribute__((visibility("default")));
int __lxstat(int ver, const char *path, struct stat *buf) {
  if (CT_BYPASS() || ct_lstat_hook == NULL) {
    if (real_lxstat_ptr == NULL) real_lxstat_ptr = (ct_xstat_real_fn)ct_resolve("__lxstat");
    if (real_lxstat_ptr == NULL) return ct_linux_preload_real_lstat((char *)path, buf);
    return real_lxstat_ptr(ver, path, buf);
  }
  return CT_CALL_HOOK(ct_lstat_hook((char *)path, buf));
}

DIR *opendir(const char *path) __attribute__((visibility("default")));
DIR *opendir(const char *path) {
  if (CT_BYPASS() || ct_opendir_hook == NULL)
    return (DIR *)ct_linux_preload_real_opendir((char *)path);
  return (DIR *)CT_CALL_HOOK(ct_opendir_hook((char *)path));
}

struct dirent *readdir(DIR *dirp) __attribute__((visibility("default")));
struct dirent *readdir(DIR *dirp) {
  if (CT_BYPASS() || ct_readdir_hook == NULL)
    return (struct dirent *)ct_linux_preload_real_readdir((void *)dirp);
  return (struct dirent *)CT_CALL_HOOK(ct_readdir_hook((void *)dirp));
}

int closedir(DIR *dirp) __attribute__((visibility("default")));
int closedir(DIR *dirp) {
  if (CT_BYPASS() || ct_closedir_hook == NULL)
    return ct_linux_preload_real_closedir((void *)dirp);
  return CT_CALL_HOOK(ct_closedir_hook((void *)dirp));
}

FILE *fopen(const char *path, const char *mode) __attribute__((visibility("default")));
FILE *fopen(const char *path, const char *mode) {
  if (CT_BYPASS() || ct_fopen_hook == NULL)
    return (FILE *)ct_linux_preload_real_fopen((char *)path, (char *)mode);
  return (FILE *)CT_CALL_HOOK(ct_fopen_hook((char *)path, (char *)mode));
}

FILE *fopen64(const char *path, const char *mode) __attribute__((visibility("default")));
FILE *fopen64(const char *path, const char *mode) {
  if (CT_BYPASS() || ct_fopen64_hook == NULL)
    return (FILE *)ct_linux_preload_real_fopen64((char *)path, (char *)mode);
  return (FILE *)CT_CALL_HOOK(ct_fopen64_hook((char *)path, (char *)mode));
}

size_t fread(void *buf, size_t size, size_t nmemb, FILE *stream)
    __attribute__((visibility("default")));
size_t fread(void *buf, size_t size, size_t nmemb, FILE *stream) {
  if (CT_BYPASS() || ct_fread_hook == NULL)
    return ct_linux_preload_real_fread(buf, size, nmemb, (void *)stream);
  return CT_CALL_HOOK(ct_fread_hook(buf, size, nmemb, (void *)stream));
}

int fclose(FILE *stream) __attribute__((visibility("default")));
int fclose(FILE *stream) {
  if (CT_BYPASS() || ct_fclose_hook == NULL)
    return ct_linux_preload_real_fclose((void *)stream);
  return CT_CALL_HOOK(ct_fclose_hook((void *)stream));
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
    __attribute__((visibility("default")));
int connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
  if (__builtin_expect(ct_unarmed_call_to_keep(), 0) &&
      ct_linux_preload_keep_unarmed_connect != NULL) {
    int rc = ct_linux_preload_real_connect(fd, (void *)addr,
                                           (unsigned int)addrlen);
    int saved_errno = errno;
    ct_linux_preload_keep_unarmed_connect(fd, (void *)addr,
        (unsigned int)addrlen, rc == 0 ? 0 : saved_errno);
    errno = saved_errno;
    return rc;
  }
  if (CT_BYPASS() || ct_connect_hook == NULL)
    return ct_linux_preload_real_connect(fd, (void *)addr, (unsigned int)addrlen);
  return CT_CALL_HOOK(ct_connect_hook(fd, (void *)addr, (unsigned int)addrlen));
}

/* THE WAIT FAMILY. A child this process reaps never reaches the monitor's
 * reaper, so its parent's shim reports how it ended: a child killed by a
 * fault signal is an event loss (docs/contributors/architecture.md,
 * "Processes killed by a fault signal"). The call itself is unchanged; a
 * caller that asked for no status gets none, but the shim reads one. */
static int ct_note_reaped_call(long pid, int signal) {
  ct_reaped_hook(pid, signal);
  return 0;
}

static void ct_note_reaped_signal(long pid, int signal) {
  if (CT_BYPASS() || ct_reaped_hook == NULL) return;
  int saved = errno;
  (void)CT_CALL_HOOK(ct_note_reaped_call(pid, signal));
  errno = saved;
}

static void ct_note_reaped(long pid, int status) {
  if (pid <= 0 || !WIFSIGNALED(status)) return;
  ct_note_reaped_signal(pid, WTERMSIG(status));
}

/* A wait4 or waitid that failed with EFAULT: the kernel reaps the child
 * before it copies the status (or the rusage) out, so a child was reaped
 * whose end nobody can read. Call with errno as the wait left it. */
static void ct_note_wait_fault(long r) {
  if (r < 0 && errno == EFAULT) ct_note_reaped_signal(0, CT_REAPED_UNKNOWN);
}

/* The wait status of a shell that system(3) or pclose(3) reaped inside the C
 * runtime, where no wait wrapper of the shim runs. Its pid is not known. */
static void ct_note_shell_status(int status) {
  if (status != -1 && WIFSIGNALED(status))
    ct_note_reaped_signal(0, WTERMSIG(status));
}

static void ct_raw_note_reaped(long nr, const long *kernel_args, long result) {
#if defined(SYS_wait4) && defined(SYS_waitid)
  if ((nr == SYS_wait4 || nr == SYS_waitid) && result == -EFAULT)
    ct_note_reaped_signal(0, CT_REAPED_UNKNOWN);
#endif
#ifdef SYS_wait4
  if (nr == SYS_wait4 && result > 0) {
    if (kernel_args[1] == 0)
      ct_note_reaped_signal(result, CT_REAPED_UNKNOWN);
    else
      ct_note_reaped(result, *(const int *)kernel_args[1]);
  }
#endif
#ifdef SYS_waitid
  if (nr == SYS_waitid && result == 0 && (kernel_args[3] & WNOWAIT) == 0) {
    const siginfo_t *si = (const siginfo_t *)kernel_args[2];
    if (si == NULL)
      ct_note_reaped_signal(0, CT_REAPED_UNKNOWN);
    else if (si->si_pid != 0 &&
             (si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED))
      ct_note_reaped_signal(si->si_pid, si->si_status);
  }
#endif
  (void)nr;
  (void)kernel_args;
  (void)result;
}

pid_t waitpid(pid_t pid, int *status, int options)
    __attribute__((visibility("default")));
pid_t waitpid(pid_t pid, int *status, int options) {
  int local = 0;
  int *st = status != NULL ? status : &local;
  pid_t r = ct_linux_preload_real_waitpid(pid, st, options);
  if (r > 0) ct_note_reaped(r, *st);
  else ct_note_wait_fault(r);
  return r;
}

pid_t wait(int *status) __attribute__((visibility("default")));
pid_t wait(int *status) {
  int local = 0;
  int *st = status != NULL ? status : &local;
  pid_t r = ct_linux_preload_real_waitpid(-1, st, 0);
  if (r > 0) ct_note_reaped(r, *st);
  else ct_note_wait_fault(r);
  return r;
}

pid_t wait4(pid_t pid, int *status, int options, struct rusage *usage)
    __attribute__((visibility("default")));
pid_t wait4(pid_t pid, int *status, int options, struct rusage *usage) {
  int local = 0;
  int *st = status != NULL ? status : &local;
  pid_t r = ct_linux_preload_real_wait4(pid, st, options, usage);
  if (r > 0) ct_note_reaped(r, *st);
  else ct_note_wait_fault(r);
  return r;
}

pid_t wait3(int *status, int options, struct rusage *usage)
    __attribute__((visibility("default")));
pid_t wait3(int *status, int options, struct rusage *usage) {
  int local = 0;
  int *st = status != NULL ? status : &local;
  pid_t r = ct_linux_preload_real_wait4(-1, st, options, usage);
  if (r > 0) ct_note_reaped(r, *st);
  else ct_note_wait_fault(r);
  return r;
}

int waitid(idtype_t idtype, id_t id, siginfo_t *info, int options)
    __attribute__((visibility("default")));
int waitid(idtype_t idtype, id_t id, siginfo_t *info, int options) {
  /* A caller with no siginfo gets a pooled one (not 128 bytes of this
   * hook's stack); with every one busy, the call goes as it came, and a
   * reap it may have made is reported as unknown. */
  struct ct_reap_buffers *pooled = info == NULL ? ct_reap_take() : NULL;
  siginfo_t *si = info != NULL ? info : pooled != NULL ? &pooled->info : NULL;
  if (si != NULL) si->si_pid = 0;
  int r = ct_linux_preload_real_waitid((int)idtype, (long)id, si, options);
  ct_note_wait_fault(r);
  if (r == 0 && (options & WNOWAIT) == 0) {
    if (si == NULL)
      ct_note_reaped_signal(0, CT_REAPED_UNKNOWN);
    else if (si->si_pid != 0 &&
             (si->si_code == CLD_KILLED || si->si_code == CLD_DUMPED))
      ct_note_reaped_signal(si->si_pid, si->si_status);
  }
  ct_reap_give(pooled);
  return r;
}

int pipe(int fds[2]) __attribute__((visibility("default")));
int pipe(int fds[2]) {
  if (CT_BYPASS() || ct_pipe_hook == NULL)
    return ct_linux_preload_real_pipe((void *)fds);
  return CT_CALL_HOOK(ct_pipe_hook((void *)fds));
}

int pipe2(int fds[2], int flags) __attribute__((visibility("default")));
int pipe2(int fds[2], int flags) {
  if (CT_BYPASS() || ct_pipe2_hook == NULL)
    return ct_linux_preload_real_pipe2((void *)fds, flags);
  return CT_CALL_HOOK(ct_pipe2_hook((void *)fds, flags));
}

int socketpair(int domain, int type, int protocol, int sv[2])
    __attribute__((visibility("default")));
int socketpair(int domain, int type, int protocol, int sv[2]) {
  if (CT_BYPASS() || ct_socketpair_hook == NULL)
    return ct_linux_preload_real_socketpair(domain, type, protocol, (void *)sv);
  return CT_CALL_HOOK(ct_socketpair_hook(domain, type, protocol, (void *)sv));
}

ssize_t sendfile(int out_fd, int in_fd, off_t *offset, size_t count)
    __attribute__((visibility("default")));
ssize_t sendfile(int out_fd, int in_fd, off_t *offset, size_t count) {
  if (CT_BYPASS() || ct_sendfile_hook == NULL)
    return (ssize_t)ct_linux_preload_real_sendfile(out_fd, in_fd, offset, count);
  return (ssize_t)CT_CALL_HOOK(ct_sendfile_hook(out_fd, in_fd, offset, count));
}

ssize_t copy_file_range(int in_fd, loff_t *off_in, int out_fd,
                        loff_t *off_out, size_t len, unsigned int flags)
    __attribute__((visibility("default")));
ssize_t copy_file_range(int in_fd, loff_t *off_in, int out_fd,
                        loff_t *off_out, size_t len, unsigned int flags) {
  if (CT_BYPASS() || ct_copy_file_range_hook == NULL)
    return (ssize_t)ct_linux_preload_real_copy_file_range(
      in_fd, off_in, out_fd, off_out, len, flags);
  return (ssize_t)CT_CALL_HOOK(ct_copy_file_range_hook(
    in_fd, off_in, out_fd, off_out, len, flags));
}

ssize_t splice(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out,
               size_t len, unsigned int flags)
    __attribute__((visibility("default")));
ssize_t splice(int fd_in, loff_t *off_in, int fd_out, loff_t *off_out,
               size_t len, unsigned int flags) {
  if (CT_BYPASS() || ct_splice_hook == NULL)
    return (ssize_t)ct_linux_preload_real_splice(
      fd_in, off_in, fd_out, off_out, len, flags);
  return (ssize_t)CT_CALL_HOOK(ct_splice_hook(
    fd_in, off_in, fd_out, off_out, len, flags));
}

int link(const char *oldpath, const char *newpath)
    __attribute__((visibility("default")));
int link(const char *oldpath, const char *newpath) {
  if (CT_BYPASS() || ct_link_hook == NULL)
    return ct_linux_preload_real_link((char *)oldpath, (char *)newpath);
  return CT_CALL_HOOK(ct_link_hook((char *)oldpath, (char *)newpath));
}

int linkat(int olddirfd, const char *oldpath, int newdirfd,
           const char *newpath, int flags)
    __attribute__((visibility("default")));
int linkat(int olddirfd, const char *oldpath, int newdirfd,
           const char *newpath, int flags) {
  if (CT_BYPASS() || ct_linkat_hook == NULL)
    return ct_linux_preload_real_linkat(
      olddirfd, (char *)oldpath, newdirfd, (char *)newpath, flags);
  return CT_CALL_HOOK(ct_linkat_hook(
    olddirfd, (char *)oldpath, newdirfd, (char *)newpath, flags));
}

int rename(const char *oldpath, const char *newpath)
    __attribute__((visibility("default")));
int rename(const char *oldpath, const char *newpath) {
  if (CT_BYPASS() || ct_rename_hook == NULL)
    return ct_linux_preload_real_rename((char *)oldpath, (char *)newpath);
  return CT_CALL_HOOK(ct_rename_hook((char *)oldpath, (char *)newpath));
}

int renameat(int olddirfd, const char *oldpath, int newdirfd,
             const char *newpath)
    __attribute__((visibility("default")));
int renameat(int olddirfd, const char *oldpath, int newdirfd,
             const char *newpath) {
  if (CT_BYPASS() || ct_renameat_hook == NULL)
    return ct_linux_preload_real_renameat(
      olddirfd, (char *)oldpath, newdirfd, (char *)newpath);
  return CT_CALL_HOOK(ct_renameat_hook(
    olddirfd, (char *)oldpath, newdirfd, (char *)newpath));
}

int renameat2(int olddirfd, const char *oldpath, int newdirfd,
              const char *newpath, unsigned int flags)
    __attribute__((visibility("default")));
int renameat2(int olddirfd, const char *oldpath, int newdirfd,
              const char *newpath, unsigned int flags) {
  if (CT_BYPASS() || ct_renameat2_hook == NULL)
    return ct_linux_preload_real_renameat2(
      olddirfd, (char *)oldpath, newdirfd, (char *)newpath, flags);
  return CT_CALL_HOOK(ct_renameat2_hook(
    olddirfd, (char *)oldpath, newdirfd, (char *)newpath, flags));
}

void *dlopen(const char *path, int flags) __attribute__((visibility("default")));
void *dlopen(const char *path, int flags) {
  /* Transparency: resolve a bare soname against the ORIGINAL caller's
     RPATH/RUNPATH (not the shim's) before the real dlopen. See
     ct_linux_preload_resolve_dlopen_caller_path. */
  ct_dlopen_scratch *scratch = ct_dlopen_scratch_new(path);
  const int known = scratch != NULL ? ct_dlopen_loaded(path, scratch) : 0;
  const char *rp = NULL;
  if (known == 1) {
    ct_dlopen_scratch_free(scratch);
    scratch = NULL;
  } else if (known == 2) {
    rp = scratch->resolved;
  }
  if (rp == NULL)
    rp = ct_linux_preload_resolve_dlopen_caller_path(
        path, __builtin_return_address(0), scratch);
  void *handle;
  if ((flags & RTLD_NOLOAD) != 0 && ct_unarmed_call_to_keep())
    /* It loads nothing: before the hooks are registered there is nothing to
     * keep of it. */
    handle = ct_linux_preload_real_dlopen((char *)rp, flags);
  else if (CT_BYPASS() || ct_dlopen_hook == NULL)
    handle = ct_linux_preload_real_dlopen((char *)rp, flags);
  else
    handle = CT_CALL_HOOK(ct_dlopen_hook((char *)rp, flags));
  if (handle != NULL && scratch != NULL && known == 0)
    ct_dlopen_note_opened(path, handle);
  ct_dlopen_scratch_free(scratch);
  return handle;
}

void *dlmopen(Lmid_t namespace_id, const char *path, int flags)
    __attribute__((visibility("default")));
void *dlmopen(Lmid_t namespace_id, const char *path, int flags) {
  ct_dlopen_scratch *scratch = ct_dlopen_scratch_new(path);
  /* Another namespace has loaded objects of its own. */
  const int known = scratch != NULL && namespace_id == LM_ID_BASE ?
      ct_dlopen_loaded(path, scratch) : 0;
  const char *rp = NULL;
  if (known == 1) {
    ct_dlopen_scratch_free(scratch);
    scratch = NULL;
  } else if (known == 2) {
    rp = scratch->resolved;
  }
  if (rp == NULL)
    rp = ct_linux_preload_resolve_dlopen_caller_path(
        path, __builtin_return_address(0), scratch);
  void *handle;
  if (CT_BYPASS() || ct_dlmopen_hook == NULL)
    handle = ct_linux_preload_real_dlmopen((long)namespace_id, (char *)rp,
                                           flags);
  else
    handle = CT_CALL_HOOK(ct_dlmopen_hook((long)namespace_id, (char *)rp,
                                          flags));
  if (handle != NULL && scratch != NULL && known == 0 &&
      namespace_id == LM_ID_BASE)
    ct_dlopen_note_opened(path, handle);
  ct_dlopen_scratch_free(scratch);
  return handle;
}

/* --- Monitor transparency: RTLD_NEXT and RTLD_DEFAULT are answered relative
 * to the caller ---------------------------------------------------------------
 *
 * glibc answers dlsym(RTLD_NEXT, name) with the first definition of `name`
 * loaded after the object that CALLED dlsym, and finds that object from
 * dlsym's return address (musl does the same). It answers
 * dlsym(RTLD_DEFAULT, name) from the CALLER's lookup scope, found the same
 * way. The shim interposes dlsym for the vDSO replacement and for the exec
 * and spawn functions (ct_linux_preload_start_hook_for), and the hooked path
 * reaches the real dlsym from inside the shim, so a lookup forwarded that way
 * is answered relative to the SHIM:
 *
 *   - an LD_PRELOAD hook library loaded after the shim (`io-mon run` prepends
 *     the shim to the inherited LD_PRELOAD) gets its OWN export as the "next"
 *     definition, and its hook calls itself until the stack overflows. Agent
 *     Harbor's command-trace shim died this way in every monitored process;
 *   - an object loaded before the shim (the program, or a hook library
 *     preloaded ahead of it) asking for a function the shim hooks gets
 *     libc's, which skips the shim and leaves its calls unobserved;
 *   - an RTLD_DEFAULT lookup is answered from the shim's own scope, which
 *     puts the shim first because it links with -Bsymbolic (DT_SYMBOLIC), so
 *     a function that a hook library preloaded ahead of the shim also defines
 *     resolves to the shim's definition instead of the hook library's.
 *
 * Unlike dlopen (see "caller-scoped dlopen soname resolution"), the answer
 * cannot be recomputed here: the search runs over the loader's private scope
 * list, which the public link_map does not expose. So the exported dlsym is a
 * small entry stub that sends an RTLD_NEXT or RTLD_DEFAULT lookup to the real
 * dlsym with a TAIL JUMP, leaving the caller's return address in place for
 * the loader to read. A lookup on any other handle does not depend on the
 * caller and takes the hooked path. That path replaces exec and spawn
 * functions, which a pseudo-handle lookup finds by the ordinary preload
 * order, and vDSO entry points, which neither pseudo-handle resolves:
 * the vDSO is not in any object's search scope (measured: dlsym(RTLD_NEXT, "__vdso_clock_gettime")
 * and dlsym(RTLD_DEFAULT, "__vdso_clock_gettime") are NULL, while the vDSO's
 * own handle answers). The one exception is a program that first promotes
 * the vDSO into the global scope with dlopen("linux-vdso.so.1", RTLD_NOW |
 * RTLD_NOLOAD | RTLD_GLOBAL); its later pseudo-handle lookups of __vdso_*
 * names get the unreplaced entries.
 * A lookup the shim itself makes still names the shim, as it always did.
 *
 * A tail call cannot be requested portably in C (GCC gained `musttail` only
 * in 15), hence assembly. An architecture without a stub keeps the old
 * shim-relative behaviour. */
static void *ct_next_for_handle(void *handle, const char *name,
                                const void *caller, void *found);
void *ct_linux_preload_hooked_dlsym(void *handle, const char *name,
                                    const void *caller)
    __attribute__((visibility("hidden"), used));
void *ct_linux_preload_hooked_dlsym(void *handle, const char *name,
                                    const void *caller) {
  void *found;
  if (ct_unarmed_call_to_keep()) {
    /* Before the hooks are registered only the names whose answer is replaced
     * or watched matter; asking for another one is nothing to record. */
    found = ct_linux_preload_real_dlsym(handle, (char *)name);
    void *answer = ct_next_for_handle(handle, name, caller, found);
    if (answer != NULL) return answer;
    if (name == NULL || strncmp(name, "__vdso", 6) == 0 ||
        strncmp(name, "__kernel", 8) == 0 ||
        ct_linux_preload_evidence_function == NULL ||
        ct_linux_preload_evidence_function(name))
      ct_linux_preload_note_unarmed_call();
    return found;
  }
  if (CT_BYPASS() || ct_dlsym_hook == NULL)
    found = ct_linux_preload_real_dlsym(handle, (char *)name);
  else
    found = CT_CALL_HOOK(ct_dlsym_hook(handle, (char *)name));
  void *answer = ct_next_for_handle(handle, name, caller, found);
  return answer != NULL ? answer : found;
}
/* For the entry stub: a pseudo-handle lookup of a hook library, or NULL. */
extern void *ct_linux_preload_next_lookup(void *handle, const char *name,
                                          const void *caller)
    __attribute__((visibility("hidden")));

#if defined(__x86_64__)
/* RTLD_NEXT is ((void *)-1l) and RTLD_DEFAULT is ((void *)0). At entry %rsp
 * is 8 mod 16; the two pushes and the 8-byte adjustment realign it for the
 * resolver call. `endbr64` is a NOP
 * unless indirect-branch tracking is enforced, where it admits the caller's
 * indirect call (as `bti c` does on AArch64). */
__asm__(
  ".pushsection .text\n"
  ".globl ct_linux_preload_public_dlsym\n"
  ".type ct_linux_preload_public_dlsym, @function\n"
  "ct_linux_preload_public_dlsym:\n"
  "  .cfi_startproc\n"
  "  endbr64\n"
  "  cmpq $-1, %rdi\n"
  "  je 3f\n"
  "  testq %rdi, %rdi\n"
  "  jne 2f\n"
  "3:\n"
  "  pushq %rdi\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  pushq %rsi\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  subq $8, %rsp\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  movq 24(%rsp), %rdx\n"
  "  call ct_linux_preload_next_lookup\n"
  "  addq $8, %rsp\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  popq %rsi\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  popq %rdi\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  testq %rax, %rax\n"
  "  jz 0f\n"
  "  ret\n"
  "0:\n"
  "  movq ct_linux_preload_dlsym_entry_real(%rip), %rax\n"
  "  testq %rax, %rax\n"
  "  jz 1f\n"
  "  jmp *%rax\n"
  "1:\n"
  "  pushq %rdi\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  pushq %rsi\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  subq $8, %rsp\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  call ct_linux_preload_dlsym_entry_resolve\n"
  "  addq $8, %rsp\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  popq %rsi\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  popq %rdi\n"
  "  .cfi_adjust_cfa_offset -8\n"
  "  testq %rax, %rax\n"
  "  jz 2f\n"
  "  jmp *%rax\n"
  "2:\n"
  "  movq (%rsp), %rdx\n"
  "  jmp ct_linux_preload_hooked_dlsym\n"
  "  .cfi_endproc\n"
  ".size ct_linux_preload_public_dlsym, .-ct_linux_preload_public_dlsym\n"
  ".popsection\n");
#define CT_DLSYM_ENTRY_STUB 1
#elif defined(__aarch64__)
/* `bti c` is a NOP unless branch protection is enforced, where it admits the
 * caller's indirect call; the real dlsym is reached through x16, which a
 * `bti c` landing pad accepts. */
__asm__(
  ".pushsection .text\n"
  ".globl ct_linux_preload_public_dlsym\n"
  ".type ct_linux_preload_public_dlsym, %function\n"
  ".p2align 2\n"
  "ct_linux_preload_public_dlsym:\n"
  "  .cfi_startproc\n"
  "  hint #34\n"
  "  cmn x0, #1\n"
  "  b.eq 3f\n"
  "  cbnz x0, 2f\n"
  "3:\n"
  "  stp x29, x30, [sp, #-32]!\n"
  "  .cfi_def_cfa_offset 32\n"
  "  .cfi_offset 29, -32\n"
  "  .cfi_offset 30, -24\n"
  "  mov x29, sp\n"
  "  stp x0, x1, [sp, #16]\n"
  "  mov x2, x30\n"
  "  bl ct_linux_preload_next_lookup\n"
  "  mov x16, x0\n"
  "  ldp x0, x1, [sp, #16]\n"
  "  ldp x29, x30, [sp], #32\n"
  "  .cfi_def_cfa_offset 0\n"
  "  .cfi_restore 29\n"
  "  .cfi_restore 30\n"
  "  cbz x16, 0f\n"
  "  mov x0, x16\n"
  "  ret\n"
  "0:\n"
  "  adrp x16, ct_linux_preload_dlsym_entry_real\n"
  "  ldr x16, [x16, #:lo12:ct_linux_preload_dlsym_entry_real]\n"
  "  cbz x16, 1f\n"
  "  br x16\n"
  "1:\n"
  "  stp x29, x30, [sp, #-32]!\n"
  "  .cfi_def_cfa_offset 32\n"
  "  .cfi_offset 29, -32\n"
  "  .cfi_offset 30, -24\n"
  "  mov x29, sp\n"
  "  stp x0, x1, [sp, #16]\n"
  "  bl ct_linux_preload_dlsym_entry_resolve\n"
  "  mov x16, x0\n"
  "  ldp x0, x1, [sp, #16]\n"
  "  ldp x29, x30, [sp], #32\n"
  "  .cfi_def_cfa_offset 0\n"
  "  .cfi_restore 29\n"
  "  .cfi_restore 30\n"
  "  cbz x16, 2f\n"
  "  br x16\n"
  "2:\n"
  "  mov x2, x30\n"
  "  b ct_linux_preload_hooked_dlsym\n"
  "  .cfi_endproc\n"
  ".size ct_linux_preload_public_dlsym, .-ct_linux_preload_public_dlsym\n"
  ".popsection\n");
#define CT_DLSYM_ENTRY_STUB 1
#elif defined(__arm__) && defined(__ARM_EABI__)
/* ARM state, whatever the C code around it is compiled as: `bl` to the
 * resolver is turned into `blx` by the linker when it is Thumb, and the
 * hooked path is entered with `bx` on an address whose low bit R_ARM_REL32
 * sets for a Thumb target. The push keeps the stack 8-byte aligned. */
__asm__(
  ".pushsection .text\n"
  ".arm\n"
  ".globl ct_linux_preload_public_dlsym\n"
  ".type ct_linux_preload_public_dlsym, %function\n"
  ".p2align 2\n"
  "ct_linux_preload_public_dlsym:\n"
  "  cmn r0, #1\n"
  "  beq 3f\n"
  "  cmp r0, #0\n"
  "  bne 2f\n"
  "3:\n"
  "  push {r0, r1, r2, lr}\n"
  "  mov r2, lr\n"
  "  bl ct_linux_preload_next_lookup\n"
  "  mov r12, r0\n"
  "  pop {r0, r1, r2, lr}\n"
  "  cmp r12, #0\n"
  "  beq 6f\n"
  "  mov r0, r12\n"
  "  bx lr\n"
  "6:\n"
  "  ldr r12, 4f\n"
  "0:\n"
  "  add r12, pc, r12\n"
  "  ldr r12, [r12]\n"
  "  cmp r12, #0\n"
  "  beq 1f\n"
  "  bx r12\n"
  "1:\n"
  "  push {r0, r1, r2, lr}\n"
  "  bl ct_linux_preload_dlsym_entry_resolve\n"
  "  mov r12, r0\n"
  "  pop {r0, r1, r2, lr}\n"
  "  cmp r12, #0\n"
  "  bxne r12\n"
  "2:\n"
  "  mov r2, lr\n"
  "  ldr r12, 5f\n"
  "7:\n"
  "  add r12, pc, r12\n"
  "  bx r12\n"
  "  .p2align 2\n"
  "4:\n"
  "  .word ct_linux_preload_dlsym_entry_real - (0b + 8)\n"
  "5:\n"
  "  .word ct_linux_preload_hooked_dlsym - (7b + 8)\n"
  ".size ct_linux_preload_public_dlsym, .-ct_linux_preload_public_dlsym\n"
  ".popsection\n");
#define CT_DLSYM_ENTRY_STUB 1
#endif

#ifdef CT_DLSYM_ENTRY_STUB
/* The aliases and versions the C definition below gives an architecture
 * without a stub. GCC rejects an alias attribute whose target only assembly
 * defines, so they are made in assembly too. */
__asm__(
  ".globl ct_linux_preload_public_dlsym_glibc_base\n"
  ".type ct_linux_preload_public_dlsym_glibc_base, %function\n"
  ".set ct_linux_preload_public_dlsym_glibc_base, ct_linux_preload_public_dlsym\n"
  ".globl ct_linux_preload_public_dlsym_glibc_2_34\n"
  ".type ct_linux_preload_public_dlsym_glibc_2_34, %function\n"
  ".set ct_linux_preload_public_dlsym_glibc_2_34, ct_linux_preload_public_dlsym\n"
  ".symver ct_linux_preload_public_dlsym_glibc_base,dlsym@" CT_DLSYM_GLIBC_BASE "\n"
  ".symver ct_linux_preload_public_dlsym_glibc_2_34,dlsym@@GLIBC_2.34\n");
#else /* !CT_DLSYM_ENTRY_STUB */
void *ct_linux_preload_public_dlsym(void *handle, const char *name)
    __attribute__((visibility("default")));
void *ct_linux_preload_public_dlsym(void *handle, const char *name) {
  const void *caller = __builtin_return_address(0);
  if (handle == RTLD_NEXT || handle == RTLD_DEFAULT) {
    void *answer = ct_linux_preload_next_lookup(handle, name, caller);
    if (answer != NULL) return answer;
  }
  return ct_linux_preload_hooked_dlsym(handle, name, caller);
}
void *ct_linux_preload_public_dlsym_glibc_base(void *handle, const char *name)
    __attribute__((alias("ct_linux_preload_public_dlsym"),
                   visibility("default")));
void *ct_linux_preload_public_dlsym_glibc_2_34(void *handle, const char *name)
    __attribute__((alias("ct_linux_preload_public_dlsym"),
                   visibility("default")));
__asm__(".symver ct_linux_preload_public_dlsym_glibc_base,dlsym@" CT_DLSYM_GLIBC_BASE);
__asm__(".symver ct_linux_preload_public_dlsym_glibc_2_34,dlsym@@GLIBC_2.34");
#endif /* CT_DLSYM_ENTRY_STUB */

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset)
    __attribute__((visibility("default")));
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
  if (CT_BYPASS() || ct_mmap_hook == NULL)
    return ct_linux_preload_real_mmap(addr, length, prot, flags, fd, (long)offset);
  return CT_CALL_HOOK(ct_mmap_hook(addr, length, prot, flags, fd, (long)offset));
}

int mprotect(void *addr, size_t length, int prot)
    __attribute__((visibility("default")));
int mprotect(void *addr, size_t length, int prot) {
  if (CT_BYPASS() || ct_mprotect_hook == NULL)
    return ct_linux_preload_real_mprotect(addr, length, prot);
  return CT_CALL_HOOK(ct_mprotect_hook(addr, length, prot));
}

int munmap(void *addr, size_t length)
    __attribute__((visibility("default")));
int munmap(void *addr, size_t length) {
  if (CT_BYPASS() || ct_munmap_hook == NULL)
    return ct_linux_preload_real_munmap(addr, length);
  return CT_CALL_HOOK(ct_munmap_hook(addr, length));
}

void *mremap(void *old_addr, size_t old_size, size_t new_size, int flags, ...)
    __attribute__((visibility("default")));
void *mremap(void *old_addr, size_t old_size, size_t new_size, int flags, ...) {
  void *new_addr = NULL;
  if ((flags & MREMAP_FIXED) != 0) {
    va_list ap;
    va_start(ap, flags);
    new_addr = va_arg(ap, void *);
    va_end(ap);
  }
  if (CT_BYPASS() || ct_mremap_hook == NULL)
    return ct_linux_preload_real_mremap(old_addr, old_size, new_size, flags, new_addr);
  return CT_CALL_HOOK(ct_mremap_hook(old_addr, old_size, new_size, flags, new_addr));
}

/* ---------------------------------------------------------------------------
 * LARGE-FILE ALIASES AND OBSERVE-ONLY INTERPOSITIONS
 *
 * WHY. An LD_PRELOAD interposition only sees calls made through the symbol
 * NAME it exports. Hosts import more names than the hook set covered: Node 24
 * imports mmap64, stat64 and lstat64; its libuv imports scandir, access,
 * readlink and realpath; Chromium also imports readdir64, fstatat64, statx
 * and sendfile64. Measured with `nm -D --undefined-only` against the shim's
 * exports on x86_64 glibc 2.42. A call through a name the shim does not
 * export goes straight to libc and is invisible:
 *   - V8 reserves its code range with mmap64, so the range never entered the
 *     preload mmap lifecycle and V8's mprotect(PROT_EXEC) of it was reported
 *     as an untracked executable mapping (a spurious mcIncomplete on every
 *     Node run);
 *   - worse, the reads behind fs.readdirSync (scandir), fs.existsSync
 *     (access) or fs.realpathSync.native (realpath) were simply not recorded,
 *     which can grade a run mcComplete with dependencies missing.
 *
 * LARGE-FILE ALIASES. On LP64 glibc each *64 function is the same function
 * as its plain twin (off_t and struct stat are already 64-bit; glibc defines
 * one as an alias of the other), so the shim exports the *64 names as
 * aliases of its existing interpositions. The asm label gives the symbol its
 * name without redeclaring the header's prototype.
 *
 * OBSERVE-ONLY. The other names need no hook chain: the real call runs
 * unchanged, then one observer records what it means — a path probe, a
 * directory enumeration, a DIR*-to-path association, or the mprotect
 * lifecycle check. Observers are registered by the shim
 * (ct_linux_preload_register_observers) and run inside the usual hook
 * re-entrancy guard, with errno preserved.
 * ------------------------------------------------------------------------- */
#if defined(__LP64__) && defined(__GLIBC__)
extern void *ct_mmap64_alias(void *, size_t, int, int, int, off_t)
    __asm__("mmap64") __attribute__((alias("mmap"), visibility("default")));
extern int ct_stat64_alias(const char *, struct stat *)
    __asm__("stat64") __attribute__((alias("stat"), visibility("default")));
extern int ct_lstat64_alias(const char *, struct stat *)
    __asm__("lstat64") __attribute__((alias("lstat"), visibility("default")));
extern struct dirent *ct_readdir64_alias(DIR *)
    __asm__("readdir64") __attribute__((alias("readdir"), visibility("default")));
extern ssize_t ct_sendfile64_alias(int, int, off_t *, size_t)
    __asm__("sendfile64") __attribute__((alias("sendfile"), visibility("default")));
#endif

typedef void (*ct_probe_observer_fn)(int dirfd, const char *path, int rc);
typedef void (*ct_enumerate_observer_fn)(int dirfd, const char *path, int rc);
typedef void (*ct_fdopendir_observer_fn)(int fd, void *dirp);
typedef void (*ct_mprotect_observer_fn)(void *addr, size_t len, int prot, int rc);
typedef void (*ct_localfd_create_observer_fn)(int fd);
static ct_probe_observer_fn ct_probe_observer = NULL;
static ct_localfd_create_observer_fn ct_localfd_create_observer = NULL;
static ct_enumerate_observer_fn ct_enumerate_observer = NULL;
static ct_fdopendir_observer_fn ct_fdopendir_observer = NULL;
static ct_mprotect_observer_fn ct_mprotect_observer = NULL;

/* Records the resolution of `path` (relative to `dirfd`) the way the kernel
 * and realpath(3) perform it: every symbolic link met on the way, with its
 * target, and the path it leads to. `follow_final` says whether the last
 * component is itself followed (realpath) or only read (readlink). */
typedef void (*ct_resolution_observer_fn)(int dirfd, const char *path,
                                          int follow_final);
static ct_resolution_observer_fn ct_resolution_observer = NULL;
void ct_linux_preload_register_resolution_observer(
    ct_resolution_observer_fn observer) {
  ct_resolution_observer = observer;
}

/* The resolution walk's primitives, unrecorded: what lstat(2) says the path
 * is (1 a symbolic link, 0 anything else, -1 absent or unreadable), and
 * readlink(2) through the real function. */
int ct_linux_preload_lstat_kind(const char *path) {
  struct stat st;
  if (ct_linux_preload_real_lstat((char *)path, &st) != 0) return -1;
  return S_ISLNK(st.st_mode) ? 1 : 0;
}

long ct_linux_preload_real_readlink(const char *path, char *buf, size_t size) {
  if (real_readlink_ptr == NULL)
    real_readlink_ptr = (ct_readlink_real_fn)ct_resolve("readlink");
  if (real_readlink_ptr == NULL) { errno = ENOSYS; return -1; }
  return (long)real_readlink_ptr(path, buf, size);
}

void ct_linux_preload_register_observers(ct_probe_observer_fn probe,
                                         ct_enumerate_observer_fn enumerate,
                                         ct_fdopendir_observer_fn fdopendir_fn,
                                         ct_mprotect_observer_fn mprotect_fn,
                                         ct_localfd_create_observer_fn create_fn) {
  ct_localfd_create_observer = create_fn;
  ct_probe_observer = probe;
  ct_enumerate_observer = enumerate;
  ct_fdopendir_observer = fdopendir_fn;
  ct_mprotect_observer = mprotect_fn;
}

#define CT_OBSERVE(observer, ...) do { \
  if (!CT_BYPASS() && (observer) != NULL) { \
    int ct_saved_errno = errno; \
    stackable_linux_preload_enter_hook(); \
    (observer)(__VA_ARGS__); \
    stackable_linux_preload_exit_hook(); \
    errno = ct_saved_errno; \
  } \
} while (0)

#define CT_OBSERVED_REAL(slot, type, name, fail) do { \
  if ((slot) == NULL) (slot) = (type)ct_resolve(name); \
  if ((slot) == NULL) { errno = ENOSYS; return fail; } \
} while (0)

static int ct_go_access(const char *path, int mode) {
  CT_ONWARD(access, real_access_ptr, CT_FAMILY_ACCESS, path, -1, 0, 0,
            path, mode);
}

int access(const char *path, int mode) __attribute__((visibility("default")));
int access(const char *path, int mode) {
  CT_OBSERVED_REAL(real_access_ptr, ct_access_real_fn, "access", -1);
  CT_KEEP_UNARMED(int, ct_go_access(path, mode), SYS_faccessat, AT_FDCWD, path,
                  mode, 0);
  int rc = ct_go_access(path, mode);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc);
  return rc;
}

int faccessat(int dirfd, const char *path, int mode, int flags)
    __attribute__((visibility("default")));
int faccessat(int dirfd, const char *path, int mode, int flags) {
  CT_OBSERVED_REAL(real_faccessat_ptr, ct_faccessat_real_fn, "faccessat", -1);
  CT_KEEP_UNARMED(int, real_faccessat_ptr(dirfd, path, mode, flags),
                  SYS_faccessat, dirfd, path, mode, flags);
  int rc = real_faccessat_ptr(dirfd, path, mode, flags);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc);
  return rc;
}

ssize_t readlink(const char *path, char *buf, size_t size)
    __attribute__((visibility("default")));
ssize_t readlink(const char *path, char *buf, size_t size) {
  CT_OBSERVED_REAL(real_readlink_ptr, ct_readlink_real_fn, "readlink", -1);
  CT_KEEP_UNARMED(ssize_t, real_readlink_ptr(path, buf, size), SYS_readlinkat,
                  AT_FDCWD, path, buf, size);
  ssize_t rc = real_readlink_ptr(path, buf, size);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc < 0 ? -1 : 0);
  CT_OBSERVE(ct_resolution_observer, AT_FDCWD, path, 0);
  return rc;
}

ssize_t readlinkat(int dirfd, const char *path, char *buf, size_t size)
    __attribute__((visibility("default")));
ssize_t readlinkat(int dirfd, const char *path, char *buf, size_t size) {
  CT_OBSERVED_REAL(real_readlinkat_ptr, ct_readlinkat_real_fn, "readlinkat", -1);
  CT_KEEP_UNARMED(ssize_t, real_readlinkat_ptr(dirfd, path, buf, size),
                  SYS_readlinkat, dirfd, path, buf, size);
  ssize_t rc = real_readlinkat_ptr(dirfd, path, buf, size);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc < 0 ? -1 : 0);
  CT_OBSERVE(ct_resolution_observer, dirfd, path, 0);
  return rc;
}

/* realpath resolves every component inside libc, through calls no
 * interposition sees. Its result depends on more than the path the caller
 * named: on every symbolic link it follows and on where each one points
 * (a -> b -> c resolves to c, and retargeting b changes the answer while a
 * stays as it was). So besides the probe of the path asked about, the
 * resolution observer replays the walk and records each link it meets, with
 * its target, and the path it leads to, absent or not. */
char *realpath(const char *path, char *resolved)
    __attribute__((visibility("default")));
char *realpath(const char *path, char *resolved) {
  CT_OBSERVED_REAL(real_realpath_ptr, ct_realpath_real_fn, "realpath", NULL);
  char *rc = real_realpath_ptr(path, resolved);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc != NULL ? 0 : -1);
  CT_OBSERVE(ct_resolution_observer, AT_FDCWD, path, 1);
  return rc;
}

char *canonicalize_file_name(const char *path)
    __attribute__((visibility("default")));
char *canonicalize_file_name(const char *path) {
  CT_OBSERVED_REAL(real_canonicalize_file_name_ptr, ct_canonicalize_real_fn,
                   "canonicalize_file_name", NULL);
  char *rc = real_canonicalize_file_name_ptr(path);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc != NULL ? 0 : -1);
  CT_OBSERVE(ct_resolution_observer, AT_FDCWD, path, 1);
  return rc;
}

/* The _FORTIFY_SOURCE spellings: a caller compiled with fortification (the
 * default in nixpkgs' and most distributions' toolchains) calls these instead
 * of realpath/readlink, so they need the same observation. */
char *__realpath_chk(const char *path, char *resolved, size_t resolvedlen)
    __attribute__((visibility("default")));
char *__realpath_chk(const char *path, char *resolved, size_t resolvedlen) {
  CT_OBSERVED_REAL(real_realpath_chk_ptr, ct_realpath_chk_real_fn,
                   "__realpath_chk", NULL);
  char *rc = real_realpath_chk_ptr(path, resolved, resolvedlen);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc != NULL ? 0 : -1);
  CT_OBSERVE(ct_resolution_observer, AT_FDCWD, path, 1);
  return rc;
}

ssize_t __readlink_chk(const char *path, char *buf, size_t len, size_t buflen)
    __attribute__((visibility("default")));
ssize_t __readlink_chk(const char *path, char *buf, size_t len, size_t buflen) {
  CT_OBSERVED_REAL(real_readlink_chk_ptr, ct_readlink_chk_real_fn,
                   "__readlink_chk", -1);
  CT_KEEP_UNARMED(ssize_t, real_readlink_chk_ptr(path, buf, len, buflen),
                  SYS_readlinkat, AT_FDCWD, path, buf, len);
  ssize_t rc = real_readlink_chk_ptr(path, buf, len, buflen);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc < 0 ? -1 : 0);
  CT_OBSERVE(ct_resolution_observer, AT_FDCWD, path, 0);
  return rc;
}

ssize_t __readlinkat_chk(int dirfd, const char *path, char *buf, size_t len,
                         size_t buflen) __attribute__((visibility("default")));
ssize_t __readlinkat_chk(int dirfd, const char *path, char *buf, size_t len,
                         size_t buflen) {
  CT_OBSERVED_REAL(real_readlinkat_chk_ptr, ct_readlinkat_chk_real_fn,
                   "__readlinkat_chk", -1);
  CT_KEEP_UNARMED(ssize_t,
      real_readlinkat_chk_ptr(dirfd, path, buf, len, buflen),
      SYS_readlinkat, dirfd, path, buf, len);
  ssize_t rc = real_readlinkat_chk_ptr(dirfd, path, buf, len, buflen);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc < 0 ? -1 : 0);
  CT_OBSERVE(ct_resolution_observer, dirfd, path, 0);
  return rc;
}

/* scandir opens and reads the directory INSIDE libc (no PLT call reaches
 * the opendir/readdir interpositions), so it is recorded here as one
 * enumeration of the directory. */
int scandir(const char *dir, struct dirent ***namelist,
            int (*filter)(const struct dirent *),
            int (*compar)(const struct dirent **, const struct dirent **))
    __attribute__((visibility("default")));
int scandir(const char *dir, struct dirent ***namelist,
            int (*filter)(const struct dirent *),
            int (*compar)(const struct dirent **, const struct dirent **)) {
  CT_OBSERVED_REAL(real_scandir_ptr, ct_scandir_real_fn, "scandir", -1);
  int rc = real_scandir_ptr(dir, (void *)namelist, (void *)filter, (void *)compar);
  CT_OBSERVE(ct_enumerate_observer, AT_FDCWD, dir, rc);
  return rc;
}

/* Forwards the caller's buffers untouched, so it is correct on ILP32 too,
 * where the *64 function is not the plain one. */
#if defined(__GLIBC__)
int ct_scandir64_impl(const char *, void *, void *, void *)
    __asm__("scandir64") __attribute__((visibility("default")));
int ct_scandir64_impl(const char *dir, void *namelist, void *filter,
                      void *compar) {
  CT_OBSERVED_REAL(real_scandir64_ptr, ct_scandir_real_fn, "scandir64", -1);
  int rc = real_scandir64_ptr(dir, namelist, filter, compar);
  CT_OBSERVE(ct_enumerate_observer, AT_FDCWD, dir, rc);
  return rc;
}
#endif

/* glob(3) opens, reads and stats directories INSIDE libc (glibc calls
 * __opendir, __readdir64 and __fstatat64), so a scan made through it reaches
 * none of the interpositions: a pattern such as "<dir>/*.nimble" left no
 * evidence that <dir> was listed, although whether anything matches decides
 * the caller's outcome (Nim's walkFiles is glob on POSIX, and the compiler
 * finds a project's .nimble file with it). Darwin's glob calls the public
 * opendir, so the macOS backend already records these scans.
 *
 * glibc's GLOB_ALTDIRFUNC extension makes glob do all of its directory and
 * stat access through function pointers in the caller's glob_t
 * (https://sourceware.org/glibc/manual/latest/html_node/More-Flags-for-Globbing.html).
 * The interposition passes its own: each calls the real function and records
 * what the call means. Every directory glob scans is a directory enumeration
 * (one it cannot open is a probe of whether the name exists), and every name
 * it looks up with stat/lstat is a probe. The caller's glob_t fields and the
 * GLOB_ALTDIRFUNC bit of gl_flags are restored afterwards, so the caller sees
 * what an unmonitored glob returns.
 *
 * A caller that passes GLOB_ALTDIRFUNC itself does its own directory access,
 * observed through whatever its callbacks call; its glob runs unchanged.
 * On LP64 glibc struct dirent/stat are their *64 twins, so one set of
 * callbacks serves both glob and glob64.
 *
 * A scan is PATTERN-SCOPED: glob keeps only the entries that match one
 * component of the pattern, so the caller's outcome depends on which names
 * match it and on nothing else in the directory. The observer receives that
 * component whenever it can be named with certainty (see
 * ct_glob_scan_component), and NULL otherwise, in which case the scan is
 * reported as an ordinary full enumeration. Reporting a pattern that
 * matches fewer names than glob's would lose a dependency, so every
 * uncertain case falls back to the full listing. */
typedef void (*ct_glob_scan_observer_fn)(const char *path,
                                         const char *pattern);
static ct_glob_scan_observer_fn ct_glob_scan_observer = NULL;
void ct_linux_preload_register_glob_scan_observer(
    ct_glob_scan_observer_fn observer) {
  ct_glob_scan_observer = observer;
}

#if defined(__GLIBC__) && defined(GLOB_ALTDIRFUNC)
/* The pattern of the glob call running on this thread, or NULL when its
 * components cannot be mapped onto the directories glob opens. Saved and
 * restored around each call, so a glob made from inside an errfunc does not
 * clobber the outer call's. */
static __thread const char *ct_glob_active_pattern = NULL;

/* Advance past one '/'-separated component of `s`, skipping repeated
 * slashes first. Returns the component's start and stores its length. */
static const char *ct_glob_next_component(const char *s, size_t *len) {
  while (*s == '/') s++;
  const char *start = s;
  while (*s != '\0' && *s != '/') s++;
  *len = (size_t)(s - start);
  return start;
}

/* The pattern component glob matches against the entries of `dir`, copied
 * into `out` (NUL-terminated), or 0 when it cannot be named with certainty.
 *
 * glob builds every directory it opens by appending matched names to the
 * pattern's leading components, one name per component
 * (https://sourceware.org/git/?p=glibc.git;a=blob;f=posix/glob.c, glob and
 * glob_in_dir; its recursive scan of a wildcard dirname copies the
 * GLOB_ALTDIRFUNC callbacks into the inner glob_t, so intermediate levels
 * arrive here too). So the directory's component count is the index of the
 * component being matched: "<a>/x" under the pattern "<a>/ * /c*" (spaces
 * only to keep this comment closed) is matched against "c*". A pattern with
 * no '/' is matched against the working directory, which glob opens as ""
 * or ".".
 *
 * The one name this counting cannot place is a bare ".". glob opens the
 * working directory under it for a pattern's literal "./" prefix, but also
 * as the implicit start of a relative pattern whose FIRST component is a
 * wildcard (the "*" of "* /x*" is matched in "."), and when a wildcard such
 * as ".*" matched the entry "." itself. Only the literal prefix places the
 * component, so under a pattern with a '/' a bare "." is scoped only when
 * the pattern's first component is a literal ".".
 *
 * Certainty requires, and this returns 0 unless:
 * - the opened path is rooted exactly when the pattern is;
 * - each literal component of the pattern equals the opened path's
 *   component at that position (a wildcard component is the name glob
 *   matched, which this does not re-match);
 * - the component exists and uses only literals, '*' and '?'. Bracket
 *   expressions and backslash escapes are left to the full listing, so a
 *   consumer can match the reported pattern without reproducing fnmatch's
 *   locale-dependent classes;
 * - the component holds no whitespace, so it stays a single token in the
 *   record's whitespace-separated detail (GlobPatternDetailPrefix in
 *   io_mon/types.nim). */
static int ct_glob_scan_component(const char *pattern, const char *dir,
                                  char *out, size_t out_len) {
  if (pattern == NULL || dir == NULL) return 0;
  const char *component;
  size_t component_len;
  if (strchr(pattern, '/') == NULL) {
    if (!(dir[0] == '\0' || strcmp(dir, ".") == 0)) return 0;
    component = pattern;
    component_len = strlen(pattern);
  } else {
    if ((pattern[0] == '/') != (dir[0] == '/')) return 0;
    if (dir[0] == '\0') return 0;
    if (strcmp(dir, ".") == 0) {
      size_t first_len;
      const char *first = ct_glob_next_component(pattern, &first_len);
      if (first_len != 1 || first[0] != '.') return 0;
    }
    const char *p = pattern;
    const char *d = dir;
    for (;;) {
      size_t dir_len;
      const char *dir_part = ct_glob_next_component(d, &dir_len);
      component = ct_glob_next_component(p, &component_len);
      if (dir_len == 0) break;
      if (component_len == 0) return 0;
      if (strcspn(component, "*?[\\") >= component_len &&
          (component_len != dir_len ||
           memcmp(component, dir_part, dir_len) != 0))
        return 0;
      d = dir_part + dir_len;
      p = component + component_len;
    }
  }
  if (component_len == 0 || component_len >= out_len) return 0;
  for (size_t i = 0; i < component_len; i++)
    if (strchr("[\\ \t\n\r\v\f", component[i]) != NULL) return 0;
  memcpy(out, component, component_len);
  out[component_len] = '\0';
  return 1;
}

static void *ct_glob_opendir(const char *path) {
  void *dir = ct_linux_preload_real_opendir((char *)path);
  if (dir != NULL) {
    char component[256];
    const char *pattern =
        ct_glob_scan_component(ct_glob_active_pattern, path, component,
                               sizeof component)
            ? component
            : NULL;
    CT_OBSERVE(ct_glob_scan_observer, path, pattern);
  } else {
    /* glob skips a directory it cannot open (an absent name, a file, no
     * permission), so the outcome depends on whether the name exists. Keep
     * opendir's errno: glob hands it to the caller's errfunc. */
    int saved_errno = errno;
    struct stat st;
    int rc = ct_linux_preload_real_stat((char *)path, &st) == 0 ? 0 : -1;
    errno = saved_errno;
    CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc);
  }
  return dir;
}

#if !defined(__LP64__)
/* ILP32: glob, glob64 and __glob64_time64 are three functions whose
 * GLOB_ALTDIRFUNC callbacks take three different structures (dirent/stat,
 * dirent64/stat64, dirent64/__stat64_t64), unlike LP64 where they are one.
 * The interposition records the flavour of the call running on this thread
 * so the callbacks below forward to the real function of the matching
 * flavour; the caller's buffers are passed through untouched. Saved and
 * restored around each call, like ct_glob_active_pattern. */
#define CT_GLOB_PLAIN 0
#define CT_GLOB_LFS 1
#define CT_GLOB_TIME64 2
static __thread int ct_glob_flavor = CT_GLOB_PLAIN;

static void *ct_glob_flavor_real(const char *plain, const char *lfs,
                                 const char *time64) {
  const char *name = ct_glob_flavor == CT_GLOB_TIME64 ? time64
                   : ct_glob_flavor == CT_GLOB_LFS    ? lfs
                                                      : plain;
  return ct_resolve(name);
}
#endif

static struct dirent *ct_glob_readdir(void *dir) {
#if !defined(__LP64__)
  if (ct_glob_flavor != CT_GLOB_PLAIN) {
    if (real_readdir64_ptr == NULL)
      real_readdir64_ptr = (ct_ilp32_readdir64_fn)ct_resolve("readdir64");
    if (real_readdir64_ptr == NULL) { errno = ENOSYS; return NULL; }
    return (struct dirent *)real_readdir64_ptr(dir);
  }
#endif
  return (struct dirent *)ct_linux_preload_real_readdir(dir);
}

static void ct_glob_closedir(void *dir) {
  ct_linux_preload_real_closedir(dir);
}

static int ct_glob_stat(const char *path, struct stat *buf) {
  int rc;
#if !defined(__LP64__)
  if (ct_glob_flavor != CT_GLOB_PLAIN) {
    ct_ilp32_path_buf_fn real = (ct_ilp32_path_buf_fn)ct_glob_flavor_real(
        "stat", "stat64", "__stat64_time64");
    if (real == NULL) { errno = ENOSYS; rc = -1; }
    else rc = real(path, (void *)buf);
  } else
#endif
  rc = ct_linux_preload_real_stat((char *)path, buf);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc);
  return rc;
}

static int ct_glob_lstat(const char *path, struct stat *buf) {
  int rc;
#if !defined(__LP64__)
  if (ct_glob_flavor != CT_GLOB_PLAIN) {
    ct_ilp32_path_buf_fn real = (ct_ilp32_path_buf_fn)ct_glob_flavor_real(
        "lstat", "lstat64", "__lstat64_time64");
    if (real == NULL) { errno = ENOSYS; rc = -1; }
    else rc = real(path, (void *)buf);
  } else
#endif
  rc = ct_linux_preload_real_lstat((char *)path, buf);
  CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc);
  return rc;
}

static int ct_glob_observed(ct_glob_real_fn real, const char *pattern,
                            int flags, int (*errfunc)(const char *, int),
                            glob_t *pglob) {
  if (CT_BYPASS() || ct_glob_scan_observer == NULL || pglob == NULL ||
      (flags & GLOB_ALTDIRFUNC) != 0)
    return real(pattern, flags, errfunc, pglob);
  void (*saved_closedir)(void *) = pglob->gl_closedir;
  struct dirent *(*saved_readdir)(void *) = pglob->gl_readdir;
  void *(*saved_opendir)(const char *) = pglob->gl_opendir;
  int (*saved_lstat)(const char *, struct stat *) = pglob->gl_lstat;
  int (*saved_stat)(const char *, struct stat *) = pglob->gl_stat;
  pglob->gl_closedir = ct_glob_closedir;
  pglob->gl_readdir = ct_glob_readdir;
  pglob->gl_opendir = ct_glob_opendir;
  pglob->gl_lstat = ct_glob_lstat;
  pglob->gl_stat = ct_glob_stat;
  /* Brace and tilde expansion rewrite the pattern before any directory is
   * opened, so its components no longer line up with what glob opens: such
   * a call reports full enumerations. A backslash may escape a '/', which
   * would shift every component after it, so it is treated the same way. */
  const char *outer_pattern = ct_glob_active_pattern;
  int expands = ((flags & GLOB_BRACE) != 0 && strchr(pattern, '{') != NULL) ||
                ((flags & (GLOB_TILDE | GLOB_TILDE_CHECK)) != 0 &&
                 pattern[0] == '~') ||
                strchr(pattern, '\\') != NULL;
  ct_glob_active_pattern = expands ? NULL : pattern;
  int rc = real(pattern, flags | GLOB_ALTDIRFUNC, errfunc, pglob);
  int saved_errno = errno;
  ct_glob_active_pattern = outer_pattern;
  pglob->gl_closedir = saved_closedir;
  pglob->gl_readdir = saved_readdir;
  pglob->gl_opendir = saved_opendir;
  pglob->gl_lstat = saved_lstat;
  pglob->gl_stat = saved_stat;
  pglob->gl_flags &= ~GLOB_ALTDIRFUNC;
  errno = saved_errno;
  return rc;
}

int glob(const char *pattern, int flags, int (*errfunc)(const char *, int),
         glob_t *pglob) __attribute__((visibility("default")));
int glob(const char *pattern, int flags, int (*errfunc)(const char *, int),
         glob_t *pglob) {
  CT_OBSERVED_REAL(real_glob_ptr, ct_glob_real_fn, "glob", GLOB_ABORTED);
  return ct_glob_observed(real_glob_ptr, pattern, flags, errfunc, pglob);
}

int ct_glob64_impl(const char *, int, int (*)(const char *, int), glob_t *)
    __asm__("glob64") __attribute__((visibility("default")));
int ct_glob64_impl(const char *pattern, int flags,
                   int (*errfunc)(const char *, int), glob_t *pglob) {
  CT_OBSERVED_REAL(real_glob64_ptr, ct_glob_real_fn, "glob64", GLOB_ABORTED);
#if defined(__LP64__)
  return ct_glob_observed(real_glob64_ptr, pattern, flags, errfunc, pglob);
#else
  int outer_flavor = ct_glob_flavor;
  ct_glob_flavor = CT_GLOB_LFS;
  int rc = ct_glob_observed(real_glob64_ptr, pattern, flags, errfunc, pglob);
  int saved_errno = errno;
  ct_glob_flavor = outer_flavor;
  errno = saved_errno;
  return rc;
#endif
}

#if !defined(__LP64__)
/* A _TIME_BITS=64 program's glob (glob_t's stat callbacks then take
 * struct __stat64_t64). glob64_t and its time64 twin share glob_t's layout:
 * only the callback signatures differ, and ct_glob_flavor handles those. */
int ct_glob64_time64_impl(const char *, int, int (*)(const char *, int),
                          glob_t *)
    __asm__("__glob64_time64") __attribute__((visibility("default")));
int ct_glob64_time64_impl(const char *pattern, int flags,
                          int (*errfunc)(const char *, int), glob_t *pglob) {
  CT_OBSERVED_REAL(real_glob64_time64_ptr, ct_glob_real_fn, "__glob64_time64",
                   GLOB_ABORTED);
  int outer_flavor = ct_glob_flavor;
  ct_glob_flavor = CT_GLOB_TIME64;
  int rc = ct_glob_observed(real_glob64_time64_ptr, pattern, flags, errfunc,
                            pglob);
  int saved_errno = errno;
  ct_glob_flavor = outer_flavor;
  errno = saved_errno;
  return rc;
}
#endif
#endif

/* fdopendir: the DIR* reads a directory the shim knows by its fd, so the
 * readdir interposition can attribute later entries to that path. */
DIR *fdopendir(int fd) __attribute__((visibility("default")));
DIR *fdopendir(int fd) {
  CT_OBSERVED_REAL(real_fdopendir_ptr, ct_fdopendir_real_fn, "fdopendir", NULL);
  DIR *rc = real_fdopendir_ptr(fd);
  if (rc != NULL) CT_OBSERVE(ct_fdopendir_observer, fd, (void *)rc);
  return rc;
}

int statx(int dirfd, const char *path, int flags, unsigned int mask,
          struct statx *buf) __attribute__((visibility("default")));
int statx(int dirfd, const char *path, int flags, unsigned int mask,
          struct statx *buf) {
  CT_OBSERVED_REAL(real_statx_ptr, ct_statx_real_fn, "statx", -1);
  CT_KEEP_UNARMED(int, real_statx_ptr(dirfd, path, flags, mask, (void *)buf),
                  SYS_statx, dirfd, path, flags, mask);
  int rc = real_statx_ptr(dirfd, path, flags, mask, (void *)buf);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc);
  return rc;
}

int fstatat(int dirfd, const char *path, struct stat *buf, int flags)
    __attribute__((visibility("default")));
int fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
  CT_OBSERVED_REAL(real_fstatat_ptr, ct_fstatat_real_fn, "fstatat", -1);
  CT_KEEP_UNARMED(int, real_fstatat_ptr(dirfd, path, (void *)buf, flags),
                  CT_SYS_FSTATAT, dirfd, path, buf, flags);
  int rc = real_fstatat_ptr(dirfd, path, (void *)buf, flags);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc);
  return rc;
}

/* Forwards the caller's buffers untouched, so it is correct on ILP32 too,
 * where the *64 function is not the plain one. */
#if defined(__GLIBC__)
int ct_fstatat64_impl(int, const char *, void *, int)
    __asm__("fstatat64") __attribute__((visibility("default")));
int ct_fstatat64_impl(int dirfd, const char *path, void *buf, int flags) {
  CT_OBSERVED_REAL(real_fstatat64_ptr, ct_fstatat_real_fn, "fstatat64", -1);
  int rc = real_fstatat64_ptr(dirfd, path, buf, flags);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc);
  return rc;
}
#endif

/* PATH MUTATIONS. unlink, mkdir, rmdir, symlink, remove and truncate change
 * the namespace or a file's size without an open, so no other interposition
 * sees them; Node's libuv and Chromium import all of them. Each runs the real
 * call unchanged and then reports it to the mutation observer
 * (repro_linux_observe_mutation in linux_preload.nim), which records only a
 * successful call. The op codes match the Mutation* constants there.
 *
 * ftruncate is not interposed: it needs a descriptor open for writing, and
 * that open is already recorded as a write of the same path. */
#define CT_MUTATION_UNLINK 1
#define CT_MUTATION_UNLINKAT 2
#define CT_MUTATION_RMDIR 3
#define CT_MUTATION_MKDIR 4
#define CT_MUTATION_MKDIRAT 5
#define CT_MUTATION_SYMLINK 6
#define CT_MUTATION_SYMLINKAT 7
#define CT_MUTATION_REMOVE 8
#define CT_MUTATION_TRUNCATE 9
#define CT_MUTATION_MKDTEMP 10
#define CT_MUTATION_MKSTEMP 11

typedef void (*ct_mutation_observer_fn)(int op, int dirfd, const char *path,
                                        const char *target, long arg, int rc);
static ct_mutation_observer_fn ct_mutation_observer = NULL;
void ct_linux_preload_register_mutation_observer(
    ct_mutation_observer_fn observer) {
  ct_mutation_observer = observer;
}

int unlink(const char *path) __attribute__((visibility("default")));
int unlink(const char *path) {
  CT_OBSERVED_REAL(real_unlink_ptr, ct_unlink_real_fn, "unlink", -1);
  int rc = real_unlink_ptr(path);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_UNLINK, AT_FDCWD, path, NULL,
             0L, rc);
  return rc;
}

int unlinkat(int dirfd, const char *path, int flags)
    __attribute__((visibility("default")));
int unlinkat(int dirfd, const char *path, int flags) {
  CT_OBSERVED_REAL(real_unlinkat_ptr, ct_unlinkat_real_fn, "unlinkat", -1);
  int rc = real_unlinkat_ptr(dirfd, path, flags);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_UNLINKAT, dirfd, path, NULL,
             (long)flags, rc);
  return rc;
}

int rmdir(const char *path) __attribute__((visibility("default")));
int rmdir(const char *path) {
  CT_OBSERVED_REAL(real_rmdir_ptr, ct_unlink_real_fn, "rmdir", -1);
  int rc = real_rmdir_ptr(path);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_RMDIR, AT_FDCWD, path, NULL,
             0L, rc);
  return rc;
}

/* remove(3) calls unlink, then rmdir for a directory, inside libc where no
 * interposition sees either. */
int remove(const char *path) __attribute__((visibility("default")));
int remove(const char *path) {
  CT_OBSERVED_REAL(real_remove_ptr, ct_unlink_real_fn, "remove", -1);
  int rc = real_remove_ptr(path);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_REMOVE, AT_FDCWD, path, NULL,
             0L, rc);
  return rc;
}

int mkdir(const char *path, mode_t mode) __attribute__((visibility("default")));
int mkdir(const char *path, mode_t mode) {
  CT_OBSERVED_REAL(real_mkdir_ptr, ct_mkdir_real_fn, "mkdir", -1);
  int rc = real_mkdir_ptr(path, mode);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_MKDIR, AT_FDCWD, path, NULL,
             0L, rc);
  return rc;
}

int mkdirat(int dirfd, const char *path, mode_t mode)
    __attribute__((visibility("default")));
int mkdirat(int dirfd, const char *path, mode_t mode) {
  CT_OBSERVED_REAL(real_mkdirat_ptr, ct_mkdirat_real_fn, "mkdirat", -1);
  int rc = real_mkdirat_ptr(dirfd, path, mode);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_MKDIRAT, dirfd, path, NULL,
             0L, rc);
  return rc;
}

/* The mutation is the new LINK; `target` is its contents, recorded for
 * provenance. */
int symlink(const char *target, const char *linkpath)
    __attribute__((visibility("default")));
int symlink(const char *target, const char *linkpath) {
  CT_OBSERVED_REAL(real_symlink_ptr, ct_symlink_real_fn, "symlink", -1);
  int rc = real_symlink_ptr(target, linkpath);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_SYMLINK, AT_FDCWD, linkpath,
             target, 0L, rc);
  return rc;
}

int symlinkat(const char *target, int newdirfd, const char *linkpath)
    __attribute__((visibility("default")));
int symlinkat(const char *target, int newdirfd, const char *linkpath) {
  CT_OBSERVED_REAL(real_symlinkat_ptr, ct_symlinkat_real_fn, "symlinkat", -1);
  int rc = real_symlinkat_ptr(target, newdirfd, linkpath);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_SYMLINKAT, newdirfd, linkpath,
             target, 0L, rc);
  return rc;
}

int truncate(const char *path, off_t length)
    __attribute__((visibility("default")));
int truncate(const char *path, off_t length) {
  CT_OBSERVED_REAL(real_truncate_ptr, ct_truncate_real_fn, "truncate", -1);
  int rc = real_truncate_ptr(path, length);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_TRUNCATE, AT_FDCWD, path, NULL,
             (long)length, rc);
  return rc;
}

/* creat(path, mode) is open(path, O_CREAT|O_WRONLY|O_TRUNC, mode) (POSIX), so
 * it goes through the open hook chain and is recorded, and its descriptor
 * tracked, exactly as that open would be. */
int creat(const char *path, mode_t mode) __attribute__((visibility("default")));
int creat(const char *path, mode_t mode) {
  if (CT_BYPASS() || ct_open_hook == NULL) {
    CT_OBSERVED_REAL(real_creat_ptr, ct_creat_real_fn, "creat", -1);
    return real_creat_ptr(path, mode);
  }
  return CT_CALL_HOOK(ct_open_hook((char *)path, O_CREAT | O_WRONLY | O_TRUNC,
                                   (int)mode));
}

/* TEMPORARY FILES AND DIRECTORIES. mkstemp and its variants create and open
 * a file, and mkdtemp creates a directory, through libc's internal open and
 * mkdir, where none of the hooks above see them: a build's temporary file,
 * written and left behind or renamed into place, had no record at all. Each
 * runs the real call and reports the name it chose (the template, filled
 * in): a file as the O_CREAT|O_EXCL|O_RDWR open it is, with the descriptor
 * entered in the table so later writes are attributed, a directory as a
 * created directory. `arg` carries the descriptor and `dirfd` the extra open
 * flags (mkostemp's), since the observer's `rc` is only success or failure.
 * tmpfile(3) is not interposed: its file never has a name. */
static int ct_report_mkstemp(char *template_name, int fd, int flags) {
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_MKSTEMP, flags, template_name,
             NULL, (long)fd, fd >= 0 ? 0 : -1);
  return fd;
}

int mkstemp(char *template_name) __attribute__((visibility("default")));
int mkstemp(char *template_name) {
  CT_OBSERVED_REAL(real_mkstemp_ptr, ct_mkstemp_real_fn, "mkstemp", -1);
  return ct_report_mkstemp(template_name, real_mkstemp_ptr(template_name), 0);
}

int mkostemp(char *template_name, int flags)
    __attribute__((visibility("default")));
int mkostemp(char *template_name, int flags) {
  CT_OBSERVED_REAL(real_mkostemp_ptr, ct_mkostemp_real_fn, "mkostemp", -1);
  return ct_report_mkstemp(template_name,
                           real_mkostemp_ptr(template_name, flags), flags);
}

int mkstemps(char *template_name, int suffixlen)
    __attribute__((visibility("default")));
int mkstemps(char *template_name, int suffixlen) {
  CT_OBSERVED_REAL(real_mkstemps_ptr, ct_mkstemps_real_fn, "mkstemps", -1);
  return ct_report_mkstemp(template_name,
                           real_mkstemps_ptr(template_name, suffixlen), 0);
}

int mkostemps(char *template_name, int suffixlen, int flags)
    __attribute__((visibility("default")));
int mkostemps(char *template_name, int suffixlen, int flags) {
  CT_OBSERVED_REAL(real_mkostemps_ptr, ct_mkostemps_real_fn, "mkostemps", -1);
  return ct_report_mkstemp(
      template_name, real_mkostemps_ptr(template_name, suffixlen, flags),
      flags);
}

char *mkdtemp(char *template_name) __attribute__((visibility("default")));
char *mkdtemp(char *template_name) {
  CT_OBSERVED_REAL(real_mkdtemp_ptr, ct_mkdtemp_real_fn, "mkdtemp", NULL);
  char *result = real_mkdtemp_ptr(template_name);
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_MKDTEMP, AT_FDCWD, result,
             NULL, 0L, result != NULL ? 0 : -1);
  return result;
}

/* On LP64 glibc each *64 name is the same function as its plain twin (see
 * LARGE-FILE ALIASES above). */
#if defined(__LP64__) && defined(__GLIBC__)
extern int ct_truncate64_alias(const char *, off_t)
    __asm__("truncate64") __attribute__((alias("truncate"), visibility("default")));
extern int ct_creat64_alias(const char *, mode_t)
    __asm__("creat64") __attribute__((alias("creat"), visibility("default")));
extern int ct_mkstemp64_alias(char *)
    __asm__("mkstemp64") __attribute__((alias("mkstemp"), visibility("default")));
extern int ct_mkostemp64_alias(char *, int)
    __asm__("mkostemp64") __attribute__((alias("mkostemp"), visibility("default")));
extern int ct_mkstemps64_alias(char *, int)
    __asm__("mkstemps64") __attribute__((alias("mkstemps"), visibility("default")));
extern int ct_mkostemps64_alias(char *, int, int)
    __asm__("mkostemps64") __attribute__((alias("mkostemps"), visibility("default")));
#endif

/* ---------------------------------------------------------------------------
 * ILP32 LARGE-FILE AND 64-BIT-TIME ENTRY POINTS (32-bit ARM).
 *
 * On ILP32 glibc a *64 function is NOT its plain twin: it takes off64_t,
 * struct stat64 or returns struct dirent64, so the LP64 aliases above would
 * hand a caller's buffer to a function that fills a different structure. And
 * a program built with _TIME_BITS=64 -- all of Debian's armhf userland since
 * trixie -- does not call those names either: its stat is __stat64_time64,
 * its glob __glob64_time64, its clock_gettime __clock_gettime64. Measured on
 * Raspberry Pi OS 13 (armhf): ld.bfd, bash and make import __stat64_time64,
 * __lstat64_time64, readdir64, __glob64_time64 and __clock_gettime64, and
 * none of them was observed before these interpositions existed.
 *
 * Each is therefore its own interposition: it calls the real function OF THE
 * SAME NAME with the caller's arguments untouched, then reports what the call
 * means through the observer its plain twin reports through -- a probe for
 * the stat family, an enumeration for readdir64, the mapping lifecycle for
 * mmap64, fd traffic for pread64/preadv64/sendfile64, a mutation for
 * truncate64/creat64/mkstemp*64 and a clock read for the time functions.
 *
 * Not covered here (no interposition for the plain twin either): fstat and
 * its *64 / time64 forms, fcntl, utimensat, scandirat, nftw.
 * ------------------------------------------------------------------------- */
#if !defined(__LP64__) && defined(__GLIBC__)
/* Observers only an ILP32 shim registers (linux_preload.nim). */
typedef void (*ct_readdir_observer_fn)(void *dirp);
typedef void (*ct_mmap_observer_fn)(void *result, size_t length, int prot,
                                    int flags, int fd);
typedef void (*ct_fd_io_observer_fn)(int in_fd, int out_fd, long bytes);
typedef void (*ct_time_read_observer_fn)(int which, int clock_id);
static ct_readdir_observer_fn ct_readdir_observer = NULL;
static ct_mmap_observer_fn ct_mmap_observer = NULL;
static ct_fd_io_observer_fn ct_fd_io_observer = NULL;
static ct_time_read_observer_fn ct_time_read_observer = NULL;
void ct_linux_preload_register_ilp32_observers(
    ct_readdir_observer_fn readdir_fn, ct_mmap_observer_fn mmap_fn,
    ct_fd_io_observer_fn fd_io_fn, ct_time_read_observer_fn time_read_fn) {
  ct_readdir_observer = readdir_fn;
  ct_mmap_observer = mmap_fn;
  ct_fd_io_observer = fd_io_fn;
  ct_time_read_observer = time_read_fn;
}

/* The stat family: what the stat/lstat hooks record, a probe of the path. */
#define CT_ILP32_PATH_PROBE(impl, symbol, slot)                               \
  int impl(const char *, void *) __asm__(symbol)                              \
      __attribute__((visibility("default")));                                 \
  int impl(const char *path, void *buf) {                                     \
    CT_OBSERVED_REAL(slot, ct_ilp32_path_buf_fn, symbol, -1);                 \
    int rc = slot(path, buf);                                                 \
    CT_OBSERVE(ct_probe_observer, AT_FDCWD, path, rc);                        \
    return rc;                                                                \
  }
CT_ILP32_PATH_PROBE(ct_ilp32_stat64, "stat64", real_stat64_ptr)
CT_ILP32_PATH_PROBE(ct_ilp32_lstat64, "lstat64", real_lstat64_ptr)
CT_ILP32_PATH_PROBE(ct_ilp32_stat64_time64, "__stat64_time64",
                    real_stat64_time64_ptr)
CT_ILP32_PATH_PROBE(ct_ilp32_lstat64_time64, "__lstat64_time64",
                    real_lstat64_time64_ptr)
#undef CT_ILP32_PATH_PROBE

int ct_ilp32_fstatat64_time64(int, const char *, void *, int)
    __asm__("__fstatat64_time64") __attribute__((visibility("default")));
int ct_ilp32_fstatat64_time64(int dirfd, const char *path, void *buf,
                              int flags) {
  CT_OBSERVED_REAL(real_fstatat64_time64_ptr, ct_ilp32_at_path_buf_fn,
                   "__fstatat64_time64", -1);
  int rc = real_fstatat64_time64_ptr(dirfd, path, buf, flags);
  CT_OBSERVE(ct_probe_observer, dirfd, path, rc);
  return rc;
}

/* readdir64: the same enumeration the readdir hook records for the DIR*. */
void *ct_ilp32_readdir64(void *) __asm__("readdir64")
    __attribute__((visibility("default")));
void *ct_ilp32_readdir64(void *dirp) {
  CT_OBSERVED_REAL(real_readdir64_ptr, ct_ilp32_readdir64_fn, "readdir64",
                   NULL);
  void *entry = real_readdir64_ptr(dirp);
  if (entry != NULL) CT_OBSERVE(ct_readdir_observer, dirp);
  return entry;
}

void *ct_ilp32_mmap64(void *, size_t, int, int, int, long long)
    __asm__("mmap64") __attribute__((visibility("default")));
void *ct_ilp32_mmap64(void *addr, size_t length, int prot, int flags, int fd,
                      long long offset) {
  CT_OBSERVED_REAL(real_mmap64_ptr, ct_ilp32_mmap64_fn, "mmap64", MAP_FAILED);
  void *result = real_mmap64_ptr(addr, length, prot, flags, fd, offset);
  CT_OBSERVE(ct_mmap_observer, result, length, prot, flags, fd);
  return result;
}

/* pread64/preadv64 keep the read hook chain for every offset a `long` holds
 * (the chain carries one, and below 2 GiB pread is pread64); a larger offset
 * calls the real *64 function and reports the read directly. */
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset)
    __attribute__((visibility("default")));
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset) {
  if (!CT_BYPASS() && ct_pread_hook != NULL && offset == (off64_t)(long)offset)
    return (ssize_t)CT_CALL_HOOK(ct_pread_hook(fd, buf, count, (long)offset));
  CT_OBSERVED_REAL(real_ilp32_pread64_ptr, ct_ilp32_pread64_fn, "pread64", -1);
  ssize_t n = real_ilp32_pread64_ptr(fd, buf, count, (long long)offset);
  if (n > 0) CT_OBSERVE(ct_fd_io_observer, fd, -1, (long)n);
  return n;
}

ssize_t preadv64(int fd, const struct iovec *iov, int iovcnt, off64_t offset)
    __attribute__((visibility("default")));
ssize_t preadv64(int fd, const struct iovec *iov, int iovcnt, off64_t offset) {
  if (!CT_BYPASS() && ct_preadv_hook != NULL &&
      offset == (off64_t)(long)offset)
    return (ssize_t)CT_CALL_HOOK(ct_preadv_hook(fd, (void *)iov, iovcnt,
                                                (long)offset));
  CT_OBSERVED_REAL(real_ilp32_preadv64_ptr, ct_ilp32_preadv64_fn, "preadv64",
                   -1);
  ssize_t n = real_ilp32_preadv64_ptr(fd, iov, iovcnt, (long long)offset);
  if (n > 0) CT_OBSERVE(ct_fd_io_observer, fd, -1, (long)n);
  return n;
}

ssize_t ct_ilp32_sendfile64(int, int, long long *, size_t)
    __asm__("sendfile64") __attribute__((visibility("default")));
ssize_t ct_ilp32_sendfile64(int out_fd, int in_fd, long long *offset,
                            size_t count) {
  CT_OBSERVED_REAL(real_sendfile64_ptr, ct_ilp32_sendfile64_fn, "sendfile64",
                   -1);
  ssize_t n = real_sendfile64_ptr(out_fd, in_fd, offset, count);
  if (n > 0) CT_OBSERVE(ct_fd_io_observer, in_fd, out_fd, (long)n);
  return n;
}

int ct_ilp32_truncate64(const char *, long long) __asm__("truncate64")
    __attribute__((visibility("default")));
int ct_ilp32_truncate64(const char *path, long long length) {
  CT_OBSERVED_REAL(real_truncate64_ptr, ct_ilp32_truncate64_fn, "truncate64",
                   -1);
  int rc = real_truncate64_ptr(path, length);
  /* The observer records the length as a `long`; past 2 GiB it is clamped,
   * which changes the record's detail but not the path it names. */
  long recorded = length > (long long)LONG_MAX ? LONG_MAX : (long)length;
  CT_OBSERVE(ct_mutation_observer, CT_MUTATION_TRUNCATE, AT_FDCWD, path, NULL,
             recorded, rc);
  return rc;
}

/* creat64 is open64(path, O_CREAT|O_WRONLY|O_TRUNC), as creat is open. */
int ct_ilp32_creat64(const char *, mode_t) __asm__("creat64")
    __attribute__((visibility("default")));
int ct_ilp32_creat64(const char *path, mode_t mode) {
  if (CT_BYPASS() || ct_open64_hook == NULL) {
    CT_OBSERVED_REAL(real_creat64_ptr, ct_creat_real_fn, "creat64", -1);
    return real_creat64_ptr(path, mode);
  }
  return CT_CALL_HOOK(ct_open64_hook((char *)path, O_CREAT | O_WRONLY | O_TRUNC,
                                     (int)mode));
}

int ct_ilp32_mkstemp64(char *) __asm__("mkstemp64")
    __attribute__((visibility("default")));
int ct_ilp32_mkstemp64(char *template_name) {
  CT_OBSERVED_REAL(real_mkstemp64_ptr, ct_mkstemp_real_fn, "mkstemp64", -1);
  return ct_report_mkstemp(template_name, real_mkstemp64_ptr(template_name),
                           0);
}

int ct_ilp32_mkostemp64(char *, int) __asm__("mkostemp64")
    __attribute__((visibility("default")));
int ct_ilp32_mkostemp64(char *template_name, int flags) {
  CT_OBSERVED_REAL(real_mkostemp64_ptr, ct_mkostemp_real_fn, "mkostemp64", -1);
  return ct_report_mkstemp(template_name,
                           real_mkostemp64_ptr(template_name, flags), flags);
}

int ct_ilp32_mkstemps64(char *, int) __asm__("mkstemps64")
    __attribute__((visibility("default")));
int ct_ilp32_mkstemps64(char *template_name, int suffixlen) {
  CT_OBSERVED_REAL(real_mkstemps64_ptr, ct_mkstemps_real_fn, "mkstemps64", -1);
  return ct_report_mkstemp(template_name,
                           real_mkstemps64_ptr(template_name, suffixlen), 0);
}

int ct_ilp32_mkostemps64(char *, int, int) __asm__("mkostemps64")
    __attribute__((visibility("default")));
int ct_ilp32_mkostemps64(char *template_name, int suffixlen, int flags) {
  CT_OBSERVED_REAL(real_mkostemps64_ptr, ct_mkostemps_real_fn, "mkostemps64",
                   -1);
  return ct_report_mkstemp(
      template_name, real_mkostemps64_ptr(template_name, suffixlen, flags),
      flags);
}

/* The 64-bit-time clocks: the clock reads their 32-bit twins record. */
#define CT_TIME_READ_CLOCK_GETTIME 0
#define CT_TIME_READ_GETTIMEOFDAY 1
#define CT_TIME_READ_TIME 2

int ct_ilp32_clock_gettime64(int, void *) __asm__("__clock_gettime64")
    __attribute__((visibility("default")));
int ct_ilp32_clock_gettime64(int clock_id, void *tp) {
  CT_OBSERVED_REAL(real_clock_gettime64_ptr, ct_ilp32_clock_gettime64_fn,
                   "__clock_gettime64", -1);
  int rc = real_clock_gettime64_ptr(clock_id, tp);
  if (rc == 0 && ct_preload_call_before_arming())
    ct_preload_defer_before_arming(CT_UNARMED_CLOCK_GETTIME, NULL, clock_id);
  else if (rc == 0)
    CT_OBSERVE(ct_time_read_observer, CT_TIME_READ_CLOCK_GETTIME, clock_id);
  return rc;
}

int ct_ilp32_gettimeofday64(void *, void *) __asm__("__gettimeofday64")
    __attribute__((visibility("default")));
int ct_ilp32_gettimeofday64(void *tv, void *tz) {
  CT_OBSERVED_REAL(real_gettimeofday64_ptr, ct_ilp32_gettimeofday64_fn,
                   "__gettimeofday64", -1);
  int rc = real_gettimeofday64_ptr(tv, tz);
  if (rc == 0 && ct_preload_call_before_arming())
    ct_preload_defer_before_arming(CT_UNARMED_GETTIMEOFDAY, NULL, 0);
  else if (rc == 0)
    CT_OBSERVE(ct_time_read_observer, CT_TIME_READ_GETTIMEOFDAY, 0);
  return rc;
}

long long ct_ilp32_time64(void *) __asm__("__time64")
    __attribute__((visibility("default")));
long long ct_ilp32_time64(void *tloc) {
  CT_OBSERVED_REAL(real_time64_ptr, ct_ilp32_time64_fn, "__time64", -1);
  long long rc = real_time64_ptr(tloc);
  if (rc != -1 && ct_preload_call_before_arming())
    ct_preload_defer_before_arming(CT_UNARMED_TIME, NULL, 0);
  else if (rc != -1)
    CT_OBSERVE(ct_time_read_observer, CT_TIME_READ_TIME, 0);
  return rc;
}
#endif

/* In-tree creation of the anonymous local channels Chromium's message pump
 * uses (eventfd, timerfd). A child that later reads such an fd it inherited
 * is pairing with an object its own tree created, which is exactly what the
 * `localfd role=create` record is for (see recordLocalFdCreate in
 * linux_preload.nim); without it every such read was an "out-of-tree content
 * channel" downgrade.
 *
 * Known coarseness: Linux backs most anon_inode objects with ONE shared
 * inode, so the localfd key (localFdChannelKey in linux_preload.nim) adds the
 * kernel's type name (anon_inode:[eventfd], anon_inode:[timerfd]) to tell the
 * classes apart — without it an in-tree eventfd would pair with an inherited
 * inotify or fanotify fd, whose reads carry external input. Within one type
 * the key still names the class, not the object: an in-tree eventfd pairs
 * with an out-of-tree eventfd. Those carry counters and expirations, not file
 * content, so this can hide an out-of-tree signalling peer but not a file
 * dependency. Telling objects apart would need /proc/<pid>/fdinfo's
 * per-object ids. */
int eventfd(unsigned int initval, int flags) __attribute__((visibility("default")));
int eventfd(unsigned int initval, int flags) {
  CT_OBSERVED_REAL(real_eventfd_ptr, ct_eventfd_real_fn, "eventfd", -1);
  int rc = real_eventfd_ptr(initval, flags);
  if (rc >= 0) CT_OBSERVE(ct_localfd_create_observer, rc);
  return rc;
}

int timerfd_create(int clockid, int flags) __attribute__((visibility("default")));
int timerfd_create(int clockid, int flags) {
  CT_OBSERVED_REAL(real_timerfd_create_ptr, ct_timerfd_create_real_fn,
                   "timerfd_create", -1);
  int rc = real_timerfd_create_ptr(clockid, flags);
  if (rc >= 0) CT_OBSERVE(ct_localfd_create_observer, rc);
  return rc;
}

/* pkey_mprotect is mprotect plus a protection key; V8 and PartitionAlloc
 * use it for W^X. An executable transition through it gets the same
 * lifecycle check as one through mprotect. */
int pkey_mprotect(void *addr, size_t len, int prot, int pkey)
    __attribute__((visibility("default")));
int pkey_mprotect(void *addr, size_t len, int prot, int pkey) {
  CT_OBSERVED_REAL(real_pkey_mprotect_ptr, ct_pkey_mprotect_real_fn,
                   "pkey_mprotect", -1);
  int rc = real_pkey_mprotect_ptr(addr, len, prot, pkey);
  CT_OBSERVE(ct_mprotect_observer, addr, len, prot, rc);
  return rc;
}

char *getenv(const char *name) __attribute__((visibility("default")));
char *getenv(const char *name) {
  if (ct_preload_call_before_arming()) {
    char *value = ct_linux_preload_real_getenv((char *)name);
    ct_preload_defer_before_arming(CT_UNARMED_GETENV, name, 0);
    return value;
  }
  if (CT_BYPASS() || ct_getenv_hook == NULL)
    return ct_linux_preload_real_getenv((char *)name);
  return CT_CALL_HOOK(ct_getenv_hook((char *)name));
}

int uname(struct utsname *buf) __attribute__((visibility("default")));
int uname(struct utsname *buf) {
  if (ct_preload_call_before_arming()) {
    int rc = ct_linux_preload_real_uname((void *)buf);
    if (rc == 0) ct_preload_defer_before_arming(CT_UNARMED_UNAME, NULL, 0);
    return rc;
  }
  if (CT_BYPASS() || ct_uname_hook == NULL)
    return ct_linux_preload_real_uname((void *)buf);
  return CT_CALL_HOOK(ct_uname_hook((void *)buf));
}

long sysconf(int name) __attribute__((visibility("default")));
long sysconf(int name) {
  if (ct_preload_call_before_arming()) {
    long value = ct_linux_preload_real_sysconf(name);
    ct_preload_defer_before_arming(CT_UNARMED_SYSCONF, NULL, name);
    return value;
  }
  if (CT_BYPASS() || ct_sysconf_hook == NULL)
    return ct_linux_preload_real_sysconf(name);
  return CT_CALL_HOOK(ct_sysconf_hook(name));
}

int clock_gettime(clockid_t clock_id, struct timespec *tp)
    __attribute__((visibility("default")));
int clock_gettime(clockid_t clock_id, struct timespec *tp) {
  if (ct_preload_call_before_arming()) {
    int rc = ct_linux_preload_real_clock_gettime((int)clock_id, (void *)tp);
    if (rc == 0)
      ct_preload_defer_before_arming(CT_UNARMED_CLOCK_GETTIME, NULL,
                                     (long)clock_id);
    return rc;
  }
  if (CT_BYPASS() || ct_clock_gettime_hook == NULL)
    return ct_linux_preload_real_clock_gettime((int)clock_id, (void *)tp);
  return CT_CALL_HOOK(ct_clock_gettime_hook((int)clock_id, (void *)tp));
}

int gettimeofday(struct timeval *tv, void *tz)
    __attribute__((visibility("default")));
int gettimeofday(struct timeval *tv, void *tz) {
  if (ct_preload_call_before_arming()) {
    int rc = ct_linux_preload_real_gettimeofday((void *)tv, (void *)tz);
    if (rc == 0) ct_preload_defer_before_arming(CT_UNARMED_GETTIMEOFDAY, NULL, 0);
    return rc;
  }
  if (CT_BYPASS() || ct_gettimeofday_hook == NULL)
    return ct_linux_preload_real_gettimeofday((void *)tv, (void *)tz);
  return CT_CALL_HOOK(ct_gettimeofday_hook((void *)tv, (void *)tz));
}

time_t time(time_t *tloc) __attribute__((visibility("default")));
time_t time(time_t *tloc) {
  if (ct_preload_call_before_arming()) {
    time_t value = (time_t)ct_linux_preload_real_time((void *)tloc);
    if (value != (time_t)-1)
      ct_preload_defer_before_arming(CT_UNARMED_TIME, NULL, 0);
    return value;
  }
  if (CT_BYPASS() || ct_time_hook == NULL)
    return (time_t)ct_linux_preload_real_time((void *)tloc);
  return (time_t)CT_CALL_HOOK(ct_time_hook((void *)tloc));
}

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)
    __attribute__((visibility("default")));
ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
  CT_KEEP_UNARMED(ssize_t,
      (ssize_t)ct_linux_preload_real_getrandom(buf, buflen, flags),
      SYS_getrandom, buf, buflen, flags, 0);
  if (CT_BYPASS() || ct_getrandom_hook == NULL)
    return (ssize_t)ct_linux_preload_real_getrandom(buf, buflen, flags);
  return (ssize_t)CT_CALL_HOOK(ct_getrandom_hook(buf, buflen, flags));
}

int getentropy(void *buf, size_t len) __attribute__((visibility("default")));
int getentropy(void *buf, size_t len) {
  if (CT_BYPASS() || ct_getentropy_hook == NULL)
    return ct_linux_preload_real_getentropy(buf, len);
  return CT_CALL_HOOK(ct_getentropy_hook(buf, len));
}

unsigned int arc4random(void) __attribute__((visibility("default")));
unsigned int arc4random(void) {
  if (CT_BYPASS() || ct_arc4random_hook == NULL)
    return ct_linux_preload_real_arc4random();
  return CT_CALL_HOOK(ct_arc4random_hook());
}

void arc4random_buf(void *buf, size_t n) __attribute__((visibility("default")));
void arc4random_buf(void *buf, size_t n) {
  if (CT_BYPASS() || ct_arc4random_buf_hook == NULL) {
    ct_linux_preload_real_arc4random_buf(buf, n);
    return;
  }
  /* CT_CALL_HOOK is an expression macro (__typeof__ of the call), so a void
     hook is sequenced with the comma operator — the same idiom the exit(3)
     interposer uses. */
  CT_CALL_HOOK((ct_arc4random_buf_hook(buf, n), 0));
}

unsigned int arc4random_uniform(unsigned int upper)
    __attribute__((visibility("default")));
unsigned int arc4random_uniform(unsigned int upper) {
  if (CT_BYPASS() || ct_arc4random_uniform_hook == NULL)
    return ct_linux_preload_real_arc4random_uniform(upper);
  return CT_CALL_HOOK(ct_arc4random_uniform_hook(upper));
}

pid_t fork(void) __attribute__((visibility("default")));
pid_t fork(void) {
  if (CT_BYPASS() || ct_fork_hook == NULL)
    return ct_linux_preload_real_fork();
  return CT_CALL_HOOK(ct_fork_hook());
}

static int ct_linux_preload_dispatch_execve(const char *path,
                                            char *const argv[],
                                            char *const envp[]) {
  if (CT_BYPASS() || ct_execve_hook == NULL) {
    /* No hook runs, so no drain either: a successful exec would take any
     * unclassified trapped event with it. */
    ct_linux_report_inline_events_if_pending();
    return ct_linux_preload_real_execve((char *)path, (char **)argv, (char **)envp);
  }
  return CT_CALL_EXEC_HOOK(ct_execve_hook((char *)path, (char **)argv, (char **)envp));
}

int execve(const char *path, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int execve(const char *path, char *const argv[], char *const envp[]) {
  return ct_linux_preload_dispatch_execve(path, argv, envp);
}

int execv(const char *path, char *const argv[])
    __attribute__((visibility("default")));
int execv(const char *path, char *const argv[]) {
  return ct_linux_preload_dispatch_execve(path, argv, environ);
}

int execl(const char *path, const char *arg, ...)
    __attribute__((visibility("default")));
int execl(const char *path, const char *arg, ...) {
  size_t argc = 0;
  if (arg != NULL) {
    argc = 1;
    va_list count_ap;
    va_start(count_ap, arg);
    while (va_arg(count_ap, char *) != NULL) {
      argc++;
    }
    va_end(count_ap);
  }

  char **argv = (char **)alloca((argc + 1) * sizeof(char *));
  if (arg != NULL) {
    argv[0] = (char *)arg;
    va_list fill_ap;
    va_start(fill_ap, arg);
    for (size_t i = 1; i < argc; i++) {
      argv[i] = va_arg(fill_ap, char *);
    }
    va_end(fill_ap);
  }
  argv[argc] = NULL;
  return ct_linux_preload_dispatch_execve(path, argv, environ);
}

int execle(const char *path, const char *arg, ...)
    __attribute__((visibility("default")));
int execle(const char *path, const char *arg, ...) {
  size_t argc = 0;
  va_list count_ap;
  va_start(count_ap, arg);
  if (arg != NULL) {
    argc = 1;
    while (va_arg(count_ap, char *) != NULL) {
      argc++;
    }
  }
  char **envp = va_arg(count_ap, char **);
  va_end(count_ap);

  char **argv = (char **)alloca((argc + 1) * sizeof(char *));
  if (arg != NULL) {
    argv[0] = (char *)arg;
    va_list fill_ap;
    va_start(fill_ap, arg);
    for (size_t i = 1; i < argc; i++) {
      argv[i] = va_arg(fill_ap, char *);
    }
    va_end(fill_ap);
  }
  argv[argc] = NULL;
  return ct_linux_preload_dispatch_execve(path, argv, envp);
}

/* The path-searching exec family (execvp / execvpe / execlp);
 * fexecve and execveat are below (ct_linux_preload_dispatch_execveat).  glibc's execvp/execvpe/execlp perform PATH lookup then
 * internally call execve via a hidden reference that BYPASSES the
 * LD_PRELOAD PLT.  Callers on this route therefore missed the shim's
 * execve hook entirely — a measured kill-before-flush residual on
 * NixOS-WSL's wrapped-sh Rust binary was 100 % this gap.  Fire the
 * shim's execve hook logic (emit mrProcessExec + flush the pending
 * read-tail marker) BEFORE handing off to glibc's real execvp so the
 * fragment slot's committed marker lands durably before the kernel
 * jumps into the exec.  The child inherits LD_PRELOAD via `environ`
 * (which glibc's execvp propagates), so the shim reloads correctly in
 * the new image. */
/* The shim's exec-environment preparation (registered by linux_preload.nim;
 * NULL when this runtime is used without it): `envp` plus LD_PRELOAD and the
 * next exec generation, from the shim's private heap; and its release when
 * the exec fails. */
typedef char **(*ct_exec_env_for_fn)(char *const envp[]);
typedef void (*ct_exec_env_release_fn)(char **prepared, char *const envp[]);
static ct_exec_env_for_fn ct_exec_env_for = NULL;
static ct_exec_env_release_fn ct_exec_env_release = NULL;
void ct_linux_preload_register_exec_env(ct_exec_env_for_fn prepare,
                                        ct_exec_env_release_fn release) {
  ct_exec_env_for = prepare;
  ct_exec_env_release = release;
}

/* glibc's PATH-searching execvpe with the prepared environment. Bracketed so
 * the internal execve() calls glibc makes per PATH candidate see CT_BYPASS()
 * (no double-counted exec) and so the preparation's own libc calls (getenv) are not
 * recorded. The prepared array is the shim's and is freed by the shim if the
 * exec fails; the host's `environ` is never replaced. */
static int ct_linux_preload_exec_with_prepared_env(const char *file,
                                                   char *const argv[],
                                                   char *const envp[]) {
  char **prepared = NULL;
  if (ct_exec_env_for != NULL) {
    stackable_linux_preload_enter_hook();
    prepared = ct_exec_env_for(envp);
    stackable_linux_preload_exit_hook();
  }
  char **use = prepared != NULL ? prepared : (char **)envp;
  int rc = CT_CALL_EXEC_HOOK((ct_linux_preload_serve_program(),
      ct_linux_preload_real_execvpe((char *)file, (char **)argv, use)));
  int saved_errno = errno;
  if (prepared != NULL && ct_exec_env_release != NULL)
    ct_exec_env_release(prepared, envp);
  errno = saved_errno;
  return rc;
}

/* Run the execve hook for a PATH-searching exec (it records the exec and
 * flushes). Its own real execve runs only for a name containing a slash,
 * which execvp also executes directly; see ct_exec_announce_only. */
static void ct_announce_exec(char *file, char **argv, char **envp) {
  int bare = file != NULL && strchr(file, '/') == NULL;
  if (bare) ct_exec_announce_only = 1;
  CT_CALL_EXEC_HOOK(ct_execve_hook(file, argv, envp));
  ct_exec_announce_only = 0;
}

static int ct_linux_preload_dispatch_execvp(const char *file,
                                            char *const argv[]) {
  if (CT_BYPASS() || ct_execve_hook == NULL) {
    ct_linux_report_inline_events_if_pending();
    return ct_linux_preload_real_execvp((char *)file, (char **)argv);
  }
  /* Invoke the execve hook to emit mrProcessExec + flush the fragment
   * slot's committed marker.  For a name without a slash (the common
   * `execvp("sh", argv)`) its chained real-execve call fails with ENOENT
   * without reaching the kernel (ct_announce_exec), and we then fall
   * through to glibc's execvpe, whose PATH search jumps into the image.
   * The bracket bookkeeping (enter_hook / exit_hook) is done by
   * CT_CALL_HOOK.
   *
   * Glibc's real_execvp does PATH lookup by calling
   * execve() internally, once per candidate directory, until a
   * matching image is found.  Each of those internal execve() calls
   * lands on OUR execve interposer above, which — outside a bracket
   * — would re-fire the execve hook and emit ANOTHER mrProcessExec
   * per candidate.  On a NixOS-WSL host with per-tool $PATH entries
   * that yields 4× exec records for the same pid (measured on the
   * pixman meson setup of a ReproOS image build), which trips the T0 `execCount(pid) >=
   * startCount(pid)` unmonitored-subtree loss.  Bracket the
   * real_execvp call so those internal execve interposers see
   * CT_BYPASS() and delegate straight to real_execve without
   * re-emitting the hook. */
  ct_announce_exec((char *)file, (char **)argv, environ);
  /* Hand glibc's PATH search the prepared environment (LD_PRELOAD plus the
   * next REPRO_MONITOR_EXEC_GEN) explicitly through execvpe, rather than
   * rewriting the process's `environ` for execvp to pick up. */
  return ct_linux_preload_exec_with_prepared_env(file, argv, environ);
}

static int ct_linux_preload_dispatch_execvpe(const char *file,
                                             char *const argv[],
                                             char *const envp[]) {
  if (CT_BYPASS() || ct_execve_hook == NULL) {
    ct_linux_report_inline_events_if_pending();
    return ct_linux_preload_real_execvpe((char *)file, (char **)argv,
                                          (char **)envp);
  }
  ct_announce_exec((char *)file, (char **)argv, (char **)envp);
  /* Same PATH-lookup double-count guard as dispatch_execvp. */
  return ct_linux_preload_exec_with_prepared_env(file, argv, envp);
}

/* The image an execveat or fexecve runs, for its exec record: the path
 * itself when it is absolute or relative to the working directory, else the
 * descriptor's path (/proc/self/fd, read with a raw syscall so the shim does
 * not record its own lookup) joined with it. Falls back to the path as
 * given. */
static void ct_exec_image_label(char *out, size_t cap, int dirfd,
                                const char *path) {
  out[0] = '\0';
  if (path == NULL) path = "";
  size_t at = 0;
  if (path[0] != '/' && dirfd != AT_FDCWD) {
    char link[48];
    long l = ct_inline_loss_append_text(link, 0, sizeof(link) - 1,
                                        "/proc/self/fd/");
    l = ct_inline_loss_append_decimal(link, l, sizeof(link) - 1,
                                      (unsigned long)(unsigned int)dirfd);
    link[l] = '\0';
    long n = ct_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)link, (long)out,
                             (long)cap - 1, 0, 0);
    if (n > 0 && out[0] == '/') {
      at = (size_t)n;
      if (path[0] != '\0' && at + 1 < cap) out[at++] = '/';
    }
  }
  size_t len = strlen(path);
  if (at + len >= cap) len = cap - 1 - at;
  memcpy(out + at, path, len);
  out[at + len] = '\0';
}

/* execveat and fexecve: through the execve hook, like every other exec, so
 * the exec is recorded, the child gets LD_PRELOAD and the next exec
 * generation, and buffered and trapped events are drained and flushed before
 * the image is replaced. The hook's real execve performs the actual call
 * (ct_exec_redirect_state). glibc's own wrappers would make the system call
 * directly and run none of that. */
static int ct_linux_preload_dispatch_execveat(int dirfd, const char *path,
                                              char *const argv[],
                                              char *const envp[], int flags,
                                              int is_fexecve) {
  if (CT_BYPASS() || ct_execve_hook == NULL) {
    ct_linux_report_inline_events_if_pending();
    if (is_fexecve)
      return ct_linux_preload_real_fexecve(dirfd, (char **)argv,
                                            (char **)envp);
    return ct_linux_preload_real_execveat(dirfd, path, (char **)argv,
                                          (char **)envp, flags);
  }
  char image[PATH_MAX];
  ct_exec_image_label(image, sizeof(image), dirfd, path);
  struct ct_exec_redirect redirect;
  redirect.active = 1;
  redirect.pid = (pid_t)ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  redirect.announced = image;
  redirect.fd = dirfd;
  redirect.path = path;
  redirect.flags = flags;
  redirect.fexecve = is_fexecve;
  ct_exec_redirect_state = redirect;
  /* The bracket also keeps glibc's fallback for an old kernel, an execve of
   * /proc/self/fd/<fd>, from running the hook a second time. */
  int rc = CT_CALL_EXEC_HOOK(ct_execve_hook(image, (char **)argv,
                                            (char **)envp));
  ct_exec_redirect_state.active = 0;
  return rc;
}

static int ct_linux_preload_dispatch_fexecve(int fd,
                                             char *const argv[],
                                             char *const envp[]) {
  return ct_linux_preload_dispatch_execveat(fd, "", argv, envp, AT_EMPTY_PATH,
                                            1);
}

int execvp(const char *file, char *const argv[])
    __attribute__((visibility("default")));
int execvp(const char *file, char *const argv[]) {
  return ct_linux_preload_dispatch_execvp(file, argv);
}

int execvpe(const char *file, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int execvpe(const char *file, char *const argv[], char *const envp[]) {
  return ct_linux_preload_dispatch_execvpe(file, argv, envp);
}

int execlp(const char *file, const char *arg, ...)
    __attribute__((visibility("default")));
int execlp(const char *file, const char *arg, ...) {
  size_t argc = 0;
  if (arg != NULL) {
    argc = 1;
    va_list count_ap;
    va_start(count_ap, arg);
    while (va_arg(count_ap, char *) != NULL) {
      argc++;
    }
    va_end(count_ap);
  }

  char **argv = (char **)alloca((argc + 1) * sizeof(char *));
  if (arg != NULL) {
    argv[0] = (char *)arg;
    va_list fill_ap;
    va_start(fill_ap, arg);
    for (size_t i = 1; i < argc; i++) {
      argv[i] = va_arg(fill_ap, char *);
    }
    va_end(fill_ap);
  }
  argv[argc] = NULL;
  return ct_linux_preload_dispatch_execvp(file, argv);
}

int fexecve(int fd, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int fexecve(int fd, char *const argv[], char *const envp[]) {
  return ct_linux_preload_dispatch_fexecve(fd, argv, envp);
}

int execveat(int dirfd, const char *path, char *const argv[],
             char *const envp[], int flags)
    __attribute__((visibility("default")));
int execveat(int dirfd, const char *path, char *const argv[],
             char *const envp[], int flags) {
  return ct_linux_preload_dispatch_execveat(dirfd, path, argv, envp, flags, 0);
}

int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp, char *const argv[], char *const envp[]) {
  if (CT_BYPASS() || ct_posix_spawn_hook == NULL)
    return ct_linux_preload_real_posix_spawn(pid, (char *)path, (void *)file_actions,
                                             (void *)attrp, (char **)argv, (char **)envp);
  return CT_CALL_HOOK(ct_posix_spawn_hook(pid, (char *)path, (void *)file_actions,
                                          (void *)attrp, (char **)argv, (char **)envp));
}

int posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp, char *const argv[], char *const envp[]) {
  if (CT_BYPASS() || ct_posix_spawnp_hook == NULL)
    return ct_linux_preload_real_posix_spawnp(pid, (char *)file, (void *)file_actions,
                                              (void *)attrp, (char **)argv, (char **)envp);
  return CT_CALL_HOOK(ct_posix_spawnp_hook(pid, (char *)file, (void *)file_actions,
                                           (void *)attrp, (char **)argv, (char **)envp));
}

/* glibc's pidfd_spawn/pidfd_spawnp (2.39+) start a process through the
 * internal __spawni, which no exported posix_spawn hook reaches. They are
 * interposed so the spawn is classified, given the capture route and
 * recorded as posix_spawn is. Declared here, not taken from <spawn.h>, which
 * has them only on a glibc that provides them. */
int pidfd_spawn(int *pidfd, const char *path, const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int pidfd_spawn(int *pidfd, const char *path, const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp, char *const argv[], char *const envp[]) {
  if (CT_BYPASS() || ct_pidfd_spawn_hook == NULL)
    return ct_linux_preload_real_pidfd_spawn(pidfd, (char *)path, (void *)file_actions,
                                             (void *)attrp, (char **)argv, (char **)envp);
  return CT_CALL_HOOK(ct_pidfd_spawn_hook((pid_t *)pidfd, (char *)path, (void *)file_actions,
                                          (void *)attrp, (char **)argv, (char **)envp));
}

int pidfd_spawnp(int *pidfd, const char *file, const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp, char *const argv[], char *const envp[])
    __attribute__((visibility("default")));
int pidfd_spawnp(int *pidfd, const char *file, const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp, char *const argv[], char *const envp[]) {
  if (CT_BYPASS() || ct_pidfd_spawnp_hook == NULL)
    return ct_linux_preload_real_pidfd_spawnp(pidfd, (char *)file, (void *)file_actions,
                                              (void *)attrp, (char **)argv, (char **)envp);
  return CT_CALL_HOOK(ct_pidfd_spawnp_hook((pid_t *)pidfd, (char *)file, (void *)file_actions,
                                           (void *)attrp, (char **)argv, (char **)envp));
}

/* The interposer for a function that starts a program, when `found` is what a
 * dlsym on an ordinary handle answered for `name` and is libc's own, with no
 * other hook library behind this shim; else NULL.
 *
 * A program that opens libc by name and asks that handle for `execve` gets
 * libc's own. A program started through it ran without the shim whenever the
 * environment passed did not already name it, and nothing recorded the exec.
 *
 * A hook library behind the shim asks libc's handle too, for the function IT
 * forwards to. With this shim's function as the answer the two would call
 * each other without end. Comparing the next definition of `name` alone does
 * not prevent that: `execv` here forwards to the next `execve`, and a library
 * that defines only `execve` may forward to libc's `execv`. So the answer is
 * replaced only when the next definition of `name` is `found` itself and
 * every function in the table has its next definition in that same image:
 * then no such library is there, and the endless call cannot arise.
 *
 * An RTLD_NEXT or RTLD_DEFAULT lookup does not get here once the entry stub
 * above has the real dlsym: the loader answers it in the preload order. */
void *ct_linux_preload_start_hook_for(const char *name, void *found)
    __attribute__((visibility("hidden")));
void *ct_linux_preload_start_hook_for(const char *name, void *found) {
  static const struct { const char *name; void *hook; } starts[] = {
    {"execve", (void *)execve},           {"execv", (void *)execv},
    {"execvp", (void *)execvp},           {"execvpe", (void *)execvpe},
    {"execl", (void *)execl},             {"execle", (void *)execle},
    {"execlp", (void *)execlp},           {"fexecve", (void *)fexecve},
    {"execveat", (void *)execveat},       {"posix_spawn", (void *)posix_spawn},
    {"posix_spawnp", (void *)posix_spawnp},
    {"pidfd_spawn", (void *)pidfd_spawn}, {"pidfd_spawnp", (void *)pidfd_spawnp},
  };
  const size_t count = sizeof(starts) / sizeof(starts[0]);
  if (name == NULL || found == NULL) return NULL;
  void *hook = NULL;
  for (size_t i = 0; i < count && hook == NULL; i++)
    if (strcmp(name, starts[i].name) == 0) hook = starts[i].hook;
  if (hook == NULL) return NULL;
  Dl_info libc, next;
  if (found != ct_resolve(name) || !dladdr(found, &libc)) hook = NULL;
  for (size_t i = 0; i < count && hook != NULL; i++) {
    void *behind = ct_resolve(starts[i].name);
    /* An older libc lacks some of these names. */
    if (behind != NULL &&
        (!dladdr(behind, &next) || next.dli_fbase != libc.dli_fbase))
      hook = NULL;
  }
  /* The program's lookup succeeded, so its next dlerror() must answer NULL.
   * A name that this libc lacks has left a message here; consume it. */
  (void)dlerror();
  return hook;
}

/* glibc's wordexp runs each command substitution as `/bin/sh -c` through an
 * internal posix_spawn call, which no exported spawn hook reaches. */
int wordexp(const char *words, void *pwordexp, int flags)
    __attribute__((visibility("default")));
int wordexp(const char *words, void *pwordexp, int flags) {
  int r;
  if (CT_BYPASS() || ct_wordexp_hook == NULL)
    r = ct_linux_preload_real_wordexp((char *)words, pwordexp, flags);
  else
    r = CT_CALL_HOOK(ct_wordexp_hook((char *)words, pwordexp, flags));
  /* A command substitution's shell is reaped inside the C runtime, and
   * wordexp returns no status for it: a child was reaped whose end nobody
   * can read. (WRDE_NOCMD is 4 in glibc's <wordexp.h>.) */
  if ((flags & 4) == 0 && words != NULL &&
      (strstr(words, "$(") != NULL || strchr(words, 0x60 /* a backquote */) != NULL)) {
    int saved_errno = errno;
    ct_note_reaped_signal(0, CT_REAPED_UNKNOWN);
    errno = saved_errno;
  }
  return r;
}

/* system(3) and popen(3): see "SYSTEM(3) AND POPEN(3) START A SHELL NO OTHER
 * HOOK SEES". Only a standing-down image skips the report, leaving it to the
 * active one, whose wrapper the real call below reaches (the next
 * definition). A thread inside a hook still reports, through the unnamed
 * frame (ct_report_uninjectable_exec): this shim never calls either, so such
 * a call is a host signal handler's. */
static int ct_shell_entry_reportable(void) {
  ct_restore_vfork_exec_guard();
  return ct_linux_preload_image_active == NULL ||
         ct_linux_preload_image_active();
}

static int ct_go_system(const char *command) {
  CT_ONWARD(system, real_system_ptr, CT_FAMILY_SYSTEM, command, -1, 0, 0,
            command);
}
static FILE *ct_go_popen(const char *command, const char *mode) {
  CT_ONWARD(popen, real_popen_ptr, CT_FAMILY_POPEN, command, -1, 0, 0,
            command, mode);
}
static int ct_go_pclose(FILE *stream) {
  CT_ONWARD(pclose, real_pclose_ptr, CT_FAMILY_PCLOSE, NULL, 0, stream, 0,
            stream);
}

int system(const char *command) __attribute__((visibility("default")));
int system(const char *command) {
  /* system(NULL) asks whether a shell is available by running one. */
  if (ct_shell_entry_reportable()) ct_report_shell_entry("system");
  CT_REAL("system", real_system_ptr, ct_system_real_fn);
  /* The shell gets the program's virtual block of the trap signal: see
   * ct_trapsig_shell_prepare. */
  int trap_blocked = ct_trapsig_shell_prepare();
  int status;
  pthread_cleanup_push(ct_trapsig_shell_cleanup, &trap_blocked);
  status = ct_go_system(command);
  pthread_cleanup_pop(0);
  int saved_errno = errno;
  ct_trapsig_shell_done(trap_blocked);
  ct_note_shell_status(status);
  errno = saved_errno;
  return status;
}

FILE *popen(const char *command, const char *mode)
    __attribute__((visibility("default")));
FILE *popen(const char *command, const char *mode) {
  if (real_popen_ptr == NULL)
    real_popen_ptr = (ct_popen_real_fn)ct_resolve("popen");
  if (real_popen_ptr == NULL) { errno = ENOSYS; return NULL; }
  int reportable = ct_shell_entry_reportable();
  int trap_blocked = ct_trapsig_shell_prepare();
  FILE *stream;
  pthread_cleanup_push(ct_trapsig_shell_cleanup, &trap_blocked);
  stream = ct_go_popen(command, mode);
  pthread_cleanup_pop(0);
  {
    int saved_errno = errno;
    ct_trapsig_shell_done(trap_blocked);
    errno = saved_errno;
  }
  if (stream != NULL && reportable) ct_report_shell_entry("popen");
  return stream;
}

/* pclose(3) reaps popen's shell inside the C runtime: report its status. */
int pclose(FILE *stream) __attribute__((visibility("default")));
int pclose(FILE *stream) {
  CT_REAL("pclose", real_pclose_ptr, ct_pclose_real_fn);
  int status = ct_go_pclose(stream);
  int saved_errno = errno;
  ct_note_shell_status(status);
  errno = saved_errno;
  return status;
}

/* A hook library that defines the function runs first, as it does without this
 * image. It ends the process through the function made for it, which comes back
 * here for the definition that follows the library. */
static void ct_exit_process(int fn, int status) __attribute__((noreturn));
static void ct_exit_process(int fn, int status) {
  if (__builtin_expect(ct_next_on(), 0)) {
    struct ct_onward onward;
    void (*next)(int) = (void (*)(int))ct_onward_begin(&onward, fn,
        __atomic_load_n(&ct_next_library[0].target[fn], __ATOMIC_ACQUIRE),
        CT_FAMILY_EXIT, NULL, 0, status, 0);
    if (onward.entered) {
      next(status);
      ct_onward_end(&onward);
    }
  }
  /* Bracketed like an exec: a vfork child that leaves here (the usual end of
   * one whose exec failed) dies with the hook depth raised in the TLS it
   * shares with its parent, and under plain CT_CALL_HOOK the parent resumed
   * inside a hook and recorded nothing more (measured: a host's open after
   * its child's failed exec was missing from the capture, on the set and on
   * the file transport alike). The exec bracket lets the parent unwind it. */
  if (!CT_BYPASS() && ct_exit_hook != NULL) {
    CT_CALL_EXEC_HOOK((ct_exit_hook(status), 0));
  }
  ct_linux_preload_real_exit(status);
}

void _exit(int status) __attribute__((visibility("default"), noreturn));
void _exit(int status) {
  ct_exit_process(CT_NEXT__exit, status);
}

void _Exit(int status) __attribute__((visibility("default"), noreturn));
void _Exit(int status) {
  ct_exit_process(CT_NEXT__Exit, status);
}

/* --- The functions given to hook libraries ----------------------------------
 *
 * One per hook library and function (see "Hook libraries beside the shim").
 * Each knows its library, so the real call can go to the definition that
 * follows it. A call that equals the noted program call is passed on; any other
 * is the library's own and goes through the public function's path. */
#define CT_AS_LIBRARY(library, expr) ({ \
  int _base = ct_next_base; \
  long _base_thread = ct_next_base_thread; \
  ct_next_base = (library); \
  ct_next_base_thread = ct_next_thread(); \
  __typeof__(expr) _as_result = (expr); \
  ct_next_base = _base; \
  ct_next_base_thread = _base_thread; \
  _as_result; \
})

#define CT_NEXT_DEFINE(name, ret, params, ...) \
  static ret ct_next_1_##name params { return ct_next_do_##name(1, ##__VA_ARGS__); } \
  static ret ct_next_2_##name params { return ct_next_do_##name(2, ##__VA_ARGS__); } \
  static ret ct_next_3_##name params { return ct_next_do_##name(3, ##__VA_ARGS__); } \
  static ret ct_next_4_##name params { return ct_next_do_##name(4, ##__VA_ARGS__); }

/* open and clone are variadic in C. Their optional arguments are integers and
 * pointers, passed in the same places as named ones on every architecture
 * served here, and are only read when the flags say that they were given. */
#define CT_NEXT_OPEN(name) \
  static int ct_next_do_##name(int library, const char *path, int flags, \
                               int mode) { \
    if (ct_next_take(CT_FAMILY_OPEN, path, -1, AT_FDCWD, CT_OPEN_KEY(flags))) \
      return CT_AS_LIBRARY(library, \
          ct_linux_preload_real_##name((char *)path, flags, mode)); \
    return CT_AS_LIBRARY(library, ct_dispatch_##name(path, flags, mode)); \
  } \
  CT_NEXT_DEFINE(name, int, (const char *path, int flags, int mode), \
                 path, flags, mode)
CT_NEXT_OPEN(open)
CT_NEXT_OPEN(open64)
#define CT_NEXT_OPENAT(name) \
  static int ct_next_do_##name(int library, int dirfd, const char *path, \
                               int flags, int mode) { \
    if (ct_next_take(CT_FAMILY_OPEN, path, -1, dirfd, CT_OPEN_KEY(flags))) \
      return CT_AS_LIBRARY(library, \
          ct_linux_preload_real_##name(dirfd, (char *)path, flags, mode)); \
    return CT_AS_LIBRARY(library, \
        ct_dispatch_##name(dirfd, path, flags, mode)); \
  } \
  CT_NEXT_DEFINE(name, int, (int dirfd, const char *path, int flags, \
                 int mode), dirfd, path, flags, mode)
CT_NEXT_OPENAT(openat)
CT_NEXT_OPENAT(openat64)

static ssize_t ct_next_do_read(int library, int fd, void *buf, size_t count) {
  if (ct_next_take(CT_FAMILY_READ, NULL, 0, fd, CT_BUFFER_KEY(buf, count)))
    return CT_AS_LIBRARY(library,
        (ssize_t)ct_linux_preload_real_read(fd, buf, count));
  return CT_AS_LIBRARY(library, read(fd, buf, count));
}
CT_NEXT_DEFINE(read, ssize_t, (int fd, void *buf, size_t count), fd, buf, count)

static ssize_t ct_next_do_write(int library, int fd, const void *buf,
                                size_t count) {
  if (ct_next_take(CT_FAMILY_WRITE, NULL, 0, fd, CT_BUFFER_KEY(buf, count)))
    return CT_AS_LIBRARY(library,
        (ssize_t)ct_linux_preload_real_write(fd, (void *)buf, count));
  return CT_AS_LIBRARY(library, write(fd, buf, count));
}
CT_NEXT_DEFINE(write, ssize_t, (int fd, const void *buf, size_t count),
               fd, buf, count)

static int ct_next_do_close(int library, int fd) {
  if (ct_next_take(CT_FAMILY_CLOSE, NULL, 0, fd, 0))
    return CT_AS_LIBRARY(library, ct_linux_preload_real_close(fd));
  return CT_AS_LIBRARY(library, close(fd));
}
CT_NEXT_DEFINE(close, int, (int fd), fd)

static int ct_next_do_stat(int library, const char *path, struct stat *buf) {
  if (ct_next_take(CT_FAMILY_STAT, path, -1, 0, 0))
    return CT_AS_LIBRARY(library, ct_linux_preload_real_stat((char *)path, buf));
  return CT_AS_LIBRARY(library, stat(path, buf));
}
CT_NEXT_DEFINE(stat, int, (const char *path, struct stat *buf), path, buf)
static int ct_next_do_lstat(int library, const char *path, struct stat *buf) {
  if (ct_next_take(CT_FAMILY_STAT, path, -1, 0, 1))
    return CT_AS_LIBRARY(library,
        ct_linux_preload_real_lstat((char *)path, buf));
  return CT_AS_LIBRARY(library, lstat(path, buf));
}
CT_NEXT_DEFINE(lstat, int, (const char *path, struct stat *buf), path, buf)
#ifdef __LP64__
/* The same structure and the same functions there. */
#define ct_next_1_stat64 ct_next_1_stat
#define ct_next_2_stat64 ct_next_2_stat
#define ct_next_3_stat64 ct_next_3_stat
#define ct_next_4_stat64 ct_next_4_stat
#define ct_next_1_lstat64 ct_next_1_lstat
#define ct_next_2_lstat64 ct_next_2_lstat
#define ct_next_3_lstat64 ct_next_3_lstat
#define ct_next_4_lstat64 ct_next_4_lstat
#endif

static int ct_next_do_access(int library, const char *path, int mode) {
  if (ct_next_take(CT_FAMILY_ACCESS, path, -1, 0, 0))
    return CT_AS_LIBRARY(library, ct_go_access(path, mode));
  return CT_AS_LIBRARY(library, access(path, mode));
}
CT_NEXT_DEFINE(access, int, (const char *path, int mode), path, mode)

static int ct_next_do_connect(int library, int fd, const struct sockaddr *addr,
                              socklen_t length) {
  if (ct_next_take(CT_FAMILY_CONNECT, (const char *)addr, (long)length, fd, 0))
    return CT_AS_LIBRARY(library,
        ct_linux_preload_real_connect(fd, (void *)addr, (unsigned int)length));
  return CT_AS_LIBRARY(library, connect(fd, addr, length));
}
CT_NEXT_DEFINE(connect, int, (int fd, const struct sockaddr *addr,
               socklen_t length), fd, addr, length)

static pid_t ct_next_do_fork(int library) {
  if (!ct_next_take(CT_FAMILY_FORK, NULL, 0, 0, 0))
    return CT_AS_LIBRARY(library, fork());
  pid_t pid = CT_AS_LIBRARY(library, ct_linux_preload_real_fork());
  if (pid == 0 && ct_fork_child_ready != NULL &&
      ct_linux_preload_fork_child_take()) {
    int saved_errno = errno;
    CT_CALL_HOOK((ct_fork_child_ready(ct_fork_parent_single), 0));
    errno = saved_errno;
  }
  return pid;
}
CT_NEXT_DEFINE(fork, pid_t, (void))

static int ct_next_do_clone(int library, int (*fn)(void *), void *stack,
                            int flags, void *arg, void *parent_tid, void *tls,
                            void *child_tid) {
  if (ct_next_take(CT_FAMILY_CLONE, NULL, 0, (long)fn, flags))
    return CT_AS_LIBRARY(library, ct_go_clone(fn, stack, flags, arg, parent_tid,
                                              tls, child_tid));
  return CT_AS_LIBRARY(library, clone(fn, stack, flags, arg, parent_tid, tls,
                                      child_tid));
}
CT_NEXT_DEFINE(clone, int, (int (*fn)(void *), void *stack, int flags,
               void *arg, void *parent_tid, void *tls, void *child_tid),
               fn, stack, flags, arg, parent_tid, tls, child_tid)

/* The program's exec, on its way out through a hook library. The bracket is
 * that of every exec: a vfork child leaves it raised for its parent to undo. */
static void ct_next_leaves_image(int library, int fn) {
  if (ct_before_exec != NULL &&
      !__atomic_load_n(&ct_next_library[library].hooked[fn], __ATOMIC_ACQUIRE))
    ct_before_exec();
  ct_next_serving = 1;
}
#define CT_NEXT_EXEC(library, fn, call) \
  CT_AS_LIBRARY(library, CT_CALL_EXEC_HOOK( \
      (ct_next_leaves_image(library, CT_NEXT_##fn), call)))

static int ct_next_do_execve(int library, const char *path, char *const argv[],
                             char *const envp[]) {
  if (ct_next_take(CT_FAMILY_EXEC, path, -1, AT_FDCWD, 0))
    return CT_NEXT_EXEC(library, execve,
        ct_go_execve((char *)path, (char **)argv, (char **)envp));
  return CT_AS_LIBRARY(library, execve(path, argv, envp));
}
CT_NEXT_DEFINE(execve, int, (const char *path, char *const argv[],
               char *const envp[]), path, argv, envp)
#define ct_next_do_execv ct_next_do_execve     /* with this environment */
#define ct_next_do_execvp ct_next_do_execvpe
CT_NEXT_DEFINE(execv, int, (const char *path, char *const argv[]),
               path, argv, environ)
static int ct_next_do_execvpe(int library, const char *file, char *const argv[],
                              char *const envp[]) {
  if (ct_next_take(CT_FAMILY_EXEC, file, -1, AT_FDCWD, 0))
    return CT_NEXT_EXEC(library, execvpe,
        ct_go_execvpe((char *)file, (char **)argv, (char **)envp));
  return CT_AS_LIBRARY(library, execvpe(file, argv, envp));
}
CT_NEXT_DEFINE(execvpe, int, (const char *file, char *const argv[],
               char *const envp[]), file, argv, envp)
CT_NEXT_DEFINE(execvp, int, (const char *file, char *const argv[]),
               file, argv, environ)
static int ct_next_do_fexecve(int library, int fd, char *const argv[],
                              char *const envp[]) {
  if (ct_next_take(CT_FAMILY_EXEC, NULL, 0, fd, 0))
    return CT_NEXT_EXEC(library, fexecve,
        ct_go_fexecve(fd, (char **)argv, (char **)envp));
  return CT_AS_LIBRARY(library, fexecve(fd, argv, envp));
}
CT_NEXT_DEFINE(fexecve, int, (int fd, char *const argv[], char *const envp[]),
               fd, argv, envp)
static int ct_next_do_execveat(int library, int dirfd, const char *path,
                               char *const argv[], char *const envp[],
                               int flags) {
  if (ct_next_take(CT_FAMILY_EXEC, path, -1, dirfd, 0))
    return CT_NEXT_EXEC(library, execveat,
        ct_go_execveat(dirfd, path, (char **)argv, (char **)envp, flags));
  return CT_AS_LIBRARY(library, execveat(dirfd, path, argv, envp, flags));
}
CT_NEXT_DEFINE(execveat, int, (int dirfd, const char *path, char *const argv[],
               char *const envp[], int flags), dirfd, path, argv, envp, flags)

#define CT_NEXT_SPAWN(name) \
  static int ct_next_do_##name(int library, int *child, const char *file, \
      const posix_spawn_file_actions_t *actions, \
      const posix_spawnattr_t *attributes, char *const argv[], \
      char *const envp[]) { \
    if (ct_next_take(CT_FAMILY_SPAWN, file, -1, 0, 0)) \
      return CT_AS_LIBRARY(library, ct_go_##name(child, file, (void *)actions, \
          (void *)attributes, (char **)argv, (char **)envp)); \
    return CT_AS_LIBRARY(library, \
        name(child, file, actions, attributes, argv, envp)); \
  } \
  CT_NEXT_DEFINE(name, int, (int *child, const char *file, \
      const posix_spawn_file_actions_t *actions, \
      const posix_spawnattr_t *attributes, char *const argv[], \
      char *const envp[]), child, file, actions, attributes, argv, envp)
CT_NEXT_SPAWN(posix_spawn)
CT_NEXT_SPAWN(posix_spawnp)
CT_NEXT_SPAWN(pidfd_spawn)
CT_NEXT_SPAWN(pidfd_spawnp)

static int ct_next_do_system(int library, const char *command) {
  if (ct_next_take(CT_FAMILY_SYSTEM, command, -1, 0, 0))
    return CT_AS_LIBRARY(library, ct_go_system(command));
  return CT_AS_LIBRARY(library, system(command));
}
CT_NEXT_DEFINE(system, int, (const char *command), command)
static FILE *ct_next_do_popen(int library, const char *command,
                              const char *mode) {
  if (ct_next_take(CT_FAMILY_POPEN, command, -1, 0, 0))
    return CT_AS_LIBRARY(library, ct_go_popen(command, mode));
  return CT_AS_LIBRARY(library, popen(command, mode));
}
CT_NEXT_DEFINE(popen, FILE *, (const char *command, const char *mode),
               command, mode)
static int ct_next_do_pclose(int library, FILE *stream) {
  if (ct_next_take(CT_FAMILY_PCLOSE, NULL, 0, (long)stream, 0))
    return CT_AS_LIBRARY(library, ct_go_pclose(stream));
  return CT_AS_LIBRARY(library, pclose(stream));
}
CT_NEXT_DEFINE(pclose, int, (FILE *stream), stream)
static int ct_next_do_wordexp(int library, const char *words, void *result,
                              int flags) {
  if (ct_next_take(CT_FAMILY_WORDEXP, words, -1, flags, 0))
    return CT_AS_LIBRARY(library, ct_go_wordexp(words, result, flags));
  return CT_AS_LIBRARY(library, wordexp(words, result, flags));
}
CT_NEXT_DEFINE(wordexp, int, (const char *words, void *result, int flags),
               words, result, flags)

static pid_t ct_next_do_waitpid(int library, pid_t pid, int *status,
                                int options) {
  if (ct_next_take(CT_FAMILY_WAIT, NULL, 0, pid, options))
    return CT_AS_LIBRARY(library,
        ct_linux_preload_real_waitpid(pid, status, options));
  return CT_AS_LIBRARY(library, waitpid(pid, status, options));
}
CT_NEXT_DEFINE(waitpid, pid_t, (pid_t pid, int *status, int options),
               pid, status, options)
static pid_t ct_next_do_wait(int library, int *status) {
  return ct_next_do_waitpid(library, -1, status, 0);
}
CT_NEXT_DEFINE(wait, pid_t, (int *status), status)
static pid_t ct_next_do_wait4(int library, pid_t pid, int *status, int options,
                              struct rusage *usage) {
  if (ct_next_take(CT_FAMILY_WAIT, NULL, 0, pid, options))
    return CT_AS_LIBRARY(library,
        ct_linux_preload_real_wait4(pid, status, options, usage));
  return CT_AS_LIBRARY(library, wait4(pid, status, options, usage));
}
CT_NEXT_DEFINE(wait4, pid_t, (pid_t pid, int *status, int options,
               struct rusage *usage), pid, status, options, usage)
static pid_t ct_next_do_wait3(int library, int *status, int options,
                              struct rusage *usage) {
  return ct_next_do_wait4(library, -1, status, options, usage);
}
CT_NEXT_DEFINE(wait3, pid_t, (int *status, int options, struct rusage *usage),
               status, options, usage)
static int ct_next_do_waitid(int library, idtype_t type, id_t id,
                             siginfo_t *info, int options) {
  if (ct_next_take(CT_FAMILY_WAITID, NULL, 0, (long)id,
                   CT_WAITID_KEY(type, options)))
    return CT_AS_LIBRARY(library,
        ct_linux_preload_real_waitid((int)type, (long)id, info, options));
  return CT_AS_LIBRARY(library, waitid(type, id, info, options));
}
CT_NEXT_DEFINE(waitid, int, (idtype_t type, id_t id, siginfo_t *info,
               int options), type, id, info, options)

/* The process ends here, so nothing is put back. */
static void ct_next_exit(int library, int fn, int status)
    __attribute__((noreturn));
static void ct_next_exit(int library, int fn, int status) {
  ct_next_base = library;
  ct_next_base_thread = ct_next_thread();
  ct_exit_process(fn, status);
}
#define CT_NEXT_EXIT(library) \
  static void ct_next_##library##__exit(int status) { \
    ct_next_exit(library, CT_NEXT__exit, status); \
  } \
  static void ct_next_##library##__Exit(int status) { \
    ct_next_exit(library, CT_NEXT__Exit, status); \
  }
CT_NEXT_EXIT(1)
CT_NEXT_EXIT(2)
CT_NEXT_EXIT(3)
CT_NEXT_EXIT(4)

static void *const ct_next_entries[CT_NEXT_LIBRARIES][CT_NEXT_NAMES] = {
#define CT_NEXT_ENTRY(name) (void *)CT_NEXT_ENTRY_NAME(name),
#define CT_NEXT_ENTRY_NAME(name) ct_next_1_##name
  { CT_NEXT_FUNCTIONS(CT_NEXT_ENTRY) CT_NEXT_ALIASES(CT_NEXT_ENTRY) },
#undef CT_NEXT_ENTRY_NAME
#define CT_NEXT_ENTRY_NAME(name) ct_next_2_##name
  { CT_NEXT_FUNCTIONS(CT_NEXT_ENTRY) CT_NEXT_ALIASES(CT_NEXT_ENTRY) },
#undef CT_NEXT_ENTRY_NAME
#define CT_NEXT_ENTRY_NAME(name) ct_next_3_##name
  { CT_NEXT_FUNCTIONS(CT_NEXT_ENTRY) CT_NEXT_ALIASES(CT_NEXT_ENTRY) },
#undef CT_NEXT_ENTRY_NAME
#define CT_NEXT_ENTRY_NAME(name) ct_next_4_##name
  { CT_NEXT_FUNCTIONS(CT_NEXT_ENTRY) CT_NEXT_ALIASES(CT_NEXT_ENTRY) },
#undef CT_NEXT_ENTRY_NAME
#undef CT_NEXT_ENTRY
};

/* The answer to a hook library's lookup, or NULL when the loader answers it.
 *
 * Judged by what the loader would answer, not by the name asked for: the C
 * runtime has several names for one function (__open is open). When that is the
 * C runtime's code for a function this image records, the library gets the
 * function made for it, whichever handle or name it used. When none is made
 * for it, or the code is another version's, the lookup is an event loss that
 * names the function. found: what the loader found on an ordinary handle. */
static void *ct_next_answer(void *handle, const char *name, const char *version,
                            const void *caller, void *found) {
  if (name == NULL || !ct_next_supported() || ct_preload_image_stands_down())
    return NULL;
  const void *map = ct_linux_preload_hook_library_of(caller);
  if (map == NULL) return NULL;
  const int next = handle == RTLD_NEXT;
  const int named = ct_linux_preload_evidence_function(name);
  int kind = 1;
  if (next || handle == RTLD_DEFAULT) {
    found = NULL;
    kind = ct_linux_preload_definition_for(map, next, name, version, &found);
    if (kind == 0) {
      /* None among the objects searched here. For a library loaded later the
       * loader searches more: the objects of the library that was opened. */
      const char *missed = ct_linux_preload_evidence_at(
          ct_linux_preload_runtime_definition(name));
      if (missed == NULL && named && ct_linux_preload_runtime_defines(name))
        missed = name;                          /* an IFUNC */
      if (missed != NULL) ct_next_report("looked up", missed);
      return NULL;
    }
  } else if (found == NULL) {
    return NULL;
  }
  const char *function = kind < 0 ? NULL : ct_linux_preload_evidence_at(found);
  if (function == NULL && named) {
    if (next && kind == 2) {
      function = name;                          /* another hook library's */
    } else {
      Dl_info its, asker, own;
      if (kind > 0 && dladdr(found, &its) && dladdr(caller, &asker) &&
          dladdr((void *)ct_next_entries, &own) &&
          (its.dli_fbase == asker.dli_fbase || its.dli_fbase == own.dli_fbase ||
           (handle == RTLD_DEFAULT && kind == 2)))
        return NULL;    /* its own, this image's, or one ahead of this image */
      ct_next_report("looked up", name);
      return NULL;
    }
  }
  if (function == NULL) return NULL;
  int asked = 0;
  while (asked < CT_NEXT_NAMES && strcmp(function, ct_next_names[asked]) != 0)
    ++asked;
  const int library = asked < CT_NEXT_NAMES ? ct_next_library_index(map) : 0;
  if (library == 0) {
    ct_next_report("looked up", function);
    return NULL;
  }
  /* A library loaded later can be the first one: from here on forwarded calls
   * look at the state. */
  if (__atomic_load_n(&ct_next_state, __ATOMIC_ACQUIRE) != CT_NEXT_PRESENT) {
    ct_next_fill(0, NULL);
    __atomic_store_n(&ct_next_state, CT_NEXT_PRESENT, __ATOMIC_RELEASE);
  }
  return ct_next_entries[library - 1][asked];
}

/* For the dlsym entry stub: a lookup on RTLD_NEXT or RTLD_DEFAULT. */
__attribute__((visibility("hidden"), used))
void *ct_linux_preload_next_lookup(void *handle, const char *name,
                                   const void *caller) {
  int saved_errno = errno;
  void *answer = ct_next_answer(handle, name, "", caller, NULL);
  /* The lookup succeeded: the thread's next dlerror() answers NULL. */
  if (answer != NULL) (void)dlerror();
  errno = saved_errno;
  return answer;
}

/* For the dlvsym entry stub (linux_preload.nim, THE VERSIONED LOOKUP). */
void *ct_linux_preload_versioned_answer(void *handle, const char *name,
                                        const char *version, const void *caller,
                                        void *real_dlvsym)
    __attribute__((visibility("hidden")));
void *ct_linux_preload_versioned_answer(void *handle, const char *name,
                                        const char *version, const void *caller,
                                        void *real_dlvsym) {
  if (real_dlvsym == NULL || version == NULL || !ct_next_supported() ||
      ct_linux_preload_hook_library_of(caller) == NULL)
    return NULL;
  void *found = NULL;
  if (handle != RTLD_NEXT && handle != RTLD_DEFAULT) {
    found = ((void *(*)(void *, const char *, const char *))real_dlvsym)(
        handle, name, version);
    if (found == NULL) return NULL;
  }
  void *answer = ct_next_answer(handle, name, version, caller, found);
  if (answer != NULL) (void)dlerror();
  return answer;
}

static void *ct_next_for_handle(void *handle, const char *name,
                                const void *caller, void *found) {
  int saved_errno = errno;
  void *answer = found != NULL && caller != NULL ?
      ct_next_answer(handle, name, "", caller, found) : NULL;
  errno = saved_errno;
  return answer;
}

/* glibc's <fcntl.h> and <unistd.h> expand to the __*_2 / __*_chk
 * fortify entry points whenever the compiler can prove the safety
 * invariants at compile time (e.g. _FORTIFY_SOURCE >= 1, a constant
 * `flags` argument without O_CREAT). Nix's cc-wrapper enables
 * _FORTIFY_SOURCE=2 by default, so a fixture like
 *   int fd = open(argv[1], O_RDONLY);
 *   read(fd, buf, sizeof(buf));
 * resolves to __open_2 / __read_chk rather than open / read, and an
 * LD_PRELOAD shim that only exports open / read silently sees zero
 * calls. Share internal dispatch with the public entries: calling open()
 * here is itself fortified by glibc's inline headers back into __open_2(),
 * which GCC folds into an unconditional self-jump. The fixed-signature
 * helpers also avoid reading a nonexistent mode vararg. */
static void ct_check_fortified_open_flags(int flags) {
  /* Like glibc's _2 entries, reject O_CREAT / O_TMPFILE without a mode.
   * Never manufacture a mode for a call whose contract requires one. */
  if (ct_open_flags_need_mode(flags)) abort();
}
int __open_2(const char *path, int flags) __attribute__((visibility("default")));
int __open_2(const char *path, int flags) {
  ct_check_fortified_open_flags(flags);
  return ct_dispatch_open(path, flags, 0);
}

int __open64_2(const char *path, int flags) __attribute__((visibility("default")));
int __open64_2(const char *path, int flags) {
  ct_check_fortified_open_flags(flags);
  return ct_dispatch_open64(path, flags, 0);
}

int __openat_2(int dirfd, const char *path, int flags) __attribute__((visibility("default")));
int __openat_2(int dirfd, const char *path, int flags) {
  ct_check_fortified_open_flags(flags);
  return ct_dispatch_openat(dirfd, path, flags, 0);
}

int __openat64_2(int dirfd, const char *path, int flags) __attribute__((visibility("default")));
int __openat64_2(int dirfd, const char *path, int flags) {
  ct_check_fortified_open_flags(flags);
  return ct_dispatch_openat64(dirfd, path, flags, 0);
}

ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen)
    __attribute__((visibility("default")));
ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen) {
  /* The buflen >= nbytes contract is the caller's; the fortify check
   * collapses at compile time when the bound is provable. Delegating
   * to read() preserves the hook chain and matches what every other
   * LD_PRELOAD shim ships. */
  (void)buflen;
  return read(fd, buf, nbytes);
}

/* Clang folds a pread() into a buffer of known size to __pread_chk even
 * where GCC keeps the plain call, so a Clang-built fortified program read
 * a file through pread() with no record at all (the dev shell's CC is
 * Clang; tests/linux/test_io_mon_linux_stdio_ipc.nim "positioned vector
 * and zero-copy libc reads"). Delegate like __read_chk. */
ssize_t __pread_chk(int fd, void *buf, size_t nbytes, off_t offset,
                    size_t buflen) __attribute__((visibility("default")));
ssize_t __pread_chk(int fd, void *buf, size_t nbytes, off_t offset,
                    size_t buflen) {
  (void)buflen;
  return pread(fd, buf, nbytes, offset);
}

ssize_t __pread64_chk(int fd, void *buf, size_t nbytes, off64_t offset,
                      size_t buflen) __attribute__((visibility("default")));
ssize_t __pread64_chk(int fd, void *buf, size_t nbytes, off64_t offset,
                      size_t buflen) {
  (void)buflen;
  return pread64(fd, buf, nbytes, offset);
}
""".}

proc setPreloadShimEnvVar*(name: cstring) {.importc: "ct_linux_preload_set_shim_env_name",
    raises: [].}
proc childCaptureRouteStatus*(envp: cstringArray): cint
  {.importc: "ct_linux_preload_child_capture_route_status", raises: [].}
proc setOwnCaptureRoute*(fragment, session, settings: cstring)
  {.importc: "ct_linux_preload_set_own_route", raises: [].}
  ## This process's run as its shim took it from the launcher's settings: a
  ## child given that route explicitly is given the settings file too.

proc freeOwnedEnv*(envp: cstringArray; original: cstringArray)
  {.importc: "ct_linux_preload_free_owned_env", raises: [].}

proc envWithPreload*(envp: cstringArray): cstringArray
  {.importc: "ct_linux_preload_env_with_preload", raises: [].}
proc envWithExecGen*(envp: cstringArray; nextGen: clong): cstringArray
  {.importc: "ct_linux_preload_exec_env_prepare", raises: [].}
  ## The exec hooks' environment: freed with `freeOwnedEnv` when the exec
  ## fails, and released by the resuming parent when a vfork child's exec
  ## succeeds.

proc realOpen*(path: cstring; flags, mode: cint): cint
  {.importc: "ct_linux_preload_real_open", raises: [].}
proc realOpen64*(path: cstring; flags, mode: cint): cint
  {.importc: "ct_linux_preload_real_open64", raises: [].}
proc realOpenat*(dirfd: cint; path: cstring; flags, mode: cint): cint
  {.importc: "ct_linux_preload_real_openat", raises: [].}
proc realOpenat64*(dirfd: cint; path: cstring; flags, mode: cint): cint
  {.importc: "ct_linux_preload_real_openat64", raises: [].}
proc realClose*(fd: cint): cint {.importc: "ct_linux_preload_real_close",
    raises: [].}
proc realRead*(fd: cint; buf: pointer; count: csize_t): clong
  {.importc: "ct_linux_preload_real_read", raises: [].}
proc realPread*(fd: cint; buf: pointer; count: csize_t; offset: clong): clong
  {.importc: "ct_linux_preload_real_pread", raises: [].}
proc realReadv*(fd: cint; iov: pointer; iovcnt: cint): clong
  {.importc: "ct_linux_preload_real_readv", raises: [].}
proc realPreadv*(fd: cint; iov: pointer; iovcnt: cint; offset: clong): clong
  {.importc: "ct_linux_preload_real_preadv", raises: [].}
proc realWrite*(fd: cint; buf: pointer; count: csize_t): clong
  {.importc: "ct_linux_preload_real_write", raises: [].}
proc realStat*(path: cstring; buf: pointer): cint
  {.importc: "ct_linux_preload_real_stat", raises: [].}
proc realLstat*(path: cstring; buf: pointer): cint
  {.importc: "ct_linux_preload_real_lstat", raises: [].}
proc realOpendir*(path: cstring): pointer
  {.importc: "ct_linux_preload_real_opendir", raises: [].}
proc realReaddir*(dirp: pointer): pointer
  {.importc: "ct_linux_preload_real_readdir", raises: [].}
proc realClosedir*(dirp: pointer): cint
  {.importc: "ct_linux_preload_real_closedir", raises: [].}
proc realFopen*(path, mode: cstring): pointer
  {.importc: "ct_linux_preload_real_fopen", raises: [].}
proc realFopen64*(path, mode: cstring): pointer
  {.importc: "ct_linux_preload_real_fopen64", raises: [].}
proc realFread*(buf: pointer; size, nmemb: csize_t; stream: pointer): csize_t
  {.importc: "ct_linux_preload_real_fread", raises: [].}
proc realFclose*(stream: pointer): cint
  {.importc: "ct_linux_preload_real_fclose", raises: [].}
proc realConnect*(fd: cint; address: pointer; addrLen: uint32): cint
  {.importc: "ct_linux_preload_real_connect", raises: [].}
proc realPipe*(fds: pointer): cint
  {.importc: "ct_linux_preload_real_pipe", raises: [].}
proc realPipe2*(fds: pointer; flags: cint): cint
  {.importc: "ct_linux_preload_real_pipe2", raises: [].}
proc realSocketpair*(domain, typ, protocol: cint; sv: pointer): cint
  {.importc: "ct_linux_preload_real_socketpair", raises: [].}
proc realSendfile*(outFd, inFd: cint; offset: pointer; count: csize_t): clong
  {.importc: "ct_linux_preload_real_sendfile", raises: [].}
proc realCopyFileRange*(inFd: cint; offIn: pointer; outFd: cint;
                        offOut: pointer; length: csize_t;
                        flags: cuint): clong
  {.importc: "ct_linux_preload_real_copy_file_range", raises: [].}
proc realSplice*(fdIn: cint; offIn: pointer; fdOut: cint; offOut: pointer;
                 length: csize_t; flags: cuint): clong
  {.importc: "ct_linux_preload_real_splice", raises: [].}
proc realLink*(oldPath, newPath: cstring): cint
  {.importc: "ct_linux_preload_real_link", raises: [].}
proc realLinkat*(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                 newPath: cstring; flags: cint): cint
  {.importc: "ct_linux_preload_real_linkat", raises: [].}
proc realRename*(oldPath, newPath: cstring): cint
  {.importc: "ct_linux_preload_real_rename", raises: [].}
proc realRenameat*(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                   newPath: cstring): cint
  {.importc: "ct_linux_preload_real_renameat", raises: [].}
proc realRenameat2*(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                    newPath: cstring; flags: cuint): cint
  {.importc: "ct_linux_preload_real_renameat2", raises: [].}
proc linuxLibraryScan*(sink: pointer; reason: cstring;
                       performed, removed: ptr uint64;
                       newlyActive, newlySeen, countersValid,
                       overflow: ptr cint): cint
  {.importc: "ct_linux_library_scan", raises: [].}
  ## Enumerate the loader's link map (see the design note above
  ## `ct_linux_library_scan`), invoking `sink` once for each entry NOT SEEN
  ## BEFORE — a `proc(name: cstring; address: culong; reason: cstring) {.cdecl.}`
  ## cast to `pointer`, called after `dl_iterate_phdr` has returned so the
  ## loader lock is no longer held and the sink may allocate and record.
  ##
  ## `performed` and `removed` report the deltas of the loader's cumulative
  ## `dlpi_adds` and `dlpi_subs`; `newlyActive` reports entries absent from the
  ## immediately preceding link-map snapshot, while `newlySeen` reports entries
  ## first observed during the process. A short newly-active count is a gap only
  ## if an unload also occurred: scans immediately before and after interposed
  ## loads make ordinary unload/reload cycles visible as separate transitions.
  ##
  ## The seen-set and previous loader counters live on the C side ON PURPOSE:
  ## scans run on whichever thread called `dlopen`, and long-lived Nim heap
  ## state shared between threads is the cross-thread ORC allocator-corruption
  ## class (see the ``anonymousExecutableRanges`` note).

proc realDlopen*(path: cstring; flags: cint): pointer
  {.importc: "ct_linux_preload_real_dlopen", raises: [].}
proc realDlmopen*(namespaceId: clong; path: cstring; flags: cint): pointer
  {.importc: "ct_linux_preload_real_dlmopen", raises: [].}
proc programDlopen(path: cstring; flags: cint): pointer
  {.importc: "ct_linux_preload_program_dlopen", raises: [].}
  ## The real `dlopen` at the program's hook depth: the initializers it runs
  ## are recorded like any other program code (see the C note above
  ## `ct_linux_preload_program_dlopen`).
proc programDlmopen(namespaceId: clong; path: cstring; flags: cint): pointer
  {.importc: "ct_linux_preload_program_dlmopen", raises: [].}
proc realDlsym*(handle: pointer; name: cstring): pointer
  {.importc: "ct_linux_preload_real_dlsym", raises: [].}
proc startHookFor*(name: cstring; found: pointer): pointer
  {.importc: "ct_linux_preload_start_hook_for", raises: [].}
  ## The shim's interposer for a function that starts a program, when a lookup
  ## answered `found` with libc's own and no hook library is behind the shim;
  ## else nil.
proc realMmap*(address: pointer; length: csize_t; prot, flags, fd: cint;
               offset: clong): pointer
  {.importc: "ct_linux_preload_real_mmap", raises: [].}
proc realMprotect*(address: pointer; length: csize_t; prot: cint): cint
  {.importc: "ct_linux_preload_real_mprotect", raises: [].}
proc realMunmap*(address: pointer; length: csize_t): cint
  {.importc: "ct_linux_preload_real_munmap", raises: [].}
proc realMremap*(oldAddress: pointer; oldSize, newSize: csize_t; flags: cint;
                 newAddress: pointer): pointer
  {.importc: "ct_linux_preload_real_mremap", raises: [].}
proc realGetenv*(name: cstring): cstring
  {.importc: "ct_linux_preload_real_getenv", raises: [].}
proc realUname*(buf: pointer): cint
  {.importc: "ct_linux_preload_real_uname", raises: [].}
proc realSysconf*(name: cint): clong
  {.importc: "ct_linux_preload_real_sysconf", raises: [].}
proc realClockGettime*(clockId: cint; timespecPtr: pointer): cint
  {.importc: "ct_linux_preload_real_clock_gettime", raises: [].}
proc realGettimeofday*(timevalPtr, timezonePtr: pointer): cint
  {.importc: "ct_linux_preload_real_gettimeofday", raises: [].}
proc realTime*(timePtr: pointer): clong
  {.importc: "ct_linux_preload_real_time", raises: [].}
proc realGetrandom*(buf: pointer; buflen: csize_t; flags: cuint): clong
  {.importc: "ct_linux_preload_real_getrandom", raises: [].}
proc realGetentropy*(buf: pointer; length: csize_t): cint
  {.importc: "ct_linux_preload_real_getentropy", raises: [].}
proc realArc4random*(): cuint
  {.importc: "ct_linux_preload_real_arc4random", raises: [].}
proc realArc4randomBuf*(buf: pointer; length: csize_t)
  {.importc: "ct_linux_preload_real_arc4random_buf", raises: [].}
proc realArc4randomUniform*(upper: cuint): cuint
  {.importc: "ct_linux_preload_real_arc4random_uniform", raises: [].}
proc realFork*(): PidT {.importc: "ct_linux_preload_real_fork", raises: [].}
proc serveProgram() {.importc: "ct_linux_preload_serve_program", raises: [].}
  ## The next real call serves the program, so a hook library behind the shim
  ## is entered for it (C note "Hook libraries beside the shim"). Said in every
  ## `callReal` of a function such a library can forward.
proc realExecve*(path: cstring; argv, envp: cstringArray): cint
  {.importc: "ct_linux_preload_real_execve", raises: [].}
proc realPosixSpawn*(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                     argv, envp: cstringArray): cint
  {.importc: "ct_linux_preload_real_posix_spawn", raises: [].}
proc realPosixSpawnp*(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                      argv, envp: cstringArray): cint
  {.importc: "ct_linux_preload_real_posix_spawnp", raises: [].}
proc realPidfdSpawn*(pidfd: ptr PidT; path: cstring; fileActions, attrp: pointer;
                     argv, envp: cstringArray): cint
  {.importc: "ct_linux_preload_real_pidfd_spawn", raises: [].}
proc realPidfdSpawnp*(pidfd: ptr PidT; path: cstring; fileActions, attrp: pointer;
                      argv, envp: cstringArray): cint
  {.importc: "ct_linux_preload_real_pidfd_spawnp", raises: [].}
proc realWordexp*(words: cstring; pwordexp: pointer; flags: cint): cint
  {.importc: "ct_linux_preload_real_wordexp", raises: [].}
proc realExit*(status: cint) {.importc: "ct_linux_preload_real_exit",
  raises: [], noreturn.}

type
  OpenDispatch = proc(path: cstring; flags, mode: cint): cint
    {.cdecl, raises: [].}
  OpenatDispatch = proc(dirfd: cint; path: cstring; flags, mode: cint): cint
    {.cdecl, raises: [].}
  CloseDispatch = proc(fd: cint): cint {.cdecl, raises: [].}
  ReadDispatch = proc(fd: cint; buf: pointer; count: csize_t): clong
    {.cdecl, raises: [].}
  PreadDispatch = proc(fd: cint; buf: pointer; count: csize_t;
                       offset: clong): clong {.cdecl, raises: [].}
  ReadvDispatch = proc(fd: cint; iov: pointer; iovcnt: cint): clong
    {.cdecl, raises: [].}
  PreadvDispatch = proc(fd: cint; iov: pointer; iovcnt: cint;
                        offset: clong): clong {.cdecl, raises: [].}
  WriteDispatch = proc(fd: cint; buf: pointer; count: csize_t): clong
    {.cdecl, raises: [].}
  StatDispatch = proc(path: cstring; buf: pointer): cint {.cdecl, raises: [].}
  OpendirDispatch = proc(path: cstring): pointer {.cdecl, raises: [].}
  ReaddirDispatch = proc(dirp: pointer): pointer {.cdecl, raises: [].}
  ClosedirDispatch = proc(dirp: pointer): cint {.cdecl, raises: [].}
  FopenDispatch = proc(path, mode: cstring): pointer {.cdecl, raises: [].}
  FreadDispatch = proc(buf: pointer; size, nmemb: csize_t; stream: pointer):
    csize_t {.cdecl, raises: [].}
  FcloseDispatch = proc(stream: pointer): cint {.cdecl, raises: [].}
  ConnectDispatch = proc(fd: cint; address: pointer; addrLen: uint32): cint
    {.cdecl, raises: [].}
  PipeDispatch = proc(fds: pointer): cint {.cdecl, raises: [].}
  Pipe2Dispatch = proc(fds: pointer; flags: cint): cint {.cdecl, raises: [].}
  SocketpairDispatch = proc(domain, typ, protocol: cint; sv: pointer): cint
    {.cdecl, raises: [].}
  SendfileDispatch = proc(outFd, inFd: cint; offset: pointer;
                          count: csize_t): clong {.cdecl, raises: [].}
  CopyFileRangeDispatch = proc(inFd: cint; offIn: pointer; outFd: cint;
                               offOut: pointer; length: csize_t;
                               flags: cuint): clong {.cdecl, raises: [].}
  SpliceDispatch = proc(fdIn: cint; offIn: pointer; fdOut: cint;
                        offOut: pointer; length: csize_t;
                        flags: cuint): clong {.cdecl, raises: [].}
  LinkDispatch = proc(oldPath, newPath: cstring): cint {.cdecl, raises: [].}
  LinkatDispatch = proc(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                        newPath: cstring; flags: cint): cint
    {.cdecl, raises: [].}
  RenameDispatch = proc(oldPath, newPath: cstring): cint {.cdecl, raises: [].}
  RenameatDispatch = proc(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                          newPath: cstring): cint {.cdecl, raises: [].}
  Renameat2Dispatch = proc(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                           newPath: cstring; flags: cuint): cint
    {.cdecl, raises: [].}
  DlopenDispatch = proc(path: cstring; flags: cint): pointer
    {.cdecl, raises: [].}
  DlmopenDispatch = proc(namespaceId: clong; path: cstring; flags: cint): pointer
    {.cdecl, raises: [].}
  DlsymDispatch = proc(handle: pointer; name: cstring): pointer
    {.cdecl, raises: [].}
  MmapDispatch = proc(address: pointer; length: csize_t; prot, flags, fd: cint;
                      offset: clong): pointer {.cdecl, raises: [].}
  MprotectDispatch = proc(address: pointer; length: csize_t; prot: cint): cint
    {.cdecl, raises: [].}
  MunmapDispatch = proc(address: pointer; length: csize_t): cint
    {.cdecl, raises: [].}
  MremapDispatch = proc(oldAddress: pointer; oldSize, newSize: csize_t;
                        flags: cint; newAddress: pointer): pointer
    {.cdecl, raises: [].}
  GetenvDispatch = proc(name: cstring): cstring {.cdecl, raises: [].}
  UnameDispatch = proc(buf: pointer): cint {.cdecl, raises: [].}
  SysconfDispatch = proc(name: cint): clong {.cdecl, raises: [].}
  ClockGettimeDispatch = proc(clockId: cint; timespecPtr: pointer): cint
    {.cdecl, raises: [].}
  GettimeofdayDispatch = proc(timevalPtr, timezonePtr: pointer): cint
    {.cdecl, raises: [].}
  TimeDispatch = proc(timePtr: pointer): clong {.cdecl, raises: [].}
  GetrandomDispatch = proc(buf: pointer; buflen: csize_t; flags: cuint): clong
    {.cdecl, raises: [].}
  GetentropyDispatch = proc(buf: pointer; length: csize_t): cint
    {.cdecl, raises: [].}
  Arc4randomDispatch = proc(): cuint {.cdecl, raises: [].}
  Arc4randomBufDispatch = proc(buf: pointer; length: csize_t)
    {.cdecl, raises: [].}
  Arc4randomUniformDispatch = proc(upper: cuint): cuint {.cdecl, raises: [].}
  ForkDispatch = proc(): PidT {.cdecl, raises: [].}
  ExecveDispatch = proc(path: cstring; argv, envp: cstringArray): cint
    {.cdecl, raises: [].}
  PosixSpawnDispatch = proc(pid: ptr PidT; path: cstring; fileActions,
                           attrp: pointer; argv, envp: cstringArray): cint
    {.cdecl, raises: [].}
  WordexpDispatch = proc(words: cstring; pwordexp: pointer; flags: cint): cint
    {.cdecl, raises: [].}
  ExitDispatch = proc(status: cint) {.cdecl, raises: [].}
  RawSyscallDispatch = proc(number, a1, a2, a3, a4, a5, a6, result: clong;
                            inlineTrap: cint) {.cdecl, raises: [].}

proc rawSyscallReplacement(number, a1, a2, a3, a4, a5, a6: clong): clong
  {.importc: "ct_linux_preload_syscall_replacement", cdecl, raises: [].}
proc cRawSyscallOwnerReason(): cstring
  {.importc: "ct_linux_preload_raw_owner_join_reason", raises: [].}
proc cRawSyscallOwnerImage(): cstring
  {.importc: "ct_linux_preload_raw_owner_join_image", raises: [].}
proc rawSyscallOwnerJoinReason*(): string {.raises: [].} =
  $cRawSyscallOwnerReason()
proc rawSyscallOwnerJoinImage*(): string {.raises: [].} =
  $cRawSyscallOwnerImage()
proc cRawSyscallOwnerPrepare(): cint
  {.importc: "ct_linux_preload_raw_owner_prepare", raises: [].}
proc cRawSyscallOwnerCommit(target: pointer)
  {.importc: "ct_linux_preload_raw_owner_commit", raises: [].}
proc cRawSyscallOwnerJoin(target: pointer): cint
  {.importc: "ct_linux_preload_raw_owner_join", raises: [].}
proc cInlineSyscallReset()
  {.importc: "ct_linux_inline_syscall_reset", raises: [].}
proc cInlineSyscallReserveSite(): clong
  {.importc: "ct_linux_inline_syscall_reserve_site", raises: [].}
proc cInlineSyscallSiteEntry(address: culong): clong
  {.importc: "ct_linux_inline_syscall_site_entry", raises: [].}
proc cInlineSyscallPublishSite(index: clong; address, limit: culong)
  {.importc: "ct_linux_inline_syscall_publish_site", raises: [].}
proc cSiteForbidden(address: culong): cint
  {.importc: "ct_linux_site_forbidden", raises: [].}

when defined(ioMonReportCallsRaceTest):
  # TEST BUILDS ONLY (`-d:ioMonReportCallsRaceTest`, passed only by the race
  # test's private shim build): drops the counted self-reference the
  # raw-syscall owner takes in ct_linux_preload_raw_owner_prepare, so a test
  # can dlclose a root that holds no reference to itself and see that only a
  # joiner's pin keeps it mapped. The production build never has it, and
  # without the define this file's generated C is unchanged.
  {.emit: """
int repro_test_drop_raw_self_reference(void) {
  void *pin = __atomic_exchange_n(&ct_raw_self_handle, NULL, __ATOMIC_ACQ_REL);
  if (pin == NULL) return 0;
  return dlclose(pin) == 0;
}
""".}

when defined(ioMonShimSelfCheck):
  # TEST BUILDS ONLY (`-d:ioMonShimSelfCheck`, passed only by the test's
  # private shim build): the site guard asked directly, so a test can show it
  # refuses the shim's own text and its handlers' restorer and allows code
  # elsewhere. A production shim never exports this
  # (the C-runtime anchor-preload block of
  # test_io_mon_foreign_preload_isolation checks).
  {.emit: """
int repro_shim_selfcheck_site_forbidden(unsigned long address) {
  ct_linux_site_forbidden_refresh();
  return ct_linux_site_forbidden(address);
}
""".}
proc cSiteForbiddenRefresh()
  {.importc: "ct_linux_site_forbidden_refresh", raises: [].}
proc cInlineSyscallHandlerAddress(): pointer
  {.importc: "ct_linux_inline_syscall_handler_address", raises: [].}
proc cTrapSignalActivate(handler: pointer)
  {.importc: "ct_trapsig_activate", raises: [].}
proc cTrapSignalInstalled()
  {.importc: "ct_trapsig_installed", raises: [].}
proc cTrapSignalHandlerFlags(): cint
  {.importc: "ct_trapsig_handler_flags", raises: [].}
proc cTrapSignalResync()
  {.importc: "ct_trapsig_resync", raises: [].}
proc cInlineSyscallSiteKnown(address: culong): cint
  {.importc: "ct_linux_inline_syscall_site_known", raises: [].}
proc cFunctionStart(address, floor: culong): culong
  {.importc: "ct_linux_function_start", raises: [].}
proc cInlineSyscallSiteCount(): clong
  {.importc: "ct_linux_inline_syscall_site_count", raises: [].}
proc cInlineSyscallSiteTailMatches(index: clong; limit: culong): cint
  {.importc: "ct_linux_inline_syscall_site_tail_matches", raises: [].}
proc cInlineSyscallSiteAt(index: clong): culong
  {.importc: "ct_linux_inline_syscall_site_at", raises: [].}
proc cInlineSyscallTrapCount(): clong
  {.importc: "ct_linux_inline_syscall_trap_count", raises: [].}
proc cInlineSyscallFailureCount(): clong
  {.importc: "ct_linux_inline_syscall_failure_count", raises: [].}
proc cInlineSyscallLastNr(): clong
  {.importc: "ct_linux_inline_syscall_last_nr", raises: [].}
proc cInlineSyscallLastAddress(): culong
  {.importc: "ct_linux_inline_syscall_last_address", raises: [].}
proc cInlineSyscallOverflowed(): cint
  {.importc: "ct_linux_inline_syscall_overflowed", raises: [].}
proc cRawSyscallEventCount(): clong
  {.importc: "ct_linux_raw_syscall_event_count", raises: [].}
proc cRawSyscallEventOverflowed(): cint
  {.importc: "ct_linux_raw_syscall_event_overflowed", raises: [].}
proc cRawSyscallEventAt(index: clong; number, a1, a2, a3, a4, a5, a6,
                        result: ptr clong; source: ptr cint;
                        address: ptr culong): cint
  {.importc: "ct_linux_raw_syscall_event_at", raises: [].}
proc cRawCurrentPid(): cint
  {.importc: "ct_linux_raw_current_pid", raises: [].}
proc cRawSyscallEventClaim(index: clong; pid: cint): cint
  {.importc: "ct_linux_raw_syscall_event_claim", raises: [].}
proc cRawSyscallEventCaptureState(index: clong): cint
  {.importc: "ct_linux_raw_syscall_event_capture_state", raises: [].}
proc cRawSyscallEventCapture(index: clong; slot: cint; text: ptr cstring;
                             len: ptr clong): cint
  {.importc: "ct_linux_raw_syscall_event_capture", raises: [].}
proc cRawSyscallEventOpenHow(index: clong; flags, mode: ptr culonglong): cint
  {.importc: "ct_linux_raw_syscall_event_open_how", raises: [].}
proc cRawSyscallEventChildClass(index: clong): cint
  {.importc: "ct_linux_raw_syscall_event_child_class", raises: [].}
proc cRawSyscallChildClass(nr, a1, a2: clong): cint
  {.importc: "ct_linux_raw_syscall_child_class", raises: [].}
proc cRegisterInlineDrain(observer: proc() {.cdecl, raises: [].})
  {.importc: "ct_linux_preload_register_inline_drain", raises: [].}
proc cArmInlineLossReport(dir: cstring; frame: pointer; frameLen: clong;
                          pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_inline_loss_report", nodecl, raises: [].}
proc cReportInlineEventsIfPending()
  {.importc: "ct_linux_report_inline_events_if_pending", raises: [].}
proc cArmForkSkipLossReport(frame: pointer; frameLen: clong;
                            pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_fork_skip_loss_report", nodecl,
    raises: [].}
proc cArmSubscriberForkSkipLossReport(frame: pointer; frameLen: clong;
                            pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_subscriber_fork_skip_loss_report", nodecl,
    raises: [].}
proc cArmVmProcessLossReport(frame: pointer; frameLen: clong;
                             pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_vm_process_loss_report", nodecl,
    raises: [].}
proc cArmVmProcessLedgerLossReport(nsUnknown: cint; frame: pointer;
                                   frameLen: clong;
                                   pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_vm_process_ledger_loss_report", nodecl,
    raises: [].}
proc cReportVmProcessLedgerWriteFailed(nsUnknown: cint)
  {.importc: "ct_linux_report_vm_process_ledger_write_failed", nodecl,
    raises: [].}
proc cArmUninjectableExecLossReport(frame: pointer; frameLen: clong;
                                    pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_uninjectable_exec_loss_report", nodecl,
    raises: [].}
proc cRegisterUninjectableExec(observer: pointer)
  {.importc: "ct_linux_preload_register_uninjectable_exec", nodecl,
    raises: [].}
proc cExecHookImageUninjectable(path: cstring; detail: cstring;
                                cap: csize_t): cint
  {.importc: "ct_linux_exec_hook_image_uninjectable", nodecl, raises: [].}
proc cReportExecHookEntryUnrecorded(path: cstring)
  {.importc: "ct_linux_report_exec_hook_entry_unrecorded", nodecl,
    raises: [].}
proc cSpawnImageUninjectable(file: cstring; usePath: cint; childPid: clong;
                             detail: cstring; cap: csize_t): cint
  {.importc: "ct_linux_spawn_image_uninjectable", nodecl, raises: [].}
proc cSpawnEntryUnrecordedPre(file: cstring; usePath: cint): cint
  {.importc: "ct_linux_spawn_entry_unrecorded_pre", nodecl, raises: [].}
proc cSpawnEntryUnrecordedPost(file: cstring; usePath, preFlagged, succeeded,
                               hasFileActions: cint; childPid: clong)
  {.importc: "ct_linux_spawn_entry_unrecorded_post", nodecl, raises: [].}
proc cPidfdChildPid(pidfd: cint): clong
  {.importc: "ct_linux_pidfd_child_pid", nodecl, raises: [].}
proc cReportForkChildSkippedEvidence()
  {.importc: "ct_linux_report_fork_child_skipped_evidence", nodecl,
    raises: [].}

proc installOpenDispatcher(dispatch: OpenDispatch)
  {.importc: "ct_linux_preload_register_open_hook", raises: [].}
proc installOpen64Dispatcher(dispatch: OpenDispatch)
  {.importc: "ct_linux_preload_register_open64_hook", raises: [].}
proc installOpenatDispatcher(dispatch: OpenatDispatch)
  {.importc: "ct_linux_preload_register_openat_hook", raises: [].}
proc installOpenat64Dispatcher(dispatch: OpenatDispatch)
  {.importc: "ct_linux_preload_register_openat64_hook", raises: [].}
proc installCloseDispatcher(dispatch: CloseDispatch)
  {.importc: "ct_linux_preload_register_close_hook", raises: [].}
proc installReadDispatcher(dispatch: ReadDispatch)
  {.importc: "ct_linux_preload_register_read_hook", raises: [].}
proc installPreadDispatcher(dispatch: PreadDispatch)
  {.importc: "ct_linux_preload_register_pread_hook", raises: [].}
proc installReadvDispatcher(dispatch: ReadvDispatch)
  {.importc: "ct_linux_preload_register_readv_hook", raises: [].}
proc installPreadvDispatcher(dispatch: PreadvDispatch)
  {.importc: "ct_linux_preload_register_preadv_hook", raises: [].}
proc installWriteDispatcher(dispatch: WriteDispatch)
  {.importc: "ct_linux_preload_register_write_hook", raises: [].}
proc installStatDispatcher(dispatch: StatDispatch)
  {.importc: "ct_linux_preload_register_stat_hook", raises: [].}
proc installLstatDispatcher(dispatch: StatDispatch)
  {.importc: "ct_linux_preload_register_lstat_hook", raises: [].}
proc installOpendirDispatcher(dispatch: OpendirDispatch)
  {.importc: "ct_linux_preload_register_opendir_hook", raises: [].}
proc installReaddirDispatcher(dispatch: ReaddirDispatch)
  {.importc: "ct_linux_preload_register_readdir_hook", raises: [].}
proc installClosedirDispatcher(dispatch: ClosedirDispatch)
  {.importc: "ct_linux_preload_register_closedir_hook", raises: [].}
proc installFopenDispatcher(dispatch: FopenDispatch)
  {.importc: "ct_linux_preload_register_fopen_hook", raises: [].}
proc installFopen64Dispatcher(dispatch: FopenDispatch)
  {.importc: "ct_linux_preload_register_fopen64_hook", raises: [].}
proc installFreadDispatcher(dispatch: FreadDispatch)
  {.importc: "ct_linux_preload_register_fread_hook", raises: [].}
proc installFcloseDispatcher(dispatch: FcloseDispatch)
  {.importc: "ct_linux_preload_register_fclose_hook", raises: [].}
proc installConnectDispatcher(dispatch: ConnectDispatch)
  {.importc: "ct_linux_preload_register_connect_hook", raises: [].}
proc installPipeDispatcher(dispatch: PipeDispatch)
  {.importc: "ct_linux_preload_register_pipe_hook", raises: [].}
proc installPipe2Dispatcher(dispatch: Pipe2Dispatch)
  {.importc: "ct_linux_preload_register_pipe2_hook", raises: [].}
proc installSocketpairDispatcher(dispatch: SocketpairDispatch)
  {.importc: "ct_linux_preload_register_socketpair_hook", raises: [].}
proc installSendfileDispatcher(dispatch: SendfileDispatch)
  {.importc: "ct_linux_preload_register_sendfile_hook", raises: [].}
proc installCopyFileRangeDispatcher(dispatch: CopyFileRangeDispatch)
  {.importc: "ct_linux_preload_register_copy_file_range_hook", raises: [].}
proc installSpliceDispatcher(dispatch: SpliceDispatch)
  {.importc: "ct_linux_preload_register_splice_hook", raises: [].}
proc installLinkDispatcher(dispatch: LinkDispatch)
  {.importc: "ct_linux_preload_register_link_hook", raises: [].}
proc installLinkatDispatcher(dispatch: LinkatDispatch)
  {.importc: "ct_linux_preload_register_linkat_hook", raises: [].}
proc installRenameDispatcher(dispatch: RenameDispatch)
  {.importc: "ct_linux_preload_register_rename_hook", raises: [].}
proc installRenameatDispatcher(dispatch: RenameatDispatch)
  {.importc: "ct_linux_preload_register_renameat_hook", raises: [].}
proc installRenameat2Dispatcher(dispatch: Renameat2Dispatch)
  {.importc: "ct_linux_preload_register_renameat2_hook", raises: [].}
proc installDlopenDispatcher(dispatch: DlopenDispatch)
  {.importc: "ct_linux_preload_register_dlopen_hook", raises: [].}
proc installDlmopenDispatcher(dispatch: DlmopenDispatch)
  {.importc: "ct_linux_preload_register_dlmopen_hook", raises: [].}
proc installDlsymDispatcher(dispatch: DlsymDispatch)
  {.importc: "ct_linux_preload_register_dlsym_hook", raises: [].}
proc installMmapDispatcher(dispatch: MmapDispatch)
  {.importc: "ct_linux_preload_register_mmap_hook", raises: [].}
proc installMprotectDispatcher(dispatch: MprotectDispatch)
  {.importc: "ct_linux_preload_register_mprotect_hook", raises: [].}
proc installMunmapDispatcher(dispatch: MunmapDispatch)
  {.importc: "ct_linux_preload_register_munmap_hook", raises: [].}
proc installMremapDispatcher(dispatch: MremapDispatch)
  {.importc: "ct_linux_preload_register_mremap_hook", raises: [].}
proc installGetenvDispatcher(dispatch: GetenvDispatch)
  {.importc: "ct_linux_preload_register_getenv_hook", raises: [].}
proc installUnameDispatcher(dispatch: UnameDispatch)
  {.importc: "ct_linux_preload_register_uname_hook", raises: [].}
proc installSysconfDispatcher(dispatch: SysconfDispatch)
  {.importc: "ct_linux_preload_register_sysconf_hook", raises: [].}
proc installClockGettimeDispatcher(dispatch: ClockGettimeDispatch)
  {.importc: "ct_linux_preload_register_clock_gettime_hook", raises: [].}
proc installGettimeofdayDispatcher(dispatch: GettimeofdayDispatch)
  {.importc: "ct_linux_preload_register_gettimeofday_hook", raises: [].}
proc installTimeDispatcher(dispatch: TimeDispatch)
  {.importc: "ct_linux_preload_register_time_hook", raises: [].}
proc installGetrandomDispatcher(dispatch: GetrandomDispatch)
  {.importc: "ct_linux_preload_register_getrandom_hook", raises: [].}
proc installGetentropyDispatcher(dispatch: GetentropyDispatch)
  {.importc: "ct_linux_preload_register_getentropy_hook", raises: [].}
proc installArc4randomDispatcher(dispatch: Arc4randomDispatch)
  {.importc: "ct_linux_preload_register_arc4random_hook", raises: [].}
proc installArc4randomBufDispatcher(dispatch: Arc4randomBufDispatch)
  {.importc: "ct_linux_preload_register_arc4random_buf_hook", raises: [].}
proc installArc4randomUniformDispatcher(dispatch: Arc4randomUniformDispatch)
  {.importc: "ct_linux_preload_register_arc4random_uniform_hook", raises: [].}
proc installForkDispatcher(dispatch: ForkDispatch)
  {.importc: "ct_linux_preload_register_fork_hook", raises: [].}
proc installExecveDispatcher(dispatch: ExecveDispatch)
  {.importc: "ct_linux_preload_register_execve_hook", raises: [].}
proc installPosixSpawnDispatcher(dispatch: PosixSpawnDispatch)
  {.importc: "ct_linux_preload_register_posix_spawn_hook", raises: [].}
proc installPosixSpawnpDispatcher(dispatch: PosixSpawnDispatch)
  {.importc: "ct_linux_preload_register_posix_spawnp_hook", raises: [].}
proc installPidfdSpawnDispatcher(dispatch: PosixSpawnDispatch)
  {.importc: "ct_linux_preload_register_pidfd_spawn_hook", raises: [].}
proc installPidfdSpawnpDispatcher(dispatch: PosixSpawnDispatch)
  {.importc: "ct_linux_preload_register_pidfd_spawnp_hook", raises: [].}
proc installWordexpDispatcher(dispatch: WordexpDispatch)
  {.importc: "ct_linux_preload_register_wordexp_hook", raises: [].}
proc installExitDispatcher(dispatch: ExitDispatch)
  {.importc: "ct_linux_preload_register_exit_hook", raises: [].}
proc installRawSyscallDispatcher(dispatch: RawSyscallDispatch)
  {.importc: "ct_linux_preload_register_raw_syscall_hook", raises: [].}

const
  anonymousRangeCap = 4096
    ## Fixed capacity of the anonymous-mmap ownership table. See the
    ## table declaration below for why it is a POD array rather than a ``seq``.

var
  openHooks: seq[OpenHookEntry] = @[]
  open64Hooks: seq[OpenHookEntry] = @[]
  openatHooks: seq[OpenatHookEntry] = @[]
  openat64Hooks: seq[OpenatHookEntry] = @[]
  closeHooks: seq[CloseHookEntry] = @[]
  readHooks: seq[ReadHookEntry] = @[]
  preadHooks: seq[PreadHookEntry] = @[]
  readvHooks: seq[ReadvHookEntry] = @[]
  preadvHooks: seq[PreadvHookEntry] = @[]
  writeHooks: seq[WriteHookEntry] = @[]
  statHooks: seq[StatHookEntry] = @[]
  lstatHooks: seq[StatHookEntry] = @[]
  opendirHooks: seq[OpendirHookEntry] = @[]
  readdirHooks: seq[ReaddirHookEntry] = @[]
  closedirHooks: seq[ClosedirHookEntry] = @[]
  fopenHooks: seq[FopenHookEntry] = @[]
  fopen64Hooks: seq[FopenHookEntry] = @[]
  freadHooks: seq[FreadHookEntry] = @[]
  fcloseHooks: seq[FcloseHookEntry] = @[]
  connectHooks: seq[ConnectHookEntry] = @[]
  pipeHooks: seq[PipeHookEntry] = @[]
  pipe2Hooks: seq[Pipe2HookEntry] = @[]
  socketpairHooks: seq[SocketpairHookEntry] = @[]
  sendfileHooks: seq[SendfileHookEntry] = @[]
  copyFileRangeHooks: seq[CopyFileRangeHookEntry] = @[]
  spliceHooks: seq[SpliceHookEntry] = @[]
  linkHooks: seq[LinkHookEntry] = @[]
  linkatHooks: seq[LinkatHookEntry] = @[]
  renameHooks: seq[RenameHookEntry] = @[]
  renameatHooks: seq[RenameatHookEntry] = @[]
  renameat2Hooks: seq[RenameatHookEntry] = @[]
  dlopenHooks: seq[DlopenHookEntry] = @[]
  dlmopenHooks: seq[DlmopenHookEntry] = @[]
  dlsymHooks: seq[DlsymHookEntry] = @[]
  mmapHooks: seq[MmapHookEntry] = @[]
  mprotectHooks: seq[MprotectHookEntry] = @[]
  munmapHooks: seq[MunmapHookEntry] = @[]
  mremapHooks: seq[MremapHookEntry] = @[]
  getenvHooks: seq[GetenvHookEntry] = @[]
  unameHooks: seq[UnameHookEntry] = @[]
  sysconfHooks: seq[SysconfHookEntry] = @[]
  clockGettimeHooks: seq[ClockGettimeHookEntry] = @[]
  gettimeofdayHooks: seq[GettimeofdayHookEntry] = @[]
  timeHooks: seq[TimeHookEntry] = @[]
  getrandomHooks: seq[GetrandomHookEntry] = @[]
  entropyHooks: seq[EntropyHookEntry] = @[]
  forkHooks: seq[ForkHookEntry] = @[]
  execveHooks: seq[ExecveHookEntry] = @[]
  posixSpawnHooks: seq[PosixSpawnHookEntry] = @[]
  posixSpawnpHooks: seq[PosixSpawnHookEntry] = @[]
  pidfdSpawnHooks: seq[PosixSpawnHookEntry] = @[]
  pidfdSpawnpHooks: seq[PosixSpawnHookEntry] = @[]
  wordexpHooks: seq[WordexpHookEntry] = @[]
  exitHooks: seq[ExitHookEntry] = @[]
  rawSyscallHook: RawSyscallHook = nil
  rawSyscallPatchAttempted = false
  rawSyscallPatchStatus = RawSyscallPatchStatus(
    installed: false,
    diagnostic: lrsInvalidArgument,
    stage: lpsNone)
  inlineSyscallPatchAttempted = false
  inlineSyscallPatchStatus = InlineSyscallPatchStatus(
    attempted: false,
    handlerInstalled: false,
    scanDiagnostic: lrsInvalidArgument,
    installDiagnostic: lrsInvalidArgument,
    firstPatchDiagnostic: lrsOk,
    firstPatchStage: lpsNone)
  anonymousRangeLock: Lock
  # The anonymous-mmap ownership table is a FIXED-CAPACITY POD array,
  # NOT a growable ``seq``. Under ``--mm:orc`` a process-global ``seq`` is
  # backed by the thread-local ``MemRegion`` of whichever thread first grew
  # it, but ``recordAnonymousPrivateMmap`` / ``removeAnonymousPrivateRange``
  # run from EVERY host thread's ``mmap``/``munmap`` hook. ORC's
  # ``reallocSharedImpl`` routes to the CALLING thread's region (the shared
  # heap lock is compiled out when ``gcDestructors`` is defined), so a
  # ``seq`` realloc from a different thread than the one that allocated the
  # buffer frees a chunk owned by another thread's region and corrupts its
  # free-list — an intermittent SIGSEGV in ``rawDealloc``/``listRemove``.
  # A fixed POD array touches NO allocator on the hot path, so the
  # ``anonymousRangeLock`` (which already serialises the table) is the only
  # synchronisation the table needs. Capacity is generous: allocator-growth
  # anonymous maps coalesce as the runtime munmaps them; a full table simply
  # drops the OLDEST tracked range (see ``recordAnonymousPrivateMmap``),
  # which at worst under-reports a JIT range to the inline-syscall scanner —
  # never a crash and never a false dependency.
  anonymousExecutableRanges: array[anonymousRangeCap, AnonymousExecutableRange]
  anonymousExecutableRangeCount: int = 0
  anonymousRangeScratch: array[anonymousRangeCap, AnonymousExecutableRange]
    ## Working space for `removeAnonymousPrivateRange` (the compacted table)
    ## and `rangeFullyTrackedLocked` (the sorted intersections). Both used to
    ## declare this 64 KiB array ON THE STACK — inside the munmap / mprotect /
    ## mremap hooks of whatever host thread made the call — so any monitored
    ## thread with a stack of 64 KiB or less died with SIGSEGV on its first
    ## munmap (`tests/linux/test_io_mon_shim_static_tls_small_stack_threads`).
    ##
    ## A process global (BSS, not TLS: TLS would put it back on every
    ## thread's stack) is safe because it is touched ONLY while
    ## `anonymousRangeLock` is held, and each user finishes with it before
    ## releasing the lock. The lock is not recursive and neither user calls
    ## the other or anything that re-acquires it, so the two can never be live
    ## at once on any thread: a nested hook on the same thread would already
    ## deadlock on the lock before it could reach the buffer.

initLock(anonymousRangeLock)

proc anonymousRangeLockFree*(): bool {.raises: [].} =
  ## In a fork child, the only thread of its process: whether no parent
  ## thread held `anonymousRangeLock` at the fork, so the range table is in
  ## a state some complete update left it in.
  if not tryAcquire(anonymousRangeLock):
    return false
  release(anonymousRangeLock)
  true

when defined(ioMonShimForkLockTest):
  proc anonymousRangeTestHoldLock*(hold: bool) {.raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): take or give back
    ## `anonymousRangeLock` on the calling thread.
    if hold: acquire(anonymousRangeLock) else: release(anonymousRangeLock)

proc registerOpenHook*(hook: OpenHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  openHooks.add(OpenHookEntry(priority: priority, callback: hook))
  openHooks.sort(proc(a, b: OpenHookEntry): int = cmp(a.priority, b.priority))

proc registerOpen64Hook*(hook: OpenHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  open64Hooks.add(OpenHookEntry(priority: priority, callback: hook))
  open64Hooks.sort(proc(a, b: OpenHookEntry): int = cmp(a.priority, b.priority))

proc registerOpenatHook*(hook: OpenatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  openatHooks.add(OpenatHookEntry(priority: priority, callback: hook))
  openatHooks.sort(proc(a, b: OpenatHookEntry): int = cmp(a.priority, b.priority))

proc registerOpenat64Hook*(hook: OpenatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  openat64Hooks.add(OpenatHookEntry(priority: priority, callback: hook))
  openat64Hooks.sort(proc(a, b: OpenatHookEntry): int = cmp(a.priority, b.priority))

proc registerCloseHook*(hook: CloseHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  closeHooks.add(CloseHookEntry(priority: priority, callback: hook))
  closeHooks.sort(proc(a, b: CloseHookEntry): int = cmp(a.priority, b.priority))

proc registerReadHook*(hook: ReadHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  readHooks.add(ReadHookEntry(priority: priority, callback: hook))
  readHooks.sort(proc(a, b: ReadHookEntry): int = cmp(a.priority, b.priority))

proc registerPreadHook*(hook: PreadHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  preadHooks.add(PreadHookEntry(priority: priority, callback: hook))
  preadHooks.sort(proc(a, b: PreadHookEntry): int = cmp(a.priority, b.priority))

proc registerReadvHook*(hook: ReadvHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  readvHooks.add(ReadvHookEntry(priority: priority, callback: hook))
  readvHooks.sort(proc(a, b: ReadvHookEntry): int = cmp(a.priority, b.priority))

proc registerPreadvHook*(hook: PreadvHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  preadvHooks.add(PreadvHookEntry(priority: priority, callback: hook))
  preadvHooks.sort(proc(a, b: PreadvHookEntry): int = cmp(a.priority, b.priority))

proc registerWriteHook*(hook: WriteHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  writeHooks.add(WriteHookEntry(priority: priority, callback: hook))
  writeHooks.sort(proc(a, b: WriteHookEntry): int = cmp(a.priority, b.priority))

proc registerStatHook*(hook: StatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  statHooks.add(StatHookEntry(priority: priority, callback: hook))
  statHooks.sort(proc(a, b: StatHookEntry): int = cmp(a.priority, b.priority))

proc registerLstatHook*(hook: StatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  lstatHooks.add(StatHookEntry(priority: priority, callback: hook))
  lstatHooks.sort(proc(a, b: StatHookEntry): int = cmp(a.priority, b.priority))

proc registerOpendirHook*(hook: OpendirHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  opendirHooks.add(OpendirHookEntry(priority: priority, callback: hook))
  opendirHooks.sort(proc(a, b: OpendirHookEntry): int = cmp(a.priority, b.priority))

proc registerReaddirHook*(hook: ReaddirHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  readdirHooks.add(ReaddirHookEntry(priority: priority, callback: hook))
  readdirHooks.sort(proc(a, b: ReaddirHookEntry): int = cmp(a.priority, b.priority))

proc registerClosedirHook*(hook: ClosedirHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  closedirHooks.add(ClosedirHookEntry(priority: priority, callback: hook))
  closedirHooks.sort(proc(a, b: ClosedirHookEntry): int = cmp(a.priority, b.priority))

proc registerFopenHook*(hook: FopenHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  fopenHooks.add(FopenHookEntry(priority: priority, callback: hook))
  fopenHooks.sort(proc(a, b: FopenHookEntry): int = cmp(a.priority, b.priority))

proc registerFopen64Hook*(hook: FopenHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  fopen64Hooks.add(FopenHookEntry(priority: priority, callback: hook))
  fopen64Hooks.sort(proc(a, b: FopenHookEntry): int = cmp(a.priority, b.priority))

proc registerFreadHook*(hook: FreadHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  freadHooks.add(FreadHookEntry(priority: priority, callback: hook))
  freadHooks.sort(proc(a, b: FreadHookEntry): int = cmp(a.priority, b.priority))

proc registerFcloseHook*(hook: FcloseHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  fcloseHooks.add(FcloseHookEntry(priority: priority, callback: hook))
  fcloseHooks.sort(proc(a, b: FcloseHookEntry): int = cmp(a.priority, b.priority))

proc registerConnectHook*(hook: ConnectHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  connectHooks.add(ConnectHookEntry(priority: priority, callback: hook))
  connectHooks.sort(proc(a, b: ConnectHookEntry): int = cmp(a.priority, b.priority))

proc registerPipeHook*(hook: PipeHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  pipeHooks.add(PipeHookEntry(priority: priority, callback: hook))
  pipeHooks.sort(proc(a, b: PipeHookEntry): int = cmp(a.priority, b.priority))

proc registerPipe2Hook*(hook: Pipe2Hook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  pipe2Hooks.add(Pipe2HookEntry(priority: priority, callback: hook))
  pipe2Hooks.sort(proc(a, b: Pipe2HookEntry): int = cmp(a.priority, b.priority))

proc registerSocketpairHook*(hook: SocketpairHook; priority = 100)
    {.raises: [].} =
  if hook == nil:
    return
  socketpairHooks.add(SocketpairHookEntry(priority: priority, callback: hook))
  socketpairHooks.sort(proc(a, b: SocketpairHookEntry): int =
    cmp(a.priority, b.priority))

proc registerSendfileHook*(hook: SendfileHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  sendfileHooks.add(SendfileHookEntry(priority: priority, callback: hook))
  sendfileHooks.sort(proc(a, b: SendfileHookEntry): int = cmp(a.priority, b.priority))

proc registerCopyFileRangeHook*(hook: CopyFileRangeHook; priority = 100)
    {.raises: [].} =
  if hook == nil:
    return
  copyFileRangeHooks.add(CopyFileRangeHookEntry(priority: priority,
    callback: hook))
  copyFileRangeHooks.sort(proc(a, b: CopyFileRangeHookEntry): int =
    cmp(a.priority, b.priority))

proc registerSpliceHook*(hook: SpliceHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  spliceHooks.add(SpliceHookEntry(priority: priority, callback: hook))
  spliceHooks.sort(proc(a, b: SpliceHookEntry): int = cmp(a.priority, b.priority))

proc registerLinkHook*(hook: LinkHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  linkHooks.add(LinkHookEntry(priority: priority, callback: hook))
  linkHooks.sort(proc(a, b: LinkHookEntry): int = cmp(a.priority, b.priority))

proc registerLinkatHook*(hook: LinkatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  linkatHooks.add(LinkatHookEntry(priority: priority, callback: hook))
  linkatHooks.sort(proc(a, b: LinkatHookEntry): int = cmp(a.priority, b.priority))

proc registerRenameHook*(hook: RenameHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  renameHooks.add(RenameHookEntry(priority: priority, callback: hook))
  renameHooks.sort(proc(a, b: RenameHookEntry): int = cmp(a.priority, b.priority))

proc registerRenameatHook*(hook: RenameatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  renameatHooks.add(RenameatHookEntry(priority: priority, callback: hook))
  renameatHooks.sort(proc(a, b: RenameatHookEntry): int = cmp(a.priority, b.priority))

proc registerRenameat2Hook*(hook: RenameatHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  renameat2Hooks.add(RenameatHookEntry(priority: priority, callback: hook))
  renameat2Hooks.sort(proc(a, b: RenameatHookEntry): int = cmp(a.priority, b.priority))

proc registerDlopenHook*(hook: DlopenHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  dlopenHooks.add(DlopenHookEntry(priority: priority, callback: hook))
  dlopenHooks.sort(proc(a, b: DlopenHookEntry): int = cmp(a.priority, b.priority))

proc registerDlmopenHook*(hook: DlmopenHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  dlmopenHooks.add(DlmopenHookEntry(priority: priority, callback: hook))
  dlmopenHooks.sort(proc(a, b: DlmopenHookEntry): int = cmp(a.priority, b.priority))

proc registerDlsymHook*(hook: DlsymHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  dlsymHooks.add(DlsymHookEntry(priority: priority, callback: hook))
  dlsymHooks.sort(proc(a, b: DlsymHookEntry): int = cmp(a.priority, b.priority))

proc registerMmapHook*(hook: MmapHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  mmapHooks.add(MmapHookEntry(priority: priority, callback: hook))
  mmapHooks.sort(proc(a, b: MmapHookEntry): int = cmp(a.priority, b.priority))

proc registerMprotectHook*(hook: MprotectHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  mprotectHooks.add(MprotectHookEntry(priority: priority, callback: hook))
  mprotectHooks.sort(proc(a, b: MprotectHookEntry): int = cmp(a.priority, b.priority))

proc registerMunmapHook*(hook: MunmapHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  munmapHooks.add(MunmapHookEntry(priority: priority, callback: hook))
  munmapHooks.sort(proc(a, b: MunmapHookEntry): int = cmp(a.priority, b.priority))

proc registerMremapHook*(hook: MremapHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  mremapHooks.add(MremapHookEntry(priority: priority, callback: hook))
  mremapHooks.sort(proc(a, b: MremapHookEntry): int = cmp(a.priority, b.priority))

proc registerGetenvHook*(hook: GetenvHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  getenvHooks.add(GetenvHookEntry(priority: priority, callback: hook))
  getenvHooks.sort(proc(a, b: GetenvHookEntry): int = cmp(a.priority, b.priority))

proc registerUnameHook*(hook: UnameHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  unameHooks.add(UnameHookEntry(priority: priority, callback: hook))
  unameHooks.sort(proc(a, b: UnameHookEntry): int = cmp(a.priority, b.priority))

proc registerSysconfHook*(hook: SysconfHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  sysconfHooks.add(SysconfHookEntry(priority: priority, callback: hook))
  sysconfHooks.sort(proc(a, b: SysconfHookEntry): int = cmp(a.priority, b.priority))

proc registerClockGettimeHook*(hook: ClockGettimeHook; priority = 100)
    {.raises: [].} =
  if hook == nil:
    return
  clockGettimeHooks.add(ClockGettimeHookEntry(priority: priority,
    callback: hook))
  clockGettimeHooks.sort(proc(a, b: ClockGettimeHookEntry): int =
    cmp(a.priority, b.priority))

proc registerGettimeofdayHook*(hook: GettimeofdayHook; priority = 100)
    {.raises: [].} =
  if hook == nil:
    return
  gettimeofdayHooks.add(GettimeofdayHookEntry(priority: priority,
    callback: hook))
  gettimeofdayHooks.sort(proc(a, b: GettimeofdayHookEntry): int =
    cmp(a.priority, b.priority))

proc registerTimeHook*(hook: TimeHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  timeHooks.add(TimeHookEntry(priority: priority, callback: hook))
  timeHooks.sort(proc(a, b: TimeHookEntry): int = cmp(a.priority, b.priority))

proc registerGetrandomHook*(hook: GetrandomHook; priority = 100)
    {.raises: [].} =
  if hook == nil:
    return
  getrandomHooks.add(GetrandomHookEntry(priority: priority, callback: hook))
  getrandomHooks.sort(proc(a, b: GetrandomHookEntry): int =
    cmp(a.priority, b.priority))

proc registerEntropyHook*(hook: EntropyHook; priority = 100) {.raises: [].} =
  ## One chain for getentropy / arc4random / arc4random_buf /
  ## arc4random_uniform; the hook reads `ctx.source` to tell them apart.
  if hook == nil:
    return
  entropyHooks.add(EntropyHookEntry(priority: priority, callback: hook))
  entropyHooks.sort(proc(a, b: EntropyHookEntry): int =
    cmp(a.priority, b.priority))

proc registerForkHook*(hook: ForkHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  forkHooks.add(ForkHookEntry(priority: priority, callback: hook))
  forkHooks.sort(proc(a, b: ForkHookEntry): int = cmp(a.priority, b.priority))

proc registerExecveHook*(hook: ExecveHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  execveHooks.add(ExecveHookEntry(priority: priority, callback: hook))
  execveHooks.sort(proc(a, b: ExecveHookEntry): int = cmp(a.priority, b.priority))

proc registerPosixSpawnHook*(hook: PosixSpawnHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  posixSpawnHooks.add(PosixSpawnHookEntry(priority: priority, callback: hook))
  posixSpawnHooks.sort(proc(a, b: PosixSpawnHookEntry): int =
    cmp(a.priority, b.priority))

proc registerPosixSpawnpHook*(hook: PosixSpawnHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  posixSpawnpHooks.add(PosixSpawnHookEntry(priority: priority, callback: hook))
  posixSpawnpHooks.sort(proc(a, b: PosixSpawnHookEntry): int =
    cmp(a.priority, b.priority))

proc registerPidfdSpawnHook*(hook: PosixSpawnHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  pidfdSpawnHooks.add(PosixSpawnHookEntry(priority: priority, callback: hook))
  pidfdSpawnHooks.sort(proc(a, b: PosixSpawnHookEntry): int =
    cmp(a.priority, b.priority))

proc registerPidfdSpawnpHook*(hook: PosixSpawnHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  pidfdSpawnpHooks.add(PosixSpawnHookEntry(priority: priority, callback: hook))
  pidfdSpawnpHooks.sort(proc(a, b: PosixSpawnHookEntry): int =
    cmp(a.priority, b.priority))

proc registerWordexpHook*(hook: WordexpHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  wordexpHooks.add(WordexpHookEntry(priority: priority, callback: hook))
  wordexpHooks.sort(proc(a, b: WordexpHookEntry): int =
    cmp(a.priority, b.priority))

proc registerExitHook*(hook: ExitHook; priority = 100) {.raises: [].} =
  if hook == nil:
    return
  exitHooks.add(ExitHookEntry(priority: priority, callback: hook))
  exitHooks.sort(proc(a, b: ExitHookEntry): int = cmp(a.priority, b.priority))

proc registerRawSyscallHook*(hook: RawSyscallHook) {.raises: [].} =
  rawSyscallHook = hook

proc rawSyscallDispatcher(number, a1, a2, a3, a4, a5, a6, result: clong;
                          inlineTrap: cint) {.cdecl, raises: [].} =
  if rawSyscallHook != nil:
    rawSyscallHook(number, a1, a2, a3, a4, a5, a6, result, inlineTrap)

proc rawSyscallEventCount*(): int {.raises: [].} =
  int(cRawSyscallEventCount())

proc rawSyscallEventOverflowed*(): bool {.raises: [].} =
  cRawSyscallEventOverflowed() != 0

type
  RawSyscallCaptureSlot* = enum
    ## The strings captured with a trapped event (CT_RAW_CAP_* in the C half).
    rcsBase,   ## directory a relative pathname was resolved against
    rcsPath,   ## the pathname argument as passed
    rcsTarget, ## symlink(at)'s target
    rcsFd0,    ## what the first descriptor named ("" = no path)
    rcsFd1,    ## what the second descriptor named ("" = no path)
    rcsNewPath, ## renameat2 destination pathname
    rcsNewBase  ## directory the destination was resolved against
  RawSyscallCaptureState* = enum
    rcsNone,   ## the classification reads nothing indirectly
    rcsCaptured,
    rcsFailed  ## needed, but could not be captured: classify as loss

proc rawCurrentPid*(): cint {.raises: [].} =
  cRawCurrentPid()

proc rawSyscallEventClaim*(index: int; pid: cint): int {.raises: [].} =
  ## 1: taken for classification; 0: another process's or already taken;
  ## -1: still being written.
  int(cRawSyscallEventClaim(clong(index), pid))

proc rawSyscallEventCaptureState*(index: int): RawSyscallCaptureState
    {.raises: [].} =
  case cRawSyscallEventCaptureState(clong(index))
  of 1: rcsCaptured
  of 2: rcsFailed
  else: rcsNone

proc rawSyscallEventCapture*(index: int; slot: RawSyscallCaptureSlot):
    tuple[ok: bool, text: string] {.raises: [].} =
  var text: cstring
  var len: clong
  if cRawSyscallEventCapture(clong(index), cint(ord(slot)), addr text,
                             addr len) == 0:
    return (false, "")
  var copy = newString(int(len))
  if len > 0:
    copyMem(addr copy[0], text, int(len))
  (true, copy)

type
  RawChildClass* = enum
    ## The class of child a raw fork / vfork / clone / clone3 made
    ## (CT_RAW_CHILD_* in the C half, "THE CLASS OF CHILD").
    rccUnknown,    ## the flags could not be read
    rccFork,       ## no CLONE_VM: a process with its own copy of memory
    rccVmProcess,  ## CLONE_VM, neither CLONE_THREAD nor CLONE_VFORK
    rccVfork,      ## CLONE_VM | CLONE_VFORK: runs in the creator's memory,
                   ## the creator suspended, until it execs or exits
    rccForeignTls  ## CLONE_THREAD (a thread of the creator), or
                   ## CLONE_VM | CLONE_VFORK | CLONE_SETTLS (a vfork child on
                   ## a thread pointer the program set up itself)

proc toRawChildClass(value: cint): RawChildClass {.raises: [].} =
  if value >= cint(ord(low(RawChildClass))) and
      value <= cint(ord(high(RawChildClass))):
    RawChildClass(value)
  else:
    rccUnknown

proc rawSyscallEventChildClass*(index: int): RawChildClass {.raises: [].} =
  ## The class of child trapped event `index` made, captured when it trapped
  ## (never read from program memory now); `rccUnknown` for any other event.
  toRawChildClass(cRawSyscallEventChildClass(clong(index)))

proc rawSyscallChildClass*(nr, a1, a2: clong): RawChildClass {.raises: [].} =
  ## For a call made through syscall(2), classified in its creator right
  ## after the call: the class captured before it when this route captured
  ## one, else read now (`ct_linux_raw_syscall_child_class`).
  toRawChildClass(cRawSyscallChildClass(nr, a1, a2))

proc rawSyscallEventOpenHow*(index: int):
    tuple[ok: bool, flags, mode: uint64] {.raises: [].} =
  var flags, mode: culonglong
  if cRawSyscallEventOpenHow(clong(index), addr flags, addr mode) == 0:
    return (false, 0'u64, 0'u64)
  (true, uint64(flags), uint64(mode))

proc registerInlineRawSyscallDrain*(observer: proc() {.cdecl, raises: [].})
    {.raises: [].} =
  ## The classification `ct_linux_drain_inline_events_before_image_end` runs
  ## before an exit or exec that bypasses the destructor and the exec hooks.
  cRegisterInlineDrain(observer)

proc armInlineLossReport*(fragmentDir: string; frame: openArray[byte];
                          pidOffset, tidOffset: int): bool {.raises: [].} =
  ## Hand the runtime the pre-encoded event-loss frame it writes, with raw
  ## syscalls, when trapped events cannot be classified before the image
  ## ends (`ct_report_unclassified_inline_events`). `fragmentDir` must be
  ## absolute; the offsets locate the frame's pid and thread id (-1: none).
  if frame.len == 0:
    return false
  cArmInlineLossReport(cstring(fragmentDir), unsafeAddr frame[0],
    clong(frame.len), clong(pidOffset), clong(tidOffset)) == 1

proc armForkSkipLossReport*(frame: openArray[byte];
                            pidOffset, tidOffset: int;
                            subscriber = false): bool {.raises: [].} =
  ## Hand the runtime the pre-encoded event-loss frame a fork child writes,
  ## with raw syscalls, when it skips a hook that would have produced
  ## evidence (`ct_linux_report_fork_child_skipped_evidence`). Call after
  ## `armInlineLossReport`, whose fragment directory it shares.
  if frame.len == 0:
    return false
  if subscriber:
    cArmSubscriberForkSkipLossReport(unsafeAddr frame[0], clong(frame.len),
      clong(pidOffset), clong(tidOffset)) == 1
  else:
    cArmForkSkipLossReport(unsafeAddr frame[0], clong(frame.len),
      clong(pidOffset), clong(tidOffset)) == 1

proc armVmProcessLossReport*(frame: openArray[byte];
                              pidOffset, tidOffset: int): bool
    {.raises: [].} =
  ## Hand the runtime the pre-encoded event-loss frame the creator of a
  ## CLONE_VM process writes, with raw syscalls (see "A CLONE_VM PROCESS IS
  ## EVENT-LOSS"). Call after `armInlineLossReport`, whose fragment directory
  ## it shares.
  if frame.len == 0:
    return false
  cArmVmProcessLossReport(unsafeAddr frame[0], clong(frame.len),
    clong(pidOffset), clong(tidOffset)) == 1

proc armVmProcessLedgerLossReport*(nsUnknown: bool; frame: openArray[byte];
                                   pidOffset, tidOffset: int): bool
    {.raises: [].} =
  ## Hand the runtime one of the two pre-encoded event-loss frames the
  ## creator of a CLONE_VM process writes, with raw syscalls, when its write
  ## of that process's tree-ledger entry fails
  ## (`ct_linux_report_vm_process_ledger_write_failed`): `nsUnknown` false
  ## for an entry that could not be written, true for a written entry whose
  ## pid namespace the creator could not read. Call after
  ## `armInlineLossReport`, whose fragment directory it shares.
  if frame.len == 0:
    return false
  cArmVmProcessLedgerLossReport(cint(nsUnknown), unsafeAddr frame[0],
    clong(frame.len), clong(pidOffset), clong(tidOffset)) == 1

proc reportVmProcessLedgerWriteFailed*(nsUnknown: bool) {.raises: [].} =
  ## Report, once per process and cause, that this CLONE_VM creator's write
  ## of its child's tree-ledger entry failed: the entry itself, or (with
  ## `nsUnknown`) the pid namespace it is relative to (see
  ## `armVmProcessLedgerLossReport`). Raw syscalls only; touches no
  ## thread-local state, errno included.
  cReportVmProcessLedgerWriteFailed(cint(nsUnknown))

proc armUninjectableExecLossReport*(frame: openArray[byte];
                                    pidOffset, tidOffset: int): bool
    {.raises: [].} =
  ## Hand the runtime the pre-encoded event-loss frame it writes, with raw
  ## syscalls, for an entry into an image the shim cannot enter that it
  ## cannot record by name (`ct_linux_report_uninjectable_exec_frame`). Call
  ## after `armInlineLossReport`, whose fragment directory it shares.
  if frame.len == 0:
    return false
  cArmUninjectableExecLossReport(unsafeAddr frame[0], clong(frame.len),
    clong(pidOffset), clong(tidOffset)) == 1

proc registerUninjectableExecRecorder*(
    observer: proc(entry, detail: cstring): cint {.cdecl, raises: [].})
    {.raises: [].} =
  ## What a raw execve/execveat into an image the shim cannot enter calls
  ## to record the loss by name (see `ct_report_uninjectable_exec`). It runs
  ## inside a hook bracket and returns 0 when it could not record.
  # A pointer: the C side takes `const char *` parameters, Nim passes
  # `char *`, and the function is the same.
  cRegisterUninjectableExec(cast[pointer](observer))

const uninjectableDetailCap = 4096 + 512
  ## A full path, a `#!` script's path and the reason.

proc execHookImageUninjectable*(path: cstring): string {.raises: [].} =
  ## For the execve hook: "" when the shim can enter the image the exec on
  ## `path` will run, else "<reason> image=<image>[ script=<file>]". Resolves
  ## the target the kernel will run (fexecve/execveat descriptor, execvp PATH
  ## search); see `ct_linux_exec_hook_image_uninjectable`.
  if path == nil:
    return ""
  var buf = newString(uninjectableDetailCap)
  if cExecHookImageUninjectable(path, cstring(buf), csize_t(buf.len)) == 0:
    return ""
  $cstring(buf)

proc reportExecHookEntryUnrecorded*(path: cstring) {.raises: [].} =
  ## For the execve hook where it cannot record (a fork child skipping
  ## bookkeeping): an uninjectable target is reported through the unnamed
  ## pre-encoded frame. Allocation-free.
  cReportExecHookEntryUnrecorded(path)

proc spawnImageUninjectable*(file: cstring; usePath: bool;
                             childPid: int = 0): string {.raises: [].} =
  ## For the posix_spawn/posix_spawnp hooks: "" or the detail, as
  ## `execHookImageUninjectable`; `usePath` searches the caller's PATH. With
  ## `childPid` (after a successful spawn) a relative name is resolved in
  ## that child's working directory instead of the caller's; see
  ## `ct_linux_spawn_image_uninjectable`.
  if file == nil:
    return ""
  var buf = newString(uninjectableDetailCap)
  if cSpawnImageUninjectable(file, cint(usePath), clong(childPid),
                             cstring(buf), csize_t(buf.len)) == 0:
    return ""
  $cstring(buf)

proc spawnEntryUnrecordedPre*(file: cstring; usePath: bool): bool
    {.raises: [].} =
  ## For the posix_spawn hooks where they cannot record: whether the spawn
  ## is about to start an image the shim cannot enter. Allocation-free; pass
  ## the answer to `reportSpawnEntryUnrecorded` after the real call.
  cSpawnEntryUnrecordedPre(file, cint(usePath)) != 0

proc reportSpawnEntryUnrecorded*(file: cstring; usePath, preFlagged,
                                 succeeded, hasFileActions: bool;
                                 childPid: int) {.raises: [].} =
  ## `reportExecHookEntryUnrecorded` for the posix_spawn hooks, after the
  ## real call: reports through the unnamed frame when the spawn succeeded
  ## and started an image the shim cannot enter. Allocation-free.
  cSpawnEntryUnrecordedPost(file, cint(usePath), cint(preFlagged),
    cint(succeeded), cint(hasFileActions), clong(childPid))

proc pidfdChildPid*(pidfd: cint): int {.raises: [].} =
  ## The pid the pidfd `pidfd_spawn{,p}` returned names, or 0 when it cannot
  ## be read. Raw system calls only; errno is preserved.
  int(cPidfdChildPid(pidfd))

var
  ctUnseenForkMarker* {.exportc: "ct_unseen_fork_marker".}: ptr cint = nil
    ## The MADV_WIPEONFORK page's word (C note "A FORK-LIKE CHILD THE SHIM
    ## DID NOT SEE CREATED RESETS ITSELF"); nil before init and in the
    ## fallback mode.
  ctUnseenForkFallback* {.exportc: "ct_unseen_fork_fallback".}: cint = 0
    ## 1: this process uses the raw-getpid fallback.
  ctUnseenForkChild* {.exportc: "ct_unseen_fork_child".}: cint = 0
    ## 1: this is a fork-like child the shim did not see created; it skips
    ## bookkeeping until exec, on every thread.

proc cUnseenForkArm(forceFallback: cint)
  {.importc: "ct_linux_unseen_fork_arm", nodecl, raises: [].}
proc cUnseenForkSlow(): cint
  {.importc: "ct_linux_unseen_fork_slow", cdecl, raises: [].}
  # Declared by Nim (no `nodecl`): `unseenForkCheck` is inlined into the
  # shim's own C file, which does not see the runtime's C.
proc cUnseenForkNoteReset()
  {.importc: "ct_linux_unseen_fork_note_reset", nodecl, raises: [].}
proc cArmUnseenForkLossReport(frame: pointer; frameLen: clong;
                              pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_unseen_fork_loss_report", nodecl,
    raises: [].}

proc armUnseenForkMarker*(forceFallback = false) {.raises: [].} =
  ## Map the marker page, or choose the fallback for the whole process. Once,
  ## at init, before the shim's state exists for a child to inherit.
  cUnseenForkArm(cint(forceFallback))

proc noteForkChildReset*() {.raises: [].} =
  ## A reset path reached this fork child: its marker is 1 again (or, in the
  ## fallback, its state belongs to this pid).
  cUnseenForkNoteReset()

proc armUnseenForkLossReport*(frame: openArray[byte];
                              pidOffset, tidOffset: int): bool {.raises: [].} =
  ## The pre-encoded loss frame an unseen fork-like child writes.
  if frame.len == 0:
    return false
  cArmUnseenForkLossReport(unsafeAddr frame[0], clong(frame.len),
    clong(pidOffset), clong(tidOffset)) == 1

proc cIoUringSetAllow(allow: cint)
  {.importc: "ct_linux_io_uring_set_allow", nodecl, raises: [].}
proc cIoUringTakeFlags(): cuint
  {.importc: "ct_linux_io_uring_take_flags", nodecl, raises: [].}
proc cIoUringCheckMapping(fd, flags: clong)
  {.importc: "ct_linux_io_uring_check_mapping", nodecl, raises: [].}
proc ioUringSetAllow*(allow: bool) {.raises: [].} =
  ## The host's io_uring policy (C note "IO_URING RINGS ARE REFUSED, OR A
  ## LOSS"): true lets io_uring_setup reach the kernel.
  cIoUringSetAllow(cint(allow))
proc ioUringTakeFlags*(): uint32 {.raises: [].} =
  ## What the runtime decided since the last call: a refused setup (bit 1),
  ## submissions that are not recorded (bit 2).
  uint32(cIoUringTakeFlags())
proc cArmIoUringLossReport(frame: pointer; frameLen: clong;
                           pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_io_uring_loss_report", nodecl,
    raises: [].}
proc armIoUringLossReport*(frame: openArray[byte];
                           pidOffset, tidOffset: int): bool {.raises: [].} =
  ## The pre-encoded loss frame written where io_uring submissions are lost.
  if frame.len == 0:
    return false
  cArmIoUringLossReport(unsafeAddr frame[0], clong(frame.len),
    clong(pidOffset), clong(tidOffset)) == 1
proc ioUringCheckMapping*(fd, flags: int) {.raises: [].} =
  ## A shared mapping of an io_uring ring is flagged as a loss (errno is
  ## kept).
  cIoUringCheckMapping(clong(fd), clong(flags))

proc cTakeCopyUnchecked(): cint
  {.importc: "ct_linux_take_copy_unchecked", nodecl, raises: [].}
proc takeCopyUnchecked*(): bool {.raises: [].} =
  ## A program pointer could not be copied through the kernel since the last
  ## report (C note "A PROGRAM POINTER IS COPIED THROUGH THE KERNEL").
  cTakeCopyUnchecked() != 0

proc cArmCopyUncheckedLossReport(frame: pointer; frameLen: clong;
                                  pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_copy_unchecked_loss_report", nodecl,
    raises: [].}

proc armCopyUncheckedLossReport*(frame: openArray[byte];
                                 pidOffset, tidOffset: int): bool
    {.raises: [].} =
  ## The pre-encoded loss frame a process writes when a program pointer
  ## could not be copied (C note "A PROGRAM POINTER IS COPIED THROUGH THE
  ## KERNEL").
  if frame.len == 0:
    return false
  cArmCopyUncheckedLossReport(unsafeAddr frame[0], clong(frame.len),
    clong(pidOffset), clong(tidOffset)) == 1

proc cRecordLockAcquireBounded(lock: pointer): cint
  {.importc: "ct_linux_record_lock_acquire_bounded", nodecl, raises: [].}
proc cRecordLockRelease(lock: pointer)
  {.importc: "ct_linux_record_lock_release", nodecl, raises: [].}
proc cRecordLockForkPrepare(lock: pointer)
  {.importc: "ct_linux_record_lock_fork_prepare", nodecl, raises: [].}
proc cRecordLockForkRelease(lock: pointer): cint
  {.importc: "ct_linux_record_lock_fork_release", nodecl, raises: [].}
proc cArmRecordLockLossReport(frame: pointer; frameLen: clong;
                              pidOffset, tidOffset: clong): cint
  {.importc: "ct_linux_preload_arm_record_lock_loss_report", nodecl,
    raises: [].}
proc cReportRecordLockLoss()
  {.importc: "ct_linux_report_record_lock_loss", nodecl, raises: [].}

proc recordLockAcquireBounded*(lock: pointer): bool {.raises: [].} =
  ## Take the record lock (`lock` is its pthread mutex) for a publication,
  ## noting the hold, or answer false: at once when this thread already
  ## holds it or waits for it (a signal handler interrupted that), after one
  ## second on one fork's hold or 30 seconds on one publication's, at once
  ## on a hold an earlier wait gave up on, or in a fork child made while it
  ## waited (C note "THE RECORD LOCK IS NEVER WAITED ON WITHOUT BOUND FROM A
  ## HOOK"). True must be paired with `recordLockRelease`.
  cRecordLockAcquireBounded(lock) == 1

proc recordLockRelease*(lock: pointer) {.raises: [].} =
  ## Give back a hold `recordLockAcquireBounded` took.
  cRecordLockRelease(lock)

proc recordLockForkPrepare*(lock: pointer) {.raises: [].} =
  ## The atfork prepare handler's part: take the record lock, unless this
  ## thread is busy with it (a signal handler forked while the thread held
  ## or awaited it) or the wait gives up as a publication's would: then take
  ## nothing, and the fork is INTERRUPTED.
  cRecordLockForkPrepare(lock)

proc recordLockForkRelease*(lock: pointer): bool {.raises: [].} =
  ## The atfork parent and child handlers' part: give back what the matching
  ## prepare took. False when that fork was INTERRUPTED: nothing was taken,
  ## and the interrupted publication on this thread still holds or awaits
  ## the lock and releases it itself.
  cRecordLockForkRelease(lock) == 1

when defined(ioMonShimForkLockTest):
  proc cRecordLockTest(lock: pointer; op, arg: cint): clong
    {.importc: "ct_linux_record_lock_test", nodecl, raises: [].}
  proc recordLockTest*(lock: pointer; op, arg: cint): clong {.raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): see
    ## `ct_linux_record_lock_test`.
    cRecordLockTest(lock, op, arg)

proc armRecordLockLossReport*(frame: openArray[byte];
                              pidOffset, tidOffset: int): bool
    {.raises: [].} =
  ## The pre-encoded loss frame a process writes when it drops a record
  ## because the record lock could not be taken.
  if frame.len == 0:
    return false
  cArmRecordLockLossReport(unsafeAddr frame[0], clong(frame.len),
    clong(pidOffset), clong(tidOffset)) == 1

proc reportRecordLockLoss*() {.raises: [].} =
  ## Report, once per process and without taking any lock, that a record was
  ## dropped because the record lock could not be taken.
  cReportRecordLockLoss()

proc cRecordLockLossIsPending(): cint
  {.importc: "ct_linux_record_lock_loss_is_pending", nodecl, raises: [].}
proc recordLockLossIsPending*(): bool {.raises: [].} =
  ## Whether a record-lock loss is still owed (`takeRecordLockLossPending`),
  ## without taking it: one load, for the publication path.
  cRecordLockLossIsPending() != 0

proc cTakeRecordLockLossPending(): cint
  {.importc: "ct_linux_take_record_lock_loss_pending", nodecl, raises: [].}
proc takeRecordLockLossPending*(): bool {.raises: [].} =
  ## A record was dropped because the record lock could not be taken, and
  ## neither the pre-encoded frame nor the dependency set's loss signal could
  ## carry the report (`reportRecordLockLoss`): it is still owed.
  cTakeRecordLockLossPending() != 0

proc unseenForkCheck*(): bool {.inline, raises: [].} =
  ## The first act of every hook (`shouldBypass`, `bypassEvidence`), before
  ## any thread-local access, lock or allocation. True: pass the call through
  ## and touch nothing. One load on the fast path.
  let m = atomicLoadN(addr ctUnseenForkMarker, ATOMIC_ACQUIRE)
  if m != nil:
    if likely(atomicLoadN(m, ATOMIC_RELAXED) == 1):
      return false
    return cUnseenForkSlow() != 0
  if atomicLoadN(addr ctUnseenForkFallback, ATOMIC_RELAXED) != 0:
    return cUnseenForkSlow() != 0
  false

proc reportForkChildSkippedEvidence*() {.raises: [].} =
  ## Report, once per process, that this fork child skipped a hook that
  ## would have produced evidence (see `armForkSkipLossReport`).
  cReportForkChildSkippedEvidence()

proc reportInlineEventsIfPending*() {.raises: [].} =
  ## Report unclassified trapped events of this process as event-loss, for
  ## an image end that runs no drain (see `armInlineLossReport`).
  cReportInlineEventsIfPending()

proc cRawSyscallEventReaped(index: clong; pid: ptr clong): cint
  {.importc: "ct_linux_raw_syscall_event_reaped", raises: [].}

proc rawSyscallEventReaped*(index: int): tuple[pid: int64, signal: int]
    {.raises: [].} =
  ## The child a trapped wait4 / waitid reaped, and the signal that killed
  ## it; signal 0 when it reaped none (or none a signal killed), -1 when it
  ## may have reaped one without reading how it ended (pid 0 when even the
  ## child is unknown).
  var pid: clong
  let sig = cRawSyscallEventReaped(clong(index), addr pid)
  (int64(pid), int(sig))

type ReapedHook* = proc (pid: clong; signal: cint) {.cdecl, raises: [].}
proc registerReapedHook*(hook: ReapedHook)
  {.importc: "ct_linux_preload_register_reaped_hook", raises: [].}

proc rawSyscallEventAt*(index: int):
    tuple[ok: bool, number, a1, a2, a3, a4, a5, a6, result: clong,
          source: cint, address: uint] {.raises: [].} =
  var
    number, a1, a2, a3, a4, a5, a6, callResult: clong
    source: cint
    address: culong
  let rc = cRawSyscallEventAt(clong(index), addr number, addr a1, addr a2,
    addr a3, addr a4, addr a5, addr a6, addr callResult, addr source,
    addr address)
  if rc != 0:
    return (false, 0.clong, 0.clong, 0.clong, 0.clong, 0.clong, 0.clong,
      0.clong, 0.clong, 0.cint, 0'u)
  (true, number, a1, a2, a3, a4, a5, a6, callResult, source, uint(address))

proc c_calloc(count, size: csize_t): pointer
  {.importc: "calloc", header: "<stdlib.h>", raises: [].}
proc c_free(p: pointer) {.importc: "free", header: "<stdlib.h>", raises: [].}
  # The C heap directly (in the shim, its own mmap-backed heap, never the
  # host's allocator — see `shim/linux_private_heap.c`), for scratch that is
  # allocated and freed within one hook call.

proc rangesIntersect(aStart, aStop, bStart, bStop: uint): bool {.inline, raises: [].} =
  aStart < bStop and bStart < aStop

proc isSuccessfulMmapResult*(value: pointer): bool {.inline, raises: [].} =
  value != nil and cast[int](value) != -1

proc isAnonymousPrivateMmap*(flags, fd: cint): bool {.inline, raises: [].} =
  (flags and linuxMapAnonymous) != 0 and (flags and linuxMapPrivate) != 0 and
    fd == -1

proc protIncludesExec*(prot: cint): bool {.inline, raises: [].} =
  (prot and linuxProtExec) != 0

proc protIncludesWrite*(prot: cint): bool {.inline, raises: [].} =
  (prot and linuxProtWrite) != 0

proc recordAnonymousPrivateMmap*(result: pointer; length: csize_t) {.raises: [].} =
  if not isSuccessfulMmapResult(result) or length == 0:
    return
  let start = cast[uint](result)
  let stop = start + uint(length)
  if stop <= start:
    return
  acquire(anonymousRangeLock)
  try:
    if anonymousExecutableRangeCount < anonymousRangeCap:
      anonymousExecutableRanges[anonymousExecutableRangeCount] =
        AnonymousExecutableRange(start: start, stop: stop)
      inc anonymousExecutableRangeCount
    else:
      # Table full: drop the OLDEST tracked range (shift down by one)
      # and append the new one at the tail. Never allocates; at worst the
      # inline-syscall scanner loses visibility of a long-lived JIT range that
      # has since been superseded by ``anonymousRangeCap`` newer mappings.
      for i in 1 ..< anonymousRangeCap:
        anonymousExecutableRanges[i - 1] = anonymousExecutableRanges[i]
      anonymousExecutableRanges[anonymousRangeCap - 1] =
        AnonymousExecutableRange(start: start, stop: stop)
  finally:
    release(anonymousRangeLock)

proc removeAnonymousPrivateRange*(address: pointer; length: csize_t) {.raises: [].} =
  if address == nil or length == 0:
    return
  let removeStart = cast[uint](address)
  let removeStop = removeStart + uint(length)
  if removeStop <= removeStart:
    return
  acquire(anonymousRangeLock)
  try:
    # Compact into a fixed array (no heap allocation) and copy back. A
    # range that straddles the removed interval can split into two halves, so
    # an over-cap output is truncated (safe: only under-reports). The array is
    # the lock-guarded `anonymousRangeScratch`, not a 64 KiB stack local.
    template updated: untyped = anonymousRangeScratch
    var updatedCount = 0
    template pushRange(r: AnonymousExecutableRange) =
      if updatedCount < anonymousRangeCap:
        updated[updatedCount] = r
        inc updatedCount
    for idx in 0 ..< anonymousExecutableRangeCount:
      let tracked = anonymousExecutableRanges[idx]
      if not rangesIntersect(removeStart, removeStop, tracked.start, tracked.stop):
        pushRange tracked
        continue
      if tracked.start < removeStart:
        pushRange AnonymousExecutableRange(
          start: tracked.start,
          stop: min(removeStart, tracked.stop))
      if removeStop < tracked.stop:
        pushRange AnonymousExecutableRange(
          start: max(removeStop, tracked.start),
          stop: tracked.stop)
    for i in 0 ..< updatedCount:
      anonymousExecutableRanges[i] = updated[i]
    anonymousExecutableRangeCount = updatedCount
  finally:
    release(anonymousRangeLock)

proc rangeFullyTrackedLocked(start, stop: uint): bool {.raises: [].} =
  if stop <= start:
    return false
  # Collect intersections into a fixed array (no heap allocation) and
  # insertion-sort by start. Over-cap intersections are ignored; the coverage
  # check then conservatively returns "not fully tracked" for that range,
  # which is the safe direction. The caller holds `anonymousRangeLock`, which
  # is what makes the shared `anonymousRangeScratch` usable here (see it).
  template intersections: untyped = anonymousRangeScratch
  var intersectionCount = 0
  for idx in 0 ..< anonymousExecutableRangeCount:
    let tracked = anonymousExecutableRanges[idx]
    if rangesIntersect(start, stop, tracked.start, tracked.stop):
      if intersectionCount >= anonymousRangeCap:
        break
      let clipped = AnonymousExecutableRange(
        start: max(start, tracked.start),
        stop: min(stop, tracked.stop))
      # Insertion sort by ``start`` so the coverage sweep below is monotone.
      var j = intersectionCount
      while j > 0 and intersections[j - 1].start > clipped.start:
        intersections[j] = intersections[j - 1]
        dec j
      intersections[j] = clipped
      inc intersectionCount
  if intersectionCount == 0:
    return false
  var cursor = start
  for i in 0 ..< intersectionCount:
    let item = intersections[i]
    if item.start > cursor:
      return false
    if item.stop > cursor:
      cursor = item.stop
    if cursor >= stop:
      return true
  false

proc anonymousPrivateRangeFullyTracked*(address: pointer; length: csize_t): bool
    {.raises: [].} =
  if address == nil or length == 0:
    return false
  let start = cast[uint](address)
  let stop = start + uint(length)
  if stop <= start:
    return false
  acquire(anonymousRangeLock)
  try:
    result = rangeFullyTrackedLocked(start, stop)
  finally:
    release(anonymousRangeLock)

proc anonymousPrivateRangeIntersects*(address: pointer; length: csize_t): bool
    {.raises: [].} =
  if address == nil or length == 0:
    return false
  let start = cast[uint](address)
  let stop = start + uint(length)
  if stop <= start:
    return false
  acquire(anonymousRangeLock)
  try:
    for idx in 0 ..< anonymousExecutableRangeCount:
      let tracked = anonymousExecutableRanges[idx]
      if rangesIntersect(start, stop, tracked.start, tracked.stop):
        return true
  finally:
    release(anonymousRangeLock)

proc remapAnonymousPrivateRange*(oldAddress: pointer; oldSize: csize_t;
                                 newAddress: pointer; newSize: csize_t): bool
    {.raises: [].} =
  ## Returns true only when ownership was moved precisely for a fully tracked
  ## old interval. Partial ownership is dropped instead of widened.
  if oldAddress == nil or oldSize == 0:
    return false
  let oldStart = cast[uint](oldAddress)
  let oldStop = oldStart + uint(oldSize)
  if oldStop <= oldStart:
    return false
  acquire(anonymousRangeLock)
  try:
    result = rangeFullyTrackedLocked(oldStart, oldStop)
  finally:
    release(anonymousRangeLock)
  removeAnonymousPrivateRange(oldAddress, oldSize)
  if result:
    recordAnonymousPrivateMmap(newAddress, newSize)

proc mappingLooksOwnedAnonymousExecutable(mapping: LinuxExecutableMapping): bool
    {.raises: [].} =
  mapping.readable and mapping.executable and mapping.privateMapping and
    mapping.path.len == 0 and mapping.stop > mapping.start

proc trackedAnonymousRangeIntersects(start, stop: uint): bool
    {.raises: [].} =
  ## Allocation-free replacement for the old
  ## ``trackedAnonymousIntersections(...).len > 0`` probe: the only caller
  ## needs to know whether ANY tracked range overlaps ``[start, stop)``.
  if stop <= start:
    return false
  acquire(anonymousRangeLock)
  try:
    for idx in 0 ..< anonymousExecutableRangeCount:
      let tracked = anonymousExecutableRanges[idx]
      if rangesIntersect(start, stop, tracked.start, tracked.stop):
        return true
  finally:
    release(anonymousRangeLock)

proc trackedAnonymousExecutableRangeExists*(start: pointer; length: csize_t): bool
    {.raises: [].} =
  if start == nil or length == 0:
    return false
  let rangeStart = cast[uint](start)
  let rangeStop = rangeStart + uint(length)
  trackedAnonymousRangeIntersects(rangeStart, rangeStop)

proc liveAnonymousExecutableMappingIntersects*(start: pointer; length: csize_t):
    bool {.raises: [].} =
  if start == nil or length == 0:
    return false
  let rangeStart = cast[uint](start)
  let rangeStop = rangeStart + uint(length)
  if rangeStop <= rangeStart:
    return false
  let mappings =
    try:
      enumerateLinuxExecutableMappings()
    except CatchableError:
      return false
  if mappings.diagnostic != lrsOk:
    return false
  for mapping in mappings.mappings:
    if mappingLooksOwnedAnonymousExecutable(mapping) and
        rangesIntersect(rangeStart, rangeStop, mapping.start, mapping.stop):
      return true

proc liveAnonymousExecutableCoverage*(start: pointer; length: csize_t):
    tuple[mapsAvailable: bool; liveIntersects: bool; fullyTracked: bool]
    {.raises: [].} =
  ## Describes the live anonymous executable bytes inside a requested range.
  ## fullyTracked is true only when every live executable anonymous byte in the
  ## requested range is covered by the current mmap lifecycle ownership table.
  result = (mapsAvailable: false, liveIntersects: false, fullyTracked: false)
  if start == nil or length == 0:
    return
  let rangeStart = cast[uint](start)
  let rangeStop = rangeStart + uint(length)
  if rangeStop <= rangeStart:
    return
  let mappings =
    try:
      enumerateLinuxExecutableMappings()
    except CatchableError:
      return
  if mappings.diagnostic != lrsOk:
    return
  result.mapsAvailable = true
  result.fullyTracked = true
  acquire(anonymousRangeLock)
  try:
    for mapping in mappings.mappings:
      if not mappingLooksOwnedAnonymousExecutable(mapping):
        continue
      if not rangesIntersect(rangeStart, rangeStop, mapping.start, mapping.stop):
        continue
      result.liveIntersects = true
      let intersectStart = max(rangeStart, mapping.start)
      let intersectStop = min(rangeStop, mapping.stop)
      if not rangeFullyTrackedLocked(intersectStart, intersectStop):
        result.fullyTracked = false
  finally:
    release(anonymousRangeLock)

proc installRawSyscallWrapperPatch*(): RawSyscallPatchStatus {.raises: [].} =
  # Interposed calls can initialise the shim before this module's ordinary
  # registration tail runs. Publish the real dispatcher before joining an
  # existing process-wide owner; a null callback cannot supply child evidence.
  installRawSyscallDispatcher(rawSyscallDispatcher)
  if rawSyscallPatchAttempted:
    return rawSyscallPatchStatus
  rawSyscallPatchAttempted = true
  result.diagnostic = linuxRawSyscallSupported()
  result.stage = lpsNone
  if result.diagnostic != lrsOk:
    rawSyscallPatchStatus = result
    return
  let target = resolveDefaultSymbol("syscall")
  result.target = target
  if target == nil:
    result.diagnostic = lrsSymbolNotFound
    rawSyscallPatchStatus = result
    return
  if cRawSyscallOwnerPrepare() == 0:
    result.diagnostic = lrsPatchWriteFailed
    rawSyscallPatchStatus = result
    return
  try:
    let tx = installAbsoluteJumpPatchTransaction(
      target, cast[pointer](rawSyscallReplacement), captureRestoreBytes = false)
    result.diagnostic = tx.diagnostic
    result.stage = tx.stage
    result.osErrno = tx.osErrno
    result.installed = tx.diagnostic == lrsOk or
      (tx.diagnostic == lrsPostPatchMprotectBackFailed and tx.patchLive)
    if result.installed:
      cRawSyscallOwnerCommit(target)
    elif tx.diagnostic == lrsAlreadyPatched and cRawSyscallOwnerJoin(target) != 0:
      result.installed = true
      result.diagnostic = lrsOk
  except CatchableError:
    result.diagnostic = lrsPatchWriteFailed
    result.stage = lpsWritePatch
  rawSyscallPatchStatus = result

proc rawSyscallWrapperPatchStatus*(): RawSyscallPatchStatus {.raises: [].} =
  rawSyscallPatchStatus

{.emit: """
/* IMAGE IDENTITY (SEC-747). Which images the raw-syscall scan leaves alone is
 * decided by what the image IS, never by its name or directory, which the
 * program chooses: the C runtime the loader resolved for this process, and
 * the objects the launcher listed (`linux_mapping_policy.nim`,
 * `MappingExemption`). These helpers answer it with raw system calls and the
 * loader's own tables, never through an interposer. */

/* THE MAPPED FILE. Which file a mapping maps is what /proc/self/maps says
 * for it, its device and inode, taken from the mapping itself; the path it
 * displays is only where to look. The launcher records, for each file it
 * lists, the device and inode its own /proc/self/maps shows for a mapping of
 * that file (btrfs and an overlay without xino show other device numbers
 * there than stat does), and the file's stat identity; a mapping matches a
 * listed file only when its maps device and inode are the recorded ones and
 * the descriptor opened at its displayed path has the listed stat identity
 * (`linux_mapping_policy.nim`). A deleted or unopenable path, or any
 * mismatch, matches nothing. Raw system calls only (statx read by offset),
 * no allocation. */

struct ct_file_stat {
  unsigned int major, minor, mode;
  unsigned long long ino, size;
  long long ctime_sec;
  unsigned int ctime_nsec;
  int shared_device;   /* btrfs/bcachefs: subvolumes share one device in maps */
  int no_symlinks;     /* opened with no symlink resolved on the way */
};

/* A file system whose subvolumes all show one device in /proc/self/maps, so
 * that a device and inode there do not name one file. */
static int ct_fd_on_shared_device_fs(long fd) {
  long buf[32];
  memset(buf, 0, sizeof(buf));
  if (ct_raw_syscall6(SYS_fstatfs, fd, (long)buf, 0, 0, 0, 0) != 0) return 1;
  unsigned long magic = (unsigned long)buf[0] & 0xffffffffUL;
  return magic == 0x9123683EUL /* btrfs */ ||
         magic == 0xca451a4eUL /* bcachefs */;
}

static int ct_fd_statx(long fd, struct ct_file_stat *st) {
#ifdef SYS_statx
  unsigned char buf[256];
  memset(buf, 0, sizeof(buf));
  if (ct_raw_syscall6(SYS_statx, fd, (long)"", 0x1000 /* AT_EMPTY_PATH */,
                      0x1 | 0x100 | 0x200 | 0x80 /* TYPE INO SIZE CTIME */,
                      (long)buf, 0) != 0)
    return 0;
  unsigned short mode;
  memcpy(&mode, buf + 28, sizeof(mode));
  st->mode = mode;
  memcpy(&st->ino, buf + 32, sizeof(st->ino));
  memcpy(&st->size, buf + 40, sizeof(st->size));
  memcpy(&st->ctime_sec, buf + 96, sizeof(st->ctime_sec));
  memcpy(&st->ctime_nsec, buf + 104, sizeof(st->ctime_nsec));
  memcpy(&st->major, buf + 136, sizeof(st->major));
  memcpy(&st->minor, buf + 140, sizeof(st->minor));
  return 1;
#else
  (void)fd; (void)st;
  return 0;
#endif
}

/* Open the file a mapping displays and keep it only when its inode is the
 * mapping's (the caller then compares its stat identity, above). The
 * descriptor, with `st` filled, or -1. */
static long ct_open_mapped_file(const char *path, unsigned int maps_major,
                                unsigned int maps_minor,
                                unsigned long long maps_ino,
                                unsigned long start, unsigned long stop,
                                unsigned long offset,
                                struct ct_file_stat *st) {
  if (path == NULL || path[0] != '/' || maps_ino == 0) return -1;
  size_t n = strlen(path);
  if (n >= 10 && strcmp(path + n - 10, " (deleted)") == 0) return -1;
  /* No symlink is followed on the way: the path a mapping displays never
   * holds one, so one there was put in its place after the mapping was
   * made. A kernel without openat2 falls back to O_NOFOLLOW on the last
   * component, and the file then never matches an entry that needs the
   * stricter open (`listedMatch`). */
  struct { unsigned long long flags, mode, resolve; } how = {
      O_RDONLY | O_CLOEXEC, 0, 0x04 /* NO_SYMLINKS */ | 0x02 /* NO_MAGICLINKS */};
  long fd = ct_raw_syscall6(SYS_openat2, AT_FDCWD, (long)path, (long)&how,
                            (long)sizeof(how), 0, 0);
  st->no_symlinks = fd >= 0;
  if (fd == -ENOSYS || fd == -E2BIG || fd == -EPERM)
    fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)path,
                         O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0, 0, 0);
  if (fd < 0) return -1;
  (void)maps_major; (void)maps_minor; (void)start; (void)stop; (void)offset;
  int ok = ct_fd_statx(fd, st) && (st->mode & 0170000) == 0100000 &&
           st->ino == maps_ino;
  if (ok) st->shared_device = ct_fd_on_shared_device_fs(fd);
  if (!ok) {
    ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
    return -1;
  }
  return fd;
}

/* The stat identity of the file opened at a mapping's displayed path, when
 * its inode is the mapping's (above); 1 on success. */
int ct_linux_mapped_file_identity(char *path, unsigned int maps_major,
                                  unsigned int maps_minor,
                                  unsigned long long maps_ino,
                                  unsigned long start, unsigned long stop,
                                  unsigned long offset, unsigned int *major,
                                  unsigned int *minor, unsigned long long *size,
                                  long long *ctime_sec,
                                  unsigned int *ctime_nsec,
                                  int *shared_device, int *no_symlinks) {
  struct ct_file_stat st;
  long fd = ct_open_mapped_file(path, maps_major, maps_minor, maps_ino, start,
                                stop, offset, &st);
  if (fd < 0) return 0;
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  *major = st.major;
  *minor = st.minor;
  *size = st.size;
  *ctime_sec = st.ctime_sec;
  *ctime_nsec = st.ctime_nsec;
  *shared_device = st.shared_device;
  *no_symlinks = st.no_symlinks;
  return 1;
}

/* THE C RUNTIME, FROM THE LIST. Before the first scan, for each plain entry
 * of the launcher's list, the shim asks the loader for the object already
 * loaded from that file (dlopen with RTLD_NOLOAD: nothing is loaded, and the
 * loader matches the request by name and then by the file's identity, so a
 * listed path spelled differently from the loader's, through a symlink or
 * the ld.so.cache path, still finds the object) and, on that handle, for
 * `getpid`, `getppid` and `sched_yield`, through the next dlopen, dlsym and
 * dlclose after the shim (`ct_resolve`), not its interposers: no scan. Once,
 * in the constructor, before the first scan, while the process is still
 * single-threaded, under the shim's initialization lock only: the order is
 * that lock, then the loader's, and no path takes the loader's lock and then
 * the initialization lock (moving this out of the constructor must recheck
 * that). Their answers are only candidates: since glibc 2.34 dlopen and
 * dlsym live in libc and a preload can interpose them, and the program can
 * overwrite the stored answers. Each is re-validated at the scan against the
 * listed file itself (`noteCRuntimeImages`), so a forged answer can only be
 * refused, never accepted. When the C runtime is not initialised yet, that
 * dlopen is not made ("NO LOADER CALL THAT NAMES A FILE BEFORE THE C RUNTIME
 * IS INITIALISED"): the candidates are then read from the listed file's own
 * .dynsym where it is mapped (`locateListedCRuntimeFromFiles`), before any
 * code of the program ran that could have mapped it a second time. Unlike the
 * relocation fallback, this path weighs
 * only LISTED images against each other: an accepted answer lies in one
 * mapping that is the listed file by identity and equals that file's own
 * .dynsym definition, so an unlisted image (a preload, even one that
 * interposes dlsym and answers with its own definition) cannot pass for it.
 * A second listed file that holds, or another listed image whose own
 * .dynsym defines every anchor name although its entry did not hold (its
 * answers forged or overwritten), leaves the C runtime unidentified. Nothing
 * here reads the loader's link map. */
typedef int (*ct_dlclose_real_fn)(void *);
typedef char *(*ct_dlerror_real_fn)(void);

int ct_linux_listed_c_runtime_candidates(char *path, unsigned long *out) {
  static const char *const names[3] = {"getpid", "getppid", "sched_yield"};
  ct_dlopen_real_fn open_fn = (ct_dlopen_real_fn)ct_resolve("dlopen");
  ct_dlsym_real_fn sym_fn = (ct_dlsym_real_fn)ct_resolve("dlsym");
  ct_dlclose_real_fn close_fn = (ct_dlclose_real_fn)ct_resolve("dlclose");
  if (open_fn == NULL || sym_fn == NULL || close_fn == NULL || path == NULL ||
      path[0] != '/')
    return 0;
  /* A failed lookup leaves its message for the next dlerror(); clear it, so
   * the program never reads one the shim caused. */
  ct_dlerror_real_fn error_fn = (ct_dlerror_real_fn)ct_resolve("dlerror");
  void *handle = open_fn(path, RTLD_LAZY | RTLD_NOLOAD);
  int found = 0;
  if (handle != NULL) {
    for (int i = 0; i < 3; ++i) {
      out[i] = (unsigned long)sym_fn(handle, names[i]);
      if (out[i] != 0) ++found;
    }
    close_fn(handle);
  }
  if (error_fn != NULL) (void)error_fn();
  return found;
}

/* THE C RUNTIME, FROM RELOCATION (the fallback, when the list locates no C
 * runtime). The loader is the object at the kernel's
 * AT_BASE. libc is located by the addresses the loader bound, while
 * relocating this image, into its own GOT for `getpid`, `getppid` and
 * `sched_yield`, libc functions this image does not define: the shim is
 * linked -z now -z relro, so those bindings were made before any constructor
 * ran and are read-only since. The program can still make them point
 * elsewhere (its executable, or a library of its own, that defines one, a
 * non-PIE executable's canonical PLT entry, or a libc.so.6 of its own), so
 * the addresses only LOCATE the candidate: an anchor in the main executable
 * is passed over, every other must lie in one image whose file defines the
 * symbol at exactly that address, that image is the C runtime only when the
 * launcher listed its file and no other listed image defines all three
 * names (else none is: SEC-818, `noteCRuntimeImages`), and the loader counts
 * as covered only when the launcher listed its file
 * (`linux_mapping_policy.nim`). Nothing here reads the loader's link map,
 * which is program-writable memory. */
void *ct_linux_c_runtime_anchor(int which) {
  switch (which) {
  case 0: return (void *)&getpid;
  case 1: return (void *)&getppid;
  case 2: return (void *)&sched_yield;
  default: return NULL;
  }
}

/* The file system type of an open descriptor (fstatfs), or 0. */
static unsigned long ct_fd_fs_magic(long fd) {
  long buf[32];
  memset(buf, 0, sizeof(buf));
  if (ct_raw_syscall6(SYS_fstatfs, fd, (long)buf, 0, 0, 0, 0) != 0) return 0;
  return (unsigned long)buf[0] & 0xffffffffUL;
}

#define CT_PROC_SUPER_MAGIC 0x9fa0UL
#define CT_NSFS_MAGIC 0x6e736673UL
#define CT_OVERLAYFS_MAGIC 0x794c7630UL

/* An unsigned number in base 16 or 10 at `s`, digits only (no sign, no
 * prefix, no whitespace), saturating at ULLONG_MAX as strtoull does; `*end`
 * is the first character after the digits.
 * Hand-written rather than strtoul: a C23 compiler with glibc's headers
 * binds strto* to __isoc23_* names that glibc exports only from 2.38, and
 * the shim must load on older glibc (test_io_mon_shim_glibc_floor). */
static unsigned long long ct_parse_unsigned(const char *s, char **end,
                                            int base) {
  unsigned long long v = 0;
  for (;; ++s) {
    unsigned d;
    if (*s >= '0' && *s <= '9') d = (unsigned)(*s - '0');
    else if (base == 16 && *s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a' + 10);
    else if (base == 16 && *s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A' + 10);
    else break;
    if (v > (ULLONG_MAX - d) / (unsigned)base) v = ULLONG_MAX;
    else v = v * (unsigned)base + d;
  }
  *end = (char *)s;
  return v;
}

/* A raw anonymous private mapping of `size` bytes, or NULL: the scratch
 * the /proc readers below use instead of the stack, which a hook shares
 * with the calling thread and which may be as small as PTHREAD_STACK_MIN
 * (test_io_mon_shim_static_tls_small_stack_threads). */
static char *ct_proc_scratch_map(unsigned long size) {
#ifdef SYS_mmap2
  long m = ct_raw_syscall6(SYS_mmap2, 0, (long)size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#else
  long m = ct_raw_syscall6(SYS_mmap, 0, (long)size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
  return (m < 0 && m > -4096) ? NULL : (char *)m;
}

static void ct_proc_scratch_unmap(char *p, unsigned long size) {
  if (p != NULL) ct_raw_syscall6(SYS_munmap, (long)p, (long)size, 0, 0, 0, 0);
}

/* The device, inode and displayed path (`path`, when not NULL, `pathcap`
 * bytes) /proc/self/maps names for the mapping that contains `address`,
 * whatever its permissions (the first segment of an image, where AT_PHDR and
 * AT_BASE point, is read-only). Read only from a descriptor on procfs.
 * Raw reads into a raw scratch mapping, never the stack; 1 when the mapping
 * is file-backed. */
int ct_linux_maps_identity_path_at(unsigned long address, unsigned int *major,
                                   unsigned int *minor,
                                   unsigned long long *ino, char *path,
                                   size_t pathcap) {
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/maps",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  if (ct_fd_fs_magic(fd) != CT_PROC_SUPER_MAGIC) {
    ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
    return 0;
  }
  if (path != NULL && pathcap > 0) path[0] = '\0';
  enum { bufcap = 8192 };
  char *buf = ct_proc_scratch_map(bufcap);
  if (buf == NULL) {
    ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
    return 0;
  }
  size_t have = 0;
  int found = 0, done = 0, skipping = 0;
  while (!done) {
    long got = ct_raw_syscall6(SYS_read, fd, (long)(buf + have),
                               (long)(bufcap - 1 - have), 0, 0, 0);
    if (got > 0) have += (size_t)got;
    buf[have] = '\0';
    char *line = buf;
    char *nl;
    if (skipping) {
      /* The rest of an over-long line: up to and past its newline. */
      nl = memchr(buf, '\n', have);
      if (nl == NULL) {
        have = 0;
        if (got <= 0) break;
        continue;
      }
      line = nl + 1;
      skipping = 0;
    }
    while (!done && (nl = memchr(line, '\n', (size_t)(buf + have - line)))) {
      *nl = '\0';
      char *e = NULL;
      unsigned long lo = (unsigned long)ct_parse_unsigned(line, &e, 16);
      if (e != line && *e == '-') {
        char *from = e + 1;
        unsigned long hi = (unsigned long)ct_parse_unsigned(from, &e, 16);
        if (e == from) hi = 0;
        if (address >= lo && address < hi) {
          /* perms offset dev inode */
          char *f = e;
          for (int k = 0; k < 2 && f != NULL; ++k) {
            while (*f == ' ') ++f;
            while (*f && *f != ' ') ++f;
          }
          while (*f == ' ') ++f;
          unsigned long mj = (unsigned long)ct_parse_unsigned(f, &e, 16);
          if (e != f && *e == ':') {
            unsigned long mn = (unsigned long)ct_parse_unsigned(e + 1, &e, 16);
            while (*e == ' ') ++e;
            unsigned long long in = ct_parse_unsigned(e, &e, 10);
            *major = (unsigned int)mj;
            *minor = (unsigned int)mn;
            *ino = in;
            found = in != 0;
            if (path != NULL && pathcap > 0) {
              while (*e == ' ') ++e;
              size_t n = strlen(e);
              if (n < pathcap) memcpy(path, e, n + 1);
            }
          }
          done = 1;
          break;
        }
      }
      line = nl + 1;
    }
    size_t rest = (size_t)(buf + have - line);
    memmove(buf, line, rest);
    have = rest;
    if (have >= bufcap - 1) {
      /* An over-long line: dropped, and the rest of it skipped. */
      have = 0;
      skipping = 1;
    }
    if (got <= 0) break;
  }
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  ct_proc_scratch_unmap(buf, bufcap);
  return found;
}

/* The inode of this process's namespace `kind` (/proc/self/ns/<kind>), read
 * from a descriptor on the namespace file system, or 0. */
unsigned long long ct_linux_namespace_inode(char *kind) {
  char link[64];
  int n = snprintf(link, sizeof link, "/proc/self/ns/%s", kind);
  if (n <= 0 || n >= (int)sizeof link) return 0;
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)link,
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  struct ct_file_stat st;
  unsigned long long ino = 0;
  if (ct_fd_fs_magic(fd) == CT_NSFS_MAGIC && ct_fd_statx(fd, &st)) ino = st.ino;
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  return ino;
}

/* THE PROCESS'S OWN /proc VIEW. Which file a mapping maps, and the mount
 * namespace, are read through /proc/self, which a program in a user and
 * mount namespace of its own can mount over. Before a scan trusts it:
 * /proc/self/maps and /proc/self/ns/mnt are on procfs and nsfs (not a file
 * or another file system mounted over them); /proc/self names this process
 * (not a procfs of another pid namespace); and the view holds this image's
 * own code at its run-time address and the main executable's at AT_PHDR,
 * each with the device and inode of the file opened at the path it
 * displays. NULL when it holds, else why not. Not covered: a twin process
 * with an identical address layout whose maps is mounted over this one's
 * (SEC-748). */
/* The file opened (no symlink followed) at a mapping's displayed `path` has
 * the inode `ino` maps shows, and its device, except on a file system that
 * shows another device in maps than stat (btrfs, bcachefs, an overlay). */
int ct_linux_file_matches_mapping(char *path, unsigned int major,
                                  unsigned int minor, unsigned long long ino) {
  if (path == NULL || ino == 0) return 0;
  size_t n = strlen(path);
  if (path[0] != '/' || (n >= 10 && strcmp(path + n - 10, " (deleted)") == 0))
    return 0;
  /* O_PATH: identity needs no read permission (an execute-only program). */
  struct { unsigned long long flags, mode, resolve; } how = {
      O_PATH | O_CLOEXEC, 0, 0x04 /* NO_SYMLINKS */ | 0x02 /* NO_MAGICLINKS */};
  long fd = ct_raw_syscall6(SYS_openat2, AT_FDCWD, (long)path, (long)&how,
                            (long)sizeof(how), 0, 0);
  if (fd == -ENOSYS || fd == -E2BIG || fd == -EPERM)
    fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)path,
                         O_PATH | O_CLOEXEC | O_NOFOLLOW, 0, 0, 0);
  if (fd < 0) return 0;
  struct ct_file_stat st;
  int ok = ct_fd_statx(fd, &st) && st.ino == ino;
  unsigned long magic = ct_fd_fs_magic(fd);
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  if (!ok) return 0;
  /* btrfs, bcachefs and an overlay show another device in maps than stat. */
  if (magic == 0x9123683EUL || magic == 0xca451a4eUL ||
      magic == CT_OVERLAYFS_MAGIC)
    return 1;
  return st.major == major && st.minor == minor;
}

static int ct_view_holds(unsigned long address) {
  unsigned int major = 0, minor = 0;
  unsigned long long ino = 0;
  enum { pathcap = 4096 };
  char *path = ct_proc_scratch_map(pathcap);
  if (path == NULL) return 0;
  int holds = ct_linux_maps_identity_path_at(address, &major, &minor, &ino,
                                             path, pathcap) &&
              ct_linux_file_matches_mapping(path, major, minor, ino);
  ct_proc_scratch_unmap(path, pathcap);
  return holds;
}

/* /proc/self/maps opened for the scan's own enumeration: the descriptor
 * only when it is on procfs, else -1 (so that what the scan reads is the
 * view the checks below were made on, not one mounted over it meanwhile). */
long ct_linux_open_proc_maps(void) {
  long fd = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/maps",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return -1;
  if (ct_fd_fs_magic(fd) != CT_PROC_SUPER_MAGIC) {
    ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
    return -1;
  }
  return fd;
}

long ct_linux_raw_read(long fd, void *buf, long n) {
  return ct_raw_syscall6(SYS_read, fd, (long)buf, n, 0, 0, 0);
}

void ct_linux_raw_close(long fd) {
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
}

unsigned long ct_linux_self_code_address(void);

char *ct_linux_proc_view_problem(void) {
  char target[32];
  long got = ct_raw_syscall6(SYS_readlinkat, AT_FDCWD, (long)"/proc/self",
                             (long)target, (long)sizeof target - 1, 0, 0);
  if (got <= 0) return "/proc/self cannot be read";
  target[got] = '\0';
  char *end = NULL;
  long named = (long)ct_parse_unsigned(target, &end, 10);
  if (end == target || *end != '\0' ||
      named != ct_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0))
    return "/proc/self does not name this process";
  long ns = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/ns/mnt",
                            O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (ns < 0) return "/proc/self/ns/mnt cannot be opened";
  unsigned long magic = ct_fd_fs_magic(ns);
  ct_raw_syscall6(SYS_close, ns, 0, 0, 0, 0, 0);
  if (magic != CT_NSFS_MAGIC) return "/proc/self/ns/mnt is not a namespace file";
  long maps = ct_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/proc/self/maps",
                              O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (maps < 0) return "/proc/self/maps cannot be opened";
  magic = ct_fd_fs_magic(maps);
  ct_raw_syscall6(SYS_close, maps, 0, 0, 0, 0, 0);
  if (magic != CT_PROC_SUPER_MAGIC) return "/proc/self/maps is not on procfs";
  if (!ct_view_holds(ct_linux_self_code_address()))
    return "/proc/self/maps does not show the monitor's own code where it runs";
  if (!ct_view_holds(getauxval(AT_PHDR)))
    return "/proc/self/maps does not show the executable where it runs";
  return NULL;
}

/* A check mapping: one page of a fresh memfd, mapped PROT_NONE, its
 * descriptor closed before the view is read, so that no other process (a
 * fork of this one made before the check included) can have it in its view
 * and nothing can open it again through /proc. The address, with its inode
 * in `ino`, or 0. */
#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
unsigned long ct_linux_view_nonce_create(unsigned long long *ino) {
  long fd = ct_raw_syscall6(SYS_memfd_create, (long)"io-mon-view-check",
                            0x0001 /* MFD_CLOEXEC */, 0, 0, 0, 0);
  if (fd < 0) return 0;
  struct ct_file_stat st;
  long addr = -1;
  if (ct_raw_syscall6(SYS_ftruncate, fd, 4096, 0, 0, 0, 0) == 0 &&
      ct_fd_statx(fd, &st))
#ifdef SYS_mmap2
    addr = ct_raw_syscall6(SYS_mmap2, 0, 4096, PROT_NONE, MAP_SHARED, fd, 0);
#else
    addr = ct_raw_syscall6(SYS_mmap, 0, 4096, PROT_NONE, MAP_SHARED, fd, 0);
#endif
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  if (addr < 0 && addr >= -4095) return 0;
  *ino = st.ino;
  return (unsigned long)addr;
}

void ct_linux_view_nonce_drop(unsigned long addr) {
  if (addr != 0) ct_raw_syscall6(SYS_munmap, (long)addr, 4096, 0, 0, 0, 0);
}

/* An address in this image's own code. */
unsigned long ct_linux_self_code_address(void) {
  return (unsigned long)&ct_linux_proc_view_problem;
}

unsigned long ct_linux_auxv_value(unsigned long type) {
  return getauxval(type);
}

/* The address in this process of the function `name` that the file mapped at
 * [start, stop) from `offset` (proven THE mapped file, as above) defines in
 * its dynamic symbol table; 0 when it is not an ELF object or defines none.
 * With `address` not 0, only a definition at exactly that address counts. */
unsigned long ct_linux_mapped_elf_function(char *path, unsigned int maps_major,
                                           unsigned int maps_minor,
                                           unsigned long long maps_ino,
                                           unsigned long start,
                                           unsigned long stop,
                                           unsigned long offset, char *name,
                                           unsigned long address) {
  struct ct_file_stat st;
  long fd = ct_open_mapped_file(path, maps_major, maps_minor, maps_ino, start,
                                stop, offset, &st);
  if (fd < 0) return 0;
  unsigned long found = 0;
  enum { symscap = 128 * sizeof(ElfW(Sym)) };
  ElfW(Sym) *syms = NULL;
  ElfW(Ehdr) eh;
  unsigned long page = getauxval(AT_PAGESZ);
  if (page == 0) page = 4096;
  if (ct_raw_pread64(fd, &eh, sizeof eh, 0) != (long)sizeof eh ||
      memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
      eh.e_phentsize != sizeof(ElfW(Phdr)) ||
      eh.e_shentsize != sizeof(ElfW(Shdr)))
    goto done;
  /* The load bias, from the PT_LOAD this mapping maps. */
  unsigned long bias = 0;
  int have_bias = 0;
  for (unsigned i = 0; i < eh.e_phnum && !have_bias; ++i) {
    ElfW(Phdr) ph;
    if (ct_raw_pread64(fd, &ph, sizeof ph, eh.e_phoff + i * sizeof ph) !=
        (long)sizeof ph)
      goto done;
    if (ph.p_type == PT_LOAD && (ph.p_offset & ~(page - 1)) == offset) {
      bias = start - (ph.p_vaddr & ~(page - 1));
      have_bias = 1;
    }
  }
  if (!have_bias) goto done;
  for (unsigned i = 0; i < eh.e_shnum && !found; ++i) {
    ElfW(Shdr) sh, strsh;
    if (ct_raw_pread64(fd, &sh, sizeof sh, eh.e_shoff + i * sizeof sh) !=
        (long)sizeof sh)
      goto done;
    if (sh.sh_type != SHT_DYNSYM || sh.sh_entsize != sizeof(ElfW(Sym)))
      continue;
    if (ct_raw_pread64(fd, &strsh, sizeof strsh,
                       eh.e_shoff + sh.sh_link * sizeof strsh) !=
        (long)sizeof strsh)
      goto done;
    size_t want = strlen(name);
    unsigned long count = sh.sh_size / sizeof(ElfW(Sym));
    /* 3 KiB of symbols: in a raw scratch mapping, never on the hook's
     * stack (test_io_mon_shim_static_tls_small_stack_threads). */
    if (syms == NULL) syms = (ElfW(Sym) *)ct_proc_scratch_map(symscap);
    if (syms == NULL) goto done;
    for (unsigned long k = 0; k < count && !found;) {
      unsigned long batch = count - k < 128 ? count - k : 128;
      long got = ct_raw_pread64(fd, syms, batch * sizeof(ElfW(Sym)),
                                sh.sh_offset + k * sizeof(ElfW(Sym)));
      if (got != (long)(batch * sizeof(ElfW(Sym)))) goto done;
      for (unsigned long b = 0; b < batch; ++b) {
        ElfW(Sym) *sym = &syms[b];
        /* A defined, global or weak function of that name, of any version,
         * at exactly `address`. Not an IFUNC: its st_value is the resolver,
         * while dlsym and a relocation answer with the resolved target, so
         * an IFUNC anchor is refused (the C runtime is then not located
         * through it: fail closed). */
        int type = sym->st_info & 0xf;  /* ELF_ST_TYPE, either class */
        int bind = (sym->st_info >> 4) & 0xf;  /* ELF_ST_BIND */
        /* `address` 0: a definition of that name anywhere in the file (a
         * plain function, not an IFUNC: SEC-818's ambiguity check of the
         * relocation fallback); otherwise exactly at `address`. */
        if (sym->st_shndx == SHN_UNDEF || type != STT_FUNC ||
            (bind != STB_GLOBAL && bind != STB_WEAK) ||
            (address != 0 && bias + sym->st_value != address) ||
            sym->st_name >= strsh.sh_size)
          continue;
        char text[64];
        size_t len = want + 1 < sizeof text ? want + 1 : sizeof text;
        if (ct_raw_pread64(fd, text, len, strsh.sh_offset + sym->st_name) ==
                (long)len &&
            memcmp(text, name, want) == 0 && text[want] == '\0')
          found = bias + sym->st_value;
      }
      k += batch;
    }
  }
done:
  ct_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
  ct_proc_scratch_unmap((char *)syms, symscap);
  return found;
}

/* 1 when that file defines `name` at exactly `address`, or anywhere when
 * `address` is 0. */
int ct_linux_mapped_elf_defines(char *path, unsigned int maps_major,
                                unsigned int maps_minor,
                                unsigned long long maps_ino,
                                unsigned long start, unsigned long stop,
                                unsigned long offset, char *name,
                                unsigned long address) {
  return ct_linux_mapped_elf_function(path, maps_major, maps_minor, maps_ino,
                                      start, stop, offset, name, address) != 0;
}
""".}

proc linuxMappedFileIdentity(path: cstring; mapsMajor, mapsMinor: cuint;
                             mapsIno: culonglong; start, stop, offset: culong;
                             major, minor: ptr cuint; size: ptr culonglong;
                             ctimeSec: ptr clonglong; ctimeNsec: ptr cuint;
                             sharedDevice, noSymlinks: ptr cint): cint
  {.importc: "ct_linux_mapped_file_identity", cdecl, raises: [].}
proc linuxCRuntimeAnchor(which: cint): pointer
  {.importc: "ct_linux_c_runtime_anchor", cdecl, raises: [].}
proc linuxAuxvValue(kind: culong): culong
  {.importc: "ct_linux_auxv_value", cdecl, raises: [].}
proc linuxNamespaceInode(kind: cstring): culonglong
  {.importc: "ct_linux_namespace_inode", cdecl, raises: [].}
proc linuxProcViewProblem(): cstring
  {.importc: "ct_linux_proc_view_problem", cdecl, raises: [].}
proc linuxOpenProcMaps(): clong
  {.importc: "ct_linux_open_proc_maps", cdecl, raises: [].}
proc linuxRawRead(fd: clong; buf: pointer; n: clong): clong
  {.importc: "ct_linux_raw_read", cdecl, raises: [].}
proc linuxRawClose(fd: clong)
  {.importc: "ct_linux_raw_close", cdecl, raises: [].}
proc linuxFileMatchesMapping(path: cstring; major, minor: cuint;
                             ino: culonglong): cint
  {.importc: "ct_linux_file_matches_mapping", cdecl, raises: [].}
proc linuxSelfCodeAddress(): culong
  {.importc: "ct_linux_self_code_address", cdecl, raises: [].}
proc linuxViewNonceCreate(ino: ptr culonglong): culong
  {.importc: "ct_linux_view_nonce_create", cdecl, raises: [].}
proc linuxViewNonceDrop(address: culong)
  {.importc: "ct_linux_view_nonce_drop", cdecl, raises: [].}
proc linuxListedCRuntimeCandidates(path: cstring; output: ptr culong): cint
  {.importc: "ct_linux_listed_c_runtime_candidates", cdecl, raises: [].}
proc linuxMappedElfFunction(path: cstring; mapsMajor, mapsMinor: cuint;
                            mapsIno: culonglong; start, stop, offset: culong;
                            name: cstring; address: culong): culong
  {.importc: "ct_linux_mapped_elf_function", cdecl, raises: [].}
proc linuxMappedElfDefines(path: cstring; mapsMajor, mapsMinor: cuint;
                           mapsIno: culonglong; start, stop, offset: culong;
                           name: cstring; address: culong): cint
  {.importc: "ct_linux_mapped_elf_defines", cdecl, raises: [].}

const
  MaxExemptImages = 128
  AtPhdr = 3.culong
  AtBase = 7.culong
  CRuntimeAnchorSymbols = ["getpid", "getppid", "sched_yield"]
    ## libc functions this image does not define, whose relocation-time
    ## bindings in this image locate the C runtime (C note "THE C RUNTIME,
    ## FROM RELOCATION"), in the order of `ct_linux_c_runtime_anchor`.
  MaxPathBytes = 512

type
  RuntimeRole* = enum
    ## Which runtime image an exemption is (`ImageIdentity.runtimeRole`).
    rrNone, rrLoader, rrCRuntime

  ImageIdentity* = object
    ## A file by its stat identity (device, inode, size, change time) and,
    ## for a listed one, the device /proc/self/maps names for a mapping of it
    ## (the launcher's own mapping of the file: btrfs and an overlay without
    ## xino name another device there than stat does) and the launcher's
    ## sha256 of its bytes (C note "THE MAPPED FILE"). Plain old data
    ## (`tests/linux/test_io_mon_shim_globals_are_static`).
    major*, minor*: uint32
    inode*: uint64
    size*: uint64
    ctimeSec*: int64
    ctimeNsec*: uint32
    mapsMajor*, mapsMinor*: uint32
    sha256*: array[64, char]
    sharedDevice*: bool
      ## Of a file opened at a mapping's path: on a file system whose
      ## subvolumes share one device in /proc/self/maps (btrfs, bcachefs).
    noSymlinks*: bool
      ## Of a file opened at a mapping's path: opened with no symlink
      ## followed (`openat2` `RESOLVE_NO_SYMLINKS`).
    listedIndex*: int32
      ## Of a matched listed entry: its index in the list (`listedPathOf`).
    runtimeRole*: RuntimeRole
      ## Of a reported exemption: whether the image is this process's loader
      ## or its C runtime (`takeUnlistedRuntimeImage`), else `rrNone`.
    monitorShim*: bool
      ## Of a listed entry: the launcher listed it as an io-mon shim (a
      ## `monitor-shim` line): never patched (`meMonitorShim`).
  MapsIdentity = object
    ## A mapping's file as /proc/self/maps names it: the device and inode of
    ## the mapping itself, never of the path it displays.
    major, minor: uint32
    inode: uint64

  CRuntimeState = enum
    crsUnknown          ## not looked for yet
    crsFound            ## located and checked: left unpatched
    crsUnidentifiable   ## the anchors did not lead to a C runtime: no scan

  RuntimeImage* = object
    ## The loader or the C runtime of this process: left unpatched (the
    ## shim's own calls reach the kernel through them), covered only when
    ## the launcher listed the file. Plain old data.
    role: RuntimeRole
    maps: MapsIdentity
    file*: ImageIdentity
    fileKnown: bool
    path*: array[MaxPathBytes, char]
    settled: bool

var
  runtimeImages: array[2, RuntimeImage]
  runtimeImageCount = 0
  cRuntimeState = crsUnknown
  cRuntimeUnidentifiableReported = false
  listedImages: array[MaxExemptImages, ImageIdentity]
  listedPaths: array[MaxExemptImages, array[MaxPathBytes, char]]
    ## The path the launcher's own /proc/self/maps displayed for each entry
    ## ("" when too long to hold).
  listedImageCount = 0
  listedCandidates: array[MaxExemptImages, array[3, culong]]
  listedCandidatesKnown: array[MaxExemptImages, bool]
    ## Per listed entry, what the loader answered for `CRuntimeAnchorSymbols`
    ## on the object loaded from that file (`locateListedCRuntime`): only
    ## candidates, each re-validated at the scan (`noteCRuntimeImages`).
  listPresent = false
    ## The launcher's list (`setListedImages`); `listPresent` once a list was
    ## supplied at all, even an empty one.
  listedMountNamespace: uint64 = 0
    ## The mount namespace the launcher recorded the list in: an entry whose
    ## maps device is not its stat device (btrfs, an overlay without xino),
    ## where a device number does not name one file system, is honoured only
    ## in that namespace (`listedMatch`).
  procViewDistrusted = false
  procViewReported = false
  procViewReason: array[160, char]
    ## Set (for good) by the first scan that finds this process's /proc view
    ## does not hold (`procViewHolds`), with why, for the loss.
  exemptionsSeen: array[MaxExemptImages, ImageIdentity]
  exemptionsSeenCount = 0
  exemptionsReported = 0
    ## Each image exempted so far, once, for the in-band report
    ## (`nextExemptionToReport`).

proc hexDigitValue(c: char): int {.raises: [].} =
  case c
  of '0'..'9': ord(c) - ord('0')
  of 'a'..'f': ord(c) - ord('a') + 10
  of 'A'..'F': ord(c) - ord('A') + 10
  else: -1

proc mapsIdentity(mapping: LinuxExecutableMapping; id: var MapsIdentity): bool
    {.raises: [].} =
  ## The mapping's own device (`major:minor` in hex, as maps prints it) and
  ## inode.
  if mapping.inode == 0:
    return false
  let colon = mapping.device.find(':')
  if colon <= 0 or colon == mapping.device.len - 1:
    return false
  var major, minor = 0'u32
  for k in 0 ..< colon:
    let d = hexDigitValue(mapping.device[k])
    if d < 0: return false
    major = major * 16 + uint32(d)
  for k in colon + 1 ..< mapping.device.len:
    let d = hexDigitValue(mapping.device[k])
    if d < 0: return false
    minor = minor * 16 + uint32(d)
  id = MapsIdentity(major: major, minor: minor, inode: mapping.inode)
  true

proc mapsIdentityAt(view: openArray[LinuxExecutableMapping]; address: uint;
                    id: var MapsIdentity): bool {.raises: [].} =
  ## The maps identity of whatever mapping contains `address`, executable or
  ## not, in `view`: every mapping of a verified view
  ## (`verifiedExecutableMappings`), the only maps content the C runtime and
  ## loader lookups read. Passed by its reader, never kept in a global: two
  ## threads' loader calls each verify and read their own.
  if address == 0:
    return false
  for mapping in view:
    if address >= mapping.start and address < mapping.stop:
      return mapsIdentity(mapping, id) and id.inode != 0
  false

proc sameMaps(a, b: MapsIdentity): bool {.raises: [].} =
  a.major == b.major and a.minor == b.minor and a.inode == b.inode

proc mappedFileIdentity(mapping: LinuxExecutableMapping; m: MapsIdentity;
                        id: var ImageIdentity): bool {.raises: [].} =
  ## The stat identity of the file opened at `mapping`'s displayed path, when
  ## its inode is the mapping's.
  var major, minor, nsec: cuint
  var size: culonglong
  var sec: clonglong
  var shared, noSymlinks: cint
  if linuxMappedFileIdentity(cstring(mapping.path), cuint(m.major),
      cuint(m.minor), culonglong(m.inode), culong(mapping.start),
      culong(mapping.stop), culong(mapping.offset), addr major, addr minor,
      addr size, addr sec, addr nsec, addr shared, addr noSymlinks) == 0:
    return false
  id = ImageIdentity(major: uint32(major), minor: uint32(minor),
    inode: m.inode, size: uint64(size), ctimeSec: int64(sec),
    ctimeNsec: uint32(nsec), mapsMajor: m.major, mapsMinor: m.minor,
    sharedDevice: shared != 0, noSymlinks: noSymlinks != 0)
  true

proc sameListedPath(i: int; displayed: cstring): bool {.raises: [].} =
  ## The path `displayed` is, byte for byte, the one the launcher's
  ## /proc/self/maps displayed for entry `i`.
  if displayed == nil or listedPaths[i][0] == '\0':
    return false
  var k = 0
  while k < MaxPathBytes:
    if listedPaths[i][k] != displayed[k]:
      return false
    if displayed[k] == '\0':
      return true
    inc k
  false

proc listedMatch(m: MapsIdentity; id: ImageIdentity; displayed: cstring;
                 listed: var ImageIdentity): bool {.raises: [].} =
  ## A listed entry that is this file: the maps view the launcher recorded,
  ## and the stat identity of the file opened at the displayed path.
  ##
  ## Where a device and inode in /proc/self/maps do not name one file (an
  ## entry whose maps device is not its stat device, as on btrfs and an
  ## overlay without xino, or a file on btrfs or bcachefs, whose subvolumes
  ## share the device maps shows, so another subvolume's file can carry the
  ## listed maps device and inode), the match also needs all of: this
  ## process in the mount namespace the launcher recorded the list in (a
  ## private mount can put the listed file over the mapping's path); the
  ## displayed path exactly the one the launcher's own maps displayed; and
  ## the file opened with no symlink followed (one swapped in at that path
  ## after the mapping was read).
  var sameNamespace = false
  var namespaceRead = false
  for i in 0 ..< listedImageCount:
    let e = listedImages[i]
    if not (e.mapsMajor == m.major and e.mapsMinor == m.minor and
        e.inode == m.inode and e.major == id.major and e.minor == id.minor and
        e.size == id.size and e.ctimeSec == id.ctimeSec and
        e.ctimeNsec == id.ctimeNsec):
      continue
    if e.mapsMajor != e.major or e.mapsMinor != e.minor or id.sharedDevice:
      if not namespaceRead:
        let own = uint64(linuxNamespaceInode("mnt"))
        sameNamespace = own != 0 and own == listedMountNamespace
        namespaceRead = true
      if not sameNamespace or not id.noSymlinks or
          not sameListedPath(i, displayed):
        continue
    listed = e
    listed.listedIndex = int32(i)
    return true
  false

proc noteExemption(id: ImageIdentity) {.raises: [].} =
  ## Once per image; but a runtime role (`runtimeRole`) is never lost to an
  ## earlier plain note of the same image (the library-initializer window
  ## or the scan can note the C runtime before its role is settled): an
  ## unreported note takes the role in place, and a reported one is noted
  ## again with it, so the in-band report carries the role.
  for i in 0 ..< exemptionsSeenCount:
    if exemptionsSeen[i].inode == id.inode and
        exemptionsSeen[i].mapsMajor == id.mapsMajor and
        exemptionsSeen[i].mapsMinor == id.mapsMinor:
      if id.runtimeRole == rrNone or
          exemptionsSeen[i].runtimeRole != rrNone:
        return
      if i >= exemptionsReported:
        exemptionsSeen[i].runtimeRole = id.runtimeRole
        return
      break
  if exemptionsSeenCount < MaxExemptImages:
    exemptionsSeen[exemptionsSeenCount] = id
    inc exemptionsSeenCount

proc mappingContaining(mappings: openArray[LinuxExecutableMapping];
                       address: uint): int {.raises: [].} =
  for i, mapping in mappings:
    if address >= mapping.start and address < mapping.stop:
      return i
  -1

proc addRuntimeImage(m: MapsIdentity;
                     mappings: openArray[LinuxExecutableMapping];
                     role: RuntimeRole) {.raises: [].} =
  for i in 0 ..< runtimeImageCount:
    if sameMaps(runtimeImages[i].maps, m):
      return
  if runtimeImageCount >= runtimeImages.len:
    return
  var r = RuntimeImage(maps: m, role: role)
  for mapping in mappings:
    var mm: MapsIdentity
    if mapsIdentity(mapping, mm) and sameMaps(mm, m):
      r.fileKnown = mappedFileIdentity(mapping, m, r.file)
      if mapping.path.len < MaxPathBytes - 1:
        for k in 0 ..< mapping.path.len:
          r.path[k] = mapping.path[k]
      else:
        r.fileKnown = false
      break
  runtimeImages[runtimeImageCount] = r
  inc runtimeImageCount

var unlistedCRuntimeCandidate: array[MaxPathBytes + 64, char]
  ## The image the anchors led to when it was refused, with why ("<path>
  ## <dev:ino>[ and <path> <dev:ino>], <why>"), for the loss that the C
  ## runtime could not be identified.

proc runtimeImageListed(m: MapsIdentity;
                        mappings: openArray[LinuxExecutableMapping]): bool
    {.raises: [].} =
  ## `m` is a file the launcher listed (not a monitor shim), by the same
  ## identity rule as any listed image (`listedMatch`).
  if not listPresent:
    return false
  for mapping in mappings:
    var mm: MapsIdentity
    if mapsIdentity(mapping, mm) and sameMaps(mm, m):
      var id: ImageIdentity
      if not mappedFileIdentity(mapping, m, id):
        return false
      var listed: ImageIdentity
      return listedMatch(m, id, cstring(mapping.path), listed) and
        not listed.monitorShim
  false

proc mapsText(m: MapsIdentity;
              mappings: openArray[LinuxExecutableMapping]): string
    {.raises: [].} =
  for mapping in mappings:
    var mm: MapsIdentity
    if mapsIdentity(mapping, mm) and sameMaps(mm, m):
      return mapping.path & " " & $m.major & ":" & $m.minor & ":" & $m.inode
  $m.major & ":" & $m.minor & ":" & $m.inode

proc otherAnchorDefiner(chosen: MapsIdentity;
                        mappings: openArray[LinuxExecutableMapping];
                        listedOnly = false): string {.raises: [].} =
  ## Another loaded image (with `listedOnly`, another the launcher listed;
  ## otherwise listed or not) whose own `.dynsym` defines every anchor name
  ## as a plain function: "<path> <dev:ino>", else "".
  for mapping in mappings:
    var m: MapsIdentity
    if not mapsIdentity(mapping, m) or m.inode == 0 or sameMaps(m, chosen):
      continue
    if listedOnly and not runtimeImageListed(m, mappings):
      continue
    var all = true
    for name in CRuntimeAnchorSymbols:
      if linuxMappedElfDefines(cstring(mapping.path), cuint(m.major),
          cuint(m.minor), culonglong(m.inode), culong(mapping.start),
          culong(mapping.stop), culong(mapping.offset), cstring(name),
          0) == 0:
        all = false
        break
    if all:
      return mapsText(m, mappings)
  ""

proc noteUnlistedCRuntimeCandidate(m: MapsIdentity;
                                   mappings: openArray[LinuxExecutableMapping];
                                   other, why: string) {.raises: [].} =
  var text = mapsText(m, mappings) & (if other.len > 0: " and " & other
                                       else: "") & ", " & why
  let n = min(text.len, unlistedCRuntimeCandidate.len - 1)
  for k in 0 ..< n:
    unlistedCRuntimeCandidate[k] = text[k]
  unlistedCRuntimeCandidate[n] = '\0'

proc unlistedCRuntimeCandidateText*(): string {.raises: [].} =
  ## The image the anchors led to, when it was refused for not being listed
  ## (`noteCRuntimeImages`), else "".
  for c in unlistedCRuntimeCandidate:
    if c == '\0': break
    result.add c

proc locateListedCRuntime*() {.raises: [].} =
  ## Once, in the constructor, after the list is read and before the first
  ## scan, under the initialization lock only: for each plain listed entry, the loader's
  ## answers for `CRuntimeAnchorSymbols` on the object already loaded from
  ## that file (C note "THE C RUNTIME, FROM THE LIST").
  for i in 0 ..< listedImageCount:
    listedCandidatesKnown[i] = false
    if listedImages[i].monitorShim or listedPaths[i][0] == '\0':
      continue
    if linuxListedCRuntimeCandidates(cast[cstring](addr listedPaths[i][0]),
        addr listedCandidates[i][0]) == cint(CRuntimeAnchorSymbols.len):
      listedCandidatesKnown[i] = true

when defined(ioMonListedAnswerTest):
  proc c_getenv_answer_test(name: cstring): cstring
    {.importc: "getenv", header: "<stdlib.h>", raises: [].}
  proc overwriteListedAnswersForTest*() {.raises: [].} =
    ## Test-only (`-d:ioMonListedAnswerTest`): the stored answers of every
    ## other listed entry are overwritten with those of the listed entry
    ## whose file name is `$IO_MON_TEST_OVERWRITE_LISTED_ANSWERS`, as a
    ## program that overwrote them would leave them.
    let want = c_getenv_answer_test("IO_MON_TEST_OVERWRITE_LISTED_ANSWERS")
    if want == nil:
      return
    var source = -1
    for i in 0 ..< listedImageCount:
      if listedCandidatesKnown[i] and
          ($cast[cstring](addr listedPaths[i][0])).endsWith("/" & $want):
        source = i
    if source < 0:
      return
    for i in 0 ..< listedImageCount:
      if i != source and listedCandidatesKnown[i]:
        listedCandidates[i] = listedCandidates[source]

proc listedCRuntimeEntryHolds(i: int;
                              mappings, view: openArray[LinuxExecutableMapping];
                              image: var MapsIdentity): bool {.raises: [].} =
  ## Listed entry `i`'s candidates locate the C runtime: all of them lie in
  ## ONE mapping of the verified view, that mapping is THIS listed entry by
  ## identity (`listedMatch`, as for any listed image), and the file's own
  ## `.dynsym`, read through its identity-checked descriptor, defines each
  ## name at exactly that address. An answer the program or an interposed
  ## `dlsym` forged fails one of these, so it is refused, never accepted.
  var at = -1
  for which, name in CRuntimeAnchorSymbols:
    let address = listedCandidates[i][which]
    var m: MapsIdentity
    if not mapsIdentityAt(view, uint(address), m):
      return false
    let here = mappingContaining(mappings, uint(address))
    if here < 0:
      return false
    if which == 0:
      image = m
      at = here
    elif not sameMaps(m, image):
      return false
    let mapping = mappings[here]
    if linuxMappedElfDefines(cstring(mapping.path), cuint(m.major),
        cuint(m.minor), culonglong(m.inode), culong(mapping.start),
        culong(mapping.stop), culong(mapping.offset), cstring(name),
        address) == 0:
      return false
  let mapping = mappings[at]
  var id: ImageIdentity
  if not mappedFileIdentity(mapping, image, id):
    return false
  var listed: ImageIdentity
  if not listedMatch(image, id, cstring(mapping.path), listed):
    return false
  let e = listedImages[i]
  not listed.monitorShim and listed.inode == e.inode and
    listed.mapsMajor == e.mapsMajor and listed.mapsMinor == e.mapsMinor and
    listed.major == e.major and listed.minor == e.minor

proc noteCRuntimeImages*(mappings, view: openArray[LinuxExecutableMapping])
    {.raises: [].} =
  ## Locate, once (the first scan, in the constructor), the loader (the
  ## object at AT_BASE) and the C runtime: from the list first (C note "THE
  ## C RUNTIME, FROM THE LIST": the one image that the candidates of a listed
  ## file hold for, `listedCRuntimeEntryHolds`; more than one such image
  ## leaves it unidentified), else from this image's relocation-time
  ## bindings of `CRuntimeAnchorSymbols` (C note "THE C RUNTIME, FROM
  ## RELOCATION"): an anchor that resolves into the main executable (its own
  ## definition, or a non-PIE executable's canonical PLT entry) is passed
  ## over; every other must lie in one image whose file defines the symbol
  ## at exactly that address, and that image counts only when the launcher
  ## listed its file and no other loaded image also defines every anchor
  ## name (SEC-818). No such image: the C runtime is unidentified, and no
  ## site of this process is patched (`cRuntimeUnidentifiable`).
  if cRuntimeState != crsUnknown:
    return
  var loader: MapsIdentity
  if mapsIdentityAt(view, uint(linuxAuxvValue(AtBase)), loader):
    addRuntimeImage(loader, mappings, rrLoader)
  cRuntimeState = crsUnidentifiable
  # The main executable is never the C runtime, by either path below: a
  # candidate that is its image leaves the C runtime unidentified (its own
  # raw syscalls would otherwise go unpatched).
  var exe: MapsIdentity
  if not mapsIdentityAt(view, uint(linuxAuxvValue(AtPhdr)), exe):
    return
  # From the list first (C note "THE C RUNTIME, FROM THE LIST"). Two listed
  # entries that each hold but name different images leave the C runtime
  # unidentified: no entry is preferred over another.
  var fromList: MapsIdentity
  var listedImagesHolding = 0
  for i in 0 ..< listedImageCount:
    if not listedCandidatesKnown[i]:
      continue
    var image: MapsIdentity
    if not listedCRuntimeEntryHolds(i, mappings, view, image):
      continue
    if sameMaps(image, exe):
      noteUnlistedCRuntimeCandidate(exe, mappings, "",
        "the main executable holds the anchor names")
      return
    if listedImagesHolding == 0:
      inc listedImagesHolding
      fromList = image
    elif not sameMaps(image, fromList):
      inc listedImagesHolding
      if listedImagesHolding == 2:
        # Two listed files each hold for a different image: neither is
        # preferred, and the loss names both.
        noteUnlistedCRuntimeCandidate(fromList, mappings,
          mapsText(image, mappings),
          "two listed files each hold the anchor names")
  if listedImagesHolding > 1:
    return
  if listedImagesHolding == 1:
    # Ambiguity among the listed images fails closed: another listed image
    # whose own `.dynsym` defines every anchor name, whether or not its
    # entry's answers held (an interposed `dlsym` or an overwritten answer
    # can refuse the real libc's entry), leaves the C runtime unidentified.
    # An unlisted image is not weighed here: it cannot hold (C note "THE C
    # RUNTIME, FROM THE LIST").
    let otherListed = otherAnchorDefiner(fromList, mappings, listedOnly = true)
    if otherListed.len > 0:
      noteUnlistedCRuntimeCandidate(fromList, mappings, otherListed,
        "and another listed image also defines every anchor name")
      return
    addRuntimeImage(fromList, mappings, rrCRuntime)
    cRuntimeState = crsFound
    return
  # The fallback, when no listed file holds: from the relocation-time
  # bindings (C note "THE C RUNTIME, FROM RELOCATION"), under SEC-818's rules
  # below (the image must be listed, and no other image may define every
  # anchor name). It can be the listed C runtime whose list answers were
  # refused (an interposed dlsym); an unlisted or ambiguous image is never
  # taken.
  var chosen: MapsIdentity
  var have = false
  for which, name in CRuntimeAnchorSymbols:
    let anchor = cast[uint](linuxCRuntimeAnchor(cint(which)))
    var image: MapsIdentity
    if not mapsIdentityAt(view, anchor, image):
      return
    if sameMaps(image, exe):
      continue
    let at = mappingContaining(mappings, anchor)
    if at < 0:
      return
    let mapping = mappings[at]
    if linuxMappedElfDefines(cstring(mapping.path), cuint(image.major),
        cuint(image.minor), culonglong(image.inode), culong(mapping.start),
        culong(mapping.stop), culong(mapping.offset), cstring(name),
        culong(anchor)) == 0:
      return
    if have and not sameMaps(image, chosen):
      return
    chosen = image
    have = true
  if not have or sameMaps(chosen, exe):
    return
  # Only a C runtime the launcher listed is one (SEC-818). An image the
  # anchors lead to that is not listed (a preload that defines the anchor
  # names, a copy of libc the program brings along) is not trusted with the
  # shim's own calls: the C runtime is then unidentified, nothing of the
  # process is patched, and the loss names the image found. Otherwise the
  # listed libc would be patched as an ordinary image, and the shim's own
  # first scan, which reaches the kernel through it, would trap on it.
  if not runtimeImageListed(chosen, mappings):
    noteUnlistedCRuntimeCandidate(chosen, mappings, "", "not on the launcher's image list")
    return
  # Ambiguity fails closed (SEC-818): when another image in this process,
  # listed or not, also defines every anchor name, the anchors cannot tell
  # which is the C runtime, and taking either would patch the other, a real
  # libc included, under the shim's own calls.
  let other = otherAnchorDefiner(chosen, mappings)
  if other.len > 0:
    noteUnlistedCRuntimeCandidate(chosen, mappings, other,
      "and another image also defines every anchor name")
    return
  addRuntimeImage(chosen, mappings, rrCRuntime)
  cRuntimeState = crsFound

proc distrustProcView(problem: cstring) {.raises: [].} =
  procViewDistrusted = true
  var k = 0
  while k < procViewReason.len - 1 and problem[k] != '\0':
    procViewReason[k] = problem[k]
    inc k
  procViewReason[k] = '\0'

proc procViewHolds*(): bool {.raises: [].} =
  ## This process's /proc view, through which the scan learns which file each
  ## mapping maps, holds (C note "THE PROCESS'S OWN /proc VIEW"); checked at
  ## every scan, and once it does not, no scan of this process patches
  ## anything any more (an exemption the view cannot back is never made,
  ## and the C runtime cannot be told from the program's images, so leaving
  ## the program's code unpatched is all that is safe) and the shim reports
  ## the loss (`takeProcViewReport`).
  if procViewDistrusted:
    return false
  let problem = linuxProcViewProblem()
  if problem == nil:
    return true
  distrustProcView(problem)
  false

proc mappingShowsItsFile(mapping: LinuxExecutableMapping): bool
    {.raises: [].} =
  var m: MapsIdentity
  mapsIdentity(mapping, m) and linuxFileMatchesMapping(cstring(mapping.path),
    cuint(m.major), cuint(m.minor), culonglong(m.inode)) != 0

proc verifiedExecutableMappings(): tuple[diagnostic: LinuxRawSyscallDiagnostic,
                                         mappings: seq[LinuxExecutableMapping],
                                         view: seq[LinuxExecutableMapping]]
    {.raises: [].} =
  ## The readable executable mappings a scan decides on, read from ONE
  ## descriptor of /proc/self/maps that is on procfs, and only when that
  ## same content shows this image's code and the main executable where they
  ## run (C note "THE PROCESS'S OWN /proc VIEW"): `procViewHolds` checked an
  ## earlier read, and a mount over the file between the two must not decide
  ## the scan; and that content shows the mapping of a fresh memfd this
  ## check made just before reading it and closed the descriptor of, which
  ## no other process's view can show (a fork of this one made earlier, with
  ## the same layout, included). When it does not hold, the view is
  ## distrusted for good and no mapping is returned. Every other reader of
  ## maps content in a scan reads what this one returned (`view`, every
  ## mapping of the verified content), never a global.
  result.diagnostic = lrsOk
  if procViewDistrusted:
    return
  var nonceIno: culonglong
  let nonce = uint(linuxViewNonceCreate(addr nonceIno))
  if nonce == 0:
    distrustProcView("no check mapping could be made")
    return
  let fd = linuxOpenProcMaps()
  if fd < 0:
    linuxViewNonceDrop(culong(nonce))
    distrustProcView("/proc/self/maps is not on procfs")
    return
  var text = ""
  # On the heap, not the stack: a hook runs on the calling thread's stack,
  # which may be PTHREAD_STACK_MIN
  # (test_io_mon_shim_static_tls_small_stack_threads).
  var chunk = newString(8192)
  while true:
    let got = linuxRawRead(fd, addr chunk[0], clong(chunk.len))
    if got <= 0:
      break
    for k in 0 ..< int(got):
      text.add chunk[k]
  linuxRawClose(fd)
  linuxViewNonceDrop(culong(nonce))
  let own = uint(linuxSelfCodeAddress())
  let phdr = uint(linuxAuxvValue(AtPhdr))
  var ownShown, exeShown, nonceShown = false
  try:
    for line in text.splitLines():
      if line.len == 0:
        continue
      let parsed = parseLinuxMapsLine(line)
      if not parsed.ok:
        continue
      let mapping = parsed.mapping
      if own >= mapping.start and own < mapping.stop:
        ownShown = mappingShowsItsFile(mapping)
      if phdr >= mapping.start and phdr < mapping.stop:
        exeShown = mappingShowsItsFile(mapping)
      if mapping.start == nonce and mapping.inode == uint64(nonceIno):
        nonceShown = true
      result.view.add mapping
      if mapping.readable and mapping.executable:
        result.mappings.add mapping
  except CatchableError:
    distrustProcView("/proc/self/maps could not be parsed")
    result.mappings.setLen(0)
    return
  if not nonceShown:
    distrustProcView("/proc/self/maps does not show the mapping this check just made")
  elif not ownShown:
    distrustProcView("/proc/self/maps does not show the monitor's own code where it runs")
  elif not exeShown:
    distrustProcView("/proc/self/maps does not show the executable where it runs")
  if procViewDistrusted:
    result.mappings.setLen(0)
    result.view.setLen(0)

proc procViewDistrustedNow*(): bool {.raises: [].} = procViewDistrusted

proc executableMappingOf(view: openArray[LinuxExecutableMapping]):
    LinuxExecutableMapping {.raises: [].} =
  ## The mapping of a verified view that holds AT_PHDR: the main executable's
  ## file (an empty mapping when the view holds none).
  let phdr = uint(linuxAuxvValue(AtPhdr))
  for mapping in view:
    if phdr >= mapping.start and phdr < mapping.stop:
      return mapping

proc takeProcViewReport*(reason: var string): bool {.raises: [].} =
  ## True once, when this process's /proc view did not hold: for the loss.
  if not procViewDistrusted or procViewReported:
    return false
  procViewReported = true
  reason = ""
  for c in procViewReason:
    if c == '\0': break
    reason.add c
  true

proc cRuntimeUnidentifiable*(): bool {.raises: [].} =
  ## The C runtime could not be told (`noteCRuntimeImages`): no raw-syscall
  ## site of this process may be patched, since patching the real C runtime,
  ## through which the shim's own calls reach the kernel, would break them.
  cRuntimeState == crsUnidentifiable

proc takeCRuntimeUnidentifiableReport*(): bool {.raises: [].} =
  ## True once, when the C runtime could not be told: for the loss.
  if cRuntimeState == crsUnidentifiable and not cRuntimeUnidentifiableReported:
    cRuntimeUnidentifiableReported = true
    return true
  false

proc mappingExemption*(mapping: LinuxExecutableMapping): MappingExemption
    {.raises: [].} =
  ## The exemption class of `mapping` by identity (`MappingExemption`): the
  ## loader and the located C runtime by the mapping's own device and inode
  ## (unpatched; covered only when listed, `takeUnlistedRuntimeImage`), a
  ## listed image only when the mapping's maps view is the one the launcher
  ## recorded and the file opened at its path has the listed stat identity.
  ## Decided per mapping, at each scan.
  var m: MapsIdentity
  if not mapsIdentity(mapping, m):
    return meNone
  for i in 0 ..< runtimeImageCount:
    if sameMaps(m, runtimeImages[i].maps):
      return meCRuntime
  var candidate = false
  for i in 0 ..< listedImageCount:
    let e = listedImages[i]
    candidate = candidate or (e.inode == m.inode and e.mapsMajor == m.major and
                              e.mapsMinor == m.minor)
  if not candidate:
    return meNone
  var id: ImageIdentity
  if not mappedFileIdentity(mapping, m, id):
    return meNone
  var listed: ImageIdentity
  if not listedMatch(m, id, cstring(mapping.path), listed):
    return meNone
  noteExemption(listed)
  if listed.monitorShim: meMonitorShim else: meListed

proc setListedImages*(entries: openArray[ImageIdentity];
                      paths: openArray[string] = [];
                      mountNamespace: uint64 = 0) {.raises: [].} =
  ## The launcher's list, read once at initialisation: each entry, the path
  ## the launcher's maps displayed for it, and the mount namespace it was
  ## recorded in.
  listPresent = true
  listedMountNamespace = mountNamespace
  listedImageCount = 0
  for n, entry in entries:
    if listedImageCount < MaxExemptImages:
      listedImages[listedImageCount] = entry
      listedPaths[listedImageCount][0] = '\0'
      if n < paths.len and paths[n].len < MaxPathBytes - 1:
        for k, c in paths[n]:
          listedPaths[listedImageCount][k] = c
        listedPaths[listedImageCount][paths[n].len] = '\0'
      inc listedImageCount

proc listedImagesPresent*(): bool {.raises: [].} = listPresent

proc listedNamespace*(): uint64 {.raises: [].} =
  ## The mount namespace the list names (`setListedImages`).
  listedMountNamespace

proc listedPathOf*(id: ImageIdentity): string {.raises: [].} =
  ## The path the list names for the matched entry `id` (`listedMatch`).
  let i = int(id.listedIndex)
  if i < 0 or i >= listedImageCount:
    return ""
  for c in listedPaths[i]:
    if c == '\0': break
    result.add c

proc takeUnlistedRuntimeImage*(image: var RuntimeImage): bool {.raises: [].} =
  ## Settle each runtime image (loader, C runtime) once: a listed one is
  ## noted as an exemption (reported in-band, checked by the merge against
  ## the launcher's copy); the next unlisted one is returned, for the loss
  ## naming it. Nothing when no list was supplied (its absence is its own
  ## loss).
  if not listPresent:
    return false
  for i in 0 ..< runtimeImageCount:
    if runtimeImages[i].settled:
      continue
    runtimeImages[i].settled = true
    var listed: ImageIdentity
    if runtimeImages[i].fileKnown and listedMatch(runtimeImages[i].maps,
        runtimeImages[i].file, cast[cstring](addr runtimeImages[i].path[0]),
        listed):
      listed.runtimeRole = runtimeImages[i].role
      noteExemption(listed)
      continue
    image = runtimeImages[i]
    return true
  false

proc nextExemptionToReport*(id: var ImageIdentity): bool {.raises: [].} =
  ## The next listed image exempted since the last call, for the in-band
  ## report the consumer checks against its own copy of the list.
  if exemptionsReported >= exemptionsSeenCount:
    return false
  id = exemptionsSeen[exemptionsReported]
  inc exemptionsReported
  true

proc currentExecutablePath(): string {.raises: [].} =
  try:
    result = expandSymlink("/proc/self/exe")
  except CatchableError:
    result = ""

proc noteThumbCapableMapping(mapping: LinuxExecutableMapping;
                             status: var InlineSyscallPatchStatus) {.raises: [].} =
  ## 32-bit ARM: the scanner only discovers ARM-state `svc #0`, so a mapping of
  ## an image that may hold Thumb-state code is a coverage gap the capture
  ## must report (`recordInlineSyscallCoverage`), never a silent `mcComplete`.
  ## Anonymous (JIT) ranges carry no image to judge and are left to the
  ## executable-mapping lifecycle gap already declared for them.
  when defined(arm):
    if mapping.path.len == 0 or mapping.path[0] != '/':
      return
    let judged = armImageThumbVerdict(mapping.path)
    if judged.verdict == atvArmOnly:
      return
    inc status.thumbUnscanned
    if status.firstThumbPath[0] == '\0':
      let text = mapping.path & " (" & judged.reason & ")"
      let n = min(text.len, status.firstThumbPath.len - 1)
      if n > 0: copyMem(addr status.firstThumbPath[0], unsafeAddr text[0], n)
      status.firstThumbPath[n] = '\0'
  else:
    discard mapping
    discard status

proc firstThumbPathText*(status: InlineSyscallPatchStatus): string {.raises: [].} =
  ## The recorded first Thumb-capable mapping, as a string ("" when none).
  $cast[cstring](unsafeAddr status.firstThumbPath[0])

proc firstUnscannedImageText*(status: InlineSyscallPatchStatus): string {.raises: [].} =
  ## The recorded first image left unscanned, as a string ("" when none).
  $cast[cstring](unsafeAddr status.firstUnscannedImage[0])

const unscannedImageTableCap = 64
  ## Distinct unreadable images one process is expected to carry: a handful
  ## at most (an `sstrip`ped vendor library, a replaced-on-disk plugin).

type UnscannedImageKey = object
  ## Identity of a mapping already counted as unscanned: its address, its file
  ## offset and the inode `/proc/self/maps` reported. A library unloaded and
  ## another mapped at the same address differs in inode and is counted.
  start, offset: uint
  inode: uint64

var
  unscannedImageKeys: array[unscannedImageTableCap, UnscannedImageKey]
  unscannedImageKeyCount: int = 0
    ## Written by the constructor's startup scan and read by every later scan,
    ## so both must be static C initializers (POD, no GC field) like the
    ## patch-status globals: `tests/linux/test_io_mon_shim_globals_are_static`
    ## lists them. A fixed table, like `anonymousExecutableRanges`, so the
    ## scan touches no allocator.

proc unscannedImageAlreadyNoted(mapping: LinuxExecutableMapping): bool
    {.raises: [].} =
  ## Every late scan (each `dlopen`, each JIT transition) re-enumerates all
  ## mappings and would otherwise count the same unreadable image again, and
  ## the loss watermark in `recordLateInlineSyscallScanCoverage` would then
  ## re-emit its record on every scan with a growing `images=` count (measured
  ## 2026-10-31: a host without section headers that dlopens three times
  ## reported `images=1`, `2`, `3`, `4`). When the table is full, further
  ## images are counted on every scan: an over-reported loss that is already
  ## recorded, never a dropped one.
  let key = UnscannedImageKey(start: mapping.start, offset: mapping.offset,
                              inode: mapping.inode)
  for i in 0 ..< min(unscannedImageKeyCount, unscannedImageTableCap):
    if unscannedImageKeys[i] == key:
      return true
  if unscannedImageKeyCount < unscannedImageTableCap:
    unscannedImageKeys[unscannedImageKeyCount] = key
  inc unscannedImageKeyCount
  false

proc noteUnscannedImage(mapping: LinuxExecutableMapping;
                        ranges: LinuxImageCodeRanges;
                        status: var InlineSyscallPatchStatus) {.raises: [].} =
  if unscannedImageAlreadyNoted(mapping):
    return
  inc status.imagesUnscanned
  if status.firstUnscannedImage[0] == '\0':
    let text = mapping.path & " (" & $ranges.diagnostic & " errno=" &
      $ranges.osErrno & ")"
    let n = min(text.len, status.firstUnscannedImage.len - 1)
    if n > 0: copyMem(addr status.firstUnscannedImage[0], unsafeAddr text[0], n)
    status.firstUnscannedImage[n] = '\0'

when defined(linux) and defined(amd64):
  # Site tables exist only where the inline `syscall` scan does: on x86-64.
  # `SiteTableView` is declared under the same condition in
  # `io_mon/inline_site_table`, so this global and every use of it stay inside
  # that condition; elsewhere the two entry points below are no-ops.
  # `tests/portable/test_linux_shim_compiles_for_every_target` type-checks the
  # shim for each Linux target so a use outside the guard fails there.
  var siteTableView: SiteTableView
    ## The sealed site table the host named in `REPRO_MONITOR_SITE_TABLES`,
    ## mapped by the constructor (`useInlineSiteTable`); `base` nil when there
    ## is none. Plain old data with a zero initializer, like the patch-status
    ## globals (`tests/linux/test_io_mon_shim_globals_are_static`).

proc useInlineSiteTable*(path: string) {.raises: [].} =
  ## Map the table at `path` for every later scan of this process. Called by
  ## the shim's constructor, before the startup scan, with the process's own
  ## libc hooks muted. A path that does not name a sealed table of this
  ## build's scanner leaves the process without one: every mapping is decoded.
  ## On targets other than x86-64 there is no inline scan to serve, so the
  ## call ignores `path` (the host never names a table there either).
  when defined(linux) and defined(amd64):
    if siteTableView.base == nil:
      siteTableView = openSiteTableView(path)
  else:
    discard path

proc inlineSiteTableIdentity*(): string {.raises: [].} =
  ## `<dev>:<ino>` of the table this process uses, "" when none.
  when defined(linux) and defined(amd64):
    if siteTableView.base != nil:
      return identityText(siteTableView)
  ""

when defined(amd64):
  proc ctIldDecodeLength(code: pointer; maxLen: csize_t): cint
    {.importc: "ct_ild_decode", cdecl, raises: [].}
    ## The scanner's own length decoder (nim-stackable-hooks
    ## `inline_hook/windows/length_decoder.c`, linked into the shim).

proc visitAroundOwnPatches(start, stop: uint;
                           visitor: proc(site: LinuxSyscallSite): bool
                             {.closure, raises: [].}) {.raises: [].} =
  ## Decode `[start, stop)` as it decoded before this process patched it.
  ## A site the shim patched reads `cc 05` where the scan read `0f 05`; the
  ## length decoder takes the `cc` as a one-byte `int3` and the `05` as a
  ## five-byte `add eax, imm32`, so it would resume four bytes past the
  ## original `syscall`, possibly inside the next instruction, lose
  ## instruction sync, and could patch a `0f 05` there.
  ##
  ## So a patched site cuts the range, but only where the sweep lands on it:
  ## the registry outlives the code it describes (an unmapped image, a JIT
  ## page rewritten in place), and a `cc 05` that happens to sit at a stale
  ## address inside a new instruction must be decoded through, as before. So
  ## must a real `int3` at a stale address that is an instruction boundary:
  ## a site counts only while the bytes recorded after it when it was patched
  ## still follow it (`ct_linux_inline_syscall_site_tail_matches`). A
  ## walk with the scanner's own stepping (the decoded length, or one byte
  ## when a byte does not decode) finds the landed sites. The range is then
  ## decoded in pieces that end just past each landed site's `int3` (the
  ## sweep stops there: fewer than three bytes remain) and restart two bytes
  ## past it, where the sweep over the unpatched bytes resumed. The decoder
  ## succeeds exactly when an instruction fits in its `maxLen`, so a piece
  ## that ends at a landed site decodes every earlier instruction as the walk
  ## did. The walk costs one more decode of a range that holds a patched
  ## site, on late scans only.
  if stop <= start:
    return
  when defined(amd64):
    var candidates: seq[uint] = @[]
    let count = int(cInlineSyscallSiteCount())
    for k in 0 ..< count:
      let site = uint(cInlineSyscallSiteAt(clong(k)))
      if site < start or site + 2 > stop:
        continue
      let p = cast[ptr UncheckedArray[byte]](site)
      if p[0] == linuxInt3Opcode and p[1] == linuxSyscallOpcode1 and
         cInlineSyscallSiteTailMatches(clong(k), culong(stop)) != 0:
        candidates.add site
    if candidates.len > 0:
      candidates.sort()
      var at = start
      var i = start
      for site in candidates:
        while i < site:
          let ilen = int(ctIldDecodeLength(cast[pointer](i),
                                           csize_t(min(stop - i, 15'u))))
          i += (if ilen <= 0: 1'u else: uint(ilen))
        if i != site:
          continue                   # the sweep steps over it: no cut
        visitLinuxX8664SyscallMemory(cast[pointer](at), int(site + 2 - at),
                                     visitor)
        at = site + 2
        i = at
      if at < stop:
        visitLinuxX8664SyscallMemory(cast[pointer](at), int(stop - at), visitor)
      return
  visitLinuxX8664SyscallMemory(cast[pointer](start), int(stop - start), visitor)

proc runtimeOwnImageOf(mappings: openArray[LinuxExecutableMapping]): OwnImage
    {.raises: [].} =
  ## The image this runtime was loaded from, located by the address of its
  ## SIGTRAP handler: the shim under whatever name it was preloaded as, or the
  ## hook library that embeds the runtime. The scan never patches it.
  ownImageOf(mappings, cast[uint](cInlineSyscallHandlerAddress()))

# THE TRAP SIGNAL'S GUARD: THE RAW SYSCALLS OF EXCLUDED IMAGES.
#
# A patched site is a trap instruction, so it is only as safe as the trap
# signal's disposition and mask (linux_trap_signal.c). The shim keeps both by
# interposing the libc calls that change them and by trapping the raw ones at
# patched sites. An image the scan excludes (`shouldTrapExcludedImageMapping`:
# another runtime under `/nix/store`, `/lib` or `/usr/lib`, or an executable
# mapping that is neither the executable nor a `.so`) could issue a raw
# `rt_sigaction` or `rt_sigprocmask` that was neither, install its own SIGTRAP
# handler or block the signal for real, and the next patched site in the
# program then ended the process (exit 139 or 132 / 133 under the shim, 0
# without).
#
# So before the first site of the program is patched, and again after every
# later scan, `ensureTrapSignalGuard`:
#   1. patches every raw syscall of every excluded image not patched yet
#      (`scanExcludedImage`), so from then on such a call traps and goes
#      through the same view as the program's own;
#   2. takes into the view whatever such an image changed before its sites
#      were patched (`ct_trapsig_resync`): a foreign real disposition becomes
#      the virtual one and the shim's handler is installed again, the calling
#      thread's real block becomes its virtual one, sa_masks are stripped and
#      SA_SIGINFO handlers go behind the stub;
#   3. before the process's first site only, reads every other thread's real
#      mask from /proc, both before step 1 and after step 2: a thread that
#      blocks the trap signal for real cannot be repaired from this one, so
#      when the first read finds one nothing is patched in this scan, the
#      excluded images included, and when only the second does (a raw block
#      made while step 1 ran) no site of the program is; either is reported
#      as event loss (`trapGuardRefusals`), and a later scan tries again.
#
# A process with no patched site is left alone: the trap signal's state can
# break nothing there, and scanning every runtime image of every compiler
# process would cost each one its start-up time and its resident set (a
# 100 MB libLLVM is read in full by the byte search).

var
  programSitePatched = false
    ## Whether a site of the program's own code (not of an excluded image)
    ## has been patched. Until then the guard has not run.
  librarySitesPatched = 0
    ## How many sites of the program's own code that lie in a shared object
    ## (not the executable, not an anonymous range) the scans have patched.
    ## The loader runs a shared object's initializers before any scan can
    ## reach its code, so each such site was live, unpatched, while they ran
    ## (`librarySitesPatchedCount`). At start-up the executable's sites count
    ## too when code of its own ran before the scan (`executableSitesLate`).
  executableSitesLate = false
    ## The executable ran an IFUNC resolver while the loader relocated it, or
    ## a pre-initializer before the shim came, so
    ## before the first scan (`inspectLibraryInitializerWindow`): the next
    ## scan counts its sites as late, as a shared object's, and clears this.
  inlineScanEpoch = 0
    ## Raised by every scan, so the guard runs at most once per scan.
  trapGuardEpoch = -1
  trapGuardVerdict = false
    ## The guard's answer for `trapGuardEpoch`: whether the program's sites
    ## may be patched.

const excludedScannedCap = 512
var
  excludedScannedStart: array[excludedScannedCap, uint]
  excludedScannedInode: array[excludedScannedCap, uint64]
  excludedScannedFirstSite: array[excludedScannedCap, uint]
    ## The first site patched in that mapping, 0 when it had none: an image
    ## unmapped and mapped again at the same address (`dlclose` then
    ## `dlopen`) holds fresh code, which no longer reads `cc` there.
  excludedScannedCount = 0
    ## Mappings of excluded images already scanned, by start and inode. A
    ## full table only costs a scan again: a scan meets the sites it patched
    ## before as `cc 05` and steps over them (`visitExcludedImageSyscalls`).
    ## Plain old data (`tests/linux/test_io_mon_shim_globals_are_static`).

const trapSignalNumber = when defined(arm): 4 else: 5
  ## SIGILL on 32-bit ARM, SIGTRAP on x86-64: the signal a patched site raises.

proc ensureTrapSignalGuard(status: var InlineSyscallPatchStatus): bool
    {.raises: [].}

var
  shimSitesRefused = 0
    ## Raw-syscall sites left unpatched because the shim itself runs through
    ## them (`ct_linux_site_forbidden`), for the loss (atomic).
  shimSitesUnverifiable = 0
    ## Sites left unpatched because the restorers could not be read (atomic).
  shimSitesReported = 0
  shimSitesUnverifiableReported = 0
  forbiddenRefreshEpoch = -1
    ## The `inlineScanEpoch` the restorers were last read for.
  shimSitesUndecided = 0
    ## Sites a visitor reached before the C runtime was found, or in the
    ## loader, the C runtime or a monitor shim: left unpatched (atomic).
  shimSitesUndecidedReported = 0

proc takeShimSitesUndecided*(): int {.raises: [].} =
  ## The sites `shimSitesUndecided` counted since the last call.
  let n = atomicLoadN(addr shimSitesUndecided, ATOMIC_SEQ_CST)
  result = n - shimSitesUndecidedReported
  shimSitesUndecidedReported = n

proc takeShimSiteRefusals*(refused, unverifiable: var int): bool
    {.raises: [].} =
  ## The sites refused since the last call (`shimSitesRefused`,
  ## `shimSitesUnverifiable`), for the loss; false when none.
  let r = atomicLoadN(addr shimSitesRefused, ATOMIC_SEQ_CST)
  let u = atomicLoadN(addr shimSitesUnverifiable, ATOMIC_SEQ_CST)
  refused = r - shimSitesReported
  unverifiable = u - shimSitesUnverifiableReported
  shimSitesReported = r
  shimSitesUnverifiableReported = u
  refused > 0 or unverifiable > 0

proc inlinePatchSiteVisitor(mapping: LinuxExecutableMapping;
                            statusPtr: ptr InlineSyscallPatchStatus;
                            programSite: bool; librarySite = false):
    proc(site: LinuxSyscallSite): bool {.closure, raises: [].} =
  ## The visitor that patches each site a scan of `mapping` finds. A site of
  ## the program's own code (`programSite`) is patched only once the trap
  ## signal's guard allows it (`ensureTrapSignalGuard`).
  # The restorers are read once per scan (and when the trap handler is
  # installed), not per mapping: 31 raw rt_sigaction calls each.
  if forbiddenRefreshEpoch != inlineScanEpoch:
    cSiteForbiddenRefresh()
    forbiddenRefreshEpoch = inlineScanEpoch
  # Every int3 write waits for the C-runtime decision (SEC-818): nothing is
  # patched before the C runtime is found, and never in the loader, the C
  # runtime or a monitor shim, whatever visitor got here.
  let decided = cRuntimeState == crsFound
  let runtimeImage = mapping.path.len > 0 and mapping.path[0] == '/' and
    mappingExemption(mapping) in {meCRuntime, meMonitorShim}
  result = proc(site: LinuxSyscallSite): bool {.closure, raises: [].} =
    if not decided or runtimeImage:
      atomicInc(shimSitesUndecided)
      return true
    if programSite and not ensureTrapSignalGuard(statusPtr[]):
      return true
    # Never a site the shim itself runs through (C note "SITES THE SHIM
    # ITSELF RUNS THROUGH"): left unpatched and reported as a loss.
    let forbidden = cSiteForbidden(culong(site.address))
    if forbidden != 0:
      if forbidden < 0:
        atomicInc(shimSitesUnverifiable)
      else:
        atomicInc(shimSitesRefused)
      return true
    # An entry in the site registry first (C note "A PATCHED SITE MUST BE IN
    # THE REGISTRY"): the trap handler takes only a recorded site, so an
    # `int3` missing from the registry would kill the process, or run the
    # rest of the patched instruction as other code, the first time it runs.
    # An address already recorded is patched into its own entry (its code
    # may be new: a library reloaded at the same base). Any other site needs
    # a new entry; one no entry can be reserved for stays unpatched, and the
    # full registry is flagged and reported as a loss
    # (`recordInlineSyscallCoverage`).
    let known = cInlineSyscallSiteEntry(culong(site.address))
    var entry = known
    if known < 0:
      entry = cInlineSyscallReserveSite()
      if entry < 0:
        return true
    # Published before the `int3` is written, so another thread that runs the
    # site the moment it lands finds it, with the tail of the code now at the
    # address (a recorded address is re-published: its code may be new, and
    # its saved tail must be the new code's before the new `int3` can trap).
    # It stays published whatever the write does: bytes still `0f 05` never
    # trap, and another thread may already have patched the site through
    # this entry.
    cInlineSyscallPublishSite(entry, culong(site.address),
                              culong(mapping.stop))
    let tx = installInt3SyscallPatchTransaction(cast[pointer](site.address))
    if tx.diagnostic == lrsOk and tx.patchLive:
      inc statusPtr[].patchedSites
      if programSite:
        programSitePatched = true
        if librarySite:
          # Atomic: another thread's report reads it
          # (`librarySitesPatchedCount`) while this scan runs.
          atomicInc(librarySitesPatched)
    elif statusPtr[].firstPatchDiagnostic == lrsOk:
      statusPtr[].firstPatchDiagnostic = tx.diagnostic
      statusPtr[].firstPatchStage = tx.stage
      statusPtr[].firstPatchErrno = tx.osErrno
      statusPtr[].firstPatchAddress = site.address
    true

proc patchInlineSyscallMapping(mapping: LinuxExecutableMapping;
                               status: var InlineSyscallPatchStatus;
                               programSite = true; librarySite = false)
    {.raises: [].} =
  noteThumbCapableMapping(mapping, status)
  let statusPtr = addr status
  let patchSite = inlinePatchSiteVisitor(mapping, statusPtr, programSite,
                                         librarySite)
  if mapping.path.len == 0 or mapping.path[0] != '/':
    # An anonymous (JIT) range has no image to consult; the caller established
    # through the mmap wrapper that the program created it as code.
    when defined(amd64):
      if mapping.readable and mapping.executable:
        visitAroundOwnPatches(mapping.start, mapping.stop, patchSite)
    else:
      visitLinuxExecutableMappingSyscalls(mapping, patchSite)
    return
  # A file-backed mapping is scanned only over the image's executable
  # sections. The rest of an `R E` segment can be read-only data -- BOLT and
  # `-z noseparate-code` place `.rodata`/`.eh_frame` there -- and the linear
  # decoder cannot tell a jump-table entry that happens to read `0f 05` from a
  # `syscall`; patching one corrupted the table and killed rustc 1.94.0 with
  # SIGILL. See `linux_image_code_ranges` for the ELF facts. No table, no scan:
  # the gap is reported as event loss (`emitUnscannedImagesLoss`).
  when defined(linux) and defined(amd64):
    if siteTableView.base != nil:
      # Same section table, read through the same calls, plus the identity of
      # the file it came from: a table is served only for that file, and only
      # when its ranges, its identity and the untouched code pages show that
      # memory holds the bytes the table was computed from
      # (`serveSitesFromTable`). Anything else falls through to the decode.
      let probed = imageCodeRangesWithIdentity(mapping)
      if probed.ranges.diagnostic != licrOk:
        noteUnscannedImage(mapping, probed.ranges, status)
        return
      if probed.statOk and serveSitesFromTable(siteTableView, mapping,
          probed.st, probed.ranges.ranges, patchSite):
        inc status.tableServedMappings
        return
      for r in probed.ranges.ranges:
        visitAroundOwnPatches(r.start, r.stop, patchSite)
      return
  let ranges = linuxImageCodeRanges(mapping)
  if ranges.diagnostic != licrOk:
    noteUnscannedImage(mapping, ranges, status)
    return
  for r in ranges.ranges:
    visitAroundOwnPatches(r.start, r.stop, patchSite)

proc excludedImageScanned(mapping: LinuxExecutableMapping): int
    {.raises: [].} =
  ## The slot recording `mapping` as scanned, -1 when it is not (or no
  ## longer holds the code that was scanned).
  for i in 0 ..< excludedScannedCount:
    if excludedScannedStart[i] != mapping.start or
        excludedScannedInode[i] != mapping.inode:
      continue
    let first = excludedScannedFirstSite[i]
    if first != 0 and first >= mapping.start and first < mapping.stop and
        cast[ptr byte](first)[] != linuxInt3Opcode:
      return -1 - i                 # mapped again: scan it, reuse the slot
    return i
  -1 - excludedScannedCount

proc scanExcludedImage(mapping: LinuxExecutableMapping;
                       status: var InlineSyscallPatchStatus) {.raises: [].} =
  ## Patch every raw syscall of an excluded image's mapping. On x86-64 only
  ## the code around each `0f 05` pair is decoded, from the start of its
  ## function (`visitExcludedImageSyscalls`); a 32-bit ARM `svc #0` is a
  ## fixed word, so the mapping is scanned as the program's are, with the
  ## same Thumb limit (`noteThumbCapableMapping`). An image whose section
  ## table cannot be read is reported as unscanned, as for the program's.
  let slot = excludedImageScanned(mapping)
  if slot >= 0:
    return
  let before = cInlineSyscallSiteCount()
  when defined(amd64):
    let ranges = linuxImageCodeRanges(mapping)
    if ranges.diagnostic != licrOk:
      noteUnscannedImage(mapping, ranges, status)
    else:
      let patchSite = inlinePatchSiteVisitor(mapping, addr status, false)
      let functionStart: FunctionStartLookup =
        proc(address, floor: uint): uint {.closure, raises: [].} =
          uint(cFunctionStart(culong(address), culong(floor)))
      let patchedSite: PatchedSiteLookup =
        proc(address: uint): bool {.closure, raises: [].} =
          cInlineSyscallSiteKnown(culong(address)) != 0
      for r in ranges.ranges:
        visitExcludedImageSyscalls(r.start, r.stop, functionStart, patchedSite,
                                   patchSite)
  else:
    patchInlineSyscallMapping(mapping, status, programSite = false)
  inc status.excludedImagesScanned
  let after = cInlineSyscallSiteCount()
  let first = if after > before: uint(cInlineSyscallSiteAt(before)) else: 0'u
  let index = -1 - slot
  if index < excludedScannedCap:
    excludedScannedStart[index] = mapping.start
    excludedScannedInode[index] = mapping.inode
    excludedScannedFirstSite[index] = first
    if index == excludedScannedCount:
      inc excludedScannedCount

proc locateListedCRuntimeFromFiles*() {.raises: [].} =
  ## `locateListedCRuntime` without the loader, for a shim that runs before
  ## the C runtime is initialised (C note "NO LOADER CALL THAT NAMES A FILE
  ## BEFORE THE C RUNTIME IS INITIALISED"): for each plain listed entry, the
  ## functions its own file defines for `CRuntimeAnchorSymbols`, at the
  ## executable mapping of that file. As there, only candidates.
  for i in 0 ..< listedImageCount:
    listedCandidatesKnown[i] = false
  if not procViewHolds():
    return
  let mappings = verifiedExecutableMappings()
  if procViewDistrustedNow() or mappings.diagnostic != lrsOk:
    return
  for mapping in mappings.mappings:
    var m: MapsIdentity
    var id, listed: ImageIdentity
    if not mapsIdentity(mapping, m) or m.inode == 0 or
        not mappedFileIdentity(mapping, m, id) or
        not listedMatch(m, id, cstring(mapping.path), listed) or
        listed.monitorShim:
      continue
    let i = int(listed.listedIndex)
    if i < 0 or i >= listedImageCount or listedCandidatesKnown[i]:
      continue
    var all = true
    for which, name in CRuntimeAnchorSymbols:
      let address = linuxMappedElfFunction(cstring(mapping.path),
        cuint(m.major), cuint(m.minor), culonglong(m.inode),
        culong(mapping.start), culong(mapping.stop), culong(mapping.offset),
        cstring(name), 0)
      if uint(address) < mapping.start or uint(address) >= mapping.stop:
        all = false
        break
      listedCandidates[i][which] = address
    listedCandidatesKnown[i] = all

proc scanExcludedImages(status: var InlineSyscallPatchStatus) {.raises: [].} =
  ## Patch the raw syscalls of every excluded image mapped now and not
  ## scanned before.
  if not procViewHolds():
    return
  let executablePath = currentExecutablePath()
  let mappings = verifiedExecutableMappings()
  if procViewDistrustedNow():
    return
  if mappings.diagnostic != lrsOk:
    status.scanDiagnostic = mappings.diagnostic
    return
  let own = runtimeOwnImageOf(mappings.mappings)
  noteCRuntimeImages(mappings.mappings, mappings.view)
  for mapping in coalesceSplitImageMappings(mappings.mappings):
    if shouldTrapExcludedImageMapping(mapping, executablePath, own,
                                      mappingExemption(mapping)):
      scanExcludedImage(mapping, status)

proc otherThreadBlockingTrapSignal(): cint {.raises: [].} =
  ## A thread of this process, other than the caller, whose real signal mask
  ## blocks the trap signal (`SigBlk` in /proc/self/task/<tid>/status,
  ## https://man7.org/linux/man-pages/man5/proc_pid_status.5.html); 0 when
  ## there is none, or when /proc cannot tell.
  var self = ""
  try:
    self = expandSymlink("/proc/thread-self").extractFilename
  except CatchableError:
    discard
  try:
    for kind, path in walkDir("/proc/self/task"):
      let tid = path.extractFilename
      if tid == self:
        continue
      var text = ""
      try:
        text = readFile(path / "status")
      except CatchableError:
        continue                    # the thread has exited
      let at = text.find("\nSigBlk:")
      if at < 0:
        continue
      var i = at + len("\nSigBlk:")
      while i < text.len and text[i] in {' ', '\t'}:
        inc i
      var j = i
      while j < text.len and text[j] in HexDigits:
        inc j
      if j == i:
        continue
      let mask = fromHex[uint64](text[i ..< j])
      if ((mask shr (trapSignalNumber - 1)) and 1'u64) == 1'u64:
        return cint(parseInt(tid))
  except CatchableError:
    discard
  0

proc ensureTrapSignalGuard(status: var InlineSyscallPatchStatus): bool
    {.raises: [].} =
  ## Whether the program's sites may be patched in this scan; run before the
  ## first one and after every scan of a process that has one (see "THE TRAP
  ## SIGNAL'S GUARD" above).
  if trapGuardEpoch == inlineScanEpoch:
    return trapGuardVerdict
  trapGuardEpoch = inlineScanEpoch
  proc refused(status: var InlineSyscallPatchStatus): bool {.raises: [].} =
    let blocked = otherThreadBlockingTrapSignal()
    if blocked == 0:
      return false
    inc status.trapGuardRefusals
    if status.trapGuardBlockedTid == 0:
      status.trapGuardBlockedTid = blocked
    trapGuardVerdict = false
    true
  # Before the first site, the other threads' masks are read before anything
  # is patched, the excluded images included: a thread that blocks the trap
  # signal for real dies at any site it reaches, a site of such an image as
  # much as one of the program's.
  if not programSitePatched and refused(status):
    return false
  scanExcludedImages(status)
  cTrapSignalResync()
  # And again once the excluded images are patched: until then a raw call in
  # one of them could still block the signal on another thread, and from then
  # on such a call traps. A block made in that interval leaves the excluded
  # images patched; only the program's sites can still be held back.
  if not programSitePatched and refused(status):
    return false
  trapGuardVerdict = true
  true

proc installInlineSyscallPatches*(): InlineSyscallPatchStatus {.raises: [].}

proc patchOwnedAnonymousInlineSyscallRange(start, stop: uint;
                                           status: var InlineSyscallPatchStatus)
    {.raises: [].} =
  if stop <= start:
    return
  let span = stop - start
  if span > uint(linuxInlineAnonScanMaxBytes):
    if status.firstPatchDiagnostic == lrsOk:
      status.firstPatchDiagnostic = lrsInvalidArgument
      status.firstPatchStage = lpsNone
      status.firstPatchAddress = start
    return
  let mapping = LinuxExecutableMapping(
    start: start,
    stop: stop,
    readable: true,
    writable: false,
    executable: true,
    privateMapping: true,
    path: "")
  patchInlineSyscallMapping(mapping, status)

proc scanInlineSyscallPatchesForOwnedAnonymousRange*(start: pointer;
                                                     length: csize_t):
    InlineSyscallPatchStatus {.raises: [].} =
  ## Incremental JIT/anonymous scan for ranges whose ownership was established
  ## through io-mon's mmap wrapper. The startup installer owns handler setup.
  if length < 3:
    return inlineSyscallPatchStatus
  if not inlineSyscallPatchAttempted:
    discard installInlineSyscallPatches()
  var status = inlineSyscallPatchStatus
  if not status.handlerInstalled or status.scanDiagnostic != lrsOk:
    return status
  let rangeStart = cast[uint](start)
  let rangeStop = rangeStart + uint(length)
  inc inlineScanEpoch
  patchOwnedAnonymousInlineSyscallRange(rangeStart, rangeStop, status)
  status.patchedSites = int(cInlineSyscallSiteCount())
  if cInlineSyscallOverflowed() != 0 and status.firstPatchDiagnostic == lrsOk:
    status.firstPatchDiagnostic = lrsInvalidArgument
  inlineSyscallPatchStatus = status
  status

proc scanInlineSyscallPatchesForTrackedMprotectRange*(start: pointer;
                                                      length: csize_t):
    InlineSyscallPatchStatus {.raises: [].} =
  ## Scan only live anonymous/private executable map entries that overlap a
  ## range previously created through the mmap wrapper.
  if length < 3:
    return inlineSyscallPatchStatus
  if not inlineSyscallPatchAttempted:
    discard installInlineSyscallPatches()
  var status = inlineSyscallPatchStatus
  if not status.handlerInstalled or status.scanDiagnostic != lrsOk:
    return status
  let requestedStart = cast[uint](start)
  let requestedStop = requestedStart + uint(length)
  inc inlineScanEpoch
  # Snapshot the intersecting tracked ranges under the lock, then
  # release the lock before the (potentially slow, procfs-reading) mapping
  # enumeration + patch loop.
  #
  # The snapshot used to be a 64 KiB stack array, which overflowed any host
  # thread with a stack of 64 KiB or less inside its mprotect hook. It cannot
  # use the lock-guarded `anonymousRangeScratch` either, because it must
  # outlive the lock. So it is sized exactly and taken from the C heap:
  # count under the lock, allocate OUTSIDE it (an allocation can mmap, and the
  # mmap hook takes `anonymousRangeLock`), then fill under the lock again.
  #
  # The table may change in between, and the snapshot must still be ONE
  # consistent view of it: a concurrent munmap of the middle of a tracked
  # range splits it in two, so the count can GROW with no new mmap behind it,
  # and a fill capped at the old count would silently skip the second half of
  # a range this mprotect made executable. So the fill re-counts under the
  # lock and, when the allocation is too small, retries with the new count. A
  # table that keeps outgrowing the allocation (or an allocation failure) is
  # reported as a scan failure for this call (the caller records the loss)
  # without poisoning the cached status for later calls. This path already
  # allocates (`enumerateLinuxExecutableMappings` returns a seq), so the heap
  # adds no new hazard.
  const maxSnapshotAttempts = 4
  var wanted = 0
  acquire(anonymousRangeLock)
  try:
    for idx in 0 ..< anonymousExecutableRangeCount:
      let r = anonymousExecutableRanges[idx]
      if rangesIntersect(requestedStart, requestedStop, r.start, r.stop):
        inc wanted
  finally:
    release(anonymousRangeLock)
  if wanted == 0:
    return status
  var tracked: ptr UncheckedArray[AnonymousExecutableRange] = nil
  var trackedCount = 0
  for _ in 0 ..< maxSnapshotAttempts:
    tracked = cast[ptr UncheckedArray[AnonymousExecutableRange]](
      c_calloc(csize_t(wanted), csize_t(sizeof(AnonymousExecutableRange))))
    if tracked == nil:
      break
    var present = 0
    trackedCount = 0
    acquire(anonymousRangeLock)
    try:
      for idx in 0 ..< anonymousExecutableRangeCount:
        let r = anonymousExecutableRanges[idx]
        if rangesIntersect(requestedStart, requestedStop, r.start, r.stop):
          if present < wanted:
            tracked[present] = AnonymousExecutableRange(
              start: max(requestedStart, r.start),
              stop: min(requestedStop, r.stop))
          inc present
    finally:
      release(anonymousRangeLock)
    if present <= wanted:
      trackedCount = present
      break
    # Outgrown since the count: free, resize, and take the snapshot again.
    c_free(tracked)
    tracked = nil
    wanted = present
  if tracked == nil:
    status.scanDiagnostic = lrsInvalidArgument
    return status
  defer: c_free(tracked)
  if trackedCount == 0:
    return status
  let mappings =
    try:
      enumerateLinuxExecutableMappings()
    except CatchableError:
      (diagnostic: lrsInvalidArgument, mappings: newSeq[LinuxExecutableMapping]())
  status.scanDiagnostic = mappings.diagnostic
  if mappings.diagnostic != lrsOk:
    inlineSyscallPatchStatus = status
    return status
  for mapping in mappings.mappings:
    if not mappingLooksOwnedAnonymousExecutable(mapping):
      continue
    for ti in 0 ..< trackedCount:
      let owned = tracked[ti]
      if not rangesIntersect(mapping.start, mapping.stop, owned.start, owned.stop):
        continue
      patchOwnedAnonymousInlineSyscallRange(
        max(mapping.start, owned.start),
        min(mapping.stop, owned.stop),
        status)
  status.patchedSites = int(cInlineSyscallSiteCount())
  if cInlineSyscallOverflowed() != 0 and status.firstPatchDiagnostic == lrsOk:
    status.firstPatchDiagnostic = lrsInvalidArgument
  inlineSyscallPatchStatus = status
  status

# `patchLibcExitFamilySyscalls` was removed as a real
# regression. See the note at the (former) call site in
# `installInlineSyscallPatches` below.

proc runtimeOwnImage(mappings: openArray[LinuxExecutableMapping]): OwnImage
    {.raises: [].} =
  runtimeOwnImageOf(mappings)

proc installInlineSyscallPatches*(): InlineSyscallPatchStatus {.raises: [].} =
  if inlineSyscallPatchAttempted:
    return inlineSyscallPatchStatus
  inlineSyscallPatchAttempted = true
  var status = InlineSyscallPatchStatus(
    attempted: true,
    scanDiagnostic: linuxRawSyscallSupported(),
    installDiagnostic: lrsInvalidArgument,
    firstPatchDiagnostic: lrsOk,
    firstPatchStage: lpsNone)
  if status.scanDiagnostic != lrsOk:
    inlineSyscallPatchStatus = status
    return status

  cInlineSyscallReset()
  let handler = cInlineSyscallHandlerAddress()
  if handler == nil:
    status.installDiagnostic = lrsInvalidArgument
    inlineSyscallPatchStatus = status
    return status
  # The trap signal stays the shim's for the life of the image: the
  # disposition and mask in place now become the program's virtual ones, the
  # handler is installed SA_ONSTACK | SA_NODEFER (Go runs foreign handlers on
  # its 32 KiB signal stack; a site reached from a program handler the shim
  # calls must not find the signal blocked), and from then on every change
  # the program makes to either is kept virtual (linux_trap_signal.c).
  cTrapSignalActivate(handler)
  status.installDiagnostic = installLinuxSigtrapHandler(handler,
    cTrapSignalHandlerFlags())
  status.handlerInstalled = status.installDiagnostic == lrsOk
  if status.handlerInstalled:
    cTrapSignalInstalled()
    # Its restorer is one the site guard must know before the next site:
    # read once the handler is in place.
    cSiteForbiddenRefresh()
  if not status.handlerInstalled:
    inlineSyscallPatchStatus = status
    return status

  if not procViewHolds():
    # The view cannot back an exemption: patch nothing; the shim reports
    # the loss (`takeProcViewReport`).
    inlineSyscallPatchStatus = status
    return status
  let executablePath = currentExecutablePath()
  let mappings = verifiedExecutableMappings()
  if procViewDistrustedNow():
    inlineSyscallPatchStatus = status
    return status
  status.scanDiagnostic = mappings.diagnostic
  if mappings.diagnostic != lrsOk:
    inlineSyscallPatchStatus = status
    return status

  let own = runtimeOwnImage(mappings.mappings)
  noteCRuntimeImages(mappings.mappings, mappings.view)
  let executableMapping = executableMappingOf(mappings.view)
  if cRuntimeUnidentifiable():
    # Patching the real C runtime would break the shim's own calls, and it
    # cannot be told from the program's images: patch nothing; the shim
    # reports the loss (`takeCRuntimeUnidentifiableReport`).
    inlineSyscallPatchStatus = status
    return status
  inc inlineScanEpoch
  let executableLate = executableSitesLate
  executableSitesLate = false
  for mapping in coalesceSplitImageMappings(mappings.mappings):
    if not shouldPatchInlineSyscallMapping(mapping, executablePath, own,
                                           mappingExemption(mapping)):
      continue
    let library = isLibraryImageMapping(mapping, executableMapping)
    # The executable's own file (by its device and inode, as
    # `isLibraryImageMapping` tells it), when it ran a resolver.
    let executable = executableLate and executableMapping.inode != 0 and
      mapping.inode == executableMapping.inode and
      mapping.device == executableMapping.device
    patchInlineSyscallMapping(mapping, status,
      librarySite = library or executable)
  # A scan that patched no site of the program can still have mapped an
  # excluded image, whose raw syscalls the sites patched before must be
  # protected from.
  if programSitePatched:
    discard ensureTrapSignalGuard(status)
  # REVERTED: the targeted INT3 patch on libc's
  # `_exit` / `_Exit` inline syscalls caused clang to die with SIGTRAP
  # (WIFSIGNALED, exit code 128+5) on its LLVM crash-handler path, which
  # calls `_exit(N)` from within an already-active SIGSEGV handler
  # (nested signal delivery). The nested SIGTRAP was NOT dispatched by
  # our handler on all pixman `cc` invocations — clang exited with the
  # raw signal, breaking every Nim provider compile. Reproduced 24
  # crashes per pixman build with that patch against the pixman
  # workload on WSL; confirmed as the regression by testing the build
  # without it in the same environment (zero clang crashes).
  #
  # The patch was defensive — it targeted an escape class already known
  # NOT to account for the 182-event kill-before-flush residual. Attribution
  # with `IO_MON_KILL_DIAG_DEEP=1` put the residual in a DIFFERENT class
  # (parent-driven SIGKILL of bash+cc children from nim's parallel-compile
  # driver). So the patch is retired: it
  # never closed any real escape and it broke every clang invocation.
  #
  # The SIGTRAP-flush wiring in
  # `ct_linux_inline_syscall_sigtrap_handler` stays — it correctly
  # handles inline-asm `syscall #exit_group` from USER-CODE mappings
  # (tests/linux/test_io_mon_linux_inline_asm_exit_group.nim regression
  # test still passes). The gap being retired is only the libc-
  # symbol-targeted variant.
  status.patchedSites = int(cInlineSyscallSiteCount())
  if cInlineSyscallOverflowed() != 0 and status.firstPatchDiagnostic == lrsOk:
    status.firstPatchDiagnostic = lrsInvalidArgument
  inlineSyscallPatchStatus = status
  status

proc scanInlineSyscallPatchesForNewMappings*(): InlineSyscallPatchStatus
    {.raises: [].} =
  ## Incremental post-loader scan. The startup installer owns handler setup and
  ## event-buffer initialization; this pass must not reset either, because a
  ## dlopen hook can run after earlier inline raw syscalls have already trapped.
  if not inlineSyscallPatchAttempted:
    return installInlineSyscallPatches()
  var status = inlineSyscallPatchStatus
  if not status.handlerInstalled or status.scanDiagnostic != lrsOk:
    return status
  if not procViewHolds():
    # The view cannot back an exemption: patch nothing; the shim reports
    # the loss (`takeProcViewReport`).
    inlineSyscallPatchStatus = status
    return status
  let executablePath = currentExecutablePath()
  let mappings = verifiedExecutableMappings()
  if procViewDistrustedNow():
    inlineSyscallPatchStatus = status
    return status
  status.scanDiagnostic = mappings.diagnostic
  if mappings.diagnostic != lrsOk:
    inlineSyscallPatchStatus = status
    return status
  let own = runtimeOwnImage(mappings.mappings)
  noteCRuntimeImages(mappings.mappings, mappings.view)
  let executableMapping = executableMappingOf(mappings.view)
  if cRuntimeUnidentifiable():
    # Patching the real C runtime would break the shim's own calls, and it
    # cannot be told from the program's images: patch nothing; the shim
    # reports the loss (`takeCRuntimeUnidentifiableReport`).
    inlineSyscallPatchStatus = status
    return status
  inc inlineScanEpoch
  let executableLate = executableSitesLate
  executableSitesLate = false
  for mapping in coalesceSplitImageMappings(mappings.mappings):
    if not shouldPatchInlineSyscallMapping(mapping, executablePath, own,
                                           mappingExemption(mapping)):
      continue
    let library = isLibraryImageMapping(mapping, executableMapping)
    # The executable's own file (by its device and inode, as
    # `isLibraryImageMapping` tells it), when it ran a resolver.
    let executable = executableLate and executableMapping.inode != 0 and
      mapping.inode == executableMapping.inode and
      mapping.device == executableMapping.device
    patchInlineSyscallMapping(mapping, status,
      librarySite = library or executable)
  # A scan that patched no site of the program can still have mapped an
  # excluded image, whose raw syscalls the sites patched before must be
  # protected from.
  if programSitePatched:
    discard ensureTrapSignalGuard(status)
  status.patchedSites = int(cInlineSyscallSiteCount())
  if cInlineSyscallOverflowed() != 0 and status.firstPatchDiagnostic == lrsOk:
    status.firstPatchDiagnostic = lrsInvalidArgument
  inlineSyscallPatchStatus = status
  status

proc inlineSyscallPatchInstallStatus*(): InlineSyscallPatchStatus {.raises: [].} =
  inlineSyscallPatchStatus

proc librarySitesPatchedCount*(): int {.raises: [].} =
  ## How many raw-syscall sites in shared objects the scans have patched so
  ## far (`librarySitesPatched`). A scan that raises it found code that the
  ## loader had already let run: the object's initializers ran before the
  ## scan, with that code's raw syscalls untrapped
  ## (`libraryInitializersMayReachCount` says whether one could reach them).
  atomicLoadN(addr librarySitesPatched, ATOMIC_SEQ_CST)

# INITIALIZERS THAT RAN BEFORE A SCAN.
#
# A scan reaches a shared object's code only after the loader has run the
# object's initializers, so its raw syscall sites were live, unpatched, while
# they ran (`librarySitesPatched`). That matters only when one of those
# initializers could have reached a site: one the program supplied, not the
# toolchain's `_init` or `frame_dummy`
# (`linux_library_initializers.judgeInitializers`). Any object in the window
# counts, whether or not it has sites itself: one library's constructor can
# call another library's raw syscall. The launcher-vouched runtime (the loader
# and C runtime, the monitor shims, the listed objects, decided by identity:
# `mappingExemption`) is left out; every other object is weighed, whatever
# its path.
#
# PAIRING. Each loader call the shim interposes runs: inspect (just before
# forwarding the call), the call, inspect, scan, inspect, verdict
# (`weighLateLibrarySites`). An object the inspection before the scan finds
# was mapped before the scan read the process's mappings, so the scan
# patches its sites and the verdict weighs them against its initializers in
# the same call: that window's verdict is taken once, and a site a later
# scan patches was trapped while those initializers ran. An object only the
# inspection after the scan finds joined the link map while the scan ran (a
# load by another thread the shim did not interpose, such as libc's own);
# its sites may be patched by this scan or a later one, so its verdict stays
# pending until a loss is reported. When two interposed loader calls ever
# overlap (two threads, or a constructor's nested `dlopen`), one thread's
# scan can patch and count the sites of an object another thread's
# inspection has not yet weighed, so from then on the verdict pairs any late
# site with any initializer that may reach one, in either order
# (`concurrentLoads`).

const initializerDetailCap = 512
var
  libraryInitializersMayReach = 0
    ## How many objects, over the windows inspected before a scan, had an
    ## initializer that may reach a raw syscall site
    ## (`libraryInitializersMayReachCount`).
  libraryInitializersPending = 0
    ## Likewise for the objects found only after a scan: weighed against
    ## every later late site until a loss is reported.
  librarySitesWeighed = 0
    ## `librarySitesPatched` as of the last verdict.
  libraryInitializersWeighed = 0
    ## `libraryInitializersMayReach` as of the last verdict.
  libraryInitializersPendingWeighed = 0
    ## `libraryInitializersPending` as of the last loss reported.
  libraryInitializerDetail: array[initializerDetailCap, char]
  libraryInitializerDetailLen = 0
    ## The first such object since a loss last took it, for the loss record.
    ## All of the above are plain data, written and read only under the
    ## window's mutex (`lockLibraryInitializerWindow`); the two counts are
    ## also atomic, for `libraryInitializersMayReachCount`.

proc noteInitializerMayReach(afterScan: bool; detail: string) {.raises: [].} =
  ## Called with the window's mutex held.
  if afterScan:
    atomicInc(libraryInitializersPending)
  else:
    atomicInc(libraryInitializersMayReach)
  if libraryInitializerDetailLen == 0:
    let n = min(detail.len, initializerDetailCap)
    for i in 0 ..< n:
      libraryInitializerDetail[i] = detail[i]
    libraryInitializerDetailLen = n

proc inspectLibraryInitializerWindow*(afterScan = false;
    startupUninitialized = false) {.raises: [].} =
  ## Inspect the initializers of every object that joined the link map since
  ## the previous call: the start-up closure on the first call, then what each
  ## `dlopen` or `dlmopen` added. The shim calls it just before forwarding a
  ## `dlopen`, so that an object reloaded at the same address is in the window
  ## of the call that reloaded it; before each scan that can patch those
  ## objects; and after it (`afterScan`), for an object that joined while the
  ## scan ran (see PAIRING above).
  ##
  ## `startupUninitialized`: the shim was initialised before the start-up
  ## closure's other objects (linux_preload.nim, "THE FIRST INITIALIZER"), so
  ## the initializers of the objects in this window have not run and are not
  ## weighed. Their IFUNC resolvers ran while the loader relocated them, and
  ## an object that itself asks to be initialised first may have run before
  ## the shim, so both still are.
  ##
  ## The verdict on every object the snapshot took is recorded before the
  ## window's mutex is released: another thread's inspection, which then
  ## finds those objects already seen, can rely on the counts holding them.
  lockLibraryInitializerWindow()
  defer: unlockLibraryInitializerWindow()
  let window = takeLibraryInitializerWindow()
  if window.overflowed:
    noteInitializerMayReach(afterScan, "the link map is larger than the shim's " &
      "snapshot of it, so the objects whose initializers ran are unknown")
    return
  if window.objects.len == 0:
    return
  # Which objects are the launcher-vouched runtime is decided by identity,
  # from the verified view (`mappingExemption`), as the scan decides it; a
  # view that does not hold patches nothing, so there are no late sites.
  if not procViewHolds():
    return
  let mappings = verifiedExecutableMappings()
  if procViewDistrustedNow():
    return
  noteCRuntimeImages(mappings.mappings, mappings.view)
  let executableMapping = executableMappingOf(mappings.view)
  let own = runtimeOwnImageOf(mappings.mappings)
  for o in window.objects:
    let main = o.name.len == 0
    # More initializers than the tables hold says nothing against an object
    # none of whose initializers has run: only its identity, its resolvers and
    # its own request to run first are weighed then, and none needs the list.
    let uncounted = startupUninitialized and o.flags == initializersNotListed
    if o.flags != 0 and not main and not uncounted:
      # Its entries could not be read, or one lies outside its own code, so
      # no mapping of it can be trusted to say which file it is; no name
      # exempts it (SEC-747).
      noteInitializerMayReach(afterScan, o.name & ": " & flagsText(o.flags))
      continue
    # The mapping that holds the object's code: where its first initializer
    # lies (every entry lies in its own executable segments), else its first
    # executable segment (its IFUNC resolvers are weighed too).
    let hasEntries = not main and o.entries.len > 0
    if not hasEntries and not o.hasCode:
      continue
    let probe = if hasEntries: o.bias + uint(o.entries[0].vaddr)
                else: o.bias + uint(o.codeVaddr)
    var found = false
    var mapping: LinuxExecutableMapping
    for m in mappings.mappings:
      if probe >= m.start and probe < m.stop:
        mapping = m
        found = true
        break
    if not found:
      # Code in no file mapping (the kernel's vDSO) has no file to hold a
      # resolver; initializers there are another matter.
      if hasEntries:
        noteInitializerMayReach(afterScan, o.name &
          ": its initializers are not in an executable mapping")
      continue
    if isOwnImageMapping(mapping, own):
      continue
    # The launcher-vouched runtime, by identity: the loader and C runtime,
    # the monitor shims and the listed objects. Their raw syscalls are not
    # what the capture monitors (a listed object's are patched only to keep
    # the trap signal safe, and are not counted as late sites), so their
    # initializers and resolvers are not weighed. Every other object is,
    # whatever its path.
    if mappingExemption(mapping) in {meCRuntime, meMonitorShim, meListed}:
      continue
    # The executable, by identity (its mapping at AT_PHDR in the same view),
    # never by path. Its initializers run after the shim's own, but its IFUNC
    # resolvers ran while the loader relocated it, before the first scan, so
    # at start-up its own sites then count as late (`executableSitesLate`).
    # So do its pre-initializers', unless the shim came before them: the
    # toolchain supplies none, so each is the program's.
    if not isLibraryImageMapping(mapping, executableMapping):
      if main and not afterScan:
        let resolvers = judgeMappedResolvers(mapping.path, mapping.device,
                                             mapping.inode, o.bias, o.image)
        if not resolvers.toolchainOnly:
          noteInitializerMayReach(afterScan, "the executable: " &
                                  resolvers.detail)
          executableSitesLate = true
        elif o.hasPreinit and not startupUninitialized:
          noteInitializerMayReach(afterScan, "the executable: it has " &
            "functions in DT_PREINIT_ARRAY, which ran before the shim")
          executableSitesLate = true
      continue
    let judged =
      if startupUninitialized:
        judgeInitFirst(mapping.path, mapping.inode, mapping.device)
      else:
        judgeInitializers(mapping.path, mapping.inode, o.entries,
                          mapping.device)
    if not judged.toolchainOnly:
      noteInitializerMayReach(afterScan, judged.detail)
      continue
    let resolvers = judgeMappedResolvers(mapping.path, mapping.device,
                                         mapping.inode, o.bias, o.image)
    if not resolvers.toolchainOnly:
      noteInitializerMayReach(afterScan, resolvers.detail)

proc libraryInitializersMayReachCount*(): int {.raises: [].} =
  ## How many objects in the windows inspected so far had an initializer
  ## that may reach a raw syscall site (`inspectLibraryInitializerWindow`).
  atomicLoadN(addr libraryInitializersMayReach, ATOMIC_SEQ_CST) +
    atomicLoadN(addr libraryInitializersPending, ATOMIC_SEQ_CST)

type
  LateLibrarySitesVerdict* = object
    loss*: bool
      ## Whether late-patched library sites may have run under an
      ## initializer the toolchain did not supply.
    sites*: int
      ## Library sites patched since the previous verdict.
    initializers*: int
      ## Objects with such an initializer weighed by this verdict.
    detail*: string
      ## The first such object, described.

proc weighLateLibrarySites*(concurrentLoads: bool): LateLibrarySitesVerdict
    {.raises: [].} =
  ## The verdict on the library sites the scans patched since the previous
  ## verdict, against the initializers inspected (see PAIRING above).
  ## `concurrentLoads`: interposed loader calls have overlapped, so the
  ## order between a site's patch and an initializer's inspection is not
  ## known, and any late site is paired with any such initializer.
  lockLibraryInitializerWindow()
  defer: unlockLibraryInitializerWindow()
  let sites = atomicLoadN(addr librarySitesPatched, ATOMIC_SEQ_CST)
  let reaching = atomicLoadN(addr libraryInitializersMayReach, ATOMIC_SEQ_CST)
  let pending = atomicLoadN(addr libraryInitializersPending, ATOMIC_SEQ_CST)
  let freshSites = sites - librarySitesWeighed
  let freshReaching = reaching - libraryInitializersWeighed
  let freshPending = pending - libraryInitializersPendingWeighed
  librarySitesWeighed = sites
  libraryInitializersWeighed = reaching
  result.loss =
    if concurrentLoads:
      (freshSites > 0 or freshReaching > 0 or freshPending > 0) and
        sites > 0 and reaching + pending > 0
    else:
      freshSites > 0 and (freshReaching > 0 or freshPending > 0)
  if not result.loss:
    if freshPending <= 0:
      # Nothing still pending: the detail named an object this verdict has
      # settled, not one a later loss should name.
      libraryInitializerDetailLen = 0
    return
  libraryInitializersPendingWeighed = pending
  result.sites = max(freshSites, 0)
  result.initializers = max(freshReaching, 0) + max(freshPending, 0)
  result.detail = newString(libraryInitializerDetailLen)
  for i in 0 ..< libraryInitializerDetailLen:
    result.detail[i] = libraryInitializerDetail[i]
  libraryInitializerDetailLen = 0

proc libraryInitializerLockFree*(): bool {.raises: [].} =
  ## In a fork child: whether no parent thread held the initializer window's
  ## mutex at the fork (`libraryInitializerWindowLockFree`).
  libraryInitializerWindowLockFree()

when defined(ioMonShimForkLockTest):
  proc libraryInitializerTestHoldLock*(hold: bool) {.raises: [].} =
    ## Test-only (`-d:ioMonShimForkLockTest`): take or give back the
    ## initializer window's mutex on the calling thread.
    libraryInitializerWindowTestHoldLock(hold)

proc inlineSyscallTrapCount*(): int {.raises: [].} =
  int(cInlineSyscallTrapCount())

proc inlineSyscallFailureCount*(): int {.raises: [].} =
  int(cInlineSyscallFailureCount())

proc inlineSyscallLastNumber*(): int {.raises: [].} =
  int(cInlineSyscallLastNr())

proc inlineSyscallLastAddress*(): uint {.raises: [].} =
  uint(cInlineSyscallLastAddress())

proc callReal*(ctx: var OpenContext) {.raises: [].} =
  serveProgram()
  case ctx.symbol
  of lhsOpen64:
    ctx.result = realOpen64(ctx.path, ctx.flags, ctx.mode)
  else:
    ctx.result = realOpen(ctx.path, ctx.flags, ctx.mode)

proc callReal*(ctx: var OpenatContext) {.raises: [].} =
  serveProgram()
  case ctx.symbol
  of lhsOpenat64:
    ctx.result = realOpenat64(ctx.dirfd, ctx.path, ctx.flags, ctx.mode)
  else:
    ctx.result = realOpenat(ctx.dirfd, ctx.path, ctx.flags, ctx.mode)

proc callReal*(ctx: var CloseContext) {.raises: [].} =
  serveProgram()
  ctx.result = realClose(ctx.fd)

proc callReal*(ctx: var ReadContext) {.raises: [].} =
  serveProgram()
  ctx.result = realRead(ctx.fd, ctx.buf, ctx.count)

proc callReal*(ctx: var PreadContext) {.raises: [].} =
  ctx.result = realPread(ctx.fd, ctx.buf, ctx.count, ctx.offset)

proc callReal*(ctx: var ReadvContext) {.raises: [].} =
  ctx.result = realReadv(ctx.fd, ctx.iov, ctx.iovcnt)

proc callReal*(ctx: var PreadvContext) {.raises: [].} =
  ctx.result = realPreadv(ctx.fd, ctx.iov, ctx.iovcnt, ctx.offset)

proc callReal*(ctx: var WriteContext) {.raises: [].} =
  serveProgram()
  ctx.result = realWrite(ctx.fd, ctx.buf, ctx.count)

proc callReal*(ctx: var StatContext) {.raises: [].} =
  serveProgram()
  case ctx.symbol
  of lhsLstat:
    ctx.result = realLstat(ctx.path, ctx.buf)
  else:
    ctx.result = realStat(ctx.path, ctx.buf)

proc callReal*(ctx: var OpendirContext) {.raises: [].} =
  ctx.result = realOpendir(ctx.path)

proc callReal*(ctx: var ReaddirContext) {.raises: [].} =
  ctx.result = realReaddir(ctx.dirp)

proc callReal*(ctx: var ClosedirContext) {.raises: [].} =
  ctx.result = realClosedir(ctx.dirp)

proc callReal*(ctx: var FopenContext) {.raises: [].} =
  case ctx.symbol
  of lhsFopen64:
    ctx.result = realFopen64(ctx.path, ctx.mode)
  else:
    ctx.result = realFopen(ctx.path, ctx.mode)

proc callReal*(ctx: var FreadContext) {.raises: [].} =
  ctx.result = realFread(ctx.data, ctx.size, ctx.nmemb, ctx.stream)

proc callReal*(ctx: var FcloseContext) {.raises: [].} =
  ctx.result = realFclose(ctx.stream)

proc callReal*(ctx: var ConnectContext) {.raises: [].} =
  serveProgram()
  ctx.result = realConnect(ctx.fd, ctx.address, ctx.addrLen)

proc callReal*(ctx: var PipeContext) {.raises: [].} =
  ctx.result = realPipe(ctx.fds)

proc callReal*(ctx: var Pipe2Context) {.raises: [].} =
  ctx.result = realPipe2(ctx.fds, ctx.flags)

proc callReal*(ctx: var SocketpairContext) {.raises: [].} =
  ctx.result = realSocketpair(ctx.domain, ctx.typ, ctx.protocol, ctx.sv)

proc callReal*(ctx: var SendfileContext) {.raises: [].} =
  ctx.result = realSendfile(ctx.outFd, ctx.inFd, ctx.offset, ctx.count)

proc callReal*(ctx: var CopyFileRangeContext) {.raises: [].} =
  ctx.result = realCopyFileRange(ctx.inFd, ctx.offIn, ctx.outFd, ctx.offOut,
    ctx.length, ctx.flags)

proc callReal*(ctx: var SpliceContext) {.raises: [].} =
  ctx.result = realSplice(ctx.fdIn, ctx.offIn, ctx.fdOut, ctx.offOut,
    ctx.length, ctx.flags)

proc callReal*(ctx: var LinkContext) {.raises: [].} =
  ctx.result = realLink(ctx.oldPath, ctx.newPath)

proc callReal*(ctx: var LinkatContext) {.raises: [].} =
  ctx.result = realLinkat(ctx.oldDirfd, ctx.oldPath, ctx.newDirfd,
    ctx.newPath, ctx.flags)

proc callReal*(ctx: var RenameContext) {.raises: [].} =
  ctx.result = realRename(ctx.oldPath, ctx.newPath)

proc callReal*(ctx: var RenameatContext) {.raises: [].} =
  case ctx.symbol
  of lhsRenameat2:
    ctx.result = realRenameat2(ctx.oldDirfd, ctx.oldPath, ctx.newDirfd,
      ctx.newPath, ctx.flags)
  else:
    ctx.result = realRenameat(ctx.oldDirfd, ctx.oldPath, ctx.newDirfd,
      ctx.newPath)

proc callReal*(ctx: var DlopenContext) {.raises: [].} =
  ctx.result = programDlopen(ctx.path, ctx.flags)

proc callReal*(ctx: var DlmopenContext) {.raises: [].} =
  ctx.result = programDlmopen(ctx.namespaceId, ctx.path, ctx.flags)

proc callReal*(ctx: var DlsymContext) {.raises: [].} =
  ctx.result = realDlsym(ctx.handle, ctx.name)

proc callReal*(ctx: var MmapContext) {.raises: [].} =
  ctx.result = realMmap(ctx.address, ctx.length, ctx.prot, ctx.flags, ctx.fd,
    ctx.offset)

proc callReal*(ctx: var MprotectContext) {.raises: [].} =
  ctx.result = realMprotect(ctx.address, ctx.length, ctx.prot)

proc callReal*(ctx: var MunmapContext) {.raises: [].} =
  ctx.result = realMunmap(ctx.address, ctx.length)

proc callReal*(ctx: var MremapContext) {.raises: [].} =
  ctx.result = realMremap(ctx.oldAddress, ctx.oldSize, ctx.newSize, ctx.flags,
    ctx.newAddress)

proc callReal*(ctx: var GetenvContext) {.raises: [].} =
  ctx.result = realGetenv(ctx.name)

proc callReal*(ctx: var UnameContext) {.raises: [].} =
  ctx.result = realUname(ctx.buf)

proc callReal*(ctx: var SysconfContext) {.raises: [].} =
  ctx.result = realSysconf(ctx.name)

proc callReal*(ctx: var ClockGettimeContext) {.raises: [].} =
  ctx.result = realClockGettime(ctx.clockId, ctx.timespecPtr)

proc callReal*(ctx: var GettimeofdayContext) {.raises: [].} =
  ctx.result = realGettimeofday(ctx.timevalPtr, ctx.timezonePtr)

proc callReal*(ctx: var TimeContext) {.raises: [].} =
  ctx.result = realTime(ctx.timePtr)

proc callReal*(ctx: var GetrandomContext) {.raises: [].} =
  ctx.result = realGetrandom(ctx.buf, ctx.buflen, ctx.flags)

proc callReal*(ctx: var EntropyContext) {.raises: [].} =
  case ctx.source
  of lesGetentropy:
    ctx.result = realGetentropy(ctx.buf, ctx.length)
  of lesArc4random:
    ctx.value = realArc4random()
  of lesArc4randomBuf:
    realArc4randomBuf(ctx.buf, ctx.length)
  of lesArc4randomUniform:
    ctx.value = realArc4randomUniform(ctx.upper)

proc callReal*(ctx: var ForkContext) {.raises: [].} =
  serveProgram()
  ctx.result = realFork()

proc callReal*(ctx: var ExecveContext) {.raises: [].} =
  serveProgram()
  ctx.result = realExecve(ctx.path, ctx.argv, ctx.envp)

proc callReal*(ctx: var WordexpContext) {.raises: [].} =
  serveProgram()
  ctx.result = realWordexp(ctx.words, ctx.pwordexp, ctx.flags)

proc callReal*(ctx: var PosixSpawnContext) {.raises: [].} =
  serveProgram()
  case ctx.symbol
  of lhsPidfdSpawn:
    ctx.result = realPidfdSpawn(ctx.pid, ctx.path, ctx.fileActions,
                                ctx.attrp, ctx.argv, ctx.envp)
  of lhsPidfdSpawnp:
    ctx.result = realPidfdSpawnp(ctx.pid, ctx.path, ctx.fileActions,
                                 ctx.attrp, ctx.argv, ctx.envp)
  of lhsPosixSpawnp:
    ctx.result = realPosixSpawnp(ctx.pid, ctx.path, ctx.fileActions,
                                 ctx.attrp, ctx.argv, ctx.envp)
  else:
    ctx.result = realPosixSpawn(ctx.pid, ctx.path, ctx.fileActions,
                                ctx.attrp, ctx.argv, ctx.envp)

proc callReal*(ctx: var ExitContext) {.raises: [], noreturn.} =
  realExit(ctx.status)

proc callNext*(ctx: var OpenContext) {.raises: [].} =
  case ctx.symbol
  of lhsOpen64:
    if ctx.nextIndex < open64Hooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      open64Hooks[index].callback(ctx)
    else:
      callReal(ctx)
  else:
    if ctx.nextIndex < openHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      openHooks[index].callback(ctx)
    else:
      callReal(ctx)

proc callNext*(ctx: var OpenatContext) {.raises: [].} =
  case ctx.symbol
  of lhsOpenat64:
    if ctx.nextIndex < openat64Hooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      openat64Hooks[index].callback(ctx)
    else:
      callReal(ctx)
  else:
    if ctx.nextIndex < openatHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      openatHooks[index].callback(ctx)
    else:
      callReal(ctx)

proc callNext*(ctx: var CloseContext) {.raises: [].} =
  if ctx.nextIndex < closeHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    closeHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ReadContext) {.raises: [].} =
  if ctx.nextIndex < readHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    readHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var PreadContext) {.raises: [].} =
  if ctx.nextIndex < preadHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    preadHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ReadvContext) {.raises: [].} =
  if ctx.nextIndex < readvHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    readvHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var PreadvContext) {.raises: [].} =
  if ctx.nextIndex < preadvHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    preadvHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var WriteContext) {.raises: [].} =
  if ctx.nextIndex < writeHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    writeHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var StatContext) {.raises: [].} =
  case ctx.symbol
  of lhsLstat:
    if ctx.nextIndex < lstatHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      lstatHooks[index].callback(ctx)
    else:
      callReal(ctx)
  else:
    if ctx.nextIndex < statHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      statHooks[index].callback(ctx)
    else:
      callReal(ctx)

proc callNext*(ctx: var OpendirContext) {.raises: [].} =
  if ctx.nextIndex < opendirHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    opendirHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ReaddirContext) {.raises: [].} =
  if ctx.nextIndex < readdirHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    readdirHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ClosedirContext) {.raises: [].} =
  if ctx.nextIndex < closedirHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    closedirHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var FopenContext) {.raises: [].} =
  case ctx.symbol
  of lhsFopen64:
    if ctx.nextIndex < fopen64Hooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      fopen64Hooks[index].callback(ctx)
    else:
      callReal(ctx)
  else:
    if ctx.nextIndex < fopenHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      fopenHooks[index].callback(ctx)
    else:
      callReal(ctx)

proc callNext*(ctx: var FreadContext) {.raises: [].} =
  if ctx.nextIndex < freadHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    freadHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var FcloseContext) {.raises: [].} =
  if ctx.nextIndex < fcloseHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    fcloseHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ConnectContext) {.raises: [].} =
  if ctx.nextIndex < connectHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    connectHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var PipeContext) {.raises: [].} =
  if ctx.nextIndex < pipeHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    pipeHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var Pipe2Context) {.raises: [].} =
  if ctx.nextIndex < pipe2Hooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    pipe2Hooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var SocketpairContext) {.raises: [].} =
  if ctx.nextIndex < socketpairHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    socketpairHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var SendfileContext) {.raises: [].} =
  if ctx.nextIndex < sendfileHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    sendfileHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var CopyFileRangeContext) {.raises: [].} =
  if ctx.nextIndex < copyFileRangeHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    copyFileRangeHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var SpliceContext) {.raises: [].} =
  if ctx.nextIndex < spliceHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    spliceHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var LinkContext) {.raises: [].} =
  if ctx.nextIndex < linkHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    linkHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var LinkatContext) {.raises: [].} =
  if ctx.nextIndex < linkatHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    linkatHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var RenameContext) {.raises: [].} =
  if ctx.nextIndex < renameHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    renameHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var RenameatContext) {.raises: [].} =
  case ctx.symbol
  of lhsRenameat2:
    if ctx.nextIndex < renameat2Hooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      renameat2Hooks[index].callback(ctx)
    else:
      callReal(ctx)
  else:
    if ctx.nextIndex < renameatHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      renameatHooks[index].callback(ctx)
    else:
      callReal(ctx)

proc callNext*(ctx: var DlopenContext) {.raises: [].} =
  if ctx.nextIndex < dlopenHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    dlopenHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var DlsymContext) {.raises: [].} =
  if ctx.nextIndex < dlsymHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    dlsymHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var DlmopenContext) {.raises: [].} =
  if ctx.nextIndex < dlmopenHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    dlmopenHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var MmapContext) {.raises: [].} =
  if ctx.nextIndex < mmapHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    mmapHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var MprotectContext) {.raises: [].} =
  if ctx.nextIndex < mprotectHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    mprotectHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var MunmapContext) {.raises: [].} =
  if ctx.nextIndex < munmapHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    munmapHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var MremapContext) {.raises: [].} =
  if ctx.nextIndex < mremapHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    mremapHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var GetenvContext) {.raises: [].} =
  if ctx.nextIndex < getenvHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    getenvHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var UnameContext) {.raises: [].} =
  if ctx.nextIndex < unameHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    unameHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var SysconfContext) {.raises: [].} =
  if ctx.nextIndex < sysconfHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    sysconfHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ClockGettimeContext) {.raises: [].} =
  if ctx.nextIndex < clockGettimeHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    clockGettimeHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var GettimeofdayContext) {.raises: [].} =
  if ctx.nextIndex < gettimeofdayHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    gettimeofdayHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var TimeContext) {.raises: [].} =
  if ctx.nextIndex < timeHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    timeHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var GetrandomContext) {.raises: [].} =
  if ctx.nextIndex < getrandomHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    getrandomHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var EntropyContext) {.raises: [].} =
  if ctx.nextIndex < entropyHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    entropyHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ForkContext) {.raises: [].} =
  if ctx.nextIndex < forkHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    forkHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var ExecveContext) {.raises: [].} =
  if ctx.nextIndex < execveHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    execveHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var WordexpContext) {.raises: [].} =
  if ctx.nextIndex < wordexpHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    wordexpHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc callNext*(ctx: var PosixSpawnContext) {.raises: [].} =
  case ctx.symbol
  of lhsPidfdSpawn:
    if ctx.nextIndex < pidfdSpawnHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      pidfdSpawnHooks[index].callback(ctx)
    else:
      callReal(ctx)
  of lhsPidfdSpawnp:
    if ctx.nextIndex < pidfdSpawnpHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      pidfdSpawnpHooks[index].callback(ctx)
    else:
      callReal(ctx)
  of lhsPosixSpawnp:
    if ctx.nextIndex < posixSpawnpHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      posixSpawnpHooks[index].callback(ctx)
    else:
      callReal(ctx)
  else:
    if ctx.nextIndex < posixSpawnHooks.len:
      let index = ctx.nextIndex
      inc ctx.nextIndex
      posixSpawnHooks[index].callback(ctx)
    else:
      callReal(ctx)

proc callNext*(ctx: var ExitContext) {.raises: [].} =
  if ctx.nextIndex < exitHooks.len:
    let index = ctx.nextIndex
    inc ctx.nextIndex
    exitHooks[index].callback(ctx)
  else:
    callReal(ctx)

proc dispatchOpen(path: cstring; flags, mode: cint): cint {.cdecl, raises: [].} =
  var ctx = OpenContext(path: path, flags: flags, mode: mode, result: -1,
                        symbol: lhsOpen)
  callNext(ctx)
  result = ctx.result

proc dispatchOpen64(path: cstring; flags, mode: cint): cint {.cdecl, raises: [].} =
  var ctx = OpenContext(path: path, flags: flags, mode: mode, result: -1,
                        symbol: lhsOpen64)
  callNext(ctx)
  result = ctx.result

proc dispatchOpenat(dirfd: cint; path: cstring; flags, mode: cint): cint
    {.cdecl, raises: [].} =
  var ctx = OpenatContext(dirfd: dirfd, path: path, flags: flags, mode: mode,
                          result: -1, symbol: lhsOpenat)
  callNext(ctx)
  result = ctx.result

proc dispatchOpenat64(dirfd: cint; path: cstring; flags, mode: cint): cint
    {.cdecl, raises: [].} =
  var ctx = OpenatContext(dirfd: dirfd, path: path, flags: flags, mode: mode,
                          result: -1, symbol: lhsOpenat64)
  callNext(ctx)
  result = ctx.result

proc dispatchClose(fd: cint): cint {.cdecl, raises: [].} =
  var ctx = CloseContext(fd: fd, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchRead(fd: cint; buf: pointer; count: csize_t): clong
    {.cdecl, raises: [].} =
  var ctx = ReadContext(fd: fd, buf: buf, count: count, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchPread(fd: cint; buf: pointer; count: csize_t;
                   offset: clong): clong {.cdecl, raises: [].} =
  var ctx = PreadContext(fd: fd, buf: buf, count: count, offset: offset,
                         result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchReadv(fd: cint; iov: pointer; iovcnt: cint): clong
    {.cdecl, raises: [].} =
  var ctx = ReadvContext(fd: fd, iov: iov, iovcnt: iovcnt, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchPreadv(fd: cint; iov: pointer; iovcnt: cint;
                    offset: clong): clong {.cdecl, raises: [].} =
  var ctx = PreadvContext(fd: fd, iov: iov, iovcnt: iovcnt, offset: offset,
                          result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchWrite(fd: cint; buf: pointer; count: csize_t): clong
    {.cdecl, raises: [].} =
  var ctx = WriteContext(fd: fd, buf: buf, count: count, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchStat(path: cstring; buf: pointer): cint {.cdecl, raises: [].} =
  var ctx = StatContext(path: path, buf: buf, result: -1, symbol: lhsStat)
  callNext(ctx)
  result = ctx.result

proc dispatchLstat(path: cstring; buf: pointer): cint {.cdecl, raises: [].} =
  var ctx = StatContext(path: path, buf: buf, result: -1, symbol: lhsLstat)
  callNext(ctx)
  result = ctx.result

proc dispatchOpendir(path: cstring): pointer {.cdecl, raises: [].} =
  var ctx = OpendirContext(path: path, result: nil)
  callNext(ctx)
  result = ctx.result

proc dispatchReaddir(dirp: pointer): pointer {.cdecl, raises: [].} =
  var ctx = ReaddirContext(dirp: dirp, result: nil)
  callNext(ctx)
  result = ctx.result

proc dispatchClosedir(dirp: pointer): cint {.cdecl, raises: [].} =
  var ctx = ClosedirContext(dirp: dirp, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchFopen(path, mode: cstring): pointer {.cdecl, raises: [].} =
  var ctx = FopenContext(path: path, mode: mode, result: nil, symbol: lhsFopen)
  callNext(ctx)
  result = ctx.result

proc dispatchFopen64(path, mode: cstring): pointer {.cdecl, raises: [].} =
  var ctx = FopenContext(path: path, mode: mode, result: nil, symbol: lhsFopen64)
  callNext(ctx)
  result = ctx.result

proc dispatchFread(buf: pointer; size, nmemb: csize_t; stream: pointer): csize_t
    {.cdecl, raises: [].} =
  var ctx = FreadContext(data: buf, size: size, nmemb: nmemb, stream: stream,
                         result: 0)
  callNext(ctx)
  result = ctx.result

proc dispatchFclose(stream: pointer): cint {.cdecl, raises: [].} =
  var ctx = FcloseContext(stream: stream, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchConnect(fd: cint; address: pointer; addrLen: uint32): cint
    {.cdecl, raises: [].} =
  var ctx = ConnectContext(fd: fd, address: address, addrLen: addrLen,
                           result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchPipe(fds: pointer): cint {.cdecl, raises: [].} =
  var ctx = PipeContext(fds: cast[ptr cint](fds), result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchPipe2(fds: pointer; flags: cint): cint {.cdecl, raises: [].} =
  var ctx = Pipe2Context(fds: cast[ptr cint](fds), flags: flags, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchSocketpair(domain, typ, protocol: cint; sv: pointer): cint
    {.cdecl, raises: [].} =
  var ctx = SocketpairContext(domain: domain, typ: typ, protocol: protocol,
                              sv: cast[ptr cint](sv), result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchSendfile(outFd, inFd: cint; offset: pointer;
                      count: csize_t): clong {.cdecl, raises: [].} =
  var ctx = SendfileContext(outFd: outFd, inFd: inFd, offset: offset,
                            count: count, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchCopyFileRange(inFd: cint; offIn: pointer; outFd: cint;
                           offOut: pointer; length: csize_t;
                           flags: cuint): clong {.cdecl, raises: [].} =
  var ctx = CopyFileRangeContext(inFd: inFd, offIn: offIn, outFd: outFd,
                                 offOut: offOut, length: length,
                                 flags: flags, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchSplice(fdIn: cint; offIn: pointer; fdOut: cint; offOut: pointer;
                    length: csize_t; flags: cuint): clong
    {.cdecl, raises: [].} =
  var ctx = SpliceContext(fdIn: fdIn, offIn: offIn, fdOut: fdOut,
                          offOut: offOut, length: length, flags: flags,
                          result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchLink(oldPath, newPath: cstring): cint {.cdecl, raises: [].} =
  var ctx = LinkContext(oldPath: oldPath, newPath: newPath, result: -1,
                        symbol: lhsLink)
  callNext(ctx)
  result = ctx.result

proc dispatchLinkat(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                    newPath: cstring; flags: cint): cint
    {.cdecl, raises: [].} =
  var ctx = LinkatContext(oldDirfd: oldDirfd, oldPath: oldPath,
                          newDirfd: newDirfd, newPath: newPath, flags: flags,
                          result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchRename(oldPath, newPath: cstring): cint {.cdecl, raises: [].} =
  var ctx = RenameContext(oldPath: oldPath, newPath: newPath, result: -1,
                          symbol: lhsRename)
  callNext(ctx)
  result = ctx.result

proc dispatchRenameat(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                      newPath: cstring): cint {.cdecl, raises: [].} =
  var ctx = RenameatContext(oldDirfd: oldDirfd, oldPath: oldPath,
                            newDirfd: newDirfd, newPath: newPath, flags: 0,
                            result: -1, symbol: lhsRenameat)
  callNext(ctx)
  result = ctx.result

proc dispatchRenameat2(oldDirfd: cint; oldPath: cstring; newDirfd: cint;
                       newPath: cstring; flags: cuint): cint
    {.cdecl, raises: [].} =
  var ctx = RenameatContext(oldDirfd: oldDirfd, oldPath: oldPath,
                            newDirfd: newDirfd, newPath: newPath,
                            flags: flags, result: -1, symbol: lhsRenameat2)
  callNext(ctx)
  result = ctx.result

proc dispatchDlopen(path: cstring; flags: cint): pointer {.cdecl, raises: [].} =
  var ctx = DlopenContext(path: path, flags: flags, result: nil)
  callNext(ctx)
  result = ctx.result

proc dispatchDlmopen(namespaceId: clong; path: cstring; flags: cint): pointer
    {.cdecl, raises: [].} =
  var ctx = DlmopenContext(namespaceId: namespaceId, path: path, flags: flags,
                           result: nil)
  callNext(ctx)
  result = ctx.result

proc dispatchDlsym(handle: pointer; name: cstring): pointer
    {.cdecl, raises: [].} =
  var ctx = DlsymContext(handle: handle, name: name, result: nil)
  callNext(ctx)
  result = ctx.result

proc dispatchMmap(address: pointer; length: csize_t; prot, flags, fd: cint;
                  offset: clong): pointer {.cdecl, raises: [].} =
  var ctx = MmapContext(address: address, length: length, prot: prot, flags: flags,
                        fd: fd, offset: offset, result: cast[pointer](-1))
  callNext(ctx)
  result = ctx.result

proc dispatchMprotect(address: pointer; length: csize_t; prot: cint): cint
    {.cdecl, raises: [].} =
  var ctx = MprotectContext(address: address, length: length, prot: prot, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchMunmap(address: pointer; length: csize_t): cint
    {.cdecl, raises: [].} =
  var ctx = MunmapContext(address: address, length: length, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchMremap(oldAddress: pointer; oldSize, newSize: csize_t;
                    flags: cint; newAddress: pointer): pointer
    {.cdecl, raises: [].} =
  var ctx = MremapContext(oldAddress: oldAddress, oldSize: oldSize,
                          newSize: newSize, flags: flags,
                          newAddress: newAddress, result: cast[pointer](-1))
  callNext(ctx)
  result = ctx.result

proc dispatchGetenv(name: cstring): cstring {.cdecl, raises: [].} =
  var ctx = GetenvContext(name: name, result: nil)
  callNext(ctx)
  result = ctx.result

proc dispatchUname(buf: pointer): cint {.cdecl, raises: [].} =
  var ctx = UnameContext(buf: buf, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchSysconf(name: cint): clong {.cdecl, raises: [].} =
  var ctx = SysconfContext(name: name, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchClockGettime(clockId: cint; timespecPtr: pointer): cint
    {.cdecl, raises: [].} =
  var ctx = ClockGettimeContext(clockId: clockId, timespecPtr: timespecPtr,
                                result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchGettimeofday(timevalPtr, timezonePtr: pointer): cint
    {.cdecl, raises: [].} =
  var ctx = GettimeofdayContext(timevalPtr: timevalPtr,
                                timezonePtr: timezonePtr, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchTime(timePtr: pointer): clong {.cdecl, raises: [].} =
  var ctx = TimeContext(timePtr: timePtr, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchGetrandom(buf: pointer; buflen: csize_t; flags: cuint): clong
    {.cdecl, raises: [].} =
  var ctx = GetrandomContext(buf: buf, buflen: buflen, flags: flags, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchGetentropy(buf: pointer; length: csize_t): cint
    {.cdecl, raises: [].} =
  var ctx = EntropyContext(source: lesGetentropy, buf: buf, length: length,
                           result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchArc4random(): cuint {.cdecl, raises: [].} =
  var ctx = EntropyContext(source: lesArc4random)
  callNext(ctx)
  result = ctx.value

proc dispatchArc4randomBuf(buf: pointer; length: csize_t) {.cdecl, raises: [].} =
  var ctx = EntropyContext(source: lesArc4randomBuf, buf: buf, length: length)
  callNext(ctx)

proc dispatchArc4randomUniform(upper: cuint): cuint {.cdecl, raises: [].} =
  var ctx = EntropyContext(source: lesArc4randomUniform, upper: upper)
  callNext(ctx)
  result = ctx.value

proc dispatchFork(): PidT {.cdecl, raises: [].} =
  var ctx = ForkContext(result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchExecve(path: cstring; argv, envp: cstringArray): cint
    {.cdecl, raises: [].} =
  var ctx = ExecveContext(path: path, argv: argv, envp: envp, result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchPosixSpawn(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                        argv, envp: cstringArray): cint {.cdecl, raises: [].} =
  var ctx = PosixSpawnContext(pid: pid, path: path, fileActions: fileActions,
                              attrp: attrp, argv: argv, envp: envp, result: -1,
                              symbol: lhsPosixSpawn)
  callNext(ctx)
  result = ctx.result

proc dispatchPosixSpawnp(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                         argv, envp: cstringArray): cint {.cdecl, raises: [].} =
  var ctx = PosixSpawnContext(pid: pid, path: path, fileActions: fileActions,
                              attrp: attrp, argv: argv, envp: envp, result: -1,
                              symbol: lhsPosixSpawnp)
  callNext(ctx)
  result = ctx.result

proc dispatchPidfdSpawn(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                        argv, envp: cstringArray): cint {.cdecl, raises: [].} =
  var ctx = PosixSpawnContext(pid: pid, path: path, fileActions: fileActions,
                              attrp: attrp, argv: argv, envp: envp, result: -1,
                              symbol: lhsPidfdSpawn)
  callNext(ctx)
  result = ctx.result

proc dispatchPidfdSpawnp(pid: ptr PidT; path: cstring; fileActions, attrp: pointer;
                         argv, envp: cstringArray): cint {.cdecl, raises: [].} =
  var ctx = PosixSpawnContext(pid: pid, path: path, fileActions: fileActions,
                              attrp: attrp, argv: argv, envp: envp, result: -1,
                              symbol: lhsPidfdSpawnp)
  callNext(ctx)
  result = ctx.result

proc dispatchWordexp(words: cstring; pwordexp: pointer; flags: cint): cint
    {.cdecl, raises: [].} =
  var ctx = WordexpContext(words: words, pwordexp: pwordexp, flags: flags,
                           result: -1)
  callNext(ctx)
  result = ctx.result

proc dispatchExit(status: cint) {.cdecl, raises: [].} =
  var ctx = ExitContext(status: status)
  callNext(ctx)

installOpenDispatcher(dispatchOpen)
installOpen64Dispatcher(dispatchOpen64)
installOpenatDispatcher(dispatchOpenat)
installOpenat64Dispatcher(dispatchOpenat64)
installCloseDispatcher(dispatchClose)
installReadDispatcher(dispatchRead)
installPreadDispatcher(dispatchPread)
installReadvDispatcher(dispatchReadv)
installPreadvDispatcher(dispatchPreadv)
installWriteDispatcher(dispatchWrite)
installStatDispatcher(dispatchStat)
installLstatDispatcher(dispatchLstat)
installOpendirDispatcher(dispatchOpendir)
installReaddirDispatcher(dispatchReaddir)
installClosedirDispatcher(dispatchClosedir)
installFopenDispatcher(dispatchFopen)
installFopen64Dispatcher(dispatchFopen64)
installFreadDispatcher(dispatchFread)
installFcloseDispatcher(dispatchFclose)
installConnectDispatcher(dispatchConnect)
installPipeDispatcher(dispatchPipe)
installPipe2Dispatcher(dispatchPipe2)
installSocketpairDispatcher(dispatchSocketpair)
installSendfileDispatcher(dispatchSendfile)
installCopyFileRangeDispatcher(dispatchCopyFileRange)
installSpliceDispatcher(dispatchSplice)
installLinkDispatcher(dispatchLink)
installLinkatDispatcher(dispatchLinkat)
installRenameDispatcher(dispatchRename)
installRenameatDispatcher(dispatchRenameat)
installRenameat2Dispatcher(dispatchRenameat2)
installDlopenDispatcher(dispatchDlopen)
installDlmopenDispatcher(dispatchDlmopen)
installDlsymDispatcher(dispatchDlsym)
installMmapDispatcher(dispatchMmap)
installMprotectDispatcher(dispatchMprotect)
installMunmapDispatcher(dispatchMunmap)
installMremapDispatcher(dispatchMremap)
installGetenvDispatcher(dispatchGetenv)
installUnameDispatcher(dispatchUname)
installSysconfDispatcher(dispatchSysconf)
installClockGettimeDispatcher(dispatchClockGettime)
installGettimeofdayDispatcher(dispatchGettimeofday)
installTimeDispatcher(dispatchTime)
installGetrandomDispatcher(dispatchGetrandom)
installGetentropyDispatcher(dispatchGetentropy)
installArc4randomDispatcher(dispatchArc4random)
installArc4randomBufDispatcher(dispatchArc4randomBuf)
installArc4randomUniformDispatcher(dispatchArc4randomUniform)
installForkDispatcher(dispatchFork)
installExecveDispatcher(dispatchExecve)
installPosixSpawnDispatcher(dispatchPosixSpawn)
installPosixSpawnpDispatcher(dispatchPosixSpawnp)
installPidfdSpawnDispatcher(dispatchPidfdSpawn)
installPidfdSpawnpDispatcher(dispatchPidfdSpawnp)
installWordexpDispatcher(dispatchWordexp)
installExitDispatcher(dispatchExit)
installRawSyscallDispatcher(rawSyscallDispatcher)

type LibraryScanDispatch* = proc(reason: cstring) {.cdecl, raises: [].}
proc registerCooperativeLibraryScan*(scan: LibraryScanDispatch)
  {.importc: "ct_linux_preload_library_scan_register", raises: [].}
proc cooperativeLibraryScan*(reason: cstring)
  {.importc: "ct_linux_preload_library_scan_all", raises: [].}
