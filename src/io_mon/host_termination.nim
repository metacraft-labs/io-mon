## A terminating signal sent to a monitor host ends the capture, not just the
## host.
##
## The io-mon command-line host (`io_mon/cli.runFsSnoopCli`) is one process
## per capture. Under the default disposition, a SIGTERM (from `timeout`, a
## scheduler cancelling an action, or a person), a SIGINT or a SIGHUP ended
## the host on the spot. Nothing after that ran:
##
## * the monitored tree kept running, re-parented to init, with nobody left
##   to collect its evidence;
## * `releaseMonitor` never ran, so the fragment directory, and on macOS the
##   sandbox-tools directory, stayed in the temporary directory. A host
##   stopped this way during a large test action on macOS left 18 GB of
##   fragments behind, and nothing ever removed them.
##
## While a capture runs, `acquireHostTermination` therefore takes over SIGINT,
## SIGTERM and SIGHUP. The handler records the first signal and sends the
## same signal to the monitored root. The root then exits the way the sender
## asked of the host, the host's ordinary wait returns, and the ordinary
## finish runs: the descendant guard, the depfile, and the release that
## deletes the scratch directories. `releaseHostTermination` then restores the
## previous dispositions and returns the recorded signal, and
## `reraiseHostTermination` raises it again under the restored disposition.
## So the host still ends killed by that signal, with the exit status a shell
## or `timeout` reports for it. Only the delay is new.
##
## Rules:
##
## * A disposition is taken over only while it is the default one: `SIG_DFL`,
##   or for SIGINT the Nim runtime's own handler, which ends the process the
##   same way after printing. A program that ignores a signal, or handles it
##   itself (a `setControlCHook`, a daemon's shutdown handler), keeps what it
##   installed.
## * On Linux, the terminating-signal handler of an io-mon monitor shim counts
##   as the default too. A host that is itself monitored (the CLI run inside
##   a monitored build action, or inside another `io-mon run`) carries an
##   enclosing shim, and that shim installs a handler for SIGHUP, SIGINT,
##   SIGTERM and the other default-terminating signals in every process it
##   enters: it flushes the process's pending records, restores the
##   disposition it found (`SIG_DFL` here) and raises the signal again. So it
##   ends the process as the default disposition would. Without this rule
##   such a host never took SIGTERM or SIGHUP over (SIGINT only worked because
##   the Nim runtime replaces the shim's SIGINT handler with its own), and a
##   terminated monitored host orphaned its tree and left its scratch behind.
##   Restoring the shim's handler on release and re-raising runs the shim's
##   flush last, as before.
##   The shim leaves an inherited ignore of these signals in place, but its
##   handler may stand in for a handler of the program's own, and an older
##   shim installed it over `SIG_IGN` too, so the handler alone does not say
##   whether the signal would end the host. The host asks the shim image which
##   disposition its handler replaced
##   (`repro_linux_monitor_shim_restores_default_disposition`), and treats
##   the handler as the default only when that was `SIG_DFL`. A host started
##   with a signal ignored (`nohup io-mon run …`) therefore keeps ignoring it
##   whether or not it is monitored. An image that does not answer the query
##   is not treated as the default.
## * A second terminating signal ends the host at once, as the default
##   disposition would have. A root that ignores the forwarded signal cannot
##   keep the host alive against a sender who insists.
## * A child the host has forked but that has not yet called `execve` still
##   has these handlers. If it is signalled in that window it dies as the
##   default disposition would; it never records or forwards.
## * The handler does only what signal-safety(7) allows: atomics, `getpid`,
##   `kill` and `signal`.
##
## Not covered: SIGKILL, which no process can catch. A host killed that way
## leaves its directories for the next host's start-time reclaim
## (`io_mon/scratch_reclaim`).
##
## POSIX only. On Windows the calls are no-ops, and the CLI keeps its
## previous behaviour there.

when defined(posix):
  import std/posix
  when defined(linux):
    import ./linux_inherited_ignores

  const GuardedSignalCount = 3

  proc guardedSignals(): array[GuardedSignalCount, cint] =
    ## SIGINT, SIGTERM and SIGHUP. A proc, not a `const`: on macOS
    ## `std/posix` binds the signal numbers as `importc` variables, which a
    ## constant expression cannot read.
    [SIGINT, SIGTERM, SIGHUP]

  var
    receivedSignal: cint
      ## The first terminating signal delivered while the guard is held, or 0.
    forwardPid: cint
      ## The monitored root, or 0 before it is spawned. Read by the handler.
    guardPid: cint
      ## The host process. A forked child that has not yet exec'd sees a
      ## different `getpid()` and dies instead of recording.
    installed: array[GuardedSignalCount, bool]
    previous: array[GuardedSignalCount, Sigaction]
    held: bool

  proc c_sigaction(sig: cint; act, oldAct: ptr Sigaction): cint {.
    importc: "sigaction", header: "<signal.h>".}
    ## `sigaction(2)` with both pointers nullable, as C declares it.

  proc c_pthread_sigmask(how: cint; set, oldSet: ptr Sigset): cint {.
    importc: "pthread_sigmask", header: "<signal.h>".}

  proc c_raise(sig: cint): cint {.importc: "raise", header: "<signal.h>".}
    ## Directed at the calling thread, so the signal is delivered before
    ## `raise` returns rather than to whichever thread the kernel picks.

  when not defined(noSignalHandler) and not defined(useNimRtl):
    proc nimRuntimeSignalHandler(sign: cint) {.importc: "signalHandler",
      noconv.}
      ## The SIGINT handler the Nim runtime installs in every program
      ## (`lib/system/excpt.nim`, `registerSignalHandler`). It prints, restores
      ## `SIG_DFL` and raises the signal again, so it ends the process as the
      ## default disposition would.

  when defined(linux):
    type DlInfo {.importc: "Dl_info", header: "<dlfcn.h>", bycopy.} = object
      dli_fname: cstring  ## The path of the object containing the address.
      dli_fbase: pointer  ## The base address that object is loaded at.

    proc c_dladdr(address: pointer; info: ptr DlInfo): cint {.
      importc: "dladdr", header: "<dlfcn.h>".}
      ## https://man7.org/linux/man-pages/man3/dladdr.3.html

    var RTLD_NOLOAD {.importc: "RTLD_NOLOAD", header: "<dlfcn.h>".}: cint

    const
      MonitorShimImageMarker = "repro_linux_monitor_shim_image_marker"
        ## A function every io-mon Linux shim image exports, and nothing else
        ## defines (`src/io_mon/shim/linux_preload.nim`).
      MonitorShimRestoresDefault =
        "repro_linux_monitor_shim_restores_default_disposition"
        ## `int (int signum)`, exported by the same image: 1 when the image's
        ## terminating-signal handler for `signum` restores `SIG_DFL` before
        ## it re-raises (the disposition it replaced was `SIG_DFL`), 0 when
        ## it restores something else, such as an inherited `SIG_IGN`.

    type RestoresDefaultQuery = proc (signum: cint): cint {.cdecl.}

    proc definedIn(image: pointer; name: cstring; base: pointer): pointer =
      ## `name` looked up through `image`, or nil unless the definition lies
      ## in the object loaded at `base` (a lookup through an object's handle
      ## also searches its dependencies).
      let sym = dlsym(image, name)
      var info: DlInfo
      if sym != nil and c_dladdr(sym, addr info) != 0 and
          info.dli_fbase == base:
        sym
      else:
        nil

    proc isMonitorShimDefaultHandler(sig: cint; handler: pointer): bool =
      ## Whether `handler` is an io-mon monitor shim's terminating-signal
      ## handler that ends the process as the default disposition would: the
      ## loaded object containing it exports `MonitorShimImageMarker`, and
      ## that object answers `MonitorShimRestoresDefault` with 1 for `sig`.
      ## The only handlers such an image installs for the guarded signals are
      ## its flush-and-re-raise terminating-signal handlers. The object is
      ## already loaded, so `RTLD_NOLOAD` only takes a reference, which is
      ## dropped again.
      var info: DlInfo
      if c_dladdr(handler, addr info) == 0 or info.dli_fname == nil or
          info.dli_fbase == nil:
        return false
      let image = dlopen(info.dli_fname, RTLD_LAZY or RTLD_NOLOAD)
      if image == nil:
        return false
      if definedIn(image, MonitorShimImageMarker, info.dli_fbase) != nil:
        let query = definedIn(image, MonitorShimRestoresDefault,
          info.dli_fbase)
        result = query != nil and cast[RestoresDefaultQuery](query)(sig) == 1
      discard dlclose(image)

  proc isDefaultDisposition(sig: cint; current: var Sigaction): bool =
    if c_sigaction(sig, nil, addr current) != 0:
      return false
    if (current.sa_flags and SA_SIGINFO) != 0:
      return false
    let handler = cast[pointer](current.sa_handler)
    if handler == cast[pointer](SIG_DFL):
      return true
    when declared(nimRuntimeSignalHandler):
      if handler == cast[pointer](nimRuntimeSignalHandler):
        return true
    when defined(linux):
      # SIG_IGN is not an address in any object, so dladdr refuses it.
      if handler != cast[pointer](SIG_IGN) and
          isMonitorShimDefaultHandler(sig, handler):
        return true
    false

  proc dieByDefault(sig: cint) =
    posix.signal(sig, SIG_DFL)
    discard kill(getpid(), sig)

  proc onHostTerminationSignal(sig: cint) {.noconv.} =
    if getpid() != Pid(atomicLoadN(addr guardPid, ATOMIC_SEQ_CST)):
      dieByDefault(sig)
      return
    var expected: cint = 0
    if not atomicCompareExchangeN(addr receivedSignal, addr expected, sig,
        false, ATOMIC_SEQ_CST, ATOMIC_SEQ_CST):
      # A second signal: the teardown the first asked for is taking longer
      # than the sender will wait.
      dieByDefault(sig)
      return
    let root = atomicLoadN(addr forwardPid, ATOMIC_SEQ_CST)
    if root > 0:
      discard kill(Pid(root), sig)

  proc acquireHostTermination*() =
    ## Take over SIGINT, SIGTERM and SIGHUP, each only if its disposition is
    ## still the default. Call before the monitored tree is spawned, so no
    ## signal can end the host between the spawn and `setHostTerminationTarget`.
    ## Holding it twice is a programming error and is refused.
    doAssert not held, "acquireHostTermination: already held"
    held = true
    atomicStoreN(addr receivedSignal, 0, ATOMIC_SEQ_CST)
    atomicStoreN(addr forwardPid, 0, ATOMIC_SEQ_CST)
    atomicStoreN(addr guardPid, cint(getpid()), ATOMIC_SEQ_CST)
    for i, sig in guardedSignals():
      installed[i] = false
      var current: Sigaction
      if not isDefaultDisposition(sig, current):
        continue
      when defined(linux) and declared(nimRuntimeSignalHandler):
        # Started with SIGINT ignored: Nim's start-up code replaced the ignore
        # with its handler. Put it back, for this host and for its command.
        if sig == SIGINT and hostInheritedIgnore(SIGINT) and
            cast[pointer](current.sa_handler) ==
              cast[pointer](nimRuntimeSignalHandler):
          posix.signal(SIGINT, SIG_IGN)
          continue
      var handler: Sigaction
      handler.sa_handler = onHostTerminationSignal
      discard sigemptyset(handler.sa_mask)
      # SA_RESTART: the host's wait for the root resumes after the handler
      # instead of failing with EINTR.
      handler.sa_flags = SA_RESTART
      if c_sigaction(sig, addr handler, addr previous[i]) == 0:
        installed[i] = true

  proc setHostTerminationTarget*(rootPid: int) =
    ## Name the monitored root, once it is spawned. A signal that arrived
    ## before this (the spawn window) is forwarded now.
    atomicStoreN(addr forwardPid, cint(rootPid), ATOMIC_SEQ_CST)
    let pending = atomicLoadN(addr receivedSignal, ATOMIC_SEQ_CST)
    if pending != 0 and rootPid > 0:
      discard kill(Pid(rootPid), pending)

  proc releaseHostTermination*(): cint =
    ## Restore the dispositions found by `acquireHostTermination` and return
    ## the terminating signal that arrived meanwhile, or 0. Idempotent.
    if not held:
      return 0
    held = false
    atomicStoreN(addr forwardPid, 0, ATOMIC_SEQ_CST)
    for i, sig in guardedSignals():
      if installed[i]:
        discard c_sigaction(sig, addr previous[i], nil)
        installed[i] = false
    atomicLoadN(addr receivedSignal, ATOMIC_SEQ_CST)

  proc reraiseHostTermination*(sig: cint) =
    ## Raise `sig` again under the restored disposition, which ends the
    ## process (or runs whatever handler was there before). No-op for 0.
    if sig == 0:
      return
    var only: Sigset
    discard sigemptyset(only)
    discard sigaddset(only, sig)
    discard c_pthread_sigmask(SIG_UNBLOCK, addr only, nil)
    discard c_raise(sig)

else:
  proc acquireHostTermination*() = discard
  proc setHostTerminationTarget*(rootPid: int) = discard
  proc releaseHostTermination*(): cint = 0
  proc reraiseHostTermination*(sig: cint) = discard
