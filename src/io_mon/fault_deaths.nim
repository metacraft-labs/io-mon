## Processes killed by a fault signal (docs/contributors/architecture.md,
## "Processes killed by a fault signal").
##
## A monitored process that dies by a fault signal may have died inside the
## monitor, before or after an observation could be recorded, and nothing the
## dying process does itself can be relied on. So its death is an event loss,
## reported by whoever reaps it: the host for the root (from the RAW wait
## status), the per-monitor reaper for an orphan of the tree
## (`io_mon/linux_reaper_host`), and a monitored parent's shim for a child it
## reaps itself, including the shell that system(3) or pclose(3) reaps.

import std/posix

proc isRootFaultSignal*(sig: int): bool =
  ## The root. SIGABRT counts here: a root that aborts is a failed step, and
  ## an abort inside the monitor must not grade complete.
  sig == SIGSEGV or sig == SIGBUS or sig == SIGILL or sig == SIGFPE or
    sig == SIGSYS or sig == SIGTRAP or sig == SIGABRT

proc isDescendantFaultSignal*(sig: int): bool =
  ## Any other process of the tree. SIGABRT does not count: a death test
  ## aborts its child on purpose, and an ordinary test step must stay
  ## complete.
  sig == SIGSEGV or sig == SIGBUS or sig == SIGILL or sig == SIGFPE or
    sig == SIGSYS or sig == SIGTRAP

proc signalName*(sig: int): string =
  if sig == SIGSEGV: "SIGSEGV"
  elif sig == SIGBUS: "SIGBUS"
  elif sig == SIGILL: "SIGILL"
  elif sig == SIGFPE: "SIGFPE"
  elif sig == SIGSYS: "SIGSYS"
  elif sig == SIGTRAP: "SIGTRAP"
  elif sig == SIGABRT: "SIGABRT"
  else: "signal " & $sig

proc faultDeathDetail*(pid: int64; sig: int): string =
  ## The loss text. The same for the root and for a descendant, whichever
  ## observer saw it. The pid is unknown (0) for a shell that system(3) or
  ## pclose(3) reaped inside the C runtime.
  (if pid > 0: "monitored process " & $pid else: "a monitored process") &
    " died by " & signalName(sig)

proc unreadReapDetail*(pid: int64): string =
  ## A raw wait that gave the kernel no buffer for the status: the child it
  ## reaped may have died by a fault signal, and nobody can read that now.
  (if pid > 0: "monitored process " & $pid else: "a monitored process") &
    " was reaped without its status: how it ended is not known"

proc kernelReapsDetail*(pid: int64): string =
  ## A monitored process whose children the kernel reaps itself (SIGCHLD
  ## ignored, or SA_NOCLDWAIT): no wait and no reparenting, so how they end
  ## is not observed.
  "children of monitored process " & $pid &
    " are reaped by the kernel: how they end is not observed"

proc rawSignal*(rawStatus: cint): int =
  ## The terminating signal in a raw wait status, 0 when the process exited.
  ## The shell's 128+n folding is never used: a process that calls exit(139)
  ## did not die by SIGSEGV.
  if WIFSIGNALED(rawStatus): int(WTERMSIG(rawStatus)) else: 0
