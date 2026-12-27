## Which signals this process was started with as ignored, noted before Nim's
## own start-up code changes them (Linux).
##
## The start-up code of every Nim program (`registerSignalHandler` in
## system/excpt.nim) ignores SIGPIPE and installs a handler for SIGINT, whatever
## the process inherited. A child inherits an ignore and never a handler
## (execve(2)), so without this note a monitor host would start its command
## with a SIGPIPE ignore nobody asked for, and without a SIGINT ignore somebody
## did ask for.
##
## A C constructor runs before `main`, and so before Nim's code, in a program.
## When the host is monitored itself, the enclosing shim was there first and may
## have put its handler over the ignore, so that shim is asked as well. A shim
## from before this query cannot answer, and the ignore is then not seen.
##
## In a library loaded later into a running Nim program it finds what that
## program set, and answers with that.

when not defined(linux):
  {.error: "io_mon/linux_inherited_ignores is Linux-only".}

import std/posix

{.emit: """
#include <signal.h>
static unsigned int io_mon_ignored_at_start = 0;
__attribute__((constructor)) static void io_mon_note_ignored(void) {
  static const int noted[] = {SIGINT, SIGPIPE};
  for (unsigned i = 0; i < sizeof noted / sizeof *noted; ++i) {
    struct sigaction found;
    if (sigaction(noted[i], NULL, &found) == 0 &&
        (found.sa_flags & SA_SIGINFO) == 0 && found.sa_handler == SIG_IGN)
      io_mon_ignored_at_start |= 1u << noted[i];
  }
}
int io_mon_host_inherited_ignore(int sig) {
  return (io_mon_ignored_at_start >> sig) & 1u;
}
""".}
proc io_mon_host_inherited_ignore(sig: cint): cint {.importc, nodecl.}

proc hostInheritedIgnore*(sig: cint): bool =
  ## Whether this process was started with `sig` ignored. Only SIGINT and
  ## SIGPIPE are noted: Nim's start-up code leaves an inherited ignore of the
  ## other signals a monitor cares about in place.
  doAssert sig in [SIGINT, SIGPIPE], "hostInheritedIgnore: signal not noted"
  if io_mon_host_inherited_ignore(sig) != 0:
    return true
  # RTLD_DEFAULT, a null handle: the first image in the program's scope, which
  # is the active shim where there are two.
  let query = dlsym(nil, "repro_linux_monitor_shim_found_ignored")
  query != nil and
    cast[proc (signum: cint): cint {.cdecl, raises: [].}](query)(sig) != 0
