## What a Windows spawn record says about the call beyond its result.
##
## Used by the Windows shim's `CreateProcessW` / `CreateProcessA` snoops
## (`shim/windows_interpose.nim`) just before they emit the `mrProcessSpawn`
## record. Kept in its own pure module, with no Windows import, so the rule is
## unit-tested on every OS (`tests/portable/test_io_mon_windows_spawn_record.nim`);
## the live arm is case 4 of
## `tests/windows/test_io_mon_windows_tree_lifetime_guard.nim`.
##
## WHY THE RECORD NEEDS THEM. The Windows tree-lifetime guard puts every
## monitored root in a job that refuses breakaway (`docs/usage.md`, "The
## Windows tree-lifetime guard (normative)"). A program that asks for
## `CREATE_BREAKAWAY_FROM_JOB` therefore gets `ERROR_ACCESS_DENIED` under
## monitoring where it may succeed without it, and a program that treats that
## as fatal fails the build. With only the call's result in the record, that
## spawn reads like any other failed spawn, and nobody reading the capture can
## tell that the monitor, not the program, caused it. The caller's creation
## flags and the error together name the refusal.
##
## THE FIELDS, and why these ones. No field is added and no layout changes:
##
## * `flags` carries the creation flags THE CALLER passed, verbatim. Not the
##   flags the real call received: the shim adds `CREATE_SUSPENDED` so it can
##   inject before the child runs, and a record naming that flag would claim
##   the program asked for something it did not.
## * `detail` gains an `err=<n>` token, the Win32 error of a FAILED call
##   (decimal, as `GetLastError()` returned it), the same `err=<n>` spelling
##   the guard's own diagnostics use. A call that succeeded carries no such
##   token: an error value left over from an earlier call means nothing.
## * `result` is NOT used. It keeps the call's BOOL (1 created, 0 failed),
##   which consumers already read; a negative error there would change what an
##   existing reader decides about a spawn.
##
## Process creation flags:
## https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags
## System error codes (ERROR_ACCESS_DENIED is 5):
## https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-

import io_mon/types

const
  SpawnErrorToken* = "err"
    ## The `detail` key that carries a failed spawn's Win32 error.

func annotateWindowsSpawn*(record: var MonitorRecord;
                           callerCreationFlags: uint32;
                           lastError: uint32) {.raises: [].} =
  ## Add the caller's creation flags, and for a failed call its error, to a
  ## Windows `mrProcessSpawn` record whose `result` is already final.
  ##
  ## Call it LAST, after anything that can still turn the spawn into a
  ## failure (an injection that had to terminate the child sets `result` to 0
  ## and replaces the error with its own), so the token always names the
  ## error the caller observes.
  record.flags = callerCreationFlags
  if record.result == 0:
    record.detail.add(" " & SpawnErrorToken & "=" & $lastError)
