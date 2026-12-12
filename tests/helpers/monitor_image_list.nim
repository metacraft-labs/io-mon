## For a test that sets up a monitored run by hand (its own fragment
## directory and REPRO_MONITOR_* environment, then `mergeFragments`): write
## the run's image list as the launcher does, and return the tokens to pass to
## `mergeFragments(listedImages = ...)`. A recording shim grades a run without
## the list incomplete, and the merge checks every exemption the shim reports
## (the C runtime included) against these tokens (SEC-747).
import io_mon/fs_snoop

proc imageListFor*(fragmentDir: string): seq[string] =
  when defined(linux):
    writeMonitorImageList(fragmentDir)
  else:
    discard fragmentDir
