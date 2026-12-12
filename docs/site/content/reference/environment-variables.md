---
title: Environment Variables
description: Reference guide for io-mon operator overrides, runtime variables, and debug diagnostics.
section: reference
order: 3
---

# Environment Variables

This document lists the environment variables recognized by the `io-mon` CLI, driver, and interception shims.

---

## Operator Variables

These variables are intended for operators, system integrators, and package maintainers:

| Variable                      | Description                                                                                                                                                                                                                                                                     |
| :---------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `REPRO_MONITOR_SHIM_LIB`      | Explicit path to the `io-mon` interposition shared library (`librepro_monitor_shim.so` / `.dylib` / `.dll`). When set, `io-mon` uses this path exclusively. If set to a non-existent path, `io-mon` fails immediately with an error rather than falling back to auto-discovery. |
| `CT_SANDBOX_TOOLS_DIR`        | macOS only. Directory containing non-SIP replacement binaries for protected utilities (`sh`, `cat`, etc.). If unset, `io-mon` dynamically creates a temporary drop-in directory during execution.                                                                               |
| `IO_MON_BREAKAWAY_DAEMONS`    | The Unix-socket endpoints of trusted background daemons, colon-separated, each pinned to the daemon's pid as `<path>@<pid>` or to its pid and start time as `<path>@<pid>+<start>`, set by whatever started the daemon (for example from `$!` in a shell wrapper), never read from a file a build step could write. Before the command starts, `io-mon` records which process listens on each; only those processes can deliver a breakaway report that counts. A pinned endpoint counts only when its listener matches the pin; an unpinned one only when it runs as another user and `io-mon` is neither root nor holding `CAP_SETUID`/`CAP_SETGID` (such a host also refuses pid-only pins). Where a build can reach another user by other means (subordinate uids, passwordless `sudo`/`doas`, the `docker` group), pin every daemon with its start time. See the guide's "Pinning the daemon". Removed from the command's environment. |
| `IO_MON_BREAKAWAY_REPORT_DIR` | The earlier, file-based delivery of breakaway reports. A report file found there cannot be attributed to its writer, so it is not merged: the capture is `mcIncomplete` and names the file in an event loss. Only files that appeared or changed during the run are named. |

---

## Driver & Runtime Variables

These variables are automatically configured by the `io-mon` driver when launching child process trees. You typically do not need to set them manually:

| Variable                           | Description                                                                                             |
| :--------------------------------- | :------------------------------------------------------------------------------------------------------ |
| `REPRO_MONITOR_APP_ID`             | Scopes shared memory segments to prevent cross-application collision. Defaults to `"io-mon"`.           |
| `REPRO_MONITOR_FRAGMENT_DIR`       | Working directory where per-process and per-thread lock-free event fragments are staged prior to merge. |
| `REPRO_MONITOR_OUTPUT`             | Target path where the final canonical `.iomon` depfile will be created.                                 |
| `REPRO_MONITOR_SESSION`            | Unique UUID identifying the current capture session.                                                    |
| `IO_MON_LINUX_DESCENDANT_GRACE_MS` | Milliseconds to wait before checking for detached orphan processes on Linux. Defaults to `500`.         |
| `IO_MON_LINUX_DESCENDANT_GRACE_CEILING_MS` | The most the Linux guard extends that wait while the only thing left to check is tree-ledger entries written during its last round. Defaults to `5000`. |
| `IO_MON_MACOS_DESCENDANT_GRACE_MS` | Milliseconds the macOS tree-lifetime guard waits for the tree to quiesce after the root exits. Defaults to `500`. |
| `IO_MON_MACOS_DESCENDANT_GRACE_CEILING_MS` | The most the macOS guard stretches that wait while only unclassifiable young processes remain and keep changing (a starved host). Defaults to `5000`. |
| `IO_MON_BREAKAWAY_REPORT_SOCKET` | The Unix socket the driver serves for the run while `IO_MON_BREAKAWAY_DAEMONS` names a daemon. A client passes it to its daemon, which delivers its breakaway report there; a report counts only when a trusted daemon's kernel credentials sent it. |

---

## Debug Diagnostic Variables

These options are active **only** in a macOS shim built with the explicit `-d:ioMonDebugEnvSwitches` define. Every other shim, debug or release, compiles them out, because the monitored program sets its children's environment and could otherwise switch their monitoring off:

| Variable                         | Description                                                                             |
| :------------------------------- | :-------------------------------------------------------------------------------------- |
| `IO_MON_DEBUG_DISABLE_BODYPATCH` | Disables function body patching on macOS, falling back exclusively to `DYLD_INTERPOSE`. |
| `IO_MON_DEBUG_DISABLE_INTERPOSE` | Disables dynamic linker interposition, testing body patching isolation.                 |
| `IO_MON_DEBUG_SKIP`              | Comma-separated list of hook function names to deliberately bypass for A/B debugging.   |
