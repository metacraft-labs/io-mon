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
| `IO_MON_BREAKAWAY_REPORT_DIR` | Directory where cooperating background daemons deposit out-of-band file access reports. `io-mon` reads these reports and merges the observations into the final depfile.                                                                                                        |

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

---

## Debug Diagnostic Variables

These options are active **only** in a macOS shim built with the explicit `-d:ioMonDebugEnvSwitches` define. Every other shim, debug or release, compiles them out, because the monitored program sets its children's environment and could otherwise switch their monitoring off:

| Variable                         | Description                                                                             |
| :------------------------------- | :-------------------------------------------------------------------------------------- |
| `IO_MON_DEBUG_DISABLE_BODYPATCH` | Disables function body patching on macOS, falling back exclusively to `DYLD_INTERPOSE`. |
| `IO_MON_DEBUG_DISABLE_INTERPOSE` | Disables dynamic linker interposition, testing body patching isolation.                 |
| `IO_MON_DEBUG_SKIP`              | Comma-separated list of hook function names to deliberately bypass for A/B debugging.   |
