---
title: io-mon docs
description: io-mon is a cross-platform filesystem and process monitoring library and CLI for incremental builds. It records the files that the processes it follows read and write, and says when it knows that something is missing.
order: 1
---
# io-mon

:::hero title="io-mon"
:::button href="/getting_started" variant="primary"
Get Started
:::button href="https://github.com/metacraft-labs/io-mon" variant="secondary"
GitHub
:::

## Overview

`io-mon` is a cross-platform filesystem and process monitoring library and command-line tool. It records the files that the processes it follows read, write and probe, and exports them to a compact, canonical binary depfile (`.iomon`).

Incremental build systems and test runners (such as `reprobuild` and `CodeTracer`) use `io-mon` to detect action dependencies. When `io-mon` knows that something is missing (e.g. hardened binaries, unmonitored daemons, or event loss), it flags the capture as incomplete (`mcIncomplete`), so that consumers can fail safe and re-execute.

## Key Capabilities

- `Deep Process Tree Interception`: Follows process lifecycles across forks, execs, and spawns on macOS, Linux, and Windows.
- `File & Dependency Capture`: Records file opens, reads, writes, directory enumerations, path existence probes (`stat`/`access`), dynamic library loads (`dlopen`), and shared memory write-backs (`mmap`).
- `Honest Completeness Signal`: Every depfile carries a `completeness` status. `mcIncomplete` says that `io-mon` knows something is missing, such as an unmonitored child or a dropped event.
- `Flexible Evidence Scope`: Choose between `full` evidence (recording every lookup, including failed existence checks) and `reads-only` evidence (recording successful reads only, matching compiler-emitted depfile semantics).
- `Public Batch & Decomposed APIs`: Drive monitoring through the command-line CLI (`io-mon run` / `io-mon inspect`), the synchronous batch library call (`runMonitored`), or non-blocking event-loop polling (`startMonitor` / `pollMonitor` / `finishMonitor`).

## Start here

:::cards
:::card title="Getting Started" icon="/assets/img/icon__start.svg" href="/getting_started"
Understand io-mon's design and completeness signal, install the CLI across multiple package managers, and run your first capture.
:::card title="Guides" icon="/assets/img/icon__components.svg" href="/guides"
Learn how to wrap real builds, render captured events, choose the right evidence scope, and integrate the library into Nim applications.
:::card title="Reference" icon="/assets/img/icon__style.svg" href="/reference"
Comprehensive reference for the `io-mon` CLI flags, binary depfile format specifications, record kinds, and environment variables.
:::

## Popular articles

:::cards variant="compact"
:::card title="Overview & Architecture" href="/getting_started/overview"
Getting Started
:::card title="Installation" href="/getting_started/installation"
Getting Started
:::card title="Quickstart" href="/getting_started/quickstart"
Getting Started
:::card title="Monitoring Builds" href="/guides/monitoring-builds"
Guides
:::card title="Evidence Scope & Hazards" href="/guides/evidence-scope"
Guides
:::card title="CLI Reference" href="/reference/cli-reference"
Reference
:::
