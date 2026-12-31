# io-mon usage

This guide documents the **`io-mon` command-line tool** and the **`io_mon`
library**. For what io-mon is responsible for (and what it deliberately is
not), see the _Scope & responsibilities_ section of the [README](../README.md).

For building/testing io-mon through reprobuild, see [`repro.nim`](../repro.nim);
for the standalone build, see _Building and testing_ in the README.

---

## Command-line tool: `io-mon`

The CLI (`cmd/io_mon_snoop.nim`, built to `build/bin/io-mon` by
`nimble buildSnoop`) is a thin entry point over the `runFsSnoopCli` driver in
`src/io_mon/cli.nim`. It has two verbs: **`run`** (capture) and
**`inspect`** (render an existing depfile).

The command line is declared once, in the
[clispec](https://github.com/metacraft-labs/nim-cli-spec) `cli:` language
(`src/io_mon/cli_description.nim`), and parsed by the parser clispec generates
from that declaration. `io-mon --help`, `io-mon run --help` and
`io-mon inspect --help` print the help generated from it, so they always list
exactly the flags the parser accepts. A command line the parser rejects (an
unknown flag, a flag without its value, a value outside a flag's set, a
missing command after `--`) is a usage error: clispec's `error:` block on
stderr and **exit 2**. A command line that parses but cannot run (no shim, an
unreadable depfile, an `--interest` or `--evidence` value that names nothing)
is reported as `io-mon: error: <message>` with exit 1.

A program that offers io-mon's command line under a command of its own splices
the same declaration (`ioMonCommandLineDescription()`, a compile-time proc that
imports only `std/macros`) into its own clispec description and hands the words
after its command to `io_mon/cli.runFsSnoopCli`, so both accept the same words.

### `io-mon run` — capture a command's dependencies

```
io-mon run [options] -- <command> [args...]
```

`run` injects the interpose shim around `<command>` (via
`DYLD_INSERT_LIBRARIES` on macOS, `LD_PRELOAD` on Linux,
`CreateRemoteThread`+`LoadLibraryW` on Windows), runs the command, merges the
captured fragments, and writes the iomon depfile. The CLI's own exit code is the
monitored command's exit status on success, or non-zero on a capture error
(the driver never raises — it converts errors to a stderr diagnostic + non-zero
exit so an out-of-process caller can fail-safe).

A SIGTERM, SIGINT or SIGHUP sent to `run` ends the capture, not just the CLI.
While the command runs, the CLI takes those signals over (unless the program
embedding it has already installed a handler or ignores them) and sends the same
signal to the monitored command. A signal the CLI's process inherited as ignored
(`nohup io-mon run …`) stays ignored, also when the CLI itself runs under an
enclosing io-mon capture. On Linux the monitored command starts with
SIGPIPE and SIGINT ignored only if the CLI was started so (a static program under
a CLI that is itself monitored still starts with SIGPIPE ignored). An ignored SIGHUP,
SIGINT, SIGQUIT or SIGTERM also reaches the programs the command starts; an
ignored SIGPIPE does not yet. Once that command exits, `run` finishes as
usual: it writes the depfile and deletes its scratch directories. Then it ends,
killed by the signal it received, so a shell or `timeout` sees the same exit
status as before. A second signal ends the CLI at once. SIGKILL cannot be
caught; the scratch it leaves is removed by a later start (below).

Every monitor start also removes scratch directories that an earlier host left
when it died without finishing. These are the `repro-fs-snoop-*` directories
in the temporary directory whose creating process (named in the directory
name, with its creation time) is no longer running, or whose pid now belongs to
a process that started after the directory was created. Directories of running
hosts, of other users, and symlinks are never touched. The temporary directory
is scanned at most once every ten minutes; a `repro-fs-snoop-reclaim.stamp`
file there records the last scan. POSIX only.

**Capture budget.** A run has a byte budget for everything its capture writes,
8 GiB by default; `--capture-budget <bytes>` sets another. On macOS and
Windows, and on Linux without the shared-memory set
(`REPRO_MONITOR_DEP_SHM_DISABLE`), where the capture is written as per-process
fragment files, the host puts a small `capture-budget` page in the run's
fragment directory (on Linux, a `repro-monitor-budget-…` file in `/dev/shm`
under a random name, which the fragment directory's `capture-budget-page`
names; `/dev/shm` must be tmpfs; without a page, or for a process that sees
another `/dev/shm`, as in a container, the run has no budget, and the
capture says so), and every monitored
process adds the bytes it writes. Past
the budget each process stops writing, records a `capture-budget-exceeded` loss, and the depfile is graded
`mcIncomplete`, so it is never cached. `run` then prints a line starting
`MONITOR DEFECT:` with the bytes used and the fragment count, and exits with the
monitored command's status as usual. A real workload is not expected to reach
the budget: a hit is presumed to be a defect in io-mon itself (duplicates, a
feedback loop, an unbounded retry), so please report it. On Linux the
shared-memory dependency set, when there is one, carries the same budget as its
chain budget: growth past it is refused, the run is graded incomplete, and `run`
reports it the same way.

A depfile path holds one run's depfile or nothing. Once its arguments are
accepted, `run` removes any file at the `--depfile` path before it starts the
command. The merge writes the new depfile to a temporary file in the same
directory and renames it onto the path only after the whole file is written, so
a reader sees either no file or a complete one. A run that fails before that
rename leaves no depfile at the path, never an earlier run's. `mergeFragments`
and `writeCanonical` publish the same way. Two concurrent runs that name the
same path are a caller error; the file left behind is one of the two, whole.
A path that leads to a device or a pipe, or through an entry of `/dev` or
`/proc`, such as `/dev/null`, `/dev/stdout` or `/dev/fd/3`, is written to directly
and never removed or replaced, also when a regular file is behind it. A run that
fails can then leave what was written there before.

On Windows a file cannot be removed or replaced while another process holds it
open without delete sharing (`FILE_SHARE_DELETE`), and the C runtime's `fopen`
does not grant it. A reader that holds the earlier depfile open therefore makes
the run fail, with an error that names the path, and never leaves a stale
depfile in place of this run's. When the earlier depfile cannot be removed,
`run` exits 1 with `cannot remove the earlier depfile at <path>` and does not
start the command. When the new depfile cannot be renamed onto the path, the
merge raises `cannot publish iomon depfile at <path>` (and `run` exits 1),
removes its temporary file, and leaves the path as it was. This has not yet
been run on Windows.

The `run` verb is optional for backward compatibility: a bare
`io-mon --depfile <out> -- <command>` works identically (the legacy
reprobuild `repro internal io monitor` form). The bare form takes the same
flags; they are declared `internal`, so help lists only `run` and `inspect`.

Options (each accepts both `--flag value` and `--flag=value`; given twice, the
last one wins):

| Option                      | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--depfile PATH`            | Where to write the captured iomon depfile. If omitted, a temp file is used and discarded after rendering.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `--events MODE`             | Stream the captured records in MODE. One of `none` (default), `text`, `jsonl`, `binary` / `binary-stream`; any other value is a usage error.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `--format MODE`             | Alias for `--events` (same `FsSnoopOutputMode` values).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `--event-stream PATH`       | Write the streamed events to PATH instead of stderr. **Required** when MODE is `binary`/`binary-stream` (so the binary stream stays separate from child output).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `--interest TOKENS`         | The event categories to capture, as a comma-separated subset of `file-reads,path-probes,file-writes,proc,lib,env,entropy,ambient` (the `REPRO_MONITOR_INTEREST` vocabulary — see [event-interest-filter.md](contributors/event-interest-filter.md)). **Omitting the flag, or passing an empty value in either spelling (`--interest ""` and `--interest=` alike), means all categories**, so every existing invocation keeps its current behaviour and a consumer that wants a reduced set must ask for one on each run; forgetting costs capture work, never a missed dependency. An unknown token alongside known ones is ignored (a newer consumer may name a category this build does not have); a value naming _no_ known token is refused rather than silently widened to "all". The pre-split spellings `file` / `proc` / `lib` / `nondet` / `ipc` are still accepted and expand to the categories their record kinds moved into; `ipc` expands to nothing, because `mrIpcConnect` is now captured unconditionally, and a value naming only such retired tokens is refused with its own diagnostic. The value io-mon then hands the monitored child is deliberately **not** the same string: `REPRO_MONITOR_INTEREST` carries the categories you asked for, plus `proc` (see below) and, while `IO_MON_BREAKAWAY_REPORT_DIR` is set, `file-reads` and `file-writes`, and then, after a `legacy-padding` marker, the pre-split spellings a shim built before the split needs in order not to record _less_ than you asked for. `legacy-padding` is a wire marker rather than a category and is refused on this flag. |
| `--evidence SCOPE`          | How much of what the monitor observes is **written down**. One of `full` (default) or `reads-only`. See [Evidence scope](#evidence-scope--how-much-of-what-is-observed-is-recorded) below (and [evidence-scope.md](contributors/evidence-scope.md)) — **`reads-only` carries a named hazard**. An unknown value is refused rather than widened to `full`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `--inline-site-tables PATH` | Linux x86-64: a sealed table of inline `syscall` sites, produced by the calling process (which must not itself be monitored), that spares each monitored process the start-up scan of an image the table covers. See [Inline site tables](#inline-site-tables) below. Omitted, or naming a table this build cannot use: every image is scanned, as without the flag.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `--exempt-image PATH`       | Linux: a file of the build's declared, hash-pinned toolchain closure whose raw `syscall` instructions may stay untrapped, its C runtime and loader included; repeatable. The host lists each, read through one descriptor, by device, inode, size, change time, the sha256 of its bytes and the device, inode and path `/proc/self/maps` shows for its own mapping of it, together with the C runtimes and loaders it trusts itself; the shim exempts a mapping only when it matches a listed identity, and the run is graded incomplete for an exemption the host did not list and for a loader or C runtime it did not list. No file name, directory or displayed path exempts anything.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `--nested-launcher PATH`    | Linux: an executable that may start a nested io-mon capture inside this run (an io-mon host the monitored tree runs, such as a build engine); repeatable. Each is listed in the run's settings by the sha256 of its content, beside io-mon's own executable, which is always listed. A nested capture is accepted only when its launcher is listed, started with no preload but the shim, and announced its settings before starting its tree; any other nested capture leaves the run incomplete (see [architecture.md](contributors/architecture.md), _Nested launchers_).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `--io-uring refuse\|allow`  | Linux: whether the monitored processes may create io_uring rings. `refuse` (the default): `io_uring_setup` fails with `ENOSYS`, as on a kernel without io_uring, so a program takes its fallback, which is recorded. `allow`: setup reaches the kernel, except for a ring with a kernel submission thread, and a process that uses a ring (submits through it, or maps one) makes the capture incomplete. Library: `FsSnoopRequest.ioUring`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `--capture-stdio`           | Capture the child's merged stdout+stderr instead of inheriting the parent's stdio (mirrors how the reprobuild engine launches monitored actions).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `--capture-stdio-path PATH` | Like `--capture-stdio`, but dump the captured bytes to PATH (implies `--capture-stdio`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `--`                        | End of options; everything after is the command + args to run. **Required.**                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

`--interest` narrows what the **depfile** contains, not what io-mon grades. The
process records (`proc`) are always captured: the `REPRO_MONITOR_INTEREST` value
handed to the child always names `proc`, the merge grades the process tree from
those records, and only then are they left out of a depfile that did not ask
for them. The same holds for every file-write record, whether it is an open for
writing (`file-reads`) or a write (`file-writes`): the merge refuses a
breakaway report (`IO_MON_BREAKAWAY_REPORT_DIR`, below) that a process in the
tree wrote, and it can tell only from those records. So a report is judged the
same way at every interest, and a capture grades as the full capture would.

`--exempt-image` has one use besides a build's own toolchain. `io-mon` trusts
the C runtime of the system's `/bin/sh` by itself only when root owns the files.
In a user namespace that does not map root it cannot see that, so where that
runtime is in a store and not at a distribution's usual place, as on NixOS, a
step started through `/bin/sh` is graded incomplete. A tool that creates such a
namespace calls `defaultListedImages()` (`io_mon/fs_snoop`) outside it and passes
the paths on, as `--exempt-image` or `exemptImages`. Each path must name the same
file inside the namespace, and none may come from the build.

With `--events text` / `--events jsonl` and no `--event-stream`, the rendered
event stream goes to **stderr**.

Example — capture what a compile reads/writes:

```sh
io-mon run --depfile build.iomon -- cc -c hello.c -o hello.o
io-mon inspect build.iomon
```

#### Evidence scope — how much of what is observed is recorded

```sh
io-mon run --evidence=full        # the default
io-mon run --evidence=reads-only
```

`--evidence` selects **how much of what the monitor observes is written down**.
It does not change what the monitor observes: the same events are detected
either way, and a monitoring _failure_ still downgrades the capture to
`mcIncomplete` exactly as it does today.

`full` records every observation, including **failed lookups** — searches for
paths that do not exist.

`reads-only` records only lookups that **found something**. Measured on one
`nim c` in this repo, with 81 `--path` entries on the command line: **8,663
records down to 2,548 (−70.6%)**, and the 6,115 records removed are failed
existence lookups and nothing else — the set of lookups that found something is
identical in both captures. A build performs far more searching than reading,
and most of what it searches for is absent.

It exists so io-mon's dependency evidence can be compared like for like with
tools that consume compiler-emitted depfiles (ninja via `gcc -MD`), which list
headers actually opened and never headers searched for.

Omitting `--evidence` means `full`. Writing it and naming nothing this build can
evaluate — an unknown scope (`--evidence=writes-only`) or no scope at all
(`--evidence=`) — is refused, naming what was rejected and the valid set, rather
than being widened back to `full`: silently widening would discard the reduction
you asked for without a word.

##### The hazard, exactly

The risk is **one-directional**. It affects the question _"is this build up to
date?"_, and only for changes of one shape — something that did not exist, or
could not be reached, becoming available:

| change to your tree                                                                                         | detected under `reads-only`? |
| ----------------------------------------------------------------------------------------------------------- | ---------------------------- |
| a file the build read is **modified**                                                                       | ✓ yes                        |
| a file the build read is **deleted**                                                                        | ✓ yes                        |
| a file is **added** that shadows one earlier in a search path                                               | ✗ **no**                     |
| a file that **exists but could not be opened** becomes openable (a `chmod`, a directory replaced by a file) | ✗ **no**                     |

Rows 3 and 4 are one rule with two faces: **`reads-only` records only lookups
that succeeded, so any later change that makes an unsuccessful lookup succeed is
invisible.** Row 1 does not cover row 4, however much it looks as though it
should — the file is **not recorded at all**, so "a file the build read" never
names it.

Row 4 exists because the record cannot tell _why_ a lookup failed: `open`
returns `-1` for `ENOENT` and for `EACCES` alike, a failed `stat` is classified
as "absent" whatever the reason, and no errno is carried in the depfile. So
`EACCES`, `EISDIR` and `ELOOP` lookups are dropped alongside genuine absences.
Measured on a real `nim c`: 5 of 2,104 dropped records name a path that exists
(all `/dev/tty`).

Worked example: compiling a module, the compiler looks for
`libs/repro_core/src/repro_core/types.nim`, does not find it, and resolves
`types` from elsewhere. Under `full` that failed lookup is recorded, so creating
that file later invalidates the action. Under `reads-only` it is not recorded,
the key is unchanged, and the build reports "up to date" while compiling against
the old module. This is the same staleness ninja exhibits when you add a header
earlier in the include path.

Recovery is a capture at `--evidence=full` (or a clean build); nothing is
corrupted.

##### What it does **not** affect

- **What was built.** The output bytes are a function of the inputs actually
  used, so a narrower _record_ of those inputs does not change the artefact.
- **Completeness grading.** `reads-only` is a deliberate choice, not a
  monitoring failure, so it does not report `mcIncomplete`; a real monitoring
  failure still does. An `mrEventLoss` can never be dropped by the narrowing.

##### How a consumer is protected

Every depfile records the scope it was captured under. Read it through the
accessors, never off the field:

```nim
let dep = readMonitorDepFile(path)
if not observedEvidenceScopeCovers(dep, esFull):
  if statesUnevaluableEvidenceScope(dep):
    echo "capture declares evidence scope '",
      dep.observedEvidenceScopeToken, "', which this build cannot evaluate"
  # …recompute locally rather than trust it.
```

- **Absent** stamp ⇒ `esFull`. Every depfile written before this existed
  recorded everything, so it keeps its meaning.
- **Present and recognised** ⇒ that scope.
- **Present but unrecognised** (a scope a newer io-mon added) ⇒ covers nothing;
  every consumer rejects, and `observedEvidenceScopeToken` names what it
  declared so the residual can be reported rather than merely detected.

The check is one-way on purpose: full evidence is strictly stronger, so it is
always acceptable to a `reads-only` consumer. The scope is **not** part of any
action-cache key — keying on it would stop a careful teammate's full-evidence
result from being usable by anyone who opted into the reduced scope.

### `io-mon inspect` — render an existing depfile

```
io-mon inspect <depfile> [--format text|json]
```

`inspect` decodes and prints a previously captured iomon depfile. The format
defaults to `text`; `json` emits the full structured form. (`--events` is
accepted as an alias for `--format` here.) The flag and the path may come in
either order.

> **Note:** `inspect` supports only `text` and `json`. `jsonl` is a _streaming_
> mode for `run --events jsonl`, not an `inspect` format — passing
> `--format jsonl` to `inspect` is a usage error. (`renderMonitorDepFile` in
> `src/io_mon/render.nim` only implements `text` and `json`.)

Sample `text` output:

```
iomon version=2 records=4 completeness=mcComplete
#0 mrProcessStart pid=54321 tid=1
#1 mrFileRead pid=54321 tid=1 path=/usr/include/stdio.h
#2 mrLibraryLoad pid=54321 tid=1 path=/usr/lib/libfoo.dylib detail=...
#3 mrFileWrite pid=54321 tid=1 path=/path/to/hello.o
summary records=4 processes=1 observations=3 eventLoss=0
```

The `completeness=` field on the first line is the **honest completeness
signal**: `io-mon` records the files that the processes it follows read and
write, and `mcIncomplete` says that it knows something is missing, so the
consumer must conservatively re-run. `mcComplete` means that it knows of nothing
missing. The record-kind tokens (`mrProcessStart`, `mrFileRead`,
`mrFileWrite`, `mrPathProbe`, `mrLibraryLoad`, `mrIpcConnect`, `mrEventLoss`, …)
correspond to `MonitorRecordKind`.

### Environment variables

Variables a user or consumer cares about:

| Variable                       | Role                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `REPRO_MONITOR_SHIM_LIB`       | **Operator override** for the shim shared-library path. Honoured first by `findShimLibrary()`; otherwise the canonical `build/lib/librepro_monitor_shim.<ext>` layout is probed. A set-but-nonexistent value is a **hard error**, never a silent fall-back to a discovered shim — see below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `CT_SANDBOX_TOOLS_DIR`         | macOS SIP bypass: directory of non-SIP drop-ins for `/bin/sh`, `/bin/cat`, coreutils, etc. If unset, `run` creates and populates a temp one. Missing entries also resolve through `STACKABLE_HOOKS_TOOLS_DIR` and the build-embedded shipped bundle, including with empty `PATH`. Point it at a pre-built portable bundle (`scripts/build-sandbox-tools.sh`) to widen subtree coverage.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `REPRO_MONITOR_BLESSED_DAEMON` | Set by an agent harness that wraps the build (Agent Harbor) to name its one daemon connection: `endpoint=unix:<absolute socket path>;client=<absolute library path>[;client=...]`, exactly one endpoint and one to three client libraries. A connect to that endpoint whose identity holds (the exact path, a socket and not a symlink, owned by the process's uid, with a peer of that uid) is not an out-of-tree IPC loss; no other connect is ever exempted. The clients' own file, environment and entropy work, and the loads of their own images, are elided and counted (depfile reference, "Elided Participant Work"). Any other value is refused whole and blesses nothing. **Only the action's own value counts:** a build step could set the variable for its children, naming a socket it serves and its own library as a client. So the monitor's host writes the value the action was started with into its fragment directory (`blessed-daemon`), and the shim honours the variable only when it equals that pin, read through the fragment directory it writes its records to. A different pin marks the process start `blessed=diverged`, a missing or unreadable one `blessed=unverified`, and either way connects to the named endpoint carry `blessed=refused` and nothing is elided. A matching pin is honoured on macOS and on both Linux transports: on the shared-memory transport the host's pin travels in the dependency set, and on the file transport it is read through the same directory handle every fragment is written through (depfile reference, "Elided Participant Work"). |
| `IO_MON_BREAKAWAY_REPORT_DIR`  | Directory where a cooperating "trusted daemon" drops breakaway reports; `mergeFragments` folds the daemon-read files into the depfile and exempts the one connection each report accounts for (`docs/site/content/guides/monitoring-builds.md`, "Compiler Daemons & Breakaway Processes"; BuildXL Trusted-Tools prior art).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

The merge refuses a report when the shim recorded a process inside the
monitored tree writing it, and it does so at every `--interest`: the shim
records every file write under every interest, and while
`IO_MON_BREAKAWAY_REPORT_DIR` is set the host also asks the shim for
`file-reads` and `file-writes`, so a shim from an earlier io-mon records them
too. The host leaves those records out of a depfile that did not ask for them
only after the merge has checked who wrote each report. A write the shim does
not see (a raw system call that bypasses it, or a helper outside the tree) is
not caught by this check, at any interest.

Variables the **driver sets for the shim** (you normally do not set these by
hand): `REPRO_MONITOR_FRAGMENT_DIR` (per-capture fragment-log dir),
`REPRO_MONITOR_OUTPUT` (depfile path), `REPRO_MONITOR_SESSION` (capture id),
`REPRO_MONITOR_SETTINGS` (the launcher's read-only settings file for the run;
on Linux the shim takes its capture values from that file, not from the
environment, and a process that captured with other settings makes the run
`mcIncomplete` — see
[architecture.md](contributors/architecture.md), _Launcher settings_).

Variables for the **shim build script** (`scripts/build_shim.sh`):
`STACKABLE_HOOKS_SRC` (sibling `nim-stackable-hooks/src` override),
`IO_MON_SHIM_OUT_DIR`, `IO_MON_SHIM_NIMCACHE_DIR` (absolute output / nimcache
dirs for read-only source trees), `IO_MON_BUILD_MODE` (`debug` | `release`).

**Debug-only diagnostics** — these are compiled out of a `release` shim and are
no-ops there; in a `debug` shim they enable per-mechanism A/B attribution
**only** and can never weaken a production capture:
`IO_MON_DEBUG_DISABLE_BODYPATCH`, `IO_MON_DEBUG_DISABLE_INTERPOSE`,
`IO_MON_DEBUG_SKIP=<names>`.

---

## Library: `import io_mon`

`import io_mon` (`src/io_mon.nim`) re-exports the public API of every submodule:
`types`, `capabilities`, `writer`, `reader`, `render`, and `fs_snoop`. (The
`shim/*` and `hooks/*` modules are `--app:lib` entry points, not part of the
importable API.)

### Key types (`io_mon/types`)

- `MonitorDepFile` — the decoded depfile: `version`, `producerVersion`,
  `backendFamily`, `requiredFeatures`, **`completeness`** (`MonitorCompleteness`),
  `profile`, `capabilityGaps`, `summary`, and `records: seq[MonitorRecord]`.
- `MonitorRecord` — one observation: `kind: MonitorRecordKind`,
  `observationKind`, `seq`, `osPid`, `parentOsPid`, `threadId`, `childOsPid`,
  `result`, `flags`, `probeResult`, `path`, `detail`. The observer fields
  (`osPid`, `parentOsPid`, `threadId`, `childOsPid`) are `0` on library loads,
  environment, sysctl and clock reads everywhere, and on file opens, reads,
  probes and directory enumerations that travelled Linux's set transport; see
  "Observer Attribution" in `docs/site/content/reference/depfile-format.md`.
- `MonitorRecordKind` — `mrProcessStart`, `mrProcessExec`, `mrProcessSpawn`,
  `mrFileOpen`, `mrFileRead`, `mrPathProbe`, `mrFileWrite`, `mrEventLoss`,
  `mrDirectoryEnumerate`, `mrBackendProfile`, `mrCapabilityGap`,
  `mrIpcConnect`, `mrLibraryLoad`, `mrEnvRead`, `mrSysctlRead`,
  `mrNonDeterministic`, `mrTimeRead`, `mrExternalContent`, `mrPathMutation`,
  `mrConnectAttempt`, `mrParticipantElision`. (Wire-stable; new kinds are
  appended, never renumbered.)
- `MonitorCompleteness` — `mcComplete` | `mcIncomplete`.
- `FsSnoopRequest` — the capture request the CLI driver consumes (`command`,
  `depFilePath`, `eventStreamPath`, `streamMode`, the stdio-capture fields).

### The process-start image

Every monitored process image emits one `mrProcessStart` (and a fork child
that keeps recording emits its own). Its `path` is the file that image runs,
as the kernel resolved it, not as the program spelled it:

| OS      | Source                                                      | Form                                           |
| ------- | ----------------------------------------------------------- | ---------------------------------------------- |
| Linux   | `readlink("/proc/self/exe")`, read once at shim init        | absolute, every symlink resolved (physical)    |
| macOS   | `proc_pidpath(getpid())`, read once at shim init            | absolute, every symlink resolved (physical)    |
| Windows | `QueryFullProcessImageNameW` of the process, flag 0 (Win32) | absolute `C:\dir\tool.exe`, a symlink's target |

The `mrProcessExec` and `mrProcessSpawn` records carry what the program
PASSED, and that does not locate the file: `posix_spawnp` and the `execvp`
family pass a bare name that the program's own `PATH` resolves (the program may
have changed it); a relative path resolves against the working directory at the
exec, which nothing records; `fexecve` and `posix_spawn` with a `chdir` file
action pass a descriptor or a directory the exec record does not name; and
`CreateProcessW` without an application name searches for the command line's
first token. The child's process-start answers all of these the same way.

A successful `posix_spawn` or `posix_spawnp` writes its `mrProcessSpawn`
(`childOsPid` = the child) whether or not the caller passed a pid pointer.
POSIX allows a NULL one, and the shim lends the call a slot of its own, so
fire-and-forget callers and callers that reap with `wait` are recorded like
any other. On Linux it is the only record the spawning process writes that
names the image a `posix_spawn` child runs, because glibc performs the child's
`execve` below the interposed symbol (`tests/posix/test_io_mon_spawn_record_without_pid.nim`).

On Linux, a `fork`, `vfork`, `clone` or `clone3` that a program makes through
`syscall(2)` or its own inline `syscall` instruction is recorded too, by the
parent, as an `mrProcessSpawn` naming the child (`childOsPid` and `result`
are the child's pid; `detail` is the call's name and `route=syscall` or
`route=inline`), as the libc `fork` hook records a fork. A child that runs in
its creator's memory until it execs or exits (`vfork`, or a clone with
`CLONE_VM | CLONE_VFORK`) is marked `vfork=1`: it records a process-start only
if it execs, so the unmonitored-subtree check does not expect one from it, as
for the child of glibc's `vfork(3)`, which writes no spawn record. Its execs
are still checked: each monitored image it execs records one start, so a
`vfork=1` child with more successful execs than process-starts ran its last
image unmonitored, and the capture is incomplete. A failed call made no child
and writes nothing. A `CLONE_VM` process writes no spawn record (it is graded
by its own loss, below), and a thread created outside `pthread_create` (a raw
`CLONE_THREAD` clone), or a vfork child given a TLS block of its own
(`CLONE_SETTLS`), is an event loss naming both flags, because it runs on
thread-local state the shim did not set up for it
(`tests/linux/test_io_mon_linux_syscall_vfork_on_callers_stack.nim`,
`tests/linux/test_io_mon_shim_inline_clone_child_stack.nim`).

What a consumer should know:

- **Physical, so judge it as one.** Symlinks are resolved and there is no `..`,
  unlike the path spelling of file records (see `docs/site/content/reference/depfile-format.md`).
  A program reached through a symlink is recorded as the link's target, never
  as the link.
- **The image is the file the kernel runs.** For a `#!` script that is the
  interpreter; the script itself is the exec record's path. A fork child that
  does not exec records its parent's image, which is the file it runs.
- **Linux spellings to expect.** The link is read at shim init, before the
  program's `main`. An image already unlinked or replaced by then (a program
  run through `fexecve` of a file it deleted, for example) reads
  `<path> (deleted)`, and an image run from a memory file descriptor reads
  `/memfd:<name> (deleted)`. Both are recorded verbatim. The first CAN sit
  under the directory the file was in, so a prefix test would place it there;
  it does not name a file that exists. Such captures are graded `mcIncomplete`
  anyway: the shim's inline-syscall scan cannot open the image's executable
  sections ("skipped image without a readable executable-section table") and
  reports that as a loss.
- **Trust: self-reported, like every shim record.** The value is read and
  written by the monitored process itself, through the same channel as its
  exec, spawn and file records. Code that tampers with io-mon's own evidence
  (emitting records itself, writing the fragment directory, raw system calls,
  or, on Linux, `prctl(PR_SET_MM_EXE_FILE)` with `CAP_SYS_RESOURCE`) can forge
  or suppress it, exactly as it can every other record. That is within
  io-mon's stated scope (accidental behaviour, not a tree that tampers with
  its own monitor), and it opens no channel the exec records did not already
  have. A consumer that must be sound against a hostile action needs an exec
  observer outside the monitored process: on Linux an eBPF
  `sched_process_exec` probe, seccomp user notification or ptrace; on macOS
  EndpointSecurity's exec event; on Windows ETW's kernel process provider or a
  kernel process-notify callback.
- **Unresolved is explicit.** When the image cannot be read whole, `path` is
  empty and `detail` carries the token `image=unresolved`. An empty `path`
  WITHOUT that token comes from a shim that predates the field.
- **No wire version change.** `path` already exists on every record and older
  readers decode it unchanged, so the envelope version (`IomonVersion`) stays
  2; see the rule on `IomonVersion` in `src/io_mon/types.nim`.

Pinned by `tests/posix/test_io_mon_process_start_image.nim` (Linux and macOS:
`posix_spawnp` and `execvp` of a bare name through a `PATH` the program set,
with a decoy on the inherited `PATH`; a relative path after `chdir`;
`posix_spawn` with a `chdir` file action; a symlinked executable; `fexecve` on
Linux) and `tests/windows/test_io_mon_windows_process_start_image.nim` (a bare
name through a `PATH` the root set, a relative path, a symlink).

### Reading a captured depfile (`io_mon/reader`)

```nim
import io_mon

let dep = readMonitorDepFile("build.iomon")   # raises MonitorDepFileReaderError on bad/partial data
if dep.completeness == mcComplete:
  for r in dep.records:
    if r.kind in {mrFileRead, mrLibraryLoad}:
      echo "input: ", r.path
    elif r.kind == mrFileWrite:
      echo "output: ", r.path
else:
  # NEVER treat an mcIncomplete capture as an authoritative dependency set —
  # the consumer must conservatively re-run / rebuild.
  discard
```

- `readMonitorDepFile(path)` / `readMonitorDepFile(path, options)` — decode +
  validate; raises `MonitorDepFileReaderError` on a missing/truncated/corrupt
  file (a partial iomon write fails validation by design — it must not be
  trusted).
- `tryReadMonitorDepFile(path, options): MonitorDepFileReaderResult` — non-raising
  variant returning `Option[MonitorDepFile]` + diagnostics.
- `streamMonitorDepFile(path)` — iterator over `FsSnoopStreamItem`s (records +
  a trailing summary) without materialising the full record seq.

### Writing / merging (`io_mon/writer`)

- `mergeFragments(fragmentDir, outputPath; breakawayReportDir = ""; expectedRootPid = 0): MonitorDepFile`
  — merge a capture's per-thread fragment logs into the canonical depfile and
  compute completeness. It reads only regular files and never blocks on an
  entry of the directory; a fragment-named entry that is not a regular file
  (a FIFO, a symlink, a directory) is reported as event loss, naming it, and
  the capture is `mcIncomplete`.
- `writeCanonical(outputPath, records)` / `encodeCanonical(records): seq[byte]`
  — encode an explicit record set (used by tests and by consumers that
  synthesize records).

### Rendering (`io_mon/render`)

- `renderMonitorDepFile(path, format)` — `format` is `"text"` or `"json"`.
- `renderMonitorDepFileText` / `renderMonitorDepFileJson` — render an
  in-memory `MonitorDepFile`.
- `renderMonitorStreamItemText` / `renderMonitorStreamItemJsonl` — render a
  single stream item.

### The command line (`io_mon/cli`, `io_mon/cli_description`)

Not re-exported by `import io_mon`: the library API carries no command-line
dependency. These two modules need the clispec library
([nim-cli-spec](https://github.com/metacraft-labs/nim-cli-spec), a leaf that
depends on nothing but the standard library); `cli_description` needs only
`std/macros`.

- `runFsSnoopCli(programName, args): int` (`io_mon/cli`) — the full CLI as a
  library call (what `cmd/io_mon_snoop.nim` delegates to). Never raises;
  returns the exit code: 0 for a help request, 2 for a usage error, 1 for any
  other failure (`<programName>: error: <message>`), else the monitored
  command's status.
- `parseFsSnoopArgs(args): ParsedFsSnoopCommand` / `fsSnoopCommandOf(conf)`
  (`io_mon/cli`) — the generated parser's result as the `FsSnoopRequest` (or
  the `inspect` call) the driver runs; `IoMonCommandLine` is the generated
  configuration object (`load`, `helpText`, `printHelp`, `printError`, ...).
- `ioMonCommandLineDescription(): NimNode` (`io_mon/cli_description`,
  compile time) — the `cli:` body of the command line, to splice under a
  command of another program's clispec description.

### Driving a capture (`io_mon/fs_snoop`)

- `findShimLibrary(): string` — resolve the shim shared library
  (`$REPRO_MONITOR_SHIM_LIB` first, then the canonical build layout); empty
  string if no discovery candidate is found. If `$REPRO_MONITOR_SHIM_LIB` is
  **set but does not name an existing file**, this raises `IOError` rather than
  returning a discovered shim: an override is a pin, so honouring it "first"
  has to mean honouring it, not preferring it. Falling through would run the
  capture under a _different_ shim than the operator pinned and still report
  `mcComplete`, with no diagnostic anywhere — a stale pin or a typo would
  silently change the provenance of the evidence.

### The public host API — `runMonitored` (the blessed parent-host entry point)

A parent that wants io-mon's guarantees around an arbitrary command should call
the **public batch host API** rather than shelling out to the CLI or
hand-rolling the shm/consumer setup:

```nim
import io_mon

var req: FsSnoopRequest
req.command = @["cc", "-c", "hello.c", "-o", "hello.o"]
req.depFilePath = "build.iomon"
req.streamMode = fsoNone

let res = runMonitored(req)          # owns the ENTIRE lifecycle
if res.exitCode == 0 and res.completeness == mcComplete:
  for r in res.records:
    if r.kind in {mrFileRead, mrLibraryLoad}: echo "input: ", r.path
else:
  discard                            # mcIncomplete ⇒ conservatively re-run
```

- **Inside an enclosing capture** (Linux; the host itself runs under another
  io-mon capture, so `REPRO_MONITOR_FRAGMENT_DIR` is set in its environment),
  the result is never `mcComplete`: it carries the event loss
  `nested capture: completeness is decided by the enclosing capture's merge`
  (`NestedContingentLoss`). Its evidence goes to the enclosing run, whose merge
  is the one that decides; a consumer must not cache or publish on the nested
  result alone. A host that sets up a nested run itself
  (`writeMonitorImageList`, `mergeFragments`) records the same loss.
- `runMonitored(req: FsSnoopRequest): MonitorResult` — the consumer-side
  batch entry point, and the reference behaviour every other launch path is
  diffed against. It runs the whole producer/consumer lifecycle: resolve
  the shim → (Linux) create the consumer-owned `nim-shm-gset` and export
  `REPRO_MONITOR_DEP_SHM` + `REPRO_MONITOR_APP_ID` → inject the shim and spawn
  the process tree → wait → run the descendant grace → snapshot the deduped
  set → write the canonical depfile (passing the spawned root pid as the R1
  root-guard) → on finish `markConsumerGone` + detach. **LF-2** (no orphan
  spill: a producer never runs without a consumer) and **LF-4** (consumer
  liveness) hold _by construction_ for any parent that uses it.
  Prefer this to copying `fs_snoop`'s driver: a copy that skips the set/consumer
  setup is exactly the producer-with-no-consumer bug (LF-2) this API prevents.
  It still raises on a genuine setup failure (no shim / unsupported platform);
  the CLI wrapper `runFsSnoopCli` converts those to a diagnostic + non-zero exit.
  It is literally `finishMonitor(startMonitor(req))` — see
  _The decomposed host API_ below — so the batch and streaming forms are one
  implementation and cannot drift apart.
- `MonitorResult` — `exitCode` (the monitored command's status), `depFilePath`
  (where the canonical iomon depfile was written), and `depFile` (the merged
  `MonitorDepFile`: `records`, `completeness`, summary, …). Convenience
  accessors `res.completeness` and `res.records` read through to `depFile`.

`REPRO_MONITOR_APP_ID` scopes the cross-restart reaper so one application never
reaps another's shared-memory segments; it defaults to `"io-mon"`. A consumer
that shares a segments directory (e.g. reprobuild/codetracer) sets it to its own
tag before calling `runMonitored`, and the API re-exports the resolved value to
the child so producers derive the same reaper scope.

### Per-call environment and working directory

`FsSnoopRequest.env` (a `seq[(string, string)]`) and `FsSnoopRequest.cwd` apply
to the monitored child ONLY. `env` entries are layered on top of the environment
this process already has (later duplicates win), and io-mon's own injection
variables are applied on top of those, so a caller can extend `LD_PRELOAD` but
cannot switch monitoring off by accident. `cwd` empty means "inherit the host's
current directory". On Windows the composed environment is case-insensitive, as
the OS's is, so a `Path` entry in `env` overrides the inherited `PATH` rather
than joining it as a second variable — and, for the same reason, spelling an
injection variable in a different case does not get you a second copy that might
win: `repro_monitor_shim_lib` in `env` still loses to io-mon's
`REPRO_MONITOR_SHIM_LIB`.

`runMonitored` mutates **nothing** process-global on any of the three arms: the
injection variables travel through the spawn, so N monitors may run concurrently
on N threads of one host process and each gets its own uncontaminated evidence. On POSIX the spawn is
`osproc.startProcess(env = …)`; on Windows it is
`stackable_hooks.runWithMonitorShim`, whose `env` parameter takes the child's
**complete** environment and encodes it into an explicit `CreateProcessW`
environment block. All three arms compose that environment with one helper
(`fs_snoop.childEnv`), so the layering rule above holds identically everywhere.

The working directory is the child's alone on every arm: Linux `chdir`s in the
forked child, macOS adds it to the spawn with
`posix_spawn_file_actions_addchdir_np`, and Windows passes
`lpCurrentDirectory`. No arm changes the host's working directory, even
briefly, so a host thread's relative paths are never resolved against another
monitor's `cwd`.

Executable resolution still uses the HOST's `PATH` on every arm, and `env` does
not redirect it — same answer on all three arms, reached three different ways:

- **Linux.** `osproc`'s fork path resolves `command[0]` with `findExe` _inside
  the forked child_, whose `environ` is still the parent's, and then `execve`s
  the resolved absolute path with the child's environment. The search therefore
  never sees `env`.
- **macOS.** `osproc` uses `posix_spawnp(…, env)` instead, and `posix_spawnp`
  takes its `PATH` from the **calling** process's environment, not from the
  `envp` it is handed.
- **Windows.** `CreateProcessW` is called with `lpApplicationName = NULL`, whose
  documented search uses the **calling** process's `PATH` and never
  `lpEnvironment`'s. (`runWithMonitorShim` resolves a bare `command[0]` with
  `findExe` for its MSYS/Cygwin fork-runtime check, i.e. from that same host
  `PATH`, so the image it inspects is the image that runs.)

Only the Linux row has been verified by execution in this workspace; the other
two are read off the platform contracts. Pass an absolute `command[0]` when
`env` changes `PATH` and you care which binary runs. `depFilePath`,
`eventStreamPath` and `captureStdioPath` are resolved by the host, not the
child, and are unaffected by `cwd`.

### The decomposed host API — `startMonitor` / `pollMonitor` / `finishMonitor`

`runMonitored` blocks until the monitored command exits, which serialises a
caller whose scheduler polls N in-flight children in one loop. The same
lifecycle is therefore available in three steps:

```nim
var handles: seq[MonitorHandle] = @[]
for req in requests:
  handles.add startMonitor(req)          # consumer up, tree spawned, no wait

var results: seq[MonitorResult] = @[]
var remaining = handles.len
while remaining > 0:
  for i in 0 ..< handles.len:
    if handles[i].live and pollMonitor(handles[i]):   # never blocks (see below)
      results.add finishMonitor(move(handles[i]))     # CONSUMES the handle
      dec remaining
  sleep(5)
```

- `startMonitor(req: FsSnoopRequest): MonitorHandle` — everything `runMonitored`
  does before its wait. Raises on a genuine setup failure, and a raise leaves
  nothing behind (no spawned tree, no mapped consumer, no scratch directory).
- `pollMonitor(h: var MonitorHandle): bool` — `true` once the monitored root has
  exited. Non-blocking on POSIX. It is not a drain: the transport dedups at the
  producer and is snapshotted once at finish, so polling more often gets no
  consumer-side work done sooner — what it buys is the caller's own scheduling.
  Raises `ValueError` on a handle that is not live.
- `finishMonitor(h: sink MonitorHandle): MonitorResult` — waits if the root has
  not exited, runs the descendant grace (unskippably — see below),
  snapshots the set, writes the canonical depfile, releases the consumer. The
  result is obtainable only by giving up the handle.
- `cancelMonitor(h: var MonitorHandle)` — ends the monitored tree now: the
  root and every process it created, including one that left its process
  group or session. The handle is still finished as usual, and the root is graded
  from how it ended (a cancelled root died by SIGKILL, which is not a fault).
  On Linux the monitor's reaper kills the tree; a nested host and macOS kill
  the root; on Windows the call does nothing yet.
- `monitorLifecycleCounts(): tuple[started, finished, released, live, settled: int]`
  — the process-wide census. A host can assert `live == 0` at shutdown;
  `finished < released` means somebody dropped a handle; `settled` counts the
  monitors whose descendant guard ran, and equals `finished` (see below).

**The descendant guard is not yours to remember.** A monitored tree
can leave a DETACHED DESCENDANT behind — the root exits, but a daemonized child
keeps reading and writing files outside the evidence. On Linux, io-mon detects that by
scanning `/proc/*/environ` for this run's injection needles and, past a grace
window (`IO_MON_LINUX_DESCENDANT_GRACE_MS`, default 500), publishing an
event-loss marker that downgrades the edge to `mcIncomplete`. Because
`/proc/<pid>/environ` is the process's own stack, not a copy taken at exec, a
descendant that overwrites its needles in place (or reuses the argv+environ
area for a process title, as PostgreSQL does) is invisible to that scan; so
the Linux guard also checks the **tree ledger** the shim keeps, exactly as the
macOS guard does (see "The macOS tree-lifetime guard" below; on Linux an
entry's start time is field 22 of `/proc/<pid>/stat`). A live ledger process
that no longer carries the needles publishes
`linux recorded descendants still live after root exit pids=<p,...> run=<id>`.
A round of the guard reads the ledger, checks its entries and the needles, and
reads the ledger again; it is conclusive only when nothing is live and both
reads agree. A round whose second read found entries the first did not has not
checked those processes (a fork child writes its own entry before it runs
program code, and may clear its needles right after), so when the window has
closed on such a round, and nothing else in it was live, the guard does not
end there: it runs further rounds, one poll interval apart, until a round
reads the same ledger twice and is graded like any other, or until
`IO_MON_LINUX_DESCENDANT_GRACE_CEILING_MS` (default 5000, never below the
window) has passed since the guard started. Only that ceiling publishes
`linux descendant guard could not settle the tree ledger: entries kept appearing after root exit entries=<n> grace-ms=<spent> ceiling-ms=<c> run=<id>`.
The extension cannot complete a capture by itself: completion still needs a
conclusive round with nothing live;
a ledger that cannot be read, or has no entry for the root, publishes
`linux descendant guard failed: …` (a root the spawn site already reported as
`uninjectable image: root spawn: …` never loaded the shim, so its missing
entry is not reported a second time). A ledger pid is relative to its writer's
pid namespace, so a tree that runs a process in another pid namespace (for
example `unshare --pid --fork`) publishes
`linux descendant guard failed: the monitored tree ran processes in another pid namespace pidns=<ino,...> …`
at once instead of checking those pids against unrelated host processes; a
shim that cannot write an entry
publishes `linux tree ledger write failed errno=<e> pid=<p>`, and one that
cannot read its own pid namespace (no `/proc` in its mount namespace or
chroot) reports the write as failed for that reason. A process created with
CLONE_VM that is neither a thread nor a vfork child shares its creator's
memory and thread state, which the shim cannot keep apart, so its creator
publishes `linux CLONE_VM process (not a thread or vfork child): …` once per
process, beside the child's ledger entry, whichever way the process was
created: glibc's `clone(3)`, `syscall(2)`, or the program's own inline
`clone` / `clone3` instruction on x86_64 (pinned for that route by
`tests/linux/test_io_mon_shim_inline_clone_child_stack.nim`). The creator writes that entry, and
when the write fails it publishes
`linux tree ledger write failed in the creator of a CLONE_VM process (…)`
instead of the `errno=`/`pid=` form: the parenthesis says either that the
entry could not be written, or that it was written but the creator's pid
namespace could not be read. It carries no errno and no pid, because the
child already runs on the creator's memory and thread state, so the creator
writes a frame encoded at shim init with raw system calls only (all pinned by
`tests/linux/test_io_mon_linux_tree_ledger.nim`). Reporting
`mcComplete` where the batch entry point reports `mcIncomplete` would be a false
cache hit for the whole action, so the guard is **not** exported as a step you
call: it is the first act of the single funnel every `MonitorResult`'s evidence
is produced by, and that funnel refuses to merge for a monitor the guard has not
marked. A decomposed host therefore grades an edge exactly as `runMonitored`
does, and cannot opt out. Pinned by
`tests/linux/test_io_mon_external_host_descendant_guard.nim`, which runs a real
detached descendant past a real grace window down both launch paths. Windows
has the same guarantee through its Job Object guard (the next paragraph), and
macOS through its kernel census (the paragraph after it). Both run at the same
point of the same funnel.

**The Windows tree-lifetime guard (normative).** Windows has a kernel
primitive for this: the Job Object. What a host can rely on:

- Every monitored root gets a fresh job. The launcher assigns the root to it
  while the root is still suspended, before the loader, the shim or the
  program has run an instruction. Every process the tree creates is then
  created by a member, and joins the job.
- The job permits no breakaway: neither `JOB_OBJECT_LIMIT_BREAKAWAY_OK` nor
  `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` is set, and the launcher verifies
  that before the root runs. **Behaviour change:** a monitored program that
  calls `CreateProcess` with `CREATE_BREAKAWAY_FROM_JOB` now gets
  `ERROR_ACCESS_DENIED`. The job is the root's immediate job, so a host or CI
  job that does permit breakaway cannot let a descendant out either
  ([Nested Jobs](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs)).
  The evidence names the refusal: the spawn record of every `CreateProcessW`
  and `CreateProcessA` call carries, in `flags`, the creation flags the
  caller passed (without the `CREATE_SUSPENDED` the shim adds), and a call
  that failed carries its Win32 error as an `err=<n>` token in `detail`. A
  build that fails because a program treated the refusal as fatal can be
  traced to a spawn record with `CREATE_BREAKAWAY_FROM_JOB` in `flags` and
  `err=5`. `result` stays the call's BOOL.
- After the root exits, the capture is `mcComplete` only if the job's
  `ActiveProcesses`
  ([JOBOBJECT_BASIC_ACCOUNTING_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information))
  reaches 0 within a grace window: `IO_MON_WINDOWS_DESCENDANT_GRACE_MS`
  (default 500) and `IO_MON_WINDOWS_DESCENDANT_POLL_MS` (default 25). They
  are read like the Linux knobs. The count is the proof, not the job's
  completion-port messages, whose delivery Microsoft documents as not
  guaranteed.
- If members are still alive when the window ends, the capture publishes
  `windows job descendants still live after root exit active=<n> pids=<p,...> images=<i,...> run=<id>`
  and grades `mcIncomplete`, as Linux does for a detached descendant. Those
  members are **left running**: the job has no
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and closing it does not end them. That
  includes a child whose injector ended while the child was parked at its entry
  point: it is counted here like any other member. nim-stackable-hooks'
  `docs/windows-borrowed-call-deadline.md`, "Who owns a parked or borrowed
  child", specifies that such a child ends with its injector; a capture does
  not rely on it. A long-lived server a step leaves behind (`mspdbsrv.exe`, MSBuild nodes,
  `VBCSCompiler.exe`) makes the step incomplete by design. Keep such servers
  out of steps you want cached.
- If the guard cannot be established, the command still runs and the capture
  publishes one specific `mrEventLoss` saying why. Every such detail starts
  with `windows tree-lifetime guard`. The cases are: the job cannot be
  created; its limits cannot be read or permit breakaway; the root cannot be
  assigned (and whether it already belonged to a job that refused nesting); or
  the active-process census fails. None of them is silently complete, and
  none is reported as the retired blanket marker.
- The guard covers the job's members and nothing else. Processes that a
  member gets an already-running process or an OS service to start are not
  descendants and are not in the job: COM out-of-process servers, Task
  Scheduler tasks, WMI `Win32_Process.Create`, services, a `ShellExecuteEx`
  handled by a running Explorer, elevation, work handed to a process already
  running inside WSL, and a `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` child of an
  outside process. For descendants the job is at least as strong as the Linux
  scan, because it contains every process a member creates, injected or not.
  For this out-of-tree work it is weaker in **detection**. On Linux such a
  request usually travels over a recorded `AF_UNIX` connect, which downgrades
  the capture. On Windows, ipc-connect records Winsock connects and
  named-pipe client opens only, while COM, WMI, the Task Scheduler and the
  Service Control Manager are reached over ALPC, which is not recorded. Such a
  capture is graded complete with no evidence of the request. That is a gap in
  ipc-connect, not in tree lifetime, and Windows captures had it before the
  guard as well.
- Like the Linux scan, the guard runs inside `collectMonitorEvidence`,
  for `runMonitored` and for `startMonitor` / `pollMonitor` / `finishMonitor`
  alike. No exported proc creates, assigns, polls or skips it.

Pinned by `tests/windows/test_io_mon_windows_tree_lifetime_guard.nim` (a
quiesced control, a detached descendant, one that exits inside the window, a
refused breakaway and its spawn record, a root that treats the refusal as
fatal, a real nesting refusal, byte-identical evidence across both
launch paths, a nested monitor) and
`tests/windows/test_io_mon_windows_tree_lifetime_guard_faults.nim` (the
failure modes with no honest trigger, through a compile-gated seam).

**The macOS tree-lifetime guard (normative).** macOS has neither a Job Object
nor a subreaper, and `kqueue` no longer follows forks (`NOTE_TRACK`). It does
have an unprivileged, point-in-time process listing, and a way to read a
same-user process's live argument/environment area. The guard is built from
those two plus a ledger the shim keeps, in `src/io_mon/macos_tree_guard.nim`,
and it runs inside the same funnel as the Linux and Windows guards. What a host
can rely on:

- After the root has been reaped, the guard sweeps. One sweep is one
  `sysctl(KERN_PROC_ALL)` snapshot of every process, then `KERN_PROCARGS2` for
  each process that started no earlier than the root. "Earlier" is judged by
  the kernel's monotonic start time, so a wall clock stepped backwards cannot
  make a descendant look older than its root. The sweep looks for this run's
  injection needles (`REPRO_MONITOR_SESSION=<runId>` or
  `REPRO_MONITOR_FRAGMENT_DIR=<dir>`) as whole NUL-separated strings anywhere
  in the area. Zombies and processes already exiting are not live.
- **The area is live memory, and the tree ledger covers what it hides.** The
  area `KERN_PROCARGS2` returns is the process's own memory, not a copy taken
  at exec. A process can overwrite its needles in place, as setproctitle-style
  code does (PostgreSQL reuses the whole argv+environ area for its process
  title on Darwin), and the census can then no longer tell it from an
  unrelated process. So the shim also keeps a **tree ledger** in the fragment
  directory: one file per process it saw come into existence, named by pid and
  kernel start time (`src/io_mon/tree_ledger.nim`). It is written at shim
  init, by the parent of a `fork` or `posix_spawn` before the call returns,
  and before an exec, and it is not affected by the event interest. Every
  sweep also checks each ledger entry against the same snapshot. A live
  process with the entry's pid and start time is a live descendant, whatever
  its memory says. The only descendant neither can see is one created by a raw
  `fork` syscall that bypasses the shim and that then overwrites its own area,
  or one that deletes its own ledger entry and then overwrites its area. The
  ledger lives in the run's fragment directory, which the tree can write; the
  guard detects accidental behaviour, not a tree that tampers with io-mon's
  own evidence. Removing the whole directory (or the root's entry) is still
  caught: a ledger without the root's entry fails closed.
- A sweep is **conclusive** only if it finds no carrier, no live ledger
  process, no ledger entry added while it ran, and no young process it
  could not classify. A young process that vanished between the snapshot and
  its read could have forked after the snapshot. A live, same-user process
  whose strings the kernel refuses (one caught mid-fork or mid-exec) could be a
  carrier. Each of these is classified through its parent in the snapshot,
  unless that parent is launchd. On macOS an orphan is reparented to launchd
  and to nothing else, so any other parent is the process that created it, and
  the child of a non-carrier is a non-carrier. Whatever is still unclassified
  makes the sweep inconclusive. A conclusive empty sweep proves that no
  carrier was alive at the snapshot instant. Linux's scan stops at its first
  empty sweep and does not have this rule. Without the parent rule, a host
  busy with unrelated short-lived processes could keep every sweep
  inconclusive; with it, a trivial capture taken under four loops of
  continuous process churn stayed complete in 100 out of 100 runs.
- **An exiting parent is classified through its own parent.** A parent caught
  in exit (or a zombie) still names the children it has not yet handed to
  launchd, but its strings can no longer be read. It is classified through
  its own snapshot parent by the same rule, and so on up the chain, stopping
  (unclassified) at launchd and, when an exiting parent's own parent is the
  monitoring process, there too: the monitoring process's children are where
  the needles start. (A process whose direct parent is the monitoring process
  is still classified through it, as before; the root, its only needle-bearing
  child, has been reaped before any sweep.)
- **An orphan is classified by its creator's unique id.** macOS keeps, for
  every process, the kernel unique id of its parent as of its last fork or
  exec, and does not rewrite it when an orphan is handed to launchd (read
  with `proc_pidinfo` flavor 17, `PROC_PIDUNIQIDENTIFIERINFO`, which xnu
  declares only in its private header and answers for any same-user
  process). An unclassified process whose recorded parent's id is below the
  root's, other than launchd and the monitoring process, was created by a
  process older than the root, so it is a non-member: unique ids are assigned
  in creation order and never reused. A failed read leaves the process
  unclassified. Launchd's id (1) proves nothing: an orphan of the tree that
  execs after launchd adopted it reads 1 too (measured), exactly like a job
  launchd started, so a launchd job is not classified this way. (The one
  process this rule could misjudge is a tree process that an older debugger
  attached to, which makes the debugger its parent, caught mid-exec; it
  becomes readable, carrying the needles, when the exec completes.)
- The capture is `mcComplete` only after a conclusive empty sweep within the
  grace window: `IO_MON_MACOS_DESCENDANT_GRACE_MS` (default 500) and
  `IO_MON_MACOS_DESCENDANT_POLL_MS` (default 25). They are read like the Linux
  and Windows knobs. The first sweep runs immediately, so a tree that has
  already quiesced costs one sweep.
- **The window stretches on a starved host.** When the only thing keeping the
  last sweep inconclusive is young processes the census could not classify,
  and that set is still changing (new young processes keep appearing), the
  window is extended, up to `IO_MON_MACOS_DESCENDANT_GRACE_CEILING_MS`
  (default 5000, never below the grace window). Once the set has stayed the
  same for a whole grace window, the guard stops waiting. On a heavily loaded
  host the set is rarely empty at a fixed instant even after the tree has
  quiesced, because each new process takes long to become readable; the
  stretch gives such a host more chances at a conclusive sweep. It cannot
  complete a capture on its own: a live carrier, a live ledger process, a
  ledger that keeps growing or a census that overflowed ends the window at
  the plain grace, as before.
- If carriers are still alive when the window ends, the capture publishes
  `macos descendants still live after root exit live=<n> pids=<p,...> images=<i,...> run=<id>`
  and grades `mcIncomplete`, as Linux and Windows do. If only ledger processes
  that no longer carry the needles are alive, it publishes
  `macos recorded descendants still live after root exit live=<n> pids=<p,...> images=<i,...> run=<id>`.
  Those processes are **left running**. A long-lived server that a step leaves
  behind makes the step incomplete by design.
- Every loss published after the window ends with
  `grace-ms=<n> ceiling-ms=<c> [ceiling-reached] load1=<l>` (before `run=`):
  how long the guard actually waited, the stretch's ceiling, whether the
  window ran into that ceiling with the unclassified set still changing, and
  the host's one-minute load average (`unknown` when the kernel does not
  answer). A consumer can tell a starved host's unclassified census
  from a surviving descendant.
- If only unclassified processes remain at the end of the window, the capture
  publishes
  `macos tree-lifetime guard could not classify young processes after root exit unresolved=<n> pids=… images=… grace-ms=<n> ceiling-ms=<c> load1=<l> run=<id>`.
  This can still happen to a quiesced tree when an orphan whose creator was
  younger than the root and has exited, or a job launchd started, stays
  unreadable past the stretch. Nothing on macOS outside EndpointSecurity says
  whether such a creator was in the tree, so the capture fails closed.
  If the census call itself fails, it publishes
  `macos tree-lifetime guard failed: sysctl(KERN_PROC_ALL) census failed errno=<e> run=<id>`.
  If the ledger cannot be listed, or has no entry for the root (a shim that
  does not keep it, or a root that never loaded the shim), it publishes
  `macos tree-lifetime guard failed: the tree ledger could not be read` or
  `... the tree ledger has no entry for the root pid=<p>`. A shim that cannot
  write an entry publishes `macos tree ledger write failed errno=<e> pid=<p>`.
  None of these is ever silently complete.
- **What the census cannot see, and why that stays incomplete.** While System
  Integrity Protection (SIP) is on, the kernel withholds the environment of
  platform (SIP-protected) binaries, and it never discloses other users'
  processes' environments. dyld also strips `DYLD_INSERT_LIBRARIES` from both,
  so neither ever carries the shim. With SIP off (`csrutil disable`, as on
  GitHub's hosted macOS runners), neither holds for a platform binary: the shim
  loads into it and the kernel discloses its environment, so it is an ordinary
  member, and a live one is named in
  `macos descendants still live after root exit`. A process the census cannot
  see can enter a monitored tree only as an unmonitored subtree: as the root
  (the root guard), as a child of an injected process (its `mrProcessSpawn`
  or `mrProcessExec` has no matching `mrProcessStart`), or as a child of
  another unmonitored process. Each of those
  grades `mcIncomplete` on its own, whether or not the process is still alive.
  That holds even when the creator is SIGKILLed right after the spawn: the
  `mrProcessExec` record is flushed before the image is replaced, and the
  `mrProcessSpawn` record of a `posix_spawn` reaches the fragment before the
  call returns. A test pins this. Out-of-tree work is
  not covered either: work a member gets an already-running process to do
  (launchd jobs, XPC services, `open(1)`) is not a descendant. That is the same
  boundary as on Linux and Windows. On macOS such requests travel over Mach,
  which `ipc-connect` records only in part (see the XPC/Mach breakaway tests).
- Like the Linux scan and the Windows job, the guard runs inside
  `collectMonitorEvidence`, for `runMonitored` and for `startMonitor` /
  `pollMonitor` / `finishMonitor` alike. No exported proc runs, polls or skips
  it.
- **Cost.** A sweep is one snapshot, one monotonic start-time read
  (`proc_pid_rusage`) for each live process, and one strings read for each
  process younger than the root. The shim creates one empty ledger file per
  process, plus one `open` per `fork` or `posix_spawn` in the parent (usually
  finding the file the child already created, or creating it first).

Pinned by `tests/macos/test_io_mon_macos_tree_lifetime_guard.nim`. It covers a
quiesced control on both launch paths, nested children, an exec chain,
fast-exiting children that outlive the root, a detached daemon held past
finish on both launch paths, a daemon that exits inside the window, a
concurrent run, SIP children (synchronous, detached, and spawned by a
creator that is then SIGKILLed), and daemons that overwrite their area: one
that overwrites its `REPRO_MONITOR_*` strings (on both launch paths, and under
an interest without `proc`), one that sets a PostgreSQL-style process title
over argv and environ, and one that does so and exits inside the window.
Census failure, a wall clock stepped backwards, the needle scan of an empty
`argv[0]`, the vanished-process, parent, exiting-parent and creator rules (an
orphan of a creator older than the root is classified; an orphan of a younger
creator that has exited, before and after it re-execs, and a real launchd
job, stay unclassified), and the stretch
on a starved host (a churn of unclassifiable orphans that completes once the
churn stops, a surviving descendant that is unclassifiable too and is still
caught at the plain grace, a set that stops changing, and a churn that never
stops, which ends at the ceiling) are pinned by
`tests/macos/test_io_mon_macos_tree_lifetime_guard_faults.nim`, through
compile-gated seams. The retired macOS marker
(`detached-descendant quiescence cannot be established: macos backend has no complete tree-lifetime guard`)
is no longer published. Until this guard landed, every finished macOS capture
carried it and graded `mcIncomplete`.

**The two launch paths produce the same evidence, and that is measured.**
`runMonitored` and a host driving `startMonitor` → `pollMonitor` →
`finishMonitor` yield an identical `MonitorDepFile` for the same action — the
same records, the same completeness, the same loss markers, the same backend
diagnostics — down to the detached-descendant case, not just the happy path.
Pinned by `tests/linux/test_io_mon_evidence_identical_across_launch_paths.nim`,
which renders every field of both edges and compares them byte for byte. On
Windows the same comparison, for a quiesced control and a detached descendant,
is case 6 of `tests/windows/test_io_mon_windows_tree_lifetime_guard.nim`.
Windows pids and thread ids are not allocated in increasing order, so that test
names processes by their role in the spawn tree rather than by first appearance,
and it leaves out `seq`, the record's index in a canonical order keyed on pid
values.

Two things a host should know about that guarantee, because they bound it:

- **What cannot be equal, and is normalised in the comparison:** OS pids (and
  the child pid an `mrProcessSpawn` carries in `result`), the per-call run id
  stamped into a record's `detail` as `run=<id>`, the pid list a descendant-guard marker
  carries as `pids=…`, and the kernel object id in a `localfd:<dev>:<ino>`
  channel pseudo-path. Everything else — every real filesystem path included —
  matches exactly.
- **WHEN you finish a monitor is yours to choose, and it moves the grace
  window.** The grace window opens when `finishMonitor` runs, which for a polled
  host is whenever its scheduler gets round to it. A descendant that dies in
  that extra interval is graded `mcComplete` by a host that dawdled and
  `mcIncomplete` by one that did not — on identical inputs, with nothing wrong.
  That is inherent to owning the wait, not a defect: the grade is an honest
  statement about what was still alive when the launcher looked. A host that
  wants the batch entry point's timing should call `finishMonitor` as soon as
  `pollMonitor` answers `true`.

A DROPPED handle does not run the guard, deliberately: it is an EVIDENCE step,
and a dropped handle publishes no edge for a loss marker to downgrade. The
SAFETY of a surviving descendant does not depend on it — the root is reaped
before the consumer is released, and a descendant that outlives the consumer
then fast-fails with `emConsumerGone` instead of growing a set with no reader.

**`MonitorHandle` is exclusive, and dropping it finishes it.** Moving the wait
out of `runMonitored` is what re-opens the LF-2 window (a producer still
publishing into a fragment directory its launcher has already deleted), so the
handle carries the guarantee itself rather than asking the caller to remember a
rule:

- it **cannot be copied** (`=copy` is `{.error.}`), so two owners of one consumer
  is not a state that can be written down — and the restriction propagates
  through `seq`s, arrays and wrapping objects, which is what an N-way poll loop
  holds; and
- **dropping it reaps the monitored root before releasing the consumer**
  (`=destroy`), on every path out of the owning scope including an exception.
  So an early `return`, a `break`, or a forgotten `finishMonitor` costs you the
  WAIT you tried to skip and the EVIDENCE you did not ask for — never an
  orphaned producer. Nothing is killed: dropping a handle blocks exactly as long
  as `runMonitored` would have.

A host killed with `SIGKILL` runs no destructor; that case belongs to the
`shm_gset` cross-restart reaper and is no different from `runMonitored`.

> **WINDOWS.** `stackable_hooks.runWithMonitorShim` spawns and waits in one
> blocking call and exposes no pollable handle, so on that arm `startMonitor`
> only prepares the injection (nothing is running when it returns) and the first
> `pollMonitor` performs the whole run before answering `true`. An N-way poll
> loop therefore executes serially there. Stated rather than hidden behind a
> `false`, which would spin forever. Lifting it needs a non-blocking spawn
> upstream.

### Processes killed by a fault signal

A monitored process killed by a fault signal makes the capture `mcIncomplete`
with the event loss `monitored process <pid> died by <SIGNAL>`: it may have
died inside the monitor, before or after an observation could be recorded. The
root counts SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGSYS, SIGTRAP and SIGABRT; every
other process of the tree the same signals except SIGABRT (a death test aborts
its child on purpose). The signal comes from the raw wait status, so a root
that calls `exit(139)` is not a SIGSEGV death; `exitCode` keeps the shell's
128+n form. The rule and its observers are in
`docs/contributors/architecture.md`, "Processes killed by a fault signal".

On Linux the root's parent is the monitor's **reaper** (the shim file, run
directly), which every orphan of the tree is reparented to. What a monitored
program can see of that:

- its `getppid()`: the root's is the reaper, and so is a double-forked
  daemon's while the capture lasts;
- a tree that outlives its root is detached when the capture finishes and
  keeps running, and the capture records
  `<n> process(es) outlived the root and were detached pids=<pid>,... commands=<comm>,...`;
- a host that dies takes its monitored tree down;
- `cancelMonitor` ends the whole tree, including a process that left its
  process group or session.

The reaper is the shim file run directly, so the host must be able to
execute it: the shim is executable as built and as installed by io-mon's own
build. A shim the host cannot execute (installed without its execute bit)
still monitors the step, which then runs without a reaper: the capture records
`the monitor's reaper could not run: …` and is `mcIncomplete`, and the root is
still graded from its own wait status. So does a shim file that runs but is
not a reaper, such as one built by an older io-mon: it ends before starting
anything, and the host starts the root itself. A host that is itself
monitored (a nested capture) starts its root directly, as before.

### The launcher contract (completeness root-guard)

A consumer that spawns the **root** process under the shim itself (rather than
via `runFsSnoopCli`) **must** pass the root pid it spawned as `expectedRootPid`
to `mergeFragments`. This is the R1 root-guard. A root can fail to be monitored
without failing to run: on macOS a SIP/hardened/notarized root (e.g. `/bin/cat`)
strips `DYLD_INSERT_LIBRARIES`; on Windows an injected root whose shim loaded but
never initialised installs no hooks. Either way it emits no `mrProcessStart` and
leaves an empty fragment set, and without the root pid the merge falsely asserts
`mcComplete` over that empty set (a zero-effort false cache hit). Passing the pid
makes the merge downgrade an un-monitored root to `mcIncomplete`. The built-in
`runMonitored` already does this on all three arms — Windows since
nim-stackable-hooks' `WindowsInjectionResult` gained `rootPid`; any custom
launcher must too. Passing `0` (the default) preserves legacy behaviour for
callers merging hand-built fragment dirs with no single known root.

The root pid alone is not enough on **Linux**. A root image the loader will not
inject the shim into — a 32-bit (or other-machine) ELF, whose loader prints
`wrong ELF class: ignored` and runs it anyway, a static or static-pie binary, an
image the kernel runs in secure-execution mode (set-user-ID or set-group-ID to
an id other than the caller's real one, or carrying file capabilities, on a
mount that honours them and without `no_new_privs`), where the loader ignores
`LD_PRELOAD`, or a `#!` script whose interpreter is one of those — runs
unobserved, and if it then
execs a monitored image in the same pid (`i686-bash -c 'gcc …'`, a static
`sh -c …`), that image emits the root pid's `mrProcessStart` and the guard is
satisfied. So the spawn site classifies the root image before starting it and
records an event-loss naming it (`uninjectable image: root spawn: <reason>
image=<path>`); the shim does the same for every exec, `posix_spawn` and raw
`execve` it sees, and for the `/bin/sh` that `system(3)` and `popen(3)` start
(`uninjectable image: system: …` / `popen: …`), which libc spawns through an
internal call no exported hook reaches. The built-in launchers do this; a custom Linux launcher must
classify its root with `io_mon/exec_image_injectability.uninjectableImageDetail`
(resolving the command with `resolveSpawnTarget` when it searches `PATH`) and
record a non-empty answer as an event-loss for the run.

The secure-execution check fails closed. An image whose owner and mode, or
whose `security.capability` attribute, cannot be read is recorded as
`secure execution could not be ruled out (<what could not be read>)`, and a
failed `no_new_privs` or mount query counts as no exemption. Those two queries
are made only for an image that has a set-id bit or a capability attribute, so
an ordinary exec adds an `fgetxattr` and the four id calls to the `fstat` it
already made. Under a seccomp filter that refuses one of them with an error,
the exec is recorded as a loss; under one that kills on it, the calling process
dies by `SIGSYS` before the exec, and its reaper records that as a fault
death. Neither passes the exec silently.

## Inline site tables

On Linux x86-64 the shim traps the raw `syscall` instructions of every image a
monitored process runs, so that a file opened by a raw system call is recorded
like one opened through the C library. It finds them at start-up by decoding
the image's executable sections, which costs time in proportion to the code:
about a tenth of a second for a large compiler such as GCC's `cc1`, paid again
by every process that runs it.

A caller that runs the same images many times (a build tool) can compute that
result once per image and pass it with `--inline-site-tables`:

- The caller, which must not be monitored, computes each image's table with
  `computeSiteTable` (module `io_mon/inline_site_table`), encodes the set with
  `encodeSiteTables` and seals it into a memfd with
  `createSealedSiteTableFile`, so that no process can change it afterwards.
  It passes `/proc/<its pid>/fd/<fd>`.
- `io-mon run` opens the table itself, ignores it unless it is sealed and was
  built by the same scanner, and names its own descriptor to the monitored
  tree.
- A shim uses the table for a mapping only when the file is the one the table
  describes (device, inode, size, modification and change times), the code
  ranges match, and no code page has been written in the process. Otherwise
  it decodes the image, as it always did. A process patched from the table is
  patched at exactly the sites the decode would have found.
- The shim takes the table from the run's settings file
  (`REPRO_MONITOR_SETTINGS`), never from its environment, so a table a
  monitored process names to its own children is not used.
- A shim that used a table names it in the capture. `io-mon run` accepts only
  the table it was given; any other table (one a caller named in the
  request's environment instead of `--inline-site-tables`) leaves the capture
  incomplete.
- A file changed less than two seconds before the table is computed gets no
  table, because file timestamps come from a coarse clock.
- On other architectures (Linux AArch64, 32-bit ARM) there is no inline scan
  to spare. `io-mon run` ignores `--inline-site-tables` and names no table to
  the tree, the shim ignores `REPRO_MONITOR_SITE_TABLES` if anything else sets
  it, and the producer functions above are not compiled.
