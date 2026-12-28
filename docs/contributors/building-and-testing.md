# Building & Testing io-mon

This guide details how to build and test the `io-mon` monitor, shim libraries, and CLI.

---

## 1. Prerequisites & Sibling Layouts

The simplest route is the flake's dev shell: `nix develop` provides every tool
below and sets every source variable, then `just build` builds.

Without Nix, a build needs these tools:

- Nim 2.0 or later;
- a C compiler;
- [`just`](https://github.com/casey/just), which runs the build recipes;
- `bash`, which runs `scripts/build_shim.sh`.

`io-mon` compiles against three Nim source trees. Each is found through its
environment variable, or, when the variable is unset, in a sibling checkout:

| Source tree           | Variable              | Default path                  |
| --------------------- | --------------------- | ----------------------------- |
| `nim-stackable-hooks` | `STACKABLE_HOOKS_SRC` | `../nim-stackable-hooks/src/` |
| `nim-shm-gset`        | `SHM_GSET_SRC`        | `../nim-shm-gset/src/`        |
| `nim-cli-spec`        | `CLI_SPEC_SRC`        | `../nim-cli-spec/src/`        |

The dev shell sets each variable to the sibling checkout when there is one, and
otherwise to the source the flake pins.

---

## 2. Compilation Targets

You can build the components using `just` or the `repro` command-line tool.

### Build the Interpose Shim Shared Library

The shim library intercepts system calls in monitored programs. It compiles to `build/lib/librepro_monitor_shim.{dylib,so,dll}`.

```sh
just build-shim
# OR
repro build io-mon:shim
# OR (fallback)
scripts/build_shim.sh
```

#### What the shim builder publishes

`scripts/build_shim.sh` must succeed whatever other files the Nim compiler
writes beside `--out`, because a consumer builds the shim with its own Nim.
Some compilers do write there: CodeTracer's Nim fork wrote
`macro_sourcemap_<name>.json` beside `--out` until its commit `94c35f7753`.

On Linux the script publishes `librepro_monitor_shim.so` and nothing else into
its output directory (`IO_MON_SHIM_OUT_DIR`, default `build/lib`). The
compiler writes into a staging directory private to the run, the image is
renamed into the output directory, and the staging directory is then removed
with everything still in it, so a by-product is neither published nor a
reason to fail. On macOS and Windows the compiler writes straight into the
output directory, so a by-product lands beside the images there.
`tests/linux/test_io_mon_build_shim_tolerates_compiler_byproducts.nim` builds
the Linux shim with a compiler that writes one.

### Build the Standalone CLI Snoop tool

The `io-mon` binary runs commands under the shim and writes dependency depfiles. It compiles to `build/bin/io-mon`.

```sh
just build-snoop
# OR
repro build io-mon
# OR (fallback)
nimble buildSnoop
```

---

## 3. Running the Test Suite

Tests are organized into directories based on their target compatibility:

| Directory         | Runs on      | Focus / Scope                                                                                         |
| ----------------- | ------------ | ----------------------------------------------------------------------------------------------------- |
| `tests/portable/` | All OSes     | Pure logic tests (depfile formats, encoders, completeness algorithm checks). Runs without live shims. |
| `tests/posix/`    | POSIX OSes   | Shared POSIX hooks and platform wrapper validations.                                                  |
| `tests/macos/`    | macOS only   | Live macOS interpose + body-patch testing.                                                            |
| `tests/linux/`    | Linux only   | Live Linux `LD_PRELOAD` testing.                                                                      |
| `tests/windows/`  | Windows only | Live Windows hook injection testing.                                                                  |

The inline `exit_group` assembly fixture requires Linux x86_64, matching
`linuxRawSyscallSupported()` and the INT3 backend. It reports an explicit skip
on other architectures. Linux ARM64 still runs the portable, POSIX and Linux
file-capture tests; this skip does not claim an ARM64 raw-syscall backend.

### Run the full suite (Automatic Selection)

Runs the portable tests plus whatever directories match the host operating system:

```sh
just test
# OR
repro test
```

`just test` invokes Nim directly through `scripts/run_tests.nims`. Its sorted
catalog is shared with the compatibility Nimble tasks. Use Just or Reprobuild
for test verdicts: the Windows Nimble bundled with Nim 2.2.10 can return zero
after a task exception.

### Verify isolated programs execute again

`repro build .#test-monitor-isolation --write-report=build/monitor-isolation-repeat.json`
reruns the programs whose fixture must own its monitor environment. Their
compilation stays monitored and their execution stays uncached. CI requires
all selected programs to launch and succeed on the repeat: 58 on macOS
(every `tests/macos` program plus eight named ones), 40 on Linux and fourteen
on Windows. Update that explicit inventory when adding an isolated program,
including a new `tests/macos` program, which is isolated by directory; keep
the complete report among failure artifacts.

The Linux uninjectable-image oracle also owns its shim: its disabled-thread
controls require an unnamed loss, which an enclosing monitor changes by
recording the same entry by name. Its execute edge therefore follows the
same non-cacheable isolation policy and declares both the ELF editor and,
on x86_64, the real i686 shell it needs. Its `system(3)` and `popen(3)`
cases need `/bin/sh` itself to be that i686 shell, so they bind-mount it over
`/bin/sh` inside an unprivileged user and mount namespace. On a host that
refuses unprivileged user namespaces they report an explicit skip (see
[Tests that need an unprivileged user namespace](#tests-that-need-an-unprivileged-user-namespace)). They
need no outer preload either: an enclosing shim that exports its own
`system` or `popen` (agent-harbor's command-trace shim does) routes the shell
through the public `posix_spawn`, where the posix_spawn hook already reports
it, so those cases would pass without the fix they guard. The
foreign-preload isolation described below removes that shim.

A Linux test that runs a bare (shim-free) control, or loads a shim under test
into its own children, must be in the isolation list (`isolatesMonitor` in
`repro.nim`). Under `repro test` the test process itself runs under the outer
monitor shim, which re-injects itself across `exec`, so removing `LD_PRELOAD`
from a child's environment does not make that child bare: the control reports
a shim loaded, and the shim under test loads beside the outer one. Such a test
passes under `just test` and fails under `repro test`. Its bare and
`LD_PRELOAD`-only children must also not inherit the outer monitor's exported
`REPRO_MONITOR_*` settings: build their environment with `unmonitoredEnv()`
(`tests/helpers/unmonitored_env.nim`), which drops `LD_PRELOAD` and every
`REPRO_MONITOR_*` variable, and set `REPRO_MONITOR_SHIM_LIB` explicitly in each
monitored arm.

On Windows the same holds for a test that grades a record only the current
shim writes. Its capture finds the shim through `findShimLibrary`, which
honours an inherited `REPRO_MONITOR_SHIM_LIB` before discovery, and under
`repro test` the enclosing monitor sets that variable to the engine's own
shim. The capture then injects the io-mon the engine was built with, not this
checkout's, and a record newer than that io-mon is missing. Such a test must
be in the isolation list too, so discovery finds `build/lib`.

A Windows test that sets `REPRO_MONITOR_SHIM_LIB` to `build/lib` itself, or to
any shim other than the inherited one, belongs on the list as well. Its inner
capture parks the root's main thread to call `repro_runtime_init` on it, while
the enclosing shim has already injected itself into that suspended root from
its `CreateProcessW` hook. The borrowed call then fails with
`repro_runtime_init could not be called on its parked main thread`. A test
that only runs with an MSYS2 or Cygwin `sh` can hide this for a long time:
it skips wherever `sh` has no `msys-2.0.dll` beside it, as Git for Windows'
`bin/sh.exe` launcher does not.

### Tests that need an unprivileged user namespace

Some Linux cases run part of the experiment in an unprivileged user
namespace: the pid-namespace cases of `test_io_mon_linux_tree_ledger`
(7, 13, 14 and 16), the `/bin/sh` swap and `wordexp` cases of
`test_io_mon_uninjectable_image_entry`, and the overlay layout of
`test_io_mon_inline_site_table`. A developer's host may refuse such a
namespace: Ubuntu 23.10 and later set
`kernel.apparmor_restrict_unprivileged_userns=1`, and a container may set
`user.max_user_namespaces=0`. There those cases report an explicit skip with
the reason.

CI is meant to check them, so on a CI lane a refusal is a defect of the
runner, not a platform limit. Set `IO_MON_TEST_REQUIRE_USERNS=1` and the same
refusal fails the case, naming its cause. `0` or unset keeps the skip; any
other value fails the case, so a misspelt setting cannot keep the skips
quietly. Every Linux job that runs the tests in `ci.yml` and
`ci-reprobuild.yml` sets it, and the GitHub-hosted Ubuntu legs lift the
AppArmor restriction with `sysctl` first. A self-hosted Linux runner class
must allow unprivileged user namespaces in its image.
`tests/helpers/userns_requirement.nim` holds the probe and the decision, and
`test_io_mon_userns_requirement` checks both against a real kernel refusal.

`repro test` always requires them. `repro.nim` declares
`IO_MON_TEST_REQUIRE_USERNS=1` on the execute edges of those four test
programs (`usesUserNamespaces`), whatever the caller exported, so the value is
part of their cache key and a result recorded by a run that skipped is never
replayed. The same edges declare `unshare` and `mount`, because an action
that declares tools sees only those tools on its `PATH`: without them every
probe found no `unshare` and the cases skipped under `repro test` on any host.
On a host that refuses unprivileged user namespaces, use `just test`, which
keeps the skip.

### Tests that need subordinate ids

The secure-execution cases of `test_io_mon_uninjectable_image_entry` build a
user namespace that maps this user and two of its subordinate ids, with
`newuidmap` and `newgidmap` (subuid(5), subgid(5)). The cases that need only
a subordinate gid range follow `IO_MON_TEST_REQUIRE_USERNS`. The cases that
also need subordinate uids skip where there are none, naming the reason, and
`IO_MON_TEST_REQUIRE_SUBORDINATE_UIDS=1` makes that a failure. On the Linux
Nix leg of `ci.yml`, a GitHub-hosted runner first runs
`scripts/ci_provide_subordinate_ids.sh --provide`, which adds a subordinate
range and the `uidmap` package with sudo where they are missing. That step
runs only on GitHub-hosted runners, which are ephemeral, and the script
refuses `--provide` anywhere else. Every Linux Nix leg then runs the script
without arguments, which changes nothing: it maps a namespace the way the
tests do and fails, naming what is missing, if it cannot. The leg then sets
the switch. A self-hosted Linux image must itself give the runner user
subordinate ranges and set-uid `newuidmap` and `newgidmap`. On NixOS the
set-uid copies are in `/run/wrappers/bin`, which must come before
`/run/current-system/sw/bin` on `PATH`.

### Tests that need a btrfs the user can write

The suite "a listed image on a shared-device file system (btrfs)" of
`tests/linux/test_io_mon_image_exemption_by_identity.nim` checks how a listed
image is matched where `/proc/self/maps` cannot tell two files apart: every
btrfs subvolume shows the file system's one device there and numbers its
inodes on its own. It creates two subvolumes, without privilege, in a btrfs
this user can write: `IO_MON_TEST_BTRFS_DIR`, or else the first writable
btrfs mount. btrfs cannot be mounted without privilege, not even in a user
namespace, so where there is none its six cases skip, naming the reason.

On a CI lane that skip is a runner defect. `IO_MON_REQUIRE_BTRFS=1` makes a
missing btrfs fail the cases. The Linux Nix leg of `ci.yml` runs
`scripts/ci_provide_btrfs.sh` first, which uses a writable btrfs the runner
provides or mounts a fresh one on a loop device with sudo (GitHub-hosted
runners) and exports `IO_MON_TEST_BTRFS_DIR`, and then sets
`IO_MON_REQUIRE_BTRFS=1`. A self-hosted Linux image must provide a writable
btrfs, or passwordless sudo with loop devices. To run the suite locally as
root once:

```sh
truncate -s 512M /var/tmp/io-mon-btrfs.img && mkfs.btrfs -q /var/tmp/io-mon-btrfs.img
sudo mkdir -p /mnt/io-mon-btrfs
sudo mount -o loop,user_subvol_rm_allowed /var/tmp/io-mon-btrfs.img /mnt/io-mon-btrfs
sudo chown "$(id -u):$(id -g)" /mnt/io-mon-btrfs
IO_MON_TEST_BTRFS_DIR=/mnt/io-mon-btrfs IO_MON_REQUIRE_BTRFS=1 just test
```

`tests/portable/test_ci_linux_lane_requires_its_fixtures.nim` fails when a
require switch that a test reads (`IO_MON_REQUIRE_*`,
`IO_MON_TEST_REQUIRE_*`) is not set to `1` on every Linux Nix leg before the
tests run, when the leg stops running `scripts/ci_provide_btrfs.sh` or
`scripts/ci_provide_subordinate_ids.sh`, or when a step that runs the latter
with `--provide` is not limited to GitHub-hosted runners.
The Reprobuild flavour (`repro test`) does not forward
`IO_MON_TEST_BTRFS_DIR`, so the suite skips there; the Nix leg is the one
that checks it.

### Linux tests against another glibc

The initializer tests depend on the C library's start-up code, so run them on
an old and a new glibc after a change to when the shim initialises:
`tests/linux/test_io_mon_first_initializer.nim` and
`tests/linux/test_io_mon_library_initializer_reads.nim`. They were last run on
2.34 and 2.44 (2026-12-28, at `99c61715`).

Put a GCC wrapper for that glibc first on `PATH` and in `CC`. The test
program, its fixtures and the shim are then all built for it. The shim's build
also needs `readelf` on `PATH`. For 2.34:

```sh
GCC=$(nix build --no-link --print-out-paths github:NixOS/nixpkgs/nixos-22.05#gcc | grep -v -- '-man\|-info' | head -1)
export PATH=$GCC/bin:$PATH CC=$GCC/bin/gcc
nim c -r --path:tests/helpers tests/linux/test_io_mon_library_initializer_reads.nim
```

For another version, take a wrapper whose `nix-support/orig-libc` names it.

Two cases of the second file run `python3` from `PATH`, and the Python must
fit:

- It must use the **same glibc** as the test program. With another one the
  launcher does not list its C runtime, and the capture is rightly incomplete.
- It must be 3.13 or later and load its core from a **shared** `libpython`. In
  a static build the allocator starts after a late shim is armed. Its reads
  are recorded, but without the mark for reads made before arming, which the
  late-shim case looks for.

Build one with the wrapper above and GNU make on `PATH`. `$PY` is a new, empty
directory:

```sh
SRC=$(nix build --no-link --print-out-paths github:NixOS/nixpkgs/nixos-25.05#python313.src)
mkdir -p "$PY/src" && tar xf "$SRC" -C "$PY/src" --strip-components=1 && cd "$PY/src"
./configure --prefix="$PY/py-2.34" --enable-shared --without-ensurepip LDFLAGS="-Wl,-rpath,$PY/py-2.34/lib"
make -j2 install
```

A newer glibc can run a copy of that build. `$GLIBC` is the newer one's store
path:

```sh
cp -r "$PY/py-2.34" "$PY/py-2.44"
patchelf --set-interpreter "$GLIBC/lib/ld-linux-x86-64.so.2" --force-rpath \
  --set-rpath "$GLIBC/lib:$PY/py-2.44/lib" "$PY/py-2.44/bin/python3.13"
```

Put its `bin` first on `PATH`, and check which libraries it loads before the
run:

```sh
python3 -c 'print({l.split()[-1] for l in open("/proc/self/maps") if "libc.so" in l or "libpython" in l})'
```

To run single cases, pass their names to the test program. A filter takes one
`*` at most. One that matches nothing exits 0 having run no case, so count the
`[OK]` lines.

### Tests run without agent-harbor's command-trace shim

In an agent-harbor session every process carries agent-harbor's
command-trace shim (`libah_command_trace_shim.so`). It adds itself to the
`LD_PRELOAD` of every child again, whatever environment the parent passes,
unless `AH_CMDTRACE_DISABLE_AUTO_PROPAGATION` was set when the shim was
initialised. A test run from such a session (by `just test`, `repro test` or a
bare `nim c -r`) would measure two interposers: its bare controls are not
bare, and its own I/O, locks and memory show up in what the test measures.
Eleven tests failed that way alone on agent-harbor-cli 0.6.17.

So every test in `tests/portable/`, `tests/posix/` and `tests/linux/` starts
with

```nim
import foreign_preload_isolation
```

before any other import. On Linux, when the shim is mapped into the test
process, the module sets the switch, removes the shim from `LD_PRELOAD` and
re-execs the test (twice: the first re-exec still gets the shim back, with
propagation now off). Other `LD_PRELOAD` entries, such as the outer monitor
`repro test` chose, are kept. Outside an agent session it does nothing. It
does nothing on other operating systems either. If the shim is still mapped
after two re-execs, the test stops with a message instead of running.
`tests/portable/test_live_tests_isolate_foreign_preloads.nim` fails for a test
file that does not import it first, and
`tests/linux/test_io_mon_foreign_preload_isolation.nim` tests the module itself
against a stand-in. `just test-real-agent-harbor-shim` (manual-only, see
"Every test recipe runs in CI") runs the same file against the real shim.

At `40a0adc` plus the workflow inventory repair, the macOS repeat passes all
137 actions and launches all 45 isolated programs. The previous expectation
of 42 rejects that complete successful report; the corrected count accepts it.

### Tests that listen on a network port

A test never binds a fixed port number. Any fixed loopback port can already
be held on the host: a number inside `/proc/sys/net/ipv4/ip_local_port_range`
(`32768 60999` by default) by any ephemeral socket, and any number at all by a
concurrent run of the same test. The bind then fails before anything io-mon
captures is exercised. Ask the kernel instead: bind port 0, read the chosen
port back with `getsockname`, and hand it to the peer that needs it, for
example through the file the listener writes to say it is ready.
`test_io_mon_inet_connect_attempt` (`closedPort`) and the bound-UDP cases of
`test_io_mon_channel_create` show both halves.

One Linux trap: a datagram socket whose port the kernel auto-assigned loses
that port on `connect(AF_UNSPEC)`. The kernel keeps the port only when it was
bound explicitly. A test that disconnects such a socket must find a free port
on a separate probe socket and bind the real socket to that number, retrying
on `EADDRINUSE`, as `test_io_mon_channel_create` does.

When such setup fails, the test fails with the setup failure as its reason,
the listener's exit status and output included, and skips the capture checks
that would otherwise all restate it.

### Tests that drive a long-running child

A test that runs a child for minutes (a stress or soak test) ends within a
bound it states itself, and when it fails it says how far the child got. It
never waits for a child without a limit: a child that is slow and a child that
has stopped then look the same in the log, which holds nothing until the
suite's own time limit kills the whole run, and nobody can tell afterwards
whether the code under test hung.

`tests/helpers/watched_child.nim` provides this. The child prints
`progress <n>` lines, `<n>` a count of completed work, and `runWatched` ends it
in one of three ways:

- it exits by itself (`wcExited`);
- its count has not grown for the stall limit (`wcStalled`): it has stopped,
  which load does not explain;
- the deadline passes while the count still grows (`wcOverDeadline`): it is
  slow.

When the watchdog ends a child, it first records each of the child's threads:
the scheduler state and kernel wait channel from `/proc`, and every thread's
backtrace from `gdb` when `gdb` is on `PATH`. A child that wants its
backtraces taken calls `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` first,
because under Yama `ptrace_scope = 1` only an ancestor may attach. These
records tell a lock convoy (threads parked, the lock holder still advancing)
from a deadlock.

`test_io_mon_shim_fd_path_concurrency` is the example. Each child run prints
one line with its duration and progress. No new child run starts after
10 minutes, so a slow host runs fewer of them, each with the full per-child
workload. A child still running at 25 minutes is killed, and the case fails.
A second case builds the shim with `-d:ioMonShimFdPathStallTest`, which
deadlocks the fd->path table on purpose, and requires the run to be reported
as stalled.

### Run only portable tests

```sh
just test-portable
```

### Run only host-platform specific tests

```sh
just test-platform
```

### Check the dev shell itself

```sh
just test-dev-shell
```

These tests run `nix develop` themselves, so start them from a shell that has
`nix` and `bash`; they are not part of `just test`. CI runs them after
`just test` in the Nix-flavoured _Test_ jobs on Linux and macOS
(`.github/workflows/ci.yml`, step _Run dev-shell tests_).

- `tests/test_dev_shell_writes_nothing_elsewhere.sh`: entering the dev shell
  from another git repository writes no files or git hooks there.
- `tests/test_dev_shell_nimble_runs_tasks.sh`: the dev shell's `nimble` runs a
  package task. Stock nixpkgs nimble 0.20.1 crashes with SIGSEGV on Darwin
  before running any task, because it passes a system LibreSSL TLS method to
  Nix OpenSSL 3; `flake.nix` builds it with `-d:sslVersion=3`.
- `tests/test_dev_shell_asan_program_reaches_main.sh`: a C program built by
  the dev shell's `cc` and `clang` with `-fsanitize=address,undefined` reaches
  main and exits 0, and ASan reports a control heap overflow. The probe clears
  the ambient environment, so both compilers must come from the dev shell.
  Linux supplies GCC's `cc` and a separate wrapped Clang. On macOS 26
  nixpkgs' compiler-rt 21.1.8 hangs every such program before main; a timeout
  fails the test and names that hang (see §4).
- `tests/test_downstream_lane_substitutes_io_mon.sh`: the downstream lane
  (below) hands a consumer this io-mon revision through the consumer's own
  flake input (from a shallow clone too, as CI's checkout makes), restores the
  consumer's `flake.lock`, counts a failing leg as
  failed, and refuses a relock that did not take, an uncommitted io-mon or
  consumer change and a missing consumer checkout. It uses a synthetic
  consumer, so it runs in seconds.

On Linux, `just test-repro-shim-compiler` also checks the supported combination
of the Nix dev shell and Reprobuild's Nim compile actions. It runs `shim`,
`test-monitor-runtime`, `default` (the `io-mon` CLI) and `test-builds` (every
test binary) with ambient `CC=clang`, forcing actual compilation under
automatic monitoring and RunQuota. Every one of those actions must use its
declared GCC backend, even though the development shell also supplies Clang.
The shim actions pass Nim `--cc:gcc --gcc.exe:gcc --gcc.linkerexe:gcc`; the
CLI and test compiles declare `CC=gcc` in their own environment, which the
Nix Nim wrapper reads for all three. CI runs
this in its Reprobuild job with the pinned engine. To use a local engine,
set `IO_MON_TEST_REPRO=/absolute/path/to/repro`; otherwise it uses `repro`
on PATH. Reports and compiler logs remain in
`build/compiler-selection-regression/`.

### Check capture against real builds (the completeness oracle)

```sh
nix develop . -c just test-realbuild-oracle          # fast tier
nix develop . -c just test-realbuild-oracle --full   # what CI runs
```

The real-build completeness oracle (`tests/realbuild/run_oracle.sh`,
`tests/realbuild/oracle.nim`) builds the shim and the CLI, runs real
cmake+ninja and cargo builds of committed fixtures under the monitor, and
fails if the captured inputs miss any part of the fixture's known closure
while the edge is reported complete. That is the failure io-mon exists to
prevent: a consumer would take a missed input as a valid cache hit. The fast
tier runs the fixtures, the set-vs-file transport check and the control for
the SIGKILL battery. `--full` adds two differentials, the toolchains' own
dependency data (`ninja -t deps`, cargo dep-info) and `strace -f`, plus the
SIGKILL-under-load battery itself. It costs about 6 s more than the fast tier.

Run it inside this repository's dev shell. The builds need `cc`, `cmake`,
`ninja`, `cargo`, `rustc` and, for `--full`, `strace`, and `flake.nix` pins
all of them. From a shell without them the script stops and names the
missing tool, so a missing tool is never reported as a capture gap. CI runs
`--full` on Linux in the Nix-flavoured _Test_ job (`.github/workflows/ci.yml`,
step _Run real-build completeness oracle_). It does not run on macOS, because
`strace` is Linux-only.

### Every test recipe runs in CI

Every Justfile recipe whose name starts with `test` runs in some workflow
under `.github/workflows/`. That covers every Justfile in the repository, not
only the root one: `docs/site/Justfile` has test recipes too. The workflow
either calls `just <recipe>` against that recipe's Justfile or runs the
recipe's commands directly in that Justfile's directory. A recipe in
`docs/site/Justfile` is reached with
`just --justfile docs/site/Justfile --working-directory docs/site <recipe>`,
from a step with `working-directory: docs/site`, or after `cd docs/site`; the
root's `just test` does not run the site's `test`. A recipe that another
scheduled recipe depends on runs with it, so it counts as scheduled. The only
other case is a recipe that runs a strict subset of another scheduled recipe:
`test-portable` and `test-platform` are arms of `scripts/run_tests.nims`, and
`just test` runs all of it. `tests/portable/test_ci_runs_every_test_recipe.nim`
enforces this on every OS as part of `just test`. Its failure names each
unscheduled recipe and its Justfile.

When you add a test recipe, add the CI step with it. A recipe may skip CI
only if it needs hardware or software that CI does not have. List such a
recipe here as manual-only, give the reason, mark it in the Justfile with a
`# ci-test-audit: manual-only (<reason>)` line, and add it to the test's
`ManualOnly` table. Do not loosen the matcher. A manual-only recipe fails,
never skips, where its prerequisite is missing, and its cases are not part
of `just test`, so CI reports no skip for them.

Manual-only recipes:

- `test-real-agent-harbor-shim` (Linux): grades the foreign-preload isolation
  and the agent-harbor participant case of
  `tests/linux/test_io_mon_foreign_preload_isolation.nim` against
  agent-harbor's real command-trace shim, which CI hosts do not have. Run it
  in an agent-harbor session (the shim the test starts with is used), or set
  `IO_MON_TEST_AGENT_HARBOR_SHIM` to the shim's file. Run it before a
  promotion from a host that has agent-harbor, and whenever the isolation
  module or agent-harbor's shim changes.

### The downstream lane

```sh
just test-downstream reprobuild    # needs ../reprobuild, committed work, nix
just test-downstream codetracer    # needs ../codetracer with its submodules
```

reprobuild and CodeTracer import io-mon and pin it through a flake input, so
their own CI sees an io-mon change only when someone moves the pin. The
downstream lane tests them against an io-mon commit before that happens.
`.github/downstream-consumers` lists the consumers, the ref tested (`dev`), the
flake input that pins io-mon in each, and the consumer inputs that pin io-mon's
own source dependencies (nim-shm-gset, nim-stackable-hooks).
`scripts/downstream_lane.sh`:

1. refuses an io-mon or consumer checkout with uncommitted changes to tracked
   files, because the verdict is about one committed revision of each;
2. relocks the consumer's io-mon input to this checkout's `HEAD`
   (`nix flake lock --override-input <input> git+file://…?rev=<HEAD>`, with
   `&shallow=1` when the io-mon checkout is shallow), and
   each mapped dependency input to the revision this commit's `flake.lock`
   locks, then reads the lock back and refuses if any of them does not lock
   exactly that revision. The dependencies move with io-mon because a consumer
   cannot take an io-mon revision without them: io-mon 7555b00 calls a
   nim-shm-gset routine (`emitNoGrow`) newer than the nim-shm-gset reprobuild
   `dev` pins, so relocking io-mon alone failed inside io-mon, before
   reprobuild's own code was compiled. Every other consumer input stays at the
   consumer's pin;
3. runs the consumer's leg (`scripts/downstream/<consumer>.sh`) in the
   consumer's checkout, using only the consumer's own entry points;
4. restores the consumer's `flake.lock` and prints
   `TEST-COUNTS: executed=… passed=… failed=… skipped=0`. It never skips.

What each leg runs:

- **reprobuild**: in reprobuild's dev shell, which exports `IO_MON_SRC` from
  the relocked input, its engine build (`scripts/build_apps.sh`, the body of
  `just bootstrap`; bootstrap's freshness guard cannot see an io-mon change,
  so it is not used), then one `repro build` of the `.#test#<name>` target of
  every test in reprobuild's `repro_tests.nim` whose source imports io-mon (37
  at reprobuild `dev` fc789981f). The set is read from reprobuild on every
  run. Each selected test must execute once and succeed. The rest of
  reprobuild's suite is not run.
- **codetracer**: in CodeTracer's dev shell, `just test-nix-package-ct-test-run`.
  It builds the `bin/` slice of CodeTracer's Nix package (`ct`, `ct-test`,
  `ct-io-mon`) from the relocked input and runs `ct test run` on committed
  fixtures, including an untracked read only io-mon's capture can see.
  CodeTracer's `test-ct-test-incremental` and `test-ct-test-certificates`
  lanes are not run: they compile io-mon from a `../io-mon` sibling together
  with about ten other siblings at CodeTracer's pins, which is CodeTracer's
  CI's provisioning to own.

Logs and the reprobuild build report go to `build/downstream/<consumer>/`
(`IO_MON_DOWNSTREAM_LOG_DIR` overrides it). CI runs them on Linux x64 on
every pull request and on pushes to `dev` (`.github/workflows/downstream.yml`);
the codetracer leg runs there only where the repository variable
`IO_MON_DOWNSTREAM_CODETRACER` is `on`, and not in the merge queue.
A red lane means the io-mon commit, with the dependencies it pins, breaks that
consumer's `dev`: the consumer has to move with io-mon, or the change has to be
reworked.
`tests/portable/test_ci_downstream_lane.nim` fails `just test` if a consumer is
dropped from the table or from the workflow, or if the workflow stops running
on pull requests.

---

## 4. Memory safety: the sanitizer arm

```sh
scripts/run_sanitizer_tests.sh              # tests/portable (the default)
scripts/run_sanitizer_tests.sh tests/portable tests/posix
```

This compiles and runs a tier a second time under **AddressSanitizer and
UndefinedBehaviorSanitizer**. CI runs it on every push and pull request to
`main`/`dev`/`stable`, in the merge queue, and on demand
(`.github/workflows/sanitizers.yml`, job _Memory safety_). It is a separate
arm rather than a flag on `just test` because the instrumented builds are
slower, and because it grades a class of defect the ordinary suite
structurally cannot.

**On macOS the dev shell's compiler carries a patched compiler-rt.** The ASan
runtime of nixpkgs' compiler-rt 21.1.8 hangs every instrumented program before
main on macOS 26: `get_dyld_hdr` walks the dyld shared cache, the walk's
`_Block_copy` mallocs, and the malloc re-enters ASan's initializer, which
spins on its own init mutex. The arm then never runs a test. `flake.nix`
rebuilds the Darwin stdenv's compiler-rt with a backport of LLVM
`2e7d07a33725` ("Adopt `_dyld_get_dyld_header`", upstream from 22.1.3) and
makes that the shell's `cc`/`clang`; evaluation fails once compiler-rt is no
longer 21.x, when the patch should be dropped.
`tests/test_dev_shell_asan_program_reaches_main.sh` is the regression test.
Measured 2026-10-18 on macOS 26.5.2 arm64: run against the dev shell of
io-mon `4e988af` (before this change, runtime
`3ph0blg…-compiler-rt-libc-21.1.8`), the test fails because its program did
not reach main within 30 s; against `4e988af` plus this change it passes, and
this arm is **rc=0, 29 files, 0 failed** in 186 s.

**What it is for.** `src/io_mon/codec.nim` moves string bodies and
fixed-width header fields with `copyMem`. A wrong _size_ on one of those
copies still writes correct bytes into the buffer and then keeps going, so
the round-trip checks, the byte-for-byte `.iomon` goldens and the field
digests all agree with themselves and see nothing.

**The gating result first.** On an unmutated tree at `53994c0` the arm is
**rc=0, 25 files, 0 failed**, with no ASan report and no UBSan `runtime error:`
anywhere in the sweep. Everything below was measured on a deliberately broken
tree, and none of it would mean anything without this line — an arm that is red
on everything grades nothing.

**What it actually adds is not uniform across defects, and the honest table
matters more than the slogan.** Three mutations of `codec.nim` were applied in
throwaway trees at `53994c0`, each anchor asserted to occur exactly once:

| mutation                                          | ordinary portable tier                                                                                                                                                                       | this arm                                                                                                            |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `writeString` copy length `+ 1`                   | **green, 25/25 files**                                                                                                                                                                       | **red** — ASan `heap-buffer-overflow WRITE … 0 bytes after` the region, in `writeString`, called from `encodeFrame` |
| `readString` bounds check removed                 | red, but only by dying: SIGBUS, exit 135, **no verdict printed**                                                                                                                             | red — ASan `heap-buffer-overflow READ of size 65540` naming `readString`                                            |
| `readString` bound off by one (`> bytes.len + 1`) | **red by verdict** already: `test_io_mon_wire_negative_oracle` reports `[FAILED] t_every_negative_case_is_refused_with_the_pinned_verdict` on its `detaillen_one_byte_past_the_payload` case | red                                                                                                                 |

The first row deliberately does **not** quote a byte count, and that is worth a
paragraph because quoting one is the natural mistake. The write size and the
region size are _data-dependent_ — they are whatever string that particular test
happened to encode. Across the 11 files the mutant reddens, five distinct pairs
occur:

```
WRITE of size 18  0 bytes after a  97-byte region   (6 files)
WRITE of size 20  0 bytes after a 118-byte region   test_io_mon_wire_negative_oracle
WRITE of size 33  0 bytes after a 144-byte region   test_io_mon_wire_informative_fixture
WRITE of size 41  0 bytes after a 120-byte region   test_io_mon_t0_completeness
WRITE of size 551 0 bytes after a 653-byte region   (2 files)
```

So a specific pair lifted out of one log reads as a signature of the defect and
is not one. The stable part of the signature is the access kind, the _zero_
offset past the region, and the frame — `writeString` called from `encodeFrame`.
All 11 findings are `heap-buffer-overflow` in `codec::writeString`; none is a
UBSan finding.

**The sharpest form of the contrast** is that `test_io_mon_wire_negative_oracle`
and `test_io_mon_wire_informative_fixture` — the two files whose entire job is to
check the wire format, one of them byte-for-byte against a golden — are **green**
on the ordinary tier under this mutant and **red** under the arm. The files best
placed to catch a wire-format defect cannot see this one, because there is no
wire-format difference to see.

Read that as three different statements:

- The **first** mutation is the entire justification for this job. Nothing
  else in the tree grades it, and nothing else can: the byte written past the
  region is the string's NUL terminator, so the logical contents are
  unchanged and there is no wrong output for any oracle to compare.
- The **second** is an upgrade in _diagnosis_, not in detection. The suite
  already went red — it just went red as an unexplained process death. The
  arm names the function and the size.
- The **third** the arm **does not improve on at all**. The negative oracle
  already separates the correct bound from a slack one by verdict. Do not
  count it as something the sanitizers bought.

**UBSan catches none of those three, and is kept anyway — on measured grounds,
not asserted ones.** Every finding above is AddressSanitizer's, and UBSan
reports nothing at all on a clean tree (zero `runtime error:` lines across the
whole sweep). A sanitizer that has never fired can only be justified by what it
_would_ catch, so that was measured. Two probes at `53994c0`, each a one-line
change to `codec.nim` run under this arm:

| probe                                                                                                  | UBSan verdict                                                                 | ASan   |
| ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------- | ------ |
| `readU32Le`'s shift amount widened                                                                     | `runtime error: shift exponent 64 is too large for 64-bit type`               | silent |
| `loadU32Le`'s `copyMem` replaced by a reinterpreting pointer cast — the obvious "faster" rewrite of it | `runtime error: load of misaligned address … which requires 4 byte alignment` | silent |

Both are one edit away from the code as written, and ASan sees neither. That is
what earns UBSan its place, together with a marginal cost near zero: same
compile, same run, and ASan dominates both. Read its silence as "no such defect
today", never as coverage of the copy sizes. Those are ASan's.

Two things this rationale deliberately does **not** claim, because both were
checked and are false:

- Not _"signed overflow in the big-endian shift arms"_. Those arms sit in a
  `when cpuEndian == littleEndian: … else:` inside the fixed-offset accessors
  and are not compiled at all on this arm's only platform, so nothing here
  grades them.
- Not _"out-of-range enum conversions"_. Those conversions live in
  `encode.nim` and `shm/dep_queue.nim`, not `codec.nim`, and
  `decodeRecordPayload` explicitly range-checks `kindOrd`, `obsOrd` and
  `probeOrd` before converting each one — so there is no unguarded conversion
  for UBSan to reach, and Nim's own range check would fire first if there were.

**`-d:useMalloc` is mandatory, and the script passes it on the command
line.** Nim's default allocator carves per-thread regions out of `mmap`, so
every Nim object lives inside one large mapping that ASan does not know the
shape of — a write one byte past a `seq` lands inside the same mapping and is
reported as nothing at all. `-d:useMalloc` gives each object its own `malloc`
block with redzones, which is the only configuration in which this arm grades
anything.

**That is measured, not asserted, and it is the most falsifiable claim on this
page.** The `writeString` mutant was swept a second time with the script
unchanged except for the removal of that one flag:

|                     | verdict                   | ASan reports across the 25 logs |
| ------------------- | ------------------------- | ------------------------------- |
| with `-d:useMalloc` | rc=1, **11 of 25 failed** | 11                              |
| without it          | rc=0, **0 of 25 failed**  | **0**                           |

The second row is not a build that lost its sanitizer. Those binaries link
`libasan` and carry 31 `__asan` and 16 `__ubsan` symbols each — ASan is fully
present, and simply cannot see an overflow that never leaves Nim's one big
mapping. Drop the flag and this job still runs, still reports itself as
instrumented, and grades nothing. That is why it lives on the command line where
a reader of the script can see it.

The flag is _not_ added to `config.nims`, and that is deliberate: the three
shim entry modules (`src/io_mon/shim/*`) carry a `when appType == "lib" and
not defined(useMalloc): {.error.}` guard because the shim is loaded into
processes whose threads it does not own (see
[shim-build-policy.md](shim-build-policy.md)). The guard stays. What it
punishes is _assuming the flag travels_: a `nim c` that a test spawns for
itself is a fresh compiler invocation and inherits nothing, so each such
compile passes its own `-d:useMalloc`. Putting the flag in `config.nims` to
avoid that would change the allocator for every build in the checkout, which
is a product change in a CI change's clothing.

**What the arm does not cover — a green tick is a statement about the portable
tier only.** It sweeps `tests/portable/` and nothing else:

- **`tests/posix`, `tests/linux`, `tests/macos`, `tests/windows` are not
  swept.** Grading them would mean injecting an instrumented shim into
  arbitrary host processes, which is a different problem from grading the
  codec and has its own open question
  (`issues/2026-09-30-linux-shim-runtime-settings-diverge-from-policy.md`).
- **The shim shared library is not built by this arm at all.**
- **Children are not instrumented, and this is the largest of the four gaps.**
  **8 of the 25** portable tests drive a `nim` of their own —
  `test_io_mon_child_env_layering`, `test_io_mon_cli_interest_flag`,
  `test_io_mon_evidence_scope`, `test_io_mon_monitor_handle_exclusivity`,
  `test_io_mon_snoop_cli_smoke`, `test_io_mon_windows_child_env_block`,
  `test_nimcache_is_worktree_local`, `test_shim_signal_handler_policy` — and
  none of those child compiles carries `-d:useMalloc` or `-fsanitize`, because a
  spawned `nim c` is a fresh compiler invocation that inherits nothing from this
  script's command line. So the arm _pays_ for those child builds (they are why
  `test_io_mon_evidence_scope` is the most expensive file in the sweep) without
  _grading_ them. Worth knowing before reading a green tick as covering a third
  of the tier's compiler work.
- **Leak detection is off** (`detect_leaks=0`). The Nim runtime keeps
  process-global state alive to exit by design, so leak checking would report
  the runtime's architecture on every file and make the arm red on a clean
  tree. This arm grades memory _safety_, not retention.

Within the tier it sweeps, nothing is sampled: every `test_*.nim` is compiled
and run, and there is no skip list. The two tests that cannot be run
unattended — `test_io_mon_allocator_clock_reentrancy`, which needs `rustc`,
and `test_io_mon_shim_fd_path_concurrency`, a soak of up to 25 minutes
whose children would run under the arm's instrumentation besides — are both
in `tests/linux/` and so are outside this arm by
construction rather than by exclusion; no file in `tests/portable/` requires
`rustc`. A caller who points the script at `tests/linux` inherits both
problems and must deal with them deliberately.

Every run prints the tier and the file list it swept, so the gate's coverage
is readable from its log. Each file gets its own log and its own exit-code
file under `build/sanitizers/logs/`, and one red file does not stop the
sweep.

**Runtime, measured on a real runner — and the workstation figure that looked
alarming was wrong by 16x.** The number that matters is the _Memory safety_ job's
own wall time, and on a dedicated GitHub-hosted `ubuntu-24.04` runner the sweep of
all 25 files takes **320–435 s** across the two runs measured, inside a whole job
— Nix setup, checkout, sweep, log upload — of **8m47s and 10m29s**. Two runs is a
small sample and runner variance is clearly a third of the figure, so treat this
as "under fifteen minutes", not as a constant. That makes it the _slowest of the fast jobs_ and nowhere near
the repo's long poles — for comparison, on the same commit: Lint 3m25s, Build
(linux) 3m37s, Windows complete suite 4m21s, Build (macOS) 5m40s, and the
`CI (reprobuild)` legs 26m / 49m / 81m / 84m.

The same sweep on a 32-core developer workstation took **5104 s** against 2211 s
for the tier uninstrumented. Do not quote either of those, or the 2.3x ratio
between them: they were taken with four such sweeps running concurrently at load
average 108–293, and the CI figure shows that contention inflated them by more
than an order of magnitude. A contended multiplier is not an instrumentation
multiplier. This is recorded because the original version of this section quoted
the workstation numbers as though they predicted CI cost, which is how a 5-minute
job gets argued about as though it were an hour.

Per-file costs come out of the `.rc` files the sweep already writes — one per
file, written the moment that file's compile-and-run returns — so they are
readable from the uploaded artifact without the script measuring anything extra.
Both hosts agree on the _shape_, which is the part worth knowing:

|                               | CI (dedicated)      | workstation (contended) |
| ----------------------------- | ------------------- | ----------------------- |
| `test_io_mon_t0_completeness` | **58 s** (heaviest) | **1348 s** (heaviest)   |
| `test_io_mon_evidence_scope`  | 46 s                | 673 s                   |
| median file                   | ~9 s                | 116 s                   |
| whole sweep                   | 320 s / 435 s       | 5104 s                  |

`test_io_mon_evidence_scope` is the most expensive file _uninstrumented_, because
most of its time is child `nim` builds that this arm does not instrument.
`test_io_mon_t0_completeness` spawns no child compiler at all, so its cost is its
own translation unit, and instrumentation is what makes it the hot-spot. The arm's
expense falls on the file whose own code it actually grades — the right shape for
this cost to have.

Nothing is sampled to keep the time down. If this arm ever does need trimming,
the scope must change visibly in the workflow, because a gate that quietly skips
most of a tier reads as coverage it does not have.
