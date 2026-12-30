## Reprobuild project file for io-mon.
##
## io-mon is the cross-platform filesystem/process *observation* layer that
## reprobuild's build engine and CodeTracer's incremental test runner depend on
## (one-way: ``reprobuild → io-mon``, ``codetracer → io-mon``). This file lets a
## developer drive io-mon's build + test from reprobuild on any OS.
##
## ## Exposed build/test edges (what ``repro`` commands this file supports)
##
## From inside the io-mon checkout:
##
##   * ``repro build io-mon``        — build the ``default`` collection: the
##                                     standalone ``io-mon`` CLI binary
##                                     (``build/bin/io-mon`` /
##                                     ``build/bin/io-mon.exe``). Equivalent to
##                                     ``repro build`` (no positional target).
##   * ``repro build io-mon:shim``   — build the interpose shim shared library
##                                     ``build/lib/librepro_monitor_shim.{dylib,
##                                     so,dll}`` (the drop-in for reprobuild's own
##                                     shim, which io-mon's ``fs_snoop`` locates too).
##   * ``repro build io-mon:test``   — compile + run the full io-mon test suite
##                                     (wraps the existing ``nimble test`` task).
##
## From a *sibling* repo's working directory the same edges are reachable via the
## qualified ``io-mon:<target>`` selector (reprobuild materialises this file
## through ``repro_cli_support.findSiblingProjectFile``), e.g.
## ``repro build io-mon:shim``.
##
## ## Design notes — coarse-grained option-A wrapping
##
## Each edge wraps an *existing* build entry point verbatim with a ``shell(...)``
## action rather than re-deriving the build graph in the DSL:
##
##   * the shim (``scripts/build_shim.sh``) is an ``--app:lib`` shared-library
##     build with platform-specific arm64/arm64e fat-binary flags. Reprobuild's
##     Nim conventions treat ``--app:lib`` output as the coarse Mode-B
##     ("crude") shape, one action that compiles and links in-process, because
##     the fine-grained ``nim c --compileOnly`` Mode-A split cannot express it;
##     a faithful script wrap is the correct cut;
##   * the CLI (``nimble buildSnoop``) and the test suite (``nimble test``) both
##     resolve the sibling ``nim-stackable-hooks`` checkout through
##     ``--path:../nim-stackable-hooks/src`` and the test task is a NimScript
##     ``task`` block (a ``.nimble`` task is also a Mode-B trigger), so they
##     are wrapped one-for-one as well.
##
## This is the same option-A approach runquota's ``repro.nim`` and the
## tcc-chain recipes take: preserve today's behaviour exactly, defer the
## per-translation-unit Mode-A graph to a follow-on milestone. The edges are
## additive — the ``io_mon.nimble`` ``buildShim`` / ``buildSnoop`` / ``test``
## tasks continue to work unchanged for non-engine builds.
##
## ## Sibling dependency: nim-stackable-hooks (NOT a nimble dep)
##
## io-mon builds on ``nim-stackable-hooks`` (package ``stackable_hooks``), a
## ``repo``-managed workspace sibling resolved BY PATH — it is deliberately NOT a
## nimble git dependency (see the rationale in ``io_mon.nimble``). The wrapped
## scripts add ``--path:../nim-stackable-hooks/src`` themselves; ``build_shim.sh``
## additionally honours ``$STACKABLE_HOOKS_SRC`` to override the sibling location
## when io-mon's source tree is read-only (Nix store path). A consumer driving
## these edges must therefore have the sibling checked out at
## ``../nim-stackable-hooks`` (or export ``STACKABLE_HOOKS_SRC`` for the shim).
## ## Validation
##
## Parses + type-checks under the DSL with::
##
##   nim check --path:<reprobuild>/libs/repro_project_dsl/src \
##             --path:<reprobuild>/libs/repro_dsl_stdlib/src ... repro.nim

import std/[algorithm, os, strutils]

import repro_project_dsl
import repro_dsl_stdlib/foreign_env
import repro_dsl_stdlib/fs as dslfs
import repro_dsl_stdlib/packages/sh
# NOTE: ``repro_dsl_stdlib/packages/nim`` is deliberately NOT imported here.
# The ``package`` macro's ``usesImportCode`` pass auto-imports it ``as
# nim_module`` because ``"nim >=2.0"`` appears in the ``uses:`` block below,
# which is what makes the bare ``nim`` identifier in ``nim.c(...)`` resolve to
# the tool const. A direct ``import repro_dsl_stdlib/packages/nim`` shadows that
# const with the module name and breaks the package declaration (the package
# name fails to resolve — ``undeclared identifier``). See the same note in
# reprobuild's own ``repro.nim``.
import ct_test_nim_unittest

when defined(macosx):
  import ./repro_support/cctools
when defined(windows):
  import repro_dsl_stdlib/packages/coreutils_install
when defined(linux):
  when defined(amd64):
    import ./repro_support/i686_shell
    import ./repro_support/armhf_test_tools
  when defined(amd64) or defined(arm64):
    import ./repro_support/musl_cc
  import ./repro_support/shim_publication_tools
  import ./repro_support/strace
  import ./repro_support/unshare

package io_mon:
  # Keep this declaration directly in the package body: the DSL recognizes
  # it before Nim evaluates platform branches. Windows realizes declared
  # release archives; POSIX development commands use Nix.
  defaultToolProvisioning(when defined(windows): tarball else: nix)

  uses:
    # Toolchain floor — mirrors ``io_mon.nimble``'s ``requires "nim >= 2.0.0"``
    # and the binaries the wrapped scripts shell out to. ``nimble`` drives the
    # ``buildSnoop`` / ``test`` tasks; ``sh`` runs ``scripts/build_shim.sh`` (a
    # bash script) and is the tool every ``shell(...)`` edge invokes.
    "nim >=2.0"
    "nimble"
    "just"
    "sh"
    "bash >=4"
    "mkdir"
    when defined(linux):
      "mv"
      "rmdir"
    when defined(windows):
      # PortableGit's usr/bin contains the real mkdir/dirname used by Bash.
      # cmd.exe's built-in mkdir does not satisfy that script dependency.
      "install-file"
    when not defined(windows):
      "dirname"
      "uname"
      "rustc"
    when defined(macosx):
      "cctools"
      "python3"
    when defined(linux):
      # tests/linux/test_io_mon_shim_static_tls_small_stack_threads.nim starts
      # real Node under the shim. The dev shell (flake.nix) provides it for
      # ``just test``; this entry is what puts it on the action's PATH under
      # ``repro test``, where an undeclared tool is simply not found.
      "node"
      "grep"
      # scripts/build_shim.sh reads the Linux shim's dynamic section with
      # `readelf` and extracts any DT_RUNPATH with `sed`, and refuses to
      # publish when either is missing.
      "sed"
      "readelf"
      "nm"
      "strace"
      "patchelf"
      # tests/linux/test_io_mon_linux_trap_signal_stays_the_shims.nim builds
      # a cgo Go program, the host whose SIGTRAP handler the trap-signal
      # rules were written for, and
      # tests/linux/test_io_mon_shim_inline_shared_stack_child_and_sigaltstack.nim
      # builds cgo Go programs that start subprocesses.
      "go"
      # The Linux tests that need an unprivileged user namespace run
      # `unshare` and, inside the namespace, `mount`
      # (`usesUserNamespaces` below).
      "unshare"
      "mount"
      when defined(amd64):
        "io-mon-test-i686-sh"
        # tests/linux/test_io_mon_linux_arm_time64_waits_strip_the_trap_signal.nim
        "io-mon-test-armhf-cc"
        "io-mon-test-qemu-arm"
        # tests/linux/test_io_mon_linux_syscall_front_probe.nim (AArch64)
        # and, zig only, test_io_mon_shim_needs_only_the_c_runtime.nim and
        # test_io_mon_shim_private_heap.nim
        "io-mon-test-zig"
        "io-mon-test-qemu-aarch64"
      when defined(amd64) or defined(arm64):
        # tests/linux/test_io_mon_linux_shim_refuses_non_glibc.nim
        "io-mon-test-musl-cc"
    # The C-family compiler ``nim c`` shells out to for the C backend. macOS
    # builds (and the shim's arm64/arm64e fat link) use Apple ``clang``; Linux
    # and Windows (``--cc:gcc`` for the shim DLL) use ``gcc``. The user supplies
    # it via ``uses:`` per the Nim convention — it is not smuggled in implicitly.
    when defined(macosx):
      "clang"
    else:
      "gcc >=12"

    # Sibling Nim-library producers (develop-mode from-source
    # consumption — the same shape ``nim-agents`` uses for its
    # ``nim-acp`` / ``nim-agent-harbor`` siblings). ``src`` imports
    # ``stackable_hooks/*`` (the interpose framework). Naming the workspace
    # repo here makes reprobuild build it from source (its
    # ``library stackable_hooks``) and thread its ``src/`` root onto this
    # repo's ``nim c --path:`` via the ``nimPathDirs`` aux channel. The engine
    # restores the selected roots ahead of fallback paths configured by ``config.nims``, which Nim also
    # reads for engine-driven compiles. The scripted
    # shim edge still resolves ``$STACKABLE_HOOKS_SRC`` itself.
    "nim-stackable-hooks"
    # The clispec library (its ``library clispec``): ``src/io_mon/cli.nim``
    # generates the ``io-mon`` binary's parser and help from the description
    # in ``src/io_mon/cli_description.nim``. A leaf library that depends on
    # nothing but the standard library, so io-mon still depends on neither
    # of its consumers.
    "nim-cli-spec"

  # The package itself — every ``.nim`` under ``src`` is importable when a
  # consumer expresses ``uses: "io-mon"``; ``src/io_mon.nim`` is the umbrella
  # re-export hub (types / capabilities / writer / reader / render / fs_snoop).
  library io_mon

  # The standalone CLI. The on-disk binary name is hyphenated (``io-mon``) but a
  # Nim identifier must be a valid ident, so it is declared ``ioMon`` with an
  # explicit ``name:`` override — the camelCase + ``name: "<hyphenated>"``
  # convention used across reprobuild's apps block and trace-format-nim's
  # ``ctPrint``. The actual compile is the explicit ``build:`` edge below
  # (the source lives at ``cmd/io_mon_snoop.nim``, outside ``srcDir``, so Mode-A
  # auto-recognition would never find it).
  executable ioMon:
    name: "io-mon"

  devEnv:
    when not defined(windows):
      useFlakeDevShell()

    task "bump-version", command = "nim r scripts/bump_version.nim", description = "Bump version number"

  build:
    const backendCompiler = (when defined(macosx): "clang" else: "gcc")
    # Nix's Nim config reads ambient CC for both the backend and its compiler
    # and linker executables. Bind all three to the action's declared tool:
    # --cc:gcc alone still leaves gcc.exe=clang in a CC=clang development shell.
    const shimBuildCommand = "scripts/build_shim.sh --cc:" & backendCompiler &
      " --" & backendCompiler & ".exe:" & backendCompiler &
      " --" & backendCompiler & ".linkerexe:" & backendCompiler
    # The two Nim edges recorded through Reprobuild's wrappers (the CLI's
    # ``nim.c`` and each test binary's ``buildNimUnittest.build``) get the same
    # binding through their environment: the wrapper reads ``CC`` for the
    # backend (``config.nims``) and for ``gcc.exe`` / ``gcc.linkerexe`` and the
    # ``clang.*`` pair (``nim.cfg``), so declaring ``CC`` as the edge's own
    # compiler binds all three. An edge's declared value wins over the
    # inherited one, and it is part of the action's key. Without it a
    # ``CC=clang`` shell made these GCC edges run ``clang`` off a hermetic
    # ``PATH`` that has none (``clang: command not found``).
    # ``buildNimUnittest.build`` takes no ``cc``, so the environment is the
    # one binding both wrappers accept.
    # tests/test_dev_shell_repro_shim_compiler.sh holds all four collections
    # to this under ``CC=clang``.
    const backendCompilerEnv = @[("CC", backendCompiler)]
    const binSuffix = (when defined(windows): ".exe" else: "")
    const shimExt =
      when defined(windows): "dll"
      elif defined(linux): "so"
      else: "dylib"

    # ---- Shim shared library (``io-mon:shim``) -----------------------------
    #
    # Wraps ``scripts/build_shim.sh`` verbatim (the relocated counterpart of
    # reprobuild's ``build_apps.sh`` shim section). It selects the platform
    # entry point (``macos_interpose`` / ``linux_preload`` /
    # ``windows_interpose``), builds ``--app:lib`` with the macOS arm64+arm64e
    # fat flags, and emits the byte-identical drop-in
    # ``librepro_monitor_shim.<ext>``.
    let shimOutput = "build/lib/librepro_monitor_shim." & shimExt
    let shimBuild = shell(
      command = shimBuildCommand,
      actionId = "io-mon.shim.build_shim",
      extraInputs = @[
        "scripts/build_shim.sh",
        "src",
        "io_mon.nimble",
        "config.nims",
      ],
      extraOutputs = @[shimOutput])
    # The script invokes Bash, Nim and its C backend inside the action's
    # isolated PATH. A package-level uses entry alone does not expose them.
    appendRegisteredActionToolIdentityRefs(shimBuild.id,
      ["bash", "nim", backendCompiler, "mkdir"])
    when defined(windows):
      appendRegisteredActionToolIdentityRefs(shimBuild.id, ["install-file"])
    when not defined(windows):
      appendRegisteredActionToolIdentityRefs(shimBuild.id, ["dirname", "uname"])
    when defined(macosx):
      appendRegisteredActionToolIdentityRefs(shimBuild.id, ["cctools"])
    when defined(linux):
      appendRegisteredActionToolIdentityRefs(shimBuild.id,
        ["mv", "rmdir", "sed", "readelf"])
    discard collect("shim", @[shimBuild])
    when defined(linux):
      # Keep the monitor used for this project's tests separate from the
      # default subject output that original tests legitimately rebuild.
      let testMonitor = shell(
        command = shimBuildCommand,
        actionId = "io-mon.shim.build_test_monitor_runtime",
        extraInputs = @["scripts/build_shim.sh", "src", "io_mon.nimble", "config.nims"],
        extraOutputs = @["build/monitor-test-runtime/librepro_monitor_shim.so"],
        extraEnv = @[
          ("IO_MON_SHIM_OUT_DIR", "build/monitor-test-runtime"),
          ("IO_MON_SHIM_NIMCACHE_DIR", "build/nimcache/monitor-test-runtime")])
      appendRegisteredActionToolIdentityRefs(testMonitor.id,
        ["bash", "nim", backendCompiler, "mkdir", "dirname", "uname", "mv", "rmdir",
         "sed", "readelf"])
      discard collect("test-monitor-runtime", @[testMonitor])

    # ---- Standalone CLI (``io-mon`` / the ``default`` collection) -----------
    #
    # Compiles the standalone snoop binary directly.
    let cliOutput = "build/bin/io-mon" & binSuffix
    let cliBuild = nim.c(
      source = "cmd/io_mon_snoop.nim",
      binary = cliOutput,
      threadsOn = true,
      # Keep the consumer's own source path explicit. The sibling
      # ``stackable_hooks`` root takes precedence over configured fallbacks
      # and rides in automatically via the ``uses:`` ``nimPathDirs`` channel.
      paths = @["src"],
      extraInputs = @["src", "io_mon.nimble"],
      extraEnv = backendCompilerEnv,
      actionId = "io-mon.cli.build_snoop")
    # Enrol the CLI into the conventional ``default`` collection so a bare
    # ``repro build`` / ``repro build io-mon`` materialises it (see
    # ``repro_cli_support.DefaultBuildCollectionName``).
    discard collect("default", @[cliBuild])

    # ---- Test suite (``io-mon:test``) --------------------------------------
    #
    # Emits one compile-only BUILD edge + one EXECUTE edge per test file.
    # BUILD halves collect into ``test-builds``; EXECUTE halves collect into
    # ``test`` so ``repro test`` / ``repro build test`` materialise the runnable
    # closure (each execute edge transitively depends on its build edge, the CLI,
    # and the interpose shim).
    type
      TestSpec = object
        source: string
        binary: string

    var testBuildActions: seq[BuildActionDef] = @[]
    var testExecuteActions: seq[BuildActionDef] = @[]
    var isolatedTestActions: seq[BuildActionDef] = @[]
    var testPrograms: seq[tuple[source, binary: string,
                                testBinary: NimUnittestBinary]] = @[]

    proc emitTestBuild(spec: TestSpec) =
      let source = spec.source
      let binary = spec.binary
      var lastSlash = -1
      for i in 0 ..< binary.len:
        if binary[i] == '/' or binary[i] == '\\':
          lastSlash = i
      let stem =
        if lastSlash >= 0: binary[lastSlash + 1 .. ^1]
        else: binary
      let edge = buildNimUnittest.build(
        source = source,
        binary = binary,
        # ``src`` + ``tests/helpers`` reproduce ``config.nims``'s path
        # switches for the engine compile; the sibling ``stackable_hooks``
        # ``src`` root rides in via the ``uses:`` ``nimPathDirs`` channel.
        paths = @["src", "tests/helpers"],
        extraInputs = @["src", "tests/helpers", "io_mon.nimble"],
        extraEnv = backendCompilerEnv,
        actionId = "io-mon.test_build." & stem)
      appendRegisteredActionToolIdentityRefs(edge.action.id, [backendCompiler])
      testBuildActions.add(edge.action)

      testPrograms.add((source, binary, edge.testBinary))

    proc emitTestExecution(source, binary: string; testBinary: NimUnittestBinary;
                           after: seq[BuildActionDef]) =
      let stem = binary.extractFilename
      # These Windows tests install their own hooks or deliberately select
      # an inert/slow DLL. An outer injected shim changes that premise (the
      # inert root unexpectedly reports complete evidence) and interferes with
      # the parked main thread used by the inner injector. All five pass
      # directly at 303e1ef and fail under Reprobuild's monitor at that SHA.
      # The system-child regression also needs an uninjected baseline: its
      # outer fixture compares native execution with its own monitored run.
      #
      # Keep their compilation monitored and execute every assertion. The
      # generated depfile orders the known artifacts but does not discover all
      # runtime reads, so these execute edges MUST remain non-cacheable.
      # The monitor's failure contract permits this disposition: incomplete
      # monitoring must fail the action or make it non-cacheable.
      # macOS fixtures also install their own interposers. A distinct outer
      # dylib can recurse during dyld initialization, before main is reached.
      # Linux's nested-monitor programs must also own their transport and
      # loader closure: an outer shared-memory session defeats file-transport
      # fixtures and adds a second shim to the loader comparison.
      let isolatesMonitor = (defined(macosx) and (
        source.startsWith("tests/macos/") or source.extractFilename in [
          "test_io_mon_cli_exit_status.nim",
          "test_io_mon_snoop_cli_capture.nim",
          "test_io_mon_monitored_compile_depset.nim",
          "test_io_mon_dep_identity_scope.nim",
          "test_io_mon_cli_interest_stamp.nim",
          "test_io_mon_cli_evidence_scope.nim",
          "test_io_mon_host_session_scope.nim",
          # Sets REPRO_MONITOR_SHIM_LIB to a missing file for its io-mon
          # child. An enclosing macOS shim injects that value into the child
          # too, so dyld kills io-mon before it can refuse the override
          # (reprobuild v0.2.18, io-mon run 41139374981).
          "test_io_mon_shim_override_honoured.nim"])) or
        (defined(linux) and source.extractFilename in [
          "test_io_mon_monitored_compile_depset.nim",
          "test_io_mon_shared_producer_growth.nim",
          "test_io_mon_cli_exit_status.nim",
          "test_io_mon_dep_identity_scope.nim",
          "test_io_mon_host_session_scope.nim",
          "test_io_mon_evidence_scope_older_shim.nim",
          "test_io_mon_evidence_scope_shim_gate.nim",
          "test_io_mon_fortified_open.nim",
          "test_io_mon_library_load_closure.nim",
          # This oracle disables recording in its private shim to require the
          # unnamed-loss fallback. An outer shim keeps recording by name and
          # changes that experiment, so execution must own its monitor too.
          "test_io_mon_uninjectable_image_entry.nim",
          "test_io_mon_linux_fragment_fd_reuse.nim",
          # Its host lowers its own descriptor and file-size limits and must
          # lose exactly the private shim's records; an outer shim would lose
          # its own under the same limits and change the host's evidence.
          "test_io_mon_linux_dropped_record_is_a_loss.nim",
          # This suite builds and selects a private current shim. The same
          # fixture exits 139 with an enclosing shim and passes all 39 cases
          # under this policy (diagnostic e13a98f, Linux job 110498730972).
          "test_io_mon_linux_stdio_ipc.nim",
          "test_io_mon_raw_renameat2.nim",
          # These build their own shim and compare a bare (shim-free) or
          # LD_PRELOAD-only child with an io-mon-monitored one. Deleting
          # LD_PRELOAD from the child environment does not make it bare: the
          # outer monitor re-injects itself across exec, so the "bare" control
          # of test_io_mon_shim_host_allocator_isolation reports
          # `host shim-loaded=1`, and the shim under test loads beside the
          # outer one (wrong completeness, missing records, exit 1). At io-mon
          # 82061e82 with repro 0.2.6 all six fail under `repro test`, and
          # all six pass when `repro build .#test-monitor-isolation` reruns
          # them under this policy.
          "test_io_mon_linux_host_entry_points.nim",
          # An outer shim would change the dispositions its bare control sees.
          "test_io_mon_inherited_signal_ignores.nim",
          # Its bare control loads a Nim library; an outer shim that
          # exports the Nim runtime would answer that library's NimMain.
          "test_io_mon_shim_keeps_its_nim_runtime_private.nim",
          "test_io_mon_shim_fork_child_evidence.nim",
          "test_io_mon_shim_host_allocator_isolation.nim",
          "test_io_mon_shim_path_mutations.nim",
          # Preloads a shim of its own into an ARM program under qemu-arm.
          "test_io_mon_linux_arm_raw_file_io.nim",
          "test_io_mon_shim_private_heap.nim",
          "test_io_mon_shim_record_lock_vs_fork.nim",
          "test_io_mon_shim_record_lock_waits.nim",
          "test_io_mon_shim_static_tls_small_stack_threads.nim",
          # These load a private shim under test into their children and
          # compare with bare controls: the code-sections-only scan gate and
          # the rustc crate pair from the rustc 1.94.0 SIGILL issue.
          "test_io_mon_linux_inline_scan_code_sections_only.nim",
          "test_io_mon_linux_rustc_crates_under_shim.nim",
          # Compares the dlsym(RTLD_NEXT) answers of a bare control with
          # those under a private shim; an outer shim is itself an
          # interposer in the lookup order the test asserts.
          "test_io_mon_foreign_preload_rtld_next.nim",
          # Grades captures by the hook libraries preloaded beside a private
          # shim; an outer shim would be one more.
          "test_io_mon_hook_library_beside_shim.nim",
          "test_io_mon_hook_library_calls_recorded.nim",
          "test_io_mon_hook_library_lookup_routes.nim",
          # Compares a bare control with the same program under a private
          # shim; an outer shim would scan in the control's fork child too.
          "test_io_mon_fork_child_loader_lock.nim",
          # Starts a child without the shim in its environment and asks
          # whether the private shim followed it. An outer shim re-injects
          # itself across exec, and it is one more hook library in the lookup
          # order that the test asserts.
          "test_io_mon_shim_start_function_from_libc_handle.nim",
          # Preloads a stand-in for agent-harbor's self-propagating shim into
          # probe children and asserts their exact LD_PRELOAD and mappings;
          # an outer shim re-injected across exec would be one more entry.
          "test_io_mon_foreign_preload_isolation.nim",
          # Runs io-mon with a shim ld.so cannot load and asserts the
          # capture is incomplete; an outer shim re-injected across exec
          # would load in the child and record its process start.
          "test_io_mon_unloadable_shim_grades_incomplete.nim",
          # Builds two distinct shims and asserts that a nested capture
          # carries exactly one active image; an enclosing shim is a third
          # image in that loader closure. It also needs `patchelf` (below).
          # Its second-shim-image block runs io-mon with a second copy of its
          # shim inherited in LD_PRELOAD and asserts the capture's grade and
          # loss; there an enclosing shim re-injected across exec is a third
          # image whose own stub pool changes which sites fit in the site
          # registry.
          "test_io_mon_linux_nested_distinct_shims.nim",
          # These grade trapped inline syscalls over both dependency
          # transports, or through a private shim built with a test-only
          # define (`ioMonInlineWindowTest`). Under an enclosing shim the
          # file-transport captures report every forked or threaded child as
          # "spawn child missing process-start" and grade incomplete, and the
          # outer image, not the private one, owns the process. At io-mon
          # 7a9b2f3 with repro 0.2.19 all four fail under `repro test` with
          # the owned monitor runtime and pass directly.
          "test_io_mon_shim_inline_loss_windows.nim",
          "test_io_mon_shim_inline_trap_capture.nim",
          "test_io_mon_shim_inline_trap_loss_inside_hook.nim",
          # Compares the alternate-stack depth of an unmonitored control with
          # a monitored run; the outer monitor re-injects itself into the
          # control, so both measured 8104 bytes at 7a9b2f3.
          "test_io_mon_shim_inline_trap_small_sigaltstack.nim",
          # Compares each trap-signal host (and a cgo Go program) unmonitored
          # with a run under its private shim, and measures the alternate
          # stack the shim's trap paths add; an outer shim would be loaded
          # into the unmonitored controls too.
          "test_io_mon_linux_trap_signal_stays_the_shims.nim",
          # Compares hosts that load a library from an excluded prefix
          # unmonitored with runs under its private shim; an outer shim would
          # be loaded into the unmonitored controls too.
          "test_io_mon_linux_excluded_image_signal_calls.nim",
          # Compares C hosts and cgo Go programs unmonitored with runs under
          # its private shim, and preloads that shim directly; an outer shim
          # would be loaded into the unmonitored controls too.
          "test_io_mon_shim_inline_shared_stack_child_and_sigaltstack.nim",
          # Compares a host that vforks through syscall(2) unmonitored with
          # runs under its private shim; an outer shim would be loaded into
          # the unmonitored control and would own the host's syscall(2).
          "test_io_mon_linux_syscall_vfork_on_callers_stack.nim",
          # Compares a host that makes CLONE_CLEAR_SIGHAND children through
          # syscall(2) unmonitored with runs under its private shim; an outer
          # shim would be loaded into the unmonitored control and would own
          # the host's syscall(2).
          "test_io_mon_linux_syscall_clone3_clear_sighand.nim"]) or
        (defined(windows) and source.extractFilename in [
        "test_io_mon_cli_exit_status.nim",
        "test_io_mon_windows_exit_status.nim",
        "test_io_mon_windows_host_session_scope.nim",
        "test_io_mon_windows_native_system_child.nim",
        "test_io_mon_windows_read_capture.nim",
        "test_io_mon_windows_root_guard.nim",
        "test_io_mon_windows_spawn_abandoned_injection.nim",
        # Runs the command line with THIS checkout's shim (`build/lib`, set
        # explicitly) three times; under an enclosing monitor the engine's
        # shim would reach each root first.
        "test_io_mon_windows_depfile_path_holds_one_run.nim",
        "test_io_mon_windows_spawn_resume_invariant.nim",
        # Cases 4 and 4b grade the creation flags and the error of a refused
        # spawn, which only the CURRENT shim writes (see the next note).
        "test_io_mon_windows_tree_lifetime_guard.nim",
        # These grade records only the CURRENT shim writes: the resolved
        # process-start image and the refused-connect attempt. Their captures
        # find the shim through `findShimLibrary`, which honours an inherited
        # `REPRO_MONITOR_SHIM_LIB` first, and an enclosing monitor seeds that
        # with the ENGINE's own shim. Under `repro test` the inner run then
        # injects the engine's io-mon, not this checkout's. Reprobuild
        # 413830138a ships io-mon 6fccd929, which predates both records: every
        # process-start read `shim-loaded` with an empty path and the refused
        # connect recorded no attempt (io-mon run 43122211901, Windows x64 and
        # arm64), while the same programs pass directly at 83eb364.
        "test_io_mon_windows_ipc_connect.nim",
        "test_io_mon_windows_process_start_image.nim",
        # Grades the pattern a search records, which only the CURRENT shim
        # writes; under an enclosing monitor the capture would inject the
        # engine's io-mon instead (see the two above).
        "test_io_mon_windows_search_pattern_scan.nim",
        # Grades the `inject=telemetry-collector` mark only the CURRENT shim
        # writes, and copies this checkout's test binary as the spawner.
        "test_io_mon_windows_telemetry_collector_spawn.nim",
        # Its nested case injects THIS checkout's shim (`build/lib`, set
        # explicitly) into a root it spawns, then parks that root's main
        # thread to call `repro_runtime_init`. Under `repro test` the spawning
        # probe already carries the engine's shim, whose CreateProcessW hook
        # injects that shim into the same suspended root first, and the
        # borrowed init call fails ("repro_runtime_init could not be called
        # on its parked main thread"). The case never ran under Reprobuild
        # before 0.2.23: the `sh` tool was Git's `bin/sh.exe` launcher, with
        # no `msys-2.0.dll` beside it, so both cases skipped. Reprobuild
        # 53ddb5bc names the MSYS `usr/bin/sh.exe` instead (io-mon run
        # 43289512869, Windows x64).
        "test_io_mon_windows_msys_fallback.nim",
        # The same borrowed init: it spawns monitored children with THIS
        # checkout's shim (`build/lib`), and under `repro test` the engine's
        # shim reaches each suspended child first, so the case fails with
        # "the shim loaded into the child but repro_runtime_init could not
        # be called on its parked main thread" (io-mon job 145878768283,
        # Windows x64).
        "test_io_mon_windows_dll_initialiser_reads_are_covered.nim"])
      var executeAfter = after
      var executePolicy = automaticMonitorPolicy()
      if isolatesMonitor:
        let depfile = "build/test-deps/" & stem & ".d"
        let depfileEdge = dslfs.unmonitorableActionDepfile(
          output = depfile,
          inputs = @[binary, cliOutput, shimOutput],
          reason = "Injection test owns its hooks and shim selection; " &
            "an outer shim changes the experiment. Execution always reruns.",
          actionId = "io-mon.test_dependencies." & stem)
        testBuildActions.add(depfileEdge)
        executeAfter.add(depfileEdge)
        executePolicy = makeDepfilePolicy(depfile, suppressMonitorShimSeed = true)
      # These Linux tests run part of their experiment in an unprivileged
      # user namespace (tests/helpers/userns_requirement.nim). Where the
      # host refuses one they skip, unless IO_MON_TEST_REQUIRE_USERNS=1 makes
      # the refusal a failure. This graph is the declared test run that CI
      # executes, so it declares the variable: a refused namespace under
      # `repro test` is a host defect to fix, not a pass with skips: a lane
      # whose every run skipped these cases once checked them nowhere.
      # As a declared value it is also in the cache key, so a result recorded
      # by a run that skipped is never replayed here. `just test` keeps the
      # skip for a developer's host that refuses namespaces.
      let usesUserNamespaces = defined(linux) and
        source.extractFilename in [
          "test_io_mon_linux_tree_ledger.nim",
          "test_io_mon_uninjectable_image_entry.nim",
          "test_io_mon_inline_site_table.nim",
          "test_io_mon_userns_requirement.nim",
          # Installs its excluded library under an overlay of /usr.
          "test_io_mon_linux_excluded_image_signal_calls.nim"]
      let executeEnv =
        if usesUserNamespaces: @[("IO_MON_TEST_REQUIRE_USERNS", "1")]
        else: newSeq[(string, string)]()
      let executeEdge = testBinary.run(
        actionId = "io-mon.test_execute." & stem,
        requiredBinaries = @[cliOutput],
        extraInputs = @[shimOutput],
        after = executeAfter,
        cacheable = not isolatesMonitor,
        dependencyPolicy = executePolicy,
        extraEnv = executeEnv,
        registerImplicitName = false)
      if isolatesMonitor:
        isolatedTestActions.add(executeEdge)
      # Tests compile real child programs and shims, including shell fixtures.
      appendRegisteredActionToolIdentityRefs(executeEdge.id,
        ["nim", backendCompiler, "sh", "bash", "mkdir"])
      when defined(windows):
        appendRegisteredActionToolIdentityRefs(executeEdge.id, ["install-file"])
      when not defined(windows):
        appendRegisteredActionToolIdentityRefs(executeEdge.id,
          ["dirname", "uname", "rustc"])
      when defined(macosx):
        appendRegisteredActionToolIdentityRefs(executeEdge.id, ["cctools"])
        if stem == "test_io_mon_macos_readdir_inode64":
          appendRegisteredActionToolIdentityRefs(executeEdge.id, ["python3"])
      when defined(linux):
        appendRegisteredActionToolIdentityRefs(executeEdge.id,
          ["strace", "nm", "grep", "mv", "rmdir", "sed", "readelf"])
        if usesUserNamespaces:
          appendRegisteredActionToolIdentityRefs(executeEdge.id,
            ["unshare", "mount"])
        if stem == "test_io_mon_linux_nested_distinct_shims":
          # Gives its second shim its own SONAME (`patchelf --set-soname`).
          appendRegisteredActionToolIdentityRefs(executeEdge.id, ["patchelf"])
        if stem == "test_io_mon_uninjectable_image_entry":
          appendRegisteredActionToolIdentityRefs(executeEdge.id, ["patchelf"])
          when defined(amd64):
            appendRegisteredActionToolIdentityRefs(executeEdge.id,
              ["io-mon-test-i686-sh"])
        if stem == "test_io_mon_shim_static_tls_small_stack_threads":
          appendRegisteredActionToolIdentityRefs(executeEdge.id, ["node"])
        if stem in ["test_io_mon_linux_trap_signal_stays_the_shims",
                    "test_io_mon_shim_inline_shared_stack_child_and_sigaltstack"]:
          appendRegisteredActionToolIdentityRefs(executeEdge.id, ["go"])
        when defined(amd64):
          if stem in ["test_io_mon_linux_arm_raw_file_io",
                      "test_io_mon_linux_arm_time64_waits_strip_the_trap_signal",
                      "test_io_mon_linux_syscall_front_probe",
                      "test_io_mon_shim_private_heap"]:
            appendRegisteredActionToolIdentityRefs(executeEdge.id,
              ["io-mon-test-armhf-cc", "io-mon-test-qemu-arm"])
          if stem == "test_io_mon_linux_syscall_front_probe":
            appendRegisteredActionToolIdentityRefs(executeEdge.id,
              ["io-mon-test-zig", "io-mon-test-qemu-aarch64"])
          if stem in ["test_io_mon_linux_arm_raw_file_io",
                      "test_io_mon_shim_needs_only_the_c_runtime",
                      "test_io_mon_shim_private_heap"]:
            appendRegisteredActionToolIdentityRefs(executeEdge.id,
              ["io-mon-test-zig"])
        when defined(amd64) or defined(arm64):
          if stem == "test_io_mon_linux_shim_refuses_non_glibc":
            appendRegisteredActionToolIdentityRefs(executeEdge.id,
              ["io-mon-test-musl-cc"])
      testExecuteActions.add(executeEdge)

    # Portable tests — always in the graph.
    proc testSpecsUnder(dir: string): seq[TestSpec] =
      ## Keep the Reprobuild graph in lockstep with Nimble's directory-based
      ## discovery. Sorting removes filesystem enumeration order from the graph.
      if not dirExists(dir):
        return
      for kind, path in walkDir(dir):
        if kind notin {pcFile, pcLinkToFile}:
          continue
        let name = path.extractFilename
        if not name.startsWith("test_") or not name.endsWith(".nim"):
          continue
        let stem = name[0 ..< name.len - ".nim".len]
        result.add TestSpec(
          source: path.replace('\\', '/'),
          binary: "build/test-bin/" & stem & binSuffix)
      result.sort(proc(a, b: TestSpec): int = cmp(a.source, b.source))

    var selectedTestDirs = @["tests/portable"]

    # POSIX tests — only compilable/runnable on POSIX platforms.
    when defined(posix):
      selectedTestDirs.add("tests/posix")

    # macOS tests — macOS only.
    when defined(macosx):
      selectedTestDirs.add("tests/macos")

    # Linux tests — Linux only.
    when defined(linux):
      selectedTestDirs.add("tests/linux")

    # Windows tests — Windows only.
    when defined(windows):
      selectedTestDirs.add("tests/windows")

    for dir in selectedTestDirs:
      for spec in testSpecsUnder(dir):
        emitTestBuild(spec)

    # These two Windows programs enforce bounded cleanup of executed images.
    # Their original actions pass repeatedly in the production Repro context
    # when run alone; the full graph overlaps them with compiler/test processes
    # and Windows translation services retain their images past the deadline.
    # Finish that competing work first, then execute these programs serially.
    # Every assertion, cleanup bound, monitor policy and cache setting remains.
    for cleanupPhase in [false, true]:
      for program in testPrograms:
        let cleanupSensitive = defined(windows) and
          program.source.extractFilename in [
            "test_io_mon_cli_exit_status.nim",
            "test_io_mon_windows_host_session_scope.nim"]
        if cleanupSensitive == cleanupPhase:
          let after = if cleanupPhase:
            testBuildActions & testExecuteActions
          else: newSeq[BuildActionDef]()
          emitTestExecution(program.source, program.binary, program.testBinary, after)

    discard collect("test", testExecuteActions)
    when defined(windows) or defined(macosx) or defined(linux):
      discard collect("test-monitor-isolation", isolatedTestActions)
    discard collect("test-builds", testBuildActions)
