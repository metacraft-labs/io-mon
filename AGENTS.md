# AGENTS.md — io-mon Developer Assistant Index

This repository provides cross-platform filesystem and process activity monitoring for Nim.

## Quick Reference Commands

- **Build all**: `just build` (compiles shim shared library and CLI)
- **Run test suite**: `just test` (runs portable + host-OS tests)
- **Format code**: `just format`
- **Lint check**: `just lint`

## Codebase Map & Documentation Index

Refer to the documents below to understand how the codebase works, how tests are structured, and what policies to follow when writing code:

### User Facing Documentation

- **[README.md](README.md)**: Main user documentation, overview of responsibilities, features, and platform support.
- **[docs/usage.md](docs/usage.md)**: Details the command-line usage (`io-mon run`, `io-mon inspect`) and public library API (`import io_mon`).

### Contributor & Architecture Documentation

- **[docs/contributors/architecture.md](docs/contributors/architecture.md)**: Core design, the fail-incomplete correctness contract, macOS interpose vs bodypatching, and Linux preload + raw-syscall hooks.
- **[docs/contributors/building-and-testing.md](docs/contributors/building-and-testing.md)**: Shim library and CLI build instructions, test directories (`tests/portable`, `tests/posix`, `tests/macos`, etc.), test organization guidelines, the downstream lane that tests reprobuild and CodeTracer against an io-mon commit (`just test-downstream <consumer>`), and §4 the ASan/UBSan memory-safety arm over `tests/portable` — what it grades, what it does not cover, and why `-d:useMalloc` is on its command line and not in `config.nims`.
- **[docs/contributors/shim-build-policy.md](docs/contributors/shim-build-policy.md)**: Safety guidelines for hooking functions invoked inside libmalloc/dyld, threadvar usage restrictions, and compiler flags/allocator settings.
- **[docs/contributors/breakaway-report-authentication.md](docs/contributors/breakaway-report-authentication.md)**: Who may deliver a breakaway report and how io-mon decides it came from them: trusted daemons named in `IO_MON_BREAKAWAY_DAEMONS`, identified by the host before the command starts, reports over the run's socket attributed by the sender's kernel credentials, and why no secret the command can see could do this.
- **[docs/contributors/hardening-ids.md](docs/contributors/hardening-ids.md)**: Glossary of the adversarial-hardening ids that comments, tests and `research/` cite (`ROUND-<n> <id>` such as `ROUND-3 S1a` or `ROUND-5 F`, round 1's breaks `#1`…`#7`, and the `T0`…`T3c` tiers). Every `ROUND-<n> <id>` cited in this repository must have a row there; add the row when you cite a new one.
- Read @docs/contributors/event-transport-and-loss-freedom.md — how observed events travel from a monitored process to the consumer and why that channel must lose nothing: the loss-freedom invariants (LF-1/LF-2), the set-accumulation model, the transport (the `nim-shm-gset` sharded append-only set, and why it was chosen over an shm ring with backpressure and an OS-primitive MPSC queue), the no-fallback-file requirement, the consumer-liveness contract, the cross-restart reaper, and the per-OS producer arms.

## Public Repository: Cite Nothing Private

io-mon is public. Do not cite a private repository, or its specifications,
milestone plans or issues, from any file here: not by repository name, not by
spec or plan file name, not by a dated issue name that is not one of this
repository's own `issues/` files, and not by a private milestone or
requirement id (the check's header lists the forms). Name hosts by role ("a Linux CI
host"), never by host or account name. Write the reason in the comment, doc
or test header itself, in words a reader of this repository can check. The
`LF-<n>` loss-freedom invariants are io-mon's own and are defined in
docs/contributors/event-transport-and-loss-freedom.md §7.
`just lint` runs `scripts/check_private_references.sh`, which refuses any such
citation; its header lists exactly what it matches.
