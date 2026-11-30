# "Building from Source" lists too few prerequisites for `just build` to succeed

|             |                                                                                                       |
| ----------- | ----------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                  |
| Recorded    | 2026-11-30                                                                                            |
| Observed in | io-mon `dev` @ `f91b9e0`, `agents` @ `548b69f` (the page is identical on both)                        |
| Area        | `docs/site/content/getting_started/installation.md` § "Building from Source"; `docs/contributors/building-and-testing.md` § 1 |
| Kind        | gap                                                                                                   |
| Severity    | medium                                                                                                |
| Source      | specification review of the docs site, 2026-11; checked by an independent reader                      |

## Observed

`docs/site/content/getting_started/installation.md`, § "Building from Source":

> To compile `io-mon` directly from source, ensure you have [Nim 2.0+](https://nim-lang.org/) and a C compiler installed.
>
> ```bash
> git clone https://github.com/metacraft-labs/io-mon.git
> cd io-mon
>
> # Build the CLI and default shims using just
> just build
> ```

The only command on the page is `just build`, and `just` is not listed. The
build also needs more than the listed tools:

- `Justfile`: `build: build-shim build-snoop`; `build-shim` runs
  `scripts/build_shim.sh` (a bash script); the hooks path defaults to
  `env_var_or_default("STACKABLE_HOOKS_SRC", "../nim-stackable-hooks/src")`.
- `scripts/build_shim.sh` exits 2 with
  `missing nim-stackable-hooks at $stackable_hooks_src; set STACKABLE_HOOKS_SRC`,
  `missing nim-shm-queue at $shm_queue_src; set SHM_QUEUE_SRC` and
  `missing nim-shm-gset at $shm_gset_src; set SHM_GSET_SRC` when those sources
  are absent.
- `config.nims` adds `../nim-cli-spec/src` (`CLI_SPEC_SRC`), and
  `src/io_mon/cli.nim` does `import clispec`.

`docs/contributors/building-and-testing.md`, § "1. Prerequisites & Sibling
Layouts", names only one of the four source dependencies and no tools:

> `io-mon` compiles against `nim-stackable-hooks`. In typical workspace development:
>
> - `nim-stackable-hooks` must be checked out as a sibling directory at `../nim-stackable-hooks/`.

The flake's dev shell (`flake.nix`, `devShells.default`) does provide `just`
and `nim2` and sets the four `*_SRC` variables (to sibling checkouts when they
exist, otherwise to the flake-pinned sources), but neither page mentions
`nix develop`.

## Expected

A reader who installs exactly what the page lists and runs the page's commands
gets a build. The prerequisites are stated once, in the contributor build
guide, and the installation page points to them.

## Evidence

Inferred from reading, then demonstrated by a search over the documents (see
Confirmation); nothing was built. Read at io-mon `dev` `f91b9e0` and `agents` `548b69f`. An
independent reader checked the claim and widened it: the original finding named
only `just`; the reader found the missing source dependencies and bash.

## Related

None found: searched `issues/` (open) and the history of `issues/` on all
branches for "prerequisit", "installation.md" and "just build".

## Confirmation

Confirmed 2026-11-30 by a search over the documents at io-mon `agents`
`548b69f` (Linux, GNU grep). The page's prerequisite sentence names Nim and a C
compiler only; its one command is `just build`; the build scripts need the
four source trees:

```text
$ sed -n "/^## Building from Source/,/^## /p" docs/site/content/getting_started/installation.md \
    | grep -n -i -E "ensure you have|just|nim-stackable-hooks|nim-shm|nim-cli-spec|nix develop|bash"
3:To compile `io-mon` directly from source, ensure you have [Nim 2.0+](https://nim-lang.org/) and a C compiler installed.
7:```bash
11:# Build the CLI and default shims using just
12:just build
$ grep -n -E '^build:|^build-shim:|env_var_or_default\("STACKABLE_HOOKS_SRC' Justfile
3:stackable_hooks_src := env_var_or_default("STACKABLE_HOOKS_SRC", "../nim-stackable-hooks/src")
7:build: build-shim build-snoop
10:build-shim:
$ grep -n "missing nim-" scripts/build_shim.sh
36:  echo "missing nim-stackable-hooks at $stackable_hooks_src; set STACKABLE_HOOKS_SRC" >&2
48:  echo "missing nim-shm-queue at $shm_queue_src; set SHM_QUEUE_SRC" >&2
59:  echo "missing nim-shm-gset at $shm_gset_src; set SHM_GSET_SRC" >&2
$ grep -n -E "nim-cli-spec|CLI_SPEC_SRC" config.nims
31:let cliSpecSrc = getEnv("CLI_SPEC_SRC", "../nim-cli-spec/src")
```

No `nix develop`, `bash` (other than the code-fence language), `nim-*` source
tree or `*_SRC` variable appears in the section. The fix is a document edit;
the build itself already behaves as the corrected text will say, so no test is
needed.
