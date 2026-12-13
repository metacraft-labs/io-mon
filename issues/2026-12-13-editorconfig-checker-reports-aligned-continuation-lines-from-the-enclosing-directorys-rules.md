# editorconfig-checker reports aligned continuation lines, by rules taken from the directory that encloses the checkout

|             |                                                                                                                                       |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | open                                                                                                                                  |
| Observed in | io-mon `3406242b`, and identically at `dev` `87ef7c6`; `prek run --all-files` in the flake dev shell, on Linux x86_64 and Windows x64 |
| Recorded    | 2026-12-13                                                                                                                            |
| Area        | `.editorconfig` (`root = false`), the `editorconfig-checker` hook in `.pre-commit-config.yaml`                                        |

## Observed

`prek run --all-files` fails its `editorconfig-checker` hook with
"Wrong amount of left-padding spaces (want multiple of 2)": 15 findings
covering 22 lines in three files.

- `tests/test_ci_engine_reads_committed_lock.py:59`;
- `src/io_mon/shim/macos_private_heap.c:71-72, 87-89, 101`;
- `tests/test_docs_site_flake_is_locked.py:15, 17, 19, 21-24, 75, 82-83, 101, 107, 120, 132, 146`.

Re-measured 2026-12-13 at io-mon agents-to-dev-2026-12-13 `f3802d1`: 26
findings covering 46 lines in five files. The three files above report the
same lines, and two test helpers that this promotion adds or extends report
the rest:

- `tests/helpers/linux_syscall_front_probe.c:77-79, 81-83, 85-87, 102, 105, 471-473, 475-478`;
- `tests/helpers/syscall_clear_sighand_host.c:137-138, 349-350, 378, 388`.

Before landing, the promotion reindented those helper lines to the 2-space
rule (a whitespace-only change), so the open findings are again the three
files listed above.

Every one is a continuation line aligned with an opening bracket (PEP 8's
visual indent, or C argument alignment), or, in the C helpers, with the
first operand of the expression it continues, so its indentation is
deliberate.

io-mon's `.editorconfig` sets `root = false`, so the checker also applies
the `.editorconfig` of whatever directory contains the checkout. In a
multi-repository development layout that file sets `indent_size = 2` for
every file, and the findings above come from it. A checkout with no
enclosing `.editorconfig`, as in CI, reads io-mon's rules alone. CI runs
`just lint`, which does not run this hook, so nothing reports these lines
there.

## Expected

The pre-commit hooks give the same verdict wherever the repository is
checked out, and aligned continuation lines are either accepted or
reformatted by a deliberate decision.

## Suggested direction

Decide io-mon's own indentation rules: set `root = true` and state them in
io-mon's `.editorconfig` (for example `indent_size = unset` for `*.py` and
`*.c`, whose formatters own alignment), or reformat these lines to the
2-space rule.
