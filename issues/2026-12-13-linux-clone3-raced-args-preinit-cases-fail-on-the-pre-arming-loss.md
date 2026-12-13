# On Linux, the `preinit` cases of the raced-`clone3` test fail on the pre-arming loss

|             |                                                                                         |
| ----------- | --------------------------------------------------------------------------------------- |
| Status      | open                                                                                    |
| Recorded    | 2026-12-13                                                                              |
| Observed in | io-mon `0f0bbfd` and `702d534`, Linux x86_64 (`just test` and the file alone)           |
| Area        | `tests/linux/test_io_mon_linux_clone3_raced_args.nim`, the library-initializer contract |

## Observed

Four cases of `tests/linux/test_io_mon_linux_clone3_raced_args.nim` fail,
all through the `preinit` route (the shim's `syscall` interposer reached
before the shim's constructor ran):

- `vfork-to-fork through preinit` and `fork-to-vfork through preinit`:
  the check that no event loss but the `unsupported nr=317` one is present
  finds 2 or 3;
- `tail-nonzero-then-fault through preinit` and
  `tail-zero-then-fault through preinit`: the check for no event loss
  at all finds 1.

The extra losses are the pre-arming ones: "library initializer ran before
the shim's hooks were armed: N interposed call(s) forwarded unrecorded
(startup)", and, for a child that ends before its shim initialises, "calls
made before the shim's hooks were armed were not recorded: the image ended
before its shim initialised". They are the same at `0f0bbfd` (before the
library-raw-sites change) and at `702d534` (after it), so that change did not
cause them.

## Expected

The library-initializer contract (docs/contributors/architecture.md, Linux,
"Library initializers", the start-up window) counts a call it cannot keep,
made before the hooks are armed, as a loss. A `clone3` and its child made
through the `preinit` route are such calls. So the losses look correct under
the contract, and the test's expectation of no loss on this route predates
the contract. Either the test should expect exactly these losses on the
`preinit` route, or the contract should keep this call. Which is right has
not been decided.
