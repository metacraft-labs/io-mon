# vfork_exec_env's growth bound depends on the host's environment, not only on the shim

|             |                                                                                                |
| ----------- | ---------------------------------------------------------------------------------------------- |
| Status      | open                                                                                           |
| Recorded    | 2026-12-16                                                                                     |
| Observed in | io-mon `5b50e02` (`agents`), Linux 6.18.55, glibc 2.44, x86-64, on two machines                |
| Area        | `tests/linux/test_io_mon_shim_vfork_exec_env.nim` (`t_vfork_exec_does_not_leak_prepared_env`) |

## What happens

The test runs a host that vforks and execs `true` 4000 times, then requires
the growth of the host's resident anonymous memory to stay under 1024 KB
under `LD_PRELOAD` of the shim, and again under `io-mon run`. Its bare leg,
without the shim, checks only the exit code.

Whether it passes depends on the machine and on the size of the
environment the host inherits, not only on the shim.

- On one machine, run from a service unit with a small environment, the file
  passes at `5b50e02`. Run there at a change on top of this base that gives
  identical numbers on the second machine, it once exceeded its 900 s
  timeout under a load average near 190.
- On a second machine, the test's host binary grows even with no preload at
  all, and the shim adds nothing measurable:

  | Environment the host inherits   | No preload | Shim preloaded |
  | ------------------------------- | ---------- | -------------- |
  | empty (`env -i`)                | 64084 KB   | 64092 KB       |
  | an ordinary interactive session | 112048 KB  | 112052 KB      |
  | empty plus one 20 KB variable   | 128108 KB  | not measured   |

  All at n=4000. So the bare host grows by about 16 KB per vfork and exec,
  plus an amount proportional to its environment, and the bound fails before
  the shim is involved. The shim adds less than 10 KB over the 4000 execs:
  it does not leak a preparation per exec, the defect the test was written
  for. On the same machine, under `io-mon run` with an almost empty
  environment, n=400 takes about 164 s (0.41 s per exec), the same at
  `5b50e02` and at that change, so n=4000 cannot finish within 900 s there.

Why the bare host grows on the second machine has not been established.

## Expected

The test grades the shim, not the host's C library, kernel or environment.
For example, measure the bare leg's growth too and bound each preloaded
leg's growth relative to it, keeping the absolute bound as a ceiling for the
difference. The `io-mon run` leg should also fit its timeout on a slow or
loaded host, for example with fewer iterations, since a per-exec leak of the
size the test guards against is visible well before 4000.
