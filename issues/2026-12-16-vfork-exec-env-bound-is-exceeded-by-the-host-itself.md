# vfork_exec_env's growth bound is exceeded by the test host itself, with or without the shim

|             |                                                                                    |
| ----------- | ---------------------------------------------------------------------------------- |
| Status      | open                                                                               |
| Recorded    | 2026-12-16                                                                         |
| Observed in | io-mon `5b50e02` (`agents`), Linux 6.18.55, glibc 2.44, x86-64                     |
| Area        | `tests/linux/test_io_mon_shim_vfork_exec_env.nim` (`t_vfork_exec_does_not_leak_prepared_env`) |

## What happens

The test runs a host that vforks and execs `true` 4000 times, then requires
the growth of the host's resident anonymous memory to stay under 1024 KB
under `LD_PRELOAD` of the shim, and again under `io-mon run`.

At `5b50e02` the preloaded leg fails the bound. With the host's environment
as the test's own dev shell gives it, n=4000 grows by 224020 KB in about
50 s, about 56 KB per vfork and exec, and n=200 by 11220 KB. A change under
test on this base gave identical numbers, and with it the file did not finish
within its 900 s timeout under `io-mon run` on a host with a load average
near 190.

The growth is the host's own. The test's host binary, run with no preload at
all, grows by the same amount, and the amount follows the size of the
environment, not the shim:

| Environment                     | No preload | Shim preloaded |
| ------------------------------- | ---------- | -------------- |
| empty (`env -i`)                | 64084 KB   | 64092 KB       |
| an ordinary interactive session | 112048 KB  | 112052 KB      |
| empty plus one 20 KB variable   | 128108 KB  | not measured   |

All at n=4000. The shim adds less than 10 KB over the 4000 execs, so it does
not leak a preparation per exec, which is the defect the test was written
for. The test's bare leg checks only the exit code, so it does not see that
its baseline already exceeds the bound.

Why the host grows by about 16 KB per exec plus an amount proportional to its
environment has not been established.

## Expected

The test grades the shim, not the host's C library or kernel. For example,
measure the bare leg's growth too and bound each preloaded leg's growth
relative to it, with the absolute bound kept as a ceiling for the difference.
The `io-mon run` leg should also fit its timeout on a loaded host, for
example with fewer iterations, since a per-exec leak of the size the test
guards against is visible well before 4000.
