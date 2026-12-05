# Research

Probe programs and reports from io-mon's adversarial hardening rounds, plus
one-off investigations. Each round wrote probes that try to make io-mon miss a
dependency while still reporting the capture complete; the fixes they forced are
cited in comments and tests by ids such as `ROUND-3 S1a` or `T3b`.
[docs/contributors/hardening-ids.md](../docs/contributors/hardening-ids.md)
defines every such id.

| Directory                           | Contents                                                             |
| ----------------------------------- | -------------------------------------------------------------------- |
| `adversarial-2026-06/`              | macOS round 1 probes (the breaks `#1`…`#7` and tiers `T0`…`T3c`).    |
| `adversarial-2026-06-round2/`       | macOS round 2 probes (`ROUND-2 …`).                                  |
| `adversarial-2026-06-round3/`       | macOS round 3 probes (`ROUND-3 …`).                                  |
| `adversarial-2026-06-round4/`       | macOS round 4 probes (`ROUND-4 …`).                                  |
| `adversarial-2026-07-round5/`       | macOS round 5 probes and their captured depfiles (`ROUND-5 …`).      |
| `adversarial-2026-06-linux-round3/` | Linux `LD_PRELOAD` round 3 probes; see its `README.md`.              |
| `adversarial-2026-06-linux-round4/` | Linux `LD_PRELOAD` round 4 harness and results; see its `REPORT.md`. |
| `macos-bodypatch/`                  | The macOS body-patch feasibility study; see its `README.md`.         |
