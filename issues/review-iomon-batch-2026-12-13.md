# Review of the io-mon batch landed on 2026-12-13

Review, after landing, of the io-mon batch landed on `agents` on 2026-12-13
(vfork 13d690b/7d972ec, clear-sighand a2eaddf/d79eb2c, fopen 04fca1c,
clone3-from-flags 470b8be/8d7b81a, raw-sites 702d534).

## Verdict

- The batch **stays landed**. No High findings.
- Findings, one of them MEDIUM and the others ordinary items, are **fixed
  forward**, not by rewriting the landed commits.

## Action taken here

- The clear-sighand issue file
  (`2026-12-13-linux-clear-sighand-child-of-the-syscall-route-loses-the-trap-handler.md`)
  was flagged **stale** and has been refreshed: its "## Observed" section still
  presented the `syscall(2)` x86-64 route as unfixed, contradicting the file's
  own 2026-12-13 resolution and its Status line. The Observed section now states
  the `syscall(2)` route is fixed on x86-64 (`a2eaddf`/`d79eb2c`) and only the
  32-bit ARM front remains open and blocked. No code or test change; doc
  currency only.

The MEDIUM finding and the ordinary code items are followed up separately.
