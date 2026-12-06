#!/usr/bin/env bash
# The CodeTracer leg of io-mon's downstream lane (scripts/downstream_lane.sh,
# which runs this inside the codetracer checkout after relocking CodeTracer's
# `io-mon` flake input to the io-mon revision under test).
#
# It runs CodeTracer's own `just test-nix-package-ct-test-run`
# (ci/test/nix-package-ct-test-run.sh) in CodeTracer's dev shell. That recipe
# builds the `bin/` slice of CodeTracer's Nix package from CodeTracer's flake,
# which compiles, against the relocked io-mon:
#   * `ct` and `ct-test`, whose `ct test` engine imports `io_mon/depfile` and
#     reaches io-mon's capture through `ct_test/incremental/io_mon_capture`;
#   * `ct-io-mon`, io-mon's CLI and interpose shim built the way CodeTracer
#     ships them;
# and then runs `ct test run` from that package on committed fixtures,
# including a D project whose test reads an untracked file that only io-mon's
# capture can see: the certificate must be withheld for it, and issued once
# nobody reads it. So the leg is ct's io-mon use end to end, not a compile.
#
# Before building, it checks that the flake CodeTracer's recipe evaluates
# (the dirty checkout, `git+file://...?submodules=1`) really carries the
# relocked io-mon, so the package cannot quietly come from the old pin.
#
# What it does not run: CodeTracer's `test-ct-test-incremental` and
# `test-ct-test-certificates` lanes, whose `test_io_mon_*` and
# `certificate_untracked_reads_test` suites compile io-mon from a `../io-mon`
# SIBLING checkout together with about ten other siblings at CodeTracer's
# pins (trace-format-nim, runquota, nim-shm-gset, test-certificates-spec,
# ...). Provisioning those is CodeTracer's own CI's job; reproducing it here
# would copy that provisioning into io-mon. The package slice reaches the
# same io-mon modules through CodeTracer's flake, which pins everything.
set -euo pipefail

: "${IO_MON_DOWNSTREAM_RESULTS:?run me through scripts/downstream_lane.sh}"
: "${IO_MON_DOWNSTREAM_LOG_DIR:?run me through scripts/downstream_lane.sh}"
: "${IO_MON_DOWNSTREAM_REV:?run me through scripts/downstream_lane.sh}"
record() { echo "$1 $2" >>"$IO_MON_DOWNSTREAM_RESULTS"; echo "$1 $2"; }

# stderr goes to a log, never into the value: nix warns that the relocked tree
# is dirty, and that warning must not be compared with the revision.
seen="$(nix eval --impure --raw --expr \
  "(builtins.getFlake \"git+file://$PWD?submodules=1\").inputs.io-mon.rev" \
  2>"$IO_MON_DOWNSTREAM_LOG_DIR/flake-io-mon-rev.log")" \
  || seen="<eval failed: $(cat "$IO_MON_DOWNSTREAM_LOG_DIR/flake-io-mon-rev.log")>"
if [ "$seen" != "$IO_MON_DOWNSTREAM_REV" ]; then
  record fail "CodeTracer's flake (as its package recipe evaluates it) carries io-mon $seen, not $IO_MON_DOWNSTREAM_REV"
  exit 1
fi
record pass "CodeTracer's flake, as its package recipe evaluates it, carries io-mon $IO_MON_DOWNSTREAM_REV"

system="$(nix eval --impure --raw --expr builtins.currentSystem)"
log="$IO_MON_DOWNSTREAM_LOG_DIR/nix-package-ct-test-run.log"
status=0
nix develop "$PWD#devShells.$system.default" --command just test-nix-package-ct-test-run \
  >"$log" 2>&1 || status=$?
# The recipe prints one `ok   <check>` per check it passed and stops at the
# first `FAIL:`; count both so the lane's TEST-COUNTS covers them.
# `|| true`: no `ok` line at all (the package did not build) is not an error
# of this step; the status check below records the failure by name.
{ grep -E '^ok   ' "$log" || true; } | sed 's/^ok   /CodeTracer: /' | while IFS= read -r line; do
  record pass "$line"
done
if [ "$status" -ne 0 ]; then
  tail -80 "$log" >&2
  failure="$(grep -m1 -E '^FAIL|Error: ' "$log" || echo "just test-nix-package-ct-test-run exited $status")"
  record fail "CodeTracer: $failure (see nix-package-ct-test-run.log)"
  exit 1
fi
grep -qE '^ok   ' "$log" || { record fail "CodeTracer: the recipe passed without reporting a check"; exit 1; }
