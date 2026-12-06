#!/usr/bin/env bash
# The downstream lane hands a consumer THIS io-mon revision, and only through
# the consumer's own flake input.
#
# WHY. scripts/downstream_lane.sh tests io-mon's consumers (reprobuild,
# CodeTracer) against an io-mon change by relocking the consumer flake input
# that carries io-mon (`nix flake lock --override-input`) and then running the
# consumer's own entry points. If the relock silently did nothing -- a renamed
# input, an override nix ignores -- the lane would build the consumer against
# the io-mon it already pins and report green for a change it never saw. This
# test proves the substitution on a consumer small enough to evaluate in
# seconds, and the refusals that keep the lane's verdict attached to one
# committed io-mon revision.
#
# WHAT IT CHECKS, against a throwaway io-mon repository and a throwaway
# consumer whose flake input names the io-mon repository's PREVIOUS commit:
#   1. the lane passes, its leg sees the io-mon HEAD (rev and tree content)
#      and, for the consumer input mapped to io-mon's own dependency input,
#      the revision io-mon's committed flake.lock locks (not the consumer's
#      older pin), and it prints TEST-COUNTS with failed=0; the same holds
#      from a shallow io-mon clone, which is what CI's actions/checkout makes;
#   2. the consumer's flake.lock is restored byte for byte and the consumer
#      checkout is clean afterwards;
#   3. a failing leg fails the lane, with failed>=1 in TEST-COUNTS;
#   4. a consumer table naming an input the consumer's flake does not have,
#      or an io-mon dependency input io-mon's lock does not have, is refused
#      by name (the relock is verified, not assumed);
#   5. an uncommitted io-mon change, a dirty consumer and a missing consumer
#      checkout are each refused before anything is relocked.
#
# MOCK JUSTIFICATION. The consumer and the io-mon repository are synthetic.
# This test is about the substitution mechanism alone; building the real
# consumers takes hours and is what the lane itself does in CI
# (.github/workflows/downstream.yml). Nothing else is stubbed: the real lane
# script, the real `nix flake lock` and the real `nix eval`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LANE="$ROOT/scripts/downstream_lane.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/io-mon-downstream-test.XXXXXX")"
trap 'chmod -R u+w "$WORK" 2>/dev/null || true; rm -rf "$WORK"' EXIT

checks=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { checks=$((checks + 1)); echo "ok   $*"; }

for tool in nix git; do
  command -v "$tool" >/dev/null || fail "'$tool' is not on PATH; run this from the dev shell"
done
[ -f "$LANE" ] || fail "the lane script $LANE does not exist"

gitc() { git -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false "$@"; }

# --- a synthetic dependency of io-mon with two commits -------------------------
DEP="$WORK/dep"
mkdir -p "$DEP"
echo dep-old >"$DEP/marker"
git -C "$DEP" init -q
gitc -C "$DEP" add -A
gitc -C "$DEP" commit -qm old
DEP_OLD="$(git -C "$DEP" rev-parse HEAD)"
echo dep-new >"$DEP/marker"
gitc -C "$DEP" commit -qam new
DEP_NEW="$(git -C "$DEP" rev-parse HEAD)"

# --- a synthetic io-mon with two commits; the second pins DEP_NEW --------------
IOM="$WORK/io-mon"
mkdir -p "$IOM/src"
touch "$IOM/io_mon.nimble"
echo old >"$IOM/src/marker"
git -C "$IOM" init -q
gitc -C "$IOM" add -A
gitc -C "$IOM" commit -qm old
OLD_REV="$(git -C "$IOM" rev-parse HEAD)"
echo new >"$IOM/src/marker"
cat >"$IOM/flake.nix" <<NIX
{
  inputs.dep-src = { url = "git+file://$DEP?rev=$DEP_NEW"; flake = false; };
  outputs = { self, dep-src }: { };
}
NIX
gitc -C "$IOM" add -A
(cd "$IOM" && nix flake lock >/dev/null 2>&1) || fail "could not lock the synthetic io-mon"
gitc -C "$IOM" add -A
gitc -C "$IOM" commit -qm new
NEW_REV="$(git -C "$IOM" rev-parse HEAD)"

# --- a synthetic consumer pinning the OLD revision ------------------------------
CON="$WORK/consumer"
mkdir -p "$CON"
cat >"$CON/flake.nix" <<EOF
{
  inputs.io-mon-src = { url = "git+file://$IOM?rev=$OLD_REV"; flake = false; };
  inputs.con-dep = { url = "git+file://$DEP?rev=$DEP_OLD"; flake = false; };
  outputs = { self, io-mon-src, con-dep }: {
    ioMonRev = io-mon-src.rev;
    ioMonMarker = builtins.readFile "\${io-mon-src}/src/marker";
    depRev = con-dep.rev;
  };
}
EOF
git -C "$CON" init -q
gitc -C "$CON" add flake.nix
(cd "$CON" && nix flake lock >/dev/null 2>&1) || fail "could not lock the synthetic consumer"
gitc -C "$CON" add flake.lock
gitc -C "$CON" commit -qm consumer
LOCK_BEFORE="$(cksum <"$CON/flake.lock")"

# The leg the lane runs inside the consumer. It records what it saw.
LEG="$WORK/leg.sh"
cat >"$LEG" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
rev="$(nix eval --raw .#ioMonRev)"
marker="$(nix eval --raw .#ioMonMarker)"
dep="$(nix eval --raw .#depRev)"
printf '%s %s %s\n' "$rev" "$marker" "$dep" >"$LEG_SAW"
if [ "$rev" = "$IO_MON_DOWNSTREAM_REV" ]; then
  echo "pass consumer evaluates the io-mon under test" >>"$IO_MON_DOWNSTREAM_RESULTS"
else
  echo "fail consumer evaluates $rev, not $IO_MON_DOWNSTREAM_REV" >>"$IO_MON_DOWNSTREAM_RESULTS"
fi
[ "${LEG_FORCE_FAIL:-0}" = 1 ] && { echo "fail forced leg failure" >>"$IO_MON_DOWNSTREAM_RESULTS"; exit 1; }
exit 0
EOF
chmod +x "$LEG"
TABLE="$WORK/consumers"
echo "synthetic example/synthetic dev io-mon-src $LEG dep-src=con-dep" >"$TABLE"
export LEG_SAW="$WORK/saw"

run_lane() {
  bash "$LANE" synthetic --consumers-file "$TABLE" --consumer-dir "$CON" --io-mon "$IOM"
}

# 1. substitution
out="$(run_lane 2>&1)" || { echo "$out" >&2; fail "the lane failed on a consumer it can substitute"; }
read -r saw_rev saw_marker saw_dep <"$LEG_SAW"
[ "$saw_rev" = "$NEW_REV" ] || fail "the consumer saw io-mon $saw_rev, not the HEAD $NEW_REV"
[ "$saw_marker" = new ] || fail "the consumer read io-mon content '$saw_marker', not HEAD's 'new'"
ok "the consumer evaluated io-mon HEAD ($NEW_REV), not its pinned $OLD_REV"
[ "$saw_dep" = "$DEP_NEW" ] || fail "the consumer's mapped dependency is $saw_dep, not io-mon's pin $DEP_NEW"
ok "the consumer's mapped dependency follows io-mon's pin ($DEP_NEW), not its own $DEP_OLD"
grep -Eq '^TEST-COUNTS: executed=[1-9][0-9]* passed=[1-9][0-9]* failed=0 skipped=0$' <<<"$out" \
  || { echo "$out" >&2; fail "no TEST-COUNTS line with failed=0"; }
ok "the lane prints TEST-COUNTS with failed=0"

# 1b. a shallow io-mon checkout, which is what CI's actions/checkout makes
IOMS="$WORK/io-mon-shallow"
git clone -q --depth 1 "file://$IOM" "$IOMS"
[ "$(git -C "$IOMS" rev-parse --is-shallow-repository)" = true ] || fail "the control clone $IOMS is not shallow"
out="$(bash "$LANE" synthetic --consumers-file "$TABLE" --consumer-dir "$CON" --io-mon "$IOMS" 2>&1)" \
  || { echo "$out" >&2; fail "the lane failed on a shallow io-mon checkout"; }
read -r saw_rev saw_marker saw_dep <"$LEG_SAW"
[ "$saw_rev" = "$NEW_REV" ] && [ "$saw_marker" = new ] \
  || fail "from a shallow io-mon checkout the consumer saw $saw_rev/'$saw_marker', not $NEW_REV/'new'"
ok "a shallow io-mon checkout (CI's actions/checkout) is substituted too"

# 2. restoration
[ "$(cksum <"$CON/flake.lock")" = "$LOCK_BEFORE" ] || fail "the consumer's flake.lock was not restored"
[ -z "$(git -C "$CON" status --porcelain)" ] || fail "the consumer checkout is dirty after the lane"
ok "the consumer's flake.lock is restored and its checkout is clean"

# 3. a failing leg fails the lane
if out="$(LEG_FORCE_FAIL=1 run_lane 2>&1)"; then
  echo "$out" >&2; fail "a failing leg did not fail the lane"
fi
grep -Eq '^TEST-COUNTS: executed=[0-9]+ passed=[0-9]+ failed=[1-9][0-9]* skipped=0$' <<<"$out" \
  || { echo "$out" >&2; fail "a failing leg was not counted as failed"; }
[ "$(cksum <"$CON/flake.lock")" = "$LOCK_BEFORE" ] || fail "flake.lock not restored after a failing leg"
ok "a failing leg fails the lane, is counted, and flake.lock is still restored"

# 4. an input the consumer does not have
for row in "no-such-input $LEG -" "io-mon-src $LEG no-such-dep=con-dep" "io-mon-src $LEG dep-src=no-such-con-input"; do
  echo "synthetic example/synthetic dev $row" >"$WORK/badtable"
  if out="$(bash "$LANE" synthetic --consumers-file "$WORK/badtable" --consumer-dir "$CON" --io-mon "$IOM" 2>&1)"; then
    echo "$out" >&2; fail "row '$row' was accepted"
  fi
  bad="$(grep -o 'no-such-[a-z-]*' <<<"$row" | head -1)"
  grep -q "$bad" <<<"$out" || { echo "$out" >&2; fail "the refusal of row '$row' does not name $bad"; }
  [ "$(cksum <"$CON/flake.lock")" = "$LOCK_BEFORE" ] || fail "flake.lock not restored after refusing row '$row'"
done
ok "a relock that did not take, or a dependency io-mon does not pin, is refused by name"

# 5. refusals before any relock
echo dirty >"$IOM/src/marker"
if out="$(run_lane 2>&1)"; then fail "an uncommitted io-mon change was accepted"; fi
grep -qi "uncommitted" <<<"$out" || { echo "$out" >&2; fail "the dirty io-mon refusal does not say why"; }
git -C "$IOM" checkout -q -- src/marker
ok "an uncommitted io-mon change is refused"

echo stray >>"$CON/flake.nix"
if out="$(run_lane 2>&1)"; then fail "a dirty consumer was accepted"; fi
grep -qi "uncommitted" <<<"$out" || { echo "$out" >&2; fail "the dirty consumer refusal does not say why"; }
git -C "$CON" checkout -q -- flake.nix
ok "a dirty consumer checkout is refused"

if out="$(bash "$LANE" synthetic --consumers-file "$TABLE" --consumer-dir "$WORK/absent" --io-mon "$IOM" 2>&1)"; then
  fail "a missing consumer checkout was accepted"
fi
grep -q "git clone" <<<"$out" || { echo "$out" >&2; fail "the missing-consumer refusal does not print the clone command"; }
ok "a missing consumer checkout is refused with the clone command"

echo "test_downstream_lane_substitutes_io_mon: PASS ($checks checks)"
