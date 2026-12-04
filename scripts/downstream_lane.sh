#!/usr/bin/env bash
# io-mon's downstream lane: build and test one consumer of io-mon against THIS
# io-mon revision.
#
#   scripts/downstream_lane.sh <consumer> [--consumer-dir DIR] [--io-mon DIR]
#                              [--consumers-file FILE]
#   just test-downstream <consumer>
#
# reprobuild and CodeTracer import io-mon and pin it through a flake input
# (`.github/downstream-consumers` names each consumer, its repository, the
# ref the lane tests, that input, and the consumer inputs that pin io-mon's
# own source dependencies). A consumer's own CI sees an io-mon change only
# when someone moves the pin. This lane moves it for one run:
#
#   1. refuse unless the io-mon checkout and the consumer checkout carry no
#      uncommitted change to a tracked file -- the verdict is about ONE
#      committed io-mon revision and ONE committed consumer revision;
#   2. `nix flake lock --override-input <input> git+file://<io-mon>?rev=<HEAD>`
#      in the consumer -- plus one `--override-input` per io-mon dependency the
#      consumer also pins (the row's sixth field), set to the revision io-mon's
#      own committed flake.lock locks for it -- then read the consumer's
#      flake.lock back and refuse unless every one of those inputs now locks
#      exactly that revision (an override nix did not apply must never pass as
#      a tested change);
#   3. run the consumer's leg (`scripts/downstream/<consumer>.sh`) inside the
#      consumer checkout. A leg only drives the consumer's OWN entry points --
#      its dev shell, its recipes, its build graph -- so nothing here restates
#      how a consumer builds;
#   4. restore the consumer's flake.lock, whatever happened;
#   5. print `TEST-COUNTS: executed=N passed=N failed=N skipped=0` over the
#      lane's checks and the leg's, and exit non-zero on any failure. There is
#      no skip: a consumer that cannot be built or tested here is a failure.
#
# What is replaced is io-mon as it would arrive in the consumer: io-mon itself
# and the shared source dependencies io-mon builds against (nim-shm-gset,
# nim-stackable-hooks), at io-mon's pins. A consumer cannot take
# an io-mon revision without those: on 2026-11-27 io-mon 7555b00 called
# `emitNoGrow`, which nim-shm-gset gained after the revision reprobuild `dev`
# pins, so replacing io-mon alone failed in io-mon's own writer.nim, before
# reprobuild's code was compiled at all. Every other input of the consumer
# stays at the consumer's own pin, so a red lane says "this io-mon revision,
# with what it requires, breaks that consumer at that revision": the consumer
# must move with io-mon, or the change must not land as it is.
#
# Legs get, in the environment:
#   IO_MON_DOWNSTREAM_DIR      the io-mon checkout under test
#   IO_MON_DOWNSTREAM_REV      its HEAD, which the consumer now locks
#   IO_MON_DOWNSTREAM_RESULTS  append `pass <check>` / `fail <check>` lines
#   IO_MON_DOWNSTREAM_LOG_DIR  a directory for logs and reports worth keeping
#
# The contract this implements: docs/contributors/building-and-testing.md
# ("The downstream lane").
set -euo pipefail

LANE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  echo "usage: $0 <consumer> [--consumer-dir DIR] [--io-mon DIR] [--consumers-file FILE]" >&2
  exit 2
}
die() { echo "downstream-lane: $*" >&2; exit 1; }

[ $# -ge 1 ] || usage
consumer="$1"
shift
consumer_dir=""
io_mon_dir="$LANE_ROOT"
table="$LANE_ROOT/.github/downstream-consumers"
while [ $# -gt 0 ]; do
  case "$1" in
    --consumer-dir) [ $# -ge 2 ] || usage; consumer_dir="$2"; shift 2 ;;
    --io-mon) [ $# -ge 2 ] || usage; io_mon_dir="$2"; shift 2 ;;
    --consumers-file) [ $# -ge 2 ] || usage; table="$2"; shift 2 ;;
    *) usage ;;
  esac
done

for tool in git nix; do
  command -v "$tool" >/dev/null || die "'$tool' is not on PATH"
done

# --- the consumer's row -------------------------------------------------------
[ -f "$table" ] || die "no consumer table at $table"
row=""
while read -r name repository ref input leg with extra; do
  case "$name" in ''|'#'*) continue ;; esac
  [ "$name" = "$consumer" ] || continue
  [ -n "${with:-}" ] && [ -z "${extra:-}" ] || die "malformed row for '$consumer' in $table (want 6 fields)"
  row="$repository $ref $input $leg $with"
done <"$table"
[ -n "$row" ] || die "'$consumer' is not a consumer declared in $table"
read -r repository ref input leg with <<<"$row"
case "$leg" in /*) ;; *) leg="$LANE_ROOT/$leg" ;; esac
[ -f "$leg" ] || die "the leg for '$consumer' ($leg) does not exist"

# --- the checkouts ------------------------------------------------------------
[ -f "$io_mon_dir/io_mon.nimble" ] || die "$io_mon_dir is not an io-mon checkout (no io_mon.nimble)"
io_mon_dir="$(cd "$io_mon_dir" && pwd)"
[ -n "$consumer_dir" ] || consumer_dir="$io_mon_dir/../$consumer"
if ! git -C "$consumer_dir" rev-parse --show-toplevel >/dev/null 2>&1; then
  die "no $consumer checkout at $consumer_dir. Clone it first:
  git clone --branch $ref https://github.com/$repository.git $consumer_dir"
fi
consumer_dir="$(cd "$consumer_dir" && pwd)"

tracked_changes() { git -C "$1" status --porcelain --untracked-files=no; }
if [ -n "$(tracked_changes "$io_mon_dir")" ]; then
  tracked_changes "$io_mon_dir" >&2
  die "the io-mon checkout $io_mon_dir has uncommitted changes. The lane tests a committed revision; commit them first."
fi
if [ -n "$(tracked_changes "$consumer_dir")" ]; then
  tracked_changes "$consumer_dir" >&2
  die "the $consumer checkout $consumer_dir has uncommitted changes. The lane tests the consumer at a committed revision."
fi
[ -f "$consumer_dir/flake.lock" ] || die "$consumer_dir has no flake.lock, so it does not pin io-mon through a flake input"

rev="$(git -C "$io_mon_dir" rev-parse HEAD)"
consumer_rev="$(git -C "$consumer_dir" rev-parse HEAD)"
echo "downstream-lane: io-mon $rev ($io_mon_dir)"
echo "downstream-lane: $consumer $repository@$consumer_rev (tested ref: $ref; flake input: $input)"

work="$(mktemp -d "${TMPDIR:-/tmp}/io-mon-downstream.XXXXXX")"
results="$work/results"
: >"$results"
log_dir="${IO_MON_DOWNSTREAM_LOG_DIR:-$io_mon_dir/build/downstream/$consumer}"
mkdir -p "$log_dir"
cp "$consumer_dir/flake.lock" "$work/flake.lock.orig"

# Restore the consumer's lock and print the counts on every exit path.
finish() {
  local status=$?
  cp "$work/flake.lock.orig" "$consumer_dir/flake.lock"
  local passed failed
  passed="$(grep -c '^pass ' "$results" || true)"
  failed="$(grep -c '^fail ' "$results" || true)"
  if [ "$status" -ne 0 ] && [ "$failed" -eq 0 ]; then
    failed=1
    echo "fail the lane stopped with status $status before recording a failed check" >>"$results"
  fi
  echo "downstream-lane: checks for $consumer against io-mon $rev:"
  sed 's/^/  /' "$results"
  echo "TEST-COUNTS: executed=$((passed + failed)) passed=$passed failed=$failed skipped=0"
  rm -rf "$work"
  if [ "$failed" -gt 0 ]; then exit 1; fi
  exit "$status"
}
trap finish EXIT

# --- relock and verify --------------------------------------------------------
# io-mon's own pins, from its COMMITTED flake.lock (the revision under test).
git -C "$io_mon_dir" show HEAD:flake.lock >"$work/io-mon.flake.lock" \
  || die "io-mon $rev has no committed flake.lock to read its dependency pins from"
# Prints "<flake ref> <rev>" for io-mon's root input $1, or fails naming it.
io_mon_pin() {
  nix eval --impure --raw --expr "
    let
      lock = builtins.fromJSON (builtins.readFile \"$work/io-mon.flake.lock\");
      ref = lock.nodes.\${lock.root}.inputs.\"$1\" or null;
      l = if builtins.isString ref then lock.nodes.\${ref}.locked else null;
    in
      if l == null then throw \"io-mon's flake.lock has no root input '$1'\"
      else if l.type == \"github\" then \"github:\${l.owner}/\${l.repo}/\${l.rev} \${l.rev}\"
      else if l.type == \"git\" then \"git+\${l.url}?rev=\${l.rev} \${l.rev}\"
      else throw \"io-mon's input '$1' is locked as type \${l.type}, which the lane cannot re-point\"
  "
}
# A shallow io-mon checkout -- what actions/checkout makes by default
# (fetch-depth 1) -- is refused by nix's git fetcher unless the flake ref says
# `shallow=1` ("is a shallow Git repository, but shallow repositories are only
# allowed when `shallow = true;` is specified"). The source tree and the locked
# rev are the same either way; only the history nix may read differs.
io_mon_ref="git+file://$io_mon_dir?rev=$rev"
if [ "$(git -C "$io_mon_dir" rev-parse --is-shallow-repository)" = true ]; then
  io_mon_ref="$io_mon_ref&shallow=1"
fi
overrides=(--override-input "$input" "$io_mon_ref")
expect=("$input=$rev")
if [ "$with" != "-" ]; then
  IFS=',' read -r -a pairs <<<"$with"
  for pair in "${pairs[@]}"; do
    from="${pair%%=*}"
    to="${pair#*=}"
    [ -n "$from" ] && [ -n "$to" ] && [ "$from" != "$pair" ] \
      || die "malformed dependency mapping '$pair' for '$consumer' (want <io-mon input>=<consumer input>)"
    if ! pin="$(io_mon_pin "$from" 2>"$work/eval.log")"; then
      cat "$work/eval.log" >&2
      echo "fail io-mon's dependency input '$from' cannot be read from its flake.lock" >>"$results"
      exit 1
    fi
    overrides+=(--override-input "$to" "${pin% *}")
    expect+=("$to=${pin##* }")
    echo "downstream-lane: $consumer's '$to' follows io-mon's '$from' at ${pin% *}"
  done
fi
if ! (cd "$consumer_dir" && nix flake lock "${overrides[@]}") >"$work/lock.log" 2>&1; then
  cat "$work/lock.log" >&2
  echo "fail nix flake lock ${overrides[*]}" >>"$results"
  exit 1
fi
for e in "${expect[@]}"; do
  name="${e%%=*}"
  want="${e#*=}"
  locked="$(nix eval --impure --raw --expr "
    let
      lock = builtins.fromJSON (builtins.readFile \"$consumer_dir/flake.lock\");
      ref = lock.nodes.\${lock.root}.inputs.\"$name\" or null;
    in
      if builtins.isString ref then (lock.nodes.\${ref}.locked.rev or \"<no rev>\")
      else \"<no input named $name>\"
  " 2>"$work/eval.log")" || locked="<unreadable lock: $(cat "$work/eval.log")>"
  if [ "$locked" != "$want" ]; then
    cat "$work/lock.log" >&2
    echo "fail the consumer's flake input '$name' locks $locked after the relock, not $want" >>"$results"
    exit 1
  fi
  echo "pass $consumer's flake input '$name' locks $want" >>"$results"
done

# --- the leg ------------------------------------------------------------------
leg_status=0
(
  cd "$consumer_dir"
  export IO_MON_DOWNSTREAM_DIR="$io_mon_dir"
  export IO_MON_DOWNSTREAM_REV="$rev"
  export IO_MON_DOWNSTREAM_RESULTS="$results"
  export IO_MON_DOWNSTREAM_LOG_DIR="$log_dir"
  bash "$leg"
) || leg_status=$?
if [ "$leg_status" -ne 0 ]; then
  echo "fail the $consumer leg exited $leg_status" >>"$results"
elif ! grep -qv "^pass $consumer's flake input '" "$results"; then
  echo "fail the $consumer leg recorded no check" >>"$results"
fi
