#!/usr/bin/env bash
# The reprobuild leg of io-mon's downstream lane (scripts/downstream_lane.sh,
# which runs this inside the reprobuild checkout after relocking reprobuild's
# `io-mon-src` flake input to the io-mon revision under test).
#
# reprobuild's dev shell exports IO_MON_SRC from `io-mon-src`, and both its
# config.nims and its repro.nim recipe prefer IO_MON_SRC over a `../io-mon`
# sibling, so inside that shell every compile below reads the io-mon under
# test and nothing else. The leg uses only reprobuild's own entry points:
#
#   1. `scripts/build_apps.sh`, the body of reprobuild's `just bootstrap`,
#      builds the engine (`build/bin/repro`, `reprobuild`, `reprobuild-helper`).
#      The engine imports io-mon (monitor driver, depfile reader, in-process
#      host), so this is the compile of io-mon's largest consumer. It is called
#      directly rather than through `just bootstrap` because bootstrap's guard
#      skips when build/bin/repro is newer than REPROBUILD's sources: it cannot
#      know io-mon changed, and would reuse an engine built against another
#      io-mon.
#   2. That engine builds and runs, in one `repro build`, the `.#test#<name>`
#      target of every test in reprobuild's `repro_tests.nim` whose source
#      imports io-mon. The set is read from the consumer tree on every run, so
#      a test reprobuild adds or drops changes the lane with no edit here.
#   3. The build report must show each selected test executed exactly once,
#      launched, succeeded, exit code 0.
#
# What it does not run: the rest of reprobuild's suite (hours of tests that do
# not import io-mon), and its macOS/Windows legs. A test that imports io-mon
# only to exercise another platform reports that on Linux itself.
set -euo pipefail

: "${IO_MON_DOWNSTREAM_RESULTS:?run me through scripts/downstream_lane.sh}"
: "${IO_MON_DOWNSTREAM_LOG_DIR:?run me through scripts/downstream_lane.sh}"
: "${IO_MON_DOWNSTREAM_REV:?run me through scripts/downstream_lane.sh}"
record() { echo "$1 $2" >>"$IO_MON_DOWNSTREAM_RESULTS"; echo "$1 $2"; }

[ -f repro_tests.nim ] || { record fail "reprobuild has no repro_tests.nim; the test table moved"; exit 1; }

# --- the tests that import io-mon ---------------------------------------------
# A test imports io-mon when a non-comment line of its source is an import
# statement naming an `io_mon` module, or a continuation line of a bracketed or
# comma-continued import list that names one (`  io_mon/depfile,`).
imports_io_mon() {
  awk '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*(import|from|include|export)[[:space:]]/ { inimp = 1 }
    inimp && /(^|[^A-Za-z0-9_])io_mon($|[^A-Za-z0-9_])/ { found = 1; exit }
    inimp && !/[,\[][[:space:]]*$/ && !/^[[:space:]]*(import|from|include|export)[[:space:]]*$/ { inimp = 0 }
    END { exit found ? 0 : 1 }
  ' "$1"
}
selected=()
while IFS= read -r source; do
  [ -f "$source" ] || { record fail "repro_tests.nim names $source, which does not exist"; exit 1; }
  if imports_io_mon "$source"; then
    stem="$(basename "$source" .nim)"
    selected+=("$stem")
  fi
done < <(sed -n 's/^[[:space:]]*source: "\([^"]*\.nim\)",.*/\1/p' repro_tests.nim | sort -u)
if [ "${#selected[@]}" -eq 0 ]; then
  record fail "no test in reprobuild's repro_tests.nim imports io_mon; the selection is broken"
  exit 1
fi
printf '%s\n' "${selected[@]}" >"$IO_MON_DOWNSTREAM_LOG_DIR/selected-tests.txt"
record pass "selected ${#selected[@]} reprobuild tests that import io-mon"

# --- inside reprobuild's dev shell --------------------------------------------
report="$IO_MON_DOWNSTREAM_LOG_DIR/test-report.json"
rm -f "$report"
targets=()
for stem in "${selected[@]}"; do targets+=(".#test#$stem"); done

in_shell() { nix develop "$PWD" --command "$@"; }

# shellcheck disable=SC2016 # expanded inside the dev shell, on purpose
if ! in_shell bash -c 'case "$IO_MON_SRC" in "$(nix eval --raw --impure --expr "(builtins.getFlake \"git+file://$PWD\").inputs.io-mon-src.outPath")"*) ;; *) exit 1 ;; esac' \
    >"$IO_MON_DOWNSTREAM_LOG_DIR/io-mon-src.log" 2>&1; then
  record fail "reprobuild's dev shell does not export IO_MON_SRC from the relocked io-mon-src (see io-mon-src.log)"
  exit 1
fi
record pass "reprobuild's dev shell exports IO_MON_SRC from io-mon $IO_MON_DOWNSTREAM_REV"

if in_shell bash ./scripts/build_apps.sh >"$IO_MON_DOWNSTREAM_LOG_DIR/build-apps.log" 2>&1; then
  record pass "reprobuild's engine builds against io-mon $IO_MON_DOWNSTREAM_REV"
else
  tail -60 "$IO_MON_DOWNSTREAM_LOG_DIR/build-apps.log" >&2
  first="$(grep -m1 -E 'Error: |rmdir: |error: ' "$IO_MON_DOWNSTREAM_LOG_DIR/build-apps.log" || true)"
  record fail "reprobuild's engine does not build against io-mon $IO_MON_DOWNSTREAM_REV: ${first:-no error line} (see build-apps.log)"
  exit 1
fi

build_status=0
in_shell ./build/bin/repro build --tool-provisioning=path --daemon=off --no-runquota \
  --write-report="$report" "${targets[@]}" \
  >"$IO_MON_DOWNSTREAM_LOG_DIR/test-build.log" 2>&1 || build_status=$?
[ "$build_status" -eq 0 ] || tail -80 "$IO_MON_DOWNSTREAM_LOG_DIR/test-build.log" >&2
[ -f "$report" ] || { record fail "repro build wrote no report (exit $build_status; see test-build.log)"; exit 1; }

# One verdict per selected test, read from the report. jq comes from nixpkgs so
# the leg needs nothing the runner does not have besides nix.
# shellcheck disable=SC2016 # a jq program, not shell
verdicts="$(nix shell nixpkgs#jq --command jq -r --args '
  ($ARGS.positional) as $want
  | [.actions[] | select(.id | startswith("reprobuild.test_execute."))] as $runs
  | $want[] as $stem
  | ([$runs[] | select(.id == ("reprobuild.test_execute." + $stem))]) as $mine
  | if ($mine | length) != 1 then "fail \($stem): executed \($mine | length) times, expected once"
    elif ($mine[0].launched and $mine[0].status == "asSucceeded" and $mine[0].exitCode == 0)
    then "pass \($stem)"
    else "fail \($stem): launched=\($mine[0].launched) status=\($mine[0].status) exitCode=\($mine[0].exitCode)"
    end
' "$report" "${selected[@]}")" || { record fail "the build report $report could not be read"; exit 1; }
while IFS= read -r line; do
  record "${line%% *}" "reprobuild test ${line#* }"
done <<<"$verdicts"
if [ "$build_status" -ne 0 ]; then
  record fail "repro build of the selected tests exited $build_status (see test-build.log)"
  exit 1
fi
