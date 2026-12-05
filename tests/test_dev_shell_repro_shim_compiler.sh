#!/usr/bin/env bash
# Exercise the real recipe, Nim wrapper, compiler and monitor; no mocked tools.
# The Linux dev shell includes Clang and exports CC=clang, but every Nim
# compile in the recipe declares GCC alone: the two shim producers, the CLI
# (`default`) and each test binary (`test-builds`). Force execution so cached
# outputs cannot hide a compiler selection that contradicts the action's tool
# declaration.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -s)" in
  Linux) ;;
  *) echo 'This regression requires Linux and its GCC compile actions.' >&2; exit 1 ;;
esac

if [ "${1:-}" != --inside ]; then
  repro="$(command -v "${IO_MON_TEST_REPRO:-repro}")"
  exec nix develop "$repo" --no-write-lock-file \
    --command bash "$repo/tests/test_dev_shell_repro_shim_compiler.sh" --inside "$repro"
fi
repro="$2"
cd "$repo"
export CC=clang CXX=clang++
printf 'Testing %s with CC=%s CXX=%s; Nim: %s\n' "$repro" "$CC" "$CXX" "$(command -v nim)"
reports=build/compiler-selection-regression
mkdir -p "$reports"
failed=0
for target in shim test-monitor-runtime default test-builds; do
  "$repro" graph --tool-provisioning=nix --json ".#$target" \
    >"$reports/$target-graph.json"
  touch "$reports/$target.started"
  # Keep both reports, including a failed compile's compiler diagnostics.
  if ! "$repro" build --daemon=off --tool-provisioning=nix --force-rebuild \
    ".#$target" "--write-report=$reports/$target.json" \
    >"$reports/$target.log" 2>&1; then
    cat "$reports/$target.log" >&2
    failed=1
  fi
done
[ "$failed" -eq 0 ] || exit 1

python3 -I - "$reports" <<'PY'
import json
from pathlib import Path
import sys

reports = Path(sys.argv[1])


def check(target, action_id, output, declaration, action):
    refs = declaration["toolIdentityRefs"]
    assert "gcc" in refs and "clang" not in refs, (target, action_id, refs)
    assert action["launched"], action
    assert action["status"] == "asSucceeded" and action["exitCode"] == 0, action
    assert action["dependencyPolicyKind"] == "dgAutomaticMonitor", action
    assert action["leaseId"] > 0, action
    reads = action["evidence"]["monitorReads"]
    assert any(p.endswith("/bin/gcc") for p in reads), (target, action_id, reads)
    assert not any(p.endswith("/bin/clang") for p in reads), (target, action_id, reads)
    assert Path(output).is_file() and Path(output).stat().st_size > 0, output
    assert Path(output).stat().st_mtime_ns >= (reports / f"{target}.started").stat().st_mtime_ns, output


# (target, action-id predicate, output for an action id, minimum count)
targets = (
    ("shim", lambda i: i == "io-mon.shim.build_shim",
        lambda i: "build/lib/librepro_monitor_shim.so", 1),
    ("test-monitor-runtime", lambda i: i == "io-mon.shim.build_test_monitor_runtime",
        lambda i: "build/monitor-test-runtime/librepro_monitor_shim.so", 1),
    ("default", lambda i: i == "io-mon.cli.build_snoop",
        lambda i: "build/bin/io-mon", 1),
    # One compile per test source; the recipe derives each output from the stem.
    ("test-builds", lambda i: i.startswith("io-mon.test_build."),
        lambda i: "build/test-bin/" + i[len("io-mon.test_build."):], 100),
)
for target, selects, output_of, minimum in targets:
    report = json.loads((reports / f"{target}.json").read_text())
    graph = json.loads((reports / f"{target}-graph.json").read_text())
    assert not report["runQuota"]["bypassed"], (target, report["runQuota"])
    declarations = {a["id"]: a for a in graph["actions"] if selects(a["id"])}
    actions = {a["id"]: a for a in report["actions"] if selects(a["id"])}
    assert len(declarations) >= minimum, (target, sorted(declarations))
    assert sorted(actions) == sorted(declarations), (target, sorted(actions), sorted(declarations))
    for action_id in sorted(declarations):
        check(target, action_id, output_of(action_id), declarations[action_id], actions[action_id])
    print(f"PASS: {target}: {len(actions)} action(s) compiled under automatic "
          "monitoring and RunQuota with GCC alone despite ambient CC=clang")
PY
