#!/usr/bin/env bash
# Check that a Linux CI leg gives the test user subordinate user and group ids
# that an unprivileged user namespace can map; on a GitHub-hosted runner, and
# only there, add what is missing first.
#
# WHY. The secure-execution cases of
# tests/linux/test_io_mon_uninjectable_image_entry.nim build a user namespace
# that maps this user and two of its subordinate ids, with newuidmap and
# newgidmap, as their fixture. Where there are none they skip, which is right
# on a developer's host and wrong in CI. The workflow runs this script before
# the tests and then sets IO_MON_TEST_REQUIRE_SUBORDINATE_UIDS=1, so a missing
# fixture fails those cases instead of skipping them.
#
# USAGE.
#   ci_provide_subordinate_ids.sh --provide
#       Only on a GitHub-hosted runner, which is ephemeral: when /etc/subuid or
#       /etc/subgid has no range of at least 2 ids for this user, or newuidmap
#       or newgidmap is missing, add them with passwordless sudo (a range of
#       65536 ids above every range already listed, and the `uidmap` package).
#       Anywhere else (RUNNER_ENVIRONMENT is not `github-hosted`) it changes
#       nothing and fails at once.
#   ci_provide_subordinate_ids.sh
#       Check only, on any runner; never changes anything. Map a fresh user
#       namespace exactly as the tests do (newuidmap and newgidmap, the first
#       on PATH, map 0 to this user and 1-2 to the first subordinate range),
#       and fail, naming what is missing, if that is refused.
# A self-hosted Linux image must itself give the runner user subordinate
# ranges and set-uid newuidmap and newgidmap; this script never touches
# /etc/subuid, /etc/subgid or packages there.
#
# Run it in io-mon's dev shell (`dev-exec bash
# scripts/ci_provide_subordinate_ids.sh`), so it finds the same newuidmap the
# tests find. Formats: subuid(5), subgid(5), newuidmap(1).
set -euo pipefail

: "${GITHUB_ENV:?GITHUB_ENV is unset: this script only runs as a GitHub Actions step}"

provide=0
case "${1:-}" in
  --provide) provide=1 ;;
  "") ;;
  *) echo "usage: $0 [--provide]" >&2; exit 2 ;;
esac
if [ "$provide" = 1 ] && [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "error: --provide changes the runner, so it runs only on a GitHub-hosted runner;" >&2
  echo "       RUNNER_ENVIRONMENT is '${RUNNER_ENVIRONMENT:-}'. Nothing was changed." >&2
  exit 2
fi

user="$(id -un)"
uid="$(id -u)"
gid="$(id -g)"

# The start of the first range of at least 2 ids FILE lists for this user,
# by name or number, as the tests read it; nothing when there is none.
first_range() {
  [ -r "$1" ] || return 0
  awk -F: -v name="$user" -v id="$2" \
    '($1 == name || $1 == id) && $3 >= 2 { print $2; exit }' "$1"
}

# The first id above every range in /etc/subuid and /etc/subgid, and at
# least 100000, the start useradd(8) gives the first user.
free_start() {
  cat /etc/subuid /etc/subgid 2>/dev/null |
    awk -F: 'BEGIN { top = 100000 } NF == 3 && $2 + $3 > top { top = $2 + $3 } END { print top }'
}

have_tools() {
  command -v newuidmap >/dev/null && command -v newgidmap >/dev/null
}

subu="$(first_range /etc/subuid "$uid")"
subg="$(first_range /etc/subgid "$gid")"
if [ "$provide" = 1 ]; then
  if [ -n "$subu" ] && [ -n "$subg" ] && have_tools; then
    echo "subordinate ids and newuidmap/newgidmap are present; nothing to add"
    exit 0
  fi
  if ! sudo -n true 2>/dev/null; then
    echo "error: this GitHub-hosted runner has no passwordless sudo to add subordinate ids" >&2
    exit 1
  fi
  if ! have_tools; then
    sudo -n apt-get install -y --no-install-recommends uidmap
  fi
  start="$(free_start)"
  range="$start-$((start + 65535))"
  if [ -z "$subu" ]; then
    sudo -n usermod --add-subuids "$range" "$user"
    echo "added subordinate uids $range for $user"
  fi
  if [ -z "$subg" ]; then
    sudo -n usermod --add-subgids "$range" "$user"
    echo "added subordinate gids $range for $user"
  fi
  exit 0
fi

if [ -z "$subu" ] || [ -z "$subg" ] || ! have_tools; then
  echo "error: this runner gives $user no subordinate uid and gid range of at least 2 ids" >&2
  echo "       (/etc/subuid, /etc/subgid), or has no newuidmap and newgidmap. The" >&2
  echo "       secure-execution cases of tests/linux/test_io_mon_uninjectable_image_entry.nim" >&2
  echo "       are required on a Linux CI runner; a self-hosted image must provide them." >&2
  exit 1
fi

# Map a namespace the way the tests' secure-ns does. The child waits in its
# new user namespace until it is mapped, then checks the mapping it got.
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkfifo "$work/go"
# Held open for reading and writing, so neither side blocks on the open and
# the final write cannot hang when the child has already exited.
exec 3<>"$work/go"
# The child shell expands its own script, so it is single-quoted on purpose.
# shellcheck disable=SC2016
unshare --user -- sh -c \
  'read -r _ < "$1" && test "$(wc -l < /proc/self/uid_map)" = 2 && test "$(wc -l < /proc/self/gid_map)" = 2' \
  sh "$work/go" &
child=$!
self_ns="$(readlink /proc/self/ns/user)"
for _ in $(seq 100); do
  child_ns="$(readlink "/proc/$child/ns/user" 2>/dev/null || true)"
  [ -n "$child_ns" ] && [ "$child_ns" != "$self_ns" ] && break
  sleep 0.05
done
mapped=0
if [ "${child_ns:-}" != "$self_ns" ] &&
  newuidmap "$child" 0 "$uid" 1 1 "$subu" 2 &&
  newgidmap "$child" 0 "$gid" 1 1 "$subg" 2; then
  mapped=1
fi
echo go >&3
status=0
wait "$child" || status=$?
if [ "$mapped" != 1 ] || [ "$status" != 0 ]; then
  echo "error: newuidmap ($(command -v newuidmap)) or newgidmap could not map subordinate ids" >&2
  echo "       $subu (uid) and $subg (gid) into a user namespace of $user (child status $status)" >&2
  exit 1
fi
echo "subordinate ids for the tests: uids from $subu, gids from $subg ($(command -v newuidmap))"
