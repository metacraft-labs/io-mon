#!/usr/bin/env bash
# Give a Linux CI leg a btrfs the test user can write, and name it to the
# later steps as IO_MON_TEST_BTRFS_DIR (through $GITHUB_ENV).
#
# WHY. The suite "a listed image on a shared-device file system (btrfs)" in
# tests/linux/test_io_mon_image_exemption_by_identity.nim checks how a listed
# image is matched where /proc/self/maps cannot tell two files apart: every
# btrfs subvolume shows the file system's one device there and numbers its
# inodes on its own. It needs a btrfs this user can write, and creates its
# subvolumes there without privilege. btrfs cannot be mounted without
# privilege, not even in a user namespace, so the leg provides one before the
# tests run, and the workflow sets IO_MON_REQUIRE_BTRFS=1 so the suite fails
# instead of skipping when it is missing.
#
# WHERE IT COMES FROM, first match wins:
#   1. IO_MON_TEST_BTRFS_DIR, when the runner's environment already sets it;
#   2. a btrfs mount this user can write (a self-hosted image may carry one);
#   3. a fresh file system on a loop device, mounted with sudo. GitHub-hosted
#      runners allow passwordless sudo. It is mounted with
#      `user_subvol_rm_allowed`, so the suite can remove the subvolumes it
#      made, and owned by this user.
# With none of them the script fails and says what the runner lacks: a
# self-hosted Linux image must provide a writable btrfs, or passwordless sudo
# and loop devices, as it must allow unprivileged user namespaces.
#
# mkfs.btrfs comes from io-mon's dev shell (flake.nix), so run this through
# it (`dev-exec bash scripts/ci_provide_btrfs.sh`). Mount options are
# documented in btrfs(5):
# https://btrfs.readthedocs.io/en/latest/ch-mount-options.html
set -euo pipefail

env_file="${GITHUB_ENV:?GITHUB_ENV is unset: this script only runs as a GitHub Actions step}"
work="${RUNNER_TEMP:?RUNNER_TEMP is unset: this script only runs as a GitHub Actions step}"

is_writable_btrfs() {
  [ -d "$1" ] && [ -w "$1" ] && [ "$(stat -f -c %T "$1")" = btrfs ]
}

provide() {
  echo "IO_MON_TEST_BTRFS_DIR=$1" >>"$env_file"
  echo "btrfs for the tests: $1 ($2)"
}

if [ -n "${IO_MON_TEST_BTRFS_DIR:-}" ]; then
  if is_writable_btrfs "$IO_MON_TEST_BTRFS_DIR"; then
    provide "$IO_MON_TEST_BTRFS_DIR" "given by the runner"
    exit 0
  fi
  echo "error: IO_MON_TEST_BTRFS_DIR=$IO_MON_TEST_BTRFS_DIR is not a btrfs directory this user can write" >&2
  exit 1
fi

# /proc/self/mounts escapes a space in a mount point as \040; such a mount is
# passed over rather than unescaped.
while read -r _ mount_point fs_type _; do
  if [ "$fs_type" = btrfs ] && [[ "$mount_point" != *\\* ]] &&
    is_writable_btrfs "$mount_point"; then
    provide "$mount_point" "a writable btrfs mount of the runner"
    exit 0
  fi
done </proc/self/mounts

if ! sudo -n true 2>/dev/null; then
  echo "error: this runner has no btrfs this user can write and no passwordless sudo to mount one." >&2
  echo "       A Linux CI runner must provide one of them: the btrfs suite of" >&2
  echo "       tests/linux/test_io_mon_image_exemption_by_identity.nim is required there." >&2
  exit 1
fi
mkfs="$(command -v mkfs.btrfs)" || {
  echo "error: mkfs.btrfs is not on PATH; run this script in io-mon's dev shell" >&2
  exit 1
}

image="$work/io-mon-btrfs.img"
mount_point="$work/io-mon-btrfs"
# Sparse: the suite writes a few small libraries. 512 MiB is above the
# smallest file system mkfs.btrfs makes with its default profiles.
truncate -s 512M "$image"
"$mkfs" -q -f "$image"
mkdir -p "$mount_point"
sudo mount -o loop,user_subvol_rm_allowed "$image" "$mount_point"
sudo chown "$(id -u):$(id -g)" "$mount_point"
if ! is_writable_btrfs "$mount_point"; then
  echo "error: $mount_point was mounted but is not a btrfs this user can write" >&2
  findmnt "$mount_point" >&2 || true
  exit 1
fi
provide "$mount_point" "a loop device mounted with sudo"
