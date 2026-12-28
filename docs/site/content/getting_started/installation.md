---
title: Installation
description: Install io-mon via quick bootstrap script, apt, rpm, brew, scoop, nix, pre-compiled binaries, or from source.
section: getting_started
order: 2
---

# Installation

`io-mon` is distributed through multiple package managers, official release binaries, and a platform-detecting installer script.

---

## Quick Installation Script

The fastest way to install the latest pre-compiled release of `io-mon` is with the Metacraft installer script:

### Linux & macOS

```bash
curl -fsSL https://install-package.metacraft-labs.com/io-mon/sh | sh
```

### Windows (PowerShell)

```powershell
irm https://install-package.metacraft-labs.com/io-mon/pwsh | iex
```

The script detects your operating system, distribution and architecture. It registers the Metacraft package repository, after checking the repository's signing key against the fingerprint pinned in the script, and installs `io-mon` through your system's package manager, which then delivers updates. Where no Metacraft repository serves your system, it installs the release archive instead: it first verifies the Sigstore signature of the release's `SHA256SUMS` and then the archive against that file, and it tells you that this installation does not update itself.

Piping a script into a shell trusts the server that serves it. For automated builds, and wherever that trust is not acceptable, install through a package manager below or verify a release archive yourself as described under [GitHub Releases](#github-releases).

---

## Package Managers

Official packages are maintained across major platforms.

### Debian / Ubuntu (`apt`)

Add the Metacraft APT repository and install `metacraft-io-mon`:

```bash
# Fetch the repository signing key and check its fingerprint before trusting it
curl -fsSLo metacraft-labs-archive-keyring.asc https://deb.metacraft-labs.com/keys/metacraft-labs-archive-keyring.asc
gpg --show-keys --with-fingerprint metacraft-labs-archive-keyring.asc
# It must print: 22F8 0A4A 65B0 8E36 AEA8  9F57 E127 BF3A C4CE 1719
sudo install -m 0644 metacraft-labs-archive-keyring.asc /usr/share/keyrings/

# Add the source
sudo tee /etc/apt/sources.list.d/metacraft-labs.sources <<'EOF'
Types: deb
URIs: https://deb.metacraft-labs.com
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/metacraft-labs-archive-keyring.asc
EOF

# Update and install
sudo apt-get update
sudo apt-get install metacraft-io-mon
```

### Fedora / RHEL (`rpm`)

Add the repository, with signature checks on its metadata and on every package, and install with `dnf`:

```bash
sudo tee /etc/yum.repos.d/metacraft-labs.repo <<'EOF'
[metacraft-labs]
name=Metacraft Labs
baseurl=https://rpm.metacraft-labs.com
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://rpm.metacraft-labs.com/rpmkey.pub
EOF
sudo dnf install metacraft-io-mon
```

On the first install `dnf` asks you to import the repository key. Accept it only if the fingerprint it shows is `22F8 0A4A 65B0 8E36 AEA8 9F57 E127 BF3A C4CE 1719`.

### macOS Homebrew

Install via the official Metacraft Homebrew tap:

```bash
brew tap metacraft-labs/metacraft
brew install io-mon
```

### Windows Scoop

Install using Scoop on Windows:

```powershell
scoop bucket add metacraft https://github.com/metacraft-labs/metacraft-desktop-packages
scoop install io-mon
```

### Nix

Install directly via Flakes:

```bash
nix profile install github:metacraft-labs/nixpkgs#io-mon
```

Or enter a temporary development shell:

```bash
nix shell github:metacraft-labs/nixpkgs#io-mon
```

### What the package managers verify

Each package manager checks what it downloads against an anchor of its own:

| Channel  | What is checked                                   | Trust anchor                                                                 |
| :------- | :------------------------------------------------ | :--------------------------------------------------------------------------- |
| `apt`    | Repository metadata and packages                  | The repository signing key, by the fingerprint above                         |
| `dnf`    | Repository metadata and packages                  | The repository signing key, by the fingerprint above                         |
| Homebrew | The release archive, against the SHA-256 in the formula | The tap repository, `metacraft-labs/homebrew-metacraft`                 |
| Scoop    | The release archive, against the SHA-256 in the manifest | The bucket repository, `metacraft-labs/metacraft-desktop-packages`     |
| Nix      | The release archive, against the hash in the package     | The `metacraft-labs/nixpkgs` revision you install from (your `flake.lock`) |

The Homebrew, Scoop and Nix definitions pin the hashes of the published release archives, but none of these three checks a Metacraft signature itself. To verify the publisher's artifact independently, verify the release archive as described under [GitHub Releases](#github-releases) and compare its SHA-256 with the one the formula, manifest or package names.

---

## GitHub Releases

Standalone release binaries and companion shim libraries for Linux (x86_64), macOS (Apple Silicon) and Windows (x86_64) are available directly on GitHub:

👉 [metacraft-labs/io-mon Releases](https://github.com/metacraft-labs/io-mon/releases)

Each archive contains:

- `io-mon` executable
- `librepro_monitor_shim.so` (Linux), `librepro_monitor_shim.dylib` (macOS), or `repro_monitor_shim.dll` (Windows)

Each release also carries `SHA256SUMS`, the SHA-256 of every asset, and `SHA256SUMS.sigstore.json`, a Sigstore signature of that file made by Metacraft's release workflow. Verify the signature, then the archive you downloaded; the archive is verified only when the whole command succeeds, and a script installs nothing unless it does:

```bash
ARCHIVE=io-mon-<version>-linux-x86_64.tar.gz   # the archive you downloaded
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/metacraft-labs/metacraft-github-actions/\.github/workflows/release-tools\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository metacraft-labs/io-mon \
  SHA256SUMS &&
  awk -v f="$ARCHIVE" '$2 == f' SHA256SUMS | sha256sum --check --strict -
```

---

## Building from Source

The flake's dev shell provides every build prerequisite:

```bash
git clone https://github.com/metacraft-labs/io-mon.git
cd io-mon

# Enter the dev shell, then build the CLI and default shims
nix develop
just build
```

To build without Nix, install the tools and the Nim source trees listed in [Prerequisites & Sibling Layouts](https://github.com/metacraft-labs/io-mon/blob/dev/docs/contributors/building-and-testing.md#1-prerequisites--sibling-layouts), then run `just build`.

The resulting binaries will be placed in `build/bin/io-mon` and `build/lib/`.

---

## Using the Nim Library

The packages above install the command. A Nim program that imports `io_mon` compiles against the source trees of the same release, because the library reads the files that the command writes. There is no Nimble package for it.

Take `io-mon` at the tag of the version you run, and `nim-stackable-hooks` and `nim-shm-gset` at the revisions which that tag's `flake.lock` names. The commands below use `jq`:

```bash
# The version of the io-mon that you run
VERSION=0.2.0
git clone --branch "v$VERSION" https://github.com/metacraft-labs/io-mon.git

for pair in stackable-hooks-src:nim-stackable-hooks shm-gset-src:nim-shm-gset; do
  input=${pair%%:*} repo=${pair#*:}
  rev=$(jq -r --arg i "$input" '.nodes[.nodes.root.inputs[$i] // "none"].locked.rev // empty' io-mon/flake.lock)
  # A release that does not use this library names no revision
  [ -n "$rev" ] || continue
  git clone "https://github.com/metacraft-labs/$repo.git"
  # The revision need not be on a branch
  git -C "$repo" fetch origin "$rev"
  git -C "$repo" checkout "$rev"
done
```

Then pass the three trees to the compiler:

```bash
nim c --path:io-mon/src --path:nim-stackable-hooks/src --path:nim-shm-gset/src app.nim
```

Version 0.2.0 does not use `nim-shm-gset`; a path to a missing directory does no harm. The library examples in this documentation follow the newest source, and most of them, including the quickstart's, do not compile against version 0.2.0.
