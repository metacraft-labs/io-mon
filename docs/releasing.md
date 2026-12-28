# Releasing io-mon

The release scope (which targets ship, which are deferred, and what each
payload must prove) is set out in the sections below. `.github/release.json`
defines the exact asset matrix; `.github/workflows/release.yml` calls an
immutable shared workflow revision. Update both `uses` and `tooling-ref`
together when changing shared tooling.

## Targets and checks

Linux x86_64, macOS ARM64, and Windows x86_64 are built and
executed on matching runners. Linux archives and deb/rpm packages are exercised
in Debian 11, Ubuntu 24.04 and AlmaLinux 9 containers without the Nix store.
Every archive is extracted away from the source tree and checked for native
architecture, runtime dependencies and functional behavior.

Windows ARM64 is deferred by the 2026-09-28 release decision: its inline hook
backend will be developed separately on Windows.

The archive includes the CLI and matching monitor shim. The smoke check runs a native child, requires complete capture with zero event loss, verifies real input/output file events, and preserves the child exit code. Intel macOS needs a separate monitor port; see `issues/2026-09-28-intel-macos-shim-refuses-mmap.md`.

Each target emits JSON evidence naming the source commit, pinned dependency
revisions, smoke result, signing state and artifact hashes. The assembly step
checks the exact asset set and hashes after upload and generates `SHA256SUMS`.
Version 0.1.1 ships under the user-approved unsigned payload scope:
`unsignedReleaseVersion` names 0.1.1, and its signing evidence is false. Later
versions must update the policy explicitly or use OS
signatures and a verified Sigstore checksum-manifest signature. The shared Linux
package publisher retains its existing package and repository signatures.

Linux ARM64 was deferred by the 2026-09-29 release decision and remains
deferred for 0.1.1 under the approved patch-release scope.
Its syscall backend remains tracked in
[`issues/2026-09-29-linux-arm64-syscall-backend-is-incomplete.md`](../issues/2026-09-29-linux-arm64-syscall-backend-is-incomplete.md).
The manual **CI (reprobuild)** dispatch can include the full ARM64 port diagnostic.
Adding that release target requires complete native capture with zero event loss
and a passing full native suite.

## Release sequence

1. Agree the version, update its declared source(s), and land the reviewed
   implementation through `agents` into `dev`. Keep tags and published bytes
   immutable.
2. Run the **Release** workflow with `workflow_dispatch` at the exact candidate
   commit. Wait for the complete matrix, packaging checks and checksum manifest.
   Download the `verified-release` workflow artifact for review. A dispatch
   never publishes, including one dispatched at an existing tag.
3. Check the signing scope. Version 0.1.1 has an explicit unsigned-release
   exception. A version change rejects that exception until the policy is
   updated; it cannot silently waive signing for future releases. Required
   ad-hoc Mach-O execution signatures do not imply Developer ID signing.
4. Create the matching `v<version>` tag at that tested commit, reachable from
   `dev` and descended from the current `stable`
   (`git merge-base --is-ancestor origin/stable <commit>`), so that step 6 can
   fast-forward `stable` to it.
   A tag push runs `release.yml` as it is in the tagged commit, not as it is on
   `dev`. So before tagging, check that the commit carries the current one:
   `git diff --exit-code origin/dev <commit> -- .github/workflows/release.yml`
   prints nothing. Being on `dev` is not enough, since old commits are on it
   too. Never push an existing tag again, delete and recreate one, or tag an
   old commit; `v0.2.0` in particular is an early tag from before this release
   process, and stays as it is.
   The tag workflow checks the successful dispatch at the same SHA,
   repeats the builds and tests, and verifies every draft asset's uploaded bytes
   before publication. For a signed release it first verifies the Sigstore
   bundle of `SHA256SUMS` against the release workflow's exact identity, OIDC
   issuer, repository, ref and commit; a bundle that does not verify keeps the
   release a draft. A retry of a release that is still a draft replaces the
   draft's assets with its own, which pass the same checks; a retry of a
   published release refuses any differing asset.
5. Track the dispatched `publish-release` run in
   [metacraft-desktop-packages](https://github.com/metacraft-labs/metacraft-desktop-packages/actions/workflows/publish-release.yaml).
   Verify x86_64 in the live apt and RPM indices and install from
   those repositories in clean environments. Also verify publication to the
   Homebrew tap and Scoop bucket, then run the publisher's live Homebrew and
   Scoop installation workflows. On each maintained Nix channel, install the
   package with `nix profile install` from the published branch on Linux
   x86_64 and macOS ARM64, the systems the Nix package covers; Windows x86_64
   is checked through Scoop. Every installation check, on every channel, runs
   the capture smoke check through the installed `io-mon` command, which must
   find its installed shim: a real child reads and writes files, the capture
   is complete with zero event loss and records those files, and the child's
   exit status is preserved. It passes only when the installed package is the version
   being released and its installed files equal the released archive's bytes;
   an older version served by a stale index or cache fails it. The producer
   carries no package repository keys or bucket credentials.
6. Download the published archives and verify them against `SHA256SUMS`. For a
   signed release, first verify the Sigstore bundle of `SHA256SUMS` against the
   certificate identity, OIDC issuer and workflow repository that the
   installation page's GitHub Releases section names; a bundle that does not
   verify, or cannot be checked, fails the step, and so does a published asset,
   other than `SHA256SUMS` and its bundle, that `SHA256SUMS` does not list.
   Then record the tag SHA, dry-run/tag/publisher URLs and installation
   evidence.
   Only then fast-forward `stable` to the published tag.

Do not reuse a published version to repair an artifact. Do not treat a queued
ARM runner as an outage; consult the fleet runbook before diagnosis.

Homebrew, Scoop and the maintained Nix channels are published by the shared
package publisher. The proposed shared installer service still requires review;
this workflow does not deploy it. Additional package formats remain governed by
the organization's distribution requirements.
