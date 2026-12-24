# Release targets fall back to hosted runners under a version-scoped exception

|             |                                                                                                                                                                                                       |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | blocked: the change is ready, but its release build cannot run while the Release workflow is disabled (see "Blocked, 2026-12-24"); follow-up owned by the maintainer, due before a release past 0.1.1 |
| Observed in | io-mon `e99cb8f`, `.github/release.json`                                                                                                                                                              |
| Recorded    | 2026-12-04                                                                                                                                                                                            |
| Area        | release workflow, runner selection                                                                                                                                                                    |

## Observed

All three release targets in `.github/release.json` — `linux-x86_64`,
`darwin-aarch64` and `windows-x86_64` — declare a hosted-runner alternative
(`hostedRunner`: `ubuntu-24.04`, `macos-26` and `windows-2025`) next to their
self-hosted release runner class. The shared release tool accepts a hosted
alternative only together with a `runnerMigration` exception scoped to one
version, so each target carries one:

```json
"runnerMigration": {
  "version": "0.1.1",
  "owner": "zah",
  "followup": "2026-12-04-release-targets-fall-back-to-hosted-runners"
}
```

`followup` names this issue. The release tool requires it to be the dated
name of the issue that owns the exception (it refuses a URL), and this is that
issue.

## Why it is a defect

A release is meant to be built on the self-hosted release runner class. The
hosted alternative is a temporary fallback, accepted only for 0.1.1. The
exception expires with that version: the release tool compares
`runnerMigration.version` with `version.txt` and rejects a target whose
exception names a different version. The next version bump therefore fails
the release plan until the fallback is resolved, which is the intended
forcing function, but it should not be the first notice anyone gets.

## Follow-up

Before releasing any version past 0.1.1:

1. Move each of the three targets back to its self-hosted release runner
   class only, and confirm a release build passes on it.
2. Remove `hostedRunner` and `runnerMigration` from each target.
3. Validate the result with the pinned release tool's `plan`, for both the
   self-hosted and the hosted selection, and delete this issue in the same
   change.

Do not extend the exception by moving its `version` forward: that renews the
fallback without doing the migration.

## Blocked, 2026-12-24

The change is written and tested, but not landed. Step 1 above needs a release
build on the self-hosted classes, and none can be run at present: the Release
workflow is disabled, and the repository rules refuse to create a `release/*`
branch. Both were set deliberately by the maintainers, so they were left alone.

**The change** is commit `dc41d82` on `agents` `3e909e4`. It is local to the
Linux CI host workspace `fix-release-targets-fall-back-to-hosted-runn`, on
branch `release/verify-self-hosted-runners`:

- `.github/release.json`: `hostedRunner` and `runnerMigration` are removed from
  all three targets. `unsignedReleaseVersion` stays; it is a separate exception.
- `tests/test_release_targets_use_self_hosted_runners.py`, with the recipe
  `just test-release-runners` and a Linux step in `ci-reprobuild.yml`: runs the
  pinned release tool's `plan` for both selections, for 0.1.1 and 0.1.2, and
  requires each target to be on its own release runner class.
- `docs/releasing.md`: states the runner classes.

**Measured** at `dc41d82`: the test passes. It fails on the `release.json` of
`3e909e4`, and when a target is moved to another class, dropped, or given a
hosted alternative again. An independent review found the `release.json` change
correct and asked for a stricter test; the stricter test has not been reviewed
again. The pre-push check passes with an engine built from reprobuild `agents`
`f1c24c415`.

**To finish**, once the maintainers re-enable the Release workflow:

1. Rebase `dc41d82` onto `agents` and push it to a branch.
2. Dispatch Release on that branch (a dispatched run does not publish). Confirm
   from the runner names and labels that all three builds passed on the
   self-hosted classes.
3. Review the final diff, land it on `agents` with this file deleted, and delete
   the branch.
