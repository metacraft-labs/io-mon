# Release targets fall back to hosted runners under a version-scoped exception

|             |                                                                                                                                                 |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Status      | in-progress (a Linux CI host:fix-release-targets-fall-back-to-hosted-runn) — follow-up owned by the maintainer, due before a release past 0.1.1 |
| Observed in | io-mon `e99cb8f`, `.github/release.json`                                                                                                        |
| Recorded    | 2026-12-04                                                                                                                                      |
| Area        | release workflow, runner selection                                                                                                              |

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
