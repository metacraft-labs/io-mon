#!/usr/bin/env bash
#
# Refuse any citation of a private planning repository in this repository.
#
# WHY. io-mon is public. Some of the specifications, issue records and
# milestone plans written for it live in private repositories. A comment,
# doc, message or test header that cites one of them ("see <private repo>
# spec/Some-Spec.md § X", "issue 2026-01-01-some-defect") explains nothing to
# a public reader, who cannot open it, and the pointer itself publishes
# internal planning detail (file names, plan names, issue titles). State the
# reason in place instead: say in the comment, doc or message itself why the
# code is the way it is, in words a reader of this repository can check.
# This repository's own `issues/` and `docs/` are public and may be cited
# freely.
#
# WHAT COUNTS. Every match, in the content of every TRACKED file (binary
# files included: "it is not text" is no reason a reference may be
# published), of any of these extended regular expressions:
#
#   repository  a private planning repository by name: a name ending in
#               `-pm` or `-specs`, any case. (A singular `-spec` is a
#               public contract-specification repository and is allowed.)
#               Also the private development-policy repository and paths
#               into the private infrastructure repository.
#   document    a private specification or plan, by file or by name:
#                 * a Markdown file name of capitalised, hyphen-joined
#                   words (`Some-Spec-Name.md`). io-mon's own docs use
#                   lower-case names;
#                 * a path under `spec/` (this repository has no `spec/`);
#                 * a name with two capitalised words joined by hyphens
#                   after another word (`io-mon-Some-Spec`,
#                   `Plan-Name-Here`), which is how a spec or plan is cited
#                   without its extension. A capitalised word here starts
#                   with an upper-case letter followed by two lower-case ones,
#                   so SHOUTED-FIXTURE-MARKERS and `Just-In-Time` do not count. The SPDX
#                   licence header is the one such name that is not a
#                   private document.
#   plan        a private milestone plan (`*.milestones.org`).
#   issue       a dated issue name (`2026-01-01-word-word...`, with or
#               without a leading `issues/`) that names none of this
#               repository's own `issues/` files. Issues recorded in a
#               private repository use the same naming, so a bare name is
#               how a private issue gets cited without its repository's
#               name. A name counts as this repository's when it is a
#               prefix of a tracked `issues/` file, so a name wrapped across
#               two comment lines still resolves. An issue that has been
#               resolved and deleted here counts as dangling too: the reader
#               cannot open it at the revision they are reading.
#               ONE FIELD IS EXEMPT: `followup` in `.github/release.json`.
#               The shared release tool requires it to be the dated name of
#               the issue that owns a hosted-runner exception, and rejects a
#               URL, so that a release spec names a tracking id and not where
#               the tracker lives. Only that key in only that file is exempt;
#               any other dated name in the file still counts.
#
# NOT COUNTED HERE, on purpose: bare milestone labels (`M5`), which cannot be
# told apart from product names such as Apple's M1 without a list of the
# private plans, and host or account names in measurement notes. They are
# leaks of a different kind and are not citations of a private repository.
#
# ZERO TOLERANCE. Every such reference was rewritten when this check was
# added, so there is no baseline to ratchet: one match fails the check.
#
# ONE EXCLUSION: this script, which has to spell the patterns to search for
# them. Its negative control assembles its samples from parts at run time.
#
# ANTI-VACUITY. A scan that cannot run, or sees nothing, must not read as
# "no references":
#   * `git grep` exiting with anything but 0 (match) or 1 (no match) fails;
#   * the number of tracked files must reach TRACKED_FILE_FLOOR, and so must
#     the number of tracked `issues/` files, because a checkout without them
#     would report every citation of this repository's issues as dangling
#     and a checkout with a broken listing would report none;
#   * NEGATIVE CONTROL: before the tree is scanned, each pattern must find
#     its planted sample in a scratch directory through the same `git grep`
#     call, and must not match a planted clean sample. A pattern that cannot
#     match, or that matches everything, fails the check.
#
# Run it with:  bash scripts/check_private_references.sh   (`just lint` does)
# Exit 0: none. Exit 1: at least one (each printed as path:line:text), or the
# scan or its negative control failed.
set -euo pipefail

cd "$(dirname "$0")/.."

# 974 tracked files and 36 tracked issues when this check was added. Floors,
# not pins.
TRACKED_FILE_FLOOR=600
TRACKED_ISSUE_FLOOR=10

self="scripts/check_private_references.sh"

# Word-split `flags` below must not glob.
set -f

# name|flags|pattern. Flags are extra `git grep` options, word-split; a
# `--not -e X --and` prefix drops a line that also matches X.
patterns=(
  'repository|-i|(^|[^[:alnum:]_])[[:alpha:]][[:alnum:]]*(-[[:alnum:]]+)*-(pm|specs)([^[:alnum:]_-]|$)'
  'repository|-i|metacraft-dev-guidelines|(^|[^[:alnum:]_/.-])infra/(docs|machines)/'
  'document||(^|[^[:alnum:]_-])[A-Z][[:alnum:]]*(-[A-Z0-9][[:alnum:]]*)+\.md([^[:alnum:]_]|$)'
  'document||(^|[^[:alnum:]_/.-])spec/[[:alnum:]]'
  'document|--not -e SPDX-License-Identifier --and|[[:alnum:]]-[A-Z][a-z]{2,}[[:alnum:]]*-[A-Z][a-z]'
  'plan|-i|\.milestones\.org'
)

# Files whose bytes are not prose: vector path data and fonts.
not_prose=(':(exclude,glob)**/*.svg' ':(exclude,glob)**/*.woff2')

# scan <extra git-grep options...> -- <pathspec...>: every match of every
# pattern as `path:line:text`, prefixed with the pattern's name. Exits 2 if
# a `git grep` failed outright.
scan() {
  local extra=() status entry name flags pattern
  while [[ $1 != -- ]]; do
    extra+=("$1")
    shift
  done
  shift
  for entry in "${patterns[@]}"; do
    name=${entry%%|*}
    entry=${entry#*|}
    flags=${entry%%|*}
    pattern=${entry#*|}
    status=0
    # shellcheck disable=SC2086  # flags is empty or a fixed option list
    git grep "${extra[@]}" --no-color -a -n -E $flags -e "$pattern" -- "$@" |
      while IFS= read -r line; do printf '%s\t%s\n' "$name" "$line"; done ||
      status=${PIPESTATUS[0]}
    if ((status > 1)); then
      echo "check_private_references: git grep failed (exit $status) for the $name pattern" >&2
      return 2
    fi
  done
}

# A dated issue name: a date and at least two words. One word is too little
# to be an issue title and matches dated tool names in store paths.
issue_pattern='20[0-9]{2}-[0-9]{2}-[0-9]{2}-[a-z0-9]+-[a-z0-9][a-z0-9-]*'

# The release spec, whose `followup` key the shared release tool requires to
# be a dated issue name (see WHAT COUNTS above).
release_spec=".github/release.json"
followup_key='"followup"[[:space:]]*:'

# release_spec_issue_refs [git-grep options...]: the dated names in the
# release spec, on lines that are not its `followup` key. Exits 1 when there
# are none, as `git grep` does.
release_spec_issue_refs() {
  git grep "$@" --no-color -a -n -o -E -e "$issue_pattern" \
    --and --not -e "$followup_key" -- "$release_spec"
}

# dangling_issue_refs <tracked issue files> <matches>: the matches (lines of
# `path:line:<issue name>`) whose name, with any `issues/` dropped, is a
# prefix of no tracked issue file name.
dangling_issue_refs() {
  local issues=$1 match ref stem file known
  while IFS= read -r match; do
    [[ -n $match ]] || continue
    ref=${match##*:}
    stem=${ref%.md}
    stem=${stem#issues/}
    known=0
    while IFS= read -r file; do
      if [[ -n $file && ${file#issues/} == "$stem"* ]]; then
        known=1
        break
      fi
    done <<<"$issues"
    ((known)) || printf 'issue\t%s\n' "$match"
  done <<<"$2"
}

# --- Negative control ------------------------------------------------------
# One planted sample per pattern, spelled from parts so that this file does
# not match itself, and one clean sample that mentions only public things.
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
p=pm
s=specs
dash=-
printf 'see reprobuild%s%s/issues for it\n' "$dash" "$p" >"$scratch/repository-1.txt"
printf 'see (Reprobuild%s%s issue 7)\n' "$dash" "PM" >"$scratch/repository-2.txt"
printf 'see Other%s%s.\n' "$dash" "$s" >"$scratch/repository-3.txt"
printf 'see metacraft-dev%sguidelines/policies\n' "$dash" >"$scratch/repository-4.txt"
printf 'see infra/%s/runbooks\n' "docs" >"$scratch/repository-5.txt"
printf 'see (Some%sHost%sConfiguration.md)\n' "$dash" "$dash" >"$scratch/document-1.txt"
printf 'see (spec/%s) for it\n' "io-mon-x.md" >"$scratch/document-2.txt"
printf '# io-mon%sLossless%sEvent-Capture M3 (part 1)\n' "$dash" "$dash" >"$scratch/document-3.txt"
printf '## (IoMon%sDecomposed%sHost-API DH-1)\n' "$dash" "$dash" >"$scratch/document-4.txt"
printf 'per Campaign.milestones%sorg\n' "." >"$scratch/plan-1.txt"
printf '## (issue\n## 2026-11-26-some%sprivate-defect-\n' "$dash" >"$scratch/issue-1.txt"
printf '%s\n' \
  'issues/2026-01-01-public-thing.md and docs/usage.md' \
  'nim-cli-spec, the 9-pm run, README.md, building-and-testing.md' \
  'tests/portable/x and a spec dir, a respec/ path' \
  'nix/infra/docs is a path inside this repository' \
  '// SPDX-License-Identifier: MIT' \
  'HOST-FOREIGN-FREE, RAN-VIA-BIN-SH, io-mon-DEP-SHM, Just-In-Time, 64-BIT-TIME' \
  'xcbuild-0.1.1-unstable-2019-11-20-xcrun/bin' \
  'measured 2026-11-26 on a Linux CI host' >"$scratch/clean.txt"
printf '<path d="M200-520q-33,0-56.5" />\n' >"$scratch/icon.svg"

control=$(cd "$scratch" && scan --no-index -- . "${not_prose[@]}") || exit 1
for planted in repository-1 repository-2 repository-3 repository-4 repository-5 \
  document-1 document-2 document-3 document-4 plan-1; do
  want=${planted%-*}
  if ! grep -q -F "$(printf '%s\t%s.txt:' "$want" "$planted")" <<<"$control"; then
    echo "check_private_references: NEGATIVE CONTROL FAILED: the $want pattern does not find $planted.txt" >&2
    exit 1
  fi
done
if grep -q -F "$(printf '\tclean.txt:')" <<<"$control"; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: a pattern matches the clean sample:" >&2
  grep -F "$(printf '\tclean.txt:')" <<<"$control" >&2
  exit 1
fi
if grep -q -F 'icon.svg:' <<<"$control"; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: vector path data was scanned as prose" >&2
  exit 1
fi
status=0
control=$(cd "$scratch" && git grep --no-index --no-color -a -n -o -E \
  -e "$issue_pattern" -- .) || status=$?
if ((status > 1)); then
  echo "check_private_references: git grep failed (exit $status) for the issue-name control" >&2
  exit 1
fi
control=$(dangling_issue_refs 'issues/2026-01-01-public-thing.md' "$control")
if [[ $control != "$(printf 'issue\tissue-1.txt:2:2026-11-26-some-private-defect-')" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the issue-name rule reported:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi
control=$(dangling_issue_refs 'issues/2026-01-01-real-thing.md' "$(printf '%s\n' \
  'a:1:issues/2026-01-01-real-thing.md' \
  'b:2:2026-01-01-real-' \
  'c:3:issues/2026-01-02-recorded-elsewhere.md')")
if [[ $control != "$(printf 'issue\tc:3:issues/2026-01-02-recorded-elsewhere.md')" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the issue-prefix rule reported:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi

# The exemption covers the `followup` key of the release spec and nothing
# else: another key in that file, and the key in any other file, still count.
mkdir -p "$scratch/release/.github"
printf '%s\n' \
  '{ "followup": "2026-09-24-tracked-runner-migration",' \
  '  "note": "2026-09-25-private-defect-name" }' >"$scratch/release/$release_spec"
printf '"followup": "2026-09-26-elsewhere-defect-name"\n' >"$scratch/release/other.json"
status=0
control=$(cd "$scratch/release" && release_spec_issue_refs --no-index) || status=$?
if ((status > 1)) || [[ $control != "$release_spec:2:2026-09-25-private-defect-name" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the release-spec exemption reported:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi
status=0
control=$(cd "$scratch/release" && git grep --no-index --no-color -a -n -o -E \
  -e "$issue_pattern" -- . ":(exclude,literal)$release_spec") || status=$?
if ((status > 1)) || [[ $control != "other.json:1:2026-09-26-elsewhere-defect-name" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the exemption leaked past the release spec:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi

# --- The tree --------------------------------------------------------------
tracked=$(git ls-files | wc -l)
if ((tracked < TRACKED_FILE_FLOOR)); then
  echo "check_private_references: only $tracked tracked files (floor $TRACKED_FILE_FLOOR); refusing to read a scan this small as clean" >&2
  exit 1
fi
tracked_issues=$(git ls-files issues)
if (($(grep -c . <<<"$tracked_issues" || true) < TRACKED_ISSUE_FLOOR)); then
  echo "check_private_references: fewer than $TRACKED_ISSUE_FLOOR tracked issues/ files; refusing to judge issue citations" >&2
  exit 1
fi

found=$(scan -- . ":(exclude,literal)$self" "${not_prose[@]}") || exit 1
status=0
issue_refs=$(git grep --no-color -a -n -o -E -e "$issue_pattern" -- . \
  ":(exclude,literal)$self" ":(exclude,literal)$release_spec" \
  "${not_prose[@]}") || status=$?
if ((status > 1)); then
  echo "check_private_references: git grep failed (exit $status) for issue names" >&2
  exit 1
fi
status=0
release_refs=$(release_spec_issue_refs) || status=$?
if ((status > 1)); then
  echo "check_private_references: git grep failed (exit $status) for issue names in $release_spec" >&2
  exit 1
fi
issue_refs=$(printf '%s\n%s' "$issue_refs" "$release_refs")
dangling=$(dangling_issue_refs "$tracked_issues" "$issue_refs")
if [[ -n $dangling ]]; then
  found=$(printf '%s\n%s' "$found" "$dangling" | grep -v '^$' || true)
fi
if [[ -n $found ]]; then
  count=$(wc -l <<<"$found")
  echo "FAIL: $count reference(s) to private planning documents." >&2
  echo "      This repository is public and they are not: state the reason in" >&2
  echo "      place, in words a reader of this repository can check." >&2
  printf '%s\n' "$found" | sort -t$'\t' -k2 | sed 's/^/  /' >&2
  exit 1
fi
echo "check_private_references: $tracked tracked files, no private references."
