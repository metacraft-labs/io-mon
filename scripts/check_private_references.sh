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
#
#   name        WHERE PRIVATE CHECKOUTS ARE AVAILABLE: the name of any spec or
#               milestone plan in a planning checkout beside this one
#               (`../*-pm`, `../*-specs`, as a development workspace lays them
#               out), cited bare. The patterns above recognise a spec or plan
#               name by its shape; some names have no telling shape
#               (`Core-Invariants`), so this reads the real list at run time
#               and publishes none of it. Only names of at least 8
#               characters with a hyphen and a capital letter count, minus
#               any name that is also a file name here. Where no such
#               checkout exists (public CI), the line says so and this rule
#               is skipped; the shape patterns still apply.
#   id          a private plan's milestone or requirement id: `M13`, `M9.R.4`,
#               the lower-case tags derived from them (`m9r66`, in file
#               and variable names), and the requirement families of the private specs and plans
#               io-mon was built under (`DA-1b`, `DH-2`, `IM-3`, `WG-6`,
#               `DEP-FLUSH-2`, `FUP-H`, `M-FW-4`, the bare `DEP-SHM`
#               milestone name, ...). Say what the milestone delivered or what
#               the requirement demands instead. An Apple chip (`Apple M3
#               Max`, `an M1 Mac`, `M2 Pro`) is a product name, not a plan id, and SVG
#               path data is not prose. The `LF-<n>` loss-freedom invariants
#               are io-mon's own: docs/contributors/event-transport-and-loss-
#               freedom.md defines every one that is used, so they may be
#               cited.
#   undefined   an id of io-mon's OWN public vocabulary that its defining
#               document does not define: an `LF-<n>` with no `**LF-<n> (`
#               definition in docs/contributors/event-transport-and-loss-
#               freedom.md, or an adversarial-round id (`ROUND-<n> <id>`)
#               with no table row starting `| ROUND-<n> <id> |` (the
#               cell may be padded, as prettier aligns it) in
#               docs/contributors/hardening-ids.md. Those ids name public
#               work (the rounds' probes and reports are in research/); the
#               definition is what makes citing them explain something.
#   host        an internal host or a person's account name, including a home
#               directory and the short `m<digit>` names of the macOS hosts
#               (a word between spaces or prose punctuation: `m4a`, `-m3` and
#               the bytes of a binary capture do not count). Name the host by its role instead ("a Linux CI
#               host", "an Apple-silicon macOS workstation"), and let a script
#               find its tools from its own location or the environment.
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

# name|flags|exempt|pattern. Flags are extra `git grep` options,
# word-split. Exempt is empty or a `;`-separated list of extended regular
# expressions for phrases that are not references (a chip name, the SPDX
# header): they are deleted from a matching line, and the line counts only if
# the pattern still matches what is left. The exemption is per phrase, not
# per line, so an exempt phrase cannot hide a real reference beside it.
patterns=(
  'repository|-i||(^|[^[:alnum:]_])[[:alpha:]][[:alnum:]]*(-[[:alnum:]]+)*-(pm|specs)([^[:alnum:]_-]|$)'
  'repository|-i||metacraft-dev-guidelines|(^|[^[:alnum:]_/.-])infra/(docs|machines)/'
  'document|||(^|[^[:alnum:]_-])[A-Z][[:alnum:]]*(-[A-Z0-9][[:alnum:]]*)+\.md([^[:alnum:]_]|$)'
  'document|||(^|[^[:alnum:]_/.-])spec/[[:alnum:]]'
  'document||SPDX-License-Identifier|[[:alnum:]]-[A-Z][a-z]{2,}[[:alnum:]]*-[A-Z][a-z]'
  'plan|-i||\.milestones\.org'
  'id||Apple[[:space:]]+M[0-9]+;M[0-9]+[[:space:]]+Mac;M[0-9]+[[:space:]]+Max;M[0-9]+[[:space:]]+Pro;M[0-9]+[[:space:]]+Ultra|(^|[[:space:][:punct:]])(M[0-9]+[a-z]?|(DA|DH|IM|WG|HM|PC|OS|SM|MV|MP|DEP-FLUSH)-?[0-9]+[a-z]?|(DEP-SHM|SC)-[0-9]+[a-z]?|FUP-[A-Z]|M-FW-[0-9]+[A-Z]?)([^[:alnum:]_]|$)'
  'id|||(^|[^[:alnum:]_])DEP-SHM([^[:alnum:]_]|$)'
  'id|-i||(^|[^[:alnum:]])m[0-9]+r[0-9]+'
  'host|-i||high-mem-server|[a-z]+-ci-bare(-[0-9]+)?|wincibare|win-hms|eli-pc|zahary'
  'host|||(^|[[:space:](])m[0-9]([[:space:]).,;:]|$)'
)

# Files whose bytes are not prose: vector path data and fonts.
not_prose=(':(exclude,glob)**/*.svg' ':(exclude,glob)**/*.woff2')

# still_matches <path:line:text> <exempt> <pattern> [flags...]: whether
# <pattern> still matches the text once every exempt phrase is deleted from
# it. `-a` and LC_ALL=C: a line from a binary file is still a line, and GNU
# grep would otherwise answer "binary file matches" and print nothing.
still_matches() {
  local text=${1#*:} exempt=$2 pattern=$3 phrase
  local -a edits=()
  shift 3
  text=${text#*:}
  IFS=';' read -r -a edits <<<"$exempt"
  for phrase in "${edits[@]}"; do
    text=$(LC_ALL=C sed -E -e "s/$phrase//g" <<<"$text")
  done
  # shellcheck disable=SC2068  # the remaining arguments are the entry's flags
  LC_ALL=C grep -q -a -E $@ -e "$pattern" <<<"$text"
}

# scan <extra git-grep options...> -- <pathspec...>: every match of every
# pattern as `path:line:text`, prefixed with the pattern's name. Exits 2 if
# a `git grep` failed outright.
scan() {
  local extra=() status entry name flags exempt pattern
  while [[ $1 != -- ]]; do
    extra+=("$1")
    shift
  done
  shift
  for entry in "${patterns[@]}"; do
    name=${entry%%|*}
    entry=${entry#*|}
    flags=${entry%%|*}
    entry=${entry#*|}
    exempt=${entry%%|*}
    pattern=${entry#*|}
    status=0
    # shellcheck disable=SC2086  # flags is empty or a fixed option list
    git grep "${extra[@]}" --no-color -a -n -E $flags -e "$pattern" -- "$@" |
      while IFS= read -r line; do
        if [[ -n $exempt ]] && ! still_matches "$line" "$exempt" "$pattern" $flags; then
          continue
        fi
        printf '%s\t%s\n' "$name" "$line"
      done ||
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
printf 'as %s13a measured\n' "M" >"$scratch/id-1.txt"
printf 'the %s9.R.15 finding\n' "M" >"$scratch/id-2.txt"
printf 'requirement (D%s-1b) holds\n' "A" >"$scratch/id-3.txt"
printf 'see DEP%sFLUSH-2 and W%s-6\n' "-" "G" >"$scratch/id-4.txt"
printf 'see run-evidence/m9r66/m9r66_phase%s.txt\n' "B" >"$scratch/id-5.txt"
printf 'unset IO_MON_M9R63_%s\n' "XFAIL" >"$scratch/id-6.txt"
printf 'measured on nixos-ci%sbare-002\n' "-" >"$scratch/host-1.txt"
printf 'IOMON=/Users/%s/m/dev/io-mon\n' "zahary" >"$scratch/host-2.txt"
printf 'on Darwin 25.5.0, %s4).\n' "m" >"$scratch/host-3.txt"
printf 'an Apple M1 Max, see %s13 for it\n' "M" >"$scratch/id-7.txt"
printf 'the failing run was on %s3 while\n' "m" >"$scratch/host-4.txt"
printf '## (issue\n## 2026-11-26-some%sprivate-defect-\n' "$dash" >"$scratch/issue-1.txt"
printf 'see FUP%sH and M-FW%s6D\n' "-" "-" >"$scratch/id-8.txt"
printf 'the DEP-SHM%s2 ring and SC%s11\n' "-" "-" >"$scratch/id-9.txt"
printf 'the superseded DEP%sSHM ring\n' "-" >"$scratch/id-10.txt"
printf 'milestone io-mon-DEP%sSHM\n' "-" >"$scratch/id-11.txt"
printf '%s\n' \
  'issues/2026-01-01-public-thing.md and docs/usage.md' \
  'nim-cli-spec, the 9-pm run, README.md, building-and-testing.md' \
  'tests/portable/x and a spec dir, a respec/ path' \
  'nix/infra/docs is a path inside this repository' \
  '// SPDX-License-Identifier: MIT' \
  'HOST-FOREIGN-FREE, RAN-VIA-BIN-SH, REPRO_MONITOR_DEP_SHM, Just-In-Time, 64-BIT-TIME' \
  'xcbuild-0.1.1-unstable-2019-11-20-xcrun/bin' \
  'measured 2026-11-26 on a Linux CI host' \
  'an Apple M3 Max, an M1 Mac, an M2 Pro, MiB, MAX_M, OSX, LF-1 and LF-7, owner zah' \
  'MS-DOS, CVE-2024-1234, the m4a file, IMG-1 and a DAY-3 note' \
  '/nix/store/4jzm3r5abc-tool and an x86m1r2 register name' \
  'shellcheck disable=SC2068, FUPS-1 and an M-FWD note' >"$scratch/clean.txt"
printf '<path d="M200-520q-33,0-56.5" />\n' >"$scratch/icon.svg"

control=$(cd "$scratch" && scan --no-index -- . "${not_prose[@]}") || exit 1
for planted in repository-1 repository-2 repository-3 repository-4 repository-5 \
  document-1 document-2 document-3 document-4 plan-1 id-1 id-2 id-3 id-4 id-5 id-6 \
  id-7 id-8 id-9 id-10 id-11 host-1 host-2 host-3 host-4; do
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

# private_names <workspace dir> <tracked files>: the spec and plan names
# (file stems) of the planning checkouts in <workspace dir>, as described
# under `name` above, one per line.
private_names() {
  local dir=$1 own=$2 repo
  local -a repos=()
  # The script runs with globbing off (`set -f`); this is its one glob.
  set +f
  shopt -s nullglob
  repos=("$dir"/*-pm "$dir"/*-specs)
  shopt -u nullglob
  set -f
  for repo in "${repos[@]}"; do
    git -C "$repo" ls-files -- spec milestones 2>/dev/null || true
  done | sed -e 's#.*/##' -e 's/\.milestones\.org$//' -e 's/\.[^.]*$//' |
    grep -E -e '-' | grep -E -e '[A-Z]' | awk 'length >= 8' | sort -u |
    grep -v -x -F -f <(sed -e 's#.*/##' -e 's/\.[^.]*$//' <<<"$own" | sort -u) ||
    true
}

# The name rule reads names from planning checkouts beside a workspace and
# finds them cited bare, and skips a file name of this repository.
mkdir -p "$scratch/ws/plan-pm/spec" "$scratch/ws/self"
printf 'x\n' >"$scratch/ws/plan-pm/spec/Core-Invariants.md"
printf 'x\n' >"$scratch/ws/plan-pm/spec/Own-File-Name.md"
printf 'x\n' >"$scratch/ws/plan-pm/spec/lower-case-name.md"
git -C "$scratch/ws/plan-pm" init -q
git -C "$scratch/ws/plan-pm" add spec
control=$(private_names "$scratch/ws" 'docs/Own-File-Name.md')
if [[ $control != "Core-Invariants" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the private-name list was:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi

# undefined_ids <id regex> <defining file> <row format> <pathspec...>: every
# use (`path:line:id`) of an id matching <id regex> in the tracked files of
# <pathspec> whose definition, the extended regular expression <row format>
# with `%s` replaced by the id, matches no line of <defining file>. An id is
# letters, digits, `-` and `'` only (both regexes guarantee it), so it needs
# no escaping inside the expression.
undefined_ids() {
  local regex=$1 defs=$2 format=$3 match id status=0 uses
  shift 3
  uses=$(git grep --no-color -a -n -o -E -e "$regex" -- "$@") || status=$?
  if ((status > 1)); then
    echo "check_private_references: git grep failed (exit $status) for $regex" >&2
    return 2
  fi
  while IFS= read -r match; do
    [[ -n $match ]] || continue
    id=${match#*:}
    id=${id#*:}
    # shellcheck disable=SC2059  # the format is one of the fixed ones below
    if ! grep -q -E -e "$(printf "$format" "$id")" -- "$defs" 2>/dev/null; then
      printf 'undefined\t%s\n' "$match"
    fi
  done <<<"$uses"
}

lf_defs=docs/contributors/event-transport-and-loss-freedom.md
round_defs=docs/contributors/hardening-ids.md
lf_regex='LF-[0-9]+'
round_regex="ROUND-[0-9]+ [A-Z][A-Za-z0-9'-]*"

# The undefined rule reports a use its document does not define and accepts
# one it does.
mkdir -p "$scratch/vocab/docs/contributors"
printf '**LF-1 (one)** holds\n' >"$scratch/vocab/defs-lf.md"
printf '| ROUND-2 R-D  | non-file inputs |\n| ROUND-3 S1 | x |\n' >"$scratch/vocab/defs-round.md"
printf 'LF-1 and LF-9; ROUND-2 R-D and ROUND-3 S1a\n' >"$scratch/vocab/use.txt"
git -C "$scratch/vocab" init -q
git -C "$scratch/vocab" add use.txt
control=$(cd "$scratch/vocab" &&
  undefined_ids "$lf_regex" defs-lf.md '\*\*%s \(' use.txt &&
  undefined_ids "$round_regex" defs-round.md '^\| %s +\|' use.txt) || exit 1
if [[ $control != "$(printf 'undefined\tuse.txt:1:LF-9\nundefined\tuse.txt:1:ROUND-3 S1a')" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the undefined rule reported:" >&2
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
  ":(exclude,literal)$self" "${not_prose[@]}") || status=$?
if ((status > 1)); then
  echo "check_private_references: git grep failed (exit $status) for issue names" >&2
  exit 1
fi
names=$(private_names .. "$(git ls-files)")
if [[ -n $names ]]; then
  status=0
  named=$(git grep --no-color -a -n -w -F -f <(printf '%s\n' "$names") -- . \
    ":(exclude,literal)$self" "${not_prose[@]}") || status=$?
  if ((status > 1)); then
    echo "check_private_references: git grep failed (exit $status) for private names" >&2
    exit 1
  fi
  if [[ -n $named ]]; then
    found=$(printf '%s\n%s' "$found" "$(while IFS= read -r line; do
      printf 'name\t%s\n' "$line"
    done <<<"$named")" | grep -a -v '^$' || true)
  fi
  echo "check_private_references: checked $(wc -l <<<"$names") spec and plan names from planning checkouts beside this one."
else
  echo "check_private_references: no planning checkout beside this one; the name rule is skipped."
fi
undefined=$(undefined_ids "$lf_regex" "$lf_defs" '\*\*%s \(' . \
  ":(exclude,literal)$self" "${not_prose[@]}" &&
  undefined_ids "$round_regex" "$round_defs" '^\| %s +\|' . \
  ":(exclude,literal)$self" "${not_prose[@]}") || exit 1
if [[ -n $undefined ]]; then
  found=$(printf '%s\n%s' "$found" "$undefined" | grep -a -v '^$' || true)
fi
dangling=$(dangling_issue_refs "$tracked_issues" "$issue_refs")
if [[ -n $dangling ]]; then
  found=$(printf '%s\n%s' "$found" "$dangling" | grep -a -v '^$' || true)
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
