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
#               is skipped; the shape patterns still apply. Without a
#               checkout beside it, the names are read through the GitHub
#               API from the organisation's private planning repositories
#               when the private-repo rule (below) can list them.
#               IO_MON_PLANNING_NAMES=off turns this rule off, and the line
#               says that it was not checked: public CI sets it, because its
#               token may list repositories but not read them.
#   section     a section reference (`§`) outside a Markdown document that
#               does not say which document it means: within three lines of
#               it there must be the name or path of one of this repository's
#               tracked Markdown documents, a URL, or a named standard (RFC,
#               FIPS, POSIX, ISO, IEEE). An unanchored `§4.5(h)` is how a
#               section of a private specification gets cited after its name
#               is gone. Inside a Markdown document a `§` names a section of
#               that document.
#   private-repo  ONLY WHEN ASKED FOR, and where the GitHub API answers: the
#               name of any private repository of this repository's GitHub
#               organisation, read at run time from the API (`gh`, with
#               whatever credentials it has) and never published. `gh` uses
#               the login stored on the machine, and a lint run must not do
#               that unasked, so it is run only when IO_MON_PRIVATE_RULES is
#               `github` (look the names up; a lookup that fails skips the
#               rule) or `required` (CI sets it: a skip of this rule is a
#               failure, and so is a skip of the name rule unless
#               IO_MON_PLANNING_NAMES=off). Unset, `gh` is never run. Only names with a hyphen, dot or
#               underscore count: a one-word name (`infra`, `website`) is an
#               ordinary word. A name matches in any case, as GitHub treats
#               it, and only whole: a character that can continue a
#               repository name (letter, digit, `-`, `_`) on either side
#               makes it part of a longer, different name. Two phrases are
#               exempt, phrase by phrase: the
#               organisation's public web domain, which a private repository
#               happens to share its name with (`<name>.com` preceded by a
#               dot or `//`), and the WinLibs toolchain directory
#               `\repo-workspaces\toolchains` that CI probes on Windows, a
#               path an installer creates and not a pointer at a repository.
#               Where `gh` is missing, origin is not on GitHub, the API
#               refuses any page of the listing or lists no such name, the
#               line says which and this rule is skipped: a partial list is
#               never reported as checked.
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

# plan_paths <workspace dir>: the tracked paths under spec/ and milestones/
# of the planning checkouts (`*-pm`, `*-specs`) in <workspace dir>.
plan_paths() {
  local dir=$1 repo
  local -a repos=()
  # The script runs with globbing off (`set -f`); this is its one glob.
  set +f
  shopt -s nullglob
  repos=("$dir"/*-pm "$dir"/*-specs)
  shopt -u nullglob
  set -f
  for repo in "${repos[@]}"; do
    git -C "$repo" ls-files -- spec milestones 2>/dev/null || true
  done
}

# name_stems <tracked files>: reads spec and plan paths on stdin and prints
# their names (file stems), as described under `name` above, one per line,
# minus any name that is also a file name here.
name_stems() {
  local own=$1
  sed -e 's#.*/##' -e 's/\.milestones\.org$//' -e 's/\.[^.]*$//' |
    grep -E -e '-' | grep -E -e '[A-Z]' | awk 'length >= 8' | sort -u |
    grep -v -x -F -f <(sed -e 's#.*/##' -e 's/\.[^.]*$//' <<<"$own" | sort -u) ||
    true
}

# private_names <workspace dir> <tracked files>: name_stems over plan_paths.
private_names() {
  plan_paths "$1" | name_stems "$2"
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

# private_repos <owner>: sets `private_list` to the hyphen/dot/underscore
# names of <owner>'s private repositories, one per line. When the list cannot
# be read whole it leaves `private_list` empty and sets `repo_skip` to the
# reason. `gh api --paginate` exits non-zero when any page fails, so a list
# cut short on a later page is discarded rather than reported as checked.
# It sets globals instead of printing because a command substitution would
# run it in a subshell and lose the reason.
private_list=""
repo_skip=""
private_repos() {
  local listing status=0
  case ${IO_MON_PRIVATE_RULES:-} in
  github | required) ;;
  *)
    repo_skip="the GitHub lookup is off (IO_MON_PRIVATE_RULES=github turns it on)"
    return 0
    ;;
  esac
  if ! command -v gh >/dev/null 2>&1; then
    repo_skip="gh is not installed"
    return 0
  fi
  listing=$(gh api --paginate "orgs/$1/repos?type=private&per_page=100" \
    -q '.[].name' 2>"$scratch/gh.err" </dev/null) || status=$?
  if ((status != 0)); then
    repo_skip="the GitHub API refused to list $1's private repositories (gh exit $status: $(head -n 1 "$scratch/gh.err"))"
    return 0
  fi
  private_list=$(grep -E -e '[-._]' <<<"$listing" | sort -u || true)
  if [[ -z $private_list ]]; then
    repo_skip="the GitHub API listed no private repository of $1 with a hyphen, dot or underscore in its name (are the credentials a member's?)"
  fi
}

# `gh` runs only when it is asked for: with a stand-in `gh` that leaves a
# mark, the default leaves none, and `github` does.
for rules in '' github; do
  (
    # shellcheck disable=SC2317,SC2329  # private_repos runs it
    gh() {
      : >"$scratch/gh-ran${rules:+-$rules}"
      printf 'acme-site\n'
    }
    IO_MON_PRIVATE_RULES=$rules private_repos acme
  )
done
if [[ -e $scratch/gh-ran || ! -e $scratch/gh-ran-github ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: gh must run when IO_MON_PRIVATE_RULES asks for it, and only then" >&2
  exit 1
fi

# unanchored_sections <tracked .md names> <pathspec...>: the `§` lines
# (`path:line:text`) of non-Markdown files whose ±3-line window names no
# tracked Markdown document, URL or standard.
unanchored_sections() {
  local docs=$1 hits status=0 match path line from text
  shift
  hits=$(git grep --no-color -a -n -F -e '§' -- "$@" ':(exclude,glob)**/*.md' \
    ':(exclude,glob)*.md') || status=$?
  if ((status > 1)); then
    echo "check_private_references: git grep failed (exit $status) for section references" >&2
    return 2
  fi
  while IFS= read -r match; do
    [[ -n $match ]] || continue
    path=${match%%:*}
    line=${match#*:}
    line=${line%%:*}
    from=$((line > 3 ? line - 3 : 1))
    text=$(sed -n "${from},$((line + 3))p" -- "$path")
    if ! LC_ALL=C grep -q -a -E -e 'https?://|\b(RFC|FIPS|POSIX|ISO|IEEE)\b' <<<"$text" &&
      ! LC_ALL=C grep -q -a -F -f <(printf '%s\n' "$docs") <<<"$text"; then
      printf 'section\t%s\n' "$match"
    fi
  done <<<"$hits"
}

# api_plan_paths <owner>: prints the spec/ and milestones/ paths of <owner>'s
# private planning repositories (`*-pm`, `*-specs` in `private_list`), read
# through the API from each default branch. Sets `name_skip` and prints
# nothing if any repository cannot be read whole, so a partial list is never
# reported as checked. The reason never names the repository: CI logs of a
# public repository are public, and the name is what this script protects.
name_skip=""
# gh_err_redacted: the first line of the last gh error with any
# `repos/<owner>/<name>` path redacted, since a transport error quotes the URL.
gh_err_redacted() {
  head -n 1 "$scratch/gh.err" | sed -E 's#repos/[^/[:space:]"]+/[^/[:space:]"?]+#repos/<private>#g'
}
api_plan_paths() {
  local repo dirs dir sha status
  while IFS= read -r repo; do
    [[ $repo =~ -(pm|specs)$ ]] || continue
    # The root tree names the spec/ and milestones/ subtrees; each is then
    # read recursively on its own, because a whole repository can exceed
    # what one recursive tree response returns (`truncated`).
    status=0
    dirs=$(gh api "repos/$1/$repo/git/trees/HEAD" \
      -q '.tree[] | select(.type == "tree" and (.path == "spec" or .path == "milestones")) | .sha + " " + .path' \
      2>"$scratch/gh.err" </dev/null) || status=$?
    if ((status != 0)); then
      name_skip="the GitHub API refused the top-level file list of one of $1's private planning repositories (gh exit $status: $(gh_err_redacted))"
      return 0
    fi
    while read -r sha dir; do
      [[ -n $sha ]] || continue
      status=0
      gh api "repos/$1/$repo/git/trees/$sha?recursive=1" \
        -q "if .truncated then error(\"truncated\") else .tree[] | select(.type == \"blob\") | \"$dir/\" + .path end" \
        2>"$scratch/gh.err" </dev/null || status=$?
      if ((status != 0)); then
        name_skip="the GitHub API refused the $dir/ file list of one of $1's private planning repositories (gh exit $status: $(gh_err_redacted))"
        return 0
      fi
    done <<<"$dirs"
  done <<<"$private_list"
}

# planning_names_on: whether the name rule is on. IO_MON_PLANNING_NAMES=off
# turns it off; any other value but the empty one is refused, so a misspelt
# `off` cannot read as either setting.
planning_names_on() {
  case ${IO_MON_PLANNING_NAMES:-} in
  '') return 0 ;;
  off) return 1 ;;
  *)
    echo "check_private_references: IO_MON_PLANNING_NAMES must be unset or 'off'" >&2
    exit 1
    ;;
  esac
}

# required_skip: with IO_MON_PRIVATE_RULES=required, prints why a rule that
# needs private data was skipped (from `private_list`, `repo_skip` and
# `name_skip`); prints nothing when none was, or when nothing is required.
# The name rule counts only while it is on.
required_skip() {
  [[ ${IO_MON_PRIVATE_RULES:-} == required ]] || return 0
  if [[ -z $private_list ]]; then
    printf '%s\n' "$repo_skip"
  elif planning_names_on && [[ -n $name_skip ]]; then
    printf '%s\n' "$name_skip"
  fi
}

# `required` refuses a skipped name rule while that rule is on, and a skipped
# private-repo rule whatever the name rule's setting is.
control=$(
  IO_MON_PRIVATE_RULES=required
  repo_skip=no-repos name_skip=no-names
  for IO_MON_PLANNING_NAMES in '' off; do
    for names in acme-site ''; do
      printf '%s/%s:%s\n' "${IO_MON_PLANNING_NAMES:-on}" "${names:-none}" "$(private_list=$names required_skip)"
    done
  done
)
if [[ $control != $'on/acme-site:no-names\non/none:no-repos\noff/acme-site:\noff/none:no-repos' ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the required rules reported:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi
if (IO_MON_PLANNING_NAMES=no planning_names_on) 2>/dev/null; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: an unknown IO_MON_PLANNING_NAMES was accepted" >&2
  exit 1
fi

# repo_exempt <path:line:text>: the text with the exempt phrases removed: a
# web domain (`<name>.com` after a dot or `//`, and not running on into a
# longer word such as `.compile`) and the WinLibs toolchain directory.
repo_exempt() {
  local text=${1#*:}
  text=${text#*:}
  LC_ALL=C sed -E -e 's#(\.|//)[[:alnum:]-]+\.com([^[:alnum:]_-]|$)#\2#g' \
    -e 's#\\repo-workspaces\\toolchains##g' <<<"$text"
}

# repo_regex <names>: an extended regular expression matching any of
# <names> as a whole name. A name's boundary is any character that cannot
# continue a repository name, so a private `some-repo` does not match inside
# a public `some-repo-extended`, and `some-repo/`, `some-repo.git` and
# `` `some-repo` `` all match. GitHub allows only letters, digits, `.`, `-`
# and `_` in a name; anything else in the listing is dropped, and `.` is
# escaped.
repo_regex() {
  local alternatives
  alternatives=$(grep -E -x -e '[[:alnum:]._-]+' <<<"$1" | sed -e 's/\./\\./g' | paste -s -d '|' -)
  printf '(^|[^[:alnum:]_-])(%s)([^[:alnum:]_-]|$)' "$alternatives"
}

# repo_hits <names> [git-grep options] -- <pathspec...>: every tracked line
# citing one of <names> (case-insensitively, as GitHub treats repository
# names) once the exempt phrases are removed, as
# `private-repo<TAB>path:line:text`. Returns 2 if `git grep` failed outright.
repo_hits() {
  local regex hits line status=0
  regex=$(repo_regex "$1")
  shift
  # NUL bytes of binary files are dropped here, not by the command
  # substitution, which would warn about each one.
  hits=$(
    # git quotes a pattern it cannot use in its error message, and this pattern
    # is the list of private names: only the exit status is reported.
    git grep --no-color -a -n -i -E -e "$regex" "$@" 2>/dev/null | tr -d '\0'
    exit "${PIPESTATUS[0]}"
  ) || status=$?
  if ((status > 1)); then
    echo "check_private_references: git grep failed (exit $status) for private repository names" >&2
    return 2
  fi
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    if LC_ALL=C grep -q -a -i -E -e "$regex" <<<"$(repo_exempt "$line")"; then
      printf 'private-repo\t%s\n' "$line"
    fi
  done <<<"$hits"
}

# The private-repo rule finds a name however it is written, and its
# exemptions remove only the domain and toolchain phrases, so neither can
# hide a citation on the same line.
mkdir -p "$scratch/repo"
printf '%s\n' \
  'see acme-site for it' \
  'https://github.com/org/acme-site/blob/x' \
  "the \`Acme-Site\` repository" \
  '../acme-site/src/x.nim' \
  'curl https://install.acme-site.com/x and see acme-site' \
  'x.acme-site.compile' \
  'C:\x\repo-workspaces\toolchains\gcc and ../repo-workspaces/docs' >"$scratch/repo/cites.txt"
printf '%s\n' \
  'curl https://install.acme-site.com/x | sh' \
  'see https://acme-site.com.' \
  'C:\Users\x\AppData\Local\repo-workspaces\toolchains\gcc' \
  'acme-sites, acme_site, xacme-site and acme-site-kit are other names' \
  'acmexsit, which an unescaped dot in a name would match' >"$scratch/repo/clean.txt"
control=$(cd "$scratch/repo" &&
  repo_hits "$(printf 'acme-site\nrepo-workspaces\nacme.sit\n')" --no-index -- .) || exit 1
if [[ $(grep -c -F "$(printf 'private-repo\tcites.txt:')" <<<"$control") != 7 ]] ||
  grep -q -F 'clean.txt:' <<<"$control"; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the private-repo rule reported:" >&2
  printf '%s\n' "${control:-<nothing>}" >&2
  exit 1
fi

# A list too long to search for is a failure, and the message git (or the
# kernel, for an argument this long) gives for it, which can quote the whole
# list, is not passed on.
control_status=0
control=$(cd "$scratch/repo" &&
  repo_hits "$(seq -f 'acme-site-%.0f' 20000)" --no-index -- . 2>&1) || control_status=$?
if [[ $control_status != 2 || $control != "check_private_references: git grep failed "* || $control == *acme-site* ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: a search that cannot run ended with $control_status and ${#control} characters of output" >&2
  exit 1
fi

# The section rule reports an unanchored `§` and accepts an anchored one.
mkdir -p "$scratch/sec"
printf 'x\n' >"$scratch/sec/guide.md"
printf '%s\n' '# the oracle (§4.5(h)) gates it' '' '' '' '' '' \
  '# see guide.md §2 for why' '# FIPS 180-4 §6.2 defines it' >"$scratch/sec/a.nim"
git -C "$scratch/sec" init -q
git -C "$scratch/sec" add guide.md a.nim
control=$(cd "$scratch/sec" && unanchored_sections 'guide.md' .) || exit 1
if [[ $control != "$(printf 'section\ta.nim:1:# the oracle (§4.5(h)) gates it')" ]]; then
  echo "check_private_references: NEGATIVE CONTROL FAILED: the section rule reported:" >&2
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
org=$(git remote get-url origin 2>/dev/null |
  sed -E -n 's#^(https://([^/@]+@)?github\.com/|(ssh://)?git@github\.com[:/])([^/]+)/.*#\4#p')
if [[ -z $org ]]; then
  repo_skip="origin is not a GitHub repository"
else
  private_repos "$org"
fi
# Names come from both sources when both answer: the API covers every
# private planning repository of the organisation, a checkout beside this
# one may hold work its remote does not have yet.
names=""
names_from="planning checkouts beside this one"
if ! planning_names_on; then
  name_skip="IO_MON_PLANNING_NAMES=off: spec and plan names were NOT checked here"
else
  names=$(private_names .. "$(git ls-files)")
fi
if ! planning_names_on; then
  :
elif [[ -n $private_list ]]; then
  # Not a command substitution: api_plan_paths sets name_skip.
  api_plan_paths "$org" >"$scratch/plan-paths"
  if [[ -z $name_skip ]]; then
    names=$( (printf '%s\n' "$names" | grep -v '^$' || true
      name_stems "$(git ls-files)" <"$scratch/plan-paths") | sort -u)
    names_from="$org's private planning repositories (GitHub API) and any checkout beside this one"
    [[ -n $names ]] || name_skip="the GitHub API listed no spec or plan names in $org's planning repositories"
  elif [[ -n $names ]]; then
    # A checkout beside this one still answers; the skip stands for the API.
    names_from="planning checkouts beside this one only ($name_skip)"
  fi
elif [[ -z $names ]]; then
  name_skip="no planning checkout beside this one, and the GitHub API cannot list them ($repo_skip)"
fi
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
  echo "check_private_references: checked $(wc -l <<<"$names") spec and plan names from $names_from."
else
  echo "check_private_references: $name_skip; the name rule is skipped."
fi
# With IO_MON_PRIVATE_RULES=required a rule that is on and needs private data
# must run: a skip is a failure, not a pass.
skipped=$(required_skip)
if [[ -n $skipped ]]; then
  echo "check_private_references: IO_MON_PRIVATE_RULES=required, but a rule that needs private data was skipped ($skipped)" >&2
  exit 1
fi
if [[ -n $private_list ]]; then
  repo_found=$(repo_hits "$private_list" -- . ":(exclude,literal)$self" "${not_prose[@]}") || exit 1
  if [[ -n $repo_found ]]; then
    found=$(printf '%s\n%s' "$found" "$repo_found" | grep -a -v '^$' || true)
  fi
  echo "check_private_references: checked $(wc -l <<<"$private_list") private repository names of $org."
else
  echo "check_private_references: $repo_skip; the private-repo rule is skipped."
fi
sections=$(unanchored_sections "$(git ls-files -- '*.md' | sed 's#.*/##' | sort -u)" \
  . ":(exclude,literal)$self" "${not_prose[@]}") || exit 1
if [[ -n $sections ]]; then
  found=$(printf '%s\n%s' "$found" "$sections" | grep -a -v '^$' || true)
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
