#!/usr/bin/env bash
# A tag needs a full mutation round on its content (REQ-MUTATE-004).
#
#   tools/release/round-check.sh <full commit id>
#
# The round runs on the pull request and is not repeated on main, so what is
# compared is the content: the commit to be tagged and the commit the round ran
# on have the same tree. It passes only if GitHub answered every question.
# docs/releasing.md has the same steps by hand.
#
# Needs git with the commit in it, and gh with GH_TOKEN. GH_REPO is owner/name.
set -uo pipefail
commit="${1:?usage: round-check.sh <full commit id>}"
repo="${GH_REPO:?set GH_REPO to owner/name}"

stop() {
  echo "::error::no release: $1"
  exit 1
}
# Called as an assignment of its own, so that a failed question ends here.
ask() { gh api "$@" || return 1; }

strict="$(ask "repos/$repo/rules/branches/main" \
  --jq '[.[] | select(.type == "required_status_checks") | .parameters.strict_required_status_checks_policy] | any')" ||
  stop "could not read main's rules"
[ "$strict" = "true" ] ||
  stop "main takes pull requests that are not up to date (answer: '$strict'), so a round on one says nothing about main"

shards="$(git show "$commit:.github/workflows/ci.yml" | sed -n 's/^ *- shard: *//p')" ||
  stop "could not read ci.yml of $commit"
[ -n "$shards" ] || stop "ci.yml of $commit names no shard"
wanted="$(printf '%s\n' "$shards" "trust-critical gate" | sed 's/.*/cargo mutants (&)/')"

tree="$(ask "repos/$repo/commits/$commit" --jq .commit.tree.sha)" ||
  stop "could not read the tree of $commit"
[ -n "$tree" ] || stop "GitHub names no tree for $commit"
heads="$(ask "repos/$repo/commits/$commit/pulls" --jq '.[] | select(.merged_at != null) | .head.sha')" ||
  stop "could not ask which pull request $commit came from"

why="no merged pull request and no round started by hand"
# The commit itself comes last: a round started by hand ran there.
for head in $heads "$commit"; do
  same="$(ask "repos/$repo/commits/$head" --jq .commit.tree.sha)" ||
    stop "could not read the tree of $head"
  if [ "$same" != "$tree" ]; then
    why="$head has other content (tree $same, not $tree)"
    echo "$why"
    continue
  fi
  # One line per check: suite, conclusion, name.
  checks="$(ask --paginate "repos/$repo/commits/$head/check-runs?per_page=100" \
    --jq '.check_runs[] | select(.app.slug == "github-actions") | select(.name | startswith("cargo mutants (")) | [(.check_suite.id | tostring), (.conclusion // "not finished"), .name] | join(" ")')" ||
    stop "could not read the checks of $head"
  # The round is ONE run in which everything is green; parts of two are none.
  for suite in $(printf '%s\n' "$checks" | cut -d' ' -f1 | sort -u); do
    missing=""
    while IFS= read -r name; do
      grep -qxF -- "$suite success $name" <<< "$checks" || missing="${missing:-$name}"
    done <<< "$wanted"
    if [ -z "$missing" ]; then
      echo "full round on $head, run $suite: $(printf '%s\n' "$shards" | grep -c .) shards and the gate, same content as $commit"
      exit 0
    fi
    why="run $suite on $head is no full round: '$missing' is not green"
    echo "$why"
  done
done
stop "$why. Run a round on this commit: docs/releasing.md"
