#!/usr/bin/env bash
# Open or update one issue when a hosted macOS job did not pass.
#
# Hosted macOS jobs gate nothing (owner decision, 2026-12-10): Linux is the
# merge gate, and macOS runs on push to main, nightly and on dispatch. A red
# macOS job, or one GitHub never gave a runner (cancelled with no step run),
# must still reach a person, so this runs on Linux after the macOS job and
# files what it saw. One open issue per workflow collects every occurrence as
# a comment, so a recurring gap is one thread with a count, not a pile.
#
# Inputs (env): GH_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_SERVER_URL,
# GITHUB_WORKFLOW, GITHUB_SHA, JOB_MATCH (a substring of the macOS job names).
set -euo pipefail

: "${JOB_MATCH:?JOB_MATCH names the macOS jobs to report}"
run_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"

# Every matching job of this run, with what it got: its conclusion, the runner
# it was given, and how many steps ran. "no runner" is the case the job itself
# can never report, because none of its steps ever started.
jobs=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/jobs" \
  --jq ".jobs[] | select(.name | contains(\"$JOB_MATCH\")) | select(.conclusion != \"success\")
        | \"- \(.name): \(.conclusion // .status)\" +
          (if (.runner_name // \"\") == \"\" and ([.steps[]? | select(.conclusion != null and .conclusion != \"skipped\")] | length) == 0
           then \" — no runner was assigned, no step ran\" else \" (runner \(.runner_name))\" end)")

if [ -z "$jobs" ]; then
  echo "every job matching '$JOB_MATCH' passed; nothing to report"
  exit 0
fi

title="Hosted macOS: $GITHUB_WORKFLOW did not pass"
body=$(printf '%s\n\n%s\n\nRun: %s\nCommit: %s\n\n%s\n' \
  "A hosted macOS job in \`$GITHUB_WORKFLOW\` did not pass." \
  "$jobs" "$run_url" "$GITHUB_SHA" \
  "Hosted macOS gates nothing (owner decision 2026-12-10); this issue is how a macOS-only regression or a runner shortage is seen. If macOS-only regressions recur here, the decision goes back to the owner.")

existing=$(gh issue list --repo "$GITHUB_REPOSITORY" --state open --limit 100 \
  --json number,title --jq ".[] | select(.title == \"$title\") | .number" | head -n1)
if [ -n "$existing" ]; then
  gh issue comment "$existing" --repo "$GITHUB_REPOSITORY" --body "$body"
  echo "updated issue #$existing"
else
  gh issue create --repo "$GITHUB_REPOSITORY" --title "$title" --body "$body"
fi
