#!/usr/bin/env bash
# Keep one GitHub issue in step with a drift report.
#
#   report-drift-issue.sh <title> <report.md> <drifted: true|false>
#
# Drift opens the issue, or updates it and comments when the report changed.
# No drift closes it. An issue needs no branch and no repository write access,
# and works while Actions is not allowed to create pull requests.
#
# Needs GH_TOKEN with issues: write, and REPO as owner/name.
set -euo pipefail

export TITLE="$1"
REPORT="$2"
DRIFTED="$3"

# Only an issue this workflow opened itself. Anyone can open one with the same
# title, and it must not be edited or closed.
NUMBER="$(gh api --paginate "repos/$REPO/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100" \
  --jq '.[] | select(.pull_request | not) | select(.title == env.TITLE) | .number' | sed -n 1p)"

if [ "$DRIFTED" != "true" ]; then
  if [ -n "$NUMBER" ]; then
    gh issue close "$NUMBER" --repo "$REPO" --comment "No drift on the latest run."
  else
    echo "No drift, and no open issue."
  fi
  exit 0
fi

if [ -z "$NUMBER" ]; then
  gh issue create --repo "$REPO" --title "$TITLE" --body-file "$REPORT"
  exit 0
fi

CURRENT="$(gh api "repos/$REPO/issues/$NUMBER" --jq '.body // ""' | tr -d '\r')"
if [ "$CURRENT" = "$(tr -d '\r' < "$REPORT")" ]; then
  echo "Issue #$NUMBER already carries this report."
  exit 0
fi

# Editing a body notifies nobody, so say that it changed.
gh issue edit "$NUMBER" --repo "$REPO" --body-file "$REPORT"
gh issue comment "$NUMBER" --repo "$REPO" --body "The report above changed on the latest run."
