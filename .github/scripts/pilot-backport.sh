#!/usr/bin/env bash
set -euo pipefail

: "${GH_TOKEN:?}"
: "${GITHUB_REPOSITORY:?}"
: "${PR_NUMBER:?}"
: "${PR_TITLE:?}"
: "${PR_URL:?}"
: "${PR_AUTHOR:?}"
: "${MERGE_SHA:?}"
: "${HEAD_SHA:?}"

target=feature-ZCICD-258-develop
branch="pilot-backport/pr-${PR_NUMBER}"

labels=$(gh api "repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/labels" --paginate --jq '.[].name')
if ! grep -Fxq 'backport-develop' <<< "$labels" ||
   grep -Eq '^(sit-only|security)$' <<< "$labels"; then
  echo "ERROR: PR labels no longer permit an automatic backport."
  exit 1
fi

if [[ ! "$PR_NUMBER" =~ ^[0-9]+$ || ! "$MERGE_SHA" =~ ^[0-9a-f]{40}$ ||
      ! "$HEAD_SHA" =~ ^[0-9a-f]{40}$ || ! "$PR_AUTHOR" =~ ^[a-zA-Z0-9-]+$ ]]; then
  echo "ERROR: Invalid PR number, author, or commit SHA."
  exit 1
fi

export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.https://github.com/.extraheader
export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
git fetch origin "$target:refs/remotes/origin/$target" "$MERGE_SHA" \
  "refs/pull/$PR_NUMBER/head:refs/remotes/pilot/pr-head"
if [[ $(git rev-parse refs/remotes/pilot/pr-head) != "$HEAD_SHA" ]]; then
  echo "ERROR: The PR head has changed since the merge event."
  exit 1
fi

parents=$(git rev-list --parents -n 1 "$MERGE_SHA")
if [[ $(wc -w <<< "$parents" | tr -d ' ') != 2 ]]; then
  echo "ERROR: Merge commit is not a single-parent squash commit."
  exit 1
fi

# Fail closed if the merged commit does not contain the whole PR change.
base=$(git merge-base "$MERGE_SHA^" "$HEAD_SHA")
expected=$(git diff --binary "$base" "$HEAD_SHA" | git hash-object --stdin)
actual=$(git diff --binary "$MERGE_SHA^" "$MERGE_SHA" | git hash-object --stdin)
if [[ "$expected" != "$actual" ]]; then
  echo "ERROR: The merged commit does not exactly match the complete PR diff; backport manually."
  exit 1
fi

existing_branch=$(git ls-remote --heads origin "refs/heads/$branch")
if [[ -n "$existing_branch" ]]; then
  echo "ERROR: Pilot backport branch $branch already exists; inspect it before retrying."
  exit 1
fi

git config user.name "SIT Backport Bot"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git switch --create "$branch" "origin/$target"
if ! git cherry-pick -x "$MERGE_SHA"; then
  git cherry-pick --abort
  echo "ERROR: Cherry-pick failed; resolve the backport manually."
  exit 1
fi
git push origin "HEAD:refs/heads/$branch"
pr_url=$(gh pr create --repo "$GITHUB_REPOSITORY" --base "$target" --head "$branch" \
  --title "ZCICD-258: Pilot backport of PR #${PR_NUMBER}" \
  --body "Pilot backport of $PR_URL ($PR_TITLE). @$PR_AUTHOR, please review and run normal CI; do not merge automatically.")
if ! gh pr edit "$pr_url" --repo "$GITHUB_REPOSITORY" --add-reviewer "$PR_AUTHOR"; then
  echo "::warning::Could not request the original author as a reviewer."
  gh pr comment "$pr_url" --repo "$GITHUB_REPOSITORY" --body \
    "@$PR_AUTHOR, an automatic review request could not be made. Please review this pilot backport."
fi
