#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

check_labels() {
  local labels=$1 expected=$2 result
  if LABELS="$labels" bash "$root/.github/scripts/check-pilot-labels.sh" >"$tmp/labels.log" 2>&1; then
    result=pass
  else
    result=fail
  fi
  if [[ "$result" != "$expected" ]]; then
    echo "Unexpected label result for $labels: $result"
    cat "$tmp/labels.log"
    exit 1
  fi
}

check_labels '["backport-develop"]' pass
check_labels '["sit-only"]' pass
check_labels '["sit-only","security"]' pass
check_labels '[]' fail
check_labels '["security"]' fail
check_labels '["backport-develop","sit-only"]' fail

mkdir "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
  "api "*) jq -n \
    --arg base "$TEST_BASE" \
    --arg merge "$TEST_MERGE_SHA" \
    --arg head "$TEST_HEAD_SHA" \
    --arg labels "$TEST_LABELS" \
    '{merged:true,base:{ref:$base},merge_commit_sha:$merge,head:{sha:$head},
      title:"ZCICD-258: Test data",html_url:"https://example.com/pr/123",
      user:{login:"test-author"},
      labels:($labels | split(",") | map(select(length > 0) | {name:.}))}'
    ;;
  "pr create") printf '%s\n' "$*" >>"$TEST_LOG"; echo "https://example.com/pr/124" ;;
  "pr edit") printf '%s\n' "$*" >>"$TEST_LOG" ;;
  *) echo "Unexpected gh command" >&2; exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"
export GH_TOKEN=test-token GITHUB_REPOSITORY=example/example
export PR_NUMBER=123 MERGE_SHA=0 TEST_BASE=feature/ZCICD-258-sit-10.1
export TEST_LABELS=backport-develop TEST_LOG="$tmp/gh.log"

git init --bare --quiet "$tmp/remote.git"
git init --quiet "$tmp/source"
cd "$tmp/source"
git config user.name Tester
git config user.email test@example.com
printf 'original\n' >data.txt
git add data.txt
git commit --quiet -m initial
git branch feature-ZCICD-258-develop
git switch --quiet -c ticket
printf 'test change\n' >data.txt
git commit --quiet -am "ZCICD-258: Test data"
export TEST_HEAD_SHA
TEST_HEAD_SHA=$(git rev-parse HEAD)
git switch --quiet -c sit HEAD^
git merge --quiet --squash ticket
git commit --quiet -m "ZCICD-258: Test data"
export MERGE_SHA TEST_MERGE_SHA
MERGE_SHA=$(git rev-parse HEAD)
TEST_MERGE_SHA=$MERGE_SHA
ORIGINAL_MERGE_SHA=$MERGE_SHA
export ORIGINAL_MERGE_SHA
git remote add origin "$tmp/remote.git"
git push --quiet origin feature-ZCICD-258-develop sit \
  "$TEST_HEAD_SHA:refs/pull/123/head"

run_pilot() {
  local name=$1 expected=$2 result
  git clone --quiet --no-checkout "$tmp/remote.git" "$tmp/$name"
  if (cd "$tmp/$name" && bash "$root/.github/scripts/pilot-backport.sh") >"$tmp/$name.log" 2>&1; then
    result=pass
  else
    result=fail
  fi
  if [[ "$result" != "$expected" ]]; then
    echo "Unexpected result for $name: $result"
    cat "$tmp/$name.log"
    exit 1
  fi
}

run_pilot clean pass
git --git-dir="$tmp/remote.git" show pilot-backport/pr-123:data.txt | grep -Fxq 'test change'
grep -Fq -- '--base feature-ZCICD-258-develop --head pilot-backport/pr-123' "$TEST_LOG"
grep -Fq -- '--add-reviewer test-author' "$TEST_LOG"
run_pilot duplicate fail
grep -Fq 'already exists' "$tmp/duplicate.log"

export TEST_LABELS=sit-only,security
run_pilot excluded fail
grep -Fq 'labels no longer permit' "$tmp/excluded.log"

cd "$tmp/source"
printf 'unrelated\n' >other.txt
git add other.txt
git commit --quiet -m unrelated
export MERGE_SHA TEST_MERGE_SHA
MERGE_SHA=$(git rev-parse HEAD)
TEST_MERGE_SHA=$MERGE_SHA
git push --quiet origin sit
export TEST_LABELS=backport-develop
run_pilot mismatched fail
grep -Fq 'does not exactly match' "$tmp/mismatched.log"

cd "$tmp/source"
git switch --quiet feature-ZCICD-258-develop
printf 'conflicting change\n' >data.txt
git commit --quiet -am "Conflicting change"
git push --quiet origin feature-ZCICD-258-develop "$TEST_HEAD_SHA:refs/pull/125/head"
export PR_NUMBER=125 MERGE_SHA="$ORIGINAL_MERGE_SHA" TEST_MERGE_SHA="$ORIGINAL_MERGE_SHA"
run_pilot conflict fail
grep -Fq 'Cherry-pick failed' "$tmp/conflict.log"
if [[ -n $(git --git-dir="$tmp/remote.git" for-each-ref refs/heads/pilot-backport/pr-125) ]]; then
  echo "Conflict unexpectedly pushed a backport branch"
  exit 1
fi

echo "Pilot label and Git integration tests passed."
