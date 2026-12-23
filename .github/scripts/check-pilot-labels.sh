#!/usr/bin/env bash
set -euo pipefail

: "${LABELS:?}"
backport=$(jq '[.[] | select(. == "backport-develop")] | length' <<< "$LABELS")
sit_only=$(jq '[.[] | select(. == "sit-only")] | length' <<< "$LABELS")
security=$(jq '[.[] | select(. == "security")] | length' <<< "$LABELS")
if (( security > 0 && sit_only == 0 )); then
  echo "::error::The security label must be paired with sit-only."
  exit 1
fi
if (( backport > 0 && (sit_only > 0 || security > 0) )); then
  echo "::error::backport-develop cannot be combined with sit-only or security."
  exit 1
fi
if (( backport == 0 && sit_only == 0 )); then
  echo "::error::Choose either backport-develop or sit-only."
  exit 1
fi
