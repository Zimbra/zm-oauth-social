# SIT backport pilot

This pilot is restricted to the test branches. Do not merge this workflow into
`develop` or `sit-10.1`.

The workflow is installed by a PR targeting `feature/ZCICD-258-sit-10.1`.
It validates labels on PR activity and listens for pushes to that test SIT
branch. After a squash-merged PR creates a push, it asks GitHub which merged PR
is associated with that exact commit, then applies the label rules. Direct
pushes without an associated merged PR are skipped. The bot creates backport
PRs against `feature-ZCICD-258-develop` only; it never targets the production
`sit-10.1` or `develop` branches, and it never merges a PR automatically.

An eligible PR must have `backport-develop` and must not have `sit-only` or
`security`. Security PRs must also have `sit-only`. Configure the
`validate-labels` check as required on the test SIT branch. Merge eligible PRs
using **Squash and merge**. The bot verifies that the merge commit has one
parent and its diff exactly matches the complete PR diff. It fails closed if
it cannot verify that condition; handle such cases manually.

## Setup

1. Open a PR for this workflow branch with base
   `feature/ZCICD-258-sit-10.1`. Label the workflow-install PR `sit-only` so
   its merge is not itself backported.
2. Keep the helper scripts in `.github/scripts/` on the test SIT branch.
3. Install an approved GitHub App on this repository with **Contents: read and
   write** and **Pull requests: read and write**. The App must be permitted to
   create pull requests and push pilot branches.
4. Configure the repository Actions variable `SIT_BACKPORT_APP_ID` and secret
   `SIT_BACKPORT_APP_PRIVATE_KEY`. Never commit or log the private key.
5. Require the `validate-labels` check on the test SIT branch, and protect the
   test branch so workflow and helper-script changes receive review.

Create a separate test-ticket branch from the test SIT branch, add harmless
test data, and open a PR to the test SIT branch. Apply a pilot label. Once
merged, review the generated backport PR and its CI before deciding whether to
merge it. Test exclusion labels and a conflicting cherry-pick with separate
PRs.

Direct pushes without an associated merged PR are skipped. Labels are
rechecked before backporting, but they are not an atomic lock; do not change
labels while a backport is running. Failed runs comment on the original PR.
If a branch remains after a failed attempt, inspect and remove it manually
before retrying. Do not grant the App workflow-write permission.

Run local integration tests with `bash .github/tests/test-pilot.sh`. These use
a temporary local Git repository and a stub GitHub CLI; they do not exercise
GitHub Actions or App permissions.
