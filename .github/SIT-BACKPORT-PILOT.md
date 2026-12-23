# SIT backport pilot

The workflow in this directory is intentionally stored on the repository's
default branch because `pull_request_target` uses the default-branch workflow.
Its trigger is restricted to pull requests targeting
`feature/ZCICD-258-sit-10.1`. The helper scripts are checked out from that
trusted test SIT branch. The bot creates backport PRs against
`feature-ZCICD-258-develop` only; it never targets the production `sit-10.1` or
`develop` branches, and it never merges a PR automatically.

An eligible PR must have `backport-develop` and must not have `sit-only` or
`security`. Security PRs must also have `sit-only`. Merge eligible PRs using
**Squash and merge**. The bot verifies that the merge commit has one parent and
its diff exactly matches the complete PR diff. It fails closed if it cannot
verify that condition; handle such cases manually.

## Setup

1. Keep the helper scripts in `.github/scripts/` on the test SIT branch.
2. Install an approved GitHub App on this repository with **Contents: read and
   write** and **Pull requests: read and write**. The App must be permitted to
   create pull requests and push pilot branches.
3. Configure the repository Actions variable `SIT_BACKPORT_APP_ID` and secret
   `SIT_BACKPORT_APP_PRIVATE_KEY`. Never commit or log the private key.
4. Require the `validate-labels` check on the test SIT branch. Protect that
   branch and restrict who can modify its helper scripts: the trusted
   `pull_request_target` workflow checks out and executes scripts from the
   test SIT branch.

Use a separate test-ticket branch from the test SIT branch, add harmless test
data, and open a PR to the test SIT branch. Apply a pilot label. Once merged,
review the generated backport PR and its CI before deciding whether to merge
it. Test exclusion labels and a conflicting cherry-pick with separate PRs.

Direct pushes are not backported because they have no PR labels. Labels are
rechecked before backporting, but they are not an atomic lock; do not change
labels while a backport is running. Failed runs comment on the original PR.
If a branch remains after a failed attempt, inspect and remove it manually
before retrying. Do not grant the App workflow-write permission.
