# SIT backport pilot

This pilot is restricted to pull requests targeting `feature/ZCICD-258-sit-10.1`.
It creates backport PRs against `feature-ZCICD-258-develop` only. It never
targets `sit-10.1` or `develop`, and it never automatically merges a PR.

An eligible PR must have `backport-develop` and must not have `sit-only` or
`security`. Security PRs must also have `sit-only`. Configure the
`validate-labels` check as required on the test SIT branch; workflow checks
alone do not prevent merging. Merge eligible PRs using **Squash and merge**.
The bot verifies that the merge commit has one parent and its diff exactly
matches the complete PR diff. It fails closed if it cannot verify that
condition, including when unrelated changes to the base cause diff context to
differ. Handle such cases manually.

## Setup

1. Push both test branches, including this workflow on the test SIT branch.
2. Install an approved GitHub App on this repository with **Contents: read and
   write** and **Pull requests: read and write**. The App must be permitted to
   create pull requests and push pilot branches. Use only a trusted App.
3. Configure the repository Actions variable `SIT_BACKPORT_APP_ID` and secret
   `SIT_BACKPORT_APP_PRIVATE_KEY`. Do not put the private key in the repository
   or logs.
4. Ensure GitHub Actions is enabled, and require the `validate-labels` check on
   the test SIT branch. Do not enable this pilot on production branches.
   Protect the test SIT branch against unreviewed changes and restrict who can
   modify the workflow and its scripts: the `pull_request_target` workflow
   runs trusted base-branch code with access to the App secret.

Create a separate test ticket branch from the test SIT branch, add harmless
test data, and open a PR to the test SIT branch. Apply a pilot label and squash
merge it. Check the resulting bot PR and its CI before manually deciding
whether to merge it. Test exclusion labels and a conflicting cherry-pick in
separate PRs. Excluded PRs must not produce bot PRs.

The workflow runs on a PR merge event, not arbitrary direct pushes: direct
pushes have no reliable PR labels. It rechecks labels before backporting, but
labels are not an atomic lock; do not change labels while a backport is
running. A failed workflow comments on the original PR. If a branch already
exists after a failed attempt, inspect and clean it up manually before retrying.
Failure to create a PR can leave a pilot branch behind. The App must not be
given workflow-write permission; PRs that change workflows may require manual
handling.

Run the local label and Git integration tests with
`bash .github/tests/test-pilot.sh`. These tests use a temporary local Git
repository and a stub GitHub CLI; they do not exercise GitHub Actions or App
permissions.

---

test bot changes