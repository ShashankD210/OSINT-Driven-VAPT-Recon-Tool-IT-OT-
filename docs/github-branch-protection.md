# GitHub branch protection baseline

This repository uses the active `DGTS` ruleset as a baseline. The ruleset currently blocks branch deletion and non-fast-forward updates. Those protections do not, by themselves, require pull requests, approvals, or successful CI checks.

## Recommended `main` ruleset

In **Settings → Rules → Rulesets**, edit the existing `DGTS` ruleset rather than creating a second overlapping ruleset.

- **Target:** branch; include `refs/heads/main` (or retain `~ALL` if the policy is intentionally meant to cover every branch).
- **Enforcement:** Active.
- **Keep enabled:** Restrict deletions; Block force pushes.
- **Require a pull request before merging:** enabled.
- **Require approvals:** 1 approval from someone other than the pull-request author. This requires at least one independent collaborator with write access; if the repository is operated by one person, add a trusted reviewer before enabling this requirement.
- **Dismiss stale approvals:** enabled.
- **Require conversation resolution:** enabled.
- **Require status checks:** enabled, with strict/up-to-date branches.

### Required status checks

Select these exact check names from recent successful pull-request runs:

**Python CI**
- `test (3.11)`
- `test (3.12)`
- `test (3.13)`

**Security checks**
- `Python dependency vulnerability audit`
- `Git history secret scan`

**Supply-chain security**
- `Resolve and verify hash-locked dependencies`
- `Tests (Python 3.11)`
- `Tests (Python 3.12)`
- `Tests (Python 3.13)`
- `Audit the complete locked dependency graph`
- `Validate reproducible CycloneDX SBOM format`

Do not require `Commit regenerated lock on the feature branch` (it is intentionally skipped on pull requests) or `Generate CycloneDX SBOM and signed attestations` (it runs only on pushes to `main`).

## Operational notes

- Keep squash merging enabled; consider disabling merge commits to preserve a linear history.
- Do not enable a required code-owner review until a suitable independent code owner is configured in `.github/CODEOWNERS`.
- Avoid allowing routine bypasses. If an emergency bypass is necessary, document and audit it.
- After saving the ruleset, open a test pull request and verify that merging is blocked until all required checks and approval requirements are satisfied.

## Why this is a settings change

GitHub rulesets are repository-level settings, not files in the Git tree. This document records the recommended configuration, but adding or committing this file does **not** activate those additional controls. A repository administrator must apply the settings in GitHub's Rulesets UI (or through an administration-capable API integration).


## Branch reconciliation audit — 2026-12-30

The following inventory was checked against `main` at
`793e25cf1d29e53aeb3b2bd262c04960d35d1da0`. Ahead/behind counts are a
point-in-time comparison, not an instruction to merge or delete a branch.

| Branch | Ahead | Behind | Recommended handling |
|---|---:|---:|---|
| `ci/artifact-actions-node24` | 1 | 3 | Review the workflow change and rebase/port only if still needed. |
| `dependabot/github_actions/actions/checkout-7` | 1 | 11 | Review the workflow change; do not merge the stale branch as-is. |
| `dependabot/github_actions/actions/setup-python-7` | 0 | 0 | Already identical to `main`; candidate for later cleanup. |
| `dependabot/github_actions/gitleaks/gitleaks-action-3` | 0 | 0 | Already identical to `main`; candidate for later cleanup. |
| `dependabot/pip/cryptography-51.0.1` | 1 | 11 | Review the lockfile change; do not merge the stale branch as-is. |
| `dependabot/pip/reportlab-5.2.0` | 1 | 11 | Review the lockfile change; do not merge the stale branch as-is. |
| `fix/sbom-attestation-format` | 3 | 6 | Review the workflow changes against the current supply-chain workflow. |
| `hardening/branch-protection-guidance` | 1 | 2 | Review the documentation change and port only if it adds current guidance. |
| `hardening/repo-baseline` | 0 | 0 | Already identical to `main`; candidate for later cleanup. |
| `maintenance/dependency-and-action-refresh` | 7 | 4 | Review dependency and workflow changes as a separate proposal. |
| `maintenance/test-pillow-waiver-guard` | 1 | 1 | Compare its test against the merged test before any action. |
| `security/pillow-cve-waiver-guard` | 4 | 5 | Review the guard and workflow changes against the merged implementation. |
| `supply-chain/dependency-and-action-refresh` | 6 | 4 | Review dependency and workflow changes as a separate proposal. |
| `supply-chain/lock-sbom-attestations` | 11 | 7 | Review README, dependency, and workflow changes as a separate proposal. |

### Safe reconciliation procedure

1. Re-fetch the branch head and compare it with the current `main` immediately
   before acting; this table may be stale.
2. For an identical branch, confirm that no pull request or automation still
   depends on it before requesting deletion. The active repository ruleset
   currently blocks branch deletion, so an administrator must adjust the
   policy before cleanup can succeed.
3. For a branch with unique commits, inspect every changed file and its commit
   history. Port only changes that remain necessary onto a fresh branch from
   current `main`, then open a pull request and run the full required checks.
4. Treat a `diverged` comparison as a review requirement, not proof of a
   textual merge conflict. Resolve conflicts in a new proposal branch; never
   force-push or overwrite the original branch to make the counts disappear.
5. Close or delete obsolete branches only after confirming their unique work
   has been merged, superseded, or explicitly rejected.

At this audit, four branches were identical to `main`; ten branches had unique
commits and were ahead/behind. No open pull requests existed. No unique branch
was merged or deleted as part of this audit because the changes require
individual review and the active deletion rule prevents routine cleanup.
