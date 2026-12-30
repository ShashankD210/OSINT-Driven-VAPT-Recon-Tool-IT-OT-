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
