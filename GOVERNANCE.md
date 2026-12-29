# Project Governance — `hisn-auth`

## Decision-Making Model

`hisn-auth` currently operates as a maintainer-led open-source security library under the MIT license.

- **Maintainers** review pull requests, approve security-sensitive changes, manage releases, and handle private vulnerability disclosures.
- **Security-critical changes** (cryptography, `SessionEngine`, `PolicyEngine`, `PermissionEngine`, `ChallengeStore`, `FileStorageAdapter`, `validateVaultStateSchema`, `audit-engine`, supply chain scripts) require:
  1. Explicit rationale and threat-model impact note in the PR.
  2. Regression/adversarial tests covering the new invariant.
  3. Passing CI checks (`lint`, `build:lib`, `build`, `selftest`, `vectors`, `integration`, `adversarial`, `fuzz`, supply-chain verification).
- **Breaking API or vault schema changes** require a documented migration guide in `docs/MIGRATION_GUIDE.md` and a version bump approved by the repository owner.
- **Independent Review Policy:** No maintainer may claim third-party audit, FIPS/CMVP validation, or compliance certification without linking verifiable public evidence from an accredited auditor or testing laboratory.

## Maintainer Responsibilities

- Triage bug reports and private security advisories promptly.
- Keep `CHANGELOG.md`, `SECURITY.md`, and `docs/STANDARDS_MAPPING.md` factually accurate.
- Publish releases only via reviewed, signed Git tags and draft release verification (never silently republishing artifacts).

## Required GitHub Repository Settings (Pending Admin Enablement)

Repository maintainers/admins should enable the following settings on `main` (tracked under `HISN-FINDING-029` & `HISN-FINDING-030` — **not verified automatically from this workspace**):

The CODEOWNERS file now covers the core engine, authorization, authentication, cryptography, audit and validation layers; adversarial/fuzz/vector/integration tests; supply-chain workflows and scripts; package/lock metadata; and the Gitleaks allowlist. The repository currently lists one owner. Add at least one independent maintainer/reviewer before enforcing Code Owner review: GitHub does not count a PR author's self-approval as an independent approval.

- Require pull requests before merging (no direct pushes to `main`).
- Require review from **Code Owners** (`.github/CODEOWNERS` currently has 30 patterns covering the core engine, public types/schema, cryptography, authentication, authorization, integrity, storage, audit, validation, security tests, CI/release workflows, supply-chain and package-content verification scripts, package/lock metadata, README and changelog, security documentation, and the exact Gitleaks allowlist).
- Require passing CI status checks across **Ubuntu, Windows, and macOS × Node.js 22, 24, and 26** plus `Dependency Review` and `CodeQL`.
- Require signed commits and signed annotated release tags (`RELEASE_ALLOWED_SIGNERS` configured in GitHub Secrets/Variables; `release.yml` fails closed without it).
- Block force pushes and branch deletions on `main`.
- Enable GitHub Secret Scanning, Push Protection, Dependency Graph, and Dependabot alerts.
