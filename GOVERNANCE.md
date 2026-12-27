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
