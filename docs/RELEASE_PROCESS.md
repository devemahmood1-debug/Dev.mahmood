# Release Process — `hisn-auth`

> **Owner Authorization Required:** Releases, version bumps, Git tag signing, and npm publishing are performed **only** with explicit approval from the repository owner.

## Pre-Release Checklist

1. Confirm `main` (or release branch) has green CI across all matrix targets (`.github/workflows/ci.yml`) and CodeQL (`.github/workflows/codeql.yml`).
2. Update `CHANGELOG.md` and `docs/MIGRATION_GUIDE.md` (if any breaking changes exist).
3. Ensure `package.json` `version` matches the target release tag (`vX.Y.Z`).
4. Run locally:
   - `npm run lint`
   - `npm test` (`build:lib`, `selftest`, `vectors`, `integration`, `adversarial`, `fuzz`)
   - `npm run build`
   - `bun audit`
   - `node scripts/verify-supply-chain.mjs --sbom /tmp/hisn.cdx.json`
   - Isolated `npm pack` consumer test (ESM, TypeScript `tsc --noEmit`, CLI `selftest`).
5. Create a **signed** Git tag (`git tag -s vX.Y.Z -m "hisn-auth vX.Y.Z"`) and push to GitHub.
6. Verify `.github/workflows/release.yml` produces:
   - `hisn-auth-X.Y.Z.tgz`
   - `hisn-auth.cdx.json` (CycloneDX 1.5 SBOM)
   - `SHA256SUMS.txt`
   - Build provenance attestation (`actions/attest-build-provenance@v2`)
   - Draft GitHub Release for manual owner inspection before publishing.

## GitHub Repository Settings (Owner Action Required)

These cannot be configured inside source files:
- Branch protection on `main` (require PRs, required status checks, block force-push).
- Required reviewer approval on security-critical paths (`CODEOWNERS`).
- Secret scanning & push protection enabled.
- Dependabot alerts / security updates enabled.
- npm package name ownership & 2FA / Trusted Publishing (OIDC) configured.
