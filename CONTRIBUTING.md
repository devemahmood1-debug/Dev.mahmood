# Contributing to `hisn-auth`

## Development Setup

```bash
bun install --frozen-lockfile
bun run lint
bun run test
```

## Security & Quality Requirements

- Never hand-edit `dist-lib/`; always regenerate via `npm run build:lib`.
- Never replace `@noble/*` cryptographic primitives with custom implementations.
- Every security fix must ship with a deterministic test proving the failure mode is closed.
- Do not add claims about security certifications or unverified platforms to documentation.
- Run `node scripts/verify-supply-chain.mjs` before opening a pull request.

## Release Policy

1. Follow Semantic Versioning (`0.x.y`: breaking changes bump minor `x`).
2. Update `CHANGELOG.md` and `docs/API_AND_MIGRATION.md` for any API or behavior change.
3. Ensure `npm test`, `npm run lint`, `npm run build`, `bun audit`, and `node scripts/verify-supply-chain.mjs` pass cleanly.
4. Push a signed `vX.Y.Z` tag matching `package.json` version to trigger `.github/workflows/release.yml`, which generates a draft release, CycloneDX SBOM, and SHA-256 checksums.

## Vulnerability Reporting

Please do **not** open public GitHub issues for suspected security vulnerabilities. Follow the Responsible Vulnerability Disclosure instructions in `SECURITY.md`.
