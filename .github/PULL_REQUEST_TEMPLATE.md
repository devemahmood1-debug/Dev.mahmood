## Summary

<!-- Briefly describe the change and why it is needed. -->

## Type of Change

- [ ] Bug fix
- [ ] Security hardening
- [ ] New feature (backward compatible)
- [ ] Breaking change (requires migration note in `docs/MIGRATION_GUIDE.md`)
- [ ] Documentation / Tests / CI

## Security Checklist

- [ ] No custom cryptographic primitives added (`@noble/*` only).
- [ ] No secrets, tokens, vault files, or private keys committed.
- [ ] Untrusted inputs validated (canonical encoding, finite numeric bounds, prototype keys blocked).
- [ ] Regression/negative tests added for any security or bug fix.
- [ ] `docs/STANDARDS_MAPPING.md` / `SECURITY.md` remain strictly truthful (no unverified audit/certification claims).

## Verification Output

- [ ] `npm run lint`
- [ ] `npm test` (`build:lib`, `selftest`, `vectors`, `integration`, `adversarial`, `fuzz`)
- [ ] `npm run build`
- [ ] `node scripts/verify-supply-chain.mjs`
