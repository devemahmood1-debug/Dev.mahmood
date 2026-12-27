# External Audit Readiness Plan — `hisn-auth` v0.4.0

This document defines the recommended scope for an independent third-party security assessment. **No external audit has been performed yet.**

## Recommended Audit Scope

1. **Cryptographic Composition & Protocol Review (`src/core/crypto.ts`, `keys/key-manager.ts`, `vault/vault-engine.ts`):**
   - Hybrid signature verification semantics (`Ed25519 + ML-DSA-87`).
   - Hybrid KEM combiner (`X25519 + ML-KEM-1024`) and domain separation in `HKDF-SHA512`.
   - Cascade AEAD framing, AAD binding, nonce generation, and error oracle resistance.
   - Review of `@noble/post-quantum` version & upstream advisories.
2. **Authentication & Replay Defenses (`session-engine.ts`, `totp-engine.ts`):**
   - Atomic `ChallengeStore.consumeIf()` contract and cross-instance `usedDeviceChallenges` persistence.
   - Timing side-channel exposure in login, recovery, and lockout flows.
   - `tokenVersion` invalidation completeness across password change, MFA toggle, role change, and device revocation.
3. **Authorization & Policy Isolation (`policy-engine.ts`, `permission-engine.ts`):**
   - 4-step deny-override evaluation order, wildcard matching, and `OwnerApprovalToken` single-use binding.
4. **Storage & Integrity (`file-adapter.ts`, `indexeddb-adapter.ts`, `audit-engine.ts`, `integrity-engine.ts`, `validation.ts`):**
   - Symlink/TOCTOU risks, lockfile recovery race conditions, atomic writes on POSIX/Windows, UTF-8 byte caps, and schema fuzzing.
   - Audit chain verification, checkpoint anchoring, and redaction bypass testing.
5. **CLI & Supply Chain (`cli.ts`, `scripts/verify-supply-chain.mjs`, `.github/workflows/`):**
   - Secret leakage via argv/logs/errors, path confinement, workflow permissions, and release provenance.

## Readiness Artifacts Available for Auditors

- Complete source code & compiled `dist-lib` (TypeScript declarations included)
- `docs/THREAT_MODEL.md`, `docs/CRYPTOGRAPHY.md`, `docs/STANDARDS_MAPPING.md`, `docs/SECURITY_LIMITATIONS.md`
- Reproducible test suites: `selftest`, `vectors` (including RFC 6238, 7748, 8032, 8452, 5869, 9106, FIPS 203/204 checks), `integration`, `adversarial`, `fuzz` (fixed seed)
- CycloneDX 1.5 SBOM generated via `node scripts/verify-supply-chain.mjs --sbom <path>`
