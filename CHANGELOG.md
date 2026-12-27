# Changelog

All notable changes to `hisn-auth` are documented in this file.
This project follows [Semantic Versioning](https://semver.org/) (note: in `0.x.y`, breaking API changes increment the minor version `y`).

## [0.4.0] - 2026-12-26

### Breaking Security Changes
- **`ChallengeStore.consumeIf()` is now mandatory:** Removed the legacy `consume()`-before-verify fallback and two-step `peek()` + `consume()` split to eliminate Challenge DoS and read-then-delete race conditions. `SessionEngine` rejects custom stores lacking `save()` and `consumeIf()` with `HisnError('INVALID_INPUT')`.

### Security Hardening
- `SessionEngine.verifyDeviceProof()`: enforces exact 32-byte challenges, strict canonical Base64URL (`strictBase64UrlToBytes()`), finite positive `ttlSeconds`, safe positive integer `nowSec`, `CAPACITY_EXCEEDED` check before consumption, and post-condition verification against misbehaving custom `ChallengeStore` implementations (ignoring `false`, skipped/double predicate calls, mismatched return metadata, or async Promise returns).
- `MemoryChallengeStore.consumeIf()`: checks strict `=== true` return, preserves entry on throwing predicate, and re-checks entry reference equality before deletion to prevent re-entrant double consumption.
- `src/core/crypto.ts`: added CSPRNG availability guard, `constantTimeEqual()` `Uint8Array` guard, password string check, `verifyTotpCode()` `nowMs` validation, domain-separation input guards, and explicit key/ciphertext length guards in `hybridSign`, `hybridKemEncapsulate`, and `hybridKemDecapsulate`.
- `src/core/storage/file-adapter.ts`: validated `lockTimeoutMs` / `corruptLockGraceMs`, replaced `fs.stat()` with `fs.lstat()` for corrupt lockfile checks, and handled stale corrupt `.lock.breaking` guard files safely.
- `src/core/validation.ts`: tightened `usedDeviceChallenges` expiry entries to positive safe integers and validated `nowSec` in `pruneUsedDeviceChallenges()`.
- `src/core/audit/audit-engine.ts`: extended redaction fields (`cookie`, `set-cookie`, `session_id`, `csrf_token`, `x-auth-token`, `totp_code`, `device_challenge`, `device_proof`, `ed25519_sig`, `mldsa87_sig`) and linear-time escaped-quote regex handling.

### Tests, Supply Chain & Governance
- Added unified `package.json` scripts: `test`, `test:selftest`, `test:vectors`, `test:integration`, `test:adversarial`, `test:bench`, `verify:supply-chain`, and `"engines": { "node": ">=20.0.0" }`.
- Added `tests/vectors.mjs` (RFC 6238, RFC 8032, RFC 8452, RFC 5869, FIPS 203/204 checks & negative guards).
- Expanded `tests/adversarial.mjs` to 18 suites covering all DeviceProof edge cases and custom `ChallengeStore` contract enforcement.
- Added `scripts/verify-supply-chain.mjs` (CycloneDX 1.5 SBOM, runtime license allowlist, static secret scan, `dist-lib` integrity checks).
- Added `.github/workflows/ci.yml` and `.github/workflows/release.yml` (least-privilege GitHub Actions workflows).
- Added `docs/THREAT_MODEL.md`, `docs/CRYPTOGRAPHY.md`, `docs/STANDARDS_MAPPING.md`, `docs/API_AND_MIGRATION.md`, and `CONTRIBUTING.md`.

## [0.3.0] - 2026-12-26
- Prior modular `HISN 2.0` hardening release (`hisn-vault/v3`, `Hisn.create()` SDK, `PolicyEngine` RBAC+ABAC, signed `claims.mfa`/`deviceId`, `OwnerApprovalToken`, `FileStorageAdapter` & `IndexedDbStorageAdapter` hardening, 46-test `selftest`).
