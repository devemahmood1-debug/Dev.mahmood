# Changelog

All notable changes to `hisn-auth` are documented in this file.
This project follows [Semantic Versioning](https://semver.org/) (note: in `0.x.y`, breaking API changes increment the minor version `y`).

## [Unreleased] (target package version: `0.5.0`)

### Breaking Security Changes
- Removed standalone `HisnCore.addPolicy()` / `removePolicy()` mutators. Initial ABAC policies must be supplied to `HisnCore.init({ policies })`, which validates and applies them atomically with creation of an empty vault. Existing and legacy vaults must use root-owner-authenticated `persistPolicies()`.
- `HisnCore.listPolicies(sessionToken)` now requires a verified session with `audit:read`; unauthenticated policy introspection is removed.
- Froze the exported RBAC matrix, Argon2id KDF profiles/limits, and cryptographic length constants at runtime; exposed readonly TypeScript types to prevent same-process mutation of security defaults.
- Replaced mutable exported Sets for mandatory audit signatures and forbidden identity keys with closure-backed immutable `ReadonlySet` views; made username/device RegExp implementation details module-private.

### Security Hardening
- Prevented policy bootstrap injection into initialized vaults, including legacy vaults without a signed `policyConfig`.
- Made initial ABAC policy bootstrap durable atomically with first root-owner registration: the new root owner's hybrid keys sign the policy snapshot and `POLICY_CONFIG_UPDATED` audit event in the same locked vault write.
- Persisted a hash-checked pending ABAC bootstrap descriptor in pristine v3 vaults so independent core instances sharing storage rehydrate identical initial policies; conflicting configs and malformed descriptors fail closed, while each live core detects descriptor replacement/deletion after observing it. The pre-owner hash is not an external trust anchor.
- Bound the default Vite development server to loopback (`127.0.0.1`); retained `dev:studio` as the explicit network-reachable preview mode.
- Added adversarial regression coverage for fresh-vault bootstrap, atomic root-owner policy signing, existing/legacy vault rejection, SDK bootstrap, policy persistence across reload, authenticated policy inspection, idempotent SDK reopen with an identical signed policy set, and rejection of mismatches without storage mutation.
- Serialized `verifyToken`, permission evaluation, and protected account/policy/audit reads with vault replacement through one storage lock; owner approvals are rechecked and consumed inside that transaction to prevent cross-vault snapshot races.
- Added a deterministic gated-storage adversarial test that attempts `importBackup()` between a protected read's snapshot and authorization, and asserts both lock serialization and cross-vault token rejection.
- Added a pre-enrollment external-configuration pin regression: a new core rejects a rewritten pending policy descriptor when the host re-supplies its expected bootstrap policy list.
- Strengthened npm archive verification to require `package.json` and every declared export/bin target, and to reject additional private-key, database, backup, temporary, test, tooling, and CI artifacts.
- Expanded CodeQL pull-request analysis to stacked and feature-target PRs, not only PRs targeting `main`.
- Documented the downgrade boundary for the optional v3 `policyBootstrap` field: complete first-owner enrollment before using an older reader, and only downgrade to a release that supports signed `policyConfig`.
- Added full-history Gitleaks scanning across fetched refs; ten reviewed `generic-api-key` false positives are allowlisted by exact fingerprint only and documented in `docs/GITLEAKS_ALLOWLIST.md`.
- Pinned 16 third-party GitHub Actions to full commit SHAs and added CI enforcement, expanded 30 CODEOWNERS patterns, and documented the independent-review prerequisite.
- Moved committed `dist-lib` parity verification before the build and added release gates for main-branch ancestry, full-history secret scanning, and pre-build distribution parity.
- Added `CHANGELOG.md`, `docs/MIGRATION_GUIDE.md`, and `docs/API_AND_MIGRATION.md` to the published npm file allowlist; CI and Release now inspect the actual `npm pack --dry-run --json` manifest and fail if required docs/artifacts are missing or forbidden files are present.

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
- **Additional Hardening & Readiness (still `0.4.0`):**
  - Moved UI/build packages (`react`, `react-dom`, `vite`, `tailwindcss`, `@tailwindcss/vite`, `@vitejs/plugin-react`, `lucide-react`) to `devDependencies`; runtime `dependencies` now contain only the 4 `@noble/*` packages.
  - `PermissionEngine`: validated finite positive `ttlSeconds` and safe positive integer `nowSec`/`iat`/`exp`, switched signatures/keys to `strictBase64UrlToBytes()` inside `try/catch`.
  - `PolicyEngine`: enforced strict ISO-8601 `expiresAt` and finite non-negative `nowMs` in `evaluate()` so `NaN` cannot bypass expiring `deny` rules.
  - `MemoryStorageAdapter` & `IndexedDbStorageAdapter`: switched `16 MiB` cap enforcement to UTF-8 byte length, validated `dbName`, and eliminated double `JSON.stringify` on write.
  - `audit-engine.ts`: guarded `base64UrlToBytes`/`hybridVerify` in `verifyAuditLogState()` and validated `nowSec` in `verifyRevocationConsistency()`.
  - `validation.ts`: switched `assertBase64UrlLength`, `validateTokenFormat`, and salt checks to canonical `strictBase64UrlToBytes()` and safe integers.
  - `cli.ts`: null-prototype `flags` map blocking prototype keys, fail-closed validation for `--kdf`/`--suite`/`--ttl`/`--min-manifest-version`, bounded JSON reads (`24 MiB`) with clean parse errors.
  - `health.ts`: guarded `Object.hasOwn` on counter maps.
  - Added **RFC 7748** (X25519) & **RFC 9106** (Argon2id §5.3) KAT vectors to `tests/vectors.mjs`.
  - Added deterministic seeded fuzz/property suite (`tests/fuzz.mjs`), concurrency tests #19–#20 (`tests/adversarial.mjs`), and expanded `tests/benchmark.mjs`.
  - Upgraded `scripts/verify-supply-chain.mjs` (recursive direct + transitive license check, runtime UI package ban, `files` hygiene), `.github/workflows/{ci,codeql,release}.yml` (OS/Node 20-22-24 matrix, dependency review, CodeQL, SLSA provenance attestation).
  - Added governance (`CODE_OF_CONDUCT.md`, `SUPPORT.md`, `GOVERNANCE.md`, PR/issue templates), runnable `examples/`, and full `docs/` suite (`INSTALLATION`, `QUICK_START`, `API_REFERENCE`, `ARCHITECTURE`, `KEY_MANAGEMENT`, `STORAGE_SECURITY`, `BACKUP_AND_RECOVERY`, `PLATFORM_COMPATIBILITY`, `SECURITY_LIMITATIONS`, `RELEASE_PROCESS`, `MIGRATION_GUIDE`, `EXTERNAL_AUDIT_PLAN`).
  - **Windows Path Confinement Fix & Audit Readiness Hardening (still `0.4.0`):**
    - `FileStorageAdapter`: added exported cross-platform `normalizeExtendedPathPrefix()`, `isPathWithinBase()` (`win32`/`posix` semantics, case-insensitive drive/path checks, `\\?\` stripping, cross-drive & UNC root rejection), and `resolveNearestRealPath()` used for **both** `allowedBaseDir` and target paths to eliminate Windows 8.3 short-path (`RUNNER~1` vs `runneradmin`) rejections when `baseDir` does not yet exist. Added explicit `lstat` symlink check on `this.filePath` before `fs.rename()` in `write()`.
    - `tests/integration.mjs`: replaced `'file://' + path.resolve(...)` with `pathToFileURL(...).href` for Windows multi-process workers and added cross-platform Windows/POSIX path confinement + symlinked-parent regression tests.
    - `src/core/crypto.ts`: added `input.length % 4 === 1` guard in `base64UrlToBytes()` throwing `HisnError('CRYPTO_INTEGRITY')`.
    - `src/core/vault/vault-engine.ts`: switched `unsealForAccount()` to `strictBase64UrlToBytes()` for `ephemeralX25519Public` and `mlKem1024Ciphertext` with `try/catch` and `zeroize()`.
    - `tests/vectors.mjs`: added official **`draft-irtf-cfrg-xchacha` Appendix A.3.1** XChaCha20-Poly1305 KAT vector + deterministic FIPS 203/204 seed keygen consistency test.
    - `tests/adversarial.mjs`: added tests #21–#23 covering `KeyManager`, `VaultEngine` strict Base64URL, `IdentityValidator`, and full Backup & Recovery negative matrix (wrong passphrase, non-owner, corruption, schema mismatch, interrupted write, recovery replay, and `minManifestVersion` rollback rejection).
    - Added `scripts/coverage.mjs` (`npm run test:coverage`), `.github/dependabot.yml`, `SECURITY_AUDIT_READINESS.md` (with Security Findings Register `HISN-001`–`HISN-021`), `examples/mfa-recovery-backup.mjs`, and hybrid KEM combiner `v1`→`v2` analysis in `docs/CRYPTOGRAPHY.md`.
  - **Master Security Remediation Pass (still `0.4.0` — pre-`1.0.0`):**
    - P1: Immediate durable flush of encrypted `payload.totpLastStepUsed` before downstream auth checks; signed/persisted `policyConfig` (`persistPolicies()`, optional `requirePolicyConfig`); caller-supplied `externalCheckpoint` / `BackupImportOptions` rollback protection on `importBackup()`.
    - P2: Runtime `VALID_ROLES` check in `setRole()`; pre-write `validateVaultStateSchema()` in `FileStorageAdapter`, `IndexedDbStorageAdapter`, and `MemoryStorageAdapter` (`FileStorageAdapter` preserves confinement-first check and uses `'wx'` `0o600` temp file); `randomBytes()` 64 KiB chunking; strict Base64URL decoding on `CipherEnvelope.ct`; `validateAccountPrivatePayloadSchema()`; explicit `createAuditCheckpoint()` + `anchored`/`latestCheckpointIndex`/`unanchoredTailCount`/`warnings` on `VaultIntegrityResult` and `health.audit`; opt-in transcript-bound `hisn-pq-sealed/v2` with optional hybrid sender auth and unbiased `actorId: null` for unsigned seals.
    - CLI & Tooling: `--totp-env`/`--totp-stdin`, `--owner-totp-env`/`--owner-totp-stdin`, `--token-env`/`--token-stdin`, `--msg-env`/`--msg-stdin`, `--checkpoint`, `--seal-v2`, `O_NOFOLLOW` bounded reads, atomic `wx` `0o600` writes, segment-by-segment symlink checks; removed unused direct `esbuild` devDependency (note: `bun.lock` / hoisted `node_modules/esbuild@0.25.12` awaiting lockfile sync when online); added `dev:local` bound to `127.0.0.1`; enabled `noImplicitOverride` and `useUnknownInCatchVariables` in `tsconfig.lib.json`.
    - Tests: `selftest` `46/46`, `vectors` `13/13`, `integration` `8/8`, `adversarial` `31/31`, `fuzz` `8/8`, V8 line coverage `92.8%`.
  - **Comprehensive 37-Finding Audit Remediation Pass (still `0.4.0` — pre-`1.0.0`):**
    - Mandatory signed `policyConfig` (`signerId`, `ed25519Sig`, `mlDsa87Sig`) + deletion/rollback detection (`observedPolicyVaultIds` / `POLICY_CONFIG_UPDATED`); locked down policy mutation surface (private `HisnCore.policy`, removed `core`/`addPolicy`/`removePolicy` from `HisnPlatform`); deterministic order-independent owner-approval-wins precedence in `PolicyEngine.evaluate()`.
    - Root-owner-authenticated `exportBackup()` (signed `BACKUP_EXPORTED`, `assessPassword(passphrase, 12)` check, KDF profile validation) and `getStateSnapshot()`; `verifyToken()` cross-instance policy sync + pre-consumption lock re-check; missing root owner rejection in `verifyManifestInternal()`; duplicate & archived account ID collision checks; `requirePolicyConfig: true` bootstrap via `persistPolicies()`; strict `minManifestVersion` and `ttlSeconds` validation; strict Base64URL across signature/cert/manifest/salt paths.
    - Two-step `beginTotpEnrollment()` + `confirmTotpEnrollment()` (with fixed `verifyTotpCode(..., -1, nowMs)` arg order) and UI confirmation flow without live code preview; `hisn-pq-sealed/v2` made default (`{ version: 1 }` / `--seal-v1` retained for legacy compatibility) with metadata display in `VaultView`; `localStorage` demo external anchors + fail-closed init error/retry UI; `strict: true` in `tsconfig.json`; `<meta name="referrer" content="no-referrer" />`.
    - Fixed CycloneDX 1.5 scoped npm PURLs + full `dependencies` graph and expanded repo-wide secret scan (`89` files); added function + V8 block-range reporting to `scripts/coverage.mjs`; added signed-tag verification step to `release.yml`.
    - Tests: `selftest` `46/46`, `vectors` `13/13`, `integration` `8/8`, `adversarial` `40/40`, `fuzz` `8/8`, all 3 `examples/*.mjs` passed; `tsc --noEmit` (`strict: true`) clean; `bun audit` 0 vulns; `bun install --frozen-lockfile --dry-run` exit 0; V8 coverage `92.8%` line / `86.6%` fn / `75.5%` V8-block.

## [0.3.0] - 2026-12-26
- Prior modular `HISN 2.0` hardening release (`hisn-vault/v3`, `Hisn.create()` SDK, `PolicyEngine` RBAC+ABAC, signed `claims.mfa`/`deviceId`, `OwnerApprovalToken`, `FileStorageAdapter` & `IndexedDbStorageAdapter` hardening, 46-test `selftest`).
