# Security Audit Readiness & Findings Register — `hisn-auth` v0.4.0

> **Status:** Pre-`1.0.0` engineering hardening complete in workspace. **No independent third-party cryptographic or application security audit has been performed yet**, and this project holds **no FIPS, SOC 2, ISO 27001, Common Criteria, or SLSA level certifications**.

This document is the single authoritative entry point for independent auditors and institutional reviewers. It consolidates scope, trust boundaries, assumptions, residual risks, known limitations, questions for auditors, and the **Security Findings Register**.

---

## 1. Audit Scope

| Area | Primary Files | Security Properties |
| --- | --- | --- |
| Cryptographic Core | `src/core/crypto.ts`, `src/core/keys/key-manager.ts`, `src/core/vault/vault-engine.ts` | Argon2id (`RFC 9106`), HKDF-SHA512 (`RFC 5869`), cascade AEAD (`AES-256-GCM-SIV` + `XChaCha20-Poly1305`), hybrid signatures (`Ed25519 + ML-DSA-87`), hybrid KEM (`X25519 + ML-KEM-1024`), canonical Base64URL, CSPRNG guards |
| Authentication & Sessions | `src/core/authentication/session-engine.ts`, `src/core/authentication/totp-engine.ts` | TOTP (`RFC 6238`) replay protection inside encrypted payload, atomic `ChallengeStore.consumeIf()`, signed `claims.mfa` / `claims.deviceId`, `tokenVersion` revocation |
| Authorization | `src/core/authorization/policy-engine.ts`, `src/core/authorization/permission-engine.ts` | 4-step deny-override `RBAC + ABAC`, wildcard validation, strict ISO-8601 `expiresAt`, single-use `OwnerApprovalToken` (`hisn-approval/v1`) |
| Storage & Integrity | `src/core/storage/{file-adapter,indexeddb-adapter,storage-interface}.ts`, `src/core/integrity/integrity-engine.ts`, `src/core/audit/audit-engine.ts`, `src/core/validation.ts` | Cross-platform path confinement, symlink/TOCTOU checks, atomic write+rename, PID lockfiles, `16 MiB` UTF-8 caps, schema validation, signed audit chain & redaction |
| Engine, SDK & CLI | `src/core/engine.ts`, `src/core/sdk.ts`, `src/core/health.ts`, `cli.ts` | Unified `authenticateAndUnlock()`, backup/restore/rollback controls, prototype-key defenses, secret-free CLI flags |
| Supply Chain & CI | `package.json`, `scripts/verify-supply-chain.mjs`, `scripts/coverage.mjs`, `.github/` | Runtime deps restricted to 4 `@noble/*` packages (0 transitive), CycloneDX 1.5 SBOM, Dependabot, OS/Node matrix |

---

## 2. Trust Boundaries & Assumptions

1. **Host OS / Runtime Integrity:** If an attacker controls the host OS kernel, Node.js binary, browser extensions, or memory space, local zero-knowledge cryptography cannot protect plaintext secrets while unlocked.
2. **External Rollback Anchors:** A local vault file alone cannot stop an attacker with full disk write permission from replacing `vault.json` with an older cryptographically valid snapshot. Host applications **must** persist `expectedRootFingerprint`, `minManifestVersion`, and `externalCheckpoint` outside the vault file.
3. **Custom Storage & ChallengeStore:** Consumers supplying custom `StorageAdapter` or `ChallengeStore` implementations are responsible for honoring atomicity, durability, and the synchronous `consumeIf(digest, nowSec, predicate)` contract.
4. **JavaScript Memory Lifecycle:** `Uint8Array` buffers are zeroized with `.fill(0)` in `finally` blocks, but immutable JS `string` values (passwords, secrets, tokens) remain under garbage-collector control.
5. **Post-Quantum Maturity:** `@noble/post-quantum` (`0.8.1`) is newer than the classical `@noble/*` packages and has less long-term independent audit history; all signatures and KEM operations therefore strictly enforce hybrid classical + PQ security.

---

## 3. Security Findings Register

| ID | Severity | Affected Component | Evidence | Reproduction Steps | Impact | Remediation | Regression Test | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `HISN-001` | **P0 (Blocker)** | `src/core/storage/file-adapter.ts` (`constructor`, `assertRealPathConfined`) | On `windows-latest` CI, `os.tmpdir()` returns an 8.3 short path (`RUNNER~1`). When `baseDir` (`mp-vault`) does not yet exist, `fs.realpath(this.baseDir)` threw `ENOENT` and fell back to the short path while `fs.realpath()` on an existing parent of `targetPath` expanded it to `runneradmin`, causing `startsWith()` to reject valid paths. | Run `FileStorageAdapter` with a non-existent `baseDir` under a symlink/8.3 alias parent (e.g., GitHub Actions `windows-latest` Node 20/22/24). | Multi-process file storage & vault init fail completely on Windows temp paths. | Added exported `normalizeExtendedPathPrefix()`, `isPathWithinBase()` (platform-aware `win32`/`posix`, case-insensitive & cross-drive/UNC-safe on `win32`), and `resolveNearestRealPath()` used for **both** `baseDir` and `targetPath`. No confinement weakening or bypasses. | `tests/integration.mjs` #8 (simulated alias symlink + `win32`/`posix` matrix). Live Windows CI re-run pending push. | **Fixed in code; Windows CI verification pending** |
| `HISN-002` | **P0 (Blocker)** | `tests/integration.mjs` (multi-process worker script) | Lines 238–239 concatenated `'file://' + path.resolve(...)` instead of `pathToFileURL(...)`, producing invalid `file://D:\...` ESM import URLs on Windows. | Execute `node tests/integration.mjs` on Windows. | Multi-process integration test worker fails module import on Windows. | Replaced string concatenation with `pathToFileURL(path.resolve(...)).href`. | `tests/integration.mjs` #4. Live Windows CI re-run pending push. | **Fixed in code; Windows CI verification pending** |
| `HISN-003` | **P0 (Resolved)** | `src/core/authentication/session-engine.ts` (`verifyDeviceProof`) | Legacy `ChallengeStore` fallback called `consume()` before Ed25519 signature verification and allowed non-atomic `peek()` + `consume()` races. | Submit invalid Ed25519 signature for a legitimate pending challenge. | Challenge DoS / race condition allowing double consumption or burning valid challenges. | Removed legacy fallback; made atomic `ChallengeStore.consumeIf(digest, nowSec, predicate)` mandatory with post-condition checks against misbehaving custom stores and exact 32-byte canonical Base64URL challenges. | `tests/adversarial.mjs` #9–#18 | **Fixed & Verified** |
| `HISN-004` | **P1 (Resolved)** | `src/core/authorization/{permission-engine,policy-engine}.ts` | Non-finite/invalid `ttlSeconds`, `nowSec`/`iat`/`exp`, and unvalidated `expiresAt` date strings could weaken policy/token time checks; non-canonical Base64URL decoded signatures. | Pass `NaN`/`Infinity` timestamps or malformed `expiresAt` on expiring `deny` rules. | Potential bypass of expiring `deny` rules or unexpected token lifetime errors. | Added finite/safe-integer guards, strict ISO-8601 `expiresAt` check, and `strictBase64UrlToBytes()` in `try/catch`. | `tests/fuzz.mjs`, `tests/adversarial.mjs` #3 | **Fixed & Verified** |
| `HISN-005` | **P1 (Resolved)** | `cli.ts`, `src/core/storage/indexeddb-adapter.ts`, `src/core/audit/audit-engine.ts`, `src/core/health.ts` | Prototype-key CLI flags, UTF-16 vs UTF-8 `16 MiB` cap mismatch, double `JSON.stringify` in IDB write, unguarded `base64UrlToBytes`/`hybridVerify` in audit verification, missing `Object.hasOwn` guards. | Fuzz CLI flags (`__proto__`), write multibyte UTF-8 payloads near `16 MiB`, or verify corrupted audit entries. | Prototype pollution risk, oversized UTF-8 writes bypassing limit, unhandled decode exceptions. | Null-prototype `flags` map, fail-closed CLI option parsing, `TextEncoder` UTF-8 byte caps, `try/catch` guards in audit verification, `Object.hasOwn` checks. | `tests/fuzz.mjs`, `tests/integration.mjs` #5–#6, `tests/adversarial.mjs` #16 | **Fixed & Verified** |
| `HISN-006` | **P2 (Fixed)** | `src/core/storage/file-adapter.ts` (`write`) | `write()` verified parent realpath confinement before `rename()`, but did not explicitly check `lstat(this.filePath).isSymbolicLink()` symmetrically with `read()`/`clear()`. | Place a symlink at `vault.json` inside the allowed base dir and invoke `write()`. | Could replace a symlink entry rather than failing closed like `read()`/`clear()`. | Added explicit `lstat(this.filePath)` symlink rejection before `fs.rename(tmpPath, this.filePath)`. | `tests/integration.mjs` #8 | **Fixed & Verified** |
| `HISN-007` | **P2 (Fixed)** | `src/core/crypto.ts` (`base64UrlToBytes`) | Lengths with `input.length % 4 === 1` reached `atob()`, throwing `DOMException` rather than `HisnError('CRYPTO_INTEGRITY')`. | Call `base64UrlToBytes('a')`. | Inconsistent error surface for malformed encodings. | Added explicit `input.length % 4 === 1` guard throwing `HisnError('CRYPTO_INTEGRITY')`. | `tests/vectors.mjs` #6 | **Fixed & Verified** |
| `HISN-008` | **P2 (Fixed)** | `src/core/vault/vault-engine.ts` (`unsealForAccount`) | Decoded `ephemeralX25519Public` and `mlKem1024Ciphertext` via non-canonical `base64UrlToBytes()`. | Alter unused trailing Base64URL bits of `ephemeralX25519Public`. | Malleable Base64URL representation accepted for sealed bundles. | Switched to `strictBase64UrlToBytes()` inside `try/catch` with buffer zeroization in `finally`. | `tests/adversarial.mjs` #21 | **Fixed & Verified** |
| `HISN-009` | **P2 (Documented / Planned v2)** | `src/core/crypto.ts` (`hybridKemEncapsulate` / `hybridKemDecapsulate`) | `hisn-pq-sealed/v1` derives HKDF salt from `SHA-512(ephemeralX25519Public)` without mixing `mlKem1024Ciphertext` or recipient static public keys (`recipientX25519Public`, `recipientMlKem1024Public`) into the KDF transcript. | Code inspection (`src/core/crypto.ts` lines 485–534). | Does not break confidentiality under standard honest-key assumptions (inner AEAD binds `pq-seal:<recipientId>`), but falls short of full RFC/X-Wing ciphertext-transcript binding (IND-CCA2 defense-in-depth). | Preserved `hisn-pq-sealed/v1` for backward compatibility; documented clearly in `docs/CRYPTOGRAPHY.md` with recommendation to introduce `hisn-pq-sealed/v2` full transcript binding (`SHA-512(ephX || ctKEM || pkX || pkKEM)`) before `1.0.0`. | N/A (protocol design note) | **Accepted for `0.4.0` / Planned `v2`** |
| `HISN-010` | **P2 (Open — Owner Action)** | `.github/workflows/{ci,codeql,release}.yml` | Workflows reference mutable upstream version tags (`@v4`, `@v3`, `@v2`) rather than pinned full 40-char commit SHAs. | `grep -n "uses:" .github/workflows/*.yml`. | Upstream tag compromise could inject code into CI or release builds. | Added `.github/dependabot.yml` for weekly `github-actions` + `npm` updates. **Cannot safely fabricate commit SHAs offline** — repository owner must pin exact verified SHAs via GitHub/Pinact/Renovate. | Manual workflow audit | **Open (Owner Action)** |
| `HISN-011` | **P2 (Open — Environment)** | Workspace / Repo Governance | Workspace lacks `.git` history, live Windows/macOS runners, Node 20/24 runtimes, and external NIST ACVP golden hex test files for ML-KEM-1024 / ML-DSA-87. | Runtime check (`node -v`, `uname`). | Cannot claim live cross-OS CI pass, signed commits/tags, or full ACVP compliance inside this workspace. | Added `scripts/coverage.mjs`, `tests/vectors.mjs` deterministic PQ seed checks, and full GitHub matrix in `ci.yml`. Owner must push, verify all 9 matrix legs, and configure branch protection + signed commits. | `.github/workflows/ci.yml` | **Open (CI Verification Pending)** |
| `HISN-012` | **P2 (Fixed)** | `src/core/engine.ts` (`importBackup`) | `await this.storage.write(restored)` sat inside the decrypt/parse `try/catch`, converting real storage I/O failures into `HisnError('BACKUP_INVALID', ...)`. | Trigger a write error during an authorized `importBackup()`. | Misleads operators into thinking a valid backup is corrupt/wrong passphrase instead of surfacing the storage failure; delayed buffer zeroization until after write. | Moved `await this.storage.write(restoredToWrite)` outside the decrypt/parse `try/catch` (after `finally` zeroizes plaintext & derived keys). | `tests/adversarial.mjs` #23(f) | **Fixed & Verified** |

---

## 4. Key Questions for an Independent Auditor

1. **Hybrid KEM Combiner (`hisn-pq-sealed/v1` → `v2`):** Evaluate migration timeline and exact transcript binding (e.g. X-Wing / IETF hybrid KEM combiner draft) relative to `@noble/post-quantum` API stability.
2. **File-System TOCTOU on Windows/POSIX:** Review `FileStorageAdapter.write()` (`lstat` → `rename`) and `acquireLock()` (`'wx'` + `.lock.breaking` stale-lock recovery) for subtle cross-process races, Windows directory junctions, or NTFS oplock/antivirus `EPERM`/`EBUSY` edge cases.
3. **Timing Side Channels:** Assess `login()`, `recoverAccount()`, and `unwrapDekWithPassword()` observable timing differences (unknown user vs wrong password vs locked account).
4. **Canonical Encoding Completeness:** Verify whether any remaining callers of `base64UrlToBytes()` (for keys, salts, nonces, ciphertexts, signatures) should migrate to `strictBase64UrlToBytes()` without breaking existing `hisn-vault/v3` data.
5. **Audit Checkpoint Anchoring:** Review `AuditEngine` / `IntegrityEngine` behavior when an attacker appends valid un-signed non-critical audit entries after the last `auditCheckpoint` (`unanchoredTailCount`).
6. **Dependency Maturity:** Assess `@noble/post-quantum@0.8.1` release notes, known advisories, and upgrade cadence before freezing `1.0.0`.

---

## 5. Blockers Before Declaring `1.0.0`

1. Green GitHub Actions matrix across **Ubuntu, Windows, and macOS × Node.js 20, 22, and 24** (specifically confirming `HISN-001` & `HISN-002` pass live on `windows-latest`).
2. Commit-SHA pinning of all GitHub Actions in `.github/workflows/*.yml` + branch protection, required status checks, and signed commits/tags enabled on GitHub.
3. Independent third-party security & cryptography audit covering Section 1 and resolving all High/Medium findings.
4. Real multi-browser E2E testing for `IndexedDbStorageAdapter` (Chrome, Firefox, Safari) including Web Locks multi-tab contention.
5. Decision on `hisn-pq-sealed/v2` full-transcript hybrid KEM combiner and adding official NIST ACVP golden test vectors for `ML-KEM-1024` / `ML-DSA-87`.
6. Termux (Android) manual validation if officially supported.

---

## 6. Related Documentation

- `docs/THREAT_MODEL.md` — Threat actors, assets, attack paths, and defenses
- `docs/CRYPTOGRAPHY.md` — Parameters, key separation, KAT coverage, and hybrid KEM analysis
- `docs/STANDARDS_MAPPING.md` — Standards alignment and explicit gaps
- `docs/PLATFORM_COMPATIBILITY.md` — Verified vs pending runtime matrix
- `docs/SECURITY_LIMITATIONS.md` — Explicit architectural boundaries
- `docs/RELEASE_PROCESS.md` — Packaging, SBOM, and provenance steps
