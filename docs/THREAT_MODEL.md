# Threat Model & Security Architecture — `hisn-auth` v0.4.0

> Scope note: This document describes the real implementation in `src/core/`. It does not claim third-party security certification or protection against out-of-scope compromises.

## 1. Security & Trust Boundaries

1. **Host Application / Caller Boundary:** Host code calls `Hisn.create()`, `HisnCore`, or CLI commands. Untrusted caller-supplied parameters (`username`, `password`, `deviceProof`, `ownerApproval`, `options`, `token`, `backupBundle`) cross this boundary and are validated strictly. Caller-supplied `resource`, `action`, `mfaAuthenticated`, or `deviceId` are **never** trusted for authorization decisions.
2. **Core Cryptographic Engine (`src/core/`):** Manages Argon2id/HKDF derivation, dual-layer AEAD envelopes, hybrid signing (`Ed25519 + ML-DSA-87`), hybrid KEM (`X25519 + ML-KEM-1024`), RBAC/ABAC evaluation, session verification, and audit integrity.
3. **Storage Boundary (`StorageAdapter`):** `FileStorageAdapter` (Node.js) or `IndexedDbStorageAdapter` (Browser) or a host-supplied custom adapter. The vault file on disk or IndexedDB is treated as **adversarially modifiable** (except for confidentiality/integrity of encrypted payloads and signatures verified against root anchors).
4. **External Anchors Boundary (Out-of-Vault):** `expectedRootFingerprint`, `minManifestVersion`, and `externalCheckpoint` **must** be persisted outside the vault file by the host application to defeat whole-file replacement/rollback attacks.
5. **Challenge Store Boundary (`ChallengeStore`):** Holds unconsumed single-use `DeviceProof` challenges. `MemoryChallengeStore` is strictly in-process memory (non-persistent across restarts). Cross-restart replay defense for *consumed* challenges relies on persisting `VaultState.usedDeviceChallenges`.

## 2. Assets & Secrets Inventory

| Asset | Location | Protection |
| --- | --- | --- |
| User password & recovery key | Transient RAM (`Uint8Array` / JS `string`) | Never stored; Argon2id + HKDF-SHA512; `Uint8Array` zeroized in `finally` |
| Data Encryption Key (`DEK`, 32B) | Wrapped in `passwordWrap` & `recoveryWrap` | AEAD envelope (`AES-256-GCM-SIV` + `XChaCha20-Poly1305`) with AAD binding |
| Identity private keys (`Ed25519`, `ML-DSA-87`, `X25519`, `ML-KEM-1024`) | Encrypted `AccountRecord.encryptedPayload` | Protected by `DEK`-derived domain subkeys + `AAD` |
| TOTP secret & `totpLastStepUsed` | Encrypted `AccountRecord.encryptedPayload` | Ignored if tampered in plaintext `record.totp` |
| Trusted device public keys | Encrypted `payload.trustedDevices` | Proof-of-possession required via `DeviceProof` |
| Account KV secrets | Encrypted `payload.secrets` | Isolated per account + core-enforced `PermissionEngine` |
| Session tokens (`hisn1.*`) | Issued to caller | Hybrid-signed (`Ed25519 + ML-DSA-87`), revocable via `revokedTokenIds` / `tokenVersion` |
| Audit log & checkpoints | `state.auditLog` / `state.auditCheckpoint` | SHA-512 hash chain + mandatory hybrid signatures on critical events |

## 3. Attacker Capabilities & Assumptions

- **Assumed In-Scope Attackers:**
  - Unauthenticated caller attempting brute force, fuzzing, malformed inputs, replay, or DoS against challenge/revocation tables.
  - Low-privileged authenticated user (`viewer` / `member`) attempting privilege escalation, confused-deputy resource spoofing, or MFA/device spoofing.
  - Attacker with read/write access to the vault file attempting ciphertext tampering, key substitution, plaintext `totp.enabled` / `totp.lastStepUsed` tampering, audit log rewriting, or partial rollback (when host pins external anchors).
  - Network/MITM observer replaying captured `DeviceProof` or `SessionToken` payloads.
- **Explicit Non-Goals (Out of Scope):**
  - Compromised host OS / root attacker reading live RAM or injecting malicious code into the Node/browser runtime.
  - Guaranteed erasure of immutable JavaScript `string` values from the garbage collector.
  - Whole-file replacement/re-initialization attacks when the host fails to store `expectedRootFingerprint`, `minManifestVersion`, and `externalCheckpoint` outside the vault.
  - Hardware side-channel attacks (power/EM fault injection).

## 4. Attack Matrix (Only Claims Backed by Code & Tests)

| Threat | Mitigation in Code | Verified By |
| --- | --- | --- |
| Replay Attack (`DeviceProof`) | Exact 32B CSPRNG challenge, atomic `consumeIf()`, persisted `state.usedDeviceChallenges` | `adversarial.mjs` (#5, #10, #11, #12) |
| Challenge DoS (invalid sig burns challenge) | Signature & binding verified inside `consumeIf()` predicate **before** deletion; legacy `consume()`-before-verify removed | `adversarial.mjs` (#10, #17, #18) |
| Race Conditions (concurrent login / writes) | `FileStorageAdapter.withLock()` (PID + token + `.lock.breaking`), `MemoryChallengeStore.consumeIf()` pointer re-check, `IndexedDbStorageAdapter` `tx.oncomplete` | `integration.mjs` (#4, #5), `adversarial.mjs` (#8, #11, #18) |
| Auth / MFA / Device Bypass | `claims.mfa` & `claims.deviceId` signed inside session token only; caller overrides ignored | `selftest` (MFA/Device tests), `integration.mjs` (#7) |
| Confused Deputy | `VaultOperationOptions` omits `resource` & `action`; core derives `secret:<key>` | `selftest` (Confused Deputy test) |
| Timing Leaks on Secrets | `constantTimeEqual()` for `authVerifier` & `TOTP` code comparisons | `vectors.mjs` (#6), `src/core/crypto.ts` |
| Key Substitution / Role Tampering | Root-signed `SignedVaultManifest` + member `selfCert` + encrypted payload identity cross-check | `selftest` (manifest/selfCert tests) |
| Downgrade / Rollback | Monotonic `manifest.version` vs external `minManifestVersion`; `auditCheckpoint` vs `externalCheckpoint`; strict `alg: 'argon2id'` | `selftest` (rollback/importBackup tests) |
| Malformed Serialization / Prototype Pollution | Strict schema key allowlists, `__proto__`/`constructor`/`prototype` rejection, strict canonical Base64URL | `adversarial.mjs` (#1, #9), `selftest` |
| Resource Exhaustion (DoS) | `MAX_VAULT_FILE_BYTES` (16 MiB) pre-read `lstat`, `KDF_LIMITS`, `CAPACITY_EXCEEDED` without silent eviction | `integration.mjs` (#2, #6), `adversarial.mjs` (#13) |
| Storage Symlink / Traversal | `FileStorageAdapter` `realpath` confinement + `lstat` on vault, lock, and breaker files | `integration.mjs` (#1), `adversarial.mjs` (#4), `vectors.mjs` (#6) |
| Session Invalidation Gap | `tokenVersion` incremented on `revokeDevice`, `confirmTotpEnrollment`, `disableTotp`, `changePassword`, `recoverAccount`, `setRole` | `selftest`, `adversarial.mjs` (#16, #41) |
| Audit Secret Leakage | Recursive JSON + free-text redaction (`snake_case`/`kebab-case`/`camelCase`, `cookie`, `challenge`, `PEM`, `hisn1.*`, `Bearer`) + export re-redaction | `selftest`, `adversarial.mjs` (#16) |

## 5. Failure Modes & Core Security Invariants

1. **Fail-Closed Default:** Unknown schemas, invalid signatures, full revocation/challenge logs, missing CSPRNG, non-compliant `ChallengeStore` implementations, and storage write errors all throw explicit `HisnError` or propagate errors rather than falling back to insecure behavior.
2. **Single-Use Invariant:** A `DeviceProof` challenge or `OwnerApprovalToken` can transition from *active* to *consumed* at most once; invalid verification attempts must not trigger deletion.
3. **Zero Unanchored Secret Trust:** Plaintext account metadata (`record.totp.enabled`, `record.totp.lastStepUsed`) never weakens or disables security checks controlled by encrypted payload state.
4. **No Silent Eviction of Active Security State:** `revokedTokenIds`, `usedApprovalIds`, `usedDeviceChallenges`, and `MemoryChallengeStore` only prune **expired** entries (`exp <= nowSec`) and throw `CAPACITY_EXCEEDED` when full of unexpired entries.
