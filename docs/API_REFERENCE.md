# API Reference — `hisn-auth` v0.4.0

## Entry Points

- **`hisn-auth`** (`dist-lib/src/core/index.js`):
  - `Hisn.create(options)` — high-level modular SDK returning `accounts`, `sessions`, `devices`, `approvals`, `permissions`, `totp`, `vault`, `recovery`, `backup`, `audit`, `integrity`.
  - `HisnCore` — full engine class (backward compatible).
  - `SessionEngine`, `MemoryChallengeStore`, `ChallengeStore` — session verification and atomic device challenge handling (`consumeIf(digest, nowSec, predicate)`).
  - `PolicyEngine`, `PermissionEngine` — `RBAC + ABAC` deny-overrides evaluator and `OwnerApprovalToken` (`hisn-approval/v1`).
  - `MemoryStorageAdapter`, `IndexedDbStorageAdapter`.
  - Crypto & validation helpers: `strictBase64UrlToBytes`, `constantTimeEqual`, `assertValidKdfParams`, `validateVaultStateSchema`, `validateSessionClaims`, `validateTokenFormat`, `validateBackupBundleSchema`, `redactAuditDetail`, `verifyAuditLogState`, `verifyRevocationConsistency`, `buildSecurityHealthReport`.
  - `HisnError` — structured error class with safe codes (`INVALID_INPUT`, `AUTH_FAILED`, `FORBIDDEN`, `APPROVAL_REQUIRED`, `TOTP_REQUIRED`, `TOTP_INVALID`, `ACCOUNT_LOCKED`, `TOKEN_INVALID`, `CRYPTO_INTEGRITY`, `CAPACITY_EXCEEDED`, `LOCK_TIMEOUT`, `BACKUP_INVALID`, `RECOVERY_FAILED`, `NOT_FOUND`).
- **`hisn-auth/node`** (`dist-lib/src/core/node-storage.js`):
  - `FileStorageAdapter(filePath, options?)` — atomic temp+rename writes, `0o600` mode, symlink rejection on read/write/clear, `16 MiB` limit, PID lockfile with stale-lock recovery.
  - Cross-platform path helpers: `normalizeExtendedPathPrefix(filePath, platform?)`, `isPathWithinBase(base, candidate, platform?)`, `resolveNearestRealPath(targetPath, platform?)`.
- **CLI (`hisn-auth`)**:
  - `init`, `register`, `login`, `verify`, `revoke`, `verify-vault`, `list`, `data set|get|del`, `seal`, `unseal`, `totp begin|confirm|disable`, `role set`, `endorse`, `passwd`, `recover`, `export`, `import`, `audit`, `health`, `selftest`.
  - Secret input flags: `--password-env`/`--password-stdin`, `--totp-env`/`--totp-stdin`, `--owner-totp-env`/`--owner-totp-stdin`, `--token-env`/`--token-stdin`, `--msg-env`/`--msg-stdin` (max one `*-stdin` per command; raw argv secret flags warn on stderr).
  - Anti-rollback & sealed v2 flags: `--checkpoint <file>` on `verify-vault`, `import`, `audit`, `health`; `--seal-v2` on `seal`.
  - Strict validation: unknown `--kdf`, `--suite`, invalid `--ttl`, `--min-manifest-version`, prototype keys, symlink/traversal paths (`resolveSafeFile`, `O_NOFOLLOW`, atomic `wx` `0o600` writes), and malformed JSON fail closed.
- **New / Extended APIs (`0.4.0` remediation pass):**
  - `HisnCore.persistPolicies(ownerAuth, policies?)` / `hisn.permissions.persistPolicies(...)` — root-owner-signed persisted `policyConfig` snapshot (monotonic `version`, canonical SHA-512 hash, hybrid sigs, signed `POLICY_CONFIG_UPDATED` audit event). Optional `requirePolicyConfig` option.
  - `HisnCore.createAuditCheckpoint(signerAuth)` / `hisn.audit.createCheckpoint(...)` — explicitly signs and anchors the current audit log tail (`AUDIT_CHECKPOINT_CREATED`).
  - `HisnCore.sealForAccount(recipient, msg, { version?, senderAuth? })` / `hisn.vault.sealFor(...)` — supports `hisn-pq-sealed/v1` (legacy) and transcript-bound `hisn-pq-sealed/v2` with optional hybrid sender auth. Unsigned seals record `actorId: null`.
  - `HisnCore.unsealMessageWithMetadata(...)` / `hisn.vault.unsealWithMetadata(...)` — unseals both `v1` and `v2` bundles and returns sender verification metadata (fail-closed on tampered `v2` sender signatures).
  - `HisnCore.importBackup(bundle, passphrase, ownerAuth?, optionsOrExternalCheckpoint?)` / `hisn.backup.import(...)` — accepts `SignedAuditCheckpoint` or `{ externalCheckpoint?, minManifestVersion?, expectedRootFingerprint? }` for anti-rollback enforcement before writing.
  - `VaultIntegrityResult` exposes `anchored`, `latestCheckpointIndex`, `unanchoredTailCount`, and `warnings` (matching `health.audit` fields).
  - `validateAccountPrivatePayloadSchema(raw, expected)` — validates decrypted payload fields, secret key lengths, TOTP format, and secret/device/note bounds.

## API Authorization Classification

- **Intentionally public (secret-free metadata):** `isInitialized()`, `getVaultSummary()`, `getDiagnostics()`, `getSecurityHealthReport()`, `getAuditCheckpoint()`, `verifyAuditLog()`, `verifyVaultIntegrity()`, `issueDeviceChallenge()` (opaque `challengeId`, no `accountId`).
- **Authenticated (`accounts:read` / `audit:read` on populated vaults):** `listAccounts(sessionToken)`, `getAuditLog(sessionToken)`, `exportAuditReport(externalCheckpoint?, sessionToken)`, `listPoliciesAuthorized(sessionToken)` / `sdk.permissions.listPolicies(sessionToken)`.
- **Root-owner authenticated:** `getStateSnapshot(ownerAuth)`, `persistPolicies(ownerAuth, policies?)`, `wipeVault(ownerAuth)`, `setRole()`, `endorseAccount()`, `issueOwnerApproval()`.
- **Deprecated / Demo-only (not on `HisnPlatform`):** `HisnCore.simulateAuditTamper()`. (`HisnPlatform.audit.simulateTamper()` was removed.)

For migration details and full compatibility matrix, see `docs/MIGRATION_GUIDE.md` and `docs/PLATFORM_COMPATIBILITY.md`.
