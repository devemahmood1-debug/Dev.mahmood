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
  - `init`, `register`, `login`, `verify`, `revoke`, `verify-vault`, `list`, `data set|get|del`, `seal`, `unseal`, `totp enable|disable`, `role set`, `endorse`, `passwd`, `recover`, `export`, `import`, `audit`, `health`, `selftest`.
  - Strict validation: unknown `--kdf`, `--suite`, invalid `--ttl`, `--min-manifest-version`, prototype keys, and malformed JSON fail closed.

## Testing Helpers (Do Not Use in Production)

`HisnCore.simulateAuditTamper()` and `HisnPlatform.audit.simulateTamper()` remain exported strictly for demo UI and selftest backwards compatibility.

For migration details and full compatibility matrix, see `docs/MIGRATION_GUIDE.md` and `docs/PLATFORM_COMPATIBILITY.md`.
