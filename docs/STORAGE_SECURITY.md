# Storage Security — `hisn-auth` v0.4.0

## Schema & Size Enforcement

- Current schema: `hisn-vault/v3`.
- Hard size limit: `MAX_VAULT_FILE_BYTES = 16 MiB` measured in **UTF-8 bytes** (not UTF-16 `.length`) in `MemoryStorageAdapter`, `IndexedDbStorageAdapter`, and `FileStorageAdapter`.
- Every read validates the full vault schema (`validateVaultStateSchema`), rejecting unknown properties, prototype keys (`__proto__`, `constructor`, `prototype`), non-canonical Base64URL values, unsafe integers, and malformed audit entries.

## `FileStorageAdapter` (`hisn-auth/node`)

- Resolves paths safely within `allowedBaseDir` using `realpath` containment checks.
- Rejects symbolic links on vault files and lockfiles (`fs.lstat()`).
- Writes atomically via temp file + `fsync` + rename + directory `fsync`, setting mode `0o600` on POSIX platforms.
- Uses exclusive (`'wx'`) PID-based lockfiles with stale/corrupt lock recovery guarded by `.lock.breaking`.

## `IndexedDbStorageAdapter` (Browser)

- Validates non-empty `dbName` (<= 128 chars).
- Waits for `tx.oncomplete` (rejecting on `tx.onerror`/`tx.onabort`) before resolving writes or clears.
- Uses `navigator.locks.request()` when available for cross-tab locking; otherwise falls back to in-tab `AsyncMutex` only (documented limitation).

## External Anchors (Critical Against Full-File Rollback)

A local file cannot prevent an attacker with write access from replacing the entire vault with an older valid snapshot or a newly initialized vault. Host applications **must** persist three anchors outside the vault file:
1. `expectedRootFingerprint`
2. `minManifestVersion`
3. `externalCheckpoint` (`SignedAuditCheckpoint`)
