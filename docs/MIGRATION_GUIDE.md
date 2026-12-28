# Migration Guide — `hisn-auth`

## Upgrading to `v0.4.0`

See also `docs/API_AND_MIGRATION.md` for full error codes and background.

### 1. Custom `ChallengeStore` Implementations (Breaking Change)

`v0.4.0` removes the legacy `consume()`-before-verify and split `peek()`+`consume()` paths. Any custom `ChallengeStore` passed to `HisnCore` or `SessionEngine` **must** implement atomic `consumeIf(digest, nowSec, predicate)`. Non-compliant stores fail immediately with `HisnError('INVALID_INPUT')`.

See the runnable reference implementation in `examples/custom-storage-and-challenge-store.mjs`.

### 2. Vault Operation Options (Breaking Security Upgrade)

`getSecret`, `getSecrets`, `setSecret`, `deleteSecret`, and `unsealMessage` no longer accept caller-supplied `resource` or `action` overrides; resources are derived internally to prevent confused-deputy bypasses.

### 3. Canonical Encoding & Numeric Bounds (`v0.4.0` Hardening)

- `DeviceProof` challenges must be **exact 32-byte** canonical Base64URL (no `=`, no whitespace, zero trailing bits).
- `OwnerApprovalToken`, `SessionClaims`, `PolicyEngine.evaluate({ nowMs })`, and CLI `--kdf`/`--suite`/`--ttl`/`--min-manifest-version` reject `NaN`, `Infinity`, non-ISO dates, typos, and unsafe integers with `HisnError` instead of silently defaulting or coercing.
- `MemoryStorageAdapter` and `IndexedDbStorageAdapter` enforce `MAX_VAULT_FILE_BYTES` (16 MiB) using **UTF-8 byte length** rather than UTF-16 `.length`.
- Runtime `dependencies` in `package.json` now contain only the four `@noble/*` packages (UI/build packages moved to `devDependencies`).

### 4. Legacy `enableTotp()` Removed & Mandatory Two-Step Enrollment (Breaking Security Change)

`HisnCore.enableTotp()`, `HisnPlatform.totp.enable()`, and CLI `totp enable` have been **removed** because single-step enrollment activated MFA before verifying a live code. Migrate callers to:

- `beginTotpEnrollment(username, password, currentTotpCode?)` / `hisn.totp.beginEnrollment(...)` / `hisn-auth totp begin`
- `confirmTotpEnrollment(username, password, confirmationCode, currentTotpCode?)` / `hisn.totp.confirmEnrollment(...)` / `hisn-auth totp confirm`

### 5. `IndexedDbStorageAdapter` Fail-Closed Locking (Breaking Behavioral Change)

When `navigator.locks.request` (Web Locks API) is unavailable, `IndexedDbStorageAdapter.withLock()` now **fails closed** with `HisnError('LOCK_TIMEOUT')` instead of silently falling back to single-tab locking. Single-tab test/legacy environments may explicitly opt in via `new IndexedDbStorageAdapter(dbName, { allowUnsafeSingleTabFallback: true })`.

### 6. `ExternalTrustAnchorProvider` Contract

Host applications should inject an independent `ExternalTrustAnchorProvider` (OS keychain, HSM/TPM, signed remote transparency log, or out-of-band file). The demo UI adapter (`DemoLocalStorageAnchorProvider`) explicitly marks `isIndependent: false` and surfaces `Unanchored`.

### 7. Backward Compatibility

- Existing `hisn-vault/v3` vaults remain compatible.
- `Hisn.create()`, `HisnCore`, and the `hisn-auth` CLI retain compatible public interfaces for standard callers (aside from the explicit breaking security changes above).
