# Migration Guide — `hisn-auth`

## Upgrading to `v0.5.0` (Breaking Security Hardening)

This release preserves the `hisn-vault/v3` schema identifier and cryptographic formats, but adds an optional `policyBootstrap` field to pristine vaults. Strict readers from older releases that do not recognize this field may reject a vault while bootstrap is pending. It changes policy-management APIs to close bootstrap and policy-metadata authorization gaps.

### 0. Version compatibility and downgrade

- Do not downgrade while a vault contains the pending `policyBootstrap` field. Older strict-schema readers may reject that field.
- Complete first root-owner registration first; the transaction removes `policyBootstrap` and replaces it with the root-owner hybrid-signed `policyConfig`. Only consider a downgrade to a release that explicitly supports the stored `policyConfig` format and its authorization semantics.
- Keep a verified encrypted backup before upgrading. Existing v3 vaults without the pending field remain readable by this release.

### 1. Atomic ABAC policy bootstrap

- Standalone `HisnCore.addPolicy()` and `HisnCore.removePolicy()` methods have been removed.
- For a new vault, pass the initial policy set to `await core.init({ policies })`. The library persists a hash-checked `policyBootstrap` descriptor only on a pristine v3 vault; every core instance reopening the same storage loads that exact descriptor. The first root-owner `register()` converts it to a hybrid-signed `policyConfig`, writes the account and signed `POLICY_CONFIG_UPDATED` audit event in the same locked transaction, and removes the pending descriptor. No separate `persistPolicies()` call is required for initial bootstrap policies.
- `Hisn.create({ policies })` accepts a non-empty vault only when the supplied canonical policy set exactly matches its already verified, root-owner-signed `policyConfig`; this is an idempotent, read-only reopen. A differing list is rejected. Legacy vaults without a signed `policyConfig` reject all non-empty bootstrap lists. On a genuinely new vault, the SDK persists and signs the staged bootstrap policies during first root-owner registration before returning the registration session.
- For an existing vault, add, replace, or remove policies only through `await core.persistPolicies(ownerAuth, policies)` or `await hisn.permissions.persistPolicies(ownerAuth, policies)`. This path authenticates the root owner and signs the policy snapshot.
- An explicit policy list passed when reopening a vault with a pending descriptor must match its canonical SHA-512 hash; a different list is rejected. Omitting the list rehydrates the descriptor automatically, but does not authenticate it against a host-configured policy set. If storage may be modified before first-owner enrollment, pass the exact configured `policies` list on every `init()`/`Hisn.create()` reopen so the application configuration acts as the external pin. After the root owner signs the snapshot, re-supplying that exact list remains safe and idempotent; it does not increment the policy version or write the vault.
- The pending descriptor is an operational consistency marker, not a cryptographic trust anchor before the first root owner exists. A storage attacker who replaces both the list and its hash before any live core has observed the descriptor cannot be detected by the hash alone. Supplying the host's expected policy list on every reopen detects that mismatch; otherwise this remains a trust-on-first-use boundary. Pin the root-owner fingerprint externally after enrollment.
- Do not use bootstrap policies to repair or override an existing vault.

### 2. Authenticated policy inspection

- `HisnCore.listPolicies(sessionToken)` is asynchronous and requires a valid session with `audit:read`.
- Replace unauthenticated `core.listPolicies()` calls with `await core.listPolicies(sessionToken)`.
- The SDK method `hisn.permissions.listPolicies(sessionToken)` remains the recommended application-facing API.

### 3. Vault-switch isolation

In-memory policy state is bound to every observed vault ID, including vaults that have no persisted policy snapshot. Switching vaults clears the previous vault's unpersisted policy state. No vault-schema migration is required.

### 4. Local development server binding

- `npm run dev` now binds to `127.0.0.1` by default.
- Use `npm run dev:studio` only when an external preview/iframe environment explicitly requires a network-reachable development server.

### 5. Compatibility

- Existing `hisn-vault/v3` vaults remain readable and writable.
- Existing vault policies must be migrated through root-owner-authenticated `persistPolicies()`; do not recreate or wipe a vault to apply the API change.
- This is a pre-1.0 breaking API change and is versioned as `0.5.0`.

## Upgrading to `v0.4.0`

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

### 7. Opaque `DeviceChallenge` (`challengeId`, Breaking Security Change)

To prevent username enumeration via `issueDeviceChallenge()`, public `DeviceChallenge` responses no longer expose `accountId` and instead include a fresh per-call opaque UUID v4 `challengeId`.

- Signing transcript changed to `hisn-device-auth/v3:${vaultId}:${challengeId}:${deviceId}:${challenge}:${expiresAt}` (`canonicalDeviceProofMessage(vaultId, challengeId, deviceId, challenge, expiresAt)`).
- Callers MUST include `challengeId` in `DeviceProof`.
- Custom `ChallengeStore` implementations receive `StoredDeviceChallenge` (which retains `accountId` internally).
- `MemoryChallengeStore` now enforces configurable `maxTotal`, `maxPerAccount` (default `16`), and `maxPerDevice` (default `8`) quotas without evicting unexpired challenges.

### 8. Strict `getSecrets()` Authorization & Empty Policy Scope Rejection

- `getSecrets()` now fails closed on **every** non-`ALLOW` per-secret ABAC decision (`abac-constraint-failed`, `default-deny`, `explicit-deny` -> `FORBIDDEN`; `owner-approval-required` -> `APPROVAL_REQUIRED`).
- `PolicyEngine` now rejects empty scope arrays (`[]`) for all 7 fields (`roles`, `accountIds`, `usernames`, `permissions`, `resources`, `actions`, `deviceIds`) with `INVALID_INPUT`.
- Policy state in memory is automatically cleared on `wipeVault()`, `importBackup()` (without `policyConfig`, only after storage write succeeds), and switching vault IDs on the same `HisnCore` instance.

### 9. Authenticated Read APIs & SDK Surface Cleanup

- On populated vaults, `listAccounts(sessionToken)`, `getAuditLog(sessionToken)`, `exportAuditReport(externalCheckpoint?, sessionToken)`, and `listPoliciesAuthorized(sessionToken)` / `sdk.permissions.listPolicies(sessionToken)` enforce `accounts:read` or `audit:read` (`owner`/`admin`).
- CLI `list` accepts `--token-env` / `--token-stdin` on populated vaults.
- `HisnPlatform.audit.simulateTamper()` has been removed from the production SDK surface (`HisnCore.simulateAuditTamper()` remains deprecated for demo UI only).

### 10. Backward Compatibility

- Existing `hisn-vault/v3` vaults remain compatible.
- `Hisn.create()`, `HisnCore`, and the `hisn-auth` CLI retain compatible public interfaces for standard callers (aside from the explicit breaking security changes above).
