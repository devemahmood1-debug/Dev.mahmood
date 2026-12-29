# API Reference, Compatibility & Migration Guide — `hisn-auth` v0.5.0

## 1. Public Entry Points

- **`hisn-auth`** (`dist-lib/src/core/index.js`): `Hisn.create()`, `HisnCore`, `HisnError`, `PolicyEngine`, `SessionEngine`, `MemoryChallengeStore`, `IndexedDbStorageAdapter`, `MemoryStorageAdapter`, `strictBase64UrlToBytes`, crypto & validation utilities, and TypeScript types.
- **`hisn-auth/node`** (`dist-lib/src/core/node-storage.js`): `FileStorageAdapter` (Node.js only).
- **CLI (`hisn-auth` binary / `npm run hisn`):** Local vault management and `selftest`.

> Note on testing helpers: `HisnPlatform.audit.simulateTamper()` has been removed from the production SDK surface. `HisnCore.simulateAuditTamper()` remains deprecated for demo UI use only and is **not** intended for production application workflows.

## 2. Secure Defaults

- **KDF:** `standard` (`Argon2id`, 64 MiB, `t=3`, `p=1`).
- **Cipher Suite:** `cascade-aes256gcmsiv-xchacha20poly1305`.
- **Password Policy:** Minimum length 12, NFC normalization, common weak password rejection.
- **Authorization:** Default Deny (`RBAC` + `ABAC` deny-overrides), signed `claims.mfa` & `claims.deviceId` only.
- **DeviceProof:** Exact 32-byte CSPRNG challenge, canonical Base64URL, atomic `consumeIf()`, TTL clamped to `[15, 300]` seconds.

## 3. Correct vs Incorrect Usage

### Correct: Atomic Custom `ChallengeStore` (`v0.4.0+`)

```ts
import type { ChallengeStore, DeviceChallenge } from 'hisn-auth';

class CustomAtomicChallengeStore implements ChallengeStore {
  private readonly entries = new Map<string, DeviceChallenge>();

  save(digest: string, meta: DeviceChallenge): void {
    if (this.entries.has(digest)) throw new Error('Duplicate challenge');
    this.entries.set(digest, { ...meta });
  }

  consumeIf(
    digest: string,
    nowSec: number,
    predicate: (meta: DeviceChallenge) => boolean,
  ): DeviceChallenge | null {
    const entry = this.entries.get(digest);
    if (!entry || entry.expiresAt <= nowSec) return null;
    const snapshot = { ...entry };
    if (predicate(snapshot) !== true) return null;
    if (this.entries.get(digest) !== entry) return null;
    this.entries.delete(digest);
    return snapshot;
  }
}
```

### Incorrect (Rejected at Runtime in `v0.4.0+`)

```ts
// Legacy consume()-only or peek()+consume() stores are REJECTED with HisnError('INVALID_INPUT')
const badStore = {
  save() {},
  consume() { return null; }, // Missing atomic consumeIf()
};
```

### Correct: Vault Operations with External Anchors

```ts
const hisn = await Hisn.create({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  security: {
    kdf: 'standard',
    expectedRootFingerprint: process.env.HISN_ROOT_FP,
    minManifestVersion: Number(process.env.HISN_MIN_MANIFEST_VER || '1'),
  },
});
```

## 4. Migration Guide (`0.3.0` → `0.4.0`)

### v0.5.0 security API changes
- Standalone `HisnCore.addPolicy()` / `removePolicy()` mutators have been removed. Supply initial policies through `await core.init({ policies })`; validation, empty-storage verification, and vault creation occur atomically under the storage lock.
- Bootstrap policies may be supplied through `Hisn.create({ policies })` or `core.init({ policies })` on a new vault. On reopen, an explicit list is accepted only when its canonical hash matches the verified signed `policyConfig` already stored; this path is read-only and idempotent. Differing lists and all bootstrap injection into legacy vaults without signed `policyConfig` are rejected.
- Initial bootstrap policies are stored as a hash-checked `policyBootstrap` descriptor on the pristine v3 state. Because strict older readers may reject this optional field, do not downgrade while it is pending; complete first-owner enrollment and use only a downgrade target that supports the signed `policyConfig` format. Any core instance sharing that storage rehydrates the same policy list; a conflicting list is rejected. First root-owner `register()` signs the snapshot and audit event and removes the descriptor in the same storage write. Re-supplying the identical, already signed list during SDK reopen does not change the snapshot version or storage. Before root enrollment, the descriptor is not an external trust anchor: if storage is untrusted, supply the host-configured `policies` list on every reopen to pin the expected hash; omitting it accepts the storage's trust-on-first-use state.
- To change policies on an existing vault, use `await hisn.permissions.persistPolicies(ownerAuth, policies)` (or `core.persistPolicies(ownerAuth, policies)`). This path authenticates the root owner and signs the policy snapshot.
- `HisnCore.listPolicies(sessionToken)` is asynchronous and requires a verified session with `audit:read`. Replace unauthenticated `core.listPolicies()` calls with `await core.listPolicies(sessionToken)`.
- **Immutable security constants (breaking for consumers that mutated globals):** `ROLE_PERMISSIONS` and `KDF_PROFILES` are now deeply immutable at runtime and readonly in TypeScript. `KDF_LIMITS` and `CRYPTO_KEY_LENGTHS` are runtime-frozen. `ALWAYS_SIGNED_AUDIT_TYPES` and `FORBIDDEN_KEYS` are exposed as immutable `ReadonlySet` views without `add/delete/clear`; they are not mutable native `Set` instances. Use ABAC policy APIs for custom authorization instead of mutating the built-in RBAC table.
- `USERNAME_PATTERN` and `DEVICE_ID_PATTERN` are no longer public exports; use `normalizeUsername()` and `normalizeDeviceId()` for canonical input validation.

- **Default `MemoryChallengeStore` / `Hisn` / `HisnCore` / CLI callers:** No breaking changes required.
- **Custom `ChallengeStore` implementers (Breaking Change):**
  1. Replace `consume(digest, nowSec)` (and optional `peek(digest, nowSec)`) with `consumeIf(digest, nowSec, predicate)`.
  2. Ensure `predicate(snapshot)` runs on a shallow copy **before** deleting the stored challenge.
  3. Delete only if `predicate(snapshot) === true`, atomically inside the backing store's critical section (transaction, mutex, or Lua script for distributed stores).
- **DeviceProof callers:** Ensure `challenge` and `signature` are strictly canonical Base64URL (no padding `=`, no whitespace, zero trailing bits), `challenge` is exactly 32 decoded bytes, and `ttlSeconds` is finite and positive.

## 5. Compatibility Matrix

| Environment | Status | Evidence |
| --- | --- | --- |
| Node.js `v22.24.0` (Linux x64) | Verified | `npm test` (selftest 46/46, vectors 6/6, integration 7/7, adversarial 18/18) |
| Node.js `>=20.0.0` | Declared in `engines` | Not executed on Node 20/24 inside this environment (verify in CI matrix) |
| Browser (Vite build + `IndexedDbStorageAdapter`) | Build verified + mocked IDB integration tests | `vite build`, `tests/integration.mjs` (#5, #6); real multi-browser E2E not executed here |
| Termux / Windows / macOS | Not tested in this environment | Test manually before asserting production support |

## 6. Error Model (`HisnError`)

Key codes: `INVALID_INPUT`, `AUTH_FAILED`, `FORBIDDEN`, `APPROVAL_REQUIRED`, `TOTP_REQUIRED`, `TOTP_INVALID`, `ACCOUNT_LOCKED`, `TOKEN_INVALID`, `CRYPTO_INTEGRITY`, `CAPACITY_EXCEEDED`, `LOCK_TIMEOUT`, `BACKUP_INVALID`, `RECOVERY_FAILED`, `NOT_FOUND`. Error messages intentionally omit secret values, raw tokens, challenges, signatures, and private keys.
