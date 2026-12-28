# Key Management — `hisn-auth` v0.4.0

## Key Hierarchy

1. **Password-Derived Key (Argon2id + HKDF-SHA512):**
   - `KDF_PROFILES`: `interactive` (16 MiB, `t=2`, `p=1`), `standard` (64 MiB, `t=3`, `p=1` — default), `paranoid` (128 MiB, `t=4`, `p=1`).
   - `assertValidKdfParams()` enforces explicit `alg === 'argon2id'`, `16384 <= m <= 262144` (multiple of 8), `2 <= t <= 8`, `1 <= p <= 4`, `m * t <= 1_048_576`, and `16..64` byte salts.
   - `expandDomainKeys()` derives distinct `aesSivKey`, `xchachaKey`, and `authVerifier` per account/purpose.
2. **Data Encryption Key (DEK):**
   - Random 32-byte key per account wrapped under both password-derived keys (`passwordWrap`) and recovery-key-derived keys (`recoveryWrap`).
   - Password change and account recovery re-wrap the DEK without decrypting/re-signing historical sealed data.
3. **Hybrid Identity Key Pairs (stored inside DEK-encrypted payload):**
   - Signatures: `Ed25519` + `ML-DSA-87` (FIPS 204).
   - Encryption/KEM: `X25519` + `ML-KEM-1024` (FIPS 203).
4. **Device Keys (`DeviceProof`):**
   - Account-scoped `Ed25519` public keys stored in encrypted `payload.trustedDevices`.
   - Revoking a device bumps `tokenVersion`, immediately invalidating prior sessions.

## Rotation & Revocation

- **Password change (`changePassword`):** Re-wraps DEK with new salt and increments `tokenVersion`.
- **Account recovery (`recoverAccount`):** Validates recovery key, re-wraps DEK with a new password and rotates to a **new** recovery key, resets lockout, and increments `tokenVersion`.
- **MFA change (`beginTotpEnrollment` + `confirmTotpEnrollment` / `disableTotp`):** Updates encrypted payload only after live confirmation and increments `tokenVersion`.
- **Deleted account keys:** Public signing keys are retained by UUID in `archivedPublicKeys` so historical audit log entries remain verifiable.

## Memory Handling Limit

All temporary `Uint8Array` key buffers are zeroed via `zeroize()` in `finally` blocks. However, JavaScript runtimes cannot guarantee full erasure of immutable `string` values (passwords, base64 tokens) or GC copies.
