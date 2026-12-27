# Cryptographic Design & Parameters — `hisn-auth` v0.4.0

> All cryptographic primitives are provided by the `@noble/*` family — zero hand-rolled cryptographic primitives.

## 1. Installed Cryptographic Dependencies

| Package | Installed Version | License | Algorithms Used |
| --- | --- | --- | --- |
| `@noble/hashes` | `2.5.1` | MIT | `Argon2id`, `HKDF-SHA512`, `SHA-512`, `HMAC-SHA1` (TOTP only) |
| `@noble/ciphers` | `2.5.0` | MIT | `AES-256-GCM-SIV`, `XChaCha20-Poly1305` |
| `@noble/curves` | `2.5.2` | MIT | `Ed25519`, `X25519` |
| `@noble/post-quantum` | `0.8.1` | MIT | `ML-DSA-87` (FIPS 204), `ML-KEM-1024` (FIPS 203) |

**Transparency on Post-Quantum Maturity:** `@noble/post-quantum` (`0.8.x`) is significantly newer than the classical `@noble/*` packages and has less long-term independent audit history. For this reason, HISN strictly uses **hybrid constructions** (`Ed25519 + ML-DSA-87` for signatures and `X25519 + ML-KEM-1024` for KEM) so classical security is retained even if a future flaw is discovered in the post-quantum implementation.

## 2. Password KDF & Domain Separation

- **Algorithm:** `Argon2id` (RFC 9106) — explicitly required (`alg === 'argon2id'`).
- **Profiles (`KDF_PROFILES`):**
  - `interactive`: `m = 16384 KiB` (16 MiB), `t = 2`, `p = 1`
  - `standard` *(default)*: `m = 65536 KiB` (64 MiB), `t = 3`, `p = 1`
  - `paranoid`: `m = 131072 KiB` (128 MiB), `t = 4`, `p = 1`
- **Hard Bounds (`KDF_LIMITS`):** `m ∈ [16384, 262144]` (multiple of 8), `t ∈ [2, 8]`, `p ∈ [1, 4]`, `m * t ≤ 1,048,576`, `salt ∈ [16, 64]` bytes (generated as 32 bytes CSPRNG).
- **Normalization:** Passwords are Unicode-normalized (`NFC`) before UTF-8 encoding.
- **Key Separation (`HKDF-SHA512`, RFC 5869):**
  - Password master key → `hisn/v1/pw:<accountId>/{aes-256-gcm-siv | xchacha20-poly1305 | auth-verifier}` (32B each).
  - Recovery master key → `hisn/v1/recovery:<accountId>/{aes-256-gcm-siv | xchacha20-poly1305 | auth-verifier}` (32B each).
  - Per-account DEK → salt `hisn/v1/dek-salt/<accountId>`, info `hisn/v1/dek/{aes-256-gcm-siv | xchacha20-poly1305}` (32B each).
  - Hybrid KEM shared secret (`x25519 || mlKem1024`, salt `SHA-512(ephX25519Pub)`) → `hisn/v1/hybrid-kem/{aes-siv | xchacha}` (32B each).

## 3. Authenticated Encryption Envelopes

- **Default suite:** `cascade-aes256gcmsiv-xchacha20poly1305` (inner `AES-256-GCM-SIV` with 12B CSPRNG nonce, outer `XChaCha20-Poly1305` with 24B CSPRNG nonce).
- **Optional single-layer suite:** `xchacha20-poly1305` (24B CSPRNG nonce; rejects presence of `nInner`).
- **AAD binding:** `hisn/v1|suite=<suite>|aad=<context>` where `<context>` is `dek-wrap:<accountId>:<purpose>`, `account-payload:<accountId>`, or `pq-seal:<recipientId>`.
- **Validation:** Explicit key lengths (32B), nonce lengths (12B/24B), minimum tag length (16B), suite allowlist.

## 4. Digital Signatures & Hybrid Key Sizes

| Construction | Public Key | Secret Key | Signature / Ciphertext |
| --- | --- | --- | --- |
| `Ed25519` (RFC 8032) | 32 B | 32 B | 64 B |
| `ML-DSA-87` (FIPS 204) | 2,592 B | 4,896 B | 4,627 B |
| `X25519` (RFC 7748) | 32 B | 32 B | — |
| `ML-KEM-1024` (FIPS 203) | 1,568 B | 3,168 B | 1,568 B (CT) |

Both classical and post-quantum signatures must verify for any session token (`hisn1.*`), `SignedVaultManifest`, `AccountSelfCertificate`, `OwnerApprovalToken`, `SignedAuditCheckpoint`, or signed `AuditEntry`.

### Hybrid KEM Combiner Note (`hisn-pq-sealed/v1` vs Planned `v2`)

In `hisn-pq-sealed/v1` (`src/core/crypto.ts`), `hybridKemEncapsulate()` / `hybridKemDecapsulate()` compute `salt = SHA-512(ephemeralX25519Public)` and derive AEAD subkeys via `HKDF-SHA512(x25519Shared || mlKem1024Shared, salt, info)`. The outer AEAD binds `pq-seal:<recipientId>` via AAD. However, `v1` does **not** bind `mlKem1024Ciphertext` or the recipient's static public keys into the KDF transcript itself. To preserve backward compatibility with existing sealed bundles, `v1` is unchanged in `0.4.0`; a planned `hisn-pq-sealed/v2` format should bind the full transcript (`ephX || ctKEM || pkX || pkKEM`) following modern hybrid KEM combiner guidance.

## 5. Randomness, Canonical Encoding & Zeroization

- **CSPRNG:** `globalThis.crypto.getRandomValues` (fails closed with `CRYPTO_INTEGRITY` if unavailable).
- **Canonical Base64URL:** `strictBase64UrlToBytes()` enforces `[A-Za-z0-9_-]*`, rejects `len % 4 === 1`, and checks exact round-trip equality (`bytesToBase64Url(out) === input`) so unused trailing bits cannot be altered to produce duplicate encodings.
- **Constant-Time Equality:** `constantTimeEqual()` iterates across `Math.max(a.length, b.length)` using bitwise XOR accumulation and rejects non-`Uint8Array` inputs.
- **Memory Handling:** Byte arrays (`Uint8Array`) containing derived keys, passwords, and secrets are zeroized via `.fill(0)` in `finally` blocks. Immutable JS `string` values remain subject to the runtime garbage collector.

## 6. Key Lifecycle & Rotation

- **Password rotation (`changePassword`):** Re-wraps the existing `DEK` under a fresh 32-byte salt and increments `tokenVersion` to invalidate previous sessions.
- **Account recovery (`recoverAccount`):** Unwraps `DEK` with checksummed 256-bit recovery key, rotates password wrap, and increments `tokenVersion`.
- **Device key revocation (`revokeDevice`):** Removes device Ed25519 public key from encrypted `payload.trustedDevices` and increments `tokenVersion`.
- **MFA rotation (`enableTotp` / `disableTotp`):** Updates encrypted `payload.totpSecret` and increments `tokenVersion`.

## 7. Known Answer Tests & Vectors

Run `npm run test:vectors` (`tests/vectors.mjs`) to verify:
- **RFC 6238** Appendix B SHA-1 TOTP vectors (all 6 timestamps).
- **RFC 7748** §5.2 & §6.1 X25519 key-exchange test vectors.
- **RFC 8032** §7.1 Ed25519 Test Vector 1.
- **RFC 8452** AES-256-GCM-SIV deterministic vector.
- **RFC 9106** §5.3 Argon2id v1.3 vector + HISN minimum memory/iteration floor enforcement.
- **`draft-irtf-cfrg-xchacha` Appendix A.3.1** AEAD_XChaCha20_Poly1305 vector (114B plaintext, 24B nonce, 12B AAD, ciphertext, 16B tag) + tamper checks.
- **RFC 5869** HKDF-SHA512 differential match & domain separation invariants.
- **FIPS 203 / FIPS 204** parameter sizes, hybrid verify rejection on single-byte PQ tampering, ML-KEM implicit rejection on tampered ciphertext, and deterministic seed-based keygen consistency *(note: external NIST ACVP golden hex vector files are not bundled in this repo yet)*.
