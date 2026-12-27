# Standards & Compliance Mapping — `hisn-auth` v0.4.0

> **Strict Honesty Notice:** Implementing standardized algorithms does **NOT** mean FIPS certification, NIST/CMVP/CAVP validation, or formal OWASP attestation. Each status column below is tracked independently.

| Standard / Framework | Scope in `hisn-auth` | Implemented | Tested | Independently Reviewed | Validated | Certified | Notes / Remaining Gaps |
| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |
| **FIPS 140-3** | Cryptographic module boundary | No | No | No | No | **No** | Uses pure-JS `@noble/*`, not a CMVP-validated cryptographic module. |
| **FIPS 203 (ML-KEM-1024)** | Hybrid KEM (`sealForAccount` / `unsealMessage`) | Yes | Yes (sizes, implicit rejection, length guards) | No (`@noble/post-quantum@0.8.1` is newer) | No (not CAVP) | **No** | Combined hybridly with X25519 so classical confidentiality remains if PQ implementation has issues. |
| **FIPS 204 (ML-DSA-87)** | Hybrid signatures (sessions, manifest, approvals, audit) | Yes | Yes (sizes, tamper rejection, length guards) | No (`@noble/post-quantum@0.8.1` is newer) | No (not CAVP) | **No** | Combined hybridly with Ed25519. |
| **RFC 9106 (Argon2id)** | Password & backup KDF (`standard`: 64 MiB, `t=3`, `p=1`) | Yes | Yes (official §5.3 KAT + `KDF_LIMITS` floor) | Upstream `@noble/hashes` historically reviewed | No (not CAVP) | **No** | Lower memory params rejected in vault operations via `assertValidKdfParams()`. |
| **RFC 5869 (HKDF-SHA512)** | Domain-separated key derivation | Yes | Yes (differential check vs direct `hkdf`) | Upstream `@noble/hashes` historically reviewed | No | **No** | Strict purpose separation & length guards. |
| **RFC 8452 (AES-256-GCM-SIV)** | Inner cascade AEAD layer | Yes | Yes (official zero-key/empty-pt KAT + bitflip) | Upstream `@noble/ciphers` historically reviewed | No | **No** | Pure JS (no hardware AES-NI). |
| **XChaCha20-Poly1305** | Outer cascade AEAD / single-layer option | Yes | Yes (property round-trip + bitflip + AAD) | Upstream `@noble/ciphers` historically reviewed | No | **No** | IRTF draft construction, not a FIPS mode. |
| **RFC 8032 (Ed25519)** | Classical signature & `DeviceProof` | Yes | Yes (official §7.1 Vector 1 + replay/DoS tests) | Upstream `@noble/curves` historically reviewed | No | **No** | Canonical Base64URL enforced. |
| **RFC 7748 (X25519)** | Classical KEM layer | Yes | Yes (official §5.2 & §6.1 DH vectors) | Upstream `@noble/curves` historically reviewed | No | **No** | Combined hybridly with ML-KEM-1024. |
| **RFC 6238 (TOTP)** | 6-digit MFA (SHA-1, 30s period) | Yes | Yes (all 6 official Appendix B vectors) | No | No | **No** | SHA-1 retained for authenticator interoperability; secret/counter stored inside encrypted payload. |
| **OWASP ASVS (subset)** | Local auth, session invalidation, MFA binding, authorization | Partial | Yes (`selftest`, `adversarial`, `fuzz`) | No | No | **No** | Network, TLS, cookies, CSP headers, and rate-limiting proxies are host responsibilities. |
| **OWASP MASVS (subset)** | Local storage hygiene & crypto boundaries | Partial | Yes (`0o600`, symlink check, IDB mock tests) | No | No | **No** | OS Keystore / Secure Enclave integration is host responsibility. |
| **NIST SSDF** | Secure build, verification, dependency audit, threat model | Partial | Yes (local supply-chain script + CI workflows) | No | No | **No** | Requires live GitHub branch protection, required reviews, and third-party audit. |
| **SLSA** | Build provenance & release integrity | Foundation | Draft workflow only (not run live here) | No | No | **No** | `actions/attest-build-provenance` & signed tags require live GitHub repo setup. |
