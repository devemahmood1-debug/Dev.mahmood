# Standards & Compliance Mapping — `hisn-auth` v0.4.0

> **Important:** Using standardized algorithms does **NOT** constitute FIPS certification, NIST validation, or formal OWASP attestation. This matrix honestly documents what is implemented, what evidence exists, and what gaps remain before institutional certification.

| Standard / Framework | Relevant Scope | Current Status | Evidence in Repo | Gaps / Steps for Formal Compliance |
| --- | --- | --- | --- | --- |
| **FIPS 140-3** | Cryptographic module validation | **Not Certified** | Uses pure-JS `@noble/*` packages (not a CMVP-validated module) | Requires running inside a CMVP-validated boundary (e.g., validated OpenSSL/HSM) and passing accredited lab testing |
| **FIPS 203 (ML-KEM-1024)** | Hybrid KEM for `sealForAccount` / `unsealMessage` | Algorithm implemented (hybrid with X25519) | `src/core/crypto.ts`, `tests/vectors.mjs` (#5) | Not CAVP-validated; `@noble/post-quantum@0.8.1` needs independent audit |
| **FIPS 204 (ML-DSA-87)** | Hybrid signatures for sessions, manifest, approvals, audit | Algorithm implemented (hybrid with Ed25519) | `src/core/crypto.ts`, `tests/vectors.mjs` (#5) | Not CAVP-validated; `@noble/post-quantum@0.8.1` needs independent audit |
| **RFC 9106 (Argon2id)** | Password KDF (`standard`: 64 MiB, `t=3`, `p=1`) | Implemented with strict bounds (`KDF_LIMITS`) | `src/core/crypto.ts`, `selftest` | Add external RFC 9106 KAT cross-check if full conformance vectors are desired |
| **RFC 5869 (HKDF-SHA512)** | Domain-separated subkey derivation | Implemented & differentially tested | `src/core/crypto.ts`, `tests/vectors.mjs` (#4) | Meets functional contract |
| **RFC 8452 (AES-256-GCM-SIV)** | Inner layer of cascade AEAD envelope | Implemented & KAT-verified | `src/core/crypto.ts`, `tests/vectors.mjs` (#3) | Hardware AES-NI acceleration not available in pure JS |
| **XChaCha20-Poly1305** | Outer layer of cascade AEAD / single-layer option | Implemented with 24B CSPRNG nonces | `src/core/crypto.ts`, `tests/adversarial.mjs` (#2) | Note XChaCha20 is an IRTF draft rather than a finalized FIPS mode |
| **RFC 8032 (Ed25519)** | Classical signature layer & `DeviceProof` | Implemented & Test Vector 1 verified | `src/core/crypto.ts`, `tests/vectors.mjs` (#2) | Meets functional contract |
| **RFC 7748 (X25519)** | Classical KEM layer | Implemented (hybrid with ML-KEM-1024) | `src/core/crypto.ts`, `tests/vectors.mjs` (#5) | Add RFC 7748 vector check if required by external auditor |
| **RFC 6238 (TOTP)** | 6-digit MFA (SHA-1, 30s period) | Implemented & all 6 official Appendix B vectors verified | `src/core/crypto.ts`, `tests/vectors.mjs` (#1) | SHA-1 retained for authenticator app interoperability; replay counter stored in encrypted payload only |
| **OWASP ASVS (subset)** | Auth, session invalidation, MFA binding, access control, error handling | Partial alignment (local library scope only) | `PolicyEngine`, `SessionEngine`, `audit-engine`, `selftest`, `adversarial.mjs` | Server/network/TLS/browser-header controls are host responsibilities |
| **OWASP MASVS (subset)** | Offline/local storage & crypto hygiene | Partial alignment (crypto/storage layer only) | `FileStorageAdapter` (`0o600`, symlink check), `IndexedDbStorageAdapter` (`tx.oncomplete`) | Platform keystore / Secure Enclave / Android Keystore integration is host responsibility |
| **NIST SSDF** | Secure build, verification, dependency audit, threat modeling | Partial alignment | `.github/workflows/ci.yml`, `scripts/verify-supply-chain.mjs`, `docs/THREAT_MODEL.md` | Requires live branch protection, external code review, and regular third-party audits |
| **SLSA** | Build provenance & tamper-evident releases | Foundation added (draft workflow + SBOM + SHA-256 sums) | `.github/workflows/release.yml`, `scripts/verify-supply-chain.mjs` | Live signed provenance attestation (`actions/attest-build-provenance` / Sigstore) & signed Git tags not yet exercised on GitHub |
