# Architecture — `hisn-auth` v0.4.0

`hisn-auth` separates its zero-knowledge core (`src/core/`) from Node filesystem adapters (`src/core/node-storage.ts`), the CLI (`cli.ts`), and the optional React/Vite interactive demo (`src/App.tsx`, `src/components/`).

## Module Boundaries

- **`src/core/identity/identity-validator.ts`** — username/device ID normalization and public-key consistency checks.
- **`src/core/authentication/totp-engine.ts`** — RFC 6238 verification read strictly from the decrypted account payload (plaintext hint is non-authoritative).
- **`src/core/authentication/session-engine.ts`** — hybrid-signed session tokens (`hisn1.<payload>.<ed25519>.<mldsa87>`), signed `claims.mfa` / `claims.deviceId`, and atomic `ChallengeStore.consumeIf()` `DeviceProof` verification.
- **`src/core/authorization/policy-engine.ts`** — 4-step immutable evaluator (`explicit-deny` → targeted `allow` constraints → `RBAC` fallback → `default-deny`) with strict ISO-8601 `expiresAt` and finite `nowMs` checks.
- **`src/core/authorization/permission-engine.ts`** — hybrid-signed single-use `OwnerApprovalToken` (`hisn-approval/v1`).
- **`src/core/keys/key-manager.ts`** — DEK generation, Argon2id/HKDF wrapping, and recovery key wrapping.
- **`src/core/vault/vault-engine.ts`** — account payload encryption and hybrid sealed messages (`X25519 + ML-KEM-1024`).
- **`src/core/audit/audit-engine.ts`** — SHA-512 hash-chained audit log, mandatory hybrid signatures on critical events, `SignedAuditCheckpoint`, recursive redaction, and `TOKEN_REVOKED` consistency checks.
- **`src/core/integrity/integrity-engine.ts`** — unified vault integrity gate across manifest, rollback version, root fingerprint pin, audit chain, checkpoint, and revocations.
- **`src/core/storage/`** — `StorageAdapter` contract, `MemoryStorageAdapter`, `IndexedDbStorageAdapter` (UTF-8 byte cap + Web Locks API when available), and `FileStorageAdapter` (`hisn-auth/node`).
- **`src/core/engine.ts` (`HisnCore`)** & **`src/core/sdk.ts` (`Hisn.create()`)** — orchestration layer enforcing lock serialization and zeroization inside `finally` blocks.

## Packaging Separation

Runtime `dependencies` in `package.json` contain **only** the four `@noble/*` packages. All demo UI and build tools (`react`, `react-dom`, `vite`, `tailwindcss`, `@tailwindcss/vite`, `@vitejs/plugin-react`, `lucide-react`) live in `devDependencies`.
