# Security Limitations — `hisn-auth` v0.4.0

Understanding what `hisn-auth` does **not** solve is essential for safe deployment:

1. **No Formal Certification or Independent Third-Party Audit Yet:** `hisn-auth` is not FIPS 140-3 certified, CAVP/CMVP validated, or independently audited. `@noble/post-quantum@0.8.1` is newer than the classical `@noble/*` packages and is always combined hybridly with Ed25519/X25519.
2. **Host Compromise & Root-of-Trust Limits:** An attacker with arbitrary code execution, kernel access, or write access to both the vault file **and** external anchors (`expectedRootFingerprint`, `minManifestVersion`, `externalCheckpoint`) can bypass client-side guarantees.
3. **In-Memory JavaScript Erasure:** `Uint8Array` buffers are zeroed via `zeroize()` in `finally` blocks, but immutable JavaScript `string` values (passwords, recovery keys, tokens) and GC copies cannot be guaranteed wiped.
4. **`MemoryChallengeStore` Is Ephemeral:** Unconsumed challenges issued by the default `MemoryChallengeStore` are lost on process restart (fail-closed). Cross-process / distributed deployments must implement a shared atomic `ChallengeStore` using `consumeIf()`.
5. **Cross-Tab Locking Without Web Locks API:** `IndexedDbStorageAdapter` falls back to an in-tab mutex if `navigator.locks` is unavailable.
6. **TOTP Hash Algorithm:** RFC 6238 TOTP uses HMAC-SHA1 for authenticator app compatibility.
7. **Pure-JS Performance:** Argon2id (`64 MiB` standard, `128 MiB` paranoid) runs slower in pure JS than native C/Rust bindings; plan host concurrency limits accordingly.
8. **HTTP/Browser Controls Are Host Responsibility:** TLS, `HttpOnly`/`Secure` cookies, CSRF protection, server-sent `Content-Security-Policy` headers, and network rate limiting must be configured by the embedding application.
9. **CLI `--vault` Flag:** Unlike `--in`/`--out` (confined to `cwd` via `resolveSafeFile`), `--vault` allows selecting an explicit vault path outside `cwd` for operational flexibility; enforce directory permissions on the host.
