# Platform Compatibility — `hisn-auth` v0.4.0

This matrix strictly distinguishes **executed & verified in this environment** from **declared / awaiting CI execution**.

| Environment | Status | Evidence |
| --- | --- | --- |
| **Node.js `v22` (Linux x64)** | Verified locally | `bun run build:lib`, `bun run build`, `selftest`, `vectors`, `integration`, `adversarial`, `fuzz`, examples, supply chain check, `--self-test-secrets`, isolated tarball consumer smoke test |
| **Bun `1.4.5` (Linux x64)** | Verified locally | `bun install --frozen-lockfile` (`esbuild` only transitive under `tsx`), `bun audit` (`0` vulnerabilities) |
| **Node.js `24` & `26`** | Declared (`engines: ">=22.0.0"`), **not executed locally** | Included in `.github/workflows/ci.yml` matrix (`node: ["22", "24", "26"]`) for execution on GitHub |
| **Windows / macOS** | **Not executed locally** | Included in `.github/workflows/ci.yml` matrix (`windows-latest`, `macos-latest`). Windows 8.3 temp-path confinement & `pathToFileURL` bugs are fixed in code and `win32` helper logic is unit-tested on Linux (`tests/integration.mjs` #8); **live Windows/macOS CI re-run pending push to GitHub**. |
| **Browsers (`IndexedDbStorageAdapter`)** | Build verified + mocked IDB/Web Locks integration tests | `vite build`, `tests/integration.mjs` (#5, #6, #9); real multi-browser E2E (Chrome/Firefox/Safari) **not executed here** |
| **Termux (Android)** | **Not executed locally** | Test manually on target device before asserting support |

## Runtime Notes

- Core package (`hisn-auth`) avoids `node:*` imports so it bundles cleanly in browsers and edge runtimes providing Web Crypto (`crypto.getRandomValues`).
- Filesystem adapter (`hisn-auth/node`) uses `node:fs/promises`, `node:path`, and POSIX `0o600` permissions (Windows ACL hardening is host responsibility). Both `allowedBaseDir` and target paths resolve via `resolveNearestRealPath()` and `isPathWithinBase()` to avoid false rejections on Windows 8.3 short paths (`RUNNER~1`), drive-letter casing, extended-length `\\?\` prefixes, and Unix `/var`→`/private/var` symlinks without weakening confinement.
- `IndexedDbStorageAdapter` requires `navigator.locks.request` (Web Locks API) and **fails closed** (`HisnError('LOCK_TIMEOUT')`) if unavailable unless the caller explicitly passes `{ allowUnsafeSingleTabFallback: true }`.
