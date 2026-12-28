# Platform Compatibility — `hisn-auth` v0.4.0

This matrix strictly distinguishes **executed & verified in this environment** from **declared / awaiting CI execution**.

| Environment | Status | Evidence |
| --- | --- | --- |
| **Node.js `v22.24.0` (Linux x64)** | Verified locally | `npm test` (`selftest` 46/46, `vectors` 13/13, `integration` 8/8, `adversarial` 31/31, `fuzz` 8/8), coverage `92.8%`, examples, supply chain check, isolated tarball test (`79` entries) |
| **Bun `1.4.5` (Linux x64)** | Verified locally | `bun audit` (`0` vulnerabilities across `148` packages). Note: direct `esbuild` was removed from `package.json` `devDependencies`, while offline `bun.lock`/`node_modules/esbuild@0.25.12` remains to be synced online |
| **Node.js `20` & `24`** | Declared (`engines: ">=20.0.0"`), **not executed locally** | Included in `.github/workflows/ci.yml` matrix for execution on GitHub |
| **Windows / macOS** | **Not executed locally** | Included in `.github/workflows/ci.yml` matrix (`windows-latest`, `macos-latest`). Windows 8.3 temp-path confinement & `pathToFileURL` bugs are fixed in code and `win32` helper logic is unit-tested on Linux (`tests/integration.mjs` #8); **live Windows CI re-run pending push to GitHub**. |
| **Browsers (`IndexedDbStorageAdapter`)** | Build verified + mocked IDB integration tests | `vite build`, `tests/integration.mjs`; real multi-browser E2E (Chrome/Firefox/Safari) **not executed here** |
| **Termux (Android)** | **Not executed locally** | Test manually on target device before asserting support |

## Runtime Notes

- Core package (`hisn-auth`) avoids `node:*` imports so it bundles cleanly in browsers and edge runtimes providing Web Crypto (`crypto.getRandomValues`).
- Filesystem adapter (`hisn-auth/node`) uses `node:fs/promises`, `node:path`, and POSIX `0o600` permissions (Windows ACL hardening is host responsibility). Both `allowedBaseDir` and target paths resolve via `resolveNearestRealPath()` and `isPathWithinBase()` to avoid false rejections on Windows 8.3 short paths (`RUNNER~1`), drive-letter casing, extended-length `\\?\` prefixes, and Unix `/var`→`/private/var` symlinks without weakening confinement.
- `IndexedDbStorageAdapter` uses `navigator.locks` when present; older browsers fall back to single-tab locking.
