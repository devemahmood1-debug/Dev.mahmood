# Platform Compatibility — `hisn-auth` v0.4.0

This matrix strictly distinguishes **executed & verified in this environment** from **declared / awaiting CI execution**.

| Environment | Status | Evidence |
| --- | --- | --- |
| **Node.js `v22.24.0` (Linux x64)** | Verified locally | `npm test` (`build:lib`, `selftest`, `vectors`, `integration`, `adversarial`, `fuzz`), supply chain check, isolated tarball test |
| **Bun `1.4.5` (Linux x64)** | Verified locally | `bun audit` |
| **Node.js `20` & `24`** | Declared (`engines: ">=20.0.0"`), **not executed locally** | Included in `.github/workflows/ci.yml` matrix for execution on GitHub |
| **Windows / macOS** | **Not executed locally** | Included in `.github/workflows/ci.yml` matrix (`windows-latest`, `macos-latest`) |
| **Browsers (`IndexedDbStorageAdapter`)** | Build verified + mocked IDB integration tests | `vite build`, `tests/integration.mjs`; real multi-browser E2E (Chrome/Firefox/Safari) **not executed here** |
| **Termux (Android)** | **Not executed locally** | Test manually on target device before asserting support |

## Runtime Notes

- Core package (`hisn-auth`) avoids `node:*` imports so it bundles cleanly in browsers and edge runtimes providing Web Crypto (`crypto.getRandomValues`).
- Filesystem adapter (`hisn-auth/node`) uses `node:fs/promises`, `node:path`, and POSIX `0o600` permissions (Windows ACL hardening is host responsibility).
- `IndexedDbStorageAdapter` uses `navigator.locks` when present; older browsers fall back to single-tab locking.
