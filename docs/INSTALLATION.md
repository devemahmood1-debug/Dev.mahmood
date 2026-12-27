# Installation — `hisn-auth` v0.4.0

## Requirements

- **Node.js:** `>=20.0.0` (declared in `engines`). Verified in this workspace on Node `v22.24.0` (`linux/x64`) and Bun `1.4.5`.
- **Runtime dependencies:** Only 4 pure-JavaScript `@noble/*` packages (`@noble/ciphers`, `@noble/curves`, `@noble/hashes`, `@noble/post-quantum`). UI/build tools (`react`, `vite`, `tailwindcss`, `lucide-react`) are strictly in `devDependencies` and are **not** installed by consumers.

## Installing from Source / Tarball

```bash
# Build library artifacts
npm run build:lib

# Pack a tarball without publishing
npm pack

# Install tarball into your app
npm install ./hisn-auth-0.4.0.tgz
```

## Installing from GitHub (once published by the repo owner)

```bash
npm install github:<owner>/<repo>
```

## Package Exports

- `hisn-auth` — core library, browser-compatible storage (`MemoryStorageAdapter`, `IndexedDbStorageAdapter`), crypto/validation utilities, `Hisn.create()`, `HisnCore`, and TypeScript declarations.
- `hisn-auth/node` — `FileStorageAdapter` (Node.js filesystem adapter with atomic writes, symlink checks, and PID locking).
- `hisn-auth` CLI binary — `dist-lib/cli.js` (`npx hisn-auth selftest`).

## Verifying the Installation

```bash
npx hisn-auth selftest
```
