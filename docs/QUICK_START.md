# Quick Start — `hisn-auth` v0.4.0

## Node.js Library (`Hisn.create()`)

```ts
import { Hisn } from 'hisn-auth';
import { FileStorageAdapter } from 'hisn-auth/node';

const hisn = await Hisn.create({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  security: {
    kdf: 'standard', // Argon2id 64 MiB, t=3, p=1
    expectedRootFingerprint: process.env.HISN_ROOT_FP,
    minManifestVersion: Number(process.env.HISN_MIN_MANIFEST_VER || '1'),
  },
});

const reg = await hisn.accounts.register({
  username: 'admin',
  password: process.env.HISN_PASSWORD!,
});

// Persist reg.rootFingerprint and manifestVersion outside the vault file!
const verified = await hisn.sessions.verify(reg.sessionToken, 'accounts:admin');
console.log(verified.account.username, verified.claims.role);
```

See runnable examples in `examples/node-quickstart.mjs` and `examples/custom-storage-and-challenge-store.mjs`.

## CLI Quick Start

Raw secrets are rejected on command-line arguments (`--password`, `--val`, etc.) to prevent leaks into shell history or process listings. Pass secrets via `*-env`, `*-stdin`, or interactive hidden prompts:

```bash
npx hisn-auth init --kdf standard --suite cascade --json
HISN_PW='Str0ng!Vault#Passphrase2026' npx hisn-auth register --user admin --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='api-secret' npx hisn-auth data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json
HISN_PW='Str0ng!Vault#Passphrase2026' npx hisn-auth data get --user admin --key api_key --password-env HISN_PW --json
npx hisn-auth verify-vault --json
npx hisn-auth health --json
```
