/**
 * Runnable quickstart example for `hisn-auth` (uses compiled dist-lib).
 * Run with: node examples/node-quickstart.mjs
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const coreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
const nodeUrl = pathToFileURL(path.resolve('dist-lib/src/core/node-storage.js')).href;
const { Hisn } = await import(coreUrl);
const { FileStorageAdapter } = await import(nodeUrl);

const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hisn-example-'));
try {
  const storage = new FileStorageAdapter('vault.json', { allowedBaseDir: tmpDir });
  const hisn = await Hisn.create({
    storage,
    security: { kdf: 'interactive' }, // Use 'standard' (64 MiB) or 'paranoid' (128 MiB) in production
  });

  const demoPassword = process.env.HISN_DEMO_PW || 'Example!Strong#Pass2026';
  const reg = await hisn.accounts.register({ username: 'alice', password: demoPassword });
  await hisn.vault.setSecret('alice', demoPassword, 'service_key', 'demo-value-only');

  const verified = await hisn.sessions.verify(reg.sessionToken, 'accounts:admin');
  const secretValue = await hisn.vault.getSecret('alice', demoPassword, 'service_key');
  const health = await hisn.integrity.healthReport();

  console.log({
    user: verified.account.username,
    role: verified.claims.role,
    secretRetrieved: secretValue === 'demo-value-only',
    integrityValid: health.integrity.valid,
    manifestVersion: health.integrity.manifestVersion,
    rootFingerprintPresent: Boolean(reg.rootFingerprint),
  });
} finally {
  await fs.rm(tmpDir, { recursive: true, force: true });
}
