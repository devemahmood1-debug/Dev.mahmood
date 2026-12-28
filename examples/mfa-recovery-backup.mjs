/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Runnable example: TOTP MFA, account recovery + rotation, session revocation,
 * encrypted backup export/restore, and full vault integrity verification.
 *
 * Usage:
 *   npm run build:lib
 *   node examples/mfa-recovery-backup.mjs
 */

import assert from 'node:assert/strict';
import { Hisn, MemoryStorageAdapter, computeTotpCode } from '../dist-lib/src/core/index.js';

const hisn = await Hisn.create({
  storage: new MemoryStorageAdapter(),
  security: { kdf: 'interactive' }, // Use 'standard' (default) in production
});

// 1. Register root owner
const ownerPw = '0wner!Example#Pass2026';
const reg = await hisn.accounts.register({ username: 'admin', password: ownerPw });
console.log('1. Registered owner:', reg.account.username, '| rootFingerprint:', reg.rootFingerprint.slice(0, 16) + '...');

// 2. Store a secret and export an encrypted backup (authenticated with root owner)
await hisn.vault.setSecret('admin', ownerPw, 'service_token', 'tok_example_value');
const backupPass = 'Bkp!Archive#Pass2026';
const bundle = await hisn.backup.export(backupPass, 'interactive', {
  username: 'admin',
  password: ownerPw,
});
console.log('2. Exported encrypted backup | schema =', bundle.schema);

// 3. Two-step TOTP MFA enrollment (begin -> confirm with live 6-digit code)
const { secret } = await hisn.totp.beginEnrollment('admin', ownerPw);
const step0 = Math.floor(Date.now() / 30_000);
await hisn.totp.confirmEnrollment('admin', ownerPw, computeTotpCode(secret, step0 - 1));
const loginRes = await hisn.sessions.login({
  username: 'admin',
  password: ownerPw,
  totpCode: computeTotpCode(secret, step0),
});
console.log('3. MFA confirmed & login verified | claims.mfa =', loginRes.claims.mfa);
assert.equal(loginRes.claims.mfa, true);

// 4. Signed session revocation (next TOTP step prevents replay)
await hisn.sessions.revoke(loginRes.sessionToken, {
  username: 'admin',
  password: ownerPw,
  totpCode: computeTotpCode(secret, step0 + 1),
});
console.log('4. Revoked session token cleanly.');

// 5. Account recovery rotates password & recovery key (old recovery key is invalidated)
const newOwnerPw = '0wner!Rotated#Pass2026';
const recovered = await hisn.recovery.recover('admin', reg.recoveryKey, newOwnerPw);
assert.notEqual(recovered.newRecoveryKey, reg.recoveryKey);
console.log('5. Recovered account and rotated recovery key.');

// 6. Restore backup into a fresh vault instance and verify integrity
const restoredHisn = await Hisn.create({ storage: new MemoryStorageAdapter(), security: { kdf: 'interactive' } });
await restoredHisn.backup.import(bundle, backupPass);
const restoredSecret = await restoredHisn.vault.getSecret('admin', ownerPw, 'service_token');
assert.equal(restoredSecret, 'tok_example_value');
const report = await restoredHisn.integrity.healthReport();
assert.equal(report.integrity.valid, true);
console.log('6. Restored backup & verified vault integrity | valid =', report.integrity.valid);
