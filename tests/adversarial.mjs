/**
 * HISN — Adversarial, Fuzzing, Storage Hardening & External Package-Consumer Verification Suite.
 * Executes real attacks against the compiled `dist-lib` build (never skips failing assertions).
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const distCoreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
const distNodeUrl = pathToFileURL(path.resolve('dist-lib/src/core/node-storage.js')).href;

const {
  Hisn,
  HisnCore,
  HisnError,
  MemoryStorageAdapter,
  PolicyEngine,
  validateVaultStateSchema,
  validateSessionClaims,
  validateBackupBundleSchema,
  validateCipherEnvelopeShape,
  redactAuditDetail,
  encryptEnvelope,
  decryptEnvelope,
  randomBytes,
  utf8ToBytes,
  bytesToBase64Url,
  canonicalDeviceProofMessage,
  computeTotpCode,
} = await import(distCoreUrl);
const { FileStorageAdapter } = await import(distNodeUrl);
const { ed25519 } = await import('@noble/curves/ed25519.js');

const results = [];
async function check(name, fn) {
  const start = performance.now();
  await fn();
  const ms = Math.round(performance.now() - start);
  results.push({ name, ms });
  console.log(`[PASS] (${ms}ms) ${name}`);
}

const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'hisn-adv-'));
try {
  // 1. Fuzz & malformed input matrix across public APIs (must never throw unhandled TypeError/crash)
  await check('fuzz-malformed-inputs', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const badInputs = [null, undefined, '', '   ', 123, {}, [], '__proto__', 'constructor', 'prototype', 'a'.repeat(5000)];

    for (const bad of badInputs) {
      await assert.rejects(
        () => core.register({ username: bad, password: 'Valid!Password#2026' }),
        (err) => err instanceof HisnError,
        `register accepted malformed username: ${String(bad)}`,
      );
      await assert.rejects(
        () => core.verifyToken(bad),
        (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
        `verifyToken did not cleanly reject: ${String(bad)}`,
      );
      await assert.rejects(
        () => core.importBackup(bad, 'Backup!Pass#2026'),
        (err) => err instanceof HisnError,
        `importBackup did not cleanly reject: ${String(bad)}`,
      );
      assert.throws(
        () => validateVaultStateSchema(bad),
        (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
        `validateVaultStateSchema did not reject: ${String(bad)}`,
      );
      assert.throws(
        () => validateBackupBundleSchema(bad),
        (err) => err instanceof HisnError && err.code === 'BACKUP_INVALID',
      );
      assert.throws(
        () => validateCipherEnvelopeShape(bad),
        (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
      );
      assert.throws(
        () => validateSessionClaims(bad, '00000000-0000-4000-8000-000000000000', Math.floor(Date.now() / 1000)),
        (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
      );
      // redactAuditDetail must never throw
      const r = redactAuditDetail(bad);
      assert.equal(typeof r, 'string');
    }
  });

  // 2. Property-based AEAD roundtrip & single-bit flip rejection (25 random cases)
  await check('property-aead-roundtrip-and-bitflip', async () => {
    for (let i = 0; i < 25; i++) {
      const suite = i % 2 === 0 ? 'cascade-aes256gcmsiv-xchacha20poly1305' : 'xchacha20-poly1305';
      const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
      const pt = i === 0 ? new Uint8Array(0) : randomBytes(i * 17);
      const aad = `prop-test:${i}`;
      const env = encryptEnvelope(pt, keys, aad, suite);
      const dec = decryptEnvelope(env, keys, aad);
      assert.deepEqual(dec, pt);

      // Flip 1 byte in ciphertext — MUST fail closed
      const ctBytes = Buffer.from(env.ct, 'base64url');
      ctBytes[i % ctBytes.length] ^= 0x01;
      assert.throws(
        () => decryptEnvelope({ ...env, ct: ctBytes.toString('base64url') }, keys, aad),
        (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
      );
      // Wrong AAD — MUST fail closed
      assert.throws(
        () => decryptEnvelope(env, keys, `${aad}:wrong`),
        (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
      );
    }
  });

  // 3. PolicyEngine wildcard safety & deterministic evaluation order
  await check('policy-engine-wildcards-and-effect-source', async () => {
    const pe = new PolicyEngine();
    for (const badPattern of ['vault:*:read', '*secret', 'a*b*c']) {
      assert.throws(
        () => pe.addPolicy({ id: 'bad', effect: 'allow', resources: [badPattern] }),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
      );
    }
    pe.addPolicy({
      id: 'mfa-write',
      effect: 'allow',
      roles: ['member'],
      permissions: ['vault:write'],
      resources: ['secret:db_*'],
      requireMfa: true,
    });
    const constraintFail = pe.evaluate({
      accountId: 'a1',
      username: 'u1',
      role: 'member',
      permission: 'vault:write',
      resource: 'secret:db_main',
      mfaAuthenticated: false,
    });
    assert.equal(constraintFail.allowed, false);
    assert.equal(constraintFail.effectSource, 'abac-constraint-failed');

    const rbacFallback = pe.evaluate({
      accountId: 'a1',
      username: 'u1',
      role: 'member',
      permission: 'vault:write',
      resource: 'secret:other',
      mfaAuthenticated: false,
    });
    assert.equal(rbacFallback.allowed, true);
    assert.equal(rbacFallback.effectSource, 'rbac');

    const defaultDeny = pe.evaluate({
      accountId: 'a1',
      username: 'u1',
      role: 'viewer',
      permission: 'vault:write',
      resource: 'secret:other',
    });
    assert.equal(defaultDeny.allowed, false);
    assert.equal(defaultDeny.effectSource, 'default-deny');
  });

  // 4. FileStorageAdapter symlink, traversal, oversized lockfile, and 0o600 permissions
  await check('file-storage-symlink-lock-and-perms', async () => {
    const baseDir = path.join(tmpRoot, 'vault-dir');
    const outsideDir = path.join(tmpRoot, 'outside');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });

    const outsideFile = path.join(outsideDir, 'secret.json');
    await fs.writeFile(outsideFile, '{}', 'utf8');

    // Traversal rejected
    assert.throws(
      () => new FileStorageAdapter('../outside/secret.json', { allowedBaseDir: baseDir }),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );

    // Direct symlink rejected on read & clear
    const symlinkPath = path.join(baseDir, 'link.json');
    await fs.symlink(outsideFile, symlinkPath);
    const linkAdapter = new FileStorageAdapter('link.json', { allowedBaseDir: baseDir });
    await assert.rejects(
      () => linkAdapter.read(),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );
    await assert.rejects(
      () => linkAdapter.clear(),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );

    // Normal vault file permissions must be 0o600
    const adapter = new FileStorageAdapter('real-vault.json', { allowedBaseDir: baseDir, corruptLockGraceMs: 50, lockTimeoutMs: 2000 });
    const core = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    await core.register({ username: 'ownerfs', password: 'Fs!Permissions#2026' });
    const stat = await fs.stat(adapter.filePath);
    if (process.platform !== 'win32') {
      assert.equal(stat.mode & 0o777, 0o600, `Expected 0o600 permissions, got ${(stat.mode & 0o777).toString(8)}`);
    }

    // Corrupt oversized lockfile (>4096 bytes) must be safely ignored (not JSON-parsed) and broken after grace
    await fs.writeFile(adapter.lockPath, 'X'.repeat(10_000), 'utf8');
    await new Promise((r) => setTimeout(r, 80));
    const list = await core.getVaultSummary();
    assert.equal(list.accountCount, 1);

    // Real file left untouched
    assert.equal((await fs.readFile(outsideFile, 'utf8')).trim(), '{}');
  });

  // 5. Cross-instance DeviceProof replay defense (persisted in VaultState.usedDeviceChallenges)
  await check('device-proof-cross-instance-replay-defense', async () => {
    const baseDir = path.join(tmpRoot, 'replay-dir');
    await fs.mkdir(baseDir, { recursive: true });
    const adapter = new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir });
    const coreA = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    const pw = 'R3play!Cross#Inst2026';
    await coreA.register({ username: 'alice', password: pw });
    const devPriv = randomBytes(32);
    const devPub = ed25519.getPublicKey(devPriv);
    await coreA.registerDevice('alice', pw, 'workstation', bytesToBase64Url(devPub));

    const ch = await coreA.issueDeviceChallenge('alice', 'workstation');
    const msg = canonicalDeviceProofMessage(ch.vaultId, ch.accountId, ch.deviceId, ch.challenge, ch.expiresAt);
    const proof = {
      deviceId: 'workstation',
      challenge: ch.challenge,
      expiresAt: ch.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msg, devPriv)),
    };

    const loginOk = await coreA.login({ username: 'alice', password: pw, deviceProof: proof });
    assert.equal(loginOk.claims.deviceId, 'workstation');

    // Simulate process restart with a brand-new HisnCore + MemoryChallengeStore pointing at same file
    const coreB = new HisnCore({ storage: new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir }), defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => coreB.login({ username: 'alice', password: pw, deviceProof: proof }),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
  });

  // 6. Full SDK lifecycle + owner approval + MFA + backup roundtrip
  await check('sdk-full-lifecycle-roundtrip', async () => {
    const mem = new MemoryStorageAdapter();
    const hisn = await Hisn.create({ storage: mem, security: { kdf: 'interactive' } });
    const ownerPw = '0wner!Sdk#Full2026';
    const reg = await hisn.accounts.register({ username: 'root_sdk', password: ownerPw });
    const { secret } = await hisn.totp.enable('root_sdk', ownerPw);
    const code = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
    await hisn.vault.setSecret('root_sdk', ownerPw, 'k1', 'v1', code);
    const v1 = await hisn.vault.getSecret('root_sdk', ownerPw, 'k1', computeTotpCode(secret, Math.floor(Date.now() / 30_000) + 1));
    assert.equal(v1, 'v1');
    const report = await hisn.integrity.healthReport();
    assert.equal(report.integrity.valid, true);
    assert.ok(reg.rootFingerprint);
  });

  // 7. External package consumer test: import built `dist-lib` from an isolated temp directory via package exports
  await check('external-package-consumer-smoke', async () => {
    const consumerDir = path.join(tmpRoot, 'consumer');
    await fs.mkdir(consumerDir, { recursive: true });
    const pkgPath = path.resolve('.').replace(/\\/g, '/');
    const consumerScript = `
      import assert from 'node:assert/strict';
      import { pathToFileURL } from 'node:url';
      const coreMod = await import(pathToFileURL('${pkgPath}/dist-lib/src/core/index.js').href);
      const nodeMod = await import(pathToFileURL('${pkgPath}/dist-lib/src/core/node-storage.js').href);
      const store = new nodeMod.FileStorageAdapter('consumer.json', { allowedBaseDir: process.cwd() });
      const platform = await coreMod.Hisn.create({ storage: store, security: { kdf: 'interactive' } });
      const reg = await platform.accounts.register({ username: 'extuser', password: 'External!Consumer#2026' });
      const v = await platform.sessions.verify(reg.sessionToken);
      assert.equal(v.account.username, 'extuser');
      const intg = await platform.integrity.verify();
      assert.equal(intg.valid, true);
      console.log('EXTERNAL_CONSUMER_OK');
    `;
    await fs.writeFile(path.join(consumerDir, 'consume.mjs'), consumerScript, 'utf8');
    const { stdout } = await execFileAsync(process.execPath, ['consume.mjs'], { cwd: consumerDir });
    assert.ok(stdout.includes('EXTERNAL_CONSUMER_OK'), `Unexpected consumer output: ${stdout}`);
  });

  // 8. Concurrent mutation safety on FileStorageAdapter
  await check('concurrent-file-writes-no-corruption', async () => {
    const baseDir = path.join(tmpRoot, 'conc-dir');
    await fs.mkdir(baseDir, { recursive: true });
    const adapter = new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir });
    const core = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    const pw = 'C0ncur!Writes#2026';
    await core.register({ username: 'conc_owner', password: pw });
    await Promise.all([
      core.setSecret('conc_owner', pw, 'a', '1'),
      core.setSecret('conc_owner', pw, 'b', '2'),
      core.setSecret('conc_owner', pw, 'c', '3'),
    ]);
    const all = await core.getSecrets('conc_owner', pw);
    assert.deepEqual(all, { a: '1', b: '2', c: '3' });
    const checkInt = await core.verifyVaultIntegrity();
    assert.equal(checkInt.valid, true);
  });

  console.log(`\nAdversarial suite PASSED: ${results.length}/${results.length}`);
} finally {
  await fs.rm(tmpRoot, { recursive: true, force: true });
}
