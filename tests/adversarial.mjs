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
  computePolicyConfigHash,
  validateVaultStateSchema,
  validateSessionClaims,
  validateBackupBundleSchema,
  validateCipherEnvelopeShape,
  validateAccountPrivatePayloadSchema,
  redactAuditDetail,
  encryptEnvelope,
  decryptEnvelope,
  randomBytes,
  utf8ToBytes,
  bytesToBase64Url,
  strictBase64UrlToBytes,
  canonicalDeviceProofMessage,
  computeDeviceChallengeDigest,
  computeTotpCode,
  SessionEngine,
  MemoryChallengeStore,
  MAX_USED_DEVICE_CHALLENGES,
  KeyManager,
  VaultEngine,
  generateHybridIdentityKeys,
  generateRecoveryKey,
  parseRecoveryKey,
  normalizeUsername,
  normalizeDeviceId,
  assertSafeKey,
  publicKeysEqual,
  ROLE_PERMISSIONS,
  KDF_PROFILES,
  KDF_LIMITS,
  CRYPTO_KEY_LENGTHS,
  FORBIDDEN_KEYS,
  ALWAYS_SIGNED_AUDIT_TYPES,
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
    const msg = canonicalDeviceProofMessage(ch.vaultId, ch.challengeId, ch.deviceId, ch.challenge, ch.expiresAt);
    const proof = {
      challengeId: ch.challengeId,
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
    const { secret } = await hisn.totp.beginEnrollment('root_sdk', ownerPw);
    const step0 = Math.floor(Date.now() / 30_000);
    await hisn.totp.confirmEnrollment('root_sdk', ownerPw, computeTotpCode(secret, step0 - 1));
    const code = computeTotpCode(secret, step0);
    await hisn.vault.setSecret('root_sdk', ownerPw, 'k1', 'v1', code);
    const v1 = await hisn.vault.getSecret('root_sdk', ownerPw, 'k1', computeTotpCode(secret, step0 + 1));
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

  // 9. DeviceProof challenge validation: 31B, 33B, non-canonical Base64URL, TTL NaN/±Infinity, invalid nowSec, expiry
  await check('device-proof-lengths-canonical-base64url-ttl-nowsec', async () => {
    const store = new MemoryChallengeStore();
    const se = new SessionEngine(store);
    const devPriv = randomBytes(32);
    const devPubB64 = bytesToBase64Url(ed25519.getPublicKey(devPriv));
    const vaultId = '11111111-1111-4111-8111-111111111111';
    const accountId = '22222222-2222-4222-8222-222222222222';
    const nowSec = 1_750_000_000;
    const state = { vaultId, usedDeviceChallenges: {} };
    const record = { id: accountId };
    const payload = { trustedDevices: { dev1: devPubB64 } };

    // Reject non-finite / non-positive TTL
    for (const badTtl of [NaN, Infinity, -Infinity, 0, -30]) {
      assert.throws(
        () => se.issueDeviceChallenge(vaultId, accountId, 'dev1', badTtl, nowSec),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
        `Expected INVALID_INPUT for ttl=${String(badTtl)}`,
      );
    }

    // Reject invalid nowSec on issue & verify
    for (const badNow of [NaN, Infinity, -Infinity, 0, -10, 1234.5, Number.MAX_SAFE_INTEGER + 1]) {
      assert.throws(
        () => se.issueDeviceChallenge(vaultId, accountId, 'dev1', 60, badNow),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
        `Expected INVALID_INPUT for issue nowSec=${String(badNow)}`,
      );
      assert.throws(
        () =>
          se.verifyDeviceProof(
            state,
            record,
            payload,
            { deviceId: 'dev1', challenge: bytesToBase64Url(randomBytes(32)), expiresAt: nowSec + 60, signature: bytesToBase64Url(randomBytes(64)) },
            badNow,
          ),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
        `Expected INVALID_INPUT for verify nowSec=${String(badNow)}`,
      );
    }

    // Finite TTL bounds preserved (clamped to [15, 300])
    const shortCh = se.issueDeviceChallenge(vaultId, accountId, 'dev1', 1, nowSec);
    assert.equal(shortCh.expiresAt - shortCh.issuedAt, 15);
    const longCh = se.issueDeviceChallenge(vaultId, accountId, 'dev1', 9999, nowSec);
    assert.equal(longCh.expiresAt - longCh.issuedAt, 300);

    // Reject 31-byte and 33-byte challenges
    for (const badLen of [31, 33]) {
      const badChallenge = bytesToBase64Url(randomBytes(badLen));
      const badChallengeId = '77777777-7777-4777-8777-77777777777' + (badLen === 31 ? '1' : '2');
      const expiresAt = nowSec + 60;
      const digest = computeDeviceChallengeDigest(vaultId, badChallengeId, accountId, 'dev1', badChallenge, expiresAt);
      store.save(digest, { challengeId: badChallengeId, vaultId, accountId, deviceId: 'dev1', challenge: badChallenge, issuedAt: nowSec, expiresAt });
      const msg = canonicalDeviceProofMessage(vaultId, badChallengeId, 'dev1', badChallenge, expiresAt);
      const sig = bytesToBase64Url(ed25519.sign(msg, devPriv));
      assert.throws(
        () => se.verifyDeviceProof(state, record, payload, { challengeId: badChallengeId, deviceId: 'dev1', challenge: badChallenge, expiresAt, signature: sig }, nowSec),
        (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
        `Expected AUTH_FAILED for ${badLen}-byte challenge`,
      );
    }

    // Reject non-canonical Base64URL (non-zero trailing bits in 43rd char of 32-byte value, padding, whitespace)
    const ch = se.issueDeviceChallenge(vaultId, accountId, 'dev1', 60, nowSec);
    const b64Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const lastIdx = b64Alphabet.indexOf(ch.challenge[42]);
    // Toggle lowest unused trailing bit (bit 0 -> non-canonical encoding of identical 32 bytes!)
    const nonCanonicalChallenge = ch.challenge.slice(0, 42) + b64Alphabet[lastIdx ^ 1];
    assert.throws(() => strictBase64UrlToBytes(nonCanonicalChallenge), (err) => err instanceof HisnError);
    assert.throws(() => strictBase64UrlToBytes(`${ch.challenge}=`), (err) => err instanceof HisnError);
    assert.throws(() => strictBase64UrlToBytes(` ${ch.challenge}`), (err) => err instanceof HisnError);
    const msgValid = canonicalDeviceProofMessage(vaultId, ch.challengeId, 'dev1', ch.challenge, ch.expiresAt);
    const validSig = bytesToBase64Url(ed25519.sign(msgValid, devPriv));
    assert.throws(
      () =>
        se.verifyDeviceProof(
          state,
          record,
          payload,
          { challengeId: ch.challengeId, deviceId: 'dev1', challenge: nonCanonicalChallenge, expiresAt: ch.expiresAt, signature: validSig },
          nowSec,
        ),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Reject non-canonical Base64URL signature
    const sigLastIdx = b64Alphabet.indexOf(validSig[85]);
    const nonCanonicalSig = validSig.slice(0, 85) + b64Alphabet[sigLastIdx ^ 1];
    assert.throws(
      () =>
        se.verifyDeviceProof(
          state,
          record,
          payload,
          { challengeId: ch.challengeId, deviceId: 'dev1', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: nonCanonicalSig },
          nowSec,
        ),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );

    // Reject expired challenge
    const expCh = se.issueDeviceChallenge(vaultId, accountId, 'dev1', 15, nowSec);
    const expMsg = canonicalDeviceProofMessage(vaultId, expCh.challengeId, 'dev1', expCh.challenge, expCh.expiresAt);
    const expSig = bytesToBase64Url(ed25519.sign(expMsg, devPriv));
    assert.throws(
      () =>
        se.verifyDeviceProof(
          state,
          record,
          payload,
          { challengeId: expCh.challengeId, deviceId: 'dev1', challenge: expCh.challenge, expiresAt: expCh.expiresAt, signature: expSig },
          expCh.expiresAt,
        ),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
  });

  // 10. Invalid signature MUST NOT consume a valid challenge + subsequent valid proof succeeds + replay blocked
  await check('device-proof-invalid-sig-does-not-burn-challenge-and-replay-blocked', async () => {
    const se = new SessionEngine();
    const devPriv = randomBytes(32);
    const devPubB64 = bytesToBase64Url(ed25519.getPublicKey(devPriv));
    const wrongPriv = randomBytes(32);
    const vaultId = '33333333-3333-4333-8333-333333333333';
    const accountId = '44444444-4444-4444-8444-444444444444';
    const nowSec = 1_750_000_000;
    const state = { vaultId, usedDeviceChallenges: {} };
    const record = { id: accountId };
    const payload = { trustedDevices: { laptop: devPubB64 } };

    const ch = se.issueDeviceChallenge(vaultId, accountId, 'laptop', 120, nowSec);
    const msg = canonicalDeviceProofMessage(vaultId, ch.challengeId, 'laptop', ch.challenge, ch.expiresAt);
    const forgedSig = bytesToBase64Url(ed25519.sign(msg, wrongPriv));
    const realSig = bytesToBase64Url(ed25519.sign(msg, devPriv));

    // Attempt with invalid signature — MUST fail
    assert.throws(
      () => se.verifyDeviceProof(state, record, payload, { challengeId: ch.challengeId, deviceId: 'laptop', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: forgedSig }, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Legitimate user using the SAME challenge with valid signature — MUST succeed!
    const okDev = se.verifyDeviceProof(state, record, payload, { challengeId: ch.challengeId, deviceId: 'laptop', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: realSig }, nowSec);
    assert.equal(okDev, 'laptop');
    // Replaying the now-consumed valid proof — MUST fail!
    assert.throws(
      () => se.verifyDeviceProof(state, record, payload, { challengeId: ch.challengeId, deviceId: 'laptop', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: realSig }, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
  });

  // 11. Two concurrent login attempts with the same DeviceProof: exactly 1 succeeds, 1 fails
  await check('device-proof-concurrent-consumption-exactly-one-succeeds', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'C0ncur!DevProof#2026';
    await core.register({ username: 'bob_dp', password: pw });
    const devPriv = randomBytes(32);
    await core.registerDevice('bob_dp', pw, 'phone', bytesToBase64Url(ed25519.getPublicKey(devPriv)));
    const ch = await core.issueDeviceChallenge('bob_dp', 'phone');
    const msg = canonicalDeviceProofMessage(ch.vaultId, ch.challengeId, ch.deviceId, ch.challenge, ch.expiresAt);
    const proof = {
      challengeId: ch.challengeId,
      deviceId: 'phone',
      challenge: ch.challenge,
      expiresAt: ch.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msg, devPriv)),
    };

    const settled = await Promise.allSettled([
      core.login({ username: 'bob_dp', password: pw, deviceProof: proof }),
      core.login({ username: 'bob_dp', password: pw, deviceProof: proof }),
    ]);
    const okCount = settled.filter((r) => r.status === 'fulfilled').length;
    const failCount = settled.filter((r) => r.status === 'rejected').length;
    assert.equal(okCount, 1, 'Exactly one concurrent attempt must succeed');
    assert.equal(failCount, 1, 'Exactly one concurrent attempt must fail');
    const rejected = settled.find((r) => r.status === 'rejected');
    assert.ok(rejected.reason instanceof HisnError && rejected.reason.code === 'AUTH_FAILED');
  });

  // 12. Restart behavior: MemoryChallengeStore drops unconsumed challenge (fail-closed) + persisted usedDeviceChallenges blocks replay
  await check('device-proof-restart-memory-loss-and-persisted-replay-block', async () => {
    const baseDir = path.join(tmpRoot, 'restart-dir');
    await fs.mkdir(baseDir, { recursive: true });
    const pw = 'R3start!Test#2026';
    const core1 = new HisnCore({ storage: new FileStorageAdapter('v.json', { allowedBaseDir: baseDir }), defaultKdfProfile: 'interactive' });
    await core1.register({ username: 'carol', password: pw });
    const devPriv = randomBytes(32);
    await core1.registerDevice('carol', pw, 'key1', bytesToBase64Url(ed25519.getPublicKey(devPriv)));

    // (a) Unconsumed challenge issued on core1 MUST fail on core2 (MemoryChallengeStore is non-persistent)
    const chPending = await core1.issueDeviceChallenge('carol', 'key1');
    const msgPending = canonicalDeviceProofMessage(chPending.vaultId, chPending.challengeId, chPending.deviceId, chPending.challenge, chPending.expiresAt);
    const proofPending = {
      challengeId: chPending.challengeId,
      deviceId: 'key1',
      challenge: chPending.challenge,
      expiresAt: chPending.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msgPending, devPriv)),
    };
    const core2 = new HisnCore({ storage: new FileStorageAdapter('v.json', { allowedBaseDir: baseDir }), defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => core2.login({ username: 'carol', password: pw, deviceProof: proofPending }),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );

    // (b) Already-consumed challenge MUST still be rejected even with a custom persistent store re-supplying it
    const chUsed = await core1.issueDeviceChallenge('carol', 'key1');
    const msgUsed = canonicalDeviceProofMessage(chUsed.vaultId, chUsed.challengeId, chUsed.deviceId, chUsed.challenge, chUsed.expiresAt);
    const proofUsed = {
      challengeId: chUsed.challengeId,
      deviceId: 'key1',
      challenge: chUsed.challenge,
      expiresAt: chUsed.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msgUsed, devPriv)),
    };
    await core1.login({ username: 'carol', password: pw, deviceProof: proofUsed });

    const diskState = await new FileStorageAdapter('v.json', { allowedBaseDir: baseDir }).read();
    const acc = Object.values(diskState.accounts)[0];
    const storedReplay = { ...chUsed, accountId: acc.id };
    const replayStore = {
      save() {},
      consumeIf(_digest, _nowSec, predicate) {
        return predicate({ ...storedReplay }) ? { ...storedReplay } : null;
      },
    };
    const seReplay = new SessionEngine(replayStore);
    assert.throws(
      () =>
        seReplay.verifyDeviceProof(
          diskState,
          acc,
          { trustedDevices: { key1: bytesToBase64Url(ed25519.getPublicKey(devPriv)) } },
          proofUsed,
          Math.floor(Date.now() / 1000),
        ),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
  });

  // 13. ChallengeStore & usedDeviceChallenges capacity limits fail closed (no eviction of unexpired entries)
  await check('device-proof-capacity-limit-fails-closed', async () => {
    const store = new MemoryChallengeStore({
      maxTotal: MAX_USED_DEVICE_CHALLENGES,
      maxPerAccount: MAX_USED_DEVICE_CHALLENGES,
      maxPerDevice: MAX_USED_DEVICE_CHALLENGES,
    });
    const se = new SessionEngine(store);
    const vaultId = '55555555-5555-4555-8555-555555555555';
    const accountId = '66666666-6666-4666-8666-666666666666';
    const nowSec = Math.floor(Date.now() / 1000);
    for (let i = 0; i < MAX_USED_DEVICE_CHALLENGES; i++) {
      se.issueDeviceChallenge(vaultId, accountId, 'dev1', 120, nowSec);
    }
    assert.throws(
      () => se.issueDeviceChallenge(vaultId, accountId, 'dev1', 120, nowSec),
      (err) => err instanceof HisnError && err.code === 'CAPACITY_EXCEEDED',
    );

    // Also verify usedDeviceChallenges full fails closed WITHOUT consuming active challenge
    const devPriv = randomBytes(32);
    const devPubB64 = bytesToBase64Url(ed25519.getPublicKey(devPriv));
    const se2 = new SessionEngine();
    const ch = se2.issueDeviceChallenge(vaultId, accountId, 'dev1', 120, nowSec);
    const fullUsed = {};
    for (let i = 0; i < MAX_USED_DEVICE_CHALLENGES; i++) {
      fullUsed[`d${String(i).padStart(42, '0')}`] = nowSec + 120;
    }
    const msg = canonicalDeviceProofMessage(vaultId, ch.challengeId, 'dev1', ch.challenge, ch.expiresAt);
    const sig = bytesToBase64Url(ed25519.sign(msg, devPriv));
    assert.throws(
      () =>
        se2.verifyDeviceProof(
          { vaultId, usedDeviceChallenges: fullUsed },
          { id: accountId },
          { trustedDevices: { dev1: devPubB64 } },
          { challengeId: ch.challengeId, deviceId: 'dev1', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: sig },
          nowSec,
        ),
      (err) => err instanceof HisnError && err.code === 'CAPACITY_EXCEEDED',
    );
    // Challenge MUST remain unconsumed after CAPACITY_EXCEEDED
    const recoveredDev = se2.verifyDeviceProof(
      { vaultId, usedDeviceChallenges: {} },
      { id: accountId },
      { trustedDevices: { dev1: devPubB64 } },
      { challengeId: ch.challengeId, deviceId: 'dev1', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: sig },
      nowSec,
    );
    assert.equal(recoveredDev, 'dev1');
  });

  // 14. Storage write failure MUST fail closed (no sessionToken returned!)
  await check('device-proof-storage-write-failure-fails-closed', async () => {
    const inner = new MemoryStorageAdapter();
    let failWrites = false;
    const flakyStorage = {
      read: () => inner.read(),
      write: async (s) => {
        if (failWrites) throw new Error('DISK_FULL_SIMULATED');
        return inner.write(s);
      },
      clear: () => inner.clear(),
      withLock: (fn) => inner.withLock(fn),
      getExternalAnchor: () => inner.getExternalAnchor(),
      setExternalAnchor: (a) => inner.setExternalAnchor(a),
    };
    const core = new HisnCore({ storage: flakyStorage, defaultKdfProfile: 'interactive' });
    const pw = 'Flaky!Write#2026';
    await core.register({ username: 'dave', password: pw });
    const devPriv = randomBytes(32);
    await core.registerDevice('dave', pw, 'work', bytesToBase64Url(ed25519.getPublicKey(devPriv)));
    const ch = await core.issueDeviceChallenge('dave', 'work');
    const msg = canonicalDeviceProofMessage(ch.vaultId, ch.challengeId, ch.deviceId, ch.challenge, ch.expiresAt);
    const proof = {
      challengeId: ch.challengeId,
      deviceId: 'work',
      challenge: ch.challenge,
      expiresAt: ch.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msg, devPriv)),
    };
    failWrites = true;
    await assert.rejects(
      () => core.login({ username: 'dave', password: pw, deviceProof: proof }),
      /DISK_FULL_SIMULATED/,
    );
  });

  // 15. Challenge binding mismatch (wrong vault, wrong account, wrong device)
  await check('device-proof-binding-mismatch-rejected', async () => {
    const se = new SessionEngine();
    const devPriv = randomBytes(32);
    const devPubB64 = bytesToBase64Url(ed25519.getPublicKey(devPriv));
    const vA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const vB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const a1 = '11111111-1111-4111-8111-111111111111';
    const a2 = '22222222-2222-4222-8222-222222222222';
    const nowSec = 1_750_000_000;
    const ch = se.issueDeviceChallenge(vA, a1, 'devA', 120, nowSec);
    const payload = { trustedDevices: { devA: devPubB64, devB: devPubB64 } };

    // Wrong account
    const msgA2 = canonicalDeviceProofMessage(vA, ch.challengeId, 'devA', ch.challenge, ch.expiresAt);
    assert.throws(
      () => se.verifyDeviceProof({ vaultId: vA, usedDeviceChallenges: {} }, { id: a2 }, payload, { challengeId: ch.challengeId, deviceId: 'devA', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: bytesToBase64Url(ed25519.sign(msgA2, devPriv)) }, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Wrong device
    const msgDevB = canonicalDeviceProofMessage(vA, ch.challengeId, 'devB', ch.challenge, ch.expiresAt);
    assert.throws(
      () => se.verifyDeviceProof({ vaultId: vA, usedDeviceChallenges: {} }, { id: a1 }, payload, { challengeId: ch.challengeId, deviceId: 'devB', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: bytesToBase64Url(ed25519.sign(msgDevB, devPriv)) }, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Wrong vault
    const msgVB = canonicalDeviceProofMessage(vB, ch.challengeId, 'devA', ch.challenge, ch.expiresAt);
    assert.throws(
      () => se.verifyDeviceProof({ vaultId: vB, usedDeviceChallenges: {} }, { id: a1 }, payload, { challengeId: ch.challengeId, deviceId: 'devA', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: bytesToBase64Url(ed25519.sign(msgVB, devPriv)) }, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Original legitimate binding MUST still succeed (none of the mismatches consumed it!)
    const msgOk = canonicalDeviceProofMessage(vA, ch.challengeId, 'devA', ch.challenge, ch.expiresAt);
    const verified = se.verifyDeviceProof({ vaultId: vA, usedDeviceChallenges: {} }, { id: a1 }, payload, { challengeId: ch.challengeId, deviceId: 'devA', challenge: ch.challenge, expiresAt: ch.expiresAt, signature: bytesToBase64Url(ed25519.sign(msgOk, devPriv)) }, nowSec);
    assert.equal(verified, 'devA');
  });

  // 16. Session invalidation via tokenVersion: target invalidated, unrelated account stays valid + deep audit redaction
  await check('session-invalidation-scoped-and-nested-audit-redaction', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const ownerPw = '0wner!SessInv#2026';
    const userPw = 'M3mber!SessInv#2026';
    const ownerReg = await core.register({ username: 'owner_s', password: ownerPw });
    const memberReg = await core.register({ username: 'member_s', password: userPw, role: 'member' });

    const devPriv = randomBytes(32);
    await core.registerDevice('member_s', userPw, 'tablet', bytesToBase64Url(ed25519.getPublicKey(devPriv)));
    const memberLoginBefore = await core.login({ username: 'member_s', password: userPw });

    // Revoking member's device MUST invalidate member's old session token
    await core.revokeDevice('member_s', userPw, 'tablet');
    await assert.rejects(
      () => core.verifyToken(memberLoginBefore.sessionToken),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
    );
    await assert.rejects(
      () => core.verifyToken(memberReg.sessionToken),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
    );
    // Unrelated account (owner) MUST remain valid!
    const ownerSession = await core.verifyToken(ownerReg.sessionToken);
    assert.equal(ownerSession.account.username, 'owner_s');

    // Deep nested audit redaction across objects, arrays, mixed casing & new secret headers
    const rawNested = JSON.stringify({
      user: 'alice',
      nested: {
        client_secret: 'TOP_SECRET_1',
        'Set-Cookie': 'sid=SECRET_COOKIE_2',
        sessionId: 'SESS_SECRET_3',
        csrf_token: 'CSRF_SECRET_4',
        items: [{ device_challenge: 'CHAL_SECRET_5', totpCode: '123456', note: 'keep-me' }],
      },
      deviceProof: { sig: 'SIG_SECRET_6' },
    });
    const scrubbed = redactAuditDetail(rawNested);
    for (const leaked of ['TOP_SECRET_1', 'SECRET_COOKIE_2', 'SESS_SECRET_3', 'CSRF_SECRET_4', 'CHAL_SECRET_5', '123456', 'SIG_SECRET_6']) {
      assert.equal(scrubbed.includes(leaked), false, `Secret leaked in scrubbed JSON: ${leaked}`);
    }
    assert.equal(scrubbed.includes('keep-me'), true);

    const freeText = 'hdr cookie="MY_COOKIE_7" password="esc\\"quote\\"pw" challenge=RAW_CHAL_8 key=my_entry';
    const scrubbedFree = redactAuditDetail(freeText);
    for (const leaked of ['MY_COOKIE_7', 'esc\\"quote\\"pw', 'RAW_CHAL_8']) {
      assert.equal(scrubbedFree.includes(leaked), false, `Secret leaked in scrubbed text: ${leaked}`);
    }
    assert.equal(scrubbedFree.includes('key=my_entry'), true);
  });

  // 17. Custom ChallengeStore security contract enforcement (reject legacy stores + fail closed on misbehavior)
  await check('custom-challenge-store-contract-and-atomicity', async () => {
    const devPriv = randomBytes(32);
    const devPubB64 = bytesToBase64Url(ed25519.getPublicKey(devPriv));
    const wrongPriv = randomBytes(32);
    const vaultId = '77777777-7777-4777-8777-777777777777';
    const accountId = '88888888-8888-4888-8888-888888888888';
    const nowSec = 1_750_000_000;

    // (a) Legacy consume()-only store, peek()+consume() store, missing save(), and primitives MUST be rejected
    const invalidStores = [
      null,
      'invalid',
      42,
      {},
      { save() {} },
      { consumeIf() { return null; } },
      { save() {}, consume() { return null; } },
      { save() {}, peek() { return null; }, consume() { return null; } },
    ];
    for (const badStore of invalidStores) {
      assert.throws(
        () => new SessionEngine(badStore),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
        'SessionEngine MUST reject non-compliant ChallengeStore',
      );
      assert.throws(
        () => new HisnCore({ storage: new MemoryStorageAdapter(), challengeStore: badStore }),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
        'HisnCore MUST reject non-compliant ChallengeStore',
      );
    }

    // (b) Compliant custom atomic ChallengeStore: bad sig MUST NOT consume; valid sig MUST succeed once; replay rejected
    const map = new Map();
    const customStore = {
      save(digest, meta) {
        if (map.has(digest)) throw new HisnError('AUTH_FAILED', 'duplicate');
        map.set(digest, { ...meta });
      },
      consumeIf(digest, ts, predicate) {
        const entry = map.get(digest);
        if (!entry || entry.expiresAt <= ts) return null;
        const snap = { ...entry };
        if (predicate(snap) !== true) return null;
        if (map.get(digest) !== entry) return null;
        map.delete(digest);
        return snap;
      },
    };
    const customSe = new SessionEngine(customStore);
    const ch = customSe.issueDeviceChallenge(vaultId, accountId, 'custom-dev', 120, nowSec);
    const msg = canonicalDeviceProofMessage(vaultId, ch.challengeId, 'custom-dev', ch.challenge, ch.expiresAt);
    const badProof = {
      challengeId: ch.challengeId,
      deviceId: 'custom-dev',
      challenge: ch.challenge,
      expiresAt: ch.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msg, wrongPriv)),
    };
    const goodProof = {
      challengeId: ch.challengeId,
      deviceId: 'custom-dev',
      challenge: ch.challenge,
      expiresAt: ch.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msg, devPriv)),
    };
    const state = { vaultId, usedDeviceChallenges: {} };
    const record = { id: accountId };
    const payload = { trustedDevices: { 'custom-dev': devPubB64 } };

    assert.throws(
      () => customSe.verifyDeviceProof(state, record, payload, badProof, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    assert.equal(map.size, 1, 'Custom store MUST keep challenge unconsumed after invalid signature');
    assert.equal(customSe.verifyDeviceProof(state, record, payload, goodProof, nowSec), 'custom-dev');
    assert.equal(map.size, 0, 'Custom store MUST delete challenge after valid verification');
    assert.throws(
      () => customSe.verifyDeviceProof(state, record, payload, goodProof, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );

    // (c) Misbehaving custom stores MUST fail closed in SessionEngine.verifyDeviceProof
    const makeProofWithStore = (consumeIfImpl) => {
      let saved;
      const se = new SessionEngine({
        save(_d, m) { saved = { ...m }; },
        consumeIf(d, ts, pred) { return consumeIfImpl(saved, d, ts, pred); },
      });
      const issued = se.issueDeviceChallenge(vaultId, accountId, 'custom-dev', 120, nowSec);
      const m = canonicalDeviceProofMessage(vaultId, issued.challengeId, 'custom-dev', issued.challenge, issued.expiresAt);
      return {
        se,
        issued,
        good: {
          challengeId: issued.challengeId,
          deviceId: 'custom-dev',
          challenge: issued.challenge,
          expiresAt: issued.expiresAt,
          signature: bytesToBase64Url(ed25519.sign(m, devPriv)),
        },
        bad: {
          challengeId: issued.challengeId,
          deviceId: 'custom-dev',
          challenge: issued.challenge,
          expiresAt: issued.expiresAt,
          signature: bytesToBase64Url(ed25519.sign(m, wrongPriv)),
        },
      };
    };

    // Skips predicate entirely
    const skipPred = makeProofWithStore((saved) => saved);
    assert.throws(
      () => skipPred.se.verifyDeviceProof({ vaultId, usedDeviceChallenges: {} }, record, payload, skipPred.good, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Ignores predicate returning false
    const ignoreFalse = makeProofWithStore((saved, _d, _ts, pred) => { pred(saved); return saved; });
    assert.throws(
      () => ignoreFalse.se.verifyDeviceProof({ vaultId, usedDeviceChallenges: {} }, record, payload, ignoreFalse.bad, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Invokes predicate twice
    const doublePred = makeProofWithStore((saved, _d, _ts, pred) => {
      const a = pred(saved);
      const b = pred(saved);
      return a && b ? saved : null;
    });
    assert.throws(
      () => doublePred.se.verifyDeviceProof({ vaultId, usedDeviceChallenges: {} }, record, payload, doublePred.good, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Returns mismatched metadata after predicate passes
    const mismatchReturn = makeProofWithStore((saved, _d, _ts, pred) => {
      return pred(saved) ? { ...saved, deviceId: 'evil-dev' } : null;
    });
    assert.throws(
      () => mismatchReturn.se.verifyDeviceProof({ vaultId, usedDeviceChallenges: {} }, record, payload, mismatchReturn.good, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Returns a Promise instead of synchronous DeviceChallenge | null
    const asyncReturn = makeProofWithStore((saved, _d, _ts, pred) => {
      pred(saved);
      return Promise.resolve(saved);
    });
    assert.throws(
      () => asyncReturn.se.verifyDeviceProof({ vaultId, usedDeviceChallenges: {} }, record, payload, asyncReturn.good, nowSec),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
  });

  // 18. MemoryChallengeStore consumeIf: throwing predicate, truthy non-boolean predicate, and re-entrant predicate
  await check('memory-challenge-store-atomic-edge-cases', async () => {
    const store = new MemoryChallengeStore();
    const se = new SessionEngine(store);
    const vaultId = '99999999-9999-4999-8999-999999999999';
    const accountId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const nowSec = Math.floor(Date.now() / 1000);
    const ch = se.issueDeviceChallenge(vaultId, accountId, 'edge-dev', 120, nowSec);
    const digest = computeDeviceChallengeDigest(vaultId, ch.challengeId, accountId, 'edge-dev', ch.challenge, ch.expiresAt);

    // Throwing predicate MUST leave challenge unconsumed
    assert.throws(
      () => store.consumeIf(digest, nowSec, () => { throw new Error('PRED_BOOM'); }),
      /PRED_BOOM/,
    );
    // Truthy non-boolean return MUST NOT consume challenge
    assert.equal(store.consumeIf(digest, nowSec, () => 'yes'), null);

    // Re-entrant double-consume: inner succeeds, outer sees entry changed and returns null
    let innerResult = null;
    const outerResult = store.consumeIf(digest, nowSec, () => {
      innerResult = store.consumeIf(digest, nowSec, () => true);
      return true;
    });
    assert.ok(innerResult && innerResult.challenge === ch.challenge, 'Inner re-entrant call consumes once');
    assert.equal(outerResult, null, 'Outer call MUST NOT succeed after inner already consumed');
  });

  // 19. Concurrent password change with active session verification & device revocation
  await check('concurrency-password-change-and-device-revocation', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const oldPw = '0ld!PassWord#2026';
    const newPw = 'N3w!PassWord#2026';
    const reg = await core.register({ username: 'conc_pw', password: oldPw });
    const devPriv = randomBytes(32);
    await core.registerDevice('conc_pw', oldPw, 'laptop1', bytesToBase64Url(ed25519.getPublicKey(devPriv)));
    const beforeSess = await core.login({ username: 'conc_pw', password: oldPw });

    // Run password change concurrently with multiple verifications; never corrupt vault or throw internal error
    const ops = await Promise.allSettled([
      core.changePassword('conc_pw', oldPw, newPw),
      core.verifyToken(beforeSess.sessionToken),
      core.verifyToken(reg.sessionToken),
    ]);
    assert.equal(ops[0].status, 'fulfilled', 'Password change must succeed');
    // After password change completes, ALL prior tokens MUST be invalidated
    await assert.rejects(
      () => core.verifyToken(beforeSess.sessionToken),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
    );
    await assert.rejects(
      () => core.verifyToken(reg.sessionToken),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
    );
    // New password logs in cleanly and revoking device bumps version again
    const afterSess = await core.login({ username: 'conc_pw', password: newPw });
    await Promise.all([
      core.revokeDevice('conc_pw', newPw, 'laptop1'),
      core.verifyVaultIntegrity(),
    ]);
    await assert.rejects(
      () => core.verifyToken(afterSess.sessionToken),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
    );
    const finalInt = await core.verifyVaultIntegrity();
    assert.equal(finalInt.valid, true);
  });

  // 20. Concurrent backup restore serialized with reads/writes
  await check('concurrency-backup-restore-serialized', async () => {
    const baseDir = path.join(tmpRoot, 'backup-conc-dir');
    await fs.mkdir(baseDir, { recursive: true });
    const adapter = new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir });
    const core = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    const pw = 'Bkp!OwnerPass#2026';
    const bkpPw = 'Backup!Pass#2026';
    await core.register({ username: 'bkp_owner', password: pw });
    await core.setSecret('bkp_owner', pw, 'snap', 'v1');
    const bundle = await core.exportBackup(bkpPw, 'interactive', { username: 'bkp_owner', password: pw });
    await core.setSecret('bkp_owner', pw, 'snap', 'v2');

    // Run importBackup concurrently with read & integrity check — lock must serialize without corruption
    const settled = await Promise.allSettled([
      core.importBackup(bundle, bkpPw, { username: 'bkp_owner', password: pw }),
      core.getSecret('bkp_owner', pw, 'snap'),
      core.verifyVaultIntegrity(),
    ]);
    assert.equal(settled[0].status, 'fulfilled', 'Authorized backup restore must succeed');
    assert.equal(settled[1].status, 'fulfilled', 'Serialized secret read must succeed');
    assert.ok(settled[1].value === 'v1' || settled[1].value === 'v2');
    assert.equal(settled[2].status, 'fulfilled');
    assert.equal(settled[2].value.valid, true);
    assert.equal(await core.getSecret('bkp_owner', pw, 'snap'), 'v1');
    assert.equal((await core.verifyVaultIntegrity()).valid, true);
  });

  // 21. KeyManager full wrap/recovery/payload tamper suite + VaultEngine strict Base64URL check
  await check('key-manager-wrap-recovery-payload-tamper-and-vault-strict-b64', async () => {
    const km = new KeyManager();
    const ve = new VaultEngine();
    const suite = 'cascade-aes256gcmsiv-xchacha20poly1305';
    const vaultId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    const accountId = '11111111-2222-4333-8444-555555555555';
    const dek = randomBytes(32);
    const ids = generateHybridIdentityKeys();
    const publicKeys = {
      ed25519: bytesToBase64Url(ids.ed25519Public),
      mlDsa87: bytesToBase64Url(ids.mlDsa87Public),
      x25519: bytesToBase64Url(ids.x25519Public),
      mlKem1024: bytesToBase64Url(ids.mlKem1024Public),
    };
    const pwWrap = await km.buildPasswordWrap(dek, 'KM!Strong#Pass2026', accountId, 'interactive', suite);
    const rec = generateRecoveryKey();
    const recWrap = km.buildRecoveryWrap(dek, rec.rawBytes, accountId, suite);
    assert.ok(recWrap.salt && recWrap.verifier && recWrap.wrappedDek);
    assert.deepEqual(parseRecoveryKey(rec.formatted), rec.rawBytes);

    const payload = {
      accountId,
      username: 'km_user',
      vaultId,
      publicKeys,
      displayName: 'KM User',
      ed25519SecretKey: bytesToBase64Url(ids.ed25519Secret),
      mlDsa87SecretKey: bytesToBase64Url(ids.mlDsa87Secret),
      x25519SecretKey: bytesToBase64Url(ids.x25519Secret),
      mlKem1024SecretKey: bytesToBase64Url(ids.mlKem1024Secret),
      totpSecret: null,
      totpLastStepUsed: -1,
      secrets: { note: 'top-secret' },
      trustedDevices: {},
      notes: '',
    };
    const encryptedPayload = km.encryptPayload(dek, payload, accountId, suite);
    const record = {
      id: accountId,
      username: 'km_user',
      role: 'owner',
      publicKeys,
      passwordWrap: pwWrap,
      recoveryWrap: recWrap,
      encryptedPayload,
    };
    const state = { vaultId };

    // Valid unwrap & decrypt
    const unwrapped = await km.unwrapDekWithPassword(record, 'KM!Strong#Pass2026');
    assert.deepEqual(unwrapped, dek);
    const decoded = km.decryptAndVerifyPayload(state, unwrapped, record);
    assert.equal(decoded.secrets.note, 'top-secret');

    // Wrong password returns null
    assert.equal(await km.unwrapDekWithPassword(record, 'Wrong!Password#2026'), null);

    // Tampered authVerifier returns null
    const badVerifierRecord = { ...record, passwordWrap: { ...pwWrap, authVerifier: bytesToBase64Url(randomBytes(32)) } };
    assert.equal(await km.unwrapDekWithPassword(badVerifierRecord, 'KM!Strong#Pass2026'), null);

    // Tampered encryptedPayload ciphertext fails closed
    const badCt = Buffer.from(encryptedPayload.ct, 'base64url');
    badCt[0] ^= 0x01;
    assert.throws(
      () => km.decryptAndVerifyPayload(state, dek, { ...record, encryptedPayload: { ...encryptedPayload, ct: badCt.toString('base64url') } }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );

    // Metadata mismatch (vaultId / username / publicKeys) fails closed
    assert.throws(
      () => km.decryptAndVerifyPayload({ vaultId: '99999999-9999-4999-8999-999999999999' }, dek, record),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    assert.throws(
      () => km.decryptAndVerifyPayload(state, dek, { ...record, username: 'other_user' }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    assert.throws(
      () => km.decryptAndVerifyPayload(state, dek, { ...record, publicKeys: { ...publicKeys, x25519: bytesToBase64Url(randomBytes(32)) } }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );

    // VaultEngine seal/unseal roundtrip + non-canonical Base64URL rejection
    const sealed = ve.sealForRecipient(record, 'pq-sealed-hello');
    assert.equal(ve.unsealForAccount(record, payload, sealed), 'pq-sealed-hello');
    const b64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = b64.indexOf(sealed.ephemeralX25519Public[42]);
    const nonCanonEph = sealed.ephemeralX25519Public.slice(0, 42) + b64[last ^ 1];
    assert.throws(
      () => ve.unsealForAccount(record, payload, { ...sealed, ephemeralX25519Public: nonCanonEph }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    // Wrong recipient rejected
    assert.throws(
      () => ve.unsealForAccount({ ...record, id: 'other-id' }, payload, sealed),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Bad sealed schema rejected
    assert.throws(
      () => ve.unsealForAccount(record, payload, { ...sealed, schema: 'hisn-pq-sealed/v99' }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
  });

  // 22. IdentityValidator normalization, forbidden keys & publicKeysEqual
  await check('identity-validator-normalization-and-forbidden-keys', async () => {
    assert.equal(normalizeUsername('  Alice_01.Test  '), 'alice_01.test');
    assert.equal(normalizeUsername('a'.repeat(32)), 'a'.repeat(32));
    for (const bad of ['ab', 'a'.repeat(33), 'bad user', 'user@home', '__proto__', 'constructor', 'prototype', 123, null]) {
      assert.throws(() => normalizeUsername(bad), (err) => err instanceof HisnError && err.code === 'INVALID_INPUT');
    }

    assert.equal(normalizeDeviceId('  Work-Laptop_01.a  '), 'Work-Laptop_01.a');
    for (const bad of ['ab', 'x'.repeat(65), 'bad device', '__proto__', 'constructor', 'prototype', null]) {
      assert.throws(() => normalizeDeviceId(bad), (err) => err instanceof HisnError && err.code === 'INVALID_INPUT');
    }

    assert.equal(assertSafeKey('  api_key  ', 'المفتاح'), 'api_key');
    for (const bad of ['', '   ', '__proto__', 'constructor', 'prototype', 42]) {
      assert.throws(() => assertSafeKey(bad, 'المفتاح'), (err) => err instanceof HisnError && err.code === 'INVALID_INPUT');
    }

    const baseKeys = { ed25519: 'AAAA', mlDsa87: 'BBBB', x25519: 'CCCC', mlKem1024: 'DDDD' };
    assert.equal(publicKeysEqual(baseKeys, { ...baseKeys }), true);
    assert.equal(publicKeysEqual(baseKeys, { ...baseKeys, ed25519: 'AAAB' }), false);
    assert.equal(publicKeysEqual(baseKeys, { ...baseKeys, mlDsa87: 'BBBC' }), false);
    assert.equal(publicKeysEqual(baseKeys, { ...baseKeys, x25519: 'CCCD' }), false);
    assert.equal(publicKeysEqual(baseKeys, { ...baseKeys, mlKem1024: 'DDDE' }), false);
  });

  // 23. Backup & Recovery negative matrix (wrong pw, corruption, version mismatch, rollback, recovery replay, interrupted write)
  await check('backup-and-recovery-negative-matrix', async () => {
    const inner = new MemoryStorageAdapter();
    let failNextWrite = false;
    const storage = {
      read: () => inner.read(),
      write: async (s) => {
        if (failNextWrite) {
          failNextWrite = false;
          throw new Error('SIMULATED_INTERRUPTED_RESTORE');
        }
        return inner.write(s);
      },
      clear: () => inner.clear(),
      withLock: (fn) => inner.withLock(fn),
      getExternalAnchor: () => inner.getExternalAnchor(),
      setExternalAnchor: (a) => inner.setExternalAnchor(a),
    };
    const core = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    const ownerPw = '0wner!BkpNeg#2026';
    const bkpPw = 'Bkp!Secret#Pass2026';
    const reg = await core.register({ username: 'neg_owner', password: ownerPw });
    const memberPw = 'M3mber!BkpNeg#2026';
    await core.register({ username: 'neg_member', password: memberPw, role: 'member' });
    await core.setSecret('neg_owner', ownerPw, 'k', 'v1');
    const oldBackup = await core.exportBackup(bkpPw, 'interactive', { username: 'neg_owner', password: ownerPw });
    await core.setSecret('neg_owner', ownerPw, 'k', 'v2');

    // (a) Wrong backup passphrase
    await assert.rejects(
      () => core.importBackup(oldBackup, 'Wrong!Backup#Pass2026', { username: 'neg_owner', password: ownerPw }),
      (err) => err instanceof HisnError,
    );

    // (b) Non-owner caller attempting restore into initialized vault
    await assert.rejects(
      () => core.importBackup(oldBackup, bkpPw, { username: 'neg_member', password: memberPw }),
      (err) => err instanceof HisnError && (err.code === 'FORBIDDEN' || err.code === 'AUTH_FAILED'),
    );

    // (c) Partial ciphertext corruption in backup envelope
    const ctBuf = Buffer.from(oldBackup.envelope.ct, 'base64url');
    ctBuf[Math.floor(ctBuf.length / 2)] ^= 0x5a;
    const corruptBackup = { ...oldBackup, envelope: { ...oldBackup.envelope, ct: ctBuf.toString('base64url') } };
    await assert.rejects(
      () => core.importBackup(corruptBackup, bkpPw, { username: 'neg_owner', password: ownerPw }),
      (err) => err instanceof HisnError,
    );

    // (d) Backup schema version mismatch
    await assert.rejects(
      () => core.importBackup({ ...oldBackup, schema: 'hisn-backup/v999' }, bkpPw, { username: 'neg_owner', password: ownerPw }),
      (err) => err instanceof HisnError,
    );

    // (e) Invalid backup bundle (extra unexpected property)
    await assert.rejects(
      () => core.importBackup({ ...oldBackup, injected: true }, bkpPw, { username: 'neg_owner', password: ownerPw }),
      (err) => err instanceof HisnError,
    );

    // (f) Interrupted write during valid restore preserves previous valid vault state!
    failNextWrite = true;
    await assert.rejects(
      () => core.importBackup(oldBackup, bkpPw, { username: 'neg_owner', password: ownerPw }),
      /SIMULATED_INTERRUPTED_RESTORE/,
    );
    assert.equal(await core.getSecret('neg_owner', ownerPw, 'k'), 'v2');
    assert.equal((await core.verifyVaultIntegrity()).valid, true);

    // (g) Recovery key negative checks: bad checksum, rotate & replay old recovery key
    const badRec = reg.recoveryKey.slice(0, -1) + (reg.recoveryKey.endsWith('0') ? '1' : '0');
    assert.throws(() => parseRecoveryKey(badRec), (err) => err instanceof HisnError && err.code === 'RECOVERY_FAILED');
    assert.throws(() => parseRecoveryKey('HISN-INVALID'), (err) => err instanceof HisnError && err.code === 'RECOVERY_FAILED');

    const newOwnerPw = '0wner!Recovered#2026';
    const recovered = await core.recoverAccount('neg_owner', reg.recoveryKey, newOwnerPw);
    assert.ok(recovered.newRecoveryKey && recovered.newRecoveryKey !== reg.recoveryKey);
    // Replaying the OLD recovery key after rotation MUST fail closed!
    await assert.rejects(
      () => core.recoverAccount('neg_owner', reg.recoveryKey, 'Another!Pass#2026'),
      (err) => err instanceof HisnError && err.code === 'RECOVERY_FAILED',
    );
    // Vault integrity stays valid
    assert.equal((await core.verifyVaultIntegrity()).valid, true);

    // (h) Rollback protection: importing older backup into a fresh instance pinned with higher minManifestVersion MUST fail!
    const currentState = await inner.read();
    const pinnedCore = new HisnCore({
      storage: new MemoryStorageAdapter(),
      defaultKdfProfile: 'interactive',
      minManifestVersion: currentState.manifest.version + 1,
    });
    await assert.rejects(
      () => pinnedCore.importBackup(oldBackup, bkpPw),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
  });

  // 24. TOTP replay durability across downstream failures, restarts & concurrent logins
  await check('totp-replay-durable-on-downstream-failure-concurrency-and-restart', async () => {
    const baseDir = path.join(tmpRoot, 'totp-durable');
    await fs.mkdir(baseDir, { recursive: true });
    const adapter = new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir });
    const core = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    const pw = 'T0tp!Durable#Pass2026';
    await core.register({ username: 'totp_owner', password: pw });
    const { secret } = await core.beginTotpEnrollment('totp_owner', pw);
    const step0 = Math.floor(Date.now() / 30_000);
    await core.confirmTotpEnrollment('totp_owner', pw, computeTotpCode(secret, step0 - 1));
    const codeNow = computeTotpCode(secret, step0);

    // Trigger downstream failure AFTER valid TOTP (bogus deviceProof fails!)
    await assert.rejects(
      () =>
        core.login({
          username: 'totp_owner',
          password: pw,
          totpCode: codeNow,
          deviceProof: {
            challenge: {
              vaultId: '00000000-0000-4000-8000-000000000000',
              accountId: '00000000-0000-4000-8000-000000000000',
              deviceId: 'fake-dev',
              challenge: bytesToBase64Url(randomBytes(32)),
              issuedAt: Math.floor(Date.now() / 1000),
              expiresAt: Math.floor(Date.now() / 1000) + 60,
            },
            signature: bytesToBase64Url(randomBytes(64)),
          },
        }),
      (err) => err instanceof HisnError,
    );

    // Even on a brand new HisnCore instance (simulating process restart), replaying codeNow MUST fail!
    const restarted = new HisnCore({
      storage: new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir }),
      defaultKdfProfile: 'interactive',
    });
    await assert.rejects(
      () => restarted.login({ username: 'totp_owner', password: pw, totpCode: codeNow }),
      (err) => err instanceof HisnError && err.code === 'TOTP_INVALID',
    );

    // Concurrent login race with a fresh TOTP step (+1 within ±1 drift window): strictly 1 succeeds!
    const nextCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000) + 1);
    const race = await Promise.allSettled([
      restarted.login({ username: 'totp_owner', password: pw, totpCode: nextCode }),
      restarted.login({ username: 'totp_owner', password: pw, totpCode: nextCode }),
      restarted.login({ username: 'totp_owner', password: pw, totpCode: nextCode }),
    ]);
    const okCount = race.filter((r) => r.status === 'fulfilled').length;
    const failCount = race.filter((r) => r.status === 'rejected').length;
    assert.equal(okCount, 1, 'Exactly one concurrent login may consume a TOTP step');
    assert.equal(failCount, 2, 'Remaining concurrent logins must fail closed');
  });

  // 25. ABAC policy persistence, startup reload, tamper fail-closed & requirePolicyConfig
  await check('abac-policy-persistence-integrity-and-fail-closed', async () => {
    const baseDir = path.join(tmpRoot, 'policy-persist');
    await fs.mkdir(baseDir, { recursive: true });
    const adapter = new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir });
    const core = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    const pw = 'Pol1cy!Owner#2026';
    const memPw = 'Pol1cy!Member#2026';
    await core.register({ username: 'pol_owner', password: pw });
    await core.register({ username: 'pol_member', password: memPw, role: 'member' });
    await core.setSecret('pol_member', memPw, 'restricted', 'top-secret');

    // Persist policy only through root-owner authentication on an initialized vault.
    const snap = await core.persistPolicies({ username: 'pol_owner', password: pw }, [{
      id: 'deny-restricted',
      effect: 'deny',
      roles: ['member'],
      permissions: ['vault:read'],
      resources: ['secret:restricted'],
    }]);
    assert.equal(snap.version, 1);
    assert.ok(snap.hash && snap.ed25519Sig && snap.mlDsa87Sig);

    // Non-owner cannot persist policies
    await assert.rejects(
      () => core.persistPolicies({ username: 'pol_member', password: memPw }, []),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // Fresh instance reloads persisted policy & enforces deny across restart!
    const restarted = new HisnCore({
      storage: new FileStorageAdapter('vault.json', { allowedBaseDir: baseDir }),
      defaultKdfProfile: 'interactive',
      requirePolicyConfig: true,
    });
    await restarted.init();
    await assert.rejects(
      () => restarted.getSecret('pol_member', memPw, 'restricted'),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
    assert.equal((await restarted.verifyVaultIntegrity()).valid, true);

    // Tamper persisted policy rule on disk (change 'deny' -> 'allow') without re-hashing/re-signing!
    const vPath = path.join(baseDir, 'vault.json');
    const rawState = JSON.parse(await fs.readFile(vPath, 'utf8'));
    rawState.policyConfig.policies[0].effect = 'allow';
    await fs.writeFile(vPath, JSON.stringify(rawState, null, 2), 'utf8');

    const tamperedCheck = await restarted.verifyVaultIntegrity();
    assert.equal(tamperedCheck.valid, false);
    await assert.rejects(
      () => restarted.getSecret('pol_member', memPw, 'restricted'),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );

    // requirePolicyConfig: true on populated vault WITHOUT policyConfig fails closed!
    const noPolCore = new HisnCore({
      storage: new MemoryStorageAdapter(),
      defaultKdfProfile: 'interactive',
      requirePolicyConfig: true,
    });
    await noPolCore.register({ username: 'nopol_owner', password: pw });
    const noPolIntegrity = await noPolCore.verifyVaultIntegrity();
    assert.equal(noPolIntegrity.valid, false);
  });

  // 25a. Bootstrap policy staging is permitted only before any vault state exists.
  await check('policy-bootstrap-only-before-vault-initialization', async () => {
    const storage = new MemoryStorageAdapter();
    const core = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    const ownerPassword = 'Boot!Owner#2026Pass';
    const stagedPolicy = {
      id: 'bootstrap-deny-restricted',
      effect: 'deny',
      roles: ['member'],
      permissions: ['vault:read'],
      resources: ['secret:restricted'],
    };

    // The pending descriptor is stored, hash-checked, and shared across independent core instances.
    await core.init({ policies: [stagedPolicy] });
    const pendingState = await storage.read();
    assert.ok(pendingState?.policyBootstrap);
    assert.equal(pendingState.policyBootstrap.v, 1);
    assert.equal(pendingState.policyBootstrap.policies[0].id, stagedPolicy.id);
    await assert.rejects(
      () => core.listPolicies(''),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    const mismatchedCore = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => mismatchedCore.init({ policies: [{ ...stagedPolicy, id: 'mismatched-policy' }] }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // A second independent core can reopen without restating policies and still own the same bootstrap set.
    const otherCore = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    await otherCore.init();
    const registration = await otherCore.register({ username: 'boot_owner', password: ownerPassword });
    const persistedBootstrap = await storage.read();
    assert.ok(persistedBootstrap?.policyConfig, 'First root-owner registration must persist bootstrap policies atomically.');
    assert.equal(persistedBootstrap.policyConfig.version, 1);
    assert.equal(persistedBootstrap.policyConfig.signerId, persistedBootstrap.rootOwnerId);
    assert.equal(persistedBootstrap.policyConfig.policies.length, 1);
    assert.equal(persistedBootstrap.policyConfig.policies[0].id, stagedPolicy.id);
    const accountEventIndex = persistedBootstrap.auditLog.findIndex((entry) => entry.type === 'ACCOUNT_REGISTER');
    const policyEventIndex = persistedBootstrap.auditLog.findIndex((entry) => entry.type === 'POLICY_CONFIG_UPDATED');
    assert.ok(accountEventIndex >= 0 && policyEventIndex > accountEventIndex, 'Account registration must precede policy activation in audit chronology.');
    assert.equal(persistedBootstrap.auditLog[policyEventIndex].expectSig, true, 'Bootstrap policy update must be signed.');
    const bootstrapIntegrity = await core.verifyVaultIntegrity();
    assert.equal(bootstrapIntegrity.valid, true, `Atomic bootstrap must leave a valid signed audit chain: ${bootstrapIntegrity.issues.join(', ')}`);
    assert.equal(persistedBootstrap.policyBootstrap, undefined);
    const policiesViaRegistrationSession = await otherCore.listPolicies(registration.sessionToken);
    assert.equal(policiesViaRegistrationSession.length, 1);
    assert.equal(policiesViaRegistrationSession[0].id, stagedPolicy.id);
    // The original initializer also refreshes to the same signed policy snapshot.
    assert.equal((await core.listPolicies(registration.sessionToken))[0].id, stagedPolicy.id);
    await otherCore.setSecret('boot_owner', ownerPassword, 'bootstrap-committed', 'yes');
    assert.equal(await core.getSecret('boot_owner', ownerPassword, 'bootstrap-committed'), 'yes');

    // If the single account+policy snapshot write fails, neither half may reach durable storage.
    const failureBase = new MemoryStorageAdapter();
    let failRegistrationWrite = false;
    const failureAdapter = {
      read: () => failureBase.read(),
      write: async (state) => {
        if (failRegistrationWrite) throw new Error('injected atomic registration write failure');
        return failureBase.write(state);
      },
      withLock: (fn) => failureBase.withLock(fn),
    };
    const failureCore = new HisnCore({ storage: failureAdapter, defaultKdfProfile: 'interactive' });
    await failureCore.init({ policies: [stagedPolicy] });
    failRegistrationWrite = true;
    await assert.rejects(
      () => failureCore.register({ username: 'atomic_fail_owner', password: ownerPassword }),
      /injected atomic registration write failure/,
    );
    const failedState = await failureBase.read();
    assert.ok(failedState);
    assert.equal(Object.keys(failedState.accounts).length, 0, 'Failed registration must not persist a partial root account.');
    assert.equal(failedState.policyConfig, undefined, 'Failed registration must not persist an orphan policy snapshot.');

    // Existing legacy vault without policyConfig: bootstrap injection must be rejected.
    const legacyStorage = new MemoryStorageAdapter();
    const legacyCore = new HisnCore({ storage: legacyStorage, defaultKdfProfile: 'interactive' });
    await legacyCore.register({ username: 'legacy_owner', password: ownerPassword });
    const reopened = new HisnCore({ storage: legacyStorage, defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => reopened.init({ policies: [{ ...stagedPolicy, id: 'unauthorized-allow', effect: 'allow' }] }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // SDK bootstrap options must not inject policies into an existing vault either.
    await assert.rejects(
      () => Hisn.create({ storage: legacyStorage, policies: [{ ...stagedPolicy, id: 'sdk-injection', effect: 'allow' }] }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // SDK bootstrap remains functional for genuinely new storage.
    const sdkStorage = new MemoryStorageAdapter();
    const sdk = await Hisn.create({ storage: sdkStorage, policies: [stagedPolicy] });
    const sdkRegistration = await sdk.accounts.register({ username: 'sdk_boot_owner', password: ownerPassword });
    const sdkStoredState = await sdkStorage.read();
    assert.ok(sdkStoredState?.policyConfig, 'SDK first-owner registration must persist bootstrap policies.');
    assert.equal(sdkStoredState.policyConfig.signerId, sdkStoredState.rootOwnerId);
    assert.equal(sdkStoredState.policyConfig.policies[0].id, stagedPolicy.id);
    const sdkPolicies = await sdk.permissions.listPolicies(sdkRegistration.sessionToken);
    assert.equal(sdkPolicies.length, 1);
    assert.equal(sdkPolicies[0].id, stagedPolicy.id);

    // Reopening the SDK with the exact same policy configuration is idempotent and read-only.
    const reopenedWithSamePolicies = await Hisn.create({ storage: sdkStorage, policies: [stagedPolicy] });
    const reopenedWithSameLogin = await reopenedWithSamePolicies.sessions.login({
      username: 'sdk_boot_owner',
      password: ownerPassword,
    });
    const samePolicies = await reopenedWithSamePolicies.permissions.listPolicies(reopenedWithSameLogin.sessionToken);
    assert.equal(samePolicies.length, 1);
    assert.equal(samePolicies[0].id, stagedPolicy.id);
    const unchangedSnapshot = await sdkStorage.read();
    assert.equal(unchangedSnapshot.policyConfig.version, sdkStoredState.policyConfig.version);
    assert.equal(unchangedSnapshot.policyConfig.hash, sdkStoredState.policyConfig.hash);

    // A different policy set cannot be smuggled through the bootstrap option on an existing vault.
    await assert.rejects(
      () => Hisn.create({
        storage: sdkStorage,
        policies: [{ ...stagedPolicy, effect: 'allow' }],
      }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
    const stillUnchangedSnapshot = await sdkStorage.read();
    assert.equal(stillUnchangedSnapshot.policyConfig.version, sdkStoredState.policyConfig.version);
    assert.equal(stillUnchangedSnapshot.policyConfig.hash, sdkStoredState.policyConfig.hash);

    // A fresh core instance must reload the owner-signed policy snapshot from storage.
    const reopenedSdkCore = new HisnCore({ storage: sdkStorage, defaultKdfProfile: 'interactive' });
    await reopenedSdkCore.init();
    const reopenedSdkLogin = await reopenedSdkCore.login({ username: 'sdk_boot_owner', password: ownerPassword });
    const reloadedPolicies = await reopenedSdkCore.listPolicies(reopenedSdkLogin.sessionToken);
    assert.equal(reloadedPolicies.length, 1);
    assert.equal(reloadedPolicies[0].id, stagedPolicy.id);

    // A valid-length but incorrect pending policy hash is rejected by storage schema validation.
    const tamperStorage = new MemoryStorageAdapter();
    const tamperCore = new HisnCore({ storage: tamperStorage, defaultKdfProfile: 'interactive' });
    await tamperCore.init({ policies: [stagedPolicy] });
    const tamperedPending = await tamperStorage.read();
    assert.ok(tamperedPending?.policyBootstrap);
    tamperedPending.policyBootstrap.hash = `${tamperedPending.policyBootstrap.hash[0] === 'A' ? 'B' : 'A'}${tamperedPending.policyBootstrap.hash.slice(1)}`;
    await assert.rejects(
      () => tamperStorage.write(tamperedPending),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );

    // A rewritten policy list with a recomputed hash is still rejected by a core that pinned the original descriptor.
    const replacementStorage = new MemoryStorageAdapter();
    const replacementCore = new HisnCore({ storage: replacementStorage, defaultKdfProfile: 'interactive' });
    await replacementCore.init({ policies: [stagedPolicy] });
    const replacedPending = await replacementStorage.read();
    assert.ok(replacedPending?.policyBootstrap);
    const replacementEngine = new PolicyEngine();
    replacementEngine.replacePolicies([{ ...stagedPolicy, id: 'rewritten-policy' }]);
    const replacementSnapshot = replacementEngine.exportPolicySnapshot(1);
    replacedPending.policyBootstrap = {
      v: 1,
      hash: replacementSnapshot.hash,
      policies: replacementSnapshot.policies,
    };
    await replacementStorage.write(replacedPending);
    await assert.rejects(
      () => replacementCore.register({ username: 'rewritten_pending_owner', password: ownerPassword }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );

    // A configured policy list pins bootstrap intent even when storage is rewritten before a new core opens it.
    const preopenStorage = new MemoryStorageAdapter();
    const preopenWriter = new HisnCore({ storage: preopenStorage, defaultKdfProfile: 'interactive' });
    await preopenWriter.init({ policies: [stagedPolicy] });
    const preopenTampered = await preopenStorage.read();
    assert.ok(preopenTampered?.policyBootstrap);
    const preopenReplacementEngine = new PolicyEngine();
    preopenReplacementEngine.replacePolicies([{ ...stagedPolicy, id: 'preopen-rewritten-policy' }]);
    const preopenReplacementSnapshot = preopenReplacementEngine.exportPolicySnapshot(1);
    preopenTampered.policyBootstrap = {
      v: 1,
      hash: preopenReplacementSnapshot.hash,
      policies: preopenReplacementSnapshot.policies,
    };
    await preopenStorage.write(preopenTampered);
    const externallyPinnedCore = new HisnCore({ storage: preopenStorage, defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => externallyPinnedCore.init({ policies: [stagedPolicy] }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // The same live core detects deletion of the pending bootstrap descriptor before first-owner registration.
    const removalStorage = new MemoryStorageAdapter();
    const removalCore = new HisnCore({ storage: removalStorage, defaultKdfProfile: 'interactive' });
    await removalCore.init({ policies: [stagedPolicy] });
    const removedPending = await removalStorage.read();
    assert.ok(removedPending?.policyBootstrap);
    delete removedPending.policyBootstrap;
    await removalStorage.write(removedPending);
    await assert.rejects(
      () => removalCore.register({ username: 'removed_pending_owner', password: ownerPassword }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );

    // Concurrent initialization on one adapter must never let a second policy set attach to an existing vault.
    const raceStorage = new MemoryStorageAdapter();
    const race = await Promise.allSettled([
      new HisnCore({ storage: raceStorage, defaultKdfProfile: 'interactive' }).init({ policies: [stagedPolicy] }),
      new HisnCore({ storage: raceStorage, defaultKdfProfile: 'interactive' }).init({
        policies: [{ ...stagedPolicy, id: 'racing-injected-policy', effect: 'allow' }],
      }),
    ]);
    assert.equal(race.filter((item) => item.status === 'fulfilled').length, 1);
    assert.equal(race.filter((item) => item.status === 'rejected').length, 1);

    // An unpersisted bootstrap policy must not leak when the same core sees a different vault.
    const memA = new MemoryStorageAdapter();
    const coreA = new HisnCore({ storage: memA, defaultKdfProfile: 'interactive' });
    await coreA.init({
      policies: [{
        id: 'bootstrap-vault-a-deny',
        effect: 'deny',
        roles: ['owner'],
        permissions: ['vault:write'],
        resources: ['secret:*'],
      }],
    });
    await coreA.register({ username: 'boot_vault_a', password: ownerPassword });

    const memB = new MemoryStorageAdapter();
    const coreB = new HisnCore({ storage: memB, defaultKdfProfile: 'interactive' });
    await coreB.register({ username: 'boot_vault_b', password: ownerPassword });
    const stateB = await memB.read();
    assert.ok(stateB);
    await memA.write(stateB);
    await coreA.setSecret('boot_vault_b', ownerPassword, 'cross-vault', 'must-be-allowed');
    assert.equal(await coreA.getSecret('boot_vault_b', ownerPassword, 'cross-vault'), 'must-be-allowed');
  });

  // 25b. Session verification and protected reads serialize with backup-based vault replacement.
  await check('session-verification-and-authorized-reads-serialize-with-vault-replacement', async () => {
    const backing = new MemoryStorageAdapter();
    let holdNextRead = false;
    let readEnteredResolve;
    let releaseReadResolve;
    let markNextLockAsImport = false;
    let importLockAcquiredResolve;
    const readEntered = new Promise((resolve) => { readEnteredResolve = resolve; });
    const blockedRead = new Promise((resolve) => { releaseReadResolve = resolve; });
    const importLockAcquired = new Promise((resolve) => { importLockAcquiredResolve = resolve; });

    const gatedStorage = {
      read: async () => {
        const snapshot = await backing.read();
        if (holdNextRead) {
          holdNextRead = false;
          readEnteredResolve();
          await blockedRead;
        }
        return snapshot;
      },
      write: (state) => backing.write(state),
      clear: () => backing.clear(),
      withLock: (fn) => backing.withLock(async () => {
        if (markNextLockAsImport) {
          markNextLockAsImport = false;
          importLockAcquiredResolve();
        }
        return fn();
      }),
    };

    const ownerAPassword = 'VaultA!Owner#Race2026';
    const ownerBPassword = 'VaultB!Owner#Race2026';
    const backupPassphrase = 'VaultB!Backup#Phrase2026';
    const coreA = new HisnCore({ storage: gatedStorage, defaultKdfProfile: 'interactive' });
    await coreA.register({ username: 'vault_a_owner', password: ownerAPassword });
    await coreA.register({ username: 'vault_a_only', password: 'VaultA!Member#Race2026', role: 'member' });

    const storageB = new MemoryStorageAdapter();
    const coreB = new HisnCore({ storage: storageB, defaultKdfProfile: 'interactive' });
    const registrationB = await coreB.register({ username: 'vault_b_owner', password: ownerBPassword });
    await coreB.register({ username: 'vault_b_only', password: 'VaultB!Member#Race2026', role: 'member' });
    const backupB = await coreB.exportBackup(
      backupPassphrase,
      'interactive',
      { username: 'vault_b_owner', password: ownerBPassword },
    );

    // Pause the authorized read after it snapshots Vault A but before it checks the supplied Vault B token.
    holdNextRead = true;
    const pendingRead = coreA.listAccounts(registrationB.sessionToken);
    await readEntered;

    // In a race-prone implementation, importBackup could acquire the storage lock and replace A with B here.
    markNextLockAsImport = true;
    const pendingImport = coreA.importBackup(
      backupB,
      backupPassphrase,
      { username: 'vault_a_owner', password: ownerAPassword },
    );
    const importAcquiredBeforeReadFinished = await Promise.race([
      importLockAcquired.then(() => true),
      new Promise((resolve) => setTimeout(() => resolve(false), 40)),
    ]);
    assert.equal(
      importAcquiredBeforeReadFinished,
      false,
      'Vault replacement must wait for the in-flight authorized read transaction.',
    );

    releaseReadResolve();
    await assert.rejects(
      () => pendingRead,
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
      'A Vault B token must never authorize data snapshotted from Vault A.',
    );
    await pendingImport;

    // Once replacement commits, the same B token sees only B's account set.
    const accountsB = await coreA.listAccounts(registrationB.sessionToken);
    const usernamesB = accountsB.map((account) => account.username);
    assert.ok(usernamesB.includes('vault_b_owner'));
    assert.ok(usernamesB.includes('vault_b_only'));
    assert.equal(usernamesB.includes('vault_a_only'), false);
  });

  // 26. Backup externalCheckpoint, rootPin & minManifestVersion rollback protection
  await check('backup-external-checkpoint-rollback-protection', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'ExCp!Owner#2026';
    const bkpPw = 'ExCp!Backup#2026';
    await core.register({ username: 'excp_owner', password: pw });
    await core.setSecret('excp_owner', pw, 's', 'v1');
    const oldBackup = await core.exportBackup(bkpPw, 'interactive', { username: 'excp_owner', password: pw });

    // Advance vault state & capture external checkpoint
    await core.setSecret('excp_owner', pw, 's', 'v2');
    const latestCp = await core.getAuditCheckpoint();
    assert.ok(latestCp);

    // Restoring oldBackup while providing latestCp MUST fail with CRYPTO_INTEGRITY & keep v2!
    await assert.rejects(
      () => core.importBackup(oldBackup, bkpPw, { username: 'excp_owner', password: pw }, latestCp),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    assert.equal(await core.getSecret('excp_owner', pw, 's'), 'v2');

    // Option-object form with wrong root fingerprint or higher minManifestVersion MUST fail
    await assert.rejects(
      () =>
        core.importBackup(oldBackup, bkpPw, { username: 'excp_owner', password: pw }, {
          expectedRootFingerprint: 'wrong-fingerprint',
        }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    await assert.rejects(
      () =>
        core.importBackup(oldBackup, bkpPw, { username: 'excp_owner', password: pw }, {
          minManifestVersion: 99,
        }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
  });

  // 27. Runtime role validation in setRole() & pre-write schema validation on storage adapters
  await check('set-role-runtime-validation-and-storage-write-schema-check', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'R0le!Owner#2026';
    const mpw = 'R0le!Member#2026';
    await core.register({ username: 'role_owner', password: pw });
    await core.register({ username: 'role_user', password: mpw, role: 'member' });

    await assert.rejects(
      () => core.setRole({ username: 'role_owner', password: pw }, 'role_user', 'superadmin'),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );
    await assert.rejects(
      () => core.setRole({ username: 'role_owner', password: pw }, 'role_user', '__proto__'),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );

    const mem = new MemoryStorageAdapter();
    await assert.rejects(
      () => mem.write({ schema: 'bad' }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    const badDir = path.join(tmpRoot, 'bad-write');
    await fs.mkdir(badDir, { recursive: true });
    const fa = new FileStorageAdapter('v.json', { allowedBaseDir: badDir });
    await assert.rejects(
      () => fa.write({ schema: 'bad' }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    await assert.rejects(() => fs.access(path.join(badDir, 'v.json')));
  });

  // 28. Audit anchoring completeness separation & explicit createAuditCheckpoint()
  await check('audit-anchoring-completeness-and-explicit-checkpoint', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'Anch0r!Owner#2026';
    await core.register({ username: 'anch_owner', password: pw });
    const initCheck = await core.verifyVaultIntegrity();
    assert.equal(initCheck.valid, true);
    assert.equal(initCheck.anchored, true);
    assert.equal(initCheck.unanchoredTailCount, 0);

    // Unsigned event leaves chain valid, but unanchored tail > 0 with warning!
    await core.sealForAccount('anch_owner', 'unsigned-tail-msg');
    const tailCheck = await core.verifyVaultIntegrity();
    assert.equal(tailCheck.valid, true);
    assert.equal(tailCheck.auditValid, true);
    assert.equal(tailCheck.anchored, false);
    assert.ok(tailCheck.unanchoredTailCount >= 1);
    assert.ok(tailCheck.warnings.length >= 1);

    const health = await core.getSecurityHealthReport();
    assert.equal(health.audit.anchored, false);
    assert.ok(health.audit.unanchoredTailCount >= 1);

    // Explicit checkpoint anchors the entire log tail
    const cp = await core.createAuditCheckpoint({ username: 'anch_owner', password: pw });
    assert.ok(cp.ed25519Sig && cp.mlDsa87Sig);
    const anchoredCheck = await core.verifyVaultIntegrity();
    assert.equal(anchoredCheck.valid, true);
    assert.equal(anchoredCheck.anchored, true);
    assert.equal(anchoredCheck.unanchoredTailCount, 0);
    assert.equal(anchoredCheck.warnings.length, 0);
  });

  // 29. Sealed v2 sender authentication & unbiased unsigned audit attribution
  await check('sealed-v2-sender-auth-and-unsigned-attribution', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const aPw = 'Alice!Seal#2026';
    const bPw = 'Bob!Seal#2026';
    const aliceReg = await core.register({ username: 'seal_alice', password: aPw });
    await core.register({ username: 'seal_bob', password: bPw, role: 'member' });

    // Unsigned seal MUST NOT attribute actorId to recipient!
    const unsigned = await core.sealForAccount('seal_bob', 'anon-msg');
    const logAfterUnsigned = await core.getAuditLog(aliceReg.sessionToken);
    const lastUnsigned = logAfterUnsigned[logAfterUnsigned.length - 1];
    assert.equal(lastUnsigned.type, 'PQ_MESSAGE_SEALED');
    assert.equal(lastUnsigned.actorId, null);
    const unsealedAnon = await core.unsealMessageWithMetadata('seal_bob', bPw, unsigned);
    assert.equal(unsealedAnon.message, 'anon-msg');
    assert.equal(unsealedAnon.schema, 'hisn-pq-sealed/v2');
    assert.equal(unsealedAnon.senderVerified, false);
    assert.equal(unsealedAnon.senderId, null);

    // Explicit legacy v1 compatibility opt-out still works cleanly
    const legacyV1 = await core.sealForAccount('seal_bob', 'legacy-v1-msg', { version: 1 });
    assert.equal(legacyV1.schema, 'hisn-pq-sealed/v1');
    const unsealedV1 = await core.unsealMessageWithMetadata('seal_bob', bPw, legacyV1);
    assert.equal(unsealedV1.message, 'legacy-v1-msg');
    assert.equal(unsealedV1.schema, 'hisn-pq-sealed/v1');
    assert.equal(unsealedV1.senderVerified, false);

    // Signed v2 seal authenticates sender via hybrid Ed25519 + ML-DSA-87 signature
    const signed = await core.sealForAccount('seal_bob', 'auth-msg', {
      senderAuth: { username: 'seal_alice', password: aPw },
    });
    assert.equal(signed.schema, 'hisn-pq-sealed/v2');
    assert.ok(signed.senderSignature);
    const unsealedSigned = await core.unsealMessageWithMetadata('seal_bob', bPw, signed);
    assert.equal(unsealedSigned.message, 'auth-msg');
    assert.equal(unsealedSigned.schema, 'hisn-pq-sealed/v2');
    assert.equal(unsealedSigned.senderVerified, true);
    assert.equal(unsealedSigned.senderUsername, 'seal_alice');

    // Tampering sender signature, senderUsername, or createdAt MUST fail closed!
    await assert.rejects(
      () =>
        core.unsealMessageWithMetadata('seal_bob', bPw, {
          ...signed,
          createdAt: '2020-01-01T00:00:00.000Z',
        }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    await assert.rejects(
      () =>
        core.unsealMessageWithMetadata('seal_bob', bPw, {
          ...signed,
          senderSignature: { ...signed.senderSignature, senderUsername: 'impostor' },
        }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    const badEd = Buffer.from(signed.senderSignature.ed25519Sig, 'base64url');
    badEd[0] ^= 0xff;
    await assert.rejects(
      () =>
        core.unsealMessageWithMetadata('seal_bob', bPw, {
          ...signed,
          senderSignature: { ...signed.senderSignature, ed25519Sig: badEd.toString('base64url') },
        }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
  });

  // 30. validateAccountPrivatePayloadSchema strict field & key length guards
  await check('account-private-payload-schema-validation', () => {
    const id = generateHybridIdentityKeys();
    const publicKeys = {
      ed25519: bytesToBase64Url(id.ed25519Public),
      mlDsa87: bytesToBase64Url(id.mlDsa87Public),
      x25519: bytesToBase64Url(id.x25519Public),
      mlKem1024: bytesToBase64Url(id.mlKem1024Public),
    };
    const expected = {
      accountId: '11111111-1111-4111-8111-111111111111',
      username: 'alice',
      vaultId: '22222222-2222-4222-8222-222222222222',
      publicKeys,
    };
    const valid = {
      ...expected,
      displayName: 'Alice',
      ed25519SecretKey: bytesToBase64Url(id.ed25519Secret),
      mlDsa87SecretKey: bytesToBase64Url(id.mlDsa87Secret),
      x25519SecretKey: bytesToBase64Url(id.x25519Secret),
      mlKem1024SecretKey: bytesToBase64Url(id.mlKem1024Secret),
      totpSecret: null,
      totpLastStepUsed: -1,
      trustedDevices: { dev1: bytesToBase64Url(id.ed25519Public) },
      secrets: { k: 'v' },
      notes: '',
    };
    validateAccountPrivatePayloadSchema(valid, expected);

    const rejects = [
      { ...valid, extra: true },
      { ...valid, ed25519SecretKey: bytesToBase64Url(randomBytes(16)) },
      { ...valid, totpLastStepUsed: -2 },
      { ...valid, totpSecret: 'NOT!BASE32' },
      { ...valid, trustedDevices: { dev1: bytesToBase64Url(randomBytes(16)) } },
      { ...valid, secrets: JSON.parse('{"__proto__":"x"}') },
      { ...valid, notes: 'x'.repeat(70_000) },
    ];
    for (const bad of rejects) {
      assert.throws(() => validateAccountPrivatePayloadSchema(bad, expected), (err) => err instanceof HisnError);
    }
  });

  // 31. CLI secret handling (--totp-env/--token-env/--msg-env/--*-stdin) & symlink traversal matrix
  await check('cli-env-stdin-secrets-and-symlink-traversal-matrix', async () => {
    const cliDir = path.join(tmpRoot, 'cli-hardened');
    const outsideDir = path.join(tmpRoot, 'cli-outside');
    await fs.mkdir(cliDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    const cliBin = path.resolve('dist-lib/cli.js');
    const runCli = async (args, envExtra = {}, stdinText = null) => {
      return new Promise((resolve) => {
        import('node:child_process').then(({ spawn }) => {
          const child = spawn(process.execPath, [cliBin, ...args], {
            cwd: cliDir,
            env: { ...process.env, ...envExtra },
            stdio: ['pipe', 'pipe', 'pipe'],
          });
          let stdout = '';
          let stderr = '';
          child.stdout.on('data', (d) => (stdout += d.toString()));
          child.stderr.on('data', (d) => (stderr += d.toString()));
          child.on('close', (code) => resolve({ code, stdout, stderr }));
          if (stdinText !== null) child.stdin.write(stdinText);
          child.stdin.end();
        });
      });
    };

    const pw = 'Cli!Hardened#2026';
    const rInit = await runCli(['init', '--kdf', 'interactive', '--json']);
    assert.equal(rInit.code, 0, rInit.stderr);
    const rReg = await runCli(
      ['register', '--user', 'cli_user', '--kdf', 'interactive', '--password-env', 'HISN_PW', '--json'],
      { HISN_PW: pw },
    );
    assert.equal(rReg.code, 0, rReg.stderr);
    const tok = JSON.parse(rReg.stdout).sessionToken;

    // Verify token via --token-env (no argv leak!)
    const rVerify = await runCli(['verify', '--token-env', 'HISN_TOK', '--json'], { HISN_TOK: tok });
    assert.equal(rVerify.code, 0, rVerify.stderr);
    assert.equal(JSON.parse(rVerify.stdout).valid, true);

    // Reject multiple *-stdin flags in the same command
    const rMultiStdin = await runCli(['revoke', '--user', 'cli_user', '--token-stdin', '--password-stdin', '--json'], {}, 'x\n');
    assert.notEqual(rMultiStdin.code, 0);

    // Legacy single-step `totp enable` MUST be rejected
    const rTotpLegacy = await runCli(['totp', 'enable', '--user', 'cli_user', '--password-env', 'HISN_PW', '--json'], { HISN_PW: pw });
    assert.notEqual(rTotpLegacy.code, 0, 'legacy CLI totp enable must fail closed');

    // Two-step TOTP enrollment (`totp begin` + `totp confirm`) & login via --totp-env
    const rTotpBegin = await runCli(['totp', 'begin', '--user', 'cli_user', '--password-env', 'HISN_PW', '--json'], { HISN_PW: pw });
    assert.equal(rTotpBegin.code, 0, rTotpBegin.stderr);
    const totpSecret = JSON.parse(rTotpBegin.stdout).secret;
    const step0 = Math.floor(Date.now() / 30_000);
    const confirmCode = computeTotpCode(totpSecret, step0 - 1);
    const rTotpConfirm = await runCli(
      ['totp', 'confirm', '--user', 'cli_user', '--password-env', 'HISN_PW', '--confirm-totp-env', 'HISN_TOTP_C', '--json'],
      { HISN_PW: pw, HISN_TOTP_C: confirmCode },
    );
    assert.equal(rTotpConfirm.code, 0, rTotpConfirm.stderr);
    const totpCode = computeTotpCode(totpSecret, step0);
    const rLoginEnv = await runCli(
      ['login', '--user', 'cli_user', '--password-env', 'HISN_PW', '--totp-env', 'HISN_TOTP', '--json'],
      { HISN_PW: pw, HISN_TOTP: totpCode },
    );
    assert.equal(rLoginEnv.code, 0, rLoginEnv.stderr);
    assert.equal(JSON.parse(rLoginEnv.stdout).claims.mfa, true);

    // Seal v2 using --msg-env and write atomically to file
    const rSeal = await runCli(
      ['seal', '--to', 'cli_user', '--msg-env', 'HISN_MSG', '--seal-v2', '--out', 'msg.json', '--json'],
      { HISN_MSG: 'cli-secret-v2-message' },
    );
    assert.equal(rSeal.code, 0, rSeal.stderr);

    // Unseal with next TOTP step via --totp-stdin
    const nextCode = computeTotpCode(totpSecret, Math.floor(Date.now() / 30_000) + 1);
    const rUnseal = await runCli(
      ['unseal', '--user', 'cli_user', '--password-env', 'HISN_PW', '--totp-stdin', '--in', 'msg.json', '--json'],
      { HISN_PW: pw },
      nextCode + '\n',
    );
    assert.equal(rUnseal.code, 0, rUnseal.stderr);
    const unsealedJson = JSON.parse(rUnseal.stdout);
    assert.equal(unsealedJson.message, 'cli-secret-v2-message');
    assert.equal(unsealedJson.schema, 'hisn-pq-sealed/v2');

    // Symlink traversal matrix on CLI read & write
    const outsideFile = path.join(outsideDir, 'secret.json');
    await fs.writeFile(outsideFile, await fs.readFile(path.join(cliDir, 'msg.json'), 'utf8'), 'utf8');
    await fs.symlink(outsideFile, path.join(cliDir, 'direct-link.json'));
    await fs.symlink(outsideDir, path.join(cliDir, 'dir-link'));
    await fs.symlink(path.join(cliDir, 'direct-link.json'), path.join(cliDir, 'chain-link.json'));

    for (const badPath of ['direct-link.json', 'dir-link/secret.json', 'chain-link.json', '../cli-outside/secret.json', 'missing.json']) {
      const rBadRead = await runCli(
        ['unseal', '--user', 'cli_user', '--password-env', 'HISN_PW', '--in', badPath, '--json'],
        { HISN_PW: pw },
      );
      assert.notEqual(rBadRead.code, 0, `CLI must reject read from ${badPath}`);
    }
    const rBadWrite = await runCli(
      ['seal', '--to', 'cli_user', '--msg-env', 'HISN_MSG', '--out', 'direct-link.json', '--json'],
      { HISN_MSG: 'x' },
    );
    assert.notEqual(rBadWrite.code, 0, 'CLI must reject write to symlink');
  });

  // 32. HISN-FINDING-001: Stripping policyConfig signatures with recomputed valid SHA-512 hash MUST be rejected
  await check('policy-config-mandatory-hybrid-signature-regression', async () => {
    const mem = new MemoryStorageAdapter();
    const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const pw = 'P0lSig!Owner#2026';
    await core.register({ username: 'polsig_owner', password: pw });
    await core.persistPolicies({ username: 'polsig_owner', password: pw }, [
      {
        id: 'allow-read-alpha',
        effect: 'allow',
        roles: ['owner'],
        permissions: ['vault:read'],
        resources: ['secret:alpha'],
      },
    ]);
    const validState = await mem.read();
    const unsignedSnap = JSON.parse(JSON.stringify(validState));
    delete unsignedSnap.policyConfig.signerId;
    delete unsignedSnap.policyConfig.ed25519Sig;
    delete unsignedSnap.policyConfig.mlDsa87Sig;
    unsignedSnap.policyConfig.hash = computePolicyConfigHash(unsignedSnap.policyConfig.policies);

    assert.throws(
      () => validateVaultStateSchema(unsignedSnap),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    const readOnlyTampered = {
      read: async () => unsignedSnap,
      write: async () => { throw new Error('unexpected write'); },
      clear: async () => undefined,
      withLock: (fn) => fn(),
    };
    const tamperedCore = new HisnCore({ storage: readOnlyTampered, defaultKdfProfile: 'interactive' });
    const integrity = await tamperedCore.verifyVaultIntegrity();
    assert.equal(integrity.valid, false);
  });

  // 33. HISN-FINDING-002: Deleting policyConfig after it was persisted fails closed even with requirePolicyConfig: false
  await check('policy-config-deletion-rollback-fail-closed-regression', async () => {
    const mem = new MemoryStorageAdapter();
    const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive', requirePolicyConfig: false });
    const pw = 'P0lDel!Owner#2026';
    await core.register({ username: 'poldel_owner', password: pw });
    await core.persistPolicies({ username: 'poldel_owner', password: pw }, [
      { id: 'deny-secret', effect: 'deny', roles: ['member'], resources: ['secret:top'] },
    ]);
    const orig = JSON.parse(JSON.stringify(await mem.read()));
    const stripped = JSON.parse(JSON.stringify(orig));
    delete stripped.policyConfig;
    assert.ok(stripped.auditLog.some((e) => e.type === 'POLICY_CONFIG_UPDATED'));

    const readOnlyStripped = {
      read: async () => stripped,
      write: async () => { throw new Error('unexpected write'); },
      clear: async () => undefined,
      withLock: (fn) => fn(),
    };
    const restarted = new HisnCore({ storage: readOnlyStripped, defaultKdfProfile: 'interactive', requirePolicyConfig: false });
    const integrity = await restarted.verifyVaultIntegrity();
    assert.equal(integrity.valid, false);
    await assert.rejects(
      () => restarted.getSecret('poldel_owner', pw, 'top'),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
  });

  // 34. HISN-FINDING-003: HisnPlatform hides core/addPolicy/removePolicy; HisnCore blocks mutation after policy load
  await check('policy-mutation-surface-locked-down-regression', async () => {
    const hisn = await Hisn.create({ storage: new MemoryStorageAdapter(), security: { kdf: 'interactive' } });
    assert.equal('core' in hisn, false);
    assert.equal('addPolicy' in hisn.permissions, false);
    assert.equal('removePolicy' in hisn.permissions, false);

    const mem = new MemoryStorageAdapter();
    const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const pw = 'P0lLock!Owner#2026';
    const mpw = 'P0lLock!Member#2026';
    await core.register({ username: 'pollock_owner', password: pw });
    await core.register({ username: 'pollock_mem', password: mpw, role: 'member' });
    await core.persistPolicies({ username: 'pollock_owner', password: pw }, [
      { id: 'base-allow', effect: 'allow', roles: ['member'], permissions: ['vault:read'], resources: ['secret:pub'] },
    ]);
    await assert.rejects(
      () => core.init({ policies: [{ id: 'sneaky', effect: 'allow', roles: ['member'], resources: ['secret:*'] }] }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
    await assert.rejects(
      () => core.persistPolicies({ username: 'pollock_mem', password: mpw }, []),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
  });

  // 35. HISN-FINDING-004: Order-independent owner-approval-wins precedence in PolicyEngine
  await check('policy-order-independent-owner-approval-wins-regression', async () => {
    const broad = {
      id: 'z-broad-allow',
      effect: 'allow',
      roles: ['member'],
      permissions: ['vault:read'],
      resources: ['secret:*'],
    };
    const strict = {
      id: 'a-strict-approval',
      effect: 'allow',
      roles: ['member'],
      permissions: ['vault:read'],
      resources: ['secret:prod'],
      requireOwnerApproval: true,
    };
    const ctx = {
      accountId: '11111111-1111-4111-8111-111111111111',
      username: 'aprv_mem',
      role: 'member',
      permission: 'vault:read',
      resource: 'secret:prod',
      mfaAuthenticated: true,
    };

    const pe1 = new PolicyEngine();
    pe1.addPolicy(broad);
    pe1.addPolicy(strict);
    const pe2 = new PolicyEngine();
    pe2.addPolicy(strict);
    pe2.addPolicy(broad);
    assert.equal(pe1.evaluate(ctx).status, 'PENDING_OWNER_APPROVAL');
    assert.equal(pe2.evaluate(ctx).status, 'PENDING_OWNER_APPROVAL');

    // Also verify when persisted and loaded in a fresh HisnCore instance
    const mem = new MemoryStorageAdapter();
    const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const opw = 'Aprv!Owner#2026';
    const mpw = 'Aprv!Member#2026';
    await core.register({ username: 'aprv_owner', password: opw });
    await core.register({ username: 'aprv_mem', password: mpw, role: 'member' });
    await core.setSecret('aprv_mem', mpw, 'prod', 'top-secret');
    await core.persistPolicies({ username: 'aprv_owner', password: opw }, [broad, strict]);

    const restarted = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => restarted.getSecret('aprv_mem', mpw, 'prod'),
      (err) => err instanceof HisnError && err.code === 'APPROVAL_REQUIRED',
    );
  });

  // 36. HISN-FINDING-005, 006 & 015: exportBackup & getStateSnapshot require root owner + strong backup passphrase
  await check('export-backup-and-state-snapshot-auth-regression', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const opw = 'Exp!Owner#2026';
    const mpw = 'Exp!Member#2026';
    await core.register({ username: 'exp_owner', password: opw });
    await core.register({ username: 'exp_mem', password: mpw, role: 'member' });

    await assert.rejects(() => core.exportBackup('Bkp!Strong#2026', 'interactive'), (e) => e.code === 'FORBIDDEN');
    await assert.rejects(
      () => core.exportBackup('Bkp!Strong#2026', 'interactive', { username: 'exp_mem', password: mpw }),
      (e) => e.code === 'FORBIDDEN',
    );
    await assert.rejects(
      () => core.exportBackup('short', 'interactive', { username: 'exp_owner', password: opw }),
      (e) => e.code === 'WEAK_PASSWORD',
    );
    await assert.rejects(() => core.getStateSnapshot(), (e) => e.code === 'FORBIDDEN');
    await assert.rejects(
      () => core.getStateSnapshot({ username: 'exp_mem', password: mpw }),
      (e) => e.code === 'FORBIDDEN',
    );

    const snap = await core.getStateSnapshot({ username: 'exp_owner', password: opw });
    assert.ok(snap.vaultId);
    const ownerSess = await core.login({ username: 'exp_owner', password: opw });
    const bundle = await core.exportBackup('Bkp!Strong#2026', 'interactive', { username: 'exp_owner', password: opw });
    assert.equal(bundle.schema, 'hisn-backup/v3');
    const lastLog = (await core.getAuditLog(ownerSess.sessionToken)).at(-1);
    assert.equal(lastLog.type, 'BACKUP_EXPORTED');
    assert.ok(lastLog.actorId && lastLog.ed25519Sig && lastLog.mlDsa87Sig);
  });

  // 37. HISN-FINDING-008: verifyToken syncs newly persisted deny policy from a second HisnCore instance
  await check('verify-token-cross-instance-policy-sync-regression', async () => {
    const mem = new MemoryStorageAdapter();
    const coreA = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const coreB = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const opw = 'Sync!Owner#2026';
    const mpw = 'Sync!Member#2026';
    await coreA.register({ username: 'sync_owner', password: opw });
    const memReg = await coreA.register({ username: 'sync_mem', password: mpw, role: 'member' });

    // Before deny policy, token passes vault:read on coreB
    await coreB.verifyToken(memReg.sessionToken, 'vault:read');

    // coreA persists a deny policy for member vault:read
    await coreA.persistPolicies({ username: 'sync_owner', password: opw }, [
      { id: 'deny-member-read', effect: 'deny', roles: ['member'], permissions: ['vault:read'] },
    ]);

    // coreB must sync policyConfig and reject the token!
    await assert.rejects(
      () => coreB.verifyToken(memReg.sessionToken, 'vault:read'),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
  });

  // 38. HISN-FINDING-009, 010 & 011: missing root owner record, duplicate/archived ID collisions, requirePolicyConfig bootstrap
  await check('manifest-root-id-uniqueness-and-policy-bootstrap-regression', async () => {
    const mem = new MemoryStorageAdapter();
    const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive', requirePolicyConfig: true });
    const opw = 'Boot!Owner#2026';
    await core.register({ username: 'boot_owner', password: opw });

    // Under requirePolicyConfig: true, owner can bootstrap first policyConfig via persistPolicies()
    const snap = await core.persistPolicies({ username: 'boot_owner', password: opw }, [
      { id: 'owner-all', effect: 'allow', roles: ['owner'], permissions: ['vault:read', 'vault:write'] },
    ]);
    assert.equal(snap.version, 1);
    assert.equal((await core.verifyVaultIntegrity()).valid, true);

    // Deleting root owner account record MUST fail manifest integrity check
    const orig = JSON.parse(JSON.stringify(await mem.read()));
    const missingRoot = JSON.parse(JSON.stringify(orig));
    delete missingRoot.accounts.boot_owner;
    const missingRootCore = new HisnCore({
      storage: { read: async () => missingRoot, write: async () => undefined, clear: async () => undefined, withLock: (fn) => fn() },
      defaultKdfProfile: 'interactive',
    });
    assert.equal((await missingRootCore.verifyVaultIntegrity()).valid, false);

    // Duplicate account IDs across two usernames MUST fail schema validation
    const dupId = JSON.parse(JSON.stringify(orig));
    const cloneAcc = JSON.parse(JSON.stringify(dupId.accounts.boot_owner));
    cloneAcc.username = 'second_alias';
    dupId.accounts.second_alias = cloneAcc;
    assert.throws(() => validateVaultStateSchema(dupId), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');

    // Live account ID colliding with archivedPublicKeys MUST fail schema validation
    const archCollision = JSON.parse(JSON.stringify(orig));
    archCollision.archivedPublicKeys = {
      [orig.accounts.boot_owner.id]: {
        username: 'boot_owner',
        archivedAt: new Date().toISOString(),
        publicKeys: orig.accounts.boot_owner.publicKeys,
      },
    };
    assert.throws(() => validateVaultStateSchema(archCollision), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');
  });

  // 39. HISN-FINDING-012 & 014: Strict minManifestVersion and ttlSeconds validation
  await check('invalid-min-manifest-version-and-ttl-rejected-regression', async () => {
    for (const badVer of [0, -1, 1.5, NaN, Infinity, '2']) {
      assert.throws(
        () => new HisnCore({ storage: new MemoryStorageAdapter(), minManifestVersion: badVer }),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
      );
    }
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'Ttl!Owner#2026';
    await core.register({ username: 'ttl_owner', password: pw });
    for (const badTtl of [0, -10, NaN, Infinity, '60']) {
      await assert.rejects(
        () => core.login({ username: 'ttl_owner', password: pw, ttlSeconds: badTtl }),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
      );
    }
  });

  // 40. HISN-FINDING-013 & 017: Two-step TOTP enrollment & strict Base64URL rejection
  await check('two-step-totp-enrollment-and-strict-base64url-regression', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'Totp2!Owner#2026';
    const reg = await core.register({ username: 'totp2_owner', password: pw });

    const pending = await core.beginTotpEnrollment('totp2_owner', pw);
    assert.ok(pending.secret && pending.otpAuthUri);
    // Before confirmation, TOTP must remain DISABLED
    const beforeSummary = (await core.listAccounts(reg.sessionToken)).find((a) => a.username === 'totp2_owner');
    assert.equal(beforeSummary.totpEnabled, false);

    // Wrong confirmation code MUST fail and keep TOTP disabled
    await assert.rejects(
      () => core.confirmTotpEnrollment('totp2_owner', pw, '000000'),
      (err) => err instanceof HisnError,
    );
    const stillDisabled = (await core.listAccounts(reg.sessionToken)).find((a) => a.username === 'totp2_owner');
    assert.equal(stillDisabled.totpEnabled, false);

    // Valid live code activates TOTP
    const stepNow = Math.floor(Date.now() / 30_000);
    const validCode = computeTotpCode(pending.secret, stepNow - 1);
    await core.confirmTotpEnrollment('totp2_owner', pw, validCode);
    const mfaSess = await core.login({
      username: 'totp2_owner',
      password: pw,
      totpCode: computeTotpCode(pending.secret, stepNow),
    });
    const enabledSummary = (await core.listAccounts(mfaSess.sessionToken)).find((a) => a.username === 'totp2_owner');
    assert.equal(enabledSummary.totpEnabled, true);

    // Non-canonical Base64URL (with padding or whitespace) rejected by strictBase64UrlToBytes
    assert.throws(() => strictBase64UrlToBytes('YWJj='), (err) => err instanceof HisnError);
    assert.throws(() => strictBase64UrlToBytes('YWJj\n'), (err) => err instanceof HisnError);
  });

  // 41. P0: Legacy enableTotp removed & full 7-point two-step TOTP enrollment enforcement
  await check('legacy-enable-totp-removed-and-two-step-enforced-regression', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const sdk = await Hisn.create({ storage: new MemoryStorageAdapter(), security: { kdf: 'interactive' } });
    // (7) Neither HisnCore nor HisnPlatform exposes enableTotp / totp.enable
    assert.equal('enableTotp' in core, false, 'HisnCore must not expose legacy enableTotp()');
    assert.equal('enable' in sdk.totp, false, 'HisnPlatform.totp must not expose legacy enable()');

    const pw = 'Enf0rce!Totp#2026';
    const reg = await core.register({ username: 'totp_strict', password: pw });
    const preSession = reg.sessionToken;

    // (3) Confirming without pendingTotpSecret fails
    await assert.rejects(
      () => core.confirmTotpEnrollment('totp_strict', pw, '123456'),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );

    // (1) After beginTotpEnrollment alone, MFA remains disabled
    const pending = await core.beginTotpEnrollment('totp_strict', pw);
    assert.equal((await core.listAccounts(preSession)).find((a) => a.username === 'totp_strict').totpEnabled, false);

    // (2) Wrong confirmation code fails and leaves MFA disabled
    await assert.rejects(
      () => core.confirmTotpEnrollment('totp_strict', pw, '000000'),
      (err) => err instanceof HisnError && err.code === 'TOTP_INVALID',
    );
    assert.equal((await core.listAccounts(preSession)).find((a) => a.username === 'totp_strict').totpEnabled, false);

    // Confirm with valid live code
    const step0 = Math.floor(Date.now() / 30_000);
    const confirmCode = computeTotpCode(pending.secret, step0 - 1);
    await core.confirmTotpEnrollment('totp_strict', pw, confirmCode);

    // (6) Prior password-only session is invalidated after confirmation
    await assert.rejects(
      () => core.verifyToken(preSession),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
    );

    // (4) pendingTotpSecret is cleared and cannot be re-confirmed (with or without current TOTP)
    await assert.rejects(
      () => core.confirmTotpEnrollment('totp_strict', pw, computeTotpCode(pending.secret, step0)),
      (err) => err instanceof HisnError && err.code === 'TOTP_REQUIRED',
    );
    await assert.rejects(
      () =>
        core.confirmTotpEnrollment(
          'totp_strict',
          pw,
          computeTotpCode(pending.secret, step0),
          computeTotpCode(pending.secret, step0),
        ),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );

    // (5) Replaying the exact confirmation code to log in fails
    await assert.rejects(
      () => core.login({ username: 'totp_strict', password: pw, totpCode: confirmCode }),
      (err) => err instanceof HisnError && err.code === 'TOTP_INVALID',
    );

    // Fresh next step succeeds
    const mfaLogin = await core.login({
      username: 'totp_strict',
      password: pw,
      totpCode: computeTotpCode(pending.secret, step0 + 1),
    });
    assert.equal(mfaLogin.claims.mfa, true);
    assert.equal((await core.listAccounts(mfaLogin.sessionToken)).find((a) => a.username === 'totp_strict').totpEnabled, true);
  });

  // 42. P1: ExternalTrustAnchorProvider anti-rollback & root fingerprint immutability
  await check('external-trust-anchor-provider-anti-rollback-regression', async () => {
    const coreMod = await import('../dist-lib/src/core/index.js');
    const provider = new coreMod.InMemoryTrustAnchorProvider();
    assert.equal(provider.isIndependent, false);
    const initial = await provider.commit({
      expectedRootFingerprint: 'FP_ALPHA',
      minManifestVersion: 3,
      externalCheckpoint: {
        index: 5,
        length: 6,
        headHash: 'HEAD_6',
        signedCount: 2,
        signerId: 'root',
        timestamp: new Date().toISOString(),
        ed25519Sig: 'sig1',
        mlDsa87Sig: 'sig2',
      },
    });
    assert.equal(initial.minManifestVersion, 3);

    // Reject root fingerprint replacement
    await assert.rejects(
      () => provider.commit({ expectedRootFingerprint: 'FP_EVIL' }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    // Reject manifest version rollback
    await assert.rejects(
      () => provider.commit({ minManifestVersion: 2 }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    // Reject audit checkpoint rollback
    await assert.rejects(
      () =>
        provider.commit({
          externalCheckpoint: {
            ...initial.externalCheckpoint,
            index: 2,
            length: 3,
            headHash: 'HEAD_3',
          },
        }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
    );
    // Verify 4-state classifier never marks non-independent provider as 'anchored'
    assert.equal(
      coreMod.classifyTrustAnchorStatus({
        anchorError: false,
        anchorVerificationFailed: false,
        hasAnchor: true,
        isIndependent: false,
        vaultAnchored: true,
        vaultValid: true,
      }),
      'unanchored',
    );
    assert.equal(
      coreMod.classifyTrustAnchorStatus({
        anchorError: true,
        anchorVerificationFailed: false,
        hasAnchor: false,
        isIndependent: true,
        vaultAnchored: false,
        vaultValid: true,
      }),
      'anchor-unavailable',
    );
    assert.equal(
      coreMod.classifyTrustAnchorStatus({
        anchorError: false,
        anchorVerificationFailed: true,
        hasAnchor: true,
        isIndependent: true,
        vaultAnchored: true,
        vaultValid: true,
      }),
      'anchor-verification-failed',
    );
    assert.equal(
      coreMod.classifyTrustAnchorStatus({
        anchorError: false,
        anchorVerificationFailed: false,
        hasAnchor: true,
        isIndependent: true,
        vaultAnchored: true,
        vaultValid: true,
      }),
      'anchored',
    );
  });

  // 43. A1: getSecrets() MUST fail closed on ALL non-ALLOW per-secret ABAC decisions
  await check('a1-get-secrets-abac-fail-closed-all-non-allow-outcomes', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const ownerPw = 'A1!Owner#2026Pass';
    const memberPw = 'A1!Member#2026Pass';
    await core.register({ username: 'a1_owner', password: ownerPw });
    await core.register({ username: 'a1_member', password: memberPw, role: 'member' });

    const devPriv = randomBytes(32);
    await core.registerDevice('a1_member', memberPw, 'trusted-laptop', bytesToBase64Url(ed25519.getPublicKey(devPriv)));

    // Store normal + sensitive keys before applying ABAC policies
    await core.setSecret('a1_member', memberPw, 'normal_key', 'val-normal');
    await core.setSecret('a1_member', memberPw, 'mfa_key', 'val-mfa');
    await core.setSecret('a1_member', memberPw, 'device_key', 'val-device');
    await core.setSecret('a1_member', memberPw, 'approval_key', 'val-approval');
    await core.setSecret('a1_member', memberPw, 'deny_key', 'val-deny');

    // (1) requireMfa policy blocks getSecrets() without MFA
    await core.persistPolicies({ username: 'a1_owner', password: ownerPw }, [
      {
        id: 'mfa-only-secret',
        effect: 'allow',
        roles: ['member'],
        permissions: ['vault:read'],
        resources: ['secret:mfa_key'],
        requireMfa: true,
      },
    ]);
    await assert.rejects(
      () => core.getSecret('a1_member', memberPw, 'mfa_key'),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
    await assert.rejects(
      () => core.getSecrets('a1_member', memberPw),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // (2) trusted deviceIds policy blocks getSecrets() without verified device proof
    await core.persistPolicies({ username: 'a1_owner', password: ownerPw }, [
      {
        id: 'device-only-secret',
        effect: 'allow',
        roles: ['member'],
        permissions: ['vault:read'],
        resources: ['secret:device_key'],
        deviceIds: ['trusted-laptop'],
      },
    ]);
    await assert.rejects(
      () => core.getSecrets('a1_member', memberPw),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
    // With valid device proof, device_key passes AND unrestricted keys pass
    const chOk = await core.issueDeviceChallenge('a1_member', 'trusted-laptop');
    const proofOk = {
      challengeId: chOk.challengeId,
      deviceId: 'trusted-laptop',
      challenge: chOk.challenge,
      expiresAt: chOk.expiresAt,
      signature: bytesToBase64Url(
        ed25519.sign(
          canonicalDeviceProofMessage(chOk.vaultId, chOk.challengeId, chOk.deviceId, chOk.challenge, chOk.expiresAt),
          devPriv,
        ),
      ),
    };
    const bulkWithDev = await core.getSecrets('a1_member', memberPw, undefined, { deviceProof: proofOk });
    assert.equal(bulkWithDev.device_key, 'val-device');
    assert.equal(bulkWithDev.normal_key, 'val-normal');

    // (3) requireOwnerApproval policy blocks getSecrets() with APPROVAL_REQUIRED and never reuses token across keys
    await core.persistPolicies({ username: 'a1_owner', password: ownerPw }, [
      {
        id: 'approval-only-secret',
        effect: 'allow',
        roles: ['member'],
        permissions: ['vault:read'],
        resources: ['secret:approval_key'],
        requireOwnerApproval: true,
      },
    ]);
    await assert.rejects(
      () => core.getSecret('a1_member', memberPw, 'approval_key'),
      (err) => err instanceof HisnError && err.code === 'APPROVAL_REQUIRED',
    );
    await assert.rejects(
      () => core.getSecrets('a1_member', memberPw),
      (err) => err instanceof HisnError && err.code === 'APPROVAL_REQUIRED',
    );
    const approval = await core.issueOwnerApproval(
      { username: 'a1_owner', password: ownerPw },
      { requesterUsername: 'a1_member', permission: 'vault:read', resource: 'secret:approval_key', action: 'read' },
    );
    // Single-key approval MUST NOT unlock bulk getSecrets() (resource mismatch + single-use)
    await assert.rejects(
      () => core.getSecrets('a1_member', memberPw, undefined, { ownerApproval: approval }),
      (err) => err instanceof HisnError && (err.code === 'FORBIDDEN' || err.code === 'APPROVAL_REQUIRED'),
    );
    // And single-key read with the approval succeeds once, then replay fails
    assert.equal(
      await core.getSecret('a1_member', memberPw, 'approval_key', undefined, { ownerApproval: approval }),
      'val-approval',
    );
    await assert.rejects(
      () => core.getSecret('a1_member', memberPw, 'approval_key', undefined, { ownerApproval: approval }),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );

    // (4) Explicit deny policy still blocks getSecrets()
    await core.persistPolicies({ username: 'a1_owner', password: ownerPw }, [
      {
        id: 'explicit-deny-secret',
        effect: 'deny',
        roles: ['member'],
        permissions: ['vault:read'],
        resources: ['secret:deny_key'],
      },
    ]);
    await assert.rejects(
      () => core.getSecrets('a1_member', memberPw),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
    assert.equal(await core.getSecret('a1_member', memberPw, 'normal_key'), 'val-normal');
  });

  // 44. A2: In-memory policy state MUST reset across wipeVault(), importBackup(), and failed imports
  await check('a2-policy-state-reset-on-wipe-import-and-vault-switch', async () => {
    const mem = new MemoryStorageAdapter();
    const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const pwA = 'VaultA!Owner#2026';
    const pwB = 'VaultB!Owner#2026';
    const bkpPw = 'Backup!Pass#2026';

    // Vault A WITH persisted deny policy
    await core.register({ username: 'va_owner', password: pwA });
    await core.persistPolicies({ username: 'va_owner', password: pwA }, [
      { id: 'va-deny-write', effect: 'deny', permissions: ['vault:write'], resources: ['secret:restricted'] },
    ]);
    const tokenA = (await core.login({ username: 'va_owner', password: pwA })).sessionToken;
    assert.equal((await core.listPolicies(tokenA)).length, 1);

    // Export a separate Vault B WITHOUT policyConfig
    const memB = new MemoryStorageAdapter();
    const coreB = new HisnCore({ storage: memB, defaultKdfProfile: 'interactive' });
    await coreB.register({ username: 'vb_owner', password: pwB });
    const backupNoPolicy = await coreB.exportBackup(bkpPw, 'interactive', { username: 'vb_owner', password: pwB });
    assert.equal(backupNoPolicy.vaultId !== (await core.getVaultSummary()).vaultId, true);

    // Failed import (wrong passphrase) MUST keep Vault A and its policy untouched!
    await assert.rejects(
      () => core.importBackup(backupNoPolicy, 'Wrong!Pass#2026', { username: 'va_owner', password: pwA }),
      (err) => err instanceof HisnError,
    );
    assert.equal((await core.listPolicies(tokenA)).length, 1);
    assert.equal((await core.listPolicies(tokenA))[0].id, 'va-deny-write');

    // Successful import of Vault B (without policyConfig) MUST clear Vault A's in-memory policies!
    await core.importBackup(backupNoPolicy, bkpPw, { username: 'va_owner', password: pwA });
    const tokenB = (await core.login({ username: 'vb_owner', password: pwB })).sessionToken;
    assert.equal((await core.listPolicies(tokenB)).length, 0, 'Importing vault without policyConfig MUST clear old policies');
    await core.setSecret('vb_owner', pwB, 'restricted', 'allowed-in-vb');
    assert.equal(await core.getSecret('vb_owner', pwB, 'restricted'), 'allowed-in-vb');

    // Re-add policy on Vault B, then wipeVault() -> fresh Vault C MUST have zero leaked policies
    await core.persistPolicies({ username: 'vb_owner', password: pwB }, [
      { id: 'vb-deny-all', effect: 'deny', permissions: ['vault:write'], resources: ['secret:restricted'] },
    ]);
    assert.equal((await core.listPolicies(tokenB)).length, 1);
    await core.wipeVault({ username: 'vb_owner', password: pwB });
    assert.equal((await core.getDiagnostics()).policyCount, 0, 'wipeVault MUST clear in-memory policies');

    await core.register({ username: 'vc_owner', password: pwA });
    await core.setSecret('vc_owner', pwA, 'restricted', 'allowed-in-vc');
    assert.equal(await core.getSecret('vc_owner', pwA, 'restricted'), 'allowed-in-vc');

    // Switching underlying storage to a different vault on the same HisnCore instance resets policy state
    const memD = new MemoryStorageAdapter();
    const coreD = new HisnCore({ storage: memD, defaultKdfProfile: 'interactive' });
    await coreD.register({ username: 'vd_owner', password: pwA });
    await coreD.persistPolicies({ username: 'vd_owner', password: pwA }, [
      { id: 'vd-deny', effect: 'deny', permissions: ['vault:write'], resources: ['secret:s1'] },
    ]);
    const stateD = await memD.read();
    const stateC = await mem.read();
    await memD.write(stateC);
    await coreD.setSecret('vc_owner', pwA, 's1', 'ok-after-switch');
    assert.equal(await coreD.getSecret('vc_owner', pwA, 's1'), 'ok-after-switch');
    await memD.write(stateD);
    await assert.rejects(
      () => coreD.setSecret('vd_owner', pwA, 's1', 'blocked'),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
    );
  });

  // 45. A3: issueDeviceChallenge() MUST NOT expose stable accountId or allow username enumeration
  await check('a3-device-challenge-opaque-no-account-enumeration', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'A3!Enum#2026Pass';
    await core.register({ username: 'real_alice', password: pw });
    await core.register({ username: 'real_bob', password: pw, role: 'member' });

    const devPriv = randomBytes(32);
    const devPub = bytesToBase64Url(ed25519.getPublicKey(devPriv));
    await core.registerDevice('real_alice', pw, 'dev1', devPub);
    await core.registerDevice('real_bob', pw, 'dev1', devPub);

    const real1 = await core.issueDeviceChallenge('real_alice', 'dev1');
    const real2 = await core.issueDeviceChallenge('real_alice', 'dev1');
    const fake1 = await core.issueDeviceChallenge('ghost_user_xyz', 'dev1');
    const fake2 = await core.issueDeviceChallenge('ghost_user_xyz', 'dev1');

    // Public shape MUST NOT expose accountId and must be identical for real & unknown users
    for (const ch of [real1, real2, fake1, fake2]) {
      assert.equal('accountId' in ch, false, 'Public DeviceChallenge MUST NOT expose accountId');
      assert.deepEqual(Object.keys(ch).sort(), ['challenge', 'challengeId', 'deviceId', 'expiresAt', 'issuedAt', 'vaultId']);
    }
    assert.notEqual(real1.challengeId, real2.challengeId, 'Real user challengeId must rotate per call');
    assert.notEqual(fake1.challengeId, fake2.challengeId, 'Unknown user challengeId must rotate per call');

    // Cross-user transfer MUST fail even with identical deviceId & public key
    const msgAlice = canonicalDeviceProofMessage(real1.vaultId, real1.challengeId, real1.deviceId, real1.challenge, real1.expiresAt);
    const proofAlice = {
      challengeId: real1.challengeId,
      deviceId: 'dev1',
      challenge: real1.challenge,
      expiresAt: real1.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(msgAlice, devPriv)),
    };
    await assert.rejects(
      () => core.login({ username: 'real_bob', password: pw, deviceProof: proofAlice }),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
    // Original user succeeds once, replay fails
    const loginOk = await core.login({ username: 'real_alice', password: pw, deviceProof: proofAlice });
    assert.equal(loginOk.claims.deviceId, 'dev1');
    await assert.rejects(
      () => core.login({ username: 'real_alice', password: pw, deviceProof: proofAlice }),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
    );
  });

  // 46. B1: Reject empty scope arrays across all 7 ABAC policy fields
  await check('b1-policy-engine-rejects-all-empty-scope-arrays', async () => {
    const pe = new PolicyEngine();
    const fields = ['roles', 'accountIds', 'usernames', 'permissions', 'resources', 'actions', 'deviceIds'];
    for (const field of fields) {
      assert.throws(
        () => pe.addPolicy({ id: `empty-${field}`, effect: 'allow', [field]: [] }),
        (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
        `Empty array in ${field} MUST be rejected`,
      );
    }
    // Middle wildcard rejected, trailing wildcard accepted
    assert.throws(
      () => pe.addPolicy({ id: 'mid-star', effect: 'allow', resources: ['secret:*:prod'] }),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );
    pe.addPolicy({ id: 'trail-star', effect: 'allow', resources: ['secret:pub_*'] });
    pe.addPolicy({ id: 'full-star', effect: 'allow', actions: ['*'] });
    assert.equal(pe.listPolicies().length, 2);

    // Persisted policy with empty scope array MUST fail validation on read/verify
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const pw = 'B1!Owner#2026Pass';
    await core.register({ username: 'b1_owner', password: pw });
    await assert.rejects(
      () => core.persistPolicies({ username: 'b1_owner', password: pw }, [{ id: 'bad-empty', effect: 'allow', roles: [] }]),
      (err) => err instanceof HisnError && err.code === 'INVALID_INPUT',
    );
  });

  // 47. B3: Enforce accounts:read / audit:read on read APIs and separate simulateTamper from HisnPlatform
  await check('b3-api-read-authorization-and-sdk-surface-boundary', async () => {
    const mem = new MemoryStorageAdapter();
    const sdk = await Hisn.create({ storage: mem, security: { kdf: 'interactive' } });
    assert.equal('simulateTamper' in sdk.audit, false, 'Production HisnPlatform.audit MUST NOT expose simulateTamper');

    const ownerPw = 'B3!Owner#2026Pass';
    const adminPw = 'B3!Admin#2026Pass';
    const memberPw = 'B3!Member#2026Pass';
    const viewerPw = 'B3!Viewer#2026Pass';

    const ownerReg = await sdk.accounts.register({ username: 'b3_owner', password: ownerPw });
    const adminReg = await sdk.accounts.register({
      username: 'b3_admin',
      password: adminPw,
      role: 'admin',
      authority: { username: 'b3_owner', password: ownerPw },
    });
    const memberReg = await sdk.accounts.register({ username: 'b3_member', password: memberPw, role: 'member' });
    const viewerReg = await sdk.accounts.register({
      username: 'b3_viewer',
      password: viewerPw,
      role: 'viewer',
      authority: { username: 'b3_owner', password: ownerPw },
    });

    // Anonymous / member / viewer rejected on accounts.list, audit.list, audit.exportReport, permissions.listPolicies
    for (const badToken of [undefined, '', memberReg.sessionToken, viewerReg.sessionToken]) {
      await assert.rejects(() => sdk.accounts.list(badToken), (e) => e instanceof HisnError && e.code === 'FORBIDDEN');
      await assert.rejects(() => sdk.audit.list(badToken), (e) => e instanceof HisnError && e.code === 'FORBIDDEN');
      await assert.rejects(() => sdk.audit.exportReport(undefined, badToken), (e) => e instanceof HisnError && e.code === 'FORBIDDEN');
      await assert.rejects(() => sdk.permissions.listPolicies(badToken), (e) => e instanceof HisnError && e.code === 'FORBIDDEN');
    }

    // Owner and Admin allowed
    for (const okToken of [ownerReg.sessionToken, adminReg.sessionToken]) {
      assert.equal((await sdk.accounts.list(okToken)).length, 4);
      assert.ok((await sdk.audit.list(okToken)).length >= 4);
      assert.ok(await sdk.audit.exportReport(undefined, okToken));
      assert.ok(Array.isArray(await sdk.permissions.listPolicies(okToken)));
    }

    // Explicit ABAC deny blocks even admin from audit:read
    await sdk.permissions.persistPolicies(
      { username: 'b3_owner', password: ownerPw },
      [{ id: 'deny-admin-audit', effect: 'deny', roles: ['admin'], permissions: ['audit:read'] }],
    );
    await assert.rejects(
      () => sdk.audit.list(adminReg.sessionToken),
      (e) => e instanceof HisnError && e.code === 'FORBIDDEN',
    );
    assert.ok((await sdk.audit.list(ownerReg.sessionToken)).length >= 4);

    // Public secret-free health report contains no passwords or recovery keys
    const healthJson = JSON.stringify(await sdk.integrity.healthReport());
    assert.equal(healthJson.includes(ownerPw), false);
    assert.equal(healthJson.includes(ownerReg.recoveryKey), false);
  });

  // 48. C1: MemoryChallengeStore enforces per-account, per-device, and global quotas without evicting unexpired entries
  await check('c1-memory-challenge-store-quotas-and-isolation', async () => {
    const store = new MemoryChallengeStore({ maxTotal: 6, maxPerAccount: 3, maxPerDevice: 2 });
    const se = new SessionEngine(store);
    const v = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const a1 = '11111111-1111-4111-8111-111111111111';
    const a2 = '22222222-2222-4222-8222-222222222222';
    const nowSec = Math.floor(Date.now() / 1000);

    // Account 1, Device 1 can hold maxPerDevice=2
    const c1 = se.issueDeviceChallenge(v, a1, 'd1', 120, nowSec);
    se.issueDeviceChallenge(v, a1, 'd1', 120, nowSec);
    assert.throws(
      () => se.issueDeviceChallenge(v, a1, 'd1', 120, nowSec),
      (err) => err instanceof HisnError && err.code === 'CAPACITY_EXCEEDED',
    );

    // Account 1, Device 2 can hold 1 more (reaching maxPerAccount=3)
    se.issueDeviceChallenge(v, a1, 'd2', 120, nowSec);
    assert.throws(
      () => se.issueDeviceChallenge(v, a1, 'd2', 120, nowSec),
      (err) => err instanceof HisnError && err.code === 'CAPACITY_EXCEEDED',
    );

    // Account 2 is completely isolated from Account 1's exhausted quota!
    const a2c1 = se.issueDeviceChallenge(v, a2, 'd1', 120, nowSec);
    assert.ok(a2c1.challengeId);

    // First challenge for Account 1 was NOT evicted
    const d1 = computeDeviceChallengeDigest(v, c1.challengeId, a1, 'd1', c1.challenge, c1.expiresAt);
    assert.ok(store.consumeIf(d1, nowSec, () => true), 'Unexpired challenge MUST NOT be evicted');

    // After freeing 1 slot, Account 1 Device 1 can issue again
    assert.ok(se.issueDeviceChallenge(v, a1, 'd1', 120, nowSec).challengeId);

    // Expired entry is pruned before rejecting new entry
    const expiredMeta = {
      challengeId: '99999999-9999-4999-8999-999999999999',
      vaultId: v,
      accountId: a2,
      deviceId: 'd9',
      challenge: bytesToBase64Url(randomBytes(32)),
      issuedAt: nowSec - 60,
      expiresAt: nowSec - 1,
    };
    store.save('expired-digest-test', expiredMeta);
    assert.equal(store.consumeIf('expired-digest-test', nowSec, () => true), null);
  });


  // 49. ABAC policy snapshot rollback must be detected and owner repair must preserve monotonic versions.
  await check('abac-policy-snapshot-rollback-detected-and-monotonic-repair', async () => {
    const storage = new MemoryStorageAdapter();
    const core = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    const password = 'P0licy!Rollback#2026';
    const ownerAuth = { username: 'policy_rollback_owner', password };

    await core.register({ username: ownerAuth.username, password });
    const v1 = await core.persistPolicies(ownerAuth, [
      { id: 'policy-version-one', effect: 'deny', permissions: ['vault:read'] },
    ]);
    const v2 = await core.persistPolicies(ownerAuth, [
      { id: 'policy-version-two', effect: 'deny', permissions: ['vault:read'] },
    ]);
    assert.equal(v1.version, 1);
    assert.equal(v2.version, 2);

    // Revert only policyConfig. Preserve the newer, signed audit event and checkpoint.
    const tampered = await storage.read();
    tampered.policyConfig = v1;
    await storage.write(tampered);

    const integrity = await core.verifyVaultIntegrity();
    assert.equal(integrity.valid, false, 'A stale but individually signed policy snapshot must fail integrity verification.');
    await assert.rejects(
      () => core.login({ username: ownerAuth.username, password }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
      'Authentication must fail closed when policyConfig is older than its signed audit evidence.',
    );

    // The authenticated owner repair path must advance from the latest signed audit version (2), not stale config (1).
    const v3 = await core.persistPolicies(ownerAuth, [
      { id: 'policy-version-three', effect: 'deny', permissions: ['audit:read'] },
    ]);
    assert.equal(v3.version, 3, 'Policy repair must not reuse or reduce a previously signed version.');
    const repaired = await storage.read();
    const latestPolicyEvent = repaired.auditLog.filter((entry) => entry.type === 'POLICY_CONFIG_UPDATED').at(-1);
    assert.match(latestPolicyEvent.detail, /^version=3\s+count=1\s+hash=[A-Za-z0-9_-]{16,86}$/);
    assert.equal((await core.verifyVaultIntegrity()).valid, true, 'A correctly repaired policy snapshot must restore valid integrity.');
  });


  // 50. A valid policy event from a fork must not be spliceable into another signed checkpoint chain.
  await check('abac-policy-audit-checkpoint-chain-splice-rejected', async () => {
    const seedStorage = new MemoryStorageAdapter();
    const seedCore = new HisnCore({ storage: seedStorage, defaultKdfProfile: 'interactive' });
    const password = 'P0licy!Splice#2026';
    const ownerAuth = { username: 'policy_splice_owner', password };
    await seedCore.register({ username: ownerAuth.username, password });

    // Fork the same signed vault so both branches share the same owner keys and pre-update audit history.
    const seed = await seedStorage.read();
    const storageA = new MemoryStorageAdapter();
    const storageB = new MemoryStorageAdapter();
    await storageA.write(seed);
    await storageB.write(seed);
    const coreA = new HisnCore({ storage: storageA, defaultKdfProfile: 'interactive' });
    const coreB = new HisnCore({ storage: storageB, defaultKdfProfile: 'interactive' });
    await coreA.init();
    await coreB.init();

    const policyA = await coreA.persistPolicies(ownerAuth, [
      { id: 'fork-policy-a', effect: 'deny', permissions: ['vault:read'] },
    ]);
    await coreB.persistPolicies(ownerAuth, [
      { id: 'fork-policy-b', effect: 'deny', permissions: ['audit:read'] },
    ]);
    // Advance branch B's signed checkpoint beyond its policy event.
    await coreB.login({ username: ownerAuth.username, password });

    const stateA = await storageA.read();
    const stateB = await storageB.read();
    const policyIndexA = stateA.auditLog.findIndex((entry) => entry.type === 'POLICY_CONFIG_UPDATED');
    const policyIndexB = stateB.auditLog.findIndex((entry) => entry.type === 'POLICY_CONFIG_UPDATED');
    assert.equal(policyIndexA, policyIndexB, 'Forked policy events should occupy the same index.');
    assert.ok(stateB.auditCheckpoint.index > policyIndexB, 'Branch B checkpoint must cover a later signed event.');

    // Transplant A's individually valid policy snapshot and event into B, but keep B's later checkpoint.
    stateB.auditLog[policyIndexB] = stateA.auditLog[policyIndexA];
    stateB.policyConfig = policyA;
    await storageB.write(stateB);

    const reopened = new HisnCore({ storage: storageB, defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => reopened.login({ username: ownerAuth.username, password }),
      (err) => err instanceof HisnError && err.code === 'CRYPTO_INTEGRITY',
      'A valid signed policy event disconnected from the current checkpoint chain must be rejected.',
    );
  });


  // 51. Policy trust must fail closed if an earlier audit event is edited while its stored hash remains unchanged.
  await check('abac-policy-trust-rejects-corrupted-audit-prefix', async () => {
    const storage = new MemoryStorageAdapter();
    const core = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    const password = 'P0licy!AuditPrefix#2026';
    const ownerAuth = { username: 'policy_audit_prefix_owner', password };
    await core.register({ username: ownerAuth.username, password });
    await core.persistPolicies(ownerAuth, [
      { id: 'prefix-policy', effect: 'deny', permissions: ['vault:read'] },
    ]);

    const tampered = await storage.read();
    const earlierEvent = tampered.auditLog.find((entry) => entry.type === 'ACCOUNT_REGISTER');
    assert.ok(earlierEvent, 'The fixture must contain the initial account registration audit event.');
    earlierEvent.detail = 'attacker-rewrote-earlier-audit-event';
    // Keep the original hash, all later events, and the valid signed checkpoint unchanged.
    await storage.write(tampered);

    const reopened = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
    const integrity = await reopened.verifyVaultIntegrity();
    assert.equal(
      integrity.valid,
      false,
      'The dedicated full-vault integrity check must reject a vault whose earlier audit prefix no longer matches its chained hashes.',
    );
  });

// 52. Replacing a trusted device key must invalidate prior sessions and reject proofs from the old key.
  await check('trusted-device-key-replacement-revokes-old-sessions-and-proof', async () => {
    const core = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
    const password = 'D3vice!KeyRotate#2026';
    const username = 'device_key_rotate';
    const deviceId = 'primary-phone';
    await core.register({ username, password });

    const oldPrivateKey = randomBytes(32);
    const newPrivateKey = randomBytes(32);
    await core.registerDevice(username, password, deviceId, bytesToBase64Url(ed25519.getPublicKey(oldPrivateKey)));

    const firstChallenge = await core.issueDeviceChallenge(username, deviceId);
    const firstMessage = canonicalDeviceProofMessage(
      firstChallenge.vaultId,
      firstChallenge.challengeId,
      firstChallenge.deviceId,
      firstChallenge.challenge,
      firstChallenge.expiresAt,
    );
    const oldProof = {
      challengeId: firstChallenge.challengeId,
      deviceId,
      challenge: firstChallenge.challenge,
      expiresAt: firstChallenge.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(firstMessage, oldPrivateKey)),
    };
    const oldSession = await core.login({ username, password, deviceProof: oldProof });
    assert.equal((await core.verifyToken(oldSession.sessionToken)).valid, true);

    // Replacing the key behind an existing device ID must invalidate tokens issued to the old key.
    await core.registerDevice(username, password, deviceId, bytesToBase64Url(ed25519.getPublicKey(newPrivateKey)));
    await assert.rejects(
      () => core.verifyToken(oldSession.sessionToken),
      (err) => err instanceof HisnError && err.code === 'TOKEN_INVALID',
      'A session authenticated under the replaced device key must be invalidated.',
    );

    const nextChallenge = await core.issueDeviceChallenge(username, deviceId);
    const nextMessage = canonicalDeviceProofMessage(
      nextChallenge.vaultId,
      nextChallenge.challengeId,
      nextChallenge.deviceId,
      nextChallenge.challenge,
      nextChallenge.expiresAt,
    );
    const proofWithOldKey = {
      challengeId: nextChallenge.challengeId,
      deviceId,
      challenge: nextChallenge.challenge,
      expiresAt: nextChallenge.expiresAt,
      signature: bytesToBase64Url(ed25519.sign(nextMessage, oldPrivateKey)),
    };
    await assert.rejects(
      () => core.login({ username, password, deviceProof: proofWithOldKey }),
      (err) => err instanceof HisnError && err.code === 'AUTH_FAILED',
      'The replaced device private key must no longer authenticate the device ID.',
    );

    const proofWithNewKey = {
      ...proofWithOldKey,
      signature: bytesToBase64Url(ed25519.sign(nextMessage, newPrivateKey)),
    };
    const newSession = await core.login({ username, password, deviceProof: proofWithNewKey });
    assert.equal(newSession.claims.deviceId, deviceId);
    assert.equal((await core.verifyToken(newSession.sessionToken)).valid, true);
  });

// 53. Backup replacement must remain owner-gated when a damaged state retains rootOwnerId but loses accounts.
  await check('backup-import-requires-owner-when-root-marker-remains', async () => {
    const sourceStorage = new MemoryStorageAdapter();
    const sourceCore = new HisnCore({ storage: sourceStorage, defaultKdfProfile: 'interactive' });
    const sourcePassword = 'S0urce!BackupOwner#2026';
    const backupPassphrase = 'B4ckup!RestorePhrase#2026';
    const sourceOwner = { username: 'backup_source_owner', password: sourcePassword };
    await sourceCore.register(sourceOwner);
    const bundle = await sourceCore.exportBackup(backupPassphrase, 'interactive', sourceOwner);

    const targetStorage = new MemoryStorageAdapter();
    const targetCore = new HisnCore({ storage: targetStorage, defaultKdfProfile: 'interactive' });
    const targetPassword = 'T4rget!BackupOwner#2026';
    const target = await targetCore.register({ username: 'backup_target_owner', password: targetPassword });

    // Simulate a damaged, structurally accepted state: the root marker remains but its account row is gone.
    const damaged = await targetStorage.read();
    delete damaged.accounts[target.account.username];
    assert.ok(damaged.rootOwnerId, 'The fixture must preserve rootOwnerId.');
    assert.equal(Object.keys(damaged.accounts).length, 0);
    await targetStorage.write(damaged);

    const reloaded = new HisnCore({ storage: targetStorage, defaultKdfProfile: 'interactive' });
    await assert.rejects(
      () => reloaded.importBackup(bundle, backupPassphrase),
      (err) => err instanceof HisnError && err.code === 'FORBIDDEN',
      'A retained root-owner marker must never be treated as an unowned empty vault during backup replacement.',
    );
    const after = await targetStorage.read();
    assert.equal(after.vaultId, damaged.vaultId, 'Rejected backup import must not replace the damaged target state.');
  });

// 54. The exported built-in RBAC matrix must not be mutable by code sharing the process.
  await check('built-in-rbac-permissions-are-deeply-immutable', async () => {
    assert.equal(Object.isFrozen(ROLE_PERMISSIONS), true, 'The role map itself must be frozen.');
    for (const role of ['owner', 'admin', 'member', 'viewer']) {
      assert.equal(Object.isFrozen(ROLE_PERMISSIONS[role]), true, `The ${role} permission list must be frozen.`);
    }

    assert.throws(
      () => ROLE_PERMISSIONS.member.push('accounts:admin'),
      TypeError,
      'A consumer must not be able to append privileged permissions to the built-in member role.',
    );
    assert.throws(
      () => { ROLE_PERMISSIONS.member = ['accounts:admin']; },
      TypeError,
      'A consumer must not be able to replace a built-in role permission list.',
    );

    const engine = new PolicyEngine();
    const decision = engine.evaluate({
      accountId: '00000000-0000-4000-8000-000000000001',
      username: 'rbac_immutable_member',
      role: 'member',
      permission: 'accounts:admin',
    });
    assert.equal(decision.status, 'DENY');
    assert.equal(decision.allowed, false);
    assert.deepEqual(ROLE_PERMISSIONS.member, ['vault:read', 'vault:write']);

    // The exported KDF and cryptographic shape constants also influence security validation
    // and must not be modifiable by same-process consumer code.
    assert.equal(Object.isFrozen(KDF_PROFILES), true);
    for (const profile of Object.values(KDF_PROFILES)) {
      assert.equal(Object.isFrozen(profile), true);
    }
    assert.equal(Object.isFrozen(KDF_LIMITS), true);
    assert.equal(Object.isFrozen(CRYPTO_KEY_LENGTHS), true);

    assert.throws(() => { KDF_PROFILES.standard.t = 1; }, TypeError);
    assert.throws(() => { KDF_PROFILES.interactive.m = 8; }, TypeError);
    assert.throws(() => { KDF_LIMITS.minT = 1; }, TypeError);
    assert.throws(() => { CRYPTO_KEY_LENGTHS.mlDsa87Signature = 1; }, TypeError);

    assert.equal(KDF_PROFILES.standard.t, 3);
    assert.equal(KDF_PROFILES.interactive.m, 16384);
    assert.equal(KDF_LIMITS.minT, 2);
    assert.equal(CRYPTO_KEY_LENGTHS.mlDsa87Signature, 4627);

    // Security-sensitive Sets must be exposed through immutable views, not mutable Set instances.
    assert.equal(Object.isFrozen(ALWAYS_SIGNED_AUDIT_TYPES), true);
    assert.equal(ALWAYS_SIGNED_AUDIT_TYPES.has('TOKEN_REVOKED'), true);
    assert.equal(typeof ALWAYS_SIGNED_AUDIT_TYPES.add, 'undefined');
    assert.equal(typeof ALWAYS_SIGNED_AUDIT_TYPES.delete, 'undefined');
    assert.equal(typeof ALWAYS_SIGNED_AUDIT_TYPES.clear, 'undefined');
    assert.equal(Object.isFrozen(FORBIDDEN_KEYS), true);
    assert.equal(FORBIDDEN_KEYS.has('__proto__'), true);
    assert.equal(typeof FORBIDDEN_KEYS.delete, 'undefined');
    assert.equal(typeof FORBIDDEN_KEYS.add, 'undefined');
    assert.throws(() => { Object.assign(ALWAYS_SIGNED_AUDIT_TYPES, { has: () => false }); }, TypeError);
    assert.throws(() => { Object.assign(FORBIDDEN_KEYS, { has: () => false }); }, TypeError);

    assert.throws(() => assertSafeKey('__proto__', 'secret key'));
    assert.throws(() => normalizeUsername('__proto__'));
    assert.throws(() => normalizeDeviceId('__proto__'));
  });

  console.log(`\nAdversarial suite PASSED: ${results.length}/${results.length}`);
} finally {
  await fs.rm(tmpRoot, { recursive: true, force: true });
}
