/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Deterministic Seeded Property-Based & Fuzzing Suite for `hisn-auth`.
 * Runs against compiled `dist-lib` artifacts using a fixed PRNG seed so any failure is 100% reproducible.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';

const execFileAsync = promisify(execFile);
const distCoreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
const cliPath = path.resolve('dist-lib/cli.js');

const {
  HisnCore,
  HisnError,
  MemoryStorageAdapter,
  PolicyEngine,
  PermissionEngine,
  bytesToBase64Url,
  strictBase64UrlToBytes,
  validateTokenFormat,
  validateSessionClaims,
  validateVaultStateSchema,
  validateBackupBundleSchema,
  verifyAuditLogState,
  verifyRevocationConsistency,
  generateHybridIdentityKeys,
  MAX_VAULT_FILE_BYTES,
} = await import(distCoreUrl);

// Deterministic mulberry32 PRNG (reproducible seed)
const SEED = 0x4849534e; // "HISN"
function createRng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rng = createRng(SEED);
const randInt = (min, max) => min + Math.floor(rng() * (max - min + 1));
const randBytes = (len) => {
  const b = new Uint8Array(len);
  for (let i = 0; i < len; i++) b[i] = randInt(0, 255);
  return b;
};

const results = [];
async function check(name, fn) {
  const t0 = performance.now();
  await fn();
  const ms = Math.round(performance.now() - t0);
  results.push({ name, ms });
  console.log(`[PASS] (${ms}ms) ${name}`);
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const randomStr = (len, alphabet = B64_ALPHABET) => {
  let s = '';
  for (let i = 0; i < len; i++) s += alphabet[randInt(0, alphabet.length - 1)];
  return s;
};

// 1. Property test: strictBase64UrlToBytes round-trip & malformed/non-canonical rejection (300 cases)
await check('fuzz-strict-base64url-roundtrip-and-canonical', () => {
  for (let i = 0; i < 200; i++) {
    const len = randInt(0, 128);
    const bytes = randBytes(len);
    const enc = bytesToBase64Url(bytes);
    assert.deepEqual(strictBase64UrlToBytes(enc), bytes);
    // Reject trailing padding or whitespace
    assert.throws(() => strictBase64UrlToBytes(`${enc}=`), (e) => e instanceof HisnError);
    assert.throws(() => strictBase64UrlToBytes(` ${enc}`), (e) => e instanceof HisnError);
    assert.throws(() => strictBase64UrlToBytes(`${enc}\n`), (e) => e instanceof HisnError);
  }
  // 100 random strings of invalid length % 4 === 1 or illegal characters
  for (let i = 0; i < 100; i++) {
    const badLen = randInt(0, 20) * 4 + 1;
    assert.throws(() => strictBase64UrlToBytes(randomStr(badLen)), (e) => e instanceof HisnError);
    const withIllegal = `${randomStr(8)}${['+', '/', '=', '!', ' ', '\0'][randInt(0, 5)]}${randomStr(4)}`;
    assert.throws(() => strictBase64UrlToBytes(withIllegal), (e) => e instanceof HisnError);
  }
});

// 2. Fuzz token parser & session claims validator (300 mutated tokens)
await check('fuzz-token-parser-and-session-claims', () => {
  for (let i = 0; i < 200; i++) {
    const parts = randInt(1, 6);
    const token = Array.from({ length: parts }, (_, idx) =>
      idx === 0 && rng() > 0.5 ? 'hisn1' : randomStr(randInt(0, 120), `${B64_ALPHABET}+/= \t`),
    ).join('.');
    assert.throws(() => validateTokenFormat(token), (e) => e instanceof HisnError && e.code === 'TOKEN_INVALID');
  }
  // Non-canonical trailing bit on payload/sig must throw TOKEN_INVALID
  const edSig = bytesToBase64Url(randBytes(64));
  const pqSig = bytesToBase64Url(randBytes(4627));
  const payload = bytesToBase64Url(new TextEncoder().encode('{}'));
  const validShape = `hisn1.${payload}.${edSig}.${pqSig}`;
  assert.equal(validateTokenFormat(validShape).length, 4);
  const badEdLast = B64_ALPHABET[B64_ALPHABET.indexOf(edSig[edSig.length - 1]) ^ 1];
  const nonCanonicalEd = `hisn1.${payload}.${edSig.slice(0, -1) + badEdLast}.${pqSig}`;
  assert.throws(() => validateTokenFormat(nonCanonicalEd), (e) => e instanceof HisnError && e.code === 'TOKEN_INVALID');

  // Unsafe integer timestamps in claims must throw TOKEN_INVALID
  const vaultId = '11111111-1111-4111-8111-111111111111';
  const baseClaims = {
    v: 1,
    jti: '22222222-2222-4222-8222-222222222222',
    sub: '33333333-3333-4333-8333-333333333333',
    username: 'fuzzuser',
    role: 'member',
    permissions: ['vault:read'],
    tokenVersion: 1,
    iat: 1_750_000_000,
    exp: 1_750_003_600,
    iss: vaultId,
  };
  assert.equal(validateSessionClaims(baseClaims, vaultId, 1_750_000_010).username, 'fuzzuser');
  for (const badField of [
    { tokenVersion: Number.MAX_SAFE_INTEGER + 1 },
    { iat: Number.MAX_SAFE_INTEGER + 1 },
    { exp: Infinity },
    { exp: NaN },
    { mfa: true, mfaAt: 1_750_000_000.5 },
    JSON.parse('{"__proto__":{"admin":true}}'),
    { extra: 'boom' },
  ]) {
    const mutated = Object.assign({}, baseClaims);
    for (const [k, v] of Object.entries(badField)) {
      Object.defineProperty(mutated, k, { value: v, enumerable: true, configurable: true, writable: true });
    }
    assert.throws(
      () => validateSessionClaims(mutated, vaultId, 1_750_000_010),
      (e) => e instanceof HisnError && e.code === 'TOKEN_INVALID',
    );
  }
});

// 3. Fuzz vault & backup schema validators (200 random JSON payloads)
await check('fuzz-vault-and-backup-parsers', () => {
  const randomJsonVal = (depth = 0) => {
    if (depth > 2) return [null, true, false, 0, -1, 1.5, NaN, 'str'][randInt(0, 7)];
    const kind = randInt(0, 5);
    if (kind === 0) return null;
    if (kind === 1) return randInt(-1000, 1000);
    if (kind === 2) return randomStr(randInt(0, 40));
    if (kind === 3) return Array.from({ length: randInt(0, 4) }, () => randomJsonVal(depth + 1));
    const obj = {};
    const keys = ['schema', 'vaultId', 'accounts', 'manifest', 'auditLog', 'kdf', 'envelope', 'extra', 'constructor'];
    for (let k = 0; k < randInt(0, 4); k++) {
      obj[keys[randInt(0, keys.length - 1)]] = randomJsonVal(depth + 1);
    }
    return obj;
  };
  for (let i = 0; i < 200; i++) {
    const sample = randomJsonVal();
    assert.throws(() => validateVaultStateSchema(sample), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');
    assert.throws(
      () => validateBackupBundleSchema(sample),
      (e) => e instanceof HisnError && (e.code === 'BACKUP_INVALID' || e.code === 'CRYPTO_INTEGRITY'),
    );
  }
});

// 4. PolicyEngine & PermissionEngine regression & fuzz tests
await check('fuzz-policy-and-owner-approval-hardening', () => {
  const pe = new PolicyEngine();
  pe.addPolicy({
    id: 'temp-deny',
    effect: 'deny',
    roles: ['member'],
    permissions: ['vault:write'],
    expiresAt: '2030-01-01T00:00:00.000Z',
  });
  // Sloppy non-ISO expiresAt must be rejected
  for (const badDate of ['1', '2026-01-01', 'tomorrow', '2026-99-99T00:00:00Z']) {
    assert.throws(
      () => pe.addPolicy({ id: 'bad-date', effect: 'deny', expiresAt: badDate }),
      (e) => e instanceof HisnError && e.code === 'INVALID_INPUT',
    );
  }
  // NaN / Infinity / negative nowMs MUST throw instead of silently bypassing expiring deny!
  for (const badNow of [NaN, Infinity, -Infinity, -1]) {
    assert.throws(
      () => pe.evaluate({ accountId: 'a', username: 'u', role: 'member', permission: 'vault:write', nowMs: badNow }),
      (e) => e instanceof HisnError && e.code === 'INVALID_INPUT',
    );
  }
  // Valid timestamp enforces deny
  const denied = pe.evaluate({
    accountId: 'a',
    username: 'u',
    role: 'member',
    permission: 'vault:write',
    nowMs: Date.parse('2027-01-01T00:00:00.000Z'),
  });
  assert.equal(denied.allowed, false);
  assert.equal(denied.effectSource, 'explicit-deny');

  // OwnerApprovalToken TTL & nowSec & malformed base64url checks
  const keys = generateHybridIdentityKeys();
  const ownerId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const vaultId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const reqId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  const fakeState = {
    vaultId,
    rootOwnerId: ownerId,
    rootOwnerPublicKeys: {
      ed25519: bytesToBase64Url(keys.ed25519Public),
      mlDsa87: bytesToBase64Url(keys.mlDsa87Public),
      x25519: bytesToBase64Url(keys.x25519Public),
      mlKem1024: bytesToBase64Url(keys.mlKem1024Public),
    },
    usedApprovalIds: {},
  };
  const perms = new PermissionEngine(pe);
  const nowSec = 1_750_000_000;
  for (const badTtl of [NaN, Infinity, -Infinity, 0, -60]) {
    assert.throws(
      () =>
        perms.issueOwnerApproval(
          fakeState,
          ownerId,
          { ed25519Secret: keys.ed25519Secret, mlDsa87Secret: keys.mlDsa87Secret },
          { requesterId: reqId, permission: 'vault:write', ttlSeconds: badTtl },
          nowSec,
        ),
      (e) => e instanceof HisnError && e.code === 'INVALID_INPUT',
    );
  }
  const approval = perms.issueOwnerApproval(
    fakeState,
    ownerId,
    { ed25519Secret: keys.ed25519Secret, mlDsa87Secret: keys.mlDsa87Secret },
    { requesterId: reqId, permission: 'vault:write', ttlSeconds: 120 },
    nowSec,
  );
  // Non-canonical trailing bit on signature must throw FORBIDDEN cleanly
  const badSig = approval.ed25519Sig.slice(0, -1) + B64_ALPHABET[B64_ALPHABET.indexOf(approval.ed25519Sig.at(-1)) ^ 1];
  assert.throws(
    () =>
      perms.verifyAndConsumeOwnerApproval(
        fakeState,
        { ...approval, ed25519Sig: badSig },
        { requesterId: reqId, permission: 'vault:write' },
        nowSec,
      ),
    (e) => e instanceof HisnError && e.code === 'FORBIDDEN',
  );
  // Valid approval consumed once, replay denied
  perms.verifyAndConsumeOwnerApproval(fakeState, approval, { requesterId: reqId, permission: 'vault:write' }, nowSec);
  assert.throws(
    () => perms.verifyAndConsumeOwnerApproval(fakeState, approval, { requesterId: reqId, permission: 'vault:write' }, nowSec),
    (e) => e instanceof HisnError && e.code === 'FORBIDDEN',
  );
});

// 5. verifyAuditLogState resilience & verifyRevocationConsistency nowSec guard
await check('fuzz-audit-corrupted-signatures-no-throw', async () => {
  const mem = new MemoryStorageAdapter();
  const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
  await core.register({ username: 'audit_fuzz', password: 'Audit!Fuzz#2026' });
  const state = await mem.read();

  // Corrupt signature encoding directly (simulating caller bypassing schema validation)
  const tampered = JSON.parse(JSON.stringify(state));
  const signedEntry = tampered.auditLog.find((e) => e.expectSig && e.ed25519Sig);
  assert.ok(signedEntry, 'Expected at least one signed audit entry');
  signedEntry.ed25519Sig = '!!!NOT_BASE64!!!';
  const res = verifyAuditLogState(tampered);
  assert.equal(res.valid, false);
  assert.equal(typeof res.reason, 'string');

  // Corrupt checkpoint signature
  const tamperedCp = JSON.parse(JSON.stringify(state));
  tamperedCp.auditCheckpoint.ed25519Sig = 'bad-sig*';
  const resCp = verifyAuditLogState(tamperedCp);
  assert.equal(resCp.valid, false);

  // Invalid nowSec in verifyRevocationConsistency
  assert.throws(() => verifyRevocationConsistency(state, NaN), (e) => e instanceof HisnError && e.code === 'INVALID_INPUT');
});

// 6. MemoryStorageAdapter UTF-8 byte cap enforcement (Arabic multi-byte payload)
await check('fuzz-storage-utf8-byte-limit', async () => {
  const mem = new MemoryStorageAdapter();
  // 6,000,000 Arabic chars = 6M UTF-16 code units (< 16 MiB) BUT ~12M-18M UTF-8 bytes
  // Use 9,000,000 2-byte UTF-8 chars (~9M UTF-16 length < 16M, but ~18 MiB UTF-8 > 16 MiB!)
  const bigArabic = 'ح'.repeat(9_000_000);
  assert.ok(bigArabic.length < MAX_VAULT_FILE_BYTES);
  assert.ok(new TextEncoder().encode(bigArabic).byteLength > MAX_VAULT_FILE_BYTES);
  await assert.rejects(
    () => mem.write({ dummy: bigArabic }),
    (e) => e instanceof HisnError && e.code === 'CAPACITY_EXCEEDED',
  );
});

// 7. Custom malfunctioning StorageAdapter responses fail closed
await check('fuzz-malformed-custom-storage-responses', async () => {
  const badAdapters = [
    { read: async () => 'not-an-object', write: async () => {}, clear: async () => {}, withLock: (fn) => fn() },
    { read: async () => ({ schema: 'hisn-vault/v1' }), write: async () => {}, clear: async () => {}, withLock: (fn) => fn() },
  ];
  for (const adapter of badAdapters) {
    const core = new HisnCore({ storage: adapter, defaultKdfProfile: 'interactive' });
    await assert.rejects(() => core.verifyVaultIntegrity(), () => true);
    await assert.rejects(() => core.listAccounts(), () => true);
  }
});

// 8. CLI malformed flags & JSON error handling (must fail closed with non-zero exit)
await check('fuzz-cli-malformed-flags-and-inputs', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hisn-cli-fuzz-'));
  try {
    await fs.writeFile(path.join(tmpDir, 'bad.json'), '{not-valid-json', 'utf8');
    const badInvocations = [
      ['init', '--kdf', 'paraniod'], // typo MUST NOT silently downgrade to standard!
      ['init', '--suite', 'aes-ecb'],
      ['init', '--__proto__=pollute'],
      ['init', '--min-manifest-version', '0'],
      ['login', '--user', 'alice', '--password-env', 'MISSING_ENV_HISN', '--ttl', 'NaN'],
      ['import', '--in', 'bad.json', '--password-env', 'MISSING_ENV_HISN'],
    ];
    for (const args of badInvocations) {
      let failed = false;
      try {
        await execFileAsync(process.execPath, [cliPath, ...args, '--json'], { cwd: tmpDir });
      } catch (err) {
        failed = err.code !== 0;
        const parsed = JSON.parse(err.stdout.trim());
        assert.equal(parsed.ok, false);
        assert.equal(typeof parsed.code, 'string');
      }
      assert.equal(failed, true, `CLI should have rejected args: ${args.join(' ')}`);
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

console.log(`\nFuzz & property suite PASSED (seed=0x${SEED.toString(16)}): ${results.length}/${results.length}`);
