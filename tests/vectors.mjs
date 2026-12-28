/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN — Standards Known Answer Tests (KATs), Test Vectors & Differential Crypto Verification.
 * Runs against the compiled `dist-lib` artifacts + authoritative `@noble/*` primitives.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { gcmsiv } from '@noble/ciphers/aes.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';

const coreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
const nodeUrl = pathToFileURL(path.resolve('dist-lib/src/core/node-storage.js')).href;

const {
  HisnError,
  KDF_PROFILES,
  assertValidKdfParams,
  bytesToBase32,
  bytesToBase64Url,
  bytesToHex,
  strictBase64UrlToBytes,
  constantTimeEqual,
  computeTotpCode,
  verifyTotpCode,
  expandDomainKeys,
  deriveDekSubkeys,
  encryptEnvelope,
  decryptEnvelope,
  generateHybridIdentityKeys,
  hybridSign,
  hybridVerify,
  hybridKemEncapsulate,
  hybridKemDecapsulate,
  hybridKemEncapsulateV2,
  hybridKemDecapsulateV2,
  validateCipherEnvelopeShape,
  VaultEngine,
  randomBytes,
  utf8ToBytes,
} = await import(coreUrl);
const { FileStorageAdapter } = await import(nodeUrl);

function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const results = [];
async function check(name, fn) {
  const start = performance.now();
  await fn();
  const ms = Math.round(performance.now() - start);
  results.push({ name, ms });
  console.log(`[PASS] (${ms}ms) ${name}`);
}

// 1. RFC 6238 Appendix B (SHA-1) official 6-digit TOTP test vectors
await check('kat-rfc6238-totp-sha1-all-vectors', () => {
  const secretBase32 = bytesToBase32(utf8ToBytes('12345678901234567890'));
  const vectors = [
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ];
  for (const [epochSec, expected6] of vectors) {
    const step = Math.floor(epochSec / 30);
    assert.equal(computeTotpCode(secretBase32, step), expected6, `Mismatch at epoch=${epochSec}`);
  }
  // Negative tests: non-finite / negative nowMs & non-string code
  assert.throws(() => verifyTotpCode(secretBase32, '287082', -1, NaN), (e) => e instanceof HisnError && e.code === 'INVALID_INPUT');
  assert.throws(() => verifyTotpCode(secretBase32, '287082', -1, -1000), (e) => e instanceof HisnError && e.code === 'INVALID_INPUT');
  assert.equal(verifyTotpCode(secretBase32, 123456, -1, 59_000).valid, false);
});

// 2. RFC 8032 Section 7.1 Test Vector 1 (Ed25519 empty message)
await check('kat-rfc8032-ed25519-vector-1', () => {
  const sk = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const expectedPk = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
  const expectedSig =
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
    '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
  const pk = ed25519.getPublicKey(sk);
  assert.equal(bytesToHex(pk), expectedPk);
  const sig = ed25519.sign(new Uint8Array(0), sk);
  assert.equal(bytesToHex(sig), expectedSig);
  assert.equal(ed25519.verify(sig, new Uint8Array(0), pk), true);
  assert.equal(ed25519.verify(sig, new Uint8Array([1]), pk), false);
});

// 3. RFC 8452 AES-256-GCM-SIV official deterministic encryption vector (zero nonce/key/empty pt)
await check('kat-rfc8452-aes256-gcm-siv-vector', () => {
  const key = hexToBytes('0100000000000000000000000000000000000000000000000000000000000000');
  const nonce = hexToBytes('030000000000000000000000');
  const expectedCt = '07f5f4169bbf55a8400cd47ea6fd400f'; // 16-byte tag for empty plaintext & empty AAD
  const ct = gcmsiv(key, nonce).encrypt(new Uint8Array(0));
  assert.equal(bytesToHex(ct), expectedCt);
  const pt = gcmsiv(key, nonce).decrypt(ct);
  assert.equal(pt.length, 0);
});

// 4. RFC 5869 HKDF-SHA512 differential check & HISN domain separation invariant
await check('differential-hkdf-sha512-domain-separation', () => {
  const master = randomBytes(32);
  const salt = randomBytes(32);
  const dA = expandDomainKeys(master, salt, 'pw:acct-a');
  const dB = expandDomainKeys(master, salt, 'pw:acct-b');

  // Differential match against direct RFC 5869 hkdf(sha512, ...)
  const expectedAes = hkdf(sha512, master, salt, utf8ToBytes('hisn/v1/pw:acct-a/aes-256-gcm-siv'), 32);
  assert.deepEqual(dA.aesSivKey, expectedAes);

  // Strict key separation across purposes and accounts
  assert.equal(constantTimeEqual(dA.aesSivKey, dA.xchachaKey), false);
  assert.equal(constantTimeEqual(dA.aesSivKey, dA.authVerifier), false);
  assert.equal(constantTimeEqual(dA.xchachaKey, dA.authVerifier), false);
  assert.equal(constantTimeEqual(dA.aesSivKey, dB.aesSivKey), false);

  const sub1 = deriveDekSubkeys(master, 'acct-a');
  const sub2 = deriveDekSubkeys(master, 'acct-b');
  assert.equal(constantTimeEqual(sub1.aesSivKey, sub1.xchachaKey), false);
  assert.equal(constantTimeEqual(sub1.aesSivKey, sub2.aesSivKey), false);

  // Guard checks
  assert.throws(() => expandDomainKeys(randomBytes(16), salt, 'x'), (e) => e instanceof HisnError);
  assert.throws(() => expandDomainKeys(master, randomBytes(8), 'x'), (e) => e instanceof HisnError);
  assert.throws(() => expandDomainKeys(master, salt, ''), (e) => e instanceof HisnError);
  assert.throws(() => deriveDekSubkeys(randomBytes(16), 'x'), (e) => e instanceof HisnError);
  assert.throws(() => deriveDekSubkeys(master, ''), (e) => e instanceof HisnError);
});

// 5. FIPS 203 (ML-KEM-1024) & FIPS 204 (ML-DSA-87) parameter sizes + implicit rejection & hybrid length guards
await check('fips203-fips204-sizes-implicit-rejection-and-guards', () => {
  const id = generateHybridIdentityKeys();
  assert.equal(id.ed25519Public.length, 32);
  assert.equal(id.ed25519Secret.length, 32);
  assert.equal(id.mlDsa87Public.length, 2592);
  assert.equal(id.mlDsa87Secret.length, 4896);
  assert.equal(id.x25519Public.length, 32);
  assert.equal(id.x25519Secret.length, 32);
  assert.equal(id.mlKem1024Public.length, 1568);
  assert.equal(id.mlKem1024Secret.length, 3168);

  const msg = utf8ToBytes('hisn-hybrid-kat-message');
  const sigs = hybridSign(msg, id.ed25519Secret, id.mlDsa87Secret);
  assert.equal(sigs.ed25519Sig.length, 64);
  assert.equal(sigs.mlDsa87Sig.length, 4627);
  const vOk = hybridVerify(msg, sigs.ed25519Sig, sigs.mlDsa87Sig, id.ed25519Public, id.mlDsa87Public);
  assert.deepEqual(vOk, { ed25519: true, mlDsa87: true });

  // Flip 1 byte in ML-DSA-87 signature — classical stays true, PQ MUST fail
  const badPq = new Uint8Array(sigs.mlDsa87Sig);
  badPq[10] ^= 0xff;
  const vBadPq = hybridVerify(msg, sigs.ed25519Sig, badPq, id.ed25519Public, id.mlDsa87Public);
  assert.deepEqual(vBadPq, { ed25519: true, mlDsa87: false });

  // Hybrid KEM encapsulation + implicit rejection on tampered ciphertext
  const enc = hybridKemEncapsulate(id.x25519Public, id.mlKem1024Public);
  assert.equal(enc.mlKem1024Ciphertext.length, 1568);
  const decOk = hybridKemDecapsulate(enc.ephemeralX25519Public, enc.mlKem1024Ciphertext, id.x25519Secret, id.mlKem1024Secret);
  assert.deepEqual(decOk, enc.keys);

  const tamperedCt = new Uint8Array(enc.mlKem1024Ciphertext);
  tamperedCt[0] ^= 0x01;
  const decTampered = hybridKemDecapsulate(enc.ephemeralX25519Public, tamperedCt, id.x25519Secret, id.mlKem1024Secret);
  assert.equal(constantTimeEqual(decTampered.aesSivKey, enc.keys.aesSivKey), false);
  assert.equal(constantTimeEqual(decTampered.xchachaKey, enc.keys.xchachaKey), false);

  // Length guards fail closed with HisnError
  assert.throws(() => hybridSign(msg, randomBytes(16), id.mlDsa87Secret), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');
  assert.throws(() => hybridSign(msg, id.ed25519Secret, randomBytes(32)), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');
  assert.throws(() => hybridKemEncapsulate(randomBytes(16), id.mlKem1024Public), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');
  assert.throws(() => hybridKemEncapsulate(id.x25519Public, randomBytes(32)), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');
  assert.throws(() => hybridKemDecapsulate(enc.ephemeralX25519Public, randomBytes(32), id.x25519Secret, id.mlKem1024Secret), (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY');

  // Verify KDF profiles meet RFC 9106 baseline minimums
  assert.ok(KDF_PROFILES.standard.m >= 65536 && KDF_PROFILES.standard.t >= 3);
  assert.ok(ml_dsa87.verify && ml_kem1024.encapsulate);
});

// 6. constantTimeEqual, canonical Base64URL & AEAD negative checks
await check('constant-time-guards-and-file-lock-symlink-defense', async () => {
  assert.equal(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0])), false);
  assert.equal(constantTimeEqual('abc', 'abc'), false);
  assert.equal(constantTimeEqual(null, new Uint8Array(0)), false);

  // Non-canonical Base64URL edge lengths
  assert.throws(() => strictBase64UrlToBytes('a'), (e) => e instanceof HisnError);
  assert.throws(() => strictBase64UrlToBytes('AB'), (e) => e instanceof HisnError); // 2 chars = 1 byte, low 4 bits of 'B' must be 0
  assert.deepEqual(strictBase64UrlToBytes('AA'), new Uint8Array([0]));

  // Envelope rejects non-unique/bad-length keys
  const pt = utf8ToBytes('hello');
  const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
  const env = encryptEnvelope(pt, keys, 'ctx', 'cascade-aes256gcmsiv-xchacha20poly1305');
  assert.deepEqual(decryptEnvelope(env, keys, 'ctx'), pt);
  assert.throws(() => encryptEnvelope(pt, { aesSivKey: randomBytes(16), xchachaKey: keys.xchachaKey }, 'ctx', 'cascade-aes256gcmsiv-xchacha20poly1305'), (e) => e instanceof HisnError);

  // FileStorageAdapter rejects invalid lock timeout options and symlinked lockfile
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hisn-vec-'));
  try {
    assert.throws(() => new FileStorageAdapter('v.json', { allowedBaseDir: tmpDir, lockTimeoutMs: -1 }), (e) => e instanceof HisnError && e.code === 'INVALID_INPUT');
    assert.throws(() => new FileStorageAdapter('v.json', { allowedBaseDir: tmpDir, corruptLockGraceMs: NaN }), (e) => e instanceof HisnError && e.code === 'INVALID_INPUT');

    const outside = path.join(tmpDir, 'outside.txt');
    await fs.writeFile(outside, 'x', 'utf8');
    const vaultDir = path.join(tmpDir, 'inner');
    await fs.mkdir(vaultDir, { recursive: true });
    await fs.symlink(outside, path.join(vaultDir, 'v.json.lock'));
    const adapter = new FileStorageAdapter('v.json', { allowedBaseDir: vaultDir, lockTimeoutMs: 250, corruptLockGraceMs: 10 });
    await assert.rejects(
      () => adapter.withLock(async () => 'should-not-run'),
      (e) => e instanceof HisnError && e.code === 'INVALID_INPUT',
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

// 7. RFC 7748 Section 5.2 & Section 6.1 official X25519 test vectors
await check('kat-rfc7748-x25519-vectors', () => {
  // Section 5.2 first test vector
  const scalar1 = hexToBytes('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4');
  const u1 = hexToBytes('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c');
  const expected1 = 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552';
  assert.equal(bytesToHex(x25519.getSharedSecret(scalar1, u1)), expected1);

  // Section 6.1 Diffie-Hellman key exchange vector (Alice & Bob)
  const alicePriv = hexToBytes('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  const alicePubExpected = '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';
  const bobPriv = hexToBytes('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
  const bobPubExpected = 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f';
  const sharedExpected = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';

  const alicePub = x25519.getPublicKey(alicePriv);
  const bobPub = x25519.getPublicKey(bobPriv);
  assert.equal(bytesToHex(alicePub), alicePubExpected);
  assert.equal(bytesToHex(bobPub), bobPubExpected);
  assert.equal(bytesToHex(x25519.getSharedSecret(alicePriv, bobPub)), sharedExpected);
  assert.equal(bytesToHex(x25519.getSharedSecret(bobPriv, alicePub)), sharedExpected);
});

// 8. RFC 9106 Section 5.3 official Argon2id v1.3 test vector + HISN minimum floor enforcement
await check('kat-rfc9106-argon2id-v13-vector-and-hisn-floor', async () => {
  const password = new Uint8Array(32).fill(0x01);
  const salt = new Uint8Array(16).fill(0x02);
  const secret = new Uint8Array(8).fill(0x03);
  const ad = new Uint8Array(12).fill(0x04);
  const expectedTag = '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659';

  const tag = await argon2idAsync(password, salt, {
    t: 3,
    m: 32,
    p: 4,
    dkLen: 32,
    version: 0x13,
    key: secret,
    personalization: ad,
  });
  assert.equal(bytesToHex(tag), expectedTag);

  // Confirm HISN policy rejects low-memory RFC test parameters in production vaults
  assert.throws(
    () => assertValidKdfParams({ alg: 'argon2id', m: 32, t: 3, p: 4 }),
    (e) => e instanceof HisnError && e.code === 'CRYPTO_INTEGRITY',
  );
  // Confirm HISN policy rejects non-integer / out-of-bounds / missing alg
  assert.throws(() => assertValidKdfParams({ m: 65536, t: 3, p: 1 }), (e) => e instanceof HisnError);
  assert.throws(() => assertValidKdfParams({ alg: 'argon2id', m: 65535, t: 3, p: 1 }), (e) => e instanceof HisnError);
  assert.throws(() => assertValidKdfParams({ alg: 'argon2id', m: 262144, t: 8, p: 1 }), (e) => e instanceof HisnError);
});

// 9. draft-irtf-cfrg-xchacha Appendix A.3.1 official AEAD_XChaCha20_Poly1305 test vector
await check('kat-draft-irtf-cfrg-xchacha20-poly1305-a31', () => {
  const key = hexToBytes('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
  const nonce = hexToBytes('404142434445464748494a4b4c4d4e4f5051525354555657');
  const aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');
  const pt = utf8ToBytes(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  );
  const expectedCt =
    'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb' +
    '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452' +
    '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9' +
    '21f9664c97637da9768812f615c68b13b52e';
  const expectedTag = 'c0875924c1c7987947deafd8780acf49';

  const cipher = xchacha20poly1305(key, nonce, aad);
  const sealed = cipher.encrypt(pt);
  assert.equal(bytesToHex(sealed.subarray(0, pt.length)), expectedCt);
  assert.equal(bytesToHex(sealed.subarray(pt.length)), expectedTag);
  assert.deepEqual(cipher.decrypt(sealed), pt);

  // Tamper checks: ciphertext, tag, and AAD flips must fail authentication
  const badCt = new Uint8Array(sealed);
  badCt[0] ^= 0x01;
  assert.throws(() => cipher.decrypt(badCt));
  const badTag = new Uint8Array(sealed);
  badTag[badTag.length - 1] ^= 0x01;
  assert.throws(() => cipher.decrypt(badTag));
  assert.throws(() => xchacha20poly1305(key, nonce, hexToBytes('50515253c0c1c2c3c4c5c6c6')).decrypt(sealed));
});

// 10. FIPS 203 (ML-KEM-1024) & FIPS 204 (ML-DSA-87) deterministic seed keygen consistency
// Note: verifies deterministic seed expansion & public key derivation consistency (not external NIST ACVP golden hex files).
await check('fips203-fips204-deterministic-seed-keygen-consistency', () => {
  const kemSeedA = new Uint8Array(64).fill(0x11);
  const kemSeedB = new Uint8Array(64).fill(0x22);
  const kA1 = ml_kem1024.keygen(kemSeedA);
  const kA2 = ml_kem1024.keygen(kemSeedA);
  const kB = ml_kem1024.keygen(kemSeedB);
  assert.deepEqual(kA1.publicKey, kA2.publicKey);
  assert.deepEqual(kA1.secretKey, kA2.secretKey);
  assert.equal(constantTimeEqual(kA1.publicKey, kB.publicKey), false);
  assert.deepEqual(ml_kem1024.getPublicKey(kA1.secretKey), kA1.publicKey);

  const dsaSeedA = new Uint8Array(32).fill(0x33);
  const dsaSeedB = new Uint8Array(32).fill(0x44);
  const dA1 = ml_dsa87.keygen(dsaSeedA);
  const dA2 = ml_dsa87.keygen(dsaSeedA);
  const dB = ml_dsa87.keygen(dsaSeedB);
  assert.deepEqual(dA1.publicKey, dA2.publicKey);
  assert.deepEqual(dA1.secretKey, dA2.secretKey);
  assert.equal(constantTimeEqual(dA1.publicKey, dB.publicKey), false);
  assert.deepEqual(ml_dsa87.getPublicKey(dA1.secretKey), dA1.publicKey);

  const msg = utf8ToBytes('deterministic-pq-check');
  const sig = ml_dsa87.sign(msg, dA1.secretKey);
  assert.equal(ml_dsa87.verify(sig, msg, dA1.publicKey), true);
  assert.equal(ml_dsa87.verify(sig, msg, dB.publicKey), false);
});

// 11. randomBytes() chunking above Web Crypto 65,536-byte limit
await check('randombytes-chunking-above-64kib', () => {
  const b70 = randomBytes(70_000);
  const b131 = randomBytes(131_072);
  assert.equal(b70.length, 70_000);
  assert.equal(b131.length, 131_072);
  // Ensure the tail past 65,536 bytes was populated (extremely improbable to be all zeros)
  assert.ok(b70.subarray(65_536).some((x) => x !== 0));
  assert.ok(b131.subarray(65_536).some((x) => x !== 0));
  assert.equal(constantTimeEqual(b131.subarray(0, 64), b131.subarray(65_536, 65_600)), false);
});

// 12. Strict canonical Base64URL enforcement on CipherEnvelope.ct
await check('strict-base64url-on-envelope-ct', () => {
  const pt = utf8ToBytes('strict-ct-check');
  const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
  const env = encryptEnvelope(pt, keys, 'strict-ct', 'cascade-aes256gcmsiv-xchacha20poly1305');
  assert.deepEqual(decryptEnvelope(env, keys, 'strict-ct'), pt);

  // Force non-canonical trailing bits in ct (replace last char when len % 4 !== 0)
  const rawCt = strictBase64UrlToBytes(env.ct);
  const paddedEnvCt = bytesToBase64Url(rawCt.subarray(0, rawCt.length - (rawCt.length % 3 === 1 ? 0 : 1)));
  // Build a guaranteed non-canonical Base64URL string of length 22 (16 bytes -> last char low 4 bits must be 0)
  const nonCanonicalCt = 'AAAAAAAAAAAAAAAAAAAAAB';
  assert.throws(() => validateCipherEnvelopeShape({ ...env, ct: nonCanonicalCt }), (e) => e instanceof HisnError);
  assert.throws(() => decryptEnvelope({ ...env, ct: nonCanonicalCt }, keys, 'strict-ct'), (e) => e instanceof HisnError);
  assert.ok(paddedEnvCt.length >= 22);
});

// 13. hisn-pq-sealed/v2 full transcript binding & context/recipient swap resistance
await check('hisn-pq-sealed-v2-transcript-binding', () => {
  const alice = generateHybridIdentityKeys();
  const bob = generateHybridIdentityKeys();

  const enc = hybridKemEncapsulateV2(bob.x25519Public, bob.mlKem1024Public, {
    recipientId: 'bob-id',
    senderId: 'alice-id',
  });
  const decOk = hybridKemDecapsulateV2(
    enc.ephemeralX25519Public,
    enc.mlKem1024Ciphertext,
    bob.x25519Secret,
    bob.mlKem1024Secret,
    bob.x25519Public,
    bob.mlKem1024Public,
    { recipientId: 'bob-id', senderId: 'alice-id' },
  );
  assert.deepEqual(decOk, enc.keys);

  // Changing recipientId, senderId, or recipient public keys MUST change derived keys!
  const decWrongRecipient = hybridKemDecapsulateV2(
    enc.ephemeralX25519Public,
    enc.mlKem1024Ciphertext,
    bob.x25519Secret,
    bob.mlKem1024Secret,
    bob.x25519Public,
    bob.mlKem1024Public,
    { recipientId: 'eve-id', senderId: 'alice-id' },
  );
  assert.equal(constantTimeEqual(decWrongRecipient.aesSivKey, enc.keys.aesSivKey), false);

  const decWrongSender = hybridKemDecapsulateV2(
    enc.ephemeralX25519Public,
    enc.mlKem1024Ciphertext,
    bob.x25519Secret,
    bob.mlKem1024Secret,
    bob.x25519Public,
    bob.mlKem1024Public,
    { recipientId: 'bob-id', senderId: 'mallory-id' },
  );
  assert.equal(constantTimeEqual(decWrongSender.xchachaKey, enc.keys.xchachaKey), false);

  const decWrongPk = hybridKemDecapsulateV2(
    enc.ephemeralX25519Public,
    enc.mlKem1024Ciphertext,
    bob.x25519Secret,
    bob.mlKem1024Secret,
    alice.x25519Public,
    bob.mlKem1024Public,
    { recipientId: 'bob-id', senderId: 'alice-id' },
  );
  assert.equal(constantTimeEqual(decWrongPk.aesSivKey, enc.keys.aesSivKey), false);

  // VaultEngine v2 unsigned round-trip & v1 backward compat
  const ve = new VaultEngine();
  const rec = {
    id: 'bob-id',
    username: 'bob',
    publicKeys: {
      ed25519: bytesToBase64Url(bob.ed25519Public),
      mlDsa87: bytesToBase64Url(bob.mlDsa87Public),
      x25519: bytesToBase64Url(bob.x25519Public),
      mlKem1024: bytesToBase64Url(bob.mlKem1024Public),
    },
  };
  const payload = {
    x25519SecretKey: bytesToBase64Url(bob.x25519Secret),
    mlKem1024SecretKey: bytesToBase64Url(bob.mlKem1024Secret),
  };
  const bV1 = ve.sealForRecipient(rec, 'legacy-v1-msg');
  const bV2 = ve.sealForRecipientV2(rec, 'modern-v2-msg');
  assert.equal(bV1.schema, 'hisn-pq-sealed/v1');
  assert.equal(bV2.schema, 'hisn-pq-sealed/v2');
  assert.equal(ve.unsealForAccount(rec, payload, bV1), 'legacy-v1-msg');
  assert.equal(ve.unsealForAccount(rec, payload, bV2), 'modern-v2-msg');
});

console.log(`\nVectors & KAT suite PASSED: ${results.length}/${results.length}`);
