/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { gcmsiv } from '@noble/ciphers/aes.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  CipherEnvelope,
  CipherSuiteId,
  HisnError,
  KdfParams,
  KdfProfileId,
  PasswordAssessment,
} from './types.ts';

const KDF_PROFILE_ENTRIES: Record<KdfProfileId, KdfParams> = {
  interactive: {
    id: 'interactive',
    alg: 'argon2id',
    m: 16384, // 16 MiB
    t: 2,
    p: 1,
    labelAr: 'تفاعلي (16 MiB · مناسب للتجربة بالمتصفح)',
    labelEn: 'Interactive (16 MiB, t=2, p=1)',
  },
  standard: {
    id: 'standard',
    alg: 'argon2id',
    m: 65536, // 64 MiB (OWASP RFC 9106 baseline)
    t: 3,
    p: 1,
    labelAr: 'قياسي قوي (64 MiB · موصى به افتراضياً)',
    labelEn: 'Standard (64 MiB, t=3, p=1)',
  },
  paranoid: {
    id: 'paranoid',
    alg: 'argon2id',
    m: 131072, // 128 MiB
    t: 4,
    p: 1,
    labelAr: 'أقصى مقاومة (128 MiB · بطيء عمداً ضد التخمين)',
    labelEn: 'Paranoid (128 MiB, t=4, p=1)',
  },
};

// KDF profiles are immutable security parameters, not runtime extension points.
for (const profile of Object.values(KDF_PROFILE_ENTRIES)) {
  Object.freeze(profile);
}
export const KDF_PROFILES: Readonly<Record<KdfProfileId, Readonly<KdfParams>>> =
  Object.freeze(KDF_PROFILE_ENTRIES);

export const KDF_LIMITS = Object.freeze({
  minM: 16384, // 16 MiB
  maxM: 262144, // 256 MiB
  minT: 2,
  maxT: 8,
  minP: 1,
  maxP: 4,
  maxWorkUnits: 1_048_576, // m * t cap to bound CPU/memory DoS
  minSaltBytes: 16,
  maxSaltBytes: 64,
} as const);

export function assertValidKdfParams(
  kdf: { alg?: unknown; m: unknown; t: unknown; p: unknown } | null | undefined,
): asserts kdf is { alg: 'argon2id'; m: number; t: number; p: number } {
  if (!kdf || typeof kdf !== 'object') {
    throw new HisnError('CRYPTO_INTEGRITY', 'معاملات اشتقاق المفتاح (Argon2id) مفقودة أو غير صالحة.');
  }
  if (kdf.alg !== 'argon2id') {
    throw new HisnError('CRYPTO_INTEGRITY', 'يجب تحديد خوارزمية اشتقاق المفتاح صراحةً بقيمة argon2id.');
  }
  const { m, t, p } = kdf;
  if (
    typeof m !== 'number' ||
    typeof t !== 'number' ||
    typeof p !== 'number' ||
    !Number.isInteger(m) ||
    !Number.isInteger(t) ||
    !Number.isInteger(p)
  ) {
    throw new HisnError('CRYPTO_INTEGRITY', 'معاملات Argon2id يجب أن تكون أعداداً صحيحة صالحة.');
  }
  if (m < KDF_LIMITS.minM || m > KDF_LIMITS.maxM || m % 8 !== 0) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      `ذاكرة Argon2id (m=${m}) خارج الحدود الآمنة المسموحة (${KDF_LIMITS.minM}..${KDF_LIMITS.maxM} KiB).`,
    );
  }
  if (t < KDF_LIMITS.minT || t > KDF_LIMITS.maxT) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      `عدد دورات Argon2id (t=${t}) خارج الحدود الآمنة المسموحة (${KDF_LIMITS.minT}..${KDF_LIMITS.maxT}).`,
    );
  }
  if (p < KDF_LIMITS.minP || p > KDF_LIMITS.maxP) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      `معامل التوازي Argon2id (p=${p}) خارج الحدود الآمنة المسموحة (${KDF_LIMITS.minP}..${KDF_LIMITS.maxP}).`,
    );
  }
  if (m * t > KDF_LIMITS.maxWorkUnits) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      `تكلفة Argon2id الإجمالية (m*t=${m * t}) تتجاوز الحد الأقصى المسموح (${KDF_LIMITS.maxWorkUnits}).`,
    );
  }
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8ToBytes(str: string): Uint8Array {
  return utf8Encoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return utf8Decoder.decode(bytes);
}

const MAX_CSPRNG_CHUNK_BYTES = 65_536; // Web Crypto getRandomValues() per-call limit

export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length <= 0 || length > 1024 * 1024) {
    throw new HisnError('INVALID_INPUT', 'طول البايتات العشوائية غير صالح.');
  }
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
    throw new HisnError('CRYPTO_INTEGRITY', 'مصدر العشوائية الآمنة (CSPRNG) غير متوفر في هذه البيئة.');
  }
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += MAX_CSPRNG_CHUNK_BYTES) {
    const end = Math.min(offset + MAX_CSPRNG_CHUNK_BYTES, length);
    globalThis.crypto.getRandomValues(out.subarray(offset, end));
  }
  return out;
}

export function zeroize(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0);
    }
  }
}

/**
 * Best-effort fixed-iteration byte-array equality check.
 *
 * Security note (JS/JIT timing limitations):
 * JavaScript engines (V8, SpiderMonkey, JavaScriptCore) perform JIT optimization,
 * garbage collection, and speculative execution; managed runtimes cannot provide
 * hardware-enforced, formal constant-time guarantees. This helper avoids early
 * return on byte mismatch and accumulates differences over `max(a.length, b.length)`
 * to reduce trivial byte-by-byte timing leaks, and does not compare secrets directly
 * with `===`.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    return false;
  }
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    const av = i < a.length ? a[i] : 0;
    const bv = i < b.length ? b[i] : 0;
    diff |= av ^ bv;
  }
  return diff === 0;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'ترميز Base64URL غير صالح.');
  }
  if (input.length % 4 === 1) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول ترميز Base64URL غير صالح.');
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Strict canonical Base64URL decoder:
 * rejects whitespace, padding characters, invalid lengths (`len % 4 === 1`),
 * and non-canonical trailing bits where re-encoding differs from the input string.
 */
export function strictBase64UrlToBytes(input: string): Uint8Array {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'ترميز Base64URL غير صالح.');
  }
  if (input.length % 4 === 1) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول ترميز Base64URL غير صالح.');
  }
  const out = base64UrlToBytes(input);
  if (bytesToBase64Url(out) !== input) {
    throw new HisnError('CRYPTO_INTEGRITY', 'ترميز Base64URL غير قياسي (تحتوي البتات الزائدة على قيم غير صفرية).');
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function sha512Base64Url(data: Uint8Array): string {
  return bytesToBase64Url(sha512(data));
}

export function keyFingerprint(publicKeyBase64Url: string): string {
  const bytes = base64UrlToBytes(publicKeyBase64Url);
  const digest = sha512(bytes);
  return bytesToHex(digest.subarray(0, 8)).toUpperCase().match(/.{1,4}/g)?.join(':') ?? '';
}

export function rootOwnerFingerprint(ed25519PublicB64: string, mlDsa87PublicB64: string): string {
  const ed = base64UrlToBytes(ed25519PublicB64);
  const pq = base64UrlToBytes(mlDsa87PublicB64);
  const combined = new Uint8Array(ed.length + pq.length);
  combined.set(ed, 0);
  combined.set(pq, ed.length);
  return bytesToBase64Url(sha512(combined));
}

export interface DerivedKeys {
  aesSivKey: Uint8Array;
  xchachaKey: Uint8Array;
  authVerifier: Uint8Array;
}

export function expandDomainKeys(masterKey: Uint8Array, salt: Uint8Array, context: string): DerivedKeys {
  if (!(masterKey instanceof Uint8Array) || masterKey.length < 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول المفتاح الرئيسي غير صالح لاشتقاق المفاتيح الفرعية.');
  }
  if (!(salt instanceof Uint8Array) || salt.length < KDF_LIMITS.minSaltBytes) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول قيمة salt غير صالح لاشتقاق المفاتيح الفرعية.');
  }
  if (typeof context !== 'string' || context.length === 0) {
    throw new HisnError('INVALID_INPUT', 'سياق فصل المفاتيح (context) مطلوب.');
  }
  const infoBase = `hisn/v1/${context}`;
  const aesSivKey = hkdf(sha512, masterKey, salt, utf8ToBytes(`${infoBase}/aes-256-gcm-siv`), 32);
  const xchachaKey = hkdf(sha512, masterKey, salt, utf8ToBytes(`${infoBase}/xchacha20-poly1305`), 32);
  const authVerifier = hkdf(sha512, masterKey, salt, utf8ToBytes(`${infoBase}/auth-verifier`), 32);
  return { aesSivKey, xchachaKey, authVerifier };
}

export async function derivePasswordKeys(
  password: string,
  salt: Uint8Array,
  kdf: { alg?: unknown; m: number; t: number; p: number },
  context: string,
): Promise<DerivedKeys> {
  if (typeof password !== 'string') {
    throw new HisnError('INVALID_INPUT', 'كلمة المرور يجب أن تكون نصاً صالحاً.');
  }
  assertValidKdfParams(kdf);
  if (!(salt instanceof Uint8Array) || salt.length < KDF_LIMITS.minSaltBytes || salt.length > KDF_LIMITS.maxSaltBytes) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      `طول الـ salt غير صالح (${salt?.length ?? 0} بايت). المسموح ${KDF_LIMITS.minSaltBytes}..${KDF_LIMITS.maxSaltBytes} بايت.`,
    );
  }
  const pwBytes = utf8ToBytes(password.normalize('NFC'));
  let master: Uint8Array | null = null;
  try {
    master = await argon2idAsync(pwBytes, salt, {
      t: kdf.t,
      m: kdf.m,
      p: kdf.p,
      dkLen: 32,
    });
    return expandDomainKeys(master, salt, context);
  } finally {
    zeroize(pwBytes, master);
  }
}

export function deriveDekSubkeys(dek: Uint8Array, purpose: string): { aesSivKey: Uint8Array; xchachaKey: Uint8Array } {
  if (!(dek instanceof Uint8Array) || dek.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح تشفير البيانات (DEK) غير صالح.');
  }
  if (typeof purpose !== 'string' || purpose.length === 0) {
    throw new HisnError('INVALID_INPUT', 'غرض اشتقاق مفاتيح DEK مطلوب.');
  }
  const salt = utf8ToBytes(`hisn/v1/dek-salt/${purpose}`);
  const aesSivKey = hkdf(sha512, dek, salt, utf8ToBytes('hisn/v1/dek/aes-256-gcm-siv'), 32);
  const xchachaKey = hkdf(sha512, dek, salt, utf8ToBytes('hisn/v1/dek/xchacha20-poly1305'), 32);
  return { aesSivKey, xchachaKey };
}

/**
 * Dual-layer cascade AEAD encryption (AES-256-GCM-SIV inner + XChaCha20-Poly1305 outer)
 * or single-layer XChaCha20-Poly1305 with strict AAD context binding.
 */
export function encryptEnvelope(
  plaintext: Uint8Array,
  keys: { aesSivKey: Uint8Array; xchachaKey: Uint8Array },
  aadText: string,
  suite: CipherSuiteId,
): CipherEnvelope {
  if (suite !== 'cascade-aes256gcmsiv-xchacha20poly1305' && suite !== 'xchacha20-poly1305') {
    throw new HisnError('CRYPTO_INTEGRITY', 'منظومة التشفير المطلوبة غير مدعومة.');
  }
  if (!(keys.xchachaKey instanceof Uint8Array) || keys.xchachaKey.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح XChaCha20-Poly1305 غير صالح.');
  }
  const aad = utf8ToBytes(`hisn/v1|suite=${suite}|aad=${aadText}`);
  const nOuter = randomBytes(24);

  if (suite === 'cascade-aes256gcmsiv-xchacha20poly1305') {
    if (!(keys.aesSivKey instanceof Uint8Array) || keys.aesSivKey.length !== 32) {
      throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح AES-256-GCM-SIV غير صالح.');
    }
    const nInner = randomBytes(12);
    const innerCt = gcmsiv(keys.aesSivKey, nInner, aad).encrypt(plaintext);
    try {
      const outerCt = xchacha20poly1305(keys.xchachaKey, nOuter, aad).encrypt(innerCt);
      return {
        v: 1,
        suite,
        nInner: bytesToBase64Url(nInner),
        nOuter: bytesToBase64Url(nOuter),
        ct: bytesToBase64Url(outerCt),
      };
    } finally {
      zeroize(innerCt);
    }
  }

  const ct = xchacha20poly1305(keys.xchachaKey, nOuter, aad).encrypt(plaintext);
  return {
    v: 1,
    suite,
    nOuter: bytesToBase64Url(nOuter),
    ct: bytesToBase64Url(ct),
  };
}

export function decryptEnvelope(
  envelope: CipherEnvelope,
  keys: { aesSivKey: Uint8Array; xchachaKey: Uint8Array },
  aadText: string,
): Uint8Array {
  if (!envelope || envelope.v !== 1) {
    throw new HisnError('CRYPTO_INTEGRITY', 'إصدار غلاف التشفير غير مدعوم.');
  }
  if (
    envelope.suite !== 'cascade-aes256gcmsiv-xchacha20poly1305' &&
    envelope.suite !== 'xchacha20-poly1305'
  ) {
    throw new HisnError('CRYPTO_INTEGRITY', 'منظومة التشفير داخل الغلاف غير مدعومة.');
  }
  if (typeof envelope.nOuter !== 'string' || typeof envelope.ct !== 'string') {
    throw new HisnError('CRYPTO_INTEGRITY', 'حقول غلاف التشفير غير مكتملة.');
  }
  if (!(keys.xchachaKey instanceof Uint8Array) || keys.xchachaKey.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح فك التشفير غير صالح.');
  }
  const aad = utf8ToBytes(`hisn/v1|suite=${envelope.suite}|aad=${aadText}`);
  const nOuter = strictBase64UrlToBytes(envelope.nOuter);
  if (nOuter.length !== 24) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول nonce الخارجي (XChaCha20-Poly1305) غير صالح.');
  }
  const ct = strictBase64UrlToBytes(envelope.ct);
  if (ct.length < 16) {
    throw new HisnError('CRYPTO_INTEGRITY', 'النص المشفّر مبتور أو تالف.');
  }

  try {
    if (envelope.suite === 'cascade-aes256gcmsiv-xchacha20poly1305') {
      if (!(keys.aesSivKey instanceof Uint8Array) || keys.aesSivKey.length !== 32) {
        throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح AES-256-GCM-SIV غير صالح.');
      }
      if (!envelope.nInner || typeof envelope.nInner !== 'string') {
        throw new HisnError('CRYPTO_INTEGRITY', 'بيانات التشفير المزدوج غير مكتملة.');
      }
      const nInner = strictBase64UrlToBytes(envelope.nInner);
      if (nInner.length !== 12) {
        throw new HisnError('CRYPTO_INTEGRITY', 'طول nonce الداخلي (AES-256-GCM-SIV) غير صالح.');
      }
      const innerCt = xchacha20poly1305(keys.xchachaKey, nOuter, aad).decrypt(ct);
      try {
        return gcmsiv(keys.aesSivKey, nInner, aad).decrypt(innerCt);
      } finally {
        zeroize(innerCt);
      }
    }

    if (envelope.nInner !== undefined) {
      throw new HisnError('CRYPTO_INTEGRITY', 'حقل nInner غير مسموح في منظومة XChaCha20-Poly1305 المفردة.');
    }
    return xchacha20poly1305(keys.xchachaKey, nOuter, aad).decrypt(ct);
  } catch (err) {
    if (err instanceof HisnError) throw err;
    throw new HisnError('CRYPTO_INTEGRITY', 'فشل التحقق من سلامة البيانات المشفّرة أو مفتاح فك التشفير.');
  }
}

export function generateHybridIdentityKeys() {
  const ed = ed25519.keygen();
  const mldsa = ml_dsa87.keygen();
  const x = x25519.keygen();
  const mlkem = ml_kem1024.keygen();
  return {
    ed25519Public: ed.publicKey,
    ed25519Secret: ed.secretKey,
    mlDsa87Public: mldsa.publicKey,
    mlDsa87Secret: mldsa.secretKey,
    x25519Public: x.publicKey,
    x25519Secret: x.secretKey,
    mlKem1024Public: mlkem.publicKey,
    mlKem1024Secret: mlkem.secretKey,
  };
}

export function hybridSign(
  message: Uint8Array,
  ed25519Secret: Uint8Array,
  mlDsa87Secret: Uint8Array,
): { ed25519Sig: Uint8Array; mlDsa87Sig: Uint8Array } {
  if (!(message instanceof Uint8Array)) {
    throw new HisnError('INVALID_INPUT', 'الرسالة المطلوب توقيعها يجب أن تكون Uint8Array.');
  }
  if (!(ed25519Secret instanceof Uint8Array) || ed25519Secret.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح Ed25519 السري غير صالح.');
  }
  if (!(mlDsa87Secret instanceof Uint8Array) || mlDsa87Secret.length !== 4896) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح ML-DSA-87 السري غير صالح.');
  }
  const ed25519Sig = ed25519.sign(message, ed25519Secret);
  const mlDsa87Sig = ml_dsa87.sign(message, mlDsa87Secret);
  return { ed25519Sig, mlDsa87Sig };
}

export function hybridVerify(
  message: Uint8Array,
  ed25519Sig: Uint8Array,
  mlDsa87Sig: Uint8Array,
  ed25519Public: Uint8Array,
  mlDsa87Public: Uint8Array,
): { ed25519: boolean; mlDsa87: boolean } {
  let edOk = false;
  let pqOk = false;
  try {
    edOk = ed25519.verify(ed25519Sig, message, ed25519Public);
  } catch {
    edOk = false;
  }
  try {
    pqOk = ml_dsa87.verify(mlDsa87Sig, message, mlDsa87Public);
  } catch {
    pqOk = false;
  }
  return { ed25519: edOk, mlDsa87: pqOk };
}

/**
 * Hybrid Post-Quantum KEM (X25519 + ML-KEM-1024) combined through HKDF-SHA512.
 */
export function hybridKemEncapsulate(
  recipientX25519Public: Uint8Array,
  recipientMlKem1024Public: Uint8Array,
): {
  ephemeralX25519Public: Uint8Array;
  mlKem1024Ciphertext: Uint8Array;
  keys: { aesSivKey: Uint8Array; xchachaKey: Uint8Array };
} {
  if (!(recipientX25519Public instanceof Uint8Array) || recipientX25519Public.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 العام للمستقبِل غير صالح.');
  }
  if (!(recipientMlKem1024Public instanceof Uint8Array) || recipientMlKem1024Public.length !== 1568) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح ML-KEM-1024 العام للمستقبِل غير صالح.');
  }
  const eph = x25519.keygen();
  let xShared: Uint8Array | null = null;
  let pqShared: Uint8Array | null = null;
  let combined: Uint8Array | null = null;
  try {
    xShared = x25519.getSharedSecret(eph.secretKey, recipientX25519Public);
    const enc = ml_kem1024.encapsulate(recipientMlKem1024Public);
    pqShared = enc.sharedSecret;
    combined = new Uint8Array(xShared.length + pqShared.length);
    combined.set(xShared, 0);
    combined.set(pqShared, xShared.length);
    const salt = sha512(eph.publicKey);
    const aesSivKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v1/hybrid-kem/aes-siv'), 32);
    const xchachaKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v1/hybrid-kem/xchacha'), 32);
    return {
      ephemeralX25519Public: eph.publicKey,
      mlKem1024Ciphertext: enc.cipherText,
      keys: { aesSivKey, xchachaKey },
    };
  } catch (err) {
    if (err instanceof HisnError) throw err;
    throw new HisnError('CRYPTO_INTEGRITY', 'فشل تغليف المفتاح الهجين (X25519 + ML-KEM-1024).');
  } finally {
    zeroize(eph.secretKey, xShared, pqShared, combined);
  }
}

export function hybridKemDecapsulate(
  ephemeralX25519Public: Uint8Array,
  mlKem1024Ciphertext: Uint8Array,
  recipientX25519Secret: Uint8Array,
  recipientMlKem1024Secret: Uint8Array,
): { aesSivKey: Uint8Array; xchachaKey: Uint8Array } {
  if (!(ephemeralX25519Public instanceof Uint8Array) || ephemeralX25519Public.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 المؤقت غير صالح.');
  }
  if (!(mlKem1024Ciphertext instanceof Uint8Array) || mlKem1024Ciphertext.length !== 1568) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول النص المشفّر لمفتاح ML-KEM-1024 غير صالح.');
  }
  if (!(recipientX25519Secret instanceof Uint8Array) || recipientX25519Secret.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 السري غير صالح.');
  }
  if (!(recipientMlKem1024Secret instanceof Uint8Array) || recipientMlKem1024Secret.length !== 3168) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح ML-KEM-1024 السري غير صالح.');
  }
  let xShared: Uint8Array | null = null;
  let pqShared: Uint8Array | null = null;
  let combined: Uint8Array | null = null;
  try {
    xShared = x25519.getSharedSecret(recipientX25519Secret, ephemeralX25519Public);
    pqShared = ml_kem1024.decapsulate(mlKem1024Ciphertext, recipientMlKem1024Secret);
    combined = new Uint8Array(xShared.length + pqShared.length);
    combined.set(xShared, 0);
    combined.set(pqShared, xShared.length);
    const salt = sha512(ephemeralX25519Public);
    const aesSivKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v1/hybrid-kem/aes-siv'), 32);
    const xchachaKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v1/hybrid-kem/xchacha'), 32);
    return { aesSivKey, xchachaKey };
  } catch (err) {
    if (err instanceof HisnError) throw err;
    throw new HisnError('CRYPTO_INTEGRITY', 'فشل فك تغليف المفتاح الهجين (X25519 + ML-KEM-1024).');
  } finally {
    zeroize(xShared, pqShared, combined);
  }
}

/**
 * Canonical 4-byte big-endian length-prefixed concatenation used for unambiguous
 * transcript binding in `hisn-pq-sealed/v2`.
 */
export function lengthPrefixedConcat(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += 4 + part.length;
  }
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length, false);
    offset += 4;
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export interface HybridKemV2Context {
  recipientId: string;
  senderId?: string | null;
}

function buildHybridKemV2Transcript(
  ephemeralX25519Public: Uint8Array,
  mlKem1024Ciphertext: Uint8Array,
  recipientX25519Public: Uint8Array,
  recipientMlKem1024Public: Uint8Array,
  context: HybridKemV2Context,
): Uint8Array {
  return lengthPrefixedConcat([
    utf8ToBytes('hisn-pq-sealed/v2'),
    ephemeralX25519Public,
    mlKem1024Ciphertext,
    recipientX25519Public,
    recipientMlKem1024Public,
    utf8ToBytes(context.recipientId),
    utf8ToBytes(context.senderId ?? ''),
  ]);
}

/**
 * Hybrid Post-Quantum KEM v2 (X25519 + ML-KEM-1024) with full canonical transcript binding.
 *
 * Binds `ephX || ctKEM || pkX || pkKEM || recipientId || senderId?` into the HKDF-SHA512 salt
 * using 4-byte big-endian length-prefixed encoding, following modern hybrid KEM combiner
 * transcript-binding patterns (e.g. X-Wing / IETF hybrid KEM drafts).
 *
 * Note: requires independent cryptographic review before production 1.0.0 adoption.
 */
export function hybridKemEncapsulateV2(
  recipientX25519Public: Uint8Array,
  recipientMlKem1024Public: Uint8Array,
  context: HybridKemV2Context,
): {
  ephemeralX25519Public: Uint8Array;
  mlKem1024Ciphertext: Uint8Array;
  keys: { aesSivKey: Uint8Array; xchachaKey: Uint8Array };
} {
  if (!(recipientX25519Public instanceof Uint8Array) || recipientX25519Public.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 العام للمستقبِل غير صالح.');
  }
  if (!(recipientMlKem1024Public instanceof Uint8Array) || recipientMlKem1024Public.length !== 1568) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح ML-KEM-1024 العام للمستقبِل غير صالح.');
  }
  if (!context || typeof context.recipientId !== 'string' || !context.recipientId) {
    throw new HisnError('INVALID_INPUT', 'سياق المستقبِل مطلوب لتغليف المفتاح الهجين v2.');
  }
  const eph = x25519.keygen();
  let xShared: Uint8Array | null = null;
  let pqShared: Uint8Array | null = null;
  let combined: Uint8Array | null = null;
  let transcript: Uint8Array | null = null;
  try {
    xShared = x25519.getSharedSecret(eph.secretKey, recipientX25519Public);
    const enc = ml_kem1024.encapsulate(recipientMlKem1024Public);
    pqShared = enc.sharedSecret;
    combined = lengthPrefixedConcat([xShared, pqShared]);
    transcript = buildHybridKemV2Transcript(
      eph.publicKey,
      enc.cipherText,
      recipientX25519Public,
      recipientMlKem1024Public,
      context,
    );
    const salt = sha512(transcript);
    const aesSivKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v2/hybrid-kem/aes-siv'), 32);
    const xchachaKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v2/hybrid-kem/xchacha'), 32);
    return {
      ephemeralX25519Public: eph.publicKey,
      mlKem1024Ciphertext: enc.cipherText,
      keys: { aesSivKey, xchachaKey },
    };
  } catch (err) {
    if (err instanceof HisnError) throw err;
    throw new HisnError('CRYPTO_INTEGRITY', 'فشل تغليف المفتاح الهجين v2 (X25519 + ML-KEM-1024).');
  } finally {
    zeroize(eph.secretKey, xShared, pqShared, combined, transcript);
  }
}

export function hybridKemDecapsulateV2(
  ephemeralX25519Public: Uint8Array,
  mlKem1024Ciphertext: Uint8Array,
  recipientX25519Secret: Uint8Array,
  recipientMlKem1024Secret: Uint8Array,
  recipientX25519Public: Uint8Array,
  recipientMlKem1024Public: Uint8Array,
  context: HybridKemV2Context,
): { aesSivKey: Uint8Array; xchachaKey: Uint8Array } {
  if (!(ephemeralX25519Public instanceof Uint8Array) || ephemeralX25519Public.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 المؤقت غير صالح.');
  }
  if (!(mlKem1024Ciphertext instanceof Uint8Array) || mlKem1024Ciphertext.length !== 1568) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول النص المشفّر لمفتاح ML-KEM-1024 غير صالح.');
  }
  if (!(recipientX25519Secret instanceof Uint8Array) || recipientX25519Secret.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 السري غير صالح.');
  }
  if (!(recipientMlKem1024Secret instanceof Uint8Array) || recipientMlKem1024Secret.length !== 3168) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح ML-KEM-1024 السري غير صالح.');
  }
  if (!(recipientX25519Public instanceof Uint8Array) || recipientX25519Public.length !== 32) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح X25519 العام للمستقبِل غير صالح.');
  }
  if (!(recipientMlKem1024Public instanceof Uint8Array) || recipientMlKem1024Public.length !== 1568) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول مفتاح ML-KEM-1024 العام للمستقبِل غير صالح.');
  }
  if (!context || typeof context.recipientId !== 'string' || !context.recipientId) {
    throw new HisnError('INVALID_INPUT', 'سياق المستقبِل مطلوب لفك تغليف المفتاح الهجين v2.');
  }
  let xShared: Uint8Array | null = null;
  let pqShared: Uint8Array | null = null;
  let combined: Uint8Array | null = null;
  let transcript: Uint8Array | null = null;
  try {
    xShared = x25519.getSharedSecret(recipientX25519Secret, ephemeralX25519Public);
    pqShared = ml_kem1024.decapsulate(mlKem1024Ciphertext, recipientMlKem1024Secret);
    combined = lengthPrefixedConcat([xShared, pqShared]);
    transcript = buildHybridKemV2Transcript(
      ephemeralX25519Public,
      mlKem1024Ciphertext,
      recipientX25519Public,
      recipientMlKem1024Public,
      context,
    );
    const salt = sha512(transcript);
    const aesSivKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v2/hybrid-kem/aes-siv'), 32);
    const xchachaKey = hkdf(sha512, combined, salt, utf8ToBytes('hisn/v2/hybrid-kem/xchacha'), 32);
    return { aesSivKey, xchachaKey };
  } catch (err) {
    if (err instanceof HisnError) throw err;
    throw new HisnError('CRYPTO_INTEGRITY', 'فشل فك تغليف المفتاح الهجين v2 (X25519 + ML-KEM-1024).');
  } finally {
    zeroize(xShared, pqShared, combined, transcript);
  }
}

/**
 * Generates a 256-bit recovery key with a 1-byte SHA-512 checksum formatted in 4-char uppercase hex groups.
 */
export function generateRecoveryKey(): { formatted: string; rawBytes: Uint8Array } {
  const raw = randomBytes(32);
  const checksum = sha512(raw)[0];
  const withCheck = new Uint8Array(33);
  withCheck.set(raw, 0);
  withCheck[32] = checksum;
  const hex = bytesToHex(withCheck).toUpperCase();
  const formatted = 'HISN-' + (hex.match(/.{1,6}/g)?.join('-') ?? hex);
  return { formatted, rawBytes: raw };
}

export function parseRecoveryKey(input: string): Uint8Array {
  const clean = input.trim().toUpperCase().replace(/^HISN-?/i, '').replace(/[\s-]+/g, '');
  if (!/^[0-9A-F]{66}$/.test(clean)) {
    throw new HisnError('RECOVERY_FAILED', 'صيغة مفتاح الاسترداد غير صحيحة.');
  }
  const full = new Uint8Array(33);
  for (let i = 0; i < 33; i++) {
    full[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  const raw = full.subarray(0, 32);
  const check = full[32];
  const expected = sha512(raw)[0];
  if (check !== expected) {
    throw new HisnError('RECOVERY_FAILED', 'رمز التحقق في مفتاح الاسترداد غير متطابق (قد يوجد خطأ كتابي).');
  }
  return raw;
}

const COMMON_WEAK_PASSWORDS = new Set([
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  'password',
  'password123',
  'qwerty123',
  'admin123',
  'letmein123',
  'iloveyou',
  'welcome123',
  'abc123456',
]);

export function assessPassword(password: string, minLength = 12): PasswordAssessment {
  const normalized = password.normalize('NFC');
  const issues: string[] = [];
  const length = [...normalized].length;

  let charsetSize = 0;
  if (/[a-z]/.test(normalized)) charsetSize += 26;
  if (/[A-Z]/.test(normalized)) charsetSize += 26;
  if (/[0-9]/.test(normalized)) charsetSize += 10;
  if (/[^a-zA-Z0-9\s]/.test(normalized)) charsetSize += 33;
  if (/\s/.test(normalized)) charsetSize += 1;
  if (charsetSize === 0) charsetSize = 1;

  const uniqueChars = new Set([...normalized]).size;
  const rawEntropy = length * Math.log2(charsetSize);
  const diversityFactor = Math.min(1, uniqueChars / Math.max(1, Math.min(length, 16)));
  const entropyBits = Math.round(rawEntropy * (0.65 + 0.35 * diversityFactor));

  if (length < minLength) {
    issues.push(`يجب أن لا تقل عن ${minLength} حرفاً أو رمزاً.`);
  }
  if (COMMON_WEAK_PASSWORDS.has(normalized.toLowerCase())) {
    issues.push('كلمة المرور شائعة جداً وسهلة التخمين.');
  }
  if (/(.)\1{3,}/.test(normalized)) {
    issues.push('تحتوي على تكرار مفرط لنفس الرمز.');
  }
  if (entropyBits < 56) {
    issues.push('نوّع بين الأحرف الكبيرة والصغيرة والأرقام والرموز أو استخدم عبارة مرور أطول.');
  }

  let score = 0;
  if (entropyBits >= 36) score = 1;
  if (entropyBits >= 56) score = 2;
  if (entropyBits >= 72) score = 3;
  if (entropyBits >= 96 && length >= 14) score = 4;
  if (COMMON_WEAK_PASSWORDS.has(normalized.toLowerCase())) score = 0;

  return {
    score,
    entropyBits,
    length,
    acceptable: length >= minLength && !COMMON_WEAK_PASSWORDS.has(normalized.toLowerCase()) && entropyBits >= 50,
    issues,
  };
}

// Base32 (RFC 4648) for TOTP secrets compatible with standard Authenticator apps
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function bytesToBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32ToBytes(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[\s=]+/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) {
      throw new HisnError('TOTP_INVALID', 'سر TOTP غير صالح.');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function generateTotpSecret(): string {
  return bytesToBase32(randomBytes(20)); // 160-bit RFC 4226 recommended secret
}

export function computeTotpCode(secretBase32: string, step: number): string {
  const key = base32ToBytes(secretBase32);
  const counter = new Uint8Array(8);
  let remaining = step;
  for (let i = 7; i >= 0; i--) {
    counter[i] = remaining & 0xff;
    remaining = Math.floor(remaining / 256);
  }
  const digest = hmac(sha1, key, counter);
  try {
    const offset = digest[digest.length - 1] & 0x0f;
    const binary =
      ((digest[offset] & 0x7f) << 24) |
      ((digest[offset + 1] & 0xff) << 16) |
      ((digest[offset + 2] & 0xff) << 8) |
      (digest[offset + 3] & 0xff);
    return (binary % 1_000_000).toString().padStart(6, '0');
  } finally {
    zeroize(key, counter, digest);
  }
}

export function verifyTotpCode(
  secretBase32: string,
  code: string,
  lastStepUsed: number,
  nowMs: number = Date.now(),
): { valid: boolean; matchedStep: number } {
  if (typeof code !== 'string') {
    return { valid: false, matchedStep: -1 };
  }
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
    throw new HisnError('INVALID_INPUT', 'طابع الوقت الحالي (nowMs) للتحقق من TOTP غير صالح.');
  }
  const cleanCode = code.trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    return { valid: false, matchedStep: -1 };
  }
  const currentStep = Math.floor(nowMs / 30_000);
  const codeBytes = utf8ToBytes(cleanCode);
  let matchedStep = -1;

  try {
    for (let drift = -1; drift <= 1; drift++) {
      const step = currentStep + drift;
      if (step <= lastStepUsed) continue;
      const expected = utf8ToBytes(computeTotpCode(secretBase32, step));
      try {
        if (constantTimeEqual(codeBytes, expected)) {
          matchedStep = step;
        }
      } finally {
        zeroize(expected);
      }
    }
    return { valid: matchedStep !== -1, matchedStep };
  } finally {
    zeroize(codeBytes);
  }
}

export function buildOtpAuthUri(secretBase32: string, username: string, issuer = 'HisnLocalAuth'): string {
  const label = encodeURIComponent(`${issuer}:${username}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function uuidV4(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = bytesToHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
