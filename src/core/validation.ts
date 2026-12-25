/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { assertValidKdfParams, base64UrlToBytes, KDF_LIMITS } from './crypto.ts';
import {
  AccountPublicKeys,
  AccountRole,
  CipherEnvelope,
  CipherSuiteId,
  HisnError,
  KdfProfileId,
  SessionClaims,
  VaultState,
} from './types.ts';

export const MAX_TOKEN_BYTES = 16 * 1024;
export const MAX_TOKEN_TTL_SECONDS = 30 * 24 * 3600; // 30 days
export const MAX_REVOKED_TOKENS = 10_000;
export const MAX_ACCOUNTS_COUNT = 50_000;
export const MAX_AUDIT_ENTRIES = 100_000;

export const CRYPTO_KEY_LENGTHS = {
  ed25519Public: 32,
  ed25519Signature: 64,
  x25519Public: 32,
  mlDsa87Public: 2592,
  mlDsa87Signature: 4627,
  mlKem1024Public: 1568,
  mlKem1024Ciphertext: 1568,
  aesGcmSivNonce: 12,
  xchachaNonce: 24,
} as const;

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_ROLES = new Set<AccountRole>(['owner', 'admin', 'member', 'viewer']);
const VALID_KDF_PROFILES = new Set<KdfProfileId>(['interactive', 'standard', 'paranoid']);
const VALID_CIPHER_SUITES = new Set<CipherSuiteId>([
  'cascade-aes256gcmsiv-xchacha20poly1305',
  'xchacha20-poly1305',
]);
const ALLOWED_CLAIM_KEYS = new Set([
  'v',
  'jti',
  'sub',
  'username',
  'role',
  'permissions',
  'tokenVersion',
  'iat',
  'exp',
  'iss',
  'deviceId',
  'mfa',
]);
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isValidIsoDate(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 10 && value.length <= 64 && Number.isFinite(Date.parse(value));
}

function assertBase64UrlLength(value: unknown, expectedLen: number, label: string): void {
  if (typeof value !== 'string' || !BASE64URL_PATTERN.test(value)) {
    throw new HisnError('CRYPTO_INTEGRITY', `${label} ليس بصيغة Base64URL صالحة.`);
  }
  const bytes = base64UrlToBytes(value);
  if (bytes.length !== expectedLen) {
    throw new HisnError('CRYPTO_INTEGRITY', `طول ${label} غير صالح (${bytes.length} بايت، المتوقع ${expectedLen}).`);
  }
}

export function validatePublicKeyLengths(keys: AccountPublicKeys, label = 'المفاتيح العامة'): void {
  if (!isPlainObject(keys)) {
    throw new HisnError('CRYPTO_INTEGRITY', `${label} مفقودة أو غير صالحة.`);
  }
  assertBase64UrlLength(keys.ed25519, CRYPTO_KEY_LENGTHS.ed25519Public, `${label} (Ed25519)`);
  assertBase64UrlLength(keys.x25519, CRYPTO_KEY_LENGTHS.x25519Public, `${label} (X25519)`);
  assertBase64UrlLength(keys.mlDsa87, CRYPTO_KEY_LENGTHS.mlDsa87Public, `${label} (ML-DSA-87)`);
  assertBase64UrlLength(keys.mlKem1024, CRYPTO_KEY_LENGTHS.mlKem1024Public, `${label} (ML-KEM-1024)`);
}

export function validateSignatureLengths(ed25519Sig: Uint8Array, mlDsa87Sig: Uint8Array): void {
  if (ed25519Sig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول توقيع Ed25519 غير صالح.');
  }
  if (mlDsa87Sig.length !== CRYPTO_KEY_LENGTHS.mlDsa87Signature) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طول توقيع ML-DSA-87 غير صالح.');
  }
}

export function validateCipherEnvelopeShape(env: unknown, label = 'غلاف التشفير'): asserts env is CipherEnvelope {
  if (!isPlainObject(env)) {
    throw new HisnError('CRYPTO_INTEGRITY', `${label} غير صالح.`);
  }
  if (env.v !== 1 || !VALID_CIPHER_SUITES.has(env.suite as CipherSuiteId)) {
    throw new HisnError('CRYPTO_INTEGRITY', `إصدار أو منظومة التشفير داخل ${label} غير مدعومة.`);
  }
  assertBase64UrlLength(env.nOuter, CRYPTO_KEY_LENGTHS.xchachaNonce, `nOuter في ${label}`);
  if (env.suite === 'cascade-aes256gcmsiv-xchacha20poly1305') {
    assertBase64UrlLength(env.nInner, CRYPTO_KEY_LENGTHS.aesGcmSivNonce, `nInner في ${label}`);
  }
  if (typeof env.ct !== 'string' || env.ct.length < 22 || !BASE64URL_PATTERN.test(env.ct)) {
    throw new HisnError('CRYPTO_INTEGRITY', `النص المشفر داخل ${label} تالف أو ناقص.`);
  }
}

export function validateTokenFormat(token: unknown): [string, string, string, string] {
  if (typeof token !== 'string') {
    throw new HisnError('TOKEN_INVALID', 'رمز الجلسة غير صالح.');
  }
  const trimmed = token.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_TOKEN_BYTES) {
    throw new HisnError('TOKEN_INVALID', 'حجم رمز الجلسة غير مقبول.');
  }
  const parts = trimmed.split('.');
  if (parts.length !== 4 || parts[0] !== 'hisn1') {
    throw new HisnError('TOKEN_INVALID', 'صيغة رمز الجلسة غير صالحة.');
  }
  if (!BASE64URL_PATTERN.test(parts[1]) || !BASE64URL_PATTERN.test(parts[2]) || !BASE64URL_PATTERN.test(parts[3])) {
    throw new HisnError('TOKEN_INVALID', 'ترميز رمز الجلسة غير صالح.');
  }
  const edSig = base64UrlToBytes(parts[2]);
  const pqSig = base64UrlToBytes(parts[3]);
  if (
    edSig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature ||
    pqSig.length !== CRYPTO_KEY_LENGTHS.mlDsa87Signature
  ) {
    throw new HisnError('TOKEN_INVALID', 'أطوال تواقيع رمز الجلسة غير صالحة.');
  }
  return [parts[0], parts[1], parts[2], parts[3]];
}

export function validateSessionClaims(
  claims: unknown,
  expectedVaultId: string,
  nowSec: number,
  options?: { allowExpired?: boolean },
): SessionClaims {
  if (!isPlainObject(claims)) {
    throw new HisnError('TOKEN_INVALID', 'محتوى رمز الجلسة ليس كائناً صالحاً.');
  }
  for (const key of Object.keys(claims)) {
    if (FORBIDDEN_PROTO_KEYS.has(key) || !ALLOWED_CLAIM_KEYS.has(key)) {
      throw new HisnError('TOKEN_INVALID', `حقل غير مسموح داخل رمز الجلسة: ${key}`);
    }
  }
  if (claims.v !== 1) {
    throw new HisnError('TOKEN_INVALID', 'إصدار رمز الجلسة غير مدعوم.');
  }
  if (claims.iss !== expectedVaultId) {
    throw new HisnError('TOKEN_INVALID', 'رمز الجلسة لا يخص هذه الخزنة.');
  }
  if (typeof claims.jti !== 'string' || !UUID_V4_PATTERN.test(claims.jti)) {
    throw new HisnError('TOKEN_INVALID', 'معرّف الجلسة (jti) غير صالح.');
  }
  if (typeof claims.sub !== 'string' || !UUID_V4_PATTERN.test(claims.sub)) {
    throw new HisnError('TOKEN_INVALID', 'معرّف الحساب (sub) داخل الرمز غير صالح.');
  }
  if (typeof claims.username !== 'string' || !USERNAME_PATTERN.test(claims.username)) {
    throw new HisnError('TOKEN_INVALID', 'اسم المستخدم داخل الرمز غير صالح.');
  }
  if (!VALID_ROLES.has(claims.role as AccountRole)) {
    throw new HisnError('TOKEN_INVALID', 'الدور داخل رمز الجلسة غير صالح.');
  }
  if (!Array.isArray(claims.permissions) || claims.permissions.length > 64 || !claims.permissions.every((p) => typeof p === 'string' && p.length > 0 && p.length <= 64)) {
    throw new HisnError('TOKEN_INVALID', 'قائمة الصلاحيات داخل الرمز غير صالحة.');
  }
  if (typeof claims.tokenVersion !== 'number' || !Number.isInteger(claims.tokenVersion) || claims.tokenVersion < 1) {
    throw new HisnError('TOKEN_INVALID', 'إصدار الرمز (tokenVersion) غير صالح.');
  }
  if (
    typeof claims.iat !== 'number' ||
    typeof claims.exp !== 'number' ||
    !Number.isInteger(claims.iat) ||
    !Number.isInteger(claims.exp) ||
    claims.iat <= 0 ||
    claims.exp <= claims.iat ||
    claims.exp - claims.iat > MAX_TOKEN_TTL_SECONDS
  ) {
    throw new HisnError('TOKEN_INVALID', 'طوابع الوقت (iat/exp) داخل رمز الجلسة غير منطقية.');
  }
  if (claims.iat > nowSec + 60) {
    throw new HisnError('TOKEN_INVALID', 'وقت إصدار رمز الجلسة في المستقبل.');
  }
  if (!options?.allowExpired && claims.exp <= nowSec) {
    throw new HisnError('TOKEN_INVALID', 'انتهت صلاحية رمز الجلسة.');
  }
  if (claims.deviceId !== undefined && (typeof claims.deviceId !== 'string' || claims.deviceId.length < 1 || claims.deviceId.length > 64)) {
    throw new HisnError('TOKEN_INVALID', 'معرّف الجهاز داخل رمز الجلسة غير صالح.');
  }
  if (claims.mfa !== undefined && typeof claims.mfa !== 'boolean') {
    throw new HisnError('TOKEN_INVALID', 'حقل mfa داخل رمز الجلسة غير صالح.');
  }
  return claims as unknown as SessionClaims;
}

/**
 * Strictly validates the full structure of a loaded or imported `VaultState` (`hisn-vault/v3`)
 * before trusting it in memory or overwriting storage.
 */
export function validateVaultStateSchema(raw: unknown): asserts raw is VaultState {
  if (!isPlainObject(raw)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'بنية الخزنة ليست كائناً صالحاً.');
  }
  if (raw.schema !== 'hisn-vault/v3') {
    throw new HisnError('CRYPTO_INTEGRITY', 'إصدار مخطط الخزنة غير متوافق مع hisn-vault/v3.');
  }
  if (typeof raw.vaultId !== 'string' || !UUID_V4_PATTERN.test(raw.vaultId)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'معرّف الخزنة (vaultId) غير صالح.');
  }
  if (!isValidIsoDate(raw.createdAt) || !isValidIsoDate(raw.updatedAt)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'طوابع زمن الخزنة غير صالحة.');
  }
  if (!VALID_KDF_PROFILES.has(raw.defaultKdfProfile as KdfProfileId)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'ملف KDF الافتراضي في الخزنة غير معروف.');
  }
  if (!VALID_CIPHER_SUITES.has(raw.defaultCipherSuite as CipherSuiteId)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'منظومة التشفير الافتراضية في الخزنة غير معروفة.');
  }
  assertBase64UrlLength(raw.dummySalt, 32, 'dummySalt');

  if (raw.rootOwnerId !== null && (typeof raw.rootOwnerId !== 'string' || !UUID_V4_PATTERN.test(raw.rootOwnerId))) {
    throw new HisnError('CRYPTO_INTEGRITY', 'معرّف المالك الجذري (rootOwnerId) غير صالح.');
  }
  if (raw.rootOwnerPublicKeys !== null) {
    validatePublicKeyLengths(raw.rootOwnerPublicKeys as AccountPublicKeys, 'مفاتيح المالك الجذري');
  }

  if (!isPlainObject(raw.accounts)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'جدول الحسابات (accounts) تالف.');
  }
  const accountEntries = Object.entries(raw.accounts);
  if (accountEntries.length > MAX_ACCOUNTS_COUNT) {
    throw new HisnError('CRYPTO_INTEGRITY', 'عدد الحسابات يتجاوز الحد المسموح.');
  }

  for (const [key, acc] of accountEntries) {
    if (FORBIDDEN_PROTO_KEYS.has(key) || !USERNAME_PATTERN.test(key)) {
      throw new HisnError('CRYPTO_INTEGRITY', `مفتاح حساب غير صالح في الخزنة: ${key}`);
    }
    if (!isPlainObject(acc)) {
      throw new HisnError('CRYPTO_INTEGRITY', `سجل الحساب (@${key}) تالف.`);
    }
    if (typeof acc.id !== 'string' || !UUID_V4_PATTERN.test(acc.id)) {
      throw new HisnError('CRYPTO_INTEGRITY', `معرّف الحساب (@${key}) غير صالح.`);
    }
    if (acc.username !== key) {
      throw new HisnError('CRYPTO_INTEGRITY', `عدم تطابق مفتاح الحساب مع username (@${key}).`);
    }
    if (typeof acc.displayName !== 'string' || acc.displayName.length > 120) {
      throw new HisnError('CRYPTO_INTEGRITY', `الاسم المعروض للحساب (@${key}) غير صالح.`);
    }
    if (!VALID_ROLES.has(acc.role as AccountRole)) {
      throw new HisnError('CRYPTO_INTEGRITY', `دور الحساب (@${key}) غير صالح.`);
    }
    if (!isValidIsoDate(acc.createdAt) || !isValidIsoDate(acc.updatedAt)) {
      throw new HisnError('CRYPTO_INTEGRITY', `طوابع زمن الحساب (@${key}) غير صالحة.`);
    }
    validatePublicKeyLengths(acc.publicKeys as AccountPublicKeys, `مفاتيح الحساب (@${key})`);

    if (!isPlainObject(acc.passwordWrap) || !isPlainObject(acc.passwordWrap.kdf)) {
      throw new HisnError('CRYPTO_INTEGRITY', `تغليف كلمة المرور للحساب (@${key}) مفقود أو تالف.`);
    }
    assertValidKdfParams(acc.passwordWrap.kdf as { alg?: unknown; m: unknown; t: unknown; p: unknown });
    if (!VALID_KDF_PROFILES.has(acc.passwordWrap.kdf.profile as KdfProfileId)) {
      throw new HisnError('CRYPTO_INTEGRITY', `ملف KDF للحساب (@${key}) غير صالح.`);
    }
    if (typeof acc.passwordWrap.kdf.salt !== 'string' || !BASE64URL_PATTERN.test(acc.passwordWrap.kdf.salt)) {
      throw new HisnError('CRYPTO_INTEGRITY', `salt للحساب (@${key}) غير صالح.`);
    }
    const saltBytes = base64UrlToBytes(acc.passwordWrap.kdf.salt);
    if (saltBytes.length < KDF_LIMITS.minSaltBytes || saltBytes.length > KDF_LIMITS.maxSaltBytes) {
      throw new HisnError('CRYPTO_INTEGRITY', `طول salt للحساب (@${key}) خارج الحدود الآمنة.`);
    }
    assertBase64UrlLength(acc.passwordWrap.authVerifier, 32, `authVerifier (@${key})`);
    validateCipherEnvelopeShape(acc.passwordWrap.wrappedDek, `wrappedDek (@${key})`);

    if (!isPlainObject(acc.recoveryWrap)) {
      throw new HisnError('CRYPTO_INTEGRITY', `تغليف الاسترداد للحساب (@${key}) تالف.`);
    }
    assertBase64UrlLength(acc.recoveryWrap.salt, 32, `recovery salt (@${key})`);
    assertBase64UrlLength(acc.recoveryWrap.verifier, 32, `recovery verifier (@${key})`);
    validateCipherEnvelopeShape(acc.recoveryWrap.wrappedDek, `recovery wrappedDek (@${key})`);
    validateCipherEnvelopeShape(acc.encryptedPayload, `encryptedPayload (@${key})`);

    if (typeof acc.failedAttempts !== 'number' || !Number.isInteger(acc.failedAttempts) || acc.failedAttempts < 0) {
      throw new HisnError('CRYPTO_INTEGRITY', `عدّاد المحاولات للحساب (@${key}) غير صالح.`);
    }
    if (acc.lockedUntil !== null && !isValidIsoDate(acc.lockedUntil)) {
      throw new HisnError('CRYPTO_INTEGRITY', `وقت القفل للحساب (@${key}) غير صالح.`);
    }
    if (!isPlainObject(acc.totp) || typeof acc.totp.enabled !== 'boolean' || typeof acc.totp.lastStepUsed !== 'number') {
      throw new HisnError('CRYPTO_INTEGRITY', `حالة TOTP الظاهرية للحساب (@${key}) تالفة.`);
    }
    if (typeof acc.tokenVersion !== 'number' || !Number.isInteger(acc.tokenVersion) || acc.tokenVersion < 1) {
      throw new HisnError('CRYPTO_INTEGRITY', `tokenVersion للحساب (@${key}) غير صالح.`);
    }
  }

  if (!isPlainObject(raw.revokedTokenIds)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'قائمة الرموز الملغاة تالفة.');
  }
  const revokedEntries = Object.entries(raw.revokedTokenIds);
  if (revokedEntries.length > MAX_REVOKED_TOKENS) {
    throw new HisnError('CRYPTO_INTEGRITY', 'حجم قائمة الرموز الملغاة يتجاوز الحد الأقصى المسموح.');
  }
  for (const [jti, exp] of revokedEntries) {
    if (FORBIDDEN_PROTO_KEYS.has(jti) || typeof exp !== 'number' || !Number.isFinite(exp)) {
      throw new HisnError('CRYPTO_INTEGRITY', 'عنصر غير صالح في قائمة الرموز الملغاة.');
    }
  }

  if (!isPlainObject(raw.archivedPublicKeys)) {
    throw new HisnError('CRYPTO_INTEGRITY', 'أرشيف المفاتيح العامة تالف.');
  }
  for (const [id, keys] of Object.entries(raw.archivedPublicKeys)) {
    if (FORBIDDEN_PROTO_KEYS.has(id) || !isPlainObject(keys)) {
      throw new HisnError('CRYPTO_INTEGRITY', 'عنصر غير صالح في أرشيف المفاتيح العامة.');
    }
    assertBase64UrlLength(keys.ed25519, CRYPTO_KEY_LENGTHS.ed25519Public, 'archived Ed25519');
    assertBase64UrlLength(keys.mlDsa87, CRYPTO_KEY_LENGTHS.mlDsa87Public, 'archived ML-DSA-87');
  }

  if (!Array.isArray(raw.auditLog) || raw.auditLog.length > MAX_AUDIT_ENTRIES) {
    throw new HisnError('CRYPTO_INTEGRITY', 'سجل التدقيق تالف أو يتجاوز الحد الأقصى.');
  }
}

export function pruneRevokedTokens(revoked: Record<string, number>, nowSec: number): void {
  for (const [jti, exp] of Object.entries(revoked)) {
    if (!Number.isFinite(exp) || exp <= nowSec) {
      delete revoked[jti];
    }
  }
  const keys = Object.keys(revoked);
  if (keys.length >= MAX_REVOKED_TOKENS) {
    // Evict soonest-expiring entries first so the revocation list stays strictly bounded
    const sorted = keys.sort((a, b) => revoked[a] - revoked[b]);
    const excess = sorted.length - MAX_REVOKED_TOKENS + 1;
    for (let i = 0; i < excess; i++) {
      delete revoked[sorted[i]];
    }
  }
}
