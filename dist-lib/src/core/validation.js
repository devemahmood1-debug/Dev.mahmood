/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { assertValidKdfParams, strictBase64UrlToBytes, KDF_LIMITS } from './crypto.js';
import { computePolicyConfigHash, validateAndClonePolicy } from './authorization/policy-engine.js';
import { HisnError, } from './types.js';
export const MAX_VAULT_FILE_BYTES = 16 * 1024 * 1024; // 16 MiB
export const MAX_TOKEN_BYTES = 16 * 1024;
export const MAX_TOKEN_TTL_SECONDS = 30 * 24 * 3600; // 30 days
export const MAX_REVOKED_TOKENS = 10_000;
export const MAX_USED_APPROVALS = 10_000;
export const MAX_USED_DEVICE_CHALLENGES = 10_000;
export const MAX_ACCOUNTS_COUNT = 50_000;
export const MAX_AUDIT_ENTRIES = 100_000;
export const CRYPTO_KEY_LENGTHS = Object.freeze({
    ed25519Public: 32,
    ed25519Secret: 32,
    ed25519Signature: 64,
    x25519Public: 32,
    x25519Secret: 32,
    mlDsa87Public: 2592,
    mlDsa87Secret: 4896,
    mlDsa87Signature: 4627,
    mlKem1024Public: 1568,
    mlKem1024Secret: 3168,
    mlKem1024Ciphertext: 1568,
    aesGcmSivNonce: 12,
    xchachaNonce: 24,
});
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_ROLES = new Set(['owner', 'admin', 'member', 'viewer']);
const VALID_KDF_PROFILES = new Set(['interactive', 'standard', 'paranoid']);
const VALID_CIPHER_SUITES = new Set([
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
    'mfaAt',
    'mfaMethod',
]);
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const VALID_AUDIT_TYPES = new Set([
    'VAULT_INIT',
    'ACCOUNT_REGISTER',
    'LOGIN_SUCCESS',
    'LOGIN_FAILED',
    'LOGIN_LOCKED',
    'TOKEN_REVOKED',
    'PASSWORD_CHANGED',
    'ACCOUNT_RECOVERED',
    'ROLE_CHANGED',
    'SECRET_UPDATED',
    'SECRET_DELETED',
    'TOTP_ENABLED',
    'TOTP_DISABLED',
    'PQ_MESSAGE_SEALED',
    'PQ_MESSAGE_UNSEALED',
    'BACKUP_EXPORTED',
    'BACKUP_IMPORTED',
    'ACCOUNT_DELETED',
    'OWNER_APPROVAL_ISSUED',
    'OWNER_APPROVAL_USED',
    'OWNER_APPROVAL_DENIED',
    'DEVICE_REGISTERED',
    'DEVICE_REVOKED',
    'POLICY_CONFIG_UPDATED',
    'AUDIT_CHECKPOINT_CREATED',
]);
function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}
function assertStrictKeys(obj, allowed, label) {
    for (const key of Object.keys(obj)) {
        if (FORBIDDEN_PROTO_KEYS.has(key) || !allowed.has(key)) {
            throw new HisnError('CRYPTO_INTEGRITY', `حقل غير مسموح داخل ${label}: ${key}`);
        }
    }
}
const VAULT_STATE_KEYS = new Set([
    'schema',
    'vaultId',
    'createdAt',
    'updatedAt',
    'defaultKdfProfile',
    'defaultCipherSuite',
    'dummySalt',
    'rootOwnerId',
    'rootOwnerPublicKeys',
    'manifest',
    'archivedPublicKeys',
    'auditCheckpoint',
    'accounts',
    'revokedTokenIds',
    'usedApprovalIds',
    'usedDeviceChallenges',
    'policyConfig',
    'policyBootstrap',
    'auditLog',
]);
const POLICY_CONFIG_KEYS = new Set([
    'v',
    'version',
    'hash',
    'updatedAt',
    'policies',
    'signerId',
    'ed25519Sig',
    'mlDsa87Sig',
]);
const POLICY_BOOTSTRAP_KEYS = new Set(['v', 'hash', 'policies']);
const ACCOUNT_PAYLOAD_KEYS = new Set([
    'accountId',
    'username',
    'vaultId',
    'publicKeys',
    'displayName',
    'ed25519SecretKey',
    'mlDsa87SecretKey',
    'x25519SecretKey',
    'mlKem1024SecretKey',
    'totpSecret',
    'pendingTotpSecret',
    'totpLastStepUsed',
    'trustedDevices',
    'secrets',
    'notes',
]);
const MAX_TRUSTED_DEVICES = 64;
const MAX_ACCOUNT_SECRETS = 5_000;
const MAX_ACCOUNT_SECRET_KEY_LEN = 128;
const MAX_ACCOUNT_SECRET_VAL_LEN = 64 * 1024;
const MAX_ACCOUNT_NOTES_LEN = 64 * 1024;
const MAX_PERSISTED_POLICIES = 512;
const DEVICE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
const BASE32_SECRET_PATTERN = /^[A-Z2-7]+=*$/i;
const AUDIT_ENTRY_KEYS = new Set([
    'index',
    'timestamp',
    'type',
    'actorId',
    'detail',
    'prevHash',
    'expectSig',
    'hash',
    'ed25519Sig',
    'mlDsa87Sig',
]);
const CHECKPOINT_KEYS = new Set([
    'index',
    'length',
    'headHash',
    'signedCount',
    'signerId',
    'timestamp',
    'ed25519Sig',
    'mlDsa87Sig',
]);
const MANIFEST_KEYS = new Set([
    'v',
    'version',
    'vaultId',
    'rootOwnerId',
    'updatedAt',
    'accountGrants',
    'ed25519Sig',
    'mlDsa87Sig',
]);
const GRANT_KEYS = new Set(['id', 'username', 'role', 'publicKeys']);
const SELF_CERT_KEYS = new Set(['v', 'vaultId', 'id', 'username', 'role', 'publicKeys', 'ed25519Sig', 'mlDsa87Sig']);
const ENVELOPE_KEYS = new Set(['v', 'suite', 'nInner', 'nOuter', 'ct']);
const PUBLIC_KEY_KEYS = new Set(['ed25519', 'mlDsa87', 'x25519', 'mlKem1024']);
const ARCHIVED_KEY_KEYS = new Set(['ed25519', 'mlDsa87']);
const ACCOUNT_RECORD_KEYS = new Set([
    'id',
    'username',
    'displayName',
    'role',
    'createdAt',
    'updatedAt',
    'publicKeys',
    'selfCert',
    'passwordWrap',
    'recoveryWrap',
    'encryptedPayload',
    'failedAttempts',
    'lockedUntil',
    'totp',
    'tokenVersion',
]);
const PASSWORD_WRAP_KEYS = new Set(['kdf', 'authVerifier', 'wrappedDek']);
const KDF_KEYS = new Set(['alg', 'm', 't', 'p', 'salt', 'profile']);
const RECOVERY_WRAP_KEYS = new Set(['salt', 'verifier', 'wrappedDek', 'createdAt']);
const TOTP_STATE_KEYS = new Set(['enabled', 'lastStepUsed']);
const BACKUP_BUNDLE_KEYS = new Set(['schema', 'vaultId', 'exportedAt', 'kdf', 'integritySha512', 'envelope']);
function isValidIsoDate(value) {
    return typeof value === 'string' && value.length >= 10 && value.length <= 64 && Number.isFinite(Date.parse(value));
}
function assertBase64UrlLength(value, expectedLen, label) {
    if (typeof value !== 'string' || !BASE64URL_PATTERN.test(value)) {
        throw new HisnError('CRYPTO_INTEGRITY', `${label} ليس بصيغة Base64URL صالحة.`);
    }
    const bytes = strictBase64UrlToBytes(value);
    if (bytes.length !== expectedLen) {
        throw new HisnError('CRYPTO_INTEGRITY', `طول ${label} غير صالح (${bytes.length} بايت، المتوقع ${expectedLen}).`);
    }
}
export function validatePublicKeyLengths(keys, label = 'المفاتيح العامة') {
    if (!isPlainObject(keys)) {
        throw new HisnError('CRYPTO_INTEGRITY', `${label} مفقودة أو غير صالحة.`);
    }
    assertStrictKeys(keys, PUBLIC_KEY_KEYS, label);
    assertBase64UrlLength(keys.ed25519, CRYPTO_KEY_LENGTHS.ed25519Public, `${label} (Ed25519)`);
    assertBase64UrlLength(keys.x25519, CRYPTO_KEY_LENGTHS.x25519Public, `${label} (X25519)`);
    assertBase64UrlLength(keys.mlDsa87, CRYPTO_KEY_LENGTHS.mlDsa87Public, `${label} (ML-DSA-87)`);
    assertBase64UrlLength(keys.mlKem1024, CRYPTO_KEY_LENGTHS.mlKem1024Public, `${label} (ML-KEM-1024)`);
}
export function validateSignatureLengths(ed25519Sig, mlDsa87Sig) {
    if (ed25519Sig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature) {
        throw new HisnError('CRYPTO_INTEGRITY', 'طول توقيع Ed25519 غير صالح.');
    }
    if (mlDsa87Sig.length !== CRYPTO_KEY_LENGTHS.mlDsa87Signature) {
        throw new HisnError('CRYPTO_INTEGRITY', 'طول توقيع ML-DSA-87 غير صالح.');
    }
}
export function validateCipherEnvelopeShape(env, label = 'غلاف التشفير') {
    if (!isPlainObject(env)) {
        throw new HisnError('CRYPTO_INTEGRITY', `${label} غير صالح.`);
    }
    assertStrictKeys(env, ENVELOPE_KEYS, label);
    if (env.v !== 1 || !VALID_CIPHER_SUITES.has(env.suite)) {
        throw new HisnError('CRYPTO_INTEGRITY', `إصدار أو منظومة التشفير داخل ${label} غير مدعومة.`);
    }
    assertBase64UrlLength(env.nOuter, CRYPTO_KEY_LENGTHS.xchachaNonce, `nOuter في ${label}`);
    if (env.suite === 'cascade-aes256gcmsiv-xchacha20poly1305') {
        assertBase64UrlLength(env.nInner, CRYPTO_KEY_LENGTHS.aesGcmSivNonce, `nInner في ${label}`);
    }
    else if (env.nInner !== undefined) {
        throw new HisnError('CRYPTO_INTEGRITY', `حقل nInner غير مسموح داخل ${label} لمنظومة XChaCha20-Poly1305.`);
    }
    if (typeof env.ct !== 'string' || env.ct.length < 22 || !BASE64URL_PATTERN.test(env.ct)) {
        throw new HisnError('CRYPTO_INTEGRITY', `النص المشفر داخل ${label} تالف أو ناقص.`);
    }
    const ctBytes = strictBase64UrlToBytes(env.ct);
    if (ctBytes.length < 16 || ctBytes.length > MAX_VAULT_FILE_BYTES) {
        throw new HisnError('CRYPTO_INTEGRITY', `طول النص المشفر داخل ${label} غير صالح أو يتجاوز الحد المسموح.`);
    }
}
/**
 * Strictly validates every field, type, size bound, and cryptographic key length
 * of a decrypted `AccountPrivatePayload` before trusting it in memory.
 */
export function validateAccountPrivatePayloadSchema(raw, expected) {
    if (!isPlainObject(raw)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'الحمولة الخاصة للحساب تالفة أو ليست كائناً صالحاً.');
    }
    assertStrictKeys(raw, ACCOUNT_PAYLOAD_KEYS, 'accountPrivatePayload');
    if (raw.accountId !== expected.accountId ||
        raw.username !== expected.username ||
        raw.vaultId !== expected.vaultId) {
        throw new HisnError('CRYPTO_INTEGRITY', 'تم اكتشاف تعديل في معرّف الحساب أو معرّف الخزنة داخل الحمولة المشفّرة.');
    }
    validatePublicKeyLengths(raw.publicKeys, 'accountPrivatePayload.publicKeys');
    const pk = raw.publicKeys;
    if (pk.ed25519 !== expected.publicKeys.ed25519 ||
        pk.mlDsa87 !== expected.publicKeys.mlDsa87 ||
        pk.x25519 !== expected.publicKeys.x25519 ||
        pk.mlKem1024 !== expected.publicKeys.mlKem1024) {
        throw new HisnError('CRYPTO_INTEGRITY', 'تم اكتشاف تعديل في المفاتيح العامة للحساب داخل الحمولة المشفّرة.');
    }
    if (typeof raw.displayName !== 'string' || raw.displayName.length > 120) {
        throw new HisnError('CRYPTO_INTEGRITY', 'الاسم المعروض داخل الحمولة الخاصة غير صالح.');
    }
    assertBase64UrlLength(raw.ed25519SecretKey, CRYPTO_KEY_LENGTHS.ed25519Secret, 'ed25519SecretKey');
    assertBase64UrlLength(raw.mlDsa87SecretKey, CRYPTO_KEY_LENGTHS.mlDsa87Secret, 'mlDsa87SecretKey');
    assertBase64UrlLength(raw.x25519SecretKey, CRYPTO_KEY_LENGTHS.x25519Secret, 'x25519SecretKey');
    assertBase64UrlLength(raw.mlKem1024SecretKey, CRYPTO_KEY_LENGTHS.mlKem1024Secret, 'mlKem1024SecretKey');
    if (raw.totpSecret !== null &&
        (typeof raw.totpSecret !== 'string' ||
            raw.totpSecret.length < 16 ||
            raw.totpSecret.length > 128 ||
            !BASE32_SECRET_PATTERN.test(raw.totpSecret))) {
        throw new HisnError('CRYPTO_INTEGRITY', 'سر TOTP داخل الحمولة المشفّرة غير صالح.');
    }
    if (raw.pendingTotpSecret !== undefined &&
        raw.pendingTotpSecret !== null &&
        (typeof raw.pendingTotpSecret !== 'string' ||
            raw.pendingTotpSecret.length < 16 ||
            raw.pendingTotpSecret.length > 128 ||
            !BASE32_SECRET_PATTERN.test(raw.pendingTotpSecret))) {
        throw new HisnError('CRYPTO_INTEGRITY', 'سر TOTP المعلّق داخل الحمولة المشفّرة غير صالح.');
    }
    if (typeof raw.totpLastStepUsed !== 'number' ||
        !Number.isSafeInteger(raw.totpLastStepUsed) ||
        raw.totpLastStepUsed < -1) {
        throw new HisnError('CRYPTO_INTEGRITY', 'عدّاد totpLastStepUsed داخل الحمولة المشفّرة غير صالح.');
    }
    if (raw.trustedDevices !== undefined) {
        if (!isPlainObject(raw.trustedDevices)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'جدول الأجهزة الموثوقة داخل الحمولة المشفّرة تالف.');
        }
        const devEntries = Object.entries(raw.trustedDevices);
        if (devEntries.length > MAX_TRUSTED_DEVICES) {
            throw new HisnError('CRYPTO_INTEGRITY', 'عدد الأجهزة الموثوقة يتجاوز الحد المسموح.');
        }
        for (const [deviceId, pubKey] of devEntries) {
            if (FORBIDDEN_PROTO_KEYS.has(deviceId) || !DEVICE_ID_PATTERN.test(deviceId)) {
                throw new HisnError('CRYPTO_INTEGRITY', 'معرّف جهاز موثوق غير صالح داخل الحمولة المشفّرة.');
            }
            assertBase64UrlLength(pubKey, CRYPTO_KEY_LENGTHS.ed25519Public, `trustedDevices.${deviceId}`);
        }
    }
    if (!isPlainObject(raw.secrets)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'جدول الأسرار داخل الحمولة المشفّرة تالف.');
    }
    const secretEntries = Object.entries(raw.secrets);
    if (secretEntries.length > MAX_ACCOUNT_SECRETS) {
        throw new HisnError('CRYPTO_INTEGRITY', 'عدد الأسرار يتجاوز الحد المسموح.');
    }
    for (const [k, v] of secretEntries) {
        if (FORBIDDEN_PROTO_KEYS.has(k) ||
            k.length === 0 ||
            k.length > MAX_ACCOUNT_SECRET_KEY_LEN ||
            typeof v !== 'string' ||
            v.length > MAX_ACCOUNT_SECRET_VAL_LEN) {
            throw new HisnError('CRYPTO_INTEGRITY', 'عنصر غير صالح داخل جدول أسرار الحساب المشفّر.');
        }
    }
    if (typeof raw.notes !== 'string' || raw.notes.length > MAX_ACCOUNT_NOTES_LEN) {
        throw new HisnError('CRYPTO_INTEGRITY', 'حقل الملاحظات داخل الحمولة المشفّرة غير صالح.');
    }
}
export function validateTokenFormat(token) {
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
    let edSig;
    let pqSig;
    try {
        edSig = strictBase64UrlToBytes(parts[2]);
        pqSig = strictBase64UrlToBytes(parts[3]);
        strictBase64UrlToBytes(parts[1]);
    }
    catch {
        throw new HisnError('TOKEN_INVALID', 'ترميز أجزاء رمز الجلسة غير قياسي أو تالف.');
    }
    if (edSig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature ||
        pqSig.length !== CRYPTO_KEY_LENGTHS.mlDsa87Signature) {
        throw new HisnError('TOKEN_INVALID', 'أطوال تواقيع رمز الجلسة غير صالحة.');
    }
    return [parts[0], parts[1], parts[2], parts[3]];
}
export function validateSessionClaims(claims, expectedVaultId, nowSec, options) {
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
    if (!VALID_ROLES.has(claims.role)) {
        throw new HisnError('TOKEN_INVALID', 'الدور داخل رمز الجلسة غير صالح.');
    }
    if (!Array.isArray(claims.permissions) || claims.permissions.length > 64 || !claims.permissions.every((p) => typeof p === 'string' && p.length > 0 && p.length <= 64)) {
        throw new HisnError('TOKEN_INVALID', 'قائمة الصلاحيات داخل الرمز غير صالحة.');
    }
    if (typeof claims.tokenVersion !== 'number' || !Number.isSafeInteger(claims.tokenVersion) || claims.tokenVersion < 1) {
        throw new HisnError('TOKEN_INVALID', 'إصدار الرمز (tokenVersion) غير صالح.');
    }
    if (typeof claims.iat !== 'number' ||
        typeof claims.exp !== 'number' ||
        !Number.isSafeInteger(claims.iat) ||
        !Number.isSafeInteger(claims.exp) ||
        claims.iat <= 0 ||
        claims.exp <= claims.iat ||
        claims.exp - claims.iat > MAX_TOKEN_TTL_SECONDS) {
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
    if (claims.mfaAt !== undefined) {
        if (claims.mfa !== true ||
            typeof claims.mfaAt !== 'number' ||
            !Number.isSafeInteger(claims.mfaAt) ||
            claims.mfaAt <= 0 ||
            claims.mfaAt > claims.iat + 5) {
            throw new HisnError('TOKEN_INVALID', 'حقل mfaAt داخل رمز الجلسة غير صالح.');
        }
    }
    if (claims.mfaMethod !== undefined) {
        if (claims.mfa !== true || claims.mfaMethod !== 'totp') {
            throw new HisnError('TOKEN_INVALID', 'حقل mfaMethod داخل رمز الجلسة غير صالح.');
        }
    }
    return claims;
}
/**
 * Strictly validates the full structure of a loaded or imported `VaultState` (`hisn-vault/v3`)
 * before trusting it in memory or overwriting storage.
 */
export function validateVaultStateSchema(raw) {
    if (!isPlainObject(raw)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'بنية الخزنة ليست كائناً صالحاً.');
    }
    assertStrictKeys(raw, VAULT_STATE_KEYS, 'vaultState');
    if (raw.schema !== 'hisn-vault/v3') {
        throw new HisnError('CRYPTO_INTEGRITY', 'إصدار مخطط الخزنة غير متوافق مع hisn-vault/v3.');
    }
    if (typeof raw.vaultId !== 'string' || !UUID_V4_PATTERN.test(raw.vaultId)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'معرّف الخزنة (vaultId) غير صالح.');
    }
    if (!isValidIsoDate(raw.createdAt) || !isValidIsoDate(raw.updatedAt)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'طوابع زمن الخزنة غير صالحة.');
    }
    if (!VALID_KDF_PROFILES.has(raw.defaultKdfProfile)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'ملف KDF الافتراضي في الخزنة غير معروف.');
    }
    if (!VALID_CIPHER_SUITES.has(raw.defaultCipherSuite)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'منظومة التشفير الافتراضية في الخزنة غير معروفة.');
    }
    assertBase64UrlLength(raw.dummySalt, 32, 'dummySalt');
    if (raw.rootOwnerId !== null && (typeof raw.rootOwnerId !== 'string' || !UUID_V4_PATTERN.test(raw.rootOwnerId))) {
        throw new HisnError('CRYPTO_INTEGRITY', 'معرّف المالك الجذري (rootOwnerId) غير صالح.');
    }
    if (raw.rootOwnerPublicKeys !== null) {
        validatePublicKeyLengths(raw.rootOwnerPublicKeys, 'مفاتيح المالك الجذري');
    }
    if (!isPlainObject(raw.accounts)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'جدول الحسابات (accounts) تالف.');
    }
    const accountEntries = Object.entries(raw.accounts);
    if (accountEntries.length > MAX_ACCOUNTS_COUNT) {
        throw new HisnError('CRYPTO_INTEGRITY', 'عدد الحسابات يتجاوز الحد المسموح.');
    }
    const seenAccountIds = new Set();
    for (const [key, acc] of accountEntries) {
        if (FORBIDDEN_PROTO_KEYS.has(key) || !USERNAME_PATTERN.test(key)) {
            throw new HisnError('CRYPTO_INTEGRITY', `مفتاح حساب غير صالح في الخزنة: ${key}`);
        }
        if (!isPlainObject(acc)) {
            throw new HisnError('CRYPTO_INTEGRITY', `سجل الحساب (@${key}) تالف.`);
        }
        assertStrictKeys(acc, ACCOUNT_RECORD_KEYS, `accounts.${key}`);
        if (typeof acc.id !== 'string' || !UUID_V4_PATTERN.test(acc.id)) {
            throw new HisnError('CRYPTO_INTEGRITY', `معرّف الحساب (@${key}) غير صالح.`);
        }
        if (seenAccountIds.has(acc.id)) {
            throw new HisnError('CRYPTO_INTEGRITY', `معرّف الحساب (${acc.id}) مكرر داخل الخزنة.`);
        }
        seenAccountIds.add(acc.id);
        if (acc.username !== key) {
            throw new HisnError('CRYPTO_INTEGRITY', `عدم تطابق مفتاح الحساب مع username (@${key}).`);
        }
        if (typeof acc.displayName !== 'string' || acc.displayName.length > 120) {
            throw new HisnError('CRYPTO_INTEGRITY', `الاسم المعروض للحساب (@${key}) غير صالح.`);
        }
        if (!VALID_ROLES.has(acc.role)) {
            throw new HisnError('CRYPTO_INTEGRITY', `دور الحساب (@${key}) غير صالح.`);
        }
        if (!isValidIsoDate(acc.createdAt) || !isValidIsoDate(acc.updatedAt)) {
            throw new HisnError('CRYPTO_INTEGRITY', `طوابع زمن الحساب (@${key}) غير صالحة.`);
        }
        validatePublicKeyLengths(acc.publicKeys, `مفاتيح الحساب (@${key})`);
        if (!isPlainObject(acc.passwordWrap) || !isPlainObject(acc.passwordWrap.kdf)) {
            throw new HisnError('CRYPTO_INTEGRITY', `تغليف كلمة المرور للحساب (@${key}) مفقود أو تالف.`);
        }
        assertStrictKeys(acc.passwordWrap, PASSWORD_WRAP_KEYS, `accounts.${key}.passwordWrap`);
        assertStrictKeys(acc.passwordWrap.kdf, KDF_KEYS, `accounts.${key}.passwordWrap.kdf`);
        assertValidKdfParams(acc.passwordWrap.kdf);
        if (!VALID_KDF_PROFILES.has(acc.passwordWrap.kdf.profile)) {
            throw new HisnError('CRYPTO_INTEGRITY', `ملف KDF للحساب (@${key}) غير صالح.`);
        }
        if (typeof acc.passwordWrap.kdf.salt !== 'string' || !BASE64URL_PATTERN.test(acc.passwordWrap.kdf.salt)) {
            throw new HisnError('CRYPTO_INTEGRITY', `salt للحساب (@${key}) غير صالح.`);
        }
        const saltBytes = strictBase64UrlToBytes(acc.passwordWrap.kdf.salt);
        if (saltBytes.length < KDF_LIMITS.minSaltBytes || saltBytes.length > KDF_LIMITS.maxSaltBytes) {
            throw new HisnError('CRYPTO_INTEGRITY', `طول salt للحساب (@${key}) خارج الحدود الآمنة.`);
        }
        assertBase64UrlLength(acc.passwordWrap.authVerifier, 32, `authVerifier (@${key})`);
        validateCipherEnvelopeShape(acc.passwordWrap.wrappedDek, `wrappedDek (@${key})`);
        if (!isPlainObject(acc.recoveryWrap)) {
            throw new HisnError('CRYPTO_INTEGRITY', `تغليف الاسترداد للحساب (@${key}) تالف.`);
        }
        assertStrictKeys(acc.recoveryWrap, RECOVERY_WRAP_KEYS, `accounts.${key}.recoveryWrap`);
        assertBase64UrlLength(acc.recoveryWrap.salt, 32, `recovery salt (@${key})`);
        assertBase64UrlLength(acc.recoveryWrap.verifier, 32, `recovery verifier (@${key})`);
        if (!isValidIsoDate(acc.recoveryWrap.createdAt)) {
            throw new HisnError('CRYPTO_INTEGRITY', `تاريخ تغليف الاسترداد للحساب (@${key}) غير صالح.`);
        }
        validateCipherEnvelopeShape(acc.recoveryWrap.wrappedDek, `recovery wrappedDek (@${key})`);
        validateCipherEnvelopeShape(acc.encryptedPayload, `encryptedPayload (@${key})`);
        if (typeof acc.failedAttempts !== 'number' || !Number.isInteger(acc.failedAttempts) || acc.failedAttempts < 0) {
            throw new HisnError('CRYPTO_INTEGRITY', `عدّاد المحاولات للحساب (@${key}) غير صالح.`);
        }
        if (acc.lockedUntil !== null && !isValidIsoDate(acc.lockedUntil)) {
            throw new HisnError('CRYPTO_INTEGRITY', `وقت القفل للحساب (@${key}) غير صالح.`);
        }
        if (!isPlainObject(acc.totp) || typeof acc.totp.enabled !== 'boolean' || typeof acc.totp.lastStepUsed !== 'number' || !Number.isInteger(acc.totp.lastStepUsed)) {
            throw new HisnError('CRYPTO_INTEGRITY', `حالة TOTP الظاهرية للحساب (@${key}) تالفة.`);
        }
        assertStrictKeys(acc.totp, TOTP_STATE_KEYS, `accounts.${key}.totp`);
        if (typeof acc.tokenVersion !== 'number' || !Number.isInteger(acc.tokenVersion) || acc.tokenVersion < 1) {
            throw new HisnError('CRYPTO_INTEGRITY', `tokenVersion للحساب (@${key}) غير صالح.`);
        }
        if (acc.selfCert !== undefined) {
            if (!isPlainObject(acc.selfCert)) {
                throw new HisnError('CRYPTO_INTEGRITY', `الشهادة الذاتية للحساب (@${key}) تالفة.`);
            }
            assertStrictKeys(acc.selfCert, SELF_CERT_KEYS, `selfCert (@${key})`);
            if (acc.selfCert.v !== 1 ||
                acc.selfCert.vaultId !== raw.vaultId ||
                acc.selfCert.id !== acc.id ||
                acc.selfCert.username !== acc.username ||
                acc.selfCert.role !== 'member') {
                throw new HisnError('CRYPTO_INTEGRITY', `حقول الشهادة الذاتية للحساب (@${key}) غير متطابقة.`);
            }
            validatePublicKeyLengths(acc.selfCert.publicKeys, `selfCert keys (@${key})`);
            assertBase64UrlLength(acc.selfCert.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature, `selfCert Ed25519 sig (@${key})`);
            assertBase64UrlLength(acc.selfCert.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature, `selfCert ML-DSA-87 sig (@${key})`);
        }
    }
    if (raw.manifest !== null) {
        if (!isPlainObject(raw.manifest)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'بيانات المانيفست (manifest) تالفة.');
        }
        assertStrictKeys(raw.manifest, MANIFEST_KEYS, 'manifest');
        if (raw.manifest.v !== 1 ||
            typeof raw.manifest.version !== 'number' ||
            !Number.isInteger(raw.manifest.version) ||
            raw.manifest.version < 1 ||
            raw.manifest.vaultId !== raw.vaultId ||
            typeof raw.manifest.rootOwnerId !== 'string' ||
            !UUID_V4_PATTERN.test(raw.manifest.rootOwnerId) ||
            !isValidIsoDate(raw.manifest.updatedAt) ||
            !isPlainObject(raw.manifest.accountGrants)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'بنية المانيفست (manifest) غير صالحة.');
        }
        for (const [gk, grant] of Object.entries(raw.manifest.accountGrants)) {
            if (FORBIDDEN_PROTO_KEYS.has(gk) || !USERNAME_PATTERN.test(gk) || !isPlainObject(grant)) {
                throw new HisnError('CRYPTO_INTEGRITY', `منحة غير صالحة في المانيفست: ${gk}`);
            }
            assertStrictKeys(grant, GRANT_KEYS, `manifest.accountGrants.${gk}`);
            if (typeof grant.id !== 'string' ||
                !UUID_V4_PATTERN.test(grant.id) ||
                grant.username !== gk ||
                !VALID_ROLES.has(grant.role)) {
                throw new HisnError('CRYPTO_INTEGRITY', `بيانات منحة المانيفست غير صالحة: ${gk}`);
            }
            validatePublicKeyLengths(grant.publicKeys, `manifest grant keys (${gk})`);
        }
        assertBase64UrlLength(raw.manifest.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature, 'manifest Ed25519 sig');
        assertBase64UrlLength(raw.manifest.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature, 'manifest ML-DSA-87 sig');
    }
    if (raw.auditCheckpoint !== null) {
        if (!isPlainObject(raw.auditCheckpoint)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'نقطة تثبيت التدقيق (auditCheckpoint) تالفة.');
        }
        const cp = raw.auditCheckpoint;
        assertStrictKeys(cp, CHECKPOINT_KEYS, 'auditCheckpoint');
        if (typeof cp.index !== 'number' ||
            !Number.isInteger(cp.index) ||
            cp.index < 0 ||
            typeof cp.length !== 'number' ||
            !Number.isInteger(cp.length) ||
            cp.length < 1 ||
            typeof cp.signedCount !== 'number' ||
            !Number.isInteger(cp.signedCount) ||
            cp.signedCount < 0 ||
            typeof cp.headHash !== 'string' ||
            !BASE64URL_PATTERN.test(cp.headHash) ||
            typeof cp.signerId !== 'string' ||
            !UUID_V4_PATTERN.test(cp.signerId) ||
            !isValidIsoDate(cp.timestamp)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'حقول نقطة تثبيت التدقيق (auditCheckpoint) غير صالحة.');
        }
        assertBase64UrlLength(cp.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature, 'auditCheckpoint Ed25519 sig');
        assertBase64UrlLength(cp.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature, 'auditCheckpoint ML-DSA-87 sig');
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
    if (raw.usedApprovalIds !== undefined) {
        if (!isPlainObject(raw.usedApprovalIds)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'سجل موافقات المالك المستخدمة تالف.');
        }
        const approvalEntries = Object.entries(raw.usedApprovalIds);
        if (approvalEntries.length > MAX_USED_APPROVALS) {
            throw new HisnError('CRYPTO_INTEGRITY', 'سجل موافقات المالك يتجاوز الحد الأقصى المسموح.');
        }
        for (const [id, exp] of approvalEntries) {
            if (FORBIDDEN_PROTO_KEYS.has(id) || !UUID_V4_PATTERN.test(id) || typeof exp !== 'number' || !Number.isFinite(exp)) {
                throw new HisnError('CRYPTO_INTEGRITY', 'عنصر غير صالح في سجل موافقات المالك.');
            }
        }
    }
    if (raw.usedDeviceChallenges !== undefined) {
        if (!isPlainObject(raw.usedDeviceChallenges)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'سجل تحديات الأجهزة المستخدمة تالف.');
        }
        const entries = Object.entries(raw.usedDeviceChallenges);
        if (entries.length > MAX_USED_DEVICE_CHALLENGES) {
            throw new HisnError('CRYPTO_INTEGRITY', 'سجل تحديات الأجهزة يتجاوز الحد الأقصى المسموح.');
        }
        for (const [digest, exp] of entries) {
            if (FORBIDDEN_PROTO_KEYS.has(digest) ||
                !BASE64URL_PATTERN.test(digest) ||
                digest.length < 40 ||
                digest.length > 128 ||
                typeof exp !== 'number' ||
                !Number.isSafeInteger(exp) ||
                exp <= 0) {
                throw new HisnError('CRYPTO_INTEGRITY', 'عنصر غير صالح في سجل تحديات الأجهزة.');
            }
        }
    }
    if (raw.policyConfig !== undefined && raw.policyConfig !== null) {
        if (!isPlainObject(raw.policyConfig)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'إعدادات سياسات ABAC المحفوظة تالفة.');
        }
        const pc = raw.policyConfig;
        assertStrictKeys(pc, POLICY_CONFIG_KEYS, 'policyConfig');
        if (pc.v !== 1 ||
            typeof pc.version !== 'number' ||
            !Number.isSafeInteger(pc.version) ||
            pc.version < 1 ||
            !isValidIsoDate(pc.updatedAt) ||
            !Array.isArray(pc.policies) ||
            pc.policies.length > MAX_PERSISTED_POLICIES) {
            throw new HisnError('CRYPTO_INTEGRITY', 'بنية إعدادات سياسات ABAC المحفوظة غير صالحة.');
        }
        assertBase64UrlLength(pc.hash, 64, 'policyConfig.hash');
        const seenIds = new Set();
        for (const p of pc.policies) {
            const validated = validateAndClonePolicy(p);
            if (seenIds.has(validated.id)) {
                throw new HisnError('CRYPTO_INTEGRITY', `معرّف سياسة مكرر داخل policyConfig: ${validated.id}`);
            }
            seenIds.add(validated.id);
        }
        if (typeof pc.signerId !== 'string' || !UUID_V4_PATTERN.test(pc.signerId)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'معرّف موقّع policyConfig إلزامي ويجب أن يكون UUID v4 صالحاً.');
        }
        assertBase64UrlLength(pc.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature, 'policyConfig.ed25519Sig');
        assertBase64UrlLength(pc.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature, 'policyConfig.mlDsa87Sig');
    }
    if (raw.policyBootstrap !== undefined && raw.policyBootstrap !== null) {
        if (!isPlainObject(raw.policyBootstrap)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'بيانات تهيئة سياسات ABAC المعلّقة تالفة.');
        }
        const bootstrap = raw.policyBootstrap;
        assertStrictKeys(bootstrap, POLICY_BOOTSTRAP_KEYS, 'policyBootstrap');
        if (bootstrap.v !== 1 ||
            !Array.isArray(bootstrap.policies) ||
            bootstrap.policies.length < 1 ||
            bootstrap.policies.length > MAX_PERSISTED_POLICIES) {
            throw new HisnError('CRYPTO_INTEGRITY', 'بنية تهيئة سياسات ABAC المعلّقة غير صالحة.');
        }
        if (raw.policyConfig !== undefined && raw.policyConfig !== null) {
            throw new HisnError('CRYPTO_INTEGRITY', 'لا يمكن أن تتعايش تهيئة سياسات ABAC المعلّقة مع لقطة موقّعة.');
        }
        if (raw.rootOwnerId !== null ||
            raw.rootOwnerPublicKeys !== null ||
            raw.manifest !== null ||
            accountEntries.length !== 0) {
            throw new HisnError('CRYPTO_INTEGRITY', 'بيانات تهيئة سياسات ABAC المعلّقة مسموحة فقط في خزنة جديدة بلا حسابات أو مالك جذري.');
        }
        if (!Array.isArray(raw.auditLog) ||
            raw.auditLog.length !== 1 ||
            !isPlainObject(raw.auditLog[0]) ||
            raw.auditLog[0].type !== 'VAULT_INIT') {
            throw new HisnError('CRYPTO_INTEGRITY', 'تهيئة السياسات المعلّقة لا تتوافق مع سجل خزنة فارغة ونظيفة.');
        }
        assertBase64UrlLength(bootstrap.hash, 64, 'policyBootstrap.hash');
        const seenBootstrapIds = new Set();
        const normalizedBootstrapPolicies = [];
        for (const p of bootstrap.policies) {
            const validated = validateAndClonePolicy(p);
            if (seenBootstrapIds.has(validated.id)) {
                throw new HisnError('CRYPTO_INTEGRITY', `معرّف سياسة مكرر داخل policyBootstrap: ${validated.id}`);
            }
            seenBootstrapIds.add(validated.id);
            normalizedBootstrapPolicies.push(validated);
        }
        const expectedBootstrapHash = computePolicyConfigHash(normalizedBootstrapPolicies);
        if (expectedBootstrapHash !== bootstrap.hash) {
            throw new HisnError('CRYPTO_INTEGRITY', 'فشل التحقق من بصمة سياسات ABAC المعلّقة.');
        }
    }
    if (!isPlainObject(raw.archivedPublicKeys)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'أرشيف المفاتيح العامة تالف.');
    }
    for (const [id, keys] of Object.entries(raw.archivedPublicKeys)) {
        if (FORBIDDEN_PROTO_KEYS.has(id) || !UUID_V4_PATTERN.test(id) || !isPlainObject(keys)) {
            throw new HisnError('CRYPTO_INTEGRITY', 'عنصر غير صالح في أرشيف المفاتيح العامة.');
        }
        if (seenAccountIds.has(id)) {
            throw new HisnError('CRYPTO_INTEGRITY', `تعارض معرّف حساب نشط مع أرشيف المفاتيح المحذوفة: ${id}`);
        }
        assertStrictKeys(keys, ARCHIVED_KEY_KEYS, `archivedPublicKeys.${id}`);
        assertBase64UrlLength(keys.ed25519, CRYPTO_KEY_LENGTHS.ed25519Public, 'archived Ed25519');
        assertBase64UrlLength(keys.mlDsa87, CRYPTO_KEY_LENGTHS.mlDsa87Public, 'archived ML-DSA-87');
    }
    if (!Array.isArray(raw.auditLog) || raw.auditLog.length > MAX_AUDIT_ENTRIES) {
        throw new HisnError('CRYPTO_INTEGRITY', 'سجل التدقيق تالف أو يتجاوز الحد الأقصى.');
    }
    for (let i = 0; i < raw.auditLog.length; i++) {
        const entry = raw.auditLog[i];
        if (!isPlainObject(entry)) {
            throw new HisnError('CRYPTO_INTEGRITY', `عنصر سجل التدقيق رقم ${i} ليس كائناً صالحاً.`);
        }
        assertStrictKeys(entry, AUDIT_ENTRY_KEYS, `auditLog[${i}]`);
        if (typeof entry.index !== 'number' ||
            !Number.isInteger(entry.index) ||
            entry.index < 0 ||
            !isValidIsoDate(entry.timestamp) ||
            typeof entry.type !== 'string' ||
            !VALID_AUDIT_TYPES.has(entry.type) ||
            (entry.actorId !== null && (typeof entry.actorId !== 'string' || !UUID_V4_PATTERN.test(entry.actorId))) ||
            typeof entry.detail !== 'string' ||
            entry.detail.length > 512 ||
            typeof entry.prevHash !== 'string' ||
            (entry.prevHash !== 'GENESIS' && !BASE64URL_PATTERN.test(entry.prevHash)) ||
            typeof entry.expectSig !== 'boolean' ||
            typeof entry.hash !== 'string' ||
            !BASE64URL_PATTERN.test(entry.hash)) {
            throw new HisnError('CRYPTO_INTEGRITY', `حقول عنصر سجل التدقيق رقم ${i} غير صالحة.`);
        }
        if (entry.ed25519Sig !== undefined) {
            assertBase64UrlLength(entry.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature, `auditLog[${i}].ed25519Sig`);
        }
        if (entry.mlDsa87Sig !== undefined) {
            assertBase64UrlLength(entry.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature, `auditLog[${i}].mlDsa87Sig`);
        }
        if ((entry.ed25519Sig !== undefined) !== (entry.mlDsa87Sig !== undefined)) {
            throw new HisnError('CRYPTO_INTEGRITY', `توقيع عنصر سجل التدقيق رقم ${i} ناقص (يجب وجود التوقيعين معاً).`);
        }
    }
}
/**
 * Safe expiration-only revocation pruning.
 * Policy:
 * - Expired entries (`exp <= nowSec`) are always safe to prune because `verifyToken()` rejects expired tokens.
 * - Unexpired entries are NEVER silently evicted! If adding a new entry would exceed `MAX_REVOKED_TOKENS`,
 *   this function fails closed with `CAPACITY_EXCEEDED` (instructing the caller to bump `tokenVersion`).
 */
export function pruneRevokedTokens(revoked, nowSec, options) {
    for (const [jti, exp] of Object.entries(revoked)) {
        if (!Number.isFinite(exp) || exp <= nowSec) {
            delete revoked[jti];
        }
    }
    const count = Object.keys(revoked).length;
    const maxAllowed = options?.reserveSlot ? MAX_REVOKED_TOKENS - 1 : MAX_REVOKED_TOKENS;
    if (count > maxAllowed) {
        throw new HisnError('CAPACITY_EXCEEDED', `قائمة الرموز الملغاة غير المنتهية ممتلئة (${MAX_REVOKED_TOKENS}). لا يتم حذف رموز لا تزال صالحة تلقائياً؛ قم برفع tokenVersion عبر تغيير كلمة المرور أو تدوير الجلسات.`);
    }
}
export function pruneUsedApprovals(used, nowSec) {
    for (const [id, exp] of Object.entries(used)) {
        if (!Number.isFinite(exp) || exp <= nowSec) {
            delete used[id];
        }
    }
    if (Object.keys(used).length >= MAX_USED_APPROVALS) {
        throw new HisnError('CAPACITY_EXCEEDED', 'سجل موافقات المالك المستخدمة ممتلئ مؤقتاً حتى تنتهي صلاحية الموافقات الحالية.');
    }
}
export function pruneUsedDeviceChallenges(used, nowSec) {
    if (typeof nowSec !== 'number' || !Number.isSafeInteger(nowSec) || nowSec <= 0) {
        throw new HisnError('INVALID_INPUT', 'طابع الوقت الحالي (nowSec) غير صالح.');
    }
    for (const [digest, exp] of Object.entries(used)) {
        if (!Number.isSafeInteger(exp) || exp <= nowSec) {
            delete used[digest];
        }
    }
    if (Object.keys(used).length >= MAX_USED_DEVICE_CHALLENGES) {
        throw new HisnError('CAPACITY_EXCEEDED', 'سجل تحديات الأجهزة المستخدمة ممتلئ مؤقتاً حتى تنتهي صلاحية التحديات الحالية.');
    }
}
export function validateBackupBundleSchema(bundle) {
    if (!isPlainObject(bundle)) {
        throw new HisnError('BACKUP_INVALID', 'ملف النسخة الاحتياطية ليس كائناً صالحاً.');
    }
    assertStrictKeys(bundle, BACKUP_BUNDLE_KEYS, 'backupBundle');
    if (bundle.schema !== 'hisn-backup/v3') {
        throw new HisnError('BACKUP_INVALID', 'إصدار النسخة الاحتياطية غير متوافق مع hisn-backup/v3.');
    }
    if (typeof bundle.vaultId !== 'string' || !UUID_V4_PATTERN.test(bundle.vaultId)) {
        throw new HisnError('BACKUP_INVALID', 'معرّف الخزنة في النسخة الاحتياطية غير صالح.');
    }
    if (!isValidIsoDate(bundle.exportedAt)) {
        throw new HisnError('BACKUP_INVALID', 'تاريخ تصدير النسخة الاحتياطية غير صالح.');
    }
    if (!isPlainObject(bundle.kdf)) {
        throw new HisnError('BACKUP_INVALID', 'إعدادات KDF للنسخة الاحتياطية تالفة.');
    }
    assertStrictKeys(bundle.kdf, KDF_KEYS, 'backupBundle.kdf');
    if (!VALID_KDF_PROFILES.has(bundle.kdf.profile)) {
        throw new HisnError('BACKUP_INVALID', 'ملف KDF للنسخة الاحتياطية غير صالح.');
    }
    if (typeof bundle.kdf.salt !== 'string' || !BASE64URL_PATTERN.test(bundle.kdf.salt)) {
        throw new HisnError('BACKUP_INVALID', 'قيمة salt للنسخة الاحتياطية غير صالحة.');
    }
    const saltBytes = strictBase64UrlToBytes(bundle.kdf.salt);
    if (saltBytes.length < KDF_LIMITS.minSaltBytes || saltBytes.length > KDF_LIMITS.maxSaltBytes) {
        throw new HisnError('BACKUP_INVALID', 'طول salt للنسخة الاحتياطية خارج الحدود الآمنة.');
    }
    assertBase64UrlLength(bundle.integritySha512, 64, 'backupBundle.integritySha512');
    validateCipherEnvelopeShape(bundle.envelope, 'backupBundle.envelope');
}
