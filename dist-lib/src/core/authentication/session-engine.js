/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Session Engine:
 * Issues and verifies hybrid-signed (`Ed25519 + ML-DSA-87`) session tokens carrying
 * authoritative `mfa` (true ONLY when TOTP was actually verified) and proof-verified `deviceId`.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { base64UrlToBytes, bytesToBase64Url, bytesToUtf8, hybridSign, hybridVerify, randomBytes, sha512Base64Url, strictBase64UrlToBytes, utf8ToBytes, uuidV4, zeroize, } from '../crypto.js';
import { HisnError, ROLE_PERMISSIONS, } from '../types.js';
import { CRYPTO_KEY_LENGTHS, MAX_USED_DEVICE_CHALLENGES, pruneUsedDeviceChallenges, validateSessionClaims, validateTokenFormat, } from '../validation.js';
export const DEFAULT_TOKEN_TTL_SECONDS = 3600;
export const DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS = 120;
export const MAX_DEVICE_CHALLENGE_TTL_SECONDS = 300;
export const MIN_DEVICE_CHALLENGE_TTL_SECONDS = 15;
function assertValidNowSec(nowSec) {
    if (typeof nowSec !== 'number' || !Number.isSafeInteger(nowSec) || nowSec <= 0) {
        throw new HisnError('INVALID_INPUT', 'طابع الوقت الحالي (nowSec) غير صالح.');
    }
    return nowSec;
}
function assertValidChallengeStore(store) {
    if (!store ||
        typeof store !== 'object' ||
        typeof store.save !== 'function' ||
        typeof store.consumeIf !== 'function') {
        throw new HisnError('INVALID_INPUT', 'تطبيق ChallengeStore المخصص غير متوافق أمنياً: يجب توفير الدالتين save() وconsumeIf() الذرّيتين (تمت إزالة مسار consume()/peek() القديم لمنع إتلاف التحدي والسباق).');
    }
    return store;
}
/**
 * Default in-memory `ChallengeStore`.
 *
 * IMPORTANT: Entries are stored in process memory ONLY and are NOT persisted across restarts.
 * - After a restart, previously issued unconsumed challenges are lost (fail-closed: rejected).
 * - Already-consumed challenges are separately recorded in `VaultState.usedDeviceChallenges`
 *   (persisted by the vault's `StorageAdapter`) to prevent cross-restart replays even when
 *   paired with a custom persistent `ChallengeStore`.
 * - Unexpired entries are never silently evicted; when full, `save()` fails closed with `CAPACITY_EXCEEDED`.
 */
export class MemoryChallengeStore {
    entries = new Map();
    prune(nowSec) {
        for (const [k, v] of this.entries.entries()) {
            if (!Number.isSafeInteger(v.expiresAt) || v.expiresAt <= nowSec) {
                this.entries.delete(k);
            }
        }
    }
    save(digest, meta) {
        if (typeof digest !== 'string' || digest.length === 0) {
            throw new HisnError('INVALID_INPUT', 'بصمة تحدي الجهاز غير صالحة.');
        }
        if (!meta ||
            typeof meta.vaultId !== 'string' ||
            meta.vaultId.length === 0 ||
            typeof meta.accountId !== 'string' ||
            meta.accountId.length === 0 ||
            typeof meta.deviceId !== 'string' ||
            meta.deviceId.length === 0 ||
            typeof meta.challenge !== 'string' ||
            meta.challenge.length === 0 ||
            !Number.isSafeInteger(meta.issuedAt) ||
            meta.issuedAt <= 0 ||
            !Number.isSafeInteger(meta.expiresAt) ||
            meta.expiresAt <= meta.issuedAt) {
            throw new HisnError('INVALID_INPUT', 'بيانات تحدي الجهاز غير صالحة للحفظ.');
        }
        const nowSec = Math.floor(Date.now() / 1000);
        if (Number.isSafeInteger(nowSec) && nowSec > 0) {
            this.prune(nowSec);
        }
        if (this.entries.has(digest)) {
            throw new HisnError('AUTH_FAILED', 'تحدي الجهاز هذا مسجّل مسبقاً ولا يمكن إعادة إصداره.');
        }
        if (this.entries.size >= MAX_USED_DEVICE_CHALLENGES) {
            throw new HisnError('CAPACITY_EXCEEDED', 'سجل تحديات الأجهزة النشطة ممتلئ مؤقتاً. حاول بعد قليل.');
        }
        this.entries.set(digest, { ...meta });
    }
    consumeIf(digest, nowSec, predicate) {
        assertValidNowSec(nowSec);
        if (typeof digest !== 'string' || digest.length === 0) {
            return null;
        }
        if (typeof predicate !== 'function') {
            throw new HisnError('INVALID_INPUT', 'دالة التحقق (predicate) مطلوبة لعملية consumeIf.');
        }
        this.prune(nowSec);
        const meta = this.entries.get(digest);
        if (!meta || meta.expiresAt <= nowSec)
            return null;
        const snapshot = { ...meta };
        if (predicate(snapshot) !== true) {
            return null;
        }
        // Re-check reference equality in case a re-entrant predicate deleted/replaced this entry.
        if (this.entries.get(digest) !== meta) {
            return null;
        }
        this.entries.delete(digest);
        return snapshot;
    }
}
export function computeDeviceChallengeDigest(vaultId, accountId, deviceId, challenge, expiresAt) {
    return sha512Base64Url(utf8ToBytes(`hisn-device-challenge/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}`));
}
export function canonicalDeviceProofMessage(vaultId, accountId, deviceId, challenge, expiresAt) {
    return utf8ToBytes(`hisn-device-auth/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}`);
}
export class SessionEngine {
    challengeStore;
    constructor(challengeStore) {
        this.challengeStore =
            challengeStore === undefined ? new MemoryChallengeStore() : assertValidChallengeStore(challengeStore);
    }
    /**
     * Issues a short-lived, single-use 32-byte CSPRNG challenge bound to `(vaultId, accountId, deviceId, expiresAt)`.
     * Rejects non-finite or non-positive `ttlSeconds` and invalid `nowSec`.
     * Finite positive `ttlSeconds` values are clamped to `[MIN_DEVICE_CHALLENGE_TTL_SECONDS, MAX_DEVICE_CHALLENGE_TTL_SECONDS]`.
     */
    issueDeviceChallenge(vaultId, accountId, deviceId, ttlSeconds = DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS, nowSec = Math.floor(Date.now() / 1000), options) {
        if (typeof vaultId !== 'string' ||
            vaultId.length === 0 ||
            typeof accountId !== 'string' ||
            accountId.length === 0 ||
            typeof deviceId !== 'string' ||
            deviceId.length === 0) {
            throw new HisnError('INVALID_INPUT', 'معرّفات الخزنة أو الحساب أو الجهاز مطلوبة لإصدار التحدي.');
        }
        assertValidNowSec(nowSec);
        if (typeof ttlSeconds !== 'number' || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
            throw new HisnError('INVALID_INPUT', 'مدة صلاحية تحدي الجهاز (ttlSeconds) غير صالحة.');
        }
        const safeTtl = Math.min(Math.max(MIN_DEVICE_CHALLENGE_TTL_SECONDS, Math.floor(ttlSeconds)), MAX_DEVICE_CHALLENGE_TTL_SECONDS);
        const expiresAt = nowSec + safeTtl;
        if (!Number.isSafeInteger(expiresAt) || expiresAt <= nowSec) {
            throw new HisnError('INVALID_INPUT', 'تعذّر حساب وقت انتهاء صلاحية تحدي الجهاز بأمان.');
        }
        const challenge = bytesToBase64Url(randomBytes(32));
        const meta = {
            vaultId,
            accountId,
            deviceId,
            challenge,
            issuedAt: nowSec,
            expiresAt,
        };
        if (options?.persistInStore !== false) {
            const digest = computeDeviceChallengeDigest(vaultId, accountId, deviceId, challenge, expiresAt);
            this.challengeStore.save(digest, meta);
        }
        return meta;
    }
    /**
     * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device.
     *
     * Ordering & atomic single-use guarantees:
     * 1. Validates `nowSec`, proof structure, expiry bounds, exact 32-byte canonical Base64URL challenge,
     *    enrolled device public key, and canonical Base64URL Ed25519 signature.
     * 2. Rejects digests already recorded in persisted `state.usedDeviceChallenges` and fails closed on
     *    `CAPACITY_EXCEEDED` BEFORE touching the active challenge store.
     * 3. Calls `challengeStore.consumeIf(digest, nowSec, predicate)` as a SINGLE atomic operation where
     *    both metadata binding AND Ed25519 signature verification run inside `predicate` BEFORE removal.
     *    Invalid signatures return `false`, leaving valid challenges unconsumed (no Challenge DoS).
     * 4. Double-checks post-conditions to fail closed against misbehaving custom `ChallengeStore` implementations
     *    (e.g., ignoring `false`, invoking `predicate` multiple times, or returning mismatched/non-object values).
     * 5. Records the consumed digest in `state.usedDeviceChallenges` (expiration-only pruning; fails closed if full).
     *    (Note: `MemoryChallengeStore` itself is in-memory only; cross-restart replay protection of
     *    consumed challenges relies on persisting `state.usedDeviceChallenges` via the `StorageAdapter`.)
     */
    verifyDeviceProof(state, record, payload, proof, nowSec = Math.floor(Date.now() / 1000)) {
        assertValidNowSec(nowSec);
        if (!proof ||
            typeof proof.deviceId !== 'string' ||
            proof.deviceId.length === 0 ||
            typeof proof.challenge !== 'string' ||
            proof.challenge.length === 0 ||
            typeof proof.expiresAt !== 'number' ||
            typeof proof.signature !== 'string' ||
            proof.signature.length === 0) {
            throw new HisnError('AUTH_FAILED', 'إثبات ملكية الجهاز غير مكتمل أو يفتقد إلى تحدي الاستخدام الواحد (challenge).');
        }
        if (!Number.isSafeInteger(proof.expiresAt) || proof.expiresAt <= nowSec) {
            throw new HisnError('AUTH_FAILED', 'انتهت صلاحية تحدي إثبات ملكية الجهاز.');
        }
        if (proof.expiresAt - nowSec > MAX_DEVICE_CHALLENGE_TTL_SECONDS + 5) {
            throw new HisnError('AUTH_FAILED', 'مدة صلاحية تحدي الجهاز تتجاوز الحد المسموح.');
        }
        let challengeBytes;
        try {
            challengeBytes = strictBase64UrlToBytes(proof.challenge);
        }
        catch {
            throw new HisnError('AUTH_FAILED', 'ترميز تحدي الجهاز غير صالح أو غير قياسي.');
        }
        if (challengeBytes.length !== 32) {
            throw new HisnError('AUTH_FAILED', 'طول تحدي الجهاز يجب أن يكون 32 بايت بالضبط.');
        }
        const enrolled = payload.trustedDevices;
        if (!enrolled || !Object.hasOwn(enrolled, proof.deviceId)) {
            throw new HisnError('FORBIDDEN', 'هذا الجهاز غير مسجّل كجهاز موثوق لهذا الحساب.');
        }
        let pubKey;
        let sig;
        try {
            pubKey = strictBase64UrlToBytes(enrolled[proof.deviceId]);
            sig = strictBase64UrlToBytes(proof.signature);
        }
        catch {
            throw new HisnError('AUTH_FAILED', 'مفتاح أو توقيع إثبات الجهاز غير صالح أو غير قياسي.');
        }
        if (pubKey.length !== CRYPTO_KEY_LENGTHS.ed25519Public ||
            sig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature) {
            throw new HisnError('AUTH_FAILED', 'مفتاح أو توقيع إثبات الجهاز غير صالح.');
        }
        const digest = computeDeviceChallengeDigest(state.vaultId, record.id, proof.deviceId, proof.challenge, proof.expiresAt);
        if (state.usedDeviceChallenges && Object.hasOwn(state.usedDeviceChallenges, digest)) {
            throw new HisnError('AUTH_FAILED', 'تم استخدام تحدي الجهاز هذا مسبقاً (حماية ضد إعادة التشغيل Replay).');
        }
        // Fail closed on full persisted replay log BEFORE attempting to consume the active challenge.
        if (state.usedDeviceChallenges) {
            pruneUsedDeviceChallenges(state.usedDeviceChallenges, nowSec);
        }
        const matchesIssued = (issued) => {
            if (!issued || typeof issued !== 'object')
                return false;
            const meta = issued;
            return (meta.vaultId === state.vaultId &&
                meta.accountId === record.id &&
                meta.deviceId === proof.deviceId &&
                meta.challenge === proof.challenge &&
                typeof meta.expiresAt === 'number' &&
                Number.isSafeInteger(meta.expiresAt) &&
                meta.expiresAt === proof.expiresAt &&
                meta.expiresAt > nowSec);
        };
        const message = canonicalDeviceProofMessage(state.vaultId, record.id, proof.deviceId, proof.challenge, proof.expiresAt);
        const verifySig = () => {
            try {
                return ed25519.verify(sig, message, pubKey);
            }
            catch {
                return false;
            }
        };
        let predicateInvoked = false;
        let predicateAccepted = false;
        let sigFailed = false;
        let acceptedSnapshot = null;
        const consumed = this.challengeStore.consumeIf(digest, nowSec, (candidate) => {
            if (predicateInvoked) {
                return false;
            }
            predicateInvoked = true;
            if (!matchesIssued(candidate)) {
                return false;
            }
            if (!verifySig()) {
                sigFailed = true;
                return false;
            }
            predicateAccepted = true;
            acceptedSnapshot = {
                vaultId: candidate.vaultId,
                accountId: candidate.accountId,
                deviceId: candidate.deviceId,
                challenge: candidate.challenge,
                issuedAt: candidate.issuedAt,
                expiresAt: candidate.expiresAt,
            };
            return true;
        });
        if (sigFailed) {
            throw new HisnError('AUTH_FAILED', 'فشل التحقق من توقيع إثبات ملكية الجهاز.');
        }
        const verifiedSnapshot = acceptedSnapshot;
        if (!predicateInvoked ||
            !predicateAccepted ||
            !verifiedSnapshot ||
            !matchesIssued(consumed) ||
            consumed.vaultId !== verifiedSnapshot.vaultId ||
            consumed.accountId !== verifiedSnapshot.accountId ||
            consumed.deviceId !== verifiedSnapshot.deviceId ||
            consumed.challenge !== verifiedSnapshot.challenge ||
            consumed.expiresAt !== verifiedSnapshot.expiresAt) {
            throw new HisnError('AUTH_FAILED', 'تحدي إثبات ملكية الجهاز غير معروف أو مستخدم مسبقاً أو لا يطابق هذا الحساب/الجهاز.');
        }
        if (!state.usedDeviceChallenges) {
            state.usedDeviceChallenges = {};
        }
        pruneUsedDeviceChallenges(state.usedDeviceChallenges, nowSec);
        state.usedDeviceChallenges[digest] = proof.expiresAt;
        return proof.deviceId;
    }
    issueToken(state, record, payload, options) {
        const nowSec = Math.floor(Date.now() / 1000);
        const rawTtl = options?.ttlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
        if (typeof rawTtl !== 'number' || !Number.isFinite(rawTtl) || rawTtl <= 0) {
            throw new HisnError('INVALID_INPUT', 'مدة صلاحية رمز الجلسة (ttlSeconds) غير صالحة (يجب أن تكون عدداً موجباً ومحدوداً).');
        }
        const safeTtl = Math.min(Math.max(60, Math.floor(rawTtl)), 86400 * 7);
        const mfa = Boolean(options?.mfaVerified);
        const claims = {
            v: 1,
            iss: state.vaultId,
            jti: uuidV4(),
            sub: record.id,
            username: record.username,
            role: record.role,
            permissions: [...ROLE_PERMISSIONS[record.role]],
            tokenVersion: record.tokenVersion,
            iat: nowSec,
            exp: nowSec + safeTtl,
            mfa,
            ...(mfa ? { mfaAt: nowSec, mfaMethod: 'totp' } : {}),
            ...(options?.verifiedDeviceId ? { deviceId: options.verifiedDeviceId } : {}),
        };
        const bodyB64 = bytesToBase64Url(utf8ToBytes(JSON.stringify(claims)));
        const signingInput = utf8ToBytes(`hisn1.${bodyB64}`);
        const edSecret = base64UrlToBytes(payload.ed25519SecretKey);
        const pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
        try {
            const sigs = hybridSign(signingInput, edSecret, pqSecret);
            const token = `hisn1.${bodyB64}.${bytesToBase64Url(sigs.ed25519Sig)}.${bytesToBase64Url(sigs.mlDsa87Sig)}`;
            return { token, claims };
        }
        finally {
            zeroize(edSecret, pqSecret);
        }
    }
    parseAndValidate(token, expectedVaultId, nowSec, options) {
        const [, bodyB64, edSigB64, pqSigB64] = validateTokenFormat(token);
        let rawClaims;
        try {
            rawClaims = JSON.parse(bytesToUtf8(base64UrlToBytes(bodyB64)));
        }
        catch {
            throw new HisnError('TOKEN_INVALID', 'محتوى رمز الجلسة تالف.');
        }
        const claims = validateSessionClaims(rawClaims, expectedVaultId, nowSec, options);
        return { bodyB64, edSigB64, pqSigB64, claims };
    }
    verifyHybridSignatures(bodyB64, edSigB64, pqSigB64, record) {
        const signingInput = utf8ToBytes(`hisn1.${bodyB64}`);
        try {
            const verified = hybridVerify(signingInput, strictBase64UrlToBytes(edSigB64), strictBase64UrlToBytes(pqSigB64), strictBase64UrlToBytes(record.publicKeys.ed25519), strictBase64UrlToBytes(record.publicKeys.mlDsa87));
            return verified.ed25519 && verified.mlDsa87;
        }
        catch {
            return false;
        }
    }
}
