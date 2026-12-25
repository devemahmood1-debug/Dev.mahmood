/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { base64UrlToBytes, bytesToBase64Url, constantTimeEqual, hybridSign, hybridVerify, sha512Base64Url, utf8ToBytes, } from './crypto.js';
/**
 * Audit event types that MUST ALWAYS carry a valid hybrid signature (Ed25519 + ML-DSA-87).
 * Prevents attackers from setting `expectSig: false` and recomputing the SHA-512 hash chain.
 */
export const ALWAYS_SIGNED_AUDIT_TYPES = new Set([
    'ACCOUNT_REGISTER',
    'LOGIN_SUCCESS',
    'PASSWORD_CHANGED',
    'ACCOUNT_RECOVERED',
    'ROLE_CHANGED',
    'SECRET_UPDATED',
    'SECRET_DELETED',
    'TOTP_ENABLED',
    'TOTP_DISABLED',
    'PQ_MESSAGE_UNSEALED',
    'ACCOUNT_DELETED',
]);
export function canonicalAuditContent(entry) {
    return utf8ToBytes(JSON.stringify([
        entry.index,
        entry.timestamp,
        entry.type,
        entry.actorId ?? '',
        entry.detail,
        entry.prevHash,
        entry.expectSig ? 1 : 0,
    ]));
}
export function canonicalCheckpointContent(cp) {
    return utf8ToBytes(JSON.stringify([cp.index, cp.length, cp.headHash, cp.signedCount, cp.signerId, cp.timestamp]));
}
/**
 * Privacy-aware audit scrubber: prevents accidental logging of raw session tokens,
 * recovery keys, or bearer/password key-value pairs inside free-form audit detail strings.
 */
export function redactAuditDetail(detail) {
    return detail
        .replace(/hisn1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[REDACTED_TOKEN]')
        .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+/g, '[REDACTED_TOKEN]')
        .replace(/HISN-[0-9A-F-]{20,}/gi, '[REDACTED_RECOVERY_KEY]')
        .replace(/(password|passwd|secret|totpSecret|privateKey|recoveryKey|apiKey|token|bearer|authorization|dek)=([^\s,;]+)/gi, '$1=[REDACTED]')
        .slice(0, 512);
}
export function getKnownSigningKeys(state, actorId) {
    const active = Object.values(state.accounts).find((a) => a.id === actorId);
    if (active) {
        return { ed25519: active.publicKeys.ed25519, mlDsa87: active.publicKeys.mlDsa87 };
    }
    const archived = state.archivedPublicKeys[actorId];
    if (archived) {
        return { ed25519: archived.ed25519, mlDsa87: archived.mlDsa87 };
    }
    if (state.rootOwnerId === actorId && state.rootOwnerPublicKeys) {
        return {
            ed25519: state.rootOwnerPublicKeys.ed25519,
            mlDsa87: state.rootOwnerPublicKeys.mlDsa87,
        };
    }
    return null;
}
export function appendAuditEntry(state, type, actorId, detail, signer) {
    const prevHash = state.auditLog.length === 0 ? 'GENESIS' : state.auditLog[state.auditLog.length - 1].hash;
    const expectSig = Boolean(signer) || ALWAYS_SIGNED_AUDIT_TYPES.has(type);
    const safeDetail = redactAuditDetail(detail);
    const base = {
        index: state.auditLog.length,
        timestamp: new Date().toISOString(),
        type,
        actorId,
        detail: safeDetail,
        prevHash,
        expectSig,
    };
    const hash = sha512Base64Url(canonicalAuditContent(base));
    const entry = { ...base, hash };
    if (signer && actorId) {
        const sigs = hybridSign(utf8ToBytes(hash), signer.ed25519Secret, signer.mlDsa87Secret);
        entry.ed25519Sig = bytesToBase64Url(sigs.ed25519Sig);
        entry.mlDsa87Sig = bytesToBase64Url(sigs.mlDsa87Sig);
        const signedCount = state.auditLog.filter((e) => e.expectSig && e.ed25519Sig && e.mlDsa87Sig).length + 1;
        const cpBase = {
            index: entry.index,
            length: state.auditLog.length + 1,
            headHash: hash,
            signedCount,
            signerId: actorId,
            timestamp: base.timestamp,
        };
        const cpSigs = hybridSign(canonicalCheckpointContent(cpBase), signer.ed25519Secret, signer.mlDsa87Secret);
        state.auditCheckpoint = {
            ...cpBase,
            ed25519Sig: bytesToBase64Url(cpSigs.ed25519Sig),
            mlDsa87Sig: bytesToBase64Url(cpSigs.mlDsa87Sig),
        };
    }
    state.auditLog.push(entry);
    state.updatedAt = base.timestamp;
    return entry;
}
export function verifyAuditLogState(state, externalCheckpoint) {
    if (!state) {
        return {
            valid: false,
            totalEntries: 0,
            signedEntries: 0,
            checkpointVerified: false,
            brokenAtIndex: null,
            reason: 'الخزنة غير مهيّأة.',
        };
    }
    let expectedPrev = 'GENESIS';
    let signedEntries = 0;
    for (let i = 0; i < state.auditLog.length; i++) {
        const entry = state.auditLog[i];
        if (entry.index !== i || entry.prevHash !== expectedPrev) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: i,
                reason: `انقطاع سلسلة الهاش عند السجل رقم ${i}.`,
            };
        }
        const recomputed = sha512Base64Url(canonicalAuditContent({
            index: entry.index,
            timestamp: entry.timestamp,
            type: entry.type,
            actorId: entry.actorId,
            detail: entry.detail,
            prevHash: entry.prevHash,
            expectSig: Boolean(entry.expectSig),
        }));
        if (!constantTimeEqual(utf8ToBytes(recomputed), utf8ToBytes(entry.hash))) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: i,
                reason: `تم تعديل محتوى السجل رقم ${i} (عدم تطابق SHA-512).`,
            };
        }
        const mustBeSigned = Boolean(entry.expectSig) || ALWAYS_SIGNED_AUDIT_TYPES.has(entry.type);
        if (mustBeSigned) {
            if (!entry.expectSig || !entry.ed25519Sig || !entry.mlDsa87Sig || !entry.actorId) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: i,
                    reason: `السجل الحساس رقم ${i} (${entry.type}) يجب أن يحمل توقيعاً هجيناً صالحاً (expectSig + Ed25519 + ML-DSA-87).`,
                };
            }
            const keys = getKnownSigningKeys(state, entry.actorId);
            if (!keys) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: i,
                    reason: `المفاتيح العامة لموقّع السجل رقم ${i} غير موجودة.`,
                };
            }
            const check = hybridVerify(utf8ToBytes(entry.hash), base64UrlToBytes(entry.ed25519Sig), base64UrlToBytes(entry.mlDsa87Sig), base64UrlToBytes(keys.ed25519), base64UrlToBytes(keys.mlDsa87));
            if (!check.ed25519 || !check.mlDsa87) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: i,
                    reason: `توقيع هجين غير صالح (Ed25519 + ML-DSA-87) عند السجل رقم ${i}.`,
                };
            }
            signedEntries += 1;
        }
        expectedPrev = entry.hash;
    }
    const requiresCheckpoint = Object.keys(state.accounts).length > 0 || state.rootOwnerId !== null || signedEntries > 0;
    if (requiresCheckpoint && !state.auditCheckpoint) {
        return {
            valid: false,
            totalEntries: state.auditLog.length,
            signedEntries,
            checkpointVerified: false,
            brokenAtIndex: 0,
            reason: 'نقطة التثبيت الموقّعة (auditCheckpoint) مفقودة — يُرفض السجل لمنع التزوير.',
        };
    }
    const checkpointsToVerify = [];
    if (state.auditCheckpoint)
        checkpointsToVerify.push(state.auditCheckpoint);
    if (externalCheckpoint)
        checkpointsToVerify.push(externalCheckpoint);
    let checkpointVerified = false;
    for (const cp of checkpointsToVerify) {
        const signerKeys = getKnownSigningKeys(state, cp.signerId);
        if (!signerKeys) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: cp.index,
                reason: 'مفاتيح موقّع نقطة التثبيت (Audit Checkpoint) غير موجودة.',
            };
        }
        const cpOk = hybridVerify(canonicalCheckpointContent({
            index: cp.index,
            length: cp.length,
            headHash: cp.headHash,
            signedCount: cp.signedCount,
            signerId: cp.signerId,
            timestamp: cp.timestamp,
        }), base64UrlToBytes(cp.ed25519Sig), base64UrlToBytes(cp.mlDsa87Sig), base64UrlToBytes(signerKeys.ed25519), base64UrlToBytes(signerKeys.mlDsa87));
        if (!cpOk.ed25519 || !cpOk.mlDsa87) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: cp.index,
                reason: 'فشل التحقق من التوقيع الهجين لنقطة تثبيت سجل التدقيق.',
            };
        }
        if (state.auditLog.length < cp.length || cp.index >= state.auditLog.length) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: cp.index,
                reason: 'تم قصّ أو حذف آخر سجلات التدقيق بعد نقطة التثبيت الموقّعة.',
            };
        }
        if (!constantTimeEqual(utf8ToBytes(state.auditLog[cp.index].hash), utf8ToBytes(cp.headHash))) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: cp.index,
                reason: `تمت إعادة كتابة تاريخ السجل قبل السجل رقم ${cp.index}.`,
            };
        }
        const signedUpToCp = state.auditLog
            .slice(0, cp.index + 1)
            .filter((e) => e.expectSig && e.ed25519Sig && e.mlDsa87Sig).length;
        if (signedUpToCp < cp.signedCount) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: cp.index,
                reason: 'تم تجريد بعض سجلات التدقيق من تواقيعها مقارنةً بنقطة التثبيت.',
            };
        }
        checkpointVerified = true;
    }
    return {
        valid: true,
        totalEntries: state.auditLog.length,
        signedEntries,
        checkpointVerified,
        brokenAtIndex: null,
        reason: null,
    };
}
export function buildAuditExportReport(state, externalCheckpoint) {
    return {
        schema: 'hisn-audit-report/v1',
        generatedAt: new Date().toISOString(),
        vaultId: state.vaultId,
        verification: verifyAuditLogState(state, externalCheckpoint),
        checkpoint: state.auditCheckpoint ? { ...state.auditCheckpoint } : null,
        entryCount: state.auditLog.length,
        entries: state.auditLog.map((e) => ({ ...e })),
    };
}
