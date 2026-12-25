/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Audit Engine:
 * - Mandatory hybrid signatures on all security-critical events (including TOKEN_REVOKED, approvals, devices)
 * - JSON-aware & free-form secret redaction on both write and export
 * - Cross-check detecting deletion of unexpired revoked JTIs from `revokedTokenIds`
 */

import {
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqual,
  hybridSign,
  hybridVerify,
  sha512Base64Url,
  utf8ToBytes,
} from '../crypto.ts';
import {
  AuditEntry,
  AuditEventType,
  AuditVerificationResult,
  SignedAuditCheckpoint,
  VaultState,
} from '../types.ts';
import { CRYPTO_KEY_LENGTHS, MAX_AUDIT_ENTRIES } from '../validation.ts';

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function hasBase64UrlLength(value: unknown, byteLength: number): value is string {
  return (
    typeof value === 'string' &&
    value.length === Math.ceil((byteLength * 4) / 3) &&
    BASE64URL_PATTERN.test(value)
  );
}

function isValidCheckpointShape(value: unknown): value is SignedAuditCheckpoint {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const cp = value as Record<string, unknown>;
  return (
    Number.isInteger(cp.index) &&
    Number.isInteger(cp.length) &&
    Number.isInteger(cp.signedCount) &&
    (cp.index as number) >= 0 &&
    (cp.length as number) === (cp.index as number) + 1 &&
    (cp.length as number) <= MAX_AUDIT_ENTRIES &&
    (cp.signedCount as number) >= 0 &&
    (cp.signedCount as number) <= (cp.length as number) &&
    typeof cp.headHash === 'string' &&
    hasBase64UrlLength(cp.headHash, 64) &&
    typeof cp.signerId === 'string' &&
    cp.signerId.length === 36 &&
    UUID_V4_PATTERN.test(cp.signerId) &&
    typeof cp.timestamp === 'string' &&
    cp.timestamp.length <= 64 &&
    Number.isFinite(Date.parse(cp.timestamp)) &&
    hasBase64UrlLength(cp.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature) &&
    hasBase64UrlLength(cp.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature)
  );
}

export const ALWAYS_SIGNED_AUDIT_TYPES = new Set<AuditEventType>([
  'ACCOUNT_REGISTER',
  'LOGIN_SUCCESS',
  'TOKEN_REVOKED',
  'PASSWORD_CHANGED',
  'ACCOUNT_RECOVERED',
  'ROLE_CHANGED',
  'SECRET_UPDATED',
  'SECRET_DELETED',
  'TOTP_ENABLED',
  'TOTP_DISABLED',
  'PQ_MESSAGE_UNSEALED',
  'ACCOUNT_DELETED',
  'OWNER_APPROVAL_ISSUED',
  'OWNER_APPROVAL_USED',
  'OWNER_APPROVAL_DENIED',
  'DEVICE_REGISTERED',
  'DEVICE_REVOKED',
]);

const SENSITIVE_FIELD_NAMES = new Set([
  'password',
  'passwd',
  'pwd',
  'passphrase',
  'secret',
  'totp',
  'totpsecret',
  'privatekey',
  'ed25519secretkey',
  'mldsa87secretkey',
  'x25519secretkey',
  'mlkem1024secretkey',
  'edsecret',
  'pqsecret',
  'recoverykey',
  'apikey',
  'api_key',
  'token',
  'sessiontoken',
  'accesstoken',
  'refreshtoken',
  'bearer',
  'authorization',
  'dek',
  'authverifier',
  'verifier',
  'seed',
]);

function scrubObjectRecursive(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[REDACTED_DEPTH]';
  if (Array.isArray(value)) {
    return value.map((item) => scrubObjectRecursive(item, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_FIELD_NAMES.has(k.toLowerCase())) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = scrubObjectRecursive(v, depth + 1);
      }
    }
    return out;
  }
  if (typeof value === 'string') {
    return scrubFreeText(value);
  }
  return value;
}

function scrubFreeText(text: string): string {
  return text
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/hisn1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[REDACTED_TOKEN]')
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+/g, '[REDACTED_TOKEN]')
    .replace(/HISN-[0-9A-F-]{20,}/gi, '[REDACTED_RECOVERY_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(
      /(["']?(?:password|passwd|pwd|passphrase|secret|totpSecret|totp|privateKey|recoveryKey|apiKey|api_key|token|sessionToken|accessToken|refreshToken|bearer|authorization|dek|authVerifier|verifier|seed)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)/gi,
      '$1[REDACTED]',
    );
}

/**
 * Structure-aware + free-text audit detail scrubber.
 * Note: Redaction is defense-in-depth only — callers must still avoid passing secrets to audit logs.
 */
export function redactAuditDetail(detail: string): string {
  const trimmed = String(detail ?? '').trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return JSON.stringify(scrubObjectRecursive(parsed)).slice(0, 512);
    } catch {
      // Fall through to regex redaction for malformed JSON fragments
    }
  }
  return scrubFreeText(trimmed).slice(0, 512);
}

export function canonicalAuditContent(entry: Omit<AuditEntry, 'hash' | 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array {
  return utf8ToBytes(
    JSON.stringify([
      entry.index,
      entry.timestamp,
      entry.type,
      entry.actorId ?? '',
      entry.detail,
      entry.prevHash,
      entry.expectSig ? 1 : 0,
    ]),
  );
}

export function canonicalCheckpointContent(cp: Omit<SignedAuditCheckpoint, 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array {
  return utf8ToBytes(JSON.stringify([cp.index, cp.length, cp.headHash, cp.signedCount, cp.signerId, cp.timestamp]));
}

export function getKnownSigningKeys(
  state: VaultState,
  actorId: string,
): { ed25519: string; mlDsa87: string } | null {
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

export function appendAuditEntry(
  state: VaultState,
  type: AuditEventType,
  actorId: string | null,
  detail: string,
  signer?: { ed25519Secret: Uint8Array; mlDsa87Secret: Uint8Array },
): AuditEntry {
  const prevHash = state.auditLog.length === 0 ? 'GENESIS' : state.auditLog[state.auditLog.length - 1].hash;
  const expectSig = Boolean(signer) || ALWAYS_SIGNED_AUDIT_TYPES.has(type);
  const safeDetail = redactAuditDetail(detail);
  const base: Omit<AuditEntry, 'hash' | 'ed25519Sig' | 'mlDsa87Sig'> = {
    index: state.auditLog.length,
    timestamp: new Date().toISOString(),
    type,
    actorId,
    detail: safeDetail,
    prevHash,
    expectSig,
  };
  const hash = sha512Base64Url(canonicalAuditContent(base));
  const entry: AuditEntry = { ...base, hash };

  if (signer && actorId) {
    const sigs = hybridSign(utf8ToBytes(hash), signer.ed25519Secret, signer.mlDsa87Secret);
    entry.ed25519Sig = bytesToBase64Url(sigs.ed25519Sig);
    entry.mlDsa87Sig = bytesToBase64Url(sigs.mlDsa87Sig);

    const signedCount = state.auditLog.filter((e) => e.expectSig && e.ed25519Sig && e.mlDsa87Sig).length + 1;
    const cpBase: Omit<SignedAuditCheckpoint, 'ed25519Sig' | 'mlDsa87Sig'> = {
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

/**
 * Cross-checks signed `TOKEN_REVOKED` audit entries against `state.revokedTokenIds`.
 * Detects if an attacker deletes an unexpired JTI from `revokedTokenIds` while keeping the audit entry.
 */
export function verifyRevocationConsistency(
  state: VaultState,
  nowSec: number = Math.floor(Date.now() / 1000),
): { valid: boolean; reason: string | null } {
  const jtiExpRegex = /jti=([0-9a-f-]{36})\s+exp=(\d+)/i;
  for (const entry of state.auditLog) {
    if (entry.type !== 'TOKEN_REVOKED') continue;
    const m = jtiExpRegex.exec(entry.detail);
    if (!m) continue;
    const jti = m[1];
    const exp = Number(m[2]);
    if (Number.isInteger(exp) && exp > nowSec) {
      if (!Object.hasOwn(state.revokedTokenIds, jti) || state.revokedTokenIds[jti] < exp) {
        return {
          valid: false,
          reason: `تم حذف أو تقصير سجل إبطال رمز جلسة غير منتهي (${jti.slice(0, 8)}) مقارنةً بسجل التدقيق الموقّع.`,
        };
      }
    }
  }
  return { valid: true, reason: null };
}

export function verifyAuditLogState(
  state: VaultState | null,
  externalCheckpoint?: SignedAuditCheckpoint,
): AuditVerificationResult {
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

  if (state.auditCheckpoint && !isValidCheckpointShape(state.auditCheckpoint)) {
    return {
      valid: false,
      totalEntries: state.auditLog.length,
      signedEntries: 0,
      checkpointVerified: false,
      brokenAtIndex: null,
      reason: 'بنية نقطة التثبيت الداخلية غير صالحة أو تحتوي تواقيع بأحجام غير مقبولة.',
    };
  }
  if (externalCheckpoint && !isValidCheckpointShape(externalCheckpoint)) {
    return {
      valid: false,
      totalEntries: state.auditLog.length,
      signedEntries: 0,
      checkpointVerified: false,
      brokenAtIndex: null,
      reason: 'نقطة التثبيت الخارجية غير صالحة أو تحتوي تواقيع بأحجام غير مقبولة.',
    };
  }

  let expectedPrev = 'GENESIS';
  let signedEntries = 0;

  for (let i = 0; i < state.auditLog.length; i++) {
    const entry = state.auditLog[i];
    if (!entry || typeof entry !== 'object') {
      return {
        valid: false,
        totalEntries: state.auditLog.length,
        signedEntries,
        checkpointVerified: false,
        brokenAtIndex: i,
        reason: `السجل رقم ${i} تالف أو فارغ.`,
      };
    }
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
    const recomputed = sha512Base64Url(
      canonicalAuditContent({
        index: entry.index,
        timestamp: entry.timestamp,
        type: entry.type,
        actorId: entry.actorId,
        detail: entry.detail,
        prevHash: entry.prevHash,
        expectSig: Boolean(entry.expectSig),
      }),
    );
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
      if (
        !entry.expectSig ||
        !entry.actorId ||
        !hasBase64UrlLength(entry.ed25519Sig, CRYPTO_KEY_LENGTHS.ed25519Signature) ||
        !hasBase64UrlLength(entry.mlDsa87Sig, CRYPTO_KEY_LENGTHS.mlDsa87Signature)
      ) {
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
      const check = hybridVerify(
        utf8ToBytes(entry.hash),
        base64UrlToBytes(entry.ed25519Sig),
        base64UrlToBytes(entry.mlDsa87Sig),
        base64UrlToBytes(keys.ed25519),
        base64UrlToBytes(keys.mlDsa87),
      );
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

  const requiresCheckpoint =
    Object.keys(state.accounts).length > 0 || state.rootOwnerId !== null || signedEntries > 0;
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

  const checkpointsToVerify: SignedAuditCheckpoint[] = [];
  if (state.auditCheckpoint) checkpointsToVerify.push(state.auditCheckpoint);
  if (externalCheckpoint) checkpointsToVerify.push(externalCheckpoint);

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
    const cpOk = hybridVerify(
      canonicalCheckpointContent({
        index: cp.index,
        length: cp.length,
        headHash: cp.headHash,
        signedCount: cp.signedCount,
        signerId: cp.signerId,
        timestamp: cp.timestamp,
      }),
      base64UrlToBytes(cp.ed25519Sig),
      base64UrlToBytes(cp.mlDsa87Sig),
      base64UrlToBytes(signerKeys.ed25519),
      base64UrlToBytes(signerKeys.mlDsa87),
    );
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

export interface AuditExportReport {
  schema: 'hisn-audit-report/v1';
  generatedAt: string;
  vaultId: string;
  detailRedactedOnExport: boolean;
  verification: AuditVerificationResult;
  checkpoint: SignedAuditCheckpoint | null;
  entryCount: number;
  entries: AuditEntry[];
}

export function buildAuditExportReport(
  state: VaultState,
  externalCheckpoint?: SignedAuditCheckpoint,
): AuditExportReport {
  let detailRedactedOnExport = false;
  const entries = state.auditLog.map((e) => {
    const clean = redactAuditDetail(e.detail);
    if (clean !== e.detail) detailRedactedOnExport = true;
    return { ...e, detail: clean };
  });
  return {
    schema: 'hisn-audit-report/v1',
    generatedAt: new Date().toISOString(),
    vaultId: state.vaultId,
    detailRedactedOnExport,
    verification: verifyAuditLogState(state, externalCheckpoint),
    checkpoint: state.auditCheckpoint ? { ...state.auditCheckpoint } : null,
    entryCount: entries.length,
    entries,
  };
}
