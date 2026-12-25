/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Permission & Owner Approval Engine.
 * Signs and verifies single-use hybrid-signed (`Ed25519 + ML-DSA-87`) OwnerApprovalTokens
 * strictly bound to vaultId, requesterId, permission, resource, action, and short expiry.
 */

import {
  base64UrlToBytes,
  bytesToBase64Url,
  hybridSign,
  hybridVerify,
  utf8ToBytes,
  uuidV4,
} from '../crypto.ts';
import { HisnError, OwnerApprovalToken, VaultState } from '../types.ts';
import { CRYPTO_KEY_LENGTHS, pruneUsedApprovals } from '../validation.ts';
import { verifyAuditLogState } from '../audit/audit-engine.ts';
import { AccessDecision, AccessRequest, PolicyEngine } from './policy-engine.ts';

export const MAX_OWNER_APPROVAL_TTL_SECONDS = 900; // 15 minutes max

const APPROVAL_KEYS = new Set([
  'schema',
  'approvalId',
  'vaultId',
  'ownerId',
  'requesterId',
  'permission',
  'resource',
  'action',
  'iat',
  'exp',
  'ed25519Sig',
  'mlDsa87Sig',
]);

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function canonicalApprovalContent(
  token: Omit<OwnerApprovalToken, 'ed25519Sig' | 'mlDsa87Sig'>,
): Uint8Array {
  return utf8ToBytes(
    JSON.stringify([
      token.schema,
      token.approvalId,
      token.vaultId,
      token.ownerId,
      token.requesterId,
      token.permission,
      token.resource ?? '',
      token.action ?? '',
      token.iat,
      token.exp,
    ]),
  );
}

export class PermissionEngine {
  constructor(public readonly policy: PolicyEngine = new PolicyEngine()) {}

  evaluate(request: AccessRequest): AccessDecision {
    return this.policy.evaluate(request);
  }

  issueOwnerApproval(
    state: VaultState,
    ownerId: string,
    ownerSecrets: { ed25519Secret: Uint8Array; mlDsa87Secret: Uint8Array },
    binding: {
      requesterId: string;
      permission: string;
      resource?: string;
      action?: string;
      ttlSeconds?: number;
    },
    nowSec: number = Math.floor(Date.now() / 1000),
  ): OwnerApprovalToken {
    if (ownerId !== state.rootOwnerId) {
      throw new HisnError('FORBIDDEN', 'فقط المالك الجذري للخزنة يمكنه إصدار موافقات العمليات.');
    }
    const ttl = Math.min(Math.max(30, Math.floor(binding.ttlSeconds ?? 300)), MAX_OWNER_APPROVAL_TTL_SECONDS);
    const base: Omit<OwnerApprovalToken, 'ed25519Sig' | 'mlDsa87Sig'> = {
      schema: 'hisn-approval/v1',
      approvalId: uuidV4(),
      vaultId: state.vaultId,
      ownerId,
      requesterId: binding.requesterId,
      permission: binding.permission,
      ...(binding.resource !== undefined ? { resource: binding.resource } : {}),
      ...(binding.action !== undefined ? { action: binding.action } : {}),
      iat: nowSec,
      exp: nowSec + ttl,
    };
    const sigs = hybridSign(canonicalApprovalContent(base), ownerSecrets.ed25519Secret, ownerSecrets.mlDsa87Secret);
    return {
      ...base,
      ed25519Sig: bytesToBase64Url(sigs.ed25519Sig),
      mlDsa87Sig: bytesToBase64Url(sigs.mlDsa87Sig),
    };
  }

  verifyAndConsumeOwnerApproval(
    state: VaultState,
    approval: unknown,
    expected: {
      requesterId: string;
      permission: string;
      resource?: string;
      action?: string;
    },
    nowSec: number = Math.floor(Date.now() / 1000),
  ): OwnerApprovalToken {
    if (!approval || typeof approval !== 'object' || Array.isArray(approval)) {
      throw new HisnError('APPROVAL_REQUIRED', 'موافقة المالك الموقّعة مطلوبة لإتمام هذه العملية.');
    }
    const rec = approval as Record<string, unknown>;
    for (const k of Object.keys(rec)) {
      if (!APPROVAL_KEYS.has(k)) {
        throw new HisnError('FORBIDDEN', `حقل غير مسموح داخل موافقة المالك: ${k}`);
      }
    }
    if (
      rec.schema !== 'hisn-approval/v1' ||
      typeof rec.approvalId !== 'string' ||
      rec.approvalId.length !== 36 ||
      !UUID_PATTERN.test(rec.approvalId) ||
      rec.vaultId !== state.vaultId ||
      !state.rootOwnerId ||
      rec.ownerId !== state.rootOwnerId ||
      typeof rec.requesterId !== 'string' ||
      rec.requesterId !== expected.requesterId ||
      typeof rec.permission !== 'string' ||
      rec.permission !== expected.permission ||
      (rec.resource ?? undefined) !== (expected.resource ?? undefined) ||
      (rec.action ?? undefined) !== (expected.action ?? undefined) ||
      typeof rec.iat !== 'number' ||
      typeof rec.exp !== 'number' ||
      !Number.isInteger(rec.iat) ||
      !Number.isInteger(rec.exp) ||
      rec.exp <= rec.iat ||
      rec.exp - rec.iat > MAX_OWNER_APPROVAL_TTL_SECONDS ||
      rec.iat > nowSec + 60 ||
      rec.exp <= nowSec ||
      typeof rec.ed25519Sig !== 'string' ||
      typeof rec.mlDsa87Sig !== 'string'
    ) {
      throw new HisnError('FORBIDDEN', 'موافقة المالك غير صالحة أو منتهية أو لا تطابق العملية المطلوبة.');
    }

    if (!state.rootOwnerPublicKeys) {
      throw new HisnError('CRYPTO_INTEGRITY', 'المفاتيح العامة للمالك الجذري مفقودة للتحقق من الموافقة.');
    }

    if (
      rec.ed25519Sig.length !== Math.ceil(CRYPTO_KEY_LENGTHS.ed25519Signature * 4 / 3) ||
      rec.mlDsa87Sig.length !== Math.ceil(CRYPTO_KEY_LENGTHS.mlDsa87Signature * 4 / 3) ||
      !/^[A-Za-z0-9_-]+$/.test(rec.ed25519Sig) ||
      !/^[A-Za-z0-9_-]+$/.test(rec.mlDsa87Sig)
    ) {
      throw new HisnError('FORBIDDEN', 'أطوال أو ترميز تواقيع موافقة المالك غير صالح.');
    }
    const edSig = base64UrlToBytes(rec.ed25519Sig);
    const pqSig = base64UrlToBytes(rec.mlDsa87Sig);
    if (
      edSig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature ||
      pqSig.length !== CRYPTO_KEY_LENGTHS.mlDsa87Signature
    ) {
      throw new HisnError('FORBIDDEN', 'أطوال تواقيع موافقة المالك غير صالحة.');
    }

    const ok = hybridVerify(
      canonicalApprovalContent({
        schema: 'hisn-approval/v1',
        approvalId: rec.approvalId,
        vaultId: rec.vaultId,
        ownerId: rec.ownerId,
        requesterId: rec.requesterId,
        permission: rec.permission,
        ...(rec.resource !== undefined ? { resource: rec.resource as string } : {}),
        ...(rec.action !== undefined ? { action: rec.action as string } : {}),
        iat: rec.iat,
        exp: rec.exp,
      }),
      edSig,
      pqSig,
      base64UrlToBytes(state.rootOwnerPublicKeys.ed25519),
      base64UrlToBytes(state.rootOwnerPublicKeys.mlDsa87),
    );
    if (!ok.ed25519 || !ok.mlDsa87) {
      throw new HisnError('FORBIDDEN', 'فشل التحقق من التوقيع الهجين لموافقة المالك.');
    }

    const auditCheck = verifyAuditLogState(state);
    if (!auditCheck.valid) {
      throw new HisnError('CRYPTO_INTEGRITY', `تعذر استهلاك موافقة المالك لأن سجل التدقيق غير سليم: ${auditCheck.reason ?? 'unknown'}`);
    }
    const alreadyUsedInSignedAudit = state.auditLog.some(
      (entry) =>
        entry.type === 'OWNER_APPROVAL_USED' &&
        entry.detail.includes(`approvalId=${rec.approvalId}`),
    );
    if (alreadyUsedInSignedAudit) {
      throw new HisnError('FORBIDDEN', 'تم استهلاك موافقة المالك وفق سجل التدقيق الموقّع ولا يمكن إعادة استخدامها.');
    }
    if (!state.usedApprovalIds) {
      state.usedApprovalIds = {};
    }
    if (Object.hasOwn(state.usedApprovalIds, rec.approvalId)) {
      throw new HisnError('FORBIDDEN', 'تم استخدام موافقة المالك هذه مسبقاً ولا يمكن إعادة استخدامها.');
    }
    pruneUsedApprovals(state.usedApprovalIds, nowSec);
    state.usedApprovalIds[rec.approvalId] = rec.exp;

    return approval as OwnerApprovalToken;
  }
}
