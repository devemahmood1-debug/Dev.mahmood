/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { KdfProfileId, VaultIntegrityResult, VaultState } from './types.ts';
import { MAX_REVOKED_TOKENS } from './validation.ts';

export interface SecurityHealthReport {
  schema: 'hisn-health-report/v1';
  generatedAt: string;
  vaultId: string | null;
  vaultSchema: string | null;
  integrity: VaultIntegrityResult;
  accounts: {
    total: number;
    byRole: Record<string, number>;
    totpHintEnabled: number;
    currentlyLocked: number;
    kdfDistribution: Record<KdfProfileId, number>;
  };
  sessions: {
    revokedTokenCount: number;
    revokedTokenLimit: number;
  };
  audit: {
    totalEntries: number;
    hasCheckpoint: boolean;
    anchored: boolean;
    latestCheckpointIndex: number | null;
    unanchoredTailCount: number;
  };
  recommendations: string[];
}

/**
 * Generates a secret-free Security Health Report suitable for export or UI diagnostics.
 * Never exposes passwords, recovery keys, encrypted payloads, or key-wrap salts/verifiers.
 */
export function buildSecurityHealthReport(
  state: VaultState | null,
  integrity: VaultIntegrityResult,
  nowMs: number = Date.now(),
): SecurityHealthReport {
  const byRole: Record<string, number> = { owner: 0, admin: 0, member: 0, viewer: 0 };
  const kdfDistribution: Record<KdfProfileId, number> = { interactive: 0, standard: 0, paranoid: 0 };
  let totpHintEnabled = 0;
  let currentlyLocked = 0;

  const accounts = state ? Object.values(state.accounts) : [];
  for (const acc of accounts) {
    if (Object.hasOwn(byRole, acc.role)) {
      byRole[acc.role] += 1;
    }
    if (acc.totp.enabled) totpHintEnabled += 1;
    if (acc.lockedUntil && Date.parse(acc.lockedUntil) > nowMs) currentlyLocked += 1;
    if (Object.hasOwn(kdfDistribution, acc.passwordWrap.kdf.profile)) {
      kdfDistribution[acc.passwordWrap.kdf.profile] += 1;
    }
  }

  const recommendations: string[] = [];
  if (!integrity.valid) {
    recommendations.push('تحذير: فحص نزاهة الخزنة فشل. راجع تفاصيل issues فوراً قبل الوثوق بأي جلسة.');
  }
  if (integrity.pinnedMatch === null && accounts.length > 0) {
    recommendations.push('ثبّت rootFingerprint خارج ملف الخزنة (expectedRootFingerprint) لكشف استبدال الملف بالكامل.');
  }
  if (integrity.manifestVersion !== null && integrity.manifestVersion >= 1) {
    recommendations.push(`احفظ minManifestVersion=${integrity.manifestVersion} خارج الخزنة لمنع هجمات الإرجاع (rollback).`);
  }
  if (kdfDistribution.interactive > 0) {
    recommendations.push('توجد حسابات تستخدم ملف KDF التفاعلي (16 MiB)؛ يُوصى بالترقية إلى standard (64 MiB) للاستخدام الحقيقي.');
  }
  if (integrity.auditValid && integrity.unanchoredTailCount > 0) {
    recommendations.push(
      `يوجد ${integrity.unanchoredTailCount} سجل تدقيق غير مثبّت بعد آخر نقطة تثبيت موقّعة؛ نفّذ createAuditCheckpoint() لتثبيت الذيل.`,
    );
  }
  if (accounts.length > 0 && totpHintEnabled < accounts.length) {
    recommendations.push('فعّل المصادقة الثنائية (TOTP) للحسابات غير المحمية بعامل ثانٍ.');
  }

  return {
    schema: 'hisn-health-report/v1',
    generatedAt: new Date(nowMs).toISOString(),
    vaultId: state?.vaultId ?? null,
    vaultSchema: state?.schema ?? null,
    integrity,
    accounts: {
      total: accounts.length,
      byRole,
      totpHintEnabled,
      currentlyLocked,
      kdfDistribution,
    },
    sessions: {
      revokedTokenCount: state ? Object.keys(state.revokedTokenIds).length : 0,
      revokedTokenLimit: MAX_REVOKED_TOKENS,
    },
    audit: {
      totalEntries: state?.auditLog.length ?? 0,
      hasCheckpoint: Boolean(state?.auditCheckpoint),
      anchored: integrity.anchored,
      latestCheckpointIndex: integrity.latestCheckpointIndex,
      unanchoredTailCount: integrity.unanchoredTailCount,
    },
    recommendations,
  };
}
