/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Integrity Engine.
 */

import { verifyAuditLogState, verifyRevocationConsistency } from '../audit/audit-engine.ts';
import { SignedAuditCheckpoint, VaultIntegrityResult, VaultState } from '../types.ts';

export class IntegrityEngine {
  verify(
    state: VaultState | null,
    manifestCheck: { valid: boolean; reason: string | null },
    pin: { rootFp: string | null; pinnedMatch: boolean | null },
    externalCheckpoint?: SignedAuditCheckpoint,
    policyCheck?: { valid: boolean; reason: string | null },
  ): VaultIntegrityResult {
    if (!state) {
      return {
        valid: false,
        rootFingerprint: null,
        manifestVersion: null,
        pinnedMatch: null,
        manifestValid: false,
        auditValid: false,
        anchored: false,
        latestCheckpointIndex: null,
        unanchoredTailCount: 0,
        warnings: [],
        issues: ['الخزنة غير مهيّأة.'],
      };
    }
    const issues: string[] = [];
    const warnings: string[] = [];
    if (!manifestCheck.valid && manifestCheck.reason) issues.push(manifestCheck.reason);
    if (policyCheck && !policyCheck.valid && policyCheck.reason) issues.push(policyCheck.reason);

    const audit = verifyAuditLogState(state, externalCheckpoint);
    if (!audit.valid && audit.reason) issues.push(audit.reason);

    const revCheck = verifyRevocationConsistency(state);
    if (!revCheck.valid && revCheck.reason) issues.push(revCheck.reason);

    const latestCheckpointIndex = audit.latestCheckpointIndex ?? null;
    const unanchoredTailCount = audit.unanchoredTailCount ?? state.auditLog.length;
    const auditValid = audit.valid && revCheck.valid;
    const anchored = auditValid && audit.checkpointVerified && unanchoredTailCount === 0;

    if (auditValid && unanchoredTailCount > 0) {
      warnings.push(
        `سلسلة التدقيق صالحة لكن يوجد ذيل غير مثبّت (${unanchoredTailCount} سجل/سجلات بعد آخر نقطة تثبيت موقّعة). أنشئ نقطة تثبيت جديدة عبر createAuditCheckpoint() لتغطية الذيل.`,
      );
    }

    const policyValid = policyCheck ? policyCheck.valid : true;

    return {
      valid: manifestCheck.valid && auditValid && policyValid,
      rootFingerprint: pin.rootFp,
      manifestVersion: state.manifest?.version ?? null,
      pinnedMatch: pin.pinnedMatch,
      manifestValid: manifestCheck.valid,
      auditValid,
      anchored,
      latestCheckpointIndex,
      unanchoredTailCount,
      warnings,
      issues,
    };
  }
}
