/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Integrity Engine.
 */
import { verifyAuditLogState, verifyRevocationConsistency } from '../audit/audit-engine.js';
export class IntegrityEngine {
    verify(state, manifestCheck, pin, externalCheckpoint) {
        if (!state) {
            return {
                valid: false,
                rootFingerprint: null,
                manifestVersion: null,
                pinnedMatch: null,
                manifestValid: false,
                auditValid: false,
                issues: ['الخزنة غير مهيّأة.'],
            };
        }
        const issues = [];
        if (!manifestCheck.valid && manifestCheck.reason)
            issues.push(manifestCheck.reason);
        const audit = verifyAuditLogState(state, externalCheckpoint);
        if (!audit.valid && audit.reason)
            issues.push(audit.reason);
        const revCheck = verifyRevocationConsistency(state);
        if (!revCheck.valid && revCheck.reason)
            issues.push(revCheck.reason);
        return {
            valid: manifestCheck.valid && audit.valid && revCheck.valid,
            rootFingerprint: pin.rootFp,
            manifestVersion: state.manifest?.version ?? null,
            pinnedMatch: pin.pinnedMatch,
            manifestValid: manifestCheck.valid,
            auditValid: audit.valid && revCheck.valid,
            issues,
        };
    }
}
