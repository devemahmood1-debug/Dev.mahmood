/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Audit Engine:
 * - Mandatory hybrid signatures on all security-critical events (including TOKEN_REVOKED, approvals, devices)
 * - JSON-aware & free-form secret redaction on both write and export
 * - Cross-check detecting deletion of unexpired revoked JTIs from `revokedTokenIds`
 */
import { AuditEntry, AuditEventType, AuditVerificationResult, SignedAuditCheckpoint, VaultState } from '../types.ts';
export declare const ALWAYS_SIGNED_AUDIT_TYPES: ReadonlySet<AuditEventType>;
/**
 * Structure-aware + free-text audit detail scrubber.
 * Note: Redaction is defense-in-depth only — callers must still avoid passing secrets to audit logs.
 */
export declare function redactAuditDetail(detail: string): string;
export declare function canonicalAuditContent(entry: Omit<AuditEntry, 'hash' | 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array;
export declare function canonicalCheckpointContent(cp: Omit<SignedAuditCheckpoint, 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array;
export declare function getKnownSigningKeys(state: VaultState, actorId: string): {
    ed25519: string;
    mlDsa87: string;
} | null;
export declare function appendAuditEntry(state: VaultState, type: AuditEventType, actorId: string | null, detail: string, signer?: {
    ed25519Secret: Uint8Array;
    mlDsa87Secret: Uint8Array;
}): AuditEntry;
/**
 * Explicitly creates and stores a hybrid-signed checkpoint anchoring the entire
 * current audit log (`unanchoredTailCount === 0`), typically after unsigned events
 * such as failed logins, exports, or unsigned sealed messages.
 */
export declare function createSignedAuditCheckpoint(state: VaultState, signerId: string, signer: {
    ed25519Secret: Uint8Array;
    mlDsa87Secret: Uint8Array;
}): SignedAuditCheckpoint;
/**
 * Cross-checks signed `TOKEN_REVOKED` audit entries against `state.revokedTokenIds`.
 * Detects if an attacker deletes an unexpired JTI from `revokedTokenIds` while keeping the audit entry.
 */
export declare function verifyRevocationConsistency(state: VaultState, nowSec?: number): {
    valid: boolean;
    reason: string | null;
};
export declare function verifyAuditLogState(state: VaultState | null, externalCheckpoint?: SignedAuditCheckpoint): AuditVerificationResult;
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
export declare function buildAuditExportReport(state: VaultState, externalCheckpoint?: SignedAuditCheckpoint): AuditExportReport;
