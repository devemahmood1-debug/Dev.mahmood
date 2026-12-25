/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AuditEntry, AuditEventType, AuditVerificationResult, SignedAuditCheckpoint, VaultState } from './types.ts';
/**
 * Audit event types that MUST ALWAYS carry a valid hybrid signature (Ed25519 + ML-DSA-87).
 * Prevents attackers from setting `expectSig: false` and recomputing the SHA-512 hash chain.
 */
export declare const ALWAYS_SIGNED_AUDIT_TYPES: Set<AuditEventType>;
export declare function canonicalAuditContent(entry: Omit<AuditEntry, 'hash' | 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array;
export declare function canonicalCheckpointContent(cp: Omit<SignedAuditCheckpoint, 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array;
/**
 * Privacy-aware audit scrubber: prevents accidental logging of raw session tokens,
 * recovery keys, or bearer/password key-value pairs inside free-form audit detail strings.
 */
export declare function redactAuditDetail(detail: string): string;
export declare function getKnownSigningKeys(state: VaultState, actorId: string): {
    ed25519: string;
    mlDsa87: string;
} | null;
export declare function appendAuditEntry(state: VaultState, type: AuditEventType, actorId: string | null, detail: string, signer?: {
    ed25519Secret: Uint8Array;
    mlDsa87Secret: Uint8Array;
}): AuditEntry;
export declare function verifyAuditLogState(state: VaultState | null, externalCheckpoint?: SignedAuditCheckpoint): AuditVerificationResult;
export interface AuditExportReport {
    schema: 'hisn-audit-report/v1';
    generatedAt: string;
    vaultId: string;
    verification: AuditVerificationResult;
    checkpoint: SignedAuditCheckpoint | null;
    entryCount: number;
    entries: AuditEntry[];
}
export declare function buildAuditExportReport(state: VaultState, externalCheckpoint?: SignedAuditCheckpoint): AuditExportReport;
