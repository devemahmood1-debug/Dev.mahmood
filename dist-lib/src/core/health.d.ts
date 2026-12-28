/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { KdfProfileId, VaultIntegrityResult, VaultState } from './types.ts';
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
export declare function buildSecurityHealthReport(state: VaultState | null, integrity: VaultIntegrityResult, nowMs?: number): SecurityHealthReport;
