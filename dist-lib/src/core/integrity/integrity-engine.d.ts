/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Integrity Engine.
 */
import { SignedAuditCheckpoint, VaultIntegrityResult, VaultState } from '../types.ts';
export declare class IntegrityEngine {
    verify(state: VaultState | null, manifestCheck: {
        valid: boolean;
        reason: string | null;
    }, pin: {
        rootFp: string | null;
        pinnedMatch: boolean | null;
    }, externalCheckpoint?: SignedAuditCheckpoint, policyCheck?: {
        valid: boolean;
        reason: string | null;
    }): VaultIntegrityResult;
}
