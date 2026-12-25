/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Permission & Owner Approval Engine.
 * Signs and verifies single-use hybrid-signed (`Ed25519 + ML-DSA-87`) OwnerApprovalTokens
 * strictly bound to vaultId, requesterId, permission, resource, action, and short expiry.
 */
import { OwnerApprovalToken, VaultState } from '../types.ts';
import { AccessDecision, AccessRequest, PolicyEngine } from './policy-engine.ts';
export declare const MAX_OWNER_APPROVAL_TTL_SECONDS = 900;
export declare function canonicalApprovalContent(token: Omit<OwnerApprovalToken, 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array;
export declare class PermissionEngine {
    readonly policy: PolicyEngine;
    constructor(policy?: PolicyEngine);
    evaluate(request: AccessRequest): AccessDecision;
    issueOwnerApproval(state: VaultState, ownerId: string, ownerSecrets: {
        ed25519Secret: Uint8Array;
        mlDsa87Secret: Uint8Array;
    }, binding: {
        requesterId: string;
        permission: string;
        resource?: string;
        action?: string;
        ttlSeconds?: number;
    }, nowSec?: number): OwnerApprovalToken;
    verifyAndConsumeOwnerApproval(state: VaultState, approval: unknown, expected: {
        requesterId: string;
        permission: string;
        resource?: string;
        action?: string;
    }, nowSec?: number): OwnerApprovalToken;
}
