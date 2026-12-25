/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AccountRole } from './types.ts';
export type PolicyEffect = 'allow' | 'deny';
export interface AbacPolicy {
    id: string;
    description?: string;
    effect: PolicyEffect;
    /** Optional role filter */
    roles?: AccountRole[];
    /** Optional explicit account id filter */
    accountIds?: string[];
    /** Optional explicit username filter */
    usernames?: string[];
    /** Matches built-in or custom permission strings (supports trailing wildcard e.g. 'vault:*') */
    permissions?: string[];
    /** Optional resource filter (e.g. 'vault:finance', supports trailing wildcard) */
    resources?: string[];
    /** Optional action filter (e.g. 'read', 'write', 'delete') */
    actions?: string[];
    /** Optional trusted device filter */
    deviceIds?: string[];
    /** Requires MFA/TOTP-authenticated session */
    requireMfa?: boolean;
    /** Optional ISO expiry timestamp for temporary grants */
    expiresAt?: string;
    /** Signals host app that owner re-approval is required for sensitive operations */
    requireOwnerApproval?: boolean;
}
export interface AccessRequest {
    accountId: string;
    username: string;
    role: AccountRole;
    permission: string;
    resource?: string;
    action?: string;
    deviceId?: string;
    mfaAuthenticated?: boolean;
    nowMs?: number;
}
export interface AccessDecision {
    allowed: boolean;
    reason: string;
    matchedPolicyId: string | null;
    requiresOwnerApproval: boolean;
}
/**
 * HISN 2.0 Authorization Engine (RBAC + ABAC, strict Default Deny).
 * Evaluates built-in RBAC role permissions alongside custom host-supplied ABAC policies.
 * Any matching `deny` policy overrides `allow` policies and RBAC defaults.
 */
export declare class PolicyEngine {
    private readonly policies;
    addPolicy(policy: AbacPolicy): void;
    removePolicy(policyId: string): boolean;
    listPolicies(): AbacPolicy[];
    clearPolicies(): void;
    evaluate(request: AccessRequest): AccessDecision;
}
