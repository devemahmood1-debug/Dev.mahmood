/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Authorization Policy Engine (RBAC + ABAC).
 *
 * Evaluation order (strictly enforced):
 * 1. Explicit Deny Overrides: any active `deny` policy matching subject + permission + resource + action
 *    (+ device/mfa when specified on the deny rule) immediately returns `DENY`.
 * 2. Scoped ABAC Allow Policies: any active `allow` policy whose target (role/account/username/permission/
 *    resource/action) matches the request is collected.
 *    - If at least one matching `allow` policy satisfies ALL its constraints (`deviceIds`, `requireMfa`),
 *      then:
 *        - If `requireOwnerApproval === true`, returns `{ status: 'PENDING_OWNER_APPROVAL', allowed: false, requiresOwnerApproval: true }`.
 *        - Otherwise returns `{ status: 'ALLOW', allowed: true, requiresOwnerApproval: false }`.
 *    - If one or more scoped `allow` policies matched the request target and NONE satisfied their constraints
 *      (e.g. wrong device or missing MFA), returns `DENY` immediately — NEVER falls back to RBAC!
 * 3. Built-in RBAC Fallback: ONLY when NO scoped `allow` policy targeted the request at all, checks
 *    `ROLE_PERMISSIONS[request.role]`.
 * 4. Strict Default Deny: otherwise returns `{ status: 'DENY', allowed: false }`.
 *
 * Immutability guarantee:
 * Every policy is strictly validated and deep-cloned on `addPolicy()` and `listPolicies()` so callers
 * can never mutate stored rules after insertion.
 */
import { AccountRole } from '../types.ts';
export type PolicyEffect = 'allow' | 'deny';
export type AccessDecisionStatus = 'ALLOW' | 'DENY' | 'PENDING_OWNER_APPROVAL';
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
    /** Optional trusted device filter (must match verified token deviceId claim) */
    deviceIds?: string[];
    /** Requires MFA/TOTP-verified session claim (`claims.mfa === true`) */
    requireMfa?: boolean;
    /** Optional ISO expiry timestamp for temporary grants */
    expiresAt?: string;
    /** Blocks execution with `PENDING_OWNER_APPROVAL` until a signed single-use owner approval token is presented */
    requireOwnerApproval?: boolean;
}
export interface AccessRequest {
    accountId: string;
    username: string;
    role: AccountRole;
    permission: string;
    resource?: string;
    action?: string;
    /** Must come from verified SessionClaims.deviceId — NEVER directly from caller request body */
    deviceId?: string;
    /** Must come from verified SessionClaims.mfa === true — NEVER directly from caller request body */
    mfaAuthenticated?: boolean;
    nowMs?: number;
}
export type AccessEffectSource = 'explicit-deny' | 'abac-allow' | 'abac-constraint-failed' | 'owner-approval-required' | 'rbac' | 'default-deny';
export interface AccessDecision {
    status: AccessDecisionStatus;
    allowed: boolean;
    reason: string;
    matchedPolicyId: string | null;
    requiresOwnerApproval: boolean;
    effectSource?: AccessEffectSource;
}
export declare class PolicyEngine {
    private readonly policies;
    addPolicy(policy: AbacPolicy): void;
    removePolicy(policyId: string): boolean;
    listPolicies(): AbacPolicy[];
    clearPolicies(): void;
    evaluate(request: AccessRequest): AccessDecision;
}
