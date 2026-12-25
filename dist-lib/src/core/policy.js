/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { ROLE_PERMISSIONS } from './types.js';
function matchesPattern(value, patterns) {
    if (!patterns || patterns.length === 0)
        return true;
    if (!value)
        return false;
    return patterns.some((p) => {
        if (p === '*' || p === value)
            return true;
        if (p.endsWith('*')) {
            return value.startsWith(p.slice(0, -1));
        }
        return false;
    });
}
/**
 * HISN 2.0 Authorization Engine (RBAC + ABAC, strict Default Deny).
 * Evaluates built-in RBAC role permissions alongside custom host-supplied ABAC policies.
 * Any matching `deny` policy overrides `allow` policies and RBAC defaults.
 */
export class PolicyEngine {
    policies = new Map();
    addPolicy(policy) {
        if (!policy.id || !policy.id.trim()) {
            throw new Error('Policy id is required.');
        }
        this.policies.set(policy.id, { ...policy });
    }
    removePolicy(policyId) {
        return this.policies.delete(policyId);
    }
    listPolicies() {
        return [...this.policies.values()].map((p) => ({ ...p }));
    }
    clearPolicies() {
        this.policies.clear();
    }
    evaluate(request) {
        const nowMs = request.nowMs ?? Date.now();
        let explicitAllow = null;
        let ownerApprovalRequired = false;
        for (const policy of this.policies.values()) {
            if (policy.expiresAt && Date.parse(policy.expiresAt) <= nowMs) {
                continue;
            }
            if (policy.roles && policy.roles.length > 0 && !policy.roles.includes(request.role)) {
                continue;
            }
            if (policy.accountIds && policy.accountIds.length > 0 && !policy.accountIds.includes(request.accountId)) {
                continue;
            }
            if (policy.usernames && policy.usernames.length > 0 && !policy.usernames.includes(request.username)) {
                continue;
            }
            if (!matchesPattern(request.permission, policy.permissions)) {
                continue;
            }
            if (!matchesPattern(request.resource, policy.resources)) {
                continue;
            }
            if (!matchesPattern(request.action, policy.actions)) {
                continue;
            }
            if (policy.deviceIds && policy.deviceIds.length > 0) {
                if (!request.deviceId || !policy.deviceIds.includes(request.deviceId)) {
                    continue;
                }
            }
            if (policy.requireMfa === true && !request.mfaAuthenticated) {
                if (policy.effect === 'allow') {
                    return {
                        allowed: false,
                        reason: `السياسة (${policy.id}) تتطلب مصادقة ثنائية (MFA/TOTP) لإتمام العملية.`,
                        matchedPolicyId: policy.id,
                        requiresOwnerApproval: Boolean(policy.requireOwnerApproval),
                    };
                }
                continue;
            }
            if (policy.effect === 'deny') {
                return {
                    allowed: false,
                    reason: `مرفوض بموجب سياسة المنع (${policy.id}).`,
                    matchedPolicyId: policy.id,
                    requiresOwnerApproval: Boolean(policy.requireOwnerApproval),
                };
            }
            explicitAllow = policy;
            if (policy.requireOwnerApproval) {
                ownerApprovalRequired = true;
            }
        }
        if (explicitAllow) {
            return {
                allowed: true,
                reason: `مسموح بموجب السياسة (${explicitAllow.id}).`,
                matchedPolicyId: explicitAllow.id,
                requiresOwnerApproval: ownerApprovalRequired,
            };
        }
        const rolePerms = ROLE_PERMISSIONS[request.role];
        if (rolePerms.includes(request.permission)) {
            return {
                allowed: true,
                reason: `مسموح عبر صلاحيات الدور (${request.role}).`,
                matchedPolicyId: null,
                requiresOwnerApproval: false,
            };
        }
        // Strict Default Deny
        return {
            allowed: false,
            reason: `مرفوض افتراضياً (Default Deny): الحساب لا يملك الصلاحية (${request.permission}).`,
            matchedPolicyId: null,
            requiresOwnerApproval: false,
        };
    }
}
