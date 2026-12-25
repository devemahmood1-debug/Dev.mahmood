/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { AccountRole, Permission, ROLE_PERMISSIONS } from './types.ts';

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

function matchesPattern(value: string | undefined, patterns: string[] | undefined): boolean {
  if (!patterns || patterns.length === 0) return true;
  if (!value) return false;
  return patterns.some((p) => {
    if (p === '*' || p === value) return true;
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
  private readonly policies = new Map<string, AbacPolicy>();

  addPolicy(policy: AbacPolicy): void {
    if (!policy.id || !policy.id.trim()) {
      throw new Error('Policy id is required.');
    }
    this.policies.set(policy.id, { ...policy });
  }

  removePolicy(policyId: string): boolean {
    return this.policies.delete(policyId);
  }

  listPolicies(): AbacPolicy[] {
    return [...this.policies.values()].map((p) => ({ ...p }));
  }

  clearPolicies(): void {
    this.policies.clear();
  }

  evaluate(request: AccessRequest): AccessDecision {
    const nowMs = request.nowMs ?? Date.now();
    let explicitAllow: AbacPolicy | null = null;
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

    const rolePerms = ROLE_PERMISSIONS[request.role] as readonly string[];
    if (rolePerms.includes(request.permission as Permission)) {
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
