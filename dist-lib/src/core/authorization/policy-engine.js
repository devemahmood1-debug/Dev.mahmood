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
import { sha512Base64Url, utf8ToBytes } from '../crypto.js';
import { HisnError, ROLE_PERMISSIONS, } from '../types.js';
const ALLOWED_POLICY_KEYS = new Set([
    'id',
    'description',
    'effect',
    'roles',
    'accountIds',
    'usernames',
    'permissions',
    'resources',
    'actions',
    'deviceIds',
    'requireMfa',
    'expiresAt',
    'requireOwnerApproval',
]);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_ROLES = new Set(['owner', 'admin', 'member', 'viewer']);
function cloneStringArray(value, field, allowTrailingWildcard = false) {
    if (value === undefined)
        return undefined;
    if (!Array.isArray(value) ||
        value.length === 0 ||
        value.length > 256 ||
        !value.every((v) => typeof v === 'string' && v.trim().length > 0 && v.length <= 128)) {
        throw new HisnError('INVALID_INPUT', `حقل السياسة (${field}) يجب أن يكون مصفوفة نصوص غير فارغة.`);
    }
    return value.map((v) => {
        const trimmed = v.trim();
        if (allowTrailingWildcard) {
            const starIdx = trimmed.indexOf('*');
            if (starIdx !== -1 && starIdx !== trimmed.length - 1) {
                throw new HisnError('INVALID_INPUT', `النجمة (*) في حقل السياسة (${field}) مسموحة فقط في نهاية النمط.`);
            }
        }
        return trimmed;
    });
}
export function validateAndClonePolicy(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new HisnError('INVALID_INPUT', 'تعريف السياسة يجب أن يكون كائناً صالحاً.');
    }
    for (const key of Object.keys(raw)) {
        if (FORBIDDEN_KEYS.has(key) || !ALLOWED_POLICY_KEYS.has(key)) {
            throw new HisnError('INVALID_INPUT', `حقل غير مسموح داخل السياسة: ${key}`);
        }
    }
    if (typeof raw.id !== 'string' || !raw.id.trim() || raw.id.length > 128) {
        throw new HisnError('INVALID_INPUT', 'معرّف السياسة (id) مطلوب وصالح.');
    }
    if (raw.effect !== 'allow' && raw.effect !== 'deny') {
        throw new HisnError('INVALID_INPUT', 'قيمة effect يجب أن تكون allow أو deny.');
    }
    if (raw.description !== undefined && (typeof raw.description !== 'string' || raw.description.length > 512)) {
        throw new HisnError('INVALID_INPUT', 'وصف السياسة غير صالح.');
    }
    if (raw.expiresAt !== undefined &&
        (typeof raw.expiresAt !== 'string' ||
            !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(raw.expiresAt) ||
            !Number.isFinite(Date.parse(raw.expiresAt)))) {
        throw new HisnError('INVALID_INPUT', 'تاريخ انتهاء السياسة (expiresAt) يجب أن يكون بصيغة ISO-8601 صالحة.');
    }
    if (raw.requireMfa !== undefined && typeof raw.requireMfa !== 'boolean') {
        throw new HisnError('INVALID_INPUT', 'قيمة requireMfa يجب أن تكون boolean.');
    }
    if (raw.requireOwnerApproval !== undefined && typeof raw.requireOwnerApproval !== 'boolean') {
        throw new HisnError('INVALID_INPUT', 'قيمة requireOwnerApproval يجب أن تكون boolean.');
    }
    const roles = cloneStringArray(raw.roles, 'roles');
    if (roles && !roles.every((r) => VALID_ROLES.has(r))) {
        throw new HisnError('INVALID_INPUT', 'تم تمرير دور غير صالح داخل السياسة.');
    }
    const cloned = {
        id: raw.id.trim(),
        effect: raw.effect,
        ...(raw.description !== undefined ? { description: raw.description } : {}),
        ...(roles ? { roles: Object.freeze(roles) } : {}),
        ...(raw.accountIds !== undefined ? { accountIds: Object.freeze(cloneStringArray(raw.accountIds, 'accountIds')) } : {}),
        ...(raw.usernames !== undefined ? { usernames: Object.freeze(cloneStringArray(raw.usernames, 'usernames')) } : {}),
        ...(raw.permissions !== undefined ? { permissions: Object.freeze(cloneStringArray(raw.permissions, 'permissions', true)) } : {}),
        ...(raw.resources !== undefined ? { resources: Object.freeze(cloneStringArray(raw.resources, 'resources', true)) } : {}),
        ...(raw.actions !== undefined ? { actions: Object.freeze(cloneStringArray(raw.actions, 'actions', true)) } : {}),
        ...(raw.deviceIds !== undefined ? { deviceIds: Object.freeze(cloneStringArray(raw.deviceIds, 'deviceIds')) } : {}),
        ...(raw.requireMfa !== undefined ? { requireMfa: raw.requireMfa } : {}),
        ...(raw.expiresAt !== undefined ? { expiresAt: raw.expiresAt } : {}),
        ...(raw.requireOwnerApproval !== undefined ? { requireOwnerApproval: raw.requireOwnerApproval } : {}),
    };
    return Object.freeze(cloned);
}
function clonePolicyForExport(p) {
    return {
        id: p.id,
        effect: p.effect,
        ...(p.description !== undefined ? { description: p.description } : {}),
        ...(p.roles ? { roles: [...p.roles] } : {}),
        ...(p.accountIds ? { accountIds: [...p.accountIds] } : {}),
        ...(p.usernames ? { usernames: [...p.usernames] } : {}),
        ...(p.permissions ? { permissions: [...p.permissions] } : {}),
        ...(p.resources ? { resources: [...p.resources] } : {}),
        ...(p.actions ? { actions: [...p.actions] } : {}),
        ...(p.deviceIds ? { deviceIds: [...p.deviceIds] } : {}),
        ...(p.requireMfa !== undefined ? { requireMfa: p.requireMfa } : {}),
        ...(p.expiresAt !== undefined ? { expiresAt: p.expiresAt } : {}),
        ...(p.requireOwnerApproval !== undefined ? { requireOwnerApproval: p.requireOwnerApproval } : {}),
    };
}
function matchesPattern(value, patterns) {
    if (patterns === undefined)
        return true;
    if (patterns.length === 0)
        return false;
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
function matchesPolicyTarget(policy, request) {
    if (policy.roles !== undefined) {
        if (policy.roles.length === 0 || !policy.roles.includes(request.role))
            return false;
    }
    if (policy.accountIds !== undefined) {
        if (policy.accountIds.length === 0 || !policy.accountIds.includes(request.accountId))
            return false;
    }
    if (policy.usernames !== undefined) {
        if (policy.usernames.length === 0 || !policy.usernames.includes(request.username))
            return false;
    }
    if (!matchesPattern(request.permission, policy.permissions)) {
        return false;
    }
    if (!matchesPattern(request.resource, policy.resources)) {
        return false;
    }
    if (!matchesPattern(request.action, policy.actions)) {
        return false;
    }
    return true;
}
function canonicalizePolicyValue(value) {
    if (Array.isArray(value)) {
        return value.map(canonicalizePolicyValue);
    }
    if (value && typeof value === 'object') {
        const out = {};
        for (const key of Object.keys(value).sort()) {
            const v = value[key];
            if (v !== undefined) {
                out[key] = canonicalizePolicyValue(v);
            }
        }
        return out;
    }
    return value;
}
/**
 * Computes a deterministic SHA-512 Base64URL digest over a sorted, canonicalized
 * representation of an ABAC policy set.
 */
export function computePolicyConfigHash(policies) {
    const sorted = [...policies]
        .map((p) => canonicalizePolicyValue(clonePolicyForExport(p)))
        .sort((a, b) => {
        const ai = String(a.id ?? '');
        const bi = String(b.id ?? '');
        return ai < bi ? -1 : ai > bi ? 1 : 0;
    });
    return sha512Base64Url(utf8ToBytes(JSON.stringify(sorted)));
}
export class PolicyEngine {
    policies = new Map();
    addPolicy(policy) {
        const validated = validateAndClonePolicy(policy);
        this.policies.set(validated.id, validated);
    }
    removePolicy(policyId) {
        return this.policies.delete(policyId);
    }
    listPolicies() {
        return [...this.policies.values()].map(clonePolicyForExport);
    }
    replacePolicies(policies) {
        const next = new Map();
        for (const p of policies) {
            const validated = validateAndClonePolicy(p);
            if (next.has(validated.id)) {
                throw new HisnError('INVALID_INPUT', `معرّف السياسة مكرر داخل قائمة السياسات: ${validated.id}`);
            }
            next.set(validated.id, validated);
        }
        this.policies.clear();
        for (const [k, v] of next) {
            this.policies.set(k, v);
        }
    }
    exportPolicySnapshot(version, updatedAt = new Date().toISOString()) {
        const list = this.listPolicies().sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
        return {
            v: 1,
            version,
            hash: computePolicyConfigHash(list),
            updatedAt,
            policies: list,
        };
    }
    clearPolicies() {
        this.policies.clear();
    }
    evaluate(request) {
        const nowMs = request.nowMs ?? Date.now();
        if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < 0) {
            throw new HisnError('INVALID_INPUT', 'طابع الوقت الحالي (nowMs) غير صالح لتقييم السياسات.');
        }
        const activePolicies = [...this.policies.values()].filter((p) => !p.expiresAt || Date.parse(p.expiresAt) > nowMs);
        // Step 1: Explicit Deny Overrides
        for (const policy of activePolicies) {
            if (policy.effect !== 'deny')
                continue;
            if (!matchesPolicyTarget(policy, request))
                continue;
            if (policy.deviceIds && policy.deviceIds.length > 0) {
                if (!request.deviceId || !policy.deviceIds.includes(request.deviceId))
                    continue;
            }
            if (policy.requireMfa === true && !request.mfaAuthenticated)
                continue;
            return {
                status: 'DENY',
                allowed: false,
                reason: `مرفوض بموجب سياسة المنع (${policy.id}).`,
                matchedPolicyId: policy.id,
                requiresOwnerApproval: false,
                effectSource: 'explicit-deny',
            };
        }
        // Step 2: Scoped ABAC Allow Policies (prevents RBAC fallback when ABAC constrains the target!)
        // Evaluation is strictly deterministic and order-independent:
        // - Policies are sorted by `id` before matching.
        // - Among all matching allow policies that satisfy their constraints, ANY rule with
        //   `requireOwnerApproval === true` takes precedence over rules without approval
        //   so a broad allow rule can NEVER bypass a more specific approval requirement.
        const targetedAllows = activePolicies
            .filter((p) => p.effect === 'allow' && matchesPolicyTarget(p, request))
            .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
        if (targetedAllows.length > 0) {
            const satisfiedAllows = [];
            let firstFailureReason = '';
            let firstFailurePolicyId = null;
            for (const policy of targetedAllows) {
                if (policy.deviceIds && policy.deviceIds.length > 0) {
                    if (!request.deviceId || !policy.deviceIds.includes(request.deviceId)) {
                        if (!firstFailureReason) {
                            firstFailureReason = `السياسة (${policy.id}) تقصر هذه العملية على جهاز موثوق مسجّل ومُثبَت.`;
                            firstFailurePolicyId = policy.id;
                        }
                        continue;
                    }
                }
                if (policy.requireMfa === true && !request.mfaAuthenticated) {
                    if (!firstFailureReason) {
                        firstFailureReason = `السياسة (${policy.id}) تتطلب جلسة موثقة بمصادقة ثنائية (MFA/TOTP).`;
                        firstFailurePolicyId = policy.id;
                    }
                    continue;
                }
                satisfiedAllows.push(policy);
            }
            if (satisfiedAllows.length === 0) {
                return {
                    status: 'DENY',
                    allowed: false,
                    reason: firstFailureReason || 'مرفوض لعدم استيفاء قيود سياسات ABAC.',
                    matchedPolicyId: firstFailurePolicyId,
                    requiresOwnerApproval: false,
                    effectSource: 'abac-constraint-failed',
                };
            }
            // Owner-approval-wins precedence (independent of insertion/storage order)
            const approvalPolicy = satisfiedAllows.find((p) => p.requireOwnerApproval === true);
            if (approvalPolicy) {
                return {
                    status: 'PENDING_OWNER_APPROVAL',
                    allowed: false,
                    reason: `العملية معلّقة وتتطلب موافقة موقّعة من المالك الجذري بموجب السياسة (${approvalPolicy.id}).`,
                    matchedPolicyId: approvalPolicy.id,
                    requiresOwnerApproval: true,
                    effectSource: 'owner-approval-required',
                };
            }
            const satisfied = satisfiedAllows[0];
            return {
                status: 'ALLOW',
                allowed: true,
                reason: `مسموح بموجب السياسة (${satisfied.id}).`,
                matchedPolicyId: satisfied.id,
                requiresOwnerApproval: false,
                effectSource: 'abac-allow',
            };
        }
        // Step 3: Built-in RBAC Fallback (only when NO scoped ABAC allow policy targeted this request)
        const rolePerms = ROLE_PERMISSIONS[request.role];
        if (rolePerms.includes(request.permission)) {
            return {
                status: 'ALLOW',
                allowed: true,
                reason: `مسموح عبر صلاحيات الدور (${request.role}).`,
                matchedPolicyId: null,
                requiresOwnerApproval: false,
                effectSource: 'rbac',
            };
        }
        // Step 4: Strict Default Deny
        return {
            status: 'DENY',
            allowed: false,
            reason: `مرفوض افتراضياً (Default Deny): الحساب لا يملك الصلاحية (${request.permission}).`,
            matchedPolicyId: null,
            requiresOwnerApproval: false,
            effectSource: 'default-deny',
        };
    }
}
