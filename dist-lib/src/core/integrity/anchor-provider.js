/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Host-injectable External Trust Anchor Provider interface & in-memory reference
 * implementation.
 *
 * Security model:
 *   An attacker who can modify the primary vault store (e.g., IndexedDB or vault.json)
 *   must NOT be able to tamper with, clear, or roll back the external trust anchors.
 *   Production hosts should implement `ExternalTrustAnchorProvider` backed by an
 *   independent trust store (OS keychain, HSM/TPM, signed remote transparency log,
 *   or out-of-band pinned file). Same-origin browser `localStorage` is NOT independent.
 */
import { HisnError } from '../types.js';
export function mergeTrustAnchorSnapshots(current, next) {
    if (current?.expectedRootFingerprint &&
        next.expectedRootFingerprint &&
        current.expectedRootFingerprint !== next.expectedRootFingerprint) {
        throw new HisnError('CRYPTO_INTEGRITY', 'بصمة المالك الجذري الجديدة لا تطابق البصمة المثبتة مسبقاً في مرساة الثقة الخارجية.');
    }
    if (next.minManifestVersion !== undefined &&
        (!Number.isSafeInteger(next.minManifestVersion) || next.minManifestVersion < 1)) {
        throw new HisnError('INVALID_INPUT', 'قيمة minManifestVersion يجب أن تكون عدداً صحيحاً موجباً (>= 1).');
    }
    if (current?.minManifestVersion !== undefined &&
        next.minManifestVersion !== undefined &&
        next.minManifestVersion < current.minManifestVersion) {
        throw new HisnError('CRYPTO_INTEGRITY', 'تم رفض إرجاع إصدار المانيفست المثبت (minManifestVersion rollback).');
    }
    if (next.externalCheckpoint !== undefined) {
        const cp = next.externalCheckpoint;
        if (!cp ||
            typeof cp !== 'object' ||
            !Number.isSafeInteger(cp.length) ||
            cp.length < 1 ||
            typeof cp.headHash !== 'string' ||
            !cp.headHash) {
            throw new HisnError('INVALID_INPUT', 'نقطة تثبيت سجل التدقيق الخارجية غير صالحة.');
        }
        if (current?.externalCheckpoint && cp.length < current.externalCheckpoint.length) {
            throw new HisnError('CRYPTO_INTEGRITY', 'تم رفض إرجاع نقطة تثبيت سجل التدقيق الخارجية (checkpoint rollback).');
        }
    }
    const merged = {
        updatedAt: new Date().toISOString(),
    };
    const rootFp = current?.expectedRootFingerprint ?? next.expectedRootFingerprint;
    if (rootFp)
        merged.expectedRootFingerprint = rootFp;
    const minVer = current?.minManifestVersion !== undefined && next.minManifestVersion !== undefined
        ? Math.max(current.minManifestVersion, next.minManifestVersion)
        : (next.minManifestVersion ?? current?.minManifestVersion);
    if (minVer !== undefined)
        merged.minManifestVersion = minVer;
    const checkpoint = current?.externalCheckpoint && next.externalCheckpoint
        ? next.externalCheckpoint.length >= current.externalCheckpoint.length
            ? next.externalCheckpoint
            : current.externalCheckpoint
        : (next.externalCheckpoint ?? current?.externalCheckpoint);
    if (checkpoint)
        merged.externalCheckpoint = checkpoint;
    return merged;
}
/**
 * Process-local in-memory reference provider for tests and host wrappers that
 * supply anchors out-of-band. Marked `isIndependent: false` because it lives in
 * the same process memory as the caller.
 */
export class InMemoryTrustAnchorProvider {
    id = 'memory-reference';
    isIndependent = false;
    snapshot = null;
    constructor(initial) {
        if (initial) {
            this.snapshot = mergeTrustAnchorSnapshots(null, initial);
        }
    }
    async load() {
        return this.snapshot ? JSON.parse(JSON.stringify(this.snapshot)) : null;
    }
    async commit(next) {
        const merged = mergeTrustAnchorSnapshots(this.snapshot, next);
        this.snapshot = JSON.parse(JSON.stringify(merged));
        return JSON.parse(JSON.stringify(merged));
    }
}
export function classifyTrustAnchorStatus(input) {
    if (input.anchorError)
        return 'anchor-unavailable';
    if (input.anchorVerificationFailed || !input.vaultValid)
        return 'anchor-verification-failed';
    if (input.hasAnchor && input.vaultAnchored && input.isIndependent)
        return 'anchored';
    return 'unanchored';
}
