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
import { SignedAuditCheckpoint } from '../types.ts';
export type ExternalTrustAnchorStatus = 'anchored' | 'unanchored' | 'anchor-unavailable' | 'anchor-verification-failed';
export interface ExternalTrustAnchorSnapshot {
    expectedRootFingerprint?: string;
    minManifestVersion?: number;
    externalCheckpoint?: SignedAuditCheckpoint;
    updatedAt: string;
}
export interface ExternalTrustAnchorProvider {
    /** Human-readable provider identifier (e.g. 'memory-reference', 'demo-localstorage-untrusted'). */
    readonly id: string;
    /** True ONLY when the backing store is architecturally independent from the primary vault storage. */
    readonly isIndependent: boolean;
    /** Load current trust anchor snapshot, or null if none is pinned yet. Throw if store is unavailable/corrupted. */
    load(): Promise<ExternalTrustAnchorSnapshot | null>;
    /**
     * Atomically merge & persist updated trust anchors while enforcing:
     * - immutable `expectedRootFingerprint` (throws CRYPTO_INTEGRITY on mismatch),
     * - strictly monotonic `minManifestVersion` (never downgrades),
     * - strictly non-downgrading `externalCheckpoint.length` (never rolls back).
     */
    commit(next: Partial<ExternalTrustAnchorSnapshot>): Promise<ExternalTrustAnchorSnapshot>;
}
export declare function mergeTrustAnchorSnapshots(current: ExternalTrustAnchorSnapshot | null, next: Partial<ExternalTrustAnchorSnapshot>): ExternalTrustAnchorSnapshot;
/**
 * Process-local in-memory reference provider for tests and host wrappers that
 * supply anchors out-of-band. Marked `isIndependent: false` because it lives in
 * the same process memory as the caller.
 */
export declare class InMemoryTrustAnchorProvider implements ExternalTrustAnchorProvider {
    readonly id = "memory-reference";
    readonly isIndependent = false;
    private snapshot;
    constructor(initial?: ExternalTrustAnchorSnapshot | null);
    load(): Promise<ExternalTrustAnchorSnapshot | null>;
    commit(next: Partial<ExternalTrustAnchorSnapshot>): Promise<ExternalTrustAnchorSnapshot>;
}
export declare function classifyTrustAnchorStatus(input: {
    anchorError: boolean;
    anchorVerificationFailed: boolean;
    hasAnchor: boolean;
    isIndependent: boolean;
    vaultAnchored: boolean;
    vaultValid: boolean;
}): ExternalTrustAnchorStatus;
