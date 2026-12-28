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

import { HisnError, SignedAuditCheckpoint } from '../types.ts';

export type ExternalTrustAnchorStatus =
  | 'anchored'
  | 'unanchored'
  | 'anchor-unavailable'
  | 'anchor-verification-failed';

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

export function mergeTrustAnchorSnapshots(
  current: ExternalTrustAnchorSnapshot | null,
  next: Partial<ExternalTrustAnchorSnapshot>,
): ExternalTrustAnchorSnapshot {
  if (
    current?.expectedRootFingerprint &&
    next.expectedRootFingerprint &&
    current.expectedRootFingerprint !== next.expectedRootFingerprint
  ) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      'بصمة المالك الجذري الجديدة لا تطابق البصمة المثبتة مسبقاً في مرساة الثقة الخارجية.',
    );
  }

  if (
    next.minManifestVersion !== undefined &&
    (!Number.isSafeInteger(next.minManifestVersion) || next.minManifestVersion < 1)
  ) {
    throw new HisnError('INVALID_INPUT', 'قيمة minManifestVersion يجب أن تكون عدداً صحيحاً موجباً (>= 1).');
  }

  if (
    current?.minManifestVersion !== undefined &&
    next.minManifestVersion !== undefined &&
    next.minManifestVersion < current.minManifestVersion
  ) {
    throw new HisnError(
      'CRYPTO_INTEGRITY',
      'تم رفض إرجاع إصدار المانيفست المثبت (minManifestVersion rollback).',
    );
  }

  if (next.externalCheckpoint !== undefined) {
    const cp = next.externalCheckpoint;
    if (
      !cp ||
      typeof cp !== 'object' ||
      !Number.isSafeInteger(cp.length) ||
      cp.length < 1 ||
      typeof cp.headHash !== 'string' ||
      !cp.headHash
    ) {
      throw new HisnError('INVALID_INPUT', 'نقطة تثبيت سجل التدقيق الخارجية غير صالحة.');
    }
    if (current?.externalCheckpoint && cp.length < current.externalCheckpoint.length) {
      throw new HisnError(
        'CRYPTO_INTEGRITY',
        'تم رفض إرجاع نقطة تثبيت سجل التدقيق الخارجية (checkpoint rollback).',
      );
    }
  }

  const merged: ExternalTrustAnchorSnapshot = {
    updatedAt: new Date().toISOString(),
  };

  const rootFp = current?.expectedRootFingerprint ?? next.expectedRootFingerprint;
  if (rootFp) merged.expectedRootFingerprint = rootFp;

  const minVer =
    current?.minManifestVersion !== undefined && next.minManifestVersion !== undefined
      ? Math.max(current.minManifestVersion, next.minManifestVersion)
      : (next.minManifestVersion ?? current?.minManifestVersion);
  if (minVer !== undefined) merged.minManifestVersion = minVer;

  const checkpoint =
    current?.externalCheckpoint && next.externalCheckpoint
      ? next.externalCheckpoint.length >= current.externalCheckpoint.length
        ? next.externalCheckpoint
        : current.externalCheckpoint
      : (next.externalCheckpoint ?? current?.externalCheckpoint);
  if (checkpoint) merged.externalCheckpoint = checkpoint;

  return merged;
}

/**
 * Process-local in-memory reference provider for tests and host wrappers that
 * supply anchors out-of-band. Marked `isIndependent: false` because it lives in
 * the same process memory as the caller.
 */
export class InMemoryTrustAnchorProvider implements ExternalTrustAnchorProvider {
  public readonly id = 'memory-reference';
  public readonly isIndependent = false;
  private snapshot: ExternalTrustAnchorSnapshot | null = null;

  constructor(initial?: ExternalTrustAnchorSnapshot | null) {
    if (initial) {
      this.snapshot = mergeTrustAnchorSnapshots(null, initial);
    }
  }

  async load(): Promise<ExternalTrustAnchorSnapshot | null> {
    return this.snapshot ? (JSON.parse(JSON.stringify(this.snapshot)) as ExternalTrustAnchorSnapshot) : null;
  }

  async commit(next: Partial<ExternalTrustAnchorSnapshot>): Promise<ExternalTrustAnchorSnapshot> {
    const merged = mergeTrustAnchorSnapshots(this.snapshot, next);
    this.snapshot = JSON.parse(JSON.stringify(merged)) as ExternalTrustAnchorSnapshot;
    return JSON.parse(JSON.stringify(merged)) as ExternalTrustAnchorSnapshot;
  }
}

export function classifyTrustAnchorStatus(input: {
  anchorError: boolean;
  anchorVerificationFailed: boolean;
  hasAnchor: boolean;
  isIndependent: boolean;
  vaultAnchored: boolean;
  vaultValid: boolean;
}): ExternalTrustAnchorStatus {
  if (input.anchorError) return 'anchor-unavailable';
  if (input.anchorVerificationFailed || !input.vaultValid) return 'anchor-verification-failed';
  if (input.hasAnchor && input.vaultAnchored && input.isIndependent) return 'anchored';
  return 'unanchored';
}
