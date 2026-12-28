/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Demo-grade external trust anchor storage kept in `localStorage` separately
 * from the primary IndexedDB vault database.
 *
 * IMPORTANT: In a real browser deployment, `localStorage` and `IndexedDB` share
 * the same origin and can both be tampered with by an XSS attacker or local
 * browser-profile editor. Production hosts MUST pin `expectedRootFingerprint`,
 * `minManifestVersion`, and `externalCheckpoint` in an independent trust store
 * (hardware token, signed remote transparency log, or out-of-band file).
 */

import { SignedAuditCheckpoint } from '../core/types.ts';

export const EXTERNAL_ANCHORS_STORAGE_KEY = 'hisn.external_anchors.v1';

export interface ExternalTrustAnchors {
  expectedRootFingerprint?: string;
  minManifestVersion?: number;
  externalCheckpoint?: SignedAuditCheckpoint;
  updatedAt: string;
}

export function loadExternalAnchors(): ExternalTrustAnchors | null {
  try {
    const raw = window.localStorage.getItem(EXTERNAL_ANCHORS_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const rec = parsed as Record<string, unknown>;
    const out: ExternalTrustAnchors = {
      updatedAt: typeof rec.updatedAt === 'string' ? rec.updatedAt : new Date().toISOString(),
    };
    if (typeof rec.expectedRootFingerprint === 'string' && rec.expectedRootFingerprint.length > 0) {
      out.expectedRootFingerprint = rec.expectedRootFingerprint;
    }
    if (typeof rec.minManifestVersion === 'number' && Number.isSafeInteger(rec.minManifestVersion) && rec.minManifestVersion >= 1) {
      out.minManifestVersion = rec.minManifestVersion;
    }
    if (rec.externalCheckpoint && typeof rec.externalCheckpoint === 'object' && !Array.isArray(rec.externalCheckpoint)) {
      out.externalCheckpoint = rec.externalCheckpoint as SignedAuditCheckpoint;
    }
    return out;
  } catch {
    return null;
  }
}

export function saveExternalAnchors(anchors: ExternalTrustAnchors): void {
  try {
    const current = loadExternalAnchors();
    const merged: ExternalTrustAnchors = {
      expectedRootFingerprint: current?.expectedRootFingerprint ?? anchors.expectedRootFingerprint,
      minManifestVersion:
        anchors.minManifestVersion !== undefined && current?.minManifestVersion !== undefined
          ? Math.max(current.minManifestVersion, anchors.minManifestVersion)
          : (anchors.minManifestVersion ?? current?.minManifestVersion),
      externalCheckpoint:
        anchors.externalCheckpoint && current?.externalCheckpoint
          ? anchors.externalCheckpoint.length >= current.externalCheckpoint.length
            ? anchors.externalCheckpoint
            : current.externalCheckpoint
          : (anchors.externalCheckpoint ?? current?.externalCheckpoint),
      updatedAt: new Date().toISOString(),
    };
    window.localStorage.setItem(EXTERNAL_ANCHORS_STORAGE_KEY, JSON.stringify(merged));
  } catch {
    // Ignore storage quota or private-mode restrictions in demo UI
  }
}
