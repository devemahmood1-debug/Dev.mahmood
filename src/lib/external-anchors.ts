/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Demo-only `ExternalTrustAnchorProvider` backed by browser `localStorage`.
 *
 * IMPORTANT SECURITY WARNING:
 *   In a browser, `localStorage` and `IndexedDB` share the same origin. An XSS
 *   attacker or local browser-profile editor can modify or delete both stores.
 *   Therefore `isIndependent` is explicitly `false`: this adapter exists ONLY
 *   for the interactive demo UI and does NOT provide independent rollback protection.
 *   Production hosts MUST implement `ExternalTrustAnchorProvider` backed by an
 *   independent trust store (OS keychain, HSM/TPM, signed remote transparency log,
 *   or out-of-band pinned file).
 */

import {
  ExternalTrustAnchorProvider,
  ExternalTrustAnchorSnapshot,
  mergeTrustAnchorSnapshots,
} from '../core/integrity/anchor-provider.ts';
import { SignedAuditCheckpoint } from '../core/types.ts';

export const EXTERNAL_ANCHORS_STORAGE_KEY = 'hisn.external_anchors.v1';

export type ExternalTrustAnchors = ExternalTrustAnchorSnapshot;

function parseAnchorSnapshot(raw: string): ExternalTrustAnchorSnapshot | null {
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const rec = parsed as Record<string, unknown>;
  const out: ExternalTrustAnchorSnapshot = {
    updatedAt: typeof rec.updatedAt === 'string' ? rec.updatedAt : new Date().toISOString(),
  };
  if (typeof rec.expectedRootFingerprint === 'string' && rec.expectedRootFingerprint.length > 0) {
    out.expectedRootFingerprint = rec.expectedRootFingerprint;
  }
  if (
    typeof rec.minManifestVersion === 'number' &&
    Number.isSafeInteger(rec.minManifestVersion) &&
    rec.minManifestVersion >= 1
  ) {
    out.minManifestVersion = rec.minManifestVersion;
  }
  if (
    rec.externalCheckpoint &&
    typeof rec.externalCheckpoint === 'object' &&
    !Array.isArray(rec.externalCheckpoint)
  ) {
    out.externalCheckpoint = rec.externalCheckpoint as SignedAuditCheckpoint;
  }
  return out;
}

export class DemoLocalStorageAnchorProvider implements ExternalTrustAnchorProvider {
  public readonly id = 'demo-localstorage-untrusted';
  public readonly isIndependent = false;

  async load(): Promise<ExternalTrustAnchorSnapshot | null> {
    const raw = window.localStorage.getItem(EXTERNAL_ANCHORS_STORAGE_KEY);
    if (!raw) return null;
    return parseAnchorSnapshot(raw);
  }

  async commit(next: Partial<ExternalTrustAnchorSnapshot>): Promise<ExternalTrustAnchorSnapshot> {
    const current = await this.load();
    const merged = mergeTrustAnchorSnapshots(current, next);
    window.localStorage.setItem(EXTERNAL_ANCHORS_STORAGE_KEY, JSON.stringify(merged));
    return merged;
  }
}

export const demoAnchorProvider = new DemoLocalStorageAnchorProvider();

export function loadExternalAnchors(): ExternalTrustAnchors | null {
  try {
    const raw = window.localStorage.getItem(EXTERNAL_ANCHORS_STORAGE_KEY);
    if (!raw) return null;
    return parseAnchorSnapshot(raw);
  } catch {
    return null;
  }
}

export function saveExternalAnchors(anchors: ExternalTrustAnchors): { ok: boolean; error?: string } {
  try {
    const current = loadExternalAnchors();
    const merged = mergeTrustAnchorSnapshots(current, anchors);
    window.localStorage.setItem(EXTERNAL_ANCHORS_STORAGE_KEY, JSON.stringify(merged));
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'تعذّر حفظ مرساة الثقة التجريبية.',
    };
  }
}
