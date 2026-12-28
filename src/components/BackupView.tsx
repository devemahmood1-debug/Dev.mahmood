/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useState } from 'react';
import { Download, Upload } from 'lucide-react';
import { HisnCore } from '../core/engine.ts';
import { BackupBundle, KdfProfileId, SignedAuditCheckpoint } from '../core/types.ts';
import { ExternalTrustAnchorStatus } from '../core/integrity/anchor-provider.ts';
import { ExternalTrustAnchors } from '../lib/external-anchors.ts';

interface BackupViewProps {
  core: HisnCore;
  externalAnchors: ExternalTrustAnchors | null;
  trustAnchorStatus: ExternalTrustAnchorStatus;
  onVaultUpdated: () => Promise<void>;
  notify: (kind: 'ok' | 'err', text: string) => void;
}

const ANCHOR_STATUS_LABEL: Record<ExternalTrustAnchorStatus, { label: string; style: string; detail: string }> = {
  anchored: {
    label: 'Anchored',
    style: 'border-emerald-200 bg-emerald-50 text-emerald-900',
    detail: 'مثبتة عبر مزوّد مرساة ثقة مستقل خارج تخزين الخزنة.',
  },
  unanchored: {
    label: 'Unanchored',
    style: 'border-amber-200 bg-amber-50 text-amber-900',
    detail: 'لا توجد مرساة ثقة مستقلة في هذا العرض التجريبي: تخزين localStorage يشارك نفس الأصل (same-origin) مع IndexedDB ولا يحمي وحده من التراجع (rollback).',
  },
  'anchor-unavailable': {
    label: 'Anchor unavailable',
    style: 'border-slate-300 bg-slate-100 text-slate-900',
    detail: 'تعذر الوصول إلى مزوّد مرساة الثقة الخارجي حالياً.',
  },
  'anchor-verification-failed': {
    label: 'Anchor verification failed',
    style: 'border-red-200 bg-red-50 text-red-900',
    detail: 'فشلت مطابقة الخزنة مع مرساة الثقة (احتمال استبدال جذر أو إرجاع إصدار أو تلف السجل).',
  },
};

export function BackupView({ core, externalAnchors, trustAnchorStatus, onVaultUpdated, notify }: BackupViewProps) {
  const [exportPass, setExportPass] = useState('');
  const [exportProfile, setExportProfile] = useState<KdfProfileId>('standard');
  const [exportOwnerUser, setExportOwnerUser] = useState('');
  const [exportOwnerPw, setExportOwnerPw] = useState('');
  const [exportOwnerTotp, setExportOwnerTotp] = useState('');
  const [importPass, setImportPass] = useState('');
  const [importJson, setImportJson] = useState('');
  const [checkpointJson, setCheckpointJson] = useState('');
  const [ownerUser, setOwnerUser] = useState('');
  const [ownerPw, setOwnerPw] = useState('');
  const [ownerTotp, setOwnerTotp] = useState('');
  const [busy, setBusy] = useState(false);

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const ownerAuth = exportOwnerUser.trim()
        ? {
            username: exportOwnerUser.trim(),
            password: exportOwnerPw,
            totpCode: exportOwnerTotp.trim() || undefined,
          }
        : undefined;
      const bundle = await core.exportBackup(exportPass, exportProfile, ownerAuth);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `hisn-backup-${new Date().toISOString().slice(0, 10)}.hisn.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setExportPass('');
      setExportOwnerPw('');
      setExportOwnerTotp('');
      await onVaultUpdated();
      notify('ok', 'تم تصدير النسخة الاحتياطية المشفّرة (AES-256-GCM-SIV + XChaCha20-Poly1305) وتوقيع الحدث.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'فشل تصدير النسخة الاحتياطية.');
    } finally {
      setBusy(false);
    }
  };

  const handleFilePick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setImportJson(text);
  };

  const handleCheckpointPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setCheckpointJson(text);
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const bundle = JSON.parse(importJson) as BackupBundle;
      const ownerAuth = ownerUser.trim()
        ? { username: ownerUser.trim(), password: ownerPw, totpCode: ownerTotp.trim() || undefined }
        : undefined;
      const parsedCheckpoint = checkpointJson.trim()
        ? (JSON.parse(checkpointJson) as SignedAuditCheckpoint)
        : externalAnchors?.externalCheckpoint;
      const restored = await core.importBackup(bundle, importPass, ownerAuth, {
        externalCheckpoint: parsedCheckpoint,
        expectedRootFingerprint: externalAnchors?.expectedRootFingerprint,
        minManifestVersion: externalAnchors?.minManifestVersion,
      });
      setImportPass('');
      setImportJson('');
      setCheckpointJson('');
      setOwnerPw('');
      setOwnerTotp('');
      await onVaultUpdated();
      notify('ok', `تمت استعادة الخزنة بنجاح (${Object.keys(restored.accounts).length} حساب).`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر استيراد النسخة الاحتياطية.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {(() => {
        const meta = ANCHOR_STATUS_LABEL[trustAnchorStatus];
        return (
          <div className={`rounded-lg border px-4 py-3 text-xs leading-relaxed ${meta.style}`}>
            <span className="font-semibold" dir="ltr">
              {meta.label}
            </span>
            {' — '}
            {meta.detail} في الإنتاج يجب حقن مزوّد{' '}
            <span className="font-mono" dir="ltr">
              ExternalTrustAnchorProvider
            </span>{' '}
            مستقل خارج المتصفح (مفتاح عتادي، سجل شفافية موقّع، أو ملف مثبت خارج الخزنة).
          </div>
        );
      })()}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form onSubmit={handleExport} className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">تصدير نسخة احتياطية مشفّرة</h2>
            <p className="text-xs text-slate-500 mt-1">
              يُغلف كامل ملف الخزنة بعبارة مرور مستقلة عبر Argon2id وطبقتي تشفير متسلسلتين مع بصمة SHA-512، ويتطلب مصادقة المالك الجذري على الخزائن المأهولة.
            </p>
          </div>
          <div className="border-t border-slate-200 pt-3 space-y-2">
            <div className="text-xs font-semibold text-slate-700">مصادقة المالك الجذري (مطلوبة للخزنة التي تحوي حسابات)</div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                dir="ltr"
                value={exportOwnerUser}
                onChange={(e) => setExportOwnerUser(e.target.value)}
                placeholder="owner username"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
              <input
                type="password"
                dir="ltr"
                value={exportOwnerPw}
                onChange={(e) => setExportOwnerPw(e.target.value)}
                placeholder="owner password"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
            </div>
            <input
              type="text"
              dir="ltr"
              maxLength={6}
              value={exportOwnerTotp}
              onChange={(e) => setExportOwnerTotp(e.target.value)}
              placeholder="owner TOTP (إن وُجد)"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
            />
          </div>
          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">عبارة مرور النسخة (12 حرفاً فأكثر وبقوة كافية)</span>
            <input
              type="password"
              dir="ltr"
              required
              value={exportPass}
              onChange={(e) => setExportPass(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">ملف قوة Argon2id للنسخة</span>
            <select
              value={exportProfile}
              onChange={(e) => setExportProfile(e.target.value as KdfProfileId)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs focus:border-slate-900 focus:outline-none"
            >
              <option value="interactive">تفاعلي (16 MiB · للتجربة المحلية فقط)</option>
              <option value="standard">قياسي قوي (64 MiB · موصى به افتراضياً)</option>
              <option value="paranoid">أقصى مقاومة (128 MiB · أبطأ عمداً ضد التخمين)</option>
            </select>
            {exportProfile === 'interactive' && (
              <span className="block text-[11px] font-medium text-amber-700">
                تحذير: ملف «تفاعلي (16 MiB)» مخصص للتجربة المحلية فقط؛ استخدم «قياسي» أو «أقصى مقاومة» للنسخ الإنتاجية.
              </span>
            )}
          </label>
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Download className="h-4 w-4" />
            <span>تنزيل ملف .hisn.json</span>
          </button>
        </form>

        <form onSubmit={handleImport} className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">استيراد نسخة احتياطية مشفّرة</h2>
            <p className="text-xs text-slate-500 mt-1">
              إذا كانت الخزنة الحالية تحتوي على حسابات، يلزم مصادقة المالك الجذري قبل الاستبدال، ويُتحقق تلقائياً من نقاط التثبيت الخارجية المتاحة.
            </p>
          </div>
          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">اختر ملف النسخة (.hisn.json)</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={handleFilePick}
              className="block w-full text-xs text-slate-600 file:ml-3 file:rounded-md file:border file:border-slate-300 file:bg-slate-50 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100"
            />
          </label>
          <textarea
            dir="ltr"
            rows={3}
            value={importJson}
            onChange={(e) => setImportJson(e.target.value)}
            placeholder='{"schema":"hisn-backup/v3", ...}'
            className="w-full rounded-lg border border-slate-300 p-2.5 font-mono text-xs focus:border-slate-900 focus:outline-none"
          />
          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">نقطة تثبيت خارجية اختيارية (JSON)</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={handleCheckpointPick}
              className="block w-full text-xs text-slate-600 file:ml-3 file:rounded-md file:border file:border-slate-300 file:bg-slate-50 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">عبارة مرور النسخة الاحتياطية</span>
            <input
              type="password"
              dir="ltr"
              required
              value={importPass}
              onChange={(e) => setImportPass(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
            />
          </label>
          <div className="border-t border-slate-200 pt-3 space-y-2">
            <div className="text-xs font-semibold text-slate-700">مصادقة المالك الجذري (مطلوبة لاستبدال خزنة قائمة)</div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                dir="ltr"
                value={ownerUser}
                onChange={(e) => setOwnerUser(e.target.value)}
                placeholder="owner username"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
              <input
                type="password"
                dir="ltr"
                value={ownerPw}
                onChange={(e) => setOwnerPw(e.target.value)}
                placeholder="owner password"
                className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
            </div>
            <input
              type="text"
              dir="ltr"
              maxLength={6}
              value={ownerTotp}
              onChange={(e) => setOwnerTotp(e.target.value)}
              placeholder="owner TOTP (إن وُجد)"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={busy || !importJson}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-900 hover:bg-slate-50 disabled:opacity-50"
          >
            <Upload className="h-4 w-4" />
            <span>فك التشفير والاستعادة</span>
          </button>
        </form>
      </div>
    </div>
  );
}
