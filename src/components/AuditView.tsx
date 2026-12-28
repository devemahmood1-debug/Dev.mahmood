/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useState } from 'react';
import { ShieldCheck, AlertTriangle, Download } from 'lucide-react';
import { HisnCore } from '../core/engine.ts';
import { AuditEntry, AuditVerificationResult } from '../core/types.ts';

interface AuditViewProps {
  core: HisnCore;
  activeToken?: string | null;
  entries: AuditEntry[];
  auditCheck: AuditVerificationResult | null;
  onVerified: (result: AuditVerificationResult) => void;
  notify: (kind: 'ok' | 'err', text: string) => void;
}

export function AuditView({ core, activeToken, entries, auditCheck, onVerified, notify }: AuditViewProps) {
  const [simResult, setSimResult] = useState<AuditVerificationResult | null>(null);
  const [busy, setBusy] = useState(false);

  const handleVerify = async () => {
    setBusy(true);
    try {
      const res = await core.verifyAuditLog();
      onVerified(res);
      setSimResult(null);
      notify(res.valid ? 'ok' : 'err', res.valid ? 'سجل التدقيق سليم تماماً.' : (res.reason ?? 'تم كشف تلاعب.'));
    } finally {
      setBusy(false);
    }
  };

  /**
   * Simulates tampering inside the engine's isolated in-memory clone without exposing raw vault state.
   */
  const handleSimulateTamper = async () => {
    if (entries.length === 0) return;
    setBusy(true);
    try {
      const res = await core.simulateAuditTamper();
      setSimResult(res);
      notify(
        res.valid ? 'err' : 'ok',
        res.valid
          ? 'تحذير: لم يُكشف التلاعب المحاكى!'
          : 'نجح الفحص في كشف التلاعب المحاكى عند السجل رقم 0 (دون المساس بخزنتك أو كشف بياناتها).',
      );
    } finally {
      setBusy(false);
    }
  };

  const handleExportReport = async () => {
    setBusy(true);
    try {
      const report = await core.exportAuditReport(undefined, activeToken ?? undefined);
      if (!report) {
        notify('err', 'لا توجد خزنة مهيأة لتصدير تقرير التدقيق.');
        return;
      }
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `hisn-audit-report-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      notify('ok', 'تم تصدير تقرير التدقيق المنقّح من الأسرار بصيغة JSON.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white p-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900">سجل التدقيق المتسلسل (SHA-512 + توقيع هجين)</h2>
          <p className="text-xs text-slate-500 mt-1">
            كل سجل يرتبط بهاش السجل السابق؛ أي تعديل أو حذف في التاريخ يكسر السلسلة ويُكتشف فوراً.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleVerify}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>فحص سلامة السلسلة</span>
          </button>
          <button
            type="button"
            disabled={busy || entries.length === 0}
            onClick={handleSimulateTamper}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            <AlertTriangle className="h-4 w-4" />
            <span>محاكاة كشف تلاعب</span>
          </button>
          <button
            type="button"
            disabled={busy || entries.length === 0}
            onClick={handleExportReport}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50"
          >
            <Download className="h-4 w-4" />
            <span>تصدير التقرير (JSON)</span>
          </button>
        </div>
      </div>

      {auditCheck && (
        <div
          className={`rounded-lg border p-4 text-sm ${
            auditCheck.valid
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-red-200 bg-red-50 text-red-900'
          }`}
        >
          {auditCheck.valid
            ? `السلسلة سليمة · إجمالي السجلات: ${auditCheck.totalEntries} · السجلات الموقّعة هجيناً (Ed25519 + ML-DSA-87): ${auditCheck.signedEntries}`
            : `خطأ نزاهة: ${auditCheck.reason}`}
        </div>
      )}

      {simResult && !simResult.valid && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950">
          نتيجة محاكاة الهجوم (على نسخة مؤقتة بالذاكرة): {simResult.reason}
        </div>
      )}

      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-right text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th className="px-4 py-3 w-14">#</th>
                <th className="px-4 py-3">الحدث</th>
                <th className="px-4 py-3">التفاصيل</th>
                <th className="px-4 py-3">التوقيع الهجين</th>
                <th className="px-4 py-3">بصمة SHA-512</th>
                <th className="px-4 py-3">الوقت</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {[...entries].reverse().map((entry) => (
                <tr key={entry.index} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 font-mono text-xs text-slate-500 tabular-nums">{entry.index}</td>
                  <td className="px-4 py-3 font-mono text-xs font-semibold text-slate-900 whitespace-nowrap" dir="ltr">
                    {entry.type}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-700 max-w-xs truncate" dir="ltr" title={entry.detail}>
                    {entry.detail}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">
                    {entry.ed25519Sig && entry.mlDsa87Sig ? 'موقّع (PQ)' : 'هاش فقط'}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-500" dir="ltr" title={entry.hash}>
                    {entry.hash.slice(0, 14)}...
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums" dir="ltr">
                    {new Date(entry.timestamp).toLocaleTimeString('en-GB')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
