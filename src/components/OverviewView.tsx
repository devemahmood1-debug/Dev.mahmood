/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { Copy, Check, ArrowLeft, ShieldCheck, Download } from 'lucide-react';
import { useState } from 'react';
import { HisnCore } from '../core/engine.ts';
import { SecurityHealthReport } from '../core/health.ts';
import { AccountSummary, AuditVerificationResult, CipherSuiteId, KdfProfileId } from '../core/types.ts';

interface OverviewViewProps {
  core: HisnCore;
  vaultId: string;
  accountCount: number;
  auditCount: number;
  revokedCount: number;
  defaultKdfProfile: KdfProfileId;
  defaultCipherSuite: CipherSuiteId;
  auditCheck: AuditVerificationResult | null;
  accounts: AccountSummary[];
  onNavigate: (tab: string) => void;
}

const CRYPTO_SPECS = [
  { layer: 'تجزئة كلمات المرور واشتقاق المفاتيح', alg: 'Argon2id (RFC 9106)', detail: 'مقاوم لـ GPU و ASIC · 16–128 MiB' },
  { layer: 'توسيع المفاتيح وفصل النطاقات', alg: 'HKDF-SHA512 (RFC 5869)', detail: 'مفاتيح مستقلة لكل غرض تشفيري' },
  { layer: 'التشفير المتماثل المزدوج', alg: 'AES-256-GCM-SIV + XChaCha20-Poly1305', detail: 'مقاوم لإعادة استخدام nonce · ربط AAD' },
  { layer: 'توقيع الجلسات وسجل التدقيق', alg: 'Ed25519 + ML-DSA-87 (FIPS 204)', detail: 'توقيع هجين كلاسيكي + ما بعد الكم' },
  { layer: 'تبادل المفاتيح بين الحسابات', alg: 'X25519 + ML-KEM-1024 (FIPS 203)', detail: 'تغليف مفاتيح هجين Level-5' },
  { layer: 'سلسلة سجل التدقيق والمصادقة الثنائية', alg: 'SHA-512 Chain + TOTP (RFC 6238)', detail: 'كشف التلاعب الفوري ومنع إعادة الإرسال' },
];

export function OverviewView({
  core,
  vaultId,
  accountCount,
  auditCount,
  revokedCount,
  defaultKdfProfile,
  defaultCipherSuite,
  auditCheck,
  accounts,
  onNavigate,
}: OverviewViewProps) {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [healthReport, setHealthReport] = useState<SecurityHealthReport | null>(null);
  const [healthBusy, setHealthBusy] = useState(false);
  const quickCmd = 'npm run -s hisn -- selftest';

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(quickCmd);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      setCopiedCmd(false);
    }
  };

  const runHealthReport = async () => {
    setHealthBusy(true);
    try {
      const report = await core.getSecurityHealthReport();
      setHealthReport(report);
    } finally {
      setHealthBusy(false);
    }
  };

  const exportHealthJson = () => {
    if (!healthReport) return;
    const blob = new Blob([JSON.stringify(healthReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `hisn-health-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-8">
      <section className="flex flex-col gap-4 border-b border-slate-200 pb-6 lg:flex-row lg:items-end lg:justify-between">
        <div className="space-y-2 max-w-2xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 text-balance">
            نواة حسابات محلية مفتوحة المصدر بتشفير هجين مقاوم للكم
          </h1>
          <p className="text-sm leading-relaxed text-slate-600">
            تعمل هذه الواجهة مباشرة على نفس محرك <span className="font-mono text-slate-800">HisnCore</span> المخزّن
            محلياً داخل متصفحك (IndexedDB)، مع مطابقة كاملة لأداة الطرفية ذات الأمر الواحد لإدارة الحسابات وتخزين الأسرار المعزولة.
          </p>
        </div>
        <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2 shrink-0">
          <code dir="ltr" className="font-mono text-xs text-slate-800">
            {quickCmd}
          </code>
          <button
            type="button"
            onClick={copyCommand}
            className="inline-flex items-center justify-center rounded-md p-1.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"
            title="نسخ أمر التشغيل"
            aria-label="نسخ أمر التشغيل"
          >
            {copiedCmd ? <Check className="h-4 w-4 text-emerald-700" /> : <Copy className="h-4 w-4" />}
          </button>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <div className="text-xs font-semibold text-slate-500">الحسابات المحلية</div>
          <div className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">{accountCount}</div>
          <div className="mt-2 text-xs text-slate-500">مفصولة بمفتاح DEK مستقل</div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <div className="text-xs font-semibold text-slate-500">أحداث سجل التدقيق</div>
          <div className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">{auditCount}</div>
          <div className="mt-2 text-xs text-slate-600">
            {auditCheck ? (
              auditCheck.valid ? (
                <span className="text-emerald-700 font-semibold">سلسلة SHA-512 سليمة</span>
              ) : (
                <span className="text-red-700 font-semibold">تم اكتشاف تلاعب بالسجل</span>
              )
            ) : (
              'جاهز للفحص الجنائي'
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <div className="text-xs font-semibold text-slate-500">الرموز الملغاة</div>
          <div className="mt-2 font-mono text-3xl font-semibold text-slate-900 tabular-nums">{revokedCount}</div>
          <div className="mt-2 text-xs text-slate-500">قائمة إبطال فورية للجسات</div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5">
          <div className="text-xs font-semibold text-slate-500">ملف الاشتقاق الافتراضي</div>
          <div className="mt-2 font-mono text-lg font-semibold text-slate-900">{defaultKdfProfile}</div>
          <div className="mt-2 truncate font-mono text-xs text-slate-500" dir="ltr" title={vaultId}>
            {vaultId.slice(0, 18)}...
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-col gap-2 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">المواصفات التشفيرية المفعّلة</h2>
            <p className="text-xs text-slate-500">
              المنظومة الحالية:{' '}
              <span className="font-mono text-slate-700" dir="ltr">
                {defaultCipherSuite}
              </span>
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={healthBusy}
              onClick={runHealthReport}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{healthBusy ? 'جارٍ الفحص...' : 'تقرير الصحة الأمنية'}</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('selftest')}
              className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900 hover:text-emerald-700 transition-colors whitespace-nowrap shrink-0"
            >
              <span>تشغيل الفحص الذاتي الأمني</span>
              <ArrowLeft className="h-4 w-4" />
            </button>
          </div>
        </div>

        {healthReport && (
          <div className="border-b border-slate-200 bg-slate-50 px-5 py-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs font-semibold text-slate-900">
                تقرير الصحة الأمنية (خالي من الأسرار ·{' '}
                <span className="font-mono" dir="ltr">
                  {healthReport.schema}
                </span>
                )
              </div>
              <button
                type="button"
                onClick={exportHealthJson}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100"
              >
                <Download className="h-3.5 w-3.5" />
                <span>تنزيل JSON</span>
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
              <div>
                <span className="text-slate-500">سلامة التدقيق: </span>
                <span className={healthReport.integrity.auditValid ? 'font-semibold text-emerald-700' : 'font-semibold text-red-700'}>
                  {healthReport.integrity.auditValid ? 'سليم' : 'فشل'}
                </span>
              </div>
              <div>
                <span className="text-slate-500">إصدار المانيفست: </span>
                <span className="font-mono font-semibold text-slate-900">{healthReport.integrity.manifestVersion ?? '—'}</span>
              </div>
              <div>
                <span className="text-slate-500">حسابات مقفلة حالياً: </span>
                <span className="font-mono font-semibold text-slate-900">{healthReport.accounts.currentlyLocked}</span>
              </div>
              <div>
                <span className="text-slate-500">استهلاك قائمة الإبطال: </span>
                <span className="font-mono font-semibold text-slate-900" dir="ltr">
                  {healthReport.sessions.revokedTokenCount}/{healthReport.sessions.revokedTokenLimit}
                </span>
              </div>
            </div>
            {healthReport.recommendations.length > 0 && (
              <ul className="space-y-1 text-xs text-slate-700 list-disc pr-5">
                {healthReport.recommendations.map((rec) => (
                  <li key={rec}>{rec}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-right text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th className="px-5 py-3">الطبقة الأمنية</th>
                <th className="px-5 py-3">الخوارزمية المعتمدة</th>
                <th className="px-5 py-3">الخصائص</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {CRYPTO_SPECS.map((row) => (
                <tr key={row.layer} className="hover:bg-slate-50/70 transition-colors">
                  <td className="px-5 py-3 font-medium text-slate-900 whitespace-nowrap">{row.layer}</td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-800 whitespace-nowrap" dir="ltr">
                    {row.alg}
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-600">{row.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <button
          type="button"
          onClick={() => onNavigate('accounts')}
          className="text-right rounded-lg border border-slate-200 bg-white p-5 transition-colors hover:border-slate-400"
        >
          <div className="text-sm font-semibold text-slate-900">إنشاء أو تجربة حساب محلي</div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            سجّل حساباً جديداً بمفتاح استرداد 256-بت، وجرّب تسجيل الدخول الهجين، والمصادقة الثنائية TOTP.
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('vault')}
          className="text-right rounded-lg border border-slate-200 bg-white p-5 transition-colors hover:border-slate-400"
        >
          <div className="text-sm font-semibold text-slate-900">الخزنة المعزولة والختم الكمي</div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            احفظ أسراراً مشفرة لكل حساب على حدة، أو أرسل رسالة مختومة بـ X25519 + ML-KEM-1024 لحساب آخر.
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('cli')}
          className="text-right rounded-lg border border-slate-200 bg-white p-5 transition-colors hover:border-slate-400"
        >
          <div className="text-sm font-semibold text-slate-900">الاستدعاء بأمر واحد بالطرفية</div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            انسخ أوامر CLI الجاهزة مع خيار <span className="font-mono">--json</span> لدمج النواة داخل أي لغة أو تطبيق.
          </p>
        </button>
      </section>

      {accounts.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="border-b border-slate-200 px-5 py-3.5">
            <h2 className="text-sm font-semibold text-slate-900">آخر الحسابات المسجلة محلياً</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-right text-sm">
              <tbody className="divide-y divide-slate-100">
                {accounts.slice(0, 5).map((acc) => (
                  <tr key={acc.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3 font-medium text-slate-900">
                      {acc.displayName}
                      <span className="mr-2 font-mono text-xs text-slate-500">@{acc.username}</span>
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-600">
                      الدور: {acc.role} · TOTP: {acc.totpEnabled ? 'مفعّل' : 'غير مفعّل'}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500" dir="ltr">
                      {acc.publicKeys.mlDsa87Fingerprint}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
