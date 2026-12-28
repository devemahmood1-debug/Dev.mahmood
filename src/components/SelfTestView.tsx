/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useState } from 'react';
import { Play } from 'lucide-react';
import { runSecuritySelfTests } from '../core/selftest.ts';
import { SelfTestResult } from '../core/types.ts';

export function SelfTestView() {
  const [results, setResults] = useState<SelfTestResult[]>([]);
  const [running, setRunning] = useState(false);

  const handleRun = async () => {
    setRunning(true);
    try {
      const res = await runSecuritySelfTests();
      setResults(res);
    } finally {
      setRunning(false);
    }
  };

  const passedCount = results.filter((r) => r.passed).length;
  const failedCount = results.length - passedCount;
  const totalMs = results.reduce((sum, r) => sum + r.durationMs, 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 bg-white p-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900">مختبر الاختبارات الأمنية ومقاومة الهجمات</h2>
          <p className="text-xs text-slate-500 mt-1">
            يشغّل حزمة الفحص الذاتي (`selftest`) على خزنة معزولة بالذاكرة (التشفير الهجين، RFC 6238، منع Confused Deputy، عزل الأسرار، وتكامل المانيفست وسجل التدقيق). ملاحظة: هذه الحزمة منفصلة عن اختبارات `vectors` و`integration` و`adversarial` و`fuzz`.
          </p>
        </div>
        <button
          type="button"
          disabled={running}
          onClick={handleRun}
          className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
        >
          <Play className="h-4 w-4" />
          <span>{running ? 'جارٍ تشغيل الاختبارات...' : 'تشغيل الاختبارات الذاتية'}</span>
        </button>
      </div>

      {results.length > 0 && (
        <div className={`text-sm font-semibold tabular-nums ${failedCount > 0 ? 'text-red-700' : 'text-slate-800'}`}>
          النتيجة: {passedCount}/{results.length} اختبار ناجح{failedCount > 0 ? ` · ${failedCount} فشل` : ''} · الزمن الإجمالي: {totalMs} مللي ثانية
        </div>
      )}

      {results.length === 0 ? (
        <div className="rounded-lg border border-slate-200 bg-white p-10 text-center text-sm text-slate-500">
          اضغط على «تشغيل الاختبارات الذاتية» للتحقق الحي من جميع الطبقات التشفيرية والحمايات داخل المتصفح،
          أو نفّذ <code className="font-mono text-slate-800">npm run -s hisn -- selftest</code> من الطرفية.
        </div>
      ) : (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-right text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="px-5 py-3">الحالة</th>
                  <th className="px-5 py-3">الاختبار</th>
                  <th className="px-5 py-3">التصنيف</th>
                  <th className="px-5 py-3">النتيجة</th>
                  <th className="px-5 py-3">الزمن</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {results.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/70">
                    <td
                      className={`px-5 py-3 text-xs font-semibold whitespace-nowrap ${
                        r.passed ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {r.passed ? 'ناجح' : 'فشل'}
                    </td>
                    <td className="px-5 py-3 font-medium text-slate-900">{r.nameAr}</td>
                    <td className="px-5 py-3 text-xs text-slate-500 whitespace-nowrap">{r.category}</td>
                    <td className="px-5 py-3 text-xs text-slate-600">{r.detail}</td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap" dir="ltr">
                      {r.durationMs}ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
