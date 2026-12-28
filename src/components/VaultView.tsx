/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useState } from 'react';
import { Trash2, Lock, Unlock } from 'lucide-react';
import { HisnCore } from '../core/engine.ts';
import { AccountSummary, SealedMessageBundle, UnsealResult } from '../core/types.ts';

interface VaultViewProps {
  core: HisnCore;
  accounts: AccountSummary[];
  onVaultUpdated: () => Promise<void>;
  notify: (kind: 'ok' | 'err', text: string) => void;
}

export function VaultView({ core, accounts, onVaultUpdated, notify }: VaultViewProps) {
  const [user, setUser] = useState(accounts[0]?.username ?? '');
  const [pw, setPw] = useState('');
  const [totp, setTotp] = useState('');
  const [secrets, setSecrets] = useState<Record<string, string> | null>(null);
  const [newKey, setNewKey] = useState('');
  const [newVal, setNewVal] = useState('');
  const [busy, setBusy] = useState(false);

  // PQ sealed messaging
  const [sealRecipient, setSealRecipient] = useState(accounts[0]?.username ?? '');
  const [sealText, setSealText] = useState('');
  const [sealedJson, setSealedJson] = useState('');
  const [unsealUser, setUnsealUser] = useState(accounts[0]?.username ?? '');
  const [unsealPw, setUnsealPw] = useState('');
  const [unsealTotp, setUnsealTotp] = useState('');
  const [unsealedResult, setUnsealedResult] = useState<UnsealResult | null>(null);

  const loadSecrets = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setBusy(true);
    try {
      const data = await core.getSecrets(user, pw, totp || undefined);
      setSecrets(data);
      notify('ok', `تم فك تشفير خزنة @${user} بنجاح.`);
    } catch (err) {
      setSecrets(null);
      notify('err', err instanceof Error ? err.message : 'تعذر فك التشفير.');
    } finally {
      setBusy(false);
    }
  };

  const saveSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await core.setSecret(user, pw, newKey, newVal, totp || undefined);
      const data = await core.getSecrets(user, pw, totp || undefined);
      setSecrets(data);
      setNewKey('');
      setNewVal('');
      await onVaultUpdated();
      notify('ok', 'تم تشفير وحفظ السر داخل خزنة الحساب المعزولة.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر حفظ السر.');
    } finally {
      setBusy(false);
    }
  };

  const removeSecret = async (key: string) => {
    setBusy(true);
    try {
      await core.deleteSecret(user, pw, key, totp || undefined);
      const data = await core.getSecrets(user, pw, totp || undefined);
      setSecrets(data);
      await onVaultUpdated();
      notify('ok', `تم حذف السر "${key}".`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر حذف السر.');
    } finally {
      setBusy(false);
    }
  };

  const handleSeal = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const bundle = await core.sealForAccount(sealRecipient, sealText);
      setSealedJson(JSON.stringify(bundle, null, 2));
      await onVaultUpdated();
      notify('ok', `تم ختم الرسالة بالمفتاح العام الكمي (X25519 + ML-KEM-1024) للحساب @${sealRecipient}.`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر ختم الرسالة.');
    } finally {
      setBusy(false);
    }
  };

  const handleUnseal = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const parsed = JSON.parse(sealedJson) as SealedMessageBundle;
      const result = await core.unsealMessageWithMetadata(unsealUser, unsealPw, parsed, unsealTotp || undefined);
      setUnsealedResult(result);
      await onVaultUpdated();
      notify('ok', `تم فك الختم الكمي (${result.schema}) بنجاح والتحقق من سلامة الرسالة.`);
    } catch (err) {
      setUnsealedResult(null);
      notify('err', err instanceof Error ? err.message : 'فشل فك الختم (قد يكون الحساب خاطئاً أو النص معدلاً).');
    } finally {
      setBusy(false);
    }
  };

  const handleLockAndClear = () => {
    setPw('');
    setTotp('');
    setSecrets(null);
    setNewKey('');
    setNewVal('');
    setSealText('');
    setSealedJson('');
    setUnsealPw('');
    setUnsealTotp('');
    setUnsealedResult(null);
    notify('ok', 'تم قفل الخزنة ومسح كلمات المرور والأسرار من حالة الواجهة (ملاحظة: تحرير الذاكرة النهائي يخضع لمُجمّع القمامة في المتصفح).');
  };

  return (
    <div className="space-y-8">
      <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">الخزنة المعزولة لكل حساب (Encrypted KV Store)</h2>
            <p className="text-xs text-slate-500 mt-1">
              تُشفَّر كل القيم بمفتاح DEK الخاص بالحساب فقط؛ ويلزم رمز TOTP أيضاً إذا كان مفعّلاً على الحساب.
            </p>
          </div>
          <button
            type="button"
            onClick={handleLockAndClear}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Lock className="h-3.5 w-3.5" />
            <span>قفل الخزنة ومسح الذاكرة</span>
          </button>
        </div>

        <form onSubmit={loadSecrets} className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <input
            type="text"
            dir="ltr"
            required
            value={user}
            onChange={(e) => setUser(e.target.value)}
            placeholder="username"
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
          />
          <input
            type="password"
            dir="ltr"
            required
            value={pw}
            onChange={(e) => setPw(e.target.value)}
            placeholder="كلمة مرور الحساب"
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
          />
          <input
            type="text"
            dir="ltr"
            maxLength={6}
            value={totp}
            onChange={(e) => setTotp(e.target.value)}
            placeholder="TOTP (إن وُجد)"
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
          />
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Unlock className="h-4 w-4" />
            <span>فتح خزنة الحساب</span>
          </button>
        </form>

        {secrets !== null && (
          <div className="border-t border-slate-200 pt-5 space-y-4">
            <form onSubmit={saveSecret} className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <input
                type="text"
                dir="ltr"
                required
                value={newKey}
                onChange={(e) => setNewKey(e.target.value)}
                placeholder="مفتاح (مثال: api_token)"
                className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
              <input
                type="text"
                required
                value={newVal}
                onChange={(e) => setNewVal(e.target.value)}
                placeholder="القيمة السرية"
                className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-900 hover:bg-slate-50 disabled:opacity-50"
              >
                حفظ وتشفير
              </button>
            </form>

            {Object.keys(secrets).length === 0 ? (
              <p className="text-xs text-slate-500">لا توجد أسرار مخزنة داخل هذا الحساب بعد.</p>
            ) : (
              <div className="overflow-x-auto rounded-lg border border-slate-200">
                <table className="w-full text-right text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                      <th className="px-4 py-2.5">المفتاح</th>
                      <th className="px-4 py-2.5">القيمة المفكوكة في الذاكرة</th>
                      <th className="px-4 py-2.5 w-16">إجراء</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {Object.entries(secrets).map(([k, v]) => (
                      <tr key={k}>
                        <td className="px-4 py-2.5 font-mono text-xs font-semibold text-slate-800" dir="ltr">
                          {k}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-700 break-all" dir="ltr">
                          {v}
                        </td>
                        <td className="px-4 py-2.5">
                          <button
                            type="button"
                            onClick={() => removeSecret(k)}
                            className="rounded p-1 text-slate-500 hover:bg-red-50 hover:text-red-700"
                            aria-label={`حذف ${k}`}
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900">الختم المشفر لما بعد الكم (X25519 + ML-KEM-1024)</h2>
          <p className="text-xs text-slate-500 mt-1">
            شفّر رسالة أو سراً لحساب مستقبِل محلي باستخدام مفاتيحه العامة فقط — دون معرفة كلمة مروره.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <form onSubmit={handleSeal} className="space-y-3">
            <label className="block space-y-1">
              <span className="text-xs font-semibold text-slate-700">اسم الحساب المستقبِل</span>
              <input
                type="text"
                dir="ltr"
                required
                value={sealRecipient}
                onChange={(e) => setSealRecipient(e.target.value)}
                placeholder="bob"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-semibold text-slate-700">الرسالة أو السر</span>
              <textarea
                rows={3}
                required
                value={sealText}
                onChange={(e) => setSealText(e.target.value)}
                placeholder="اكتب بيانات حساسة لختمها..."
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>ختم الرسالة هجيناً</span>
            </button>
          </form>

          <form onSubmit={handleUnseal} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                type="text"
                dir="ltr"
                required
                value={unsealUser}
                onChange={(e) => setUnsealUser(e.target.value)}
                placeholder="الحساب المستقبِل"
                className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
              <input
                type="password"
                dir="ltr"
                required
                value={unsealPw}
                onChange={(e) => setUnsealPw(e.target.value)}
                placeholder="كلمة مرور المستقبِل"
                className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
            </div>
            <textarea
              dir="ltr"
              rows={4}
              value={sealedJson}
              onChange={(e) => setSealedJson(e.target.value)}
              placeholder='{"schema":"hisn-pq-sealed/v2", ...}'
              className="w-full rounded-lg border border-slate-300 p-2.5 font-mono text-xs focus:border-slate-900 focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy || !sealedJson}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-900 hover:bg-slate-50 disabled:opacity-50"
            >
              <Unlock className="h-3.5 w-3.5" />
              <span>فك الختم</span>
            </button>
            {unsealedResult !== null && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900 space-y-1.5">
                <div className="text-xs font-semibold text-emerald-800">النص الأصلي بعد فك التشفير:</div>
                <div>{unsealedResult.message}</div>
                <div className="border-t border-emerald-200 pt-1.5 text-[11px] font-mono text-emerald-800" dir="ltr">
                  schema: {unsealedResult.schema} · sender:{' '}
                  {unsealedResult.senderVerified
                    ? `verified (${unsealedResult.senderUsername ?? unsealedResult.senderId})`
                    : 'anonymous / unauthenticated'}
                </div>
              </div>
            )}
          </form>
        </div>
      </section>
    </div>
  );
}
