/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useMemo, useState } from 'react';
import { Copy, Check, KeyRound, ShieldCheck, ShieldOff } from 'lucide-react';
import { HisnCore } from '../core/engine.ts';
import { KDF_PROFILES, assessPassword } from '../core/crypto.ts';
import {
  AccountRole,
  AccountSummary,
  CipherSuiteId,
  KdfProfileId,
  VerifiedSession,
} from '../core/types.ts';

interface AccountsViewProps {
  core: HisnCore;
  accounts: AccountSummary[];
  activeToken: string | null;
  onSessionChange: (token: string | null) => void;
  onVaultUpdated: () => Promise<void>;
  notify: (kind: 'ok' | 'err', text: string) => void;
}

type SubTab = 'register' | 'login' | 'session' | 'manage';

const ROLE_LABELS: Record<AccountRole, string> = {
  owner: 'مالك (owner)',
  admin: 'مشرف (admin)',
  member: 'عضو (member)',
  viewer: 'قارئ (viewer)',
};

export function AccountsView({
  core,
  accounts,
  activeToken,
  onSessionChange,
  onVaultUpdated,
  notify,
}: AccountsViewProps) {
  const [subTab, setSubTab] = useState<SubTab>('register');
  const [busy, setBusy] = useState(false);

  // Register form
  const [regUser, setRegUser] = useState('');
  const [regName, setRegName] = useState('');
  const [regPw, setRegPw] = useState('');
  const [regKdf, setRegKdf] = useState<KdfProfileId>('standard');
  const [regSuite, setRegSuite] = useState<CipherSuiteId>('cascade-aes256gcmsiv-xchacha20poly1305');
  const [newRecoveryKey, setNewRecoveryKey] = useState<string | null>(null);
  const [copiedRec, setCopiedRec] = useState(false);

  // Login form
  const [loginUser, setLoginUser] = useState('');
  const [loginPw, setLoginPw] = useState('');
  const [loginTotp, setLoginTotp] = useState('');

  // Session verification & signed revocation
  const [tokenInput, setTokenInput] = useState('');
  const [verifiedInfo, setVerifiedInfo] = useState<VerifiedSession | null>(null);
  const [revokeUser, setRevokeUser] = useState('');
  const [revokePw, setRevokePw] = useState('');
  const [revokeTotp, setRevokeTotp] = useState('');

  // Manage (password change / recovery / TOTP / role)
  const [mgUser, setMgUser] = useState('');
  const [mgOldPw, setMgOldPw] = useState('');
  const [mgNewPw, setMgNewPw] = useState('');
  const [mgTotp, setMgTotp] = useState('');
  const [mgRecKey, setMgRecKey] = useState('');
  const [totpSetup, setTotpSetup] = useState<{ secret: string; otpAuthUri: string; username: string } | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState('');
  const [roleTarget, setRoleTarget] = useState('');
  const [roleValue, setRoleValue] = useState<AccountRole>('admin');
  const [ownerAuthUser, setOwnerAuthUser] = useState('');
  const [ownerAuthPw, setOwnerAuthPw] = useState('');
  const [ownerAuthTotp, setOwnerAuthTotp] = useState('');

  const pwAssessment = useMemo(() => assessPassword(regPw, 12), [regPw]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await core.register({
        username: regUser,
        displayName: regName || regUser,
        password: regPw,
        kdfProfile: regKdf,
        cipherSuite: regSuite,
      });
      setNewRecoveryKey(res.recoveryKey);
      onSessionChange(res.sessionToken);
      setTokenInput(res.sessionToken);
      setRegPw('');
      await onVaultUpdated();
      notify('ok', `تم إنشاء الحساب @${res.account.username} وتوليد مفتاح استرداد 256-بت.`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر إنشاء الحساب.');
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await core.login({
        username: loginUser,
        password: loginPw,
        totpCode: loginTotp || undefined,
      });
      onSessionChange(res.sessionToken);
      setTokenInput(res.sessionToken);
      setLoginPw('');
      setLoginTotp('');
      await onVaultUpdated();
      notify('ok', `تم تسجيل الدخول إلى @${res.account.username} وإصدار رمز جلسة هجين.`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'فشل تسجيل الدخول.');
      await onVaultUpdated();
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    const target = tokenInput.trim() || activeToken || '';
    if (!target) {
      notify('err', 'أدخل رمز جلسة للتحقق منه.');
      return;
    }
    setBusy(true);
    try {
      const info = await core.verifyToken(target);
      setVerifiedInfo(info);
      notify('ok', 'التوقيع الهجين (Ed25519 + ML-DSA-87) سليم والرمز صالح.');
    } catch (err) {
      setVerifiedInfo(null);
      notify('err', err instanceof Error ? err.message : 'رمز الجلسة غير صالح.');
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async () => {
    const target = tokenInput.trim() || activeToken || '';
    if (!target) return;
    if (!revokeUser.trim() || !revokePw) {
      notify('err', 'أدخل اسم المستخدم وكلمة المرور لصاحب الجلسة أو المالك الجذري لتوقيع حدث TOKEN_REVOKED.');
      return;
    }
    setBusy(true);
    try {
      await core.revokeToken(target, {
        username: revokeUser.trim(),
        password: revokePw,
        totpCode: revokeTotp.trim() || undefined,
      });
      if (target === activeToken) onSessionChange(null);
      setVerifiedInfo(null);
      setRevokePw('');
      setRevokeTotp('');
      await onVaultUpdated();
      notify('ok', 'تم إلغاء رمز الجلسة وتوقيع حدث TOKEN_REVOKED وتحديث نقطة تثبيت التدقيق.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر إلغاء الرمز.');
    } finally {
      setBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await core.changePassword(mgUser, mgOldPw, mgNewPw, mgTotp || undefined);
      setMgOldPw('');
      setMgNewPw('');
      setMgTotp('');
      await onVaultUpdated();
      notify('ok', 'تم تغيير كلمة المرور وإعادة تغليف مفتاح DEK وإبطال الجلسات السابقة.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'فشل تغيير كلمة المرور.');
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const { newRecoveryKey: rotated } = await core.recoverAccount(mgUser, mgRecKey, mgNewPw);
      setNewRecoveryKey(rotated);
      setMgRecKey('');
      setMgNewPw('');
      await onVaultUpdated();
      notify('ok', 'تم استرداد الحساب وتدوير مفتاح الاسترداد الجديد بنجاح.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'فشل استرداد الحساب.');
    } finally {
      setBusy(false);
    }
  };

  const handleEnableTotp = async () => {
    setBusy(true);
    try {
      const res = await core.beginTotpEnrollment(mgUser, mgOldPw, mgTotp || undefined);
      setTotpSetup({ ...res, username: mgUser });
      setTotpConfirmCode('');
      notify('ok', 'تم توليد سر TOTP مؤقت. أضفه إلى تطبيق المصادقة ثم أدخل رمزاً حيّاً من 6 أرقام لتفعيل الحماية.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر بدء تفعيل TOTP.');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmTotp = async () => {
    if (!totpSetup) return;
    setBusy(true);
    try {
      await core.confirmTotpEnrollment(
        totpSetup.username,
        mgOldPw,
        totpConfirmCode.trim(),
        mgTotp || undefined,
      );
      setTotpSetup(null);
      setTotpConfirmCode('');
      await onVaultUpdated();
      notify('ok', 'تم التحقق من الرمز وتفعيل المصادقة الثنائية TOTP بنجاح (أُبطلت الجلسات السابقة).');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'رمز التأكيد غير صحيح — لم يتم تفعيل TOTP بعد.');
    } finally {
      setBusy(false);
    }
  };

  const handleDisableTotp = async () => {
    setBusy(true);
    try {
      await core.disableTotp(mgUser, mgOldPw, mgTotp);
      setTotpSetup(null);
      setMgTotp('');
      await onVaultUpdated();
      notify('ok', 'تم تعطيل المصادقة الثنائية للحساب.');
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر تعطيل TOTP.');
    } finally {
      setBusy(false);
    }
  };

  const handleRoleChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await core.setRole(
        { username: ownerAuthUser, password: ownerAuthPw, totpCode: ownerAuthTotp || undefined },
        roleTarget,
        roleValue,
      );
      setOwnerAuthPw('');
      setOwnerAuthTotp('');
      await onVaultUpdated();
      notify('ok', `تم تحديث دور الحساب @${roleTarget} إلى ${roleValue} وإعادة توقيع المانيفست.`);
    } catch (err) {
      notify('err', err instanceof Error ? err.message : 'تعذر تحديث الدور.');
    } finally {
      setBusy(false);
    }
  };

  const copyRecovery = async () => {
    if (!newRecoveryKey) return;
    await navigator.clipboard.writeText(newRecoveryKey);
    setCopiedRec(true);
    setTimeout(() => setCopiedRec(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-1 rounded-lg bg-slate-100 p-1 w-fit">
        {(
          [
            { id: 'register', label: 'إنشاء حساب' },
            { id: 'login', label: 'تسجيل الدخول' },
            { id: 'session', label: 'فحص الجلسة الهجينة' },
            { id: 'manage', label: 'الاسترداد والحماية' },
          ] as Array<{ id: SubTab; label: string }>
        ).map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setSubTab(t.id)}
            className={`rounded-md px-3.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
              subTab === t.id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {newRecoveryKey && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 p-4 space-y-2">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-900">
              <KeyRound className="h-4 w-4 shrink-0" />
              <span>مفتاح الاسترداد (يظهر مرة واحدة فقط — احفظه في مكان آمن)</span>
            </div>
            <button
              type="button"
              onClick={copyRecovery}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-300 bg-white px-2.5 py-1 text-xs font-semibold text-amber-900 hover:bg-amber-100 whitespace-nowrap shrink-0"
            >
              {copiedRec ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedRec ? 'تم النسخ' : 'نسخ'}</span>
            </button>
          </div>
          <code dir="ltr" className="block break-all font-mono text-xs font-medium text-amber-950 select-all">
            {newRecoveryKey}
          </code>
          <button
            type="button"
            onClick={() => setNewRecoveryKey(null)}
            className="text-xs font-semibold text-amber-800 underline hover:text-amber-950"
          >
            حفظت المفتاح، إخفاء الرسالة
          </button>
        </div>
      )}

      {subTab === 'register' && (
        <form onSubmit={handleRegister} className="rounded-lg border border-slate-200 bg-white p-6 space-y-5 max-w-2xl">
          <div>
            <h2 className="text-base font-semibold text-slate-900">إنشاء حساب محلي جديد</h2>
            <p className="text-xs text-slate-500 mt-1">
              يُنشأ تلقائياً زوج مفاتيح هجين (Ed25519 + ML-DSA-87 و X25519 + ML-KEM-1024) ومفتاح DEK مستقل 256-بت.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="text-xs font-semibold text-slate-700">اسم المستخدم</span>
              <input
                type="text"
                dir="ltr"
                required
                value={regUser}
                onChange={(e) => setRegUser(e.target.value)}
                placeholder="admin"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
            </label>
            <label className="block space-y-1.5">
              <span className="text-xs font-semibold text-slate-700">الاسم المعروض</span>
              <input
                type="text"
                value={regName}
                onChange={(e) => setRegName(e.target.value)}
                placeholder="المدير العام"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-slate-900 focus:outline-none"
              />
            </label>
          </div>

          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">كلمة المرور (12 حرفاً فأكثر)</span>
            <input
              type="password"
              dir="ltr"
              required
              value={regPw}
              onChange={(e) => setRegPw(e.target.value)}
              placeholder="Str0ng!Vault#Passphrase2026"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
            />
            {regPw && (
              <div className="pt-1 space-y-1.5">
                <div className="flex gap-1">
                  {[0, 1, 2, 3].map((i) => (
                    <div
                      key={i}
                      className={`h-1.5 flex-1 rounded-full ${
                        i < pwAssessment.score
                          ? pwAssessment.score >= 3
                            ? 'bg-emerald-600'
                            : 'bg-amber-500'
                          : 'bg-slate-200'
                      }`}
                    />
                  ))}
                </div>
                <div className="text-xs text-slate-600 tabular-nums">
                  الإنتروبيا المقدّرة: {pwAssessment.entropyBits} بت · الطول: {pwAssessment.length} رمز
                  {pwAssessment.issues.length > 0 && ` · ${pwAssessment.issues[0]}`}
                </div>
              </div>
            )}
          </label>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="text-xs font-semibold text-slate-700">قوة اشتقاق Argon2id</span>
              <select
                value={regKdf}
                onChange={(e) => setRegKdf(e.target.value as KdfProfileId)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs focus:border-slate-900 focus:outline-none"
              >
                {Object.values(KDF_PROFILES).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.labelAr}
                  </option>
                ))}
              </select>
              <span className="block text-[11px] leading-relaxed text-slate-500">
                القياسي (64 MiB) يوفّر مقاومة أقوى ضد التخمين ويستغرق نحو 0.5–2 ثانية؛ التفاعلي (16 MiB) أسرع للتجربة؛ أقصى مقاومة (128 MiB) أبطأ عمداً.
              </span>
            </label>

            <label className="block space-y-1.5">
              <span className="text-xs font-semibold text-slate-700">منظومة التشفير</span>
              <select
                value={regSuite}
                onChange={(e) => setRegSuite(e.target.value as CipherSuiteId)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs focus:border-slate-900 focus:outline-none"
              >
                <option value="cascade-aes256gcmsiv-xchacha20poly1305">
                  مزدوج متسلسل (AES-256-GCM-SIV + XChaCha20-Poly1305)
                </option>
                <option value="xchacha20-poly1305">طبقة واحدة سريعة (XChaCha20-Poly1305)</option>
              </select>
            </label>
          </div>

          <button
            type="submit"
            disabled={busy}
            className="rounded-lg bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:opacity-50"
          >
            {busy ? 'جارٍ توليد المفاتيح الهجينة...' : 'إنشاء الحساب'}
          </button>
        </form>
      )}

      {subTab === 'login' && (
        <form onSubmit={handleLogin} className="rounded-lg border border-slate-200 bg-white p-6 space-y-5 max-w-xl">
          <div>
            <h2 className="text-base font-semibold text-slate-900">تسجيل الدخول المحلي</h2>
            <p className="text-xs text-slate-500 mt-1">
              محمي برسالة خطأ موحدة، تشغيل Argon2id وهمي عند غياب المستخدم، وقفل تصاعدي بعد 5 محاولات فاشلة.
            </p>
          </div>

          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">اسم المستخدم</span>
            <input
              type="text"
              dir="ltr"
              required
              value={loginUser}
              onChange={(e) => setLoginUser(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">كلمة المرور</span>
            <input
              type="password"
              dir="ltr"
              required
              value={loginPw}
              onChange={(e) => setLoginPw(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-semibold text-slate-700">رمز التحقق الثنائي TOTP (اختياري)</span>
            <input
              type="text"
              dir="ltr"
              maxLength={6}
              value={loginTotp}
              onChange={(e) => setLoginTotp(e.target.value)}
              placeholder="000000"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tracking-widest focus:border-slate-900 focus:outline-none"
            />
          </label>

          <button
            type="submit"
            disabled={busy}
            className="rounded-lg bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:opacity-50"
          >
            {busy ? 'جارٍ التحقق...' : 'دخول وإصدار جلسة'}
          </button>
        </form>
      )}

      {subTab === 'session' && (
        <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">فحص وإلغاء رمز الجلسة الهجين</h2>
            <p className="text-xs text-slate-500 mt-1">
              كل جلسة موقّعة بتوقيعين مستقلين (Ed25519 + ML-DSA-87)؛ يجب تحقق كليهما لقبول الرمز.
            </p>
          </div>
          <textarea
            dir="ltr"
            rows={4}
            value={tokenInput || activeToken || ''}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="hisn1.<payload>.<ed25519>.<mldsa87>"
            className="w-full rounded-lg border border-slate-300 p-3 font-mono text-xs focus:border-slate-900 focus:outline-none"
          />
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2.5">
            <p className="text-xs text-slate-600">
              لإلغاء الرمز وتوقيع حدث <span className="font-mono">TOKEN_REVOKED</span> وتحديث نقطة تثبيت التدقيق، أدخل بيانات صاحب الجلسة أو المالك الجذري:
            </p>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <input
                type="text"
                dir="ltr"
                value={revokeUser}
                onChange={(e) => setRevokeUser(e.target.value)}
                placeholder="username"
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
              <input
                type="password"
                dir="ltr"
                value={revokePw}
                onChange={(e) => setRevokePw(e.target.value)}
                placeholder="password"
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
              <input
                type="text"
                dir="ltr"
                maxLength={6}
                value={revokeTotp}
                onChange={(e) => setRevokeTotp(e.target.value)}
                placeholder="TOTP (إن وُجد)"
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleVerify}
              className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              التحقق من التوقيع الهجين
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={handleRevoke}
              className="rounded-lg border border-red-300 bg-white px-4 py-2 text-xs font-semibold text-red-700 hover:bg-red-50 disabled:opacity-50"
            >
              إلغاء الرمز وتوقيع الإبطال
            </button>
          </div>
          {verifiedInfo && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-4 text-xs space-y-2">
              <div className="font-semibold text-emerald-900">
                رمز صالح — الحساب: @{verifiedInfo.claims.username} · الدور: {verifiedInfo.claims.role}
              </div>
              <div className="font-mono text-emerald-800">
                Ed25519: {verifiedInfo.signaturesVerified.ed25519 ? 'VERIFIED' : 'FAILED'} · ML-DSA-87:{' '}
                {verifiedInfo.signaturesVerified.mlDsa87 ? 'VERIFIED' : 'FAILED'}
              </div>
              <div className="text-emerald-800">
                الصلاحيات: {verifiedInfo.claims.permissions.join(' · ')}
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === 'manage' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900">تغيير كلمة المرور / استرداد الحساب</h2>
            <label className="block space-y-1">
              <span className="text-xs font-semibold text-slate-700">اسم المستخدم</span>
              <input
                type="text"
                dir="ltr"
                value={mgUser}
                onChange={(e) => setMgUser(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-semibold text-slate-700">كلمة المرور الحالية (لتغيير الكلمة أو TOTP)</span>
              <input
                type="password"
                dir="ltr"
                value={mgOldPw}
                onChange={(e) => setMgOldPw(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-semibold text-slate-700">كلمة المرور الجديدة</span>
              <input
                type="password"
                dir="ltr"
                value={mgNewPw}
                onChange={(e) => setMgNewPw(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-semibold text-slate-700">رمز TOTP الحالي (مطلوب عند تفعيل 2FA أو تعطيلها)</span>
              <input
                type="text"
                dir="ltr"
                maxLength={6}
                value={mgTotp}
                onChange={(e) => setMgTotp(e.target.value)}
                placeholder="000000"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tracking-widest focus:border-slate-900 focus:outline-none"
              />
            </label>
            <button
              type="button"
              disabled={busy}
              onClick={handleChangePassword}
              className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              تغيير كلمة المرور (إعادة تغليف DEK)
            </button>

            <div className="border-t border-slate-200 pt-4 space-y-3">
              <label className="block space-y-1">
                <span className="text-xs font-semibold text-slate-700">مفتاح الاسترداد (HISN-...)</span>
                <input
                  type="text"
                  dir="ltr"
                  value={mgRecKey}
                  onChange={(e) => setMgRecKey(e.target.value)}
                  placeholder="HISN-XXXXXX-..."
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
                />
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={handleRecover}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-900 hover:bg-slate-50 disabled:opacity-50"
              >
                استرداد الحساب وتدوير المفتاح
              </button>
            </div>
          </div>

          <div className="space-y-6">
            <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
              <h2 className="text-base font-semibold text-slate-900">المصادقة الثنائية TOTP (RFC 6238)</h2>
              <p className="text-xs text-slate-600">
                أدخل اسم المستخدم وكلمة المرور الحالية (ورمز TOTP الحالي للتعطيل) في اللوحة المقابلة.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy || !mgUser || !mgOldPw}
                  onClick={handleEnableTotp}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  <ShieldCheck className="h-4 w-4" />
                  <span>تفعيل TOTP</span>
                </button>
                <button
                  type="button"
                  disabled={busy || !mgUser || !mgOldPw || !mgTotp}
                  onClick={handleDisableTotp}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                >
                  <ShieldOff className="h-4 w-4" />
                  <span>تعطيل TOTP</span>
                </button>
              </div>
              {totpSetup && (
                <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 space-y-2.5 text-xs">
                  <div className="font-semibold text-amber-900">
                    الخطوة 2 من 2 — تأكيد TOTP للحساب @{totpSetup.username} (غير مفعّل بعد)
                  </div>
                  <div className="text-amber-800">أضف المفتاح التالي إلى تطبيق المصادقة الخاص بك ثم أدخل الرمز المكوّن من 6 أرقام لتفعيل الحماية:</div>
                  <code dir="ltr" className="block font-mono text-slate-900 bg-white border border-amber-200 rounded px-2.5 py-1.5 break-all select-all">
                    {totpSetup.secret}
                  </code>
                  <div className="text-[11px] font-mono text-slate-600 break-all" dir="ltr">
                    {totpSetup.otpAuthUri}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <input
                      type="text"
                      dir="ltr"
                      maxLength={6}
                      value={totpConfirmCode}
                      onChange={(e) => setTotpConfirmCode(e.target.value)}
                      placeholder="رمز التأكيد (6 أرقام)"
                      className="w-40 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono tracking-widest focus:border-slate-900 focus:outline-none"
                    />
                    <button
                      type="button"
                      disabled={busy || totpConfirmCode.trim().length !== 6 || !mgOldPw}
                      onClick={handleConfirmTotp}
                      className="rounded-lg bg-emerald-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
                    >
                      تأكيد وتفعيل TOTP
                    </button>
                  </div>
                </div>
              )}
            </div>

            <form onSubmit={handleRoleChange} className="rounded-lg border border-slate-200 bg-white p-6 space-y-3">
              <h2 className="text-base font-semibold text-slate-900">إدارة الأدوار وإعادة توقيع المانيفست</h2>
              <p className="text-xs text-slate-500">تتطلب بيانات المالك الجذري لإعادة توقيع صلاحيات الخزنة.</p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <input
                  type="text"
                  dir="ltr"
                  required
                  value={ownerAuthUser}
                  onChange={(e) => setOwnerAuthUser(e.target.value)}
                  placeholder="owner username"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
                />
                <input
                  type="password"
                  dir="ltr"
                  required
                  value={ownerAuthPw}
                  onChange={(e) => setOwnerAuthPw(e.target.value)}
                  placeholder="owner password"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
                />
              </div>
              <input
                type="text"
                dir="ltr"
                maxLength={6}
                value={ownerAuthTotp}
                onChange={(e) => setOwnerAuthTotp(e.target.value)}
                placeholder="owner TOTP (إن وُجد)"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:border-slate-900 focus:outline-none"
              />
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <input
                  type="text"
                  dir="ltr"
                  required
                  value={roleTarget}
                  onChange={(e) => setRoleTarget(e.target.value)}
                  placeholder="target username"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono focus:border-slate-900 focus:outline-none"
                />
                <select
                  value={roleValue}
                  onChange={(e) => setRoleValue(e.target.value as AccountRole)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-slate-900 focus:outline-none"
                >
                  {(Object.keys(ROLE_LABELS) as AccountRole[]).map((r) => (
                    <option key={r} value={r}>
                      {ROLE_LABELS[r]}
                    </option>
                  ))}
                </select>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-900 hover:bg-slate-50 disabled:opacity-50"
              >
                تحديث الدور وإعادة توقيع المانيفست
              </button>
            </form>
          </div>
        </div>
      )}

      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-slate-900">الحسابات المسجلة ({accounts.length})</h2>
        </div>
        {accounts.length === 0 ? (
          <div className="px-5 py-8 text-center text-sm text-slate-500">
            لا توجد حسابات محلية بعد. أنشئ أول حساب من نموذج «إنشاء حساب» بالأعلى.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-right text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="px-5 py-3">الحساب</th>
                  <th className="px-5 py-3">الدور</th>
                  <th className="px-5 py-3">الحماية</th>
                  <th className="px-5 py-3">بصمة Ed25519</th>
                  <th className="px-5 py-3">بصمة ML-DSA-87</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {accounts.map((acc) => (
                  <tr key={acc.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3">
                      <div className="font-medium text-slate-900">{acc.displayName}</div>
                      <div className="font-mono text-xs text-slate-500">@{acc.username}</div>
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-700">{ROLE_LABELS[acc.role]}</td>
                    <td className="px-5 py-3 text-xs text-slate-600 whitespace-nowrap">
                      {acc.kdfProfile} · {acc.totpEnabled ? 'TOTP مفعّل' : 'كلمة مرور فقط'}
                      {acc.lockedUntil && Date.parse(acc.lockedUntil) > Date.now() && (
                        <span className="mr-2 font-semibold text-red-700">مقفل مؤقتاً</span>
                      )}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600" dir="ltr">
                      {acc.publicKeys.ed25519Fingerprint}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600" dir="ltr">
                      {acc.publicKeys.mlDsa87Fingerprint}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
