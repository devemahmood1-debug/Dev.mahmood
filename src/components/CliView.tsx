/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { useState } from 'react';
import { Copy, Check } from 'lucide-react';

interface CliSnippet {
  title: string;
  desc: string;
  cmd: string;
}

const SNIPPETS: CliSnippet[] = [
  {
    title: '01. تثبيت المكتبة في أي تطبيق أو Termux بأمر واحد',
    desc: 'بعد نشر المستودع على GitHub يمكن لأي مطور تثبيتها مباشرة واستدعاء أمر hisn-auth.',
    cmd: 'npm install github:USERNAME/REPO',
  },
  {
    title: '02. تشغيل الاختبارات الأمنية (16 اختباراً)',
    desc: 'يشمل التشفير المزدوج، قفل TOTP، منع تجاوز القفل، كشف تزوير المانيفست، وحماية التدقيق والتزامن.',
    cmd: 'npm run -s hisn -- selftest',
  },
  {
    title: '03. تهيئة خزنة محلية مشفّرة (v2)',
    desc: 'تُكتب بملف قفل متزامن وصلاحيات 0700 للمجلد و0600 للملف.',
    cmd: 'npm run -s hisn -- init --kdf standard --suite cascade --json',
  },
  {
    title: '04. إنشاء حساب المالك الجذري الأول',
    desc: 'يُنشئ المالك الجذري ويوقّع مانيفست الصلاحيات ويعيد rootFingerprint للتثبيت داخل تطبيقك.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json",
  },
  {
    title: '05. حفظ سر معزول بدون تسريب القيمة بسجل الطرفية',
    desc: 'تم منع --val المباشر؛ تمرّر القيمة عبر --val-env أو --val-stdin أو الإدخال المخفي.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json",
  },
  {
    title: '06. فحص نزاهة الخزنة والمانيفست مع تثبيت البصمة الجذرية',
    desc: 'يتحقق من عدم تصعيد الأدوار أو استبدال المفاتيح العامة أو قصّ سجل التدقيق.',
    cmd: 'npm run -s hisn -- verify-vault --pin-root "<ROOT_FINGERPRINT>" --json',
  },
  {
    title: '07. استدعاء النسخة الاحتياطية بأمان',
    desc: 'استبدال خزنة قائمة يتطلب مصادقة المالك الجذري عبر --owner-user و --owner-password-env.',
    cmd: "HISN_BK='Backup#Passphrase!2026' HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- import --in backup.hisn.json --password-env HISN_BK --owner-user admin --owner-password-env HISN_PW --json",
  },
];

const SDK_SNIPPET = `import { HisnCore } from 'hisn-auth';
import { FileStorageAdapter } from 'hisn-auth/node';

const auth = new HisnCore({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  defaultKdfProfile: 'standard',
  // optional: pin the rootFingerprint returned by the first register() call
  // expectedRootFingerprint: process.env.HISN_ROOT_FP,
});

await auth.init();
const { account, recoveryKey, sessionToken, rootFingerprint } = await auth.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

const verified = await auth.verifyToken(sessionToken, 'accounts:admin');
const integrity = await auth.verifyVaultIntegrity();
console.log(verified.manifestVerified, integrity.auditValid);`;

export function CliView() {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyText = async (id: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-slate-200 bg-white p-5">
        <h2 className="text-base font-semibold text-slate-900">التثبيت والاستدعاء بأمر واحد عبر الطرفية</h2>
        <p className="text-xs leading-relaxed text-slate-600 mt-1">
          تم تجهيز الحزمة باسم <code className="font-mono text-slate-900">hisn-auth</code> مع مخرجات{' '}
          <code className="font-mono text-slate-900">dist-lib</code> مبنية مسبقاً بدون حاجة لتثبيت أدوات تطوير إضافية على Termux أو السيرفرات،
          وتمنع تمرير كلمات المرور أو الأسرار مباشرة عبر وسائط سطر الأوامر.
        </p>
      </div>

      <div className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white overflow-hidden">
        {SNIPPETS.map((s) => (
          <div key={s.title} className="p-5 space-y-2.5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="text-sm font-semibold text-slate-900">{s.title}</div>
                <div className="text-xs text-slate-500 mt-0.5">{s.desc}</div>
              </div>
              <button
                type="button"
                onClick={() => copyText(s.title, s.cmd)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
              >
                {copiedId === s.title ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedId === s.title ? 'تم النسخ' : 'نسخ'}</span>
              </button>
            </div>
            <pre
              dir="ltr"
              className="overflow-x-auto rounded-lg bg-slate-950 p-3.5 font-mono text-xs text-slate-100 leading-relaxed"
            >
              <code>{s.cmd}</code>
            </pre>
          </div>
        ))}
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
        <div className="flex items-center justify-between gap-4">
          <h3 className="text-sm font-semibold text-slate-900">الدمج المباشر كمكتبة TypeScript / JavaScript</h3>
          <button
            type="button"
            onClick={() => copyText('sdk', SDK_SNIPPET)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
          >
            {copiedId === 'sdk' ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copiedId === 'sdk' ? 'تم النسخ' : 'نسخ'}</span>
          </button>
        </div>
        <pre
          dir="ltr"
          className="overflow-x-auto rounded-lg bg-slate-950 p-4 font-mono text-xs text-slate-100 leading-relaxed"
        >
          <code>{SDK_SNIPPET}</code>
        </pre>
      </div>
    </div>
  );
}
