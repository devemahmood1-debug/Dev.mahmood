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
    title: '01. تشغيل الاختبارات الأمنية (12 اختباراً)',
    desc: 'يتحقق من التشفير المزدوج والتوقيع الهجين ومقاومة التلاعب والقفل التصاعدي.',
    cmd: 'npm run -s hisn -- selftest',
  },
  {
    title: '02. تهيئة خزنة محلية مشفّرة',
    desc: 'ينشئ ملف .hisn-vault/vault.json بصلاحيات 0700 للمجلد و0600 للملف.',
    cmd: 'npm run -s hisn -- init --kdf standard --suite cascade --json',
  },
  {
    title: '03. إنشاء حساب جديد',
    desc: 'تمرير كلمة المرور عبر متغير بيئة يمنع ظهورها في سجل الطرفية.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json",
  },
  {
    title: '04. تسجيل الدخول وإصدار جلسة هجينة',
    desc: 'يُصدر رمز جلسة موقّع بـ Ed25519 + ML-DSA-87 جاهز للاستخدام في تطبيقك.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- login --user admin --password-env HISN_PW --json",
  },
  {
    title: '05. التحقق من الجلسة وصلاحية RBAC',
    desc: 'استدعِ هذا الأمر من أي تطبيق (Python / Go / Rust / Electron / Node).',
    cmd: 'npm run -s hisn -- verify --token "<TOKEN>" --perm accounts:admin --json',
  },
  {
    title: '06. حفظ وقراءة الأسرار المعزولة',
    desc: 'تُشفَّر كل قيمة بمفتاح DEK الخاص بالحساب فقط.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- data set --user admin --key api_key --val 'secret-123' --password-env HISN_PW --json",
  },
  {
    title: '07. ختم رسالة لما بعد الكم (X25519 + ML-KEM-1024)',
    desc: 'تشفير سر لحساب آخر باستخدام مفاتيحه العامة فقط دون معرفة كلمة مروره.',
    cmd: "npm run -s hisn -- seal --to admin --msg 'مفتاح سري' --out sealed.json --json",
  },
  {
    title: '08. فحص سلامة سجل التدقيق',
    desc: 'يتحقق من سلسلة SHA-512 والتوقيعات الهجينة لكل سجل منذ البداية.',
    cmd: 'npm run -s hisn -- audit --json',
  },
];

const SDK_SNIPPET = `import { HisnCore, FileStorageAdapter } from './src/core/engine.ts';

const auth = new HisnCore({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  defaultKdfProfile: 'standard',
});

await auth.init();
const { account, recoveryKey, sessionToken } = await auth.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

const verified = await auth.verifyToken(sessionToken, 'accounts:admin');
console.log(verified.signaturesVerified); // { ed25519: true, mlDsa87: true }`;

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
        <h2 className="text-base font-semibold text-slate-900">التشغيل والاستدعاء بأمر واحد عبر الطرفية</h2>
        <p className="text-xs leading-relaxed text-slate-600 mt-1">
          يمكن استدعاء أي أمر عبر <code className="font-mono text-slate-900">npm run hisn --</code> أو مباشرة بـ{' '}
          <code className="font-mono text-slate-900">npx tsx cli.ts</code>، مع خيار{' '}
          <code className="font-mono text-slate-900">--json</code> للحصول على استجابة منظمة سهلة القراءة من أي لغة برمجة.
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
