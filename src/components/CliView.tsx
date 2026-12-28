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
    title: '02. تشغيل حزمة الفحص الذاتي الأمني (selftest)',
    desc: 'يشمل التشفير المزدوج، حدود Argon2id الصارمة، فحص المخطط، إبطال الرموز الموقّعة، محرك السياسات ABAC، وتنقيح التدقيق (منفصل عن vectors/integration/adversarial/fuzz).',
    cmd: 'npm run -s hisn -- selftest',
  },
  {
    title: '03. تهيئة خزنة محلية مشفّرة (v3)',
    desc: 'تُكتب بقفل ملف يراعي حياة العملية (PID) وصلاحيات 0700 للمجلد و0600 للملف.',
    cmd: 'npm run -s hisn -- init --kdf standard --suite cascade --json',
  },
  {
    title: '04. إنشاء حساب المالك الجذري الأول',
    desc: 'يُنشئ المالك الجذري ويوقّع مانيفست الصلاحيات ويعيد rootFingerprint وmanifestVersion للتثبيت خارج الخزنة.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json",
  },
  {
    title: '05. حفظ سر معزول بدون تسريب القيمة بسجل الطرفية',
    desc: 'تم منع --val المباشر؛ تمرّر القيمة عبر --val-env أو --val-stdin أو الإدخال المخفي.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json",
  },
  {
    title: '06. فحص نزاهة الخزنة والمانيفست مع منع الإرجاع (rollback)',
    desc: 'يتحقق من عدم تصعيد الأدوار أو استبدال مفاتيح أي حساب أو قصّ التدقيق أو إعادة مانيفست أقدم.',
    cmd: 'npm run -s hisn -- verify-vault --pin-root "<ROOT_FINGERPRINT>" --min-manifest-version 2 --json',
  },
  {
    title: '07. توثيق مفاتيح عضو داخل المانيفست الموقّع',
    desc: 'يدرج العضو ومفاتيحه العامة داخل accountGrants ويرفع رقم إصدار المانيفست.',
    cmd: "HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- endorse --owner-user admin --user member1 --owner-password-env HISN_PW --json",
  },
  {
    title: '08. استدعاء النسخة الاحتياطية بأمان',
    desc: 'استبدال خزنة قائمة يتطلب مصادقة المالك الجذري عبر --owner-user و --owner-password-env.',
    cmd: "HISN_BK='Backup#Passphrase!2026' HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- import --in backup.hisn.json --password-env HISN_BK --owner-user admin --owner-password-env HISN_PW --json",
  },
  {
    title: '09. استخراج تقرير الصحة الأمنية (خالي من الأسرار)',
    desc: 'يعيد حالة التدقيق، توزيع KDF، الحسابات المقفلة، استهلاك الإبطال، والتوصيات الأمنية.',
    cmd: 'npm run -s hisn -- health --json',
  },
];

const SDK_SNIPPET = `import { Hisn } from 'hisn-auth';
import { FileStorageAdapter } from 'hisn-auth/node';

const hisn = await Hisn.create({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  security: {
    kdf: 'standard',
    // persist both values outside vault.json to defeat disk-rollback attacks:
    // expectedRootFingerprint: process.env.HISN_ROOT_FP,
    // minManifestVersion: Number(process.env.HISN_MIN_MANIFEST_VER),
  },
  policies: [
    {
      id: 'secrets-mfa',
      effect: 'allow',
      permissions: ['vault:read', 'vault:write'],
      requireMfa: true,
    },
  ],
});

const { sessionToken, manifestVersion } = await hisn.accounts.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

const verified = await hisn.sessions.verify(sessionToken, 'accounts:admin');
const health = await hisn.integrity.healthReport();
console.log(manifestVersion, verified.manifestVerified, health.integrity.auditValid);`;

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
