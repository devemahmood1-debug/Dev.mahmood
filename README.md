# hisn-auth (حصن) — نواة حسابات محلية مشفّرة مفتوحة المصدر

مكتبة وأداة طرفية مفتوحة المصدر (رخصة **MIT**) تتيح لأي مطور دمج نظام حسابات ومصادقة محلية مشفّرة داخل تطبيقه (Node.js، Termux، Electron، Tauri، أو تطبيقات الويب المحلية Offline-First) بدون خادم خارجي.

## التثبيت بأمر واحد (Node / Termux / أي طرفية)

```bash
# بعد رفع المستودع على GitHub:
npm install github:USERNAME/REPO

# يجري بناء dist-lib تلقائياً عبر prepare عند تثبيت مستودع Git

# أو للبناء والتشغيل المحلي من هذا المجلد:
npm run build:lib
node dist-lib/cli.js selftest
```

## المنظومة التشفيرية المستخدمة (بدون تبسيط)

- **اشتقاق المفاتيح:** `Argon2id` (RFC 9106) + `HKDF-SHA512` (RFC 5869) بمفاتيح معزولة النطاق.
- **التشفير المتماثل المزدوج (Cascade AEAD):** `AES-256-GCM-SIV` (RFC 8452) داخل `XChaCha20-Poly1305` (256-بت / nonce 192-بت) مع ربط السياق عبر `AAD`.
- **التوقيع الهجين:** `Ed25519` + `ML-DSA-87` (FIPS 204) على الجلسات ومانيفست الصلاحيات وشهادات الأعضاء الذاتية وسجل التدقيق ونقطة التثبيت.
- **تبادل المفاتيح الهجين:** `X25519` + `ML-KEM-1024` (FIPS 203) لختم الأسرار بين الحسابات دون معرفة كلمة مرور المستقبِل.
- **الصدق الهندسي بشأن حالة التدقيق:** الحزم الكلاسيكية (`@noble/hashes`، `@noble/ciphers`، `@noble/curves`) ناضجة ومدقَّقة مستقلّاً تاريخياً ضمن منظومة Noble، بينما حزمة `@noble/post-quantum` أحدث عمراً ويجب مراجعة إصدارها وملاحظاتها الأمنية قبل اعتمادها في أنظمة شديدة الحساسية.

## المعمارية المعيارية لمنصة `HISN 2.0` (إصدار الحزمة `0.4.0` — متوافق مع `hisn-vault/v3`)

> **ملاحظة الإصدار والهيكلة:** رقم الحزمة في `package.json` هو `0.4.0`، بينما يشير `HISN 2.0` إلى مرحلة المعمارية المعيارية الجديدة داخل `src/core/`. تبقى حزم React/Vite/Tailwind في نفس `package.json` لتشغيل العرض التفاعلي في بيئة المعاينة الموحّدة؛ ويمكن فصل المكتبة لاحقاً إلى monorepo مستقل (`packages/core`, `packages/cli`, `apps/demo`) عند النشر التجاري.

أُعيد تنظيم النواة إلى وحدات مجال مستقلة. الواجهة المدعومة للمستهلكين هي `Hisn.create()`، وتبقى `HisnCore` ومحركات التشفير والتفويض والتدقيق تفاصيل داخلية غير مصدّرة من جذر الحزمة:

- **`src/core/identity/identity-validator.ts`:** تطبيع والتحقق من أسماء المستخدمين ومعرّفات الأجهزة ومطابقة المفاتيح العامة.
- **`src/core/authentication/{totp-engine,session-engine}.ts`:** التحقق من `TOTP` داخل الحمولة المشفرة، وإصدار/فحص الجلسات الهجينة؛ وإثبات الجهاز يتم بتحدٍ عشوائي صادر من النواة، قصير العمر وأحادي الاستخدام، موقّع بـ `Ed25519` (`DeviceChallenge` / `DeviceProof`). تُحدّ التحديات المعلّقة إلى 16 لكل حساب و1024 لكل مثيل.
- **`src/core/authorization/{policy-engine,permission-engine}.ts`:** محرك `RBAC + ABAC` مع منع تجاوز نطاق الموارد والإجراءات، واستهلاك موافقات المالك فقط داخل عمليات النواة التي تستطيع تسجيل حدث التدقيق الموقّع (`hisn-approval/v1`).
- **`src/core/keys/key-manager.ts` & `src/core/vault/vault-engine.ts`:** تغليف `DEK` والختم/فك الختم الهجين (`X25519 + ML-KEM-1024`).
- **`src/core/audit/audit-engine.ts` & `src/core/integrity/integrity-engine.ts`:** سلسلة التدقيق الهجينة، تنقيح `JSON/Bearer/PEM` المتكرر وإعادة التنقيح عند التصدير، ومطابقة `TOKEN_REVOKED` مع `revokedTokenIds`.
- **`src/core/storage/{storage-interface,indexeddb-adapter,file-adapter}.ts`:** محوّلات التخزين مع حد أقصى `16 MiB` (`MAX_VAULT_FILE_BYTES`) قبل القراءة، مع بقاء re-exports متوافقة في `policy.ts` و`audit.ts` و`storage.ts` و`node-storage.ts`.
- **`src/core/sdk.ts` (`Hisn.create()`):** واجهة SDK موحّدة لا تعيد كائن `HisnCore` الداخلي؛ تعرض `accounts`، `sessions`، `devices.challenge/register/revoke`، `approvals`، `permissions`، `totp`، `vault.getSecret/getSecrets/setSecret/deleteSecret`، `recovery`، `backup`، `audit`، و`integrity`.

## تغييرات التحصين في `0.4.0` (`hisn-vault/v3`)

- **منع تزوير `MFA` و`deviceId`:** تُوقَّع `claims.mfa` و`claims.deviceId` داخل رمز الجلسة الهجين؛ ويصدر النظام تحدياً عشوائياً أحادي الاستخدام لمدة 120 ثانية، مرتبطاً بالخزنة والحساب والجهاز، ولا تُقبل إعادة استخدامه. التحديات محفوظة بذاكرة مثيل النواة، لذا يلزم طلب تحدٍ جديد بعد إعادة تشغيل التطبيق. الحد الأقصى 16 تحدياً معلّقاً لكل حساب و1024 لكل مثيل لمنع استنزاف الذاكرة من حساب واحد.
- **حدود المدخلات غير الموثوقة:** تُرفض كلمات المرور الأطول من 4096 وحدة UTF-16، وتُفحص أطوال تواقيع الأجهزة وموافقات المالك ونقاط التدقيق قبل فك Base64URL. تُقيّد الرسائل المختومة إلى 1 MiB وملفات النسخ إلى حجم متوافق مع حد الخزنة (16 MiB) قبل hashing أو فك التشفير.
- **فرض الصلاحيات داخل النواة:** تُشتق موارد وأفعال عمليات الأسرار وفك الختم من العملية الفعلية داخل النواة؛ ولا تُقبل قيم `resource/action` التي يرسلها المستدعي كبديل عن المورد المستهدف. كما يمنع محرك السياسات تجاوز نطاق `ABAC` عبر الرجوع إلى `RBAC` على مورد خارج النطاق. توفر `vault.getSecret(key)` قراءة مفتاح واحد بسياسة مستقلة، بينما تبقى `vault.getSecrets()` عملية قراءة شاملة ذات صلاحية ونطاق منفصلين. تُرفض عمليات المصادقة بكلمة المرور عندما تفشل سلامة سجل التدقيق؛ ويُسمح بتجاوز فحص الخزنة القديمة فقط لمصادقة استعادة النسخ، مع فحص النسخة المستوردة بالكامل قبل كتابتها.
- **ترتيب تقييم السياسات (4 خطوات):** (1) المنع الصريح `deny` يغلب كل شيء ← (2) قواعد `allow` المستهدِفة (ABAC) إن وُجدت تمنع التراجع إلى `RBAC` إذا فشلت شروط `deviceIds` أو `requireMfa` ← (3) تراجع `RBAC` فقط عند عدم وجود قاعدة مستهدِفة ← (4) المنع الافتراضي (**Default Deny**).
- **موافقة المالك أحادية الاستخدام (`PENDING_OWNER_APPROVAL`):** تُستهلك فقط داخل عملية خزنة تمتلك مفاتيح الحساب الخاصة لتوقيع حدث `OWNER_APPROVAL_USED`؛ ويُتحقق من سلسلة سجل التدقيق الموقّعة لمنع إعادة الموافقة عند حذف سجل `usedApprovalIds`. لا يستهلك `verifyToken` الموافقة لأنه ليس مسار تنفيذ.
- **إبطال رموز الجلسة الموقّع وسياسة عدم الطرد (`CAPACITY_EXCEEDED`):** تتطلب `revokeToken(token, signerAuth)` مصادقة صاحب الجلسة أو المالك الجذري لتوقيع `TOKEN_REVOKED` وتحديث `auditCheckpoint`؛ ولا تُحذف الرموز غير المنتهية إطلاقاً عند الامتلاء بل تفشل العملية بـ `CAPACITY_EXCEEDED`. يتحقق `IntegrityEngine` من تطابق أحداث `TOKEN_REVOKED` مع `state.revokedTokenIds`.
- **التحقق البنيوي وحدّ `16 MiB`:** تُطبّق `validateVaultStateSchema()` قبل الكتابة وبعد القراءة في محوّلات التخزين الدائمة؛ ويُحسب الحد بوحدات بايت UTF-8 لا بعدد محارف JavaScript.
- **تنقيح سجل التدقيق المتقدم:** تنقيح متكرر لكائنات JSON وحقول الأسرار و`Bearer` ومفاتيح `PEM` و`hisn1.*` و`eyJ*` و`HISN-*`، مع إعادة التنقيح عند تصدير تقرير التدقيق (`buildAuditExportReport()`).
- **تخزين IndexedDB وFileStorageAdapter:** ينتظر `IndexedDbStorageAdapter` اكتمال المعاملة (`tx.oncomplete`) ويدعم Web Locks API عند توفرها؛ ويفرض `FileStorageAdapter` احتواء `realpath`، والتحقق البنيوي قبل الكتابة وبعد القراءة، وحدّ `16 MiB` بوحدات UTF-8 bytes. محوّل `MemoryStorageAdapter` داخلي للاختبارات فقط ويسمح بحقن حالات تالفة عمداً.

## أمثلة CLI والاختبارات (46 اختباراً أمنياً) واختبارات تكامل Node

```bash
npm test

npm run -s hisn -- init --kdf standard --suite cascade --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_TOKEN='<TOKEN>' npm run -s hisn -- revoke --user admin --password-env HISN_PW --token-env HISN_TOKEN --json

# لا تمرّر session tokens أو رموز TOTP مباشرة في argv؛ استخدم --token-env/--token-stdin
# و --totp-env/--totp-stdin.
npm run -s hisn -- verify-vault --pin-root "<ROOT_FINGERPRINT>" --min-manifest-version 2 --json
npm run -s hisn -- audit --json
npm run -s hisn -- health --json
```

## الدمج كمكتبة (`Hisn.create()` SDK)

```ts
import { Hisn } from 'hisn-auth';
import { FileStorageAdapter } from 'hisn-auth/node';

const hisn = await Hisn.create({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  security: {
    kdf: 'standard',
    expectedRootFingerprint: process.env.HISN_ROOT_FP,
    minManifestVersion: Number(process.env.HISN_MIN_MANIFEST_VER || '1'),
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

const { sessionToken } = await hisn.accounts.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

// يفحص التوقيع الهجين، المانيفست، وسياسات ABAC/MFA/device:
const verified = await hisn.sessions.verify(sessionToken, 'accounts:admin');
// قراءة سر واحد مع تفويض ABAC على المفتاح نفسه:
const apiKey = await hisn.vault.getSecret('admin', process.env.HISN_PW!, 'api_key');

// إبطال موقّع يحدّث auditCheckpoint:
await hisn.sessions.revoke(sessionToken, {
  username: 'admin',
  password: process.env.HISN_PW!,
});
const health = await hisn.integrity.healthReport();
```

