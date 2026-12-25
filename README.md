# hisn-auth (حصن) — نواة حسابات محلية مشفّرة مفتوحة المصدر

مكتبة وأداة طرفية مفتوحة المصدر (رخصة **MIT**) تتيح لأي مطور دمج نظام حسابات ومصادقة محلية مشفّرة داخل تطبيقه (Node.js، Termux، Electron، Tauri، أو تطبيقات الويب المحلية Offline-First) بدون خادم خارجي.

## التثبيت بأمر واحد (Node / Termux / أي طرفية)

```bash
# بعد رفع المستودع على GitHub:
npm install github:USERNAME/REPO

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

## المعمارية المعيارية لمنصة `HISN 2.0` (مع توافق كامل مع `HisnCore` و`hisn-vault/v3`)

أُعيد تنظيم النواة إلى وحدات مستقلة ومسؤوليات مفصولة دون كسر التوافق مع `HisnCore` أو تنسيق `hisn-vault/v3`:

- **`src/core/validation.ts`:** التحقق الصارم من حجم وبنية رموز الجلسة (`SessionClaims`)، وأطوال المفاتيح والتواقيع الهجينة (`Ed25519`، `ML-DSA-87`، `X25519`، `ML-KEM-1024`)، والفحص البنيوي الكامل لمخطط الخزنة (`validateVaultStateSchema`) لمنع الحالات التالفة أو تلوث `__proto__`، وتقليم قائمة الإبطال (`pruneRevokedTokens`).
- **`src/core/policy.ts` (`PolicyEngine`):** محرك صلاحيات هجين `RBAC + ABAC` يطبق مبدأ المنع الافتراضي (**Default Deny**)، ويدعم الصلاحيات المخصصة، واشتراط `MFA/TOTP`، وتقييد `deviceId`، وانتهاء صلاحية القاعدة، وإشارة `requireOwnerApproval`، وأولوية المنع الصريح (`deny`).
- **`src/core/audit.ts`:** محرك تدقيق مستقل يضم `ALWAYS_SIGNED_AUDIT_TYPES` وتنقيح الأسرار التلقائي (`redactAuditDetail`) لإخفاء كلمات المرور والمفاتيح والرموز، وتصدير تقارير تدقيق JSON خالية من الأسرار (`buildAuditExportReport`).
- **`src/core/health.ts`:** تقرير صحة أمنية خالي من الأسرار (`hisn-health-report/v1`) يلخّص توزيع KDF، الحسابات المقفلة، استهلاك قائمة الإبطال، سلامة التدقيق، والتوصيات التشغيلية.
- **`src/core/sdk.ts` (`Hisn.create()`):** واجهة SDK موحّدة تقسّم المنصة إلى محركات واضحة: `accounts`، `sessions`، `permissions`، `totp`، `vault`، `recovery`، `backup`، `audit`، و`integrity`، مع بقاء `HisnCore` متاحاً مباشرة للتوافق العكسي.

## الحمايات المطبّقة في الإصدار `0.3.0` (`hisn-vault/v3` + `HISN 2.0`)

- **إبطال رموز الجلسة بأمان (`revokeToken`):** يتحقق من البنية والمطالبات وهوية الحساب والتوقيعين الهجينين (`Ed25519 + ML-DSA-87`) **قبل** إدراج `jti` في `revokedTokenIds`، مع تقليم الرموز المنتهية وفرض حد أقصى للحجم (`10,000`).
- **التحقق الصارم من `SessionClaims` ومخطط الخزنة:** يرفض `verifyToken` الرموز المتضخمة أو الحقول غير المعروفة أو عدم تطابق `username`؛ ويرفض `assertValidKdfParams()` غياب `alg === 'argon2id'` صراحةً؛ وتتحقق محوّلات التخزين والاستيراد عبر `validateVaultStateSchema()`.
- **سجل تدقيق لا يقبل حذف نقطة التثبيت أو قلب `expectSig`:** غياب `auditCheckpoint` في خزنة مأهولة يُعد فشلاً مباشراً، كما أن قائمة `ALWAYS_SIGNED_AUDIT_TYPES` تفرض `expectSig === true` وتوقيعين هجينين صالحين (`Ed25519 + ML-DSA-87`) حتى لو أُعيد حساب سلسلة `SHA-512` كاملة.
- **فرض TOTP ومنع إعادة الإرسال من داخل الحمولة المشفرة فقط:** لا يعتمد التحقق إطلاقاً على `record.totp.enabled` أو `record.totp.lastStepUsed` غير المحميين في `vault.json`، بل على `payload.totpSecret` و`payload.totpLastStepUsed` المشفّرين بمفتاح DEK حصرياً.
- **حماية المسارات والروابط الرمزية في `FileStorageAdapter`:** يتحقق `assertRealPathConfined()` من المسار الحقيقي بعد فك الروابط الرمزية (`realpath`)، ويستدعي `fsync()` للمجلد الأب بعد الاستبدال الذري مع تنظيف الملف المؤقت عند الفشل.
- **تخزين IndexedDB آمن مع توضيح قيود التزامن:** ينتظر اكتمال المعاملة (`tx.oncomplete` / `tx.onerror` / `tx.onabort`) ويرفض أي مخطط غير معروف أو تالف. تعتمد مزامنة التبويبات المتعددة على Web Locks API عند توفرها؛ وفي البيئات التي لا تدعمها يُكتفى بتسلسل داخل التبويب الواحد.
- **واجهات تشخيص آمنة بدلاً من `getStateSnapshot()`:** توفر النواة `getDiagnostics()` و`getSecurityHealthReport()` و`simulateAuditTamper()` و`exportAuditReport()`، وتستخدم الواجهة زر «قفل الخزنة ومسح الذاكرة» مع وسم CSP أساسي في `index.html`.
- **حماية مفاتيح وأدوار جميع الحسابات وحذفها بأمان:** شهادة ذاتية هجينة (`selfCert`)، و`accountGrants` في المانيفست، ورقم إصدار تصاعدي (`version`) مع `minManifestVersion`، وحماية `wipeVault()` بمصادقة المالك الجذري، وقفل ملف يراعي حياة العملية (`PID`).

## أمثلة CLI بأمر واحد (30 اختباراً أمنياً)

```bash
npm run -s hisn -- selftest
npm run -s hisn -- init --kdf standard --suite cascade --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- endorse --owner-user admin --user member1 --owner-password-env HISN_PW --json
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

const { sessionToken, manifestVersion } = await hisn.accounts.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

const verified = await hisn.sessions.verify(sessionToken, 'accounts:admin');
const health = await hisn.integrity.healthReport();
```

> كما يبقى `new HisnCore({ storage, ... })` مدعوماً بالكامل للتوافق العكسي.
