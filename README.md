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

## الحمايات المطبّقة في الإصدار `0.3.0` (`hisn-vault/v3`)

- **سجل تدقيق لا يقبل حذف نقطة التثبيت أو قلب `expectSig`:** غياب `auditCheckpoint` في خزنة مأهولة يُعد فشلاً مباشراً، كما أن قائمة `ALWAYS_SIGNED_AUDIT_TYPES` تفرض `expectSig === true` وتوقيعين هجينين صالحين (`Ed25519 + ML-DSA-87`) حتى لو أُعيد حساب سلسلة `SHA-512` كاملة.
- **فرض TOTP ومنع إعادة الإرسال من داخل الحمولة المشفرة فقط:** لا يعتمد التحقق إطلاقاً على `record.totp.enabled` أو `record.totp.lastStepUsed` غير المحميين في `vault.json` (لا يُمزجان ولا يُسرّب آخر وقت دخول)، بل على `payload.totpSecret` و`payload.totpLastStepUsed` المشفّرين بمفتاح DEK حصرياً.
- **التحقق من حدود Argon2id (`KDF_LIMITS`):** فحص `alg` و`m` و`t` و`p` و`m*t` وطول `salt` قبل الاشتقاق في تسجيل الدخول والنسخ الاحتياطي وتغليف المفاتيح لمنع استنزاف الذاكرة/المعالج أو خفض الأمان.
- **تخزين IndexedDB آمن:** انتظار اكتمال المعاملة (`tx.oncomplete` / `tx.onerror` / `tx.onabort`) في القراءة والكتابة والمسح، ورفض أي خزنة تالفة أو بإصدار `schema` غير معروف بدلاً من استبدالها بصمت.
- **حماية مفاتيح وأدوار جميع الحسابات وحذفها بأمان:** يحصل العضو المسجل ذاتياً على شهادة ذاتية هجينة (`selfCert`)، وتُدرج أدوار `owner`/`admin`/`viewer` (وأي عضو موثّق عبر `endorseAccount`) داخل `accountGrants` في المانيفست. وعند حذف حساب موثّق عبر `deleteAccount` يلزم تمرير `ownerAuth` لإزالة منحته وإعادة توقيع المانيفست حتى يمكن إعادة تسجيل الاسم نفسه لاحقاً دون كسر النزاهة.
- **منع إرجاع المانيفست القديم (Rollback):** يحمل `SignedVaultManifest` رقم إصدار تصاعدياً (`version`) يرتفع مع كل تعديل دور أو توثيق أو حذف حساب موثّق، ويمكن تثبيت الحد الأدنى خارج الخزنة عبر `minManifestVersion` أو `--min-manifest-version`.
- **حماية `wipeVault()`:** مسح خزنة تحتوي على حسابات يتطلب مصادقة المالك الجذري (`ownerAuth`) لمنع الالتفاف على حماية `importBackup`.
- **كسر قفل ملف خالٍ من السباق (Race-Free Lockfile):** لا يُحذف أي قفل ما دامت عمليته (PID) حيّة مهما طال عمره؛ وتتم إزالة أقفال العمليات الميتة أو التالفة عبر حارس حصري `.lock.breaking` مع إعادة قراءة والتحقق من تطابق الـ `token`.
- **واجهة بإعداد `standard` (64 MiB) افتراضياً:** مع إتاحة `interactive` (16 MiB) و`paranoid` (128 MiB) وتوضيح فرق الأداء والمقاومة.
- **حمايات `0.2.0` المستمرة:** قفل تصاعدي موحّد يشمل أخطاء كلمة المرور وTOTP ومفتاح الاسترداد، وبوابة تحقق واحدة (`authenticateAndUnlock`)، ورفض الأسرار الخام (`--password`, `--val`, `--key` للاسترداد) على سطر الأوامر.

## أمثلة CLI بأمر واحد

```bash
npm run -s hisn -- selftest
npm run -s hisn -- init --kdf standard --suite cascade --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- endorse --owner-user admin --user member1 --owner-password-env HISN_PW --json
npm run -s hisn -- verify-vault --pin-root "<ROOT_FINGERPRINT>" --min-manifest-version 2 --json
npm run -s hisn -- audit --json
```

## الدمج كمكتبة (SDK)

```ts
import { HisnCore } from 'hisn-auth';
import { FileStorageAdapter } from 'hisn-auth/node';

const auth = new HisnCore({
  storage: new FileStorageAdapter('.hisn-vault/vault.json'),
  defaultKdfProfile: 'standard',
  expectedRootFingerprint: process.env.HISN_ROOT_FP,
  minManifestVersion: Number(process.env.HISN_MIN_MANIFEST_VER || '1'),
});

await auth.init();
const { sessionToken, rootFingerprint, manifestVersion } = await auth.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

const verified = await auth.verifyToken(sessionToken, 'accounts:admin');
```
