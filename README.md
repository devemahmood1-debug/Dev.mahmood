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
- **التوقيع الهجين:** `Ed25519` + `ML-DSA-87` (FIPS 204) على الجلسات ومانيفست الصلاحيات وسجل التدقيق ونقطة التثبيت.
- **تبادل المفاتيح الهجين:** `X25519` + `ML-KEM-1024` (FIPS 203) لختم الأسرار بين الحسابات دون معرفة كلمة مرور المستقبِل.
- **الصدق الهندسي بشأن حالة التدقيق:** الحزم الكلاسيكية (`@noble/hashes`، `@noble/ciphers`، `@noble/curves`) ناضجة ومدقَّقة مستقلّاً تاريخياً ضمن منظومة Noble، بينما حزمة `@noble/post-quantum` أحدث عمراً ويجب مراجعة إصدارها وملاحظاتها الأمنية قبل اعتمادها في أنظمة شديدة الحساسية.

## الحمايات المطبّقة في الإصدار `0.2.0`

- قفل تصاعدي موحّد يطبّق على أخطاء **كلمة المرور وTOTP ومفتاح الاسترداد** معاً.
- بوابة تحقق واحدة (`authenticateAndUnlock`) في جميع العمليات الحساسة (`login`, `getSecrets`, `setSecret`, `deleteSecret`, `unsealMessage`, `changePassword`, `enableTotp`, `disableTotp`, `deleteAccount`, `setRole`, `importBackup`).
- منع تسجيل أي حساب كـ `owner` أو `admin` بدون مصادقة المالك الجذري، وتوقيع مانيفست الصلاحيات والمفاتيح العامة هجيناً (`SignedVaultManifest`) مع دعم تثبيت البصمة الجذرية (`expectedRootFingerprint`).
- منع استبدال خزنة قائمة عبر `importBackup` دون مصادقة المالك الجذري.
- حماية سجل التدقيق بعلم `expectSig` مدمج في الهاش ونقطة تثبيت موقّعة (`SignedAuditCheckpoint`) تكشف حذف التواقيع وقصّ الذيل وإعادة كتابة التاريخ.
- قفل ملف ذرّي عابر للعمليات (`O_CREAT | O_EXCL` via `'wx'`) مع تسلسل داخلي للمعاملات داخل `Node`، و`AsyncMutex` + Web Locks في المتصفح.
- منع تمرير الأسرار (`--password`, `--val`, `--key` للاسترداد) مباشرة على سطر الأوامر لمنع حفظها في سجل الطرفية.

## أمثلة CLI بأمر واحد

```bash
npm run -s hisn -- selftest
npm run -s hisn -- init --kdf standard --suite cascade --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json
npm run -s hisn -- verify-vault --pin-root "<ROOT_FINGERPRINT>" --json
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
});

await auth.init();
const { account, recoveryKey, sessionToken, rootFingerprint } = await auth.register({
  username: 'admin',
  password: process.env.HISN_PW!,
});

const verified = await auth.verifyToken(sessionToken, 'accounts:admin');
```
