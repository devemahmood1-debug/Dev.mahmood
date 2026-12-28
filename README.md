# hisn-auth (حصن) — نواة حسابات محلية مشفّرة مفتوحة المصدر

مكتبة وأداة طرفية مفتوحة المصدر (رخصة **MIT**) تتيح لأي مطور دمج نظام حسابات ومصادقة محلية مشفّرة داخل تطبيقه (Node.js، Termux، Electron، Tauri، أو تطبيقات الويب المحلية Offline-First) بدون خادم خارجي.

## التثبيت بأمر واحد (Node / Termux / أي طرفية)

```bash
# بعد رفع المستودع على GitHub:
npm install github:devemahmood1-debug/Dev.mahmood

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

## المعمارية المعيارية لمنصة `HISN 2.0` (إصدار الحزمة `0.5.0` — متوافق مع `HisnCore` و`hisn-vault/v3`)

> **ملاحظة الإصدار والهيكلة:** رقم الحزمة في `package.json` هو `0.5.0`، بينما يشير `HISN 2.0` إلى مرحلة المعمارية المعيارية الجديدة داخل `src/core/`. نُقلت حزم الواجهة والبناء (`react`, `react-dom`, `vite`, `tailwindcss`, `@tailwindcss/vite`, `@vitejs/plugin-react`, `lucide-react`) إلى `devDependencies` بحيث تبقى `dependencies` التشغيلية للمكتبة محصورة في حزم `@noble/*` الأربع فقط.

أُعيد تنظيم النواة إلى وحدات مجال مستقلة مع إبقاء `HisnCore` كواجهة متوافقة عكسياً:

- **`src/core/identity/identity-validator.ts`:** تطبيع والتحقق من أسماء المستخدمين ومعرّفات الأجهزة ومطابقة المفاتيح العامة.
- **`src/core/authentication/{totp-engine,session-engine}.ts`:** التحقق من `TOTP` داخل الحمولة المشفرة فقط، وإصدار/فحص الجلسات الهجينة مع `claims.mfa` الموقّع وإثبات ملكية الجهاز `Ed25519` (`DeviceProof`).
- **`src/core/authorization/{policy-engine,permission-engine}.ts`:** محرك `RBAC + ABAC` غير قابل للتعديل الخارجي (`deep clone + Object.freeze`) بترتيب تقييم من 4 خطوات، وإصدار واستهلاك رموز موافقة المالك `OwnerApprovalToken` (`hisn-approval/v1`).
- **`src/core/keys/key-manager.ts` & `src/core/vault/vault-engine.ts`:** تغليف `DEK` والختم/فك الختم الهجين (`X25519 + ML-KEM-1024`).
- **`src/core/audit/audit-engine.ts` & `src/core/integrity/integrity-engine.ts`:** سلسلة التدقيق الهجينة، تنقيح `JSON/Bearer/PEM` المتكرر وإعادة التنقيح عند التصدير، ومطابقة `TOKEN_REVOKED` مع `revokedTokenIds`.
- **`src/core/storage/{storage-interface,indexeddb-adapter,file-adapter}.ts`:** محوّلات التخزين مع حد أقصى `16 MiB` (`MAX_VAULT_FILE_BYTES`) بقياس بايتات UTF-8، مع بقاء re-exports متوافقة في `policy.ts` و`audit.ts` و`storage.ts` و`node-storage.ts`.
- **`src/core/sdk.ts` (`Hisn.create()`):** واجهة SDK موحّدة: `accounts`، `sessions`، `devices`، `approvals`، `permissions`، `totp`، `vault`، `recovery`، `backup`، `audit`، و`integrity`.

## التحصين الأمني في `0.5.0`

- **تهيئة ABAC ذرّياً:** لا تُقبل سياسات bootstrap إلا عند إنشاء خزنة فارغة عبر `HisnCore.init({ policies })`. تُرفض محاولة حقن السياسات في خزنة موجودة، حتى لو كانت قديمة ولا تحتوي `policyConfig`.
- **استمرارية السياسات بتوقيع المالك:** بيان `policyBootstrap` المحفوظ يضمن أن مثيلات النواة المتشاركة في التخزين ترى نفس السياسات الأولية؛ أول تسجيل للمالك الجذري يوقّعها ويحفظها مع الحساب وحدث التدقيق في كتابة واحدة. عند إعادة فتح خزنة ذات `policyConfig` موقّع، يُقبل تمرير القائمة المطابقة نفسها كعملية idempotent بلا تعديل للخزنة؛ أي اختلاف يُرفض. البيان المعلّق ليس مرجع ثقة خارجياً قبل تسجيل المالك؛ إذا كان التخزين غير موثوق، مرّر قائمة `policies` المتوقعة عند كل إعادة فتح حتى تُطابق إعدادات التطبيق. لتغيير سياسات خزنة موجودة استخدم `persistPolicies(ownerAuth, policies)`. راجع [دليل الترحيل](docs/MIGRATION_GUIDE.md).
- **حماية بيانات السياسات:** قراءة تعريفات ABAC تتطلب جلسة موثقة وصلاحية `audit:read`، وأزيلت واجهات التعديل المنفصلة غير المحمية.
- **عزل حالة الخزن:** ترتبط السياسات الموجودة في الذاكرة بمعرّف الخزنة، وتُمسح عند الانتقال إلى خزنة أخرى.
- **سلسلة توريد أكثر صرامة:** تثبيت 16 مرجع Action على SHA كامل، وفحص Gitleaks للتاريخ الكامل لجميع المراجع، مع استثناءات دقيقة لعشر مطابقات اختبارية موثّقة فقط.
- **سلامة ملفات الإصدار:** فحص `dist-lib` الملتزم به قبل إعادة البناء في CI ومسار الإصدار، ومنع إصدار tag لا يشير إلى commit موجود على `main`.
- **اكتمال الحزمة المنشورة:** تضم حزمة npm دليل الترحيل ودليل API وسجل التغييرات، ويتحقق CI من بيان `npm pack` الفعلي لمنع نشر مراجع توثيق مكسورة أو ملفات حساسة/اختبارية.
- **بيئة التطوير:** `npm run dev` مربوط افتراضياً بـ`127.0.0.1`، بينما `dev:studio` مخصص للمعاينة الشبكية الصريحة.
- **التوافق:** لا يتغير تنسيق `hisn-vault/v3` أو تنسيقات التشفير أو اشتقاق المفاتيح.
## الحمايات المطبّقة في `0.4.0` (`hisn-vault/v3` + تصلّب P0/P1)

- **منع تزوير `MFA` و`deviceId`:** تُوقَّع `claims.mfa` و`claims.deviceId` داخل رمز الجلسة الهجين فقط (`claims.mfa === true` عند نجاح `TOTP` فعلياً، و`deviceId` بعد تحقق توقيع `Ed25519` لجهاز مسجّل داخل `payload.trustedDevices`). لا يقبل `checkPermission()` أي قيمة `mfaAuthenticated` أو `deviceId` من المستدعي.
- **فرض الصلاحيات داخل النواة:** تطبق `getSecrets()` و`setSecret()` و`deleteSecret()` و`unsealMessage()` و`verifyToken(token, perm, ctx)` محرك `PermissionEngine` مباشرة (فلا يستطيع `viewer` الكتابة أو الحذف حتى بكلمة مروره الصحيحة).
- **ترتيب تقييم السياسات (4 خطوات):** (1) المنع الصريح `deny` يغلب كل شيء ← (2) قواعد `allow` المستهدِفة (ABAC) إن وُجدت تمنع التراجع إلى `RBAC` إذا فشلت شروط `deviceIds` أو `requireMfa` ← (3) تراجع `RBAC` فقط عند عدم وجود قاعدة مستهدِفة ← (4) المنع الافتراضي (**Default Deny**).
- **موافقة المالك أحادية الاستخدام (`PENDING_OWNER_APPROVAL`):** تعيد `allowed: false` وتمنع التنفيذ حتى يُمرَّر `OwnerApprovalToken` موقّع بـ `Ed25519 + ML-DSA-87`، مقيّد بـ `(vaultId, requesterId, permission, resource, action)` وبمدة صلاحية قصيرة، ويُسجَّل استهلاكه في `state.usedApprovalIds`.
- **إبطال رموز الجلسة الموقّع وسياسة عدم الطرد (`CAPACITY_EXCEEDED`):** تتطلب `revokeToken(token, signerAuth)` مصادقة صاحب الجلسة أو المالك الجذري لتوقيع `TOKEN_REVOKED` وتحديث `auditCheckpoint`؛ ولا تُحذف الرموز غير المنتهية إطلاقاً عند الامتلاء بل تفشل العملية بـ `CAPACITY_EXCEEDED`. يتحقق `IntegrityEngine` من تطابق أحداث `TOKEN_REVOKED` مع `state.revokedTokenIds`.
- **التحقق البنيوي الكامل وحدّ `16 MiB`:** يتحقق `validateVaultStateSchema()` من كل `AuditEntry` و`auditCheckpoint` و`manifest` و`selfCert` و`usedApprovalIds` والحقول المسموحة فقط، مع فحص `fs.stat()` قبل قراءة الملف.
- **تنقيح سجل التدقيق المتقدم:** تنقيح متكرر لكائنات JSON وحقول الأسرار و`Bearer` ومفاتيح `PEM` و`hisn1.*` و`eyJ*` و`HISN-*`، مع إعادة التنقيح عند تصدير تقرير التدقيق (`buildAuditExportReport()`).
- **تخزين IndexedDB وFileStorageAdapter:** ينتظر `IndexedDbStorageAdapter` اكتمال المعاملة (`tx.oncomplete`) ويدعم Web Locks API عند توفرها؛ ويفرض `FileStorageAdapter` احتواء `realpath`، وحدّ `16 MiB`، وقفل PID حي مع `fsync()` للمجلد الأب.

## أمثلة CLI والاختبارات (اختبارات أمنية + متجهات معيارية + تكامل + عدائية + Fuzzing + أداء)

```bash
npm test                     # يبني dist-lib ويشغّل selftest + vectors + integration + adversarial + fuzz
npm run build:lib
npm run test:selftest
npm run test:vectors
npm run test:integration
npm run test:adversarial
npm run test:fuzz
npm run test:bench
npm run test:coverage
npm run verify:supply-chain

npm run -s hisn -- init --kdf standard --suite cascade --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' HISN_VAL='secret-123' npm run -s hisn -- data set --user admin --key api_key --password-env HISN_PW --val-env HISN_VAL --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- data get --user admin --key api_key --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- revoke --token "<TOKEN>" --user admin --password-env HISN_PW --json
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
// إبطال موقّع يحدّث auditCheckpoint:
await hisn.sessions.revoke(sessionToken, {
  username: 'admin',
  password: process.env.HISN_PW!,
});
const health = await hisn.integrity.healthReport();
```

> كما يبقى `new HisnCore({ storage, ... })` مدعوماً بالكامل للتوافق العكسي.

## تغييرات أمنية غير متوافقة مع الإصدارات الأقدم (Breaking Security Upgrades)

1. **إزالة `resource` و`action` من خيارات عمليات الخزنة:** لم تعد دوال `getSecret` و`getSecrets` و`setSecret` و`deleteSecret` و`unsealMessage` تقبل `resource` أو `action` من المستدعي؛ تُشتق الموارد والأفعال داخلياً فقط لمنع تجاوز سياسات الصلاحيات (Confused Deputy).
2. **تحديات CSPRNG أحادية الاستخدام لإثبات الجهاز (`DeviceProof`):** لم يعد يُقبل إثبات الجهاز المبني على طابع الزمن وحده. يجب أولاً طلب تحدٍ عبر `core.issueDeviceChallenge(username, deviceId)` أو `hisn.devices.challenge(username, deviceId)` (يعيد `challengeId` معتم دون كشف `accountId` لمنع تعداد أسماء المستخدمين)، ثم توقيع رسالة `hisn-device-auth/v3:${vaultId}:${challengeId}:${deviceId}:${challenge}:${expiresAt}` بمفتاح Ed25519 الخاص بالجهاز مع إرسال `challengeId`. تُرفَض إعادة استخدام أي تحدٍ داخل الذاكرة وعبر إعادة التشغيل (`usedDeviceChallenges`).
3. **إبطال الجلسات فوراً عند إلغاء الجهاز أو تغيير MFA:** تقوم `revokeDevice()` و`confirmTotpEnrollment()` (الخطوة الثانية بعد `beginTotpEnrollment()`) و`disableTotp()` الآن برفع `tokenVersion` فوراً، فتُبطَل جميع الرموز الصادرة مسبقاً تلقائياً. تم إزالة `enableTotp()` غير المؤكّد.
4. **قراءة سر واحد معزول:** أُضيفت `getSecret(username, password, key, totpCode?, options?)` و`data get --key <name>` لتطبيق سياسات القراءة على `secret:<key>` منفرداً، كما تفشل `getSecrets()` بشكل آمن (`FORBIDDEN`) إذا وُجد منع صريح على أي مفتاح داخل الخزنة.
5. **إلزامية `ChallengeStore.consumeIf()` الذرّية (`0.4.0`):** تمت إزالة مسار التوافق القديم الذي كان يستهلك التحدي عبر `consume()` قبل التحقق من توقيع `Ed25519` وكذلك نمط `peek()` ثم `consume()` المنفصل. يجب على أي تنفيذ مخصّص لواجهة `ChallengeStore` توفير الدالتين `save(digest, meta)` و`consumeIf(digest, nowSec, predicate)` بحيث يُقيَّم `predicate` (المتضمن مطابقة البيانات والتوقيع) ويُحذَف التحدي **ذرّياً** فقط إذا عادت `predicate` بـ `true`. يرفض `SessionEngine` أي تخزين مخصّص لا يحقق هذا العقد فوراً بـ `INVALID_INPUT`.

### مثال تنفيذ `ChallengeStore` مخصّص متوافق مع `0.4.0`

```ts
import type { ChallengeStore, DeviceChallenge } from 'hisn-auth';

class CustomAtomicChallengeStore implements ChallengeStore {
  private readonly map = new Map<string, DeviceChallenge>();

  save(digest: string, meta: DeviceChallenge): void {
    if (this.map.has(digest)) throw new Error('Duplicate active challenge');
    this.map.set(digest, { ...meta });
  }

  consumeIf(
    digest: string,
    nowSec: number,
    predicate: (meta: DeviceChallenge) => boolean,
  ): DeviceChallenge | null {
    const entry = this.map.get(digest);
    if (!entry || entry.expiresAt <= nowSec) return null;
    const snapshot = { ...entry };
    if (predicate(snapshot) !== true) return null;
    if (this.map.get(digest) !== entry) return null;
    this.map.delete(digest);
    return snapshot;
  }
}
```

## الوثائق والأمثلة والحوكمة (Documentation & Governance)

- **البدء والتثبيت:** `docs/INSTALLATION.md` · `docs/QUICK_START.md` · `examples/`
- **المعمارية والمرجع:** `docs/ARCHITECTURE.md` · `docs/API_REFERENCE.md` · `docs/KEY_MANAGEMENT.md` · `docs/STORAGE_SECURITY.md` · `docs/BACKUP_AND_RECOVERY.md`
- **الأمن والمعايير والحدود:** `SECURITY.md` · `SECURITY_AUDIT_READINESS.md` · `docs/THREAT_MODEL.md` · `docs/CRYPTOGRAPHY.md` · `docs/STANDARDS_MAPPING.md` · `docs/SECURITY_LIMITATIONS.md`
- **التوافق والترحيل والإصدارات:** `docs/PLATFORM_COMPATIBILITY.md` · `docs/MIGRATION_GUIDE.md` · `docs/API_AND_MIGRATION.md` · `docs/RELEASE_PROCESS.md` · `CHANGELOG.md`
- **الحوكمة والمساهمة:** `LICENSE` · `CONTRIBUTING.md` · `CODE_OF_CONDUCT.md` · `SUPPORT.md` · `GOVERNANCE.md`

