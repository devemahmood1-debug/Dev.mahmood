# حصن (Hisn) — نواة حسابات محلية مفتوحة المصدر

نواة إدارة حسابات ومصادقة محلية مفتوحة المصدر (رخصة **MIT**) تعمل بدون سيرفر أو سحابة، مبنية بتشفير عالمي هجين مقاوم للكم وقابلة للتشغيل والاستدعاء بأمر واحد من الطرفية أو كـ SDK داخل أي تطبيق TypeScript/JavaScript.

## المواصفات التشفيرية (مكتبات `@noble/*` مدقّقة)

- **اشتقاق المفاتيح وتجزئة كلمات المرور:** Argon2id (RFC 9106) مع `salt` عشوائي 256-بت وتوسيع مفاتيح معزولة النطاق عبر HKDF-SHA512.
- **التشفير المزدوج المتسلسل (Cascade AEAD):** AES-256-GCM-SIV (RFC 8452) داخل XChaCha20-Poly1305 (256-بت / nonce 192-بت) مع ربط السياق عبر AAD.
- **التوقيع الهجين المقاوم للكم:** Ed25519 + ML-DSA-87 (NIST FIPS 204 Level-5) على رموز الجلسات وسجل التدقيق.
- **تبادل المفاتيح الهجين:** X25519 + ML-KEM-1024 (NIST FIPS 203 Level-5) لختم الأسرار بين الحسابات دون مشاركة كلمات المرور.
- **الحماية من الهجمات:** مقارنة بزمن ثابت (constant-time)، مقاومة كشف وجود الحسابات (Argon2id وهمي + رسالة موحّدة)، قفل تصاعدي ضد التخمين، تصفير المفاتيح في الذاكرة، مصادقة ثنائية TOTP (RFC 6238)، سجل تدقيق متسلسل بـ SHA-512 وموقّع هجيناً، وكتابة ملفات ذرّية بصلاحيات `0700 / 0600`.

## التشغيل السريع بأمر واحد من الطرفية

```bash
# 1. تشغيل الاختبارات الأمنية (12 اختباراً حقيقياً)
npm run -s hisn -- selftest

# 2. تهيئة خزنة محلية مشفّرة
npm run -s hisn -- init --kdf standard --json

# 3. إنشاء حساب (كلمة المرور عبر متغير بيئة لتجنب حفظها بسجل الطرفية)
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- register --user admin --password-env HISN_PW --json

# 4. تسجيل الدخول وإصدار رمز جلسة هجين
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- login --user admin --password-env HISN_PW --json

# 5. التحقق من رمز الجلسة وصلاحية معينة
npm run -s hisn -- verify --token "<TOKEN>" --perm accounts:admin --json

# 6. حفظ وقراءة سر معزول داخل خزنة الحساب
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- data set --user admin --key api_key --val "secret-value" --password-env HISN_PW --json
HISN_PW='Str0ng!Vault#Passphrase2026' npm run -s hisn -- data get --user admin --password-env HISN_PW --json

# 7. فحص سلامة سجل التدقيق
npm run -s hisn -- audit --json
```

يمكن استبدال `npm run -s hisn --` مباشرة بـ `npx tsx cli.ts` لاستدعائها من أي لغة برمجة (Python, Go, Rust, C#, Bash, Electron, Tauri) مع `--json`.

## الدمج كمكتبة (SDK)

```ts
import { HisnCore, MemoryStorageAdapter } from './src/core/index.ts';

const auth = new HisnCore({ storage: new MemoryStorageAdapter() });
await auth.init({ kdfProfile: 'standard' });
const { account, recoveryKey, sessionToken } = await auth.register({
  username: 'admin',
  password: 'Str0ng!Vault#Passphrase2026',
});
const verified = await auth.verifyToken(sessionToken, 'accounts:admin');
```
