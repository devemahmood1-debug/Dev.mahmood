# السياسة الأمنية ونموذج التهديد — hisn-auth v0.5.0

## التحصين الإضافي في `v0.5.0`

- سياسات ABAC الأولية الممررة إلى `HisnCore.init({ policies })` تبقى مرتبطة بالخزنة الفارغة فقط؛ أول تسجيل للمالك الجذري يوقّع لقطة السياسات الهجينة ويحفظها مع الحساب وحدث `POLICY_CONFIG_UPDATED` ضمن نفس قفل التخزين وكتابة الخزنة. لا توجد نافذة بعد إنشاء الحساب تكون فيها سياسات التهيئة غير محفوظة. ولا يمكن حقن سياسات في خزنة موجودة، بما فيها الخزن القديمة التي لا تحتوي `policyConfig`.
- قبل تسجيل المالك، تُخزّن القائمة في حقل v3 اختياري `policyBootstrap` مع SHA-512 canonical hash كي تتشارك كل مثيلات النواة نفس التهيئة عبر التخزين. كل مثيل يثبت hash الذي شاهده ويرفض استبدال البيان أو حذفه أثناء بقاء المثيل حياً. هذا hash يكشف التلف غير المقصود ولا يثبت أصالة إعدادات خزنة لم يُسجّل مالكها بعد؛ يظل هذا الجزء ضمن حدّ Trust-on-First-Use، ويجب تثبيت بصمة المالك خارجياً بعد التسجيل. بعد توقيع `policyConfig`، إعادة فتح SDK بالقائمة المطابقة مسموحة دون أي تغيير للحالة، بينما أي اختلاف يحتاج `persistPolicies()` بمصادقة المالك.
- تغييرات سياسات الخزن الموجودة تمر حصراً عبر `persistPolicies()` مع مصادقة المالك الجذري وتوقيع لقطة السياسات.
- قراءة تعريفات السياسات تتطلب جلسة موثقة وصلاحية `audit:read`.
- رُبطت السياسات الموجودة في الذاكرة بمعرّف كل خزنة، بما في ذلك الخزن التي لا تملك لقطة سياسات محفوظة؛ تبديل الخزنة يمسح الحالة السابقة.
- لا يتغير تنسيق `hisn-vault/v3` ولا تنسيق التشفير أو اشتقاق المفاتيح. هذا التحديث لا يتضمن ادعاء تدقيق مستقل أو اعتماد FIPS/CMVP.

## حالة تدقيق التبعيات التشفيرية (بشفافية)

تعتمد المكتبة حصرياً على منظومة `@noble/*` (بدون تشفير مخصص):
- **`@noble/hashes` (2.5.x):** Argon2id، HKDF-SHA512، HMAC، SHA-512 — مستخدمة على نطاق واسع ومدقَّقة تاريخياً ضمن منظومة Noble.
- **`@noble/ciphers` (2.5.x):** AES-256-GCM-SIV، XChaCha20-Poly1305 — مصممة بمقاومة توقيت برمجية ومدقَّقة تاريخياً.
- **`@noble/curves` (2.5.x):** Ed25519، X25519 — مدقَّقة تاريخياً.
- **`@noble/post-quantum` (0.8.x):** ML-DSA-87 (FIPS 204)، ML-KEM-1024 (FIPS 203) — تنفيذ أحدث لم يُحظَ بعد بنفس مستوى المراجعة والتدقيق التاريخي طويل الأمد للحزم الكلاسيكية. لهذا تُدمَج **بشكل هجين** مع Ed25519 وX25519 بحيث لا تسقط الأمان الكلاسيكي لو وُجد خلل مستقبلي في الخوارزمية الأحدث.

> **تنبيه مهني:** استخدام خوارزميات ما بعد الكم والتشفير المزدوج يرفع كلفة الهجوم التشفيري المستقبلي، لكنه لا يعالج أخطاء المنطق أو الصلاحيات أو اختراق نظام التشغيل؛ لذا تُختبر الضمانات المنطقية والتشغيلية مباشرة عبر حزمة الفحص الذاتي (`selftest`) واختبارات تكامل Node (`tests/integration.mjs`) ومجموعة الاختبارات العدائية وفحص المستهلك الخارجي (`tests/adversarial.mjs`) ومجموعة `vectors` و`fuzz`. لا تغني الاختبارات الداخلية عن مراجعة أمنية مستقلة (third-party audit).

## الضمانات المنفّذة في `v0.4.0` (`hisn-vault/v3`)

1. **بوابة مصادقة موحّدة (`authenticateAndUnlock`):** لا توجد عملية حساسة تتجاوز القفل التصاعدي أو TOTP أو مطابقة `accountId`/`username`/`vaultId`/`publicKeys` المشفرة داخل payload.
2. **فرض TOTP ومنع إعادة الإرسال من داخل الحمولة المشفرة وحدها:** يُقرأ سر TOTP وعدّاد آخر خطوة مستخدمة (`totpLastStepUsed`) من داخل `payload` المشفر بـ DEK حصرياً دون أي مزج مع `record.totp.enabled` أو `record.totp.lastStepUsed` (لا يُخزَّن فيهما قرار أمني ولا آخر خطوة دخول، فيمتنع تعطيل الدخول عبر تعديلهما).
3. **حدود صارمة لمعاملات Argon2id (`KDF_LIMITS`):** تتحقق `assertValidKdfParams()` قبل كل استدعاء لـ `argon2idAsync` (في تسجيل الدخول والنسخ الاحتياطي وتغليف المفاتيح) من أن `alg === 'argon2id'` و`m` بين `16384..262144 KiB` (مضاعف 8) و`t` بين `2..8` و`p` بين `1..4` و`m * t <= 1_048_576` وطول `salt` بين `16..64` بايت لمنع DoS أو خفض الأمان.
4. **قفل تخمين موحّد:** فشل كلمة المرور أو TOTP أو مفتاح الاسترداد يزيد عدّاد الفشل ويقفل الحساب تصاعدياً (5 ← 30ث حتى 3600ث).
5. **حماية الأدوار والمفاتيح العامة لجميع الحسابات:**
   - المالك الجذري يوقّع `SignedVaultManifest` بـ `Ed25519 + ML-DSA-87` ويضمّن `accountGrants` لجميع حسابات `owner`/`admin`/`viewer` وأي عضو يوثَّق عبر `endorseAccount()`.
   - العضو المسجّل ذاتياً يحمل شهادة ذاتية هجينة (`selfCert`) تغطي مفاتيح `Ed25519` و`ML-DSA-87` و`X25519` و`ML-KEM-1024` ودور `member`، وتُفحص قبل الختم والتوثيق والتحقق من الجلسة.
   - **حذف الحسابات وإعادة تسجيل الاسم:** حذف حساب موثّق داخل `accountGrants` يتطلب `ownerAuth` لإزالة منحته وإعادة توقيع المانيفست ورفع `version++`، كما يرفض `register()` إعادة استخدام اسم لا يزال يحمل منحة قديمة دون مصادقة المالك الجذري.
6. **مقاومة إرجاع المانيفست (Rollback):** يزداد `manifest.version` تصاعدياً مع كل تغيير دور أو توثيق أو حذف حساب موثّق؛ تمرير `minManifestVersion` (مخزّن خارج الخزنة) يرفض أي لقطة أقدم.
7. **حماية `importBackup` و`wipeVault`:** استبدال خزنة مأهولة أو مسحها عبر `wipeVault()` يتطلب مصادقة المالك الجذري (`ownerAuth`).
8. **سلامة سجل التدقيق:**
   - غياب `auditCheckpoint` في خزنة مأهولة يُعد فشلاً فورياً.
   - الأحداث الحساسة في `ALWAYS_SIGNED_AUDIT_TYPES` تفشل فوراً إذا حُذفت تواقيعها أو قُلبت `expectSig` إلى `false` حتى مع إعادة حساب سلسلة `SHA-512`.
   - تُحفظ المفاتيح العامة للحسابات المحذوفة في `archivedPublicKeys` بالمعرّف الفريد لإبقاء التاريخ قابلاً للتحقق، ويمكن تمرير `externalCheckpoint` مخزّن خارج الخزنة لكشف قصّ الذيل.
9. **تخزين موثوق ومتزامن:**
   - `IndexedDbStorageAdapter` ينتظر اكتمال المعاملة (`tx.oncomplete` / `tx.onerror` / `tx.onabort`) ويرفض أي خزنة تالفة أو بإصدار `schema` غير معروف بدلاً من معاملتها كخزنة فارغة.
   - `FileStorageAdapter` يجمع تسلسل الوعود داخل العملية مع ملف قفل حصري (`'wx'`) عابر للعمليات، ولا يحذف قفلاً حيّاً مهما طال عمره؛ كما يحمي حذف الأقفال اليتيمة (PID ميت) أو التالفة بحارس `.lock.breaking` مع إعادة التحقق من الـ `token`.
10. **نظافة أسرار CLI:** تُرفض وسائط `--password` و`--new-password` و`--owner-password` و`--val` و`--key` (للاسترداد) على سطر الأوامر، وتُقبل فقط عبر متغيرات البيئة أو `stdin` أو الإدخال المخفي.
11. **تصلّب HISN 2.0 الإضافي (P0–P1):**
    - **ربط MFA والجهاز داخل التوقيع الهجين:** تُستخرج `mfa` و`deviceId` حصراً من `SessionClaims` الموقّعة (`claims.mfa` يُضبط فقط بعد نجاح `TOTP` فعلياً، و`claims.deviceId` فقط بعد تحقق توقيع `Ed25519` لجهاز مسجّل في `payload.trustedDevices`).
    - **فرض الصلاحيات داخل النواة:** `getSecrets()` و`setSecret()` و`deleteSecret()` و`unsealMessage()` و`verifyToken(token, perm, ctx)` تمر جميعها عبر `PermissionEngine`.
    - **ترتيب تقييم `PolicyEngine` وعدم التراجع:** (1) `deny` ← (2) قواعد `allow` المستهدِفة (تمنع التراجع إلى `RBAC` إذا فشلت شروط `deviceIds` أو `requireMfa`) ← (3) تراجع `RBAC` فقط دون قاعدة مستهدِفة ← (4) `Default Deny`. كما تُعزل السياسات بنسخ عميق و`Object.freeze()` مع رفض الحقول المجهولة.
    - **`PENDING_OWNER_APPROVAL` أحادي الاستخدام:** يُمنع التنفيذ حتى يُقدَّم `OwnerApprovalToken` (`hisn-approval/v1`) موقّع بـ `Ed25519 + ML-DSA-87`، مقيّد بـ `(vaultId, requesterId, permission, resource, action)` وبمدة صلاحية قصيرة (حد أقصى 15 دقيقة)، ومُسجَّل استهلاكه في `state.usedApprovalIds`.
    - **إبطال موقّع ورفض آمن عند الامتلاء:** تتطلب `revokeToken(token, signerAuth)` مصادقة صاحب الجلسة أو المالك الجذري لتوقيع `TOKEN_REVOKED` وتحديث `auditCheckpoint`؛ ولا تُطرد الرموز غير المنتهية إطلاقاً عند الامتلاء (`CAPACITY_EXCEEDED`). يتحقق `IntegrityEngine` من تطابق أحداث `TOKEN_REVOKED` السارية مع `state.revokedTokenIds`.
    - **التحقق البنيوي الكامل وحدّ الحجم:** يتحقق `validateVaultStateSchema()` من كل `AuditEntry` و`auditCheckpoint` و`manifest` و`selfCert` و`usedApprovalIds` ورفض `__proto__`/`constructor`/`prototype`، مع فرض `MAX_VAULT_FILE_BYTES = 16 MiB` قبل القراءة في `FileStorageAdapter` و`IndexedDbStorageAdapter`.
    - **تنقيح JSON وإعادة التنقيح عند التصدير:** ينقّح `redactAuditDetail()` كائنات JSON المتداخلة وحقول الأسرار و`Bearer` و`PEM` و`hisn1.*` و`eyJ*` و`HISN-*`، ويعيد `buildAuditExportReport()` تنقيح كل إدخال عند التصدير.
    - `assertValidKdfParams()` يُلزم بوجود `alg === 'argon2id'` صراحةً، وتُنفَّذ `getVaultSummary()` داخل `withLock()`.
  - **حماية Confused Deputy وعزل `getSecret()`:** لا تقبل عمليات الخزنة (`getSecret`, `getSecrets`, `setSecret`, `deleteSecret`, `unsealMessage`) تجاوز `resource` أو `action` من المستدعي؛ وتُشتق داخلياً من المورد الفعلي (`secret:<key>`). كما تفشل `getSecrets()` بشكل آمن (`FORBIDDEN`) إذا استهدف منع صريح أي مفتاح داخل الخزنة.
  - **مقاومة إعادة التشغيل ومنع إتلاف التحدي وتعداد الحسابات (`DeviceProof`):** يتطلب إثبات الجهاز تحدي CSPRNG بطول **32 بايت بالضبط** وبترميز `Base64URL` قياسي ومعرّف `challengeId` معتم يصدر عبر `issueDeviceChallenge()` (`hisn-device-auth/v3:${vaultId}:${challengeId}:${deviceId}:${challenge}:${expiresAt}` دون كشف `accountId`). يحتفظ `ChallengeStore` داخلياً بربط `accountId` عبر `StoredDeviceChallenge` ويفرض `MemoryChallengeStore` حصصاً قابلة للتهيئة لكل جهاز ولكل حساب وللإجمالي دون طرد التحديات غير المنتهية. أُزيل مسار `consume()` قبل التحقق ونمط `peek()` ثم `consume()` المنفصل، وأصبحت واجهة `ChallengeStore` تُلزم بتنفيذ `save()` و`consumeIf(digest, nowSec, predicate)` الذرّيتين. (يجب على التطبيقات المضيفة إضافة تحديد معدل طلبات على طبقة الشبكة.)
  - **إبطال الجلسات الفوري وتوثيق MFA:** ترفع `revokeDevice()` و`confirmTotpEnrollment()` (بعد `beginTotpEnrollment()`) و`disableTotp()` قيمة `tokenVersion` فوراً لإبطال جميع الجلسات السابقة، وتختم الجلسات الموثقة فعلياً بـ `mfaAt` و`mfaMethod: 'totp'`. تم إزالة `enableTotp()` غير المؤكّد.
  - **فحص النزاهة الشامل للاستعادة والتشفير والملفات:** ينفّذ `importBackup()` فحص `validateBackupBundleSchema()` وتطابق `vaultId` و`IntegrityEngine.verify()` (مانيفست، إصدار rollback، بصمة الجذر، التدقيق، نقطة التثبيت، واتساق الإبطال). وترفض `encryptEnvelope()`/`decryptEnvelope()` أطوال المفاتيح والـ nonces الخاطئة والنص المبتور و`nInner` في النمط المفرد. ويُبلغ `verifyAuditLog()` عن `latestCheckpointIndex` و`unanchoredTailCount`، كما يُطابق `redactAuditDetail()` صيغ `snake_case` و`kebab-case` و`camelCase`.

## حدود صريحة (مهاجم يملك كتابة مطلقة على القرص أو المتصفح)

- **لتعطيل هجوم استبدال/إرجاع الملف بالكامل:** يجب أن يحتفظ التطبيق المستضيف خارج `vault.json` بثلاث مراسٍ (anchors): `expectedRootFingerprint` و`minManifestVersion` و`externalCheckpoint`. بدونها لا يستطيع أي نظام ملفات محلي منع مهاجم يستبدل ملف الخزنة بأكمله بلقطة قديمة صالحة تشفيرياً أو يعيد تهيئة خزنة جديدة بمفاتيحه.
- **سياسة أمان المحتوى (CSP):** يتضمن `index.html` وسم `<meta http-equiv="Content-Security-Policy">` كخط دفاع أساسي؛ لكن عند النشر الإنتاجي يجب إرسال ترويسة `Content-Security-Policy` من خادم الويب نفسه (لأن وسم `meta` لا يطبّق توجيهات مثل `frame-ancestors`).
- **تزامن IndexedDB:** عند غياب Web Locks API في متصفح أو بيئة قديمة، يعمل القفل داخل التبويب الواحد فقط ولا يضمن منع الكتابة المتزامنة بين تبويبين مفتوحين معاً.
- **ذاكرة JavaScript:** يتم تصفير مصفوفات البايتات (`Uint8Array`) الخاصة بالمفاتيح وكلمات المرور داخل كتل `finally`، ويوفر `VaultView` زر «قفل الخزنة ومسح الذاكرة» لمسح حالة الواجهة، لكن **لا يمكن في JavaScript ضمان محو كامل للذاكرة**؛ فالنصوص غير القابلة للتعديل (`string`) ونسخها تبقى خاضعة لجامع القمامة (GC).
- **قبل الاستخدام التجاري الحساس:** يُنصح بإجراء مراجعة أمنية مستقلة (third-party audit) لدمجك الخاص وتكوين ملف `standard` (64 MiB) أو `paranoid` (128 MiB).

## الإفصاح المسؤول عن الثغرات الأمنية (Responsible Vulnerability Disclosure)

- يُرجى **عدم** نشر تفاصيل أي ثغرة أمنية مشتبه بها في Issues عامة.
- أرسل بلاغاً خاصاً عبر **GitHub Private Vulnerability Reporting** (Security Advisories) في المستودع، أو مباشرة إلى مشرف المشروع مع تضمين: إصدار `hisn-auth`، وخطوات إعادة الإنتاج الدنيا، والأثر المتوقع.
- سيتم تأكيد الاستلام ومراجعة البلاغ والعمل على إصلاح متبوع بتحديث `SECURITY.md` و`CHANGELOG.md` واختبار انحدار (regression test) قبل الإعلان العام.

## وثائق الهندسة الأمنية المرافقة

- نموذج التهديد والهندسة الأمنية: `docs/THREAT_MODEL.md`
- التصميم التشفيري والمعاملات الفعلية: `docs/CRYPTOGRAPHY.md`
- مطابقة المعايير والفجوات بصدق: `docs/STANDARDS_MAPPING.md`
- مرجع الواجهات ودليل الترحيل ومصفوفة التوافق: `docs/API_AND_MIGRATION.md`
- جاهزية التدقيق الأمني وسجل النتائج (Security Findings Register): `SECURITY_AUDIT_READINESS.md`
- سجل التغييرات وإرشادات المساهمة: `CHANGELOG.md` و`CONTRIBUTING.md`

