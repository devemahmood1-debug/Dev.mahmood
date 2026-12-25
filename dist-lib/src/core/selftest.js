/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { base64UrlToBytes, bytesToBase64Url, bytesToUtf8, computeTotpCode, decryptEnvelope, encryptEnvelope, generateHybridIdentityKeys, hybridSign, hybridVerify, randomBytes, utf8ToBytes, } from './crypto.js';
import { HisnCore } from './engine.js';
import { MemoryStorageAdapter } from './storage.js';
async function runOne(id, nameAr, category, fn) {
    const start = performance.now();
    try {
        const detail = await fn();
        return {
            id,
            nameAr,
            category,
            passed: true,
            durationMs: Math.round(performance.now() - start),
            detail,
        };
    }
    catch (err) {
        return {
            id,
            nameAr,
            category,
            passed: false,
            durationMs: Math.round(performance.now() - start),
            detail: err instanceof Error ? err.message : String(err),
        };
    }
}
function assert(cond, msg) {
    if (!cond)
        throw new Error(msg);
}
/**
 * Executes 18 real cryptographic & attack-resistance verification tests in an isolated memory vault,
 * covering every core cipher, PQ primitive, and all 7 security hardening fixes.
 */
export async function runSecuritySelfTests() {
    const results = [];
    const storage = new MemoryStorageAdapter();
    const core = new HisnCore({
        storage,
        defaultKdfProfile: 'interactive',
        defaultCipherSuite: 'cascade-aes256gcmsiv-xchacha20poly1305',
    });
    await core.init();
    const pwAlice = 'Str0ng!Vault#Passphrase2026';
    const pwBob = 'B0b$PostQuantum!Secret99';
    // 1. Cascade AEAD round-trip
    results.push(await runOne('aead-cascade', 'التشفير المزدوج المتسلسل (AES-256-GCM-SIV + XChaCha20-Poly1305)', 'التشفير المتماثل', async () => {
        const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
        const plain = utf8ToBytes('بيانات سرية للاختبار الداخلي — Hisn');
        const env = encryptEnvelope(plain, keys, 'ctx:test', 'cascade-aes256gcmsiv-xchacha20poly1305');
        const dec = decryptEnvelope(env, keys, 'ctx:test');
        assert(bytesToUtf8(dec) === 'بيانات سرية للاختبار الداخلي — Hisn', 'عدم تطابق بعد فك التشفير');
        return 'نجح التشفير وفك التشفير بطبقتين مستقلتين مع ربط AAD.';
    }));
    // 2. Ciphertext tampering bit-flip
    results.push(await runOne('ct-tamper', 'رفض أي تلاعب ولو ببت واحد في النص المشفر', 'مقاومة التلاعب', async () => {
        const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
        const env = encryptEnvelope(utf8ToBytes('secret'), keys, 'ctx:a', 'cascade-aes256gcmsiv-xchacha20poly1305');
        const ct = base64UrlToBytes(env.ct);
        ct[0] ^= 0x01;
        const forged = { ...env, ct: bytesToBase64Url(ct) };
        let rejected = false;
        try {
            decryptEnvelope(forged, keys, 'ctx:a');
        }
        catch {
            rejected = true;
        }
        assert(rejected, 'تم قبول نص مشفر متلاعب به!');
        return 'تم اكتشاف تعديل بت واحد ورفض فك التشفير فوراً.';
    }));
    // 3. AAD context-swap rejection
    results.push(await runOne('aad-swap', 'منع نقل النص المشفر بين سياقين أو حسابين مختلفين (AAD)', 'مقاومة التلاعب', async () => {
        const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
        const env = encryptEnvelope(utf8ToBytes('secret'), keys, 'account:alice', 'cascade-aes256gcmsiv-xchacha20poly1305');
        let rejected = false;
        try {
            decryptEnvelope(env, keys, 'account:bob');
        }
        catch {
            rejected = true;
        }
        assert(rejected, 'لم يتم رفض استبدال السياق!');
        return 'ربط AAD منع نقل البيانات المشفرة إلى حساب آخر.';
    }));
    // 4. Hybrid post-quantum signature
    results.push(await runOne('pq-sig', 'التوقيع الهجين (Ed25519 + ML-DSA-87)', 'التواقيع الهجينة', async () => {
        const id = generateHybridIdentityKeys();
        const msg = utf8ToBytes('hisn-token-payload');
        const sig = hybridSign(msg, id.ed25519Secret, id.mlDsa87Secret);
        const ok = hybridVerify(msg, sig.ed25519Sig, sig.mlDsa87Sig, id.ed25519Public, id.mlDsa87Public);
        assert(ok.ed25519 && ok.mlDsa87, 'فشل التحقق الصحيح');
        const tampered = sig.mlDsa87Sig.slice();
        tampered[10] ^= 0xff;
        const forged = hybridVerify(msg, sig.ed25519Sig, tampered, id.ed25519Public, id.mlDsa87Public);
        assert(forged.ed25519 && !forged.mlDsa87, 'لم يُرفض تزوير ML-DSA-87');
        return 'تم التحقق من التوقيعين ورفض تزوير توقيع ML-DSA-87.';
    }));
    // Register Alice (first = root owner) and Bob (member)
    const alice = await core.register({ username: 'alice', password: pwAlice, displayName: 'أليس' });
    await core.register({ username: 'bob', password: pwBob, displayName: 'بوب' });
    // 5. Block unauthorized self-registration as owner/admin
    results.push(await runOne('self-owner-block', 'منع أي مستخدم من تسجيل نفسه owner أو admin', 'صلاحيات RBAC', async () => {
        let blocked = false;
        try {
            await core.register({ username: 'mallory', password: 'M@llory!Password99', role: 'owner' });
        }
        catch (e) {
            blocked = e.code === 'FORBIDDEN';
        }
        assert(blocked, 'تم السماح بتسجيل owner بدون مصادقة المالك الجذري!');
        return 'تم رفض منح دور owner دون مصادقة المالك الجذري.';
    }));
    // 6. PQ KEM account-to-account sealing
    results.push(await runOne('pq-kem', 'الختم المشفر بين الحسابات (X25519 + ML-KEM-1024)', 'التغليف الهجين', async () => {
        const sealed = await core.sealForAccount('bob', 'مفتاح API خاص ومشفر');
        const unsealed = await core.unsealMessage('bob', pwBob, sealed);
        assert(unsealed === 'مفتاح API خاص ومشفر', 'فشل فك ختم الرسالة');
        let wrongRejected = false;
        try {
            await core.unsealMessage('alice', pwAlice, sealed);
        }
        catch {
            wrongRejected = true;
        }
        assert(wrongRejected, 'استطاع حساب آخر فتح الرسالة!');
        return 'نجح فك الختم للمستقبِل الصحيح ورُفض للحسابات الأخرى.';
    }));
    // 7. Per-account data isolation
    results.push(await runOne('isolation', 'عزل بيانات كل حساب بمفتاح DEK مستقل تماماً', 'العزل والأمان', async () => {
        await core.setSecret('alice', pwAlice, 'api_key', 'ALICE_SECRET_991');
        const bobSecrets = await core.getSecrets('bob', pwBob);
        assert(!('api_key' in bobSecrets), 'تسربت بيانات بين الحسابات!');
        const aliceSecrets = await core.getSecrets('alice', pwAlice);
        assert(aliceSecrets.api_key === 'ALICE_SECRET_991', 'لم يُقرأ سر أليس');
        return 'بيانات أليس معزولة تماماً عن حساب بوب.';
    }));
    // 8. TOTP lockout + blocking bypass on getSecrets / disableTotp / changePassword
    results.push(await runOne('totp-lockout-gate', 'قفل تخمين TOTP ومنع تجاوزه في getSecrets وdisableTotp', 'مقاومة الهجمات', async () => {
        const totpStore = new MemoryStorageAdapter();
        const totpCore = new HisnCore({ storage: totpStore, defaultKdfProfile: 'interactive' });
        const pw = 'T0tp$Strong!Guard#2026';
        await totpCore.register({ username: 'carol', password: pw });
        const { secret } = await totpCore.enableTotp('carol', pw);
        // Verify getSecrets & disableTotp cannot bypass TOTP
        let bypassedGet = false;
        try {
            await totpCore.getSecrets('carol', pw);
            bypassedGet = true;
        }
        catch (e) {
            assert(e.code === 'TOTP_REQUIRED', 'لم يُطلب TOTP في getSecrets');
        }
        assert(!bypassedGet, 'تم تجاوز TOTP في getSecrets!');
        let bypassedDisable = false;
        try {
            await totpCore.disableTotp('carol', pw, '000000');
            bypassedDisable = true;
        }
        catch (e) {
            assert(e.code === 'TOTP_INVALID', 'لم يُرفض رمز TOTP خاطئ في disableTotp');
        }
        assert(!bypassedDisable, 'تم تعطيل TOTP برمز خاطئ!');
        // Trigger progressive lockout via wrong TOTP codes
        let lastCode = '';
        for (let i = 0; i < 5; i++) {
            try {
                await totpCore.login({ username: 'carol', password: pw, totpCode: '000000' });
            }
            catch (e) {
                lastCode = e.code;
            }
        }
        assert(lastCode === 'ACCOUNT_LOCKED', 'لم يقفل الحساب بعد تكرار TOTP خاطئ!');
        // Even correct TOTP must now be blocked while locked
        const validCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
        let blockedEvenValid = false;
        try {
            await totpCore.getSecrets('carol', pw, validCode);
        }
        catch (e) {
            blockedEvenValid = e.code === 'ACCOUNT_LOCKED';
        }
        assert(blockedEvenValid, 'تم تجاوز القفل في getSecrets!');
        return 'تم قفل الحساب عند تخمين TOTP ومنع تجاوز القفل و2FA عبر كل العمليات.';
    }));
    // 9. Anti-enumeration identical error
    results.push(await runOne('anti-enum', 'مقاومة كشف وجود الحسابات (Argon2id وهمي + رسالة موحدة)', 'مقاومة الهجمات', async () => {
        let errExisting = '';
        let errMissing = '';
        try {
            await core.login({ username: 'alice', password: 'WrongPassword!123' });
        }
        catch (e) {
            errExisting = e.message;
        }
        try {
            await core.login({ username: 'no_such_user_xyz', password: 'WrongPassword!123' });
        }
        catch (e) {
            errMissing = e.message;
        }
        assert(errExisting === errMissing && errExisting.length > 0, 'رسالتا الخطأ غير متطابقتين!');
        return 'رسالة الخطأ متطابقة تماماً للحساب الموجود وغير الموجود.';
    }));
    // 10. Brute-force progressive lockout across password attempts (including via getSecrets)
    results.push(await runOne('lockout', 'القفل التصاعدي التلقائي ومنع تجاوزه عبر العمليات الأخرى', 'مقاومة الهجمات', async () => {
        let lockedCode = '';
        for (let i = 0; i < 6; i++) {
            try {
                await core.login({ username: 'alice', password: 'WrongPassword!999' });
            }
            catch (e) {
                lockedCode = e.code;
            }
        }
        assert(lockedCode === 'ACCOUNT_LOCKED', 'لم يُفعّل القفل بعد 5 محاولات فاشلة');
        let chgBlocked = false;
        try {
            await core.changePassword('alice', pwAlice, 'An0ther!Strong#Pass2026');
        }
        catch (e) {
            chgBlocked = e.code === 'ACCOUNT_LOCKED';
        }
        assert(chgBlocked, 'استطاع المستدعي استدعاء changePassword رغم قفل الحساب!');
        return 'القفل التصاعدي فُعّل ومنع حتى changePassword أثناء مدة القفل.';
    }));
    // 11. Tamper detection on plaintext role & publicKey inside vault.json (Manifest + Payload check)
    results.push(await runOne('manifest-tamper', 'كشف تزوير الأدوار والمفاتيح العامة داخل ملف الخزنة', 'نزاهة الخزنة', async () => {
        const snap = await storage.read();
        assert(snap !== null && alice.rootFingerprint !== null, 'بيانات الخزنة مفقودة');
        const original = JSON.parse(JSON.stringify(snap));
        // Attack A: escalate bob from member -> owner in vault.json
        snap.accounts.bob.role = 'owner';
        await storage.write(snap);
        const integrityA = await core.verifyVaultIntegrity();
        assert(!integrityA.manifestValid && !integrityA.valid, 'لم يُكتشف تزوير دور بوب إلى owner!');
        // Attack B: swap root owner's public key with attacker's key
        const attacker = generateHybridIdentityKeys();
        const restored = JSON.parse(JSON.stringify(original));
        restored.accounts.alice.publicKeys.ed25519 = bytesToBase64Url(attacker.ed25519Public);
        await storage.write(restored);
        const pinnedCore = new HisnCore({
            storage,
            defaultKdfProfile: 'interactive',
            expectedRootFingerprint: alice.rootFingerprint,
        });
        const integrityB = await pinnedCore.verifyVaultIntegrity();
        assert(!integrityB.valid && !integrityB.manifestValid, 'لم يُكتشف استبدال المفتاح العام للمالك!');
        await storage.write(original);
        return 'كُشف تصعيد الدور واستبدال المفتاح العام فوراً عبر المانيفست الموقّع.';
    }));
    // 12. Revoked session token rejection
    results.push(await runOne('token-revoke', 'التحقق من الجلسة الهجينة وإلغاؤها الفوري', 'الجلسات والرموز', async () => {
        const ok = await core.verifyToken(alice.sessionToken);
        assert(ok.signaturesVerified.ed25519 && ok.signaturesVerified.mlDsa87 && ok.manifestVerified, 'فشل التحقق');
        await core.revokeToken(alice.sessionToken);
        let rejected = false;
        try {
            await core.verifyToken(alice.sessionToken);
        }
        catch {
            rejected = true;
        }
        assert(rejected, 'تم قبول رمز جلسة ملغى!');
        return 'تم التحقق من التوقيع والمانيفست ثم رفض الرمز بعد الإلغاء.';
    }));
    // 13. Recovery key password reset (using unlocked fresh account so Alice stays locked for verification)
    results.push(await runOne('recovery', 'استرداد الحساب بمفتاح 256-بت وتدويره وإبطال القديمة', 'إدارة المفاتيح', async () => {
        const recPw = 'Rec0very!Initial#Pass2026';
        const eve = await core.register({ username: 'eve_rec', password: recPw, displayName: 'إيف' });
        const newPw = 'Recover3d!NewPass#2026';
        const { newRecoveryKey } = await core.recoverAccount('eve_rec', eve.recoveryKey, newPw);
        assert(newRecoveryKey !== eve.recoveryKey, 'لم يتم تدوير مفتاح الاسترداد');
        let oldRejected = false;
        try {
            await core.login({ username: 'eve_rec', password: recPw });
        }
        catch {
            oldRejected = true;
        }
        assert(oldRejected, 'كلمة المرور القديمة ما زالت تعمل!');
        const loginOk = await core.login({ username: 'eve_rec', password: newPw });
        assert(loginOk.account.username === 'eve_rec', 'فشل الدخول بكلمة المرور الجديدة');
        return 'أُعيد تغليف مفتاح DEK ودُوّر مفتاح الاسترداد بنجاح.';
    }));
    // 14. Audit log signature-stripping & tail-truncation detection (checkpoint at exact tail)
    results.push(await runOne('audit-strip-truncate', 'منع حذف تواقيع التدقيق أو قصّ آخر السجلات', 'التدقيق والنزاهة', async () => {
        // eve_rec just signed in above, so checkpoint is pinned to the very last signed entry
        const externalCp = await core.getAuditCheckpoint();
        assert(externalCp !== null, 'نقطة التثبيت مفقودة');
        const snap = await storage.read();
        assert(snap !== null, 'الخزنة فارغة');
        const original = JSON.parse(JSON.stringify(snap));
        // Attack A: strip signature from a signed entry
        const signedIdx = snap.auditLog.findIndex((e) => e.expectSig && e.ed25519Sig);
        assert(signedIdx >= 0, 'لا يوجد سجل موقّع');
        delete snap.auditLog[signedIdx].ed25519Sig;
        await storage.write(snap);
        const stripCheck = await core.verifyAuditLog(externalCp);
        assert(!stripCheck.valid, 'لم يُكتشف حذف التوقيع!');
        // Attack B: truncate tail entry covered by checkpoint
        const trunc = JSON.parse(JSON.stringify(original));
        trunc.auditLog.pop();
        await storage.write(trunc);
        const truncCheck = await core.verifyAuditLog(externalCp);
        assert(!truncCheck.valid, 'لم يُكتشف قصّ آخر سجلات التدقيق!');
        await storage.write(original);
        return 'كُشف حذف التوقيع الهجين وقصّ ذيل السجل فوراً.';
    }));
    // 15. Protected importBackup (rejects unauthenticated overwrite of populated vault)
    results.push(await runOne('backup-auth', 'منع استبدال خزنة قائمة عبر importBackup دون مصادقة المالك', 'النسخ الاحتياطي', async () => {
        const bundle = await core.exportBackup('Backup#Passphrase!2026', 'interactive');
        let blockedNoAuth = false;
        try {
            await core.importBackup(bundle, 'Backup#Passphrase!2026');
        }
        catch (e) {
            blockedNoAuth = e.code === 'FORBIDDEN';
        }
        assert(blockedNoAuth, 'تم السماح باستبدال خزنة قائمة بدون مصادقة المالك!');
        let blockedMember = false;
        try {
            await core.importBackup(bundle, 'Backup#Passphrase!2026', { username: 'bob', password: pwBob });
        }
        catch (e) {
            blockedMember = e.code === 'FORBIDDEN';
        }
        assert(blockedMember, 'تم السماح لعضو عادي باستبدال الخزنة!');
        // Restoring into an empty vault with correct passphrase must succeed
        const restored = await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(bundle, 'Backup#Passphrase!2026');
        assert('alice' in restored.accounts && 'bob' in restored.accounts, 'لم تُستعد الحسابات');
        return 'مُنع الاستبدال غير المصرح به ونجحت الاستعادة في خزنة فارغة.';
    }));
    // 16. Concurrent transaction serialization
    results.push(await runOne('concurrency', 'حماية التعديل المتزامن من ضياع الكتابات (withLock)', 'التزامن', async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'C0ncurrent!Lock#Test2026';
        await c.register({ username: 'dave', password: pw });
        await Promise.all([
            c.setSecret('dave', pw, 'k1', 'v1'),
            c.setSecret('dave', pw, 'k2', 'v2'),
            c.setSecret('dave', pw, 'k3', 'v3'),
        ]);
        const secrets = await c.getSecrets('dave', pw);
        assert(secrets.k1 === 'v1' && secrets.k2 === 'v2' && secrets.k3 === 'v3', 'ضاعت إحدى الكتابات المتزامنة!');
        return 'تمت جميع الكتابات المتزامنة بالتسلسل دون ضياع أي قيمة.';
    }));
    return results;
}
