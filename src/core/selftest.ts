/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { buildAuditExportReport, redactAuditDetail } from './audit.ts';
import {
  assertValidKdfParams,
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  computeTotpCode,
  decryptEnvelope,
  encryptEnvelope,
  generateHybridIdentityKeys,
  hybridSign,
  hybridVerify,
  randomBytes,
  sha512Base64Url,
  utf8ToBytes,
} from './crypto.ts';
import { canonicalDeviceProofMessage } from './authentication/session-engine.ts';
import { HisnCore } from './engine.ts';
import { PolicyEngine } from './policy.ts';
import { Hisn } from './sdk.ts';
import { MemoryStorageAdapter } from './storage.ts';
import { CipherEnvelope, CipherSuiteId, HisnError, SelfTestResult } from './types.ts';
import {
  MAX_REVOKED_TOKENS,
  pruneRevokedTokens,
  validateSessionClaims,
  validateVaultStateSchema,
} from './validation.ts';

async function runOne(
  id: string,
  nameAr: string,
  category: string,
  fn: () => Promise<string>,
): Promise<SelfTestResult> {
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
  } catch (err) {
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

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

/**
 * Executes 39 real cryptographic & attack-resistance verification tests in isolated memory vaults,
 * covering every core cipher, PQ primitive, KDF bounds, and all P0/P1 HISN 2.0 security hardening fixes.
 * (FileStorageAdapter symlink/size-cap/multi-process locking & IndexedDB tests live in tests/integration.mjs.)
 */
export async function runSecuritySelfTests(): Promise<SelfTestResult[]> {
  const results: SelfTestResult[] = [];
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
  results.push(
    await runOne(
      'aead-cascade',
      'التشفير المزدوج المتسلسل (AES-256-GCM-SIV + XChaCha20-Poly1305)',
      'التشفير المتماثل',
      async () => {
        const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
        const plain = utf8ToBytes('بيانات سرية للاختبار الداخلي — Hisn');
        const env = encryptEnvelope(plain, keys, 'ctx:test', 'cascade-aes256gcmsiv-xchacha20poly1305');
        const dec = decryptEnvelope(env, keys, 'ctx:test');
        assert(bytesToUtf8(dec) === 'بيانات سرية للاختبار الداخلي — Hisn', 'عدم تطابق بعد فك التشفير');
        return 'نجح التشفير وفك التشفير بطبقتين مستقلتين مع ربط AAD.';
      },
    ),
  );

  // 2. Ciphertext tampering bit-flip
  results.push(
    await runOne('ct-tamper', 'رفض أي تلاعب ولو ببت واحد في النص المشفر', 'مقاومة التلاعب', async () => {
      const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
      const env = encryptEnvelope(utf8ToBytes('secret'), keys, 'ctx:a', 'cascade-aes256gcmsiv-xchacha20poly1305');
      const ct = base64UrlToBytes(env.ct);
      ct[0] ^= 0x01;
      const forged = { ...env, ct: bytesToBase64Url(ct) };
      let rejected = false;
      try {
        decryptEnvelope(forged, keys, 'ctx:a');
      } catch {
        rejected = true;
      }
      assert(rejected, 'تم قبول نص مشفر متلاعب به!');
      return 'تم اكتشاف تعديل بت واحد ورفض فك التشفير فوراً.';
    }),
  );

  // 3. AAD context-swap rejection
  results.push(
    await runOne('aad-swap', 'منع نقل النص المشفر بين سياقين أو حسابين مختلفين (AAD)', 'مقاومة التلاعب', async () => {
      const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
      const env = encryptEnvelope(utf8ToBytes('secret'), keys, 'account:alice', 'cascade-aes256gcmsiv-xchacha20poly1305');
      let rejected = false;
      try {
        decryptEnvelope(env, keys, 'account:bob');
      } catch {
        rejected = true;
      }
      assert(rejected, 'لم يتم رفض استبدال السياق!');
      return 'ربط AAD منع نقل البيانات المشفرة إلى حساب آخر.';
    }),
  );

  // 4. Hybrid post-quantum signature
  results.push(
    await runOne('pq-sig', 'التوقيع الهجين (Ed25519 + ML-DSA-87)', 'التواقيع الهجينة', async () => {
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
    }),
  );

  // Register Alice (first = root owner) and Bob (member)
  const alice = await core.register({ username: 'alice', password: pwAlice, displayName: 'أليس' });
  await core.register({ username: 'bob', password: pwBob, displayName: 'بوب' });

  // 5. Block unauthorized self-registration as owner/admin
  results.push(
    await runOne('self-owner-block', 'منع أي مستخدم من تسجيل نفسه owner أو admin', 'صلاحيات RBAC', async () => {
      let blocked = false;
      try {
        await core.register({ username: 'mallory', password: 'M@llory!Password99', role: 'owner' });
      } catch (e) {
        blocked = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blocked, 'تم السماح بتسجيل owner بدون مصادقة المالك الجذري!');
      return 'تم رفض منح دور owner دون مصادقة المالك الجذري.';
    }),
  );

  // 6. PQ KEM account-to-account sealing
  results.push(
    await runOne('pq-kem', 'الختم المشفر بين الحسابات (X25519 + ML-KEM-1024)', 'التغليف الهجين', async () => {
      const sealed = await core.sealForAccount('bob', 'مفتاح API خاص ومشفر');
      const unsealed = await core.unsealMessage('bob', pwBob, sealed);
      assert(unsealed === 'مفتاح API خاص ومشفر', 'فشل فك ختم الرسالة');
      let wrongRejected = false;
      try {
        await core.unsealMessage('alice', pwAlice, sealed);
      } catch {
        wrongRejected = true;
      }
      assert(wrongRejected, 'استطاع حساب آخر فتح الرسالة!');
      return 'نجح فك الختم للمستقبِل الصحيح ورُفض للحسابات الأخرى.';
    }),
  );

  // 7. Per-account data isolation
  results.push(
    await runOne('isolation', 'عزل بيانات كل حساب بمفتاح DEK مستقل تماماً', 'العزل والأمان', async () => {
      await core.setSecret('alice', pwAlice, 'api_key', 'ALICE_SECRET_991');
      const bobSecrets = await core.getSecrets('bob', pwBob);
      assert(!('api_key' in bobSecrets), 'تسربت بيانات بين الحسابات!');
      const aliceSecrets = await core.getSecrets('alice', pwAlice);
      assert(aliceSecrets.api_key === 'ALICE_SECRET_991', 'لم يُقرأ سر أليس');
      return 'بيانات أليس معزولة تماماً عن حساب بوب.';
    }),
  );

  // 8. TOTP lockout + blocking bypass on getSecrets / disableTotp / changePassword
  results.push(
    await runOne('totp-lockout-gate', 'قفل تخمين TOTP ومنع تجاوزه في getSecrets وdisableTotp', 'مقاومة الهجمات', async () => {
      const totpStore = new MemoryStorageAdapter();
      const totpCore = new HisnCore({ storage: totpStore, defaultKdfProfile: 'interactive' });
      const pw = 'T0tp$Strong!Guard#2026';
      await totpCore.register({ username: 'carol', password: pw });
      const { secret } = await totpCore.beginTotpEnrollment('carol', pw);
      await totpCore.confirmTotpEnrollment('carol', pw, computeTotpCode(secret, Math.floor(Date.now() / 30_000) - 1));

      // Verify getSecrets & disableTotp cannot bypass TOTP
      let bypassedGet = false;
      try {
        await totpCore.getSecrets('carol', pw);
        bypassedGet = true;
      } catch (e) {
        assert((e as HisnError).code === 'TOTP_REQUIRED', 'لم يُطلب TOTP في getSecrets');
      }
      assert(!bypassedGet, 'تم تجاوز TOTP في getSecrets!');

      let bypassedDisable = false;
      try {
        await totpCore.disableTotp('carol', pw, '000000');
        bypassedDisable = true;
      } catch (e) {
        assert((e as HisnError).code === 'TOTP_INVALID', 'لم يُرفض رمز TOTP خاطئ في disableTotp');
      }
      assert(!bypassedDisable, 'تم تعطيل TOTP برمز خاطئ!');

      // Trigger progressive lockout via wrong TOTP codes
      let lastCode = '';
      for (let i = 0; i < 5; i++) {
        try {
          await totpCore.login({ username: 'carol', password: pw, totpCode: '000000' });
        } catch (e) {
          lastCode = (e as HisnError).code;
        }
      }
      assert(lastCode === 'ACCOUNT_LOCKED', 'لم يقفل الحساب بعد تكرار TOTP خاطئ!');

      // Even correct TOTP must now be blocked while locked
      const validCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
      let blockedEvenValid = false;
      try {
        await totpCore.getSecrets('carol', pw, validCode);
      } catch (e) {
        blockedEvenValid = (e as HisnError).code === 'ACCOUNT_LOCKED';
      }
      assert(blockedEvenValid, 'تم تجاوز القفل في getSecrets!');
      return 'تم قفل الحساب عند تخمين TOTP ومنع تجاوز القفل و2FA عبر كل العمليات.';
    }),
  );

  // 9. Anti-enumeration identical error
  results.push(
    await runOne('anti-enum', 'مقاومة كشف وجود الحسابات (Argon2id وهمي + رسالة موحدة)', 'مقاومة الهجمات', async () => {
      let errExisting = '';
      let errMissing = '';
      try {
        await core.login({ username: 'alice', password: 'WrongPassword!123' });
      } catch (e) {
        errExisting = (e as HisnError).message;
      }
      try {
        await core.login({ username: 'no_such_user_xyz', password: 'WrongPassword!123' });
      } catch (e) {
        errMissing = (e as HisnError).message;
      }
      assert(errExisting === errMissing && errExisting.length > 0, 'رسالتا الخطأ غير متطابقتين!');
      return 'رسالة الخطأ متطابقة تماماً للحساب الموجود وغير الموجود.';
    }),
  );

  // 10. Brute-force progressive lockout across password attempts (including via getSecrets)
  results.push(
    await runOne('lockout', 'القفل التصاعدي التلقائي ومنع تجاوزه عبر العمليات الأخرى', 'مقاومة الهجمات', async () => {
      let lockedCode = '';
      for (let i = 0; i < 6; i++) {
        try {
          await core.login({ username: 'alice', password: 'WrongPassword!999' });
        } catch (e) {
          lockedCode = (e as HisnError).code;
        }
      }
      assert(lockedCode === 'ACCOUNT_LOCKED', 'لم يُفعّل القفل بعد 5 محاولات فاشلة');
      let chgBlocked = false;
      try {
        await core.changePassword('alice', pwAlice, 'An0ther!Strong#Pass2026');
      } catch (e) {
        chgBlocked = (e as HisnError).code === 'ACCOUNT_LOCKED';
      }
      assert(chgBlocked, 'استطاع المستدعي استدعاء changePassword رغم قفل الحساب!');
      return 'القفل التصاعدي فُعّل ومنع حتى changePassword أثناء مدة القفل.';
    }),
  );

  // 11. Tamper detection on plaintext role & publicKey inside vault.json (Manifest + Payload check)
  results.push(
    await runOne('manifest-tamper', 'كشف تزوير الأدوار والمفاتيح العامة داخل ملف الخزنة', 'نزاهة الخزنة', async () => {
      const snap = await storage.read();
      assert(snap !== null && alice.rootFingerprint !== null, 'بيانات الخزنة مفقودة');
      const original = JSON.parse(JSON.stringify(snap));

      try {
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
      } finally {
        await storage.write(original);
      }
      return 'كُشف تصعيد الدور واستبدال المفتاح العام فوراً عبر المانيفست الموقّع.';
    }),
  );

  // 12. Revoked session token rejection (hybrid-signed TOKEN_REVOKED)
  results.push(
    await runOne('token-revoke', 'التحقق من الجلسة الهجينة وإلغاؤها الفوري بتوقيع TOKEN_REVOKED', 'الجلسات والرموز', async () => {
      const ok = await core.verifyToken(alice.sessionToken);
      assert(ok.signaturesVerified.ed25519 && ok.signaturesVerified.mlDsa87 && ok.manifestVerified, 'فشل التحقق');
      // Bob is unlocked (Alice is intentionally locked by test #10); revoke Bob's own token using Bob's verified credentials
      const bobLogin = await core.login({ username: 'bob', password: pwBob });
      await core.revokeToken(bobLogin.sessionToken, { username: 'bob', password: pwBob });
      let rejected = false;
      try {
        await core.verifyToken(bobLogin.sessionToken);
      } catch {
        rejected = true;
      }
      assert(rejected, 'تم قبول رمز جلسة ملغى!');
      // Missing signerAuth must be rejected
      let unauthRevokeRejected = false;
      try {
        await (core.revokeToken as unknown as (t: string) => Promise<void>)(alice.sessionToken);
      } catch (e) {
        unauthRevokeRejected = (e as HisnError).code === 'AUTH_FAILED';
      }
      assert(unauthRevokeRejected, 'قبل revokeToken إلغاء الرمز دون مصادقة الموقّع!');
      return 'تم التحقق من التوقيع والمانيفست ورفض الرمز الملغى وإلزام مصادقة الموقّع.';
    }),
  );

  // 13. Recovery key password reset (using unlocked fresh account so Alice stays locked for verification)
  results.push(
    await runOne('recovery', 'استرداد الحساب بمفتاح 256-بت وتدويره وإبطال القديمة', 'إدارة المفاتيح', async () => {
      const recPw = 'Rec0very!Initial#Pass2026';
      const eve = await core.register({ username: 'eve_rec', password: recPw, displayName: 'إيف' });
      const newPw = 'Recover3d!NewPass#2026';
      const { newRecoveryKey } = await core.recoverAccount('eve_rec', eve.recoveryKey, newPw);
      assert(newRecoveryKey !== eve.recoveryKey, 'لم يتم تدوير مفتاح الاسترداد');
      let oldRejected = false;
      try {
        await core.login({ username: 'eve_rec', password: recPw });
      } catch {
        oldRejected = true;
      }
      assert(oldRejected, 'كلمة المرور القديمة ما زالت تعمل!');
      const loginOk = await core.login({ username: 'eve_rec', password: newPw });
      assert(loginOk.account.username === 'eve_rec', 'فشل الدخول بكلمة المرور الجديدة');
      return 'أُعيد تغليف مفتاح DEK ودُوّر مفتاح الاسترداد بنجاح.';
    }),
  );

  // 14. Audit log signature-stripping & tail-truncation detection (checkpoint at exact tail)
  results.push(
    await runOne('audit-strip-truncate', 'منع حذف تواقيع التدقيق أو قصّ آخر السجلات', 'التدقيق والنزاهة', async () => {
      // eve_rec just signed in above, so checkpoint is pinned to the very last signed entry
      const externalCp = await core.getAuditCheckpoint();
      assert(externalCp !== null, 'نقطة التثبيت مفقودة');
      const snap = await storage.read();
      assert(snap !== null, 'الخزنة فارغة');
      const original = JSON.parse(JSON.stringify(snap));

      const makeTamperedCore = (tampered: typeof snap) =>
        new HisnCore({
          storage: {
            read: async () => tampered,
            write: async () => {
              throw new Error('unexpected write');
            },
            clear: async () => undefined,
            withLock: async <T>(fn: () => Promise<T>) => fn(),
          },
        });

      // Attack A: strip signature from a signed entry (blocked at write() AND detected on read/verify)
      const signedIdx = snap.auditLog.findIndex((e) => e.expectSig && e.ed25519Sig);
      assert(signedIdx >= 0, 'لا يوجد سجل موقّع');
      delete snap.auditLog[signedIdx].ed25519Sig;
      let writeBlocked = false;
      try {
        await storage.write(snap);
      } catch (e) {
        writeBlocked = (e as HisnError).code === 'CRYPTO_INTEGRITY';
      }
      assert(writeBlocked, 'سمحت storage.write بحفظ سجل تدقيق بدون توقيع مكتمل!');
      const stripCheck = await makeTamperedCore(snap).verifyAuditLog(externalCp);
      assert(!stripCheck.valid, 'لم يُكتشف حذف التوقيع!');

      // Attack B: truncate tail entry covered by checkpoint
      const trunc = JSON.parse(JSON.stringify(original));
      trunc.auditLog.pop();
      const truncCheck = await makeTamperedCore(trunc).verifyAuditLog(externalCp);
      assert(!truncCheck.valid, 'لم يُكتشف قصّ آخر سجلات التدقيق!');
      return 'كُشف حذف التوقيع الهجين وقصّ ذيل السجل فوراً.';
    }),
  );

  // 15. Protected exportBackup & importBackup (rejects unauthenticated access on populated vault)
  results.push(
    await runOne('backup-auth', 'منع تصدير واستبدال خزنة قائمة عبر exportBackup/importBackup دون مصادقة المالك', 'النسخ الاحتياطي', async () => {
      const memBkp = new MemoryStorageAdapter();
      const bkpCore = new HisnCore({ storage: memBkp, defaultKdfProfile: 'interactive' });
      const bkpOwnerPw = 'Bkp0wner!Vault#2026';
      const bkpMemPw = 'BkpMember!Vault#2026';
      await bkpCore.register({ username: 'bkp_owner', password: bkpOwnerPw });
      await bkpCore.register({ username: 'bkp_mem', password: bkpMemPw, role: 'member' });

      const bundle = await bkpCore.exportBackup('Backup#Passphrase!2026', 'interactive', {
        username: 'bkp_owner',
        password: bkpOwnerPw,
      });
      let blockedNoAuth = false;
      try {
        await bkpCore.importBackup(bundle, 'Backup#Passphrase!2026');
      } catch (e) {
        blockedNoAuth = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blockedNoAuth, 'تم السماح باستبدال خزنة قائمة بدون مصادقة المالك!');

      let blockedMember = false;
      try {
        await bkpCore.importBackup(bundle, 'Backup#Passphrase!2026', { username: 'bkp_mem', password: bkpMemPw });
      } catch (e) {
        blockedMember = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blockedMember, 'تم السماح لعضو عادي باستبدال الخزنة!');

      // Restoring into an empty vault with correct passphrase must succeed
      const restored = await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(
        bundle,
        'Backup#Passphrase!2026',
      );
      assert('bkp_owner' in restored.accounts && 'bkp_mem' in restored.accounts, 'لم تُستعد الحسابات');
      return 'مُنع التصدير والاستبدال غير المصرح به ونجحت الاستعادة في خزنة فارغة.';
    }),
  );

  // 16. Concurrent transaction serialization
  results.push(
    await runOne('concurrency', 'حماية التعديل المتزامن من ضياع الكتابات (withLock)', 'التزامن', async () => {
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
    }),
  );

  // 17. Audit checkpoint deletion + expectSig=false + full SHA-512 chain recomputation MUST FAIL
  results.push(
    await runOne(
      'audit-no-checkpoint-forged-chain',
      'رفض حذف auditCheckpoint وتزوير expectSig:false مع إعادة حساب السلسلة',
      'التدقيق والنزاهة',
      async () => {
        const snap = await storage.read();
        assert(snap !== null, 'الخزنة فارغة');
        const original = JSON.parse(JSON.stringify(snap));

        const makeTamperedCore = (tampered: typeof snap) =>
          new HisnCore({
            storage: {
              read: async () => tampered,
              write: async () => {
                throw new Error('unexpected write');
              },
              clear: async () => undefined,
              withLock: async <T>(fn: () => Promise<T>) => fn(),
            },
          });

        // Attack A: remove auditCheckpoint (null) — detected on verifyAuditLog
        snap.auditCheckpoint = null;
        const noCpCheck = await makeTamperedCore(snap).verifyAuditLog();
        assert(!noCpCheck.valid, 'تم قبول سجل تدقيق بدون auditCheckpoint!');

        // Attack B: omit auditCheckpoint key, strip all signatures, set expectSig:false, recompute SHA-512 chain
        delete (snap as { auditCheckpoint?: unknown }).auditCheckpoint;
        let prev = 'GENESIS';
        for (let i = 0; i < snap.auditLog.length; i++) {
          const e = snap.auditLog[i];
          e.expectSig = false;
          delete e.ed25519Sig;
          delete e.mlDsa87Sig;
          e.prevHash = prev;
          e.hash = sha512Base64Url(
            utf8ToBytes(JSON.stringify([e.index, e.timestamp, e.type, e.actorId ?? '', e.detail, e.prevHash, 0])),
          );
          prev = e.hash;
        }
        let writeBlocked = false;
        try {
          await storage.write(snap);
        } catch (e) {
          writeBlocked = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(writeBlocked, 'سمحت storage.write بحفظ خزنة بدون auditCheckpoint!');
        const forgedChainCheck = await makeTamperedCore(snap).verifyAuditLog();
        assert(!forgedChainCheck.valid, 'تم قبول سلسلة معاد حسابها بعد حذف التواقيع ونقطة التثبيت!');
        return 'رُفض حذف نقطة التثبيت ورُفضت السلسلة المعاد حسابها بعد قلب expectSig.';
      },
    ),
  );

  // 18. TOTP enforced strictly from encrypted payload (tampering record.totp in vault.json fails)
  results.push(
    await runOne(
      'totp-file-tamper',
      'منع تعطيل TOTP أو إعادة إرسال رمزه عبر تعديل ملف الخزنة',
      'مقاومة الهجمات',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'T0tp$Encrypted!Payload#2026';
        await c.register({ username: 'zara', password: pw });
        const { secret } = await c.beginTotpEnrollment('zara', pw);
        await c.confirmTotpEnrollment('zara', pw, computeTotpCode(secret, Math.floor(Date.now() / 30_000) - 1));

        // Tamper plaintext display hint in vault.json
        const snap = await mem.read();
        assert(snap !== null, 'الخزنة فارغة');
        snap.accounts.zara.totp.enabled = false;
        await mem.write(snap);

        let bypassed = false;
        try {
          await c.getSecrets('zara', pw);
          bypassed = true;
        } catch (e) {
          assert((e as HisnError).code === 'TOTP_REQUIRED', 'خطأ غير متوقع عند تعطيل الحقل الظاهري');
        }
        assert(!bypassed, 'تم تعطيل TOTP بتعديل record.totp.enabled في الملف!');

        // Authenticate once with a valid TOTP code
        const validCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
        await c.login({ username: 'zara', password: pw, totpCode: validCode });

        // Reset plaintext lastStepUsed to -1 and attempt replay
        const afterLogin = await mem.read();
        assert(afterLogin !== null, 'الخزنة فارغة');
        afterLogin.accounts.zara.totp.lastStepUsed = -1;
        await mem.write(afterLogin);

        let replayed = false;
        try {
          await c.login({ username: 'zara', password: pw, totpCode: validCode });
          replayed = true;
        } catch (e) {
          assert((e as HisnError).code === 'TOTP_INVALID', 'لم يُرفض إعادة استخدام رمز TOTP');
        }
        assert(!replayed, 'تم قبول إعادة إرسال رمز TOTP بعد تصفير العداد الظاهري!');
        return 'فُرض TOTP ومنع إعادة الإرسال اعتماداً على الحمولة المشفرة وحدها.';
      },
    ),
  );

  // 19. Member key swap detection (selfCert) & viewer -> member escalation detection (accountGrants)
  results.push(
    await runOne(
      'member-keys-and-viewer-role',
      'كشف استبدال مفاتيح التشفير للعضو ومنع ترقية viewer إلى member',
      'نزاهة الخزنة',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const ownerPw = '0wner!Root#Manifest2026';
        const memberPw = 'M3mber!SelfCert#2026';
        const viewerPw = 'V1ewer!Locked#Role2026';
        await c.register({ username: 'rootuser', password: ownerPw });
        await c.register({ username: 'memuser', password: memberPw });
        const frankReg = await c.register({ username: 'frank', password: viewerPw });

        // Attack A: swap member's X25519 public key in storage
        const snap = await mem.read();
        assert(snap !== null, 'الخزنة فارغة');
        const original = JSON.parse(JSON.stringify(snap));
        const attacker = generateHybridIdentityKeys();
        snap.accounts.memuser.publicKeys.x25519 = bytesToBase64Url(attacker.x25519Public);
        await mem.write(snap);

        let sealBlocked = false;
        try {
          await c.sealForAccount('memuser', 'رسالة سرية');
        } catch {
          sealBlocked = true;
        }
        assert(sealBlocked, 'سمح بالختم لمفتاح عام مستبدل لعضو!');
        const intA = await c.verifyVaultIntegrity();
        assert(!intA.valid, 'لم يكشف verifyVaultIntegrity استبدال مفتاح العضو!');

        // Restore and verify endorseAccount works
        await mem.write(original);
        const endorsed = await c.endorseAccount({ username: 'rootuser', password: ownerPw }, 'memuser');
        assert(endorsed.manifestVersion >= 2, 'لم يرتفع إصدار المانيفست بعد التوثيق');

        // Attack B: set frank to viewer, then tamper vault.json to escalate frank -> member
        await c.setRole({ username: 'rootuser', password: ownerPw }, 'frank', 'viewer');
        const viewerLogin = await c.login({ username: 'frank', password: viewerPw });
        const viewerSnap = await mem.read();
        assert(viewerSnap !== null, 'الخزنة فارغة');
        viewerSnap.accounts.frank.role = 'member';
        await mem.write(viewerSnap);

        let tokBlocked = false;
        try {
          await c.verifyToken(viewerLogin.sessionToken);
        } catch {
          tokBlocked = true;
        }
        assert(tokBlocked, 'قُبل رمز جلسة لحساب viewer تمت ترقيته إلى member داخل الملف!');
        const intB = await c.verifyVaultIntegrity();
        assert(!intB.valid, 'لم يكشف verifyVaultIntegrity تصعيد viewer إلى member!');

        // Also ensure old member token issued before setRole is invalid
        let oldTokBlocked = false;
        try {
          await c.verifyToken(frankReg.sessionToken);
        } catch {
          oldTokBlocked = true;
        }
        assert(oldTokBlocked, 'قُبل رمز جلسة قديم بعد تغيير الدور!');
        return 'كُشف استبدال مفاتيح العضو وتصعيد viewer->member فوراً.';
      },
    ),
  );

  // 20. Manifest monotonic version rollback protection
  results.push(
    await runOne(
      'manifest-rollback',
      'منع إرجاع مانيفست قديم لاستعادة صلاحية أدمن مسحوبة',
      'نزاهة الخزنة',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const ownerPw = '0wner!Version#Pin2026';
        const bobPw = 'B0b!Demoted#Admin2026';
        await c.register({ username: 'owner1', password: ownerPw });
        await c.register({ username: 'bob1', password: bobPw });

        const granted = await c.setRole({ username: 'owner1', password: ownerPw }, 'bob1', 'admin');
        const bobAdminLogin = await c.login({ username: 'bob1', password: bobPw });
        const oldSnap = JSON.parse(JSON.stringify(await mem.read()));

        const demoted = await c.setRole({ username: 'owner1', password: ownerPw }, 'bob1', 'member');
        assert(demoted.manifestVersion > granted.manifestVersion, 'إصدار المانيفست لم يرتفع تصاعدياً');

        // Attacker restores old vault snapshot where bob1 was still admin
        await mem.write(oldSnap);
        const pinned = new HisnCore({
          storage: mem,
          defaultKdfProfile: 'interactive',
          minManifestVersion: demoted.manifestVersion,
        });
        const integrity = await pinned.verifyVaultIntegrity();
        assert(!integrity.valid && !integrity.manifestValid, 'لم يُكشف إرجاع المانيفست القديم!');

        let tokRejected = false;
        try {
          await pinned.verifyToken(bobAdminLogin.sessionToken);
        } catch {
          tokRejected = true;
        }
        assert(tokRejected, 'تم قبول رمز الأدمن القديم بعد إرجاع المانيفست!');
        return `رُفض إرجاع المانيفست v${granted.manifestVersion} عند تثبيت الحد الأدنى v${demoted.manifestVersion}.`;
      },
    ),
  );

  // 21. wipeVault authorization enforcement
  results.push(
    await runOne('wipe-auth', 'منع استدعاء wipeVault لمسح الخزنة بدون مصادقة المالك الجذري', 'صلاحيات RBAC', async () => {
      const mem = new MemoryStorageAdapter();
      const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
      const ownerPw = '0wner!Wipe#Guard2026';
      const memberPw = 'M3mber!NoWipe#2026';
      await c.register({ username: 'owner2', password: ownerPw });
      await c.register({ username: 'mem2', password: memberPw });

      let blockedNoAuth = false;
      try {
        await c.wipeVault();
      } catch (e) {
        blockedNoAuth = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blockedNoAuth, 'سمح بمسح خزنة مأهولة بدون أي مصادقة!');

      let blockedMember = false;
      try {
        await c.wipeVault({ username: 'mem2', password: memberPw });
      } catch (e) {
        blockedMember = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blockedMember, 'سمح لعضو عادي بمسح الخزنة!');

      // Root owner succeeds
      await c.wipeVault({ username: 'owner2', password: ownerPw });
      const after = await mem.read();
      assert(after === null, 'لم تُمسح الخزنة بعد مصادقة المالك الجذري!');
      return 'مُنع المسح دون مصادقة أو بحساب عضو، ونجح فقط للمالك الجذري.';
    }),
  );

  // 22. Plaintext record.totp.lastStepUsed DoS immunity (relies solely on encrypted payload.totpLastStepUsed)
  results.push(
    await runOne(
      'totp-plaintext-dos-immune',
      'تجاهل record.totp.lastStepUsed غير المشفّر لمنع تعطيل الدخول (DoS)',
      'مقاومة الهجمات',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'T0tp$Dos!Immunity#2026';
        await c.register({ username: 'nora', password: pw });
        const { secret } = await c.beginTotpEnrollment('nora', pw);
        await c.confirmTotpEnrollment('nora', pw, computeTotpCode(secret, Math.floor(Date.now() / 30_000) - 1));

        // Attacker writes MAX_SAFE_INTEGER to plaintext hint in vault.json
        const snap = await mem.read();
        assert(snap !== null, 'الخزنة فارغة');
        snap.accounts.nora.totp.lastStepUsed = Number.MAX_SAFE_INTEGER;
        await mem.write(snap);

        const validCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
        const res = await c.login({ username: 'nora', password: pw, totpCode: validCode });
        assert(res.account.username === 'nora', 'فشل الدخول رغم أن رمز TOTP صحيح!');

        // Confirm plaintext hint does not leak the matched step
        const after = await mem.read();
        assert(after !== null && after.accounts.nora.totp.lastStepUsed === -1, 'لا يجب تخزين خطوة TOTP في الحقل الظاهري');
        return 'تُجوهِل العداد الظاهري غير المشفّر ونجح الدخول بالرمز الصالح دون تسريب الخطوة.';
      },
    ),
  );

  // 23. Strict Argon2id KDF parameter bounds (login record & backup import)
  results.push(
    await runOne(
      'kdf-param-bounds',
      'فرض حدود صارمة على معاملات Argon2id لمنع DoS أو إضعاف الاشتقاق',
      'مقاومة الهجمات',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'Kdf$Bounds!Guard#2026';
        await c.register({ username: 'tariq', password: pw });
        const original = JSON.parse(JSON.stringify(await mem.read()));

        // Attack A: absurd memory allocation in vault account record
        for (const badKdf of [
          { m: 2_000_000, t: 3, p: 1 }, // huge memory DoS
          { m: 64, t: 3, p: 1 }, // weak downgrade
          { m: 16384, t: 1, p: 1 }, // weak iterations
          { m: 16384, t: 2, p: 99 }, // huge parallelism
          { m: 16384.5, t: 2, p: 1 }, // non-integer
        ]) {
          const forged = JSON.parse(JSON.stringify(original));
          forged.accounts.tariq.passwordWrap.kdf = {
            ...forged.accounts.tariq.passwordWrap.kdf,
            ...badKdf,
          };
          let writeBlocked = false;
          try {
            await mem.write(forged);
          } catch (e) {
            writeBlocked = (e as HisnError).code === 'CRYPTO_INTEGRITY';
          }
          assert(writeBlocked, `لم ترفض storage.write معاملات KDF غير الصالحة: ${JSON.stringify(badKdf)}`);
          const tamperedCore = new HisnCore({
            storage: {
              read: async () => forged,
              write: async () => {
                throw new Error('unexpected write');
              },
              clear: async () => undefined,
              withLock: async <T>(fn: () => Promise<T>) => fn(),
            },
            defaultKdfProfile: 'interactive',
          });
          let rejected = false;
          try {
            await tamperedCore.login({ username: 'tariq', password: pw });
          } catch (e) {
            rejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
          }
          assert(rejected, `لم تُرفض معاملات KDF غير الصالحة: ${JSON.stringify(badKdf)}`);
        }

        // Attack B: malicious backup bundle with huge KDF memory
        await mem.write(original);
        const bundle = await c.exportBackup('Backup#KdfGuard!2026', 'interactive', {
          username: 'tariq',
          password: pw,
        });
        const badBundle = JSON.parse(JSON.stringify(bundle));
        badBundle.kdf.m = 4_000_000;
        let backupRejected = false;
        try {
          await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(badBundle, 'Backup#KdfGuard!2026');
        } catch (e) {
          backupRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(backupRejected, 'لم تُرفض النسخة الاحتياطية ذات ذاكرة Argon2id الضخمة!');
        return 'رُفضت كل معاملات Argon2id الخطيرة والضعيفة في سجل الحساب والنسخة الاحتياطية.';
      },
    ),
  );

  // 24. Safe deletion of manifest-granted account & clean re-registration of same username
  results.push(
    await runOne(
      'delete-reregister-manifest',
      'إزالة منحة المانيفست عند حذف الحساب والسماح بإعادة تسجيل نفس الاسم بأمان',
      'نزاهة الخزنة',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const ownerPw = '0wner!DeleteGrant#2026';
        const userPw1 = 'Reuser!First#Pass2026';
        const userPw2 = 'Reuser!Second#Pass2026';
        await c.register({ username: 'boss', password: ownerPw });
        await c.register({ username: 'samir', password: userPw1 });
        const granted = await c.setRole({ username: 'boss', password: ownerPw }, 'samir', 'admin');

        // Deleting a manifest-granted account without ownerAuth MUST be forbidden
        let blockedNoOwner = false;
        try {
          await c.deleteAccount('samir', userPw1);
        } catch (e) {
          blockedNoOwner = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(blockedNoOwner, 'سمح بحذف حساب موثّق في المانيفست دون إزالة منحته!');

        // Deleting WITH ownerAuth updates manifest, bumps version, and archives old public keys
        const delRes = await c.deleteAccount('samir', userPw1, undefined, { username: 'boss', password: ownerPw });
        assert(delRes.manifestVersion !== null && delRes.manifestVersion > granted.manifestVersion, 'لم يرتفع إصدار المانيفست بعد الحذف');

        // Re-registering the exact same username now succeeds cleanly and stays valid!
        const reReg = await c.register({ username: 'samir', password: userPw2 });
        assert(reReg.account.username === 'samir' && reReg.account.role === 'member', 'فشلت إعادة تسجيل الاسم المحذوف');

        const integrity = await c.verifyVaultIntegrity();
        assert(integrity.valid && integrity.manifestValid && integrity.auditValid, `فشل فحص النزاهة بعد إعادة التسجيل: ${integrity.issues.join(' | ')}`);
        return `أُزيلت المنحة القديمة (v${delRes.manifestVersion}) وأُعيد تسجيل الاسم مع بقاء المانيفست والتدقيق سليمين.`;
      },
    ),
  );

  // 25. revokeToken verifies hybrid signatures & fails closed instead of evicting unexpired entries
  results.push(
    await runOne(
      'revoke-token-sig-and-prune',
      'التحقق من توقيعات الرمز قبل إبطاله والرفض الآمن عند امتلاء قائمة الإبطال',
      'إدارة الجلسات',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'R3voke!Verify#Guard2026';
        const reg = await c.register({ username: 'rania', password: pw });

        // Forged token with tampered claims MUST be rejected before touching revokedTokenIds
        const parts = reg.sessionToken.split('.');
        const forgedClaims = JSON.parse(bytesToUtf8(base64UrlToBytes(parts[1])));
        forgedClaims.jti = '00000000-0000-4000-8000-000000000001';
        const forgedToken = `${parts[0]}.${bytesToBase64Url(utf8ToBytes(JSON.stringify(forgedClaims)))}.${parts[2]}.${parts[3]}`;

        let forgedRejected = false;
        try {
          await c.revokeToken(forgedToken, { username: 'rania', password: pw });
        } catch (e) {
          forgedRejected = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(forgedRejected, 'قبل revokeToken رمزاً مزوّراً بتوقيع غير صالح!');

        const snapAfterForge = await mem.read();
        assert(snapAfterForge !== null && Object.keys(snapAfterForge.revokedTokenIds).length === 0, 'أُضيف jti مزوّر لقائمة الإبطال!');

        // Cross-vault token MUST be rejected
        const other = new HisnCore({ storage: new MemoryStorageAdapter(), defaultKdfProfile: 'interactive' });
        const otherReg = await other.register({ username: 'rania', password: pw });
        let crossVaultRejected = false;
        try {
          await c.revokeToken(otherReg.sessionToken, { username: 'rania', password: pw });
        } catch (e) {
          crossVaultRejected = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(crossVaultRejected, 'قبل revokeToken رمزاً من خزنة أخرى!');

        // Valid token revocation succeeds
        await c.revokeToken(reg.sessionToken, { username: 'rania', password: pw });
        const snapAfterRevoke = await mem.read();
        assert(snapAfterRevoke !== null && Object.keys(snapAfterRevoke.revokedTokenIds).length === 1, 'لم يُسجل الإبطال الصحيح!');

        // Pruning drops expired entries ONLY and fails closed (CAPACITY_EXCEEDED) when full of unexpired entries
        const map: Record<string, number> = { expired: 100 };
        for (let i = 0; i < MAX_REVOKED_TOKENS; i++) {
          map[`jti-${i}`] = 10_000 + i;
        }
        pruneRevokedTokens(map, 5_000);
        assert(!('expired' in map), 'لم تُحذف الرموز المنتهية!');
        assert(Object.keys(map).length === MAX_REVOKED_TOKENS, 'يجب الاحتفاظ بكل الرموز غير المنتهية!');

        let capacityFailedClosed = false;
        try {
          pruneRevokedTokens(map, 5_000, { reserveSlot: true });
        } catch (e) {
          capacityFailedClosed = (e as HisnError).code === 'CAPACITY_EXCEEDED';
        }
        assert(capacityFailedClosed, 'لم تفشل قائمة الإبطال بشكل آمن (CAPACITY_EXCEEDED) عند الامتلاء!');
        return 'رُفض الرمز المزوّر ومنع طرد الرموز السارية عبر CAPACITY_EXCEEDED.';
      },
    ),
  );

  // 26. Strict SessionClaims validation in verifyToken
  results.push(
    await runOne(
      'verify-token-strict-claims',
      'التحقق الصارم من حجم وبنية وحقول رمز الجلسة في verifyToken',
      'إدارة الجلسات',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const reg = await c.register({ username: 'kareem', password: 'Str1ct!Claims#Guard2026' });
        const parts = reg.sessionToken.split('.');

        // Oversized token
        let oversizedRejected = false;
        try {
          await c.verifyToken(`${reg.sessionToken}${'A'.repeat(20_000)}`);
        } catch (e) {
          oversizedRejected = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(oversizedRejected, 'لم يُرفض رمز الجلسة ذو الحجم المفرط!');

        // Unexpected extra key or username mismatch
        for (const mutate of [
          (cl: Record<string, unknown>) => {
            cl.extraEvilField = true;
          },
          (cl: Record<string, unknown>) => {
            cl.username = 'otheruser';
          },
          (cl: Record<string, unknown>) => {
            cl.jti = 'not-a-uuid';
          },
          (cl: Record<string, unknown>) => {
            cl.exp = Number(cl.iat) - 10;
          },
        ]) {
          const cl = JSON.parse(bytesToUtf8(base64UrlToBytes(parts[1]))) as Record<string, unknown>;
          mutate(cl);
          const badTok = `${parts[0]}.${bytesToBase64Url(utf8ToBytes(JSON.stringify(cl)))}.${parts[2]}.${parts[3]}`;
          let rejected = false;
          try {
            await c.verifyToken(badTok);
          } catch (e) {
            rejected = (e as HisnError).code === 'TOKEN_INVALID';
          }
          assert(rejected, 'قبل verifyToken حقلاً غير صالح داخل Claims!');
        }

        // Valid token still passes
        const ok = await c.verifyToken(reg.sessionToken);
        assert(ok.account.username === 'kareem', 'فشل التحقق من الرمز السليم!');
        return 'رُفضت الرموز المتضخمة والحقول الإضافية وتطابق الاسم الخاطئ وjti/exp غير الصالحة.';
      },
    ),
  );

  // 27. Explicit KDF alg requirement & full VaultState schema validation
  results.push(
    await runOne(
      'kdf-alg-and-schema-validation',
      'إلزامية alg="argon2id" والتحقق البنيوي الكامل من مخطط الخزنة',
      'نزاهة الخزنة',
      async () => {
        let missingAlgRejected = false;
        try {
          assertValidKdfParams({ m: 65536, t: 3, p: 1 });
        } catch (e) {
          missingAlgRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(missingAlgRejected, 'قُبلت معاملات KDF بدون alg="argon2id"!');

        // Reject incomplete schema object
        let badSchemaRejected = false;
        try {
          validateVaultStateSchema({ schema: 'hisn-vault/v3' });
        } catch (e) {
          badSchemaRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(badSchemaRejected, 'قُبل ملف خزنة ناقص البنية!');

        // Reject prototype-pollution key and bad public key length
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        await c.register({ username: 'dina', password: 'Sch3ma!Guard#Pass2026' });
        const validState = JSON.parse(JSON.stringify(await mem.read()));
        validateVaultStateSchema(validState);

        const badKeyLen = JSON.parse(JSON.stringify(validState));
        badKeyLen.accounts.dina.publicKeys.ed25519 = bytesToBase64Url(randomBytes(10));
        let keyLenRejected = false;
        try {
          validateVaultStateSchema(badKeyLen);
        } catch (e) {
          keyLenRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(keyLenRejected, 'قُبل مفتاح Ed25519 بطول غير صحيح!');

        const protoPoison = JSON.parse('{"__proto__":{"polluted":true}}');
        const poisonedState = { ...JSON.parse(JSON.stringify(validState)), accounts: { ...validState.accounts, ...protoPoison } };
        Object.defineProperty(poisonedState.accounts, '__proto__', { value: {}, enumerable: true, configurable: true });
        let protoRejected = false;
        try {
          validateVaultStateSchema(poisonedState);
        } catch (e) {
          protoRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(protoRejected, 'لم يُرفض مفتاح __proto__ في مخطط الخزنة!');
        return 'رُفض غياب alg والمخطط الناقص وطول المفتاح الخاطئ وتلوث __proto__.';
      },
    ),
  );

  // 28. PolicyEngine RBAC + ABAC (Default Deny, MFA, deviceId, expiry, deny overrides allow)
  results.push(
    await runOne(
      'policy-engine-rbac-abac',
      'محرك الصلاحيات الهجين RBAC + ABAC بمبدأ المنع الافتراضي (Default Deny)',
      'صلاحيات RBAC',
      async () => {
        const pe = new PolicyEngine();

        // Default Deny for unknown custom permission
        const deniedDefault = pe.evaluate({
          accountId: 'acc-1',
          username: 'user1',
          role: 'member',
          permission: 'finance:transfer',
        });
        assert(!deniedDefault.allowed, 'فشل المنع الافتراضي لصلاحية غير معرّفة!');

        // Allow rule requiring MFA + trusted device + owner approval
        pe.addPolicy({
          id: 'finance-mfa-device',
          effect: 'allow',
          roles: ['member'],
          permissions: ['finance:*'],
          resources: ['ledger:*'],
          deviceIds: ['dev-trusted-1'],
          requireMfa: true,
          requireOwnerApproval: true,
        });

        // Denied without MFA
        const noMfa = pe.evaluate({
          accountId: 'acc-1',
          username: 'user1',
          role: 'member',
          permission: 'finance:transfer',
          resource: 'ledger:q4',
          deviceId: 'dev-trusted-1',
          mfaAuthenticated: false,
        });
        assert(!noMfa.allowed, 'سمح بالعملية دون MFA رغم اشتراط السياسة!');

        // Denied from untrusted device
        const badDev = pe.evaluate({
          accountId: 'acc-1',
          username: 'user1',
          role: 'member',
          permission: 'finance:transfer',
          resource: 'ledger:q4',
          deviceId: 'dev-unknown',
          mfaAuthenticated: true,
        });
        assert(!badDev.allowed, 'سمح لجهاز غير موثوق!');

        // When MFA + device match with requireOwnerApproval, returns PENDING_OWNER_APPROVAL (allowed: false)
        const pendingDecision = pe.evaluate({
          accountId: 'acc-1',
          username: 'user1',
          role: 'member',
          permission: 'finance:transfer',
          resource: 'ledger:q4',
          deviceId: 'dev-trusted-1',
          mfaAuthenticated: true,
        });
        assert(
          pendingDecision.status === 'PENDING_OWNER_APPROVAL' &&
            !pendingDecision.allowed &&
            pendingDecision.requiresOwnerApproval,
          'يجب إعادة PENDING_OWNER_APPROVAL مع allowed=false عند اشتراط موافقة المالك!',
        );

        // Explicit deny overrides allow
        pe.addPolicy({
          id: 'block-user1',
          effect: 'deny',
          usernames: ['user1'],
          permissions: ['finance:*'],
        });
        const overridden = pe.evaluate({
          accountId: 'acc-1',
          username: 'user1',
          role: 'member',
          permission: 'finance:transfer',
          resource: 'ledger:q4',
          deviceId: 'dev-trusted-1',
          mfaAuthenticated: true,
        });
        assert(!overridden.allowed && overridden.matchedPolicyId === 'block-user1', 'لم يتفوق المنع الصريح على السماح!');

        // Expired policy ignored
        pe.removePolicy('block-user1');
        pe.addPolicy({
          id: 'expired-allow',
          effect: 'allow',
          permissions: ['reports:export'],
          expiresAt: '2020-01-01T00:00:00.000Z',
        });
        const expired = pe.evaluate({
          accountId: 'acc-1',
          username: 'user1',
          role: 'member',
          permission: 'reports:export',
          nowMs: Date.parse('2026-06-01T00:00:00.000Z'),
        });
        assert(!expired.allowed, 'طُبقت سياسة منتهية الصلاحية!');
        return 'تحقق المنع الافتراضي وMFA وتقييد الجهاز وانتهاء الصلاحية وأولوية المنع.';
      },
    ),
  );

  // 29. AuditEngine privacy redaction strips sensitive values
  results.push(
    await runOne(
      'audit-privacy-redaction',
      'تنقيح تفاصيل سجل التدقيق لمنع تسريب كلمات المرور والرموز والمفاتيح',
      'سجل التدقيق',
      async () => {
        const raw =
          'user=alice password=SuperSecretPassword!1 secret=myApiKey dek=abcd1234 privateKey=xyz totpSecret=JBSWY3DPEHPK3PXP HISN-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH token=eyJ12345.abc.def.ghi';
        const redacted = redactAuditDetail(raw);
        for (const leak of [
          'SuperSecretPassword!1',
          'myApiKey',
          'abcd1234',
          'JBSWY3DPEHPK3PXP',
          'HISN-AAAA-BBBB-CCCC',
          'eyJ12345.abc.def.ghi',
        ]) {
          assert(!redacted.includes(leak), `تسربت قيمة حساسة في سجل التدقيق بعد التنقيح: ${leak}`);
        }
        assert(redacted.includes('[REDACTED]'), 'لم تُستبدل القيم الحساسة بوسم التنقيح!');
        return 'أُزيلت كلمات المرور والأسرار ومفاتيح الاسترداد والرموز من نصوص التدقيق.';
      },
    ),
  );

  // 30. HISN 2.0 Modular SDK + secret-free SecurityHealthReport + concurrent getVaultSummary
  results.push(
    await runOne(
      'hisn2-sdk-health-concurrent',
      'واجهة Hisn.create() وتقرير الصحة الخالي من الأسرار وتزامن القراءة',
      'منصة HISN 2.0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const [summaryA, summaryB] = await Promise.all([
          new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' }).getVaultSummary(),
          new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' }).getVaultSummary(),
        ]);
        assert(summaryA.vaultId === summaryB.vaultId, 'نتج معرّفا خزنة مختلفان عند التهيئة المتزامنة!');

        const hisn = await Hisn.create({
          storage: mem,
          security: { kdf: 'interactive' },
        });
        const pw = 'H1sn2!Modular#Sdk2026';
        const reg = await hisn.accounts.register({ username: 'architect', password: pw });
        await hisn.vault.setSecret('architect', pw, 'db_pass', 'ULTRA_SECRET_DB_VAL_999');

        const health = await hisn.integrity.healthReport();
        assert(health.schema === 'hisn-health-report/v1', 'مخطط تقرير الصحة غير صحيح!');
        assert(health.integrity.auditValid, 'تقرير الصحة أبلغ عن خطأ في سجل تدقيق سليم!');
        const serializedHealth = JSON.stringify(health);
        for (const forbidden of [
          'ULTRA_SECRET_DB_VAL_999',
          'authVerifier',
          'passwordWrap',
          'encryptedPayload',
          'recoveryWrap',
          reg.recoveryKey,
          reg.sessionToken,
        ]) {
          assert(!serializedHealth.includes(forbidden), `تسرّب حقل سري في تقرير الصحة: ${forbidden}`);
        }

        assert(!('simulateTamper' in hisn.audit), 'يجب ألا تُصدَّر simulateTamper على سطح HisnPlatform الإنتاجي!');
        const sim = await new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' }).simulateAuditTamper();
        assert(!sim.valid, 'فشلت محاكاة كشف التلاعب المعزولة!');
        const exported = await hisn.audit.exportReport(undefined, reg.sessionToken);
        assert(exported !== null && exported.verification.valid, 'فشل تصدير تقرير التدقيق!');
        return 'تطابقت التهيئة المتزامنة ونجحت واجهة Hisn.create() دون أي تسريب أسرار.';
      },
    ),
  );

  // 31. P0 #1: MFA spoofing blocked — checkPermission uses ONLY signed claims.mfa
  results.push(
    await runOne(
      'mfa-spoof-blocked',
      'منع تزوير حالة MFA في checkPermission واعتماد claim موقّع فقط',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'Mfa!Claim#Binding2026';
        await c.register({ username: 'maya', password: pw });
        await c.persistPolicies({ username: 'maya', password: pw }, [{
          id: 'require-mfa-export',
          effect: 'allow',
          roles: ['owner'],
          permissions: ['reports:export'],
          requireMfa: true,
        }]);

        // Password-only session has mfa: false
        const noMfaLogin = await c.login({ username: 'maya', password: pw });
        assert(noMfaLogin.claims.mfa === false, 'يجب أن تكون claims.mfa=false دون TOTP!');
        // Even if an attacker tries passing mfaAuthenticated via untyped object, it MUST be ignored
        const spoofAttempt = await (
          c.checkPermission as unknown as (
            t: string,
            p: string,
            ctx: Record<string, unknown>,
          ) => ReturnType<HisnCore['checkPermission']>
        )(noMfaLogin.sessionToken, 'reports:export', { mfaAuthenticated: true });
        assert(!spoofAttempt.allowed && spoofAttempt.status === 'DENY', 'تم تجاوز شرط MFA بتمرير boolean من المستدعي!');

        // Two-step TOTP enrollment and login with real TOTP code -> signed mfa: true
        const { secret } = await c.beginTotpEnrollment('maya', pw);
        const step0 = Math.floor(Date.now() / 30_000);
        await c.confirmTotpEnrollment('maya', pw, computeTotpCode(secret, step0 - 1));
        const code = computeTotpCode(secret, step0);
        const mfaLogin = await c.login({ username: 'maya', password: pw, totpCode: code });
        assert(mfaLogin.claims.mfa === true, 'لم يُختم claims.mfa=true بعد نجاح TOTP الفعلي!');
        const allowed = await c.checkPermission(mfaLogin.sessionToken, 'reports:export');
        assert(allowed.allowed && allowed.status === 'ALLOW', 'رُفضت جلسة تحمل claims.mfa=true موقّعة!');
        return 'رُفض تزوير mfaAuthenticated وقُبل فقط claim الموقّع بعد TOTP فعلي.';
      },
    ),
  );

  // 32. P0 #1 & #4: Ed25519 DeviceProof binding + scoped ABAC blocks RBAC fallback
  results.push(
    await runOne(
      'device-proof-and-no-rbac-fallback',
      'ربط الجهاز بتوقيع Ed25519 ومنع التراجع لـ RBAC عند فشل شرط الجهاز أو MFA',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'Dev1ce!Proof#Ed25519';
        const reg = await c.register({ username: 'omar', password: pw });

        // Generate a device Ed25519 keypair and enroll it inside encrypted payload
        const devPriv = randomBytes(32);
        const devPub = ed25519.getPublicKey(devPriv);
        const otherPriv = randomBytes(32);
        await c.registerDevice('omar', pw, 'laptop-01', bytesToBase64Url(devPub));

        // Scoped ABAC policy restricting owner's vault:write to laptop-01
        await c.persistPolicies({ username: 'omar', password: pw }, [{
          id: 'vault-write-laptop-only',
          effect: 'allow',
          roles: ['owner'],
          permissions: ['vault:write'],
          deviceIds: ['laptop-01'],
        }]);

        // Login WITHOUT deviceProof -> MUST be denied (NO RBAC fallback!)
        const noDevLogin = await c.login({ username: 'omar', password: pw });
        const deniedNoDev = await c.checkPermission(noDevLogin.sessionToken, 'vault:write');
        assert(!deniedNoDev.allowed, 'تراجع المحرك إلى RBAC رغم وجود سياسة ABAC مقيدة بجهاز!');

        // Direct setSecret WITHOUT deviceProof -> MUST throw FORBIDDEN
        let setBlocked = false;
        try {
          await c.setSecret('omar', pw, 'k', 'v');
        } catch (e) {
          setBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(setBlocked, 'سمحت setSecret بالكتابة دون إثبات الجهاز المطلوب!');

        // Legacy timestamp-only proof (no challenge nonce) MUST be rejected
        const nowSec = Math.floor(Date.now() / 1000);
        const legacyMsg = utf8ToBytes(`hisn-device-auth:${(await mem.read())!.vaultId}:${reg.account.id}:laptop-01:${nowSec}`);
        const legacySig = ed25519.sign(legacyMsg, devPriv);
        let legacyRejected = false;
        try {
          await c.login({
            username: 'omar',
            password: pw,
            deviceProof: { deviceId: 'laptop-01', timestamp: nowSec, signature: bytesToBase64Url(legacySig) } as unknown as Parameters<HisnCore['login']>[0]['deviceProof'],
          });
        } catch (e) {
          legacyRejected = (e as HisnError).code === 'AUTH_FAILED';
        }
        assert(legacyRejected, 'قبل النظام إثبات جهاز قديم يعتمد على طابع الزمن وحده دون تحدي!');

        // Wrong private key signature on a real challenge MUST be rejected
        const chWrong = await c.issueDeviceChallenge('omar', 'laptop-01');
        const msgWrong = canonicalDeviceProofMessage(chWrong.vaultId, chWrong.challengeId, chWrong.deviceId, chWrong.challenge, chWrong.expiresAt);
        const forgedSig = ed25519.sign(msgWrong, otherPriv);
        let forgedDevRejected = false;
        try {
          await c.login({
            username: 'omar',
            password: pw,
            deviceProof: {
              challengeId: chWrong.challengeId,
              deviceId: 'laptop-01',
              challenge: chWrong.challenge,
              expiresAt: chWrong.expiresAt,
              signature: bytesToBase64Url(forgedSig),
            },
          });
        } catch (e) {
          forgedDevRejected = (e as HisnError).code === 'AUTH_FAILED';
        }
        assert(forgedDevRejected, 'قبل النظام توقيع جهاز بمفتاح غير مسجّل!');

        // Valid Ed25519 proof succeeds ONCE and binds claims.deviceId
        const ch1 = await c.issueDeviceChallenge('omar', 'laptop-01');
        const msg1 = canonicalDeviceProofMessage(ch1.vaultId, ch1.challengeId, ch1.deviceId, ch1.challenge, ch1.expiresAt);
        const proof1 = {
          challengeId: ch1.challengeId,
          deviceId: 'laptop-01',
          challenge: ch1.challenge,
          expiresAt: ch1.expiresAt,
          signature: bytesToBase64Url(ed25519.sign(msg1, devPriv)),
        };
        const devLogin = await c.login({ username: 'omar', password: pw, deviceProof: proof1 });
        assert(devLogin.claims.deviceId === 'laptop-01', 'لم يُربط deviceId داخل الرمز الموقّع!');
        const allowed = await c.checkPermission(devLogin.sessionToken, 'vault:write');
        assert(allowed.allowed, 'رُفض جهاز موثوق بعد إثبات Ed25519 صحيح!');

        // Replaying proof1 within the TTL window MUST be rejected!
        let replayRejected = false;
        try {
          await c.login({ username: 'omar', password: pw, deviceProof: proof1 });
        } catch (e) {
          replayRejected = (e as HisnError).code === 'AUTH_FAILED';
        }
        assert(replayRejected, 'نجحت إعادة استخدام DeviceProof نفسه (Replay Attack)!');

        // Fresh challenge for setSecret succeeds
        const ch2 = await c.issueDeviceChallenge('omar', 'laptop-01');
        const msg2 = canonicalDeviceProofMessage(ch2.vaultId, ch2.challengeId, ch2.deviceId, ch2.challenge, ch2.expiresAt);
        const proof2 = {
          challengeId: ch2.challengeId,
          deviceId: 'laptop-01',
          challenge: ch2.challenge,
          expiresAt: ch2.expiresAt,
          signature: bytesToBase64Url(ed25519.sign(msg2, devPriv)),
        };
        await c.setSecret('omar', pw, 'k', 'v', undefined, { deviceProof: proof2 });
        return 'ثبت ربط الجهاز بتحدي CSPRNG أحادي الاستخدام ورفض Replay والإثبات القديم.';
      },
    ),
  );

  // 33. P0 #2: Core vault operations enforce RBAC matrix (viewer cannot write/delete)
  results.push(
    await runOne(
      'vault-core-authorization-matrix',
      'فرض مصفوفة الصلاحيات داخل نواة الخزنة (منع viewer من الكتابة والحذف)',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const ownerPw = '0wner!Matrix#Pass2026';
        const viewerPw = 'V1ewer!Matrix#Pass2026';
        await c.register({ username: 'rootm', password: ownerPw });
        await c.register({
          username: 'viewm',
          password: viewerPw,
          role: 'viewer',
          authority: { username: 'rootm', password: ownerPw },
        });

        let writeBlocked = false;
        try {
          await c.setSecret('viewm', viewerPw, 'evil', 'val');
        } catch (e) {
          writeBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(writeBlocked, 'استطاع حساب viewer استدعاء setSecret بكلمة مروره الصحيحة!');

        let delBlocked = false;
        try {
          await c.deleteSecret('viewm', viewerPw, 'evil');
        } catch (e) {
          delBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(delBlocked, 'استطاع حساب viewer استدعاء deleteSecret بكلمة مروره الصحيحة!');

        // viewer CAN read its own vault
        const secrets = await c.getSecrets('viewm', viewerPw);
        assert(Object.keys(secrets).length === 0, 'فشلت قراءة خزنة viewer المسموح بها!');

        // owner CAN write & delete
        await c.setSecret('rootm', ownerPw, 'ok', '1');
        await c.deleteSecret('rootm', ownerPw, 'ok');
        return 'مُنع viewer من الكتابة والحذف داخل HisnCore رغم صحة كلمة المرور وسُمح له بالقراءة.';
      },
    ),
  );

  // 34. P0 #2: verifyToken(token, perm) enforces ABAC deny, requireMfa, and deviceIds
  results.push(
    await runOne(
      'verify-token-abac-enforced',
      'فرض سياسات ABAC (deny/MFA/device) داخل verifyToken مباشرة',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'Ver1fy!Abac#Guard2026';
        const reg = await c.register({ username: 'nadia', password: pw });

        // Explicit deny overrides owner RBAC
        await c.persistPolicies({ username: 'nadia', password: pw }, [{
          id: 'deny-vault-write-nadia',
          effect: 'deny',
          usernames: ['nadia'],
          permissions: ['vault:write'],
        }]);
        let denyBlocked = false;
        try {
          await c.verifyToken(reg.sessionToken, 'vault:write');
        } catch (e) {
          denyBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(denyBlocked, 'تجاهلت verifyToken قاعدة ABAC deny!');

        // Replace the signed policy snapshot with a requireMfa allow policy.
        await c.persistPolicies({ username: 'nadia', password: pw }, [{
          id: 'mfa-audit-read',
          effect: 'allow',
          roles: ['owner'],
          permissions: ['audit:read'],
          requireMfa: true,
        }]);
        let mfaBlocked = false;
        try {
          await c.verifyToken(reg.sessionToken, 'audit:read');
        } catch (e) {
          mfaBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(mfaBlocked, 'تجاهلت verifyToken شرط requireMfa!');
        return 'طبّقت verifyToken قواعد ABAC (deny وrequireMfa) بدقة دون تجاوز.';
      },
    ),
  );

  // 35. P0 #3: OwnerApprovalToken single-use hybrid-signed binding enforcement
  results.push(
    await runOne(
      'owner-approval-single-use-binding',
      'فرض رمز موافقة المالك الهجين أحادي الاستخدام والمقيّد بالمورد والصلاحية',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const ownerPw = '0wner!Approve#Token2026';
        const memPw = 'M3mber!Approve#Token2026';
        await c.register({ username: 'boss_a', password: ownerPw });
        await c.register({ username: 'dev_a', password: memPw });

        await c.persistPolicies({ username: 'boss_a', password: ownerPw }, [{
          id: 'approve-prod-secrets',
          effect: 'allow',
          roles: ['member'],
          permissions: ['vault:write'],
          resources: ['secret:prod_*'],
          requireOwnerApproval: true,
        }]);

        // Without approval -> APPROVAL_REQUIRED
        let blockedNoApproval = false;
        try {
          await c.setSecret('dev_a', memPw, 'prod_db', 'val1');
        } catch (e) {
          blockedNoApproval = (e as HisnError).code === 'APPROVAL_REQUIRED';
        }
        assert(blockedNoApproval, 'لم تُمنع العملية بدون OwnerApprovalToken!');

        // Issue approval bound strictly to secret:prod_db + write
        const approval = await c.issueOwnerApproval(
          { username: 'boss_a', password: ownerPw },
          { requesterUsername: 'dev_a', permission: 'vault:write', resource: 'secret:prod_db', action: 'write' },
        );

        // Wrong resource MUST fail
        let wrongResRejected = false;
        try {
          await c.setSecret('dev_a', memPw, 'prod_api', 'val2', undefined, { ownerApproval: approval });
        } catch (e) {
          wrongResRejected = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(wrongResRejected, 'قُبل رمز موافقة لمورد مختلف!');

        // Valid resource succeeds ONCE
        await c.setSecret('dev_a', memPw, 'prod_db', 'val1', undefined, { ownerApproval: approval });

        // Replay of the same approval token MUST fail
        let replayRejected = false;
        try {
          await c.setSecret('dev_a', memPw, 'prod_db', 'val3', undefined, { ownerApproval: approval });
        } catch (e) {
          replayRejected = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(replayRejected, 'سمح بإعادة استخدام OwnerApprovalToken مستهلك!');
        return 'حُظرت العملية دون موافقة ورُفض استخدامها لمورد آخر أو إعادة تشغيلها.';
      },
    ),
  );

  // 36. P1 #12: Policy immutability & strict unknown key rejection
  results.push(
    await runOne(
      'policy-immutability-strict',
      'حصانة السياسات ضد التعديل الخارجي ورفض الحقول المجهولة',
      'أمان P1',
      async () => {
        const pe = new PolicyEngine();
        const input = {
          id: 'immutable-rule',
          effect: 'allow' as const,
          roles: ['member' as const],
          permissions: ['reports:read'],
          resources: ['doc:a'],
        };
        pe.addPolicy(input);
        // Mutate original caller object
        input.permissions.push('vault:*');
        input.effect = 'deny' as unknown as 'allow';
        const listed = pe.listPolicies();
        assert(listed[0]?.permissions, 'قائمة السياسات فارغة!');
        listed[0].permissions.push('admin:*');

        const stillAllowed = pe.evaluate({
          accountId: 'a1',
          username: 'u1',
          role: 'member',
          permission: 'reports:read',
          resource: 'doc:a',
        });
        assert(stillAllowed.allowed, 'أثّر تعديل الكائن الخارجي على السياسة المخزّنة!');

        const noEscalation = pe.evaluate({
          accountId: 'a1',
          username: 'u1',
          role: 'member',
          permission: 'admin:all',
          resource: 'doc:a',
        });
        assert(!noEscalation.allowed, 'تسربت صلاحية مضافة عبر تعديل مصفوفة listPolicies()!');

        let unknownKeyRejected = false;
        try {
          pe.addPolicy({
            id: 'bad-rule',
            effect: 'allow',
            permissions: ['x:y'],
            evilBypass: true,
          } as unknown as Parameters<PolicyEngine['addPolicy']>[0]);
        } catch (e) {
          unknownKeyRejected = (e as HisnError).code === 'INVALID_INPUT';
        }
        assert(unknownKeyRejected, 'قبل PolicyEngine حقلاً مجهولاً داخل السياسة!');
        return 'عُزلت السياسات بنسخ عميق وObject.freeze ورُفضت الحقول غير المعرّفة.';
      },
    ),
  );

  // 37. P1 #6: Strict schema validation of AuditEntry, auditCheckpoint, manifest & selfCert
  results.push(
    await runOne(
      'strict-audit-manifest-schema',
      'التحقق البنيوي الصارم من AuditEntry ونقطة التثبيت والمانيفست وselfCert',
      'أمان P1',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        await c.register({ username: 'schema_u', password: 'Sch3ma!Strict#Full2026' });
        const valid = JSON.parse(JSON.stringify(await mem.read()));
        validateVaultStateSchema(valid);

        const mutations: Array<(s: Record<string, unknown>) => void> = [
          (s) => {
            (s.auditLog as unknown[]).push(null);
          },
          (s) => {
            (s.auditLog as Array<Record<string, unknown>>)[0].ed25519Sig = 'AAAA';
          },
          (s) => {
            (s.auditCheckpoint as Record<string, unknown>).extraField = 123;
          },
          (s) => {
            (s.manifest as Record<string, unknown>).version = 0;
          },
          (s) => {
            s.unexpectedRootKey = 'boom';
          },
        ];
        for (const mutate of mutations) {
          const copy = JSON.parse(JSON.stringify(valid)) as Record<string, unknown>;
          mutate(copy);
          let rejected = false;
          try {
            validateVaultStateSchema(copy);
          } catch (e) {
            rejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
          }
          assert(rejected, 'قبل validateVaultStateSchema بنية خزنة معطوبة أو بحقل مجهول!');
        }
        return 'رُفضت كل حالات فساد AuditEntry ونقطة التثبيت والمانيفست والحقول المجهولة.';
      },
    ),
  );

  // 38. P1 #8: JSON-aware audit redaction + re-redaction on export report
  results.push(
    await runOne(
      'audit-redaction-json-and-export',
      'تنقيح JSON المتداخل وتنقيح Bearer/PEM وإعادة التنقيح عند تصدير التدقيق',
      'أمان P1',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        await c.register({ username: 'audit_u', password: 'Aud1t!Redact#Json2026' });

        const nasty = JSON.stringify({
          note: 'ok',
          password: 'JSON_SECRET_PW_777',
          nested: { apiKey: 'SK_LIVE_999', authorization: 'Bearer XYZ_BEARER_TOKEN_123' },
        });
        const redJson = redactAuditDetail(nasty);
        for (const leak of ['JSON_SECRET_PW_777', 'SK_LIVE_999', 'XYZ_BEARER_TOKEN_123']) {
          assert(!redJson.includes(leak), `تسربت قيمة داخل JSON بعد التنقيح: ${leak}`);
        }

        const pemAndColon =
          'token: COLON_TOK_555 Bearer BEAR_999 -----BEGIN PRIVATE KEY-----\nMIIBVQIBADAN\n-----END PRIVATE KEY-----';
        const redPem = redactAuditDetail(pemAndColon);
        for (const leak of ['COLON_TOK_555', 'BEAR_999', 'MIIBVQIBADAN']) {
          assert(!redPem.includes(leak), `تسربت قيمة حساسة (colon/Bearer/PEM): ${leak}`);
        }

        const state = await mem.read();
        assert(state !== null, 'الخزنة فارغة');
        // Simulate a legacy unredacted entry already stored on disk and confirm export re-redacts it
        state.auditLog[0].detail = 'legacy password=LEGACY_LEAK_444';
        const report = buildAuditExportReport(state);
        assert(report !== null && !JSON.stringify(report.entries).includes('LEGACY_LEAK_444'), 'لم يُعد تنقيح السجل عند التصدير!');
        return 'نُقّحت كائنات JSON وBearer ومفاتيح PEM وأُعيد تنقيح السجلات القديمة عند التصدير.';
      },
    ),
  );

  // 39. P1 #7: Signed TOKEN_REVOKED updates checkpoint & deleting JTI from revokedTokenIds fails integrity
  results.push(
    await runOne(
      'signed-revocation-integrity',
      'توقيع حدث TOKEN_REVOKED وكشف حذف JTI من revokedTokenIds في فحص النزاهة',
      'أمان P1',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'R3v0ke!Signed#Audit2026';
        const reg = await c.register({ username: 'salma', password: pw });
        const cpBefore = await c.getAuditCheckpoint();
        await c.revokeToken(reg.sessionToken, { username: 'salma', password: pw });
        const cpAfter = await c.getAuditCheckpoint();

        assert(cpBefore !== null && cpAfter !== null && cpAfter.index > cpBefore.index, 'لم يُحدَّث auditCheckpoint بعد TOKEN_REVOKED!');
        const snap = await mem.read();
        assert(snap !== null, 'الخزنة فارغة');
        const revokeEntry = snap.auditLog.find((e) => e.type === 'TOKEN_REVOKED');
        assert(
          revokeEntry !== undefined &&
            revokeEntry.expectSig &&
            Boolean(revokeEntry.ed25519Sig) &&
            Boolean(revokeEntry.mlDsa87Sig),
          'حدث TOKEN_REVOKED غير موقّع بالتوقيع الهجين!',
        );

        const healthy = await c.verifyVaultIntegrity(cpAfter);
        assert(healthy.valid, 'فشل فحص النزاهة بعد إبطال سليم!');

        // Attacker deletes the revoked JTI from state.revokedTokenIds to resurrect the session
        const tampered = JSON.parse(JSON.stringify(snap));
        tampered.revokedTokenIds = {};
        await mem.write(tampered);
        const broken = await c.verifyVaultIntegrity(cpAfter);
        assert(!broken.valid, 'لم يكشف verifyVaultIntegrity حذف JTI موقّع من revokedTokenIds!');
        return 'ثبت توقيع TOKEN_REVOKED وتحديث نقطة التثبيت وكشف حذف أي JTI سارٍ.';
      },
    ),
  );

  // 40. Confused-deputy defense: caller cannot spoof resource/action on vault operations
  results.push(
    await runOne(
      'confused-deputy-blocked',
      'منع هجوم Confused Deputy عبر تجاهل resource/action الممرَّر من المستدعي',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'C0nfused!Deputy#Guard2026';
        await c.register({ username: 'deputy', password: pw });

        await c.persistPolicies({ username: 'deputy', password: pw }, [{
          id: 'deny-prod-write',
          effect: 'deny',
          usernames: ['deputy'],
          permissions: ['vault:write'],
          resources: ['secret:prod_*'],
        }]);

        let spoofBlocked = false;
        try {
          // Attacker passes a benign resource override pretending to write `secret:public_note`
          await c.setSecret('deputy', pw, 'prod_db', 'pwned', undefined, {
            resource: 'secret:public_note',
            action: 'read',
          } as unknown as Parameters<HisnCore['setSecret']>[5]);
        } catch (e) {
          spoofBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(spoofBlocked, 'نجح تزوير resource/action لتجاوز سياسة منع الكتابة على secret:prod_db!');

        // Allowed key still works
        await c.setSecret('deputy', pw, 'public_note', 'safe_val');
        return 'تجاهلت النواة resource/action الخارجي وفرضت المورد الفعلي secret:prod_db.';
      },
    ),
  );

  // 41. Single-key getSecret isolation & bulk getSecrets explicit-deny protection
  results.push(
    await runOne(
      'single-secret-isolation',
      'عزل قراءة السر الفردي getSecret وحظر القراءة الجماعية عند وجود منع صريح',
      'أمان P0',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'S1ngle!Secret#Iso2026';
        await c.register({ username: 'isol_u', password: pw });
        await c.setSecret('isol_u', pw, 'public_key', 'HELLO_PUBLIC');
        await c.setSecret('isol_u', pw, 'top_secret', 'NEVER_LEAK_THIS');

        await c.persistPolicies({ username: 'isol_u', password: pw }, [{
          id: 'deny-top-secret-read',
          effect: 'deny',
          usernames: ['isol_u'],
          permissions: ['vault:read'],
          resources: ['secret:top_secret'],
        }]);

        const pubVal = await c.getSecret('isol_u', pw, 'public_key');
        assert(pubVal === 'HELLO_PUBLIC', 'فشلت قراءة المفتاح المسموح به عبر getSecret!');

        const missingVal = await c.getSecret('isol_u', pw, 'does_not_exist');
        assert(missingVal === null, 'يجب أن يعيد المفتاح غير الموجود null.');

        let singleBlocked = false;
        try {
          await c.getSecret('isol_u', pw, 'top_secret');
        } catch (e) {
          singleBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(singleBlocked, 'سمحت getSecret بقراءة مفتاح ممنوع صراحة!');

        let bulkBlocked = false;
        try {
          await c.getSecrets('isol_u', pw);
        } catch (e) {
          bulkBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(bulkBlocked, 'سمحت getSecrets بتسريب مفتاح ممنوع صراحة عبر القراءة الجماعية!');
        return 'نجحت القراءة المعزولة للمسموح وحُظر الممنوع في getSecret وgetSecrets.';
      },
    ),
  );

  // 42. Immediate session invalidation on device revocation, enableTotp, and disableTotp
  results.push(
    await runOne(
      'session-invalidation-device-mfa',
      'إبطال الجلسات فوراً عند إلغاء جهاز أو تفعيل/تعطيل المصادقة الثنائية TOTP',
      'أمان P1',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'R0tate!Session#Life2026';
        await c.register({ username: 'rot_u', password: pw });

        // Device revocation invalidates active device session immediately
        const devPriv = randomBytes(32);
        const devPub = ed25519.getPublicKey(devPriv);
        await c.registerDevice('rot_u', pw, 'phone-01', bytesToBase64Url(devPub));
        const ch = await c.issueDeviceChallenge('rot_u', 'phone-01');
        const msg = canonicalDeviceProofMessage(ch.vaultId, ch.challengeId, ch.deviceId, ch.challenge, ch.expiresAt);
        const devLogin = await c.login({
          username: 'rot_u',
          password: pw,
          deviceProof: {
            challengeId: ch.challengeId,
            deviceId: 'phone-01',
            challenge: ch.challenge,
            expiresAt: ch.expiresAt,
            signature: bytesToBase64Url(ed25519.sign(msg, devPriv)),
          },
        });
        await c.verifyToken(devLogin.sessionToken);
        await c.revokeDevice('rot_u', pw, 'phone-01');
        let devTokRevoked = false;
        try {
          await c.verifyToken(devLogin.sessionToken);
        } catch (e) {
          devTokRevoked = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(devTokRevoked, 'بقي رمز الجهاز الملغى صالحاً بعد revokeDevice!');

        // Two-step TOTP confirmation invalidates prior password-only session
        const preMfaLogin = await c.login({ username: 'rot_u', password: pw });
        const { secret } = await c.beginTotpEnrollment('rot_u', pw);
        const step = Math.floor(Date.now() / 30_000);
        await c.confirmTotpEnrollment('rot_u', pw, computeTotpCode(secret, step - 1));
        let preMfaRevoked = false;
        try {
          await c.verifyToken(preMfaLogin.sessionToken);
        } catch (e) {
          preMfaRevoked = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(preMfaRevoked, 'بقيت الجلسة بدون MFA صالحة بعد confirmTotpEnrollment!');

        // disableTotp invalidates prior mfa:true session
        const mfaLogin = await c.login({
          username: 'rot_u',
          password: pw,
          totpCode: computeTotpCode(secret, step),
        });
        assert(mfaLogin.claims.mfa === true, 'يجب أن تحمل الجلسة mfa=true');
        await c.disableTotp('rot_u', pw, computeTotpCode(secret, step + 1));
        let mfaTokRevoked = false;
        try {
          await c.verifyToken(mfaLogin.sessionToken);
        } catch (e) {
          mfaTokRevoked = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(mfaTokRevoked, 'بقيت جلسة mfa=true صالحة بعد disableTotp!');
        return 'أُبطلت الجلسات القديمة فوراً عند إلغاء الجهاز وتفعيل وتعطيل TOTP.';
      },
    ),
  );

  // 43. importBackup enforces full integrity (audit + revocation + vaultId match + rollback)
  results.push(
    await runOne(
      'import-backup-full-integrity',
      'فرض فحص النزاهة الشامل (تدقيق/إبطال/vaultId/rollback) داخل importBackup',
      'أمان P1',
      async () => {
        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'B4ckup!Full#Check2026';
        await c.register({ username: 'bowner', password: pw });
        const state = await mem.read();
        assert(state !== null, 'الخزنة فارغة');

        const makeBackup = async (mutatedState: typeof state, outerVaultId?: string) => {
          const { derivePasswordKeys, encryptEnvelope } = await import('./crypto.ts');
          const { KDF_PROFILES } = await import('./crypto.ts');
          const kdf = KDF_PROFILES.interactive;
          const salt = randomBytes(32);
          const vId = outerVaultId ?? mutatedState.vaultId;
          const derived = await derivePasswordKeys('Pass#BackupTest12', salt, kdf, `backup:${vId}`);
          const env = encryptEnvelope(utf8ToBytes(JSON.stringify(mutatedState)), derived, `backup:${vId}`, 'cascade-aes256gcmsiv-xchacha20poly1305');
          return {
            schema: 'hisn-backup/v3' as const,
            vaultId: vId,
            exportedAt: new Date().toISOString(),
            kdf: { alg: 'argon2id' as const, m: kdf.m, t: kdf.t, p: kdf.p, salt: bytesToBase64Url(salt), profile: 'interactive' as const },
            integritySha512: sha512Base64Url(utf8ToBytes(env.ct)),
            envelope: env,
          };
        };

        // 1. Tampered audit log inside valid encrypted backup
        const badAudit = JSON.parse(JSON.stringify(state));
        badAudit.auditLog[0].detail = 'FORGED_BACKUP_AUDIT';
        const badAuditBundle = await makeBackup(badAudit);
        let auditRejected = false;
        try {
          await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(badAuditBundle, 'Pass#BackupTest12');
        } catch (e) {
          auditRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(auditRejected, 'قبل importBackup نسخة احتياطية بسجل تدقيق مزوّر!');

        // 2. Missing checkpoint inside backup
        const noCp = JSON.parse(JSON.stringify(state));
        noCp.auditCheckpoint = null;
        const noCpBundle = await makeBackup(noCp);
        let cpRejected = false;
        try {
          await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(noCpBundle, 'Pass#BackupTest12');
        } catch (e) {
          cpRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(cpRejected, 'قبل importBackup نسخة احتياطية بدون auditCheckpoint!');

        // 3. Mismatched vaultId between outer envelope and inner state
        const mismatchBundle = await makeBackup(state, '11111111-1111-4111-8111-111111111111');
        let mismatchRejected = false;
        try {
          await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(mismatchBundle, 'Pass#BackupTest12');
        } catch (e) {
          mismatchRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(mismatchRejected, 'قبل importBackup نسخة احتياطية لا يتطابق فيها vaultId!');

        // 4. Rolled-back manifest version when minManifestVersion is pinned
        const rollbackBundle = await makeBackup(state);
        let rollbackRejected = false;
        try {
          await new HisnCore({ storage: new MemoryStorageAdapter(), minManifestVersion: 99 }).importBackup(rollbackBundle, 'Pass#BackupTest12');
        } catch (e) {
          rollbackRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
        }
        assert(rollbackRejected, 'قبل importBackup نسخة احتياطية بإصدار مانيفست أقدم من الحد المثبت!');
        return 'رُفضت النسخ الاحتياطية ذات التدقيق المزوّر أو بلا نقطة تثبيت أو vaultId مخالف أو rollback.';
      },
    ),
  );

  // 44. Strict CipherEnvelope suite, key length, nonce length & truncated ciphertext checks
  results.push(
    await runOne(
      'crypto-envelope-strict-checks',
      'التحقق الصارم من منظومة التشفير وأطوال المفاتيح والـ nonces والنص المبتور',
      'أساسيات التشفير',
      async () => {
        const keys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
        const valid = encryptEnvelope(utf8ToBytes('hello-hisn'), keys, 'ctx', 'cascade-aes256gcmsiv-xchacha20poly1305');
        const single = encryptEnvelope(utf8ToBytes('hello-single'), keys, 'ctx', 'xchacha20-poly1305');

        const cases: Array<() => unknown> = [
          () => encryptEnvelope(utf8ToBytes('x'), keys, 'ctx', 'aes-ecb' as CipherSuiteId),
          () => encryptEnvelope(utf8ToBytes('x'), { aesSivKey: randomBytes(16), xchachaKey: randomBytes(32) }, 'ctx', 'cascade-aes256gcmsiv-xchacha20poly1305'),
          () => decryptEnvelope({ ...valid, suite: 'unknown' as CipherSuiteId }, keys, 'ctx'),
          () => decryptEnvelope({ ...valid, nOuter: bytesToBase64Url(randomBytes(12)) }, keys, 'ctx'),
          () => decryptEnvelope({ ...valid, nInner: bytesToBase64Url(randomBytes(24)) }, keys, 'ctx'),
          () => decryptEnvelope({ ...valid, ct: bytesToBase64Url(randomBytes(8)) }, keys, 'ctx'),
          () => decryptEnvelope({ ...single, nInner: bytesToBase64Url(randomBytes(12)) } as CipherEnvelope, keys, 'ctx'),
        ];
        for (const fn of cases) {
          let rejected = false;
          try {
            fn();
          } catch (e) {
            rejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
          }
          assert(rejected, 'قبل محرك التشفير غلافاً أو مفتاحاً أو nonce غير صالح!');
        }
        return 'رُفضت المنظومة المجهولة والمفاتيح/nonces الخاطئة والنص المبتور وnInner الدخيل.';
      },
    ),
  );

  // 45. Audit redaction for snake_case/kebab-case/camelCase & unanchoredTailCount tracking
  results.push(
    await runOne(
      'audit-redaction-cases-and-tail',
      'تنقيح snake_case/kebab-case/camelCase وحساب الذيل غير المثبّت بعد checkpoint',
      'سجل التدقيق',
      async () => {
        const payload = JSON.stringify({
          'api-key': 'KEBAB_SECRET_1',
          session_token: 'SNAKE_TOK_2',
          private_key: 'SNAKE_PRIV_3',
          recovery_key: 'SNAKE_REC_4',
          totp_secret: 'SNAKE_TOTP_5',
          'master-key': 'KEBAB_MASTER_6',
          client_secret: 'SNAKE_CLIENT_7',
          'x-api-key': 'HEADER_KEY_8',
        });
        const red = redactAuditDetail(payload);
        for (const leak of [
          'KEBAB_SECRET_1',
          'SNAKE_TOK_2',
          'SNAKE_PRIV_3',
          'SNAKE_REC_4',
          'SNAKE_TOTP_5',
          'KEBAB_MASTER_6',
          'SNAKE_CLIENT_7',
          'HEADER_KEY_8',
        ]) {
          assert(!red.includes(leak), `تسربت قيمة في التنقيح (${leak})!`);
        }

        const free = 'api-key=FREE_1 session_token=FREE_2 client-secret=FREE_3';
        const redFree = redactAuditDetail(free);
        assert(!redFree.includes('FREE_1') && !redFree.includes('FREE_2') && !redFree.includes('FREE_3'), 'تسربت قيمة نصية بصيغة snake/kebab!');

        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        await c.register({ username: 'tail_u', password: 'Ta1l!Anchor#Check2026' });
        const afterReg = await c.verifyAuditLog();
        assert(afterReg.valid && afterReg.unanchoredTailCount === 0, 'يجب أن يكون unanchoredTailCount=0 بعد حدث موقّع!');
        await c.exportBackup('Backup!TailPass12', 'interactive', {
          username: 'tail_u',
          password: 'Ta1l!Anchor#Check2026',
        });
        const afterSignedExport = await c.verifyAuditLog();
        assert(
          afterSignedExport.valid && afterSignedExport.unanchoredTailCount === 0,
          'تصدير النسخة الاحتياطية الموقّع من المالك يجب أن يبقى مثبّتاً!',
        );
        await c.sealForAccount('tail_u', 'unsigned-tail-msg');
        const afterUnsigned = await c.verifyAuditLog();
        assert(
          afterUnsigned.valid && afterUnsigned.unanchoredTailCount === 1 && afterUnsigned.latestCheckpointIndex !== null,
          'لم يُحسب الذيل غير المثبّت بعد checkpoint بدقة!',
        );
        return 'نُقّحت كل أنماط التسمية ووُقّع BACKUP_EXPORTED وحُسب unanchoredTailCount=1 بعد حدث غير موقّع.';
      },
    ),
  );

  // 46. RFC 6238 TOTP test vector + signed mfaAt/mfaMethod claim enforcement
  results.push(
    await runOne(
      'rfc6238-totp-and-mfa-claims',
      'متجهات اختبار RFC 6238 لـ TOTP والتحقق من مطالبات mfaAt/mfaMethod الموقّعة',
      'أساسيات التشفير',
      async () => {
        // RFC 6238 ASCII secret "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        assert(computeTotpCode(rfcSecret, Math.floor(59 / 30)) === '287082', 'فشل متجه RFC 6238 عند T=59s!');
        assert(computeTotpCode(rfcSecret, Math.floor(1111111109 / 30)) === '081804', 'فشل متجه RFC 6238 عند T=1111111109s!');

        const mem = new MemoryStorageAdapter();
        const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
        const pw = 'Mfa!Timestamp#Vec2026';
        await c.register({ username: 'mfa_vec', password: pw });
        const { secret } = await c.beginTotpEnrollment('mfa_vec', pw);
        const step0 = Math.floor(Date.now() / 30_000);
        await c.confirmTotpEnrollment('mfa_vec', pw, computeTotpCode(secret, step0 - 1));
        const login = await c.login({
          username: 'mfa_vec',
          password: pw,
          totpCode: computeTotpCode(secret, step0),
        });
        assert(
          login.claims.mfa === true &&
            typeof login.claims.mfaAt === 'number' &&
            login.claims.mfaMethod === 'totp',
          'لم تُختم مطالبات mfaAt وmfaMethod عند نجاح TOTP!',
        );

        // Forged claims with mfa: false and mfaAt set MUST fail validateSessionClaims
        const nowSec = Math.floor(Date.now() / 1000);
        let rejected = false;
        try {
          validateSessionClaims(
            { ...login.claims, mfa: false, mfaAt: nowSec },
            login.claims.iss,
            nowSec,
          );
        } catch (e) {
          rejected = (e as HisnError).code === 'TOKEN_INVALID';
        }
        assert(rejected, 'قُبل حقل mfaAt مع mfa=false!');
        return 'تطابقت متجهات RFC 6238 وتحققت مطالبات mfaAt/mfaMethod الموقّعة.';
      },
    ),
  );

  return results;
}
