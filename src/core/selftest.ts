/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Executes 46 cryptographic and adversarial security self-tests.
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
import { HisnCore } from './engine.ts';
import { PolicyEngine } from './policy.ts';
import { Hisn } from './sdk.ts';
import { MemoryStorageAdapter } from './storage/indexeddb-adapter.ts';
import { HisnError, SelfTestResult } from './types.ts';
import { MAX_REVOKED_TOKENS, pruneRevokedTokens, validateVaultStateSchema } from './validation.ts';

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
 * Executes 46 cryptographic and adversarial security self-tests in isolated memory vaults,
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
      const { secret } = await totpCore.enableTotp('carol', pw);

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

      try {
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
      } finally {
        await storage.write(original);
      }
      return 'كُشف حذف التوقيع الهجين وقصّ ذيل السجل فوراً.';
    }),
  );

  // 15. Protected importBackup (rejects unauthenticated overwrite of populated vault)
  results.push(
    await runOne('backup-auth', 'منع استبدال خزنة قائمة عبر importBackup دون مصادقة المالك', 'النسخ الاحتياطي', async () => {
      const bundle = await core.exportBackup('Backup#Passphrase!2026', 'interactive');
      let blockedNoAuth = false;
      try {
        await core.importBackup(bundle, 'Backup#Passphrase!2026');
      } catch (e) {
        blockedNoAuth = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blockedNoAuth, 'تم السماح باستبدال خزنة قائمة بدون مصادقة المالك!');

      let blockedMember = false;
      try {
        await core.importBackup(bundle, 'Backup#Passphrase!2026', { username: 'bob', password: pwBob });
      } catch (e) {
        blockedMember = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(blockedMember, 'تم السماح لعضو عادي باستبدال الخزنة!');

      await core.importBackup(
        bundle,
        'Backup#Passphrase!2026',
        { username: 'alice', password: pwAlice },
      );
      const importedState = await storage.read();
      const importEvent = importedState?.auditLog.at(-1);
      assert(
        importEvent?.type === 'BACKUP_IMPORTED' &&
        importEvent.expectSig === true &&
        Boolean(importEvent.ed25519Sig) &&
        Boolean(importEvent.mlDsa87Sig),
        'لم يُسجّل استيراد النسخة داخل الخزنة نفسها كتدقيق موقّع من المالك الجذري.',
      );
      const importAudit = await core.verifyAuditLog();
      assert(importAudit.valid, `فشل سجل التدقيق بعد الاستعادة المصرّح بها: ${importAudit.reason ?? 'unknown'}`);

      // Restoring into an empty vault with correct passphrase must succeed
      const restored = await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(
        bundle,
        'Backup#Passphrase!2026',
      );
      assert('alice' in restored.accounts && 'bob' in restored.accounts, 'لم تُستعد الحسابات');
      return 'مُنع الاستبدال غير المصرح به ونجحت الاستعادة في خزنة فارغة.';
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

        try {
          // Attack A: remove auditCheckpoint (null)
          snap.auditCheckpoint = null;
          await storage.write(snap);
          const noCpCheck = await core.verifyAuditLog();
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
          await storage.write(snap);
          const forgedChainCheck = await core.verifyAuditLog();
          assert(!forgedChainCheck.valid, 'تم قبول سلسلة معاد حسابها بعد حذف التواقيع ونقطة التثبيت!');
        } finally {
          await storage.write(original);
        }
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
        const { secret } = await c.enableTotp('zara', pw);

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
        const { secret } = await c.enableTotp('nora', pw);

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
          await mem.write(forged);
          let rejected = false;
          try {
            await c.login({ username: 'tariq', password: pw });
          } catch (e) {
            rejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
          }
          assert(rejected, `لم تُرفض معاملات KDF غير الصالحة: ${JSON.stringify(badKdf)}`);
        }

        // Attack B: malicious backup bundle with huge KDF memory
        await mem.write(original);
        const bundle = await c.exportBackup('Backup#KdfGuard!2026', 'interactive');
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

        // A scoped allow policy must not fall through to broad RBAC outside its resource.
        pe.addPolicy({
          id: 'scope-one-document', effect: 'allow', roles: ['owner'],
          permissions: ['vault:write'], resources: ['secret:allowed_*'], actions: ['write'],
        });
        const outsideScope = pe.evaluate({
          accountId: 'acc-1', username: 'owner1', role: 'owner',
          permission: 'vault:write', resource: 'secret:restricted', action: 'write',
        });
        assert(!outsideScope.allowed, 'سمح RBAC بالالتفاف حول نطاق ABAC المحدد للمورد!');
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

        const sim = await hisn.audit.simulateTamper();
        assert(!sim.valid, 'فشلت محاكاة كشف التلاعب المعزولة!');
        const exported = await hisn.audit.exportReport();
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
        c.addPolicy({
          id: 'require-mfa-export',
          effect: 'allow',
          roles: ['owner'],
          permissions: ['reports:export'],
          requireMfa: true,
        });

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

        // Enable TOTP and login with real TOTP code -> signed mfa: true
        const { secret } = await c.enableTotp('maya', pw);
        const code = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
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
        c.addPolicy({
          id: 'vault-write-laptop-only',
          effect: 'allow',
          roles: ['owner'],
          permissions: ['vault:write'],
          deviceIds: ['laptop-01'],
        });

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

        // Wrong private key signature MUST be rejected
        const forgedChallenge = await c.createDeviceChallenge('omar', 'laptop-01');
        const forgedSig = ed25519.sign(utf8ToBytes(forgedChallenge.message), otherPriv);
        let forgedDevRejected = false;
        try {
          await c.login({
            username: 'omar',
            password: pw,
            deviceProof: { deviceId: 'laptop-01', challengeId: forgedChallenge.challengeId, signature: bytesToBase64Url(forgedSig) },
          });
        } catch (e) {
          forgedDevRejected = (e as HisnError).code === 'AUTH_FAILED';
        }
        assert(forgedDevRejected, 'قبل النظام توقيع جهاز بمفتاح غير مسجّل!');

        // A fresh server challenge must be signed for every proof.
        const validChallenge = await c.createDeviceChallenge('omar', 'laptop-01');
        const validSig = ed25519.sign(utf8ToBytes(validChallenge.message), devPriv);
        const proof = { deviceId: 'laptop-01', challengeId: validChallenge.challengeId, signature: bytesToBase64Url(validSig) };
        const devLogin = await c.login({ username: 'omar', password: pw, deviceProof: proof });
        assert(devLogin.claims.deviceId === 'laptop-01', 'لم يُربط deviceId داخل الرمز الموقّع!');
        const allowed = await c.checkPermission(devLogin.sessionToken, 'vault:write');
        assert(allowed.allowed, 'رُفض جهاز موثوق بعد إثبات Ed25519 صحيح!');
        let replayRejected = false;
        try { await c.login({ username: 'omar', password: pw, deviceProof: proof }); }
        catch (e) { replayRejected = (e as HisnError).code === 'AUTH_FAILED'; }
        assert(replayRejected, 'قُبل إثبات جهاز سابق بعد استهلاك التحدي!');
        const actionChallenge = await c.createDeviceChallenge('omar', 'laptop-01');
        const actionSig = ed25519.sign(utf8ToBytes(actionChallenge.message), devPriv);
        await c.setSecret('omar', pw, 'k', 'v', undefined, {
          deviceProof: { deviceId: 'laptop-01', challengeId: actionChallenge.challengeId, signature: bytesToBase64Url(actionSig) },
        });
        return 'ثبت ربط الجهاز بتوقيع Ed25519 ومنع التراجع لـ RBAC عند غياب أو فشل الإثبات.';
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
        c.addPolicy({
          id: 'deny-vault-write-nadia',
          effect: 'deny',
          usernames: ['nadia'],
          permissions: ['vault:write'],
        });
        let denyBlocked = false;
        try {
          await c.verifyToken(reg.sessionToken, 'vault:write');
        } catch (e) {
          denyBlocked = (e as HisnError).code === 'FORBIDDEN';
        }
        assert(denyBlocked, 'تجاهلت verifyToken قاعدة ABAC deny!');

        // Replace with requireMfa allow
        c.removePolicy('deny-vault-write-nadia');
        c.addPolicy({
          id: 'mfa-audit-read',
          effect: 'allow',
          roles: ['owner'],
          permissions: ['audit:read'],
          requireMfa: true,
        });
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

        c.addPolicy({
          id: 'approve-prod-secrets',
          effect: 'allow',
          roles: ['member'],
          permissions: ['vault:write'],
          resources: ['secret:prod_*'],
          requireOwnerApproval: true,
        });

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
        const usedState = await mem.read();
        assert(usedState !== null && usedState.auditLog.some(
          (entry) => entry.type === 'OWNER_APPROVAL_USED' && entry.detail.includes(`approvalId=${approval.approvalId}`),
        ), 'لم يُثبّت استهلاك الموافقة في سجل التدقيق الموقّع!');
        usedState!.usedApprovalIds = {};
        await mem.write(usedState!);

        // Replay of the same approval token MUST fail even after the local cache entry is removed.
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

        const schemaPassword = 'Sch3ma!Strict#Full2026';
        await c.register({ username: 'schema_member', password: 'M3mber!Grant#Anchor2026' });
        await c.endorseAccount({ username: 'schema_u', password: schemaPassword }, 'schema_member');
        const completeState = await mem.read();
        assert(completeState !== null, 'الخزنة فارغة قبل اختبار مراسي الحسابات.');

        const missingGrantAccount = JSON.parse(JSON.stringify(completeState));
        const removedAccount = missingGrantAccount.accounts.schema_member;
        missingGrantAccount.archivedPublicKeys[removedAccount.id] = { ...removedAccount.publicKeys };
        delete missingGrantAccount.accounts.schema_member;
        await mem.write(missingGrantAccount);
        const danglingGrantCheck = await c.verifyVaultIntegrity();
        assert(
          !danglingGrantCheck.valid &&
          danglingGrantCheck.issues.some((issue) => issue.includes('منحة المانيفست')),
          'قُبلت منحة موقّعة لحساب لم يعد موجوداً في جدول الحسابات.',
        );

        await mem.write(completeState);
        const missingRootAccount = JSON.parse(JSON.stringify(completeState));
        delete missingRootAccount.accounts.schema_u;
        await mem.write(missingRootAccount);
        const missingRootCheck = await c.verifyVaultIntegrity();
        assert(
          !missingRootCheck.valid &&
          missingRootCheck.issues.some((issue) => issue.includes('حساب المالك الجذري')),
          'قُبلت خزنة لا تحتوي سجل حساب المالك الجذري المشار إليه.',
        );
        return 'رُفضت البنى غير الصالحة، والمنح اليتيمة، وغياب سجل المالك الجذري.';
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
        let verifyPathRejected = false;
        try { await c.verifyToken(reg.sessionToken); }
        catch (e) { verifyPathRejected = (e as HisnError).code === 'CRYPTO_INTEGRITY'; }
        assert(verifyPathRejected, 'استمر verifyToken بقبول جلسة بعد حذف سجل الإبطال الموقّع!');
        return 'فرض verifyToken سلامة سلسلة التدقيق واتساق الإبطالات قبل قبول الجلسة.';
      },
    ),
  );

  // 40. Core derives resource/action from the actual secret operation.
  results.push(await runOne('abac-resource-override-block','منع تزوير المورد عبر خيارات العملية','أمان P0',async () => {
    const mem = new MemoryStorageAdapter();
    const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const pw = 'ABAC!Scope#Override2026';
    await c.register({ username: 'scope_user', password: pw });
    c.addPolicy({
      id: 'deny-restricted-secret', effect: 'deny', usernames: ['scope_user'],
      permissions: ['vault:write'], resources: ['secret:restricted'], actions: ['write'],
    });
    let denied = false;
    try {
      await c.setSecret('scope_user', pw, 'restricted', 'blocked', undefined, {
        resource: 'secret:harmless', action: 'write',
      });
    } catch (e) { denied = (e as HisnError).code === 'FORBIDDEN'; }
    assert(denied, 'استطاع المستدعي استبدال المورد الفعلي عبر options.resource!');
    return 'فُرض المورد والإجراء الفعليان داخل النواة.';
  }));

  // 41. Detect tokenVersion rollback against its latest signed audit marker.
  results.push(await runOne('token-version-audit-anchor','كشف إرجاع tokenVersion إلى قيمة قديمة','أمان P0',async () => {
    const mem = new MemoryStorageAdapter();
    const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
    const oldPassword = '0ld!Password#Rollback2026';
    const newPassword = 'N3w!Password#Rollback2026';
    const reg = await c.register({ username: 'version_guard', password: oldPassword });
    const before = await mem.read();
    assert(before !== null, 'الخزنة فارغة قبل التغيير.');
    const oldTokenVersion = before.accounts.version_guard.tokenVersion;
    await c.changePassword('version_guard', oldPassword, newPassword);
    const snap = await mem.read();
    assert(snap !== null, 'الخزنة فارغة بعد التغيير.');
    snap.accounts.version_guard.tokenVersion = oldTokenVersion;
    await mem.write(snap);
    let rejected = false;
    try { await c.verifyToken(reg.sessionToken); }
    catch (e) { rejected = (e as HisnError).code === 'CRYPTO_INTEGRITY'; }
    assert(rejected, 'قُبل tokenVersion قديم رغم وجود مرساة موقّعة أحدث!');
    return 'رُفض إرجاع إصدار الجلسات لأن سجل التدقيق يثبت القيمة الأحدث.';
  }));

  // 42. Key-scoped ABAC reads prevent one-key access from escalating to bulk vault export.
  results.push(await runOne(
    'abac-key-scoped-secret-read',
    'تقييد قراءة الأسرار على مستوى المفتاح ومنع القراءة الشاملة',
    'أمان P0',
    async () => {
      const mem = new MemoryStorageAdapter();
      const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
      const pw = 'Key!Scoped#Read2026';
      await c.register({ username: 'read_scope', password: pw });
      await c.setSecret('read_scope', pw, 'allowed', 'allowed-value');
      await c.setSecret('read_scope', pw, 'restricted', 'restricted-value');

      c.addPolicy({
        id: 'one-secret-only',
        effect: 'allow',
        roles: ['owner'],
        permissions: ['vault:read'],
        resources: ['secret:allowed'],
        actions: ['read'],
      });

      const permitted = await c.getSecret('read_scope', pw, 'allowed');
      assert(permitted === 'allowed-value', 'لم تسمح السياسة بقراءة المفتاح المحدد المسموح.');

      let restrictedDenied = false;
      try {
        await c.getSecret('read_scope', pw, 'restricted');
      } catch (e) {
        restrictedDenied = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(restrictedDenied, 'تمكن الحساب من قراءة سر خارج نطاق ABAC المحدد.');

      let bulkDenied = false;
      try {
        await c.getSecrets('read_scope', pw);
      } catch (e) {
        bulkDenied = (e as HisnError).code === 'FORBIDDEN';
      }
      assert(bulkDenied, 'تمكن الحساب من تصدير جميع الأسرار رغم سياسة المفتاح الواحد.');

      return 'سمحت النواة بمفتاح واحد فقط ورفضت المفتاح المحظور وقراءة الخزنة الشاملة.';
    },
  ));

  // 43. A root owner's operation changing another account's role must not anchor the owner's tokenVersion.
  results.push(await runOne(
    'token-version-target-isolation',
    'ربط مرساة tokenVersion بالحساب المستهدف لا بمنفذ تغيير الدور',
    'أمان P0',
    async () => {
      const mem = new MemoryStorageAdapter();
      const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
      const ownerPw = '0wner!Marker#Isolation2026';
      const memberPw = 'M3mber!Marker#Isolation2026';
      const owner = await c.register({ username: 'marker_owner', password: ownerPw });
      const member = await c.register({ username: 'marker_member', password: memberPw });
      await c.setRole(
        { username: 'marker_owner', password: ownerPw },
        'marker_member',
        'admin',
      );
      const ownerSession = await c.verifyToken(owner.sessionToken);
      assert(ownerSession.account.username === 'marker_owner', 'تم إبطال جلسة المالك عند تغيير دور حساب آخر.');
      let targetSessionRejected = false;
      try { await c.verifyToken(member.sessionToken); }
      catch (e) { targetSessionRejected = (e as HisnError).code === 'TOKEN_INVALID'; }
      assert(targetSessionRejected, 'لم تُبطل جلسة الحساب المستهدف بعد تغيير دوره.');
      return 'احتُفظ بجلسة المالك وأُبطلت جلسة الحساب المستهدف فقط.';
    },
  ));

  // 44. Enabling or disabling MFA invalidates all previously issued session claims.
  results.push(await runOne(
    'totp-change-invalidates-sessions',
    'إبطال الجلسات عند تغيير حالة المصادقة الثنائية',
    'أمان P0',
    async () => {
      const mem = new MemoryStorageAdapter();
      const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
      const pw = 'T0TP!Session#Invalidation2026';
      const reg = await c.register({ username: 'totp_guard', password: pw });
      const { secret } = await c.enableTotp('totp_guard', pw);
      let preMfaRejected = false;
      try { await c.verifyToken(reg.sessionToken); }
      catch (e) { preMfaRejected = (e as HisnError).code === 'TOKEN_INVALID'; }
      assert(preMfaRejected, 'بقيت جلسة صادرة قبل تفعيل TOTP صالحة بعد تغيير حالة MFA.');

      const loginCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000));
      const mfaSession = await c.login({ username: 'totp_guard', password: pw, totpCode: loginCode });
      assert(mfaSession.claims.mfa === true, 'لم تُصدر جلسة MFA بعد نجاح TOTP الفعلي.');
      const disableCode = computeTotpCode(secret, Math.floor(Date.now() / 30_000) + 1);
      await c.disableTotp('totp_guard', pw, disableCode);

      let postMfaRejected = false;
      try { await c.verifyToken(mfaSession.sessionToken); }
      catch (e) { postMfaRejected = (e as HisnError).code === 'TOKEN_INVALID'; }
      assert(postMfaRejected, 'بقيت جلسة تحمل claims.mfa صالحة بعد تعطيل TOTP.');
      return 'تفعيل TOTP وتعطيله يرفعان tokenVersion ويبطلان جلسات الحالة السابقة.';
    },
  ));

  // 45. Password-authenticated vault mutations must fail closed when the audit chain is tampered.
  results.push(await runOne(
    'password-authenticated-operation-audit-gate',
    'منع عمليات الخزنة عند العبث بسلسلة سجل التدقيق',
    'أمان P0',
    async () => {
      const mem = new MemoryStorageAdapter();
      const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
      const pw = 'Audit!Gate#Mutation2026';
      await c.register({ username: 'audit_gate', password: pw });
      const snap = await mem.read();
      assert(snap !== null && snap.auditLog.length > 0, 'لا يوجد سجل تدقيق لاختبار التلاعب.');
      snap.auditLog[0].detail += ' tampered=true';
      await mem.write(snap);
      let rejected = false;
      try {
        await c.setSecret('audit_gate', pw, 'must_not_write', 'blocked');
      } catch (e) {
        rejected = (e as HisnError).code === 'CRYPTO_INTEGRITY';
      }
      assert(rejected, 'نفّذت النواة عملية كتابة بكلمة مرور صحيحة رغم فساد سجل التدقيق.');
      return 'توقفت عملية الكتابة قبل تعديل الأسرار لأن سلسلة التدقيق لم تجتز التحقق.';
    },
  ));

  // 46. Authenticated owner can recover from a corrupted audit chain by explicitly wiping the vault.
  results.push(await runOne(
    'owner-wipe-audit-recovery',
    'السماح للمالك الموثّق بمسح خزنة فسد سجل تدقيقها',
    'استعادة آمنة',
    async () => {
      const mem = new MemoryStorageAdapter();
      const c = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
      const pw = 'Wipe!Recovery#Owner2026';
      await c.register({ username: 'wipe_owner', password: pw });
      const snap = await mem.read();
      assert(snap !== null && snap.auditLog.length > 0, 'لا يوجد سجل تدقيق لاختبار الاستعادة.');
      snap.auditLog[0].detail += ' tampered=true';
      await mem.write(snap);
      await c.wipeVault({ username: 'wipe_owner', password: pw });
      assert(!(await c.isInitialized()), 'لم تُمسح الخزنة بعد مصادقة المالك الجذري.');
      return 'اجتازت مصادقة المالك الجذري رغم فساد السجل، ثم نُفّذ مسح الخزنة صراحةً.';
    },
  ));

  return results;
}
