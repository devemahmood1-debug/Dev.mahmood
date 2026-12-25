/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  decryptEnvelope,
  encryptEnvelope,
  generateHybridIdentityKeys,
  hybridSign,
  hybridVerify,
  randomBytes,
  utf8ToBytes,
} from './crypto.ts';
import { HisnCore } from './engine.ts';
import { MemoryStorageAdapter } from './storage.ts';
import { HisnError, SelfTestResult } from './types.ts';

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
 * Executes 12 real cryptographic & attack-resistance verification tests in an isolated memory vault.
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
    await runOne('pq-sig', 'التوقيع الهجين المقاوم للكم (Ed25519 + ML-DSA-87)', 'ما بعد الكم', async () => {
      const id = generateHybridIdentityKeys();
      const msg = utf8ToBytes('hisn-token-payload');
      const sig = hybridSign(msg, id.ed25519Secret, id.mlDsa87Secret);
      const ok = hybridVerify(msg, sig.ed25519Sig, sig.mlDsa87Sig, id.ed25519Public, id.mlDsa87Public);
      assert(ok.ed25519 && ok.mlDsa87, 'فشل التحقق الصحيح');
      const tampered = sig.mlDsa87Sig.slice();
      tampered[10] ^= 0xff;
      const forged = hybridVerify(msg, sig.ed25519Sig, tampered, id.ed25519Public, id.mlDsa87Public);
      assert(forged.ed25519 && !forged.mlDsa87, 'لم يُرفض تزوير ML-DSA-87');
      return 'تم التحقق من التوقيعين ورفض تزوير توقيع ما بعد الكم.';
    }),
  );

  // Register Alice and Bob for integration tests
  const alice = await core.register({ username: 'alice', password: pwAlice, displayName: 'أليس' });
  await core.register({ username: 'bob', password: pwBob, displayName: 'بوب' });

  // 5. PQ KEM account-to-account sealing
  results.push(
    await runOne('pq-kem', 'الختم المشفر بين الحسابات (X25519 + ML-KEM-1024)', 'ما بعد الكم', async () => {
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

  // 6. Per-account data isolation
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

  // 7. Anti-enumeration identical error
  results.push(
    await runOne('anti-enum', 'مقاومة كشف وجود الحسابات (رسالة خطأ موحّدة + Argon2id وهمي)', 'مقاومة الهجمات', async () => {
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

  // 8. Brute-force progressive lockout
  results.push(
    await runOne('lockout', 'القفل التصاعدي التلقائي ضد هجمات التخمين', 'مقاومة الهجمات', async () => {
      let lockedCode = '';
      for (let i = 0; i < 6; i++) {
        try {
          await core.login({ username: 'alice', password: 'WrongPassword!999' });
        } catch (e) {
          lockedCode = (e as HisnError).code;
        }
      }
      assert(lockedCode === 'ACCOUNT_LOCKED', 'لم يُفعّل القفل بعد 5 محاولات فاشلة');
      return 'تم تفعيل القفل المؤقت تلقائياً بعد 5 محاولات فاشلة.';
    }),
  );

  // 9. Revoked session token rejection
  results.push(
    await runOne('token-revoke', 'التحقق من الجلسة الهجينة وإلغاؤها الفوري', 'الجلسات والرموز', async () => {
      const ok = await core.verifyToken(alice.sessionToken);
      assert(ok.signaturesVerified.ed25519 && ok.signaturesVerified.mlDsa87, 'فشل توقيع الجلسة');
      await core.revokeToken(alice.sessionToken);
      let rejected = false;
      try {
        await core.verifyToken(alice.sessionToken);
      } catch {
        rejected = true;
      }
      assert(rejected, 'تم قبول رمز جلسة ملغى!');
      return 'تم التحقق من التوقيع الهجين ثم رفض الرمز بعد الإلغاء.';
    }),
  );

  // 10. Recovery key password reset
  results.push(
    await runOne('recovery', 'استرداد الحساب بمفتاح 256-بت وتدويره وإبطال القديمة', 'إدارة المفاتيح', async () => {
      const newPw = 'Recover3d!NewPass#2026';
      const { newRecoveryKey } = await core.recoverAccount('alice', alice.recoveryKey, newPw);
      assert(newRecoveryKey !== alice.recoveryKey, 'لم يتم تدوير مفتاح الاسترداد');
      let oldRejected = false;
      try {
        await core.login({ username: 'alice', password: pwAlice });
      } catch {
        oldRejected = true;
      }
      assert(oldRejected, 'كلمة المرور القديمة ما زالت تعمل!');
      const loginOk = await core.login({ username: 'alice', password: newPw });
      assert(loginOk.account.username === 'alice', 'فشل الدخول بكلمة المرور الجديدة');
      return 'أُعيد تغليف مفتاح DEK ودُوّر مفتاح الاسترداد بنجاح.';
    }),
  );

  // 11. Audit log hash-chain tamper detection
  results.push(
    await runOne('audit-chain', 'اكتشاف التلاعب بسجل التدقيق المتسلسل (SHA-512)', 'التدقيق والنزاهة', async () => {
      const valid = await core.verifyAuditLog();
      assert(valid.valid, 'السجل السليم فشل التحقق');
      const snap = await storage.read();
      assert(snap !== null, 'الخزنة فارغة');
      const original = JSON.parse(JSON.stringify(snap));
      snap.auditLog[0].detail = 'tampered-event';
      await storage.write(snap);
      const tampered = await core.verifyAuditLog();
      await storage.write(original);
      assert(!tampered.valid && tampered.brokenAtIndex === 0, 'لم يُكتشف التلاعب في السجل!');
      return 'تم اكتشاف تعديل سجل واحد وتحديد موقعه بدقة.';
    }),
  );

  // 12. Encrypted backup export/import
  results.push(
    await runOne('backup', 'تصدير واستيراد النسخة الاحتياطية المشفرة ورفض عبارة خطأ', 'النسخ الاحتياطي', async () => {
      const bundle = await core.exportBackup('Backup#Passphrase!2026', 'interactive');
      let badPwRejected = false;
      try {
        await core.importBackup(bundle, 'WrongBackupPassphrase!');
      } catch {
        badPwRejected = true;
      }
      assert(badPwRejected, 'قُبلت عبارة مرور خاطئة للنسخة الاحتياطية!');
      const restored = await new HisnCore({ storage: new MemoryStorageAdapter() }).importBackup(
        bundle,
        'Backup#Passphrase!2026',
      );
      assert('alice' in restored.accounts && 'bob' in restored.accounts, 'لم تُستعد الحسابات');
      return 'رُفضت عبارة المرور الخاطئة واستُعيدت الخزنة كاملة بالصحيحة.';
    }),
  );

  return results;
}
