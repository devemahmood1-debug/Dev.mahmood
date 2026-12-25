#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * hisn-auth — Local encrypted accounts & zero-knowledge vault CLI.
 * Designed so any developer can install once and invoke from Termux, Linux, macOS, Windows,
 * or spawn from Python / Go / Rust / Electron / Tauri / Node with --json.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { HisnCore, AuthorityCredentials } from './src/core/engine.ts';
import { MAX_VAULT_FILE_BYTES } from './src/core/validation.ts';
import { FileStorageAdapter } from './src/core/node-storage.ts';
import { runSecuritySelfTests } from './src/core/selftest.ts';
import {
  AccountRole,
  BackupBundle,
  CipherSuiteId,
  HisnError,
  KdfProfileId,
  SealedMessageBundle,
} from './src/core/types.ts';

interface ParsedArgs {
  command: string;
  subcommand: string | null;
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }
  return {
    command: positionals[0] ?? 'help',
    subcommand: positionals[1] ?? null,
    flags,
  };
}

function strFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === 'string' ? val : undefined;
}

async function readStdin(maxBytes = 1024 * 1024 + 1): Promise<string> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += bytes.byteLength;
    if (totalBytes > maxBytes) {
      throw new HisnError('CAPACITY_EXCEEDED', 'مدخل stdin يتجاوز الحد الأقصى المسموح (1 MiB).');
    }
    chunks.push(bytes);
  }
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
}

async function promptSecret(label: string): Promise<string> {
  if (!process.stdin.isTTY) {
    throw new HisnError('INVALID_INPUT', 'مرّر القيمة السرية عبر متغير بيئة (*-env) أو stdin (*-stdin) عند التشغيل غير التفاعلي.');
  }
  return new Promise((resolve, reject) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stderr,
      terminal: true,
    });
    const mutable = rl as unknown as { _writeToOutput: (s: string) => void; stdoutMuted?: boolean };
    const originalWrite = mutable._writeToOutput.bind(rl);
    process.stderr.write(label);
    mutable.stdoutMuted = true;
    mutable._writeToOutput = (s: string) => {
      if (mutable.stdoutMuted) {
        if (s.includes('\n') || s.includes('\r')) originalWrite('\n');
      } else {
        originalWrite(s);
      }
    };
    rl.question('', (answer) => {
      rl.close();
      resolve(answer);
    });
    rl.on('SIGINT', () => {
      rl.close();
      reject(new HisnError('INVALID_INPUT', 'تم إلغاء العملية.'));
    });
  });
}

async function getSecret(
  flags: Record<string, string | boolean>,
  opts: {
    envFlag: string;
    stdinFlag: string;
    promptLabel: string;
    forbiddenRawFlag?: string;
    required?: boolean;
  },
): Promise<string> {
  // Block raw secret values on argv so they never leak into shell history or `ps`!
  if (opts.forbiddenRawFlag && flags[opts.forbiddenRawFlag] !== undefined) {
    throw new HisnError(
      'INVALID_INPUT',
      `يُمنع تمرير الأسرار مباشرة عبر --${opts.forbiddenRawFlag} لتجنب حفظها في سجل الطرفية. استخدم --${opts.envFlag} أو --${opts.stdinFlag} أو الإدخال التفاعلي المخفي.`,
    );
  }
  const envName = strFlag(flags, opts.envFlag);
  if (envName) {
    const val = process.env[envName];
    if (!val && opts.required !== false) {
      throw new HisnError('INVALID_INPUT', `متغير البيئة ${envName} غير مضبوط أو فارغ.`);
    }
    return val ?? '';
  }
  if (flags[opts.stdinFlag] === true) {
    return readStdin();
  }
  return promptSecret(opts.promptLabel);
}

async function getOptionalSecret(flags: Record<string, string | boolean>, opts: { envFlag: string; stdinFlag: string; forbiddenRawFlag: string }): Promise<string | undefined> {
  if (flags[opts.forbiddenRawFlag] !== undefined) {
    throw new HisnError('INVALID_INPUT', `يُمنع تمرير السر مباشرة عبر --${opts.forbiddenRawFlag}. استخدم --${opts.envFlag} أو --${opts.stdinFlag}.`);
  }
  const envName = strFlag(flags, opts.envFlag);
  if (envName !== undefined) {
    if (!envName.trim()) throw new HisnError('INVALID_INPUT', `اسم متغير البيئة --${opts.envFlag} فارغ.`);
    const value = process.env[envName];
    if (!value) throw new HisnError('INVALID_INPUT', `متغير البيئة ${envName} غير مضبوط أو فارغ.`);
    return value;
  }
  if (flags[opts.stdinFlag] === true) return readStdin();
  return undefined;
}

async function getOptionalAuthority(flags: Record<string, string | boolean>): Promise<AuthorityCredentials | undefined> {
  const ownerUser = strFlag(flags, 'owner-user');
  if (!ownerUser) return undefined;
  const password = await getSecret(flags, {
    envFlag: 'owner-password-env',
    stdinFlag: 'owner-password-stdin',
    promptLabel: `Owner password (${ownerUser}): `,
    forbiddenRawFlag: 'owner-password',
  });
  return {
    username: ownerUser,
    password,
    totpCode: await getOptionalSecret(flags, { envFlag: 'owner-totp-env', stdinFlag: 'owner-totp-stdin', forbiddenRawFlag: 'owner-totp' }),
  };
}

async function resolveSafeFile(target: string): Promise<string> {
  const base = await fs.realpath(process.cwd());
  const isWithinBase = (candidate: string): boolean => {
    const relative = path.relative(base, candidate);
    return relative === '' ||
      (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
  };
  const resolved = path.resolve(base, target);
  if (!isWithinBase(resolved)) {
    throw new HisnError('FORBIDDEN', 'مسار الملف خارج مجلد العمل الحالي.');
  }

  try {
    await fs.lstat(resolved);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    const parent = await fs.realpath(path.dirname(resolved));
    if (!isWithinBase(parent)) {
      throw new HisnError('FORBIDDEN', 'المجلد الحقيقي للملف خارج مجلد العمل الحالي.');
    }
    return path.join(parent, path.basename(resolved));
  }

  const real = await fs.realpath(resolved);
  if (!isWithinBase(real)) {
    throw new HisnError('FORBIDDEN', 'الملف أو الرابط الرمزي يشير إلى مسار خارج مجلد العمل الحالي.');
  }
  return real;
}

const MAX_BACKUP_JSON_BYTES = Math.ceil((MAX_VAULT_FILE_BYTES + 64) * 4 / 3) + 16 * 1024;
const MAX_SEALED_JSON_BYTES = Math.ceil((1024 * 1024 + 32) * 4 / 3) + 16 * 1024;

async function readJsonFileBounded(target: string, maxBytes: number, label: string): Promise<unknown> {
  const resolved = await resolveSafeFile(target);
  const handle = await fs.open(resolved, 'r');
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maxBytes) {
      throw new HisnError('CAPACITY_EXCEEDED', `ملف ${label} يتجاوز حد الحجم المسموح.`);
    }
    const contents = await handle.readFile();
    if (contents.byteLength > maxBytes) {
      throw new HisnError('CAPACITY_EXCEEDED', `ملف ${label} تجاوز حد الحجم أثناء القراءة.`);
    }
    try {
      return JSON.parse(contents.toString('utf8')) as unknown;
    } catch {
      throw new HisnError('BACKUP_INVALID', `محتوى ملف ${label} ليس JSON صالحاً.`);
    }
  } finally {
    await handle.close();
  }
}

function printOut(data: unknown, asJson: boolean): void {
  if (asJson) {
    process.stdout.write(JSON.stringify(data, null, 2) + '\n');
  } else if (typeof data === 'string') {
    process.stdout.write(data + '\n');
  } else {
    process.stdout.write(JSON.stringify(data, null, 2) + '\n');
  }
}

function printHelp(): void {
  const help = `
hisn-auth (حصن) — مكتبة وأداة طرفية لإدارة الحسابات المحلية المشفّرة

الاستخدام:
  hisn-auth <الأمر> [الخيارات]
  (أو محلياً: npm run -s hisn -- <الأمر> [الخيارات])

الأوامر الرئيسية:
  init                                        تهيئة خزنة محلية مشفّرة جديدة (v3)
  register --user <u> [--role <r>]            إنشاء حساب (الأدوار المرتفعة تتطلب --owner-user)
  login --user <u> [--totp-env <VAR>|--totp-stdin]  تسجيل الدخول وإصدار رمز جلسة هجين
  verify [--perm <p>]                        التحقق من الجلسة (الرمز عبر --token-env/--token-stdin)
  revoke --user <u>                          إلغاء جلسة (الرمز عبر --token-env/--token-stdin)
  verify-vault [--pin-root <fp>] [--min-manifest-version <n>]  فحص نزاهة المانيفست وسجل التدقيق
  list                                        عرض ملخص الحسابات (بدون أسرار)
  data set --user <u> --key <name>            حفظ سر معزول (القيمة عبر --val-env أو --val-stdin)
  data get --user <u> [--totp-env <VAR>|--totp-stdin]  قراءة أسرار الحساب المعزولة
  data del --user <u> --key <name>            حذف سر من خزنة الحساب
  seal --to <u> [--msg-env <VAR>|--msg-stdin] [--out <file>]  ختم رسالة دون وضع النص في argv
  unseal --user <u> --in <file> [--totp-env <VAR>|--totp-stdin]  فك ختم رسالة مشفّرة
  totp enable --user <u>                      تفعيل المصادقة الثنائية TOTP (RFC 6238)
  totp disable --user <u>                      تعطيل المصادقة الثنائية (الرمز عبر env/stdin أو الإدخال المخفي)
  role set --owner-user <o> --user <u> --role <r>   تعديل الدور وإعادة توقيع المانيفست (يرفع الإصدار)
  endorse --owner-user <o> --user <u>         توثيق مفاتيح عضو في المانيفست الموقّع
  passwd --user <u> [--totp-env <VAR>|--totp-stdin]  تغيير كلمة المرور (إعادة تغليف DEK)
  recover --user <u>                          استرداد الحساب (--recovery-key-env أو --recovery-key-stdin)
  export --out <file>                         تصدير نسخة احتياطية مشفّرة
  import --in <file> [--owner-user <o>]       استيراد نسخة احتياطية (الخزنة القائمة تتطلب المالك الجذري)
  audit                                       فحص سلامة سلسلة التدقيق ونقطة التثبيت الموقّعة
  health                                      تقرير الصحة الأمنية للخزنة (خالي من الأسرار)
  selftest                                    تشغيل الاختبارات الأمنية ومقاومة الهجمات

قواعد حماية الأسرار (تمنع تسريبها لسجل الطرفية):
  --password-env <VAR> / --password-stdin
  --new-password-env <VAR> / --new-password-stdin
  --owner-password-env <VAR> / --owner-password-stdin
  --token-env <VAR> / --token-stdin
  --totp-env <VAR> / --totp-stdin
  --owner-totp-env <VAR> / --owner-totp-stdin
  --val-env <VAR> / --val-stdin
  --msg-env <VAR> / --msg-stdin
  --recovery-key-env <VAR> / --recovery-key-stdin

خيارات عامة:
  --vault <path>                              مسار ملف الخزنة (الافتراضي: .hisn-vault/vault.json)
  --kdf <interactive|standard|paranoid>       ملف قوة Argon2id (الافتراضي: standard)
  --suite <cascade|xchacha>                   منظومة التشفير (الافتراضي: cascade)
  --pin-root <fingerprint>                    تثبيت بصمة المالك الجذري للتحقق من عدم الاستبدال
  --min-manifest-version <n>                  الحد الأدنى لإصدار المانيفست لمنع الإرجاع (rollback)
  --json                                      إخراج JSON نظيف للدمج مع أي لغة برمجة
`;
  process.stdout.write(help.trimStart());
}

async function main(): Promise<void> {
  const { command, subcommand, flags } = parseArgs(process.argv.slice(2));
  const asJson = flags.json === true;

  if (command === 'help' || command === '--help' || flags.help === true) {
    printHelp();
    return;
  }

  if (command === 'selftest') {
    const results = await runSecuritySelfTests();
    const allPassed = results.every((r) => r.passed);
    if (asJson) {
      printOut({ ok: allPassed, passed: results.filter((r) => r.passed).length, total: results.length, results }, true);
    } else {
      for (const r of results) {
        const mark = r.passed ? 'PASS' : 'FAIL';
        process.stdout.write(`[${mark}] (${r.durationMs}ms) ${r.nameAr} — ${r.detail}\n`);
      }
      process.stdout.write(`\nالنتيجة: ${results.filter((r) => r.passed).length}/${results.length} اختبار ناجح.\n`);
    }
    if (!allPassed) process.exitCode = 1;
    return;
  }

  const vaultPath = strFlag(flags, 'vault') ?? '.hisn-vault/vault.json';
  const kdfArg = (strFlag(flags, 'kdf') ?? 'standard') as KdfProfileId;
  const kdfProfile: KdfProfileId = ['interactive', 'standard', 'paranoid'].includes(kdfArg) ? kdfArg : 'standard';
  const suiteArg = strFlag(flags, 'suite') ?? 'cascade';
  const cipherSuite: CipherSuiteId =
    suiteArg === 'xchacha' ? 'xchacha20-poly1305' : 'cascade-aes256gcmsiv-xchacha20poly1305';

  const minManifestRaw = strFlag(flags, 'min-manifest-version');
  let minManifestVersion: number | undefined;
  if (minManifestRaw !== undefined) {
    const parsed = Number(minManifestRaw);
    if (!Number.isInteger(parsed) || parsed < 1) {
      throw new HisnError('INVALID_INPUT', 'قيمة --min-manifest-version يجب أن تكون عدداً صحيحاً >= 1.');
    }
    minManifestVersion = parsed;
  }

  const storage = new FileStorageAdapter(vaultPath);
  const core = new HisnCore({
    storage,
    defaultKdfProfile: kdfProfile,
    defaultCipherSuite: cipherSuite,
    expectedRootFingerprint: strFlag(flags, 'pin-root'),
    minManifestVersion,
  });

  switch (command) {
    case 'init': {
      const state = await core.init({ kdfProfile, cipherSuite });
      printOut(
        {
          ok: true,
          schema: state.schema,
          vaultId: state.vaultId,
          vaultPath: storage.filePath,
          kdfProfile: state.defaultKdfProfile,
          cipherSuite: state.defaultCipherSuite,
        },
        asJson,
      );
      break;
    }

    case 'register': {
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <username>.');
      const password = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Password: ',
        forbiddenRawFlag: 'password',
      });
      const role = strFlag(flags, 'role') as AccountRole | undefined;
      const authority = await getOptionalAuthority(flags);
      const result = await core.register({
        username,
        password,
        displayName: strFlag(flags, 'name'),
        role,
        authority,
        kdfProfile,
        cipherSuite,
        allowWeakPassword: flags['allow-weak'] === true,
      });
      printOut({ ok: true, ...result }, asJson);
      break;
    }

    case 'login': {
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <username>.');
      const password = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Password: ',
        forbiddenRawFlag: 'password',
      });
      const ttl = strFlag(flags, 'ttl') ? Number(strFlag(flags, 'ttl')) : undefined;
      const result = await core.login({
        username,
        password,
        totpCode: await getOptionalSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', forbiddenRawFlag: 'totp' }),
        ttlSeconds: ttl,
      });
      printOut({ ok: true, ...result }, asJson);
      break;
    }

    case 'verify': {
      const token = await getSecret(flags, { envFlag: 'token-env', stdinFlag: 'token-stdin', promptLabel: 'Session token: ', forbiddenRawFlag: 'token' });
      const perm = strFlag(flags, 'perm') as Parameters<HisnCore['verifyToken']>[1];
      const verified = await core.verifyToken(token, perm);
      printOut({ ok: true, ...verified }, asJson);
      break;
    }

    case 'revoke': {
      const token = await getSecret(flags, { envFlag: 'token-env', stdinFlag: 'token-stdin', promptLabel: 'Session token: ', forbiddenRawFlag: 'token' });
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <signerUsername>.');
      const password = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: `Signer password (${username}): `,
        forbiddenRawFlag: 'password',
      });
      await core.revokeToken(token, {
        username,
        password,
        totpCode: await getOptionalSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', forbiddenRawFlag: 'totp' }),
      });
      printOut({ ok: true, revoked: true }, asJson);
      break;
    }

    case 'verify-vault': {
      const result = await core.verifyVaultIntegrity();
      printOut({ ok: result.valid, ...result }, asJson);
      if (!result.valid) process.exitCode = 1;
      break;
    }

    case 'list': {
      const accounts = await core.listAccounts();
      printOut({ ok: true, count: accounts.length, accounts }, asJson);
      break;
    }

    case 'data': {
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <username>.');
      const password = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Password: ',
        forbiddenRawFlag: 'password',
      });
      const totpCode = await getOptionalSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', forbiddenRawFlag: 'totp' });

      if (subcommand === 'set') {
        const key = strFlag(flags, 'key');
        if (!key) throw new HisnError('INVALID_INPUT', 'يجب تحديد --key <secretName>.');
        const val = await getSecret(flags, {
          envFlag: 'val-env',
          stdinFlag: 'val-stdin',
          promptLabel: `Secret value for "${key}": `,
          forbiddenRawFlag: 'val',
        });
        await core.setSecret(username, password, key, val, totpCode);
        printOut({ ok: true, saved: key }, asJson);
      } else if (subcommand === 'get') {
        const secrets = await core.getSecrets(username, password, totpCode);
        printOut({ ok: true, secrets }, asJson);
      } else if (subcommand === 'del') {
        const key = strFlag(flags, 'key');
        if (!key) throw new HisnError('INVALID_INPUT', 'يجب تحديد --key <secretName>.');
        await core.deleteSecret(username, password, key, totpCode);
        printOut({ ok: true, deleted: key }, asJson);
      } else {
        throw new HisnError('INVALID_INPUT', 'أمر data غير معروف. استخدم set أو get أو del.');
      }
      break;
    }

    case 'seal': {
      const to = strFlag(flags, 'to');
      if (!to) throw new HisnError('INVALID_INPUT', 'يجب تحديد --to.');
      const msg = await getSecret(flags, {
        envFlag: 'msg-env',
        stdinFlag: 'msg-stdin',
        promptLabel: 'Message to seal: ',
        forbiddenRawFlag: 'msg',
      });
      const bundle = await core.sealForAccount(to, msg);
      const outPath = strFlag(flags, 'out');
      if (outPath) {
        const resolved = await resolveSafeFile(outPath);
        await fs.writeFile(resolved, JSON.stringify(bundle, null, 2), { mode: 0o600 });
        printOut({ ok: true, savedTo: resolved }, asJson);
      } else {
        printOut({ ok: true, bundle }, asJson);
      }
      break;
    }

    case 'unseal': {
      const username = strFlag(flags, 'user');
      const inPath = strFlag(flags, 'in');
      if (!username || !inPath) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user و --in.');
      const password = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Password: ',
        forbiddenRawFlag: 'password',
      });
      const sealedBundle = await readJsonFileBounded(inPath, MAX_SEALED_JSON_BYTES, 'الرسالة المختومة');
      const message = await core.unsealMessage(
        username,
        password,
        sealedBundle as SealedMessageBundle,
        await getOptionalSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', forbiddenRawFlag: 'totp' }),
      );
      printOut({ ok: true, message }, asJson);
      break;
    }

    case 'totp': {
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user.');
      const password = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Password: ',
        forbiddenRawFlag: 'password',
      });
      if (subcommand === 'enable') {
        const res = await core.enableTotp(username, password, await getOptionalSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', forbiddenRawFlag: 'totp' }));
        printOut({ ok: true, ...res }, asJson);
      } else if (subcommand === 'disable') {
        const totpCode = await getSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', promptLabel: 'Current TOTP code: ', forbiddenRawFlag: 'totp' });
        await core.disableTotp(username, password, totpCode);
        printOut({ ok: true, totpEnabled: false }, asJson);
      } else {
        throw new HisnError('INVALID_INPUT', 'استخدم totp enable أو totp disable.');
      }
      break;
    }

    case 'role': {
      if (subcommand !== 'set') throw new HisnError('INVALID_INPUT', 'استخدم role set.');
      const username = strFlag(flags, 'user');
      const role = strFlag(flags, 'role') as AccountRole | undefined;
      if (!username || !role) {
        throw new HisnError('INVALID_INPUT', 'يجب تحديد --owner-user و --user و --role.');
      }
      const ownerAuth = await getOptionalAuthority(flags);
      if (!ownerAuth) {
        throw new HisnError('FORBIDDEN', 'تعديل الأدوار يتطلب مصادقة المالك الجذري عبر --owner-user و --owner-password-env/--owner-password-stdin.');
      }
      const updated = await core.setRole(ownerAuth, username, role);
      printOut({ ok: true, ...updated }, asJson);
      break;
    }

    case 'endorse': {
      const username = strFlag(flags, 'user');
      if (!username) {
        throw new HisnError('INVALID_INPUT', 'يجب تحديد --owner-user و --user.');
      }
      const ownerAuth = await getOptionalAuthority(flags);
      if (!ownerAuth) {
        throw new HisnError('FORBIDDEN', 'توثيق الحساب في المانيفست يتطلب مصادقة المالك الجذري عبر --owner-user.');
      }
      const res = await core.endorseAccount(ownerAuth, username);
      printOut({ ok: true, ...res }, asJson);
      break;
    }

    case 'passwd': {
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user.');
      const oldPassword = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Current password: ',
        forbiddenRawFlag: 'password',
      });
      const newPassword = await getSecret(flags, {
        envFlag: 'new-password-env',
        stdinFlag: 'new-password-stdin',
        promptLabel: 'New password: ',
        forbiddenRawFlag: 'new-password',
      });
      await core.changePassword(
        username,
        oldPassword,
        newPassword,
        await getOptionalSecret(flags, { envFlag: 'totp-env', stdinFlag: 'totp-stdin', forbiddenRawFlag: 'totp' }),
        flags['allow-weak'] === true,
      );
      printOut({ ok: true, changed: true }, asJson);
      break;
    }

    case 'recover': {
      const username = strFlag(flags, 'user');
      if (!username) throw new HisnError('INVALID_INPUT', 'يجب تحديد --user.');
      // Block passing recovery key via raw --key flag!
      const recoveryKey = await getSecret(flags, {
        envFlag: 'recovery-key-env',
        stdinFlag: 'recovery-key-stdin',
        promptLabel: 'Recovery key (HISN-...): ',
        forbiddenRawFlag: 'key',
      });
      const newPassword = await getSecret(flags, {
        envFlag: 'new-password-env',
        stdinFlag: 'new-password-stdin',
        promptLabel: 'New password: ',
        forbiddenRawFlag: 'new-password',
      });
      const res = await core.recoverAccount(username, recoveryKey, newPassword, flags['allow-weak'] === true);
      printOut({ ok: true, ...res }, asJson);
      break;
    }

    case 'export': {
      const outPath = strFlag(flags, 'out');
      if (!outPath) throw new HisnError('INVALID_INPUT', 'يجب تحديد --out <file>.');
      const passphrase = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Backup passphrase: ',
        forbiddenRawFlag: 'password',
      });
      const bundle = await core.exportBackup(passphrase, kdfProfile);
      const resolved = await resolveSafeFile(outPath);
      await fs.writeFile(resolved, JSON.stringify(bundle, null, 2), { mode: 0o600 });
      printOut({ ok: true, exportedTo: resolved }, asJson);
      break;
    }

    case 'import': {
      const inPath = strFlag(flags, 'in');
      if (!inPath) throw new HisnError('INVALID_INPUT', 'يجب تحديد --in <file>.');
      const passphrase = await getSecret(flags, {
        envFlag: 'password-env',
        stdinFlag: 'password-stdin',
        promptLabel: 'Backup passphrase: ',
        forbiddenRawFlag: 'password',
      });
      const ownerAuth = await getOptionalAuthority(flags);
      const backupBundle = await readJsonFileBounded(inPath, MAX_BACKUP_JSON_BYTES, 'النسخة الاحتياطية');
      const restored = await core.importBackup(backupBundle as BackupBundle, passphrase, ownerAuth);
      printOut({ ok: true, vaultId: restored.vaultId, accounts: Object.keys(restored.accounts).length }, asJson);
      break;
    }

    case 'audit': {
      const check = await core.verifyAuditLog();
      printOut({ ok: check.valid, ...check }, asJson);
      if (!check.valid) process.exitCode = 1;
      break;
    }

    case 'health': {
      const report = await core.getSecurityHealthReport();
      printOut({ ok: report.integrity.valid, ...report }, asJson);
      if (!report.integrity.valid) process.exitCode = 1;
      break;
    }

    default:
      throw new HisnError('INVALID_INPUT', `أمر غير معروف: ${command}. استخدم help لعرض الأوامر.`);
  }
}

main().catch((err) => {
  const isJson = process.argv.includes('--json');
  const code = err instanceof HisnError ? err.code : 'INTERNAL_ERROR';
  const message = err instanceof Error ? err.message : String(err);
  if (isJson) {
    process.stdout.write(JSON.stringify({ ok: false, code, error: message }, null, 2) + '\n');
  } else {
    process.stderr.write(`[${code}] ${message}\n`);
  }
  process.exitCode = 1;
});
