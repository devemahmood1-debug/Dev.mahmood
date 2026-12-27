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
import { HisnCore } from './src/core/engine.js';
import { FileStorageAdapter } from './src/core/node-storage.js';
import { runSecuritySelfTests } from './src/core/selftest.js';
import { HisnError, } from './src/core/types.js';
const FORBIDDEN_FLAG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
function parseArgs(argv) {
    const positionals = [];
    const flags = Object.create(null);
    for (let i = 0; i < argv.length; i++) {
        const token = argv[i];
        if (token.startsWith('--')) {
            const eq = token.indexOf('=');
            if (eq !== -1) {
                const key = token.slice(2, eq);
                if (FORBIDDEN_FLAG_KEYS.has(key) || key.length === 0) {
                    throw new HisnError('INVALID_INPUT', `خيار غير مسموح: --${key}`);
                }
                flags[key] = token.slice(eq + 1);
            }
            else {
                const key = token.slice(2);
                if (FORBIDDEN_FLAG_KEYS.has(key) || key.length === 0) {
                    throw new HisnError('INVALID_INPUT', `خيار غير مسموح: --${key}`);
                }
                const next = argv[i + 1];
                if (next !== undefined && !next.startsWith('--')) {
                    flags[key] = next;
                    i++;
                }
                else {
                    flags[key] = true;
                }
            }
        }
        else {
            positionals.push(token);
        }
    }
    return {
        command: positionals[0] ?? 'help',
        subcommand: positionals[1] ?? null,
        flags,
    };
}
function strFlag(flags, key) {
    const val = flags[key];
    return typeof val === 'string' ? val : undefined;
}
async function readStdin() {
    const chunks = [];
    for await (const chunk of process.stdin) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
}
async function promptSecret(label) {
    if (!process.stdin.isTTY) {
        throw new HisnError('INVALID_INPUT', 'مرّر القيمة السرية عبر متغير بيئة (*-env) أو stdin (*-stdin) عند التشغيل غير التفاعلي.');
    }
    return new Promise((resolve, reject) => {
        const rl = readline.createInterface({
            input: process.stdin,
            output: process.stderr,
            terminal: true,
        });
        const mutable = rl;
        const originalWrite = mutable._writeToOutput.bind(rl);
        process.stderr.write(label);
        mutable.stdoutMuted = true;
        mutable._writeToOutput = (s) => {
            if (mutable.stdoutMuted) {
                if (s.includes('\n') || s.includes('\r'))
                    originalWrite('\n');
            }
            else {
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
async function getSecret(flags, opts) {
    // Block raw secret values on argv so they never leak into shell history or `ps`!
    if (opts.forbiddenRawFlag && flags[opts.forbiddenRawFlag] !== undefined) {
        throw new HisnError('INVALID_INPUT', `يُمنع تمرير الأسرار مباشرة عبر --${opts.forbiddenRawFlag} لتجنب حفظها في سجل الطرفية. استخدم --${opts.envFlag} أو --${opts.stdinFlag} أو الإدخال التفاعلي المخفي.`);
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
async function getOptionalAuthority(flags) {
    const ownerUser = strFlag(flags, 'owner-user');
    if (!ownerUser)
        return undefined;
    const password = await getSecret(flags, {
        envFlag: 'owner-password-env',
        stdinFlag: 'owner-password-stdin',
        promptLabel: `Owner password (${ownerUser}): `,
        forbiddenRawFlag: 'owner-password',
    });
    return {
        username: ownerUser,
        password,
        totpCode: strFlag(flags, 'owner-totp'),
    };
}
function resolveSafeFile(target) {
    const base = path.resolve(process.cwd());
    const resolved = path.resolve(base, target);
    if (resolved !== base && !resolved.startsWith(base + path.sep)) {
        throw new HisnError('INVALID_INPUT', 'المسار خارج المجلد الحالي غير مسموح به.');
    }
    return resolved;
}
const MAX_CLI_JSON_INPUT_BYTES = 24 * 1024 * 1024; // 24 MiB ceiling for Base64-wrapped backups/messages
async function readJsonFileBounded(filePath, label) {
    const resolved = resolveSafeFile(filePath);
    const st = await fs.lstat(resolved);
    if (!st.isFile()) {
        throw new HisnError('INVALID_INPUT', `${label} ليس ملفاً عادياً صالحاً.`);
    }
    if (st.size > MAX_CLI_JSON_INPUT_BYTES) {
        throw new HisnError('CAPACITY_EXCEEDED', `حجم ${label} يتجاوز الحد الأقصى المسموح (24 MiB).`);
    }
    const raw = await fs.readFile(resolved, 'utf8');
    try {
        return JSON.parse(raw);
    }
    catch {
        throw new HisnError('INVALID_INPUT', `محتوى ${label} ليس JSON صالحاً.`);
    }
}
function printOut(data, asJson) {
    if (asJson) {
        process.stdout.write(JSON.stringify(data, null, 2) + '\n');
    }
    else if (typeof data === 'string') {
        process.stdout.write(data + '\n');
    }
    else {
        process.stdout.write(JSON.stringify(data, null, 2) + '\n');
    }
}
function printHelp() {
    const help = `
hisn-auth (حصن) — مكتبة وأداة طرفية لإدارة الحسابات المحلية المشفّرة

الاستخدام:
  hisn-auth <الأمر> [الخيارات]
  (أو محلياً: npm run -s hisn -- <الأمر> [الخيارات])

الأوامر الرئيسية:
  init                                        تهيئة خزنة محلية مشفّرة جديدة (v3)
  register --user <u> [--role <r>]            إنشاء حساب (الأدوار المرتفعة تتطلب --owner-user)
  login --user <u> [--totp <6>]               تسجيل الدخول وإصدار رمز جلسة هجين
  verify --token <tok> [--perm <p>]           التحقق من الجلسة والمانيفست الموقّع والسياسات
  revoke --token <tok> --user <u> [--totp <6>]  إلغاء جلسة وتوقيع TOKEN_REVOKED وتحديث نقطة التثبيت
  verify-vault [--pin-root <fp>] [--min-manifest-version <n>]  فحص نزاهة المانيفست وسجل التدقيق
  list                                        عرض ملخص الحسابات (بدون أسرار)
  data set --user <u> --key <name>            حفظ سر معزول (القيمة عبر --val-env أو --val-stdin)
  data get --user <u> [--key <name>] [--totp <6>]  قراءة سر واحد أو جميع أسرار الحساب المعزولة
  data del --user <u> --key <name>            حذف سر من خزنة الحساب
  seal --to <u> --msg <text> [--out <file>]   ختم رسالة (X25519 + ML-KEM-1024)
  unseal --user <u> --in <file> [--totp <6>]  فك ختم رسالة مشفّرة
  totp enable --user <u>                      تفعيل المصادقة الثنائية TOTP (RFC 6238)
  totp disable --user <u> --totp <6>          تعطيل المصادقة الثنائية (يتطلب الرمز الحالي)
  role set --owner-user <o> --user <u> --role <r>   تعديل الدور وإعادة توقيع المانيفست (يرفع الإصدار)
  endorse --owner-user <o> --user <u>         توثيق مفاتيح عضو في المانيفست الموقّع
  passwd --user <u> [--totp <6>]              تغيير كلمة المرور (إعادة تغليف DEK)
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
  --val-env <VAR> / --val-stdin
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
async function main() {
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
        }
        else {
            for (const r of results) {
                const mark = r.passed ? 'PASS' : 'FAIL';
                process.stdout.write(`[${mark}] (${r.durationMs}ms) ${r.nameAr} — ${r.detail}\n`);
            }
            process.stdout.write(`\nالنتيجة: ${results.filter((r) => r.passed).length}/${results.length} اختبار ناجح.\n`);
        }
        if (!allPassed)
            process.exitCode = 1;
        return;
    }
    const vaultPath = strFlag(flags, 'vault') ?? '.hisn-vault/vault.json';
    const kdfRaw = strFlag(flags, 'kdf');
    if (kdfRaw !== undefined && !['interactive', 'standard', 'paranoid'].includes(kdfRaw)) {
        throw new HisnError('INVALID_INPUT', 'قيمة --kdf يجب أن تكون interactive أو standard أو paranoid.');
    }
    const kdfProfile = kdfRaw ?? 'standard';
    const suiteRaw = strFlag(flags, 'suite');
    if (suiteRaw !== undefined && suiteRaw !== 'cascade' && suiteRaw !== 'xchacha') {
        throw new HisnError('INVALID_INPUT', 'قيمة --suite يجب أن تكون cascade أو xchacha.');
    }
    const cipherSuite = suiteRaw === 'xchacha' ? 'xchacha20-poly1305' : 'cascade-aes256gcmsiv-xchacha20poly1305';
    const minManifestRaw = strFlag(flags, 'min-manifest-version');
    let minManifestVersion;
    if (minManifestRaw !== undefined) {
        const parsed = Number(minManifestRaw);
        if (!Number.isSafeInteger(parsed) || parsed < 1) {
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
            printOut({
                ok: true,
                schema: state.schema,
                vaultId: state.vaultId,
                vaultPath: storage.filePath,
                kdfProfile: state.defaultKdfProfile,
                cipherSuite: state.defaultCipherSuite,
            }, asJson);
            break;
        }
        case 'register': {
            const username = strFlag(flags, 'user');
            if (!username)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <username>.');
            const password = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Password: ',
                forbiddenRawFlag: 'password',
            });
            const role = strFlag(flags, 'role');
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
            if (!username)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <username>.');
            const password = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Password: ',
                forbiddenRawFlag: 'password',
            });
            const ttlRaw = strFlag(flags, 'ttl');
            let ttl;
            if (ttlRaw !== undefined) {
                const parsedTtl = Number(ttlRaw);
                if (!Number.isSafeInteger(parsedTtl) || parsedTtl <= 0) {
                    throw new HisnError('INVALID_INPUT', 'قيمة --ttl يجب أن تكون عدداً صحيحاً موجباً بالثواني.');
                }
                ttl = parsedTtl;
            }
            const result = await core.login({
                username,
                password,
                totpCode: strFlag(flags, 'totp'),
                ttlSeconds: ttl,
            });
            printOut({ ok: true, ...result }, asJson);
            break;
        }
        case 'verify': {
            const token = strFlag(flags, 'token');
            if (!token)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --token <sessionToken>.');
            const perm = strFlag(flags, 'perm');
            const verified = await core.verifyToken(token, perm);
            printOut({ ok: true, ...verified }, asJson);
            break;
        }
        case 'revoke': {
            const token = strFlag(flags, 'token');
            const username = strFlag(flags, 'user');
            if (!token || !username) {
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --token <sessionToken> و --user <signerUsername>.');
            }
            const password = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: `Signer password (${username}): `,
                forbiddenRawFlag: 'password',
            });
            await core.revokeToken(token, {
                username,
                password,
                totpCode: strFlag(flags, 'totp'),
            });
            printOut({ ok: true, revoked: true }, asJson);
            break;
        }
        case 'verify-vault': {
            const result = await core.verifyVaultIntegrity();
            printOut({ ok: result.valid, ...result }, asJson);
            if (!result.valid)
                process.exitCode = 1;
            break;
        }
        case 'list': {
            const accounts = await core.listAccounts();
            printOut({ ok: true, count: accounts.length, accounts }, asJson);
            break;
        }
        case 'data': {
            const username = strFlag(flags, 'user');
            if (!username)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user <username>.');
            const password = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Password: ',
                forbiddenRawFlag: 'password',
            });
            const totpCode = strFlag(flags, 'totp');
            if (subcommand === 'set') {
                const key = strFlag(flags, 'key');
                if (!key)
                    throw new HisnError('INVALID_INPUT', 'يجب تحديد --key <secretName>.');
                const val = await getSecret(flags, {
                    envFlag: 'val-env',
                    stdinFlag: 'val-stdin',
                    promptLabel: `Secret value for "${key}": `,
                    forbiddenRawFlag: 'val',
                });
                await core.setSecret(username, password, key, val, totpCode);
                printOut({ ok: true, saved: key }, asJson);
            }
            else if (subcommand === 'get') {
                const key = strFlag(flags, 'key');
                if (key) {
                    const value = await core.getSecret(username, password, key, totpCode);
                    printOut({ ok: true, key, value }, asJson);
                }
                else {
                    const secrets = await core.getSecrets(username, password, totpCode);
                    printOut({ ok: true, secrets }, asJson);
                }
            }
            else if (subcommand === 'del') {
                const key = strFlag(flags, 'key');
                if (!key)
                    throw new HisnError('INVALID_INPUT', 'يجب تحديد --key <secretName>.');
                await core.deleteSecret(username, password, key, totpCode);
                printOut({ ok: true, deleted: key }, asJson);
            }
            else {
                throw new HisnError('INVALID_INPUT', 'أمر data غير معروف. استخدم set أو get أو del.');
            }
            break;
        }
        case 'seal': {
            const to = strFlag(flags, 'to');
            const msg = strFlag(flags, 'msg');
            if (!to || msg === undefined)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --to و --msg.');
            const bundle = await core.sealForAccount(to, msg);
            const outPath = strFlag(flags, 'out');
            if (outPath) {
                const resolved = resolveSafeFile(outPath);
                await fs.writeFile(resolved, JSON.stringify(bundle, null, 2), { mode: 0o600 });
                printOut({ ok: true, savedTo: resolved }, asJson);
            }
            else {
                printOut({ ok: true, bundle }, asJson);
            }
            break;
        }
        case 'unseal': {
            const username = strFlag(flags, 'user');
            const inPath = strFlag(flags, 'in');
            if (!username || !inPath)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user و --in.');
            const password = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Password: ',
                forbiddenRawFlag: 'password',
            });
            const parsedBundle = await readJsonFileBounded(inPath, 'ملف الرسالة المختومة');
            const message = await core.unsealMessage(username, password, parsedBundle, strFlag(flags, 'totp'));
            printOut({ ok: true, message }, asJson);
            break;
        }
        case 'totp': {
            const username = strFlag(flags, 'user');
            if (!username)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user.');
            const password = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Password: ',
                forbiddenRawFlag: 'password',
            });
            if (subcommand === 'enable') {
                const res = await core.enableTotp(username, password, strFlag(flags, 'totp'));
                printOut({ ok: true, ...res }, asJson);
            }
            else if (subcommand === 'disable') {
                const totpCode = strFlag(flags, 'totp');
                if (!totpCode)
                    throw new HisnError('TOTP_REQUIRED', 'تعطيل TOTP يتطلب رمز التحقق الحالي عبر --totp.');
                await core.disableTotp(username, password, totpCode);
                printOut({ ok: true, totpEnabled: false }, asJson);
            }
            else {
                throw new HisnError('INVALID_INPUT', 'استخدم totp enable أو totp disable.');
            }
            break;
        }
        case 'role': {
            if (subcommand !== 'set')
                throw new HisnError('INVALID_INPUT', 'استخدم role set.');
            const username = strFlag(flags, 'user');
            const role = strFlag(flags, 'role');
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
            if (!username)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user.');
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
            await core.changePassword(username, oldPassword, newPassword, strFlag(flags, 'totp'), flags['allow-weak'] === true);
            printOut({ ok: true, changed: true }, asJson);
            break;
        }
        case 'recover': {
            const username = strFlag(flags, 'user');
            if (!username)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --user.');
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
            if (!outPath)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --out <file>.');
            const passphrase = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Backup passphrase: ',
                forbiddenRawFlag: 'password',
            });
            const bundle = await core.exportBackup(passphrase, kdfProfile);
            const resolved = resolveSafeFile(outPath);
            await fs.writeFile(resolved, JSON.stringify(bundle, null, 2), { mode: 0o600 });
            printOut({ ok: true, exportedTo: resolved }, asJson);
            break;
        }
        case 'import': {
            const inPath = strFlag(flags, 'in');
            if (!inPath)
                throw new HisnError('INVALID_INPUT', 'يجب تحديد --in <file>.');
            const passphrase = await getSecret(flags, {
                envFlag: 'password-env',
                stdinFlag: 'password-stdin',
                promptLabel: 'Backup passphrase: ',
                forbiddenRawFlag: 'password',
            });
            const ownerAuth = await getOptionalAuthority(flags);
            const parsedBackup = await readJsonFileBounded(inPath, 'ملف النسخة الاحتياطية');
            const restored = await core.importBackup(parsedBackup, passphrase, ownerAuth);
            printOut({ ok: true, vaultId: restored.vaultId, accounts: Object.keys(restored.accounts).length }, asJson);
            break;
        }
        case 'audit': {
            const check = await core.verifyAuditLog();
            printOut({ ok: check.valid, ...check }, asJson);
            if (!check.valid)
                process.exitCode = 1;
            break;
        }
        case 'health': {
            const report = await core.getSecurityHealthReport();
            printOut({ ok: report.integrity.valid, ...report }, asJson);
            if (!report.integrity.valid)
                process.exitCode = 1;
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
    }
    else {
        process.stderr.write(`[${code}] ${message}\n`);
    }
    process.exitCode = 1;
});
