/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { bytesToHex, randomBytes } from '../crypto.js';
import { HisnError } from '../types.js';
import { MAX_VAULT_FILE_BYTES, validateVaultStateSchema } from '../validation.js';
function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}
function isProcessAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0)
        return false;
    try {
        process.kill(pid, 0);
        return true;
    }
    catch (err) {
        const code = err.code;
        return code === 'EPERM';
    }
}
/**
 * Strips Windows extended-length prefixes (`\\?\` and `\\?\UNC\`) so paths returned by
 * `fs.realpath()` can be compared reliably against resolved Win32 paths.
 * On non-Windows platforms this is a no-op.
 */
export function normalizeExtendedPathPrefix(filePath, platform = process.platform) {
    if (platform !== 'win32')
        return filePath;
    if (filePath.startsWith('\\\\?\\UNC\\') || filePath.startsWith('//?/UNC/')) {
        return '\\\\' + filePath.slice(8);
    }
    if (filePath.startsWith('\\\\?\\') || filePath.startsWith('//?/')) {
        return filePath.slice(4);
    }
    return filePath;
}
/**
 * Checks whether `candidate` is equal to `base` or strictly nested inside it using
 * platform-appropriate path semantics (case-insensitive drive/path comparison,
 * extended-length prefix stripping, cross-drive and UNC root rejection on `win32`).
 */
export function isPathWithinBase(base, candidate, platform = process.platform) {
    const pathMod = platform === 'win32' ? path.win32 : path.posix;
    let normBase = pathMod.resolve(normalizeExtendedPathPrefix(base, platform));
    let normCandidate = pathMod.resolve(normalizeExtendedPathPrefix(candidate, platform));
    if (platform === 'win32') {
        normBase = normBase.toLowerCase();
        normCandidate = normCandidate.toLowerCase();
    }
    const rel = pathMod.relative(normBase, normCandidate);
    if (rel === '')
        return true;
    if (rel === '..' || rel.startsWith('..' + pathMod.sep))
        return false;
    return !pathMod.isAbsolute(rel);
}
/**
 * Resolves the canonical filesystem path for `targetPath` even when leaf directories
 * or the file itself do not exist yet, by walking up to the nearest existing ancestor
 * and calling `fs.realpath()` before rejoining the remaining path segments.
 *
 * This avoids mismatches on Windows when `os.tmpdir()` returns an 8.3 short path
 * (e.g. `RUNNER~1`) while `fs.realpath()` expands an existing parent to `runneradmin`,
 * and on Unix/macOS when `/var` or `/tmp` resolves through a system symlink.
 */
export async function resolveNearestRealPath(targetPath, platform = process.platform) {
    const pathMod = platform === 'win32' ? path.win32 : path.posix;
    let current = pathMod.resolve(normalizeExtendedPathPrefix(targetPath, platform));
    const tail = [];
    while (true) {
        try {
            const realCurrent = normalizeExtendedPathPrefix(await fs.realpath(current), platform);
            return tail.length > 0 ? pathMod.join(realCurrent, ...tail.reverse()) : realCurrent;
        }
        catch (err) {
            const code = err?.code;
            if (code !== 'ENOENT' && code !== 'ENOTDIR') {
                throw new HisnError('INVALID_INPUT', 'تعذر التحقق من أمان مسار ملف الخزنة.');
            }
            const parent = pathMod.dirname(current);
            if (parent === current) {
                throw new HisnError('INVALID_INPUT', 'تعذر التحقق من أمان مسار ملف الخزنة.');
            }
            tail.push(pathMod.basename(current));
            current = parent;
        }
    }
}
export class FileStorageAdapter {
    filePath;
    lockPath;
    breakerPath;
    baseDir;
    lockTimeoutMs;
    corruptLockGraceMs;
    inProcessChain = Promise.resolve();
    constructor(targetPath, optionsOrBaseDir = process.cwd()) {
        const opts = typeof optionsOrBaseDir === 'string' ? { allowedBaseDir: optionsOrBaseDir } : optionsOrBaseDir;
        if (typeof targetPath !== 'string' || targetPath.includes('\0') || targetPath.trim() === '') {
            throw new HisnError('INVALID_INPUT', 'مسار ملف الخزنة غير صالح.');
        }
        const rawBase = opts.allowedBaseDir ?? process.cwd();
        if (typeof rawBase !== 'string' || rawBase.includes('\0') || rawBase.trim() === '') {
            throw new HisnError('INVALID_INPUT', 'مسار المجلد المسموح للخزنة غير صالح.');
        }
        const base = path.resolve(normalizeExtendedPathPrefix(rawBase));
        const resolved = path.resolve(base, normalizeExtendedPathPrefix(targetPath));
        if (!isPathWithinBase(base, resolved)) {
            throw new HisnError('INVALID_INPUT', 'مسار ملف الخزنة يجب أن يبقى داخل المجلد المسموح به.');
        }
        const lockTimeoutMs = opts.lockTimeoutMs ?? 15_000;
        const corruptLockGraceMs = opts.corruptLockGraceMs ?? 10_000;
        if (typeof lockTimeoutMs !== 'number' ||
            !Number.isSafeInteger(lockTimeoutMs) ||
            lockTimeoutMs <= 0 ||
            typeof corruptLockGraceMs !== 'number' ||
            !Number.isSafeInteger(corruptLockGraceMs) ||
            corruptLockGraceMs <= 0) {
            throw new HisnError('INVALID_INPUT', 'مهل قفل الملفات (lockTimeoutMs / corruptLockGraceMs) يجب أن تكون أعداداً صحيحة موجبة.');
        }
        this.baseDir = base;
        this.filePath = resolved;
        this.lockPath = `${resolved}.lock`;
        this.breakerPath = `${resolved}.lock.breaking`;
        this.lockTimeoutMs = lockTimeoutMs;
        this.corruptLockGraceMs = corruptLockGraceMs;
    }
    getAllowedBaseDir() {
        return this.baseDir;
    }
    async assertRealPathConfined(targetPath) {
        const realBase = await resolveNearestRealPath(this.baseDir);
        const realTarget = await resolveNearestRealPath(targetPath);
        if (!isPathWithinBase(realBase, realTarget)) {
            throw new HisnError('INVALID_INPUT', 'تم رفض المسار لأنه يخرج خارج المجلد المسموح عبر رابط رمزي (symlink).');
        }
    }
    async ensureParentDir() {
        await this.assertRealPathConfined(this.filePath);
        const dir = path.dirname(this.filePath);
        await fs.mkdir(dir, { recursive: true, mode: 0o700 });
        await this.assertRealPathConfined(this.filePath);
        try {
            await fs.chmod(dir, 0o700);
        }
        catch {
            // Non-POSIX filesystems
        }
    }
    async syncParentDir(dir) {
        let dirHandle = null;
        try {
            dirHandle = await fs.open(dir, 'r');
            await dirHandle.sync();
        }
        catch {
            // Filesystems without directory fsync support
        }
        finally {
            if (dirHandle) {
                await dirHandle.close().catch(() => undefined);
            }
        }
    }
    async readLockMeta(file) {
        try {
            const stat = await fs.lstat(file);
            if (!stat.isFile() || stat.size > 4096) {
                return null;
            }
            const raw = await fs.readFile(file, 'utf8');
            const parsed = JSON.parse(raw);
            if (parsed &&
                typeof parsed.pid === 'number' &&
                Number.isInteger(parsed.pid) &&
                typeof parsed.token === 'string' &&
                parsed.token.length > 0 &&
                typeof parsed.createdAt === 'number') {
                return parsed;
            }
            return null;
        }
        catch {
            return null;
        }
    }
    async tryBreakDeadLock() {
        const candidate = await this.readLockMeta(this.lockPath);
        let candidateDeadToken = null;
        let candidateIsCorruptOld = false;
        if (candidate) {
            if (isProcessAlive(candidate.pid)) {
                return;
            }
            candidateDeadToken = candidate.token;
        }
        else {
            try {
                const stat = await fs.lstat(this.lockPath);
                if (stat.isSymbolicLink()) {
                    throw new HisnError('INVALID_INPUT', 'تم رفض ملف القفل لأنه رابط رمزي (symlink).');
                }
                if (Date.now() - stat.mtimeMs < this.corruptLockGraceMs) {
                    return;
                }
                candidateIsCorruptOld = true;
            }
            catch (err) {
                if (err instanceof HisnError)
                    throw err;
                return;
            }
        }
        const guardToken = bytesToHex(randomBytes(12));
        let guardHeld = false;
        try {
            const h = await fs.open(this.breakerPath, 'wx', 0o600);
            try {
                await h.writeFile(JSON.stringify({ pid: process.pid, token: guardToken, createdAt: Date.now() }), 'utf8');
                await h.sync();
            }
            finally {
                await h.close();
            }
            guardHeld = true;
        }
        catch (err) {
            const code = err.code;
            if (code === 'EEXIST') {
                const gMeta = await this.readLockMeta(this.breakerPath);
                if (gMeta && !isProcessAlive(gMeta.pid)) {
                    await fs.unlink(this.breakerPath).catch(() => undefined);
                }
                else if (!gMeta) {
                    try {
                        const gStat = await fs.lstat(this.breakerPath);
                        if (!gStat.isSymbolicLink() && Date.now() - gStat.mtimeMs >= this.corruptLockGraceMs) {
                            await fs.unlink(this.breakerPath).catch(() => undefined);
                        }
                    }
                    catch {
                        // Breaker removed concurrently
                    }
                }
            }
            return;
        }
        try {
            const current = await this.readLockMeta(this.lockPath);
            if (candidateDeadToken !== null) {
                if (current && current.token === candidateDeadToken && !isProcessAlive(current.pid)) {
                    await fs.unlink(this.lockPath);
                }
            }
            else if (candidateIsCorruptOld && current === null) {
                const stat = await fs.lstat(this.lockPath);
                if (!stat.isSymbolicLink() && Date.now() - stat.mtimeMs >= this.corruptLockGraceMs) {
                    await fs.unlink(this.lockPath);
                }
            }
        }
        catch {
            // Lock already removed
        }
        finally {
            if (guardHeld) {
                const gMeta = await this.readLockMeta(this.breakerPath);
                if (gMeta && gMeta.token === guardToken) {
                    await fs.unlink(this.breakerPath).catch(() => undefined);
                }
            }
        }
    }
    async acquireLock() {
        await this.ensureParentDir();
        const token = bytesToHex(randomBytes(16));
        const deadline = Date.now() + this.lockTimeoutMs;
        while (Date.now() < deadline) {
            try {
                const handle = await fs.open(this.lockPath, 'wx', 0o600);
                const meta = { pid: process.pid, token, createdAt: Date.now() };
                try {
                    await handle.writeFile(JSON.stringify(meta), 'utf8');
                    await handle.sync();
                }
                finally {
                    await handle.close();
                }
                return token;
            }
            catch (err) {
                const code = err.code;
                if (code !== 'EEXIST')
                    throw err;
                await this.tryBreakDeadLock();
                await sleep(15 + Math.floor(Math.random() * 35));
            }
        }
        throw new HisnError('LOCK_TIMEOUT', 'تعذر الحصول على قفل ملف الخزنة خلال المهلة المحددة بسبب عملية متزامنة.');
    }
    async releaseLock(token) {
        try {
            const meta = await this.readLockMeta(this.lockPath);
            if (meta && meta.token === token) {
                await fs.unlink(this.lockPath);
            }
        }
        catch {
            // Lock already removed
        }
    }
    async withLock(fn) {
        const prev = this.inProcessChain;
        let releaseQueue;
        this.inProcessChain = new Promise((resolve) => {
            releaseQueue = resolve;
        });
        await prev;
        let token = null;
        try {
            token = await this.acquireLock();
            return await fn();
        }
        finally {
            if (token) {
                await this.releaseLock(token);
            }
            releaseQueue();
        }
    }
    async read() {
        await this.assertRealPathConfined(this.filePath);
        try {
            const lstat = await fs.lstat(this.filePath);
            if (lstat.isSymbolicLink()) {
                throw new HisnError('INVALID_INPUT', 'تم رفض ملف الخزنة لأنه رابط رمزي (symlink).');
            }
            if (!lstat.isFile()) {
                throw new HisnError('CRYPTO_INTEGRITY', 'مسار ملف الخزنة ليس ملفاً عادياً.');
            }
            if (lstat.size > MAX_VAULT_FILE_BYTES) {
                throw new HisnError('CRYPTO_INTEGRITY', `حجم ملف الخزنة يتجاوز الحد الأقصى المسموح (${MAX_VAULT_FILE_BYTES} بايت).`);
            }
            const raw = await fs.readFile(this.filePath, 'utf8');
            const parsed = JSON.parse(raw);
            validateVaultStateSchema(parsed);
            return parsed;
        }
        catch (err) {
            const nodeErr = err;
            if (nodeErr && nodeErr.code === 'ENOENT') {
                return null;
            }
            if (err instanceof HisnError)
                throw err;
            throw new HisnError('CRYPTO_INTEGRITY', 'تعذر قراءة ملف الخزنة المحلي.');
        }
    }
    async write(state) {
        await this.ensureParentDir();
        validateVaultStateSchema(state);
        const payload = JSON.stringify(state, null, 2);
        if (Buffer.byteLength(payload, 'utf8') > MAX_VAULT_FILE_BYTES) {
            throw new HisnError('CAPACITY_EXCEEDED', 'حجم الخزنة يتجاوز الحد الأقصى المسموح (16 MiB).');
        }
        const dir = path.dirname(this.filePath);
        const tmpName = `.${path.basename(this.filePath)}.${bytesToHex(randomBytes(6))}.tmp`;
        const tmpPath = path.join(dir, tmpName);
        try {
            const handle = await fs.open(tmpPath, 'wx', 0o600);
            try {
                await handle.writeFile(payload, 'utf8');
                await handle.sync();
            }
            finally {
                await handle.close();
            }
            await this.assertRealPathConfined(this.filePath);
            try {
                const targetStat = await fs.lstat(this.filePath);
                if (targetStat.isSymbolicLink()) {
                    throw new HisnError('INVALID_INPUT', 'تم رفض الكتابة إلى ملف الخزنة لأنه رابط رمزي (symlink).');
                }
            }
            catch (statErr) {
                if (statErr instanceof HisnError)
                    throw statErr;
                const nodeErr = statErr;
                if (!nodeErr || nodeErr.code !== 'ENOENT')
                    throw statErr;
            }
            await fs.rename(tmpPath, this.filePath);
            try {
                await fs.chmod(this.filePath, 0o600);
            }
            catch {
                // Non-POSIX filesystems
            }
            await this.syncParentDir(dir);
        }
        catch (err) {
            await fs.unlink(tmpPath).catch(() => undefined);
            throw err;
        }
    }
    async clear() {
        await this.assertRealPathConfined(this.filePath);
        try {
            const lstat = await fs.lstat(this.filePath);
            if (lstat.isSymbolicLink()) {
                throw new HisnError('INVALID_INPUT', 'تم رفض حذف ملف الخزنة لأنه رابط رمزي (symlink).');
            }
            await fs.unlink(this.filePath);
            await this.syncParentDir(path.dirname(this.filePath));
        }
        catch (err) {
            const nodeErr = err;
            if (!nodeErr || nodeErr.code !== 'ENOENT')
                throw err;
        }
    }
}
