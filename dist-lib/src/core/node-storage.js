/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { bytesToHex, randomBytes } from './crypto.js';
import { HisnError } from './types.js';
import { validateVaultStateSchema } from './validation.js';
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
        return code === 'EPERM'; // exists, owned by another user
    }
}
/**
 * Node.js atomic filesystem storage adapter with:
 * - Path traversal confinement (must stay inside allowedBaseDir)
 * - In-process promise queue + cross-process exclusive lockfile (O_CREAT | O_EXCL via 'wx')
 * - Race-free stale-lock breaker: NEVER evicts a lock owned by a live PID, and uses an
 *   exclusive `.breaking` guard + token re-verification before unlinking any dead-PID lock
 * - Atomic temp-file write + fsync + rename
 * - Strict POSIX permissions (0700 directory / 0600 file)
 */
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
        const base = path.resolve(opts.allowedBaseDir ?? process.cwd());
        const resolved = path.resolve(base, targetPath);
        if (resolved !== base && !resolved.startsWith(base + path.sep)) {
            throw new HisnError('INVALID_INPUT', 'مسار ملف الخزنة يجب أن يبقى داخل المجلد المسموح به.');
        }
        this.baseDir = base;
        this.filePath = resolved;
        this.lockPath = `${resolved}.lock`;
        this.breakerPath = `${resolved}.lock.breaking`;
        this.lockTimeoutMs = opts.lockTimeoutMs ?? 15_000;
        this.corruptLockGraceMs = opts.corruptLockGraceMs ?? 10_000;
    }
    getAllowedBaseDir() {
        return this.baseDir;
    }
    /**
     * Verifies that the real filesystem path (resolving any intermediate symlinks)
     * stays strictly confined inside the real path of `this.baseDir`.
     */
    async assertRealPathConfined(targetPath) {
        let realBase;
        try {
            realBase = await fs.realpath(this.baseDir);
        }
        catch {
            realBase = this.baseDir;
        }
        // Walk up until we find an existing ancestor so we can resolve symlinks even for new files
        let current = path.resolve(targetPath);
        const tail = [];
        while (true) {
            try {
                const realCurrent = await fs.realpath(current);
                const reconstructed = tail.length > 0 ? path.join(realCurrent, ...tail.reverse()) : realCurrent;
                if (reconstructed !== realBase && !reconstructed.startsWith(realBase + path.sep)) {
                    throw new HisnError('INVALID_INPUT', 'تم رفض المسار لأنه يخرج خارج المجلد المسموح عبر رابط رمزي (symlink).');
                }
                return;
            }
            catch (err) {
                if (err instanceof HisnError)
                    throw err;
                const parent = path.dirname(current);
                if (parent === current) {
                    throw new HisnError('INVALID_INPUT', 'تعذر التحقق من أمان مسار ملف الخزنة.');
                }
                tail.push(path.basename(current));
                current = parent;
            }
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
            // Non-POSIX filesystems (e.g. Windows)
        }
    }
    async syncParentDir(dir) {
        let dirHandle = null;
        try {
            dirHandle = await fs.open(dir, 'r');
            await dirHandle.sync();
        }
        catch {
            // Some filesystems (e.g. Windows or virtual FS) do not support fsync on directories
        }
        finally {
            if (dirHandle) {
                await dirHandle.close().catch(() => undefined);
            }
        }
    }
    async readLockMeta(file) {
        try {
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
        // Step 1: inspect candidate lock. NEVER break a lock whose owner PID is still alive!
        const candidate = await this.readLockMeta(this.lockPath);
        let candidateDeadToken = null;
        let candidateIsCorruptOld = false;
        if (candidate) {
            if (isProcessAlive(candidate.pid)) {
                return; // Live owner — never steal its lock regardless of age!
            }
            candidateDeadToken = candidate.token;
        }
        else {
            try {
                const stat = await fs.stat(this.lockPath);
                if (Date.now() - stat.mtimeMs < this.corruptLockGraceMs) {
                    return; // Still inside initial write grace window
                }
                candidateIsCorruptOld = true;
            }
            catch {
                return; // Disappeared already
            }
        }
        // Step 2: acquire exclusive `.breaking` guard so only ONE waiter evaluates & unlinks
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
                // Only remove a `.breaking` guard if its own PID is dead
                const gMeta = await this.readLockMeta(this.breakerPath);
                if (gMeta && !isProcessAlive(gMeta.pid)) {
                    try {
                        await fs.unlink(this.breakerPath);
                    }
                    catch {
                        // Ignored
                    }
                }
            }
            return;
        }
        // Step 3: re-verify inside `.breaking` guard before unlinking!
        try {
            const current = await this.readLockMeta(this.lockPath);
            if (candidateDeadToken !== null) {
                if (current && current.token === candidateDeadToken && !isProcessAlive(current.pid)) {
                    await fs.unlink(this.lockPath);
                }
            }
            else if (candidateIsCorruptOld && current === null) {
                const stat = await fs.stat(this.lockPath);
                if (Date.now() - stat.mtimeMs >= this.corruptLockGraceMs) {
                    await fs.unlink(this.lockPath);
                }
            }
        }
        catch {
            // Lock already removed or changed
        }
        finally {
            if (guardHeld) {
                try {
                    const gMeta = await this.readLockMeta(this.breakerPath);
                    if (gMeta && gMeta.token === guardToken) {
                        await fs.unlink(this.breakerPath);
                    }
                }
                catch {
                    // Ignored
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
                const jitter = 15 + Math.floor(Math.random() * 35);
                await sleep(jitter);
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
        const dir = path.dirname(this.filePath);
        const tmpName = `.${path.basename(this.filePath)}.${bytesToHex(randomBytes(6))}.tmp`;
        const tmpPath = path.join(dir, tmpName);
        const payload = JSON.stringify(state, null, 2);
        try {
            const handle = await fs.open(tmpPath, 'w', 0o600);
            try {
                await handle.writeFile(payload, 'utf8');
                await handle.sync();
            }
            finally {
                await handle.close();
            }
            await this.assertRealPathConfined(this.filePath);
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
