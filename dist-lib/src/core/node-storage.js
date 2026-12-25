/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { bytesToHex, randomBytes } from './crypto.js';
import { HisnError } from './types.js';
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
        return code === 'EPERM'; // exists but owned by another user
    }
}
/**
 * Node.js atomic filesystem storage adapter with:
 * - Path traversal confinement (must stay inside allowedBaseDir)
 * - Cross-process exclusive lockfile (O_CREAT | O_EXCL via 'wx') with stale-lock recovery
 * - Atomic temp-file write + fsync + rename
 * - Strict POSIX permissions (0700 directory / 0600 file)
 */
export class FileStorageAdapter {
    filePath;
    lockPath;
    baseDir;
    lockTimeoutMs;
    staleLockMs;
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
        this.lockTimeoutMs = opts.lockTimeoutMs ?? 15_000;
        this.staleLockMs = opts.staleLockMs ?? 60_000;
    }
    getAllowedBaseDir() {
        return this.baseDir;
    }
    async ensureParentDir() {
        const dir = path.dirname(this.filePath);
        await fs.mkdir(dir, { recursive: true, mode: 0o700 });
        try {
            await fs.chmod(dir, 0o700);
        }
        catch {
            // Non-POSIX filesystems (e.g. Windows)
        }
    }
    async tryBreakStaleLock() {
        try {
            const raw = await fs.readFile(this.lockPath, 'utf8');
            let meta = null;
            try {
                meta = JSON.parse(raw);
            }
            catch {
                // Corrupt lock file; check mtime below
            }
            const now = Date.now();
            if (meta && typeof meta.pid === 'number' && typeof meta.createdAt === 'number') {
                const ageMs = now - meta.createdAt;
                if (ageMs > this.staleLockMs || !isProcessAlive(meta.pid)) {
                    await fs.unlink(this.lockPath);
                }
                return;
            }
            const stat = await fs.stat(this.lockPath);
            if (now - stat.mtimeMs > this.staleLockMs) {
                await fs.unlink(this.lockPath);
            }
        }
        catch {
            // Lock disappeared or cannot be broken yet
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
                await this.tryBreakStaleLock();
                const jitter = 15 + Math.floor(Math.random() * 35);
                await sleep(jitter);
            }
        }
        throw new HisnError('LOCK_TIMEOUT', 'تعذر الحصول على قفل ملف الخزنة خلال المهلة المحددة بسبب عملية متزامنة.');
    }
    async releaseLock(token) {
        try {
            const raw = await fs.readFile(this.lockPath, 'utf8');
            const meta = JSON.parse(raw);
            if (meta.token === token) {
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
        try {
            const raw = await fs.readFile(this.filePath, 'utf8');
            const parsed = JSON.parse(raw);
            if (!parsed || parsed.schema !== 'hisn-vault/v2') {
                throw new HisnError('CRYPTO_INTEGRITY', 'ملف الخزنة تالف أو غير متوافق مع الإصدار v2.');
            }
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
        const handle = await fs.open(tmpPath, 'w', 0o600);
        try {
            await handle.writeFile(payload, 'utf8');
            await handle.sync();
        }
        finally {
            await handle.close();
        }
        await fs.rename(tmpPath, this.filePath);
        try {
            await fs.chmod(this.filePath, 0o600);
        }
        catch {
            // Non-POSIX filesystems
        }
    }
    async clear() {
        try {
            await fs.unlink(this.filePath);
        }
        catch (err) {
            const nodeErr = err;
            if (!nodeErr || nodeErr.code !== 'ENOENT')
                throw err;
        }
    }
}
