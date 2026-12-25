/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { StorageAdapter, VaultState } from './types.ts';
export interface FileStorageOptions {
    allowedBaseDir?: string;
    lockTimeoutMs?: number;
    /** Grace window before an unparseable/corrupt lock file (without a valid PID) may be cleaned up */
    corruptLockGraceMs?: number;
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
export declare class FileStorageAdapter implements StorageAdapter {
    readonly filePath: string;
    readonly lockPath: string;
    private readonly breakerPath;
    private readonly baseDir;
    private readonly lockTimeoutMs;
    private readonly corruptLockGraceMs;
    private inProcessChain;
    constructor(targetPath: string, optionsOrBaseDir?: FileStorageOptions | string);
    getAllowedBaseDir(): string;
    /**
     * Verifies that the real filesystem path (resolving any intermediate symlinks)
     * stays strictly confined inside the real path of `this.baseDir`.
     */
    private assertRealPathConfined;
    private ensureParentDir;
    private syncParentDir;
    private readLockMeta;
    private tryBreakDeadLock;
    private acquireLock;
    private releaseLock;
    withLock<T>(fn: () => Promise<T>): Promise<T>;
    read(): Promise<VaultState | null>;
    write(state: VaultState): Promise<void>;
    clear(): Promise<void>;
}
