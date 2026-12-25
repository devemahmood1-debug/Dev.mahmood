/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { StorageAdapter, VaultState } from './types.ts';
export interface FileStorageOptions {
    allowedBaseDir?: string;
    lockTimeoutMs?: number;
    staleLockMs?: number;
}
/**
 * Node.js atomic filesystem storage adapter with:
 * - Path traversal confinement (must stay inside allowedBaseDir)
 * - Cross-process exclusive lockfile (O_CREAT | O_EXCL via 'wx') with stale-lock recovery
 * - Atomic temp-file write + fsync + rename
 * - Strict POSIX permissions (0700 directory / 0600 file)
 */
export declare class FileStorageAdapter implements StorageAdapter {
    readonly filePath: string;
    readonly lockPath: string;
    private readonly baseDir;
    private readonly lockTimeoutMs;
    private readonly staleLockMs;
    private inProcessChain;
    constructor(targetPath: string, optionsOrBaseDir?: FileStorageOptions | string);
    getAllowedBaseDir(): string;
    private ensureParentDir;
    private tryBreakStaleLock;
    private acquireLock;
    private releaseLock;
    withLock<T>(fn: () => Promise<T>): Promise<T>;
    read(): Promise<VaultState | null>;
    write(state: VaultState): Promise<void>;
    clear(): Promise<void>;
}
