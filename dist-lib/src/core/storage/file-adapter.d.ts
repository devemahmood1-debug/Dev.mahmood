/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { StorageAdapter, VaultState } from '../types.ts';
export interface FileStorageOptions {
    allowedBaseDir?: string;
    lockTimeoutMs?: number;
    corruptLockGraceMs?: number;
}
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
