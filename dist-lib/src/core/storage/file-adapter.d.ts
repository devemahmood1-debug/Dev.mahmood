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
/**
 * Strips Windows extended-length prefixes (`\\?\` and `\\?\UNC\`) so paths returned by
 * `fs.realpath()` can be compared reliably against resolved Win32 paths.
 * On non-Windows platforms this is a no-op.
 */
export declare function normalizeExtendedPathPrefix(filePath: string, platform?: NodeJS.Platform): string;
/**
 * Checks whether `candidate` is equal to `base` or strictly nested inside it using
 * platform-appropriate path semantics (case-insensitive drive/path comparison,
 * extended-length prefix stripping, cross-drive and UNC root rejection on `win32`).
 */
export declare function isPathWithinBase(base: string, candidate: string, platform?: NodeJS.Platform): boolean;
/**
 * Resolves the canonical filesystem path for `targetPath` even when leaf directories
 * or the file itself do not exist yet, by walking up to the nearest existing ancestor
 * and calling `fs.realpath()` before rejoining the remaining path segments.
 *
 * This avoids mismatches on Windows when `os.tmpdir()` returns an 8.3 short path
 * (e.g. `RUNNER~1`) while `fs.realpath()` expands an existing parent to `runneradmin`,
 * and on Unix/macOS when `/var` or `/tmp` resolves through a system symlink.
 */
export declare function resolveNearestRealPath(targetPath: string, platform?: NodeJS.Platform): Promise<string>;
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
