/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { StorageAdapter, VaultState } from '../types.ts';
export declare class MemoryStorageAdapter implements StorageAdapter {
    private state;
    private readonly mutex;
    read(): Promise<VaultState | null>;
    write(state: VaultState): Promise<void>;
    clear(): Promise<void>;
    withLock<T>(fn: () => Promise<T>): Promise<T>;
}
export interface IndexedDbStorageOptions {
    /**
     * Explicitly allow falling back to single-tab AsyncMutex when `navigator.locks`
     * (Web Locks API) is unavailable. Default is `false` (fail-closed) to prevent
     * silent cross-tab race corruption.
     */
    allowUnsafeSingleTabFallback?: boolean;
}
export declare class IndexedDbStorageAdapter implements StorageAdapter {
    private readonly dbName;
    private readonly storeName;
    private readonly key;
    private readonly allowUnsafeSingleTabFallback;
    constructor(dbName?: string, options?: IndexedDbStorageOptions);
    private openDb;
    read(): Promise<VaultState | null>;
    write(state: VaultState): Promise<void>;
    clear(): Promise<void>;
    /**
     * Serializes access within the current page via AsyncMutex and across tabs via Web Locks API.
     * Fails closed if Web Locks API (`navigator.locks.request`) is unavailable unless the caller
     * explicitly sets `{ allowUnsafeSingleTabFallback: true }` in the constructor.
     */
    withLock<T>(fn: () => Promise<T>): Promise<T>;
}
