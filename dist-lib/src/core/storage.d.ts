/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { StorageAdapter, VaultState } from './types.ts';
/**
 * In-memory adapter with serialized async transaction lock (ideal for tests and embedded ephemeral apps).
 */
export declare class MemoryStorageAdapter implements StorageAdapter {
    private state;
    private readonly mutex;
    read(): Promise<VaultState | null>;
    write(state: VaultState): Promise<void>;
    clear(): Promise<void>;
    withLock<T>(fn: () => Promise<T>): Promise<T>;
}
/**
 * Browser-local IndexedDB storage adapter with:
 * - Full transaction commit waiting (`tx.oncomplete` / `tx.onerror` / `tx.onabort`)
 * - Strict schema validation (never silently returns `null` for an unknown/corrupt vault!)
 * - Per-database async transaction serialization (plus Web Locks API for cross-tab safety)
 */
export declare class IndexedDbStorageAdapter implements StorageAdapter {
    private readonly dbName;
    private readonly storeName;
    private readonly key;
    constructor(dbName?: string);
    private openDb;
    read(): Promise<VaultState | null>;
    write(state: VaultState): Promise<void>;
    clear(): Promise<void>;
    /**
     * Serializes access within the current page via AsyncMutex and across tabs via Web Locks API
     * when supported by the browser. Note: browsers without Web Locks fall back to single-tab locking only.
     */
    withLock<T>(fn: () => Promise<T>): Promise<T>;
}
