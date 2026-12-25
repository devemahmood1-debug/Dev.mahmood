/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { StorageAdapter, VaultState } from './types.ts';

function cloneState<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/**
 * In-memory adapter ideal for automated tests, ephemeral sessions, and custom integrations.
 */
export class MemoryStorageAdapter implements StorageAdapter {
  private state: VaultState | null = null;

  async read(): Promise<VaultState | null> {
    return this.state ? cloneState(this.state) : null;
  }

  async write(state: VaultState): Promise<void> {
    this.state = cloneState(state);
  }

  async clear(): Promise<void> {
    this.state = null;
  }
}

/**
 * Browser-local IndexedDB storage adapter — persists encrypted vaults strictly on device.
 */
export class IndexedDbStorageAdapter implements StorageAdapter {
  private readonly dbName: string;
  private readonly storeName = 'vaults';
  private readonly key = 'primary';

  constructor(dbName = 'hisn_local_auth_db') {
    this.dbName = dbName;
  }

  private openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB'));
    });
  }

  async read(): Promise<VaultState | null> {
    const db = await this.openDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readonly');
        const store = tx.objectStore(this.storeName);
        const req = store.get(this.key);
        req.onsuccess = () => resolve((req.result as VaultState | undefined) ?? null);
        req.onerror = () => reject(req.error ?? new Error('Failed to read vault'));
      });
    } finally {
      db.close();
    }
  }

  async write(state: VaultState): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        const store = tx.objectStore(this.storeName);
        const req = store.put(cloneState(state), this.key);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('Failed to write vault'));
      });
    } finally {
      db.close();
    }
  }

  async clear(): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        const store = tx.objectStore(this.storeName);
        const req = store.delete(this.key);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('Failed to clear vault'));
      });
    } finally {
      db.close();
    }
  }
}
