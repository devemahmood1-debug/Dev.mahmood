/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { StorageAdapter, VaultState } from './types.ts';

function cloneState<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  async run<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.chain;
    let release!: () => void;
    this.chain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

/**
 * In-memory adapter with serialized async transaction lock (ideal for tests and embedded ephemeral apps).
 */
export class MemoryStorageAdapter implements StorageAdapter {
  private state: VaultState | null = null;
  private readonly mutex = new AsyncMutex();

  async read(): Promise<VaultState | null> {
    return this.state ? cloneState(this.state) : null;
  }

  async write(state: VaultState): Promise<void> {
    this.state = cloneState(state);
  }

  async clear(): Promise<void> {
    this.state = null;
  }

  async withLock<T>(fn: () => Promise<T>): Promise<T> {
    return this.mutex.run(fn);
  }
}

const idbMutexMap = new Map<string, AsyncMutex>();

function getDbMutex(dbName: string): AsyncMutex {
  let m = idbMutexMap.get(dbName);
  if (!m) {
    m = new AsyncMutex();
    idbMutexMap.set(dbName, m);
  }
  return m;
}

/**
 * Browser-local IndexedDB storage adapter with per-database async transaction serialization
 * (plus Web Locks API when available for cross-tab safety).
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
        req.onsuccess = () => {
          const val = req.result as VaultState | undefined;
          resolve(val && val.schema === 'hisn-vault/v2' ? val : null);
        };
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

  async withLock<T>(fn: () => Promise<T>): Promise<T> {
    const localRun = () => getDbMutex(this.dbName).run(fn);
    const navLocks = typeof globalThis !== 'undefined' && 'navigator' in globalThis
      ? (globalThis.navigator as Navigator & { locks?: { request: <R>(name: string, cb: () => Promise<R>) => Promise<R> } }).locks
      : undefined;
    if (navLocks && typeof navLocks.request === 'function') {
      return navLocks.request(`hisn-vault:${this.dbName}`, localRun);
    }
    return localRun();
  }
}
