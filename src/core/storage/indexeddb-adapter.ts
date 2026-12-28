/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import { HisnError, StorageAdapter, VaultState } from '../types.ts';
import { MAX_VAULT_FILE_BYTES, validateVaultStateSchema } from '../validation.ts';

const utf8Encoder = new TextEncoder();

function utf8ByteLength(text: string): number {
  return utf8Encoder.encode(text).byteLength;
}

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

export class MemoryStorageAdapter implements StorageAdapter {
  private state: VaultState | null = null;
  private readonly mutex = new AsyncMutex();

  async read(): Promise<VaultState | null> {
    if (!this.state) return null;
    const cloned = cloneState(this.state);
    validateVaultStateSchema(cloned);
    return cloned;
  }

  async write(state: VaultState): Promise<void> {
    const serialized = JSON.stringify(state);
    if (utf8ByteLength(serialized) > MAX_VAULT_FILE_BYTES) {
      throw new HisnError('CAPACITY_EXCEEDED', 'حجم الخزنة يتجاوز الحد الأقصى المسموح (16 MiB).');
    }
    const parsed: unknown = JSON.parse(serialized);
    validateVaultStateSchema(parsed);
    this.state = parsed;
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

export interface IndexedDbStorageOptions {
  /**
   * Explicitly allow falling back to single-tab AsyncMutex when `navigator.locks`
   * (Web Locks API) is unavailable. Default is `false` (fail-closed) to prevent
   * silent cross-tab race corruption.
   */
  allowUnsafeSingleTabFallback?: boolean;
}

export class IndexedDbStorageAdapter implements StorageAdapter {
  private readonly dbName: string;
  private readonly storeName = 'vaults';
  private readonly key = 'primary';
  private readonly allowUnsafeSingleTabFallback: boolean;

  constructor(dbName = 'hisn_local_auth_db', options: IndexedDbStorageOptions = {}) {
    if (typeof dbName !== 'string' || !dbName.trim() || dbName.length > 128) {
      throw new HisnError('INVALID_INPUT', 'اسم قاعدة بيانات IndexedDB غير صالح.');
    }
    this.dbName = dbName.trim();
    this.allowUnsafeSingleTabFallback = options.allowUnsafeSingleTabFallback === true;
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
      req.onblocked = () => reject(new Error('IndexedDB open request was blocked by another tab'));
    });
  }

  async read(): Promise<VaultState | null> {
    const db = await this.openDb();
    try {
      return await new Promise<VaultState | null>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readonly');
        const store = tx.objectStore(this.storeName);
        const req = store.get(this.key);
        let value: unknown = undefined;
        let hasError = false;

        const fail = (err: unknown) => {
          if (hasError) return;
          hasError = true;
          reject(err);
        };

        req.onsuccess = () => {
          value = req.result;
        };
        req.onerror = () => fail(req.error ?? new Error('Failed to read vault from IndexedDB'));
        tx.onerror = () => fail(tx.error ?? new Error('IndexedDB read transaction failed'));
        tx.onabort = () => fail(tx.error ?? new Error('IndexedDB read transaction aborted'));
        tx.oncomplete = () => {
          if (hasError) return;
          if (value === undefined) {
            resolve(null);
            return;
          }
          try {
            const rawSize = utf8ByteLength(JSON.stringify(value));
            if (rawSize > MAX_VAULT_FILE_BYTES) {
              throw new HisnError('CRYPTO_INTEGRITY', 'حجم الخزنة في IndexedDB يتجاوز الحد الأقصى المسموح.');
            }
            validateVaultStateSchema(value);
            resolve(value);
          } catch (err) {
            reject(
              err instanceof HisnError
                ? err
                : new HisnError(
                    'CRYPTO_INTEGRITY',
                    'بيانات الخزنة في IndexedDB تالفة أو بإصدار غير متوافق مع v3. تم إيقاف القراءة لمنع استبدال البيانات القديمة.',
                  ),
            );
          }
        };
      });
    } finally {
      db.close();
    }
  }

  async write(state: VaultState): Promise<void> {
    const serialized = JSON.stringify(state);
    if (utf8ByteLength(serialized) > MAX_VAULT_FILE_BYTES) {
      throw new HisnError('CAPACITY_EXCEEDED', 'حجم الخزنة يتجاوز الحد الأقصى المسموح (16 MiB).');
    }
    const parsed: unknown = JSON.parse(serialized);
    validateVaultStateSchema(parsed);
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        const store = tx.objectStore(this.storeName);
        const req = store.put(parsed, this.key);
        let hasError = false;

        const fail = (err: unknown) => {
          if (hasError) return;
          hasError = true;
          reject(err);
        };

        req.onerror = () => fail(req.error ?? new Error('Failed to enqueue vault write in IndexedDB'));
        tx.onerror = () => fail(tx.error ?? new Error('IndexedDB write transaction failed'));
        tx.onabort = () => fail(tx.error ?? new Error('IndexedDB write transaction aborted'));
        tx.oncomplete = () => {
          if (!hasError) resolve();
        };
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
        let hasError = false;

        const fail = (err: unknown) => {
          if (hasError) return;
          hasError = true;
          reject(err);
        };

        req.onerror = () => fail(req.error ?? new Error('Failed to enqueue vault delete in IndexedDB'));
        tx.onerror = () => fail(tx.error ?? new Error('IndexedDB clear transaction failed'));
        tx.onabort = () => fail(tx.error ?? new Error('IndexedDB clear transaction aborted'));
        tx.oncomplete = () => {
          if (!hasError) resolve();
        };
      });
    } finally {
      db.close();
    }
  }

  /**
   * Serializes access within the current page via AsyncMutex and across tabs via Web Locks API.
   * Fails closed if Web Locks API (`navigator.locks.request`) is unavailable unless the caller
   * explicitly sets `{ allowUnsafeSingleTabFallback: true }` in the constructor.
   */
  async withLock<T>(fn: () => Promise<T>): Promise<T> {
    const localRun = () => getDbMutex(this.dbName).run(fn);
    const navLocks =
      typeof globalThis !== 'undefined' && 'navigator' in globalThis
        ? (
            globalThis.navigator as Navigator & {
              locks?: { request: <R>(name: string, cb: () => Promise<R>) => Promise<R> };
            }
          ).locks
        : undefined;
    if (navLocks && typeof navLocks.request === 'function') {
      return navLocks.request(`hisn-vault:${this.dbName}`, localRun);
    }
    if (!this.allowUnsafeSingleTabFallback) {
      throw new HisnError(
        'LOCK_TIMEOUT',
        'واجهة Web Locks API (navigator.locks) غير متاحة في هذه البيئة؛ تم إيقاف الكتابة لمنع تلف البيانات بين التبويبات (fail-closed).',
      );
    }
    return localRun();
  }
}
