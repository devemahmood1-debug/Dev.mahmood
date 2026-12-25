/**
 * @license
 * SPDX-License-Identifier: MIT
 */
function cloneState(value) {
    return JSON.parse(JSON.stringify(value));
}
class AsyncMutex {
    chain = Promise.resolve();
    async run(fn) {
        const prev = this.chain;
        let release;
        this.chain = new Promise((resolve) => {
            release = resolve;
        });
        await prev;
        try {
            return await fn();
        }
        finally {
            release();
        }
    }
}
/**
 * In-memory adapter with serialized async transaction lock (ideal for tests and embedded ephemeral apps).
 */
export class MemoryStorageAdapter {
    state = null;
    mutex = new AsyncMutex();
    async read() {
        return this.state ? cloneState(this.state) : null;
    }
    async write(state) {
        this.state = cloneState(state);
    }
    async clear() {
        this.state = null;
    }
    async withLock(fn) {
        return this.mutex.run(fn);
    }
}
const idbMutexMap = new Map();
function getDbMutex(dbName) {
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
export class IndexedDbStorageAdapter {
    dbName;
    storeName = 'vaults';
    key = 'primary';
    constructor(dbName = 'hisn_local_auth_db') {
        this.dbName = dbName;
    }
    openDb() {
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
    async read() {
        const db = await this.openDb();
        try {
            return await new Promise((resolve, reject) => {
                const tx = db.transaction(this.storeName, 'readonly');
                const store = tx.objectStore(this.storeName);
                const req = store.get(this.key);
                req.onsuccess = () => {
                    const val = req.result;
                    resolve(val && val.schema === 'hisn-vault/v2' ? val : null);
                };
                req.onerror = () => reject(req.error ?? new Error('Failed to read vault'));
            });
        }
        finally {
            db.close();
        }
    }
    async write(state) {
        const db = await this.openDb();
        try {
            await new Promise((resolve, reject) => {
                const tx = db.transaction(this.storeName, 'readwrite');
                const store = tx.objectStore(this.storeName);
                const req = store.put(cloneState(state), this.key);
                req.onsuccess = () => resolve();
                req.onerror = () => reject(req.error ?? new Error('Failed to write vault'));
            });
        }
        finally {
            db.close();
        }
    }
    async clear() {
        const db = await this.openDb();
        try {
            await new Promise((resolve, reject) => {
                const tx = db.transaction(this.storeName, 'readwrite');
                const store = tx.objectStore(this.storeName);
                const req = store.delete(this.key);
                req.onsuccess = () => resolve();
                req.onerror = () => reject(req.error ?? new Error('Failed to clear vault'));
            });
        }
        finally {
            db.close();
        }
    }
    async withLock(fn) {
        const localRun = () => getDbMutex(this.dbName).run(fn);
        const navLocks = typeof globalThis !== 'undefined' && 'navigator' in globalThis
            ? globalThis.navigator.locks
            : undefined;
        if (navLocks && typeof navLocks.request === 'function') {
            return navLocks.request(`hisn-vault:${this.dbName}`, localRun);
        }
        return localRun();
    }
}
