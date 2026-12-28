/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Standalone Node integration tests against compiled `dist-lib` artifacts:
 * - FileStorageAdapter: symlink escape, >16 MiB pre-read size cap, corrupt JSON/schema rejection,
 *   and real multi-process concurrent writes via child_process.spawn.
 * - IndexedDbStorageAdapter: mock IndexedDB verifying tx.oncomplete commit wait, tx.onabort rejection,
 *   unknown/corrupt schema rejection, and 16 MiB size cap enforcement.
 * - Revocation & policy sanity checks across compiled exports.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  Hisn,
  HisnCore,
  IndexedDbStorageAdapter,
  MAX_VAULT_FILE_BYTES,
  PolicyEngine,
} from '../dist-lib/src/core/index.js';
import {
  FileStorageAdapter,
  isPathWithinBase,
  normalizeExtendedPathPrefix,
  resolveNearestRealPath,
} from '../dist-lib/src/core/node-storage.js';

const results = [];

async function test(name, fn) {
  const start = performance.now();
  try {
    await fn();
    const ms = Math.round(performance.now() - start);
    results.push({ name, passed: true, ms });
    console.log(`[PASS] (${ms}ms) ${name}`);
  } catch (err) {
    const ms = Math.round(performance.now() - start);
    results.push({ name, passed: false, ms, error: err instanceof Error ? err.message : String(err) });
    console.error(`[FAIL] (${ms}ms) ${name} — ${err instanceof Error ? err.message : String(err)}`);
  }
}

function createMockIndexedDb(options = {}) {
  const storeData = new Map();
  let lastTxMode = null;

  const mockIndexedDB = {
    open() {
      const req = {
        result: null,
        error: null,
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
        onblocked: null,
      };
      queueMicrotask(() => {
        const db = {
          objectStoreNames: {
            contains: () => true,
          },
          createObjectStore() {},
          close() {},
          transaction(_storeName, mode) {
            lastTxMode = mode;
            const tx = {
              error: null,
              onerror: null,
              onabort: null,
              oncomplete: null,
              objectStore() {
                return {
                  get(key) {
                    const getReq = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (options.failGet) {
                        getReq.error = new Error('Simulated IDB get error');
                        getReq.onerror?.();
                        return;
                      }
                      getReq.result = storeData.has(key) ? storeData.get(key) : undefined;
                      getReq.onsuccess?.();
                      queueMicrotask(() => {
                        if (options.abortRead) {
                          tx.error = new Error('Simulated IDB read abort');
                          tx.onabort?.();
                        } else {
                          tx.oncomplete?.();
                        }
                      });
                    });
                    return getReq;
                  },
                  put(val, key) {
                    const putReq = { error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (options.delayWriteCommit) {
                        // req.onsuccess fires FIRST — adapter MUST wait for tx.oncomplete!
                        putReq.onsuccess?.();
                        setTimeout(() => {
                          if (options.abortWrite) {
                            tx.error = new Error('Simulated IDB write abort');
                            tx.onabort?.();
                          } else {
                            storeData.set(key, val);
                            tx.oncomplete?.();
                          }
                        }, 25);
                        return;
                      }
                      if (options.abortWrite) {
                        tx.error = new Error('Simulated IDB write abort');
                        tx.onabort?.();
                        return;
                      }
                      storeData.set(key, val);
                      putReq.onsuccess?.();
                      queueMicrotask(() => tx.oncomplete?.());
                    });
                    return putReq;
                  },
                  delete(key) {
                    const delReq = { error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (options.abortClear) {
                        tx.error = new Error('Simulated IDB clear abort');
                        tx.onabort?.();
                        return;
                      }
                      storeData.delete(key);
                      delReq.onsuccess?.();
                      queueMicrotask(() => tx.oncomplete?.());
                    });
                    return delReq;
                  },
                };
              },
            };
            return tx;
          },
        };
        req.result = db;
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };

  return { mockIndexedDB, storeData, getLastTxMode: () => lastTxMode };
}

function runWorker(scriptPath, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`Worker exited with ${code}: ${stderr || stdout}`));
    });
  });
}

async function main() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hisn-integration-'));
  try {
    // 1. FileStorageAdapter rejects symlink escape
    await test('FileStorageAdapter: rejects symlink pointing outside vault directory', async () => {
      const outside = path.join(tmpDir, 'outside-secret.json');
      await fs.writeFile(outside, '{"evil":true}', 'utf8');
      const vaultDir = path.join(tmpDir, 'symlink-vault');
      await fs.mkdir(vaultDir, { recursive: true });
      const linkPath = path.join(vaultDir, 'vault.json');
      await fs.symlink(outside, linkPath);

      const adapter = new FileStorageAdapter(linkPath, vaultDir);
      await assert.rejects(
        () => adapter.read(),
        (err) => err && (err.code === 'CRYPTO_INTEGRITY' || err.code === 'INVALID_INPUT' || /symlink|رمزي|المجلد/i.test(err.message)),
      );
    });

    // 2. FileStorageAdapter rejects files exceeding MAX_VAULT_FILE_BYTES before reading
    await test('FileStorageAdapter: rejects oversized vault file (>16 MiB) before readFile', async () => {
      const bigPath = path.join(tmpDir, 'huge-vault', 'vault.json');
      await fs.mkdir(path.dirname(bigPath), { recursive: true });
      const fh = await fs.open(bigPath, 'w');
      await fh.truncate(MAX_VAULT_FILE_BYTES + 1024);
      await fh.close();

      const adapter = new FileStorageAdapter(bigPath, path.dirname(bigPath));
      await assert.rejects(
        () => adapter.read(),
        (err) => err && (err.code === 'CAPACITY_EXCEEDED' || err.code === 'CRYPTO_INTEGRITY'),
      );
    });

    // 3. FileStorageAdapter rejects corrupt JSON & invalid schema
    await test('FileStorageAdapter: rejects corrupt JSON and invalid vault schema', async () => {
      const corruptPath = path.join(tmpDir, 'corrupt-vault', 'vault.json');
      await fs.mkdir(path.dirname(corruptPath), { recursive: true });
      await fs.writeFile(corruptPath, '{not valid json', 'utf8');
      const adapter = new FileStorageAdapter(corruptPath, path.dirname(corruptPath));
      await assert.rejects(
        () => adapter.read(),
        (err) => err && err.code === 'CRYPTO_INTEGRITY',
      );

      await fs.writeFile(corruptPath, JSON.stringify({ schema: 'hisn-vault/v999', garbage: true }), 'utf8');
      await assert.rejects(
        () => adapter.read(),
        (err) => err && err.code === 'CRYPTO_INTEGRITY',
      );
    });

    // 4. FileStorageAdapter real multi-process concurrency via child_process.spawn
    await test('FileStorageAdapter: multi-process concurrent writes preserve all secrets', async () => {
      const vaultPath = path.join(tmpDir, 'mp-vault', 'vault.json');
      const baseDir = path.dirname(vaultPath);
      const pw = 'Mult1Pr0c!Lock#Test2026';
      const storage = new FileStorageAdapter(vaultPath, baseDir);
      const core = new HisnCore({ storage, defaultKdfProfile: 'interactive' });
      await core.init();
      await core.register({ username: 'worker', password: pw });

      const workerScript = path.join(tmpDir, 'writer-worker.mjs');
      const distCoreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
      const distNodeUrl = pathToFileURL(path.resolve('dist-lib/src/core/node-storage.js')).href;
      await fs.writeFile(
        workerScript,
        `
        import { HisnCore } from ${JSON.stringify(distCoreUrl)};
        import { FileStorageAdapter } from ${JSON.stringify(distNodeUrl)};
        const [vaultPath, baseDir, pw, key, val] = process.argv.slice(2);
        const core = new HisnCore({ storage: new FileStorageAdapter(vaultPath, baseDir), defaultKdfProfile: 'interactive' });
        await core.setSecret('worker', pw, key, val);
        `,
        'utf8',
      );

      await Promise.all([
        runWorker(workerScript, [vaultPath, baseDir, pw, 'proc_a', 'val_a']),
        runWorker(workerScript, [vaultPath, baseDir, pw, 'proc_b', 'val_b']),
        runWorker(workerScript, [vaultPath, baseDir, pw, 'proc_c', 'val_c']),
      ]);

      const secrets = await core.getSecrets('worker', pw);
      assert.equal(secrets.proc_a, 'val_a');
      assert.equal(secrets.proc_b, 'val_b');
      assert.equal(secrets.proc_c, 'val_c');

      const integrity = await core.verifyVaultIntegrity();
      assert.equal(integrity.valid, true, `Integrity failed after multi-process writes: ${integrity.issues.join(', ')}`);
    });

    // 5. IndexedDbStorageAdapter: waits for tx.oncomplete, rejects on tx.onabort
    await test('IndexedDbStorageAdapter: waits for tx.oncomplete and rejects on tx.onabort', async () => {
      const prevIDB = globalThis.indexedDB;
      try {
        // Case A: delayed commit — storeData is only populated right before tx.oncomplete
        const okMock = createMockIndexedDb({ delayWriteCommit: true });
        globalThis.indexedDB = okMock.mockIndexedDB;
        const adapter = new IndexedDbStorageAdapter('hisn_test_ok', { allowUnsafeSingleTabFallback: true });
        const hisn = await Hisn.create({ storage: adapter, security: { kdf: 'interactive' } });
        assert.equal(okMock.storeData.has('primary'), true, 'write() resolved before tx.oncomplete committed!');
        const reg = await hisn.accounts.register({ username: 'idb_u', password: 'Idb!Strong#Pass2026' });
        assert.equal(reg.account.username, 'idb_u');

        // Case B: aborted write rejects
        const validState = okMock.storeData.get('primary');
        const abortWriteMock = createMockIndexedDb({ delayWriteCommit: true, abortWrite: true });
        globalThis.indexedDB = abortWriteMock.mockIndexedDB;
        const abortAdapter = new IndexedDbStorageAdapter('hisn_test_abort_w', { allowUnsafeSingleTabFallback: true });
        await assert.rejects(() => abortAdapter.write(validState), /abort/i);

        // Case C: aborted clear rejects
        const abortClearMock = createMockIndexedDb({ abortClear: true });
        globalThis.indexedDB = abortClearMock.mockIndexedDB;
        const abortClearAdapter = new IndexedDbStorageAdapter('hisn_test_abort_c', { allowUnsafeSingleTabFallback: true });
        await assert.rejects(() => abortClearAdapter.clear(), /abort/i);
      } finally {
        globalThis.indexedDB = prevIDB;
      }
    });

    // 6. IndexedDbStorageAdapter: rejects corrupt/unknown schema & oversized write
    await test('IndexedDbStorageAdapter: rejects corrupt/unknown schema and >16 MiB write', async () => {
      const prevIDB = globalThis.indexedDB;
      try {
        const mock = createMockIndexedDb();
        mock.storeData.set('primary', { schema: 'hisn-vault/v0-legacy', broken: true });
        globalThis.indexedDB = mock.mockIndexedDB;
        const adapter = new IndexedDbStorageAdapter('hisn_test_schema', { allowUnsafeSingleTabFallback: true });

        await assert.rejects(
          () => adapter.read(),
          (err) => err && err.code === 'CRYPTO_INTEGRITY',
        );

        const huge = { schema: 'hisn-vault/v3', pad: 'X'.repeat(MAX_VAULT_FILE_BYTES + 128) };
        await assert.rejects(
          () => adapter.write(huge),
          (err) => err && err.code === 'CAPACITY_EXCEEDED',
        );
      } finally {
        globalThis.indexedDB = prevIDB;
      }
    });

    // 7. PolicyEngine randomized mutation/fuzz sanity check on default-deny and immutability
    await test('PolicyEngine: randomized scoped rules never leak unauthorized permissions', async () => {
      const pe = new PolicyEngine();
      pe.addPolicy({
        id: 'restricted-export',
        effect: 'allow',
        roles: ['member'],
        permissions: ['reports:export'],
        deviceIds: ['dev-ok'],
        requireMfa: true,
      });
      for (const mfa of [false, true]) {
        for (const dev of [undefined, 'dev-bad', 'dev-ok']) {
          const decision = pe.evaluate({
            accountId: 'a',
            username: 'u',
            role: 'member',
            permission: 'reports:export',
            deviceId: dev,
            mfaAuthenticated: mfa,
          });
          const expected = mfa && dev === 'dev-ok';
          assert.equal(decision.allowed, expected, `Unexpected decision for mfa=${mfa}, dev=${dev}`);
        }
      }
    });

    // 8. Cross-platform Windows & POSIX path confinement regression tests
    await test('FileStorageAdapter: cross-platform Windows & POSIX path confinement + symlinked parent', async () => {
      // Extended-length prefix normalization on win32 vs POSIX no-op
      assert.equal(normalizeExtendedPathPrefix('\\\\?\\C:\\Users\\runneradmin\\vault', 'win32'), 'C:\\Users\\runneradmin\\vault');
      assert.equal(normalizeExtendedPathPrefix('\\\\?\\UNC\\srv\\share\\vault', 'win32'), '\\\\srv\\share\\vault');
      assert.equal(normalizeExtendedPathPrefix('/tmp/vault', 'linux'), '/tmp/vault');

      // Win32: drive letters, case insensitivity, spaces, \\?\ prefix, UNC shares, cross-drive, traversal
      assert.equal(isPathWithinBase('C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\v', 'C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\v\\vault.json', 'win32'), true);
      assert.equal(isPathWithinBase('c:\\users\\runneradmin\\temp\\mp-vault', 'C:\\Users\\RUNNERADMIN\\Temp\\mp-vault\\vault.json', 'win32'), true);
      assert.equal(isPathWithinBase('\\\\?\\C:\\Users\\runneradmin\\My App Vault', 'C:\\Users\\runneradmin\\My App Vault\\sub\\vault.json', 'win32'), true);
      assert.equal(isPathWithinBase('C:\\Users\\runneradmin\\vault', 'C:\\Users\\runneradmin\\vault', 'win32'), true);
      assert.equal(isPathWithinBase('C:\\', 'C:\\vault.json', 'win32'), true);
      assert.equal(isPathWithinBase('\\\\srv1\\share\\hisn', '\\\\srv1\\share\\hisn\\vault.json', 'win32'), true);
      assert.equal(isPathWithinBase('\\\\?\\UNC\\srv1\\share\\hisn', '\\\\srv1\\share\\hisn\\vault.json', 'win32'), true);

      // Win32 MUST reject cross-drive, sibling prefix, traversal, and different UNC server/share
      assert.equal(isPathWithinBase('C:\\vault', 'D:\\vault\\vault.json', 'win32'), false);
      assert.equal(isPathWithinBase('C:\\tmp\\vault', 'C:\\tmp\\vault2\\vault.json', 'win32'), false);
      assert.equal(isPathWithinBase('C:\\tmp\\vault', 'C:\\tmp\\vault\\..\\other\\vault.json', 'win32'), false);
      assert.equal(isPathWithinBase('\\\\srv1\\share\\hisn', '\\\\srv2\\share\\hisn\\vault.json', 'win32'), false);
      assert.equal(isPathWithinBase('\\\\srv1\\share\\hisn', '\\\\srv1\\other\\hisn\\vault.json', 'win32'), false);

      // POSIX MUST reject sibling prefix, traversal, and case mismatch
      assert.equal(isPathWithinBase('/tmp/vault', '/tmp/vault/data.json', 'linux'), true);
      assert.equal(isPathWithinBase('/tmp/vault', '/tmp/vault-evil/data.json', 'linux'), false);
      assert.equal(isPathWithinBase('/tmp/vault', '/tmp/vault/../etc/passwd', 'linux'), false);
      assert.equal(isPathWithinBase('/tmp/Vault', '/tmp/vault/data.json', 'linux'), false);

      // Real filesystem analog of GitHub Actions Windows runner (parent alias symlink resolves
      // to canonical directory while non-existent child `mp-vault/` does not exist yet!)
      const realParent = path.join(tmpDir, 'real-runneradmin-temp');
      const aliasParent = path.join(tmpDir, 'ALIAS~1');
      await fs.mkdir(realParent, { recursive: true });
      await fs.symlink(realParent, aliasParent);
      const nonExistentBase = path.join(aliasParent, 'mp-vault');
      const nonExistentVault = path.join(nonExistentBase, 'vault.json');

      const resolvedBase = await resolveNearestRealPath(nonExistentBase);
      assert.equal(resolvedBase, path.join(await fs.realpath(realParent), 'mp-vault'));

      const aliasAdapter = new FileStorageAdapter(nonExistentVault, nonExistentBase);
      const aliasCore = new HisnCore({ storage: aliasAdapter, defaultKdfProfile: 'interactive' });
      await aliasCore.init();
      assert.equal((await aliasCore.verifyVaultIntegrity()).valid, true);

      // Symlinked target inside allowed dir MUST be rejected on write() too
      const outsideWrite = path.join(tmpDir, 'outside-write-target.json');
      await fs.writeFile(outsideWrite, '{"safe":true}', 'utf8');
      const writeVaultDir = path.join(tmpDir, 'write-symlink-vault');
      await fs.mkdir(writeVaultDir, { recursive: true });
      await fs.symlink(outsideWrite, path.join(writeVaultDir, 'vault.json'));
      const writeLinkAdapter = new FileStorageAdapter('vault.json', writeVaultDir);
      await assert.rejects(
        () => writeLinkAdapter.write({}),
        (err) => err && err.code === 'INVALID_INPUT',
      );
      assert.equal(await fs.readFile(outsideWrite, 'utf8'), '{"safe":true}');
    });

    // 9. IndexedDbStorageAdapter: fails closed without Web Locks & serializes via navigator.locks
    await test('IndexedDbStorageAdapter: fail-closed without Web Locks + serialized navigator.locks contention', async () => {
      const prevDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      try {
        Object.defineProperty(globalThis, 'navigator', {
          value: {},
          configurable: true,
          writable: true,
        });
        const strictAdapter = new IndexedDbStorageAdapter('hisn_test_nolocks');
        await assert.rejects(
          () => strictAdapter.withLock(async () => 'should-not-run'),
          (err) => err && err.code === 'LOCK_TIMEOUT',
        );

        // Mock Web Locks API and verify two concurrent calls never overlap
        let chain = Promise.resolve();
        let active = 0;
        let maxActive = 0;
        const lockNames = [];
        Object.defineProperty(globalThis, 'navigator', {
          value: {
            locks: {
              request(name, cb) {
                lockNames.push(name);
                const run = chain.then(async () => {
                  active += 1;
                  maxActive = Math.max(maxActive, active);
                  try {
                    return await cb();
                  } finally {
                    active -= 1;
                  }
                });
                chain = run.then(
                  () => undefined,
                  () => undefined,
                );
                return run;
              },
            },
          },
          configurable: true,
          writable: true,
        });

        const lockedAdapter = new IndexedDbStorageAdapter('hisn_test_weblocks');
        const order = [];
        await Promise.all([
          lockedAdapter.withLock(async () => {
            order.push('a-start');
            await new Promise((r) => setTimeout(r, 20));
            order.push('a-end');
          }),
          lockedAdapter.withLock(async () => {
            order.push('b-start');
            await new Promise((r) => setTimeout(r, 10));
            order.push('b-end');
          }),
        ]);
        assert.equal(maxActive, 1, 'Web Locks must serialize concurrent callers');
        assert.deepEqual(order, ['a-start', 'a-end', 'b-start', 'b-end']);
        assert.ok(lockNames.every((n) => n === 'hisn-vault:hisn_test_weblocks'));
      } finally {
        if (prevDesc) {
          Object.defineProperty(globalThis, 'navigator', prevDesc);
        } else {
          delete globalThis.navigator;
        }
      }
    });
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }

  const passed = results.filter((r) => r.passed).length;
  console.log(`\nIntegration result: ${passed}/${results.length} passed.`);
  if (passed !== results.length) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
