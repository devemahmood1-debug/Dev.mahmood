/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { randomBytes, bytesToHex } from './crypto.ts';
import { HisnError, StorageAdapter, VaultState } from './types.ts';

/**
 * Node.js atomic filesystem storage adapter with strict permissions (0700 dir / 0600 file),
 * fsync durability, and path-confinement validation.
 */
export class FileStorageAdapter implements StorageAdapter {
  public readonly filePath: string;
  private readonly baseDir: string;

  constructor(targetPath: string, allowedBaseDir: string = process.cwd()) {
    if (typeof targetPath !== 'string' || targetPath.includes('\0') || targetPath.trim() === '') {
      throw new HisnError('INVALID_INPUT', 'مسار ملف الخزنة غير صالح.');
    }
    const base = path.resolve(allowedBaseDir);
    const resolved = path.resolve(base, targetPath);
    if (resolved !== base && !resolved.startsWith(base + path.sep)) {
      throw new HisnError('INVALID_INPUT', 'مسار ملف الخزنة يجب أن يبقى داخل المجلد المسموح به.');
    }
    this.baseDir = base;
    this.filePath = resolved;
  }

  getAllowedBaseDir(): string {
    return this.baseDir;
  }

  async read(): Promise<VaultState | null> {
    try {
      const raw = await fs.readFile(this.filePath, 'utf8');
      const parsed = JSON.parse(raw) as VaultState;
      if (!parsed || parsed.schema !== 'hisn-vault/v1') {
        throw new HisnError('CRYPTO_INTEGRITY', 'ملف الخزنة تالف أو غير متوافق.');
      }
      return parsed;
    } catch (err) {
      const nodeErr = err as NodeJS.ErrnoException;
      if (nodeErr && nodeErr.code === 'ENOENT') {
        return null;
      }
      if (err instanceof HisnError) throw err;
      throw new HisnError('CRYPTO_INTEGRITY', 'تعذر قراءة ملف الخزنة المحلي.');
    }
  }

  async write(state: VaultState): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      await fs.chmod(dir, 0o700);
    } catch {
      // Ignored on filesystems without POSIX chmod (e.g. Windows)
    }

    const tmpName = `.${path.basename(this.filePath)}.${bytesToHex(randomBytes(6))}.tmp`;
    const tmpPath = path.join(dir, tmpName);
    const payload = JSON.stringify(state, null, 2);

    const handle = await fs.open(tmpPath, 'w', 0o600);
    try {
      await handle.writeFile(payload, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }

    await fs.rename(tmpPath, this.filePath);
    try {
      await fs.chmod(this.filePath, 0o600);
    } catch {
      // Ignored on non-POSIX filesystems
    }
  }

  async clear(): Promise<void> {
    try {
      await fs.unlink(this.filePath);
    } catch (err) {
      const nodeErr = err as NodeJS.ErrnoException;
      if (!nodeErr || nodeErr.code !== 'ENOENT') throw err;
    }
  }
}
