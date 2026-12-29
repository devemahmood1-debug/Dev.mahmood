/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Verifies that `dist-lib/` matches a fresh deterministic TypeScript build
 * (`tsc -p tsconfig.lib.json`) byte-for-byte across all emitted files.
 *
 * Usage: node scripts/verify-dist-parity.mjs
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const rootDir = process.cwd();
const committedDist = path.join(rootDir, 'dist-lib');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hisn-dist-parity-'));
const rebuiltDist = path.join(tmpDir, 'dist-lib');

function hashDirectory(dir) {
  const map = new Map();
  if (!fs.existsSync(dir)) return map;
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(dir, full).split(path.sep).join('/');
        const hash = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
        map.set(rel, hash);
      }
    }
  };
  walk(dir);
  return map;
}

try {
  if (!fs.existsSync(committedDist)) {
    throw new Error('dist-lib directory does not exist. Run `npm run build:lib` first.');
  }

  const tscBin = path.join(rootDir, 'node_modules', 'typescript', 'bin', 'tsc');
  if (!fs.existsSync(tscBin)) {
    throw new Error('Local TypeScript compiler not found at node_modules/typescript/bin/tsc.');
  }

  execFileSync(process.execPath, [tscBin, '-p', 'tsconfig.lib.json', '--outDir', rebuiltDist], {
    cwd: rootDir,
    stdio: 'pipe',
  });

  const before = hashDirectory(committedDist);
  const after = hashDirectory(rebuiltDist);

  const missing = [];
  const extra = [];
  const mismatched = [];

  for (const [rel, hash] of after.entries()) {
    if (!before.has(rel)) {
      missing.push(rel);
    } else if (before.get(rel) !== hash) {
      mismatched.push(rel);
    }
  }
  for (const rel of before.keys()) {
    if (!after.has(rel)) {
      extra.push(rel);
    }
  }

  if (missing.length > 0 || extra.length > 0 || mismatched.length > 0) {
    console.error('[verify-dist-parity] FAIL: dist-lib does not match fresh TypeScript output.');
    if (missing.length) console.error('  Missing from dist-lib:', missing);
    if (extra.length) console.error('  Extra in dist-lib:', extra);
    if (mismatched.length) {
      console.error('  Content mismatch:', mismatched);
      // Print a unified diff on strict parity failures to make generated-artifact drift diagnosable.
      for (const rel of mismatched) {
        try {
          const output = execFileSync('diff', ['-u', path.join(committedDist, rel), path.join(rebuiltDist, rel)], {
            encoding: 'utf8',
            maxBuffer: 8 * 1024 * 1024,
          });
          if (output) console.error(output);
        } catch (diffError) {
          const diffOutput = diffError && typeof diffError === 'object' && 'stdout' in diffError
            ? String(diffError.stdout ?? '')
            : '';
          console.error(diffOutput || '  Unable to produce a unified diff on this host.');
        }
      }
    }
    process.exitCode = 1;
  } else {
    console.log(`[verify-dist-parity] PASS: ${after.size} files in dist-lib match fresh tsc build byte-for-byte.`);
  }
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
