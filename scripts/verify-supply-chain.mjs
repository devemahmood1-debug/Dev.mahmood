/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Supply chain verification script for `hisn-auth`:
 * - Verifies package.json exports, bin, and LICENSE exist on disk after `build:lib`.
 * - Verifies dist-lib contains no unexpected stray files outside compiled `src/core` + `cli.js`.
 * - Checks runtime dependency licenses against an explicit permissive allowlist.
 * - Performs lightweight static secret scanning across source/tests/scripts.
 * - Generates a CycloneDX 1.5 JSON SBOM when `--sbom <file>` is supplied.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

const ALLOWED_LICENSES = new Set(['MIT', 'ISC', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'CC0-1.0']);

const SECRET_PATTERNS = [
  { name: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: 'PEM Private Key Body', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{20,}/g },
];

async function walk(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      files.push(...(await walk(full)));
    } else if (e.isFile()) {
      files.push(full);
    }
  }
  return files;
}

const sbomArgIdx = process.argv.indexOf('--sbom');
const sbomOut = sbomArgIdx !== -1 ? process.argv[sbomArgIdx + 1] : null;

const pkg = JSON.parse(await fs.readFile('package.json', 'utf8'));
const failures = [];

// 1. Package metadata & built export verification
for (const reqFile of ['LICENSE', 'README.md', 'SECURITY.md']) {
  try {
    await fs.access(reqFile);
  } catch {
    failures.push(`Missing required file: ${reqFile}`);
  }
}

const targetsToCheck = [];
if (pkg.bin && typeof pkg.bin === 'object') {
  targetsToCheck.push(...Object.values(pkg.bin));
}
if (pkg.exports && typeof pkg.exports === 'object') {
  for (const entry of Object.values(pkg.exports)) {
    if (typeof entry === 'string') targetsToCheck.push(entry);
    else if (entry && typeof entry === 'object') targetsToCheck.push(...Object.values(entry));
  }
}
for (const rel of targetsToCheck) {
  try {
    await fs.access(rel);
  } catch {
    failures.push(`Declared export/bin missing on disk: ${rel}`);
  }
}

// 2. Verify dist-lib only contains expected JS/DTS outputs
try {
  const distFiles = await walk('dist-lib');
  for (const f of distFiles) {
    const rel = f.replace(/\\/g, '/');
    const ok =
      rel === 'dist-lib/cli.js' ||
      rel === 'dist-lib/cli.d.ts' ||
      (rel.startsWith('dist-lib/src/core/') && (rel.endsWith('.js') || rel.endsWith('.d.ts')));
    if (!ok) {
      failures.push(`Unexpected file in dist-lib: ${rel}`);
    }
  }
  if (distFiles.length === 0) {
    failures.push('dist-lib is empty — run npm run build:lib first.');
  }
} catch {
  failures.push('dist-lib directory missing — run npm run build:lib first.');
}

// 3. Dependency license audit + CycloneDX 1.5 SBOM components
const components = [];
for (const [depName, declaredRange] of Object.entries(pkg.dependencies ?? {})) {
  const depPkgPath = path.join('node_modules', depName, 'package.json');
  try {
    const depPkg = JSON.parse(await fs.readFile(depPkgPath, 'utf8'));
    const lic = typeof depPkg.license === 'string' ? depPkg.license : 'UNKNOWN';
    if (!ALLOWED_LICENSES.has(lic)) {
      failures.push(`Disallowed or unknown runtime license for ${depName}: ${lic}`);
    }
    components.push({
      type: 'library',
      name: depName,
      version: depPkg.version ?? String(declaredRange),
      purl: `pkg:npm/${encodeURIComponent(depName)}@${depPkg.version ?? ''}`,
      licenses: [{ license: { id: lic } }],
    });
  } catch {
    failures.push(`Unable to read installed dependency metadata: ${depName}`);
  }
}

// 4. Static secret scan across source/tests/scripts
const scanRoots = ['src', 'cli.ts', 'tests', 'scripts'];
const scanFiles = [];
for (const r of scanRoots) {
  const st = await fs.stat(r).catch(() => null);
  if (!st) continue;
  if (st.isDirectory()) scanFiles.push(...(await walk(r)));
  else if (st.isFile()) scanFiles.push(r);
}
for (const f of scanFiles) {
  const content = await fs.readFile(f, 'utf8');
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    if (pat.regex.test(content)) {
      failures.push(`Potential secret pattern (${pat.name}) matched in ${f}`);
    }
  }
}

// 5. Compute SHA-256 digest of dist-lib/cli.js + dist-lib/src/core/index.js
const hashes = {};
for (const art of ['dist-lib/cli.js', 'dist-lib/src/core/index.js', 'dist-lib/src/core/node-storage.js']) {
  try {
    const buf = await fs.readFile(art);
    hashes[art] = crypto.createHash('sha256').update(buf).digest('hex');
  } catch {
    // Already reported above
  }
}

if (sbomOut) {
  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      component: {
        type: 'library',
        name: pkg.name,
        version: pkg.version,
        licenses: [{ license: { id: pkg.license ?? 'UNKNOWN' } }],
      },
    },
    components,
  };
  await fs.mkdir(path.dirname(path.resolve(sbomOut)), { recursive: true });
  await fs.writeFile(sbomOut, JSON.stringify(sbom, null, 2) + '\n', 'utf8');
  console.log(`SBOM written: ${sbomOut} (${components.length} runtime dependencies)`);
}

if (failures.length > 0) {
  console.error('Supply chain verification FAILED:');
  for (const msg of failures) console.error(`  - ${msg}`);
  process.exit(1);
}

console.log(`Supply chain verification PASSED (${components.length} runtime deps, ${scanFiles.length} files scanned).`);
for (const [k, v] of Object.entries(hashes)) {
  console.log(`  sha256 ${k}: ${v}`);
}
