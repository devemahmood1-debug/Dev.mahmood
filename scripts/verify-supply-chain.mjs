/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Supply chain verification script for `hisn-auth`:
 * - Verifies package.json exports, bin, LICENSE, and published file list hygiene.
 * - Verifies dist-lib contains no unexpected stray files outside compiled `src/core` + `cli.js`.
 * - Walks DIRECT and TRANSITIVE runtime dependencies to audit licenses against an explicit allowlist.
 * - Performs lightweight static secret scanning across source/tests/scripts/examples.
 * - Generates a CycloneDX 1.5 JSON SBOM covering direct + transitive runtime dependencies when `--sbom <file>` is supplied.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const ALLOWED_LICENSES = new Set(['MIT', 'ISC', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'CC0-1.0']);
const FORBIDDEN_PACK_PATTERNS = [/^\.env/i, /^\.hisn-vault/i, /\.pem$/i, /\.key$/i, /^tests\//i, /^node_modules\//i];

const SECRET_PATTERNS = [
  { name: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g },
  { name: 'GitHub Fine-Grained Token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: 'npm Automation/Access Token', regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: 'Cloudflare API Token', regex: /\bcf_[A-Za-z0-9_-]{32,}\b/g },
  { name: 'GCP Service Account Key JSON', regex: /"type"\s*:\s*"service_account"[\s\S]{0,400}"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----/g },
  { name: 'PEM Private Key Body', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----\r?\n[A-Za-z0-9+/=]{20,}/g },
];

const EXCLUDED_SCAN_DIRS = new Set(['node_modules', 'dist', 'dist-lib', '.git', '.hisn-vault']);
const BINARY_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.woff', '.woff2', '.ttf', '.wasm', '.tgz', '.zip']);

function formatNpmPurl(name, version) {
  const safeName = String(name ?? 'unknown');
  const encoded = safeName.startsWith('@')
    ? `%40${encodeURIComponent(safeName.slice(1).split('/')[0])}/${encodeURIComponent(safeName.split('/').slice(1).join('/'))}`
    : encodeURIComponent(safeName);
  return `pkg:npm/${encoded}@${encodeURIComponent(String(version ?? ''))}`;
}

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
const runSecretSelfTest = process.argv.includes('--self-test-secrets');

if (runSecretSelfTest) {
  const syntheticCases = [
    { name: 'AWS Access Key', sample: 'AK' + 'IA' + '0123456789ABCDEF' },
    { name: 'GitHub Token', sample: 'gh' + 'p_' + 'a'.repeat(36) },
    { name: 'GitHub Fine-Grained Token', sample: 'github' + '_pat_' + 'b'.repeat(24) },
    { name: 'Google API Key', sample: 'AI' + 'za' + 'C'.repeat(35) },
    { name: 'Slack Token', sample: 'xo' + 'xb-' + '1234567890-abcdef' },
    { name: 'npm Automation/Access Token', sample: 'np' + 'm_' + 'd'.repeat(36) },
    { name: 'Cloudflare API Token', sample: 'cf' + '_' + 'e'.repeat(32) },
    {
      name: 'GCP Service Account Key JSON',
      sample: '{"type":"service_account","private_key":"-----BEGIN ' + 'PRIVATE KEY-----\\nFAKE"}',
    },
    {
      name: 'PEM Private Key Body',
      sample: '-----BEGIN ' + 'PRIVATE KEY-----\n' + 'M'.repeat(28),
    },
  ];
  const missed = [];
  for (const tc of syntheticCases) {
    const pat = SECRET_PATTERNS.find((p) => p.name === tc.name);
    if (!pat) {
      missed.push(`Missing pattern: ${tc.name}`);
      continue;
    }
    pat.regex.lastIndex = 0;
    if (!pat.regex.test(tc.sample)) {
      missed.push(`Pattern failed to match synthetic dummy: ${tc.name}`);
    }
  }
  if (missed.length > 0) {
    console.error('Secret scanner self-test FAILED:', missed.join('; '));
    process.exit(1);
  }
  console.log(`Secret scanner synthetic self-test PASSED (${syntheticCases.length}/${syntheticCases.length} patterns triggered; zero real secrets printed).`);
}

const pkg = JSON.parse(await fs.readFile('package.json', 'utf8'));
const failures = [];

// 1. Package metadata, files allowlist hygiene & built export verification
for (const reqFile of ['LICENSE', 'README.md', 'CHANGELOG.md', 'SECURITY.md', 'docs/MIGRATION_GUIDE.md', 'docs/API_AND_MIGRATION.md']) {
  try {
    await fs.access(reqFile);
  } catch {
    failures.push(`Missing required file: ${reqFile}`);
  }
}

for (const entry of pkg.files ?? []) {
  if (FORBIDDEN_PACK_PATTERNS.some((re) => re.test(String(entry)))) {
    failures.push(`Forbidden pattern in package.json "files": ${entry}`);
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

// Ensure core runtime dependencies contain NO UI/build packages
for (const uiPkg of ['react', 'react-dom', 'vite', 'tailwindcss', '@tailwindcss/vite', '@vitejs/plugin-react', 'lucide-react']) {
  if (pkg.dependencies && Object.hasOwn(pkg.dependencies, uiPkg)) {
    failures.push(`UI/build package "${uiPkg}" must NOT be in runtime dependencies (move to devDependencies).`);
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

// 3. Recursive DIRECT + TRANSITIVE runtime dependency license audit + CycloneDX 1.5 SBOM with full dependency graph
const rootBomRef = formatNpmPurl(pkg.name, pkg.version);
const visited = new Map(); // name@version -> bomRef
const resolvedByParent = new Map(); // parentBomRef -> Set<childBomRef>
resolvedByParent.set(rootBomRef, new Set());
const components = [];
const queue = Object.keys(pkg.dependencies ?? {}).map((name) => ({
  name,
  fromPath: path.resolve('package.json'),
  parentRef: rootBomRef,
  direct: true,
}));

while (queue.length > 0) {
  const item = queue.shift();
  const resolver = createRequire(item.fromPath);
  let depPkgPath;
  try {
    depPkgPath = resolver.resolve(`${item.name}/package.json`);
  } catch {
    const fallback = path.join('node_modules', item.name, 'package.json');
    try {
      await fs.access(fallback);
      depPkgPath = path.resolve(fallback);
    } catch {
      failures.push(`Unable to locate installed runtime dependency: ${item.name}`);
      continue;
    }
  }
  let depPkg;
  try {
    depPkg = JSON.parse(await fs.readFile(depPkgPath, 'utf8'));
  } catch {
    failures.push(`Unable to parse package.json for dependency: ${item.name}`);
    continue;
  }
  const depName = depPkg.name ?? item.name;
  const depVersion = depPkg.version ?? 'unknown';
  const key = `${depName}@${depVersion}`;
  const purl = formatNpmPurl(depName, depVersion);

  if (!resolvedByParent.has(item.parentRef)) {
    resolvedByParent.set(item.parentRef, new Set());
  }
  resolvedByParent.get(item.parentRef).add(purl);

  if (visited.has(key)) continue;
  visited.set(key, purl);
  if (!resolvedByParent.has(purl)) resolvedByParent.set(purl, new Set());

  const lic = typeof depPkg.license === 'string' ? depPkg.license : 'UNKNOWN';
  if (!ALLOWED_LICENSES.has(lic)) {
    failures.push(`Disallowed or unknown runtime license for ${key} (${item.direct ? 'direct' : 'transitive'}): ${lic}`);
  }
  components.push({
    type: 'library',
    'bom-ref': purl,
    name: depName,
    version: depVersion,
    scope: 'required',
    purl,
    licenses: [{ license: { id: lic } }],
    properties: [{ name: 'hisn:dependencyDepth', value: item.direct ? 'direct' : 'transitive' }],
  });

  for (const child of Object.keys(depPkg.dependencies ?? {})) {
    queue.push({ name: child, fromPath: depPkgPath, parentRef: purl, direct: false });
  }
}

const dependencyGraph = [...resolvedByParent.entries()]
  .sort((a, b) => a[0].localeCompare(b[0]))
  .map(([ref, children]) => ({
    ref,
    dependsOn: [...children].sort(),
  }));

// 4. Static secret scan across repository text files (excluding generated/vendor dirs & binaries).
// NOTE: Regex scanning is defense-in-depth only and is NOT a substitute for Gitleaks/TruffleHog + full git-history scanning.
async function walkRepoForScan(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const e of entries) {
    if (EXCLUDED_SCAN_DIRS.has(e.name)) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      files.push(...(await walkRepoForScan(full)));
    } else if (e.isFile()) {
      const ext = path.extname(e.name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext) || e.name === 'bun.lock' || e.name === 'package-lock.json') continue;
      files.push(full);
    }
  }
  return files;
}
const scanFiles = await walkRepoForScan('.');
for (const f of scanFiles) {
  const st = await fs.stat(f).catch(() => null);
  if (!st || st.size > 2 * 1024 * 1024) continue;
  const content = await fs.readFile(f, 'utf8');
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    if (pat.regex.test(content)) {
      failures.push(`Potential secret pattern (${pat.name}) matched in ${f}`);
    }
  }
}

// 5. Compute SHA-256 digest of published runtime entry points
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
        'bom-ref': rootBomRef,
        name: pkg.name,
        version: pkg.version,
        purl: rootBomRef,
        licenses: [{ license: { id: pkg.license ?? 'UNKNOWN' } }],
      },
    },
    components,
    dependencies: dependencyGraph,
  };
  await fs.mkdir(path.dirname(path.resolve(sbomOut)), { recursive: true });
  await fs.writeFile(sbomOut, JSON.stringify(sbom, null, 2) + '\n', 'utf8');
  console.log(`SBOM written: ${sbomOut} (${components.length} direct+transitive runtime dependencies, ${dependencyGraph.length} dependency graph nodes)`);
}

if (failures.length > 0) {
  console.error('Supply chain verification FAILED:');
  for (const msg of failures) console.error(`  - ${msg}`);
  process.exit(1);
}

const directCount = components.filter((c) => c.properties[0].value === 'direct').length;
const transitiveCount = components.length - directCount;
console.log(
  `Supply chain verification PASSED (${directCount} direct + ${transitiveCount} transitive runtime deps, ${scanFiles.length} files scanned).`,
);
for (const [k, v] of Object.entries(hashes)) {
  console.log(`  sha256 ${k}: ${v}`);
}
