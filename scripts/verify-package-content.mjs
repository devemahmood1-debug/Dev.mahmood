#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * Verify the actual npm pack manifest, not merely package.json's files allowlist.
 * This prevents README links and public API/migration documentation from being
 * omitted from the published archive by npm packaging rules.
 */
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';

const REQUIRED_FILES = [
  'package.json',
  'LICENSE',
  'README.md',
  'CHANGELOG.md',
  'SECURITY.md',
  'docs/MIGRATION_GUIDE.md',
  'docs/API_AND_MIGRATION.md',
  'dist-lib/cli.js',
  'dist-lib/src/core/index.js',
  'dist-lib/src/core/index.d.ts',
  'dist-lib/src/core/node-storage.js',
];

const output = execFileSync('npm', ['pack', '--dry-run', '--json'], {
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'inherit'],
  maxBuffer: 16 * 1024 * 1024,
});
let result;
try {
  result = JSON.parse(output);
} catch {
  console.error('[verify-package-content] npm pack did not return valid JSON.');
  process.exit(1);
}
if (!Array.isArray(result) || !result[0] || !Array.isArray(result[0].files)) {
  console.error('[verify-package-content] Unexpected npm pack manifest structure.');
  process.exit(1);
}

const packaged = new Set(
  result[0].files
    .filter((entry) => typeof entry?.path === 'string')
    .map((entry) => entry.path.replace(/\\/g, '/')),
);
const packageJson = JSON.parse(await readFile('package.json', 'utf8'));
const declaredTargets = new Set();
const invalidTargets = [];
const collectTargets = (value, label) => {
  if (typeof value === 'string') {
    if (!value.startsWith('./') || value.includes('*')) {
      invalidTargets.push(`${label}: ${value}`);
      return;
    }
    declaredTargets.add(value.slice(2));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectTargets(item, label);
    return;
  }
  if (value && typeof value === 'object') {
    for (const item of Object.values(value)) collectTargets(item, label);
  }
};
collectTargets(packageJson.exports ?? {}, 'exports');
collectTargets(packageJson.bin ?? {}, 'bin');
const missingDeclaredTargets = [...declaredTargets].filter((file) => !packaged.has(file));
const missing = [
  ...REQUIRED_FILES.filter((file) => !packaged.has(file)),
  ...missingDeclaredTargets.filter((file) => !REQUIRED_FILES.includes(file)),
];
const forbidden = [...packaged].filter((file) =>
  /(?:^|\/)(?:tests?|node_modules|\.git|\.hisn-vault|secrets|coverage|\.github|scripts)(?:\/|$)/i.test(file) ||
  /(?:^|\/)\.env(?:\.|$)/i.test(file) ||
  /\.(?:pem|key|p8|ppk|p12|pfx|jks|keystore|der|crt|cer|asc|gpg|sqlite|db|bak|backup|tmp)$/i.test(file),
);

if (missing.length || forbidden.length)

if (missing.length || forbidden.length || invalidTargets.length) {
  console.error('[verify-package-content] FAILED');
  if (missing.length) console.error('Missing required package files or declared export/bin targets:', missing);
  if (invalidTargets.length) console.error('Invalid or unsupported package export/bin targets:', invalidTargets);
  if (forbidden.length) console.error('Forbidden files in package archive:', forbidden);
  process.exit(1);
}

console.log(
  `[verify-package-content] PASS: ${packaged.size} package files; all ${REQUIRED_FILES.length} required public files are present.`,
);
