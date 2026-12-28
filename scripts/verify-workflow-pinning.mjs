/**
 * Verify that every third-party GitHub Action is pinned to an immutable commit SHA.
 * Local actions (./...) are allowed; mutable tags and branches are rejected.
 */
import fs from 'node:fs/promises';
import path from 'node:path';

const root = '.github/workflows';
const actionRef = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*@([a-f0-9]{40})$/i;

async function walk(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...await walk(full));
    else if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) files.push(full);
  }
  return files;
}

let checked = 0;
const failures = [];
for (const file of await walk(root)) {
  const lines = (await fs.readFile(file, 'utf8')).split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    const match = lines[index].match(/^\s*uses:\s*([^\s#]+)/);
    if (!match) continue;
    const ref = match[1].replace(/^['"]|['"]$/g, '');
    if (ref.startsWith('./')) continue;
    checked++;
    if (!actionRef.test(ref)) failures.push(`${file}:${index + 1}: action is not pinned to a full 40-character commit SHA: ${ref}`);
  }
}
if (failures.length) {
  console.error('GitHub Actions pin verification FAILED:');
  for (const failure of failures) console.error(` - ${failure}`);
  process.exit(1);
}
console.log(`GitHub Actions pin verification PASSED (${checked} immutable action references).`);
