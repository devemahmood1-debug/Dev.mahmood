#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN — Zero-dependency Honest Nested V8 Line Coverage Reporter.
 * Runs all test suites under `NODE_V8_COVERAGE` and applies a widest-first
 * nested range overlay per file so unexecuted inner branches inside executed
 * modules are accurately reported as uncovered.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIST_CORE_DIR = path.join(ROOT, 'dist-lib', 'src', 'core');

const SUITES = [
  ['selftest', ['dist-lib/cli.js', 'selftest']],
  ['vectors', ['tests/vectors.mjs']],
  ['integration', ['tests/integration.mjs']],
  ['adversarial', ['tests/adversarial.mjs']],
  ['fuzz', ['tests/fuzz.mjs']],
];

function buildLineStarts(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function computeFileCoverage(source, scriptEntries) {
  const len = source.length;
  const mergedHits = new Int32Array(len);
  mergedHits.fill(-1); // -1 = not covered by any emitted range
  const entryHits = new Int32Array(len);

  // Compute widest-first nested range overlay PER script entry, then take max across suites
  // so a count:0 range from a suite that didn't call a helper never erases a hit from another suite.
  for (const entry of scriptEntries) {
    entryHits.fill(-1);
    const ranges = [];
    for (const fn of entry.functions ?? []) {
      for (const r of fn.ranges ?? []) {
        const start = Math.max(0, Math.min(len, r.startOffset));
        const end = Math.max(start, Math.min(len, r.endOffset));
        if (end > start) {
          ranges.push({ start, end, span: end - start, count: r.count });
        }
      }
    }
    ranges.sort((a, b) => b.span - a.span || b.count - a.count);
    for (const r of ranges) {
      entryHits.fill(r.count, r.start, r.end);
    }
    for (let i = 0; i < len; i++) {
      if (entryHits[i] > mergedHits[i]) {
        mergedHits[i] = entryHits[i];
      }
    }
  }
  const hitCount = mergedHits;

  const starts = buildLineStarts(source);
  let instrumentedLines = 0;
  let coveredLines = 0;

  for (let i = 0; i < starts.length; i++) {
    const lineStart = starts[i];
    const lineEnd = i + 1 < starts.length ? starts[i + 1] - 1 : len;
    const text = source.slice(lineStart, lineEnd).trim();
    if (!text || text.startsWith('//') || text.startsWith('/*') || text.startsWith('*') || text === '}') {
      continue;
    }
    let hasRange = false;
    let isHit = false;
    for (let pos = lineStart; pos < lineEnd; pos++) {
      const c = hitCount[pos];
      if (c >= 0) {
        hasRange = true;
        if (c > 0) {
          isHit = true;
          break;
        }
      }
    }
    if (hasRange) {
      instrumentedLines++;
      if (isHit) coveredLines++;
    }
  }

  const pct = instrumentedLines === 0 ? 100 : (coveredLines / instrumentedLines) * 100;
  return { instrumentedLines, coveredLines, pct };
}

async function main() {
  const outIdx = process.argv.indexOf('--out');
  const outPath = outIdx >= 0 ? process.argv[outIdx + 1] : null;
  const covDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hisn-cov-'));

  try {
    for (const [label, args] of SUITES) {
      const res = spawnSync(process.execPath, args, {
        cwd: ROOT,
        env: { ...process.env, NODE_V8_COVERAGE: covDir },
        stdio: 'inherit',
      });
      if (res.status !== 0) {
        console.error(`\n[coverage] Suite '${label}' failed with exit code ${res.status}.`);
        process.exitCode = res.status ?? 1;
        return;
      }
    }

    const byFile = new Map();
    const files = (await fs.readdir(covDir)).filter((f) => f.endsWith('.json'));
    for (const f of files) {
      const data = JSON.parse(await fs.readFile(path.join(covDir, f), 'utf8'));
      for (const script of data.result ?? []) {
        if (!script.url?.startsWith('file://')) continue;
        const abs = path.resolve(fileURLToPath(script.url));
        if (!abs.startsWith(DIST_CORE_DIR + path.sep)) continue;
        if (!abs.endsWith('.js')) continue;
        if (!byFile.has(abs)) byFile.set(abs, []);
        byFile.get(abs).push(script);
      }
    }

    const rows = [];
    let totalCovered = 0;
    let totalInstrumented = 0;

    for (const [abs, entries] of [...byFile.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const source = await fs.readFile(abs, 'utf8');
      const { instrumentedLines, coveredLines, pct } = computeFileCoverage(source, entries);
      const rel = path.relative(DIST_CORE_DIR, abs).replace(/\\/g, '/');
      totalCovered += coveredLines;
      totalInstrumented += instrumentedLines;
      rows.push({ file: rel, coveredLines, instrumentedLines, pct: Number(pct.toFixed(1)) });
    }

    const overallPct = totalInstrumented === 0 ? 0 : (totalCovered / totalInstrumented) * 100;
    console.log('\n=== HISN Nested V8 Line Coverage (dist-lib/src/core) ===');
    console.log('File                                         Covered / Total    Line %');
    console.log('------------------------------------------------------------------------');
    for (const r of rows) {
      console.log(
        `${r.file.padEnd(44)} ${String(r.coveredLines).padStart(5)} / ${String(r.instrumentedLines).padEnd(5)}   ${r.pct.toFixed(1).padStart(5)}%`,
      );
    }
    console.log('------------------------------------------------------------------------');
    console.log(
      `${'TOTAL'.padEnd(44)} ${String(totalCovered).padStart(5)} / ${String(totalInstrumented).padEnd(5)}   ${overallPct.toFixed(1).padStart(5)}%`,
    );

    if (outPath) {
      const report = {
        method: 'node-v8-coverage-widest-first-nested-overlay',
        nodeVersion: process.version,
        platform: `${process.platform}/${process.arch}`,
        suites: SUITES.map(([name]) => name),
        totalCovered,
        totalInstrumented,
        lineCoveragePct: Number(overallPct.toFixed(1)),
        files: rows,
      };
      await fs.writeFile(path.resolve(ROOT, outPath), JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(`\nWrote coverage JSON summary to ${outPath}`);
    }
  } finally {
    await fs.rm(covDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
