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

  // Track function and block-level range coverage across script entries (keyed by start:end offsets)
  const fnHits = new Map();
  const branchHits = new Map();
  for (const entry of scriptEntries) {
    for (const fn of entry.functions ?? []) {
      const fnRanges = fn.ranges ?? [];
      if (fnRanges.length === 0) continue;
      const rootRange = fnRanges[0];
      const fnKey = `${rootRange.startOffset}:${rootRange.endOffset}:${fn.functionName ?? ''}`;
      const prevFn = fnHits.get(fnKey) ?? 0;
      fnHits.set(fnKey, Math.max(prevFn, rootRange.count ?? 0));
      if (fn.isBlockCoverage) {
        for (const r of fnRanges) {
          const bKey = `${r.startOffset}:${r.endOffset}`;
          const prevB = branchHits.get(bKey) ?? 0;
          branchHits.set(bKey, Math.max(prevB, r.count ?? 0));
        }
      }
    }
  }
  const totalFunctions = fnHits.size;
  let coveredFunctions = 0;
  for (const count of fnHits.values()) if (count > 0) coveredFunctions++;
  const totalBranches = branchHits.size;
  let coveredBranches = 0;
  for (const count of branchHits.values()) if (count > 0) coveredBranches++;

  const pct = instrumentedLines === 0 ? 100 : (coveredLines / instrumentedLines) * 100;
  return {
    instrumentedLines,
    coveredLines,
    pct,
    coveredFunctions,
    totalFunctions,
    coveredBranches,
    totalBranches,
  };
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
    let totalCoveredFn = 0;
    let totalFn = 0;
    let totalCoveredBr = 0;
    let totalBr = 0;

    for (const [abs, entries] of [...byFile.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const source = await fs.readFile(abs, 'utf8');
      const stats = computeFileCoverage(source, entries);
      const rel = path.relative(DIST_CORE_DIR, abs).replace(/\\/g, '/');
      totalCovered += stats.coveredLines;
      totalInstrumented += stats.instrumentedLines;
      totalCoveredFn += stats.coveredFunctions;
      totalFn += stats.totalFunctions;
      totalCoveredBr += stats.coveredBranches;
      totalBr += stats.totalBranches;
      rows.push({
        file: rel,
        coveredLines: stats.coveredLines,
        instrumentedLines: stats.instrumentedLines,
        pct: Number(stats.pct.toFixed(1)),
        coveredFunctions: stats.coveredFunctions,
        totalFunctions: stats.totalFunctions,
        fnPct: Number((stats.totalFunctions === 0 ? 100 : (stats.coveredFunctions / stats.totalFunctions) * 100).toFixed(1)),
        coveredBranches: stats.coveredBranches,
        totalBranches: stats.totalBranches,
        brPct: Number((stats.totalBranches === 0 ? 100 : (stats.coveredBranches / stats.totalBranches) * 100).toFixed(1)),
      });
    }

    const overallPct = totalInstrumented === 0 ? 0 : (totalCovered / totalInstrumented) * 100;
    const overallFnPct = totalFn === 0 ? 0 : (totalCoveredFn / totalFn) * 100;
    const overallBrPct = totalBr === 0 ? 0 : (totalCoveredBr / totalBr) * 100;
    console.log('\n=== HISN Nested V8 Coverage (dist-lib/src/core) ===');
    console.log('File                                         Lines (Cov/Tot)     Fn %   V8-Blk %');
    console.log('--------------------------------------------------------------------------------');
    for (const r of rows) {
      console.log(
        `${r.file.padEnd(44)} ${String(r.coveredLines).padStart(5)}/${String(r.instrumentedLines).padEnd(5)} ${r.pct.toFixed(1).padStart(5)}%  ${r.fnPct.toFixed(1).padStart(5)}%     ${r.brPct.toFixed(1).padStart(5)}%`,
      );
    }
    console.log('--------------------------------------------------------------------------------');
    console.log(
      `${'TOTAL'.padEnd(44)} ${String(totalCovered).padStart(5)}/${String(totalInstrumented).padEnd(5)} ${overallPct.toFixed(1).padStart(5)}%  ${overallFnPct.toFixed(1).padStart(5)}%     ${overallBrPct.toFixed(1).padStart(5)}%`,
    );
    console.log(
      `Note: V8-Blk % measures V8 block-coverage ranges (approximate branch coverage, not AST c8/istanbul conditional-edge coverage).`,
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
        totalCoveredFunctions: totalCoveredFn,
        totalFunctions: totalFn,
        functionCoveragePct: Number(overallFnPct.toFixed(1)),
        totalCoveredV8BlockRanges: totalCoveredBr,
        totalV8BlockRanges: totalBr,
        v8BlockCoveragePct: Number(overallBrPct.toFixed(1)),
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
