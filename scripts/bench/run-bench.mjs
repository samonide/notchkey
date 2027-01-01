#!/usr/bin/env node
// Deterministic, zero-browser micro-benchmark & artifact-footprint harness for notchkey.
// Usage:
//   node scripts/bench/run-bench.mjs [--items 1000] [--runs 20] [--json] [--md] [--out path]

import * as esbuild from 'esbuild';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { computePercentiles, formatBenchmarkReport } from './format-report.mjs';

const ROOT = path.resolve(import.meta.dirname, '..', '..');

const TRACKED_ARTIFACTS = [
  'background.js',
  'popup.js',
  'content-inline.js',
  'content-autosave.js',
  'notchkey_core.wasm',
  'psl.bin',
  'wordlist.bin',
];

function parseArgs(argv) {
  let items = 1000;
  let runs = 20;
  let mode = 'json';
  let outPath = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') mode = 'json';
    else if (arg === '--md') mode = 'md';
    else if (arg === '--items') items = Number.parseInt(argv[++i] ?? '', 10);
    else if (arg === '--runs') runs = Number.parseInt(argv[++i] ?? '', 10);
    else if (arg === '--out') outPath = argv[++i] ?? null;
    else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node scripts/bench/run-bench.mjs [--items 1000] [--runs 20] [--json] [--md] [--out path]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!Number.isInteger(items) || items < 1 || items > 50_000) {
    throw new Error('--items must be an integer between 1 and 50000');
  }
  if (!Number.isInteger(runs) || runs < 1 || runs > 500) {
    throw new Error('--runs must be an integer between 1 and 500');
  }
  return { items, runs, mode, outPath };
}

function readGitSha() {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: ROOT,
      encoding: 'utf8',
    }).trim();
  } catch {
    return 'unknown';
  }
}

function walkFiles(dir, base = dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, base, out);
    else if (entry.isFile()) out.push(path.relative(base, full));
  }
  return out;
}

function measureDistTarget(target) {
  const dir = path.join(ROOT, 'dist', target);
  if (!fs.existsSync(dir)) {
    return { available: false, files: [], totalRawBytes: 0, totalGzipBytes: 0 };
  }
  const files = [];
  for (const name of TRACKED_ARTIFACTS) {
    const full = path.join(dir, name);
    if (!fs.existsSync(full)) continue;
    const raw = fs.readFileSync(full);
    files.push({
      name,
      rawBytes: raw.byteLength,
      gzipBytes: zlib.gzipSync(raw, { level: 9 }).byteLength,
    });
  }
  let totalRawBytes = 0;
  let totalGzipBytes = 0;
  for (const rel of walkFiles(dir)) {
    const raw = fs.readFileSync(path.join(dir, rel));
    totalRawBytes += raw.byteLength;
    totalGzipBytes += zlib.gzipSync(raw, { level: 9 }).byteLength;
  }
  return { available: true, files, totalRawBytes, totalGzipBytes };
}

function findBinaryAsset(fileName) {
  const candidates = [
    path.join(ROOT, 'dist', 'chrome', fileName),
    path.join(ROOT, 'dist', 'firefox', fileName),
    path.join(ROOT, 'out', 'core', fileName),
    path.join(ROOT, 'out', fileName),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function mulberry32(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function buildSyntheticVault(count) {
  const rng = mulberry32(0x5eed2027);
  const nouns = ['northstar', 'beacon', 'harbor', 'atlas', 'meadow', 'ledger', 'canvas', 'cipher'];
  const coreItems = [];
  const healthEntries = [];
  const hygieneEntries = [];

  for (let i = 0; i < count; i++) {
    const noun = nouns[i % nouns.length];
    const host = i % 10 === 0 ? `app-${Math.floor(i / 10)}.example.test` : `${noun}-${i}.example.test`;
    const url = `https://${host}/login`;
    const username = `user${i % Math.max(1, Math.floor(count / 4))}@example.test`;
    const isWeak = i % 12 === 0;
    const isReused = i % 15 === 0;
    const password = isWeak
      ? `weak${i % 5}123`
      : isReused
        ? 'Reused!Demo#2027$Shared'
        : `Synth!Pass#${i}_${Math.floor(rng() * 1e6)}`;

    coreItems.push({
      id: `item-${i}`,
      type: 1,
      name: `${noun} service ${i}`,
      username,
      uris: [{ uri: url, match: 0 }],
      favorite: i % 17 === 0,
    });
    healthEntries.push({
      id: `item-${i}`,
      password,
      username,
      uris: [url],
      hasTotp: i % 3 === 0,
      passwordRevisionDate: i % 8 === 0 ? '2022-01-01T00:00:00Z' : '2026-10-01T00:00:00Z',
    });
    hygieneEntries.push({
      id: `item-${i}`,
      name: `${noun} service ${i}`,
      username,
      password,
      uris: [{ uri: url, match: 0 }],
      totp: i % 3 === 0 ? 'JBSWY3DPEHPK3PXP' : null,
    });
  }
  return { coreItems, healthEntries, hygieneEntries };
}

async function bundleCoreModules(tmpDir) {
  const entry = path.join(tmpDir, 'bench-entry.ts');
  const outFile = path.join(tmpDir, 'bench-bundle.mjs');
  const rootPosix = ROOT.replaceAll('\\', '/');
  fs.writeFileSync(
    entry,
    [
      `export { CoreEngine } from '${rootPosix}/src/core/engine.js';`,
      `export { GeneratorEngine } from '${rootPosix}/src/core/generator.js';`,
      `export { auditVaultHealth } from '${rootPosix}/src/core/health.js';`,
      `export { findDuplicateLogins } from '${rootPosix}/src/core/hygiene.js';`,
    ].join('\n') + '\n',
  );
  await esbuild.build({
    entryPoints: [entry],
    outfile: outFile,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    logLevel: 'silent',
  });
  return import(pathToFileURL(outFile).href);
}

async function measureAsync(runs, fn) {
  const samples = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    await fn(i);
    samples.push(performance.now() - t0);
  }
  return computePercentiles(samples);
}

function measureSync(runs, fn) {
  const samples = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn(i);
    samples.push(performance.now() - t0);
  }
  return computePercentiles(samples);
}

async function main() {
  const { items, runs, mode, outPath } = parseArgs(process.argv.slice(2));
  const bundle = {
    chrome: measureDistTarget('chrome'),
    firefox: measureDistTarget('firefox'),
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notchkey-bench-'));
  const latencies = [];
  let memory = null;

  try {
    const mods = await bundleCoreModules(tmpDir);
    const { coreItems, healthEntries, hygieneEntries } = buildSyntheticVault(items);

    const wasmPath = findBinaryAsset('notchkey_core.wasm');
    const pslPath = findBinaryAsset('psl.bin');
    const wlPath = findBinaryAsset('wordlist.bin');

    const baseMem = process.memoryUsage();
    let peakRss = baseMem.rss;
    let peakHeap = baseMem.heapUsed;
    const sampleMem = () => {
      const m = process.memoryUsage();
      if (m.rss > peakRss) peakRss = m.rss;
      if (m.heapUsed > peakHeap) peakHeap = m.heapUsed;
    };

    if (wasmPath && pslPath) {
      const wasmBytes = fs.readFileSync(wasmPath);
      const pslBytes = new Uint8Array(fs.readFileSync(pslPath));

      const coldInitStats = await measureAsync(runs, async () => {
        const eng = await mods.CoreEngine.create(wasmBytes, pslBytes);
        eng.buildIndex(coreItems);
        sampleMem();
        eng.wipe();
      });
      latencies.push({ key: 'wasm_cold_init', label: `WASM cold init + index (${items} items)`, stats: coldInitStats });

      const engine = await mods.CoreEngine.create(wasmBytes, pslBytes);
      engine.buildIndex(coreItems);
      sampleMem();

      const siteStats = measureSync(runs, (i) => {
        const idx = i % Math.max(1, Math.floor(items / 10));
        engine.query(`https://app-${idx}.example.test/login`, '', { pageOnly: true });
      });
      latencies.push({ key: 'wasm_site_match', label: `Site-match query (${items} items)`, stats: siteStats });

      const searchStats = measureSync(runs, () => {
        engine.query(null, 'northstar', {});
      });
      sampleMem();
      latencies.push({ key: 'wasm_search', label: `Live search query (${items} items)`, stats: searchStats });
      engine.wipe();
    }

    if (wasmPath && wlPath) {
      const wasmBytes = fs.readFileSync(wasmPath);
      const wlBytes = new Uint8Array(fs.readFileSync(wlPath));
      const gen = await mods.GeneratorEngine.create(wasmBytes, wlBytes);

      const randStats = measureSync(runs, () => {
        gen.generate({ kind: 'random', length: 20, lower: true, caps: true, num: true, sym: true });
      });
      latencies.push({ key: 'gen_random', label: 'Password generation (20 chars)', stats: randStats });

      const wordStats = measureSync(runs, () => {
        gen.generate({ kind: 'words', words: 5, caps: true, num: true });
      });
      latencies.push({ key: 'gen_words', label: 'Word-phrase generation (5 words)', stats: wordStats });
      gen.wipe();
    }

    const healthStats = measureSync(runs, () => {
      mods.auditVaultHealth(healthEntries);
    });
    latencies.push({ key: 'health_audit', label: `Health audit (${items} logins)`, stats: healthStats });

    const hygieneStats = measureSync(runs, () => {
      mods.findDuplicateLogins(hygieneEntries);
    });
    sampleMem();
    latencies.push({ key: 'hygiene_duplicates', label: `Duplicate hygiene scan (${items} logins)`, stats: hygieneStats });

    memory = {
      baselineRssBytes: baseMem.rss,
      peakRssBytes: peakRss,
      deltaRssBytes: Math.max(0, peakRss - baseMem.rss),
      baselineHeapUsedBytes: baseMem.heapUsed,
      peakHeapUsedBytes: peakHeap,
      deltaHeapUsedBytes: Math.max(0, peakHeap - baseMem.heapUsed),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const report = {
    version: 1,
    timestamp: new Date().toISOString(),
    env: {
      platform: os.platform(),
      arch: os.arch(),
      release: os.release(),
      nodeVersion: process.version,
      gitSha: readGitSha(),
    },
    config: { items, runs },
    bundle,
    latencies,
    memory,
  };

  const output = mode === 'md' ? formatBenchmarkReport(report) : JSON.stringify(report, null, 2) + '\n';
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, output);
  }
  process.stdout.write(output);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
