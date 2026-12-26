import * as esbuild from 'esbuild';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const TEST_DIR = path.join(ROOT, 'tests');
const OUT_DIR = path.join(ROOT, 'out', 'tests');

fs.rmSync(OUT_DIR, { recursive: true, force: true });
fs.mkdirSync(OUT_DIR, { recursive: true });

const entries = fs
  .readdirSync(TEST_DIR)
  .filter((f) => f.endsWith('.test.ts'))
  .sort()
  .map((f) => path.join(TEST_DIR, f));

if (entries.length === 0) {
  console.error('No test files found in tests/');
  process.exit(1);
}

await esbuild.build({
  entryPoints: entries,
  outdir: OUT_DIR,
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  outExtension: { '.js': '.mjs' },
  packages: 'external',
});

const built = fs
  .readdirSync(OUT_DIR)
  .filter((f) => f.endsWith('.test.mjs'))
  .sort()
  .map((f) => path.join(OUT_DIR, f));

const res = spawnSync(process.execPath, ['--test', ...built], { stdio: 'inherit' });
process.exit(res.status ?? 1);
