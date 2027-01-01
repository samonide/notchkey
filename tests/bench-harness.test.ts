import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  computePercentiles,
  formatBenchmarkReport,
  formatBytes,
  formatMs,
} from '../scripts/bench/format-report.mjs';

const ROOT = process.cwd();

describe('Wave 7A benchmark harness', () => {
  it('computes deterministic nearest-rank percentiles satisfying min <= p50 <= p95 <= p99 <= max', () => {
    const samples = [9, 1, 5, 3, 7, 10, 2, 8, 4, 6];
    const stats = computePercentiles(samples);
    assert.equal(stats.count, 10);
    assert.equal(stats.min, 1);
    assert.equal(stats.p50, 5);
    assert.equal(stats.p95, 10);
    assert.equal(stats.p99, 10);
    assert.equal(stats.max, 10);
    assert.equal(stats.mean, 5.5);
    assert.ok(stats.min <= stats.p50 && stats.p50 <= stats.p95 && stats.p95 <= stats.p99 && stats.p99 <= stats.max);

    const single = computePercentiles([4.25]);
    assert.equal(single.min, 4.25);
    assert.equal(single.p50, 4.25);
    assert.equal(single.p95, 4.25);
    assert.equal(single.p99, 4.25);
    assert.equal(single.max, 4.25);

    assert.throws(() => computePercentiles([]));
    assert.throws(() => computePercentiles([Number.NaN]));
  });

  it('formats benchmark JSON into clean GFM Markdown with environment stamp and not-built fallback', () => {
    assert.equal(formatBytes(512), '512 B');
    assert.equal(formatBytes(2048), '2.0 KB');
    assert.equal(formatMs(1.234), '1.23 ms');

    const md = formatBenchmarkReport({
      timestamp: '2027-01-01T00:00:00.000Z',
      env: {
        platform: 'linux',
        arch: 'x64',
        release: '6.8.0',
        nodeVersion: 'v22.0.0',
        gitSha: 'abc1234',
      },
      config: { items: 1000, runs: 20 },
      bundle: {
        chrome: {
          available: true,
          files: [{ name: 'background.js', rawBytes: 290_000, gzipBytes: 90_000 }],
          totalRawBytes: 500_000,
          totalGzipBytes: 180_000,
        },
        firefox: { available: false, files: [], totalRawBytes: 0, totalGzipBytes: 0 },
      },
      latencies: [
        {
          key: 'health_audit',
          label: 'Health audit (1000 logins)',
          stats: { count: 20, min: 1.0, p50: 2.0, p95: 3.0, p99: 3.5, max: 4.0, mean: 2.1 },
        },
      ],
      memory: {
        baselineRssBytes: 40_000_000,
        peakRssBytes: 55_000_000,
        deltaRssBytes: 15_000_000,
        baselineHeapUsedBytes: 12_000_000,
        peakHeapUsedBytes: 20_000_000,
        deltaHeapUsedBytes: 8_000_000,
      },
    });

    assert.match(md, /# notchkey Benchmark Report/);
    assert.match(md, /`abc1234`/);
    assert.match(md, /\| `background\.js` \|/);
    assert.match(md, /_Not built/);
    assert.match(md, /\| Health audit \(1000 logins\) \| 20 \| 2\.00 ms \| 3\.00 ms \| 3\.50 ms \| 4\.00 ms \|/);
    assert.match(md, /\| RSS \|/);
  });

  it('passes node --check syntax validation on both benchmark scripts', () => {
    for (const rel of ['scripts/bench/run-bench.mjs', 'scripts/bench/format-report.mjs']) {
      execFileSync(process.execPath, ['--check', path.join(ROOT, rel)]);
    }
  });
});
