// Pure formatters and percentile helpers for Wave 7A benchmark reports.
// Zero I/O, zero hand-edited numbers.

/**
 * Computes nearest-rank percentiles on a non-empty numeric sample array.
 * Guarantees min <= p50 <= p95 <= p99 <= max.
 */
export function computePercentiles(samples) {
  if (!Array.isArray(samples) || samples.length === 0) {
    throw new Error('computePercentiles requires at least one numeric sample');
  }
  const sorted = samples.map((v) => Number(v)).sort((a, b) => a - b);
  for (const v of sorted) {
    if (!Number.isFinite(v)) {
      throw new Error('computePercentiles received a non-finite sample');
    }
  }
  const pick = (p) => {
    const rank = Math.ceil((p / 100) * sorted.length);
    const idx = Math.max(0, Math.min(sorted.length - 1, rank - 1));
    return sorted[idx];
  };
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: sorted.length,
    min: sorted[0],
    p50: pick(50),
    p95: pick(95),
    p99: pick(99),
    max: sorted[sorted.length - 1],
    mean: sum / sorted.length,
  };
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return 'n/a';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatMs(ms) {
  if (!Number.isFinite(ms) || ms < 0) return 'n/a';
  return `${ms.toFixed(2)} ms`;
}

function renderBundleSection(bundle) {
  const lines = ['## Bundle Footprint', ''];
  for (const target of ['chrome', 'firefox']) {
    const info = bundle?.[target];
    lines.push(`### ${target === 'chrome' ? 'Chrome' : 'Firefox'}`);
    if (!info || !info.available) {
      lines.push('', '_Not built (run `npm run build` first)._', '');
      continue;
    }
    lines.push('', '| Artifact | Raw | Gzip |', '| --- | ---: | ---: |');
    for (const file of info.files ?? []) {
      lines.push(`| \`${file.name}\` | ${formatBytes(file.rawBytes)} | ${formatBytes(file.gzipBytes)} |`);
    }
    lines.push(
      `| **Total package** | **${formatBytes(info.totalRawBytes)}** | **${formatBytes(info.totalGzipBytes)}** |`,
      '',
    );
  }
  return lines;
}

function renderLatencySection(latencies) {
  const lines = [
    '## Runtime Latency',
    '',
    '| Operation | Runs | p50 | p95 | p99 | max |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const row of latencies ?? []) {
    if (!row?.stats) continue;
    const s = row.stats;
    lines.push(
      `| ${row.label} | ${s.count} | ${formatMs(s.p50)} | ${formatMs(s.p95)} | ${formatMs(s.p99)} | ${formatMs(s.max)} |`,
    );
  }
  lines.push('');
  return lines;
}

function renderMemorySection(memory) {
  if (!memory) return [];
  return [
    '## Memory (Node Process)',
    '',
    '| Metric | Baseline | Peak | Delta |',
    '| --- | ---: | ---: | ---: |',
    `| RSS | ${formatBytes(memory.baselineRssBytes)} | ${formatBytes(memory.peakRssBytes)} | ${formatBytes(memory.deltaRssBytes)} |`,
    `| Heap Used | ${formatBytes(memory.baselineHeapUsedBytes)} | ${formatBytes(memory.peakHeapUsedBytes)} | ${formatBytes(memory.deltaHeapUsedBytes)} |`,
    '',
  ];
}

/**
 * Formats benchmark JSON output as a compact GitHub-Flavored Markdown report.
 */
export function formatBenchmarkReport(report) {
  const env = report?.env ?? {};
  const lines = [
    '# notchkey Benchmark Report',
    '',
    `- **Git SHA:** \`${env.gitSha ?? 'unknown'}\``,
    `- **Environment:** ${env.platform ?? 'unknown'}/${env.arch ?? 'unknown'} (${env.release ?? 'unknown'}) · Node \`${env.nodeVersion ?? 'unknown'}\``,
    `- **Workload:** ${report?.config?.items ?? 0} synthetic \`.example.test\` items · ${report?.config?.runs ?? 0} runs`,
    `- **Timestamp:** ${report?.timestamp ?? 'unknown'}`,
    '',
    ...renderBundleSection(report?.bundle),
    ...renderLatencySection(report?.latencies),
    ...renderMemorySection(report?.memory),
  ];
  return lines.join('\n').trimEnd() + '\n';
}
