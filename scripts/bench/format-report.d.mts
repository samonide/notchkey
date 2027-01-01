export interface PercentileStats {
  count: number;
  min: number;
  p50: number;
  p95: number;
  p99: number;
  max: number;
  mean: number;
}

export interface BundleFileMetric {
  name: string;
  rawBytes: number;
  gzipBytes: number;
}

export interface BundleTargetMetric {
  available: boolean;
  files: BundleFileMetric[];
  totalRawBytes: number;
  totalGzipBytes: number;
}

export interface BenchmarkLatencyRow {
  key: string;
  label: string;
  stats: PercentileStats;
}

export interface BenchmarkMemoryMetric {
  baselineRssBytes: number;
  peakRssBytes: number;
  deltaRssBytes: number;
  baselineHeapUsedBytes: number;
  peakHeapUsedBytes: number;
  deltaHeapUsedBytes: number;
}

export interface BenchmarkReport {
  version?: number;
  timestamp: string;
  env: {
    platform: string;
    arch: string;
    release: string;
    nodeVersion: string;
    gitSha: string;
  };
  config: {
    items: number;
    runs: number;
  };
  bundle: {
    chrome: BundleTargetMetric;
    firefox: BundleTargetMetric;
  };
  latencies: BenchmarkLatencyRow[];
  memory: BenchmarkMemoryMetric | null;
}

export function computePercentiles(samples: readonly number[]): PercentileStats;
export function formatBytes(bytes: number): string;
export function formatMs(ms: number): string;
export function formatBenchmarkReport(report: BenchmarkReport): string;
