/**
 * Thin background Password Health controller composing the merged cores:
 * - `src/core/health.ts` (`auditVaultHealth`)
 * - `src/background/health.ts` (`checkHibpOptIn`, `createHibpPrefixCache`)
 *
 * Security invariants:
 * - Zero plaintext passwords in audit results or error messages.
 * - HIBP range lookup hard-refuses unless `confirmedNetworkOptIn === true`.
 * - Prefix cache is strictly in-memory and cleared via `reset()` on lock/sign-out/reset.
 */

import {
  auditVaultHealth,
  type HealthAuditOptions,
  type HealthLoginEntry,
  type HealthSummary,
  type WeakPasswordReason,
} from '../core/health.js';
import {
  checkHibpOptIn,
  createHibpPrefixCache,
  type HibpCheckItemResult,
  type HibpErrorCode,
  type HibpPrefixCache,
} from './health.js';

export type HealthControllerErrorCode = 'network_opt_in_required';

export class HealthControllerError extends Error {
  constructor(readonly code: HealthControllerErrorCode) {
    super(code);
    this.name = 'HealthControllerError';
  }
}

export interface HealthItemFinding {
  id: string;
  weakReasons: WeakPasswordReason[];
  reused: boolean;
  old: boolean;
  noTotp: boolean;
}

export interface LocalHealthAuditResult {
  summary: HealthSummary;
  findings: HealthItemFinding[];
  reusedGroups: Array<{ fingerprint: string; itemIds: string[] }>;
}

export interface HibpCheckSummary {
  checkedCount: number;
  breachedItemIds: string[];
  breachedCounts: Record<string, number>;
  cachedPrefixCount: number;
  requestsMade: number;
  cacheHits: number;
  failedCount: number;
  failures: Array<{ id: string; code: HibpErrorCode }>;
}

export interface HealthControllerDeps {
  getEntries(): Promise<readonly HealthLoginEntry[]>;
  fetch?: typeof fetch;
  now?: () => number;
  cache?: HibpPrefixCache;
}

export interface HealthController {
  runLocalAudit(opts?: HealthAuditOptions): Promise<LocalHealthAuditResult>;
  runHibpCheck(params: {
    confirmedNetworkOptIn: boolean;
    timeoutMs?: number;
  }): Promise<HibpCheckSummary>;
  getCachedPrefixCount(): number;
  reset(): void;
}

export function createHealthController(deps: HealthControllerDeps): HealthController {
  const nowFn = deps.now ?? Date.now;
  const cache = deps.cache ?? createHibpPrefixCache(undefined, undefined, nowFn);

  async function runLocalAudit(opts: HealthAuditOptions = {}): Promise<LocalHealthAuditResult> {
    const entries = await deps.getEntries();
    const report = auditVaultHealth(entries, {
      ...opts,
      nowMs: opts.nowMs ?? nowFn(),
    });
    const reusedSet = new Set<string>();
    for (const g of report.reusedGroups) {
      for (const id of g.itemIds) reusedSet.add(id);
    }
    const oldSet = new Set(report.oldIds);
    const noTotpSet = new Set(report.noTotpIds);

    const findings: HealthItemFinding[] = [];
    for (const entry of entries) {
      if (!entry || entry.deleted === true) continue;
      if (typeof entry.password !== 'string' || entry.password.length === 0) continue;
      const weakReasons = report.weakReasons[entry.id] ?? [];
      const reused = reusedSet.has(entry.id);
      const old = oldSet.has(entry.id);
      const noTotp = noTotpSet.has(entry.id);
      if (weakReasons.length > 0 || reused || old || noTotp) {
        findings.push({ id: entry.id, weakReasons, reused, old, noTotp });
      }
    }

    return {
      summary: report.summary,
      findings,
      reusedGroups: report.reusedGroups,
    };
  }

  async function runHibpCheck(params: {
    confirmedNetworkOptIn: boolean;
    timeoutMs?: number;
  }): Promise<HibpCheckSummary> {
    if (params?.confirmedNetworkOptIn !== true) {
      throw new HealthControllerError('network_opt_in_required');
    }
    const entries = await deps.getEntries();
    const items = entries
      .filter((e): e is HealthLoginEntry & { password: string } =>
        Boolean(e && e.deleted !== true && typeof e.password === 'string' && e.password.length > 0),
      )
      .map((e) => ({ id: e.id, password: e.password }));

    const res = await checkHibpOptIn(items, {
      optIn: true,
      fetchFn: deps.fetch,
      cache,
      now: nowFn,
      timeoutMs: params.timeoutMs,
    });
    if (res.skipped) {
      throw new HealthControllerError('network_opt_in_required');
    }

    const breachedItemIds: string[] = [];
    const breachedCounts: Record<string, number> = {};
    const failures: Array<{ id: string; code: HibpErrorCode }> = [];
    let checkedCount = 0;

    for (const [id, outcome] of Object.entries(res.results) as Array<[string, HibpCheckItemResult]>) {
      if (outcome.error) {
        failures.push({ id, code: outcome.error });
        continue;
      }
      checkedCount++;
      if (outcome.breached) {
        breachedItemIds.push(id);
        breachedCounts[id] = outcome.count;
      }
    }

    return {
      checkedCount,
      breachedItemIds,
      breachedCounts,
      cachedPrefixCount: cache.size(),
      requestsMade: res.requestsMade,
      cacheHits: res.cacheHits,
      failedCount: failures.length,
      failures,
    };
  }

  return {
    runLocalAudit,
    runHibpCheck,
    getCachedPrefixCount: () => cache.size(),
    reset: () => {
      cache.clear();
    },
  };
}
