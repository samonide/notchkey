// Strictly opt-in HIBP k-anonymity range check helper for background use.
// Invariants:
// - Hard refusal unless opts.optIn === true (zero network calls, zero hashing).
// - Sends ONLY GET https://api.pwnedpasswords.com/range/<5-CHAR-SHA1-PREFIX> with Add-Padding: true.
// - Never sends passwords or full hashes over the network; never leaks inputs in errors or logs.
// - Caches raw prefix bodies locally with bounded TTL and max size (never caches errors/malformed).

import {
  HIBP_RANGE_URL,
  hibpPrefixAndSuffix,
  parseHibpRangeResponse,
} from '../core/health.js';

export const HIBP_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
export const HIBP_CACHE_MAX_PREFIXES = 512;
export const HIBP_REQUEST_TIMEOUT_MS = 10_000;

const PREFIX_RE = /^[0-9A-F]{5}$/;

export interface HibpCacheEntry {
  body: string;
  fetchedAt: number;
}

export interface HibpPrefixCache {
  get(prefix: string): string | null;
  set(prefix: string, body: string): void;
  size(): number;
  clear(): void;
}

export function createHibpPrefixCache(
  maxEntries = HIBP_CACHE_MAX_PREFIXES,
  ttlMs = HIBP_CACHE_TTL_MS,
  now: () => number = () => Date.now(),
): HibpPrefixCache {
  const store = new Map<string, HibpCacheEntry>();

  return {
    get(prefix: string): string | null {
      const key = prefix.toUpperCase();
      const entry = store.get(key);
      if (!entry) return null;
      if (now() - entry.fetchedAt >= ttlMs) {
        store.delete(key);
        return null;
      }
      return entry.body;
    },
    set(prefix: string, body: string): void {
      const key = prefix.toUpperCase();
      if (!PREFIX_RE.test(key) || typeof body !== 'string') return;
      if (store.has(key)) {
        store.delete(key);
      } else if (store.size >= maxEntries) {
        const oldest = store.keys().next().value;
        if (oldest !== undefined) store.delete(oldest);
      }
      store.set(key, { body, fetchedAt: now() });
    },
    size(): number {
      return store.size;
    },
    clear(): void {
      store.clear();
    },
  };
}

export interface HibpCheckItem {
  id: string;
  password: string;
}

export type HibpErrorCode = 'network' | 'http' | 'malformed' | 'timeout';

export interface HibpCheckItemResult {
  breached: boolean;
  count: number;
  error?: HibpErrorCode;
}

export interface HibpCheckOptions {
  optIn: boolean;
  fetchFn?: typeof fetch;
  cache?: HibpPrefixCache;
  now?: () => number;
  timeoutMs?: number;
}

export type HibpCheckResponse =
  | { skipped: true; reason: 'opt_in_required'; results: Record<string, never> }
  | {
      skipped: false;
      results: Record<string, HibpCheckItemResult>;
      requestsMade: number;
      cacheHits: number;
    };

type PrefixOutcome =
  | { ok: true; body: string }
  | { ok: false; error: HibpErrorCode };

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === 'AbortError' || err.name === 'TimeoutError')
  );
}

async function fetchHibpPrefix(
  prefix: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
): Promise<PrefixOutcome> {
  if (!PREFIX_RE.test(prefix)) {
    return { ok: false, error: 'malformed' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(`${HIBP_RANGE_URL}${prefix}`, {
      method: 'GET',
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, error: 'http' };
    }
    const body = await res.text();
    if (typeof body !== 'string' || body.trim().length === 0) {
      return { ok: false, error: 'malformed' };
    }
    return { ok: true, body };
  } catch (err) {
    return { ok: false, error: isAbortError(err) ? 'timeout' : 'network' };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkHibpOptIn(
  items: readonly HibpCheckItem[],
  opts: HibpCheckOptions,
): Promise<HibpCheckResponse> {
  // Hard refusal unless the user explicitly opted in (default OFF).
  if (opts.optIn !== true) {
    return { skipped: true, reason: 'opt_in_required', results: {} };
  }

  const fetchFn = opts.fetchFn ?? globalThis.fetch;
  const cache = opts.cache;
  const timeoutMs = opts.timeoutMs ?? HIBP_REQUEST_TIMEOUT_MS;

  const results: Record<string, HibpCheckItemResult> = {};
  const prefixOutcomes = new Map<string, Promise<PrefixOutcome>>();
  let requestsMade = 0;
  let cacheHits = 0;

  const pending = items.map((item) => {
    const { prefix, suffix } = hibpPrefixAndSuffix(item.password);
    let outcomePromise = prefixOutcomes.get(prefix);
    if (!outcomePromise) {
      const cached = cache?.get(prefix) ?? null;
      if (cached !== null) {
        cacheHits++;
        outcomePromise = Promise.resolve({ ok: true, body: cached });
      } else {
        requestsMade++;
        outcomePromise = fetchHibpPrefix(prefix, fetchFn, timeoutMs).then((out) => {
          if (out.ok) {
            // Only cache responses containing at least one valid HIBP line.
            if (parseHibpRangeResponse(out.body, suffix) !== null) {
              cache?.set(prefix, out.body);
            }
          }
          return out;
        });
      }
      prefixOutcomes.set(prefix, outcomePromise);
    }
    return { id: item.id, suffix, outcomePromise };
  });

  for (const entry of pending) {
    const outcome = await entry.outcomePromise;
    if (!outcome.ok) {
      results[entry.id] = { breached: false, count: 0, error: outcome.error };
      continue;
    }
    const count = parseHibpRangeResponse(outcome.body, entry.suffix);
    if (count === null) {
      results[entry.id] = { breached: false, count: 0, error: 'malformed' };
      continue;
    }
    results[entry.id] = { breached: count > 0, count };
  }

  return { skipped: false, results, requestsMade, cacheHits };
}
