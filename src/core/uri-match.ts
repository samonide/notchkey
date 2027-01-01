// URI match modes (0/1/2/3/5; mode 4 regex disabled per v3 spec) & equivalent domains.
// Reuses url-parts.ts for WHATWG URL parsing; zero JS RegExp evaluation (no ReDoS).

import {
  isValidNormalizedHost,
  MATCH_BASE_DOMAIN,
  MATCH_EXACT,
  MATCH_HOST,
  MATCH_NEVER,
  MATCH_REGEX,
  MATCH_STARTS_WITH,
  normalizeMatchType,
  parsePageUrl,
  parseSavedUri,
  SCHEME_HTTP,
  type ParsedUrlParts,
} from './url-parts.js';

export type RegistrableDomainFn = (host: string) => string | null | undefined;

export type UriMatchReason =
  | 'base_domain'
  | 'equivalent_domain'
  | 'host'
  | 'starts_with'
  | 'exact'
  | 'regex_disabled'
  | 'never'
  | 'invalid_uri'
  | 'unsupported_mode'
  | 'no_match';

export interface UriMatchResult {
  matched: boolean;
  mode: number;
  reason: UriMatchReason;
}

export interface UriMatchOptions {
  /** Fallback when saved URI match is null/undefined (defaults to 0 = baseDomain). */
  defaultMatch?: number | null;
  /** Optional PSL eTLD+1 resolver (e.g. CoreEngine.registrableDomain). */
  registrableDomain?: RegistrableDomainFn;
  /** Pre-normalized equivalent domain sets from normalizeEquivalentDomainSets(). */
  equivalentDomains?: readonly ReadonlySet<string>[];
}

const stripTrailingDot = (host: string): string =>
  host.endsWith('.') ? host.slice(0, -1) : host;

const effectivePort = (parts: ParsedUrlParts): number =>
  parts.port !== 0 ? parts.port : parts.scheme === SCHEME_HTTP ? 80 : 443;

function normalizeDomain(
  raw: string,
  registrableDomain?: RegistrableDomainFn,
): string | null {
  const parsed = parseSavedUri(raw);
  if (!parsed) return null;
  const host = stripTrailingDot(parsed.host);
  if (!isValidNormalizedHost(host)) return null;
  if (registrableDomain && !host.startsWith('[')) {
    const reg = registrableDomain(host);
    if (typeof reg === 'string' && reg.length > 0) {
      const cleanReg = stripTrailingDot(reg.toLowerCase());
      if (isValidNormalizedHost(cleanReg)) return cleanReg;
    }
  }
  return host;
}

function addNormalizedGroup(
  rawGroup: unknown,
  out: ReadonlySet<string>[],
  registrableDomain?: RegistrableDomainFn,
): void {
  if (!Array.isArray(rawGroup)) return;
  const set = new Set<string>();
  for (const item of rawGroup) {
    if (typeof item !== 'string') continue;
    const norm = normalizeDomain(item, registrableDomain);
    if (norm) set.add(norm);
  }
  if (set.size >= 2) out.push(set);
}

/**
 * Parses Bitwarden sync `domains: { equivalentDomains, globalEquivalentDomains }`,
 * skipping entries with `excluded: true`, and normalizes entries to lowercase ASCII
 * registrable domains.
 */
export function normalizeEquivalentDomainSets(
  domainsPayload: unknown,
  registrableDomain?: RegistrableDomainFn,
): ReadonlySet<string>[] {
  if (!domainsPayload || typeof domainsPayload !== 'object' || Array.isArray(domainsPayload)) {
    return [];
  }
  const payload = domainsPayload as {
    equivalentDomains?: unknown;
    globalEquivalentDomains?: unknown;
  };
  const out: ReadonlySet<string>[] = [];

  if (Array.isArray(payload.equivalentDomains)) {
    for (const group of payload.equivalentDomains) {
      addNormalizedGroup(group, out, registrableDomain);
    }
  }
  if (Array.isArray(payload.globalEquivalentDomains)) {
    for (const entry of payload.globalEquivalentDomains) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const e = entry as { excluded?: unknown; domains?: unknown };
      if (e.excluded === true) continue;
      addNormalizedGroup(e.domains, out, registrableDomain);
    }
  }
  return out;
}

/** True when `a` and `b` normalize to the same domain or belong to a shared equivalent set. */
export function areEquivalentDomains(
  a: string,
  b: string,
  equivSets: readonly ReadonlySet<string>[],
  registrableDomain?: RegistrableDomainFn,
): boolean {
  const normA = normalizeDomain(a, registrableDomain);
  const normB = normalizeDomain(b, registrableDomain);
  if (!normA || !normB) return false;
  if (normA === normB) return true;
  for (const set of equivSets) {
    if (set.has(normA) && set.has(normB)) return true;
  }
  return false;
}

function toBaseDomain(host: string, registrableDomain?: RegistrableDomainFn): string {
  const clean = stripTrailingDot(host);
  if (registrableDomain && !clean.startsWith('[')) {
    const reg = registrableDomain(clean);
    if (typeof reg === 'string' && reg.length > 0) {
      const cleanReg = stripTrailingDot(reg.toLowerCase());
      if (isValidNormalizedHost(cleanReg)) return cleanReg;
    }
  }
  return clean;
}

function matchesPathPrefixBoundary(pagePQ: string, savedPQ: string): boolean {
  if (pagePQ === savedPQ) return true;
  if (savedPQ === '/' || savedPQ.endsWith('/')) return pagePQ.startsWith(savedPQ);
  if (!pagePQ.startsWith(savedPQ)) return false;
  const next = pagePQ.charAt(savedPQ.length);
  if (savedPQ.includes('?')) return next === '&';
  return next === '/' || next === '?';
}

/**
 * Evaluates whether `pageUrl` matches `savedUri` under Bitwarden match mode:
 * - 0: baseDomain (PSL eTLD+1 when resolver provided, plus equivalent domains)
 * - 1: host (exact host + normalized default/explicit port)
 * - 2: startsWith (strict origin + port + path prefix boundary)
 * - 3: exact (scheme + host + port + path + query; fragment stripped)
 * - 4: regex (DISABLED per v3 spec — always fails closed)
 * - 5: never (always fails closed)
 */
export function matchUri(
  pageUrl: string | null | undefined,
  savedUri: string | null | undefined,
  matchMode?: number | null,
  options?: UriMatchOptions,
): UriMatchResult {
  const mode =
    matchMode === null || matchMode === undefined
      ? normalizeMatchType(options?.defaultMatch)
      : normalizeMatchType(matchMode);

  if (mode === MATCH_NEVER) {
    return { matched: false, mode, reason: 'never' };
  }
  if (mode === MATCH_REGEX) {
    return { matched: false, mode, reason: 'regex_disabled' };
  }
  if (mode === 255) {
    return { matched: false, mode, reason: 'unsupported_mode' };
  }

  const page = parsePageUrl(pageUrl);
  const saved = parseSavedUri(savedUri);
  if (!page || !saved) {
    return { matched: false, mode, reason: 'invalid_uri' };
  }

  if (mode === MATCH_BASE_DOMAIN) {
    const pageBase = toBaseDomain(page.host, options?.registrableDomain);
    const savedBase = toBaseDomain(saved.host, options?.registrableDomain);
    if (pageBase === savedBase) {
      return { matched: true, mode, reason: 'base_domain' };
    }
    if (
      options?.equivalentDomains &&
      options.equivalentDomains.length > 0 &&
      areEquivalentDomains(pageBase, savedBase, options.equivalentDomains)
    ) {
      return { matched: true, mode, reason: 'equivalent_domain' };
    }
    return { matched: false, mode, reason: 'no_match' };
  }

  const sameHost = stripTrailingDot(page.host) === stripTrailingDot(saved.host);
  const samePort = effectivePort(page) === effectivePort(saved);

  if (mode === MATCH_HOST) {
    return sameHost && samePort
      ? { matched: true, mode, reason: 'host' }
      : { matched: false, mode, reason: 'no_match' };
  }

  const sameOrigin = page.scheme === saved.scheme && sameHost && samePort;
  if (!sameOrigin) {
    return { matched: false, mode, reason: 'no_match' };
  }

  if (mode === MATCH_STARTS_WITH) {
    return matchesPathPrefixBoundary(page.pathQuery, saved.pathQuery)
      ? { matched: true, mode, reason: 'starts_with' }
      : { matched: false, mode, reason: 'no_match' };
  }

  if (mode === MATCH_EXACT) {
    return page.pathQuery === saved.pathQuery
      ? { matched: true, mode, reason: 'exact' }
      : { matched: false, mode, reason: 'no_match' };
  }

  return { matched: false, mode, reason: 'unsupported_mode' };
}
