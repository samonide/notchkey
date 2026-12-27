/**
 * Plain TypeScript reference implementation for tests ONLY.
 * Written directly from the matching and search rules in the specification,
 * independent of the Blood WASM implementation.
 */

import fs from 'node:fs';
import { domainToASCII } from 'node:url';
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
  SCHEME_HTTPS,
  STRENGTH_BASE_DOMAIN,
  STRENGTH_EXACT,
  STRENGTH_HOST,
  STRENGTH_NONE,
  type MatchStrength,
  type ParsedUrlParts,
} from '../src/core/url-parts.js';

export interface RefPsl {
  exact: Set<string>;
  wildcard: Set<string>;
  exception: Set<string>;
}

export function loadReferencePsl(datPath: string): RefPsl {
  const exact = new Set<string>();
  const wildcard = new Set<string>();
  const exception = new Set<string>();
  const text = fs.readFileSync(datPath, 'utf8');
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) continue;
    const token = line.split(/\s+/)[0];
    if (!token) continue;
    if (token.startsWith('!')) {
      exception.add(domainToASCII(token.slice(1)).toLowerCase());
    } else if (token.startsWith('*.')) {
      wildcard.add(domainToASCII(token.slice(2)).toLowerCase());
    } else {
      exact.add(domainToASCII(token).toLowerCase());
    }
  }
  return { exact, wildcard, exception };
}

function isIpv4(hostNoTrailing: string): boolean {
  const parts = hostNoTrailing.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export function refRegistrableDomain(psl: RefPsl, rawHost: string): string | null {
  const host = rawHost.toLowerCase();
  if (!isValidNormalizedHost(host)) return null;
  if (host.startsWith('[')) return null; // IPv6
  const clean = host.endsWith('.') ? host.slice(0, -1) : host;
  if (clean === 'localhost' || isIpv4(clean)) return null;

  const labels = clean.split('.');
  if (labels.length < 2) return null;

  let bestPs = 1; // implicit "*" rule
  let excLabels = 0;

  for (let k = 1; k <= labels.length; k++) {
    const suffix = labels.slice(labels.length - k).join('.');
    if (psl.exception.has(suffix) && k > excLabels) {
      excLabels = k;
    }
    if (psl.exact.has(suffix) && k > bestPs) {
      bestPs = k;
    }
    if (psl.wildcard.has(suffix) && k < labels.length && k + 1 > bestPs) {
      bestPs = k + 1;
    }
  }

  const psLabels = excLabels > 0 ? excLabels - 1 : bestPs;
  if (labels.length <= psLabels) return null;
  return labels.slice(labels.length - (psLabels + 1)).join('.');
}

export interface RefUri {
  uri: string;
  match?: number | null;
}

export interface RefItem {
  numericId: number;
  name: string;
  username: string;
  noSiteMatch?: boolean;
  uris: RefUri[];
}

export interface RefResultRow {
  numericId: number;
  siteStrength: MatchStrength;
  httpDowngrade: boolean;
  unsupportedRegex: boolean;
  searchScore: number;
}

function evaluateUriAgainstPage(
  psl: RefPsl,
  saved: ParsedUrlParts,
  matchType: number,
  page: ParsedUrlParts,
): MatchStrength {
  const savedTd = saved.host.endsWith('.');
  const pageTd = page.host.endsWith('.');
  if (savedTd !== pageTd) return STRENGTH_NONE;

  switch (matchType) {
    case MATCH_BASE_DOMAIN: {
      if (saved.host === page.host) return STRENGTH_HOST;
      const sReg = refRegistrableDomain(psl, saved.host);
      const pReg = refRegistrableDomain(psl, page.host);
      if (sReg && pReg && sReg === pReg) return STRENGTH_BASE_DOMAIN;
      return STRENGTH_NONE;
    }
    case MATCH_HOST: {
      return saved.host === page.host && saved.port === page.port
        ? STRENGTH_HOST
        : STRENGTH_NONE;
    }
    case MATCH_STARTS_WITH: {
      if (
        saved.scheme === page.scheme &&
        saved.host === page.host &&
        saved.port === page.port &&
        page.pathQuery.startsWith(saved.pathQuery)
      ) {
        return STRENGTH_EXACT;
      }
      return STRENGTH_NONE;
    }
    case MATCH_EXACT: {
      if (
        saved.scheme === page.scheme &&
        saved.host === page.host &&
        saved.port === page.port &&
        page.pathQuery === saved.pathQuery &&
        page.hash === saved.hash
      ) {
        return STRENGTH_EXACT;
      }
      return STRENGTH_NONE;
    }
    case MATCH_REGEX:
    case MATCH_NEVER:
    default:
      return STRENGTH_NONE;
  }
}

export function refEvaluateItemForPage(
  psl: RefPsl,
  item: RefItem,
  page: ParsedUrlParts | null,
): { siteStrength: MatchStrength; httpDowngrade: boolean; unsupportedRegex: boolean } {
  if (!page || item.noSiteMatch) {
    return { siteStrength: STRENGTH_NONE, httpDowngrade: false, unsupportedRegex: false };
  }
  let bestStrength: MatchStrength = STRENGTH_NONE;
  let bestDowngrade = false;
  let unsupportedRegex = false;

  for (const u of item.uris) {
    const matchType = normalizeMatchType(u.match);
    if (matchType === MATCH_REGEX) {
      unsupportedRegex = true;
      continue;
    }
    if (matchType === MATCH_NEVER || matchType > MATCH_EXACT) continue;
    const parsed = parseSavedUri(u.uri);
    if (!parsed) continue;
    const strength = evaluateUriAgainstPage(psl, parsed, matchType, page);
    if (strength > STRENGTH_NONE) {
      const downgrade = parsed.scheme === SCHEME_HTTPS && page.scheme === SCHEME_HTTP;
      if (strength > bestStrength || (strength === bestStrength && bestDowngrade && !downgrade)) {
        bestStrength = strength;
        bestDowngrade = downgrade;
      }
    }
  }

  return {
    siteStrength: bestStrength,
    httpDowngrade: bestStrength > STRENGTH_NONE && bestDowngrade,
    unsupportedRegex,
  };
}

function compareUtf8Bytes(a: string, b: string): number {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return Buffer.compare(ba, bb);
}

const WORD_SEPS = new Set([' ', '-', '_', '.', '/', '(', '[', ':']);

function truncateUtf8(str: string, maxBytes: number): string {
  const buf = Buffer.from(str, 'utf8');
  if (buf.length <= maxBytes) return str;
  let end = maxBytes;
  while (end > 0 && ((buf[end] ?? 0) & 0xc0) === 0x80) end--;
  return buf.subarray(0, end).toString('utf8');
}

function refScoreWord(
  nameNorm: string,
  userNorm: string,
  hosts: string[],
  word: string,
): number {
  if (!word) return 5;
  if (nameNorm.startsWith(word)) return 5;
  let idx = nameNorm.indexOf(word, 1);
  if (idx !== -1) {
    while (idx !== -1) {
      const prevChar = nameNorm[idx - 1];
      if (prevChar !== undefined && WORD_SEPS.has(prevChar)) return 4;
      idx = nameNorm.indexOf(word, idx + 1);
    }
    return 3;
  }
  if (userNorm.includes(word)) return 2;
  for (const h of hosts) {
    if (h.includes(word)) return 1;
  }
  return 0;
}

function refScoreQuery(
  nameNorm: string,
  userNorm: string,
  hosts: string[],
  words: string[],
): number {
  let minTier = 99;
  let sumTiers = 0;
  for (const w of words) {
    const t = refScoreWord(nameNorm, userNorm, hosts, w);
    if (t === 0) return 0;
    if (t < minTier) minTier = t;
    sumTiers += t;
  }
  return minTier * 1000 + sumTiers;
}

export function refQuery(
  psl: RefPsl,
  items: RefItem[],
  pageUrl: string | null,
  searchQuery = '',
  opts: { pageFirst?: boolean; pageOnly?: boolean; limit?: number } = {},
): RefResultRow[] {
  const page = parsePageUrl(pageUrl);
  const pageOnly = Boolean(opts.pageOnly);
  const pageFirst = Boolean(opts.pageFirst) || pageOnly;

  const normQuery = truncateUtf8(searchQuery.normalize('NFC').toLowerCase(), 256);
  const words = normQuery
    .split(/[ \t\n\r]+/)
    .filter((w) => w.length > 0)
    .slice(0, 16);
  const hasQuery = words.length > 0;

  const rows: Array<RefResultRow & { nameNorm: string }> = [];
  for (const item of items) {
    const ev = refEvaluateItemForPage(psl, item, page);
    if (pageOnly && ev.siteStrength === STRENGTH_NONE) continue;

    const nameNorm = item.name.normalize('NFC').toLowerCase();
    const userNorm = item.username.normalize('NFC').toLowerCase();
    const hosts = item.uris
      .map((u) => parseSavedUri(u.uri)?.host ?? '')
      .filter((h) => h.length > 0);

    let searchScore = 0;
    if (hasQuery) {
      searchScore = refScoreQuery(nameNorm, userNorm, hosts, words);
      if (searchScore === 0) continue;
    }

    rows.push({
      numericId: item.numericId,
      siteStrength: ev.siteStrength,
      httpDowngrade: ev.httpDowngrade,
      unsupportedRegex: ev.unsupportedRegex,
      searchScore,
      nameNorm,
    });
  }

  rows.sort((a, b) => {
    if (pageFirst && a.siteStrength !== b.siteStrength) {
      return b.siteStrength - a.siteStrength;
    }
    if (a.searchScore !== b.searchScore) {
      return b.searchScore - a.searchScore;
    }
    const nameCmp = compareUtf8Bytes(a.nameNorm, b.nameNorm);
    if (nameCmp !== 0) return nameCmp;
    return a.numericId - b.numericId;
  });

  const limited = opts.limit !== undefined ? rows.slice(0, opts.limit) : rows;
  return limited.map(({ nameNorm: _n, ...rest }) => rest);
}

export function refQueryMatchingOnly(
  psl: RefPsl,
  items: RefItem[],
  pageUrl: string | null,
  opts: { pageFirst?: boolean; pageOnly?: boolean; limit?: number } = {},
): RefResultRow[] {
  return refQuery(psl, items, pageUrl, '', opts);
}
