// Pure, zero-network Password Health audit engine + HIBP k-anonymity hash/parse helpers.
// Invariants:
// - Never returns, logs, or embeds plaintext passwords in reports or errors.
// - Reused-password grouping uses SHA-256 fingerprints only.
// - SHA-1 is used strictly for HIBP k-anonymity 5-char prefix range lookups (never for storage).

import { sha1 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '../crypto/bytes.js';

export const HEALTH_MIN_PASSWORD_LEN = 12;
export const HEALTH_OLD_PASSWORD_DAYS = 365;
export const HIBP_RANGE_URL = 'https://api.pwnedpasswords.com/range/';

const MS_PER_DAY = 86_400_000;
const HIBP_PREFIX_LEN = 5;
const HIBP_SUFFIX_RE = /^[0-9A-F]{35}$/;
const HIBP_LINE_RE = /^([0-9A-Fa-f]{35}):([0-9]+)$/;
const KEYBOARD_WALKS = ['qwerty', 'asdfgh', 'zxcvbn', '1qaz', '2wsx', 'zaq1', 'qazwsx'];
const COMMON_PATTERNS = [
  'password',
  'passw0rd',
  'p@ssword',
  'p@ssw0rd',
  'letmein',
  'welcome',
  'admin123',
  'iloveyou',
  'monkey',
  'dragon',
  'football',
  'sunshine',
  'princess',
  'changeme',
];
const GENERIC_DOMAIN_LABELS = new Set(['www', 'app', 'auth', 'login', 'signin', 'account', 'accounts', 'mail', 'com', 'org', 'net', 'edu', 'gov', 'io', 'co', 'uk']);

export type WeakPasswordReason =
  | 'too_short'
  | 'low_diversity'
  | 'repeated_chars'
  | 'sequential'
  | 'common_pattern'
  | 'matches_username'
  | 'matches_domain';

export interface HealthLoginEntry {
  id: string;
  password: string | null | undefined;
  username?: string | null;
  uris?: readonly string[];
  passwordRevisionDate?: string | null;
  revisionDate?: string | null;
  hasTotp?: boolean;
  deleted?: boolean;
}

export interface HealthAuditOptions {
  nowMs?: number;
  minLength?: number;
  oldAfterDays?: number;
}

export interface HealthReusedGroup {
  fingerprint: string;
  itemIds: string[];
}

export interface HealthSummary {
  scannedCount: number;
  weakCount: number;
  reusedItemCount: number;
  reusedGroupCount: number;
  oldCount: number;
  noTotpCount: number;
}

export interface HealthAuditReport {
  scannedCount: number;
  weakIds: string[];
  weakReasons: Record<string, WeakPasswordReason[]>;
  reusedGroups: HealthReusedGroup[];
  oldIds: string[];
  noTotpIds: string[];
  summary: HealthSummary;
}

export function passwordFingerprint(password: string): string {
  return bytesToHex(sha256(utf8ToBytes(password)));
}

/** Uppercase 40-char SHA-1 hex digest used strictly for HIBP k-anonymity range lookups. */
export function sha1HexUpper(password: string): string {
  return bytesToHex(sha1(utf8ToBytes(password))).toUpperCase();
}

export function hibpPrefixAndSuffix(password: string): { prefix: string; suffix: string } {
  const full = sha1HexUpper(password);
  return {
    prefix: full.slice(0, HIBP_PREFIX_LEN),
    suffix: full.slice(HIBP_PREFIX_LEN),
  };
}

/**
 * Parses an HIBP /range/<prefix> response body and returns the breach count for `suffix`.
 * - Ignores padded zero-count entries (returns 0).
 * - Returns null on invalid suffix or malformed response with zero valid lines.
 */
export function parseHibpRangeResponse(body: string, suffix: string): number | null {
  if (typeof body !== 'string' || typeof suffix !== 'string') return null;
  const normSuffix = suffix.trim().toUpperCase();
  if (!HIBP_SUFFIX_RE.test(normSuffix)) return null;

  let validLines = 0;
  let matchCount = 0;
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = HIBP_LINE_RE.exec(line);
    if (!m) continue;
    const count = Number.parseInt(m[2]!, 10);
    if (!Number.isSafeInteger(count) || count < 0) continue;
    validLines++;
    if (m[1]!.toUpperCase() === normSuffix && count > 0) {
      matchCount = count;
    }
  }
  if (validLines === 0) return null;
  return matchCount;
}

function hasSequentialRun(lower: string): boolean {
  for (const walk of KEYBOARD_WALKS) {
    if (lower.includes(walk)) return true;
  }
  if (lower.length < 4) return false;
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const cur = lower.charCodeAt(i);
    const isAlnumPair =
      (prev >= 48 && prev <= 57 && cur >= 48 && cur <= 57) ||
      (prev >= 97 && prev <= 122 && cur >= 97 && cur <= 122);
    if (isAlnumPair && cur === prev + 1) {
      asc++;
      desc = 1;
    } else if (isAlnumPair && cur === prev - 1) {
      desc++;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }
    if (asc >= 4 || desc >= 4) return true;
  }
  return false;
}

function hasRepeatedChars(pw: string): boolean {
  if (/(.)\1{3,}/.test(pw)) return true;
  if (pw.length >= 6) {
    const unique = new Set(pw).size;
    if (unique <= 2) return true;
  }
  return false;
}

function extractDomainLabels(uris: readonly string[] | undefined): string[] {
  if (!uris || uris.length === 0) return [];
  const out = new Set<string>();
  for (const raw of uris) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    let host = '';
    try {
      const u = new URL(raw.includes('://') ? raw : `https://${raw}`);
      host = u.hostname.toLowerCase();
    } catch {
      continue;
    }
    for (const label of host.split('.')) {
      if (label.length >= 4 && !GENERIC_DOMAIN_LABELS.has(label) && !/^\d+$/.test(label)) {
        out.add(label);
      }
    }
  }
  return [...out];
}

export function classifyWeakPassword(
  password: string,
  opts: { username?: string | null; uris?: readonly string[]; minLength?: number } = {},
): WeakPasswordReason[] {
  const minLength = opts.minLength ?? HEALTH_MIN_PASSWORD_LEN;
  const reasons: WeakPasswordReason[] = [];
  const lower = password.toLowerCase();

  if (password.length < minLength) {
    reasons.push('too_short');
  }

  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^a-zA-Z0-9]/.test(password)) classes++;
  if (classes < 2 || (classes < 3 && password.length < 20)) {
    reasons.push('low_diversity');
  }

  if (hasRepeatedChars(password)) {
    reasons.push('repeated_chars');
  }
  if (hasSequentialRun(lower)) {
    reasons.push('sequential');
  }
  if (COMMON_PATTERNS.some((pat) => lower === pat || (password.length < 16 && lower.includes(pat)))) {
    reasons.push('common_pattern');
  }

  const user = (opts.username ?? '').trim().toLowerCase();
  if (user.length >= 3) {
    const localPart = user.includes('@') ? user.slice(0, user.indexOf('@')) : '';
    if (lower.includes(user) || (localPart.length >= 3 && lower.includes(localPart))) {
      reasons.push('matches_username');
    }
  }

  for (const label of extractDomainLabels(opts.uris)) {
    if (lower.includes(label)) {
      reasons.push('matches_domain');
      break;
    }
  }

  return reasons;
}

export function auditVaultHealth(
  entries: readonly HealthLoginEntry[],
  opts: HealthAuditOptions = {},
): HealthAuditReport {
  const nowMs = opts.nowMs ?? Date.now();
  const minLength = opts.minLength ?? HEALTH_MIN_PASSWORD_LEN;
  const oldThresholdMs = (opts.oldAfterDays ?? HEALTH_OLD_PASSWORD_DAYS) * MS_PER_DAY;

  const weakIds: string[] = [];
  const weakReasons: Record<string, WeakPasswordReason[]> = {};
  const byFingerprint = new Map<string, string[]>();
  const oldIds: string[] = [];
  const noTotpIds: string[] = [];
  let scannedCount = 0;

  for (const entry of entries) {
    if (!entry || entry.deleted === true) continue;
    if (typeof entry.password !== 'string' || entry.password.length === 0) continue;

    scannedCount++;

    const reasons = classifyWeakPassword(entry.password, {
      username: entry.username,
      uris: entry.uris,
      minLength,
    });
    if (reasons.length > 0) {
      weakIds.push(entry.id);
      weakReasons[entry.id] = reasons;
    }

    const fp = passwordFingerprint(entry.password);
    const group = byFingerprint.get(fp);
    if (group) group.push(entry.id);
    else byFingerprint.set(fp, [entry.id]);

    const dateStr = entry.passwordRevisionDate ?? entry.revisionDate;
    if (typeof dateStr === 'string' && dateStr.length > 0) {
      const ts = Date.parse(dateStr);
      if (Number.isFinite(ts) && ts <= nowMs && nowMs - ts >= oldThresholdMs) {
        oldIds.push(entry.id);
      }
    }

    if (entry.hasTotp === false) {
      noTotpIds.push(entry.id);
    }
  }

  const reusedGroups: HealthReusedGroup[] = [];
  let reusedItemCount = 0;
  for (const [fingerprint, itemIds] of byFingerprint) {
    if (itemIds.length >= 2) {
      reusedGroups.push({ fingerprint, itemIds });
      reusedItemCount += itemIds.length;
    }
  }
  reusedGroups.sort((a, b) => b.itemIds.length - a.itemIds.length || a.fingerprint.localeCompare(b.fingerprint));

  return {
    scannedCount,
    weakIds,
    weakReasons,
    reusedGroups,
    oldIds,
    noTotpIds,
    summary: {
      scannedCount,
      weakCount: weakIds.length,
      reusedItemCount,
      reusedGroupCount: reusedGroups.length,
      oldCount: oldIds.length,
      noTotpCount: noTotpIds.length,
    },
  };
}
