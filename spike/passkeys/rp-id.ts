// Strict WebAuthn Level 2/3 RP ID & origin validation for the isolated passkeys spike.
// Reuses src/core/url-parts.ts for WHATWG URL parsing; zero regex-on-host ReDoS risk.

import { isValidNormalizedHost, parsePageUrl, SCHEME_HTTPS } from '../../src/core/url-parts.js';

export type RpIdErrorCode =
  | 'invalid_origin'
  | 'insecure_origin'
  | 'invalid_rp_id'
  | 'ip_literal_rp_id'
  | 'public_suffix_rp_id'
  | 'rp_id_mismatch';

export type RpIdValidationResult =
  | { ok: true; rpId: string; origin: string; originHost: string }
  | { ok: false; code: RpIdErrorCode };

export type RegistrableDomainFn = (host: string) => string | null | undefined;

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

const stripTrailingDot = (host: string): string =>
  host.endsWith('.') ? host.slice(0, -1) : host;

export function isIpLiteral(host: string): boolean {
  if (!host) return false;
  if (host.startsWith('[') || host.includes(':')) return true;
  return IPV4_RE.test(host);
}

function formatCanonicalOrigin(rawOrigin: string): string | null {
  try {
    const u = new URL(rawOrigin);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin;
  } catch {
    return null;
  }
}

/**
 * Validates a WebAuthn RP ID against an origin URL:
 * - Origin must be `https:` (or `http://localhost`, `http://127.0.0.1`, `http://[::1]` loopback).
 * - RP ID must be a valid lowercase ASCII DNS hostname (no scheme/port/path/IP literal).
 * - RP ID must not be a public suffix (single-label non-localhost or eTLD per PSL resolver).
 * - RP ID must equal the origin host or be a dot-bounded suffix of the origin host.
 */
export function validateRpId(
  originUrl: string | null | undefined,
  requestedRpId?: string | null,
  registrableDomain?: RegistrableDomainFn,
): RpIdValidationResult {
  const parsed = parsePageUrl(originUrl);
  if (!parsed || !originUrl) return { ok: false, code: 'invalid_origin' };

  const originHost = stripTrailingDot(parsed.host);
  const isLoopback = LOOPBACK_HOSTS.has(originHost);
  if (parsed.scheme !== SCHEME_HTTPS && !isLoopback) {
    return { ok: false, code: 'insecure_origin' };
  }

  const origin = formatCanonicalOrigin(originUrl);
  if (!origin) return { ok: false, code: 'invalid_origin' };

  const rawRpId = requestedRpId === undefined || requestedRpId === null ? originHost : requestedRpId;
  if (typeof rawRpId !== 'string') return { ok: false, code: 'invalid_rp_id' };
  const trimmed = rawRpId.trim();
  if (!trimmed || trimmed.includes('://') || trimmed.includes('/') || trimmed.includes('?') || trimmed.includes('#') || trimmed.includes('@')) {
    return { ok: false, code: 'invalid_rp_id' };
  }

  const rpId = stripTrailingDot(trimmed.toLowerCase());
  if (!isValidNormalizedHost(rpId)) return { ok: false, code: 'invalid_rp_id' };
  if (isIpLiteral(rpId)) return { ok: false, code: 'ip_literal_rp_id' };

  // Public suffix refusal: single-label non-localhost hosts and eTLDs per PSL resolver.
  if (rpId !== 'localhost') {
    if (!rpId.includes('.')) return { ok: false, code: 'public_suffix_rp_id' };
    if (registrableDomain) {
      const reg = registrableDomain(rpId);
      if (typeof reg !== 'string' || reg.length === 0) {
        return { ok: false, code: 'public_suffix_rp_id' };
      }
    }
  }

  if (originHost !== rpId && !originHost.endsWith(`.${rpId}`)) {
    return { ok: false, code: 'rp_id_mismatch' };
  }

  return { ok: true, rpId, origin, originHost };
}
