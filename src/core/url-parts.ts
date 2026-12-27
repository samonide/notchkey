/**
 * Browser-URL parsing boundary for notchkey core.
 *
 * URL parsing is performed strictly with the runtime's WHATWG `URL` parser in
 * TypeScript for both the active page URL and saved vault addresses. Blood
 * never parses raw URL strings; it receives clean scheme, host, port, path+query
 * and hash parts.
 */

export const SCHEME_HTTP = 1 as const;
export const SCHEME_HTTPS = 2 as const;
export type UrlScheme = typeof SCHEME_HTTP | typeof SCHEME_HTTPS;

export const MATCH_BASE_DOMAIN = 0 as const;
export const MATCH_HOST = 1 as const;
export const MATCH_STARTS_WITH = 2 as const;
export const MATCH_EXACT = 3 as const;
export const MATCH_REGEX = 4 as const;
export const MATCH_NEVER = 5 as const;

export const STRENGTH_NONE = 0 as const;
export const STRENGTH_BASE_DOMAIN = 1 as const;
export const STRENGTH_HOST = 2 as const;
export const STRENGTH_EXACT = 3 as const;
export type MatchStrength =
  | typeof STRENGTH_NONE
  | typeof STRENGTH_BASE_DOMAIN
  | typeof STRENGTH_HOST
  | typeof STRENGTH_EXACT;

export interface ParsedUrlParts {
  scheme: UrlScheme;
  /** Lowercase ASCII hostname (punycode for IDN, dotted-quad for IPv4, `[...]` for IPv6). */
  host: string;
  /** 0 = default port for its scheme (80 for http, 443 for https); otherwise 1..65535. */
  port: number;
  /** pathname + search, e.g. "/login?next=1". */
  pathQuery: string;
  /** fragment including leading "#", or "". */
  hash: string;
}

const ASCII_CONTROL_RE = /[\u0000-\u001f\u007f]/;
const SCHEME_PREFIX_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//;
const HOST_PORT_PREFIX_RE = /^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/;
const ANY_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

/**
 * Validates a normalized hostname returned by `URL.hostname`.
 * Rejects empty labels (`..`, leading `.`), double trailing dots,
 * overly long hosts (>253) or labels (>63), and non-ASCII characters.
 */
export function isValidNormalizedHost(host: string): boolean {
  if (!host || host.length > 253) return false;
  if (ASCII_CONTROL_RE.test(host)) return false;

  // IPv6 literal from URL.hostname is always bracketed: "[::1]"
  if (host.startsWith('[')) {
    return host.endsWith(']') && host.length >= 4;
  }

  // Allow at most one trailing dot; empty labels are forbidden.
  const withoutTrailing = host.endsWith('.') ? host.slice(0, -1) : host;
  if (!withoutTrailing) return false;
  if (withoutTrailing.startsWith('.') || withoutTrailing.endsWith('.')) return false;

  let labelLen = 0;
  for (let i = 0; i < withoutTrailing.length; i++) {
    const code = withoutTrailing.charCodeAt(i);
    if (code > 0x7f) return false;
    if (code === 0x2e /* '.' */) {
      if (labelLen === 0 || labelLen > 63) return false;
      labelLen = 0;
    } else {
      labelLen++;
      if (labelLen > 63) return false;
    }
  }
  return labelLen > 0 && labelLen <= 63;
}

function extractParts(u: URL): ParsedUrlParts | null {
  let scheme: UrlScheme;
  if (u.protocol === 'http:') {
    scheme = SCHEME_HTTP;
  } else if (u.protocol === 'https:') {
    scheme = SCHEME_HTTPS;
  } else {
    return null;
  }

  const host = u.hostname.toLowerCase();
  if (!isValidNormalizedHost(host)) return null;

  // WHATWG URL sets u.port === '' for the scheme's default port (80 for http, 443 for https).
  let port = 0;
  if (u.port !== '') {
    const parsedPort = Number(u.port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return null;
    }
    port = parsedPort;
  }

  return {
    scheme,
    host,
    port,
    pathQuery: `${u.pathname}${u.search}`,
    hash: u.hash,
  };
}

/**
 * Parses a browser page URL.
 * Only `http:` and `https:` are accepted. Everything else (about:, file:,
 * chrome-extension:, moz-extension:, data:, blob:, opaque, control chars) returns null.
 * `user:password@` is ignored by design.
 */
export function parsePageUrl(raw: string | null | undefined): ParsedUrlParts | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || ASCII_CONTROL_RE.test(trimmed)) return null;

  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return null;
  }
  return extractParts(u);
}

/**
 * Parses a saved vault address.
 * - Without a scheme, read as `https://`.
 * - Other schemes (`androidapp://`, `ssh://`, `mailto:`, `data:`, etc.) return null.
 * - Unparseable values never throw and return null.
 */
export function parseSavedUri(raw: string | null | undefined): ParsedUrlParts | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || ASCII_CONTROL_RE.test(trimmed)) return null;
  if (trimmed.startsWith('/')) return null;

  let candidate: string;
  const schemeMatch = SCHEME_PREFIX_RE.exec(trimmed);
  if (schemeMatch && schemeMatch[1]) {
    const proto = schemeMatch[1].toLowerCase();
    if (proto !== 'http' && proto !== 'https') return null;
    candidate = trimmed;
  } else if (HOST_PORT_PREFIX_RE.test(trimmed)) {
    // Host with explicit port and no scheme, e.g. "localhost:8080/login"
    candidate = `https://${trimmed}`;
  } else if (trimmed.startsWith('[')) {
    // Bare IPv6 literal without scheme, e.g. "[::1]:8080"
    candidate = `https://${trimmed}`;
  } else if (ANY_SCHEME_RE.test(trimmed)) {
    // Non-http(s) scheme without "://", e.g. "mailto:a@b", "about:blank", "javascript:..."
    return null;
  } else {
    candidate = `https://${trimmed}`;
  }

  let u: URL;
  try {
    u = new URL(candidate);
  } catch {
    return null;
  }
  return extractParts(u);
}

/**
 * Normalizes a Bitwarden/Vaultwarden URI `match` field to a u8 code.
 * `null` and `undefined` mean the default (Base Domain, 0).
 * Unknown values map to 255 (never matches).
 */
export function normalizeMatchType(match: number | null | undefined): number {
  if (match === null || match === undefined) return MATCH_BASE_DOMAIN;
  if (typeof match === 'number' && Number.isInteger(match) && match >= 0 && match <= 5) {
    return match;
  }
  return 255;
}
