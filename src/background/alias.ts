// Strictly opt-in third-party email alias API adapters (SimpleLogin, Addy.io, Firefox Relay).
// Invariants:
// - Hard refusal unless opts.optIn === true AND a non-empty user API key is supplied (zero network calls).
// - HTTPS-only endpoints (self-hosted overrides reject http://, userinfo, query, and hash).
// - Never logs, returns, or embeds API keys or raw server error bodies in results or errors.
// - Validates returned alias strictly with isValidEmail().

import { isValidEmail } from '../core/alias.js';

export type AliasProvider = 'simplelogin' | 'addyio' | 'relay';

export const ALIAS_REQUEST_TIMEOUT_MS = 10_000;

export const ALIAS_PROVIDER_DEFAULT_BASE_URLS: Readonly<Record<AliasProvider, string>> = {
  simplelogin: 'https://app.simplelogin.io',
  addyio: 'https://app.addy.io',
  relay: 'https://relay.firefox.com',
};

const PROVIDERS = new Set<AliasProvider>(['simplelogin', 'addyio', 'relay']);

export type ProviderAliasErrorReason =
  | 'opt_in_required'
  | 'missing_api_key'
  | 'invalid_provider'
  | 'invalid_base_url'
  | 'http'
  | 'network'
  | 'timeout'
  | 'malformed';

export interface ProviderAliasConfig {
  apiKey: string;
  baseUrl?: string;
  note?: string;
  domain?: string;
}

export interface ProviderAliasOptions {
  optIn: boolean;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export type ProviderAliasResult =
  | { ok: true; provider: AliasProvider; alias: string }
  | { ok: false; reason: ProviderAliasErrorReason };

export function normalizeProviderBaseUrl(
  provider: AliasProvider,
  rawOverride?: string,
): string | null {
  const candidate =
    typeof rawOverride === 'string' && rawOverride.trim().length > 0
      ? rawOverride.trim()
      : ALIAS_PROVIDER_DEFAULT_BASE_URLS[provider];
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
  const pathname = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${pathname}`;
}

function buildProviderRequest(
  provider: AliasProvider,
  baseUrl: string,
  config: ProviderAliasConfig,
): { url: string; headers: Record<string, string>; body: string } {
  const apiKey = config.apiKey.trim();
  const note = typeof config.note === 'string' ? config.note.trim().slice(0, 200) : '';

  switch (provider) {
    case 'simplelogin':
      return {
        url: `${baseUrl}/api/alias/random/new`,
        headers: {
          Authentication: apiKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(note ? { note } : {}),
      };
    case 'addyio': {
      const payload: Record<string, string> = {};
      if (typeof config.domain === 'string' && config.domain.trim()) {
        payload.domain = config.domain.trim().toLowerCase();
      }
      if (note) payload.description = note;
      return {
        url: `${baseUrl}/api/v1/aliases`,
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify(payload),
      };
    }
    case 'relay':
      return {
        url: `${baseUrl}/api/v1/relayaddresses/`,
        headers: {
          Authorization: `Token ${apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(note ? { enabled: true, description: note } : { enabled: true }),
      };
  }
}

function extractAliasFromResponse(provider: AliasProvider, data: unknown): string | null {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  const obj = data as Record<string, unknown>;
  let raw: unknown;
  switch (provider) {
    case 'simplelogin':
      raw = obj.alias;
      break;
    case 'addyio': {
      const inner = obj.data;
      raw = inner && typeof inner === 'object' && !Array.isArray(inner)
        ? (inner as Record<string, unknown>).email
        : undefined;
      break;
    }
    case 'relay':
      raw = obj.full_address;
      break;
  }
  if (typeof raw !== 'string') return null;
  const email = raw.trim();
  return isValidEmail(email) ? email : null;
}

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === 'AbortError' || err.name === 'TimeoutError')
  );
}

export async function createProviderAlias(
  provider: AliasProvider,
  config: ProviderAliasConfig,
  opts: ProviderAliasOptions,
): Promise<ProviderAliasResult> {
  // Hard refusal unless user explicitly opted in (default OFF) and provided a non-empty API key.
  if (opts.optIn !== true) {
    return { ok: false, reason: 'opt_in_required' };
  }
  if (typeof config?.apiKey !== 'string' || config.apiKey.trim().length === 0) {
    return { ok: false, reason: 'missing_api_key' };
  }
  if (!PROVIDERS.has(provider)) {
    return { ok: false, reason: 'invalid_provider' };
  }
  const baseUrl = normalizeProviderBaseUrl(provider, config.baseUrl);
  if (!baseUrl) {
    return { ok: false, reason: 'invalid_base_url' };
  }

  const req = buildProviderRequest(provider, baseUrl, config);
  const fetchFn = opts.fetchFn ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? ALIAS_REQUEST_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetchFn(req.url, {
      method: 'POST',
      headers: req.headers,
      body: req.body,
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, reason: 'http' };
    }
    let data: unknown;
    try {
      data = await res.json();
    } catch {
      return { ok: false, reason: 'malformed' };
    }
    const alias = extractAliasFromResponse(provider, data);
    if (!alias) {
      return { ok: false, reason: 'malformed' };
    }
    return { ok: true, provider, alias };
  } catch (err) {
    return { ok: false, reason: isAbortError(err) ? 'timeout' : 'network' };
  } finally {
    clearTimeout(timer);
  }
}
