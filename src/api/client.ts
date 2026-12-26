import { bytesToBase64, utf8ToBytes } from '../crypto/bytes.js';
import { validateKdfParams } from '../crypto/kdf.js';
import type { KdfParams } from '../types/vault.js';

// The lowest version Vaultwarden 1.38.0 accepts for V2 accounts. It refuses their sign-in below this.
const CLIENT_VERSION = '2026.10.1';
const DEVICE_TYPE = '2'; // Chrome / browser extension
const DEVICE_NAME = 'notchkey';
const SCOPE = 'api offline_access';

// Both limits stay under 30 s: Chrome stops a background part whose fetch has no answer by then,
// and Firefox stops an idle one.
// Prelogin and token refresh are small lookups on the server.
const QUICK_LIMIT_MS = 15_000;
// Sign-in can wait on the server's mail (Vaultwarden gives that 15 s), and a big vault takes time to build.
const SLOW_LIMIT_MS = 25_000;

/** `totalMs` covers the whole reply. `silenceMs` starts again with every piece that arrives. */
type TimeLimit = { totalMs: number } | { silenceMs: number };

export class NetworkError extends Error {
  override readonly name = 'NetworkError';
}

export class AuthError extends Error {
  override readonly name = 'AuthError';
}

/** The credentials were right, but the server turned this account off. */
export class AccountDisabledError extends AuthError {}

export class ServerError extends Error {
  override readonly name = 'ServerError';
}

/** The server points somewhere else. Following it could hand the login hash or a token to another host. */
export class RedirectedError extends ServerError {}

/** The server answered and refused this sign-in, for a reason other than wrong credentials. */
export class RefusedError extends ServerError {}

export class SessionEndedError extends Error {
  override readonly name = 'SessionEndedError';
}

export class TwoFactorRequiredError extends Error {
  override readonly name = 'TwoFactorRequiredError';
  readonly providers: string[];
  readonly supportsAuthenticator: boolean;

  constructor(providers: string[]) {
    super('Two-step verification required');
    this.providers = providers;
    this.supportsAuthenticator = providers.includes('0');
  }
}

export interface TokenResult {
  accessToken: string;
  refreshToken: string | null;
  wrappedUserKey: string;
}

export interface SyncResponse {
  profile?: {
    key?: string;
    email?: string;
  };
  ciphers?: unknown[];
}

export async function parseJsonOrNetworkError(res: Response): Promise<Record<string, unknown>> {
  const ct = res.headers.get('content-type') || '';
  const text = await res.text();
  if (ct && !/json/i.test(ct)) {
    throw new NetworkError('Unexpected response from server. Check your network or VPN.');
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Not a JSON object');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new NetworkError('Unexpected response from server. Check your network or VPN.');
  }
}

function parseKdfResponse(data: Record<string, unknown>): KdfParams {
  const nested =
    data.kdfSettings && typeof data.kdfSettings === 'object'
      ? (data.kdfSettings as Record<string, unknown>)
      : null;

  const kdf = nested?.kdfType ?? data.kdf ?? data.Kdf;
  const iterations = nested?.iterations ?? data.kdfIterations ?? data.KdfIterations;
  const memory = nested?.memory ?? data.kdfMemory ?? data.KdfMemory;
  const parallelism = nested?.parallelism ?? data.kdfParallelism ?? data.KdfParallelism;

  return validateKdfParams({ kdf, iterations, memory, parallelism });
}

// Reads the whole reply here, so the time limit also covers a server that stops halfway.
async function safeFetch(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  limit: TimeLimit,
  onData?: () => void,
): Promise<Response> {
  const abort = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let expire: () => void = () => {};
  const expired = new Promise<never>((_, reject) => {
    expire = () => {
      reject(new NetworkError('No answer in time. Check the address, or your VPN.'));
      abort.abort();
    };
  });
  const startTimer = (ms: number) => {
    clearTimeout(timer);
    timer = setTimeout(expire, ms);
  };

  const load = async (): Promise<Response> => {
    const res = await fetchImpl(url, { ...init, signal: abort.signal, redirect: 'manual' });
    // Browsers hide the status and target of a redirect they were told not to follow
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      throw new RedirectedError(
        'That address redirects somewhere else. Enter your server’s final address.',
      );
    }
    const chunks: Uint8Array<ArrayBuffer>[] = [];
    const reader = res.body?.getReader();
    while (reader) {
      if ('silenceMs' in limit) startTimer(limit.silenceMs);
      onData?.();
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    return new Response(chunks.length > 0 ? new Blob(chunks) : null, {
      status: res.status,
      headers: res.headers,
    });
  };

  startTimer('totalMs' in limit ? limit.totalMs : limit.silenceMs);
  try {
    return await Promise.race([load(), expired]);
  } catch (err) {
    if (err instanceof NetworkError || err instanceof ServerError) throw err;
    throw new NetworkError('No answer. Check the address, or your VPN.');
  } finally {
    clearTimeout(timer);
  }
}

function extractServerErrorText(data: Record<string, unknown>): string {
  const errModel =
    data.errorModel && typeof data.errorModel === 'object'
      ? (data.errorModel as Record<string, unknown>)
      : null;
  const candidates = [
    errModel?.message,
    errModel?.Message,
    data.message,
    data.Message,
    data.error_description,
    data.error,
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim().length > 0) {
      return c.trim();
    }
  }
  return '';
}

function throwForHttpStatus(status: number): void {
  if (status === 429) {
    throw new ServerError('Too many tries. Wait a moment and try again.');
  }
  if (status >= 500) {
    throw new ServerError('The server had a problem. Try again in a moment.');
  }
}

export async function fetchPrelogin(
  serverUrl: string,
  email: string,
  fetchImpl: typeof fetch = fetch,
): Promise<KdfParams> {
  const body = JSON.stringify({ email: email.trim().toLowerCase() });
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };

  // Vaultwarden 1.38+ / V2 endpoint, with fallback to legacy /identity/accounts/prelogin
  let res = await safeFetch(fetchImpl, `${serverUrl}/identity/accounts/prelogin/password`, {
    method: 'POST',
    headers,
    body,
  }, { totalMs: QUICK_LIMIT_MS });

  if (res.status === 404 || res.status === 405) {
    res = await safeFetch(fetchImpl, `${serverUrl}/identity/accounts/prelogin`, {
      method: 'POST',
      headers,
      body,
    }, { totalMs: QUICK_LIMIT_MS });
  }

  if (!res.ok) {
    throwForHttpStatus(res.status);
    throw new ServerError(`Server returned ${res.status}.`);
  }

  const data = await parseJsonOrNetworkError(res);
  return parseKdfResponse(data);
}

export async function requestPasswordToken(
  opts: {
    serverUrl: string;
    email: string;
    passwordHash: string;
    deviceId: string;
    twoFactorCode?: string;
  },
  fetchImpl: typeof fetch = fetch,
): Promise<TokenResult> {
  const normalizedEmail = opts.email.trim().toLowerCase();
  const form = new URLSearchParams({
    grant_type: 'password',
    username: normalizedEmail,
    password: opts.passwordHash,
    scope: SCOPE,
    client_id: 'browser',
    deviceType: DEVICE_TYPE,
    deviceIdentifier: opts.deviceId,
    deviceName: DEVICE_NAME,
  });

  if (opts.twoFactorCode) {
    form.set('twoFactorToken', opts.twoFactorCode.replace(/\s+/g, ''));
    form.set('twoFactorProvider', '0');
    form.set('twoFactorRemember', '0');
  }

  const res = await safeFetch(fetchImpl, `${opts.serverUrl}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      'Bitwarden-Client-Version': CLIENT_VERSION,
      'Auth-Email': bytesToBase64(utf8ToBytes(normalizedEmail)),
    },
    body: form.toString(),
  }, { totalMs: SLOW_LIMIT_MS });

  // Check 429 / 5xx before JSON parsing so reverse-proxy rate-limit or error pages
  // report the true server condition instead of looking offline.
  if (!res.ok) {
    throwForHttpStatus(res.status);
  }

  // Always parse JSON strictly; captive portal / proxy HTML pages become NetworkError, never AuthError.
  const data = await parseJsonOrNetworkError(res);

  if (!res.ok) {
    const providersRaw = data.TwoFactorProviders ?? data.twoFactorProviders;
    if (Array.isArray(providersRaw) && providersRaw.length > 0) {
      throw new TwoFactorRequiredError(providersRaw.map(String));
    }
    const detail = extractServerErrorText(data);
    const code = typeof data.error === 'string' ? data.error : '';
    if (code === 'invalid_client_version' || code === 'version_header_missing') {
      throw new RefusedError(
        'This server needs a newer version of notchkey. Update notchkey, then try again.',
      );
    }
    if (/\bsso\b|single sign-on/i.test(detail)) {
      throw new RefusedError(
        'This server only allows single sign-on (SSO), which notchkey doesn’t support yet.',
      );
    }
    if (/verify your email|email.*not.*verified/i.test(detail)) {
      throw new RefusedError('Verify your email address with your server first, then try again.');
    }
    if (/\b(user|account) (has been|is) (disabled|locked)/i.test(detail)) {
      throw new AccountDisabledError('This account is disabled. Contact whoever runs your server.');
    }
    if (
      opts.twoFactorCode &&
      /totp|two.?factor|invalid.*(token|code)|verification/i.test(detail)
    ) {
      throw new AuthError('That code did not work. Try the current 6-digit code.');
    }
    if (/(username|email) or (master )?password is (incorrect|invalid|wrong)/i.test(detail)) {
      throw new AuthError('Email or master password is wrong.');
    }
    // Never blame the password for a refusal we don't recognise.
    throw new RefusedError('The server refused the sign-in. Contact whoever runs your server.');
  }

  const accessToken = String(data.access_token ?? '');
  const refreshToken = typeof data.refresh_token === 'string' ? data.refresh_token : null;

  // V2 user key may be in UserDecryptionOptions.masterPasswordUnlock.masterKeyWrappedUserKey
  const udo = data.UserDecryptionOptions as
    | { masterPasswordUnlock?: { masterKeyWrappedUserKey?: string } }
    | undefined;
  const wrappedUserKey = String(
    udo?.masterPasswordUnlock?.masterKeyWrappedUserKey ?? data.Key ?? data.key ?? '',
  );

  if (!accessToken || !wrappedUserKey) {
    throw new NetworkError('Server response did not include vault keys.');
  }

  return {
    accessToken,
    refreshToken,
    wrappedUserKey,
  };
}

export async function refreshAccessToken(
  opts: {
    serverUrl: string;
    refreshToken: string;
  },
  fetchImpl: typeof fetch = fetch,
): Promise<{ accessToken: string; refreshToken: string | null }> {
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: 'browser',
    refresh_token: opts.refreshToken,
  });

  const res = await safeFetch(fetchImpl, `${opts.serverUrl}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      'Bitwarden-Client-Version': CLIENT_VERSION,
    },
    body: form.toString(),
  }, { totalMs: QUICK_LIMIT_MS });

  if (!res.ok && res.status !== 400 && res.status !== 401) {
    throwForHttpStatus(res.status);
  }

  const data = await parseJsonOrNetworkError(res);

  if (res.status === 400 || res.status === 401) {
    throw new SessionEndedError('Server rejected refresh token');
  }
  if (!res.ok) {
    throw new ServerError(`Refresh failed (${res.status}).`);
  }

  const accessToken = String(data.access_token ?? '');
  if (!accessToken) {
    throw new SessionEndedError('Refresh returned no access token');
  }
  return {
    accessToken,
    refreshToken: typeof data.refresh_token === 'string' ? data.refresh_token : opts.refreshToken,
  };
}

export async function fetchSync(
  serverUrl: string,
  accessToken: string,
  fetchImpl: typeof fetch = fetch,
  onData?: () => void,
): Promise<SyncResponse> {
  const res = await safeFetch(fetchImpl, `${serverUrl}/api/sync`, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
  }, { silenceMs: SLOW_LIMIT_MS }, onData);

  if (res.status === 401) {
    throw new SessionEndedError('Access token expired');
  }
  if (!res.ok) {
    throwForHttpStatus(res.status);
    throw new ServerError(`Sync failed (${res.status}).`);
  }

  return (await parseJsonOrNetworkError(res)) as unknown as SyncResponse;
}
