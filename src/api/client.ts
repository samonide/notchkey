import { bytesToBase64, utf8ToBytes } from '../crypto/bytes.js';
import { validateKdfParams } from '../crypto/kdf.js';
import type { KdfParams } from '../types/vault.js';

const CLIENT_VERSION = '2026.6.0';
const DEVICE_TYPE = '2'; // Chrome / browser extension
const DEVICE_NAME = 'notchkey';
const SCOPE = 'api offline_access';

export class NetworkError extends Error {
  override readonly name = 'NetworkError';
}

export class AuthError extends Error {
  override readonly name = 'AuthError';
}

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

async function safeFetch(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
): Promise<Response> {
  try {
    return await fetchImpl(url, init);
  } catch (err) {
    throw new NetworkError(err instanceof Error ? err.message : 'Server unreachable');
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
  });

  if (res.status === 404 || res.status === 405) {
    res = await safeFetch(fetchImpl, `${serverUrl}/identity/accounts/prelogin`, {
      method: 'POST',
      headers,
      body,
    });
  }

  if (!res.ok) {
    throw new NetworkError(`Server returned ${res.status}`);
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
  });

  // Always parse JSON strictly; captive portal / proxy HTML pages become NetworkError, never AuthError.
  const data = await parseJsonOrNetworkError(res);

  if (!res.ok) {
    const providersRaw = data.TwoFactorProviders ?? data.twoFactorProviders;
    if (Array.isArray(providersRaw) && providersRaw.length > 0) {
      throw new TwoFactorRequiredError(providersRaw.map(String));
    }
    const errCode = typeof data.error === 'string' ? data.error : '';
    const errDesc = typeof data.error_description === 'string' ? data.error_description : '';
    if (/two.?factor|invalid.*token|verification/i.test(errDesc) && opts.twoFactorCode) {
      throw new AuthError('That code did not work. Try the current 6-digit code.');
    }
    if ((res.status === 400 || res.status === 401) && (errCode || errDesc)) {
      throw new AuthError('Email or master password is wrong.');
    }
    throw new NetworkError(`Sign-in failed (${res.status})`);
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
  });

  const data = await parseJsonOrNetworkError(res);

  if (res.status === 400 || res.status === 401) {
    throw new SessionEndedError('Server rejected refresh token');
  }
  if (!res.ok) {
    throw new NetworkError(`Refresh failed (${res.status})`);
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
): Promise<SyncResponse> {
  const res = await safeFetch(fetchImpl, `${serverUrl}/api/sync`, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
  });

  if (res.status === 401) {
    throw new SessionEndedError('Access token expired');
  }
  if (!res.ok) {
    throw new NetworkError(`Sync failed (${res.status})`);
  }

  return (await parseJsonOrNetworkError(res)) as unknown as SyncResponse;
}
