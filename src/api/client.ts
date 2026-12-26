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
  kdf: KdfParams;
}

export interface SyncResponse {
  profile?: {
    key?: string;
    email?: string;
  };
  ciphers?: unknown[];
}

function parseKdfResponse(data: Record<string, unknown>): KdfParams {
  const nested =
    data.kdfSettings && typeof data.kdfSettings === 'object'
      ? (data.kdfSettings as Record<string, unknown>)
      : null;

  const kdf = Number(nested?.kdfType ?? data.kdf ?? data.Kdf ?? 0);
  const iterations = Number(
    nested?.iterations ?? data.kdfIterations ?? data.KdfIterations ?? 600000,
  );

  if (kdf === 1) {
    const memory = Number(nested?.memory ?? data.kdfMemory ?? data.KdfMemory ?? 64);
    const parallelism = Number(
      nested?.parallelism ?? data.kdfParallelism ?? data.KdfParallelism ?? 4,
    );
    return { kdf: 1, iterations, memory, parallelism };
  }
  return { kdf: 0, iterations };
}

async function safeFetch(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, init);
  } catch (err) {
    throw new NetworkError(err instanceof Error ? err.message : 'Server unreachable');
  }
}

export async function fetchPrelogin(serverUrl: string, email: string): Promise<KdfParams> {
  const body = JSON.stringify({ email: email.trim().toLowerCase() });
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };

  // Vaultwarden 1.38+ / V2 endpoint, with fallback to legacy /identity/accounts/prelogin
  let res = await safeFetch(`${serverUrl}/identity/accounts/prelogin/password`, {
    method: 'POST',
    headers,
    body,
  });

  if (res.status === 404 || res.status === 405) {
    res = await safeFetch(`${serverUrl}/identity/accounts/prelogin`, {
      method: 'POST',
      headers,
      body,
    });
  }

  if (!res.ok) {
    throw new NetworkError(`Server returned ${res.status}`);
  }

  const data = (await res.json()) as Record<string, unknown>;
  return parseKdfResponse(data);
}

export async function requestPasswordToken(opts: {
  serverUrl: string;
  email: string;
  passwordHash: string;
  deviceId: string;
  twoFactorCode?: string;
}): Promise<TokenResult> {
  const form = new URLSearchParams({
    grant_type: 'password',
    username: opts.email.trim().toLowerCase(),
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

  const res = await safeFetch(`${opts.serverUrl}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      'Bitwarden-Client-Version': CLIENT_VERSION,
      'Auth-Email': btoa(opts.email.trim().toLowerCase()),
    },
    body: form.toString(),
  });

  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;

  if (!res.ok) {
    // Check for 2FA challenge
    const providersRaw = data.TwoFactorProviders ?? data.twoFactorProviders;
    if (Array.isArray(providersRaw) && providersRaw.length > 0) {
      throw new TwoFactorRequiredError(providersRaw.map(String));
    }
    const errDesc = String(data.error_description ?? data.error ?? '');
    if (/two.?factor|invalid.*token|verification/i.test(errDesc) && opts.twoFactorCode) {
      throw new AuthError('That code did not work. Try the current 6-digit code.');
    }
    if (res.status === 400 || res.status === 401) {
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
    throw new AuthError('Server response did not include vault keys.');
  }

  return {
    accessToken,
    refreshToken,
    wrappedUserKey,
    kdf: parseKdfResponse(data),
  };
}

export async function refreshAccessToken(opts: {
  serverUrl: string;
  refreshToken: string;
}): Promise<{ accessToken: string; refreshToken: string | null }> {
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: 'browser',
    refresh_token: opts.refreshToken,
  });

  const res = await safeFetch(`${opts.serverUrl}/identity/connect/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
      'Bitwarden-Client-Version': CLIENT_VERSION,
    },
    body: form.toString(),
  });

  if (res.status === 400 || res.status === 401) {
    throw new SessionEndedError('Server rejected refresh token');
  }
  if (!res.ok) {
    throw new NetworkError(`Refresh failed (${res.status})`);
  }

  const data = (await res.json()) as Record<string, unknown>;
  const accessToken = String(data.access_token ?? '');
  if (!accessToken) {
    throw new SessionEndedError('Refresh returned no access token');
  }
  return {
    accessToken,
    refreshToken: typeof data.refresh_token === 'string' ? data.refresh_token : opts.refreshToken,
  };
}

export async function fetchSync(serverUrl: string, accessToken: string): Promise<SyncResponse> {
  const res = await safeFetch(`${serverUrl}/api/sync`, {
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

  return (await res.json()) as SyncResponse;
}
