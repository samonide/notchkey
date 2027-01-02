import { bytesToBase64, utf8ToBytes } from '../crypto/bytes.js';
import { validateKdfParams } from '../crypto/kdf.js';
import type { KdfParams } from '../types/vault.js';

// The lowest version Vaultwarden 1.38.0 accepts for V2 accounts. It refuses their sign-in below this.
const CLIENT_VERSION = '2026.10.1';
const DEVICE_TYPE = '2'; // Chrome / browser extension
const DEVICE_NAME = 'notchkey';
const SCOPE = 'api offline_access';

interface Limits {
  /** For the whole reply */
  totalMs: number;
  /** Without any data. Starts again with every piece that arrives */
  silenceMs?: number;
  maxBytes: number;
}

const MIB = 1024 * 1024;
// Waiting without an answer stays under 30 s: Chrome stops a background part whose fetch has no
// answer by then, and Firefox stops an idle one.
// Prelogin and token refresh are small lookups on the server.
const QUICK: Limits = { totalMs: 15_000, maxBytes: MIB };
// Sign-in can wait on the server's mail (Vaultwarden gives that 15 s).
const SIGN_IN: Limits = { totalMs: 25_000, maxBytes: MIB };
// A big vault takes time to build and send. Chrome ends any single task after 5 minutes, and an
// unlock can spend about a minute on other requests first, so 4 minutes leaves room for the message.
const SYNC: Limits = { totalMs: 240_000, silenceMs: 25_000, maxBytes: 64 * MIB };
// One item, with up to 500,000 characters of sealed data and its attachments. Also when saving: under 30 s.
const ITEM: Limits = { totalMs: 25_000, maxBytes: 4 * MIB };

export class NetworkError extends Error {
  override readonly name = 'NetworkError';
}

export class AuthError extends Error {
  override readonly name = 'AuthError';
}

/** The credentials were right, but the server turned this account off. */
export class AccountDisabledError extends AuthError {
  constructor(message = 'This account is disabled. Contact whoever runs your server.') {
    super(message);
  }
}

const ACCOUNT_DISABLED_RE = /\b(user|account) (has been|is) (disabled|locked)\b/i;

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
  /** Not checked yet: see `checkAccountKeys`. */
  accountKeys: unknown;
  privateKey: unknown;
}

export interface SyncResponse {
  profile?: {
    key?: string;
    email?: string;
    privateKey?: unknown;
    accountKeys?: unknown;
    organizations?: unknown[];
  };
  ciphers: unknown[];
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
  limit: Limits,
  onData?: () => void,
): Promise<Response> {
  const abort = new AbortController();
  let finished = false;
  let reader: ReadableStreamDefaultReader<Uint8Array<ArrayBuffer>> | undefined;
  let silence: ReturnType<typeof setTimeout> | undefined;
  let stop: (err: Error) => void = () => {};
  const stopped = new Promise<never>((_, reject) => {
    stop = (err) => {
      reject(err);
      abort.abort();
    };
  });
  const noAnswer = () =>
    stop(new NetworkError('No answer in time. Check the address, or your VPN.'));
  const waitForData = () => {
    clearTimeout(silence);
    if (limit.silenceMs) silence = setTimeout(noAnswer, limit.silenceMs);
  };

  const load = async (): Promise<Response> => {
    const res = await fetchImpl(url, {
      ...init,
      signal: abort.signal,
      redirect: 'manual',
      cache: 'no-store', // Chrome would keep a permanent redirect even after the server is fixed
    });
    // Browsers hide the status and target of a redirect they were told not to follow
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      throw new RedirectedError(
        'That address redirects somewhere else. Enter your server’s final address.',
      );
    }
    const chunks: Uint8Array<ArrayBuffer>[] = [];
    let size = 0;
    reader = res.body?.getReader();
    // A piece can still arrive after a limit ended the request, so check before going on
    while (reader && !finished) {
      waitForData();
      onData?.();
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit.maxBytes) {
        const err = new ServerError('The server sent more data than expected, so notchkey stopped.');
        stop(err);
        throw err;
      }
      chunks.push(value);
    }
    return new Response(chunks.length > 0 ? new Blob(chunks) : null, {
      status: res.status,
      headers: res.headers,
    });
  };

  waitForData();
  // With a silence limit, running out of total time means data was still arriving
  const total = setTimeout(
    limit.silenceMs
      ? () => stop(new ServerError('Your vault took too long to download. Try again.'))
      : noAnswer,
    limit.totalMs,
  );
  try {
    return await Promise.race([load(), stopped]);
  } catch (err) {
    if (err instanceof NetworkError || err instanceof ServerError) throw err;
    throw new NetworkError('No answer. Check the address, your VPN, or that your browser trusts the server’s HTTPS certificate.');
  } finally {
    finished = true;
    void reader?.cancel().catch(() => {});
    clearTimeout(silence);
    clearTimeout(total);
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
  }, QUICK);

  if (res.status === 404 || res.status === 405) {
    res = await safeFetch(fetchImpl, `${serverUrl}/identity/accounts/prelogin`, {
      method: 'POST',
      headers,
      body,
    }, QUICK);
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
  }, SIGN_IN);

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
    if (ACCOUNT_DISABLED_RE.test(detail)) {
      throw new AccountDisabledError();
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
    accountKeys: data.AccountKeys ?? data.accountKeys,
    privateKey: data.PrivateKey ?? data.privateKey,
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
  }, QUICK);

  if (!res.ok && res.status !== 400 && res.status !== 401) {
    throwForHttpStatus(res.status);
  }

  const data = await parseJsonOrNetworkError(res);

  if (res.status === 400 || res.status === 401) {
    const desc = extractServerErrorText(data);
    if (ACCOUNT_DISABLED_RE.test(desc)) {
      throw new AccountDisabledError();
    }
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
  }, SYNC, onData);

  if (res.status === 401) {
    throw new SessionEndedError('Access token expired');
  }
  if (!res.ok) {
    throwForHttpStatus(res.status);
    throw new ServerError(`Sync failed (${res.status}).`);
  }

  const ct = res.headers.get('content-type') || '';
  const text = await res.text();
  if (ct && !/json/i.test(ct)) {
    throw new NetworkError('Unexpected response from server. Check your network or VPN.');
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new NetworkError('Unexpected response from server. Check your network or VPN.');
  }
  if (
    !data ||
    typeof data !== 'object' ||
    Array.isArray(data) ||
    !Array.isArray((data as { ciphers?: unknown }).ciphers)
  ) {
    throw new ServerError('The server sent an incomplete answer. Your saved logins were kept.');
  }
  return data as SyncResponse;
}

const apiHeaders = (accessToken: string) => ({
  Authorization: `Bearer ${accessToken}`,
  Accept: 'application/json',
  'Bitwarden-Client-Version': CLIENT_VERSION,
});

async function getObject(url: string, accessToken: string, fetchImpl: typeof fetch): Promise<Record<string, unknown> | null> {
  const res = await safeFetch(fetchImpl, url, { method: 'GET', headers: apiHeaders(accessToken) }, ITEM);
  if (res.status === 401) throw new SessionEndedError('Access token expired');
  throwForHttpStatus(res.status);
  const data = await parseJsonOrNetworkError(res);
  return res.ok ? data : null;
}

export async function fetchProfile(
  serverUrl: string,
  accessToken: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Record<string, unknown>> {
  const profile = await getObject(`${serverUrl}/api/accounts/profile`, accessToken, fetchImpl);
  if (!profile) throw new ServerError('The server refused to show your account.');
  return profile;
}

/** Null when the server says that this account has no such item. */
export function fetchCipher(
  serverUrl: string,
  accessToken: string,
  id: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Record<string, unknown> | null> {
  return getObject(`${serverUrl}/api/ciphers/${encodeURIComponent(id)}`, accessToken, fetchImpl);
}

/**
 * Sends a new item, or a changed one when there is an id. Never repeats. Any answer can come after the item
 * was written, and so can no answer: the caller must look at the server to know. 401 means that nothing ran.
 */
export async function sendCipher(
  serverUrl: string,
  accessToken: string,
  id: string | null,
  body: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  id: string | null;
  refusal: string | null;
  status: number;
  cipher?: Record<string, unknown>;
}> {
  const res = await safeFetch(fetchImpl, `${serverUrl}/api/ciphers${id === null ? '' : `/${encodeURIComponent(id)}`}`, {
    method: id === null ? 'POST' : 'PUT',
    headers: { ...apiHeaders(accessToken), 'Content-Type': 'application/json' },
    body,
  }, ITEM);
  if (res.status === 401) throw new SessionEndedError('Access token expired');
  throwForHttpStatus(res.status);
  const data = await parseJsonOrNetworkError(res);
  return {
    id: res.ok && typeof data.id === 'string' ? data.id : null,
    refusal: res.ok ? null : extractServerErrorText(data),
    status: res.status,
    ...(res.ok ? { cipher: data } : {}),
  };
}

export interface FolderResponse {
  id: string;
  name: string;
  revisionDate?: string | null;
}

const MAX_RESOURCE_ID_LEN = 128;
const SAFE_SERVER_URL_RE = /^https?:\/\/[^/\s?#]+(?:\/[^?\s#]*)?$/i;
const UNSAFE_ID_CHAR_RE = /[\u0000-\u001f\u007f/\\?#]/;

function assertSafeServerUrl(serverUrl: string): void {
  if (typeof serverUrl !== 'string' || !SAFE_SERVER_URL_RE.test(serverUrl)) {
    throw new NetworkError('Invalid server address.');
  }
}

function assertAccessToken(accessToken: string): void {
  if (typeof accessToken !== 'string' || accessToken.length === 0 || /[\r\n]/.test(accessToken)) {
    throw new SessionEndedError('Access token expired');
  }
}

function assertSafeId(id: string): void {
  if (
    typeof id !== 'string' ||
    id.length === 0 ||
    id.length > MAX_RESOURCE_ID_LEN ||
    id.trim() !== id ||
    id === '.' ||
    id === '..' ||
    UNSAFE_ID_CHAR_RE.test(id)
  ) {
    throw new Error('Invalid resource ID.');
  }
}

function assertEncryptedFolderName(encryptedName: string): void {
  if (typeof encryptedName !== 'string' || encryptedName.trim().length === 0) {
    throw new Error('Encrypted folder name required.');
  }
}

function throwForMutationStatus(res: Response, notFoundMessage: string): void {
  if (res.status === 401) throw new SessionEndedError('Access token expired');
  throwForHttpStatus(res.status);
  if (res.status === 404) throw new ServerError(notFoundMessage);
  if (!res.ok) throw new ServerError('The server refused the request.');
}

async function parseOptionalJsonObject(res: Response): Promise<Record<string, unknown> | null> {
  if (res.status === 204) return null;
  const text = await res.text();
  if (text.trim().length === 0) return null;
  const ct = res.headers.get('content-type') || '';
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

function parseFolderResponse(data: Record<string, unknown>): FolderResponse {
  if (typeof data.id !== 'string' || data.id.length === 0 || typeof data.name !== 'string') {
    throw new ServerError('The server sent an incomplete folder response.');
  }
  const out: FolderResponse = { id: data.id, name: data.name };
  if (typeof data.revisionDate === 'string' || data.revisionDate === null) {
    out.revisionDate = data.revisionDate;
  }
  return out;
}

/** Moves an item to Trash (soft delete). */
export async function softDeleteCipher(
  serverUrl: string,
  accessToken: string,
  id: string,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  assertSafeServerUrl(serverUrl);
  assertAccessToken(accessToken);
  assertSafeId(id);
  const res = await safeFetch(
    fetchImpl,
    `${serverUrl}/api/ciphers/${encodeURIComponent(id)}/delete`,
    { method: 'PUT', headers: apiHeaders(accessToken) },
    ITEM,
  );
  throwForMutationStatus(res, 'Item not found.');
}

/** Restores a trashed item; returns updated cipher JSON when the server includes a body. */
export async function restoreCipher(
  serverUrl: string,
  accessToken: string,
  id: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Record<string, unknown> | null> {
  assertSafeServerUrl(serverUrl);
  assertAccessToken(accessToken);
  assertSafeId(id);
  const res = await safeFetch(
    fetchImpl,
    `${serverUrl}/api/ciphers/${encodeURIComponent(id)}/restore`,
    { method: 'PUT', headers: apiHeaders(accessToken) },
    ITEM,
  );
  throwForMutationStatus(res, 'Item not found.');
  return parseOptionalJsonObject(res);
}

/** Permanently deletes an item. */
export async function permanentDeleteCipher(
  serverUrl: string,
  accessToken: string,
  id: string,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  assertSafeServerUrl(serverUrl);
  assertAccessToken(accessToken);
  assertSafeId(id);
  const res = await safeFetch(
    fetchImpl,
    `${serverUrl}/api/ciphers/${encodeURIComponent(id)}`,
    { method: 'DELETE', headers: apiHeaders(accessToken) },
    ITEM,
  );
  throwForMutationStatus(res, 'Item not found.');
}

/** Creates a folder with an already-encrypted name. */
export async function createFolder(
  serverUrl: string,
  accessToken: string,
  encryptedName: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FolderResponse> {
  assertSafeServerUrl(serverUrl);
  assertAccessToken(accessToken);
  assertEncryptedFolderName(encryptedName);
  const res = await safeFetch(
    fetchImpl,
    `${serverUrl}/api/folders`,
    {
      method: 'POST',
      headers: { ...apiHeaders(accessToken), 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: encryptedName }),
    },
    QUICK,
  );
  throwForMutationStatus(res, 'Folder not found.');
  return parseFolderResponse(await parseJsonOrNetworkError(res));
}

/** Renames an existing folder with an already-encrypted name. */
export async function renameFolder(
  serverUrl: string,
  accessToken: string,
  id: string,
  encryptedName: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FolderResponse> {
  assertSafeServerUrl(serverUrl);
  assertAccessToken(accessToken);
  assertSafeId(id);
  assertEncryptedFolderName(encryptedName);
  const res = await safeFetch(
    fetchImpl,
    `${serverUrl}/api/folders/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      headers: { ...apiHeaders(accessToken), 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: encryptedName }),
    },
    QUICK,
  );
  throwForMutationStatus(res, 'Folder not found.');
  return parseFolderResponse(await parseJsonOrNetworkError(res));
}

/** Deletes a folder by ID. */
export async function deleteFolder(
  serverUrl: string,
  accessToken: string,
  id: string,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  assertSafeServerUrl(serverUrl);
  assertAccessToken(accessToken);
  assertSafeId(id);
  const res = await safeFetch(
    fetchImpl,
    `${serverUrl}/api/folders/${encodeURIComponent(id)}`,
    { method: 'DELETE', headers: apiHeaders(accessToken) },
    QUICK,
  );
  throwForMutationStatus(res, 'Folder not found.');
}
