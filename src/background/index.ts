import {
  AuthError,
  fetchPrelogin,
  fetchSync,
  NetworkError,
  refreshAccessToken,
  requestPasswordToken,
  SessionEndedError,
  TwoFactorRequiredError,
} from '../api/client.js';
import { normalizeServerUrl, serverDisplayHost } from '../api/url.js';
import { base64ToBytes, bytesToBase64 } from '../crypto/bytes.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../crypto/kdf.js';
import {
  decryptVaultItems,
  unwrapUserKey,
  type RawCipher,
  type UnwrappedUserKey,
} from '../crypto/vault.js';
import { computeLockAt, resolveSessionStatus } from '../lock/state.js';
import { ext } from '../platform/ext.js';
import type { BgRequest, BgResponse, PopupStateSnapshot } from '../types/messages.js';
import type {
  LockReason,
  StayDuration,
  StoredAccount,
  StoredPrefs,
  StoredSyncCache,
  ThemeMode,
  VaultItemSummary,
} from '../types/vault.js';

const ALARM_AUTOLOCK = 'notchkey-autolock';

const LOCAL_ACCOUNT = 'account';
const LOCAL_SYNC_CACHE = 'syncCache';
const LOCAL_PREFS = 'prefs';
const LOCAL_LOCK_REASON = 'lockReason';

const SESSION_KEY_B64 = 'userKeyB64';
const SESSION_KEY_VER = 'userKeyVersion';
const SESSION_LOCK_AT = 'lockAt';
const SESSION_STAY = 'stayDuration';

let syncInFlight = false;
let lastSyncOffline = false;

async function ensureTrustedSessionAccess(): Promise<void> {
  try {
    await ext.storage.session.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });
  } catch {
    // Firefox restricts storage.session to trusted contexts by default and may not expose setAccessLevel.
  }
}

void ensureTrustedSessionAccess();

interface SessionData {
  userKey: UnwrappedUserKey | null;
  lockAt: number | null;
  stayDuration: StayDuration | null;
}

async function readSession(): Promise<SessionData> {
  const raw = await ext.storage.session.get([
    SESSION_KEY_B64,
    SESSION_KEY_VER,
    SESSION_LOCK_AT,
    SESSION_STAY,
  ]);
  const keyB64 = typeof raw[SESSION_KEY_B64] === 'string' ? raw[SESSION_KEY_B64] : null;
  const ver = raw[SESSION_KEY_VER] === 2 ? 2 : raw[SESSION_KEY_VER] === 1 ? 1 : null;
  const lockAt = typeof raw[SESSION_LOCK_AT] === 'number' ? raw[SESSION_LOCK_AT] : null;
  const stayDuration =
    typeof raw[SESSION_STAY] === 'string' ? (raw[SESSION_STAY] as StayDuration) : null;

  return {
    userKey: keyB64 && ver ? { version: ver, rawKey: base64ToBytes(keyB64) } : null,
    lockAt,
    stayDuration,
  };
}

async function writeSession(
  userKey: UnwrappedUserKey,
  stayDuration: StayDuration,
  lockAt: number | null,
): Promise<void> {
  await ensureTrustedSessionAccess();
  await ext.storage.session.set({
    [SESSION_KEY_B64]: bytesToBase64(userKey.rawKey),
    [SESSION_KEY_VER]: userKey.version,
    [SESSION_LOCK_AT]: lockAt,
    [SESSION_STAY]: stayDuration,
  });
  await scheduleAutoLock(lockAt);
}

async function clearSession(): Promise<void> {
  await ext.storage.session.clear();
  await ext.alarms.clear(ALARM_AUTOLOCK);
}

async function scheduleAutoLock(lockAt: number | null): Promise<void> {
  await ext.alarms.clear(ALARM_AUTOLOCK);
  if (lockAt !== null) {
    await ext.alarms.create(ALARM_AUTOLOCK, { when: lockAt });
  }
}

async function readLocal(): Promise<{
  account: StoredAccount | null;
  syncCache: StoredSyncCache | null;
  prefs: StoredPrefs;
  lockReason: LockReason | null;
}> {
  const raw = await ext.storage.local.get([
    LOCAL_ACCOUNT,
    LOCAL_SYNC_CACHE,
    LOCAL_PREFS,
    LOCAL_LOCK_REASON,
  ]);
  const account = (raw[LOCAL_ACCOUNT] as StoredAccount | undefined) ?? null;
  const syncCache = (raw[LOCAL_SYNC_CACHE] as StoredSyncCache | undefined) ?? null;
  const prefsRaw = raw[LOCAL_PREFS] as Partial<StoredPrefs> | undefined;
  const prefs: StoredPrefs = {
    stayDuration: prefsRaw?.stayDuration ?? '12h',
    theme: prefsRaw?.theme ?? null,
  };
  const lockReason = (raw[LOCAL_LOCK_REASON] as LockReason | undefined) ?? null;
  return { account, syncCache, prefs, lockReason };
}

async function lockWithReason(reason: LockReason): Promise<void> {
  await clearSession();
  await ext.storage.local.set({ [LOCAL_LOCK_REASON]: reason });
}

async function buildSnapshot(): Promise<PopupStateSnapshot> {
  const [{ account, syncCache, prefs, lockReason }, session] = await Promise.all([
    readLocal(),
    readSession(),
  ]);

  const stayDuration = session.stayDuration ?? prefs.stayDuration;
  const resolved = resolveSessionStatus({
    hasAccount: Boolean(account),
    hasSessionKey: Boolean(session.userKey),
    lockAt: session.lockAt,
    stayDuration,
    storedLockReason: lockReason,
  });

  if (resolved.expiredNow && resolved.lockReason) {
    await lockWithReason(resolved.lockReason);
  }

  let items: VaultItemSummary[] = [];
  if (resolved.state === 'unlocked' && session.userKey && syncCache?.ciphers) {
    items = await decryptVaultItems(syncCache.ciphers as RawCipher[], session.userKey);
  }

  const screen =
    resolved.state === 'unlocked' && !syncCache
      ? 'syncing'
      : resolved.state;

  return {
    screen,
    serverUrl: account?.serverUrl ?? null,
    serverHost: account ? serverDisplayHost(account.serverUrl) : null,
    email: account?.email ?? null,
    stayDuration: prefs.stayDuration,
    lockAt: resolved.state === 'unlocked' ? session.lockAt : null,
    lockReason: resolved.lockReason,
    syncedAt: syncCache?.syncedAt ?? null,
    offline: lastSyncOffline,
    syncing: syncInFlight,
    theme: prefs.theme,
    items,
  };
}

async function performSync(account: StoredAccount): Promise<'ok' | 'offline' | 'session_ended'> {
  if (!account.accessToken && !account.refreshToken) {
    return 'session_ended';
  }
  syncInFlight = true;
  try {
    let token = account.accessToken;
    let updatedAccount = account;

    const runWithToken = async (tok: string) => fetchSync(updatedAccount.serverUrl, tok);

    let syncData;
    try {
      if (!token) throw new SessionEndedError('No access token');
      syncData = await runWithToken(token);
    } catch (err) {
      if (err instanceof SessionEndedError && updatedAccount.refreshToken) {
        const refreshed = await refreshAccessToken({
          serverUrl: updatedAccount.serverUrl,
          refreshToken: updatedAccount.refreshToken,
        });
        updatedAccount = {
          ...updatedAccount,
          accessToken: refreshed.accessToken,
          refreshToken: refreshed.refreshToken,
        };
        await ext.storage.local.set({ [LOCAL_ACCOUNT]: updatedAccount });
        syncData = await runWithToken(refreshed.accessToken);
      } else {
        throw err;
      }
    }

    const wrappedUserKey = syncData.profile?.key || updatedAccount.wrappedUserKey;
    if (wrappedUserKey !== updatedAccount.wrappedUserKey) {
      updatedAccount = { ...updatedAccount, wrappedUserKey };
      await ext.storage.local.set({ [LOCAL_ACCOUNT]: updatedAccount });
    }

    const cache: StoredSyncCache = {
      syncedAt: Date.now(),
      ciphers: Array.isArray(syncData.ciphers) ? syncData.ciphers : [],
    };
    await ext.storage.local.set({ [LOCAL_SYNC_CACHE]: cache });
    lastSyncOffline = false;
    return 'ok';
  } catch (err) {
    if (err instanceof SessionEndedError) {
      const stripped: StoredAccount = {
        ...account,
        accessToken: null,
        refreshToken: null,
      };
      await ext.storage.local.set({ [LOCAL_ACCOUNT]: stripped });
      await lockWithReason({ kind: 'session_ended', at: Date.now() });
      return 'session_ended';
    }
    if (err instanceof NetworkError) {
      lastSyncOffline = true;
      return 'offline';
    }
    lastSyncOffline = true;
    return 'offline';
  } finally {
    syncInFlight = false;
  }
}

async function handleConnect(req: Extract<BgRequest, { type: 'connect' }>): Promise<BgResponse> {
  let serverUrl: string;
  try {
    serverUrl = normalizeServerUrl(req.serverUrl);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Invalid server address.',
      errorCode: 'invalid_url',
    };
  }

  const email = req.email.trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return { ok: false, error: 'Enter your email address.', errorCode: 'auth' };
  }
  if (!req.masterPassword) {
    return { ok: false, error: 'Enter your master password.', errorCode: 'auth' };
  }

  try {
    const kdf = await fetchPrelogin(serverUrl, email);
    const masterKey = await deriveMasterKey(req.masterPassword, email, kdf);
    const [stretchedKey, passwordHash] = await Promise.all([
      stretchMasterKey(masterKey),
      hashMasterPassword(masterKey, req.masterPassword),
    ]);

    const deviceId = crypto.randomUUID();
    const tokenRes = await requestPasswordToken({
      serverUrl,
      email,
      passwordHash,
      deviceId,
      twoFactorCode: req.twoFactorCode,
    });

    const userKey = await unwrapUserKey(tokenRes.wrappedUserKey, stretchedKey);

    const account: StoredAccount = {
      serverUrl,
      email,
      kdf: tokenRes.kdf,
      wrappedUserKey: tokenRes.wrappedUserKey,
      deviceId,
      accessToken: tokenRes.accessToken,
      refreshToken: tokenRes.refreshToken,
    };

    const { prefs } = await readLocal();
    const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
    const lockAt = computeLockAt(req.stayDuration);

    await ext.storage.local.remove([LOCAL_SYNC_CACHE, LOCAL_LOCK_REASON]);
    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: account,
      [LOCAL_PREFS]: nextPrefs,
    });
    await writeSession(userKey, req.stayDuration, lockAt);

    // Return immediately in 'syncing' state so the popup renders the first-sync screen
    // and triggers the sync request.
    return { ok: true, state: await buildSnapshot() };
  } catch (err) {
    if (err instanceof TwoFactorRequiredError) {
      if (err.supportsAuthenticator) {
        return {
          ok: false,
          error: 'Enter the 6-digit code from your authenticator app.',
          errorCode: '2fa_required',
        };
      }
      return {
        ok: false,
        error:
          'This account uses a two-step method that is not supported yet. Only authenticator apps are supported right now.',
        errorCode: '2fa_unsupported',
      };
    }
    if (err instanceof AuthError) {
      return { ok: false, error: err.message, errorCode: 'auth' };
    }
    if (err instanceof NetworkError) {
      return {
        ok: false,
        error: 'No answer. Check the address, or your VPN.',
        errorCode: 'network',
      };
    }
    return {
      ok: false,
      error: 'Could not unlock the vault with those details.',
      errorCode: 'auth',
    };
  }
}

async function handleUnlock(req: Extract<BgRequest, { type: 'unlock' }>): Promise<BgResponse> {
  const { account, prefs, lockReason } = await readLocal();
  if (!account) {
    return { ok: false, error: 'No account configured.', state: await buildSnapshot() };
  }
  if (!req.masterPassword) {
    return { ok: false, error: 'Enter your master password.', errorCode: 'auth' };
  }

  try {
    const masterKey = await deriveMasterKey(req.masterPassword, account.email, account.kdf);
    const stretchedKey = await stretchMasterKey(masterKey);

    // Verify locally against the stored wrapped user key first (works offline!)
    let userKey: UnwrappedUserKey;
    try {
      userKey = await unwrapUserKey(account.wrappedUserKey, stretchedKey);
    } catch {
      return {
        ok: false,
        error: 'That password didn’t open the vault.',
        errorCode: 'auth',
      };
    }

    let updatedAccount = account;
    const needsReauth =
      lockReason?.kind === 'session_ended' || (!account.accessToken && !account.refreshToken);

    if (needsReauth) {
      try {
        const passwordHash = await hashMasterPassword(masterKey, req.masterPassword);
        const tokenRes = await requestPasswordToken({
          serverUrl: account.serverUrl,
          email: account.email,
          passwordHash,
          deviceId: account.deviceId,
          twoFactorCode: req.twoFactorCode,
        });
        userKey = await unwrapUserKey(tokenRes.wrappedUserKey, stretchedKey);
        updatedAccount = {
          ...account,
          wrappedUserKey: tokenRes.wrappedUserKey,
          kdf: tokenRes.kdf,
          accessToken: tokenRes.accessToken,
          refreshToken: tokenRes.refreshToken,
        };
        await ext.storage.local.set({ [LOCAL_ACCOUNT]: updatedAccount });
        lastSyncOffline = false;
      } catch (err) {
        if (err instanceof TwoFactorRequiredError) {
          if (err.supportsAuthenticator) {
            return {
              ok: false,
              error: 'Enter the 6-digit code from your authenticator app.',
              errorCode: '2fa_required',
            };
          }
          return {
            ok: false,
            error:
              'This account uses a two-step method that is not supported yet. Only authenticator apps are supported right now.',
            errorCode: '2fa_unsupported',
          };
        }
        if (err instanceof AuthError) {
          return { ok: false, error: err.message, errorCode: 'auth' };
        }
        // Server unreachable: still open the cached encrypted vault offline!
        lastSyncOffline = true;
      }
    }

    const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
    const lockAt = computeLockAt(req.stayDuration);
    await ext.storage.local.set({ [LOCAL_PREFS]: nextPrefs });
    await ext.storage.local.remove(LOCAL_LOCK_REASON);
    await writeSession(userKey, req.stayDuration, lockAt);

    // Opportunistic sync if we have tokens; if server is down, cached vault still opens.
    if (updatedAccount.accessToken || updatedAccount.refreshToken) {
      const syncStatus = await performSync(updatedAccount);
      if (syncStatus === 'session_ended') {
        return {
          ok: false,
          error: 'Your server ended the session. Enter your master password to sign in again.',
          errorCode: 'session_ended',
          state: await buildSnapshot(),
        };
      }
    }

    return { ok: true, state: await buildSnapshot() };
  } catch {
    return {
      ok: false,
      error: 'That password didn’t open the vault.',
      errorCode: 'auth',
    };
  }
}

async function handleSync(): Promise<BgResponse> {
  const { account } = await readLocal();
  const session = await readSession();
  if (!account || !session.userKey) {
    return { ok: true, state: await buildSnapshot() };
  }
  const status = await performSync(account);
  const state = await buildSnapshot();
  if (status === 'session_ended') {
    return {
      ok: false,
      error: 'Your server ended the session.',
      errorCode: 'session_ended',
      state,
    };
  }
  return { ok: true, state };
}

async function handleMessage(req: BgRequest): Promise<BgResponse> {
  switch (req.type) {
    case 'getState':
      return { ok: true, state: await buildSnapshot() };

    case 'connect':
      return handleConnect(req);

    case 'unlock':
      return handleUnlock(req);

    case 'lock':
      await lockWithReason({ kind: 'manual', at: Date.now() });
      return { ok: true, state: await buildSnapshot() };

    case 'sync':
      return handleSync();

    case 'setStayDuration': {
      const { prefs } = await readLocal();
      const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
      await ext.storage.local.set({ [LOCAL_PREFS]: nextPrefs });
      const session = await readSession();
      if (session.userKey) {
        const nextLockAt = computeLockAt(req.stayDuration);
        await writeSession(session.userKey, req.stayDuration, nextLockAt);
      }
      return { ok: true, state: await buildSnapshot() };
    }

    case 'setTheme': {
      const { prefs } = await readLocal();
      const nextPrefs: StoredPrefs = { ...prefs, theme: req.theme };
      await ext.storage.local.set({ [LOCAL_PREFS]: nextPrefs });
      return { ok: true, state: await buildSnapshot() };
    }

    case 'signOut':
      await clearSession();
      await ext.storage.local.remove([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE, LOCAL_LOCK_REASON]);
      lastSyncOffline = false;
      return { ok: true, state: await buildSnapshot() };
  }
}

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== ALARM_AUTOLOCK) return;
  void (async () => {
    const [{ account, prefs, lockReason }, session] = await Promise.all([
      readLocal(),
      readSession(),
    ]);
    const resolved = resolveSessionStatus({
      hasAccount: Boolean(account),
      hasSessionKey: Boolean(session.userKey),
      lockAt: session.lockAt,
      stayDuration: session.stayDuration ?? prefs.stayDuration,
      storedLockReason: lockReason,
    });
    if (resolved.expiredNow && resolved.lockReason) {
      await lockWithReason(resolved.lockReason);
    }
  })();
});

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Accept messages only from this extension's own trusted pages (never web pages or content scripts).
  if (sender.id && ext.runtime.id && sender.id !== ext.runtime.id) {
    return false;
  }
  const ownOrigin = ext.runtime.getURL('');
  if (sender.url && !sender.url.startsWith(ownOrigin)) {
    return false;
  }
  const req = message as BgRequest;
  if (!req || typeof req !== 'object' || typeof req.type !== 'string') {
    return false;
  }
  void handleMessage(req).then(sendResponse);
  return true;
});
