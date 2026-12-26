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
import {
  assertKdfNotWeakened,
  deriveMasterKey,
  hashMasterPassword,
  stretchMasterKey,
} from '../crypto/kdf.js';
import {
  decryptVaultItems,
  unwrapUserKey,
  type RawCipher,
  type UnwrappedUserKey,
} from '../crypto/vault.js';
import { computeLockAt, resolveSessionStatus } from '../lock/state.js';
import type { WebExtApi } from '../platform/ext.js';
import type { BgRequest, BgResponse, PopupStateSnapshot } from '../types/messages.js';
import type {
  LockReason,
  StayDuration,
  StoredAccount,
  StoredPrefs,
  StoredSyncCache,
  VaultItemSummary,
} from '../types/vault.js';

export const ALARM_AUTOLOCK = 'notchkey-autolock';

const LOCAL_ACCOUNT = 'account';
const LOCAL_SYNC_CACHE = 'syncCache';
const LOCAL_PREFS = 'prefs';
const LOCAL_LOCK_REASON = 'lockReason';
const LOCAL_EPOCH = 'stateEpoch';

const SESSION_KEY_B64 = 'userKeyB64';
const SESSION_KEY_VER = 'userKeyVersion';
const SESSION_ACCESS_TOKEN = 'accessToken';
const SESSION_LOCK_AT = 'lockAt';
const SESSION_STAY = 'stayDuration';

export function createBackgroundController(ext: WebExtApi, fetchImpl: typeof fetch = fetch) {
  let syncInFlight = false;
  let lastSyncOffline = false;
  let keyRotationWarning = false;

  async function ensureTrustedSessionAccess(): Promise<void> {
    try {
      await ext.storage.session.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });
    } catch {
      // Firefox restricts storage.session to trusted contexts by default.
    }
  }

  async function readEpoch(): Promise<number> {
    const raw = await ext.storage.local.get(LOCAL_EPOCH);
    return typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
  }

  async function bumpEpoch(): Promise<number> {
    const next = (await readEpoch()) + 1;
    await ext.storage.local.set({ [LOCAL_EPOCH]: next });
    return next;
  }

  interface SessionData {
    userKey: UnwrappedUserKey | null;
    accessToken: string | null;
    lockAt: number | null;
    stayDuration: StayDuration | null;
  }

  async function readSession(): Promise<SessionData> {
    const raw = await ext.storage.session.get([
      SESSION_KEY_B64,
      SESSION_KEY_VER,
      SESSION_ACCESS_TOKEN,
      SESSION_LOCK_AT,
      SESSION_STAY,
    ]);
    const keyB64 = typeof raw[SESSION_KEY_B64] === 'string' ? raw[SESSION_KEY_B64] : null;
    const ver = raw[SESSION_KEY_VER] === 2 ? 2 : raw[SESSION_KEY_VER] === 1 ? 1 : null;
    const accessToken =
      typeof raw[SESSION_ACCESS_TOKEN] === 'string' ? raw[SESSION_ACCESS_TOKEN] : null;
    const lockAt = typeof raw[SESSION_LOCK_AT] === 'number' ? raw[SESSION_LOCK_AT] : null;
    const stayDuration =
      typeof raw[SESSION_STAY] === 'string' ? (raw[SESSION_STAY] as StayDuration) : null;

    return {
      userKey: keyB64 && ver ? { version: ver, rawKey: base64ToBytes(keyB64) } : null,
      accessToken,
      lockAt,
      stayDuration,
    };
  }

  async function scheduleAutoLock(lockAt: number | null): Promise<void> {
    await ext.alarms.clear(ALARM_AUTOLOCK);
    if (lockAt !== null) {
      await ext.alarms.create(ALARM_AUTOLOCK, { when: lockAt });
    }
  }

  async function writeSession(
    userKey: UnwrappedUserKey,
    accessToken: string | null,
    stayDuration: StayDuration,
    lockAt: number | null,
  ): Promise<void> {
    await ensureTrustedSessionAccess();
    await ext.storage.session.set({
      [SESSION_KEY_B64]: bytesToBase64(userKey.rawKey),
      [SESSION_KEY_VER]: userKey.version,
      [SESSION_ACCESS_TOKEN]: accessToken,
      [SESSION_LOCK_AT]: lockAt,
      [SESSION_STAY]: stayDuration,
    });
    await scheduleAutoLock(lockAt);
  }

  async function clearSession(): Promise<void> {
    await ext.storage.session.clear();
    await ext.alarms.clear(ALARM_AUTOLOCK);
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
    await bumpEpoch();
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
      resolved.state === 'unlocked' && !syncCache ? 'syncing' : resolved.state;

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
      keyRotationWarning,
      theme: prefs.theme,
      items,
    };
  }

  async function performSync(
    account: StoredAccount,
    initialAccessToken: string | null,
    startEpoch: number,
  ): Promise<'ok' | 'offline' | 'session_ended' | 'aborted'> {
    if (!initialAccessToken && !account.refreshToken) {
      return 'session_ended';
    }
    syncInFlight = true;
    try {
      let token = initialAccessToken;
      let updatedAccount = account;

      let syncData;
      try {
        if (!token) throw new SessionEndedError('No access token');
        syncData = await fetchSync(updatedAccount.serverUrl, token, fetchImpl);
      } catch (err) {
        if (err instanceof SessionEndedError && updatedAccount.refreshToken) {
          const refreshed = await refreshAccessToken(
            {
              serverUrl: updatedAccount.serverUrl,
              refreshToken: updatedAccount.refreshToken,
            },
            fetchImpl,
          );
          if ((await readEpoch()) !== startEpoch) return 'aborted';
          token = refreshed.accessToken;
          updatedAccount = {
            ...updatedAccount,
            refreshToken: refreshed.refreshToken,
          };
          await ext.storage.local.set({ [LOCAL_ACCOUNT]: updatedAccount });
          await ext.storage.session.set({ [SESSION_ACCESS_TOKEN]: token });
          syncData = await fetchSync(updatedAccount.serverUrl, token, fetchImpl);
        } else {
          throw err;
        }
      }

      // H3: verify persistent epoch before writing synced vault data to disk.
      if ((await readEpoch()) !== startEpoch) return 'aborted';

      // H7: never overwrite stored wrappedUserKey with an unverified profile.key.
      if (syncData.profile?.key && syncData.profile.key !== updatedAccount.wrappedUserKey) {
        keyRotationWarning = true;
      } else {
        keyRotationWarning = false;
      }

      const cache: StoredSyncCache = {
        syncedAt: Date.now(),
        ciphers: Array.isArray(syncData.ciphers) ? syncData.ciphers : [],
      };
      await ext.storage.local.set({ [LOCAL_SYNC_CACHE]: cache });
      lastSyncOffline = false;
      return 'ok';
    } catch (err) {
      if ((await readEpoch()) !== startEpoch) return 'aborted';
      if (err instanceof SessionEndedError) {
        const stripped: StoredAccount = {
          ...account,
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

    const startEpoch = await readEpoch();
    const { account: existingAccount, prefs } = await readLocal();

    try {
      const kdf = await fetchPrelogin(serverUrl, email, fetchImpl);
      if (
        existingAccount &&
        existingAccount.serverUrl === serverUrl &&
        existingAccount.email === email
      ) {
        // H1: block KDF downgrade against saved account settings before sending login hash.
        assertKdfNotWeakened(existingAccount.kdf, kdf);
      }

      const masterKey = await deriveMasterKey(req.masterPassword, email, kdf);
      const [stretchedKey, passwordHash] = await Promise.all([
        stretchMasterKey(masterKey),
        hashMasterPassword(masterKey, req.masterPassword),
      ]);

      const deviceId = crypto.randomUUID();
      const tokenRes = await requestPasswordToken(
        {
          serverUrl,
          email,
          passwordHash,
          deviceId,
          twoFactorCode: req.twoFactorCode,
        },
        fetchImpl,
      );

      const userKey = await unwrapUserKey(tokenRes.wrappedUserKey, stretchedKey);

      // H3: abort if another state transition happened while connect was in flight.
      if ((await readEpoch()) !== startEpoch) {
        return { ok: true, state: await buildSnapshot() };
      }

      // M2: preserve verified prelogin KDF; keep accessToken in storage.session only.
      const account: StoredAccount = {
        serverUrl,
        email,
        kdf,
        wrappedUserKey: tokenRes.wrappedUserKey,
        deviceId,
        refreshToken: tokenRes.refreshToken,
      };

      const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
      const lockAt = computeLockAt(req.stayDuration);

      await bumpEpoch();
      keyRotationWarning = false;
      await ext.storage.local.remove([LOCAL_SYNC_CACHE, LOCAL_LOCK_REASON]);
      await ext.storage.local.set({
        [LOCAL_ACCOUNT]: account,
        [LOCAL_PREFS]: nextPrefs,
      });
      await writeSession(userKey, tokenRes.accessToken, req.stayDuration, lockAt);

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
          error: err.message || 'No answer. Check the address, or your VPN.',
          errorCode: 'network',
        };
      }
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Could not connect to the server.',
        errorCode: 'network',
      };
    }
  }

  async function handleUnlock(req: Extract<BgRequest, { type: 'unlock' }>): Promise<BgResponse> {
    const startEpoch = await readEpoch();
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
      let accessToken: string | null = null;
      const needsReauth = lockReason?.kind === 'session_ended' || !account.refreshToken;

      if (needsReauth) {
        try {
          const incomingKdf = await fetchPrelogin(account.serverUrl, account.email, fetchImpl);
          assertKdfNotWeakened(account.kdf, incomingKdf);

          const passwordHash = await hashMasterPassword(masterKey, req.masterPassword);
          const tokenRes = await requestPasswordToken(
            {
              serverUrl: account.serverUrl,
              email: account.email,
              passwordHash,
              deviceId: account.deviceId,
              twoFactorCode: req.twoFactorCode,
            },
            fetchImpl,
          );
          userKey = await unwrapUserKey(tokenRes.wrappedUserKey, stretchedKey);
          accessToken = tokenRes.accessToken;
          updatedAccount = {
            ...account,
            wrappedUserKey: tokenRes.wrappedUserKey,
            refreshToken: tokenRes.refreshToken,
          };
          keyRotationWarning = false;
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
          if (err instanceof Error && /weaker|fewer|kdf/i.test(err.message)) {
            return { ok: false, error: err.message, errorCode: 'network' };
          }
          // Server unreachable: still open the cached encrypted vault offline!
          lastSyncOffline = true;
        }
      }

      // H3: abort if locked/signed-out while unlock was in flight.
      if ((await readEpoch()) !== startEpoch) {
        return { ok: true, state: await buildSnapshot() };
      }

      const nextEpoch = await bumpEpoch();
      const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
      const lockAt = computeLockAt(req.stayDuration);
      await ext.storage.local.set({
        [LOCAL_ACCOUNT]: updatedAccount,
        [LOCAL_PREFS]: nextPrefs,
      });
      await ext.storage.local.remove(LOCAL_LOCK_REASON);
      await writeSession(userKey, accessToken, req.stayDuration, lockAt);

      if (accessToken || updatedAccount.refreshToken) {
        const syncStatus = await performSync(updatedAccount, accessToken, nextEpoch);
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
    } catch (err) {
      // M3: never blame the password for unexpected non-auth failures.
      return {
        ok: false,
        error:
          err instanceof Error
            ? err.message
            : 'Could not unlock the vault due to an unexpected error.',
        errorCode: 'network',
      };
    }
  }

  async function handleSync(): Promise<BgResponse> {
    const startEpoch = await readEpoch();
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

    // H3: check expiry first; never sync on an expired or locked session.
    if (resolved.expiredNow && resolved.lockReason) {
      await lockWithReason(resolved.lockReason);
      return { ok: true, state: await buildSnapshot() };
    }
    if (!account || resolved.state !== 'unlocked') {
      return { ok: true, state: await buildSnapshot() };
    }

    const status = await performSync(account, session.accessToken, startEpoch);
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
        const [{ account, prefs, lockReason }, session] = await Promise.all([
          readLocal(),
          readSession(),
        ]);
        // H6: check expiry first so an expired session is never resurrected.
        const resolved = resolveSessionStatus({
          hasAccount: Boolean(account),
          hasSessionKey: Boolean(session.userKey),
          lockAt: session.lockAt,
          stayDuration: session.stayDuration ?? prefs.stayDuration,
          storedLockReason: lockReason,
        });
        if (resolved.expiredNow && resolved.lockReason) {
          await lockWithReason(resolved.lockReason);
          return { ok: true, state: await buildSnapshot() };
        }
        const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
        await ext.storage.local.set({ [LOCAL_PREFS]: nextPrefs });
        if (resolved.state === 'unlocked' && session.userKey) {
          const nextLockAt = computeLockAt(req.stayDuration);
          await writeSession(session.userKey, session.accessToken, req.stayDuration, nextLockAt);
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
        await bumpEpoch();
        await clearSession();
        await ext.storage.local.remove([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE, LOCAL_LOCK_REASON]);
        lastSyncOffline = false;
        keyRotationWarning = false;
        return { ok: true, state: await buildSnapshot() };
    }
  }

  async function handleAlarm(alarmName: string): Promise<void> {
    if (alarmName !== ALARM_AUTOLOCK) return;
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
  }

  return { ensureTrustedSessionAccess, handleMessage, handleAlarm };
}
