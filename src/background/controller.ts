import {
  fetchPrelogin,
  fetchSync,
  type SyncResponse,
  AccountDisabledError,
  AuthError,
  NetworkError,
  RedirectedError,
  RefusedError,
  refreshAccessToken,
  requestPasswordToken,
  ServerError,
  SessionEndedError,
  TwoFactorRequiredError,
} from '../api/client.js';
import { normalizeServerUrl, serverDisplayHost } from '../api/url.js';
import { base64ToBytes, bytesToBase64, constantTimeEqual } from '../crypto/bytes.js';
import {
  assertKdfNotWeakened,
  deriveMasterKey,
  hashMasterPassword,
  isWeakKdf,
  kdfParamsEqual,
  stretchMasterKey,
} from '../crypto/kdf.js';
import {
  decryptRefreshToken,
  encryptRefreshToken,
  type TokenBinding,
} from '../crypto/token.js';
import {
  AccountSignatureError,
  checkAccountKeys,
  checkSameAccount,
  isV2Value,
  type VerifiedV2Account,
} from '../crypto/signature.js';
import { computeTotp } from '../crypto/totp.js';
import {
  closedOrganisationMessage,
  isSharedCipher,
  SharedLoginError,
  SharedLogins,
} from '../crypto/org-keys.js';
import {
  checkCipherProtection,
  decryptLoginCopyValue,
  decryptLoginDetailMeta,
  decryptLoginSecret,
  decryptLoginTotpKey,
  decryptVaultForCore,
  decryptVaultItems,
  unwrapUserKey,
  type RawCipher,
  type UnwrappedUserKey,
  type VaultCoreItem,
} from '../crypto/vault.js';
import { computeLockAt, isSessionExpired, resolveSessionStatus } from '../lock/state.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_LOCK_REASON,
  LOCAL_PREFS,
  LOCAL_RECENT,
  LOCAL_RELOAD_ATTEMPT,
  LOCAL_SIGNING_OUT,
  LOCAL_STORAGE_GEN,
  LOCAL_SYNC_CACHE,
  LOCAL_SYNC_STAMP,
} from '../platform/storage-keys.js';
import {
  BackgroundCoreIndex,
  createExtensionAssetLoader,
  type CoreAssetLoader,
} from './core-index.js';
import {
  decryptRecentList,
  encryptRecentList,
  pruneRecentEntries,
  recordRecentEntry,
} from './recent.js';
import { parsePageUrl } from '../core/url-parts.js';
import { createFillHandler } from './fill.js';
import { createStorageHealer } from './storage-heal.js';
import type { StorageAccountHint } from '../platform/opfs.js';
import type { WebExtApi } from '../platform/ext.js';
import type {
  BgCopyValueResponse,
  BgCoreRequest,
  BgCoreResponse,
  BgItemDetailResponse,
  BgItemRequest,
  BgItemResponse,
  BgRequest,
  BgResponse,
  BgRevealSecretResponse,
  BgTotpResponse,
  BgVerifyRepromptResponse,
  CopyTarget,
  PopupStateSnapshot,
  ServerNote,
} from '../types/messages.js';
import type {
  KdfParams,
  LockReason,
  SharedOrganisationSummary,
  StayDuration,
  StoredAccount,
  StoredPrefs,
  StoredSyncCache,
  StoredSyncProfile,
  VaultItemSummary,
} from '../types/vault.js';

export const ALARM_AUTOLOCK = 'notchkey-autolock';

const SESSION_KEY_B64 = 'userKeyB64';
const SESSION_KEY_VER = 'userKeyVersion';
const SESSION_ACCESS_TOKEN = 'accessToken';
const SESSION_LOCK_AT = 'lockAt';
const SESSION_STAY = 'stayDuration';
const SESSION_NOTE = 'serverNote';
const SESSION_SIGN_IN = 'signInId';
const SESSION_UNSAVED = 'unsaved';

/** Encrypted-only account fields not yet written to disk (never user key or password). */
interface UnsavedAccountPatch {
  kdf?: KdfParams;
  wrappedUserKey?: string;
  encryptedRefreshToken?: string | null;
  v2?: VerifiedV2Account;
}

/** What locking, signing out, or unlocking could not write to disk, for example because it is full. */
interface Unsaved {
  epoch: number;
  lockReason?: LockReason;
  signingOut?: boolean;
  signOutReason?: 'storage' | 'backup' | 'opfs';
  /** Account owning pending patches; dropped on sign-out, another deviceId, or a newer disk epoch. */
  deviceId?: string;
  prefs?: Partial<StoredPrefs>;
  account?: UnsavedAccountPatch;
}

const STILL_HERE =
  'Signing out didn’t finish. Your encrypted vault is still on this computer. Free up some disk space, then sign out again.';
const BACKUP_STILL_HERE =
  'Your account was cleared from this browser, but a recovery backup couldn’t be removed yet. Free up some disk space, then sign out again.';
const OPFS_UNAVAILABLE =
  'Your account was cleared from this browser, but local recovery storage couldn’t be checked. Restart your browser, then sign out again.';

const OLD_PASSWORD_WORKS = 'Your saved vault still opens with your old master password.';
const NEW_PASSWORD_REFUSED =
  `The server accepted that password, but your account’s keys there have changed. ${OLD_PASSWORD_WORKS} If you changed the keys or restored a server backup, choose “Use another account or server” and connect again. If not, check what changed there, or ask whoever runs it.`;
/** The vault stays shut and the Locked screen has no sign-out button. */
const CHANGED_WHILE_DISABLED =
  'Your account’s keys on the server have changed. If you changed them or restored a server backup, choose “Use another account or server” and connect again. If not, check what changed there, or ask whoever runs it.';

function signOutNoteFor(reason: 'storage' | 'backup' | 'opfs' | undefined, hasAccount: boolean): string {
  if (hasAccount || reason === 'storage') return STILL_HERE;
  return reason === 'opfs' ? OPFS_UNAVAILABLE : BACKUP_STILL_HERE;
}

function bindingFor(account: Pick<StoredAccount, 'serverUrl' | 'email' | 'deviceId'>): TokenBinding {
  return {
    serverUrl: account.serverUrl,
    email: account.email,
    deviceId: account.deviceId,
  };
}

/** The browser refused to write to disk. Its own text is technical, so it is not shown. */
class SaveError extends Error {
  constructor() {
    // Chrome keeps refusing after the first failure, even with room again, until it restarts.
    super(
      'notchkey couldn’t save to this computer. Free up some disk space, then try again. If that doesn’t help, restart your browser.',
    );
  }
}

/** Chrome's second copy of the V2 note can't be read, so a missing note may be a lost one. */
class NoteUnreadableError extends Error {
  constructor() {
    super(
      'notchkey can’t read a file it needs to check the server’s keys. Restart your browser, then try again. If that doesn’t help and the server seems fine, sign out and connect again.',
    );
  }
}

function sanitizeSyncProfile(profile: SyncResponse['profile']): StoredSyncProfile | undefined {
  if (!profile || typeof profile !== 'object') return undefined;
  const organizations: NonNullable<StoredSyncProfile['organizations']> = [];
  if (Array.isArray(profile.organizations)) {
    for (const raw of profile.organizations) {
      if (!raw || typeof raw !== 'object') continue;
      const entry = raw as Record<string, unknown>;
      if (typeof entry.id !== 'string' || !entry.id) continue;
      organizations.push({
        id: entry.id,
        name: typeof entry.name === 'string' ? entry.name : '',
        status: typeof entry.status === 'number' ? entry.status : undefined,
        enabled: typeof entry.enabled === 'boolean' ? entry.enabled : undefined,
        key: typeof entry.key === 'string' ? entry.key : undefined,
      });
    }
  }
  const privateKey = typeof profile.privateKey === 'string' ? profile.privateKey : undefined;
  if (privateKey === undefined && organizations.length === 0) return undefined;
  return { privateKey, organizations };
}

function extractHostFromUri(uri: string | null | undefined): string {
  if (!uri) return '';
  const trimmed = uri.trim();
  if (!trimmed) return '';
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();
  }
}

function mapSharedLoginError(
  err: unknown,
  orgName: string,
): {
  ok: false;
  reason: 'locked' | 'view_password_denied' | 'invalid_protection' | 'not_login' | 'shared_unsupported' | 'unreadable';
  error: string;
} {
  if (err instanceof SharedLoginError) {
    switch (err.problem) {
      case 'closed':
        return { ok: false, reason: 'locked', error: 'Vault is locked.' };
      case 'not-allowed':
        return {
          ok: false,
          reason: 'view_password_denied',
          error: 'The owner of this shared item doesn’t let you see the password.',
        };
      case 'unknown-protection':
        return {
          ok: false,
          reason: 'invalid_protection',
          error: 'This item has an unrecognized protection setting and can’t be shown here.',
        };
      case 'not-a-login':
        return { ok: false, reason: 'not_login', error: 'This item is not a login.' };
      case 'account-key':
      case 'organisation-unavailable':
      case 'organisation-key':
      case 'unknown-organisation':
        return {
          ok: false,
          reason: 'shared_unsupported',
          error: closedOrganisationMessage(orgName),
        };
      case 'unreadable':
        return {
          ok: false,
          reason: 'unreadable',
          error: 'Can’t read this item. It may be damaged. Nothing was changed.',
        };
    }
  }
  return {
    ok: false,
    reason: 'unreadable',
    error: 'Can’t read this item. It may be damaged. Nothing was changed.',
  };
}

function noteFor(err: unknown): ServerNote {
  if (err instanceof RefusedError) return { kind: 'refused', message: err.message };
  if (err instanceof AccountSignatureError || err instanceof NoteUnreadableError) {
    return { kind: 'account', message: err.message };
  }
  if (err instanceof ServerError || err instanceof SaveError) {
    return { kind: 'problem', message: err.message };
  }
  if (err instanceof NetworkError) return { kind: 'offline' };
  return { kind: 'problem', message: 'Something went wrong while syncing. Try again.' };
}

export function createBackgroundController(
  ext: WebExtApi,
  networkFetch: typeof fetch = fetch,
  opts?: {
    fastCheckMs?: number;
    coreAssetLoader?: CoreAssetLoader;
    now?: () => number;
    repromptTtlMs?: number;
    repromptBackoffMs?: number[];
  },
) {
  const fastCheckMs = opts?.fastCheckMs ?? 3000;
  const nowFn = opts?.now ?? (() => Date.now());
  const repromptTtlMs = opts?.repromptTtlMs ?? 60_000;
  const repromptBackoffMs = opts?.repromptBackoffMs ?? [1000, 2000, 4000, 8000, 15_000];
  const healer = createStorageHealer(ext);
  const coreIndex = new BackgroundCoreIndex(
    opts?.coreAssetLoader ?? createExtensionAssetLoader(ext),
  );
  let storageGen = 0;
  let syncStampSeq = 0;
  // Bare signal (no vault data) so an open popup can re-read state after a late background change.
  const notifyStateChanged = (source?: 'sync', originId?: string) => {
    const payload: { type: 'stateChanged'; source?: 'sync'; originId?: string } = {
      type: 'stateChanged',
    };
    if (source) payload.source = source;
    if (originId) payload.originId = originId;
    void ext.runtime.sendMessage?.(payload).catch?.(() => {});
  };
  // Browsers stop an idle background part, and waiting for the network counts as idle.
  // Any extension call restarts that clock. Only new requests and arriving data do this, so a
  // server that says nothing can't keep the background running.
  const keepAwake = () => {
    void ext.runtime.getPlatformInfo?.().catch(() => {});
  };
  const fetchImpl: typeof fetch = (input, init) => {
    keepAwake();
    return networkFetch(input, init);
  };

  let syncInFlight = false;
  let lastSyncOffline = false;
  let keyRotationWarning = false;
  // Unwrapped organisation keys live strictly in background memory inside SharedLogins.
  let sharedGen = 0;
  let sharedLogins: SharedLogins | null = null;
  let sharedAbort: AbortController | null = null;
  let sharedCacheKey: string | null = null;
  let sharedOpenPromise: {
    key: string;
    syncSeq: number;
    gen: number;
    promise: Promise<SharedLogins | 'stale' | null>;
  } | null = null;

  function closeShared(): void {
    sharedGen++;
    const abort = sharedAbort;
    sharedAbort = null;
    const current = sharedLogins;
    sharedLogins = null;
    sharedCacheKey = null;
    sharedOpenPromise = null;
    if (abort) {
      try {
        abort.abort();
      } catch {}
    }
    if (current) {
      try {
        current.close();
      } catch {}
    }
  }

  async function getOrOpenShared(
    profile: StoredSyncProfile | undefined,
    userKey: UnwrappedUserKey,
    cacheKey: string,
    expectedSyncSeq: number,
    expectedSessionGen: number,
    expectedLockWipeGen: number,
  ): Promise<SharedLogins | 'stale' | null> {
    if (coreIndex.isClearBlocked() || sessionGen !== expectedSessionGen || coreIndex.getLockWipeGen() !== expectedLockWipeGen) {
      return null;
    }
    // Check sync number BEFORE closeShared() so an old snapshot never evicts newer keys.
    if (expectedSyncSeq !== syncStampSeq) {
      return 'stale';
    }
    if (sharedLogins && sharedCacheKey === cacheKey) {
      return sharedLogins;
    }
    if (
      sharedOpenPromise &&
      sharedOpenPromise.key === cacheKey &&
      sharedOpenPromise.syncSeq === expectedSyncSeq &&
      sharedOpenPromise.gen === sharedGen
    ) {
      return sharedOpenPromise.promise;
    }
    closeShared();
    const myGen = sharedGen;
    const abort = new AbortController();
    sharedAbort = abort;
    sharedCacheKey = cacheKey;
    const promise = (async (): Promise<SharedLogins | 'stale' | null> => {
      try {
        const opened = await SharedLogins.open(profile ?? null, userKey, abort.signal);
        if (
          myGen !== sharedGen ||
          abort.signal.aborted ||
          coreIndex.isClearBlocked() ||
          sessionGen !== expectedSessionGen ||
          coreIndex.getLockWipeGen() !== expectedLockWipeGen
        ) {
          opened.close();
          return expectedSyncSeq !== syncStampSeq ? 'stale' : null;
        }
        if (expectedSyncSeq !== syncStampSeq) {
          opened.close();
          return 'stale';
        }
        sharedLogins = opened;
        return opened;
      } catch {
        return expectedSyncSeq !== syncStampSeq ? 'stale' : null;
      } finally {
        if (sharedOpenPromise?.gen === myGen) {
          sharedOpenPromise = null;
        }
      }
    })();
    sharedOpenPromise = { key: cacheKey, syncSeq: expectedSyncSeq, gen: myGen, promise };
    return promise;
  }
  // Sign-ins that are running now. Memory is enough: if the background part stops, so do they.
  const runningSignIns = new Map<string, { cancelled: boolean }>();
  const isCancelled = (id: string | undefined) =>
    Boolean(id && runningSignIns.get(id)?.cancelled);

  async function trackSignIn(
    id: string | undefined,
    run: () => Promise<BgResponse>,
  ): Promise<BgResponse> {
    if (!id) return run();
    runningSignIns.set(id, { cancelled: false });
    try {
      return await run();
    } finally {
      runningSignIns.delete(id);
    }
  }

  // Single serialized queue for ALL stored-state reads-check-writes (R2).
  // Network requests and KDF hashing ALWAYS run outside this queue so lock/signOut never block.
  let writeChain: Promise<unknown> = Promise.resolve();
  function enqueueWrite<T>(fn: () => Promise<T>): Promise<T> {
    const next = writeChain.then(fn, fn);
    writeChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async function ensureTrustedSessionAccess(): Promise<void> {
    try {
      await ext.storage.session.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });
    } catch {
      // Firefox restricts storage.session to trusted contexts by default.
    }
  }

  async function currentBackupMeta(): Promise<{
    gen: number;
    epoch: number;
    deviceId: string | null;
  }> {
    const raw = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_EPOCH, LOCAL_STORAGE_GEN]);
    const localGen = typeof raw[LOCAL_STORAGE_GEN] === 'number' ? raw[LOCAL_STORAGE_GEN] : 0;
    const localEpoch = typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
    const acct = raw[LOCAL_ACCOUNT] as { deviceId?: unknown } | undefined;
    const deviceId = typeof acct?.deviceId === 'string' && acct.deviceId ? acct.deviceId : null;
    storageGen = Math.max(storageGen, localGen);
    highestEpoch = Math.max(highestEpoch, localEpoch);
    return { gen: localGen, epoch: localEpoch, deviceId };
  }

  // A write that fails changes nothing, so what was saved before stays.
  // Never call this before locking or signing out: those must work without a disk.
  // Must only be called inside enqueueWrite.
  async function saveLocal(items: Record<string, unknown>): Promise<void> {
    if (healer.enabled && healer.isDamaged()) {
      const healed = await healer.healNow(await currentBackupMeta());
      if (!healed) throw new SaveError();
    }
    const nextGen = healer.enabled ? ++storageGen : 0;
    try {
      await ext.storage.local.set(
        healer.enabled ? { ...items, [LOCAL_STORAGE_GEN]: nextGen } : items,
      );
      if (healer.enabled) await healer.recordGen(nextGen);
    } catch {
      if (healer.enabled) await healer.markDamaged();
      throw new SaveError();
    }
  }

  // Kept in memory and in the session, so it also outlives a stopped background part.
  let unsaved: Unsaved | null = null;
  let reloadedThisSession = false;
  let stuckDisabledReason: LockReason | null = null;
  let highestEpoch = 0;
  let disabledLockSeq = 0;
  let sessionGen = 0;

  // In-memory-only master password reprompt allowance (never stored on disk or in session storage).
  let repromptAllowance: {
    itemId: string;
    expiresAt: number;
    sessionGen: number;
    lockWipeGen: number;
  } | null = null;
  let repromptFailCount = 0;
  let repromptNextTryAt = 0;
  let repromptInFlight = false;

  function clearRepromptState(): void {
    repromptAllowance = null;
    repromptFailCount = 0;
    repromptNextTryAt = 0;
  }

  function hasValidRepromptAllowance(
    itemId: string,
    curSessionGen: number,
    curLockWipeGen: number,
  ): boolean {
    if (!repromptAllowance) return false;
    const now = nowFn();
    if (now >= repromptAllowance.expiresAt) {
      repromptAllowance = null;
      return false;
    }
    return (
      repromptAllowance.itemId === itemId &&
      repromptAllowance.sessionGen === curSessionGen &&
      repromptAllowance.lockWipeGen === curLockWipeGen
    );
  }

  function hasPendingData(u: Unsaved | null | undefined): boolean {
    if (!u) return false;
    const hasPrefs = Boolean(u.prefs && Object.keys(u.prefs).length > 0);
    const hasAccount = Boolean(u.account && Object.keys(u.account).length > 0);
    return hasPrefs || hasAccount;
  }

  function sameKdf(a: KdfParams, b: KdfParams): boolean {
    if (a.kdf !== b.kdf || a.iterations !== b.iterations) return false;
    return a.kdf === 0 || (b.kdf === 1 && a.memory === b.memory && a.parallelism === b.parallelism);
  }

  function sameV2(a: VerifiedV2Account | undefined, b: VerifiedV2Account | undefined): boolean {
    if (!a && !b) return true;
    if (!a || !b) return false;
    return a.verifyingKey === b.verifyingKey && a.securityVersion === b.securityVersion;
  }

  function diffPrefs(disk: StoredPrefs, next: StoredPrefs): Partial<StoredPrefs> | undefined {
    const patch: Partial<StoredPrefs> = {};
    if (next.stayDuration !== disk.stayDuration) patch.stayDuration = next.stayDuration;
    if (next.theme !== disk.theme) patch.theme = next.theme;
    return Object.keys(patch).length > 0 ? patch : undefined;
  }

  function diffAccount(disk: StoredAccount, next: StoredAccount): UnsavedAccountPatch | undefined {
    const patch: UnsavedAccountPatch = {};
    if (!sameKdf(disk.kdf, next.kdf)) patch.kdf = next.kdf;
    if (next.wrappedUserKey !== disk.wrappedUserKey) patch.wrappedUserKey = next.wrappedUserKey;
    if (next.encryptedRefreshToken !== disk.encryptedRefreshToken) {
      patch.encryptedRefreshToken = next.encryptedRefreshToken;
    }
    if (!sameV2(disk.v2, next.v2) && next.v2) patch.v2 = next.v2;
    return Object.keys(patch).length > 0 ? patch : undefined;
  }

  function pendingForAccount(
    u: Unsaved | null,
    account: StoredAccount | null,
    savedEpoch: number,
    signingOut: boolean,
  ): { deviceId: string; prefs?: Partial<StoredPrefs>; account?: UnsavedAccountPatch } | null {
    if (!u || signingOut || !account || !u.deviceId) return null;
    if (u.deviceId !== account.deviceId || savedEpoch > u.epoch) return null;
    if (!hasPendingData(u)) return null;
    return {
      deviceId: u.deviceId,
      ...(u.prefs && Object.keys(u.prefs).length > 0 && { prefs: u.prefs }),
      ...(u.account && Object.keys(u.account).length > 0 && { account: u.account }),
    };
  }

  function mergeAccountPatch(
    base: StoredAccount,
    patch: UnsavedAccountPatch | undefined,
    v2: VerifiedV2Account | undefined = base.v2,
  ): StoredAccount {
    return {
      ...base,
      ...(patch?.kdf !== undefined && { kdf: patch.kdf }),
      ...(patch?.wrappedUserKey !== undefined && { wrappedUserKey: patch.wrappedUserKey }),
      ...(patch && 'encryptedRefreshToken' in patch && { encryptedRefreshToken: patch.encryptedRefreshToken ?? null }),
      ...(v2 ? { v2 } : {}),
    };
  }

  // Ensures a pending V2 note has its second copy before being written to LOCAL_ACCOUNT, matching PR 36.
  // Never overwrites an equal/newer or conflicting V2 note already saved on disk.
  async function pickV2ToSave(
    deviceId: string,
    diskV2: VerifiedV2Account | undefined,
    pendingV2: VerifiedV2Account | undefined,
  ): Promise<{ v2: VerifiedV2Account | undefined; keptPending: VerifiedV2Account | undefined }> {
    if (!pendingV2) return { v2: diskV2, keptPending: undefined };
    if (
      diskV2 &&
      (diskV2.verifyingKey !== pendingV2.verifyingKey || diskV2.securityVersion >= pendingV2.securityVersion)
    ) {
      return { v2: diskV2, keptPending: undefined };
    }
    const read = await healer.readV2Note(deviceId);
    const copy = read.status === 'found' ? read.note : null;
    if (!diskV2 && !copy && read.status !== 'none') {
      return { v2: diskV2, keptPending: pendingV2 };
    }
    if (copy && (copy.verifyingKey !== pendingV2.verifyingKey || copy.securityVersion >= pendingV2.securityVersion)) {
      return { v2: diskV2, keptPending: undefined };
    }
    const written = await healer.saveV2Note(deviceId, pendingV2);
    if (!written && !diskV2) {
      return { v2: diskV2, keptPending: pendingV2 };
    }
    return { v2: pendingV2, keptPending: undefined };
  }

  function mergeV2Newer(
    a: VerifiedV2Account | undefined,
    b: VerifiedV2Account | undefined,
  ): VerifiedV2Account | undefined {
    if (!b) return a;
    if (!a) return b;
    if (a.verifyingKey !== b.verifyingKey) return a;
    return b.securityVersion >= a.securityVersion ? b : a;
  }

  async function keepUnsaved(next: Unsaved): Promise<void> {
    unsaved = next;
    await ext.storage.session.set({ [SESSION_UNSAVED]: next }).catch(() => {});
  }

  async function keepOnlyPendingV2(
    epoch: number,
    deviceId: string,
    v2: VerifiedV2Account | undefined,
    lockReason?: LockReason,
  ): Promise<void> {
    if (!v2 && !lockReason) {
      await forgetUnsaved();
      return;
    }
    await keepUnsaved({
      epoch,
      ...(lockReason && { lockReason }),
      ...(v2 && { deviceId, account: { v2 } }),
    });
  }

  function withoutPendingData(u: Unsaved): Unsaved {
    return {
      epoch: u.epoch,
      ...(u.lockReason && { lockReason: u.lockReason }),
      ...(u.signingOut && { signingOut: u.signingOut }),
      ...(u.signOutReason && { signOutReason: u.signOutReason }),
    };
  }

  async function stripPendingRefreshToken(deviceId: string): Promise<void> {
    const keptAfterStrip = await readUnsaved().catch(() => null);
    if (
      keptAfterStrip?.deviceId !== deviceId ||
      !keptAfterStrip.account ||
      !('encryptedRefreshToken' in keptAfterStrip.account)
    ) {
      return;
    }
    const nextPatch = { ...keptAfterStrip.account };
    delete nextPatch.encryptedRefreshToken;
    const nextU: Unsaved = { ...keptAfterStrip };
    if (Object.keys(nextPatch).length > 0) nextU.account = nextPatch;
    else delete nextU.account;
    if (hasPendingData(nextU) || nextU.lockReason || nextU.signingOut) {
      await keepUnsaved(nextU);
    } else {
      await forgetUnsaved();
    }
  }

  async function readDiskEpoch(): Promise<number> {
    const raw = await ext.storage.local.get(LOCAL_EPOCH).catch(() => ({} as Record<string, unknown>));
    return typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
  }

  async function readPendingFor(account: StoredAccount, signingOut: boolean) {
    const kept = await readUnsaved().catch(() => null);
    const savedEpoch = await readDiskEpoch();
    return { kept, pending: pendingForAccount(kept, account, savedEpoch, signingOut) };
  }

  async function readUnsaved(): Promise<Unsaved | null> {
    unsaved ??=
      ((await ext.storage.session.get(SESSION_UNSAVED))[SESSION_UNSAVED] as Unsaved | undefined) ??
      null;
    return unsaved;
  }

  // Only after the session was cleared (or from unlock on SaveError). Never throws: locking must not depend on the disk.
  // Must only be called inside enqueueWrite.
  async function saveOrRemember(next: Unsaved): Promise<void> {
    unsaved = null;
    if (healer.enabled && healer.isDamaged()) {
      const healed = await healer.healNow(await currentBackupMeta()).catch(() => false);
      if (!healed) {
        await keepUnsaved(next);
        return;
      }
    }
    const nextGen = healer.enabled ? ++storageGen : 0;
    try {
      await ext.storage.local.set({
        [LOCAL_EPOCH]: next.epoch,
        ...(healer.enabled && { [LOCAL_STORAGE_GEN]: nextGen }),
        ...(next.lockReason && { [LOCAL_LOCK_REASON]: next.lockReason }),
        ...(next.signingOut && { [LOCAL_SIGNING_OUT]: true }),
      });
      if (healer.enabled) await healer.recordGen(nextGen);
      if (!next.signingOut && hasPendingData(next)) {
        // Pending account/prefs patches are not written during lock; keep them for the next unlock/sync.
        await keepUnsaved({
          epoch: next.epoch,
          deviceId: next.deviceId,
          ...(next.prefs && { prefs: next.prefs }),
          ...(next.account && { account: next.account }),
        });
      }
    } catch {
      if (healer.enabled) await healer.markDamaged();
      await keepUnsaved(next);
    }
  }

  // The disk is up to date again, so nothing in memory may override it.
  async function forgetUnsaved(): Promise<void> {
    unsaved = null;
    await ext.storage.session.remove(SESSION_UNSAVED);
  }

  // Shared guard before any place clears or replaces SESSION_NOTE: never clear while data is unsaved,
  // and keep a safety note (kind: 'account') while unsaved data remains (or unless explicitly verified clear).
  async function nextServerNote(
    candidate: ServerNote | null,
    opts?: { clearAccount?: boolean },
  ): Promise<ServerNote | null> {
    if (candidate?.kind === 'account') return candidate;
    const pending = hasPendingData(await readUnsaved().catch(() => null));
    const curNote = (await ext.storage.session.get(SESSION_NOTE))[SESSION_NOTE] as ServerNote | undefined;
    if (pending) {
      if (curNote?.kind === 'account') return curNote;
      return candidate ?? noteFor(new SaveError());
    }
    if (!opts?.clearAccount && curNote?.kind === 'account') return curNote;
    return candidate;
  }

  async function setOrClearServerNote(
    candidate: ServerNote | null,
    opts?: { clearAccount?: boolean },
  ): Promise<void> {
    const next = await nextServerNote(candidate, opts);
    if (next === null) {
      await ext.storage.session.remove(SESSION_NOTE);
    } else {
      await ext.storage.session.set({ [SESSION_NOTE]: next });
    }
  }

  async function readEpochRaw(): Promise<number> {
    const raw = await ext.storage.local.get(LOCAL_EPOCH).catch(() => ({} as Record<string, unknown>));
    const saved = typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
    const keptEpoch = (await readUnsaved().catch(() => null))?.epoch ?? unsaved?.epoch ?? 0;
    const markEpoch = healer.enabled ? healer.getSigningOutEpoch() : 0;
    const epoch = Math.max(saved, keptEpoch, highestEpoch, markEpoch);
    highestEpoch = epoch;
    return epoch;
  }

  function fallbackSnapshot(
    screen: 'locked' | 'setup',
    extra: Partial<PopupStateSnapshot> = {},
  ): PopupStateSnapshot {
    return {
      screen,
      serverUrl: null,
      serverHost: null,
      email: null,
      stayDuration: '12h',
      lockAt: null,
      lockReason: null,
      syncedAt: null,
      offline: lastSyncOffline,
      syncing: false,
      theme: null,
      items: [],
      ...extra,
    };
  }

  interface SessionData {
    userKey: UnwrappedUserKey | null;
    accessToken: string | null;
    lockAt: number | null;
    stayDuration: StayDuration | null;
  }

  async function readSessionRaw(): Promise<SessionData> {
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

  async function writeSessionRaw(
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

  const SESSION_KEYS = [
    SESSION_KEY_B64,
    SESSION_KEY_VER,
    SESSION_ACCESS_TOKEN,
    SESSION_LOCK_AT,
    SESSION_STAY,
    SESSION_NOTE,
    SESSION_SIGN_IN,
    SESSION_UNSAVED,
  ];
  const SESSION_CLEAR_ERROR = 'Could not lock the open session. Close the browser to clear it.';

  async function checkSessionKeyGone(): Promise<boolean | null> {
    try {
      const r = await ext.storage.session.get([SESSION_KEY_B64, SESSION_KEY_VER]);
      return !r[SESSION_KEY_B64] && !r[SESSION_KEY_VER];
    } catch {
      return null;
    }
  }

  // Always returns whether the session key was cleared; falls back once to remove and null-overwrite.
  async function clearSessionRaw(): Promise<boolean> {
    // Refuse queries synchronously before wiping and hold the refusal until key removal completes.
    clearRepromptState();
    closeShared();
    coreIndex.beginSessionClear();
    let cleared = false;
    try {
      let opOk = false;
      try {
        await ext.storage.session.clear();
        opOk = true;
      } catch {}
      let gone = await checkSessionKeyGone();
      if (gone === false || (gone === null && !opOk)) {
        if (await ext.storage.session.remove(SESSION_KEYS).then(() => true, () => false)) opOk = true;
        gone = await checkSessionKeyGone();
      }
      if (gone === false || (gone === null && !opOk)) {
        const nulled = await ext.storage.session
          .set({ [SESSION_KEY_B64]: null, [SESSION_KEY_VER]: null, [SESSION_ACCESS_TOKEN]: null })
          .then(() => true, () => false);
        if (nulled) opOk = true;
        gone = await checkSessionKeyGone();
      }
      cleared = gone === null ? opOk : gone;
      if (cleared) {
        stuckDisabledReason = null;
        await ext.alarms.clear(ALARM_AUTOLOCK).catch(() => {});
      }
      return cleared;
    } finally {
      clearRepromptState();
      coreIndex.endSessionClear(cleared);
    }
  }

  async function readReloadAttempted(): Promise<boolean | null> {
    if (reloadedThisSession) return true;
    return ext.storage.local.get(LOCAL_RELOAD_ATTEMPT).then((r) => r[LOCAL_RELOAD_ATTEMPT] === true, () => null);
  }
  async function clearReloadMark(): Promise<void> {
    await enqueueWrite(async () => {
      reloadedThisSession = false;
      await ext.storage.local.remove(LOCAL_RELOAD_ATTEMPT).catch(async () => {
        if (healer.enabled) await healer.markDamaged();
      });
    });
  }
  // Last step inside enqueueWrite. Separate storage.local mark (no vault data); skips reload if mark fails.
  async function reloadIfSessionStuckInQueue(wasReloaded?: boolean): Promise<void> {
    if (wasReloaded || reloadedThisSession || (await checkSessionKeyGone()) !== false) return;
    if ((await readReloadAttempted()) !== false) return;
    if (!(await ext.storage.local.set({ [LOCAL_RELOAD_ATTEMPT]: true }).then(() => true, () => false))) return;
    reloadedThisSession = true;
    try { ext.runtime.reload?.(); } catch {}
  }
  async function finishEraseClearInQueue(cleared: boolean, prevReloaded: boolean | null): Promise<boolean> {
    if (prevReloaded === true) await ext.storage.local.set({ [LOCAL_RELOAD_ATTEMPT]: true }).catch(() => {});
    if (cleared || (await checkSessionKeyGone()) === true) return true;
    await reloadIfSessionStuckInQueue(prevReloaded !== false);
    return false;
  }

  async function readLocalAndRecoverRaw(
    sessionUserKey: UnwrappedUserKey | null,
    opts?: { skipSyncCache?: boolean },
  ): Promise<{
    account: StoredAccount | null;
    syncCache: StoredSyncCache | null;
    syncStamp: string | null;
    prefs: StoredPrefs;
    lockReason: LockReason | null;
    epoch: number;
    signingOut: boolean;
    signOutReason?: 'storage' | 'backup' | 'opfs';
  }> {
    let kept = await readUnsaved();
    if (healer.enabled) {
      const backupState = await healer.prepareRead({ signingOut: kept?.signingOut === true });
      if (backupState === 'error') {
        throw new Error('Could not restore saved storage backup.');
      }
    }
    const raw = await ext.storage.local.get([
      LOCAL_ACCOUNT,
      ...(opts?.skipSyncCache ? [] : [LOCAL_SYNC_CACHE]),
      LOCAL_SYNC_STAMP,
      LOCAL_PREFS,
      LOCAL_LOCK_REASON,
      LOCAL_EPOCH,
      LOCAL_SIGNING_OUT,
      ...(healer.enabled ? [LOCAL_STORAGE_GEN] : []),
    ]);
    if (healer.enabled) {
      const savedGen = typeof raw[LOCAL_STORAGE_GEN] === 'number' ? raw[LOCAL_STORAGE_GEN] : 0;
      storageGen = Math.max(storageGen, savedGen);
      await healer.checkNeedsHeal(storageGen);
    }

    const saved = typeof raw[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
    let rawAccount = (raw[LOCAL_ACCOUNT] as StoredAccount | undefined) ?? null;
    let prefsRaw = raw[LOCAL_PREFS] as Partial<StoredPrefs> | undefined;
    const signingOut =
      raw[LOCAL_SIGNING_OUT] === true ||
      kept?.signingOut === true ||
      (healer.enabled && healer.hasPendingSigningOut());
    const pending = pendingForAccount(kept, rawAccount, saved, signingOut);
    if (kept && !signingOut && hasPendingData(kept) && !pending) {
      // Stale pending patch (no account, different deviceId, or newer disk epoch): drop it.
      const trimmed = withoutPendingData(kept);
      if (trimmed.lockReason || saved < trimmed.epoch) {
        await keepUnsaved(trimmed);
      } else {
        await forgetUnsaved();
      }
      kept = trimmed;
    }
    if (kept && !signingOut) {
      let ready = true;
      if (healer.enabled && healer.isDamaged()) {
        ready = await healer.healNow(await currentBackupMeta()).catch(() => false);
      }
      if (ready) {
        const nextEpoch = Math.max(saved, kept.epoch);
        let mergedAccount: StoredAccount | undefined;
        let mergedPrefs: StoredPrefs | undefined;
        let keptPendingV2: VerifiedV2Account | undefined;
        if (pending && rawAccount) {
          if (pending.account) {
            const v2Choice = await pickV2ToSave(rawAccount.deviceId, rawAccount.v2, pending.account.v2);
            keptPendingV2 = v2Choice.keptPending;
            const candidate = mergeAccountPatch(rawAccount, pending.account, v2Choice.v2);
            if (diffAccount(rawAccount, candidate)) mergedAccount = candidate;
          }
          if (pending.prefs) {
            mergedPrefs = {
              stayDuration: prefsRaw?.stayDuration ?? '12h',
              theme: prefsRaw?.theme ?? null,
              ...pending.prefs,
            };
          }
        }
        const nextGen = healer.enabled ? ++storageGen : 0;
        try {
          await ext.storage.local.set({
            [LOCAL_EPOCH]: nextEpoch,
            ...(healer.enabled && { [LOCAL_STORAGE_GEN]: nextGen }),
            ...(kept.lockReason && { [LOCAL_LOCK_REASON]: kept.lockReason }),
            ...(kept.signingOut && { [LOCAL_SIGNING_OUT]: true }),
            ...(mergedAccount && { [LOCAL_ACCOUNT]: mergedAccount }),
            ...(mergedPrefs && { [LOCAL_PREFS]: mergedPrefs }),
          });
          if (healer.enabled) await healer.recordGen(nextGen);
          if (mergedAccount) rawAccount = mergedAccount;
          if (mergedPrefs) prefsRaw = mergedPrefs;
          if (keptPendingV2 && pending) {
            await keepOnlyPendingV2(nextEpoch, pending.deviceId, keptPendingV2);
          } else {
            await forgetUnsaved();
          }
        } catch {
          if (healer.enabled) await healer.markDamaged();
          // Disk still full; keep the unsaved record in session memory.
        }
      }
    }
    if (sessionUserKey && raw[LOCAL_LOCK_REASON] && !stuckDisabledReason) {
      await ext.storage.local.remove(LOCAL_LOCK_REASON).catch(async () => {
        if (healer.enabled) await healer.markDamaged();
      });
    }
    const markEpoch = healer.enabled ? healer.getSigningOutEpoch() : 0;
    const epoch = Math.max(saved, kept?.epoch ?? 0, highestEpoch, markEpoch);
    highestEpoch = epoch;
    const prefs: StoredPrefs = {
      stayDuration: prefsRaw?.stayDuration ?? '12h',
      theme: prefsRaw?.theme ?? null,
    };

    // R2 crash recovery: finish a sign-out that the browser stopped or refused before.
    if (signingOut) {
      const acct = raw[LOCAL_ACCOUNT] as { deviceId?: unknown } | undefined;
      const storageAccount: StorageAccountHint =
        acct === undefined
          ? { status: 'absent' }
          : { status: 'present', deviceId: typeof acct?.deviceId === 'string' && acct.deviceId ? acct.deviceId : null };
      const erased = await eraseAccount(epoch, prefs, storageAccount);
      if (erased.status === 'ok') {
        return { account: null, syncCache: null, syncStamp: null, prefs, lockReason: null, epoch: erased.epoch, signingOut: false };
      }
      await markUnfinishedSignOut(erased.epoch, erased.status);
      const after = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE, LOCAL_SYNC_STAMP]).catch(() => ({} as Record<string, unknown>));
      return {
        account: (after[LOCAL_ACCOUNT] as StoredAccount | undefined) ?? null,
        syncCache: (after[LOCAL_SYNC_CACHE] as StoredSyncCache | undefined) ?? null,
        syncStamp: typeof after[LOCAL_SYNC_STAMP] === 'string' ? after[LOCAL_SYNC_STAMP] : null,
        prefs,
        lockReason: null,
        epoch: erased.epoch,
        signingOut: true,
        signOutReason: erased.status,
      };
    }

    let account = rawAccount;

    // R3 migration: migrate legacy plaintext refreshToken if unlocked, or drop it if locked.
    if (account && 'refreshToken' in account) {
      let encryptedRefreshToken = account.encryptedRefreshToken ?? null;
      if (!encryptedRefreshToken && typeof account.refreshToken === 'string' && sessionUserKey) {
        encryptedRefreshToken = await encryptRefreshToken(
          account.refreshToken,
          sessionUserKey,
          bindingFor(account),
        );
      }
      const cleaned: StoredAccount = {
        serverUrl: account.serverUrl,
        email: account.email,
        kdf: account.kdf,
        wrappedUserKey: account.wrappedUserKey,
        deviceId: account.deviceId,
        encryptedRefreshToken,
        ...(account.v2 && { v2: account.v2 }),
      };
      // If there is no room, the next read tries again. The popup must still open.
      await saveLocal({ [LOCAL_ACCOUNT]: cleaned }).catch(() => {});
      account = cleaned;
    }

    const syncCache = opts?.skipSyncCache
      ? null
      : ((raw[LOCAL_SYNC_CACHE] as StoredSyncCache | undefined) ?? null);
    const syncStamp = typeof raw[LOCAL_SYNC_STAMP] === 'string' ? raw[LOCAL_SYNC_STAMP] : null;
    const lockReason =
      kept?.lockReason ?? (raw[LOCAL_LOCK_REASON] as LockReason | undefined) ?? null;
    return { account, syncCache, syncStamp, prefs, lockReason, epoch, signingOut };
  }

  // Must only be called inside enqueueWrite!
  async function lockWithReasonInQueue(reason: LockReason, wasOpenOverride?: boolean): Promise<boolean> {
    if (reason.kind === 'disabled') disabledLockSeq++;
    let wasOpen = wasOpenOverride ?? false;
    let kept: Unsaved | null = null;
    let cleared = false;
    try {
      if (wasOpenOverride === undefined) {
        wasOpen = Boolean((await readSessionRaw().catch(() => null))?.userKey);
      }
      kept = await readUnsaved().catch(() => null); // Keep in memory so clearing session does not lose it
    } finally {
      // Clear session key FIRST so if background dies mid-lock, vault is already locked.
      cleared = await clearSessionRaw();
    }
    let nextReason = reason;
    if (!wasOpen) {
      const diskReason = await ext.storage.local
        .get(LOCAL_LOCK_REASON)
        .then((r) => (r[LOCAL_LOCK_REASON] as LockReason | undefined) ?? null)
        .catch(() => null);
      const existing = kept?.lockReason ?? diskReason;
      // Preserve an existing disabled reason when already locked (e.g. Lock in a second popup).
      if (existing?.kind === 'disabled') nextReason = existing;
    }
    if (stuckDisabledReason && reason.kind === 'manual') nextReason = stuckDisabledReason;
    if (!cleared && nextReason.kind === 'disabled') stuckDisabledReason = nextReason;
    await saveOrRemember({
      epoch: (await readEpochRaw()) + 1,
      lockReason: nextReason,
      signingOut: kept?.signingOut,
      ...(!kept?.signingOut &&
        kept?.deviceId &&
        hasPendingData(kept) && {
          deviceId: kept.deviceId,
          ...(kept.prefs && { prefs: kept.prefs }),
          ...(kept.account && { account: kept.account }),
        }),
    });
    if (!cleared) await reloadIfSessionStuckInQueue();
    if (cleared) notifyStateChanged();
    return cleared;
  }

  class SessionClearError extends Error {}
  class ReadExpiredLocked extends Error {}
  async function readLocalOrLockExpired(
    s: { userKey: UnwrappedUserKey | null; lockAt: number | null; stayDuration: StayDuration | null },
    opts?: { skipSyncCache?: boolean },
  ) {
    try { return await readLocalAndRecoverRaw(s.userKey, opts); } catch (err) {
      if (s.userKey) {
        const r = resolveSessionStatus({ hasAccount: true, hasSessionKey: true, lockAt: s.lockAt, stayDuration: s.stayDuration ?? '12h', storedLockReason: null });
        if (r.expiredNow && r.lockReason) {
          if (!(await lockWithReasonInQueue(r.lockReason))) throw new SessionClearError();
          throw new ReadExpiredLocked();
        }
      }
      throw err;
    }
  }

  // Always clear storage.local and remove OPFS backups so nothing stays that can be removed.
  // If a backup could not be deleted or OPFS could not be opened, keep LOCAL_SIGNING_OUT set
  // after clearing so a later start never restores the signed-out account.
  async function writeSigningOutMark(epoch: number): Promise<void> {
    try {
      await ext.storage.local.set({
        [LOCAL_EPOCH]: epoch,
        [LOCAL_SIGNING_OUT]: true,
      });
    } catch {
      if (healer.enabled) await healer.markDamaged();
    }
  }

  async function eraseAccount(
    epoch: number,
    prefs: StoredPrefs,
    storageAccount: StorageAccountHint = { status: 'absent' },
  ): Promise<{ status: 'ok' | 'storage' | 'backup' | 'opfs'; epoch: number }> {
    const isGone = async () => {
      const left = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE]);
      return Object.keys(left).length === 0;
    };
    let effectiveEpoch = epoch;
    // Write a tiny signingOut marker before touching OPFS or clearing storage so a kill finishes sign-out.
    await writeSigningOutMark(effectiveEpoch);
    const backupStatus = await healer.clearBackupsChecked();
    if (backupStatus !== 'ok' && healer.enabled) {
      const mergedEpoch = await healer.markSigningOut(effectiveEpoch, storageAccount);
      if (mergedEpoch > effectiveEpoch) {
        effectiveEpoch = mergedEpoch;
        highestEpoch = Math.max(highestEpoch, effectiveEpoch);
      }
    }
    await ext.storage.local.clear().catch(async () => {
      if (healer.enabled) await healer.markDamaged();
    });
    const storageGone = await isGone().catch(() => false);
    await clearSessionRaw();
    if (!storageGone) {
      if (healer.enabled) await healer.markDamaged();
      return { status: 'storage', epoch: effectiveEpoch };
    }
    const nextGen = healer.enabled ? ++storageGen : 0;
    const stillMarked = backupStatus !== 'ok';
    const signOutReason = backupStatus === 'unavailable' ? 'opfs' : 'backup';
    try {
      await ext.storage.local.set({
        [LOCAL_PREFS]: prefs,
        [LOCAL_EPOCH]: effectiveEpoch,
        ...(healer.enabled && { [LOCAL_STORAGE_GEN]: nextGen }),
        ...(stillMarked && { [LOCAL_SIGNING_OUT]: true }),
      });
      if (stillMarked) {
        unsaved = { epoch: effectiveEpoch, signingOut: true, signOutReason };
        await ext.storage.session
          .set({ [SESSION_UNSAVED]: { epoch: effectiveEpoch, signingOut: true, signOutReason } })
          .catch(() => {});
        return { status: signOutReason, epoch: effectiveEpoch };
      }
      await forgetUnsaved().catch(() => {});
      if (healer.enabled) {
        await healer.markClean(nextGen);
        await healer.clearSigningOutMark();
      }
      return { status: 'ok', epoch: effectiveEpoch };
    } catch {
      if (healer.enabled) await healer.markDamaged();
      const rec: Unsaved = stillMarked
        ? { epoch: effectiveEpoch, signingOut: true, signOutReason }
        : { epoch: effectiveEpoch };
      unsaved = rec;
      await ext.storage.session.set({ [SESSION_UNSAVED]: rec }).catch(() => {});
      return { status: stillMarked ? signOutReason : 'ok', epoch: effectiveEpoch };
    }
  }

  // Writes signingOut marker directly (without running healNow) when sign-out or reset could not finish.
  async function markUnfinishedSignOut(
    epoch: number,
    signOutReason: 'storage' | 'backup' | 'opfs' = 'storage',
  ): Promise<void> {
    if (healer.enabled && signOutReason !== 'opfs') await healer.markDamaged();
    const rec: Unsaved = { epoch, signingOut: true, signOutReason };
    unsaved = rec;
    try {
      await ext.storage.local.set({
        [LOCAL_EPOCH]: epoch,
        [LOCAL_SIGNING_OUT]: true,
      });
    } catch {
      if (healer.enabled) await healer.markDamaged();
      // Disk refused too; keep in session memory so unlocking stays blocked.
    }
    await ext.storage.session.set({ [SESSION_UNSAVED]: rec }).catch(() => {});
  }

  // Must only be called inside enqueueWrite!
  async function signOutInQueue(): Promise<{ ok: true } | { ok: false; error: string; sessionStuck?: boolean }> {
    sessionGen++;
    closeShared();
    let kept: Unsaved | null = null;
    let cleared = false;
    try {
      kept = await readUnsaved().catch(() => null);
    } finally {
      // Clear session key FIRST. A sync that is still running stops at the new epoch.
      cleared = await clearSessionRaw();
    }
    let raw: Record<string, unknown> | null = null;
    try {
      raw = await ext.storage.local.get([
        LOCAL_ACCOUNT,
        LOCAL_PREFS,
        LOCAL_EPOCH,
        ...(healer.enabled ? [LOCAL_STORAGE_GEN] : []),
      ]);
    } catch {
      raw = null;
    }
    if (healer.enabled && raw) {
      const savedGen = typeof raw[LOCAL_STORAGE_GEN] === 'number' ? raw[LOCAL_STORAGE_GEN] : 0;
      storageGen = Math.max(storageGen, savedGen);
    }
    const acct = raw?.[LOCAL_ACCOUNT] as { deviceId?: unknown } | undefined;
    const storageAccount: StorageAccountHint =
      raw === null
        ? { status: 'error' }
        : acct === undefined
          ? { status: 'absent' }
          : { status: 'present', deviceId: typeof acct?.deviceId === 'string' && acct.deviceId ? acct.deviceId : null };
    const prefsRaw = raw?.[LOCAL_PREFS] as Partial<StoredPrefs> | undefined;
    const prefs: StoredPrefs = {
      stayDuration: prefsRaw?.stayDuration ?? '12h',
      theme: prefsRaw?.theme ?? null,
    };
    const savedEpoch = typeof raw?.[LOCAL_EPOCH] === 'number' ? raw[LOCAL_EPOCH] : 0;
    const markEpoch = healer.enabled ? healer.getSigningOutEpoch() : 0;
    const epoch = Math.max(savedEpoch, kept?.epoch ?? 0, highestEpoch, markEpoch) + 1;
    highestEpoch = epoch;
    lastSyncOffline = false;
    keyRotationWarning = false;
    const prevReloaded = await readReloadAttempted();
    const erased = await eraseAccount(epoch, prefs, storageAccount);
    if (erased.status !== 'ok') await markUnfinishedSignOut(erased.epoch, erased.status);
    if (!(await finishEraseClearInQueue(cleared, prevReloaded))) {
      return { ok: false, error: SESSION_CLEAR_ERROR, sessionStuck: true };
    }
    notifyStateChanged();
    return erased.status !== 'ok' ? { ok: false, error: signOutNoteFor(erased.status, erased.status === 'storage') } : { ok: true };
  }

  async function signOutReply(): Promise<BgResponse> {
    let res: { ok: true } | { ok: false; error: string; sessionStuck?: boolean };
    try {
      res = await signOutInQueue();
    } catch {
      const error = signOutNoteFor('storage', true);
      return { ok: false, error, state: fallbackSnapshot('locked', { signOutNote: error }) };
    }
    if (!res.ok && res.sessionStuck) {
      return { ok: false, error: res.error };
    }
    let state: PopupStateSnapshot;
    try {
      state = await buildSnapshotInQueue();
    } catch {
      state = res.ok
        ? fallbackSnapshot('setup')
        : fallbackSnapshot('locked', { signOutNote: res.error });
    }
    return res.ok ? { ok: true, state } : { ok: false, error: res.error, state };
  }

  // Must only be called inside enqueueWrite!
  async function resetLocalInQueue(): Promise<BgResponse> {
    sessionGen++;
    closeShared();
    // Clear session key FIRST and cancel every running sign-in.
    const cleared = await clearSessionRaw();
    for (const entry of runningSignIns.values()) {
      entry.cancelled = true;
    }
    let prevEpoch = highestEpoch;
    try {
      prevEpoch = Math.max(prevEpoch, await readEpochRaw());
    } catch {
      // Storage is unreadable; use a high epoch so no in-flight work can write back.
      prevEpoch = Math.max(prevEpoch, Date.now());
    }
    let nextEpoch = prevEpoch + 1;
    highestEpoch = nextEpoch;
    lastSyncOffline = false;
    keyRotationWarning = false;

    const prevReloaded = await readReloadAttempted();
    let resetStorageAccount: StorageAccountHint;
    try {
      const acctObj = await ext.storage.local.get(LOCAL_ACCOUNT);
      const acctRaw = acctObj[LOCAL_ACCOUNT] as { deviceId?: unknown } | undefined;
      resetStorageAccount =
        acctRaw === undefined
          ? { status: 'absent' }
          : {
              status: 'present',
              deviceId: typeof acctRaw?.deviceId === 'string' && acctRaw.deviceId ? acctRaw.deviceId : null,
            };
    } catch {
      resetStorageAccount = { status: 'error' };
    }
    await writeSigningOutMark(nextEpoch);
    const backupStatus = await healer.clearBackupsChecked();
    if (backupStatus !== 'ok' && healer.enabled) {
      const mergedEpoch = await healer.markSigningOut(nextEpoch, resetStorageAccount);
      if (mergedEpoch > nextEpoch) {
        nextEpoch = mergedEpoch;
        highestEpoch = Math.max(highestEpoch, nextEpoch);
      }
    }
    let storageGone = false;
    try {
      await ext.storage.local.clear();
      const left = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_SYNC_CACHE]);
      storageGone = Object.keys(left).length === 0;
    } catch {
      if (healer.enabled) await healer.markDamaged();
      storageGone = false;
    }
    const backupsGone = backupStatus === 'ok';
    const gone = backupsGone && storageGone;

    if (gone && healer.enabled) {
      const nextGen = ++storageGen;
      try {
        await ext.storage.local.set({ [LOCAL_EPOCH]: nextEpoch, [LOCAL_STORAGE_GEN]: nextGen });
        await forgetUnsaved().catch(() => {});
        await healer.markClean(nextGen);
        await healer.clearSigningOutMark();
      } catch {
        await healer.markDamaged();
        unsaved = { epoch: nextEpoch };
        await ext.storage.session.set({ [SESSION_UNSAVED]: { epoch: nextEpoch } }).catch(() => {});
      }
    } else if (!gone) {
      const reason = !storageGone ? 'storage' : backupStatus === 'unavailable' ? 'opfs' : 'backup';
      await markUnfinishedSignOut(nextEpoch, reason);
      if (!(await finishEraseClearInQueue(cleared, prevReloaded))) {
        return { ok: false, error: SESSION_CLEAR_ERROR };
      }
      notifyStateChanged();
      const error = storageGone
        ? signOutNoteFor(reason, false)
        : 'Could not clear saved data on this computer.';
      let state: PopupStateSnapshot;
      try {
        state = await buildSnapshotInQueue();
      } catch {
        state = fallbackSnapshot('locked', { signOutNote: error });
      }
      return { ok: false, error, state };
    } else {
      await saveOrRemember({ epoch: nextEpoch });
      await forgetUnsaved().catch(() => {});
    }
    if (!(await finishEraseClearInQueue(cleared, prevReloaded))) {
      return { ok: false, error: SESSION_CLEAR_ERROR };
    }
    notifyStateChanged();
    let state: PopupStateSnapshot;
    try {
      state = await buildSnapshotInQueue();
    } catch {
      state = fallbackSnapshot('setup');
    }
    return { ok: true, state };
  }

  async function buildSnapshotInQueue(opts?: {
    throwOnClearFail?: boolean;
  }): Promise<PopupStateSnapshot> {
    const session = await readSessionRaw();
    const { account, syncCache, prefs, lockReason, signingOut, signOutReason } =
      await readLocalOrLockExpired(session).catch((err) => {
        if (err instanceof SessionClearError && !opts?.throwOnClearFail) throw new Error('Could not lock expired session.');
        throw err;
      });

    const stayDuration = session.stayDuration ?? prefs.stayDuration;
    const resolved = resolveSessionStatus({
      hasAccount: Boolean(account),
      hasSessionKey: Boolean(session.userKey),
      lockAt: session.lockAt,
      stayDuration,
      storedLockReason: lockReason,
    });

    if (resolved.expiredNow && resolved.lockReason) {
      const cleared = await lockWithReasonInQueue(resolved.lockReason);
      if (!cleared && opts?.throwOnClearFail) throw new SessionClearError();
    }

    let items: VaultItemSummary[] = [];
    let recentIds: string[] = [];
    let organizations: SharedOrganisationSummary[] | undefined;
    if (resolved.state === 'unlocked' && session.userKey && syncCache?.ciphers) {
      const allCiphers = syncCache.ciphers as RawCipher[];
      const personalCiphers = allCiphers.filter(
        (c) => c && typeof c === 'object' && !isSharedCipher(c),
      );
      const sharedCiphers = allCiphers.filter(
        (c) => c && typeof c === 'object' && isSharedCipher(c),
      );
      items = await decryptVaultItems(
        personalCiphers,
        session.userKey,
        session.userKey.version,
      );
      if (sharedCiphers.length > 0 || (syncCache.profile?.organizations?.length ?? 0) > 0) {
        const expectedSyncSeq = syncStampSeq;
        const cacheKey = `${sessionGen}:${coreIndex.getLockWipeGen()}:${syncCache.syncedAt}:${expectedSyncSeq}`;
        const shared = await getOrOpenShared(
          syncCache.profile,
          session.userKey,
          cacheKey,
          expectedSyncSeq,
          sessionGen,
          coreIndex.getLockWipeGen(),
        );
        if (shared && shared !== 'stale') {
          organizations = shared.organisations().map((o) =>
            o.problem === null
              ? { id: o.id, name: o.name, state: 'open' as const }
              : {
                  id: o.id,
                  name: o.name,
                  state: 'closed' as const,
                  message: closedOrganisationMessage(o.name),
                },
          );
          let sharedRows: VaultCoreItem[] = [];
          try {
            sharedRows = await shared.listForCore(sharedCiphers);
          } catch {
            sharedRows = [];
            const affectedOrgIds = new Set(
              sharedCiphers
                .filter((c) => c?.id && !c.deletedDate && c.organizationId)
                .map((c) => c.organizationId!),
            );
            if (affectedOrgIds.size > 0) {
              organizations = (organizations ?? []).map((o) =>
                affectedOrgIds.has(o.id)
                  ? { ...o, state: 'closed' as const, message: closedOrganisationMessage(o.name) }
                  : o,
              );
            }
            const orgNameById = new Map((organizations ?? []).map((o) => [o.id, o.name]));
            for (const c of sharedCiphers) {
              if (!c?.id || c.deletedDate) continue;
              const orgName = c.organizationId ? (orgNameById.get(c.organizationId) ?? '') : '';
              items.push({
                id: c.id,
                type: c.type ?? 1,
                name: 'Shared item',
                username: '',
                host: '',
                favorite: Boolean(c.favorite),
                shared: true,
                ...(orgName ? { organisation: orgName } : {}),
                sharedState: 'closed',
                error: closedOrganisationMessage(orgName),
              });
            }
          }
          const sharedById = new Map<string, RawCipher>();
          for (const c of sharedCiphers) {
            if (c?.id) sharedById.set(c.id, c);
          }
          let hasOrphanClosed = false;
          for (const row of sharedRows) {
            const rawCipher = sharedById.get(row.id);
            const orgInfo = rawCipher ? shared.organisationFor(rawCipher) : null;
            const orgName = orgInfo?.name ?? '';
            if (row.failed) {
              const closedProblem = orgInfo?.problem !== null && orgInfo !== null;
              if (!orgInfo) hasOrphanClosed = true;
              items.push({
                id: row.id,
                type: row.type,
                name: closedProblem || !orgInfo ? 'Shared item' : row.name,
                username: '',
                host: '',
                favorite: row.favorite,
                shared: true,
                ...(orgName ? { organisation: orgName } : {}),
                ...(closedProblem || !orgInfo ? { sharedState: 'closed' as const } : {}),
                error: closedProblem
                  ? closedOrganisationMessage(orgName)
                  : orgInfo
                    ? 'Can’t read this item. It may be damaged. Nothing was changed.'
                    : closedOrganisationMessage(''),
              });
            } else {
              let host = '';
              for (const u of row.uris) {
                const h = extractHostFromUri(u.uri);
                if (h) {
                  host = h;
                  break;
                }
              }
              items.push({
                id: row.id,
                type: row.type,
                name: row.name,
                username: row.username,
                host,
                favorite: row.favorite,
                ...(row.hasTotp ? { hasTotp: true } : {}),
                ...(row.noPassword ? { noPassword: true } : {}),
                shared: true,
                ...(orgName ? { organisation: orgName } : {}),
                ...(rawCipher?.viewPassword !== true ? { viewPassword: false } : {}),
              });
            }
          }
          if (!hasOrphanClosed) {
            for (const c of sharedCiphers) {
              if (!c?.id || c.deletedDate) continue;
              if (!shared.organisationFor(c)) {
                hasOrphanClosed = true;
                break;
              }
            }
          }
          if (hasOrphanClosed) {
            organizations = [
              ...(organizations ?? []),
              {
                id: '__shared_closed__',
                name: '',
                state: 'closed',
                message: closedOrganisationMessage(''),
              },
            ];
          }
        } else {
          const closedOrgs: SharedOrganisationSummary[] = [];
          const seenOrgIds = new Set<string>();
          for (const org of syncCache.profile?.organizations ?? []) {
            if (!org || typeof org !== 'object') continue;
            const id = typeof org.id === 'string' && org.id.length > 0 ? org.id : '';
            if (!id || seenOrgIds.has(id)) continue;
            seenOrgIds.add(id);
            const name = typeof org.name === 'string' ? org.name : '';
            closedOrgs.push({
              id,
              name,
              state: 'closed',
              message: closedOrganisationMessage(name),
            });
          }
          let hasOrphanClosed = false;
          for (const c of sharedCiphers) {
            if (!c?.id || c.deletedDate) continue;
            if (!c.organizationId || !seenOrgIds.has(c.organizationId)) {
              hasOrphanClosed = true;
            }
            items.push({
              id: c.id,
              type: c.type ?? 1,
              name: 'Shared item',
              username: '',
              host: '',
              favorite: Boolean(c.favorite),
              shared: true,
              sharedState: 'closed',
              error: closedOrganisationMessage(''),
            });
          }
          if (hasOrphanClosed) {
            closedOrgs.push({
              id: '__shared_closed__',
              name: '',
              state: 'closed',
              message: closedOrganisationMessage(''),
            });
          }
          if (closedOrgs.length > 0) {
            organizations = closedOrgs;
          }
        }
      }
      if (account) {
        try {
          const rawRecent = (await ext.storage.local.get(LOCAL_RECENT))[LOCAL_RECENT];
          const decoded = await decryptRecentList(rawRecent, session.userKey, bindingFor(account));
          const validLoginIds = new Set(
            items.filter((i) => i.type === 1 && !i.error).map((i) => i.id),
          );
          recentIds = pruneRecentEntries(decoded, validLoginIds).map((e) => e.id);
        } catch {
          recentIds = [];
        }
      }
    }

    // Kept in the session, so it outlives a stopped background part and goes away on lock.
    const serverNote =
      resolved.state === 'unlocked'
        ? (((await ext.storage.session.get(SESSION_NOTE))[SESSION_NOTE] as ServerNote | undefined) ??
          null)
        : null;

    const screen =
      signingOut && !account
        ? 'locked'
        : resolved.state === 'unlocked' && !syncCache
          ? 'syncing'
          : resolved.state;

    return {
      screen,
      serverUrl: account?.serverUrl ?? null,
      serverHost: account ? serverDisplayHost(account.serverUrl) : null,
      email: account?.email ?? null,
      // What is in force now. It can be shorter than what could be saved.
      stayDuration: resolved.state === 'unlocked' ? stayDuration : prefs.stayDuration,
      lockAt: resolved.state === 'unlocked' ? session.lockAt : null,
      lockReason: signingOut ? null : resolved.lockReason,
      syncedAt: syncCache?.syncedAt ?? null,
      offline: resolved.state === 'unlocked' ? serverNote?.kind === 'offline' : lastSyncOffline,
      serverNote,
      needsSignIn:
        resolved.state === 'unlocked' && !account?.encryptedRefreshToken && !session.accessToken,
      signOutNote: signingOut ? signOutNoteFor(signOutReason, Boolean(account)) : null,
      syncing: syncInFlight,
      keyRotationWarning,
      theme: prefs.theme,
      items,
      recentIds,
      ...(organizations ? { organizations } : {}),
    };
  }

  // Refuses an answer for a weaker or another account than the one saved here, and brings Chrome's second
  // copy of the V2 note up to date. The caller saves `found` in the account right after, in the same turn.
  // Must only be called inside enqueueWrite, with the account and vault as they are on disk.
  async function checkAgainstSaved(
    account: StoredAccount,
    syncCache: StoredSyncCache | null,
    found: VerifiedV2Account | null,
    answerKeyVersion: 1 | 2,
    savedKeyVersion: 1 | 2 | undefined,
  ): Promise<void> {
    const saved = account.v2 ?? null;
    const read = await healer.readV2Note(account.deviceId);
    const copy = read.status === 'found' ? read.note : null;
    const isUnreadable = !copy && read.status !== 'none';
    // Before the first note, the saved vault itself can tell that the account is V2
    const wasV2 = savedKeyVersion === 2 || isV2Value(syncCache?.profile?.privateKey);

    if (!saved && isUnreadable) {
      // A V1 account never has that file. Without any sign of V2 there is nothing to lose.
      const isV2 = found || answerKeyVersion === 2 || wasV2 || read.status === 'damaged';
      if (isV2) throw new NoteUnreadableError();
    }
    if (saved && copy && saved.verifyingKey !== copy.verifyingKey) {
      throw new AccountSignatureError('changed');
    }
    const known = copy && copy.securityVersion > (saved?.securityVersion ?? 0) ? copy : saved;
    checkSameAccount(found, answerKeyVersion, known);
    if (!found) {
      if (wasV2) throw new AccountSignatureError('changed');
      return;
    }

    if (copy?.securityVersion === found.securityVersion) return;
    // The second copy goes first: a first note that Chrome could lose unnoticed is not used at all.
    // With a saved note that fits, the account goes on, or it would stop for good where OPFS doesn't work.
    const written = await healer.saveV2Note(account.deviceId, found);
    if (!written && !saved) throw new SaveError();
  }

  async function performSync(
    account: StoredAccount,
    userKey: UnwrappedUserKey,
    initialAccessToken: string | null,
    startEpoch: number,
  ): Promise<'ok' | 'offline' | 'session_ended' | 'aborted'> {
    // Decrypt refresh token in memory (never written plaintext to disk).
    let plainRefreshToken: string | null = null;
    if (account.encryptedRefreshToken) {
      try {
        plainRefreshToken = await decryptRefreshToken(
          account.encryptedRefreshToken,
          userKey,
          bindingFor(account),
        );
      } catch {
        plainRefreshToken = null;
      }
    }

    if (!initialAccessToken && !plainRefreshToken) {
      return 'session_ended';
    }

    const startSessionGen = sessionGen;
    syncInFlight = true;
    try {
      let token = initialAccessToken;
      let syncData;

      try {
        if (!token) throw new SessionEndedError('No access token');
        syncData = await fetchSync(account.serverUrl, token, fetchImpl, keepAwake);
      } catch (err) {
        if (err instanceof SessionEndedError && plainRefreshToken) {
          const refreshed = await refreshAccessToken(
            {
              serverUrl: account.serverUrl,
              refreshToken: plainRefreshToken,
            },
            fetchImpl,
          );

          const nextEncRefresh = refreshed.refreshToken
            ? await encryptRefreshToken(refreshed.refreshToken, userKey, bindingFor(account))
            : account.encryptedRefreshToken;

          // R2: check persistent epoch inside queue.
          // If locked (same account still on disk), save ONLY the rotated encrypted refresh token
          // so the next unlock does not hit a false session_ended; never unlock or write accessToken!
          // If signed out (no account or different deviceId), discard completely.
          const commitAction = await enqueueWrite(async () => {
            const curSession = await readSessionRaw();
            const cur = await readLocalAndRecoverRaw(curSession.userKey);
            if (!cur.account || cur.signingOut || cur.account.deviceId !== account.deviceId) {
              return 'aborted' as const;
            }
            const { kept, pending } = await readPendingFor(cur.account, cur.signingOut);
            const v2Choice = pending?.account?.v2
              ? await pickV2ToSave(cur.account.deviceId, cur.account.v2, pending.account.v2)
              : { v2: cur.account.v2, keptPending: undefined };
            const nextAccount: StoredAccount = {
              ...mergeAccountPatch(cur.account, pending?.account, v2Choice.v2),
              encryptedRefreshToken: nextEncRefresh,
            };
            const nextPrefs: StoredPrefs | undefined = pending?.prefs
              ? { ...cur.prefs, ...pending.prefs }
              : undefined;
            try {
              await saveLocal({
                [LOCAL_ACCOUNT]: nextAccount,
                ...(nextPrefs && { [LOCAL_PREFS]: nextPrefs }),
              });
              if (pending) {
                await keepOnlyPendingV2(cur.epoch, cur.account.deviceId, v2Choice.keptPending, kept?.lockReason);
              }
            } catch (err) {
              if (pending && err instanceof SaveError) {
                await keepUnsaved({
                  epoch: Math.max(cur.epoch, kept?.epoch ?? 0),
                  ...(kept?.lockReason && { lockReason: kept.lockReason }),
                  deviceId: cur.account.deviceId,
                  ...(pending.prefs && { prefs: pending.prefs }),
                  account: { ...pending.account, encryptedRefreshToken: nextEncRefresh },
                });
              }
              throw err;
            }

            const resolved = resolveSessionStatus({
              hasAccount: true,
              hasSessionKey: Boolean(curSession.userKey),
              lockAt: curSession.lockAt,
              stayDuration: curSession.stayDuration ?? cur.prefs.stayDuration,
              storedLockReason: cur.lockReason,
            });
            if (cur.epoch !== startEpoch || resolved.state !== 'unlocked') {
              if (resolved.expiredNow && resolved.lockReason) {
                await lockWithReasonInQueue(resolved.lockReason);
              }
              return 'aborted' as const;
            }
            await ext.storage.session.set({ [SESSION_ACCESS_TOKEN]: refreshed.accessToken });
            return 'continue' as const;
          });

          if (commitAction === 'aborted') return 'aborted';
          token = refreshed.accessToken;
          syncData = await fetchSync(account.serverUrl, token, fetchImpl, keepAwake);
        } else {
          throw err;
        }
      }

      const { profile: answer } = syncData;
      const found = await checkAccountKeys(answer?.accountKeys, answer?.privateKey, userKey).catch((err) => {
        // The user key was replaced elsewhere, so the open one can't open the new signing key
        const isNewKey = typeof answer?.key === 'string' && answer.key !== account.wrappedUserKey;
        const isReplaced = err instanceof AccountSignatureError && err.problem === 'signing_key' && isNewKey;
        throw isReplaced ? new AccountSignatureError('changed') : err;
      });

      // R2: verify epoch and expiry INSIDE the write queue before writing syncCache.
      const saved = await enqueueWrite(async () => {
        const curSession = await readSessionRaw();
        const cur = await readLocalAndRecoverRaw(curSession.userKey);
        const resolved = resolveSessionStatus({
          hasAccount: Boolean(cur.account),
          hasSessionKey: Boolean(curSession.userKey),
          lockAt: curSession.lockAt,
          stayDuration: curSession.stayDuration ?? cur.prefs.stayDuration,
          storedLockReason: cur.lockReason,
        });
        if (resolved.expiredNow && resolved.lockReason) {
          await lockWithReasonInQueue(resolved.lockReason);
          return false;
        }
        if (
          cur.epoch !== startEpoch ||
          resolved.state !== 'unlocked' ||
          !cur.account ||
          cur.account.deviceId !== account.deviceId
        ) {
          return false;
        }

        const { kept, pending } = await readPendingFor(cur.account, cur.signingOut);
        const effectiveV2 = mergeV2Newer(cur.account.v2, pending?.account?.v2);
        const effectiveAccount: StoredAccount = effectiveV2 ? { ...cur.account, v2: effectiveV2 } : cur.account;
        await checkAgainstSaved(effectiveAccount, cur.syncCache, found, userKey.version, userKey.version);

        // H7: never overwrite stored wrappedUserKey with an unverified profile.key.
        if (syncData.profile?.key && syncData.profile.key !== cur.account.wrappedUserKey) {
          keyRotationWarning = true;
        } else {
          keyRotationWarning = false;
        }

        const syncedAt = Date.now();
        const profile = sanitizeSyncProfile(syncData.profile);
        const ciphersArr = syncData.ciphers;
        const cache: StoredSyncCache = {
          syncedAt,
          ciphers: ciphersArr,
          ...(profile ? { profile } : {}),
        };
        const v2Choice = found
          ? { v2: mergeV2Newer(pending?.account?.v2, found), keptPending: undefined }
          : pending?.account?.v2
            ? await pickV2ToSave(cur.account.deviceId, cur.account.v2, pending.account.v2)
            : { v2: cur.account.v2, keptPending: undefined };
        const mergedAccount =
          pending?.account || found
            ? mergeAccountPatch(cur.account, pending?.account, v2Choice.v2)
            : null;
        const mergedPrefs: StoredPrefs | undefined = pending?.prefs
          ? { ...cur.prefs, ...pending.prefs }
          : undefined;
        const nextSeq = syncStampSeq + 1;
        const stamp = `${syncedAt}:${nextSeq}`;
        try {
          await saveLocal({
            [LOCAL_SYNC_CACHE]: cache,
            [LOCAL_SYNC_STAMP]: stamp,
            // In one write with the vault, so neither is there without the other
            ...(mergedAccount && { [LOCAL_ACCOUNT]: mergedAccount }),
            ...(mergedPrefs && { [LOCAL_PREFS]: mergedPrefs }),
          });
          if (pending) {
            await keepOnlyPendingV2(cur.epoch, cur.account.deviceId, v2Choice.keptPending, kept?.lockReason);
          }
        } catch (err) {
          if (err instanceof SaveError && found && (pending || !sameV2(cur.account.v2, found))) {
            const nextV2 = mergeV2Newer(pending?.account?.v2, found);
            await keepUnsaved({
              epoch: Math.max(cur.epoch, kept?.epoch ?? 0),
              ...(kept?.lockReason && { lockReason: kept.lockReason }),
              deviceId: cur.account.deviceId,
              ...(pending?.prefs && { prefs: pending.prefs }),
              account: { ...pending?.account, ...(nextV2 && { v2: nextV2 }) },
            });
          }
          throw err;
        }
        syncStampSeq = nextSeq;
        closeShared();
        coreIndex.invalidateIndex();
        // Best-effort prune of LOCAL_RECENT on disk so removed/revoked org item IDs don't linger.
        if (!healer.enabled || !healer.isDamaged()) {
          try {
            const rawRecent = (await ext.storage.local.get(LOCAL_RECENT))[LOCAL_RECENT];
            if (rawRecent !== undefined) {
              const binding = bindingFor(cur.account);
              const decoded = await decryptRecentList(rawRecent, userKey, binding);
              if (decoded.length > 0) {
                const validLoginIds = new Set(
                  (ciphersArr as RawCipher[])
                    .filter((c) => c && typeof c === 'object' && !c.deletedDate && c.type === 1 && c.id)
                    .map((c) => c.id),
                );
                const pruned = pruneRecentEntries(decoded, validLoginIds);
                if (pruned.length !== decoded.length) {
                  const encRecent = await encryptRecentList(pruned, userKey, binding);
                  await ext.storage.local.set({ [LOCAL_RECENT]: encRecent });
                }
              }
            }
          } catch {
            // Never fail a sync because of device-local Recent cleanup.
          }
        }
        lastSyncOffline = false;
        await setOrClearServerNote(null, { clearAccount: true });
        return true;
      });

      return saved ? 'ok' : 'aborted';
    } catch (err) {
      if (err instanceof SessionEndedError || err instanceof AccountDisabledError) {
        lastSyncOffline = false;
        const reasonKind = err instanceof AccountDisabledError ? 'disabled' : 'session_ended';
        const ended = await enqueueWrite(async () => {
          const curSession = await readSessionRaw();
          const cur = await readLocalAndRecoverRaw(curSession.userKey);
          const staleForReason =
            reasonKind === 'disabled'
              ? sessionGen !== startSessionGen || cur.signingOut
              : cur.epoch !== startEpoch;
          if (staleForReason || !cur.account || cur.account.deviceId !== account.deviceId) {
            return false;
          }
          const stripped: StoredAccount = {
            ...cur.account,
            encryptedRefreshToken: null,
          };
          const cleared = await lockWithReasonInQueue({ kind: reasonKind, at: Date.now() });
          // The server refuses this token already, so keeping it costs nothing.
          await saveLocal({ [LOCAL_ACCOUNT]: stripped }).catch(() => {});
          await stripPendingRefreshToken(cur.account.deviceId);
          return cleared;
        });
        return ended ? 'session_ended' : 'aborted';
      }
      const note = noteFor(err);
      lastSyncOffline = note.kind === 'offline';
      await enqueueWrite(async () => {
        const { userKey: openKey } = await readSessionRaw();
        if (openKey && (await readEpochRaw()) === startEpoch) {
          await setOrClearServerNote(note);
        }
      });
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

    const preState = await enqueueWrite(async () => {
      const s = await readSessionRaw();
      return readLocalAndRecoverRaw(s.userKey);
    });
    const startEpoch = preState.epoch;
    // Another tab signed in since this form was opened. Only Switch account removes a saved vault.
    if (preState.account) {
      return { ok: true, state: await enqueueWrite(() => buildSnapshotInQueue()) };
    }

    try {
      const kdf = await fetchPrelogin(serverUrl, email, fetchImpl);
      if (isWeakKdf(kdf)) {
        // R6: First setup pauses before deriving or sending anything from the password.
        // Confirmation only covers the exact KDF settings the user reviewed.
        if (!req.acceptedWeakKdf || !kdfParamsEqual(req.acceptedWeakKdf, kdf)) {
          return {
            ok: false,
            error: 'This server protects your master password less than is recommended today.',
            errorCode: 'weak_kdf',
            weakKdf: kdf,
          };
        }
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
      const v2 = await checkAccountKeys(tokenRes.accountKeys, tokenRes.privateKey, userKey);
      if ((v2 !== null) !== (userKey.version === 2)) throw new AccountSignatureError('mixed');
      const encryptedRefreshToken = tokenRes.refreshToken
        ? await encryptRefreshToken(tokenRes.refreshToken, userKey, { serverUrl, email, deviceId })
        : null;

      // R2: check epoch and commit atomically inside the write queue.
      const connectRes = await enqueueWrite(async (): Promise<BgResponse> => {
        const curEpoch = await readEpochRaw();
        if (curEpoch !== startEpoch || isCancelled(req.signInId)) {
          return { ok: true, state: await buildSnapshotInQueue() };
        }
        const cur = await readLocalAndRecoverRaw(null);
        if (cur.signingOut) {
          return {
            ok: false,
            error: signOutNoteFor(cur.signOutReason, Boolean(cur.account)),
            state: await buildSnapshotInQueue(),
          };
        }
        // Without the second copy it goes on: there is no older note to protect yet, and every sync tries again
        if (v2) await healer.saveV2Note(deviceId, v2);
        const { prefs } = cur;
        const account: StoredAccount = {
          serverUrl,
          email,
          kdf,
          wrappedUserKey: tokenRes.wrappedUserKey,
          deviceId,
          encryptedRefreshToken,
          ...(v2 && { v2 }),
        };
        const nextPrefs: StoredPrefs = { ...prefs, stayDuration: req.stayDuration };
        const lockAt = computeLockAt(req.stayDuration);

        keyRotationWarning = false;
        lastSyncOffline = false;
        await ext.storage.local
          .remove([
            LOCAL_SYNC_CACHE,
            LOCAL_SYNC_STAMP,
            LOCAL_LOCK_REASON,
            LOCAL_SIGNING_OUT,
            LOCAL_RECENT,
          ])
          .catch(async () => {
            if (healer.enabled) await healer.markDamaged();
            throw new SaveError();
          });
        syncStampSeq++;
        const nextEpoch = Math.max(curEpoch, cur.epoch) + 1;
        highestEpoch = nextEpoch;
        await saveLocal({
          [LOCAL_EPOCH]: nextEpoch,
          [LOCAL_ACCOUNT]: account,
          [LOCAL_PREFS]: nextPrefs,
        });
        if (healer.enabled) await healer.clearSigningOutMark();
        await forgetUnsaved();
        await setOrClearServerNote(null, { clearAccount: true });
        await ext.storage.session.set({ [SESSION_SIGN_IN]: req.signInId ?? null });
        sessionGen++;
        closeShared();
        stuckDisabledReason = null;
        await writeSessionRaw(userKey, tokenRes.accessToken, req.stayDuration, lockAt);
        coreIndex.markSessionUnlocked();
        return { ok: true, state: await buildSnapshotInQueue() };
      });

      return connectRes;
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
      if (err instanceof AccountSignatureError) {
        return { ok: false, error: `Sign-in stopped. ${err.message}` };
      }
      if (err instanceof AccountDisabledError) {
        return { ok: false, error: err.message };
      }
      if (err instanceof AuthError) {
        return { ok: false, error: err.message, errorCode: 'auth' };
      }
      if (err instanceof RedirectedError) {
        return { ok: false, error: err.message, errorCode: 'invalid_url' };
      }
      if (err instanceof ServerError) {
        return { ok: false, error: err.message };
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
      };
    }
  }

  function refusedSignIn(err: Error, oldPasswordTyped: boolean): BgResponse {
    const isChanged = err instanceof AccountSignatureError && err.problem === 'changed';
    if (oldPasswordTyped) return { ok: false, error: isChanged ? CHANGED_WHILE_DISABLED : err.message };
    return { ok: false, error: isChanged ? NEW_PASSWORD_REFUSED : `${err.message} ${OLD_PASSWORD_WORKS}` };
  }

  async function handleUnlock(req: Extract<BgRequest, { type: 'unlock' }>): Promise<BgResponse> {
    const initial = await enqueueWrite(async () => {
      const s = await readSessionRaw();
      const loc = await readLocalAndRecoverRaw(s.userKey);
      return { loc };
    });
    const { account, lockReason, epoch: startEpoch } = initial.loc;

    if (!account) {
      const snap = await enqueueWrite(() => buildSnapshotInQueue());
      return { ok: false, error: 'No account configured.', state: snap };
    }
    if (initial.loc.signingOut) {
      const snap = await enqueueWrite(() => buildSnapshotInQueue());
      return { ok: false, error: STILL_HERE, state: snap };
    }
    if (!req.masterPassword) {
      return { ok: false, error: 'Enter your master password.', errorCode: 'auth' };
    }

    try {
      const masterKey = await deriveMasterKey(req.masterPassword, account.email, account.kdf);
      const stretchedKey = await stretchMasterKey(masterKey);

      let userKey: UnwrappedUserKey | null = null;
      let localMatched = false;
      try {
        userKey = await unwrapUserKey(account.wrappedUserKey, stretchedKey);
        localMatched = true;
      } catch {
        localMatched = false;
      }

      let updatedKdf = account.kdf;
      let updatedWrappedUserKey = account.wrappedUserKey;
      let accessToken: string | null = null;
      let freshEncryptedRefreshToken = account.encryptedRefreshToken;
      let refreshTokenChanged = false;
      let serverNote: ServerNote | null = null;
      // A new sign-in at the server. Used only once it fits the account on disk, below.
      let signedIn: {
        userKey: UnwrappedUserKey;
        v2: VerifiedV2Account | null;
        kdf: StoredAccount['kdf'];
        wrappedUserKey: string;
        accessToken: string;
        encryptedRefreshToken: string | null;
      } | null = null;

      const knownDisabled = lockReason?.kind === 'disabled';

      // D12: if local unwrap failed (password may have been changed elsewhere), OR if
      // session ended / disabled / no refresh token, attempt AT MOST ONE server sign-in with fresh KDF.
      let needsServerAuth =
        !localMatched ||
        knownDisabled ||
        lockReason?.kind === 'session_ended' ||
        !account.encryptedRefreshToken;

      type RefreshResult = Awaited<ReturnType<typeof refreshAccessToken>>;
      let deferredRefresh: Promise<RefreshResult> | null = null;

      // If we have a saved refresh token, check it BEFORE opening the vault, waiting at most
      // fastCheckMs (3 s) so a silent server does not hold up the saved vault.
      if (!needsServerAuth && userKey && account.encryptedRefreshToken) {
        let plainRefreshToken: string | null = null;
        try {
          plainRefreshToken = await decryptRefreshToken(
            account.encryptedRefreshToken,
            userKey,
            bindingFor(account),
          );
        } catch {
          plainRefreshToken = null;
        }
        if (!plainRefreshToken) {
          needsServerAuth = true;
          freshEncryptedRefreshToken = null;
          refreshTokenChanged = true;
        } else {
          const refreshP = refreshAccessToken(
            { serverUrl: account.serverUrl, refreshToken: plainRefreshToken },
            fetchImpl,
          );
          let timer: ReturnType<typeof setTimeout> | null = null;
          const raced = await Promise.race<
            | { done: true; ok: true; value: RefreshResult }
            | { done: true; ok: false; error: unknown }
            | { done: false }
          >([
            refreshP.then(
              (value) => ({ done: true as const, ok: true as const, value }),
              (error) => ({ done: true as const, ok: false as const, error }),
            ),
            new Promise<{ done: false }>((resolve) => {
              timer = setTimeout(() => resolve({ done: false }), fastCheckMs);
            }),
          ]);
          if (timer) clearTimeout(timer);

          if (!raced.done) {
            deferredRefresh = refreshP;
            serverNote = { kind: 'offline' };
            lastSyncOffline = true;
          } else if (raced.ok) {
            accessToken = raced.value.accessToken;
            if (raced.value.refreshToken) {
              freshEncryptedRefreshToken = await encryptRefreshToken(
                raced.value.refreshToken,
                userKey,
                bindingFor(account),
              );
              refreshTokenChanged = true;
            }
            lastSyncOffline = false;
          } else {
            const err = raced.error;
            if (err instanceof SessionEndedError) {
              needsServerAuth = true;
              freshEncryptedRefreshToken = null;
              refreshTokenChanged = true;
            } else if (err instanceof AccountDisabledError) {
              const res = await enqueueWrite(async () => {
                const cleared = await lockWithReasonInQueue({ kind: 'disabled', at: Date.now() });
                if (!cleared) return { cleared: false as const };
                return { cleared: true as const, snap: await buildSnapshotInQueue() };
              });
              return res.cleared
                ? { ok: false, error: err.message, state: res.snap }
                : { ok: false, error: SESSION_CLEAR_ERROR };
            } else if (err instanceof ServerError) {
              serverNote = noteFor(err);
              lastSyncOffline = false;
            } else if (err instanceof NetworkError) {
              serverNote = noteFor(err);
              lastSyncOffline = true;
            } else {
              throw err;
            }
          }
        }
      }

      if (needsServerAuth && !isCancelled(req.signInId)) {
        const stillValid = await enqueueWrite(async () => {
          const cur = await readLocalAndRecoverRaw(null);
          return (
            cur.epoch === startEpoch &&
            !cur.signingOut &&
            Boolean(cur.account) &&
            cur.account!.deviceId === account.deviceId
          );
        });
        if (!stillValid) {
          const snap = await enqueueWrite(() => buildSnapshotInQueue());
          return { ok: true, state: snap };
        }
        try {
          const incomingKdf = await fetchPrelogin(account.serverUrl, account.email, fetchImpl);
          assertKdfNotWeakened(account.kdf, incomingKdf);

          const serverMk =
            incomingKdf.kdf === account.kdf.kdf &&
            incomingKdf.iterations === account.kdf.iterations &&
            (incomingKdf.kdf === 0 ||
              (account.kdf.kdf === 1 &&
                incomingKdf.memory === account.kdf.memory &&
                incomingKdf.parallelism === account.kdf.parallelism))
              ? masterKey
              : await deriveMasterKey(req.masterPassword, account.email, incomingKdf);
          const serverStretched =
            serverMk === masterKey ? stretchedKey : await stretchMasterKey(serverMk);
          const passwordHash = await hashMasterPassword(serverMk, req.masterPassword);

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

          // Accept the new key only if it unwraps cleanly!
          const serverUserKey = await unwrapUserKey(tokenRes.wrappedUserKey, serverStretched);
          const found = await checkAccountKeys(tokenRes.accountKeys, tokenRes.privateKey, serverUserKey);
          signedIn = {
            userKey: serverUserKey,
            v2: found,
            kdf: incomingKdf,
            wrappedUserKey: tokenRes.wrappedUserKey,
            accessToken: tokenRes.accessToken,
            encryptedRefreshToken: tokenRes.refreshToken
              ? await encryptRefreshToken(tokenRes.refreshToken, serverUserKey, bindingFor(account))
              : null,
          };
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
          if (err instanceof AccountDisabledError) {
            // Stays shut on purpose, even though the cached vault would open.
            const res = await enqueueWrite(async () => {
              const cleared = await lockWithReasonInQueue({ kind: 'disabled', at: Date.now() });
              if (!cleared) return { cleared: false as const };
              return { cleared: true as const, snap: await buildSnapshotInQueue() };
            });
            return res.cleared
              ? { ok: false, error: err.message, state: res.snap }
              : { ok: false, error: SESSION_CLEAR_ERROR };
          }
          if (err instanceof AuthError) {
            const msg = req.twoFactorCode ? err.message : 'That password didn’t open the vault.';
            return {
              ok: false,
              error: msg,
              errorCode: 'auth',
            };
          }
          if (err instanceof AccountSignatureError) {
            // Nothing from this sign-in is used, so there is no sync either.
            if (!localMatched || knownDisabled) return refusedSignIn(err, localMatched);
            serverNote = noteFor(err);
            lastSyncOffline = false;
          } else if (err instanceof ServerError) {
            if (!localMatched || knownDisabled) {
              return { ok: false, error: err.message };
            }
            // Local unwrap succeeded -> still open the cached encrypted vault.
            serverNote = noteFor(err);
            lastSyncOffline = false;
          } else if (err instanceof Error && /weaker|fewer|kdf/i.test(err.message)) {
            return { ok: false, error: err.message };
          } else if (err instanceof NetworkError) {
            // Only a genuine network failure (no answer / unreachable) may say offline.
            if (!localMatched || knownDisabled) {
              return {
                ok: false,
                error:
                  'Can’t check that password while offline. If you changed it elsewhere, you need a connection.',
                errorCode: 'network',
              };
            }
            serverNote = noteFor(err);
            lastSyncOffline = true;
          } else {
            // R9: server returned a vault key that failed its unwrap check (or another non-network fault).
            return {
              ok: false,
              error: 'The server returned a vault key that could not be verified. Sign-in stopped.',
            };
          }
        }
      }

      if (!userKey && !signedIn) {
        return {
          ok: false,
          error: 'That password didn’t open the vault.',
          errorCode: 'auth',
        };
      }

      // R2: check persistent epoch and commit session atomically inside enqueueWrite!
      const committed = await enqueueWrite(async () => {
        const cur = await readLocalAndRecoverRaw(null);
        // Another tab has it open already. Its lock time, token and sign-in stay as they are.
        const open = await readSessionRaw();
        const alreadyOpen = open.userKey && (open.lockAt === null || open.lockAt > Date.now());
        if (
          alreadyOpen ||
          cur.epoch !== startEpoch ||
          isCancelled(req.signInId) ||
          !cur.account ||
          cur.signingOut ||
          cur.account.deviceId !== account.deviceId
        ) {
          return { aborted: true as const, snapshot: await buildSnapshotInQueue() };
        }
        const { kept, pending } = await readPendingFor(cur.account, cur.signingOut);
        let v2: VerifiedV2Account | null = null;
        let acceptedSignedIn = false;
        if (signedIn) {
          try {
            const effectiveV2 = mergeV2Newer(cur.account.v2, pending?.account?.v2);
            const effectiveAccount: StoredAccount = effectiveV2 ? { ...cur.account, v2: effectiveV2 } : cur.account;
            await checkAgainstSaved(effectiveAccount, cur.syncCache, signedIn.v2, signedIn.userKey.version, userKey?.version);
            v2 = signedIn.v2;
            userKey = signedIn.userKey;
            updatedKdf = signedIn.kdf;
            updatedWrappedUserKey = signedIn.wrappedUserKey;
            accessToken = signedIn.accessToken;
            freshEncryptedRefreshToken = signedIn.encryptedRefreshToken;
            refreshTokenChanged = true;
            acceptedSignedIn = true;
            keyRotationWarning = false;
          } catch (err) {
            const isRefusal =
              err instanceof AccountSignatureError ||
              err instanceof NoteUnreadableError ||
              err instanceof SaveError;
            if (!isRefusal) throw err;
            // Nothing from this sign-in is used, so there is no sync either.
            if (!localMatched || knownDisabled) {
              return { aborted: true as const, refused: refusedSignIn(err, localMatched) };
            }
            serverNote = noteFor(err);
          }
        }
        const v2Choice = v2
          ? { v2: mergeV2Newer(pending?.account?.v2, v2), keptPending: undefined }
          : pending?.account?.v2
            ? await pickV2ToSave(cur.account.deviceId, cur.account.v2, pending.account.v2)
            : { v2: cur.account.v2, keptPending: undefined };
        const nextEpoch = cur.epoch + 1;
        const updatedAccount: StoredAccount = {
          ...cur.account,
          kdf: acceptedSignedIn ? updatedKdf : (pending?.account?.kdf ?? cur.account.kdf),
          wrappedUserKey: acceptedSignedIn
            ? updatedWrappedUserKey
            : (pending?.account?.wrappedUserKey ?? cur.account.wrappedUserKey),
          encryptedRefreshToken: refreshTokenChanged
            ? freshEncryptedRefreshToken
            : pending?.account && 'encryptedRefreshToken' in pending.account
              ? (pending.account.encryptedRefreshToken ?? null)
              : cur.account.encryptedRefreshToken,
          ...(v2Choice.v2 && { v2: v2Choice.v2 }),
        };
        const nextPrefs: StoredPrefs = {
          ...cur.prefs,
          ...pending?.prefs,
          stayDuration: req.stayDuration,
        };
        const lockAt = computeLockAt(req.stayDuration);

        try {
          await saveLocal({
            [LOCAL_EPOCH]: nextEpoch,
            [LOCAL_ACCOUNT]: updatedAccount,
            [LOCAL_PREFS]: nextPrefs,
          });
          // Clear any old lock reason (such as a stale disabled reason); if the disk refuses, the next read retries.
          await ext.storage.local.remove(LOCAL_LOCK_REASON).catch(async () => {
            if (healer.enabled) await healer.markDamaged();
          });
          await keepOnlyPendingV2(nextEpoch, cur.account.deviceId, v2Choice.keptPending);
        } catch (err) {
          if (!(err instanceof SaveError)) throw err;
          // Full disk must not lock the user out of their saved vault: open from memory with the disk note.
          // Still try removing any stale lockReason (such as an old disabled reason) best-effort.
          await ext.storage.local.remove(LOCAL_LOCK_REASON).catch(async () => {
            if (healer.enabled) await healer.markDamaged();
          });
          const desiredAccount: StoredAccount = v2Choice.keptPending
            ? { ...updatedAccount, v2: v2Choice.keptPending }
            : updatedAccount;
          const prefsPatch = diffPrefs(cur.prefs, nextPrefs);
          const accountPatch = diffAccount(cur.account, desiredAccount);
          await saveOrRemember({
            epoch: nextEpoch,
            ...((prefsPatch || accountPatch) && {
              deviceId: cur.account.deviceId,
              ...(prefsPatch && { prefs: prefsPatch }),
              ...(accountPatch && { account: accountPatch }),
            }),
          });
          // Refused keys matter more than a full disk
          if (serverNote?.kind !== 'account') serverNote = noteFor(err);
        }
        const finalNote = await nextServerNote(serverNote);
        await ext.storage.session.set({
          [SESSION_NOTE]: finalNote,
          [SESSION_SIGN_IN]: req.signInId ?? null,
        });
        sessionGen++;
        closeShared();
        stuckDisabledReason = null;
        await writeSessionRaw(userKey!, accessToken, req.stayDuration, lockAt);
        coreIndex.markSessionUnlocked();
        return { aborted: false as const, nextEpoch, openedSessionGen: sessionGen, updatedAccount };
      });

      if (committed.aborted) {
        return committed.refused ?? { ok: true, state: committed.snapshot };
      }

      if (deferredRefresh) {
        const openedEpoch = committed.nextEpoch;
        const openedSessionGen = committed.openedSessionGen;
        const openedKey = userKey!;
        void deferredRefresh.then(
          async (refreshed) => {
            const nextEncRefresh = refreshed.refreshToken
              ? await encryptRefreshToken(refreshed.refreshToken, openedKey, bindingFor(account))
              : committed.updatedAccount.encryptedRefreshToken;
            const nextAction = await enqueueWrite(async () => {
              const curSession = await readSessionRaw();
              const cur = await readLocalAndRecoverRaw(curSession.userKey);
              if (!cur.account || cur.signingOut || cur.account.deviceId !== account.deviceId) {
                return null;
              }
              const resolved = resolveSessionStatus({
                hasAccount: true,
                hasSessionKey: Boolean(curSession.userKey),
                lockAt: curSession.lockAt,
                stayDuration: curSession.stayDuration ?? cur.prefs.stayDuration,
                storedLockReason: cur.lockReason,
              });
              if (cur.epoch !== openedEpoch || resolved.state !== 'unlocked') return null;
              const { kept, pending } = await readPendingFor(cur.account, cur.signingOut);
              const v2Choice = pending?.account?.v2
                ? await pickV2ToSave(cur.account.deviceId, cur.account.v2, pending.account.v2)
                : { v2: cur.account.v2, keptPending: undefined };
              const nextAccount: StoredAccount = {
                ...mergeAccountPatch(cur.account, pending?.account, v2Choice.v2),
                encryptedRefreshToken: nextEncRefresh,
              };
              const nextPrefs: StoredPrefs | undefined = pending?.prefs
                ? { ...cur.prefs, ...pending.prefs }
                : undefined;
              let noteAfter: ServerNote | null = null;
              try {
                await saveLocal({
                  [LOCAL_ACCOUNT]: nextAccount,
                  ...(nextPrefs && { [LOCAL_PREFS]: nextPrefs }),
                });
                if (pending) {
                  await keepOnlyPendingV2(cur.epoch, cur.account.deviceId, v2Choice.keptPending, kept?.lockReason);
                }
              } catch (err) {
                if (err instanceof SaveError) {
                  if (pending) {
                    await keepUnsaved({
                      epoch: Math.max(cur.epoch, kept?.epoch ?? 0),
                      ...(kept?.lockReason && { lockReason: kept.lockReason }),
                      deviceId: cur.account.deviceId,
                      ...(pending.prefs && { prefs: pending.prefs }),
                      account: { ...pending.account, encryptedRefreshToken: nextEncRefresh },
                    });
                  }
                  noteAfter = noteFor(err);
                }
              }
              await ext.storage.session.set({
                [SESSION_ACCESS_TOKEN]: refreshed.accessToken,
                [SESSION_NOTE]: await nextServerNote(noteAfter),
              });
              lastSyncOffline = false;
              return nextAccount;
            });
            if (nextAction) {
              await performSync(nextAction, openedKey, refreshed.accessToken, openedEpoch);
              notifyStateChanged();
            }
          },
          async (err) => {
            let changed = false;
            await enqueueWrite(async () => {
              const curSession = await readSessionRaw();
              const cur = await readLocalAndRecoverRaw(curSession.userKey);
              if (!cur.account || cur.signingOut || cur.account.deviceId !== account.deviceId) {
                return;
              }
              const resolved = resolveSessionStatus({
                hasAccount: true,
                hasSessionKey: Boolean(curSession.userKey),
                lockAt: curSession.lockAt,
                stayDuration: curSession.stayDuration ?? cur.prefs.stayDuration,
                storedLockReason: cur.lockReason,
              });
              const sameSession =
                err instanceof AccountDisabledError
                  ? sessionGen === openedSessionGen
                  : cur.epoch === openedEpoch && resolved.state === 'unlocked';
              if (!sameSession) return;
              if (err instanceof AccountDisabledError) {
                lastSyncOffline = false;
                await lockWithReasonInQueue({ kind: 'disabled', at: Date.now() });
              } else if (err instanceof SessionEndedError) {
                lastSyncOffline = false;
                await lockWithReasonInQueue({ kind: 'session_ended', at: Date.now() });
                // Strip dead refresh token best-effort after locking.
                await saveLocal({
                  [LOCAL_ACCOUNT]: { ...cur.account, encryptedRefreshToken: null },
                }).catch(() => {});
                await stripPendingRefreshToken(cur.account.deviceId);
              } else if (err instanceof ServerError) {
                lastSyncOffline = false;
                await setOrClearServerNote(noteFor(err));
                changed = true;
              } else if (err instanceof NetworkError) {
                lastSyncOffline = true;
                await setOrClearServerNote(noteFor(err));
                changed = true;
              }
            });
            if (changed) notifyStateChanged();
          },
        ).catch(() => {});
      } else if (accessToken) {
        const syncStatus = await performSync(
          committed.updatedAccount,
          userKey!,
          accessToken,
          committed.nextEpoch,
        );
        if (syncStatus === 'session_ended') {
          const snap = await enqueueWrite(() => buildSnapshotInQueue());
          return {
            ok: false,
            error: 'Your server ended the session. Enter your master password to sign in again.',
            errorCode: 'session_ended',
            state: snap,
          };
        }
      }

      const snap = await enqueueWrite(() => buildSnapshotInQueue());
      return { ok: true, state: snap };
    } catch (err) {
      return {
        ok: false,
        error:
          err instanceof Error
            ? err.message
            : 'Could not unlock the vault due to an unexpected error.',
        ...(!(err instanceof SaveError) && { errorCode: 'network' }),
      };
    }
  }

  async function handleSync(syncOriginId?: string): Promise<BgResponse> {
    const prep = await enqueueWrite(async () => {
      const session = await readSessionRaw();
      let loc;
      try { loc = await readLocalOrLockExpired(session); } catch (err) {
        if (err instanceof SessionClearError) return { run: false as const, error: SESSION_CLEAR_ERROR };
        throw err;
      }
      const resolved = resolveSessionStatus({
        hasAccount: Boolean(loc.account),
        hasSessionKey: Boolean(session.userKey),
        lockAt: session.lockAt,
        stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
        storedLockReason: loc.lockReason,
      });
      if (resolved.expiredNow && resolved.lockReason) {
        const cleared = await lockWithReasonInQueue(resolved.lockReason);
        if (!cleared) return { run: false as const, error: SESSION_CLEAR_ERROR };
        return { run: false as const, snapshot: await buildSnapshotInQueue() };
      }
      if (!loc.account || resolved.state !== 'unlocked' || !session.userKey) {
        return { run: false as const, snapshot: await buildSnapshotInQueue() };
      }
      return {
        run: true as const,
        account: loc.account,
        userKey: session.userKey,
        accessToken: session.accessToken,
        epoch: loc.epoch,
      };
    });

    if (!prep.run) {
      if ('error' in prep && prep.error) return { ok: false, error: prep.error };
      return { ok: true, state: prep.snapshot! };
    }

    const status = await performSync(prep.account, prep.userKey, prep.accessToken, prep.epoch);
    const state = await enqueueWrite(() => buildSnapshotInQueue());
    // Plain stateChanged when no longer unlocked (e.g. session_ended) so all open popups lock;
    // 'sync' source when still unlocked so a second tab filling a setup form is never disrupted.
    if (state.screen === 'unlocked') {
      notifyStateChanged('sync', syncOriginId);
    } else {
      notifyStateChanged();
    }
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

  // Null when saved. If not, the reply holds what is really in force. Only inside enqueueWrite!
  async function savePrefs(prefs: StoredPrefs, changedKey?: keyof StoredPrefs): Promise<BgResponse | null> {
    try {
      await saveLocal({ [LOCAL_PREFS]: prefs });
      if (changedKey) {
        const kept = await readUnsaved().catch(() => null);
        if (kept?.prefs && changedKey in kept.prefs) {
          const nextPrefsPatch = { ...kept.prefs };
          delete nextPrefsPatch[changedKey];
          const remaining: Unsaved = { ...kept };
          if (Object.keys(nextPrefsPatch).length > 0) remaining.prefs = nextPrefsPatch;
          else delete remaining.prefs;
          if (hasPendingData(remaining) || remaining.lockReason || remaining.signingOut) {
            await keepUnsaved(remaining);
          } else {
            await forgetUnsaved();
          }
        }
      }
      return null;
    } catch (err) {
      try {
        return { ok: false, error: (err as SaveError).message, state: await buildSnapshotInQueue() };
      } catch {
        return { ok: false, error: (err as SaveError).message };
      }
    }
  }

  async function handleCoreQuery(req: BgCoreRequest): Promise<BgCoreResponse> {
    const MAX_STALE_RETRIES = 3;

    for (let attempt = 0; attempt <= MAX_STALE_RETRIES; attempt++) {
      let snapshot:
        | { status: 'ok'; sessionGen: number; lockWipeGen: number; syncKey: string; userKey: UnwrappedUserKey }
        | { status: 'locked' }
        | { status: 'failed' };
      try {
        snapshot = await enqueueWrite(async () => {
          // Refuse immediately while any clearSessionRaw() is running or after a failed clear.
          if (coreIndex.isClearBlocked()) return { status: 'locked' as const };
          // Capture lockWipeGen BEFORE readSessionRaw so a lock clearing session outside
          // the queue after the key read is always caught.
          const startLockWipeGen = coreIndex.getLockWipeGen();
          const session = await readSessionRaw();
          const loc = await readLocalOrLockExpired(session, { skipSyncCache: true });
          const resolved = resolveSessionStatus({
            hasAccount: Boolean(loc.account),
            hasSessionKey: Boolean(session.userKey),
            lockAt: session.lockAt,
            stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
            storedLockReason: loc.lockReason,
          });
          if (resolved.expiredNow && resolved.lockReason) {
            await lockWithReasonInQueue(resolved.lockReason);
            return { status: 'locked' as const };
          }
          if (
            resolved.state !== 'unlocked' ||
            !session.userKey ||
            coreIndex.getLockWipeGen() !== startLockWipeGen ||
            coreIndex.isClearBlocked()
          ) {
            return { status: 'locked' as const };
          }
          const syncKey = `${syncStampSeq}:${loc.syncStamp ?? 'unstamped'}`;
          return {
            status: 'ok' as const,
            sessionGen,
            lockWipeGen: startLockWipeGen,
            syncKey,
            userKey: session.userKey,
          };
        });
      } catch (err) {
        snapshot = { status: err instanceof ReadExpiredLocked ? 'locked' : 'failed' };
      }

      if (snapshot.status !== 'ok') {
        return {
          ok: true,
          coreAvailable: false,
          reason: snapshot.status,
          totalMatched: 0,
          matches: [],
        };
      }

      // On cold builds, read ciphers, profile, syncedAt, and syncSeq ONCE together.
      // Warm queries never read syncCache from storage.local.
      let coldSyncData: {
        ciphers: RawCipher[] | null;
        profile?: StoredSyncProfile;
        syncedAt: number;
        syncSeq: number;
      } | null = null;
      const loadColdSyncDataOnce = async () => {
        if (coldSyncData) return coldSyncData;
        const seqBefore = syncStampSeq;
        const raw = await ext.storage.local.get(LOCAL_SYNC_CACHE);
        const cache = raw[LOCAL_SYNC_CACHE] as StoredSyncCache | undefined;
        coldSyncData = {
          ciphers:
            syncStampSeq === seqBefore && Array.isArray(cache?.ciphers)
              ? (cache.ciphers as RawCipher[])
              : null,
          profile: syncStampSeq === seqBefore ? cache?.profile : undefined,
          syncedAt: cache?.syncedAt ?? 0,
          syncSeq: seqBefore,
        };
        return coldSyncData;
      };

      const out = await coreIndex.query({
        sessionGen: snapshot.sessionGen,
        expectedLockWipeGen: snapshot.lockWipeGen,
        syncKey: snapshot.syncKey,
        loadCiphers: async () => (await loadColdSyncDataOnce()).ciphers,
        getSharedLogins: async () => {
          const data = await loadColdSyncDataOnce();
          const cacheKey = `${snapshot.sessionGen}:${snapshot.lockWipeGen}:${data.syncedAt}:${data.syncSeq}`;
          return getOrOpenShared(
            data.profile,
            snapshot.userKey,
            cacheKey,
            data.syncSeq,
            snapshot.sessionGen,
            snapshot.lockWipeGen,
          );
        },
        userKey: snapshot.userKey,
        isSessionValid: () => sessionGen === snapshot.sessionGen,
        pageUrl: req.pageUrl ?? null,
        searchQuery: req.query ?? '',
        options: {
          pageFirst: req.pageFirst,
          pageOnly: req.pageOnly,
          limit: req.limit,
        },
      });

      if (out.coreAvailable || out.reason !== 'stale') {
        const host = parsePageUrl(req.pageUrl)?.host;
        return { ok: true, ...out, ...(host && { pageDomain: coreIndex.registrableDomain(host) }) };
      }
    }

    return { ok: true, coreAvailable: false, reason: 'stale', totalMatched: 0, matches: [] };
  }

  async function handleMessage(req: BgRequest): Promise<BgResponse> {
    switch (req.type) {
      case 'getState':
        return enqueueWrite(async (): Promise<BgResponse> => {
          try {
            return { ok: true, state: await buildSnapshotInQueue({ throwOnClearFail: true }) };
          } catch (err) {
            if (err instanceof SessionClearError) {
              return { ok: false, error: SESSION_CLEAR_ERROR };
            }
            throw err;
          }
        });

      case 'connect':
        return trackSignIn(req.signInId, () => handleConnect(req));

      case 'unlock':
        return trackSignIn(req.signInId, () => handleUnlock(req));

      case 'cancelSignIn':
        return enqueueWrite(async () => {
          // Still running: it drops its result when it finishes.
          const running = runningSignIns.get(req.signInId);
          if (running) running.cancelled = true;
          // It finished just before, so undo it, unless another sign-in opened the vault since.
          const session = await ext.storage.session.get(SESSION_SIGN_IN);
          if (req.signInId && session[SESSION_SIGN_IN] === req.signInId) {
            if (req.mode === 'connect') return signOutReply();
            await lockWithReasonInQueue({ kind: 'manual', at: Date.now() });
          }
          return { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'lock': {
        // Clear session key even if reading session or unsaved throws, and capture unsaved before clearing.
        let wasOpen = false;
        const disabledSeqAtRequest = disabledLockSeq;
        try {
          wasOpen = Boolean((await readSessionRaw().catch(() => null))?.userKey) && !stuckDisabledReason;
          await readUnsaved().catch(() => null);
        } finally {
          highestEpoch++;
          await clearSessionRaw();
        }
        return enqueueWrite(async (): Promise<BgResponse> => {
          const reason: LockReason = { kind: 'manual', at: Date.now() };
          const disabledSinceRequest = disabledLockSeq !== disabledSeqAtRequest;
          let cleared = false;
          try {
            cleared = await lockWithReasonInQueue(reason, wasOpen && !disabledSinceRequest);
          } catch {
            // Re-check whether the session key is actually gone before reporting locked.
            cleared = (await checkSessionKeyGone()) === true;
            if (cleared) notifyStateChanged();
          }
          if (!cleared) return { ok: false, error: SESSION_CLEAR_ERROR };
          try {
            return { ok: true, state: await buildSnapshotInQueue() };
          } catch {
            return { ok: true, state: fallbackSnapshot('locked', { lockReason: reason }) };
          }
        });
      }

      case 'sync':
        return handleSync(req.syncOriginId);

      case 'setStayDuration':
        return enqueueWrite(async () => {
          const session = await readSessionRaw();
          let loc;
          try { loc = await readLocalOrLockExpired(session); } catch (err) {
            if (err instanceof SessionClearError) return { ok: false, error: SESSION_CLEAR_ERROR };
            throw err;
          }
          const resolved = resolveSessionStatus({
            hasAccount: Boolean(loc.account),
            hasSessionKey: Boolean(session.userKey),
            lockAt: session.lockAt,
            stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
            storedLockReason: loc.lockReason,
          });
          if (resolved.expiredNow && resolved.lockReason) {
            const cleared = await lockWithReasonInQueue(resolved.lockReason);
            if (!cleared) return { ok: false, error: SESSION_CLEAR_ERROR };
            return { ok: true, state: await buildSnapshotInQueue() };
          }
          const nextLockAt = computeLockAt(req.stayDuration);
          const apply = async () => {
            if (resolved.state !== 'unlocked' || !session.userKey) return;
            await writeSessionRaw(session.userKey, session.accessToken, req.stayDuration, nextLockAt);
          };
          // Locking sooner never waits for the disk. Staying open longer needs to be saved first.
          const sooner = nextLockAt !== null && nextLockAt < (session.lockAt ?? Infinity);
          if (sooner) await apply();
          const failed = await savePrefs({ ...loc.prefs, stayDuration: req.stayDuration }, 'stayDuration');
          if (failed) return failed;
          if (!sooner) await apply();
          return { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'setTheme':
        return enqueueWrite(async () => {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          const failed = await savePrefs({ ...loc.prefs, theme: req.theme }, 'theme');
          return failed ?? { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'signOut':
        try {
          await readUnsaved().catch(() => null);
        } finally {
          highestEpoch++;
          await clearSessionRaw();
        }
        return enqueueWrite(signOutReply);

      case 'resetLocal':
        for (const entry of runningSignIns.values()) {
          entry.cancelled = true;
        }
        try {
          await readUnsaved().catch(() => null);
        } finally {
          highestEpoch++;
          await clearSessionRaw();
        }
        return enqueueWrite(resetLocalInQueue);
    }
  }

  async function handleAlarm(alarmName: string): Promise<void> {
    if (alarmName !== ALARM_AUTOLOCK) return;
    await enqueueWrite(async () => {
      const session = await readSessionRaw().catch(() => ({
        userKey: null,
        accessToken: null,
        lockAt: null,
        stayDuration: null,
      }));
      let loc;
      try { loc = await readLocalOrLockExpired(session); } catch {
        return;
      }
      const resolved = resolveSessionStatus({
        hasAccount: Boolean(loc.account),
        hasSessionKey: Boolean(session.userKey),
        lockAt: session.lockAt,
        stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
        storedLockReason: loc.lockReason,
      });

      if (loc.signingOut) {
        await signOutInQueue();
        return;
      }
      if (resolved.expiredNow && resolved.lockReason) {
        await lockWithReasonInQueue(resolved.lockReason);
      }
    });
  }

  interface UnlockedItemSnapshot {
    sessionGen: number;
    lockWipeGen: number;
    syncSeq: number;
    lockAt: number | null;
    userKey: UnwrappedUserKey;
    account: StoredAccount;
    cipher: RawCipher;
    profile?: StoredSyncProfile;
    sharedCacheKey: string;
    protection: { reprompt: boolean; viewPassword: boolean; isShared: boolean };
  }

  type ItemLookupResult =
    | { status: 'ok'; snap: UnlockedItemSnapshot }
    | { status: 'locked' }
    | { status: 'not_found' }
    | { status: 'not_login' }
    | { status: 'invalid_protection'; error: string }
    | { status: 'failed' };

  async function loadUnlockedItemInQueue(itemId: string): Promise<ItemLookupResult> {
    if (typeof itemId !== 'string' || !itemId) {
      return { status: 'not_found' };
    }
    try {
      return await enqueueWrite(async (): Promise<ItemLookupResult> => {
        if (coreIndex.isClearBlocked()) return { status: 'locked' };
        const startLockWipeGen = coreIndex.getLockWipeGen();
        const session = await readSessionRaw();
        const loc = await readLocalOrLockExpired(session);
        const resolved = resolveSessionStatus({
          hasAccount: Boolean(loc.account),
          hasSessionKey: Boolean(session.userKey),
          lockAt: session.lockAt,
          stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
          storedLockReason: loc.lockReason,
          now: nowFn(),
        });
        if (resolved.expiredNow && resolved.lockReason) {
          await lockWithReasonInQueue(resolved.lockReason);
          return { status: 'locked' };
        }
        if (
          resolved.state !== 'unlocked' ||
          !session.userKey ||
          !loc.account ||
          coreIndex.getLockWipeGen() !== startLockWipeGen ||
          coreIndex.isClearBlocked()
        ) {
          return { status: 'locked' };
        }
        const ciphers = Array.isArray(loc.syncCache?.ciphers)
          ? (loc.syncCache.ciphers as RawCipher[])
          : [];
        const cipher = ciphers.find(
          (c) => c && typeof c === 'object' && c.id === itemId && !c.deletedDate,
        );
        if (!cipher) return { status: 'not_found' };
        if (cipher.type !== 1) return { status: 'not_login' };
        const isShared = isSharedCipher(cipher);
        const prot = checkCipherProtection(
          isShared && (cipher.viewPassword === undefined || cipher.viewPassword === null)
            ? { ...cipher, viewPassword: false }
            : cipher,
        );
        if (!prot.ok) return { status: 'invalid_protection', error: prot.error };
        const syncSeq = syncStampSeq;
        const sharedCacheKey = `${sessionGen}:${startLockWipeGen}:${loc.syncCache?.syncedAt ?? 0}:${syncSeq}`;
        return {
          status: 'ok',
          snap: {
            sessionGen,
            lockWipeGen: startLockWipeGen,
            syncSeq,
            lockAt: session.lockAt,
            userKey: session.userKey,
            account: loc.account,
            cipher,
            profile: loc.syncCache?.profile,
            sharedCacheKey,
            protection: {
              reprompt: prot.reprompt,
              viewPassword: prot.viewPassword,
              isShared: prot.isShared,
            },
          },
        };
      });
    } catch (err) {
      if (err instanceof ReadExpiredLocked) return { status: 'locked' };
      return { status: 'failed' };
    }
  }

  function checkItemSnapshot(snap: UnlockedItemSnapshot): 'ok' | 'locked' | 'stale' {
    if (coreIndex.isClearBlocked()) return 'locked';
    if (sessionGen !== snap.sessionGen) return 'locked';
    if (coreIndex.getLockWipeGen() !== snap.lockWipeGen) return 'locked';
    if (isSessionExpired(snap.lockAt, nowFn())) return 'locked';
    if (snap.syncSeq !== syncStampSeq) return 'stale';
    return 'ok';
  }

  function isItemSnapshotValid(snap: UnlockedItemSnapshot): boolean {
    return checkItemSnapshot(snap) !== 'locked';
  }

  function staleOrLocked(
    snap: UnlockedItemSnapshot,
  ): 'stale' | { ok: false; reason: 'locked'; error: string } | null {
    const snapState = checkItemSnapshot(snap);
    if (snapState === 'stale') return 'stale';
    if (snapState !== 'ok') return { ok: false, reason: 'locked', error: 'Vault is locked.' };
    return null;
  }

  function itemLookupError(res: Exclude<ItemLookupResult, { status: 'ok' }>): {
    ok: false;
    reason: 'locked' | 'not_found' | 'not_login' | 'invalid_protection' | 'failed';
    error: string;
  } {
    switch (res.status) {
      case 'locked':
        return { ok: false, reason: 'locked', error: 'Vault is locked.' };
      case 'not_found':
        return { ok: false, reason: 'not_found', error: 'This login is no longer in your vault.' };
      case 'not_login':
        return { ok: false, reason: 'not_login', error: 'This item is not a login.' };
      case 'invalid_protection':
        return { ok: false, reason: 'invalid_protection', error: res.error };
      case 'failed':
        return { ok: false, reason: 'failed', error: 'Couldn’t read this item. Try again.' };
    }
  }

  async function recordRecentSafe(itemId: string): Promise<void> {
    if (typeof itemId !== 'string' || itemId.length === 0 || itemId.length > 128) return;
    try {
      await enqueueWrite(async () => {
        if (coreIndex.isClearBlocked()) return;
        const startLockWipeGen = coreIndex.getLockWipeGen();
        const session = await readSessionRaw();
        const loc = await readLocalOrLockExpired(session);
        const resolved = resolveSessionStatus({
          hasAccount: Boolean(loc.account),
          hasSessionKey: Boolean(session.userKey),
          lockAt: session.lockAt,
          stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
          storedLockReason: loc.lockReason,
          now: nowFn(),
        });
        if (
          resolved.state !== 'unlocked' ||
          !session.userKey ||
          !loc.account ||
          coreIndex.getLockWipeGen() !== startLockWipeGen ||
          coreIndex.isClearBlocked()
        ) {
          return;
        }
        const ciphers = Array.isArray(loc.syncCache?.ciphers)
          ? (loc.syncCache.ciphers as RawCipher[])
          : [];
        const isCurrentLogin = ciphers.some(
          (c) => c && typeof c === 'object' && c.id === itemId && !c.deletedDate && c.type === 1,
        );
        if (!isCurrentLogin) return;
        const binding = bindingFor(loc.account);
        let currentRaw: unknown;
        try {
          currentRaw = (await ext.storage.local.get(LOCAL_RECENT))[LOCAL_RECENT];
        } catch {
          currentRaw = undefined;
        }
        const current = await decryptRecentList(currentRaw, session.userKey, binding);
        const validLoginIds = new Set(
          ciphers
            .filter((c) => c && typeof c === 'object' && !c.deletedDate && c.type === 1 && c.id)
            .map((c) => c.id),
        );
        const pruned = pruneRecentEntries(current, validLoginIds);
        const next = recordRecentEntry(pruned, itemId, nowFn());
        const encrypted = await encryptRecentList(next, session.userKey, binding);
        // Best-effort device-local write: skip when storage is already damaged, and never mark
        // storage damaged on a full disk so vault writes and healer state stay untouched.
        if (healer.enabled && healer.isDamaged()) return;
        await ext.storage.local.set({ [LOCAL_RECENT]: encrypted });
      });
    } catch {
      // A failed save (for example, full disk) must never block or fail a copy or reveal.
    }
  }

  function isValidCopyTarget(target: unknown): target is CopyTarget {
    if (!target || typeof target !== 'object') return false;
    const t = target as { kind?: unknown; index?: unknown };
    if (t.kind === 'username' || t.kind === 'password' || t.kind === 'totp' || t.kind === 'notes') {
      return true;
    }
    if (t.kind === 'field' || t.kind === 'uri') {
      return typeof t.index === 'number' && Number.isInteger(t.index) && t.index >= 0;
    }
    return false;
  }

  async function handleItemMessage(req: BgItemRequest): Promise<BgItemResponse> {
    const first = await handleItemMessageOnce(req);
    if (first !== 'stale') return first;
    const second = await handleItemMessageOnce(req);
    if (second !== 'stale') return second;
    return {
      ok: false,
      reason: 'failed',
      error: 'Your vault just changed. Try again.',
    };
  }

  async function handleItemMessageOnce(req: BgItemRequest): Promise<BgItemResponse | 'stale'> {
    switch (req.type) {
      case 'clearReprompt': {
        if (!req.itemId || repromptAllowance?.itemId === req.itemId) {
          repromptAllowance = null;
        }
        return { ok: true };
      }

      case 'getItemDetail': {
        const lookup = await loadUnlockedItemInQueue(req.itemId);
        if (lookup.status !== 'ok') return itemLookupError(lookup);
        const { snap } = lookup;
        let detail;
        if (snap.protection.isShared) {
          const shared = await getOrOpenShared(
            snap.profile,
            snap.userKey,
            snap.sharedCacheKey,
            snap.syncSeq,
            snap.sessionGen,
            snap.lockWipeGen,
          );
          const bad = staleOrLocked(snap); if (bad) return bad;
          if (shared === 'stale') return 'stale';
          if (!shared) {
            return {
              ok: false,
              reason: 'shared_unsupported',
              error: closedOrganisationMessage(''),
            };
          }
          const orgName = shared.organisationFor(snap.cipher)?.name ?? '';
          try {
            detail = await shared.detail(snap.cipher);
          } catch (err) {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return mapSharedLoginError(err, orgName);
          }
        } else {
          try {
            detail = await decryptLoginDetailMeta(
              snap.cipher,
              snap.userKey,
              snap.protection,
              snap.userKey.version,
            );
          } catch {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return {
              ok: false,
              reason: 'unreadable',
              error: 'Can’t read this item. It may be damaged. Nothing was changed.',
            };
          }
        }
        const bad = staleOrLocked(snap); if (bad) return bad;
        const repromptGranted =
          !snap.protection.reprompt ||
          hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen);
        const domain = coreIndex.registrableDomain(detail.host);
        return { ok: true, detail, domain, repromptGranted } satisfies BgItemDetailResponse;
      }

      case 'revealItemSecret': {
        if (
          !req.target ||
          typeof req.target !== 'object' ||
          (req.target.kind !== 'password' &&
            (req.target.kind !== 'field' ||
              typeof req.target.index !== 'number' ||
              !Number.isInteger(req.target.index) ||
              req.target.index < 0))
        ) {
          return { ok: false, reason: 'failed', error: 'Invalid secret request.' };
        }
        const lookup = await loadUnlockedItemInQueue(req.itemId);
        if (lookup.status !== 'ok') return itemLookupError(lookup);
        const { snap } = lookup;
        if (!snap.protection.viewPassword) {
          return {
            ok: false,
            reason: 'view_password_denied',
            error: 'The owner of this shared item doesn’t let you see the password.',
          };
        }
        if (
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          return {
            ok: false,
            reason: 'reprompt_required',
            error: 'Enter your master password to view this.',
          };
        }
        let value: string | null;
        if (snap.protection.isShared) {
          const shared = await getOrOpenShared(
            snap.profile,
            snap.userKey,
            snap.sharedCacheKey,
            snap.syncSeq,
            snap.sessionGen,
            snap.lockWipeGen,
          );
          const bad = staleOrLocked(snap); if (bad) return bad;
          if (shared === 'stale') return 'stale';
          if (!shared) {
            return {
              ok: false,
              reason: 'shared_unsupported',
              error: closedOrganisationMessage(''),
            };
          }
          const orgName = shared.organisationFor(snap.cipher)?.name ?? '';
          try {
            value = await shared.value(snap.cipher, req.target);
          } catch (err) {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return mapSharedLoginError(err, orgName);
          }
        } else {
          try {
            value = await decryptLoginSecret(snap.cipher, snap.userKey, req.target);
          } catch {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return {
              ok: false,
              reason: 'unreadable',
              error: 'Can’t read this item. It may be damaged. Nothing was changed.',
            };
          }
        }
        const bad = staleOrLocked(snap); if (bad) return bad;
        if (
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          return {
            ok: false,
            reason: 'reprompt_required',
            error: 'Enter your master password to view this.',
          };
        }
        if (value === null) {
          return { ok: false, reason: 'value_missing', error: 'This value isn’t available.' };
        }
        if (req.target.kind === 'password') {
          void recordRecentSafe(req.itemId);
        }
        return { ok: true, value } satisfies BgRevealSecretResponse;
      }

      case 'recordRecent': {
        if (typeof req.itemId === 'string' && req.itemId.length > 0 && req.itemId.length <= 128) {
          await recordRecentSafe(req.itemId);
        }
        return { ok: true };
      }

      case 'copyItemValue': {
        if (!isValidCopyTarget(req.target)) {
          return { ok: false, reason: 'failed', error: 'Invalid copy request.' };
        }
        const lookup = await loadUnlockedItemInQueue(req.itemId);
        if (lookup.status !== 'ok') return itemLookupError(lookup);
        const { snap } = lookup;
        const needsViewPassword = req.target.kind === 'password' || req.target.kind === 'field';
        const needsReprompt =
          req.target.kind === 'password' ||
          req.target.kind === 'totp' ||
          req.target.kind === 'field';

        if (needsViewPassword && !snap.protection.viewPassword) {
          return {
            ok: false,
            reason: 'view_password_denied',
            error: 'The owner of this shared item doesn’t let you see the password.',
          };
        }
        if (
          needsReprompt &&
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          return {
            ok: false,
            reason: 'reprompt_required',
            error: 'Enter your master password to copy this.',
          };
        }

        if (req.target.kind === 'totp') {
          let rawTotp: string | null;
          if (snap.protection.isShared) {
            const shared = await getOrOpenShared(
              snap.profile,
              snap.userKey,
              snap.sharedCacheKey,
              snap.syncSeq,
              snap.sessionGen,
              snap.lockWipeGen,
            );
            const bad = staleOrLocked(snap); if (bad) return bad;
            if (shared === 'stale') return 'stale';
            if (!shared) {
              return {
                ok: false,
                reason: 'shared_unsupported',
                error: closedOrganisationMessage(''),
              };
            }
            const orgName = shared.organisationFor(snap.cipher)?.name ?? '';
            try {
              rawTotp = await shared.totpKey(snap.cipher);
            } catch (err) {
              const bad = staleOrLocked(snap); if (bad) return bad;
              return mapSharedLoginError(err, orgName);
            }
          } else {
            try {
              rawTotp = await decryptLoginTotpKey(snap.cipher, snap.userKey);
            } catch {
              const bad = staleOrLocked(snap); if (bad) return bad;
              return {
                ok: false,
                reason: 'unreadable',
                error: 'Can’t read this item. It may be damaged. Nothing was changed.',
              };
            }
          }
          { const bad = staleOrLocked(snap); if (bad) return bad; }
          if (!rawTotp) {
            return { ok: false, reason: 'totp_missing', error: 'This login has no 2FA key.' };
          }
          const totpRes = await computeTotp(rawTotp, nowFn());
          { const bad = staleOrLocked(snap); if (bad) return bad; }
          if (
            snap.protection.reprompt &&
            !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
          ) {
            return {
              ok: false,
              reason: 'reprompt_required',
              error: 'Enter your master password to copy this.',
            };
          }
          if (!totpRes.ok) {
            return {
              ok: false,
              reason: 'totp_unsupported',
              error: 'This 2FA key can’t be used here.',
              detail: totpRes.reason,
            };
          }
          return {
            ok: true,
            value: totpRes.code,
            digits: totpRes.digits,
            period: totpRes.period,
            validUntil: totpRes.validUntil,
          } satisfies BgCopyValueResponse;
        }

        let value: string | null;
        if (snap.protection.isShared) {
          const shared = await getOrOpenShared(
            snap.profile,
            snap.userKey,
            snap.sharedCacheKey,
            snap.syncSeq,
            snap.sessionGen,
            snap.lockWipeGen,
          );
          const bad = staleOrLocked(snap); if (bad) return bad;
          if (shared === 'stale') return 'stale';
          if (!shared) {
            return {
              ok: false,
              reason: 'shared_unsupported',
              error: closedOrganisationMessage(''),
            };
          }
          const orgName = shared.organisationFor(snap.cipher)?.name ?? '';
          try {
            value = await shared.value(snap.cipher, req.target);
          } catch (err) {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return mapSharedLoginError(err, orgName);
          }
        } else {
          try {
            value = await decryptLoginCopyValue(
              snap.cipher,
              snap.userKey,
              req.target,
              snap.userKey.version,
            );
          } catch {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return {
              ok: false,
              reason: 'unreadable',
              error: 'Can’t read this item. It may be damaged. Nothing was changed.',
            };
          }
        }
        const bad = staleOrLocked(snap); if (bad) return bad;
        if (
          needsReprompt &&
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          return {
            ok: false,
            reason: 'reprompt_required',
            error: 'Enter your master password to copy this.',
          };
        }
        if (value === null) {
          return { ok: false, reason: 'value_missing', error: 'This value isn’t available.' };
        }
        return { ok: true, value } satisfies BgCopyValueResponse;
      }

      case 'getItemTotp': {
        const lookup = await loadUnlockedItemInQueue(req.itemId);
        if (lookup.status !== 'ok') return itemLookupError(lookup);
        const { snap } = lookup;
        if (
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          return {
            ok: false,
            reason: 'reprompt_required',
            error: 'Enter your master password to view the 2FA code.',
          };
        }
        let rawTotp: string | null;
        if (snap.protection.isShared) {
          const shared = await getOrOpenShared(
            snap.profile,
            snap.userKey,
            snap.sharedCacheKey,
            snap.syncSeq,
            snap.sessionGen,
            snap.lockWipeGen,
          );
          const bad = staleOrLocked(snap); if (bad) return bad;
          if (shared === 'stale') return 'stale';
          if (!shared) {
            return {
              ok: false,
              reason: 'shared_unsupported',
              error: closedOrganisationMessage(''),
            };
          }
          const orgName = shared.organisationFor(snap.cipher)?.name ?? '';
          try {
            rawTotp = await shared.totpKey(snap.cipher);
          } catch (err) {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return mapSharedLoginError(err, orgName);
          }
        } else {
          try {
            rawTotp = await decryptLoginTotpKey(snap.cipher, snap.userKey);
          } catch {
            const bad = staleOrLocked(snap); if (bad) return bad;
            return {
              ok: false,
              reason: 'unreadable',
              error: 'Can’t read this item. It may be damaged. Nothing was changed.',
            };
          }
        }
        { const bad = staleOrLocked(snap); if (bad) return bad; }
        if (!rawTotp) {
          return { ok: false, reason: 'totp_missing', error: 'This login has no 2FA key.' };
        }
        const totpRes = await computeTotp(rawTotp, nowFn());
        { const bad = staleOrLocked(snap); if (bad) return bad; }
        if (
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(req.itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          return {
            ok: false,
            reason: 'reprompt_required',
            error: 'Enter your master password to view the 2FA code.',
          };
        }
        if (!totpRes.ok) {
          return {
            ok: false,
            reason: 'totp_unsupported',
            error: 'This 2FA key can’t be used here.',
            detail: totpRes.reason,
          };
        }
        return {
          ok: true,
          code: totpRes.code,
          digits: totpRes.digits,
          period: totpRes.period,
          validUntil: totpRes.validUntil,
        } satisfies BgTotpResponse;
      }

      case 'verifyReprompt':
        return verifyMasterPassword(req.itemId, req.masterPassword, true);
    }
  }

  /** `allow` opens Copy and Show for this login for a minute. Fill never asks for that. */
  async function verifyMasterPassword(
    itemId: string,
    masterPassword: string,
    allow: boolean,
  ): Promise<BgVerifyRepromptResponse> {
    if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
      return {
        ok: false,
        reason: 'wrong_password',
        error: 'Enter your master password.',
      };
    }
    if (repromptInFlight) {
      return {
        ok: false,
        reason: 'rate_limited',
        retryAfterMs: 250,
        error: 'Already checking. Wait a moment and try again.',
      };
    }
    const nowBefore = nowFn();
    if (nowBefore < repromptNextTryAt) {
      return {
        ok: false,
        reason: 'rate_limited',
        retryAfterMs: repromptNextTryAt - nowBefore,
        error: 'Too many wrong tries. Wait a moment and try again.',
      };
    }
    repromptInFlight = true;
    try {
      const lookup = await loadUnlockedItemInQueue(itemId);
      if (lookup.status !== 'ok') return itemLookupError(lookup);
      const { snap } = lookup;

      // KDF and local key-unwrap ALWAYS run outside enqueueWrite so lock/signOut never block.
      let matched = false;
      try {
        const mk = await deriveMasterKey(masterPassword, snap.account.email, snap.account.kdf);
        const stretched = await stretchMasterKey(mk);
        const unwrapped = await unwrapUserKey(snap.account.wrappedUserKey, stretched);
        matched =
          unwrapped.version === snap.userKey.version &&
          constantTimeEqual(unwrapped.rawKey, snap.userKey.rawKey);
      } catch {
        matched = false;
      }

      return await enqueueWrite(async (): Promise<BgVerifyRepromptResponse> => {
        if (!isItemSnapshotValid(snap)) {
          return { ok: false, reason: 'locked', error: 'Vault is locked.' };
        }
        const session = await readSessionRaw();
        const loc = await readLocalOrLockExpired(session, { skipSyncCache: true }).catch(() => null);
        if (!loc || !loc.account || !session.userKey) {
          return { ok: false, reason: 'locked', error: 'Vault is locked.' };
        }
        const resolved = resolveSessionStatus({
          hasAccount: true,
          hasSessionKey: true,
          lockAt: session.lockAt,
          stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
          storedLockReason: loc.lockReason,
          now: nowFn(),
        });
        if (resolved.expiredNow && resolved.lockReason) {
          await lockWithReasonInQueue(resolved.lockReason);
          return { ok: false, reason: 'locked', error: 'Vault is locked.' };
        }
        if (resolved.state !== 'unlocked' || !isItemSnapshotValid(snap)) {
          return { ok: false, reason: 'locked', error: 'Vault is locked.' };
        }
        if (!matched) {
          repromptFailCount++;
          const delay =
            repromptBackoffMs[Math.min(repromptFailCount - 1, repromptBackoffMs.length - 1)]!;
          repromptNextTryAt = nowFn() + delay;
          return {
            ok: false,
            reason: 'wrong_password',
            error: 'That master password didn’t match.',
            retryAfterMs: delay,
          };
        }
        repromptFailCount = 0;
        repromptNextTryAt = 0;
        const expiresAt = nowFn() + repromptTtlMs;
        if (allow) repromptAllowance = {
          itemId: itemId,
          expiresAt,
          sessionGen: snap.sessionGen,
          lockWipeGen: snap.lockWipeGen,
        };
        return { ok: true, expiresAt };
      });
    } finally {
      repromptInFlight = false;
    }
  }

  const handleFillPort = createFillHandler<UnlockedItemSnapshot>({
    ext,
    now: nowFn,
    async loadItem(itemId) {
      const found = await loadUnlockedItemInQueue(itemId);
      if (found.status !== 'ok') return itemLookupError(found);
      const { snap } = found;
      return {
        ok: true,
        snap,
        reprompt: snap.protection.reprompt,
        fingerprint: JSON.stringify(snap.cipher),
      };
    },
    checkSnapshot: checkItemSnapshot,
    async openLogin(snap) {
      let orgName = '';
      try {
        let row: VaultCoreItem | undefined;
        let password: string | null;
        if (snap.protection.isShared) {
          const shared = await getOrOpenShared(
            snap.profile,
            snap.userKey,
            snap.sharedCacheKey,
            snap.syncSeq,
            snap.sessionGen,
            snap.lockWipeGen,
          );
          const bad = staleOrLocked(snap); if (bad) return bad;
          if (shared === 'stale') return 'stale';
          if (!shared) {
            return { ok: false, reason: 'shared_unsupported', error: closedOrganisationMessage('') };
          }
          orgName = shared.organisationFor(snap.cipher)?.name ?? '';
          password = await shared.passwordForFill(snap.cipher);
          [row] = await shared.listForCore([snap.cipher]);
        } else {
          password = await decryptLoginSecret(snap.cipher, snap.userKey, { kind: 'password' });
          [row] = await decryptVaultForCore([snap.cipher], snap.userKey, snap.userKey.version);
        }
        const bad = staleOrLocked(snap); if (bad) return bad;
        if (!row || row.failed) throw new Error('unreadable');
        return { ok: true, username: row.username, password, uris: row.uris };
      } catch (err) {
        const bad = staleOrLocked(snap); if (bad) return bad;
        return mapSharedLoginError(err, orgName);
      }
    },
    matchPage: (pageUrl) => handleCoreQuery({ type: 'queryCore', pageUrl, pageOnly: true }),
    registrableDomain: (host) => coreIndex.registrableDomain(host),
    verifyPassword: (itemId, masterPassword) => verifyMasterPassword(itemId, masterPassword, false),
  });

  return {
    ensureTrustedSessionAccess,
    clearReloadMark,
    handleMessage,
    handleCoreQuery,
    handleItemMessage,
    handleFillPort,
    handleAlarm,
    coreIndex,
  };
}
