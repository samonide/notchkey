import {
  fetchCipher as apiFetchCipher,
  fetchPrelogin,
  fetchSync,
  sendCipher as apiSendCipher,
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
import { isNonLocalHttp, normalizeServerUrl, serverDisplayHost } from '../api/url.js';
import {
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../crypto/bytes.js';
import { cborDecode, decryptV2, wrapV1KeyWithV2 } from '../crypto/cose.js';
import { decryptV1, decryptV1String, encryptV1 } from '../crypto/enc-v1.js';
import { decryptFolderName, isTrashedCipher } from '../crypto/folders.js';
import {
  assertKdfNotWeakened,
  deriveMasterKey,
  hashMasterPassword,
  isWeakKdf,
  kdfParamsEqual,
  stretchMasterKey,
} from '../crypto/kdf.js';
import {
  hashPinAccountBind,
  isValidPinWrapRecord,
  PIN_MAX_FAILS,
  PIN_MAX_LENGTH,
  PIN_MIN_LENGTH,
  PinWrapError,
  unwrapUserKeyWithPin,
  validatePin,
  wrapUserKeyWithPin,
  type PinLockMode,
  type PinWrapRecord,
} from '../crypto/pin.js';
import {
  decryptRefreshToken,
  encryptRefreshToken,
  openForDevice,
  sealForDevice,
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
  normalizeFolderId,
  unwrapCipherKey,
  unwrapUserKey,
  type RawCipher,
  type UnwrappedUserKey,
  type VaultCoreItem,
} from '../crypto/vault.js';
import {
  clampLockMinutes,
  computeLockAt,
  CUSTOM_LOCK_MAX_MINUTES,
  CUSTOM_LOCK_MIN_MINUTES,
  DEFAULT_CUSTOM_LOCK_MINUTES,
  DEFAULT_IDLE_LOCK_MINUTES,
  isSessionExpired,
  isStayDuration,
  isValidCustomLockMinutes,
  resolveSessionStatus,
} from '../lock/state.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_INLINE_PAUSED,
  LOCAL_LOCK_REASON,
  LOCAL_PIN_META,
  LOCAL_PIN_WRAP,
  LOCAL_PREFS,
  LOCAL_ALIAS_KEYS,
  LOCAL_PASSKEY_SETTINGS,
  LOCAL_RECENT,
  LOCAL_RELOAD_ATTEMPT,
  LOCAL_SAVE_NEVER,
  LOCAL_SIGNING_OUT,
  LOCAL_STORAGE_GEN,
  LOCAL_SYNC_CACHE,
  LOCAL_SYNC_STAMP,
  SESSION_AUTOSAVE_HANDOFF,
  SESSION_PASSKEY_PROMPT,
  SESSION_PIN_WRAP,
} from '../platform/storage-keys.js';
import {
  BackgroundCoreIndex,
  createExtensionAssetLoader,
  type CoreAssetLoader,
} from './core-index.js';
import {
  buildUsageMap,
  decryptRecentList,
  encryptRecentList,
  pruneRecentEntries,
  recordRecentEntry,
} from './recent.js';
import type { GeneratorOptions } from '../core/generator.js';
import { parsePageUrl } from '../core/url-parts.js';
import { createFillHandler } from './fill.js';
import {
  executeExplicitOtpFill,
  fillOtpPage,
  type OtpPageAnswer,
} from '../fill/page.js';
import {
  classifyPasswordStrength,
  computeSuggestLength,
  createInlineHandler,
  fillGeneratedPasswordInTab,
  maskUsername,
} from './inline.js';
import { createAutoSaveHandler, type AutoSaveTargetCandidate } from './autosave.js';
import {
  ALARM_CLIPBOARD_CLEAR,
  clipboardClearSeconds,
  createClipboardManager,
  parseClipboardClearSetting,
} from './clipboard.js';
import { type ActionOutcome, createCommandsManager } from './commands.js';
import { createMenusManager, type MenuCopyKind } from './menus.js';
import { createHealthController, HealthControllerError } from './health-controller.js';
import { createAliasController, AliasControllerError } from './alias-controller.js';
import type { AliasProvider } from './alias.js';
import { createImportExportController, type ImportExportControllerDeps } from './import-export.js';
import { createHygieneController, type HygieneControllerDeps } from './hygiene.js';
import { createCustomIconsController } from './icons.js';
import { createVaultOpsController, type VaultOpsErrorCode, type VaultOpsSession } from './vault-ops.js';
import {
  createSaveItemsController,
  saveItemsErrorMessage,
  type SaveItemsScriptingPort,
  type SaveItemsTabsPort,
} from './save-items.js';
import {
  PASSKEY_SCRIPT_ISOLATED_ID,
  PASSKEY_SCRIPT_MAIN_ID,
} from '../passkeys/protocol.js';
import {
  createPasskeyService,
  normalizePasskeySettings,
  type PasskeyUserDecision,
  type StoredPasskeyItem,
} from './passkeys.js';
import { parseFido2Credential, type Fido2CredentialRecord } from '../passkeys/fido2-record.js';
import type { OrgCollectionAccess } from '../crypto/org-save.js';
import { AliasError } from '../core/alias.js';
import type { HealthLoginEntry } from '../core/health.js';
import type { HygieneLoginCipher, LoginAuthKind } from '../core/hygiene.js';
import { ImportError, type ImportedLoginDraft } from '../core/import-parsers.js';
import { ExportError, type PlaintextCsvExportRow } from '../crypto/export.js';
import { ALARM_AUTOSAVE_SWEEP, SESSION_AUTOSAVE_PENDING } from '../types/autosave.js';
import { createSaver, layOver, readAhead, SAVE_SEEN_KEY, SAVE_SESSION_KEYS, setAhead, withItem, type SaveSession } from './save.js';
import { createStorageHealer } from './storage-heal.js';
import {
  clearPinWipeTombstone,
  writePinWipeTombstone,
  type StorageAccountHint,
} from '../platform/opfs.js';
import type { WebExtApi } from '../platform/ext.js';
import type {
  BgCopyValueResponse,
  BgCoreRequest,
  BgCoreResponse,
  BgGeneratorResponse,
  BgItemDetailResponse,
  BgItemRequest,
  BgItemResponse,
  BgPasskeyPopupRequest,
  BgPasskeyPopupResponse,
  BgPendingPasskeyPrompt,
  BgRequest,
  BgResponse,
  BgRevealSecretResponse,
  BgSaveItemsRequest,
  BgSaveItemsResponse,
  BgToolRequest,
  BgToolResponse,
  BgTotpResponse,
  BgVaultOpsRequest,
  BgVaultOpsResponse,
  BgVerifyRepromptResponse,
  CopyTarget,
  PopupStateSnapshot,
  ServerNote,
} from '../types/messages.js';
import type {
  LockReason,
  SharedOrganisationSummary,
  StayDuration,
  ClipboardClearSetting,
  StoredAccount,
  StoredPrefs,
  StoredSyncCache,
  StoredSyncProfile,
  TrashedItemSummary,
  VaultItemSummary,
} from '../types/vault.js';

export const ALARM_AUTOLOCK = 'notchkey-autolock';
export const ALARM_AUTO_SYNC = 'nk_auto_sync';
export const AUTO_SYNC_INTERVAL_MINUTES = 20;
export const AUTO_SYNC_STALE_MS = 5 * 60 * 1000;

const SESSION_KEY_B64 = 'userKeyB64';
const SESSION_KEY_VER = 'userKeyVersion';
const SESSION_ACCESS_TOKEN = 'accessToken';
const SESSION_LOCK_AT = 'lockAt';
const SESSION_STAY = 'stayDuration';
const SESSION_CUSTOM_LOCK_MIN = 'customLockMinutes';
const SESSION_NOTE = 'serverNote';
const SESSION_SYNC_STOPPED = 'syncStopped';
const SESSION_SIGN_IN = 'signInId';
const SESSION_UNSAVED = 'unsaved';

/** What locking, signing out, or unlocking could not write to disk, for example because it is full. */
interface Unsaved {
  epoch: number;
  lockReason?: LockReason;
  signingOut?: boolean;
  signOutReason?: 'storage' | 'backup' | 'opfs';
  deviceId?: string;
  account?: StoredAccount;
  prefs?: StoredPrefs;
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

type StoredSyncCollection = {
  id: string;
  organizationId: string;
  readOnly: boolean;
  hidePasswords: boolean;
};

/**
 * Sanitizes `/api/sync` collection metadata to the minimal fields required for
 * access checks. Drops malformed entries, fails closed on any non-boolean
 * permission flag, and keeps the strictest flag if an entry repeats.
 */
function sanitizeSyncCollections(raw: unknown): StoredSyncCollection[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const byKey = new Map<string, StoredSyncCollection>();
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const entry = item as Record<string, unknown>;
    const id = typeof entry.id === 'string' ? entry.id.trim() : '';
    const organizationId = typeof entry.organizationId === 'string' ? entry.organizationId.trim() : '';
    if (!id || !organizationId) continue;
    const readOnly = entry.readOnly !== false;
    const hidePasswords = entry.hidePasswords !== false;
    const key = `${organizationId}\0${id}`;
    const prev = byKey.get(key);
    if (prev) {
      prev.readOnly = prev.readOnly || readOnly;
      prev.hidePasswords = prev.hidePasswords || hidePasswords;
    } else {
      byKey.set(key, { id, organizationId, readOnly, hidePasswords });
    }
  }
  return byKey.size > 0 ? [...byKey.values()] : undefined;
}

type StoredSyncFolder = {
  id: string;
  name: string;
};

/**
 * Sanitizes `/api/sync` folder summaries to `{ id, name }` (ciphertext only).
 * Drops malformed entries and deduplicates by `id`.
 */
function sanitizeSyncFolders(raw: unknown): StoredSyncFolder[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const seen = new Set<string>();
  const out: StoredSyncFolder[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const entry = item as Record<string, unknown>;
    const id = typeof entry.id === 'string' ? entry.id.trim() : '';
    const name = typeof entry.name === 'string' ? entry.name : '';
    if (!id || !name || seen.has(id)) continue;
    seen.add(id);
    out.push({ id, name });
  }
  return out.length > 0 ? out : undefined;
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
    generate?: (options: GeneratorOptions) => Promise<BgGeneratorResponse>;
    saveMergedCipher?: HygieneControllerDeps['saveMergedCipher'];
    trashCipher?: HygieneControllerDeps['trashCipher'];
    createImportFolder?: ImportExportControllerDeps['createFolder'];
    createImportItem?: ImportExportControllerDeps['createItem'];
    actionFeedbackMs?: number;
    setActionFeedbackTimer?: (fn: () => void, ms: number) => unknown;
    clearActionFeedbackTimer?: (handle: unknown) => void;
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
  let inlineNotify: (() => void) | null = null;
  let inlineReset: (() => Promise<void>) | null = null;
  let passkeyCancelPendingNow: (() => void) | null = null;
  let passkeyReset: (() => Promise<void>) | null = null;
  let autoSaveNotify: (() => void) | null = null;
  let autoSaveReset: (() => Promise<void>) | null = null;
  let autoSaveSyncEnabled: ((enabled: boolean) => Promise<void>) | null = null;
  let syncMenusNow: ((unlockedOverride?: boolean) => void) | null = null;
  let clearActionFeedbackNow: (() => void) | null = null;
  let clearClipboardIfArmedNow: (() => void) | null = null;
  let clearClipboardIfArmedAsync: (() => Promise<void>) | null = null;
  let resetToolsMemoryNow: (() => void) | null = null;
  let wipeToolsStorageNow: (() => void) | null = null;
  let unlockedFlag = false;
  // Bare signal (no vault data) so an open popup can re-read state after a late background change.
  const notifyStateChanged = (source?: 'sync', originId?: string) => {
    const payload: { type: 'stateChanged'; source?: 'sync'; originId?: string } = {
      type: 'stateChanged',
    };
    if (source) payload.source = source;
    if (originId) payload.originId = originId;
    void ext.runtime.sendMessage?.(payload).catch?.(() => {});
    inlineNotify?.();
    autoSaveNotify?.();
    syncMenusNow?.();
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
  let activeSyncs = 0;
  let activeSyncPromise: { epoch: number; quiet: boolean; promise: Promise<BgResponse> } | null = null;
  let saveSeq = 0;
  const recentSaves = new Map<string, { deviceId: string; seq: number; savedAt: number; item: RawCipher }>();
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
  async function saveLocal(items: Record<string, unknown>, remember = true): Promise<void> {
    if (healer.enabled && healer.isDamaged()) {
      const healed = await healer.healNow(await currentBackupMeta());
      if (!healed) {
        if (remember) await rememberUnsavedWrite(items);
        throw new SaveError();
      }
    }
    const nextGen = healer.enabled ? ++storageGen : 0;
    try {
      await ext.storage.local.set(
        healer.enabled ? { ...items, [LOCAL_STORAGE_GEN]: nextGen } : items,
      );
      if (healer.enabled) await healer.recordGen(nextGen);
      await dropSavedUnsaved(items);
    } catch {
      if (healer.enabled) await healer.markDamaged();
      if (remember) await rememberUnsavedWrite(items);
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
  let pinWipedThisSession = false;
  let pinInFlight = false;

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

  const hasKeptData = (u: Unsaved | null | undefined): boolean => Boolean(u && (u.account || u.prefs));

  function keptForAccount(
    u: Unsaved | null,
    account: StoredAccount | null,
    savedEpoch: number,
    signingOut: boolean,
  ): Unsaved | null {
    if (!u || signingOut || !account || !u.deviceId) return null;
    if (u.deviceId !== account.deviceId || savedEpoch > u.epoch) return null;
    return hasKeptData(u) ? u : null;
  }

  async function keepUnsaved(next: Unsaved): Promise<void> {
    unsaved = next;
    await ext.storage.session.set({ [SESSION_UNSAVED]: next }).catch(() => {});
  }

  function keptDataOf(u: Unsaved | null | undefined): Pick<Unsaved, 'deviceId' | 'account' | 'prefs'> {
    if (!u || u.signingOut || !hasKeptData(u)) return {};
    return {
      deviceId: u.deviceId,
      ...(u.account && { account: u.account }),
      ...(u.prefs && { prefs: u.prefs }),
    };
  }

  // Only remembers whole LOCAL_ACCOUNT / LOCAL_PREFS values for an existing account (never sync writes).
  async function rememberUnsavedWrite(items: Record<string, unknown>): Promise<void> {
    if (LOCAL_SYNC_CACHE in items || (!(LOCAL_ACCOUNT in items) && !(LOCAL_PREFS in items))) return;
    const diskRaw = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_EPOCH]).catch(() => ({} as Record<string, unknown>));
    const diskAcct = diskRaw[LOCAL_ACCOUNT] as StoredAccount | undefined;
    if (!diskAcct) return;
    const prev = await readUnsaved().catch(() => null);
    if (prev?.signingOut) return;
    const nextAcct = items[LOCAL_ACCOUNT] as StoredAccount | undefined;
    const deviceId = nextAcct?.deviceId ?? diskAcct.deviceId;
    const samePrev = prev?.deviceId === deviceId;
    const account = nextAcct ?? (samePrev ? prev?.account : undefined);
    const prefs = (items[LOCAL_PREFS] as StoredPrefs | undefined) ?? (samePrev ? prev?.prefs : undefined);
    const epoch = Math.max(
      typeof items[LOCAL_EPOCH] === 'number' ? items[LOCAL_EPOCH] : 0,
      typeof diskRaw[LOCAL_EPOCH] === 'number' ? diskRaw[LOCAL_EPOCH] : 0,
      prev?.epoch ?? 0,
      highestEpoch,
    );
    await keepUnsaved({
      epoch,
      ...(prev?.lockReason && { lockReason: prev.lockReason }),
      deviceId,
      ...(account && { account }),
      ...(prefs && { prefs }),
    });
  }

  async function dropSavedUnsaved(items: Record<string, unknown>): Promise<void> {
    if (!(LOCAL_ACCOUNT in items) && !(LOCAL_PREFS in items)) return;
    const prev = await readUnsaved().catch(() => null);
    if (!prev || !hasKeptData(prev)) return;
    const account = LOCAL_ACCOUNT in items ? undefined : prev.account;
    const prefs = LOCAL_PREFS in items ? undefined : prev.prefs;
    if (!account && !prefs && !prev.lockReason && !prev.signingOut) {
      await forgetUnsaved();
      return;
    }
    await keepUnsaved({
      epoch: prev.epoch,
      ...(prev.lockReason && { lockReason: prev.lockReason }),
      ...(prev.signingOut && { signingOut: prev.signingOut }),
      ...(prev.signOutReason && { signOutReason: prev.signOutReason }),
      ...(account || prefs ? { deviceId: prev.deviceId, ...(account && { account }), ...(prefs && { prefs }) } : {}),
    });
  }

  // Single guard before clearing or replacing SESSION_NOTE:
  // a safety note (kind: 'account') is replaced only by another safety note or cleared by a verified sync/connect.
  async function nextServerNote(candidate: ServerNote | null, clearAccount = false): Promise<ServerNote | null> {
    if (candidate?.kind === 'account') {
      await ext.storage.session.set({ [SESSION_SYNC_STOPPED]: true }).catch(() => {});
      return candidate;
    }
    const cur = (await ext.storage.session.get(SESSION_NOTE))[SESSION_NOTE] as ServerNote | undefined;
    if (cur?.kind === 'account' && !clearAccount) return cur;
    if (clearAccount) await ext.storage.session.remove(SESSION_SYNC_STOPPED).catch(() => {});
    return candidate;
  }

  async function setOrClearServerNote(candidate: ServerNote | null, clearAccount = false): Promise<void> {
    const next = await nextServerNote(candidate, clearAccount);
    if (next === null) await ext.storage.session.remove(SESSION_NOTE);
    else await ext.storage.session.set({ [SESSION_NOTE]: next });
  }

  async function readUnsaved(): Promise<Unsaved | null> {
    unsaved ??=
      ((await ext.storage.session.get(SESSION_UNSAVED))[SESSION_UNSAVED] as Unsaved | undefined) ??
      null;
    return unsaved;
  }

  // Only after the session was cleared. Never throws: locking must not depend on the disk.
  // Must only be called inside enqueueWrite.
  async function saveOrRemember(next: Unsaved): Promise<void> {
    const prev = await readUnsaved().catch(() => null);
    const merged: Unsaved = { ...next, ...(!next.signingOut && keptDataOf(prev)) };
    unsaved = null;
    if (healer.enabled && healer.isDamaged()) {
      const healed = await healer.healNow(await currentBackupMeta()).catch(() => false);
      if (!healed) {
        await keepUnsaved(merged);
        return;
      }
    }
    const nextGen = healer.enabled ? ++storageGen : 0;
    try {
      await ext.storage.local.set({
        [LOCAL_EPOCH]: merged.epoch,
        ...(healer.enabled && { [LOCAL_STORAGE_GEN]: nextGen }),
        ...(merged.lockReason && { [LOCAL_LOCK_REASON]: merged.lockReason }),
        ...(merged.signingOut && { [LOCAL_SIGNING_OUT]: true }),
      });
      if (healer.enabled) await healer.recordGen(nextGen);
      if (!merged.signingOut && hasKeptData(merged)) {
        await keepUnsaved({ epoch: merged.epoch, ...keptDataOf(merged) });
      }
    } catch {
      if (healer.enabled) await healer.markDamaged();
      await keepUnsaved(merged);
    }
  }

  // The disk is up to date again, so nothing in memory may override it.
  async function forgetUnsaved(): Promise<void> {
    unsaved = null;
    await ext.storage.session.remove(SESSION_UNSAVED);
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
      customLockMinutes: DEFAULT_CUSTOM_LOCK_MINUTES,
      idleLockEnabled: false,
      idleLockMinutes: DEFAULT_IDLE_LOCK_MINUTES,
      contextMenusEnabled: false,
      autoCopyTotp: false,
      clipboardClear: 'off',
      shortcuts: [],
      lockAt: null,
      lockReason: null,
      syncedAt: null,
      offline: lastSyncOffline,
      syncing: false,
      theme: null,
      items: [],
      pinAvailable: false,
      pinConfigured: false,
      pinLockOnRestart: true,
      ...extra,
    };
  }

  interface SessionData {
    userKey: UnwrappedUserKey | null;
    accessToken: string | null;
    lockAt: number | null;
    stayDuration: StayDuration | null;
    customLockMinutes: number | null;
  }

  async function readSessionRaw(): Promise<SessionData> {
    const raw = await ext.storage.session.get([
      SESSION_KEY_B64,
      SESSION_KEY_VER,
      SESSION_ACCESS_TOKEN,
      SESSION_LOCK_AT,
      SESSION_STAY,
      SESSION_CUSTOM_LOCK_MIN,
    ]);
    const keyB64 = typeof raw[SESSION_KEY_B64] === 'string' ? raw[SESSION_KEY_B64] : null;
    const ver = raw[SESSION_KEY_VER] === 2 ? 2 : raw[SESSION_KEY_VER] === 1 ? 1 : null;
    const accessToken =
      typeof raw[SESSION_ACCESS_TOKEN] === 'string' ? raw[SESSION_ACCESS_TOKEN] : null;
    const lockAt = typeof raw[SESSION_LOCK_AT] === 'number' ? raw[SESSION_LOCK_AT] : null;
    const stayDuration =
      typeof raw[SESSION_STAY] === 'string' ? (raw[SESSION_STAY] as StayDuration) : null;
    const customLockMinutes = isValidCustomLockMinutes(raw[SESSION_CUSTOM_LOCK_MIN])
      ? (raw[SESSION_CUSTOM_LOCK_MIN] as number)
      : null;

    return {
      userKey: keyB64 && ver ? { version: ver, rawKey: base64ToBytes(keyB64) } : null,
      accessToken,
      lockAt,
      stayDuration,
      customLockMinutes,
    };
  }

  async function scheduleAutoLock(lockAt: number | null): Promise<void> {
    await ext.alarms.clear(ALARM_AUTOLOCK);
    if (lockAt !== null) {
      await ext.alarms.create(ALARM_AUTOLOCK, { when: lockAt });
    }
  }

  async function scheduleAutoSync(): Promise<void> {
    try {
      await ext.alarms.create(ALARM_AUTO_SYNC, { periodInMinutes: AUTO_SYNC_INTERVAL_MINUTES });
    } catch {
      // Best-effort periodic poll; manual and open-time sync still work if alarms fail.
    }
  }

  async function hasIdlePermission(): Promise<boolean> {
    if (!ext.idle || typeof ext.permissions?.contains !== 'function') return false;
    try {
      return await ext.permissions.contains({ permissions: ['idle'] });
    } catch {
      return false;
    }
  }

  let idleListenerAttached = false;
  async function syncIdleWatcher(prefs?: Partial<StoredPrefs>): Promise<boolean> {
    if (!ext.idle) return false;
    if (!idleListenerAttached) {
      ext.idle.onStateChanged.addListener((newState) => {
        if (newState !== 'idle' && newState !== 'locked') return;
        void handleIdleStateChanged();
      });
      ext.permissions.onRemoved?.addListener((perms) => {
        if (!perms.permissions?.includes('idle')) return;
        void enqueueWrite(async () => {
          try {
            const s = await readSessionRaw();
            const loc = await readLocalAndRecoverRaw(s.userKey);
            if (!loc.prefs.idleLockEnabled) return;
            await savePrefs({ ...loc.prefs, idleLockEnabled: false });
          } catch {
            // Best-effort cleanup when idle permission is revoked.
          }
        });
      });
      idleListenerAttached = true;
    }
    const granted = await hasIdlePermission();
    const resolvedPrefs = prefs ?? (await readLocalAndRecoverRaw(null).then((r) => r.prefs).catch(() => null));
    const enabled = Boolean(granted && resolvedPrefs?.idleLockEnabled);
    if (enabled) {
      const mins = clampLockMinutes(resolvedPrefs?.idleLockMinutes, DEFAULT_IDLE_LOCK_MINUTES);
      try {
        ext.idle.setDetectionInterval(Math.max(15, mins * 60));
      } catch {
        return false;
      }
    }
    return enabled;
  }

  async function handleIdleStateChanged(): Promise<void> {
    if (!(await hasIdlePermission())) return;
    await enqueueWrite(async () => {
      const session = await readSessionRaw().catch(() => ({
        userKey: null,
        accessToken: null,
        lockAt: null,
        stayDuration: null,
        customLockMinutes: null,
      }));
      let loc;
      try {
        loc = await readLocalOrLockExpired(session);
      } catch {
        return;
      }
      if (!loc.prefs.idleLockEnabled) return;
      const resolved = resolveSessionStatus({
        hasAccount: Boolean(loc.account),
        hasSessionKey: Boolean(session.userKey),
        lockAt: session.lockAt,
        stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
        customLockMinutes: session.customLockMinutes ?? loc.prefs.customLockMinutes,
        storedLockReason: loc.lockReason,
      });
      if (resolved.state !== 'unlocked') return;
      const mins = clampLockMinutes(loc.prefs.idleLockMinutes, DEFAULT_IDLE_LOCK_MINUTES);
      await lockWithReasonInQueue({ kind: 'idle', at: nowFn(), minutes: mins });
    });
  }

  async function writeSessionRaw(
    userKey: UnwrappedUserKey,
    accessToken: string | null,
    stayDuration: StayDuration,
    lockAt: number | null,
    customLockMinutes?: number,
  ): Promise<void> {
    await ensureTrustedSessionAccess();
    await ext.storage.session.set({
      [SESSION_KEY_B64]: bytesToBase64(userKey.rawKey),
      [SESSION_KEY_VER]: userKey.version,
      [SESSION_ACCESS_TOKEN]: accessToken,
      [SESSION_LOCK_AT]: lockAt,
      [SESSION_STAY]: stayDuration,
      ...(isValidCustomLockMinutes(customLockMinutes)
        ? { [SESSION_CUSTOM_LOCK_MIN]: customLockMinutes }
        : { [SESSION_CUSTOM_LOCK_MIN]: null }),
    });
    await scheduleAutoLock(lockAt);
  }

  const NON_SAVE_SESSION_KEYS = [
    SESSION_KEY_B64,
    SESSION_KEY_VER,
    SESSION_ACCESS_TOKEN,
    SESSION_LOCK_AT,
    SESSION_STAY,
    SESSION_CUSTOM_LOCK_MIN,
    SESSION_NOTE,
    SESSION_SIGN_IN,
    SESSION_UNSAVED,
    SAVE_SEEN_KEY,
    SESSION_AUTOSAVE_PENDING,
    SESSION_AUTOSAVE_HANDOFF,
    SESSION_PASSKEY_PROMPT,
  ];
  const SESSION_KEYS = [
    ...NON_SAVE_SESSION_KEYS,
    ...SAVE_SESSION_KEYS,
    SESSION_SYNC_STOPPED,
    SESSION_PIN_WRAP,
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
  // `keepSaves` when locking: remove only non-save keys so drafts and pending saves stay untouched
  // and a concurrent signOut can never have its cleared saves written back.
  async function clearSessionRaw(keepSaves = false): Promise<boolean> {
    // Refuse queries synchronously before wiping and hold the refusal until key removal completes.
    passkeyCancelPendingNow?.();
    clearRepromptState();
    closeShared();
    coreIndex.beginSessionClear();
    saver.forget();
    recentSaves.clear();
    const keysToRemove = keepSaves ? NON_SAVE_SESSION_KEYS : SESSION_KEYS;
    let cleared = false;
    try {
      let opOk = false;
      try {
        if (keepSaves) await ext.storage.session.remove(NON_SAVE_SESSION_KEYS);
        else await ext.storage.session.clear();
        opOk = true;
      } catch {}
      let gone = await checkSessionKeyGone();
      if (gone === false || (gone === null && !opOk)) {
        if (await ext.storage.session.remove(keysToRemove).then(() => true, () => false)) opOk = true;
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
        await ext.alarms.clear(ALARM_AUTO_SYNC).catch(() => {});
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
    opts?: { skipSyncCache?: boolean; skipAhead?: boolean },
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
    const pending = keptForAccount(kept, rawAccount, saved, signingOut);
    if (kept && !signingOut && hasKeptData(kept) && !pending) {
      const trimmed: Unsaved = { epoch: kept.epoch, ...(kept.lockReason && { lockReason: kept.lockReason }) };
      if (trimmed.lockReason || saved < trimmed.epoch) {
        await keepUnsaved(trimmed);
        kept = trimmed;
      } else {
        await forgetUnsaved();
        kept = null;
      }
    }
    if (pending) {
      if (pending.account) rawAccount = pending.account;
      if (pending.prefs) prefsRaw = pending.prefs;
    }
    if (kept && !signingOut) {
      let ready = true;
      if (healer.enabled && healer.isDamaged()) {
        ready = await healer.healNow(await currentBackupMeta()).catch(() => false);
      }
      if (ready) {
        const nextGen = healer.enabled ? ++storageGen : 0;
        try {
          await ext.storage.local.set({
            [LOCAL_EPOCH]: Math.max(saved, kept.epoch),
            ...(healer.enabled && { [LOCAL_STORAGE_GEN]: nextGen }),
            ...(kept.lockReason && { [LOCAL_LOCK_REASON]: kept.lockReason }),
            ...(kept.signingOut && { [LOCAL_SIGNING_OUT]: true }),
            ...(pending?.account && { [LOCAL_ACCOUNT]: pending.account }),
            ...(pending?.prefs && { [LOCAL_PREFS]: pending.prefs }),
          });
          if (healer.enabled) await healer.recordGen(nextGen);
          await forgetUnsaved();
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
    const normalizeStoredSort = (raw: unknown): StoredPrefs['sortMode'] =>
      raw === 'site' || raw === 'recent' || raw === 'used' ? raw : 'name';
    const prefs: StoredPrefs = {
      stayDuration: prefsRaw?.stayDuration ?? '12h',
      ...(isValidCustomLockMinutes(prefsRaw?.customLockMinutes)
        ? { customLockMinutes: prefsRaw.customLockMinutes }
        : {}),
      ...(typeof prefsRaw?.idleLockEnabled === 'boolean'
        ? { idleLockEnabled: prefsRaw.idleLockEnabled }
        : {}),
      ...(isValidCustomLockMinutes(prefsRaw?.idleLockMinutes)
        ? { idleLockMinutes: prefsRaw.idleLockMinutes }
        : {}),
      ...(typeof prefsRaw?.contextMenusEnabled === 'boolean'
        ? { contextMenusEnabled: prefsRaw.contextMenusEnabled }
        : {}),
      ...(typeof prefsRaw?.autoCopyTotp === 'boolean'
        ? { autoCopyTotp: prefsRaw.autoCopyTotp }
        : {}),
      ...(prefsRaw?.clipboardClear !== undefined
        ? { clipboardClear: parseClipboardClearSetting(prefsRaw.clipboardClear) }
        : {}),
      theme: prefsRaw?.theme ?? null,
      ...(prefsRaw?.sortMode ? { sortMode: normalizeStoredSort(prefsRaw.sortMode) } : {}),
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

    const rawCache = opts?.skipSyncCache
      ? null
      : ((raw[LOCAL_SYNC_CACHE] as StoredSyncCache | undefined) ?? null);
    const syncCache =
      rawCache && account && !opts?.skipAhead
        ? layOver(rawCache, await readAhead(ext).catch(() => null), account, epoch)
        : rawCache;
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
      cleared = await clearSessionRaw(true);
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
    });
    unlockedFlag = false;
    syncMenusNow?.(false);
    clearActionFeedbackNow?.();
    clearClipboardIfArmedNow?.();
    resetToolsMemoryNow?.();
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
      const left = await ext.storage.local.get([
        LOCAL_ACCOUNT,
        LOCAL_SYNC_CACHE,
        LOCAL_PIN_WRAP,
        LOCAL_PIN_META,
        LOCAL_INLINE_PAUSED,
        LOCAL_PASSKEY_SETTINGS,
        LOCAL_SAVE_NEVER,
      ]);
      return Object.keys(left).length === 0;
    };
    pinWipedThisSession = false;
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
      // Clear armed clipboard BEFORE wiping session storage (where the clear marker lives).
      await clearClipboardIfArmedAsync?.();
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
    const normalizeStoredSort = (raw: unknown): StoredPrefs['sortMode'] =>
      raw === 'site' || raw === 'recent' || raw === 'used' ? raw : 'name';
    const prefs: StoredPrefs = {
      stayDuration: prefsRaw?.stayDuration ?? '12h',
      ...(isValidCustomLockMinutes(prefsRaw?.customLockMinutes)
        ? { customLockMinutes: prefsRaw.customLockMinutes }
        : {}),
      ...(typeof prefsRaw?.idleLockEnabled === 'boolean'
        ? { idleLockEnabled: prefsRaw.idleLockEnabled }
        : {}),
      ...(isValidCustomLockMinutes(prefsRaw?.idleLockMinutes)
        ? { idleLockMinutes: prefsRaw.idleLockMinutes }
        : {}),
      ...(typeof prefsRaw?.contextMenusEnabled === 'boolean'
        ? { contextMenusEnabled: prefsRaw.contextMenusEnabled }
        : {}),
      ...(typeof prefsRaw?.autoCopyTotp === 'boolean'
        ? { autoCopyTotp: prefsRaw.autoCopyTotp }
        : {}),
      ...(prefsRaw?.clipboardClear !== undefined
        ? { clipboardClear: parseClipboardClearSetting(prefsRaw.clipboardClear) }
        : {}),
      theme: prefsRaw?.theme ?? null,
      ...(prefsRaw?.sortMode ? { sortMode: normalizeStoredSort(prefsRaw.sortMode) } : {}),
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
    unlockedFlag = false;
    syncMenusNow?.(false);
    clearActionFeedbackNow?.();
    clearClipboardIfArmedNow?.();
    resetToolsMemoryNow?.();
    wipeToolsStorageNow?.();
    void inlineReset?.().catch(() => {});
    void autoSaveReset?.().catch(() => {});
    void passkeyReset?.().catch(() => {});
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
    // Clear armed clipboard BEFORE wiping session storage (where the clear marker lives).
    await clearClipboardIfArmedAsync?.();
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
    pinWipedThisSession = false;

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
      const left = await ext.storage.local.get([
        LOCAL_ACCOUNT,
        LOCAL_SYNC_CACHE,
        LOCAL_PIN_WRAP,
        LOCAL_PIN_META,
        LOCAL_INLINE_PAUSED,
        LOCAL_PASSKEY_SETTINGS,
        LOCAL_SAVE_NEVER,
      ]);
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
      clearActionFeedbackNow?.();
      void inlineReset?.().catch(() => {});
      void autoSaveReset?.().catch(() => {});
      void passkeyReset?.().catch(() => {});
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
      await forgetUnsaved().catch(() => {});
      try {
        await ext.storage.local.set({ [LOCAL_EPOCH]: nextEpoch });
      } catch {
        await keepUnsaved({ epoch: nextEpoch });
      }
    }
    if (!(await finishEraseClearInQueue(cleared, prevReloaded))) {
      return { ok: false, error: SESSION_CLEAR_ERROR };
    }
    unlockedFlag = false;
    syncMenusNow?.(false);
    clearActionFeedbackNow?.();
    clearClipboardIfArmedNow?.();
    resetToolsMemoryNow?.();
    wipeToolsStorageNow?.();
    void inlineReset?.().catch(() => {});
    void autoSaveReset?.().catch(() => {});
    void passkeyReset?.().catch(() => {});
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
    const customLockMinutes = session.customLockMinutes ?? prefs.customLockMinutes;
    const resolved = resolveSessionStatus({
      hasAccount: Boolean(account),
      hasSessionKey: Boolean(session.userKey),
      lockAt: session.lockAt,
      stayDuration,
      customLockMinutes,
      storedLockReason: lockReason,
      now: nowFn(),
    });

    if (resolved.expiredNow && resolved.lockReason) {
      const cleared = await lockWithReasonInQueue(resolved.lockReason);
      if (!cleared && opts?.throwOnClearFail) throw new SessionClearError();
    }

    let items: VaultItemSummary[] = [];
    let recentIds: string[] = [];
    let usageById: Record<string, { at: number; count: number }> = {};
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
              const folderId = normalizeFolderId(c.folderId);
              items.push({
                id: c.id,
                type: c.type ?? 1,
                name: 'Shared item',
                username: '',
                host: '',
                ...(folderId ? { folderId } : {}),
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
                ...(row.folderId ? { folderId: row.folderId } : {}),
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
                ...(row.folderId ? { folderId: row.folderId } : {}),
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
            const folderId = normalizeFolderId(c.folderId);
            items.push({
              id: c.id,
              type: c.type ?? 1,
              name: 'Shared item',
              username: '',
              host: '',
              ...(folderId ? { folderId } : {}),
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
          const prunedRecent = pruneRecentEntries(decoded, validLoginIds);
          recentIds = prunedRecent.map((e) => e.id);
          usageById = buildUsageMap(prunedRecent);
        } catch {
          recentIds = [];
          usageById = {};
        }
      }
    }

    // Kept in the session, so it outlives a stopped background part and goes away on lock.
    // A disk note for kept unlock/refresh data is derived here so it clears as soon as the write lands.
    const storedNote =
      resolved.state === 'unlocked'
        ? (((await ext.storage.session.get(SESSION_NOTE))[SESSION_NOTE] as ServerNote | undefined) ??
          null)
        : null;
    const serverNote =
      resolved.state === 'unlocked'
        ? (storedNote ??
          (hasKeptData(await readUnsaved().catch(() => null)) ? noteFor(new SaveError()) : null))
        : null;

    const storedSyncStopped =
      (await ext.storage.session.get(SESSION_SYNC_STOPPED))[SESSION_SYNC_STOPPED] === true;
    const syncStopped = serverNote?.kind === 'account' || storedSyncStopped;

    const screen =
      signingOut && !account
        ? 'locked'
        : resolved.state === 'unlocked' && !syncCache
          ? 'syncing'
          : resolved.state;

    const effectiveLockReason = signingOut ? null : resolved.lockReason;
    const pinStatus = await readPinStatus(account, effectiveLockReason, signingOut, syncStopped);
    const idlePermitted = prefs.idleLockEnabled ? await hasIdlePermission() : false;
    const contextMenusPermitted = prefs.contextMenusEnabled ? await menus.hasPermission() : false;
    const shortcuts = await commands.listShortcuts();
    unlockedFlag = screen === 'unlocked';

    return {
      screen,
      serverUrl: account?.serverUrl ?? null,
      serverHost: account ? serverDisplayHost(account.serverUrl) : null,
      email: account?.email ?? null,
      // What is in force now. It can be shorter than what could be saved.
      stayDuration: resolved.state === 'unlocked' ? stayDuration : prefs.stayDuration,
      customLockMinutes:
        resolved.state === 'unlocked'
          ? (customLockMinutes ?? DEFAULT_CUSTOM_LOCK_MINUTES)
          : (prefs.customLockMinutes ?? DEFAULT_CUSTOM_LOCK_MINUTES),
      idleLockEnabled: Boolean(prefs.idleLockEnabled && idlePermitted),
      idleLockMinutes: clampLockMinutes(prefs.idleLockMinutes, DEFAULT_IDLE_LOCK_MINUTES),
      contextMenusEnabled: Boolean(prefs.contextMenusEnabled && contextMenusPermitted),
      autoCopyTotp: Boolean(prefs.autoCopyTotp),
      clipboardClear: parseClipboardClearSetting(prefs.clipboardClear),
      shortcuts,
      lockAt: resolved.state === 'unlocked' ? session.lockAt : null,
      lockReason: effectiveLockReason,
      syncedAt: syncCache?.syncedAt ?? null,
      offline: resolved.state === 'unlocked' ? serverNote?.kind === 'offline' : lastSyncOffline,
      serverNote,
      needsSignIn:
        resolved.state === 'unlocked' && !account?.encryptedRefreshToken && !session.accessToken,
      signOutNote: signingOut ? signOutNoteFor(signOutReason, Boolean(account)) : null,
      syncing: syncInFlight,
      keyRotationWarning,
      ...(syncStopped ? { syncStopped: true } : {}),
      theme: prefs.theme,
      sortMode: prefs.sortMode ?? 'name',
      items,
      recentIds,
      usageById,
      ...(organizations ? { organizations } : {}),
      pinAvailable: pinStatus.pinAvailable,
      pinConfigured: pinStatus.pinConfigured,
      pinLockOnRestart: pinStatus.pinLockOnRestart,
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
    opts?: { quiet?: boolean },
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
    activeSyncs++;
    syncInFlight = true;
    let syncStartedAt = nowFn();
    let syncStartSaveSeq = saveSeq;
    try {
      let token = initialAccessToken;
      let syncData;

      try {
        if (!token) throw new SessionEndedError('No access token');
        syncStartedAt = nowFn();
        syncStartSaveSeq = saveSeq;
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
            const nextAccount: StoredAccount = {
              ...cur.account,
              encryptedRefreshToken: nextEncRefresh,
            };
            await saveLocal({ [LOCAL_ACCOUNT]: nextAccount });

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
          syncStartedAt = nowFn();
          syncStartSaveSeq = saveSeq;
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
          now: nowFn(),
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

        await checkAgainstSaved(cur.account, cur.syncCache, found, userKey.version, userKey.version);

        // H7: never overwrite stored wrappedUserKey with an unverified profile.key.
        if (syncData.profile?.key && syncData.profile.key !== cur.account.wrappedUserKey) {
          keyRotationWarning = true;
        } else {
          keyRotationWarning = false;
        }

        const syncedAt = syncStartedAt;
        const profile = sanitizeSyncProfile(syncData.profile);
        const collections = sanitizeSyncCollections(
          (syncData as { collections?: unknown }).collections,
        );
        const folders = sanitizeSyncFolders(
          (syncData as { folders?: unknown }).folders,
        );
        let ciphersArr = syncData.ciphers as RawCipher[];
        for (const r of recentSaves.values()) {
          if (r.deviceId !== cur.account.deviceId || r.seq <= syncStartSaveSeq) continue;
          const merged = withItem(ciphersArr, r.item);
          if (merged) ciphersArr = merged;
        }
        const cache: StoredSyncCache = {
          syncedAt,
          ciphers: ciphersArr,
          ...(profile ? { profile } : {}),
          ...(collections ? { collections } : {}),
          ...(folders ? { folders } : {}),
        } as StoredSyncCache;
        const nextSeq = syncStampSeq + 1;
        const stamp = `${syncedAt}:${nextSeq}`;
        await saveLocal({
          [LOCAL_SYNC_CACHE]: cache,
          [LOCAL_SYNC_STAMP]: stamp,
          // In one write with the vault, so neither is there without the other
          ...(found && { [LOCAL_ACCOUNT]: { ...cur.account, v2: found } }),
        });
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
        await setOrClearServerNote(null, true);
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
          return cleared;
        });
        return ended ? 'session_ended' : 'aborted';
      }
      if (opts?.quiet) return 'offline';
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
      activeSyncs = Math.max(0, activeSyncs - 1);
      if (activeSyncs === 0) {
        syncInFlight = false;
        recentSaves.clear();
      }
    }
  }

  async function handleConnect(req: Extract<BgRequest, { type: 'connect' }>): Promise<BgResponse> {
    if (!isStayDuration(req.stayDuration)) {
      return { ok: false, error: 'Choose a valid auto-lock duration.' };
    }
    let serverUrl: string;
    try {
      serverUrl = normalizeServerUrl(req.serverUrl, { allowHttp: true });
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Invalid server address.',
        errorCode: 'invalid_url',
      };
    }
    if (isNonLocalHttp(serverUrl) && req.allowHttp !== true) {
      return {
        ok: false,
        error: 'This address uses plain HTTP, not HTTPS.',
        errorCode: 'http_warning',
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
        const lockAt = computeLockAt(
          req.stayDuration,
          undefined,
          prefs.customLockMinutes ?? DEFAULT_CUSTOM_LOCK_MINUTES,
        );

        keyRotationWarning = false;
        lastSyncOffline = false;
        await ext.storage.local
          .remove([
            LOCAL_SYNC_CACHE,
            LOCAL_SYNC_STAMP,
            LOCAL_LOCK_REASON,
            LOCAL_SIGNING_OUT,
            LOCAL_ALIAS_KEYS,
  LOCAL_PASSKEY_SETTINGS,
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
        await setOrClearServerNote(null, true);
        await ext.storage.session.set({ [SESSION_SIGN_IN]: req.signInId ?? null });
        sessionGen++;
        closeShared();
        stuckDisabledReason = null;
        await writeSessionRaw(
          userKey,
          tokenRes.accessToken,
          req.stayDuration,
          lockAt,
          prefs.customLockMinutes,
        );
        await scheduleAutoSync();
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
      if (err instanceof ServerError || err instanceof SaveError) {
        return { ok: false, error: err.message };
      }
      if (err instanceof NetworkError) {
        return {
          ok: false,
          error: err.message || 'No answer. Check the address, your VPN, or that your browser trusts the server’s HTTPS certificate.',
          errorCode: 'network',
        };
      }
      return {
        ok: false,
        error: 'Could not connect to the server.',
      };
    }
  }

  function refusedSignIn(err: Error, oldPasswordTyped: boolean): BgResponse {
    const isChanged = err instanceof AccountSignatureError && err.problem === 'changed';
    if (oldPasswordTyped) return { ok: false, error: isChanged ? CHANGED_WHILE_DISABLED : err.message };
    return { ok: false, error: isChanged ? NEW_PASSWORD_REFUSED : `${err.message} ${OLD_PASSWORD_WORKS}` };
  }

  interface StoredPinMeta {
    configured: true;
    lockMode: PinLockMode;
    updatedAt: number;
  }

  function parsePinMeta(value: unknown): StoredPinMeta | null {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const v = value as Record<string, unknown>;
    if (v.configured !== true) return null;
    if (v.lockMode !== 'session' && v.lockMode !== 'persistent') return null;
    if (typeof v.updatedAt !== 'number' || !Number.isSafeInteger(v.updatedAt) || v.updatedAt < 0) {
      return null;
    }
    return { configured: true, lockMode: v.lockMode, updatedAt: v.updatedAt };
  }

  async function readStoredPinWrap(): Promise<
    | { area: 'none' }
    | { area: 'wiped'; raw: Record<string, unknown> }
    | { area: 'session' | 'local'; record: PinWrapRecord }
  > {
    const sess = await ext.storage.session.get(SESSION_PIN_WRAP).catch(() => ({} as Record<string, unknown>));
    const sessRaw = sess[SESSION_PIN_WRAP];
    if (sessRaw !== undefined) {
      if (
        sessRaw &&
        typeof sessRaw === 'object' &&
        !Array.isArray(sessRaw) &&
        typeof (sessRaw as Record<string, unknown>).failCount === 'number' &&
        ((sessRaw as Record<string, unknown>).failCount as number) >= PIN_MAX_FAILS
      ) {
        return { area: 'wiped', raw: sessRaw as Record<string, unknown> };
      }
      if (isValidPinWrapRecord(sessRaw)) {
        return { area: 'session', record: sessRaw };
      }
    }
    const local = await ext.storage.local.get(LOCAL_PIN_WRAP).catch(() => ({} as Record<string, unknown>));
    const localRaw = local[LOCAL_PIN_WRAP];
    if (localRaw !== undefined) {
      if (
        localRaw &&
        typeof localRaw === 'object' &&
        !Array.isArray(localRaw) &&
        typeof (localRaw as Record<string, unknown>).failCount === 'number' &&
        ((localRaw as Record<string, unknown>).failCount as number) >= PIN_MAX_FAILS
      ) {
        return { area: 'wiped', raw: localRaw as Record<string, unknown> };
      }
      if (isValidPinWrapRecord(localRaw) && localRaw.lockMode === 'persistent') {
        return { area: 'local', record: localRaw };
      }
    }
    return { area: 'none' };
  }

  async function readPinStatus(
    account: StoredAccount | null,
    lockReason: LockReason | null,
    signingOut: boolean,
    syncStopped: boolean,
  ): Promise<{ pinAvailable: boolean; pinConfigured: boolean; pinLockOnRestart: boolean }> {
    const local = await ext.storage.local
      .get(LOCAL_PIN_META)
      .catch(() => ({} as Record<string, unknown>));
    const meta = parsePinMeta(local[LOCAL_PIN_META]);
    const wrap = await readStoredPinWrap();
    const hasValidWrap = wrap.area === 'session' || wrap.area === 'local';
    const pinConfigured = Boolean(meta || hasValidWrap);
    const pinLockOnRestart = meta
      ? meta.lockMode === 'session'
      : wrap.area === 'session'
        ? true
        : wrap.area === 'local'
          ? false
          : true;
    const blockedReason =
      lockReason?.kind === 'disabled' || lockReason?.kind === 'session_ended' || syncStopped;
    const pinAvailable =
      Boolean(account) && !signingOut && !pinWipedThisSession && hasValidWrap && !blockedReason;
    return { pinAvailable, pinConfigured, pinLockOnRestart };
  }

  async function wipePinInQueue(opts?: {
    writeTombstone?: boolean;
    accountBind?: string | null;
    epoch?: number;
  }): Promise<void> {
    if (opts?.writeTombstone) {
      pinWipedThisSession = true;
    }
    await ext.storage.session.remove(SESSION_PIN_WRAP).catch(() => {});
    await ext.storage.local.remove([LOCAL_PIN_WRAP, LOCAL_PIN_META]).catch(async () => {
      if (healer.enabled) await healer.markDamaged();
    });
    if (opts?.writeTombstone && healer.enabled && typeof opts.accountBind === 'string') {
      try {
        const accountBindHash = await hashPinAccountBind(opts.accountBind);
        await writePinWipeTombstone({
          v: 1,
          accountBindHash,
          wipedAt: nowFn(),
          epoch: Math.max(0, opts.epoch ?? highestEpoch),
        });
      } catch {
        // Keep pinWipedThisSession = true fail-closed.
      }
    }
  }

  type RefreshResult = Awaited<ReturnType<typeof refreshAccessToken>>;

  async function completeUnlock(params: {
    account: StoredAccount;
    startEpoch: number;
    userKey: UnwrappedUserKey;
    accessToken: string | null;
    stayDuration: StayDuration;
    updatedAccount?: StoredAccount;
    serverNote: ServerNote | null;
    deferredRefresh: Promise<RefreshResult> | null;
    signInId?: string;
    expectedSessionGen?: number;
    persistPrefs?: boolean;
    prepareCommit?: (
      cur: Awaited<ReturnType<typeof readLocalAndRecoverRaw>>,
    ) => Promise<
      | { ok: true; userKey: UnwrappedUserKey; accessToken: string | null; updatedAccount: StoredAccount; serverNote: ServerNote | null }
      | { ok: false; response: BgResponse }
    >;
    onCommit?: () => Promise<void>;
  }): Promise<BgResponse> {
    const committed = await enqueueWrite(async () => {
      const cur = await readLocalAndRecoverRaw(null);
      // Another tab has it open already. Its lock time, token and sign-in stay as they are.
      const open = await readSessionRaw();
      const alreadyOpen = open.userKey && (open.lockAt === null || open.lockAt > Date.now());
      if (
        alreadyOpen ||
        cur.epoch !== params.startEpoch ||
        (params.expectedSessionGen !== undefined && sessionGen !== params.expectedSessionGen) ||
        isCancelled(params.signInId) ||
        !cur.account ||
        cur.signingOut ||
        cur.account.deviceId !== params.account.deviceId
      ) {
        return { aborted: true as const, snapshot: await buildSnapshotInQueue() };
      }

      let finalUserKey = params.userKey;
      let finalAccessToken = params.accessToken;
      let finalAccount = params.updatedAccount ?? cur.account;
      let finalServerNote = params.serverNote;
      if (params.prepareCommit) {
        const prepared = await params.prepareCommit(cur);
        if (!prepared.ok) {
          return { aborted: true as const, refused: prepared.response };
        }
        finalUserKey = prepared.userKey;
        finalAccessToken = prepared.accessToken;
        finalAccount = prepared.updatedAccount;
        finalServerNote = prepared.serverNote;
      }

      const nextEpoch = cur.epoch + 1;
      const nextPrefs: StoredPrefs = { ...cur.prefs, stayDuration: params.stayDuration };
      const lockAt = computeLockAt(
        params.stayDuration,
        undefined,
        cur.prefs.customLockMinutes ?? DEFAULT_CUSTOM_LOCK_MINUTES,
      );

      try {
        await saveLocal({
          [LOCAL_EPOCH]: nextEpoch,
          [LOCAL_ACCOUNT]: finalAccount,
          ...(params.persistPrefs !== false ? { [LOCAL_PREFS]: nextPrefs } : {}),
        });
        // Clear any old lock reason (such as a stale disabled reason); if the disk refuses, the next read retries.
        await ext.storage.local.remove(LOCAL_LOCK_REASON).catch(async () => {
          if (healer.enabled) await healer.markDamaged();
        });
        await forgetUnsaved();
      } catch (err) {
        if (!(err instanceof SaveError)) throw err;
        // Full disk must not lock the user out of their saved vault: open from memory with the disk note.
        // Still try removing any stale lockReason (such as an old disabled reason) best-effort.
        await ext.storage.local.remove(LOCAL_LOCK_REASON).catch(async () => {
          if (healer.enabled) await healer.markDamaged();
        });
        await saveOrRemember({ epoch: nextEpoch });
        // Refused keys matter more than a full disk; kept writes derive their disk note in buildSnapshotInQueue.
        if (finalServerNote?.kind !== 'account') {
          finalServerNote = hasKeptData(await readUnsaved().catch(() => null)) ? null : noteFor(err);
        }
      }
      if (params.onCommit) {
        await params.onCommit();
      }
      await ext.storage.session.set({
        [SESSION_NOTE]: await nextServerNote(finalServerNote),
        [SESSION_SIGN_IN]: params.signInId ?? null,
      });
      sessionGen++;
      closeShared();
      stuckDisabledReason = null;
      await writeSessionRaw(
        finalUserKey,
        finalAccessToken,
        params.stayDuration,
        lockAt,
        cur.prefs.customLockMinutes,
      );
      await scheduleAutoSync();
      coreIndex.markSessionUnlocked();
      return {
        aborted: false as const,
        nextEpoch,
        openedSessionGen: sessionGen,
        updatedAccount: finalAccount,
        userKey: finalUserKey,
        accessToken: finalAccessToken,
      };
    });

    if (committed.aborted) {
      return committed.refused ?? { ok: true, state: committed.snapshot };
    }

    if (params.deferredRefresh) {
      const openedEpoch = committed.nextEpoch;
      const openedSessionGen = committed.openedSessionGen;
      const openedKey = committed.userKey;
      void params.deferredRefresh.then(
        async (refreshed) => {
          const nextEncRefresh = refreshed.refreshToken
            ? await encryptRefreshToken(refreshed.refreshToken, openedKey, bindingFor(params.account))
            : committed.updatedAccount.encryptedRefreshToken;
          const nextAction = await enqueueWrite(async () => {
            const curSession = await readSessionRaw();
            const cur = await readLocalAndRecoverRaw(curSession.userKey);
            if (!cur.account || cur.signingOut || cur.account.deviceId !== params.account.deviceId) {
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
            const nextAccount: StoredAccount = {
              ...cur.account,
              encryptedRefreshToken: nextEncRefresh,
            };
            let noteAfter: ServerNote | null = null;
            try {
              await saveLocal({ [LOCAL_ACCOUNT]: nextAccount });
            } catch (err) {
              if (err instanceof SaveError && !hasKeptData(await readUnsaved().catch(() => null))) {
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
            if (!cur.account || cur.signingOut || cur.account.deviceId !== params.account.deviceId) {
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
    } else if (committed.accessToken) {
      const syncStatus = await performSync(
        committed.updatedAccount,
        committed.userKey,
        committed.accessToken,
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
  }

  async function checkRefreshForUnlock(
    account: StoredAccount,
    userKey: UnwrappedUserKey,
  ): Promise<
    | {
        kind: 'ok';
        accessToken: string | null;
        encryptedRefreshToken: string | null;
        serverNote: ServerNote | null;
        deferredRefresh: Promise<RefreshResult> | null;
      }
    | { kind: 'needs_auth' }
    | { kind: 'disabled'; response: BgResponse }
  > {
    if (!account.encryptedRefreshToken) {
      return { kind: 'needs_auth' };
    }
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
      return { kind: 'needs_auth' };
    }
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
      lastSyncOffline = true;
      return {
        kind: 'ok',
        accessToken: null,
        encryptedRefreshToken: account.encryptedRefreshToken,
        serverNote: { kind: 'offline' },
        deferredRefresh: refreshP,
      };
    }
    if (raced.ok) {
      lastSyncOffline = false;
      const nextEnc = raced.value.refreshToken
        ? await encryptRefreshToken(raced.value.refreshToken, userKey, bindingFor(account))
        : account.encryptedRefreshToken;
      return {
        kind: 'ok',
        accessToken: raced.value.accessToken,
        encryptedRefreshToken: nextEnc,
        serverNote: null,
        deferredRefresh: null,
      };
    }
    const err = raced.error;
    if (err instanceof SessionEndedError) {
      return { kind: 'needs_auth' };
    }
    if (err instanceof AccountDisabledError) {
      const res = await enqueueWrite(async () => {
        const cleared = await lockWithReasonInQueue({ kind: 'disabled', at: Date.now() });
        if (!cleared) return { cleared: false as const };
        return { cleared: true as const, snap: await buildSnapshotInQueue() };
      });
      return {
        kind: 'disabled',
        response: res.cleared
          ? { ok: false, error: err.message, state: res.snap }
          : { ok: false, error: SESSION_CLEAR_ERROR },
      };
    }
    if (err instanceof ServerError) {
      lastSyncOffline = false;
      return {
        kind: 'ok',
        accessToken: null,
        encryptedRefreshToken: account.encryptedRefreshToken,
        serverNote: noteFor(err),
        deferredRefresh: null,
      };
    }
    if (err instanceof NetworkError) {
      lastSyncOffline = true;
      return {
        kind: 'ok',
        accessToken: null,
        encryptedRefreshToken: account.encryptedRefreshToken,
        serverNote: noteFor(err),
        deferredRefresh: null,
      };
    }
    throw err;
  }

  async function handleSetPin(req: Extract<BgRequest, { type: 'setPin' }>): Promise<BgResponse> {
    const checkedPin = validatePin(req.pin);
    if (!checkedPin.ok) {
      const msg =
        checkedPin.code === 'pin_too_short'
          ? `Use a PIN with at least ${PIN_MIN_LENGTH} characters.`
          : checkedPin.code === 'pin_too_long'
            ? 'Use a PIN with 64 characters or fewer.'
            : checkedPin.code === 'pin_whitespace'
              ? 'PIN can’t be only spaces.'
              : 'Enter a valid PIN.';
      return { ok: false, error: msg, errorCode: checkedPin.code };
    }
    if (typeof req.lockOnRestart !== 'boolean') {
      return { ok: false, error: 'Choose whether to require your master password on restart.', errorCode: 'pin_invalid' };
    }

    const verified = await verifyMasterPassword(null, req.masterPassword, false);
    if (!verified.ok) {
      return {
        ok: false,
        error: verified.error,
        errorCode:
          verified.reason === 'wrong_password'
            ? 'wrong_password'
            : verified.reason === 'rate_limited'
              ? 'rate_limited'
              : 'locked',
      };
    }

    const prep = await enqueueWrite(async () => {
      const session = await readSessionRaw();
      const loc = await readLocalOrLockExpired(session, { skipSyncCache: true }).catch(() => null);
      if (!loc || !loc.account || !session.userKey) return null;
      const resolved = resolveSessionStatus({
        hasAccount: true,
        hasSessionKey: true,
        lockAt: session.lockAt,
        stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
        storedLockReason: loc.lockReason,
        now: nowFn(),
      });
      if (resolved.state !== 'unlocked') return null;
      return {
        account: loc.account,
        userKey: session.userKey,
        startSessionGen: sessionGen,
      };
    });
    if (!prep) {
      return { ok: false, error: 'Vault is locked.', errorCode: 'locked' };
    }

    const lockMode: PinLockMode = req.lockOnRestart ? 'session' : 'persistent';
    const now = nowFn();
    const record = await wrapUserKeyWithPin({
      pin: checkedPin.pin,
      userKey: prep.userKey,
      binding: { ...bindingFor(prep.account), wrappedUserKey: prep.account.wrappedUserKey },
      lockMode,
      now,
    });

    const saved = await enqueueWrite(async (): Promise<BgResponse> => {
      const session = await readSessionRaw();
      const loc = await readLocalOrLockExpired(session, { skipSyncCache: true }).catch(() => null);
      if (
        !loc ||
        !loc.account ||
        !session.userKey ||
        loc.signingOut ||
        sessionGen !== prep.startSessionGen ||
        loc.account.deviceId !== prep.account.deviceId ||
        loc.account.wrappedUserKey !== prep.account.wrappedUserKey
      ) {
        return { ok: false, error: 'Vault is locked.', errorCode: 'locked' };
      }

      const targetArea = req.lockOnRestart ? ext.storage.session : ext.storage.local;
      const otherArea = req.lockOnRestart ? ext.storage.local : ext.storage.session;
      const targetKey = req.lockOnRestart ? SESSION_PIN_WRAP : LOCAL_PIN_WRAP;
      const otherKey = req.lockOnRestart ? LOCAL_PIN_WRAP : SESSION_PIN_WRAP;

      const prevTarget = await targetArea.get(targetKey).catch(() => ({} as Record<string, unknown>));
      const hadPrevTarget = targetKey in prevTarget;
      const prevMeta = await ext.storage.local
        .get(LOCAL_PIN_META)
        .catch(() => ({} as Record<string, unknown>));
      const hadPrevMeta = LOCAL_PIN_META in prevMeta;

      try {
        await targetArea.set({ [targetKey]: record });
      } catch {
        return {
          ok: false,
          error: 'Could not save your PIN. Your previous PIN setting was kept.',
          errorCode: 'pin_storage',
          state: await buildSnapshotInQueue(),
        };
      }

      const rollbackPinWrite = async () => {
        if (hadPrevTarget) {
          await targetArea.set({ [targetKey]: prevTarget[targetKey] }).catch(() => {});
        } else {
          await targetArea.remove(targetKey).catch(() => {});
        }
        if (hadPrevMeta) {
          await ext.storage.local.set({ [LOCAL_PIN_META]: prevMeta[LOCAL_PIN_META] }).catch(() => {});
        } else {
          await ext.storage.local.remove(LOCAL_PIN_META).catch(() => {});
        }
      };

      const nextMeta: StoredPinMeta = { configured: true, lockMode, updatedAt: now };
      try {
        await ext.storage.local.set({ [LOCAL_PIN_META]: nextMeta });
      } catch {
        await rollbackPinWrite();
        return {
          ok: false,
          error: 'Could not save your PIN settings. Your previous PIN setting was kept.',
          errorCode: 'pin_storage',
          state: await buildSnapshotInQueue(),
        };
      }

      if (req.lockOnRestart) {
        try {
          await otherArea.remove(otherKey);
          const check = await otherArea.get(otherKey);
          if (otherKey in check) {
            throw new Error('local pinWrap still present');
          }
        } catch {
          await rollbackPinWrite();
          return {
            ok: false,
            error: 'Could not remove the saved PIN from this computer. Your previous PIN setting was kept.',
            errorCode: 'pin_storage',
            state: await buildSnapshotInQueue(),
          };
        }
      } else {
        await otherArea.remove(otherKey).catch(() => {});
      }
      pinWipedThisSession = false;
      if (healer.enabled) {
        await clearPinWipeTombstone().catch(() => {});
      }
      return { ok: true, state: await buildSnapshotInQueue() };
    });

    return saved;
  }

  async function handleRemovePin(req: Extract<BgRequest, { type: 'removePin' }>): Promise<BgResponse> {
    const verified = await verifyMasterPassword(null, req.masterPassword, false);
    if (!verified.ok) {
      return {
        ok: false,
        error: verified.error,
        errorCode:
          verified.reason === 'wrong_password'
            ? 'wrong_password'
            : verified.reason === 'rate_limited'
              ? 'rate_limited'
              : 'locked',
      };
    }

    return enqueueWrite(async (): Promise<BgResponse> => {
      const session = await readSessionRaw();
      if (!session.userKey) {
        return { ok: false, error: 'Vault is locked.', errorCode: 'locked' };
      }
      await wipePinInQueue({ writeTombstone: false });
      pinWipedThisSession = false;
      if (healer.enabled) {
        await clearPinWipeTombstone().catch(() => {});
      }
      return { ok: true, state: await buildSnapshotInQueue() };
    });
  }

  async function handleUnlockWithPin(
    req: Extract<BgRequest, { type: 'unlockWithPin' }>,
  ): Promise<BgResponse> {
    if (
      typeof req.pin !== 'string' ||
      req.pin.length === 0 ||
      req.pin.length > PIN_MAX_LENGTH ||
      req.pin.trim().length === 0
    ) {
      return { ok: false, error: 'Enter your PIN.', errorCode: 'pin_invalid' };
    }
    if (pinInFlight) {
      return {
        ok: false,
        error: 'Already checking your PIN. Wait a moment.',
        errorCode: 'rate_limited',
      };
    }

    pinInFlight = true;
    try {
      const start = await enqueueWrite(async () => {
        const s = await readSessionRaw();
        const loc = await readLocalAndRecoverRaw(s.userKey);
        const alreadyOpen = Boolean(s.userKey) && (s.lockAt === null || s.lockAt > Date.now());
        if (alreadyOpen) {
          return { kind: 'done' as const, response: { ok: true as const, state: await buildSnapshotInQueue() } };
        }
        if (!loc.account) {
          return {
            kind: 'done' as const,
            response: { ok: false as const, error: 'No account configured.', state: await buildSnapshotInQueue() },
          };
        }
        if (loc.signingOut) {
          return {
            kind: 'done' as const,
            response: { ok: false as const, error: STILL_HERE, state: await buildSnapshotInQueue() },
          };
        }
        const storedSyncStopped =
          (await ext.storage.session.get(SESSION_SYNC_STOPPED))[SESSION_SYNC_STOPPED] === true;
        if (
          pinWipedThisSession ||
          loc.lockReason?.kind === 'disabled' ||
          loc.lockReason?.kind === 'session_ended' ||
          storedSyncStopped
        ) {
          return {
            kind: 'done' as const,
            response: {
              ok: false as const,
              error: pinWipedThisSession
                ? 'Too many PIN tries. Enter your master password.'
                : 'Enter your master password to unlock.',
              errorCode: (pinWipedThisSession ? 'pin_wiped' : 'pin_unavailable') as 'pin_wiped' | 'pin_unavailable',
              state: await buildSnapshotInQueue(),
            },
          };
        }

        const stored = await readStoredPinWrap();
        if (stored.area === 'wiped') {
          const bind = typeof stored.raw.accountBind === 'string' ? stored.raw.accountBind : null;
          await wipePinInQueue({ writeTombstone: true, accountBind: bind, epoch: loc.epoch });
          return {
            kind: 'done' as const,
            response: {
              ok: false as const,
              error: 'Too many PIN tries. Enter your master password.',
              errorCode: 'pin_wiped' as const,
              state: await buildSnapshotInQueue(),
            },
          };
        }
        if (stored.area === 'none') {
          return {
            kind: 'done' as const,
            response: {
              ok: false as const,
              error: 'PIN unlock isn’t available. Enter your master password.',
              errorCode: 'pin_unavailable' as const,
              state: await buildSnapshotInQueue(),
            },
          };
        }

        const area = stored.area === 'session' ? ext.storage.session : ext.storage.local;
        const key = stored.area === 'session' ? SESSION_PIN_WRAP : LOCAL_PIN_WRAP;
        const newCount = stored.record.failCount + 1;
        // Persist incremented failCount BEFORE running PBKDF2/AES-GCM; fail closed if write or read-back fails.
        const incremented = { ...stored.record, failCount: newCount };
        try {
          await area.set({ [key]: incremented });
          const verify = await area.get(key);
          const got = verify[key] as { failCount?: unknown } | undefined;
          if (!got || got.failCount !== newCount) {
            throw new Error('failCount verify mismatch');
          }
        } catch {
          return {
            kind: 'done' as const,
            response: {
              ok: false as const,
              error: 'Can’t check PIN safely. Use your master password.',
              errorCode: 'pin_storage' as const,
              state: await buildSnapshotInQueue(),
            },
          };
        }

        return {
          kind: 'try' as const,
          area: stored.area,
          record: stored.record,
          newCount,
          account: loc.account,
          prefs: loc.prefs,
          startEpoch: loc.epoch,
          startSessionGen: sessionGen,
        };
      });

      if (start.kind === 'done') return start.response;

      let userKey: UnwrappedUserKey;
      try {
        userKey = await unwrapUserKeyWithPin({
          pin: req.pin,
          record: start.record,
          binding: { ...bindingFor(start.account), wrappedUserKey: start.account.wrappedUserKey },
        });
      } catch (err) {
        if (err instanceof PinWrapError && (err.code === 'pin_binding_mismatch' || err.code === 'pin_key_invalid')) {
          return enqueueWrite(async (): Promise<BgResponse> => {
            await wipePinInQueue({ writeTombstone: false });
            return {
              ok: false,
              error: 'Your account keys changed. Enter your master password.',
              errorCode: 'pin_unavailable',
              state: await buildSnapshotInQueue(),
            };
          });
        }
        return enqueueWrite(async (): Promise<BgResponse> => {
          if (start.newCount >= PIN_MAX_FAILS) {
            await wipePinInQueue({
              writeTombstone: true,
              accountBind: start.record.accountBind,
              epoch: start.startEpoch,
            });
            return {
              ok: false,
              error: 'Too many PIN tries. Enter your master password.',
              errorCode: 'pin_wiped',
              state: await buildSnapshotInQueue(),
            };
          }
          const triesLeft = PIN_MAX_FAILS - start.newCount;
          return {
            ok: false,
            error: `Wrong PIN. ${triesLeft} ${triesLeft === 1 ? 'try' : 'tries'} left.`,
            errorCode: 'pin_wrong',
            triesLeft,
            state: await buildSnapshotInQueue(),
          };
        });
      }

      // Guard against lock/sign-out/wipe racing with PBKDF2 before touching refresh/session.
      const stillValid = await enqueueWrite(async () => {
        const cur = await readLocalAndRecoverRaw(null);
        const storedSyncStopped =
          (await ext.storage.session.get(SESSION_SYNC_STOPPED))[SESSION_SYNC_STOPPED] === true;
        return (
          sessionGen === start.startSessionGen &&
          cur.epoch === start.startEpoch &&
          !cur.signingOut &&
          !pinWipedThisSession &&
          !storedSyncStopped &&
          cur.lockReason?.kind !== 'disabled' &&
          cur.lockReason?.kind !== 'session_ended' &&
          Boolean(cur.account) &&
          cur.account!.deviceId === start.account.deviceId &&
          cur.account!.wrappedUserKey === start.account.wrappedUserKey
        );
      });
      if (!stillValid) {
        return { ok: true, state: await enqueueWrite(() => buildSnapshotInQueue()) };
      }

      // Verify refresh token / server status; PIN unlock NEVER falls back to server password sign-in.
      let accessToken: string | null = null;
      let freshEncryptedRefreshToken = start.account.encryptedRefreshToken;
      let serverNote: ServerNote | null = null;
      let deferredRefresh: Promise<RefreshResult> | null = null;
      const checked = await checkRefreshForUnlock(start.account, userKey);
      if (checked.kind === 'disabled') {
        return checked.response;
      }
      if (checked.kind === 'needs_auth') {
        const res = await enqueueWrite(async () => {
          const cleared = await lockWithReasonInQueue({ kind: 'session_ended', at: Date.now() });
          if (!cleared) return { cleared: false as const };
          return { cleared: true as const, snap: await buildSnapshotInQueue() };
        });
        return res.cleared
          ? {
              ok: false,
              error: 'Your server ended the session. Enter your master password to sign in again.',
              errorCode: 'session_ended',
              state: res.snap,
            }
          : { ok: false, error: SESSION_CLEAR_ERROR };
      }
      accessToken = checked.accessToken;
      freshEncryptedRefreshToken = checked.encryptedRefreshToken;
      serverNote = checked.serverNote;
      deferredRefresh = checked.deferredRefresh;

      return completeUnlock({
        account: start.account,
        startEpoch: start.startEpoch,
        userKey,
        accessToken,
        stayDuration: start.prefs.stayDuration,
        updatedAccount: { ...start.account, encryptedRefreshToken: freshEncryptedRefreshToken },
        serverNote,
        deferredRefresh,
        signInId: req.signInId,
        expectedSessionGen: start.startSessionGen,
        persistPrefs: false,
        onCommit: async () => {
          const area = start.area === 'session' ? ext.storage.session : ext.storage.local;
          const key = start.area === 'session' ? SESSION_PIN_WRAP : LOCAL_PIN_WRAP;
          await area.set({ [key]: { ...start.record, failCount: 0 } }).catch(() => {});
        },
      });
    } finally {
      pinInFlight = false;
    }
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
    if (!isStayDuration(req.stayDuration)) {
      return { ok: false, error: 'Choose a valid auto-lock duration.' };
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

      let deferredRefresh: Promise<RefreshResult> | null = null;

      // If we have a saved refresh token, check it BEFORE opening the vault, waiting at most
      // fastCheckMs (3 s) so a silent server does not hold up the saved vault.
      if (!needsServerAuth && userKey && account.encryptedRefreshToken) {
        const checked = await checkRefreshForUnlock(account, userKey);
        if (checked.kind === 'disabled') {
          return checked.response;
        }
        if (checked.kind === 'needs_auth') {
          needsServerAuth = true;
          freshEncryptedRefreshToken = null;
        } else {
          accessToken = checked.accessToken;
          freshEncryptedRefreshToken = checked.encryptedRefreshToken;
          serverNote = checked.serverNote;
          deferredRefresh = checked.deferredRefresh;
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

      // R2: check persistent epoch and commit session atomically via shared completeUnlock!
      return completeUnlock({
        account,
        startEpoch,
        userKey: userKey ?? signedIn!.userKey,
        accessToken,
        stayDuration: req.stayDuration,
        serverNote,
        deferredRefresh,
        signInId: req.signInId,
        persistPrefs: true,
        prepareCommit: async (cur) => {
          let nextUserKey = userKey;
          let nextAccessToken = accessToken;
          let nextKdf = updatedKdf;
          let nextWrapped = updatedWrappedUserKey;
          let nextRefresh = freshEncryptedRefreshToken;
          let nextNote = serverNote;
          let v2: VerifiedV2Account | null = null;
          if (signedIn) {
            try {
              await checkAgainstSaved(
                cur.account!,
                cur.syncCache,
                signedIn.v2,
                signedIn.userKey.version,
                userKey?.version,
              );
              v2 = signedIn.v2;
              nextUserKey = signedIn.userKey;
              nextKdf = signedIn.kdf;
              nextWrapped = signedIn.wrappedUserKey;
              nextAccessToken = signedIn.accessToken;
              nextRefresh = signedIn.encryptedRefreshToken;
              keyRotationWarning = false;
            } catch (err) {
              const isRefusal =
                err instanceof AccountSignatureError ||
                err instanceof NoteUnreadableError ||
                err instanceof SaveError;
              if (!isRefusal) throw err;
              if (!localMatched || knownDisabled) {
                return { ok: false, response: refusedSignIn(err, localMatched) };
              }
              nextNote = noteFor(err);
            }
          }
          const updatedAccount: StoredAccount = {
            ...cur.account!,
            kdf: nextKdf,
            wrappedUserKey: nextWrapped,
            encryptedRefreshToken: nextRefresh,
            ...(v2 && { v2 }),
          };
          return {
            ok: true,
            userKey: nextUserKey!,
            accessToken: nextAccessToken,
            updatedAccount,
            serverNote: nextNote,
          };
        },
      });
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

  async function handleSync(
    syncOriginId?: string,
    opts?: { ifStaleMs?: number; quiet?: boolean },
  ): Promise<BgResponse> {
    const staleMs =
      typeof opts?.ifStaleMs === 'number' && Number.isFinite(opts.ifStaleMs) && opts.ifStaleMs > 0
        ? opts.ifStaleMs
        : null;
    const quiet = Boolean(opts?.quiet);
    const activeSyncHolder: { release: ((res: BgResponse) => void) | null } = { release: null };
    const prep = await enqueueWrite(async () => {
      // Manual Sync / Try again and triggerInitialSync may retry Chrome's storage heal once disk space is freed.
      if (!quiet && healer.enabled && healer.isDamaged()) {
        await healer.healNow(await currentBackupMeta(), { force: true }).catch(() => false);
      }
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
        now: nowFn(),
      });
      if (resolved.expiredNow && resolved.lockReason) {
        const cleared = await lockWithReasonInQueue(resolved.lockReason);
        if (!cleared) return { run: false as const, error: SESSION_CLEAR_ERROR };
        return { run: false as const, snapshot: await buildSnapshotInQueue() };
      }
      if (!loc.account || resolved.state !== 'unlocked' || !session.userKey) {
        return { run: false as const, snapshot: await buildSnapshotInQueue() };
      }
      if (staleMs !== null) {
        const syncedAt = loc.syncCache?.syncedAt ?? null;
        if (syncedAt !== null && nowFn() - syncedAt < staleMs) {
          return { run: false as const, snapshot: await buildSnapshotInQueue() };
        }
      }
      if (
        activeSyncPromise &&
        activeSyncPromise.epoch === loc.epoch &&
        !(activeSyncPromise.quiet && !quiet)
      ) {
        return { run: false as const, join: activeSyncPromise.promise };
      }
      let ownPromise: Promise<BgResponse> | null = null;
      if (!activeSyncPromise) {
        ownPromise = new Promise<BgResponse>((resolve) => {
          activeSyncHolder.release = resolve;
        });
        activeSyncPromise = { epoch: loc.epoch, quiet, promise: ownPromise };
      }
      return {
        run: true as const,
        account: loc.account,
        userKey: session.userKey,
        accessToken: session.accessToken,
        epoch: loc.epoch,
        ownPromise,
      };
    });

    if (!prep.run) {
      if ('join' in prep && prep.join) return prep.join;
      if ('error' in prep && prep.error) return { ok: false, error: prep.error };
      return { ok: true, state: prep.snapshot! };
    }

    let result: BgResponse | undefined;
    try {
      const status = await performSync(prep.account, prep.userKey, prep.accessToken, prep.epoch, { quiet });
      const state = await enqueueWrite(() => buildSnapshotInQueue());
      // Plain stateChanged when no longer unlocked (e.g. session_ended) so all open popups lock;
      // 'sync' source when still unlocked so a second tab filling a setup form is never disrupted.
      if (state.screen !== 'unlocked') {
        notifyStateChanged();
      } else if (!quiet || status === 'ok') {
        notifyStateChanged('sync', syncOriginId);
      }
      if (status === 'session_ended') {
        result = {
          ok: false,
          error: 'Your server ended the session.',
          errorCode: 'session_ended',
          state,
        };
      } else {
        result = { ok: true, state };
      }
      return result;
    } catch (err) {
      result = {
        ok: false,
        error: err instanceof Error ? err.message : 'Sync failed.',
      };
      throw err;
    } finally {
      if (prep.ownPromise) {
        if (activeSyncPromise?.promise === prep.ownPromise) {
          activeSyncPromise = null;
        }
        activeSyncHolder.release?.(result ?? { ok: false, error: 'Sync failed.' });
      }
    }
  }

  // Null when saved. If not, the reply holds what is really in force. Only inside enqueueWrite!
  async function savePrefs(prefs: StoredPrefs): Promise<BgResponse | null> {
    try {
      await saveLocal({ [LOCAL_PREFS]: prefs }, false);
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
        | { status: 'ok'; sessionGen: number; lockWipeGen: number; syncKey: string; userKey: UnwrappedUserKey; account: StoredAccount; epoch: number }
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
            account: loc.account!,
            epoch: loc.epoch,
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
        const rawCache = raw[LOCAL_SYNC_CACHE] as StoredSyncCache | undefined;
        const ahead = rawCache ? await readAhead(ext).catch(() => null) : null;
        const cache = rawCache ? (layOver(rawCache, ahead, snapshot.account, snapshot.epoch) ?? rawCache) : undefined;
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

      case 'connect': {
        const res = await trackSignIn(req.signInId, () => handleConnect(req));
        if (res.ok) {
          inlineNotify?.();
          autoSaveNotify?.();
        }
        return res;
      }

      case 'unlock': {
        const res = await trackSignIn(req.signInId, () => handleUnlock(req));
        if (res.ok) {
          inlineNotify?.();
          autoSaveNotify?.();
        }
        return res;
      }

      case 'unlockWithPin': {
        const res = await trackSignIn(req.signInId, () => handleUnlockWithPin(req));
        if (res.ok) {
          inlineNotify?.();
          autoSaveNotify?.();
        }
        return res;
      }

      case 'setPin':
        return handleSetPin(req);

      case 'removePin':
        return handleRemovePin(req);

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
          await clearSessionRaw(true);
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
        return handleSync(req.syncOriginId, { ifStaleMs: req.ifStaleMs });

      case 'setStayDuration':
        if (!isStayDuration(req.stayDuration)) {
          return { ok: false, error: 'Choose a valid auto-lock duration.' };
        }
        if (
          req.stayDuration === 'custom' &&
          !isValidCustomLockMinutes(req.customLockMinutes)
        ) {
          return {
            ok: false,
            error: `Enter a whole number of minutes between ${CUSTOM_LOCK_MIN_MINUTES} and ${CUSTOM_LOCK_MAX_MINUTES}.`,
          };
        }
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
            customLockMinutes: session.customLockMinutes ?? loc.prefs.customLockMinutes,
            storedLockReason: loc.lockReason,
          });
          if (resolved.expiredNow && resolved.lockReason) {
            const cleared = await lockWithReasonInQueue(resolved.lockReason);
            if (!cleared) return { ok: false, error: SESSION_CLEAR_ERROR };
            return { ok: true, state: await buildSnapshotInQueue() };
          }
          const nextCustomMinutes =
            req.stayDuration === 'custom'
              ? (req.customLockMinutes as number)
              : loc.prefs.customLockMinutes;
          const nextLockAt = computeLockAt(
            req.stayDuration,
            undefined,
            nextCustomMinutes,
          );
          const apply = async () => {
            if (resolved.state !== 'unlocked' || !session.userKey) return;
            await writeSessionRaw(
              session.userKey,
              session.accessToken,
              req.stayDuration,
              nextLockAt,
              nextCustomMinutes,
            );
          };
          // Locking sooner never waits for the disk, while keeping the displayed stayDuration equal
          // to what is saved on disk until savePrefs succeeds.
          const keptStay = session.stayDuration ?? loc.prefs.stayDuration;
          const keptCustom = session.customLockMinutes ?? loc.prefs.customLockMinutes;
          const sooner = nextLockAt !== null && nextLockAt < (session.lockAt ?? Infinity);
          if (sooner && resolved.state === 'unlocked' && session.userKey) {
            await writeSessionRaw(session.userKey, session.accessToken, keptStay, nextLockAt, keptCustom);
          }
          const nextPrefs: StoredPrefs = {
            ...loc.prefs,
            stayDuration: req.stayDuration,
            ...(isValidCustomLockMinutes(nextCustomMinutes)
              ? { customLockMinutes: nextCustomMinutes }
              : {}),
          };
          const failed = await savePrefs(nextPrefs);
          if (failed) {
            if (!failed.ok && sooner && resolved.state === 'unlocked' && session.userKey) {
              return {
                ...failed,
                error: `${failed.error} This unlock will still lock sooner; your saved setting didn’t change.`,
              };
            }
            return failed;
          }
          await apply();
          return { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'setIdleLock':
        if (
          req.minutes !== undefined &&
          !isValidCustomLockMinutes(req.minutes)
        ) {
          return {
            ok: false,
            error: `Enter a whole number of minutes between ${CUSTOM_LOCK_MIN_MINUTES} and ${CUSTOM_LOCK_MAX_MINUTES}.`,
          };
        }
        return enqueueWrite(async () => {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          const nextMinutes = clampLockMinutes(
            req.minutes ?? loc.prefs.idleLockMinutes,
            DEFAULT_IDLE_LOCK_MINUTES,
          );
          if (req.enabled) {
            if (!(await hasIdlePermission())) {
              return {
                ok: false,
                error: 'Idle detection permission is required to lock when idle.',
              };
            }
          }
          const nextPrefs: StoredPrefs = {
            ...loc.prefs,
            idleLockEnabled: Boolean(req.enabled),
            idleLockMinutes: nextMinutes,
          };
          const failed = await savePrefs(nextPrefs);
          if (failed) return failed;
          await syncIdleWatcher(nextPrefs);
          return { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'setContextMenus':
        return enqueueWrite(async () => {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          if (req.enabled && !(await menus.hasPermission())) {
            return {
              ok: false,
              error: 'Context menu permission is required to enable right-click actions.',
            };
          }
          const nextPrefs: StoredPrefs = {
            ...loc.prefs,
            contextMenusEnabled: Boolean(req.enabled),
          };
          const failed = await savePrefs(nextPrefs);
          if (failed) return failed;
          const state = await buildSnapshotInQueue();
          await menus.sync({
            enabled: Boolean(nextPrefs.contextMenusEnabled),
            unlocked: state.screen === 'unlocked',
          });
          return { ok: true, state };
        });

      case 'setClipboardSettings': {
        const nextClearRaw = req.clipboardClear;
        if (
          nextClearRaw !== undefined &&
          nextClearRaw !== 'off' &&
          nextClearRaw !== '30s' &&
          nextClearRaw !== '60s' &&
          nextClearRaw !== '120s'
        ) {
          return { ok: false, error: 'Choose a valid clipboard clear timer.' };
        }
        return enqueueWrite(async () => {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          const nextClear: ClipboardClearSetting =
            nextClearRaw !== undefined
              ? nextClearRaw
              : parseClipboardClearSetting(loc.prefs.clipboardClear);
          const nextPrefs: StoredPrefs = {
            ...loc.prefs,
            ...(req.autoCopyTotp !== undefined ? { autoCopyTotp: Boolean(req.autoCopyTotp) } : {}),
            clipboardClear: nextClear,
          };
          const failed = await savePrefs(nextPrefs);
          if (failed) return failed;
          if (nextClear === 'off') {
            await clipboard.cancelClear();
          }
          return { ok: true, state: await buildSnapshotInQueue() };
        });
      }

      case 'scheduleClipboardClear':
        return enqueueWrite(async () => {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          const secs = clipboardClearSeconds(parseClipboardClearSetting(loc.prefs.clipboardClear));
          if (secs > 0) {
            await clipboard.scheduleClear(secs);
          }
          return { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'setTheme':
        return enqueueWrite(async () => {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          const failed = await savePrefs({ ...loc.prefs, theme: req.theme });
          return failed ?? { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'setSortMode':
        return enqueueWrite(async () => {
          const nextMode =
            req.sortMode === 'site' || req.sortMode === 'recent' || req.sortMode === 'used'
              ? req.sortMode
              : 'name';
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          const failed = await savePrefs({ ...loc.prefs, sortMode: nextMode });
          return failed ?? { ok: true, state: await buildSnapshotInQueue() };
        });

      case 'signOut':
        try {
          await readUnsaved().catch(() => null);
        } finally {
          highestEpoch++;
          await clearClipboardIfArmedAsync?.();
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
          await clearClipboardIfArmedAsync?.();
          await clearSessionRaw();
        }
        return enqueueWrite(resetLocalInQueue);
    }
  }

  async function handleAlarm(alarmName: string): Promise<void> {
    if (alarmName === ALARM_CLIPBOARD_CLEAR) {
      await clipboard.handleAlarm(alarmName);
      return;
    }
    if (alarmName === ALARM_AUTOSAVE_SWEEP) {
      await autoSave.sweepExpired();
      return;
    }
    if (alarmName === ALARM_AUTO_SYNC) {
      const canRun = await enqueueWrite(async () => {
        if (coreIndex.isClearBlocked()) return false;
        const session = await readSessionRaw().catch(() => null);
        if (!session?.userKey) {
          await ext.alarms.clear(ALARM_AUTO_SYNC).catch(() => {});
          return false;
        }
        let loc;
        try { loc = await readLocalOrLockExpired(session); } catch {
          return false;
        }
        const resolved = resolveSessionStatus({
          hasAccount: Boolean(loc.account),
          hasSessionKey: Boolean(session.userKey),
          lockAt: session.lockAt,
          stayDuration: session.stayDuration ?? loc.prefs.stayDuration,
          customLockMinutes: session.customLockMinutes ?? loc.prefs.customLockMinutes,
          storedLockReason: loc.lockReason,
          now: nowFn(),
        });
        if (resolved.expiredNow && resolved.lockReason) {
          await lockWithReasonInQueue(resolved.lockReason);
          return false;
        }
        if (!loc.account || resolved.state !== 'unlocked') {
          await ext.alarms.clear(ALARM_AUTO_SYNC).catch(() => {});
          return false;
        }
        return true;
      });
      if (!canRun) return;
      await handleSync(undefined, { quiet: true });
      return;
    }
    if (alarmName !== ALARM_AUTOLOCK) return;
    await enqueueWrite(async () => {
      const session = await readSessionRaw().catch(() => ({
        userKey: null,
        accessToken: null,
        lockAt: null,
        stayDuration: null,
        customLockMinutes: null,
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
        customLockMinutes: session.customLockMinutes ?? loc.prefs.customLockMinutes,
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

  async function loadUnlockedItemInQueue(itemId: string, opts?: { allowNonLogin?: boolean }): Promise<ItemLookupResult> {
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
        if (!opts?.allowNonLogin && cipher.type !== 1) return { status: 'not_login' };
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
        if (!repromptGranted) {
          detail = {
            ...detail,
            username: '',
            notes: '',
            uris: [],
            omittedUriCount: 0,
            fields: [],
            passwordRevisionDate: null,
          };
        }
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

        if (needsViewPassword && !snap.protection.viewPassword) {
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

  /**
   * `allow` opens Copy and Show for this login for a minute. Fill and Save never ask for that.
   * `itemId` null: no login to look up, as for a draft of one that is gone.
   */
  async function verifyMasterPassword(
    itemId: string | null,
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
      let snap: UnlockedItemSnapshot | OpenSession;
      let isOpen: () => boolean;
      if (itemId === null) {
        const session = await openSaveSession();
        if (!session) return { ok: false, reason: 'locked', error: 'Vault is locked.' };
        snap = session;
        isOpen = () => isSessionOpen(session);
      } else {
        const lookup = await loadUnlockedItemInQueue(itemId, { allowNonLogin: true });
        if (lookup.status !== 'ok') return itemLookupError(lookup);
        const item = lookup.snap;
        snap = item;
        isOpen = () => isItemSnapshotValid(item);
      }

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
        if (!isOpen()) {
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
        if (resolved.state !== 'unlocked' || !isOpen()) {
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
        if (allow && itemId !== null) repromptAllowance = {
          itemId,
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

  const { connect: handleFillPort, fillFromInline } = createFillHandler<UnlockedItemSnapshot>({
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
    onFilled: (info) => {
      void autoSave.recordFill(info).catch(() => {});
      void maybeAutoCopyTotpAfterFill(info.itemId).catch(() => {});
    },
  });

  type OpenSession = SaveSession & { sessionGen: number; lockWipeGen: number; lockAt: number | null };

  const isSessionOpen = (s: OpenSession) =>
    !coreIndex.isClearBlocked() &&
    sessionGen === s.sessionGen &&
    coreIndex.getLockWipeGen() === s.lockWipeGen &&
    !isSessionExpired(s.lockAt, nowFn());

  async function openSaveSession(): Promise<OpenSession | null> {
    return enqueueWrite(async () => {
      if (coreIndex.isClearBlocked()) return null;
      const lockWipeGen = coreIndex.getLockWipeGen();
      const { userKey, accessToken, lockAt, stayDuration } = await readSessionRaw();
      const loc = await readLocalOrLockExpired({ userKey, lockAt, stayDuration }, { skipSyncCache: true });
      if (!userKey || !loc.account || loc.signingOut) return null;
      const s = {
        userKey,
        accessToken,
        lockAt,
        account: loc.account,
        epoch: loc.epoch,
        sessionGen,
        lockWipeGen,
        stamp: `${sessionGen}:${lockWipeGen}`,
      };
      return isSessionOpen(s) ? s : null;
    }).catch(() => null);
  }

  const inSaveSession = <T>(s: OpenSession, fn: () => Promise<T>): Promise<T | null> =>
    enqueueWrite(async () => (isSessionOpen(s) && (await readEpochRaw()) === s.epoch ? fn() : null));

  const saver = createSaver<OpenSession>({
    ext,
    fetch: fetchImpl,
    now: nowFn,
    openSession: openSaveSession,
    isOpen: isSessionOpen,
    queue: enqueueWrite,
    inSession: inSaveSession,
    async renew() {
      await handleSync();
      return openSaveSession();
    },
    async cachedItem(id) {
      const found = await loadUnlockedItemInQueue(id);
      return found.status === 'ok' ? { ok: true, item: found.snap.cipher } : itemLookupError(found);
    },
    storeItem: (s, item, savedAt) =>
      inSaveSession(s, async () => {
        const { syncCache, account } = await readLocalAndRecoverRaw(s.userKey, { skipAhead: true });
        if (account?.deviceId !== s.account.deviceId) return null;
        // Before the first sync there is no copy to put it in. A sync that wrote the copy since then knows better.
        const next = syncCache && syncCache.syncedAt <= savedAt ? withItem(syncCache.ciphers as RawCipher[], item) : null;
        let copy: 'ok' | 'behind' = syncCache ? 'ok' : 'behind';
        if (syncCache && next) {
          const nextSeq = syncStampSeq + 1;
          try {
            await saveLocal({
              [LOCAL_SYNC_CACHE]: { ...syncCache, ciphers: next },
              [LOCAL_SYNC_STAMP]: `${syncCache.syncedAt}:${nextSeq}:${item.revisionDate}`,
            });
          } catch {
            copy = 'behind';
          }
        }
        const ahead = copy === 'ok' ? null : { deviceId: s.account.deviceId, epoch: s.epoch, savedAt, item };
        await setAhead(ext, item.id, ahead).catch(() => {});
        if (next || !syncCache) {
          recentSaves.set(item.id, { deviceId: s.account.deviceId, seq: ++saveSeq, savedAt, item: item as RawCipher });
        }
        if (next) {
          syncStampSeq++;
          closeShared();
          coreIndex.invalidateIndex();
          notifyStateChanged('sync');
        }
        return copy;
      }),
    hasPasswordAllowance: (id) => hasValidRepromptAllowance(id, sessionGen, coreIndex.getLockWipeGen()),
    verifyPassword: async (masterPassword, itemId) => {
      const res = await verifyMasterPassword(null, masterPassword, false);
      if (res.ok && itemId) {
        const lookup = await loadUnlockedItemInQueue(itemId);
        if (lookup.status === 'ok') {
          repromptAllowance = {
            itemId,
            expiresAt: res.expiresAt ?? nowFn() + repromptTtlMs,
            sessionGen: lookup.snap.sessionGen,
            lockWipeGen: lookup.snap.lockWipeGen,
          };
        }
      }
      return res;
    },
    async syncBlock() {
      if (keyRotationWarning) return 'keys_changed';
      const data = await ext.storage.session.get([SESSION_NOTE, SESSION_SYNC_STOPPED]);
      const note = data[SESSION_NOTE] as ServerNote | null | undefined;
      return note?.kind === 'account' || data[SESSION_SYNC_STOPPED] === true ? 'sync_stopped' : null;
    },
    generate:
      opts?.generate ?? (async () => ({ ok: false, reason: 'core_failed', error: 'Generator failed' })),
    notify: () => notifyStateChanged('sync'),
  });

  const inline = createInlineHandler({
    ext,
    now: nowFn,
    async isUnlocked() {
      if (coreIndex.isClearBlocked()) return false;
      const s = await readSessionRaw().catch(() => null);
      if (!s?.userKey) return false;
      return !isSessionExpired(s.lockAt, nowFn());
    },
    getLockGen: () => `${sessionGen}:${coreIndex.getLockWipeGen()}`,
    matchPage: (pageUrl) => handleCoreQuery({ type: 'queryCore', pageUrl, pageOnly: true }),
    async listMenuItems(pageUrl) {
      const matched = await handleCoreQuery({ type: 'queryCore', pageUrl, pageOnly: true });
      if (!matched.coreAvailable || matched.matches.length === 0) return [];
      const st = await handleMessage({ type: 'getState' });
      if (!st.ok || st.state.screen !== 'unlocked') return null;
      const byId = new Map(st.state.items.map((item) => [item.id, item]));
      const out: Array<{
        itemId: string;
        name: string;
        usernameMasked: string;
        hasTotp?: boolean;
      }> = [];
      for (const m of matched.matches) {
        const item = byId.get(m.id);
        if (!item) continue;
        out.push({
          itemId: item.id,
          name: item.name,
          usernameMasked: maskUsername(item.username ?? ''),
          ...(item.hasTotp === true ? { hasTotp: true } : {}),
        });
      }
      return out;
    },
    fillItem: (tabId, expectedUrl, itemId) => fillFromInline(tabId, expectedUrl, itemId),
    async fillTotp(tabId, expectedUrl, itemId) {
      const cleanHttpUrl = (raw: string | undefined): string | null => {
        if (typeof raw !== 'string' || !parsePageUrl(raw)) return null;
        try {
          const u = new URL(raw);
          u.hash = '';
          return u.toString();
        } catch {
          return null;
        }
      };
      const cleanExpected = cleanHttpUrl(expectedUrl);
      if (!cleanExpected) return { kind: 'stop', code: 'blocked' };
      const tabMatchesExpected = async (): Promise<boolean> => {
        try {
          const tab = await ext.tabs?.get?.(tabId);
          return Boolean(tab && tab.active !== false && cleanHttpUrl(tab.url) === cleanExpected);
        } catch {
          return false;
        }
      };
      if (!(await tabMatchesExpected())) return { kind: 'stop', code: 'changed' };

      const found = await loadUnlockedItemInQueue(itemId);
      if (found.status !== 'ok') {
        if (found.status === 'locked') return { kind: 'stop', code: 'locked' };
        if (found.status === 'not_found' || found.status === 'not_login') {
          return { kind: 'stop', code: 'changed' };
        }
        return { kind: 'stop', code: 'blocked' };
      }
      const { snap } = found;
      if (
        snap.protection.reprompt &&
        !hasValidRepromptAllowance(itemId, snap.sessionGen, snap.lockWipeGen)
      ) {
        return { kind: 'stop', code: 'reprompt' };
      }

      const matched = await handleCoreQuery({
        type: 'queryCore',
        pageUrl: cleanExpected,
        pageOnly: true,
      });
      if (!matched.coreAvailable) {
        return { kind: 'stop', code: matched.reason === 'locked' ? 'locked' : 'stale' };
      }
      if (!matched.matches.some((m) => m.id === itemId)) {
        return { kind: 'stop', code: 'changed' };
      }
      const snapState = checkItemSnapshot(snap);
      if (snapState !== 'ok') {
        return { kind: 'stop', code: snapState };
      }
      if (!ext.scripting?.executeScript) {
        return { kind: 'stop', code: 'unavailable' };
      }

      let abortCode: string | null = null;
      const checkLive = (): boolean => {
        const s = checkItemSnapshot(snap);
        if (s !== 'ok') {
          abortCode = s;
          return false;
        }
        if (
          snap.protection.reprompt &&
          !hasValidRepromptAllowance(itemId, snap.sessionGen, snap.lockWipeGen)
        ) {
          abortCode = 'reprompt';
          return false;
        }
        return true;
      };

      const res = await executeExplicitOtpFill(
        {
          isUnlocked: checkLive,
          async getTotpCode() {
            let rawTotp: string | null = null;
            if (snap.protection.isShared) {
              const shared = await getOrOpenShared(
                snap.profile,
                snap.userKey,
                snap.sharedCacheKey,
                snap.syncSeq,
                snap.sessionGen,
                snap.lockWipeGen,
              );
              if (!checkLive()) return null;
              if (shared === 'stale') {
                abortCode = 'stale';
                return null;
              }
              if (!shared) {
                abortCode = 'blocked';
                return null;
              }
              try {
                rawTotp = await shared.totpKey(snap.cipher);
              } catch {
                checkLive();
                if (!abortCode) abortCode = 'blocked';
                return null;
              }
            } else {
              try {
                rawTotp = await decryptLoginTotpKey(snap.cipher, snap.userKey);
              } catch {
                checkLive();
                if (!abortCode) abortCode = 'blocked';
                return null;
              }
            }
            if (!checkLive()) {
              rawTotp = null;
              return null;
            }
            if (!rawTotp) {
              abortCode = 'no_totp';
              return null;
            }
            const totpRes = await computeTotp(rawTotp, nowFn());
            rawTotp = null;
            if (!checkLive()) return null;
            if (!totpRes.ok) {
              abortCode = 'invalid_code';
              return null;
            }
            return totpRes.code;
          },
          async runInTab(targetTabId, args) {
            if (!checkLive()) return null;
            if (!(await tabMatchesExpected())) {
              abortCode = 'changed';
              return null;
            }
            if (!checkLive()) return null;
            let timer: ReturnType<typeof setTimeout> | undefined;
            const tooLate = new Promise<null>((resolve) => {
              timer = setTimeout(resolve, 3000, null);
            });
            try {
              const answer = ext.scripting!.executeScript({
                target: { tabId: targetTabId, allFrames: false },
                func: fillOtpPage,
                args: [args],
                world: 'ISOLATED',
                injectImmediately: true,
              });
              const results = await Promise.race([answer, tooLate]);
              return (results?.[0]?.result as OtpPageAnswer | null | undefined) ?? null;
            } catch {
              return null;
            } finally {
              clearTimeout(timer);
            }
          },
        },
        { tabId, itemId, explicitUserClick: true },
      );

      if (!res.ok) {
        return { kind: 'stop', code: abortCode ?? res.code };
      }
      return { kind: 'filled', code: 'totp_filled' };
    },
    async suggestPassword(tabId, expectedUrl, bounds) {
      const lenRes = computeSuggestLength(bounds.minLength, bounds.maxLength);
      if (!lenRes.ok) return lenRes;
      const gen = opts?.generate;
      if (!gen) return { ok: false, code: 'unavailable' };
      const generated = await gen({
        kind: 'random',
        length: lenRes.length,
        lower: true,
        caps: true,
        num: true,
        sym: true,
      });
      if (!generated.ok) return { ok: false, code: 'gen_failed' };
      const filled = await fillGeneratedPasswordInTab(ext, tabId, expectedUrl, generated.value);
      if (!filled.ok) return filled;
      return {
        ok: true,
        length: generated.value.length,
        strength: classifyPasswordStrength(generated.value.length),
        fillCount: filled.fillCount,
      };
    },
    registrableDomain: (host) => coreIndex.registrableDomain(host),
    onSettingsChanged: (settings) => {
      void autoSaveSyncEnabled?.(settings.enabled);
    },
  });
  inlineNotify = () => {
    void inline.notifyStateChanged().catch(() => {});
  };
  inlineReset = () => inline.reset();

  const autoSave = createAutoSaveHandler({
    ext,
    now: nowFn,
    async isUnlocked() {
      if (coreIndex.isClearBlocked()) return false;
      const s = await readSessionRaw().catch(() => null);
      if (!s?.userKey) return false;
      return !isSessionExpired(s.lockAt, nowFn());
    },
    async getSession() {
      const s = await openSaveSession();
      if (!s) return null;
      return {
        userKey: s.userKey,
        binding: {
          serverUrl: s.account.serverUrl,
          email: s.account.email,
          deviceId: s.account.deviceId,
        },
        stamp: s.stamp,
      };
    },
    registrableDomain: (host) => coreIndex.registrableDomain(host),
    async listTargetCandidates(pageUrl) {
      const matched = await handleCoreQuery({ type: 'queryCore', pageUrl, pageOnly: true });
      if (!matched.coreAvailable) return null;
      if (matched.matches.length === 0) return [];
      const st = await handleMessage({ type: 'getState' });
      if (!st.ok || st.state.screen !== 'unlocked') return null;
      const byId = new Map(st.state.items.map((item) => [item.id, item]));
      const out: AutoSaveTargetCandidate[] = [];
      for (const m of matched.matches) {
        const summary = byId.get(m.id);
        if (!summary) continue;
        const found = await loadUnlockedItemInQueue(m.id);
        if (found.status !== 'ok') continue;
        const { snap } = found;
        out.push({
          id: m.id,
          username: summary.username ?? '',
          revisionDate: (snap.cipher as { revisionDate?: string | null }).revisionDate ?? null,
          isShared: snap.protection.isShared,
          deleted: Boolean(snap.cipher.deletedDate),
          viewPassword: snap.protection.viewPassword,
          reprompt: snap.protection.reprompt,
        });
      }
      return out;
    },
    hasNewLoginDraft: () => saver.hasNewLoginDraft(),
    async matchesItemPassword(itemId, submittedPassword) {
      const found = await loadUnlockedItemInQueue(itemId);
      if (found.status !== 'ok') return false;
      const stored = await decryptLoginSecret(found.snap.cipher, found.snap.userKey, {
        kind: 'password',
      }).catch(() => null);
      return stored !== null && stored === submittedPassword;
    },
    saveCreate: (changes) => saver.autoSaveCreate(changes),
    saveUpdate: (itemId, baseRevision, changes) => saver.autoSaveUpdate(itemId, baseRevision, changes),
  });
  autoSaveNotify = () => {
    void autoSave.notifyStateChanged().catch(() => {});
  };
  autoSaveReset = () => autoSave.reset();
  autoSaveSyncEnabled = async (enabled) => {
    await autoSave.syncScriptRegistration(enabled);
    await autoSave.notifyStateChanged();
  };

  const clipboard = createClipboardManager(ext, { now: nowFn });

  async function readClipboardPrefs(): Promise<{ autoCopyTotp: boolean; clearSeconds: number }> {
    try {
      const raw = await ext.storage.local.get(LOCAL_PREFS);
      const prefsRaw = raw[LOCAL_PREFS] as Partial<StoredPrefs> | undefined;
      return {
        autoCopyTotp: Boolean(prefsRaw?.autoCopyTotp),
        clearSeconds: clipboardClearSeconds(parseClipboardClearSetting(prefsRaw?.clipboardClear)),
      };
    } catch {
      return { autoCopyTotp: false, clearSeconds: 0 };
    }
  }

  async function writeSecretAndMaybeClear(value: string, isSecret: boolean): Promise<boolean> {
    const ok = await clipboard.write(value);
    if (ok && isSecret) {
      const { clearSeconds } = await readClipboardPrefs();
      if (clearSeconds > 0) await clipboard.scheduleClear(clearSeconds);
    }
    return ok;
  }

  async function maybeAutoCopyTotpAfterFill(itemId: string): Promise<boolean> {
    const { autoCopyTotp, clearSeconds } = await readClipboardPrefs();
    if (!autoCopyTotp) return false;
    const res = (await handleItemMessage({
      type: 'copyItemValue',
      itemId,
      target: { kind: 'totp' },
    })) as BgCopyValueResponse | undefined;
    if (!res || !res.ok) return false;
    const copied = await clipboard.write(res.value);
    if (copied && clearSeconds > 0) await clipboard.scheduleClear(clearSeconds);
    return copied;
  }

  async function isUnlockedForAction(): Promise<boolean> {
    try {
      const st = await handleMessage({ type: 'getState' });
      const open = Boolean(st.ok && st.state.screen === 'unlocked');
      unlockedFlag = open;
      return open;
    } catch {
      return false;
    }
  }

  async function resolveActiveTab(tab?: { id?: number; url?: string }) {
    if (tab?.id !== undefined && tab.url) return { id: tab.id, url: tab.url };
    const [active] = (await ext.tabs?.query({ active: true, lastFocusedWindow: true })) ?? [];
    return active?.id !== undefined && active.url ? { id: active.id, url: active.url } : null;
  }

  const ACTION_BADGE_DEFAULT_TITLE = 'notchkey';
  const ACTION_BADGE_CLEAR_MS = opts?.actionFeedbackMs ?? 3000;
  const ACTION_FEEDBACK: Record<
    Exclude<ActionOutcome, 'ok'>,
    { text: string; color: string; title: string }
  > = {
    locked: { text: 'LOCK', color: '#b42318', title: 'notchkey: Unlock vault first' },
    no_match: { text: '?', color: '#475467', title: 'notchkey: No login matches this page' },
    ambiguous: { text: '?', color: '#b54708', title: 'notchkey: Multiple logins match — open popup' },
    reprompt_required: { text: 'LOCK', color: '#b54708', title: 'notchkey: Master password required' },
    unsafe_page: { text: '!', color: '#b42318', title: 'notchkey: Unsafe HTTP page — open popup' },
    failed: { text: '!', color: '#b42318', title: 'notchkey: Action failed — open popup' },
  };
  const setFeedbackTimer =
    opts?.setActionFeedbackTimer ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
  const clearFeedbackTimer =
    opts?.clearActionFeedbackTimer ??
    ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));
  let actionFeedbackTimer: unknown = null;
  let actionFeedbackActive = false;

  function callActionApi(run: () => Promise<void> | void): void {
    try {
      const res = run();
      if (res && typeof res.catch === 'function') res.catch(() => {});
    } catch {
      // Ignore missing or failing toolbar action APIs.
    }
  }

  function applyActionBadge(text: string, title: string, color?: string): void {
    const action = ext.action;
    if (!action) return;
    if (typeof action.setBadgeText === 'function') {
      callActionApi(() => action.setBadgeText!({ text }));
    }
    if (color && typeof action.setBadgeBackgroundColor === 'function') {
      callActionApi(() => action.setBadgeBackgroundColor!({ color }));
    }
    if (typeof action.setTitle === 'function') {
      callActionApi(() => action.setTitle!({ title }));
    }
  }

  function clearActionFeedback(): void {
    if (actionFeedbackTimer !== null) {
      clearFeedbackTimer(actionFeedbackTimer);
      actionFeedbackTimer = null;
    }
    if (!actionFeedbackActive) return;
    actionFeedbackActive = false;
    applyActionBadge('', ACTION_BADGE_DEFAULT_TITLE);
  }

  function showActionFeedback(outcome: ActionOutcome): void {
    clearActionFeedback();
    if (outcome === 'ok') return;
    const spec = ACTION_FEEDBACK[outcome];
    actionFeedbackActive = true;
    applyActionBadge(spec.text, spec.title, spec.color);
    actionFeedbackTimer = setFeedbackTimer(() => {
      actionFeedbackTimer = null;
      actionFeedbackActive = false;
      applyActionBadge('', ACTION_BADGE_DEFAULT_TITLE);
    }, ACTION_BADGE_CLEAR_MS);
  }

  function finishAction(outcome: ActionOutcome): ActionOutcome {
    if (outcome === 'ok') clearActionFeedback();
    else showActionFeedback(outcome);
    return outcome;
  }

  clearActionFeedbackNow = clearActionFeedback;

  async function fillActiveTabAction(tab?: { id?: number; url?: string }): Promise<ActionOutcome> {
    clearActionFeedback();
    if (!(await isUnlockedForAction())) return finishAction('locked');
    const target = await resolveActiveTab(tab);
    const parsed = target ? parsePageUrl(target.url) : null;
    if (!target || !parsed) return finishAction('failed');
    const matched = await handleCoreQuery({ type: 'queryCore', pageUrl: target.url, pageOnly: true });
    if (!matched.coreAvailable) {
      return finishAction(matched.reason === 'locked' ? 'locked' : 'failed');
    }
    if (matched.matches.length === 0) return finishAction('no_match');
    const first = matched.matches[0]!;
    const second = matched.matches[1];
    if (second && first.siteStrength <= second.siteStrength) return finishAction('ambiguous');
    const res = await fillFromInline(target.id, target.url, first.id);
    if (res.kind === 'filled' || res.kind === 'userStep' || res.kind === 'passStep') return 'ok';
    if (res.code === 'locked') return finishAction('locked');
    if (res.code === 'reprompt') return finishAction('reprompt_required');
    if (res.code === 'tohttp' || (res.code === 'confirm_in_popup' && parsed.scheme === 1)) {
      return finishAction('unsafe_page');
    }
    return finishAction('failed');
  }

  async function copyFromActiveTabAction(
    tab: { id?: number; url?: string } | undefined,
    kind: MenuCopyKind,
  ): Promise<ActionOutcome> {
    clearActionFeedback();
    if (!(await isUnlockedForAction())) return finishAction('locked');
    const target = await resolveActiveTab(tab);
    if (!target || !parsePageUrl(target.url)) return finishAction('failed');
    const matched = await handleCoreQuery({ type: 'queryCore', pageUrl: target.url, pageOnly: true });
    if (!matched.coreAvailable) {
      return finishAction(matched.reason === 'locked' ? 'locked' : 'failed');
    }
    if (matched.matches.length === 0) return finishAction('no_match');
    const first = matched.matches[0]!;
    const second = matched.matches[1];
    if (second && first.siteStrength <= second.siteStrength) return finishAction('ambiguous');
    const res = (await handleItemMessage({
      type: 'copyItemValue',
      itemId: first.id,
      target: { kind },
    })) as BgCopyValueResponse | undefined;
    if (!res || !res.ok) {
      if (res?.reason === 'locked') return finishAction('locked');
      if (res?.reason === 'reprompt_required') return finishAction('reprompt_required');
      return finishAction('failed');
    }
    return (await writeSecretAndMaybeClear(res.value, kind !== 'username'))
      ? 'ok'
      : finishAction('failed');
  }

  async function generateAndCopyAction(): Promise<ActionOutcome> {
    clearActionFeedback();
    if (!(await isUnlockedForAction())) return finishAction('locked');
    const gen = opts?.generate;
    if (!gen) return finishAction('failed');
    const generated = await gen({
      kind: 'random',
      length: 20,
      lower: true,
      caps: true,
      num: true,
      sym: true,
    });
    if (!generated.ok) return finishAction('failed');
    return (await writeSecretAndMaybeClear(generated.value, true))
      ? 'ok'
      : finishAction('failed');
  }

  const menus = createMenusManager(ext, {
    isUnlocked: () => isUnlockedForAction(),
    onPermissionRemoved: async () => {
      await enqueueWrite(async () => {
        try {
          const s = await readSessionRaw();
          const loc = await readLocalAndRecoverRaw(s.userKey);
          if (!loc.prefs.contextMenusEnabled) return;
          await savePrefs({ ...loc.prefs, contextMenusEnabled: false });
        } catch {
          // Best-effort cleanup when contextMenus permission is revoked.
        }
      });
    },
    onLocked: () => showActionFeedback('locked'),
    fillActiveTab: (tab) => fillActiveTabAction(tab),
    copyFromActiveTab: (tab, kind) => copyFromActiveTabAction(tab, kind),
    generateAndCopy: () => generateAndCopyAction(),
  });

  const commands = createCommandsManager(ext, {
    isUnlocked: () => isUnlockedForAction(),
    onFailure: (reason) => showActionFeedback(reason),
    lockVault: () => handleMessage({ type: 'lock' }),
    autofillActiveTab: () => fillActiveTabAction(),
    copyActiveTabTotp: () => copyFromActiveTabAction(undefined, 'totp'),
    generateAndCopy: () => generateAndCopyAction(),
  });

  async function syncMenus(unlockedOverride?: boolean): Promise<boolean> {
    if (unlockedOverride === false) {
      unlockedFlag = false;
      await menus.removeAll();
      return false;
    }
    try {
      const s = await readSessionRaw();
      const raw = await ext.storage.local.get([LOCAL_ACCOUNT, LOCAL_PREFS, LOCAL_LOCK_REASON]);
      const prefsRaw = raw[LOCAL_PREFS] as Partial<StoredPrefs> | undefined;
      const resolved = resolveSessionStatus({
        hasAccount: Boolean(raw[LOCAL_ACCOUNT]),
        hasSessionKey: Boolean(s.userKey),
        lockAt: s.lockAt,
        stayDuration: s.stayDuration ?? prefsRaw?.stayDuration ?? '12h',
        customLockMinutes: s.customLockMinutes ?? prefsRaw?.customLockMinutes,
        storedLockReason: (raw[LOCAL_LOCK_REASON] as LockReason | undefined) ?? null,
      });
      const isUnlockedNow =
        unlockedOverride !== undefined ? unlockedOverride : resolved.state === 'unlocked';
      unlockedFlag = isUnlockedNow;
      return await menus.sync({
        enabled: Boolean(prefsRaw?.contextMenusEnabled),
        unlocked: isUnlockedNow,
      });
    } catch {
      await menus.removeAll();
      return false;
    }
  }

  syncMenusNow = (unlockedOverride) => {
    void syncMenus(unlockedOverride).catch(() => {});
  };
  clearClipboardIfArmedNow = () => {
    void clipboard.clearIfArmed().catch(() => {});
  };
  clearClipboardIfArmedAsync = async () => {
    try {
      await clipboard.clearIfArmed();
    } catch {
      // Best-effort clipboard clear before session wipe.
    }
  };

  // Wave 3/4/5 background controllers (strictly fail-closed when locked; zero secret leaks).
  const ALIAS_KEY_PURPOSE = 'notchkey:alias-api-key:v1';
  const VALID_ALIAS_PROVIDERS = new Set<AliasProvider>(['simplelogin', 'addyio', 'relay']);
  const MAX_ICON_B64_LEN = 2 * 1024 * 1024;

  const toolStoragePort = {
    get: (key: string) => ext.storage.local.get(key),
    set: (items: Record<string, unknown>) => ext.storage.local.set(items),
    remove: (key: string) => ext.storage.local.remove(key),
  };

  interface ToolSession {
    userKey: UnwrappedUserKey;
    binding: TokenBinding;
    ciphers: RawCipher[];
  }

  async function openToolSession(): Promise<ToolSession | null> {
    if (coreIndex.isClearBlocked()) return null;
    try {
      const s = await readSessionRaw();
      const loc = await readLocalOrLockExpired(s);
      if (!s.userKey || !loc.account || loc.signingOut) return null;
      const resolved = resolveSessionStatus({
        hasAccount: Boolean(loc.account),
        hasSessionKey: Boolean(s.userKey),
        lockAt: s.lockAt,
        stayDuration: s.stayDuration ?? loc.prefs.stayDuration,
        customLockMinutes: s.customLockMinutes ?? loc.prefs.customLockMinutes,
        storedLockReason: loc.lockReason,
        now: nowFn(),
      });
      if (resolved.state !== 'unlocked') return null;
      return {
        userKey: s.userKey,
        binding: {
          serverUrl: loc.account.serverUrl,
          email: loc.account.email,
          deviceId: loc.account.deviceId,
        },
        ciphers: (loc.syncCache?.ciphers ?? []) as RawCipher[],
      };
    } catch {
      return null;
    }
  }

  async function readAliasKeyMap(): Promise<Partial<Record<AliasProvider, string>>> {
    try {
      const raw = (await ext.storage.local.get(LOCAL_ALIAS_KEYS))[LOCAL_ALIAS_KEYS];
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
      const out: Partial<Record<AliasProvider, string>> = {};
      for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
        if (VALID_ALIAS_PROVIDERS.has(k as AliasProvider) && typeof v === 'string' && v.length > 0) {
          out[k as AliasProvider] = v;
        }
      }
      return out;
    } catch {
      return {};
    }
  }

  async function requireExportReprompt(
    session: ToolSession,
    masterPassword: string | undefined,
  ): Promise<{ ok: true } | { ok: false; reason: string; error: string }> {
    const needsReprompt = session.ciphers.some((cipher) => {
      if (!cipher || cipher.deletedDate || isSharedCipher(cipher)) return false;
      const prot = checkCipherProtection(cipher);
      return !prot.ok || prot.reprompt;
    });
    if (!needsReprompt) return { ok: true };
    if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
      return {
        ok: false,
        reason: 'reprompt_required',
        error: 'Enter your master password to export protected items.',
      };
    }
    const verified = await verifyMasterPassword(null, masterPassword, false);
    if (!verified.ok) {
      return { ok: false, reason: verified.reason, error: verified.error };
    }
    if (!(await openToolSession())) {
      return { ok: false, reason: 'locked', error: 'Vault is locked.' };
    }
    return { ok: true };
  }

  async function decryptPersonalLoginsForTools(session: ToolSession): Promise<
    Array<{
      cipher: RawCipher;
      health: HealthLoginEntry;
      hygiene: HygieneLoginCipher;
      exportRow: PlaintextCsvExportRow;
    }>
  > {
    const out: Array<{
      cipher: RawCipher;
      health: HealthLoginEntry;
      hygiene: HygieneLoginCipher;
      exportRow: PlaintextCsvExportRow;
    }> = [];
    for (const cipher of session.ciphers) {
      if (!cipher || cipher.type !== 1 || cipher.deletedDate || isSharedCipher(cipher)) continue;
      if (typeof cipher.data === 'string' || !cipher.id) continue;
      try {
        const [row] = await decryptVaultForCore([cipher], session.userKey, session.userKey.version);
        if (!row || row.failed) continue;
        const password = await decryptLoginSecret(cipher, session.userKey, { kind: 'password' }).catch(() => null);
        const notes = await decryptLoginCopyValue(cipher, session.userKey, { kind: 'notes' }, session.userKey.version).catch(() => null);
        const totp = await decryptLoginTotpKey(cipher, session.userKey).catch(() => null);
        const uris = row.uris.map((u) => u.uri);
        const revisionDate =
          (cipher as { revisionDate?: string | null }).revisionDate ?? null;
        const passwordRevisionDate =
          cipher.login?.passwordRevisionDate ?? cipher.passwordRevisionDate ?? null;
        const rawFido = Array.isArray(cipher.login?.fido2Credentials)
          ? (cipher.login!.fido2Credentials as Array<Record<string, unknown>>)
          : undefined;
        const rawAttachments = Array.isArray((cipher as { attachments?: unknown }).attachments)
          ? ((cipher as { attachments?: Array<Record<string, unknown>> }).attachments)
          : undefined;
        const archivedDate = (cipher as { archivedDate?: string | null }).archivedDate ?? null;
        out.push({
          cipher,
          health: {
            id: cipher.id,
            password,
            username: row.username,
            uris,
            passwordRevisionDate,
            revisionDate,
            hasTotp: Boolean(totp),
          },
          hygiene: {
            id: cipher.id,
            name: row.name,
            username: row.username,
            password,
            uris: row.uris.map((u) => ({ uri: u.uri, match: u.match })),
            totp,
            notes,
            fido2Credentials: rawFido,
            attachments: rawAttachments,
            archivedDate,
            deletedDate: cipher.deletedDate ?? null,
          },
          exportRow: {
            favorite: Boolean(cipher.favorite),
            name: row.name,
            notes: notes ?? '',
            uris,
            username: row.username,
            password: password ?? '',
            totp: totp ?? '',
          },
        });
      } catch {
        // Skip unreadable individual cipher without crashing or leaking ciphertext.
      }
    }
    return out;
  }

  const healthController = createHealthController({
    now: nowFn,
    fetch: fetchImpl,
    getEntries: async () => {
      const liveSession = await openToolSession();
      if (!liveSession) return [];
      const rows = await decryptPersonalLoginsForTools(liveSession);
      return rows.map((r) => r.health);
    },
  });

  const aliasController = createAliasController({
    fetch: fetchImpl,
    sealApiKey: async (provider, apiKey) => {
      const liveSession = await openToolSession();
      if (!liveSession) throw new AliasControllerError('api_key_missing');
      const box = await sealForDevice(
        `${ALIAS_KEY_PURPOSE}:${provider}`,
        apiKey,
        liveSession.userKey,
        liveSession.binding,
      );
      const map = await readAliasKeyMap();
      map[provider] = box;
      await ext.storage.local.set({ [LOCAL_ALIAS_KEYS]: map });
    },
    openApiKey: async (provider) => {
      const liveSession = await openToolSession();
      if (!liveSession) return null;
      const map = await readAliasKeyMap();
      const box = map[provider];
      if (!box) return null;
      return openForDevice(
        `${ALIAS_KEY_PURPOSE}:${provider}`,
        box,
        liveSession.userKey,
        liveSession.binding,
      );
    },
    deleteApiKey: async (provider) => {
      const map = await readAliasKeyMap();
      if (!(provider in map)) return;
      delete map[provider];
      if (Object.keys(map).length === 0) {
        await ext.storage.local.remove(LOCAL_ALIAS_KEYS);
      } else {
        await ext.storage.local.set({ [LOCAL_ALIAS_KEYS]: map });
      }
    },
  });

  const defaultCreateImportFolder: NonNullable<ImportExportControllerDeps['createFolder']> = async (
    name,
  ) => {
    const res = await vaultOpsController.createFolder(name);
    if (!res.ok) throw new Error(res.code);
    return { id: res.folder.id };
  };

  const defaultCreateImportItem: NonNullable<ImportExportControllerDeps['createItem']> = async (
    item,
    folderId,
  ) => {
    const startSessionGen = sessionGen;
    const startLockWipeGen = coreIndex.getLockWipeGen();
    const stillOpen = () =>
      !coreIndex.isClearBlocked() &&
      sessionGen === startSessionGen &&
      coreIndex.getLockWipeGen() === startLockWipeGen;
    const live = await openVaultOpsSession();
    if (!live || !stillOpen()) throw new Error('locked');
    const itemKey = randomBytes(64);
    try {
      const wrappedKey =
        live.userKey.version === 2
          ? `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey, live.userKey.rawKey))}`
          : await encryptV1(itemKey, live.userKey.rawKey);
      const encOpt = async (val: string | null | undefined) =>
        val ? encryptV1(utf8ToBytes(val), itemKey) : null;
      const uris: Array<{ uri: string; match: null }> = [];
      for (const rawUri of item.uris ?? []) {
        if (typeof rawUri === 'string' && rawUri.trim().length > 0) {
          uris.push({ uri: await encryptV1(utf8ToBytes(rawUri.trim()), itemKey), match: null });
        }
      }
      const body = {
        type: 1,
        folderId: folderId ?? null,
        favorite: Boolean(item.favorite),
        reprompt: 0,
        key: wrappedKey,
        name: await encryptV1(utf8ToBytes(item.name || 'Imported login'), itemKey),
        notes: await encOpt(item.notes),
        login: {
          username: await encOpt(item.username),
          password: await encOpt(item.password),
          totp: await encOpt(item.totp),
          uris,
        },
      };
      if (!stillOpen()) throw new Error('locked');
      const res = await apiSendCipher(
        live.serverUrl,
        live.accessToken,
        null,
        JSON.stringify(body),
        vaultOpsFetch,
      );
      if (!stillOpen()) throw new Error('locked');
      if (res.status < 200 || res.status >= 300 || res.refusal !== null || !res.id) {
        throw new Error('create_failed');
      }
      return { id: res.id };
    } finally {
      itemKey.fill(0);
    }
  };

  const defaultSaveMergedCipher: HygieneControllerDeps['saveMergedCipher'] = async (
    keepId,
    merged,
  ) => {
    const startSessionGen = sessionGen;
    const startLockWipeGen = coreIndex.getLockWipeGen();
    const stillOpen = () =>
      !coreIndex.isClearBlocked() &&
      sessionGen === startSessionGen &&
      coreIndex.getLockWipeGen() === startLockWipeGen;
    const live = await openVaultOpsSession();
    if (!live || !stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
    try {
      const raw = await apiFetchCipher(live.serverUrl, live.accessToken, keepId, vaultOpsFetch);
      if (!raw || !stillOpen()) return { ok: false as const, error: 'Could not save merged item.' };
      if (isSharedCipher(raw as unknown as RawCipher) || typeof raw.data === 'string' || raw.type !== 1) {
        return { ok: false as const, error: 'Unsupported item format.' };
      }
      let itemKey: Uint8Array;
      let ownsItemKey = false;
      if (typeof raw.key === 'string' && raw.key.length > 0) {
        itemKey = await unwrapCipherKey(raw.key, live.userKey);
        ownsItemKey = true;
      } else if (live.userKey.version === 1) {
        itemKey = live.userKey.rawKey;
      } else {
        return { ok: false as const, error: 'Unsupported item format.' };
      }
      try {
        const encOpt = async (val: string | null | undefined) =>
          val ? encryptV1(utf8ToBytes(val), itemKey) : null;
        const patched = structuredClone(raw) as Record<string, unknown>;
        const rawLogin =
          patched.login && typeof patched.login === 'object' && !Array.isArray(patched.login)
            ? (patched.login as Record<string, unknown>)
            : {};
        if (merged.name !== undefined) {
          patched.name = await encryptV1(utf8ToBytes(merged.name), itemKey);
        }
        if (merged.notes !== undefined) {
          patched.notes = await encOpt(merged.notes);
        }
        if (merged.username !== undefined) rawLogin.username = await encOpt(merged.username);
        if (merged.password !== undefined) rawLogin.password = await encOpt(merged.password);
        if (merged.totp !== undefined) rawLogin.totp = await encOpt(merged.totp);
        if (Array.isArray(merged.uris)) {
          const nextUris: Array<{ uri: string; match: number | null }> = [];
          for (const entry of merged.uris) {
            if (!entry || typeof entry.uri !== 'string' || entry.uri.trim().length === 0) continue;
            nextUris.push({
              uri: await encryptV1(utf8ToBytes(entry.uri), itemKey),
              match: typeof entry.match === 'number' && Number.isInteger(entry.match) ? entry.match : null,
            });
          }
          rawLogin.uris = nextUris;
        }
        if (Array.isArray(merged.fido2Credentials)) {
          rawLogin.fido2Credentials = structuredClone(merged.fido2Credentials);
        }
        patched.login = rawLogin;
        if (!stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
        const res = await apiSendCipher(
          live.serverUrl,
          live.accessToken,
          keepId,
          JSON.stringify(patched),
          vaultOpsFetch,
        );
        if (!stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
        if (res.status < 200 || res.status >= 300 || res.refusal !== null) {
          return { ok: false as const, error: 'Could not save merged item.' };
        }
        if (await openToolSession()) {
          await handleSync().catch(() => {});
        }
        return { ok: true as const };
      } finally {
        if (ownsItemKey) itemKey.fill(0);
      }
    } catch {
      return { ok: false as const, error: 'Could not save merged item.' };
    }
  };

  const defaultTrashCipher: HygieneControllerDeps['trashCipher'] = async (itemId) => {
    const res = await vaultOpsController.trashCipher(itemId);
    return res.ok
      ? { ok: true as const }
      : { ok: false as const, error: VAULT_OPS_ERROR_MESSAGES[res.code] ?? 'Could not trash item.' };
  };

  const importExportController = createImportExportController({
    now: nowFn,
    createFolder: opts?.createImportFolder ?? defaultCreateImportFolder,
    createItem: opts?.createImportItem ?? defaultCreateImportItem,
  });

  const hygieneController = createHygieneController({
    storage: toolStoragePort,
    seal: {
      seal: async (purpose, plaintext) => {
        const liveSession = await openToolSession();
        if (!liveSession) throw new Error('locked');
        return sealForDevice(purpose, plaintext, liveSession.userKey, liveSession.binding);
      },
      open: async (purpose, box) => {
        const liveSession = await openToolSession();
        if (!liveSession) throw new Error('locked');
        return openForDevice(purpose, box, liveSession.userKey, liveSession.binding);
      },
    },
    saveMergedCipher: opts?.saveMergedCipher ?? defaultSaveMergedCipher,
    trashCipher: opts?.trashCipher ?? defaultTrashCipher,
  });

  const iconsController = createCustomIconsController({
    storage: toolStoragePort,
    now: nowFn,
  });

  resetToolsMemoryNow = () => {
    healthController.reset();
    aliasController.reset();
  };
  wipeToolsStorageNow = () => {
    void ext.storage.local.remove(LOCAL_ALIAS_KEYS).catch(() => {});
    void hygieneController.reset().catch(() => {});
    void iconsController.wipeAll().catch(() => {});
  };

  async function handleToolMessage(req: BgToolRequest): Promise<BgToolResponse> {
    const session = await openToolSession();
    if (!session) {
      return { ok: false, reason: 'locked', error: 'Vault is locked.' };
    }
    switch (req.type) {
        case 'healthAudit': {
          const audit = await healthController.runLocalAudit({
            minLength: req.minLength,
            oldAfterDays: req.oldAfterDays,
          });
          return { ok: true, audit };
        }
        case 'healthHibpCheck': {
          try {
            const hibp = await healthController.runHibpCheck({
              confirmedNetworkOptIn: req.confirmedNetworkOptIn,
              timeoutMs: req.timeoutMs,
            });
            return { ok: true, hibp };
          } catch (err) {
            if (err instanceof HealthControllerError) {
              return { ok: false, reason: err.code, error: 'Network opt-in is required for HIBP check.' };
            }
            return { ok: false, reason: 'health_failed', error: 'Could not run breach check.' };
          }
        }
        case 'aliasGenerateLocal': {
          try {
            const alias =
              req.mode === 'plus'
                ? aliasController.generatePlus(req.baseEmail, req.label)
                : req.mode === 'catchAll'
                  ? aliasController.generateCatchAll(req.domain, req.prefix)
                  : aliasController.generateWords(req.domain, req.words);
            return { ok: true, alias };
          } catch (err) {
            if (err instanceof AliasError) {
              return { ok: false, reason: err.code, error: err.message };
            }
            return { ok: false, reason: 'alias_failed', error: 'Could not generate alias.' };
          }
        }
        case 'aliasSaveApiKey': {
          if (!VALID_ALIAS_PROVIDERS.has(req.provider)) {
            return { ok: false, reason: 'invalid_provider', error: 'Unsupported alias provider.' };
          }
          try {
            await aliasController.saveApiKey(req.provider, req.apiKey);
            return { ok: true, removed: false };
          } catch (err) {
            if (err instanceof AliasControllerError) {
              return { ok: false, reason: err.code, error: 'Provide a valid API key.' };
            }
            return { ok: false, reason: 'storage_failed', error: 'Could not save alias API key.' };
          }
        }
        case 'aliasRemoveApiKey': {
          if (!VALID_ALIAS_PROVIDERS.has(req.provider)) {
            return { ok: false, reason: 'invalid_provider', error: 'Unsupported alias provider.' };
          }
          await aliasController.removeApiKey(req.provider);
          return { ok: true, removed: true };
        }
        case 'aliasListProviders': {
          const map = await readAliasKeyMap();
          return {
            ok: true,
            configured: {
              simplelogin: Boolean(map.simplelogin),
              addyio: Boolean(map.addyio),
              relay: Boolean(map.relay),
            },
          };
        }
        case 'aliasCreateProvider': {
          if (!VALID_ALIAS_PROVIDERS.has(req.provider)) {
            return { ok: false, reason: 'invalid_provider', error: 'Unsupported alias provider.' };
          }
          try {
            const created = await aliasController.createProviderAlias({
              provider: req.provider,
              confirmedNetworkOptIn: req.confirmedNetworkOptIn,
              baseUrl: req.baseUrl,
              note: req.note,
              domain: req.domain,
              timeoutMs: req.timeoutMs,
            });
            return { ok: true, provider: created.provider, alias: created.alias };
          } catch (err) {
            if (err instanceof AliasControllerError) {
              return { ok: false, reason: err.code, error: 'Could not create provider alias.' };
            }
            return { ok: false, reason: 'alias_failed', error: 'Could not create provider alias.' };
          }
        }
        case 'exportEncryptedJson': {
          try {
            const gate = await requireExportReprompt(session, req.masterPassword);
            if (!gate.ok) return gate;
            const decrypted = await decryptPersonalLoginsForTools(session);
            const exported = await importExportController.exportEncryptedJson({
              payload: { encrypted: false, items: decrypted.map((r) => r.hygiene) },
              password: req.password,
            });
            return { ok: true, serialized: exported.serialized, metadata: exported.metadata };
          } catch (err) {
            if (err instanceof ExportError) {
              return { ok: false, reason: err.code, error: err.message };
            }
            return { ok: false, reason: 'export_failed', error: 'Could not export encrypted vault.' };
          }
        }
        case 'exportPlaintextCsv': {
          try {
            const gate = await requireExportReprompt(session, req.masterPassword);
            if (!gate.ok) return gate;
            const decrypted = await decryptPersonalLoginsForTools(session);
            const csv = importExportController.exportPlaintextCsv({
              rows: decrypted.map((r) => r.exportRow),
              allowPlaintextCsv: req.allowPlaintextCsv,
            });
            return { ok: true, csv: csv.csv, formulaRiskCount: csv.formulaRiskCount };
          } catch (err) {
            if (err instanceof ExportError) {
              return { ok: false, reason: err.code, error: err.message };
            }
            return { ok: false, reason: 'export_failed', error: 'Could not export CSV.' };
          }
        }
        case 'importPreview': {
          try {
            const decrypted = await decryptPersonalLoginsForTools(session);
            const existingItems: ImportedLoginDraft[] = decrypted.map((r) => ({
              name: r.hygiene.name ?? '',
              username: r.hygiene.username ?? '',
              password: r.hygiene.password ?? '',
              uris: r.exportRow.uris ? [...r.exportRow.uris] : [],
              notes: r.hygiene.notes ?? '',
              totp: r.hygiene.totp ?? null,
              folder: null,
              favorite: Boolean(r.exportRow.favorite),
            }));
            const preview = importExportController.previewImport({
              format: req.format,
              raw: req.raw,
              existingItems,
            });
            return { ok: true, preview };
          } catch (err) {
            if (err instanceof ImportError) {
              return { ok: false, reason: err.code, error: err.message };
            }
            return { ok: false, reason: 'import_failed', error: 'Could not parse import file.' };
          }
        }
        case 'importCommit': {
          try {
            const decrypted = await decryptPersonalLoginsForTools(session);
            const existingItems: ImportedLoginDraft[] = decrypted.map((r) => ({
              name: r.hygiene.name ?? '',
              username: r.hygiene.username ?? '',
              password: r.hygiene.password ?? '',
              uris: r.exportRow.uris ? [...r.exportRow.uris] : [],
              notes: r.hygiene.notes ?? '',
              totp: r.hygiene.totp ?? null,
              folder: null,
              favorite: Boolean(r.exportRow.favorite),
            }));
            const preview = importExportController.previewImport({
              format: req.format,
              raw: req.raw,
              existingItems,
            });
            const result = await importExportController.commitImport({
              preview,
              includeDuplicates: req.includeDuplicates,
              concurrency: req.concurrency,
            });
            if (result.createdCount > 0 || result.folderCreatedCount > 0) {
              if (await openToolSession()) {
                await handleSync().catch(() => {});
              }
            }
            return { ok: true, result };
          } catch (err) {
            if (err instanceof ImportError) {
              return { ok: false, reason: err.code, error: err.message };
            }
            return { ok: false, reason: 'import_failed', error: 'Could not commit import.' };
          }
        }
        case 'hygieneScanDuplicates': {
          const decrypted = await decryptPersonalLoginsForTools(session);
          const groups = await hygieneController.scanDuplicates(decrypted.map((r) => r.hygiene));
          return { ok: true, groups };
        }
        case 'hygienePreviewMerge': {
          const decrypted = await decryptPersonalLoginsForTools(session);
          const byId = new Map(decrypted.map((r) => [r.hygiene.id, r.hygiene]));
          const primary = byId.get(req.keepId);
          if (!primary) {
            return { ok: false, reason: 'item_not_found', error: 'Primary login not found.' };
          }
          const duplicates: HygieneLoginCipher[] = [];
          for (const id of req.removeIds) {
            if (id === req.keepId) continue;
            const dup = byId.get(id);
            if (!dup) {
              return { ok: false, reason: 'item_not_found', error: 'Duplicate login not found.' };
            }
            duplicates.push(dup);
          }
          const mergePreview = hygieneController.previewMerge(primary, duplicates);
          return { ok: true, mergePreview };
        }
        case 'hygieneExecuteMerge': {
          const decrypted = await decryptPersonalLoginsForTools(session);
          const mergeResult = await hygieneController.executeMerge({
            confirmed: req.confirmed,
            keepId: req.keepId,
            removeIds: req.removeIds,
            items: decrypted.map((r) => r.hygiene),
          });
          if (!mergeResult.ok) {
            return {
              ok: false,
              reason: mergeResult.reason,
              error: 'Could not complete merge safely.',
            };
          }
          return { ok: true, mergeResult, conflicts: mergeResult.conflicts };
        }
        case 'hygieneListArchived': {
          const archivedIds = await hygieneController.listLocalArchivedIds();
          return { ok: true, archivedIds };
        }
        case 'hygieneSetArchived': {
          const res = await hygieneController.setLocalArchived(req.itemId, req.archived);
          if (!res.ok) {
            return { ok: false, reason: res.reason, error: 'Could not update archive status.' };
          }
          return { ok: true, archivedIds: res.ids };
        }
        case 'hygieneClassifyLogins': {
          const decrypted = await decryptPersonalLoginsForTools(session);
          const authKinds: Record<string, LoginAuthKind> = {};
          for (const row of decrypted) {
            authKinds[row.hygiene.id] = hygieneController.classifyLogin(row.hygiene);
          }
          return { ok: true, authKinds };
        }
        case 'iconSet': {
          if (typeof req.bytesB64 !== 'string' || req.bytesB64.length === 0 || req.bytesB64.length > MAX_ICON_B64_LEN) {
            return { ok: false, reason: 'invalid_icon', error: 'Invalid icon payload size.' };
          }
          let bytes: Uint8Array;
          try {
            bytes = base64ToBytes(req.bytesB64);
          } catch {
            return { ok: false, reason: 'invalid_icon', error: 'Invalid icon encoding.' };
          }
          const res = await iconsController.setIcon(req.itemId, bytes, req.mime);
          if (!res.ok) {
            return { ok: false, reason: res.reason, error: 'Icon rejected.' };
          }
          return { ok: true, record: res.record, evictedIds: res.evictedIds };
        }
        case 'iconGet': {
          const record = await iconsController.getIcon(req.itemId);
          return { ok: true, record };
        }
        case 'iconRemove': {
          const res = await iconsController.removeIcon(req.itemId);
          if (!res.ok) {
            return { ok: false, reason: res.reason, error: 'Could not remove icon.' };
          }
          return { ok: true, removed: res.removed };
        }
        case 'iconQuota': {
          const quota = await iconsController.getQuotaStatus();
          return { ok: true, quota };
        }
        case 'iconPruneOrphans': {
          const validIds = session.ciphers
            .filter((c) => c && !c.deletedDate && typeof c.id === 'string')
            .map((c) => c.id);
          const pruned = await iconsController.pruneOrphans(validIds);
          return { ok: true, removedIds: pruned.removedIds, remainingCount: pruned.remainingCount };
        }
    }
  }

  // Wave 3 vault-ops controller (strictly live session/org-key resolution per call;
  // zero shared mutable session closures; fail-closed when locked or unconfirmed).
  const VAULT_OPS_ERROR_MESSAGES: Record<VaultOpsErrorCode, string> = {
    locked: 'Vault is locked.',
    confirmation_required: 'Explicit confirmation is required for this action.',
    item_not_found: 'Item not found.',
    org_key_missing: 'Organization key is unavailable.',
    session_ended: 'Session ended. Please sign in again.',
    network_error: 'Could not reach the server.',
    server_error: 'Server error. Please try again.',
    save_refused: 'The server refused this change.',
    reprompt_required: 'Enter your master password.',
    conflict: 'This item was changed on another device. Synced the latest version — review and try again.',
    invalid_input: 'Invalid request.',
    invalid_folder_id: 'Invalid folder ID.',
    empty_name: 'Name is required.',
    name_too_long: 'Name is too long.',
    unsupported_key_version: 'Unsupported encryption key version.',
    invalid_field_type: 'Invalid custom field type.',
    invalid_boolean_value: 'Invalid boolean field value.',
    invalid_linked_id: 'Invalid linked field ID.',
    decrypt_failed: 'Could not decrypt item.',
    org_invalid_input: 'Invalid organization item request.',
    org_id_required: 'Organization ID is required.',
    org_key_invalid: 'Organization key is invalid.',
    org_collection_required: 'At least one collection is required.',
    org_collection_read_only: 'Collection is read-only.',
    org_not_login: 'Only login items are supported.',
    org_deleted: 'Item is in the trash.',
    org_cipher_read_only: 'This shared item is read-only.',
    org_password_hidden: 'Password changes are not allowed for this shared item.',
    org_no_name: 'Name is required.',
    org_protection_invalid: 'Item protection flags are invalid.',
    org_unknown_format: 'Unsupported item format.',
    org_unreadable: 'Could not decrypt organization item.',
  };

  const vaultOpsFail = (code: VaultOpsErrorCode): BgVaultOpsResponse => ({
    ok: false,
    code,
    error: VAULT_OPS_ERROR_MESSAGES[code] ?? 'Operation failed.',
  });

  async function openVaultOpsSession(): Promise<VaultOpsSession | null> {
    if (coreIndex.isClearBlocked()) return null;
    try {
      const s = await readSessionRaw();
      const loc = await readLocalOrLockExpired(s, { skipSyncCache: true });
      if (!s.userKey || !s.accessToken || !loc.account || loc.signingOut) return null;
      const resolved = resolveSessionStatus({
        hasAccount: Boolean(loc.account),
        hasSessionKey: Boolean(s.userKey),
        lockAt: s.lockAt,
        stayDuration: s.stayDuration ?? loc.prefs.stayDuration,
        customLockMinutes: s.customLockMinutes ?? loc.prefs.customLockMinutes,
        storedLockReason: loc.lockReason,
        now: nowFn(),
      });
      if (resolved.state !== 'unlocked') return null;
      return {
        serverUrl: loc.account.serverUrl,
        accessToken: s.accessToken,
        userKey: s.userKey,
      };
    } catch {
      return null;
    }
  }

  async function openOrgKeyFromProfile(organizationId: string): Promise<UnwrappedUserKey | null> {
    const startSessionGen = sessionGen;
    const startLockWipeGen = coreIndex.getLockWipeGen();
    const stillOpen = () =>
      !coreIndex.isClearBlocked() &&
      sessionGen === startSessionGen &&
      coreIndex.getLockWipeGen() === startLockWipeGen;
    if (!organizationId || !stillOpen()) return null;
    try {
      const s = await readSessionRaw();
      const loc = await readLocalOrLockExpired(s);
      if (!s.userKey || !loc.account || loc.signingOut || !stillOpen()) return null;
      const profile = loc.syncCache?.profile;
      if (!profile || !Array.isArray(profile.organizations)) return null;
      const entry = profile.organizations.find(
        (org) => org && org.id === organizationId && org.status === 2 && org.enabled === true,
      );
      if (!entry || typeof entry.key !== 'string' || typeof profile.privateKey !== 'string') {
        return null;
      }
      if (!/^4\.[A-Za-z0-9+/]{342}==$/.test(entry.key)) return null;

      let pkcs8: Uint8Array;
      if (profile.privateKey.startsWith('2.')) {
        pkcs8 = await decryptV1(profile.privateKey, s.userKey.rawKey);
      } else if (profile.privateKey.startsWith('7.')) {
        const raw = base64ToBytes(profile.privateKey.slice(2));
        const message = cborDecode(raw);
        const rawHeader = Array.isArray(message) ? message[0] : null;
        const header = rawHeader instanceof Uint8Array ? cborDecode(rawHeader) : null;
        if (!(header instanceof Map) || header.get(3) !== 284) return null;
        pkcs8 = await decryptV2(raw, s.userKey.rawKey);
      } else {
        return null;
      }
      const pkcs8Buf = toArrayBuffer(pkcs8);
      let privateKey: CryptoKey;
      try {
        privateKey = await crypto.subtle.importKey(
          'pkcs8',
          pkcs8Buf,
          { name: 'RSA-OAEP', hash: 'SHA-1' },
          false,
          ['decrypt'],
        );
        if ((privateKey.algorithm as RsaHashedKeyAlgorithm).modulusLength !== 2048) {
          return null;
        }
      } finally {
        pkcs8.fill(0);
        new Uint8Array(pkcs8Buf).fill(0);
      }
      if (!stillOpen()) return null;
      const rawKey = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'RSA-OAEP' },
          privateKey,
          toArrayBuffer(base64ToBytes(entry.key.slice(2))),
        ),
      );
      if (rawKey.length !== 64 || !stillOpen()) {
        rawKey.fill(0);
        return null;
      }
      return { version: 1, rawKey };
    } catch {
      return null;
    }
  }

  async function listOrgCollectionsFromCache(
    organizationId: string,
  ): Promise<readonly OrgCollectionAccess[]> {
    try {
      const s = await readSessionRaw();
      const loc = await readLocalOrLockExpired(s);
      if (!s.userKey || !loc.account || loc.signingOut) return [];
      const sanitized = sanitizeSyncCollections(
        (loc.syncCache as { collections?: unknown } | null)?.collections,
      );
      if (!sanitized) return [];
      return sanitized.filter((col) => col.organizationId === organizationId);
    } catch {
      return [];
    }
  }

  const vaultOpsFetch: typeof fetch = async (input, init) => {
    const live = await openVaultOpsSession();
    if (!live) throw new SessionEndedError('locked');
    return fetchImpl(input, init);
  };

  const hasItemRepromptAllowance = (itemId: string): boolean =>
    hasValidRepromptAllowance(itemId, sessionGen, coreIndex.getLockWipeGen());

  const vaultOpsController = createVaultOpsController({
    getSession: openVaultOpsSession,
    fetch: vaultOpsFetch,
    getOrgKey: openOrgKeyFromProfile,
    listOrgCollections: listOrgCollectionsFromCache,
    registrableDomain: (host) => coreIndex.registrableDomain(host),
    hasRepromptAllowance: hasItemRepromptAllowance,
    getCachedRevisionDate: async (itemId) => {
      const live = await openToolSession();
      const found = live?.ciphers.find((c) => c && c.id === itemId) as
        | { revisionDate?: unknown }
        | undefined;
      const rev = typeof found?.revisionDate === 'string' ? found.revisionDate.trim() : '';
      return rev.length > 0 ? rev : null;
    },
    syncAfterWrite: async () => {
      if (await openToolSession()) {
        await handleSync();
      }
    },
  });

  async function handleVaultOpsMessage(req: BgVaultOpsRequest): Promise<BgVaultOpsResponse> {
    const startSessionGen = sessionGen;
    const startLockWipeGen = coreIndex.getLockWipeGen();
    const liveSession = await openToolSession();
    if (!liveSession) {
      return vaultOpsFail('locked');
    }
    const lockedSinceStart = () =>
      coreIndex.isClearBlocked() ||
      sessionGen !== startSessionGen ||
      coreIndex.getLockWipeGen() !== startLockWipeGen;
    const mapOpsResult = <T extends object>(
      res: { ok: true } & T | { ok: false; code: VaultOpsErrorCode },
    ): BgVaultOpsResponse => {
      if (!res.ok) {
        return vaultOpsFail(lockedSinceStart() ? 'locked' : res.code);
      }
      if (lockedSinceStart()) {
        return vaultOpsFail('locked');
      }
      return res;
    };

    switch (req.type) {
      case 'vaultTrashCipher':
        if (typeof req.itemId !== 'string' || !req.itemId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(await vaultOpsController.trashCipher(req.itemId));
      case 'vaultRestoreCipher':
        if (typeof req.itemId !== 'string' || !req.itemId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(await vaultOpsController.restoreCipher(req.itemId));
      case 'vaultPermanentDeleteCipher':
        if (typeof req.itemId !== 'string' || !req.itemId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(
          await vaultOpsController.permanentDeleteCipher(req.itemId, {
            confirmed: req.confirmed === true,
          }),
        );
      case 'vaultListTrash': {
        try {
          const s = await readSessionRaw();
          const loc = await readLocalOrLockExpired(s);
          if (!s.userKey || !loc.account || loc.signingOut || lockedSinceStart()) {
            return vaultOpsFail('locked');
          }
          const rawCiphers = Array.isArray(loc.syncCache?.ciphers)
            ? (loc.syncCache!.ciphers as RawCipher[])
            : [];
          const trashed = rawCiphers.filter(
            (c) =>
              c &&
              typeof c === 'object' &&
              typeof c.id === 'string' &&
              c.id.length > 0 &&
              isTrashedCipher(c),
          );
          if (trashed.length === 0) return { ok: true, items: [] };

          const deletedById = new Map<string, string>();
          const personal: RawCipher[] = [];
          const sharedCiphers: RawCipher[] = [];
          for (const c of trashed) {
            deletedById.set(c.id!, c.deletedDate!.trim());
            const withoutDeleted = { ...c, deletedDate: null };
            if (isSharedCipher(c)) sharedCiphers.push(withoutDeleted);
            else personal.push(withoutDeleted);
          }

          const items: TrashedItemSummary[] = [];
          if (personal.length > 0) {
            const summaries = await decryptVaultItems(personal, s.userKey, s.userKey.version);
            for (const it of summaries) {
              const deletedDate = deletedById.get(it.id);
              if (!deletedDate) continue;
              items.push({
                id: it.id,
                type: it.type,
                name: it.name,
                username: it.username,
                host: it.host,
                deletedDate,
              });
            }
          }

          if (sharedCiphers.length > 0) {
            const expectedSyncSeq = syncStampSeq;
            const cacheKey = `${startSessionGen}:${startLockWipeGen}:${loc.syncCache?.syncedAt ?? 0}:${expectedSyncSeq}`;
            const shared = await getOrOpenShared(
              loc.syncCache?.profile,
              s.userKey,
              cacheKey,
              expectedSyncSeq,
              startSessionGen,
              startLockWipeGen,
            );
            if (lockedSinceStart()) return vaultOpsFail('locked');
            const orgNameById = new Map<string, string>();
            for (const org of loc.syncCache?.profile?.organizations ?? []) {
              if (org && typeof org.id === 'string' && typeof org.name === 'string') {
                orgNameById.set(org.id, org.name);
              }
            }
            const pushSharedFallback = (c: RawCipher) => {
              const deletedDate = deletedById.get(c.id!);
              if (!deletedDate) return;
              const orgName = c.organizationId ? (orgNameById.get(c.organizationId) ?? '') : '';
              items.push({
                id: c.id!,
                type: c.type ?? 1,
                name: 'Shared item',
                username: '',
                host: '',
                deletedDate,
                shared: true,
                locked: true,
                ...(orgName ? { organisation: orgName } : {}),
              });
            };
            if (shared && shared !== 'stale') {
              let sharedRows: VaultCoreItem[] | null = null;
              try {
                sharedRows = await shared.listForCore(sharedCiphers);
              } catch {
                sharedRows = null;
              }
              if (lockedSinceStart()) return vaultOpsFail('locked');
              if (!sharedRows) {
                for (const c of sharedCiphers) pushSharedFallback(c);
              } else {
                const sharedById = new Map<string, RawCipher>();
                for (const c of sharedCiphers) sharedById.set(c.id!, c);
                for (const row of sharedRows) {
                  const deletedDate = deletedById.get(row.id);
                  if (!deletedDate) continue;
                  const rawCipher = sharedById.get(row.id);
                  const orgInfo = rawCipher ? shared.organisationFor(rawCipher) : null;
                  const orgName = orgInfo?.name ?? '';
                  if (row.failed) {
                    const closedProblem = orgInfo !== null && orgInfo.problem !== null;
                    items.push({
                      id: row.id,
                      type: row.type,
                      name: closedProblem || !orgInfo ? 'Shared item' : row.name,
                      username: '',
                      host: '',
                      deletedDate,
                      shared: true,
                      ...(closedProblem || !orgInfo ? { locked: true } : {}),
                      ...(orgName ? { organisation: orgName } : {}),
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
                      deletedDate,
                      shared: true,
                      ...(orgName ? { organisation: orgName } : {}),
                    });
                  }
                }
              }
            } else {
              for (const c of sharedCiphers) pushSharedFallback(c);
            }
          }

          if (lockedSinceStart()) return vaultOpsFail('locked');
          items.sort((a, b) => {
            const ta = Date.parse(a.deletedDate);
            const tb = Date.parse(b.deletedDate);
            const va = Number.isFinite(ta) ? ta : 0;
            const vb = Number.isFinite(tb) ? tb : 0;
            if (vb !== va) return vb - va;
            const byName = a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });
            return byName !== 0 ? byName : a.id.localeCompare(b.id);
          });
          return { ok: true, items };
        } catch {
          return vaultOpsFail(lockedSinceStart() ? 'locked' : 'decrypt_failed');
        }
      }
      case 'vaultListFolders': {
        try {
          const s = await readSessionRaw();
          const loc = await readLocalOrLockExpired(s);
          if (!s.userKey || !loc.account || loc.signingOut || lockedSinceStart()) {
            return vaultOpsFail('locked');
          }
          const rawFolders = sanitizeSyncFolders(
            (loc.syncCache as { folders?: unknown } | null)?.folders,
          );
          if (!rawFolders) return { ok: true, folders: [] };
          const folders: Array<{ id: string; name: string }> = [];
          for (const folder of rawFolders) {
            try {
              const name = await decryptFolderName(folder.name, s.userKey);
              folders.push({ id: folder.id, name });
            } catch {
              // Skip unreadable individual folder without echoing ciphertext.
            }
          }
          if (lockedSinceStart()) return vaultOpsFail('locked');
          return { ok: true, folders };
        } catch {
          return vaultOpsFail(lockedSinceStart() ? 'locked' : 'decrypt_failed');
        }
      }
      case 'vaultCreateFolder':
        if (typeof req.name !== 'string') return vaultOpsFail('invalid_input');
        return mapOpsResult(await vaultOpsController.createFolder(req.name));
      case 'vaultRenameFolder':
        if (typeof req.folderId !== 'string' || !req.folderId.trim() || typeof req.name !== 'string') {
          return vaultOpsFail('invalid_input');
        }
        return mapOpsResult(await vaultOpsController.renameFolder(req.folderId, req.name));
      case 'vaultDeleteFolder':
        if (typeof req.folderId !== 'string' || !req.folderId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(
          await vaultOpsController.deleteFolder(req.folderId, {
            confirmed: req.confirmed === true,
          }),
        );
      case 'vaultSetCipherMeta':
        if (typeof req.itemId !== 'string' || !req.itemId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(
          await vaultOpsController.setCipherMeta(
            req.itemId,
            req.patch,
            req.expectedRevisionDate !== undefined
              ? { expectedRevisionDate: req.expectedRevisionDate }
              : undefined,
          ),
        );
      case 'vaultSaveCustomFields':
        if (typeof req.itemId !== 'string' || !req.itemId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(
          await vaultOpsController.saveCustomFields(req.itemId, req.fields, req.options),
        );
      case 'vaultMatchItemUris': {
        if (!Array.isArray(req.uris)) return vaultOpsFail('invalid_input');
        const res = vaultOpsController.matchItemUris(req.uris, req.pageUrl, req.equivDomains);
        if (lockedSinceStart()) return vaultOpsFail('locked');
        return { ok: true, matched: res.matched, results: res.results };
      }
      case 'vaultCreateOrgLogin':
        return mapOpsResult(await vaultOpsController.createOrgLogin(req.draft));
      case 'vaultEditOrgLogin':
        if (typeof req.itemId !== 'string' || !req.itemId.trim()) return vaultOpsFail('invalid_input');
        return mapOpsResult(
          await vaultOpsController.editOrgLogin(
            req.itemId,
            req.changes,
            req.expectedRevisionDate !== undefined
              ? { expectedRevisionDate: req.expectedRevisionDate }
              : undefined,
          ),
        );
    }
  }

  const saveItemsController = createSaveItemsController({
    getWriteSession: openVaultOpsSession,
    getReadSession: async () => {
      const live = await openToolSession();
      if (!live) return null;
      return {
        userKey: live.userKey,
        ciphers: live.ciphers as unknown as readonly Record<string, unknown>[],
      };
    },
    fetch: vaultOpsFetch,
    hasRepromptAllowance: hasItemRepromptAllowance,
    tabs: ext.tabs as SaveItemsTabsPort | undefined,
    scripting: ext.scripting as unknown as SaveItemsScriptingPort | undefined,
    syncAfterWrite: async () => {
      if (await openToolSession()) {
        await handleSync();
      }
    },
  });

  async function handleSaveItemsMessage(req: BgSaveItemsRequest): Promise<BgSaveItemsResponse> {
    const startSessionGen = sessionGen;
    const startLockWipeGen = coreIndex.getLockWipeGen();
    const lockedSinceStart = () =>
      coreIndex.isClearBlocked() ||
      sessionGen !== startSessionGen ||
      coreIndex.getLockWipeGen() !== startLockWipeGen;
    const live = await openToolSession();
    if (!live || lockedSinceStart()) {
      return { ok: false, code: 'locked', error: saveItemsErrorMessage('locked') };
    }
    const checkPost = (res: BgSaveItemsResponse): BgSaveItemsResponse =>
      lockedSinceStart()
        ? { ok: false, code: 'locked', error: saveItemsErrorMessage('locked') }
        : res;

    switch (req.type) {
      case 'vaultCreateItem':
        return checkPost(await saveItemsController.createItem(req.kind, req.draft));
      case 'vaultEditItem':
        return checkPost(
          await saveItemsController.editItem(
            req.itemId,
            req.kind,
            req.draft,
            req.expectedRevisionDate !== undefined
              ? { expectedRevisionDate: req.expectedRevisionDate }
              : undefined,
          ),
        );
      case 'fillCardItem':
        return checkPost(
          await saveItemsController.fillCardItem({
            itemId: req.itemId,
            tabId: req.tabId,
            expectedOrigin: req.expectedOrigin,
          }),
        );
      case 'fillIdentityItem':
        return checkPost(
          await saveItemsController.fillIdentityItem({
            itemId: req.itemId,
            tabId: req.tabId,
            expectedOrigin: req.expectedOrigin,
          }),
        );
    }
  }

  const PASSKEY_PROMPT_TIMEOUT_MS = 60_000;

  let pendingPasskeyPrompt: {
    prompt: BgPendingPasskeyPrompt;
    requestId?: string;
    tabId?: number;
    lockGen: string;
    expiresAt: number;
    badgeSet: boolean;
    badgeTabId?: number;
    timer: ReturnType<typeof setTimeout> | null;
    resolve: (decision: PasskeyUserDecision) => void;
  } | null = null;

  const clearPasskeyPromptSession = (): void => {
    void ext.storage.session.remove(SESSION_PASSKEY_PROMPT).catch(() => {});
  };

  const clearPasskeyBadge = (badgeTabId?: number): void => {
    try {
      const details = badgeTabId !== undefined ? { text: '', tabId: badgeTabId } : { text: '' };
      void Promise.resolve(ext.action?.setBadgeText?.(details)).catch(() => {});
    } catch {
      // Best effort.
    }
  };

  const settlePendingPasskeyPrompt = (
    decision: PasskeyUserDecision,
    opts?: { notify?: boolean },
  ): boolean => {
    const current = pendingPasskeyPrompt;
    if (!current) return false;
    pendingPasskeyPrompt = null;
    if (current.timer !== null) {
      clearTimeout(current.timer);
      current.timer = null;
    }
    if (current.badgeSet) {
      clearPasskeyBadge(current.badgeTabId);
    }
    clearPasskeyPromptSession();
    current.resolve(decision);
    if (opts?.notify !== false) notifyStateChanged();
    return true;
  };

  const cancelPendingPasskeyPrompt = (): void => {
    settlePendingPasskeyPrompt({ action: 'native' }, { notify: false });
  };
  passkeyCancelPendingNow = cancelPendingPasskeyPrompt;

  const setFallbackPasskeyBadge = (expectedPromptId: string, tabId?: number): void => {
    const current = pendingPasskeyPrompt;
    if (!current || current.prompt.promptId !== expectedPromptId) return;
    if (typeof ext.action?.setBadgeText !== 'function') return;
    current.badgeSet = true;
    current.badgeTabId = tabId;
    try {
      const details = tabId !== undefined ? { text: 'PK', tabId } : { text: 'PK' };
      void Promise.resolve(ext.action.setBadgeText(details)).catch(() => {});
    } catch {
      // Best effort.
    }
  };

  const showPasskeyPromptUi = (expectedPromptId: string, tabId?: number): void => {
    if (typeof ext.action?.openPopup === 'function') {
      try {
        void Promise.resolve(ext.action.openPopup()).then(undefined, () => {
          setFallbackPasskeyBadge(expectedPromptId, tabId);
        });
        return;
      } catch {
        // Fall through to action badge when openPopup throws synchronously.
      }
    }
    setFallbackPasskeyBadge(expectedPromptId, tabId);
  };

  ext.tabs?.onRemoved?.addListener((tabId) => {
    if (pendingPasskeyPrompt?.tabId === tabId) {
      settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
    }
  });

  ext.tabs?.onUpdated?.addListener((tabId, info) => {
    const current = pendingPasskeyPrompt;
    if (!current || current.tabId !== tabId) return;
    if (info.status === 'loading' && !info.url) {
      settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
      return;
    }
    if (typeof info.url === 'string') {
      try {
        if (new URL(info.url).origin !== current.prompt.origin) {
          settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
        }
      } catch {
        settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
      }
    }
  });

  async function encryptFido2Entry(
    record: Fido2CredentialRecord,
    itemKey: Uint8Array,
  ): Promise<Record<string, string | null>> {
    const encReq = (val: string) => encryptV1(utf8ToBytes(val), itemKey);
    const encOpt = async (val: string | null) =>
      val === null ? null : encryptV1(utf8ToBytes(val), itemKey);
    return {
      credentialId: await encReq(record.credentialId),
      keyType: await encReq(record.keyType),
      keyAlgorithm: await encReq(record.keyAlgorithm),
      keyCurve: await encReq(record.keyCurve),
      keyValue: await encReq(record.keyValue),
      rpId: await encReq(record.rpId),
      userHandle: await encOpt(record.userHandle),
      userName: await encOpt(record.userName),
      counter: await encReq(record.counter),
      rpName: await encOpt(record.rpName),
      userDisplayName: await encOpt(record.userDisplayName),
      discoverable: await encReq(record.discoverable),
      creationDate: record.creationDate,
    };
  }

  async function decryptFido2Entry(
    raw: Record<string, unknown>,
    itemKey: Uint8Array,
  ): Promise<Fido2CredentialRecord | null> {
    const decReq = async (val: unknown): Promise<string | null> => {
      if (typeof val !== 'string' || val.length === 0) return null;
      return decryptV1String(val, itemKey);
    };
    const decOpt = async (val: unknown): Promise<string | null> => {
      if (val === null || val === undefined) return null;
      if (typeof val !== 'string') return null;
      return decryptV1String(val, itemKey);
    };
    try {
      const [
        credentialId,
        keyType,
        keyAlgorithm,
        keyCurve,
        keyValue,
        rpId,
        userHandle,
        userName,
        counter,
        rpName,
        userDisplayName,
        discoverable,
      ] = await Promise.all([
        decReq(raw.credentialId),
        decReq(raw.keyType),
        decReq(raw.keyAlgorithm),
        decReq(raw.keyCurve),
        decReq(raw.keyValue),
        decReq(raw.rpId),
        decOpt(raw.userHandle),
        decOpt(raw.userName),
        decReq(raw.counter),
        decOpt(raw.rpName),
        decOpt(raw.userDisplayName),
        decReq(raw.discoverable),
      ]);
      const creationDate = typeof raw.creationDate === 'string' ? raw.creationDate : '';
      return parseFido2Credential({
        credentialId,
        keyType,
        keyAlgorithm,
        keyCurve,
        keyValue,
        rpId,
        userHandle,
        userName,
        counter,
        rpName,
        userDisplayName,
        discoverable,
        creationDate,
      });
    } catch {
      return null;
    }
  }

  const passkeyService = createPasskeyService({
    ext,
    now: nowFn,
    async isUnlocked() {
      if (coreIndex.isClearBlocked()) return false;
      const s = await readSessionRaw().catch(() => null);
      if (!s?.userKey) return false;
      return !isSessionExpired(s.lockAt, nowFn());
    },
    getLockGen: () => `${sessionGen}:${coreIndex.getLockWipeGen()}`,
    registrableDomain: (host) => coreIndex.registrableDomain(host) ?? null,
    onRequestCancelled({ requestId, tabId }) {
      const current = pendingPasskeyPrompt;
      if (!current) return;
      if (requestId && current.requestId === requestId) {
        settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
      } else if (!requestId && tabId !== undefined && current.tabId === tabId) {
        settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
      }
    },
    promptUser(req) {
      cancelPendingPasskeyPrompt();
      const promptId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : bytesToBase64(randomBytes(12));
      const createdAt = nowFn();
      const expiresAt = createdAt + PASSKEY_PROMPT_TIMEOUT_MS;
      const lockGen = `${sessionGen}:${coreIndex.getLockWipeGen()}`;
      const prompt: BgPendingPasskeyPrompt =
        req.op === 'create'
          ? {
              promptId,
              op: 'create',
              origin: req.origin,
              rpId: req.rpId,
              rpName: req.rpName,
              userName: req.userName,
              createdAt,
            }
          : {
              promptId,
              op: 'get',
              origin: req.origin,
              rpId: req.rpId,
              candidates: req.candidates,
              createdAt,
            };
      return new Promise<PasskeyUserDecision>((resolve) => {
        const timer = setTimeout(() => {
          if (pendingPasskeyPrompt?.prompt.promptId === promptId) {
            settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
          }
        }, PASSKEY_PROMPT_TIMEOUT_MS);
        pendingPasskeyPrompt = {
          prompt,
          requestId: req.requestId,
          tabId: req.tabId,
          lockGen,
          expiresAt,
          badgeSet: false,
          timer,
          resolve,
        };
        void ext.storage.session
          .set({
            [SESSION_PASSKEY_PROMPT]: {
              promptId,
              op: req.op,
              rpId: req.rpId,
              origin: req.origin,
              ...(req.requestId ? { requestId: req.requestId } : {}),
              ...(req.tabId !== undefined ? { tabId: req.tabId } : {}),
              lockGen,
              expiresAt,
            },
          })
          .catch(() => {});
        showPasskeyPromptUi(promptId, req.tabId);
        notifyStateChanged();
      });
    },
    async listStoredCredentials() {
      const startSessionGen = sessionGen;
      const startLockWipeGen = coreIndex.getLockWipeGen();
      const stillOpen = () =>
        !coreIndex.isClearBlocked() &&
        sessionGen === startSessionGen &&
        coreIndex.getLockWipeGen() === startLockWipeGen;
      const live = await openVaultOpsSession();
      if (!live || !stillOpen()) return [];
      const localData = await ext.storage.local.get(LOCAL_SYNC_CACHE).catch(() => null);
      if (!stillOpen()) return [];
      const cache = localData?.[LOCAL_SYNC_CACHE] as { ciphers?: unknown } | undefined;
      const ciphers = Array.isArray(cache?.ciphers) ? (cache.ciphers as RawCipher[]) : [];
      const archivedIds = new Set(await hygieneController.listLocalArchivedIds().catch(() => []));
      if (!stillOpen()) return [];
      const out: StoredPasskeyItem[] = [];
      for (const cipher of ciphers) {
        if (!stillOpen()) return [];
        if (!cipher || typeof cipher !== 'object' || typeof cipher.id !== 'string') continue;
        if (cipher.type !== 1 || isSharedCipher(cipher)) continue;
        if (cipher.deletedDate) continue;
        const archivedDate = (cipher as { archivedDate?: string | null }).archivedDate ?? null;
        if (archivedDate || archivedIds.has(cipher.id)) continue;
        const rawFido = cipher.login?.fido2Credentials;
        if (!Array.isArray(rawFido) || rawFido.length === 0) continue;
        let itemKey: Uint8Array;
        let ownsItemKey = false;
        try {
          if (typeof cipher.key === 'string' && cipher.key.length > 0) {
            itemKey = await unwrapCipherKey(cipher.key, live.userKey);
            ownsItemKey = true;
          } else if (live.userKey.version === 1) {
            itemKey = live.userKey.rawKey;
          } else {
            continue;
          }
          const [row] = await decryptVaultForCore([cipher], live.userKey, live.userKey.version).catch(
            () => [],
          );
          const itemName = row && !row.failed ? row.name : '';
          for (const entry of rawFido) {
            if (!stillOpen()) return [];
            if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
            const parsed = await decryptFido2Entry(entry as Record<string, unknown>, itemKey);
            if (!parsed) continue;
            out.push({
              cipherId: cipher.id,
              name: itemName,
              record: parsed,
              deletedDate: cipher.deletedDate ?? null,
              archivedDate,
            });
          }
        } catch {
          continue;
        } finally {
          if (ownsItemKey) itemKey!.fill(0);
        }
      }
      return stillOpen() ? out : [];
    },
    async saveCreatedCredential(input) {
      const startSessionGen = sessionGen;
      const startLockWipeGen = coreIndex.getLockWipeGen();
      const stillOpen = () =>
        !coreIndex.isClearBlocked() &&
        sessionGen === startSessionGen &&
        coreIndex.getLockWipeGen() === startLockWipeGen;
      const live = await openVaultOpsSession();
      if (!live || !stillOpen()) return { ok: false as const, error: 'Vault is locked.' };

      if (input.cipherId) {
        try {
          const raw = await apiFetchCipher(
            live.serverUrl,
            live.accessToken,
            input.cipherId,
            vaultOpsFetch,
          );
          if (!raw || !stillOpen()) return { ok: false as const, error: 'Could not save passkey.' };
          if (isSharedCipher(raw as unknown as RawCipher) || raw.type !== 1) {
            return { ok: false as const, error: 'Could not save passkey.' };
          }
          let itemKey: Uint8Array;
          let ownsItemKey = false;
          if (typeof raw.key === 'string' && raw.key.length > 0) {
            itemKey = await unwrapCipherKey(raw.key, live.userKey);
            ownsItemKey = true;
          } else if (live.userKey.version === 1) {
            itemKey = live.userKey.rawKey;
          } else {
            return { ok: false as const, error: 'Could not save passkey.' };
          }
          try {
            const patched = structuredClone(raw) as Record<string, unknown>;
            const rawLogin =
              patched.login && typeof patched.login === 'object' && !Array.isArray(patched.login)
                ? (patched.login as Record<string, unknown>)
                : {};
            const existingFido = Array.isArray(rawLogin.fido2Credentials)
              ? [...(rawLogin.fido2Credentials as unknown[])]
              : [];
            const encEntry = await encryptFido2Entry(input.record, itemKey);
            rawLogin.fido2Credentials = [...existingFido, encEntry];
            patched.login = rawLogin;
            if (!stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
            const res = await apiSendCipher(
              live.serverUrl,
              live.accessToken,
              input.cipherId,
              JSON.stringify(patched),
              vaultOpsFetch,
            );
            if (!stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
            if (res.status < 200 || res.status >= 300 || res.refusal !== null) {
              return { ok: false as const, error: 'Could not save passkey.' };
            }
            if (await openToolSession()) {
              await handleSync().catch(() => {});
            }
            return { ok: true as const, cipherId: res.id ?? input.cipherId };
          } finally {
            if (ownsItemKey) itemKey.fill(0);
          }
        } catch {
          return { ok: false as const, error: 'Could not save passkey.' };
        }
      }

      const itemKey = randomBytes(64);
      try {
        const wrappedKey =
          live.userKey.version === 2
            ? `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey, live.userKey.rawKey))}`
            : await encryptV1(itemKey, live.userKey.rawKey);
        const encEntry = await encryptFido2Entry(input.record, itemKey);
        const body = {
          type: 1,
          folderId: null,
          favorite: false,
          reprompt: 0,
          key: wrappedKey,
          name: await encryptV1(utf8ToBytes(input.rpName || input.rpId), itemKey),
          login: {
            username: input.record.userName
              ? await encryptV1(utf8ToBytes(input.record.userName), itemKey)
              : null,
            password: null,
            uris: [{ uri: await encryptV1(utf8ToBytes(input.origin), itemKey), match: null }],
            fido2Credentials: [encEntry],
          },
        };
        if (!stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
        const res = await apiSendCipher(
          live.serverUrl,
          live.accessToken,
          null,
          JSON.stringify(body),
          vaultOpsFetch,
        );
        if (!stillOpen()) return { ok: false as const, error: 'Vault is locked.' };
        if (res.status < 200 || res.status >= 300 || res.refusal !== null || !res.id) {
          return { ok: false as const, error: 'Could not save passkey.' };
        }
        if (await openToolSession()) {
          await handleSync().catch(() => {});
        }
        return { ok: true as const, cipherId: res.id };
      } catch {
        return { ok: false as const, error: 'Could not save passkey.' };
      } finally {
        itemKey.fill(0);
      }
    },
    async updateCredentialCounter(input) {
      if (!/^\d+$/.test(input.nextCounter)) return;
      const targetCounter = BigInt(input.nextCounter);
      const startSessionGen = sessionGen;
      const startLockWipeGen = coreIndex.getLockWipeGen();
      const stillOpen = () =>
        !coreIndex.isClearBlocked() &&
        sessionGen === startSessionGen &&
        coreIndex.getLockWipeGen() === startLockWipeGen;
      const live = await openVaultOpsSession();
      const saveSession = live && stillOpen() ? await openSaveSession() : null;
      if (!live || !saveSession || !saveSession.accessToken || !stillOpen()) return;

      const isFullCipherForId = (obj: unknown): obj is RawCipher => {
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
        const rec = obj as Record<string, unknown>;
        return (
          rec.id === input.cipherId &&
          rec.type === 1 &&
          typeof rec.revisionDate === 'string' &&
          Number.isFinite(Date.parse(rec.revisionDate)) &&
          Boolean(rec.login) &&
          typeof rec.login === 'object' &&
          !Array.isArray(rec.login) &&
          Array.isArray((rec.login as Record<string, unknown>).fido2Credentials)
        );
      };

      const unwrapItemKey = async (
        cipher: Record<string, unknown>,
      ): Promise<{ itemKey: Uint8Array; owns: boolean } | null> => {
        if (typeof cipher.key === 'string' && cipher.key.length > 0) {
          return { itemKey: await unwrapCipherKey(cipher.key, live.userKey), owns: true };
        }
        return live.userKey.version === 1 ? { itemKey: live.userKey.rawKey, owns: false } : null;
      };

      const readEntryCounter = async (
        cipher: Record<string, unknown>,
        itemKey: Uint8Array,
      ): Promise<{ index: number; counter: bigint | null } | null> => {
        const login =
          cipher.login && typeof cipher.login === 'object' && !Array.isArray(cipher.login)
            ? (cipher.login as Record<string, unknown>)
            : null;
        if (!login || !Array.isArray(login.fido2Credentials)) return null;
        for (let i = 0; i < login.fido2Credentials.length; i++) {
          const entry = login.fido2Credentials[i];
          if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
          const parsed = await decryptFido2Entry(entry as Record<string, unknown>, itemKey);
          if (!parsed || parsed.credentialId !== input.credentialId) continue;
          return {
            index: i,
            counter: /^\d+$/.test(parsed.counter) ? BigInt(parsed.counter) : null,
          };
        }
        return null;
      };

      const writeCounterToCache = async (opts: {
        fullCipher: RawCipher | null;
        rawKey: unknown;
        itemKey: Uint8Array | null;
        encryptedCounter: string | null;
        startedAt: number;
      }) => {
        await inSaveSession(saveSession, async () => {
          const { syncCache, account } = await readLocalAndRecoverRaw(saveSession.userKey, {
            skipAhead: true,
          });
          if (account?.deviceId !== saveSession.account.deviceId || !syncCache) return;
          if (!Array.isArray(syncCache.ciphers) || syncCache.syncedAt > opts.startedAt) return;
          const ciphers = syncCache.ciphers as RawCipher[];
          let next: RawCipher[] | null = null;
          let stampRev = '';
          let fullApplied = false;

          if (opts.fullCipher) {
            next = withItem(ciphers, opts.fullCipher);
            if (next) {
              stampRev = String(
                (opts.fullCipher as { revisionDate?: string }).revisionDate ?? '',
              );
              fullApplied = true;
            }
          }

          if (!next && opts.encryptedCounter !== null && opts.itemKey) {
            const idx = ciphers.findIndex((c) => c?.id === input.cipherId);
            if (idx >= 0) {
              const existing = ciphers[idx] as unknown as Record<string, unknown>;
              if ((existing.key ?? null) === (opts.rawKey ?? null) && existing.type === 1) {
                const cloned = structuredClone(existing);
                const matchInCache = await readEntryCounter(cloned, opts.itemKey);
                if (
                  matchInCache &&
                  (matchInCache.counter === null || matchInCache.counter < targetCounter)
                ) {
                  const creds = (cloned.login as Record<string, unknown>).fido2Credentials as Array<
                    Record<string, unknown>
                  >;
                  creds[matchInCache.index]!.counter = opts.encryptedCounter;
                  next = ciphers.map((c, i) => (i === idx ? (cloned as unknown as RawCipher) : c));
                  stampRev = typeof cloned.revisionDate === 'string' ? cloned.revisionDate : '';
                }
              }
            }
          }

          if (!next) return;
          const nextSeq = syncStampSeq + 1;
          await saveLocal({
            [LOCAL_SYNC_CACHE]: { ...syncCache, ciphers: next },
            [LOCAL_SYNC_STAMP]: `${syncCache.syncedAt}:${nextSeq}:${stampRev}`,
          });
          if (fullApplied && opts.fullCipher) {
            recentSaves.set(input.cipherId, {
              deviceId: saveSession.account.deviceId,
              seq: ++saveSeq,
              savedAt: opts.startedAt,
              item: opts.fullCipher,
            });
          }
          syncStampSeq = nextSeq;
          closeShared();
          coreIndex.invalidateIndex();
          notifyStateChanged('sync');
        });
      };

      try {
        // Skip GET/PUT completely when the cached credential counter is already >= targetCounter.
        const cachedCipher = await inSaveSession(saveSession, async () => {
          const { syncCache } = await readLocalAndRecoverRaw(saveSession.userKey, {
            skipAhead: true,
          });
          const list = Array.isArray(syncCache?.ciphers) ? (syncCache.ciphers as RawCipher[]) : [];
          const found = list.find((c) => c?.id === input.cipherId);
          return found ? (structuredClone(found) as unknown as Record<string, unknown>) : null;
        });
        if (!stillOpen()) return;
        if (cachedCipher && cachedCipher.type === 1 && !isSharedCipher(cachedCipher as unknown as RawCipher)) {
          const cachedKey = await unwrapItemKey(cachedCipher);
          if (cachedKey) {
            try {
              const cachedMatch = await readEntryCounter(cachedCipher, cachedKey.itemKey);
              if (cachedMatch && cachedMatch.counter !== null && cachedMatch.counter >= targetCounter) {
                return;
              }
            } finally {
              if (cachedKey.owns) cachedKey.itemKey.fill(0);
            }
          }
        }
        if (!stillOpen()) return;

        const fetchStartedAt = nowFn();
        const raw = await apiFetchCipher(
          live.serverUrl,
          live.accessToken,
          input.cipherId,
          vaultOpsFetch,
        );
        if (!raw || !stillOpen() || raw.type !== 1 || isSharedCipher(raw as unknown as RawCipher)) {
          return;
        }
        const keyInfo = await unwrapItemKey(raw);
        if (!keyInfo) return;
        const { itemKey, owns: ownsItemKey } = keyInfo;
        try {
          const match = await readEntryCounter(raw, itemKey);
          if (!match) return;
          if (match.counter !== null && match.counter >= targetCounter) {
            // Another device already advanced the counter on the server; refresh local cache without PUT.
            await writeCounterToCache({
              fullCipher: isFullCipherForId(raw) ? (raw as unknown as RawCipher) : null,
              rawKey: raw.key,
              itemKey: null,
              encryptedCounter: null,
              startedAt: fetchStartedAt,
            });
            return;
          }

          const patched = structuredClone(raw) as Record<string, unknown>;
          const rawLogin = patched.login as Record<string, unknown>;
          const creds = rawLogin.fido2Credentials as Array<Record<string, unknown>>;
          const encryptedCounter = await encryptV1(utf8ToBytes(input.nextCounter), itemKey);
          creds[match.index]!.counter = encryptedCounter;

          // Serialize pre-PUT lock/epoch check through the write queue so a lock never races PUT.
          const canPut = await inSaveSession(saveSession, async () => true);
          if (!canPut || !stillOpen()) return;
          const putStartedAt = nowFn();
          const res = await apiSendCipher(
            live.serverUrl,
            live.accessToken,
            input.cipherId,
            JSON.stringify(patched),
            vaultOpsFetch,
          );
          if (!stillOpen() || res.status < 200 || res.status >= 300 || res.refusal !== null) return;

          await writeCounterToCache({
            fullCipher: isFullCipherForId(res.cipher) ? (res.cipher as unknown as RawCipher) : null,
            rawKey: raw.key,
            itemKey,
            encryptedCounter,
            startedAt: putStartedAt,
          });
        } finally {
          if (ownsItemKey) itemKey.fill(0);
        }
      } catch {
        // Non-fatal counter update failure; never echo key material.
      }
    },
  });

  passkeyReset = async () => {
    cancelPendingPasskeyPrompt();
    const ids = [PASSKEY_SCRIPT_MAIN_ID, PASSKEY_SCRIPT_ISOLATED_ID];
    const existing = ext.scripting?.getRegisteredContentScripts
      ? await ext.scripting.getRegisteredContentScripts({ ids }).catch(() => null)
      : null;
    if (Array.isArray(existing) && existing.length === 0) return;
    await passkeyService.reset();
  };

  async function handlePasskeyMessage(
    req: BgPasskeyPopupRequest,
  ): Promise<BgPasskeyPopupResponse> {
    switch (req.type) {
      case 'getPasskeySettings':
        return passkeyService.handleMessage({ type: 'getPasskeyState' });
      case 'setPasskeySettings':
        return passkeyService.handleMessage({
          type: 'setPasskeySettings',
          ...(req.enabled !== undefined ? { enabled: req.enabled } : {}),
          ...(req.excludedSites !== undefined ? { excludedSites: req.excludedSites } : {}),
        });
      case 'getPendingPasskeyPrompt': {
        const current = pendingPasskeyPrompt;
        if (!current) {
          clearPasskeyPromptSession();
          return { ok: true, prompt: null };
        }
        const curLockGen = `${sessionGen}:${coreIndex.getLockWipeGen()}`;
        if (current.lockGen !== curLockGen || nowFn() >= current.expiresAt) {
          settlePendingPasskeyPrompt({ action: 'native' }, { notify: true });
          return { ok: true, prompt: null };
        }
        return { ok: true, prompt: current.prompt };
      }
      case 'resolvePasskeyPrompt': {
        const current = pendingPasskeyPrompt;
        if (!current || current.prompt.promptId !== req.promptId) {
          return { ok: false, error: 'no_pending_prompt' };
        }
        if (req.action !== 'approve' && req.action !== 'native' && req.action !== 'cancel') {
          return { ok: false, error: 'invalid_prompt' };
        }
        const decision: PasskeyUserDecision =
          req.action === 'approve'
            ? {
                action: 'approve',
                ...(typeof req.credentialId === 'string' && req.credentialId.length > 0
                  ? { credentialId: req.credentialId }
                  : {}),
                ...(typeof req.targetCipherId === 'string' && req.targetCipherId.length > 0
                  ? { targetCipherId: req.targetCipherId }
                  : {}),
              }
            : { action: req.action };
        settlePendingPasskeyPrompt(decision, { notify: true });
        return { ok: true, resolved: true };
      }
    }
  }

  async function reconcilePasskeyRegistration(): Promise<boolean> {
    try {
      const raw = await ext.storage.local.get(LOCAL_PASSKEY_SETTINGS);
      const settings = normalizePasskeySettings(raw[LOCAL_PASSKEY_SETTINGS]);
      return passkeyService.syncScriptRegistration(settings.enabled);
    } catch {
      return passkeyService.syncScriptRegistration(false);
    }
  }

  return {
    handleSaveMessage: saver.handleMessage,
    resumeSaves: saver.resume,
    ensureTrustedSessionAccess,
    clearReloadMark,
    handleMessage,
    handleCoreQuery,
    handleItemMessage,
    handleFillPort,
    handleInlinePort: inline.handleInlinePort,
    handleInlineMessage: inline.handleMessage,
    handleAutoSaveMessage: autoSave.handleMessage,
    handleToolMessage,
    handleVaultOpsMessage,
    handleSaveItemsMessage,
    handlePasskeyPort: (port: Parameters<typeof passkeyService.handlePort>[0]) => {
      const wrapped: Parameters<typeof passkeyService.handlePort>[0] = {
        name: port.name,
        sender: port.sender,
        postMessage: (msg: unknown) => port.postMessage(msg),
        disconnect: () => port.disconnect(),
        onDisconnect: port.onDisconnect,
        onMessage: {
          addListener(cb: (msg: unknown) => void) {
            port.onMessage.addListener((raw: unknown) => {
              const url = port.sender?.url;
              if (!raw || typeof raw !== 'object' || (raw as { t?: string }).t === 'cancel') {
                cb(raw);
                return;
              }
              void (async () => {
                const rawSettings = await ext.storage.local
                  .get(LOCAL_PASSKEY_SETTINGS)
                  .catch(() => ({} as Record<string, unknown>));
                const settings = normalizePasskeySettings(rawSettings[LOCAL_PASSKEY_SETTINGS]);
                if (!settings.enabled) {
                  cb(raw);
                  return;
                }
                const reqId = (raw as { requestId?: unknown }).requestId;
                const s = await readSessionRaw().catch(() => null);
                if (
                  coreIndex.isClearBlocked() ||
                  !s?.userKey ||
                  isSessionExpired(s.lockAt, nowFn())
                ) {
                  if (typeof reqId === 'string' && reqId.length > 0) {
                    try {
                      port.postMessage({
                        t: 'reply',
                        requestId: reqId,
                        reply: { kind: 'fallback', reason: 'locked' },
                      });
                    } catch {}
                  }
                  return;
                }
                if (url) {
                  await handleCoreQuery({ type: 'queryCore', pageUrl: url, pageOnly: true }).catch(
                    () => {},
                  );
                }
                cb(raw);
              })();
            });
          },
        },
      };
      passkeyService.handlePort(wrapped);
    },
    handlePasskeyMessage,
    reconcilePasskeyRegistration,
    reconcileInlineRegistration: async () => {
      const [a, b] = await Promise.all([
        inline.reconcileScriptRegistration(),
        autoSave.reconcileScriptRegistration(),
      ]);
      return a && b;
    },
    handleAutoSavePort: autoSave.handleAutoSavePort,
    sweepAutoSavePending: autoSave.sweepExpired,
    syncIdleWatcher: () => syncIdleWatcher(),
    syncMenus,
    attachMenus: () => menus.attach(),
    handleMenuClick: (info: { menuItemId: string | number; pageUrl?: string }, tab?: { id?: number; url?: string }) =>
      menus.handleClick(info, tab),
    attachCommands: () => commands.attach(),
    handleCommand: (cmd: string) => commands.handleCommand(cmd),
    clipboard,
    handleAlarm,
    coreIndex,
  };
}
