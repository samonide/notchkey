import type { GeneratorErrorCode, GeneratorOptions } from '../core/generator.js';
import type { DuplicateLoginGroup, LoginAuthKind, MergeConflict, MergePreviewResult } from '../core/hygiene.js';
import type { ImportFormat } from '../core/import-parsers.js';
import type { LocalIconRecord } from '../core/custom-icons.js';
import type { AliasProvider } from '../background/alias.js';
import type { HibpCheckSummary, LocalHealthAuditResult } from '../background/health-controller.js';
import type { ExecuteMergeResult } from '../background/hygiene.js';
import type { IconQuotaStatus } from '../background/icons.js';
import type { ImportCommitResult, ImportPreviewSummary } from '../background/import-export.js';
import type { UriMatchEntry, VaultOpsErrorCode } from '../background/vault-ops.js';
import type { SaveItemDraft, SaveItemKind, SaveItemsErrorCode } from '../background/save-items.js';
import type { CardWarning } from '../crypto/save-items.js';
import type { PublicFido2Summary } from '../passkeys/fido2-record.js';
import type { UriMatchResult } from '../core/uri-match.js';
import type { PlainCustomField } from '../crypto/custom-fields.js';
import type { CipherOrgMetaPatch } from '../crypto/folders.js';
import type { OrgCreateCipherDraft, OrgEditCipherChanges } from '../crypto/org-save.js';
import type { MatchStrength } from '../core/url-parts.js';
import type { LoginChanges, LoginFormValues, LoginPart, SaveRefusal } from '../crypto/save.js';
import type { LoginItemDetail } from '../crypto/vault.js';
import type {
  ClipboardClearSetting,
  KdfParams,
  LockReason,
  SharedOrganisationSummary,
  StayDuration,
  ThemeMode,
  TrashedItemSummary,
  UsageInfo,
  VaultItemSummary,
  VaultSortMode,
} from './vault.js';

export interface ShortcutSummary {
  name: string;
  description: string;
  shortcut: string;
}

export type ScreenState = 'setup' | 'locked' | 'syncing' | 'unlocked';

/** Why an open vault is not in sync. Messages are our own words, never text from the server. */
export type ServerNote =
  | { kind: 'offline' }
  | { kind: 'refused' | 'problem' | 'account'; message: string };

export interface PopupStateSnapshot {
  screen: ScreenState;
  serverUrl: string | null;
  serverHost: string | null;
  email: string | null;
  stayDuration: StayDuration;
  customLockMinutes?: number;
  idleLockEnabled?: boolean;
  idleLockMinutes?: number;
  lockAt: number | null;
  lockReason: LockReason | null;
  syncedAt: number | null;
  offline: boolean;
  serverNote?: ServerNote | null;
  /** Unlocked with nothing left to sync with, until the master password is entered again. */
  needsSignIn?: boolean;
  /** Set while a sign-out could not remove the data from this computer. */
  signOutNote?: string | null;
  syncing: boolean;
  keyRotationWarning?: boolean;
  /** Bare fact kept across lock, only for the sign-out confirmation. */
  syncStopped?: boolean;
  theme: ThemeMode | null;
  sortMode?: VaultSortMode;
  items: VaultItemSummary[];
  /** Newest-first IDs of recently used logins on this device (max 20); empty when locked. */
  recentIds?: string[];
  /** Device-local usage count and last-used timestamp per login ID; empty when locked. */
  usageById?: Record<string, UsageInfo>;
  /** Organisation names and open/closed states (never keys). */
  organizations?: SharedOrganisationSummary[];
  /** Non-secret PIN status for lock screen and Settings (never contains PIN or wrap ciphertext). */
  pinAvailable?: boolean;
  pinConfigured?: boolean;
  pinLockOnRestart?: boolean;
  /** Opt-in right-click context menu state (gated on live `contextMenus` permission). */
  contextMenusEnabled?: boolean;
  /** Opt-in auto-copy 2FA code after login fill. */
  autoCopyTotp?: boolean;
  /** Opt-in clipboard auto-clear duration. */
  clipboardClear?: ClipboardClearSetting;
  /** Live shortcut bindings from the browser `commands` API. */
  shortcuts?: ShortcutSummary[];
}

export interface CoreMatchResultItem {
  id: string;
  siteStrength: MatchStrength;
  httpDowngrade: boolean;
  unsupportedRegex: boolean;
  searchScore: number;
}

export type BgCoreRequest = {
  type: 'queryCore';
  pageUrl?: string | null;
  query?: string;
  pageFirst?: boolean;
  pageOnly?: boolean;
  limit?: number;
};

export type CoreUnavailableReason = 'locked' | 'stale' | 'failed';

export interface BgCoreResponse {
  ok: true;
  coreAvailable: boolean;
  reason?: CoreUnavailableReason;
  totalMatched: number;
  matches: CoreMatchResultItem[];
  /** The part of the page's host someone owns. Null: keep the host whole. */
  pageDomain?: string | null;
}

export type BgRequest =
  | { type: 'getState' }
  | {
      type: 'connect';
      serverUrl: string;
      email: string;
      masterPassword: string;
      stayDuration: StayDuration;
      twoFactorCode?: string;
      acceptedWeakKdf?: KdfParams;
      allowHttp?: boolean;
      /** Names this one attempt, so that only it can be cancelled. */
      signInId?: string;
    }
  | {
      type: 'unlock';
      masterPassword: string;
      stayDuration: StayDuration;
      twoFactorCode?: string;
      acceptedWeakKdf?: KdfParams;
      /** Names this one attempt, so that only it can be cancelled. */
      signInId?: string;
    }
  /** The user left the screen while a sign-in was still running. */
  | { type: 'cancelSignIn'; mode: 'connect' | 'unlock'; signInId: string }
  | { type: 'lock' }
  | { type: 'sync'; syncOriginId?: string; ifStaleMs?: number }
  | { type: 'setStayDuration'; stayDuration: StayDuration; customLockMinutes?: number }
  | { type: 'setIdleLock'; enabled: boolean; minutes?: number }
  | { type: 'setContextMenus'; enabled: boolean }
  | { type: 'setClipboardSettings'; autoCopyTotp?: boolean; clipboardClear?: ClipboardClearSetting }
  | { type: 'scheduleClipboardClear' }
  | { type: 'setTheme'; theme: ThemeMode }
  | { type: 'setSortMode'; sortMode: VaultSortMode }
  | { type: 'setPin'; masterPassword: string; pin: string; lockOnRestart: boolean }
  | { type: 'removePin'; masterPassword: string }
  | { type: 'unlockWithPin'; pin: string; signInId?: string }
  | { type: 'signOut' }
  | { type: 'resetLocal' };

export type BgItemErrorReason =
  | 'locked'
  | 'not_found'
  | 'value_missing'
  | 'not_login'
  | 'unreadable'
  | 'shared_unsupported'
  | 'invalid_protection'
  | 'view_password_denied'
  | 'reprompt_required'
  | 'wrong_password'
  | 'rate_limited'
  | 'totp_missing'
  | 'totp_unsupported'
  | 'failed';

export type CopyTarget =
  | { kind: 'username' }
  | { kind: 'password' }
  | { kind: 'totp' }
  | { kind: 'field'; index: number }
  | { kind: 'uri'; index: number }
  | { kind: 'notes' };

export type BgItemRequest =
  | { type: 'getItemDetail'; itemId: string }
  | {
      type: 'revealItemSecret';
      itemId: string;
      target: { kind: 'password' } | { kind: 'field'; index: number };
    }
  | { type: 'getItemTotp'; itemId: string }
  | { type: 'copyItemValue'; itemId: string; target: CopyTarget }
  | { type: 'recordRecent'; itemId: string }
  | { type: 'verifyReprompt'; itemId: string; masterPassword: string }
  | { type: 'clearReprompt'; itemId?: string };

export type BgItemDetailResponse =
  /** `domain`: the part of `detail.host` someone owns. Null: keep the host whole. */
  | { ok: true; detail: LoginItemDetail; domain?: string | null; repromptGranted: boolean }
  | { ok: false; reason: BgItemErrorReason; error: string };

export type BgRevealSecretResponse =
  | { ok: true; value: string }
  | { ok: false; reason: BgItemErrorReason; error: string };

export type BgTotpResponse =
  | { ok: true; code: string; digits: number; period: number; validUntil: number }
  | { ok: false; reason: BgItemErrorReason; error: string; detail?: string };

export type BgCopyValueResponse =
  | { ok: true; value: string; digits?: number; period?: number; validUntil?: number }
  | { ok: false; reason: BgItemErrorReason; error: string; detail?: string };

export type BgVerifyRepromptResponse =
  | { ok: true; expiresAt: number }
  | { ok: false; reason: BgItemErrorReason; error: string; retryAfterMs?: number };

export type BgClearRepromptResponse = { ok: true };
export type BgRecordRecentResponse = { ok: true };

export type BgItemResponse =
  | BgItemDetailResponse
  | BgRevealSecretResponse
  | BgTotpResponse
  | BgCopyValueResponse
  | BgVerifyRepromptResponse
  | BgClearRepromptResponse
  | BgRecordRecentResponse;

/** Name of the connection the popup holds for Fill. Closing it cancels. */
export const FILL_PORT = 'fill';

/**
 * Sent over the FILL_PORT connection. Every request gets one `FillResponse` with its `id`.
 * The browser may drop an idle connection: connect again and send `open` before the next press.
 */
export type FillRequest =
  /** Once when the popup shows an unlocked vault, and again after unlocking. */
  | { id: number; type: 'open' }
  /** `repeat` is the key event's own flag: a held Enter is one press. */
  | { id: number; type: 'press'; itemId: string; repeat: boolean; masterPassword?: string; force?: boolean }
  /** Typing, Esc or choosing another login takes a warning back to the start. */
  | { id: number; type: 'reset' };

/** `to` is a full origin such as `https://example.test:8443`. */
export type FillWarning = { k: 'http' } | { k: 'saved'; to: string } | { k: 'dest'; to: string } | { k: 'unmatched'; to: string };

/** What was written: both, or only what the page asks for or the login has. */
export type FillDone = 'filled' | 'userStep' | 'passStep' | 'noPass' | 'noUser';

/** Never carries a value from the login. */
export type FillResult =
  /** Answers to `open`. */
  | { kind: 'ready' }
  | { kind: 'nologin' }
  | { kind: 'done'; done: FillDone }
  /** Nothing filled yet. Pressing again accepts these. `ask`: show the master password box too. */
  | { kind: 'warn'; warn: FillWarning[]; again: boolean; ask: boolean }
  | { kind: 'ask' }
  | { kind: 'password'; reason: 'wrong_password' | 'rate_limited'; error: string; retryAfterMs?: number }
  /** `to` is an origin, or only a scheme such as `mailto:` when the form doesn't send to a website. */
  | { kind: 'stop'; stop: 'refused' | 'tohttp'; to: string }
  | { kind: 'stop'; stop: 'unsaved'; what: 'username' | 'password' | 'username or password' }
  | {
      kind: 'stop';
      stop:
        | 'blocked'
        | 'changed'
        | 'half'
        | 'noform'
        | 'signup'
        | 'several'
        | 'sealed'
        | 'stale'
        | 'gone'
        | 'locked';
    }
  /** A press that doesn't count: held, too fast, or while another one runs. Keep the screen as it is. */
  | { kind: 'ignored' }
  /** The login itself can't be used, for example because its organisation is closed. */
  | { kind: 'error'; reason: BgItemErrorReason; error: string };

export interface FillResponse {
  id: number;
  result: FillResult;
}

export type BgGeneratorRequest = {
  type: 'generatePassword';
  options: GeneratorOptions;
};

export type BgGeneratorResponse =
  | { ok: true; value: string }
  | { ok: false; reason: GeneratorErrorCode; error: string };

/** The id of the login that is edited, or `new`. There is one draft for a new login at a time. */
export type SaveForm = string;
export const NEW_LOGIN: SaveForm = 'new';

/**
 * Every change of a draft names the `rev` it was made from. When another window changed the draft since,
 * the answer is `behind`, and nothing is written. The answer to `openForm` holds the first `rev`.
 * `base` is the `revision` of the login that the user is looking at, null for a new one. With a draft it
 * stays the draft's own `base`, until the user has seen the newer login and accepts it.
 */
export type BgSaveRequest =
  /** `itemId` null: a new login. If the answer has a draft for it, ask before `discardForm`. */
  | { type: 'openForm'; itemId: string | null; masterPassword?: string }
  /** `changes` is everything the user touched so far, not only the last key. */
  | { type: 'putDraft'; form: SaveForm; rev: number; base: string | null; changes: LoginChanges }
  /** The password is in the draft before it is in the answer. */
  | { type: 'generateIntoDraft'; form: SaveForm; rev: number; base: string | null; changes: LoginChanges; options: GeneratorOptions }
  | {
      type: 'save';
      form: SaveForm;
      rev: number;
      base: string | null;
      /** Left out: what is in the draft. */
      changes?: LoginChanges;
      masterPassword?: string;
    }
  /** Looks at the server and never sends. */
  | { type: 'checkSave'; form: SaveForm }
  /** For a popup that opens, and after unlocking. */
  | { type: 'saveStatus' }
  /** The user has seen that a draft is lost. */
  | { type: 'draftLostSeen' }
  /**
   * For a login that was deleted elsewhere: the draft and everything the user saw become the draft of a new
   * login. Attachments, passkeys and custom fields can't come along, `left` counts them.
   */
  | { type: 'draftToNew'; form: SaveForm; rev: number; masterPassword?: string }
  | { type: 'discardForm'; form: SaveForm; rev: number };

export type SaveProblem =
  | SaveRefusal
  | 'locked'
  | 'behind'
  | 'busy'
  | 'not_found'
  /** `draftToNew` while there is another draft for a new login. */
  | 'draft_exists'
  | 'reprompt_required'
  | 'wrong_password'
  | 'rate_limited'
  /** The user key is another one than here, so nothing may be encrypted with the old one. */
  | 'keys_changed'
  /** A sync stopped for safety, and none has passed since. */
  | 'sync_stopped'
  /** The signatures of the account don't pass right now, or were never checked. */
  | 'account_check'
  | 'offline'
  | 'server'
  | 'session'
  | 'policy'
  /** The server answered, and the login there is as it was. */
  | 'refused'
  /** No clear answer, and half a minute later the login there is as it was. */
  | 'never_arrived'
  | 'no_room'
  | 'failed';

export type SaveResult =
  /** `behind`: safe on the server, but not in this device's copy yet (full disk, or no sync so far). `draftLeft`: typed since, under `id`. */
  | { kind: 'saved'; id: string; copy: 'ok' | 'behind'; draftLeft?: true }
  | { kind: 'notSaved'; reason: SaveProblem; error: string; addresses?: string[]; retryAfterMs?: number; httpStatus?: number }
  /**
   * Another device changed it, and the draft is still there. `changed`: the parts that differ from what the user
   * saw. Empty: only something without a box, such as the folder. Null: not known. `current` is null when it
   * can't be edited any more, and left out with `needsPassword`: then `openForm` has to ask for that first.
   */
  | {
      kind: 'changed';
      id: string;
      revision: string;
      changed: LoginPart[] | null;
      current?: LoginFormValues | null;
      needsPassword?: true;
    }
  /**
   * Nobody knows yet. `checkSave` can tell for sure from `checkAfter` (a time in ms) on. `notThereYet`: the
   * server answered, and it isn't there so far. Left out: no answer.
   */
  | { kind: 'unsure'; checkAfter: number; notThereYet?: true };

type SaveError = { ok: false; reason: SaveProblem; error: string; addresses?: string[]; retryAfterMs?: number; httpStatus?: number };

export type BgOpenFormResponse =
  | {
      ok: true;
      form: SaveForm;
      rev: number;
      /** Null for a new login. */
      values: LoginFormValues | null;
      revision: string | null;
      /** `base` differs from `revision` when the login changed since the draft was started, `changed` as above. */
      draft: { changes: LoginChanges; base: string | null; changed: LoginPart[] | null } | null;
      /** Saving would be refused for this reason. The form still opens, so that typing can be copied out of it. */
      blocked: 'keys_changed' | 'sync_stopped' | null;
    }
  /** `deleted` with a `rev`: the login is gone, and its draft can go on with `draftToNew`. */
  | (SaveError & { rev?: number });
export interface LeftBehind {
  attachments: number;
  passkeys: number;
  fields: number;
}
export type BgDraftResponse =
  /** `left` after `draftToNew`, null when not known. Then only what was typed came along. */
  | { ok: true; rev: number; value?: string; left?: LeftBehind | null }
  | (SaveError & { rev?: number });
export interface SaveFormStatus {
  form: SaveForm;
  hasDraft: boolean;
  saving: boolean;
  /** The last result, also of a save that finished while no popup was open. */
  result: SaveResult | null;
}
export type BgSaveStatusResponse =
  /** `draftLost`: a draft can't be opened because the user key changed. Stays until `draftLostSeen`. */
  | { ok: true; forms: SaveFormStatus[]; draftLost: boolean }
  /** `hasDraft` when locked: the only thing that is told then. */
  | (SaveError & { hasDraft?: boolean });
export type BgSaveResponse = BgOpenFormResponse | BgDraftResponse | SaveResult | BgSaveStatusResponse;

export type BgResponse =
  | { ok: true; state: PopupStateSnapshot }
  | {
      ok: false;
      error: string;
      errorCode?:
        | 'invalid_url'
        | 'network'
        | 'auth'
        | '2fa_required'
        | '2fa_unsupported'
        | 'session_ended'
        | 'weak_kdf'
        | 'http_warning'
        | 'interrupted'
        | 'pin_invalid'
        | 'pin_too_short'
        | 'pin_too_long'
        | 'pin_whitespace'
        | 'pin_wrong'
        | 'pin_wiped'
        | 'pin_unavailable'
        | 'pin_storage'
        | 'wrong_password'
        | 'rate_limited'
        | 'locked';
      triesLeft?: number;
      weakKdf?: KdfParams;
      state?: PopupStateSnapshot;
    };

/** Typed request union for the 5 Wave 3/4/5 background controllers (all fail closed when locked). */
export type BgToolRequest =
  | { type: 'healthAudit'; minLength?: number; oldAfterDays?: number }
  | { type: 'healthHibpCheck'; confirmedNetworkOptIn: boolean; timeoutMs?: number }
  | { type: 'aliasGenerateLocal'; mode: 'plus'; baseEmail: string; label?: string }
  | { type: 'aliasGenerateLocal'; mode: 'catchAll'; domain: string; prefix?: string }
  | { type: 'aliasGenerateLocal'; mode: 'words'; domain: string; words?: number }
  | { type: 'aliasSaveApiKey'; provider: AliasProvider; apiKey: string }
  | { type: 'aliasRemoveApiKey'; provider: AliasProvider }
  | { type: 'aliasListProviders' }
  | {
      type: 'aliasCreateProvider';
      provider: AliasProvider;
      confirmedNetworkOptIn: boolean;
      baseUrl?: string;
      note?: string;
      domain?: string;
      timeoutMs?: number;
    }
  | { type: 'exportEncryptedJson'; password: string; masterPassword?: string }
  | { type: 'exportPlaintextCsv'; allowPlaintextCsv: boolean; masterPassword?: string }
  | { type: 'importPreview'; format: ImportFormat; raw: string }
  | {
      type: 'importCommit';
      format: ImportFormat;
      raw: string;
      includeDuplicates?: boolean;
      concurrency?: number;
    }
  | { type: 'hygieneScanDuplicates' }
  | { type: 'hygienePreviewMerge'; keepId: string; removeIds: string[] }
  | { type: 'hygieneExecuteMerge'; confirmed: boolean; keepId: string; removeIds: string[] }
  | { type: 'hygieneListArchived' }
  | { type: 'hygieneSetArchived'; itemId: string; archived: boolean }
  | { type: 'hygieneClassifyLogins' }
  | { type: 'iconSet'; itemId: string; bytesB64: string; mime?: string }
  | { type: 'iconGet'; itemId: string }
  | { type: 'iconRemove'; itemId: string }
  | { type: 'iconQuota' }
  | { type: 'iconPruneOrphans' };

export type BgToolErrorResponse = { ok: false; reason: string; error: string };

export type BgToolResponse =
  | BgToolErrorResponse
  | { ok: true; audit: LocalHealthAuditResult }
  | { ok: true; hibp: HibpCheckSummary }
  | { ok: true; alias: string; provider?: AliasProvider }
  | { ok: true; configured: Record<AliasProvider, boolean> }
  | { ok: true; removed: boolean }
  | {
      ok: true;
      serialized: string;
      metadata: { format: string; version: number; byteLength: number; exportedAt: number };
    }
  | { ok: true; csv: string; formulaRiskCount: number }
  | { ok: true; preview: ImportPreviewSummary }
  | { ok: true; result: ImportCommitResult }
  | { ok: true; groups: DuplicateLoginGroup[] }
  | { ok: true; mergePreview: MergePreviewResult }
  | { ok: true; mergeResult: ExecuteMergeResult; conflicts?: MergeConflict[] }
  | { ok: true; archivedIds: string[] }
  | { ok: true; authKinds: Record<string, LoginAuthKind> }
  | { ok: true; record: LocalIconRecord | null; evictedIds?: string[] }
  | { ok: true; quota: IconQuotaStatus }
  | { ok: true; removedIds: string[]; remainingCount: number };

/** Typed request union for the Wave 3 vault-ops controller (all fail closed when locked). */
export type BgVaultOpsRequest =
  | { type: 'vaultTrashCipher'; itemId: string }
  | { type: 'vaultRestoreCipher'; itemId: string }
  | { type: 'vaultPermanentDeleteCipher'; itemId: string; confirmed: boolean }
  | { type: 'vaultListTrash' }
  | { type: 'vaultListFolders' }
  | { type: 'vaultCreateFolder'; name: string }
  | { type: 'vaultRenameFolder'; folderId: string; name: string }
  | { type: 'vaultDeleteFolder'; folderId: string; confirmed: boolean }
  | {
      type: 'vaultSetCipherMeta';
      itemId: string;
      patch: CipherOrgMetaPatch;
      expectedRevisionDate?: string | null;
    }
  | {
      type: 'vaultSaveCustomFields';
      itemId: string;
      fields: readonly PlainCustomField[];
      options?: { allowNullName?: boolean; expectedRevisionDate?: string | null };
    }
  | {
      type: 'vaultMatchItemUris';
      uris: readonly UriMatchEntry[];
      pageUrl?: string | null;
      equivDomains?: unknown;
    }
  | { type: 'vaultCreateOrgLogin'; draft: OrgCreateCipherDraft }
  | {
      type: 'vaultEditOrgLogin';
      itemId: string;
      changes: OrgEditCipherChanges;
      expectedRevisionDate?: string | null;
    };

export type BgVaultOpsErrorResponse = { ok: false; code: VaultOpsErrorCode; error: string };

export type BgVaultOpsResponse =
  | BgVaultOpsErrorResponse
  | { ok: true }
  | { ok: true; cipher: Record<string, unknown> | null }
  | { ok: true; items: TrashedItemSummary[] }
  | { ok: true; folders: Array<{ id: string; name: string }> }
  | { ok: true; folder: { id: string; name: string; revisionDate?: string | null } }
  | { ok: true; id: string }
  | { ok: true; id: string; fieldCount: number }
  | { ok: true; matched: boolean; results: Array<UriMatchResult & { index: number }> }
  | { ok: true; id: string | null };

/** Typed requests for Secure Note/Card/Identity CRUD and click-only Card/Identity fill. */
export type BgSaveItemsRequest =
  | { type: 'vaultCreateItem'; kind: SaveItemKind; draft: SaveItemDraft }
  | {
      type: 'vaultEditItem';
      itemId: string;
      kind: SaveItemKind;
      draft: SaveItemDraft;
      expectedRevisionDate?: string | null;
    }
  | { type: 'fillCardItem'; itemId: string; tabId?: number; expectedOrigin?: string }
  | { type: 'fillIdentityItem'; itemId: string; tabId?: number; expectedOrigin?: string };

export type BgSaveItemsErrorResponse = { ok: false; code: SaveItemsErrorCode; error: string };

export type BgSaveItemsResponse =
  | BgSaveItemsErrorResponse
  | { ok: true; id: string | null; warnings?: CardWarning[] }
  | { ok: true; tabId: number; origin: string };

/** Typed requests for opt-in WebAuthn passkeys settings and consent prompts. */
export type BgPendingPasskeyPrompt = {
  promptId: string;
  op: 'create' | 'get';
  origin: string;
  rpId: string;
  rpName?: string | null;
  userName?: string | null;
  candidates?: Array<{
    cipherId: string;
    name: string;
    summary: PublicFido2Summary;
  }>;
  createdAt: number;
};

export type BgPasskeyPopupRequest =
  | { type: 'getPasskeySettings' }
  | { type: 'setPasskeySettings'; enabled?: boolean; excludedSites?: string[] }
  | { type: 'getPendingPasskeyPrompt' }
  | {
      type: 'resolvePasskeyPrompt';
      promptId: string;
      action: 'approve' | 'native' | 'cancel';
      credentialId?: string;
      targetCipherId?: string;
    };

export type BgPasskeyPopupResponse =
  | { ok: true; enabled: boolean; excludedSites: string[] }
  | { ok: true; prompt: BgPendingPasskeyPrompt | null }
  | { ok: true; resolved: boolean }
  | {
      ok: false;
      error: 'storage_failed' | 'script_failed' | 'invalid_prompt' | 'no_pending_prompt';
    };
