import type { GeneratorErrorCode, GeneratorOptions } from '../core/generator.js';
import type { MatchStrength } from '../core/url-parts.js';
import type { LoginItemDetail } from '../crypto/vault.js';
import type {
  KdfParams,
  LockReason,
  SharedOrganisationSummary,
  StayDuration,
  ThemeMode,
  VaultItemSummary,
} from './vault.js';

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
  theme: ThemeMode | null;
  items: VaultItemSummary[];
  /** Newest-first IDs of recently used logins on this device (max 20); empty when locked. */
  recentIds?: string[];
  /** Organisation names and open/closed states (never keys). */
  organizations?: SharedOrganisationSummary[];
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
  | { type: 'sync'; syncOriginId?: string }
  | { type: 'setStayDuration'; stayDuration: StayDuration }
  | { type: 'setTheme'; theme: ThemeMode }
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
  | { id: number; type: 'press'; itemId: string; repeat: boolean; masterPassword?: string }
  /** Typing, Esc or choosing another login takes a warning back to the start. */
  | { id: number; type: 'reset' };

/** `to` is a full origin such as `https://example.test:8443`. */
export type FillWarning = { k: 'http' } | { k: 'saved'; to: string } | { k: 'dest'; to: string };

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
        | 'interrupted';
      weakKdf?: KdfParams;
      state?: PopupStateSnapshot;
    };
