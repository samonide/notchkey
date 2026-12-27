import type { MatchStrength } from '../core/url-parts.js';
import type {
  KdfParams,
  LockReason,
  StayDuration,
  ThemeMode,
  VaultItemSummary,
} from './vault.js';

export type ScreenState = 'setup' | 'locked' | 'syncing' | 'unlocked';

/** Why an open vault is not in sync. Messages are our own words, never text from the server. */
export type ServerNote =
  | { kind: 'offline' }
  | { kind: 'refused' | 'problem'; message: string };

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
  | { type: 'sync' }
  | { type: 'setStayDuration'; stayDuration: StayDuration }
  | { type: 'setTheme'; theme: ThemeMode }
  | { type: 'signOut' }
  | { type: 'resetLocal' };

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
