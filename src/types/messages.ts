import type {
  KdfParams,
  LockReason,
  StayDuration,
  ThemeMode,
  VaultItemSummary,
} from './vault.js';

export type ScreenState = 'setup' | 'locked' | 'syncing' | 'unlocked';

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
  syncing: boolean;
  keyRotationWarning?: boolean;
  theme: ThemeMode | null;
  items: VaultItemSummary[];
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
    }
  | {
      type: 'unlock';
      masterPassword: string;
      stayDuration: StayDuration;
      twoFactorCode?: string;
      acceptedWeakKdf?: KdfParams;
    }
  | { type: 'lock' }
  | { type: 'sync' }
  | { type: 'setStayDuration'; stayDuration: StayDuration }
  | { type: 'setTheme'; theme: ThemeMode }
  | { type: 'signOut' };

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
