import type { VerifiedV2Account } from '../crypto/signature.js';

export type KdfParams =
  | { kdf: 0; iterations: number }
  | { kdf: 1; iterations: number; memory: number; parallelism: number };

export type StayDuration = 'browser' | '15m' | '1h' | '4h' | '12h' | '24h' | '7d' | 'custom';

export type LockReason =
  | { kind: 'manual'; at: number }
  | {
      kind: 'timeout';
      at: number;
      duration: Exclude<StayDuration, 'browser'>;
      customMinutes?: number;
    }
  | { kind: 'idle'; at: number; minutes: number }
  | { kind: 'restart'; at: number }
  | { kind: 'session_ended'; at: number }
  | { kind: 'disabled'; at: number };

export type ThemeMode = 'light' | 'dark';

export type VaultSortMode = 'name' | 'site' | 'recent' | 'used';

export type ClipboardClearSetting = 'off' | '30s' | '60s' | '120s';

export interface UsageInfo {
  at: number;
  count: number;
}

export type SharedItemState = 'closed';

export interface SharedOrganisationSummary {
  id: string;
  name: string;
  state: 'open' | 'closed';
  message?: string;
}

export interface VaultItemSummary {
  id: string;
  type: number;
  name: string;
  username: string;
  host: string;
  /** Folder ID this item belongs to, if assigned (non-secret). */
  folderId?: string | null;
  favorite?: boolean;
  hasTotp?: boolean;
  noPassword?: boolean;
  shared?: boolean;
  /** Organisation name for shared items; never contains keys or server errors. */
  organisation?: string;
  /** Plain state for shared items that can't be opened. */
  sharedState?: SharedItemState;
  /** False when a shared login hides its password and hidden fields from this member. */
  viewPassword?: boolean;
  error?: string;
}

/** Strictly non-secret metadata for an item in Trash. */
export interface TrashedItemSummary {
  id: string;
  type: number;
  name: string;
  username: string;
  host: string;
  deletedDate: string;
  shared?: boolean;
  organisation?: string;
  /** True when a shared org item cannot be decrypted because its org key is unavailable/locked. */
  locked?: boolean;
}

export interface StoredAccount {
  serverUrl: string;
  email: string;
  kdf: KdfParams;
  wrappedUserKey: string;
  deviceId: string;
  encryptedRefreshToken: string | null;
  /** Only for a V2 account whose signatures were checked. A later answer must match it. */
  v2?: VerifiedV2Account;
  /** Legacy plaintext field, migrated or dropped automatically. */
  refreshToken?: string | null;
}

export interface StoredSyncProfile {
  /** Wrapped private key as returned by Vaultwarden (never unwrapped on disk). */
  privateKey?: unknown;
  /** Sanitized wrapped organisation records (no unwrapped keys). */
  organizations?: Array<{
    id: string;
    name: string;
    status?: unknown;
    enabled?: unknown;
    key?: unknown;
  }>;
}

export interface StoredSyncCache {
  syncedAt: number;
  ciphers: unknown[];
  profile?: StoredSyncProfile;
}

export interface StoredPrefs {
  stayDuration: StayDuration;
  /** Custom auto-lock timeout in minutes (1..10080), used when stayDuration === 'custom'. */
  customLockMinutes?: number;
  /** Opt-in idle auto-lock (requires optional `idle` permission). */
  idleLockEnabled?: boolean;
  /** Idle detection interval in minutes (1..10080). */
  idleLockMinutes?: number;
  theme: ThemeMode | null;
  sortMode?: VaultSortMode;
  /** Opt-in right-click context menu (requires optional `contextMenus` permission). */
  contextMenusEnabled?: boolean;
  /** Opt-in auto-copy of TOTP code after login fill (default off). */
  autoCopyTotp?: boolean;
  /** Opt-in clipboard auto-clear interval after background/secret copy (default off). */
  clipboardClear?: ClipboardClearSetting;
}
