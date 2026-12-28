export type KdfParams =
  | { kdf: 0; iterations: number }
  | { kdf: 1; iterations: number; memory: number; parallelism: number };

export type StayDuration = 'browser' | '4h' | '12h' | '7d';

export type LockReason =
  | { kind: 'manual'; at: number }
  | { kind: 'timeout'; at: number; duration: Exclude<StayDuration, 'browser'> }
  | { kind: 'restart'; at: number }
  | { kind: 'session_ended'; at: number }
  | { kind: 'disabled'; at: number };

export type ThemeMode = 'light' | 'dark';

export interface VaultItemSummary {
  id: string;
  type: number;
  name: string;
  username: string;
  host: string;
  favorite?: boolean;
  hasTotp?: boolean;
  shared?: boolean;
  error?: string;
}

export interface StoredAccount {
  serverUrl: string;
  email: string;
  kdf: KdfParams;
  wrappedUserKey: string;
  deviceId: string;
  encryptedRefreshToken: string | null;
  /** Legacy plaintext field, migrated or dropped automatically. */
  refreshToken?: string | null;
}

export interface StoredSyncCache {
  syncedAt: number;
  ciphers: unknown[];
}

export interface StoredPrefs {
  stayDuration: StayDuration;
  theme: ThemeMode | null;
}
