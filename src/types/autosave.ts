// Types and constants for v2 auto-save detection and encrypted temp drafts (dark in PR 3).
// Invariants:
// - Candidate credentials flow content -> background only, are encrypted immediately via sealForDevice,
//   and are never stored in plaintext or echoed back to content scripts.
// - No prompt UI in PR 3.

export const AUTOSAVE_PORT = 'nk-autosave';
export const AUTOSAVE_SCRIPT_ID = 'nk-autosave';
export const AUTOSAVE_SCRIPT_FILE = 'content-autosave.js';
export const AUTOSAVE_MATCHES = ['https://*/*', 'http://*/*'] as const;

export const SESSION_AUTOSAVE_PENDING = 'autoSavePending';
export const ALARM_AUTOSAVE_SWEEP = 'notchkey-autosave-sweep';

export const CONFIRM_CLASSIC_MS = 15_000;
export const CONFIRM_SPA_MS = 20_000;
export const TEMP_TTL_MS = 60_000;
export const OTP_DEFER_MS = 45_000;
export const SUBMIT_DEDUPE_MS = 500;

export const AUTOSAVE_MAX_USERNAME_LEN = 512;
export const AUTOSAVE_MAX_PASSWORD_LEN = 1024;
export const AUTOSAVE_MAX_URL_LEN = 2048;
export const AUTOSAVE_DOC_COOLDOWN_MS = 3_000;
export const AUTOSAVE_TAB_RATE_LIMIT = 10;
export const AUTOSAVE_RATE_WINDOW_MS = 60_000;
export const SAVE_NEVER_MAX = 500;
export const AUTOSAVE_EDIT_TTL_MS = 60_000;

export type AutoSaveActionHint = 'login' | 'signup' | 'password-change';
export type AutoSavePendingState = 'confirming' | 'otp-defer';
export type AutoSavePromptKind = 'save' | 'update';
export type AutoSaveChoice = 'save' | 'edit' | 'never' | 'dismiss';
export type AutoSaveSaveOutcome = 'saved' | 'updated' | 'conflict' | 'pending' | 'reprompt_required' | 'failed';

/** Trusted-popup-only handoff payload returned once by consumeAutoSaveEdit (never sent to content scripts). */
export interface AutoSaveEditPrefill {
  attemptId: string;
  kind: AutoSavePromptKind;
  itemId: string | null;
  host: string;
  origin: string;
  name: string;
  username: string;
  password: string;
  actionHint: AutoSaveActionHint;
}

/** Encrypted-only temporary record stored in storage.session under autoSavePending. */
export interface AutoSavePendingEntry {
  tabId: number;
  frameId: 0;
  docId: string;
  origin: string;
  url: string;
  actionHint: AutoSaveActionHint;
  /** AES-256-GCM ciphertext produced by sealForDevice('notchkey:autosave:v1:' + attemptId, ...). */
  box: string;
  stamp: string;
  createdAt: number;
  expiresAt: number;
  state: AutoSavePendingState;
  isSpa: boolean;
}

/** Non-secret decision emitted internally by the state machine (wired to UI in PR 4). */
export interface AutoSaveDecision {
  attemptId: string;
  tabId: number;
  docId: string;
  origin: string;
  url: string;
  actionHint: AutoSaveActionHint;
  outcome: 'confirm' | 'drop';
  reason: string;
}

export interface AutoSaveCandidate {
  username: string;
  password: string;
  newPassword?: string;
}

export type AutoSaveToBgMessage =
  | {
      t: 'hello';
      docId: string;
      origin: string;
      url: string;
      hasVisiblePassword: boolean;
      hasOtpChallenge: boolean;
    }
  | {
      t: 'attempt';
      attemptId: string;
      docId: string;
      origin: string;
      url: string;
      actionHint: AutoSaveActionHint;
      isSpa?: boolean;
      username: string;
      password: string;
      newPassword?: string;
    }
  | {
      t: 'observe';
      attemptId: string;
      docId: string;
      url: string;
      passwordGone: boolean;
      hasErrorIndicator: boolean;
      hasOtpChallenge: boolean;
      urlChanged: boolean;
      passwordCleared: boolean;
    }
  | { t: 'pagehide'; docId: string; url: string }
  | { t: 'choice'; attemptId: string; choice: AutoSaveChoice };

export type BgToAutoSaveMessage =
  | { t: 'state'; enabled: boolean; neverSave: boolean; locked: boolean }
  | { t: 'decision'; attemptId: string; outcome: 'confirm' | 'drop' | 'otp-defer'; reason: string }
  | { t: 'prompt'; attemptId: string; kind: AutoSavePromptKind; host: string; folderName?: string }
  | { t: 'saved'; attemptId: string; outcome: AutoSaveSaveOutcome }
  | { t: 'close' };

export type BgAutoSaveRequest =
  | { type: 'getSaveNever'; pageUrl?: string }
  | { type: 'removeSaveNever'; siteKey: string }
  | { type: 'consumeAutoSaveEdit' };

export type BgAutoSaveResponse =
  | { ok: true; neverList: string[]; neverCount: number; siteKey: string | null; neverSave: boolean }
  | { ok: true; edit: AutoSaveEditPrefill | null }
  | { ok: false; error: 'invalid_site' | 'storage_failed' | 'locked' | 'expired' };
