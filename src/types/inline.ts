// Types and constants for the v2 inline autofill channel (dark infrastructure in PR 1).
// Invariant: no vault secret (password, TOTP, note, URI, or full username) ever crosses this port.

export const INLINE_PORT = 'nk-inline';
export const INLINE_SCRIPT_ID = 'nk-inline';
export const INLINE_SCRIPT_FILE = 'content-inline.js';
export const INLINE_MATCHES = ['https://*/*', 'http://*/*'] as const;

export const INLINE_PAUSED_MAX = 500;
export const INLINE_MSG_RATE_LIMIT = 20;
export const INLINE_MENU_RATE_LIMIT = 10;
export const INLINE_RATE_WINDOW_MS = 60_000;
export const INLINE_REQUEST_TTL_MS = 30_000;

export type InlineFieldKind = 'username' | 'password' | 'username-only' | 'otp';

export type InlineFieldStatus = 'available' | 'suggest' | 'none' | 'locked' | 'paused' | 'nologin';

export type InlinePasswordStrength = 'strong' | 'good' | 'fair';

export type InlineOpenMode = 'auto' | 'icon';

export type InlineSiteMode = 'auto' | 'icon' | 'off';

export interface InlineSettings {
  enabled: boolean;
  honorBwIgnore: boolean;
  openMode?: InlineOpenMode;
  siteModes?: Record<string, InlineSiteMode>;
}

export const DEFAULT_INLINE_SETTINGS: Readonly<InlineSettings> = {
  enabled: false,
  honorBwIgnore: false,
};

/** Non-secret item entry for inline dropdown rendering (never contains secrets or TOTP codes). */
export interface InlineMenuItem {
  itemId: string;
  name: string;
  usernameMasked: string;
  hasTotp?: boolean;
}

export type InlineToBgMessage =
  | { t: 'hello'; docId: string; origin: string }
  | {
      t: 'field';
      docId: string;
      formNonce: string;
      kind: InlineFieldKind;
      hasPassword: boolean;
      isSignup: boolean;
      isPasswordChange: boolean;
      isSuggest?: boolean;
    }
  | {
      t: 'openMenu';
      docId: string;
      formNonce: string;
      origin: string;
      requestId: string;
      fieldKind?: InlineFieldKind;
    }
  | { t: 'select'; docId: string; requestId: string; itemId: string }
  | { t: 'fillTotp'; docId: string; requestId: string; itemId: string }
  | {
      t: 'suggest';
      docId: string;
      formNonce: string;
      origin: string;
      requestId: string;
      minLength?: number;
      maxLength?: number;
    };

export type InlineResultKind = 'filled' | 'userStep' | 'passStep' | 'warn' | 'stop';

export type BgToInlineMessage =
  | {
      t: 'state';
      enabled: boolean;
      paused: boolean;
      locked: boolean;
      honorBwIgnore: boolean;
      openMode?: InlineSiteMode;
    }
  | { t: 'field'; state: InlineFieldStatus; requestId?: string }
  | { t: 'menu'; requestId: string; items: InlineMenuItem[] }
  | { t: 'result'; requestId: string; kind: InlineResultKind; code?: string }
  | {
      t: 'suggested';
      requestId: string;
      ok: true;
      length: number;
      strength: InlinePasswordStrength;
      fillCount: number;
    }
  | { t: 'suggested'; requestId: string; ok: false; code: string }
  | { t: 'close' };

export type BgInlineRequest =
  | { type: 'getInlineState'; pageUrl?: string }
  | { type: 'setInlineSettings'; enabled?: boolean; honorBwIgnore?: boolean; openMode?: InlineOpenMode }
  | { type: 'setInlineSitePaused'; pageUrl?: string; siteKey?: string; paused: boolean }
  | { type: 'setInlineSiteMode'; pageUrl?: string; siteKey?: string; mode: InlineSiteMode };

export type BgInlineStateSnapshot = {
  enabled: boolean;
  honorBwIgnore: boolean;
  pausedCount: number;
  pausedList: string[];
  siteKey: string | null;
  paused: boolean;
  openMode?: InlineOpenMode;
  siteMode?: InlineSiteMode;
  siteModes?: Record<string, InlineSiteMode>;
};

export type BgInlineResponse =
  | ({ ok: true } & BgInlineStateSnapshot)
  | { ok: false; error: 'invalid_site' | 'limit_reached' | 'storage_failed' | 'script_failed' };
