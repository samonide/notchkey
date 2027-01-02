// Background handler for v2 inline autofill (dark infrastructure in PR 1).
// - Enforces strict content-script sender validation (top frame, HTTP(S), tab origin match).
// - Enforces per-tab sliding-window rate limits (20 msgs/min, 10 menu opens/min).
// - Manages non-secret pause list (storage.local inlinePaused, PSL domain key, max 500)
//   and inline settings (storage.local inlineSettings, both flags default false).
// - Registers/unregisters dynamic isolated-world content script behind inlineEnabled.
// - Never sends passwords, TOTP, notes, URIs, or full usernames to the content script.

import { parsePageUrl } from '../core/url-parts.js';
import type { ExtPort, WebExtApi } from '../platform/ext.js';
import { LOCAL_INLINE_PAUSED, LOCAL_INLINE_SETTINGS } from '../platform/storage-keys.js';
import {
  DEFAULT_INLINE_SETTINGS,
  INLINE_MATCHES,
  INLINE_MENU_RATE_LIMIT,
  INLINE_MSG_RATE_LIMIT,
  INLINE_PAUSED_MAX,
  INLINE_PORT,
  INLINE_RATE_WINDOW_MS,
  INLINE_REQUEST_TTL_MS,
  INLINE_SCRIPT_FILE,
  INLINE_SCRIPT_ID,
  type BgInlineRequest,
  type BgInlineResponse,
  type BgInlineStateSnapshot,
  type BgToInlineMessage,
  type InlineFieldKind,
  type InlineMenuItem,
  type InlineOpenMode,
  type InlinePasswordStrength,
  type InlineResultKind,
  type InlineSettings,
  type InlineSiteMode,
  type InlineToBgMessage,
} from '../types/inline.js';
import type { BgCoreResponse } from '../types/messages.js';
import { isAllowedContentSender } from './security.js';

const MAX_DOC_ID_LEN = 128;
const MAX_NONCE_LEN = 128;
const MAX_ORIGIN_LEN = 512;
const MAX_REQUEST_ID_LEN = 128;
const MAX_ITEM_ID_LEN = 128;
const MAX_SITE_KEY_LEN = 253;

const FIELD_KINDS = new Set<InlineFieldKind>(['username', 'password', 'username-only', 'otp']);
const SITE_MODES = new Set<InlineSiteMode>(['auto', 'icon', 'off']);
const OPEN_MODES = new Set<InlineOpenMode>(['auto', 'icon']);
const UNSAFE_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface InlineDeps {
  ext: WebExtApi;
  now?: () => number;
  isUnlocked(): Promise<boolean>;
  /** Changes on every lock/wipe/session change so stale menu selections cannot fill. */
  getLockGen?(): string | number;
  matchPage(pageUrl: string): Promise<BgCoreResponse>;
  /** Returns non-secret menu entries (never passwords, notes, or TOTP secrets). */
  listMenuItems?(pageUrl: string): Promise<InlineMenuItem[] | null>;
  /** Shared background fill entry (isolated world, top frame, non-secret result code). */
  fillItem?(
    tabId: number,
    expectedUrl: string,
    itemId: string,
  ): Promise<{ kind: InlineResultKind; code?: string }>;
  /** On-demand TOTP fill (isolated world, top frame). Must compute the live code ONLY on explicit click and never return it. */
  fillTotp?(
    tabId: number,
    expectedUrl: string,
    itemId: string,
  ): Promise<{ kind: InlineResultKind; code?: string }>;
  /** Generates + fills a password in background; NEVER returns password plaintext. */
  suggestPassword?(
    tabId: number,
    expectedUrl: string,
    bounds: { minLength?: number; maxLength?: number },
  ): Promise<
    | { ok: true; length: number; strength: InlinePasswordStrength; fillCount: number }
    | { ok: false; code: string }
  >;
  /** Undefined without a live index; null when only exact host counts. */
  registrableDomain(host: string): string | null | undefined;
  /** Optional hook notified when inline settings change (e.g. v2 dark auto-save script). */
  onSettingsChanged?(settings: InlineSettings): Promise<void> | void;
}

/** Normalizes a username/email for readable display in the closed Shadow DOM inline menu (capped at 120 chars; CSS handles overflow). */
export function maskUsername(raw: string): string {
  return raw.trim().slice(0, 120);
}

function sanitizeMenuItem(item: InlineMenuItem): InlineMenuItem {
  return {
    itemId: String(item.itemId).slice(0, MAX_ITEM_ID_LEN),
    name: String(item.name ?? '').slice(0, 120),
    usernameMasked: String(item.usernameMasked ?? '').slice(0, 120),
    ...(item.hasTotp === true ? { hasTotp: true } : {}),
  };
}

interface PendingMenuRequest {
  port: ExtPort;
  tabId: number;
  docId: string;
  origin: string;
  lockGen: string | number;
  createdAt: number;
  allowedItemIds: Set<string>;
  totpAllowedItemIds: Set<string>;
}

interface PortSession {
  port: ExtPort;
  tabId: number;
  origin: string;
  host: string;
  docId: string | null;
}

function cleanTabUrl(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.username = '';
    u.password = '';
    return u.href;
  } catch {
    return null;
  }
}

function originOfUrl(cleanUrl: string): string | null {
  try {
    return new URL(cleanUrl).origin;
  } catch {
    return null;
  }
}

function isBoundedString(v: unknown, maxLen: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= maxLen;
}

export function normalizeSiteModes(raw: unknown): Record<string, InlineSiteMode> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const entries: Array<[string, InlineSiteMode]> = [];
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (UNSAFE_OBJECT_KEYS.has(k)) continue;
    const key = normalizeRawSiteKey(k);
    if (!key || typeof v !== 'string' || !SITE_MODES.has(v as InlineSiteMode)) continue;
    entries.push([key, v as InlineSiteMode]);
    if (entries.length >= INLINE_PAUSED_MAX) break;
  }
  return Object.fromEntries(entries);
}

export function normalizeInlineSettings(raw: unknown): InlineSettings {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ...DEFAULT_INLINE_SETTINGS };
  }
  const obj = raw as Record<string, unknown>;
  const out: InlineSettings = {
    enabled: obj.enabled === true,
    honorBwIgnore: obj.honorBwIgnore === true,
  };
  if (typeof obj.openMode === 'string' && OPEN_MODES.has(obj.openMode as InlineOpenMode)) {
    out.openMode = obj.openMode as InlineOpenMode;
  }
  if (obj.siteModes && typeof obj.siteModes === 'object' && !Array.isArray(obj.siteModes)) {
    const modes = normalizeSiteModes(obj.siteModes);
    if (Object.keys(modes).length > 0) {
      out.siteModes = modes;
    }
  }
  return out;
}

/**
 * Resolves effective per-site inline mode while staying backwards-compatible with pausedHosts.
 * Precedence: invalid/missing site or pausedHosts -> 'off'; explicit siteModes -> mode; else openMode (default 'auto').
 */
export function resolveSiteInlineMode(
  settings: InlineSettings,
  siteKey: string | null,
  host: string | null,
  pausedList: readonly string[],
): InlineSiteMode {
  if (!siteKey && !host) return 'off';
  if (isSitePaused(siteKey, host, pausedList)) return 'off';
  const modes = settings.siteModes;
  if (modes) {
    const key = siteKey?.toLowerCase() ?? null;
    const h = host?.toLowerCase() ?? null;
    if (key && !UNSAFE_OBJECT_KEYS.has(key) && Object.prototype.hasOwnProperty.call(modes, key)) {
      const m = modes[key];
      if (m && SITE_MODES.has(m)) return m;
    }
    if (h && !UNSAFE_OBJECT_KEYS.has(h) && Object.prototype.hasOwnProperty.call(modes, h)) {
      const m = modes[h];
      if (m && SITE_MODES.has(m)) return m;
    }
  }
  return settings.openMode === 'icon' ? 'icon' : 'auto';
}

export function updateSiteModes(
  current: Record<string, InlineSiteMode> | undefined,
  siteKey: string,
  mode: InlineSiteMode,
): { ok: true; siteModes: Record<string, InlineSiteMode> } | { ok: false; error: 'limit_reached' } {
  const key = normalizeRawSiteKey(siteKey);
  if (!key || UNSAFE_OBJECT_KEYS.has(key)) {
    return { ok: true, siteModes: normalizeSiteModes(current) };
  }
  const base = normalizeSiteModes(current);
  const exists = Object.prototype.hasOwnProperty.call(base, key);
  if (!exists && Object.keys(base).length >= INLINE_PAUSED_MAX) {
    return { ok: false, error: 'limit_reached' };
  }
  const nextEntries = Object.entries(base).filter(([k]) => k !== key);
  nextEntries.push([key, mode]);
  return { ok: true, siteModes: Object.fromEntries(nextEntries) };
}

export function normalizePausedList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== 'string') continue;
    const key = entry.trim().toLowerCase();
    if (!key || key.length > MAX_SITE_KEY_LEN || seen.has(key)) continue;
    seen.add(key);
    out.push(key);
    if (out.length >= INLINE_PAUSED_MAX) break;
  }
  return out;
}

/**
 * Derives the per-site pause key from a page URL using the PSL core when available.
 * - Registrable domain (e.g. "example.com") for normal hosts.
 * - Exact normalized host for IP literals, localhost, and single-label hosts.
 * - Null when the URL is invalid or non-HTTP(S).
 */
export function inlineSiteKeyFromUrl(
  rawUrl: string | undefined,
  registrableDomain: (host: string) => string | null | undefined,
): string | null {
  const parsed = parsePageUrl(rawUrl);
  if (!parsed) return null;
  const reg = registrableDomain(parsed.host);
  if (typeof reg === 'string' && reg.length > 0) return reg.toLowerCase();
  return parsed.host.toLowerCase();
}

export function normalizeRawSiteKey(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > MAX_SITE_KEY_LEN) return null;
  if (/[\s/\\?#:]/.test(trimmed) && !trimmed.startsWith('[')) return null;
  return parsePageUrl(`https://${trimmed}/`)?.host ?? null;
}

export function isSitePaused(
  siteKey: string | null,
  host: string | null,
  pausedList: readonly string[],
): boolean {
  if (!siteKey && !host) return true;
  const key = siteKey?.toLowerCase() ?? null;
  const h = host?.toLowerCase() ?? null;
  return pausedList.some((entry) => entry === key || entry === h);
}

export function updatePausedList(
  current: readonly string[],
  siteKey: string,
  paused: boolean,
): { ok: true; list: string[] } | { ok: false; error: 'limit_reached' } {
  const key = siteKey.trim().toLowerCase();
  const base = normalizePausedList([...current]);
  if (!paused) {
    return { ok: true, list: base.filter((e) => e !== key) };
  }
  if (base.includes(key)) {
    return { ok: true, list: base };
  }
  if (base.length >= INLINE_PAUSED_MAX) {
    return { ok: false, error: 'limit_reached' };
  }
  return { ok: true, list: [...base, key] };
}

const SUGGEST_MIN_ENTROPY_LENGTH = 8;
const SUGGEST_DEFAULT_LENGTH = 20;
const SUGGEST_MAX_LENGTH = 64;

/**
 * Computes a safe generated password length respecting field minlength/maxlength
 * without silently weakening entropy below 8 characters.
 */
export function computeSuggestLength(
  minLength?: number,
  maxLength?: number,
  defaultLength = SUGGEST_DEFAULT_LENGTH,
): { ok: true; length: number } | { ok: false; code: 'length_too_short' } {
  const validMax =
    typeof maxLength === 'number' && Number.isInteger(maxLength) && maxLength > 0 ? maxLength : undefined;
  const validMin =
    typeof minLength === 'number' && Number.isInteger(minLength) && minLength > 0 ? minLength : undefined;
  if (validMax !== undefined && validMax < SUGGEST_MIN_ENTROPY_LENGTH) {
    return { ok: false, code: 'length_too_short' };
  }
  const base = Math.max(SUGGEST_MIN_ENTROPY_LENGTH, Math.min(defaultLength, SUGGEST_MAX_LENGTH));
  let target = validMin !== undefined ? Math.max(base, Math.min(validMin, SUGGEST_MAX_LENGTH)) : base;
  if (validMax !== undefined && validMax < target) {
    target = validMax;
  }
  return { ok: true, length: target };
}

export function classifyPasswordStrength(length: number): InlinePasswordStrength {
  if (length >= 16) return 'strong';
  if (length >= 12) return 'good';
  return 'fair';
}

function cleanPageUrlForCompare(raw: string | undefined): string {
  if (typeof raw !== 'string') return '';
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    u.hash = '';
    return u.toString();
  } catch {
    return '';
  }
}

/**
 * Fills a freshly generated password into the focused new-password field (+ matching confirm field)
 * via isolated-world top-frame scripting. Never echoes the generated value back.
 */
export async function fillGeneratedPasswordInTab(
  extApi: WebExtApi,
  tabId: number,
  expectedUrl: string,
  password: string,
): Promise<{ ok: true; fillCount: number } | { ok: false; code: string }> {
  const cleanExpected = cleanPageUrlForCompare(expectedUrl);
  if (!cleanExpected || !password) return { ok: false, code: 'blocked' };
  const tab = await extApi.tabs?.get?.(tabId).catch(() => null);
  if (!tab || tab.active === false || cleanPageUrlForCompare(tab.url) !== cleanExpected) {
    return { ok: false, code: 'changed' };
  }
  if (!extApi.scripting?.executeScript) return { ok: false, code: 'unavailable' };
  try {
    const results = await extApi.scripting.executeScript({
      target: { tabId, allFrames: false },
      world: 'ISOLATED',
      args: [password, cleanExpected],
      func: (pw: string, expected: string): { ok: true; count: number } | { ok: false; code: string } => {
        try {
          const curUrl = new URL(window.location.href);
          curUrl.hash = '';
          if (curUrl.toString() !== expected) return { ok: false, code: 'changed' };
        } catch {
          return { ok: false, code: 'blocked' };
        }
        const active = document.activeElement;
        if (!(active instanceof HTMLInputElement)) return { ok: false, code: 'no_field' };
        if (active.type.toLowerCase() !== 'password') return { ok: false, code: 'no_field' };
        if (active.disabled || active.readOnly || active.hidden || active.hasAttribute('data-nkignore')) {
          return { ok: false, code: 'no_field' };
        }
        const acTokens = (el: HTMLInputElement) =>
          (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).filter(Boolean);
        const activeAc = acTokens(active);
        if (activeAc.includes('current-password')) return { ok: false, code: 'no_field' };
        const isVisible = (el: HTMLInputElement) => {
          if (el.hidden || el.disabled || el.readOnly || el.hasAttribute('data-nkignore')) return false;
          const st = window.getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        };
        if (!isVisible(active)) return { ok: false, code: 'no_field' };

        const scopeInputs = (): HTMLInputElement[] => {
          if (active.form) {
            return Array.from(active.form.querySelectorAll('input[type="password"]')) as HTMLInputElement[];
          }
          let cur: Element | null = active.parentElement;
          for (let i = 0; i < 3 && cur; i++) {
            const tag = cur.tagName.toUpperCase();
            if (tag === 'BODY' || tag === 'HTML') break;
            const pws = Array.from(cur.querySelectorAll('input[type="password"]')) as HTMLInputElement[];
            if (pws.some((p) => p !== active && isVisible(p))) return pws;
            if (cur.getAttribute('role')?.toLowerCase() === 'form') return pws;
            cur = cur.parentElement;
          }
          return [active];
        };

        const CONFIRM_RE = /confirm|repeat|re-?enter|retype|verify|again|match|pass2|pw2|pwd2/i;
        const CURRENT_OR_OLD_RE = /\b(current|old|existing|prev(?:ious)?)\b/i;
        const fieldMeta = (el: HTMLInputElement) =>
          `${el.name} ${el.id} ${el.placeholder} ${el.getAttribute('aria-label') ?? ''}`;
        const candidates = scopeInputs().filter(
          (el) =>
            el !== active &&
            isVisible(el) &&
            !acTokens(el).includes('current-password') &&
            !CURRENT_OR_OLD_RE.test(fieldMeta(el)),
        );
        const confirmTargets = candidates.filter((el) => {
          return acTokens(el).includes('new-password') || CONFIRM_RE.test(fieldMeta(el));
        });
        const targets = [active];
        if (confirmTargets.length > 0) {
          targets.push(confirmTargets[0]!);
        } else if (
          candidates.length === 1 &&
          (active.compareDocumentPosition(candidates[0]!) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0
        ) {
          targets.push(candidates[0]!);
        }

        const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        let filled = 0;
        for (const el of targets) {
          if (el.maxLength > 0 && pw.length > el.maxLength) continue;
          if (nativeSetter) {
            nativeSetter.call(el, pw);
          } else {
            el.value = pw;
          }
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
          filled++;
        }
        return filled > 0 ? { ok: true, count: filled } : { ok: false, code: 'no_field' };
      },
    });
    const out = results?.[0]?.result as { ok: true; count: number } | { ok: false; code: string } | undefined;
    if (!out || !out.ok) return { ok: false, code: out?.code ?? 'blocked' };
    return { ok: true, fillCount: out.count };
  } catch {
    return { ok: false, code: 'blocked' };
  }
}

export function parseInlineMessage(raw: unknown): InlineToBgMessage | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const m = raw as Record<string, unknown>;
  switch (m.t) {
    case 'hello':
      if (!isBoundedString(m.docId, MAX_DOC_ID_LEN) || !isBoundedString(m.origin, MAX_ORIGIN_LEN)) {
        return null;
      }
      return { t: 'hello', docId: m.docId, origin: m.origin };

    case 'field':
      if (
        !isBoundedString(m.docId, MAX_DOC_ID_LEN) ||
        !isBoundedString(m.formNonce, MAX_NONCE_LEN) ||
        typeof m.kind !== 'string' ||
        !FIELD_KINDS.has(m.kind as InlineFieldKind) ||
        typeof m.hasPassword !== 'boolean' ||
        typeof m.isSignup !== 'boolean' ||
        typeof m.isPasswordChange !== 'boolean'
      ) {
        return null;
      }
      return {
        t: 'field',
        docId: m.docId,
        formNonce: m.formNonce,
        kind: m.kind as InlineFieldKind,
        hasPassword: m.hasPassword,
        isSignup: m.isSignup,
        isPasswordChange: m.isPasswordChange,
        ...(typeof m.isSuggest === 'boolean' ? { isSuggest: m.isSuggest } : {}),
      };

    case 'openMenu':
      if (
        !isBoundedString(m.docId, MAX_DOC_ID_LEN) ||
        !isBoundedString(m.formNonce, MAX_NONCE_LEN) ||
        !isBoundedString(m.origin, MAX_ORIGIN_LEN) ||
        !isBoundedString(m.requestId, MAX_REQUEST_ID_LEN)
      ) {
        return null;
      }
      return {
        t: 'openMenu',
        docId: m.docId,
        formNonce: m.formNonce,
        origin: m.origin,
        requestId: m.requestId,
        ...(typeof m.fieldKind === 'string' && FIELD_KINDS.has(m.fieldKind as InlineFieldKind)
          ? { fieldKind: m.fieldKind as InlineFieldKind }
          : {}),
      };

    case 'select':
      if (
        !isBoundedString(m.docId, MAX_DOC_ID_LEN) ||
        !isBoundedString(m.requestId, MAX_REQUEST_ID_LEN) ||
        !isBoundedString(m.itemId, MAX_ITEM_ID_LEN)
      ) {
        return null;
      }
      return {
        t: 'select',
        docId: m.docId,
        requestId: m.requestId,
        itemId: m.itemId,
      };

    case 'fillTotp':
      if (
        !isBoundedString(m.docId, MAX_DOC_ID_LEN) ||
        !isBoundedString(m.requestId, MAX_REQUEST_ID_LEN) ||
        !isBoundedString(m.itemId, MAX_ITEM_ID_LEN)
      ) {
        return null;
      }
      return {
        t: 'fillTotp',
        docId: m.docId,
        requestId: m.requestId,
        itemId: m.itemId,
      };

    case 'suggest': {
      if (
        !isBoundedString(m.docId, MAX_DOC_ID_LEN) ||
        !isBoundedString(m.formNonce, MAX_NONCE_LEN) ||
        !isBoundedString(m.origin, MAX_ORIGIN_LEN) ||
        !isBoundedString(m.requestId, MAX_REQUEST_ID_LEN)
      ) {
        return null;
      }
      const parseBound = (v: unknown): number | undefined =>
        typeof v === 'number' && Number.isInteger(v) && v > 0 && v <= 512 ? v : undefined;
      const minLength = parseBound(m.minLength);
      const maxLength = parseBound(m.maxLength);
      return {
        t: 'suggest',
        docId: m.docId,
        formNonce: m.formNonce,
        origin: m.origin,
        requestId: m.requestId,
        ...(minLength !== undefined ? { minLength } : {}),
        ...(maxLength !== undefined ? { maxLength } : {}),
      };
    }

    default:
      return null;
  }
}

export interface InlineRateLimiter {
  allowMessage(tabId: number): boolean;
  allowMenuOpen(tabId: number): boolean;
  clearTab(tabId: number): void;
}

export function createInlineRateLimiter(now: () => number = () => Date.now()): InlineRateLimiter {
  const msgTimes = new Map<number, number[]>();
  const menuTimes = new Map<number, number[]>();

  function allow(map: Map<number, number[]>, tabId: number, limit: number): boolean {
    const t = now();
    const cutoff = t - INLINE_RATE_WINDOW_MS;
    const prev = map.get(tabId);
    const fresh = prev ? prev.filter((ts) => ts > cutoff) : [];
    if (fresh.length >= limit) {
      map.set(tabId, fresh);
      return false;
    }
    fresh.push(t);
    map.set(tabId, fresh);
    return true;
  }

  return {
    allowMessage: (tabId) => allow(msgTimes, tabId, INLINE_MSG_RATE_LIMIT),
    allowMenuOpen: (tabId) => allow(menuTimes, tabId, INLINE_MENU_RATE_LIMIT),
    clearTab: (tabId) => {
      msgTimes.delete(tabId);
      menuTimes.delete(tabId);
    },
  };
}

export const INJECT_OPEN_TABS_MAX = 50;
export const INJECT_OPEN_TABS_CONCURRENCY = 5;

/**
 * Best-effort injection of an isolated top-frame content script into eligible open HTTP(S) tabs
 * (active tabs first, capped with bounded concurrency) so enabling inline autofill / auto-save
 * works immediately without reloading open tabs.
 */
export async function injectScriptIntoOpenTabs(
  extApi: WebExtApi,
  file: string,
  shouldSkipUrl?: (url: string) => boolean | Promise<boolean>,
): Promise<void> {
  if (!extApi.tabs?.query || !extApi.scripting?.executeScript) return;
  try {
    const queried = await extApi.tabs.query({});
    const active: Array<{ id: number; url: string }> = [];
    const background: Array<{ id: number; url: string }> = [];
    const seen = new Set<number>();

    for (const tab of queried) {
      if (!tab || typeof tab.id !== 'number' || !Number.isInteger(tab.id) || tab.id < 0 || typeof tab.url !== 'string') continue;
      if (tab.discarded === true || seen.has(tab.id)) continue;
      if (!parsePageUrl(tab.url)) continue;
      seen.add(tab.id);
      if (tab.active) {
        active.push({ id: tab.id, url: tab.url });
      } else {
        background.push({ id: tab.id, url: tab.url });
      }
    }

    const targets: number[] = [];
    for (const tab of [...active, ...background]) {
      if (targets.length >= INJECT_OPEN_TABS_MAX) break;
      if (shouldSkipUrl) {
        try {
          if (await shouldSkipUrl(tab.url)) continue;
        } catch {
          continue;
        }
      }
      targets.push(tab.id);
    }

    if (targets.length === 0) return;

    const exec = extApi.scripting.executeScript as unknown as (injection: {
      target: { tabId: number; allFrames?: boolean };
      files: string[];
      world?: 'ISOLATED' | 'MAIN';
    }) => Promise<unknown>;

    let nextIdx = 0;
    const workerCount = Math.min(INJECT_OPEN_TABS_CONCURRENCY, targets.length);
    const workers = Array.from({ length: workerCount }, async () => {
      while (nextIdx < targets.length) {
        const tabId = targets[nextIdx++]!;
        try {
          await exec({
            target: { tabId, allFrames: false },
            files: [file],
            world: 'ISOLATED',
          });
        } catch {
          // Restricted/closed tabs fail closed; already-injected tabs skip via their global guard symbol.
        }
      }
    });
    await Promise.all(workers);
  } catch {
    // Query failures fail closed so enabling never aborts settings persistence.
  }
}

export function createInlineHandler(deps: InlineDeps) {
  const { ext } = deps;
  const nowFn = deps.now ?? (() => Date.now());
  const limiter = createInlineRateLimiter(nowFn);
  const sessions = new Map<ExtPort, PortSession>();
  const pendingRequests = new Map<string, PendingMenuRequest>();

  const clearPendingForPort = (port: ExtPort): void => {
    for (const [id, entry] of pendingRequests) {
      if (entry.port === port) pendingRequests.delete(id);
    }
  };

  const clearPendingForTab = (tabId: number): void => {
    for (const [id, entry] of pendingRequests) {
      if (entry.tabId === tabId) pendingRequests.delete(id);
    }
  };

  const sweepExpiredRequests = (): void => {
    const t = nowFn();
    for (const [id, entry] of pendingRequests) {
      if (t - entry.createdAt > INLINE_REQUEST_TTL_MS) {
        pendingRequests.delete(id);
      }
    }
  };

  const currentLockGen = (): string | number => deps.getLockGen?.() ?? 0;

  const post = (port: ExtPort, msg: BgToInlineMessage): void => {
    try {
      port.postMessage(msg);
    } catch {
      sessions.delete(port);
    }
  };

  async function readSettings(): Promise<InlineSettings> {
    try {
      const raw = await ext.storage.local.get(LOCAL_INLINE_SETTINGS);
      return normalizeInlineSettings(raw[LOCAL_INLINE_SETTINGS]);
    } catch {
      return { ...DEFAULT_INLINE_SETTINGS };
    }
  }

  async function readPausedList(): Promise<string[]> {
    try {
      const raw = await ext.storage.local.get(LOCAL_INLINE_PAUSED);
      return normalizePausedList(raw[LOCAL_INLINE_PAUSED]);
    } catch {
      return [];
    }
  }

  async function syncScriptRegistration(enabled: boolean): Promise<boolean> {
    const scripting = ext.scripting;
    if (!scripting?.registerContentScripts || !scripting?.unregisterContentScripts) {
      return true;
    }
    try {
      if (enabled) {
        const existing = await scripting.getRegisteredContentScripts?.({ ids: [INLINE_SCRIPT_ID] });
        if (!existing || existing.length === 0) {
          await scripting.registerContentScripts([
            {
              id: INLINE_SCRIPT_ID,
              matches: [...INLINE_MATCHES],
              js: [INLINE_SCRIPT_FILE],
              runAt: 'document_idle',
              allFrames: false,
              world: 'ISOLATED',
              persistAcrossSessions: true,
            },
          ]);
        }
      } else {
        const existing = await scripting
          .getRegisteredContentScripts?.({ ids: [INLINE_SCRIPT_ID] })
          .catch(() => undefined);
        if (!scripting.getRegisteredContentScripts || !existing || existing.length > 0) {
          await scripting.unregisterContentScripts({ ids: [INLINE_SCRIPT_ID] }).catch(() => {});
        }
      }
      return true;
    } catch {
      return false;
    }
  }

  async function reconcileScriptRegistration(): Promise<boolean> {
    const settings = await readSettings();
    return syncScriptRegistration(settings.enabled);
  }

  async function buildSnapshot(pageUrl?: string): Promise<BgInlineStateSnapshot> {
    const [settings, pausedList] = await Promise.all([readSettings(), readPausedList()]);
    const parsed = parsePageUrl(pageUrl);
    const siteKey = parsed ? inlineSiteKeyFromUrl(pageUrl, deps.registrableDomain) : null;
    const openMode: InlineOpenMode = settings.openMode === 'icon' ? 'icon' : 'auto';
    const siteMode: InlineSiteMode = parsed
      ? resolveSiteInlineMode(settings, siteKey, parsed.host, pausedList)
      : openMode;
    const paused = parsed ? siteMode === 'off' : false;
    return {
      enabled: settings.enabled,
      honorBwIgnore: settings.honorBwIgnore,
      pausedCount: pausedList.length,
      pausedList,
      siteKey,
      paused,
      openMode,
      siteMode,
      ...(settings.siteModes ? { siteModes: settings.siteModes } : {}),
    };
  }

  async function broadcastState(): Promise<void> {
    if (sessions.size === 0 && pendingRequests.size === 0) return;
    const [settings, pausedList, unlocked] = await Promise.all([
      readSettings(),
      readPausedList(),
      deps.isUnlocked().catch(() => false),
    ]);
    if (!settings.enabled || !unlocked) {
      pendingRequests.clear();
    }
    for (const [port, s] of [...sessions]) {
      const siteKey = inlineSiteKeyFromUrl(s.origin, deps.registrableDomain);
      const siteMode = resolveSiteInlineMode(settings, siteKey, s.host, pausedList);
      const paused = siteMode === 'off';
      if (paused) clearPendingForPort(port);
      post(port, {
        t: 'state',
        enabled: settings.enabled,
        paused,
        locked: !unlocked,
        honorBwIgnore: settings.honorBwIgnore,
        ...(siteMode !== 'auto' || settings.openMode !== undefined || settings.siteModes !== undefined
          ? { openMode: siteMode }
          : {}),
      });
      if (!settings.enabled) {
        post(port, { t: 'close' });
      }
    }
  }

  async function handleTabRemoved(tabId: number): Promise<void> {
    limiter.clearTab(tabId);
    clearPendingForTab(tabId);
    for (const [port, s] of [...sessions]) {
      if (s.tabId === tabId) {
        sessions.delete(port);
        try {
          port.disconnect();
        } catch {}
      }
    }
  }

  ext.tabs?.onRemoved?.addListener((tabId) => {
    void handleTabRemoved(tabId);
  });

  async function handlePermissionsRemoved(perms: { origins?: string[] }): Promise<void> {
    const origins = perms?.origins;
    if (!Array.isArray(origins) || origins.length === 0) return;
    const revoked = origins.some((o) =>
      (INLINE_MATCHES as readonly string[]).includes(o),
    );
    if (!revoked) return;
    pendingRequests.clear();
    const current = await readSettings();
    if (current.enabled) {
      await ext.storage.local
        .set({ [LOCAL_INLINE_SETTINGS]: { ...current, enabled: false } })
        .catch(() => {});
    }
    await syncScriptRegistration(false);
    // Broadcast disabled state + close even if storage.local.set failed (fail closed).
    const pausedList = await readPausedList();
    for (const [port, s] of [...sessions]) {
      const siteKey = inlineSiteKeyFromUrl(s.origin, deps.registrableDomain);
      const paused = isSitePaused(siteKey, s.host, pausedList);
      post(port, {
        t: 'state',
        enabled: false,
        paused,
        locked: true,
        honorBwIgnore: current.honorBwIgnore,
      });
      post(port, { t: 'close' });
      sessions.delete(port);
      try {
        port.disconnect();
      } catch {}
    }
  }

  ext.permissions?.onRemoved?.addListener((perms) => {
    void handlePermissionsRemoved(perms);
  });

  async function verifyTabUrl(port: ExtPort, tabId: number): Promise<string | null> {
    if (!ext.tabs?.get) return null;
    let tabUrl: string | undefined;
    try {
      const tab = await ext.tabs.get(tabId);
      tabUrl = tab?.url;
    } catch {
      return null;
    }
    if (!isAllowedContentSender(port.sender, ext.runtime.id, tabUrl)) {
      return null;
    }
    return cleanTabUrl(tabUrl);
  }

  function handleInlinePort(port: ExtPort): void {
    if (port.name !== INLINE_PORT) {
      port.disconnect();
      return;
    }
    const tabId = port.sender?.tab?.id;
    if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0) {
      port.disconnect();
      return;
    }

    // Queue messages so initial tab verification completes before the first message runs.
    let session: PortSession | null = null;
    let closed = false;
    let chain = Promise.resolve();

    const closePort = () => {
      if (closed) return;
      closed = true;
      clearPendingForPort(port);
      sessions.delete(port);
      try {
        port.disconnect();
      } catch {}
    };

    port.onDisconnect.addListener(() => {
      const g = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
      void g.chrome?.runtime?.lastError;
      void g.browser?.runtime?.lastError;
      closed = true;
      clearPendingForPort(port);
      sessions.delete(port);
    });

    const ready = (async () => {
      const cleanUrl = await verifyTabUrl(port, tabId);
      if (!cleanUrl || closed) {
        closePort();
        return;
      }
      const origin = originOfUrl(cleanUrl);
      const parsed = parsePageUrl(cleanUrl);
      if (!origin || !parsed) {
        closePort();
        return;
      }
      session = { port, tabId, origin, host: parsed.host, docId: null };
      sessions.set(port, session);
    })();

    port.onMessage.addListener((raw) => {
      chain = chain
        .then(async () => {
          await ready;
          if (closed || !session) return;

          if (!limiter.allowMessage(session.tabId)) {
            return;
          }

          const msg = parseInlineMessage(raw);
          if (!msg) {
            closePort();
            return;
          }

          const freshUrl = await verifyTabUrl(port, session.tabId);
          const freshOrigin = freshUrl ? originOfUrl(freshUrl) : null;
          if (!freshUrl || !freshOrigin || freshOrigin !== session.origin || closed) {
            post(port, { t: 'close' });
            closePort();
            return;
          }

          if (msg.t === 'hello') {
            if (msg.origin !== session.origin) {
              post(port, { t: 'close' });
              closePort();
              return;
            }
            session.docId = msg.docId;
            const [settings, pausedList, unlocked] = await Promise.all([
              readSettings(),
              readPausedList(),
              deps.isUnlocked().catch(() => false),
            ]);
            const siteKey = inlineSiteKeyFromUrl(freshUrl, deps.registrableDomain);
            const siteMode = resolveSiteInlineMode(settings, siteKey, session.host, pausedList);
            const paused = siteMode === 'off';
            post(port, {
              t: 'state',
              enabled: settings.enabled,
              paused,
              locked: !unlocked,
              honorBwIgnore: settings.honorBwIgnore,
              ...(siteMode !== 'auto' || settings.openMode !== undefined || settings.siteModes !== undefined
                ? { openMode: siteMode }
                : {}),
            });
            return;
          }

          if (!session.docId || msg.docId !== session.docId) {
            return;
          }

          if (msg.t === 'field') {
            const [settings, pausedList, unlocked] = await Promise.all([
              readSettings(),
              readPausedList(),
              deps.isUnlocked().catch(() => false),
            ]);
            if (!settings.enabled) {
              post(port, {
                t: 'state',
                enabled: false,
                paused: true,
                locked: !unlocked,
                honorBwIgnore: settings.honorBwIgnore,
                openMode: 'off',
              });
              post(port, { t: 'field', state: 'none' });
              return;
            }
            const preSiteKey = inlineSiteKeyFromUrl(freshUrl, deps.registrableDomain);
            if (resolveSiteInlineMode(settings, preSiteKey, session.host, pausedList) === 'off') {
              post(port, { t: 'field', state: 'paused' });
              return;
            }
            if (!unlocked) {
              post(port, { t: 'field', state: 'locked' });
              return;
            }
            if (msg.isSignup || msg.isPasswordChange) {
              post(port, {
                t: 'field',
                state: msg.isSuggest === true && msg.kind === 'password' && deps.suggestPassword ? 'suggest' : 'nologin',
              });
              return;
            }
            const matched = await deps.matchPage(freshUrl);
            if (!matched.coreAvailable) {
              post(port, {
                t: 'field',
                state: matched.reason === 'locked' ? 'locked' : 'none',
              });
              return;
            }
            // Re-check pause/mode after coreIndex warms so PSL domain keys are honored on first wake.
            const postSiteKey =
              typeof matched.pageDomain === 'string' && matched.pageDomain.length > 0
                ? matched.pageDomain.toLowerCase()
                : session.host;
            if (resolveSiteInlineMode(settings, postSiteKey, session.host, pausedList) === 'off') {
              post(port, { t: 'field', state: 'paused' });
              return;
            }
            // Metadata/state only: never return item IDs, names, usernames, TOTP codes, or secrets.
            post(port, {
              t: 'field',
              state: matched.totalMatched > 0 ? 'available' : 'none',
            });
            return;
          }

          if (msg.t === 'openMenu') {
            if (msg.origin !== session.origin) return;
            sweepExpiredRequests();
            clearPendingForPort(port);
            if (!limiter.allowMenuOpen(session.tabId)) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            const [settings, pausedList, unlocked] = await Promise.all([
              readSettings(),
              readPausedList(),
              deps.isUnlocked().catch(() => false),
            ]);
            const preSiteKey = inlineSiteKeyFromUrl(freshUrl, deps.registrableDomain);
            if (
              !settings.enabled ||
              !unlocked ||
              resolveSiteInlineMode(settings, preSiteKey, session.host, pausedList) === 'off'
            ) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            const matched = await deps.matchPage(freshUrl);
            if (!matched.coreAvailable || matched.totalMatched === 0) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            const postSiteKey =
              typeof matched.pageDomain === 'string' && matched.pageDomain.length > 0
                ? matched.pageDomain.toLowerCase()
                : session.host;
            if (resolveSiteInlineMode(settings, postSiteKey, session.host, pausedList) === 'off') {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            if (!deps.listMenuItems) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            const lockGenBefore = currentLockGen();
            const rawItems = await deps.listMenuItems(freshUrl);
            if (!rawItems || rawItems.length === 0 || currentLockGen() !== lockGenBefore || closed) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            const sanitized = rawItems.slice(0, 50).map(sanitizeMenuItem);
            const items = msg.fieldKind === 'otp' ? sanitized.filter((x) => x.hasTotp === true) : sanitized;
            if (items.length === 0) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            pendingRequests.set(msg.requestId, {
              port,
              tabId: session.tabId,
              docId: msg.docId,
              origin: session.origin,
              lockGen: lockGenBefore,
              createdAt: nowFn(),
              allowedItemIds: new Set(items.map((x) => x.itemId)),
              totpAllowedItemIds: new Set(items.filter((x) => x.hasTotp === true).map((x) => x.itemId)),
            });
            post(port, { t: 'menu', requestId: msg.requestId, items });
            return;
          }

          if (msg.t === 'select' || msg.t === 'fillTotp') {
            sweepExpiredRequests();
            const entry = pendingRequests.get(msg.requestId);
            // Single-use: consume immediately even before awaiting fill.
            pendingRequests.delete(msg.requestId);
            if (!entry) {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'expired' });
              return;
            }
            const allowedSet = msg.t === 'fillTotp' ? entry.totpAllowedItemIds : entry.allowedItemIds;
            if (
              entry.port !== port ||
              entry.tabId !== session.tabId ||
              entry.docId !== msg.docId ||
              entry.origin !== session.origin ||
              nowFn() - entry.createdAt > INLINE_REQUEST_TTL_MS ||
              !allowedSet.has(msg.itemId)
            ) {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'changed' });
              return;
            }
            if (currentLockGen() !== entry.lockGen) {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'locked' });
              return;
            }
            const [settings, pausedList, unlocked] = await Promise.all([
              readSettings(),
              readPausedList(),
              deps.isUnlocked().catch(() => false),
            ]);
            if (!settings.enabled || !unlocked) {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'locked' });
              return;
            }
            const preSiteKey = inlineSiteKeyFromUrl(freshUrl, deps.registrableDomain);
            if (resolveSiteInlineMode(settings, preSiteKey, session.host, pausedList) === 'off') {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'paused' });
              return;
            }
            const handler = msg.t === 'fillTotp' ? deps.fillTotp : deps.fillItem;
            if (!handler) {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'unavailable' });
              return;
            }
            if (currentLockGen() !== entry.lockGen) {
              post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'locked' });
              return;
            }
            const res = await handler(session.tabId, freshUrl, msg.itemId);
            post(port, {
              t: 'result',
              requestId: msg.requestId,
              kind: res.kind,
              ...(res.code ? { code: res.code } : {}),
            });
            return;
          }

          if (msg.t === 'suggest') {
            if (msg.origin !== session.origin) return;
            if (!limiter.allowMenuOpen(session.tabId)) {
              post(port, { t: 'suggested', requestId: msg.requestId, ok: false, code: 'rate_limited' });
              return;
            }
            const [settings, pausedList, unlocked] = await Promise.all([
              readSettings(),
              readPausedList(),
              deps.isUnlocked().catch(() => false),
            ]);
            const preSiteKey = inlineSiteKeyFromUrl(freshUrl, deps.registrableDomain);
            if (!settings.enabled || !unlocked) {
              post(port, { t: 'suggested', requestId: msg.requestId, ok: false, code: 'locked' });
              return;
            }
            if (resolveSiteInlineMode(settings, preSiteKey, session.host, pausedList) === 'off') {
              post(port, { t: 'suggested', requestId: msg.requestId, ok: false, code: 'paused' });
              return;
            }
            if (!deps.suggestPassword) {
              post(port, { t: 'suggested', requestId: msg.requestId, ok: false, code: 'unavailable' });
              return;
            }
            const lockGenBefore = currentLockGen();
            const res = await deps.suggestPassword(session.tabId, freshUrl, {
              ...(msg.minLength !== undefined ? { minLength: msg.minLength } : {}),
              ...(msg.maxLength !== undefined ? { maxLength: msg.maxLength } : {}),
            });
            if (closed || currentLockGen() !== lockGenBefore) {
              post(port, { t: 'suggested', requestId: msg.requestId, ok: false, code: 'locked' });
              return;
            }
            if (!res.ok) {
              post(port, { t: 'suggested', requestId: msg.requestId, ok: false, code: res.code });
              return;
            }
            // Non-secret confirmation only: NEVER send generated password plaintext to content scripts.
            post(port, {
              t: 'suggested',
              requestId: msg.requestId,
              ok: true,
              length: res.length,
              strength: res.strength,
              fillCount: res.fillCount,
            });
          }
        })
        .catch(() => {
          closePort();
        });
    });
  }

  async function handleMessage(req: BgInlineRequest): Promise<BgInlineResponse> {
    if (req.type === 'getInlineState') {
      return { ok: true, ...(await buildSnapshot(req.pageUrl)) };
    }

    if (req.type === 'setInlineSettings') {
      const current = await readSettings();
      const next: InlineSettings = {
        enabled: typeof req.enabled === 'boolean' ? req.enabled : current.enabled,
        honorBwIgnore:
          typeof req.honorBwIgnore === 'boolean' ? req.honorBwIgnore : current.honorBwIgnore,
        ...(typeof req.openMode === 'string' && OPEN_MODES.has(req.openMode)
          ? { openMode: req.openMode }
          : current.openMode
            ? { openMode: current.openMode }
            : {}),
        ...(current.siteModes ? { siteModes: current.siteModes } : {}),
      };
      if (next.enabled !== current.enabled) {
        const regOk = await syncScriptRegistration(next.enabled);
        if (!regOk) {
          return { ok: false, error: 'script_failed' };
        }
      }
      try {
        await ext.storage.local.set({ [LOCAL_INLINE_SETTINGS]: next });
      } catch {
        if (next.enabled !== current.enabled) {
          await syncScriptRegistration(current.enabled).catch(() => {});
        }
        return { ok: false, error: 'storage_failed' };
      }
      if (next.enabled !== current.enabled) {
        if (next.enabled) {
          const pausedList = await readPausedList();
          await injectScriptIntoOpenTabs(ext, INLINE_SCRIPT_FILE, (url) => {
            const parsed = parsePageUrl(url);
            if (!parsed) return true;
            const siteKey = inlineSiteKeyFromUrl(url, deps.registrableDomain);
            return resolveSiteInlineMode(next, siteKey, parsed.host, pausedList) === 'off';
          });
        }
        await deps.onSettingsChanged?.(next);
      }
      await broadcastState();
      return { ok: true, ...(await buildSnapshot()) };
    }

    if (req.type === 'setInlineSitePaused') {
      const key =
        req.pageUrl !== undefined
          ? inlineSiteKeyFromUrl(req.pageUrl, deps.registrableDomain)
          : normalizeRawSiteKey(req.siteKey);
      if (!key) {
        return { ok: false, error: 'invalid_site' };
      }
      const current = await readPausedList();
      const updated = updatePausedList(current, key, req.paused === true);
      if (!updated.ok) {
        return { ok: false, error: updated.error };
      }
      try {
        await ext.storage.local.set({ [LOCAL_INLINE_PAUSED]: updated.list });
      } catch {
        return { ok: false, error: 'storage_failed' };
      }
      await broadcastState();
      return { ok: true, ...(await buildSnapshot(req.pageUrl)) };
    }

    if (req.type === 'setInlineSiteMode') {
      const key =
        req.pageUrl !== undefined
          ? inlineSiteKeyFromUrl(req.pageUrl, deps.registrableDomain)
          : normalizeRawSiteKey(req.siteKey);
      if (!key || typeof req.mode !== 'string' || !SITE_MODES.has(req.mode)) {
        return { ok: false, error: 'invalid_site' };
      }
      const [current, pausedList] = await Promise.all([readSettings(), readPausedList()]);
      const updated = updateSiteModes(current.siteModes, key, req.mode);
      if (!updated.ok) {
        return { ok: false, error: updated.error };
      }
      const next: InlineSettings = {
        ...current,
        siteModes: updated.siteModes,
      };
      const updates: Record<string, unknown> = { [LOCAL_INLINE_SETTINGS]: next };
      if (req.mode !== 'off' && isSitePaused(key, key, pausedList)) {
        const unpaused = updatePausedList(pausedList, key, false);
        if (unpaused.ok) {
          updates[LOCAL_INLINE_PAUSED] = unpaused.list;
        }
      }
      try {
        await ext.storage.local.set(updates);
      } catch {
        return { ok: false, error: 'storage_failed' };
      }
      await broadcastState();
      return { ok: true, ...(await buildSnapshot(req.pageUrl)) };
    }

    return { ok: false, error: 'invalid_site' };
  }

  /** Called on sign-out/reset so dynamic script and open ports shut down immediately. */
  async function reset(): Promise<void> {
    pendingRequests.clear();
    await syncScriptRegistration(false);
    for (const port of [...sessions.keys()]) {
      post(port, { t: 'close' });
      sessions.delete(port);
      try {
        port.disconnect();
      } catch {}
    }
  }

  return {
    handleInlinePort,
    handleMessage,
    notifyStateChanged: broadcastState,
    syncScriptRegistration,
    reconcileScriptRegistration,
    reset,
    /** Exposed for tests. */
    rateLimiter: limiter,
  };
}
