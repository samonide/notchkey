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
  INLINE_SCRIPT_FILE,
  INLINE_SCRIPT_ID,
  type BgInlineRequest,
  type BgInlineResponse,
  type BgInlineStateSnapshot,
  type BgToInlineMessage,
  type InlineFieldKind,
  type InlineSettings,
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

const FIELD_KINDS = new Set<InlineFieldKind>(['username', 'password', 'username-only']);

export interface InlineDeps {
  ext: WebExtApi;
  now?: () => number;
  isUnlocked(): Promise<boolean>;
  matchPage(pageUrl: string): Promise<BgCoreResponse>;
  /** Undefined without a live index; null when only exact host counts. */
  registrableDomain(host: string): string | null | undefined;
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

export function normalizeInlineSettings(raw: unknown): InlineSettings {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ...DEFAULT_INLINE_SETTINGS };
  }
  const obj = raw as Record<string, unknown>;
  return {
    enabled: obj.enabled === true,
    honorBwIgnore: obj.honorBwIgnore === true,
  };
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

export function createInlineHandler(deps: InlineDeps) {
  const { ext } = deps;
  const nowFn = deps.now ?? (() => Date.now());
  const limiter = createInlineRateLimiter(nowFn);
  const sessions = new Map<ExtPort, PortSession>();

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
    const paused = parsed ? isSitePaused(siteKey, parsed.host, pausedList) : false;
    return {
      enabled: settings.enabled,
      honorBwIgnore: settings.honorBwIgnore,
      pausedCount: pausedList.length,
      pausedList,
      siteKey,
      paused,
    };
  }

  async function broadcastState(): Promise<void> {
    if (sessions.size === 0) return;
    const [settings, pausedList, unlocked] = await Promise.all([
      readSettings(),
      readPausedList(),
      deps.isUnlocked().catch(() => false),
    ]);
    for (const [port, s] of [...sessions]) {
      const siteKey = inlineSiteKeyFromUrl(s.origin, deps.registrableDomain);
      const paused = isSitePaused(siteKey, s.host, pausedList);
      post(port, {
        t: 'state',
        enabled: settings.enabled,
        paused,
        locked: !unlocked,
        honorBwIgnore: settings.honorBwIgnore,
      });
      if (!settings.enabled) {
        post(port, { t: 'close' });
      }
    }
  }

  async function handleTabRemoved(tabId: number): Promise<void> {
    limiter.clearTab(tabId);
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
      sessions.delete(port);
      try {
        port.disconnect();
      } catch {}
    };

    port.onDisconnect.addListener(() => {
      closed = true;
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
            const paused = isSitePaused(siteKey, session.host, pausedList);
            post(port, {
              t: 'state',
              enabled: settings.enabled,
              paused,
              locked: !unlocked,
              honorBwIgnore: settings.honorBwIgnore,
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
              });
              post(port, { t: 'field', state: 'none' });
              return;
            }
            const preSiteKey = inlineSiteKeyFromUrl(freshUrl, deps.registrableDomain);
            if (isSitePaused(preSiteKey, session.host, pausedList)) {
              post(port, { t: 'field', state: 'paused' });
              return;
            }
            if (!unlocked) {
              post(port, { t: 'field', state: 'locked' });
              return;
            }
            if (msg.isSignup || msg.isPasswordChange) {
              post(port, { t: 'field', state: 'nologin' });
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
            // Re-check pause list after coreIndex warms so PSL domain keys are honored on first wake.
            const postSiteKey =
              typeof matched.pageDomain === 'string' && matched.pageDomain.length > 0
                ? matched.pageDomain.toLowerCase()
                : session.host;
            if (isSitePaused(postSiteKey, session.host, pausedList)) {
              post(port, { t: 'field', state: 'paused' });
              return;
            }
            // PR 1 dark: metadata/state only — never return item IDs, names, usernames, or secrets.
            post(port, {
              t: 'field',
              state: matched.totalMatched > 0 ? 'available' : 'none',
            });
            return;
          }

          if (msg.t === 'openMenu') {
            if (msg.origin !== session.origin) return;
            if (!limiter.allowMenuOpen(session.tabId)) {
              post(port, { t: 'menu', requestId: msg.requestId, items: [] });
              return;
            }
            // PR 1 dark: UI and fill wiring land in PR 2; always return empty list.
            post(port, { t: 'menu', requestId: msg.requestId, items: [] });
            return;
          }

          if (msg.t === 'select') {
            // PR 1 dark: fill wiring lands in PR 2.
            post(port, { t: 'result', requestId: msg.requestId, kind: 'stop', code: 'unavailable' });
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

    return { ok: false, error: 'invalid_site' };
  }

  /** Called on sign-out/reset so dynamic script and open ports shut down immediately. */
  async function reset(): Promise<void> {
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
