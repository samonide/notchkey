import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  buildShadowStyles,
  computeIconPosition,
  computeMenuPosition,
  computeMenuWidth,
  createDwellGuard,
  createInlineUi,
  INLINE_DWELL_MS,
  INLINE_ICON_SIZE,
  INLINE_KEY_ICON_SVG,
  INLINE_KEY_MARK_PATH,
  isOpacityValueVisible,
  isRectInsideViewport,
  isStyleVisible,
  isTopmostAtPoint,
  makeHostTagName,
  parseFilterOpacity,
  rectMovedBeyondTolerance,
  resultMessageFor,
  shouldAcceptPointerEvent,
} from '../src/content/ui.js';
import { createFillHandler } from '../src/background/fill.js';
import { createInlineHandler, maskUsername } from '../src/background/inline.js';
import { LOCAL_INLINE_PAUSED, LOCAL_INLINE_SETTINGS } from '../src/platform/storage-keys.js';
import {
  INLINE_PORT,
  INLINE_REQUEST_TTL_MS,
  type BgToInlineMessage,
  type InlineMenuItem,
} from '../src/types/inline.js';
import type { ExtPort, ExtSender, WebExtApi } from '../src/platform/ext.js';
import type { PageAnswer, PageArgs } from '../src/fill/page.js';
import type { BgCoreResponse } from '../src/types/messages.js';
import { STRENGTH_BASE_DOMAIN, STRENGTH_EXACT, type MatchStrength } from '../src/core/url-parts.js';

function makeFakePort(name: string, sender: ExtSender) {
  const sent: unknown[] = [];
  const msgListeners: Array<(msg: unknown) => void> = [];
  const discListeners: Array<() => void> = [];
  let disconnected = false;
  const port: ExtPort = {
    name,
    sender,
    postMessage(m) {
      sent.push(m);
    },
    disconnect() {
      if (disconnected) return;
      disconnected = true;
      for (const cb of discListeners) cb();
    },
    onMessage: { addListener: (cb) => msgListeners.push(cb) },
    onDisconnect: { addListener: (cb) => discListeners.push(cb) },
  };
  return {
    port,
    sent,
    isDisconnected: () => disconnected,
    emit(msg: unknown) {
      for (const cb of msgListeners) cb(msg);
    },
    close() {
      port.disconnect();
    },
  };
}

async function waitFor(cond: () => boolean, label: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for ${label}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

function makeInlineTestExt(initialTabUrls: Record<number, string>, initialLocal: Record<string, unknown> = {}) {
  const local = new Map<string, unknown>(Object.entries(initialLocal));
  const tabUrls = new Map<number, string>(Object.entries(initialTabUrls).map(([k, v]) => [Number(k), v]));
  const removedListeners: Array<(tabId: number) => void> = [];
  const permRemovedListeners: Array<(perms: { origins?: string[] }) => void> = [];
  let registerCalls = 0;
  let unregisterCalls = 0;
  const registeredIds = new Set<string>();

  const ext: WebExtApi = {
    storage: {
      local: {
        async get(keys) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of local) out[k] = structuredClone(v);
            return out;
          }
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (local.has(k)) out[k] = structuredClone(local.get(k));
          }
          return out;
        },
        async set(items) {
          for (const [k, v] of Object.entries(items)) local.set(k, structuredClone(v));
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) local.delete(k);
        },
        async clear() {
          local.clear();
        },
      },
      session: {
        async get() { return {}; },
        async set() {},
        async remove() {},
        async clear() {},
      },
    },
    alarms: {
      create() {},
      async clear() { return true; },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() { return true; },
      async request() { return true; },
      onRemoved: { addListener: (cb) => permRemovedListeners.push(cb) },
    },
    runtime: {
      id: 'nk-ext-id',
      getURL: (p) => `chrome-extension://nk-ext-id/${p}`,
      async sendMessage() { return undefined as never; },
      onMessage: { addListener() {} },
    },
    tabs: {
      async query() { return []; },
      async get(tabId) {
        const url = tabUrls.get(tabId);
        return url ? { id: tabId, url, active: true } : { id: tabId, active: false };
      },
      onRemoved: { addListener: (cb) => removedListeners.push(cb) },
    },
    scripting: {
      async executeScript() { return []; },
      async registerContentScripts(scripts) {
        registerCalls++;
        for (const s of scripts) registeredIds.add(s.id);
      },
      async unregisterContentScripts(filter) {
        unregisterCalls++;
        for (const id of filter?.ids ?? []) registeredIds.delete(id);
      },
      async getRegisteredContentScripts(filter) {
        const ids = filter?.ids ?? [...registeredIds];
        return ids.filter((id) => registeredIds.has(id)).map((id) => ({ id }));
      },
    },
  };

  return {
    ext,
    local,
    tabUrls,
    removedListeners,
    permRemovedListeners,
    registeredIds,
    getRegisterCalls: () => registerCalls,
    getUnregisterCalls: () => unregisterCalls,
  };
}

describe('v2 inline UI guards (pure)', () => {
  it('generates valid randomized custom element tag names', () => {
    const a = makeHostTagName();
    const b = makeHostTagName();
    assert.match(a, /^nk-ui-[a-z0-9]+$/);
    assert.match(b, /^nk-ui-[a-z0-9]+$/);
    assert.notEqual(a, b);
    assert.equal(makeHostTagName('AB-12!'), 'nk-ui-ab12');
  });

  it('enforces trusted events and 300ms minimum dwell with reset on move', () => {
    let t = 1000;
    const dwell = createDwellGuard(() => t, INLINE_DWELL_MS);

    assert.deepEqual(shouldAcceptPointerEvent({ isTrusted: false }, dwell, false), {
      ok: false,
      reason: 'untrusted',
    });
    assert.deepEqual(shouldAcceptPointerEvent({ isTrusted: true }, dwell, false), { ok: true });
    assert.deepEqual(shouldAcceptPointerEvent({ isTrusted: true }, dwell, true), {
      ok: false,
      reason: 'dwell',
    });

    t = 1299;
    assert.equal(dwell.isReady(), false);
    assert.equal(dwell.remainingMs(), 1);

    t = 1300;
    assert.deepEqual(shouldAcceptPointerEvent({ isTrusted: true }, dwell, true), { ok: true });

    dwell.reset();
    t = 1500;
    assert.equal(dwell.isReady(), false);
    t = 1600;
    assert.equal(dwell.isReady(), true);
  });

  it('rejects hidden, transparent, or filter-opacity ancestors', () => {
    assert.equal(isStyleVisible({ display: 'block', visibility: 'visible', opacity: '1' }), true);
    assert.equal(isStyleVisible({ display: 'none' }), false);
    assert.equal(isStyleVisible({ visibility: 'hidden' }), false);
    assert.equal(isStyleVisible({ visibility: 'collapse' }), false);
    assert.equal(isStyleVisible({ contentVisibility: 'hidden' }), false);
    assert.equal(isStyleVisible({ opacity: '0.89' }), false);
    assert.equal(isOpacityValueVisible('0.9'), true);
    assert.equal(parseFilterOpacity('opacity(0.5)'), 0.5);
    assert.equal(parseFilterOpacity('blur(1px) opacity(50%)'), 0.5);
    assert.equal(isStyleVisible({ filter: 'opacity(0.5)' }), false);
    assert.equal(isStyleVisible({ filter: 'opacity(95%)' }), true);
  });

  it('enforces 2px movement tolerance, viewport containment, and topmost hit test', () => {
    const base = { left: 100, top: 200, width: 240, height: 80 };
    assert.equal(rectMovedBeyondTolerance(base, { ...base, left: 102, top: 198 }), false);
    assert.equal(rectMovedBeyondTolerance(base, { ...base, left: 103 }), true);
    assert.equal(rectMovedBeyondTolerance(base, { ...base, height: 83 }), true);

    const vp = { width: 800, height: 600, offsetLeft: 0, offsetTop: 0 };
    assert.equal(isRectInsideViewport(base, vp, 180, 44), true);
    assert.equal(isRectInsideViewport({ ...base, width: 10 }, vp, 180, 44), false);
    assert.equal(isRectInsideViewport({ ...base, left: 700 }, vp, 180, 44), false);

    const host = { tag: 'nk-ui-a' };
    const overlay = { tag: 'div' };
    assert.equal(isTopmostAtPoint([host, overlay], host), true);
    assert.equal(isTopmostAtPoint([overlay, host], host), false);
    assert.equal(isTopmostAtPoint([], host), false);
  });

  it('keeps shadow styles fully isolated with zero external fetches', () => {
    const css = buildShadowStyles();
    assert.match(css, /all:\s*initial/);
    assert.equal(/url\s*\(/i.test(css), false);
    assert.equal(/@import/i.test(css), false);
  });

  it('sets explicit color/stroke tokens on .nk-name, SVGs, and .nk-btn:hover so all: initial never leaks black in dark mode', () => {
    const css = buildShadowStyles();

    const nameRule = css.match(/\.nk-name\s*\{[^}]*\}/);
    assert.ok(nameRule, 'missing .nk-name rule');
    assert.match(nameRule[0], /color:\s*var\(--nk-ink\)/);

    const filterSvgRule = css.match(/\.nk-filter\s+svg\s*\{[^}]*\}/);
    assert.ok(filterSvgRule, 'missing .nk-filter svg rule');
    assert.match(filterSvgRule[0], /color:\s*var\(--nk-ink-2\)/);
    assert.match(filterSvgRule[0], /stroke:\s*var\(--nk-ink-2\)/);

    const btnSvgRule = css.match(/\.nk-btn\s+svg[\s\S]*?\{[^}]*\}/);
    assert.ok(btnSvgRule, 'missing .nk-btn svg rule');
    assert.match(btnSvgRule[0], /width:\s*16px/);
    assert.match(btnSvgRule[0], /height:\s*16px/);
    assert.match(btnSvgRule[0], /color:\s*var\(--nk-ink\)/);
    assert.match(btnSvgRule[0], /fill:\s*var\(--nk-ink\)/);

    // CSS `d: path(...)` must be set explicitly on Shadow DOM SVG paths so `all: initial`
    // in Chromium/Firefox cannot reset SVG `d` presentation attributes to `none`.
    const markPathRule = css.match(/\.nk-btn\s+\.nk-mark\s+path\s*\{[^}]*\}/);
    assert.ok(markPathRule, 'missing .nk-btn .nk-mark path rule');
    assert.match(markPathRule[0], /fill-rule:\s*evenodd/);
    assert.ok(markPathRule[0].includes(`d: path("${INLINE_KEY_MARK_PATH}")`), '.nk-mark path must set CSS d: path(...)');
    assert.match(css, /\.nk-ic-search\s+path\s*\{[^}]*d:\s*path\(/);
    assert.match(css, /\.nk-ic-check\s+path\s*\{[^}]*d:\s*path\(/);
    assert.match(css, /\.nk-ic-sparkle\s+path\s*\{[^}]*d:\s*path\(/);
    assert.match(css, /\.nk-ic-refresh\s+path\s*\{[^}]*d:\s*path\(/);

    // Notch mark SVG uses opposite winding (CCW hole inside CW contour) + explicit fill-rule="evenodd".
    assert.match(INLINE_KEY_ICON_SVG, /width="16"\s+height="16"\s+viewBox="0 0 32 32"/);
    assert.match(INLINE_KEY_ICON_SVG, /fill-rule="evenodd"/);
    assert.ok(INLINE_KEY_ICON_SVG.includes(INLINE_KEY_MARK_PATH));
    assert.match(INLINE_KEY_MARK_PATH, /A5\.2 5\.2 0 1 0 12 21\.2A5\.2 5\.2 0 1 0 12 10\.8Z$/);

    const svgGeomRule = css.match(/svg\s+path,\s*svg\s+circle\s*\{[^}]*\}/);
    assert.ok(svgGeomRule, 'missing svg path, svg circle inherit rule');
    assert.match(svgGeomRule[0], /stroke:\s*inherit/);
    assert.match(svgGeomRule[0], /fill:\s*inherit/);

    const btnHoverRule = css.match(/\.nk-btn:hover\s*\{[^}]*\}/);
    assert.ok(btnHoverRule, 'missing .nk-btn:hover rule');
    assert.match(btnHoverRule[0], /background:\s*var\(--nk-btn-hover\)/);
    assert.equal(/#ebe7de/i.test(btnHoverRule[0]), false, '.nk-btn:hover must not hardcode #ebe7de');

    // Tracks wide inputs smoothly up to 360px and clamps to narrow viewports.
    assert.equal(computeMenuWidth(200, 1280), 260);
    assert.equal(computeMenuWidth(320, 1280), 320);
    assert.equal(computeMenuWidth(460, 1280), 360);
    assert.equal(computeMenuWidth(460, 300), 292);
  });

  it('positions icon/menu inside visualViewport and flips near bottom edge', () => {
    const vp = { width: 400, height: 300, offsetLeft: 10, offsetTop: 20 };
    const icon = computeIconPosition({ left: 50, top: 100, width: 200, height: 36 }, vp, INLINE_ICON_SIZE);
    assert.equal(icon.left, 222);
    assert.equal(icon.top, 107);

    const flipped = computeMenuPosition({ left: 20, top: 260, width: 200, height: 36 }, vp, 220, 120);
    assert.equal(flipped.top, 136);

    assert.equal(resultMessageFor('filled'), 'Filled');
    assert.equal(resultMessageFor('stop', 'confirm_in_popup'), 'Open notchkey to confirm');
    assert.equal(resultMessageFor('stop', 'locked'), 'Unlock notchkey to fill');
    assert.equal(resultMessageFor('stop', 'reprompt'), 'Enter master password in notchkey');
  });
});

describe('v2 inline background protocol (openMenu, select, pause)', () => {
  it('keeps full trimmed usernames readable (capped at 120 chars) so multi-account logins stay distinguishable', () => {
    assert.equal(maskUsername(''), '');
    assert.equal(maskUsername('   '), '');
    assert.equal(maskUsername('  alice@example.test  '), 'alice@example.test');
    assert.equal(maskUsername('quincy@example.test'), 'quincy@example.test');
    assert.equal(maskUsername('samuel@example.test'), 'samuel@example.test');
    assert.equal(maskUsername('myuser'), 'myuser');
    assert.equal(maskUsername('alpha_user'), 'alpha_user');
    assert.equal(maskUsername('alpha_admin'), 'alpha_admin');
    assert.equal(maskUsername('ab'), 'ab');
    assert.equal(maskUsername('a'), 'a');
    assert.equal(maskUsername('u'.repeat(150)).length, 120);
  });

  it('strips unexpected secret fields from openMenu responses and enforces single-use/TTL/origin/lockGen', async () => {
    let nowMs = 10_000;
    let lockGen = 1;
    let unlocked = true;
    const fillCalls: Array<{ tabId: number; url: string; itemId: string }> = [];

    const { ext } = makeInlineTestExt(
      { 1: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const handler = createInlineHandler({
      ext,
      now: () => nowMs,
      isUnlocked: async () => unlocked,
      getLockGen: () => lockGen,
      matchPage: async () => ({
        ok: true,
        coreAvailable: true,
        totalMatched: 1,
        pageDomain: 'example.test',
        matches: [{ id: 'item-1', siteStrength: STRENGTH_EXACT, httpDowngrade: false, unsupportedRegex: false, searchScore: 1 }],
      }),
      listMenuItems: async () =>
        [
          {
            itemId: 'item-1',
            name: 'App Login',
            usernameMasked: 'al…@example.test',
            password: 'SUPER-SECRET-VALUE',
            totp: '123456',
            notes: 'private',
            username: 'alice@example.test',
          } as unknown as InlineMenuItem,
        ],
      fillItem: async (tabId, url, itemId) => {
        fillCalls.push({ tabId, url, itemId });
        return { kind: 'filled' };
      },
      registrableDomain: (h) => (h.endsWith('example.test') ? 'example.test' : h),
    });

    const fp = makeFakePort(INLINE_PORT, {
      id: 'nk-ext-id',
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      frameId: 0,
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleInlinePort(fp.port);
    fp.emit({ t: 'hello', docId: 'doc-1', origin: 'https://app.example.test' });
    await waitFor(() => fp.sent.some((m) => (m as BgToInlineMessage).t === 'state'), 'doc-1 hello state');

    // openMenu returns ONLY { itemId, name, usernameMasked }.
    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: 'req-1' });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === 'req-1'),
      'req-1 menu',
    );
    const menuMsg = fp.sent.find((m) => (m as BgToInlineMessage).t === 'menu') as Extract<BgToInlineMessage, { t: 'menu' }>;
    assert.ok(menuMsg);
    assert.deepEqual(menuMsg.items, [
      { itemId: 'item-1', name: 'App Login', usernameMasked: 'al…@example.test' },
    ]);
    assert.equal(JSON.stringify(menuMsg).includes('SUPER-SECRET-VALUE'), false);
    assert.equal(JSON.stringify(menuMsg).includes('alice@example.test'), false);

    const countResults = () => fp.sent.filter((m) => (m as BgToInlineMessage).t === 'result').length;

    // Wrong itemId rejected.
    fp.emit({ t: 'select', docId: 'doc-1', requestId: 'req-1', itemId: 'other-item' });
    await waitFor(() => countResults() === 1, 'req-1 wrong item result');
    assert.deepEqual(fp.sent.at(-1), { t: 'result', requestId: 'req-1', kind: 'stop', code: 'changed' });
    assert.equal(fillCalls.length, 0);

    // Reusing consumed requestId fails (single-use).
    fp.emit({ t: 'select', docId: 'doc-1', requestId: 'req-1', itemId: 'item-1' });
    await waitFor(() => countResults() === 2, 'req-1 replay result');
    assert.deepEqual(fp.sent.at(-1), { t: 'result', requestId: 'req-1', kind: 'stop', code: 'expired' });
    assert.equal(fillCalls.length, 0);

    // Expired requestId (> 30s) fails.
    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: 'req-2' });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === 'req-2'),
      'req-2 menu',
    );
    nowMs += INLINE_REQUEST_TTL_MS + 1;
    fp.emit({ t: 'select', docId: 'doc-1', requestId: 'req-2', itemId: 'item-1' });
    await waitFor(() => countResults() === 3, 'req-2 expired result');
    assert.deepEqual(fp.sent.at(-1), { t: 'result', requestId: 'req-2', kind: 'stop', code: 'expired' });
    assert.equal(fillCalls.length, 0);

    // lockGen change between openMenu and select blocks fill.
    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: 'req-3' });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === 'req-3'),
      'req-3 menu',
    );
    lockGen++;
    fp.emit({ t: 'select', docId: 'doc-1', requestId: 'req-3', itemId: 'item-1' });
    await waitFor(() => countResults() === 4, 'req-3 locked result');
    assert.deepEqual(fp.sent.at(-1), { t: 'result', requestId: 'req-3', kind: 'stop', code: 'locked' });
    assert.equal(fillCalls.length, 0);

    // Valid select executes fill once; second attempt fails single-use.
    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: 'req-4' });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === 'req-4'),
      'req-4 menu',
    );
    fp.emit({ t: 'select', docId: 'doc-1', requestId: 'req-4', itemId: 'item-1' });
    await waitFor(() => countResults() === 5, 'req-4 filled result');
    assert.deepEqual(fp.sent.at(-1), { t: 'result', requestId: 'req-4', kind: 'filled' });
    assert.equal(fillCalls.length, 1);
    assert.deepEqual(fillCalls[0], { tabId: 1, url: 'https://app.example.test/login', itemId: 'item-1' });

    fp.emit({ t: 'select', docId: 'doc-1', requestId: 'req-4', itemId: 'item-1' });
    await waitFor(() => countResults() === 6, 'req-4 replay result');
    assert.deepEqual(fp.sent.at(-1), { t: 'result', requestId: 'req-4', kind: 'stop', code: 'expired' });
    assert.equal(fillCalls.length, 1);

    // Pausing site blocks openMenu/select and notifies open port.
    const pauseRes = await handler.handleMessage({
      type: 'setInlineSitePaused',
      pageUrl: 'https://app.example.test/login',
      paused: true,
    });
    assert.equal(pauseRes.ok, true);
    if (pauseRes.ok) {
      assert.equal(pauseRes.paused, true);
      assert.deepEqual(pauseRes.pausedList, ['example.test']);
    }
    const lastState = [...fp.sent].reverse().find((m) => (m as BgToInlineMessage).t === 'state') as Extract<
      BgToInlineMessage,
      { t: 'state' }
    >;
    assert.equal(lastState.paused, true);

    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: 'req-5' });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === 'req-5'),
      'req-5 menu',
    );
    assert.deepEqual(fp.sent.at(-1), { t: 'menu', requestId: 'req-5', items: [] });

    // Unpause removes entry from paused list.
    const unpauseRes = await handler.handleMessage({
      type: 'setInlineSitePaused',
      siteKey: 'example.test',
      paused: false,
    });
    assert.equal(unpauseRes.ok, true);
    if (unpauseRes.ok) assert.deepEqual(unpauseRes.pausedList, []);

    // Lock clears unlocked state.
    unlocked = false;
    await handler.notifyStateChanged();
    const lockedMenuReq = 'req-6';
    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: lockedMenuReq });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === lockedMenuReq),
      'req-6 locked menu',
    );
    assert.deepEqual(fp.sent.at(-1), { t: 'menu', requestId: lockedMenuReq, items: [] });
    assert.deepEqual(
      (await ext.storage.local.get(LOCAL_INLINE_PAUSED))[LOCAL_INLINE_PAUSED],
      [],
    );
  });

  it('force-disables inline autofill, unregisters nk-inline, wipes pending requests, and closes ports on host permission revocation', async () => {
    const fillCalls: string[] = [];
    const mock = makeInlineTestExt(
      { 1: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: false, honorBwIgnore: true } },
    );
    const handler = createInlineHandler({
      ext: mock.ext,
      isUnlocked: async () => true,
      matchPage: async () => ({
        ok: true,
        coreAvailable: true,
        totalMatched: 1,
        pageDomain: 'example.test',
        matches: [{ id: 'item-1', siteStrength: STRENGTH_EXACT, httpDowngrade: false, unsupportedRegex: false, searchScore: 1 }],
      }),
      listMenuItems: async () => [
        { itemId: 'item-1', name: 'App', usernameMasked: 'al…@example.test' },
      ],
      fillItem: async (_tabId, _url, itemId) => {
        fillCalls.push(itemId);
        return { kind: 'filled' };
      },
      registrableDomain: (h) => (h.endsWith('example.test') ? 'example.test' : h),
    });

    await handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(mock.registeredIds.has('nk-inline'), true);

    const fp = makeFakePort(INLINE_PORT, {
      id: 'nk-ext-id',
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      frameId: 0,
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleInlinePort(fp.port);
    fp.emit({ t: 'hello', docId: 'doc-1', origin: 'https://app.example.test' });
    await waitFor(() => fp.sent.some((m) => (m as BgToInlineMessage).t === 'state'), 'rev hello state');
    fp.emit({ t: 'openMenu', docId: 'doc-1', formNonce: 'f-1', origin: 'https://app.example.test', requestId: 'req-rev' });
    await waitFor(
      () => fp.sent.some((m) => (m as BgToInlineMessage).t === 'menu' && (m as Extract<BgToInlineMessage, { t: 'menu' }>).requestId === 'req-rev'),
      'req-rev menu',
    );

    // Unrelated origin revocation must leave inline autofill enabled.
    for (const cb of mock.permRemovedListeners) cb({ origins: ['https://unrelated.example.test/*'] });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(mock.registeredIds.has('nk-inline'), true);
    assert.equal((mock.local.get(LOCAL_INLINE_SETTINGS) as { enabled: boolean }).enabled, true);
    assert.equal(fp.isDisconnected(), false);

    // Revoking https://*/* force-disables, preserves honorBwIgnore, unregisters nk-inline, and closes open ports.
    for (const cb of mock.permRemovedListeners) cb({ origins: ['https://*/*'] });
    await waitFor(() => fp.isDisconnected(), 'https://*/* revocation disconnect');
    assert.equal(mock.registeredIds.has('nk-inline'), false);
    assert.deepEqual(mock.local.get(LOCAL_INLINE_SETTINGS), { enabled: false, honorBwIgnore: true });
    assert.equal(fp.isDisconnected(), true);
    assert.equal(
      fp.sent.some((m) => (m as BgToInlineMessage).t === 'state' && (m as Extract<BgToInlineMessage, { t: 'state' }>).enabled === false),
      true,
    );
    assert.equal(fp.sent.some((m) => (m as BgToInlineMessage).t === 'close'), true);
    assert.equal(fillCalls.length, 0);
  });

  it('also force-disables and unregisters nk-inline when http://*/* is revoked', async () => {
    const mock = makeInlineTestExt(
      {},
      { [LOCAL_INLINE_SETTINGS]: { enabled: false, honorBwIgnore: false } },
    );
    const handler = createInlineHandler({
      ext: mock.ext,
      isUnlocked: async () => true,
      matchPage: async () => ({
        ok: true,
        coreAvailable: true,
        totalMatched: 0,
        matches: [],
      }),
      registrableDomain: (h) => h,
    });

    await handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(mock.registeredIds.has('nk-inline'), true);

    for (const cb of mock.permRemovedListeners) cb({ origins: ['http://*/*'] });
    await waitFor(() => mock.getUnregisterCalls() >= 1, 'http://*/* revocation unregister');
    assert.equal(mock.registeredIds.has('nk-inline'), false);
    assert.equal((mock.local.get(LOCAL_INLINE_SETTINGS) as { enabled: boolean }).enabled, false);
    assert.ok(mock.getUnregisterCalls() >= 1);
  });
});

describe('fillFromInline guards', () => {
  function setupFill(opts: {
    tabUrl: string;
    destinations?: string[];
    strength?: MatchStrength;
    reprompt?: boolean;
    savedUri?: string;
    checkStatus?: 'ok' | 'locked' | 'stale';
  }) {
    const calls: Array<{ world?: string; allFrames?: boolean; mode: string }> = [];
    const ext: WebExtApi = {
      storage: {
        local: { async get() { return {}; }, async set() {}, async remove() {}, async clear() {} },
        session: { async get() { return {}; }, async set() {}, async remove() {}, async clear() {} },
      },
      alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
      permissions: { async contains() { return true; }, async request() { return true; } },
      runtime: {
        id: 'nk-ext-id',
        getURL: (p) => `chrome-extension://nk-ext-id/${p}`,
        async sendMessage() { return undefined as never; },
        onMessage: { addListener() {} },
      },
      tabs: {
        async query() { return [{ id: 7, url: opts.tabUrl, active: true }]; },
        async get(tabId) { return { id: tabId, url: opts.tabUrl, active: true }; },
      },
      scripting: {
        async executeScript(inj) {
          const arg = inj.args[0] as PageArgs;
          calls.push({ world: inj.world, allFrames: inj.target.allFrames, mode: arg.mode });
          let result: PageAnswer;
          if (arg.mode === 'open') {
            result = { ok: true };
          } else if (arg.mode === 'look') {
            result = {
              url: opts.tabUrl,
              destinations: opts.destinations ?? [new URL(opts.tabUrl).origin],
              hasUser: true,
              hasPassword: true,
            };
          } else if (arg.mode === 'fill') {
            result = { ok: true };
          } else {
            result = { kept: true };
          }
          return [{ result }];
        },
      },
    };

    const matchPage = async (): Promise<BgCoreResponse> => ({
      ok: true,
      coreAvailable: true,
      totalMatched: 1,
      pageDomain: 'site.test',
      matches: [
        {
          id: 'item-1',
          siteStrength: opts.strength ?? STRENGTH_EXACT,
          httpDowngrade: false,
          unsupportedRegex: false,
          searchScore: 1,
        },
      ],
    });

    const { fillFromInline } = createFillHandler({
      ext,
      now: () => 1000,
      async loadItem() {
        return { ok: true, snap: {}, reprompt: opts.reprompt ?? false, fingerprint: 'fp-1' };
      },
      checkSnapshot: () => opts.checkStatus ?? 'ok',
      async openLogin() {
        return {
          ok: true,
          username: 'mira',
          password: 'secret-password',
          uris: [{ uri: opts.savedUri ?? 'https://app.site.test/login', match: 0 }],
        };
      },
      matchPage,
      registrableDomain: (h) => (h.endsWith('site.test') ? 'site.test' : h),
      async verifyPassword() {
        return { ok: false, reason: 'reprompt_required', error: 'Password required' };
      },
    });

    return { fillFromInline, calls };
  }

  it('fills valid HTTPS exact match in ISOLATED world with allFrames: false', async () => {
    const { fillFromInline, calls } = setupFill({ tabUrl: 'https://app.site.test/login' });
    const res = await fillFromInline(7, 'https://app.site.test/login', 'item-1');
    assert.deepEqual(res, { kind: 'filled' });
    assert.equal(calls.some((c) => c.mode === 'fill'), true);
    for (const c of calls) {
      assert.equal(c.world, 'ISOLATED');
      assert.equal(c.allFrames, false);
    }
  });

  it('refuses HTTP warning, HTTPS-to-HTTP downgrade, neighbour domain, cross-site action, reprompt, and locked snap', async () => {
    const http = setupFill({ tabUrl: 'http://app.site.test/login', savedUri: 'http://app.site.test/login' });
    assert.deepEqual(await http.fillFromInline(7, 'http://app.site.test/login', 'item-1'), {
      kind: 'stop',
      code: 'confirm_in_popup',
    });
    assert.equal(http.calls.some((c) => c.mode === 'fill'), false);

    const downgrade = setupFill({
      tabUrl: 'https://app.site.test/login',
      destinations: ['http://app.site.test/submit'],
    });
    assert.deepEqual(await downgrade.fillFromInline(7, 'https://app.site.test/login', 'item-1'), {
      kind: 'stop',
      code: 'tohttp',
    });
    assert.equal(downgrade.calls.some((c) => c.mode === 'fill'), false);

    const neighbour = setupFill({
      tabUrl: 'https://login.site.test/',
      savedUri: 'https://app.site.test/login',
      strength: STRENGTH_BASE_DOMAIN,
    });
    assert.deepEqual(await neighbour.fillFromInline(7, 'https://login.site.test/', 'item-1'), {
      kind: 'stop',
      code: 'confirm_in_popup',
    });
    assert.equal(neighbour.calls.some((c) => c.mode === 'fill'), false);

    const crossSite = setupFill({
      tabUrl: 'https://app.site.test/login',
      destinations: ['https://evil.other.test/steal'],
    });
    assert.deepEqual(await crossSite.fillFromInline(7, 'https://app.site.test/login', 'item-1'), {
      kind: 'stop',
      code: 'refused',
    });
    assert.equal(crossSite.calls.some((c) => c.mode === 'fill'), false);

    const reprompt = setupFill({ tabUrl: 'https://app.site.test/login', reprompt: true });
    assert.deepEqual(await reprompt.fillFromInline(7, 'https://app.site.test/login', 'item-1'), {
      kind: 'stop',
      code: 'reprompt',
    });
    assert.equal(reprompt.calls.some((c) => c.mode === 'fill'), false);

    const lockedSnap = setupFill({ tabUrl: 'https://app.site.test/login', checkStatus: 'locked' });
    assert.deepEqual(await lockedSnap.fillFromInline(7, 'https://app.site.test/login', 'item-1'), {
      kind: 'stop',
      code: 'locked',
    });
    assert.equal(lockedSnap.calls.some((c) => c.mode === 'fill'), false);
  });
});

describe('inline hide-before-fill replay (PR #72 prod bug)', () => {
  it('hides the dropdown synchronously before sending select and still renders the result toast on fallbackAnchor', () => {
    const inlineSrc = fs.readFileSync(path.join(process.cwd(), 'src/content/inline.ts'), 'utf8');
    const onSelectMatch = inlineSrc.match(/onSelect\(itemId\)\s*\{([\s\S]*?)\n\s{4}\},/);
    assert.ok(onSelectMatch, 'expected onSelect handler in src/content/inline.ts');
    const body = onSelectMatch[1]!;
    const hideIdx = body.indexOf('ui.hide();');
    const sendIdx = body.indexOf("t: 'select'");
    assert.ok(hideIdx !== -1 && sendIdx !== -1, 'onSelect must call ui.hide() and send select');
    assert.ok(hideIdx < sendIdx, 'ui.hide() must run synchronously BEFORE sending select');
    assert.match(inlineSrc, /ui\.showResult\(msg\.kind,\s*msg\.code,\s*activeInput\)/);

    // Runtime check: after ui.hide() clears internal anchor, showResult(..., fallbackAnchor) must still render toast.
    const prevWin = (globalThis as Record<string, unknown>).window;
    const prevDoc = (globalThis as Record<string, unknown>).document;
    const prevMO = (globalThis as Record<string, unknown>).MutationObserver;
    const makeEl = (tag: string) => {
      const props = new Map<string, string>();
      const el: Record<string, unknown> = {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        isConnected: true,
        parentElement: null,
        children: [] as Array<Record<string, unknown>>,
        attrs: new Map<string, string>(),
        style: {
          props,
          setProperty(k: string, v: string) {
            props.set(k, v);
          },
        },
        shadow: null as Record<string, unknown> | null,
        setAttribute(k: string, v: string) {
          (this.attrs as Map<string, string>).set(k, v);
        },
        getAttribute(k: string) {
          return (this.attrs as Map<string, string>).get(k) ?? null;
        },
        appendChild(child: Record<string, unknown>) {
          child.parentElement = this;
          child.isConnected = this.isConnected;
          (this.children as Array<Record<string, unknown>>).push(child);
          return child;
        },
        remove() {
          this.isConnected = false;
          const parent = this.parentElement as { children: Array<Record<string, unknown>> } | null;
          if (parent) {
            const idx = parent.children.indexOf(this);
            if (idx !== -1) parent.children.splice(idx, 1);
            this.parentElement = null;
          }
        },
        attachShadow(init: { mode: string }) {
          assert.equal(init.mode, 'closed');
          const sr = makeEl('#shadow-root');
          this.shadow = sr;
          return sr;
        },
        getBoundingClientRect() {
          return { left: 20, top: 40, width: 240, height: 60, right: 260, bottom: 100 };
        },
      };
      return el;
    };
    const docEl = makeEl('html');
    const docElChildren = docEl.children as Array<Record<string, unknown>>;
    (globalThis as Record<string, unknown>).window = {
      innerWidth: 1280,
      innerHeight: 900,
      visualViewport: {
        width: 1280,
        height: 900,
        offsetLeft: 0,
        offsetTop: 0,
        addEventListener() {},
        removeEventListener() {},
      },
      setTimeout: () => 1,
      clearTimeout: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    (globalThis as Record<string, unknown>).document = {
      documentElement: docEl,
      createElement: (tag: string) => makeEl(tag),
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    (globalThis as Record<string, unknown>).MutationObserver = class {
      observe() {}
      disconnect() {}
      takeRecords() { return []; }
    };

    try {
      const input = makeEl('input') as unknown as HTMLInputElement;
      const ui = createInlineUi({
        onOpenMenu() {},
        onSelect() {},
        onSuggest() {},
        onClose() {},
      });
      ui.hide();
      assert.equal(ui.isVisible(), false);
      ui.showResult('filled', undefined, input);
      assert.equal(ui.isVisible(), true);
      const host = docEl.children as Array<{ shadow: { children: Array<{ className: string; textContent: string; getAttribute(k: string): string | null }> } }>;
      assert.equal(host.length, 1);
      const toast = host[0]!.shadow.children.find((c) => c.className === 'nk-toast');
      assert.ok(toast, 'expected .nk-toast to render on fallbackAnchor after ui.hide()');
      assert.equal(toast.getAttribute('role'), 'status');
      assert.equal(toast.textContent, 'Filled');
      ui.hide();
    } finally {
      (globalThis as Record<string, unknown>).window = prevWin;
      (globalThis as Record<string, unknown>).document = prevDoc;
      (globalThis as Record<string, unknown>).MutationObserver = prevMO;
    }
  });

  it('reschedules menu dwell unlock when setTimeout(300) fires early at 299ms and cancels on hide', () => {
    const prevWin = (globalThis as Record<string, unknown>).window;
    const prevDoc = (globalThis as Record<string, unknown>).document;
    const prevMO = (globalThis as Record<string, unknown>).MutationObserver;
    const prevGCS = (globalThis as Record<string, unknown>).getComputedStyle;
    const prevDateNow = Date.now;

    let fakeNow = 10_000;
    Date.now = () => fakeNow;
    let nextId = 1;
    const timers = new Map<number, { fn: () => void; ms: number }>();

    const makeEl = (tag: string) => {
      const attrs = new Map<string, string>();
      const props = new Map<string, string>();
      const children: Array<ReturnType<typeof makeEl>> = [];
      const el: Record<string, unknown> = {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        title: '',
        type: '',
        value: '',
        tabIndex: 0,
        innerHTML: '',
        isConnected: true,
        parentElement: null as ReturnType<typeof makeEl> | null,
        attrs,
        children,
        shadow: null as ReturnType<typeof makeEl> | null,
        style: {
          setProperty(k: string, v: string) {
            props.set(k, v);
          },
          getPropertyValue(k: string) {
            return props.get(k) ?? '';
          },
          removeProperty(k: string) {
            props.delete(k);
          },
        },
        setAttribute(k: string, v: string) {
          attrs.set(k, v);
        },
        getAttribute(k: string) {
          return attrs.get(k) ?? null;
        },
        removeAttribute(k: string) {
          attrs.delete(k);
        },
        addEventListener() {},
        removeEventListener() {},
        focus() {},
        querySelectorAll() {
          return [];
        },
        appendChild(child: ReturnType<typeof makeEl>) {
          child.parentElement = el;
          child.isConnected = el.isConnected;
          children.push(child);
          return child;
        },
        remove() {
          el.isConnected = false;
          const parent = el.parentElement as { children: Array<Record<string, unknown>> } | null;
          if (parent) {
            const idx = parent.children.indexOf(el);
            if (idx !== -1) parent.children.splice(idx, 1);
            el.parentElement = null;
          }
        },
        attachShadow() {
          const sr = makeEl('#shadow-root');
          el.shadow = sr;
          return sr;
        },
        getBoundingClientRect() {
          return { left: 20, top: 40, width: 240, height: 60, right: 260, bottom: 100 };
        },
      };
      return el;
    };

    const docEl = makeEl('html');
    const docElChildren = docEl.children as Array<Record<string, unknown>>;
    const fakeGcs = () => ({
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      filter: 'none',
      contentVisibility: 'visible',
      overflow: 'visible',
    });
    (globalThis as Record<string, unknown>).getComputedStyle = fakeGcs;
    (globalThis as Record<string, unknown>).window = {
      innerWidth: 1280,
      innerHeight: 900,
      visualViewport: {
        width: 1280,
        height: 900,
        offsetLeft: 0,
        offsetTop: 0,
        addEventListener() {},
        removeEventListener() {},
      },
      getComputedStyle: fakeGcs,
      setTimeout(fn: () => void, ms = 0) {
        const id = nextId++;
        timers.set(id, { fn, ms });
        return id;
      },
      clearTimeout(id: number) {
        timers.delete(id);
      },
      addEventListener() {},
      removeEventListener() {},
    };
    (globalThis as Record<string, unknown>).document = {
      documentElement: docEl,
      createElement: (tag: string) => makeEl(tag),
      createElementNS: (_ns: string, tag: string) => makeEl(tag),
      addEventListener() {},
      removeEventListener() {},
      elementsFromPoint: () => [docElChildren[0]].filter(Boolean),
    };
    (globalThis as Record<string, unknown>).MutationObserver = class {
      observe() {}
      disconnect() {}
      takeRecords() {
        return [];
      }
    };

    const fireTimerEarly = (elapsedMs: number, scheduledMs: number) => {
      fakeNow += elapsedMs;
      for (const [id, t] of [...timers]) {
        if (t.ms === scheduledMs) {
          timers.delete(id);
          t.fn();
        }
      }
    };
    const runTimers = (maxMs: number) => {
      fakeNow += maxMs;
      for (const [id, t] of [...timers]) {
        if (t.ms <= maxMs) {
          timers.delete(id);
          t.fn();
        }
      }
    };

    try {
      const input = makeEl('input') as unknown as HTMLInputElement;
      const ui = createInlineUi({
        onOpenMenu() {},
        onSelect() {},
        onSuggest() {},
        onClose() {},
      });
      ui.showIcon(input);
      ui.showMenu([{ itemId: 'i1', name: 'Example', usernameMasked: 'u•••' }]);
      const host = docElChildren[0] as { shadow: { children: Array<{ className: string; getAttribute(k: string): string | null }> } };
      const menu = host.shadow.children.find((c) => c.className === 'nk-menu');
      assert.ok(menu, 'expected .nk-menu to render');
      assert.equal(menu.getAttribute('data-dwell'), '1');
      assert.equal(menu.getAttribute('inert'), '');

      // Simulate setTimeout(300) firing 1ms early at 299ms.
      fireTimerEarly(299, 300);
      assert.equal(menu.getAttribute('data-dwell'), '1', 'must keep 300ms guard active at 299ms');
      assert.equal(menu.getAttribute('inert'), '');
      assert.equal(
        [...timers.values()].some((t) => t.ms === 1),
        true,
        'must reschedule unlock for remaining 1ms instead of staying permanently inert',
      );

      // Remaining 1ms unlocks the menu cleanly.
      runTimers(1);
      assert.equal(menu.getAttribute('data-dwell'), null);
      assert.equal(menu.getAttribute('inert'), null);

      // Hiding cancels any rescheduled dwell timer cleanly.
      ui.showMenu([{ itemId: 'i2', name: 'Second', usernameMasked: 'u•••' }]);
      fireTimerEarly(299, 300);
      assert.equal(timers.size > 0, true);
      ui.hide();
      assert.equal(timers.size, 0);
    } finally {
      Date.now = prevDateNow;
      (globalThis as Record<string, unknown>).getComputedStyle = prevGCS;
      (globalThis as Record<string, unknown>).window = prevWin;
      (globalThis as Record<string, unknown>).document = prevDoc;
      (globalThis as Record<string, unknown>).MutationObserver = prevMO;
    }
  });

  it('uses translucent frosted glass backdrop on .nk-menu in both light and dark themes while keeping --nk-bg opaque', () => {
    const css = buildShadowStyles();
    const menuMatch = css.match(/\.nk-menu\s*\{([^}]*)\}/);
    assert.ok(menuMatch, 'expected .nk-menu rule');
    const menuBlock = menuMatch[1]!;
    assert.match(menuBlock, /background:\s*var\(--nk-menu-bg\)/);
    assert.match(menuBlock, /-webkit-backdrop-filter:\s*blur\(12px\)\s+saturate\(1\.2\)/);
    assert.match(menuBlock, /backdrop-filter:\s*blur\(12px\)\s+saturate\(1\.2\)/);

    const filterWrapMatch = css.match(/\.nk-filter-wrap\s*\{([^}]*)\}/);
    assert.ok(filterWrapMatch, 'expected .nk-filter-wrap rule');
    assert.match(filterWrapMatch[1]!, /background:\s*var\(--nk-plate-glass\)/);

    const darkSplit = css.split('@media (prefers-color-scheme: dark)');
    assert.equal(darkSplit.length, 2, 'expected dark theme block');
    const [lightCss, darkCss] = darkSplit as [string, string];

    const lightBg = lightCss.match(/--nk-menu-bg:\s*rgba\(\s*255,\s*255,\s*255,\s*(0\.\d+)\s*\)/);
    const darkBg = darkCss.match(/--nk-menu-bg:\s*rgba\(\s*31,\s*30,\s*27,\s*(0\.\d+)\s*\)/);
    assert.ok(lightBg, 'expected translucent light --nk-menu-bg');
    assert.ok(darkBg, 'expected translucent dark --nk-menu-bg');
    const lightAlpha = Number(lightBg[1]);
    const darkAlpha = Number(darkBg[1]);
    assert.ok(lightAlpha >= 0.82 && lightAlpha <= 0.86, `unexpected light alpha ${lightAlpha}`);
    assert.ok(darkAlpha >= 0.82 && darkAlpha <= 0.86, `unexpected dark alpha ${darkAlpha}`);

    // Opaque --nk-bg remains intact for high-contrast consumers.
    assert.match(lightCss, /--nk-bg:\s*#ffffff;/);
    assert.match(darkCss, /--nk-bg:\s*#1f1e1b;/);
  });
});
