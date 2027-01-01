import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  createInlineHandler,
  normalizeInlineSettings,
  normalizeSiteModes,
  parseInlineMessage,
  resolveSiteInlineMode,
  updateSiteModes,
} from '../src/background/inline.js';
import { createAutoOpenTracker } from '../src/content/inline.js';
import { INLINE_DWELL_MS, createInlineUi, resultMessageFor } from '../src/content/ui.js';
import { INLINE_PORT, type InlineMenuItem } from '../src/types/inline.js';
import { LOCAL_INLINE_PAUSED, LOCAL_INLINE_SETTINGS } from '../src/platform/storage-keys.js';

function makeFakeExt(initialStorage: Record<string, unknown> = {}) {
  const storageData: Record<string, unknown> = { ...initialStorage };
  const tabUrlById = new Map<number, string>([[7, 'https://app.example.test/login']]);
  let portListener: ((port: unknown) => void) | null = null;
  let removedTabListener: ((tabId: number) => void) | null = null;
  let removedPermListener: ((perms: { origins?: string[] }) => void) | null = null;

  const ext = {
    runtime: {
      id: 'ext-test-id',
      onConnect: {
        addListener(cb: (port: unknown) => void) {
          portListener = cb;
        },
      },
    },
    storage: {
      local: {
        async get(keys: string | string[]) {
          const out: Record<string, unknown> = {};
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) {
            if (k in storageData) out[k] = storageData[k];
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          Object.assign(storageData, items);
        },
      },
    },
    tabs: {
      async get(tabId: number) {
        return { id: tabId, url: tabUrlById.get(tabId) };
      },
      async query() {
        return [];
      },
      onRemoved: {
        addListener(cb: (tabId: number) => void) {
          removedTabListener = cb;
        },
      },
    },
    permissions: {
      onRemoved: {
        addListener(cb: (perms: { origins?: string[] }) => void) {
          removedPermListener = cb;
        },
      },
    },
    scripting: {
      async registerContentScripts() {},
      async unregisterContentScripts() {},
      async getRegisteredContentScripts() {
        return [];
      },
      async executeScript() {
        return [];
      },
    },
  };

  const openPort = (tabId = 7, url = 'https://app.example.test/login') => {
    tabUrlById.set(tabId, url);
    const posted: Array<Record<string, unknown>> = [];
    let msgListener: ((msg: unknown) => void) | null = null;
    let discListener: (() => void) | null = null;
    const port = {
      name: INLINE_PORT,
      sender: { id: 'ext-test-id', frameId: 0, tab: { id: tabId, url }, url },
      postMessage(m: Record<string, unknown>) {
        posted.push(m);
      },
      disconnect() {
        discListener?.();
      },
      onMessage: {
        addListener(cb: (msg: unknown) => void) {
          msgListener = cb;
        },
      },
      onDisconnect: {
        addListener(cb: () => void) {
          discListener = cb;
        },
      },
    };
    portListener?.(port);
    return {
      posted,
      send(msg: unknown) {
        msgListener?.(msg);
      },
      disconnect() {
        discListener?.();
      },
    };
  };

  return {
    ext,
    storageData,
    openPort,
    triggerTabRemoved: (id: number) => removedTabListener?.(id),
    triggerPermRemoved: (origins: string[]) => removedPermListener?.({ origins }),
  };
}

async function flushMicrotasks(count = 8): Promise<void> {
  for (let i = 0; i < count; i++) {
    await new Promise<void>((r) => setImmediate(r));
  }
}

describe('v3.1 inline auto-open gesture tracker', () => {
  it('never auto-opens on page-load autofocus without a trusted gesture', () => {
    let now = 1_000;
    const tracker = createAutoOpenTracker({ gestureWindowMs: 600, now: () => now });
    const input = { id: 'user' };

    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);

    // Untrusted synthetic events must never unlock auto-open.
    tracker.recordTabKey({ key: 'Tab', isTrusted: false });
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);
    assert.equal(tracker.recordPointerDown(input, { isTrusted: false }), false);
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);
  });

  it('auto-opens once on trusted pointerdown or Tab keydown in auto mode only', () => {
    let now = 1_000;
    const tracker = createAutoOpenTracker({ gestureWindowMs: 600, now: () => now });
    const input = { id: 'user' };
    const other = { id: 'pass' };

    assert.equal(tracker.recordPointerDown(input, { isTrusted: true }), true);
    assert.equal(tracker.shouldAutoOpen(other, 'auto'), false);
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), true);
    // Gesture consumed so a follow-up programmatic focus cannot spoof it.
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);

    tracker.recordTabKey({ key: 'Tab', isTrusted: true });
    assert.equal(tracker.shouldAutoOpen(input, 'icon'), false);
    assert.equal(tracker.shouldAutoOpen(input, 'off'), false);
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), true);
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);

    // Expired gesture does not trigger auto-open.
    tracker.recordTabKey({ key: 'Tab', isTrusted: true });
    now += 650;
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);
  });

  it('suppresses re-open after Escape/outside dismiss until next explicit click or blur', () => {
    let now = 1_000;
    const tracker = createAutoOpenTracker({ gestureWindowMs: 600, now: () => now });
    const input = { id: 'user' };

    tracker.suppress(input);
    assert.equal(tracker.isSuppressed(input), true);

    tracker.recordTabKey({ key: 'Tab', isTrusted: true });
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), false);

    // Explicit trusted click on the suppressed input clears suppression and opens.
    assert.equal(tracker.recordPointerDown(input, { isTrusted: true }), true);
    assert.equal(tracker.isSuppressed(input), false);
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), true);

    // Re-suppress, blur away, then Tab back opens cleanly.
    tracker.suppress(input);
    tracker.clearSuppressionOnBlur(input);
    assert.equal(tracker.isSuppressed(input), false);
    tracker.recordTabKey({ key: 'Tab', isTrusted: true });
    assert.equal(tracker.shouldAutoOpen(input, 'auto'), true);
  });
});

describe('v3.1 per-site inline mode resolution', () => {
  it('stays backwards-compatible with pausedHosts and guards against prototype keys', () => {
    assert.deepEqual(normalizeInlineSettings({ enabled: true, honorBwIgnore: false }), {
      enabled: true,
      honorBwIgnore: false,
    });
    const normalized = normalizeInlineSettings({
      enabled: true,
      honorBwIgnore: true,
      openMode: 'icon',
      siteModes: {
        'Example.COM': 'auto',
        'bad.example': 'bogus',
        __proto__: 'off',
        constructor: 'off',
        prototype: 'off',
      },
    });
    assert.equal(normalized.openMode, 'icon');
    assert.deepEqual(normalized.siteModes, { 'example.com': 'auto' });
    assert.deepEqual(normalizeSiteModes(['not-an-object']), {});

    // pausedHosts always wins and resolves to 'off'.
    assert.equal(resolveSiteInlineMode(normalized, 'example.com', 'app.example.com', ['example.com']), 'off');
    assert.equal(resolveSiteInlineMode(normalized, 'example.com', 'app.example.com', []), 'auto');
    assert.equal(resolveSiteInlineMode(normalized, 'other.test', 'other.test', []), 'icon');
    assert.equal(resolveSiteInlineMode({ enabled: true, honorBwIgnore: false }, null, null, []), 'off');

    const updated = updateSiteModes({ 'a.test': 'icon' }, 'b.test', 'off');
    assert.equal(updated.ok, true);
    if (updated.ok) {
      assert.deepEqual(updated.siteModes, { 'a.test': 'icon', 'b.test': 'off' });
    }
  });

  it('persists setInlineSiteMode, clears pausedHosts on auto/icon, and broadcasts openMode', async () => {
    const fake = makeFakeExt({
      [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false },
      [LOCAL_INLINE_PAUSED]: ['example.test'],
    });
    const handler = createInlineHandler({
      ext: fake.ext as unknown as Parameters<typeof createInlineHandler>[0]['ext'],
      isUnlocked: async () => true,
      matchPage: async () => ({
        ok: true,
        coreAvailable: true,
        matches: [{ id: 'i1', siteStrength: 1, httpDowngrade: false, unsupportedRegex: false, searchScore: 0 }],
        totalMatched: 1,
        pageDomain: 'example.test',
      }),
      registrableDomain: (h) => (h.endsWith('example.test') ? 'example.test' : null),
    });

    const p = (() => {
      const posted: Array<Record<string, unknown>> = [];
      let msgListener: ((msg: unknown) => void) | null = null;
      const port = {
        name: INLINE_PORT,
        sender: { id: 'ext-test-id', frameId: 0, tab: { id: 7, url: 'https://app.example.test/login' }, url: 'https://app.example.test/login' },
        postMessage: (m: Record<string, unknown>) => posted.push(m),
        disconnect: () => {},
        onMessage: { addListener: (cb: (msg: unknown) => void) => { msgListener = cb; } },
        onDisconnect: { addListener: () => {} },
      };
      handler.handleInlinePort(port as unknown as Parameters<typeof handler.handleInlinePort>[0]);
      return { posted, send: (m: unknown) => msgListener?.(m) };
    })();

    p.send({ t: 'hello', docId: 'd2', origin: 'https://app.example.test' });
    await flushMicrotasks();
    assert.equal(p.posted[0]?.t, 'state');
    assert.equal(p.posted[0]?.paused, true);
    assert.equal(p.posted[0]?.openMode, 'off');

    const resIcon = await handler.handleMessage({
      type: 'setInlineSiteMode',
      pageUrl: 'https://app.example.test/login',
      mode: 'icon',
    });
    assert.equal(resIcon.ok, true);
    if (resIcon.ok) {
      assert.equal(resIcon.paused, false);
      assert.equal(resIcon.siteMode, 'icon');
    }
    assert.deepEqual(fake.storageData[LOCAL_INLINE_PAUSED], []);
    const lastState = p.posted[p.posted.length - 1];
    assert.equal(lastState?.t, 'state');
    assert.equal(lastState?.paused, false);
    assert.equal(lastState?.openMode, 'icon');

    const resOff = await handler.handleMessage({
      type: 'setInlineSiteMode',
      siteKey: 'example.test',
      mode: 'off',
    });
    assert.equal(resOff.ok, true);
    p.send({
      t: 'field',
      docId: 'd2',
      formNonce: 'n1',
      kind: 'username',
      hasPassword: true,
      isSignup: false,
      isPasswordChange: false,
    });
    await flushMicrotasks();
    assert.equal(p.posted[p.posted.length - 1]?.state, 'paused');

    const bad = await handler.handleMessage({
      type: 'setInlineSiteMode',
      siteKey: 'bad host/path',
      mode: 'auto',
    });
    assert.equal(bad.ok, false);
  });
});

describe('v3.1 on-demand inline TOTP fill', () => {
  it('parses openMenu fieldKind=otp and fillTotp messages strictly', () => {
    assert.deepEqual(
      parseInlineMessage({
        t: 'openMenu',
        docId: 'd1',
        formNonce: 'f1',
        origin: 'https://app.example.test',
        requestId: 'r1',
        fieldKind: 'otp',
      }),
      {
        t: 'openMenu',
        docId: 'd1',
        formNonce: 'f1',
        origin: 'https://app.example.test',
        requestId: 'r1',
        fieldKind: 'otp',
      },
    );
    assert.deepEqual(
      parseInlineMessage({ t: 'fillTotp', docId: 'd1', requestId: 'r1', itemId: 'item-1' }),
      { t: 'fillTotp', docId: 'd1', requestId: 'r1', itemId: 'item-1' },
    );
    assert.equal(parseInlineMessage({ t: 'fillTotp', docId: 'd1', requestId: 'r1' }), null);
    assert.equal(resultMessageFor('filled', 'totp_filled'), '2FA code filled');
    assert.equal(resultMessageFor('stop', 'no_totp'), 'No 2FA code for this login');
  });

  it('strips secret/code fields from passive menu and computes TOTP strictly on explicit fillTotp click', async () => {
    let now = 10_000;
    let fillTotpCalls: string[] = [];
    const fake = makeFakeExt({
      [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false },
    });
    const handler = createInlineHandler({
      ext: fake.ext as unknown as Parameters<typeof createInlineHandler>[0]['ext'],
      now: () => now,
      isUnlocked: async () => true,
      matchPage: async () => ({
        ok: true,
        coreAvailable: true,
        matches: [
          { id: 'totp-item', siteStrength: 1, httpDowngrade: false, unsupportedRegex: false, searchScore: 0 },
          { id: 'plain-item', siteStrength: 1, httpDowngrade: false, unsupportedRegex: false, searchScore: 0 },
        ],
        totalMatched: 2,
        pageDomain: 'example.test',
      }),
      listMenuItems: async () =>
        [
          {
            itemId: 'totp-item',
            name: 'Example App',
            usernameMasked: 'ad…@example.test',
            hasTotp: true,
            totp: 'JBSWY3DPEHPK3PXP',
            code: '123456',
          } as unknown as InlineMenuItem,
          {
            itemId: 'plain-item',
            name: 'No 2FA Login',
            usernameMasked: 'bo…@example.test',
            hasTotp: false,
          },
        ],
      fillTotp: async (_tabId, _url, itemId) => {
        fillTotpCalls.push(itemId);
        return { kind: 'filled', code: 'totp_filled' };
      },
      registrableDomain: () => 'example.test',
    });

    const posted: Array<Record<string, unknown>> = [];
    let msgListener: ((msg: unknown) => void) | null = null;
    handler.handleInlinePort({
      name: INLINE_PORT,
      sender: { id: 'ext-test-id', frameId: 0, tab: { id: 7, url: 'https://app.example.test/login' }, url: 'https://app.example.test/login' },
      postMessage: (m: Record<string, unknown>) => posted.push(m),
      disconnect: () => {},
      onMessage: { addListener: (cb: (msg: unknown) => void) => { msgListener = cb; } },
      onDisconnect: { addListener: () => {} },
    } as unknown as Parameters<typeof handler.handleInlinePort>[0]);

    msgListener!({ t: 'hello', docId: 'd1', origin: 'https://app.example.test' });
    await flushMicrotasks();

    msgListener!({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: 'https://app.example.test',
      requestId: 'req-otp-1',
      fieldKind: 'otp',
    });
    await flushMicrotasks();

    const menuMsg = posted.find((m) => m.t === 'menu' && m.requestId === 'req-otp-1');
    assert.ok(menuMsg);
    const serialized = JSON.stringify(menuMsg);
    assert.equal(serialized.includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(serialized.includes('123456'), false);
    assert.deepEqual(menuMsg.items, [
      { itemId: 'totp-item', name: 'Example App', usernameMasked: 'ad…@example.test', hasTotp: true },
    ]);
    assert.equal(fillTotpCalls.length, 0);

    // Reject itemId not in totpAllowedItemIds.
    msgListener!({ t: 'fillTotp', docId: 'd1', requestId: 'req-otp-1', itemId: 'plain-item' });
    await flushMicrotasks();
    assert.equal(posted[posted.length - 1]?.code, 'changed');
    assert.equal(fillTotpCalls.length, 0);

    // Re-open menu (single-use token consumed) and trigger explicit fillTotp.
    msgListener!({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: 'https://app.example.test',
      requestId: 'req-otp-2',
      fieldKind: 'otp',
    });
    await flushMicrotasks();
    msgListener!({ t: 'fillTotp', docId: 'd1', requestId: 'req-otp-2', itemId: 'totp-item' });
    await flushMicrotasks();
    assert.deepEqual(fillTotpCalls, ['totp-item']);
    const resultMsg = posted[posted.length - 1];
    assert.deepEqual(resultMsg, {
      t: 'result',
      requestId: 'req-otp-2',
      kind: 'filled',
      code: 'totp_filled',
    });

    // Replay is blocked.
    msgListener!({ t: 'fillTotp', docId: 'd1', requestId: 'req-otp-2', itemId: 'totp-item' });
    await flushMicrotasks();
    assert.equal(posted[posted.length - 1]?.code, 'expired');
    assert.equal(fillTotpCalls.length, 1);

    // Advance clock to prove no hidden timers.
    now += 60_000;
    assert.equal(fillTotpCalls.length, 1);
  });

  it('renders OTP mode rows with dwell guard, zero secret attrs, and invokes onSelectTotp only when trusted', () => {
    const prevWin = (globalThis as Record<string, unknown>).window;
    const prevDoc = (globalThis as Record<string, unknown>).document;
    const prevMO = (globalThis as Record<string, unknown>).MutationObserver;
    const prevNow = Date.now;
    let fakeNow = 5_000;
    Date.now = () => fakeNow;

    const makeEl = (tag: string): Record<string, unknown> => {
      const attrs = new Map<string, string>();
      const listeners = new Map<string, Array<(ev: unknown) => void>>();
      const children: Array<Record<string, unknown>> = [];
      const styleMap = new Map<string, string>();
      const el: Record<string, unknown> = {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        isConnected: true,
        children,
        parentElement: null,
        style: {
          setProperty(k: string, v: string) {
            styleMap.set(k, v);
          },
          getPropertyValue(k: string) {
            return styleMap.get(k) ?? '';
          },
        },
        classList: {
          toggle() {},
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
        appendChild(c: Record<string, unknown>) {
          c.parentElement = el;
          children.push(c);
          return c;
        },
        remove() {
          el.isConnected = false;
        },
        addEventListener(type: string, cb: (ev: unknown) => void) {
          const list = listeners.get(type) ?? [];
          list.push(cb);
          listeners.set(type, list);
        },
        removeEventListener() {},
        getBoundingClientRect() {
          return { left: 100, top: 100, width: 280, height: 60 };
        },
        querySelectorAll(sel: string) {
          const out: Array<Record<string, unknown>> = [];
          const walk = (n: Record<string, unknown>) => {
            if (sel === '.nk-row' && String(n.className).split(/\s+/).includes('nk-row')) out.push(n);
            for (const c of (n.children as Array<Record<string, unknown>>) ?? []) walk(c);
          };
          walk(el);
          return out;
        },
        attachShadow() {
          const sr = makeEl('#shadow');
          el.shadow = sr;
          return sr;
        },
        dispatch(type: string, ev: Record<string, unknown>) {
          for (const cb of listeners.get(type) ?? []) cb(ev);
        },
      };
      return el;
    };

    const docEl = makeEl('html');
    let hostRef: Record<string, unknown> | null = null;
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
      getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
      setTimeout: () => 1,
      clearTimeout: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    (globalThis as Record<string, unknown>).document = {
      documentElement: docEl,
      activeElement: null,
      createElement: (tag: string) => {
        const node = makeEl(tag);
        if (tag.startsWith('nk-ui-')) hostRef = node;
        return node;
      },
      createElementNS: (_ns: string, tag: string) => makeEl(tag),
      elementsFromPoint: () => (hostRef ? [hostRef] : []),
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    (globalThis as Record<string, unknown>).MutationObserver = class {
      observe() {}
      disconnect() {}
      takeRecords() {
        return [];
      }
    };

    try {
      const selectedTotp: string[] = [];
      const selectedLogin: string[] = [];
      const input = makeEl('input') as unknown as HTMLInputElement;
      const ui = createInlineUi({
        onOpenMenu() {},
        onSelect: (id) => selectedLogin.push(id),
        onSelectTotp: (id) => selectedTotp.push(id),
        onClose() {},
      });
      ui.showIcon(input);
      ui.showMenu(
        [
          { itemId: 'totp-1', name: 'Work SSO', usernameMasked: 'al…@corp.test', hasTotp: true },
          { itemId: 'no-totp', name: 'Legacy', usernameMasked: 'bo…@corp.test', hasTotp: false },
        ],
        { mode: 'otp' },
      );

      const shadow = (hostRef as unknown as { shadow: Record<string, unknown> }).shadow;
      const rows = (shadow.querySelectorAll as (s: string) => Array<Record<string, unknown>>)('.nk-row');
      assert.equal(rows.length, 1);

      const collectText = (n: Record<string, unknown>): string =>
        `${String(n.textContent ?? '')}${((n.children as Array<Record<string, unknown>>) ?? []).map(collectText).join('')}`;
      const rowText = collectText(rows[0]!);
      assert.ok(rowText.includes('Fill 2FA code'));
      assert.ok(rowText.includes('2FA'));
      assert.equal(/\b\d{6}\b/.test(rowText), false);
      assert.equal((rows[0]!.getAttribute as (k: string) => string | null)('data-code'), null);

      const clickEv = {
        isTrusted: true,
        clientX: 120,
        clientY: 120,
        preventDefault() {},
        stopPropagation() {},
      };
      // Blocked during 300ms dwell window.
      (rows[0]!.dispatch as (t: string, e: unknown) => void)('click', clickEv);
      assert.deepEqual(selectedTotp, []);

      // Untrusted click blocked after dwell.
      fakeNow += INLINE_DWELL_MS + 10;
      (rows[0]!.dispatch as (t: string, e: unknown) => void)('click', { ...clickEv, isTrusted: false });
      assert.deepEqual(selectedTotp, []);

      // Trusted click after dwell triggers onSelectTotp only.
      (rows[0]!.dispatch as (t: string, e: unknown) => void)('click', clickEv);
      assert.deepEqual(selectedTotp, ['totp-1']);
      assert.deepEqual(selectedLogin, []);
      ui.hide();
    } finally {
      Date.now = prevNow;
      (globalThis as Record<string, unknown>).window = prevWin;
      (globalThis as Record<string, unknown>).document = prevDoc;
      (globalThis as Record<string, unknown>).MutationObserver = prevMO;
    }
  });

  it('wires classifyOtpField, pointer/Tab listeners, and keeps closed Shadow DOM with zero innerHTML', () => {
    const inlineSrc = fs.readFileSync(path.join(process.cwd(), 'src/content/inline.ts'), 'utf8');
    const uiSrc = fs.readFileSync(path.join(process.cwd(), 'src/content/ui.ts'), 'utf8');
    assert.ok(inlineSrc.includes('classifyOtpField('));
    assert.ok(inlineSrc.includes("'pointerdown'"));
    assert.ok(inlineSrc.includes("'mousedown'"));
    assert.ok(inlineSrc.includes("'keydown'"));
    assert.ok(uiSrc.includes("attachShadow({ mode: 'closed' })"));
    assert.equal(inlineSrc.includes('innerHTML'), false);
    assert.equal(uiSrc.includes('innerHTML'), false);
  });
});
