import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyField,
  snapshotInputElement,
  type FieldSnapshot,
} from '../src/content/field-policy.js';
import { createBackgroundController } from '../src/background/controller.js';
import {
  isAllowedContentSender,
  isAllowedSender,
} from '../src/background/security.js';
import {
  createInlineHandler,
  createInlineRateLimiter,
  INJECT_OPEN_TABS_CONCURRENCY,
  INJECT_OPEN_TABS_MAX,
  inlineSiteKeyFromUrl,
  isSitePaused,
  normalizeInlineSettings,
  normalizePausedList,
  parseInlineMessage,
  updatePausedList,
} from '../src/background/inline.js';
import { LOCAL_INLINE_PAUSED, LOCAL_INLINE_SETTINGS } from '../src/platform/storage-keys.js';
import {
  INLINE_MENU_RATE_LIMIT,
  INLINE_MSG_RATE_LIMIT,
  INLINE_PAUSED_MAX,
  INLINE_PORT,
  INLINE_RATE_WINDOW_MS,
  INLINE_SCRIPT_FILE,
  INLINE_SCRIPT_ID,
} from '../src/types/inline.js';
import type { ExtPort, ExtSender, RegisteredContentScript, WebExtApi } from '../src/platform/ext.js';
import type { BgCoreResponse } from '../src/types/messages.js';

function baseField(overrides: Partial<FieldSnapshot> = {}): FieldSnapshot {
  return {
    tagName: 'INPUT',
    inputType: 'text',
    autocomplete: '',
    name: 'username',
    id: 'user',
    placeholder: '',
    ariaLabel: '',
    disabled: false,
    readOnly: false,
    hidden: false,
    ariaHidden: false,
    inert: false,
    hasNkIgnore: false,
    hasBwIgnore: false,
    formAutocomplete: '',
    formRole: '',
    hasCaptchaWrapper: false,
    hasPassword: true,
    isLoginForm: true,
    isSignup: false,
    isPasswordChange: false,
    ...overrides,
  };
}

function makeMockExt(initialTabUrls: Record<number, string> = {}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const registered = new Map<string, RegisteredContentScript>();
  const tabUrls = new Map<number, string>(Object.entries(initialTabUrls).map(([k, v]) => [Number(k), v]));
  const onRemovedListeners: Array<(tabId: number) => void> = [];
  let registerCalls = 0;
  let unregisterCalls = 0;

  const api: WebExtApi = {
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
        async get() {
          return {};
        },
        async set(items) {
          for (const [k, v] of Object.entries(items)) session.set(k, structuredClone(v));
        },
        async remove() {},
        async clear() {
          session.clear();
        },
      },
    },
    alarms: {
      create() {},
      async clear() {
        return true;
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() {
        return true;
      },
      async request() {
        return true;
      },
    },
    tabs: {
      async query() {
        return [];
      },
      async get(tabId) {
        const url = tabUrls.get(tabId);
        if (!url) throw new Error('No tab');
        return { id: tabId, url };
      },
      onRemoved: {
        addListener(cb) {
          onRemovedListeners.push(cb);
        },
      },
    },
    scripting: {
      async executeScript() {
        return [];
      },
      async registerContentScripts(scripts) {
        registerCalls++;
        for (const s of scripts) registered.set(s.id, s);
      },
      async unregisterContentScripts(filter) {
        unregisterCalls++;
        if (filter?.ids) {
          for (const id of filter.ids) registered.delete(id);
        } else {
          registered.clear();
        }
      },
      async getRegisteredContentScripts(filter) {
        if (filter?.ids) {
          return filter.ids.map((id) => registered.get(id)).filter((x): x is RegisteredContentScript => Boolean(x));
        }
        return [...registered.values()];
      },
    },
    runtime: {
      id: 'ext-own-id',
      getURL: (p) => `chrome-extension://ext-own-id/${p}`,
      sendMessage: async () => undefined as never,
      onMessage: { addListener() {} },
    },
  };

  return {
    api,
    local,
    registered,
    tabUrls,
    emitTabRemoved: (tabId: number) => {
      for (const cb of onRemovedListeners) cb(tabId);
    },
    getCounts: () => ({ registerCalls, unregisterCalls }),
  };
}

function makeMockPort(name: string, sender?: ExtSender) {
  const sent: unknown[] = [];
  let disconnected = false;
  const msgListeners: Array<(msg: unknown) => void> = [];
  const discListeners: Array<() => void> = [];

  const port: ExtPort = {
    name,
    sender,
    postMessage(msg) {
      if (disconnected) throw new Error('disconnected');
      sent.push(msg);
    },
    disconnect() {
      if (disconnected) return;
      disconnected = true;
      for (const cb of discListeners) cb();
    },
    onMessage: {
      addListener(cb) {
        msgListeners.push(cb);
      },
    },
    onDisconnect: {
      addListener(cb) {
        discListeners.push(cb);
      },
    },
  };

  const emitMessage = async (msg: unknown) => {
    for (const cb of msgListeners) cb(msg);
    // Let the port's async handler chain settle.
    for (let i = 0; i < 6; i++) await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
  };

  return { port, sent, isDisconnected: () => disconnected, emitMessage };
}

describe('inline field-policy matrix', () => {
  it('allows standard login username, username-only, and password fields', () => {
    assert.deepEqual(classifyField(baseField()), { eligible: true, kind: 'username' });
    assert.deepEqual(
      classifyField(baseField({ hasPassword: false, isLoginForm: false })),
      { eligible: true, kind: 'username-only' },
    );
    assert.deepEqual(
      classifyField(baseField({ inputType: 'password', name: 'password', id: 'pw' })),
      { eligible: true, kind: 'password' },
    );
  });

  it('always suppresses data-nkignore and gates data-bwignore behind off-by-default setting', () => {
    const nk = baseField({ inputType: 'password', autocomplete: 'current-password', hasNkIgnore: true });
    assert.deepEqual(classifyField(nk), { eligible: false, reason: 'nkignore' });
    assert.deepEqual(classifyField(nk, { honorBwIgnore: true }), { eligible: false, reason: 'nkignore' });

    const bw = baseField({ inputType: 'password', autocomplete: 'current-password', hasBwIgnore: true });
    assert.deepEqual(classifyField(bw), { eligible: true, kind: 'password' });
    assert.deepEqual(classifyField(bw, { honorBwIgnore: false }), { eligible: true, kind: 'password' });
    assert.deepEqual(classifyField(bw, { honorBwIgnore: true }), { eligible: false, reason: 'bwignore' });
  });

  it('excludes non-inputs, unsupported types, hidden, disabled, readonly, aria-hidden, inert, iframe, shadow root', () => {
    assert.deepEqual(classifyField(baseField({ tagName: 'TEXTAREA' })), { eligible: false, reason: 'not_input' });
    assert.deepEqual(classifyField(baseField({ inputType: 'hidden' })), { eligible: false, reason: 'hidden' });
    assert.deepEqual(classifyField(baseField({ inputType: 'search' })), { eligible: false, reason: 'search' });
    assert.deepEqual(classifyField(baseField({ inputType: 'number' })), { eligible: false, reason: 'unsupported_type' });
    assert.deepEqual(classifyField(baseField({ inputType: 'checkbox' })), { eligible: false, reason: 'unsupported_type' });
    assert.deepEqual(classifyField(baseField({ disabled: true })), { eligible: false, reason: 'disabled' });
    assert.deepEqual(classifyField(baseField({ readOnly: true })), { eligible: false, reason: 'readonly' });
    assert.deepEqual(classifyField(baseField({ hidden: true })), { eligible: false, reason: 'hidden' });
    assert.deepEqual(classifyField(baseField({ ariaHidden: true })), { eligible: false, reason: 'aria_hidden' });
    assert.deepEqual(classifyField(baseField({ inert: true })), { eligible: false, reason: 'inert' });
    assert.deepEqual(classifyField(baseField({ inCrossOriginIframe: true })), { eligible: false, reason: 'cross_origin_iframe' });
    assert.deepEqual(classifyField(baseField({ inClosedShadowRoot: true })), { eligible: false, reason: 'closed_shadow_root' });
  });

  it('excludes OTP, search, CAPTCHA, and non-username fields', () => {
    assert.deepEqual(
      classifyField(baseField({ inputType: 'tel', name: 'code', autocomplete: 'one-time-code' })),
      { eligible: false, reason: 'otp' },
    );
    assert.deepEqual(
      classifyField(baseField({ inputType: 'password', name: 'otp', id: 'otp-field' })),
      { eligible: false, reason: 'otp' },
    );
    assert.deepEqual(
      classifyField(baseField({ name: 'totp', placeholder: 'Enter 2FA code' })),
      { eligible: false, reason: 'otp' },
    );
    assert.deepEqual(
      classifyField(baseField({ name: 'search', id: 'q' })),
      { eligible: false, reason: 'search' },
    );
    assert.deepEqual(
      classifyField(baseField({ formRole: 'search', name: 'term' })),
      { eligible: false, reason: 'search' },
    );
    assert.deepEqual(
      classifyField(baseField({ autocomplete: 'search', name: 'filter' })),
      { eligible: false, reason: 'search' },
    );
    assert.deepEqual(
      classifyField(baseField({ hasCaptchaWrapper: true, inputType: 'password', name: 'password' })),
      { eligible: false, reason: 'captcha' },
    );
    assert.deepEqual(
      classifyField(baseField({ name: 'cf-turnstile-response' })),
      { eligible: false, reason: 'captcha' },
    );
    assert.deepEqual(
      classifyField(baseField({ name: 'coupon', id: 'promo' })),
      { eligible: false, reason: 'not_username' },
    );
    assert.deepEqual(
      classifyField(baseField({ name: 'newsletter' })),
      { eligible: false, reason: 'not_username' },
    );
  });

  it('honors autocomplete=off on username-only and ignores it on password fields in login forms', () => {
    assert.deepEqual(
      classifyField(baseField({ hasPassword: false, isLoginForm: false, autocomplete: 'off' })),
      { eligible: false, reason: 'autocomplete_off' },
    );
    assert.deepEqual(
      classifyField(baseField({ hasPassword: false, isLoginForm: false, formAutocomplete: 'off' })),
      { eligible: false, reason: 'autocomplete_off' },
    );
    assert.deepEqual(
      classifyField(baseField({ hasPassword: false, isLoginForm: false, formAutocomplete: 'off', autocomplete: 'username' })),
      { eligible: true, kind: 'username-only' },
    );
    assert.deepEqual(
      classifyField(baseField({ hasPassword: false, isLoginForm: false, formAutocomplete: 'off', autocomplete: 'email' })),
      { eligible: true, kind: 'username-only' },
    );
    assert.deepEqual(
      classifyField(baseField({ inputType: 'password', name: 'password', autocomplete: 'off', isLoginForm: true })),
      { eligible: true, kind: 'password' },
    );
    assert.deepEqual(
      classifyField(baseField({ inputType: 'password', name: 'password', formAutocomplete: 'off', isLoginForm: true })),
      { eligible: true, kind: 'password' },
    );
    assert.deepEqual(
      classifyField(baseField({ inputType: 'password', name: 'password', autocomplete: 'off', isLoginForm: false })),
      { eligible: false, reason: 'autocomplete_off' },
    );
  });

  it('suppresses signup and new-password fields while allowing current-password on change forms', () => {
    assert.deepEqual(
      classifyField(baseField({ inputType: 'password', autocomplete: 'new-password' })),
      { eligible: false, reason: 'signup_form' },
    );
    assert.deepEqual(
      classifyField(baseField({ isSignup: true, name: 'email' })),
      { eligible: false, reason: 'signup_form' },
    );
    assert.deepEqual(
      classifyField(
        baseField({
          inputType: 'password',
          autocomplete: 'current-password',
          isPasswordChange: true,
          isSignup: false,
        }),
      ),
      { eligible: true, kind: 'password' },
    );
  });
});

describe('isAllowedContentSender & popup sender isolation', () => {
  const ownId = 'ext-own-id';
  const ownOrigin = `chrome-extension://${ownId}/`;

  it('accepts valid top-frame HTTP(S) content senders matching tab origin', () => {
    assert.equal(
      isAllowedContentSender(
        { id: ownId, frameId: 0, url: 'https://example.test/login?next=1', origin: 'https://example.test', tab: { id: 1 } },
        ownId,
        'https://example.test/dashboard',
      ),
      true,
    );
    assert.equal(
      isAllowedContentSender(
        { id: ownId, frameId: 0, url: 'http://localhost:8080/a', tab: { id: 0 } },
        ownId,
        'http://user:pass@localhost:8080/b',
      ),
      true,
    );
  });

  it('rejects missing/wrong id, subframes, extension pages, non-HTTP(S), control chars, and origin mismatches', () => {
    const cases: Array<[ExtSender | undefined, string | undefined, string | undefined, string]> = [
      [undefined, ownId, 'https://example.test/', 'missing sender'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/', tab: { id: 1 } }, '', 'https://example.test/', 'empty ownId'],
      [{ id: 'other-ext', frameId: 0, url: 'https://example.test/', tab: { id: 1 } }, ownId, 'https://example.test/', 'wrong id'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/' }, ownId, 'https://example.test/', 'missing tab'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/', tab: { id: -1 } }, ownId, 'https://example.test/', 'negative tab id'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/', tab: { id: 1.5 } }, ownId, 'https://example.test/', 'non-integer tab id'],
      [{ id: ownId, frameId: 1, url: 'https://example.test/', tab: { id: 1 } }, ownId, 'https://example.test/', 'subframe'],
      [{ id: ownId, url: 'https://example.test/', tab: { id: 1 } }, ownId, 'https://example.test/', 'missing frameId'],
      [{ id: ownId, frameId: 0, url: `${ownOrigin}popup.html`, tab: { id: 1 } }, ownId, `${ownOrigin}popup.html`, 'extension popup'],
      [{ id: ownId, frameId: 0, url: 'about:blank', tab: { id: 1 } }, ownId, 'about:blank', 'about scheme'],
      [{ id: ownId, frameId: 0, url: 'file:///tmp/a.html', tab: { id: 1 } }, ownId, 'file:///tmp/a.html', 'file scheme'],
      [{ id: ownId, frameId: 0, url: 'data:text/html,hi', tab: { id: 1 } }, ownId, 'data:text/html,hi', 'data scheme'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/\n', tab: { id: 1 } }, ownId, 'https://example.test/', 'trailing control char'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/a\nb', tab: { id: 1 } }, ownId, 'https://example.test/', 'embedded control char'],
      [{ id: ownId, frameId: 0, url: 'https://evil.test/', tab: { id: 1 } }, ownId, 'https://example.test/', 'url origin mismatch'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/', origin: 'https://evil.test', tab: { id: 1 } }, ownId, 'https://example.test/', 'origin field mismatch'],
      [{ id: ownId, frameId: 0, url: 'https://example.test/', tab: { id: 1 } }, ownId, undefined, 'missing tabUrl'],
    ];
    for (const [sender, id, tabUrl, label] of cases) {
      assert.equal(isAllowedContentSender(sender, id, tabUrl), false, `should reject: ${label}`);
    }
  });

  it('keeps popup isAllowedSender strictly scoped to popup.html', () => {
    assert.equal(isAllowedSender({ id: ownId, url: `${ownOrigin}popup.html` }, ownId, ownOrigin), true);
    assert.equal(isAllowedSender({ id: ownId, url: 'https://example.test/' }, ownId, ownOrigin), false);
    assert.equal(isAllowedSender({ id: ownId, url: `${ownOrigin}content-inline.js` }, ownId, ownOrigin), false);
  });
});

describe('inline pause list, settings, message validation, and rate limits', () => {
  it('derives PSL registrable domain keys and exact hosts for IP/localhost', () => {
    const psl = (host: string) => {
      if (host === 'localhost' || host === '127.0.0.1' || host === '[::1]') return null;
      if (host.endsWith('.example.co.uk') || host === 'example.co.uk') return 'example.co.uk';
      if (host.endsWith('.example.test') || host === 'example.test') return 'example.test';
      return host;
    };
    assert.equal(inlineSiteKeyFromUrl('https://app.sub.example.test/login', psl), 'example.test');
    assert.equal(inlineSiteKeyFromUrl('https://login.example.co.uk:8443/', psl), 'example.co.uk');
    assert.equal(inlineSiteKeyFromUrl('http://localhost:8080/login', psl), 'localhost');
    assert.equal(inlineSiteKeyFromUrl('http://127.0.0.1:3000/', psl), '127.0.0.1');
    assert.equal(inlineSiteKeyFromUrl('http://[::1]:3000/', psl), '[::1]');
    assert.equal(inlineSiteKeyFromUrl('about:blank', psl), null);
    assert.equal(inlineSiteKeyFromUrl('chrome-extension://abc/popup.html', psl), null);
  });

  it('normalizes and caps pause list at 500 entries', () => {
    const raw = Array.from({ length: INLINE_PAUSED_MAX + 25 }, (_, i) => `Site${i}.example.test`);
    raw.unshift('  SITE0.EXAMPLE.TEST  ', 42 as unknown as string, '');
    const normalized = normalizePausedList(raw);
    assert.equal(normalized.length, INLINE_PAUSED_MAX);
    assert.equal(normalized[0], 'site0.example.test');
    assert.deepEqual(updatePausedList(normalized, 'extra.example.test', true), {
      ok: false,
      error: 'limit_reached',
    });
    assert.deepEqual(updatePausedList(normalized, 'site0.example.test', true), {
      ok: true,
      list: normalized,
    });
    const removed = updatePausedList(normalized, 'site0.example.test', false);
    assert.equal(removed.ok, true);
    if (removed.ok) {
      assert.equal(removed.list.length, INLINE_PAUSED_MAX - 1);
      assert.equal(removed.list.includes('site0.example.test'), false);
    }
    assert.equal(isSitePaused(null, null, normalized), true);
  });

  it('defaults inline settings flags to false', () => {
    assert.deepEqual(normalizeInlineSettings(undefined), { enabled: false, honorBwIgnore: false });
    assert.deepEqual(normalizeInlineSettings({ enabled: 'yes', honorBwIgnore: 1 }), {
      enabled: false,
      honorBwIgnore: false,
    });
    assert.deepEqual(normalizeInlineSettings({ enabled: true, honorBwIgnore: true }), {
      enabled: true,
      honorBwIgnore: true,
    });
  });

  it('validates message shapes and enforces sliding-window rate limits', () => {
    assert.equal(parseInlineMessage(null), null);
    assert.equal(parseInlineMessage([]), null);
    assert.equal(parseInlineMessage({ t: 'unknown' }), null);
    assert.equal(parseInlineMessage({ t: 'hello', docId: 'd1', origin: 'x'.repeat(600) }), null);
    assert.equal(
      parseInlineMessage({ t: 'field', docId: 'd1', formNonce: 'f1', kind: 'bogus', hasPassword: true, isSignup: false, isPasswordChange: false }),
      null,
    );
    assert.deepEqual(parseInlineMessage({ t: 'hello', docId: 'd1', origin: 'https://example.test' }), {
      t: 'hello',
      docId: 'd1',
      origin: 'https://example.test',
    });

    let t = 1_000;
    const limiter = createInlineRateLimiter(() => t);
    for (let i = 0; i < INLINE_MSG_RATE_LIMIT; i++) {
      assert.equal(limiter.allowMessage(1), true);
    }
    assert.equal(limiter.allowMessage(1), false);
    assert.equal(limiter.allowMessage(2), true);
    for (let i = 0; i < INLINE_MENU_RATE_LIMIT; i++) {
      assert.equal(limiter.allowMenuOpen(1), true);
    }
    assert.equal(limiter.allowMenuOpen(1), false);

    t += INLINE_RATE_WINDOW_MS + 1;
    assert.equal(limiter.allowMessage(1), true);
    assert.equal(limiter.allowMenuOpen(1), true);
  });
});

describe('createInlineHandler dark integration', () => {
  it('registers/unregisters dynamic isolated-world script and returns zero secrets on field responses', async () => {
    let t = 10_000;
    let unlocked = true;
    let coreWarm = false;
    const mock = makeMockExt({ 7: 'https://app.example.test/login' });
    const handler = createInlineHandler({
      ext: mock.api,
      now: () => t,
      isUnlocked: async () => unlocked,
      matchPage: async (): Promise<BgCoreResponse> => {
        coreWarm = true;
        return {
          ok: true,
          coreAvailable: true,
          totalMatched: 2,
          matches: [
            { id: 'secret-item-id-1', siteStrength: 3, httpDowngrade: false, unsupportedRegex: false, searchScore: 100 },
          ],
          pageDomain: 'example.test',
        };
      },
      registrableDomain: (host) => (coreWarm && host.endsWith('example.test') ? 'example.test' : undefined),
    });

    // Starts disabled: no script registered.
    const init = await handler.handleMessage({ type: 'getInlineState', pageUrl: 'https://app.example.test/login' });
    assert.equal(init.ok, true);
    if (init.ok) {
      assert.equal(init.enabled, false);
      assert.equal(init.honorBwIgnore, false);
      assert.equal(init.pausedCount, 0);
    }
    assert.equal(mock.registered.size, 0);

    // Enable -> dynamic script registered with top-frame isolated world.
    const enabledRes = await handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(enabledRes.ok, true);
    const script = mock.registered.get(INLINE_SCRIPT_ID);
    assert.ok(script);
    assert.equal(script.allFrames, false);
    assert.equal(script.world, 'ISOLATED');
    assert.deepEqual(script.js, [INLINE_SCRIPT_FILE]);
    assert.deepEqual(script.matches, ['https://*/*', 'http://*/*']);

    // Connect a valid top-frame port.
    const client = makeMockPort(INLINE_PORT, {
      id: 'ext-own-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 7 },
    });
    handler.handleInlinePort(client.port);

    await client.emitMessage({ t: 'hello', docId: 'doc-1', origin: 'https://app.example.test' });
    assert.deepEqual(client.sent.at(-1), {
      t: 'state',
      enabled: true,
      paused: false,
      locked: false,
      honorBwIgnore: false,
    });

    // Field response returns ONLY { t: 'field', state: 'available' } — zero vault data or item IDs.
    await client.emitMessage({
      t: 'field',
      docId: 'doc-1',
      formNonce: 'fn-1',
      kind: 'password',
      hasPassword: true,
      isSignup: false,
      isPasswordChange: false,
    });
    const fieldMsg = client.sent.at(-1) as Record<string, unknown>;
    assert.deepEqual(Object.keys(fieldMsg).sort(), ['state', 't']);
    assert.deepEqual(fieldMsg, { t: 'field', state: 'available' });
    assert.equal(JSON.stringify(fieldMsg).includes('secret-item-id-1'), false);

    // Cold-start PSL pause check: pause example.test while coreWarm is false -> field still returns 'paused'.
    coreWarm = false;
    await handler.handleMessage({ type: 'setInlineSitePaused', siteKey: 'example.test', paused: true });
    await client.emitMessage({
      t: 'field',
      docId: 'doc-1',
      formNonce: 'fn-1',
      kind: 'password',
      hasPassword: true,
      isSignup: false,
      isPasswordChange: false,
    });
    assert.deepEqual(client.sent.at(-1), { t: 'field', state: 'paused' });

    // Unpause, test openMenu without listMenuItems & unissued select requestId.
    await handler.handleMessage({ type: 'setInlineSitePaused', siteKey: 'example.test', paused: false });
    await client.emitMessage({
      t: 'openMenu',
      docId: 'doc-1',
      formNonce: 'fn-1',
      origin: 'https://app.example.test',
      requestId: 'req-1',
    });
    assert.deepEqual(client.sent.at(-1), { t: 'menu', requestId: 'req-1', items: [] });

    await client.emitMessage({
      t: 'select',
      docId: 'doc-1',
      requestId: 'req-1',
      itemId: 'secret-item-id-1',
    });
    assert.deepEqual(client.sent.at(-1), {
      t: 'result',
      requestId: 'req-1',
      kind: 'stop',
      code: 'expired',
    });

    // Lock state propagates.
    unlocked = false;
    await handler.notifyStateChanged();
    assert.deepEqual(client.sent.at(-1), {
      t: 'state',
      enabled: true,
      paused: false,
      locked: true,
      honorBwIgnore: false,
    });

    // Disable unregisters script and closes port.
    await handler.handleMessage({ type: 'setInlineSettings', enabled: false });
    assert.equal(mock.registered.size, 0);
    assert.equal(mock.getCounts().unregisterCalls, 1);

    // Rate limit persists across disconnect/reconnect.
    t += INLINE_RATE_WINDOW_MS + 1;
    await handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    unlocked = true;
    for (let i = 0; i < INLINE_MSG_RATE_LIMIT; i++) {
      const p = makeMockPort(INLINE_PORT, {
        id: 'ext-own-id',
        frameId: 0,
        url: 'https://app.example.test/login',
        tab: { id: 7 },
      });
      handler.handleInlinePort(p.port);
      await p.emitMessage({ t: 'hello', docId: `d-${i}`, origin: 'https://app.example.test' });
      assert.equal(p.sent.length, 1);
      p.port.disconnect();
    }
    const throttled = makeMockPort(INLINE_PORT, {
      id: 'ext-own-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      tab: { id: 7 },
    });
    handler.handleInlinePort(throttled.port);
    await throttled.emitMessage({ t: 'hello', docId: 'd-over', origin: 'https://app.example.test' });
    assert.equal(throttled.sent.length, 0);

    // Rejects subframe ports immediately.
    const sub = makeMockPort(INLINE_PORT, {
      id: 'ext-own-id',
      frameId: 2,
      url: 'https://app.example.test/frame',
      tab: { id: 7 },
    });
    handler.handleInlinePort(sub.port);
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(sub.isDisconnected(), true);

    // reset() unregisters script and closes connected ports.
    await handler.reset();
    assert.equal(mock.registered.size, 0);
    assert.equal(throttled.isDisconnected(), true);
  });

  it('reconciles script registration against stored settings on restart/install', async () => {
    const mock = makeMockExt();
    const handler = createInlineHandler({
      ext: mock.api,
      isUnlocked: async () => true,
      matchPage: async () => ({
        ok: true,
        coreAvailable: false,
        reason: 'locked',
        totalMatched: 0,
        matches: [],
      }),
      registrableDomain: () => undefined,
    });

    // Simulate reset-fallback.ts clearing storage.local while nk-inline remained registered.
    await mock.api.scripting!.registerContentScripts!([
      {
        id: INLINE_SCRIPT_ID,
        matches: ['https://*/*', 'http://*/*'],
        js: [INLINE_SCRIPT_FILE],
        runAt: 'document_idle',
        allFrames: false,
        world: 'ISOLATED',
        persistAcrossSessions: true,
      },
    ]);
    assert.equal(mock.registered.size, 1);

    assert.equal(await handler.reconcileScriptRegistration(), true);
    assert.equal(mock.registered.size, 0);
    assert.equal(mock.getCounts().unregisterCalls, 1);

    // Already clean + disabled: no redundant unregister call.
    assert.equal(await handler.reconcileScriptRegistration(), true);
    assert.equal(mock.getCounts().unregisterCalls, 1);

    // Enabled in storage but missing registration: re-registers nk-inline.
    await mock.api.storage.local.set({ inlineSettings: { enabled: true, honorBwIgnore: false } });
    assert.equal(await handler.reconcileScriptRegistration(), true);
    assert.equal(mock.registered.has(INLINE_SCRIPT_ID), true);
  });

  it('clean resetLocal unregisters nk-inline and closes open inline ports', async () => {
    const mock = makeMockExt({ 7: 'https://app.example.test/login' });
    let stateChangedCount = 0;
    mock.api.runtime.sendMessage = async (msg: unknown) => {
      if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
        stateChangedCount++;
      }
      return undefined as never;
    };
    const ctrl = createBackgroundController(mock.api);

    const enabled = await ctrl.handleInlineMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(enabled.ok, true);
    assert.equal(mock.registered.has(INLINE_SCRIPT_ID), true);

    const client = makeMockPort(INLINE_PORT, {
      id: 'ext-own-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 7 },
    });
    ctrl.handleInlinePort(client.port);
    await client.emitMessage({ t: 'hello', docId: 'doc-1', origin: 'https://app.example.test' });
    assert.equal(client.isDisconnected(), false);

    const beforeUnregister = mock.getCounts().unregisterCalls;
    const res = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(res.ok, true);
    await new Promise((r) => setTimeout(r, 0));

    assert.equal(stateChangedCount, 1);
    // resetLocal unregisters both nk-inline and nk-autosave dynamic scripts.
    assert.equal(mock.getCounts().unregisterCalls, beforeUnregister + 2);
    assert.equal(mock.registered.size, 0);
    assert.equal(client.isDisconnected(), true);
  });

  it('snapshotInputElement resists DOM clobbering of form.querySelector and form.elements', () => {
    const g = globalThis as Record<string, unknown>;
    const prev = {
      Element: g.Element,
      HTMLInputElement: g.HTMLInputElement,
      HTMLFormElement: g.HTMLFormElement,
      getComputedStyle: g.getComputedStyle,
    };

    class FakeElement {
      tagName = 'DIV';
      parentElement: FakeElement | null = null;
      attrs = new Map<string, string>();
      getAttribute(name: string): string | null {
        return this.attrs.get(name) ?? null;
      }
      hasAttribute(name: string): boolean {
        return this.attrs.has(name);
      }
      querySelector(_selector: string): FakeElement | null {
        return { tagName: 'DIV' } as FakeElement;
      }
      querySelectorAll(_selector: string): FakeElement[] {
        return [];
      }
      matches(_selector: string): boolean {
        return false;
      }
      getBoundingClientRect() {
        return { width: 120, height: 32 };
      }
    }

    class FakeInput extends FakeElement {
      override tagName = 'INPUT';
      type = 'text';
      name = 'username';
      id = 'user';
      placeholder = '';
      disabled = false;
      readOnly = false;
      hidden = false;
      form: FakeForm | null = null;
    }

    const passwordInput = new FakeInput();
    passwordInput.type = 'password';
    passwordInput.name = 'password';
    passwordInput.id = 'pass';

    const userInput = new FakeInput();
    const realElements: FakeElement[] = [userInput, passwordInput];

    class FakeForm extends FakeElement {
      override tagName = 'FORM';
      override querySelector(_selector: string): never {
        throw new TypeError('form.querySelector is not a function');
      }
    }

    Object.defineProperty(FakeForm.prototype, 'elements', {
      configurable: true,
      get() {
        return realElements;
      },
    });

    const form = new FakeForm();
    // Instance properties simulate named <input name="elements"> / <input name="querySelector"> clobbering.
    Object.defineProperty(form, 'elements', { configurable: true, value: userInput });
    Object.defineProperty(form, 'querySelector', { configurable: true, value: userInput });
    userInput.form = form;
    passwordInput.form = form;

    g.Element = FakeElement;
    g.HTMLInputElement = FakeInput;
    g.HTMLFormElement = FakeForm;
    g.getComputedStyle = () => ({ display: 'block', visibility: 'visible', opacity: '1' });

    try {
      const snap = snapshotInputElement(userInput as unknown as EventTarget);
      assert.ok(snap);
      assert.equal(snap.hasPassword, true);
      assert.equal(snap.isLoginForm, true);
      assert.equal(snap.hasCaptchaWrapper, false);

      // Ancestor CAPTCHA container check still works via Element.prototype.getAttribute even if form.querySelector is clobbered.
      const captchaWrapper = new FakeElement();
      captchaWrapper.attrs.set('class', 'g-recaptcha');
      userInput.parentElement = captchaWrapper;
      const wrappedSnap = snapshotInputElement(userInput as unknown as EventTarget);
      assert.ok(wrappedSnap);
      assert.equal(wrappedSnap.hasCaptchaWrapper, true);
    } finally {
      g.Element = prev.Element;
      g.HTMLInputElement = prev.HTMLInputElement;
      g.HTMLFormElement = prev.HTMLFormElement;
      g.getComputedStyle = prev.getComputedStyle;
    }
  });
});

describe('multi-tab injection on enabling inline autofill', () => {
  it('injects active tab first then eligible background tabs, skips ineligible/blocked sites, and survives rejections', async () => {
    const mock = makeMockExt();
    const queriedTabs = [
      { id: 1, url: 'https://bg1.example.test/login', active: false },
      { id: 2, url: 'chrome://settings/', active: false },
      { id: 3, url: 'about:blank', active: false },
      { id: 4, url: 'moz-extension://abc/page.html', active: false },
      { id: 5, url: 'file:///etc/hosts', active: false },
      { id: 6, url: 'http://discarded.example.test/', active: false, discarded: true },
      { id: 7, url: 'https://paused.example.test/signin', active: false },
      { id: 8, url: 'https://modeoff.example.test/signin', active: false },
      { id: 9, url: 'https://icon.example.test/signin', active: false },
      { id: 10, url: 'https://rejects.example.test/signin', active: false },
      { id: 11, url: 'http://active.example.test/login', active: true },
      { id: 11, url: 'http://active.example.test/login', active: true },
      { id: 12, url: 'https://bg2.example.test/login', active: false },
      { id: 13, active: false },
    ];
    mock.local.set(LOCAL_INLINE_PAUSED, ['paused.example.test']);
    mock.local.set(LOCAL_INLINE_SETTINGS, {
      enabled: false,
      honorBwIgnore: false,
      siteModes: { 'modeoff.example.test': 'off', 'icon.example.test': 'icon' },
    });

    const calls: Array<{ tabId: number; allFrames?: boolean; files?: string[]; world?: string }> = [];
    mock.api.tabs!.query = async (info) => {
      assert.deepEqual(info, {});
      return queriedTabs;
    };
    (mock.api.scripting as unknown as { executeScript: (arg: { target: { tabId: number; allFrames?: boolean }; files?: string[]; world?: string }) => Promise<unknown> }).executeScript = async (arg) => {
      calls.push({
        tabId: arg.target.tabId,
        allFrames: arg.target.allFrames,
        files: arg.files,
        world: arg.world,
      });
      if (arg.target.tabId === 10) {
        throw new Error('tab closed or restricted');
      }
      return [];
    };

    const handler = createInlineHandler({
      ext: mock.api,
      isUnlocked: async () => true,
      matchPage: async () => ({ ok: true, coreAvailable: true, totalMatched: 0, matches: [] }),
      registrableDomain: (host) => host.split('.').slice(-3).join('.'),
    });

    const res = await handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(res.ok, true);
    assert.deepEqual(
      calls.map((c) => c.tabId),
      [11, 1, 9, 10, 12],
    );
    for (const c of calls) {
      assert.equal(c.allFrames, false);
      assert.deepEqual(c.files, [INLINE_SCRIPT_FILE]);
      assert.equal(c.world, 'ISOLATED');
    }
  });

  it('caps injected tabs at INJECT_OPEN_TABS_MAX and bounds concurrency without timers', async () => {
    const mock = makeMockExt();
    const totalEligible = INJECT_OPEN_TABS_MAX + 5;
    const queriedTabs = [
      { id: 999, url: 'chrome://extensions/', active: false },
      { id: 998, url: 'https://paused.example.test/', active: false },
      ...Array.from({ length: totalEligible }, (_, i) => ({
        id: 100 + i,
        url: `https://tab${i}.example.test/`,
        active: i === totalEligible - 1,
      })),
    ];
    mock.local.set(LOCAL_INLINE_PAUSED, ['paused.example.test']);

    let inFlight = 0;
    let maxInFlight = 0;
    const dispatched: number[] = [];
    const resolvers: Array<() => void> = [];

    mock.api.tabs!.query = async () => queriedTabs;
    (mock.api.scripting as unknown as { executeScript: (arg: { target: { tabId: number } }) => Promise<unknown> }).executeScript = async (arg) => {
      dispatched.push(arg.target.tabId);
      inFlight++;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
      await new Promise<void>((resolve) => resolvers.push(resolve));
      inFlight--;
      return [];
    };

    const handler = createInlineHandler({
      ext: mock.api,
      isUnlocked: async () => true,
      matchPage: async () => ({ ok: true, coreAvailable: true, totalMatched: 0, matches: [] }),
      registrableDomain: () => null,
    });

    const pending = handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    while (dispatched.length < INJECT_OPEN_TABS_MAX) {
      while (resolvers.length === 0) await Promise.resolve();
      const next = resolvers.shift()!;
      next();
    }
    while (resolvers.length > 0) {
      resolvers.shift()!();
    }
    const res = await pending;

    assert.equal(res.ok, true);
    assert.equal(dispatched.length, INJECT_OPEN_TABS_MAX);
    assert.equal(dispatched[0], 100 + totalEligible - 1);
    assert.ok(maxInFlight > 1, 'should inject concurrently');
    assert.ok(maxInFlight <= INJECT_OPEN_TABS_CONCURRENCY);
  });

  it('skips tabs with invalid ids and tabs whose shouldSkipUrl throws synchronously', async () => {
    const mock = makeMockExt();
    const queriedTabs = [
      { id: -1, url: 'https://tab-none.example.test/login', active: false },
      { id: 1.5, url: 'https://fractional.example.test/login', active: false },
      { id: 1, url: 'https://ok-before.example.test/login', active: false },
      { id: 2, url: 'https://throw.example.test/login', active: false },
      { id: 3, url: 'https://ok-after.example.test/login', active: false },
    ];

    const calls: number[] = [];
    mock.api.tabs!.query = async () => queriedTabs;
    (mock.api.scripting as unknown as { executeScript: (arg: { target: { tabId: number } }) => Promise<unknown> }).executeScript = async (arg) => {
      calls.push(arg.target.tabId);
      return [];
    };

    const handler = createInlineHandler({
      ext: mock.api,
      isUnlocked: async () => true,
      matchPage: async () => ({ ok: true, coreAvailable: true, totalMatched: 0, matches: [] }),
      registrableDomain: (host) => {
        if (host === 'throw.example.test') throw new Error('sync domain failure');
        return null;
      },
    });

    const res = await handler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(res.ok, true);
    assert.deepEqual(calls, [1, 3]);
  });
});
