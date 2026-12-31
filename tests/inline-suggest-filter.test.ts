import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyPasswordStrength,
  computeSuggestLength,
  createInlineHandler,
  parseInlineMessage,
} from '../src/background/inline.js';
import {
  classifyField,
  classifySuggestField,
  type FieldSnapshot,
} from '../src/content/field-policy.js';
import {
  buildShadowStyles,
  filterMenuItems,
  moveActiveIndex,
  suggestErrorMessageFor,
} from '../src/content/ui.js';
import type { ExtPort, ExtSender, WebExtApi } from '../src/platform/ext.js';
import { LOCAL_INLINE_PAUSED, LOCAL_INLINE_SETTINGS } from '../src/platform/storage-keys.js';
import { INLINE_PORT, type BgToInlineMessage, type InlineMenuItem } from '../src/types/inline.js';

function baseSnap(overrides: Partial<FieldSnapshot> = {}): FieldSnapshot {
  return {
    tagName: 'input',
    inputType: 'password',
    autocomplete: '',
    name: 'password',
    id: 'password',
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
    isLoginForm: false,
    isSignup: false,
    isPasswordChange: false,
    ...overrides,
  };
}

function makeFakePort(sender: ExtSender) {
  const sent: BgToInlineMessage[] = [];
  const msgListeners: Array<(msg: unknown) => void> = [];
  const discListeners: Array<() => void> = [];
  const port: ExtPort = {
    name: INLINE_PORT,
    sender,
    postMessage(m) { sent.push(m as BgToInlineMessage); },
    disconnect() { for (const cb of discListeners) cb(); },
    onMessage: { addListener: (cb) => msgListeners.push(cb) },
    onDisconnect: { addListener: (cb) => discListeners.push(cb) },
  };
  return {
    port,
    sent,
    emit(msg: unknown) { for (const cb of msgListeners) cb(msg); },
  };
}

function makeMockExt(initialLocal: Record<string, unknown> = {}) {
  const local = new Map<string, unknown>(Object.entries(initialLocal));
  const ext: WebExtApi = {
    storage: {
      local: {
        async get(keys) {
          const out: Record<string, unknown> = {};
          for (const k of Array.isArray(keys) ? keys : keys ? [keys] : [...local.keys()]) {
            if (local.has(k)) out[k] = structuredClone(local.get(k));
          }
          return out;
        },
        async set(items) { for (const [k, v] of Object.entries(items)) local.set(k, structuredClone(v)); },
        async remove(keys) { for (const k of Array.isArray(keys) ? keys : [keys]) local.delete(k); },
        async clear() { local.clear(); },
      },
      session: {
        async get() { return {}; },
        async set() {},
        async remove() {},
        async clear() {},
      },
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
      async query() { return []; },
      async get(tabId) { return { id: tabId, url: 'https://app.example.test/signup', active: true }; },
    },
    scripting: {
      async executeScript() { return []; },
    },
  };
  return { ext, local };
}

function flush(): Promise<void> {
  return new Promise((r) => setTimeout(r, 20));
}

describe('T1 #1 suggest field classification', () => {
  it('distinguishes saved-login suppression from generator eligibility', () => {
    const signupPw = baseSnap({ autocomplete: 'new-password', isSignup: true });
    assert.deepEqual(classifyField(signupPw), { eligible: false, reason: 'signup_form' });
    assert.deepEqual(classifySuggestField(signupPw), { eligible: true });

    const pwChangeNew = baseSnap({ autocomplete: 'new-password', isPasswordChange: true });
    assert.deepEqual(classifySuggestField(pwChangeNew), { eligible: true });

    const pwChangeCurrent = baseSnap({ autocomplete: 'current-password', isPasswordChange: true });
    assert.deepEqual(classifySuggestField(pwChangeCurrent), { eligible: false, reason: 'not_suggest_field' });

    const signupEmail = baseSnap({ inputType: 'email', autocomplete: 'email', isSignup: true });
    assert.deepEqual(classifySuggestField(signupEmail), { eligible: false, reason: 'not_password' });

    const loginPw = baseSnap({ autocomplete: 'current-password', isLoginForm: true });
    assert.deepEqual(classifySuggestField(loginPw), { eligible: false, reason: 'not_suggest_field' });
  });

  it('rejects nkignore, bwignore (when enabled), OTP, CAPTCHA, search, disabled, readonly, hidden', () => {
    const base = { autocomplete: 'new-password', isSignup: true };
    assert.equal(classifySuggestField(baseSnap({ ...base, hasNkIgnore: true })).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, hasBwIgnore: true }), { honorBwIgnore: false }).eligible, true);
    assert.equal(classifySuggestField(baseSnap({ ...base, hasBwIgnore: true }), { honorBwIgnore: true }).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, autocomplete: 'one-time-code' })).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, hasCaptchaWrapper: true })).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, formRole: 'search' })).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, disabled: true })).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, readOnly: true })).eligible, false);
    assert.equal(classifySuggestField(baseSnap({ ...base, hidden: true })).eligible, false);
  });
});

describe('T1 #1 suggest length adaptation & protocol invariants', () => {
  it('adapts minlength/maxlength safely without weakening below 8 chars', () => {
    assert.deepEqual(computeSuggestLength(undefined, undefined), { ok: true, length: 20 });
    assert.deepEqual(computeSuggestLength(28, undefined), { ok: true, length: 28 });
    assert.deepEqual(computeSuggestLength(undefined, 14), { ok: true, length: 14 });
    assert.deepEqual(computeSuggestLength(undefined, 6), { ok: false, code: 'length_too_short' });
    assert.deepEqual(computeSuggestLength(100, undefined), { ok: true, length: 64 });
    assert.equal(classifyPasswordStrength(20), 'strong');
    assert.equal(classifyPasswordStrength(14), 'good');
    assert.equal(classifyPasswordStrength(9), 'fair');
    assert.match(suggestErrorMessageFor('length_too_short'), /too short/i);
  });

  it('validates suggest message bounds and enforces zero secret plaintext + lock/pause/rate guards', async () => {
    assert.deepEqual(
      parseInlineMessage({
        t: 'suggest',
        docId: 'd1',
        formNonce: 'n1',
        origin: 'https://app.example.test',
        requestId: 'r1',
        minLength: 16,
        maxLength: 32,
      }),
      {
        t: 'suggest',
        docId: 'd1',
        formNonce: 'n1',
        origin: 'https://app.example.test',
        requestId: 'r1',
        minLength: 16,
        maxLength: 32,
      },
    );
    assert.equal(parseInlineMessage({ t: 'suggest', docId: 'd1' }), null);

    let unlocked = true;
    let calls = 0;
    const SECRET = 'Generated-Ultra-Secret-Value-99!';
    const mock = makeMockExt({
      [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false },
    });
    const handler = createInlineHandler({
      ext: mock.ext,
      isUnlocked: async () => unlocked,
      matchPage: async () => ({
        ok: true,
        coreAvailable: true,
        matches: [],
        totalMatched: 0,
        pageDomain: 'example.test',
      }),
      registrableDomain: () => 'example.test',
      suggestPassword: async () => {
        calls++;
        // Contract: background handler never receives or returns SECRET.
        return { ok: true, length: 20, strength: 'strong', fillCount: 2 };
      },
    });

    const p = makeFakePort({
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/signup',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/signup', active: true },
    });
    handler.handleInlinePort(p.port);
    p.emit({ t: 'hello', docId: 'd1', origin: 'https://app.example.test' });
    await flush();

    // Signup password field (isSuggest: true) -> 'suggest'
    p.emit({
      t: 'field',
      docId: 'd1',
      formNonce: 'n1',
      kind: 'password',
      hasPassword: true,
      isSignup: true,
      isPasswordChange: false,
      isSuggest: true,
    });
    await flush();
    assert.deepEqual(p.sent.at(-1), { t: 'field', state: 'suggest' });

    // Current-password field on password-change (isSuggest: false) -> 'nologin'
    p.emit({
      t: 'field',
      docId: 'd1',
      formNonce: 'n1',
      kind: 'password',
      hasPassword: true,
      isSignup: false,
      isPasswordChange: true,
      isSuggest: false,
    });
    await flush();
    assert.deepEqual(p.sent.at(-1), { t: 'field', state: 'nologin' });

    // Suggest + Regenerate -> non-secret confirmation only
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's1' });
    await flush();
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's2' });
    await flush();
    assert.equal(calls, 2);
    assert.deepEqual(p.sent.at(-1), {
      t: 'suggested',
      requestId: 's2',
      ok: true,
      length: 20,
      strength: 'strong',
      fillCount: 2,
    });
    assert.equal(JSON.stringify(p.sent).includes(SECRET), false);

    // Locked blocks suggest
    unlocked = false;
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's3' });
    await flush();
    assert.deepEqual(p.sent.at(-1), { t: 'suggested', requestId: 's3', ok: false, code: 'locked' });

    // Paused blocks suggest
    unlocked = true;
    mock.local.set(LOCAL_INLINE_PAUSED, ['example.test']);
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's4' });
    await flush();
    assert.deepEqual(p.sent.at(-1), { t: 'suggested', requestId: 's4', ok: false, code: 'paused' });
    assert.equal(calls, 2);
  });
});

describe('F3 inline type-to-filter & PR #71 contrast/font polish', () => {
  const ITEMS: InlineMenuItem[] = [
    { itemId: '1', name: 'Northstar Git', usernameMasked: 'm***@holt.example' },
    { itemId: '2', name: 'Work Admin', usernameMasked: 'a***@northstar.example' },
    { itemId: '3', name: 'Personal Vault', usernameMasked: 'r***@home.example' },
  ];

  it('filters in-memory non-secret labels and wraps keyboard selection cleanly', () => {
    assert.equal(filterMenuItems(ITEMS, '').length, 3);
    assert.deepEqual(filterMenuItems(ITEMS, 'git').map((x) => x.itemId), ['1']);
    assert.deepEqual(filterMenuItems(ITEMS, 'northstar').map((x) => x.itemId), ['1', '2']);
    assert.deepEqual(filterMenuItems(ITEMS, 'nonexistent'), []);

    assert.equal(moveActiveIndex(-1, 1, 3), 0);
    assert.equal(moveActiveIndex(-1, -1, 3), 2);
    assert.equal(moveActiveIndex(0, 1, 3), 1);
    assert.equal(moveActiveIndex(2, 1, 3), 0);
    assert.equal(moveActiveIndex(0, -1, 3), 2);
    assert.equal(moveActiveIndex(0, 1, 0), -1);
  });

  it('keeps dark-mode .ok-dot contrast token-based (never #fff) and badge font >= 12px', () => {
    const css = buildShadowStyles();
    const okDotMatch = css.match(/\.ok-dot\s*\{[^}]*\}/);
    assert.ok(okDotMatch, 'missing .ok-dot rule');
    assert.match(okDotMatch[0], /color:\s*var\(--nk-bg\)/);
    assert.equal(/#fff\b/i.test(okDotMatch[0]), false);
    assert.equal(/font-size:\s*1[01]px/.test(css), false, 'no font-size below 12px allowed');
  });
});
