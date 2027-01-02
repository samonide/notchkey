import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyPasswordStrength,
  computeSuggestLength,
  createInlineHandler,
  fillGeneratedPasswordInTab,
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

async function waitFor(cond: () => boolean, label: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for ${label}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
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
    await waitFor(() => p.sent.some((m) => m.t === 'state'), 'hello state');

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
    await waitFor(() => p.sent.some((m) => m.t === 'field' && m.state === 'suggest'), 'suggest field state');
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
    await waitFor(() => p.sent.some((m) => m.t === 'field' && m.state === 'nologin'), 'nologin field state');
    assert.deepEqual(p.sent.at(-1), { t: 'field', state: 'nologin' });

    // Suggest + Regenerate -> non-secret confirmation only
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's1' });
    await waitFor(() => p.sent.some((m) => m.t === 'suggested' && m.requestId === 's1'), 's1 suggested');
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's2' });
    await waitFor(() => p.sent.some((m) => m.t === 'suggested' && m.requestId === 's2'), 's2 suggested');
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
    await waitFor(() => p.sent.some((m) => m.t === 'suggested' && m.requestId === 's3'), 's3 suggested');
    assert.deepEqual(p.sent.at(-1), { t: 'suggested', requestId: 's3', ok: false, code: 'locked' });

    // Paused blocks suggest
    unlocked = true;
    mock.local.set(LOCAL_INLINE_PAUSED, ['example.test']);
    p.emit({ t: 'suggest', docId: 'd1', formNonce: 'n1', origin: 'https://app.example.test', requestId: 's4' });
    await waitFor(() => p.sent.some((m) => m.t === 'suggested' && m.requestId === 's4'), 's4 suggested');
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

  it('keeps dark-mode .ok-dot contrast token-based (never #fff), badge font >= 12px, and toast wrapping', () => {
    const css = buildShadowStyles();
    const okDotMatch = css.match(/\.ok-dot\s*\{[^}]*\}/);
    assert.ok(okDotMatch, 'missing .ok-dot rule');
    assert.match(okDotMatch[0], /color:\s*var\(--nk-bg\)/);
    assert.equal(/#fff\b/i.test(okDotMatch[0]), false);
    assert.equal(/font-size:\s*1[01]px/.test(css), false, 'no font-size below 12px allowed');
    const toastMatch = css.match(/\.nk-toast\s*\{[^}]*\}/);
    assert.ok(toastMatch, 'missing .nk-toast rule');
    assert.match(toastMatch[0], /max-width:\s*calc\(100vw\s*-\s*16px\)/);
    assert.match(toastMatch[0], /white-space:\s*normal/);
  });
});

describe('T1 #1 fillGeneratedPasswordInTab confirm-password safety guards', () => {
  async function runInjectedFill(setup: () => {
    url: string;
    active: unknown;
    inputs: Array<{ id: string; value: string }>;
    FakeInput: new (...args: never[]) => unknown;
  }) {
    const env = setup();
    let capturedFunc: ((pw: string, expected: string) => unknown) | null = null;
    let capturedArgs: [string, string] | null = null;
    const { ext } = makeMockExt();
    ext.scripting = {
      async executeScript(injection) {
        capturedFunc = injection.func as unknown as (pw: string, expected: string) => unknown;
        capturedArgs = injection.args as unknown as [string, string];
        const prevWindow = (globalThis as Record<string, unknown>).window;
        const prevDoc = (globalThis as Record<string, unknown>).document;
        const prevInput = (globalThis as Record<string, unknown>).HTMLInputElement;
        const prevNode = (globalThis as Record<string, unknown>).Node;
        const prevEvent = (globalThis as Record<string, unknown>).Event;
        try {
          (globalThis as Record<string, unknown>).window = {
            location: { href: env.url },
            getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
          };
          (globalThis as Record<string, unknown>).document = { activeElement: env.active };
          (globalThis as Record<string, unknown>).HTMLInputElement = env.FakeInput;
          (globalThis as Record<string, unknown>).Node = { DOCUMENT_POSITION_FOLLOWING: 4, DOCUMENT_POSITION_PRECEDING: 2 };
          (globalThis as Record<string, unknown>).Event = class FakeEvent { constructor(public type: string) {} };
          return [{ result: capturedFunc!(capturedArgs![0], capturedArgs![1]) }];
        } finally {
          (globalThis as Record<string, unknown>).window = prevWindow;
          (globalThis as Record<string, unknown>).document = prevDoc;
          (globalThis as Record<string, unknown>).HTMLInputElement = prevInput;
          (globalThis as Record<string, unknown>).Node = prevNode;
          (globalThis as Record<string, unknown>).Event = prevEvent;
        }
      },
    };
    const res = await fillGeneratedPasswordInTab(ext, 1, env.url, 'NewStrongPw-2027!@#');
    return { res, inputs: env.inputs };
  }

  function makeFakeDom() {
    const order: FakeInput[] = [];
    class FakeEl {
      tagName: string;
      parentElement: FakeEl | null = null;
      children: FakeEl[] = [];
      attrs: Record<string, string>;
      constructor(tag: string, attrs: Record<string, string> = {}) {
        this.tagName = tag;
        this.attrs = attrs;
      }
      appendChild<T extends FakeEl>(child: T): T {
        child.parentElement = this;
        this.children.push(child);
        return child;
      }
      getAttribute(k: string): string | null { return this.attrs[k] ?? null; }
      hasAttribute(k: string): boolean { return k in this.attrs; }
      querySelectorAll(sel: string): FakeEl[] {
        const out: FakeEl[] = [];
        const walk = (n: FakeEl) => {
          for (const c of n.children) {
            if (sel === 'input[type="password"]' && c.tagName === 'INPUT' && (c.attrs.type ?? '').toLowerCase() === 'password') {
              out.push(c);
            }
            walk(c);
          }
        };
        walk(this);
        return out;
      }
    }
    class FakeInput extends FakeEl {
      type = 'password';
      name = '';
      id = '';
      placeholder = '';
      value = '';
      disabled = false;
      readOnly = false;
      hidden = false;
      maxLength = -1;
      form: FakeEl | null = null;
      constructor(attrs: Record<string, string> = {}) {
        super('INPUT', { type: 'password', ...attrs });
        this.name = attrs.name ?? '';
        this.id = attrs.id ?? '';
        this.placeholder = attrs.placeholder ?? '';
        this.value = attrs.value ?? '';
        order.push(this);
      }
      getBoundingClientRect() { return { width: 200, height: 36, left: 0, top: 0 }; }
      dispatchEvent() { return true; }
      compareDocumentPosition(other: FakeInput): number {
        const a = order.indexOf(this);
        const b = order.indexOf(other);
        if (a < b) return 4;
        if (a > b) return 2;
        return 0;
      }
    }
    return { FakeEl, FakeInput };
  }

  it('does not overwrite an old_password field (or preceding unlabeled password) before new_password', async () => {
    const { res, inputs } = await runInjectedFill(() => {
      const { FakeEl, FakeInput } = makeFakeDom();
      const form = new FakeEl('FORM');
      const oldPw = form.appendChild(new FakeInput({ name: 'old_password', id: 'old_pw', value: 'ExistingOld!' }));
      const newPw = form.appendChild(new FakeInput({ name: 'new_password', id: 'new_pw', autocomplete: 'new-password' }));
      oldPw.form = form;
      newPw.form = form;
      return { url: 'https://app.example.test/signup', active: newPw, inputs: [oldPw, newPw], FakeInput };
    });
    assert.deepEqual(res, { ok: true, fillCount: 1 });
    assert.equal(inputs[0]!.value, 'ExistingOld!');
    assert.equal(inputs[1]!.value, 'NewStrongPw-2027!@#');

    // Also prove an unlabeled password preceding active is never chosen by the single-candidate fallback.
    const resPrev = await runInjectedFill(() => {
      const { FakeEl, FakeInput } = makeFakeDom();
      const form = new FakeEl('FORM');
      const prevPw = form.appendChild(new FakeInput({ name: 'pw_a', id: 'pw_a', value: 'KeepMe!' }));
      const newPw = form.appendChild(new FakeInput({ name: 'new_password', id: 'new_pw', autocomplete: 'new-password' }));
      prevPw.form = form;
      newPw.form = form;
      return { url: 'https://app.example.test/signup', active: newPw, inputs: [prevPw, newPw], FakeInput };
    });
    assert.deepEqual(resPrev.res, { ok: true, fillCount: 1 });
    assert.equal(resPrev.inputs[0]!.value, 'KeepMe!');
    assert.equal(resPrev.inputs[1]!.value, 'NewStrongPw-2027!@#');
  });

  it('stops before BODY/HTML on form-less 2-col Login+Signup and never overwrites sibling login password', async () => {
    const { res, inputs } = await runInjectedFill(() => {
      const { FakeEl, FakeInput } = makeFakeDom();
      const body = new FakeEl('BODY');
      const cols = body.appendChild(new FakeEl('DIV'));
      const loginCol = cols.appendChild(new FakeEl('DIV'));
      const loginPw = loginCol.appendChild(new FakeInput({ name: 'login_pw', id: 'login_pw', value: 'LoginPass!' }));
      const signupCol = cols.appendChild(new FakeEl('DIV'));
      const signupWrap = signupCol.appendChild(new FakeEl('DIV'));
      const signupPw = signupWrap.appendChild(new FakeInput({ name: 'signup_pw', id: 'signup_pw', autocomplete: 'new-password' }));
      return { url: 'https://app.example.test/signup', active: signupPw, inputs: [loginPw, signupPw], FakeInput };
    });
    assert.deepEqual(res, { ok: true, fillCount: 1 });
    assert.equal(inputs[0]!.value, 'LoginPass!');
    assert.equal(inputs[1]!.value, 'NewStrongPw-2027!@#');
  });
});
