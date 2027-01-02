import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createAutoSaveHandler,
  type AutoSaveTargetCandidate,
} from '../src/background/autosave.js';
import {
  buildPromptStyles,
  classifySubmissionForm,
  createPromptUi,
  promptHeaderFor,
  promptStatusFor,
  promptTitleFor,
  savedOutcomeMessage,
} from '../src/content/autosave.js';
import type { FieldSnapshot } from '../src/content/field-policy.js';
import { randomBytes } from '../src/crypto/bytes.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import type { ExtPort, ExtSender, WebExtApi } from '../src/platform/ext.js';
import { LOCAL_INLINE_SETTINGS, LOCAL_SAVE_NEVER } from '../src/platform/storage-keys.js';
import { applyAutoSavePrefill, type SaveFormState } from '../src/popup/save-session.js';
import {
  AUTOSAVE_EDIT_TTL_MS,
  AUTOSAVE_PORT,
  SESSION_AUTOSAVE_PENDING,
  type AutoSaveChoice,
  type BgToAutoSaveMessage,
} from '../src/types/autosave.js';

function makeFakeUserKey(): UnwrappedUserKey {
  return { version: 2, rawKey: randomBytes(32) } as UnwrappedUserKey;
}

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
    emit(msg: unknown) {
      for (const cb of msgListeners) cb(msg);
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

function hasPendingEntry(session: Map<string, unknown>, attemptId: string): boolean {
  const map = session.get(SESSION_AUTOSAVE_PENDING) as Record<string, unknown> | undefined;
  return Boolean(map && attemptId in map);
}

function hasPrompt(sent: unknown[], attemptId: string): boolean {
  return sent.some(
    (m) =>
      (m as BgToAutoSaveMessage).t === 'prompt' &&
      (m as Extract<BgToAutoSaveMessage, { t: 'prompt' }>).attemptId === attemptId,
  );
}

function hasState(sent: unknown[]): boolean {
  return sent.some((m) => (m as BgToAutoSaveMessage).t === 'state');
}

function makeMockExt(
  initialTabUrls: Record<number, string> = {},
  initialLocal: Record<string, unknown> = {},
  opts?: { openPopupImpl?: () => Promise<void> },
) {
  const local = new Map<string, unknown>(Object.entries(initialLocal));
  const session = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number }>();
  const tabUrls = new Map<number, string>(
    Object.entries(initialTabUrls).map(([k, v]) => [Number(k), v]),
  );
  const removedListeners: Array<(tabId: number) => void> = [];
  let openPopupCalls = 0;
  const createdTabs: Array<{ url?: string; active?: boolean }> = [];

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
        async get(keys) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of session) out[k] = structuredClone(v);
            return out;
          }
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (session.has(k)) out[k] = structuredClone(session.get(k));
          }
          return out;
        },
        async set(items) {
          for (const [k, v] of Object.entries(items)) session.set(k, structuredClone(v));
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) session.delete(k);
        },
        async clear() {
          session.clear();
        },
      },
    },
    alarms: {
      async create(name, info) {
        alarms.set(name, info);
      },
      async clear(name) {
        return alarms.delete(name);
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
      onRemoved: { addListener() {} },
    },
    ...(opts?.openPopupImpl !== undefined
      ? {
          action: {
            async openPopup() {
              openPopupCalls++;
              await opts.openPopupImpl!();
            },
          },
        }
      : {
          action: {
            async openPopup() {
              openPopupCalls++;
            },
          },
        }),
    tabs: {
      async query() {
        return [];
      },
      async get(tabId) {
        return { id: tabId, url: tabUrls.get(tabId) };
      },
      async create(info) {
        createdTabs.push(info);
        return { id: 99, url: info.url };
      },
      onUpdated: { addListener() {} },
      onActivated: { addListener() {} },
      onRemoved: {
        addListener(cb) {
          removedListeners.push(cb);
        },
      },
    },
    runtime: {
      id: 'nk-ext-id',
      getURL: (p) => `chrome-extension://nk-ext-id/${p}`,
      async sendMessage() {
        return undefined as never;
      },
      onMessage: { addListener() {} },
    },
  };

  return {
    ext,
    local,
    session,
    alarms,
    createdTabs,
    getOpenPopupCalls: () => openPopupCalls,
  };
}

function makeField(partial: Partial<FieldSnapshot> & { inputType: string }, value: string) {
  const snapshot: FieldSnapshot = {
    tagName: 'input',
    inputType: partial.inputType,
    name: partial.name ?? '',
    id: partial.id ?? '',
    placeholder: partial.placeholder ?? '',
    ariaLabel: partial.ariaLabel ?? '',
    autocomplete: partial.autocomplete ?? '',
    formAutocomplete: partial.formAutocomplete ?? '',
    formRole: partial.formRole ?? '',
    disabled: partial.disabled ?? false,
    readOnly: partial.readOnly ?? false,
    hidden: partial.hidden ?? false,
    ariaHidden: partial.ariaHidden ?? false,
    inert: partial.inert ?? false,
    hasNkIgnore: partial.hasNkIgnore ?? false,
    hasBwIgnore: partial.hasBwIgnore ?? false,
    hasCaptchaWrapper: partial.hasCaptchaWrapper ?? false,
    hasPassword: partial.hasPassword ?? true,
    isLoginForm: partial.isLoginForm ?? true,
    isSignup: partial.isSignup ?? false,
    isPasswordChange: partial.isPasswordChange ?? false,
  };
  return { snapshot, value };
}

interface FakeEl {
  tagName: string;
  className: string;
  textContent: string;
  title: string;
  type: string;
  isConnected: boolean;
  parentElement: FakeEl | null;
  children: FakeEl[];
  attrs: Map<string, string>;
  listeners: Map<string, Array<(ev: unknown) => void>>;
  style: {
    props: Map<string, string>;
    setProperty(k: string, v: string): void;
  };
  shadow: FakeEl | null;
  setAttribute(k: string, v: string): void;
  getAttribute(k: string): string | null;
  removeAttribute(k: string): void;
  appendChild(child: FakeEl | { textContent: string }): FakeEl;
  remove(): void;
  addEventListener(type: string, cb: (ev: unknown) => void): void;
  dispatch(type: string, ev: Record<string, unknown>): void;
  attachShadow(init: { mode: string }): FakeEl;
  getBoundingClientRect(): DOMRect;
  checkVisibility(): boolean;
  querySelectorAll(cls: string): FakeEl[];
}

function installFakeDom() {
  const docListeners = new Map<string, Array<(ev: unknown) => void>>();
  let timerSeq = 1;
  const timers = new Map<number, { fn: () => void; ms: number }>();

  const makeEl = (tagName: string): FakeEl => {
    const el: FakeEl = {
      tagName: tagName.toUpperCase(),
      className: '',
      textContent: '',
      title: '',
      type: '',
      isConnected: true,
      parentElement: null,
      children: [],
      attrs: new Map(),
      listeners: new Map(),
      style: {
        props: new Map(),
        setProperty(k, v) {
          this.props.set(k, v);
        },
      },
      shadow: null,
      setAttribute(k, v) {
        this.attrs.set(k, v);
      },
      getAttribute(k) {
        return this.attrs.get(k) ?? null;
      },
      removeAttribute(k) {
        this.attrs.delete(k);
      },
      appendChild(child) {
        const node =
          'tagName' in child
            ? child
            : Object.assign(makeEl('#text'), { textContent: child.textContent });
        node.parentElement = this;
        node.isConnected = this.isConnected;
        this.children.push(node);
        return node;
      },
      remove() {
        this.isConnected = false;
        if (this.parentElement) {
          const i = this.parentElement.children.indexOf(this);
          if (i !== -1) this.parentElement.children.splice(i, 1);
          this.parentElement = null;
        }
      },
      addEventListener(type, cb) {
        const list = this.listeners.get(type) ?? [];
        list.push(cb);
        this.listeners.set(type, list);
      },
      dispatch(type, ev) {
        for (const cb of this.listeners.get(type) ?? []) cb(ev);
      },
      attachShadow(init) {
        assert.equal(init.mode, 'closed');
        const sr = makeEl('#shadow-root');
        sr.parentElement = null;
        sr.isConnected = true;
        this.shadow = sr;
        return sr;
      },
      getBoundingClientRect() {
        return { left: 900, top: 12, right: 1224, bottom: 200, width: 324, height: 188, x: 900, y: 12, toJSON() {} } as DOMRect;
      },
      checkVisibility() {
        return true;
      },
      querySelectorAll(cls: string) {
        const out: FakeEl[] = [];
        const walk = (n: FakeEl) => {
          if (n.className.split(/\s+/).includes(cls)) out.push(n);
          for (const c of n.children) walk(c);
        };
        walk(this);
        return out;
      },
    };
    return el;
  };

  const docEl = makeEl('html');
  const prevWin = (globalThis as Record<string, unknown>).window;
  const prevDoc = (globalThis as Record<string, unknown>).document;
  const prevMO = (globalThis as Record<string, unknown>).MutationObserver;
  const prevDateNow = Date.now;
  let fakeNow = 10_000;
  Date.now = () => fakeNow;

  const fakeWin = {
    innerWidth: 1280,
    innerHeight: 800,
    visualViewport: { width: 1280, height: 800, offsetLeft: 0, offsetTop: 0 },
    getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
    setTimeout(fn: () => void, ms: number) {
      const id = timerSeq++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout(id: number) {
      timers.delete(id);
    },
  };

  const fakeDoc = {
    documentElement: docEl,
    createElement: (tag: string) => makeEl(tag),
    createTextNode: (text: string) => ({ textContent: text }),
    addEventListener(type: string, cb: (ev: unknown) => void) {
      const list = docListeners.get(type) ?? [];
      list.push(cb);
      docListeners.set(type, list);
    },
    removeEventListener(type: string, cb: (ev: unknown) => void) {
      const list = docListeners.get(type) ?? [];
      const i = list.indexOf(cb);
      if (i !== -1) list.splice(i, 1);
      docListeners.set(type, list);
    },
    elementsFromPoint() {
      return [docEl.children[0]].filter(Boolean);
    },
  };

  class FakeMutationObserver {
    observe() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
  }

  (globalThis as Record<string, unknown>).window = fakeWin;
  (globalThis as Record<string, unknown>).document = fakeDoc;
  (globalThis as Record<string, unknown>).MutationObserver = FakeMutationObserver;

  return {
    docEl,
    timers,
    runTimers(maxMs: number) {
      fakeNow += maxMs;
      for (const [id, t] of [...timers]) {
        if (t.ms <= maxMs) {
          timers.delete(id);
          t.fn();
        }
      }
    },
    fireTimerEarly(elapsedMs: number, scheduledMs: number) {
      fakeNow += elapsedMs;
      for (const [id, t] of [...timers]) {
        if (t.ms === scheduledMs) {
          timers.delete(id);
          t.fn();
        }
      }
    },
    emitKeydown(ev: Record<string, unknown>) {
      for (const cb of [...(docListeners.get('keydown') ?? [])]) {
        cb({ preventDefault() {}, stopPropagation() {}, ...ev });
      }
    },
    allText(node: FakeEl): string {
      return node.textContent + node.children.map((c) => this.allText(c)).join(' ');
    },
    restore() {
      Date.now = prevDateNow;
      (globalThis as Record<string, unknown>).window = prevWin;
      (globalThis as Record<string, unknown>).document = prevDoc;
      (globalThis as Record<string, unknown>).MutationObserver = prevMO;
    },
  };
}

describe('v3 PR 1B compact stacked toast styles & no-echo copy', () => {
  it('uses 324px stacked flex column, wrap safety, and --nk-bg contrast on --nk-good', () => {
    const css = buildPromptStyles();
    assert.match(css, /:host,\s*\*:not\(style\),\s*\*::before,\s*\*::after\s*\{/);
    assert.match(css, /style\s*\{\s*display:\s*none\s*!important;\s*\}/);
    assert.doesNotMatch(css, /:host,\s*\*,\s*\*::before/);
    assert.match(css, /display:\s*flex;\s*flex-direction:\s*column;/);
    assert.match(css, /width:\s*324px;/);
    assert.match(css, /max-width:\s*calc\(100vw - 16px\);/);
    assert.match(css, /white-space:\s*normal;/);
    assert.match(css, /--nk-good:/);
    assert.match(css, /--nk-bg:/);
    const dotBlock = css.match(/\.nk-saved-dot\s*\{[^}]*\}/)?.[0] ?? '';
    assert.match(dotBlock, /background:\s*var\(--nk-good\)/);
    assert.match(dotBlock, /color:\s*var\(--nk-bg\)/);
    assert.doesNotMatch(dotBlock, /#fff/i);
    assert.match(css, /@media\s*\(prefers-color-scheme:\s*dark\)/);
  });

  it('keeps prompt copy generic with zero username or password echo', () => {
    assert.equal(promptHeaderFor('save'), 'Save login to notchkey?');
    assert.equal(promptHeaderFor('update'), 'Update saved password?');
    assert.equal(promptStatusFor('save'), 'Login captured');
    assert.equal(promptStatusFor('update'), 'Password update captured');
    assert.equal(promptTitleFor('save', 'northstar.example'), 'Save password for northstar.example?');
    assert.equal(savedOutcomeMessage('saved'), 'Saved');
  });
});

describe('v3 PR 1B stacked toast DOM behavior', () => {
  it('stacks multiple toasts without overlap, enforces dwell/inert, omits empty folder slot, and handles Escape/Edit/Never', () => {
    const dom = installFakeDom();
    const choices: Array<{ attemptId: string; choice: AutoSaveChoice }> = [];
    const ui = createPromptUi((attemptId, choice) => choices.push({ attemptId, choice }));

    try {
      ui.showPrompt('a-1', 'save', 'one.example');
      ui.showPrompt('a-2', 'update', 'two.example', 'Work');
      // Duplicate attemptId replaces rather than adding a 3rd card.
      ui.showPrompt('a-1', 'save', 'one.example');

      assert.equal(dom.docEl.children.length, 1);
      const host = dom.docEl.children[0]!;
      assert.equal(host.style.props.get('position'), 'fixed');
      assert.equal(host.style.props.get('top'), '12px');
      assert.equal(host.style.props.get('right'), '12px');

      const stack = host.shadow!.querySelectorAll('nk-stack')[0]!;
      assert.equal(stack.getAttribute('role'), 'region');
      assert.equal(stack.getAttribute('aria-live'), 'polite');

      const cards = stack.querySelectorAll('nk-card');
      assert.equal(cards.length, 2);
      // Replacing a-1 moves it to the end: cards[0] = a-2 (Work), cards[1] = a-1 (no folder).
      assert.equal(cards[0]!.getAttribute('role'), 'group');
      assert.equal(cards[0]!.getAttribute('data-dwell'), '1');
      assert.equal(cards[0]!.getAttribute('inert'), '');

      // Folder slot only rendered on card a-2 (which received folderName 'Work').
      assert.equal(cards[0]!.querySelectorAll('nk-folder').length, 1);
      assert.match(dom.allText(cards[0]!), /Work/);
      assert.equal(cards[1]!.querySelectorAll('nk-folder').length, 0);

      // Dwell unlocks buttons after 300ms.
      dom.runTimers(500);
      assert.equal(cards[0]!.getAttribute('data-dwell'), null);
      assert.equal(cards[0]!.getAttribute('inert'), null);

      // Untrusted Escape is ignored.
      dom.emitKeydown({ isTrusted: false, key: 'Escape' });
      assert.equal(choices.length, 0);

      // Trusted Escape dismisses topmost prompt (a-1 after replace moved it to the end).
      dom.emitKeydown({ isTrusted: true, key: 'Escape' });
      assert.deepEqual(choices, [{ attemptId: 'a-1', choice: 'dismiss' }]);
      assert.equal(stack.querySelectorAll('nk-card').length, 1);

      // Saved confirmation coexists inside the same stack.
      ui.showSaved('saved', 'a-1');
      assert.equal(stack.querySelectorAll('nk-toast').length, 1);
      assert.equal(stack.querySelectorAll('nk-toast')[0]!.getAttribute('role'), 'status');
      assert.equal(stack.querySelectorAll('nk-toast')[0]!.querySelectorAll('nk-saved-dot').length, 1);

      // Saved toast auto-removes after 2600ms while remaining prompt stays.
      dom.runTimers(2700);
      assert.equal(stack.querySelectorAll('nk-toast').length, 0);
      assert.equal(stack.querySelectorAll('nk-card').length, 1);

      // Clicking Edit on remaining prompt (a-2) sends only attemptId + 'edit'.
      const btns = cards[0]!.querySelectorAll('nk-btn');
      const editBtn = btns.find((b) => b.textContent === 'Edit')!;
      assert.ok(editBtn);
      assert.doesNotMatch(dom.allText(cards[0]!), /@|secret|password123/i);
      assert.equal(btns[0]!.textContent, 'Update');
      const links = cards[0]!.querySelectorAll('nk-link');
      assert.equal(links[0]!.textContent, 'Never for this site');
      assert.equal(links[1]!.textContent, 'Not now');
      editBtn.dispatch('click', {
        isTrusted: true,
        clientX: 1000,
        clientY: 80,
        button: 0,
        detail: 1,
        preventDefault() {},
        stopPropagation() {},
      });
      assert.deepEqual(choices, [
        { attemptId: 'a-1', choice: 'dismiss' },
        { attemptId: 'a-2', choice: 'edit' },
      ]);
    } finally {
      ui.hide();
      dom.restore();
    }
  });

  it('reschedules dwell unlock when setTimeout(300) fires early at 299ms and cancels on hide', () => {
    const dom = installFakeDom();
    const ui = createPromptUi(() => {});
    try {
      ui.showPrompt('a-early', 'save', 'one.example');
      const host = dom.docEl.children[0]!;
      const card = host.shadow!.querySelectorAll('nk-card')[0]!;
      assert.equal(card.getAttribute('data-dwell'), '1');
      assert.equal(card.getAttribute('inert'), '');

      // Simulate setTimeout(300) firing 1ms early at 299ms.
      dom.fireTimerEarly(299, 300);
      assert.equal(card.getAttribute('data-dwell'), '1', 'must keep 300ms guard active at 299ms');
      assert.equal(card.getAttribute('inert'), '');
      assert.equal(
        [...dom.timers.values()].some((t) => t.ms === 1),
        true,
        'must reschedule unlock for remaining 1ms instead of staying permanently inert',
      );

      // Advancing remaining 1ms unlocks the card cleanly.
      dom.runTimers(1);
      assert.equal(card.getAttribute('data-dwell'), null);
      assert.equal(card.getAttribute('inert'), null);

      // Removing a card cancels any rescheduled early dwell timer cleanly.
      ui.showPrompt('a-cancel', 'save', 'two.example');
      dom.fireTimerEarly(299, 300);
      assert.equal(dom.timers.size > 0, true);
      ui.hide();
      assert.equal(dom.timers.size, 0);
    } finally {
      ui.hide();
      dom.restore();
    }
  });
});

describe('v3 PR 1B Edit handoff & B1/B11 suppression', () => {
  it('supports single-use Edit handoff, falls back to popup tab, and refuses locked/expired drafts', async () => {
    let nowMs = 1_000;
    const userKey = makeFakeUserKey();
    let unlocked = true;
    const mock = makeMockExt(
      { 1: 'https://northstar.example/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
      {
        openPopupImpl: async () => {
          throw new Error('openPopup unsupported');
        },
      },
    );
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      isUnlocked: async () => unlocked,
      getSession: async () => (unlocked ? { userKey, binding, stamp: 's1' } : null),
      listTargetCandidates: async () => [],
      saveCreate: async () => ({ kind: 'saved', id: 'new-1', copy: 'ok' }),
      saveUpdate: async () => ({ kind: 'saved', id: 'old-1', copy: 'ok' }),
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://northstar.example/login',
      origin: 'https://northstar.example',
      tab: { id: 1, url: 'https://northstar.example/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'd1',
      origin: 'https://northstar.example',
      url: 'https://northstar.example/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasState(p.sent), 'd1 hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-edit',
      docId: 'd1',
      origin: 'https://northstar.example',
      url: 'https://northstar.example/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@northstar.example',
      password: 'VerySecretPassword!99',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-edit'), 'att-edit pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-edit',
      docId: 'd1',
      url: 'https://northstar.example/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-edit'), 'att-edit prompt');

    // Prompt sent to content script contains zero secrets.
    const promptMsg = p.sent.find((m) => (m as BgToAutoSaveMessage).t === 'prompt');
    assert.deepEqual(promptMsg, {
      t: 'prompt',
      attemptId: 'att-edit',
      kind: 'save',
      host: 'northstar.example',
    });
    assert.doesNotMatch(JSON.stringify(promptMsg), /mira@northstar\.example|VerySecretPassword/);

    // Clicking Edit keeps encrypted draft and falls back to popup.html tab.
    p.emit({ t: 'choice', attemptId: 'att-edit', choice: 'edit' });
    await waitFor(() => mock.createdTabs.length === 1, 'att-edit popup tab fallback');
    assert.equal(mock.getOpenPopupCalls(), 1);
    assert.deepEqual(mock.createdTabs, [{ url: 'chrome-extension://nk-ext-id/popup.html' }]);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), true);

    // Trusted popup consumes once and receives prefill.
    const consumed = await handler.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.equal(consumed.ok, true);
    assert.ok('edit' in consumed && consumed.edit);
    assert.deepEqual(consumed.edit, {
      attemptId: 'att-edit',
      kind: 'save',
      itemId: null,
      host: 'northstar.example',
      origin: 'https://northstar.example',
      name: 'northstar.example',
      username: 'mira@northstar.example',
      password: 'VerySecretPassword!99',
      actionHint: 'login',
    });
    // Single-use: session draft wiped and second consume returns null.
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    const second = await handler.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.deepEqual(second, { ok: true, edit: null });

    // applyAutoSavePrefill populates SaveFormState cleanly with pwTouched=true and uriRows.
    const baseState: SaveFormState = {
      form: 'new',
      id: null,
      baseRev: null,
      rev: 0,
      base0: '',
      host: 'northstar.example',
      base: { name: '', user: '', pw: '', notes: '', uris: [''] },
      v: { name: '', user: '', pw: '', notes: '', uris: [''] },
      uriRows: [{ was: null, uri: '' }],
      baseUris: [],
      baseHasPw: false,
      pwTouched: false,
      reprompt: false,
      keep: '',
      phase: 'edit',
      why: null,
      lead: null,
      gen: false,
      open: true,
      reveal: false,
      copied: false,
      noName: false,
      asking: false,
      slow: false,
      sentAt: 0,
      checkAfter: 0,
      theirs: null,
      updated: [],
      showO: false,
      conflictRev: null,
      autoCheckPending: false,
      dirtyAtOpen: false,
    };
    const filled = applyAutoSavePrefill(baseState, consumed.edit);
    assert.equal(filled.v.name, 'northstar.example');
    assert.equal(filled.v.user, 'mira@northstar.example');
    assert.equal(filled.v.pw, 'VerySecretPassword!99');
    assert.deepEqual(filled.v.uris, ['https://northstar.example/']);
    assert.deepEqual(filled.uriRows, [{ was: null, uri: 'https://northstar.example/' }]);
    assert.equal(filled.pwTouched, true);

    // Expired Edit refusal.
    nowMs = 10_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-exp',
      docId: 'd1',
      origin: 'https://northstar.example',
      url: 'https://northstar.example/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@northstar.example',
      password: 'AnotherSecretPassword!1',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-exp'), 'att-exp pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-exp',
      docId: 'd1',
      url: 'https://northstar.example/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-exp'), 'att-exp prompt');
    p.emit({ t: 'choice', attemptId: 'att-exp', choice: 'edit' });
    await waitFor(() => mock.createdTabs.length === 2, 'att-exp edit handoff');
    nowMs += AUTOSAVE_EDIT_TTL_MS + 1;
    const expRes = await handler.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.deepEqual(expRes, { ok: false, error: 'expired' });

    // Locked vault clears pendingEdit and refuses Edit handoff.
    nowMs = 100_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-lock',
      docId: 'd1',
      origin: 'https://northstar.example',
      url: 'https://northstar.example/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@northstar.example',
      password: 'LockedSecretPassword!1',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-lock'), 'att-lock pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-lock',
      docId: 'd1',
      url: 'https://northstar.example/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-lock'), 'att-lock prompt');
    p.emit({ t: 'choice', attemptId: 'att-lock', choice: 'edit' });
    await waitFor(() => mock.createdTabs.length === 3, 'att-lock edit handoff');
    unlocked = false;
    await handler.notifyStateChanged();
    const lockRes = await handler.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.deepEqual(lockRes, { ok: true, edit: null });
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
  });

  it('suppresses unchanged exact-host credentials and duplicate active prompts, and passes folderName only when present', async () => {
    let nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const mock = makeMockExt(
      { 2: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const candidates: AutoSaveTargetCandidate[] = [
      {
        id: 'item-1',
        username: 'mira@example.test',
        revisionDate: '2026-12-31T00:00:00.000Z',
        isShared: false,
        deleted: false,
        viewPassword: true,
        reprompt: false,
        folderName: 'Work',
      },
    ];
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      isUnlocked: async () => true,
      getSession: async () => ({ userKey, binding, stamp: 's1' }),
      listTargetCandidates: async () => candidates,
      matchesItemPassword: async (itemId, pw) => itemId === 'item-1' && pw === 'ExistingPw!1',
      saveCreate: async () => ({ kind: 'saved', id: 'new-1', copy: 'ok' }),
      saveUpdate: async () => ({ kind: 'saved', id: 'item-1', copy: 'ok' }),
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 2, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'd2',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasState(p.sent), 'd2 hello state');

    // 1. Unchanged password matching saved item -> suppressed (no prompt).
    p.emit({
      t: 'attempt',
      attemptId: 'att-same',
      docId: 'd2',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'ExistingPw!1',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-same'), 'att-same pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-same',
      docId: 'd2',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => !hasPendingEntry(mock.session, 'att-same'), 'att-same suppression');
    assert.equal(p.sent.filter((m) => (m as BgToAutoSaveMessage).t === 'prompt').length, 0);

    // 2. Changed password -> update prompt includes optional folderName.
    nowMs = 10_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-chg-1',
      docId: 'd2',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'NewChangedPw!2',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-chg-1'), 'att-chg-1 pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-chg-1',
      docId: 'd2',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-chg-1'), 'att-chg-1 prompt');
    const prompts1 = p.sent.filter((m) => (m as BgToAutoSaveMessage).t === 'prompt');
    assert.deepEqual(prompts1, [
      {
        t: 'prompt',
        attemptId: 'att-chg-1',
        kind: 'update',
        host: 'app.example.test',
        folderName: 'Work',
      },
    ]);

    // 3. Duplicate active update prompt for same item -> suppressed.
    nowMs = 20_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-chg-2',
      docId: 'd2',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'NewChangedPw!3',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-chg-2'), 'att-chg-2 pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-chg-2',
      docId: 'd2',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => !hasPendingEntry(mock.session, 'att-chg-2'), 'att-chg-2 duplicate suppression');
    assert.equal(p.sent.filter((m) => (m as BgToAutoSaveMessage).t === 'prompt').length, 1);

    // 4. Never for this site suppresses future prompts.
    p.emit({ t: 'choice', attemptId: 'att-chg-1', choice: 'never' });
    await waitFor(
      () => Array.isArray(mock.local.get(LOCAL_SAVE_NEVER)) && (mock.local.get(LOCAL_SAVE_NEVER) as string[]).includes('app.example.test'),
      'att-chg-1 saveNever persisted',
    );
    assert.deepEqual(mock.local.get(LOCAL_SAVE_NEVER), ['app.example.test']);
  });

  it('suppresses non-login forms with no password field', () => {
    const res = classifySubmissionForm(
      [makeField({ inputType: 'text', name: 'q' }, 'search query')],
      { formMethod: 'post' },
    );
    assert.deepEqual(res, { ok: false, reason: 'no_password' });
  });
});
