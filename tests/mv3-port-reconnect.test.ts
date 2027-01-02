import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import vm from 'node:vm';
import * as esbuild from 'esbuild';
import { AUTOSAVE_PORT } from '../src/types/autosave.js';
import { INLINE_PORT } from '../src/types/inline.js';

const INLINE_GUARD = 'notchkey.inline.dark';
const AUTOSAVE_GUARD = 'notchkey.autosave.dark';

function bundleScript(relPath: string): string {
  const res = esbuild.buildSync({
    entryPoints: [path.resolve(process.cwd(), relPath)],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    write: false,
  });
  const out = res.outputFiles[0];
  if (!out) throw new Error(`Failed to bundle ${relPath}`);
  return out.text;
}

const INLINE_BUNDLE = bundleScript('src/content/inline.ts');
const AUTOSAVE_BUNDLE = bundleScript('src/content/autosave.ts');

interface TrackedPort {
  name: string;
  sent: Array<Record<string, unknown>>;
  disconnected: boolean;
  emitMessage(msg: unknown): void;
  fireDisconnect(): void;
}

type EvListener = (ev: Record<string, unknown>) => void;

class FakeNode {
  tagName = '';
  nodeType = 1;
  parentElement: FakeElement | null = null;
  parentNode: FakeNode | null = null;
  children: FakeElement[] = [];
  childNodes: FakeNode[] = [];
  textContent = '';

  get isConnected(): boolean {
    if (this.tagName === 'HTML' || this.tagName === 'BODY') return true;
    return this.parentNode instanceof FakeNode ? this.parentNode.isConnected : false;
  }

  appendChild<T extends FakeNode>(child: T): T {
    child.parentNode = this;
    if (child instanceof FakeElement) {
      child.parentElement = this instanceof FakeElement ? this : null;
      this.children.push(child);
    }
    this.childNodes.push(child);
    return child;
  }

  remove(): void {
    const p = this.parentNode;
    if (!p) return;
    p.childNodes = p.childNodes.filter((n) => n !== this);
    if (this instanceof FakeElement) {
      p.children = p.children.filter((n) => n !== this);
    }
    this.parentNode = null;
    this.parentElement = null;
  }

  replaceChildren(...nodes: FakeNode[]): void {
    for (const c of [...this.childNodes]) c.remove();
    for (const n of nodes) this.appendChild(n);
  }
}

class FakeText extends FakeNode {
  override nodeType = 3;
  constructor(text: string) {
    super();
    this.textContent = text;
  }
}

class FakeElement extends FakeNode {
  id = '';
  className = '';
  attrs = new Map<string, string>();
  listeners = new Map<string, EvListener[]>();
  shadowMode: 'closed' | 'open' | null = null;
  shadowHostRoot: FakeShadowRoot | null = null;
  style: Record<string, string> = {
    display: 'block',
    visibility: 'visible',
    opacity: '1',
    pointerEvents: 'auto',
    setProperty(this: Record<string, string>, k: string, v: string) {
      this[k] = v;
    },
    getPropertyValue(this: Record<string, string>, k: string) {
      return this[k] ?? '';
    },
  } as unknown as Record<string, string>;

  constructor(tag: string, attrs: Record<string, string> = {}) {
    super();
    this.tagName = tag.toUpperCase();
    for (const [k, v] of Object.entries(attrs)) {
      this.setAttribute(k, v);
    }
  }

  getAttribute(k: string): string | null {
    return this.attrs.get(k.toLowerCase()) ?? null;
  }

  hasAttribute(k: string): boolean {
    return this.attrs.has(k.toLowerCase());
  }

  setAttribute(k: string, v: string): void {
    const key = k.toLowerCase();
    this.attrs.set(key, String(v));
    if (key === 'id') this.id = String(v);
    if (key === 'class') this.className = String(v);
  }

  removeAttribute(k: string): void {
    this.attrs.delete(k.toLowerCase());
  }

  attachShadow(init: { mode: 'closed' | 'open' }): FakeShadowRoot {
    if (init.mode !== 'closed') {
      throw new Error(`Expected closed Shadow DOM, got ${init.mode}`);
    }
    this.shadowMode = init.mode;
    const root = new FakeShadowRoot(this);
    this.shadowHostRoot = root;
    return root;
  }

  getBoundingClientRect() {
    const num = (v: string | undefined, fallback: number): number => {
      const n = v ? Number.parseFloat(v) : Number.NaN;
      return Number.isFinite(n) ? n : fallback;
    };
    const isInput = this.tagName === 'INPUT';
    const left = num(this.style.left, 100);
    const top = num(this.style.top, 100);
    const width = num(this.style.width, isInput ? 220 : 260);
    const height = num(this.style.height, isInput ? 36 : 80);
    return { top, left, right: left + width, bottom: top + height, width, height, x: left, y: top };
  }

  getClientRects() {
    return [this.getBoundingClientRect()];
  }

  matches(selector: string): boolean {
    const parts = selector.split(',').map((s) => s.trim().toLowerCase());
    return parts.some((p) => matchesSimpleSelector(this, p));
  }

  getRootNode(): FakeNode {
    let cur: FakeNode = this;
    while (cur.parentNode) cur = cur.parentNode;
    return cur;
  }

  closest(selector: string): FakeElement | null {
    const parts = selector.split(',').map((s) => s.trim().toLowerCase());
    let cur: FakeElement | null = this;
    while (cur) {
      for (const p of parts) {
        if (matchesSimpleSelector(cur, p)) return cur;
      }
      cur = cur.parentElement;
    }
    return null;
  }

  querySelectorAll(selector: string): FakeElement[] {
    const parts = selector.split(',').map((s) => s.trim().toLowerCase());
    const out: FakeElement[] = [];
    const walk = (node: FakeElement): void => {
      for (const child of node.children) {
        if (parts.some((p) => matchesSimpleSelector(child, p))) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector: string): FakeElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  addEventListener(type: string, cb: EvListener): void {
    const list = this.listeners.get(type) ?? [];
    list.push(cb);
    this.listeners.set(type, list);
  }

  removeEventListener(type: string, cb: EvListener): void {
    const list = this.listeners.get(type);
    if (!list) return;
    this.listeners.set(
      type,
      list.filter((fn) => fn !== cb),
    );
  }

  contains(other: FakeNode | null): boolean {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  focus(): void {}
}

class FakeShadowRoot extends FakeNode {
  host: FakeElement;
  constructor(host: FakeElement) {
    super();
    this.host = host;
  }
  get activeElement(): FakeElement | null {
    return null;
  }
}

class FakeFormElement extends FakeElement {
  constructor(attrs: Record<string, string> = {}) {
    super('form', attrs);
  }
  get elements(): FakeElement[] {
    return this.querySelectorAll('input, button, select, textarea');
  }
}

class FakeInputElement extends FakeElement {
  value = '';
  disabled = false;
  readOnly = false;
  form: FakeFormElement | null = null;

  constructor(attrs: Record<string, string> = {}, value = '') {
    super('input', attrs);
    this.value = value;
  }

  get type(): string {
    return this.getAttribute('type') ?? 'text';
  }

  set type(v: string) {
    this.setAttribute('type', v);
  }

  get name(): string {
    return this.getAttribute('name') ?? '';
  }

  get autocomplete(): string {
    return this.getAttribute('autocomplete') ?? '';
  }

  get placeholder(): string {
    return this.getAttribute('placeholder') ?? '';
  }

  override closest(selector: string): FakeElement | null {
    return super.closest(selector);
  }
}

class FakeButtonElement extends FakeElement {
  constructor(attrs: Record<string, string> = {}, text = '') {
    super('button', attrs);
    this.textContent = text;
  }
  get type(): string {
    return this.getAttribute('type') ?? 'submit';
  }
}

function matchesSimpleSelector(el: FakeElement, sel: string): boolean {
  if (!sel) return false;
  if (sel === el.tagName.toLowerCase()) return true;
  if (sel === '[inert]') return el.hasAttribute('inert');
  if (sel === '[aria-hidden="true"]') return el.getAttribute('aria-hidden') === 'true';
  if (sel.startsWith('[') && sel.endsWith(']') && !sel.includes('=')) {
    return el.hasAttribute(sel.slice(1, -1));
  }
  const tagAttr = sel.match(/^([a-z]+)\[([a-z-]+)="([^"]+)"\]$/i);
  if (tagAttr) {
    return el.tagName.toLowerCase() === tagAttr[1]!.toLowerCase() && (el.getAttribute(tagAttr[2]!) ?? '').toLowerCase() === tagAttr[3]!.toLowerCase();
  }
  const attrOnly = sel.match(/^\[([a-z-]+)="([^"]+)"\]$/i);
  if (attrOnly) {
    return (el.getAttribute(attrOnly[1]!) ?? '').toLowerCase() === attrOnly[2]!.toLowerCase();
  }
  return false;
}

function createHarness(opts: { url?: string; origin?: string } = {}) {
  const origin = opts.origin ?? 'https://example.test';
  const url = opts.url ?? `${origin}/login`;

  const winListeners = new Map<string, EvListener[]>();
  const docListeners = new Map<string, EvListener[]>();
  const runtimeMsgListeners: Array<(...args: unknown[]) => unknown> = [];
  const ports: TrackedPort[] = [];
  const pendingIdle: Array<() => void> = [];
  let nextTimerId = 1;
  let connectError: Error | null = null;
  let connectAttempts = 0;

  const docEl = new FakeElement('html');
  const body = new FakeElement('body');
  docEl.appendChild(body);

  const form = new FakeFormElement({ method: 'post', action: '/login' });
  const userInput = new FakeInputElement(
    { type: 'text', name: 'username', id: 'username', autocomplete: 'username' },
    'alice@example.test',
  );
  const passInput = new FakeInputElement(
    { type: 'password', name: 'password', id: 'password', autocomplete: 'current-password' },
    'correct-horse-battery',
  );
  const submitBtn = new FakeButtonElement({ type: 'submit' }, 'Sign in');
  userInput.form = form;
  passInput.form = form;
  form.appendChild(userInput);
  form.appendChild(passInput);
  form.appendChild(submitBtn);
  body.appendChild(form);

  let activeEl: FakeElement | null = null;
  let docHidden = false;

  const addL = (map: Map<string, EvListener[]>, type: string, cb: EvListener) => {
    const list = map.get(type) ?? [];
    list.push(cb);
    map.set(type, list);
  };
  const remL = (map: Map<string, EvListener[]>, type: string, cb: EvListener) => {
    const list = map.get(type);
    if (!list) return;
    map.set(
      type,
      list.filter((fn) => fn !== cb),
    );
  };
  const emitL = (map: Map<string, EvListener[]>, type: string, ev: Record<string, unknown> = {}) => {
    for (const cb of [...(map.get(type) ?? [])]) cb(ev);
  };

  const doc = {
    documentElement: docEl,
    body,
    get hidden() {
      return docHidden;
    },
    set hidden(v: boolean) {
      docHidden = v;
    },
    get activeElement() {
      return activeEl;
    },
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
    createTextNode: (text: string) => new FakeText(text),
    querySelectorAll: (sel: string) => body.querySelectorAll(sel),
    querySelector: (sel: string) => body.querySelector(sel),
    elementFromPoint: () => activeEl ?? userInput,
    addEventListener: (type: string, cb: EvListener) => addL(docListeners, type, cb),
    removeEventListener: (type: string, cb: EvListener) => remL(docListeners, type, cb),
  };

  const runtime: {
    id?: string;
    lastError?: { message: string };
    connect(info: { name: string }): unknown;
    onMessage: {
      addListener(cb: (...args: unknown[]) => unknown): void;
      removeListener(cb: (...args: unknown[]) => unknown): void;
    };
  } = {
    id: 'ext-test-id',
    connect(info: { name: string }) {
      connectAttempts++;
      if (connectError) throw connectError;
      const msgListeners: Array<(msg: unknown) => void> = [];
      const discListeners: Array<() => void> = [];
      const tracked: TrackedPort = {
        name: info.name,
        sent: [],
        disconnected: false,
        emitMessage(msg: unknown) {
          for (const cb of [...msgListeners]) cb(msg);
        },
        fireDisconnect() {
          if (tracked.disconnected) return;
          tracked.disconnected = true;
          for (const cb of [...discListeners]) cb();
        },
      };
      ports.push(tracked);
      return {
        name: info.name,
        postMessage(msg: unknown) {
          if (tracked.disconnected) throw new Error('Attempting to use a disconnected port object');
          tracked.sent.push(msg as Record<string, unknown>);
        },
        disconnect() {
          tracked.fireDisconnect();
        },
        onMessage: { addListener: (cb: (msg: unknown) => void) => msgListeners.push(cb) },
        onDisconnect: { addListener: (cb: () => void) => discListeners.push(cb) },
      };
    },
    onMessage: {
      addListener: (cb) => runtimeMsgListeners.push(cb),
      removeListener: (cb) => {
        const idx = runtimeMsgListeners.indexOf(cb);
        if (idx >= 0) runtimeMsgListeners.splice(idx, 1);
      },
    },
  };

  const timers = new Map<number, { cb: () => void; delayMs: number }>();
  const globalObj: Record<string, unknown> = {
    chrome: { runtime },
    document: doc,
    location: { origin, href: url },
    innerWidth: 1280,
    innerHeight: 800,
    scrollX: 0,
    scrollY: 0,
    visualViewport: {
      width: 1280,
      height: 800,
      offsetLeft: 0,
      offsetTop: 0,
      addEventListener() {},
      removeEventListener() {},
    },
    Element: FakeElement,
    HTMLElement: FakeElement,
    HTMLInputElement: FakeInputElement,
    HTMLFormElement: FakeFormElement,
    HTMLButtonElement: FakeButtonElement,
    HTMLSelectElement: class FakeSelectElement extends FakeElement {},
    Node: FakeNode,
    ShadowRoot: FakeShadowRoot,
    MutationObserver: class FakeMutationObserver {
      observe() {}
      disconnect() {}
      takeRecords() {
        return [];
      }
    },
    getComputedStyle: (el: FakeElement) => ({
      display: el.style.display || 'block',
      visibility: el.style.visibility || 'visible',
      opacity: el.style.opacity || '1',
      filter: 'none',
      pointerEvents: el.style.pointerEvents || 'auto',
      position: 'static',
      overflow: 'visible',
      overflowX: 'visible',
      overflowY: 'visible',
      transform: 'none',
      clipPath: 'none',
      borderRadius: '0px',
    }),
    requestIdleCallback: (cb: () => void) => {
      pendingIdle.push(cb);
      return pendingIdle.length;
    },
    setTimeout: (cb: () => void, delayMs = 0) => {
      const id = nextTimerId++;
      timers.set(id, { cb, delayMs });
      return id;
    },
    clearTimeout: (id: number) => {
      timers.delete(id);
    },
    setInterval: (cb: () => void, delayMs = 0) => {
      const id = nextTimerId++;
      timers.set(id, { cb, delayMs });
      return id;
    },
    clearInterval: (id: number) => {
      timers.delete(id);
    },
    addEventListener: (type: string, cb: EvListener) => addL(winListeners, type, cb),
    removeEventListener: (type: string, cb: EvListener) => remL(winListeners, type, cb),
    crypto,
    URL,
    Date,
    Map,
    Set,
    WeakMap,
    Array,
    Object,
    Math,
    Number,
    String,
    Boolean,
    RegExp,
    Error,
    JSON,
    Promise,
  };
  globalObj.window = globalObj;
  globalObj.top = globalObj;

  const ctx = vm.createContext(globalObj);
  vm.runInContext('window = globalThis; top = globalThis;', ctx);

  const getGuard = (key: string): unknown =>
    vm.runInContext(`globalThis[Symbol.for(${JSON.stringify(key)})]`, ctx);

  const inject = (code: string) => {
    vm.runInContext(code, ctx);
  };

  const flushIdle = () => {
    while (pendingIdle.length > 0) {
      const cb = pendingIdle.shift()!;
      cb();
    }
  };

  const fireTimeouts = (delayMs?: number): number => {
    const due = [...timers.entries()].filter(([, entry]) => delayMs === undefined || entry.delayMs === delayMs);
    for (const [id, entry] of due) {
      if (!timers.has(id)) continue;
      timers.delete(id);
      entry.cb();
    }
    return due.length;
  };

  const getOverlayHosts = (): FakeElement[] =>
    docEl.children.filter((c) => c !== body && c.shadowMode === 'closed');

  const docListenerCount = (type: string) => (docListeners.get(type) ?? []).length;

  return {
    globalObj,
    getGuard,
    runtime,
    ports,
    form,
    userInput,
    passInput,
    submitBtn,
    doc,
    getConnectAttempts: () => connectAttempts,
    setConnectError: (err: Error | null) => {
      connectError = err;
    },
    inject,
    flushIdle,
    fireTimeouts,
    getOverlayHosts,
    docListenerCount,
    focusInput: (el: FakeInputElement, opts?: { trustedClick?: boolean }) => {
      if (opts?.trustedClick) {
        emitL(docListeners, 'pointerdown', {
          isTrusted: true,
          target: el,
          composedPath: () => [el],
        });
      }
      activeEl = el;
      emitL(docListeners, 'focusin', {
        isTrusted: true,
        target: el,
        composedPath: () => [el],
      });
      flushIdle();
    },
    submitForm: (target: FakeFormElement = form, isTrusted = true) => {
      emitL(docListeners, 'submit', { isTrusted, target });
    },
    firePageHide: (persisted = false) => {
      emitL(winListeners, 'pagehide', { persisted });
    },
  };
}

describe('MV3 port disconnect & reconnect replay', () => {
  it('inline: hides active menu on disconnect, lazily reconnects on focus with hello, and restores autofill menu', () => {
    const h = createHarness();
    h.inject(INLINE_BUNDLE);

    assert.equal(h.ports.length, 1);
    const p1 = h.ports[0]!;
    assert.equal(p1.name, INLINE_PORT);
    assert.equal(p1.sent[0]?.t, 'hello');
    const docId = p1.sent[0]?.docId;

    // Background replies unlocked & auto mode.
    p1.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });

    // User clicks/focuses username field -> field -> available -> openMenu -> menu shown.
    h.focusInput(h.userInput, { trustedClick: true });
    const fieldMsg1 = p1.sent.find((m) => m.t === 'field');
    assert.ok(fieldMsg1, 'expected initial field message');
    p1.emitMessage({ t: 'field', state: 'available' });
    const openMsg1 = p1.sent.find((m) => m.t === 'openMenu');
    assert.ok(openMsg1, 'expected initial openMenu message');
    p1.emitMessage({
      t: 'menu',
      requestId: openMsg1.requestId,
      items: [{ itemId: 'item-1', label: 'Example', usernameMasked: 'a***@example.test', strength: 3 }],
    });
    assert.ok(h.getOverlayHosts().length > 0, 'expected active inline menu host before disconnect');

    // Simulate MV3 service worker ~30s idle disconnect (extension context remains alive).
    p1.fireDisconnect();

    // Active menu must be wiped immediately and no eager reconnect before interaction.
    assert.equal(h.getOverlayHosts().length, 0, 'active inline menu must be hidden immediately on disconnect');
    assert.equal(h.ports.length, 1, 'must not eagerly reconnect before user interaction');

    // User focuses input again -> lazy reconnect + hello -> state -> field -> menu works again.
    h.focusInput(h.userInput, { trustedClick: true });
    assert.equal(h.ports.length, 2, 'inline must reconnect on user focus after MV3 disconnect');
    const p2 = h.ports[1]!;
    assert.equal(p2.name, INLINE_PORT);
    assert.equal(p2.sent[0]?.t, 'hello');
    assert.equal(p2.sent[0]?.docId, docId);

    p2.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    h.flushIdle();
    const fieldMsg2 = p2.sent.find((m) => m.t === 'field');
    assert.ok(fieldMsg2, 'expected field message after reconnect');
    p2.emitMessage({ t: 'field', state: 'available' });
    const openMsg2 = p2.sent.find((m) => m.t === 'openMenu');
    assert.ok(openMsg2, 'expected openMenu message after reconnect');
    p2.emitMessage({
      t: 'menu',
      requestId: openMsg2.requestId,
      items: [{ itemId: 'item-1', label: 'Example', usernameMasked: 'a***@example.test', strength: 3 }],
    });
    assert.ok(h.getOverlayHosts().length > 0, 'expected inline menu host restored after reconnect');
  });

  it('inline: re-applies updated locked state from background on reconnect', () => {
    const h = createHarness();
    h.inject(INLINE_BUNDLE);
    const p1 = h.ports[0]!;
    p1.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });

    p1.fireDisconnect();
    h.focusInput(h.userInput, { trustedClick: true });
    assert.equal(h.ports.length, 2);

    const p2 = h.ports[1]!;
    assert.equal(p2.sent[0]?.t, 'hello');
    p2.emitMessage({ t: 'state', enabled: true, paused: false, locked: true, openMode: 'auto' });
    h.flushIdle();

    assert.equal(p2.sent.some((m) => m.t === 'field'), false, 'must not send field while locked');
    assert.equal(h.getOverlayHosts().length, 0);
    assert.equal(h.docListenerCount('focusin'), 0);
  });

  it('inline: invalidated context (runtime.id cleared or connect throws) tears down, clears GUARD_KEY, zero retry loop, and allows re-injection', () => {
    // Case A: runtime.id undefined on disconnect.
    const hA = createHarness();
    hA.inject(INLINE_BUNDLE);
    const pA1 = hA.ports[0]!;
    pA1.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    hA.runtime.id = undefined;
    pA1.fireDisconnect();

    assert.equal(hA.getGuard(INLINE_GUARD), undefined, 'GUARD_KEY must be cleared on invalidated disconnect');
    assert.equal(hA.docListenerCount('focusin'), 0, 'listeners must be removed on full teardown');
    hA.focusInput(hA.userInput, { trustedClick: true });
    assert.equal(hA.getConnectAttempts(), 1, 'must not retry connecting after invalidated disconnect');

    // Fresh re-injection succeeds once runtime.id is restored.
    hA.runtime.id = 'ext-test-id';
    hA.inject(INLINE_BUNDLE);
    assert.equal(hA.ports.length, 2, 're-injection must succeed after GUARD_KEY is cleared');
    assert.equal(hA.ports[1]?.sent[0]?.t, 'hello');

    // Case B: runtime.connect throws on reconnect.
    const hB = createHarness();
    hB.inject(INLINE_BUNDLE);
    const pB1 = hB.ports[0]!;
    pB1.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    pB1.fireDisconnect();

    hB.setConnectError(new Error('Extension context invalidated.'));
    hB.focusInput(hB.userInput, { trustedClick: true });
    assert.equal(hB.getConnectAttempts(), 2, 'expected single failed reconnect attempt');
    assert.equal(hB.getGuard(INLINE_GUARD), undefined, 'GUARD_KEY must be cleared when connect throws');
    assert.equal(hB.docListenerCount('focusin'), 0, 'listeners must be removed when connect throws');

    // Further interaction must not loop.
    hB.focusInput(hB.userInput, { trustedClick: true });
    assert.equal(hB.getConnectAttempts(), 2, 'must not retry after connect threw');

    // Fresh re-injection succeeds after extension reload.
    hB.setConnectError(null);
    hB.inject(INLINE_BUNDLE);
    assert.equal(hB.ports.length, 2);
    assert.equal(hB.ports[1]?.sent[0]?.t, 'hello');
  });

  it('autosave: hides active toast on disconnect, lazily reconnects on login submit with hello, and sends attempt', () => {
    const h = createHarness();
    h.inject(AUTOSAVE_BUNDLE);

    assert.equal(h.ports.length, 1);
    const p1 = h.ports[0]!;
    assert.equal(p1.name, AUTOSAVE_PORT);
    assert.equal(p1.sent[0]?.t, 'hello');
    const docId = p1.sent[0]?.docId;

    p1.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    p1.emitMessage({ t: 'prompt', attemptId: 'att-1', kind: 'save', host: 'example.test' });
    assert.ok(h.getOverlayHosts().length > 0, 'expected active autosave prompt host before disconnect');

    // Simulate MV3 service worker ~30s idle disconnect.
    p1.fireDisconnect();
    assert.equal(h.getOverlayHosts().length, 0, 'active autosave toast must be hidden immediately on disconnect');
    assert.equal(h.ports.length, 1, 'must not eagerly reconnect before user interaction');

    // User submits login -> reconnects + hello -> state -> attempt sent -> prompt renders again.
    h.submitForm(h.form, true);
    assert.equal(h.ports.length, 2, 'autosave must reconnect on login submit after MV3 disconnect');
    const p2 = h.ports[1]!;
    assert.equal(p2.name, AUTOSAVE_PORT);
    assert.equal(p2.sent[0]?.t, 'hello');
    assert.equal(p2.sent[0]?.docId, docId);

    p2.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    const attempt = p2.sent.find((m) => m.t === 'attempt');
    assert.ok(attempt, 'expected autosave attempt to be sent after reconnect state');
    assert.equal(attempt.username, 'alice@example.test');
    assert.equal(attempt.password, 'correct-horse-battery');

    p2.emitMessage({ t: 'prompt', attemptId: attempt.attemptId, kind: 'save', host: 'example.test' });
    assert.ok(h.getOverlayHosts().length > 0, 'expected autosave prompt host restored after reconnect');
  });

  it('autosave: drops queued submit attempt if background replies locked or neverSave on reconnect', () => {
    const h = createHarness();
    h.inject(AUTOSAVE_BUNDLE);
    const p1 = h.ports[0]!;
    p1.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });

    p1.fireDisconnect();
    h.submitForm(h.form, true);
    assert.equal(h.ports.length, 2);

    const p2 = h.ports[1]!;
    assert.equal(p2.sent[0]?.t, 'hello');
    p2.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: true });
    assert.equal(p2.sent.some((m) => m.t === 'attempt'), false, 'must drop queued attempt when locked');
    assert.equal(h.docListenerCount('submit'), 0);
  });

  it('autosave: invalidated context tears down, clears GUARD_KEY, zero retry loop, and allows re-injection', () => {
    // Case A: runtime.id undefined on disconnect.
    const hA = createHarness();
    hA.inject(AUTOSAVE_BUNDLE);
    const pA1 = hA.ports[0]!;
    pA1.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    pA1.emitMessage({ t: 'prompt', attemptId: 'att-a', kind: 'save', host: 'example.test' });
    hA.runtime.id = undefined;
    pA1.fireDisconnect();

    assert.equal(hA.getOverlayHosts().length, 0);
    assert.equal(hA.getGuard(AUTOSAVE_GUARD), undefined, 'GUARD_KEY must be cleared on invalidated disconnect');
    assert.equal(hA.docListenerCount('submit'), 0);
    hA.submitForm(hA.form, true);
    assert.equal(hA.getConnectAttempts(), 1, 'must not retry after invalidated disconnect');

    hA.runtime.id = 'ext-test-id';
    hA.inject(AUTOSAVE_BUNDLE);
    assert.equal(hA.ports.length, 2, 're-injection must succeed after GUARD_KEY is cleared');
    assert.equal(hA.ports[1]?.sent[0]?.t, 'hello');

    // Case B: runtime.connect throws on reconnect.
    const hB = createHarness();
    hB.inject(AUTOSAVE_BUNDLE);
    const pB1 = hB.ports[0]!;
    pB1.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    pB1.fireDisconnect();

    hB.setConnectError(new Error('Extension context invalidated.'));
    hB.submitForm(hB.form, true);
    assert.equal(hB.getConnectAttempts(), 2, 'expected single failed reconnect attempt');
    assert.equal(hB.getGuard(AUTOSAVE_GUARD), undefined, 'GUARD_KEY must be cleared when connect throws');
    assert.equal(hB.docListenerCount('submit'), 0);

    hB.submitForm(hB.form, true);
    assert.equal(hB.getConnectAttempts(), 2, 'must not retry after connect threw');

    hB.setConnectError(null);
    hB.inject(AUTOSAVE_BUNDLE);
    assert.equal(hB.ports.length, 2);
    assert.equal(hB.ports[1]?.sent[0]?.t, 'hello');
  });

  it('both scripts clear GUARD_KEY on non-persisted pagehide teardown', () => {
    const hi = createHarness();
    hi.inject(INLINE_BUNDLE);
    hi.ports[0]!.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    hi.firePageHide(false);
    assert.equal(hi.getGuard(INLINE_GUARD), undefined);
    assert.equal(hi.docListenerCount('focusin'), 0);

    const ha = createHarness();
    ha.inject(AUTOSAVE_BUNDLE);
    ha.ports[0]!.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    ha.firePageHide(false);
    assert.equal(ha.getGuard(AUTOSAVE_GUARD), undefined);
    assert.equal(ha.docListenerCount('submit'), 0);
  });

  it('ignores stale state messages emitted on disconnected or torn-down ports', () => {
    // Inline: torn-down port stays dead even if a stale state arrives afterward.
    const hi = createHarness();
    hi.inject(INLINE_BUNDLE);
    const ip1 = hi.ports[0]!;
    hi.firePageHide(false);
    assert.equal(hi.docListenerCount('focusin'), 0);
    ip1.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    hi.flushIdle();
    assert.equal(hi.docListenerCount('focusin'), 0, 'stale inline state must not reinstall listeners after teardown');
    assert.equal(ip1.sent.some((m) => m.t === 'field'), false, 'stale inline state must not trigger field evaluation');

    // Inline: stale port state cannot mutate active state after reconnect onto port 2.
    const hi2 = createHarness();
    hi2.inject(INLINE_BUNDLE);
    const oldInline = hi2.ports[0]!;
    oldInline.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    oldInline.fireDisconnect();
    hi2.focusInput(hi2.userInput, { trustedClick: true });
    const newInline = hi2.ports[1]!;
    newInline.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });
    oldInline.emitMessage({ t: 'state', enabled: false, paused: true, locked: true, openMode: 'off' });
    hi2.flushIdle();
    assert.ok(hi2.docListenerCount('focusin') > 0, 'stale port state must not tear down active reconnected listeners');
    assert.ok(newInline.sent.some((m) => m.t === 'field'), 'active reconnected inline port must remain operational');

    // Autosave: torn-down port stays dead even if a stale state arrives afterward.
    const ha = createHarness();
    ha.inject(AUTOSAVE_BUNDLE);
    const ap1 = ha.ports[0]!;
    ha.firePageHide(false);
    assert.equal(ha.docListenerCount('submit'), 0);
    ap1.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    assert.equal(ha.docListenerCount('submit'), 0, 'stale autosave state must not reinstall listeners after teardown');

    // Autosave: stale port state cannot mutate active state after reconnect onto port 2.
    const ha2 = createHarness();
    ha2.inject(AUTOSAVE_BUNDLE);
    const oldAuto = ha2.ports[0]!;
    oldAuto.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    oldAuto.fireDisconnect();
    ha2.submitForm(ha2.form, true);
    const newAuto = ha2.ports[1]!;
    oldAuto.emitMessage({ t: 'state', enabled: false, neverSave: true, locked: true });
    newAuto.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    assert.ok(ha2.docListenerCount('submit') > 0, 'stale autosave port state must not remove active listeners');
    assert.ok(newAuto.sent.some((m) => m.t === 'attempt'), 'stale autosave port state must not drop queued attempt on active port');
  });

  it('autosave: expires pendingReconnectAttempt after 5s TTL so a late state sends zero attempts', () => {
    const h = createHarness();
    h.inject(AUTOSAVE_BUNDLE);
    const p1 = h.ports[0]!;
    p1.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });

    p1.fireDisconnect();
    h.submitForm(h.form, true);
    assert.equal(h.ports.length, 2);

    const p2 = h.ports[1]!;
    assert.equal(p2.sent[0]?.t, 'hello');

    // Simulate SW stalling for 5s without sending state.
    assert.equal(h.fireTimeouts(5000), 1, 'expected 5s pendingReconnectAttempt TTL timer');

    // Late state reply arrives after TTL expired: must send zero attempt messages.
    p2.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    assert.equal(p2.sent.some((m) => m.t === 'attempt'), false, 'expired reconnect attempt must not be sent on late state');
  });
});
