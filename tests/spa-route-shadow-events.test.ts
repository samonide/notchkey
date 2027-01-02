import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import vm from 'node:vm';
import * as esbuild from 'esbuild';
import { AUTOSAVE_PORT } from '../src/types/autosave.js';
import { INLINE_PORT } from '../src/types/inline.js';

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

type EvListener = (ev: Record<string, unknown>) => void;

interface TrackedPort {
  name: string;
  sent: Array<Record<string, unknown>>;
  disconnected: boolean;
  emitMessage(msg: unknown): void;
  fireDisconnect(): void;
}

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

function matchesSimpleSelector(el: FakeElement, sel: string): boolean {
  if (!sel) return false;
  if (sel === '*') return true;
  if (sel === el.tagName.toLowerCase()) return true;
  if (sel === '[inert]') return el.hasAttribute('inert');
  if (sel === '[aria-hidden="true"]') return el.getAttribute('aria-hidden') === 'true';
  if (sel.startsWith('[') && sel.endsWith(']') && !sel.includes('=')) {
    return el.hasAttribute(sel.slice(1, -1));
  }
  const tagAttr = sel.match(/^([a-z]+)\[([a-z-]+)="([^"]+)"\]$/i);
  if (tagAttr) {
    return (
      el.tagName.toLowerCase() === tagAttr[1]!.toLowerCase() &&
      (el.getAttribute(tagAttr[2]!) ?? '').toLowerCase() === tagAttr[3]!.toLowerCase()
    );
  }
  const attrOnly = sel.match(/^\[([a-z-]+)="([^"]+)"\]$/i);
  if (attrOnly) {
    return (el.getAttribute(attrOnly[1]!) ?? '').toLowerCase() === attrOnly[2]!.toLowerCase();
  }
  return false;
}

class FakeShadowRoot extends FakeNode {
  override nodeType = 11;
  readonly mode: 'open' | 'closed';
  readonly host: FakeElement;

  constructor(host: FakeElement, mode: 'open' | 'closed') {
    super();
    this.host = host;
    this.mode = mode;
  }

  get activeElement(): FakeElement | null {
    return null;
  }

  querySelectorAll(selector: string): FakeElement[] {
    const parts = selector.split(',').map((s) => s.trim().toLowerCase());
    const out: FakeElement[] = [];
    const walk = (node: FakeNode): void => {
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
}

class FakeElement extends FakeNode {
  id = '';
  className = '';
  attrs = new Map<string, string>();
  listeners = new Map<string, EvListener[]>();
  private openShadow: FakeShadowRoot | null = null;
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

  get shadowRoot(): FakeShadowRoot | null {
    return this.openShadow;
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
    const root = new FakeShadowRoot(this, init.mode);
    if (init.mode === 'open') this.openShadow = root;
    return root;
  }

  getBoundingClientRect() {
    const isInput = this.tagName === 'INPUT';
    return {
      top: 100,
      left: 100,
      right: isInput ? 320 : 360,
      bottom: isInput ? 136 : 180,
      width: isInput ? 220 : 260,
      height: isInput ? 36 : 80,
      x: 100,
      y: 100,
    };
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

function createVmHarness(opts: { url?: string; origin?: string; withNavigation?: boolean } = {}) {
  const origin = opts.origin ?? 'https://example.test';
  const loc = { origin, href: opts.url ?? `${origin}/login` };

  const winListeners = new Map<string, EvListener[]>();
  const docListeners = new Map<string, EvListener[]>();
  const navListeners = new Map<string, EvListener[]>();
  const ports: TrackedPort[] = [];
  const pendingIdle: Array<() => void> = [];
  const timers = new Map<number, { cb: () => void; delayMs: number }>();
  let nextTimerId = 1;
  let activeEl: FakeElement | null = null;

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

  class FakeDocument {
    nodeType = 9;
    documentElement = docEl;
    body = body;
    hidden = false;
    get activeElement() {
      return activeEl;
    }
    createElement(tag: string) {
      return new FakeElement(tag);
    }
    createElementNS(_ns: string, tag: string) {
      return new FakeElement(tag);
    }
    createTextNode(text: string) {
      return new FakeText(text);
    }
    querySelectorAll(sel: string) {
      return body.querySelectorAll(sel);
    }
    querySelector(sel: string) {
      return body.querySelector(sel);
    }
    elementFromPoint() {
      return activeEl ?? userInput;
    }
    addEventListener(type: string, cb: EvListener) {
      addL(docListeners, type, cb);
    }
    removeEventListener(type: string, cb: EvListener) {
      remL(docListeners, type, cb);
    }
  }
  const doc = new FakeDocument();

  const runtime = {
    id: 'ext-test-id',
    connect(info: { name: string }) {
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
          if (tracked.disconnected) throw new Error('Disconnected');
          tracked.sent.push(msg as Record<string, unknown>);
        },
        disconnect() {
          tracked.fireDisconnect();
        },
        onMessage: { addListener: (cb: (msg: unknown) => void) => msgListeners.push(cb) },
        onDisconnect: { addListener: (cb: () => void) => discListeners.push(cb) },
      };
    },
    onMessage: { addListener() {}, removeListener() {} },
  };

  const navigation =
    opts.withNavigation === false
      ? undefined
      : {
          addEventListener: (type: string, cb: EvListener) => addL(navListeners, type, cb),
          removeEventListener: (type: string, cb: EvListener) => remL(navListeners, type, cb),
        };

  const globalObj: Record<string, unknown> = {
    chrome: { runtime },
    document: doc,
    location: loc,
    navigation,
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
    Document: FakeDocument,
    ShadowRoot: FakeShadowRoot,
    Element: FakeElement,
    HTMLElement: FakeElement,
    HTMLInputElement: FakeInputElement,
    HTMLFormElement: FakeFormElement,
    HTMLButtonElement: FakeButtonElement,
    CSS: { escape: (s: string) => s },
    getComputedStyle: (el: FakeElement) => ({
      display: el.style.display ?? 'block',
      visibility: el.style.visibility ?? 'visible',
      opacity: el.style.opacity ?? '1',
      pointerEvents: el.style.pointerEvents ?? 'auto',
      position: el.style.position ?? 'static',
      zIndex: el.style.zIndex ?? '0',
      getPropertyValue: (k: string) => el.style[k] ?? '',
    }),
    MutationObserver: class {
      observe() {}
      disconnect() {}
      takeRecords() {
        return [];
      }
    },
    ResizeObserver: class {
      observe() {}
      disconnect() {}
    },
    AbortController,
    URL,
    Date,
    Math,
    JSON,
    Object,
    Array,
    Map,
    Set,
    WeakMap,
    Symbol,
    String,
    Number,
    Boolean,
    RegExp,
    Error,
    Promise,
    Uint8Array,
    crypto: globalThis.crypto,
    requestIdleCallback(cb: () => void) {
      pendingIdle.push(cb);
      return pendingIdle.length;
    },
    setTimeout(cb: () => void, ms = 0) {
      const id = nextTimerId++;
      timers.set(id, { cb, delayMs: ms });
      return id;
    },
    clearTimeout(id: number) {
      timers.delete(id);
    },
    setInterval() {
      return nextTimerId++;
    },
    clearInterval() {},
    addEventListener: (type: string, cb: EvListener) => addL(winListeners, type, cb),
    removeEventListener: (type: string, cb: EvListener) => remL(winListeners, type, cb),
  };

  globalObj.window = globalObj;
  globalObj.self = globalObj;
  globalObj.top = globalObj;
  globalObj.globalThis = globalObj;

  const ctx = vm.createContext(globalObj);

  const getOverlayHosts = () =>
    docEl.children.filter((el) => el !== body);

  return {
    loc,
    doc,
    docEl,
    body,
    form,
    userInput,
    passInput,
    submitBtn,
    ports,
    inject(bundle: string) {
      vm.runInContext(bundle, ctx);
    },
    setActive(el: FakeElement | null) {
      activeEl = el;
    },
    emitDoc(type: string, ev: Record<string, unknown> = {}) {
      emitL(docListeners, type, ev);
    },
    emitWin(type: string, ev: Record<string, unknown> = {}) {
      emitL(winListeners, type, ev);
    },
    emitNav(type: string, ev: Record<string, unknown> = {}) {
      emitL(navListeners, type, ev);
    },
    docListenerCount: (type: string) => (docListeners.get(type) ?? []).length,
    winListenerCount: (type: string) => (winListeners.get(type) ?? []).length,
    navListenerCount: (type: string) => (navListeners.get(type) ?? []).length,
    flushIdle() {
      while (pendingIdle.length > 0) {
        const cb = pendingIdle.shift()!;
        cb();
      }
    },
    fireTimeouts(delayMs: number): number {
      let fired = 0;
      for (const [id, entry] of [...timers.entries()]) {
        if (entry.delayMs === delayMs) {
          timers.delete(id);
          fired++;
          entry.cb();
        }
      }
      return fired;
    },
    getOverlayHosts,
  };
}

describe('SPA route-change reset and open Shadow DOM event retargeting', () => {
  it('inline: resets stale active field, formNonce, and UI on location.href changes across probes and pending eval', () => {
    const h = createVmHarness();
    h.inject(INLINE_BUNDLE);
    const port = h.ports[0]!;
    assert.equal(port.name, INLINE_PORT);
    port.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'auto' });

    h.setActive(h.userInput);
    h.emitDoc('pointerdown', { isTrusted: true, target: h.userInput, composedPath: () => [h.userInput] });
    h.emitDoc('focusin', { isTrusted: true, target: h.userInput, composedPath: () => [h.userInput] });
    h.flushIdle();

    const firstField = port.sent.find((m) => m.t === 'field');
    assert.ok(firstField);
    const nonce1 = firstField.formNonce;
    port.emitMessage({ t: 'field', state: 'available' });
    const openMenu1 = port.sent.find((m) => m.t === 'openMenu');
    assert.ok(openMenu1);
    assert.ok(h.getOverlayHosts().length > 0, 'expected inline UI host before route change');

    // Simulate history.pushState without any navigation event (e.g. Firefox).
    h.loc.href = 'https://example.test/step2';
    h.emitDoc('input', { isTrusted: true, target: h.userInput });
    assert.equal(h.getOverlayHosts().length, 0, 'inline UI must hide immediately on route change');

    // Late menu response for old route must be ignored.
    port.emitMessage({
      t: 'menu',
      requestId: openMenu1.requestId,
      items: [{ id: 'old-1', title: 'Old item', username: 'alice' }],
    });
    assert.equal(h.getOverlayHosts().length, 0, 'stale menu response from old route must not render');

    // Re-evaluation for the reused input mints a brand-new formNonce.
    h.flushIdle();
    const fieldsAfterInput = port.sent.filter((m) => m.t === 'field');
    assert.equal(fieldsAfterInput.length, 2);
    const nonce2 = fieldsAfterInput[1]!.formNonce;
    assert.notEqual(nonce2, nonce1, 'reused form element must receive a fresh formNonce on new route');

    // Route change between focusin and scheduled idle callback also resets and re-mints formNonce.
    h.emitDoc('focusin', { isTrusted: true, target: h.userInput, composedPath: () => [h.userInput] });
    h.loc.href = 'https://example.test/step3';
    h.flushIdle();
    const fieldsAfterDelayed = port.sent.filter((m) => m.t === 'field');
    assert.equal(fieldsAfterDelayed.length, 3);
    assert.notEqual(fieldsAfterDelayed[2]!.formNonce, nonce2);

    // Submit probe after route change hides UI without scheduling a fresh eval.
    port.emitMessage({ t: 'field', state: 'available' });
    assert.ok(h.getOverlayHosts().length > 0);
    h.loc.href = 'https://example.test/done';
    h.emitDoc('submit', { isTrusted: true, target: h.form });
    assert.equal(h.getOverlayHosts().length, 0);
    h.flushIdle();
    assert.equal(port.sent.filter((m) => m.t === 'field').length, 3);
  });

  it('inline: handles window.navigation events and cleans up all route listeners on teardown', () => {
    const h = createVmHarness({ withNavigation: true });
    h.inject(INLINE_BUNDLE);
    const port = h.ports[0]!;
    port.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'icon' });

    assert.equal(h.navListenerCount('navigatesuccess'), 1);
    assert.equal(h.navListenerCount('currententrychange'), 1);

    h.setActive(h.userInput);
    h.emitDoc('focusin', { isTrusted: true, target: h.userInput, composedPath: () => [h.userInput] });
    h.flushIdle();
    const nonce1 = port.sent.find((m) => m.t === 'field')?.formNonce;
    assert.ok(nonce1);
    port.emitMessage({ t: 'field', state: 'available' });
    assert.ok(h.getOverlayHosts().length > 0);

    h.loc.href = 'https://example.test/account';
    h.emitNav('navigatesuccess');
    assert.equal(h.getOverlayHosts().length, 0);
    h.flushIdle();
    const nonce2 = port.sent.filter((m) => m.t === 'field')[1]?.formNonce;
    assert.ok(nonce2);
    assert.notEqual(nonce2, nonce1);

    h.loc.href = 'https://example.test/security';
    h.emitNav('currententrychange');
    h.flushIdle();
    const nonce3 = port.sent.filter((m) => m.t === 'field')[2]?.formNonce;
    assert.ok(nonce3);
    assert.notEqual(nonce3, nonce2);

    h.emitWin('pagehide', { persisted: false });
    assert.equal(h.navListenerCount('navigatesuccess'), 0);
    assert.equal(h.navListenerCount('currententrychange'), 0);
    assert.equal(h.winListenerCount('popstate'), 0);
    assert.equal(h.winListenerCount('hashchange'), 0);
    assert.equal(h.winListenerCount('pageshow'), 0);
    assert.equal(h.docListenerCount('input'), 0);
    assert.equal(h.docListenerCount('click'), 0);
    assert.equal(h.docListenerCount('submit'), 0);
  });

  it('inline: works without window.navigation (Firefox environments)', () => {
    const h = createVmHarness({ withNavigation: false });
    h.inject(INLINE_BUNDLE);
    const port = h.ports[0]!;
    port.emitMessage({ t: 'state', enabled: true, paused: false, locked: false, openMode: 'icon' });

    h.setActive(h.userInput);
    h.emitDoc('focusin', { isTrusted: true, target: h.userInput, composedPath: () => [h.userInput] });
    h.flushIdle();
    const nonce1 = port.sent.find((m) => m.t === 'field')?.formNonce;

    h.loc.href = 'https://example.test/other';
    h.emitDoc('focusin', { isTrusted: true, target: h.userInput, composedPath: () => [h.userInput] });
    h.flushIdle();
    const nonce2 = port.sent.filter((m) => m.t === 'field')[1]?.formNonce;
    assert.ok(nonce1 && nonce2 && nonce1 !== nonce2);
  });

  it('autosave: triggers post-submit observe on window.navigation and location.href probe without losing SPA save', () => {
    const h = createVmHarness({ withNavigation: true });
    h.inject(AUTOSAVE_BUNDLE);
    const port = h.ports[0]!;
    assert.equal(port.name, AUTOSAVE_PORT);
    port.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });

    h.emitDoc('submit', { isTrusted: true, target: h.form });
    const attempt1 = port.sent.find((m) => m.t === 'attempt');
    assert.ok(attempt1);

    // Navigation API event after SPA submit triggers observe with urlChanged: true.
    h.loc.href = 'https://example.test/dashboard';
    h.emitNav('navigatesuccess');
    assert.equal(h.fireTimeouts(250), 1);
    const obs1 = port.sent.find((m) => m.t === 'observe');
    assert.ok(obs1);
    assert.equal(obs1.attemptId, attempt1.attemptId);
    assert.equal(obs1.urlChanged, true);
    assert.equal(obs1.url, 'https://example.test/dashboard');

    // Prompt still shows cleanly (SPA login save not lost).
    port.emitMessage({ t: 'prompt', attemptId: attempt1.attemptId, kind: 'save', host: 'example.test' });
    assert.ok(h.getOverlayHosts().length > 0);

    // Non-pending route change resets stale dedupe state so a reused form can submit immediately.
    h.loc.href = 'https://example.test/settings';
    h.emitDoc('input', { isTrusted: true, target: h.userInput });
    h.emitDoc('submit', { isTrusted: true, target: h.form });
    assert.equal(port.sent.filter((m) => m.t === 'attempt').length, 2);

    // Without window.navigation (Firefox), location.href probe triggers observe too.
    const hFf = createVmHarness({ withNavigation: false });
    hFf.inject(AUTOSAVE_BUNDLE);
    const pFf = hFf.ports[0]!;
    pFf.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    hFf.emitDoc('submit', { isTrusted: true, target: hFf.form });
    hFf.loc.href = 'https://example.test/home';
    hFf.emitDoc('click', { isTrusted: true, target: hFf.body });
    assert.equal(hFf.fireTimeouts(250), 1);
    assert.equal(pFf.sent.find((m) => m.t === 'observe')?.urlChanged, true);

    h.emitWin('pagehide', { persisted: false });
    assert.equal(h.navListenerCount('navigatesuccess'), 0);
    assert.equal(h.navListenerCount('currententrychange'), 0);
    assert.equal(h.docListenerCount('focusin'), 0);
    assert.equal(h.docListenerCount('input'), 0);
  });

  it('autosave: retargets composedPath click and Enter across open shadow roots and ignores own prompt host and closed shadow roots', () => {
    const buildShadowFormHarness = () => {
      const h = createVmHarness();
      h.form.remove();

      const form = new FakeFormElement({ method: 'post', action: '/login' });
      const lightUser = new FakeInputElement(
        { type: 'text', name: 'username', autocomplete: 'username' },
        'ada@example.test',
      );
      form.appendChild(lightUser);

      const authWidget = new FakeElement('auth-widget');
      const openSr = authWidget.attachShadow({ mode: 'open' });
      const innerWrap = new FakeElement('div');
      const shadowPw = new FakeInputElement(
        { type: 'password', name: 'password', autocomplete: 'current-password' },
        'shadow-secret-pw',
      );
      const shadowBtn = new FakeButtonElement({ type: 'submit' }, 'Sign in');
      const btnSpan = new FakeElement('span');
      btnSpan.textContent = 'Sign in';
      shadowBtn.appendChild(btnSpan);
      innerWrap.appendChild(shadowPw);
      innerWrap.appendChild(shadowBtn);
      openSr.appendChild(innerWrap);
      form.appendChild(authWidget);
      h.body.appendChild(form);

      h.inject(AUTOSAVE_BUNDLE);
      const port = h.ports[0]!;
      port.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
      return { h, port, form, authWidget, openSr, innerWrap, shadowPw, shadowBtn, btnSpan };
    };

    // Click on a span inside a shadow-hosted submit button (retargeted ev.target = authWidget).
    const clickCase = buildShadowFormHarness();
    clickCase.h.emitDoc('click', {
      isTrusted: true,
      target: clickCase.authWidget,
      composedPath: () => [
        clickCase.btnSpan,
        clickCase.shadowBtn,
        clickCase.innerWrap,
        clickCase.openSr,
        clickCase.authWidget,
        clickCase.form,
        clickCase.h.body,
        clickCase.h.docEl,
      ],
    });
    const clickAttempt = clickCase.port.sent.find((m) => m.t === 'attempt');
    assert.ok(clickAttempt, 'expected autosave attempt from composedPath click inside open shadow root');
    assert.equal(clickAttempt.username, 'ada@example.test');
    assert.equal(clickAttempt.password, 'shadow-secret-pw');

    // Enter keydown inside a shadow-hosted password input (retargeted ev.target = authWidget).
    const keyCase = buildShadowFormHarness();
    keyCase.h.emitDoc('keydown', {
      isTrusted: true,
      key: 'Enter',
      repeat: false,
      target: keyCase.authWidget,
      composedPath: () => [
        keyCase.shadowPw,
        keyCase.innerWrap,
        keyCase.openSr,
        keyCase.authWidget,
        keyCase.form,
        keyCase.h.body,
        keyCase.h.docEl,
      ],
    });
    const keyAttempt = keyCase.port.sent.find((m) => m.t === 'attempt');
    assert.ok(keyAttempt, 'expected autosave attempt from composedPath Enter inside open shadow root');
    assert.equal(keyAttempt.username, 'ada@example.test');
    assert.equal(keyAttempt.password, 'shadow-secret-pw');

    // Click originating inside promptUi.getHost() must be strictly ignored.
    const ownCase = buildShadowFormHarness();
    ownCase.port.emitMessage({ t: 'prompt', attemptId: 'att-own', kind: 'save', host: 'example.test' });
    const promptHost = ownCase.h.getOverlayHosts()[0];
    assert.ok(promptHost, 'expected prompt host');
    const fakeSaveBtn = new FakeButtonElement({ type: 'submit' }, 'Save');
    ownCase.h.emitDoc('click', {
      isTrusted: true,
      target: promptHost,
      composedPath: () => [fakeSaveBtn, promptHost, ownCase.h.docEl],
    });
    ownCase.h.emitDoc('click', {
      isTrusted: true,
      target: promptHost,
    });
    assert.equal(
      ownCase.port.sent.some((m) => m.t === 'attempt'),
      false,
      'events inside promptUi.getHost() must be ignored',
    );

    // Closed shadow root boundary is never crossed by findContainer.
    const closedCase = createVmHarness();
    closedCase.form.remove();
    const closedHost = new FakeElement('closed-login');
    const closedSr = closedHost.attachShadow({ mode: 'closed' });
    const closedBtn = new FakeButtonElement({ type: 'submit' }, 'Sign in');
    closedSr.appendChild(new FakeInputElement({ type: 'password', autocomplete: 'current-password' }, 'pw'));
    closedSr.appendChild(closedBtn);
    closedCase.body.appendChild(closedHost);
    closedCase.inject(AUTOSAVE_BUNDLE);
    const closedPort = closedCase.ports[0]!;
    closedPort.emitMessage({ t: 'state', enabled: true, neverSave: false, locked: false });
    closedCase.emitDoc('click', {
      isTrusted: true,
      target: closedHost,
      composedPath: () => [closedBtn, closedSr, closedHost, closedCase.body, closedCase.docEl],
    });
    assert.equal(
      closedPort.sent.some((m) => m.t === 'attempt'),
      false,
      'closed shadow root must not be crossed to locate a container',
    );
  });
});
