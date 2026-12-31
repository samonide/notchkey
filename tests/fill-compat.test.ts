/**
 * Compatibility fixture suite & regression guards for Wave 2 PR 2C:
 * - F5/B6: Click-to-fill TOTP into single & multi-box split OTP inputs (Authelia-style)
 * - B3: Click-through & shadow <style> isolation regression guards
 * - B4: Click-time-only bounded Shadow DOM & same-origin iframe fill traversal
 *
 * Documented compatibility fixture matrix:
 * | Fixture                | Expected outcome                                      |
 * | ---------------------- | ----------------------------------------------------- |
 * | Single one-time-code   | Fills 6-digit code, dispatches input/change, no submit|
 * | Split 6-box OTP        | Fills digits 0..5 across maxlength=1 boxes, no submit |
 * | Split 4-box mismatch   | Refuses with mismatch_length, zero writes             |
 * | Non-OTP / CAPTCHA form | Refuses with no_otp, getTotpCode never called         |
 * | Locked / no-TOTP       | Refuses with locked / no_totp, zero writes            |
 * | Open Shadow DOM login  | Discovers & fills user + pass at click time           |
 * | Same-origin iframe     | Discovers & fills user + pass using iframe baseURI    |
 * | Cross-origin iframe    | Refuses read/fill, reports sealed                     |
 * | Closed shadow root     | Refuses forced access, reports sealed                 |
 * | Cyclic / deep shadow   | Terminates safely within depth=6 / roots=64 budget    |
 * | Overlay click-through  | Zero full-viewport hit layer, style hidden, clean hide|
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  executeExplicitOtpFill,
  fillOtpPage,
  fillPage,
  type OtpPageArgs,
} from '../src/fill/page.js';
import { classifyOtpField, type FieldSnapshot } from '../src/content/field-policy.js';
import { buildShadowStyles } from '../src/content/ui.js';
import { buildPromptStyles } from '../src/content/autosave.js';

const ROOT = process.cwd();

function baseField(overrides: Partial<FieldSnapshot> = {}): FieldSnapshot {
  return {
    tagName: 'INPUT',
    inputType: 'text',
    autocomplete: '',
    name: '',
    id: '',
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
    hasPassword: false,
    isLoginForm: false,
    isSignup: false,
    isPasswordChange: false,
    ...overrides,
  };
}

// --- Lightweight multi-realm DOM fixture harness ---

class FakeEvent {
  type: string;
  bubbles: boolean;
  constructor(type: string, opts: { bubbles?: boolean } = {}) {
    this.type = type;
    this.bubbles = Boolean(opts.bubbles);
  }
}

class FakeNode {
  nodeType = 1;
  _parentElement: FakeElement | null = null;
  get parentElement(): FakeElement | null {
    return this._parentElement;
  }
  set parentElement(val: FakeElement | null) {
    this._parentElement = val;
  }
  ownerDocument: FakeDocument | null = null;
  children: FakeElement[] = [];
  private _rootOverride: FakeDocument | FakeShadowRoot | null = null;

  contains(target: unknown): boolean {
    if (target === this) return true;
    for (const c of this.children) {
      if (c.contains(target)) return true;
    }
    return false;
  }

  getRootNode(): FakeDocument | FakeShadowRoot | FakeNode {
    if (this._rootOverride) return this._rootOverride;
    if (this.ownerDocument) return this.ownerDocument;
    return this;
  }

  _setRoot(root: FakeDocument | FakeShadowRoot | null): void {
    this._rootOverride = root;
    for (const c of this.children) c._setRoot(root);
  }
}

class FakeElement extends FakeNode {
  tagName: string;
  attrs: Record<string, string>;
  shadowRoot: FakeShadowRoot | null = null;
  contentWindow: { location: { origin: string; href: string; protocol: string }; getComputedStyle: typeof fakeGetComputedStyle } | null = null;
  contentDocument: FakeDocument | null = null;
  events: string[] = [];
  submitted = 0;
  clicked = 0;
  focused = false;
  rect = { x: 10, y: 10, width: 120, height: 32 };

  constructor(tagName: string, attrs: Record<string, string> = {}) {
    super();
    this.tagName = tagName.toUpperCase();
    this.attrs = { ...attrs };
  }

  appendChild<T extends FakeElement>(child: T): T {
    child.parentElement = this;
    child.ownerDocument = this.ownerDocument;
    child._setRoot(this.getRootNode() as FakeDocument | FakeShadowRoot);
    this.children.push(child);
    return child;
  }

  getAttribute(name: string): string | null {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name]! : null;
  }

  hasAttribute(name: string): boolean {
    return Object.prototype.hasOwnProperty.call(this.attrs, name);
  }

  getBoundingClientRect() {
    return this.rect;
  }

  checkVisibility(): boolean {
    return !this.hasAttribute('hidden') && this.attrs['aria-hidden'] !== 'true';
  }

  scrollIntoView(): void {}

  focus(): void {
    this.focused = true;
    const root = this.getRootNode();
    if (root instanceof FakeDocument || root instanceof FakeShadowRoot) {
      root.activeElement = this;
    }
  }

  click(): void {
    this.clicked++;
  }

  submit(): void {
    this.submitted++;
  }

  requestSubmit(): void {
    this.submitted++;
  }

  dispatchEvent(ev: { type: string }): boolean {
    this.events.push(ev.type);
    return true;
  }

  matches(sel: string): boolean {
    if (sel === ':disabled') return this.hasAttribute('disabled');
    if (sel === '*') return true;
    if (sel === 'input') return this.tagName === 'INPUT';
    if (sel === 'input[type=password]') return this.tagName === 'INPUT' && (this.attrs.type ?? 'text') === 'password';
    if (sel === 'input[autocomplete~=username]') {
      return this.tagName === 'INPUT' && (this.attrs.autocomplete ?? '').split(/\s+/).includes('username');
    }
    if (sel === 'iframe' || sel === 'iframe,frame') return this.tagName === 'IFRAME' || this.tagName === 'FRAME';
    if (sel === 'frame') return this.tagName === 'FRAME';
    if (sel === 'button,input[type=submit],input[type=image]') {
      return this.tagName === 'BUTTON' || (this.tagName === 'INPUT' && (this.attrs.type === 'submit' || this.attrs.type === 'image'));
    }
    if (sel === 'textarea') return this.tagName === 'TEXTAREA';
    return false;
  }
}

class FakeInput extends FakeElement {
  private _value = '';
  form: FakeElement | null = null;
  labels: FakeElement[] = [];

  constructor(attrs: Record<string, string> = {}) {
    super('input', attrs);
  }

  get type(): string {
    return (this.attrs.type ?? 'text').toLowerCase();
  }

  get readOnly(): boolean {
    return this.hasAttribute('readonly');
  }

  get disabled(): boolean {
    return this.hasAttribute('disabled');
  }

  get hidden(): boolean {
    return this.hasAttribute('hidden');
  }

  get maxLength(): number {
    const raw = this.attrs.maxlength;
    return raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : -1;
  }

  get value(): string {
    return this._value;
  }

  set value(v: string) {
    this._value = v;
  }

  get isConnected(): boolean {
    return true;
  }

  compareDocumentPosition(other: FakeNode): number {
    const root = this.getRootNode();
    const list: FakeElement[] = [];
    const walk = (n: FakeNode) => {
      for (const c of n.children) {
        list.push(c);
        walk(c);
      }
    };
    walk(root);
    const a = list.indexOf(this);
    const b = list.indexOf(other as FakeElement);
    return a >= 0 && b > a ? 4 /* DOCUMENT_POSITION_FOLLOWING */ : 2;
  }
}

class FakeShadowRoot extends FakeNode {
  override nodeType = 11;
  mode: 'open' | 'closed';
  host: FakeElement;
  activeElement: FakeElement | null = null;

  constructor(host: FakeElement, mode: 'open' | 'closed' = 'open') {
    super();
    this.host = host;
    this.mode = mode;
    this.ownerDocument = host.ownerDocument;
  }

  appendChild<T extends FakeElement>(child: T): T {
    child.parentElement = null;
    child.ownerDocument = this.ownerDocument;
    child._setRoot(this);
    this.children.push(child);
    return child;
  }

  querySelectorAll(sel: string): FakeElement[] {
    const out: FakeElement[] = [];
    const walk = (nodes: FakeElement[]) => {
      for (const n of nodes) {
        if (sel.split(',').some((part) => n.matches(part.trim()))) out.push(n);
        walk(n.children);
      }
    };
    walk(this.children);
    return out;
  }

  querySelector(sel: string): FakeElement | null {
    return this.querySelectorAll(sel)[0] ?? null;
  }

  elementFromPoint(_x = 0, _y = 0): FakeElement | null {
    const inputs = this.querySelectorAll('input');
    return inputs[0] ?? null;
  }
}

class FakeDocument extends FakeNode {
  override nodeType = 9;
  contentType = 'text/html';
  baseURI: string;
  activeElement: FakeElement | null = null;
  defaultView: {
    location: { origin: string; href: string; protocol: string };
    getComputedStyle: typeof fakeGetComputedStyle;
  };
  private hitTarget: FakeElement | null = null;

  constructor(origin = 'https://app.site.test', pathName = '/login') {
    super();
    this.ownerDocument = this;
    this.baseURI = `${origin}${pathName}`;
    this.defaultView = {
      location: { origin, href: `${origin}${pathName}`, protocol: new URL(origin).protocol },
      getComputedStyle: fakeGetComputedStyle,
    };
  }

  setHitTarget(el: FakeElement | null): void {
    this.hitTarget = el;
  }

  appendChild<T extends FakeElement>(child: T): T {
    child.parentElement = null;
    child.ownerDocument = this;
    const propagate = (n: FakeElement) => {
      n.ownerDocument = this;
      n._setRoot(this);
      for (const c of n.children) propagate(c);
    };
    propagate(child);
    this.children.push(child);
    return child;
  }

  querySelectorAll(sel: string): FakeElement[] {
    const out: FakeElement[] = [];
    const walk = (nodes: FakeElement[]) => {
      for (const n of nodes) {
        if (sel.split(',').some((part) => n.matches(part.trim()))) out.push(n);
        walk(n.children);
      }
    };
    walk(this.children);
    return out;
  }

  querySelector(sel: string): FakeElement | null {
    return this.querySelectorAll(sel)[0] ?? null;
  }

  elementFromPoint(_x = 0, _y = 0): FakeElement | null {
    return this.hitTarget ?? this.querySelector('input');
  }
}

function fakeGetComputedStyle() {
  return { opacity: '1', filter: 'none' };
}

async function withFakePage<T>(
  doc: FakeDocument,
  fn: () => T | Promise<T>,
  opts: { hitMap?: Map<FakeElement, FakeElement> } = {},
): Promise<T> {
  const saved = {
    document: (globalThis as Record<string, unknown>).document,
    window: (globalThis as Record<string, unknown>).window,
    self: (globalThis as Record<string, unknown>).self,
    location: (globalThis as Record<string, unknown>).location,
    Document: (globalThis as Record<string, unknown>).Document,
    ShadowRoot: (globalThis as Record<string, unknown>).ShadowRoot,
    Node: (globalThis as Record<string, unknown>).Node,
    Element: (globalThis as Record<string, unknown>).Element,
    HTMLInputElement: (globalThis as Record<string, unknown>).HTMLInputElement,
    Event: (globalThis as Record<string, unknown>).Event,
    getComputedStyle: (globalThis as Record<string, unknown>).getComputedStyle,
    __notchkeyFill: (globalThis as Record<string, unknown>).__notchkeyFill,
  };

  const origQsa = FakeDocument.prototype.querySelectorAll;
  const origShadowQsa = FakeShadowRoot.prototype.querySelectorAll;
  const origDocEfp = FakeDocument.prototype.elementFromPoint;
  const origShadowEfp = FakeShadowRoot.prototype.elementFromPoint;

  if (opts.hitMap) {
    FakeShadowRoot.prototype.elementFromPoint = function () {
      const inputs = this.querySelectorAll('input');
      for (const inp of inputs) {
        if (opts.hitMap?.has(inp)) return opts.hitMap.get(inp)!;
      }
      return origShadowEfp.call(this);
    };
  }

  const fakeWindow = {
    location: doc.defaultView.location,
    getComputedStyle: fakeGetComputedStyle,
  };
  (fakeWindow as unknown as { top: unknown }).top = fakeWindow;

  class FakeHtmlInputProto {
    get value(): string {
      return '';
    }
    set value(_v: string) {}
  }
  Object.defineProperty(FakeHtmlInputProto.prototype, 'value', {
    get() {
      return (this as FakeInput).value;
    },
    set(v: string) {
      (this as FakeInput).value = v;
    },
    configurable: true,
  });

  Object.assign(globalThis, {
    document: doc,
    window: fakeWindow,
    self: { origin: doc.defaultView.location.origin },
    location: doc.defaultView.location,
    Document: {
      prototype: {
        querySelectorAll: origQsa,
        querySelector: FakeDocument.prototype.querySelector,
        elementFromPoint: origDocEfp,
        get contentType() {
          return (this as FakeDocument).contentType;
        },
        get activeElement() {
          return (this as FakeDocument).activeElement;
        },
      },
    },
    ShadowRoot: FakeShadowRoot,
    Node: {
      DOCUMENT_POSITION_FOLLOWING: 4,
      prototype: {
        contains: FakeNode.prototype.contains,
        get parentElement() {
          return (this as unknown as FakeNode)._parentElement;
        },
        get baseURI() {
          return (this as FakeDocument).baseURI;
        },
      },
    },
    Element: {
      prototype: {
        getAttribute: FakeElement.prototype.getAttribute,
      },
    },
    HTMLInputElement: {
      prototype: FakeHtmlInputProto.prototype,
    },
    Event: FakeEvent,
    getComputedStyle: fakeGetComputedStyle,
    __notchkeyFill: undefined,
  });
  Object.defineProperty(
    (globalThis.Document as { prototype: object }).prototype,
    'contentType',
    { get() { return (this as FakeDocument).contentType; }, configurable: true },
  );
  Object.defineProperty(
    (globalThis.Document as { prototype: object }).prototype,
    'activeElement',
    { get() { return (this as FakeDocument).activeElement; }, configurable: true },
  );
  Object.defineProperty(
    (globalThis.Node as { prototype: object }).prototype,
    'parentElement',
    { get() { return (this as FakeNode)._parentElement; }, configurable: true },
  );
  Object.defineProperty(
    (globalThis.Node as { prototype: object }).prototype,
    'baseURI',
    { get() { return (this as FakeDocument).baseURI; }, configurable: true },
  );

  // Patch elementFromPoint to return exact input when querying inside tests
  const attachExactEfp = (d: FakeDocument | FakeShadowRoot) => {
    const inputs = d.querySelectorAll('input');
    if (d instanceof FakeDocument && inputs.length === 1) d.setHitTarget(inputs[0]!);
  };
  attachExactEfp(doc);

  // Make each element self-hitting by bounding rect in both FakeDocument and FakeShadowRoot.
  const hitByCoords = (root: FakeDocument | FakeShadowRoot, x: number, y: number): FakeElement | null => {
    for (const inp of root.querySelectorAll('input')) {
      const r = inp.getBoundingClientRect();
      if (x >= r.x && x <= r.x + r.width && y >= r.y && y <= r.y + r.height) return inp;
    }
    return null;
  };
  FakeDocument.prototype.elementFromPoint = function (
    this: FakeDocument,
    x: number,
    y: number,
  ) {
    return hitByCoords(this, x, y) ?? origDocEfp.call(this);
  };
  (globalThis.Document as { prototype: { elementFromPoint: unknown } }).prototype.elementFromPoint =
    FakeDocument.prototype.elementFromPoint;
  FakeShadowRoot.prototype.elementFromPoint = function (
    this: FakeShadowRoot,
    x: number,
    y: number,
  ) {
    return hitByCoords(this, x, y);
  };
  void origShadowQsa;

  try {
    return await fn();
  } finally {
    FakeDocument.prototype.elementFromPoint = origDocEfp;
    FakeShadowRoot.prototype.elementFromPoint = origShadowEfp;
    Object.assign(globalThis, saved);
  }
}

describe('F5/B6: OTP field classifier', () => {
  it('accepts single and split OTP inputs and rejects non-OTP or excluded inputs', () => {
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', inputType: 'text' })),
      { eligible: true, kind: 'otp-single' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ name: 'totp', inputType: 'tel', maxLength: 1 })),
      { eligible: true, kind: 'otp-split' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ id: 'mfa_code', inputType: 'number' })),
      { eligible: true, kind: 'otp-single' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ name: 'email', autocomplete: 'email' })),
      { eligible: false, reason: 'not_otp_field' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ name: 'password', inputType: 'password' })),
      { eligible: false, reason: 'not_otp_field' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', disabled: true })),
      { eligible: false, reason: 'disabled' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', hasCaptchaWrapper: true })),
      { eligible: false, reason: 'captcha' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', hasNkIgnore: true })),
      { eligible: false, reason: 'nkignore' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', hasBwIgnore: true }), {
        honorBwIgnore: true,
      }),
      { eligible: false, reason: 'bwignore' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', inCrossOriginIframe: true })),
      { eligible: false, reason: 'cross_origin_iframe' },
    );
    assert.deepEqual(
      classifyOtpField(baseField({ autocomplete: 'one-time-code', inClosedShadowRoot: true })),
      { eligible: false, reason: 'closed_shadow_root' },
    );
  });
});

describe('F5/B6: Click-only OTP fill (single & Authelia-style split) with zero auto-submit', () => {
  it('fills a single one-time-code input and never auto-submits', async () => {
    const doc = new FakeDocument('https://auth.example.test', '/2fa');
    const form = doc.appendChild(new FakeElement('form', { action: '/2fa' }));
    const otp = form.appendChild(
      new FakeInput({ type: 'text', name: 'code', autocomplete: 'one-time-code' }),
    );
    otp.form = form;

    await withFakePage(doc, () => {
      assert.deepEqual(fillOtpPage({ mode: 'lookOtp' }), { ok: true, kind: 'single', count: 1 });
      const res = fillOtpPage({ mode: 'fillOtp', code: '482913' });
      assert.deepEqual(res, { ok: true, kind: 'single', count: 1 });
      assert.equal(otp.value, '482913');
      assert.deepEqual(otp.events, ['input', 'change']);
      assert.equal(form.submitted, 0);
      assert.equal(JSON.stringify(res).includes('482913'), false);
    });
  });

  it('fills an Authelia-style 6-box split OTP group digit-by-digit and never auto-submits', async () => {
    const doc = new FakeDocument('https://auth.example.test', '/secondfactor/totp');
    const form = doc.appendChild(new FakeElement('form', { id: 'totp-form' }));
    const group = form.appendChild(new FakeElement('div', { class: 'otp-inputs' }));
    const boxes: FakeInput[] = [];
    for (let i = 0; i < 6; i++) {
      const box = group.appendChild(
        new FakeInput({
          type: 'text',
          maxlength: '1',
          inputmode: 'numeric',
          'aria-label': `Digit ${i + 1}`,
        }),
      );
      box.form = form;
      boxes.push(box);
    }

    await withFakePage(doc, () => {
      assert.deepEqual(fillOtpPage({ mode: 'lookOtp' }), { ok: true, kind: 'split', count: 6 });
      // Mismatched length refuses cleanly with zero writes.
      assert.deepEqual(fillOtpPage({ mode: 'fillOtp', code: '1234' }), { stop: 'mismatch_length' });
      assert.equal(boxes.every((b) => b.value === ''), true);

      const res = fillOtpPage({ mode: 'fillOtp', code: '904271' });
      assert.deepEqual(res, { ok: true, kind: 'split', count: 6 });
      assert.deepEqual(
        boxes.map((b) => b.value),
        ['9', '0', '4', '2', '7', '1'],
      );
      assert.equal(
        boxes.every((b) => b.events.join(',') === 'input,change'),
        true,
      );
      assert.equal(form.submitted, 0);
    });
  });

  it('groups split OTP by immediate parent container so sibling maxlength=1 boxes are never overwritten', async () => {
    const doc = new FakeDocument('https://auth.example.test', '/2fa');
    const form = doc.appendChild(new FakeElement('form', { id: 'totp-form' }));
    const otpDiv = form.appendChild(new FakeElement('div', { class: 'otp' }));
    const otpBoxes: FakeInput[] = [];
    for (let i = 0; i < 4; i++) {
      const box = otpDiv.appendChild(
        new FakeInput({ type: 'text', maxlength: '1', 'aria-label': `Digit ${i + 1}` }),
      );
      box.form = form;
      otpBoxes.push(box);
    }
    const otherDiv = form.appendChild(new FakeElement('div', { class: 'initials' }));
    const siblingBoxes: FakeInput[] = [];
    for (let i = 0; i < 2; i++) {
      const box = otherDiv.appendChild(new FakeInput({ type: 'text', maxlength: '1' }));
      box.form = form;
      siblingBoxes.push(box);
    }

    await withFakePage(doc, () => {
      assert.deepEqual(fillOtpPage({ mode: 'lookOtp' }), { ok: true, kind: 'split', count: 4 });
      assert.deepEqual(fillOtpPage({ mode: 'fillOtp', code: '4829' }), {
        ok: true,
        kind: 'split',
        count: 4,
      });
      assert.deepEqual(
        otpBoxes.map((b) => b.value),
        ['4', '8', '2', '9'],
      );
      assert.deepEqual(
        siblingBoxes.map((b) => b.value),
        ['', ''],
      );
      assert.equal(form.submitted, 0);
    });
  });

  it('refuses <form id="verify-phone"> with 6 maxlength=1 inputs', async () => {
    const doc = new FakeDocument('https://auth.example.test', '/phone');
    const form = doc.appendChild(new FakeElement('form', { id: 'verify-phone' }));
    const group = form.appendChild(new FakeElement('div', { class: 'digits' }));
    const boxes: FakeInput[] = [];
    for (let i = 0; i < 6; i++) {
      const box = group.appendChild(new FakeInput({ type: 'text', maxlength: '1' }));
      box.form = form;
      boxes.push(box);
    }

    await withFakePage(doc, () => {
      assert.deepEqual(fillOtpPage({ mode: 'lookOtp' }), { stop: 'no_otp' });
      assert.deepEqual(fillOtpPage({ mode: 'fillOtp', code: '123456' }), { stop: 'no_otp' });
      assert.equal(boxes.every((b) => b.value === ''), true);
    });
  });

  it('rejects non-OTP login forms and CAPTCHA fields cleanly', async () => {
    const doc = new FakeDocument('https://app.example.test', '/login');
    const form = doc.appendChild(new FakeElement('form', { action: '/login' }));
    const user = form.appendChild(new FakeInput({ type: 'email', name: 'email' }));
    user.form = form;
    const pass = form.appendChild(new FakeInput({ type: 'password', name: 'password' }));
    pass.form = form;
    const captcha = form.appendChild(new FakeInput({ type: 'text', name: 'captcha_code' }));
    captcha.form = form;

    await withFakePage(doc, () => {
      assert.deepEqual(fillOtpPage({ mode: 'lookOtp' }), { stop: 'no_otp' });
      assert.deepEqual(fillOtpPage({ mode: 'fillOtp', code: '123456' }), { stop: 'no_otp' });
      assert.equal(user.value, '');
      assert.equal(pass.value, '');
      assert.equal(captcha.value, '');
    });
  });

  it('executeExplicitOtpFill enforces explicit click, lock check, no-TOTP refusal, and never derives secret on non-OTP page', async () => {
    const calls: OtpPageArgs[] = [];
    let totpDerived = 0;

    // Non-explicit call rejected immediately.
    assert.deepEqual(
      await executeExplicitOtpFill(
        {
          isUnlocked: () => true,
          getTotpCode: async () => {
            totpDerived++;
            return '123456';
          },
          runInTab: async (_t, a) => {
            calls.push(a);
            return { ok: true, kind: 'single', count: 1 };
          },
        },
        { tabId: 1, itemId: 'i1', explicitUserClick: false },
      ),
      { ok: false, code: 'not_explicit' },
    );
    assert.equal(totpDerived, 0);
    assert.equal(calls.length, 0);

    // Locked vault rejected.
    assert.deepEqual(
      await executeExplicitOtpFill(
        {
          isUnlocked: () => false,
          getTotpCode: async () => {
            totpDerived++;
            return '123456';
          },
          runInTab: async () => ({ ok: true, kind: 'single', count: 1 }),
        },
        { tabId: 1, itemId: 'i1', explicitUserClick: true },
      ),
      { ok: false, code: 'locked' },
    );
    assert.equal(totpDerived, 0);

    // Non-OTP page stops on lookOtp before deriving or sending any TOTP code.
    assert.deepEqual(
      await executeExplicitOtpFill(
        {
          isUnlocked: () => true,
          getTotpCode: async () => {
            totpDerived++;
            return '123456';
          },
          runInTab: async (_t, a) => {
            calls.push(a);
            return { stop: 'no_otp' };
          },
        },
        { tabId: 1, itemId: 'i1', explicitUserClick: true },
      ),
      { ok: false, code: 'no_otp' },
    );
    assert.equal(totpDerived, 0);

    // Missing TOTP on item refuses cleanly with zero fillOtp call.
    const sent2: OtpPageArgs[] = [];
    assert.deepEqual(
      await executeExplicitOtpFill(
        {
          isUnlocked: () => true,
          getTotpCode: async () => null,
          runInTab: async (_t, a) => {
            sent2.push(a);
            return { ok: true, kind: 'single', count: 1 };
          },
        },
        { tabId: 1, itemId: 'i1', explicitUserClick: true },
      ),
      { ok: false, code: 'no_totp' },
    );
    assert.deepEqual(sent2, [{ mode: 'lookOtp' }]);
  });
});

describe('B4: Bounded click-time Shadow DOM & same-origin iframe traversal', () => {
  it('fills a login form inside an open Shadow DOM root', async () => {
    const doc = new FakeDocument('https://shadow.example.test', '/signin');
    const host = doc.appendChild(new FakeElement('custom-login'));
    const sr = new FakeShadowRoot(host, 'open');
    host.shadowRoot = sr;
    const form = sr.appendChild(new FakeElement('form', { action: '/signin' }));
    const user = form.appendChild(new FakeInput({ type: 'text', name: 'username' }));
    user.form = form;
    user.rect = { x: 10, y: 10, width: 200, height: 32 };
    const pass = form.appendChild(new FakeInput({ type: 'password', name: 'password' }));
    pass.form = form;
    pass.rect = { x: 10, y: 60, width: 200, height: 32 };

    await withFakePage(doc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'd1' }), { ok: true });
      const looked = fillPage({ mode: 'look', doc: 'd1', mark: 'm1' });
      assert.deepEqual(looked, {
        url: 'https://shadow.example.test/signin',
        hasUser: true,
        hasPassword: true,
        destinations: ['https://shadow.example.test'],
      });
      // Adjust elementFromPoint for both inputs in the shadow root during write verification
      FakeShadowRoot.prototype.elementFromPoint = function (this: FakeShadowRoot, x: number, y: number) {
        for (const inp of this.querySelectorAll('input')) {
          const r = inp.getBoundingClientRect();
          if (x >= r.x && x <= r.x + r.width && y >= r.y && y <= r.y + r.height) return inp;
        }
        return null;
      };
      const filled = fillPage({
        mode: 'fill',
        mark: 'm1',
        url: 'https://shadow.example.test/signin',
        destinations: ['https://shadow.example.test'],
        username: 'mira',
        password: 'pw-shadow-value',
        deadline: Date.now() + 5000,
      });
      assert.deepEqual(filled, { ok: true });
      assert.equal(user.value, 'mira');
      assert.equal(pass.value, 'pw-shadow-value');
    });
  });

  it('fills a login form inside a same-origin iframe using the iframe baseURI', async () => {
    const topDoc = new FakeDocument('https://portal.example.test', '/');
    const iframe = topDoc.appendChild(new FakeElement('iframe'));
    const frameDoc = new FakeDocument('https://portal.example.test', '/embed/login');
    const frameView = frameDoc.defaultView as { getComputedStyle(el: unknown): unknown };
    const origGetComputedStyle = frameView.getComputedStyle.bind(frameView);
    // Firefox WebIDL throws TypeError when defaultView.getComputedStyle is detached and called without Window receiver.
    frameView.getComputedStyle = function (this: unknown, el: unknown) {
      if (this !== frameView) {
        throw new TypeError("'getComputedStyle' called on an object that does not implement interface Window.");
      }
      return origGetComputedStyle(el);
    };
    const form = frameDoc.appendChild(new FakeElement('form', { action: 'submit' }));
    const user = form.appendChild(new FakeInput({ type: 'text', name: 'username' }));
    user.form = form;
    user.rect = { x: 10, y: 10, width: 200, height: 32 };
    const pass = form.appendChild(new FakeInput({ type: 'password', name: 'password' }));
    pass.form = form;
    pass.rect = { x: 10, y: 60, width: 200, height: 32 };
    iframe.contentWindow = frameDoc.defaultView;
    iframe.contentDocument = frameDoc;

    await withFakePage(topDoc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'd2' }), { ok: true });
      const looked = fillPage({ mode: 'look', doc: 'd2', mark: 'm2' });
      assert.deepEqual(looked, {
        url: 'https://portal.example.test/',
        hasUser: true,
        hasPassword: true,
        destinations: ['https://portal.example.test'],
      });
      assert.deepEqual(
        fillPage({
          mode: 'fill',
          mark: 'm2',
          url: 'https://portal.example.test/',
          destinations: ['https://portal.example.test'],
          username: 'mira',
          password: 'pw-iframe-value',
          deadline: Date.now() + 5000,
        }),
        { ok: true },
      );
      assert.equal(user.value, 'mira');
      assert.equal(pass.value, 'pw-iframe-value');
    });
  });

  it('refuses cross-origin iframes and closed shadow roots (reports sealed)', async () => {
    const xDoc = new FakeDocument('https://top.example.test', '/login');
    const xFrame = xDoc.appendChild(new FakeElement('iframe'));
    xFrame.rect = { x: 0, y: 0, width: 400, height: 300 };
    const evilDoc = new FakeDocument('https://other.evil.test', '/login');
    const evilPass = evilDoc.appendChild(new FakeInput({ type: 'password', name: 'password' }));
    xFrame.contentWindow = evilDoc.defaultView;
    xFrame.contentDocument = evilDoc;

    await withFakePage(xDoc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'd3' }), { ok: true });
      assert.deepEqual(fillPage({ mode: 'look', doc: 'd3', mark: 'm3' }), { stop: 'sealed' });
      assert.equal(evilPass.value, '');
    });

    // Closed shadow root: traversal skips it, and isSealed() reports 'sealed' with zero writes.
    const cDoc = new FakeDocument('https://closed.example.test', '/login');
    const host = cDoc.appendChild(new FakeElement('secret-widget'));
    const closedSr = new FakeShadowRoot(host, 'closed');
    const closedPass = closedSr.appendChild(new FakeInput({ type: 'password', name: 'password' }));
    host.shadowRoot = closedSr;

    await withFakePage(cDoc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'd4' }), { ok: true });
      const res = fillPage({ mode: 'look', doc: 'd4', mark: 'm4' });
      assert.deepEqual(res, { stop: 'sealed' });
      assert.equal(closedPass.value, '');
    });
  });

  it('terminates safely on cyclic shadow references and enforces max depth', async () => {
    const doc = new FakeDocument('https://deep.example.test', '/');
    let cur: FakeNode = doc;
    let deepestPass: FakeInput | null = null;
    for (let i = 0; i < 9; i++) {
      const host = new FakeElement('div');
      if (cur instanceof FakeDocument || cur instanceof FakeShadowRoot || cur instanceof FakeElement) {
        cur.appendChild(host);
      }
      const sr = new FakeShadowRoot(host, 'open');
      host.shadowRoot = sr;
      // Add cyclic back-reference on first nested iframe
      if (i === 1) {
        const cyc = sr.appendChild(new FakeElement('iframe'));
        cyc.contentWindow = doc.defaultView;
        cyc.contentDocument = doc;
      }
      cur = sr;
      if (i === 8) {
        deepestPass = sr.appendChild(new FakeInput({ type: 'password', name: 'password' }));
      }
    }

    await withFakePage(doc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'd5' }), { ok: true });
      // Depth 9 > MAX_TRAVERSE_DEPTH (6): terminates cleanly without infinite loop or filling past cap.
      const res = fillPage({ mode: 'look', doc: 'd5', mark: 'm5' });
      assert.ok('stop' in res);
      assert.equal(deepestPass?.value, '');
    });
  });
});

describe('B3: Click-through & shadow style regression guards', () => {
  it('keeps shadow <style> hidden and prevents full-viewport hit layers in ui.ts and autosave.ts', () => {
    for (const [label, css] of [
      ['ui.ts', buildShadowStyles()],
      ['autosave.ts', buildPromptStyles()],
    ] as const) {
      assert.match(css, /:host,\s*\*:not\(style\),\s*\*::before,\s*\*::after/, `${label}: must exclude style from all:initial`);
      assert.match(css, /(?:^|\n)\s*style\s*\{\s*display\s*:\s*none\s*!important\s*;?\s*\}/, `${label}: must force style display:none`);
      assert.equal(/100vw|100vh|inset\s*:\s*0/.test(css.replace(/calc\(100vw - 16px\)/g, '')), false, `${label}: must not create a full-viewport overlay`);
    }

    const autosaveCss = buildPromptStyles();
    assert.match(autosaveCss, /\.nk-stack\s*\{[^}]*pointer-events\s*:\s*none/, 'autosave stack must be click-through');

    const uiSrc = fs.readFileSync(path.join(ROOT, 'src', 'content', 'ui.ts'), 'utf8');
    const autosaveSrc = fs.readFileSync(path.join(ROOT, 'src', 'content', 'autosave.ts'), 'utf8');
    const pageSrc = fs.readFileSync(path.join(ROOT, 'src', 'fill', 'page.ts'), 'utf8');

    // Host elements are removed cleanly when hidden/destroyed (zero leftover invisible hosts).
    assert.match(uiSrc, /host\?\.remove\(\)/);
    assert.match(autosaveSrc, /host\?\.remove\(\)/);

    // Tier 3 invariant: src/fill/page.ts runs strictly at click time (zero always-on observers or scroll listeners).
    assert.equal(/MutationObserver|addEventListener\(['"]scroll|setInterval/.test(pageSrc), false);
  });
});

describe('Form-less container scoping in findLogin (two-col Login + Signup)', () => {
  it('fills Login column on a form-less 2-column Login+Signup page when #lu is focused', async () => {
    const doc = new FakeDocument('https://namecheap.example.test', '/two-col');
    const body = doc.appendChild(new FakeElement('body'));
    const grid = body.appendChild(new FakeElement('div', { class: 'grid' }));

    const loginCol = grid.appendChild(new FakeElement('div', { id: 'login-col' }));
    const luWrap = loginCol.appendChild(new FakeElement('div', { class: 'field' }));
    const lu = luWrap.appendChild(new FakeInput({ id: 'lu', name: 'username', autocomplete: 'username' }));
    lu.rect = { x: 10, y: 10, width: 200, height: 32 };
    const lpWrap = loginCol.appendChild(new FakeElement('div', { class: 'field' }));
    const lp = lpWrap.appendChild(new FakeInput({ id: 'lp', type: 'password', name: 'password' }));
    lp.rect = { x: 10, y: 60, width: 200, height: 32 };

    const signupCol = grid.appendChild(new FakeElement('div', { id: 'signup-col' }));
    const suWrap = signupCol.appendChild(new FakeElement('div', { class: 'field' }));
    const su = suWrap.appendChild(new FakeInput({ id: 'su', name: 'email', autocomplete: 'email' }));
    su.rect = { x: 300, y: 10, width: 200, height: 32 };
    const sp1Wrap = signupCol.appendChild(new FakeElement('div', { class: 'field' }));
    const sp1 = sp1Wrap.appendChild(new FakeInput({ id: 'sp1', type: 'password', autocomplete: 'new-password' }));
    sp1.rect = { x: 300, y: 60, width: 200, height: 32 };
    const sp2Wrap = signupCol.appendChild(new FakeElement('div', { class: 'field' }));
    const sp2 = sp2Wrap.appendChild(new FakeInput({ id: 'sp2', type: 'password', autocomplete: 'new-password' }));
    sp2.rect = { x: 300, y: 110, width: 200, height: 32 };

    lu.focus();

    await withFakePage(doc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'tc1' }), { ok: true });
      const looked = fillPage({ mode: 'look', doc: 'tc1', mark: 'm1' });
      assert.deepEqual(looked, {
        url: 'https://namecheap.example.test/two-col',
        hasUser: true,
        hasPassword: true,
        destinations: [],
      });
      const filled = fillPage({
        mode: 'fill',
        mark: 'm1',
        url: 'https://namecheap.example.test/two-col',
        destinations: [],
        username: 'mira',
        password: 'pw-twocol-login',
        deadline: Date.now() + 5000,
      });
      assert.deepEqual(filled, { ok: true });
      assert.equal(lu.value, 'mira');
      assert.equal(lp.value, 'pw-twocol-login');
      assert.equal(su.value, '');
      assert.equal(sp1.value, '');
      assert.equal(sp2.value, '');
    });
  });

  it('still returns stop:signup for a single form-less Signup container with two password boxes', async () => {
    const doc = new FakeDocument('https://namecheap.example.test', '/signup-only');
    const body = doc.appendChild(new FakeElement('body'));
    const signupCol = body.appendChild(new FakeElement('div', { id: 'signup-col' }));
    const suWrap = signupCol.appendChild(new FakeElement('div', { class: 'field' }));
    const su = suWrap.appendChild(new FakeInput({ id: 'su', name: 'email', autocomplete: 'email' }));
    su.rect = { x: 10, y: 10, width: 200, height: 32 };
    const sp1Wrap = signupCol.appendChild(new FakeElement('div', { class: 'field' }));
    const sp1 = sp1Wrap.appendChild(new FakeInput({ id: 'sp1', type: 'password' }));
    sp1.rect = { x: 10, y: 60, width: 200, height: 32 };
    const sp2Wrap = signupCol.appendChild(new FakeElement('div', { class: 'field' }));
    const sp2 = sp2Wrap.appendChild(new FakeInput({ id: 'sp2', type: 'password' }));
    sp2.rect = { x: 10, y: 110, width: 200, height: 32 };

    await withFakePage(doc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'tc2' }), { ok: true });
      assert.deepEqual(fillPage({ mode: 'look', doc: 'tc2', mark: 'm2' }), { stop: 'signup' });
      assert.equal(su.value, '');
      assert.equal(sp1.value, '');
      assert.equal(sp2.value, '');
    });
  });

  it('disambiguates multiple form-less login containers by activeElement and returns several otherwise', async () => {
    const doc = new FakeDocument('https://namecheap.example.test', '/two-logins');
    const body = doc.appendChild(new FakeElement('body'));
    const grid = body.appendChild(new FakeElement('div', { class: 'grid' }));

    const colA = grid.appendChild(new FakeElement('div', { id: 'login-a' }));
    const ua = colA.appendChild(new FakeInput({ id: 'ua', name: 'username', autocomplete: 'username' }));
    ua.rect = { x: 10, y: 10, width: 200, height: 32 };
    const pa = colA.appendChild(new FakeInput({ id: 'pa', type: 'password', name: 'password' }));
    pa.rect = { x: 10, y: 60, width: 200, height: 32 };

    const colB = grid.appendChild(new FakeElement('div', { id: 'login-b' }));
    const ub = colB.appendChild(new FakeInput({ id: 'ub', name: 'username', autocomplete: 'username' }));
    ub.rect = { x: 300, y: 10, width: 200, height: 32 };
    const pb = colB.appendChild(new FakeInput({ id: 'pb', type: 'password', name: 'password' }));
    pb.rect = { x: 300, y: 60, width: 200, height: 32 };

    await withFakePage(doc, () => {
      assert.deepEqual(fillPage({ mode: 'open', doc: 'tc3' }), { ok: true });
      assert.deepEqual(fillPage({ mode: 'look', doc: 'tc3', mark: 'm3' }), { stop: 'several' });

      ua.focus();
      assert.deepEqual(fillPage({ mode: 'look', doc: 'tc3', mark: 'm4' }), {
        url: 'https://namecheap.example.test/two-logins',
        hasUser: true,
        hasPassword: true,
        destinations: [],
      });
      assert.deepEqual(
        fillPage({
          mode: 'fill',
          mark: 'm4',
          url: 'https://namecheap.example.test/two-logins',
          destinations: [],
          username: 'mira',
          password: 'pw-col-a',
          deadline: Date.now() + 5000,
        }),
        { ok: true },
      );
      assert.equal(ua.value, 'mira');
      assert.equal(pa.value, 'pw-col-a');
      assert.equal(ub.value, '');
      assert.equal(pb.value, '');
    });
  });
});
