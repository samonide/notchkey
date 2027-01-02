import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  MAX_SHADOW_DEPTH,
  openShadowOf,
  parentElementCrossingOpenShadow,
  queryAllOpenShadow,
} from '../src/content/shadow-dom.js';
import {
  collectFormFieldDescriptors,
  FILL_CARD_MSG,
  FILL_IDENTITY_MSG,
  handleCardIdentityFillMessage,
} from '../src/content/card-identity-fill.js';
import {
  collectScopedInputs,
  detectErrorIndicator,
  detectPageSignals,
} from '../src/content/autosave.js';

function matchesSelector(el: FakeEl, rawSelector: string): boolean {
  const parts = rawSelector.split(',').map((s) => s.trim()).filter(Boolean);
  return parts.some((sel) => matchesSingleSelector(el, sel));
}

function matchesSingleSelector(el: FakeEl, sel: string): boolean {
  if (sel === '*') return true;
  const tagMatch = /^([a-z0-9-]+)?((?:\[[^\]]+\])*)$/i.exec(sel);
  if (!tagMatch) return false;
  const [, tag, attrBlock] = tagMatch;
  if (tag && el.tagName.toLowerCase() !== tag.toLowerCase()) return false;
  if (!attrBlock) return true;
  const attrRe = /\[([a-z0-9_-]+)(?:(~?=)"([^"]*)")?\]/gi;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(attrBlock)) !== null) {
    const name = m[1];
    const op = m[2];
    const expected = m[3] ?? '';
    if (!name) return false;
    const actual = el.getAttribute(name);
    if (actual === null) return false;
    if (op === '=' && actual !== expected) return false;
    if (op === '~=' && !actual.split(/\s+/).includes(expected)) return false;
  }
  return true;
}

class FakeShadow {
  readonly nodeType = 11;
  readonly mode: 'open' | 'closed';
  readonly host: FakeEl;
  readonly children: FakeEl[] = [];

  constructor(host: FakeEl, mode: 'open' | 'closed') {
    this.host = host;
    this.mode = mode;
  }

  appendChild(child: FakeEl): FakeEl {
    child.parentElement = null;
    child.parentNode = this;
    child.rootNode = this;
    this.children.push(child);
    return child;
  }

  querySelectorAll(selector: string): FakeEl[] {
    const out: FakeEl[] = [];
    const walk = (node: FakeEl): void => {
      if (matchesSelector(node, selector)) out.push(node);
      for (const ch of node.children) walk(ch);
    };
    for (const ch of this.children) walk(ch);
    return out;
  }

  querySelector(selector: string): FakeEl | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

class FakeEl {
  readonly nodeType = 1;
  readonly tagName: string;
  readonly attrs: Record<string, string>;
  readonly children: FakeEl[] = [];
  readonly events: string[] = [];
  parentElement: FakeEl | null = null;
  parentNode: FakeEl | FakeShadow | null = null;
  rootNode: FakeEl | FakeShadow | FakeDoc | null = null;
  value = '';
  disabled = false;
  readOnly = false;
  hidden = false;
  inert = false;
  selectedIndex = -1;
  textContent = '';
  style: { display?: string; visibility?: string; opacity?: string } = {};
  rect: { width: number; height: number } = { width: 180, height: 32 };
  private _openShadow: FakeShadow | null = null;
  private _customShadowGetter: (() => FakeShadow | null) | null = null;

  constructor(
    tagName: string,
    attrs: Record<string, string> = {},
    opts: { textContent?: string; value?: string; rect?: { width: number; height: number } } = {},
  ) {
    this.tagName = tagName.toUpperCase();
    this.attrs = { ...attrs };
    this.textContent = opts.textContent ?? '';
    this.value = opts.value ?? '';
    if (opts.rect) this.rect = opts.rect;
  }

  get id(): string {
    return this.attrs.id ?? '';
  }

  get name(): string {
    return this.attrs.name ?? '';
  }

  get type(): string {
    return this.attrs.type ?? (this.tagName === 'INPUT' ? 'text' : '');
  }

  get autocomplete(): string {
    return this.attrs.autocomplete ?? '';
  }

  get placeholder(): string {
    return this.attrs.placeholder ?? '';
  }

  get shadowRoot(): FakeShadow | null {
    if (this._customShadowGetter) return this._customShadowGetter();
    return this._openShadow;
  }

  setShadowGetter(fn: () => FakeShadow | null): void {
    this._customShadowGetter = fn;
  }

  attachShadow(init: { mode: 'open' | 'closed' }): FakeShadow {
    const sr = new FakeShadow(this, init.mode);
    if (init.mode === 'open') this._openShadow = sr;
    return sr;
  }

  appendChild(child: FakeEl): FakeEl {
    child.parentElement = this;
    child.parentNode = this;
    child.rootNode = this.rootNode;
    this.children.push(child);
    return child;
  }

  getRootNode(): FakeEl | FakeShadow | FakeDoc {
    let cur: FakeEl | FakeShadow | FakeDoc | null = this;
    while (cur && !(cur instanceof FakeShadow) && !(cur instanceof FakeDoc)) {
      if (cur.rootNode) return cur.rootNode;
      cur = cur.parentNode ?? cur.parentElement;
    }
    return cur ?? this;
  }

  getAttribute(name: string): string | null {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? (this.attrs[name] ?? null) : null;
  }

  hasAttribute(name: string): boolean {
    return Object.prototype.hasOwnProperty.call(this.attrs, name);
  }

  getBoundingClientRect(): { width: number; height: number } {
    return this.rect;
  }

  dispatchEvent(ev: Event): boolean {
    this.events.push(ev.type);
    return true;
  }

  querySelectorAll(selector: string): FakeEl[] {
    const out: FakeEl[] = [];
    const walk = (node: FakeEl): void => {
      if (matchesSelector(node, selector)) out.push(node);
      for (const ch of node.children) walk(ch);
    };
    for (const ch of this.children) walk(ch);
    return out;
  }

  querySelector(selector: string): FakeEl | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

class FakeForm extends FakeEl {
  constructor(attrs: Record<string, string> = {}) {
    super('form', attrs);
  }

  get elements(): FakeEl[] {
    // Mirrors native HTMLFormElement.elements: light-DOM controls only (unaffected by JS querySelectorAll clobbering).
    return FakeEl.prototype.querySelectorAll.call(this, 'input, select, textarea, button');
  }
}

class FakeDoc {
  readonly nodeType = 9;
  readonly body = new FakeEl('body');
  readonly defaultView = {
    getComputedStyle: (el: FakeEl) => ({
      display: el.style.display ?? 'block',
      visibility: el.style.visibility ?? 'visible',
      opacity: el.style.opacity ?? '1',
    }),
  };

  constructor() {
    this.body.rootNode = this;
  }

  querySelectorAll(selector: string): FakeEl[] {
    return this.body.querySelectorAll(selector);
  }

  querySelector(selector: string): FakeEl | null {
    return this.body.querySelector(selector);
  }
}

function buildNestedOpenShadowChain(parent: FakeEl, depth: number): FakeShadow {
  let curHost = new FakeEl(`wc-level-1`);
  parent.appendChild(curHost);
  let curShadow = curHost.attachShadow({ mode: 'open' });
  for (let i = 2; i <= depth; i += 1) {
    const nextHost = new FakeEl(`wc-level-${i}`);
    curShadow.appendChild(nextHost);
    curShadow = nextHost.attachShadow({ mode: 'open' });
  }
  return curShadow;
}

describe('Bounded open Shadow DOM traversal helper', () => {
  it('traverses nested open shadow roots up to MAX_SHADOW_DEPTH and stops before deeper roots', () => {
    const doc = new FakeDoc();
    const atCap = buildNestedOpenShadowChain(doc.body, MAX_SHADOW_DEPTH);
    const inputAtCap = new FakeEl('input', { id: 'depth-cap' });
    atCap.appendChild(inputAtCap);

    const beyondHost = new FakeEl('wc-too-deep');
    atCap.appendChild(beyondHost);
    const beyondShadow = beyondHost.attachShadow({ mode: 'open' });
    const inputBeyondCap = new FakeEl('input', { id: 'depth-overflow' });
    beyondShadow.appendChild(inputBeyondCap);

    const found = queryAllOpenShadow(doc as unknown as Document, 'input');
    assert.deepEqual(
      found.map((el) => el.id),
      ['depth-cap'],
    );
  });

  it('ignores closed shadow roots, throwing shadow getters, cycles, and skipped hosts', () => {
    const doc = new FakeDoc();

    const closedHost = new FakeEl('nk-closed-host');
    const closedSr = closedHost.attachShadow({ mode: 'closed' });
    closedSr.appendChild(new FakeEl('input', { id: 'secret-ui' }));
    doc.body.appendChild(closedHost);

    const throwingHost = new FakeEl('bad-host');
    throwingHost.setShadowGetter(() => {
      throw new Error('blocked');
    });
    doc.body.appendChild(throwingHost);
    assert.equal(openShadowOf(throwingHost as unknown as Element), null);

    const skippedHost = new FakeEl('own-prompt-host');
    const skippedSr = skippedHost.attachShadow({ mode: 'open' });
    skippedSr.appendChild(new FakeEl('input', { id: 'skipped-input' }));
    doc.body.appendChild(skippedHost);

    const cycleHost = new FakeEl('cycle-host');
    const cycleSr = cycleHost.attachShadow({ mode: 'open' });
    const okInput = new FakeEl('input', { id: 'ok-input' });
    const backHost = new FakeEl('back-host');
    backHost.setShadowGetter(() => cycleSr);
    cycleSr.appendChild(okInput);
    cycleSr.appendChild(backHost);
    doc.body.appendChild(cycleHost);

    const found = queryAllOpenShadow(doc as unknown as Document, 'input', {
      skipElements: new Set([skippedHost as unknown as Element]),
    });
    assert.deepEqual(
      found.map((el) => el.id),
      ['ok-input'],
    );
  });

  it('enforces maxVisitedNodes and never touches iframe documents', () => {
    const doc = new FakeDoc();
    let iframeAccessed = false;
    const iframe = new FakeEl('iframe');
    Object.defineProperty(iframe, 'contentDocument', {
      get() {
        iframeAccessed = true;
        return new FakeDoc();
      },
    });
    doc.body.appendChild(iframe);

    for (let i = 0; i < 10; i += 1) {
      doc.body.appendChild(new FakeEl('div'));
    }
    const lateHost = new FakeEl('late-wc');
    const lateSr = lateHost.attachShadow({ mode: 'open' });
    lateSr.appendChild(new FakeEl('input', { id: 'after-cap' }));
    doc.body.appendChild(lateHost);

    const found = queryAllOpenShadow(doc as unknown as Document, 'input', {
      maxVisitedNodes: 5,
    });
    assert.deepEqual(found, []);
    assert.equal(iframeAccessed, false);
  });

  it('crosses open shadow boundary to host element and stops at closed shadow boundary', () => {
    const openHost = new FakeEl('open-host');
    const openSr = openHost.attachShadow({ mode: 'open' });
    const openChild = new FakeEl('input');
    openSr.appendChild(openChild);
    assert.equal(
      parentElementCrossingOpenShadow(openChild as unknown as Element),
      openHost as unknown as Element,
    );

    const closedHost = new FakeEl('closed-host');
    const closedSr = closedHost.attachShadow({ mode: 'closed' });
    const closedChild = new FakeEl('input');
    closedSr.appendChild(closedChild);
    assert.equal(
      parentElementCrossingOpenShadow(closedChild as unknown as Element),
      null,
    );
  });
});

describe('Card and identity fill across open Shadow DOM', () => {
  it('discovers and fills card fields inside open shadow roots and stops past depth cap', () => {
    const doc = new FakeDoc();
    const outer = new FakeEl('checkout-widget');
    doc.body.appendChild(outer);
    const sr = outer.attachShadow({ mode: 'open' });

    const numLabel = new FakeEl('label', { for: 'cc-num' }, { textContent: 'Card number' });
    const ccNum = new FakeEl('input', { id: 'cc-num', autocomplete: 'cc-number' });
    const ccName = new FakeEl('input', { id: 'cc-name', autocomplete: 'cc-name' });
    const ccExp = new FakeEl('input', { id: 'cc-exp', autocomplete: 'cc-exp' });
    const ccCsc = new FakeEl('input', { id: 'cc-csc', type: 'password', autocomplete: 'cc-csc' });
    sr.appendChild(numLabel);
    sr.appendChild(ccNum);
    sr.appendChild(ccName);
    sr.appendChild(ccExp);
    sr.appendChild(ccCsc);

    const deepShadow = buildNestedOpenShadowChain(doc.body, MAX_SHADOW_DEPTH);
    const deepZip = new FakeEl('input', { id: 'deep-cc-exp', autocomplete: 'cc-name' });
    const overflowHost = new FakeEl('wc-overflow');
    deepShadow.appendChild(deepZip);
    deepShadow.appendChild(overflowHost);
    const overflowSr = overflowHost.attachShadow({ mode: 'open' });
    const overflowInput = new FakeEl('input', { id: 'too-deep', autocomplete: 'cc-number' });
    overflowSr.appendChild(overflowInput);

    const closedHost = new FakeEl('closed-card');
    const closedSr = closedHost.attachShadow({ mode: 'closed' });
    const closedNum = new FakeEl('input', { id: 'closed-num', autocomplete: 'cc-number' });
    closedSr.appendChild(closedNum);
    doc.body.appendChild(closedHost);

    const descriptors = collectFormFieldDescriptors(doc as unknown as Document);
    const ids = descriptors.map((c) => c.descriptor.id);
    assert.deepEqual(ids, ['cc-num', 'cc-name', 'cc-exp', 'cc-csc', 'deep-cc-exp']);
    assert.equal(descriptors[0]!.descriptor.label, 'Card number');

    const res = handleCardIdentityFillMessage(
      {
        type: FILL_CARD_MSG,
        data: {
          cardholderName: 'Ada Lovelace',
          number: '4111111111111111',
          expMonth: '08',
          expYear: '2029',
          code: '739',
        },
        includeCvv: true,
      },
      doc as unknown as Document,
    );
    assert.deepEqual(res, { ok: true, filledCount: 5, skippedCount: 0 });
    assert.equal(ccNum.value, '4111111111111111');
    assert.equal(ccName.value, 'Ada Lovelace');
    assert.equal(ccExp.value, '08/29');
    assert.equal(ccCsc.value, '739');
    assert.equal(deepZip.value, 'Ada Lovelace');
    assert.equal(overflowInput.value, '');
    assert.equal(closedNum.value, '');
  });

  it('inherits aria-hidden, inert, and captcha wrapper checks across open shadow hosts', () => {
    const doc = new FakeDoc();

    const hiddenHost = new FakeEl('hidden-wc', { 'aria-hidden': 'true' });
    hiddenHost.attachShadow({ mode: 'open' }).appendChild(
      new FakeEl('input', { id: 'aria-blocked', autocomplete: 'email' }),
    );
    doc.body.appendChild(hiddenHost);

    const inertHost = new FakeEl('inert-wc', { inert: '' });
    inertHost.attachShadow({ mode: 'open' }).appendChild(
      new FakeEl('input', { id: 'inert-blocked', autocomplete: 'name' }),
    );
    doc.body.appendChild(inertHost);

    const captchaWrap = new FakeEl('div', { class: 'cf-turnstile-wrap' });
    const captchaHost = new FakeEl('captcha-wc');
    captchaHost.attachShadow({ mode: 'open' }).appendChild(
      new FakeEl('input', { id: 'captcha-blocked', autocomplete: 'tel' }),
    );
    captchaWrap.appendChild(captchaHost);
    doc.body.appendChild(captchaWrap);

    const okHost = new FakeEl('profile-wc');
    const okEmail = new FakeEl('input', { id: 'ok-email', type: 'email', autocomplete: 'email' });
    okHost.attachShadow({ mode: 'open' }).appendChild(okEmail);
    doc.body.appendChild(okHost);

    const res = handleCardIdentityFillMessage(
      {
        type: FILL_IDENTITY_MSG,
        data: { firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.test', phone: '555-0100' },
      },
      doc as unknown as Document,
    );
    assert.deepEqual(res, { ok: true, filledCount: 1, skippedCount: 3 });
    assert.equal(okEmail.value, 'ada@example.test');
  });
});

describe('Autosave scoping and signal detection across open Shadow DOM', () => {
  function withFakeGlobals(doc: FakeDoc, fn: () => void): void {
    const g = globalThis as Record<string, unknown>;
    const prevElement = g.Element;
    const prevForm = g.HTMLFormElement;
    const prevWindow = g.window;
    const prevDocument = g.document;
    g.Element = FakeEl;
    g.HTMLFormElement = FakeForm;
    g.document = doc;
    g.window = {
      location: { href: 'https://app.example.test/login' },
      getComputedStyle: (el: FakeEl) => doc.defaultView.getComputedStyle(el),
    };
    try {
      fn();
    } finally {
      if (prevElement === undefined) delete g.Element;
      else g.Element = prevElement;
      if (prevForm === undefined) delete g.HTMLFormElement;
      else g.HTMLFormElement = prevForm;
      if (prevWindow === undefined) delete g.window;
      else g.window = prevWindow;
      if (prevDocument === undefined) delete g.document;
      else g.document = prevDocument;
    }
  }

  it('collectScopedInputs collects shadow-nested username and password inputs without duplicates', () => {
    const doc = new FakeDoc();
    const form = new FakeForm();
    const lightUser = new FakeEl('input', { id: 'light-user', type: 'text', autocomplete: 'username' });
    form.appendChild(lightUser);

    const pwComponent = new FakeEl('pw-field');
    const shadowPw = new FakeEl('input', {
      id: 'shadow-pass',
      type: 'password',
      autocomplete: 'current-password',
    });
    pwComponent.attachShadow({ mode: 'open' }).appendChild(shadowPw);
    form.appendChild(pwComponent);

    const skippedHost = new FakeEl('nk-prompt-host');
    skippedHost.attachShadow({ mode: 'open' }).appendChild(
      new FakeEl('input', { id: 'own-input', type: 'text' }),
    );
    form.appendChild(skippedHost);

    const closedHost = new FakeEl('closed-field');
    closedHost.attachShadow({ mode: 'closed' }).appendChild(
      new FakeEl('input', { id: 'closed-input', type: 'password' }),
    );
    form.appendChild(closedHost);
    doc.body.appendChild(form);

    withFakeGlobals(doc, () => {
      const formInputs = collectScopedInputs(
        form as unknown as Element,
        new Set([skippedHost as unknown as Element]),
      );
      assert.deepEqual(
        formInputs.map((i) => i.id),
        ['light-user', 'shadow-pass'],
      );

      // Works directly when a custom element host is passed as container.
      const wcInputs = collectScopedInputs(pwComponent as unknown as Element);
      assert.deepEqual(
        wcInputs.map((i) => i.id),
        ['shadow-pass'],
      );
    });
  });

  it('detectPageSignals finds password and OTP inputs inside open shadow roots only', () => {
    const doc = new FakeDoc();
    const closedHost = new FakeEl('closed-auth');
    closedHost.attachShadow({ mode: 'closed' }).appendChild(
      new FakeEl('input', { id: 'closed-pw', type: 'password' }),
    );
    doc.body.appendChild(closedHost);

    withFakeGlobals(doc, () => {
      assert.deepEqual(detectPageSignals(doc as unknown as Document), {
        hasVisiblePassword: false,
        hasOtpChallenge: false,
      });

      const loginHost = new FakeEl('login-card');
      const pw = new FakeEl('input', { id: 'shadow-pw', type: 'password' });
      loginHost.attachShadow({ mode: 'open' }).appendChild(pw);
      doc.body.appendChild(loginHost);

      assert.deepEqual(detectPageSignals(doc as unknown as Document), {
        hasVisiblePassword: true,
        hasOtpChallenge: false,
      });

      // Skipped host is ignored.
      assert.deepEqual(
        detectPageSignals(doc as unknown as Document, new Set([loginHost as unknown as Element])),
        {
          hasVisiblePassword: false,
          hasOtpChallenge: false,
        },
      );

      const otpHost = new FakeEl('otp-card');
      const otpInput = new FakeEl('input', {
        id: 'otp-code',
        inputmode: 'numeric',
        maxlength: '6',
        name: 'totp_code',
      });
      otpHost.attachShadow({ mode: 'open' }).appendChild(otpInput);
      doc.body.appendChild(otpHost);

      assert.deepEqual(detectPageSignals(doc as unknown as Document), {
        hasVisiblePassword: true,
        hasOtpChallenge: true,
      });
    });
  });

  it('detectErrorIndicator finds alert banners inside open shadow roots and skips closed/own hosts', () => {
    const doc = new FakeDoc();
    const closedHost = new FakeEl('closed-banner');
    closedHost.attachShadow({ mode: 'closed' }).appendChild(
      new FakeEl('div', { role: 'alert' }, { textContent: 'Invalid password' }),
    );
    doc.body.appendChild(closedHost);

    const openBannerHost = new FakeEl('auth-banner');
    openBannerHost.attachShadow({ mode: 'open' }).appendChild(
      new FakeEl('div', { 'aria-live': 'assertive' }, { textContent: 'Incorrect username or password' }),
    );
    doc.body.appendChild(openBannerHost);

    withFakeGlobals(doc, () => {
      assert.equal(detectErrorIndicator(doc as unknown as Document), true);
      assert.equal(
        detectErrorIndicator(
          doc as unknown as Document,
          new Set([openBannerHost as unknown as Element]),
        ),
        false,
      );
    });
  });

  it('uses prototype querySelectorAll even when own querySelectorAll properties are clobbered', () => {
    const doc = new FakeDoc();
    const form = new FakeForm();
    const widget = new FakeEl('auth-widget');
    const sr = widget.attachShadow({ mode: 'open' });
    const realPw = new FakeEl('input', { id: 'real-shadow-pw', type: 'password' });
    const spoofed = new FakeEl('input', { id: 'spoofed-pw', type: 'password' });
    sr.appendChild(realPw);
    form.appendChild(widget);
    doc.body.appendChild(form);

    Object.defineProperty(doc, 'querySelectorAll', {
      configurable: true,
      value: () => {
        throw new Error('clobbered document.querySelectorAll');
      },
    });
    Object.defineProperty(form, 'querySelectorAll', {
      configurable: true,
      value: () => [spoofed],
    });
    Object.defineProperty(sr, 'querySelectorAll', {
      configurable: true,
      value: () => [spoofed],
    });

    const g = globalThis as Record<string, unknown>;
    const prevDocCtor = g.Document;
    const prevShadowCtor = g.ShadowRoot;
    const prevElCtor = g.Element;
    g.Document = FakeDoc;
    g.ShadowRoot = FakeShadow;
    g.Element = FakeEl;
    try {
      withFakeGlobals(doc, () => {
        const fromDoc = queryAllOpenShadow(doc as unknown as Document, 'input[type="password"]');
        assert.deepEqual(
          fromDoc.map((el) => el.id),
          ['real-shadow-pw'],
        );

        const fromForm = queryAllOpenShadow(form as unknown as Element, 'input[type="password"]');
        assert.deepEqual(
          fromForm.map((el) => el.id),
          ['real-shadow-pw'],
        );

        const scoped = collectScopedInputs(form as unknown as Element);
        assert.deepEqual(
          scoped.map((el) => el.id),
          ['real-shadow-pw'],
        );
      });
    } finally {
      if (prevDocCtor === undefined) delete g.Document;
      else g.Document = prevDocCtor;
      if (prevShadowCtor === undefined) delete g.ShadowRoot;
      else g.ShadowRoot = prevShadowCtor;
      if (prevElCtor === undefined) delete g.Element;
      else g.Element = prevElCtor;
    }
  });
});
