import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  classifyField,
  snapshotInputElement,
  type FieldSnapshot,
} from '../src/content/field-policy.js';
import { createInlineHandler } from '../src/background/inline.js';
import { createAutoSaveHandler } from '../src/background/autosave.js';
import { buildShadowStyles, isRectInsideViewport } from '../src/content/ui.js';
import { requestHostPermissions } from '../src/popup/permissions.js';
import { INLINE_SCRIPT_FILE } from '../src/types/inline.js';
import { AUTOSAVE_SCRIPT_FILE } from '../src/types/autosave.js';
import type { WebExtApi } from '../src/platform/ext.js';

function baseField(overrides: Partial<FieldSnapshot> = {}): FieldSnapshot {
  return {
    tagName: 'INPUT',
    inputType: 'text',
    autocomplete: '',
    name: 'LoginUserName',
    id: 'login-user',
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

class FakeElement {
  tagName: string;
  attrs = new Map<string, string>();
  parentElement: FakeElement | null = null;
  children: FakeElement[] = [];
  hidden = false;
  constructor(tag: string, attrs: Record<string, string> = {}) {
    this.tagName = tag.toUpperCase();
    for (const [k, v] of Object.entries(attrs)) this.attrs.set(k.toLowerCase(), v);
  }
  appendChild<T extends FakeElement>(child: T): T {
    child.parentElement = this;
    this.children.push(child);
    return child;
  }
  getAttribute(name: string): string | null {
    return this.attrs.get(name.toLowerCase()) ?? null;
  }
  hasAttribute(name: string): boolean {
    return this.attrs.has(name.toLowerCase());
  }
  matches(sel: string): boolean {
    if (sel === ':disabled') return this.hasAttribute('disabled');
    if (sel === 'input') return this.tagName === 'INPUT';
    if (sel === 'input[type="password"]') {
      return this.tagName === 'INPUT' && (this.getAttribute('type') ?? 'text').toLowerCase() === 'password';
    }
    if (sel === '.g-recaptcha') return (this.getAttribute('class') ?? '').includes('g-recaptcha');
    if (sel === '.h-captcha') return (this.getAttribute('class') ?? '').includes('h-captcha');
    if (sel === '.cf-turnstile') return (this.getAttribute('class') ?? '').includes('cf-turnstile');
    if (sel === '[data-sitekey]') return this.hasAttribute('data-sitekey');
    if (sel === 'iframe[src*="recaptcha"]') {
      return this.tagName === 'IFRAME' && (this.getAttribute('src') ?? '').includes('recaptcha');
    }
    if (sel === 'iframe[src*="hcaptcha"]') {
      return this.tagName === 'IFRAME' && (this.getAttribute('src') ?? '').includes('hcaptcha');
    }
    if (sel === 'iframe[src*="turnstile"]') {
      return this.tagName === 'IFRAME' && (this.getAttribute('src') ?? '').includes('turnstile');
    }
    return false;
  }
  querySelector(selector: string): FakeElement | null {
    const parts = selector.split(',').map((s) => s.trim());
    const stack = [...this.children];
    while (stack.length > 0) {
      const node = stack.shift()!;
      if (parts.some((p) => node.matches(p))) return node;
      stack.unshift(...node.children);
    }
    return null;
  }
  querySelectorAll(selector: string): FakeElement[] {
    const parts = selector.split(',').map((s) => s.trim());
    const out: FakeElement[] = [];
    const stack = [...this.children];
    while (stack.length > 0) {
      const node = stack.shift()!;
      if (parts.some((p) => node.matches(p))) out.push(node);
      stack.unshift(...node.children);
    }
    return out;
  }
  getBoundingClientRect() {
    return { width: 240, height: 36, top: 10, left: 10, right: 250, bottom: 46 };
  }
  addEventListener() {}
  removeEventListener() {}
  dispatchEvent() {
    return true;
  }
}

class FakeInput extends FakeElement {
  form: FakeForm | null = null;
  get type(): string {
    return this.getAttribute('type') ?? 'text';
  }
  get disabled(): boolean {
    return this.hasAttribute('disabled');
  }
  get readOnly(): boolean {
    return this.hasAttribute('readonly');
  }
  constructor(attrs: Record<string, string> = {}) {
    super('input', attrs);
  }
}

class FakeForm extends FakeElement {
  get elements(): FakeElement[] {
    return this.querySelectorAll('input');
  }
  constructor(attrs: Record<string, string> = {}) {
    super('form', attrs);
  }
}

async function withFakeDom<T>(fn: () => T | Promise<T>): Promise<T> {
  const g = globalThis as Record<string, unknown>;
  const saved = {
    Element: g.Element,
    HTMLInputElement: g.HTMLInputElement,
    HTMLFormElement: g.HTMLFormElement,
    getComputedStyle: g.getComputedStyle,
  };
  g.Element = FakeElement;
  g.HTMLInputElement = FakeInput;
  g.HTMLFormElement = FakeForm;
  g.getComputedStyle = () => ({ display: 'block', visibility: 'visible', opacity: '1' });
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete g[k];
      else g[k] = v;
    }
  }
}

function createMockExtForInjection(activeUrl: string) {
  const local = new Map<string, unknown>();
  const registered = new Map<string, { id: string }>();
  const injected: Array<{ tabId: number; allFrames?: boolean; files?: string[]; world?: string }> = [];

  const ext = {
    runtime: {
      id: 'ext-test-id',
      getURL: (p: string) => `chrome-extension://ext-test-id/${p}`,
    },
    storage: {
      local: {
        async get(keys?: string | string[] | null) {
          const out: Record<string, unknown> = {};
          if (!keys) return Object.fromEntries(local);
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (local.has(k)) out[k] = structuredClone(local.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) local.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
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
    tabs: {
      async query() {
        return [{ id: 42, url: activeUrl, active: true }];
      },
      onRemoved: { addListener() {} },
      onUpdated: { addListener() {} },
    },
    permissions: {
      async contains() { return true; },
      onRemoved: { addListener() {} },
    },
    alarms: {
      create() {},
      async clear() { return true; },
      onAlarm: { addListener() {} },
    },
    scripting: {
      async getRegisteredContentScripts(filter?: { ids?: string[] }) {
        return [...registered.values()].filter((s) => !filter?.ids || filter.ids.includes(s.id));
      },
      async registerContentScripts(scripts: Array<{ id: string }>) {
        for (const s of scripts) registered.set(s.id, s);
      },
      async unregisterContentScripts(filter?: { ids?: string[] }) {
        for (const id of filter?.ids ?? []) registered.delete(id);
      },
      async executeScript(injection: { target: { tabId: number; allFrames?: boolean }; files?: string[]; world?: string }) {
        injected.push({
          tabId: injection.target.tabId,
          allFrames: injection.target.allFrames,
          files: injection.files,
          world: injection.world,
        });
        return [];
      },
    },
  } as unknown as WebExtApi;

  return { ext, local, registered, injected };
}

describe('Real-world inline autofill regressions (Namecheap class)', () => {
  it('Bug 1: login form with sibling CAPTCHA widget keeps username & password eligible, while input inside CAPTCHA stays excluded', async () => {
    await withFakeDom(() => {
      const form = new FakeForm();
      const user = form.appendChild(new FakeInput({ type: 'text', name: 'LoginUserName' }));
      user.form = form;
      const pass = form.appendChild(new FakeInput({ type: 'password', name: 'LoginPassword' }));
      pass.form = form;
      const captchaDiv = form.appendChild(new FakeElement('div', { class: 'g-recaptcha', 'data-sitekey': 'abc' }));
      const captchaInput = captchaDiv.appendChild(new FakeInput({ type: 'text', name: 'response' }));
      captchaInput.form = form;

      const userSnap = snapshotInputElement(user);
      const passSnap = snapshotInputElement(pass);
      const insideSnap = snapshotInputElement(captchaInput);
      assert.ok(userSnap && passSnap && insideSnap);

      assert.equal(userSnap.hasCaptchaWrapper, false);
      assert.equal(passSnap.hasCaptchaWrapper, false);
      assert.deepEqual(classifyField(userSnap), { eligible: true, kind: 'username' });
      assert.deepEqual(classifyField(passSnap), { eligible: true, kind: 'password' });

      assert.equal(insideSnap.hasCaptchaWrapper, true);
      assert.deepEqual(classifyField(insideSnap), { eligible: false, reason: 'captcha' });
    });
  });

  it('Bug 2: autocomplete=off allows login username when a password field is present, while keeping username-only excluded', () => {
    assert.deepEqual(
      classifyField(baseField({ autocomplete: 'off', hasPassword: true, isLoginForm: true })),
      { eligible: true, kind: 'username' },
    );
    assert.deepEqual(
      classifyField(baseField({ formAutocomplete: 'off', hasPassword: true, isLoginForm: true })),
      { eligible: true, kind: 'username' },
    );
    assert.deepEqual(
      classifyField(baseField({ autocomplete: 'off', hasPassword: false, isLoginForm: false })),
      { eligible: false, reason: 'autocomplete_off' },
    );
  });

  it('Bug 3: enabling inline/autosave injects scripts into the active HTTP(S) tab, and content script evaluates already-focused input', async () => {
    const inlineMock = createMockExtForInjection('https://www.namecheap.com/myaccount/login/');
    const inlineHandler = createInlineHandler({
      ext: inlineMock.ext,
      isUnlocked: async () => true,
      matchPage: async () => ({ ok: true, coreAvailable: true, totalMatched: 0, matches: [] }),
      registrableDomain: () => null,
    });
    const setRes = await inlineHandler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(setRes.ok, true);
    assert.deepEqual(inlineMock.injected, [
      { tabId: 42, allFrames: false, files: [INLINE_SCRIPT_FILE], world: 'ISOLATED' },
    ]);

    const autoMock = createMockExtForInjection('https://www.namecheap.com/myaccount/login/');
    const autoHandler = createAutoSaveHandler({
      ext: autoMock.ext,
      getSession: async () => null,
      isUnlocked: async () => true,
      registrableDomain: () => null,
    });
    assert.equal(await autoHandler.syncScriptRegistration(true), true);
    assert.deepEqual(autoMock.injected, [
      { tabId: 42, allFrames: false, files: [AUTOSAVE_SCRIPT_FILE], world: 'ISOLATED' },
    ]);

    // Non-HTTP(S) active tab must not be injected.
    const internalMock = createMockExtForInjection('chrome://settings/');
    const internalHandler = createInlineHandler({
      ext: internalMock.ext,
      isUnlocked: async () => true,
      matchPage: async () => ({ ok: true, coreAvailable: true, totalMatched: 0, matches: [] }),
      registrableDomain: () => null,
    });
    await internalHandler.handleMessage({ type: 'setInlineSettings', enabled: true });
    assert.equal(internalMock.injected.length, 0);

    // Content script checks document.activeElement right after installListeners().
    const inlineSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/content/inline.ts'),
      'utf8',
    );
    assert.match(inlineSrc, /installListeners\(\);\s*[\s\S]{0,300}document\.activeElement/);
  });

  it('Bug 4: form-less login card adjacent to signup card does not bleed new-password into login', async () => {
    await withFakeDom(() => {
      const root = new FakeElement('main', { id: 'root' });
      const page = root.appendChild(new FakeElement('section', { id: 'page' }));
      const outer = page.appendChild(new FakeElement('div', { id: 'outer' }));
      const loginCard = outer.appendChild(new FakeElement('div', { id: 'login-card' }));
      const loginUser = loginCard.appendChild(new FakeInput({ type: 'text', name: 'LoginUserName' }));
      const loginPass = loginCard.appendChild(new FakeInput({ type: 'password', name: 'LoginPassword' }));

      const signupCard = outer.appendChild(new FakeElement('div', { id: 'signup-card' }));
      signupCard.appendChild(new FakeInput({ type: 'email', name: 'Email' }));
      signupCard.appendChild(new FakeInput({ type: 'password', autocomplete: 'new-password' }));

      const userSnap = snapshotInputElement(loginUser);
      const passSnap = snapshotInputElement(loginPass);
      assert.ok(userSnap && passSnap);

      assert.equal(userSnap.isSignup, false);
      assert.equal(passSnap.isSignup, false);
      assert.deepEqual(classifyField(userSnap), { eligible: true, kind: 'username' });
      assert.deepEqual(classifyField(passSnap), { eligible: true, kind: 'password' });
    });
  });

  it('Bug 5: requestHostPermissions falls back to contains() when Chrome MV3 request() throws or returns false, calling request() first', async () => {
    const origins = ['https://*/*', 'http://*/*'];

    // Chrome MV3: host_permissions causes permissions.request() to throw while already granted.
    const throwCalls: string[] = [];
    assert.equal(
      await requestHostPermissions(
        {
          request: async () => {
            throwCalls.push('request');
            throw new Error('Only permissions specified in the manifest may be requested');
          },
          contains: async (perms) => {
            throwCalls.push('contains');
            assert.deepEqual(perms.origins, origins);
            return true;
          },
        },
        origins,
      ),
      true,
    );
    assert.deepEqual(throwCalls, ['request', 'contains']);

    // Denied & not already granted -> stays off.
    const denyCalls: string[] = [];
    assert.equal(
      await requestHostPermissions(
        {
          request: async () => {
            denyCalls.push('request');
            return false;
          },
          contains: async () => {
            denyCalls.push('contains');
            return false;
          },
        },
        origins,
      ),
      false,
    );
    assert.deepEqual(denyCalls, ['request', 'contains']);

    // Throws & not granted -> stays off.
    assert.equal(
      await requestHostPermissions(
        {
          request: async () => {
            throw new Error('denied');
          },
          contains: async () => false,
        },
        origins,
      ),
      false,
    );

    // Granted synchronously by request() (Firefox user gesture) -> returns true without extra contains().
    const grantCalls: string[] = [];
    assert.equal(
      await requestHostPermissions(
        {
          request: async () => {
            grantCalls.push('request');
            return true;
          },
          contains: async () => {
            grantCalls.push('contains');
            return false;
          },
        },
        origins,
      ),
      true,
    );
    assert.deepEqual(grantCalls, ['request']);
  });

  it('Bug 6: isRectInsideViewport tolerates subpixel rounding at fractional zoom while rejecting tampered tiny rects', () => {
    const vp = { width: 1280, height: 720, offsetLeft: 0, offsetTop: 0 };
    assert.equal(
      isRectInsideViewport({ left: 100, top: 100, width: 21.9, height: 21.9 }, vp, 22, 22),
      true,
    );
    assert.equal(
      isRectInsideViewport({ left: 100, top: 100, width: 10, height: 10 }, vp, 22, 22),
      false,
    );
    assert.equal(
      isRectInsideViewport({ left: 100, top: 100, width: 21.9, height: 10 }, vp, 22, 22),
      false,
    );
    assert.equal(
      isRectInsideViewport({ left: 100, top: 100, width: 10, height: 21.9 }, vp, 22, 22),
      false,
    );
  });

  it('Bug 7: buildShadowStyles excludes <style> from all:initial and enforces style { display: none !important; }', () => {
    const css = buildShadowStyles();
    // No selector containing bare `*` may apply `all: initial` (it overrides UA style { display: none }).
    const allInitialRules = [...css.matchAll(/([^{}]+)\{[^}]*all\s*:\s*initial[^}]*\}/g)];
    assert.ok(allInitialRules.length > 0, 'expected all: initial reset rule');
    for (const m of allInitialRules) {
      const rawSelector = m[1] ?? '';
      const parts = rawSelector.split(',').map((s) => s.trim());
      for (const part of parts) {
        assert.notEqual(part, '*', `bare "*" selector must not apply all: initial (got "${rawSelector.trim()}")`);
      }
    }
    assert.match(css, /:host,\s*\*:not\(style\),\s*\*::before,\s*\*::after\s*\{[^}]*all\s*:\s*initial/);
    assert.match(css, /(?:^|\n)\s*style\s*\{\s*display\s*:\s*none\s*!important\s*;?\s*\}/);

    const uiSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/content/ui.ts'), 'utf8');
    assert.equal(/:host,\s*\*,\s*\*::before,\s*\*::after/.test(uiSrc), false);
  });

  it('Bug 8: onVisibilityChange re-evaluates document.activeElement when returning visible while active', () => {
    const inlineSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/content/inline.ts'),
      'utf8',
    );
    const match = inlineSrc.match(/const onVisibilityChange = \(\): void => \{([\s\S]*?)\n  \};/);
    assert.ok(match && match[1], 'missing onVisibilityChange handler');
    const body = match[1];
    assert.match(body, /if\s*\(document\.hidden\)\s*\{?\s*clearActiveUi\(\);/);
    assert.match(body, /else\s+if\s*\(enabled\s*&&\s*!paused\s*&&\s*!locked\s*&&\s*document\.activeElement\s+instanceof\s+HTMLInputElement\)/);
    assert.match(body, /lastTarget\s*=\s*document\.activeElement;\s*scheduleEval\(\);/);
  });
});
