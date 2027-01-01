import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { bytesToUtf8, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV1, encryptV1 } from '../src/crypto/enc-v1.js';
import { buildEdit, type SaveAccount, type StoredItem } from '../src/crypto/save.js';
import { fillPage, type PageArgs } from '../src/fill/page.js';

/** Minimal DOM harness for exercising serialized `fillPage()` offline. */
function runFillPageScenario(opts: {
  inputs: Array<{
    id: string;
    type: 'text' | 'email' | 'password';
    name?: string;
    autocomplete?: string;
    rect?: { x: number; y: number; width: number; height: number };
    hidden?: boolean;
    ariaHidden?: boolean;
    inert?: boolean;
    disabled?: boolean;
    readOnly?: boolean;
    parentHidden?: boolean;
    parentAriaHidden?: boolean;
    parentInert?: boolean;
  }>;
  args: PageArgs;
  initialState?: Record<string, unknown>;
  href?: string;
}) {
  const href = opts.href ?? 'https://accounts.example.test/signin';
  const loc = new URL(href);
  const events: Array<{ id: string; value: string }> = [];

  class FakeNode {
    _parentElement: FakeElement | null = null;
    nodeType = 1;
    get parentElement(): FakeElement | null {
      return this._parentElement;
    }
    set parentElement(v: FakeElement | null) {
      this._parentElement = v;
    }
    contains(other: FakeNode | null): boolean {
      let cur: FakeNode | null = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentElement;
      }
      return false;
    }
  }

  class FakeElement extends FakeNode {
    tagName = 'DIV';
    attrs = new Map<string, string>();
    hidden = false;
    inert = false;
    rect = { x: 20, y: 20, width: 200, height: 32 };
    ownerDocument: FakeDocument | null = null;
    getAttribute(name: string): string | null {
      return this.attrs.get(name) ?? null;
    }
    getBoundingClientRect() {
      return this.rect;
    }
    checkVisibility() {
      return this.rect.width > 0 && this.rect.height > 0;
    }
    scrollIntoView() {}
    getRootNode() {
      return this.ownerDocument;
    }
    querySelectorAll(): FakeElement[] {
      return [];
    }
    matches(_sel: string): boolean {
      return false;
    }
  }

  class FakeForm extends FakeElement {
    override tagName = 'FORM';
  }

  class FakeInput extends FakeElement {
    override tagName = 'INPUT';
    type: string;
    disabled = false;
    readOnly = false;
    isConnected = true;
    labels: FakeElement[] = [];
    form: FakeForm | null;
    private _val = '';
    constructor(
      spec: (typeof opts.inputs)[number],
      form: FakeForm,
      doc: FakeDocument,
    ) {
      super();
      this.type = spec.type;
      this.form = form;
      this.ownerDocument = doc;
      this.attrs.set('id', spec.id);
      if (spec.name) this.attrs.set('name', spec.name);
      if (spec.autocomplete) this.attrs.set('autocomplete', spec.autocomplete);
      if (spec.hidden) {
        this.hidden = true;
        this.attrs.set('hidden', '');
      }
      if (spec.ariaHidden) this.attrs.set('aria-hidden', 'true');
      if (spec.inert) {
        this.inert = true;
        this.attrs.set('inert', '');
      }
      if (spec.disabled) this.disabled = true;
      if (spec.readOnly) this.readOnly = true;
      this.rect = spec.rect ?? { x: 20, y: 20, width: 200, height: 32 };
    }
    get value(): string {
      return this._val;
    }
    set value(v: string) {
      this._val = v;
      events.push({ id: this.attrs.get('id') ?? '', value: v });
    }
    override matches(sel: string): boolean {
      if (sel === ':disabled') return this.disabled;
      return false;
    }
    focus() {}
    dispatchEvent() {
      return true;
    }
    compareDocumentPosition(other: FakeNode): number {
      const idxA = allInputs.indexOf(this);
      const idxB = allInputs.indexOf(other as FakeInput);
      return idxA < idxB ? 4 : 2;
    }
  }

  class FakeDocument {
    nodeType = 9;
    _contentType = 'text/html';
    _baseURI = href;
    _activeElement: FakeElement | null = null;
    defaultView: Record<string, unknown> | null = null;
    get contentType(): string { return this._contentType; }
    get baseURI(): string { return this._baseURI; }
    get activeElement(): FakeElement | null { return this._activeElement; }
    querySelectorAll(selector: string): FakeElement[] {
      if (selector === 'input') return allInputs;
      if (selector === 'textarea' || selector === 'iframe,frame') return [];
      if (selector === '*') return [form, ...wrappers, ...allInputs];
      if (selector === 'button,input[type=submit],input[type=image]') return [];
      return [];
    }
    elementFromPoint(x: number, y: number): FakeElement | null {
      // Return the first input matching the coordinates (simulates hit testing).
      for (const inp of allInputs) {
        if (inp.hidden || inp.inert) continue;
        if (
          x >= inp.rect.x &&
          x <= inp.rect.x + inp.rect.width &&
          y >= inp.rect.y &&
          y <= inp.rect.y + inp.rect.height
        ) {
          return inp;
        }
      }
      return null;
    }
  }

  const doc = new FakeDocument();
  const form = new FakeForm();
  form.ownerDocument = doc;
  const wrappers: FakeElement[] = [];
  const allInputs: FakeInput[] = opts.inputs.map((spec) => {
    const inp = new FakeInput(spec, form, doc);
    if (spec.parentHidden || spec.parentAriaHidden || spec.parentInert) {
      const wrap = new FakeElement();
      wrap.ownerDocument = doc;
      wrap.parentElement = form;
      if (spec.parentHidden) {
        wrap.hidden = true;
        wrap.attrs.set('hidden', '');
      }
      if (spec.parentAriaHidden) wrap.attrs.set('aria-hidden', 'true');
      if (spec.parentInert) {
        wrap.inert = true;
        wrap.attrs.set('inert', '');
      }
      inp.parentElement = wrap;
      wrappers.push(wrap);
    } else {
      inp.parentElement = form;
    }
    return inp;
  });

  class FakeShadowRoot {}
  const savedGlobals = {
    window: (globalThis as Record<string, unknown>).window,
    document: (globalThis as Record<string, unknown>).document,
    location: (globalThis as Record<string, unknown>).location,
    self: (globalThis as Record<string, unknown>).self,
    Node: (globalThis as Record<string, unknown>).Node,
    Element: (globalThis as Record<string, unknown>).Element,
    Document: (globalThis as Record<string, unknown>).Document,
    ShadowRoot: (globalThis as Record<string, unknown>).ShadowRoot,
    HTMLInputElement: (globalThis as Record<string, unknown>).HTMLInputElement,
    getComputedStyle: (globalThis as Record<string, unknown>).getComputedStyle,
    __notchkeyFill: (globalThis as Record<string, unknown>).__notchkeyFill,
  };

  const win: Record<string, unknown> = {
    location: { protocol: loc.protocol, origin: loc.origin, href: loc.href },
    getComputedStyle: () => ({ opacity: '1', filter: '' }),
    HTMLInputElement: FakeInput,
  };
  win.top = win;
  doc.defaultView = win;

  Object.defineProperty(FakeNode, 'DOCUMENT_POSITION_FOLLOWING', { value: 4, configurable: true });
  Object.assign(globalThis, {
    window: win,
    document: doc,
    location: win.location,
    self: { origin: loc.origin },
    Node: FakeNode,
    Element: FakeElement,
    Document: FakeDocument,
    ShadowRoot: FakeShadowRoot,
    HTMLInputElement: FakeInput,
    getComputedStyle: win.getComputedStyle,
    ...(opts.initialState ? { __notchkeyFill: opts.initialState } : {}),
  });

  try {
    const result = fillPage(opts.args);
    return { result, events, inputs: allInputs, state: (globalThis as Record<string, unknown>).__notchkeyFill };
  } finally {
    for (const [k, v] of Object.entries(savedGlobals)) {
      if (v === undefined) delete (globalThis as Record<string, unknown>)[k];
      else (globalThis as Record<string, unknown>)[k] = v;
    }
  }
}

describe('multi-step login continuity (fillPage)', () => {
  it('step 1 fills visible identifier only when password is hidden, aria-hidden, inert, zero-rect, or absent', () => {
    const cases: Array<{ label: string; passSpec: Record<string, unknown> | null }> = [
      { label: 'absent', passSpec: null },
      { label: 'hidden attr', passSpec: { id: 'p', type: 'password', hidden: true } },
      { label: 'aria-hidden', passSpec: { id: 'p', type: 'password', ariaHidden: true } },
      { label: 'inert', passSpec: { id: 'p', type: 'password', inert: true } },
      { label: 'inert ancestor', passSpec: { id: 'p', type: 'password', parentInert: true } },
      { label: 'aria-hidden ancestor', passSpec: { id: 'p', type: 'password', parentAriaHidden: true } },
      { label: 'zero-rect', passSpec: { id: 'p', type: 'password', rect: { x: 0, y: 0, width: 0, height: 0 } } },
    ];

    for (const c of cases) {
      const inputs = [
        { id: 'email', type: 'email' as const, name: 'identifier', autocomplete: 'username' },
        ...(c.passSpec ? [c.passSpec as { id: string; type: 'password' }] : []),
      ];
      const look = runFillPageScenario({
        inputs,
        args: { mode: 'look', doc: 'd1', mark: 'm1' },
        initialState: { doc: 'd1' },
      });
      assert.deepEqual(
        look.result,
        {
          url: 'https://accounts.example.test/signin',
          hasUser: true,
          hasPassword: false,
          destinations: ['https://accounts.example.test'],
        },
        `step 1 look failed for case: ${c.label}`,
      );
    }
  });

  it('step 2 fills password only and never targets or overwrites hidden/aria-hidden/inert/disabled/zero-rect step-1 username', () => {
    const cases: Array<{ label: string; userSpec: Record<string, unknown> }> = [
      { label: 'hidden', userSpec: { id: 'u', type: 'email', autocomplete: 'username', hidden: true } },
      { label: 'aria-hidden', userSpec: { id: 'u', type: 'email', autocomplete: 'username', ariaHidden: true } },
      { label: 'inert', userSpec: { id: 'u', type: 'email', autocomplete: 'username', inert: true } },
      { label: 'inert ancestor', userSpec: { id: 'u', type: 'email', autocomplete: 'username', parentInert: true } },
      { label: 'aria-hidden ancestor', userSpec: { id: 'u', type: 'email', autocomplete: 'username', parentAriaHidden: true } },
      { label: 'disabled', userSpec: { id: 'u', type: 'email', autocomplete: 'username', disabled: true } },
      { label: 'zero-rect', userSpec: { id: 'u', type: 'email', autocomplete: 'username', rect: { x: 0, y: 0, width: 0, height: 0 } } },
    ];

    for (const c of cases) {
      const inputs = [
        c.userSpec as { id: string; type: 'email'; autocomplete: string },
        { id: 'pw', type: 'password' as const, autocomplete: 'current-password', rect: { x: 20, y: 80, width: 200, height: 32 } },
      ];
      const look = runFillPageScenario({
        inputs,
        args: { mode: 'look', doc: 'd2', mark: 'm2' },
        initialState: { doc: 'd2' },
      });
      assert.deepEqual(
        look.result,
        {
          url: 'https://accounts.example.test/signin',
          hasUser: false,
          hasPassword: true,
          destinations: ['https://accounts.example.test'],
        },
        `step 2 look failed for case: ${c.label}`,
      );
    }
  });

  it('standard 2-field visible login form continues to report both username and password', () => {
    const look = runFillPageScenario({
      inputs: [
        { id: 'u', type: 'email', autocomplete: 'username', rect: { x: 20, y: 20, width: 200, height: 32 } },
        { id: 'p', type: 'password', autocomplete: 'current-password', rect: { x: 20, y: 80, width: 200, height: 32 } },
      ],
      args: { mode: 'look', doc: 'd3', mark: 'm3' },
      initialState: { doc: 'd3' },
    });
    assert.deepEqual(look.result, {
      url: 'https://accounts.example.test/signin',
      hasUser: true,
      hasPassword: true,
      destinations: ['https://accounts.example.test'],
    });
  });

  it('step 1 ignores a disabled leftover display chip and fills the single writable identifier input', () => {
    const look = runFillPageScenario({
      inputs: [
        { id: 'old-chip', type: 'text', disabled: true, rect: { x: 20, y: 10, width: 200, height: 28 } },
        { id: 'email', type: 'email', autocomplete: 'username', rect: { x: 20, y: 60, width: 200, height: 32 } },
      ],
      args: { mode: 'look', doc: 'd4', mark: 'm4' },
      initialState: { doc: 'd4' },
    });
    assert.deepEqual(look.result, {
      url: 'https://accounts.example.test/signin',
      hasUser: true,
      hasPassword: false,
      destinations: ['https://accounts.example.test'],
    });
  });
});

describe('encrypted password history preservation (cap 5)', () => {
  it('prepends encrypted old password, preserves unchanged history, and caps at 5 newest entries', async () => {
    const userKey = randomBytes(64);
    const itemKey = randomBytes(64);
    const account: SaveAccount = {
      userKey: { version: 1, rawKey: userKey },
      v2: null,
      userId: 'user-1',
    };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), itemKey);

    let current: StoredItem = {
      id: 'item-hist-1',
      type: 1,
      key: await encryptV1(itemKey, userKey),
      name: await enc('Portal'),
      notes: await enc('note'),
      revisionDate: '2027-01-01T00:00:00.000Z',
      login: {
        username: await enc('ada@example.test'),
        password: await enc('pw-0'),
        totp: null,
        uris: [],
      },
      passwordHistory: null,
    };

    // 1) First password change creates 1 encrypted history entry.
    const t1 = new Date('2027-01-01T01:00:00.000Z');
    const edit1 = await buildEdit(current, { password: 'pw-1' }, account, t1);
    const h1 = edit1.passwordHistory as Array<{ password: string; lastUsedDate: string }>;
    assert.equal(h1.length, 1);
    assert.ok(h1[0]!.password.startsWith('2.'));
    assert.equal(h1[0]!.password.includes('pw-0'), false);
    assert.equal(bytesToUtf8(await decryptV1(h1[0]!.password, itemKey)), 'pw-0');
    assert.equal(h1[0]!.lastUsedDate, t1.toISOString());

    current = {
      ...current,
      login: edit1.login as StoredItem['login'],
      passwordHistory: edit1.passwordHistory,
    };

    // 2) Unchanged password (rename only) preserves passwordHistory verbatim.
    const tRename = new Date('2027-01-01T02:00:00.000Z');
    const editRename = await buildEdit(current, { name: 'Portal Renamed' }, account, tRename);
    assert.deepEqual(editRename.passwordHistory, current.passwordHistory);
    current = { ...current, name: editRename.name as string, passwordHistory: editRename.passwordHistory };

    // 3) Five more password changes (total 6 changes) -> capped at 5 newest entries.
    for (let i = 2; i <= 6; i++) {
      const ti = new Date(`2027-01-01T0${i + 1}:00:00.000Z`);
      const nextEdit = await buildEdit(current, { password: `pw-${i}` }, account, ti);
      current = {
        ...current,
        login: nextEdit.login as StoredItem['login'],
        passwordHistory: nextEdit.passwordHistory,
      };
    }

    const finalHist = current.passwordHistory as Array<{ password: string; lastUsedDate: string }>;
    assert.equal(finalHist.length, 5);
    const decrypted = await Promise.all(
      finalHist.map(async (entry) => bytesToUtf8(await decryptV1(entry.password, itemKey))),
    );
    assert.deepEqual(decrypted, ['pw-5', 'pw-4', 'pw-3', 'pw-2', 'pw-1']);
    assert.equal(JSON.stringify(finalHist).includes('pw-0'), false);
    assert.equal(JSON.stringify(finalHist).includes('pw-5'), false);
  });
});
