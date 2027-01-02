import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  closeOpenCustomSelect,
  COMPACT_MENU_MAX_HEIGHT,
  DEFAULT_MENU_MAX_HEIGHT,
  enhanceCustomSelect,
  enhanceCustomSelects,
  hasOpenCustomSelect,
  shouldFlipUp,
  syncCustomSelect,
} from '../src/shared/custom-select.js';

interface FakeEvent {
  type: string;
  key?: string;
  altKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  bubbles?: boolean;
  target: FakeNode | null;
  defaultPrevented: boolean;
  propagationStopped: boolean;
  preventDefault(): void;
  stopPropagation(): void;
}

type FakeListener = (ev: FakeEvent) => void;

class FakeClassList {
  private set = new Set<string>();
  add(...names: string[]): void {
    for (const n of names) if (n) this.set.add(n);
  }
  remove(...names: string[]): void {
    for (const n of names) this.set.delete(n);
  }
  contains(name: string): boolean {
    return this.set.has(name);
  }
  toggle(name: string, force?: boolean): boolean {
    const next = force === undefined ? !this.set.has(name) : force;
    if (next) this.set.add(name);
    else this.set.delete(name);
    return next;
  }
}

class FakeNode {
  tagName: string;
  id = '';
  private _className = '';
  classList = new FakeClassList();
  dataset: Record<string, string> = {};
  attrs = new Map<string, string>();
  children: FakeNode[] = [];
  parentNode: FakeNode | null = null;
  textContent = '';
  hidden = false;
  disabled = false;
  tabIndex = 0;
  htmlFor = '';
  label = '';
  scrollHeight = 0;
  rect = { top: 100, bottom: 136, left: 20, right: 200, width: 180 };
  focused = false;
  private listeners = new Map<string, Array<{ fn: FakeListener; capture: boolean }>>();
  private _value = '';

  constructor(tagName: string) {
    this.tagName = tagName.toUpperCase();
  }

  get className(): string {
    return this._className;
  }

  set className(v: string) {
    this._className = v;
    this.classList = new FakeClassList();
    for (const part of v.split(/\s+/)) if (part) this.classList.add(part);
  }

  get parentElement(): FakeNode | null {
    return this.parentNode;
  }

  get isConnected(): boolean {
    let cur: FakeNode | null = this;
    while (cur) {
      if (cur.tagName === 'DOCUMENT' || cur.tagName === 'BODY') return true;
      cur = cur.parentNode;
    }
    return false;
  }

  get options(): FakeNode[] {
    const out: FakeNode[] = [];
    for (const c of this.children) {
      if (c.tagName === 'OPTION') out.push(c);
      else if (c.tagName === 'OPTGROUP') {
        for (const sub of c.children) if (sub.tagName === 'OPTION') out.push(sub);
      }
    }
    return out;
  }

  get value(): string {
    return this._value;
  }

  set value(v: string) {
    this._value = v;
  }

  get selectedIndex(): number {
    return this.options.findIndex((o) => o.value === this._value);
  }

  setAttribute(k: string, v: string): void {
    this.attrs.set(k, v);
    if (k === 'class') {
      this.className = v;
      this.classList = new FakeClassList();
      for (const part of v.split(/\s+/)) this.classList.add(part);
    } else if (k === 'id') {
      this.id = v;
    } else if (k === 'for') {
      this.htmlFor = v;
    } else if (k.startsWith('data-')) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());
      this.dataset[camel] = v;
    }
  }

  getAttribute(k: string): string | null {
    if (k === 'class') return this.className || null;
    if (k === 'id') return this.id || null;
    return this.attrs.get(k) ?? null;
  }

  removeAttribute(k: string): void {
    this.attrs.delete(k);
  }

  appendChild<T extends FakeNode>(node: T): T {
    if (node.parentNode) {
      const idx = node.parentNode.children.indexOf(node);
      if (idx >= 0) node.parentNode.children.splice(idx, 1);
    }
    node.parentNode = this;
    this.children.push(node);
    if (this.tagName === 'SELECT' && node.tagName === 'OPTION' && this._value === '') {
      this._value = node.value;
    }
    return node;
  }

  insertBefore<T extends FakeNode>(node: T, ref: FakeNode): T {
    const idx = this.children.indexOf(ref);
    if (idx < 0) return this.appendChild(node);
    node.parentNode = this;
    this.children.splice(idx, 0, node);
    return node;
  }

  contains(other: FakeNode | null): boolean {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  getBoundingClientRect() {
    return this.rect;
  }

  scrollIntoView(): void {
    // no-op for unit tests
  }

  focus(): void {
    this.focused = true;
    const ev = makeEvent('focus', { target: this });
    this.dispatchEvent(ev);
  }

  addEventListener(type: string, fn: FakeListener, capture = false): void {
    const list = this.listeners.get(type) ?? [];
    list.push({ fn, capture: Boolean(capture) });
    this.listeners.set(type, list);
  }

  dispatchEvent(ev: FakeEvent): boolean {
    ev.target = ev.target ?? this;
    const chain: FakeNode[] = [];
    let cur: FakeNode | null = this;
    while (cur) {
      chain.push(cur);
      cur = cur.parentNode;
    }
    for (let i = chain.length - 1; i >= 0; i -= 1) {
      const node = chain[i];
      if (!node) continue;
      const list = node.listeners.get(ev.type) ?? [];
      for (const entry of list) {
        if (!entry.capture) continue;
        entry.fn(ev);
        if (ev.propagationStopped) return !ev.defaultPrevented;
      }
    }
    for (let i = 0; i < chain.length; i += 1) {
      const node = chain[i];
      if (!node) continue;
      const list = node.listeners.get(ev.type) ?? [];
      for (const entry of list) {
        if (entry.capture) continue;
        entry.fn(ev);
        if (ev.propagationStopped) return !ev.defaultPrevented;
      }
      if (!ev.bubbles && i === 0) break;
    }
    return !ev.defaultPrevented;
  }

  private matchesSimple(sel: string): boolean {
    sel = sel.trim();
    if (!sel) return false;
    if (sel.startsWith('#')) return this.id === sel.slice(1);
    if (sel.startsWith('.')) return this.classList.contains(sel.slice(1));
    const attrMatch = /^\[([a-z0-9-]+)(?:="([^"]*)")?\]$/i.exec(sel);
    if (attrMatch && attrMatch[1]) {
      const val = this.getAttribute(attrMatch[1]);
      return attrMatch[2] === undefined ? val !== null : val === attrMatch[2];
    }
    return this.tagName === sel.toUpperCase();
  }

  querySelectorAll(selector: string): FakeNode[] {
    const parts = selector.split(',').map((s) => s.trim()).filter(Boolean);
    const out: FakeNode[] = [];
    const walk = (n: FakeNode) => {
      for (const c of n.children) {
        if (parts.some((p) => c.matchesSimple(p))) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector: string): FakeNode | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

function makeEvent(
  type: string,
  extra: Partial<FakeEvent> = {},
): FakeEvent {
  const ev: FakeEvent = {
    type,
    key: extra.key,
    altKey: extra.altKey,
    ctrlKey: extra.ctrlKey,
    metaKey: extra.metaKey,
    bubbles: extra.bubbles ?? false,
    target: extra.target ?? null,
    defaultPrevented: false,
    propagationStopped: false,
    preventDefault() {
      ev.defaultPrevented = true;
    },
    stopPropagation() {
      ev.propagationStopped = true;
    },
  };
  return ev;
}

class FakeEventCtor {
  type: string;
  bubbles: boolean;
  constructor(type: string, opts?: { bubbles?: boolean }) {
    this.type = type;
    this.bubbles = Boolean(opts?.bubbles);
  }
}

function installFakeDom(viewportHeight = 600, viewportWidth = 400) {
  const doc = new FakeNode('DOCUMENT');
  const docEl = new FakeNode('HTML');
  (docEl as unknown as { clientHeight: number; clientWidth: number }).clientHeight = viewportHeight;
  (docEl as unknown as { clientHeight: number; clientWidth: number }).clientWidth = viewportWidth;
  const body = new FakeNode('BODY');
  doc.appendChild(docEl);
  docEl.appendChild(body);
  (doc as unknown as Record<string, unknown>).documentElement = docEl;
  (doc as unknown as Record<string, unknown>).body = body;
  (doc as unknown as Record<string, unknown>).createElement = (tag: string) => new FakeNode(tag);
  (doc as unknown as Record<string, unknown>).createElementNS = (_ns: string, tag: string) =>
    new FakeNode(tag);

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevEvent = globalThis.Event;
  (globalThis as unknown as { document: unknown }).document = doc;
  (globalThis as unknown as { window: unknown }).window = {
    innerHeight: viewportHeight,
    innerWidth: viewportWidth,
  };
  (globalThis as unknown as { Event: unknown }).Event = FakeEventCtor;

  return {
    doc,
    body,
    restore() {
      closeOpenCustomSelect(false);
      (globalThis as unknown as { document: unknown }).document = prevDoc;
      (globalThis as unknown as { window: unknown }).window = prevWin;
      (globalThis as unknown as { Event: unknown }).Event = prevEvent;
    },
  };
}

function makeSelect(id: string, opts: Array<{ value: string; label: string; disabled?: boolean }>, value?: string) {
  const sel = new FakeNode('SELECT');
  sel.id = id;
  for (const o of opts) {
    const opt = new FakeNode('OPTION');
    opt.value = o.value;
    opt.textContent = o.label;
    opt.disabled = Boolean(o.disabled);
    sel.appendChild(opt);
  }
  if (value !== undefined) sel.value = value;
  return sel;
}

describe('custom themed select pure helpers & asset hygiene', () => {
  it('computes viewport-aware flip-up placement accurately', () => {
    assert.equal(shouldFlipUp({ top: 50, bottom: 86 }, 600, DEFAULT_MENU_MAX_HEIGHT), false);
    assert.equal(shouldFlipUp({ top: 500, bottom: 536 }, 600, COMPACT_MENU_MAX_HEIGHT), true);
    assert.equal(shouldFlipUp({ top: 20, bottom: 56 }, 120, COMPACT_MENU_MAX_HEIGHT), false);
  });

  it('wires custom-select.css into build.mjs, popup/tab HTML, and all 11 select sites', () => {
    const root = process.cwd();
    const buildSrc = fs.readFileSync(path.join(root, 'scripts/build.mjs'), 'utf8');
    const popHtml = fs.readFileSync(path.join(root, 'src/popup/index.html'), 'utf8');
    const tabHtml = fs.readFileSync(path.join(root, 'src/tab/index.html'), 'utf8');
    const modSrc = fs.readFileSync(path.join(root, 'src/shared/custom-select.ts'), 'utf8');
    const cssSrc = fs.readFileSync(path.join(root, 'design/css/custom-select.css'), 'utf8');
    const popSrc = fs.readFileSync(path.join(root, 'src/popup/index.ts'), 'utf8');
    const tabSrc = fs.readFileSync(path.join(root, 'src/tab/index.ts'), 'utf8');

    assert.ok(buildSrc.includes("'custom-select.css'"));
    assert.ok(popHtml.includes('href="css/custom-select.css"'));
    assert.ok(tabHtml.includes('href="css/custom-select.css"'));

    assert.equal(/style\s*=/i.test(modSrc), false, 'custom-select.ts must have zero inline styles');
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(cssSrc), false, 'custom-select.css must have zero hex literals');
    assert.equal(/\b(?:rgb|hsl|oklch)\(\s*\d/i.test(cssSrc), false, 'custom-select.css must use tokens only');

    const homeCss = fs.readFileSync(path.join(root, 'src/popup/home.css'), 'utf8');
    const tabCss = fs.readFileSync(path.join(root, 'design/css/tab-dashboard.css'), 'utf8');
    const toolbarTest = fs.readFileSync(path.join(root, 'scripts/test-toolbar-popup.mjs'), 'utf8');
    assert.ok(homeCss.includes('.sel .nk-sel-native{width:1px;height:1px;padding:0;border:0}'));
    assert.ok(tabCss.includes('.td-select.nk-sel-native{width:1px;height:1px;padding:0;border:0}'));
    assert.ok(toolbarTest.includes("el.classList.contains('nk-sel-native')"));

    for (const selId of ['#td-sort', '#td-imp-fmt', '#td-set-theme', '#td-set-lock', '#td-set-inline-mode']) {
      assert.ok(tabSrc.includes(selId), `tab should enhance ${selId}`);
    }
    for (const selId of ['#stay', '#clipboard-clear', '#theme', '#sort-mode', '#pk-target-cipher', '[data-inline-site-mode]']) {
      assert.ok(popSrc.includes(selId), `popup should enhance ${selId}`);
    }
  });
});

describe('custom themed select progressive enhancement DOM behavior', () => {
  it('enhances in place, prevents double-enhance, mirrors labels, and syncs native change events', () => {
    const dom = installFakeDom(600, 400);
    try {
      const lbl = new FakeNode('LABEL');
      lbl.htmlFor = 'sort-mode';
      lbl.textContent = 'Sort list by';
      const sel = makeSelect(
        'sort-mode',
        [
          { value: 'name', label: 'Name' },
          { value: 'site', label: 'Site' },
          { value: 'recent', label: 'Recent' },
        ],
        'name',
      );
      dom.body.appendChild(lbl);
      dom.body.appendChild(sel);

      const changed: string[] = [];
      sel.addEventListener('change', () => changed.push(sel.value));

      const wrap = enhanceCustomSelect(sel as unknown as HTMLSelectElement, {
        compact: true,
        quiet: true,
        align: 'end',
      }) as unknown as FakeNode;
      assert.ok(wrap);
      assert.equal(wrap.classList.contains('nk-sel'), true);
      assert.equal(wrap.classList.contains('nk-sel-compact'), true);
      assert.equal(wrap.classList.contains('nk-sel-quiet'), true);
      assert.equal(wrap.classList.contains('nk-sel-end'), true);
      assert.equal(sel.classList.contains('nk-sel-native'), true);
      assert.equal(sel.tabIndex, -1);
      assert.equal(sel.getAttribute('aria-hidden'), 'true');

      // Double-enhance is idempotent
      const second = enhanceCustomSelect(sel as unknown as HTMLSelectElement, { compact: true });
      assert.equal(second, wrap);

      const btn = wrap.querySelector('.nk-sel-btn')!;
      const menu = wrap.querySelector('.nk-sel-menu')!;
      assert.equal(btn.getAttribute('aria-expanded'), 'false');
      assert.ok((btn.getAttribute('aria-labelledby') ?? '').startsWith(`${lbl.id} `));
      assert.equal(menu.getAttribute('role'), 'listbox');
      assert.equal(menu.hidden, true);

      // Open & select via click
      btn.dispatchEvent(makeEvent('click', { target: btn, bubbles: true }));
      assert.equal(menu.hidden, false);
      assert.equal(btn.getAttribute('aria-expanded'), 'true');
      assert.equal(hasOpenCustomSelect(), true);

      const opts = menu.querySelectorAll('[role="option"]');
      assert.equal(opts.length, 3);
      assert.equal(opts[0]!.getAttribute('aria-selected'), 'true');

      opts[2]!.dispatchEvent(makeEvent('click', { target: opts[2]!, bubbles: true }));
      assert.equal(sel.value, 'recent');
      assert.deepEqual(changed, ['recent']);
      assert.equal(menu.hidden, true);
      assert.equal(wrap.querySelector('.nk-sel-val')!.textContent, 'Recent');

      // External native update syncs cleanly
      sel.value = 'site';
      syncCustomSelect(sel as unknown as HTMLSelectElement);
      assert.equal(wrap.querySelector('.nk-sel-val')!.textContent, 'Site');
      assert.equal(opts[1]!.getAttribute('aria-selected'), 'true');
    } finally {
      dom.restore();
    }
  });

  it('supports keyboard nav, type-ahead, flip-up, click-outside, and Escape isolation', () => {
    const dom = installFakeDom(600, 400);
    try {
      const sel1 = makeSelect(
        'stay',
        [
          { value: '15m', label: '15 minutes' },
          { value: '1h', label: '1 hour', disabled: true },
          { value: '4h', label: '4 hours' },
          { value: '12h', label: '12 hours' },
        ],
        '15m',
      );
      sel1.rect = { top: 520, bottom: 556, left: 20, right: 200, width: 180 };
      const sel2 = makeSelect('theme', [
        { value: 'light', label: 'Light' },
        { value: 'dark', label: 'Dark' },
      ], 'light');
      dom.body.appendChild(sel1);
      dom.body.appendChild(sel2);

      const count = enhanceCustomSelects(dom.body as unknown as ParentNode, 'select', { compact: true });
      assert.equal(count, 2);

      const wrap1 = sel1.parentElement!;
      const btn1 = wrap1.querySelector('.nk-sel-btn')!;
      btn1.rect = { top: 520, bottom: 556, left: 20, right: 200, width: 180 };
      const menu1 = wrap1.querySelector('.nk-sel-menu')!;

      const wrap2 = sel2.parentElement!;
      const btn2 = wrap2.querySelector('.nk-sel-btn')!;
      const menu2 = wrap2.querySelector('.nk-sel-menu')!;

      // Bubble Escape listener simulating parent drawer/popup must NOT fire when menu is open
      let parentEscaped = 0;
      dom.body.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') parentEscaped += 1;
      });

      btn1.dispatchEvent(makeEvent('keydown', { key: 'ArrowDown', target: btn1, bubbles: true }));
      assert.equal(menu1.hidden, false);
      assert.equal(wrap1.classList.contains('nk-sel-up'), true, 'should flip up near bottom edge');

      // ArrowDown skips disabled 1h option and lands on 4h
      menu1.dispatchEvent(makeEvent('keydown', { key: 'ArrowDown', target: menu1, bubbles: true }));
      const opts1 = menu1.querySelectorAll('[role="option"]');
      assert.equal(menu1.getAttribute('aria-activedescendant'), opts1[2]!.id);

      // End jumps to 12h, Enter commits
      menu1.dispatchEvent(makeEvent('keydown', { key: 'End', target: menu1, bubbles: true }));
      assert.equal(menu1.getAttribute('aria-activedescendant'), opts1[3]!.id);
      menu1.dispatchEvent(makeEvent('keydown', { key: 'Enter', target: menu1, bubbles: true }));
      assert.equal(sel1.value, '12h');
      assert.equal(menu1.hidden, true);

      // Opening menu2 while menu1 is open closes menu1
      btn1.dispatchEvent(makeEvent('click', { target: btn1, bubbles: true }));
      assert.equal(menu1.hidden, false);
      btn2.dispatchEvent(makeEvent('click', { target: btn2, bubbles: true }));
      assert.equal(menu1.hidden, true);
      assert.equal(menu2.hidden, false);

      // Modifier shortcuts must not trigger type-ahead or shift activeIndex
      const opts2 = menu2.querySelectorAll('[role="option"]');
      menu2.dispatchEvent(makeEvent('keydown', { key: 'd', ctrlKey: true, target: menu2, bubbles: true }));
      menu2.dispatchEvent(makeEvent('keydown', { key: 'd', metaKey: true, target: menu2, bubbles: true }));
      menu2.dispatchEvent(makeEvent('keydown', { key: 'd', altKey: true, target: menu2, bubbles: true }));
      assert.equal(menu2.getAttribute('aria-activedescendant'), opts2[0]!.id);

      // Type-ahead jumps to Dark
      menu2.dispatchEvent(makeEvent('keydown', { key: 'd', target: menu2, bubbles: true }));
      assert.equal(menu2.getAttribute('aria-activedescendant'), opts2[1]!.id);

      // Escape closes menu2 without bubbling to parent listener
      menu2.dispatchEvent(makeEvent('keydown', { key: 'Escape', target: menu2, bubbles: true }));
      assert.equal(menu2.hidden, true);
      assert.equal(parentEscaped, 0);

      // Escape when closed DOES pass through to parent listener
      dom.body.dispatchEvent(makeEvent('keydown', { key: 'Escape', target: dom.body, bubbles: true }));
      assert.equal(parentEscaped, 1);

      // Click outside closes open menu
      btn2.dispatchEvent(makeEvent('click', { target: btn2, bubbles: true }));
      assert.equal(menu2.hidden, false);
      dom.body.dispatchEvent(makeEvent('click', { target: dom.body, bubbles: true }));
      assert.equal(menu2.hidden, true);
    } finally {
      dom.restore();
    }
  });

  it('flips upward against the nearest scrolling ancestor bottom bound while keeping viewport fallback', () => {
    const dom = installFakeDom(900, 1280);
    try {
      const scroller = new FakeNode('DIV');
      scroller.className = 'td-drawer-scroll';
      scroller.rect = { top: 120, bottom: 700, left: 880, right: 1280, width: 400 };
      const selInScroll = makeSelect(
        'td-det-folder',
        [
          { value: '', label: 'No folder' },
          { value: 'f1', label: 'Work' },
        ],
        '',
      );
      scroller.appendChild(selInScroll);
      dom.body.appendChild(scroller);

      const selViewport = makeSelect(
        'td-top-select',
        [
          { value: 'a', label: 'A' },
          { value: 'b', label: 'B' },
        ],
        'a',
      );
      dom.body.appendChild(selViewport);

      (globalThis.window as unknown as Record<string, unknown>).getComputedStyle = (el: FakeNode) => ({
        overflowY: el === scroller ? 'auto' : 'visible',
      });

      const wrapScroll = enhanceCustomSelect(selInScroll as unknown as HTMLSelectElement, {
        block: true,
      }) as unknown as FakeNode;
      const btnScroll = wrapScroll.querySelector('.nk-sel-btn')!;
      const menuScroll = wrapScroll.querySelector('.nk-sel-menu')!;
      // Plenty of room inside 900px viewport (260px below), but only 60px below inside 700px scroll container.
      btnScroll.rect = { top: 604, bottom: 640, left: 898, right: 1262, width: 364 };
      btnScroll.dispatchEvent(makeEvent('click', { target: btnScroll, bubbles: true }));
      assert.equal(menuScroll.hidden, false);
      assert.equal(wrapScroll.classList.contains('nk-sel-up'), true, 'should flip up inside scroll container');
      closeOpenCustomSelect(false);

      // Move button higher inside the same scroll container -> opens downward.
      btnScroll.rect = { top: 200, bottom: 236, left: 898, right: 1262, width: 364 };
      btnScroll.dispatchEvent(makeEvent('click', { target: btnScroll, bubbles: true }));
      assert.equal(wrapScroll.classList.contains('nk-sel-up'), false);
      closeOpenCustomSelect(false);

      // Without a scroll ancestor, falls back to viewport height.
      const wrapVp = enhanceCustomSelect(selViewport as unknown as HTMLSelectElement) as unknown as FakeNode;
      const btnVp = wrapVp.querySelector('.nk-sel-btn')!;
      btnVp.rect = { top: 604, bottom: 640, left: 20, right: 200, width: 180 };
      btnVp.dispatchEvent(makeEvent('click', { target: btnVp, bubbles: true }));
      assert.equal(wrapVp.classList.contains('nk-sel-up'), false, 'viewport has 260px space below');
      closeOpenCustomSelect(false);

      btnVp.rect = { top: 820, bottom: 856, left: 20, right: 200, width: 180 };
      btnVp.dispatchEvent(makeEvent('click', { target: btnVp, bubbles: true }));
      assert.equal(wrapVp.classList.contains('nk-sel-up'), true, 'viewport bottom triggers flip-up');
    } finally {
      dom.restore();
    }
  });
});
