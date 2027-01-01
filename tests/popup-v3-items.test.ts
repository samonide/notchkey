import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { shouldKeepViewOnSync } from '../src/popup/home-helpers.js';
import {
  buildSaveItemDraft,
  buildSaveItemView,
  createSaveItemViewState,
  passesLuhnCheck,
  renderItemFillCardHtml,
  renderSaveItemsSettingsEntry,
  resetSaveItemViewState,
  type SaveItemActions,
} from '../src/popup/save-items-view.js';
import type { VaultItemSummary } from '../src/types/vault.js';

interface FakeNode {
  tagName: string;
  className: string;
  id: string;
  type: string;
  value: string;
  checked: boolean;
  disabled: boolean;
  maxLength: number;
  textContent: string;
  attrs: Record<string, string>;
  children: FakeNode[];
  listeners: Record<string, Array<() => void>>;
  setAttribute(name: string, val: string): void;
  getAttribute(name: string): string | undefined;
  appendChild(child: FakeNode): FakeNode;
  addEventListener(type: string, fn: () => void): void;
  click(): void;
}

function createFakeDoc(): Document {
  const createEl = (tag: string): FakeNode => {
    const node: FakeNode = {
      tagName: tag.toUpperCase(),
      className: '',
      id: '',
      type: '',
      value: '',
      checked: false,
      disabled: false,
      maxLength: -1,
      textContent: '',
      attrs: {},
      children: [],
      listeners: {},
      setAttribute(name, val) {
        node.attrs[name] = val;
        if (name === 'id') node.id = val;
      },
      getAttribute(name) {
        return node.attrs[name];
      },
      appendChild(child) {
        node.children.push(child);
        return child;
      },
      addEventListener(type, fn) {
        (node.listeners[type] ??= []).push(fn);
      },
      click() {
        if (node.disabled) return;
        for (const fn of node.listeners.click ?? []) fn();
      },
    };
    return node;
  };
  return { createElement: createEl } as unknown as Document;
}

function walk(root: FakeNode): FakeNode[] {
  const out: FakeNode[] = [root];
  for (const ch of root.children) out.push(...walk(ch));
  return out;
}

function allText(root: FakeNode): string {
  return walk(root)
    .map((n) => n.textContent)
    .join(' ');
}

function findById(root: FakeNode, id: string): FakeNode | undefined {
  return walk(root).find((n) => n.id === id);
}

function makeActions(): SaveItemActions & { called: string[] } {
  const called: string[] = [];
  return {
    called,
    onBack: () => called.push('back'),
    onSubmit: () => called.push('submit'),
    onToggleReveal: (key) => called.push(`reveal:${key}`),
  };
}

describe('Stage 2 Secure Note / Card / Identity popup UI & click-only fill', () => {
  it('contains zero innerHTML assignments or inline style attributes in save-items-view.ts', () => {
    const src = fs.readFileSync(path.join(process.cwd(), 'src/popup/save-items-view.ts'), 'utf8');
    assert.equal(/\binnerHTML\s*=/.test(src), false);
    assert.equal(/\bouterHTML\s*=/.test(src), false);
    assert.equal(/\binsertAdjacentHTML\s*\(/.test(src), false);
    assert.equal(/\bstyle\s*=\s*["']/.test(src), false);
    assert.equal(/\.style\./.test(src), false);
  });

  it('uses tools-root flex scroll shell across Note/Card/Identity and stays alive on sync', () => {
    for (const kind of ['note', 'card', 'identity'] as const) {
      const state = createSaveItemViewState(kind, 'create');
      const root = buildSaveItemView({
        doc: createFakeDoc(),
        state,
        actions: makeActions(),
      }) as unknown as FakeNode;
      assert.equal(root.className, 'v tools-root');
      for (const node of walk(root)) {
        assert.equal(node.getAttribute('style'), undefined);
      }
    }
    assert.equal(shouldKeepViewOnSync('saveItem', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('saveItem', 'locked'), false);
    const entry = renderSaveItemsSettingsEntry();
    for (const kind of ['note', 'card', 'identity']) {
      assert.ok(entry.includes(`data-x="${kind}"`));
    }
  });

  it('renders locked alert state and hides form fields for every kind', () => {
    for (const kind of ['note', 'card', 'identity'] as const) {
      const state = createSaveItemViewState(kind, 'create');
      state.locked = true;
      const root = buildSaveItemView({
        doc: createFakeDoc(),
        state,
        actions: makeActions(),
      }) as unknown as FakeNode;
      assert.ok(allText(root).includes('Vault is locked'));
      assert.equal(findById(root, 'si-name'), undefined);
      assert.equal(findById(root, 'si-save'), undefined);
    }
  });

  it('live-enables Save button, masks CVV, and renders non-blocking Luhn warning without echoing digits', () => {
    // 4000000000000002 passes Luhn; 4000000000004242 fails Luhn.
    assert.equal(passesLuhnCheck(''), true);
    assert.equal(passesLuhnCheck('4000 0000 0000 0002'), true);
    assert.equal(passesLuhnCheck('4000 0000 0000 4242'), false);

    const state = createSaveItemViewState('card', 'create');
    const actions = makeActions();
    const root = buildSaveItemView({
      doc: createFakeDoc(),
      state,
      actions,
    }) as unknown as FakeNode;

    const nameInp = findById(root, 'si-name')!;
    const saveBtn = findById(root, 'si-save')!;
    const numInp = findById(root, 'si-card-number')!;
    const luhnBox = findById(root, 'si-luhn-warn')!;
    const cvvInp = findById(root, 'si-card-code')!;

    assert.equal(saveBtn.disabled, true);
    assert.equal(cvvInp.type, 'password');
    assert.ok(luhnBox.className.includes('tools-hidden'));

    nameInp.value = 'Demo Card';
    for (const fn of nameInp.listeners.input ?? []) fn();
    assert.equal(saveBtn.disabled, false);

    numInp.value = '4000 0000 0000 4242';
    for (const fn of numInp.listeners.input ?? []) fn();
    assert.equal(state.luhnWarning, true);
    assert.equal(luhnBox.className.includes('tools-hidden'), false);
    assert.equal(luhnBox.className, 'tools-msg warn');
    assert.doesNotMatch(luhnBox.textContent, /4000|4242/);

    // Non-blocking: Save stays enabled even with Luhn warning.
    assert.equal(saveBtn.disabled, false);
    saveBtn.click();
    assert.deepEqual(actions.called, ['submit']);

    // Edit mode preserves untouched encrypted fields by omitting blank values.
    const editState = createSaveItemViewState('card', 'edit', 'card-1');
    editState.name = 'Renamed Card';
    const editDraft = buildSaveItemDraft(editState) as Record<string, unknown>;
    assert.equal(editDraft.name, 'Renamed Card');
    assert.equal(editDraft.number, undefined);
    assert.equal(editDraft.code, undefined);
    assert.equal(editDraft.expMonth, undefined);

    // Create mode strips spaces/dashes from card number.
    state.number = '4000-0000 0000 4242';
    state.expMonth = '10';
    state.expYear = '2030';
    state.code = '739';
    const createDraft = buildSaveItemDraft(state) as Record<string, unknown>;
    assert.equal(createDraft.number, '4000000000004242');
    assert.equal(createDraft.expMonth, '10');
    assert.equal(createDraft.code, '739');
  });

  it('masks sensitive identity fields and builds clean create/edit drafts', () => {
    const state = createSaveItemViewState('identity', 'create');
    state.name = 'Ada Home';
    state.firstName = 'Ada';
    state.lastName = 'Lovelace';
    state.email = 'ada@example.test';
    state.ssn = '000-00-0000';
    state.passportNumber = 'P12345';
    state.licenseNumber = 'DL9876';

    const root = buildSaveItemView({
      doc: createFakeDoc(),
      state,
      actions: makeActions(),
    }) as unknown as FakeNode;
    assert.equal(findById(root, 'si-id-ssn')!.type, 'password');
    assert.equal(findById(root, 'si-id-passport')!.type, 'password');
    assert.equal(findById(root, 'si-id-license')!.type, 'password');

    const draft = buildSaveItemDraft(state) as Record<string, unknown>;
    assert.equal(draft.firstName, 'Ada');
    assert.equal(draft.email, 'ada@example.test');
    assert.equal(draft.ssn, '000-00-0000');

    const editState = createSaveItemViewState('identity', 'edit', 'id-1');
    editState.name = 'Updated';
    const editDraft = buildSaveItemDraft(editState) as Record<string, unknown>;
    assert.equal(editDraft.ssn, undefined);
    assert.equal(editDraft.passportNumber, undefined);
    assert.equal(editDraft.licenseNumber, undefined);
  });

  it('renders click-only Fill cards on Card/Identity items, guards shared/error items, and escapes XSS', () => {
    const cardItem: VaultItemSummary = {
      id: 'c1',
      type: 3,
      name: 'Personal Visa',
      username: '',
      host: '',
    };
    const idItem: VaultItemSummary = {
      id: 'i1',
      type: 4,
      name: 'Home Identity',
      username: '',
      host: '',
    };
    const noteItem: VaultItemSummary = {
      id: 'n1',
      type: 2,
      name: 'Secret Note',
      username: '',
      host: '',
    };
    const sharedCard: VaultItemSummary = { ...cardItem, id: 'c2', shared: true };

    assert.equal(renderItemFillCardHtml(noteItem, null), '');
    const cardHtml = renderItemFillCardHtml(cardItem, {
      itemId: 'c1',
      busy: false,
      ok: true,
      message: 'Filled on <img src=x onerror=alert(1)>.',
    });
    assert.ok(cardHtml.includes('Fill card'));
    assert.ok(cardHtml.includes('CVV is skipped by default'));
    assert.equal(cardHtml.includes('<img'), false);
    assert.ok(cardHtml.includes('&lt;img src=x onerror=alert(1)&gt;'));

    const idHtml = renderItemFillCardHtml(idItem, null);
    assert.ok(idHtml.includes('Fill identity'));
    assert.ok(idHtml.includes('Government IDs'));

    const sharedHtml = renderItemFillCardHtml(sharedCard, null);
    assert.ok(sharedHtml.includes('disabled'));

    // XSS in form error text stays strictly textContent.
    const xssState = createSaveItemViewState('note', 'create');
    xssState.error = '<script>alert(1)</script>';
    const xssRoot = buildSaveItemView({
      doc: createFakeDoc(),
      state: xssState,
      actions: makeActions(),
    }) as unknown as FakeNode;
    assert.equal(walk(xssRoot).some((n) => n.tagName === 'SCRIPT'), false);
    assert.ok(allText(xssRoot).includes('<script>alert(1)</script>'));
  });

  it('wipes all plaintext secrets on resetSaveItemViewState and popup close/submit/lock paths', () => {
    const state = createSaveItemViewState('card', 'create');
    state.name = 'Card';
    state.number = '4000000000004242';
    state.code = '739';
    state.ssn = '000-00-0000';
    state.passportNumber = 'P99';
    state.licenseNumber = 'L99';
    state.notes = 'Sensitive';
    state.luhnWarning = true;
    state.revealed = { code: true };

    resetSaveItemViewState(state);
    assert.equal(state.name, '');
    assert.equal(state.number, '');
    assert.equal(state.code, '');
    assert.equal(state.ssn, '');
    assert.equal(state.passportNumber, '');
    assert.equal(state.licenseNumber, '');
    assert.equal(state.notes, '');
    assert.equal(state.luhnWarning, false);
    assert.deepEqual(state.revealed, {});

    const indexSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const closeBlock = indexSrc.match(/function closeSaveItem\(\): void \{[\s\S]*?\n\}/);
    assert.ok(closeBlock && closeBlock[0].includes('resetSaveItemViewState(saveItemState);'));
    const clearBlock = indexSrc.match(/function clearHomeMemory\(\): void \{[\s\S]*?\n\}/);
    assert.ok(clearBlock && clearBlock[0].includes('resetSaveItemViewState(saveItemState);'));
    assert.ok(clearBlock && clearBlock[0].includes('itemFillFeedback = null;'));
  });

  it('preserves favorite flag when opening an existing item for edit', () => {
    const indexSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const editBlock = indexSrc.match(/function openSaveItemEdit\([\s\S]*?\n\}/);
    assert.ok(editBlock && editBlock[0].includes('favorite = false'));
    assert.ok(editBlock && editBlock[0].includes('saveItemState.favorite = favorite;'));
    assert.ok(indexSrc.includes('openSaveItemEdit(item.id, kind, item.name, Boolean(item.favorite));'));
  });
});
