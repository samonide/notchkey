import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { shouldKeepViewOnSync } from '../src/popup/home-helpers.js';
import {
  buildVaultOpsView,
  canSaveCustomFields,
  clearVaultOpsTransientSecrets,
  createDraftField,
  createDraftUri,
  createVaultOpsState,
  isSafeUriMatchMode,
  normalizeUriMatchCode,
  renderVaultOpsSettingsEntry,
  resetVaultOpsState,
  SAFE_URI_MATCH_MODES,
  toPlainCustomFields,
  toUriMatchEntries,
  type VaultOpsActions,
  type VaultOpsTab,
} from '../src/popup/vault-ops-view.js';
import type { SharedOrganisationSummary, VaultItemSummary } from '../src/types/vault.js';

interface FakeNode {
  tagName: string;
  className: string;
  id: string;
  type: string;
  value: string;
  checked: boolean;
  disabled: boolean;
  selected: boolean;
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
      selected: false,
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

function noopActions(): VaultOpsActions & { called: string[] } {
  const called: string[] = [];
  const rec = (name: string) => () => {
    called.push(name);
  };
  return {
    called,
    onBack: rec('back'),
    onSelectTab: (t) => called.push(`tab:${t}`),
    onTrashItem: (id) => called.push(`trash:${id}`),
    onRestoreCipher: (id) => called.push(`restore:${id}`),
    onRequestPermanentDelete: (id) => called.push(`permAsk:${id}`),
    onCancelPermanentDelete: rec('permCancel'),
    onConfirmPermanentDelete: (id) => called.push(`permYes:${id}`),
    onCreateFolder: (name) => called.push(`folderCreate:${name}`),
    onStartRenameFolder: (id) => called.push(`folderRenameStart:${id}`),
    onCancelRenameFolder: rec('folderRenameCancel'),
    onSaveRenameFolder: (id, name) => called.push(`folderRenameSave:${id}:${name}`),
    onRequestDeleteFolder: (id) => called.push(`folderDelAsk:${id}`),
    onCancelDeleteFolder: rec('folderDelCancel'),
    onConfirmDeleteFolder: (id) => called.push(`folderDelYes:${id}`),
    onApplyCipherMeta: (id, fId, fav) => called.push(`meta:${id}:${fId ?? 'none'}:${fav}`),
    onSelectEditorMode: (m) => called.push(`editorMode:${m}`),
    onSelectEditorItem: (id) => called.push(`editorItem:${id}`),
    onAddField: rec('fieldAdd'),
    onRemoveField: (id) => called.push(`fieldRemove:${id}`),
    onToggleFieldReveal: (id) => called.push(`fieldReveal:${id}`),
    onSaveCustomFields: rec('fieldSave'),
    onAddUri: rec('uriAdd'),
    onRemoveUri: (id) => called.push(`uriRemove:${id}`),
    onTestUriMatch: rec('uriTest'),
    onRenderOnly: rec('renderOnly'),
    onSelectOrgAction: (a) => called.push(`orgAction:${a}`),
    onToggleOrgPasswordReveal: rec('orgPwReveal'),
    onSubmitOrgLogin: rec('orgSubmit'),
  };
}

const SAMPLE_ITEMS: VaultItemSummary[] = [
  {
    id: 'item-1',
    type: 1,
    name: '<img src=x onerror=alert(1)> Alpha',
    username: 'ada@example.test',
    host: 'alpha.example.test',
    favorite: false,
  },
  {
    id: 'item-org-hidden',
    type: 1,
    name: 'Shared Console',
    username: 'ops@example.test',
    host: 'console.example.test',
    shared: true,
    organisation: 'Acme Engineering',
    viewPassword: false,
  },
];

const SAMPLE_ORGS: SharedOrganisationSummary[] = [
  { id: 'org-1', name: 'Acme Engineering', state: 'open' },
  { id: 'org-2', name: 'Locked Team', state: 'closed' },
];

describe('Wave 3 Vault Ops popup UI (Trash, Folders, Fields/URIs/Shared)', () => {
  it('contains zero innerHTML assignments or inline style attributes in vault-ops-view.ts', () => {
    const src = fs.readFileSync(
      path.join(process.cwd(), 'src/popup/vault-ops-view.ts'),
      'utf8',
    );
    assert.equal(/\binnerHTML\s*=/.test(src), false);
    assert.equal(/\bouterHTML\s*=/.test(src), false);
    assert.equal(/\binsertAdjacentHTML\s*\(/.test(src), false);
    assert.equal(/\bstyle\s*=\s*["']/.test(src), false);
    assert.equal(/\.style\./.test(src), false);
  });

  it('uses tools-root flex scroll shell with zero inline styles and stays alive across sync', () => {
    const tabs: VaultOpsTab[] = ['trash', 'folders', 'editor'];
    for (const tab of tabs) {
      const state = createVaultOpsState('org-1');
      state.tab = tab;
      const root = buildVaultOpsView({
        doc: createFakeDoc(),
        state,
        items: SAMPLE_ITEMS,
        organizations: SAMPLE_ORGS,
        actions: noopActions(),
      }) as unknown as FakeNode;
      assert.equal(root.className, 'v tools-root');
      for (const node of walk(root)) {
        assert.equal(node.getAttribute('style'), undefined);
      }
    }
    assert.equal(shouldKeepViewOnSync('vaultOps', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('vaultOps', 'locked'), false);
    const entry = renderVaultOpsSettingsEntry();
    for (const tab of tabs) {
      assert.ok(entry.includes(`data-x="${tab}"`));
    }
  });

  it('renders locked alert state on every tab and hides sensitive controls', () => {
    const tabs: VaultOpsTab[] = ['trash', 'folders', 'editor'];
    for (const tab of tabs) {
      const state = createVaultOpsState();
      state.tab = tab;
      state.locked = true;
      const root = buildVaultOpsView({
        doc: createFakeDoc(),
        state,
        items: SAMPLE_ITEMS,
        organizations: SAMPLE_ORGS,
        actions: noopActions(),
      }) as unknown as FakeNode;
      assert.ok(allText(root).includes('Vault is locked'));
      assert.equal(findById(root, 'vo-trash-id'), undefined);
      assert.equal(findById(root, 'vo-folder-new'), undefined);
      assert.equal(findById(root, 'vo-cf-save'), undefined);
    }
  });

  it('requires explicit confirmation before permanent Trash deletion and supports restore', () => {
    const state = createVaultOpsState();
    state.tab = 'trash';
    const actions = noopActions();
    const root1 = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;

    const idInp = findById(root1, 'vo-trash-id')!;
    const restoreBtn = findById(root1, 'vo-trash-restore')!;
    const delAskBtn = findById(root1, 'vo-trash-delete-ask')!;
    assert.equal(restoreBtn.disabled, true);
    assert.equal(delAskBtn.disabled, true);

    // Live enablement on input without re-render.
    idInp.value = 'item-1';
    for (const fn of idInp.listeners.input ?? []) fn();
    assert.equal(restoreBtn.disabled, false);
    assert.equal(delAskBtn.disabled, false);

    restoreBtn.click();
    assert.deepEqual(actions.called, ['restore:item-1']);

    // Clicking Delete permanently asks for confirmation first, never confirms immediately.
    delAskBtn.click();
    assert.deepEqual(actions.called, ['restore:item-1', 'permAsk:item-1']);
    assert.equal(findById(root1, 'vo-trash-confirm'), undefined);

    state.trashConfirmId = 'item-1';
    const root2 = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;
    assert.ok(findById(root2, 'vo-trash-confirm'));
    findById(root2, 'vo-trash-confirm-yes')!.click();
    assert.ok(actions.called.includes('permYes:item-1'));
    findById(root2, 'vo-trash-confirm-no')!.click();
    assert.ok(actions.called.includes('permCancel'));
  });

  it('live-enables folder create/rename buttons and gates delete behind confirmation', () => {
    const state = createVaultOpsState();
    state.tab = 'folders';
    state.folders = [{ id: 'f-1', name: '<script>alert(1)</script> Work' }];
    const actions = noopActions();

    const root1 = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;
    assert.ok(allText(root1).includes('<script>alert(1)</script> Work'));
    assert.equal(walk(root1).some((n) => n.tagName === 'SCRIPT'), false);

    const newInp = findById(root1, 'vo-folder-new')!;
    const addBtn = findById(root1, 'vo-folder-add-btn')!;
    assert.equal(addBtn.disabled, true);
    newInp.value = 'Finance';
    for (const fn of newInp.listeners.input ?? []) fn();
    assert.equal(addBtn.disabled, false);
    addBtn.click();
    assert.ok(actions.called.includes('folderCreate:Finance'));

    // Rename live enablement.
    state.renameFolderId = 'f-1';
    state.renameFolderDraft = 'Ops';
    const rootRename = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;
    const renInp = findById(rootRename, 'vo-folder-rename-input')!;
    const renSave = findById(rootRename, 'vo-folder-rename-save')!;
    assert.equal(renSave.disabled, false);
    renInp.value = '   ';
    for (const fn of renInp.listeners.input ?? []) fn();
    assert.equal(renSave.disabled, true);
    renInp.value = 'Platform';
    for (const fn of renInp.listeners.input ?? []) fn();
    assert.equal(renSave.disabled, false);
    renSave.click();
    assert.ok(actions.called.includes('folderRenameSave:f-1:Platform'));

    // Delete confirmation gate.
    state.renameFolderId = '';
    state.deleteFolderConfirmId = 'f-1';
    const rootDel = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;
    assert.ok(findById(rootDel, 'vo-folder-confirm'));
    findById(rootDel, 'vo-folder-confirm-yes')!.click();
    assert.ok(actions.called.includes('folderDelYes:f-1'));
  });

  it('masks hidden custom fields, excludes regex URI match mode 4, and enforces viewPassword:false', () => {
    // Regex mode 4 strictly rejected/excluded.
    assert.equal(SAFE_URI_MATCH_MODES.some((m) => m.code === 4 || m.value === '4'), false);
    assert.equal(isSafeUriMatchMode(4), false);
    assert.equal(normalizeUriMatchCode('4'), null);
    assert.equal(normalizeUriMatchCode('1'), 1);

    const fText = createDraftField(0);
    fText.name = 'Account';
    fText.value = 'acme-01';
    const fHidden = createDraftField(1);
    fHidden.name = 'Token';
    fHidden.value = 'secret-value-not-real';
    const fBool = createDraftField(2);
    fBool.name = 'MFA';
    fBool.value = 'true';

    assert.equal(canSaveCustomFields([fText, fHidden, fBool]), true);
    assert.equal(canSaveCustomFields([createDraftField(0)]), false);
    const serialized = toPlainCustomFields([fText, fHidden, fBool]);
    assert.equal(serialized[2]!.value, 'true');
    assert.equal(toUriMatchEntries([createDraftUri('https://example.test', 4)])[0]!.match, null);

    // On a shared item with viewPassword:false, hidden field & org password inputs are disabled.
    const state = createVaultOpsState('org-1');
    state.tab = 'editor';
    state.editorMode = 'fields';
    state.editorItemId = 'item-org-hidden';
    state.fields = [fHidden];
    state.uris = [createDraftUri('https://console.example.test', 1)];
    const actions = noopActions();

    const fieldRoot = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;
    assert.ok(allText(fieldRoot).includes('Shared · Acme Engineering'));
    assert.ok(allText(fieldRoot).includes('Password hidden'));
    assert.ok(allText(fieldRoot).includes('Regex match (mode 4) stays disabled'));
    const hiddenInput = walk(fieldRoot).find(
      (n) => n.tagName === 'INPUT' && n.getAttribute('aria-label') === 'Hidden field value',
    )!;
    assert.equal(hiddenInput.type, 'password');
    assert.equal(hiddenInput.disabled, true);
    assert.equal(hiddenInput.value, '');

    const uriModeSelect = walk(fieldRoot).find(
      (n) => n.tagName === 'SELECT' && n.getAttribute('aria-label') === 'URI match mode',
    )!;
    const optionValues = uriModeSelect.children.map((o) => o.value);
    assert.deepEqual(optionValues, ['', '0', '1', '2', '3', '5']);

    // Shared org edit mode respects viewPassword:false.
    state.editorMode = 'org';
    state.orgAction = 'edit';
    state.orgName = 'Shared Console';
    const orgRoot = buildVaultOpsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      organizations: SAMPLE_ORGS,
      actions,
    }) as unknown as FakeNode;
    const orgPw = findById(orgRoot, 'vo-org-pw')!;
    const orgReveal = findById(orgRoot, 'vo-org-pw-reveal')!;
    assert.equal(orgPw.disabled, true);
    assert.equal(orgReveal.disabled, true);
    assert.ok(allText(orgRoot).includes('viewPassword: false'));
  });

  it('wipes all transient drafts, secrets, and confirmations on close/tab switch/lock', () => {
    const state = createVaultOpsState('org-1');
    state.trashConfirmId = 'item-1';
    state.deleteFolderConfirmId = 'f-1';
    state.newFolderName = 'Temp';
    state.fields = [createDraftField(1)];
    state.uris = [createDraftUri('https://example.test', 1)];
    state.orgPassword = 'OrgSecretPassword!2027';
    state.orgTotp = 'JBSWY3DPEHPK3PXP';
    state.orgNotes = 'Sensitive note';
    state.orgPasswordRevealed = true;

    clearVaultOpsTransientSecrets(state);
    assert.equal(state.trashConfirmId, '');
    assert.equal(state.deleteFolderConfirmId, '');
    assert.equal(state.newFolderName, '');
    assert.deepEqual(state.fields, []);
    assert.deepEqual(state.uris, []);
    assert.equal(state.orgPassword, '');
    assert.equal(state.orgTotp, '');
    assert.equal(state.orgNotes, '');
    assert.equal(state.orgPasswordRevealed, false);

    state.folders = [{ id: 'f-1', name: 'Work' }];
    state.trashTrackedIds = ['item-1'];
    resetVaultOpsState(state);
    assert.deepEqual(state.folders, []);
    assert.deepEqual(state.trashTrackedIds, []);

    const indexSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const closeBlock = indexSrc.match(/function closeVaultOpsToSettings\(\): void \{[\s\S]*?\n\}/);
    assert.ok(closeBlock);
    assert.ok(closeBlock[0].includes('resetVaultOpsState(vaultOpsState);'));
    const clearHomeBlock = indexSrc.match(/function clearHomeMemory\(\): void \{[\s\S]*?\n\}/);
    assert.ok(clearHomeBlock);
    assert.ok(clearHomeBlock[0].includes('resetVaultOpsState(vaultOpsState);'));
  });
});
