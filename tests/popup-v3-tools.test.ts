import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { shouldKeepViewOnSync } from '../src/popup/home-helpers.js';
import {
  buildToolsView,
  computeHealthScore,
  createToolsState,
  isSafeRasterDataUrl,
  renderToolsSettingsEntry,
  resetToolsState,
  type ToolsActions,
  type ToolsTab,
} from '../src/popup/tools-view.js';
import type { VaultItemSummary } from '../src/types/vault.js';

interface FakeNode {
  tagName: string;
  className: string;
  id: string;
  type: string;
  value: string;
  src: string;
  alt: string;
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
      src: '',
      alt: '',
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

function noopActions(): ToolsActions & { called: string[] } {
  const called: string[] = [];
  const rec = (name: string) => () => {
    called.push(name);
  };
  return {
    called,
    onBack: rec('back'),
    onSelectTab: (t) => called.push(`tab:${t}`),
    onChange: rec('change'),
    onRunHealthAudit: rec('healthAudit'),
    onSelectHealthFilter: (f) => called.push(`healthFilter:${f}`),
    onOpenHealthItem: (id) => called.push(`openHealth:${id}`),
    onToggleHibpOptIn: (c) => called.push(`hibpOptIn:${c}`),
    onRunHibpCheck: rec('hibpRun'),
    onSelectAliasMode: (m) => called.push(`aliasMode:${m}`),
    onGenerateLocalAlias: rec('aliasGen'),
    onCopyAlias: rec('aliasCopy'),
    onToggleAliasApiOptIn: (c) => called.push(`aliasOptIn:${c}`),
    onSelectAliasProvider: (p) => called.push(`aliasProvider:${p}`),
    onSaveAliasApiKey: rec('aliasSaveKey'),
    onRemoveAliasApiKey: rec('aliasRemoveKey'),
    onCreateProviderAlias: rec('aliasCreateProvider'),
    onSelectExportFormat: (f) => called.push(`expFmt:${f}`),
    onToggleCsvAck: (c) => called.push(`csvAck:${c}`),
    onExportEncryptedJson: rec('expJson'),
    onExportPlaintextCsv: rec('expCsv'),
    onSelectImportFile: rec('impFile'),
    onPreviewImport: rec('impPreview'),
    onCommitImport: rec('impCommit'),
    onScanDuplicates: rec('dupScan'),
    onPreviewMerge: rec('mergePreview'),
    onExecuteMerge: rec('mergeExec'),
    onCancelMerge: rec('mergeCancel'),
    onToggleShowArchived: (c) => called.push(`showArchived:${c}`),
    onSetArchived: (id, a) => called.push(`setArch:${id}:${a}`),
    onSelectIconItem: (id) => called.push(`iconItem:${id}`),
    onUploadIconFile: rec('iconUpload'),
    onRemoveIcon: rec('iconRemove'),
    onPruneOrphanIcons: rec('iconPrune'),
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
    id: 'item-2',
    type: 1,
    name: 'SSO Site',
    username: 'ada@example.test',
    host: 'sso.example.test',
    favorite: false,
  },
];

const TINY_PNG_URL =
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2Z0AAAAASUVORK5CYII=';

describe('v3 popup Tools UI (Health, Aliases, Import/Export, Hygiene, Icons)', () => {
  it('contains zero innerHTML assignments or inline style attributes in tools-view.ts', () => {
    const src = fs.readFileSync(
      path.join(process.cwd(), 'src/popup/tools-view.ts'),
      'utf8',
    );
    assert.equal(/\binnerHTML\s*=/.test(src), false);
    assert.equal(/\bouterHTML\s*=/.test(src), false);
    assert.equal(/\binsertAdjacentHTML\s*\(/.test(src), false);
    assert.equal(/\bstyle\s*=\s*["']/.test(src), false);
    assert.equal(/\.style\./.test(src), false);
  });

  it('renders every tab without inline styles and stays alive across background sync while locking cleanly', () => {
    const tabs: ToolsTab[] = ['health', 'alias', 'impexp', 'hygiene', 'icons'];
    for (const tab of tabs) {
      const state = createToolsState('ada@example.test');
      state.tab = tab;
      const actions = noopActions();
      const root = buildToolsView({
        doc: createFakeDoc(),
        state,
        items: SAMPLE_ITEMS,
        actions,
      }) as unknown as FakeNode;
      for (const node of walk(root)) {
        assert.equal(node.getAttribute('style'), undefined, `unexpected inline style on ${tab}:${node.tagName}`);
      }
      assert.ok(allText(root).includes('Local-first'));
    }
    assert.equal(shouldKeepViewOnSync('tools', 'unlocked'), true);
    assert.equal(shouldKeepViewOnSync('tools', 'locked'), false);
    const entry = renderToolsSettingsEntry();
    for (const tab of tabs) {
      assert.ok(entry.includes(`data-x="${tab}"`));
    }
  });

  it('renders locked alert state on every tab and hides sensitive panels', () => {
    const tabs: ToolsTab[] = ['health', 'alias', 'impexp', 'hygiene', 'icons'];
    for (const tab of tabs) {
      const state = createToolsState();
      state.tab = tab;
      state.locked = true;
      const root = buildToolsView({
        doc: createFakeDoc(),
        state,
        items: SAMPLE_ITEMS,
        actions: noopActions(),
      }) as unknown as FakeNode;
      assert.ok(allText(root).includes('Vault is locked'));
      assert.equal(findById(root, 'tools-hibp-run'), undefined);
      assert.equal(findById(root, 'tools-export-pw'), undefined);
      assert.equal(findById(root, 'tools-icon-file'), undefined);
    }
  });

  it('gates HIBP breach check, plaintext CSV export, and import commit behind explicit opt-ins', () => {
    // 1. HIBP opt-in gate
    const hs = createToolsState();
    hs.tab = 'health';
    hs.healthAudit = {
      summary: {
        scannedCount: 4,
        weakCount: 1,
        reusedItemCount: 2,
        reusedGroupCount: 1,
        oldCount: 0,
        noTotpCount: 1,
      },
      findings: [{ id: 'item-1', weakReasons: ['too_short'], reused: true, old: false, noTotp: true }],
      reusedGroups: [{ fingerprint: 'abc', itemIds: ['item-1', 'item-2'] }],
    };
    const hActions = noopActions();
    const hOff = buildToolsView({ doc: createFakeDoc(), state: hs, items: SAMPLE_ITEMS, actions: hActions }) as unknown as FakeNode;
    const hibpOffBtn = findById(hOff, 'tools-hibp-run')!;
    assert.equal(hibpOffBtn.disabled, true);
    assert.ok(allText(hOff).includes('first 5 characters'));
    hibpOffBtn.click();
    assert.equal(hActions.called.includes('hibpRun'), false);

    hs.hibpOptIn = true;
    const hOn = buildToolsView({ doc: createFakeDoc(), state: hs, items: SAMPLE_ITEMS, actions: hActions }) as unknown as FakeNode;
    const hibpOnBtn = findById(hOn, 'tools-hibp-run')!;
    assert.equal(hibpOnBtn.disabled, false);
    hibpOnBtn.click();
    assert.equal(hActions.called.includes('hibpRun'), true);

    // 2. Plaintext CSV warning gate
    const es = createToolsState();
    es.tab = 'impexp';
    es.exportFormat = 'csv';
    const eOff = buildToolsView({ doc: createFakeDoc(), state: es, items: SAMPLE_ITEMS, actions: noopActions() }) as unknown as FakeNode;
    assert.equal(findById(eOff, 'tools-csv-export')!.disabled, true);
    es.csvAck = true;
    const eOn = buildToolsView({ doc: createFakeDoc(), state: es, items: SAMPLE_ITEMS, actions: noopActions() }) as unknown as FakeNode;
    assert.equal(findById(eOn, 'tools-csv-export')!.disabled, false);

    // 3. Import commit only after preview
    es.exportFormat = 'json-enc';
    assert.equal(findById(eOn, 'tools-import-commit'), undefined);
    es.importPreview = {
      format: 'chrome-csv',
      totalParsed: 2,
      uniqueCount: 1,
      duplicateCount: 1,
      skippedCount: 0,
      malformedCount: 0,
      folders: ['Work'],
      preview: { unique: [], duplicates: [], duplicateCount: 1 },
    };
    const ePrev = buildToolsView({ doc: createFakeDoc(), state: es, items: SAMPLE_ITEMS, actions: noopActions() }) as unknown as FakeNode;
    assert.ok(findById(ePrev, 'tools-import-commit'));
    assert.ok(allText(ePrev).includes('Work'));
  });

  it('prevents XSS from hostile item names, aliases, errors, and non-raster icon URLs', () => {
    const state = createToolsState('ada@example.test');
    state.tab = 'icons';
    state.iconItemId = 'item-1';
    state.error = '<script>alert(1)</script>';
    state.iconRecord = {
      itemId: 'item-1',
      mime: 'image/png',
      width: 1,
      height: 1,
      bytesLength: 67,
      dataUrl: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=',
      updatedAt: 1,
    };

    const badRoot = buildToolsView({ doc: createFakeDoc(), state, items: SAMPLE_ITEMS, actions: noopActions() }) as unknown as FakeNode;
    const badNodes = walk(badRoot);
    assert.equal(badNodes.some((n) => n.tagName === 'IMG'), false, 'SVG dataUrl must never render as <img>');
    assert.equal(badNodes.some((n) => n.tagName === 'SCRIPT'), false);
    assert.ok(allText(badRoot).includes('<script>alert(1)</script>'));
    assert.ok(allText(badRoot).includes('<img src=x onerror=alert(1)> Alpha'));

    // Canonical PNG dataUrl IS accepted.
    state.iconRecord.dataUrl = TINY_PNG_URL;
    const okRoot = buildToolsView({ doc: createFakeDoc(), state, items: SAMPLE_ITEMS, actions: noopActions() }) as unknown as FakeNode;
    const img = walk(okRoot).find((n) => n.tagName === 'IMG');
    assert.ok(img);
    assert.equal(img.src, TINY_PNG_URL);

    assert.equal(isSafeRasterDataUrl(TINY_PNG_URL), true);
    assert.equal(isSafeRasterDataUrl('data:image/svg+xml;base64,AAAA'), false);
    assert.equal(isSafeRasterDataUrl('https://evil.example.test/icon.png'), false);
    assert.equal(isSafeRasterDataUrl('javascript:alert(1)'), false);
  });

  it('computes bounded health scores and wipes sensitive state on resetToolsState', () => {
    assert.equal(computeHealthScore(null), 0);
    assert.equal(
      computeHealthScore({
        summary: { scannedCount: 0, weakCount: 0, reusedItemCount: 0, reusedGroupCount: 0, oldCount: 0, noTotpCount: 0 },
        findings: [],
        reusedGroups: [],
      }),
      100,
    );
    const low = computeHealthScore({
      summary: { scannedCount: 2, weakCount: 2, reusedItemCount: 2, reusedGroupCount: 1, oldCount: 2, noTotpCount: 2 },
      findings: [],
      reusedGroups: [],
    });
    assert.ok(low >= 0 && low < 100);

    const s = createToolsState('ada@example.test');
    s.exportPassphrase = 'SuperSecretExport!2027';
    s.aliasApiKeyInput = 'sl_secret_token';
    s.aliasApiOptIn = true;
    s.hibpOptIn = true;
    s.importRaw = 'name,url,username,password\n';
    s.archivedIds = ['item-1'];
    resetToolsState(s);
    assert.equal(s.exportPassphrase, '');
    assert.equal(s.aliasApiKeyInput, '');
    assert.equal(s.aliasApiOptIn, false);
    assert.equal(s.hibpOptIn, false);
    assert.equal(s.importRaw, '');
    assert.deepEqual(s.archivedIds, []);
  });

  it('applies layout/contrast rules and uses tools-root and tint Alias New button', () => {
    const css = fs.readFileSync(path.join(process.cwd(), 'src/popup/home.css'), 'utf8');
    assert.ok(css.includes('.tools-root{display:flex;flex-direction:column;flex:1;min-height:0;overflow:hidden}'));
    assert.ok(css.includes('.plate .btn.bare{color:var(--plate-ink)}'));
    assert.ok(css.includes('.v3-card .btn.tint{background:var(--bg);color:var(--ink);box-shadow:inset 0 0 0 1px var(--line-strong)}'));
    assert.ok(css.includes('.v3-pad .v3-card{margin-top:0;margin-bottom:0}'));
    assert.ok(css.includes('.tools-subtabs{display:flex;gap:4px;overflow-x:auto;padding:10px 12px 6px;'));
    assert.ok(css.includes('.health-tab small{display:block;font-size:var(--t-xs);'));
    assert.ok(css.includes('.tools-btn-inline{padding:0 8px!important;height:28px;font-size:var(--t-xs)}'));

    const state = createToolsState('ada@example.test');
    state.tab = 'alias';
    state.aliasValue = 'ada+test@example.test';
    const root = buildToolsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      actions: noopActions(),
    }) as unknown as FakeNode;
    assert.equal(root.className, 'v tools-root');
    const newBtn = walk(root).find((n) => n.tagName === 'BUTTON' && n.textContent === 'New');
    assert.ok(newBtn);
    assert.equal(newBtn.className, 'btn tint tools-btn-inline');
  });

  it('enables Save key live on input and triggers provider-switch rerender', () => {
    const state = createToolsState('ada@example.test');
    state.tab = 'alias';
    state.aliasApiOptIn = true;
    state.aliasProvider = 'simplelogin';
    state.aliasProvidersConfigured = { simplelogin: true, addyio: false, relay: false };
    const actions = noopActions();

    const root1 = buildToolsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      actions,
    }) as unknown as FakeNode;
    const keyInput = findById(root1, 'tools-alias-apikey')!;
    const saveBtn = findById(root1, 'tools-alias-save-key')!;
    assert.equal(saveBtn.disabled, true);
    assert.ok(allText(root1).includes('API key saved (sealed)'));
    assert.ok(walk(root1).some((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove key'));
    const createBtn1 = walk(root1).find((n) => n.tagName === 'BUTTON' && n.textContent === 'Create remote alias')!;
    assert.equal(createBtn1.disabled, false);

    // Typing updates saveBtn.disabled live without re-render.
    keyInput.value = '   ';
    for (const fn of keyInput.listeners.input ?? []) fn();
    assert.equal(saveBtn.disabled, true);
    keyInput.value = 'sl_demo_token';
    for (const fn of keyInput.listeners.input ?? []) fn();
    assert.equal(saveBtn.disabled, false);
    assert.equal(state.aliasApiKeyInput, 'sl_demo_token');

    // Clearing disables it again.
    keyInput.value = '';
    for (const fn of keyInput.listeners.input ?? []) fn();
    assert.equal(saveBtn.disabled, true);

    // Provider switch invokes callback and rerender reflects unconfigured provider.
    const provSel = findById(root1, 'tools-alias-provider')!;
    provSel.value = 'addyio';
    for (const fn of provSel.listeners.change ?? []) fn();
    assert.ok(actions.called.includes('aliasProvider:addyio'));
    assert.equal(state.aliasProvider, 'addyio');

    const root2 = buildToolsView({
      doc: createFakeDoc(),
      state,
      items: SAMPLE_ITEMS,
      actions,
    }) as unknown as FakeNode;
    assert.ok(allText(root2).includes('No API key saved'));
    assert.equal(walk(root2).some((n) => n.tagName === 'BUTTON' && n.textContent === 'Remove key'), false);
    const createBtn2 = walk(root2).find((n) => n.tagName === 'BUTTON' && n.textContent === 'Create remote alias')!;
    assert.equal(createBtn2.disabled, true);
  });

  it('wipes import/merge/secret state on close and tab switch', () => {
    const indexSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    const clearBlock = indexSrc.match(/function clearToolsTransientSecrets\(\): void \{[\s\S]*?\n\}/);
    assert.ok(clearBlock, 'expected clearToolsTransientSecrets in src/popup/index.ts');
    assert.ok(clearBlock[0].includes('toolsState.exportPassphrase = \'\';'));
    assert.ok(clearBlock[0].includes('toolsState.aliasApiKeyInput = \'\';'));
    assert.ok(clearBlock[0].includes('toolsState.importRaw = \'\';'));
    assert.ok(clearBlock[0].includes('toolsState.importPreview = null;'));
    assert.ok(clearBlock[0].includes('toolsState.mergePreview = null;'));

    const closeBlock = indexSrc.match(/function closeToolsToSettings\(\): void \{[\s\S]*?\n\}/);
    assert.ok(closeBlock, 'expected closeToolsToSettings in src/popup/index.ts');
    assert.ok(closeBlock[0].includes('resetToolsState(toolsState);'));

    const providerBlock = indexSrc.match(/onSelectAliasProvider: \(provider\) => \{[\s\S]*?\n  \},/);
    assert.ok(providerBlock, 'expected onSelectAliasProvider in src/popup/index.ts');
    assert.ok(providerBlock[0].includes("rerenderToolsIfActive('#tools-alias-provider')"));
  });

  it('renders an Open button on every Health finding row and wires onOpenHealthItem', () => {
    const doc = createFakeDoc();
    const state = createToolsState();
    state.tab = 'health';
    state.healthAudit = {
      summary: {
        scannedCount: 2,
        weakCount: 1,
        reusedItemCount: 1,
        reusedGroupCount: 1,
        oldCount: 1,
        noTotpCount: 1,
      },
      reusedGroups: [],
      findings: [
        {
          id: 'item-1',
          weakReasons: ['too_short'],
          reused: true,
          old: true,
          noTotp: true,
        },
        {
          id: 'missing-id',
          weakReasons: ['common_pattern'],
          reused: false,
          old: false,
          noTotp: false,
        },
      ],
    };
    const actions = noopActions();
    for (const filter of ['weak', 'reused', 'old', 'noTotp'] as const) {
      state.healthFilter = filter;
      const root = buildToolsView({
        doc,
        state,
        items: SAMPLE_ITEMS,
        actions,
      }) as unknown as FakeNode;
      const openBtn = walk(root).find(
        (el) => el.tagName === 'BUTTON' && el.getAttribute('data-health-open-id') === 'item-1',
      );
      assert.ok(openBtn, `expected Open button for item-1 on filter ${filter}`);
      assert.equal(openBtn.textContent, 'Open');
      assert.equal(openBtn.disabled, false);
      openBtn.click();
    }
    assert.deepEqual(actions.called, [
      'openHealth:item-1',
      'openHealth:item-1',
      'openHealth:item-1',
      'openHealth:item-1',
    ]);

    state.healthFilter = 'weak';
    const root = buildToolsView({
      doc,
      state,
      items: SAMPLE_ITEMS,
      actions,
    }) as unknown as FakeNode;
    const missingBtn = walk(root).find(
      (el) => el.tagName === 'BUTTON' && el.getAttribute('data-health-open-id') === 'missing-id',
    );
    assert.ok(missingBtn);
    assert.equal(missingBtn.disabled, true);
  });
});
