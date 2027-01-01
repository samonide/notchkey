import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  applyWorkspaceMode,
  isWorkspaceTabMode,
  openOrFocusWorkspaceTab,
  shouldShowPopoutButton,
  WORKSPACE_TAB_HASH,
  WORKSPACE_TAB_PATH,
  type WorkspaceBrowserApi,
  type WorkspaceTabInfo,
} from '../src/popup/workspace.js';

describe('full-tab pop-out workspace mode detection', () => {
  it('detects #tab hash fragment and hides pop-out button only in tab mode', () => {
    assert.equal(WORKSPACE_TAB_HASH, '#tab');
    assert.equal(WORKSPACE_TAB_PATH, 'popup.html#tab');
    assert.equal(isWorkspaceTabMode('#tab'), true);
    assert.equal(isWorkspaceTabMode(' #tab '), true);
    assert.equal(isWorkspaceTabMode(''), false);
    assert.equal(isWorkspaceTabMode('#other'), false);
    assert.equal(isWorkspaceTabMode('#tab-2'), false);

    assert.equal(shouldShowPopoutButton('#tab'), false);
    assert.equal(shouldShowPopoutButton(''), true);
    assert.equal(shouldShowPopoutButton('#other'), true);
  });

  it('sets data-mode="tab" and responsive viewport meta only when #tab is active', () => {
    const metaAttrs = new Map<string, string>();
    const fakeDoc = {
      querySelector(sel: string) {
        if (sel !== 'meta[name="viewport"]') return null;
        return {
          setAttribute(k: string, v: string) {
            metaAttrs.set(k, v);
          },
        };
      },
    };

    const popupRoot = { dataset: {} as Record<string, string | undefined> };
    assert.equal(applyWorkspaceMode(popupRoot, '', fakeDoc), false);
    assert.equal(popupRoot.dataset.mode, undefined);
    assert.equal(metaAttrs.size, 0);

    const tabRoot = { dataset: {} as Record<string, string | undefined> };
    assert.equal(applyWorkspaceMode(tabRoot, '#tab', fakeDoc), true);
    assert.equal(tabRoot.dataset.mode, 'tab');
    assert.equal(metaAttrs.get('content'), 'width=device-width, initial-scale=1');
  });
});

describe('full-tab workspace singleton tab reuse', () => {
  const EXT_ORIGIN = 'chrome-extension://nk-test-id/';
  const TARGET_URL = `${EXT_ORIGIN}${WORKSPACE_TAB_PATH}`;

  it('reuses and focuses an existing workspace tab and its window instead of creating a duplicate', async () => {
    const updatedTabs: Array<{ tabId: number; active?: boolean }> = [];
    const focusedWindows: Array<{ windowId: number; focused?: boolean }> = [];
    let createCalls = 0;

    const existingTabs: WorkspaceTabInfo[] = [
      { id: 10, url: `${EXT_ORIGIN}popup.html`, windowId: 1, active: false },
      { id: 42, url: TARGET_URL, windowId: 7, active: false },
    ];

    const api: WorkspaceBrowserApi = {
      runtime: { getURL: (p) => `${EXT_ORIGIN}${p}` },
      tabs: {
        async query() {
          return existingTabs;
        },
        async update(tabId, props) {
          updatedTabs.push({ tabId, active: props.active });
          return { id: tabId, active: props.active };
        },
        async create() {
          createCalls++;
          return { id: 99 };
        },
      },
      windows: {
        async update(windowId, info) {
          focusedWindows.push({ windowId, focused: info.focused });
        },
      },
    };

    const res = await openOrFocusWorkspaceTab(api);
    assert.deepEqual(res, { action: 'focused', tabId: 42 });
    assert.equal(createCalls, 0);
    assert.deepEqual(updatedTabs, [{ tabId: 42, active: true }]);
    assert.deepEqual(focusedWindows, [{ windowId: 7, focused: true }]);
  });

  it('creates a new workspace tab when none is currently open', async () => {
    const created: Array<{ url?: string; active?: boolean }> = [];
    const api: WorkspaceBrowserApi = {
      runtime: { getURL: (p) => `${EXT_ORIGIN}${p}` },
      tabs: {
        async query() {
          return [{ id: 10, url: `${EXT_ORIGIN}popup.html`, windowId: 1 }];
        },
        async update() {
          throw new Error('must not update non-workspace tab');
        },
        async create(info) {
          created.push(info);
          return { id: 77, url: info.url, active: true };
        },
      },
    };

    const res = await openOrFocusWorkspaceTab(api);
    assert.deepEqual(res, { action: 'created', tabId: 77 });
    assert.deepEqual(created, [{ url: TARGET_URL, active: true }]);
  });

  it('returns unavailable cleanly when browser tabs API is absent', async () => {
    const res = await openOrFocusWorkspaceTab({});
    assert.deepEqual(res, { action: 'unavailable' });
  });
});

describe('full-tab workspace CSS, query-guard, and popup wiring contracts', () => {
  it('scopes all desktop workspace styles under html[data-mode="tab"] with non-overlapping breakpoints and tokens only', () => {
    const css = fs.readFileSync(path.join(process.cwd(), 'src/popup/home.css'), 'utf8');
    const idx = css.indexOf('html[data-mode="tab"]');
    assert.ok(idx !== -1, 'missing html[data-mode="tab"] rules in src/popup/home.css');
    const section = css.slice(idx);

    assert.match(section, /html\[data-mode="tab"\]\s+#app\s*\{[^}]*width:\s*min\(1040px,\s*100%\)/);
    assert.match(section, /html\[data-mode="tab"\]\s+body\s*\{[^}]*min-height:\s*100vh/);
    assert.match(section, /html\[data-mode="tab"\]\s+\.plate\s+\.cutsvg\s*\{[^}]*width:\s*100%/);
    assert.match(section, /@media\s*\(max-width:\s*719\.98px\)/);
    // Token-only styling: no hardcoded hex colours inside the workspace CSS block.
    assert.equal(/#[0-9a-f]{3,8}\b/i.test(section), false, 'workspace CSS must use tokens.css variables');
  });

  it('uses hash fragment without URLSearchParams and wires popout controls in src/popup/index.ts', () => {
    const wsSrc = fs.readFileSync(path.join(process.cwd(), 'src/popup/workspace.ts'), 'utf8');
    assert.equal(/URLSearchParams/.test(wsSrc), false, 'workspace.ts must not read URL query params');

    const src = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.ts'), 'utf8');
    assert.match(src, /shouldShowPopoutButton\(location\.hash\)\s*\?\s*ib\('popout',\s*'external-link',\s*'Open in full tab'\)\s*:\s*''/);
    assert.match(src, /if\s*\(act\s*===\s*'popout'\)\s*\{[\s\S]*?openOrFocusWorkspaceTab\(\)/);
    assert.match(src, /applyWorkspaceMode\(document\.documentElement,\s*location\.hash,\s*document\)/);
  });
});
